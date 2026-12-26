//! Click-through native Liquid Glass HUD scene graph (`Box`, `Circle`, `Arrow`, `Badge`,
//! `Beacon`, `AnswerCard`), pure-Rust `tiny-skia` premultiplied-RGBA rasterizer, hollow
//! stroke-band hit-testing, and Floating Dynamic Island state, enforcing Symbiosis's
//! shared [`ThemeSpec`] validation and mandatory anti-spoofing watermark invariant.

pub mod glyphs;
pub mod hit_test;
pub mod island_renderer;
pub mod native;
pub mod scene_renderer;
pub mod surfaces;

use serde::{Deserialize, Serialize};
use symbiosis_protocol::{ExecutionSurface, Mode, Point, Rect};
use thiserror::Error;

pub use hit_test::{
    DismissPill, HitTarget, HoverRegion, dismiss_pills_for_scene, has_visible_ink_at,
    hit_test_click, hit_test_hover, is_on_hollow_stroke_band,
};
pub use island_renderer::{
    IslandLayout, IslandSyncCoordinator, IslandWindowSyncSnapshot, render_dynamic_island,
    render_dynamic_island_frame, render_dynamic_island_frame_hidpi, sanitize_scale_factor,
};
pub use native::{
    NativeOverlayConfig, StealthAffinityVerification, WDA_EXCLUDE_FROM_CAPTURE_FLAG,
    create_native_overlay_backend, create_overlay_backend, interactive_input_rects,
    rgba_premul_to_bgra_premul, rgba_premul_to_bgra_premul_into, try_create_native_overlay_backend,
    verify_capture_affinity,
};
pub use scene_renderer::{
    RenderedFrame, SoftwareOverlayBackend, arrow_bezier_control_points, badge_bounds,
    opposite_luminance_rim, render_hud_scene, render_hud_scene_hidpi,
};
pub use surfaces::{
    MacOsPanelSurface, NativeSurfaceDescriptor, WaylandLayerShellSurface, Win32LayeredSurface,
    X11ShapeSurface, host_surface_descriptor,
};
pub use symbiosis_protocol::{GlassParams, ThemeMode, ThemePreset, ThemeSpec};

/// RGBA color encoded in sRGB 8-bit channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

/// Visual primitive rendered on the click-through desktop HUD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "primitive", rename_all = "snake_case")]
pub enum HudPrimitive {
    Box {
        bounds: Rect,
        stroke: Color,
        stroke_width: u16,
    },
    Circle {
        center: Point,
        radius: u16,
        stroke: Color,
    },
    Arrow {
        from: Point,
        to: Point,
        stroke: Color,
    },
    Badge {
        anchor: Point,
        text: String,
        background: Color,
    },
    Beacon {
        center: Point,
        radius: u16,
        pulse_phase_ms: u32,
    },
    AnswerCard {
        bounds: Rect,
        title: String,
        body: String,
    },
}

/// Compact Floating Dynamic Island HUD state rendered in Liquid Glass style.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicIslandState {
    pub mode: Mode,
    pub surface: ExecutionSurface,
    pub status_text: String,
    pub voice_active: bool,
    /// Normalized 0..=100 acoustic waveform bar amplitudes.
    pub waveform_bars: Vec<u8>,
    pub preemption_hint: String,
}

impl Default for DynamicIslandState {
    fn default() -> Self {
        Self {
            mode: Mode::ConfirmRisky,
            surface: ExecutionSurface::ForegroundPrimary,
            status_text: "Ready · Foreground Voice".to_owned(),
            voice_active: true,
            waveform_bars: vec![18, 42, 74, 56, 30, 62, 48, 22],
            preemption_hint: "Esc×2 <5ms".to_owned(),
        }
    }
}

/// Mandatory anti-spoofing mark rendered on every HUD frame so no untrusted app can disguise
/// Symbiosis overlays as native OS system dialogs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiSpoofingMark {
    pub label: String,
    pub corner_anchor: Point,
    pub opacity_alpha: u8,
}

impl AntiSpoofingMark {
    pub fn default_mark() -> Self {
        Self {
            label: "SYMBIOSIS HUD".to_owned(),
            corner_anchor: Point { x: 16, y: 16 },
            opacity_alpha: 210,
        }
    }
}

/// Overlay validation or backend errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OverlayError {
    #[error("HUD scene rejected: mandatory anti-spoofing mark is missing or invisible")]
    MissingAntiSpoofingMark,
    #[error("HUD scene rejected: invalid Liquid Glass ThemeSpec parameters")]
    InvalidThemeSpec,
    #[error("overlay backend error: {0}")]
    Backend(String),
}

/// Validated click-through HUD frame submitted to an [`OverlayBackend`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HudScene {
    pub primitives: Vec<HudPrimitive>,
    pub dynamic_island: Option<DynamicIslandState>,
    pub theme: ThemeSpec,
    pub anti_spoofing_mark: Option<AntiSpoofingMark>,
    pub click_through: bool,
}

impl HudScene {
    pub fn new(primitives: Vec<HudPrimitive>) -> Self {
        Self {
            primitives,
            dynamic_island: Some(DynamicIslandState::default()),
            theme: ThemeSpec::default(),
            anti_spoofing_mark: Some(AntiSpoofingMark::default_mark()),
            click_through: true,
        }
    }

    #[must_use]
    pub fn with_theme(mut self, theme: ThemeSpec) -> Self {
        self.theme = theme;
        self
    }

    #[must_use]
    pub fn with_dynamic_island(mut self, island: Option<DynamicIslandState>) -> Self {
        self.dynamic_island = island;
        self
    }

    /// Validates both the shared Liquid Glass [`ThemeSpec`] and the mandatory anti-spoofing mark
    /// (rejecting missing, transparent, empty-label, or negative off-screen corner anchors).
    pub fn validate(&self) -> Result<(), OverlayError> {
        if !self.theme.is_valid() {
            return Err(OverlayError::InvalidThemeSpec);
        }
        if self.primitives.is_empty() && self.dynamic_island.is_none() {
            return Ok(());
        }
        match &self.anti_spoofing_mark {
            Some(mark)
                if !mark.label.trim().is_empty()
                    && mark.opacity_alpha >= 96
                    && mark.corner_anchor.x >= 0
                    && mark.corner_anchor.y >= 0 =>
            {
                Ok(())
            }
            _ => Err(OverlayError::MissingAntiSpoofingMark),
        }
    }
}

/// Platform click-through overlay renderer (`AppKit` `NSPanel`, Win32 `UpdateLayeredWindow`,
/// Wayland `wlr-layer-shell`, X11 `XShape`).
pub trait OverlayBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError>;
    fn clear(&mut self) -> Result<(), OverlayError>;
}

/// Headless backend recording rendered scenes for tests and non-GUI environments.
#[derive(Debug, Default)]
pub struct HeadlessOverlayBackend {
    last_scene: Option<HudScene>,
}

impl HeadlessOverlayBackend {
    pub fn last_scene(&self) -> Option<&HudScene> {
        self.last_scene.as_ref()
    }
}

impl OverlayBackend for HeadlessOverlayBackend {
    fn backend_name(&self) -> &'static str {
        "headless"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        scene.validate()?;
        self.last_scene = Some(scene.clone());
        Ok(())
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        self.last_scene = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_empty_scene_without_visible_anti_spoofing_mark() {
        let mut backend = HeadlessOverlayBackend::default();
        let mut scene = HudScene::new(vec![HudPrimitive::Beacon {
            center: Point { x: 400, y: 300 },
            radius: 18,
            pulse_phase_ms: 120,
        }]);
        assert!(backend.present(&scene).is_ok());

        scene.anti_spoofing_mark = None;
        assert_eq!(
            backend.present(&scene),
            Err(OverlayError::MissingAntiSpoofingMark)
        );

        scene.anti_spoofing_mark = Some(AntiSpoofingMark {
            label: "SYMBIOSIS".to_owned(),
            corner_anchor: Point { x: 8, y: 8 },
            opacity_alpha: 10,
        });
        assert_eq!(
            backend.present(&scene),
            Err(OverlayError::MissingAntiSpoofingMark)
        );
    }

    #[test]
    fn validates_liquid_glass_theme_presets_and_rejects_invalid_hex() {
        let mut backend = HeadlessOverlayBackend::default();
        for preset in ThemeSpec::builtin_presets() {
            let scene = HudScene::new(vec![]).with_theme(preset);
            assert!(backend.present(&scene).is_ok());
        }

        let mut bad_theme = ThemeSpec::from_preset(ThemePreset::Aurora);
        bad_theme.accent_hex = "not-a-color".to_owned();
        let bad_scene = HudScene::new(vec![]).with_theme(bad_theme);
        assert_eq!(
            backend.present(&bad_scene),
            Err(OverlayError::InvalidThemeSpec)
        );
    }
}
