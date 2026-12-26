//! Liquid Glass Floating Dynamic Island rasterizer powered by pure-Rust `tiny-skia`.
//!
//! Renders a translucent frosted pill with ambient accent glow, specular top highlight,
//! crisp hairline rim, mode indicator, and live animated multi-bar acoustic waveform
//! honoring the shared [`ThemeSpec`].

use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Mode, Rect, ThemeSpec};
use tiny_skia::{
    Color as SkColor, FillRule, GradientStop, LineCap, LinearGradient, Paint, Path, PathBuilder,
    Pixmap, Point as SkPoint, Rect as SkRect, SpreadMode, Stroke, Transform,
};

use crate::glyphs::draw_text_line;
use crate::{Color, DynamicIslandState, HudScene, OverlayError};

/// Screen-space geometry for placing the Floating Dynamic Island on a HUD surface.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IslandLayout {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl IslandLayout {
    /// Centers a standard Floating Dynamic Island near the top edge of a viewport.
    #[allow(clippy::cast_precision_loss)]
    pub fn top_centered(viewport_width: u32) -> Self {
        let width = (viewport_width as f32 * 0.34).clamp(280.0, 460.0);
        let height = 52.0;
        let x = ((viewport_width as f32) - width).max(0.0) * 0.5;
        Self {
            x,
            y: 16.0,
            width,
            height,
        }
    }

    /// Returns this layout scaled by a sanitized `HiDPI` `scale_factor` (`0.5..=4.0`).
    #[must_use]
    pub fn scaled(self, scale_factor: f32) -> Self {
        let scale = sanitize_scale_factor(scale_factor);
        Self {
            x: self.x * scale,
            y: self.y * scale,
            width: self.width * scale,
            height: self.height * scale,
        }
    }

    /// Converts this layout into an integer screen-space [`Rect`] for hit-testing or overlap exclusion.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn to_rect(self) -> Rect {
        Rect {
            x: self.x.floor() as i32,
            y: self.y.floor() as i32,
            width: self.width.ceil().max(1.0) as u32,
            height: self.height.ceil().max(1.0) as u32,
        }
    }
}

/// Sanitizes an OS display scale factor to a safe finite range `[0.5, 4.0]`.
pub fn sanitize_scale_factor(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor.clamp(0.5, 4.0)
    } else {
        1.0
    }
}

/// Serializable geometry and [`ThemeSpec`] synchronization snapshot exchanged between the
/// native click-through HUD canvas and the Tauri Floating Dynamic Island window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IslandWindowSyncSnapshot {
    pub revision: u64,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub scale_factor: f32,
    pub logical_layout: IslandLayout,
    pub physical_layout: IslandLayout,
    pub avoid_overlap_rect: Rect,
    pub tauri_window_active: bool,
    pub theme: ThemeSpec,
    pub island_state: DynamicIslandState,
}

/// Keeps Dynamic Island screen geometry and Liquid Glass [`ThemeSpec`] changes synchronized
/// between the native click-through ink canvas and the frameless Tauri `#island` window.
#[derive(Debug, Clone)]
pub struct IslandSyncCoordinator {
    viewport_width: u32,
    viewport_height: u32,
    scale_factor: f32,
    theme: ThemeSpec,
    island_state: DynamicIslandState,
    tauri_window_active: bool,
    revision: u64,
}

impl IslandSyncCoordinator {
    /// Creates a new coordinator validated against `theme`.
    pub fn new(
        viewport_width: u32,
        viewport_height: u32,
        scale_factor: f32,
        theme: ThemeSpec,
    ) -> Result<Self, OverlayError> {
        if !theme.is_valid() {
            return Err(OverlayError::InvalidThemeSpec);
        }
        Ok(Self {
            viewport_width: viewport_width.max(320),
            viewport_height: viewport_height.max(120),
            scale_factor: sanitize_scale_factor(scale_factor),
            theme,
            island_state: DynamicIslandState::default(),
            tauri_window_active: true,
            revision: 1,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn scale_factor(&self) -> f32 {
        self.scale_factor
    }

    pub fn set_scale_factor(&mut self, scale_factor: f32) -> IslandWindowSyncSnapshot {
        self.scale_factor = sanitize_scale_factor(scale_factor);
        self.revision = self.revision.saturating_add(1);
        self.snapshot()
    }

    pub fn set_viewport(&mut self, width: u32, height: u32) -> IslandWindowSyncSnapshot {
        self.viewport_width = width.max(320);
        self.viewport_height = height.max(120);
        self.revision = self.revision.saturating_add(1);
        self.snapshot()
    }

    pub fn set_tauri_window_active(&mut self, active: bool) -> IslandWindowSyncSnapshot {
        self.tauri_window_active = active;
        self.revision = self.revision.saturating_add(1);
        self.snapshot()
    }

    /// Validates and applies a new [`ThemeSpec`], bumping the sync revision.
    pub fn apply_theme(
        &mut self,
        theme: ThemeSpec,
    ) -> Result<IslandWindowSyncSnapshot, OverlayError> {
        if !theme.is_valid() {
            return Err(OverlayError::InvalidThemeSpec);
        }
        self.theme = theme;
        self.revision = self.revision.saturating_add(1);
        Ok(self.snapshot())
    }

    /// Updates the Dynamic Island live state (mode, waveform, status text).
    pub fn apply_island_state(&mut self, state: DynamicIslandState) -> IslandWindowSyncSnapshot {
        self.island_state = state;
        self.revision = self.revision.saturating_add(1);
        self.snapshot()
    }

    /// Returns the current synchronized layout and theme snapshot for the Tauri window.
    pub fn snapshot(&self) -> IslandWindowSyncSnapshot {
        let logical_layout = IslandLayout::top_centered(self.viewport_width);
        let physical_layout = logical_layout.scaled(self.scale_factor);
        let pad = 8.0_f32;
        let avoid_overlap_rect = IslandLayout {
            x: (logical_layout.x - pad).max(0.0),
            y: (logical_layout.y - pad).max(0.0),
            width: logical_layout.width + pad * 2.0,
            height: logical_layout.height + pad * 2.0,
        }
        .to_rect();

        IslandWindowSyncSnapshot {
            revision: self.revision,
            viewport_width: self.viewport_width,
            viewport_height: self.viewport_height,
            scale_factor: self.scale_factor,
            logical_layout,
            physical_layout,
            avoid_overlap_rect,
            tauri_window_active: self.tauri_window_active,
            theme: self.theme.clone(),
            island_state: self.island_state.clone(),
        }
    }

    /// Applies the synchronized [`ThemeSpec`] to a native click-through [`HudScene`].
    ///
    /// When the dedicated frameless Tauri `#island` window is active, suppresses duplicate
    /// native island rendering on the ink canvas while keeping all spatial primitives and
    /// the mandatory `'S'` anti-spoofing mark intact.
    pub fn sync_scene(
        &self,
        scene: &mut HudScene,
    ) -> Result<IslandWindowSyncSnapshot, OverlayError> {
        if !self.theme.is_valid() {
            return Err(OverlayError::InvalidThemeSpec);
        }
        scene.theme = self.theme.clone();
        scene.dynamic_island = if self.tauri_window_active {
            None
        } else {
            Some(self.island_state.clone())
        };
        Ok(self.snapshot())
    }
}

/// Parses a `#RRGGBB` hex string into an [`Color`] with the given alpha channel.
pub(crate) fn parse_hex_color(hex: &str, alpha: u8) -> Option<Color> {
    let raw = hex.strip_prefix('#')?;
    if raw.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
    let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
    let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
    Some(Color { r, g, b, a: alpha })
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn alpha_from_unit(unit: f32) -> u8 {
    (unit.clamp(0.0, 1.0) * 255.0).round() as u8
}

pub(crate) fn to_skia_color(c: Color) -> SkColor {
    SkColor::from_rgba8(c.r, c.g, c.b, c.a)
}

/// Computes relative sRGB luminance in `[0.0, 1.0]` for contrast decisions.
pub(crate) fn relative_luminance(c: Color) -> f32 {
    let r = f32::from(c.r) / 255.0;
    let g = f32::from(c.g) / 255.0;
    let b = f32::from(c.b) / 255.0;
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Builds a smooth rounded rectangle `Path` with clamped corner radius `radius`.
pub(crate) fn build_rounded_rect_path(
    left: f32,
    top: f32,
    width: f32,
    height: f32,
    radius: f32,
) -> Option<Path> {
    if width <= 0.0 || height <= 0.0 {
        return None;
    }
    let corner_r = radius.clamp(0.0, width.min(height) * 0.5);
    // Cubic Bezier approximation constant for a 90-degree circular arc.
    let kappa = corner_r * 0.552_284_8;
    let right = left + width;
    let bottom = top + height;

    let mut pb = PathBuilder::new();
    pb.move_to(left + corner_r, top);
    pb.line_to(right - corner_r, top);
    pb.cubic_to(
        right - corner_r + kappa,
        top,
        right,
        top + corner_r - kappa,
        right,
        top + corner_r,
    );
    pb.line_to(right, bottom - corner_r);
    pb.cubic_to(
        right,
        bottom - corner_r + kappa,
        right - corner_r + kappa,
        bottom,
        right - corner_r,
        bottom,
    );
    pb.line_to(left + corner_r, bottom);
    pb.cubic_to(
        left + corner_r - kappa,
        bottom,
        left,
        bottom - corner_r + kappa,
        left,
        bottom - corner_r,
    );
    pb.line_to(left, top + corner_r);
    pb.cubic_to(
        left,
        top + corner_r - kappa,
        left + corner_r - kappa,
        top,
        left + corner_r,
        top,
    );
    pb.close();
    pb.finish()
}

/// Renders the Liquid Glass Floating Dynamic Island onto `pixmap` at scale `1.0`.
pub fn render_dynamic_island(
    pixmap: &mut Pixmap,
    layout: IslandLayout,
    state: &DynamicIslandState,
    theme: &ThemeSpec,
) -> Result<(), OverlayError> {
    render_dynamic_island_with_transform(pixmap, layout, state, theme, Transform::identity())
}

/// Renders the Liquid Glass Floating Dynamic Island onto `pixmap` using `transform`
/// (e.g. `Transform::from_scale(scale, scale)` for `HiDPI` backing stores).
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub(crate) fn render_dynamic_island_with_transform(
    pixmap: &mut Pixmap,
    layout: IslandLayout,
    state: &DynamicIslandState,
    theme: &ThemeSpec,
    transform: Transform,
) -> Result<(), OverlayError> {
    if !theme.is_valid() {
        return Err(OverlayError::InvalidThemeSpec);
    }

    let accent = parse_hex_color(&theme.accent_hex, 255).ok_or(OverlayError::InvalidThemeSpec)?;
    let surface_alpha = alpha_from_unit((theme.glass.surface_opacity + 0.14).clamp(0.15, 0.96));
    let surface =
        parse_hex_color(&theme.surface_hex, surface_alpha).ok_or(OverlayError::InvalidThemeSpec)?;
    let text = parse_hex_color(&theme.text_hex, 235).ok_or(OverlayError::InvalidThemeSpec)?;
    let is_light_surface = relative_luminance(surface) > 0.52;
    let radius = layout.height * 0.5;

    // 1. Ambient refractive outer glow scaled by `glass.glow_intensity` and `blur_radius_px`.
    if theme.glass.glow_intensity > 0.01 {
        let spread = 2.0 + (f32::from(theme.glass.blur_radius_px) * 0.18).min(8.0);
        for step in (1..=3).rev() {
            let expand = spread * (step as f32 / 3.0);
            let glow_alpha = alpha_from_unit((theme.glass.glow_intensity * 0.22) / (step as f32));
            if let Some(glow_path) = build_rounded_rect_path(
                layout.x - expand,
                layout.y - expand,
                layout.width + expand * 2.0,
                layout.height + expand * 2.0,
                radius + expand,
            ) {
                let mut glow_paint = Paint::default();
                glow_paint.set_color(SkColor::from_rgba8(
                    accent.r, accent.g, accent.b, glow_alpha,
                ));
                glow_paint.anti_alias = true;
                pixmap.fill_path(&glow_path, &glow_paint, FillRule::Winding, transform, None);
            }
        }
    }

    // 2. Frosted translucent Liquid Glass pill body with subtle vertical specular gradient.
    let pill_path =
        build_rounded_rect_path(layout.x, layout.y, layout.width, layout.height, radius)
            .ok_or_else(|| OverlayError::Backend("invalid island dimensions".to_owned()))?;

    let top_tint = if is_light_surface {
        SkColor::from_rgba8(
            surface.r.saturating_add(8),
            surface.g.saturating_add(8),
            surface.b.saturating_add(8),
            surface.a,
        )
    } else {
        SkColor::from_rgba8(
            surface.r.saturating_add(22),
            surface.g.saturating_add(24),
            surface.b.saturating_add(28),
            surface.a,
        )
    };
    let bottom_tint = to_skia_color(surface);
    let mut fill_paint = Paint {
        anti_alias: true,
        ..Paint::default()
    };
    if let Some(shader) = LinearGradient::new(
        SkPoint::from_xy(layout.x, layout.y),
        SkPoint::from_xy(layout.x, layout.y + layout.height),
        vec![
            GradientStop::new(0.0, top_tint),
            GradientStop::new(1.0, bottom_tint),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        fill_paint.shader = shader;
    } else {
        fill_paint.set_color(bottom_tint);
    }
    pixmap.fill_path(&pill_path, &fill_paint, FillRule::Winding, transform, None);

    // 3. Crisp hairline rim + inner specular top highlight.
    let rim_alpha = alpha_from_unit((theme.glass.border_opacity + 0.14).clamp(0.12, 0.95));
    let rim_color = if is_light_surface {
        SkColor::from_rgba8(15, 23, 42, rim_alpha)
    } else {
        SkColor::from_rgba8(255, 255, 255, rim_alpha)
    };
    let mut rim_paint = Paint::default();
    rim_paint.set_color(rim_color);
    rim_paint.anti_alias = true;
    let rim_stroke = Stroke {
        width: 1.25,
        ..Stroke::default()
    };
    pixmap.stroke_path(&pill_path, &rim_paint, &rim_stroke, transform, None);

    // Top inner specular highlight line.
    let specular_alpha = if is_light_surface { 165 } else { 56 };
    let mut spec_pb = PathBuilder::new();
    spec_pb.move_to(layout.x + radius, layout.y + 1.5);
    spec_pb.line_to(layout.x + layout.width - radius, layout.y + 1.5);
    if let Some(spec_path) = spec_pb.finish() {
        let mut spec_paint = Paint::default();
        spec_paint.set_color(SkColor::from_rgba8(255, 255, 255, specular_alpha));
        spec_paint.anti_alias = true;
        pixmap.stroke_path(
            &spec_path,
            &spec_paint,
            &Stroke {
                width: 1.0,
                line_cap: LineCap::Round,
                ..Stroke::default()
            },
            transform,
            None,
        );
    }

    // 4. Mode indicator dot on the left side of the pill.
    let mode_color = match state.mode {
        Mode::Preempted => SkColor::from_rgba8(244, 63, 94, 245),
        Mode::ConfirmRisky => to_skia_color(accent),
        Mode::Assist => SkColor::from_rgba8(56, 189, 248, 245),
        Mode::Observe => SkColor::from_rgba8(148, 163, 184, 220),
    };
    let dot_x = layout.x + 22.0;
    let dot_y = layout.y + layout.height * 0.5;
    if let Some(dot_path) = PathBuilder::from_circle(dot_x, dot_y, 5.5) {
        let mut dot_paint = Paint::default();
        dot_paint.set_color(mode_color);
        dot_paint.anti_alias = true;
        pixmap.fill_path(&dot_path, &dot_paint, FillRule::Winding, transform, None);
    }

    // 5. Live animated multi-bar acoustic waveform driven by `state.waveform_bars`.
    let bars = if state.waveform_bars.is_empty() {
        &[16_u8, 36, 60, 44, 28, 52, 34, 18][..]
    } else {
        &state.waveform_bars[..]
    };
    let max_bars = bars.len().min(16);
    let wave_origin_x = layout.x + 42.0;
    let wave_center_y = layout.y + layout.height * 0.5;
    let bar_spacing = 6.5;
    let max_bar_height = (layout.height - 18.0).max(10.0);

    let bar_color = if state.voice_active {
        to_skia_color(accent)
    } else {
        SkColor::from_rgba8(text.r, text.g, text.b, 95)
    };
    let mut bar_paint = Paint::default();
    bar_paint.set_color(bar_color);
    bar_paint.anti_alias = true;
    let bar_stroke = Stroke {
        width: 3.0,
        line_cap: LineCap::Round,
        ..Stroke::default()
    };

    for (idx, amp) in bars.iter().take(max_bars).enumerate() {
        let normalized = if state.voice_active {
            (f32::from((*amp).min(100)) / 100.0).max(0.14)
        } else {
            0.14
        };
        let half_h = (max_bar_height * normalized) * 0.5;
        let bx = wave_origin_x + (idx as f32) * bar_spacing;
        let mut pb = PathBuilder::new();
        pb.move_to(bx, wave_center_y - half_h);
        pb.line_to(bx, wave_center_y + half_h);
        if let Some(bar_path) = pb.finish() {
            pixmap.stroke_path(&bar_path, &bar_paint, &bar_stroke, transform, None);
        }
    }

    // 6. Subtle status divider + status indicator capsule on the right half.
    let divider_x = wave_origin_x + (max_bars as f32) * bar_spacing + 10.0;
    if divider_x + 28.0 < layout.x + layout.width {
        if let Some(div_rect) =
            SkRect::from_xywh(divider_x, layout.y + 13.0, 1.0, layout.height - 26.0)
        {
            let mut div_paint = Paint::default();
            div_paint.set_color(SkColor::from_rgba8(text.r, text.g, text.b, 48));
            pixmap.fill_rect(div_rect, &div_paint, transform, None);
        }

        // Right-side status capsule & sealed L0 pill indicator.
        let pill_x = divider_x + 12.0;
        let pill_w = (layout.x + layout.width - pill_x - 16.0).max(0.0);
        if pill_w >= 24.0
            && let Some(cap_path) =
                build_rounded_rect_path(pill_x, layout.y + 14.0, pill_w, layout.height - 28.0, 10.0)
        {
            let mut cap_paint = Paint::default();
            cap_paint.set_color(SkColor::from_rgba8(accent.r, accent.g, accent.b, 38));
            cap_paint.anti_alias = true;
            pixmap.fill_path(&cap_path, &cap_paint, FillRule::Winding, transform, None);

            // Render readable UTF-8 status glyphs inside the right-side status capsule.
            let max_text_w = (pill_w - 16.0).max(0.0);
            if max_text_w > 6.0 {
                draw_text_line(
                    pixmap,
                    &state.status_text,
                    pill_x + 8.0,
                    wave_center_y - 5.0,
                    10.0,
                    max_text_w,
                    Color {
                        r: text.r,
                        g: text.g,
                        b: text.b,
                        a: 235,
                    },
                    transform,
                );
            }
        }
    }

    Ok(())
}

/// Renders a standalone Floating Dynamic Island frame of `(width, height)` into premultiplied RGBA.
pub fn render_dynamic_island_frame(
    width: u32,
    height: u32,
    state: &DynamicIslandState,
    theme: &ThemeSpec,
) -> Result<crate::scene_renderer::RenderedFrame, OverlayError> {
    render_dynamic_island_frame_hidpi(width, height, 1.0, state, theme)
}

/// Renders a standalone Floating Dynamic Island frame at `HiDPI` `scale_factor` (`1.0`, `1.5`, `2.0`, ...).
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn render_dynamic_island_frame_hidpi(
    logical_width: u32,
    logical_height: u32,
    scale_factor: f32,
    state: &DynamicIslandState,
    theme: &ThemeSpec,
) -> Result<crate::scene_renderer::RenderedFrame, OverlayError> {
    if logical_width == 0 || logical_height == 0 {
        return Err(OverlayError::Backend(
            "invalid pixmap dimensions".to_owned(),
        ));
    }
    let scale = sanitize_scale_factor(scale_factor);
    let phys_width = ((logical_width as f32) * scale).round().max(1.0) as u32;
    let phys_height = ((logical_height as f32) * scale).round().max(1.0) as u32;
    let mut pixmap = Pixmap::new(phys_width, phys_height)
        .ok_or_else(|| OverlayError::Backend("invalid pixmap dimensions".to_owned()))?;
    let pad = 10.0_f32.min((logical_width.min(logical_height) as f32) * 0.15);
    let layout = IslandLayout {
        x: pad,
        y: pad,
        width: (logical_width as f32 - pad * 2.0).max(16.0),
        height: (logical_height as f32 - pad * 2.0).max(16.0),
    };
    render_dynamic_island_with_transform(
        &mut pixmap,
        layout,
        state,
        theme,
        Transform::from_scale(scale, scale),
    )?;
    Ok(crate::scene_renderer::RenderedFrame::from_pixmap(pixmap))
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::ThemePreset;

    use super::*;

    #[test]
    fn renders_all_five_liquid_glass_presets_with_distinct_colors() {
        let state = DynamicIslandState::default();
        let mut frame_signatures = Vec::new();
        for preset in ThemeSpec::builtin_presets() {
            let frame = render_dynamic_island_frame(420, 84, &state, &preset)
                .expect("island render succeeds");
            assert!(
                frame.non_transparent_pixel_count() > 2_000,
                "preset {:?} should draw visible pill pixels",
                preset.preset
            );
            frame_signatures.push(frame.rgba_premul);
        }
        // ClearLiquid (light) and ObsidianGlass (dark) must produce distinct raster outputs.
        assert_ne!(frame_signatures[0], frame_signatures[1]);
        assert_ne!(frame_signatures[1], frame_signatures[2]);
    }

    #[test]
    fn waveform_amplitude_changes_rendered_pixels() {
        let theme = ThemeSpec::from_preset(ThemePreset::Aurora);
        let quiet = DynamicIslandState {
            waveform_bars: vec![10, 10, 10, 10, 10, 10, 10, 10],
            voice_active: true,
            ..DynamicIslandState::default()
        };
        let loud = DynamicIslandState {
            waveform_bars: vec![95, 88, 100, 92, 98, 86, 94, 90],
            voice_active: true,
            ..DynamicIslandState::default()
        };

        let quiet_frame = render_dynamic_island_frame(420, 84, &quiet, &theme).expect("quiet");
        let loud_frame = render_dynamic_island_frame(420, 84, &loud, &theme).expect("loud");
        assert_ne!(quiet_frame.rgba_premul, loud_frame.rgba_premul);
    }

    #[test]
    fn renders_dynamic_island_without_panicking_across_hidpi_scale_factors() {
        let state = DynamicIslandState::default();
        let theme = ThemeSpec::from_preset(ThemePreset::ObsidianGlass);

        for (scale, expected_w, expected_h) in
            [(1.0_f32, 420, 84), (1.5_f32, 630, 126), (2.0_f32, 840, 168)]
        {
            let frame = render_dynamic_island_frame_hidpi(420, 84, scale, &state, &theme)
                .expect("HiDPI island render succeeds");
            assert_eq!(frame.width, expected_w);
            assert_eq!(frame.height, expected_h);
            assert_eq!(
                frame.rgba_premul.len(),
                (expected_w as usize) * (expected_h as usize) * 4
            );
            assert!(
                frame.non_transparent_pixel_count() > 2_000,
                "HiDPI scale {scale} should draw visible pill pixels"
            );
        }
    }

    #[test]
    fn sync_coordinator_synchronizes_geometry_theme_and_scene_without_double_draw() {
        let mut coord = IslandSyncCoordinator::new(
            1920,
            1080,
            1.5,
            ThemeSpec::from_preset(ThemePreset::ObsidianGlass),
        )
        .expect("coordinator init");

        let snap = coord
            .apply_theme(ThemeSpec::from_preset(ThemePreset::Aurora))
            .expect("apply Aurora theme");
        assert_eq!(snap.theme.preset, ThemePreset::Aurora);
        assert_eq!(snap.revision, 2);
        assert!((snap.scale_factor - 1.5).abs() < f32::EPSILON);
        assert!((snap.physical_layout.width - snap.logical_layout.width * 1.5).abs() < 0.01);
        assert!(snap.avoid_overlap_rect.width >= snap.logical_layout.to_rect().width);

        // When Tauri window owns the pill, native HudScene suppresses duplicate island draw
        // while syncing the shared ThemeSpec.
        let mut scene = HudScene::new(vec![]);
        coord.sync_scene(&mut scene).expect("sync scene");
        assert_eq!(scene.theme.preset, ThemePreset::Aurora);
        assert!(scene.dynamic_island.is_none());

        // Falling back to native overlay restores island rendering onto HudScene.
        coord.set_tauri_window_active(false);
        coord.sync_scene(&mut scene).expect("sync scene fallback");
        assert!(scene.dynamic_island.is_some());
    }

    #[test]
    fn sanitizes_invalid_hidpi_scales_and_renders_16_bar_live_waveform() {
        assert!((sanitize_scale_factor(f32::NAN) - 1.0).abs() < f32::EPSILON);
        assert!((sanitize_scale_factor(f32::INFINITY) - 1.0).abs() < f32::EPSILON);
        assert!((sanitize_scale_factor(-2.0) - 1.0).abs() < f32::EPSILON);
        assert!((sanitize_scale_factor(0.1) - 0.5).abs() < f32::EPSILON);
        assert!((sanitize_scale_factor(8.0) - 4.0).abs() < f32::EPSILON);

        let theme = ThemeSpec::from_preset(ThemePreset::Midnight);
        let state_16_quiet = DynamicIslandState {
            waveform_bars: vec![12; 16],
            voice_active: true,
            status_text: "Listening...".to_owned(),
            ..DynamicIslandState::default()
        };
        let state_16_active = DynamicIslandState {
            waveform_bars: vec![
                22, 48, 76, 94, 82, 60, 91, 70, 54, 88, 96, 64, 42, 78, 52, 26,
            ],
            voice_active: true,
            status_text: "Heard: scroll down".to_owned(),
            ..DynamicIslandState::default()
        };

        let quiet = render_dynamic_island_frame_hidpi(520, 92, 1.25, &state_16_quiet, &theme)
            .expect("16-bar quiet HiDPI 1.25x render");
        let active = render_dynamic_island_frame_hidpi(520, 92, 1.25, &state_16_active, &theme)
            .expect("16-bar active HiDPI 1.25x render");
        assert_eq!(quiet.width, 650);
        assert_eq!(quiet.height, 115);
        assert_ne!(quiet.rgba_premul, active.rgba_premul);

        // Coordinator rejects malformed themes without corrupting active revision or preset.
        let mut coord = IslandSyncCoordinator::new(2560, 1440, 2.0, theme).expect("init coord");
        let before_rev = coord.revision();
        let mut invalid_theme = ThemeSpec::from_preset(ThemePreset::Solar);
        invalid_theme.surface_hex = "invalid".to_owned();
        assert_eq!(
            coord.apply_theme(invalid_theme),
            Err(OverlayError::InvalidThemeSpec)
        );
        assert_eq!(coord.revision(), before_rev);
        let updated = coord.apply_island_state(state_16_active);
        assert_eq!(updated.revision, before_rev + 1);
        assert_eq!(updated.island_state.waveform_bars.len(), 16);
    }
}
