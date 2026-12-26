//! Real 3-OS native transparent click-through overlay surfaces (`Wayland wlr-layer-shell`,
//! `X11 ARGB32 + XShape`, `macOS NSPanel`, `Windows UpdateLayeredWindow + WDA_EXCLUDEFROMCAPTURE`)
//! with automatic graceful fallback to [`SoftwareOverlayBackend`] when headless.

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "linux")]
pub mod wayland;
#[cfg(target_os = "windows")]
pub mod win32;
#[cfg(target_os = "linux")]
pub mod x11;

use symbiosis_protocol::Rect;

use crate::hit_test::{DismissPill, dismiss_pills_for_scene};
use crate::island_renderer::IslandLayout;
use crate::{HudScene, OverlayBackend, OverlayError, SoftwareOverlayBackend};

/// Win32 `WDA_EXCLUDEFROMCAPTURE` display affinity constant (`0x0000_0011`), mirrored here
/// so readback verification logic is tested uniformly on all 3 operating systems.
pub const WDA_EXCLUDE_FROM_CAPTURE_FLAG: u32 = 0x0000_0011;

/// Configuration for creating a native transparent click-through overlay surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeOverlayConfig {
    pub viewport_width: u32,
    pub viewport_height: u32,
    /// When `true`, requests OS capture stealth (`WDA_EXCLUDEFROMCAPTURE` / `NSWindowSharingNone`).
    pub exclude_from_capture: bool,
    /// Wayland layer-shell namespace / X11 window class identifier.
    pub namespace: String,
    /// When `true`, [`create_native_overlay_backend`] falls back to [`SoftwareOverlayBackend`]
    /// if no GUI display server is available (e.g. headless CI/SSH sessions).
    pub allow_software_fallback: bool,
}

impl Default for NativeOverlayConfig {
    fn default() -> Self {
        Self {
            viewport_width: 1920,
            viewport_height: 1080,
            exclude_from_capture: false,
            namespace: "symbiosis-hud".to_owned(),
            allow_software_fallback: true,
        }
    }
}

/// Result of verifying OS capture-exclusion affinity (`SetWindowDisplayAffinity` +
/// `GetWindowDisplayAffinity` readback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StealthAffinityVerification {
    /// Capture exclusion was not requested for this surface.
    NotRequested,
    /// OS confirmed capture exclusion via readback verification.
    VerifiedExcluded { observed_affinity: u32 },
    /// Virtual adapter, RDP, or OS driver did not enforce capture exclusion; caller MUST
    /// auto-hide the overlay during screen capture to preserve stealth/anti-spoofing invariants.
    UnverifiedMustAutoHide {
        observed_affinity: Option<u32>,
        reason: String,
    },
}

impl StealthAffinityVerification {
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::VerifiedExcluded { .. })
    }

    pub fn requires_auto_hide_fallback(&self) -> bool {
        matches!(self, Self::UnverifiedMustAutoHide { .. })
    }
}

/// Evaluates capture-exclusion readback verification.
///
/// Even when `SetWindowDisplayAffinity` reports success, virtual display adapters and some
/// compositor/RDP environments leave the readback value at `0` (`WDA_NONE`). Checking
/// `GetWindowDisplayAffinity` detects that mismatch and triggers the auto-hide fallback.
pub fn verify_capture_affinity(
    requested_exclude: bool,
    set_succeeded: bool,
    readback_affinity: Option<u32>,
    expected_flag: u32,
) -> StealthAffinityVerification {
    if !requested_exclude {
        return StealthAffinityVerification::NotRequested;
    }
    if !set_succeeded {
        return StealthAffinityVerification::UnverifiedMustAutoHide {
            observed_affinity: readback_affinity,
            reason: "SetWindowDisplayAffinity failed; enabling auto-hide fallback".to_owned(),
        };
    }
    match readback_affinity {
        Some(observed) if (observed & expected_flag) == expected_flag => {
            StealthAffinityVerification::VerifiedExcluded {
                observed_affinity: observed,
            }
        }
        other => StealthAffinityVerification::UnverifiedMustAutoHide {
            observed_affinity: other,
            reason: format!(
                "GetWindowDisplayAffinity readback ({other:?}) did not confirm flag 0x{expected_flag:08x}; enabling auto-hide fallback"
            ),
        },
    }
}

/// Converts premultiplied RGBA8 pixels (`tiny-skia` native format) into premultiplied BGRA8
/// (little-endian `ARGB8888` for Wayland `wl_shm`, X11 32-bit `ZPixmap`, and Win32
/// `UpdateLayeredWindow` DIB sections).
pub fn rgba_premul_to_bgra_premul(rgba: &[u8]) -> Vec<u8> {
    let mut out = vec![0_u8; rgba.len()];
    rgba_premul_to_bgra_premul_into(rgba, &mut out);
    out
}

/// Writes premultiplied BGRA8 pixels converted from `rgba` into `dst`.
///
/// Extra trailing bytes (if `rgba.len()` is not a multiple of 4) are ignored safely.
pub fn rgba_premul_to_bgra_premul_into(rgba: &[u8], dst: &mut [u8]) {
    let pairs = rgba.chunks_exact(4).zip(dst.chunks_exact_mut(4));
    for (src_px, dst_px) in pairs {
        // Premultiplied channels: swap R and B, preserve G and A verbatim.
        dst_px[0] = src_px[2];
        dst_px[1] = src_px[1];
        dst_px[2] = src_px[0];
        dst_px[3] = src_px[3];
    }
}

/// Computes the minimal OS input-mask hit rectangles for `scene`.
///
/// Click-through invariant:
/// - When `scene.click_through` is `true` (default), ONLY the Floating Dynamic Island pill
///   and active `×` dismiss pills (auto-derived from `AnswerCard` plus any explicit hover
///   dismiss pills) are exposed in the OS input region.
/// - All spatial ink (`Box`, `Circle`, `Arrow`, `Badge`, `Beacon`, `AnswerCard` body) and
///   empty screen space remain 100% outside the input region so pointer events pass through
///   directly to underlying desktop applications.
/// - When there is no Dynamic Island and no dismiss pills, returns an empty `Vec` (empty
///   `wl_region` / empty `XShape` input mask = total click-through).
#[allow(clippy::cast_possible_truncation)]
pub fn interactive_input_rects(
    scene: &HudScene,
    viewport_width: u32,
    viewport_height: u32,
    explicit_hover_pills: &[DismissPill],
) -> Vec<Rect> {
    if !scene.click_through {
        return vec![Rect {
            x: 0,
            y: 0,
            width: viewport_width,
            height: viewport_height,
        }];
    }

    let mut rects = Vec::new();

    if scene.dynamic_island.is_some() {
        let layout = IslandLayout::top_centered(viewport_width);
        let island_rect = Rect {
            x: layout.x.floor() as i32,
            y: layout.y.floor() as i32,
            width: u32::try_from((layout.width.ceil() as i32).max(0)).unwrap_or(0),
            height: u32::try_from((layout.height.ceil() as i32).max(0)).unwrap_or(0),
        };
        if let Some(clamped) = clamp_rect_to_viewport(island_rect, viewport_width, viewport_height)
        {
            rects.push(clamped);
        }
    }

    for pill in dismiss_pills_for_scene(scene)
        .into_iter()
        .chain(explicit_hover_pills.iter().copied())
    {
        if let Some(clamped) = clamp_rect_to_viewport(pill.bounds, viewport_width, viewport_height)
            && !rects.contains(&clamped)
        {
            rects.push(clamped);
        }
    }

    rects
}

fn clamp_rect_to_viewport(rect: Rect, viewport_width: u32, viewport_height: u32) -> Option<Rect> {
    let vp_w = i32::try_from(viewport_width).unwrap_or(i32::MAX);
    let vp_h = i32::try_from(viewport_height).unwrap_or(i32::MAX);
    let x0 = rect.x.clamp(0, vp_w);
    let y0 = rect.y.clamp(0, vp_h);
    let x1 = rect
        .x
        .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX))
        .clamp(0, vp_w);
    let y1 = rect
        .y
        .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX))
        .clamp(0, vp_h);

    let width = u32::try_from(x1.saturating_sub(x0)).ok()?;
    let height = u32::try_from(y1.saturating_sub(y0)).ok()?;
    if width == 0 || height == 0 {
        return None;
    }
    Some(Rect {
        x: x0,
        y: y0,
        width,
        height,
    })
}

/// Attempts to create the host OS's native transparent click-through overlay backend without
/// falling back to software rasterization.
pub fn try_create_native_overlay_backend(
    config: &NativeOverlayConfig,
) -> Result<Box<dyn OverlayBackend>, OverlayError> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            match wayland::WaylandOverlayBackend::connect(config) {
                Ok(backend) => return Ok(Box::new(backend)),
                Err(wl_err) => {
                    if std::env::var_os("DISPLAY").is_some()
                        && let Ok(x11_backend) = x11::X11OverlayBackend::connect(config)
                    {
                        return Ok(Box::new(x11_backend));
                    }
                    return Err(wl_err);
                }
            }
        }
        if std::env::var_os("DISPLAY").is_some() {
            let x11_backend = x11::X11OverlayBackend::connect(config)?;
            return Ok(Box::new(x11_backend));
        }
        Err(OverlayError::Backend(
            "no Linux display server detected (neither WAYLAND_DISPLAY nor DISPLAY is set)"
                .to_owned(),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let backend = macos::MacOsOverlayBackend::new(config)?;
        Ok(Box::new(backend))
    }

    #[cfg(target_os = "windows")]
    {
        let backend = win32::Win32OverlayBackend::new(config)?;
        Ok(Box::new(backend))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = config;
        Err(OverlayError::Backend(
            "native overlay surface unsupported on this target OS".to_owned(),
        ))
    }
}

/// Backend returned by [`create_native_overlay_backend`] when `allow_software_fallback == false`
/// and native overlay initialization failed, ensuring callers receive an explicit error rather than
/// silent software fallback.
struct UnavailableNativeOverlayBackend {
    reason: String,
}

impl OverlayBackend for UnavailableNativeOverlayBackend {
    fn backend_name(&self) -> &'static str {
        "native-unavailable"
    }

    fn present(&mut self, _scene: &HudScene) -> Result<(), OverlayError> {
        Err(OverlayError::Backend(self.reason.clone()))
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        Err(OverlayError::Backend(self.reason.clone()))
    }
}

/// Fallible factory honoring `config.allow_software_fallback`: returns `Err` when native
/// overlay initialization fails and `allow_software_fallback == false`, or falls back to
/// [`SoftwareOverlayBackend`] when `allow_software_fallback == true`.
pub fn create_overlay_backend(
    config: &NativeOverlayConfig,
) -> Result<Box<dyn OverlayBackend>, OverlayError> {
    match try_create_native_overlay_backend(config) {
        Ok(backend) => Ok(backend),
        Err(err) => {
            if config.allow_software_fallback {
                Ok(Box::new(SoftwareOverlayBackend::new(
                    config.viewport_width,
                    config.viewport_height,
                )))
            } else {
                Err(err)
            }
        }
    }
}

/// Factory returning the host OS's real native transparent click-through overlay backend.
///
/// Honors `config.allow_software_fallback`: falls back to [`SoftwareOverlayBackend`] only when
/// `allow_software_fallback == true`; otherwise returns a fail-closed backend whose `present()`
/// surfaces the underlying native initialization error.
pub fn create_native_overlay_backend(config: &NativeOverlayConfig) -> Box<dyn OverlayBackend> {
    match create_overlay_backend(config) {
        Ok(backend) => backend,
        Err(err) => Box::new(UnavailableNativeOverlayBackend {
            reason: err.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::Point;

    use super::*;
    use crate::{Color, DynamicIslandState, HudPrimitive};

    #[test]
    fn converts_premultiplied_rgba_to_bgra_preserving_alpha_and_green() {
        // Two premultiplied pixels:
        // Pixel 0: R=120, G=60, B=240, A=255 -> BGRA: [240, 60, 120, 255]
        // Pixel 1: R=50, G=100, B=10, A=128  -> BGRA: [10, 100, 50, 128]
        let rgba = [120_u8, 60, 240, 255, 50, 100, 10, 128];
        let bgra = rgba_premul_to_bgra_premul(&rgba);
        assert_eq!(bgra, vec![240, 60, 120, 255, 10, 100, 50, 128]);

        // Round-trip swap restores exact RGBA bytes.
        let round_trip = rgba_premul_to_bgra_premul(&bgra);
        assert_eq!(round_trip, rgba);
    }

    #[test]
    fn input_region_excludes_spatial_ink_and_exposes_only_island_and_dismiss_pills() {
        let box_prim = HudPrimitive::Box {
            bounds: Rect {
                x: 80,
                y: 200,
                width: 300,
                height: 150,
            },
            stroke: Color {
                r: 52,
                g: 211,
                b: 153,
                a: 255,
            },
            stroke_width: 3,
        };
        let card_prim = HudPrimitive::AnswerCard {
            bounds: Rect {
                x: 420,
                y: 300,
                width: 240,
                height: 120,
            },
            title: "Guide".to_owned(),
            body: "Click through body".to_owned(),
        };

        // Pure spatial ink with no Dynamic Island and no AnswerCard -> completely empty input mask!
        let ink_only = HudScene::new(vec![box_prim.clone()]).with_dynamic_island(None);
        assert_eq!(
            interactive_input_rects(&ink_only, 1280, 720, &[]),
            Vec::<Rect>::new()
        );

        // Dynamic Island + AnswerCard + explicit hover dismiss pill -> ONLY those 3 rects!
        let hover_pill = DismissPill {
            primitive_index: 0,
            bounds: Rect {
                x: 364,
                y: 186,
                width: 20,
                height: 20,
            },
        };
        let scene = HudScene::new(vec![box_prim, card_prim])
            .with_dynamic_island(Some(DynamicIslandState::default()));
        let rects = interactive_input_rects(&scene, 1280, 720, &[hover_pill]);
        assert_eq!(rects.len(), 3);
        // First rect is the top-centered Dynamic Island pill (height 52, y = 16).
        assert_eq!(rects[0].y, 16);
        assert_eq!(rects[0].height, 52);
        // Second rect is AnswerCard's top-right `×` dismiss pill (20x20).
        assert_eq!(
            rects[1],
            Rect {
                x: 632,
                y: 308,
                width: 20,
                height: 20,
            }
        );
        // Third rect is the explicit hover `×` dismiss pill.
        assert_eq!(rects[2], hover_pill.bounds);
    }

    #[test]
    fn stealth_affinity_readback_detects_virtual_adapter_mismatch_and_triggers_auto_hide() {
        assert_eq!(
            verify_capture_affinity(false, true, Some(0), WDA_EXCLUDE_FROM_CAPTURE_FLAG),
            StealthAffinityVerification::NotRequested
        );

        let verified = verify_capture_affinity(
            true,
            true,
            Some(WDA_EXCLUDE_FROM_CAPTURE_FLAG),
            WDA_EXCLUDE_FROM_CAPTURE_FLAG,
        );
        assert!(verified.is_verified());
        assert!(!verified.requires_auto_hide_fallback());

        // Virtual adapter where SetWindowDisplayAffinity returns Ok but readback is 0 (WDA_NONE).
        let unverified =
            verify_capture_affinity(true, true, Some(0), WDA_EXCLUDE_FROM_CAPTURE_FLAG);
        assert!(!unverified.is_verified());
        assert!(unverified.requires_auto_hide_fallback());

        // SetWindowDisplayAffinity returned error.
        let failed_set = verify_capture_affinity(true, false, None, WDA_EXCLUDE_FROM_CAPTURE_FLAG);
        assert!(failed_set.requires_auto_hide_fallback());
    }

    #[test]
    fn factory_gracefully_returns_working_overlay_backend_even_when_headless() {
        let mut backend = create_native_overlay_backend(&NativeOverlayConfig {
            viewport_width: 640,
            viewport_height: 360,
            exclude_from_capture: false,
            namespace: "symbiosis-test".to_owned(),
            allow_software_fallback: true,
        });
        let scene = HudScene::new(vec![HudPrimitive::Beacon {
            center: Point { x: 200, y: 180 },
            radius: 16,
            pulse_phase_ms: 100,
        }]);
        assert!(backend.present(&scene).is_ok());
        assert!(backend.clear().is_ok());
    }

    #[test]
    fn honors_allow_software_fallback_false_when_native_unavailable() {
        let cfg = NativeOverlayConfig {
            viewport_width: 640,
            viewport_height: 360,
            exclude_from_capture: false,
            namespace: "symbiosis-test-nofallback".to_owned(),
            allow_software_fallback: false,
        };
        if try_create_native_overlay_backend(&cfg).is_err() {
            assert!(create_overlay_backend(&cfg).is_err());
            let mut backend = create_native_overlay_backend(&cfg);
            let scene = HudScene::new(vec![HudPrimitive::Beacon {
                center: Point { x: 100, y: 100 },
                radius: 12,
                pulse_phase_ms: 50,
            }]);
            assert!(backend.present(&scene).is_err());
        }
    }
}
