//! Native Liquid Glass warning-pill presenter for the privilege-separated `symbiosis-approval`
//! process, powered by pure-Rust `tiny-skia` premultiplied RGBA8 rendering.
//!
//! Security & visual invariants:
//! - Renders an unmistakable amber/crimson (`#F59E0B` / `#EF4444`) high-contrast security frame
//!   over a dark obsidian-amber frosted glass card so it can never be mistaken for an agent HUD.
//! - Visualizes the action target summary, live `350 ms` anti-clickjacking arming progress bar,
//!   mandatory scroll-to-bottom indicator, and physical-press / `F8` hardware 2FA prompt.
//! - Enforces OS capture-exclusion metadata (`WDA_EXCLUDEFROMCAPTURE` on Windows,
//!   `NSWindowSharingNone` on macOS, isolated surface on Linux) before rendering or signing.

use serde::{Deserialize, Serialize};
use symbiosis_policy::sanitize_for_human_display;
use symbiosis_protocol::{ApprovalChallenge, MIN_APPROVAL_DWELL_MS, Rect};
use thiserror::Error;
use tiny_skia::{
    Color as SkColor, FillRule, GradientStop, LineCap, LinearGradient, Paint, Path, PathBuilder,
    Pixmap, Point as SkPoint, Rect as SkRect, SpreadMode, Stroke, Transform,
};

use crate::ApprovalPillMachine;
use crate::ipc::ApprovalVisualStyle;

/// Platform capture-exclusion metadata enforced by the isolated confirmation pill window.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCaptureExclusion {
    /// Windows `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` + readback check.
    pub wda_exclude_from_capture: bool,
    /// macOS `-[NSWindow setSharingType:NSWindowSharingNone]`.
    pub ns_window_sharing_none: bool,
    /// Linux Wayland/X11 isolated confirmation process surface exclusion.
    pub compositor_isolated_surface: bool,
    /// Confirmed readback or verified window-level flag enforcement.
    pub readback_verified: bool,
}

/// Windows `GetWindowDisplayAffinity` value for `WDA_EXCLUDEFROMCAPTURE`.
pub const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

/// macOS `NSWindowSharingType` value for `NSWindowSharingNone`.
pub const NS_WINDOW_SHARING_NONE: u64 = 0;

impl ApprovalCaptureExclusion {
    /// Returns the host platform's capture-exclusion capability descriptor with
    /// `readback_verified: false`.
    ///
    /// Security invariant (CRIT-02): `readback_verified` is NEVER hardcoded to `true` from
    /// compile-time `cfg!` flags; it becomes `true` ONLY after a real native OS window handle
    /// passes OS readback verification via [`Self::from_verified_window_readback`],
    /// [`Self::verify_windows_affinity_readback`], [`Self::verify_macos_sharing_readback`], or
    /// [`Self::verify_linux_surface_readback`].
    pub fn host_enforced() -> Self {
        Self {
            wda_exclude_from_capture: cfg!(target_os = "windows"),
            ns_window_sharing_none: cfg!(target_os = "macos"),
            compositor_isolated_surface: !cfg!(any(target_os = "windows", target_os = "macos")),
            readback_verified: false,
        }
    }

    /// Constructs capture-exclusion metadata from an actual OS readback verification result on
    /// a live native window handle.
    #[allow(clippy::fn_params_excessive_bools)]
    pub fn from_verified_window_readback(
        wda_exclude_from_capture: bool,
        ns_window_sharing_none: bool,
        compositor_isolated_surface: bool,
        readback_passed: bool,
    ) -> Self {
        let has_mechanism =
            wda_exclude_from_capture || ns_window_sharing_none || compositor_isolated_surface;
        Self {
            wda_exclude_from_capture,
            ns_window_sharing_none,
            compositor_isolated_surface,
            readback_verified: readback_passed && has_mechanism,
        }
    }

    /// Verifies Windows `GetWindowDisplayAffinity` readback equals `WDA_EXCLUDEFROMCAPTURE`.
    pub fn verify_windows_affinity_readback(actual_affinity: u32) -> Self {
        let ok = actual_affinity == WDA_EXCLUDEFROMCAPTURE;
        Self::from_verified_window_readback(ok, false, false, ok)
    }

    /// Verifies macOS `-[NSWindow sharingType]` readback equals `NSWindowSharingNone` (`0`).
    pub fn verify_macos_sharing_readback(actual_sharing_type: u64) -> Self {
        let ok = actual_sharing_type == NS_WINDOW_SHARING_NONE;
        Self::from_verified_window_readback(false, ok, false, ok)
    }

    /// Verifies Linux isolated compositor surface readback confirmation.
    pub fn verify_linux_surface_readback(isolated_surface_confirmed: bool) -> Self {
        Self::from_verified_window_readback(
            false,
            false,
            isolated_surface_confirmed,
            isolated_surface_confirmed,
        )
    }

    /// Offscreen test-harness-only descriptor simulating verified capture-exclusion readback
    /// for deterministic CI tests where no real display server window exists.
    pub fn for_test_harness() -> Self {
        Self::from_verified_window_readback(
            cfg!(target_os = "windows"),
            cfg!(target_os = "macos"),
            !cfg!(any(target_os = "windows", target_os = "macos")),
            true,
        )
    }

    /// Returns an explicitly disabled/unverified descriptor (for negative security tests).
    pub fn unverified() -> Self {
        Self {
            wda_exclude_from_capture: false,
            ns_window_sharing_none: false,
            compositor_isolated_surface: false,
            readback_verified: false,
        }
    }

    /// Returns `true` only when capture exclusion is actively enforced and verified by OS readback.
    pub fn is_enforced(&self) -> bool {
        self.readback_verified
            && (self.wda_exclude_from_capture
                || self.ns_window_sharing_none
                || self.compositor_isolated_surface)
    }
}

impl Default for ApprovalCaptureExclusion {
    fn default() -> Self {
        Self::host_enforced()
    }
}

/// Presenter errors raised when security invariants or rendering parameters are violated.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ApprovalPresenterError {
    #[error("refused to present approval pill: OS capture exclusion is not enforced or verified")]
    CaptureExclusionUnenforced,
    #[error("invalid approval pill card dimensions ({width}x{height})")]
    InvalidDimensions { width: u32, height: u32 },
    #[error("approval pill rasterization failed: {0}")]
    RenderFailed(String),
}

/// Live UI view-model passed to an [`ApprovalPresenter`] for each state transition.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalPillViewModel {
    pub action_id: String,
    pub target_window_id: String,
    pub summary: String,
    pub dwell_elapsed_ms: u64,
    pub dwell_required_ms: u64,
    /// Normalized arming progress in `[0.0, 1.0]` across the mandatory `350 ms` dwell.
    pub arming_progress: f32,
    pub is_armed: bool,
    pub requires_scroll: bool,
    pub scrolled_to_end: bool,
    pub require_f8_2fa: bool,
    pub f8_2fa_verified: bool,
    pub confirm_unlocked: bool,
    pub capture_exclusion: ApprovalCaptureExclusion,
    pub blocked_attempts: Vec<String>,
}

impl ApprovalPillViewModel {
    /// Derives the view-model from the authoritative [`ApprovalPillMachine`] at `now_ms`.
    pub fn from_machine(
        challenge: &ApprovalChallenge,
        machine: &ApprovalPillMachine,
        now_ms: u64,
        capture_exclusion: ApprovalCaptureExclusion,
        blocked_attempts: Vec<String>,
    ) -> Self {
        let elapsed = now_ms.saturating_sub(machine.shown_at_ms());
        let is_armed = machine.is_armed(now_ms);
        let requires_scroll = machine.requires_scroll();
        let scrolled_to_end = machine.scrolled_to_end();
        let f8_2fa_verified = machine.f8_2fa_verified();
        let confirm_unlocked =
            is_armed && scrolled_to_end && (!challenge.require_f8_2fa || f8_2fa_verified);

        let sanitized = sanitize_for_human_display(&challenge.summary);

        Self {
            action_id: challenge.action_id.clone(),
            target_window_id: challenge.target_window_id.clone(),
            summary: sanitized.escaped_display,
            dwell_elapsed_ms: elapsed,
            dwell_required_ms: MIN_APPROVAL_DWELL_MS,
            arming_progress: machine.arming_progress(now_ms),
            is_armed,
            requires_scroll,
            scrolled_to_end,
            require_f8_2fa: challenge.require_f8_2fa,
            f8_2fa_verified,
            confirm_unlocked,
            capture_exclusion,
            blocked_attempts,
        }
    }
}

/// Premultiplied RGBA8 rendered Liquid Glass warning-pill card produced by an [`ApprovalPresenter`].
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRenderedCard {
    pub width: u32,
    pub height: u32,
    pub rgba_premul: Vec<u8>,
    pub capture_exclusion: ApprovalCaptureExclusion,
    pub view_model: ApprovalPillViewModel,
}

impl ApprovalRenderedCard {
    pub fn pixel_at(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        Some([
            self.rgba_premul[idx],
            self.rgba_premul[idx + 1],
            self.rgba_premul[idx + 2],
            self.rgba_premul[idx + 3],
        ])
    }

    pub fn non_transparent_pixel_count(&self) -> usize {
        self.rgba_premul
            .chunks_exact(4)
            .filter(|px| px[3] > 0)
            .count()
    }

    pub fn region_has_ink(&self, rect: Rect, min_alpha: u8) -> bool {
        let x0 = u32::try_from(rect.x.max(0)).unwrap_or(0).min(self.width);
        let y0 = u32::try_from(rect.y.max(0)).unwrap_or(0).min(self.height);
        let x1 = x0.saturating_add(rect.width).min(self.width);
        let y1 = y0.saturating_add(rect.height).min(self.height);
        for y in y0..y1 {
            for x in x0..x1 {
                if let Some(px) = self.pixel_at(x, y)
                    && px[3] >= min_alpha
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Abstraction for presenting the isolated confirmation pill (native Liquid Glass `tiny-skia`
/// card renderer or OS-bound isolated window).
pub trait ApprovalPresenter: Send + Sync {
    fn presenter_name(&self) -> &'static str;
    fn capture_exclusion(&self) -> ApprovalCaptureExclusion;
    fn present_pill(
        &mut self,
        view: &ApprovalPillViewModel,
        style: &ApprovalVisualStyle,
    ) -> Result<ApprovalRenderedCard, ApprovalPresenterError>;
    fn dismiss(&mut self);
}

/// Pure-Rust `tiny-skia` Liquid Glass warning-pill presenter wired into `symbiosis-approval`.
#[derive(Debug)]
pub struct LiquidGlassApprovalPresenter {
    card_width: u32,
    card_height: u32,
    capture_exclusion: ApprovalCaptureExclusion,
    rendered_frames: usize,
    last_card: Option<ApprovalRenderedCard>,
    dismissed: bool,
}

impl LiquidGlassApprovalPresenter {
    pub fn new(card_width: u32, card_height: u32) -> Self {
        Self {
            card_width: card_width.max(320),
            card_height: card_height.max(180),
            capture_exclusion: ApprovalCaptureExclusion::host_enforced(),
            rendered_frames: 0,
            last_card: None,
            dismissed: false,
        }
    }

    /// Creates an offscreen test-harness presenter with simulated readback verification.
    pub fn for_test_harness() -> Self {
        Self::new(480, 240).with_capture_exclusion(ApprovalCaptureExclusion::for_test_harness())
    }

    #[must_use]
    pub fn with_capture_exclusion(mut self, exclusion: ApprovalCaptureExclusion) -> Self {
        self.capture_exclusion = exclusion;
        self
    }

    pub fn rendered_frames(&self) -> usize {
        self.rendered_frames
    }

    pub fn last_card(&self) -> Option<&ApprovalRenderedCard> {
        self.last_card.as_ref()
    }

    pub fn is_dismissed(&self) -> bool {
        self.dismissed
    }
}

impl Default for LiquidGlassApprovalPresenter {
    fn default() -> Self {
        Self::new(480, 240)
    }
}

impl ApprovalPresenter for LiquidGlassApprovalPresenter {
    fn presenter_name(&self) -> &'static str {
        "tiny-skia-liquid-glass-approval-pill"
    }

    fn capture_exclusion(&self) -> ApprovalCaptureExclusion {
        self.capture_exclusion.clone()
    }

    fn present_pill(
        &mut self,
        view: &ApprovalPillViewModel,
        style: &ApprovalVisualStyle,
    ) -> Result<ApprovalRenderedCard, ApprovalPresenterError> {
        if !self.capture_exclusion.is_enforced() || !view.capture_exclusion.is_enforced() {
            return Err(ApprovalPresenterError::CaptureExclusionUnenforced);
        }
        let card = render_approval_pill_card(view, style, self.card_width, self.card_height)?;
        self.rendered_frames = self.rendered_frames.saturating_add(1);
        self.dismissed = false;
        self.last_card = Some(card.clone());
        Ok(card)
    }

    fn dismiss(&mut self) {
        self.dismissed = true;
    }
}

/// Renders a standalone Liquid Glass security confirmation pill card into premultiplied RGBA8.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub fn render_approval_pill_card(
    view: &ApprovalPillViewModel,
    style: &ApprovalVisualStyle,
    width: u32,
    height: u32,
) -> Result<ApprovalRenderedCard, ApprovalPresenterError> {
    if !style.capture_excluded || !view.capture_exclusion.is_enforced() {
        return Err(ApprovalPresenterError::CaptureExclusionUnenforced);
    }
    if width < 280 || height < 160 {
        return Err(ApprovalPresenterError::InvalidDimensions { width, height });
    }

    let mut pixmap = Pixmap::new(width, height)
        .ok_or(ApprovalPresenterError::InvalidDimensions { width, height })?;

    let amber = parse_hex(&style.border_hex, 255).unwrap_or((245, 158, 11, 255));
    let crimson = parse_hex(&style.accent_warning_hex, 255).unwrap_or((239, 68, 68, 255));
    let surface = parse_hex(&style.surface_hex, 232).unwrap_or((28, 18, 8, 232));

    let pad = 12.0_f32;
    let card_x = pad;
    let card_y = pad;
    let card_w = (width as f32) - pad * 2.0;
    let card_h = (height as f32) - pad * 2.0;
    let radius = 20.0_f32;

    // 1. Distinct outer crimson/amber warning glow (unmistakable security framing).
    for step in (1..=3).rev() {
        let expand = (step as f32) * 3.0;
        let alpha = u8::try_from(44 / step).unwrap_or(14);
        if let Some(glow) = build_rounded_rect(
            card_x - expand,
            card_y - expand,
            card_w + expand * 2.0,
            card_h + expand * 2.0,
            radius + expand,
        ) {
            let mut paint = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            paint.set_color(SkColor::from_rgba8(crimson.0, crimson.1, crimson.2, alpha));
            pixmap.fill_path(
                &glow,
                &paint,
                FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
    }

    // 2. Frosted obsidian-amber Liquid Glass body with top-to-bottom specular gradient.
    let card_path =
        build_rounded_rect(card_x, card_y, card_w, card_h, radius).ok_or_else(|| {
            ApprovalPresenterError::RenderFailed("failed to construct card path".to_owned())
        })?;

    let mut body_paint = Paint {
        anti_alias: true,
        ..Paint::default()
    };
    let top_col = SkColor::from_rgba8(
        surface.0.saturating_add(24),
        surface.1.saturating_add(16),
        surface.2.saturating_add(10),
        236,
    );
    let bottom_col = SkColor::from_rgba8(surface.0, surface.1, surface.2, 244);
    if let Some(grad) = LinearGradient::new(
        SkPoint::from_xy(card_x, card_y),
        SkPoint::from_xy(card_x, card_y + card_h),
        vec![
            GradientStop::new(0.0, top_col),
            GradientStop::new(1.0, bottom_col),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        body_paint.shader = grad;
    } else {
        body_paint.set_color(bottom_col);
    }
    pixmap.fill_path(
        &card_path,
        &body_paint,
        FillRule::Winding,
        Transform::identity(),
        None,
    );

    // 3. Dual-tone amber/crimson security frame border.
    let mut border_paint = Paint {
        anti_alias: true,
        ..Paint::default()
    };
    if let Some(frame_grad) = LinearGradient::new(
        SkPoint::from_xy(card_x, card_y),
        SkPoint::from_xy(card_x + card_w, card_y + card_h),
        vec![
            GradientStop::new(0.0, SkColor::from_rgba8(amber.0, amber.1, amber.2, 245)),
            GradientStop::new(
                1.0,
                SkColor::from_rgba8(crimson.0, crimson.1, crimson.2, 245),
            ),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    ) {
        border_paint.shader = frame_grad;
    } else {
        border_paint.set_color(SkColor::from_rgba8(amber.0, amber.1, amber.2, 245));
    }
    pixmap.stroke_path(
        &card_path,
        &border_paint,
        &Stroke {
            width: 2.5,
            ..Stroke::default()
        },
        Transform::identity(),
        None,
    );

    // 4. Header warning shield icon + capture-exclusion badge + target window bar.
    let header_y = card_y + 18.0;
    if let Some(shield) = build_rounded_rect(card_x + 18.0, header_y, 26.0, 26.0, 8.0) {
        let mut sp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        sp.set_color(SkColor::from_rgba8(crimson.0, crimson.1, crimson.2, 215));
        pixmap.fill_path(&shield, &sp, FillRule::Winding, Transform::identity(), None);
    }
    // Exclamation mark inside warning shield.
    if let Some(excl) = SkRect::from_xywh(card_x + 29.5, header_y + 5.0, 3.0, 10.0) {
        let mut ep = Paint::default();
        ep.set_color(SkColor::from_rgba8(255, 251, 235, 245));
        pixmap.fill_rect(excl, &ep, Transform::identity(), None);
    }
    if let Some(dot) = PathBuilder::from_circle(card_x + 31.0, header_y + 19.5, 1.8) {
        let mut dp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        dp.set_color(SkColor::from_rgba8(255, 251, 235, 245));
        pixmap.fill_path(&dot, &dp, FillRule::Winding, Transform::identity(), None);
    }

    // Header title & target summary bar.
    let target_w = ((view.target_window_id.len() as f32) * 5.0).clamp(48.0, card_w - 180.0);
    if let Some(title_bar) = SkRect::from_xywh(card_x + 54.0, header_y + 4.0, target_w, 6.0) {
        let mut tp = Paint::default();
        tp.set_color(SkColor::from_rgba8(254, 243, 199, 235));
        pixmap.fill_rect(title_bar, &tp, Transform::identity(), None);
    }
    if let Some(sub_bar) = SkRect::from_xywh(
        card_x + 54.0,
        header_y + 15.0,
        (target_w * 0.7).max(40.0),
        4.0,
    ) {
        let mut sp = Paint::default();
        sp.set_color(SkColor::from_rgba8(amber.0, amber.1, amber.2, 200));
        pixmap.fill_rect(sub_bar, &sp, Transform::identity(), None);
    }

    // Top-right Capture-Excluded Shield Pill (WDA_EXCLUDEFROMCAPTURE / NSWindowSharingNone).
    let stealth_w = 88.0_f32;
    let stealth_x = card_x + card_w - stealth_w - 18.0;
    if let Some(stealth_pill) = build_rounded_rect(stealth_x, header_y + 2.0, stealth_w, 22.0, 11.0)
    {
        let mut stp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        stp.set_color(SkColor::from_rgba8(amber.0, amber.1, amber.2, 48));
        pixmap.fill_path(
            &stealth_pill,
            &stp,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
        let mut s_dot_p = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        s_dot_p.set_color(SkColor::from_rgba8(52, 211, 153, 240));
        if let Some(dot) = PathBuilder::from_circle(stealth_x + 12.0, header_y + 13.0, 3.5) {
            pixmap.fill_path(
                &dot,
                &s_dot_p,
                FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
        if let Some(lbl) = SkRect::from_xywh(stealth_x + 21.0, header_y + 11.0, 56.0, 4.0) {
            let mut lp = Paint::default();
            lp.set_color(SkColor::from_rgba8(254, 243, 199, 215));
            pixmap.fill_rect(lbl, &lp, Transform::identity(), None);
        }
    }

    // 5. Action Target Summary Well + Scroll-to-Bottom Indicator.
    let well_x = card_x + 18.0;
    let well_y = header_y + 38.0;
    let well_w = card_w - 36.0;
    let well_h = (card_h - 142.0).max(46.0);
    if let Some(well) = build_rounded_rect(well_x, well_y, well_w, well_h, 12.0) {
        let mut wp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        wp.set_color(SkColor::from_rgba8(8, 6, 4, 180));
        pixmap.fill_path(&well, &wp, FillRule::Winding, Transform::identity(), None);
    }

    // Summary ink lines proportional to payload length.
    let lines = (view
        .summary
        .lines()
        .count()
        .max(view.summary.len() / 42 + 1))
    .clamp(1, 3);
    for line in 0..lines {
        let ly = well_y + 12.0 + (line as f32) * 11.0;
        let lw = (well_w - 38.0) * (1.0 - (line as f32) * 0.14);
        if ly + 4.0 < well_y + well_h - 6.0
            && let Some(rect) = SkRect::from_xywh(well_x + 12.0, ly, lw.max(24.0), 4.5)
        {
            let mut lp = Paint::default();
            lp.set_color(SkColor::from_rgba8(244, 244, 245, 210));
            pixmap.fill_rect(rect, &lp, Transform::identity(), None);
        }
    }

    // Scroll-to-bottom track on the right edge of the summary well.
    if view.requires_scroll {
        let track_x = well_x + well_w - 10.0;
        let track_y = well_y + 8.0;
        let track_h = (well_h - 16.0).max(16.0);
        if let Some(track) = SkRect::from_xywh(track_x, track_y, 4.0, track_h) {
            let mut tp = Paint::default();
            tp.set_color(SkColor::from_rgba8(255, 255, 255, 42));
            pixmap.fill_rect(track, &tp, Transform::identity(), None);
        }
        let thumb_h = (track_h * 0.42).max(8.0);
        let thumb_y = if view.scrolled_to_end {
            track_y + track_h - thumb_h
        } else {
            track_y
        };
        let thumb_color = if view.scrolled_to_end {
            SkColor::from_rgba8(52, 211, 153, 245)
        } else {
            SkColor::from_rgba8(amber.0, amber.1, amber.2, 245)
        };
        if let Some(thumb) = build_rounded_rect(track_x, thumb_y, 4.0, thumb_h, 2.0) {
            let mut thp = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            thp.set_color(thumb_color);
            pixmap.fill_path(&thumb, &thp, FillRule::Winding, Transform::identity(), None);
        }
    }

    // 6. Mandatory 350 ms Arming Dwell Progress Bar.
    let bar_x = card_x + 18.0;
    let bar_y = well_y + well_h + 14.0;
    let bar_w = card_w - 36.0;
    let bar_h = 8.0_f32;
    if let Some(track_path) = build_rounded_rect(bar_x, bar_y, bar_w, bar_h, 4.0) {
        let mut trp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        trp.set_color(SkColor::from_rgba8(255, 255, 255, 34));
        pixmap.fill_path(
            &track_path,
            &trp,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }
    let fill_w = (bar_w * view.arming_progress.clamp(0.0, 1.0)).max(0.0);
    if fill_w >= 2.0
        && let Some(fill_path) = build_rounded_rect(bar_x, bar_y, fill_w, bar_h, 4.0)
    {
        let mut fp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        let col = if view.is_armed {
            SkColor::from_rgba8(52, 211, 153, 245)
        } else {
            SkColor::from_rgba8(amber.0, amber.1, amber.2, 245)
        };
        fp.set_color(col);
        pixmap.fill_path(
            &fill_path,
            &fp,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }

    // 7. Footer: F8 2FA Prompt Badge + Physical Press Confirm Button + Esc Deny Pill.
    let footer_y = bar_y + 18.0;
    let footer_h = 30.0_f32;

    // Optional F8 2FA hardware prompt pill on the left.
    if view.require_f8_2fa {
        let f8_w = 104.0_f32;
        if let Some(f8_pill) = build_rounded_rect(bar_x, footer_y, f8_w, footer_h, 15.0) {
            let mut f8_bg = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            if view.f8_2fa_verified {
                f8_bg.set_color(SkColor::from_rgba8(16, 185, 129, 72));
            } else {
                f8_bg.set_color(SkColor::from_rgba8(crimson.0, crimson.1, crimson.2, 72));
            }
            pixmap.fill_path(
                &f8_pill,
                &f8_bg,
                FillRule::Winding,
                Transform::identity(),
                None,
            );

            let mut f8_rim = Paint {
                anti_alias: true,
                ..Paint::default()
            };
            f8_rim.set_color(if view.f8_2fa_verified {
                SkColor::from_rgba8(52, 211, 153, 240)
            } else {
                SkColor::from_rgba8(crimson.0, crimson.1, crimson.2, 240)
            });
            pixmap.stroke_path(
                &f8_pill,
                &f8_rim,
                &Stroke {
                    width: 1.5,
                    line_cap: LineCap::Round,
                    ..Stroke::default()
                },
                Transform::identity(),
                None,
            );
        }
    }

    // Deny (Esc) pill button.
    let deny_w = 88.0_f32;
    let confirm_w = 136.0_f32;
    let confirm_x = card_x + card_w - confirm_w - 18.0;
    let deny_x = confirm_x - deny_w - 10.0;
    if let Some(deny_btn) = build_rounded_rect(deny_x, footer_y, deny_w, footer_h, 15.0) {
        let mut dp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        dp.set_color(SkColor::from_rgba8(255, 255, 255, 28));
        pixmap.fill_path(
            &deny_btn,
            &dp,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }

    // Confirm (Physical Press Only — Enter/Space Disabled) button.
    if let Some(confirm_btn) = build_rounded_rect(confirm_x, footer_y, confirm_w, footer_h, 15.0) {
        let mut cp = Paint {
            anti_alias: true,
            ..Paint::default()
        };
        if view.confirm_unlocked {
            cp.set_color(SkColor::from_rgba8(amber.0, amber.1, amber.2, 240));
        } else {
            cp.set_color(SkColor::from_rgba8(amber.0, amber.1, amber.2, 56));
        }
        pixmap.fill_path(
            &confirm_btn,
            &cp,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }

    Ok(ApprovalRenderedCard {
        width,
        height,
        rgba_premul: pixmap.data().to_vec(),
        capture_exclusion: view.capture_exclusion.clone(),
        view_model: view.clone(),
    })
}

fn parse_hex(hex: &str, alpha: u8) -> Option<(u8, u8, u8, u8)> {
    let raw = hex.strip_prefix('#')?;
    if raw.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&raw[0..2], 16).ok()?;
    let g = u8::from_str_radix(&raw[2..4], 16).ok()?;
    let b = u8::from_str_radix(&raw[4..6], 16).ok()?;
    Some((r, g, b, alpha))
}

fn build_rounded_rect(left: f32, top: f32, width: f32, height: f32, radius: f32) -> Option<Path> {
    if width <= 0.0 || height <= 0.0 {
        return None;
    }
    let r = radius.clamp(0.0, width.min(height) * 0.5);
    let k = r * 0.552_284_8;
    let right = left + width;
    let bottom = top + height;

    let mut pb = PathBuilder::new();
    pb.move_to(left + r, top);
    pb.line_to(right - r, top);
    pb.cubic_to(right - r + k, top, right, top + r - k, right, top + r);
    pb.line_to(right, bottom - r);
    pb.cubic_to(
        right,
        bottom - r + k,
        right - r + k,
        bottom,
        right - r,
        bottom,
    );
    pb.line_to(left + r, bottom);
    pb.cubic_to(left + r - k, bottom, left, bottom - r + k, left, bottom - r);
    pb.line_to(left, top + r);
    pb.cubic_to(left, top + r - k, left + r - k, top, left + r, top);
    pb.close();
    pb.finish()
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{ChallengeNonce, FrameSignature};

    use super::*;
    use crate::ApprovalKey;

    fn sample_challenge(requires_scroll: bool, require_f8_2fa: bool) -> ApprovalChallenge {
        ApprovalChallenge {
            nonce: ChallengeNonce::new("nonce-present-1"),
            action_id: "act-present-1".to_owned(),
            action_digest: "digest-present-1".to_owned(),
            summary: "Wire $2,500 to external beneficiary\nAccount: DE89 3704 0044 0532".to_owned(),
            requires_scroll,
            require_f8_2fa,
            target_window_id: "win-bank-app".to_owned(),
            target_bounds: Rect {
                x: 100,
                y: 200,
                width: 140,
                height: 44,
            },
            frame_signature: FrameSignature {
                epoch: 4,
                width: 1920,
                height: 1080,
                pixel_hash: "hash-4".to_owned(),
                dirty_rects: vec![],
                captured_at_ms: 1_000,
            },
            issued_at_ms: 1_000,
            expires_at_ms: 31_000,
        }
    }

    #[test]
    fn renders_arming_progress_scroll_indicator_and_f8_2fa_transitions() {
        let challenge = sample_challenge(true, true);
        let style = ApprovalVisualStyle::default();
        let mut machine = ApprovalPillMachine::new(challenge.clone(), 1_000);
        let mut presenter = LiquidGlassApprovalPresenter::for_test_harness();

        // Frame 1: t = 1000 ms (0% armed, unscrolled, F8 not verified).
        let view0 = ApprovalPillViewModel::from_machine(
            &challenge,
            &machine,
            1_000,
            presenter.capture_exclusion(),
            vec![],
        );
        let card0 = presenter.present_pill(&view0, &style).expect("render t=0");
        assert!(card0.non_transparent_pixel_count() > 50_000);
        assert!(!card0.view_model.is_armed);
        assert!(!card0.view_model.confirm_unlocked);

        // Frame 2: t = 1175 ms (50% armed progress bar).
        let view_mid = ApprovalPillViewModel::from_machine(
            &challenge,
            &machine,
            1_175,
            presenter.capture_exclusion(),
            vec![],
        );
        let card_mid = presenter
            .present_pill(&view_mid, &style)
            .expect("render t=175");
        assert!(card_mid.view_model.arming_progress > 0.45);
        assert_ne!(card0.rgba_premul, card_mid.rgba_premul);

        // Frame 3: t = 1400 ms (armed >= 350ms, scrolled to bottom, F8 verified -> confirm unlocked!).
        machine.record_scroll_progress(true);
        assert_eq!(machine.handle_key(ApprovalKey::F8, 1_400), Ok(None));
        let view_ready = ApprovalPillViewModel::from_machine(
            &challenge,
            &machine,
            1_400,
            presenter.capture_exclusion(),
            vec![],
        );
        let card_ready = presenter
            .present_pill(&view_ready, &style)
            .expect("render ready");
        assert!(card_ready.view_model.is_armed);
        assert!(card_ready.view_model.scrolled_to_end);
        assert!(card_ready.view_model.f8_2fa_verified);
        assert!(card_ready.view_model.confirm_unlocked);
        assert_ne!(card_mid.rgba_premul, card_ready.rgba_premul);
        assert_eq!(presenter.rendered_frames(), 3);
    }

    #[test]
    fn refuses_to_render_when_capture_exclusion_is_not_enforced() {
        let challenge = sample_challenge(false, false);
        let machine = ApprovalPillMachine::new(challenge.clone(), 1_000);
        let mut presenter = LiquidGlassApprovalPresenter::default()
            .with_capture_exclusion(ApprovalCaptureExclusion::unverified());
        let view = ApprovalPillViewModel::from_machine(
            &challenge,
            &machine,
            1_500,
            ApprovalCaptureExclusion::unverified(),
            vec![],
        );
        assert_eq!(
            presenter.present_pill(&view, &ApprovalVisualStyle::default()),
            Err(ApprovalPresenterError::CaptureExclusionUnenforced)
        );

        let bad_style = ApprovalVisualStyle {
            capture_excluded: false,
            ..ApprovalVisualStyle::default()
        };
        let good_view = ApprovalPillViewModel::from_machine(
            &challenge,
            &machine,
            1_500,
            ApprovalCaptureExclusion::host_enforced(),
            vec![],
        );
        assert_eq!(
            render_approval_pill_card(&good_view, &bad_style, 480, 240),
            Err(ApprovalPresenterError::CaptureExclusionUnenforced)
        );

        // Default host_enforced() MUST NOT hardcode readback_verified = true!
        assert!(!ApprovalCaptureExclusion::host_enforced().readback_verified);
        assert!(!ApprovalCaptureExclusion::host_enforced().is_enforced());

        // OS readback helpers only pass when actual readback matches the exclusion constant.
        assert!(
            ApprovalCaptureExclusion::verify_windows_affinity_readback(WDA_EXCLUDEFROMCAPTURE)
                .is_enforced()
        );
        assert!(!ApprovalCaptureExclusion::verify_windows_affinity_readback(0).is_enforced());
        assert!(
            ApprovalCaptureExclusion::verify_macos_sharing_readback(NS_WINDOW_SHARING_NONE)
                .is_enforced()
        );
        assert!(!ApprovalCaptureExclusion::verify_macos_sharing_readback(1).is_enforced());
        assert!(ApprovalCaptureExclusion::verify_linux_surface_readback(true).is_enforced());
        assert!(!ApprovalCaptureExclusion::verify_linux_surface_readback(false).is_enforced());
    }

    #[test]
    fn view_model_sanitizes_bidi_rtl_and_zero_width_summary_spoofing() {
        let mut challenge = sample_challenge(false, false);
        challenge.summary = "Pay \u{202E}001$\u{202C}\u{200B} to Alice".to_owned();
        let machine = ApprovalPillMachine::new(challenge.clone(), 1_000);
        let view = ApprovalPillViewModel::from_machine(
            &challenge,
            &machine,
            1_400,
            ApprovalCaptureExclusion::for_test_harness(),
            vec![],
        );
        assert!(view.summary.contains("[U+202E]"));
        assert!(view.summary.contains("[U+200B]"));
        assert!(!view.summary.contains('\u{202E}'));
    }
}
