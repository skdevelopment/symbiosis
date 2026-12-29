//! Safe Skydive desktop tool execution engine + fast closed-loop Gemini 2.5 Flash
//! multi-step vision-action loop (zero `unsafe`).
//!
//! Every desktop tool call — whether emitted by live full-duplex `GeminiLiveTransport`
//! (`BidiGenerateContent` `toolCall`) or by the fast closed-loop `GeminiFastVisionClient`
//! (`POST /v1/session/command`) — passes through Symbiosis's FULL deterministic security stack:
//! - Hardware preemption (`ExecutionPreemptionGuard` armed strictly around OS input)
//! - Excluded password-vault window blocking (`1Password`, `Bitwarden`, `KeePassXC`, etc.)
//! - Password-field hard-blocking (via A11y `is_password` and `frame.blackout_rects`)
//! - Strict `http://` / `https://` allowlist for `open_url`
//! - Terminal/shell classification for `type_text` into terminal emulators
//! - L0 [`SafetyGate`] + [`RecursiveShareAnalyzer`] + [`SensitiveSiteGuard`] + [`CommitGuard`]
//! - Isolated approval challenge queueing for risky `Send` / `Pay` / `Delete` / `Shell` /
//!   `Credentials` actions (NEVER auto-executing consequential actions blindly!).

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use symbiosis_api::{BrokerRuntimeState, BrokerStreamEvent, LatencyBreakdown, ReplayStep};
use symbiosis_audio::{ToolCallResponse, desktop_tool_declarations};
use symbiosis_os::{
    CapturedFrame, DesktopDriver, WindowAction, WindowManagementOutcome, WindowManagementRequest,
    is_chromium_pwa_class, is_excluded_vault_window, is_generic_browser_request,
    is_symbiosis_own_window,
};
use symbiosis_overlay::DynamicIslandState;
use symbiosis_policy::{
    CommitGuard, PrivacyRedactor, RecursiveShareAnalyzer, RecursiveShareVerdict, SafetyGate,
    SensitiveSiteGuard, SharedSurface, sanitize_for_human_display,
};
use symbiosis_protocol::{
    Action, ActionKind, ApprovalChallenge, ChallengeNonce, ControlNode, ControlRole,
    ExecutionSurface, Mode, Origin, Point, Rect, RiskTier, TargetRef,
};
use symbiosis_providers::{
    A11yHint, GeminiFastVisionClient, GrounderError, GuiGrounder, GuiGroundingRequest,
    GuiGroundingResult, ProviderError, grounder_has_negation_parity, match_a11y_target,
};
use tokio::sync::Mutex as TokioMutex;
use uuid::Uuid;

use crate::grounding::COORD_SNAP_WIDTH_RATIO;

/// Default maximum closed-loop steps for a single typed multi-step command.
pub const DEFAULT_FAST_VISION_MAX_STEPS: usize = 15;

/// System instruction for fast closed-loop Gemini 2.5 Flash typed commands (`thinkingBudget: 0`).
pub const FAST_VISION_SYSTEM_INSTRUCTION: &str = "\
You are Symbiosis, a fast precision desktop vision-to-action operator running on the user's computer. \
You see the user's live desktop screenshot and clickable UI elements, and you execute the user's request step-by-step using your desktop tools. \
Rules: \
1. To click any small button, sidebar item, coding agent, tab, menu item, icon, or text field accurately, prefer click_target(target=\"...\", button=\"left\"|\"right\"|\"double\") with a clear visual description (e.g. 'Symbiosis agent in Orca left sidebar', 'Write button in Thunderbird', 'Uber Eats tab in Brave') — Symbiosis resolves it with a dedicated pixel-accurate GUI grounder! \
2. ALWAYS use manage_window(action, app, target) for moving windows between monitors ('move_to_monitor'), moving/switching workspaces ('move_to_workspace', 'switch_workspace'), closing apps ('close'), OS window fullscreen ('fullscreen'), maximize ('maximize'), floating ('toggle_float'), minimizing ('minimize'), swapping tiles ('swap'), or focusing monitors ('focus_monitor') — NEVER guess OS shortcuts like Alt+F4 or Super+Shift+Left! When watching a browser video (YouTube/Vimeo/Netflix/etc.) and the user says 'go full screen', press 'f' via press_keys(['f']) instead of only calling manage_window(fullscreen). \
3. For 'close all tabs except X' in a browser, right-click the tab to keep via click_target(target='<X> tab in Brave', button='right') and then click 'Close other tabs' from the context menu (or close each named tab specifically — NEVER use generic 'close tab button in Brave'). \
4. When using raw click(x, y, button) or move_mouse(x, y), use normalized 0..1000 coordinates where (0, 0) is top-left and (1000, 1000) is bottom-right of the active monitor. \
5. Chain tool calls step-by-step until the user's ENTIRE request is done. Emit 1 to 3 logical steps per turn when safe, or 1 step when you need to see the updated screen before acting. \
6. Use launch_or_focus_app(app_name) to open or switch to an app. \
7. Use open_url(url, browser) to open an http:// or https:// website in a browser new tab in one fast step (e.g. open_url(url='https://example.com', browser='Brave')). If open_url returns status='profile_picker_blocking', DO NOT repeat open_url or say the site opened — look at the screenshot and either click the user's profile or call finish_task asking which profile to choose! \
8. Use press_keys(['Control', 't']) for keyboard chords, type_text(text, submit) to type (never re-type identical text if already_typed=true!), click_target(target, button) or click(x, y, button) to click UI elements. \
9. As soon as the user's full request is visibly completed on screen, call finish_task(summary) with a brief 3-to-12-word spoken summary. \
10. NEVER claim completion if a tool failed or returned awaiting_user_approval, blocked_by_safety, focus_failed, or profile_picker_blocking. \
11. If a tool returns awaiting_user_approval, immediately call finish_task with a brief message asking the user to click Allow on screen.";

/// Short-window idempotency duration preventing accidental duplicate identical `type_text` calls
/// into the same active window & focus within a single turn.
const TYPE_TEXT_DEDUP_WINDOW: Duration = Duration::from_millis(4_000);

#[derive(Debug, Clone)]
struct RecentTypeText {
    typed_at: Instant,
    text: String,
    active_window_id: String,
    focused_control_id: Option<String>,
    user_turn_epoch: u64,
}

/// Maximum number of sequential actions allowed inside a single `batch_actions` call.
pub const MAX_BATCH_ACTIONS_STEPS: usize = 5;

/// Reuse window for a freshly captured observation inside [`DesktopToolExecutor`] so
/// back-to-back tool calls skip redundant pre-exec screencopy/AT-SPI walks (`< 1 ms` pre-exec).
const PRE_EXEC_OBS_CACHE_TTL: Duration = Duration::from_millis(1_500);

/// Thread-safe cancellation registry preventing cancelled Gemini Live `toolCall` IDs (or
/// barge-in / emergency-stop invalidated calls) from executing after arrival.
#[derive(Debug, Default)]
pub struct ToolCancellationRegistry {
    cancelled_ids: StdMutex<HashSet<String>>,
    epoch: AtomicU64,
}

impl ToolCancellationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current cancellation epoch (snapshotted when a tool call is enqueued).
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Marks specific `toolCallCancellation` IDs as cancelled by the server so they are skipped
    /// before execution and omit `toolResponse`.
    pub fn cancel_ids<S: AsRef<str>>(&self, ids: &[S]) {
        let mut guard = self
            .cancelled_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() > 512 {
            guard.clear();
        }
        for id in ids {
            let trimmed = id.as_ref().trim();
            if !trimmed.is_empty() {
                guard.insert(trimmed.to_owned());
            }
        }
    }

    /// Returns `true` iff `call_id` was explicitly cancelled by the server via
    /// `toolCallCancellation` (only server-cancelled IDs may omit `toolResponse`).
    pub fn is_server_cancelled(&self, call_id: &str) -> bool {
        self.cancelled_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(call_id)
    }

    /// Advances the cancellation epoch (called on barge-in or emergency stop), invalidating
    /// all queued and in-flight tool calls from earlier epochs.
    pub fn cancel_all_pending(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns `true` if `call_id` was explicitly cancelled or belongs to a superseded epoch.
    pub fn is_cancelled(&self, call_id: &str, enqueued_epoch: u64) -> bool {
        if self.epoch.load(Ordering::Acquire) != enqueued_epoch {
            return true;
        }
        self.cancelled_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(call_id)
    }
}

/// Normalized visible tiled/floating window bounding box on the active monitor (`0..=1000`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibleWindowSummary {
    pub app_name: String,
    pub title: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub focused: bool,
}

/// Normalized clickable UI element surfaced in `toolResponse` and `read_screen_elements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiElementSummary {
    pub index: usize,
    pub role: String,
    pub label: String,
    /// Center horizontal coordinate normalized to `0..=1000`.
    pub x: i32,
    /// Center vertical coordinate normalized to `0..=1000`.
    pub y: i32,
}

/// Complete redacted desktop observation returned to Gemini Live / Fast Vision after each step.
#[derive(Debug, Clone)]
pub struct DesktopObservationSnapshot {
    pub frame: CapturedFrame,
    pub controls: Vec<ControlNode>,
    pub active_window: String,
    pub active_window_title: String,
    pub monitor_name: Option<String>,
    pub open_windows: Vec<String>,
    /// Logical desktop bounds `(origin_x, origin_y, width, height)` of the captured monitor.
    pub monitor_bounds: Rect,
    pub screen_width: u32,
    pub screen_height: u32,
    pub visible_windows: Vec<VisibleWindowSummary>,
    pub ui_elements: Vec<UiElementSummary>,
    /// High-clarity (`<= 1920px` Q75) masked JPEG used by `GuiGrounder` and Fast Vision REST.
    pub masked_jpeg: Option<Vec<u8>>,
    /// Compact (`<= 1024px` Q65) masked JPEG optimized for Gemini Live `realtimeInput.video`.
    pub live_stream_jpeg: Option<Vec<u8>>,
    pub excluded_vault_active: bool,
}

impl DesktopObservationSnapshot {
    /// Converts this observation into a compact JSON object suitable for `toolResponse`.
    pub fn to_observation_json(&self) -> Value {
        let redactor = PrivacyRedactor::new();
        let elements: Vec<Value> = self
            .ui_elements
            .iter()
            .map(|el| {
                json!({
                    "id": format!("#{}", el.index),
                    "role": el.role,
                    "label": el.label,
                    "x": el.x,
                    "y": el.y,
                })
            })
            .collect();
        let visible_wins: Vec<Value> = self
            .visible_windows
            .iter()
            .map(|w| {
                json!({
                    "app": w.app_name,
                    "title": w.title,
                    "box": [w.x, w.y, w.width, w.height],
                    "focused": w.focused,
                })
            })
            .collect();
        let all_visible: Vec<Value> = if self.excluded_vault_active {
            Vec::new()
        } else {
            self.frame
                .all_visible_windows
                .iter()
                .filter(|w| !is_excluded_vault_window(&w.app_name, &w.title))
                .take(24)
                .map(|w| {
                    json!({
                        "app": redactor.redact(&w.app_name).redacted_text,
                        "title": redactor.redact(&w.title).redacted_text,
                        "monitor": w.monitor_name,
                        "focused": w.focused,
                    })
                })
                .collect()
        };
        json!({
            "active_window": self.active_window,
            "window_title": self.active_window_title,
            "monitor_name": self.monitor_name,
            "monitor_bounds": [
                self.monitor_bounds.x,
                self.monitor_bounds.y,
                self.monitor_bounds.width,
                self.monitor_bounds.height,
            ],
            "screen_size": [self.screen_width, self.screen_height],
            "visible_windows": visible_wins,
            "all_visible_windows": all_visible,
            "open_windows": self.open_windows,
            "ui_elements": elements,
            "masked_password_boxes": self.frame.blackout_rects.len(),
        })
    }

    /// Formats a concise text summary for fast-vision multimodal prompt context.
    pub fn to_prompt_summary(&self) -> String {
        let mut out = if self.active_window_title.is_empty() {
            format!(
                "Active window: {} (monitor={}, origin=({},{}), {}x{}).",
                self.active_window,
                self.monitor_name.as_deref().unwrap_or("primary"),
                self.monitor_bounds.x,
                self.monitor_bounds.y,
                self.monitor_bounds.width,
                self.monitor_bounds.height
            )
        } else {
            format!(
                "Active window: {} — \"{}\" (monitor={}, origin=({},{}), {}x{}).",
                self.active_window,
                self.active_window_title,
                self.monitor_name.as_deref().unwrap_or("primary"),
                self.monitor_bounds.x,
                self.monitor_bounds.y,
                self.monitor_bounds.width,
                self.monitor_bounds.height
            )
        };
        if !self.visible_windows.is_empty() {
            out.push_str("\nVisible windows on active monitor (0..1000 x,y,w,h): ");
            let list: Vec<String> = self
                .visible_windows
                .iter()
                .map(|w| {
                    let focus_tag = if w.focused { "*" } else { "" };
                    format!(
                        "{}{} ({},{},{}x{})",
                        w.app_name, focus_tag, w.x, w.y, w.width, w.height
                    )
                })
                .collect();
            out.push_str(&list.join(" | "));
        }
        if !self.excluded_vault_active {
            let other_monitor_wins: Vec<String> = self
                .frame
                .all_visible_windows
                .iter()
                .filter(|w| {
                    !is_excluded_vault_window(&w.app_name, &w.title)
                        && match (&w.monitor_name, &self.monitor_name) {
                            (Some(wm), Some(om)) => !wm.eq_ignore_ascii_case(om),
                            _ => !rect_contains_point(self.monitor_bounds, w.bounds.center()),
                        }
                })
                .take(12)
                .map(|w| {
                    format!(
                        "{} \"{}\" on {}",
                        w.app_name,
                        w.title,
                        w.monitor_name.as_deref().unwrap_or("other-monitor")
                    )
                })
                .collect();
            if !other_monitor_wins.is_empty() {
                out.push_str("\nVisible windows on OTHER monitors: ");
                out.push_str(&other_monitor_wins.join(" | "));
            }
        }
        if !self.open_windows.is_empty() {
            out.push_str("\nOpen windows: ");
            out.push_str(&self.open_windows.join(" | "));
        }
        if !self.ui_elements.is_empty() {
            out.push_str("\nClickable elements (0..1000 coords): ");
            let list: Vec<String> = self
                .ui_elements
                .iter()
                .take(25)
                .map(|el| {
                    format!(
                        "#{} [{}] \"{}\" ({},{})",
                        el.index, el.role, el.label, el.x, el.y
                    )
                })
                .collect();
            out.push_str(&list.join(", "));
        }
        out
    }
}

/// Maps normalized `0..=1000` coordinates cleanly to local `(0..screen_w, 0..screen_h)` pixels.
pub fn normalized_to_pixel(x_norm: i32, y_norm: i32, screen_w: u32, screen_h: u32) -> Point {
    let w = i64::from(screen_w.max(1));
    let h = i64::from(screen_h.max(1));
    let xn = i64::from(x_norm.clamp(0, 1000));
    let yn = i64::from(y_norm.clamp(0, 1000));
    let px = ((xn * (w - 1)) + 500) / 1000;
    let py = ((yn * (h - 1)) + 500) / 1000;
    Point {
        x: i32::try_from(px.clamp(0, w - 1)).unwrap_or(0),
        y: i32::try_from(py.clamp(0, h - 1)).unwrap_or(0),
    }
}

/// Maps normalized `0..=1000` coordinates on the captured monitor into **global logical desktop
/// pixel coordinates**, honoring multi-monitor offsets (e.g. `HDMI-A-1` at `(0, 0)` vs `DP-1`
/// at `(1920, 0)`) and logical `HiDPI` monitor dimensions.
pub fn normalized_to_desktop_pixel(x_norm: i32, y_norm: i32, monitor_bounds: Rect) -> Point {
    let local = normalized_to_pixel(x_norm, y_norm, monitor_bounds.width, monitor_bounds.height);
    Point {
        x: monitor_bounds.x.saturating_add(local.x),
        y: monitor_bounds.y.saturating_add(local.y),
    }
}

/// Maps a local monitor pixel point `(0..screen_w, 0..screen_h)` to normalized `0..=1000`.
pub fn pixel_to_normalized(pt: Point, screen_w: u32, screen_h: u32) -> (i32, i32) {
    let w = i64::from(screen_w.max(1));
    let h = i64::from(screen_h.max(1));
    let x = i64::from(pt.x).clamp(0, w - 1);
    let y = i64::from(pt.y).clamp(0, h - 1);
    let xn = if w <= 1 {
        0
    } else {
        ((x * 1000) + ((w - 1) / 2)) / (w - 1)
    };
    let yn = if h <= 1 {
        0
    } else {
        ((y * 1000) + ((h - 1) / 2)) / (h - 1)
    };
    (
        i32::try_from(xn.clamp(0, 1000)).unwrap_or(0),
        i32::try_from(yn.clamp(0, 1000)).unwrap_or(0),
    )
}

/// Maps a global logical desktop pixel point into normalized `0..=1000` coordinates on
/// `monitor_bounds`.
pub fn desktop_pixel_to_normalized(pt: Point, monitor_bounds: Rect) -> (i32, i32) {
    let local = Point {
        x: pt.x.saturating_sub(monitor_bounds.x),
        y: pt.y.saturating_sub(monitor_bounds.y),
    };
    pixel_to_normalized(local, monitor_bounds.width, monitor_bounds.height)
}

fn rect_to_normalized_on_monitor(rect: Rect, monitor_bounds: Rect) -> (i32, i32, i32, i32) {
    let (x0, y0) = desktop_pixel_to_normalized(
        Point {
            x: rect.x,
            y: rect.y,
        },
        monitor_bounds,
    );
    let (x1, y1) = desktop_pixel_to_normalized(
        Point {
            x: rect
                .x
                .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX)),
            y: rect
                .y
                .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX)),
        },
        monitor_bounds,
    );
    (x0, y0, (x1 - x0).max(1), (y1 - y0).max(1))
}

/// Captures a fresh, privacy-redacted desktop observation snapshot (and optional crisp `1920px`
/// `masked_jpeg` for `GuiGrounder` / Fast Vision + compact `<= 1024px` `live_stream_jpeg` for
/// Gemini Live WebSocket streaming).
pub async fn capture_desktop_observation<D: DesktopDriver + ?Sized>(
    driver: &D,
    include_jpeg: bool,
) -> Result<DesktopObservationSnapshot, String> {
    capture_desktop_observation_inner(driver, include_jpeg, include_jpeg).await
}

/// Captures a lightweight desktop observation snapshot for Gemini Live's 1 FPS screen streamer
/// and speech-onset frame push: encodes ONLY the compact `<= 1024px` Q65 `live_stream_jpeg`
/// (never streaming `1920px` frames over the Live WebSocket), leaving `masked_jpeg: None` so
/// `GuiGrounder` always receives a razor-sharp `1920px` Q75 frame when `click_target` runs!
pub async fn capture_desktop_observation_for_live_stream<D: DesktopDriver + ?Sized>(
    driver: &D,
) -> Result<DesktopObservationSnapshot, String> {
    capture_desktop_observation_inner(driver, false, true).await
}

#[allow(clippy::too_many_lines)]
async fn capture_desktop_observation_inner<D: DesktopDriver + ?Sized>(
    driver: &D,
    include_grounder_jpeg: bool,
    include_live_stream_jpeg: bool,
) -> Result<DesktopObservationSnapshot, String> {
    let redactor = PrivacyRedactor::new();
    let frame = driver
        .capture_frame()
        .await
        .map_err(|e| format!("capture failed: {e}"))?;

    let excluded_vault_active =
        is_excluded_vault_window(&frame.active_app_name, &frame.active_window_id);

    // Overlap controls lookup, open-window enumeration, and JPEG encoding concurrently!
    let (controls_res, raw_open_windows, masked_jpeg, live_stream_jpeg) = tokio::join!(
        driver.focused_controls(),
        driver.list_open_windows(),
        async {
            if include_grounder_jpeg && !excluded_vault_active {
                driver.capture_masked_jpeg().await.ok().flatten()
            } else {
                None
            }
        },
        async {
            if include_live_stream_jpeg && !excluded_vault_active {
                driver.capture_live_stream_jpeg().await.ok().flatten()
            } else {
                None
            }
        }
    );
    let controls = controls_res.unwrap_or_default();
    let open_windows: Vec<String> = raw_open_windows
        .into_iter()
        .filter(|w| !is_excluded_vault_window(w, w))
        .map(|w| redactor.redact(&w).redacted_text)
        .collect();

    let active_window = if excluded_vault_active {
        "[REDACTED PASSWORD VAULT]".to_owned()
    } else {
        redactor.redact(&frame.active_app_name).redacted_text
    };
    let active_window_title = if excluded_vault_active {
        String::new()
    } else {
        redactor.redact(&frame.active_window_title).redacted_text
    };
    let monitor_name = frame.monitor_name.clone();

    let monitor_bounds = frame.effective_monitor_bounds();
    let screen_width = monitor_bounds.width.max(1);
    let screen_height = monitor_bounds.height.max(1);

    let visible_windows: Vec<VisibleWindowSummary> = if excluded_vault_active {
        Vec::new()
    } else {
        frame
            .visible_windows
            .iter()
            .filter(|w| !is_excluded_vault_window(&w.app_name, &w.title))
            .take(16)
            .map(|w| {
                let (x, y, width, height) = rect_to_normalized_on_monitor(w.bounds, monitor_bounds);
                VisibleWindowSummary {
                    app_name: redactor.redact(&w.app_name).redacted_text,
                    title: redactor.redact(&w.title).redacted_text,
                    x,
                    y,
                    width,
                    height,
                    focused: w.focused,
                }
            })
            .collect()
    };

    let ui_elements: Vec<UiElementSummary> = if excluded_vault_active {
        Vec::new()
    } else {
        controls
            .iter()
            .filter(|c| {
                c.enabled
                    && !c.is_password
                    && c.role != ControlRole::PasswordField
                    && !c.label.trim().is_empty()
            })
            .take(35)
            .enumerate()
            .map(|(idx, c)| {
                let (x, y) = desktop_pixel_to_normalized(c.bounds.center(), monitor_bounds);
                UiElementSummary {
                    index: idx + 1,
                    role: format!("{:?}", c.role),
                    label: redactor.redact(c.label.trim()).redacted_text,
                    x,
                    y,
                }
            })
            .collect()
    };

    Ok(DesktopObservationSnapshot {
        frame,
        controls,
        active_window,
        active_window_title,
        monitor_name,
        open_windows,
        monitor_bounds,
        screen_width,
        screen_height,
        visible_windows,
        ui_elements,
        masked_jpeg,
        live_stream_jpeg,
        excluded_vault_active,
    })
}

/// Before-vs-after visual & window-title diff metrics captured around a click or action batch.
#[derive(Debug, Clone, PartialEq)]
pub struct ClickVisualVerification {
    pub window_title_before: String,
    pub window_title_after: String,
    pub window_title_changed: bool,
    pub active_window_changed: bool,
    pub visual_changed: bool,
    pub visual_diff_pct: f64,
}

/// Computes before/after visual and window-title verification metrics from pre-click and
/// post-settle desktop observations.
pub fn compute_click_visual_verification(
    before_window: &str,
    before_title: &str,
    before_pixel_hash: &str,
    after: &DesktopObservationSnapshot,
) -> ClickVisualVerification {
    let active_window_changed = before_window != after.active_window;
    let window_title_changed = before_title != after.active_window_title;
    let hash_changed =
        !before_pixel_hash.is_empty() && before_pixel_hash != after.frame.signature.pixel_hash;

    let total_px = u64::from(after.frame.signature.width.max(1))
        .saturating_mul(u64::from(after.frame.signature.height.max(1)));
    let changed_px: u64 = after
        .frame
        .signature
        .dirty_rects
        .iter()
        .map(|d| u64::from(d.changed_pixels))
        .sum::<u64>()
        .min(total_px);

    #[allow(clippy::cast_precision_loss)]
    let raw_pct = if changed_px > 0 {
        (changed_px as f64 / total_px as f64) * 100.0
    } else if hash_changed {
        if active_window_changed || window_title_changed {
            10.0
        } else {
            1.0
        }
    } else {
        0.0
    };
    let visual_diff_pct = (raw_pct.clamp(0.0, 100.0) * 100.0).round() / 100.0;
    let visual_changed =
        changed_px > 0 || hash_changed || active_window_changed || window_title_changed;

    ClickVisualVerification {
        window_title_before: before_title.to_owned(),
        window_title_after: after.active_window_title.clone(),
        window_title_changed,
        active_window_changed,
        visual_changed,
        visual_diff_pct,
    }
}

/// Returns `true` when a `click` / `click_target` description denotes an intermediate UI opener
/// (dropdown, menu, combobox, picker, settings, Products, etc.) that normally requires a follow-up
/// click once its menu renders on screen.
pub fn target_looks_like_intermediate_ui_opener(target: &str) -> bool {
    let lower = target.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    [
        "dropdown",
        "drop-down",
        "drop down",
        "menu",
        "submenu",
        "select",
        "combobox",
        "combo box",
        "picker",
        "popover",
        "products",
        "settings",
        "more options",
        "more button",
        "options",
        "filter",
        "sort",
        "from field",
        "identity",
        "account switcher",
        "profile",
        "chevron",
        "caret",
        "expand",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Returns `true` when a `click` / `click_target` description targets a link, video/episode
/// thumbnail, play control, or navigation item where an unchanged window title + low visual diff
/// strongly indicates the click missed or opened an intermediate submenu instead of navigating.
pub fn target_looks_like_navigation_or_play(target: &str) -> bool {
    let lower = target.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    [
        "link",
        "thumbnail",
        "video",
        "episode",
        "play",
        "chart",
        "superchart",
        "result",
        "watch",
        "article",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Returns `true` when the user's current utterance is a compound `launch_or_focus_app` request
/// that needs a follow-up tool call after opening/focusing the app (e.g. moving it to the other
/// monitor, composing an email, navigating to a section, etc.) rather than a standalone open/reopen.
pub fn transcript_looks_compound_for_launch(transcript: &str) -> bool {
    let lower = transcript.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let padded = format!(" {lower} ");
    [
        "other monitor",
        "other screen",
        "second monitor",
        "second screen",
        "left monitor",
        "right monitor",
        "on monitor",
        "on the monitor",
        "on my other",
        "move it",
        "move to",
        "workspace",
        " and ",
        " then ",
        "and then",
        "after that",
        "compose",
        "new email",
        "write ",
        "search ",
        "go to ",
        "play ",
        "click ",
        "type ",
        "send ",
        "sign in",
        "log in",
        "login",
        "close ",
        "change ",
        "select ",
    ]
    .iter()
    .any(|cue| padded.contains(cue))
}

/// Structured result of executing a single desktop tool call through [`DesktopToolExecutor`].
#[derive(Debug, Clone)]
pub struct DesktopToolOutcome {
    pub tool_name: String,
    pub call_id: String,
    pub status: DesktopToolStatus,
    pub step_label: String,
    pub response_json: Value,
    /// Full-clarity (`<= 1920px` Q75) post-action JPEG for Fast Vision REST loops.
    pub post_frame_jpeg: Option<Vec<u8>>,
    /// Compact (`<= 1024px` Q65) post-action JPEG for Gemini Live WebSocket streaming.
    pub post_live_stream_jpeg: Option<Vec<u8>>,
    pub latency_ms: u64,
}

impl DesktopToolOutcome {
    pub fn into_gemini_tool_response(self) -> (ToolCallResponse, Option<Vec<u8>>) {
        self.into_gemini_tool_response_with_scheduling(false)
    }

    pub fn into_gemini_tool_response_with_scheduling(
        self,
        non_blocking: bool,
    ) -> (ToolCallResponse, Option<Vec<u8>>) {
        self.into_gemini_tool_response_with_context(non_blocking, false, None, None)
    }

    /// Converts this outcome into a Gemini Live `ToolCallResponse` with context-aware
    /// `NON_BLOCKING` scheduling:
    /// - Approval / Safety / Preemption -> `"INTERRUPT"` so the user is notified right away.
    /// - Failures -> `"WHEN_IDLE"` so the model adapts or explains cleanly.
    /// - Duplicate skipped `type_text` -> `"SILENT"` so the model never loops or re-speaks.
    /// - Click verification failure (`!visual_changed`, or navigation/video/play target with
    ///   `!window_title_changed` and `< 3%` visual diff) -> `"WHEN_IDLE"` so the model inspects
    ///   the fresh screenshot and recovers autonomously!
    /// - Explicit `more_steps: true` in tool args -> `"WHEN_IDLE"` so multi-step goals continue
    ///   autonomously.
    /// - Profile Picker detected on `launch_or_focus_app` -> `"WHEN_IDLE"` so the model asks or
    ///   selects a profile.
    /// - Standalone `launch_or_focus_app` (`ok=true`, `assistant_already_spoke=true`, not compound,
    ///   no Profile Picker) -> `"SILENT"` (eliminating double-speech on "Open Brave"! ).
    /// - Read-only inspections (`read_screen_elements`, `wait_and_look`), right-clicks, and
    ///   intermediate UI openers (dropdowns/menus/pickers/Products/Settings) -> `"WHEN_IDLE"`.
    /// - Completed single-step actions where the assistant already narrated the action in the
    ///   current turn (and no multi-step cue in the user transcript) -> `"SILENT"`.
    /// - If the assistant has NOT spoken yet in the current turn -> `"WHEN_IDLE"` so the user
    ///   always hears one natural confirmation.
    #[allow(clippy::too_many_lines)]
    pub fn into_gemini_tool_response_with_context(
        mut self,
        non_blocking: bool,
        assistant_already_spoke: bool,
        tool_args: Option<&Value>,
        user_turn_transcript: Option<&str>,
    ) -> (ToolCallResponse, Option<Vec<u8>>) {
        let is_dedup_skip = self
            .response_json
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| s == "duplicate_skipped");
        let explicit_more_steps = tool_args
            .and_then(|a| a.get("more_steps"))
            .and_then(Value::as_bool);
        let is_right_click = tool_args
            .and_then(|a| a.get("button"))
            .and_then(Value::as_str)
            .is_some_and(|b| b.eq_ignore_ascii_case("right"));
        let click_target_desc = tool_args.and_then(extract_click_target_arg);
        let is_click_tool = matches!(self.tool_name.as_str(), "click" | "click_target");
        let profile_picker_detected = self
            .response_json
            .get("profile_picker_detected")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let intermediate_ui_opener = is_click_tool
            && (is_right_click
                || click_target_desc.is_some_and(target_looks_like_intermediate_ui_opener));

        // Detect clicks that produced zero visible change (or navigation/video/play targets where
        // the window title stayed unchanged and visual diff was negligible) so Gemini is ALWAYS
        // woken with the fresh screenshot to click a submenu or retry accurately!
        let click_had_no_effect = if is_click_tool {
            let visual_changed = self
                .response_json
                .get("visual_changed")
                .and_then(Value::as_bool);
            let title_changed = self
                .response_json
                .get("window_title_changed")
                .and_then(Value::as_bool);
            let diff_pct = self
                .response_json
                .get("visual_diff_pct")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let nav_or_play = click_target_desc.is_some_and(target_looks_like_navigation_or_play);
            visual_changed == Some(false)
                || (nav_or_play && title_changed == Some(false) && diff_pct < 3.0)
        } else {
            false
        };

        let needs_follow_up_by_tool = matches!(
            self.tool_name.as_str(),
            "read_screen_elements" | "wait_and_look"
        ) || intermediate_ui_opener;

        let multi_step_cue = user_turn_transcript
            .is_some_and(|t| transcript_looks_multi_step_for_tool(&self.tool_name, t));

        let scheduling = if non_blocking {
            match self.status {
                DesktopToolStatus::AwaitingApproval { .. }
                | DesktopToolStatus::BlockedBySafety { .. }
                | DesktopToolStatus::Preempted { .. } => Some("INTERRUPT".to_owned()),
                DesktopToolStatus::Failed { .. } => Some("WHEN_IDLE".to_owned()),
                DesktopToolStatus::Executed => {
                    if is_dedup_skip {
                        Some("SILENT".to_owned())
                    } else if click_had_no_effect
                        || profile_picker_detected
                        || explicit_more_steps == Some(true)
                    {
                        Some("WHEN_IDLE".to_owned())
                    } else if explicit_more_steps == Some(false) && assistant_already_spoke {
                        Some("SILENT".to_owned())
                    } else if needs_follow_up_by_tool
                        || (multi_step_cue
                            && matches!(
                                self.tool_name.as_str(),
                                "click"
                                    | "click_target"
                                    | "batch_actions"
                                    | "open_url"
                                    | "manage_window"
                                    | "launch_or_focus_app"
                                    | "press_keys"
                            ))
                    {
                        Some("WHEN_IDLE".to_owned())
                    } else if assistant_already_spoke {
                        Some("SILENT".to_owned())
                    } else {
                        Some("WHEN_IDLE".to_owned())
                    }
                }
                DesktopToolStatus::Cancelled => None,
            }
        } else {
            None
        };

        if matches!(self.status, DesktopToolStatus::Executed) {
            if let Some(obj) = self.response_json.as_object_mut() {
                if assistant_already_spoke {
                    obj.insert("already_narrated".to_owned(), json!(true));
                }
                if scheduling.as_deref() == Some("WHEN_IDLE")
                    && (assistant_already_spoke
                        || click_had_no_effect
                        || intermediate_ui_opener
                        || explicit_more_steps == Some(true)
                        || multi_step_cue)
                {
                    obj.insert("continuation_mode".to_owned(), json!("act_or_stay_silent"));
                    if click_had_no_effect {
                        obj.insert("click_verification_warning".to_owned(), json!(true));
                        obj.insert(
                            "narration_note".to_owned(),
                            json!(
                                "Check the fresh screenshot: the click produced little or no visible change and the window title did not change. If a dropdown/submenu opened, or the click missed, or there is another step needed to complete the user's goal, immediately call the next tool WITHOUT repeating your earlier speech. Do NOT claim it is loading if nothing changed. If the goal is ALREADY 100% complete on screen, do NOT speak again (stay silent)."
                            ),
                        );
                    } else if assistant_already_spoke {
                        obj.insert(
                            "narration_note".to_owned(),
                            json!(
                                "Check the fresh screenshot. If a dropdown/submenu opened, or the click missed, or there is another step needed to complete the user's goal, immediately call the next tool WITHOUT repeating your earlier speech. If the goal is ALREADY 100% complete on screen, do NOT speak again (stay silent)."
                            ),
                        );
                    }
                } else if assistant_already_spoke {
                    obj.insert(
                        "narration_note".to_owned(),
                        json!(
                            "You already told the user about this step. If the user's goal is now complete, do NOT repeat yourself. If more steps remain for the user's goal, immediately invoke the next tool."
                        ),
                    );
                }
            }
        }
        let resp = ToolCallResponse {
            id: self.call_id,
            name: self.tool_name,
            response: self.response_json,
            scheduling,
        };
        let ws_frame = self.post_live_stream_jpeg.or(self.post_frame_jpeg);
        (resp, ws_frame)
    }
}

/// Heuristic detecting whether the user's current utterance implies a multi-step desktop workflow
/// that should keep continuing autonomously after this tool call completes.
pub fn transcript_looks_multi_step_for_tool(tool_name: &str, transcript: &str) -> bool {
    let lower = transcript.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if tool_name == "launch_or_focus_app" {
        return transcript_looks_compound_for_launch(&lower);
    }
    if tool_name == "open_url" {
        // Strip single-step "open a new/another tab and go to <site>" phrasing so it is NOT
        // misclassified as multi-step, while "open TradingView and go to charts" IS multi-step!
        let normalized = lower
            .replace("open another tab and go to ", "")
            .replace("open a new tab and go to ", "")
            .replace("open new tab and go to ", "")
            .replace("open a tab and go to ", "");
        let padded = format!(" {normalized} ");
        return [
            "sign in",
            "log in",
            "login",
            "search for",
            "type ",
            "enter ",
            "click ",
            "fill ",
            "order ",
            "compose",
            "send ",
            "close ",
            "and then",
            " then ",
            "after that",
            "play ",
            "chart",
            " and go to ",
            " and open ",
            " and click",
            " and search",
            " and play",
            " and switch",
            " and change",
            " and select",
        ]
        .iter()
        .any(|cue| padded.contains(cue));
    }
    let padded = format!(" {lower} ");
    let has_change_or_switch_to =
        (padded.contains(" change ") || padded.contains(" switch ")) && padded.contains(" to ");
    let has_select_or_pick =
        padded.contains(" select ") || padded.contains(" pick ") || padded.contains(" choose ");
    has_change_or_switch_to
        || has_select_or_pick
        || [
            "all tabs",
            "other tabs",
            "except",
            "every ",
            "all of",
            " and ",
            "and then",
            " then ",
            "after that",
            "different ",
            "another episode",
            "another video",
            "next episode",
            "next video",
            "sign in",
            "log in",
            "login",
            "compose",
            "write an email",
            "new email",
            "email to",
            "send an email",
            "fill ",
            "clear it and",
            "clear that and",
            "delete it and",
        ]
        .iter()
        .any(|cue| padded.contains(cue))
}

/// Formats a concise, PII-safe flight-recorder log line for an incoming Gemini Live `toolCall`.
pub fn format_tool_call_log_detail(call_id: &str, name: &str, args: &Value) -> String {
    match name {
        "click_target" => {
            let target = extract_click_target_arg(args).unwrap_or("<missing>");
            let button = args.get("button").and_then(Value::as_str).unwrap_or("left");
            format!("id={call_id} tool={name} target=\"{target}\" button={button}")
        }
        "click" => {
            let x = args.get("x").and_then(Value::as_i64).unwrap_or(0);
            let y = args.get("y").and_then(Value::as_i64).unwrap_or(0);
            let button = args.get("button").and_then(Value::as_str).unwrap_or("left");
            format!("id={call_id} tool={name} x={x} y={y} button={button}")
        }
        "manage_window" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("<missing>");
            let app = args.get("app").and_then(Value::as_str).unwrap_or("");
            let target = args.get("target").and_then(Value::as_str).unwrap_or("");
            let mut out = format!("id={call_id} tool={name} action={action}");
            if !app.is_empty() {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!(" app=\"{app}\""));
            }
            if !target.is_empty() {
                let _ = std::fmt::Write::write_fmt(&mut out, format_args!(" target=\"{target}\""));
            }
            out
        }
        "open_url" => {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("<missing>");
            let browser = args.get("browser").and_then(Value::as_str).unwrap_or("");
            if browser.is_empty() {
                format!("id={call_id} tool={name} url=\"{url}\"")
            } else {
                format!("id={call_id} tool={name} browser=\"{browser}\" url=\"{url}\"")
            }
        }
        "launch_or_focus_app" => {
            let app = args
                .get("app_name")
                .or_else(|| args.get("app"))
                .and_then(Value::as_str)
                .unwrap_or("<missing>");
            format!("id={call_id} tool={name} app=\"{app}\"")
        }
        "type_text" => {
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
            let preview = format_safe_typed_preview(text);
            format!("id={call_id} tool={name} text={preview} submit={submit}")
        }
        "press_keys" => {
            let keys: Vec<&str> = args
                .get("keys")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            format!("id={call_id} tool={name} keys=[{}]", keys.join("+"))
        }
        "scroll" => {
            let dir = args
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("down");
            let amount = args.get("amount").and_then(Value::as_i64).unwrap_or(5);
            format!("id={call_id} tool={name} direction={dir} amount={amount}")
        }
        "batch_actions" => {
            let steps: Vec<&str> = args
                .get("steps")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.get("tool").and_then(Value::as_str))
                        .collect()
                })
                .unwrap_or_default();
            format!(
                "id={call_id} tool={name} count={} steps=[{}]",
                steps.len(),
                steps.join(",")
            )
        }
        _ => format!("id={call_id} tool={name}"),
    }
}

/// Execution verdict for a single desktop tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopToolStatus {
    Executed,
    Cancelled,
    AwaitingApproval {
        action_id: String,
        challenge: Box<ApprovalChallenge>,
        reason: String,
    },
    BlockedBySafety {
        reason: String,
    },
    Preempted {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

/// RAII guard arming physical mouse-takeover + `Esc x2` preemption strictly around OS input.
struct ToolExecutionPreemptionGuard<D: DesktopDriver> {
    driver: Arc<D>,
}

impl<D: DesktopDriver> ToolExecutionPreemptionGuard<D> {
    fn arm(driver: Arc<D>) -> Self {
        driver.set_preemption_armed(true);
        Self { driver }
    }
}

impl<D: DesktopDriver> Drop for ToolExecutionPreemptionGuard<D> {
    fn drop(&mut self) {
        self.driver.set_preemption_armed(false);
    }
}

/// RAII guard arming ONLY `Esc x2` preemption during network/vision thinking rounds.
struct ToolEscapePreemptionGuard<D: DesktopDriver> {
    driver: Arc<D>,
}

impl<D: DesktopDriver> ToolEscapePreemptionGuard<D> {
    fn arm(driver: Arc<D>) -> Self {
        driver.set_escape_preemption_armed(true);
        Self { driver }
    }
}

impl<D: DesktopDriver> Drop for ToolEscapePreemptionGuard<D> {
    fn drop(&mut self) {
        self.driver.set_escape_preemption_armed(false);
    }
}

/// Safe, reusable executor translating Gemini Live / Fast Vision tool calls into
/// policy-gated [`Action`]s and live OS driver operations.
pub struct DesktopToolExecutor<D: DesktopDriver> {
    driver: Arc<D>,
    runtime: Arc<BrokerRuntimeState>,
    safety_gate: SafetyGate,
    sensitive_site_guard: SensitiveSiteGuard,
    recursive_share: RecursiveShareAnalyzer,
    commit_guard: TokioMutex<CommitGuard>,
    last_observation: TokioMutex<Option<(Instant, DesktopObservationSnapshot)>>,
    last_typed: TokioMutex<Option<RecentTypeText>>,
    grounder: StdRwLock<Option<Arc<dyn GuiGrounder>>>,
    step_counter: AtomicUsize,
    user_turn_epoch: AtomicU64,
}

impl<D: DesktopDriver + 'static> DesktopToolExecutor<D> {
    pub fn new(driver: Arc<D>, runtime: Arc<BrokerRuntimeState>) -> Self {
        Self {
            driver,
            runtime,
            safety_gate: SafetyGate::new(),
            sensitive_site_guard: SensitiveSiteGuard::new(),
            recursive_share: RecursiveShareAnalyzer::new(),
            commit_guard: TokioMutex::new(CommitGuard::new(60_000)),
            last_observation: TokioMutex::new(None),
            last_typed: TokioMutex::new(None),
            grounder: StdRwLock::new(None),
            step_counter: AtomicUsize::new(0),
            user_turn_epoch: AtomicU64::new(1),
        }
    }

    /// Attaches a dedicated pluggable [`GuiGrounder`] for `click_target` and optional
    /// `click(..., target_label)` refinement.
    #[must_use]
    pub fn with_grounder(self, grounder: Arc<dyn GuiGrounder>) -> Self {
        self.set_grounder(Some(grounder));
        self
    }

    /// Hot-reloads the active [`GuiGrounder`] at runtime (e.g. after `PUT /v1/grounder`).
    pub fn set_grounder(&self, grounder: Option<Arc<dyn GuiGrounder>>) {
        *self
            .grounder
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = grounder;
    }

    /// Returns the currently active [`GuiGrounder`], if any.
    pub fn current_grounder(&self) -> Option<Arc<dyn GuiGrounder>> {
        self.grounder
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Resolves a semantic visual UI target description against the current masked active-monitor
    /// (or cross-monitor target window!) frame through the active [`GuiGrounder`] (or Tier-A A11y
    /// fallback), enforcing password redaction, excluded-vault blocking, 4% screen-width A11y snap,
    /// and negation parity guard.
    pub async fn ground_target_on_observation(
        &self,
        target: &str,
        obs: &DesktopObservationSnapshot,
    ) -> Result<GuiGroundingResult, ToolTranslationError> {
        self.ground_target_on_observation_inner(target, obs)
            .await
            .map(|(res, _)| res)
    }

    #[allow(clippy::too_many_lines)]
    async fn ground_target_on_observation_inner(
        &self,
        target: &str,
        obs: &DesktopObservationSnapshot,
    ) -> Result<(GuiGroundingResult, Option<String>), ToolTranslationError> {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(ToolTranslationError::InvalidArgs(
                "click_target requires non-empty target description".to_owned(),
            ));
        }
        if obs.excluded_vault_active
            || is_excluded_vault_window(&obs.frame.active_app_name, trimmed)
        {
            return Err(ToolTranslationError::SecurityBlocked(format!(
                "refusing to send frame or ground target while excluded password vault '{}' is active",
                obs.frame.active_app_name
            )));
        }

        // Resolve target window across ALL visible monitors FIRST! If the user named a window on
        // another monitor (e.g. "URL bar in Brave" on HDMI-A-1 while DP-1/orca-ide is focused),
        // we MUST NOT match AT-SPI controls from DP-1 or fall back to grounding on DP-1!
        let target_crop = select_target_window_across_monitors(trimmed, obs);
        let is_cross_monitor = target_crop.as_ref().is_some_and(|c| c.cross_monitor);
        if let Some(ref crop) = target_crop
            && is_excluded_vault_window(&crop.app_name, trimmed)
        {
            return Err(ToolTranslationError::SecurityBlocked(format!(
                "refusing to ground target inside excluded password vault '{}'",
                crop.app_name
            )));
        }

        // Security invariant: ONLY redacted masked JPEGs (password boxes blacked out +4px) may
        // EVER be sent to a local or cloud grounder!
        let a11y_hints: Vec<A11yHint> = obs.controls.iter().map(A11yHint::from).collect();

        // Fast Tier-A A11y check first (<5ms, $0) ONLY when targeting the active monitor.
        let a11y_hit = if is_cross_monitor {
            Ok(None)
        } else {
            let a11y_only_req = GuiGroundingRequest {
                target_description: trimmed,
                jpeg_frame: &[],
                image_width: obs.screen_width.max(1),
                image_height: obs.screen_height.max(1),
                monitor_origin_x: obs.monitor_bounds.x,
                monitor_origin_y: obs.monitor_bounds.y,
                monitor_width: obs.monitor_bounds.width.max(1),
                monitor_height: obs.monitor_bounds.height.max(1),
                a11y_candidates: &a11y_hints,
            };
            match_a11y_target(&a11y_only_req)
        };

        let mut used_window_crop = false;
        let mut used_cross_monitor = false;
        let mut grounded_monitor_name = obs.monitor_name.clone();
        let mut grounded_app_name = target_crop.as_ref().map(|c| c.app_name.clone());

        let mut res = match a11y_hit {
            Ok(Some(hit)) => hit,
            Err(GrounderError::PasswordTargetForbidden(lbl)) => {
                let msg = format!("grounder refused password control '{lbl}'");
                self.runtime.log_session(
                    "WARN",
                    "grounder.error",
                    &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                );
                return Err(ToolTranslationError::SecurityBlocked(msg));
            }
            Err(GrounderError::NegationMismatch { target, matched }) => {
                let msg = format!(
                    "negation guard refused grounding '{target}' onto opposite control '{matched}'"
                );
                self.runtime.log_session(
                    "WARN",
                    "grounder.error",
                    &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                );
                return Err(ToolTranslationError::SecurityBlocked(msg));
            }
            Ok(None) | Err(_) => {
                let Some(grounder) = self.current_grounder() else {
                    let msg = format!(
                        "no GUI grounder configured and no exact A11y match for '{trimmed}'"
                    );
                    self.runtime.log_session(
                        "WARN",
                        "grounder.error",
                        &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                    );
                    return Err(ToolTranslationError::InvalidArgs(msg));
                };

                // Window-cropped & cross-monitor grounding: capture the exact window rectangle on
                // the monitor where that window actually lives (same monitor OR another monitor!).
                let mut cropped_res: Option<GuiGroundingResult> = None;
                if let Some(ref crop) = target_crop {
                    let win_rect = crop.bounds;
                    let crop_jpeg_res = self
                        .driver
                        .capture_monitor_region_jpeg(
                            crop.monitor_name.as_deref(),
                            win_rect,
                            1280,
                            80,
                        )
                        .await;
                    match crop_jpeg_res {
                        Ok(Some(crop_jpeg)) if !crop_jpeg.is_empty() => {
                            let (cw, ch) = extract_jpeg_dimensions(&crop_jpeg)
                                .unwrap_or((win_rect.width.max(1), win_rect.height.max(1)));
                            let crop_hints: Vec<A11yHint> = if crop.cross_monitor {
                                Vec::new()
                            } else {
                                a11y_hints
                                    .iter()
                                    .filter(|h| rect_contains_point(win_rect, h.bounds.center()))
                                    .cloned()
                                    .collect()
                            };
                            let crop_req = GuiGroundingRequest {
                                target_description: trimmed,
                                jpeg_frame: &crop_jpeg,
                                image_width: cw,
                                image_height: ch,
                                monitor_origin_x: win_rect.x,
                                monitor_origin_y: win_rect.y,
                                monitor_width: win_rect.width.max(1),
                                monitor_height: win_rect.height.max(1),
                                a11y_candidates: &crop_hints,
                            };
                            match grounder.ground(&crop_req).await {
                                Ok(mut r) => {
                                    let (norm_x, norm_y) = desktop_pixel_to_normalized(
                                        Point { x: r.x, y: r.y },
                                        crop.monitor_bounds,
                                    );
                                    r.normalized_x =
                                        u16::try_from(norm_x.clamp(0, 1000)).unwrap_or(0);
                                    r.normalized_y =
                                        u16::try_from(norm_y.clamp(0, 1000)).unwrap_or(0);
                                    used_window_crop = true;
                                    used_cross_monitor = crop.cross_monitor;
                                    grounded_monitor_name.clone_from(&crop.monitor_name);
                                    cropped_res = Some(r);
                                }
                                Err(GrounderError::PasswordTargetForbidden(lbl)) => {
                                    let msg = format!("grounder refused password control '{lbl}'");
                                    self.runtime.log_session(
                                        "WARN",
                                        "grounder.error",
                                        &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                                    );
                                    return Err(ToolTranslationError::SecurityBlocked(msg));
                                }
                                Err(GrounderError::NegationMismatch { target, matched }) => {
                                    let msg = format!(
                                        "negation guard refused grounding '{target}' onto opposite control '{matched}'"
                                    );
                                    self.runtime.log_session(
                                        "WARN",
                                        "grounder.error",
                                        &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                                    );
                                    return Err(ToolTranslationError::SecurityBlocked(msg));
                                }
                                Err(err) if crop.cross_monitor => {
                                    // NEVER fall back to grounding on the WRONG monitor!
                                    let msg = format!(
                                        "GUI grounder could not locate '{trimmed}' inside '{}' on monitor {}: {err}",
                                        crop.app_name,
                                        crop.monitor_name.as_deref().unwrap_or("other"),
                                    );
                                    self.runtime.log_session(
                                        "WARN",
                                        "grounder.error",
                                        &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                                    );
                                    return Err(ToolTranslationError::InvalidArgs(msg));
                                }
                                Err(err) => {
                                    tracing::debug!(
                                        target = trimmed,
                                        error = %err,
                                        "window-cropped grounding fell back to full monitor"
                                    );
                                }
                            }
                        }
                        Ok(_) | Err(_) if crop.cross_monitor => {
                            let msg = format!(
                                "failed to capture cross-monitor window '{}' on monitor {} for target '{trimmed}'",
                                crop.app_name,
                                crop.monitor_name.as_deref().unwrap_or("other"),
                            );
                            self.runtime.log_session(
                                "WARN",
                                "grounder.error",
                                &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                            );
                            return Err(ToolTranslationError::InvalidArgs(msg));
                        }
                        Ok(_) | Err(_) => {}
                    }
                }

                if let Some(hit) = cropped_res {
                    hit
                } else {
                    grounded_app_name = None;
                    let masked_jpeg = match obs.masked_jpeg.as_ref() {
                        Some(bytes) if !bytes.is_empty() => bytes.clone(),
                        _ => self
                            .driver
                            .capture_masked_jpeg()
                            .await
                            .ok()
                            .flatten()
                            .unwrap_or_default(),
                    };

                    let (img_w, img_h) = extract_jpeg_dimensions(&masked_jpeg)
                        .unwrap_or((obs.screen_width.max(1), obs.screen_height.max(1)));
                    let req = GuiGroundingRequest {
                        target_description: trimmed,
                        jpeg_frame: &masked_jpeg,
                        image_width: img_w,
                        image_height: img_h,
                        monitor_origin_x: obs.monitor_bounds.x,
                        monitor_origin_y: obs.monitor_bounds.y,
                        monitor_width: obs.monitor_bounds.width.max(1),
                        monitor_height: obs.monitor_bounds.height.max(1),
                        a11y_candidates: &a11y_hints,
                    };

                    match grounder.ground(&req).await {
                        Ok(r) => r,
                        Err(GrounderError::PasswordTargetForbidden(lbl)) => {
                            let msg = format!("grounder refused password control '{lbl}'");
                            self.runtime.log_session(
                                "WARN",
                                "grounder.error",
                                &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                            );
                            return Err(ToolTranslationError::SecurityBlocked(msg));
                        }
                        Err(GrounderError::NegationMismatch { target, matched }) => {
                            let msg = format!(
                                "negation guard refused grounding '{target}' onto opposite control '{matched}'"
                            );
                            self.runtime.log_session(
                                "WARN",
                                "grounder.error",
                                &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                            );
                            return Err(ToolTranslationError::SecurityBlocked(msg));
                        }
                        Err(err) => {
                            let msg = format!("GUI grounder could not locate '{trimmed}': {err}");
                            self.runtime.log_session(
                                "WARN",
                                "grounder.error",
                                &format!("target=\"{trimmed}\" reason=\"{msg}\""),
                            );
                            return Err(ToolTranslationError::InvalidArgs(msg));
                        }
                    }
                }
            }
        };

        let grounded_pt = Point { x: res.x, y: res.y };

        // Password blackout & password-control hard guard on the grounded pixel!
        if obs
            .frame
            .blackout_rects
            .iter()
            .any(|r| rect_contains_point(*r, grounded_pt))
        {
            return Err(ToolTranslationError::SecurityBlocked(
                "grounded target falls inside a masked password box".to_owned(),
            ));
        }

        // Preserve 4% screen-width A11y snap + negation parity guard on active-monitor targets
        // (skip when grounded cross-monitor, because `obs.controls` belong to the other monitor!).
        if !used_cross_monitor {
            #[allow(
                clippy::cast_precision_loss,
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss
            )]
            let max_snap_px =
                ((obs.monitor_bounds.width.max(1) as f32) * COORD_SNAP_WIDTH_RATIO).ceil() as u32;

            if let Some(direct_ctrl) = find_control_at_point(&obs.controls, grounded_pt) {
                if direct_ctrl.is_password || direct_ctrl.role == ControlRole::PasswordField {
                    return Err(ToolTranslationError::SecurityBlocked(format!(
                        "grounded target landed on password control '{}'",
                        direct_ctrl.label
                    )));
                }
                if !direct_ctrl.label.trim().is_empty()
                    && !grounder_has_negation_parity(trimmed, &direct_ctrl.label)
                {
                    return Err(ToolTranslationError::SecurityBlocked(format!(
                        "negation guard refused clicking '{}' for target '{}'",
                        direct_ctrl.label, trimmed
                    )));
                }
            }

            // Optional 4% snap to a matching same-polarity A11y control center for crisp accuracy.
            let mut best_snap: Option<(&ControlNode, u32)> = None;
            let query_lower = trimmed.to_ascii_lowercase();
            for ctrl in &obs.controls {
                if !ctrl.enabled
                    || ctrl.is_password
                    || ctrl.role == ControlRole::PasswordField
                    || ctrl.label.trim().is_empty()
                {
                    continue;
                }
                let dist = point_distance_to_rect(grounded_pt, ctrl.bounds);
                if dist > max_snap_px {
                    continue;
                }
                let label_lower = ctrl.label.trim().to_ascii_lowercase();
                let labels_overlap = label_lower == query_lower
                    || label_lower.contains(&query_lower)
                    || query_lower.contains(&label_lower);
                if !labels_overlap {
                    continue;
                }
                if !grounder_has_negation_parity(trimmed, &ctrl.label) {
                    return Err(ToolTranslationError::SecurityBlocked(format!(
                        "negation guard refused snapping '{trimmed}' onto opposite control '{}'",
                        ctrl.label
                    )));
                }
                if best_snap.is_none_or(|(_, d)| dist < d) {
                    best_snap = Some((ctrl, dist));
                }
            }
            if let Some((snapped, _)) = best_snap {
                let center = snapped.bounds.center();
                let (nx, ny) = desktop_pixel_to_normalized(center, obs.monitor_bounds);
                res.x = center.x;
                res.y = center.y;
                res.normalized_x = u16::try_from(nx.clamp(0, 1000)).unwrap_or(0);
                res.normalized_y = u16::try_from(ny.clamp(0, 1000)).unwrap_or(0);
            }
        }

        self.runtime.log_session(
            "INFO",
            "grounder",
            &format!(
                "[grounder] backend={} cropped={} cross_monitor={} monitor={} target=\"{}\" px=({}, {}) norm=({}, {}) latency_ms={:.0}",
                res.backend,
                used_window_crop,
                used_cross_monitor,
                grounded_monitor_name.as_deref().unwrap_or("active"),
                trimmed,
                res.x,
                res.y,
                res.normalized_x,
                res.normalized_y,
                res.latency_ms,
            ),
        );

        Ok((res, grounded_app_name))
    }

    async fn resolve_grounded_tool_args(
        &self,
        name: &str,
        args: &Value,
        obs: &DesktopObservationSnapshot,
    ) -> Result<(String, Value, Option<GuiGroundingResult>), ToolTranslationError> {
        if name == "click_target" {
            let target = extract_click_target_arg(args).ok_or_else(|| {
                let msg = format!(
                    "click_target requires non-empty target string (keys={:?})",
                    args.as_object()
                        .map(|o| o.keys().cloned().collect::<Vec<_>>())
                        .unwrap_or_default()
                );
                self.runtime.log_session("WARN", "grounder.error", &msg);
                ToolTranslationError::InvalidArgs(msg)
            })?;
            let (grounded, target_app) =
                self.ground_target_on_observation_inner(target, obs).await?;
            let mut click_args = json!({
                "x": grounded.normalized_x,
                "y": grounded.normalized_y,
                "target_label": target,
                "_grounded_px_x": grounded.x,
                "_grounded_px_y": grounded.y,
            });
            if let Some(app) = target_app {
                click_args["_grounded_app_name"] = json!(app);
            }
            if let Some(btn) = args.get("button") {
                click_args["button"] = btn.clone();
            }
            if let Some(dc) = args.get("double_click") {
                click_args["double_click"] = dc.clone();
            }
            return Ok(("click".to_owned(), click_args, Some(grounded)));
        }

        // Optional refinement when `click(x, y, target_label)` supplies a non-empty `target_label`
        // and a dedicated grounder is active. Falls back cleanly to supplied `(x, y)` on timeout/unavailable.
        if name == "click"
            && self.current_grounder().is_some()
            && self.runtime.grounder_config().refine_click_with_label
            && let Some(label) = args
                .get("target_label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            match self.ground_target_on_observation_inner(label, obs).await {
                Ok((grounded, target_app)) => {
                    let mut refined = args.clone();
                    if let Some(obj) = refined.as_object_mut() {
                        obj.insert("x".to_owned(), json!(grounded.normalized_x));
                        obj.insert("y".to_owned(), json!(grounded.normalized_y));
                        obj.insert("_grounded_px_x".to_owned(), json!(grounded.x));
                        obj.insert("_grounded_px_y".to_owned(), json!(grounded.y));
                        if let Some(app) = target_app {
                            obj.insert("_grounded_app_name".to_owned(), json!(app));
                        }
                    }
                    return Ok(("click".to_owned(), refined, Some(grounded)));
                }
                Err(ToolTranslationError::SecurityBlocked(reason)) => {
                    return Err(ToolTranslationError::SecurityBlocked(reason));
                }
                Err(ToolTranslationError::InvalidArgs(err)) => {
                    tracing::debug!(
                        target = label,
                        error = %err,
                        "dedicated grounder unavailable for click(target_label); falling back to model (x, y)"
                    );
                }
            }
        }

        Ok((name.to_owned(), args.clone(), None))
    }

    /// Resets the visible step counter (`Step 1: ...`, `Step 2: ...`), bumps the user turn epoch
    /// (allowing intentional re-typing on a new user request), and drops any cached pre-exec
    /// observation at the start of a new turn.
    pub fn reset_step_counter(&self) {
        self.step_counter.store(0, Ordering::Release);
        self.user_turn_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.last_observation.try_lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.last_typed.try_lock() {
            *guard = None;
        }
    }

    /// Seeds the fresh observation cache (for example from a proactive screen streamer capture)
    /// so the very next tool call starts executing immediately with zero redundant pre-capture.
    pub async fn seed_observation(&self, obs: DesktopObservationSnapshot) {
        *self.last_observation.lock().await = Some((Instant::now(), obs));
    }

    async fn acquire_pre_exec_observation(&self) -> Result<DesktopObservationSnapshot, String> {
        {
            let guard = self.last_observation.lock().await;
            if let Some((ts, ref cached)) = *guard
                && ts.elapsed() <= PRE_EXEC_OBS_CACHE_TTL
                && !cached.excluded_vault_active
            {
                let mut obs = cached.clone();
                // Always refresh A11y password/control state (0ms cache hit on Wayland within
                // CAPTURE_CACHE_TTL, and catches newly focused password fields immediately!).
                if let Ok(fresh_controls) = self.driver.focused_controls().await {
                    let pw_rects = symbiosis_os::password_blackout_rects(&fresh_controls);
                    if !pw_rects.is_empty() {
                        obs.frame.blackout_rects.extend(pw_rects);
                    }
                    obs.controls = fresh_controls;
                }
                return Ok(obs);
            }
        }
        capture_desktop_observation(self.driver.as_ref(), false).await
    }

    async fn invalidate_observation_cache(&self) {
        *self.last_observation.lock().await = None;
    }

    /// Executes one tool call (`name`, `args_json`) through the FULL Symbiosis security stack.
    pub async fn execute_tool_call(
        &self,
        call_id: &str,
        name: &str,
        args: &Value,
    ) -> DesktopToolOutcome {
        self.execute_tool_call_checked(call_id, name, args, None, 0)
            .await
    }

    /// Executes one tool call with live [`ToolCancellationRegistry`] enforcement before execution
    /// and between `batch_actions` / compound sub-steps.
    ///
    /// Guarantees every non-executed failure/block/preemption emits a structured `[live_tool.error]`
    /// session log entry so no tool failure ever vanishes silently!
    pub async fn execute_tool_call_checked(
        &self,
        call_id: &str,
        name: &str,
        args: &Value,
        cancel_registry: Option<&ToolCancellationRegistry>,
        enqueued_epoch: u64,
    ) -> DesktopToolOutcome {
        let outcome = self
            .execute_tool_call_inner(call_id, name, args, cancel_registry, enqueued_epoch)
            .await;
        match &outcome.status {
            DesktopToolStatus::Failed { reason } => {
                self.runtime.log_session(
                    "WARN",
                    "live_tool.error",
                    &format!(
                        "id={call_id} tool={name} status=failed latency_ms={} reason=\"{reason}\"",
                        outcome.latency_ms
                    ),
                );
            }
            DesktopToolStatus::BlockedBySafety { reason } => {
                self.runtime.log_session(
                    "WARN",
                    "live_tool.error",
                    &format!(
                        "id={call_id} tool={name} status=blocked_by_safety latency_ms={} reason=\"{reason}\"",
                        outcome.latency_ms
                    ),
                );
            }
            DesktopToolStatus::Preempted { reason } => {
                self.runtime.log_session(
                    "INFO",
                    "live_tool.error",
                    &format!(
                        "id={call_id} tool={name} status=preempted latency_ms={} reason=\"{reason}\"",
                        outcome.latency_ms
                    ),
                );
            }
            DesktopToolStatus::Executed
            | DesktopToolStatus::Cancelled
            | DesktopToolStatus::AwaitingApproval { .. } => {}
        }
        outcome
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_tool_call_inner(
        &self,
        call_id: &str,
        name: &str,
        args: &Value,
        cancel_registry: Option<&ToolCancellationRegistry>,
        enqueued_epoch: u64,
    ) -> DesktopToolOutcome {
        let started = Instant::now();
        let now_ms = unix_now_ms();
        let step_num = self.step_counter.fetch_add(1, Ordering::AcqRel) + 1;

        // 0. Check tool cancellation BEFORE doing any work or OS mutation!
        if cancel_registry.is_some_and(|reg| reg.is_cancelled(call_id, enqueued_epoch)) {
            self.runtime.log_session(
                "INFO",
                "live_tool.skipped",
                &format!("step={step_num} id={call_id} tool={name} reason=cancelled"),
            );
            return DesktopToolOutcome {
                tool_name: name.to_owned(),
                call_id: call_id.to_owned(),
                status: DesktopToolStatus::Cancelled,
                step_label: format!("Step {step_num}: Cancelled"),
                response_json: json!({
                    "ok": false,
                    "status": "cancelled",
                    "reason": "Tool call was cancelled before execution"
                }),
                post_frame_jpeg: None,
                post_live_stream_jpeg: None,
                latency_ms: elapsed_ms(started),
            };
        }

        // 1. Check preemption / emergency stop before doing anything.
        if self.runtime.mode() == Mode::Preempted || self.driver.poll_preemption().await.is_some() {
            let _ = self.driver.release_all_owned_inputs().await;
            let reason = "Preempted by user stop or hardware takeover".to_owned();
            return DesktopToolOutcome {
                tool_name: name.to_owned(),
                call_id: call_id.to_owned(),
                status: DesktopToolStatus::Preempted {
                    reason: reason.clone(),
                },
                step_label: format!("Step {step_num}: Stopped"),
                response_json: json!({
                    "ok": false,
                    "status": "preempted",
                    "reason": reason
                }),
                post_frame_jpeg: None,
                post_live_stream_jpeg: None,
                latency_ms: elapsed_ms(started),
            };
        }

        // 1b. Handle `batch_actions` (1..=5 sequential steps in ONE round-trip!).
        if name == "batch_actions" {
            return self
                .execute_batch_actions(
                    call_id,
                    args,
                    step_num,
                    started,
                    cancel_registry,
                    enqueued_epoch,
                )
                .await;
        }

        // 2. Handle pure read/wait tools first without OS mutations.
        if name == "read_screen_elements" {
            let label = format!("Step {step_num}: Reading screen elements…");
            self.publish_step_progress(&label);
            return match capture_desktop_observation(self.driver.as_ref(), true).await {
                Ok(obs) => {
                    *self.last_observation.lock().await = Some((Instant::now(), obs.clone()));
                    let mut resp = obs.to_observation_json();
                    resp["ok"] = json!(true);
                    resp["step"] = json!(step_num);
                    DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Executed,
                        step_label: label,
                        response_json: resp,
                        post_frame_jpeg: obs.masked_jpeg,
                        post_live_stream_jpeg: obs.live_stream_jpeg,
                        latency_ms: elapsed_ms(started),
                    }
                }
                Err(reason) => DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: label,
                    response_json: json!({ "ok": false, "status": "failed", "reason": reason }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                },
            };
        }

        if name == "wait_and_look" {
            let wait_ms = args
                .get("ms")
                .and_then(Value::as_u64)
                .unwrap_or(500)
                .clamp(200, 2_000);
            let label = format!("Step {step_num}: Waiting {wait_ms}ms for screen…");
            self.publish_step_progress(&label);
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            if cancel_registry.is_some_and(|reg| reg.is_cancelled(call_id, enqueued_epoch)) {
                self.runtime.log_session(
                    "INFO",
                    "live_tool.skipped",
                    &format!("step={step_num} id={call_id} tool={name} reason=cancelled"),
                );
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Cancelled,
                    step_label: format!("Step {step_num}: Cancelled"),
                    response_json: json!({
                        "ok": false,
                        "status": "cancelled",
                        "reason": "Cancelled while waiting"
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
            if self.runtime.mode() == Mode::Preempted
                || self.driver.poll_preemption().await.is_some()
            {
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Preempted {
                        reason: "Preempted while waiting".to_owned(),
                    },
                    step_label: format!("Step {step_num}: Stopped"),
                    response_json: json!({
                        "ok": false,
                        "status": "preempted",
                        "reason": "Preempted while waiting"
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
            return match capture_desktop_observation(self.driver.as_ref(), true).await {
                Ok(obs) => {
                    *self.last_observation.lock().await = Some((Instant::now(), obs.clone()));
                    let mut resp = obs.to_observation_json();
                    resp["ok"] = json!(true);
                    resp["waited_ms"] = json!(wait_ms);
                    resp["step"] = json!(step_num);
                    DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Executed,
                        step_label: label,
                        response_json: resp,
                        post_frame_jpeg: obs.masked_jpeg,
                        post_live_stream_jpeg: obs.live_stream_jpeg,
                        latency_ms: elapsed_ms(started),
                    }
                }
                Err(reason) => DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: label,
                    response_json: json!({ "ok": false, "status": "failed", "reason": reason }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                },
            };
        }

        // 3. Reuse fresh observation (<1.5s from previous step) or capture on demand (<1ms cache hit!).
        let obs = match self.acquire_pre_exec_observation().await {
            Ok(o) => o,
            Err(reason) => {
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Capture unavailable"),
                    response_json: json!({ "ok": false, "status": "failed", "reason": reason }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
        };

        // Re-check cancellation right before translating/executing in case cancel arrived during capture.
        if cancel_registry.is_some_and(|reg| reg.is_cancelled(call_id, enqueued_epoch)) {
            self.runtime.log_session(
                "INFO",
                "live_tool.skipped",
                &format!("step={step_num} id={call_id} tool={name} reason=cancelled"),
            );
            return DesktopToolOutcome {
                tool_name: name.to_owned(),
                call_id: call_id.to_owned(),
                status: DesktopToolStatus::Cancelled,
                step_label: format!("Step {step_num}: Cancelled"),
                response_json: json!({
                    "ok": false,
                    "status": "cancelled",
                    "reason": "Tool call was cancelled before execution"
                }),
                post_frame_jpeg: None,
                post_live_stream_jpeg: None,
                latency_ms: elapsed_ms(started),
            };
        }

        // 3b. Dedicated two-phase `open_url` with browser focus verification and Profile Picker
        //     detection (never blindly sends Ctrl+T into a Profile Picker or wrong window!).
        if name == "open_url" {
            return self
                .execute_open_url(
                    call_id,
                    args,
                    &obs,
                    step_num,
                    started,
                    now_ms,
                    cancel_registry,
                    enqueued_epoch,
                )
                .await;
        }

        // 4. Resolve semantic targets via pluggable GuiGrounder (click_target or labeled click)
        //    and translate tool call into typed Symbiosis Action(s) + human step summary.
        let (effective_tool, effective_args, grounded_info) =
            match self.resolve_grounded_tool_args(name, args, &obs).await {
                Ok(v) => v,
                Err(ToolTranslationError::SecurityBlocked(reason)) => {
                    self.record_blocked_verdict(call_id, &reason, now_ms);
                    return DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::BlockedBySafety {
                            reason: reason.clone(),
                        },
                        step_label: format!("Step {step_num}: Blocked by safety"),
                        response_json: json!({
                            "ok": false,
                            "status": "blocked_by_safety",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }
                Err(ToolTranslationError::InvalidArgs(reason)) => {
                    return DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Failed {
                            reason: reason.clone(),
                        },
                        step_label: format!("Step {step_num}: Target not found"),
                        response_json: json!({
                            "ok": false,
                            "status": "grounding_failed",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }
            };

        let plan = match translate_tool_call(&effective_tool, &effective_args, &obs, step_num) {
            Ok(p) => p,
            Err(ToolTranslationError::SecurityBlocked(reason)) => {
                self.record_blocked_verdict(call_id, &reason, now_ms);
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked by safety"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
            Err(ToolTranslationError::InvalidArgs(reason)) => {
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Invalid tool arguments"),
                    response_json: json!({
                        "ok": false,
                        "status": "invalid_arguments",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
        };

        let safety_policy = self.runtime.safety().safety;
        let excluded_apps = self.runtime.config().config.excluded_apps;

        // 5. Evaluate EVERY action in the plan through the FULL security stack BEFORE executing ANY!
        for step_op in &plan.ops {
            let action = step_op.as_policy_action(&obs);
            if let Some(target) = &action.target {
                let target_lower = target.app_name.to_ascii_lowercase();
                if is_excluded_vault_window(&target.app_name, target.label.as_deref().unwrap_or(""))
                    || excluded_apps.iter().any(|ex| {
                        !ex.trim().is_empty() && target_lower.contains(&ex.to_ascii_lowercase())
                    })
                {
                    let reason = format!(
                        "action blocked by SafetyGate: excluded privacy/vault app '{}'",
                        target.app_name
                    );
                    self.record_blocked_verdict(&action.id, &reason, now_ms);
                    return DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::BlockedBySafety {
                            reason: reason.clone(),
                        },
                        step_label: format!("Step {step_num}: Blocked (excluded vault app)"),
                        response_json: json!({
                            "ok": false,
                            "status": "blocked_by_safety",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }
            }

            // RecursiveShareAnalyzer check (prevents nested Zoom/Meet/OBS/VNC spoof clicks).
            let mut active_surfaces = Vec::new();
            if let Some(kind) = self.recursive_share.classify_surface(
                &obs.frame.active_app_name,
                &obs.active_window,
                action.target.as_ref().and_then(|t| t.domain.as_deref()),
            ) {
                active_surfaces.push(SharedSurface {
                    window_id: obs.frame.active_window_id.clone(),
                    app_name: obs.frame.active_app_name.clone(),
                    window_title: obs.active_window.clone(),
                    domain: action.target.as_ref().and_then(|t| t.domain.clone()),
                    bounds: Rect {
                        x: 0,
                        y: 0,
                        width: obs.screen_width.max(1),
                        height: obs.screen_height.max(1),
                    },
                    kind,
                });
            }
            if let RecursiveShareVerdict::Blocked { reason, .. } = self
                .recursive_share
                .analyze_action(&action, &active_surfaces)
            {
                let full_reason = format!("blocked by RecursiveShareAnalyzer: {reason}");
                self.record_blocked_verdict(&action.id, &full_reason, now_ms);
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: full_reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked (shared screen)"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": full_reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            let decision = self
                .safety_gate
                .evaluate_with_config(&action, &safety_policy);
            let target_sensitive = action
                .target
                .as_ref()
                .map(|t| self.sensitive_site_guard.evaluate_target(t));
            let frame_sensitive = self
                .sensitive_site_guard
                .evaluate(None, Some(&obs.frame.active_app_name));
            let requires_approval = decision.requires_human_approval
                || target_sensitive.as_ref().is_some_and(
                    symbiosis_policy::SensitiveSiteDecision::requires_hard_confirmation,
                )
                || frame_sensitive.requires_hard_confirmation();

            self.runtime.publish(BrokerStreamEvent::SafetyVerdict {
                action_id: action.id.clone(),
                risk_tier: decision.risk_tier,
                allowed: !decision.is_blocked(),
                requires_human_approval: requires_approval,
                reasons: decision.reasons.clone(),
                timestamp_ms: now_ms,
            });
            self.runtime.log_session(
                "INFO",
                "safety.decision",
                &format!(
                    "action={} kind={:?} risk={:?} verdict={} reason=\"{}\"",
                    action.id,
                    action.kind,
                    decision.risk_tier,
                    if decision.is_blocked() {
                        "deny"
                    } else if requires_approval {
                        "require_approval"
                    } else {
                        "allow"
                    },
                    if decision.reasons.is_empty() {
                        "allowed".to_owned()
                    } else {
                        decision.reasons.join("; ")
                    }
                ),
            );

            if decision.is_blocked() {
                let reason = format!(
                    "action blocked by L0 SafetyGate: {}",
                    decision.reasons.join("; ")
                );
                self.record_replay_step(
                    &obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "Blocked (L0 SafetyGate)",
                    started,
                );
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked by safety"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            // In Guide / DryRun / Observe modes, NEVER send OS input!
            if matches!(
                safety_policy.mode,
                symbiosis_protocol::ApprovalProfile::DryRun
                    | symbiosis_protocol::ApprovalProfile::Guide
            ) || self.runtime.mode() == Mode::Observe
            {
                let reason = format!(
                    "execution paused because safety profile is {:?} (read-only/guide)",
                    safety_policy.mode
                );
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Skipped ({:?})", safety_policy.mode),
                    response_json: json!({
                        "ok": false,
                        "status": "dry_run_only",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            if requires_approval {
                let challenge = build_tool_approval_challenge(&action, &obs.frame, now_ms);
                let reason = if decision.reasons.is_empty() {
                    format!("Risky action {:?} requires your confirmation", action.kind)
                } else {
                    decision.reasons.join("; ")
                };
                self.runtime
                    .register_pending_approval(challenge.clone(), action.clone());
                self.runtime.publish_voice_state(
                    "idle",
                    Some(&format!("Approval needed: {}", challenge.summary)),
                );
                self.record_replay_step(
                    &obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "AwaitingApproval",
                    started,
                );
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::AwaitingApproval {
                        action_id: action.id.clone(),
                        challenge: Box::new(challenge),
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Waiting for your approval"),
                    response_json: json!({
                        "ok": false,
                        "status": "awaiting_user_approval",
                        "action_id": action.id,
                        "reason": reason,
                        "instruction": "Tell the user briefly that you are ready and ask them to click Allow on screen."
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            // Anti-double-submit CommitGuard check.
            if let Err(commit_err) = self
                .commit_guard
                .lock()
                .await
                .check_and_record(&action, now_ms)
            {
                let reason = format!("commit guard blocked duplicate submit: {commit_err}");
                self.record_replay_step(
                    &obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "Blocked (CommitGuard)",
                    started,
                );
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked (duplicate submit)"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
        }

        // 5b. Short-window idempotency guard for `type_text` (prevents duplicate typing into
        //     the same active window & focused field within 4s of the exact same user turn!).
        let focused_control_id = obs
            .controls
            .iter()
            .find(|c| c.focused)
            .map(|c| c.id.clone());
        let current_turn_epoch = self.user_turn_epoch.load(Ordering::Acquire);
        if name == "type_text"
            && let Some(raw_text) = args.get("text").and_then(Value::as_str)
        {
            let dup_elapsed_ms = {
                let guard = self.last_typed.lock().await;
                guard.as_ref().and_then(|prev| {
                    (prev.typed_at.elapsed() <= TYPE_TEXT_DEDUP_WINDOW
                        && prev.text == raw_text
                        && prev.active_window_id == obs.frame.active_window_id
                        && prev.focused_control_id == focused_control_id
                        && prev.user_turn_epoch == current_turn_epoch)
                        .then(|| u64::try_from(prev.typed_at.elapsed().as_millis()).unwrap_or(0))
                })
            };
            if let Some(ago_ms) = dup_elapsed_ms {
                let char_count = raw_text.chars().count();
                self.runtime.log_session(
                    "INFO",
                    "live_tool.dedup",
                    &format!(
                        "step={step_num} id={call_id} tool=type_text len={char_count} ago_ms={ago_ms} active_window=\"{}\" reason=duplicate_within_window",
                        obs.active_window
                    ),
                );
                let mut resp_json = obs.to_observation_json();
                resp_json["ok"] = json!(true);
                resp_json["status"] = json!("duplicate_skipped");
                resp_json["already_typed"] = json!(true);
                resp_json["typed_chars"] = json!(char_count);
                resp_json["step"] = json!(step_num);
                resp_json["note"] = json!(format!(
                    "Identical text ({char_count} chars) was already typed into this same field {ago_ms}ms ago; skipped duplicate typing."
                ));
                resp_json["latency_ms"] = json!(elapsed_ms(started));
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Executed,
                    step_label: format!("Step {step_num}: Already typed (skipped duplicate)"),
                    response_json: resp_json,
                    post_frame_jpeg: obs.masked_jpeg,
                    post_live_stream_jpeg: obs.live_stream_jpeg,
                    latency_ms: elapsed_ms(started),
                };
            }
        }

        // 6. Publish live step progress to Small Mode, Large Mode, and Dynamic Island!
        self.publish_step_progress(&plan.step_label);
        self.runtime.log_session(
            "INFO",
            "live_tool.exec",
            &format!(
                "step={step_num} id={call_id} tool={name} summary=\"{}\"",
                plan.step_label
            ),
        );

        // 7. Snapshot immediate pre-click baseline (primes LumaGrid right before click so
        //    animated pages do not pollute click visual diff!) and execute OS input(s) with
        //    pointer preemption strictly around pointer/keyboard ops (WM/app-launch ops arm
        //    Esc×2 only so compositor focus/cursor warps NEVER falsely preempt the next step!).
        let is_click_action = matches!(name, "click" | "click_target");
        let (before_window, before_title, before_pixel_hash) = if is_click_action {
            let redactor = PrivacyRedactor::new();
            if let Ok(pre_frame) = self.driver.capture_frame().await {
                let win = if is_excluded_vault_window(
                    &pre_frame.active_app_name,
                    &pre_frame.active_window_id,
                ) {
                    "[REDACTED PASSWORD VAULT]".to_owned()
                } else {
                    redactor.redact(&pre_frame.active_app_name).redacted_text
                };
                let title = if is_excluded_vault_window(
                    &pre_frame.active_app_name,
                    &pre_frame.active_window_id,
                ) {
                    String::new()
                } else {
                    redactor
                        .redact(&pre_frame.active_window_title)
                        .redacted_text
                };
                (win, title, pre_frame.signature.pixel_hash)
            } else {
                (
                    obs.active_window.clone(),
                    obs.active_window_title.clone(),
                    obs.frame.signature.pixel_hash.clone(),
                )
            }
        } else {
            (
                obs.active_window.clone(),
                obs.active_window_title.clone(),
                obs.frame.signature.pixel_hash.clone(),
            )
        };

        self.invalidate_observation_cache().await;
        let uses_pointer_or_keyboard = plan.ops.iter().any(|op| {
            !matches!(
                op,
                ToolOp::ManageWindow { .. }
                    | ToolOp::DriverAction(Action {
                        kind: ActionKind::LaunchApp | ActionKind::FocusWindow | ActionKind::Observe,
                        ..
                    })
            )
        });
        let mut window_outcome: Option<WindowManagementOutcome> = None;
        {
            let _ptr_guard = uses_pointer_or_keyboard
                .then(|| ToolExecutionPreemptionGuard::arm(Arc::clone(&self.driver)));
            let _esc_guard = (!uses_pointer_or_keyboard)
                .then(|| ToolEscapePreemptionGuard::arm(Arc::clone(&self.driver)));
            for (idx, op) in plan.ops.iter().enumerate() {
                if cancel_registry.is_some_and(|reg| reg.is_cancelled(call_id, enqueued_epoch)) {
                    let _ = self.driver.release_all_owned_inputs().await;
                    self.runtime.log_session(
                        "INFO",
                        "live_tool.skipped",
                        &format!(
                            "step={step_num} id={call_id} tool={name} op={idx} reason=cancelled"
                        ),
                    );
                    return DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Cancelled,
                        step_label: format!("Step {step_num}: Cancelled"),
                        response_json: json!({
                            "ok": false,
                            "status": "cancelled",
                            "reason": "Cancelled mid-execution"
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }
                if self.runtime.mode() == Mode::Preempted
                    || self.driver.poll_preemption().await.is_some()
                {
                    let _ = self.driver.release_all_owned_inputs().await;
                    return DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Preempted {
                            reason: "Preempted by physical user input".to_owned(),
                        },
                        step_label: format!("Step {step_num}: Stopped"),
                        response_json: json!({
                            "ok": false,
                            "status": "preempted",
                            "reason": "Preempted by physical user input"
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }

                let exec_res = match op {
                    ToolOp::MoveCursor { point, .. } => self.driver.move_cursor(*point).await,
                    ToolOp::DriverAction(act) => self.driver.execute(act).await,
                    ToolOp::ManageWindow { request, .. } => {
                        match self.driver.manage_window(request).await {
                            Ok(wm_out) => {
                                window_outcome = Some(wm_out);
                                Ok(())
                            }
                            Err(err) => Err(err),
                        }
                    }
                };
                if let Err(err) = exec_res {
                    let err_lower = err.to_string().to_ascii_lowercase();
                    if err_lower.contains("preempted") {
                        let _ = self.driver.release_all_owned_inputs().await;
                        return DesktopToolOutcome {
                            tool_name: name.to_owned(),
                            call_id: call_id.to_owned(),
                            status: DesktopToolStatus::Preempted {
                                reason: "Preempted by physical user input".to_owned(),
                            },
                            step_label: format!("Step {step_num}: Stopped"),
                            response_json: json!({
                                "ok": false,
                                "status": "preempted",
                                "reason": "Preempted by physical user input"
                            }),
                            post_frame_jpeg: None,
                            post_live_stream_jpeg: None,
                            latency_ms: elapsed_ms(started),
                        };
                    }
                    let reason = format!("OS execution failed: {err}");
                    let primary = op.as_policy_action(&obs);
                    self.record_replay_step(
                        &obs,
                        &primary,
                        RiskTier::Standard,
                        &reason,
                        "Failed",
                        started,
                    );
                    let fresh_on_err = if matches!(op, ToolOp::ManageWindow { .. }) {
                        capture_desktop_observation(self.driver.as_ref(), true)
                            .await
                            .ok()
                    } else {
                        None
                    };
                    let mut resp = fresh_on_err.as_ref().map_or_else(
                        || json!({}),
                        DesktopObservationSnapshot::to_observation_json,
                    );
                    resp["ok"] = json!(false);
                    resp["status"] = json!("failed");
                    resp["reason"] = json!(reason);
                    resp["latency_ms"] = json!(elapsed_ms(started));
                    return DesktopToolOutcome {
                        tool_name: name.to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Failed { reason },
                        step_label: plan.step_label,
                        response_json: resp,
                        post_frame_jpeg: fresh_on_err.as_ref().and_then(|f| f.masked_jpeg.clone()),
                        post_live_stream_jpeg: fresh_on_err.and_then(|f| f.live_stream_jpeg),
                        latency_ms: elapsed_ms(started),
                    };
                }

                // Crisp inter-op settle for compound tools like `open_url` (focus -> Ctrl+T -> type -> Enter).
                if idx + 1 < plan.ops.len() {
                    let inter_ms = match op {
                        ToolOp::DriverAction(a)
                            if matches!(
                                a.kind,
                                ActionKind::LaunchApp | ActionKind::FocusWindow
                            ) =>
                        {
                            60
                        }
                        ToolOp::DriverAction(a) if a.kind == ActionKind::KeyChord => 60,
                        _ => 30,
                    };
                    tokio::time::sleep(Duration::from_millis(inter_ms)).await;
                }
            }
        }

        // Track/clear recent `type_text` idempotency state cleanly.
        if name == "type_text"
            && let Some(raw_text) = args.get("text").and_then(Value::as_str)
        {
            *self.last_typed.lock().await = Some(RecentTypeText {
                typed_at: Instant::now(),
                text: raw_text.to_owned(),
                active_window_id: obs.frame.active_window_id.clone(),
                focused_control_id,
                user_turn_epoch: current_turn_epoch,
            });
        } else if matches!(
            name,
            "click" | "click_target" | "launch_or_focus_app" | "manage_window" | "press_keys"
        ) {
            *self.last_typed.lock().await = None;
        }

        // 8. Snappy post-action settle (40-80ms) and fresh screen + A11y re-observation!
        if plan.post_settle_ms > 0 {
            tokio::time::sleep(Duration::from_millis(plan.post_settle_ms)).await;
        }
        let mut post_obs = capture_desktop_observation(self.driver.as_ref(), true).await;

        // Post-focus verification for `launch_or_focus_app`: NEVER claim success if focus stayed
        // on the wrong window (e.g. `foot` terminal)! Retry once after 150ms for cold launches,
        // then return an honest `focus_failed` outcome with a fresh screenshot so Gemini adapts.
        if name == "launch_or_focus_app"
            && let Some(requested_app) = args
                .get("app_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let matches_now = post_obs.as_ref().is_ok_and(|fresh| {
                active_window_matches_app_name(
                    &fresh.frame.active_app_name,
                    &fresh.frame.active_window_title,
                    requested_app,
                )
            });
            if !matches_now {
                tokio::time::sleep(Duration::from_millis(150)).await;
                post_obs = capture_desktop_observation(self.driver.as_ref(), true).await;
            }
            if let Ok(fresh) = post_obs.as_ref()
                && !active_window_matches_app_name(
                    &fresh.frame.active_app_name,
                    &fresh.frame.active_window_title,
                    requested_app,
                )
            {
                let fresh = fresh.clone();
                *self.last_observation.lock().await = Some((Instant::now(), fresh.clone()));
                let primary_action = plan.ops.first().map_or_else(
                    || Action {
                        id: format!("tool-{call_id}"),
                        kind: ActionKind::LaunchApp,
                        target: None,
                        payload: Some(requested_app.to_owned()),
                        origin: Origin::Model,
                        semantic_tags: vec!["live_tool".to_owned()],
                    },
                    |o| o.as_policy_action(&obs),
                );
                let reason = format!(
                    "focus did not switch to '{requested_app}'; active window is still '{}' (title=\"{}\")",
                    fresh.active_window, fresh.active_window_title
                );
                self.record_replay_step(
                    &obs,
                    &primary_action,
                    RiskTier::Standard,
                    &reason,
                    "FocusFailed",
                    started,
                );
                let mut resp_json = fresh.to_observation_json();
                resp_json["ok"] = json!(false);
                resp_json["status"] = json!("focus_failed");
                resp_json["requested_app"] = json!(requested_app);
                resp_json["reason"] = json!(reason);
                resp_json["instruction"] = json!(
                    "Focus did not switch to the requested app. Do NOT send key chords or claim it opened; retry focusing or inform the user honestly."
                );
                resp_json["latency_ms"] = json!(elapsed_ms(started));
                return DesktopToolOutcome {
                    tool_name: name.to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed { reason },
                    step_label: format!("Step {step_num}: Could not focus {requested_app}"),
                    response_json: resp_json,
                    post_frame_jpeg: fresh.masked_jpeg,
                    post_live_stream_jpeg: fresh.live_stream_jpeg,
                    latency_ms: elapsed_ms(started),
                };
            }
        }

        if let Ok(ref fresh) = post_obs {
            *self.last_observation.lock().await = Some((Instant::now(), fresh.clone()));
        }

        let primary_action = plan.ops.first().map_or_else(
            || Action {
                id: format!("tool-{call_id}"),
                kind: ActionKind::Observe,
                target: None,
                payload: Some(name.to_owned()),
                origin: Origin::Model,
                semantic_tags: vec!["live_tool".to_owned()],
            },
            |o| o.as_policy_action(&obs),
        );
        self.record_replay_step_with_grounding(
            &obs,
            &primary_action,
            RiskTier::Standard,
            "Allowed",
            "Executed",
            started,
            grounded_info.as_ref(),
        );

        let click_verification = if is_click_action {
            post_obs.as_ref().ok().map(|fresh| {
                compute_click_visual_verification(
                    &before_window,
                    &before_title,
                    &before_pixel_hash,
                    fresh,
                )
            })
        } else {
            None
        };

        let profile_picker_detected = name == "launch_or_focus_app"
            && post_obs.as_ref().is_ok_and(|fresh| {
                detect_browser_profile_picker(
                    &fresh.frame.active_app_name,
                    &fresh.frame.active_window_title,
                    &fresh.controls,
                )
                .is_some()
            });

        let (mut resp_json, post_jpeg, post_live_jpeg) = match post_obs {
            Ok(fresh) => {
                let mut val = fresh.to_observation_json();
                val["ok"] = json!(true);
                val["step"] = json!(step_num);
                val["summary"] = json!(plan.step_label);
                (val, fresh.masked_jpeg, fresh.live_stream_jpeg)
            }
            Err(_) => (
                json!({
                    "ok": true,
                    "step": step_num,
                    "summary": plan.step_label,
                    "active_window": obs.active_window,
                }),
                None,
                None,
            ),
        };
        if let Some(ref cv) = click_verification {
            resp_json["window_title_before"] = json!(cv.window_title_before);
            resp_json["window_title_after"] = json!(cv.window_title_after);
            resp_json["window_title_changed"] = json!(cv.window_title_changed);
            resp_json["visual_changed"] = json!(cv.visual_changed);
            resp_json["visual_diff_pct"] = json!(cv.visual_diff_pct);
        }
        if profile_picker_detected {
            resp_json["profile_picker_detected"] = json!(true);
        }
        if let Some(ref gr) = grounded_info {
            resp_json["grounder"] = json!({
                "backend": gr.backend,
                "x": gr.x,
                "y": gr.y,
                "normalized_x": gr.normalized_x,
                "normalized_y": gr.normalized_y,
                "confidence": gr.confidence,
                "latency_ms": gr.latency_ms,
            });
        }
        if let Some(ref wm) = window_outcome {
            resp_json["window_result"] = json!(wm);
            resp_json["summary"] = json!(wm.summary);
        }
        if name == "type_text"
            && let Some(raw_text) = args.get("text").and_then(Value::as_str)
        {
            resp_json["typed_chars"] = json!(raw_text.chars().count());
            resp_json["already_typed"] = json!(true);
            resp_json["submitted"] =
                json!(args.get("submit").and_then(Value::as_bool).unwrap_or(false));
        }
        resp_json["latency_ms"] = json!(elapsed_ms(started));

        let visual_suffix = click_verification.as_ref().map_or_else(String::new, |cv| {
            format!(
                " title_changed={} visual_changed={} visual_diff_pct={:.2}",
                cv.window_title_changed, cv.visual_changed, cv.visual_diff_pct
            )
        });
        self.runtime.log_session(
            "INFO",
            "live_tool.done",
            &format!(
                "step={step_num} id={call_id} tool={name} ok=true status=executed latency_ms={} monitor={} active_window=\"{}\" window_title=\"{}\"{visual_suffix}",
                elapsed_ms(started),
                resp_json
                    .get("monitor_name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
                resp_json
                    .get("active_window")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                resp_json
                    .get("window_title")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            ),
        );

        DesktopToolOutcome {
            tool_name: name.to_owned(),
            call_id: call_id.to_owned(),
            status: DesktopToolStatus::Executed,
            step_label: plan.step_label,
            response_json: resp_json,
            post_frame_jpeg: post_jpeg,
            post_live_stream_jpeg: post_live_jpeg,
            latency_ms: elapsed_ms(started),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_open_url(
        &self,
        call_id: &str,
        args: &Value,
        obs: &DesktopObservationSnapshot,
        step_num: usize,
        started: Instant,
        now_ms: u64,
        cancel_registry: Option<&ToolCancellationRegistry>,
        enqueued_epoch: u64,
    ) -> DesktopToolOutcome {
        let plan = match translate_tool_call("open_url", args, obs, step_num) {
            Ok(p) => p,
            Err(ToolTranslationError::SecurityBlocked(reason)) => {
                self.record_blocked_verdict(call_id, &reason, now_ms);
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked by safety"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
            Err(ToolTranslationError::InvalidArgs(reason)) => {
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Invalid tool arguments"),
                    response_json: json!({
                        "ok": false,
                        "status": "invalid_arguments",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
        };

        let browser = plan
            .ops
            .first()
            .and_then(|op| match op {
                ToolOp::DriverAction(a) => a.payload.clone(),
                ToolOp::MoveCursor { .. } | ToolOp::ManageWindow { .. } => None,
            })
            .unwrap_or_else(|| infer_browser_name(&obs.frame.active_app_name));
        let validated_url = plan
            .ops
            .get(2)
            .and_then(|op| match op {
                ToolOp::DriverAction(a) => a.payload.clone(),
                ToolOp::MoveCursor { .. } | ToolOp::ManageWindow { .. } => None,
            })
            .unwrap_or_default();

        // 1. Evaluate ALL ops in the open_url plan through the FULL security stack first!
        let safety_policy = self.runtime.safety().safety;
        let excluded_apps = self.runtime.config().config.excluded_apps;
        for step_op in &plan.ops {
            let action = step_op.as_policy_action(obs);
            if let Some(target) = &action.target {
                let target_lower = target.app_name.to_ascii_lowercase();
                if is_excluded_vault_window(&target.app_name, target.label.as_deref().unwrap_or(""))
                    || excluded_apps.iter().any(|ex| {
                        !ex.trim().is_empty() && target_lower.contains(&ex.to_ascii_lowercase())
                    })
                {
                    let reason = format!(
                        "action blocked by SafetyGate: excluded privacy/vault app '{}'",
                        target.app_name
                    );
                    self.record_blocked_verdict(&action.id, &reason, now_ms);
                    return DesktopToolOutcome {
                        tool_name: "open_url".to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::BlockedBySafety {
                            reason: reason.clone(),
                        },
                        step_label: format!("Step {step_num}: Blocked (excluded vault app)"),
                        response_json: json!({
                            "ok": false,
                            "status": "blocked_by_safety",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }
            }

            let mut active_surfaces = Vec::new();
            if let Some(kind) = self.recursive_share.classify_surface(
                &obs.frame.active_app_name,
                &obs.active_window,
                action.target.as_ref().and_then(|t| t.domain.as_deref()),
            ) {
                active_surfaces.push(SharedSurface {
                    window_id: obs.frame.active_window_id.clone(),
                    app_name: obs.frame.active_app_name.clone(),
                    window_title: obs.active_window.clone(),
                    domain: action.target.as_ref().and_then(|t| t.domain.clone()),
                    bounds: Rect {
                        x: 0,
                        y: 0,
                        width: obs.screen_width.max(1),
                        height: obs.screen_height.max(1),
                    },
                    kind,
                });
            }
            if let RecursiveShareVerdict::Blocked { reason, .. } = self
                .recursive_share
                .analyze_action(&action, &active_surfaces)
            {
                let full_reason = format!("blocked by RecursiveShareAnalyzer: {reason}");
                self.record_blocked_verdict(&action.id, &full_reason, now_ms);
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: full_reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked (shared screen)"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": full_reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            let decision = self
                .safety_gate
                .evaluate_with_config(&action, &safety_policy);
            let target_sensitive = action
                .target
                .as_ref()
                .map(|t| self.sensitive_site_guard.evaluate_target(t));
            let frame_sensitive = self
                .sensitive_site_guard
                .evaluate(None, Some(&obs.frame.active_app_name));
            let requires_approval = decision.requires_human_approval
                || target_sensitive.as_ref().is_some_and(
                    symbiosis_policy::SensitiveSiteDecision::requires_hard_confirmation,
                )
                || frame_sensitive.requires_hard_confirmation();

            self.runtime.publish(BrokerStreamEvent::SafetyVerdict {
                action_id: action.id.clone(),
                risk_tier: decision.risk_tier,
                allowed: !decision.is_blocked(),
                requires_human_approval: requires_approval,
                reasons: decision.reasons.clone(),
                timestamp_ms: now_ms,
            });
            self.runtime.log_session(
                "INFO",
                "safety.decision",
                &format!(
                    "action={} kind={:?} risk={:?} verdict={} reason=\"{}\"",
                    action.id,
                    action.kind,
                    decision.risk_tier,
                    if decision.is_blocked() {
                        "deny"
                    } else if requires_approval {
                        "require_approval"
                    } else {
                        "allow"
                    },
                    if decision.reasons.is_empty() {
                        "allowed".to_owned()
                    } else {
                        decision.reasons.join("; ")
                    }
                ),
            );

            if decision.is_blocked() {
                let reason = format!(
                    "action blocked by L0 SafetyGate: {}",
                    decision.reasons.join("; ")
                );
                self.record_replay_step(
                    obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "Blocked (L0 SafetyGate)",
                    started,
                );
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked by safety"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            if matches!(
                safety_policy.mode,
                symbiosis_protocol::ApprovalProfile::DryRun
                    | symbiosis_protocol::ApprovalProfile::Guide
            ) || self.runtime.mode() == Mode::Observe
            {
                let reason = format!(
                    "execution paused because safety profile is {:?} (read-only/guide)",
                    safety_policy.mode
                );
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Skipped ({:?})", safety_policy.mode),
                    response_json: json!({
                        "ok": false,
                        "status": "dry_run_only",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            if requires_approval {
                let challenge = build_tool_approval_challenge(&action, &obs.frame, now_ms);
                let reason = if decision.reasons.is_empty() {
                    format!("Risky action {:?} requires your confirmation", action.kind)
                } else {
                    decision.reasons.join("; ")
                };
                self.runtime
                    .register_pending_approval(challenge.clone(), action.clone());
                self.runtime.publish_voice_state(
                    "idle",
                    Some(&format!("Approval needed: {}", challenge.summary)),
                );
                self.record_replay_step(
                    obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "AwaitingApproval",
                    started,
                );
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::AwaitingApproval {
                        action_id: action.id.clone(),
                        challenge: Box::new(challenge),
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Waiting for your approval"),
                    response_json: json!({
                        "ok": false,
                        "status": "awaiting_user_approval",
                        "action_id": action.id,
                        "reason": reason,
                        "instruction": "Tell the user briefly that you are ready and ask them to click Allow on screen."
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            if let Err(commit_err) = self
                .commit_guard
                .lock()
                .await
                .check_and_record(&action, now_ms)
            {
                let reason = format!("commit guard blocked duplicate submit: {commit_err}");
                self.record_replay_step(
                    obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "Blocked (CommitGuard)",
                    started,
                );
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked (duplicate submit)"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
        }

        self.publish_step_progress(&plan.step_label);
        self.runtime.log_session(
            "INFO",
            "live_tool.exec",
            &format!(
                "step={step_num} tool=open_url browser=\"{browser}\" url=\"{validated_url}\" summary=\"{}\"",
                plan.step_label
            ),
        );
        self.invalidate_observation_cache().await;

        let primary_action = plan.ops[0].as_policy_action(obs);

        // 2. Phase 1: Focus / launch the target browser and verify what actually came into focus!
        // Arm Esc×2 only (not mouse takeover) during compositor focus/launch so Hyprland cursor
        // warps never falsely preempt Phase 2!
        {
            let _esc_guard = ToolEscapePreemptionGuard::arm(Arc::clone(&self.driver));
            if let ToolOp::DriverAction(ref act) = plan.ops[0]
                && let Err(err) = self.driver.execute(act).await
            {
                let reason = format!("OS execution failed focusing {browser}: {err}");
                self.record_replay_step(
                    obs,
                    &primary_action,
                    RiskTier::Standard,
                    &reason,
                    "Failed",
                    started,
                );
                let fresh = capture_desktop_observation(self.driver.as_ref(), true)
                    .await
                    .ok();
                let mut resp = fresh.as_ref().map_or_else(
                    || json!({}),
                    DesktopObservationSnapshot::to_observation_json,
                );
                resp["ok"] = json!(false);
                resp["status"] = json!("focus_failed");
                resp["browser"] = json!(browser);
                resp["requested_url"] = json!(validated_url);
                resp["reason"] = json!(reason);
                resp["latency_ms"] = json!(elapsed_ms(started));
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed { reason },
                    step_label: format!("Step {step_num}: Could not focus {browser}"),
                    response_json: resp,
                    post_frame_jpeg: fresh.as_ref().and_then(|f| f.masked_jpeg.clone()),
                    post_live_stream_jpeg: fresh.and_then(|f| f.live_stream_jpeg),
                    latency_ms: elapsed_ms(started),
                };
            }
        }

        tokio::time::sleep(Duration::from_millis(90)).await;
        let mut mid_obs = capture_desktop_observation(self.driver.as_ref(), true).await;
        let focused_ok = mid_obs.as_ref().is_ok_and(|f| {
            active_window_matches_app_name(
                &f.frame.active_app_name,
                &f.frame.active_window_title,
                &browser,
            )
        });
        if !focused_ok {
            tokio::time::sleep(Duration::from_millis(160)).await;
            mid_obs = capture_desktop_observation(self.driver.as_ref(), true).await;
        }

        if let Ok(fresh) = mid_obs {
            *self.last_observation.lock().await = Some((Instant::now(), fresh.clone()));

            // 2a. Abort BEFORE Ctrl+T if focus did not reach the browser!
            if !active_window_matches_app_name(
                &fresh.frame.active_app_name,
                &fresh.frame.active_window_title,
                &browser,
            ) {
                let reason = format!(
                    "could not focus browser '{browser}' to open {validated_url}; active window is '{}' (title=\"{}\")",
                    fresh.active_window, fresh.active_window_title
                );
                self.record_replay_step(
                    obs,
                    &primary_action,
                    RiskTier::Standard,
                    &reason,
                    "FocusFailed",
                    started,
                );
                let mut resp = fresh.to_observation_json();
                resp["ok"] = json!(false);
                resp["status"] = json!("focus_failed");
                resp["browser"] = json!(browser);
                resp["requested_url"] = json!(validated_url);
                resp["reason"] = json!(reason);
                resp["instruction"] = json!(
                    "The browser did not come into focus, so the URL was NOT opened. Look at the screenshot and tell the user honestly or retry focusing the browser."
                );
                resp["latency_ms"] = json!(elapsed_ms(started));
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed { reason },
                    step_label: format!("Step {step_num}: Could not focus {browser}"),
                    response_json: resp,
                    post_frame_jpeg: fresh.masked_jpeg,
                    post_live_stream_jpeg: fresh.live_stream_jpeg,
                    latency_ms: elapsed_ms(started),
                };
            }

            // 2b. Detect Profile Picker window (e.g. Brave "Brave" profile selector)!
            // NEVER send Ctrl+T or claim the URL opened while blocked on the Profile Picker!
            if let Some(picker_reason) = detect_browser_profile_picker(
                &fresh.frame.active_app_name,
                &fresh.frame.active_window_title,
                &fresh.controls,
            ) {
                self.runtime.log_session(
                    "INFO",
                    "live_tool.profile_picker",
                    &format!(
                        "step={step_num} browser=\"{browser}\" active_window=\"{}\" window_title=\"{}\" url=\"{validated_url}\"",
                        fresh.active_window, fresh.active_window_title
                    ),
                );
                self.record_replay_step(
                    obs,
                    &primary_action,
                    RiskTier::Standard,
                    &picker_reason,
                    "Blocked (ProfilePicker)",
                    started,
                );
                let mut resp = fresh.to_observation_json();
                resp["ok"] = json!(false);
                resp["status"] = json!("profile_picker_blocking");
                resp["browser"] = json!(browser);
                resp["requested_url"] = json!(validated_url);
                resp["reason"] = json!(picker_reason);
                resp["instruction"] = json!(
                    "The browser is currently on its Profile Picker window and cannot open a URL until a profile is selected. Look at the fresh screenshot, ask the user which profile to use (or click their chosen profile via click_target), then retry open_url. Do NOT tell the user the website is opening yet."
                );
                resp["latency_ms"] = json!(elapsed_ms(started));
                return DesktopToolOutcome {
                    tool_name: "open_url".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: picker_reason,
                    },
                    step_label: format!("Step {step_num}: {browser} profile picker is open"),
                    response_json: resp,
                    post_frame_jpeg: fresh.masked_jpeg,
                    post_live_stream_jpeg: fresh.live_stream_jpeg,
                    latency_ms: elapsed_ms(started),
                };
            }
        }

        // 3. Phase 2: Browser tab window is focused -> open new tab, type URL, press Enter!
        self.invalidate_observation_cache().await;
        {
            let _exec_guard = ToolExecutionPreemptionGuard::arm(Arc::clone(&self.driver));
            for (idx, op) in plan.ops.iter().enumerate().skip(1) {
                if cancel_registry.is_some_and(|reg| reg.is_cancelled(call_id, enqueued_epoch)) {
                    let _ = self.driver.release_all_owned_inputs().await;
                    return DesktopToolOutcome {
                        tool_name: "open_url".to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Cancelled,
                        step_label: format!("Step {step_num}: Cancelled"),
                        response_json: json!({
                            "ok": false,
                            "status": "cancelled",
                            "reason": "Cancelled mid-execution"
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }
                if self.runtime.mode() == Mode::Preempted
                    || self.driver.poll_preemption().await.is_some()
                {
                    let _ = self.driver.release_all_owned_inputs().await;
                    return DesktopToolOutcome {
                        tool_name: "open_url".to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Preempted {
                            reason: "Preempted by physical user input".to_owned(),
                        },
                        step_label: format!("Step {step_num}: Stopped"),
                        response_json: json!({
                            "ok": false,
                            "status": "preempted",
                            "reason": "Preempted by physical user input"
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }

                let exec_res = match op {
                    ToolOp::MoveCursor { point, .. } => self.driver.move_cursor(*point).await,
                    ToolOp::DriverAction(act) => self.driver.execute(act).await,
                    ToolOp::ManageWindow { request, .. } => {
                        self.driver.manage_window(request).await.map(|_| ())
                    }
                };
                if let Err(err) = exec_res {
                    let reason = format!("OS execution failed navigating in {browser}: {err}");
                    self.record_replay_step(
                        obs,
                        &primary_action,
                        RiskTier::Standard,
                        &reason,
                        "Failed",
                        started,
                    );
                    return DesktopToolOutcome {
                        tool_name: "open_url".to_owned(),
                        call_id: call_id.to_owned(),
                        status: DesktopToolStatus::Failed {
                            reason: reason.clone(),
                        },
                        step_label: plan.step_label,
                        response_json: json!({
                            "ok": false,
                            "status": "failed",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    };
                }

                if idx + 1 < plan.ops.len() {
                    let inter_ms = match op {
                        ToolOp::DriverAction(a) if a.kind == ActionKind::KeyChord => 90,
                        _ => 40,
                    };
                    tokio::time::sleep(Duration::from_millis(inter_ms)).await;
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(220)).await;
        let post_obs = capture_desktop_observation(self.driver.as_ref(), true).await;
        if let Ok(ref fresh) = post_obs {
            *self.last_observation.lock().await = Some((Instant::now(), fresh.clone()));
        }

        self.record_replay_step(
            obs,
            &primary_action,
            RiskTier::Standard,
            "Allowed",
            "Executed",
            started,
        );

        let (mut resp_json, post_jpeg, post_live_jpeg) = match post_obs {
            Ok(fresh) => {
                let mut val = fresh.to_observation_json();
                val["ok"] = json!(true);
                val["step"] = json!(step_num);
                val["summary"] = json!(plan.step_label);
                val["browser"] = json!(browser);
                val["requested_url"] = json!(validated_url);
                (val, fresh.masked_jpeg, fresh.live_stream_jpeg)
            }
            Err(_) => (
                json!({
                    "ok": true,
                    "step": step_num,
                    "summary": plan.step_label,
                    "browser": browser,
                    "requested_url": validated_url,
                    "active_window": obs.active_window,
                }),
                None,
                None,
            ),
        };
        resp_json["latency_ms"] = json!(elapsed_ms(started));

        self.runtime.log_session(
            "INFO",
            "live_tool.done",
            &format!(
                "step={step_num} tool=open_url latency_ms={} active_window=\"{}\" window_title=\"{}\"",
                elapsed_ms(started),
                resp_json
                    .get("active_window")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                resp_json
                    .get("window_title")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            ),
        );

        DesktopToolOutcome {
            tool_name: "open_url".to_owned(),
            call_id: call_id.to_owned(),
            status: DesktopToolStatus::Executed,
            step_label: plan.step_label,
            response_json: resp_json,
            post_frame_jpeg: post_jpeg,
            post_live_stream_jpeg: post_live_jpeg,
            latency_ms: elapsed_ms(started),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn execute_batch_actions(
        &self,
        call_id: &str,
        args: &Value,
        step_num: usize,
        started: Instant,
        cancel_registry: Option<&ToolCancellationRegistry>,
        enqueued_epoch: u64,
    ) -> DesktopToolOutcome {
        let Some(steps) = args.get("steps").and_then(Value::as_array) else {
            return DesktopToolOutcome {
                tool_name: "batch_actions".to_owned(),
                call_id: call_id.to_owned(),
                status: DesktopToolStatus::Failed {
                    reason: "batch_actions requires non-empty steps array".to_owned(),
                },
                step_label: format!("Step {step_num}: Invalid batch_actions arguments"),
                response_json: json!({
                    "ok": false,
                    "status": "invalid_arguments",
                    "reason": "batch_actions requires steps array"
                }),
                post_frame_jpeg: None,
                post_live_stream_jpeg: None,
                latency_ms: elapsed_ms(started),
            };
        };
        if steps.is_empty() || steps.len() > MAX_BATCH_ACTIONS_STEPS {
            let reason = format!(
                "batch_actions accepts 1 to {MAX_BATCH_ACTIONS_STEPS} steps (got {})",
                steps.len()
            );
            return DesktopToolOutcome {
                tool_name: "batch_actions".to_owned(),
                call_id: call_id.to_owned(),
                status: DesktopToolStatus::Failed {
                    reason: reason.clone(),
                },
                step_label: format!("Step {step_num}: Invalid batch size"),
                response_json: json!({
                    "ok": false,
                    "status": "invalid_arguments",
                    "reason": reason
                }),
                post_frame_jpeg: None,
                post_live_stream_jpeg: None,
                latency_ms: elapsed_ms(started),
            };
        }

        let mut completed: Vec<String> = Vec::with_capacity(steps.len());
        let batch_pre_obs = self.acquire_pre_exec_observation().await.ok();
        let batch_before_window = batch_pre_obs
            .as_ref()
            .map(|o| o.active_window.clone())
            .unwrap_or_default();
        let batch_before_title = batch_pre_obs
            .as_ref()
            .map(|o| o.active_window_title.clone())
            .unwrap_or_default();
        let batch_before_hash = batch_pre_obs
            .as_ref()
            .map(|o| o.frame.signature.pixel_hash.clone())
            .unwrap_or_default();

        for (idx, step_val) in steps.iter().enumerate() {
            if cancel_registry.is_some_and(|reg| reg.is_cancelled(call_id, enqueued_epoch)) {
                let _ = self.driver.release_all_owned_inputs().await;
                self.runtime.log_session(
                    "INFO",
                    "live_tool.skipped",
                    &format!(
                        "step={step_num} id={call_id} tool=batch_actions sub_step={idx} reason=cancelled"
                    ),
                );
                return DesktopToolOutcome {
                    tool_name: "batch_actions".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Cancelled,
                    step_label: format!("Step {step_num}: Cancelled"),
                    response_json: json!({
                        "ok": false,
                        "status": "cancelled",
                        "completed_steps": completed,
                        "stopped_at_step": idx,
                        "reason": "Batch cancelled between steps"
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }
            if self.runtime.mode() == Mode::Preempted
                || self.driver.poll_preemption().await.is_some()
            {
                let _ = self.driver.release_all_owned_inputs().await;
                let reason = "Preempted by user stop or hardware takeover".to_owned();
                return DesktopToolOutcome {
                    tool_name: "batch_actions".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Preempted {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Stopped"),
                    response_json: json!({
                        "ok": false,
                        "status": "preempted",
                        "completed_steps": completed,
                        "stopped_at_step": idx,
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            let Some(sub_tool) = step_val
                .get("tool")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                let reason = format!("batch_actions step {idx} missing 'tool' field");
                return DesktopToolOutcome {
                    tool_name: "batch_actions".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Invalid batch step"),
                    response_json: json!({
                        "ok": false,
                        "status": "invalid_arguments",
                        "completed_steps": completed,
                        "stopped_at_step": idx,
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            };

            if sub_tool == "wait_ms" {
                let ms = step_val
                    .get("ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(150)
                    .clamp(50, 1_500);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                completed.push(format!("wait_ms({ms})"));
                continue;
            }

            if !matches!(
                sub_tool,
                "launch_or_focus_app"
                    | "manage_window"
                    | "click_target"
                    | "click"
                    | "move_mouse"
                    | "type_text"
                    | "press_keys"
                    | "scroll"
            ) {
                let reason = format!("unsupported tool '{sub_tool}' inside batch_actions");
                return DesktopToolOutcome {
                    tool_name: "batch_actions".to_owned(),
                    call_id: call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Unsupported batch tool"),
                    response_json: json!({
                        "ok": false,
                        "status": "invalid_arguments",
                        "completed_steps": completed,
                        "stopped_at_step": idx,
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                };
            }

            let sub_call_id = format!("{call_id}-b{idx}");
            let sub_res = self
                .execute_single_batch_substep(
                    &sub_call_id,
                    sub_tool,
                    step_val,
                    step_num,
                    idx,
                    steps.len(),
                    cancel_registry,
                    enqueued_epoch,
                    call_id,
                )
                .await;

            match sub_res {
                Ok(summary) => {
                    // `launch_or_focus_app` already refreshed & verified `last_observation`
                    // inside `execute_single_batch_substep`, so chained steps immediately see the
                    // newly focused app without firing into the previous window!
                    completed.push(summary);
                    if idx + 1 < steps.len() {
                        let gap_ms = if sub_tool == "launch_or_focus_app" {
                            40
                        } else {
                            45
                        };
                        tokio::time::sleep(Duration::from_millis(gap_ms)).await;
                    }
                }
                Err(mut halted_outcome) => {
                    "batch_actions".clone_into(&mut halted_outcome.tool_name);
                    call_id.clone_into(&mut halted_outcome.call_id);
                    if let Some(obj) = halted_outcome.response_json.as_object_mut() {
                        obj.insert("completed_steps".to_owned(), json!(completed));
                        obj.insert("stopped_at_step".to_owned(), json!(idx));
                    }
                    return *halted_outcome;
                }
            }
        }

        // Single post-batch fresh screen + A11y observation (180ms settle so dropdowns/menus/
        // search results render cleanly before capturing the post-batch screenshot)!
        tokio::time::sleep(Duration::from_millis(180)).await;
        let post_obs = capture_desktop_observation(self.driver.as_ref(), true).await;
        if let Ok(ref fresh) = post_obs {
            *self.last_observation.lock().await = Some((Instant::now(), fresh.clone()));
        }
        let batch_verification = post_obs.as_ref().ok().map(|fresh| {
            compute_click_visual_verification(
                &batch_before_window,
                &batch_before_title,
                &batch_before_hash,
                fresh,
            )
        });
        let batch_label = format!("Step {step_num}: Completed {} actions", completed.len());
        let (mut resp_json, post_jpeg, post_live_jpeg) = match post_obs {
            Ok(fresh) => {
                let mut val = fresh.to_observation_json();
                val["ok"] = json!(true);
                val["step"] = json!(step_num);
                val["summary"] = json!(batch_label);
                val["completed_steps"] = json!(completed);
                (val, fresh.masked_jpeg, fresh.live_stream_jpeg)
            }
            Err(_) => (
                json!({
                    "ok": true,
                    "step": step_num,
                    "summary": batch_label,
                    "completed_steps": completed,
                }),
                None,
                None,
            ),
        };
        if let Some(ref cv) = batch_verification {
            resp_json["window_title_before"] = json!(cv.window_title_before);
            resp_json["window_title_after"] = json!(cv.window_title_after);
            resp_json["window_title_changed"] = json!(cv.window_title_changed);
            resp_json["visual_changed"] = json!(cv.visual_changed);
            resp_json["visual_diff_pct"] = json!(cv.visual_diff_pct);
        }
        resp_json["latency_ms"] = json!(elapsed_ms(started));
        self.runtime.log_session(
            "INFO",
            "live_tool.done",
            &format!(
                "step={step_num} tool=batch_actions count={} latency_ms={} active_window=\"{}\"",
                completed.len(),
                elapsed_ms(started),
                resp_json
                    .get("active_window")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ),
        );

        DesktopToolOutcome {
            tool_name: "batch_actions".to_owned(),
            call_id: call_id.to_owned(),
            status: DesktopToolStatus::Executed,
            step_label: batch_label,
            response_json: resp_json,
            post_frame_jpeg: post_jpeg,
            post_live_stream_jpeg: post_live_jpeg,
            latency_ms: elapsed_ms(started),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_single_batch_substep(
        &self,
        sub_call_id: &str,
        sub_tool: &str,
        sub_args: &Value,
        step_num: usize,
        sub_idx: usize,
        total_sub: usize,
        cancel_registry: Option<&ToolCancellationRegistry>,
        enqueued_epoch: u64,
        parent_call_id: &str,
    ) -> Result<String, Box<DesktopToolOutcome>> {
        let started = Instant::now();
        let now_ms = unix_now_ms();
        let obs = self
            .acquire_pre_exec_observation()
            .await
            .map_err(|reason| {
                Box::new(DesktopToolOutcome {
                    tool_name: sub_tool.to_owned(),
                    call_id: sub_call_id.to_owned(),
                    status: DesktopToolStatus::Failed {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Capture unavailable"),
                    response_json: json!({ "ok": false, "status": "failed", "reason": reason }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                })
            })?;

        let (effective_sub_tool, effective_sub_args, grounded_info) = self
            .resolve_grounded_tool_args(sub_tool, sub_args, &obs)
            .await
            .map_err(|err| {
                Box::new(match err {
                    ToolTranslationError::SecurityBlocked(reason) => {
                        self.record_blocked_verdict(sub_call_id, &reason, now_ms);
                        DesktopToolOutcome {
                            tool_name: sub_tool.to_owned(),
                            call_id: sub_call_id.to_owned(),
                            status: DesktopToolStatus::BlockedBySafety {
                                reason: reason.clone(),
                            },
                            step_label: format!("Step {step_num}: Blocked by safety"),
                            response_json: json!({
                                "ok": false,
                                "status": "blocked_by_safety",
                                "reason": reason
                            }),
                            post_frame_jpeg: None,
                            post_live_stream_jpeg: None,
                            latency_ms: elapsed_ms(started),
                        }
                    }
                    ToolTranslationError::InvalidArgs(reason) => DesktopToolOutcome {
                        tool_name: sub_tool.to_owned(),
                        call_id: sub_call_id.to_owned(),
                        status: DesktopToolStatus::Failed {
                            reason: reason.clone(),
                        },
                        step_label: format!("Step {step_num}: Target not found"),
                        response_json: json!({
                            "ok": false,
                            "status": "grounding_failed",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    },
                })
            })?;

        let plan = translate_tool_call(&effective_sub_tool, &effective_sub_args, &obs, step_num)
            .map_err(|err| {
                Box::new(match err {
                    ToolTranslationError::SecurityBlocked(reason) => {
                        self.record_blocked_verdict(sub_call_id, &reason, now_ms);
                        DesktopToolOutcome {
                            tool_name: sub_tool.to_owned(),
                            call_id: sub_call_id.to_owned(),
                            status: DesktopToolStatus::BlockedBySafety {
                                reason: reason.clone(),
                            },
                            step_label: format!("Step {step_num}: Blocked by safety"),
                            response_json: json!({
                                "ok": false,
                                "status": "blocked_by_safety",
                                "reason": reason
                            }),
                            post_frame_jpeg: None,
                            post_live_stream_jpeg: None,
                            latency_ms: elapsed_ms(started),
                        }
                    }
                    ToolTranslationError::InvalidArgs(reason) => DesktopToolOutcome {
                        tool_name: sub_tool.to_owned(),
                        call_id: sub_call_id.to_owned(),
                        status: DesktopToolStatus::Failed {
                            reason: reason.clone(),
                        },
                        step_label: format!("Step {step_num}: Invalid batch step arguments"),
                        response_json: json!({
                            "ok": false,
                            "status": "invalid_arguments",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    },
                })
            })?;

        let safety_policy = self.runtime.safety().safety;
        let excluded_apps = self.runtime.config().config.excluded_apps;

        for step_op in &plan.ops {
            let action = step_op.as_policy_action(&obs);
            if let Some(target) = &action.target {
                let target_lower = target.app_name.to_ascii_lowercase();
                if is_excluded_vault_window(&target.app_name, target.label.as_deref().unwrap_or(""))
                    || excluded_apps.iter().any(|ex| {
                        !ex.trim().is_empty() && target_lower.contains(&ex.to_ascii_lowercase())
                    })
                {
                    let reason = format!(
                        "action blocked by SafetyGate: excluded privacy/vault app '{}'",
                        target.app_name
                    );
                    self.record_blocked_verdict(&action.id, &reason, now_ms);
                    return Err(Box::new(DesktopToolOutcome {
                        tool_name: sub_tool.to_owned(),
                        call_id: sub_call_id.to_owned(),
                        status: DesktopToolStatus::BlockedBySafety {
                            reason: reason.clone(),
                        },
                        step_label: format!("Step {step_num}: Blocked (excluded vault app)"),
                        response_json: json!({
                            "ok": false,
                            "status": "blocked_by_safety",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    }));
                }
            }

            let mut active_surfaces = Vec::new();
            if let Some(kind) = self.recursive_share.classify_surface(
                &obs.frame.active_app_name,
                &obs.active_window,
                action.target.as_ref().and_then(|t| t.domain.as_deref()),
            ) {
                active_surfaces.push(SharedSurface {
                    window_id: obs.frame.active_window_id.clone(),
                    app_name: obs.frame.active_app_name.clone(),
                    window_title: obs.active_window.clone(),
                    domain: action.target.as_ref().and_then(|t| t.domain.clone()),
                    bounds: obs.monitor_bounds,
                    kind,
                });
            }
            if let RecursiveShareVerdict::Blocked { reason, .. } = self
                .recursive_share
                .analyze_action(&action, &active_surfaces)
            {
                let full_reason = format!("blocked by RecursiveShareAnalyzer: {reason}");
                self.record_blocked_verdict(&action.id, &full_reason, now_ms);
                return Err(Box::new(DesktopToolOutcome {
                    tool_name: sub_tool.to_owned(),
                    call_id: sub_call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: full_reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked (shared screen)"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": full_reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                }));
            }

            let decision = self
                .safety_gate
                .evaluate_with_config(&action, &safety_policy);
            let target_sensitive = action
                .target
                .as_ref()
                .map(|t| self.sensitive_site_guard.evaluate_target(t));
            let frame_sensitive = self
                .sensitive_site_guard
                .evaluate(None, Some(&obs.frame.active_app_name));
            let requires_approval = decision.requires_human_approval
                || target_sensitive.as_ref().is_some_and(
                    symbiosis_policy::SensitiveSiteDecision::requires_hard_confirmation,
                )
                || frame_sensitive.requires_hard_confirmation();

            self.runtime.publish(BrokerStreamEvent::SafetyVerdict {
                action_id: action.id.clone(),
                risk_tier: decision.risk_tier,
                allowed: !decision.is_blocked(),
                requires_human_approval: requires_approval,
                reasons: decision.reasons.clone(),
                timestamp_ms: now_ms,
            });
            self.runtime.log_session(
                "INFO",
                "safety.decision",
                &format!(
                    "action={} kind={:?} risk={:?} verdict={} reason=\"{}\"",
                    action.id,
                    action.kind,
                    decision.risk_tier,
                    if decision.is_blocked() {
                        "deny"
                    } else if requires_approval {
                        "require_approval"
                    } else {
                        "allow"
                    },
                    if decision.reasons.is_empty() {
                        "allowed".to_owned()
                    } else {
                        decision.reasons.join("; ")
                    }
                ),
            );

            if decision.is_blocked() {
                let reason = format!(
                    "action blocked by L0 SafetyGate: {}",
                    decision.reasons.join("; ")
                );
                self.record_replay_step(
                    &obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "Blocked (L0 SafetyGate)",
                    started,
                );
                return Err(Box::new(DesktopToolOutcome {
                    tool_name: sub_tool.to_owned(),
                    call_id: sub_call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked by safety"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                }));
            }

            if matches!(
                safety_policy.mode,
                symbiosis_protocol::ApprovalProfile::DryRun
                    | symbiosis_protocol::ApprovalProfile::Guide
            ) || self.runtime.mode() == Mode::Observe
            {
                let reason = format!(
                    "execution paused because safety profile is {:?} (read-only/guide)",
                    safety_policy.mode
                );
                return Err(Box::new(DesktopToolOutcome {
                    tool_name: sub_tool.to_owned(),
                    call_id: sub_call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Skipped ({:?})", safety_policy.mode),
                    response_json: json!({
                        "ok": false,
                        "status": "dry_run_only",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                }));
            }

            if requires_approval {
                let challenge = build_tool_approval_challenge(&action, &obs.frame, now_ms);
                let reason = if decision.reasons.is_empty() {
                    format!("Risky action {:?} requires your confirmation", action.kind)
                } else {
                    decision.reasons.join("; ")
                };
                self.runtime
                    .register_pending_approval(challenge.clone(), action.clone());
                self.runtime.publish_voice_state(
                    "idle",
                    Some(&format!("Approval needed: {}", challenge.summary)),
                );
                self.record_replay_step(
                    &obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "AwaitingApproval",
                    started,
                );
                return Err(Box::new(DesktopToolOutcome {
                    tool_name: sub_tool.to_owned(),
                    call_id: sub_call_id.to_owned(),
                    status: DesktopToolStatus::AwaitingApproval {
                        action_id: action.id.clone(),
                        challenge: Box::new(challenge),
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Waiting for your approval"),
                    response_json: json!({
                        "ok": false,
                        "status": "awaiting_user_approval",
                        "action_id": action.id,
                        "reason": reason,
                        "instruction": "Tell the user briefly that you are ready and ask them to click Allow on screen."
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                }));
            }

            if let Err(commit_err) = self
                .commit_guard
                .lock()
                .await
                .check_and_record(&action, now_ms)
            {
                let reason = format!("commit guard blocked duplicate submit: {commit_err}");
                self.record_replay_step(
                    &obs,
                    &action,
                    decision.risk_tier,
                    &reason,
                    "Blocked (CommitGuard)",
                    started,
                );
                return Err(Box::new(DesktopToolOutcome {
                    tool_name: sub_tool.to_owned(),
                    call_id: sub_call_id.to_owned(),
                    status: DesktopToolStatus::BlockedBySafety {
                        reason: reason.clone(),
                    },
                    step_label: format!("Step {step_num}: Blocked (duplicate submit)"),
                    response_json: json!({
                        "ok": false,
                        "status": "blocked_by_safety",
                        "reason": reason
                    }),
                    post_frame_jpeg: None,
                    post_live_stream_jpeg: None,
                    latency_ms: elapsed_ms(started),
                }));
            }
        }

        let label = format!("{} ({}/{})", plan.step_label, sub_idx + 1, total_sub);
        self.publish_step_progress(&label);
        self.runtime.log_session(
            "INFO",
            "live_tool.exec",
            &format!(
                "step={step_num} batch={}/{} tool={sub_tool} summary=\"{}\"",
                sub_idx + 1,
                total_sub,
                plan.step_label
            ),
        );

        let sub_uses_ptr_or_kbd = plan.ops.iter().any(|op| {
            !matches!(
                op,
                ToolOp::ManageWindow { .. }
                    | ToolOp::DriverAction(Action {
                        kind: ActionKind::LaunchApp | ActionKind::FocusWindow | ActionKind::Observe,
                        ..
                    })
            )
        });
        {
            let _ptr_guard = sub_uses_ptr_or_kbd
                .then(|| ToolExecutionPreemptionGuard::arm(Arc::clone(&self.driver)));
            let _esc_guard = (!sub_uses_ptr_or_kbd)
                .then(|| ToolEscapePreemptionGuard::arm(Arc::clone(&self.driver)));
            for (op_idx, op) in plan.ops.iter().enumerate() {
                if cancel_registry
                    .is_some_and(|reg| reg.is_cancelled(parent_call_id, enqueued_epoch))
                {
                    let _ = self.driver.release_all_owned_inputs().await;
                    return Err(Box::new(DesktopToolOutcome {
                        tool_name: sub_tool.to_owned(),
                        call_id: sub_call_id.to_owned(),
                        status: DesktopToolStatus::Cancelled,
                        step_label: format!("Step {step_num}: Cancelled"),
                        response_json: json!({
                            "ok": false,
                            "status": "cancelled",
                            "reason": "Batch cancelled mid-step"
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    }));
                }
                if self.runtime.mode() == Mode::Preempted
                    || self.driver.poll_preemption().await.is_some()
                {
                    let _ = self.driver.release_all_owned_inputs().await;
                    return Err(Box::new(DesktopToolOutcome {
                        tool_name: sub_tool.to_owned(),
                        call_id: sub_call_id.to_owned(),
                        status: DesktopToolStatus::Preempted {
                            reason: "Preempted by physical user input".to_owned(),
                        },
                        step_label: format!("Step {step_num}: Stopped"),
                        response_json: json!({
                            "ok": false,
                            "status": "preempted",
                            "reason": "Preempted by physical user input"
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    }));
                }
                let exec_res = match op {
                    ToolOp::MoveCursor { point, .. } => self.driver.move_cursor(*point).await,
                    ToolOp::DriverAction(act) => self.driver.execute(act).await,
                    ToolOp::ManageWindow { request, .. } => {
                        self.driver.manage_window(request).await.map(|_| ())
                    }
                };
                if let Err(err) = exec_res {
                    let reason = format!("OS execution failed: {err}");
                    let primary = op.as_policy_action(&obs);
                    self.record_replay_step(
                        &obs,
                        &primary,
                        RiskTier::Standard,
                        &reason,
                        "Failed",
                        started,
                    );
                    return Err(Box::new(DesktopToolOutcome {
                        tool_name: sub_tool.to_owned(),
                        call_id: sub_call_id.to_owned(),
                        status: DesktopToolStatus::Failed {
                            reason: reason.clone(),
                        },
                        step_label: plan.step_label,
                        response_json: json!({
                            "ok": false,
                            "status": "failed",
                            "reason": reason
                        }),
                        post_frame_jpeg: None,
                        post_live_stream_jpeg: None,
                        latency_ms: elapsed_ms(started),
                    }));
                }
                if op_idx + 1 < plan.ops.len() {
                    tokio::time::sleep(Duration::from_millis(35)).await;
                }
            }
        }

        // Post-focus verification inside `batch_actions`: if `launch_or_focus_app` failed to move
        // focus off the prior app (e.g. `foot` terminal), HALT the batch immediately BEFORE any
        // chained `press_keys` or `type_text` executes into the wrong app!
        if sub_tool == "launch_or_focus_app" {
            self.invalidate_observation_cache().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut post_focus = capture_desktop_observation(self.driver.as_ref(), true).await;
            if let Some(requested_app) = sub_args
                .get("app_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let matched_now = post_focus.as_ref().is_ok_and(|f| {
                    active_window_matches_app_name(
                        &f.frame.active_app_name,
                        &f.frame.active_window_title,
                        requested_app,
                    )
                });
                if !matched_now {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    post_focus = capture_desktop_observation(self.driver.as_ref(), true).await;
                }
                if let Ok(fresh) = post_focus {
                    *self.last_observation.lock().await = Some((Instant::now(), fresh.clone()));
                    if !active_window_matches_app_name(
                        &fresh.frame.active_app_name,
                        &fresh.frame.active_window_title,
                        requested_app,
                    ) {
                        let reason = format!(
                            "focus did not switch to '{requested_app}'; active window is still '{}' (title=\"{}\") — halted remaining batch steps",
                            fresh.active_window, fresh.active_window_title
                        );
                        if let Some(primary) = plan.ops.first() {
                            let act = primary.as_policy_action(&obs);
                            self.record_replay_step(
                                &obs,
                                &act,
                                RiskTier::Standard,
                                &reason,
                                "FocusFailed",
                                started,
                            );
                        }
                        let mut resp = fresh.to_observation_json();
                        resp["ok"] = json!(false);
                        resp["status"] = json!("focus_failed");
                        resp["requested_app"] = json!(requested_app);
                        resp["reason"] = json!(reason);
                        resp["instruction"] = json!(
                            "Focus did not switch to the requested app, so remaining steps were aborted before hitting the wrong window."
                        );
                        resp["latency_ms"] = json!(elapsed_ms(started));
                        return Err(Box::new(DesktopToolOutcome {
                            tool_name: sub_tool.to_owned(),
                            call_id: sub_call_id.to_owned(),
                            status: DesktopToolStatus::Failed { reason },
                            step_label: format!("Step {step_num}: Could not focus {requested_app}"),
                            response_json: resp,
                            post_frame_jpeg: fresh.masked_jpeg,
                            post_live_stream_jpeg: fresh.live_stream_jpeg,
                            latency_ms: elapsed_ms(started),
                        }));
                    }
                }
            } else if let Ok(fresh) = post_focus {
                *self.last_observation.lock().await = Some((Instant::now(), fresh));
            }
        }

        if let Some(primary) = plan.ops.first() {
            let act = primary.as_policy_action(&obs);
            self.record_replay_step_with_grounding(
                &obs,
                &act,
                RiskTier::Standard,
                "Allowed",
                "Executed",
                started,
                grounded_info.as_ref(),
            );
        }
        Ok(plan.step_label)
    }

    fn publish_step_progress(&self, step_label: &str) {
        self.runtime.publish_voice_state("acting", Some(step_label));
        let island = DynamicIslandState {
            mode: self.runtime.mode(),
            surface: ExecutionSurface::ForegroundPrimary,
            status_text: step_label.to_owned(),
            voice_active: self.runtime.voice_status().listening,
            waveform_bars: vec![24, 52, 74, 58, 40, 62, 46, 26],
            preemption_hint: "Esc×2 <5ms".to_owned(),
        };
        self.runtime.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: unix_now_ms(),
        });
    }

    fn record_blocked_verdict(&self, action_id: &str, reason: &str, now_ms: u64) {
        self.runtime.publish(BrokerStreamEvent::SafetyVerdict {
            action_id: action_id.to_owned(),
            risk_tier: RiskTier::HardForbidden,
            allowed: false,
            requires_human_approval: false,
            reasons: vec![reason.to_owned()],
            timestamp_ms: now_ms,
        });
    }

    fn record_replay_step(
        &self,
        obs: &DesktopObservationSnapshot,
        action: &Action,
        risk_tier: RiskTier,
        verdict: &str,
        status: &str,
        started: Instant,
    ) {
        self.record_replay_step_with_grounding(
            obs, action, risk_tier, verdict, status, started, None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_replay_step_with_grounding(
        &self,
        obs: &DesktopObservationSnapshot,
        action: &Action,
        risk_tier: RiskTier,
        verdict: &str,
        status: &str,
        started: Instant,
        grounded: Option<&GuiGroundingResult>,
    ) {
        #[allow(clippy::cast_precision_loss)]
        let exec_ms = started.elapsed().as_micros() as f32 / 1_000.0;
        let summary = format!(
            "{:?}({})",
            action.kind,
            action
                .target
                .as_ref()
                .and_then(|t| t.label.as_deref())
                .or(action.payload.as_deref())
                .unwrap_or("")
        );
        let (grounding_tier, grounding_ms) = match grounded {
            #[allow(clippy::cast_possible_truncation)]
            Some(gr) => (
                format!("GuiGrounder ({})", gr.backend),
                gr.latency_ms as f32,
            ),
            None => ("Skydive Live Tool".to_owned(), 0.0),
        };
        self.runtime.record_replay_step(ReplayStep {
            epoch: obs.frame.signature.epoch,
            action_id: action.id.clone(),
            timestamp_ms: unix_now_ms(),
            app: obs.active_window.clone(),
            surface: ExecutionSurface::ForegroundPrimary,
            action_summary: summary,
            grounding_tier,
            risk_tier,
            safety_verdict: verdict.to_owned(),
            masked_password_boxes: u32::try_from(obs.frame.blackout_rects.len())
                .unwrap_or(u32::MAX),
            status: status.to_owned(),
            latency: LatencyBreakdown {
                capture_ms: 0.0,
                grounding_ms,
                safety_gate_ms: 0.2,
                decider_ms: 0.0,
                execution_ms: exec_ms,
            },
        });
    }
}

/// Terminal outcome of the fast closed-loop Gemini 2.5 Flash vision-action engine.
#[derive(Debug, Clone)]
pub enum FastVisionLoopOutcome {
    Completed {
        summary: String,
        steps_executed: usize,
        step_latencies_ms: Vec<u64>,
    },
    AwaitingApproval {
        action_id: String,
        reason: String,
        steps_executed: usize,
    },
    Blocked {
        reason: String,
        steps_executed: usize,
    },
    Preempted {
        reason: String,
        steps_executed: usize,
    },
    MaxStepsReached {
        max_steps: usize,
        steps_executed: usize,
    },
    Failed {
        reason: String,
        steps_executed: usize,
    },
}

/// Returns the desktop tool declarations plus `finish_task` for the closed-loop typed command engine.
pub fn fast_vision_tool_declarations() -> Vec<Value> {
    let mut tools = desktop_tool_declarations();
    tools.push(json!({
        "name": "finish_task",
        "description": "Call this once the user's entire request is visibly complete on screen (or when waiting on user approval).",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "summary": {
                    "type": "STRING",
                    "description": "Brief 3-to-12-word summary of what was completed."
                }
            },
            "required": ["summary"]
        }
    }));
    tools
}

/// Runs the fast closed-loop **`Observe -> Gemini 2.5 Flash (thinkingBudget: 0) -> SafetyGate ->
/// Execute -> Re-Observe -> Repeat (up to max_steps)`** engine for typed multi-step commands.
#[allow(clippy::too_many_lines)]
pub async fn run_fast_gemini_vision_loop<D: DesktopDriver + 'static>(
    client: &GeminiFastVisionClient,
    executor: &DesktopToolExecutor<D>,
    driver: Arc<D>,
    runtime: Arc<BrokerRuntimeState>,
    user_goal: &str,
    max_steps: usize,
) -> FastVisionLoopOutcome {
    let max_steps = max_steps.clamp(1, 25);
    executor.reset_step_counter();

    // Auto-resume out of Preempted mode for explicit user-initiated commands unless stop word.
    let lower_goal = user_goal.trim().to_ascii_lowercase();
    if runtime.mode() == Mode::Preempted
        && !matches!(
            lower_goal.as_str(),
            "stop" | "halt" | "abort" | "cancel" | "freeze" | "emergency stop"
        )
    {
        let restored = runtime.safety().safety.mode.to_runtime_mode();
        runtime.set_mode(restored);
        driver.reset_preemption_baseline();
    }

    let _escape_guard = ToolEscapePreemptionGuard::arm(Arc::clone(&driver));

    // L0 hard-forbidden shell/credential pre-screen before calling any cloud model!
    let pre_action = Action {
        id: format!("fv-l0-{}", &Uuid::new_v4().to_string()[..8]),
        kind: ActionKind::ShellCommand,
        target: None,
        payload: Some(user_goal.to_owned()),
        origin: Origin::User,
        semantic_tags: vec!["shell".to_owned()],
    };
    let pre_decision =
        SafetyGate::new().evaluate_with_config(&pre_action, &runtime.safety().safety);
    if pre_decision.is_blocked() {
        let reason = format!(
            "action blocked by L0 SafetyGate: {}",
            pre_decision.reasons.join("; ")
        );
        return FastVisionLoopOutcome::Blocked {
            reason,
            steps_executed: 0,
        };
    }

    let initial_obs = match capture_desktop_observation(driver.as_ref(), true).await {
        Ok(obs) => obs,
        Err(reason) => {
            return FastVisionLoopOutcome::Failed {
                reason,
                steps_executed: 0,
            };
        }
    };

    let tools = fast_vision_tool_declarations();
    let initial_prompt = format!(
        "User request: {user_goal}\nCurrent desktop state:\n{}",
        initial_obs.to_prompt_summary()
    );
    let mut contents: Vec<Value> = vec![GeminiFastVisionClient::build_user_turn(
        &initial_prompt,
        initial_obs.masked_jpeg.as_deref(),
    )];

    let mut steps_executed = 0_usize;
    let mut step_latencies_ms = Vec::new();
    let mut last_signature: Option<String> = None;
    let mut repeat_count = 0_usize;

    while steps_executed < max_steps {
        if runtime.mode() == Mode::Preempted || driver.poll_preemption().await.is_some() {
            let _ = driver.release_all_owned_inputs().await;
            return FastVisionLoopOutcome::Preempted {
                reason: "Preempted by user stop or Esc×2".to_owned(),
                steps_executed,
            };
        }

        let round_start = Instant::now();
        let step_resp = match client
            .generate_step(FAST_VISION_SYSTEM_INSTRUCTION, &tools, &contents)
            .await
        {
            Ok(resp) => resp,
            Err(ProviderError::HttpStatus { status, message }) => {
                return FastVisionLoopOutcome::Failed {
                    reason: format!("Gemini HTTP {status}: {message}"),
                    steps_executed,
                };
            }
            Err(err) => {
                return FastVisionLoopOutcome::Failed {
                    reason: err.to_string(),
                    steps_executed,
                };
            }
        };

        runtime.log_session(
            "INFO",
            "fast_vision.plan",
            &format!(
                "model={} plan_ms={} calls={} tokens_in={} tokens_out={}",
                client.model(),
                elapsed_ms(round_start),
                step_resp.tool_calls.len(),
                step_resp.usage.input_tokens,
                step_resp.usage.output_tokens
            ),
        );

        contents.push(step_resp.model_content);

        if step_resp.tool_calls.is_empty() {
            let summary = step_resp.text.unwrap_or_else(|| "Done.".to_owned());
            return FastVisionLoopOutcome::Completed {
                summary,
                steps_executed,
                step_latencies_ms,
            };
        }

        let mut fn_responses: Vec<(String, Value)> = Vec::new();
        let mut latest_jpeg: Option<Vec<u8>> = None;

        for tc in step_resp.tool_calls {
            if tc.name == "finish_task" {
                let summary = tc
                    .args
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Done.")
                    .to_owned();
                return FastVisionLoopOutcome::Completed {
                    summary,
                    steps_executed,
                    step_latencies_ms,
                };
            }

            let sig = format!("{}:{}", tc.name, tc.args);
            if last_signature.as_deref() == Some(sig.as_str()) {
                repeat_count += 1;
                if repeat_count >= 3 {
                    return FastVisionLoopOutcome::Failed {
                        reason: format!("halted repeated identical tool loop on '{}'", tc.name),
                        steps_executed,
                    };
                }
            } else {
                last_signature = Some(sig);
                repeat_count = 1;
            }

            let outcome = executor.execute_tool_call(&tc.id, &tc.name, &tc.args).await;
            step_latencies_ms.push(elapsed_ms(round_start));

            match outcome.status {
                DesktopToolStatus::Executed => {
                    steps_executed += 1;
                    if outcome.post_frame_jpeg.is_some() {
                        latest_jpeg = outcome.post_frame_jpeg;
                    }
                    fn_responses.push((tc.name, outcome.response_json));
                    if steps_executed >= max_steps {
                        break;
                    }
                }
                DesktopToolStatus::AwaitingApproval {
                    action_id, reason, ..
                } => {
                    return FastVisionLoopOutcome::AwaitingApproval {
                        action_id,
                        reason,
                        steps_executed,
                    };
                }
                DesktopToolStatus::BlockedBySafety { reason } => {
                    return FastVisionLoopOutcome::Blocked {
                        reason,
                        steps_executed,
                    };
                }
                DesktopToolStatus::Preempted { reason } => {
                    return FastVisionLoopOutcome::Preempted {
                        reason,
                        steps_executed,
                    };
                }
                DesktopToolStatus::Cancelled => {
                    return FastVisionLoopOutcome::Preempted {
                        reason: "Tool call cancelled".to_owned(),
                        steps_executed,
                    };
                }
                DesktopToolStatus::Failed { .. } => {
                    // Feed recoverable tool errors + fresh screenshot back to Gemini so it can
                    // adapt (e.g. see a browser Profile Picker or click an alternate control).
                    steps_executed += 1;
                    if outcome.post_frame_jpeg.is_some() {
                        latest_jpeg = outcome.post_frame_jpeg;
                    }
                    fn_responses.push((tc.name, outcome.response_json));
                }
            }
        }

        if !fn_responses.is_empty() {
            // Strip older inlineData JPEGs from earlier history turns to keep payload tiny & fast!
            strip_old_inline_images(&mut contents);
            contents.push(GeminiFastVisionClient::build_function_response_turn(
                &fn_responses,
                latest_jpeg.as_deref(),
            ));
        }
    }

    FastVisionLoopOutcome::MaxStepsReached {
        max_steps,
        steps_executed,
    }
}

fn strip_old_inline_images(contents: &mut [Value]) {
    for turn in contents {
        if let Some(parts) = turn.get_mut("parts").and_then(Value::as_array_mut) {
            parts.retain(|p| p.get("inlineData").is_none());
            if parts.is_empty() {
                parts.push(json!({ "text": "[prior screenshot omitted]" }));
            }
        }
    }
}

enum ToolOp {
    MoveCursor {
        point: Point,
        target: TargetRef,
    },
    DriverAction(Action),
    ManageWindow {
        request: WindowManagementRequest,
        target: TargetRef,
    },
}

impl ToolOp {
    fn as_policy_action(&self, obs: &DesktopObservationSnapshot) -> Action {
        match self {
            Self::MoveCursor { point, target } => Action {
                id: format!("tool-move-{}", &Uuid::new_v4().to_string()[..8]),
                kind: ActionKind::Observe,
                target: Some(target.clone()),
                payload: Some(format!("{},{}", point.x, point.y)),
                origin: Origin::Model,
                semantic_tags: vec!["live_tool".to_owned(), "move_mouse".to_owned()],
            },
            Self::ManageWindow { request, target } => Action {
                id: format!("tool-win-{}", &Uuid::new_v4().to_string()[..8]),
                kind: ActionKind::FocusWindow,
                target: Some(target.clone()),
                payload: Some(format!(
                    "{}:{}",
                    request.action.as_str(),
                    request.target.as_deref().unwrap_or("")
                )),
                origin: Origin::Model,
                semantic_tags: vec![
                    "live_tool".to_owned(),
                    "manage_window".to_owned(),
                    request.action.as_str().to_owned(),
                ],
            },
            Self::DriverAction(a) => {
                let mut cloned = a.clone();
                if cloned.target.is_none() {
                    cloned.target = Some(TargetRef {
                        window_id: obs.frame.active_window_id.clone(),
                        app_name: obs.frame.active_app_name.clone(),
                        domain: None,
                        control_id: None,
                        label: None,
                        bounds: None,
                        is_password_field: false,
                    });
                }
                cloned
            }
        }
    }
}

struct TranslatedToolPlan {
    step_label: String,
    ops: Vec<ToolOp>,
    post_settle_ms: u64,
}

/// Extracts the semantic UI target description from `click_target` arguments, accepting
/// canonical `"target"` as well as common model aliases (`"target_label"`, `"description"`,
/// `"element"`, `"label"`, `"query"`).
pub fn extract_click_target_arg(args: &Value) -> Option<&str> {
    for key in [
        "target",
        "target_label",
        "description",
        "element",
        "label",
        "query",
    ] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Errors produced when grounding or translating a desktop tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolTranslationError {
    InvalidArgs(String),
    SecurityBlocked(String),
}

#[allow(clippy::too_many_lines)]
fn translate_tool_call(
    name: &str,
    args: &Value,
    obs: &DesktopObservationSnapshot,
    step_num: usize,
) -> Result<TranslatedToolPlan, ToolTranslationError> {
    let uid = &Uuid::new_v4().to_string()[..8];
    match name {
        "manage_window" => {
            let raw_action = args
                .get("action")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolTranslationError::InvalidArgs(
                        "manage_window requires non-empty action".to_owned(),
                    )
                })?;
            let action = WindowAction::parse_str(raw_action).ok_or_else(|| {
                ToolTranslationError::InvalidArgs(format!(
                    "unsupported manage_window action '{raw_action}'"
                ))
            })?;
            let app = args
                .get("app")
                .or_else(|| args.get("app_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let target_arg = args
                .get("target")
                .or_else(|| args.get("direction"))
                .or_else(|| args.get("monitor"))
                .or_else(|| args.get("workspace"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| {
                    args.get("workspace")
                        .or_else(|| args.get("target"))
                        .and_then(Value::as_i64)
                        .map(|n| n.to_string())
                });
            if let Some(ref app_name) = app
                && is_excluded_vault_window(app_name, app_name)
            {
                return Err(ToolTranslationError::SecurityBlocked(format!(
                    "window management on excluded password vault '{app_name}' is forbidden"
                )));
            }
            if action == WindowAction::Close
                && app.is_none()
                && is_symbiosis_own_window(
                    &obs.frame.active_app_name,
                    &obs.frame.active_window_title,
                    0,
                    1,
                )
            {
                return Err(ToolTranslationError::SecurityBlocked(
                    "refusing to close Symbiosis itself unless explicitly requested; specify the target app name (e.g. app='Brave')".to_owned(),
                ));
            }
            let effective_app = app
                .clone()
                .unwrap_or_else(|| obs.frame.active_app_name.clone());
            let label = match (&app, &target_arg) {
                (Some(a), Some(t)) => format!("{} {a} ({t})", action.as_str()),
                (Some(a), None) => format!("{} {a}", action.as_str()),
                (None, Some(t)) => format!("{} ({t})", action.as_str()),
                (None, None) => action.as_str().to_owned(),
            };
            let target_ref = TargetRef {
                window_id: obs.frame.active_window_id.clone(),
                app_name: effective_app,
                domain: None,
                control_id: None,
                label: Some(label.clone()),
                bounds: None,
                is_password_field: false,
            };
            Ok(TranslatedToolPlan {
                step_label: format!("Step {step_num}: Window {label}…"),
                ops: vec![ToolOp::ManageWindow {
                    request: WindowManagementRequest {
                        action,
                        app,
                        target: target_arg,
                    },
                    target: target_ref,
                }],
                post_settle_ms: 80,
            })
        }
        "launch_or_focus_app" => {
            let app_name = args
                .get("app_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolTranslationError::InvalidArgs(
                        "launch_or_focus_app requires app_name".to_owned(),
                    )
                })?;
            if is_excluded_vault_window(app_name, app_name) {
                return Err(ToolTranslationError::SecurityBlocked(format!(
                    "interaction with password vault '{app_name}' is forbidden"
                )));
            }
            let action = Action {
                id: format!("tool-launch-{uid}"),
                kind: ActionKind::LaunchApp,
                target: Some(TargetRef {
                    window_id: format!("win-{}", app_name.to_ascii_lowercase().replace(' ', "-")),
                    app_name: app_name.to_owned(),
                    domain: None,
                    control_id: None,
                    label: Some(format!("Open {app_name}")),
                    bounds: None,
                    is_password_field: false,
                }),
                payload: Some(app_name.to_owned()),
                origin: Origin::Model,
                semantic_tags: vec!["live_tool".to_owned(), "launch_or_focus_app".to_owned()],
            };
            Ok(TranslatedToolPlan {
                step_label: format!("Step {step_num}: Opening {app_name}…"),
                ops: vec![ToolOp::DriverAction(action)],
                post_settle_ms: 80,
            })
        }
        "click" => {
            let x_norm = parse_int_arg(args, "x").ok_or_else(|| {
                ToolTranslationError::InvalidArgs("click requires integer x".to_owned())
            })?;
            let y_norm = parse_int_arg(args, "y").ok_or_else(|| {
                ToolTranslationError::InvalidArgs("click requires integer y".to_owned())
            })?;
            let pt = match (
                parse_int_arg(args, "_grounded_px_x"),
                parse_int_arg(args, "_grounded_px_y"),
            ) {
                (Some(gx), Some(gy)) => Point { x: gx, y: gy },
                _ => normalized_to_desktop_pixel(x_norm, y_norm, obs.monitor_bounds),
            };
            let button = args
                .get("button")
                .and_then(Value::as_str)
                .unwrap_or("left")
                .to_ascii_lowercase();
            let double_click = args
                .get("double_click")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let target_label = args
                .get("target_label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let hit_ctrl = find_control_at_point(&obs.controls, pt);
            let hits_blackout = obs
                .frame
                .blackout_rects
                .iter()
                .any(|r| rect_contains_point(*r, pt));
            let is_password_field = hits_blackout
                || hit_ctrl.is_some_and(|c| c.is_password || c.role == ControlRole::PasswordField);

            let effective_label = target_label
                .clone()
                .or_else(|| hit_ctrl.map(|c| c.label.clone()));

            let mut kind = if double_click || button == "double" {
                ActionKind::DoubleClick
            } else if button == "right" {
                ActionKind::RightClick
            } else {
                ActionKind::Click
            };
            let mut tags = vec!["live_tool".to_owned(), "click".to_owned()];

            if let Some(ref lbl) = effective_label {
                let lower = lbl.to_ascii_lowercase();
                if lower.contains("place order")
                    || lower.contains("pay now")
                    || lower.contains("confirm payment")
                    || lower.contains("checkout")
                    || lower.contains("wire transfer")
                {
                    kind = ActionKind::Pay;
                    tags.push("pay".to_owned());
                } else if lower.contains("delete")
                    || lower.contains("erase")
                    || lower.contains("remove permanently")
                {
                    kind = ActionKind::Delete;
                    tags.push("delete".to_owned());
                } else if lower == "send"
                    || lower.starts_with("send ")
                    || lower.ends_with(" send")
                    || lower.contains("send email")
                    || lower.contains("send message")
                {
                    kind = ActionKind::Send;
                    tags.push("send".to_owned());
                }
            }

            let bounds = Rect {
                x: pt.x.saturating_sub(2),
                y: pt.y.saturating_sub(2),
                width: 4,
                height: 4,
            };
            let target_app_name = args
                .get("_grounded_app_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&obs.frame.active_app_name)
                .to_owned();
            let action = Action {
                id: format!("tool-click-{uid}"),
                kind,
                target: Some(TargetRef {
                    window_id: obs.frame.active_window_id.clone(),
                    app_name: target_app_name,
                    domain: None,
                    control_id: hit_ctrl.map(|c| c.id.clone()),
                    label: effective_label.clone(),
                    bounds: Some(bounds),
                    is_password_field,
                }),
                payload: None,
                origin: Origin::Model,
                semantic_tags: tags,
            };
            let click_verb = match kind {
                ActionKind::RightClick => "Right-clicking",
                ActionKind::DoubleClick => "Double-clicking",
                _ => "Clicking",
            };
            let step_label = match effective_label {
                Some(ref lbl) => format!("Step {step_num}: {click_verb} \"{lbl}\"…"),
                None => format!("Step {step_num}: {click_verb} ({x_norm}, {y_norm})…"),
            };
            Ok(TranslatedToolPlan {
                step_label,
                ops: vec![ToolOp::DriverAction(action)],
                // Allow ~200 ms for dropdown menus, submenus, and navigation links to render
                // before capturing the post-click visual diff and fresh screenshot.
                post_settle_ms: 200,
            })
        }
        "move_mouse" => {
            let x_norm = parse_int_arg(args, "x").ok_or_else(|| {
                ToolTranslationError::InvalidArgs("move_mouse requires integer x".to_owned())
            })?;
            let y_norm = parse_int_arg(args, "y").ok_or_else(|| {
                ToolTranslationError::InvalidArgs("move_mouse requires integer y".to_owned())
            })?;
            let pt = normalized_to_desktop_pixel(x_norm, y_norm, obs.monitor_bounds);
            let target = TargetRef {
                window_id: obs.frame.active_window_id.clone(),
                app_name: obs.frame.active_app_name.clone(),
                domain: None,
                control_id: None,
                label: Some(format!("Move cursor ({x_norm}, {y_norm})")),
                bounds: Some(Rect {
                    x: pt.x,
                    y: pt.y,
                    width: 1,
                    height: 1,
                }),
                is_password_field: false,
            };
            Ok(TranslatedToolPlan {
                step_label: format!("Step {step_num}: Moving cursor…"),
                ops: vec![ToolOp::MoveCursor { point: pt, target }],
                post_settle_ms: 40,
            })
        }
        "type_text" => {
            let text = args.get("text").and_then(Value::as_str).ok_or_else(|| {
                ToolTranslationError::InvalidArgs("type_text requires text".to_owned())
            })?;
            let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
            let focused_is_password = obs
                .controls
                .iter()
                .any(|c| c.focused && (c.is_password || c.role == ControlRole::PasswordField));
            let active_is_terminal = is_terminal_app(&obs.frame.active_app_name);

            let (kind, tags) = if active_is_terminal {
                (
                    ActionKind::ShellCommand,
                    vec!["live_tool".to_owned(), "shell".to_owned()],
                )
            } else {
                (
                    ActionKind::TypeText,
                    vec!["live_tool".to_owned(), "type_text".to_owned()],
                )
            };

            // Also pre-screen shell/dangerous payloads even outside detected terminal emulators!
            let shell_probe = Action {
                id: format!("tool-type-probe-{uid}"),
                kind: ActionKind::ShellCommand,
                target: None,
                payload: Some(text.to_owned()),
                origin: Origin::Model,
                semantic_tags: vec!["shell".to_owned()],
            };
            let probe_decision = SafetyGate::new().evaluate(&shell_probe);
            if probe_decision.is_blocked() {
                return Err(ToolTranslationError::SecurityBlocked(format!(
                    "dangerous payload blocked by L0 SafetyGate: {}",
                    probe_decision.reasons.join("; ")
                )));
            }

            let mut ops = vec![ToolOp::DriverAction(Action {
                id: format!("tool-type-{uid}"),
                kind,
                target: Some(TargetRef {
                    window_id: obs.frame.active_window_id.clone(),
                    app_name: obs.frame.active_app_name.clone(),
                    domain: None,
                    control_id: None,
                    label: Some("Type text".to_owned()),
                    bounds: None,
                    is_password_field: focused_is_password,
                }),
                payload: Some(text.to_owned()),
                origin: Origin::Model,
                semantic_tags: tags,
            })];
            if submit && !active_is_terminal {
                ops.push(ToolOp::DriverAction(Action {
                    id: format!("tool-submit-{uid}"),
                    kind: ActionKind::KeyChord,
                    target: Some(TargetRef {
                        window_id: obs.frame.active_window_id.clone(),
                        app_name: obs.frame.active_app_name.clone(),
                        domain: None,
                        control_id: None,
                        label: Some("Enter".to_owned()),
                        bounds: None,
                        is_password_field: focused_is_password,
                    }),
                    payload: Some("Enter".to_owned()),
                    origin: Origin::Model,
                    semantic_tags: vec!["live_tool".to_owned(), "submit".to_owned()],
                }));
            }
            let preview = format_safe_typed_preview(text);
            Ok(TranslatedToolPlan {
                step_label: format!("Step {step_num}: Typing {preview}…"),
                ops,
                post_settle_ms: 120,
            })
        }
        "press_keys" => {
            let keys_arr = args.get("keys").and_then(Value::as_array).ok_or_else(|| {
                ToolTranslationError::InvalidArgs("press_keys requires keys array".to_owned())
            })?;
            let chord = normalize_key_chord_array(keys_arr).ok_or_else(|| {
                ToolTranslationError::InvalidArgs(
                    "press_keys requires non-empty key names".to_owned(),
                )
            })?;
            let action = Action {
                id: format!("tool-keys-{uid}"),
                kind: ActionKind::KeyChord,
                target: Some(TargetRef {
                    window_id: obs.frame.active_window_id.clone(),
                    app_name: obs.frame.active_app_name.clone(),
                    domain: None,
                    control_id: None,
                    label: Some(chord.clone()),
                    bounds: None,
                    is_password_field: false,
                }),
                payload: Some(chord.clone()),
                origin: Origin::Model,
                semantic_tags: vec!["live_tool".to_owned(), "press_keys".to_owned()],
            };
            let friendly = friendly_chord_label(&chord);
            Ok(TranslatedToolPlan {
                step_label: format!("Step {step_num}: {friendly}…"),
                ops: vec![ToolOp::DriverAction(action)],
                post_settle_ms: 70,
            })
        }
        "scroll" => {
            let dir = args
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("down")
                .to_ascii_lowercase();
            if !matches!(dir.as_str(), "up" | "down" | "left" | "right") {
                return Err(ToolTranslationError::InvalidArgs(format!(
                    "invalid scroll direction '{dir}'"
                )));
            }
            let amount = args
                .get("amount")
                .and_then(Value::as_i64)
                .unwrap_or(5)
                .clamp(1, 50);
            let mut ops = Vec::new();
            if let (Some(xn), Some(yn)) = (parse_int_arg(args, "x"), parse_int_arg(args, "y")) {
                let pt = normalized_to_desktop_pixel(xn, yn, obs.monitor_bounds);
                ops.push(ToolOp::MoveCursor {
                    point: pt,
                    target: TargetRef {
                        window_id: obs.frame.active_window_id.clone(),
                        app_name: obs.frame.active_app_name.clone(),
                        domain: None,
                        control_id: None,
                        label: Some("Hover before scroll".to_owned()),
                        bounds: Some(Rect {
                            x: pt.x,
                            y: pt.y,
                            width: 1,
                            height: 1,
                        }),
                        is_password_field: false,
                    },
                });
            }
            ops.push(ToolOp::DriverAction(Action {
                id: format!("tool-scroll-{uid}"),
                kind: ActionKind::Scroll,
                target: Some(TargetRef {
                    window_id: obs.frame.active_window_id.clone(),
                    app_name: obs.frame.active_app_name.clone(),
                    domain: None,
                    control_id: None,
                    label: Some(format!("Scroll {dir}")),
                    bounds: None,
                    is_password_field: false,
                }),
                payload: Some(format!("{dir}:{amount}")),
                origin: Origin::Model,
                semantic_tags: vec!["live_tool".to_owned(), "scroll".to_owned()],
            }));
            Ok(TranslatedToolPlan {
                step_label: format!("Step {step_num}: Scrolling {dir}…"),
                ops,
                post_settle_ms: 60,
            })
        }
        "open_url" => {
            let raw_url = args
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolTranslationError::InvalidArgs("open_url requires url".to_owned())
                })?;
            let validated_url =
                validate_http_url(raw_url).map_err(ToolTranslationError::SecurityBlocked)?;
            let browser = args
                .get("browser")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(
                    || infer_browser_name(&obs.frame.active_app_name),
                    str::to_owned,
                );
            if is_excluded_vault_window(&browser, &browser) {
                return Err(ToolTranslationError::SecurityBlocked(format!(
                    "interaction with password vault '{browser}' is forbidden"
                )));
            }
            let primary_mod = if cfg!(target_os = "macos") {
                "Super"
            } else {
                "Ctrl"
            };
            let browser_target = TargetRef {
                window_id: format!("win-{}", browser.to_ascii_lowercase().replace(' ', "-")),
                app_name: browser.clone(),
                domain: Some(validated_url.clone()),
                control_id: None,
                label: Some(format!("Open {validated_url} in {browser}")),
                bounds: None,
                is_password_field: false,
            };
            let ops = vec![
                ToolOp::DriverAction(Action {
                    id: format!("tool-url-app-{uid}"),
                    kind: ActionKind::LaunchApp,
                    target: Some(browser_target.clone()),
                    payload: Some(browser.clone()),
                    origin: Origin::Model,
                    semantic_tags: vec!["live_tool".to_owned(), "open_url".to_owned()],
                }),
                ToolOp::DriverAction(Action {
                    id: format!("tool-url-tab-{uid}"),
                    kind: ActionKind::KeyChord,
                    target: Some(browser_target.clone()),
                    payload: Some(format!("{primary_mod}+T")),
                    origin: Origin::Model,
                    semantic_tags: vec!["live_tool".to_owned(), "open_url".to_owned()],
                }),
                ToolOp::DriverAction(Action {
                    id: format!("tool-url-type-{uid}"),
                    kind: ActionKind::TypeText,
                    target: Some(browser_target.clone()),
                    payload: Some(validated_url.clone()),
                    origin: Origin::Model,
                    semantic_tags: vec!["live_tool".to_owned(), "open_url".to_owned()],
                }),
                ToolOp::DriverAction(Action {
                    id: format!("tool-url-go-{uid}"),
                    kind: ActionKind::KeyChord,
                    target: Some(browser_target),
                    payload: Some("Enter".to_owned()),
                    origin: Origin::Model,
                    semantic_tags: vec!["live_tool".to_owned(), "open_url".to_owned()],
                }),
            ];
            let short_host = validated_url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or(&validated_url);
            Ok(TranslatedToolPlan {
                step_label: format!("Step {step_num}: Navigating to {short_host}…"),
                ops,
                post_settle_ms: 80,
            })
        }
        other => Err(ToolTranslationError::InvalidArgs(format!(
            "unknown desktop tool '{other}'"
        ))),
    }
}

/// Enforces strict `http://` or `https://` URL allowlist for `open_url`.
pub fn validate_http_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("file:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("ms-msdt:")
    {
        return Err(format!(
            "blocked dangerous URI scheme in open_url: '{trimmed}'"
        ));
    }
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(format!(
            "open_url only allows http:// or https:// URLs (got '{trimmed}')"
        ));
    }
    if trimmed.chars().any(char::is_control) || trimmed.contains(char::is_whitespace) {
        return Err("open_url rejected URL containing control characters or whitespace".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Normalizes a Gemini `press_keys` array like `["Control", "t"]` into `"Ctrl+T"`.
pub fn normalize_key_chord_array(keys: &[Value]) -> Option<String> {
    let mut parts = Vec::new();
    for item in keys {
        let raw = item.as_str()?.trim();
        if raw.is_empty() {
            continue;
        }
        let mapped = match raw.to_ascii_lowercase().as_str() {
            "control" | "ctrl" | "ctrl_l" | "ctrl_r" => "Ctrl".to_owned(),
            "shift" | "shift_l" | "shift_r" => "Shift".to_owned(),
            "alt" | "option" | "alt_l" | "alt_r" => "Alt".to_owned(),
            "meta" | "super" | "cmd" | "command" | "win" | "gui" => "Super".to_owned(),
            "enter" | "return" => "Enter".to_owned(),
            "escape" | "esc" => "Escape".to_owned(),
            "tab" => "Tab".to_owned(),
            "backspace" => "Backspace".to_owned(),
            "delete" | "del" => "Delete".to_owned(),
            "space" | " " => "Space".to_owned(),
            "arrowup" | "up" => "Up".to_owned(),
            "arrowdown" | "down" => "Down".to_owned(),
            "arrowleft" | "left" => "Left".to_owned(),
            "arrowright" | "right" => "Right".to_owned(),
            s if s.len() == 1 => s.to_ascii_uppercase(),
            _ => raw.to_owned(),
        };
        parts.push(mapped);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("+"))
    }
}

fn format_safe_typed_preview(text: &str) -> String {
    let char_len = text.chars().count();
    let digit_count = text.chars().filter(char::is_ascii_digit).count();
    let lower = text.to_ascii_lowercase();
    let looks_sensitive = digit_count >= 6
        || lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("sk-")
        || lower.contains("aiza");
    if looks_sensitive {
        return format!("[REDACTED_INPUT len={char_len}]");
    }
    if char_len > 28 {
        let s: String = text.chars().take(28).collect();
        format!("\"{s}…\"")
    } else {
        format!("\"{text}\"")
    }
}

fn friendly_chord_label(chord: &str) -> String {
    match chord {
        "Ctrl+T" | "Super+T" => "Opening new tab".to_owned(),
        "Ctrl+W" | "Super+W" => "Closing tab".to_owned(),
        "Ctrl+L" | "Super+L" => "Focusing address bar".to_owned(),
        "Ctrl+N" | "Super+N" => "Opening new window".to_owned(),
        "Enter" => "Pressing Enter".to_owned(),
        "Escape" => "Pressing Escape".to_owned(),
        other => format!("Pressing {other}"),
    }
}

fn infer_browser_name(active_app: &str) -> String {
    let lower = active_app.to_ascii_lowercase();
    for (needle, name) in [
        ("brave", "Brave"),
        ("firefox", "Firefox"),
        ("chromium", "Chromium"),
        ("chrome", "Chrome"),
        ("zen", "Zen"),
        ("vivaldi", "Vivaldi"),
        ("edge", "Edge"),
    ] {
        if lower.contains(needle) {
            return name.to_owned();
        }
    }
    "Brave".to_owned()
}

fn is_terminal_app(app_name: &str) -> bool {
    let lower = app_name.to_ascii_lowercase();
    [
        "alacritty",
        "kitty",
        "foot",
        "ghostty",
        "wezterm",
        "konsole",
        "gnome-terminal",
        "xterm",
        "terminal",
        "iterm",
        "powershell",
        "cmd.exe",
        "warp",
        "terminator",
        "tilix",
        "st-256color",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn parse_int_arg(args: &Value, key: &str) -> Option<i32> {
    args.get(key).and_then(|v| {
        v.as_i64().and_then(|n| i32::try_from(n).ok()).or_else(|| {
            #[allow(clippy::cast_possible_truncation)]
            v.as_f64().map(|f| f.round() as i32)
        })
    })
}

/// Resolved target window crop across ANY visible monitor for high-precision grounding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetWindowCrop {
    pub app_name: String,
    pub bounds: Rect,
    pub monitor_name: Option<String>,
    pub monitor_bounds: Rect,
    pub cross_monitor: bool,
}

/// Returns `true` when the currently focused window (`active_app`, `active_title`) genuinely
/// matches `requested_app` (preventing false positives where focus stayed on a terminal like
/// `foot` or an IDE whose title happens to mention the requested app).
pub fn active_window_matches_app_name(
    active_app: &str,
    active_title: &str,
    requested_app: &str,
) -> bool {
    let active_lower = active_app.trim().to_ascii_lowercase();
    let title_lower = active_title.trim().to_ascii_lowercase();
    let req_lower = requested_app.trim().to_ascii_lowercase();
    if active_lower.is_empty() || req_lower.is_empty() {
        return false;
    }
    // Strictly reject Chromium/Brave/Chrome/Edge PWA web-app windows (such as
    // `brave-<32char>-Default` / `servicebay`) when the user asked for the generic browser!
    if is_generic_browser_request(requested_app) && is_chromium_pwa_class(active_app) {
        return false;
    }
    if active_lower == req_lower {
        return true;
    }

    let req_aliases: Vec<&str> = match req_lower.as_str() {
        "brave" | "brave browser" | "brave-browser" => vec!["brave"],
        "thunderbird" | "mail" | "email" | "mozilla thunderbird" => vec!["thunderbird"],
        "chrome" | "google chrome" | "google-chrome" => vec!["chrome"],
        "chromium" => vec!["chromium"],
        "firefox" | "mozilla firefox" => vec!["firefox"],
        "zen" | "zen browser" => vec!["zen"],
        "edge" | "microsoft edge" => vec!["edge", "msedge"],
        "orca" | "orca ide" | "orca-ide" => vec!["orca"],
        "vscode" | "vs code" | "visual studio code" | "code" => vec!["code", "codium"],
        "files" | "file manager" | "nautilus" | "dolphin" | "thunar" | "finder" => {
            vec!["nautilus", "dolphin", "thunar", "files", "finder", "nemo"]
        }
        "terminal" | "shell" | "console" => vec![
            "foot",
            "kitty",
            "alacritty",
            "ghostty",
            "wezterm",
            "konsole",
            "gnome-terminal",
            "terminal",
            "iterm",
            "warp",
        ],
        "symbiosis" | "symbiosis desktop" => vec!["symbiosis"],
        _ => Vec::new(),
    };

    let active_tail = active_lower.rsplit('.').next().unwrap_or(&active_lower);
    let active_tokens: Vec<&str> = active_tail
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| s.len() >= 2)
        .collect();

    if !req_aliases.is_empty()
        && req_aliases
            .iter()
            .any(|alias| active_lower.contains(alias) || active_tokens.contains(alias))
    {
        return true;
    }

    let req_tokens: Vec<&str> = req_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| {
            s.len() >= 3
                && !matches!(
                    *s,
                    "app" | "application" | "browser" | "open" | "launch" | "the" | "new"
                )
        })
        .collect();

    if active_lower.contains(&req_lower)
        || req_lower.contains(active_tail)
        || req_tokens
            .iter()
            .any(|tok| active_tokens.contains(tok) || (tok.len() >= 4 && active_tail.contains(tok)))
    {
        return true;
    }

    // Never match a terminal or code editor by window title alone when the user asked for a
    // non-terminal app (prevents `foot` titled "thunderbird" from passing as Thunderbird!).
    let active_is_terminal_or_ide = is_terminal_app(&active_lower)
        || active_lower.contains("orca")
        || active_lower.contains("code")
        || active_lower.contains("nvim")
        || active_lower.contains("vim");
    if active_is_terminal_or_ide && !is_terminal_app(&req_lower) && req_lower != "terminal" {
        return false;
    }

    if !title_lower.is_empty() {
        if !req_aliases.is_empty()
            && req_aliases.iter().any(|alias| {
                title_lower
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|wt| wt == *alias)
            })
        {
            return true;
        }
        if req_tokens.iter().any(|tok| {
            tok.len() >= 4
                && title_lower
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|wt| wt == *tok)
        }) {
            return true;
        }
    }

    false
}

/// Detects when a focused browser window is showing a Profile Picker / startup profile selector
/// (such as Brave's bare `"Brave"` profile chooser window) rather than an active tabbed browser
/// window capable of accepting `Ctrl+T` + URL navigation.
pub fn detect_browser_profile_picker(
    app_name: &str,
    window_title: &str,
    controls: &[ControlNode],
) -> Option<String> {
    let app_lower = app_name.trim().to_ascii_lowercase();
    let title_trimmed = window_title.trim();
    let title_lower = title_trimmed.to_ascii_lowercase();

    let is_brave = app_lower.contains("brave");
    let is_chrome = app_lower.contains("chrome") || app_lower.contains("chromium");
    let is_firefox = app_lower.contains("firefox") || app_lower.contains("zen");
    let is_edge = app_lower.contains("edge") || app_lower.contains("vivaldi");
    if !(is_brave || is_chrome || is_firefox || is_edge) {
        return None;
    }

    let title_is_picker = (is_brave
        && (title_lower == "brave"
            || title_lower == "brave browser"
            || title_lower.contains("who's using brave")
            || title_lower.contains("profile picker")))
        || (is_chrome
            && (title_lower == "google chrome"
                || title_lower == "chrome"
                || title_lower == "chromium"
                || title_lower.contains("who's using chrome")
                || title_lower.contains("profile picker")))
        || (is_firefox
            && (title_lower.contains("choose user profile")
                || title_lower.contains("profile manager")))
        || (is_edge
            && (title_lower == "microsoft edge"
                || title_lower == "edge"
                || title_lower.contains("who's using edge")))
        || title_lower.contains("choose your profile")
        || title_lower.contains("select a profile");

    if title_is_picker {
        return Some(format!(
            "Browser '{}' is showing its Profile Picker window (title=\"{title_trimmed}\") rather than an open browser tab",
            app_name.trim()
        ));
    }

    let has_address_bar = controls.iter().any(|c| {
        let lbl = c.label.to_ascii_lowercase();
        lbl.contains("address and search bar")
            || lbl.contains("address bar")
            || lbl.contains("new tab")
            || lbl.contains("reload")
    });
    if !has_address_bar {
        let has_picker_cue = controls.iter().any(|c| {
            let lbl = c.label.to_ascii_lowercase();
            lbl.contains("who's using brave")
                || lbl.contains("who's using chrome")
                || lbl.contains("guest profile")
                || lbl.contains("add new profile")
                || lbl.contains("manage profiles")
                || lbl.contains("choose your profile")
        });
        if has_picker_cue {
            return Some(format!(
                "Browser '{}' appears to be displaying a Profile Picker dialog",
                app_name.trim()
            ));
        }
    }

    None
}

/// Selects a visible window across ALL active monitors to capture & crop for high-precision GUI
/// grounding when `target` explicitly references that window (e.g. `"URL bar in Brave"` on
/// `HDMI-A-1` while `DP-1` is focused, or `"Write button in Thunderbird"` on `DP-1`).
pub fn select_target_window_across_monitors(
    target: &str,
    obs: &DesktopObservationSnapshot,
) -> Option<TargetWindowCrop> {
    let lower = target.to_ascii_lowercase();
    if [
        "taskbar",
        "top bar",
        "status bar",
        "dock",
        "desktop",
        "system tray",
        "waybar",
        "workspace",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return None;
    }

    let target_tokens: Vec<String> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| s.len() >= 3)
        .map(str::to_owned)
        .collect();
    if target_tokens.is_empty() {
        return None;
    }

    let candidates = if obs.frame.all_visible_windows.is_empty() {
        &obs.frame.visible_windows
    } else {
        &obs.frame.all_visible_windows
    };

    let mut best: Option<(u8, TargetWindowCrop)> = None;

    for win in candidates {
        if is_excluded_vault_window(&win.app_name, &win.title) {
            continue;
        }
        let b = win.bounds;
        if b.width < 200 || b.height < 150 {
            continue;
        }
        let win_mon_bounds = win.monitor_bounds.unwrap_or(obs.monitor_bounds);
        let cross_monitor = match (&win.monitor_name, &obs.monitor_name) {
            (Some(wm), Some(om)) => !wm.eq_ignore_ascii_case(om),
            _ => !rect_contains_point(obs.monitor_bounds, b.center()),
        };

        // On the SAME monitor, skip cropping a window that already fills >92% of both axes.
        // On ANOTHER monitor, ALWAYS select it so we capture THAT monitor instead of the wrong one!
        if !cross_monitor
            && u64::from(b.width) * 100 >= u64::from(obs.monitor_bounds.width.max(1)) * 92
            && u64::from(b.height) * 100 >= u64::from(obs.monitor_bounds.height.max(1)) * 92
        {
            continue;
        }

        let app_lower = win.app_name.to_ascii_lowercase();
        let app_tail = app_lower.rsplit('.').next().unwrap_or(&app_lower);
        let app_parts: Vec<&str> = app_tail
            .split(['-', '_', ' '])
            .filter(|s| s.len() >= 3 && !matches!(*s, "ide" | "app" | "browser" | "org" | "com"))
            .collect();

        let app_match = target_tokens.iter().any(|tok| {
            // Never match a Chromium/Brave PWA (e.g. `brave-<32char>-Default` / `servicebay`)
            // on generic browser tokens like `"brave"` or `"chrome"`!
            if is_chromium_pwa_class(&win.app_name) && is_generic_browser_request(tok) {
                return false;
            }
            tok == &app_lower
                || tok == app_tail
                || app_parts.iter().any(|p| p == tok)
                || (tok.len() >= 4 && app_tail.contains(tok.as_str()))
        });
        let title_lower = win.title.to_ascii_lowercase();
        let title_match = !app_match
            && target_tokens.iter().any(|tok| {
                tok.len() >= 5
                    && title_lower
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|wt| wt == tok)
            });

        if app_match || title_match {
            let is_picker = detect_browser_profile_picker(&win.app_name, &win.title, &[]).is_some();
            let rank = match (app_match, is_picker, win.focused) {
                (true, false, true) => 0,
                (true, false, false) => 1,
                (true, true, true) => 2,
                (true, true, false) => 3,
                (false, false, true) => 4,
                (false, false, false) => 5,
                (false, true, _) => 6,
            };
            if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                best = Some((
                    rank,
                    TargetWindowCrop {
                        app_name: win.app_name.clone(),
                        bounds: b,
                        monitor_name: win.monitor_name.clone(),
                        monitor_bounds: win_mon_bounds,
                        cross_monitor,
                    },
                ));
            }
        }
    }

    best.map(|(_, crop)| crop)
}

/// Selects a visible window bounding rectangle on the captured monitor to crop for
/// high-precision GUI grounding when `target` explicitly references that window (e.g.
/// `"Write button in Thunderbird"` or `"Symbiosis agent in Orca left sidebar"`).
pub fn select_target_window_crop(target: &str, obs: &DesktopObservationSnapshot) -> Option<Rect> {
    select_target_window_across_monitors(target, obs).map(|crop| crop.bounds)
}

fn rect_contains_point(rect: Rect, pt: Point) -> bool {
    let max_x = rect
        .x
        .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX));
    let max_y = rect
        .y
        .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX));
    pt.x >= rect.x && pt.x <= max_x && pt.y >= rect.y && pt.y <= max_y
}

fn point_distance_to_rect(pt: Point, rect: Rect) -> u32 {
    let right = rect
        .x
        .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX));
    let bottom = rect
        .y
        .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX));
    let dx = if pt.x < rect.x {
        rect.x.abs_diff(pt.x)
    } else if pt.x > right {
        pt.x.abs_diff(right)
    } else {
        0
    };
    let dy = if pt.y < rect.y {
        rect.y.abs_diff(pt.y)
    } else if pt.y > bottom {
        pt.y.abs_diff(bottom)
    } else {
        0
    };
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    ((f64::from(dx).powi(2) + f64::from(dy).powi(2))
        .sqrt()
        .ceil() as u32)
}

/// Extracts `(width, height)` from raw JPEG bytes by scanning SOF markers (zero `unsafe`).
pub fn extract_jpeg_dimensions(jpeg: &[u8]) -> Option<(u32, u32)> {
    if jpeg.len() < 4 || jpeg[0] != 0xFF || jpeg[1] != 0xD8 {
        return None;
    }
    let mut i = 2_usize;
    while i + 3 < jpeg.len() {
        if jpeg[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < jpeg.len() && jpeg[i] == 0xFF {
            i += 1;
        }
        if i >= jpeg.len() {
            break;
        }
        let marker = jpeg[i];
        i += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if i + 1 >= jpeg.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([jpeg[i], jpeg[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > jpeg.len() {
            break;
        }
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof && seg_len >= 7 {
            let h = u32::from(u16::from_be_bytes([jpeg[i + 3], jpeg[i + 4]]));
            let w = u32::from(u16::from_be_bytes([jpeg[i + 5], jpeg[i + 6]]));
            if w > 0 && h > 0 {
                return Some((w, h));
            }
        }
        i += seg_len;
    }
    None
}

fn find_control_at_point(controls: &[ControlNode], pt: Point) -> Option<&ControlNode> {
    // Prefer smallest containing control (most specific button/input rather than outer window).
    controls
        .iter()
        .filter(|c| c.enabled && rect_contains_point(c.bounds, pt))
        .min_by_key(|c| u64::from(c.bounds.width).saturating_mul(u64::from(c.bounds.height)))
}

fn build_tool_approval_challenge(
    action: &Action,
    frame: &CapturedFrame,
    now_ms: u64,
) -> ApprovalChallenge {
    let raw_summary = format!(
        "{:?} {} {}",
        action.kind,
        action
            .target
            .as_ref()
            .and_then(|t| t.label.as_deref())
            .unwrap_or(&frame.active_app_name),
        action.payload.as_deref().unwrap_or("")
    );
    let redacted = PrivacyRedactor::new().redact(&raw_summary).redacted_text;
    let summary = sanitize_for_human_display(&redacted).escaped_display;
    let target_bounds = action
        .target
        .as_ref()
        .and_then(|t| t.bounds)
        .unwrap_or(Rect {
            x: 0,
            y: 0,
            width: frame.signature.width,
            height: frame.signature.height,
        });
    let digest = format!(
        "{:?}:{}:{}",
        action.kind,
        action.id,
        action.payload.as_deref().unwrap_or("")
    );
    ApprovalChallenge {
        nonce: ChallengeNonce::new(format!("nonce-{}", Uuid::new_v4().simple())),
        action_id: action.id.clone(),
        action_digest: digest,
        summary,
        target_window_id: frame.active_window_id.clone(),
        target_bounds,
        frame_signature: frame.signature.clone(),
        requires_scroll: false,
        require_f8_2fa: false,
        issued_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(30_000),
    }
}

#[allow(clippy::cast_possible_truncation)]
fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[allow(clippy::cast_possible_truncation)]
fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
