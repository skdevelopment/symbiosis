//! Dedicated Tauri v2 Approval Popup Window (`#approval`).
//!
//! Security invariants:
//! - Enforces strict per-window label verification (`window.label() == "approval"`).
//! - NEVER reads `approval_key_hex` from `bridge.json`, NEVER forges broker HMAC
//!   attestations, NEVER fabricates client-side `ToctouSnapshot`s, and NEVER exposes
//!   `signature_hex` to webview JS.
//! - Live broker-backed approvals are handled strictly by the broker-spawned native
//!   `symbiosis-approval` process with server-side live TOCTOU; approving a broker-backed
//!   challenge from the low-trust webview fails closed.
//! - Local UI test simulations use `symbiosis-approval`'s [`sign_approval_attestation`]
//!   with a CSPRNG ephemeral key (failing closed if CSPRNG fails, with zero hardcoded
//!   fallback keys) to verify the 350 ms anti-clickjacking dwell, scroll-to-bottom lock,
//!   optional `F8` hardware 2FA, and timeout-always-denies semantics.
//! - Checks actual `set_content_protected(true)` support and reports `capture_excluded: false`
//!   honestly on Linux where GTK3/WebKitGTK does not enforce capture exclusion.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use symbiosis_approval::{
    IpcSecretKey, PhysicalApprovalInput, SignedApprovalEnvelope, sign_approval_attestation,
};
use symbiosis_protocol::{ApprovalChallenge, ChallengeNonce, FrameSignature, Rect};
use tauri::{AppHandle, Emitter, LogicalPosition, Manager, WebviewWindow};

static CHALLENGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Current Unix epoch timestamp in milliseconds.
pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Enforces that privileged approval commands are invoked strictly from the `"approval"` window.
pub fn verify_approval_window_label(label: &str) -> Result<(), String> {
    if label == "approval" {
        Ok(())
    } else {
        Err(format!(
            "approval command rejected: window '{label}' is not authorized (only 'approval' is permitted)"
        ))
    }
}

/// Attempts OS capture exclusion and reports honestly whether it is enforced.
///
/// On Linux (Wayland & X11), Tauri v2 / GTK3 `set_content_protected(true)` is an
/// unsupported no-op, so this always returns `false` on Linux rather than showing a
/// false green security badge.
pub fn apply_capture_exclusion(window: &WebviewWindow) -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = window.set_content_protected(true);
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        window.set_content_protected(true).is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundsPayload {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl From<Rect> for BoundsPayload {
    fn from(r: Rect) -> Self {
        Self {
            x: r.x,
            y: r.y,
            width: r.width,
            height: r.height,
        }
    }
}

impl From<BoundsPayload> for Rect {
    fn from(b: BoundsPayload) -> Self {
        Self {
            x: b.x,
            y: b.y,
            width: b.width,
            height: b.height,
        }
    }
}

/// Request payload used to open the `#approval` popup window for a pending or test action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenApprovalRequest {
    pub challenge_id: Option<String>,
    pub action_id: Option<String>,
    #[serde(default)]
    pub action_digest: Option<String>,
    pub category: String,
    pub summary: String,
    pub target_app: String,
    pub target_window_id: Option<String>,
    pub target_bounds: Option<BoundsPayload>,
    pub risk_tier: Option<String>,
    pub requires_scroll: Option<bool>,
    pub require_f8_2fa: Option<bool>,
    pub toctou_fresh: Option<bool>,
    pub toctou_diff_pct: Option<f32>,
    pub expires_in_ms: Option<u64>,
    pub is_test: Option<bool>,
    /// True when the challenge originated from the live broker (`/v1/approvals/pending`).
    /// Live broker approvals require the separate native `symbiosis-approval` process.
    #[serde(default)]
    pub broker_backed: Option<bool>,
}

/// Wire payload emitted to the `#approval` window when a challenge is active.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveApprovalPayload {
    pub challenge_id: String,
    pub action_id: String,
    pub category: String,
    pub summary: String,
    pub target_app: String,
    pub target_window_id: String,
    pub target_bounds: BoundsPayload,
    pub risk_tier: String,
    pub requires_scroll: bool,
    pub require_f8_2fa: bool,
    pub toctou_fresh: bool,
    pub toctou_diff_pct: f32,
    pub shown_at_ms: u64,
    pub expires_at_ms: u64,
    pub is_test: bool,
    pub broker_backed: bool,
    pub capture_excluded: bool,
}

/// Result returned when the user resolves a challenge inside `#approval`.
/// Crucially omits `signature_hex` so HMAC material is never exposed to webview JS.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveApprovalResult {
    pub challenge_id: String,
    pub approved: bool,
    pub dwell_ms: u64,
    pub via_f8: bool,
    pub timed_out: bool,
    pub forwarded_to_broker: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ActiveApprovalSession {
    pub challenge: ApprovalChallenge,
    pub payload: ActiveApprovalPayload,
    pub broker_backed: bool,
}

/// Managed Tauri state for the `#approval` confirmation popup.
pub struct ApprovalWindowState {
    /// Ephemeral local CSPRNG key strictly for local UI simulation self-tests.
    /// Fails closed if OS CSPRNG is unavailable (no hardcoded fallback bytes).
    local_sim_secret: Result<IpcSecretKey, String>,
    active: Mutex<Option<ActiveApprovalSession>>,
}

impl Default for ApprovalWindowState {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalWindowState {
    pub fn new() -> Self {
        let local_sim_secret = IpcSecretKey::generate()
            .map_err(|err| format!("CSPRNG unavailable — failing closed: {err}"));
        Self {
            local_sim_secret,
            active: Mutex::new(None),
        }
    }

    pub fn with_secret(secret: IpcSecretKey) -> Self {
        Self {
            local_sim_secret: Ok(secret),
            active: Mutex::new(None),
        }
    }

    pub fn with_failed_csprng(reason: impl Into<String>) -> Self {
        Self {
            local_sim_secret: Err(reason.into()),
            active: Mutex::new(None),
        }
    }

    pub fn active_payload(&self) -> Option<ActiveApprovalPayload> {
        self.active
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(|s| s.payload.clone()))
    }

    /// Arms a new approval session with authoritative `shown_at_ms`.
    pub fn arm_session(
        &self,
        req: OpenApprovalRequest,
        shown_at_ms: u64,
        capture_excluded: bool,
    ) -> Result<ActiveApprovalPayload, String> {
        let seq = CHALLENGE_SEQ.fetch_add(1, Ordering::SeqCst);
        let challenge_id = req
            .challenge_id
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| format!("appr-{shown_at_ms}-{seq}"));
        let action_id = req
            .action_id
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| format!("act-{seq}"));
        let category = normalize_category(&req.category);
        let target_app = if req.target_app.trim().is_empty() {
            "Desktop".to_owned()
        } else {
            req.target_app.trim().to_owned()
        };
        let target_window_id = req
            .target_window_id
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| {
                format!("win-{}", target_app.to_ascii_lowercase().replace(' ', "-"))
            });
        let target_bounds = req.target_bounds.unwrap_or(BoundsPayload {
            x: 420,
            y: 310,
            width: 148,
            height: 40,
        });
        let multiline_or_long = req.summary.contains('\n') || req.summary.len() > 160;
        let requires_scroll = req.requires_scroll.unwrap_or(false) || multiline_or_long;
        let require_f8_2fa = req.require_f8_2fa.unwrap_or(false);
        let expires_in_ms = req.expires_in_ms.map_or(30_000, |ms| ms.min(120_000));
        let expires_at_ms = shown_at_ms.saturating_add(expires_in_ms);
        let toctou_fresh = req.toctou_fresh.unwrap_or(true);
        let toctou_diff_pct = req.toctou_diff_pct.unwrap_or(0.3).clamp(0.0, 100.0);
        let risk_tier = req
            .risk_tier
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "consequential".to_owned());
        let is_test = req.is_test.unwrap_or(false);
        let broker_backed = req.broker_backed.unwrap_or(!is_test);
        let action_digest = req
            .action_digest
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| format!("sha256:action-{action_id}-{shown_at_ms}"));

        let challenge = ApprovalChallenge {
            nonce: ChallengeNonce::new(challenge_id.clone()),
            action_id: action_id.clone(),
            action_digest,
            summary: req.summary.clone(),
            requires_scroll,
            require_f8_2fa,
            target_window_id: target_window_id.clone(),
            target_bounds: target_bounds.clone().into(),
            frame_signature: FrameSignature {
                epoch: seq,
                width: 1920,
                height: 1080,
                pixel_hash: format!("frame-{shown_at_ms:x}"),
                dirty_rects: Vec::new(),
                captured_at_ms: shown_at_ms,
            },
            issued_at_ms: shown_at_ms,
            expires_at_ms,
        };

        let payload = ActiveApprovalPayload {
            challenge_id,
            action_id,
            category,
            summary: req.summary,
            target_app,
            target_window_id,
            target_bounds,
            risk_tier,
            requires_scroll,
            require_f8_2fa,
            toctou_fresh,
            toctou_diff_pct,
            shown_at_ms,
            expires_at_ms,
            is_test,
            broker_backed,
            capture_excluded,
        };

        let mut guard = self
            .active
            .lock()
            .map_err(|_| "approval state lock poisoned".to_owned())?;
        *guard = Some(ActiveApprovalSession {
            challenge,
            payload: payload.clone(),
            broker_backed,
        });
        Ok(payload)
    }

    /// Evaluates a physical user approval/denial using the local CSPRNG simulation key.
    ///
    /// Fails closed if CSPRNG initialization failed or if `approved == true` is attempted
    /// on a live `broker_backed` challenge (which MUST be confirmed in `symbiosis-approval`).
    pub fn resolve_core(
        &self,
        challenge_id: &str,
        approved: bool,
        claimed_dwell_ms: u64,
        via_f8: bool,
        scrolled_to_end: bool,
        now_ms: u64,
    ) -> Result<(SignedApprovalEnvelope, ActiveApprovalSession), String> {
        let secret = self.local_sim_secret.as_ref().map_err(Clone::clone)?;

        let session = {
            let guard = self
                .active
                .lock()
                .map_err(|_| "approval state lock poisoned".to_owned())?;
            guard
                .clone()
                .ok_or_else(|| "no active approval challenge to resolve".to_owned())?
        };

        if session.payload.challenge_id != challenge_id {
            return Err(format!(
                "challenge_id mismatch: expected '{}', got '{challenge_id}'",
                session.payload.challenge_id
            ));
        }

        if approved && session.broker_backed {
            return Err(
                "broker-backed approvals must be confirmed in the isolated native symbiosis-approval process (apps/desktop does not hold approval_key_hex or fabricate TOCTOU)"
                    .to_owned(),
            );
        }

        if approved && !session.payload.toctou_fresh {
            return Err(
                "confirm blocked: target screen changed since challenge was captured (TOCTOU stale)"
                    .to_owned(),
            );
        }

        // Security invariant: never trust a claimed dwell greater than actual wall-clock elapsed.
        let wall_elapsed_ms = now_ms.saturating_sub(session.payload.shown_at_ms);
        let effective_dwell_ms = claimed_dwell_ms.min(wall_elapsed_ms);
        let decided_at_ms = session
            .payload
            .shown_at_ms
            .saturating_add(effective_dwell_ms);

        let input = PhysicalApprovalInput {
            challenge: session.challenge.clone(),
            shown_at_ms: session.payload.shown_at_ms,
            decided_at_ms,
            approved,
            scrolled_to_end,
            via_f8,
            physical_press_release: approved,
        };

        let envelope = sign_approval_attestation(&input, secret).map_err(|err| err.to_string())?;

        // Settled cleanly — clear active session so nonces are strictly single-use.
        if let Ok(mut guard) = self.active.lock() {
            *guard = None;
        }

        Ok((envelope, session))
    }

    /// Clears any active challenge (used when the approval window is closed via WM / Alt+F4).
    pub fn clear_active(&self) -> Option<ActiveApprovalSession> {
        self.active.lock().ok().and_then(|mut guard| guard.take())
    }
}

fn normalize_category(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "DELETE" | "PAY" | "SHELL" | "SEND" | "CREDENTIALS" | "SYSTEM" => upper,
        _ => "PAY".to_owned(),
    }
}

/// Builds a realistic local simulation challenge so the user can test the clickable Liquid Glass
/// popup UX without touching the live broker approval authority.
pub fn build_test_approval_request(category: Option<&str>) -> OpenApprovalRequest {
    let cat = normalize_category(category.unwrap_or("PAY"));
    match cat.as_str() {
        "DELETE" => OpenApprovalRequest {
            challenge_id: None,
            action_id: None,
            action_digest: None,
            category: "DELETE".to_owned(),
            summary: "Permanently delete 14 files in ~/Documents/Taxes-2025/ (irreversible test simulation)".to_owned(),
            target_app: "Files".to_owned(),
            target_window_id: Some("win-files-manager".to_owned()),
            target_bounds: Some(BoundsPayload {
                x: 640,
                y: 420,
                width: 132,
                height: 36,
            }),
            risk_tier: Some("consequential".to_owned()),
            requires_scroll: Some(false),
            require_f8_2fa: Some(false),
            toctou_fresh: Some(true),
            toctou_diff_pct: Some(0.2),
            expires_in_ms: Some(30_000),
            is_test: Some(true),
            broker_backed: Some(false),
        },
        "SHELL" => OpenApprovalRequest {
            challenge_id: None,
            action_id: None,
            action_digest: None,
            category: "SHELL".to_owned(),
            summary: "Execute privileged shell command:\nsudo systemctl restart pipewire-pulse.service\n(Test Approval Popup — no command will actually run)".to_owned(),
            target_app: "Terminal".to_owned(),
            target_window_id: Some("win-terminal".to_owned()),
            target_bounds: Some(BoundsPayload {
                x: 240,
                y: 520,
                width: 310,
                height: 44,
            }),
            risk_tier: Some("consequential".to_owned()),
            requires_scroll: Some(true),
            require_f8_2fa: Some(false),
            toctou_fresh: Some(true),
            toctou_diff_pct: Some(0.4),
            expires_in_ms: Some(30_000),
            is_test: Some(true),
            broker_backed: Some(false),
        },
        "SEND" => OpenApprovalRequest {
            challenge_id: None,
            action_id: None,
            action_digest: None,
            category: "SEND".to_owned(),
            summary: "Send email reply to finance@external.example: \"Q4 invoice approved for processing\"".to_owned(),
            target_app: "Mail".to_owned(),
            target_window_id: Some("win-mail-compose".to_owned()),
            target_bounds: Some(BoundsPayload {
                x: 820,
                y: 190,
                width: 108,
                height: 38,
            }),
            risk_tier: Some("consequential".to_owned()),
            requires_scroll: Some(false),
            require_f8_2fa: Some(false),
            toctou_fresh: Some(true),
            toctou_diff_pct: Some(0.1),
            expires_in_ms: Some(30_000),
            is_test: Some(true),
            broker_backed: Some(false),
        },
        _ => OpenApprovalRequest {
            challenge_id: None,
            action_id: None,
            action_digest: None,
            category: "PAY".to_owned(),
            summary: "Authorize $125.00 payment to Acme Cloud Services (Test Approval Popup — simulated action only)".to_owned(),
            target_app: "Firefox · Billing".to_owned(),
            target_window_id: Some("win-firefox-billing".to_owned()),
            target_bounds: Some(BoundsPayload {
                x: 710,
                y: 480,
                width: 164,
                height: 42,
            }),
            risk_tier: Some("consequential".to_owned()),
            requires_scroll: Some(false),
            require_f8_2fa: Some(false),
            toctou_fresh: Some(true),
            toctou_diff_pct: Some(0.3),
            expires_in_ms: Some(30_000),
            is_test: Some(true),
            broker_backed: Some(false),
        },
    }
}

/// Centers the Approval Popup window near the top-center of the active display.
pub fn position_approval_window_centered(app: &AppHandle) -> Result<(), String> {
    let window = app
        .get_webview_window("approval")
        .ok_or_else(|| "Approval popup window ('approval') is not configured".to_owned())?;
    let _ = apply_capture_exclusion(&window);
    let monitor = window
        .current_monitor()
        .map_err(|err| err.to_string())?
        .or_else(|| app.primary_monitor().ok().flatten())
        .ok_or_else(|| "unable to resolve active display monitor".to_owned())?;

    let scale = monitor.scale_factor().max(0.5);
    let monitor_pos = monitor.position().to_logical::<f64>(scale);
    let monitor_size = monitor.size().to_logical::<f64>(scale);
    let window_size = window
        .outer_size()
        .map_or(tauri::LogicalSize::new(520.0, 540.0), |s| {
            s.to_logical::<f64>(scale)
        });

    let x = monitor_pos.x + ((monitor_size.width - window_size.width) * 0.5).max(0.0);
    let y = monitor_pos.y + ((monitor_size.height - window_size.height) * 0.22).max(64.0);

    window
        .set_position(LogicalPosition::new(x, y))
        .map_err(|err| err.to_string())
}

/// Arms the challenge, probes real OS capture exclusion, shows & focuses the `approval` window,
/// and notifies `#approval` via Tauri event.
pub fn open_approval_popup_window(
    app: &AppHandle,
    state: &ApprovalWindowState,
    req: OpenApprovalRequest,
) -> Result<ActiveApprovalPayload, String> {
    let capture_excluded = app
        .get_webview_window("approval")
        .is_some_and(|w| apply_capture_exclusion(&w));
    let payload = state.arm_session(req, current_unix_ms(), capture_excluded)?;
    let _ = position_approval_window_centered(app);
    if let Some(window) = app.get_webview_window("approval") {
        let _ = apply_capture_exclusion(&window);
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    let _ = app.emit("symbiosis:approval-challenge", &payload);
    Ok(payload)
}

/// Immediately denies and clears any active challenge when `#approval` is closed by the WM.
pub fn deny_active_on_close(app: &AppHandle) {
    let Some(state) = app.try_state::<ApprovalWindowState>() else {
        return;
    };
    if let Some(session) = state.clear_active() {
        let result = ResolveApprovalResult {
            challenge_id: session.payload.challenge_id,
            approved: false,
            dwell_ms: current_unix_ms().saturating_sub(session.payload.shown_at_ms),
            via_f8: false,
            timed_out: false,
            forwarded_to_broker: false,
            message: format!(
                "Denied ({}) — approval window closed",
                session.payload.category
            ),
        };
        let _ = app.emit("symbiosis:approval-resolved", &result);
    }
}

/// Resolves the active approval challenge strictly from the `"approval"` window.
///
/// Propagates all errors (never hides `#approval` or reports fake success on failure)
/// and never returns `signature_hex` to webview JS.
#[allow(clippy::too_many_arguments)]
pub fn resolve_physical_approval(
    window_label: &str,
    app: &AppHandle,
    state: &ApprovalWindowState,
    challenge_id: String,
    approved: bool,
    dwell_ms: u64,
    via_f8: bool,
    scrolled_to_end: bool,
) -> Result<ResolveApprovalResult, String> {
    verify_approval_window_label(window_label)?;

    let now_ms = current_unix_ms();
    let (envelope, session) = state.resolve_core(
        &challenge_id,
        approved,
        dwell_ms,
        via_f8,
        scrolled_to_end,
        now_ms,
    )?;
    let payload = session.payload;

    if let Some(window) = app.get_webview_window("approval") {
        let _ = window.hide();
    }

    let message = if envelope.attestation.timed_out {
        format!(
            "Timed out & denied ({}) — timeouts always deny",
            payload.category
        )
    } else if envelope.attestation.approved {
        format!(
            "Allowed once ({}) after {} ms dwell{}",
            payload.category,
            envelope.attestation.dwell_ms,
            if envelope.attestation.f8_2fa_verified {
                " via F8"
            } else {
                ""
            }
        )
    } else {
        format!("Denied ({}) immediately", payload.category)
    };

    let result = ResolveApprovalResult {
        challenge_id,
        approved: envelope.attestation.approved,
        dwell_ms: envelope.attestation.dwell_ms,
        via_f8: envelope.attestation.f8_2fa_verified,
        timed_out: envelope.attestation.timed_out,
        forwarded_to_broker: false,
        message,
    };

    let _ = app.emit("symbiosis:approval-resolved", &result);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_window_approval_label_guard() {
        assert!(verify_approval_window_label("approval").is_ok());
        assert!(verify_approval_window_label("studio").is_err());
        assert!(verify_approval_window_label("island").is_err());
        assert!(verify_approval_window_label("").is_err());
    }

    #[test]
    fn fails_closed_when_csprng_unavailable() {
        let state = ApprovalWindowState::with_failed_csprng("CSPRNG failure");
        let req = build_test_approval_request(Some("PAY"));
        let armed = state.arm_session(req, 10_000, false).expect("arm session");
        let err = state
            .resolve_core(&armed.challenge_id, true, 500, false, true, 10_500)
            .expect_err("must fail closed when CSPRNG fails");
        assert!(err.contains("CSPRNG"));
    }

    #[test]
    fn blocks_webview_forging_for_broker_backed_challenges() {
        let state = ApprovalWindowState::with_secret(IpcSecretKey::from_bytes([0x55; 32]));
        let mut req = build_test_approval_request(Some("PAY"));
        req.broker_backed = Some(true);
        req.is_test = Some(false);
        let armed = state
            .arm_session(req, 10_000, false)
            .expect("arm broker challenge");
        assert!(armed.broker_backed);

        // Approving a broker-backed challenge inside apps/desktop MUST fail closed.
        let err = state
            .resolve_core(&armed.challenge_id, true, 500, true, true, 10_500)
            .expect_err("apps/desktop must refuse to forge broker-backed approval");
        assert!(err.contains("symbiosis-approval"));

        // Denying locally still clears cleanly.
        let (env, _) = state
            .resolve_core(&armed.challenge_id, false, 50, false, false, 10_050)
            .expect("local deny clears preview");
        assert!(!env.attestation.approved);
    }

    #[test]
    fn enforces_350ms_wall_clock_dwell_and_prevents_forged_dwell_ms() {
        let secret = IpcSecretKey::from_bytes([0x33; 32]);
        let state = ApprovalWindowState::with_secret(secret.clone());
        let req = build_test_approval_request(Some("PAY"));
        let armed = state.arm_session(req, 10_000, true).expect("arm session");

        // Even if the webview claims dwell_ms = 500, only 150ms actually elapsed -> rejected!
        let err = state
            .resolve_core(&armed.challenge_id, true, 500, false, true, 10_150)
            .expect_err("must reject forged dwell");
        assert!(err.contains("arming dwell not yet met"));

        // After 420ms real wall-clock dwell, approval succeeds and produces a valid HMAC signature.
        let (env, session) = state
            .resolve_core(&armed.challenge_id, true, 420, false, true, 10_420)
            .expect("armed physical approval");
        assert!(env.attestation.approved);
        assert_eq!(env.attestation.dwell_ms, 420);
        assert_eq!(session.payload.category, "PAY");
        assert!(secret.verify_attestation_signature(&env.attestation, &env.signature_hex));

        // Nonce is strictly single-use: resolving again fails.
        assert!(
            state
                .resolve_core(&armed.challenge_id, true, 500, false, true, 10_500)
                .is_err()
        );
    }

    #[test]
    fn enforces_scroll_stale_toctou_and_allows_immediate_deny() {
        let state = ApprovalWindowState::with_secret(IpcSecretKey::from_bytes([0x44; 32]));
        let req = build_test_approval_request(Some("SHELL"));
        let armed = state.arm_session(req, 20_000, false).expect("arm shell");
        assert!(armed.requires_scroll);
        assert!(!armed.capture_excluded);

        // Approving before scrolling to bottom fails.
        let err = state
            .resolve_core(&armed.challenge_id, true, 500, false, false, 20_500)
            .expect_err("must require scroll");
        assert!(err.contains("scrolled to bottom"));

        // Denying succeeds immediately even at 40ms without scrolling.
        let (env, _) = state
            .resolve_core(&armed.challenge_id, false, 40, false, false, 20_040)
            .expect("immediate deny");
        assert!(!env.attestation.approved);
        assert!(!env.attestation.timed_out);

        // Stale TOCTOU blocks approval even after dwell.
        let mut stale_req = build_test_approval_request(Some("PAY"));
        stale_req.toctou_fresh = Some(false);
        let stale_payload = state
            .arm_session(stale_req, 25_000, true)
            .expect("arm stale");
        let err = state
            .resolve_core(&stale_payload.challenge_id, true, 500, false, true, 25_500)
            .expect_err("stale TOCTOU must block approval");
        assert!(err.contains("TOCTOU"));
    }

    #[test]
    fn supports_f8_physical_approval() {
        let secret = IpcSecretKey::from_bytes([0x77; 32]);
        let state = ApprovalWindowState::with_secret(secret.clone());
        let mut req = build_test_approval_request(Some("DELETE"));
        req.require_f8_2fa = Some(true);
        let armed = state.arm_session(req, 30_000, true).expect("arm delete");

        // Without F8 -> blocked.
        let err = state
            .resolve_core(&armed.challenge_id, true, 450, false, true, 30_450)
            .expect_err("must require F8");
        assert!(err.contains("F8"));

        // With F8 -> signed approval!
        let (env, _) = state
            .resolve_core(&armed.challenge_id, true, 450, true, true, 30_450)
            .expect("approved via F8");
        assert!(env.attestation.approved);
        assert!(env.attestation.f8_2fa_verified);
        assert!(secret.verify_attestation_signature(&env.attestation, &env.signature_hex));
    }
}
