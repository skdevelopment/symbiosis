//! Tamper-proof human confirmation state machine and isolated local IPC runtime for the
//! privilege-separated `symbiosis-approval` capture-excluded pill process.
//!
//! Security invariants enforced:
//! - Distinct warning visual style + capture exclusion
//! - Minimum `350 ms` post-show arming dwell (anti-clickjacking)
//! - Mandatory scroll-to-bottom unlock when action details overflow or span multiple lines
//! - `Enter` and `Space` keys are blocked from confirming
//! - Fresh physical pointer press-release required after arming
//! - Optional `F8` hardware 2FA confirmation
//! - Timeouts **always deny** (never auto-approve)

pub mod ipc;
pub mod presenter;

use serde::{Deserialize, Serialize};
use symbiosis_protocol::{
    ApprovalAttestation, ApprovalChallenge, MAX_TOCTOU_PIXEL_DIFF_RATIO, MIN_APPROVAL_DWELL_MS,
};
use thiserror::Error;

pub use ipc::{
    ApprovalIpcClient, ApprovalIpcError, ApprovalIpcRequest, ApprovalIpcResponse,
    ApprovalIpcServer, ApprovalKeyWire, ApprovalVisualStyle, FailClosedNativeDriver, IpcAddress,
    IpcSecretKey, NativeApprovalDriver, NativeApprovalRequest, PillInteraction,
    SignedApprovalEnvelope, constant_time_eq_nonce, constant_time_eq_str, process_ipc_request,
    process_ipc_request_with_presenter, process_native_approval_request,
    process_native_approval_request_with_driver, read_secret_from_reader, verify_signed_envelope,
};
pub use presenter::{
    ApprovalCaptureExclusion, ApprovalPillViewModel, ApprovalPresenter, ApprovalPresenterError,
    ApprovalRenderedCard, LiquidGlassApprovalPresenter, NS_WINDOW_SHARING_NONE,
    WDA_EXCLUDEFROMCAPTURE, render_approval_pill_card,
};

/// Machine-readable security invariants verified during `--check-self`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalInvariantsReport {
    pub min_dwell_ms: u64,
    pub enter_space_confirm_blocked: bool,
    pub escape_denies_immediately: bool,
    pub fresh_physical_press_release_required: bool,
    pub scroll_to_bottom_required_on_overflow: bool,
    pub f8_hardware_2fa_supported: bool,
    pub timeout_always_denies: bool,
    pub auto_approve_on_timeout: bool,
    pub max_toctou_pixel_diff_ratio: f32,
    pub hmac_sha256_attestation_signing: bool,
    pub ipc_transport: String,
}

/// Structured JSON diagnostic emitted by `symbiosis-approval --check-self`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelfCheckReport {
    pub binary: String,
    pub version: String,
    pub status: String,
    pub presenter: String,
    pub capture_excluded: bool,
    pub capture_exclusion: ApprovalCaptureExclusion,
    pub invariants: ApprovalInvariantsReport,
    pub visual_style: ApprovalVisualStyle,
}

/// Builds the authoritative `--check-self` diagnostic report for `symbiosis-approval`.
pub fn build_self_check_report() -> SelfCheckReport {
    let visual_style = ApprovalVisualStyle::default();
    let presenter = LiquidGlassApprovalPresenter::default();
    let capture_exclusion = ApprovalCaptureExclusion::host_enforced();
    let capture_excluded = visual_style.capture_excluded && capture_exclusion.is_enforced();
    let ipc_transport = if cfg!(unix) {
        "unix_socket_0600".to_owned()
    } else {
        "loopback_tcp_127_0_0_1".to_owned()
    };

    SelfCheckReport {
        binary: "symbiosis-approval".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        status: if capture_excluded {
            "ok".to_owned()
        } else {
            "degraded".to_owned()
        },
        presenter: presenter.presenter_name().to_owned(),
        capture_excluded,
        capture_exclusion,
        invariants: ApprovalInvariantsReport {
            min_dwell_ms: MIN_APPROVAL_DWELL_MS,
            enter_space_confirm_blocked: true,
            escape_denies_immediately: true,
            fresh_physical_press_release_required: true,
            scroll_to_bottom_required_on_overflow: true,
            f8_hardware_2fa_supported: true,
            timeout_always_denies: true,
            auto_approve_on_timeout: false,
            max_toctou_pixel_diff_ratio: MAX_TOCTOU_PIXEL_DIFF_RATIO,
            hmac_sha256_attestation_signing: true,
            ipc_transport,
        },
        visual_style,
    }
}

/// Physical keys recognized by the confirmation pill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKey {
    Enter,
    Space,
    Escape,
    F8,
    Other,
}

/// Errors returned when an interaction violates an anti-clickjacking or safety rule.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PillError {
    #[error("confirm blocked: arming dwell not yet met ({elapsed_ms} ms < {required_ms} ms)")]
    NotArmedYet { elapsed_ms: u64, required_ms: u64 },
    #[error("confirm blocked: overflowing summary must be scrolled to bottom first")]
    ScrollRequired,
    #[error("confirm blocked: Enter/Space keyboard shortcuts are disabled for safety")]
    KeyboardConfirmDisabled,
    #[error("confirm blocked: release without fresh physical press after arming")]
    MissingFreshPress,
    #[error("confirm blocked: F8 hardware 2FA key required before approving")]
    F8TwoFactorRequired,
    #[error("approval challenge expired; timeouts always deny")]
    Expired,
    #[error("approval session already settled")]
    AlreadySettled,
}

/// Tamper-proof confirmation pill state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct ApprovalPillMachine {
    challenge: ApprovalChallenge,
    shown_at_ms: u64,
    requires_scroll: bool,
    scrolled_to_end: bool,
    f8_2fa_verified: bool,
    armed_press_active: bool,
    settled: Option<ApprovalAttestation>,
}

impl ApprovalPillMachine {
    pub fn new(challenge: ApprovalChallenge, shown_at_ms: u64) -> Self {
        let multiline_or_long = challenge.summary.contains('\n') || challenge.summary.len() > 160;
        let requires_scroll = challenge.requires_scroll || multiline_or_long;
        let scrolled_to_end = !requires_scroll;
        Self {
            challenge,
            shown_at_ms,
            requires_scroll,
            scrolled_to_end,
            f8_2fa_verified: false,
            armed_press_active: false,
            settled: None,
        }
    }

    pub fn challenge(&self) -> &ApprovalChallenge {
        &self.challenge
    }

    pub fn shown_at_ms(&self) -> u64 {
        self.shown_at_ms
    }

    pub fn requires_scroll(&self) -> bool {
        self.requires_scroll
    }

    pub fn scrolled_to_end(&self) -> bool {
        self.scrolled_to_end
    }

    pub fn f8_2fa_verified(&self) -> bool {
        self.f8_2fa_verified
    }

    #[allow(clippy::cast_precision_loss)]
    pub fn arming_progress(&self, now_ms: u64) -> f32 {
        let elapsed = now_ms.saturating_sub(self.shown_at_ms);
        (elapsed as f32 / MIN_APPROVAL_DWELL_MS as f32).clamp(0.0, 1.0)
    }

    pub fn is_armed(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.shown_at_ms) >= MIN_APPROVAL_DWELL_MS
    }

    pub fn is_settled(&self) -> bool {
        self.settled.is_some()
    }

    pub fn record_scroll_progress(&mut self, reached_bottom: bool) {
        if reached_bottom {
            self.scrolled_to_end = true;
        }
    }

    /// Handles physical keyboard input. `Enter` and `Space` are unconditionally blocked;
    /// `Escape` denies immediately; `F8` satisfies optional 2FA once armed.
    pub fn handle_key(
        &mut self,
        key: ApprovalKey,
        now_ms: u64,
    ) -> Result<Option<ApprovalAttestation>, PillError> {
        if self.settled.is_some() {
            return Err(PillError::AlreadySettled);
        }
        match key {
            ApprovalKey::Enter | ApprovalKey::Space => Err(PillError::KeyboardConfirmDisabled),
            ApprovalKey::Escape => Ok(Some(self.finalize_deny(now_ms, false))),
            ApprovalKey::F8 => {
                if !self.is_armed(now_ms) {
                    return Err(PillError::NotArmedYet {
                        elapsed_ms: now_ms.saturating_sub(self.shown_at_ms),
                        required_ms: MIN_APPROVAL_DWELL_MS,
                    });
                }
                self.f8_2fa_verified = true;
                Ok(None)
            }
            ApprovalKey::Other => Ok(None),
        }
    }

    /// Records physical pointer press on the Confirm button (only accepted once armed and
    /// before expiration). Checks expiration before dwell so expired challenges never report
    /// `NotArmedYet`.
    pub fn handle_confirm_press(&mut self, now_ms: u64) -> Result<(), PillError> {
        if self.settled.is_some() {
            return Err(PillError::AlreadySettled);
        }
        if now_ms > self.challenge.expires_at_ms {
            let _ = self.finalize_deny(now_ms, true);
            return Err(PillError::Expired);
        }
        let elapsed_ms = now_ms.saturating_sub(self.shown_at_ms);
        if elapsed_ms < MIN_APPROVAL_DWELL_MS {
            return Err(PillError::NotArmedYet {
                elapsed_ms,
                required_ms: MIN_APPROVAL_DWELL_MS,
            });
        }
        if !self.scrolled_to_end {
            return Err(PillError::ScrollRequired);
        }
        if self.challenge.require_f8_2fa && !self.f8_2fa_verified {
            return Err(PillError::F8TwoFactorRequired);
        }
        self.armed_press_active = true;
        Ok(())
    }

    /// Confirms via hardware `F8` without a pointer press-release, honestly setting
    /// `physical_press_release: false` and `f8_2fa_verified: true`.
    pub fn handle_f8_confirm(&mut self, now_ms: u64) -> Result<ApprovalAttestation, PillError> {
        if self.settled.is_some() {
            return Err(PillError::AlreadySettled);
        }
        if now_ms > self.challenge.expires_at_ms {
            return Ok(self.finalize_deny(now_ms, true));
        }
        let elapsed_ms = now_ms.saturating_sub(self.shown_at_ms);
        if elapsed_ms < MIN_APPROVAL_DWELL_MS {
            return Err(PillError::NotArmedYet {
                elapsed_ms,
                required_ms: MIN_APPROVAL_DWELL_MS,
            });
        }
        if !self.scrolled_to_end {
            return Err(PillError::ScrollRequired);
        }
        if !self.f8_2fa_verified {
            return Err(PillError::F8TwoFactorRequired);
        }

        let attestation = ApprovalAttestation {
            nonce: self.challenge.nonce.clone(),
            action_digest: self.challenge.action_digest.clone(),
            approved: true,
            dwell_ms: elapsed_ms,
            scrolled_to_end: self.scrolled_to_end,
            physical_press_release: false,
            f8_2fa_verified: true,
            timed_out: false,
            decided_at_ms: now_ms,
        };
        self.settled = Some(attestation.clone());
        Ok(attestation)
    }

    /// Records physical pointer release on the Confirm button, emitting a signed attestation.
    pub fn handle_confirm_release(
        &mut self,
        now_ms: u64,
    ) -> Result<ApprovalAttestation, PillError> {
        if self.settled.is_some() {
            return Err(PillError::AlreadySettled);
        }
        if now_ms > self.challenge.expires_at_ms {
            return Ok(self.finalize_deny(now_ms, true));
        }
        if !self.armed_press_active {
            return Err(PillError::MissingFreshPress);
        }
        let elapsed_ms = now_ms.saturating_sub(self.shown_at_ms);
        if elapsed_ms < MIN_APPROVAL_DWELL_MS {
            return Err(PillError::NotArmedYet {
                elapsed_ms,
                required_ms: MIN_APPROVAL_DWELL_MS,
            });
        }

        let attestation = ApprovalAttestation {
            nonce: self.challenge.nonce.clone(),
            action_digest: self.challenge.action_digest.clone(),
            approved: true,
            dwell_ms: elapsed_ms,
            scrolled_to_end: self.scrolled_to_end,
            physical_press_release: true,
            f8_2fa_verified: self.f8_2fa_verified,
            timed_out: false,
            decided_at_ms: now_ms,
        };
        self.settled = Some(attestation.clone());
        Ok(attestation)
    }

    /// Checks expiration; timeouts ALWAYS produce a hard denial (`approved = false, timed_out = true`).
    pub fn tick(&mut self, now_ms: u64) -> Option<ApprovalAttestation> {
        if self.settled.is_some() {
            return self.settled.clone();
        }
        if now_ms > self.challenge.expires_at_ms {
            return Some(self.finalize_deny(now_ms, true));
        }
        None
    }

    fn finalize_deny(&mut self, now_ms: u64, timed_out: bool) -> ApprovalAttestation {
        let attestation = ApprovalAttestation {
            nonce: self.challenge.nonce.clone(),
            action_digest: self.challenge.action_digest.clone(),
            approved: false,
            dwell_ms: now_ms.saturating_sub(self.shown_at_ms),
            scrolled_to_end: self.scrolled_to_end,
            physical_press_release: false,
            f8_2fa_verified: self.f8_2fa_verified,
            timed_out,
            decided_at_ms: now_ms,
        };
        self.settled = Some(attestation.clone());
        attestation
    }
}

/// Verified physical user interaction payload submitted from the isolated confirmation popup
/// (such as the capture-excluded Tauri `#approval` window) to [`sign_approval_attestation`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalApprovalInput {
    pub challenge: ApprovalChallenge,
    pub shown_at_ms: u64,
    pub decided_at_ms: u64,
    pub approved: bool,
    pub scrolled_to_end: bool,
    pub via_f8: bool,
    pub physical_press_release: bool,
}

/// Drives [`ApprovalPillMachine`] with a physical user interaction and signs the resulting
/// [`ApprovalAttestation`] using `secret` (HMAC-SHA256).
///
/// Enforces every anti-clickjacking invariant:
/// - `350 ms` minimum post-show arming dwell for approvals
/// - Mandatory scroll-to-bottom on overflowing/multiline summaries
/// - Hardware `F8` 2FA when `challenge.require_f8_2fa` is set
/// - Fresh physical pointer press-release (or armed `F8` hardware confirmation)
/// - Immediate denial on reject (`approved = false`) and hard denial on expiration
pub fn sign_approval_attestation(
    input: &PhysicalApprovalInput,
    secret: &IpcSecretKey,
) -> Result<SignedApprovalEnvelope, PillError> {
    let mut machine = ApprovalPillMachine::new(input.challenge.clone(), input.shown_at_ms);
    machine.record_scroll_progress(input.scrolled_to_end);

    let attestation = if input.approved {
        // Check expiration BEFORE dwell/F8/press checks so expired challenges always produce
        // a signed timeout denial rather than `Err(NotArmedYet)`.
        if let Some(timed_out) = machine.tick(input.decided_at_ms) {
            timed_out
        } else if input.physical_press_release {
            if input.via_f8 {
                let _ = machine.handle_key(ApprovalKey::F8, input.decided_at_ms)?;
            }
            machine.handle_confirm_press(input.decided_at_ms)?;
            machine.handle_confirm_release(input.decided_at_ms)?
        } else if input.via_f8 {
            let _ = machine.handle_key(ApprovalKey::F8, input.decided_at_ms)?;
            machine.handle_f8_confirm(input.decided_at_ms)?
        } else {
            return Err(PillError::MissingFreshPress);
        }
    } else {
        machine
            .handle_key(ApprovalKey::Escape, input.decided_at_ms)?
            .ok_or(PillError::AlreadySettled)?
    };

    let signature_hex = secret.sign_attestation(&attestation);
    Ok(SignedApprovalEnvelope {
        attestation,
        signature_hex,
        visual_style: ApprovalVisualStyle::default(),
        capture_exclusion: ApprovalCaptureExclusion::host_enforced(),
        rendered_frame_count: 1,
        blocked_attempts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{ChallengeNonce, FrameSignature, Rect};

    use super::*;

    fn sample_challenge(requires_scroll: bool, require_f8_2fa: bool) -> ApprovalChallenge {
        ApprovalChallenge {
            nonce: ChallengeNonce::new("nonce-pill-1"),
            action_id: "act-1".to_owned(),
            action_digest: "digest-1".to_owned(),
            summary: "Transfer $1,000 to external IBAN".to_owned(),
            requires_scroll,
            require_f8_2fa,
            target_window_id: "win-1".to_owned(),
            target_bounds: Rect {
                x: 0,
                y: 0,
                width: 100,
                height: 40,
            },
            frame_signature: FrameSignature {
                epoch: 1,
                width: 1920,
                height: 1080,
                pixel_hash: "h1".to_owned(),
                dirty_rects: vec![],
                captured_at_ms: 1_000,
            },
            issued_at_ms: 1_000,
            expires_at_ms: 11_000,
        }
    }

    #[test]
    fn enforces_dwell_scroll_block_enter_f8_and_press_release() {
        let mut pill = ApprovalPillMachine::new(sample_challenge(true, true), 1_000);

        // Sub-350ms clickjacking blocked.
        assert!(matches!(
            pill.handle_confirm_press(1_200),
            Err(PillError::NotArmedYet { .. })
        ));
        // Enter & Space blocked.
        assert_eq!(
            pill.handle_key(ApprovalKey::Enter, 1_500),
            Err(PillError::KeyboardConfirmDisabled)
        );
        assert_eq!(
            pill.handle_key(ApprovalKey::Space, 1_500),
            Err(PillError::KeyboardConfirmDisabled)
        );
        // Must scroll first.
        assert_eq!(
            pill.handle_confirm_press(1_500),
            Err(PillError::ScrollRequired)
        );
        pill.record_scroll_progress(true);
        // Must satisfy F8 2FA.
        assert_eq!(
            pill.handle_confirm_press(1_500),
            Err(PillError::F8TwoFactorRequired)
        );
        assert_eq!(pill.handle_key(ApprovalKey::F8, 1_500), Ok(None));
        // Release without fresh press blocked.
        assert_eq!(
            pill.handle_confirm_release(1_550),
            Err(PillError::MissingFreshPress)
        );
        // Fresh press + release succeeds.
        assert_eq!(pill.handle_confirm_press(1_600), Ok(()));
        let att = pill.handle_confirm_release(1_650).expect("approved");
        assert!(att.approved);
        assert!(att.physical_press_release);
        assert!(att.f8_2fa_verified);
        assert!(att.dwell_ms >= 350);
    }

    #[test]
    fn timeout_always_denies_never_auto_approves() {
        let mut pill = ApprovalPillMachine::new(sample_challenge(false, false), 1_000);
        let att = pill.tick(12_000).expect("timed out");
        assert!(!att.approved);
        assert!(att.timed_out);
    }

    #[test]
    fn self_check_report_serializes_capture_exclusion_and_dwell_2fa_invariants() {
        let report = build_self_check_report();
        assert_eq!(report.binary, "symbiosis-approval");
        // Without a live native window handle passing OS readback verification,
        // `readback_verified` MUST remain false (never hardcoded true from cfg!).
        assert!(!report.capture_exclusion.readback_verified);
        assert!(!report.capture_excluded);
        assert_eq!(report.status, "degraded");
        assert_eq!(report.invariants.min_dwell_ms, MIN_APPROVAL_DWELL_MS);
        assert!(report.invariants.enter_space_confirm_blocked);
        assert!(report.invariants.f8_hardware_2fa_supported);
        assert!(report.invariants.fresh_physical_press_release_required);
        assert!(report.invariants.scroll_to_bottom_required_on_overflow);
        assert!(report.invariants.timeout_always_denies);
        assert!(!report.invariants.auto_approve_on_timeout);
        assert!(report.invariants.hmac_sha256_attestation_signing);

        let encoded = serde_json::to_string(&report).expect("serialize self-check JSON");
        let decoded: SelfCheckReport =
            serde_json::from_str(&encoded).expect("deserialize self-check JSON");
        assert_eq!(decoded, report);
    }

    #[test]
    fn sign_approval_attestation_rejects_incomplete_physical_proofs() {
        let secret = IpcSecretKey::from_bytes([0x5a; 32]);
        let challenge = sample_challenge(true, true);

        // Sub-350ms dwell is rejected.
        let too_fast = PhysicalApprovalInput {
            challenge: challenge.clone(),
            shown_at_ms: 1_000,
            decided_at_ms: 1_200,
            approved: true,
            scrolled_to_end: true,
            via_f8: true,
            physical_press_release: true,
        };
        assert!(matches!(
            sign_approval_attestation(&too_fast, &secret),
            Err(PillError::NotArmedYet {
                elapsed_ms: 200,
                required_ms: 350
            })
        ));

        // Unscrolled overflowing payload is rejected.
        let unscrolled = PhysicalApprovalInput {
            challenge: challenge.clone(),
            shown_at_ms: 1_000,
            decided_at_ms: 1_500,
            approved: true,
            scrolled_to_end: false,
            via_f8: true,
            physical_press_release: true,
        };
        assert_eq!(
            sign_approval_attestation(&unscrolled, &secret),
            Err(PillError::ScrollRequired)
        );

        // Missing F8 2FA when required is rejected.
        let no_f8 = PhysicalApprovalInput {
            challenge,
            shown_at_ms: 1_000,
            decided_at_ms: 1_500,
            approved: true,
            scrolled_to_end: true,
            via_f8: false,
            physical_press_release: true,
        };
        assert_eq!(
            sign_approval_attestation(&no_f8, &secret),
            Err(PillError::F8TwoFactorRequired)
        );

        // Missing physical press-release (and not via_f8) is rejected.
        let no_press = PhysicalApprovalInput {
            challenge: sample_challenge(false, false),
            shown_at_ms: 1_000,
            decided_at_ms: 1_500,
            approved: true,
            scrolled_to_end: true,
            via_f8: false,
            physical_press_release: false,
        };
        assert_eq!(
            sign_approval_attestation(&no_press, &secret),
            Err(PillError::MissingFreshPress)
        );
    }

    #[test]
    fn sign_approval_attestation_signs_valid_approval_deny_and_timeout() {
        let secret = IpcSecretKey::from_bytes([0x5a; 32]);
        let challenge = sample_challenge(true, true);

        // Valid armed + scrolled + F8 approval produces a cryptographically verifiable envelope.
        let valid = PhysicalApprovalInput {
            challenge: challenge.clone(),
            shown_at_ms: 1_000,
            decided_at_ms: 1_450,
            approved: true,
            scrolled_to_end: true,
            via_f8: true,
            physical_press_release: true,
        };
        let envelope = sign_approval_attestation(&valid, &secret).expect("signed approval");
        assert!(envelope.attestation.approved);
        assert_eq!(envelope.attestation.dwell_ms, 450);
        assert!(envelope.attestation.f8_2fa_verified);
        assert!(envelope.attestation.physical_press_release);
        assert!(!envelope.capture_exclusion.readback_verified);
        assert!(
            secret.verify_attestation_signature(&envelope.attestation, &envelope.signature_hex)
        );

        // Denials succeed immediately even before 350ms dwell.
        let deny = PhysicalApprovalInput {
            challenge: challenge.clone(),
            shown_at_ms: 1_000,
            decided_at_ms: 1_050,
            approved: false,
            scrolled_to_end: false,
            via_f8: false,
            physical_press_release: false,
        };
        let denied = sign_approval_attestation(&deny, &secret).expect("signed denial");
        assert!(!denied.attestation.approved);
        assert!(!denied.attestation.timed_out);
        assert!(secret.verify_attestation_signature(&denied.attestation, &denied.signature_hex));

        // Expired challenge ALWAYS produces a signed denial (timed_out = true), never approval.
        let expired = PhysicalApprovalInput {
            challenge,
            shown_at_ms: 1_000,
            decided_at_ms: 15_000,
            approved: true,
            scrolled_to_end: true,
            via_f8: true,
            physical_press_release: true,
        };
        let timed_out_env = sign_approval_attestation(&expired, &secret).expect("signed timeout");
        assert!(!timed_out_env.attestation.approved);
        assert!(timed_out_env.attestation.timed_out);
        assert!(secret.verify_attestation_signature(
            &timed_out_env.attestation,
            &timed_out_env.signature_hex
        ));
    }

    #[test]
    fn expiry_takes_precedence_over_dwell_and_f8_without_pointer_keeps_press_release_false() {
        let secret = IpcSecretKey::from_bytes([0x6b; 32]);

        // 1. Challenge already expired BEFORE 350ms dwell elapsed -> MUST return signed timeout
        //    denial (NOT Err(PillError::NotArmedYet)).
        let mut short_expiry = sample_challenge(false, false);
        short_expiry.issued_at_ms = 1_000;
        short_expiry.expires_at_ms = 1_100;
        let expired_early = PhysicalApprovalInput {
            challenge: short_expiry,
            shown_at_ms: 1_000,
            decided_at_ms: 1_200, // < 1_350 dwell, but > 1_100 expires_at_ms!
            approved: true,
            scrolled_to_end: true,
            via_f8: false,
            physical_press_release: true,
        };
        let env = sign_approval_attestation(&expired_early, &secret)
            .expect("expired challenge must yield signed timeout denial");
        assert!(!env.attestation.approved);
        assert!(env.attestation.timed_out);

        // 2. via_f8 == true && physical_press_release == false MUST NOT fabricate physical_press_release = true.
        let f8_only = PhysicalApprovalInput {
            challenge: sample_challenge(false, true),
            shown_at_ms: 1_000,
            decided_at_ms: 1_500,
            approved: true,
            scrolled_to_end: true,
            via_f8: true,
            physical_press_release: false,
        };
        let f8_env = sign_approval_attestation(&f8_only, &secret).expect("f8 confirm");
        assert!(f8_env.attestation.approved);
        assert!(f8_env.attestation.f8_2fa_verified);
        assert!(!f8_env.attestation.physical_press_release);
    }
}
