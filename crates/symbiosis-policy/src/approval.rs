use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use symbiosis_protocol::{
    ApprovalAttestation, ApprovalChallenge, ChallengeNonce, MAX_TOCTOU_PIXEL_DIFF_RATIO,
    MIN_APPROVAL_DWELL_MS, ToctouSnapshot,
};
use thiserror::Error;

/// Maximum allowable target bounding-box edge drift (in pixels) during TOCTOU verification.
pub const MAX_TOCTOU_BOUNDS_DRIFT_PX: u32 = 2;

/// Private zero-sized seal making [`ReviewApproval`] impossible to construct outside this module.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ApprovalSeal(());

/// Compile-time sealed proof that a human explicitly approved a consequential action
/// inside the isolated `symbiosis-approval` process and passed TOCTOU verification.
///
/// External crates (such as `symbiosis-mcp`, `symbiosis-api`, UI layers, or LLM planners)
/// **cannot** construct or forge a `ReviewApproval`:
///
/// ```compile_fail
/// use symbiosis_policy::ReviewApproval;
/// use symbiosis_protocol::ChallengeNonce;
///
/// // Attempting to construct ReviewApproval directly fails at compile time because
/// // its fields and private ApprovalSeal cannot be instantiated outside symbiosis-policy.
/// let _forged = ReviewApproval {
///     action_id: "act-1".to_owned(),
///     action_digest: "deadbeef".to_owned(),
///     nonce: ChallengeNonce::new("forged"),
///     approved_at_ms: 0,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewApproval {
    _seal: ApprovalSeal,
    action_id: String,
    action_digest: String,
    nonce: ChallengeNonce,
    approved_at_ms: u64,
}

impl ReviewApproval {
    pub fn action_id(&self) -> &str {
        &self.action_id
    }

    pub fn action_digest(&self) -> &str {
        &self.action_digest
    }

    pub fn nonce(&self) -> &ChallengeNonce {
        &self.nonce
    }

    pub fn approved_at_ms(&self) -> u64 {
        self.approved_at_ms
    }
}

/// Errors raised when validating an approval attestation or TOCTOU snapshot.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum ApprovalError {
    #[error("approval denied by human reviewer")]
    DeniedByUser,
    #[error("approval timed out; timeouts never auto-approve")]
    TimedOut,
    #[error("challenge expired at {expires_at_ms} ms (now: {now_ms} ms)")]
    ChallengeExpired { expires_at_ms: u64, now_ms: u64 },
    #[error("challenge nonce mismatch")]
    NonceMismatch,
    #[error("challenge nonce '{nonce}' was already consumed (replay blocked)")]
    NonceReplayed { nonce: String },
    #[error("action digest mismatch")]
    DigestMismatch,
    #[error("anti-clickjacking dwell too short: {actual_ms} ms < {required_ms} ms")]
    InsufficientDwell { actual_ms: u64, required_ms: u64 },
    #[error("reviewer did not scroll overflowing details to bottom")]
    NotScrolledToEnd,
    #[error("missing physical press-release interaction")]
    MissingPhysicalPressRelease,
    #[error("required F8 hardware 2FA confirmation was not completed")]
    MissingF8TwoFactor,
    #[error("TOCTOU window changed from '{expected}' to '{actual}'")]
    ToctouWindowChanged { expected: String, actual: String },
    #[error("TOCTOU target bounds drifted by {drift_px} px (max {max_px} px)")]
    ToctouBoundsDrifted { drift_px: u32, max_px: u32 },
    #[error("TOCTOU pixel delta {diff_ratio:.4} exceeded threshold {max_ratio:.4}")]
    ToctouPixelsChanged { diff_ratio: f32, max_ratio: f32 },
}

/// Sole authority permitted to verify a challenge/attestation/TOCTOU triple and mint [`ReviewApproval`].
///
/// Tracks previously consumed nonces to reject replay attacks (OWASP Agentic ASI07).
#[derive(Debug, Clone)]
pub struct ApprovalAuthority {
    min_dwell_ms: u64,
    max_pixel_diff_ratio: f32,
    max_bounds_drift_px: u32,
    consumed_nonces: Arc<Mutex<HashSet<String>>>,
}

impl Default for ApprovalAuthority {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalAuthority {
    pub fn new() -> Self {
        Self {
            min_dwell_ms: MIN_APPROVAL_DWELL_MS,
            max_pixel_diff_ratio: MAX_TOCTOU_PIXEL_DIFF_RATIO,
            max_bounds_drift_px: MAX_TOCTOU_BOUNDS_DRIFT_PX,
            consumed_nonces: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Returns true if the given challenge nonce has already been consumed by this authority.
    pub fn is_nonce_consumed(&self, nonce: &ChallengeNonce) -> bool {
        self.consumed_nonces
            .lock()
            .map_or(true, |set| set.contains(nonce.as_str()))
    }

    /// Verifies every anti-clickjacking, cryptographic binding, and TOCTOU invariant before
    /// issuing a sealed [`ReviewApproval`].
    pub fn issue_approval(
        &self,
        challenge: &ApprovalChallenge,
        attestation: &ApprovalAttestation,
        toctou: &ToctouSnapshot,
        now_ms: u64,
    ) -> Result<ReviewApproval, ApprovalError> {
        if attestation.timed_out {
            return Err(ApprovalError::TimedOut);
        }
        if !attestation.approved {
            return Err(ApprovalError::DeniedByUser);
        }
        if now_ms > challenge.expires_at_ms {
            return Err(ApprovalError::ChallengeExpired {
                expires_at_ms: challenge.expires_at_ms,
                now_ms,
            });
        }
        if attestation.nonce != challenge.nonce {
            return Err(ApprovalError::NonceMismatch);
        }
        if attestation.action_digest != challenge.action_digest {
            return Err(ApprovalError::DigestMismatch);
        }
        if attestation.dwell_ms < self.min_dwell_ms {
            return Err(ApprovalError::InsufficientDwell {
                actual_ms: attestation.dwell_ms,
                required_ms: self.min_dwell_ms,
            });
        }
        if challenge.requires_scroll && !attestation.scrolled_to_end {
            return Err(ApprovalError::NotScrolledToEnd);
        }
        if !attestation.physical_press_release {
            return Err(ApprovalError::MissingPhysicalPressRelease);
        }
        if challenge.require_f8_2fa && !attestation.f8_2fa_verified {
            return Err(ApprovalError::MissingF8TwoFactor);
        }
        if toctou.current_window_id != challenge.target_window_id {
            return Err(ApprovalError::ToctouWindowChanged {
                expected: challenge.target_window_id.clone(),
                actual: toctou.current_window_id.clone(),
            });
        }
        let drift_px = challenge
            .target_bounds
            .max_edge_drift(toctou.current_bounds);
        if drift_px > self.max_bounds_drift_px {
            return Err(ApprovalError::ToctouBoundsDrifted {
                drift_px,
                max_px: self.max_bounds_drift_px,
            });
        }
        if !toctou.pixel_diff_ratio.is_finite()
            || toctou.pixel_diff_ratio < 0.0
            || toctou.pixel_diff_ratio > self.max_pixel_diff_ratio
        {
            return Err(ApprovalError::ToctouPixelsChanged {
                diff_ratio: toctou.pixel_diff_ratio,
                max_ratio: self.max_pixel_diff_ratio,
            });
        }

        // Reject nonce replay atomically before minting a sealed approval.
        {
            let mut used = self
                .consumed_nonces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !used.insert(challenge.nonce.as_str().to_owned()) {
                return Err(ApprovalError::NonceReplayed {
                    nonce: challenge.nonce.as_str().to_owned(),
                });
            }
        }

        Ok(ReviewApproval {
            _seal: ApprovalSeal(()),
            action_id: challenge.action_id.clone(),
            action_digest: challenge.action_digest.clone(),
            nonce: challenge.nonce.clone(),
            approved_at_ms: attestation.decided_at_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{FrameSignature, Rect};

    use super::*;

    fn sample_triple() -> (ApprovalChallenge, ApprovalAttestation, ToctouSnapshot) {
        let bounds = Rect {
            x: 200,
            y: 300,
            width: 120,
            height: 40,
        };
        let nonce = ChallengeNonce::new("nonce-fixed-1");
        let challenge = ApprovalChallenge {
            nonce: nonce.clone(),
            action_id: "act-send-1".to_owned(),
            action_digest: "digest-abc".to_owned(),
            summary: "Send email to alice@example.com".to_owned(),
            requires_scroll: true,
            require_f8_2fa: true,
            target_window_id: "win-mail".to_owned(),
            target_bounds: bounds,
            frame_signature: FrameSignature {
                epoch: 5,
                width: 1920,
                height: 1080,
                pixel_hash: "hash-5".to_owned(),
                dirty_rects: vec![],
                captured_at_ms: 10_000,
            },
            issued_at_ms: 10_000,
            expires_at_ms: 40_000,
        };
        let attestation = ApprovalAttestation {
            nonce,
            action_digest: "digest-abc".to_owned(),
            approved: true,
            dwell_ms: 420,
            scrolled_to_end: true,
            physical_press_release: true,
            f8_2fa_verified: true,
            timed_out: false,
            decided_at_ms: 10_500,
        };
        let toctou = ToctouSnapshot {
            current_window_id: "win-mail".to_owned(),
            current_bounds: bounds,
            pixel_diff_ratio: 0.005,
            captured_at_ms: 10_520,
        };
        (challenge, attestation, toctou)
    }

    #[test]
    fn issues_sealed_approval_when_all_invariants_pass() {
        let authority = ApprovalAuthority::new();
        let (challenge, attestation, toctou) = sample_triple();
        let approval = authority
            .issue_approval(&challenge, &attestation, &toctou, 10_550)
            .expect("valid approval must succeed");
        assert_eq!(approval.action_id(), "act-send-1");
        assert_eq!(approval.action_digest(), "digest-abc");
    }

    #[test]
    fn rejects_clickjacking_sub_350ms_dwell() {
        let authority = ApprovalAuthority::new();
        let (challenge, mut attestation, toctou) = sample_triple();
        attestation.dwell_ms = 349;
        let err = authority
            .issue_approval(&challenge, &attestation, &toctou, 10_550)
            .unwrap_err();
        assert_eq!(
            err,
            ApprovalError::InsufficientDwell {
                actual_ms: 349,
                required_ms: 350
            }
        );
    }

    #[test]
    fn rejects_timeout_and_toctou_pixel_drift() {
        let authority = ApprovalAuthority::new();
        let (challenge, mut attestation, mut toctou) = sample_triple();
        attestation.timed_out = true;
        assert_eq!(
            authority
                .issue_approval(&challenge, &attestation, &toctou, 10_550)
                .unwrap_err(),
            ApprovalError::TimedOut
        );

        attestation.timed_out = false;
        toctou.pixel_diff_ratio = 0.025;
        assert!(matches!(
            authority
                .issue_approval(&challenge, &attestation, &toctou, 10_550)
                .unwrap_err(),
            ApprovalError::ToctouPixelsChanged { .. }
        ));
    }

    #[test]
    fn rejects_unscrolled_and_missing_physical_input() {
        let authority = ApprovalAuthority::new();
        let (challenge, mut attestation, toctou) = sample_triple();
        attestation.scrolled_to_end = false;
        assert_eq!(
            authority
                .issue_approval(&challenge, &attestation, &toctou, 10_550)
                .unwrap_err(),
            ApprovalError::NotScrolledToEnd
        );

        attestation.scrolled_to_end = true;
        attestation.physical_press_release = false;
        assert_eq!(
            authority
                .issue_approval(&challenge, &attestation, &toctou, 10_550)
                .unwrap_err(),
            ApprovalError::MissingPhysicalPressRelease
        );
    }
}
