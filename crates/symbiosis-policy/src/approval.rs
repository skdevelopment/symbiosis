use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use symbiosis_protocol::{
    ApprovalAttestation, ApprovalChallenge, ChallengeNonce, MAX_TOCTOU_PIXEL_DIFF_RATIO,
    MIN_APPROVAL_DWELL_MS, ToctouSnapshot,
};
use thiserror::Error;

/// Maximum allowable target bounding-box edge drift (in pixels) during TOCTOU verification.
pub const MAX_TOCTOU_BOUNDS_DRIFT_PX: u32 = 2;

/// Maximum allowable age (in milliseconds) of a TOCTOU snapshot relative to verification time.
pub const MAX_TOCTOU_AGE_MS: u64 = 500;

/// Maximum number of consumed challenge nonces retained in memory before oldest entries are evicted.
const MAX_CONSUMED_NONCES: usize = 8192;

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
    #[error(
        "attestation decision timestamp {decided_at_ms} ms is invalid (earliest valid: {earliest_valid_ms} ms)"
    )]
    InvalidDecisionTimestamp {
        decided_at_ms: u64,
        earliest_valid_ms: u64,
    },
    #[error("reviewer did not scroll overflowing details to bottom")]
    NotScrolledToEnd,
    #[error("missing physical press-release interaction")]
    MissingPhysicalPressRelease,
    #[error("required F8 hardware 2FA confirmation was not completed")]
    MissingF8TwoFactor,
    #[error(
        "TOCTOU snapshot captured at {captured_at_ms} ms predates challenge issuance at {issued_at_ms} ms"
    )]
    ToctouPredatesChallenge {
        captured_at_ms: u64,
        issued_at_ms: u64,
    },
    #[error(
        "TOCTOU snapshot captured at {captured_at_ms} ms is stale at {now_ms} ms (max age {max_age_ms} ms)"
    )]
    ToctouStale {
        captured_at_ms: u64,
        now_ms: u64,
        max_age_ms: u64,
    },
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
    consumed_nonces: Arc<Mutex<HashMap<String, u64>>>,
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
            consumed_nonces: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns true if the given challenge nonce has already been consumed by this authority.
    pub fn is_nonce_consumed(&self, nonce: &ChallengeNonce) -> bool {
        self.consumed_nonces
            .lock()
            .map_or(true, |map| map.contains_key(nonce.as_str()))
    }

    /// Returns the number of consumed nonces currently retained in memory.
    pub fn consumed_nonce_count(&self) -> usize {
        self.consumed_nonces.lock().map_or(0, |map| map.len())
    }

    /// Atomically consumes a challenge nonce upon explicit denial or timeout so the challenge
    /// can never be replayed later to approve the same action.
    pub fn deny_challenge(
        &self,
        challenge: &ApprovalChallenge,
        now_ms: u64,
    ) -> Result<(), ApprovalError> {
        let mut used = self
            .consumed_nonces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        prune_consumed_nonces(&mut used, now_ms);
        let nonce_key = challenge.nonce.as_str().to_owned();
        if used.contains_key(&nonce_key) {
            return Err(ApprovalError::NonceReplayed { nonce: nonce_key });
        }
        let expiry = challenge.expires_at_ms.max(now_ms);
        used.insert(nonce_key, expiry);
        Ok(())
    }

    /// Verifies every anti-clickjacking, cryptographic binding, and TOCTOU invariant before
    /// issuing a sealed [`ReviewApproval`].
    #[allow(clippy::too_many_lines)]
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
        let wall_dwell_ms = now_ms.saturating_sub(challenge.issued_at_ms);
        if wall_dwell_ms < self.min_dwell_ms {
            return Err(ApprovalError::InsufficientDwell {
                actual_ms: wall_dwell_ms,
                required_ms: self.min_dwell_ms,
            });
        }
        let earliest_valid_ms = challenge.issued_at_ms.saturating_add(self.min_dwell_ms);
        if attestation.decided_at_ms < earliest_valid_ms
            || attestation.decided_at_ms > challenge.expires_at_ms
        {
            return Err(ApprovalError::InvalidDecisionTimestamp {
                decided_at_ms: attestation.decided_at_ms,
                earliest_valid_ms,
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
        if toctou.captured_at_ms < challenge.issued_at_ms {
            return Err(ApprovalError::ToctouPredatesChallenge {
                captured_at_ms: toctou.captured_at_ms,
                issued_at_ms: challenge.issued_at_ms,
            });
        }
        if now_ms.saturating_sub(toctou.captured_at_ms) > MAX_TOCTOU_AGE_MS {
            return Err(ApprovalError::ToctouStale {
                captured_at_ms: toctou.captured_at_ms,
                now_ms,
                max_age_ms: MAX_TOCTOU_AGE_MS,
            });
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
            prune_consumed_nonces(&mut used, now_ms);
            let nonce_key = challenge.nonce.as_str().to_owned();
            if used.contains_key(&nonce_key) {
                return Err(ApprovalError::NonceReplayed { nonce: nonce_key });
            }
            used.insert(nonce_key, challenge.expires_at_ms.max(now_ms));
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

fn prune_consumed_nonces(used: &mut HashMap<String, u64>, now_ms: u64) {
    used.retain(|_, &mut expires_at| expires_at >= now_ms);
    if used.len() >= MAX_CONSUMED_NONCES {
        let mut entries: Vec<(String, u64)> = used.iter().map(|(k, &v)| (k.clone(), v)).collect();
        entries.sort_by_key(|(_, exp)| *exp);
        let to_evict = used.len().saturating_sub(MAX_CONSUMED_NONCES - 1);
        for (key, _) in entries.into_iter().take(to_evict) {
            used.remove(&key);
        }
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

    #[test]
    fn enforces_wall_clock_dwell_monotone_decision_and_toctou_freshness() {
        let authority = ApprovalAuthority::new();
        let (challenge, mut attestation, mut toctou) = sample_triple();

        // 1. Forged attestation.dwell_ms = 500 cannot bypass wall-clock dwell (now - issued < 350).
        attestation.dwell_ms = 500;
        let err_wall = authority
            .issue_approval(&challenge, &attestation, &toctou, 10_200)
            .unwrap_err();
        assert_eq!(
            err_wall,
            ApprovalError::InsufficientDwell {
                actual_ms: 200,
                required_ms: 350,
            }
        );

        // 2. Non-monotone decided_at_ms (< issued + 350) rejected.
        attestation.decided_at_ms = 10_200;
        let err_decided = authority
            .issue_approval(&challenge, &attestation, &toctou, 10_550)
            .unwrap_err();
        assert_eq!(
            err_decided,
            ApprovalError::InvalidDecisionTimestamp {
                decided_at_ms: 10_200,
                earliest_valid_ms: 10_350,
            }
        );
        attestation.decided_at_ms = 10_500;

        // 3. TOCTOU snapshot predating challenge issuance rejected.
        toctou.captured_at_ms = 9_999;
        assert_eq!(
            authority
                .issue_approval(&challenge, &attestation, &toctou, 10_550)
                .unwrap_err(),
            ApprovalError::ToctouPredatesChallenge {
                captured_at_ms: 9_999,
                issued_at_ms: 10_000,
            }
        );

        // 4. Stale TOCTOU snapshot (> 500 ms old relative to now_ms) rejected.
        toctou.captured_at_ms = 10_000;
        assert_eq!(
            authority
                .issue_approval(&challenge, &attestation, &toctou, 10_600)
                .unwrap_err(),
            ApprovalError::ToctouStale {
                captured_at_ms: 10_000,
                now_ms: 10_600,
                max_age_ms: MAX_TOCTOU_AGE_MS,
            }
        );
    }

    #[test]
    fn deny_challenge_consumes_nonce_and_expired_nonces_are_pruned() {
        let authority = ApprovalAuthority::new();
        let (challenge, attestation, toctou) = sample_triple();

        authority
            .deny_challenge(&challenge, 10_400)
            .expect("first denial consumes nonce");
        assert!(authority.is_nonce_consumed(&challenge.nonce));
        assert_eq!(authority.consumed_nonce_count(), 1);

        // Replaying the denied challenge to approve it later MUST fail with NonceReplayed.
        assert_eq!(
            authority
                .issue_approval(&challenge, &attestation, &toctou, 10_550)
                .unwrap_err(),
            ApprovalError::NonceReplayed {
                nonce: "nonce-fixed-1".to_owned(),
            }
        );

        // Subsequent challenge after previous challenge expired prunes expired nonces.
        let (mut next_challenge, _, _) = sample_triple();
        next_challenge.nonce = ChallengeNonce::new("nonce-fixed-2");
        next_challenge.issued_at_ms = 50_000;
        next_challenge.expires_at_ms = 80_000;
        authority
            .deny_challenge(&next_challenge, 50_000)
            .expect("second denial prunes expired first nonce");
        assert_eq!(authority.consumed_nonce_count(), 1);
        assert!(!authority.is_nonce_consumed(&challenge.nonce));
        assert!(authority.is_nonce_consumed(&next_challenge.nonce));
    }
}
