use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::{Action, FrameSignature, Mode, Rect, RiskTier};

/// Single-use Observe-First epoch token required before proposing desktop actions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObserveToken {
    pub token_id: String,
    pub frame_epoch: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl ObserveToken {
    pub fn new(
        token_id: impl Into<String>,
        frame_epoch: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Self {
        Self {
            token_id: token_id.into(),
            frame_epoch,
            issued_at_ms,
            expires_at_ms,
        }
    }

    pub fn generate(frame_epoch: u64, now_ms: u64, ttl_ms: u64) -> Self {
        Self {
            token_id: Uuid::new_v4().to_string(),
            frame_epoch,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        }
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms > self.expires_at_ms
    }
}

/// Unique challenge nonce binding a broker approval request to `symbiosis-approval`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChallengeNonce(String);

impl ChallengeNonce {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn generate() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Challenge sent from `symbiosis-broker` to the isolated `symbiosis-approval` process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    pub nonce: ChallengeNonce,
    pub action_id: String,
    pub action_digest: String,
    pub summary: String,
    pub requires_scroll: bool,
    pub require_f8_2fa: bool,
    pub target_window_id: String,
    pub target_bounds: Rect,
    pub frame_signature: FrameSignature,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Attestation returned by `symbiosis-approval` after human physical interaction.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAttestation {
    pub nonce: ChallengeNonce,
    pub action_digest: String,
    pub approved: bool,
    pub dwell_ms: u64,
    pub scrolled_to_end: bool,
    pub physical_press_release: bool,
    pub f8_2fa_verified: bool,
    pub timed_out: bool,
    pub decided_at_ms: u64,
}

/// Fresh pre-execution desktop state compared against `ApprovalChallenge` to block TOCTOU attacks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToctouSnapshot {
    pub current_window_id: String,
    pub current_bounds: Rect,
    pub pixel_diff_ratio: f32,
    pub captured_at_ms: u64,
}

/// Structured session events emitted to the audit log, Replay Console, and WebSocket clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionEvent {
    ModeChanged {
        session_id: String,
        mode: Mode,
        timestamp_ms: u64,
    },
    ObservationCaptured {
        session_id: String,
        frame_epoch: u64,
        control_count: usize,
        timestamp_ms: u64,
    },
    ActionProposed {
        session_id: String,
        action: Action,
        risk_tier: RiskTier,
        timestamp_ms: u64,
    },
    ApprovalRequested {
        session_id: String,
        action_id: String,
        nonce: ChallengeNonce,
        timestamp_ms: u64,
    },
    ActionExecuted {
        session_id: String,
        action_id: String,
        succeeded: bool,
        timestamp_ms: u64,
    },
    Preempted {
        session_id: String,
        reason: String,
        latency_us: u64,
        timestamp_ms: u64,
    },
}
