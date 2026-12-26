//! Core versioned wire types shared across all Symbiosis crates and processes.

pub mod session;
pub mod theme;
pub mod types;

pub use session::{
    ApprovalAttestation, ApprovalChallenge, ChallengeNonce, ObserveToken, SessionEvent,
    ToctouSnapshot,
};
pub use theme::{GlassParams, ThemeMode, ThemePreset, ThemeSpec};
pub use types::{
    Action, ActionKind, ApprovalProfile, ControlNode, ControlRole, DirtyRect, ExecutionSurface,
    FrameSignature, Mode, Origin, Point, Rect, RiskTier, SafetyPolicyConfig, TargetRef,
};

/// Wire protocol semantic version.
pub const PROTOCOL_VERSION: &str = "0.1.0";

/// Default single-use Observe-First epoch token TTL in milliseconds (30 seconds).
pub const OBSERVE_TOKEN_TTL_MS: u64 = 30_000;

/// Minimum post-show arming dwell required for human confirmation (anti-clickjacking).
pub const MIN_APPROVAL_DWELL_MS: u64 = 350;

/// Maximum allowable pixel diff ratio (`2.0%`) between challenge capture and execution TOCTOU check.
pub const MAX_TOCTOU_PIXEL_DIFF_RATIO: f32 = 0.02;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_action_and_session_event() {
        let action = Action {
            id: "act-1".to_owned(),
            kind: ActionKind::Click,
            target: Some(TargetRef {
                window_id: "win-42".to_owned(),
                app_name: "Firefox".to_owned(),
                domain: Some("example.com".to_owned()),
                control_id: Some("btn-submit".to_owned()),
                label: Some("Send Message".to_owned()),
                bounds: Some(Rect {
                    x: 120,
                    y: 240,
                    width: 96,
                    height: 36,
                }),
                is_password_field: false,
            }),
            payload: Some("hello".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec!["send".to_owned()],
        };

        let event = SessionEvent::ActionProposed {
            session_id: "sess-1".to_owned(),
            action: action.clone(),
            risk_tier: RiskTier::Consequential,
            timestamp_ms: 1_766_700_000_000,
        };

        let json = serde_json::to_string(&event).expect("serialize session event");
        let decoded: SessionEvent = serde_json::from_str(&json).expect("deserialize session event");
        assert_eq!(decoded, event);
    }

    #[test]
    fn round_trip_approval_challenge_and_frame_signature() {
        let challenge = ApprovalChallenge {
            nonce: ChallengeNonce::new("nonce-abc123"),
            action_id: "act-99".to_owned(),
            action_digest: "deadbeef".to_owned(),
            summary: "Send wire transfer of $450.00".to_owned(),
            requires_scroll: true,
            require_f8_2fa: false,
            target_window_id: "win-bank".to_owned(),
            target_bounds: Rect {
                x: 10,
                y: 20,
                width: 100,
                height: 40,
            },
            frame_signature: FrameSignature {
                epoch: 7,
                width: 1920,
                height: 1080,
                pixel_hash: "0123456789abcdef".to_owned(),
                dirty_rects: vec![DirtyRect {
                    bounds: Rect {
                        x: 10,
                        y: 20,
                        width: 100,
                        height: 40,
                    },
                    changed_pixels: 420,
                }],
                captured_at_ms: 1_766_700_000_500,
            },
            issued_at_ms: 1_766_700_000_500,
            expires_at_ms: 1_766_700_030_500,
        };

        let encoded = serde_json::to_string(&challenge).expect("serialize challenge");
        let decoded: ApprovalChallenge =
            serde_json::from_str(&encoded).expect("deserialize challenge");
        assert_eq!(decoded, challenge);
    }

    #[test]
    fn round_trip_control_node_and_observe_token() {
        let node = ControlNode {
            id: "ax-1".to_owned(),
            role: ControlRole::PasswordField,
            label: "Master Password".to_owned(),
            bounds: Rect {
                x: 50,
                y: 80,
                width: 240,
                height: 32,
            },
            enabled: true,
            focused: true,
            is_password: true,
            window_id: "win-vault".to_owned(),
        };

        let token = ObserveToken::new("tok-01", 3, 1_000, 31_000);
        let node_json = serde_json::to_string(&node).expect("serialize node");
        let token_json = serde_json::to_string(&token).expect("serialize token");
        assert_eq!(
            serde_json::from_str::<ControlNode>(&node_json).expect("deserialize node"),
            node
        );
        assert_eq!(
            serde_json::from_str::<ObserveToken>(&token_json).expect("deserialize token"),
            token
        );
        assert!(!token.is_expired(30_999));
        assert!(token.is_expired(31_001));
    }

    #[test]
    fn round_trip_liquid_glass_theme_presets() {
        let presets = ThemeSpec::builtin_presets();
        assert_eq!(presets.len(), 5);
        for spec in presets {
            assert!(spec.is_valid(), "preset {:?} must be valid", spec.preset);
            let json = serde_json::to_string(&spec).expect("serialize theme");
            let decoded: ThemeSpec = serde_json::from_str(&json).expect("deserialize theme");
            assert_eq!(decoded, spec);
        }
    }
}
