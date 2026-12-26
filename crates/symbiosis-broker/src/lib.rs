//! Core Symbiosis broker daemon orchestrating perception, L0 policy, System-1 deciders,
//! `ScopeGuard`, `CommitGuard`, `VoiceGuard`, OS execution, and loopback API serving.

use std::net::SocketAddr;
use std::sync::Arc;

use symbiosis_api::{ApiState, LocalOriginGuard, build_loopback_router};
use symbiosis_audio::{ActionSettlement, VoiceGuard};
use symbiosis_decider::{BiasCancelingDecider, Decider, FailClosedDecider, LocalDecider};
use symbiosis_os::{CapturedFrame, DesktopDriver, FakeDesktop, OsCapabilities};
use symbiosis_overlay::{HeadlessOverlayBackend, HudScene, OverlayBackend, OverlayError};
use symbiosis_policy::{
    ApprovalAuthority, CommitError, CommitGuard, MemoryProvenanceGate, ReviewApproval, SafetyGate,
    ScopeError, ScopeGuard, SecretString,
};
use symbiosis_protocol::{Action, Mode, RiskTier};
use symbiosis_providers::{ProviderProfile, builtin_provider_catalog};
use thiserror::Error;

/// Configuration for the Symbiosis broker daemon.
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub bind_port: u16,
    pub mode: Mode,
    pub commit_cooldown_ms: u64,
    pub bearer_token: SecretString,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            bind_port: 47777,
            mode: Mode::ConfirmRisky,
            commit_cooldown_ms: 60_000,
            bearer_token: SecretString::new("dev-loopback-token"),
        }
    }
}

/// Errors returned by broker execution pipelines.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("action blocked by L0 SafetyGate: {0}")]
    HardForbidden(String),
    #[error("consequential action '{action_id}' requires sealed ReviewApproval")]
    ApprovalRequired { action_id: String },
    #[error("ReviewApproval does not match action '{action_id}'")]
    ApprovalActionMismatch { action_id: String },
    #[error("scope violation: {0}")]
    Scope(#[from] ScopeError),
    #[error("commit guard violation: {0}")]
    Commit(#[from] CommitError),
    #[error("OS driver error: {0}")]
    Os(#[from] symbiosis_os::OsError),
    #[error("broker is in Preempted mode")]
    Preempted,
}

/// Core Symbiosis broker wiring policy, decider, audio gate, and OS driver.
pub struct Broker<D: DesktopDriver = FakeDesktop> {
    config: BrokerConfig,
    driver: Arc<D>,
    safety_gate: SafetyGate,
    approval_authority: ApprovalAuthority,
    commit_guard: CommitGuard,
    memory_gate: MemoryProvenanceGate,
    decider: FailClosedDecider<BiasCancelingDecider<LocalDecider>>,
    voice_guard: VoiceGuard,
    overlay: HeadlessOverlayBackend,
    providers: Vec<ProviderProfile>,
}

impl<D: DesktopDriver> Broker<D> {
    pub fn new(config: BrokerConfig, driver: Arc<D>) -> Self {
        let decider = FailClosedDecider::new(BiasCancelingDecider::new(LocalDecider::new()));
        Self {
            commit_guard: CommitGuard::new(config.commit_cooldown_ms),
            config,
            driver,
            safety_gate: SafetyGate::new(),
            approval_authority: ApprovalAuthority::new(),
            memory_gate: MemoryProvenanceGate::new(),
            decider,
            voice_guard: VoiceGuard::new(),
            overlay: HeadlessOverlayBackend::default(),
            providers: builtin_provider_catalog(),
        }
    }

    pub fn provider_catalog(&self) -> &[ProviderProfile] {
        &self.providers
    }

    pub fn present_hud(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        self.overlay.present(scene)
    }

    pub fn mode(&self) -> Mode {
        self.config.mode
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.config.mode = mode;
    }

    pub fn capabilities(&self) -> OsCapabilities {
        self.driver.capabilities()
    }

    pub fn decider(&self) -> &dyn Decider {
        &self.decider
    }

    pub fn approval_authority(&self) -> &ApprovalAuthority {
        &self.approval_authority
    }

    pub fn memory_gate_mut(&mut self) -> &mut MemoryProvenanceGate {
        &mut self.memory_gate
    }

    pub fn voice_guard_mut(&mut self) -> &mut VoiceGuard {
        &mut self.voice_guard
    }

    pub async fn observe(&self) -> Result<CapturedFrame, BrokerError> {
        Ok(self.driver.capture_frame().await?)
    }

    /// Executes an action through the full security stack:
    /// Preemption -> `ScopeGuard` -> L0 `SafetyGate` -> Sealed `ReviewApproval` -> `CommitGuard` -> `VoiceGuard` -> OS Driver.
    pub async fn execute_action(
        &mut self,
        action: &Action,
        scope: Option<&ScopeGuard>,
        approval: Option<&ReviewApproval>,
        now_ms: u64,
    ) -> Result<RiskTier, BrokerError> {
        if self.config.mode == Mode::Preempted || self.driver.poll_preemption().await.is_some() {
            self.config.mode = Mode::Preempted;
            let _ = self.driver.release_all_owned_inputs().await;
            self.voice_guard.settle(ActionSettlement::Preempted);
            return Err(BrokerError::Preempted);
        }

        if let Some(scope) = scope {
            scope.check_action(action)?;
        }

        let decision = self.safety_gate.classify(action);
        if decision.risk_tier == RiskTier::HardForbidden {
            self.voice_guard.settle(ActionSettlement::Denied);
            return Err(BrokerError::HardForbidden(decision.reasons.join("; ")));
        }

        if decision.requires_human_approval {
            let Some(token) = approval else {
                self.voice_guard.enter_approval_wait();
                return Err(BrokerError::ApprovalRequired {
                    action_id: action.id.clone(),
                });
            };
            if token.action_id() != action.id {
                return Err(BrokerError::ApprovalActionMismatch {
                    action_id: action.id.clone(),
                });
            }
        }

        self.commit_guard.check_and_record(action, now_ms)?;
        self.voice_guard.begin_action();
        match self.driver.execute(action).await {
            Ok(()) => {
                self.voice_guard.settle(ActionSettlement::Succeeded);
                Ok(decision.risk_tier)
            }
            Err(err) => {
                self.voice_guard.settle(ActionSettlement::Failed);
                Err(BrokerError::Os(err))
            }
        }
    }

    /// Builds the authenticated `127.0.0.1` Axum router for this broker instance.
    pub fn api_router(&self) -> axum::Router {
        let state = Arc::new(ApiState {
            guard: LocalOriginGuard::new(self.config.bearer_token.clone()),
            mode: self.config.mode,
        });
        build_loopback_router(state)
    }

    /// Binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`).
    pub fn loopback_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.config.bind_port))
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_approval::{ApprovalKey, ApprovalPillMachine};
    use symbiosis_protocol::{
        ActionKind, ApprovalChallenge, ChallengeNonce, FrameSignature, Origin, Rect, TargetRef,
        ToctouSnapshot,
    };

    use super::*;

    #[tokio::test]
    async fn end_to_end_consequential_action_requires_verified_approval_and_blocks_double_submit() {
        let desktop = Arc::new(FakeDesktop::new("win-mail", "Mail"));
        let mut broker = Broker::new(BrokerConfig::default(), Arc::clone(&desktop));
        let scope = ScopeGuard::from_user_intent(Origin::User, "Send reply in Mail")
            .expect("valid user scope");

        let bounds = Rect {
            x: 100,
            y: 120,
            width: 80,
            height: 32,
        };
        let send_action = Action {
            id: "act-send-42".to_owned(),
            kind: ActionKind::Send,
            target: Some(TargetRef {
                window_id: "win-mail".to_owned(),
                app_name: "Mail".to_owned(),
                domain: None,
                control_id: Some("btn-send".to_owned()),
                label: Some("Send".to_owned()),
                bounds: Some(bounds),
                is_password_field: false,
            }),
            payload: Some("Hello Alice".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec!["send".to_owned()],
        };

        // 1. Without sealed ReviewApproval, broker refuses to execute.
        assert!(matches!(
            broker
                .execute_action(&send_action, Some(&scope), None, 2_000)
                .await,
            Err(BrokerError::ApprovalRequired { .. })
        ));

        // 2. Run isolated approval pill state machine -> ApprovalAuthority -> sealed ReviewApproval.
        let challenge = ApprovalChallenge {
            nonce: ChallengeNonce::new("nonce-e2e-1"),
            action_id: send_action.id.clone(),
            action_digest: "digest-e2e".to_owned(),
            summary: "Send reply to Alice".to_owned(),
            requires_scroll: false,
            require_f8_2fa: false,
            target_window_id: "win-mail".to_owned(),
            target_bounds: bounds,
            frame_signature: FrameSignature {
                epoch: 1,
                width: 1920,
                height: 1080,
                pixel_hash: "h1".to_owned(),
                dirty_rects: vec![],
                captured_at_ms: 2_000,
            },
            issued_at_ms: 2_000,
            expires_at_ms: 32_000,
        };
        let mut pill = ApprovalPillMachine::new(challenge.clone(), 2_000);
        assert!(pill.handle_key(ApprovalKey::Enter, 2_500).is_err());
        pill.handle_confirm_press(2_400).expect("armed press");
        let att = pill.handle_confirm_release(2_450).expect("release");
        let toctou = ToctouSnapshot {
            current_window_id: "win-mail".to_owned(),
            current_bounds: bounds,
            pixel_diff_ratio: 0.002,
            captured_at_ms: 2_460,
        };
        let sealed = broker
            .approval_authority()
            .issue_approval(&challenge, &att, &toctou, 2_470)
            .expect("sealed review approval");

        // 3. First execution succeeds.
        let tier = broker
            .execute_action(&send_action, Some(&scope), Some(&sealed), 2_500)
            .await
            .expect("execute approved send");
        assert_eq!(tier, RiskTier::Consequential);
        assert_eq!(desktop.executed_actions().len(), 1);

        // 4. Duplicate execution within cooldown blocked by CommitGuard.
        assert!(matches!(
            broker
                .execute_action(&send_action, Some(&scope), Some(&sealed), 5_000)
                .await,
            Err(BrokerError::Commit(_))
        ));
    }
}
