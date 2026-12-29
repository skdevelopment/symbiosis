//! Core Symbiosis broker daemon orchestrating perception, L0 policy, System-1 deciders,
//! `ScopeGuard`, `CommitGuard`, `VoiceGuard`, native `tiny-skia` HUD overlay, OS execution,
//! `0600` `bridge.json` discovery, and loopback HTTP/WebSocket/SSE API serving.

pub mod approval_manager;
pub mod bridge;
pub mod config;
pub mod engine;
pub mod grounding;
pub mod instant;
pub mod live_tools;
pub mod live_wiring;
pub mod recipes;
pub mod voice_bridge;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use symbiosis_api::{
    ApiState, BridgeDiscovery, BrokerRuntimeState, LocalOriginGuard, build_loopback_router,
};
use symbiosis_approval::{
    ApprovalIpcError, IpcSecretKey, SignedApprovalEnvelope, verify_signed_envelope,
};
use symbiosis_audio::{ActionSettlement, VoiceGuard};
use symbiosis_decider::{BiasCancelingDecider, Decider, FailClosedDecider, LocalDecider};
use symbiosis_os::{CapturedFrame, DesktopDriver, FakeDesktop, OsCapabilities};
use symbiosis_overlay::{HudScene, OverlayBackend, OverlayError, SoftwareOverlayBackend};
use symbiosis_policy::{
    ApprovalAuthority, CommitError, CommitGuard, MemoryProvenanceGate, ReviewApproval, SafetyGate,
    ScopeError, ScopeGuard, SecretString,
};
use symbiosis_protocol::{Action, Mode, RiskTier};
use symbiosis_providers::{ProviderProfile, builtin_provider_catalog};
use thiserror::Error;

pub use approval_manager::NativeApprovalManager;
pub use bridge::{
    BridgeDiscoveryGuard, build_discovery, build_discovery_with_approval_key, default_bridge_path,
    default_config_dir, generate_bearer_token, read_bridge_discovery, write_bridge_discovery,
};
pub use config::{
    CliBridgePreset, CliBridgeSettings, ConfigError, ConfigResponse, ConfigSecretStatus,
    DeciderConfig, DeciderKind, GrounderBackendKind, GrounderConfig, ProviderConfig,
    SymbiosisConfig, VoiceConfig, VoiceInputMode, VoiceMode, default_config_path,
    default_env_var_for_provider, default_excluded_apps, default_secret_key_for_provider,
    looks_like_plaintext_secret, parse_provider_preset, resolve_decider_secret,
    resolve_provider_secret, resolve_secret_reference,
};
pub use engine::{
    ApprovalDelivery, ApprovalProvider, DirectActionResult, IpcApprovalProvider,
    LATENCY_LEDGER_STAGE_COUNT, LatencyLedger, Orchestrator, OrchestratorConfig, ProgressGuard,
    RepeatGuard, TurnInput, TurnOutcome, TurnReplayRecord, TurnReport,
};
pub use grounding::{
    COORD_SNAP_WIDTH_RATIO, DEFAULT_GROUNDING_CACHE_CAPACITY, GroundingCache, GroundingError,
    GroundingFunnel, GroundingRequest, GroundingResult, GroundingTier, LabelPolarity,
    MAX_DECIDER_CHOICE_CANDIDATES, detect_label_polarity, fuzzy_label_score, has_negation_parity,
};
pub use instant::{InstantCommand, InstantMatch, InstantMatcher};
pub use live_tools::{
    DEFAULT_FAST_VISION_MAX_STEPS, DesktopObservationSnapshot, DesktopToolExecutor,
    DesktopToolOutcome, DesktopToolStatus, FAST_VISION_SYSTEM_INSTRUCTION, FastVisionLoopOutcome,
    TargetWindowCrop, ToolCancellationRegistry, ToolTranslationError, UiElementSummary,
    VisibleWindowSummary, active_window_matches_app_name, capture_desktop_observation,
    capture_desktop_observation_for_live_stream, desktop_pixel_to_normalized,
    detect_browser_profile_picker, extract_jpeg_dimensions, fast_vision_tool_declarations,
    normalize_key_chord_array, normalized_to_desktop_pixel, normalized_to_pixel,
    pixel_to_normalized, run_fast_gemini_vision_loop, select_target_window_across_monitors,
    select_target_window_crop, validate_http_url,
};
pub use live_wiring::{
    BrokerLiveExecutionHook, LiveBrokerOptions, LiveBrokerReadyInfo, LiveDriverKind,
    SupervisorWatchdogHandle, WiringError, build_configured_orchestrator,
    build_configured_orchestrator_with_auto_accounts, build_live_decider, build_live_grounder,
    build_live_planner, build_live_planner_with_auto_accounts, run_live_broker, shutdown_signal,
};
pub use recipes::{
    AxRecipe, DEFAULT_MAX_RECIPE_DRIFTS, DEFAULT_RECIPE_CAPACITY, RecipeDriftError, RecipeKey,
    RecipeReplayOutcome, RecipeStep, RecipeStore,
};
pub use voice_bridge::{
    LiveVoiceBridge, dispatch_voice_event_to_runtime, map_api_input_mode, map_api_voice_mode,
    waveform_f32_to_u8,
};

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

impl BrokerConfig {
    /// Creates a production broker config with a fresh 32-byte random Bearer token.
    pub fn with_random_token(bind_port: u16) -> io::Result<Self> {
        Ok(Self {
            bind_port,
            mode: Mode::ConfirmRisky,
            commit_cooldown_ms: 60_000,
            bearer_token: generate_bearer_token()?,
        })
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

/// Bound live loopback HTTP/WebSocket/SSE server paired with its `0600` `bridge.json` guard.
pub struct BoundLoopbackServer {
    pub addr: SocketAddr,
    pub discovery: BridgeDiscovery,
    listener: tokio::net::TcpListener,
    router: axum::Router,
    _bridge_guard: Option<BridgeDiscoveryGuard>,
}

impl BoundLoopbackServer {
    /// Serves the authenticated loopback API until the listener terminates.
    pub async fn serve(self) -> io::Result<()> {
        axum::serve(self.listener, self.router).await
    }

    /// Serves the authenticated loopback API until `shutdown` resolves, then cleanly
    /// flushes Replay Timeline metadata, calls [`DesktopDriver::release_all_owned_inputs`],
    /// stops any tracked `symbiosis-supervisor` watchdog, and removes `bridge.json`.
    pub async fn serve_with_graceful_shutdown<F, D>(
        self,
        shutdown: F,
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
        supervisor: Option<SupervisorWatchdogHandle>,
    ) -> io::Result<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
        D: DesktopDriver,
    {
        let BoundLoopbackServer {
            listener,
            router,
            _bridge_guard: bridge_guard,
            ..
        } = self;

        let res = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await;

        let _ = runtime.stop_voice_listening().await;
        runtime.shutdown_live_hooks().await;
        if let Err(err) = runtime.flush_replay_metadata() {
            tracing::warn!(error = %err, "failed to flush Replay Timeline metadata on shutdown");
        }
        if let Err(err) = driver.release_all_owned_inputs().await {
            tracing::warn!(error = %err, "failed to release owned OS inputs on shutdown");
        }
        if let Some(sup) = supervisor {
            sup.shutdown().await;
        }
        drop(bridge_guard);
        res
    }
}

/// Core Symbiosis broker wiring policy, decider, audio gate, HUD rasterizer, live API
/// runtime state, and OS driver.
pub struct Broker<D: DesktopDriver = FakeDesktop> {
    config: BrokerConfig,
    driver: Arc<D>,
    safety_gate: SafetyGate,
    approval_authority: ApprovalAuthority,
    commit_guard: CommitGuard,
    memory_gate: MemoryProvenanceGate,
    decider: FailClosedDecider<BiasCancelingDecider<LocalDecider>>,
    voice_guard: VoiceGuard,
    overlay: SoftwareOverlayBackend,
    providers: Vec<ProviderProfile>,
    runtime: Arc<BrokerRuntimeState>,
}

impl<D: DesktopDriver> Broker<D> {
    pub fn new(config: BrokerConfig, driver: Arc<D>) -> Self {
        Self::with_config_dir(config, driver, None)
    }

    pub fn with_config_dir(
        config: BrokerConfig,
        driver: Arc<D>,
        config_dir: Option<PathBuf>,
    ) -> Self {
        let decider = FailClosedDecider::new(BiasCancelingDecider::new(LocalDecider::new()));
        let capabilities = driver.capabilities();
        let runtime = Arc::new(BrokerRuntimeState::new(
            config.mode,
            &capabilities,
            config_dir,
        ));
        Self {
            commit_guard: CommitGuard::new(config.commit_cooldown_ms),
            config,
            driver,
            safety_gate: SafetyGate::new(),
            approval_authority: ApprovalAuthority::new(),
            memory_gate: MemoryProvenanceGate::new(),
            decider,
            voice_guard: VoiceGuard::new(),
            overlay: SoftwareOverlayBackend::new(1920, 1080),
            providers: builtin_provider_catalog(),
            runtime,
        }
    }

    pub fn runtime(&self) -> &Arc<BrokerRuntimeState> {
        &self.runtime
    }

    /// Creates a live [`Orchestrator`] sharing this broker's [`DesktopDriver`] and
    /// [`BrokerRuntimeState`] so all turn telemetry streams directly over the broker's
    /// WebSocket/SSE API.
    pub fn build_orchestrator(&self) -> Orchestrator<D> {
        let cfg = OrchestratorConfig {
            mode: self.config.mode,
            commit_cooldown_ms: self.config.commit_cooldown_ms,
            ..OrchestratorConfig::default()
        };
        Orchestrator::with_runtime(cfg, Arc::clone(&self.driver), Arc::clone(&self.runtime))
    }

    pub fn provider_catalog(&self) -> &[ProviderProfile] {
        &self.providers
    }

    pub fn present_hud(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        self.overlay.present(scene)
    }

    pub fn overlay(&self) -> &SoftwareOverlayBackend {
        &self.overlay
    }

    pub fn mode(&self) -> Mode {
        self.config.mode
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.config.mode = mode;
        self.runtime.set_mode(mode);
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

    /// Returns the broker's in-process ephemeral 256-bit HMAC authority key for authenticating
    /// broker-spawned isolated `symbiosis-approval` child processes.
    ///
    /// This key is NEVER written to `bridge.json` or exposed over HTTP.
    pub fn approval_ipc_secret(&self) -> &IpcSecretKey {
        self.runtime.approval_ipc_secret()
    }

    /// Locates a sibling `symbiosis-approval` binary alongside the running broker executable so
    /// the broker can spawn isolated native approval dialogs without sharing the HMAC key on disk.
    pub fn locate_native_approval_binary() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let bin_name = if cfg!(target_os = "windows") {
            "symbiosis-approval.exe"
        } else {
            "symbiosis-approval"
        };
        let candidate = dir.join(bin_name);
        candidate.is_file().then_some(candidate)
    }

    /// Verifies a signed IPC [`SignedApprovalEnvelope`] returned by the isolated
    /// `symbiosis-approval` process against `challenge` and fresh `toctou` desktop state.
    pub fn verify_signed_approval_envelope(
        &self,
        secret: &IpcSecretKey,
        challenge: &symbiosis_protocol::ApprovalChallenge,
        envelope: &SignedApprovalEnvelope,
        toctou: &symbiosis_protocol::ToctouSnapshot,
        now_ms: u64,
    ) -> Result<ReviewApproval, ApprovalIpcError> {
        verify_signed_envelope(
            &self.approval_authority,
            secret,
            challenge,
            envelope,
            toctou,
            now_ms,
        )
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
            self.set_mode(Mode::Preempted);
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
        let state = Arc::new(ApiState::with_runtime(
            LocalOriginGuard::new(self.config.bearer_token.clone()),
            Arc::clone(&self.runtime),
        ));
        build_loopback_router(state)
    }

    /// Binds strictly to `127.0.0.1:<port>` (never `0.0.0.0`).
    pub fn loopback_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.config.bind_port))
    }

    /// Binds the live `127.0.0.1` TCP listener and writes the `0600` `bridge.json` discovery file.
    ///
    /// Security invariant: `bridge.json` NEVER contains `approval_key_hex`. The approval HMAC
    /// authority key stays strictly inside the broker process and broker-spawned
    /// `symbiosis-approval` child IPC.
    pub async fn bind_loopback_server(
        &self,
        bridge_path: Option<PathBuf>,
    ) -> io::Result<BoundLoopbackServer> {
        let listener = tokio::net::TcpListener::bind(self.loopback_addr()).await?;
        let addr = listener.local_addr()?;
        let discovery = build_discovery(addr.port(), &self.config.bearer_token);
        let bridge_guard = match bridge_path {
            Some(path) => Some(write_bridge_discovery(&path, &discovery)?),
            None => None,
        };
        Ok(BoundLoopbackServer {
            addr,
            discovery,
            listener,
            router: self.api_router(),
            _bridge_guard: bridge_guard,
        })
    }
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use futures_util::StreamExt;
    use http::{HeaderValue, Method, Request as HttpRequest, StatusCode, header};
    use symbiosis_api::{BrokerStreamEvent, StatusResponse};
    use symbiosis_approval::{ApprovalKey, ApprovalPillMachine};
    use symbiosis_protocol::{
        ActionKind, ApprovalChallenge, ChallengeNonce, FrameSignature, Origin, Rect, TargetRef,
        ThemePreset, ThemeSpec, ToctouSnapshot,
    };
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tower::ServiceExt;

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

        assert!(matches!(
            broker
                .execute_action(&send_action, Some(&scope), None, 2_000)
                .await,
            Err(BrokerError::ApprovalRequired { .. })
        ));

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

        let tier = broker
            .execute_action(&send_action, Some(&scope), Some(&sealed), 2_500)
            .await
            .expect("execute approved send");
        assert_eq!(tier, RiskTier::Consequential);
        assert_eq!(desktop.executed_actions().len(), 1);

        assert!(matches!(
            broker
                .execute_action(&send_action, Some(&scope), Some(&sealed), 5_000)
                .await,
            Err(BrokerError::Commit(_))
        ));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_broker_writes_0600_bridge_json_streams_ws_and_persists_theme() {
        let temp_root = std::env::temp_dir().join(format!(
            "symbiosis-broker-live-{}-{}",
            std::process::id(),
            generate_bearer_token().expect("tok").expose()[..8].to_owned()
        ));
        let config_dir = temp_root.join("config");
        let bridge_path = temp_root.join("bridge.json");

        let config = BrokerConfig::with_random_token(0).expect("random config");
        assert_eq!(config.bearer_token.expose().len(), 64);

        let broker = Broker::with_config_dir(
            config,
            Arc::new(FakeDesktop::default()),
            Some(config_dir.clone()),
        );
        let bound = broker
            .bind_loopback_server(Some(bridge_path.clone()))
            .await
            .expect("bind loopback");

        let discovery = read_bridge_discovery(&bridge_path).expect("read bridge.json");
        assert_eq!(discovery.host, "127.0.0.1");
        assert_eq!(discovery.port, bound.addr.port());
        assert_eq!(discovery.token.len(), 64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&bridge_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "bridge.json MUST have 0600 permissions");
        }

        let token = discovery.token.clone();
        let addr = bound.addr;
        let server_task = tokio::spawn(async move {
            let _ = bound.serve().await;
        });

        // Connect live WebSocket using token discovered from bridge.json.
        let mut ws_req = format!("ws://{addr}/v1/events")
            .into_client_request()
            .expect("ws req");
        ws_req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).expect("auth"),
        );
        ws_req.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("tauri://localhost"),
        );
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req)
            .await
            .expect("ws connect");

        let initial_txt = ws_stream
            .next()
            .await
            .expect("first")
            .expect("ok")
            .into_text()
            .expect("text");
        let initial_evt: BrokerStreamEvent = serde_json::from_str(&initial_txt).expect("evt");
        assert!(matches!(initial_evt, BrokerStreamEvent::Connected { .. }));

        // PUT /v1/theme via router persists to config_dir AND streams live over WS.
        let midnight = ThemeSpec::from_preset(ThemePreset::Midnight);
        let put_req = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/theme")
            .header(header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&midnight).expect("ser")))
            .expect("req");
        let resp = broker.api_router().oneshot(put_req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);

        let streamed_txt = ws_stream
            .next()
            .await
            .expect("theme event")
            .expect("ok")
            .into_text()
            .expect("text");
        let streamed_evt: BrokerStreamEvent = serde_json::from_str(&streamed_txt).expect("evt");
        assert!(
            matches!(streamed_evt, BrokerStreamEvent::ThemeUpdated { theme, .. } if theme == midnight)
        );

        // GET /v1/status reflects updated theme.
        let status_req = HttpRequest::builder()
            .uri("/v1/status")
            .header(header::HOST, format!("127.0.0.1:{}", addr.port()))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .expect("req");
        let status_resp = broker
            .api_router()
            .oneshot(status_req)
            .await
            .expect("status");
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status: StatusResponse = serde_json::from_slice(
            &to_bytes(status_resp.into_body(), 65_536)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(status.theme, midnight);

        server_task.abort();
        let _ = std::fs::remove_dir_all(&temp_root);
    }
}
