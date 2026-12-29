//! Live runtime store, config persistence (`theme.json`, `workflows.json`), secret-key vault,
//! and real-time broadcast hub backing the Symbiosis loopback API.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use symbiosis_approval::IpcSecretKey;
use symbiosis_os::{OsCapabilities, SecretStore, detect_host_diagnostics_async, host_capabilities};
use symbiosis_overlay::DynamicIslandState;
use symbiosis_policy::{
    ApprovalAuthority, CommitGuard, PrivacyRedactor, SafetyGate, ScopeGuard, SecretString,
    normalize_all, normalize_confusables, sanitize_for_human_display,
};
use symbiosis_protocol::{
    Action, ActionKind, ApprovalChallenge, ApprovalProfile, ChallengeNonce, ExecutionSurface,
    FrameSignature, MIN_APPROVAL_DWELL_MS, Mode, Origin, Rect, RiskTier, SafetyPolicyConfig,
    SessionEvent, TargetRef, ThemeSpec, ToctouSnapshot,
};
use symbiosis_providers::{
    LOCAL_LLAMA_HEALTH_TIMEOUT_MS, ProviderKind, ProviderProfile, builtin_provider_catalog,
    detect_provider_accounts, openrouter_gui_grounder_presets, primary_available_account,
    probe_local_llama_health,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::{
    CliBridgePreset, ConfigError, ConfigResponse, DeciderConfig, DeciderKind, GrounderBackendKind,
    GrounderConfig, ProviderConfig, SymbiosisConfig, VoiceInputMode, VoiceMode,
    atomic_write_private, default_env_var_for_provider, default_secret_key_for_provider,
    parse_provider_preset, validate_no_secret_in_text, validate_optional_url,
};
use crate::logs::{SessionLogEntry, SessionLogStore, SessionLogsResponse};

const MAX_REPLAY_STEPS: usize = 2_000;
const MAX_PENDING_APPROVALS: usize = 128;
const MAX_WORKFLOWS: usize = 256;
const MAX_DENIED_NONCES: usize = 4_096;
const MAX_TOCTOU_AGE_MS: u64 = 5_000;
use crate::models::{
    AccountsResponse, ApprovalAttestRequest, ApprovalAttestResponse, BrokerStreamEvent,
    CapabilitiesView, CliBridgeConfigView, CreateWorkflowRequest, DoctorResponse,
    GrounderStatusResponse, GrounderTestRequest, GrounderTestResponse, LatencyBreakdown,
    MicTestResponse, PendingApprovalView, ProviderView, ProvidersResponse, ReplayResponse,
    ReplayStep, SafetyResponse, SaveSecretRequest, SaveSecretResponse, SelectAccountRequest,
    SelectAccountResponse, SessionCommandRequest, SessionCommandResponse, SessionSpend,
    StatusResponse, StopResponse, System1DeciderTier, TestApprovalResponse, TestMicRequest,
    UpdateGrounderRequest, UpdateProvidersRequest, UpdateSafetyRequest, UpdateVoiceModeRequest,
    VoiceDevicesResponse, VoiceReadinessSnapshot, VoiceState, VoiceStatusResponse,
    VoiceTranscriptRequest, VoiceTranscriptResponse, WorkflowDefinition,
};

/// Optional async hook wired by `symbiosis-broker` to connect loopback API mutations
/// (`/v1/accounts/select`, `/v1/secrets`, `/v1/voice/*`, `/v1/approvals/attest`,
/// `/v1/session/stop`) to live provider hot-reload, `LiveVoiceController`, and
/// `Orchestrator` / `DesktopDriver` execution.
#[async_trait]
pub trait LiveExecutionHook: Send + Sync {
    async fn on_provider_changed(&self, _config: &SymbiosisConfig) {}
    async fn on_grounder_changed(&self, _config: &SymbiosisConfig) {}
    async fn on_test_grounder(&self, _req: &GrounderTestRequest) -> Option<GrounderTestResponse> {
        None
    }
    async fn on_execute_approved_action(&self, _action: &Action) -> Result<(), String> {
        Ok(())
    }
    /// Captures fresh live desktop state (`DesktopDriver`) to construct a server-side
    /// [`ToctouSnapshot`] immediately before verifying an approval attestation.
    async fn on_capture_live_toctou(
        &self,
        _challenge: &ApprovalChallenge,
    ) -> Option<ToctouSnapshot> {
        None
    }
    async fn on_execute_voice_command(&self, _text: &str) -> Option<SessionCommandResponse> {
        None
    }
    /// Routes `POST /v1/session/command` through the persistent live `Orchestrator`.
    async fn on_execute_command(
        &self,
        req: &SessionCommandRequest,
    ) -> Option<SessionCommandResponse> {
        self.on_execute_voice_command(&req.text).await
    }
    async fn on_voice_start(
        &self,
        _voice_mode: VoiceMode,
        _input_mode: VoiceInputMode,
    ) -> Option<VoiceReadinessSnapshot> {
        None
    }
    async fn on_voice_stop(&self) -> Option<VoiceReadinessSnapshot> {
        None
    }
    async fn on_voice_mode_changed(
        &self,
        _voice_mode: VoiceMode,
        _input_mode: VoiceInputMode,
    ) -> Option<VoiceReadinessSnapshot> {
        None
    }
    async fn on_voice_status(
        &self,
        _voice_mode: VoiceMode,
        _input_mode: VoiceInputMode,
    ) -> Option<VoiceReadinessSnapshot> {
        None
    }
    async fn on_voice_devices(&self) -> Option<VoiceDevicesResponse> {
        None
    }
    async fn on_voice_test_mic(&self, _req: &TestMicRequest) -> Option<MicTestResponse> {
        None
    }
    async fn on_emergency_stop(&self) {}
    async fn on_shutdown(&self) {}
}

#[derive(Debug)]
struct InnerState {
    session_id: String,
    mode: Mode,
    surface: ExecutionSurface,
    capabilities: CapabilitiesView,
    voice: VoiceState,
    voice_mode: VoiceMode,
    voice_input_mode: VoiceInputMode,
    voice_state: String,
    voice_error: Option<String>,
    talkback_enabled: bool,
    voice_readiness: VoiceReadinessSnapshot,
    last_partial_transcript: Option<String>,
    last_final_transcript: Option<String>,
    last_assistant_reply: Option<String>,
    theme: ThemeSpec,
    island: DynamicIslandState,
    spend: SessionSpend,
    selected_brain: String,
    active_provider_name: String,
    active_planner: ProviderKind,
    active_decider: System1DeciderTier,
    decider_timeout_ms: u64,
    bias_cancellation_enabled: bool,
    cli_bridge: CliBridgeConfigView,
    safety_policy: SafetyPolicyConfig,
    user_config: SymbiosisConfig,
    providers: Vec<ProviderProfile>,
    enabled_providers: HashMap<ProviderKind, bool>,
    /// Vaulted API keys stored as zeroizing `SecretString`; NEVER returned by any GET route.
    api_key_vault: HashMap<ProviderKind, SecretString>,
    /// Named secrets (including decider keys like `jev`) stored as zeroizing `SecretString`.
    named_secret_vault: HashMap<String, SecretString>,
    replay_steps: VecDeque<ReplayStep>,
    workflows: Vec<WorkflowDefinition>,
    pending_approvals: Vec<PendingApprovalView>,
    /// Active approval challenges keyed by `ChallengeNonce` awaiting HMAC-signed attestation.
    pending_challenges: HashMap<String, (ApprovalChallenge, Action)>,
    /// Consumed/denied nonces rejected on replay even if not approved.
    denied_nonces: HashSet<String>,
    commit_guard: CommitGuard,
    next_epoch: u64,
}

/// Shared live runtime state owned by `symbiosis-api` and `symbiosis-broker`.
pub struct BrokerRuntimeState {
    inner: RwLock<InnerState>,
    safety_gate: SafetyGate,
    approval_authority: ApprovalAuthority,
    approval_ipc_secret: IpcSecretKey,
    secret_store: RwLock<Option<Arc<dyn SecretStore>>>,
    execution_hook: RwLock<Option<Arc<dyn LiveExecutionHook>>>,
    config_dir: Option<PathBuf>,
    session_logs: SessionLogStore,
    events_tx: broadcast::Sender<BrokerStreamEvent>,
}

impl std::fmt::Debug for BrokerRuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerRuntimeState")
            .field("config_dir", &self.config_dir)
            .finish_non_exhaustive()
    }
}

impl BrokerRuntimeState {
    #[allow(clippy::too_many_lines)]
    pub fn new(mode: Mode, capabilities: &OsCapabilities, config_dir: Option<PathBuf>) -> Self {
        let providers = builtin_provider_catalog();
        let mut enabled_providers = HashMap::new();
        for p in &providers {
            let enabled = matches!(
                p.kind,
                ProviderKind::OpenAi
                    | ProviderKind::Anthropic
                    | ProviderKind::Gemini
                    | ProviderKind::OpenRouterZdr
                    | ProviderKind::Ollama
            );
            enabled_providers.insert(p.kind, enabled);
        }

        let loaded_config = config_dir
            .as_deref()
            .and_then(|dir| SymbiosisConfig::load_or_default(&dir.join("config.toml")).ok())
            .unwrap_or_default();
        let loaded_theme = config_dir
            .as_deref()
            .and_then(load_persisted_theme)
            .filter(ThemeSpec::is_valid)
            .unwrap_or_else(|| loaded_config.theme.clone());
        let loaded_workflows = config_dir
            .as_deref()
            .and_then(load_persisted_workflows)
            .unwrap_or_else(default_workflows);

        let session_id = format!("sess-{}", &Uuid::new_v4().to_string()[..8]);
        let island = DynamicIslandState {
            mode,
            ..DynamicIslandState::default()
        };

        let (events_tx, _) = broadcast::channel(128);
        let replay_steps = VecDeque::new();
        let next_epoch = 1;

        let active_planner = loaded_config.provider.preset;
        let active_decider = map_decider_kind_to_tier(loaded_config.decider.kind);
        let decider_timeout_ms = loaded_config.decider.timeout_ms;
        let bias_cancellation_enabled = loaded_config.decider.bias_cancellation;
        let cli_bridge = CliBridgeConfigView {
            enabled: loaded_config.cli_bridge.enabled,
            binary: loaded_config.cli_bridge.binary.clone(),
            disable_builtin_tools: loaded_config.cli_bridge.disable_builtin_tools,
            disable_mcp_servers: loaded_config.cli_bridge.disable_mcp_servers,
            kill_on_tool_attempt: loaded_config.cli_bridge.kill_on_tool_attempt,
        };
        let voice_mode = loaded_config.voice.mode;
        let voice_input_mode = loaded_config.voice.input_mode;
        let talkback_enabled = loaded_config.voice.talkback_enabled;
        let safety_policy = loaded_config.safety.clone();
        let (selected_brain, active_provider_name) =
            infer_initial_brain(&loaded_config, &providers);
        let approval_ipc_secret = IpcSecretKey::generate().unwrap_or_else(|_| {
            // Deterministic fallback only if OS CSPRNG ever failed; still 256-bit per process.
            let id_bytes = Uuid::new_v4().into_bytes();
            let id_bytes2 = Uuid::new_v4().into_bytes();
            let mut key = [0_u8; 32];
            key[..16].copy_from_slice(&id_bytes);
            key[16..].copy_from_slice(&id_bytes2);
            IpcSecretKey::from_bytes(key)
        });

        Self {
            inner: RwLock::new(InnerState {
                session_id,
                mode,
                surface: ExecutionSurface::ForegroundPrimary,
                capabilities: CapabilitiesView::from(capabilities),
                voice: VoiceState::default(),
                voice_mode,
                voice_input_mode,
                voice_state: "idle".to_owned(),
                voice_error: None,
                talkback_enabled,
                voice_readiness: VoiceReadinessSnapshot::default(),
                last_partial_transcript: None,
                last_final_transcript: None,
                last_assistant_reply: None,
                theme: loaded_theme,
                island,
                spend: SessionSpend::default(),
                selected_brain,
                active_provider_name,
                active_planner,
                active_decider,
                decider_timeout_ms,
                bias_cancellation_enabled,
                cli_bridge,
                safety_policy,
                user_config: loaded_config,
                providers,
                enabled_providers,
                api_key_vault: HashMap::new(),
                named_secret_vault: HashMap::new(),
                replay_steps,
                workflows: loaded_workflows,
                pending_approvals: Vec::new(),
                pending_challenges: HashMap::new(),
                denied_nonces: HashSet::new(),
                commit_guard: CommitGuard::new(60_000),
                next_epoch,
            }),
            safety_gate: SafetyGate::new(),
            approval_authority: ApprovalAuthority::new(),
            approval_ipc_secret,
            secret_store: RwLock::new(None),
            execution_hook: RwLock::new(None),
            session_logs: SessionLogStore::new(
                config_dir.as_deref().map(|d| d.join("session.log")),
                config_dir.is_some(),
            ),
            config_dir,
            events_tx,
        }
    }

    /// Appends a single-line redacted structured log entry to the in-memory log ring buffer,
    /// `stderr` (when running live with a config dir), and the rolling `0600` `session.log` file.
    pub fn log_session(&self, level: &str, stage: &str, message: &str) -> SessionLogEntry {
        self.session_logs.record(level, stage, message)
    }

    /// Returns the most recent redacted session logs for `GET /v1/logs?limit=N`.
    pub fn session_logs(&self, limit: usize) -> SessionLogsResponse {
        let session_id = self.read_state().session_id.clone();
        let log_file_path = self
            .session_logs
            .file_path()
            .map(|p| p.display().to_string());
        SessionLogsResponse {
            session_id,
            log_file_path,
            entries: self.session_logs.recent(limit),
        }
    }

    fn read_state(&self) -> RwLockReadGuard<'_, InnerState> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, InnerState> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn current_secret_store(&self) -> Option<Arc<dyn SecretStore>> {
        self.secret_store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn current_execution_hook(&self) -> Option<Arc<dyn LiveExecutionHook>> {
        self.execution_hook
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Attaches an OS [`SecretStore`] backend for `POST /v1/secrets` persistence.
    pub fn set_secret_store(&self, store: Arc<dyn SecretStore>) {
        *self
            .secret_store
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(store);
    }

    /// Attaches a [`LiveExecutionHook`] wired by `symbiosis-broker` for live provider hot-reload,
    /// voice transcript execution, and attested approval execution.
    pub fn set_execution_hook(&self, hook: Arc<dyn LiveExecutionHook>) {
        *self
            .execution_hook
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Returns the per-session ephemeral 256-bit HMAC-SHA256 signing key shared strictly
    /// in-process with the broker and isolated `symbiosis-approval` subprocess.
    ///
    /// NEVER exposed by any HTTP endpoint.
    pub fn approval_ipc_secret(&self) -> &IpcSecretKey {
        &self.approval_ipc_secret
    }

    /// Returns a stored secret from the in-memory zeroizing vault if present.
    pub fn get_vaulted_secret(&self, key: &str) -> Option<SecretString> {
        self.read_state().named_secret_vault.get(key).cloned()
    }

    /// Registers a live [`ApprovalChallenge`] and its grounded [`Action`] from the
    /// `Orchestrator` so it appears in `GET /v1/approvals/pending` (redacted, without
    /// `nonce`/`action_digest`) and can be verified by `POST /v1/approvals/attest`.
    pub fn register_pending_approval(&self, mut challenge: ApprovalChallenge, action: Action) {
        let now = now_ms();
        let redactor = PrivacyRedactor::new();
        let redacted = redactor.redact(&challenge.summary).redacted_text;
        let sanitized_summary = sanitize_for_human_display(&redacted).escaped_display;
        challenge.summary.clone_from(&sanitized_summary);

        let challenge_id = format!("chg-{}", &Uuid::new_v4().to_string()[..8]);
        let risk_tier = self
            .safety_gate
            .evaluate_with_config(&action, &self.read_state().safety_policy)
            .risk_tier;
        let session_id = {
            let mut guard = self.write_state();
            prune_expired_approvals_locked(&mut guard, now);
            while guard.pending_approvals.len() >= MAX_PENDING_APPROVALS {
                if let Some(evicted) = guard.pending_approvals.first().map(|p| p.action_id.clone())
                {
                    guard.pending_approvals.remove(0);
                    guard
                        .pending_challenges
                        .retain(|_, (c, _)| c.action_id != evicted);
                } else {
                    break;
                }
            }
            guard.pending_approvals.push(PendingApprovalView {
                challenge_id: Some(challenge_id),
                action_id: challenge.action_id.clone(),
                summary: sanitized_summary,
                risk_tier,
                target_window_id: challenge.target_window_id.clone(),
                requires_scroll: challenge.requires_scroll,
                require_f8_2fa: challenge.require_f8_2fa,
                issued_at_ms: challenge.issued_at_ms,
                expires_at_ms: challenge.expires_at_ms,
                note: "Physical confirmation required in isolated symbiosis-approval".to_owned(),
                nonce: None,
                action_digest: None,
                target_bounds: None,
            });
            guard.pending_challenges.insert(
                challenge.nonce.as_str().to_owned(),
                (challenge.clone(), action),
            );
            "Awaiting Approval Pill · 350ms Dwell".clone_into(&mut guard.island.status_text);
            guard.session_id.clone()
        };

        self.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ApprovalRequested {
                session_id,
                action_id: challenge.action_id,
                nonce: challenge.nonce,
                timestamp_ms: now,
            },
        });
    }

    /// Returns the currently selected brain identifier (e.g. `"gemini_live"`, `"account:agy"`).
    pub fn selected_brain(&self) -> String {
        self.read_state().selected_brain.clone()
    }

    /// Updates the reported active brain / provider label (used during broker startup auto-wiring).
    pub fn set_active_brain_display(
        &self,
        brain: impl Into<String>,
        provider_name: impl Into<String>,
    ) {
        let mut guard = self.write_state();
        guard.selected_brain = brain.into();
        guard.active_provider_name = provider_name.into();
    }

    pub fn with_host_defaults(mode: Mode) -> Self {
        Self::new(mode, &host_capabilities(), None)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<BrokerStreamEvent> {
        self.events_tx.subscribe()
    }

    pub fn publish(&self, event: BrokerStreamEvent) {
        let _ = self.events_tx.send(event);
    }

    pub fn connected_event(&self) -> BrokerStreamEvent {
        let guard = self.read_state();
        BrokerStreamEvent::Connected {
            protocol_version: symbiosis_protocol::PROTOCOL_VERSION.to_owned(),
            session_id: guard.session_id.clone(),
            mode: guard.mode,
            theme: guard.theme.clone(),
            island: guard.island.clone(),
        }
    }

    pub fn status(&self) -> StatusResponse {
        let now = now_ms();
        {
            let mut guard = self.write_state();
            prune_expired_approvals_locked(&mut guard, now);
        }
        let guard = self.read_state();
        StatusResponse {
            service: "symbiosis-broker".to_owned(),
            protocol_version: symbiosis_protocol::PROTOCOL_VERSION.to_owned(),
            session_id: guard.session_id.clone(),
            mode: guard.mode,
            surface: guard.surface,
            bind_policy: "127.0.0.1-only".to_owned(),
            capabilities: guard.capabilities.clone(),
            voice: guard.voice.clone(),
            theme: guard.theme.clone(),
            dynamic_island: guard.island.clone(),
            spend: guard.spend.clone(),
            pending_approval_count: guard.pending_approvals.len(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.read_state().mode
    }

    pub fn set_mode(&self, mode: Mode) {
        let (prev_mode, session_id, island, ts) = {
            let mut guard = self.write_state();
            let prev = guard.mode;
            guard.mode = mode;
            guard.island.mode = mode;
            guard.island.status_text = match mode {
                Mode::Observe => "Observing · Read-Only".to_owned(),
                Mode::Assist => "Assist HUD · Highlights Armed".to_owned(),
                Mode::ConfirmRisky => "Ready · Foreground Voice".to_owned(),
                Mode::Preempted => "Preempted · Hardware Stop".to_owned(),
            };
            (
                prev,
                guard.session_id.clone(),
                guard.island.clone(),
                now_ms(),
            )
        };
        if prev_mode != mode {
            self.log_session(
                "INFO",
                "mode.change",
                &format!("from={prev_mode:?} to={mode:?}"),
            );
        }
        self.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ModeChanged {
                session_id,
                mode,
                timestamp_ms: ts,
            },
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });
    }

    pub fn theme(&self) -> ThemeSpec {
        self.read_state().theme.clone()
    }

    /// Validates, persists (if `config_dir` is set), and broadcasts a new Liquid Glass [`ThemeSpec`].
    pub fn update_theme(&self, theme: ThemeSpec) -> Result<ThemeSpec, String> {
        if !theme.is_valid() {
            return Err(
                "invalid ThemeSpec: hex colors or Liquid Glass optical values out of range"
                    .to_owned(),
            );
        }
        if let Some(dir) = self.config_dir.as_deref() {
            persist_json(dir, "theme.json", &theme)?;
        }
        let ts = now_ms();
        {
            let mut guard = self.write_state();
            guard.theme = theme.clone();
        }
        self.publish(BrokerStreamEvent::ThemeUpdated {
            theme: theme.clone(),
            timestamp_ms: ts,
        });
        Ok(theme)
    }

    pub fn providers(&self) -> ProvidersResponse {
        let guard = self.read_state();
        let providers = guard
            .providers
            .iter()
            .map(|profile| {
                let configured = guard.api_key_vault.contains_key(&profile.kind)
                    || default_secret_key_for_provider(profile.kind)
                        .is_some_and(|k| guard.named_secret_vault.contains_key(&k))
                    || default_env_var_for_provider(profile.kind)
                        .is_some_and(|e| std::env::var(e).is_ok_and(|v| !v.trim().is_empty()));
                ProviderView {
                    profile: profile.clone(),
                    enabled: guard
                        .enabled_providers
                        .get(&profile.kind)
                        .copied()
                        .unwrap_or(false),
                    api_key_configured: configured,
                }
            })
            .collect();
        ProvidersResponse {
            active_planner: guard.active_planner,
            active_decider: guard.active_decider,
            decider_timeout_ms: guard.decider_timeout_ms,
            bias_cancellation_enabled: guard.bias_cancellation_enabled,
            cli_bridge: guard.cli_bridge.clone(),
            providers,
        }
    }

    /// Async version of [`Self::providers`] that also probes the OS `SecretStore` so
    /// `"Saved"` badges persist across broker restarts.
    pub async fn providers_live(&self) -> ProvidersResponse {
        let mut resp = self.providers();
        let store_opt = self.current_secret_store();
        if let Some(store) = store_opt {
            for view in &mut resp.providers {
                if !view.api_key_configured
                    && let Some(key_name) = default_secret_key_for_provider(view.profile.kind)
                    && store
                        .get_secret(&key_name)
                        .await
                        .is_ok_and(|s| !s.trim().is_empty())
                {
                    view.api_key_configured = true;
                }
            }
        }
        resp
    }

    pub fn update_providers(&self, req: UpdateProvidersRequest) -> ProvidersResponse {
        let _ = self.apply_provider_updates(req);
        self.providers()
    }

    /// Validates URLs/secrets, updates `user_config` (including `decider`), persists `0600`
    /// `config.toml`, vaults any updated keys into OS `SecretStore`, and invokes
    /// [`LiveExecutionHook::on_provider_changed`].
    pub async fn update_providers_live(
        &self,
        req: UpdateProvidersRequest,
    ) -> Result<ProvidersResponse, String> {
        let (cfg_snapshot, pending_secret_writes) = self.apply_provider_updates(req)?;

        if let Some(store) = self.current_secret_store() {
            for (secret_key, secret_val) in pending_secret_writes {
                let _ = store.put_secret(&secret_key, secret_val.expose()).await;
            }
        }

        if let Some(dir) = self.config_dir.as_deref() {
            cfg_snapshot
                .save_to_path(&dir.join("config.toml"))
                .map_err(|err| err.to_string())?;
        }

        if let Some(hook) = self.current_execution_hook() {
            hook.on_provider_changed(&cfg_snapshot).await;
        }

        Ok(self.providers_live().await)
    }

    #[allow(clippy::too_many_lines)]
    fn apply_provider_updates(
        &self,
        req: UpdateProvidersRequest,
    ) -> Result<(SymbiosisConfig, Vec<(String, SecretString)>), String> {
        // Validate every patch field before mutating any state.
        for patch in &req.provider_updates {
            validate_optional_url("provider.base_url", patch.base_url.as_deref())
                .map_err(|e| e.to_string())?;
            validate_no_secret_in_text("provider.default_model", patch.default_model.as_deref())
                .map_err(|e| e.to_string())?;
        }

        let mut pending_secret_writes: Vec<(String, SecretString)> = Vec::new();
        let mut guard = self.write_state();

        if let Some(planner) = req.active_planner {
            guard.active_planner = planner;
            guard.user_config.provider = ProviderConfig::for_preset(planner);
            if planner != ProviderKind::CliBridge {
                guard.user_config.cli_bridge.enabled = false;
                guard.cli_bridge.enabled = false;
            }
            let profile_info = guard.providers.iter().find(|p| p.kind == planner).map(|p| {
                (
                    p.base_url.clone(),
                    p.default_model.clone(),
                    p.is_local,
                    p.display_name.clone(),
                )
            });
            if let Some((base_url, default_model, is_local, display_name)) = profile_info {
                guard.user_config.provider.base_url = Some(base_url);
                guard.user_config.provider.model = Some(default_model);
                let prefix = if is_local { "local" } else { "byok" };
                let slug = format!("{planner:?}").to_ascii_lowercase();
                guard.selected_brain = format!("{prefix}:{slug}");
                guard.active_provider_name = display_name;
                guard.user_config.selected_brain = Some(guard.selected_brain.clone());
            }
        }
        if let Some(decider) = req.active_decider {
            guard.active_decider = decider;
            let mapped_kind = map_tier_to_decider_kind(decider);
            let mut next_decider = DeciderConfig::for_kind(mapped_kind);
            next_decider.timeout_ms = guard.decider_timeout_ms;
            next_decider.bias_cancellation = guard.bias_cancellation_enabled;
            guard.user_config.decider = next_decider;
        }
        if let Some(timeout) = req.decider_timeout_ms {
            let clamped = timeout.clamp(50, 5_000);
            guard.decider_timeout_ms = clamped;
            guard.user_config.decider.timeout_ms = clamped;
        }
        if let Some(bias_cancel) = req.bias_cancellation_enabled {
            guard.bias_cancellation_enabled = bias_cancel;
            guard.user_config.decider.bias_cancellation = bias_cancel;
        }
        if let Some(cli_enabled) = req.cli_bridge_enabled {
            guard.cli_bridge.enabled = cli_enabled;
            guard.user_config.cli_bridge.enabled = cli_enabled;
        }

        for patch in req.provider_updates {
            if let Some(enabled) = patch.enabled {
                guard.enabled_providers.insert(patch.kind, enabled);
            }
            let active_planner = guard.active_planner;
            let mut updated_active_url: Option<String> = None;
            let mut updated_active_model: Option<String> = None;
            if let Some(profile) = guard.providers.iter_mut().find(|p| p.kind == patch.kind) {
                if let Some(ref url) = patch.base_url
                    && !url.trim().is_empty()
                {
                    let trimmed = url.trim();
                    trimmed.clone_into(&mut profile.base_url);
                    if active_planner == patch.kind {
                        updated_active_url = Some(trimmed.to_owned());
                    }
                }
                if let Some(ref model) = patch.default_model
                    && !model.trim().is_empty()
                {
                    let trimmed = model.trim();
                    trimmed.clone_into(&mut profile.default_model);
                    if active_planner == patch.kind {
                        updated_active_model = Some(trimmed.to_owned());
                    }
                }
            }
            if let Some(url) = updated_active_url {
                guard.user_config.provider.base_url = Some(url);
            }
            if let Some(model) = updated_active_model {
                guard.user_config.provider.model = Some(model);
            }
            if let Some(ref key) = patch.api_key {
                let trimmed = key.trim();
                if trimmed.is_empty() {
                    guard.api_key_vault.remove(&patch.kind);
                    if let Some(secret_key) = default_secret_key_for_provider(patch.kind) {
                        guard.named_secret_vault.remove(&secret_key);
                    }
                } else {
                    let secret = SecretString::new(trimmed.to_owned());
                    guard.api_key_vault.insert(patch.kind, secret.clone());
                    if let Some(secret_key) = default_secret_key_for_provider(patch.kind) {
                        guard
                            .named_secret_vault
                            .insert(secret_key.clone(), secret.clone());
                        pending_secret_writes.push((secret_key, secret.clone()));
                    }
                    if patch.kind == ProviderKind::Gemini {
                        let k = "decider.gemini_decision2.api_key".to_owned();
                        guard.named_secret_vault.insert(k.clone(), secret.clone());
                        pending_secret_writes.push((k, secret.clone()));
                    } else if patch.kind == ProviderKind::OpenAi {
                        let k = "decider.openai_decisions.api_key".to_owned();
                        guard.named_secret_vault.insert(k.clone(), secret.clone());
                        pending_secret_writes.push((k, secret.clone()));
                    } else if patch.kind == ProviderKind::OpenRouterZdr {
                        let k = "decider.systemone_jev.api_key".to_owned();
                        guard.named_secret_vault.insert(k.clone(), secret.clone());
                        pending_secret_writes.push((k, secret));
                    }
                }
            }
        }

        guard.user_config.validate().map_err(|e| e.to_string())?;
        Ok((guard.user_config.clone(), pending_secret_writes))
    }

    pub fn config_dir(&self) -> Option<&Path> {
        self.config_dir.as_deref()
    }

    /// Returns the redacted persistent user configuration view (never exposes raw secrets).
    pub fn config(&self) -> ConfigResponse {
        let guard = self.read_state();
        let config_path = self
            .config_dir
            .as_deref()
            .map(|dir| dir.join("config.toml").display().to_string());
        let secret_status = guard.user_config.secret_status();
        ConfigResponse {
            config: guard.user_config.clone(),
            config_path,
            secret_status,
        }
    }

    /// Validates, persists (`0600` `config.toml` when `config_dir` is set), and applies a new
    /// [`SymbiosisConfig`]. Strictly refuses raw plaintext secrets.
    pub fn update_config(&self, config: SymbiosisConfig) -> Result<ConfigResponse, ConfigError> {
        config.validate()?;
        if let Some(dir) = self.config_dir.as_deref() {
            config.save_to_path(&dir.join("config.toml"))?;
        }

        let ts = now_ms();
        let (theme_changed, mode_changed, session_id, new_theme, new_mode, new_island) = {
            let mut guard = self.write_state();
            let theme_changed = guard.theme != config.theme;
            let mode_changed = guard.mode != config.default_mode;
            guard.theme = config.theme.clone();
            guard.mode = config.default_mode;
            guard.island.mode = config.default_mode;
            guard.active_planner = config.provider.preset;
            guard.active_decider = map_decider_kind_to_tier(config.decider.kind);
            guard.decider_timeout_ms = config.decider.timeout_ms;
            guard.bias_cancellation_enabled = config.decider.bias_cancellation;
            guard.cli_bridge = CliBridgeConfigView {
                enabled: config.cli_bridge.enabled,
                binary: config.cli_bridge.binary.clone(),
                disable_builtin_tools: config.cli_bridge.disable_builtin_tools,
                disable_mcp_servers: config.cli_bridge.disable_mcp_servers,
                kill_on_tool_attempt: config.cli_bridge.kill_on_tool_attempt,
            };
            if let Some(profile) = guard
                .providers
                .iter_mut()
                .find(|p| p.kind == config.provider.preset)
            {
                if let Some(ref url) = config.provider.base_url
                    && !url.trim().is_empty()
                {
                    url.trim().clone_into(&mut profile.base_url);
                }
                if let Some(ref model) = config.provider.model
                    && !model.trim().is_empty()
                {
                    model.trim().clone_into(&mut profile.default_model);
                }
            }
            guard.safety_policy = config.safety.clone();
            guard.voice_mode = config.voice.mode;
            guard.voice_input_mode = config.voice.input_mode;
            guard.talkback_enabled = config.voice.talkback_enabled;
            if let Some(ref brain) = config.selected_brain {
                guard.selected_brain.clone_from(brain);
            }
            guard.user_config = config;
            (
                theme_changed,
                mode_changed,
                guard.session_id.clone(),
                guard.theme.clone(),
                guard.mode,
                guard.island.clone(),
            )
        };

        if theme_changed {
            self.publish(BrokerStreamEvent::ThemeUpdated {
                theme: new_theme,
                timestamp_ms: ts,
            });
        }
        if mode_changed {
            self.publish(BrokerStreamEvent::Session {
                event: SessionEvent::ModeChanged {
                    session_id,
                    mode: new_mode,
                    timestamp_ms: ts,
                },
            });
            self.publish(BrokerStreamEvent::IslandUpdated {
                island: new_island,
                timestamp_ms: ts,
            });
        }

        Ok(self.config())
    }

    /// Returns the currently configured `[grounder]` settings.
    pub fn grounder_config(&self) -> GrounderConfig {
        self.read_state().user_config.grounder.clone()
    }

    /// Probes local `llama-server` health and cloud API key readiness and returns the live
    /// [`GrounderStatusResponse`] for `GET /v1/grounder`.
    #[allow(clippy::too_many_lines)]
    pub async fn grounder_status_live(&self) -> GrounderStatusResponse {
        let cfg = self.grounder_config();
        let local_health =
            probe_local_llama_health(&cfg.local_url, LOCAL_LLAMA_HEALTH_TIMEOUT_MS).await;

        let providers_snap = self.providers_live().await;
        let is_configured = |kind: ProviderKind| {
            providers_snap
                .providers
                .iter()
                .any(|p| p.profile.kind == kind && p.api_key_configured)
        };
        let gemini_ready = is_configured(ProviderKind::Gemini);
        let openai_ready = is_configured(ProviderKind::OpenAi);
        let claude_ready = is_configured(ProviderKind::Anthropic);
        let openrouter_ready = is_configured(ProviderKind::OpenRouterZdr);

        let cloud_ready_for = |kind: GrounderBackendKind| match kind {
            GrounderBackendKind::GeminiComputerUse => gemini_ready,
            GrounderBackendKind::OpenAiComputerUse => openai_ready,
            GrounderBackendKind::ClaudeComputerUse => claude_ready,
            GrounderBackendKind::OpenRouterGui => openrouter_ready,
            GrounderBackendKind::Auto | GrounderBackendKind::LocalLlama => false,
        };

        let (resolved_backend, status_badge) = match cfg.backend {
            GrounderBackendKind::Auto => {
                if local_health.reachable {
                    ("local_llama".to_owned(), "Local GPU Ready".to_owned())
                } else if cloud_ready_for(cfg.cloud_fallback) {
                    (
                        cfg.cloud_fallback.as_str().to_owned(),
                        match cfg.cloud_fallback {
                            GrounderBackendKind::GeminiComputerUse => "Gemini Ready".to_owned(),
                            GrounderBackendKind::OpenAiComputerUse => "OpenAI Ready".to_owned(),
                            GrounderBackendKind::ClaudeComputerUse => "Claude Ready".to_owned(),
                            GrounderBackendKind::OpenRouterGui => "OpenRouter Ready".to_owned(),
                            _ => "Cloud Ready".to_owned(),
                        },
                    )
                } else if gemini_ready {
                    ("gemini_computer_use".to_owned(), "Gemini Ready".to_owned())
                } else if openai_ready {
                    ("openai_computer_use".to_owned(), "OpenAI Ready".to_owned())
                } else if claude_ready {
                    ("claude_computer_use".to_owned(), "Claude Ready".to_owned())
                } else if openrouter_ready {
                    ("openrouter_gui".to_owned(), "OpenRouter Ready".to_owned())
                } else {
                    ("a11y_fallback".to_owned(), "Not Configured".to_owned())
                }
            }
            GrounderBackendKind::LocalLlama => {
                if local_health.reachable {
                    ("local_llama".to_owned(), "Local GPU Ready".to_owned())
                } else {
                    ("local_llama".to_owned(), "Not Running".to_owned())
                }
            }
            GrounderBackendKind::GeminiComputerUse => (
                "gemini_computer_use".to_owned(),
                if gemini_ready {
                    "Gemini Ready".to_owned()
                } else {
                    "Not Configured".to_owned()
                },
            ),
            GrounderBackendKind::OpenAiComputerUse => (
                "openai_computer_use".to_owned(),
                if openai_ready {
                    "OpenAI Ready".to_owned()
                } else {
                    "Not Configured".to_owned()
                },
            ),
            GrounderBackendKind::ClaudeComputerUse => (
                "claude_computer_use".to_owned(),
                if claude_ready {
                    "Claude Ready".to_owned()
                } else {
                    "Not Configured".to_owned()
                },
            ),
            GrounderBackendKind::OpenRouterGui => (
                "openrouter_gui".to_owned(),
                if openrouter_ready {
                    "OpenRouter Ready".to_owned()
                } else {
                    "Not Configured".to_owned()
                },
            ),
        };

        GrounderStatusResponse {
            config: cfg,
            local_health,
            gemini_ready,
            openai_ready,
            claude_ready,
            openrouter_ready,
            status_badge,
            resolved_backend,
            openrouter_presets: openrouter_gui_grounder_presets(),
        }
    }

    /// Validates, persists (`0600` `config.toml`), hot-reloads the live grounder hook, and
    /// returns the updated [`GrounderStatusResponse`] for `PUT /v1/grounder`.
    pub async fn update_grounder_live(
        &self,
        req: UpdateGrounderRequest,
    ) -> Result<GrounderStatusResponse, String> {
        let next_cfg = {
            let mut cfg = self.read_state().user_config.clone();
            if let Some(backend) = req.backend {
                cfg.grounder.backend = backend;
            }
            if let Some(url) = req.local_url
                && !url.trim().is_empty()
            {
                url.trim().clone_into(&mut cfg.grounder.local_url);
            }
            if let Some(model) = req.local_model
                && !model.trim().is_empty()
            {
                model.trim().clone_into(&mut cfg.grounder.local_model);
            }
            if let Some(cf) = req.cloud_fallback {
                if !cf.is_cloud() {
                    return Err(
                        "cloud_fallback must be one of gemini_computer_use, openai_computer_use, claude_computer_use, or openrouter_gui"
                            .to_owned(),
                    );
                }
                cfg.grounder.cloud_fallback = cf;
            }
            if let Some(m) = req.gemini_model
                && !m.trim().is_empty()
            {
                m.trim().clone_into(&mut cfg.grounder.gemini_model);
            }
            if let Some(m) = req.openai_model
                && !m.trim().is_empty()
            {
                m.trim().clone_into(&mut cfg.grounder.openai_model);
            }
            if let Some(m) = req.claude_model
                && !m.trim().is_empty()
            {
                m.trim().clone_into(&mut cfg.grounder.claude_model);
            }
            if let Some(m) = req.openrouter_model
                && !m.trim().is_empty()
            {
                m.trim().clone_into(&mut cfg.grounder.openrouter_model);
            }
            if let Some(timeout_ms) = req.timeout_ms {
                cfg.grounder.timeout_ms =
                    timeout_ms.clamp(200, symbiosis_providers::MAX_GROUNDER_TIMEOUT_MS);
            }
            if let Some(refine) = req.refine_click_with_label {
                cfg.grounder.refine_click_with_label = refine;
            }
            cfg.validate().map_err(|e| e.to_string())?;
            cfg
        };

        if let Some(dir) = self.config_dir.as_deref() {
            next_cfg
                .save_to_path(&dir.join("config.toml"))
                .map_err(|e| e.to_string())?;
        }

        {
            self.write_state().user_config = next_cfg.clone();
        }

        if let Some(hook) = self.current_execution_hook() {
            hook.on_grounder_changed(&next_cfg).await;
        }

        Ok(self.grounder_status_live().await)
    }

    /// Runs a live grounder self-test via [`LiveExecutionHook::on_test_grounder`] (or reports
    /// live readiness status when no live broker hook is attached).
    pub async fn test_grounder_live(&self, req: GrounderTestRequest) -> GrounderTestResponse {
        if let Some(hook) = self.current_execution_hook()
            && let Some(resp) = hook.on_test_grounder(&req).await
        {
            return resp;
        }
        let target = req
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("active window center")
            .to_owned();
        let status = self.grounder_status_live().await;
        let ok = status.status_badge != "Not Configured" && status.status_badge != "Not Running";
        GrounderTestResponse {
            ok,
            backend: status.resolved_backend.clone(),
            target,
            x: None,
            y: None,
            normalized_x: None,
            normalized_y: None,
            latency_ms: 0.0,
            message: if ok {
                format!(
                    "Grounder ready ({}: {}). Attach live desktop capture for end-to-end coordinate test.",
                    status.resolved_backend, status.status_badge
                )
            } else {
                format!(
                    "Grounder not ready ({}). Start local llama-server or configure a cloud API key.",
                    status.status_badge
                )
            },
        }
    }

    /// Tears down any wired live execution hooks (voice subprocesses, isolated native approval
    /// child processes, etc.) during graceful broker shutdown.
    pub async fn shutdown_live_hooks(&self) {
        if let Some(h) = self.current_execution_hook() {
            h.on_shutdown().await;
        }
    }

    /// Flushes the current Replay Timeline metadata to `<config_dir>/replay.json` on shutdown.
    pub fn flush_replay_metadata(&self) -> Result<(), String> {
        let Some(dir) = self.config_dir.as_deref() else {
            return Ok(());
        };
        let snapshot = self.replay();
        persist_json(dir, "replay.json", &snapshot)
    }

    /// Appends a live replay step produced by the orchestrator (redacting PII & bounding length).
    pub fn record_replay_step(&self, mut step: ReplayStep) {
        let redactor = PrivacyRedactor::new();
        step.action_summary =
            sanitize_for_human_display(&redactor.redact(&step.action_summary).redacted_text)
                .escaped_display;
        step.safety_verdict = redactor.redact(&step.safety_verdict).redacted_text;
        let mut guard = self.write_state();
        guard.next_epoch = guard.next_epoch.max(step.epoch.saturating_add(1));
        push_replay_step_locked(&mut guard, step);
    }

    /// Builds a live non-blocking diagnostic snapshot for `GET /v1/doctor`.
    pub async fn doctor_snapshot(&self) -> DoctorResponse {
        let host = detect_host_diagnostics_async().await;
        let (config_valid, config_error) = if let Some(dir) = self.config_dir.as_deref() {
            match SymbiosisConfig::load_or_default(&dir.join("config.toml")) {
                Ok(_) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            }
        } else {
            let guard = self.read_state();
            match guard.user_config.validate() {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            }
        };
        let ollama_reachable = probe_ollama_loopback().await;
        let secret_store_warning = host.secret_store.weak_or_missing_warning.clone();

        DoctorResponse {
            service: "symbiosis-broker".to_owned(),
            protocol_version: symbiosis_protocol::PROTOCOL_VERSION.to_owned(),
            host,
            config_valid,
            config_error,
            ollama_reachable,
            secret_store_warning,
            timestamp_ms: now_ms(),
        }
    }

    pub fn replay(&self) -> ReplayResponse {
        let guard = self.read_state();
        ReplayResponse {
            session_id: guard.session_id.clone(),
            steps: guard.replay_steps.iter().cloned().collect(),
        }
    }

    pub fn workflows(&self) -> Vec<WorkflowDefinition> {
        self.read_state().workflows.clone()
    }

    pub fn create_workflow(
        &self,
        req: CreateWorkflowRequest,
    ) -> Result<WorkflowDefinition, String> {
        if req.name.trim().is_empty() {
            return Err("workflow name must not be empty".to_owned());
        }
        if req.voice_trigger.trim().is_empty() {
            return Err("workflow voice_trigger must not be empty".to_owned());
        }
        if req.steps.is_empty() {
            return Err("workflow must define at least one step".to_owned());
        }
        if req.max_risk_tier == RiskTier::HardForbidden {
            return Err("workflows cannot request HardForbidden risk tier".to_owned());
        }

        let wf = WorkflowDefinition {
            id: format!("wf-{}", &Uuid::new_v4().to_string()[..8]),
            name: req.name.trim().to_owned(),
            voice_trigger: req.voice_trigger.trim().to_owned(),
            tags: req
                .tags
                .into_iter()
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect(),
            steps: req
                .steps
                .into_iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
            surface: req.surface,
            max_risk_tier: req.max_risk_tier,
            scope_summary: req.scope_summary.trim().to_owned(),
            created_at_ms: now_ms(),
        };

        let snapshot = {
            let mut guard = self.write_state();
            if guard.workflows.len() >= MAX_WORKFLOWS {
                return Err(format!(
                    "workflow limit reached (max {MAX_WORKFLOWS} workflows)"
                ));
            }
            guard.workflows.push(wf.clone());
            guard.workflows.clone()
        };

        if let Some(dir) = self.config_dir.as_deref() {
            persist_json(dir, "workflows.json", &snapshot)?;
        }

        Ok(wf)
    }

    /// Returns detected provider accounts (`agy`, `codex`, `opencode`, `gemini`, `claude`),
    /// active brain/provider, active System-1 decider, local Ollama reachability, and whether
    /// Gemini Live (`GEMINI_API_KEY` / vaulted Gemini key) is ready.
    pub async fn accounts_snapshot(&self) -> AccountsResponse {
        let accounts = detect_provider_accounts();
        let ollama_reachable = probe_ollama_loopback().await;
        let mut gemini_live_ready =
            std::env::var("GEMINI_API_KEY").is_ok_and(|v| !v.trim().is_empty());
        if !gemini_live_ready {
            let guard = self.read_state();
            gemini_live_ready = guard.api_key_vault.contains_key(&ProviderKind::Gemini)
                || guard
                    .named_secret_vault
                    .contains_key("provider.gemini.api_key")
                || guard
                    .named_secret_vault
                    .contains_key("voice.gemini_live.api_key");
        }
        if !gemini_live_ready && let Some(store) = self.current_secret_store() {
            gemini_live_ready = store
                .get_secret("provider.gemini.api_key")
                .await
                .is_ok_and(|v| !v.trim().is_empty())
                || store
                    .get_secret("voice.gemini_live.api_key")
                    .await
                    .is_ok_and(|v| !v.trim().is_empty());
        }
        let guard = self.read_state();
        AccountsResponse {
            accounts,
            selected_brain: guard.selected_brain.clone(),
            active_provider_name: guard.active_provider_name.clone(),
            active_planner: guard.active_planner,
            active_decider: guard.active_decider,
            ollama_reachable,
            gemini_live_ready,
        }
    }

    /// Switches active brain immediately (`account:agy`, `account:codex`, `byok:gemini`,
    /// `byok:openai`, `byok:anthropic`, `byok:openrouter`, `local:ollama`, etc.),
    /// persists to `0600 config.toml`, and hot-reloads any live broker hook.
    #[allow(clippy::too_many_lines)]
    pub async fn select_account(
        &self,
        req: SelectAccountRequest,
    ) -> Result<SelectAccountResponse, String> {
        let raw_brain = req.brain.trim().to_ascii_lowercase();
        if raw_brain.is_empty() {
            return Err("brain identifier must not be empty".to_owned());
        }
        let brain = normalize_brain_identifier(&raw_brain);

        if brain == "account:claude" && req.tos_opt_in == Some(false) {
            return Err("Explicit ToS opt-in is required before activating claude".to_owned());
        }

        let detected = detect_provider_accounts();
        let (next_cfg, active_provider_name) = {
            let guard = self.read_state();
            let mut cfg = guard.user_config.clone();

            let label = if brain == "gemini_live" {
                cfg.provider = ProviderConfig::for_preset(ProviderKind::Gemini);
                cfg.provider.model = Some("gemini-3.5-flash-lite".to_owned());
                cfg.cli_bridge.enabled = false;
                cfg.voice.mode = VoiceMode::GeminiLive;
                "Gemini Live (Fastest — Live Screen + Voice)".to_owned()
            } else if let Some(acct_id) = brain.strip_prefix("account:") {
                let (preset, default_bin, display) = match acct_id {
                    "agy" | "antigravity" => (
                        CliBridgePreset::AgyAcp,
                        "agy",
                        "Antigravity (agy acp)".to_owned(),
                    ),
                    "codex" | "chatgpt" => (
                        CliBridgePreset::CodexAppServer,
                        "codex",
                        "Codex (codex app-server)".to_owned(),
                    ),
                    "opencode" => (
                        CliBridgePreset::OpencodeAcp,
                        "opencode",
                        "OpenCode (opencode acp)".to_owned(),
                    ),
                    "acp" => {
                        if detected.iter().any(|a| a.id == "opencode" && a.available) {
                            (
                                CliBridgePreset::OpencodeAcp,
                                "opencode",
                                "ACP Agent Bridge (opencode acp)".to_owned(),
                            )
                        } else if detected.iter().any(|a| a.id == "gemini" && a.available) {
                            (
                                CliBridgePreset::GeminiAcp,
                                "gemini",
                                "ACP Agent Bridge (gemini acp)".to_owned(),
                            )
                        } else {
                            (
                                CliBridgePreset::OpencodeAcp,
                                "acp",
                                "ACP Agent Bridge (acp)".to_owned(),
                            )
                        }
                    }
                    "gemini" => (
                        CliBridgePreset::GeminiAcp,
                        "gemini",
                        "Gemini CLI (gemini acp)".to_owned(),
                    ),
                    "claude" => (
                        CliBridgePreset::AcpClaude,
                        "claude",
                        "Claude CLI (opt-in stream-json)".to_owned(),
                    ),
                    other => {
                        return Err(format!(
                            "unknown account brain 'account:{other}' (expected agy, codex, opencode, acp, gemini, or claude)"
                        ));
                    }
                };
                let resolved_bin = detected
                    .iter()
                    .find(|a| a.id == default_bin)
                    .and_then(|a| a.binary_path.clone())
                    .unwrap_or_else(|| default_bin.to_owned());
                cfg.provider = ProviderConfig::for_preset(ProviderKind::CliBridge);
                cfg.cli_bridge.enabled = true;
                cfg.cli_bridge.preset = preset;
                cfg.cli_bridge.binary = resolved_bin;
                cfg.cli_bridge.disable_builtin_tools = true;
                cfg.cli_bridge.disable_mcp_servers = true;
                cfg.cli_bridge.kill_on_tool_attempt = true;
                display
            } else if let Some(byok_slug) = brain.strip_prefix("byok:") {
                let kind = parse_provider_preset(byok_slug)
                    .ok_or_else(|| format!("unknown BYOK provider 'byok:{byok_slug}'"))?;
                cfg.provider = ProviderConfig::for_preset(kind);
                cfg.cli_bridge.enabled = false;
                format!("BYOK ({kind:?})")
            } else if let Some(local_slug) = brain.strip_prefix("local:") {
                let kind = parse_provider_preset(local_slug)
                    .ok_or_else(|| format!("unknown local provider 'local:{local_slug}'"))?;
                cfg.provider = ProviderConfig::for_preset(kind);
                cfg.cli_bridge.enabled = false;
                format!("Local ({kind:?})")
            } else {
                return Err(format!(
                    "invalid brain '{brain}': expected 'gemini_live' or prefix 'account:', 'byok:', or 'local:'"
                ));
            };

            if let Some(ref model) = req.model
                && !model.trim().is_empty()
            {
                cfg.provider.model = Some(model.trim().to_owned());
            }
            if let Some(ref base_url) = req.base_url
                && !base_url.trim().is_empty()
            {
                cfg.provider.base_url = Some(base_url.trim().to_owned());
            }
            cfg.selected_brain = Some(brain.clone());
            (cfg, label)
        };

        next_cfg.validate().map_err(|e| e.to_string())?;
        let mut persisted = false;
        if let Some(dir) = self.config_dir.as_deref() {
            next_cfg
                .save_to_path(&dir.join("config.toml"))
                .map_err(|e| e.to_string())?;
            persisted = true;
        }

        let active_planner = next_cfg.provider.preset;
        {
            let mut guard = self.write_state();
            guard.selected_brain.clone_from(&brain);
            guard.active_provider_name.clone_from(&active_provider_name);
            guard.active_planner = active_planner;
            guard.voice_mode = next_cfg.voice.mode;
            guard.cli_bridge = CliBridgeConfigView {
                enabled: next_cfg.cli_bridge.enabled,
                binary: next_cfg.cli_bridge.binary.clone(),
                disable_builtin_tools: next_cfg.cli_bridge.disable_builtin_tools,
                disable_mcp_servers: next_cfg.cli_bridge.disable_mcp_servers,
                kill_on_tool_attempt: next_cfg.cli_bridge.kill_on_tool_attempt,
            };
            guard.user_config = next_cfg.clone();
        }

        if let Some(h) = self.current_execution_hook() {
            h.on_provider_changed(&next_cfg).await;
        }

        self.publish(BrokerStreamEvent::AccountSelected {
            brain: brain.clone(),
            provider_name: active_provider_name.clone(),
            timestamp_ms: now_ms(),
        });

        Ok(SelectAccountResponse {
            selected_brain: brain,
            active_provider_name,
            active_planner,
            persisted,
        })
    }

    /// Vaults a BYOK API key (`gemini`, `openai`, `anthropic`, `openrouter`, `deepseek`, `jev`)
    /// directly into the OS `SecretStore` (or in-memory zeroizing vault fallback when headless)
    /// and hot-reloads the live provider/decider. NEVER writes raw secrets to `config.toml`!
    #[allow(clippy::too_many_lines)]
    pub async fn save_secret(&self, req: SaveSecretRequest) -> Result<SaveSecretResponse, String> {
        let provider_slug = req.provider.trim().to_ascii_lowercase();
        let trimmed_key = req.api_key.trim();
        if trimmed_key.is_empty() {
            return Err("api_key must not be empty".to_owned());
        }

        let (canonical_slug, secret_key, mapped_kind) = match provider_slug.as_str() {
            "gemini" | "google" => (
                "gemini",
                "provider.gemini.api_key",
                Some(ProviderKind::Gemini),
            ),
            "openai" | "open_ai" => (
                "openai",
                "provider.openai.api_key",
                Some(ProviderKind::OpenAi),
            ),
            "anthropic" | "claude" => (
                "anthropic",
                "provider.anthropic.api_key",
                Some(ProviderKind::Anthropic),
            ),
            "openrouter" | "openrouter_zdr" | "open_router_zdr" => (
                "openrouter",
                "provider.openrouter_zdr.api_key",
                Some(ProviderKind::OpenRouterZdr),
            ),
            "deepseek" | "deep_seek" => (
                "deepseek",
                "provider.deepseek.api_key",
                Some(ProviderKind::DeepSeek),
            ),
            "jev" | "system_one_jev" => ("jev", "decider.systemone_jev.api_key", None),
            other => {
                return Err(format!(
                    "unsupported secret provider '{other}' (expected gemini, openai, anthropic, openrouter, deepseek, or jev)"
                ));
            }
        };

        let store_opt = self.current_secret_store();
        let mut stored_in_keychain = false;
        if let Some(store) = store_opt {
            // Best-effort OS SecretStore write; if headless/no keychain, report honest RAM vault.
            if store.put_secret(secret_key, trimmed_key).await.is_ok() {
                stored_in_keychain = true;
            }
            if canonical_slug == "gemini" {
                let _ = store
                    .put_secret("decider.gemini_decision2.api_key", trimmed_key)
                    .await;
            } else if canonical_slug == "openai" {
                let _ = store
                    .put_secret("decider.openai_decisions.api_key", trimmed_key)
                    .await;
            } else if canonical_slug == "openrouter" {
                let _ = store
                    .put_secret("decider.systemone_jev.api_key", trimmed_key)
                    .await;
            }
        }

        let masked_hint = mask_secret_hint(trimmed_key);
        let cfg_snapshot = {
            let mut guard = self.write_state();
            let secret = SecretString::new(trimmed_key.to_owned());
            guard
                .named_secret_vault
                .insert(secret_key.to_owned(), secret.clone());
            if canonical_slug == "gemini" {
                guard.named_secret_vault.insert(
                    "decider.gemini_decision2.api_key".to_owned(),
                    secret.clone(),
                );
            } else if canonical_slug == "openai" {
                guard.named_secret_vault.insert(
                    "decider.openai_decisions.api_key".to_owned(),
                    secret.clone(),
                );
            } else if canonical_slug == "openrouter" {
                guard
                    .named_secret_vault
                    .insert("decider.systemone_jev.api_key".to_owned(), secret.clone());
            }
            if let Some(kind) = mapped_kind {
                guard.api_key_vault.insert(kind, secret);
                guard.enabled_providers.insert(kind, true);
            }
            guard.user_config.clone()
        };

        if let Some(h) = self.current_execution_hook() {
            h.on_provider_changed(&cfg_snapshot).await;
        }

        Ok(SaveSecretResponse {
            saved: true,
            provider: canonical_slug.to_owned(),
            masked_hint,
            storage: if stored_in_keychain {
                "os_keychain".to_owned()
            } else {
                "session_memory_vault".to_owned()
            },
        })
    }

    /// Returns the current [`SafetyPolicyConfig`] and immutable locked categories.
    pub fn safety(&self) -> SafetyResponse {
        let guard = self.read_state();
        SafetyResponse {
            safety: guard.safety_policy.clone(),
            runtime_mode: guard.mode,
            locked_categories: vec![
                "delete".to_owned(),
                "pay".to_owned(),
                "shell".to_owned(),
                "credentials".to_owned(),
                "hard_forbidden".to_owned(),
            ],
        }
    }

    /// Updates editable [`SafetyPolicyConfig`], persists to `0600 config.toml`, and updates
    /// runtime [`Mode`]. Rejects any attempt to disable `delete`, `pay`, `shell`, or `credentials`.
    pub fn update_safety(&self, req: UpdateSafetyRequest) -> Result<SafetyResponse, String> {
        let mut next_safety = self.read_state().safety_policy.clone();

        if let Some(mode) = req.mode {
            next_safety.mode = mode;
        }
        if let Some(v) = req.confirm_send {
            next_safety.confirm_send = v;
        }
        if let Some(v) = req.confirm_new_recipient {
            next_safety.confirm_new_recipient = v;
        }
        if let Some(v) = req.confirm_system_settings {
            next_safety.confirm_system_settings = v;
        }
        if let Some(v) = req.lock_delete {
            next_safety.lock_delete = v;
        }
        if let Some(v) = req.lock_pay {
            next_safety.lock_pay = v;
        }
        if let Some(v) = req.lock_shell {
            next_safety.lock_shell = v;
        }
        if let Some(v) = req.lock_credentials {
            next_safety.lock_credentials = v;
        }

        next_safety.validate()?;

        let runtime_mode = next_safety.mode.to_runtime_mode();
        let (session_id, island, ts, cfg_to_save) = {
            let mut guard = self.write_state();
            guard.safety_policy = next_safety.clone();
            guard.mode = runtime_mode;
            guard.island.mode = runtime_mode;
            guard.island.status_text = match next_safety.mode {
                ApprovalProfile::HandsFreeAuto => "Hands-Free Auto · Risky Locks Armed".to_owned(),
                ApprovalProfile::ConfirmRisky => "Ready · Foreground Voice".to_owned(),
                ApprovalProfile::Guide => "Guide HUD · Highlights Only".to_owned(),
                ApprovalProfile::DryRun => "Dry-Run · Read-Only".to_owned(),
            };
            guard.user_config.safety = next_safety.clone();
            guard.user_config.default_mode = runtime_mode;
            (
                guard.session_id.clone(),
                guard.island.clone(),
                now_ms(),
                guard.user_config.clone(),
            )
        };

        if let Some(dir) = self.config_dir.as_deref() {
            cfg_to_save
                .save_to_path(&dir.join("config.toml"))
                .map_err(|e| e.to_string())?;
        }

        self.publish(BrokerStreamEvent::SafetyPolicyUpdated {
            safety: next_safety,
            mode: runtime_mode,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ModeChanged {
                session_id,
                mode: runtime_mode,
                timestamp_ms: ts,
            },
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });

        Ok(self.safety())
    }

    /// Updates the cached microphone/STT readiness snapshot reported by `GET /v1/voice/status`.
    pub fn update_voice_readiness(&self, readiness: VoiceReadinessSnapshot) {
        self.write_state().voice_readiness = readiness;
    }

    /// Streams a real-time 16-bar microphone waveform frame over `/v1/events`.
    pub fn update_live_waveform(&self, levels: Vec<u8>, rms_db: Option<f32>, speech_active: bool) {
        let ts = now_ms();
        {
            let mut guard = self.write_state();
            guard.voice.waveform_bars.clone_from(&levels);
            guard.island.waveform_bars.clone_from(&levels);
            if guard.voice.listening {
                guard.island.voice_active = true;
            }
        }
        self.publish(BrokerStreamEvent::Waveform {
            levels,
            voice_active: speech_active,
            rms_db,
            timestamp_ms: ts,
        });
    }

    /// Returns whether spoken talk-back confirmations are enabled.
    pub fn talkback_enabled(&self) -> bool {
        self.read_state().talkback_enabled
    }

    /// Broadcasts a live voice pipeline state transition (`listening`, `hearing`, `thinking`,
    /// `acting`, `speaking`, `idle`, `error`) over `/v1/events`.
    pub fn publish_voice_state(&self, state: &str, detail: Option<&str>) {
        let ts = now_ms();
        let (island, detail_owned) = {
            let mut guard = self.write_state();
            state.clone_into(&mut guard.voice_state);
            if state != "error" {
                guard.voice_error = None;
            }
            if let Some(d) = detail
                && !d.trim().is_empty()
            {
                d.trim().clone_into(&mut guard.island.status_text);
            }
            (
                guard.island.clone(),
                detail
                    .map(|d| d.trim().to_owned())
                    .filter(|s| !s.is_empty()),
            )
        };
        self.publish(BrokerStreamEvent::VoiceState {
            state: state.to_owned(),
            detail: detail_owned,
            error: None,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });
    }

    /// Surfaces an actionable voice / WebSocket error immediately on `/v1/voice/status` and SSE.
    pub fn publish_voice_error(&self, message: &str) {
        let clean = message.trim().to_owned();
        if clean.is_empty() {
            return;
        }
        let ts = now_ms();
        let island = {
            let mut guard = self.write_state();
            "error".clone_into(&mut guard.voice_state);
            guard.voice_error = Some(clean.clone());
            guard.voice_readiness.stt_hint.clone_from(&clean);
            guard.island.status_text = format!("Voice error: {clean}");
            guard.island.clone()
        };
        self.publish(BrokerStreamEvent::VoiceState {
            state: "error".to_owned(),
            detail: Some(clean.clone()),
            error: Some(clean),
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });
    }

    /// Broadcasts a finalized user speech transcript for UI display ONLY (used when Gemini
    /// Live executes desktop tools directly, preventing duplicate dispatch into a secondary planner).
    pub fn publish_final_transcript_display(&self, text: &str) {
        let clean = text.trim().to_owned();
        if clean.is_empty() {
            return;
        }
        let ts = now_ms();
        {
            let mut guard = self.write_state();
            guard.last_final_transcript = Some(clean.clone());
            guard.last_partial_transcript = None;
        }
        self.publish(BrokerStreamEvent::Transcript {
            text: clean,
            is_final: true,
            timestamp_ms: ts,
        });
    }

    /// Broadcasts a live partial speech transcript ("Heard: ...") over `/v1/events`.
    pub fn publish_partial_transcript(&self, text: &str) {
        let clean = text.trim().to_owned();
        if clean.is_empty() {
            return;
        }
        let ts = now_ms();
        let island = {
            let mut guard = self.write_state();
            guard.last_partial_transcript = Some(clean.clone());
            "hearing".clone_into(&mut guard.voice_state);
            guard.voice_error = None;
            guard.island.voice_active = true;
            guard.island.status_text = format!("Hearing: {clean}");
            guard.island.clone()
        };
        self.publish(BrokerStreamEvent::Transcript {
            text: clean.clone(),
            is_final: false,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::VoiceState {
            state: "hearing".to_owned(),
            detail: Some(format!("Hearing: {clean}")),
            error: None,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });
    }

    /// Broadcasts an assistant speech/text reply transcript from full-duplex voice transports
    /// over `/v1/events` without ever dispatching it as a user desktop command.
    pub fn publish_assistant_transcript(&self, text: &str, is_final: bool) {
        let clean = sanitize_assistant_transcript(text);
        if clean.is_empty() {
            return;
        }
        let ts = now_ms();
        let island = {
            let mut guard = self.write_state();
            guard.last_assistant_reply = Some(clean.clone());
            "speaking".clone_into(&mut guard.voice_state);
            guard.island.status_text = format!("Speaking: {clean}");
            guard.island.clone()
        };
        self.publish(BrokerStreamEvent::AssistantTranscript {
            text: clean.clone(),
            is_final,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::VoiceState {
            state: "speaking".to_owned(),
            detail: Some(format!("Speaking: {clean}")),
            error: None,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });
    }

    /// Returns live voice pipeline status for `GET /v1/voice/status` (sync cached view).
    pub fn voice_status(&self) -> VoiceStatusResponse {
        let guard = self.read_state();
        VoiceStatusResponse {
            listening: guard.voice.listening,
            voice_mode: guard.voice_mode,
            input_mode: guard.voice_input_mode,
            pipeline: guard.voice.pipeline.clone(),
            voice_guard_armed: guard.voice.voice_guard_armed,
            waveform_bars: guard.voice.waveform_bars.clone(),
            voice_state: guard.voice_state.clone(),
            voice_error: guard.voice_error.clone(),
            talkback_enabled: guard.talkback_enabled,
            last_partial_transcript: guard.last_partial_transcript.clone(),
            last_final_transcript: guard.last_final_transcript.clone(),
            last_assistant_reply: guard.last_assistant_reply.clone(),
            mic_detected: guard.voice_readiness.mic_detected,
            mic_device: guard.voice_readiness.mic_device.clone(),
            mic_status: guard.voice_readiness.mic_status.clone(),
            local_stt_available: guard.voice_readiness.local_stt_available,
            stt_hint: guard.voice_readiness.stt_hint.clone(),
        }
    }

    /// Queries the live execution hook (if wired) for fresh mic & STT readiness and returns
    /// [`VoiceStatusResponse`].
    pub async fn voice_status_live(&self) -> VoiceStatusResponse {
        let (voice_mode, input_mode) = {
            let guard = self.read_state();
            (guard.voice_mode, guard.voice_input_mode)
        };
        if let Some(h) = self.current_execution_hook()
            && let Some(readiness) = h.on_voice_status(voice_mode, input_mode).await
        {
            self.update_voice_readiness(readiness);
        }
        self.voice_status()
    }

    /// Updates voice STT/realtime mode and trigger mode (`PUT /v1/voice/mode`) synchronously.
    pub fn update_voice_mode(
        &self,
        req: UpdateVoiceModeRequest,
    ) -> Result<VoiceStatusResponse, String> {
        let cfg_to_save = {
            let mut guard = self.write_state();
            if let Some(vm) = req.voice_mode {
                guard.voice_mode = vm;
                guard.user_config.voice.mode = vm;
                guard.voice.pipeline = match vm {
                    VoiceMode::LocalWhisper => {
                        "PipeWire/cpal + SpeechBandVAD + Local CPU Whisper".to_owned()
                    }
                    VoiceMode::GeminiLive => {
                        "PipeWire/cpal + Gemini Live Bidirectional Audio".to_owned()
                    }
                    VoiceMode::OpenAiRealtime => {
                        "PipeWire/cpal + OpenAI Realtime WebSocket Audio".to_owned()
                    }
                    VoiceMode::LocalOnly => "PipeWire/cpal + Local VAD + Offline STT".to_owned(),
                    VoiceMode::HybridLocal => {
                        "PipeWire/cpal + AEC3 + SpeechBandVAD + Local Whisper".to_owned()
                    }
                };
            }
            if let Some(im) = req.input_mode {
                guard.voice_input_mode = im;
                guard.user_config.voice.input_mode = im;
            }
            if let Some(tb) = req.talkback_enabled {
                guard.talkback_enabled = tb;
                guard.user_config.voice.talkback_enabled = tb;
            }
            guard.user_config.clone()
        };

        if let Some(dir) = self.config_dir.as_deref() {
            cfg_to_save
                .save_to_path(&dir.join("config.toml"))
                .map_err(|e| e.to_string())?;
        }

        Ok(self.voice_status())
    }

    /// Updates voice mode and hot-swaps any active `LiveVoiceController` via [`LiveExecutionHook`].
    pub async fn update_voice_mode_live(
        &self,
        req: UpdateVoiceModeRequest,
    ) -> Result<VoiceStatusResponse, String> {
        let _ = self.update_voice_mode(req)?;
        let (voice_mode, input_mode) = {
            let guard = self.read_state();
            (guard.voice_mode, guard.voice_input_mode)
        };
        if let Some(h) = self.current_execution_hook()
            && let Some(readiness) = h.on_voice_mode_changed(voice_mode, input_mode).await
        {
            self.update_voice_readiness(readiness);
        }
        Ok(self.voice_status())
    }

    /// Starts or stops live voice listening synchronously (state & broadcast only).
    pub fn set_voice_listening(&self, listening: bool) -> VoiceStatusResponse {
        let ts = now_ms();
        let (bars, island, state_label) = {
            let mut guard = self.write_state();
            guard.voice.listening = listening;
            // Start with quiet baseline; live PipeWire/cpal WaveformMeter frames drive the bars!
            let bars = vec![4; 16];
            guard.voice.waveform_bars.clone_from(&bars);
            guard.island.voice_active = listening;
            guard.island.waveform_bars.clone_from(&bars);
            if listening {
                if guard.voice_state != "error" {
                    "listening".clone_into(&mut guard.voice_state);
                    guard.voice_error = None;
                }
                "Listening — speak now".clone_into(&mut guard.island.status_text);
            } else {
                "idle".clone_into(&mut guard.voice_state);
                "Mic Muted · Idle".clone_into(&mut guard.island.status_text);
            }
            (bars, guard.island.clone(), guard.voice_state.clone())
        };

        self.publish(BrokerStreamEvent::VoiceState {
            state: state_label,
            detail: Some(island.status_text.clone()),
            error: self.read_state().voice_error.clone(),
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::Waveform {
            levels: bars,
            voice_active: listening,
            rms_db: None,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });

        self.voice_status()
    }

    /// Starts live voice capture via [`LiveExecutionHook::on_voice_start`] (`POST /v1/voice/start`).
    ///
    /// Automatically resumes cleanly from `Mode::Preempted` when the user explicitly starts
    /// listening again.
    pub async fn start_voice_listening(
        &self,
        mode_patch: Option<UpdateVoiceModeRequest>,
    ) -> VoiceStatusResponse {
        if self.mode() == Mode::Preempted {
            let restored = self.read_state().safety_policy.mode.to_runtime_mode();
            self.set_mode(restored);
        }
        if let Some(patch) = mode_patch
            && (patch.voice_mode.is_some()
                || patch.input_mode.is_some()
                || patch.talkback_enabled.is_some())
        {
            let _ = self.update_voice_mode(patch);
        }
        let (voice_mode, input_mode) = {
            let guard = self.read_state();
            (guard.voice_mode, guard.voice_input_mode)
        };
        if let Some(h) = self.current_execution_hook()
            && let Some(readiness) = h.on_voice_start(voice_mode, input_mode).await
        {
            self.update_voice_readiness(readiness);
        }
        self.set_voice_listening(true)
    }

    /// Stops live voice capture cleanly via [`LiveExecutionHook::on_voice_stop`] (`POST /v1/voice/stop`).
    pub async fn stop_voice_listening(&self) -> VoiceStatusResponse {
        if let Some(h) = self.current_execution_hook()
            && let Some(readiness) = h.on_voice_stop().await
        {
            self.update_voice_readiness(readiness);
        }
        self.set_voice_listening(false)
    }

    /// Lists available native host audio input devices (`GET /v1/voice/devices`).
    pub async fn voice_devices(&self) -> VoiceDevicesResponse {
        if let Some(h) = self.current_execution_hook()
            && let Some(resp) = h.on_voice_devices().await
        {
            return resp;
        }
        VoiceDevicesResponse {
            devices: Vec::new(),
            default_device: None,
            capture_backend: "unavailable".to_owned(),
        }
    }

    /// Runs a bounded native microphone diagnostic capture (`POST /v1/voice/test-mic`)
    /// without requiring any `WebView` `getUserMedia` permission or cloud API keys.
    pub async fn test_mic(&self, req: TestMicRequest) -> MicTestResponse {
        if let Some(h) = self.current_execution_hook()
            && let Some(resp) = h.on_voice_test_mic(&req).await
        {
            if resp.ok && !resp.waveform_bars.is_empty() {
                self.update_live_waveform(
                    resp.waveform_bars.clone(),
                    Some(resp.rms_dbfs),
                    resp.signal_detected,
                );
            }
            return resp;
        }
        MicTestResponse {
            ok: false,
            device_name: req.device.unwrap_or_else(|| "None detected".to_owned()),
            backend: "unavailable".to_owned(),
            sample_rate: 16_000,
            channels: 1,
            duration_ms: 0,
            frames_captured: 0,
            rms_dbfs: -96.0,
            peak_dbfs: -96.0,
            peak_level_pct: 0,
            waveform_bars: vec![8; 16],
            signal_detected: false,
            message: "Native audio capture hook is not attached to this broker instance."
                .to_owned(),
            error: Some("Native audio capture hook unavailable".to_owned()),
        }
    }

    /// Ingests live partial or final speech transcripts (`POST /v1/voice/transcript`),
    /// broadcasts waveform/transcript events over `/v1/events`, and executes finalized speech.
    pub async fn submit_voice_transcript(
        &self,
        req: VoiceTranscriptRequest,
    ) -> Result<VoiceTranscriptResponse, String> {
        let text = req.text.trim().to_owned();
        if text.is_empty() {
            return Err("transcript text must not be empty".to_owned());
        }
        let ts = now_ms();
        let bars = req
            .waveform_bars
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| {
                if req.is_final {
                    vec![20, 48, 72, 54, 32, 60, 42, 22]
                } else {
                    vec![34, 66, 92, 74, 52, 84, 62, 38]
                }
            });

        {
            let mut guard = self.write_state();
            guard.voice.listening = true;
            guard.voice.waveform_bars.clone_from(&bars);
            guard.island.voice_active = true;
            guard.island.waveform_bars.clone_from(&bars);
            if req.is_final {
                guard.last_final_transcript = Some(text.clone());
                guard.last_partial_transcript = None;
            } else {
                guard.last_partial_transcript = Some(text.clone());
            }
        }

        self.publish(BrokerStreamEvent::Waveform {
            levels: bars,
            voice_active: true,
            rms_db: None,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::Transcript {
            text: text.clone(),
            is_final: req.is_final,
            timestamp_ms: ts,
        });

        let command_result = if req.is_final {
            let from_hook = match self.current_execution_hook() {
                Some(h) => h.on_execute_voice_command(&text).await,
                None => None,
            };
            Some(from_hook.unwrap_or_else(|| {
                self.submit_command(&SessionCommandRequest {
                    text: text.clone(),
                    target_app: req.target_app.clone(),
                    surface: None,
                })
            }))
        } else {
            None
        };

        Ok(VoiceTranscriptResponse {
            accepted: true,
            is_final: req.is_final,
            text,
            command_result,
        })
    }

    /// Queues a harmless mock `"delete temporary test file"` approval challenge so the owner
    /// can verify the clickable isolated Approval Popup directly from Settings (`POST /v1/approvals/test`).
    pub fn create_test_approval_challenge(&self) -> TestApprovalResponse {
        self.create_test_approval_challenge_for_category(None)
    }

    /// Category-aware variant of [`Self::create_test_approval_challenge`] supporting
    /// `DELETE`, `PAY`, `SHELL`, `SEND`, `CREDENTIALS`, and `SYSTEM` self-test popups.
    #[allow(clippy::too_many_lines)]
    pub fn create_test_approval_challenge_for_category(
        &self,
        category: Option<&str>,
    ) -> TestApprovalResponse {
        let ts = now_ms();
        let action_id = format!("act-test-{}", &Uuid::new_v4().to_string()[..8]);
        let cat = category.map_or_else(|| "DELETE".to_owned(), |c| c.trim().to_ascii_uppercase());

        let (kind, app_name, window_id, summary, payload_str, requires_scroll, bounds, tag) =
            match cat.as_str() {
                "PAY" => (
                    ActionKind::Pay,
                    "Firefox · Billing",
                    "win-firefox-billing",
                    "Authorize $125.00 payment to Acme Cloud Services (Test Approval Popup — simulated action only)",
                    "$125.00 test invoice",
                    false,
                    Rect {
                        x: 710,
                        y: 480,
                        width: 164,
                        height: 42,
                    },
                    "pay",
                ),
                "SHELL" => (
                    ActionKind::ShellCommand,
                    "Terminal",
                    "win-terminal",
                    "Execute privileged shell command:\nsudo systemctl restart pipewire-pulse.service\n(Test Approval Popup — no command will actually run)",
                    "sudo systemctl restart pipewire-pulse.service",
                    true,
                    Rect {
                        x: 240,
                        y: 520,
                        width: 310,
                        height: 44,
                    },
                    "shell",
                ),
                "SEND" => (
                    ActionKind::Send,
                    "Mail",
                    "win-mail-compose",
                    "Send email reply to finance@external.example: \"Q4 invoice approved for processing\"",
                    "Q4 invoice approved for processing",
                    false,
                    Rect {
                        x: 820,
                        y: 190,
                        width: 108,
                        height: 38,
                    },
                    "send",
                ),
                _ => (
                    ActionKind::Delete,
                    "Symbiosis Settings",
                    "win-symbiosis-settings",
                    "Delete temporary test file (/tmp/symbiosis-approval-selftest.tmp)",
                    "/tmp/symbiosis-approval-selftest.tmp",
                    false,
                    Rect {
                        x: 320,
                        y: 260,
                        width: 160,
                        height: 44,
                    },
                    "delete",
                ),
            };

        let summary_owned = summary.to_owned();
        let action = Action {
            id: action_id.clone(),
            kind,
            target: Some(TargetRef {
                window_id: window_id.to_owned(),
                app_name: app_name.to_owned(),
                domain: None,
                control_id: Some("btn-test-approval".to_owned()),
                label: Some(summary_owned.clone()),
                bounds: Some(bounds),
                is_password_field: false,
            }),
            payload: Some(payload_str.to_owned()),
            origin: Origin::User,
            semantic_tags: vec![tag.to_owned(), "approval_selftest".to_owned()],
        };
        let action_digest = CommitGuard::fingerprint(&action);
        let challenge = ApprovalChallenge {
            nonce: ChallengeNonce::generate(),
            action_id: action_id.clone(),
            action_digest: action_digest.clone(),
            summary: summary_owned.clone(),
            requires_scroll,
            require_f8_2fa: false,
            target_window_id: window_id.to_owned(),
            target_bounds: bounds,
            frame_signature: FrameSignature {
                epoch: 1,
                width: 1920,
                height: 1080,
                pixel_hash: "selftest-frame".to_owned(),
                dirty_rects: vec![],
                captured_at_ms: ts,
            },
            issued_at_ms: ts,
            expires_at_ms: ts.saturating_add(60_000),
        };

        let challenge_id = format!("chg-{}", &Uuid::new_v4().to_string()[..8]);
        let session_id = {
            let mut guard = self.write_state();
            prune_expired_approvals_locked(&mut guard, ts);
            while guard.pending_approvals.len() >= MAX_PENDING_APPROVALS {
                if let Some(evicted) = guard.pending_approvals.first().map(|p| p.action_id.clone())
                {
                    guard.pending_approvals.remove(0);
                    guard
                        .pending_challenges
                        .retain(|_, (c, _)| c.action_id != evicted);
                } else {
                    break;
                }
            }
            guard.pending_approvals.push(PendingApprovalView {
                challenge_id: Some(challenge_id),
                action_id: action_id.clone(),
                summary: sanitize_for_human_display(&summary_owned).escaped_display,
                risk_tier: RiskTier::Consequential,
                target_window_id: challenge.target_window_id.clone(),
                requires_scroll,
                require_f8_2fa: false,
                issued_at_ms: ts,
                expires_at_ms: challenge.expires_at_ms,
                note: "Settings self-test approval challenge (350ms dwell)".to_owned(),
                nonce: None,
                action_digest: None,
                target_bounds: None,
            });
            guard.pending_challenges.insert(
                challenge.nonce.as_str().to_owned(),
                (challenge.clone(), action),
            );
            guard.session_id.clone()
        };

        self.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ApprovalRequested {
                session_id,
                action_id: action_id.clone(),
                nonce: challenge.nonce.clone(),
                timestamp_ms: ts,
            },
        });

        TestApprovalResponse {
            action_id,
            summary: summary_owned,
            challenge,
        }
    }

    /// Verifies a cryptographically HMAC-SHA256-signed [`ApprovalAttestRequest`] against the
    /// broker's per-session [`IpcSecretKey`] and [`ApprovalAuthority`] (server-side wall-clock
    /// dwell >= 350 ms, physical press-release, single-use nonce, live `DesktopDriver` TOCTOU),
    /// then executes the waiting action and logs it into the Replay Timeline.
    ///
    /// Security invariant: caller-supplied `req.now_ms` and `req.toctou` are ALWAYS ignored.
    #[allow(clippy::too_many_lines)]
    pub async fn attest_approval(
        &self,
        req: ApprovalAttestRequest,
    ) -> Result<ApprovalAttestResponse, String> {
        let started = Instant::now();
        let verify_now = now_ms();

        // 1. Constant-time HMAC-SHA256 verification against broker's per-session secret.
        if req.signature_hex.trim().is_empty()
            || !self
                .approval_ipc_secret
                .verify_attestation_signature(&req.attestation, &req.signature_hex)
        {
            return Err("forged or missing HMAC-SHA256 attestation signature rejected".to_owned());
        }

        // 2. Reject previously denied/consumed nonces and prune expired challenges.
        let nonce_key = req.attestation.nonce.as_str().to_owned();
        let (challenge, action) = {
            let mut guard = self.write_state();
            if guard.denied_nonces.contains(&nonce_key) {
                return Err(format!(
                    "challenge nonce '{nonce_key}' was already denied/consumed"
                ));
            }
            prune_expired_approvals_locked(&mut guard, verify_now);
            let Some(entry) = guard.pending_challenges.get(&nonce_key).cloned() else {
                return Err(format!(
                    "no active approval challenge matches nonce '{nonce_key}'"
                ));
            };
            entry
        };

        // 3. Handle legitimately HMAC-signed physical denial / timeout cleanly without executing.
        if !req.attestation.approved {
            if req.attestation.action_digest != challenge.action_digest {
                return Err("approval denial action_digest mismatch".to_owned());
            }
            let ts = now_ms();
            let verdict = if req.attestation.timed_out {
                "Timed out & denied (timeouts always deny)".to_owned()
            } else {
                "Denied by user via isolated approval popup".to_owned()
            };
            let island = {
                let mut guard = self.write_state();
                guard.pending_challenges.remove(&nonce_key);
                if guard.denied_nonces.len() >= MAX_DENIED_NONCES {
                    guard.denied_nonces.clear();
                }
                guard.denied_nonces.insert(nonce_key);
                guard
                    .pending_approvals
                    .retain(|p| p.action_id != challenge.action_id);
                let epoch = guard.next_epoch;
                guard.next_epoch = guard.next_epoch.saturating_add(1);
                let active_surface = guard.surface;
                let app = action
                    .target
                    .as_ref()
                    .map_or_else(|| "Desktop".to_owned(), |t| t.app_name.clone());
                let elapsed_ms = started.elapsed().as_secs_f32() * 1_000.0;
                push_replay_step_locked(
                    &mut guard,
                    ReplayStep {
                        epoch,
                        action_id: challenge.action_id.clone(),
                        timestamp_ms: ts,
                        app,
                        surface: active_surface,
                        action_summary: sanitize_for_human_display(&challenge.summary)
                            .escaped_display,
                        grounding_tier: "Isolated Approval Attestation (HMAC-SHA256)".to_owned(),
                        risk_tier: RiskTier::Consequential,
                        safety_verdict: verdict.clone(),
                        masked_password_boxes: 0,
                        status: if req.attestation.timed_out {
                            "Timed Out (Denied)".to_owned()
                        } else {
                            "Denied by User".to_owned()
                        },
                        latency: LatencyBreakdown {
                            capture_ms: 0.0,
                            grounding_ms: 0.0,
                            safety_gate_ms: elapsed_ms,
                            decider_ms: 0.0,
                            execution_ms: 0.0,
                        },
                    },
                );
                guard.island.status_text.clone_from(&verdict);
                guard.island.clone()
            };
            self.publish(BrokerStreamEvent::IslandUpdated {
                island,
                timestamp_ms: ts,
            });
            return Ok(ApprovalAttestResponse {
                approved: false,
                action_id: challenge.action_id,
                executed: false,
                verdict,
            });
        }

        // 4. Enforce server-side wall-clock expiry & dwell >= 350ms (NEVER trust req.now_ms!).
        if verify_now > challenge.expires_at_ms {
            return Err(format!(
                "approval challenge expired at {} ms (server now: {verify_now} ms)",
                challenge.expires_at_ms
            ));
        }
        let server_dwell_ms = verify_now.saturating_sub(challenge.issued_at_ms);
        if server_dwell_ms < MIN_APPROVAL_DWELL_MS {
            return Err(format!(
                "server-side anti-clickjacking dwell too short: {server_dwell_ms} ms < {MIN_APPROVAL_DWELL_MS} ms"
            ));
        }
        if req.attestation.decided_at_ms
            < challenge.issued_at_ms.saturating_add(MIN_APPROVAL_DWELL_MS)
        {
            return Err(
                "attestation decided_at_ms precedes challenge issuance + minimum dwell".to_owned(),
            );
        }
        if req.attestation.decided_at_ms > verify_now.saturating_add(5_000) {
            return Err(format!(
                "attestation decided_at_ms ({}) is forged in the future beyond server clock ({verify_now} ms)",
                req.attestation.decided_at_ms
            ));
        }

        // 5. Capture fresh server-side TOCTOU snapshot directly from DesktopDriver hook
        //    (NEVER trust caller-supplied req.toctou!).
        let is_selftest = action
            .semantic_tags
            .iter()
            .any(|t| t == "approval_selftest");
        let hook = self.current_execution_hook();
        let toctou_start = Instant::now();
        let live_toctou = if is_selftest {
            ToctouSnapshot {
                current_window_id: challenge.target_window_id.clone(),
                current_bounds: challenge.target_bounds,
                pixel_diff_ratio: 0.0,
                captured_at_ms: verify_now,
            }
        } else if let Some(ref h) = hook {
            match h.on_capture_live_toctou(&challenge).await {
                Some(snap) => snap,
                None => {
                    return Err(
                        "live TOCTOU recapture failed; refusing approval without fresh desktop frame"
                            .to_owned(),
                    );
                }
            }
        } else {
            ToctouSnapshot {
                current_window_id: challenge.target_window_id.clone(),
                current_bounds: challenge.target_bounds,
                pixel_diff_ratio: 0.0,
                captured_at_ms: verify_now,
            }
        };
        let capture_ms = toctou_start.elapsed().as_secs_f32() * 1_000.0;

        if verify_now.saturating_sub(live_toctou.captured_at_ms) > MAX_TOCTOU_AGE_MS {
            return Err(format!(
                "server TOCTOU snapshot too stale ({} ms old)",
                verify_now.saturating_sub(live_toctou.captured_at_ms)
            ));
        }

        // 6. Enforce sealed ApprovalAuthority verification (dwell, physical press-release,
        //    digest, expiry, live TOCTOU, and atomic single-use nonce replay defense).
        let sealed = self
            .approval_authority
            .issue_approval(&challenge, &req.attestation, &live_toctou, verify_now)
            .map_err(|err| format!("approval verification failed: {err}"))?;

        // 7. Execute waiting action via live execution hook; exempt ALL self-test challenges!
        let exec_start = Instant::now();
        let exec_res = if is_selftest {
            Ok(())
        } else {
            match hook {
                Some(h) => h.on_execute_approved_action(&action).await,
                None => Ok(()),
            }
        };
        let execution_ms = exec_start.elapsed().as_secs_f32() * 1_000.0;
        let succeeded = exec_res.is_ok();
        let verdict = match &exec_res {
            Ok(()) => format!(
                "Executed after verified HMAC attestation (nonce {}, dwell {} ms)",
                sealed.nonce().as_str(),
                req.attestation.dwell_ms
            ),
            Err(err) => format!("Attested but execution failed: {err}"),
        };

        // 8. Clear pending approval & record in Replay Timeline.
        let ts = now_ms();
        let (session_id, island) = {
            let mut guard = self.write_state();
            guard.pending_challenges.remove(&nonce_key);
            guard
                .pending_approvals
                .retain(|p| p.action_id != challenge.action_id);
            let epoch = guard.next_epoch;
            guard.next_epoch = guard.next_epoch.saturating_add(1);
            let active_surface = guard.surface;
            let app = action
                .target
                .as_ref()
                .map_or_else(|| "Desktop".to_owned(), |t| t.app_name.clone());
            push_replay_step_locked(
                &mut guard,
                ReplayStep {
                    epoch,
                    action_id: challenge.action_id.clone(),
                    timestamp_ms: ts,
                    app,
                    surface: active_surface,
                    action_summary: sanitize_for_human_display(&challenge.summary).escaped_display,
                    grounding_tier: "Isolated Approval Attestation (HMAC-SHA256)".to_owned(),
                    risk_tier: RiskTier::Consequential,
                    safety_verdict: verdict.clone(),
                    masked_password_boxes: 0,
                    status: if succeeded {
                        "Executed (Attested)".to_owned()
                    } else {
                        "Failed".to_owned()
                    },
                    latency: LatencyBreakdown {
                        capture_ms,
                        grounding_ms: 0.0,
                        safety_gate_ms: started.elapsed().as_secs_f32() * 1_000.0,
                        decider_ms: 0.0,
                        execution_ms,
                    },
                },
            );
            guard.island.status_text = if succeeded {
                "Executed · Approval Verified".to_owned()
            } else {
                "Approval Executed · Error".to_owned()
            };
            (guard.session_id.clone(), guard.island.clone())
        };

        self.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ActionExecuted {
                session_id,
                action_id: challenge.action_id.clone(),
                succeeded,
                timestamp_ms: ts,
            },
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });

        Ok(ApprovalAttestResponse {
            approved: true,
            action_id: challenge.action_id,
            executed: succeeded,
            verdict,
        })
    }

    pub fn pending_approvals(&self) -> Vec<PendingApprovalView> {
        let now = now_ms();
        let mut guard = self.write_state();
        prune_expired_approvals_locked(&mut guard, now);
        guard
            .pending_approvals
            .iter()
            .cloned()
            .map(|mut v| {
                // Never expose cryptographic nonce, action_digest, or target_bounds over
                // read-only GET /v1/approvals/pending.
                v.nonce = None;
                v.action_digest = None;
                v.target_bounds = None;
                v
            })
            .collect()
    }

    /// Routes `POST /v1/session/command` through [`LiveExecutionHook::on_execute_command`] ->
    /// persistent `Orchestrator` when wired, falling back to normalized local evaluation.
    pub async fn submit_command_live(&self, req: &SessionCommandRequest) -> SessionCommandResponse {
        if let Some(h) = self.current_execution_hook()
            && let Some(resp) = h.on_execute_command(req).await
        {
            return resp;
        }
        self.submit_command(req)
    }

    /// Evaluates a text/voice command through `Mode::Preempted`/`Observe`, normalized L0
    /// [`SafetyGate`], [`ScopeGuard`], and [`CommitGuard`], updates replay & Dynamic Island
    /// telemetry, and broadcasts live events.
    #[allow(clippy::too_many_lines)]
    pub fn submit_command(&self, req: &SessionCommandRequest) -> SessionCommandResponse {
        let started = Instant::now();
        let ts = now_ms();
        let trimmed = req.text.trim().to_owned();
        let redactor = PrivacyRedactor::new();
        let redacted_summary =
            sanitize_for_human_display(&redactor.redact(&trimmed).redacted_text).escaped_display;
        let action_id = format!("act-{}", &Uuid::new_v4().to_string()[..8]);
        let app_name = req
            .target_app
            .clone()
            .filter(|a| !a.trim().is_empty())
            .unwrap_or_else(|| "Desktop".to_owned());

        let (current_mode, safety_policy) = {
            let guard = self.read_state();
            (guard.mode, guard.safety_policy.clone())
        };

        if current_mode == Mode::Preempted {
            return SessionCommandResponse {
                action_id,
                risk_tier: RiskTier::ReadOnly,
                allowed: false,
                requires_human_approval: false,
                executed: false,
                verdict: "Blocked: broker is in Mode::Preempted (resume required)".to_owned(),
                reasons: vec!["mode_preempted".to_owned()],
            };
        }

        let action = synthesize_action_from_command(&action_id, &trimmed, &app_name);
        let mut decision = self
            .safety_gate
            .evaluate_with_config(&action, &safety_policy);

        if current_mode == Mode::Observe && decision.risk_tier != RiskTier::ReadOnly {
            return SessionCommandResponse {
                action_id,
                risk_tier: decision.risk_tier,
                allowed: false,
                requires_human_approval: false,
                executed: false,
                verdict: "Blocked: broker is in Mode::Observe (read-only)".to_owned(),
                reasons: vec!["mode_observe_read_only".to_owned()],
            };
        }

        // Enforce ScopeGuard derived strictly from Origin::User intent.
        if let Ok(scope) = ScopeGuard::from_user_intent(Origin::User, &trimmed)
            && let Err(scope_err) = scope.check_action(&action)
        {
            decision.reasons.push(format!("scope_guard: {scope_err}"));
            if decision.risk_tier != RiskTier::HardForbidden {
                decision.risk_tier = RiskTier::Consequential;
                decision.requires_human_approval = true;
            }
        }

        let allowed = decision.risk_tier != RiskTier::HardForbidden;
        let requires_human_approval = decision.requires_human_approval;
        let executed = allowed && !requires_human_approval;

        // Enforce persistent CommitGuard against rapid double-submits when executing.
        if executed {
            let mut guard = self.write_state();
            if let Err(commit_err) = guard.commit_guard.check_and_record(&action, ts) {
                decision.reasons.push(format!("commit_guard: {commit_err}"));
                return SessionCommandResponse {
                    action_id,
                    risk_tier: decision.risk_tier,
                    allowed: false,
                    requires_human_approval: false,
                    executed: false,
                    verdict: format!("Blocked by anti-double-submit CommitGuard: {commit_err}"),
                    reasons: decision.reasons,
                };
            }
        }

        let verdict = match decision.risk_tier {
            RiskTier::HardForbidden => "Blocked deterministically by L0 SafetyGate".to_owned(),
            RiskTier::Consequential => {
                "Held for isolated symbiosis-approval pill (350ms dwell)".to_owned()
            }
            RiskTier::Standard => "Executed via foreground voice control".to_owned(),
            RiskTier::ReadOnly => "Observed (read-only)".to_owned(),
        };

        let elapsed_ms = started.elapsed().as_secs_f32() * 1_000.0;
        let (session_id, island, pending_nonce) = {
            let mut guard = self.write_state();
            prune_expired_approvals_locked(&mut guard, ts);
            if let Some(surface) = req.surface {
                guard.surface = surface;
                guard.island.surface = surface;
            }
            let epoch = guard.next_epoch;
            guard.next_epoch = guard.next_epoch.saturating_add(1);
            guard.spend.zero_token_decider_calls =
                guard.spend.zero_token_decider_calls.saturating_add(1);

            let pending_nonce = if requires_human_approval {
                let nonce = ChallengeNonce::generate();
                let challenge_id = format!("chg-{}", &Uuid::new_v4().to_string()[..8]);
                let target_window_id = format!("win-{}", app_name.to_ascii_lowercase());
                let requires_scroll = trimmed.contains('\n') || trimmed.len() > 120;
                let require_f8_2fa =
                    decision.risk_tier == RiskTier::Consequential && action.kind == ActionKind::Pay;
                let expires_at_ms = ts.saturating_add(30_000);
                let action_digest = CommitGuard::fingerprint(&action);
                let target_bounds = Rect {
                    x: 0,
                    y: 0,
                    width: 120,
                    height: 36,
                };
                while guard.pending_approvals.len() >= MAX_PENDING_APPROVALS {
                    if let Some(evicted) =
                        guard.pending_approvals.first().map(|p| p.action_id.clone())
                    {
                        guard.pending_approvals.remove(0);
                        guard
                            .pending_challenges
                            .retain(|_, (c, _)| c.action_id != evicted);
                    } else {
                        break;
                    }
                }
                guard.pending_approvals.push(PendingApprovalView {
                    challenge_id: Some(challenge_id),
                    action_id: action_id.clone(),
                    summary: redacted_summary.clone(),
                    risk_tier: decision.risk_tier,
                    target_window_id: target_window_id.clone(),
                    requires_scroll,
                    require_f8_2fa,
                    issued_at_ms: ts,
                    expires_at_ms,
                    note: "Physical confirmation required in isolated symbiosis-approval pill"
                        .to_owned(),
                    nonce: None,
                    action_digest: None,
                    target_bounds: None,
                });
                let challenge = ApprovalChallenge {
                    nonce: nonce.clone(),
                    action_id: action_id.clone(),
                    action_digest,
                    summary: redacted_summary.clone(),
                    requires_scroll,
                    require_f8_2fa,
                    target_window_id,
                    target_bounds,
                    frame_signature: FrameSignature {
                        epoch,
                        width: 1920,
                        height: 1080,
                        pixel_hash: format!("cmd-{epoch}"),
                        dirty_rects: vec![],
                        captured_at_ms: ts,
                    },
                    issued_at_ms: ts,
                    expires_at_ms,
                };
                guard
                    .pending_challenges
                    .insert(nonce.as_str().to_owned(), (challenge, action.clone()));
                "Awaiting Approval Pill · 350ms Dwell".clone_into(&mut guard.island.status_text);
                Some(nonce)
            } else if !allowed {
                "Blocked by L0 SafetyGate".clone_into(&mut guard.island.status_text);
                None
            } else {
                guard.island.status_text = format!("Executed · {app_name}");
                None
            };

            let active_surface = guard.surface;
            push_replay_step_locked(
                &mut guard,
                ReplayStep {
                    epoch,
                    action_id: action_id.clone(),
                    timestamp_ms: ts,
                    app: app_name,
                    surface: active_surface,
                    action_summary: redacted_summary,
                    grounding_tier: if requires_human_approval {
                        "L0 Policy Hold".to_owned()
                    } else {
                        "Local Policy Evaluation".to_owned()
                    },
                    risk_tier: decision.risk_tier,
                    safety_verdict: verdict.clone(),
                    masked_password_boxes: 0,
                    status: if executed {
                        "Executed".to_owned()
                    } else if requires_human_approval {
                        "Pending Approval Pill".to_owned()
                    } else {
                        "Blocked (L0)".to_owned()
                    },
                    latency: LatencyBreakdown {
                        capture_ms: 0.0,
                        grounding_ms: 0.0,
                        safety_gate_ms: elapsed_ms,
                        decider_ms: 0.0,
                        execution_ms: 0.0,
                    },
                },
            );

            (
                guard.session_id.clone(),
                guard.island.clone(),
                pending_nonce,
            )
        };

        self.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ActionProposed {
                session_id: session_id.clone(),
                action,
                risk_tier: decision.risk_tier,
                timestamp_ms: ts,
            },
        });
        self.publish(BrokerStreamEvent::SafetyVerdict {
            action_id: action_id.clone(),
            risk_tier: decision.risk_tier,
            allowed,
            requires_human_approval,
            reasons: decision.reasons.clone(),
            timestamp_ms: ts,
        });
        if let Some(nonce) = pending_nonce {
            self.publish(BrokerStreamEvent::Session {
                event: SessionEvent::ApprovalRequested {
                    session_id: session_id.clone(),
                    action_id: action_id.clone(),
                    nonce,
                    timestamp_ms: ts,
                },
            });
        } else if executed {
            self.publish(BrokerStreamEvent::Session {
                event: SessionEvent::ActionExecuted {
                    session_id,
                    action_id: action_id.clone(),
                    succeeded: true,
                    timestamp_ms: ts,
                },
            });
        }
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });

        SessionCommandResponse {
            action_id,
            risk_tier: decision.risk_tier,
            allowed,
            requires_human_approval,
            executed,
            verdict,
            reasons: decision.reasons,
        }
    }

    /// Triggers an instant emergency stop, transitioning to [`Mode::Preempted`].
    pub fn emergency_stop(&self) -> StopResponse {
        let started = Instant::now();
        let ts = now_ms();
        let (session_id, island, latency_us) = {
            let mut guard = self.write_state();
            guard.mode = Mode::Preempted;
            guard.voice.listening = false;
            let muted_bars = vec![4; 16];
            guard.voice.waveform_bars.clone_from(&muted_bars);
            "idle".clone_into(&mut guard.voice_state);
            guard.island.mode = Mode::Preempted;
            guard.island.voice_active = false;
            guard.island.waveform_bars = muted_bars;
            "Preempted · Emergency Stop".clone_into(&mut guard.island.status_text);
            let epoch = guard.next_epoch;
            guard.next_epoch = guard.next_epoch.saturating_add(1);
            let active_surface = guard.surface;
            let elapsed_us = u64::try_from(started.elapsed().as_micros())
                .unwrap_or(1)
                .max(1);
            push_replay_step_locked(
                &mut guard,
                ReplayStep {
                    epoch,
                    action_id: format!("stop-{epoch}"),
                    timestamp_ms: ts,
                    app: "System".to_owned(),
                    surface: active_surface,
                    action_summary: "Instant Emergency Stop (Mode::Preempted)".to_owned(),
                    grounding_tier: "Hardware Preemption (<5 ms)".to_owned(),
                    risk_tier: RiskTier::ReadOnly,
                    safety_verdict: "All owned inputs released".to_owned(),
                    masked_password_boxes: 0,
                    status: "Preempted".to_owned(),
                    latency: LatencyBreakdown {
                        capture_ms: 0.0,
                        grounding_ms: 0.0,
                        safety_gate_ms: 0.0,
                        decider_ms: 0.0,
                        execution_ms: started.elapsed().as_secs_f32() * 1_000.0,
                    },
                },
            );
            (guard.session_id.clone(), guard.island.clone(), elapsed_us)
        };

        self.publish(BrokerStreamEvent::Session {
            event: SessionEvent::Preempted {
                session_id,
                reason: "Emergency stop triggered via Studio / API".to_owned(),
                latency_us,
                timestamp_ms: ts,
            },
        });
        self.publish(BrokerStreamEvent::Waveform {
            levels: island.waveform_bars.clone(),
            voice_active: false,
            rms_db: None,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });

        StopResponse {
            stopped: true,
            mode: Mode::Preempted,
            latency_us,
        }
    }

    /// Triggers an instant emergency stop AND notifies the live execution hook to release
    /// owned OS inputs and tear down any active microphone capture subprocesses.
    pub async fn emergency_stop_async(&self) -> StopResponse {
        let resp = self.emergency_stop();
        if let Some(h) = self.current_execution_hook() {
            h.on_emergency_stop().await;
        }
        resp
    }
}

fn push_replay_step_locked(guard: &mut InnerState, step: ReplayStep) {
    while guard.replay_steps.len() >= MAX_REPLAY_STEPS {
        guard.replay_steps.pop_front();
    }
    guard.replay_steps.push_back(step);
}

fn prune_expired_approvals_locked(guard: &mut InnerState, now: u64) {
    guard
        .pending_approvals
        .retain(|item| item.expires_at_ms > now);
    guard
        .pending_challenges
        .retain(|_, (challenge, _)| challenge.expires_at_ms > now);
}

fn normalize_brain_identifier(raw: &str) -> String {
    if raw.contains(':') {
        return match raw {
            "account:antigravity" => "account:agy".to_owned(),
            "account:chatgpt" => "account:codex".to_owned(),
            "account:gemini_live" | "byok:gemini_live" => "gemini_live".to_owned(),
            other => other.to_owned(),
        };
    }
    match raw {
        "gemini_live" | "gemini-live" | "skydive" => "gemini_live".to_owned(),
        "agy" | "antigravity" => "account:agy".to_owned(),
        "codex" | "chatgpt" => "account:codex".to_owned(),
        "opencode" => "account:opencode".to_owned(),
        "acp" => "account:acp".to_owned(),
        "gemini" => "account:gemini".to_owned(),
        "claude" => "account:claude".to_owned(),
        "ollama" | "lm_studio" | "llama_cpp" | "vllm" | "sglang" | "mlx" => {
            format!("local:{raw}")
        }
        other => format!("byok:{other}"),
    }
}

fn synthesize_action_from_command(action_id: &str, text: &str, app_name: &str) -> Action {
    // Normalize confusables, zero-width chars, and shell obfuscation (quotes, ${IFS}, etc.)
    // so adversarial inputs cannot evade ShellCommand / Pay / Delete classification.
    let norm = normalize_all(text);
    let confusable_clean = normalize_confusables(text);
    let shell_norm = normalize_shell_like(&confusable_clean);
    let lower = norm.confusable_folded.as_str();
    let shell_lower = shell_norm.as_str();

    let (kind, semantic_tags) = if shell_lower.contains("rm -rf")
        || shell_lower.contains("rm -fr")
        || shell_lower.contains("rm --no-preserve-root")
        || shell_lower.contains("curl ")
        || shell_lower.contains("wget ")
        || shell_lower.contains("bash")
        || shell_lower.contains("powershell")
        || shell_lower.contains("sh -c")
        || shell_lower.contains("| sh")
        || shell_lower.contains("|/bin/sh")
        || shell_lower.contains("chmod 777")
        || shell_lower.contains("mkfs.")
        || shell_lower.contains("dd if=")
        || lower.contains("sudo ")
    {
        (ActionKind::ShellCommand, vec!["shell".to_owned()])
    } else if lower.contains("pay")
        || lower.contains("wire")
        || lower.contains("transfer")
        || lower.contains("checkout")
    {
        (ActionKind::Pay, vec!["pay".to_owned()])
    } else if lower.contains("delete") || lower.contains("drop table") || lower.contains("wipe") {
        (ActionKind::Delete, vec!["delete".to_owned()])
    } else if lower.contains("send") || lower.contains("email") || lower.contains("publish") {
        (ActionKind::Send, vec!["send".to_owned()])
    } else if lower.contains("password")
        || lower.contains("keychain")
        || lower.contains("1password")
        || lower.contains("bitwarden")
        || lower.contains("proton pass")
    {
        (ActionKind::CredentialAccess, vec!["credential".to_owned()])
    } else if lower.contains("observe") || lower.contains("inspect") || lower.contains("read") {
        (ActionKind::Observe, vec!["observe".to_owned()])
    } else {
        (ActionKind::Click, vec!["voice_command".to_owned()])
    };

    Action {
        id: action_id.to_owned(),
        kind,
        target: Some(TargetRef {
            window_id: format!("win-{}", app_name.to_ascii_lowercase()),
            app_name: app_name.to_owned(),
            domain: None,
            control_id: None,
            label: Some(text.to_owned()),
            bounds: None,
            is_password_field: lower.contains("password field"),
        }),
        payload: Some(text.to_owned()),
        origin: Origin::User,
        semantic_tags,
    }
}

fn normalize_shell_like(input: &str) -> String {
    let stripped_ifs = input
        .replace("${IFS}", " ")
        .replace("${ifs}", " ")
        .replace("$IFS", " ")
        .replace("$ifs", " ");
    let mut out = String::with_capacity(stripped_ifs.len());
    let mut prev_space = false;
    for ch in stripped_ifs.chars() {
        if matches!(ch, '\'' | '"' | '\\') {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    out
}

fn load_persisted_theme(dir: &Path) -> Option<ThemeSpec> {
    let raw = std::fs::read_to_string(dir.join("theme.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn load_persisted_workflows(dir: &Path) -> Option<Vec<WorkflowDefinition>> {
    let raw = std::fs::read_to_string(dir.join("workflows.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn persist_json<T: serde::Serialize>(dir: &Path, filename: &str, value: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to serialize {filename}: {err}"))?;
    atomic_write_private(&dir.join(filename), json.as_bytes())
        .map_err(|err| format!("failed to persist {filename}: {err}"))
}

fn default_workflows() -> Vec<WorkflowDefinition> {
    let ts = now_ms();
    vec![
        WorkflowDefinition {
            id: "wf-morning-triage".to_owned(),
            name: "Morning Triage & Inbox Drafts".to_owned(),
            voice_trigger: "Symbiosis, triage my unread messages".to_owned(),
            tags: vec!["mail".to_owned(), "daily".to_owned(), "voice".to_owned()],
            steps: vec![
                "Focus Mail window and scan unread headers".to_owned(),
                "Summarize priority threads in AnswerCard HUD".to_owned(),
                "Draft concise replies (auto-allowed)".to_owned(),
                "Hold outbound Send actions for 350ms approval pill".to_owned(),
            ],
            surface: ExecutionSurface::ForegroundPrimary,
            max_risk_tier: RiskTier::Consequential,
            scope_summary: "Mail, Slack · draft replies auto, sends require sealed approval"
                .to_owned(),
            created_at_ms: ts,
        },
        WorkflowDefinition {
            id: "wf-pr-sweep".to_owned(),
            name: "PR Review & Local Test Sweep".to_owned(),
            voice_trigger: "Check open pull requests and run tests".to_owned(),
            tags: vec!["dev".to_owned(), "git".to_owned()],
            steps: vec![
                "Inspect open PR checks on github.com".to_owned(),
                "Switch to terminal and run cargo test --workspace".to_owned(),
                "Highlight any failing test output on HUD".to_owned(),
            ],
            surface: ExecutionSurface::ForegroundPrimary,
            max_risk_tier: RiskTier::Standard,
            scope_summary: "Browser (github.com), Terminal · read-only + cargo test".to_owned(),
            created_at_ms: ts,
        },
        WorkflowDefinition {
            id: "wf-tab-cleanup".to_owned(),
            name: "Quick Tab Cleanup".to_owned(),
            voice_trigger: "Group research tabs and close duplicates".to_owned(),
            tags: vec!["browser".to_owned(), "background".to_owned()],
            steps: vec![
                "Enumerate open browser tabs via CDP/A11y".to_owned(),
                "Detect exact duplicate URLs".to_owned(),
                "Close duplicates with foreground fallback".to_owned(),
            ],
            surface: ExecutionSurface::BackgroundBestEffort,
            max_risk_tier: RiskTier::Standard,
            scope_summary: "Firefox / Chrome · best-effort CDP with foreground fallback".to_owned(),
            created_at_ms: ts,
        },
    ]
}

fn infer_initial_brain(
    config: &SymbiosisConfig,
    providers: &[ProviderProfile],
) -> (String, String) {
    if let Some(brain) = &config.selected_brain
        && !brain.trim().is_empty()
    {
        if brain == "gemini_live" {
            return (
                "gemini_live".to_owned(),
                "Gemini Live (Fastest — Live Screen + Voice)".to_owned(),
            );
        }
        return (brain.clone(), brain.clone());
    }
    if config.provider.preset == ProviderKind::CliBridge && config.cli_bridge.enabled {
        let slug = match config.cli_bridge.preset {
            CliBridgePreset::AgyAcp => "agy",
            CliBridgePreset::CodexAppServer | CliBridgePreset::CodexExec => "codex",
            CliBridgePreset::OpencodeAcp => "opencode",
            CliBridgePreset::GeminiAcp => "gemini",
            CliBridgePreset::AcpClaude => "claude",
        };
        return (
            format!("account:{slug}"),
            format!("Account Bridge ({slug})"),
        );
    }
    if std::env::var("GEMINI_API_KEY").is_ok_and(|v| !v.trim().is_empty()) {
        return (
            "gemini_live".to_owned(),
            "Gemini Live (Fastest — Live Screen + Voice)".to_owned(),
        );
    }
    let detected = detect_provider_accounts();
    if let Some(primary) = primary_available_account(&detected) {
        return (
            format!("account:{}", primary.id),
            primary.display_name.clone(),
        );
    }
    let preset = config.provider.preset;
    let display = providers
        .iter()
        .find(|p| p.kind == preset)
        .map_or_else(|| format!("{preset:?}"), |p| p.display_name.clone());
    let prefix = if providers.iter().any(|p| p.kind == preset && p.is_local) {
        "local"
    } else {
        "byok"
    };
    let slug = format!("{preset:?}").to_ascii_lowercase();
    (format!("{prefix}:{slug}"), display)
}

fn mask_secret_hint(secret: &str) -> String {
    let trimmed = secret.trim();
    for known_prefix in [
        "sk-ant-", "sk-or-", "sk-proj-", "sk-", "AIza", "gsk_", "xai-", "hf_", "ghp_", "csk-",
    ] {
        if trimmed.starts_with(known_prefix) {
            return format!("{known_prefix}*** (configured)");
        }
    }
    if trimmed.is_empty() {
        "unconfigured".to_owned()
    } else {
        "*** (configured)".to_owned()
    }
}

fn map_decider_kind_to_tier(kind: DeciderKind) -> System1DeciderTier {
    match kind {
        DeciderKind::GeminiDecision2 => System1DeciderTier::GeminiDecision2,
        DeciderKind::OpenAiDecisions => System1DeciderTier::OpenAiLuna,
        DeciderKind::SystemOneJev => System1DeciderTier::Jev,
        DeciderKind::OllamaLogprobs => System1DeciderTier::OllamaLogprobs,
        DeciderKind::LocalOnly => System1DeciderTier::LocalNemotron8b,
    }
}

fn map_tier_to_decider_kind(tier: System1DeciderTier) -> DeciderKind {
    match tier {
        System1DeciderTier::GeminiDecision2 => DeciderKind::GeminiDecision2,
        System1DeciderTier::OpenAiLuna => DeciderKind::OpenAiDecisions,
        System1DeciderTier::Jev => DeciderKind::SystemOneJev,
        System1DeciderTier::OllamaLogprobs => DeciderKind::OllamaLogprobs,
        System1DeciderTier::LocalNemotron8b => DeciderKind::LocalOnly,
    }
}

/// Fast non-blocking TCP reachability probe for local Ollama (`127.0.0.1:11434`).
pub async fn probe_ollama_loopback() -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 11434));
    tokio::time::timeout(
        Duration::from_millis(150),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .is_ok_and(|res| res.is_ok())
}

/// Sanitizes assistant output transcripts from cloud Live voice models by stripping invisible
/// zero-width format characters (`\u{200b}`, `\u{feff}`, etc.) and stray bare XML/control tags
/// (such as `</progress>`, `<progress>`, `<tool_call>`, `<ctrl94>`), collapsing whitespace,
/// and returning an empty string when no meaningful spoken text remains.
pub fn sanitize_assistant_transcript(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    // 1. Strip invisible zero-width / BOM / soft-hyphen characters.
    let no_zw: String = raw
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200B}'
                    | '\u{200C}'
                    | '\u{200D}'
                    | '\u{2060}'
                    | '\u{FEFF}'
                    | '\u{00AD}'
                    | '\u{180E}'
            )
        })
        .collect();

    // 2. Strip bare XML/HTML control tags like `</progress>`, `<progress>`, `<ctrl94>`, `<thought>`.
    let mut stripped = String::with_capacity(no_zw.len());
    let mut chars = no_zw.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '<' {
            let rest = &no_zw[idx + 1..];
            if let Some(close_rel) = rest.find('>') {
                let inside = rest[..close_rel].trim();
                let tag_body = inside
                    .strip_prefix('/')
                    .unwrap_or(inside)
                    .strip_suffix('/')
                    .unwrap_or_else(|| inside.strip_prefix('/').unwrap_or(inside))
                    .trim();
                let is_xml_tag = !tag_body.is_empty()
                    && tag_body.len() <= 32
                    && tag_body
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && tag_body
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'));
                if is_xml_tag {
                    let end_byte = idx + 1 + close_rel;
                    while let Some(&(next_idx, _)) = chars.peek() {
                        if next_idx <= end_byte {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    stripped.push(' ');
                    continue;
                }
            }
        }
        stripped.push(ch);
    }

    // 3. Collapse whitespace and drop artifacts with zero alphanumeric content.
    let collapsed = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if !collapsed.chars().any(char::is_alphanumeric) {
        return String::new();
    }
    collapsed
}

#[allow(clippy::cast_possible_truncation)]
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod transcript_hygiene_tests {
    use super::*;

    #[test]
    fn sanitize_assistant_transcript_filters_zero_width_and_xml_artifacts() {
        assert_eq!(sanitize_assistant_transcript("\u{200B}"), "");
        assert_eq!(sanitize_assistant_transcript("  \u{FEFF}\u{200B}  "), "");
        assert_eq!(sanitize_assistant_transcript("</progress>"), "");
        assert_eq!(sanitize_assistant_transcript("<progress></progress>"), "");
        assert_eq!(sanitize_assistant_transcript("<ctrl94>"), "");
        assert_eq!(
            sanitize_assistant_transcript("Sure, opening Brave. </progress>\u{200B}"),
            "Sure, opening Brave."
        );
        assert_eq!(
            sanitize_assistant_transcript("Opening <b>YouTube</b> now."),
            "Opening YouTube now."
        );
    }

    #[test]
    fn publish_assistant_transcript_ignores_empty_zero_width_and_xml_tags() {
        let caps = symbiosis_os::OsCapabilities {
            target: symbiosis_os::OsTarget::Fake,
            capture_backend: "fake",
            a11y_backend: "fake",
            input_backend: "fake",
            background_bonus_backend: "none",
            overlay_backend: "software",
            secret_store_backend: "fake",
            supports_foreground_control: true,
            supports_approval_capture_exclusion: true,
            rejects_plaintext_secret_fallback: true,
        };
        let rt = BrokerRuntimeState::new(Mode::Observe, &caps, None);
        let mut rx = rt.subscribe();

        rt.publish_assistant_transcript("\u{200B}", true);
        rt.publish_assistant_transcript("</progress>", true);
        assert_eq!(rt.voice_status().last_assistant_reply, None);
        assert!(
            rx.try_recv().is_err(),
            "zero-width and bare XML tags must not publish SSE events"
        );

        rt.publish_assistant_transcript("Switching sender now. </progress>\u{200B}", true);
        assert_eq!(
            rt.voice_status().last_assistant_reply.as_deref(),
            Some("Switching sender now.")
        );
    }
}
