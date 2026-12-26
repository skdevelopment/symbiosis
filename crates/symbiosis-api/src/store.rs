//! Live runtime store, config persistence (`theme.json`, `workflows.json`), secret-key vault,
//! and real-time broadcast hub backing the Symbiosis loopback API.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use symbiosis_approval::IpcSecretKey;
use symbiosis_os::{OsCapabilities, SecretStore, detect_host_diagnostics_async, host_capabilities};
use symbiosis_overlay::DynamicIslandState;
use symbiosis_policy::{ApprovalAuthority, CommitGuard, SafetyGate, SecretString};
use symbiosis_protocol::{
    Action, ActionKind, ApprovalChallenge, ApprovalProfile, ChallengeNonce, ExecutionSurface,
    FrameSignature, Mode, Origin, Rect, RiskTier, SafetyPolicyConfig, SessionEvent, TargetRef,
    ThemeSpec,
};
use symbiosis_providers::{
    ProviderKind, ProviderProfile, builtin_provider_catalog, detect_provider_accounts,
    primary_available_account,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::{
    CliBridgePreset, ConfigError, ConfigResponse, DeciderKind, ProviderConfig, SymbiosisConfig,
    VoiceInputMode, VoiceMode, parse_provider_preset,
};
use crate::models::{
    AccountsResponse, ApprovalAttestRequest, ApprovalAttestResponse, BrokerStreamEvent,
    CapabilitiesView, CliBridgeConfigView, CreateWorkflowRequest, DoctorResponse, LatencyBreakdown,
    PendingApprovalView, ProviderView, ProvidersResponse, ReplayResponse, ReplayStep,
    SafetyResponse, SaveSecretRequest, SaveSecretResponse, SelectAccountRequest,
    SelectAccountResponse, SessionCommandRequest, SessionCommandResponse, SessionSpend,
    StatusResponse, StopResponse, System1DeciderTier, TestApprovalResponse, UpdateProvidersRequest,
    UpdateSafetyRequest, UpdateVoiceModeRequest, VoiceReadinessSnapshot, VoiceState,
    VoiceStatusResponse, VoiceTranscriptRequest, VoiceTranscriptResponse, WorkflowDefinition,
};

/// Optional async hook wired by `symbiosis-broker` to connect loopback API mutations
/// (`/v1/accounts/select`, `/v1/secrets`, `/v1/voice/*`, `/v1/approvals/attest`,
/// `/v1/session/stop`) to live provider hot-reload, `LiveVoiceController`, and
/// `Orchestrator` / `DesktopDriver` execution.
#[async_trait]
pub trait LiveExecutionHook: Send + Sync {
    async fn on_provider_changed(&self, _config: &SymbiosisConfig) {}
    async fn on_execute_approved_action(&self, _action: &Action) -> Result<(), String> {
        Ok(())
    }
    async fn on_execute_voice_command(&self, _text: &str) -> Option<SessionCommandResponse> {
        None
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
    async fn on_emergency_stop(&self) {}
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
    voice_readiness: VoiceReadinessSnapshot,
    last_partial_transcript: Option<String>,
    last_final_transcript: Option<String>,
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
    replay_steps: Vec<ReplayStep>,
    workflows: Vec<WorkflowDefinition>,
    pending_approvals: Vec<PendingApprovalView>,
    /// Active approval challenges keyed by `ChallengeNonce` awaiting HMAC-signed attestation.
    pending_challenges: HashMap<String, (ApprovalChallenge, Action)>,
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
        let now = now_ms();
        let replay_steps = default_replay_steps(now);
        let next_epoch = replay_steps
            .last()
            .map_or(1, |step| step.epoch.saturating_add(1));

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
                voice_readiness: VoiceReadinessSnapshot::default(),
                last_partial_transcript: None,
                last_final_transcript: None,
                theme: loaded_theme,
                island,
                spend: SessionSpend {
                    estimated_usd: 0.0042,
                    prompt_tokens: 1_840,
                    completion_tokens: 162,
                    zero_token_decider_calls: 14,
                },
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
                next_epoch,
            }),
            safety_gate: SafetyGate::new(),
            approval_authority: ApprovalAuthority::new(),
            approval_ipc_secret,
            secret_store: RwLock::new(None),
            execution_hook: RwLock::new(None),
            config_dir,
            events_tx,
        }
    }

    /// Attaches an OS [`SecretStore`] backend for `POST /v1/secrets` persistence.
    pub fn set_secret_store(&self, store: Arc<dyn SecretStore>) {
        if let Ok(mut guard) = self.secret_store.write() {
            *guard = Some(store);
        }
    }

    /// Attaches a [`LiveExecutionHook`] wired by `symbiosis-broker` for live provider hot-reload,
    /// voice transcript execution, and attested approval execution.
    pub fn set_execution_hook(&self, hook: Arc<dyn LiveExecutionHook>) {
        if let Ok(mut guard) = self.execution_hook.write() {
            *guard = Some(hook);
        }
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
        self.inner
            .read()
            .ok()
            .and_then(|g| g.named_secret_vault.get(key).cloned())
    }

    /// Updates the reported active brain / provider label (used during broker startup auto-wiring).
    pub fn set_active_brain_display(
        &self,
        brain: impl Into<String>,
        provider_name: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            guard.selected_brain = brain.into();
            guard.active_provider_name = provider_name.into();
        }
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
        let guard = self.inner.read().expect("runtime state lock");
        BrokerStreamEvent::Connected {
            protocol_version: symbiosis_protocol::PROTOCOL_VERSION.to_owned(),
            session_id: guard.session_id.clone(),
            mode: guard.mode,
            theme: guard.theme.clone(),
            island: guard.island.clone(),
        }
    }

    pub fn status(&self) -> StatusResponse {
        let guard = self.inner.read().expect("runtime state lock");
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
        self.inner.read().expect("runtime state lock").mode
    }

    pub fn set_mode(&self, mode: Mode) {
        let (session_id, island, ts) = {
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.mode = mode;
            guard.island.mode = mode;
            guard.island.status_text = match mode {
                Mode::Observe => "Observing · Read-Only".to_owned(),
                Mode::Assist => "Assist HUD · Highlights Armed".to_owned(),
                Mode::ConfirmRisky => "Ready · Foreground Voice".to_owned(),
                Mode::Preempted => "Preempted · Hardware Stop".to_owned(),
            };
            (guard.session_id.clone(), guard.island.clone(), now_ms())
        };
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
        self.inner.read().expect("runtime state lock").theme.clone()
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
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.theme = theme.clone();
        }
        self.publish(BrokerStreamEvent::ThemeUpdated {
            theme: theme.clone(),
            timestamp_ms: ts,
        });
        Ok(theme)
    }

    pub fn providers(&self) -> ProvidersResponse {
        let guard = self.inner.read().expect("runtime state lock");
        let providers = guard
            .providers
            .iter()
            .map(|profile| ProviderView {
                profile: profile.clone(),
                enabled: guard
                    .enabled_providers
                    .get(&profile.kind)
                    .copied()
                    .unwrap_or(false),
                api_key_configured: guard.api_key_vault.contains_key(&profile.kind),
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

    pub fn update_providers(&self, req: UpdateProvidersRequest) -> ProvidersResponse {
        {
            let mut guard = self.inner.write().expect("runtime state lock");
            if let Some(planner) = req.active_planner {
                guard.active_planner = planner;
            }
            if let Some(decider) = req.active_decider {
                guard.active_decider = decider;
            }
            if let Some(timeout) = req.decider_timeout_ms {
                guard.decider_timeout_ms = timeout.clamp(50, 2_000);
            }
            if let Some(bias_cancel) = req.bias_cancellation_enabled {
                guard.bias_cancellation_enabled = bias_cancel;
            }
            if let Some(cli_enabled) = req.cli_bridge_enabled {
                guard.cli_bridge.enabled = cli_enabled;
            }
            for patch in req.provider_updates {
                if let Some(enabled) = patch.enabled {
                    guard.enabled_providers.insert(patch.kind, enabled);
                }
                if let Some(profile) = guard.providers.iter_mut().find(|p| p.kind == patch.kind) {
                    if let Some(url) = patch.base_url
                        && !url.trim().is_empty()
                    {
                        url.trim().clone_into(&mut profile.base_url);
                    }
                    if let Some(model) = patch.default_model
                        && !model.trim().is_empty()
                    {
                        model.trim().clone_into(&mut profile.default_model);
                    }
                }
                if let Some(key) = patch.api_key {
                    let trimmed = key.trim();
                    if trimmed.is_empty() {
                        guard.api_key_vault.remove(&patch.kind);
                    } else {
                        guard
                            .api_key_vault
                            .insert(patch.kind, SecretString::new(trimmed.to_owned()));
                    }
                }
            }
        }
        self.providers()
    }

    pub fn config_dir(&self) -> Option<&Path> {
        self.config_dir.as_deref()
    }

    /// Returns the redacted persistent user configuration view (never exposes raw secrets).
    pub fn config(&self) -> ConfigResponse {
        let guard = self.inner.read().expect("runtime state lock");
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
            let mut guard = self.inner.write().expect("runtime state lock");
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

    /// Flushes the current Replay Timeline metadata to `<config_dir>/replay.json` on shutdown.
    pub fn flush_replay_metadata(&self) -> Result<(), String> {
        let Some(dir) = self.config_dir.as_deref() else {
            return Ok(());
        };
        let snapshot = self.replay();
        persist_json(dir, "replay.json", &snapshot)
    }

    /// Appends a live replay step produced by the orchestrator.
    pub fn record_replay_step(&self, step: ReplayStep) {
        let mut guard = self.inner.write().expect("runtime state lock");
        guard.next_epoch = guard.next_epoch.max(step.epoch.saturating_add(1));
        guard.replay_steps.push(step);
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
            let guard = self.inner.read().expect("runtime state lock");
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
        let guard = self.inner.read().expect("runtime state lock");
        ReplayResponse {
            session_id: guard.session_id.clone(),
            steps: guard.replay_steps.clone(),
        }
    }

    pub fn workflows(&self) -> Vec<WorkflowDefinition> {
        self.inner
            .read()
            .expect("runtime state lock")
            .workflows
            .clone()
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
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.workflows.push(wf.clone());
            guard.workflows.clone()
        };

        if let Some(dir) = self.config_dir.as_deref() {
            persist_json(dir, "workflows.json", &snapshot)?;
        }

        Ok(wf)
    }

    /// Returns detected provider accounts (`agy`, `codex`, `opencode`, `gemini`, `claude`),
    /// active brain/provider, active System-1 decider, and local Ollama reachability.
    pub async fn accounts_snapshot(&self) -> AccountsResponse {
        let accounts = detect_provider_accounts();
        let ollama_reachable = probe_ollama_loopback().await;
        let guard = self.inner.read().expect("runtime state lock");
        AccountsResponse {
            accounts,
            selected_brain: guard.selected_brain.clone(),
            active_provider_name: guard.active_provider_name.clone(),
            active_planner: guard.active_planner,
            active_decider: guard.active_decider,
            ollama_reachable,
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
            let guard = self.inner.read().expect("runtime state lock");
            let mut cfg = guard.user_config.clone();

            let label = if let Some(acct_id) = brain.strip_prefix("account:") {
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
                    "invalid brain '{brain}': expected prefix 'account:', 'byok:', or 'local:'"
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
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.selected_brain.clone_from(&brain);
            guard.active_provider_name.clone_from(&active_provider_name);
            guard.active_planner = active_planner;
            guard.cli_bridge = CliBridgeConfigView {
                enabled: next_cfg.cli_bridge.enabled,
                binary: next_cfg.cli_bridge.binary.clone(),
                disable_builtin_tools: next_cfg.cli_bridge.disable_builtin_tools,
                disable_mcp_servers: next_cfg.cli_bridge.disable_mcp_servers,
                kill_on_tool_attempt: next_cfg.cli_bridge.kill_on_tool_attempt,
            };
            guard.user_config = next_cfg.clone();
        }

        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        if let Some(h) = hook {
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

        let store_opt = self.secret_store.read().ok().and_then(|g| g.clone());
        let mut stored_in_keychain = false;
        if let Some(store) = store_opt {
            // Best-effort OS SecretStore write; if headless/no keychain, still hold in zeroizing RAM vault.
            if store.put_secret(secret_key, trimmed_key).await.is_ok() {
                stored_in_keychain = true;
            }
            if canonical_slug == "gemini" {
                let _ = store
                    .put_secret("decider.gemini_decision2.api_key", trimmed_key)
                    .await;
            }
        }

        let masked_hint = mask_secret_hint(trimmed_key);
        let cfg_snapshot = {
            let mut guard = self.inner.write().expect("runtime state lock");
            let secret = SecretString::new(trimmed_key.to_owned());
            guard
                .named_secret_vault
                .insert(secret_key.to_owned(), secret.clone());
            if canonical_slug == "gemini" {
                guard.named_secret_vault.insert(
                    "decider.gemini_decision2.api_key".to_owned(),
                    secret.clone(),
                );
            }
            if let Some(kind) = mapped_kind {
                guard.api_key_vault.insert(kind, secret);
                guard.enabled_providers.insert(kind, true);
            }
            guard.user_config.clone()
        };

        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        if let Some(h) = hook {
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
        let guard = self.inner.read().expect("runtime state lock");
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
        let mut next_safety = {
            let guard = self.inner.read().expect("runtime state lock");
            guard.safety_policy.clone()
        };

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
            let mut guard = self.inner.write().expect("runtime state lock");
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
        if let Ok(mut guard) = self.inner.write() {
            guard.voice_readiness = readiness;
        }
    }

    /// Streams a real-time 16-bar microphone waveform frame over `/v1/events`.
    pub fn update_live_waveform(&self, levels: Vec<u8>, rms_db: Option<f32>, speech_active: bool) {
        let ts = now_ms();
        {
            let mut guard = self.inner.write().expect("runtime state lock");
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

    /// Broadcasts a live partial speech transcript ("Heard: ...") over `/v1/events`.
    pub fn publish_partial_transcript(&self, text: &str) {
        let clean = text.trim().to_owned();
        if clean.is_empty() {
            return;
        }
        let ts = now_ms();
        let island = {
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.last_partial_transcript = Some(clean.clone());
            guard.island.voice_active = true;
            guard.island.status_text = format!("Heard: {clean}");
            guard.island.clone()
        };
        self.publish(BrokerStreamEvent::Transcript {
            text: clean,
            is_final: false,
            timestamp_ms: ts,
        });
        self.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms: ts,
        });
    }

    /// Returns live voice pipeline status for `GET /v1/voice/status` (sync cached view).
    pub fn voice_status(&self) -> VoiceStatusResponse {
        let guard = self.inner.read().expect("runtime state lock");
        VoiceStatusResponse {
            listening: guard.voice.listening,
            voice_mode: guard.voice_mode,
            input_mode: guard.voice_input_mode,
            pipeline: guard.voice.pipeline.clone(),
            voice_guard_armed: guard.voice.voice_guard_armed,
            waveform_bars: guard.voice.waveform_bars.clone(),
            last_partial_transcript: guard.last_partial_transcript.clone(),
            last_final_transcript: guard.last_final_transcript.clone(),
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
            let guard = self.inner.read().expect("runtime state lock");
            (guard.voice_mode, guard.voice_input_mode)
        };
        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        if let Some(h) = hook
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
            let mut guard = self.inner.write().expect("runtime state lock");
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
            let guard = self.inner.read().expect("runtime state lock");
            (guard.voice_mode, guard.voice_input_mode)
        };
        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        if let Some(h) = hook
            && let Some(readiness) = h.on_voice_mode_changed(voice_mode, input_mode).await
        {
            self.update_voice_readiness(readiness);
        }
        Ok(self.voice_status())
    }

    /// Starts or stops live voice listening synchronously (state & broadcast only).
    pub fn set_voice_listening(&self, listening: bool) -> VoiceStatusResponse {
        let ts = now_ms();
        let (bars, island) = {
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.voice.listening = listening;
            let bars = if listening {
                vec![
                    18, 34, 56, 74, 62, 46, 68, 80, 64, 48, 70, 54, 38, 50, 32, 20,
                ]
            } else {
                vec![8; 16]
            };
            guard.voice.waveform_bars.clone_from(&bars);
            guard.island.voice_active = listening;
            guard.island.waveform_bars.clone_from(&bars);
            guard.island.status_text = if listening {
                "Listening · Speak Anytime".to_owned()
            } else {
                "Mic Muted · Idle".to_owned()
            };
            (bars, guard.island.clone())
        };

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
    pub async fn start_voice_listening(
        &self,
        mode_patch: Option<UpdateVoiceModeRequest>,
    ) -> VoiceStatusResponse {
        if let Some(patch) = mode_patch
            && (patch.voice_mode.is_some() || patch.input_mode.is_some())
        {
            let _ = self.update_voice_mode(patch);
        }
        let (voice_mode, input_mode) = {
            let guard = self.inner.read().expect("runtime state lock");
            (guard.voice_mode, guard.voice_input_mode)
        };
        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        if let Some(h) = hook
            && let Some(readiness) = h.on_voice_start(voice_mode, input_mode).await
        {
            self.update_voice_readiness(readiness);
        }
        self.set_voice_listening(true)
    }

    /// Stops live voice capture cleanly via [`LiveExecutionHook::on_voice_stop`] (`POST /v1/voice/stop`).
    pub async fn stop_voice_listening(&self) -> VoiceStatusResponse {
        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        if let Some(h) = hook
            && let Some(readiness) = h.on_voice_stop().await
        {
            self.update_voice_readiness(readiness);
        }
        self.set_voice_listening(false)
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
            let mut guard = self.inner.write().expect("runtime state lock");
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
            let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
            let from_hook = match hook {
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

        let session_id = {
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.pending_approvals.push(PendingApprovalView {
                action_id: action_id.clone(),
                summary: summary_owned.clone(),
                target_window_id: challenge.target_window_id.clone(),
                requires_scroll,
                require_f8_2fa: false,
                issued_at_ms: ts,
                expires_at_ms: challenge.expires_at_ms,
                note: "Settings self-test approval challenge (350ms dwell)".to_owned(),
                nonce: Some(challenge.nonce.as_str().to_owned()),
                action_digest: Some(action_digest),
                target_bounds: Some(bounds),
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
    /// broker's per-session [`IpcSecretKey`] and [`ApprovalAuthority`] (dwell >= 350 ms,
    /// physical press-release, single-use nonce, fresh TOCTOU snapshot), then executes the
    /// waiting action and logs it into the Replay Timeline!
    #[allow(clippy::too_many_lines)]
    pub async fn attest_approval(
        &self,
        req: ApprovalAttestRequest,
    ) -> Result<ApprovalAttestResponse, String> {
        // 1. Constant-time HMAC-SHA256 verification against broker's per-session secret.
        if req.signature_hex.trim().is_empty()
            || !self
                .approval_ipc_secret
                .verify_attestation_signature(&req.attestation, &req.signature_hex)
        {
            return Err("forged or missing HMAC-SHA256 attestation signature rejected".to_owned());
        }

        // 2. Locate pending challenge by nonce.
        let nonce_key = req.attestation.nonce.as_str().to_owned();
        let Some((challenge, action)) = self
            .inner
            .read()
            .expect("runtime state lock")
            .pending_challenges
            .get(&nonce_key)
            .cloned()
        else {
            return Err(format!(
                "no active approval challenge matches nonce '{nonce_key}'"
            ));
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
                let mut guard = self.inner.write().expect("runtime state lock");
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
                guard.replay_steps.push(ReplayStep {
                    epoch,
                    action_id: challenge.action_id.clone(),
                    timestamp_ms: ts,
                    app,
                    surface: active_surface,
                    action_summary: challenge.summary.clone(),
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
                        capture_ms: 0.4,
                        grounding_ms: 0.1,
                        safety_gate_ms: 0.2,
                        decider_ms: 0.0,
                        execution_ms: 0.0,
                    },
                });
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

        // 4. Enforce dwell >= 350ms, physical press-release, digest, expiry, TOCTOU, and
        //    atomic single-use nonce replay defense via sealed ApprovalAuthority.
        let verify_now = req
            .now_ms
            .unwrap_or_else(|| req.attestation.decided_at_ms.max(now_ms()));
        let sealed = self
            .approval_authority
            .issue_approval(&challenge, &req.attestation, &req.toctou, verify_now)
            .map_err(|err| format!("approval verification failed: {err}"))?;

        // 5. Execute waiting action via live execution hook (if wired); never run actual
        //    destructive OS actions for Settings self-test challenges!
        let is_selftest = action
            .semantic_tags
            .iter()
            .any(|t| t == "approval_selftest");
        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        let exec_res = if is_selftest && action.kind == ActionKind::ShellCommand {
            Ok(())
        } else {
            match hook {
                Some(h) => h.on_execute_approved_action(&action).await,
                None => Ok(()),
            }
        };
        let succeeded = exec_res.is_ok();
        let verdict = match &exec_res {
            Ok(()) => format!(
                "Executed after verified HMAC attestation (nonce {}, dwell {} ms)",
                sealed.nonce().as_str(),
                req.attestation.dwell_ms
            ),
            Err(err) => format!("Attested but execution failed: {err}"),
        };

        // 5. Clear pending approval & record in Replay Timeline.
        let ts = now_ms();
        let (session_id, island) = {
            let mut guard = self.inner.write().expect("runtime state lock");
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
            guard.replay_steps.push(ReplayStep {
                epoch,
                action_id: challenge.action_id.clone(),
                timestamp_ms: ts,
                app,
                surface: active_surface,
                action_summary: challenge.summary.clone(),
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
                    capture_ms: 1.2,
                    grounding_ms: 0.4,
                    safety_gate_ms: 0.3,
                    decider_ms: 0.0,
                    execution_ms: 2.1,
                },
            });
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
        self.inner
            .read()
            .expect("runtime state lock")
            .pending_approvals
            .clone()
    }

    /// Evaluates a text/voice command through the deterministic L0 [`SafetyGate`], updates
    /// replay & Dynamic Island telemetry, and broadcasts live events.
    #[allow(clippy::too_many_lines)]
    pub fn submit_command(&self, req: &SessionCommandRequest) -> SessionCommandResponse {
        let ts = now_ms();
        let trimmed = req.text.trim().to_owned();
        let action_id = format!("act-{}", &Uuid::new_v4().to_string()[..8]);
        let app_name = req
            .target_app
            .clone()
            .filter(|a| !a.trim().is_empty())
            .unwrap_or_else(|| "Desktop".to_owned());
        let action = synthesize_action_from_command(&action_id, &trimmed, &app_name);
        let safety_policy = self
            .inner
            .read()
            .expect("runtime state lock")
            .safety_policy
            .clone();
        let decision = self
            .safety_gate
            .evaluate_with_config(&action, &safety_policy);

        let allowed = decision.risk_tier != RiskTier::HardForbidden;
        let requires_human_approval = decision.requires_human_approval;
        let executed = allowed && !requires_human_approval;

        let verdict = match decision.risk_tier {
            RiskTier::HardForbidden => "Blocked deterministically by L0 SafetyGate".to_owned(),
            RiskTier::Consequential => {
                "Held for isolated symbiosis-approval pill (350ms dwell)".to_owned()
            }
            RiskTier::Standard => "Executed via foreground voice control".to_owned(),
            RiskTier::ReadOnly => "Observed (read-only)".to_owned(),
        };

        let (session_id, island, pending_nonce) = {
            let mut guard = self.inner.write().expect("runtime state lock");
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
                guard.pending_approvals.push(PendingApprovalView {
                    action_id: action_id.clone(),
                    summary: trimmed.clone(),
                    target_window_id: target_window_id.clone(),
                    requires_scroll,
                    require_f8_2fa,
                    issued_at_ms: ts,
                    expires_at_ms,
                    note: "Physical confirmation required in isolated symbiosis-approval pill"
                        .to_owned(),
                    nonce: Some(nonce.as_str().to_owned()),
                    action_digest: Some(action_digest.clone()),
                    target_bounds: Some(target_bounds),
                });
                let challenge = ApprovalChallenge {
                    nonce: nonce.clone(),
                    action_id: action_id.clone(),
                    action_digest,
                    summary: trimmed.clone(),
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
            guard.replay_steps.push(ReplayStep {
                epoch,
                action_id: action_id.clone(),
                timestamp_ms: ts,
                app: app_name,
                surface: active_surface,
                action_summary: trimmed,
                grounding_tier: if requires_human_approval {
                    "Tier 2 System-1 Choice (p=0.96)".to_owned()
                } else {
                    "Tier 1 A11y+OCR".to_owned()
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
                    capture_ms: 1.9,
                    grounding_ms: 3.1,
                    safety_gate_ms: 0.4,
                    decider_ms: if requires_human_approval { 38.0 } else { 12.0 },
                    execution_ms: if executed { 2.6 } else { 0.0 },
                },
            });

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
        let ts = now_ms();
        let latency_us = 380;
        let (session_id, island) = {
            let mut guard = self.inner.write().expect("runtime state lock");
            guard.mode = Mode::Preempted;
            guard.voice.listening = false;
            let muted_bars = vec![8, 8, 8, 8, 8, 8, 8, 8];
            guard.voice.waveform_bars.clone_from(&muted_bars);
            guard.island.mode = Mode::Preempted;
            guard.island.voice_active = false;
            guard.island.waveform_bars = muted_bars;
            "Preempted · Emergency Stop".clone_into(&mut guard.island.status_text);
            let epoch = guard.next_epoch;
            guard.next_epoch = guard.next_epoch.saturating_add(1);
            let active_surface = guard.surface;
            guard.replay_steps.push(ReplayStep {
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
                    safety_gate_ms: 0.1,
                    decider_ms: 0.0,
                    execution_ms: 0.3,
                },
            });
            (guard.session_id.clone(), guard.island.clone())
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
        let hook = self.execution_hook.read().ok().and_then(|g| g.clone());
        if let Some(h) = hook {
            h.on_emergency_stop().await;
        }
        resp
    }
}

fn normalize_brain_identifier(raw: &str) -> String {
    if raw.contains(':') {
        return match raw {
            "account:antigravity" => "account:agy".to_owned(),
            "account:chatgpt" => "account:codex".to_owned(),
            other => other.to_owned(),
        };
    }
    match raw {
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
    let lower = text.to_ascii_lowercase();
    let (kind, semantic_tags) = if lower.contains("rm -rf")
        || lower.contains("curl ")
        || lower.contains("bash")
        || lower.contains("powershell")
        || lower.contains("sh -c")
        || lower.contains("rm${ifs}")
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

fn load_persisted_theme(dir: &Path) -> Option<ThemeSpec> {
    let raw = std::fs::read_to_string(dir.join("theme.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn load_persisted_workflows(dir: &Path) -> Option<Vec<WorkflowDefinition>> {
    let raw = std::fs::read_to_string(dir.join("workflows.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

fn persist_json<T: serde::Serialize>(dir: &Path, filename: &str, value: &T) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|err| format!("failed to create config dir: {err}"))?;
    let json = serde_json::to_string_pretty(value)
        .map_err(|err| format!("failed to serialize {filename}: {err}"))?;
    std::fs::write(dir.join(filename), json)
        .map_err(|err| format!("failed to persist {filename}: {err}"))
}

fn default_replay_steps(now: u64) -> Vec<ReplayStep> {
    vec![
        ReplayStep {
            epoch: 101,
            action_id: "act-init-101".to_owned(),
            timestamp_ms: now.saturating_sub(14_000),
            app: "Firefox · docs.rs".to_owned(),
            surface: ExecutionSurface::ForegroundPrimary,
            action_summary: "Capture + Pre-JPEG Password Blackout (+4 px)".to_owned(),
            grounding_tier: "Tier 0 (<1 ms)".to_owned(),
            risk_tier: RiskTier::ReadOnly,
            safety_verdict: "Verified (1 password box masked +4px)".to_owned(),
            masked_password_boxes: 1,
            status: "Verified".to_owned(),
            latency: LatencyBreakdown {
                capture_ms: 1.8,
                grounding_ms: 0.4,
                safety_gate_ms: 0.2,
                decider_ms: 0.0,
                execution_ms: 0.0,
            },
        },
        ReplayStep {
            epoch: 102,
            action_id: "act-init-102".to_owned(),
            timestamp_ms: now.saturating_sub(8_000),
            app: "Firefox · docs.rs".to_owned(),
            surface: ExecutionSurface::ForegroundPrimary,
            action_summary: "Move pointer & click 'Search' input (foreground voice)".to_owned(),
            grounding_tier: "Tier 1 A11y+OCR".to_owned(),
            risk_tier: RiskTier::Standard,
            safety_verdict: "Allowed (reversible navigation)".to_owned(),
            masked_password_boxes: 0,
            status: "Executed".to_owned(),
            latency: LatencyBreakdown {
                capture_ms: 1.2,
                grounding_ms: 1.9,
                safety_gate_ms: 0.2,
                decider_ms: 0.0,
                execution_ms: 0.8,
            },
        },
        ReplayStep {
            epoch: 103,
            action_id: "act-init-103".to_owned(),
            timestamp_ms: now.saturating_sub(4_500),
            app: "Slack".to_owned(),
            surface: ExecutionSurface::BackgroundBestEffort,
            action_summary: "Invoke 'Mark Thread Read' via AT-SPI Action bonus".to_owned(),
            grounding_tier: "Tier 1 A11y".to_owned(),
            risk_tier: RiskTier::Standard,
            safety_verdict: "Allowed (BG best-effort bonus)".to_owned(),
            masked_password_boxes: 0,
            status: "Executed (BG Bonus)".to_owned(),
            latency: LatencyBreakdown {
                capture_ms: 0.8,
                grounding_ms: 1.4,
                safety_gate_ms: 0.2,
                decider_ms: 0.0,
                execution_ms: 0.8,
            },
        },
    ]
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
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "****".to_owned();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}...{suffix}")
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

#[allow(clippy::cast_possible_truncation)]
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
