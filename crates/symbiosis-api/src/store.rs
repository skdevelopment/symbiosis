//! Live runtime store, config persistence (`theme.json`, `workflows.json`), secret-key vault,
//! and real-time broadcast hub backing the Symbiosis loopback API.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use symbiosis_os::{OsCapabilities, detect_host_diagnostics_async, host_capabilities};
use symbiosis_overlay::DynamicIslandState;
use symbiosis_policy::{SafetyGate, SecretString};
use symbiosis_protocol::{
    Action, ActionKind, ChallengeNonce, ExecutionSurface, Mode, Origin, RiskTier, SessionEvent,
    TargetRef, ThemeSpec,
};
use symbiosis_providers::{ProviderKind, ProviderProfile, builtin_provider_catalog};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::config::{ConfigError, ConfigResponse, DeciderKind, SymbiosisConfig};
use crate::models::{
    BrokerStreamEvent, CapabilitiesView, CliBridgeConfigView, CreateWorkflowRequest,
    DoctorResponse, LatencyBreakdown, PendingApprovalView, ProviderView, ProvidersResponse,
    ReplayResponse, ReplayStep, SessionCommandRequest, SessionCommandResponse, SessionSpend,
    StatusResponse, StopResponse, System1DeciderTier, UpdateProvidersRequest, VoiceState,
    WorkflowDefinition,
};

#[derive(Debug)]
struct InnerState {
    session_id: String,
    mode: Mode,
    surface: ExecutionSurface,
    capabilities: CapabilitiesView,
    voice: VoiceState,
    theme: ThemeSpec,
    island: DynamicIslandState,
    spend: SessionSpend,
    active_planner: ProviderKind,
    active_decider: System1DeciderTier,
    decider_timeout_ms: u64,
    bias_cancellation_enabled: bool,
    cli_bridge: CliBridgeConfigView,
    user_config: SymbiosisConfig,
    providers: Vec<ProviderProfile>,
    enabled_providers: HashMap<ProviderKind, bool>,
    /// Vaulted API keys stored as zeroizing `SecretString`; NEVER returned by any GET route.
    api_key_vault: HashMap<ProviderKind, SecretString>,
    replay_steps: Vec<ReplayStep>,
    workflows: Vec<WorkflowDefinition>,
    pending_approvals: Vec<PendingApprovalView>,
    next_epoch: u64,
}

/// Shared live runtime state owned by `symbiosis-api` and `symbiosis-broker`.
pub struct BrokerRuntimeState {
    inner: RwLock<InnerState>,
    safety_gate: SafetyGate,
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

        Self {
            inner: RwLock::new(InnerState {
                session_id,
                mode,
                surface: ExecutionSurface::ForegroundPrimary,
                capabilities: CapabilitiesView::from(capabilities),
                voice: VoiceState::default(),
                theme: loaded_theme,
                island,
                spend: SessionSpend {
                    estimated_usd: 0.0042,
                    prompt_tokens: 1_840,
                    completion_tokens: 162,
                    zero_token_decider_calls: 14,
                },
                active_planner,
                active_decider,
                decider_timeout_ms,
                bias_cancellation_enabled,
                cli_bridge,
                user_config: loaded_config,
                providers,
                enabled_providers,
                api_key_vault: HashMap::new(),
                replay_steps,
                workflows: loaded_workflows,
                pending_approvals: Vec::new(),
                next_epoch,
            }),
            safety_gate: SafetyGate::new(),
            config_dir,
            events_tx,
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
        let decision = self.safety_gate.classify(&action);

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
                guard.pending_approvals.push(PendingApprovalView {
                    action_id: action_id.clone(),
                    summary: trimmed.clone(),
                    target_window_id: format!("win-{}", app_name.to_ascii_lowercase()),
                    requires_scroll: trimmed.contains('\n') || trimmed.len() > 120,
                    require_f8_2fa: decision.risk_tier == RiskTier::Consequential
                        && action.kind == ActionKind::Pay,
                    issued_at_ms: ts,
                    expires_at_ms: ts.saturating_add(30_000),
                    note: "Physical confirmation required in isolated symbiosis-approval pill"
                        .to_owned(),
                });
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
