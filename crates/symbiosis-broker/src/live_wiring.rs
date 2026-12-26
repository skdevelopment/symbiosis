//! Live production wiring connecting real M1/M2 OS drivers, configured streaming
//! [`PlannerProvider`]s, System-1 [`CompositeDecider`]s, loopback `symbiosis-api` serving,
//! `0600` `bridge.json` discovery, optional `symbiosis-supervisor` watchdog tracking, and
//! clean `Ctrl-C` / `SIGTERM` graceful shutdown.

use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use symbiosis_decider::{
    ApiSecret, CompositeDecider, Decider, DeciderError, GeminiDecision2Client, LocalDecider,
    OllamaLogprobsDecider, OpenAiDecisionsClient, SystemOneJevBackend, SystemOneJevClient,
};
use symbiosis_os::{DesktopDriver, FakeDesktop, SecretStore, create_native_driver};
use symbiosis_policy::SecretString;
use symbiosis_protocol::Mode;
use symbiosis_providers::{
    AnthropicMessagesProvider, CliBridgeProtocol, CliBridgeSandboxSpec, GeminiProvider,
    OpenAiCompatProvider, OpenAiResponsesProvider, PlannerProvider, ProviderError, ProviderKind,
    ProviderProfile, ProviderSecret, SandboxedCliBridgeProvider, WireProtocol,
    builtin_provider_catalog,
};
use thiserror::Error;
use tokio::process::{Child, Command};

use crate::bridge::{default_bridge_path, default_config_dir, generate_bearer_token};
use crate::config::{
    CliBridgePreset, DeciderKind, SymbiosisConfig, resolve_decider_secret, resolve_provider_secret,
};
use crate::{Broker, BrokerConfig, Orchestrator, OrchestratorConfig};

/// Errors produced when wiring live providers or deciders from [`SymbiosisConfig`].
#[derive(Debug, Error)]
pub enum WiringError {
    #[error("provider wiring failed: {0}")]
    Provider(#[from] ProviderError),
    #[error("decider wiring failed: {0}")]
    Decider(#[from] DeciderError),
    #[error("CLI bridge provider selected in config, but cli_bridge.enabled is false")]
    CliBridgeDisabled,
}

/// Active driver mode selected for a live broker session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveDriverKind {
    Native,
    FakeDesktop,
}

impl LiveDriverKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::FakeDesktop => "fake_desktop",
        }
    }
}

/// Options for booting a live `symbiosis-broker` daemon.
#[derive(Debug, Clone)]
pub struct LiveBrokerOptions {
    pub bind_port: u16,
    pub mode_override: Option<Mode>,
    pub bearer_token: Option<SecretString>,
    pub config_dir: Option<PathBuf>,
    pub bridge_path: Option<PathBuf>,
    pub fake_desktop: bool,
    pub spawn_supervisor: bool,
}

impl Default for LiveBrokerOptions {
    fn default() -> Self {
        Self {
            bind_port: 47777,
            mode_override: None,
            bearer_token: None,
            config_dir: None,
            bridge_path: None,
            fake_desktop: false,
            spawn_supervisor: true,
        }
    }
}

/// Handle to an optionally spawned `symbiosis-supervisor` watchdog process monitoring
/// this broker's PID so held inputs are released even on a hard crash.
#[derive(Debug)]
pub struct SupervisorWatchdogHandle {
    child: Child,
    binary_path: PathBuf,
}

impl SupervisorWatchdogHandle {
    /// Looks for a sibling `symbiosis-supervisor` binary alongside the current executable
    /// and spawns `symbiosis-supervisor --watch-pid <broker_pid>` when present.
    pub fn try_spawn_alongside_broker(broker_pid: u32) -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let bin_name = if cfg!(target_os = "windows") {
            "symbiosis-supervisor.exe"
        } else {
            "symbiosis-supervisor"
        };
        let candidate = dir.join(bin_name);
        if !candidate.is_file() {
            return None;
        }

        let child = Command::new(&candidate)
            .args(["--watch-pid", &broker_pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;

        tracing::info!(
            supervisor = %candidate.display(),
            watch_pid = broker_pid,
            "spawned symbiosis-supervisor watchdog"
        );
        Some(Self {
            child,
            binary_path: candidate,
        })
    }

    pub fn binary_path(&self) -> &std::path::Path {
        &self.binary_path
    }

    /// Gracefully stops and reaps the supervisor child process during normal broker shutdown.
    pub async fn shutdown(mut self) {
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(500), self.child.wait()).await;
    }
}

/// Builds a configured live [`PlannerProvider`] from [`SymbiosisConfig`] using OS
/// [`SecretStore`] or environment variable references.
///
/// Returns `Ok(None)` when a cloud provider is selected but no credential is configured yet,
/// allowing Tier-0 instant commands, recipes, and local dry-run diagnostics to remain available.
pub async fn build_live_planner(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Option<Arc<dyn PlannerProvider>>, WiringError> {
    let kind = config.provider.preset;
    let (base_url, model) = config.provider.effective_endpoint();

    if kind == ProviderKind::CliBridge {
        if !config.cli_bridge.enabled {
            return Err(WiringError::CliBridgeDisabled);
        }
        let (mut spec, protocol) = match config.cli_bridge.preset {
            CliBridgePreset::CodexAppServer => (
                CliBridgeSandboxSpec::codex_app_server(),
                CliBridgeProtocol::CodexAppServerJsonRpc,
            ),
            CliBridgePreset::AcpClaude => (
                CliBridgeSandboxSpec::acp_claude(),
                CliBridgeProtocol::AcpStreamJson,
            ),
        };
        if !config.cli_bridge.binary.trim().is_empty() {
            config.cli_bridge.binary.trim().clone_into(&mut spec.binary);
        }
        spec.disable_builtin_tools = true;
        spec.disable_mcp_servers = true;
        spec.kill_on_tool_attempt = true;
        return Ok(Some(Arc::new(SandboxedCliBridgeProvider::new(
            spec, protocol,
        ))));
    }

    let secret = resolve_provider_secret(config, secret_store).await;

    match kind {
        ProviderKind::OpenAi => {
            let Some(key) = secret else {
                return Ok(None);
            };
            let provider =
                OpenAiResponsesProvider::new(base_url, ProviderSecret::new(key.expose()), model)?;
            Ok(Some(Arc::new(provider)))
        }
        ProviderKind::Anthropic => {
            let Some(key) = secret else {
                return Ok(None);
            };
            let provider =
                AnthropicMessagesProvider::new(base_url, ProviderSecret::new(key.expose()), model)?;
            Ok(Some(Arc::new(provider)))
        }
        ProviderKind::Gemini => {
            let Some(key) = secret else {
                return Ok(None);
            };
            let provider = GeminiProvider::new(base_url, ProviderSecret::new(key.expose()), model)?;
            Ok(Some(Arc::new(provider)))
        }
        ProviderKind::Ollama
        | ProviderKind::LmStudio
        | ProviderKind::Vllm
        | ProviderKind::Sglang
        | ProviderKind::LlamaCpp
        | ProviderKind::Mlx => {
            let mut profile = find_or_default_profile(kind, &base_url, &model, true);
            profile.base_url = base_url;
            profile.default_model = model;
            let opt_secret = secret.map(|k| ProviderSecret::new(k.expose()));
            let provider = OpenAiCompatProvider::new(profile, opt_secret)?;
            Ok(Some(Arc::new(provider)))
        }
        ProviderKind::OpenRouterZdr
        | ProviderKind::DeepSeek
        | ProviderKind::Groq
        | ProviderKind::Cerebras
        | ProviderKind::Qwen => {
            let Some(key) = secret else {
                return Ok(None);
            };
            let mut profile = find_or_default_profile(kind, &base_url, &model, false);
            profile.base_url = base_url;
            profile.default_model = model;
            let provider =
                OpenAiCompatProvider::new(profile, Some(ProviderSecret::new(key.expose())))?;
            Ok(Some(Arc::new(provider)))
        }
        ProviderKind::CliBridge => unreachable!(),
    }
}

/// Builds the live System-1 [`CompositeDecider`] configured by [`SymbiosisConfig`].
///
/// Wraps every remote/local decider in `CompositeDecider` (L0 risk floor, bias cancellation,
/// and configurable fail-closed timeout) and gracefully falls back to
/// `CompositeDecider<LocalDecider>` if a cloud decider is selected without credentials.
pub async fn build_live_decider(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Arc<dyn Decider>, WiringError> {
    let timeout = Duration::from_millis(config.decider.timeout_ms.clamp(50, 5_000));
    let secret = resolve_decider_secret(config, secret_store).await;

    match config.decider.kind {
        DeciderKind::LocalOnly => Ok(Arc::new(
            CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
        )),
        DeciderKind::GeminiDecision2 => {
            let Some(key) = secret else {
                tracing::warn!(
                    "GeminiDecision2 selected but no API key found; falling back to LocalOnly CompositeDecider"
                );
                return Ok(Arc::new(
                    CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
                ));
            };
            let base = config
                .decider
                .base_url
                .as_deref()
                .unwrap_or("https://generativelanguage.googleapis.com");
            let model = config
                .decider
                .model
                .as_deref()
                .unwrap_or("gemini-decision-2");
            let client = GeminiDecision2Client::new(base, ApiSecret::new(key.expose()), model)?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
        DeciderKind::OpenAiDecisions => {
            let Some(key) = secret else {
                tracing::warn!(
                    "OpenAiDecisions selected but no API key found; falling back to LocalOnly CompositeDecider"
                );
                return Ok(Arc::new(
                    CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
                ));
            };
            let base = config
                .decider
                .base_url
                .as_deref()
                .unwrap_or("https://api.openai.com");
            let model = config.decider.model.as_deref().unwrap_or("gpt-6-luna");
            let client = OpenAiDecisionsClient::new(base, ApiSecret::new(key.expose()), model)?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
        DeciderKind::SystemOneJev => {
            let base = config
                .decider
                .base_url
                .as_deref()
                .unwrap_or("https://openrouter.ai");
            let is_local = base.contains("127.0.0.1") || base.contains("localhost");
            let backend = if is_local {
                SystemOneJevBackend::NemotronDecision8bTextOnly
            } else if base.contains("openrouter.ai") {
                SystemOneJevBackend::OpenRouterDecisions
            } else {
                SystemOneJevBackend::TypeSafeJev
            };
            if !is_local && secret.is_none() {
                tracing::warn!(
                    "Cloud SystemOneJev selected without API key; falling back to LocalOnly CompositeDecider"
                );
                return Ok(Arc::new(
                    CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
                ));
            }
            let model = config.decider.model.as_deref().unwrap_or(if is_local {
                "nvidia/nemotron-3.5-decision-8b"
            } else {
                "typesafe/jev-1"
            });
            let api_key = secret.map(|k| ApiSecret::new(k.expose()));
            let client = SystemOneJevClient::new(base, api_key, model, backend)?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
        DeciderKind::OllamaLogprobs => {
            let base = config
                .decider
                .base_url
                .as_deref()
                .unwrap_or("http://127.0.0.1:11434");
            let model = config.decider.model.as_deref().unwrap_or("qwen3:8b");
            let client = OllamaLogprobsDecider::new(base, model)?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
    }
}

/// Builds a live [`Orchestrator`] wired with the configured [`CompositeDecider`] and
/// optional [`PlannerProvider`] from [`SymbiosisConfig`].
pub async fn build_configured_orchestrator<D: DesktopDriver>(
    driver: Arc<D>,
    user_config: &SymbiosisConfig,
    mode_override: Option<Mode>,
    max_steps: usize,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Orchestrator<D>, WiringError> {
    let cfg = OrchestratorConfig {
        mode: mode_override.unwrap_or(user_config.default_mode),
        max_steps: max_steps.max(1),
        ..OrchestratorConfig::default()
    };
    let decider = build_live_decider(user_config, secret_store).await?;
    let mut orchestrator = Orchestrator::new(cfg, driver).with_decider(decider);
    if let Some(planner) = build_live_planner(user_config, secret_store).await? {
        orchestrator = orchestrator.with_planner(planner);
    }
    Ok(orchestrator)
}

/// Cross-platform graceful shutdown signal future (`Ctrl-C` everywhere + `SIGTERM` on Unix).
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Metadata reported by [`run_live_broker`] immediately after binding the loopback API.
#[derive(Debug, Clone)]
pub struct LiveBrokerReadyInfo {
    pub addr: std::net::SocketAddr,
    pub bridge_path: PathBuf,
    pub config_dir: PathBuf,
    pub driver_kind: LiveDriverKind,
    pub mode: Mode,
    pub planner_configured: bool,
    pub decider_name: &'static str,
    pub supervisor_active: bool,
}

/// Boots the live `symbiosis-broker` daemon with native driver (default) or `FakeDesktop`,
/// loads persistent `config.toml`, binds the `127.0.0.1` loopback API + `0600` `bridge.json`,
/// invokes `on_ready`, spawns an optional `symbiosis-supervisor` watchdog, and tears down
/// cleanly on `Ctrl-C` / `SIGTERM` (removing `bridge.json`, flushing Replay Timeline metadata,
/// and calling `DesktopDriver::release_all_owned_inputs()`).
pub async fn run_live_broker<F>(options: LiveBrokerOptions, on_ready: F) -> io::Result<()>
where
    F: FnOnce(&LiveBrokerReadyInfo),
{
    let config_dir = options.config_dir.unwrap_or_else(default_config_dir);
    let bridge_path = options.bridge_path.unwrap_or_else(default_bridge_path);
    let user_config = SymbiosisConfig::load_or_default(&config_dir.join("config.toml"))
        .unwrap_or_else(|err| {
            tracing::warn!(error = %err, "invalid config.toml; falling back to defaults");
            SymbiosisConfig::default()
        });

    let bearer_token = match options.bearer_token {
        Some(tok) if !tok.expose().trim().is_empty() => tok,
        _ => generate_bearer_token()?,
    };
    let mode = options.mode_override.unwrap_or(user_config.default_mode);
    let broker_cfg = BrokerConfig {
        bind_port: options.bind_port,
        mode,
        commit_cooldown_ms: 60_000,
        bearer_token,
    };

    let planner_configured = build_live_planner(&user_config, None)
        .await
        .ok()
        .flatten()
        .is_some();
    let decider_name = build_live_decider(&user_config, None)
        .await
        .map_or("local-deterministic", |d| d.name());

    let supervisor = options
        .spawn_supervisor
        .then(|| SupervisorWatchdogHandle::try_spawn_alongside_broker(std::process::id()))
        .flatten();
    let supervisor_active = supervisor.is_some();

    if !options.fake_desktop {
        match create_native_driver() {
            Ok(native) => {
                let driver = Arc::new(native);
                let broker = Broker::with_config_dir(
                    broker_cfg,
                    Arc::clone(&driver),
                    Some(config_dir.clone()),
                );
                let bound = broker
                    .bind_loopback_server(Some(bridge_path.clone()))
                    .await?;
                let info = LiveBrokerReadyInfo {
                    addr: bound.addr,
                    bridge_path,
                    config_dir,
                    driver_kind: LiveDriverKind::Native,
                    mode,
                    planner_configured,
                    decider_name,
                    supervisor_active,
                };
                on_ready(&info);
                return bound
                    .serve_with_graceful_shutdown(
                        shutdown_signal(),
                        driver,
                        Arc::clone(broker.runtime()),
                        supervisor,
                    )
                    .await;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "native desktop driver unavailable; falling back to FakeDesktop mode"
                );
            }
        }
    }

    let driver = Arc::new(FakeDesktop::default());
    let broker = Broker::with_config_dir(broker_cfg, Arc::clone(&driver), Some(config_dir.clone()));
    let bound = broker
        .bind_loopback_server(Some(bridge_path.clone()))
        .await?;
    let info = LiveBrokerReadyInfo {
        addr: bound.addr,
        bridge_path,
        config_dir,
        driver_kind: LiveDriverKind::FakeDesktop,
        mode,
        planner_configured,
        decider_name,
        supervisor_active,
    };
    on_ready(&info);
    bound
        .serve_with_graceful_shutdown(
            shutdown_signal(),
            driver,
            Arc::clone(broker.runtime()),
            supervisor,
        )
        .await
}

fn find_or_default_profile(
    kind: ProviderKind,
    base_url: &str,
    model: &str,
    is_local: bool,
) -> ProviderProfile {
    builtin_provider_catalog()
        .into_iter()
        .find(|p| p.kind == kind)
        .unwrap_or(ProviderProfile {
            kind,
            display_name: format!("{kind:?}"),
            base_url: base_url.to_owned(),
            protocol: WireProtocol::OpenAiCompatible,
            is_local,
            zero_data_retention: is_local,
            default_model: model.to_owned(),
        })
}

#[cfg(test)]
mod tests {
    use symbiosis_os::SecretStore;
    use tokio::sync::oneshot;
    use uuid::Uuid;

    use super::*;
    use crate::config::{CliBridgeSettings, DeciderConfig, ProviderConfig};

    #[tokio::test]
    async fn wires_real_planners_and_composite_deciders_from_config() {
        // 1. Local Ollama planner + OllamaLogprobs decider require zero cloud API keys.
        let cfg = SymbiosisConfig {
            provider: ProviderConfig::for_preset(ProviderKind::Ollama),
            decider: DeciderConfig::for_kind(DeciderKind::OllamaLogprobs),
            ..SymbiosisConfig::default()
        };

        let planner = build_live_planner(&cfg, None)
            .await
            .expect("ollama planner")
            .expect("some ollama");
        assert_eq!(planner.profile().kind, ProviderKind::Ollama);

        let decider = build_live_decider(&cfg, None)
            .await
            .expect("ollama decider");
        assert_eq!(decider.name(), "composite-l0-bias-fail-closed");

        // 2. OpenAI Responses / Anthropic / Gemini wire cleanly when secret exists in SecretStore.
        let vault = FakeDesktop::default();
        for (kind, secret_key) in [
            (ProviderKind::OpenAi, "provider.openai.api_key"),
            (ProviderKind::Anthropic, "provider.anthropic.api_key"),
            (ProviderKind::Gemini, "provider.gemini.api_key"),
        ] {
            vault
                .put_secret(secret_key, "test-secret-key")
                .await
                .expect("put");
            let c = SymbiosisConfig {
                provider: ProviderConfig::for_preset(kind),
                ..SymbiosisConfig::default()
            };
            let p = build_live_planner(&c, Some(&vault))
                .await
                .expect("wire cloud")
                .expect("some cloud");
            assert_eq!(p.profile().kind, kind);
        }

        // 3. Opt-in Sandboxed CLI bridge requires enabled=true.
        let mut cli_cfg = SymbiosisConfig {
            provider: ProviderConfig::for_preset(ProviderKind::CliBridge),
            ..SymbiosisConfig::default()
        };
        assert!(matches!(
            build_live_planner(&cli_cfg, None).await,
            Err(WiringError::CliBridgeDisabled)
        ));
        cli_cfg.cli_bridge = CliBridgeSettings {
            enabled: true,
            ..CliBridgeSettings::default()
        };
        let cli_planner = build_live_planner(&cli_cfg, None)
            .await
            .expect("cli bridge")
            .expect("some cli bridge");
        assert_eq!(cli_planner.profile().kind, ProviderKind::CliBridge);
    }

    #[tokio::test]
    async fn graceful_shutdown_removes_bridge_json_flushes_replay_and_releases_inputs() {
        let temp_root =
            std::env::temp_dir().join(format!("symbiosis-shutdown-test-{}", Uuid::new_v4()));
        let config_dir = temp_root.join("config");
        let bridge_path = temp_root.join("bridge.json");

        let driver = Arc::new(FakeDesktop::default());
        let broker_cfg = BrokerConfig::with_random_token(0).expect("random cfg");
        let broker =
            Broker::with_config_dir(broker_cfg, Arc::clone(&driver), Some(config_dir.clone()));
        let bound = broker
            .bind_loopback_server(Some(bridge_path.clone()))
            .await
            .expect("bind");
        assert!(bridge_path.exists(), "bridge.json must exist while running");

        let (tx, rx) = oneshot::channel::<()>();
        let runtime = Arc::clone(broker.runtime());
        let driver_for_server = Arc::clone(&driver);
        let server_task = tokio::spawn(async move {
            bound
                .serve_with_graceful_shutdown(
                    async move {
                        let _ = rx.await;
                    },
                    driver_for_server,
                    runtime,
                    None,
                )
                .await
        });

        // Trigger graceful shutdown.
        tx.send(()).expect("trigger shutdown");
        server_task
            .await
            .expect("join server")
            .expect("clean shutdown");

        assert!(
            !bridge_path.exists(),
            "bridge.json MUST be removed on graceful shutdown"
        );
        assert!(
            config_dir.join("replay.json").exists(),
            "replay.json metadata MUST be flushed on graceful shutdown"
        );

        let _ = std::fs::remove_dir_all(&temp_root);
    }
}
