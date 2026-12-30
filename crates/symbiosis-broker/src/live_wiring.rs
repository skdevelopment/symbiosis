//! Live production wiring connecting real M1/M2 OS drivers, configured streaming
//! [`PlannerProvider`]s, System-1 [`CompositeDecider`]s, loopback `symbiosis-api` serving,
//! `0600` `bridge.json` discovery, optional `symbiosis-supervisor` watchdog tracking, and
//! clean `Ctrl-C` / `SIGTERM` graceful shutdown.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use symbiosis_api::{
    BrokerRuntimeState, GrounderBackendKind, GrounderTestRequest, GrounderTestResponse,
    LiveExecutionHook, MicTestResponse, SessionCommandRequest, SessionCommandResponse,
    TestMicRequest, VoiceDevicesResponse, VoiceInputMode, VoiceMode, VoiceReadinessSnapshot,
};
use symbiosis_decider::{
    ApiSecret, CompositeDecider, DEFAULT_GEMINI_LOGPROBS_MODEL, DEFAULT_OPENAI_LOGPROBS_MODEL,
    Decider, DeciderError, DeciderHttpConfig, GeminiDecision2Client, GeminiLogprobsDecider,
    LocalDecider, OllamaLogprobsDecider, OpenAiDecisionsClient, OpenAiLogprobsDecider,
    SystemOneJevBackend, SystemOneJevClient,
};
use symbiosis_os::{
    DesktopDriver, FakeDesktop, SecretStore, create_native_driver, create_native_secret_store,
    default_input_ledger_journal_path,
};
use symbiosis_policy::SecretString;
use symbiosis_protocol::{
    Action, ActionKind, ApprovalChallenge, ApprovalProfile, Mode, RiskTier, ToctouSnapshot,
};
use symbiosis_providers::{
    AnthropicMessagesProvider, AutoCascadeGrounder, ClaudeComputerUseGrounder, CliBridgeProtocol,
    CliBridgeSandboxSpec, DEFAULT_GEMINI_FAST_VISION_MODEL, DEFAULT_GROUNDER_TIMEOUT_MS,
    GeminiComputerUseGrounder, GeminiFastVisionClient, GeminiProvider, GuiGrounder,
    LEGACY_DEFAULT_GROUNDER_TIMEOUT_MS, LocalLlamaGrounder, MAX_GROUNDER_TIMEOUT_MS,
    OpenAiCompatProvider, OpenAiComputerUseGrounder, OpenAiResponsesProvider,
    OpenRouterGuiGrounder, PlannerProvider, ProviderError, ProviderKind, ProviderProfile,
    ProviderSecret, SandboxedCliBridgeProvider, WireProtocol, build_account_bridge_provider,
    builtin_provider_catalog, detect_provider_accounts, primary_available_account,
};
use thiserror::Error;
use tokio::process::{Child, Command};
use tokio::sync::Mutex as TokioMutex;

use crate::approval_manager::NativeApprovalManager;
use crate::bridge::{default_bridge_path, default_config_dir, generate_bearer_token};
use crate::config::{
    CliBridgePreset, DeciderKind, SymbiosisConfig, resolve_decider_secret_with_runtime,
    resolve_provider_secret_with_runtime,
};
use crate::engine::{ApprovalProvider, compute_toctou_pixel_diff_ratio};
use crate::instant::InstantMatcher;
use crate::live_tools::{
    DEFAULT_FAST_VISION_MAX_STEPS, DesktopToolExecutor, FastVisionLoopOutcome,
    ToolTranslationError, capture_desktop_observation, run_fast_gemini_vision_loop,
};
use crate::voice_bridge::LiveVoiceBridge;
use crate::{Broker, BrokerConfig, Orchestrator, OrchestratorConfig, TurnInput, TurnOutcome};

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
    pub safety_profile_override: Option<ApprovalProfile>,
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
            safety_profile_override: None,
            bearer_token: None,
            config_dir: None,
            bridge_path: None,
            fake_desktop: false,
            spawn_supervisor: true,
        }
    }
}

/// Handle to an optionally spawned `symbiosis-supervisor` watchdog process monitoring
/// this broker's PID (and an inherited Unix liveness pipe FD) so held inputs are released
/// even on a hard crash (`SIGKILL` / panic / unreaped zombie).
#[derive(Debug)]
pub struct SupervisorWatchdogHandle {
    child: Child,
    binary_path: PathBuf,
    journal_path: Option<PathBuf>,
    #[cfg(unix)]
    parent_pipe_write_fd: Option<std::os::unix::io::OwnedFd>,
}

impl SupervisorWatchdogHandle {
    /// Looks for a sibling `symbiosis-supervisor` binary alongside the current executable
    /// and spawns it wired to the shared `default_input_ledger_journal_path()` (and an inherited
    /// Unix `--parent-fd` liveness pipe).
    pub fn try_spawn_alongside_broker(broker_pid: u32) -> Option<Self> {
        let default_journal = default_input_ledger_journal_path();
        Self::try_spawn_with_journal(broker_pid, Some(&default_journal))
    }

    /// Spawns a sibling `symbiosis-supervisor` binary with `--watch-pid <broker_pid>`,
    /// optional `--journal <journal_path>`, and (on Unix) an inherited anonymous liveness pipe
    /// `--parent-fd <fd>` so held OS inputs are replayed/released instantaneously on crash.
    pub fn try_spawn_with_journal(broker_pid: u32, journal_path: Option<&Path>) -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let bin_name = if cfg!(target_os = "windows") {
            "symbiosis-supervisor.exe"
        } else {
            "symbiosis-supervisor"
        };
        let candidate = dir.join(bin_name);
        Self::try_spawn_binary_with_journal(&candidate, broker_pid, journal_path)
    }

    /// Spawns an explicit `symbiosis-supervisor` binary path wired with `--watch-pid`,
    /// `--journal`, and (on Unix) an inherited anonymous liveness pipe `--parent-fd`.
    pub fn try_spawn_binary_with_journal(
        candidate: &Path,
        broker_pid: u32,
        journal_path: Option<&Path>,
    ) -> Option<Self> {
        if !candidate.is_file() {
            return None;
        }

        let mut cmd = Command::new(candidate);
        cmd.args(["--watch-pid", &broker_pid.to_string()]);
        if let Some(jpath) = journal_path {
            cmd.arg("--journal").arg(jpath);
        }

        #[cfg(unix)]
        let (read_fd_guard, write_fd_guard, parent_fd_num) = create_unix_liveness_pipe(&mut cmd);

        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;

        // Parent closes the read end immediately so ONLY the supervisor holds it; keeping the
        // write end open inside `SupervisorWatchdogHandle` guarantees instant EOF on broker crash.
        #[cfg(unix)]
        drop(read_fd_guard);

        #[cfg(unix)]
        tracing::info!(
            supervisor = %candidate.display(),
            watch_pid = broker_pid,
            parent_fd = ?parent_fd_num,
            journal = ?journal_path,
            "spawned symbiosis-supervisor watchdog"
        );
        #[cfg(not(unix))]
        tracing::info!(
            supervisor = %candidate.display(),
            watch_pid = broker_pid,
            journal = ?journal_path,
            "spawned symbiosis-supervisor watchdog"
        );

        Some(Self {
            child,
            binary_path: candidate.to_path_buf(),
            journal_path: journal_path.map(Path::to_path_buf),
            #[cfg(unix)]
            parent_pipe_write_fd: write_fd_guard,
        })
    }

    pub fn binary_path(&self) -> &std::path::Path {
        &self.binary_path
    }

    pub fn journal_path(&self) -> Option<&std::path::Path> {
        self.journal_path.as_deref()
    }

    #[cfg(unix)]
    pub fn has_parent_liveness_pipe(&self) -> bool {
        self.parent_pipe_write_fd.is_some()
    }

    /// Gracefully stops and reaps the supervisor child process during normal broker shutdown
    /// before closing the parent liveness pipe.
    pub async fn shutdown(mut self) {
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(500), self.child.wait()).await;
        #[cfg(unix)]
        drop(self.parent_pipe_write_fd);
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn create_unix_liveness_pipe(
    cmd: &mut Command,
) -> (
    Option<std::os::unix::io::OwnedFd>,
    Option<std::os::unix::io::OwnedFd>,
    Option<i32>,
) {
    use std::os::unix::io::{FromRawFd, OwnedFd};

    let mut fds = [-1_i32; 2];
    // SAFETY: `fds` is a valid 2-element i32 array for `libc::pipe`.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return (None, None, None);
    }
    let read_raw = fds[0];
    let write_raw = fds[1];

    // SAFETY: `read_raw` and `write_raw` are freshly allocated pipe FDs from `libc::pipe`.
    unsafe {
        // Set FD_CLOEXEC on both ends immediately so unrelated threads cannot inherit either FD;
        // `pre_exec` clears FD_CLOEXEC solely on `read_raw` for the supervisor child.
        let _ = libc::fcntl(read_raw, libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(write_raw, libc::F_SETFD, libc::FD_CLOEXEC);
    }

    // SAFETY: Each raw FD is owned exclusively by its `OwnedFd` guard from this point forward.
    let read_guard = unsafe { OwnedFd::from_raw_fd(read_raw) };
    let write_guard = unsafe { OwnedFd::from_raw_fd(write_raw) };

    cmd.args(["--parent-fd", &read_raw.to_string()]);
    // SAFETY: `pre_exec` invokes only async-signal-safe `libc::fcntl` on `read_raw`.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(read_raw, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    (Some(read_guard), Some(write_guard), Some(read_raw))
}

/// Builds a configured live [`PlannerProvider`] from [`SymbiosisConfig`] using OS
/// [`SecretStore`], session memory vault, or environment variable references.
///
/// Returns `Ok(None)` when a cloud provider is selected but no credential is configured yet,
/// allowing Tier-0 instant commands, recipes, and local dry-run diagnostics to remain available.
pub async fn build_live_planner(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Option<Arc<dyn PlannerProvider>>, WiringError> {
    build_live_planner_with_runtime(config, None, secret_store).await
}

#[allow(clippy::too_many_lines)]
async fn build_live_planner_with_runtime(
    config: &SymbiosisConfig,
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Option<Arc<dyn PlannerProvider>>, WiringError> {
    let kind = config.provider.preset;
    let (base_url, model) = config.provider.effective_endpoint();

    if kind == ProviderKind::CliBridge {
        if !config.cli_bridge.enabled {
            return Err(WiringError::CliBridgeDisabled);
        }
        let (mut spec, protocol, fallback) = match config.cli_bridge.preset {
            CliBridgePreset::AgyAcp => (
                CliBridgeSandboxSpec::agy_acp(),
                CliBridgeProtocol::AgyAcp,
                None,
            ),
            CliBridgePreset::CodexAppServer => (
                CliBridgeSandboxSpec::codex_app_server(),
                CliBridgeProtocol::CodexAppServerJsonRpc,
                Some((
                    CliBridgeSandboxSpec::codex_exec(),
                    CliBridgeProtocol::CodexExecFallback,
                )),
            ),
            CliBridgePreset::CodexExec => (
                CliBridgeSandboxSpec::codex_exec(),
                CliBridgeProtocol::CodexExecFallback,
                None,
            ),
            CliBridgePreset::OpencodeAcp => (
                CliBridgeSandboxSpec::opencode_acp(),
                CliBridgeProtocol::AgyAcp,
                None,
            ),
            CliBridgePreset::GeminiAcp => (
                CliBridgeSandboxSpec::gemini_acp(),
                CliBridgeProtocol::AgyAcp,
                None,
            ),
            CliBridgePreset::AcpClaude => (
                CliBridgeSandboxSpec::acp_claude(),
                CliBridgeProtocol::AcpStreamJson,
                None,
            ),
        };
        if !config.cli_bridge.binary.trim().is_empty() {
            config.cli_bridge.binary.trim().clone_into(&mut spec.binary);
        }
        spec.disable_builtin_tools = true;
        spec.disable_mcp_servers = true;
        spec.kill_on_tool_attempt = true;
        let mut provider = SandboxedCliBridgeProvider::new(spec, protocol);
        if let Some((mut fb_spec, fb_proto)) = fallback {
            if !config.cli_bridge.binary.trim().is_empty() {
                config
                    .cli_bridge
                    .binary
                    .trim()
                    .clone_into(&mut fb_spec.binary);
            }
            provider = provider.with_single_turn_fallback(fb_spec, fb_proto);
        }
        return Ok(Some(Arc::new(provider)));
    }

    let secret = resolve_provider_secret_with_runtime(config, runtime, secret_store).await;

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
/// Uses production 1-token logprobs endpoints by default:
/// - Gemini: real Gemini 2.5 Flash-Lite (`POST /v1beta/models/gemini-2.5-flash-lite:generateContent`)
/// - `OpenAI` / `OpenRouter`: real `/v1/chat/completions` 1-token logprobs (`gpt-4.1-nano`)
/// - Local Ollama: `OllamaLogprobsDecider`
///
/// Specialized experimental `/v1beta/decisions` and `/v1/decisions` endpoints are strictly opt-in
/// when the caller configures an explicit non-default custom `base_url`.
pub async fn build_live_decider(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Arc<dyn Decider>, WiringError> {
    build_live_decider_with_runtime(config, None, secret_store).await
}

#[allow(clippy::too_many_lines)]
async fn build_live_decider_with_runtime(
    config: &SymbiosisConfig,
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Arc<dyn Decider>, WiringError> {
    let timeout = Duration::from_millis(config.decider.timeout_ms.clamp(50, 5_000));
    let http_cfg = DeciderHttpConfig {
        request_timeout: timeout.max(Duration::from_millis(1_500)),
        ..DeciderHttpConfig::default()
    };
    let secret = resolve_decider_secret_with_runtime(config, runtime, secret_store).await;
    let custom_base = config
        .decider
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match config.decider.kind {
        DeciderKind::LocalOnly => Ok(Arc::new(
            CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
        )),
        DeciderKind::GeminiDecision2 => {
            let Some(key) = secret else {
                tracing::warn!(
                    "Gemini System-1 decider selected without API key; falling back to LocalOnly CompositeDecider"
                );
                return Ok(Arc::new(
                    CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
                ));
            };
            let is_custom_gateway = custom_base.is_some_and(|u| {
                !u.trim_end_matches('/')
                    .eq_ignore_ascii_case("https://generativelanguage.googleapis.com")
                    && !u
                        .trim_end_matches('/')
                        .eq_ignore_ascii_case("https://generativelanguage.googleapis.com/v1beta")
            });
            if is_custom_gateway {
                let base = custom_base.unwrap_or("https://generativelanguage.googleapis.com");
                let model = config
                    .decider
                    .model
                    .as_deref()
                    .unwrap_or("gemini-decision-2");
                let client = GeminiDecision2Client::with_http_config(
                    base,
                    ApiSecret::new(key.expose()),
                    model,
                    &http_cfg,
                )?;
                return Ok(Arc::new(
                    CompositeDecider::new(client).with_timeout(timeout),
                ));
            }
            let base = custom_base.unwrap_or("https://generativelanguage.googleapis.com");
            let configured_model = config.decider.model.as_deref().unwrap_or("");
            let model = if configured_model.is_empty()
                || configured_model.eq_ignore_ascii_case("gemini-decision-2")
            {
                DEFAULT_GEMINI_LOGPROBS_MODEL
            } else {
                configured_model
            };
            let client = GeminiLogprobsDecider::with_http_config(
                base,
                ApiSecret::new(key.expose()),
                model,
                &http_cfg,
            )?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
        DeciderKind::OpenAiDecisions => {
            let Some(key) = secret else {
                tracing::warn!(
                    "OpenAI System-1 decider selected without API key; falling back to LocalOnly CompositeDecider"
                );
                return Ok(Arc::new(
                    CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
                ));
            };
            let is_custom_gateway = custom_base.is_some_and(|u| {
                !u.trim_end_matches('/')
                    .eq_ignore_ascii_case("https://api.openai.com")
                    && !u
                        .trim_end_matches('/')
                        .eq_ignore_ascii_case("https://api.openai.com/v1")
            });
            if is_custom_gateway {
                let base = custom_base.unwrap_or("https://api.openai.com");
                let model = config.decider.model.as_deref().unwrap_or("gpt-6-luna");
                let client = OpenAiDecisionsClient::with_http_config(
                    base,
                    ApiSecret::new(key.expose()),
                    model,
                    &http_cfg,
                )?;
                return Ok(Arc::new(
                    CompositeDecider::new(client).with_timeout(timeout),
                ));
            }
            let base = custom_base.unwrap_or("https://api.openai.com");
            let configured_model = config.decider.model.as_deref().unwrap_or("");
            let model = if configured_model.is_empty()
                || configured_model.eq_ignore_ascii_case("gpt-6-luna")
            {
                DEFAULT_OPENAI_LOGPROBS_MODEL
            } else {
                configured_model
            };
            let client = OpenAiLogprobsDecider::with_http_config(
                base,
                ApiSecret::new(key.expose()),
                model,
                &http_cfg,
            )?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
        DeciderKind::SystemOneJev => {
            let base = custom_base.unwrap_or("https://openrouter.ai/api");
            let is_local = base.contains("127.0.0.1") || base.contains("localhost");
            let is_default_openrouter = custom_base.is_none()
                || base
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case("https://openrouter.ai")
                || base
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case("https://openrouter.ai/api")
                || base
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case("https://openrouter.ai/api/v1");

            if is_default_openrouter {
                let Some(key) = secret else {
                    tracing::warn!(
                        "OpenRouter System-1 decider selected without API key; falling back to LocalOnly CompositeDecider"
                    );
                    return Ok(Arc::new(
                        CompositeDecider::new(LocalDecider::new()).with_timeout(timeout),
                    ));
                };
                let configured_model = config.decider.model.as_deref().unwrap_or("");
                let model = if configured_model.is_empty()
                    || configured_model.eq_ignore_ascii_case("typesafe/jev-1")
                {
                    "openai/gpt-4.1-nano"
                } else {
                    configured_model
                };
                let client = OpenAiLogprobsDecider::with_http_config(
                    "https://openrouter.ai/api",
                    ApiSecret::new(key.expose()),
                    model,
                    &http_cfg,
                )?;
                return Ok(Arc::new(
                    CompositeDecider::new(client).with_timeout(timeout),
                ));
            }

            let backend = if is_local {
                SystemOneJevBackend::NemotronDecision8bTextOnly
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
            let client =
                SystemOneJevClient::with_http_config(base, api_key, model, backend, &http_cfg)?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
        DeciderKind::OllamaLogprobs => {
            let base = custom_base.unwrap_or("http://127.0.0.1:11434");
            let model = config.decider.model.as_deref().unwrap_or("qwen3:8b");
            let client = OllamaLogprobsDecider::with_http_config(base, model, &http_cfg)?;
            Ok(Arc::new(
                CompositeDecider::new(client).with_timeout(timeout),
            ))
        }
    }
}

/// Zero-config provider resolver: tries the explicitly configured planner first, and if
/// no API key is configured yet, automatically detects and wires the first available
/// primary signed-in provider account (`agy` Antigravity or `codex` `ChatGPT`) so
/// `symbiosis up` works out of the box without requiring a pay-per-token API key.
pub async fn build_live_planner_with_auto_accounts(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Option<(Arc<dyn PlannerProvider>, String, String)>, WiringError> {
    build_live_planner_with_auto_accounts_and_runtime(config, None, secret_store).await
}

async fn build_live_planner_with_auto_accounts_and_runtime(
    config: &SymbiosisConfig,
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Option<(Arc<dyn PlannerProvider>, String, String)>, WiringError> {
    if let Some(planner) = build_live_planner_with_runtime(config, runtime, secret_store).await? {
        let brain = config.selected_brain.clone().unwrap_or_else(|| {
            if planner.profile().kind == ProviderKind::CliBridge {
                format!("account:{}", planner.profile().default_model)
            } else if planner.profile().is_local {
                format!("local:{:?}", planner.profile().kind).to_ascii_lowercase()
            } else {
                format!("byok:{:?}", planner.profile().kind).to_ascii_lowercase()
            }
        });
        let display = if brain == "gemini_live" {
            "Gemini Live (Fastest — Live Screen + Voice)".to_owned()
        } else {
            planner.profile().display_name.clone()
        };
        return Ok(Some((planner, brain, display)));
    }

    // Skydive default: when Gemini API key is configured and no explicit non-Gemini brain is
    // selected, default to Gemini Live (Fastest — Live Screen + Voice)!
    if config.selected_brain.is_none() || config.selected_brain.as_deref() == Some("gemini_live") {
        if let Some(gemini_key) = resolve_gemini_api_key_for_wiring(runtime, secret_store).await {
            let provider = GeminiProvider::new(
                "https://generativelanguage.googleapis.com",
                ProviderSecret::new(gemini_key),
                DEFAULT_GEMINI_FAST_VISION_MODEL,
            )?;
            return Ok(Some((
                Arc::new(provider),
                "gemini_live".to_owned(),
                "Gemini Live (Fastest — Live Screen + Voice)".to_owned(),
            )));
        }
    }

    // Zero-config fallback: auto-wire first available primary signed-in account (`agy` or `codex`).
    let detected = detect_provider_accounts();
    if let Some(primary) = primary_available_account(&detected)
        && let Ok(bridge) =
            build_account_bridge_provider(&primary.id, primary.binary_path.as_deref())
    {
        let label = format!("{} ({})", primary.display_name, primary.transport);
        let brain = format!("account:{}", primary.id);
        return Ok(Some((Arc::new(bridge), brain, label)));
    }

    Ok(None)
}

async fn resolve_gemini_api_key_for_wiring(
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Option<String> {
    resolve_named_secret_for_wiring(
        runtime,
        secret_store,
        &["provider.gemini.api_key", "voice.gemini_live.api_key"],
        "GEMINI_API_KEY",
    )
    .await
}

async fn resolve_named_secret_for_wiring(
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
    store_keys: &[&str],
    env_var: &str,
) -> Option<String> {
    for key in store_keys {
        if let Some(rt) = runtime
            && let Some(s) = rt.get_vaulted_secret(key)
        {
            let v = s.expose().trim().to_owned();
            if !v.is_empty() {
                return Some(v);
            }
        }
        if let Some(store) = secret_store
            && let Ok(v) = store.get_secret(key).await
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    std::env::var(env_var)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Resolves the effective cloud grounder timeout (ms), honoring `SYMBIOSIS_GROUNDER_TIMEOUT_MS`
/// when set and transparently upgrading the legacy v0.1 default (`2500 ms`) to
/// [`DEFAULT_GROUNDER_TIMEOUT_MS`] (`4500 ms`) so `gemini-3.5-flash` P95 latency never gets
/// clipped by an old saved `config.toml` value.
pub fn effective_cloud_grounder_timeout_ms(configured_ms: u64) -> u64 {
    if let Ok(raw) = std::env::var("SYMBIOSIS_GROUNDER_TIMEOUT_MS")
        && let Ok(parsed) = raw.trim().parse::<u64>()
    {
        return parsed.clamp(200, MAX_GROUNDER_TIMEOUT_MS);
    }
    let adjusted = if configured_ms == LEGACY_DEFAULT_GROUNDER_TIMEOUT_MS {
        DEFAULT_GROUNDER_TIMEOUT_MS
    } else {
        configured_ms
    };
    adjusted.clamp(200, MAX_GROUNDER_TIMEOUT_MS)
}

async fn build_cloud_grounder(
    kind: GrounderBackendKind,
    config: &SymbiosisConfig,
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Option<Arc<dyn GuiGrounder>> {
    let gcfg = &config.grounder;
    let timeout_ms = effective_cloud_grounder_timeout_ms(gcfg.timeout_ms);
    match kind {
        GrounderBackendKind::GeminiComputerUse => {
            let key = resolve_gemini_api_key_for_wiring(runtime, secret_store).await?;
            let client = Arc::new(
                GeminiComputerUseGrounder::new(
                    "https://generativelanguage.googleapis.com",
                    ProviderSecret::new(key),
                    gcfg.gemini_model.clone(),
                    timeout_ms,
                )
                .ok()?,
            );
            let warm_client = Arc::clone(&client);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = warm_client.warm_connection().await;
                });
            }
            Some(client)
        }
        GrounderBackendKind::OpenAiComputerUse => {
            let key = resolve_named_secret_for_wiring(
                runtime,
                secret_store,
                &["provider.openai.api_key"],
                "OPENAI_API_KEY",
            )
            .await?;
            let client = OpenAiComputerUseGrounder::new(
                "https://api.openai.com",
                ProviderSecret::new(key),
                gcfg.openai_model.clone(),
                timeout_ms,
            )
            .ok()?;
            Some(Arc::new(client))
        }
        GrounderBackendKind::ClaudeComputerUse => {
            let key = resolve_named_secret_for_wiring(
                runtime,
                secret_store,
                &["provider.anthropic.api_key"],
                "ANTHROPIC_API_KEY",
            )
            .await?;
            let client = ClaudeComputerUseGrounder::new(
                "https://api.anthropic.com",
                ProviderSecret::new(key),
                gcfg.claude_model.clone(),
                timeout_ms,
            )
            .ok()?;
            Some(Arc::new(client))
        }
        GrounderBackendKind::OpenRouterGui => {
            let key = resolve_named_secret_for_wiring(
                runtime,
                secret_store,
                &["provider.openrouter_zdr.api_key"],
                "OPENROUTER_API_KEY",
            )
            .await?;
            let client = OpenRouterGuiGrounder::new(
                "https://openrouter.ai/api",
                ProviderSecret::new(key),
                gcfg.openrouter_model.clone(),
                timeout_ms,
            )
            .ok()?;
            Some(Arc::new(client))
        }
        GrounderBackendKind::Auto | GrounderBackendKind::LocalLlama => None,
    }
}

/// Builds the configured pluggable [`GuiGrounder`] from `[grounder]` in [`SymbiosisConfig`].
pub async fn build_live_grounder(
    config: &SymbiosisConfig,
    secret_store: Option<&dyn SecretStore>,
) -> Option<Arc<dyn GuiGrounder>> {
    build_live_grounder_with_runtime(config, None, secret_store).await
}

async fn build_live_grounder_with_runtime(
    config: &SymbiosisConfig,
    runtime: Option<&BrokerRuntimeState>,
    secret_store: Option<&dyn SecretStore>,
) -> Option<Arc<dyn GuiGrounder>> {
    let gcfg = &config.grounder;
    let timeout_ms = effective_cloud_grounder_timeout_ms(gcfg.timeout_ms);
    match gcfg.backend {
        GrounderBackendKind::Auto => {
            let local = LocalLlamaGrounder::new(
                gcfg.local_url.clone(),
                gcfg.local_model.clone(),
                timeout_ms,
            )
            .ok()
            .map(Arc::new);

            let preferred = if gcfg.cloud_fallback.is_cloud() {
                gcfg.cloud_fallback
            } else {
                GrounderBackendKind::GeminiComputerUse
            };
            let mut cloud = build_cloud_grounder(preferred, config, runtime, secret_store).await;
            if cloud.is_none() {
                for fallback_kind in [
                    GrounderBackendKind::GeminiComputerUse,
                    GrounderBackendKind::OpenAiComputerUse,
                    GrounderBackendKind::ClaudeComputerUse,
                    GrounderBackendKind::OpenRouterGui,
                ] {
                    if fallback_kind == preferred {
                        continue;
                    }
                    if let Some(found) =
                        build_cloud_grounder(fallback_kind, config, runtime, secret_store).await
                    {
                        cloud = Some(found);
                        break;
                    }
                }
            }
            Some(Arc::new(AutoCascadeGrounder::new(local, cloud, timeout_ms)))
        }
        GrounderBackendKind::LocalLlama => {
            LocalLlamaGrounder::new(gcfg.local_url.clone(), gcfg.local_model.clone(), timeout_ms)
                .ok()
                .map(|g| Arc::new(g) as Arc<dyn GuiGrounder>)
        }
        cloud_kind => build_cloud_grounder(cloud_kind, config, runtime, secret_store).await,
    }
}

/// Builds a live [`Orchestrator`] wired with the configured [`CompositeDecider`] and
/// optional [`PlannerProvider`] from [`SymbiosisConfig`] (with zero-config account auto-wiring).
pub async fn build_configured_orchestrator<D: DesktopDriver>(
    driver: Arc<D>,
    user_config: &SymbiosisConfig,
    mode_override: Option<Mode>,
    max_steps: usize,
    secret_store: Option<&dyn SecretStore>,
) -> Result<Orchestrator<D>, WiringError> {
    build_configured_orchestrator_with_auto_accounts(
        driver,
        user_config,
        mode_override,
        max_steps,
        secret_store,
        true,
    )
    .await
}

/// Same as [`build_configured_orchestrator`], allowing callers (e.g. deterministic
/// `--fake-desktop` CLI runs) to control whether unconfigured runs auto-probe host CLI accounts.
pub async fn build_configured_orchestrator_with_auto_accounts<D: DesktopDriver>(
    driver: Arc<D>,
    user_config: &SymbiosisConfig,
    mode_override: Option<Mode>,
    max_steps: usize,
    secret_store: Option<&dyn SecretStore>,
    auto_detect_accounts: bool,
) -> Result<Orchestrator<D>, WiringError> {
    let cfg = OrchestratorConfig {
        mode: mode_override.unwrap_or(user_config.default_mode),
        safety_policy: user_config.safety.clone(),
        max_steps: max_steps.max(1),
        ..OrchestratorConfig::default()
    };
    let decider = build_live_decider(user_config, secret_store).await?;
    let mut orchestrator = Orchestrator::new(cfg, driver).with_decider(decider);
    let planner = if auto_detect_accounts {
        build_live_planner_with_auto_accounts(user_config, secret_store)
            .await?
            .map(|(p, _, _)| p)
    } else {
        build_live_planner(user_config, secret_store).await?
    };
    if let Some(planner) = planner {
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
    pub planner_name: Option<String>,
    pub decider_name: &'static str,
    pub supervisor_active: bool,
}

/// Live execution hook bridging `symbiosis-api` mutations (`/v1/accounts/select`,
/// `/v1/secrets`, `/v1/providers`, `/v1/session/command`, `/v1/voice/*`,
/// `/v1/approvals/attest`, `/v1/session/stop`) to the running broker's `DesktopDriver`,
/// optional OS `SecretStore`, `LiveVoiceBridge`, and persistent [`Orchestrator`].
pub struct BrokerLiveExecutionHook<D: DesktopDriver> {
    driver: Arc<D>,
    runtime: Arc<BrokerRuntimeState>,
    secret_store: Option<Arc<dyn SecretStore>>,
    orchestrator: TokioMutex<Orchestrator<D>>,
    tool_executor: Arc<DesktopToolExecutor<D>>,
    fast_vision_client: TokioMutex<Option<Arc<GeminiFastVisionClient>>>,
    voice_bridge: LiveVoiceBridge<D>,
    approval_manager: Option<Arc<NativeApprovalManager>>,
}

impl<D: DesktopDriver + 'static> BrokerLiveExecutionHook<D> {
    pub fn new(
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
        secret_store: Arc<dyn SecretStore>,
        planner: Option<Arc<dyn PlannerProvider>>,
        decider: Arc<dyn Decider>,
    ) -> Self {
        Self::with_optional_secret_store(driver, runtime, Some(secret_store), planner, decider)
    }

    pub fn with_optional_secret_store(
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
        secret_store: Option<Arc<dyn SecretStore>>,
        planner: Option<Arc<dyn PlannerProvider>>,
        decider: Arc<dyn Decider>,
    ) -> Self {
        Self::with_optional_services(driver, runtime, secret_store, planner, decider, None)
    }

    pub fn with_optional_services(
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
        secret_store: Option<Arc<dyn SecretStore>>,
        planner: Option<Arc<dyn PlannerProvider>>,
        decider: Arc<dyn Decider>,
        approval_manager: Option<Arc<NativeApprovalManager>>,
    ) -> Self {
        let cfg = OrchestratorConfig {
            mode: runtime.mode(),
            safety_policy: runtime.safety().safety,
            max_steps: DEFAULT_FAST_VISION_MAX_STEPS,
            ..OrchestratorConfig::default()
        };
        let mut orchestrator =
            Orchestrator::with_runtime(cfg, Arc::clone(&driver), Arc::clone(&runtime))
                .with_decider(decider);
        if let Some(p) = planner {
            let prewarm_p = Arc::clone(&p);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    prewarm_p.prewarm().await;
                });
            }
            orchestrator = orchestrator.with_planner(p);
        }
        if let Some(ref mgr) = approval_manager {
            orchestrator =
                orchestrator.with_approval_provider(Arc::clone(mgr) as Arc<dyn ApprovalProvider>);
        }
        let tool_executor = Arc::new(DesktopToolExecutor::new(
            Arc::clone(&driver),
            Arc::clone(&runtime),
        ));
        // Attach the configured pluggable GUI grounder asynchronously on startup so
        // `click_target` works immediately without blocking sync construction.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let init_exec = Arc::clone(&tool_executor);
            let init_runtime = Arc::clone(&runtime);
            let init_store = secret_store.clone();
            handle.spawn(async move {
                let cfg = init_runtime.config().config;
                let g = build_live_grounder_with_runtime(
                    &cfg,
                    Some(init_runtime.as_ref()),
                    init_store.as_deref(),
                )
                .await;
                init_exec.set_grounder(g);
            });
        }
        let voice_bridge = LiveVoiceBridge::with_services(
            Arc::clone(&driver),
            Arc::clone(&runtime),
            secret_store.clone(),
            Arc::clone(&tool_executor),
        );
        Self {
            driver,
            runtime,
            secret_store,
            orchestrator: TokioMutex::new(orchestrator),
            tool_executor,
            fast_vision_client: TokioMutex::new(None),
            voice_bridge,
            approval_manager,
        }
    }

    async fn resolve_fast_vision_client(&self) -> Option<Arc<GeminiFastVisionClient>> {
        {
            let guard = self.fast_vision_client.lock().await;
            if let Some(client) = guard.as_ref() {
                return Some(Arc::clone(client));
            }
        }
        let key = resolve_gemini_api_key_for_wiring(
            Some(self.runtime.as_ref()),
            self.secret_store.as_deref(),
        )
        .await?;
        let model = std::env::var("SYMBIOSIS_GEMINI_FAST_MODEL")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_GEMINI_FAST_VISION_MODEL.to_owned());
        let client = Arc::new(
            GeminiFastVisionClient::new(
                "https://generativelanguage.googleapis.com",
                ProviderSecret::new(key),
                model,
            )
            .ok()?,
        );
        let warm_client = Arc::clone(&client);
        tokio::spawn(async move {
            let _ = warm_client.warm_connection().await;
        });
        *self.fast_vision_client.lock().await = Some(Arc::clone(&client));
        Some(client)
    }

    fn is_gemini_fast_vision_selected(&self) -> bool {
        let brain = self.runtime.selected_brain();
        brain == "gemini_live" || brain == "byok:gemini"
    }

    #[allow(clippy::too_many_lines)]
    async fn run_fast_vision_command(
        &self,
        text: &str,
        label: &str,
    ) -> Option<SessionCommandResponse> {
        let client = self.resolve_fast_vision_client().await?;
        self.runtime
            .publish_voice_state("acting", Some(&format!("Running: \"{text}\"")));
        let outcome = run_fast_gemini_vision_loop(
            &client,
            &self.tool_executor,
            Arc::clone(&self.driver),
            Arc::clone(&self.runtime),
            text,
            DEFAULT_FAST_VISION_MAX_STEPS,
        )
        .await;

        let (
            action_id,
            risk_tier,
            allowed,
            requires_human_approval,
            executed,
            verdict,
            spoken_reply,
        ) = match outcome {
            FastVisionLoopOutcome::Completed {
                summary,
                steps_executed,
                step_latencies_ms,
            } => {
                let avg_ms = if step_latencies_ms.is_empty() {
                    0
                } else {
                    step_latencies_ms.iter().sum::<u64>() / (step_latencies_ms.len() as u64)
                };
                self.runtime.log_session(
                    "INFO",
                    "fast_vision.complete",
                    &format!("steps={steps_executed} avg_step_ms={avg_ms} summary=\"{summary}\""),
                );
                (
                    format!("{label}-fv-done"),
                    RiskTier::Standard,
                    true,
                    false,
                    true,
                    summary.clone(),
                    Some(summary),
                )
            }
            FastVisionLoopOutcome::AwaitingApproval {
                action_id, reason, ..
            } => (
                action_id,
                RiskTier::Consequential,
                true,
                true,
                false,
                reason,
                Some("I'm ready — click Allow on screen when you'd like me to proceed.".to_owned()),
            ),
            FastVisionLoopOutcome::Blocked { reason, .. } => (
                format!("{label}-fv-blocked"),
                RiskTier::HardForbidden,
                false,
                false,
                false,
                reason,
                Some("Blocked by safety.".to_owned()),
            ),
            FastVisionLoopOutcome::Preempted { reason, .. } => (
                format!("{label}-fv-preempted"),
                RiskTier::Standard,
                false,
                false,
                false,
                format!("Preempted: {reason}"),
                Some("Stopped.".to_owned()),
            ),
            FastVisionLoopOutcome::MaxStepsReached {
                max_steps,
                steps_executed,
            } => (
                format!("{label}-fv-max-steps"),
                RiskTier::Standard,
                true,
                false,
                steps_executed > 0,
                format!("Reached {max_steps}-step limit after {steps_executed} steps"),
                Some("Paused after reaching the step limit.".to_owned()),
            ),
            FastVisionLoopOutcome::Failed {
                reason,
                steps_executed,
            } => {
                if reason.starts_with("capture failed:") {
                    return None;
                }
                (
                    format!("{label}-fv-failed"),
                    RiskTier::Standard,
                    true,
                    false,
                    steps_executed > 0,
                    format!("Failed: {reason}"),
                    Some("I could not complete that command.".to_owned()),
                )
            }
        };

        if let Some(reply) = spoken_reply {
            self.voice_bridge.speak_reply_in_background(reply);
        }

        Some(SessionCommandResponse {
            action_id,
            risk_tier,
            allowed,
            requires_human_approval,
            executed,
            verdict,
            reasons: Vec::new(),
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn run_orchestrated_turn(
        &self,
        input: TurnInput,
        label: &str,
    ) -> Option<SessionCommandResponse> {
        let utterance_for_reply = input.utterance.clone();
        let is_voice_turn = input.is_voice;
        self.runtime.publish_voice_state(
            "acting",
            Some(&format!("Running: \"{utterance_for_reply}\"")),
        );

        let mut orch = self.orchestrator.lock().await;
        // Sync latest runtime mode & safety policy onto persistent orchestrator.
        orch.set_mode(self.runtime.mode());
        orch.set_safety_policy(self.runtime.safety().safety);
        let report = orch.run_turn(input).await;
        drop(orch);

        // If native capture is temporarily unavailable (e.g. monitor DPMS off / locked screen),
        // yield to BrokerRuntimeState::submit_command so L0 SafetyGate & pending approval queueing
        // still evaluate the command cleanly without stalling.
        if let TurnOutcome::Failed { ref reason } = report.outcome
            && reason.starts_with("capture failed:")
        {
            tracing::warn!(
                error = %reason,
                "live capture unavailable for orchestrated turn; falling back to local policy evaluation"
            );
            return None;
        }

        let action_id = report
            .replay
            .last()
            .map_or_else(|| format!("{label}-turn"), |r| r.action_id.clone());
        let (risk_tier, allowed, requires_human_approval, executed, verdict, spoken_reply) =
            match &report.outcome {
                TurnOutcome::Completed
                | TurnOutcome::InstantCompleted { .. }
                | TurnOutcome::RecipeReplayed { .. } => {
                    let reply = build_spoken_confirmation(&utterance_for_reply, &report.outcome);
                    (
                        RiskTier::Standard,
                        true,
                        false,
                        true,
                        format!("Executed {label} command via live Orchestrator"),
                        Some(reply),
                    )
                }
                TurnOutcome::AwaitingApproval { .. } => (
                    RiskTier::Consequential,
                    true,
                    true,
                    false,
                    "Held for isolated symbiosis-approval popup".to_owned(),
                    Some("Waiting for your approval.".to_owned()),
                ),
                TurnOutcome::Blocked { reason } => (
                    RiskTier::HardForbidden,
                    false,
                    false,
                    false,
                    reason.clone(),
                    Some("Blocked by safety.".to_owned()),
                ),
                TurnOutcome::Preempted { reason, .. } => (
                    RiskTier::Standard,
                    false,
                    false,
                    false,
                    format!("Preempted: {reason}"),
                    Some("Stopped.".to_owned()),
                ),
                TurnOutcome::Failed { reason } => (
                    RiskTier::Standard,
                    true,
                    false,
                    report.steps_executed > 0,
                    format!("Failed: {reason}"),
                    Some("I could not complete that command.".to_owned()),
                ),
                other => (
                    RiskTier::Standard,
                    true,
                    false,
                    report.steps_executed > 0,
                    format!("Turn settled: {other:?}"),
                    None,
                ),
            };

        // Speak a concise confirmation back to the user for typed commands (and for voice
        // commands when Gemini Live isn't already actively speaking the acknowledgement!).
        if let Some(reply) = spoken_reply {
            let gemini_already_speaking =
                is_voice_turn && self.voice_bridge.speaker().is_playback_active();
            if gemini_already_speaking {
                self.runtime.publish_assistant_transcript(&reply, true);
            } else {
                self.voice_bridge.speak_reply_in_background(reply);
            }
        } else if self.runtime.voice_status().listening {
            self.runtime
                .publish_voice_state("listening", Some("Listening — speak now"));
        } else {
            self.runtime.publish_voice_state("idle", None);
        }

        Some(SessionCommandResponse {
            action_id,
            risk_tier,
            allowed,
            requires_human_approval,
            executed,
            verdict,
            reasons: Vec::new(),
        })
    }
}

#[async_trait]
impl<D: DesktopDriver + 'static> LiveExecutionHook for BrokerLiveExecutionHook<D> {
    async fn on_provider_changed(&self, config: &SymbiosisConfig) {
        let store_ref = self.secret_store.as_deref();
        match build_live_planner_with_auto_accounts_and_runtime(
            config,
            Some(self.runtime.as_ref()),
            store_ref,
        )
        .await
        {
            Ok(Some((new_planner, brain, display))) => {
                let prewarm_p = Arc::clone(&new_planner);
                tokio::spawn(async move {
                    prewarm_p.prewarm().await;
                });
                self.orchestrator
                    .lock()
                    .await
                    .set_planner(Some(new_planner));
                self.runtime.set_active_brain_display(brain, display);
            }
            Ok(None) => {
                self.orchestrator.lock().await.set_planner(None);
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to hot-reload live planner after config/secret change");
            }
        }
        if let Ok(new_decider) =
            build_live_decider_with_runtime(config, Some(self.runtime.as_ref()), store_ref).await
        {
            self.orchestrator.lock().await.set_decider(new_decider);
        }
        // Invalidate cached Fast Vision client so newly saved Gemini keys take effect immediately.
        *self.fast_vision_client.lock().await = None;
        // Hot-reload dedicated GUI grounder so newly saved Gemini/OpenAI/Claude/OpenRouter keys
        // take effect immediately!
        let new_grounder =
            build_live_grounder_with_runtime(config, Some(self.runtime.as_ref()), store_ref).await;
        self.tool_executor.set_grounder(new_grounder);
        // Hot-reload active voice bridge & refresh STT readiness after provider/secret update!
        let snap = self
            .voice_bridge
            .set_mode(config.voice.mode, config.voice.input_mode)
            .await;
        self.runtime.update_voice_readiness(snap);
    }

    async fn on_grounder_changed(&self, config: &SymbiosisConfig) {
        let new_grounder = build_live_grounder_with_runtime(
            config,
            Some(self.runtime.as_ref()),
            self.secret_store.as_deref(),
        )
        .await;
        self.tool_executor.set_grounder(new_grounder);
        self.runtime.log_session(
            "INFO",
            "grounder.config",
            &format!(
                "backend={} local_url={} cloud_fallback={} timeout_ms={} effective_cloud_timeout_ms={}",
                config.grounder.backend.as_str(),
                config.grounder.local_url,
                config.grounder.cloud_fallback.as_str(),
                config.grounder.timeout_ms,
                effective_cloud_grounder_timeout_ms(config.grounder.timeout_ms),
            ),
        );
    }

    async fn on_test_grounder(&self, req: &GrounderTestRequest) -> Option<GrounderTestResponse> {
        let target = req
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("most prominent button or sidebar item")
            .to_owned();

        // Ensure grounder reflects the very latest config + secrets before running the self-test.
        let cfg = self.runtime.config().config;
        let fresh_grounder = build_live_grounder_with_runtime(
            &cfg,
            Some(self.runtime.as_ref()),
            self.secret_store.as_deref(),
        )
        .await;
        self.tool_executor.set_grounder(fresh_grounder);

        let obs = match capture_desktop_observation(self.driver.as_ref(), true).await {
            Ok(o) => o,
            Err(err) => {
                return Some(GrounderTestResponse {
                    ok: false,
                    backend: cfg.grounder.backend.as_str().to_owned(),
                    target,
                    x: None,
                    y: None,
                    normalized_x: None,
                    normalized_y: None,
                    latency_ms: 0.0,
                    message: format!("Capture unavailable for grounder test: {err}"),
                });
            }
        };

        match self
            .tool_executor
            .ground_target_on_observation(&target, &obs)
            .await
        {
            Ok(res) => Some(GrounderTestResponse {
                ok: true,
                backend: res.backend.clone(),
                target,
                x: Some(res.x),
                y: Some(res.y),
                normalized_x: Some(res.normalized_x),
                normalized_y: Some(res.normalized_y),
                latency_ms: res.latency_ms,
                message: format!(
                    "Grounded via {} to ({}, {}) [norm {}, {}] in {:.0} ms",
                    res.backend, res.x, res.y, res.normalized_x, res.normalized_y, res.latency_ms
                ),
            }),
            Err(
                ToolTranslationError::SecurityBlocked(reason)
                | ToolTranslationError::InvalidArgs(reason),
            ) => Some(GrounderTestResponse {
                ok: false,
                backend: cfg.grounder.backend.as_str().to_owned(),
                target,
                x: None,
                y: None,
                normalized_x: None,
                normalized_y: None,
                latency_ms: 0.0,
                message: reason,
            }),
        }
    }

    async fn on_capture_live_toctou(
        &self,
        challenge: &ApprovalChallenge,
    ) -> Option<ToctouSnapshot> {
        let fresh_frame = self.driver.capture_frame().await.ok()?;
        let fresh_controls = self.driver.focused_controls().await.unwrap_or_default();
        // Match the control nearest to challenge.target_bounds; if no control remains within
        // 8 px, look for a drifted control in the same window whose label appears in the
        // challenge summary so bounds shifts are caught deterministically even without pixel drift.
        let summary_lower = challenge.summary.to_ascii_lowercase();
        let current_bounds = fresh_controls
            .iter()
            .find(|c| {
                c.window_id == challenge.target_window_id
                    && c.bounds.max_edge_drift(challenge.target_bounds) <= 8
            })
            .or_else(|| {
                fresh_controls.iter().find(|c| {
                    c.window_id == challenge.target_window_id
                        && !c.label.trim().is_empty()
                        && summary_lower.contains(&c.label.trim().to_ascii_lowercase())
                })
            })
            .map_or(challenge.target_bounds, |c| c.bounds);
        let pixel_diff_ratio = compute_toctou_pixel_diff_ratio(&fresh_frame, challenge);
        Some(ToctouSnapshot {
            current_window_id: fresh_frame.active_window_id,
            current_bounds,
            pixel_diff_ratio,
            captured_at_ms: live_unix_now_ms(),
        })
    }

    async fn on_execute_approved_action(&self, action: &Action) -> Result<(), String> {
        if self.runtime.mode() == Mode::Preempted {
            return Err("broker is in Preempted mode; refusing approved action".to_owned());
        }
        {
            let mut orch = self.orchestrator.lock().await;
            orch.check_commit_guard(action, live_unix_now_ms())?;
        }
        match self.driver.execute(action).await {
            Ok(()) => Ok(()),
            Err(err)
                if matches!(
                    action.kind,
                    ActionKind::Send | ActionKind::Delete | ActionKind::Pay
                ) && action.target.as_ref().and_then(|t| t.bounds).is_some() =>
            {
                // Semantic consequential actions with grounded bounds map cleanly to a click on native drivers.
                let mut click_action = action.clone();
                click_action.kind = ActionKind::Click;
                self.driver
                    .execute(&click_action)
                    .await
                    .map_err(|fallback_err| format!("{err}; click fallback failed: {fallback_err}"))
            }
            Err(err) => Err(err.to_string()),
        }
    }

    async fn on_execute_command(
        &self,
        req: &SessionCommandRequest,
    ) -> Option<SessionCommandResponse> {
        // Use fast closed-loop Gemini 2.5 Flash vision-action engine for multi-step / non-Tier-0
        // commands whenever Skydive Gemini Live / Gemini is the active brain!
        let mut instant = InstantMatcher::new();
        let is_instant = instant
            .match_utterance(&req.text, "win-active", "Desktop")
            .is_some();
        if !is_instant && self.is_gemini_fast_vision_selected() {
            if let Some(resp) = self.run_fast_vision_command(&req.text, "text").await {
                return Some(resp);
            }
        }
        let mut input = TurnInput::text(&req.text);
        input.surface = req.surface;
        input.auto_resume_from_preempted = true;
        self.run_orchestrated_turn(input, "text").await
    }

    async fn on_execute_voice_command(&self, text: &str) -> Option<SessionCommandResponse> {
        let mut instant = InstantMatcher::new();
        let is_instant = instant
            .match_utterance(text, "win-active", "Desktop")
            .is_some();
        if !is_instant && self.is_gemini_fast_vision_selected() {
            if let Some(resp) = self.run_fast_vision_command(text, "voice").await {
                return Some(resp);
            }
        }
        let mut input = TurnInput::voice(text);
        input.auto_resume_from_preempted = true;
        self.run_orchestrated_turn(input, "voice").await
    }

    async fn on_voice_start(
        &self,
        voice_mode: VoiceMode,
        input_mode: VoiceInputMode,
    ) -> Option<VoiceReadinessSnapshot> {
        Some(self.voice_bridge.start(voice_mode, input_mode).await)
    }

    async fn on_voice_stop(&self) -> Option<VoiceReadinessSnapshot> {
        Some(self.voice_bridge.stop().await)
    }

    async fn on_voice_mode_changed(
        &self,
        voice_mode: VoiceMode,
        input_mode: VoiceInputMode,
    ) -> Option<VoiceReadinessSnapshot> {
        Some(self.voice_bridge.set_mode(voice_mode, input_mode).await)
    }

    async fn on_voice_status(
        &self,
        voice_mode: VoiceMode,
        input_mode: VoiceInputMode,
    ) -> Option<VoiceReadinessSnapshot> {
        Some(
            self.voice_bridge
                .probe_readiness(voice_mode, input_mode)
                .await,
        )
    }

    async fn on_voice_devices(&self) -> Option<VoiceDevicesResponse> {
        Some(self.voice_bridge.list_devices().await)
    }

    async fn on_voice_test_mic(&self, req: &TestMicRequest) -> Option<MicTestResponse> {
        Some(
            self.voice_bridge
                .test_mic(req.device.as_deref(), req.duration_ms)
                .await,
        )
    }

    async fn on_emergency_stop(&self) {
        self.voice_bridge.emergency_stop_audio().await;
        let _ = self.driver.release_all_owned_inputs().await;
    }

    async fn on_shutdown(&self) {
        let _ = self.voice_bridge.stop().await;
        if let Some(ref mgr) = self.approval_manager {
            mgr.shutdown().await;
        }
    }
}

fn build_spoken_confirmation(utterance: &str, outcome: &TurnOutcome) -> String {
    let trimmed = utterance.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let TurnOutcome::InstantCompleted { rule } = outcome {
        if rule == "tab.new_in_app" {
            return "Opened a new tab.".to_owned();
        }
        if rule == "tab.close_in_app" {
            return "Closed tab.".to_owned();
        }
        if rule == "window.new_in_app" {
            return "Opened a new window.".to_owned();
        }
        if rule == "open.app" || rule == "open.url" {
            let target = trimmed
                .strip_prefix("open ")
                .or_else(|| trimmed.strip_prefix("Open "))
                .or_else(|| trimmed.strip_prefix("launch "))
                .or_else(|| trimmed.strip_prefix("Launch "))
                .unwrap_or(trimmed)
                .trim();
            if !target.is_empty() {
                return format!("Opening {target}.");
            }
        }
        if rule == "window.focus" {
            let target = trimmed
                .strip_prefix("focus ")
                .or_else(|| trimmed.strip_prefix("Focus "))
                .or_else(|| trimmed.strip_prefix("switch to "))
                .or_else(|| trimmed.strip_prefix("Switch to "))
                .unwrap_or(trimmed)
                .trim();
            if !target.is_empty() {
                return format!("Switching to {target}.");
            }
        }
        if rule.starts_with("scroll.") {
            return "Scrolled.".to_owned();
        }
        if rule == "lifecycle.pause" {
            return "Paused.".to_owned();
        }
        if rule == "lifecycle.resume" {
            return "Resumed.".to_owned();
        }
    }
    if lower.starts_with("open ") || lower.starts_with("launch ") {
        let target = trimmed
            .split_once(' ')
            .map_or(trimmed, |(_, rest)| rest)
            .trim();
        if !target.is_empty() {
            return format!("Opening {target}.");
        }
    }
    "Done.".to_owned()
}

#[allow(clippy::cast_possible_truncation)]
fn live_unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Boots the live `symbiosis-broker` daemon with native driver (default) or `FakeDesktop`,
/// loads persistent `config.toml`, auto-wires the first available signed-in provider account
/// (`agy` or `codex`) when no BYOK API key is configured, binds the `127.0.0.1` loopback API +
/// `0600` `bridge.json`, invokes `on_ready`, spawns an optional `symbiosis-supervisor` watchdog,
/// and tears down cleanly on `Ctrl-C` / `SIGTERM` (removing `bridge.json`, flushing Replay
/// Timeline metadata, and calling `DesktopDriver::release_all_owned_inputs()`).
#[allow(clippy::too_many_lines)]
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
    let mode = options
        .safety_profile_override
        .map(ApprovalProfile::to_runtime_mode)
        .or(options.mode_override)
        .unwrap_or(user_config.default_mode);
    let broker_cfg = BrokerConfig {
        bind_port: options.bind_port,
        mode,
        commit_cooldown_ms: 60_000,
        bearer_token,
    };

    // Never substitute FakeDesktop as OS SecretStore in production: leave `None` so
    // `POST /v1/secrets` honestly reports `"session_memory_vault"` when keyring is unavailable.
    let secret_store: Option<Arc<dyn SecretStore>> = match create_native_secret_store() {
        Ok(native_store) => Some(Arc::new(native_store)),
        Err(err) => {
            tracing::warn!(
                error = %err,
                "OS SecretStore unavailable; using zeroizing session memory vault fallback"
            );
            None
        }
    };

    let resolved_planner =
        build_live_planner_with_auto_accounts(&user_config, secret_store.as_deref())
            .await
            .ok()
            .flatten();
    let planner_configured = resolved_planner.is_some();
    let (initial_planner, initial_brain, planner_name) = match resolved_planner {
        Some((p, brain, name)) => (Some(p), Some(brain), Some(name)),
        None => (None, None, None),
    };
    let live_decider = build_live_decider(&user_config, secret_store.as_deref())
        .await
        .unwrap_or_else(|_| Arc::new(CompositeDecider::new(LocalDecider::new())));
    let decider_name = live_decider.name();

    let journal_path = default_input_ledger_journal_path();
    let supervisor = options
        .spawn_supervisor
        .then(|| {
            SupervisorWatchdogHandle::try_spawn_with_journal(
                std::process::id(),
                Some(&journal_path),
            )
        })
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
                if let Some(store) = secret_store.clone() {
                    broker.runtime().set_secret_store(store);
                }
                if let Some(profile) = options.safety_profile_override {
                    let _ = broker
                        .runtime()
                        .update_safety(symbiosis_api::UpdateSafetyRequest {
                            mode: Some(profile),
                            ..symbiosis_api::UpdateSafetyRequest::default()
                        });
                }
                if let (Some(brain), Some(name)) = (initial_brain.clone(), planner_name.clone()) {
                    broker.runtime().set_active_brain_display(brain, name);
                }
                let approval_manager = match NativeApprovalManager::try_spawn_alongside_broker(
                    broker.approval_ipc_secret().clone(),
                )
                .await
                {
                    Ok(mgr) => Some(Arc::new(mgr)),
                    Err(reason) => {
                        tracing::info!(
                            reason = %reason,
                            "isolated symbiosis-approval process not spawned; consequential actions will queue cleanly in pending approvals"
                        );
                        None
                    }
                };
                broker.runtime().set_execution_hook(Arc::new(
                    BrokerLiveExecutionHook::with_optional_services(
                        Arc::clone(&driver),
                        Arc::clone(broker.runtime()),
                        secret_store.clone(),
                        initial_planner,
                        live_decider,
                        approval_manager,
                    ),
                ));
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
                    planner_name,
                    decider_name,
                    supervisor_active,
                };
                broker.runtime().log_session(
                    "INFO",
                    "broker.start",
                    &format!(
                        "addr={} driver={} mode={:?} planner=\"{}\" decider={}",
                        info.addr,
                        info.driver_kind.as_str(),
                        info.mode,
                        info.planner_name.as_deref().unwrap_or("none"),
                        info.decider_name
                    ),
                );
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
    if let Some(store) = secret_store.clone() {
        broker.runtime().set_secret_store(store);
    }
    if let Some(profile) = options.safety_profile_override {
        let _ = broker
            .runtime()
            .update_safety(symbiosis_api::UpdateSafetyRequest {
                mode: Some(profile),
                ..symbiosis_api::UpdateSafetyRequest::default()
            });
    }
    if let (Some(brain), Some(name)) = (initial_brain, planner_name.clone()) {
        broker.runtime().set_active_brain_display(brain, name);
    }
    let approval_manager = match NativeApprovalManager::try_spawn_alongside_broker(
        broker.approval_ipc_secret().clone(),
    )
    .await
    {
        Ok(mgr) => Some(Arc::new(mgr)),
        Err(reason) => {
            tracing::info!(
                reason = %reason,
                "isolated symbiosis-approval process not spawned; consequential actions will queue cleanly in pending approvals"
            );
            None
        }
    };
    broker
        .runtime()
        .set_execution_hook(Arc::new(BrokerLiveExecutionHook::with_optional_services(
            Arc::clone(&driver),
            Arc::clone(broker.runtime()),
            secret_store,
            initial_planner,
            live_decider,
            approval_manager,
        )));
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
        planner_name,
        decider_name,
        supervisor_active,
    };
    broker.runtime().log_session(
        "INFO",
        "broker.start",
        &format!(
            "addr={} driver={} mode={:?} planner=\"{}\" decider={}",
            info.addr,
            info.driver_kind.as_str(),
            info.mode,
            info.planner_name.as_deref().unwrap_or("none"),
            info.decider_name
        ),
    );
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn hands_free_auto_and_live_execution_hook_execute_attested_approval_on_driver() {
        use std::sync::Mutex as StdMutex;
        use symbiosis_os::{
            A11yDriver, CaptureDriver, CapturedFrame, InputDriver, OsCapabilities, OsError,
            PreemptionMonitor, PreemptionSignal,
        };
        use symbiosis_protocol::{ApprovalAttestation, ControlNode, Point};

        struct StableHashDesktop {
            inner: FakeDesktop,
            pixel_hash: StdMutex<String>,
        }

        impl StableHashDesktop {
            fn new(win: &str, app: &str, hash: &str) -> Self {
                Self {
                    inner: FakeDesktop::new(win, app),
                    pixel_hash: StdMutex::new(hash.to_owned()),
                }
            }

            fn set_pixel_hash(&self, hash: &str) {
                *self.pixel_hash.lock().expect("hash lock") = hash.to_owned();
            }
        }

        #[async_trait]
        impl CaptureDriver for StableHashDesktop {
            async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
                let mut f = self.inner.capture_frame().await?;
                f.signature.pixel_hash = self.pixel_hash.lock().expect("hash lock").clone();
                Ok(f)
            }
        }

        #[async_trait]
        impl A11yDriver for StableHashDesktop {
            async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
                self.inner.focused_controls().await
            }
        }

        #[async_trait]
        impl InputDriver for StableHashDesktop {
            async fn execute(&self, action: &Action) -> Result<(), OsError> {
                self.inner.execute(action).await
            }
            async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
                self.inner.move_cursor(point).await
            }
            async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
                self.inner.release_all_owned_inputs().await
            }
        }

        #[async_trait]
        impl PreemptionMonitor for StableHashDesktop {
            async fn poll_preemption(&self) -> Option<PreemptionSignal> {
                self.inner.poll_preemption().await
            }
        }

        impl DesktopDriver for StableHashDesktop {
            fn capabilities(&self) -> OsCapabilities {
                self.inner.capabilities()
            }
        }

        let driver = Arc::new(StableHashDesktop::new(
            "win-browser",
            "Firefox",
            "sha256-stable-frame-1",
        ));
        let broker_cfg = BrokerConfig {
            bind_port: 0,
            mode: ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
            ..BrokerConfig::default()
        };
        let broker = Broker::new(broker_cfg, Arc::clone(&driver));
        let decider: Arc<dyn Decider> = Arc::new(CompositeDecider::new(LocalDecider::new()));
        let secret_store: Arc<dyn SecretStore> = Arc::new(FakeDesktop::default());
        broker.runtime().set_secret_store(Arc::clone(&secret_store));
        broker
            .runtime()
            .set_execution_hook(Arc::new(BrokerLiveExecutionHook::new(
                Arc::clone(&driver),
                Arc::clone(broker.runtime()),
                secret_store,
                None,
                decider,
            )));

        // Switch to HandsFreeAuto via runtime safety update.
        let safety = broker
            .runtime()
            .update_safety(symbiosis_api::UpdateSafetyRequest {
                mode: Some(ApprovalProfile::HandsFreeAuto),
                confirm_send: Some(false),
                ..symbiosis_api::UpdateSafetyRequest::default()
            })
            .expect("enable hands_free_auto");
        assert_eq!(safety.safety.mode, ApprovalProfile::HandsFreeAuto);
        assert_eq!(safety.runtime_mode, Mode::Assist);

        // Create a real consequential pending approval matching the live frame.
        let frame = driver.capture_frame().await.expect("frame");
        let send_bounds = symbiosis_protocol::Rect {
            x: 100,
            y: 120,
            width: 80,
            height: 32,
        };
        let real_action = Action {
            id: "act-live-send-1".to_owned(),
            kind: ActionKind::Send,
            target: Some(symbiosis_protocol::TargetRef {
                window_id: frame.active_window_id.clone(),
                app_name: frame.active_app_name.clone(),
                domain: None,
                control_id: Some("btn-send".to_owned()),
                label: Some("Send".to_owned()),
                bounds: Some(send_bounds),
                is_password_field: false,
            }),
            payload: Some("Approved live send".to_owned()),
            origin: symbiosis_protocol::Origin::Model,
            semantic_tags: vec!["send".to_owned()],
        };
        let issued_at = live_unix_now_ms();
        let challenge = ApprovalChallenge {
            nonce: symbiosis_protocol::ChallengeNonce::generate(),
            action_id: real_action.id.clone(),
            action_digest: symbiosis_policy::CommitGuard::fingerprint(&real_action),
            summary: "Send approved message".to_owned(),
            requires_scroll: false,
            require_f8_2fa: false,
            target_window_id: frame.active_window_id.clone(),
            target_bounds: send_bounds,
            frame_signature: frame.signature.clone(),
            issued_at_ms: issued_at,
            expires_at_ms: issued_at + 60_000,
        };
        broker
            .runtime()
            .register_pending_approval(challenge.clone(), real_action.clone());

        // Enforce genuine server-side >= 350 ms wall-clock dwell!
        tokio::time::sleep(Duration::from_millis(365)).await;
        let decided_at = live_unix_now_ms();

        let att = ApprovalAttestation {
            nonce: challenge.nonce.clone(),
            action_digest: challenge.action_digest.clone(),
            approved: true,
            dwell_ms: decided_at.saturating_sub(issued_at),
            scrolled_to_end: true,
            physical_press_release: true,
            f8_2fa_verified: false,
            timed_out: false,
            decided_at_ms: decided_at,
        };
        let sig = broker
            .runtime()
            .approval_ipc_secret()
            .sign_attestation(&att);

        let res = broker
            .runtime()
            .attest_approval(symbiosis_api::ApprovalAttestRequest {
                attestation: att,
                signature_hex: sig,
                toctou: None,
                now_ms: None,
            })
            .await
            .expect("attested approval executes");
        assert!(res.approved);
        assert!(res.executed);
        assert_eq!(
            driver.inner.executed_actions().len(),
            1,
            "attested approval MUST execute on live DesktopDriver"
        );

        // Same-window screen swap (pixel_hash mutated) MUST fail live TOCTOU even with valid HMAC!
        let issued_at2 = live_unix_now_ms();
        let mut action2 = real_action;
        action2.id = "act-live-send-2".to_owned();
        action2.payload = Some("Second send".to_owned());
        let challenge2 = ApprovalChallenge {
            nonce: symbiosis_protocol::ChallengeNonce::generate(),
            action_id: action2.id.clone(),
            action_digest: symbiosis_policy::CommitGuard::fingerprint(&action2),
            summary: "Send second message".to_owned(),
            requires_scroll: false,
            require_f8_2fa: false,
            target_window_id: frame.active_window_id.clone(),
            target_bounds: send_bounds,
            frame_signature: frame.signature,
            issued_at_ms: issued_at2,
            expires_at_ms: issued_at2 + 60_000,
        };
        broker
            .runtime()
            .register_pending_approval(challenge2.clone(), action2);
        // Attacker swaps content within the SAME window during approval dwell!
        driver.set_pixel_hash("sha256-swapped-malicious-frame");
        tokio::time::sleep(Duration::from_millis(365)).await;
        let decided_at2 = live_unix_now_ms();
        let att2 = ApprovalAttestation {
            nonce: challenge2.nonce.clone(),
            action_digest: challenge2.action_digest.clone(),
            approved: true,
            dwell_ms: decided_at2.saturating_sub(issued_at2),
            scrolled_to_end: true,
            physical_press_release: true,
            f8_2fa_verified: false,
            timed_out: false,
            decided_at_ms: decided_at2,
        };
        let sig2 = broker
            .runtime()
            .approval_ipc_secret()
            .sign_attestation(&att2);
        let toctou_err = broker
            .runtime()
            .attest_approval(symbiosis_api::ApprovalAttestRequest {
                attestation: att2,
                signature_hex: sig2,
                toctou: None,
                now_ms: None,
            })
            .await
            .expect_err("same-window pixel swap MUST fail live TOCTOU");
        assert!(toctou_err.contains("TOCTOU"));
        assert_eq!(driver.inner.executed_actions().len(), 1);
    }
}
