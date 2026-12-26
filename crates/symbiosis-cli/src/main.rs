use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use symbiosis_api::{
    McpAgentKind, McpConnectRequest, apply_mcp_config_merge, generate_mcp_connect_response,
    probe_ollama_loopback,
};
use symbiosis_audio::{
    AudioDeviceConfig, BargeInDecision, BargeInFilter, TripleClapDetector, VoiceGuard,
};
use symbiosis_broker::{
    DeciderConfig, DeciderKind, LATENCY_LEDGER_STAGE_COUNT, LiveBrokerOptions, ProviderConfig,
    SymbiosisConfig, TurnInput, TurnReport, build_configured_orchestrator_with_auto_accounts,
    default_config_path, parse_provider_preset, run_live_broker,
};
use symbiosis_decider::{CompositeDecider, Decider, DecisionQuery, LocalDecider};
use symbiosis_mcp::McpServer;
use symbiosis_os::{
    DesktopDriver, FakeDesktop, SecretStore, create_native_driver, create_native_secret_store,
    detect_host_diagnostics_async, host_capabilities,
};
use symbiosis_policy::{CommitGuard, SafetyGate, ScopeGuard, SecretString};
use symbiosis_protocol::{
    Action, ActionKind, ApprovalProfile, ControlNode, ControlRole, MIN_APPROVAL_DWELL_MS, Mode,
    OBSERVE_TOKEN_TTL_MS, Origin, PROTOCOL_VERSION, Rect, RiskTier, TargetRef,
};
use symbiosis_providers::{
    builtin_provider_catalog, detect_provider_accounts, primary_available_account,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliMode {
    #[value(name = "hands-free-auto", alias = "hands_free_auto")]
    HandsFreeAuto,
    #[value(name = "confirm-risky", alias = "confirm_risky")]
    ConfirmRisky,
    #[value(name = "guide")]
    Guide,
    #[value(name = "dry-run", alias = "dry_run")]
    DryRun,
    #[value(name = "observe")]
    Observe,
    #[value(name = "assist")]
    Assist,
}

impl CliMode {
    const fn to_protocol_mode(self) -> Mode {
        match self {
            Self::ConfirmRisky => Mode::ConfirmRisky,
            Self::HandsFreeAuto | Self::Guide | Self::Assist => Mode::Assist,
            Self::DryRun | Self::Observe => Mode::Observe,
        }
    }

    const fn to_approval_profile(self) -> ApprovalProfile {
        match self {
            Self::HandsFreeAuto => ApprovalProfile::HandsFreeAuto,
            Self::ConfirmRisky => ApprovalProfile::ConfirmRisky,
            Self::Guide | Self::Assist => ApprovalProfile::Guide,
            Self::DryRun | Self::Observe => ApprovalProfile::DryRun,
        }
    }

    const fn is_dry_run(self) -> bool {
        matches!(self, Self::DryRun)
    }

    const fn is_guide(self) -> bool {
        matches!(self, Self::Guide | Self::Assist)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliConnectAgent {
    #[value(name = "claude-code")]
    ClaudeCode,
    #[value(name = "codex")]
    Codex,
    #[value(name = "cursor")]
    Cursor,
    #[value(name = "opencode")]
    OpenCode,
    #[value(name = "antigravity")]
    Antigravity,
}

impl From<CliConnectAgent> for McpAgentKind {
    fn from(value: CliConnectAgent) -> Self {
        match value {
            CliConnectAgent::ClaudeCode => Self::ClaudeCode,
            CliConnectAgent::Codex => Self::Codex,
            CliConnectAgent::Cursor => Self::Cursor,
            CliConnectAgent::OpenCode => Self::OpenCode,
            CliConnectAgent::Antigravity => Self::Antigravity,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "symbiosis",
    version,
    about = "Symbiosis — cross-platform, security-hardened voice-and-screen desktop agent"
)]
struct Cli {
    /// Emit structured JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Launch live symbiosis-broker + 127.0.0.1 loopback API + 0600 bridge.json discovery.
    Up {
        /// Loopback port on 127.0.0.1 (pass 0 for an ephemeral port).
        #[arg(long, default_value_t = 47777)]
        port: u16,
        /// Optional explicit Bearer token (generates a fresh 256-bit random token if omitted).
        #[arg(long, env = "SYMBIOSIS_API_TOKEN")]
        token: Option<String>,
        /// Directory for persisting `config.toml`, `theme.json`, `workflows.json`, and `replay.json`.
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Path to write the `0600` `bridge.json` discovery file.
        #[arg(long)]
        bridge_file: Option<PathBuf>,
        /// Run in deterministic `FakeDesktop` dry/demo mode without touching host OS input.
        #[arg(long)]
        fake_desktop: bool,
        /// Initial operating autonomy mode (`hands-free-auto`, `confirm-risky`, `guide`, `dry-run`, `observe`, `assist`).
        #[arg(long, value_enum)]
        mode: Option<CliMode>,
        /// Disable automatic spawning of sibling `symbiosis-supervisor` watchdog process.
        #[arg(long)]
        no_supervisor: bool,
    },
    /// List detected signed-in provider accounts (`agy`, `codex`, `opencode`, `gemini`, `claude`) and active brain.
    Accounts {
        /// Optional explicit path to `config.toml`.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Run a single voice/text command through the live Symbiosis Orchestrator.
    Run {
        /// Natural-language desktop command (e.g. "scroll down", "open docs.rs").
        command: String,
        /// Execution mode (`confirm-risky`, `guide`, `dry-run`, `observe`, `assist`).
        #[arg(long, value_enum)]
        mode: Option<CliMode>,
        /// Evaluate all guards and grounding without sending OS input.
        #[arg(long)]
        dry_run: bool,
        /// Execute standard actions and gate consequential actions behind isolated approval (default).
        #[arg(long)]
        confirm_risky: bool,
        /// Guide mode (`Mode::Assist`): highlight targets on HUD without executing input.
        #[arg(long)]
        guide: bool,
        /// Observe-only mode (`Mode::Observe`).
        #[arg(long)]
        observe: bool,
        /// Run against an in-memory `FakeDesktop` session for dry/demo or headless runs.
        #[arg(long)]
        fake_desktop: bool,
        /// Optional active application hint for `FakeDesktop` mode.
        #[arg(long)]
        app: Option<String>,
        /// Maximum orchestrator steps for this command.
        #[arg(long, default_value_t = 8)]
        max_steps: usize,
        /// Optional explicit path to `config.toml`.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Manage persistent `config.toml` safely (never stores raw API keys).
    Config {
        /// Optional explicit path to `config.toml` (defaults to platform user config directory).
        #[arg(long, global = true)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: ConfigSubcommand,
    },
    /// Generate or safely BOM-preservingly merge MCP stdio config for coding agents.
    Connect {
        /// Coding agent to configure (`claude-code`, `codex`, `cursor`, `opencode`, `antigravity`).
        #[arg(value_enum)]
        agent: CliConnectAgent,
        /// Print the JSON MCP config snippet to stdout without modifying any file.
        #[arg(long)]
        print_only: bool,
        /// Override the target JSON config file path when merging.
        #[arg(long)]
        target: Option<PathBuf>,
        /// Override the `symbiosis` executable path written into the MCP config.
        #[arg(long)]
        binary: Option<String>,
        /// Include `--fake-desktop` in the generated MCP server arguments.
        #[arg(long)]
        fake_desktop: bool,
    },
    /// Self-proving host diagnostics across OS, display/Portal/AT-SPI/UIA/AX, `SecretStore`, config, Ollama, audio, deciders, and security.
    Doctor {
        /// Optional explicit path to `config.toml` to validate.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Show current Symbiosis runtime defaults and security posture.
    Status,
    /// Start the stdio JSON-RPC 2.0 MCP server wired to the live Orchestrator / `DesktopDriver`.
    Mcp {
        /// Use `FakeDesktop` instead of the host native `DesktopDriver`.
        #[arg(long)]
        fake_desktop: bool,
    },
    /// Start the loopback symbiosis-broker HTTP/WS API on 127.0.0.1 (legacy alias of `up`).
    Serve {
        /// Loopback port on 127.0.0.1 (pass 0 for an ephemeral port).
        #[arg(long, default_value_t = 47777)]
        port: u16,
        /// Optional explicit Bearer token (generates a fresh 256-bit random token if omitted).
        #[arg(long, env = "SYMBIOSIS_API_TOKEN")]
        token: Option<String>,
        /// Run in deterministic `FakeDesktop` dry/demo mode without touching host OS input.
        #[arg(long)]
        fake_desktop: bool,
    },
    /// Print version and wire protocol metadata.
    Version,
}

#[derive(Debug, Subcommand)]
enum ConfigSubcommand {
    /// Initialize a default `0600` `config.toml` (refuses to overwrite unless `--force`).
    Init {
        /// Overwrite an existing `config.toml` with defaults.
        #[arg(long)]
        force: bool,
    },
    /// Display the current redacted `config.toml`.
    Show,
    /// Set the active Planner provider preset (never accepts raw API keys).
    #[command(name = "set-provider")]
    SetProvider {
        /// Provider preset (e.g. `openai`, `anthropic`, `gemini`, `openrouter`, `ollama`, `cli-bridge`).
        preset: String,
        /// Optional custom base URL (must not contain embedded credentials).
        #[arg(long)]
        base_url: Option<String>,
        /// Optional model override.
        #[arg(long)]
        model: Option<String>,
        /// Environment variable NAME holding the API key (e.g. `OPENAI_API_KEY`).
        #[arg(long)]
        api_key_env: Option<String>,
        /// OS `SecretStore` key identifier (e.g. `provider.openai.api_key`).
        #[arg(long)]
        secret_store_key: Option<String>,
    },
    /// Set the active System-1 zero-output-token decider kind.
    #[command(name = "set-decider")]
    SetDecider {
        /// Decider kind (`local-only`, `gemini-decision-2`, `openai-decisions`, `system-one-jev`, `ollama-logprobs`).
        kind: String,
        /// Optional custom base URL.
        #[arg(long)]
        base_url: Option<String>,
        /// Optional model override.
        #[arg(long)]
        model: Option<String>,
        /// Timeout in milliseconds (`50..=5000`).
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Environment variable NAME holding the decider API key.
        #[arg(long)]
        api_key_env: Option<String>,
        /// OS `SecretStore` key identifier.
        #[arg(long)]
        secret_store_key: Option<String>,
    },
    /// Set the default execution mode (`confirm-risky`, `guide`, `dry-run`, `observe`, `assist`).
    #[command(name = "set-mode")]
    SetMode {
        #[arg(value_enum)]
        mode: CliMode,
    },
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Command::Up {
            port,
            token,
            config_dir,
            bridge_file,
            fake_desktop,
            mode,
            no_supervisor,
        } => {
            let options = LiveBrokerOptions {
                bind_port: port,
                mode_override: mode.map(CliMode::to_protocol_mode),
                safety_profile_override: mode.map(CliMode::to_approval_profile),
                bearer_token: token
                    .filter(|s| !s.trim().is_empty())
                    .map(SecretString::new),
                config_dir,
                bridge_path: bridge_file,
                fake_desktop,
                spawn_supervisor: !no_supervisor,
            };
            let as_json = cli.json;
            run_live_broker(options, |info| {
                emit_up_banner(as_json, info);
            })
            .await?;
        }
        Command::Accounts { config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            handle_accounts_command(&cfg_path, cli.json).await?;
        }
        Command::Run {
            command,
            mode,
            dry_run,
            confirm_risky,
            guide,
            observe,
            fake_desktop,
            app,
            max_steps,
            config,
        } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let mut user_cfg = SymbiosisConfig::load_or_default(&cfg_path)?;
            if let Some(m) = mode {
                user_cfg.safety.mode = m.to_approval_profile();
            }
            let (resolved_mode, effective_dry_run, effective_guide) =
                resolve_run_flags(mode, confirm_risky, guide, observe, dry_run, &user_cfg);
            let report = execute_cli_run(
                &command,
                &user_cfg,
                resolved_mode,
                effective_dry_run,
                effective_guide,
                fake_desktop,
                app.as_deref(),
                max_steps,
            )
            .await?;

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_run_human(&report);
            }
        }
        Command::Config { config, action } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            handle_config_command(&cfg_path, action, cli.json)?;
        }
        Command::Connect {
            agent,
            print_only,
            target,
            binary,
            fake_desktop,
        } => {
            handle_connect_command(
                agent.into(),
                print_only,
                target.as_deref(),
                binary,
                fake_desktop,
                cli.json,
            )?;
        }
        Command::Doctor { config } => {
            let cfg_path = config.unwrap_or_else(default_config_path);
            let report = build_doctor_report(&cfg_path).await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_doctor_human(&report);
            }
        }
        Command::Status => {
            let cfg_path = default_config_path();
            let cfg = SymbiosisConfig::load_or_default(&cfg_path).unwrap_or_default();
            let payload = json!({
                "mode": cfg.default_mode,
                "provider_preset": cfg.provider.preset,
                "decider_kind": cfg.decider.kind,
                "voice_mode": cfg.voice.mode,
                "config_path": cfg_path.display().to_string(),
                "protocol_version": PROTOCOL_VERSION,
                "bind_address": "127.0.0.1:47777",
                "mcp_versions": symbiosis_mcp::SUPPORTED_MCP_VERSIONS,
                "latency_ledger_stages": LATENCY_LEDGER_STAGE_COUNT,
                "license": "MIT OR Apache-2.0"
            });
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Symbiosis Status: mode={:?} provider={:?} decider={} protocol=v{PROTOCOL_VERSION} bind=127.0.0.1:47777",
                    cfg.default_mode, cfg.provider.preset, cfg.decider.kind
                );
            }
        }
        Command::Mcp { fake_desktop } => {
            if !fake_desktop && let Ok(native) = create_native_driver() {
                let mut server = McpServer::with_driver(Arc::new(native));
                server.run_stdio().await?;
                return Ok(());
            }
            let mut server = McpServer::with_driver(Arc::new(demo_fake_desktop("Firefox")));
            server.run_stdio().await?;
        }
        Command::Serve {
            port,
            token,
            fake_desktop,
        } => {
            let options = LiveBrokerOptions {
                bind_port: port,
                bearer_token: token
                    .filter(|s| !s.trim().is_empty())
                    .map(SecretString::new),
                fake_desktop,
                ..LiveBrokerOptions::default()
            };
            let as_json = cli.json;
            run_live_broker(options, |info| {
                emit_up_banner(as_json, info);
            })
            .await?;
        }
        Command::Version => {
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "cli_version": env!("CARGO_PKG_VERSION"),
                        "protocol_version": PROTOCOL_VERSION,
                        "license": "MIT OR Apache-2.0"
                    }))?
                );
            } else {
                println!(
                    "symbiosis {} (protocol {}, MIT OR Apache-2.0)",
                    env!("CARGO_PKG_VERSION"),
                    PROTOCOL_VERSION
                );
            }
        }
    }

    Ok(())
}

fn emit_up_banner(as_json: bool, info: &symbiosis_broker::LiveBrokerReadyInfo) {
    if as_json {
        println!(
            "{}",
            json!({
                "event": "up",
                "addr": info.addr.to_string(),
                "url": format!("http://{}", info.addr),
                "bridge_file": info.bridge_path.display().to_string(),
                "config_dir": info.config_dir.display().to_string(),
                "driver_mode": info.driver_kind.as_str(),
                "mode": info.mode,
                "planner_configured": info.planner_configured,
                "planner_name": info.planner_name,
                "decider": info.decider_name,
                "supervisor_active": info.supervisor_active,
                "bind_policy": "127.0.0.1-only"
            })
        );
    } else {
        let planner_label = match (&info.planner_configured, &info.planner_name) {
            (true, Some(name)) => format!("true ({name})"),
            (true, None) => "true".to_owned(),
            (false, _) => "false (run `symbiosis accounts` or configure BYOK/Ollama)".to_owned(),
        };
        println!(
            "Symbiosis broker is up on http://{} (127.0.0.1-only)",
            info.addr
        );
        println!("  Mode:        {:?}", info.mode);
        println!("  Driver:      {}", info.driver_kind.as_str());
        println!("  Decider:     {}", info.decider_name);
        println!("  Planner:     {planner_label}");
        println!("  Supervisor:  {}", info.supervisor_active);
        println!("  Discovery:   {} (0600)", info.bridge_path.display());
        println!("  Press Ctrl-C to stop cleanly.");
    }
}

async fn handle_accounts_command(
    cfg_path: &Path,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = SymbiosisConfig::load_or_default(cfg_path).unwrap_or_default();
    let accounts = detect_provider_accounts();
    let ollama_reachable = probe_ollama_loopback().await;
    let active_brain = cfg.selected_brain.clone().unwrap_or_else(|| {
        primary_available_account(&accounts).map_or_else(
            || format!("byok:{:?}", cfg.provider.preset).to_ascii_lowercase(),
            |acct| format!("account:{}", acct.id),
        )
    });

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "active_brain": active_brain,
                "active_decider": cfg.decider.kind,
                "safety_profile": cfg.safety.mode,
                "ollama_reachable": ollama_reachable,
                "accounts": accounts
            }))?
        );
    } else {
        println!("Symbiosis Provider Accounts (Zero-API-Key Subscriptions)");
        println!("  Active Brain:   {active_brain}");
        println!("  Active Decider: {}", cfg.decider.kind);
        println!("  Safety Mode:    {}", cfg.safety.mode.as_str());
        println!("  Local Ollama:   {ollama_reachable}");
        println!();
        for acct in &accounts {
            let status = if acct.available { "READY" } else { "not found" };
            let path = acct.binary_path.as_deref().unwrap_or("-");
            let note = acct.opt_in_warning.as_deref().unwrap_or("");
            println!(
                "  - {:<10} [{:<9}] {:<32} transport={} path={}",
                acct.id, status, acct.display_name, acct.transport, path
            );
            if !note.is_empty() {
                println!("      WARNING: {note}");
            }
        }
    }
    Ok(())
}

fn print_run_human(report: &TurnReport) {
    println!("Symbiosis Run (session {})", report.session_id);
    println!("  Command:   {}", report.utterance);
    println!("  Mode:      {:?}", report.mode);
    println!("  Outcome:   {:?}", report.outcome);
    println!(
        "  Executed:  {} steps (planner calls: {}, decider calls: {})",
        report.steps_executed, report.planner_calls, report.decider_calls
    );
    println!(
        "  Latency:   {:.3} ms ({LATENCY_LEDGER_STAGE_COUNT}-stage ledger)",
        report.latency.total_ms()
    );
    for (stage, us) in report.latency.stages() {
        println!("    - {stage:<22} {us} us");
    }
}

#[allow(clippy::fn_params_excessive_bools)]
fn resolve_run_flags(
    cli_mode: Option<CliMode>,
    confirm_risky: bool,
    guide: bool,
    observe: bool,
    dry_run: bool,
    user_cfg: &SymbiosisConfig,
) -> (Mode, bool, bool) {
    if let Some(m) = cli_mode {
        return (
            m.to_protocol_mode(),
            dry_run || m.is_dry_run(),
            guide || m.is_guide(),
        );
    }
    if observe {
        (Mode::Observe, dry_run, false)
    } else if guide {
        (Mode::Assist, dry_run, true)
    } else if confirm_risky {
        (Mode::ConfirmRisky, dry_run, false)
    } else {
        (
            user_cfg.default_mode,
            dry_run,
            matches!(user_cfg.safety.mode, ApprovalProfile::Guide),
        )
    }
}

#[allow(clippy::too_many_lines)]
fn handle_config_command(
    cfg_path: &Path,
    action: ConfigSubcommand,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ConfigSubcommand::Init { force } => {
            if cfg_path.exists() && !force {
                return Err(format!(
                    "config already exists at {} (pass --force to overwrite)",
                    cfg_path.display()
                )
                .into());
            }
            let cfg = SymbiosisConfig::default();
            cfg.save_to_path(cfg_path)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "action": "init",
                        "path": cfg_path.display().to_string(),
                        "config": cfg,
                        "secret_status": cfg.secret_status()
                    }))?
                );
            } else {
                println!(
                    "Initialized Symbiosis config at {} (0600, zero plaintext secrets)",
                    cfg_path.display()
                );
            }
        }
        ConfigSubcommand::Show => {
            let exists = cfg_path.exists();
            let cfg = SymbiosisConfig::load_or_default(cfg_path)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "path": cfg_path.display().to_string(),
                        "exists": exists,
                        "config": cfg,
                        "secret_status": cfg.secret_status()
                    }))?
                );
            } else {
                println!("# Path: {} (exists={exists})", cfg_path.display());
                print!("{}", cfg.to_toml_string()?);
            }
        }
        ConfigSubcommand::SetProvider {
            preset,
            base_url,
            model,
            api_key_env,
            secret_store_key,
        } => {
            let kind = parse_provider_preset(&preset).ok_or_else(|| {
                format!(
                    "unknown provider preset '{preset}' (expected e.g. openai, anthropic, gemini, openrouter, deepseek, groq, cerebras, qwen, ollama, lmstudio, vllm, sglang, llamacpp, mlx, cli-bridge)"
                )
            })?;
            let mut cfg = SymbiosisConfig::load_or_default(cfg_path)?;
            let mut prov = ProviderConfig::for_preset(kind);
            if let Some(url) = base_url {
                prov.base_url = Some(url);
            }
            if let Some(m) = model {
                prov.model = Some(m);
            }
            if let Some(env_name) = api_key_env {
                prov.api_key_env = Some(env_name);
            }
            if let Some(store_key) = secret_store_key {
                prov.secret_store_key = Some(store_key);
            }
            cfg.provider = prov;
            if kind == symbiosis_providers::ProviderKind::CliBridge {
                cfg.cli_bridge.enabled = true;
                cfg.selected_brain = Some(format!("account:{}", cfg.cli_bridge.binary));
            } else {
                cfg.selected_brain = Some(format!("byok:{kind:?}").to_ascii_lowercase());
            }
            cfg.save_to_path(cfg_path)?;
            emit_config_updated(cfg_path, "set-provider", &cfg, as_json)?;
        }
        ConfigSubcommand::SetDecider {
            kind,
            base_url,
            model,
            timeout_ms,
            api_key_env,
            secret_store_key,
        } => {
            let decider_kind = DeciderKind::parse_cli_str(&kind).ok_or_else(|| {
                format!(
                    "unknown decider kind '{kind}' (expected local-only, gemini-decision-2, openai-decisions, system-one-jev, or ollama-logprobs)"
                )
            })?;
            let mut cfg = SymbiosisConfig::load_or_default(cfg_path)?;
            let mut dec = DeciderConfig::for_kind(decider_kind);
            if let Some(url) = base_url {
                dec.base_url = Some(url);
            }
            if let Some(m) = model {
                dec.model = Some(m);
            }
            if let Some(ms) = timeout_ms {
                dec.timeout_ms = ms;
            }
            if let Some(env_name) = api_key_env {
                dec.api_key_env = Some(env_name);
            }
            if let Some(store_key) = secret_store_key {
                dec.secret_store_key = Some(store_key);
            }
            cfg.decider = dec;
            cfg.save_to_path(cfg_path)?;
            emit_config_updated(cfg_path, "set-decider", &cfg, as_json)?;
        }
        ConfigSubcommand::SetMode { mode } => {
            let mut cfg = SymbiosisConfig::load_or_default(cfg_path)?;
            cfg.default_mode = mode.to_protocol_mode();
            cfg.safety.mode = mode.to_approval_profile();
            cfg.save_to_path(cfg_path)?;
            emit_config_updated(cfg_path, "set-mode", &cfg, as_json)?;
        }
    }
    Ok(())
}

fn emit_config_updated(
    cfg_path: &Path,
    action: &str,
    cfg: &SymbiosisConfig,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "action": action,
                "path": cfg_path.display().to_string(),
                "config": cfg,
                "secret_status": cfg.secret_status()
            }))?
        );
    } else {
        println!(
            "Updated {} ({action}): mode={:?} provider={:?} decider={}",
            cfg_path.display(),
            cfg.default_mode,
            cfg.provider.preset,
            cfg.decider.kind
        );
    }
    Ok(())
}

fn handle_connect_command(
    agent: McpAgentKind,
    print_only: bool,
    target_override: Option<&Path>,
    binary_path: Option<String>,
    fake_desktop: bool,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = generate_mcp_connect_response(&McpConnectRequest {
        agent,
        binary_path,
        fake_desktop,
    });

    if print_only {
        println!("{}", resp.snippet_json);
        return Ok(());
    }

    let target_path =
        target_override.map_or_else(|| agent.default_config_path(), Path::to_path_buf);
    apply_mcp_config_merge(&target_path, &resp.snippet)?;

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "connected": true,
                "agent": resp.agent,
                "display_name": resp.display_name,
                "target_path": target_path.display().to_string(),
                "snippet": resp.snippet
            }))?
        );
    } else {
        println!(
            "Connected Symbiosis MCP server to {} at {}",
            resp.display_name,
            target_path.display()
        );
    }
    Ok(())
}

fn demo_fake_desktop(app_name: &str) -> FakeDesktop {
    let desktop = FakeDesktop::new(format!("win-{}", app_name.to_ascii_lowercase()), app_name);
    desktop.set_controls(vec![
        ControlNode {
            id: "btn-search".to_owned(),
            role: ControlRole::Button,
            label: "Search".to_owned(),
            bounds: Rect {
                x: 220,
                y: 90,
                width: 110,
                height: 34,
            },
            enabled: true,
            focused: false,
            is_password: false,
            window_id: format!("win-{}", app_name.to_ascii_lowercase()),
        },
        ControlNode {
            id: "btn-allow".to_owned(),
            role: ControlRole::Button,
            label: "Allow".to_owned(),
            bounds: Rect {
                x: 520,
                y: 420,
                width: 100,
                height: 36,
            },
            enabled: true,
            focused: false,
            is_password: false,
            window_id: format!("win-{}", app_name.to_ascii_lowercase()),
        },
    ]);
    desktop
}

#[allow(clippy::too_many_arguments)]
async fn execute_cli_run(
    command: &str,
    user_cfg: &SymbiosisConfig,
    mode: Mode,
    dry_run: bool,
    guide_only: bool,
    force_fake: bool,
    app_hint: Option<&str>,
    max_steps: usize,
) -> Result<TurnReport, Box<dyn std::error::Error>> {
    let input = TurnInput {
        utterance: command.to_owned(),
        dry_run,
        guide_only,
        ..TurnInput::default()
    };

    if !force_fake && let Ok(native) = create_native_driver() {
        return run_turn_with_driver(Arc::new(native), user_cfg, mode, max_steps, input, true)
            .await;
    }

    let desktop = Arc::new(demo_fake_desktop(app_hint.unwrap_or("Firefox")));
    let auto_detect = !force_fake || user_cfg.selected_brain.is_some();
    run_turn_with_driver(desktop, user_cfg, mode, max_steps, input, auto_detect).await
}

async fn run_turn_with_driver<D: DesktopDriver>(
    driver: Arc<D>,
    user_cfg: &SymbiosisConfig,
    mode: Mode,
    max_steps: usize,
    input: TurnInput,
    auto_detect_accounts: bool,
) -> Result<TurnReport, Box<dyn std::error::Error>> {
    let native_store = create_native_secret_store().ok();
    let store_ref = native_store.as_ref().map(|s| s as &dyn SecretStore);
    let mut orchestrator = build_configured_orchestrator_with_auto_accounts(
        driver,
        user_cfg,
        Some(mode),
        max_steps,
        store_ref,
        auto_detect_accounts,
    )
    .await?;
    Ok(orchestrator.run_turn(input).await)
}

#[allow(clippy::too_many_lines)]
async fn build_doctor_report(cfg_path: &Path) -> Value {
    let caps = host_capabilities();
    let host_diag = detect_host_diagnostics_async().await;
    let providers = builtin_provider_catalog();

    // 1. Live native driver probe.
    let (native_driver_ready, native_driver_status) = match create_native_driver() {
        Ok(_) => (true, "ready".to_owned()),
        Err(err) => (false, err.to_string()),
    };

    // 2. Persistent config.toml validation (redacted — never emits secrets).
    let cfg_exists = cfg_path.exists();
    let (cfg_valid, cfg_error, cfg_summary) = match SymbiosisConfig::load_or_default(cfg_path) {
        Ok(cfg) => (
            true,
            None,
            json!({
                "default_mode": cfg.default_mode,
                "provider_preset": cfg.provider.preset,
                "decider_kind": cfg.decider.kind,
                "voice_mode": cfg.voice.mode,
                "cli_bridge_enabled": cfg.cli_bridge.enabled,
                "excluded_apps_count": cfg.excluded_apps.len(),
                "secret_status": cfg.secret_status()
            }),
        ),
        Err(err) => (false, Some(err.to_string()), Value::Null),
    };

    // 3. Optional local Ollama reachability check (127.0.0.1:11434).
    let ollama_reachable = probe_ollama_loopback().await;

    // 4. Audio pipeline self-test (config, TripleClapDetector, VoiceGuard, BargeInFilter).
    let audio_cfg = AudioDeviceConfig::default();
    let mut vg = VoiceGuard::new();
    vg.begin_action();
    let held_during_action = vg.submit_utterance("Done!").is_none();
    let dropped_on_deny = vg
        .settle(symbiosis_audio::ActionSettlement::Denied)
        .is_empty();
    let barge = BargeInFilter::default();
    let stop_phrase_ok = matches!(
        barge.evaluate("stop"),
        BargeInDecision::InterruptStopPhrase { .. }
    );
    let _clap = TripleClapDetector::default_16k();

    // 5. System-1 Decider self-probe (CompositeDecider<LocalDecider>).
    let decider_start = Instant::now();
    let decider = CompositeDecider::new(LocalDecider::new());
    let decider_ok = decider
        .decide(&DecisionQuery::Choice {
            context: "Select Save button".to_owned(),
            options: vec!["#1 Save".to_owned(), "#2 Cancel".to_owned()],
        })
        .await
        .is_ok();
    #[allow(clippy::cast_possible_truncation)]
    let decider_probe_us = decider_start.elapsed().as_micros() as u64;

    // 6. Provider readiness (booleans only — NEVER emit secret values!).
    let configured_env_providers: Vec<&str> = [
        ("OPENAI_API_KEY", "openai"),
        ("ANTHROPIC_API_KEY", "anthropic"),
        ("GEMINI_API_KEY", "gemini"),
        ("OPENROUTER_API_KEY", "openrouter_zdr"),
        ("DEEPSEEK_API_KEY", "deepseek"),
        ("GROQ_API_KEY", "groq"),
        ("CEREBRAS_API_KEY", "cerebras"),
        ("DASHSCOPE_API_KEY", "qwen"),
    ]
    .into_iter()
    .filter(|(env_name, _)| std::env::var(env_name).is_ok_and(|v| !v.trim().is_empty()))
    .map(|(_, provider)| provider)
    .collect();
    let local_provider_count = providers.iter().filter(|p| p.is_local).count();

    // 7. Security posture self-proving checks (L0 SafetyGate, ScopeGuard, CommitGuard).
    let gate = SafetyGate::new();
    let shell_blocked = gate
        .classify(&Action {
            id: "doc-sh".to_owned(),
            kind: ActionKind::ShellCommand,
            target: None,
            payload: Some("r'm' -rf /".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec![],
        })
        .risk_tier
        == RiskTier::HardForbidden;
    let password_blocked = gate
        .classify(&Action {
            id: "doc-pwd".to_owned(),
            kind: ActionKind::TypeText,
            target: Some(TargetRef {
                window_id: "w1".to_owned(),
                app_name: "Firefox".to_owned(),
                domain: None,
                control_id: Some("pwd".to_owned()),
                label: Some("Password".to_owned()),
                bounds: None,
                is_password_field: true,
            }),
            payload: Some("x".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec![],
        })
        .risk_tier
        == RiskTier::HardForbidden;
    let scope_rejects_screen =
        ScopeGuard::from_user_intent(Origin::Screen, "open terminal").is_err();
    let mut commit_guard = CommitGuard::new(60_000);
    let send_probe = Action {
        id: "doc-send".to_owned(),
        kind: ActionKind::Send,
        target: None,
        payload: Some("probe".to_owned()),
        origin: Origin::Model,
        semantic_tags: vec!["send".to_owned()],
    };
    let commit_blocks_double = commit_guard.check_and_record(&send_probe, 1_000).is_ok()
        && commit_guard.check_and_record(&send_probe, 2_000).is_err();

    json!({
        "protocol_version": PROTOCOL_VERSION,
        "os": caps,
        "host": host_diag,
        "display": {
            "detected_server": host_diag.display_server,
            "linux": host_diag.linux,
            "macos": host_diag.macos,
            "windows": host_diag.windows
        },
        "secret_store": host_diag.secret_store,
        "config": {
            "path": cfg_path.display().to_string(),
            "exists": cfg_exists,
            "valid": cfg_valid,
            "error": cfg_error,
            "summary": cfg_summary
        },
        "ollama": {
            "endpoint": "127.0.0.1:11434",
            "reachable": ollama_reachable
        },
        "native_driver": {
            "ready": native_driver_ready,
            "status": native_driver_status
        },
        "audio": {
            "sample_rate_hz": audio_cfg.target_sample_rate,
            "voice_guard_verified": held_during_action && dropped_on_deny,
            "barge_in_stop_verified": stop_phrase_ok,
            "triple_clap_detector_ready": true
        },
        "decider": {
            "composite_local_ready": decider_ok,
            "probe_latency_us": decider_probe_us,
            "fail_closed_timeout_ms": symbiosis_decider::DEFAULT_DECIDER_TIMEOUT_MS
        },
        "providers": {
            "catalog_count": providers.len(),
            "local_profiles": local_provider_count,
            "configured_cloud_env": configured_env_providers
        },
        "provider_catalog_count": providers.len(),
        "security": {
            "sealed_review_approval": true,
            "min_approval_dwell_ms": MIN_APPROVAL_DWELL_MS,
            "observe_token_ttl_ms": OBSERVE_TOKEN_TTL_MS,
            "loopback_only_api": true,
            "rejects_plaintext_secret_fallback": caps.rejects_plaintext_secret_fallback,
            "l0_safety_gate_obfuscated_shell_blocked": shell_blocked,
            "l0_safety_gate_password_field_blocked": password_blocked,
            "scope_guard_rejects_screen_origin": scope_rejects_screen,
            "commit_guard_blocks_double_submit": commit_blocks_double
        }
    })
}

fn print_doctor_human(report: &Value) {
    let caps = host_capabilities();
    println!("Symbiosis Doctor (protocol v{PROTOCOL_VERSION})");
    println!("  Target OS:       {:?}", caps.target);
    println!(
        "  Display Server:  {}",
        report["display"]["detected_server"]
            .as_str()
            .unwrap_or("unknown")
    );
    println!(
        "  Native Driver:   {} ({})",
        report["native_driver"]["ready"].as_bool().unwrap_or(false),
        report["native_driver"]["status"]
            .as_str()
            .unwrap_or("unknown")
    );
    println!("  Capture:         {}", caps.capture_backend);
    println!("  Accessibility:   {}", caps.a11y_backend);
    println!("  Input (Primary): {}", caps.input_backend);
    println!("  BG Bonus:        {}", caps.background_bonus_backend);
    println!("  HUD Overlay:     {}", caps.overlay_backend);
    println!(
        "  Secret Store:    {} (available={}, rejects_plaintext={})",
        caps.secret_store_backend,
        report["secret_store"]["available"]
            .as_bool()
            .unwrap_or(false),
        caps.rejects_plaintext_secret_fallback
    );
    if let Some(warning) = report["secret_store"]["weak_or_missing_warning"].as_str() {
        println!("    WARNING: {warning}");
    }
    println!(
        "  Config:          {} (exists={}, valid={})",
        report["config"]["path"].as_str().unwrap_or("unknown"),
        report["config"]["exists"].as_bool().unwrap_or(false),
        report["config"]["valid"].as_bool().unwrap_or(false),
    );
    println!(
        "  Local Ollama:    {} ({})",
        report["ollama"]["reachable"].as_bool().unwrap_or(false),
        report["ollama"]["endpoint"]
            .as_str()
            .unwrap_or("127.0.0.1:11434")
    );
    println!(
        "  Audio Pipeline:  voice_guard={} barge_in={} triple_clap={}",
        report["audio"]["voice_guard_verified"]
            .as_bool()
            .unwrap_or(false),
        report["audio"]["barge_in_stop_verified"]
            .as_bool()
            .unwrap_or(false),
        report["audio"]["triple_clap_detector_ready"]
            .as_bool()
            .unwrap_or(false),
    );
    println!(
        "  System-1 Decider: ready={} ({} us)",
        report["decider"]["composite_local_ready"]
            .as_bool()
            .unwrap_or(false),
        report["decider"]["probe_latency_us"].as_u64().unwrap_or(0)
    );
    println!(
        "  Providers:       {} built-in profiles ({} local)",
        report["providers"]["catalog_count"].as_u64().unwrap_or(0),
        report["providers"]["local_profiles"].as_u64().unwrap_or(0)
    );
    println!(
        "  Security Checks: L0_shell={} L0_pwd={} ScopeGuard={} CommitGuard={}",
        report["security"]["l0_safety_gate_obfuscated_shell_blocked"]
            .as_bool()
            .unwrap_or(false),
        report["security"]["l0_safety_gate_password_field_blocked"]
            .as_bool()
            .unwrap_or(false),
        report["security"]["scope_guard_rejects_screen_origin"]
            .as_bool()
            .unwrap_or(false),
        report["security"]["commit_guard_blocks_double_submit"]
            .as_bool()
            .unwrap_or(false),
    );
    println!("  Approval Dwell:  >= {MIN_APPROVAL_DWELL_MS} ms (timeout denies)");
}

#[cfg(test)]
mod tests {
    use symbiosis_broker::TurnOutcome;

    use super::*;

    #[tokio::test]
    async fn doctor_report_verifies_all_subsystems_and_security_invariants() {
        let missing_cfg = std::env::temp_dir().join("symbiosis-nonexistent-doc-cfg.toml");
        let report = build_doctor_report(&missing_cfg).await;
        assert_eq!(report["protocol_version"], PROTOCOL_VERSION);
        assert_eq!(report["config"]["valid"], true);
        assert!(report["ollama"]["reachable"].is_boolean());
        assert_eq!(report["secret_store"]["rejects_plaintext_fallback"], true);
        assert_eq!(report["audio"]["voice_guard_verified"], true);
        assert_eq!(report["audio"]["barge_in_stop_verified"], true);
        assert_eq!(report["decider"]["composite_local_ready"], true);
        assert_eq!(
            report["security"]["l0_safety_gate_obfuscated_shell_blocked"],
            true
        );
        assert_eq!(
            report["security"]["l0_safety_gate_password_field_blocked"],
            true
        );
        assert_eq!(
            report["security"]["scope_guard_rejects_screen_origin"],
            true
        );
        assert_eq!(
            report["security"]["commit_guard_blocks_double_submit"],
            true
        );
    }

    #[tokio::test]
    async fn cli_run_supports_instant_dry_run_and_guide_modes() {
        let cfg = SymbiosisConfig::default();
        let instant = execute_cli_run(
            "scroll down",
            &cfg,
            Mode::ConfirmRisky,
            false,
            false,
            true,
            Some("Firefox"),
            8,
        )
        .await
        .expect("instant run");
        assert!(matches!(
            instant.outcome,
            TurnOutcome::InstantCompleted { .. }
        ));
        assert_eq!(instant.planner_calls, 0);
        assert_eq!(instant.latency.stages().len(), LATENCY_LEDGER_STAGE_COUNT);

        let dry = execute_cli_run(
            "scroll down",
            &cfg,
            Mode::ConfirmRisky,
            true,
            false,
            true,
            Some("Firefox"),
            8,
        )
        .await
        .expect("dry run");
        assert!(matches!(dry.outcome, TurnOutcome::DryRun { .. }));
        assert_eq!(dry.steps_executed, 0);

        let guided = execute_cli_run(
            "click Allow",
            &cfg,
            Mode::Assist,
            false,
            true,
            true,
            Some("Firefox"),
            8,
        )
        .await
        .expect("guided run");
        assert!(matches!(guided.outcome, TurnOutcome::Guided { .. }));
        assert_eq!(guided.steps_executed, 0);
    }
}
