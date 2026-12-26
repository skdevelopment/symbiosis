use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use symbiosis_audio::{
    AudioDeviceConfig, BargeInDecision, BargeInFilter, TripleClapDetector, VoiceGuard,
};
use symbiosis_broker::{
    Broker, BrokerConfig, LATENCY_LEDGER_STAGE_COUNT, Orchestrator, OrchestratorConfig, TurnInput,
    TurnReport, default_bridge_path, default_config_dir, generate_bearer_token,
};
use symbiosis_decider::{CompositeDecider, Decider, DecisionQuery, LocalDecider};
use symbiosis_mcp::McpServer;
use symbiosis_os::{DesktopDriver, FakeDesktop, create_native_driver, host_capabilities};
use symbiosis_policy::{CommitGuard, SafetyGate, ScopeGuard, SecretString};
use symbiosis_protocol::{
    Action, ActionKind, ControlNode, ControlRole, MIN_APPROVAL_DWELL_MS, Mode,
    OBSERVE_TOKEN_TTL_MS, Origin, PROTOCOL_VERSION, Rect, RiskTier, TargetRef,
};
use symbiosis_providers::builtin_provider_catalog;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliMode {
    Observe,
    Assist,
    ConfirmRisky,
}

impl From<CliMode> for Mode {
    fn from(value: CliMode) -> Self {
        match value {
            CliMode::Observe => Self::Observe,
            CliMode::Assist => Self::Assist,
            CliMode::ConfirmRisky => Self::ConfirmRisky,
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
        /// Directory for persisting `theme.json` and `workflows.json`.
        #[arg(long)]
        config_dir: Option<PathBuf>,
        /// Path to write the `0600` `bridge.json` discovery file.
        #[arg(long)]
        bridge_file: Option<PathBuf>,
        /// Run in deterministic `FakeDesktop` dry/demo mode without touching host OS input.
        #[arg(long)]
        fake_desktop: bool,
        /// Initial operating autonomy mode.
        #[arg(long, value_enum, default_value_t = CliMode::ConfirmRisky)]
        mode: CliMode,
    },
    /// Run a single voice/text command through the real-time Symbiosis Orchestrator.
    Run {
        /// Natural-language desktop command (e.g. "scroll down", "open docs.rs").
        command: String,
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
    },
    /// Self-proving diagnostics across OS drivers, display server, audio, deciders, providers, and security posture.
    Doctor,
    /// Show current Symbiosis runtime defaults and security posture.
    Status,
    /// Start the stdio JSON-RPC 2.0 MCP server wired to the live Orchestrator / `DesktopDriver`.
    Mcp {
        /// Use `FakeDesktop` instead of the host native `DesktopDriver`.
        #[arg(long)]
        fake_desktop: bool,
    },
    /// Start the loopback symbiosis-broker HTTP/WS API on 127.0.0.1 (alias of `up`).
    Serve {
        #[arg(long, default_value_t = 47777)]
        port: u16,
        #[arg(
            long,
            env = "SYMBIOSIS_API_TOKEN",
            default_value = "dev-loopback-token"
        )]
        token: String,
    },
    /// Print version and wire protocol metadata.
    Version,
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
        } => {
            let bearer_token = match token {
                Some(raw) if !raw.trim().is_empty() => SecretString::new(raw),
                _ => generate_bearer_token()?,
            };
            let config = BrokerConfig {
                bind_port: port,
                mode: mode.into(),
                commit_cooldown_ms: 60_000,
                bearer_token,
            };
            let cfg_dir = config_dir.unwrap_or_else(default_config_dir);
            let bridge_path = bridge_file.unwrap_or_else(default_bridge_path);

            if !fake_desktop {
                match create_native_driver() {
                    Ok(native) => {
                        let broker =
                            Broker::with_config_dir(config, Arc::new(native), Some(cfg_dir));
                        let bound = broker
                            .bind_loopback_server(Some(bridge_path.clone()))
                            .await?;
                        emit_up_banner(cli.json, &bound.addr.to_string(), &bridge_path, "native");
                        bound.serve().await?;
                        return Ok(());
                    }
                    Err(err) => {
                        eprintln!(
                            "warning: native desktop driver unavailable ({err}); falling back to FakeDesktop demo mode"
                        );
                    }
                }
            }

            let broker = Broker::with_config_dir(
                config,
                Arc::new(demo_fake_desktop("Firefox")),
                Some(cfg_dir),
            );
            let bound = broker
                .bind_loopback_server(Some(bridge_path.clone()))
                .await?;
            emit_up_banner(
                cli.json,
                &bound.addr.to_string(),
                &bridge_path,
                "fake_desktop",
            );
            bound.serve().await?;
        }
        Command::Run {
            command,
            dry_run,
            confirm_risky,
            guide,
            observe,
            fake_desktop,
            app,
            max_steps,
        } => {
            let mode = resolve_run_mode(confirm_risky, guide, observe);
            let report = execute_cli_run(
                &command,
                mode,
                dry_run,
                guide,
                fake_desktop,
                app.as_deref(),
                max_steps,
            )
            .await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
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
            }
        }
        Command::Doctor => {
            let report = build_doctor_report().await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_doctor_human(&report);
            }
        }
        Command::Status => {
            let payload = json!({
                "mode": Mode::ConfirmRisky,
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
                    "Symbiosis Status: mode=confirm_risky protocol=v{PROTOCOL_VERSION} bind=127.0.0.1:47777"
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
        Command::Serve { port, token } => {
            let config = BrokerConfig {
                bind_port: port,
                mode: Mode::ConfirmRisky,
                commit_cooldown_ms: 60_000,
                bearer_token: SecretString::new(token),
            };
            let broker = Broker::new(config, Arc::new(demo_fake_desktop("Firefox")));
            let addr = broker.loopback_addr();
            if cli.json {
                println!(
                    "{}",
                    json!({ "event": "listening", "addr": addr.to_string() })
                );
            } else {
                println!("symbiosis-broker listening on http://{addr} (127.0.0.1-only)");
            }
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, broker.api_router()).await?;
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

fn emit_up_banner(as_json: bool, addr: &str, bridge_path: &std::path::Path, driver_mode: &str) {
    if as_json {
        println!(
            "{}",
            json!({
                "event": "up",
                "addr": addr,
                "url": format!("http://{addr}"),
                "bridge_file": bridge_path.display().to_string(),
                "driver_mode": driver_mode,
                "bind_policy": "127.0.0.1-only"
            })
        );
    } else {
        println!("Symbiosis broker is up on http://{addr} (127.0.0.1-only)");
        println!("  Driver:      {driver_mode}");
        println!("  Discovery:   {} (0600)", bridge_path.display());
    }
}

fn resolve_run_mode(confirm_risky: bool, guide: bool, observe: bool) -> Mode {
    let _ = confirm_risky;
    if observe {
        Mode::Observe
    } else if guide {
        Mode::Assist
    } else {
        Mode::ConfirmRisky
    }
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

async fn execute_cli_run(
    command: &str,
    mode: Mode,
    dry_run: bool,
    guide_only: bool,
    force_fake: bool,
    app_hint: Option<&str>,
    max_steps: usize,
) -> TurnReport {
    let cfg = OrchestratorConfig {
        mode,
        max_steps: max_steps.max(1),
        ..OrchestratorConfig::default()
    };
    let input = TurnInput {
        utterance: command.to_owned(),
        dry_run,
        guide_only,
        ..TurnInput::default()
    };

    if !force_fake && let Ok(native) = create_native_driver() {
        let mut orchestrator = Orchestrator::new(cfg, Arc::new(native));
        return orchestrator.run_turn(input).await;
    }

    let desktop = Arc::new(demo_fake_desktop(app_hint.unwrap_or("Firefox")));
    run_turn_with_driver(cfg, desktop, input).await
}

async fn run_turn_with_driver<D: DesktopDriver>(
    cfg: OrchestratorConfig,
    driver: Arc<D>,
    input: TurnInput,
) -> TurnReport {
    let mut orchestrator = Orchestrator::new(cfg, driver);
    orchestrator.run_turn(input).await
}

#[allow(clippy::too_many_lines)]
async fn build_doctor_report() -> Value {
    let caps = host_capabilities();
    let providers = builtin_provider_catalog();

    // 1. Display / session detection & live native driver probe.
    let display = detect_display_environment();
    let (native_driver_ready, native_driver_status) = match create_native_driver() {
        Ok(_) => (true, "ready".to_owned()),
        Err(err) => (false, err.to_string()),
    };

    // 2. Audio pipeline self-test (config, TripleClapDetector, VoiceGuard, BargeInFilter).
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

    // 3. System-1 Decider self-probe (CompositeDecider<LocalDecider>).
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

    // 4. Provider readiness (booleans only — NEVER emit secret values!).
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

    // 5. Security posture self-proving checks (L0 SafetyGate, ScopeGuard, CommitGuard).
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
        "display": display,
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

fn detect_display_environment() -> Value {
    let wayland_display = std::env::var("WAYLAND_DISPLAY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let x11_display = std::env::var("DISPLAY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let session_type = std::env::var("XDG_SESSION_TYPE")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let detected_server = if cfg!(target_os = "macos") {
        "macos_quartz"
    } else if cfg!(target_os = "windows") {
        "windows_desktop"
    } else if wayland_display.is_some() {
        "wayland"
    } else if x11_display.is_some() {
        "x11"
    } else {
        "headless"
    };

    json!({
        "detected_server": detected_server,
        "wayland_display_set": wayland_display.is_some(),
        "x11_display_set": x11_display.is_some(),
        "xdg_session_type": session_type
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
    println!("  Secret Store:    {}", caps.secret_store_backend);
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
        let report = build_doctor_report().await;
        assert_eq!(report["protocol_version"], PROTOCOL_VERSION);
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
        let instant = execute_cli_run(
            "scroll down",
            Mode::ConfirmRisky,
            false,
            false,
            true,
            Some("Firefox"),
            8,
        )
        .await;
        assert!(matches!(
            instant.outcome,
            TurnOutcome::InstantCompleted { .. }
        ));
        assert_eq!(instant.planner_calls, 0);
        assert_eq!(instant.latency.stages().len(), LATENCY_LEDGER_STAGE_COUNT);

        let dry = execute_cli_run(
            "scroll down",
            Mode::ConfirmRisky,
            true,
            false,
            true,
            Some("Firefox"),
            8,
        )
        .await;
        assert!(matches!(dry.outcome, TurnOutcome::DryRun { .. }));
        assert_eq!(dry.steps_executed, 0);

        let guided = execute_cli_run(
            "click Allow",
            Mode::Assist,
            false,
            true,
            true,
            Some("Firefox"),
            8,
        )
        .await;
        assert!(matches!(guided.outcome, TurnOutcome::Guided { .. }));
        assert_eq!(guided.steps_executed, 0);
    }
}
