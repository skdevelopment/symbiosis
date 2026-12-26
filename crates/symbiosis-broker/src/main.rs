use std::path::PathBuf;

use clap::Parser;
use symbiosis_broker::{LiveBrokerOptions, run_live_broker};
use symbiosis_policy::SecretString;

#[derive(Debug, Parser)]
#[command(
    name = "symbiosis-broker",
    version,
    about = "Core Symbiosis desktop agent daemon"
)]
struct Cli {
    /// Loopback TCP port on 127.0.0.1 (pass 0 for an ephemeral port).
    #[arg(long, default_value_t = 47777)]
    port: u16,

    /// Optional explicit Bearer token; if omitted, a random 32-byte token is generated
    /// and written to `bridge.json` with 0600 permissions.
    #[arg(long, env = "SYMBIOSIS_API_TOKEN")]
    token: Option<String>,

    /// User config directory for persisting `config.toml`, `theme.json`, `workflows.json`, and `replay.json`.
    #[arg(long)]
    config_dir: Option<PathBuf>,

    /// Path to write the `0600` `bridge.json` discovery file.
    #[arg(long)]
    bridge_file: Option<PathBuf>,

    /// Run with an in-memory `FakeDesktop` instead of connecting to the native host OS driver.
    #[arg(long)]
    fake_desktop: bool,

    /// Disable automatic spawning of sibling `symbiosis-supervisor` watchdog process.
    #[arg(long)]
    no_supervisor: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "symbiosis_broker=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let options = LiveBrokerOptions {
        bind_port: cli.port,
        mode_override: None,
        safety_profile_override: None,
        bearer_token: cli
            .token
            .filter(|s| !s.trim().is_empty())
            .map(SecretString::new),
        config_dir: cli.config_dir,
        bridge_path: cli.bridge_file,
        fake_desktop: cli.fake_desktop,
        spawn_supervisor: !cli.no_supervisor,
    };

    run_live_broker(options, |info| {
        tracing::info!(
            addr = %info.addr,
            bridge_file = %info.bridge_path.display(),
            config_dir = %info.config_dir.display(),
            driver = info.driver_kind.as_str(),
            mode = ?info.mode,
            planner_configured = info.planner_configured,
            planner_name = info.planner_name.as_deref().unwrap_or("none"),
            decider = info.decider_name,
            supervisor_active = info.supervisor_active,
            "starting symbiosis-broker loopback API (127.0.0.1-only)"
        );
    })
    .await?;

    Ok(())
}
