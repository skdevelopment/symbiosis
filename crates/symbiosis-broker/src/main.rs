use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use symbiosis_broker::{
    Broker, BrokerConfig, default_bridge_path, default_config_dir, generate_bearer_token,
};
use symbiosis_os::{FakeDesktop, create_native_driver};
use symbiosis_policy::SecretString;
use symbiosis_protocol::Mode;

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

    /// User config directory for persisting `theme.json` and `workflows.json`.
    #[arg(long)]
    config_dir: Option<PathBuf>,

    /// Path to write the `0600` `bridge.json` discovery file.
    #[arg(long)]
    bridge_file: Option<PathBuf>,

    /// Run with an in-memory `FakeDesktop` instead of connecting to the native host OS driver.
    #[arg(long)]
    fake_desktop: bool,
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
    let bearer_token = match cli.token {
        Some(raw) if !raw.trim().is_empty() => SecretString::new(raw),
        _ => generate_bearer_token()?,
    };

    let config = BrokerConfig {
        bind_port: cli.port,
        mode: Mode::ConfirmRisky,
        commit_cooldown_ms: 60_000,
        bearer_token,
    };
    let config_dir = cli.config_dir.unwrap_or_else(default_config_dir);
    let bridge_path = cli.bridge_file.unwrap_or_else(default_bridge_path);

    if !cli.fake_desktop {
        match create_native_driver() {
            Ok(native) => {
                let broker =
                    Broker::with_config_dir(config, Arc::new(native), Some(config_dir.clone()));
                let bound = broker
                    .bind_loopback_server(Some(bridge_path.clone()))
                    .await?;
                tracing::info!(
                    addr = %bound.addr,
                    bridge_file = %bridge_path.display(),
                    config_dir = %config_dir.display(),
                    driver = "native",
                    "starting symbiosis-broker loopback API (127.0.0.1-only)"
                );
                bound.serve().await?;
                return Ok(());
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "native desktop driver unavailable; falling back to FakeDesktop mode"
                );
            }
        }
    }

    let broker = Broker::with_config_dir(
        config,
        Arc::new(FakeDesktop::default()),
        Some(config_dir.clone()),
    );
    let bound = broker
        .bind_loopback_server(Some(bridge_path.clone()))
        .await?;

    tracing::info!(
        addr = %bound.addr,
        bridge_file = %bridge_path.display(),
        config_dir = %config_dir.display(),
        driver = "fake_desktop",
        "starting symbiosis-broker loopback API (127.0.0.1-only)"
    );
    bound.serve().await?;
    Ok(())
}
