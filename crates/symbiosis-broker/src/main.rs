use std::sync::Arc;

use clap::Parser;
use symbiosis_broker::{Broker, BrokerConfig};
use symbiosis_os::FakeDesktop;
use symbiosis_policy::SecretString;
use symbiosis_protocol::Mode;

#[derive(Debug, Parser)]
#[command(
    name = "symbiosis-broker",
    version,
    about = "Core Symbiosis desktop agent daemon"
)]
struct Cli {
    /// Loopback TCP port on 127.0.0.1.
    #[arg(long, default_value_t = 47777)]
    port: u16,

    /// Bearer token for authenticating loopback HTTP/WS clients.
    #[arg(
        long,
        env = "SYMBIOSIS_API_TOKEN",
        default_value = "dev-loopback-token"
    )]
    token: String,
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
    let config = BrokerConfig {
        bind_port: cli.port,
        mode: Mode::ConfirmRisky,
        commit_cooldown_ms: 60_000,
        bearer_token: SecretString::new(cli.token),
    };
    let broker = Broker::new(config, Arc::new(FakeDesktop::default()));
    let addr = broker.loopback_addr();
    let router = broker.api_router();

    tracing::info!(%addr, "starting symbiosis-broker loopback API");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router).await?;
    Ok(())
}
