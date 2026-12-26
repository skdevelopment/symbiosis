use std::sync::Arc;

use clap::{Parser, Subcommand};
use symbiosis_broker::{Broker, BrokerConfig};
use symbiosis_mcp::McpServer;
use symbiosis_os::{FakeDesktop, host_capabilities};
use symbiosis_policy::SecretString;
use symbiosis_protocol::{MIN_APPROVAL_DWELL_MS, Mode, OBSERVE_TOKEN_TTL_MS, PROTOCOL_VERSION};
use symbiosis_providers::builtin_provider_catalog;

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
    /// Inspect host OS drivers, security invariants, and configured provider catalog.
    Doctor,
    /// Show current Symbiosis runtime defaults and security posture.
    Status,
    /// Start the stdio JSON-RPC 2.0 MCP server (2026-07-28 & 2024-11-05 compat).
    Mcp,
    /// Start the loopback symbiosis-broker HTTP/WS API on 127.0.0.1.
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
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Command::Doctor => {
            let caps = host_capabilities();
            let providers = builtin_provider_catalog();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "protocol_version": PROTOCOL_VERSION,
                        "os": caps,
                        "provider_catalog_count": providers.len(),
                        "security": {
                            "sealed_review_approval": true,
                            "min_approval_dwell_ms": MIN_APPROVAL_DWELL_MS,
                            "observe_token_ttl_ms": OBSERVE_TOKEN_TTL_MS,
                            "loopback_only_api": true,
                            "rejects_plaintext_secret_fallback": caps.rejects_plaintext_secret_fallback
                        }
                    }))?
                );
            } else {
                println!("Symbiosis Doctor (protocol v{PROTOCOL_VERSION})");
                println!("  Target OS:       {:?}", caps.target);
                println!("  Capture:         {}", caps.capture_backend);
                println!("  Accessibility:   {}", caps.a11y_backend);
                println!("  Input (Primary): {}", caps.input_backend);
                println!("  BG Bonus:        {}", caps.background_bonus_backend);
                println!("  HUD Overlay:     {}", caps.overlay_backend);
                println!("  Secret Store:    {}", caps.secret_store_backend);
                println!("  Providers:       {} built-in profiles", providers.len());
                println!("  Approval Dwell:  >= {MIN_APPROVAL_DWELL_MS} ms (timeout denies)");
            }
        }
        Command::Status => {
            let payload = serde_json::json!({
                "mode": Mode::ConfirmRisky,
                "protocol_version": PROTOCOL_VERSION,
                "bind_address": "127.0.0.1:47777",
                "mcp_versions": symbiosis_mcp::SUPPORTED_MCP_VERSIONS,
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
        Command::Mcp => {
            let mut server = McpServer::new();
            server.run_stdio().await?;
        }
        Command::Serve { port, token } => {
            let config = BrokerConfig {
                bind_port: port,
                mode: Mode::ConfirmRisky,
                commit_cooldown_ms: 60_000,
                bearer_token: SecretString::new(token),
            };
            let broker = Broker::new(config, Arc::new(FakeDesktop::default()));
            let addr = broker.loopback_addr();
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({ "event": "listening", "addr": addr.to_string() })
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
                    serde_json::to_string_pretty(&serde_json::json!({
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
