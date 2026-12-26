use clap::Parser;
use symbiosis_approval::{
    ApprovalCaptureExclusion, ApprovalIpcServer, ApprovalPresenter, ApprovalVisualStyle,
    IpcSecretKey, LiquidGlassApprovalPresenter,
};
use symbiosis_protocol::MIN_APPROVAL_DWELL_MS;

#[derive(Debug, Parser)]
#[command(
    name = "symbiosis-approval",
    version,
    about = "Privilege-separated capture-excluded human confirmation pill"
)]
struct Cli {
    /// Print capability metadata as JSON and exit.
    #[arg(long)]
    info: bool,

    /// Bind an isolated 0600 Unix socket IPC listener at this path (POSIX only).
    #[cfg(unix)]
    #[arg(long)]
    ipc_socket: Option<std::path::PathBuf>,

    /// Bind an authenticated loopback TCP IPC listener on 127.0.0.1:<port> (Windows fallback).
    #[cfg(not(unix))]
    #[arg(long)]
    ipc_port: Option<u16>,

    /// Hex-encoded 32-byte session secret provisioned by `symbiosis-broker`.
    #[arg(long, env = "SYMBIOSIS_APPROVAL_SECRET")]
    secret_hex: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if cli.info {
        let style = ApprovalVisualStyle::default();
        let presenter = LiquidGlassApprovalPresenter::default();
        let exclusion = ApprovalCaptureExclusion::host_enforced();
        println!(
            "{}",
            serde_json::json!({
                "binary": "symbiosis-approval",
                "presenter": presenter.presenter_name(),
                "min_dwell_ms": MIN_APPROVAL_DWELL_MS,
                "enter_space_blocked": true,
                "auto_approve_on_timeout": false,
                "capture_excluded": style.capture_excluded && exclusion.is_enforced(),
                "capture_exclusion": exclusion,
                "visual_style": style,
            })
        );
        return Ok(());
    }

    #[cfg(unix)]
    if let Some(socket_path) = cli.ipc_socket {
        let secret = match cli.secret_hex {
            Some(hex) => IpcSecretKey::from_hex(&hex)?,
            None => IpcSecretKey::generate()?,
        };
        let server = ApprovalIpcServer::bind_unix(socket_path, secret)?;
        server.serve_forever().await?;
        return Ok(());
    }

    #[cfg(not(unix))]
    if let Some(port) = cli.ipc_port {
        let secret = match cli.secret_hex {
            Some(hex) => IpcSecretKey::from_hex(&hex)?,
            None => IpcSecretKey::generate()?,
        };
        let server = ApprovalIpcServer::bind_loopback(port, secret).await?;
        server.serve_forever().await?;
        return Ok(());
    }

    eprintln!("symbiosis-approval must be launched by symbiosis-broker over peer-cred IPC");
    Ok(())
}
