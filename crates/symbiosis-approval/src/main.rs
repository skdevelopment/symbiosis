use clap::Parser;
use symbiosis_approval::{
    ApprovalCaptureExclusion, ApprovalIpcServer, ApprovalPresenter, ApprovalVisualStyle,
    IpcSecretKey, LiquidGlassApprovalPresenter, build_self_check_report,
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

    /// Run self-diagnostics verifying capture-exclusion capability and dwell/2FA invariants as JSON.
    #[arg(long)]
    check_self: bool,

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
    if cli.check_self {
        let report = build_self_check_report();
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_check_self_diagnostic_flag() {
        let cli = Cli::try_parse_from(["symbiosis-approval", "--check-self"])
            .expect("parse --check-self");
        assert!(cli.check_self);
        assert!(!cli.info);

        let report = build_self_check_report();
        let json: serde_json::Value =
            serde_json::to_value(&report).expect("serialize report to JSON Value");
        assert_eq!(json["binary"], "symbiosis-approval");
        assert_eq!(json["capture_excluded"], true);
        assert_eq!(json["invariants"]["min_dwell_ms"], 350);
        assert_eq!(json["invariants"]["f8_hardware_2fa_supported"], true);
        assert_eq!(json["invariants"]["enter_space_confirm_blocked"], true);
        assert_eq!(json["invariants"]["auto_approve_on_timeout"], false);
    }
}
