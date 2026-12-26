use clap::Parser;
use symbiosis_approval::{
    ApprovalCaptureExclusion, ApprovalIpcError, ApprovalIpcServer, ApprovalPresenter,
    ApprovalVisualStyle, IpcSecretKey, LiquidGlassApprovalPresenter, build_self_check_report,
    read_secret_from_reader,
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

    /// Bind an isolated 0600 Unix socket IPC listener inside a 0700 private directory (POSIX only).
    #[cfg(unix)]
    #[arg(long)]
    ipc_socket: Option<std::path::PathBuf>,

    /// Bind an authenticated loopback TCP IPC listener on 127.0.0.1:<port> (Windows fallback).
    #[cfg(not(unix))]
    #[arg(long)]
    ipc_port: Option<u16>,

    /// Read the 32-byte (or 64-hex) HMAC session key from inherited stdin pipe (zeroized after read).
    #[arg(long)]
    secret_stdin: bool,

    /// Read the 32-byte (or 64-hex) HMAC session key from an inherited Unix file descriptor.
    #[cfg(unix)]
    #[arg(long, conflicts_with = "secret_stdin")]
    secret_fd: Option<u32>,
}

#[cfg(unix)]
fn read_secret_from_fd(fd: u32) -> Result<IpcSecretKey, ApprovalIpcError> {
    let dev_path = format!("/dev/fd/{fd}");
    let file = std::fs::File::open(&dev_path)
        .or_else(|_| std::fs::File::open(format!("/proc/self/fd/{fd}")))
        .map_err(|err| {
            ApprovalIpcError::Io(format!("failed opening inherited secret fd {fd}: {err}"))
        })?;
    read_secret_from_reader(file)
}

fn load_session_secret(cli: &Cli) -> Result<IpcSecretKey, ApprovalIpcError> {
    if cli.secret_stdin {
        return read_secret_from_reader(std::io::stdin().lock());
    }
    #[cfg(unix)]
    if let Some(fd) = cli.secret_fd {
        return read_secret_from_fd(fd);
    }
    IpcSecretKey::generate()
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
    if let Some(socket_path) = cli.ipc_socket.clone() {
        let secret = load_session_secret(&cli)?;
        let server = ApprovalIpcServer::bind_native_unix(socket_path, secret)?;
        server.serve_forever().await?;
        return Ok(());
    }

    #[cfg(not(unix))]
    if let Some(port) = cli.ipc_port {
        let secret = load_session_secret(&cli)?;
        let server = ApprovalIpcServer::bind_native_loopback(port, secret).await?;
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
    fn cli_parses_check_self_and_rejects_plaintext_secret_hex_flag() {
        let cli = Cli::try_parse_from(["symbiosis-approval", "--check-self"])
            .expect("parse --check-self");
        assert!(cli.check_self);
        assert!(!cli.info);

        // Plaintext CLI secret flag MUST be rejected so secrets never leak via /proc/cmdline.
        let rejected =
            Cli::try_parse_from(["symbiosis-approval", "--secret-hex", &"aa".repeat(32)]);
        assert!(
            rejected.is_err(),
            "--secret-hex must be rejected to prevent /proc/cmdline exposure"
        );

        let via_stdin = Cli::try_parse_from(["symbiosis-approval", "--secret-stdin"])
            .expect("parse --secret-stdin");
        assert!(via_stdin.secret_stdin);

        let report = build_self_check_report();
        let json: serde_json::Value =
            serde_json::to_value(&report).expect("serialize report to JSON Value");
        assert_eq!(json["binary"], "symbiosis-approval");
        assert_eq!(json["capture_excluded"], false);
        assert_eq!(json["capture_exclusion"]["readback_verified"], false);
        assert_eq!(json["invariants"]["min_dwell_ms"], 350);
        assert_eq!(json["invariants"]["f8_hardware_2fa_supported"], true);
        assert_eq!(json["invariants"]["enter_space_confirm_blocked"], true);
        assert_eq!(json["invariants"]["auto_approve_on_timeout"], false);
    }
}
