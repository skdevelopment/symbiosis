use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use symbiosis_supervisor::{InputLedger, PlatformInputReleaser, SupervisorWatchdog};

#[derive(Debug, Parser)]
#[command(
    name = "symbiosis-supervisor",
    version,
    about = "Crash-recovery watchdog holding atomic InputLedger for Symbiosis"
)]
struct Cli {
    /// Path to the atomic `InputLedger` journal file.
    #[arg(long)]
    journal: Option<PathBuf>,

    /// Drain any orphaned Symbiosis-owned held inputs immediately and invoke platform `release_all`.
    #[arg(long)]
    recover: bool,

    /// Watch this broker parent PID and automatically replay & release held inputs when it exits.
    #[arg(long)]
    watch_pid: Option<u32>,

    /// Watch an inherited Unix pipe read-end FD for instant parent-exit EOF detection
    /// (immune to unreaped zombies and PID reuse).
    #[cfg(unix)]
    #[arg(long)]
    parent_fd: Option<i32>,

    /// Liveness polling interval in milliseconds (Unix `kill(pid, 0)` fallback).
    #[arg(long, default_value_t = 25)]
    poll_ms: u64,

    /// Drain journal and emit recovery JSON without invoking OS input release APIs.
    #[arg(long)]
    dry_run: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let releaser = PlatformInputReleaser::new(cli.dry_run);
    let watchdog = SupervisorWatchdog::new(cli.journal.clone(), releaser);

    #[cfg(unix)]
    if let Some(fd) = cli.parent_fd {
        let report = watchdog
            .watch_parent_fd_and_recover(fd, cli.watch_pid)
            .await?;
        println!(
            "{}",
            serde_json::json!({
                "service": "symbiosis-supervisor",
                "mode": "parent_fd",
                "report": report,
            })
        );
        return Ok(());
    }

    if let Some(pid) = cli.watch_pid {
        let report = watchdog
            .watch_and_recover(pid, Duration::from_millis(cli.poll_ms))
            .await?;
        println!(
            "{}",
            serde_json::json!({
                "service": "symbiosis-supervisor",
                "mode": "watch_pid",
                "report": report,
            })
        );
    } else if cli.recover {
        let report = watchdog.recover_now().await?;
        println!(
            "{}",
            serde_json::json!({
                "service": "symbiosis-supervisor",
                "mode": "recover",
                "report": report,
            })
        );
    } else {
        let ledger = match &cli.journal {
            Some(path) => InputLedger::open(path)?,
            None => InputLedger::in_memory(),
        };
        println!(
            "{}",
            serde_json::json!({
                "service": "symbiosis-supervisor",
                "held_inputs": ledger.held_inputs().len(),
            })
        );
    }
    Ok(())
}
