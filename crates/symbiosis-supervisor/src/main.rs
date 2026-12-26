use std::path::PathBuf;

use clap::Parser;
use symbiosis_supervisor::InputLedger;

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

    /// Drain any orphaned Symbiosis-owned held inputs and print recovery JSON.
    #[arg(long)]
    recover: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut ledger = match &cli.journal {
        Some(path) => InputLedger::open(path)?,
        None => InputLedger::in_memory(),
    };

    if cli.recover {
        let released = ledger.drain_for_crash_recovery()?;
        println!(
            "{}",
            serde_json::json!({
                "service": "symbiosis-supervisor",
                "recovered_inputs": released
            })
        );
    } else {
        println!(
            "{}",
            serde_json::json!({
                "service": "symbiosis-supervisor",
                "held_inputs": ledger.held_inputs().len()
            })
        );
    }
    Ok(())
}
