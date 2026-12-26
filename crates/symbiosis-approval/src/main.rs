use clap::Parser;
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
}

fn main() {
    let cli = Cli::parse();
    if cli.info {
        println!(
            "{}",
            serde_json::json!({
                "binary": "symbiosis-approval",
                "min_dwell_ms": MIN_APPROVAL_DWELL_MS,
                "enter_space_blocked": true,
                "auto_approve_on_timeout": false,
                "capture_excluded": true
            })
        );
    } else {
        eprintln!("symbiosis-approval must be launched by symbiosis-broker over peer-cred IPC");
    }
}
