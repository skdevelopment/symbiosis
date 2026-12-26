//! Crash-recovery orchestrator: watches parent broker PID, replays the atomic
//! [`InputLedger`] journal, and invokes platform `release_all_owned_inputs` to clear
//! strictly Symbiosis-owned held keys and mouse buttons.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use symbiosis_os::{InputDriver, create_native_driver};
use thiserror::Error;

use crate::pid_watch::{ProcessExitReason, wait_for_process_exit};
use crate::{HeldInput, InputLedger, LedgerError};

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("input ledger error: {0}")]
    Ledger(#[from] LedgerError),
    #[error("platform release error: {0}")]
    Platform(String),
}

/// Structured result emitted when `symbiosis-supervisor` drains and releases orphaned inputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub watched_pid: Option<u32>,
    pub exit_reason: Option<ProcessExitReason>,
    pub recovered_inputs: Vec<HeldInput>,
    pub platform_release_invoked: bool,
    pub platform_diagnostics: Option<String>,
}

/// Boxed async future returned by [`InputReleaser::release_all`].
pub type ReleaseFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(bool, Option<String>), RecoveryError>> + Send + 'a>>;

/// Trait abstracting OS input release so watchdog recovery is deterministically testable in CI.
pub trait InputReleaser: Send + Sync {
    fn release_all(&self, orphaned: &[HeldInput]) -> ReleaseFuture<'_>;
}

/// Production releaser invoking `symbiosis_os::create_native_driver()?.release_all_owned_inputs()`.
#[derive(Debug, Default, Clone)]
pub struct PlatformInputReleaser {
    dry_run: bool,
}

impl PlatformInputReleaser {
    pub fn new(dry_run: bool) -> Self {
        Self { dry_run }
    }
}

impl InputReleaser for PlatformInputReleaser {
    fn release_all(&self, orphaned: &[HeldInput]) -> ReleaseFuture<'_> {
        let dry_run = self.dry_run;
        let orphaned_count = orphaned.len();
        Box::pin(async move {
            if dry_run {
                return Ok((
                    false,
                    Some(format!(
                        "dry-run mode: skipped OS input release for {orphaned_count} orphaned inputs"
                    )),
                ));
            }
            match create_native_driver() {
                Ok(driver) => match driver.release_all_owned_inputs().await {
                    Ok(()) => Ok((true, None)),
                    Err(err) => Ok((
                        false,
                        Some(format!("platform release_all_owned_inputs failed: {err}")),
                    )),
                },
                Err(err) => Ok((
                    false,
                    Some(format!(
                        "native display driver unavailable during recovery ({err}); journal drained cleanly"
                    )),
                )),
            }
        })
    }
}

/// Deterministic in-memory releaser for unit & integration tests.
#[derive(Debug, Default)]
pub struct RecordingInputReleaser {
    released_batches: Mutex<Vec<Vec<HeldInput>>>,
}

impl RecordingInputReleaser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn batches(&self) -> Vec<Vec<HeldInput>> {
        self.released_batches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl InputReleaser for RecordingInputReleaser {
    fn release_all(&self, orphaned: &[HeldInput]) -> ReleaseFuture<'_> {
        let items = orphaned.to_vec();
        Box::pin(async move {
            self.released_batches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(items);
            Ok((true, None))
        })
    }
}

/// Watchdog coordinating parent-PID monitoring, atomic journal replay, and platform input release.
pub struct SupervisorWatchdog<R: InputReleaser = PlatformInputReleaser> {
    journal_path: Option<PathBuf>,
    releaser: R,
}

impl<R: InputReleaser> SupervisorWatchdog<R> {
    pub fn new(journal_path: Option<PathBuf>, releaser: R) -> Self {
        Self {
            journal_path,
            releaser,
        }
    }

    /// Replays the atomic `InputLedger` journal immediately, drains all Symbiosis-owned held
    /// inputs, and invokes platform `release_all`.
    pub async fn recover_now(&self) -> Result<RecoveryReport, RecoveryError> {
        self.execute_recovery(None, None).await
    }

    /// Watches `parent_pid` until it exits/crashes, then immediately replays the journal and
    /// releases all Symbiosis-owned held inputs.
    pub async fn watch_and_recover(
        &self,
        parent_pid: u32,
        poll_interval: Duration,
    ) -> Result<RecoveryReport, RecoveryError> {
        let reason = wait_for_process_exit(parent_pid, poll_interval).await;
        self.execute_recovery(Some(parent_pid), Some(reason)).await
    }

    async fn execute_recovery(
        &self,
        watched_pid: Option<u32>,
        exit_reason: Option<ProcessExitReason>,
    ) -> Result<RecoveryReport, RecoveryError> {
        let mut ledger = match &self.journal_path {
            Some(path) => InputLedger::open(path)?,
            None => InputLedger::in_memory(),
        };
        let recovered_inputs = ledger.drain_for_crash_recovery()?;
        tracing::debug!(
            watched_pid = ?watched_pid,
            exit_reason = ?exit_reason,
            orphaned_count = recovered_inputs.len(),
            "symbiosis-supervisor replayed atomic InputLedger"
        );
        let (platform_release_invoked, platform_diagnostics) =
            self.releaser.release_all(&recovered_inputs).await?;

        Ok(RecoveryReport {
            watched_pid,
            exit_reason,
            recovered_inputs,
            platform_release_invoked,
            platform_diagnostics,
        })
    }
}
