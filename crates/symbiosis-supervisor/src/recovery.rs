//! Crash-recovery orchestrator: watches parent broker PID (or inherited pipe EOF FD on Unix),
//! replays the atomic [`InputLedger`] journal, builds explicit key-up/button-up release steps
//! for every orphaned entry, invokes platform input release, and **only clears the journal
//! after `releaser.release_all(orphaned)` succeeds**.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use symbiosis_os::{InputDriver, OwnedHeldInput, create_native_driver};
use thiserror::Error;

#[cfg(unix)]
use crate::pid_watch::wait_for_parent_fd_eof;
use crate::pid_watch::{ProcessExitReason, wait_for_process_exit};
use crate::{HeldInput, InputLedger, LedgerError};

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("input ledger error: {0}")]
    Ledger(#[from] LedgerError),
    #[error("platform release error: {0}")]
    Platform(String),
}

/// Explicit OS release step derived from an orphaned [`HeldInput`] journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ReleaseStep {
    KeyUp { scancode: u32, label: String },
    MouseButtonUp { button: u8 },
}

/// Builds the ordered key-up / button-up release plan corresponding to every orphaned
/// Symbiosis-owned [`HeldInput`] replayed from the atomic journal.
pub fn build_release_plan(orphaned: &[HeldInput]) -> Vec<ReleaseStep> {
    orphaned
        .iter()
        .map(|entry| match entry {
            HeldInput::Key { scancode, label } => ReleaseStep::KeyUp {
                scancode: *scancode,
                label: label.clone(),
            },
            HeldInput::MouseButton { button } => ReleaseStep::MouseButtonUp { button: *button },
        })
        .collect()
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

/// Converts orphaned supervisor [`HeldInput`] journal entries into Track C's
/// [`OwnedHeldInput`] descriptors for explicit per-input OS release dispatch.
pub fn to_owned_held_inputs(orphaned: &[HeldInput]) -> Vec<OwnedHeldInput> {
    orphaned
        .iter()
        .map(|entry| match entry {
            HeldInput::Key { scancode, label } => OwnedHeldInput::Key {
                scancode: *scancode,
                label: label.clone(),
            },
            HeldInput::MouseButton { button } => OwnedHeldInput::MouseButton { button: *button },
        })
        .collect()
}

/// Production releaser dispatching explicit per-entry key-up/button-up release events for every
/// orphaned journal item via [`InputDriver::release_specific_inputs`].
#[derive(Default, Clone)]
pub struct PlatformInputReleaser {
    dry_run: bool,
    driver_override: Option<Arc<dyn InputDriver>>,
}

impl std::fmt::Debug for PlatformInputReleaser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlatformInputReleaser")
            .field("dry_run", &self.dry_run)
            .field("has_driver_override", &self.driver_override.is_some())
            .finish()
    }
}

impl PlatformInputReleaser {
    pub fn new(dry_run: bool) -> Self {
        Self {
            dry_run,
            driver_override: None,
        }
    }

    /// Constructs a releaser bound to a specific [`InputDriver`] implementation (useful for
    /// deterministic cross-crate integration tests without a live display server).
    pub fn with_driver(driver: Arc<dyn InputDriver>) -> Self {
        Self {
            dry_run: false,
            driver_override: Some(driver),
        }
    }
}

impl InputReleaser for PlatformInputReleaser {
    fn release_all(&self, orphaned: &[HeldInput]) -> ReleaseFuture<'_> {
        let dry_run = self.dry_run;
        let driver_override = self.driver_override.clone();
        let plan = build_release_plan(orphaned);
        let owned_inputs = to_owned_held_inputs(orphaned);
        Box::pin(async move {
            for step in &plan {
                match step {
                    ReleaseStep::KeyUp { scancode, label } => {
                        tracing::info!(
                            scancode,
                            label = %label,
                            "dispatching explicit KeyUp release for orphaned Symbiosis key"
                        );
                    }
                    ReleaseStep::MouseButtonUp { button } => {
                        tracing::info!(
                            button,
                            "dispatching explicit MouseButtonUp release for orphaned Symbiosis button"
                        );
                    }
                }
            }

            if dry_run {
                return Ok((
                    false,
                    Some(format!(
                        "dry-run mode: skipped OS input release for {} orphaned inputs (plan: {plan:?})",
                        plan.len()
                    )),
                ));
            }

            if let Some(driver) = driver_override {
                return match driver.release_specific_inputs(&owned_inputs).await {
                    Ok(()) => {
                        let summary = if plan.is_empty() {
                            None
                        } else {
                            Some(format!(
                                "dispatched release_specific_inputs for {} orphaned inputs ({plan:?})",
                                plan.len()
                            ))
                        };
                        Ok((true, summary))
                    }
                    Err(err) => Err(RecoveryError::Platform(format!(
                        "platform release_specific_inputs failed for {} orphaned inputs: {err}",
                        plan.len()
                    ))),
                };
            }

            match create_native_driver() {
                Ok(driver) => match driver.release_specific_inputs(&owned_inputs).await {
                    Ok(()) => {
                        let summary = if plan.is_empty() {
                            None
                        } else {
                            Some(format!(
                                "dispatched release_specific_inputs for {} orphaned inputs ({plan:?})",
                                plan.len()
                            ))
                        };
                        Ok((true, summary))
                    }
                    Err(err) => Err(RecoveryError::Platform(format!(
                        "platform release_specific_inputs failed for {} orphaned inputs: {err}",
                        plan.len()
                    ))),
                },
                Err(err) => {
                    if plan.is_empty() {
                        Ok((
                            false,
                            Some(format!(
                                "native display driver unavailable ({err}); no orphaned inputs pending"
                            )),
                        ))
                    } else {
                        Err(RecoveryError::Platform(format!(
                            "native display driver unavailable ({err}) while {} orphaned inputs remain unreleased",
                            plan.len()
                        )))
                    }
                }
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

/// Watchdog coordinating parent-PID / pipe-EOF monitoring, atomic journal replay, and platform
/// input release.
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

    /// Replays the atomic `InputLedger` journal immediately, releases all Symbiosis-owned held
    /// inputs, and clears the journal only once `releaser.release_all` succeeds.
    pub async fn recover_now(&self) -> Result<RecoveryReport, RecoveryError> {
        self.execute_recovery(None, None).await
    }

    /// Watches `parent_pid` until it exits/crashes, then replays the journal and releases all
    /// Symbiosis-owned held inputs before clearing the journal.
    pub async fn watch_and_recover(
        &self,
        parent_pid: u32,
        poll_interval: Duration,
    ) -> Result<RecoveryReport, RecoveryError> {
        let reason = wait_for_process_exit(parent_pid, poll_interval).await;
        self.execute_recovery(Some(parent_pid), Some(reason)).await
    }

    /// Watches an inherited Unix parent-liveness pipe FD until EOF (immune to zombies and PID
    /// reuse), then replays the journal and releases all Symbiosis-owned held inputs.
    #[cfg(unix)]
    pub async fn watch_parent_fd_and_recover(
        &self,
        parent_fd: i32,
        watched_pid: Option<u32>,
    ) -> Result<RecoveryReport, RecoveryError> {
        let reason = wait_for_parent_fd_eof(parent_fd).await;
        self.execute_recovery(watched_pid, Some(reason)).await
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
        // Read orphaned entries WITHOUT erasing the journal yet; if platform release fails,
        // the journal remains intact on disk for retry!
        let recovered_inputs = ledger.held_inputs();
        tracing::debug!(
            watched_pid = ?watched_pid,
            exit_reason = ?exit_reason,
            orphaned_count = recovered_inputs.len(),
            "symbiosis-supervisor replayed atomic InputLedger"
        );
        let (platform_release_invoked, platform_diagnostics) =
            self.releaser.release_all(&recovered_inputs).await?;

        // Clear the on-disk journal ONLY after release_all succeeded (or in explicit dry-run /
        // empty-journal cases).
        let is_dry_run = platform_diagnostics
            .as_deref()
            .is_some_and(|d| d.starts_with("dry-run"));
        if recovered_inputs.is_empty() || platform_release_invoked || is_dry_run {
            ledger.clear_journal()?;
        }

        Ok(RecoveryReport {
            watched_pid,
            exit_reason,
            recovered_inputs,
            platform_release_invoked,
            platform_diagnostics,
        })
    }
}
