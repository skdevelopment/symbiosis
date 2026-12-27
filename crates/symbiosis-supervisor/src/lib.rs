//! Crash-recovery watchdog holding an atomic [`InputLedger`] journal.
//!
//! Tracks strictly Symbiosis-owned held keys and mouse buttons so if `symbiosis-broker`
//! crashes or hangs, `symbiosis-supervisor` detects parent-PID termination (`kill(pid, 0)` on Unix
//! or `OpenProcess`/`WaitForSingleObject` on Windows), replays the atomic journal, and releases
//! **only** Symbiosis-owned inputs without disturbing keys physically held by the human user.

pub mod pid_watch;
pub mod recovery;

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(unix)]
pub use pid_watch::wait_for_parent_fd_eof;
pub use pid_watch::{ProcessExitReason, is_process_alive, wait_for_process_exit};
pub use recovery::{
    InputReleaser, PlatformInputReleaser, RecordingInputReleaser, RecoveryError, RecoveryReport,
    ReleaseStep, SupervisorWatchdog, build_release_plan, to_owned_held_inputs,
};

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Ownership tag distinguishing broker-injected inputs from physical user inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputOwner {
    Symbiosis,
    User,
}

/// Held input descriptor tracked in [`InputLedger`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HeldInput {
    Key { scancode: u32, label: String },
    MouseButton { button: u8 },
}

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("journal I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("journal serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LedgerSnapshot {
    held_by_symbiosis: BTreeSet<HeldInput>,
}

/// Atomic held-input journal backed by write-temp + `sync_all` + atomic rename persistence.
#[derive(Debug, Clone)]
pub struct InputLedger {
    journal_path: Option<PathBuf>,
    snapshot: LedgerSnapshot,
}

impl InputLedger {
    /// Creates an in-memory ledger (useful for tests).
    pub fn in_memory() -> Self {
        Self {
            journal_path: None,
            snapshot: LedgerSnapshot::default(),
        }
    }

    /// Opens or creates a disk-backed atomic journal at `path`.
    ///
    /// Does not delete sibling `.tmp` files so concurrent atomic writers are never disrupted.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        let snapshot = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            if raw.trim().is_empty() {
                LedgerSnapshot::default()
            } else {
                serde_json::from_str(&raw)?
            }
        } else {
            LedgerSnapshot::default()
        };
        Ok(Self {
            journal_path: Some(path),
            snapshot,
        })
    }

    /// Replays all Symbiosis-owned held inputs currently persisted at `path` without draining.
    pub fn replay_from_disk(path: impl AsRef<Path>) -> Result<Vec<HeldInput>, LedgerError> {
        let ledger = Self::open(path)?;
        Ok(ledger.held_inputs())
    }

    /// Records a press event. Only [`InputOwner::Symbiosis`] inputs enter the release ledger;
    /// physical [`InputOwner::User`] inputs are ignored so recovery never fights the user.
    pub fn record_press(&mut self, owner: InputOwner, input: HeldInput) -> Result<(), LedgerError> {
        if owner != InputOwner::Symbiosis {
            return Ok(());
        }
        self.snapshot.held_by_symbiosis.insert(input);
        self.persist_atomic()
    }

    /// Records a release event for a Symbiosis-owned input.
    pub fn record_release(
        &mut self,
        owner: InputOwner,
        input: &HeldInput,
    ) -> Result<(), LedgerError> {
        if owner != InputOwner::Symbiosis {
            return Ok(());
        }
        self.snapshot.held_by_symbiosis.remove(input);
        self.persist_atomic()
    }

    pub fn held_inputs(&self) -> Vec<HeldInput> {
        self.snapshot.held_by_symbiosis.iter().cloned().collect()
    }

    /// Atomically clears all held inputs from the journal (called strictly AFTER platform
    /// release succeeds during crash recovery).
    pub fn clear_journal(&mut self) -> Result<(), LedgerError> {
        self.snapshot.held_by_symbiosis.clear();
        self.persist_atomic()
    }

    /// Drains all Symbiosis-owned held inputs on broker crash recovery and atomically clears the journal.
    pub fn drain_for_crash_recovery(&mut self) -> Result<Vec<HeldInput>, LedgerError> {
        let to_release: Vec<HeldInput> = self.snapshot.held_by_symbiosis.iter().cloned().collect();
        self.snapshot.held_by_symbiosis.clear();
        self.persist_atomic()?;
        Ok(to_release)
    }

    fn persist_atomic(&self) -> Result<(), LedgerError> {
        let Some(path) = &self.journal_path else {
            return Ok(());
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

            match fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(LedgerError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "journal parent path must be a real directory, not a symlink",
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
                Err(err) => return Err(LedgerError::Io(err)),
            }

            let file_stem = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("input-ledger.json");
            let bytes = serde_json::to_vec_pretty(&self.snapshot)?;
            let tmp_path = unique_temp_path(parent, file_stem);

            let write_res: Result<(), std::io::Error> = (|| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp_path)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                fs::rename(&tmp_path, path)?;
                // Fsync parent directory so the atomic rename is crash-durable on POSIX.
                if let Ok(dir_handle) = fs::File::open(parent) {
                    let _ = dir_handle.sync_all();
                }
                Ok(())
            })();

            if let Err(err) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(LedgerError::Io(err));
            }
            Ok(())
        }

        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)?;
            let file_stem = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("input-ledger.json");
            let bytes = serde_json::to_vec_pretty(&self.snapshot)?;
            let tmp_path = unique_temp_path(parent, file_stem);

            let write_res: Result<(), std::io::Error> = (|| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                fs::rename(&tmp_path, path)?;
                Ok(())
            })();

            if let Err(err) = write_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(LedgerError::Io(err));
            }
            Ok(())
        }
    }
}

fn unique_temp_path(parent: &Path, base_name: &str) -> PathBuf {
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    // Mix PID, monotonic counter, and high-resolution clock entropy to avoid collisions.
    let mix = nanos ^ (u128::from(std::process::id()) << 64) ^ (u128::from(seq) << 32);
    parent.join(format!(
        ".{base_name}.{}.{seq}.{mix:016x}.tmp",
        std::process::id()
    ))
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::Duration;

    use super::*;

    #[test]
    fn tracks_only_symbiosis_owned_inputs_and_recovers_atomically() {
        let dir =
            std::env::temp_dir().join(format!("symbiosis-ledger-test-{}", std::process::id()));
        let path = dir.join("input-ledger.json");
        let _ = fs::remove_dir_all(&dir);

        let mut ledger = InputLedger::open(&path).expect("open ledger");
        let shift = HeldInput::Key {
            scancode: 42,
            label: "Shift_L".to_owned(),
        };
        let left_btn = HeldInput::MouseButton { button: 1 };
        let user_ctrl = HeldInput::Key {
            scancode: 29,
            label: "Control_L".to_owned(),
        };

        ledger
            .record_press(InputOwner::Symbiosis, shift.clone())
            .expect("press shift");
        ledger
            .record_press(InputOwner::Symbiosis, left_btn.clone())
            .expect("press btn");
        ledger
            .record_press(InputOwner::User, user_ctrl.clone())
            .expect("ignore user ctrl");

        // Verify replay before drain sees exact 2 inputs
        let replayed = InputLedger::replay_from_disk(&path).expect("replay");
        assert_eq!(replayed.len(), 2);

        // Simulate supervisor reopening journal after broker crash.
        let mut recovered = InputLedger::open(&path).expect("reopen ledger");
        let to_release = recovered
            .drain_for_crash_recovery()
            .expect("drain recovery");
        assert_eq!(to_release.len(), 2);
        assert!(to_release.contains(&shift));
        assert!(to_release.contains(&left_btn));
        assert!(!to_release.contains(&user_ctrl));
        assert_eq!(recovered.held_inputs(), Vec::<HeldInput>::new());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn watchdog_detects_child_exit_replays_journal_and_releases_inputs() {
        let dir = std::env::temp_dir().join(format!(
            "symbiosis-watchdog-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join("input-ledger.json");
        let _ = fs::remove_dir_all(&dir);

        let mut ledger = InputLedger::open(&path).expect("open ledger");
        let alt = HeldInput::Key {
            scancode: 56,
            label: "Alt_L".to_owned(),
        };
        ledger
            .record_press(InputOwner::Symbiosis, alt.clone())
            .expect("record alt press");

        // Spawn a short-lived dummy process representing a crashing broker.
        #[cfg(unix)]
        let mut child = Command::new("sh")
            .args(["-c", "sleep 0.05"])
            .spawn()
            .expect("spawn short-lived child");
        #[cfg(windows)]
        let mut child = Command::new("cmd")
            .args(["/C", "ping -n 1 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn short-lived child");

        let child_pid = child.id();
        // Reap the child in background so Unix zombies do not remain alive to kill(pid, 0).
        let reaper = std::thread::spawn(move || {
            let _ = child.wait();
        });

        let releaser = RecordingInputReleaser::new();
        let watchdog = SupervisorWatchdog::new(Some(path.clone()), releaser);
        let report = watchdog
            .watch_and_recover(child_pid, Duration::from_millis(10))
            .await
            .expect("watch and recover");

        reaper.join().expect("join reaper");

        assert_eq!(report.watched_pid, Some(child_pid));
        assert!(matches!(
            report.exit_reason,
            Some(ProcessExitReason::Exited | ProcessExitReason::AlreadyDead)
        ));
        assert_eq!(report.recovered_inputs, vec![alt]);
        assert!(report.platform_release_invoked);
        assert_eq!(
            InputLedger::replay_from_disk(&path).expect("replay empty"),
            Vec::<HeldInput>::new()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    struct FailingInputReleaser;

    impl InputReleaser for FailingInputReleaser {
        fn release_all(&self, _orphaned: &[HeldInput]) -> recovery::ReleaseFuture<'_> {
            Box::pin(async {
                Err(RecoveryError::Platform(
                    "simulated OS release failure".to_owned(),
                ))
            })
        }
    }

    #[tokio::test]
    async fn recovery_preserves_journal_on_release_failure_and_builds_explicit_release_plan() {
        let dir = std::env::temp_dir().join(format!(
            "symbiosis-journal-durability-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join("input-ledger.json");
        let _ = fs::remove_dir_all(&dir);

        let mut ledger = InputLedger::open(&path).expect("open ledger");
        let shift = HeldInput::Key {
            scancode: 42,
            label: "Shift_L".to_owned(),
        };
        let btn = HeldInput::MouseButton { button: 1 };
        ledger
            .record_press(InputOwner::Symbiosis, shift.clone())
            .expect("press shift");
        ledger
            .record_press(InputOwner::Symbiosis, btn.clone())
            .expect("press btn");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::symlink_metadata(&path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "journal file MUST be 0600");
            let dir_mode = fs::symlink_metadata(&dir)
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "journal parent dir MUST be 0700");
        }

        // Verify sibling .json.tmp file is NOT blindly deleted by InputLedger::open().
        let sibling_tmp = path.with_extension("json.tmp");
        fs::write(&sibling_tmp, b"other-writer").expect("write sibling tmp");
        let _reopened = InputLedger::open(&path).expect("reopen");
        assert!(
            sibling_tmp.exists(),
            "open() must not delete another writer's tmp file"
        );

        // Verify build_release_plan maps every orphaned entry explicitly.
        let plan = build_release_plan(&[shift.clone(), btn.clone()]);
        assert_eq!(
            plan,
            vec![
                ReleaseStep::KeyUp {
                    scancode: 42,
                    label: "Shift_L".to_owned()
                },
                ReleaseStep::MouseButtonUp { button: 1 }
            ]
        );

        // When releaser.release_all fails, journal MUST NOT be erased!
        let failing_watchdog = SupervisorWatchdog::new(Some(path.clone()), FailingInputReleaser);
        assert!(failing_watchdog.recover_now().await.is_err());
        let still_on_disk = InputLedger::replay_from_disk(&path).expect("replay after fail");
        assert_eq!(still_on_disk.len(), 2);

        // Once a working releaser succeeds, journal IS cleared.
        let ok_releaser = RecordingInputReleaser::new();
        let ok_watchdog = SupervisorWatchdog::new(Some(path.clone()), ok_releaser);
        let report = ok_watchdog.recover_now().await.expect("recover ok");
        assert_eq!(report.recovered_inputs.len(), 2);
        assert_eq!(
            InputLedger::replay_from_disk(&path).expect("replay empty"),
            Vec::<HeldInput>::new()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(unsafe_code)]
    async fn parent_fd_eof_triggers_immediate_recovery() {
        let mut fds = [0_i32; 2];
        // SAFETY: `fds` is a valid 2-element i32 array for `libc::pipe`.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let read_fd = fds[0];
        let write_fd = fds[1];

        let dir = std::env::temp_dir().join(format!(
            "symbiosis-parent-fd-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join("input-ledger.json");
        let _ = fs::remove_dir_all(&dir);

        let mut ledger = InputLedger::open(&path).expect("open ledger");
        let ctrl = HeldInput::Key {
            scancode: 29,
            label: "Control_L".to_owned(),
        };
        ledger
            .record_press(InputOwner::Symbiosis, ctrl.clone())
            .expect("record ctrl");

        // Simulate broker crashing by closing the write end after 30 ms.
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            // SAFETY: Closes the write end of our test pipe once.
            unsafe {
                libc::close(write_fd);
            }
        });

        let releaser = RecordingInputReleaser::new();
        let watchdog = SupervisorWatchdog::new(Some(path.clone()), releaser);
        let report = watchdog
            .watch_parent_fd_and_recover(read_fd, Some(std::process::id()))
            .await
            .expect("parent_fd recovery");

        closer.join().expect("join closer");
        assert_eq!(report.exit_reason, Some(ProcessExitReason::Exited));
        assert_eq!(report.recovered_inputs, vec![ctrl]);
        assert!(report.platform_release_invoked);
        assert_eq!(
            InputLedger::replay_from_disk(&path).expect("cleared"),
            Vec::<HeldInput>::new()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn platform_input_releaser_invokes_release_specific_inputs_with_exact_drained_entries() {
        use std::sync::Arc;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use symbiosis_os::{InputDriver, OsError, OwnedHeldInput};
        use symbiosis_protocol::{Action, Point};

        struct RecordingSpecificDriver {
            specific_batches: Mutex<Vec<Vec<OwnedHeldInput>>>,
            fallback_all_calls: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl InputDriver for RecordingSpecificDriver {
            async fn execute(&self, _action: &Action) -> Result<(), OsError> {
                Ok(())
            }
            async fn move_cursor(&self, _point: Point) -> Result<(), OsError> {
                Ok(())
            }
            async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
                self.fallback_all_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn release_specific_inputs(
                &self,
                inputs: &[OwnedHeldInput],
            ) -> Result<(), OsError> {
                self.specific_batches
                    .lock()
                    .expect("lock")
                    .push(inputs.to_vec());
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "symbiosis-specific-release-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let path = dir.join("input-ledger.json");
        let _ = fs::remove_dir_all(&dir);

        let mut ledger = InputLedger::open(&path).expect("open ledger");
        let shift = HeldInput::Key {
            scancode: 42,
            label: "Shift_L".to_owned(),
        };
        let btn = HeldInput::MouseButton { button: 1 };
        ledger
            .record_press(InputOwner::Symbiosis, shift.clone())
            .expect("press shift");
        ledger
            .record_press(InputOwner::Symbiosis, btn.clone())
            .expect("press btn");

        let driver = Arc::new(RecordingSpecificDriver {
            specific_batches: Mutex::new(Vec::new()),
            fallback_all_calls: AtomicUsize::new(0),
        });
        let releaser =
            PlatformInputReleaser::with_driver(Arc::clone(&driver) as Arc<dyn InputDriver>);
        let watchdog = SupervisorWatchdog::new(Some(path.clone()), releaser);
        let report = watchdog.recover_now().await.expect("recover now");

        assert!(report.platform_release_invoked);
        assert_eq!(driver.fallback_all_calls.load(Ordering::SeqCst), 0);
        let batches = driver.specific_batches.lock().expect("lock").clone();
        assert_eq!(batches.len(), 1);
        assert_eq!(
            batches[0],
            vec![
                OwnedHeldInput::Key {
                    scancode: 42,
                    label: "Shift_L".to_owned(),
                },
                OwnedHeldInput::MouseButton { button: 1 },
            ]
        );
        assert_eq!(
            InputLedger::replay_from_disk(&path).expect("cleared"),
            Vec::<HeldInput>::new()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
