//! Crash-recovery watchdog holding an atomic [`InputLedger`] journal.
//!
//! Tracks strictly Symbiosis-owned held keys and mouse buttons so if `symbiosis-broker`
//! crashes or hangs, `symbiosis-supervisor` releases **only** Symbiosis-owned inputs
//! without disturbing keys physically held by the human user.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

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

/// Atomic held-input journal backed by write-temp + rename persistence.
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
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref().to_path_buf();
        let snapshot = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            serde_json::from_str(&raw)?
        } else {
            LedgerSnapshot::default()
        };
        Ok(Self {
            journal_path: Some(path),
            snapshot,
        })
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
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.snapshot)?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
}
