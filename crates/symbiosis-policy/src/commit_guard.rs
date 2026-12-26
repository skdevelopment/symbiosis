use std::collections::HashMap;

use symbiosis_protocol::{Action, ActionKind};
use thiserror::Error;

use crate::sha256_hex;

/// Errors raised when [`CommitGuard`] blocks a duplicate consequential commit.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CommitError {
    #[error("duplicate consequential commit '{fingerprint}' blocked within cooldown window")]
    DuplicateCommitBlocked {
        fingerprint: String,
        remaining_cooldown_ms: u64,
    },
}

/// Stateful anti-double-submit guard preventing duplicate `Send`, `Pay`, or `Delete` executions
/// within a sliding fingerprint cooldown window (OWASP Agentic ASI08).
#[derive(Debug, Clone)]
pub struct CommitGuard {
    cooldown_ms: u64,
    seen: HashMap<String, u64>,
}

impl CommitGuard {
    pub fn new(cooldown_ms: u64) -> Self {
        Self {
            cooldown_ms,
            seen: HashMap::new(),
        }
    }

    /// Computes a deterministic fingerprint for a consequential action.
    pub fn fingerprint(action: &Action) -> String {
        let mut material = format!("{:?}|", action.kind);
        if let Some(target) = &action.target {
            material.push_str(&target.window_id);
            material.push('|');
            material.push_str(&target.app_name);
            material.push('|');
            if let Some(domain) = &target.domain {
                material.push_str(domain);
            }
            material.push('|');
            if let Some(label) = &target.label {
                material.push_str(label);
            }
        }
        material.push('|');
        if let Some(payload) = &action.payload {
            material.push_str(payload);
        }
        sha256_hex(material.as_bytes())
    }

    /// Checks and records an action if it is a guarded commit (`Send`, `Pay`, `Delete`).
    /// Non-commit actions always pass without recording.
    pub fn check_and_record(&mut self, action: &Action, now_ms: u64) -> Result<(), CommitError> {
        if !matches!(
            action.kind,
            ActionKind::Send | ActionKind::Pay | ActionKind::Delete
        ) {
            return Ok(());
        }

        self.prune_expired(now_ms);
        let fp = Self::fingerprint(action);
        if let Some(&recorded_at) = self.seen.get(&fp) {
            let elapsed = now_ms.saturating_sub(recorded_at);
            if elapsed < self.cooldown_ms {
                return Err(CommitError::DuplicateCommitBlocked {
                    fingerprint: fp,
                    remaining_cooldown_ms: self.cooldown_ms - elapsed,
                });
            }
        }

        self.seen.insert(fp, now_ms);
        Ok(())
    }

    fn prune_expired(&mut self, now_ms: u64) {
        self.seen
            .retain(|_, &mut recorded_at| now_ms.saturating_sub(recorded_at) < self.cooldown_ms);
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{Origin, TargetRef};

    use super::*;

    fn pay_action() -> Action {
        Action {
            id: "pay-1".to_owned(),
            kind: ActionKind::Pay,
            target: Some(TargetRef {
                window_id: "w-bank".to_owned(),
                app_name: "Firefox".to_owned(),
                domain: Some("bank.example".to_owned()),
                control_id: Some("btn-pay".to_owned()),
                label: Some("Pay $50".to_owned()),
                bounds: None,
                is_password_field: false,
            }),
            payload: Some("50.00 USD".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec!["pay".to_owned()],
        }
    }

    #[test]
    fn blocks_duplicate_payment_within_cooldown_and_allows_after_expiry() {
        let mut guard = CommitGuard::new(60_000);
        let action = pay_action();

        assert!(guard.check_and_record(&action, 1_000).is_ok());
        assert!(matches!(
            guard.check_and_record(&action, 30_000),
            Err(CommitError::DuplicateCommitBlocked {
                remaining_cooldown_ms: 31_000,
                ..
            })
        ));
        assert!(guard.check_and_record(&action, 61_000).is_ok());
    }
}
