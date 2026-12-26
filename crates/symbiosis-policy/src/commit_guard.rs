use std::collections::HashMap;
use std::fmt::Write as _;

use symbiosis_protocol::{Action, ActionKind};
use thiserror::Error;

use crate::normalize::{LexiconCategory, match_multilingual_lexicons, normalize_confusables};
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

const COMMIT_SEMANTIC_TAGS: &[&str] = &[
    "send", "pay", "payment", "purchase", "checkout", "wire", "delete", "shell",
];

const COMMIT_LABEL_KEYWORDS: &[&str] = &[
    "send",
    "pay",
    "pay now",
    "confirm payment",
    "place order",
    "wire transfer",
    "delete",
    "delete permanently",
    "delete account",
    "remove permanently",
    "submit",
];

/// Stateful anti-double-submit guard preventing duplicate `Send`, `Pay`, `Delete`,
/// `ShellCommand`, and consequential GUI `Click` commits within a sliding fingerprint cooldown
/// window (OWASP Agentic ASI08).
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

    /// Computes a deterministic, confusable-normalized, length-prefixed fingerprint for a
    /// consequential action so whitespace/casing drift and delimiter collisions cannot bypass
    /// double-submit protection.
    pub fn fingerprint(action: &Action) -> String {
        let mut material = String::new();
        push_lp(&mut material, &format!("{:?}", action.kind));
        if let Some(target) = &action.target {
            push_lp(&mut material, target.window_id.trim());
            push_lp(&mut material, &normalize_confusables(&target.app_name));
            push_lp(
                &mut material,
                target
                    .domain
                    .as_deref()
                    .map(normalize_confusables)
                    .as_deref()
                    .unwrap_or(""),
            );
            push_lp(
                &mut material,
                target.control_id.as_deref().map_or("", str::trim),
            );
            push_lp(
                &mut material,
                target
                    .label
                    .as_deref()
                    .map(normalize_confusables)
                    .as_deref()
                    .unwrap_or(""),
            );
        } else {
            for _ in 0..5 {
                push_lp(&mut material, "");
            }
        }
        push_lp(
            &mut material,
            action
                .payload
                .as_deref()
                .map(normalize_confusables)
                .as_deref()
                .unwrap_or(""),
        );
        sha256_hex(material.as_bytes())
    }

    /// Returns true if `action` represents a guarded commit (`Send`, `Pay`, `Delete`,
    /// `ShellCommand`, or a consequential GUI `Click`/`DoubleClick` with commit tags or labels).
    pub fn is_guarded_commit(action: &Action) -> bool {
        if matches!(
            action.kind,
            ActionKind::Send | ActionKind::Pay | ActionKind::Delete | ActionKind::ShellCommand
        ) {
            return true;
        }
        if matches!(action.kind, ActionKind::Click | ActionKind::DoubleClick) {
            if action.semantic_tags.iter().any(|tag| {
                let norm = normalize_confusables(tag);
                COMMIT_SEMANTIC_TAGS.contains(&norm.as_str())
            }) {
                return true;
            }
            if let Some(label) = action.target.as_ref().and_then(|t| t.label.as_deref()) {
                let norm = normalize_confusables(label);
                if COMMIT_LABEL_KEYWORDS
                    .iter()
                    .any(|kw| contains_word_phrase(&norm, kw))
                {
                    return true;
                }
                if match_multilingual_lexicons(label).iter().any(|m| {
                    matches!(
                        m.category,
                        LexiconCategory::Send | LexiconCategory::Pay | LexiconCategory::Destructive
                    )
                }) {
                    return true;
                }
            }
        }
        false
    }

    /// Checks and records an action if it is a guarded commit (`Send`, `Pay`, `Delete`,
    /// `ShellCommand`, or consequential GUI `Click`). Non-commit actions always pass.
    pub fn check_and_record(&mut self, action: &Action, now_ms: u64) -> Result<(), CommitError> {
        if !Self::is_guarded_commit(action) {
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

fn push_lp(out: &mut String, field: &str) {
    let _ = write!(out, "{}:{field}|", field.len());
}

fn contains_word_phrase(haystack: &str, phrase: &str) -> bool {
    if haystack.is_empty() || phrase.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(phrase) {
        let abs_start = start + rel;
        let abs_end = abs_start + phrase.len();
        let left_ok = abs_start == 0
            || !haystack[..abs_start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let right_ok = abs_end == haystack.len()
            || !haystack[abs_end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if left_ok && right_ok {
            return true;
        }
        start = abs_start + phrase.chars().next().map_or(1, char::len_utf8);
    }
    false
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

    #[test]
    fn guards_consequential_click_and_shell_commits_and_normalizes_whitespace_casing() {
        let mut guard = CommitGuard::new(60_000);

        let click_pay = Action {
            id: "click-pay-1".to_owned(),
            kind: ActionKind::Click,
            target: Some(TargetRef {
                window_id: "w-shop".to_owned(),
                app_name: "Firefox".to_owned(),
                domain: Some("shop.example".to_owned()),
                control_id: Some("btn-checkout".to_owned()),
                label: Some("Pay $499".to_owned()),
                bounds: None,
                is_password_field: false,
            }),
            payload: Some("  499.00 USD ".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec![],
        };
        assert!(guard.check_and_record(&click_pay, 1_000).is_ok());

        // Whitespace/casing drift on duplicate click must still be blocked!
        let mut click_pay_drift = click_pay.clone();
        click_pay_drift.target.as_mut().unwrap().label = Some("  PAY   $499  ".to_owned());
        click_pay_drift.payload = Some("499.00 usd".to_owned());
        assert!(matches!(
            guard.check_and_record(&click_pay_drift, 5_000),
            Err(CommitError::DuplicateCommitBlocked { .. })
        ));

        // Different control_id produces a distinct fingerprint.
        let mut diff_ctrl = click_pay;
        diff_ctrl.target.as_mut().unwrap().control_id = Some("btn-checkout-2".to_owned());
        assert_ne!(
            CommitGuard::fingerprint(&click_pay_drift),
            CommitGuard::fingerprint(&diff_ctrl)
        );

        // ShellCommand is also guarded against duplicate submission.
        let shell = Action {
            id: "sh-1".to_owned(),
            kind: ActionKind::ShellCommand,
            target: None,
            payload: Some("git push origin main".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec![],
        };
        assert!(guard.check_and_record(&shell, 2_000).is_ok());
        assert!(matches!(
            guard.check_and_record(&shell, 10_000),
            Err(CommitError::DuplicateCommitBlocked { .. })
        ));
    }
}
