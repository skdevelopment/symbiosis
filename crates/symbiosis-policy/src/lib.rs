//! Security-hardened policy core for Symbiosis (OWASP Agentic ASI01-10).
//!
//! This crate enforces:
//! - Compile-time sealed [`ReviewApproval`] tokens backed by [`ApprovalAuthority`]
//! - Deterministic L0 [`SafetyGate`] risk classification and obfuscation defense
//! - User-only [`ScopeGuard`] intent scoping
//! - [`PrivacyRedactor`] (Luhn cards, IBAN mod-97, API/JWT/PEM secrets) & [`SecretString`]
//! - Stateful [`CommitGuard`] anti-double-submit protection
//! - [`MemoryProvenanceGate`] enforcing `Origin::User`-only memory writes

pub mod approval;
pub mod commit_guard;
pub mod memory;
pub mod redactor;
pub mod safety_gate;
pub mod scope;

pub use approval::{ApprovalAuthority, ApprovalError, ReviewApproval};
pub use commit_guard::{CommitError, CommitGuard};
pub use memory::{MemoryEntry, MemoryError, MemoryProvenanceGate};
pub use redactor::{PrivacyRedactor, RedactionReport, SecretString};
pub use safety_gate::{SafetyDecision, SafetyGate};
pub use scope::{ScopeError, ScopeGuard};

/// Computes a lowercase hex SHA-256 digest of arbitrary input bytes.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
