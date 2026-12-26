//! Security-hardened policy core for Symbiosis (OWASP Agentic ASI01-10).
//!
//! This crate enforces:
//! - Compile-time sealed [`ReviewApproval`] tokens backed by [`ApprovalAuthority`] (with nonce replay defense)
//! - Deterministic L0 [`SafetyGate`] risk classification and obfuscation defense
//! - Multilingual NFKC/homoglyph/zero-width/bidi normalizer and lexicons ([`normalize`])
//! - [`RecursiveShareAnalyzer`] blocking nested screen-share, OBS preview, and VNC/RDP spoofing
//! - [`SensitiveSiteGuard`] covering 90+ banking, vault, cloud-IAM, crypto, and auth surfaces
//! - User-only [`ScopeGuard`] intent scoping
//! - [`PrivacyRedactor`] (Luhn cards, IBAN mod-97, API/JWT/PEM secrets) & [`SecretString`]
//! - Stateful [`CommitGuard`] anti-double-submit protection
//! - [`MemoryProvenanceGate`] enforcing `Origin::User`-only memory writes
//! - Cryptographic Ed25519 [`SignedUpdateVerifier`] with `SemVer` monotonicity and zip-slip defense

pub mod approval;
pub mod commit_guard;
pub mod memory;
pub mod normalize;
pub mod recursive_share;
pub mod redactor;
pub mod safety_gate;
pub mod scope;
pub mod sensitive_sites;
pub mod updater;

pub use approval::{ApprovalAuthority, ApprovalError, ReviewApproval};
pub use commit_guard::{CommitError, CommitGuard};
pub use memory::{MemoryEntry, MemoryError, MemoryProvenanceGate};
pub use normalize::{
    HiddenUnicodeReport, LexiconCategory, LexiconMatch, NormalizedViews, has_mixed_script_spoof,
    match_multilingual_lexicons, normalize_all, normalize_confusables, normalize_unicode_clean,
    sanitize_for_human_display,
};
pub use recursive_share::{
    RecursiveShareAnalyzer, RecursiveShareVerdict, SharedSurface, SharedSurfaceKind,
};
pub use redactor::{PrivacyRedactor, RedactionReport, SecretString};
pub use safety_gate::{SafetyDecision, SafetyGate, SafetyVerdict, detect_dangerous_uri_scheme};
pub use scope::{ScopeError, ScopeGuard};
pub use sensitive_sites::{
    SensitiveCategory, SensitiveRule, SensitiveSiteDecision, SensitiveSiteGuard,
};
pub use symbiosis_protocol::{ApprovalProfile, SafetyPolicyConfig};
pub use updater::{
    ArchiveEntryMeta, PreReleaseIdent, ReleaseManifest, SemVer, SignedReleaseManifest,
    SignedUpdateVerifier, TrustedReleaseKey, UpdateVerificationError, VerifiedUpdate,
    decode_hex_bytes, encode_hex_lower, sign_manifest,
};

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
