//! Cryptographic Ed25519 signed update verifier (`SignedUpdateVerifier`) with strict
//! `SemVer` monotonicity, pre-extraction SHA-256 + exact byte-size checks, fail-closed
//! key pinning, and zero-zip-slip archive path validation (OWASP Agentic ASI04).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Domain separation prefix included in every signed release manifest payload.
pub const RELEASE_MANIFEST_DOMAIN_V1: &str = "symbiosis-release-manifest-v1";

/// Structured release manifest signed by an offline Ed25519 release key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub channel: String,
    pub platform: String,
    pub artifact_name: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub key_id: String,
    pub published_at: String,
}

impl ReleaseManifest {
    /// Serializes this manifest into deterministic, domain-separated canonical bytes
    /// for Ed25519 signing and verification.
    ///
    /// Rejects empty fields or fields containing control characters (`\r`, `\n`, `\0`)
    /// so field boundaries can never be smuggled or reordered.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, UpdateVerificationError> {
        validate_manifest_field("version", &self.version)?;
        validate_manifest_field("channel", &self.channel)?;
        validate_manifest_field("platform", &self.platform)?;
        validate_manifest_field("artifact_name", &self.artifact_name)?;
        validate_manifest_field("sha256_hex", &self.sha256_hex)?;
        validate_manifest_field("key_id", &self.key_id)?;
        validate_manifest_field("published_at", &self.published_at)?;

        if self.size_bytes == 0 {
            return Err(UpdateVerificationError::MalformedManifest(
                "size_bytes must be greater than zero".to_owned(),
            ));
        }

        validate_artifact_filename(&self.artifact_name)?;
        let digest_bytes = decode_sha256_hex(&self.sha256_hex)?;
        let sha256_lower = encode_hex_lower(&digest_bytes);

        let canonical = format!(
            "{RELEASE_MANIFEST_DOMAIN_V1}\n\
             version={}\n\
             channel={}\n\
             platform={}\n\
             artifact_name={}\n\
             sha256_hex={sha256_lower}\n\
             size_bytes={}\n\
             key_id={}\n\
             published_at={}\n",
            self.version,
            self.channel,
            self.platform,
            self.artifact_name,
            self.size_bytes,
            self.key_id,
            self.published_at,
        );
        Ok(canonical.into_bytes())
    }
}

/// Signed envelope pairing a [`ReleaseManifest`] with its 64-byte hex-encoded Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    pub manifest: ReleaseManifest,
    pub signature_hex: String,
}

/// Pinned Ed25519 public key entry inside a trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedReleaseKey {
    pub key_id: String,
    pub public_key_hex: String,
    #[serde(default)]
    pub revoked: bool,
}

impl TrustedReleaseKey {
    /// Creates an active (non-revoked) trusted Ed25519 release key from raw 32-byte public key.
    pub fn from_bytes(key_id: impl Into<String>, public_key_bytes: [u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            public_key_hex: encode_hex_lower(&public_key_bytes),
            revoked: false,
        }
    }

    /// Creates an active trusted key from a hex-encoded 32-byte Ed25519 public key.
    pub fn from_hex(key_id: impl Into<String>, public_key_hex: impl Into<String>) -> Self {
        Self {
            key_id: key_id.into(),
            public_key_hex: public_key_hex.into(),
            revoked: false,
        }
    }

    /// Marks this key as revoked (retained in the trust store so revoked keys produce an
    /// explicit [`UpdateVerificationError::RevokedKey`] rather than silently looking unknown).
    #[must_use]
    pub fn revoked(mut self) -> Self {
        self.revoked = true;
        self
    }
}

/// Archive entry metadata checked before extracting any file, symlink, or hardlink to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntryMeta {
    pub path: String,
    pub symlink_target: Option<String>,
    #[serde(default)]
    pub hardlink_target: Option<String>,
}

/// Cryptographically verified update artifact ready for staging/extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdate {
    pub manifest: ReleaseManifest,
    pub parsed_version: SemVer,
    pub sha256: [u8; 32],
    pub verified_by_key_id: String,
}

/// `SemVer` 2.0.0 pre-release identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReleaseIdent {
    Numeric(u64),
    AlphaNumeric(String),
}

impl Ord for PreReleaseIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            // SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
            (Self::Numeric(_), Self::AlphaNumeric(_)) => Ordering::Less,
            (Self::AlphaNumeric(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNumeric(a), Self::AlphaNumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreReleaseIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PreReleaseIdent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric(n) => write!(f, "{n}"),
            Self::AlphaNumeric(s) => f.write_str(s),
        }
    }
}

/// Strict `SemVer` 2.0.0 version supporting monotonic upgrade verification.
#[derive(Debug, Clone)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre_release: Vec<PreReleaseIdent>,
    pub build_metadata: Option<String>,
}

impl SemVer {
    /// Parses a `SemVer` 2.0.0 string (accepting an optional single leading `'v'`).
    pub fn parse(raw: &str) -> Result<Self, UpdateVerificationError> {
        let trimmed = raw.strip_prefix('v').unwrap_or(raw);
        if trimmed.is_empty() || !trimmed.is_ascii() {
            return Err(UpdateVerificationError::InvalidSemVer(raw.to_owned()));
        }

        let (without_build, build_metadata) = match trimmed.split_once('+') {
            Some((left, build)) => {
                if build.is_empty()
                    || !build.split('.').all(|part| {
                        !part.is_empty()
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return Err(UpdateVerificationError::InvalidSemVer(raw.to_owned()));
                }
                (left, Some(build.to_owned()))
            }
            None => (trimmed, None),
        };

        let (core, pre_release) = match without_build.split_once('-') {
            Some((left, pre)) => {
                if pre.is_empty() {
                    return Err(UpdateVerificationError::InvalidSemVer(raw.to_owned()));
                }
                let mut idents = Vec::new();
                for part in pre.split('.') {
                    if part.is_empty()
                        || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return Err(UpdateVerificationError::InvalidSemVer(raw.to_owned()));
                    }
                    if part.bytes().all(|b| b.is_ascii_digit()) {
                        if part.len() > 1 && part.starts_with('0') {
                            return Err(UpdateVerificationError::InvalidSemVer(raw.to_owned()));
                        }
                        let num = part
                            .parse::<u64>()
                            .map_err(|_| UpdateVerificationError::InvalidSemVer(raw.to_owned()))?;
                        idents.push(PreReleaseIdent::Numeric(num));
                    } else {
                        idents.push(PreReleaseIdent::AlphaNumeric(part.to_owned()));
                    }
                }
                (left, idents)
            }
            None => (without_build, Vec::new()),
        };

        let mut parts = core.split('.');
        let (Some(maj_s), Some(min_s), Some(pat_s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(UpdateVerificationError::InvalidSemVer(raw.to_owned()));
        };

        let major = parse_semver_u64(maj_s, raw)?;
        let minor = parse_semver_u64(min_s, raw)?;
        let patch = parse_semver_u64(pat_s, raw)?;

        Ok(Self {
            major,
            minor,
            patch,
            pre_release,
            build_metadata,
        })
    }
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for SemVer {}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.pre_release.is_empty(), other.pre_release.is_empty()) {
                    (true, true) => Ordering::Equal,
                    // SemVer 2.0.0 §11.3: a normal version has higher precedence than a pre-release.
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.pre_release.cmp(&other.pre_release),
                },
            )
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre_release.is_empty() {
            f.write_str("-")?;
            for (i, ident) in self.pre_release.iter().enumerate() {
                if i > 0 {
                    f.write_str(".")?;
                }
                write!(f, "{ident}")?;
            }
        }
        if let Some(build) = &self.build_metadata {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

/// Errors returned by [`SignedUpdateVerifier`] on any cryptographic, policy, or path violation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UpdateVerificationError {
    #[error("trusted update key store is empty or has no active keys (fail-closed)")]
    EmptyTrustStore,
    #[error("invalid trusted key '{key_id}': {reason}")]
    InvalidTrustedKey { key_id: String, reason: String },
    #[error("duplicate trusted key id '{0}'")]
    DuplicateKeyId(String),
    #[error("unknown release signing key id '{0}'")]
    UnknownKeyId(String),
    #[error("release signing key id '{0}' has been revoked")]
    RevokedKey(String),
    #[error("malformed release manifest: {0}")]
    MalformedManifest(String),
    #[error("malformed hex encoding for {field}: {reason}")]
    InvalidHex { field: &'static str, reason: String },
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("invalid SemVer string '{0}'")]
    InvalidSemVer(String),
    #[error(
        "downgrade or replay blocked: candidate {candidate} is not strictly newer than current {current}"
    )]
    DowngradeBlocked { current: String, candidate: String },
    #[error("platform mismatch: expected '{expected}', manifest targeted '{actual}'")]
    PlatformMismatch { expected: String, actual: String },
    #[error("channel mismatch: expected '{expected}', manifest targeted '{actual}'")]
    ChannelMismatch { expected: String, actual: String },
    #[error(
        "artifact byte size mismatch: manifest declares {expected} bytes, received {actual} bytes"
    )]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("artifact SHA-256 digest mismatch (tampered or corrupted download)")]
    DigestMismatch,
    #[error("unsafe archive path rejected (zip-slip defense): '{path}' ({reason})")]
    UnsafeArchivePath { path: String, reason: String },
    #[error("failed to parse trust store JSON: {0}")]
    TrustStoreJson(String),
}

#[derive(Debug, Clone)]
struct StoredKey {
    verifying_key: VerifyingKey,
    revoked: bool,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum TrustStoreJsonFormat {
    List(Vec<TrustedReleaseKey>),
    Wrapped { keys: Vec<TrustedReleaseKey> },
}

/// Pure-Rust Ed25519 release update verifier enforcing fail-closed key pinning, strict
/// `SemVer` monotonicity, pre-extraction SHA-256 + byte-size verification, and zip-slip rejection.
#[derive(Debug, Clone)]
pub struct SignedUpdateVerifier {
    keys: BTreeMap<String, StoredKey>,
}

impl SignedUpdateVerifier {
    /// Builds a verifier from a pinned set of trusted Ed25519 public keys.
    ///
    /// Fails closed with [`UpdateVerificationError::EmptyTrustStore`] if `trusted_keys` is
    /// empty or if every key in the list is revoked.
    pub fn new(trusted_keys: Vec<TrustedReleaseKey>) -> Result<Self, UpdateVerificationError> {
        if trusted_keys.is_empty() {
            return Err(UpdateVerificationError::EmptyTrustStore);
        }

        let mut keys = BTreeMap::new();
        let mut active_count = 0usize;

        for entry in trusted_keys {
            if entry.key_id.trim().is_empty() {
                return Err(UpdateVerificationError::InvalidTrustedKey {
                    key_id: entry.key_id,
                    reason: "key_id must not be empty".to_owned(),
                });
            }
            if keys.contains_key(&entry.key_id) {
                return Err(UpdateVerificationError::DuplicateKeyId(entry.key_id));
            }
            let raw_bytes = decode_hex_bytes(&entry.public_key_hex, "public_key_hex")?;
            let key_array: [u8; 32] =
                raw_bytes
                    .try_into()
                    .map_err(|_| UpdateVerificationError::InvalidTrustedKey {
                        key_id: entry.key_id.clone(),
                        reason: "Ed25519 public key must be exactly 32 bytes (64 hex chars)"
                            .to_owned(),
                    })?;
            let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|err| {
                UpdateVerificationError::InvalidTrustedKey {
                    key_id: entry.key_id.clone(),
                    reason: err.to_string(),
                }
            })?;
            if verifying_key.is_weak() {
                return Err(UpdateVerificationError::InvalidTrustedKey {
                    key_id: entry.key_id.clone(),
                    reason: "rejected weak/small-order Ed25519 public key".to_owned(),
                });
            }
            if !entry.revoked {
                active_count += 1;
            }
            keys.insert(
                entry.key_id,
                StoredKey {
                    verifying_key,
                    revoked: entry.revoked,
                },
            );
        }

        if active_count == 0 {
            return Err(UpdateVerificationError::EmptyTrustStore);
        }

        Ok(Self { keys })
    }

    /// Parses a JSON trust store (`[TrustedReleaseKey, ...]` or `{ "keys": [...] }`).
    ///
    /// Fails closed if the JSON parses to an empty key list (defending directly against the
    /// empty `update_keys.json` vulnerability found in unhardened updaters).
    pub fn from_json_trust_store(json: &str) -> Result<Self, UpdateVerificationError> {
        let parsed: TrustStoreJsonFormat = serde_json::from_str(json)
            .map_err(|err| UpdateVerificationError::TrustStoreJson(err.to_string()))?;
        let keys = match parsed {
            TrustStoreJsonFormat::List(list) => list,
            TrustStoreJsonFormat::Wrapped { keys } => keys,
        };
        Self::new(keys)
    }

    /// Returns the number of active (non-revoked) pinned signing keys.
    pub fn active_key_count(&self) -> usize {
        self.keys.values().filter(|k| !k.revoked).count()
    }

    /// Verifies the Ed25519 signature over the canonical encoding of `manifest` using strict
    /// verification (`verify_strict`) against the pinned key identified by `manifest.key_id`.
    pub fn verify_manifest_signature(
        &self,
        manifest: &ReleaseManifest,
        signature_hex: &str,
    ) -> Result<SemVer, UpdateVerificationError> {
        if self.active_key_count() == 0 {
            return Err(UpdateVerificationError::EmptyTrustStore);
        }

        let canonical = manifest.canonical_signing_bytes()?;
        let parsed_version = SemVer::parse(&manifest.version)?;

        let stored = self
            .keys
            .get(&manifest.key_id)
            .ok_or_else(|| UpdateVerificationError::UnknownKeyId(manifest.key_id.clone()))?;
        if stored.revoked {
            return Err(UpdateVerificationError::RevokedKey(manifest.key_id.clone()));
        }

        let sig_bytes = decode_hex_bytes(signature_hex, "signature_hex")?;
        let sig_array: [u8; 64] =
            sig_bytes
                .try_into()
                .map_err(|_| UpdateVerificationError::InvalidHex {
                    field: "signature_hex",
                    reason: "Ed25519 signature must be exactly 64 bytes (128 hex chars)".to_owned(),
                })?;
        let signature = Signature::from_bytes(&sig_array);

        stored
            .verifying_key
            .verify_strict(&canonical, &signature)
            .map_err(|_| UpdateVerificationError::InvalidSignature)?;

        Ok(parsed_version)
    }

    /// Performs full pre-extraction verification of a signed release update:
    /// 1. Ed25519 strict signature check against pinned trust store.
    /// 2. Exact platform match (and optional channel match).
    /// 3. Strict `SemVer` monotonicity (`manifest.version > current_version`, blocking downgrades
    ///    and equal-version replays unconditionally in production).
    /// 4. Exact byte-size check against `manifest.size_bytes`.
    /// 5. Constant-time SHA-256 verification of `artifact_bytes` against `manifest.sha256_hex`.
    pub fn verify_update(
        &self,
        current_version: &str,
        expected_platform: &str,
        expected_channel: Option<&str>,
        signed: &SignedReleaseManifest,
        artifact_bytes: &[u8],
    ) -> Result<VerifiedUpdate, UpdateVerificationError> {
        let candidate_version =
            self.verify_manifest_signature(&signed.manifest, &signed.signature_hex)?;

        if signed.manifest.platform != expected_platform {
            return Err(UpdateVerificationError::PlatformMismatch {
                expected: expected_platform.to_owned(),
                actual: signed.manifest.platform.clone(),
            });
        }

        if let Some(channel) = expected_channel
            && signed.manifest.channel != channel
        {
            return Err(UpdateVerificationError::ChannelMismatch {
                expected: channel.to_owned(),
                actual: signed.manifest.channel.clone(),
            });
        }

        let installed_version = SemVer::parse(current_version)?;
        if candidate_version <= installed_version {
            return Err(UpdateVerificationError::DowngradeBlocked {
                current: installed_version.to_string(),
                candidate: candidate_version.to_string(),
            });
        }

        let actual_size = u64::try_from(artifact_bytes.len()).unwrap_or(u64::MAX);
        if actual_size != signed.manifest.size_bytes {
            return Err(UpdateVerificationError::SizeMismatch {
                expected: signed.manifest.size_bytes,
                actual: actual_size,
            });
        }

        let expected_sha256 = decode_sha256_hex(&signed.manifest.sha256_hex)?;
        let computed: [u8; 32] = Sha256::digest(artifact_bytes).into();
        if !bool::from(computed.ct_eq(&expected_sha256)) {
            return Err(UpdateVerificationError::DigestMismatch);
        }

        Ok(VerifiedUpdate {
            manifest: signed.manifest.clone(),
            parsed_version: candidate_version,
            sha256: computed,
            verified_by_key_id: signed.manifest.key_id.clone(),
        })
    }

    /// Validates a single archive entry path (and optional symlink target) before extraction,
    /// rejecting path traversal (`..`), absolute paths, Windows drive/UNC prefixes, NUL bytes,
    /// and symlinks escaping `extract_root` (zero zip-slip).
    pub fn verify_archive_entry_path(
        extract_root: &Path,
        entry_path: &str,
        symlink_target: Option<&str>,
    ) -> Result<PathBuf, UpdateVerificationError> {
        let rel_segments = parse_safe_relative_segments(entry_path)?;
        if rel_segments.is_empty() {
            return Err(UpdateVerificationError::UnsafeArchivePath {
                path: entry_path.to_owned(),
                reason: "archive entry resolves to root directory".to_owned(),
            });
        }

        if let Some(target) = symlink_target {
            validate_symlink_stays_within_root(entry_path, &rel_segments, target)?;
        }

        let mut dest = extract_root.to_path_buf();
        for seg in &rel_segments {
            dest.push(seg);
        }
        Ok(dest)
    }

    /// Validates every entry in an archive before any byte is written to disk.
    ///
    /// Tracks previously declared symlink paths across the entire archive so a 2-entry
    /// symlink-chain zip-slip (e.g. `sub/link -> ..` followed by `sub/link/escape -> ../outside`)
    /// is unconditionally rejected, and validates optional `hardlink_target` paths identically.
    pub fn verify_archive_entries(
        extract_root: &Path,
        entries: &[ArchiveEntryMeta],
    ) -> Result<Vec<PathBuf>, UpdateVerificationError> {
        let mut resolved = Vec::with_capacity(entries.len());
        let mut seen_symlinks: HashSet<Vec<String>> = HashSet::new();

        for entry in entries {
            let rel_segments = parse_safe_relative_segments(&entry.path)?;
            if rel_segments.is_empty() {
                return Err(UpdateVerificationError::UnsafeArchivePath {
                    path: entry.path.clone(),
                    reason: "archive entry resolves to root directory".to_owned(),
                });
            }

            // Reject any entry whose parent prefix or full path traverses a previously seen symlink.
            for prefix_len in 1..=rel_segments.len() {
                if seen_symlinks.contains(&rel_segments[..prefix_len]) {
                    return Err(UpdateVerificationError::UnsafeArchivePath {
                        path: entry.path.clone(),
                        reason:
                            "archive entry traverses or collides with a previously declared symlink"
                                .to_owned(),
                    });
                }
            }

            if let Some(target) = entry.symlink_target.as_deref() {
                let target_stack =
                    validate_symlink_stays_within_root(&entry.path, &rel_segments, target)?;
                for prefix_len in 1..=target_stack.len() {
                    if seen_symlinks.contains(&target_stack[..prefix_len]) {
                        return Err(UpdateVerificationError::UnsafeArchivePath {
                            path: entry.path.clone(),
                            reason: format!(
                                "symlink target '{target}' chains through a previously declared symlink"
                            ),
                        });
                    }
                }
                seen_symlinks.insert(rel_segments.clone());
            }

            if let Some(hardlink) = entry.hardlink_target.as_deref() {
                let hardlink_segments = parse_safe_relative_segments(hardlink)?;
                if hardlink_segments.is_empty() {
                    return Err(UpdateVerificationError::UnsafeArchivePath {
                        path: entry.path.clone(),
                        reason: format!("hardlink target '{hardlink}' resolves to root directory"),
                    });
                }
                for prefix_len in 1..=hardlink_segments.len() {
                    if seen_symlinks.contains(&hardlink_segments[..prefix_len]) {
                        return Err(UpdateVerificationError::UnsafeArchivePath {
                            path: entry.path.clone(),
                            reason: format!(
                                "hardlink target '{hardlink}' traverses or targets a previously declared symlink"
                            ),
                        });
                    }
                }
            }

            let mut dest = extract_root.to_path_buf();
            for seg in &rel_segments {
                dest.push(seg);
            }
            resolved.push(dest);
        }
        Ok(resolved)
    }
}

/// Signs a [`ReleaseManifest`] with an Ed25519 [`SigningKey`] using the canonical domain-separated
/// byte format expected by [`SignedUpdateVerifier`].
pub fn sign_manifest(
    manifest: ReleaseManifest,
    signing_key: &SigningKey,
) -> Result<SignedReleaseManifest, UpdateVerificationError> {
    let canonical = manifest.canonical_signing_bytes()?;
    let signature = signing_key.sign(&canonical);
    Ok(SignedReleaseManifest {
        manifest,
        signature_hex: encode_hex_lower(&signature.to_bytes()),
    })
}

/// Encodes raw bytes as lowercase hexadecimal.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes a strict even-length ASCII hex string into raw bytes.
pub fn decode_hex_bytes(
    input: &str,
    field: &'static str,
) -> Result<Vec<u8>, UpdateVerificationError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return Err(UpdateVerificationError::InvalidHex {
            field,
            reason: "hex string must be non-empty with even length".to_owned(),
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| UpdateVerificationError::InvalidHex {
            field,
            reason: "contains non-hex character".to_owned(),
        })?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| UpdateVerificationError::InvalidHex {
            field,
            reason: "contains non-hex character".to_owned(),
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32], UpdateVerificationError> {
    let raw = decode_hex_bytes(hex_str, "sha256_hex")?;
    raw.try_into()
        .map_err(|_| UpdateVerificationError::InvalidHex {
            field: "sha256_hex",
            reason: "SHA-256 hex digest must be exactly 32 bytes (64 hex chars)".to_owned(),
        })
}

fn parse_semver_u64(segment: &str, full: &str) -> Result<u64, UpdateVerificationError> {
    if segment.is_empty()
        || !segment.bytes().all(|b| b.is_ascii_digit())
        || (segment.len() > 1 && segment.starts_with('0'))
    {
        return Err(UpdateVerificationError::InvalidSemVer(full.to_owned()));
    }
    segment
        .parse::<u64>()
        .map_err(|_| UpdateVerificationError::InvalidSemVer(full.to_owned()))
}

fn validate_manifest_field(name: &str, value: &str) -> Result<(), UpdateVerificationError> {
    if value.trim().is_empty() {
        return Err(UpdateVerificationError::MalformedManifest(format!(
            "field '{name}' must not be empty"
        )));
    }
    if value.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
        return Err(UpdateVerificationError::MalformedManifest(format!(
            "field '{name}' contains forbidden control character"
        )));
    }
    Ok(())
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_artifact_filename(name: &str) -> Result<(), UpdateVerificationError> {
    if name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
        || is_windows_reserved_device_name(name)
    {
        return Err(UpdateVerificationError::MalformedManifest(format!(
            "artifact_name '{name}' must be a single safe filename"
        )));
    }
    Ok(())
}

fn has_windows_drive_or_unc_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    path.starts_with("\\\\") || path.starts_with("//")
}

fn parse_safe_relative_segments(entry_path: &str) -> Result<Vec<String>, UpdateVerificationError> {
    if entry_path.is_empty() {
        return Err(UpdateVerificationError::UnsafeArchivePath {
            path: entry_path.to_owned(),
            reason: "empty path".to_owned(),
        });
    }
    if entry_path.contains('\0') {
        return Err(UpdateVerificationError::UnsafeArchivePath {
            path: entry_path.to_owned(),
            reason: "contains NUL byte".to_owned(),
        });
    }
    if has_windows_drive_or_unc_prefix(entry_path)
        || entry_path.starts_with('/')
        || entry_path.starts_with('\\')
    {
        return Err(UpdateVerificationError::UnsafeArchivePath {
            path: entry_path.to_owned(),
            reason: "absolute or drive-prefixed path is forbidden".to_owned(),
        });
    }

    let mut segments = Vec::new();
    for part in entry_path.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(UpdateVerificationError::UnsafeArchivePath {
                path: entry_path.to_owned(),
                reason: "parent directory traversal ('..') is forbidden".to_owned(),
            });
        }
        if part.contains(':') {
            return Err(UpdateVerificationError::UnsafeArchivePath {
                path: entry_path.to_owned(),
                reason: "colon in archive path segment is forbidden".to_owned(),
            });
        }
        if is_windows_reserved_device_name(part) {
            return Err(UpdateVerificationError::UnsafeArchivePath {
                path: entry_path.to_owned(),
                reason: format!("Windows reserved device name '{part}' is forbidden"),
            });
        }
        segments.push(part.to_owned());
    }
    Ok(segments)
}

fn validate_symlink_stays_within_root(
    entry_path: &str,
    entry_segments: &[String],
    symlink_target: &str,
) -> Result<Vec<String>, UpdateVerificationError> {
    if symlink_target.is_empty() || symlink_target.contains('\0') {
        return Err(UpdateVerificationError::UnsafeArchivePath {
            path: entry_path.to_owned(),
            reason: "empty or NUL-containing symlink target".to_owned(),
        });
    }
    if has_windows_drive_or_unc_prefix(symlink_target)
        || symlink_target.starts_with('/')
        || symlink_target.starts_with('\\')
    {
        return Err(UpdateVerificationError::UnsafeArchivePath {
            path: entry_path.to_owned(),
            reason: format!("absolute symlink target '{symlink_target}' escapes extraction root"),
        });
    }

    // Start from the parent directory of the symlink inside the archive root.
    let mut stack: Vec<String> = entry_segments[..entry_segments.len().saturating_sub(1)].to_vec();
    for part in symlink_target.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if stack.pop().is_none() {
                return Err(UpdateVerificationError::UnsafeArchivePath {
                    path: entry_path.to_owned(),
                    reason: format!(
                        "relative symlink target '{symlink_target}' escapes extraction root"
                    ),
                });
            }
        } else {
            if is_windows_reserved_device_name(part) {
                return Err(UpdateVerificationError::UnsafeArchivePath {
                    path: entry_path.to_owned(),
                    reason: format!(
                        "symlink target contains Windows reserved device name '{part}'"
                    ),
                });
            }
            stack.push(part.to_owned());
        }
    }
    Ok(stack)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn build_valid_release(
        signing_key: &SigningKey,
        key_id: &str,
        version: &str,
        platform: &str,
        artifact: &[u8],
    ) -> SignedReleaseManifest {
        let sha256_hex = encode_hex_lower(&Sha256::digest(artifact));
        let manifest = ReleaseManifest {
            version: version.to_owned(),
            channel: "stable".to_owned(),
            platform: platform.to_owned(),
            artifact_name: format!("symbiosis-{version}-{platform}.tar.gz"),
            sha256_hex,
            size_bytes: u64::try_from(artifact.len()).expect("len fits u64"),
            key_id: key_id.to_owned(),
            published_at: "2026-12-26T00:00:00Z".to_owned(),
        };
        sign_manifest(manifest, signing_key).expect("manifest signing succeeds")
    }

    fn verifier_for(key_id: &str, signing_key: &SigningKey) -> SignedUpdateVerifier {
        let trusted = TrustedReleaseKey::from_bytes(key_id, signing_key.verifying_key().to_bytes());
        SignedUpdateVerifier::new(vec![trusted]).expect("valid trust store")
    }

    #[test]
    fn valid_signature_and_artifact_passes_end_to_end() {
        let sk = test_signing_key(0x42);
        let verifier = verifier_for("release-2026-main", &sk);
        let artifact = b"symbiosis-release-binary-payload-v0.2.0";
        let signed =
            build_valid_release(&sk, "release-2026-main", "0.2.0", "linux-x86_64", artifact);

        let outcome = verifier
            .verify_update("0.1.0", "linux-x86_64", Some("stable"), &signed, artifact)
            .expect("valid signed update must pass");

        assert_eq!(outcome.parsed_version, SemVer::parse("0.2.0").unwrap());
        assert_eq!(outcome.verified_by_key_id, "release-2026-main");
        assert_eq!(outcome.sha256, <[u8; 32]>::from(Sha256::digest(artifact)));
    }

    #[test]
    fn one_bit_tampered_artifact_fails_digest_verification() {
        let sk = test_signing_key(0x11);
        let verifier = verifier_for("key-1", &sk);
        let artifact = b"authentic-symbiosis-tarball-bytes".to_vec();
        let signed = build_valid_release(&sk, "key-1", "0.2.0", "macos-arm64", &artifact);

        let mut tampered = artifact;
        tampered[7] ^= 0x01; // Flip exactly 1 bit!

        let err = verifier
            .verify_update("0.1.0", "macos-arm64", Some("stable"), &signed, &tampered)
            .expect_err("1-bit tampered artifact must fail");
        assert_eq!(err, UpdateVerificationError::DigestMismatch);
    }

    #[test]
    fn one_bit_tampered_manifest_or_signature_fails() {
        let sk = test_signing_key(0x22);
        let verifier = verifier_for("key-1", &sk);
        let artifact = b"binary-bytes";
        let signed = build_valid_release(&sk, "key-1", "0.2.0", "windows-x86_64", artifact);

        // Tamper 1 character in published_at (manifest tamper)
        let mut tampered_manifest = signed.clone();
        tampered_manifest.manifest.published_at = "2026-12-26T00:00:01Z".to_owned();
        assert_eq!(
            verifier.verify_update(
                "0.1.0",
                "windows-x86_64",
                Some("stable"),
                &tampered_manifest,
                artifact
            ),
            Err(UpdateVerificationError::InvalidSignature)
        );

        // Flip 1 bit inside the 64-byte signature
        let mut sig_bytes = decode_hex_bytes(&signed.signature_hex, "sig").unwrap();
        sig_bytes[0] ^= 0x01;
        let mut tampered_sig = signed;
        tampered_sig.signature_hex = encode_hex_lower(&sig_bytes);
        assert_eq!(
            verifier.verify_update(
                "0.1.0",
                "windows-x86_64",
                Some("stable"),
                &tampered_sig,
                artifact
            ),
            Err(UpdateVerificationError::InvalidSignature)
        );
    }

    #[test]
    fn unknown_and_revoked_key_ids_fail_closed() {
        let sk_known = test_signing_key(0x33);
        let sk_unknown = test_signing_key(0x44);
        let sk_revoked = test_signing_key(0x55);

        let verifier = SignedUpdateVerifier::new(vec![
            TrustedReleaseKey::from_bytes("active-key", sk_known.verifying_key().to_bytes()),
            TrustedReleaseKey::from_bytes("old-key", sk_revoked.verifying_key().to_bytes())
                .revoked(),
        ])
        .expect("trust store valid");

        let artifact = b"payload";
        let signed_unknown = build_valid_release(
            &sk_unknown,
            "attacker-key",
            "0.2.0",
            "linux-x86_64",
            artifact,
        );
        assert_eq!(
            verifier.verify_update("0.1.0", "linux-x86_64", None, &signed_unknown, artifact),
            Err(UpdateVerificationError::UnknownKeyId(
                "attacker-key".to_owned()
            ))
        );

        let signed_revoked =
            build_valid_release(&sk_revoked, "old-key", "0.2.0", "linux-x86_64", artifact);
        assert_eq!(
            verifier.verify_update("0.1.0", "linux-x86_64", None, &signed_revoked, artifact),
            Err(UpdateVerificationError::RevokedKey("old-key".to_owned()))
        );
    }

    #[test]
    fn empty_or_all_revoked_trust_store_fails_closed() {
        assert_eq!(
            SignedUpdateVerifier::new(vec![]).unwrap_err(),
            UpdateVerificationError::EmptyTrustStore
        );
        assert_eq!(
            SignedUpdateVerifier::from_json_trust_store("[]").unwrap_err(),
            UpdateVerificationError::EmptyTrustStore
        );
        assert_eq!(
            SignedUpdateVerifier::from_json_trust_store(r#"{"keys":[]}"#).unwrap_err(),
            UpdateVerificationError::EmptyTrustStore
        );

        let sk = test_signing_key(0x66);
        let only_revoked =
            TrustedReleaseKey::from_bytes("revoked-only", sk.verifying_key().to_bytes()).revoked();
        assert_eq!(
            SignedUpdateVerifier::new(vec![only_revoked]).unwrap_err(),
            UpdateVerificationError::EmptyTrustStore
        );
    }

    #[test]
    fn strict_semver_monotonicity_blocks_downgrades_and_replays() {
        let sk = test_signing_key(0x77);
        let verifier = verifier_for("key-1", &sk);
        let artifact = b"release-bytes";

        for (current, candidate) in [
            ("0.2.0", "0.1.9"),           // older patch
            ("1.0.0", "0.9.9"),           // older major
            ("0.2.0", "0.2.0"),           // equal-version replay
            ("0.2.0", "0.2.0-rc.1"),      // stable -> prerelease downgrade
            ("0.2.0-rc.2", "0.2.0-rc.1"), // older prerelease
            ("0.2.0+b1", "0.2.0+b2"),     // build metadata alone is not newer
        ] {
            let signed = build_valid_release(&sk, "key-1", candidate, "linux-x86_64", artifact);
            let err = verifier
                .verify_update(current, "linux-x86_64", Some("stable"), &signed, artifact)
                .expect_err("downgrade/replay must be blocked");
            assert!(
                matches!(err, UpdateVerificationError::DowngradeBlocked { .. }),
                "expected DowngradeBlocked for {current} -> {candidate}, got {err:?}"
            );
        }

        // Valid upgrades succeed: prerelease -> stable, patch bump, minor bump
        for (current, candidate) in [
            ("0.2.0-rc.1", "0.2.0-rc.2"),
            ("0.2.0-rc.2", "0.2.0"),
            ("0.2.0", "0.2.1"),
            ("0.2.1", "v0.3.0"),
        ] {
            let signed = build_valid_release(&sk, "key-1", candidate, "linux-x86_64", artifact);
            assert!(
                verifier
                    .verify_update(current, "linux-x86_64", Some("stable"), &signed, artifact)
                    .is_ok(),
                "expected valid upgrade {current} -> {candidate}"
            );
        }
    }

    #[test]
    fn size_and_platform_mismatches_are_rejected() {
        let sk = test_signing_key(0x88);
        let verifier = verifier_for("key-1", &sk);
        let artifact = b"0123456789";
        let signed = build_valid_release(&sk, "key-1", "0.2.0", "linux-x86_64", artifact);

        // Wrong platform
        assert_eq!(
            verifier.verify_update("0.1.0", "macos-arm64", Some("stable"), &signed, artifact),
            Err(UpdateVerificationError::PlatformMismatch {
                expected: "macos-arm64".to_owned(),
                actual: "linux-x86_64".to_owned(),
            })
        );

        // Truncated/extra artifact bytes
        assert_eq!(
            verifier.verify_update("0.1.0", "linux-x86_64", Some("stable"), &signed, b"01234"),
            Err(UpdateVerificationError::SizeMismatch {
                expected: 10,
                actual: 5,
            })
        );
    }

    #[test]
    fn zip_slip_and_escaping_symlink_paths_are_rejected() {
        let root = Path::new("/opt/symbiosis/staging");

        let bad_paths = [
            "../evil",
            "bin/../../etc/passwd",
            "/etc/passwd",
            "\\Windows\\System32\\evil.dll",
            "C:\\Windows\\evil.exe",
            "\\\\attacker\\share\\bin",
            "bin\\..\\..\\escape",
            "bin/good\0evil",
            "",
            ".",
        ];
        for bad in bad_paths {
            assert!(
                matches!(
                    SignedUpdateVerifier::verify_archive_entry_path(root, bad, None),
                    Err(UpdateVerificationError::UnsafeArchivePath { .. })
                ),
                "path '{bad}' must be rejected"
            );
        }

        // Escaping symlinks (relative & absolute)
        assert!(matches!(
            SignedUpdateVerifier::verify_archive_entry_path(
                root,
                "bin/link",
                Some("../../etc/shadow")
            ),
            Err(UpdateVerificationError::UnsafeArchivePath { .. })
        ));
        assert!(matches!(
            SignedUpdateVerifier::verify_archive_entry_path(root, "bin/link", Some("/bin/sh")),
            Err(UpdateVerificationError::UnsafeArchivePath { .. })
        ));

        // Safe relative file & intra-root symlink succeed
        let ok_file =
            SignedUpdateVerifier::verify_archive_entry_path(root, "./bin/symbiosis", None)
                .expect("safe relative path succeeds");
        assert_eq!(ok_file, root.join("bin").join("symbiosis"));

        let ok_link = SignedUpdateVerifier::verify_archive_entry_path(
            root,
            "bin/symbiosis-current",
            Some("../bin/symbiosis"),
        )
        .expect("intra-root symlink succeeds");
        assert_eq!(ok_link, root.join("bin").join("symbiosis-current"));
    }

    #[test]
    fn blocks_two_entry_symlink_chain_zip_slip_hardlinks_and_windows_reserved_names() {
        let root = Path::new("/opt/symbiosis/staging");

        // 1. Classic 2-entry symlink-chain zip-slip (HIGH-06):
        //    Entry 1: sub/link -> .. (inside root)
        //    Entry 2: sub/link/escape -> ../outside (would escape root on disk!)
        let symlink_chain = vec![
            ArchiveEntryMeta {
                path: "sub/link".to_owned(),
                symlink_target: Some("..".to_owned()),
                hardlink_target: None,
            },
            ArchiveEntryMeta {
                path: "sub/link/escape".to_owned(),
                symlink_target: Some("../outside".to_owned()),
                hardlink_target: None,
            },
        ];
        assert!(matches!(
            SignedUpdateVerifier::verify_archive_entries(root, &symlink_chain),
            Err(UpdateVerificationError::UnsafeArchivePath { .. })
        ));

        // 2. Regular file extracted through a previously declared symlink is also blocked!
        let file_through_symlink = vec![
            ArchiveEntryMeta {
                path: "sub/link".to_owned(),
                symlink_target: Some("..".to_owned()),
                hardlink_target: None,
            },
            ArchiveEntryMeta {
                path: "sub/link/evil.bin".to_owned(),
                symlink_target: None,
                hardlink_target: None,
            },
        ];
        assert!(matches!(
            SignedUpdateVerifier::verify_archive_entries(root, &file_through_symlink),
            Err(UpdateVerificationError::UnsafeArchivePath { .. })
        ));

        // 3. Malicious hardlink_target traversal & symlink-targeting hardlink rejected.
        let bad_hardlink = vec![ArchiveEntryMeta {
            path: "bin/app".to_owned(),
            symlink_target: None,
            hardlink_target: Some("../../etc/passwd".to_owned()),
        }];
        assert!(matches!(
            SignedUpdateVerifier::verify_archive_entries(root, &bad_hardlink),
            Err(UpdateVerificationError::UnsafeArchivePath { .. })
        ));

        let hardlink_to_symlink = vec![
            ArchiveEntryMeta {
                path: "bin/link".to_owned(),
                symlink_target: Some("real".to_owned()),
                hardlink_target: None,
            },
            ArchiveEntryMeta {
                path: "bin/hard".to_owned(),
                symlink_target: None,
                hardlink_target: Some("bin/link".to_owned()),
            },
        ];
        assert!(matches!(
            SignedUpdateVerifier::verify_archive_entries(root, &hardlink_to_symlink),
            Err(UpdateVerificationError::UnsafeArchivePath { .. })
        ));

        // 4. Windows reserved device names rejected (bare, lowercased, or with extension).
        for reserved in [
            "CON",
            "prn",
            "aux.txt",
            "bin/NUL",
            "bin/COM1.dll",
            "sub/LPT9.exe",
        ] {
            assert!(
                matches!(
                    SignedUpdateVerifier::verify_archive_entry_path(root, reserved, None),
                    Err(UpdateVerificationError::UnsafeArchivePath { .. })
                ),
                "Windows reserved device path '{reserved}' must be rejected"
            );
        }

        // Safe archive with regular file + safe intra-root hardlink passes.
        let safe_entries = vec![
            ArchiveEntryMeta {
                path: "bin/symbiosis".to_owned(),
                symlink_target: None,
                hardlink_target: None,
            },
            ArchiveEntryMeta {
                path: "bin/symbiosis-alias".to_owned(),
                symlink_target: None,
                hardlink_target: Some("bin/symbiosis".to_owned()),
            },
        ];
        assert_eq!(
            SignedUpdateVerifier::verify_archive_entries(root, &safe_entries)
                .expect("safe entries pass")
                .len(),
            2
        );
    }
}
