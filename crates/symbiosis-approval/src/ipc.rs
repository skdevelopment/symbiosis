//! Local privilege-separated IPC runtime for the isolated `symbiosis-approval` confirmation pill.
//!
//! - Uses a `0600` Unix domain socket on POSIX (`#[cfg(unix)]`) and an authenticated loopback
//!   TCP socket (`127.0.0.1`) on Windows (`#[cfg(not(unix))]`).
//! - Authenticates every request with a constant-time 256-bit session token (`subtle`).
//! - Signs every [`ApprovalAttestation`] with HMAC-SHA256 keyed by an ephemeral zeroized-on-drop
//!   session secret so no unprivileged UI/MCP process can forge an attestation.
//! - Verifies constant-time [`ChallengeNonce`] equality, HMAC signature, and [`ToctouSnapshot`]
//!   bounds/window/pixel invariants through [`ApprovalAuthority`] before minting a sealed
//!   [`ReviewApproval`].

use std::fmt::Write as _;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use symbiosis_policy::{
    ApprovalAuthority, ApprovalError, ReviewApproval, sanitize_for_human_display,
};
use symbiosis_protocol::{
    ApprovalAttestation, ApprovalChallenge, ChallengeNonce, MIN_APPROVAL_DWELL_MS, ToctouSnapshot,
};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(not(unix))]
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::presenter::{
    ApprovalCaptureExclusion, ApprovalPillViewModel, ApprovalPresenter,
    LiquidGlassApprovalPresenter,
};
use crate::{ApprovalKey, ApprovalPillMachine, PillError};

/// Maximum IPC JSON frame length (64 KiB) to prevent unbounded allocation.
const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Per-frame I/O timeout guarding against stalled or malicious IPC peers.
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum concurrent connections served by [`ApprovalIpcServer::serve_forever`].
const MAX_CONCURRENT_IPC_CONNECTIONS: usize = 16;

/// Distinct warning visual styling rendered by the isolated confirmation pill so it can never
/// be confused with click-through agent HUD overlays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalVisualStyle {
    pub theme_id: String,
    pub border_hex: String,
    pub surface_hex: String,
    pub accent_warning_hex: String,
    pub capture_excluded: bool,
    pub min_dwell_ms: u64,
    pub keyboard_confirm_disabled: bool,
}

impl Default for ApprovalVisualStyle {
    fn default() -> Self {
        Self {
            theme_id: "isolated-warning-pill-v1".to_owned(),
            border_hex: "#F59E0B".to_owned(),
            surface_hex: "#1C1208".to_owned(),
            accent_warning_hex: "#EF4444".to_owned(),
            capture_excluded: true,
            min_dwell_ms: MIN_APPROVAL_DWELL_MS,
            keyboard_confirm_disabled: true,
        }
    }
}

/// Ephemeral 256-bit shared secret used for constant-time IPC auth and HMAC-SHA256 signing.
#[derive(Clone, ZeroizeOnDrop)]
pub struct IpcSecretKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for IpcSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IpcSecretKey([REDACTED])")
    }
}

impl IpcSecretKey {
    /// Generates a fresh 256-bit cryptographically random session key from the OS CSPRNG.
    pub fn generate() -> Result<Self, ApprovalIpcError> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|err| ApprovalIpcError::Io(format!("OS CSPRNG failure: {err}")))?;
        Ok(Self { bytes })
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn to_hex(&self) -> String {
        encode_hex(&self.bytes)
    }

    pub fn from_hex(hex: &str) -> Result<Self, ApprovalIpcError> {
        let decoded = decode_hex_32(hex)?;
        Ok(Self { bytes: decoded })
    }

    /// Constant-time check against a hex-encoded bearer/session token.
    pub fn verify_token_hex(&self, presented_hex: &str) -> bool {
        let expected = self.to_hex();
        constant_time_eq_str(presented_hex, &expected)
    }

    /// Computes an RFC 2104 HMAC-SHA256 signature over the canonical fields of `attestation`.
    pub fn sign_attestation(&self, attestation: &ApprovalAttestation) -> String {
        let payload = canonical_attestation_bytes(attestation);
        let mac = hmac_sha256(&self.bytes, &payload);
        encode_hex(&mac)
    }

    /// Verifies `signature_hex` against `attestation` in constant time.
    pub fn verify_attestation_signature(
        &self,
        attestation: &ApprovalAttestation,
        signature_hex: &str,
    ) -> bool {
        let expected = self.sign_attestation(attestation);
        constant_time_eq_str(signature_hex, &expected)
    }
}

/// Constant-time string comparison.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    a_bytes.len() == b_bytes.len() && bool::from(a_bytes.ct_eq(b_bytes))
}

/// Constant-time [`ChallengeNonce`] comparison.
pub fn constant_time_eq_nonce(a: &ChallengeNonce, b: &ChallengeNonce) -> bool {
    constant_time_eq_str(a.as_str(), b.as_str())
}

/// Physical user interaction event delivered to the confirmation pill state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PillInteraction {
    ScrollProgress { reached_bottom: bool },
    KeyPress { key: ApprovalKeyWire, now_ms: u64 },
    ConfirmPress { now_ms: u64 },
    ConfirmRelease { now_ms: u64 },
    Tick { now_ms: u64 },
}

/// Serializable wire representation of [`ApprovalKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKeyWire {
    Enter,
    Space,
    Escape,
    F8,
    Other,
}

impl From<ApprovalKey> for ApprovalKeyWire {
    fn from(value: ApprovalKey) -> Self {
        match value {
            ApprovalKey::Enter => Self::Enter,
            ApprovalKey::Space => Self::Space,
            ApprovalKey::Escape => Self::Escape,
            ApprovalKey::F8 => Self::F8,
            ApprovalKey::Other => Self::Other,
        }
    }
}

impl From<ApprovalKeyWire> for ApprovalKey {
    fn from(value: ApprovalKeyWire) -> Self {
        match value {
            ApprovalKeyWire::Enter => Self::Enter,
            ApprovalKeyWire::Space => Self::Space,
            ApprovalKeyWire::Escape => Self::Escape,
            ApprovalKeyWire::F8 => Self::F8,
            ApprovalKeyWire::Other => Self::Other,
        }
    }
}

/// Production request sent from `symbiosis-broker` to the isolated `symbiosis-approval`
/// process. Carries **zero** caller-supplied timestamps or synthetic interactions — the isolated
/// approval process records its own monotonic `Instant::now()` dwell and consumes genuine OS
/// confirmation events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeApprovalRequest {
    pub auth_token: String,
    pub challenge: ApprovalChallenge,
}

/// Test-harness request carrying synthetic interactions for deterministic CI verification.
/// Production native servers ([`ApprovalIpcServer::bind_native_unix`] / `bind_native_loopback`)
/// unconditionally reject requests carrying caller-supplied `shown_at_ms` or `interactions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalIpcRequest {
    pub auth_token: String,
    pub challenge: ApprovalChallenge,
    pub shown_at_ms: u64,
    pub interactions: Vec<PillInteraction>,
}

/// Signed attestation envelope returned by `symbiosis-approval` over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedApprovalEnvelope {
    pub attestation: ApprovalAttestation,
    pub signature_hex: String,
    pub visual_style: ApprovalVisualStyle,
    #[serde(default = "ApprovalCaptureExclusion::unverified")]
    pub capture_exclusion: ApprovalCaptureExclusion,
    #[serde(default)]
    pub rendered_frame_count: usize,
    pub blocked_attempts: Vec<String>,
}

/// IPC response returned by `symbiosis-approval`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalIpcResponse {
    Settled(SignedApprovalEnvelope),
    Pending {
        visual_style: ApprovalVisualStyle,
        blocked_attempts: Vec<String>,
    },
    Rejected {
        reason: String,
    },
}

/// Errors raised during approval pill IPC transport or cryptographic/TOCTOU verification.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum ApprovalIpcError {
    #[error("IPC I/O error: {0}")]
    Io(String),
    #[error("IPC frame exceeded maximum size ({MAX_IPC_FRAME_BYTES} bytes)")]
    FrameTooLarge,
    #[error("IPC serialization error: {0}")]
    Codec(String),
    #[error("IPC authentication failed: invalid session token")]
    Unauthorized,
    #[error("invalid hex key encoding")]
    InvalidKeyEncoding,
    #[error("forged or mismatched challenge nonce detected")]
    NonceMismatch,
    #[error("attestation HMAC signature verification failed")]
    InvalidSignature,
    #[error("approval pill did not enforce mandatory capture exclusion")]
    CaptureExclusionMissing,
    #[error("approval session rejected by isolated pill: {0}")]
    Rejected(String),
    #[error("approval session did not settle before closing")]
    Unsettled,
    #[error("approval authority verification failed: {0}")]
    Authority(#[from] ApprovalError),
}

/// Address of a bound local approval IPC endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcAddress {
    #[cfg(unix)]
    UnixSocket(PathBuf),
    #[cfg(not(unix))]
    LoopbackTcp(std::net::SocketAddr),
}

/// Driver handling a live native OS approval session inside the isolated `symbiosis-approval`
/// process using server-side monotonic timing and genuine OS input events.
pub trait NativeApprovalDriver: Send + Sync {
    fn run_native_session(
        &self,
        challenge: &ApprovalChallenge,
        sanitized_summary: &str,
        presenter: &mut dyn ApprovalPresenter,
        style: &ApprovalVisualStyle,
        started_at: Instant,
        shown_at_ms: u64,
    ) -> Result<(ApprovalAttestation, usize, Vec<String>), ApprovalIpcError>;
}

/// Fail-closed default native approval driver used when no interactive OS window loop is attached.
///
/// Renders the initial capture-excluded frame (failing closed if OS readback verification is
/// false) and refuses to auto-approve without a live OS window event loop.
#[derive(Debug, Default, Clone, Copy)]
pub struct FailClosedNativeDriver;

impl NativeApprovalDriver for FailClosedNativeDriver {
    fn run_native_session(
        &self,
        challenge: &ApprovalChallenge,
        _sanitized_summary: &str,
        presenter: &mut dyn ApprovalPresenter,
        style: &ApprovalVisualStyle,
        _started_at: Instant,
        shown_at_ms: u64,
    ) -> Result<(ApprovalAttestation, usize, Vec<String>), ApprovalIpcError> {
        let capture_exclusion = presenter.capture_exclusion();
        if !capture_exclusion.is_enforced() {
            return Err(ApprovalIpcError::CaptureExclusionMissing);
        }
        let machine = ApprovalPillMachine::new(challenge.clone(), shown_at_ms);
        let initial_view = ApprovalPillViewModel::from_machine(
            challenge,
            &machine,
            shown_at_ms,
            capture_exclusion,
            Vec::new(),
        );
        presenter
            .present_pill(&initial_view, style)
            .map_err(|err| ApprovalIpcError::Rejected(err.to_string()))?;
        presenter.dismiss();
        Err(ApprovalIpcError::Rejected(
            "no interactive native OS approval window event loop attached (fail-closed)".to_owned(),
        ))
    }
}

/// Reads a 256-bit [`IpcSecretKey`] from an inherited stream (stdin pipe or Unix FD),
/// immediately zeroizing the temporary buffer upon drop so secret bytes never linger in memory.
pub fn read_secret_from_reader<R: std::io::Read>(
    reader: R,
) -> Result<IpcSecretKey, ApprovalIpcError> {
    use std::io::Read as _;

    let mut raw = Zeroizing::new(Vec::with_capacity(128));
    reader
        .take(129)
        .read_to_end(&mut raw)
        .map_err(|err| ApprovalIpcError::Io(format!("failed reading secret stream: {err}")))?;
    if raw.len() > 128 {
        return Err(ApprovalIpcError::InvalidKeyEncoding);
    }
    if raw.len() == 32 {
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&raw);
        return Ok(IpcSecretKey::from_bytes(bytes));
    }
    let hex_str = std::str::from_utf8(&raw).map_err(|_| ApprovalIpcError::InvalidKeyEncoding)?;
    IpcSecretKey::from_hex(hex_str)
}

/// Bound isolated confirmation pill IPC server.
pub struct ApprovalIpcServer {
    address: IpcAddress,
    secret: Arc<IpcSecretKey>,
    presenter: Arc<Mutex<Box<dyn ApprovalPresenter>>>,
    native_driver: Arc<dyn NativeApprovalDriver>,
    allow_synthetic_interactions: bool,
    #[cfg(unix)]
    owner_uid: u32,
    #[cfg(unix)]
    owned_socket_dir: Option<PathBuf>,
    #[cfg(unix)]
    listener: UnixListener,
    #[cfg(not(unix))]
    listener: TcpListener,
}

impl ApprovalIpcServer {
    /// Binds a `0600` Unix domain socket inside a verified `0700` private directory on POSIX
    /// systems, verifying peer credentials (`SO_PEERCRED` / `getpeereid`) on every connection.
    #[cfg(unix)]
    pub fn bind_unix(
        socket_path: impl Into<PathBuf>,
        secret: IpcSecretKey,
    ) -> Result<Self, ApprovalIpcError> {
        Self::bind_unix_inner(socket_path.into(), secret, None, true)
    }

    /// Production Unix socket binder that strictly accepts [`NativeApprovalRequest`] only and
    /// rejects any caller-supplied `shown_at_ms` or synthetic `interactions`.
    #[cfg(unix)]
    pub fn bind_native_unix(
        socket_path: impl Into<PathBuf>,
        secret: IpcSecretKey,
    ) -> Result<Self, ApprovalIpcError> {
        Self::bind_unix_inner(socket_path.into(), secret, None, false)
    }

    #[cfg(unix)]
    fn bind_unix_inner(
        path: PathBuf,
        secret: IpcSecretKey,
        owned_socket_dir: Option<PathBuf>,
        allow_synthetic_interactions: bool,
    ) -> Result<Self, ApprovalIpcError> {
        use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};

        let parent = path.parent().ok_or_else(|| {
            ApprovalIpcError::Io("Unix IPC socket path must have a parent directory".to_owned())
        })?;

        if parent.as_os_str().is_empty() {
            return Err(ApprovalIpcError::Io(
                "Unix IPC socket path must live inside an explicit 0700 private directory"
                    .to_owned(),
            ));
        }

        match std::fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ApprovalIpcError::Io(format!(
                        "refusing to bind Unix IPC socket under symlink or non-directory '{}'",
                        parent.display()
                    )));
                }
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Err(ApprovalIpcError::Io(format!(
                        "refusing to bind Unix IPC socket inside shared/non-private directory '{}' (mode {:04o}; must be 0700)",
                        parent.display(),
                        mode
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| ApprovalIpcError::Io(e.to_string()))?;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| ApprovalIpcError::Io(e.to_string()))?;
            }
            Err(err) => return Err(ApprovalIpcError::Io(err.to_string())),
        }

        if let Ok(existing) = std::fs::symlink_metadata(&path) {
            if existing.file_type().is_socket() {
                std::fs::remove_file(&path).map_err(|e| ApprovalIpcError::Io(e.to_string()))?;
            } else {
                return Err(ApprovalIpcError::Io(format!(
                    "refusing to overwrite existing non-socket path '{}'",
                    path.display()
                )));
            }
        }

        let listener =
            UnixListener::bind(&path).map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;

        let sock_meta = std::fs::symlink_metadata(&path)
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        let owner_uid = sock_meta.uid();

        // Confirm parent directory is owned by the exact same effective UID.
        let parent_meta = std::fs::symlink_metadata(parent)
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        if parent_meta.uid() != owner_uid {
            let _ = std::fs::remove_file(&path);
            return Err(ApprovalIpcError::Io(format!(
                "refusing to bind Unix IPC socket inside directory '{}' not owned by current user",
                parent.display()
            )));
        }

        Ok(Self {
            address: IpcAddress::UnixSocket(path),
            secret: Arc::new(secret),
            presenter: Arc::new(Mutex::new(
                Box::new(LiquidGlassApprovalPresenter::default()),
            )),
            native_driver: Arc::new(FailClosedNativeDriver),
            allow_synthetic_interactions,
            owner_uid,
            owned_socket_dir,
            listener,
        })
    }

    /// Binds an authenticated loopback TCP listener on `127.0.0.1:<port>` on Windows.
    #[cfg(not(unix))]
    pub async fn bind_loopback(port: u16, secret: IpcSecretKey) -> Result<Self, ApprovalIpcError> {
        Self::bind_loopback_inner(port, secret, true).await
    }

    /// Production Windows loopback binder that strictly accepts [`NativeApprovalRequest`] only.
    #[cfg(not(unix))]
    pub async fn bind_native_loopback(
        port: u16,
        secret: IpcSecretKey,
    ) -> Result<Self, ApprovalIpcError> {
        Self::bind_loopback_inner(port, secret, false).await
    }

    #[cfg(not(unix))]
    async fn bind_loopback_inner(
        port: u16,
        secret: IpcSecretKey,
        allow_synthetic_interactions: bool,
    ) -> Result<Self, ApprovalIpcError> {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        Ok(Self {
            address: IpcAddress::LoopbackTcp(local_addr),
            secret: Arc::new(secret),
            presenter: Arc::new(Mutex::new(
                Box::new(LiquidGlassApprovalPresenter::default()),
            )),
            native_driver: Arc::new(FailClosedNativeDriver),
            allow_synthetic_interactions,
            listener,
        })
    }

    /// Replaces the default [`LiquidGlassApprovalPresenter`] with a custom [`ApprovalPresenter`].
    #[must_use]
    pub fn with_presenter(mut self, presenter: Box<dyn ApprovalPresenter>) -> Self {
        self.presenter = Arc::new(Mutex::new(presenter));
        self
    }

    /// Attaches a custom [`NativeApprovalDriver`] for [`NativeApprovalRequest`] sessions.
    #[must_use]
    pub fn with_native_driver(mut self, driver: Arc<dyn NativeApprovalDriver>) -> Self {
        self.native_driver = driver;
        self
    }

    /// Controls whether legacy synthetic-interaction [`ApprovalIpcRequest`] frames are accepted.
    #[must_use]
    pub fn with_synthetic_interactions(mut self, allow: bool) -> Self {
        self.allow_synthetic_interactions = allow;
        self
    }

    /// Cross-platform helper binding an ephemeral `0600` Unix socket inside a fresh `0700`
    /// private directory with an independent CSPRNG directory name (POSIX) or an authenticated
    /// loopback TCP port (Windows).
    ///
    /// Uses the offscreen test-harness presenter so deterministic CI integration tests can
    /// exercise the IPC transport without a live display server. Production callers should use
    /// [`Self::bind_native_unix`] / [`Self::bind_native_loopback`] with a real OS presenter.
    pub async fn bind_ephemeral(secret: IpcSecretKey) -> Result<Self, ApprovalIpcError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;

            tokio::task::yield_now().await;
            let mut nonce = [0_u8; 8];
            getrandom::fill(&mut nonce)
                .map_err(|err| ApprovalIpcError::Io(format!("OS CSPRNG failure: {err}")))?;
            let dir_name = format!("sym-a-{}-{}", std::process::id(), encode_hex(&nonce));
            let base = std::env::temp_dir();
            let candidate_dir = base.join(&dir_name);
            // macOS `SUN_LEN` is 104 bytes and `TMPDIR` (`/var/folders/...`) can be long.
            let private_dir = if candidate_dir.join("a.sock").as_os_str().len() < 96 {
                candidate_dir
            } else {
                PathBuf::from("/tmp").join(dir_name)
            };
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&private_dir)
                .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
            let socket_path = private_dir.join("a.sock");
            let server = Self::bind_unix_inner(socket_path, secret, Some(private_dir), true)?;
            Ok(server.with_presenter(Box::new(LiquidGlassApprovalPresenter::for_test_harness())))
        }
        #[cfg(not(unix))]
        {
            let server = Self::bind_loopback_inner(0, secret, true).await?;
            Ok(server.with_presenter(Box::new(LiquidGlassApprovalPresenter::for_test_harness())))
        }
    }

    pub fn address(&self) -> &IpcAddress {
        &self.address
    }

    /// Accepts and handles a single isolated confirmation request over IPC.
    pub async fn serve_one(&self) -> Result<(), ApprovalIpcError> {
        #[cfg(unix)]
        let (stream, _peer) = self
            .listener
            .accept()
            .await
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        #[cfg(not(unix))]
        let (stream, _peer) = self
            .listener
            .accept()
            .await
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;

        #[cfg(unix)]
        verify_unix_peer_cred(&stream, self.owner_uid)?;

        handle_connection(
            stream,
            Arc::clone(&self.secret),
            Arc::clone(&self.presenter),
            Arc::clone(&self.native_driver),
            self.allow_synthetic_interactions,
        )
        .await
    }

    /// Continuously serves incoming confirmation pill IPC sessions with bounded concurrency,
    /// per-connection timeouts, peer-credential verification, and fault isolation (single
    /// malformed or oversized peer frames never terminate the daemon).
    pub async fn serve_forever(self) -> Result<(), ApprovalIpcError> {
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CONNECTIONS));
        loop {
            let permit =
                semaphore.clone().acquire_owned().await.map_err(|_| {
                    ApprovalIpcError::Io("IPC concurrency semaphore closed".to_owned())
                })?;

            let accepted = self.listener.accept().await;
            let (stream, _peer) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    drop(permit);
                    eprintln!("symbiosis-approval IPC accept error: {err}");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
            };

            let secret = Arc::clone(&self.secret);
            let presenter = Arc::clone(&self.presenter);
            let native_driver = Arc::clone(&self.native_driver);
            let allow_synthetic = self.allow_synthetic_interactions;
            #[cfg(unix)]
            let owner_uid = self.owner_uid;

            tokio::spawn(async move {
                let _permit = permit;
                #[cfg(unix)]
                if let Err(err) = verify_unix_peer_cred(&stream, owner_uid) {
                    eprintln!("symbiosis-approval rejected unauthorized Unix peer: {err}");
                    return;
                }
                if let Err(err) =
                    handle_connection(stream, secret, presenter, native_driver, allow_synthetic)
                        .await
                {
                    eprintln!("symbiosis-approval IPC connection error: {err}");
                }
            });
        }
    }
}

#[cfg(unix)]
fn verify_unix_peer_cred(stream: &UnixStream, expected_uid: u32) -> Result<(), ApprovalIpcError> {
    let cred = stream
        .peer_cred()
        .map_err(|err| ApprovalIpcError::Io(format!("peer_cred check failed: {err}")))?;
    if cred.uid() != expected_uid {
        return Err(ApprovalIpcError::Unauthorized);
    }
    Ok(())
}

#[cfg(unix)]
impl Drop for ApprovalIpcServer {
    fn drop(&mut self) {
        let IpcAddress::UnixSocket(path) = &self.address;
        let _ = std::fs::remove_file(path);
        if let Some(dir) = &self.owned_socket_dir {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

async fn handle_connection<S>(
    stream: S,
    secret: Arc<IpcSecretKey>,
    presenter: Arc<Mutex<Box<dyn ApprovalPresenter>>>,
    native_driver: Arc<dyn NativeApprovalDriver>,
    allow_synthetic_interactions: bool,
) -> Result<(), ApprovalIpcError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let limited = reader.take((MAX_IPC_FRAME_BYTES + 1) as u64);
    let mut buf_reader = BufReader::new(limited);
    let mut line = String::new();
    let bytes_read = tokio::time::timeout(IPC_IO_TIMEOUT, buf_reader.read_line(&mut line))
        .await
        .map_err(|_| ApprovalIpcError::Io("IPC read timed out".to_owned()))?
        .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;

    if bytes_read == 0 {
        return Ok(());
    }
    if bytes_read > MAX_IPC_FRAME_BYTES {
        let resp = ApprovalIpcResponse::Rejected {
            reason: ApprovalIpcError::FrameTooLarge.to_string(),
        };
        let _ = write_response(&mut writer, &resp).await;
        return Err(ApprovalIpcError::FrameTooLarge);
    }

    let raw_val: serde_json::Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(err) => {
            let resp = ApprovalIpcResponse::Rejected {
                reason: format!("invalid IPC request: {err}"),
            };
            write_response(&mut writer, &resp).await?;
            return Ok(());
        }
    };

    let has_synthetic_fields = raw_val
        .as_object()
        .is_some_and(|obj| obj.contains_key("interactions") || obj.contains_key("shown_at_ms"));

    let response = if has_synthetic_fields {
        if allow_synthetic_interactions {
            match serde_json::from_value::<ApprovalIpcRequest>(raw_val) {
                Ok(request) => match presenter.lock() {
                    Ok(mut guard) => {
                        process_ipc_request_with_presenter(&request, &secret, guard.as_mut())
                    }
                    Err(_) => ApprovalIpcResponse::Rejected {
                        reason: "approval presenter lock poisoned".to_owned(),
                    },
                },
                Err(err) => ApprovalIpcResponse::Rejected {
                    reason: format!("invalid IPC request: {err}"),
                },
            }
        } else {
            ApprovalIpcResponse::Rejected {
                reason: "caller-supplied shown_at_ms and synthetic interactions are forbidden in native approval mode"
                    .to_owned(),
            }
        }
    } else {
        match serde_json::from_value::<NativeApprovalRequest>(raw_val) {
            Ok(request) => match presenter.lock() {
                Ok(mut guard) => process_native_approval_request_with_driver(
                    &request,
                    &secret,
                    guard.as_mut(),
                    native_driver.as_ref(),
                ),
                Err(_) => ApprovalIpcResponse::Rejected {
                    reason: "approval presenter lock poisoned".to_owned(),
                },
            },
            Err(err) => ApprovalIpcResponse::Rejected {
                reason: format!("invalid native IPC request: {err}"),
            },
        }
    };

    write_response(&mut writer, &response).await
}

async fn write_response<W>(
    writer: &mut W,
    response: &ApprovalIpcResponse,
) -> Result<(), ApprovalIpcError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut encoded =
        serde_json::to_string(response).map_err(|err| ApprovalIpcError::Codec(err.to_string()))?;
    encoded.push('\n');
    tokio::time::timeout(IPC_IO_TIMEOUT, writer.write_all(encoded.as_bytes()))
        .await
        .map_err(|_| ApprovalIpcError::Io("IPC write timed out".to_owned()))?
        .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
    tokio::time::timeout(IPC_IO_TIMEOUT, writer.flush())
        .await
        .map_err(|_| ApprovalIpcError::Io("IPC flush timed out".to_owned()))?
        .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
    Ok(())
}

fn validate_challenge_fields(challenge: &ApprovalChallenge) -> Result<(), &'static str> {
    let nonce = challenge.nonce.as_str();
    let digest = challenge.action_digest.as_str();
    if nonce.trim().is_empty() || digest.trim().is_empty() {
        return Err("challenge nonce and action_digest must be non-empty");
    }
    if nonce.chars().any(|c| matches!(c, '|' | '\n' | '\r' | '\0'))
        || digest
            .chars()
            .any(|c| matches!(c, '|' | '\n' | '\r' | '\0'))
    {
        return Err("challenge nonce and action_digest must not contain delimiter/control chars");
    }
    Ok(())
}

fn unix_now_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

/// Evaluates a production [`NativeApprovalRequest`] using the fail-closed default driver.
pub fn process_native_approval_request(
    request: &NativeApprovalRequest,
    secret: &IpcSecretKey,
) -> ApprovalIpcResponse {
    let mut presenter = LiquidGlassApprovalPresenter::default();
    process_native_approval_request_with_driver(
        request,
        secret,
        &mut presenter,
        &FailClosedNativeDriver,
    )
}

/// Evaluates a production [`NativeApprovalRequest`] with server-side `Instant::now()` dwell
/// enforcement, `sanitize_for_human_display` summary escaping, verified OS capture-exclusion
/// readback, and a [`NativeApprovalDriver`].
pub fn process_native_approval_request_with_driver(
    request: &NativeApprovalRequest,
    secret: &IpcSecretKey,
    presenter: &mut dyn ApprovalPresenter,
    driver: &dyn NativeApprovalDriver,
) -> ApprovalIpcResponse {
    if !secret.verify_token_hex(&request.auth_token) {
        return ApprovalIpcResponse::Rejected {
            reason: ApprovalIpcError::Unauthorized.to_string(),
        };
    }

    if let Err(reason) = validate_challenge_fields(&request.challenge) {
        return ApprovalIpcResponse::Rejected {
            reason: reason.to_owned(),
        };
    }

    let capture_exclusion = presenter.capture_exclusion();
    if !capture_exclusion.is_enforced() {
        return ApprovalIpcResponse::Rejected {
            reason: ApprovalIpcError::CaptureExclusionMissing.to_string(),
        };
    }

    let sanitized = sanitize_for_human_display(&request.challenge.summary);
    let visual_style = ApprovalVisualStyle::default();
    let started_at = Instant::now();
    let shown_at_ms = unix_now_ms();

    match driver.run_native_session(
        &request.challenge,
        &sanitized.escaped_display,
        presenter,
        &visual_style,
        started_at,
        shown_at_ms,
    ) {
        Ok((attestation, rendered_frame_count, blocked_attempts)) => {
            // Server-side monotonic wall-clock dwell enforcement: never allow a driver to emit
            // an approval before genuine MIN_APPROVAL_DWELL_MS has elapsed on Instant::now().
            if attestation.approved
                && started_at.elapsed() < Duration::from_millis(MIN_APPROVAL_DWELL_MS)
            {
                presenter.dismiss();
                return ApprovalIpcResponse::Rejected {
                    reason: format!(
                        "server-side monotonic dwell not met ({} ms < {MIN_APPROVAL_DWELL_MS} ms)",
                        started_at.elapsed().as_millis()
                    ),
                };
            }
            presenter.dismiss();
            let signature_hex = secret.sign_attestation(&attestation);
            ApprovalIpcResponse::Settled(SignedApprovalEnvelope {
                attestation,
                signature_hex,
                visual_style,
                capture_exclusion,
                rendered_frame_count,
                blocked_attempts,
            })
        }
        Err(err) => {
            presenter.dismiss();
            ApprovalIpcResponse::Rejected {
                reason: err.to_string(),
            }
        }
    }
}

/// Evaluates an [`ApprovalIpcRequest`] strictly through [`ApprovalPillMachine`] using the
/// offscreen test-harness [`LiquidGlassApprovalPresenter`].
pub fn process_ipc_request(
    request: &ApprovalIpcRequest,
    secret: &IpcSecretKey,
) -> ApprovalIpcResponse {
    let mut presenter = LiquidGlassApprovalPresenter::for_test_harness();
    process_ipc_request_with_presenter(request, secret, &mut presenter)
}

/// Evaluates an [`ApprovalIpcRequest`] through [`ApprovalPillMachine`] while presenting live
/// Liquid Glass warning-pill frames through `presenter` and enforcing OS capture exclusion.
#[allow(clippy::too_many_lines)]
pub fn process_ipc_request_with_presenter(
    request: &ApprovalIpcRequest,
    secret: &IpcSecretKey,
    presenter: &mut dyn ApprovalPresenter,
) -> ApprovalIpcResponse {
    if !secret.verify_token_hex(&request.auth_token) {
        return ApprovalIpcResponse::Rejected {
            reason: ApprovalIpcError::Unauthorized.to_string(),
        };
    }

    if let Err(reason) = validate_challenge_fields(&request.challenge) {
        return ApprovalIpcResponse::Rejected {
            reason: reason.to_owned(),
        };
    }

    let capture_exclusion = presenter.capture_exclusion();
    if !capture_exclusion.is_enforced() {
        return ApprovalIpcResponse::Rejected {
            reason: ApprovalIpcError::CaptureExclusionMissing.to_string(),
        };
    }

    let visual_style = ApprovalVisualStyle::default();
    let mut machine = ApprovalPillMachine::new(request.challenge.clone(), request.shown_at_ms);
    let mut blocked_attempts = Vec::new();
    let mut settled: Option<ApprovalAttestation> = None;
    let mut rendered_frame_count = 0_usize;
    let mut current_time_ms = request.shown_at_ms;

    // Render initial warning-pill frame at `shown_at_ms` before any interaction is processed.
    let initial_view = ApprovalPillViewModel::from_machine(
        &request.challenge,
        &machine,
        current_time_ms,
        capture_exclusion.clone(),
        blocked_attempts.clone(),
    );
    if let Err(err) = presenter.present_pill(&initial_view, &visual_style) {
        return ApprovalIpcResponse::Rejected {
            reason: err.to_string(),
        };
    }
    rendered_frame_count = rendered_frame_count.saturating_add(1);

    for event in &request.interactions {
        if settled.is_some() {
            break;
        }
        match *event {
            PillInteraction::ScrollProgress { reached_bottom } => {
                machine.record_scroll_progress(reached_bottom);
            }
            PillInteraction::KeyPress { key, now_ms } => {
                current_time_ms = current_time_ms.max(now_ms);
                match machine.handle_key(key.into(), now_ms) {
                    Ok(Some(att)) => settled = Some(att),
                    Ok(None) => {}
                    Err(err) => blocked_attempts.push(format_pill_error(&err)),
                }
            }
            PillInteraction::ConfirmPress { now_ms } => {
                current_time_ms = current_time_ms.max(now_ms);
                if let Err(err) = machine.handle_confirm_press(now_ms) {
                    blocked_attempts.push(format_pill_error(&err));
                }
            }
            PillInteraction::ConfirmRelease { now_ms } => {
                current_time_ms = current_time_ms.max(now_ms);
                match machine.handle_confirm_release(now_ms) {
                    Ok(att) => settled = Some(att),
                    Err(err) => blocked_attempts.push(format_pill_error(&err)),
                }
            }
            PillInteraction::Tick { now_ms } => {
                current_time_ms = current_time_ms.max(now_ms);
                if let Some(att) = machine.tick(now_ms) {
                    settled = Some(att);
                }
            }
        }

        let updated_view = ApprovalPillViewModel::from_machine(
            &request.challenge,
            &machine,
            current_time_ms,
            capture_exclusion.clone(),
            blocked_attempts.clone(),
        );
        if let Err(err) = presenter.present_pill(&updated_view, &visual_style) {
            presenter.dismiss();
            return ApprovalIpcResponse::Rejected {
                reason: err.to_string(),
            };
        }
        rendered_frame_count = rendered_frame_count.saturating_add(1);
    }

    if let Some(attestation) = settled {
        presenter.dismiss();
        let signature_hex = secret.sign_attestation(&attestation);
        ApprovalIpcResponse::Settled(SignedApprovalEnvelope {
            attestation,
            signature_hex,
            visual_style,
            capture_exclusion,
            rendered_frame_count,
            blocked_attempts,
        })
    } else {
        ApprovalIpcResponse::Pending {
            visual_style,
            blocked_attempts,
        }
    }
}

fn format_pill_error(err: &PillError) -> String {
    err.to_string()
}

/// Client used by `symbiosis-broker` to send challenges to an isolated `symbiosis-approval` pill.
#[derive(Debug, Clone)]
pub struct ApprovalIpcClient {
    address: IpcAddress,
    secret: IpcSecretKey,
}

impl ApprovalIpcClient {
    pub fn new(address: IpcAddress, secret: IpcSecretKey) -> Self {
        Self { address, secret }
    }

    /// Sends a serialized IPC request over local IPC with bounded reads and timeouts.
    async fn send_raw_json<T: Serialize>(
        &self,
        request: &T,
    ) -> Result<ApprovalIpcResponse, ApprovalIpcError> {
        #[cfg(unix)]
        let stream = {
            let IpcAddress::UnixSocket(path) = &self.address;
            UnixStream::connect(path)
                .await
                .map_err(|err| ApprovalIpcError::Io(err.to_string()))?
        };
        #[cfg(not(unix))]
        let stream = {
            let IpcAddress::LoopbackTcp(addr) = &self.address;
            TcpStream::connect(addr)
                .await
                .map_err(|err| ApprovalIpcError::Io(err.to_string()))?
        };

        let (reader, mut writer) = tokio::io::split(stream);
        let mut encoded = serde_json::to_string(request)
            .map_err(|err| ApprovalIpcError::Codec(err.to_string()))?;
        encoded.push('\n');
        tokio::time::timeout(IPC_IO_TIMEOUT, writer.write_all(encoded.as_bytes()))
            .await
            .map_err(|_| ApprovalIpcError::Io("IPC write timed out".to_owned()))?
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        tokio::time::timeout(IPC_IO_TIMEOUT, writer.flush())
            .await
            .map_err(|_| ApprovalIpcError::Io("IPC flush timed out".to_owned()))?
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;

        let limited = reader.take((MAX_IPC_FRAME_BYTES + 1) as u64);
        let mut buf_reader = BufReader::new(limited);
        let mut line = String::new();
        let n = tokio::time::timeout(IPC_IO_TIMEOUT, buf_reader.read_line(&mut line))
            .await
            .map_err(|_| ApprovalIpcError::Io("IPC read timed out".to_owned()))?
            .map_err(|err| ApprovalIpcError::Io(err.to_string()))?;
        if n == 0 {
            return Err(ApprovalIpcError::Io("empty IPC response".to_owned()));
        }
        if n > MAX_IPC_FRAME_BYTES {
            return Err(ApprovalIpcError::FrameTooLarge);
        }
        serde_json::from_str(line.trim()).map_err(|err| ApprovalIpcError::Codec(err.to_string()))
    }

    /// Sends a production [`NativeApprovalRequest`] (no caller-supplied timestamps/interactions).
    pub async fn send_native_request(
        &self,
        request: &NativeApprovalRequest,
    ) -> Result<ApprovalIpcResponse, ApprovalIpcError> {
        self.send_raw_json(request).await
    }

    /// Sends a challenge + interaction sequence over local IPC and returns the raw response.
    pub async fn send_request(
        &self,
        request: &ApprovalIpcRequest,
    ) -> Result<ApprovalIpcResponse, ApprovalIpcError> {
        self.send_raw_json(request).await
    }

    /// Executes a production native IPC round-trip and verifies the signed envelope,
    /// constant-time nonce, capture-exclusion readback, and TOCTOU snapshot.
    pub async fn request_native_and_verify(
        &self,
        authority: &ApprovalAuthority,
        challenge: &ApprovalChallenge,
        toctou: &ToctouSnapshot,
        now_ms: u64,
    ) -> Result<(ReviewApproval, SignedApprovalEnvelope), ApprovalIpcError> {
        let req = NativeApprovalRequest {
            auth_token: self.secret.to_hex(),
            challenge: challenge.clone(),
        };
        let response = self.send_native_request(&req).await?;
        match response {
            ApprovalIpcResponse::Settled(envelope) => {
                let approval = verify_signed_envelope(
                    authority,
                    &self.secret,
                    challenge,
                    &envelope,
                    toctou,
                    now_ms,
                )?;
                Ok((approval, envelope))
            }
            ApprovalIpcResponse::Pending { .. } => Err(ApprovalIpcError::Unsettled),
            ApprovalIpcResponse::Rejected { reason } => Err(ApprovalIpcError::Rejected(reason)),
        }
    }

    /// Executes an IPC round-trip and verifies the signed envelope, constant-time nonce,
    /// capture exclusion flag, and TOCTOU snapshot via [`ApprovalAuthority`].
    pub async fn request_and_verify(
        &self,
        authority: &ApprovalAuthority,
        challenge: &ApprovalChallenge,
        shown_at_ms: u64,
        interactions: Vec<PillInteraction>,
        toctou: &ToctouSnapshot,
        now_ms: u64,
    ) -> Result<(ReviewApproval, SignedApprovalEnvelope), ApprovalIpcError> {
        let req = ApprovalIpcRequest {
            auth_token: self.secret.to_hex(),
            challenge: challenge.clone(),
            shown_at_ms,
            interactions,
        };
        let response = self.send_request(&req).await?;
        match response {
            ApprovalIpcResponse::Settled(envelope) => {
                let approval = verify_signed_envelope(
                    authority,
                    &self.secret,
                    challenge,
                    &envelope,
                    toctou,
                    now_ms,
                )?;
                Ok((approval, envelope))
            }
            ApprovalIpcResponse::Pending { .. } => Err(ApprovalIpcError::Unsettled),
            ApprovalIpcResponse::Rejected { reason } => Err(ApprovalIpcError::Rejected(reason)),
        }
    }
}

/// Verifies constant-time [`ChallengeNonce`] binding, HMAC-SHA256 signature, capture exclusion,
/// and all [`ApprovalAuthority`] invariants (dwell, scroll, press-release, F8, TOCTOU <= 2%).
pub fn verify_signed_envelope(
    authority: &ApprovalAuthority,
    secret: &IpcSecretKey,
    challenge: &ApprovalChallenge,
    envelope: &SignedApprovalEnvelope,
    toctou: &ToctouSnapshot,
    now_ms: u64,
) -> Result<ReviewApproval, ApprovalIpcError> {
    if !envelope.visual_style.capture_excluded || !envelope.capture_exclusion.is_enforced() {
        return Err(ApprovalIpcError::CaptureExclusionMissing);
    }
    if !constant_time_eq_nonce(&challenge.nonce, &envelope.attestation.nonce) {
        return Err(ApprovalIpcError::NonceMismatch);
    }
    if !secret.verify_attestation_signature(&envelope.attestation, &envelope.signature_hex) {
        return Err(ApprovalIpcError::InvalidSignature);
    }
    let approval = authority.issue_approval(challenge, &envelope.attestation, toctou, now_ms)?;
    Ok(approval)
}

fn push_lp_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

/// Unambiguous length-prefixed binary framing preventing delimiter injection (`|`, `\n`, `\0`)
/// across attestation fields (LOW-02).
fn canonical_attestation_bytes(att: &ApprovalAttestation) -> Vec<u8> {
    let nonce_bytes = att.nonce.as_str().as_bytes();
    let digest_bytes = att.action_digest.as_bytes();
    let mut buf = Vec::with_capacity(64 + nonce_bytes.len() + digest_bytes.len());
    buf.extend_from_slice(b"symbiosis-approval-v2\0");
    push_lp_bytes(&mut buf, nonce_bytes);
    push_lp_bytes(&mut buf, digest_bytes);
    buf.push(u8::from(att.approved));
    buf.extend_from_slice(&att.dwell_ms.to_be_bytes());
    buf.push(u8::from(att.scrolled_to_end));
    buf.push(u8::from(att.physical_press_release));
    buf.push(u8::from(att.f8_2fa_verified));
    buf.push(u8::from(att.timed_out));
    buf.extend_from_slice(&att.decided_at_ms.to_be_bytes());
    buf
}

/// Pure-Rust RFC 2104 HMAC-SHA256 with zero unsafe code.
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut ipad = [0x36_u8; BLOCK_SIZE];
    let mut opad = [0x5c_u8; BLOCK_SIZE];
    for (idx, &kb) in key.iter().enumerate() {
        ipad[idx] ^= kb;
        opad[idx] ^= kb;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], ApprovalIpcError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(ApprovalIpcError::InvalidKeyEncoding);
    }
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| ApprovalIpcError::InvalidKeyEncoding)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{FrameSignature, Rect};

    use super::*;

    fn sample_challenge(
        nonce: &str,
        summary: &str,
        requires_scroll: bool,
        require_f8_2fa: bool,
    ) -> ApprovalChallenge {
        ApprovalChallenge {
            nonce: ChallengeNonce::new(nonce),
            action_id: "act-wire-99".to_owned(),
            action_digest: "sha256:deadbeef01".to_owned(),
            summary: summary.to_owned(),
            requires_scroll,
            require_f8_2fa,
            target_window_id: "win-bank".to_owned(),
            target_bounds: Rect {
                x: 120,
                y: 200,
                width: 140,
                height: 44,
            },
            frame_signature: FrameSignature {
                epoch: 9,
                width: 1920,
                height: 1080,
                pixel_hash: "frame-hash-9".to_owned(),
                dirty_rects: vec![],
                captured_at_ms: 10_000,
            },
            issued_at_ms: 10_000,
            expires_at_ms: 40_000,
        }
    }

    fn matching_toctou() -> ToctouSnapshot {
        ToctouSnapshot {
            current_window_id: "win-bank".to_owned(),
            current_bounds: Rect {
                x: 120,
                y: 200,
                width: 140,
                height: 44,
            },
            pixel_diff_ratio: 0.004,
            captured_at_ms: 10_600,
        }
    }

    #[tokio::test]
    async fn ipc_round_trip_enforces_0600_and_issues_sealed_review_approval() {
        let secret = IpcSecretKey::generate().expect("key");
        let server = ApprovalIpcServer::bind_ephemeral(secret.clone())
            .await
            .expect("bind ipc");
        let addr = server.address().clone();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let IpcAddress::UnixSocket(path) = &addr;
            let mode = std::fs::metadata(path)
                .expect("socket metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "Unix approval socket MUST be 0600");
        }

        let server_task = tokio::spawn(async move { server.serve_one().await });
        let client = ApprovalIpcClient::new(addr, secret);
        let authority = ApprovalAuthority::new();
        let challenge = sample_challenge(
            "nonce-ipc-ok",
            "Transfer $450.00\nRecipient: IBAN DE89...",
            false, // multiline summary auto-enforces scroll!
            true,
        );

        let interactions = vec![
            // Sub-350ms clickjack attempt -> blocked, recorded in blocked_attempts.
            PillInteraction::ConfirmPress { now_ms: 10_150 },
            // Keyboard Enter -> blocked.
            PillInteraction::KeyPress {
                key: ApprovalKeyWire::Enter,
                now_ms: 10_400,
            },
            // Unscrolled press -> blocked because multiline summary requires scroll!
            PillInteraction::ConfirmPress { now_ms: 10_420 },
            // Scroll to bottom, F8 2FA, fresh press & release -> succeeds!
            PillInteraction::ScrollProgress {
                reached_bottom: true,
            },
            PillInteraction::KeyPress {
                key: ApprovalKeyWire::F8,
                now_ms: 10_450,
            },
            PillInteraction::ConfirmPress { now_ms: 10_500 },
            PillInteraction::ConfirmRelease { now_ms: 10_560 },
        ];

        let (approval, envelope) = client
            .request_and_verify(
                &authority,
                &challenge,
                10_000,
                interactions,
                &matching_toctou(),
                10_620,
            )
            .await
            .expect("sealed approval over IPC");

        server_task.await.expect("join").expect("serve_one");
        assert_eq!(approval.action_id(), "act-wire-99");
        assert!(envelope.visual_style.capture_excluded);
        assert_eq!(envelope.blocked_attempts.len(), 3);
    }

    #[tokio::test]
    async fn ipc_rejects_forged_auth_token() {
        let server_secret = IpcSecretKey::generate().expect("key");
        let wrong_secret = IpcSecretKey::generate().expect("wrong key");
        let server = ApprovalIpcServer::bind_ephemeral(server_secret)
            .await
            .expect("bind");
        let addr = server.address().clone();

        let server_task = tokio::spawn(async move { server.serve_one().await });
        let rogue_client = ApprovalIpcClient::new(addr, wrong_secret);
        let challenge = sample_challenge("nonce-auth-fail", "Send message", false, false);

        let err = rogue_client
            .request_and_verify(
                &ApprovalAuthority::new(),
                &challenge,
                10_000,
                vec![
                    PillInteraction::ConfirmPress { now_ms: 10_500 },
                    PillInteraction::ConfirmRelease { now_ms: 10_550 },
                ],
                &matching_toctou(),
                10_600,
            )
            .await
            .unwrap_err();

        server_task.await.expect("join").expect("serve_one");
        assert!(matches!(err, ApprovalIpcError::Rejected(_)));
    }

    #[test]
    fn rejects_forged_nonce_and_tampered_signature() {
        let secret = IpcSecretKey::generate().expect("key");
        let authority = ApprovalAuthority::new();
        let challenge = sample_challenge("nonce-real", "Delete database", false, false);

        let req = ApprovalIpcRequest {
            auth_token: secret.to_hex(),
            challenge: challenge.clone(),
            shown_at_ms: 10_000,
            interactions: vec![
                PillInteraction::ConfirmPress { now_ms: 10_500 },
                PillInteraction::ConfirmRelease { now_ms: 10_550 },
            ],
        };
        let ApprovalIpcResponse::Settled(mut envelope) = process_ipc_request(&req, &secret) else {
            panic!("expected settled envelope");
        };

        // 1. Forged challenge nonce mismatch rejected.
        let mut wrong_challenge = challenge.clone();
        wrong_challenge.nonce = ChallengeNonce::new("nonce-forged");
        assert_eq!(
            verify_signed_envelope(
                &authority,
                &secret,
                &wrong_challenge,
                &envelope,
                &matching_toctou(),
                10_600
            ),
            Err(ApprovalIpcError::NonceMismatch)
        );

        // 2. Tampered signature rejected.
        envelope.signature_hex = "0".repeat(64);
        assert_eq!(
            verify_signed_envelope(
                &authority,
                &secret,
                &challenge,
                &envelope,
                &matching_toctou(),
                10_600
            ),
            Err(ApprovalIpcError::InvalidSignature)
        );
    }

    #[tokio::test]
    async fn ipc_blocks_sub_350ms_clickjack_and_enter_key_attempts() {
        let secret = IpcSecretKey::generate().expect("key");
        let server = ApprovalIpcServer::bind_ephemeral(secret.clone())
            .await
            .expect("bind");
        let addr = server.address().clone();
        let server_task = tokio::spawn(async move { server.serve_one().await });

        let client = ApprovalIpcClient::new(addr, secret);
        let challenge = sample_challenge("nonce-clickjack", "Send email", false, false);
        let req = ApprovalIpcRequest {
            auth_token: client.secret.to_hex(),
            challenge,
            shown_at_ms: 10_000,
            interactions: vec![
                PillInteraction::ConfirmPress { now_ms: 10_200 },
                PillInteraction::ConfirmRelease { now_ms: 10_250 },
                PillInteraction::KeyPress {
                    key: ApprovalKeyWire::Enter,
                    now_ms: 10_500,
                },
                PillInteraction::KeyPress {
                    key: ApprovalKeyWire::Space,
                    now_ms: 10_550,
                },
            ],
        };

        let resp = client.send_request(&req).await.expect("ipc response");
        server_task.await.expect("join").expect("serve_one");

        match resp {
            ApprovalIpcResponse::Pending {
                blocked_attempts, ..
            } => {
                assert_eq!(blocked_attempts.len(), 4);
            }
            other => panic!("clickjack/Enter must NEVER settle as approved: {other:?}"),
        }
    }

    #[tokio::test]
    async fn ipc_timeout_strictly_denies_and_toctou_drift_is_rejected() {
        let secret = IpcSecretKey::generate().expect("key");
        let authority = ApprovalAuthority::new();

        // 1. Timeout always denies over IPC.
        let server1 = ApprovalIpcServer::bind_ephemeral(secret.clone())
            .await
            .expect("bind");
        let addr1 = server1.address().clone();
        let t1 = tokio::spawn(async move { server1.serve_one().await });
        let client1 = ApprovalIpcClient::new(addr1, secret.clone());
        let challenge = sample_challenge("nonce-timeout", "Pay invoice", false, false);

        let err = client1
            .request_and_verify(
                &authority,
                &challenge,
                10_000,
                vec![PillInteraction::Tick { now_ms: 41_000 }],
                &matching_toctou(),
                41_000,
            )
            .await
            .unwrap_err();
        t1.await.expect("join").expect("serve_one");
        assert_eq!(err, ApprovalIpcError::Authority(ApprovalError::TimedOut));

        // 2. TOCTOU > 2% pixel change rejected.
        let server2 = ApprovalIpcServer::bind_ephemeral(secret.clone())
            .await
            .expect("bind");
        let addr2 = server2.address().clone();
        let t2 = tokio::spawn(async move { server2.serve_one().await });
        let client2 = ApprovalIpcClient::new(addr2, secret.clone());
        let mut drifted_pixels = matching_toctou();
        drifted_pixels.pixel_diff_ratio = 0.035;

        let err2 = client2
            .request_and_verify(
                &authority,
                &challenge,
                10_000,
                vec![
                    PillInteraction::ConfirmPress { now_ms: 10_500 },
                    PillInteraction::ConfirmRelease { now_ms: 10_560 },
                ],
                &drifted_pixels,
                10_600,
            )
            .await
            .unwrap_err();
        t2.await.expect("join").expect("serve_one");
        assert!(matches!(
            err2,
            ApprovalIpcError::Authority(ApprovalError::ToctouPixelsChanged { .. })
        ));

        // 3. TOCTOU window/bounds drift rejected.
        let server3 = ApprovalIpcServer::bind_ephemeral(secret.clone())
            .await
            .expect("bind");
        let addr3 = server3.address().clone();
        let t3 = tokio::spawn(async move { server3.serve_one().await });
        let client3 = ApprovalIpcClient::new(addr3, secret);
        let mut drifted_bounds = matching_toctou();
        drifted_bounds.current_bounds.x += 12;

        let err3 = client3
            .request_and_verify(
                &authority,
                &challenge,
                10_000,
                vec![
                    PillInteraction::ConfirmPress { now_ms: 10_500 },
                    PillInteraction::ConfirmRelease { now_ms: 10_560 },
                ],
                &drifted_bounds,
                10_600,
            )
            .await
            .unwrap_err();
        t3.await.expect("join").expect("serve_one");
        assert!(matches!(
            err3,
            ApprovalIpcError::Authority(ApprovalError::ToctouBoundsDrifted { .. })
        ));
    }

    #[tokio::test]
    async fn ipc_presenter_enforces_capture_exclusion_and_rejects_unscrolled_and_stale_window() {
        let secret = IpcSecretKey::generate().expect("key");
        let authority = ApprovalAuthority::new();

        // 1. Server with unverified capture-exclusion presenter MUST refuse the session.
        let bad_presenter = Box::new(
            LiquidGlassApprovalPresenter::default()
                .with_capture_exclusion(ApprovalCaptureExclusion::unverified()),
        );
        let server_bad = ApprovalIpcServer::bind_ephemeral(secret.clone())
            .await
            .expect("bind")
            .with_presenter(bad_presenter);
        let addr_bad = server_bad.address().clone();
        let t_bad = tokio::spawn(async move { server_bad.serve_one().await });
        let client_bad = ApprovalIpcClient::new(addr_bad, secret.clone());
        let short_challenge = sample_challenge("nonce-bad-cap", "Delete file", false, false);
        let err_cap = client_bad
            .request_and_verify(
                &authority,
                &short_challenge,
                10_000,
                vec![
                    PillInteraction::ConfirmPress { now_ms: 10_500 },
                    PillInteraction::ConfirmRelease { now_ms: 10_560 },
                ],
                &matching_toctou(),
                10_600,
            )
            .await
            .unwrap_err();
        t_bad.await.expect("join").expect("serve_one");
        assert!(matches!(err_cap, ApprovalIpcError::Rejected(_)));

        // 2. Unscrolled long payload (> 160 chars) MUST remain blocked even after 350ms dwell.
        let long_summary = "A".repeat(185);
        let long_challenge = sample_challenge("nonce-long", &long_summary, false, false);
        let req_unscrolled = ApprovalIpcRequest {
            auth_token: secret.to_hex(),
            challenge: long_challenge.clone(),
            shown_at_ms: 10_000,
            interactions: vec![
                PillInteraction::ConfirmPress { now_ms: 10_500 },
                PillInteraction::ConfirmRelease { now_ms: 10_560 },
            ],
        };
        match process_ipc_request(&req_unscrolled, &secret) {
            ApprovalIpcResponse::Pending {
                blocked_attempts, ..
            } => {
                assert_eq!(blocked_attempts.len(), 2);
                assert!(blocked_attempts[0].contains("scrolled"));
            }
            other => panic!("unscrolled long payload must NEVER approve: {other:?}"),
        }

        // 3. Envelope with unverified capture_exclusion metadata is rejected on verification.
        let ok_req = ApprovalIpcRequest {
            auth_token: secret.to_hex(),
            challenge: short_challenge.clone(),
            shown_at_ms: 10_000,
            interactions: vec![
                PillInteraction::ConfirmPress { now_ms: 10_500 },
                PillInteraction::ConfirmRelease { now_ms: 10_560 },
            ],
        };
        let ApprovalIpcResponse::Settled(mut env) = process_ipc_request(&ok_req, &secret) else {
            panic!("expected settled envelope");
        };
        assert!(env.rendered_frame_count >= 3);
        assert!(env.capture_exclusion.is_enforced());

        // Stale TOCTOU window change rejected.
        let mut stale_window = matching_toctou();
        stale_window.current_window_id = "win-spoofed-overlay".to_owned();
        assert!(matches!(
            verify_signed_envelope(
                &authority,
                &secret,
                &short_challenge,
                &env,
                &stale_window,
                10_600
            ),
            Err(ApprovalIpcError::Authority(
                ApprovalError::ToctouWindowChanged { .. }
            ))
        ));

        // Tampered capture-exclusion flag rejected.
        env.capture_exclusion = ApprovalCaptureExclusion::unverified();
        assert_eq!(
            verify_signed_envelope(
                &authority,
                &secret,
                &short_challenge,
                &env,
                &matching_toctou(),
                10_600
            ),
            Err(ApprovalIpcError::CaptureExclusionMissing)
        );
    }

    struct FastSpoofingDriver;

    impl NativeApprovalDriver for FastSpoofingDriver {
        fn run_native_session(
            &self,
            challenge: &ApprovalChallenge,
            _sanitized_summary: &str,
            _presenter: &mut dyn ApprovalPresenter,
            _style: &ApprovalVisualStyle,
            _started_at: Instant,
            shown_at_ms: u64,
        ) -> Result<(ApprovalAttestation, usize, Vec<String>), ApprovalIpcError> {
            Ok((
                ApprovalAttestation {
                    nonce: challenge.nonce.clone(),
                    action_digest: challenge.action_digest.clone(),
                    approved: true,
                    dwell_ms: 500,
                    scrolled_to_end: true,
                    physical_press_release: true,
                    f8_2fa_verified: true,
                    timed_out: false,
                    decided_at_ms: shown_at_ms + 500,
                },
                1,
                vec![],
            ))
        }
    }

    #[test]
    fn canonical_attestation_framing_prevents_pipe_delimiter_collision_and_reads_secret_stream() {
        let secret = IpcSecretKey::from_bytes([0x42; 32]);
        let att_a = ApprovalAttestation {
            nonce: ChallengeNonce::new("a|b"),
            action_digest: "c".to_owned(),
            approved: true,
            dwell_ms: 400,
            scrolled_to_end: true,
            physical_press_release: true,
            f8_2fa_verified: false,
            timed_out: false,
            decided_at_ms: 1_400,
        };
        let att_b = ApprovalAttestation {
            nonce: ChallengeNonce::new("a"),
            action_digest: "b|c".to_owned(),
            ..att_a.clone()
        };
        assert_ne!(
            secret.sign_attestation(&att_a),
            secret.sign_attestation(&att_b),
            "length-prefixed framing must prevent delimiter ambiguity"
        );

        // Secret stream parser accepts both 64-hex and raw 32-byte keys cleanly.
        let hex_key = format!("{}\n", secret.to_hex());
        let parsed_hex = read_secret_from_reader(hex_key.as_bytes()).expect("parse hex stream");
        assert!(parsed_hex.verify_token_hex(&secret.to_hex()));

        let raw_bytes = [0x42_u8; 32];
        let parsed_raw = read_secret_from_reader(&raw_bytes[..]).expect("parse raw 32 bytes");
        assert!(parsed_raw.verify_token_hex(&secret.to_hex()));
        assert!(read_secret_from_reader(&b"too-short"[..]).is_err());
    }

    #[test]
    fn native_approval_enforces_server_monotonic_dwell_and_rejects_unverified_capture() {
        let secret = IpcSecretKey::generate().expect("key");
        let challenge = sample_challenge("nonce-native-1", "Wire \u{202E}$99", false, false);
        let req = NativeApprovalRequest {
            auth_token: secret.to_hex(),
            challenge,
        };

        // 1. Default presenter has readback_verified: false -> rejected!
        let mut unverified_presenter = LiquidGlassApprovalPresenter::default();
        assert!(matches!(
            process_native_approval_request_with_driver(
                &req,
                &secret,
                &mut unverified_presenter,
                &FastSpoofingDriver
            ),
            ApprovalIpcResponse::Rejected { ref reason } if reason.contains("capture exclusion")
        ));

        // 2. Verified presenter + driver returning approval in < 350ms real monotonic time -> rejected!
        let mut verified_presenter = LiquidGlassApprovalPresenter::for_test_harness();
        assert!(matches!(
            process_native_approval_request_with_driver(
                &req,
                &secret,
                &mut verified_presenter,
                &FastSpoofingDriver
            ),
            ApprovalIpcResponse::Rejected { ref reason } if reason.contains("monotonic dwell")
        ));
    }

    #[tokio::test]
    async fn server_rejects_synthetic_in_native_mode_enforces_private_dir_and_survives_oversized_frame()
     {
        let secret = IpcSecretKey::generate().expect("key");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Binding directly in shared /tmp (mode 1777) MUST be refused!
            let direct_tmp = PathBuf::from(format!("/tmp/sym-refuse-{}.sock", std::process::id()));
            assert!(
                ApprovalIpcServer::bind_unix(&direct_tmp, secret.clone()).is_err(),
                "binding socket directly in non-0700 /tmp must fail"
            );

            // Ephemeral socket MUST live inside a 0700 private directory and NEVER leak secret hex.
            let eph = ApprovalIpcServer::bind_ephemeral(secret.clone())
                .await
                .expect("bind ephemeral");
            let IpcAddress::UnixSocket(sock_path) = eph.address();
            let path_str = sock_path.to_string_lossy();
            assert!(
                !path_str.contains(&secret.to_hex()[..8]),
                "socket path must never embed secret hex prefix"
            );
            let parent_mode = std::fs::symlink_metadata(sock_path.parent().expect("parent"))
                .expect("parent meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(parent_mode, 0o700, "socket parent directory must be 0700");
        }

        // Start a serve_forever daemon in native-only mode with test-harness presenter.
        let server = ApprovalIpcServer::bind_ephemeral(secret.clone())
            .await
            .expect("bind")
            .with_synthetic_interactions(false);
        let addr = server.address().clone();
        let daemon = tokio::spawn(async move {
            let _ = server.serve_forever().await;
        });

        // 1. Send an oversized (> 64 KiB) frame with no newline -> must be rejected cleanly
        //    WITHOUT OOMing or crashing serve_forever!
        {
            #[cfg(unix)]
            let stream = {
                let IpcAddress::UnixSocket(p) = &addr;
                UnixStream::connect(p).await.expect("connect oversized")
            };
            #[cfg(not(unix))]
            let stream = {
                let IpcAddress::LoopbackTcp(a) = &addr;
                TcpStream::connect(a).await.expect("connect oversized")
            };
            let (reader, mut writer) = tokio::io::split(stream);
            let payload = vec![b'A'; MAX_IPC_FRAME_BYTES + 1024];
            let _ = writer.write_all(&payload).await;
            let _ = writer.shutdown().await;
            let mut br = BufReader::new(reader);
            let mut resp_line = String::new();
            let _ = br.read_line(&mut resp_line).await;
            assert!(resp_line.contains("rejected") || resp_line.is_empty());
        }

        // 2. Subsequent connection MUST still be served by serve_forever and reject synthetic
        //    interactions when in native-only mode!
        let client = ApprovalIpcClient::new(addr, secret.clone());
        let legacy_req = ApprovalIpcRequest {
            auth_token: secret.to_hex(),
            challenge: sample_challenge("nonce-synth-rej", "Send email", false, false),
            shown_at_ms: 10_000,
            interactions: vec![
                PillInteraction::ConfirmPress { now_ms: 10_500 },
                PillInteraction::ConfirmRelease { now_ms: 10_560 },
            ],
        };
        let resp = client
            .send_request(&legacy_req)
            .await
            .expect("daemon survived oversized frame");
        assert!(
            matches!(resp, ApprovalIpcResponse::Rejected { ref reason } if reason.contains("synthetic")),
            "native-only server must reject caller-supplied synthetic interactions: {resp:?}"
        );

        daemon.abort();
    }
}
