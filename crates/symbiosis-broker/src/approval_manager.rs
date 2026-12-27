//! Broker-side manager for the privilege-separated `symbiosis-approval` child process.
//!
//! Security invariants:
//! - Ephemeral 256-bit [`IpcSecretKey`] is delivered strictly over an inherited stdin pipe
//!   (`--secret-stdin`) and zeroized immediately after writing — NEVER passed via CLI args,
//!   environment variables, or `bridge.json`.
//! - On Unix, binds a `0600` Unix domain socket inside a broker-created `0700` private directory
//!   verified via `SO_PEERCRED` / `getpeereid`.
//! - On Windows, binds an authenticated `127.0.0.1` loopback TCP port.
//! - Cleanly kills/reaps the child process and removes the private socket directory on shutdown
//!   or `Drop`.

#[cfg(unix)]
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use symbiosis_approval::{
    ApprovalIpcClient, ApprovalIpcError, ApprovalIpcResponse, IpcAddress, IpcSecretKey,
    NativeApprovalRequest,
};
use symbiosis_protocol::ApprovalChallenge;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::engine::{ApprovalDelivery, ApprovalProvider};

/// Managed handle to a broker-spawned isolated `symbiosis-approval` IPC server process.
pub struct NativeApprovalManager {
    binary_path: PathBuf,
    address: IpcAddress,
    secret: IpcSecretKey,
    child: Mutex<Option<Child>>,
    #[cfg(unix)]
    socket_dir: PathBuf,
}

impl std::fmt::Debug for NativeApprovalManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeApprovalManager")
            .field("binary_path", &self.binary_path)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl NativeApprovalManager {
    /// Looks for a sibling `symbiosis-approval` binary alongside the running broker executable
    /// and spawns it with `secret` passed strictly via inherited `--secret-stdin`.
    pub async fn try_spawn_alongside_broker(secret: IpcSecretKey) -> Result<Self, String> {
        let binary = crate::Broker::<symbiosis_os::FakeDesktop>::locate_native_approval_binary()
            .ok_or_else(|| {
                "sibling symbiosis-approval binary not found alongside broker executable".to_owned()
            })?;
        Self::try_spawn_binary(&binary, secret).await
    }

    /// Spawns a specific `symbiosis-approval` binary with `secret` delivered over `--secret-stdin`
    /// and waits briefly for its private IPC endpoint to accept connections.
    pub async fn try_spawn_binary(binary: &Path, secret: IpcSecretKey) -> Result<Self, String> {
        if !binary.is_file() {
            return Err(format!(
                "symbiosis-approval binary '{}' does not exist",
                binary.display()
            ));
        }

        #[cfg(unix)]
        let (socket_dir, address) = create_private_unix_socket_address()?;

        #[cfg(not(unix))]
        let address = reserve_loopback_address()?;

        let mut cmd = Command::new(binary);
        #[cfg(unix)]
        {
            let IpcAddress::UnixSocket(ref sock_path) = address;
            cmd.arg("--ipc-socket").arg(sock_path);
        }
        #[cfg(not(unix))]
        {
            let IpcAddress::LoopbackTcp(sock_addr) = address;
            cmd.arg("--ipc-port").arg(sock_addr.port().to_string());
        }
        cmd.arg("--secret-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            #[cfg(unix)]
            let _ = std::fs::remove_dir_all(&socket_dir);
            format!(
                "failed to spawn symbiosis-approval '{}': {err}",
                binary.display()
            )
        })?;

        // Deliver the 256-bit key strictly via inherited stdin pipe and zeroize immediately.
        if let Some(mut stdin) = child.stdin.take() {
            let secret_hex = Zeroizing::new(secret.to_hex());
            let write_res = async {
                stdin.write_all(secret_hex.as_bytes()).await?;
                stdin.flush().await?;
                stdin.shutdown().await
            }
            .await;
            drop(stdin);
            if let Err(err) = write_res {
                let _ = child.start_kill();
                let _ = child.wait().await;
                #[cfg(unix)]
                let _ = std::fs::remove_dir_all(&socket_dir);
                return Err(format!(
                    "failed writing ephemeral approval secret over stdin pipe: {err}"
                ));
            }
        }

        // Wait up to 1.5 s for the isolated IPC endpoint to come online (aborting if child exits).
        if let Err(err) =
            wait_for_ipc_ready(&mut child, &address, Duration::from_millis(1_500)).await
        {
            let _ = child.start_kill();
            let _ = child.wait().await;
            #[cfg(unix)]
            let _ = std::fs::remove_dir_all(&socket_dir);
            return Err(err);
        }

        tracing::info!(
            binary = %binary.display(),
            address = ?address,
            "spawned isolated symbiosis-approval IPC process (--secret-stdin)"
        );

        Ok(Self {
            binary_path: binary.to_path_buf(),
            address,
            secret,
            child: Mutex::new(Some(child)),
            #[cfg(unix)]
            socket_dir,
        })
    }

    pub fn binary_path(&self) -> &Path {
        &self.binary_path
    }

    pub fn address(&self) -> &IpcAddress {
        &self.address
    }

    /// Terminates and reaps the `symbiosis-approval` child process and removes the private
    /// socket directory cleanly.
    pub async fn shutdown(&self) {
        let child_opt = self.child.lock().await.take();
        if let Some(mut child) = child_opt {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_dir_all(&self.socket_dir);
        }
    }
}

impl Drop for NativeApprovalManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.try_lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.start_kill();
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_dir_all(&self.socket_dir);
        }
    }
}

#[async_trait]
impl ApprovalProvider for NativeApprovalManager {
    async fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        _shown_at_ms: u64,
    ) -> Result<ApprovalDelivery, ApprovalIpcError> {
        let client = ApprovalIpcClient::new(self.address.clone(), self.secret.clone());
        let req = NativeApprovalRequest {
            auth_token: self.secret.to_hex(),
            challenge: challenge.clone(),
        };
        match client.send_native_request(&req).await? {
            ApprovalIpcResponse::Settled(envelope) => Ok(ApprovalDelivery {
                envelope,
                secret: self.secret.clone(),
                pixel_diff_ratio_override: None,
            }),
            ApprovalIpcResponse::Pending { .. } => Err(ApprovalIpcError::Unsettled),
            ApprovalIpcResponse::Rejected { reason } => Err(ApprovalIpcError::Rejected(reason)),
        }
    }

    fn should_queue_pending_on_error(&self, err: &ApprovalIpcError) -> bool {
        match err {
            ApprovalIpcError::CaptureExclusionMissing => true,
            ApprovalIpcError::Rejected(reason) => {
                let lower = reason.to_ascii_lowercase();
                lower.contains("no interactive native os approval window")
                    || lower.contains("capture exclusion")
            }
            _ => false,
        }
    }
}

#[cfg(unix)]
fn create_private_unix_socket_address() -> Result<(PathBuf, IpcAddress), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).map_err(|err| format!("OS CSPRNG error: {err}"))?;
    let mut hex = String::with_capacity(16);
    for b in nonce {
        let _ = write!(hex, "{b:02x}");
    }

    let dir_name = format!("sym-a-{}-{hex}", std::process::id());
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let candidate_dir = base.join(&dir_name);
    // macOS `SUN_LEN` is 104 bytes; fall back to `/tmp` when TMPDIR/XDG_RUNTIME_DIR is too long.
    let private_dir = if candidate_dir.join("a.sock").as_os_str().len() < 96 {
        candidate_dir
    } else {
        PathBuf::from("/tmp").join(&dir_name)
    };

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&private_dir)
        .map_err(|err| {
            format!(
                "failed creating 0700 approval dir '{}': {err}",
                private_dir.display()
            )
        })?;
    std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("failed setting 0700 permissions on approval dir: {err}"))?;

    let socket_path = private_dir.join("a.sock");
    Ok((private_dir, IpcAddress::UnixSocket(socket_path)))
}

#[cfg(not(unix))]
fn reserve_loopback_address() -> Result<IpcAddress, String> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|err| format!("failed reserving loopback port for symbiosis-approval: {err}"))?;
    let addr = listener
        .local_addr()
        .map_err(|err| format!("failed reading reserved loopback port: {err}"))?;
    drop(listener);
    Ok(IpcAddress::LoopbackTcp(addr))
}

async fn wait_for_ipc_ready(
    child: &mut Child,
    address: &IpcAddress,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "symbiosis-approval exited before IPC listener became ready (status: {status})"
            ));
        }

        #[cfg(unix)]
        let ready = {
            let IpcAddress::UnixSocket(path) = address;
            path.exists() && tokio::net::UnixStream::connect(path).await.is_ok()
        };

        #[cfg(not(unix))]
        let ready = {
            let IpcAddress::LoopbackTcp(addr) = address;
            tokio::net::TcpStream::connect(addr).await.is_ok()
        };

        if ready {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for symbiosis-approval IPC endpoint {address:?}"
            ));
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}
