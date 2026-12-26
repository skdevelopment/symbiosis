//! Loopback daemon discovery (`0600` `bridge.json`), user config directory resolution,
//! and 256-bit OS CSPRNG Bearer token generation.

use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use symbiosis_api::BridgeDiscovery;
use symbiosis_policy::SecretString;
use symbiosis_protocol::PROTOCOL_VERSION;

/// Generates a cryptographically random 32-byte (64 hex char) Bearer token from OS CSPRNG.
pub fn generate_bearer_token() -> io::Result<SecretString> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| io::Error::other(format!("CSPRNG error: {err}")))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(SecretString::new(hex))
}

/// Resolves the per-user Symbiosis configuration directory:
/// - Linux: `$XDG_CONFIG_HOME/symbiosis` or `~/.config/symbiosis`
/// - macOS: `$XDG_CONFIG_HOME/symbiosis` (if set) or `~/Library/Application Support/symbiosis`
/// - Windows: `%APPDATA%\symbiosis` or `%LOCALAPPDATA%\symbiosis`
pub fn default_config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = std::env::var_os("APPDATA")
            && !dir.is_empty()
        {
            return PathBuf::from(dir).join("symbiosis");
        }
        if let Some(dir) = std::env::var_os("LOCALAPPDATA")
            && !dir.is_empty()
        {
            return PathBuf::from(dir).join("symbiosis");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("symbiosis");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("symbiosis");
        }
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("symbiosis");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home).join(".config").join("symbiosis");
        }
    }
    std::env::temp_dir().join("symbiosis")
}

/// Resolves the default `bridge.json` discovery path (`$XDG_RUNTIME_DIR/symbiosis/bridge.json`
/// when available on Linux, `%LOCALAPPDATA%\symbiosis\bridge.json` on Windows, or
/// `~/.config/symbiosis/bridge.json` on POSIX so the desktop Studio locates it automatically).
pub fn default_bridge_path() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        && !runtime.is_empty()
    {
        return PathBuf::from(runtime).join("symbiosis").join("bridge.json");
    }
    #[cfg(target_os = "windows")]
    if let Some(local) = std::env::var_os("LOCALAPPDATA")
        && !local.is_empty()
    {
        return PathBuf::from(local).join("symbiosis").join("bridge.json");
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("symbiosis").join("bridge.json");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".config")
                .join("symbiosis")
                .join("bridge.json");
        }
    }
    default_config_dir().join("bridge.json")
}

/// RAII guard that cleans up `bridge.json` when the broker server shuts down cleanly.
#[derive(Debug)]
pub struct BridgeDiscoveryGuard {
    path: PathBuf,
}

impl BridgeDiscoveryGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BridgeDiscoveryGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Constructs a [`BridgeDiscovery`] payload for a bound `127.0.0.1:<port>` listener.
pub fn build_discovery(port: u16, token: &SecretString) -> BridgeDiscovery {
    build_discovery_with_approval_key(port, token, None)
}

/// Constructs a [`BridgeDiscovery`] payload for a bound `127.0.0.1:<port>` listener,
/// optionally embedding the per-session ephemeral 256-bit HMAC approval authority key
/// strictly inside the `0600` `bridge.json` file (NEVER exposed over HTTP).
#[allow(clippy::cast_possible_truncation)]
pub fn build_discovery_with_approval_key(
    port: u16,
    token: &SecretString,
    approval_key_hex: Option<String>,
) -> BridgeDiscovery {
    let started_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    BridgeDiscovery {
        host: "127.0.0.1".to_owned(),
        port,
        token: token.expose().to_owned(),
        pid: std::process::id(),
        protocol_version: PROTOCOL_VERSION.to_owned(),
        started_at_ms,
        approval_key_hex,
    }
}

/// Writes `bridge.json` with strict `0600` owner-only permissions on POSIX systems.
pub fn write_bridge_discovery(
    path: &Path,
    discovery: &BridgeDiscovery,
) -> io::Result<BridgeDiscoveryGuard> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let payload = serde_json::to_vec_pretty(discovery)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(not(unix))]
    {
        std::fs::write(path, payload)?;
    }

    Ok(BridgeDiscoveryGuard {
        path: path.to_path_buf(),
    })
}

/// Reads and parses a `bridge.json` discovery file.
pub fn read_bridge_discovery(path: &Path) -> io::Result<BridgeDiscovery> {
    let raw = std::fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}
