//! First-class provider account auto-discovery for signed-in CLI subscriptions
//! (`agy` Antigravity, `codex` `ChatGPT`, `opencode`, `gemini`, and opt-in `claude`).
//!
//! Security invariant: discovery ONLY checks whether the provider CLI executable exists
//! on `PATH` or standard install locations. It NEVER reads, inspects, or logs raw OAuth
//! credentials, session cookies, or token files.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cli_bridge::{CliBridgeProtocol, SandboxedCliBridgeProvider};
use crate::{CliBridgeSandboxSpec, ProviderError};

/// Metadata describing a locally installed subscription-backed provider CLI account.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedAccount {
    /// Stable short identifier (e.g. `"agy"`, `"codex"`, `"opencode"`, `"gemini"`, `"claude"`).
    pub id: String,
    /// Human-readable display name shown in Studio and `symbiosis accounts`.
    pub display_name: String,
    /// Resolved executable path if detected on this machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// True when the executable binary was found and is runnable.
    pub available: bool,
    /// Sandboxed stdio transport used to talk to the provider account.
    pub transport: String,
    /// Subscription-backed provider accounts do NOT require a pay-per-token API key.
    pub requires_api_key: bool,
    /// True when the user must explicitly opt in due to provider `ToS` restrictions (e.g. Claude).
    pub opt_in_tos_warning: bool,
    /// Optional human-readable `ToS` / opt-in warning text (non-empty for opt-in accounts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opt_in_warning: Option<String>,
    /// True for first-class primary default subscription accounts (`agy`, `codex`).
    pub is_primary_default: bool,
}

struct AccountDescriptor {
    id: &'static str,
    binary: &'static str,
    display_name: &'static str,
    transport: &'static str,
    opt_in_tos_warning: bool,
    opt_in_warning: Option<&'static str>,
    is_primary_default: bool,
}

const KNOWN_ACCOUNTS: &[AccountDescriptor] = &[
    AccountDescriptor {
        id: "agy",
        binary: "agy",
        display_name: "Antigravity (Google Account)",
        transport: "agy acp",
        opt_in_tos_warning: false,
        opt_in_warning: None,
        is_primary_default: true,
    },
    AccountDescriptor {
        id: "codex",
        binary: "codex",
        display_name: "Codex (ChatGPT Account)",
        transport: "codex app-server --listen stdio://",
        opt_in_tos_warning: false,
        opt_in_warning: None,
        is_primary_default: true,
    },
    AccountDescriptor {
        id: "opencode",
        binary: "opencode",
        display_name: "OpenCode (ACP Account)",
        transport: "opencode acp",
        opt_in_tos_warning: false,
        opt_in_warning: None,
        is_primary_default: false,
    },
    AccountDescriptor {
        id: "gemini",
        binary: "gemini",
        display_name: "Gemini CLI (Google Account)",
        transport: "gemini acp",
        opt_in_tos_warning: false,
        opt_in_warning: None,
        is_primary_default: false,
    },
    AccountDescriptor {
        id: "claude",
        binary: "claude",
        display_name: "Claude CLI (Opt-In)",
        transport: "claude -p --input-format stream-json",
        opt_in_tos_warning: true,
        opt_in_warning: Some(
            "Opt-in only: review Anthropic Terms of Service before bridging a consumer Claude CLI subscription.",
        ),
        is_primary_default: false,
    },
];

/// Probes `PATH` and standard install locations for signed-in provider CLI accounts
/// (`agy`, `codex`, `opencode`, `gemini`, `claude`).
///
/// NEVER reads or logs any session token or auth file.
pub fn detect_provider_accounts() -> Vec<DetectedAccount> {
    let dirs = standard_account_search_dirs();
    detect_provider_accounts_in_dirs(&dirs)
}

/// Deterministic directory-scoped version of [`detect_provider_accounts`] for testing
/// and custom search paths.
pub fn detect_provider_accounts_in_dirs(search_dirs: &[PathBuf]) -> Vec<DetectedAccount> {
    KNOWN_ACCOUNTS
        .iter()
        .map(|desc| {
            let resolved = find_executable_in_dirs(desc.binary, search_dirs);
            DetectedAccount {
                id: desc.id.to_owned(),
                display_name: desc.display_name.to_owned(),
                available: resolved.is_some(),
                binary_path: resolved.map(|p| p.display().to_string()),
                transport: desc.transport.to_owned(),
                requires_api_key: false,
                opt_in_tos_warning: desc.opt_in_tos_warning,
                opt_in_warning: desc.opt_in_warning.map(str::to_owned),
                is_primary_default: desc.is_primary_default,
            }
        })
        .collect()
}

/// Returns the preferred primary default account (`agy` first, then `codex`) that is
/// currently available on this machine.
pub fn primary_available_account(accounts: &[DetectedAccount]) -> Option<&DetectedAccount> {
    accounts
        .iter()
        .find(|acct| acct.is_primary_default && acct.available && !acct.opt_in_tos_warning)
}

/// Builds a hardened [`SandboxedCliBridgeProvider`] for a detected provider account ID
/// (`agy`, `codex`, `opencode`, `gemini`, or opt-in `claude`), optionally pinned to a
/// resolved `binary_path`.
pub fn build_account_bridge_provider(
    account_id: &str,
    binary_path: Option<&str>,
) -> Result<SandboxedCliBridgeProvider, ProviderError> {
    let normalized = account_id
        .trim()
        .strip_prefix("account:")
        .unwrap_or(account_id.trim())
        .to_ascii_lowercase();

    let (mut spec, protocol, fallback_spec) = match normalized.as_str() {
        "agy" | "antigravity" => (
            CliBridgeSandboxSpec::agy_acp(),
            CliBridgeProtocol::AgyAcp,
            None,
        ),
        "codex" | "chatgpt" => (
            CliBridgeSandboxSpec::codex_app_server(),
            CliBridgeProtocol::CodexAppServerJsonRpc,
            Some(CliBridgeSandboxSpec::codex_exec()),
        ),
        "opencode" => (
            CliBridgeSandboxSpec::opencode_acp(),
            CliBridgeProtocol::AgyAcp,
            None,
        ),
        "gemini" => (
            CliBridgeSandboxSpec::gemini_acp(),
            CliBridgeProtocol::AgyAcp,
            None,
        ),
        "claude" => (
            CliBridgeSandboxSpec::acp_claude(),
            CliBridgeProtocol::AcpStreamJson,
            None,
        ),
        other => {
            return Err(ProviderError::NotConfigured(format!(
                "unknown provider account '{other}' (expected agy, codex, opencode, gemini, or claude)"
            )));
        }
    };

    if let Some(path) = binary_path.map(str::trim).filter(|s| !s.is_empty()) {
        path.clone_into(&mut spec.binary);
    }

    let mut provider = SandboxedCliBridgeProvider::new(spec, protocol);
    if let Some(mut fb) = fallback_spec {
        if let Some(path) = binary_path.map(str::trim).filter(|s| !s.is_empty()) {
            path.clone_into(&mut fb.binary);
        }
        provider = provider.with_single_turn_fallback(fb, CliBridgeProtocol::CodexExecFallback);
    }

    Ok(provider)
}

/// Returns ordered unique directories searched for provider account binaries:
/// 1. `~/.local/state/omarchy/agent-accounts/bin`
/// 2. `PATH` entries
/// 3. `~/.local/bin`, `/usr/bin`, `/usr/local/bin`, `/opt/homebrew/bin`
pub fn standard_account_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_unique = |path: PathBuf| {
        if !path.as_os_str().is_empty() && seen.insert(path.clone()) {
            dirs.push(path);
        }
    };

    if let Some(home) = user_home_dir() {
        push_unique(
            home.join(".local")
                .join("state")
                .join("omarchy")
                .join("agent-accounts")
                .join("bin"),
        );
        push_unique(home.join(".local").join("bin"));
    }

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            push_unique(dir);
        }
    }

    for fixed in ["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
        push_unique(PathBuf::from(fixed));
    }

    dirs
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn find_executable_in_dirs(binary: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    #[cfg(windows)]
    let candidates: Vec<String> = vec![
        format!("{binary}.exe"),
        format!("{binary}.cmd"),
        format!("{binary}.bat"),
        binary.to_owned(),
    ];
    #[cfg(not(windows))]
    let candidates: Vec<String> = vec![binary.to_owned()];

    for dir in dirs {
        for name in &candidates {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_fake_bin(dir: &Path, name: &str) -> PathBuf {
        #[cfg(windows)]
        let file_name = format!("{name}.cmd");
        #[cfg(not(windows))]
        let file_name = name.to_owned();

        let path = dir.join(file_name);
        std::fs::write(&path, "#!/bin/sh\necho ok\n").expect("write fake bin");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod +x");
        }
        path
    }

    #[test]
    fn detects_agy_codex_and_marks_claude_with_opt_in_tos_warning() {
        let dir =
            std::env::temp_dir().join(format!("symbiosis-accounts-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let agy_path = create_fake_bin(&dir, "agy");
        let codex_path = create_fake_bin(&dir, "codex");
        let claude_path = create_fake_bin(&dir, "claude");

        let accounts = detect_provider_accounts_in_dirs(std::slice::from_ref(&dir));
        assert_eq!(accounts.len(), 5);

        let agy = accounts.iter().find(|a| a.id == "agy").expect("agy");
        assert!(agy.available);
        assert_eq!(agy.binary_path.as_deref(), Some(agy_path.to_str().unwrap()));
        assert!(!agy.requires_api_key);
        assert!(!agy.opt_in_tos_warning);
        assert!(agy.is_primary_default);

        let codex = accounts.iter().find(|a| a.id == "codex").expect("codex");
        assert!(codex.available);
        assert_eq!(
            codex.binary_path.as_deref(),
            Some(codex_path.to_str().unwrap())
        );
        assert!(!codex.requires_api_key);
        assert!(codex.is_primary_default);

        let claude = accounts.iter().find(|a| a.id == "claude").expect("claude");
        assert!(claude.available);
        assert_eq!(
            claude.binary_path.as_deref(),
            Some(claude_path.to_str().unwrap())
        );
        assert!(claude.opt_in_tos_warning);
        assert!(claude.opt_in_warning.is_some());
        assert!(!claude.is_primary_default);

        let opencode = accounts
            .iter()
            .find(|a| a.id == "opencode")
            .expect("opencode");
        assert!(!opencode.available);

        // Primary default prefers agy first.
        let primary = primary_available_account(&accounts).expect("primary");
        assert_eq!(primary.id, "agy");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_sandboxed_bridge_providers_for_known_accounts() {
        for id in ["agy", "codex", "opencode", "gemini", "claude"] {
            let bridge = build_account_bridge_provider(id, None).expect("build bridge");
            assert!(bridge.sandbox_spec().disable_builtin_tools);
            assert!(bridge.sandbox_spec().disable_mcp_servers);
            assert!(bridge.sandbox_spec().kill_on_tool_attempt);
        }
        assert!(build_account_bridge_provider("unknown-cli", None).is_err());
    }
}
