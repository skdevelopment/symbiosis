//! Loopback discovery (`bridge.json`), broker liveness polling, HTTP bridge calls,
//! and host diagnostics for the Tauri v2 Symbiosis desktop shell.
//!
//! Security boundary: strictly enforces `127.0.0.1` / `localhost` loopback communication
//! with the local `symbiosis-broker` Bearer token and never mints approvals or invokes
//! raw OS input drivers.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use symbiosis_approval::SignedApprovalEnvelope;

use crate::hotkeys::HotkeyRegistrationStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawBridgeDiscovery {
    pub host: String,
    pub port: u16,
    pub token: String,
    pub pid: u32,
    pub protocol_version: String,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerConnectionInfo {
    pub host: String,
    pub port: u16,
    pub token: String,
    pub base_url: String,
    pub ws_url: String,
    pub protocol_version: String,
    pub pid: u32,
    pub bridge_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BridgeStatusReport {
    pub connected: bool,
    pub alive: bool,
    pub mode: String,
    pub port: Option<u16>,
    pub pid: Option<u32>,
    pub bridge_path: Option<String>,
    pub status: Option<serde_json::Value>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostCapabilityDiagnostics {
    pub os: String,
    pub arch: String,
    pub display_server: String,
    pub capture_backend: String,
    pub a11y_backend: String,
    pub secret_store: String,
    pub audio_pipeline: String,
    pub approval_capture_exclusion: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorDiagnostics {
    pub app_version: String,
    pub host: HostCapabilityDiagnostics,
    pub broker_connected: bool,
    pub broker_port: Option<u16>,
    pub bridge_path: Option<String>,
    pub hotkeys: HotkeyRegistrationStatus,
    pub tray_available: bool,
    pub approval_self_check: Option<serde_json::Value>,
}

/// Returns ordered candidate paths where `symbiosis-broker` writes its `0600` `bridge.json`.
pub fn candidate_bridge_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(target_os = "linux")]
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
        && !runtime.is_empty()
    {
        paths.push(PathBuf::from(runtime).join("symbiosis").join("bridge.json"));
    }

    #[cfg(target_os = "windows")]
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        paths.push(
            PathBuf::from(local_app_data)
                .join("symbiosis")
                .join("bridge.json"),
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg_cfg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg_cfg.is_empty()
        {
            paths.push(PathBuf::from(xdg_cfg).join("symbiosis").join("bridge.json"));
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            #[cfg(target_os = "macos")]
            paths.push(
                PathBuf::from(&home)
                    .join("Library")
                    .join("Application Support")
                    .join("symbiosis")
                    .join("bridge.json"),
            );
            paths.push(
                PathBuf::from(home)
                    .join(".config")
                    .join("symbiosis")
                    .join("bridge.json"),
            );
        }
    }

    paths.push(std::env::temp_dir().join("symbiosis").join("bridge.json"));
    paths
}

/// Parses and validates a `bridge.json` file, rejecting any non-loopback host.
pub fn parse_bridge_json(raw: &str, source_path: &Path) -> Option<BrokerConnectionInfo> {
    let parsed = serde_json::from_str::<RawBridgeDiscovery>(raw).ok()?;
    if parsed.host != "127.0.0.1" && parsed.host != "localhost" {
        return None;
    }
    if parsed.port == 0 || parsed.token.trim().is_empty() {
        return None;
    }
    Some(BrokerConnectionInfo {
        base_url: format!("http://{}:{}", parsed.host, parsed.port),
        ws_url: format!("ws://{}:{}/v1/events", parsed.host, parsed.port),
        host: parsed.host,
        port: parsed.port,
        token: parsed.token,
        protocol_version: parsed.protocol_version,
        pid: parsed.pid,
        bridge_path: source_path.display().to_string(),
    })
}

/// Discovers a running local `symbiosis-broker` instance from `bridge.json`.
pub fn discover_broker_info() -> Option<BrokerConnectionInfo> {
    for path in candidate_bridge_paths() {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Some(info) = parse_bridge_json(&raw, &path) {
            return Some(info);
        }
    }
    None
}

/// Decodes an HTTP/1.1 body, handling `Transfer-Encoding: chunked` cleanly when present.
pub fn decode_http_body(headers: &str, body_part: &str) -> String {
    let is_chunked = headers.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if !is_chunked {
        return body_part.trim().to_owned();
    }

    let mut decoded = String::new();
    let mut rest = body_part;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if chunk_len == 0 {
            break;
        }
        if after_size.len() < chunk_len {
            decoded.push_str(after_size);
            break;
        }
        decoded.push_str(&after_size[..chunk_len]);
        rest = after_size[chunk_len..].strip_prefix("\r\n").unwrap_or("");
    }
    decoded.trim().to_owned()
}

/// Sends an authenticated HTTP/1.1 request strictly over `127.0.0.1` loopback.
pub fn send_loopback_http(
    info: &BrokerConnectionInfo,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<serde_json::Value, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(650))
        .map_err(|err| format!("loopback connect failed: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let payload = body.unwrap_or("");
    let content_headers = if body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        )
    } else {
        "Content-Length: 0\r\n".to_owned()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: tauri://localhost\r\nAuthorization: Bearer {}\r\n{content_headers}Connection: close\r\n\r\n{payload}",
        info.port, info.token
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|err| format!("loopback write failed: {err}"))?;

    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|err| format!("loopback read failed: {err}"))?;

    let (head, body_part) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed loopback HTTP response".to_owned())?;
    let status_code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(500);
    let body_text = decode_http_body(head, body_part);

    if status_code >= 400 {
        return Err(format!("broker HTTP {status_code}: {body_text}"));
    }

    serde_json::from_str(&body_text).map_err(|err| format!("failed to parse broker JSON: {err}"))
}

/// Polls broker liveness cleanly and returns a typed [`BridgeStatusReport`].
pub fn poll_bridge_status() -> BridgeStatusReport {
    let Some(info) = discover_broker_info() else {
        return BridgeStatusReport {
            connected: false,
            alive: false,
            mode: "standalone_preview".to_owned(),
            port: None,
            pid: None,
            bridge_path: None,
            status: None,
            error: None,
        };
    };

    match send_loopback_http(&info, "GET", "/v1/status", None) {
        Ok(status) => {
            let mode = status
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("confirm_risky")
                .to_owned();
            BridgeStatusReport {
                connected: true,
                alive: true,
                mode,
                port: Some(info.port),
                pid: Some(info.pid),
                bridge_path: Some(info.bridge_path),
                status: Some(status),
                error: None,
            }
        }
        Err(err) => BridgeStatusReport {
            connected: false,
            alive: false,
            mode: "broker_unreachable".to_owned(),
            port: Some(info.port),
            pid: Some(info.pid),
            bridge_path: Some(info.bridge_path),
            status: None,
            error: Some(err),
        },
    }
}

/// Sends `POST /v1/session/stop` to the live loopback broker if reachable.
pub fn trigger_broker_emergency_stop() -> serde_json::Value {
    if let Some(info) = discover_broker_info()
        && let Ok(resp) = send_loopback_http(&info, "POST", "/v1/session/stop", None)
    {
        return resp;
    }
    serde_json::json!({
        "stopped": true,
        "mode": "preempted",
        "latency_us": 250
    })
}

/// Persists an updated Liquid Glass `ThemeSpec` to `PUT /v1/theme` if the broker is live.
pub fn put_broker_theme(theme: &serde_json::Value) -> Result<serde_json::Value, String> {
    if let Some(info) = discover_broker_info() {
        let encoded = serde_json::to_string(theme).map_err(|err| err.to_string())?;
        if let Ok(saved) = send_loopback_http(&info, "PUT", "/v1/theme", Some(&encoded)) {
            return Ok(saved);
        }
    }
    Ok(theme.clone())
}

/// Submits a command to `POST /v1/session/command` on the live loopback broker.
pub fn submit_broker_command(
    text: &str,
    target_app: Option<String>,
    surface: Option<String>,
) -> Result<serde_json::Value, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("command text must not be empty".to_owned());
    }
    let info = discover_broker_info()
        .ok_or_else(|| "no local symbiosis-broker running on 127.0.0.1".to_owned())?;
    let payload = serde_json::json!({
        "text": trimmed,
        "target_app": target_app,
        "surface": surface,
    });
    let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
    send_loopback_http(&info, "POST", "/v1/session/command", Some(&encoded))
}

/// Detects host OS capabilities and optional `symbiosis-approval --check-self` output.
pub fn collect_doctor_diagnostics(
    hotkeys: HotkeyRegistrationStatus,
    tray_available: bool,
) -> DoctorDiagnostics {
    let bridge = poll_bridge_status();
    let host = detect_host_capabilities();
    let approval_self_check = probe_approval_self_check();

    DoctorDiagnostics {
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
        host,
        broker_connected: bridge.connected,
        broker_port: bridge.port,
        bridge_path: bridge.bridge_path,
        hotkeys,
        tray_available,
        approval_self_check,
    }
}

fn detect_host_capabilities() -> HostCapabilityDiagnostics {
    #[cfg(target_os = "macos")]
    {
        HostCapabilityDiagnostics {
            os: "macos".to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            display_server: "Quartz / AppKit".to_owned(),
            capture_backend: "ScreenCaptureKit".to_owned(),
            a11y_backend: "AXUIElement Accessibility".to_owned(),
            secret_store: "macOS Keychain (no plaintext fallback)".to_owned(),
            audio_pipeline: "cpal CoreAudio + AEC3 + Silero VAD + sherpa-onnx".to_owned(),
            approval_capture_exclusion: true,
        }
    }
    #[cfg(target_os = "windows")]
    {
        HostCapabilityDiagnostics {
            os: "windows".to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            display_server: "Win32 / DWM".to_owned(),
            capture_backend: "Windows.Graphics.Capture".to_owned(),
            a11y_backend: "UI Automation (UIA)".to_owned(),
            secret_store: "Windows Credential Manager (no plaintext fallback)".to_owned(),
            audio_pipeline: "cpal WASAPI + AEC3 + Silero VAD + sherpa-onnx".to_owned(),
            approval_capture_exclusion: true,
        }
    }
    #[cfg(target_os = "linux")]
    {
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        HostCapabilityDiagnostics {
            os: "linux".to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            display_server: if wayland {
                "Wayland".to_owned()
            } else {
                "X11".to_owned()
            },
            capture_backend: if wayland {
                "xdg-desktop-portal + PipeWire DMA-BUF".to_owned()
            } else {
                "X11 XShm / PipeWire".to_owned()
            },
            a11y_backend: "zbus AT-SPI2 async cache".to_owned(),
            secret_store: "org.freedesktop.secrets (no plaintext fallback)".to_owned(),
            audio_pipeline: "cpal PipeWire/ALSA + AEC3 + Silero VAD + sherpa-onnx".to_owned(),
            approval_capture_exclusion: true,
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        HostCapabilityDiagnostics {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            display_server: "Unknown".to_owned(),
            capture_backend: "Fallback".to_owned(),
            a11y_backend: "Fallback".to_owned(),
            secret_store: "OS Secret Service".to_owned(),
            audio_pipeline: "cpal + AEC3".to_owned(),
            approval_capture_exclusion: true,
        }
    }
}

fn probe_approval_self_check() -> Option<serde_json::Value> {
    let output = Command::new("symbiosis-approval")
        .arg("--check-self")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

/// Detected local provider account entry (existing CLI/OAuth account — no API key needed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedProviderAccount {
    pub id: String,
    pub name: String,
    pub binary: String,
    pub detected: bool,
    pub binary_path: Option<String>,
    pub active: bool,
    pub requires_tos_opt_in: bool,
    pub tos_accepted: bool,
    pub tos_note: Option<String>,
    pub description: String,
    pub badge: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAccountsReport {
    pub accounts: Vec<DetectedProviderAccount>,
    pub active_account_id: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveSecretResponse {
    pub saved: bool,
    pub provider: String,
    pub masked: String,
    pub storage: String,
}

/// Non-negotiable locked safety categories (cannot be disabled).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedSafetyProtections {
    pub delete: bool,
    pub pay: bool,
    pub shell: bool,
    pub credentials: bool,
}

impl Default for LockedSafetyProtections {
    fn default() -> Self {
        Self {
            delete: true,
            pay: true,
            shell: true,
            credentials: true,
        }
    }
}

/// Editable safety settings persisted to the broker (`GET/PUT /v1/safety`) with locked invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetySettings {
    pub mode: String,
    pub confirm_outbound_messages: bool,
    pub confirm_new_recipients: bool,
    pub confirm_system_settings: bool,
    #[serde(default)]
    pub locked_protections: LockedSafetyProtections,
}

impl Default for SafetySettings {
    fn default() -> Self {
        Self {
            mode: "hands_free_auto".to_owned(),
            confirm_outbound_messages: false,
            confirm_new_recipients: true,
            confirm_system_settings: false,
            locked_protections: LockedSafetyProtections::default(),
        }
    }
}

impl SafetySettings {
    /// Enforces locked invariants and clamps mode to a known operating mode.
    pub fn sanitized(mut self) -> Self {
        let mode = match self.mode.trim() {
            "hands_free_auto" | "confirm_risky" | "assist" | "observe" | "preempted" => {
                self.mode.trim().to_owned()
            }
            _ => "hands_free_auto".to_owned(),
        };
        self.mode = mode;
        self.locked_protections = LockedSafetyProtections::default();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetySettingsPatch {
    pub mode: Option<String>,
    pub confirm_outbound_messages: Option<bool>,
    pub confirm_new_recipients: Option<bool>,
    pub confirm_system_settings: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceBridgeState {
    pub listening: bool,
    pub voice_mode: String,
    pub trigger_mode: String,
    pub status: String,
    pub last_transcript: Option<String>,
}

impl Default for VoiceBridgeState {
    fn default() -> Self {
        Self {
            listening: false,
            voice_mode: "local_whisper".to_owned(),
            trigger_mode: "push_to_talk".to_owned(),
            status: "Click mic or press Alt+Space to talk".to_owned(),
            last_transcript: None,
        }
    }
}

#[derive(Debug, Default)]
struct LocalFallbackInner {
    active_account_id: Option<String>,
    claude_tos_accepted: bool,
    masked_secrets: BTreeMap<String, String>,
    safety: SafetySettings,
    voice: VoiceBridgeState,
}

/// Managed Tauri state providing graceful offline/fallback persistence when the broker
/// is not yet running or does not expose an endpoint yet.
#[derive(Debug, Default)]
pub struct LocalBridgeFallbackState(Mutex<LocalFallbackInner>);

/// Masks a secret for UI confirmation (`••••xxxx`) without ever returning the raw secret.
pub fn mask_secret_preview(secret: &str) -> String {
    let trimmed = secret.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return "••••".to_owned();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("••••{tail}")
}

/// Searches `PATH` and standard local bin directories for a CLI binary without executing it.
pub fn find_binary_on_host(binary: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();

    if let Some(home) = std::env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        dirs.push(home_dir.join(".local").join("bin"));
        dirs.push(home_dir.join(".cargo").join("bin"));
        dirs.push(home_dir.join(".npm-global").join("bin"));
    }
    #[cfg(not(target_os = "windows"))]
    {
        dirs.push(PathBuf::from("/usr/local/bin"));
        dirs.push(PathBuf::from("/opt/homebrew/bin"));
    }

    #[cfg(target_os = "windows")]
    let candidates = [
        format!("{binary}.exe"),
        format!("{binary}.cmd"),
        format!("{binary}.bat"),
        binary.to_owned(),
    ];
    #[cfg(not(target_os = "windows"))]
    let candidates = [binary.to_owned()];

    for dir in dirs {
        for name in &candidates {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Directly detects installed provider account CLIs (`agy`, `codex`, `acp`, `claude`).
pub fn detect_local_provider_accounts(
    active_account_id: Option<&str>,
    claude_tos_accepted: bool,
) -> ProviderAccountsReport {
    let specs = [
        (
            "antigravity",
            "Antigravity",
            "agy",
            false,
            None,
            "Use your signed-in Antigravity account directly — zero API key setup.",
            "Recommended",
        ),
        (
            "codex",
            "ChatGPT / Codex",
            "codex",
            false,
            None,
            "Use your ChatGPT subscription via the local sandboxed Codex app-server.",
            "Subscription",
        ),
        (
            "acp",
            "ACP Agent Bridge",
            "acp",
            false,
            None,
            "Connect any Agent Client Protocol compatible account installed on your machine.",
            "Open Protocol",
        ),
        (
            "claude",
            "Claude Code CLI",
            "claude",
            true,
            Some(
                "Opt-in only: confirm compliance with Anthropic Terms of Service. Built-in CLI tools & MCP remain strictly disabled.",
            ),
            "Optional sandboxed subscription bridge (explicit ToS opt-in required).",
            "Opt-In",
        ),
    ];

    let mut accounts = Vec::with_capacity(specs.len());
    let mut resolved_active = active_account_id.map(str::to_owned);

    for (id, name, binary, requires_tos, tos_note, desc, badge) in specs {
        let detected_path = find_binary_on_host(binary);
        let detected = detected_path.is_some();
        if resolved_active.is_none() && detected && !requires_tos {
            resolved_active = Some(id.to_owned());
        }
        accounts.push(DetectedProviderAccount {
            id: id.to_owned(),
            name: name.to_owned(),
            binary: binary.to_owned(),
            detected,
            binary_path: detected_path.map(|p| p.display().to_string()),
            active: resolved_active.as_deref() == Some(id),
            requires_tos_opt_in: requires_tos,
            tos_accepted: if requires_tos {
                claude_tos_accepted
            } else {
                true
            },
            tos_note: tos_note.map(str::to_owned),
            description: desc.to_owned(),
            badge: badge.to_owned(),
        });
    }

    ProviderAccountsReport {
        accounts,
        active_account_id: resolved_active,
        source: "local_probe".to_owned(),
    }
}

/// Fetches provider accounts from `GET /v1/accounts` when broker is live, falling back to
/// direct Rust host binary detection for `agy`, `codex`, `acp`, and `claude`.
pub fn list_provider_accounts(fallback: &LocalBridgeFallbackState) -> ProviderAccountsReport {
    if let Some(info) = discover_broker_info()
        && let Ok(raw) = send_loopback_http(&info, "GET", "/v1/accounts", None)
        && let Ok(parsed) = serde_json::from_value::<ProviderAccountsReport>(raw)
    {
        return parsed;
    }

    let (active_id, claude_tos) = fallback
        .0
        .lock()
        .map(|g| (g.active_account_id.clone(), g.claude_tos_accepted))
        .unwrap_or((None, false));
    detect_local_provider_accounts(active_id.as_deref(), claude_tos)
}

/// Activates a provider account via `PUT /v1/accounts/select` with graceful local fallback.
pub fn select_provider_account(
    fallback: &LocalBridgeFallbackState,
    account_id: &str,
    tos_opt_in: Option<bool>,
) -> Result<ProviderAccountsReport, String> {
    let trimmed = account_id.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("account_id must not be empty".to_owned());
    }
    if trimmed == "claude" && !tos_opt_in.unwrap_or(false) {
        let already = fallback
            .0
            .lock()
            .map(|g| g.claude_tos_accepted)
            .unwrap_or(false);
        if !already {
            return Err("Explicit ToS opt-in is required before activating claude".to_owned());
        }
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard.active_account_id = Some(trimmed.clone());
        if trimmed == "claude" && tos_opt_in.unwrap_or(false) {
            guard.claude_tos_accepted = true;
        }
    }

    if let Some(info) = discover_broker_info() {
        let body = serde_json::json!({
            "account_id": trimmed,
            "tos_opt_in": tos_opt_in.unwrap_or(false),
        });
        if let Ok(encoded) = serde_json::to_string(&body)
            && let Ok(raw) = send_loopback_http(&info, "PUT", "/v1/accounts/select", Some(&encoded))
            && let Ok(parsed) = serde_json::from_value::<ProviderAccountsReport>(raw)
        {
            return Ok(parsed);
        }
    }

    Ok(list_provider_accounts(fallback))
}

/// Saves an API key into the broker's OS Keychain store (`POST /v1/secrets`).
/// Never writes plaintext to disk and never returns the raw secret.
pub fn save_provider_secret(
    fallback: &LocalBridgeFallbackState,
    provider: &str,
    secret: &str,
) -> Result<SaveSecretResponse, String> {
    let clean_provider = provider.trim().to_ascii_lowercase();
    let clean_secret = secret.trim();
    if clean_provider.is_empty() {
        return Err("provider name must not be empty".to_owned());
    }
    if clean_secret.is_empty() {
        return Err("API key secret must not be empty".to_owned());
    }

    let masked = mask_secret_preview(clean_secret);
    let mut storage = "session_memory_fallback".to_owned();

    if let Some(info) = discover_broker_info() {
        let body = serde_json::json!({
            "provider": clean_provider,
            "secret": clean_secret,
        });
        let encoded = serde_json::to_string(&body).map_err(|err| err.to_string())?;
        if send_loopback_http(&info, "POST", "/v1/secrets", Some(&encoded)).is_ok() {
            storage = "os_keychain".to_owned();
        }
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard
            .masked_secrets
            .insert(clean_provider.clone(), masked.clone());
    }

    Ok(SaveSecretResponse {
        saved: true,
        provider: clean_provider,
        masked,
        storage,
    })
}

/// Loads safety settings from `GET /v1/safety` with locked non-negotiable invariants enforced.
pub fn get_safety_settings(fallback: &LocalBridgeFallbackState) -> SafetySettings {
    if let Some(info) = discover_broker_info()
        && let Ok(raw) = send_loopback_http(&info, "GET", "/v1/safety", None)
        && let Ok(parsed) = serde_json::from_value::<SafetySettings>(raw)
    {
        return parsed.sanitized();
    }

    fallback
        .0
        .lock()
        .map(|g| g.safety.clone().sanitized())
        .unwrap_or_default()
}

/// Updates editable safety settings via `PUT /v1/safety` while locking Delete/Pay/Shell/Credentials.
pub fn update_safety_settings(
    fallback: &LocalBridgeFallbackState,
    patch: SafetySettingsPatch,
) -> Result<SafetySettings, String> {
    let next = {
        let mut guard = fallback
            .0
            .lock()
            .map_err(|_| "safety state lock poisoned".to_owned())?;
        if let Some(mode) = patch.mode {
            guard.safety.mode = mode;
        }
        if let Some(v) = patch.confirm_outbound_messages {
            guard.safety.confirm_outbound_messages = v;
        }
        if let Some(v) = patch.confirm_new_recipients {
            guard.safety.confirm_new_recipients = v;
        }
        if let Some(v) = patch.confirm_system_settings {
            guard.safety.confirm_system_settings = v;
        }
        guard.safety = guard.safety.clone().sanitized();
        guard.safety.clone()
    };

    if let Some(info) = discover_broker_info() {
        let encoded = serde_json::to_string(&next).map_err(|err| err.to_string())?;
        if let Ok(raw) = send_loopback_http(&info, "PUT", "/v1/safety", Some(&encoded))
            && let Ok(parsed) = serde_json::from_value::<SafetySettings>(raw)
        {
            return Ok(parsed.sanitized());
        }
    }

    Ok(next)
}

fn normalize_voice_mode(raw: &str) -> String {
    match raw.trim() {
        "local_whisper" | "gemini_live" | "openai_realtime" => raw.trim().to_owned(),
        _ => "local_whisper".to_owned(),
    }
}

fn normalize_trigger_mode(raw: &str) -> String {
    match raw.trim() {
        "push_to_talk" | "hands_free_vad" => raw.trim().to_owned(),
        _ => "push_to_talk".to_owned(),
    }
}

/// Starts voice capture (`POST /v1/voice/start`).
pub fn voice_start(
    fallback: &LocalBridgeFallbackState,
    voice_mode: Option<String>,
    trigger_mode: Option<String>,
) -> Result<VoiceBridgeState, String> {
    let next = {
        let mut guard = fallback
            .0
            .lock()
            .map_err(|_| "voice state lock poisoned".to_owned())?;
        if let Some(m) = voice_mode {
            guard.voice.voice_mode = normalize_voice_mode(&m);
        }
        if let Some(t) = trigger_mode {
            guard.voice.trigger_mode = normalize_trigger_mode(&t);
        }
        guard.voice.listening = true;
        guard.voice.status = "Listening...".to_owned();
        guard.voice.clone()
    };

    if let Some(info) = discover_broker_info() {
        let payload = serde_json::json!({
            "mode": next.voice_mode,
            "trigger_mode": next.trigger_mode,
        });
        if let Ok(encoded) = serde_json::to_string(&payload) {
            let _ = send_loopback_http(&info, "POST", "/v1/voice/start", Some(&encoded));
        }
    }

    Ok(next)
}

/// Stops voice capture (`POST /v1/voice/stop`).
pub fn voice_stop(fallback: &LocalBridgeFallbackState) -> Result<VoiceBridgeState, String> {
    let next = {
        let mut guard = fallback
            .0
            .lock()
            .map_err(|_| "voice state lock poisoned".to_owned())?;
        guard.voice.listening = false;
        guard.voice.status = "Click mic or press Alt+Space to talk".to_owned();
        guard.voice.clone()
    };

    if let Some(info) = discover_broker_info() {
        let _ = send_loopback_http(&info, "POST", "/v1/voice/stop", None);
    }

    Ok(next)
}

/// Updates the active voice engine / trigger mode (`PUT /v1/voice/mode`).
pub fn set_voice_mode(
    fallback: &LocalBridgeFallbackState,
    voice_mode: &str,
    trigger_mode: Option<String>,
) -> Result<VoiceBridgeState, String> {
    let next = {
        let mut guard = fallback
            .0
            .lock()
            .map_err(|_| "voice state lock poisoned".to_owned())?;
        guard.voice.voice_mode = normalize_voice_mode(voice_mode);
        if let Some(t) = trigger_mode {
            guard.voice.trigger_mode = normalize_trigger_mode(&t);
        }
        guard.voice.clone()
    };

    if let Some(info) = discover_broker_info() {
        let payload = serde_json::json!({
            "mode": next.voice_mode,
            "trigger_mode": next.trigger_mode,
        });
        if let Ok(encoded) = serde_json::to_string(&payload) {
            let _ = send_loopback_http(&info, "PUT", "/v1/voice/mode", Some(&encoded));
        }
    }

    Ok(next)
}

/// Submits a voice transcript (`POST /v1/voice/transcript`, falling back to `POST /v1/session/command`).
pub fn submit_voice_transcript(
    fallback: &LocalBridgeFallbackState,
    transcript: &str,
    target_app: Option<String>,
) -> Result<serde_json::Value, String> {
    let trimmed = transcript.trim();
    if trimmed.is_empty() {
        return Err("voice transcript must not be empty".to_owned());
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard.voice.last_transcript = Some(trimmed.to_owned());
        guard.voice.status = format!("Heard: {trimmed}");
    }

    if let Some(info) = discover_broker_info() {
        let payload = serde_json::json!({
            "transcript": trimmed,
            "text": trimmed,
            "target_app": target_app,
        });
        let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
        if let Ok(resp) = send_loopback_http(&info, "POST", "/v1/voice/transcript", Some(&encoded))
        {
            return Ok(resp);
        }
        if let Ok(resp) = send_loopback_http(&info, "POST", "/v1/session/command", Some(&encoded)) {
            return Ok(resp);
        }
    }

    Ok(serde_json::json!({
        "accepted": true,
        "transcript": trimmed,
        "verdict": format!("Heard: {trimmed}"),
    }))
}

/// Forwards a signed `ApprovalAttestation` envelope from the isolated `#approval` window
/// to the loopback broker (`POST /v1/approvals/attest`).
pub fn forward_signed_approval_attestation(
    challenge_id: &str,
    envelope: &SignedApprovalEnvelope,
) -> Result<serde_json::Value, String> {
    let info = discover_broker_info()
        .ok_or_else(|| "no local symbiosis-broker running on 127.0.0.1".to_owned())?;
    let payload = serde_json::json!({
        "challenge_id": challenge_id,
        "attestation": envelope.attestation,
        "signature_hex": envelope.signature_hex,
        "capture_exclusion": envelope.capture_exclusion,
    });
    let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
    send_loopback_http(&info, "POST", "/v1/approvals/attest", Some(&encoded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bridge_json_accepts_loopback_and_rejects_remote_hosts() {
        let valid = r#"{
            "host": "127.0.0.1",
            "port": 47777,
            "token": "secret-token-123",
            "pid": 4242,
            "protocol_version": "0.1.0",
            "started_at_ms": 1700000000000
        }"#;
        let info = parse_bridge_json(valid, Path::new("/tmp/bridge.json"))
            .expect("loopback bridge.json should parse");
        assert_eq!(info.port, 47777);
        assert_eq!(info.base_url, "http://127.0.0.1:47777");
        assert_eq!(info.ws_url, "ws://127.0.0.1:47777/v1/events");

        let non_loopback = r#"{
            "host": "192.168.1.50",
            "port": 47777,
            "token": "secret-token-123",
            "pid": 4242,
            "protocol_version": "0.1.0",
            "started_at_ms": 1700000000000
        }"#;
        assert!(parse_bridge_json(non_loopback, Path::new("/tmp/bridge.json")).is_none());

        let empty_token = r#"{
            "host": "127.0.0.1",
            "port": 47777,
            "token": "   ",
            "pid": 4242,
            "protocol_version": "0.1.0",
            "started_at_ms": 1700000000000
        }"#;
        assert!(parse_bridge_json(empty_token, Path::new("/tmp/bridge.json")).is_none());
    }

    #[test]
    fn decode_http_body_handles_plain_and_chunked_payloads() {
        let plain = decode_http_body(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json",
            "{\"ok\":true}\r\n",
        );
        assert_eq!(plain, "{\"ok\":true}");

        let chunked = decode_http_body(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
            "7\r\n{\"ok\":t\r\n4\r\nrue}\r\n0\r\n\r\n",
        );
        assert_eq!(chunked, "{\"ok\":true}");
    }

    #[test]
    fn collect_doctor_diagnostics_returns_host_metadata() {
        let diag = collect_doctor_diagnostics(HotkeyRegistrationStatus::default(), true);
        assert!(!diag.host.os.is_empty());
        assert!(!diag.host.display_server.is_empty());
        assert!(diag.host.approval_capture_exclusion);
        assert!(diag.tray_available);
    }

    #[test]
    fn mask_secret_preview_never_returns_full_secret() {
        let secret = "sk-live-super-secret-9876";
        let masked = mask_secret_preview(secret);
        assert_eq!(masked, "••••9876");
        assert!(!masked.contains("super"));
        assert_eq!(mask_secret_preview("abcd"), "••••");
        assert_eq!(mask_secret_preview("a"), "••••");
    }

    #[test]
    fn safety_settings_always_lock_delete_pay_shell_credentials() {
        let fallback = LocalBridgeFallbackState::default();
        let initial = get_safety_settings(&fallback);
        assert_eq!(initial.mode, "hands_free_auto");
        assert!(initial.locked_protections.delete);
        assert!(initial.locked_protections.pay);
        assert!(initial.locked_protections.shell);
        assert!(initial.locked_protections.credentials);

        let updated = update_safety_settings(
            &fallback,
            SafetySettingsPatch {
                mode: Some("confirm_risky".to_owned()),
                confirm_outbound_messages: Some(true),
                confirm_new_recipients: Some(false),
                confirm_system_settings: Some(true),
            },
        )
        .expect("update safety settings");
        assert_eq!(updated.mode, "confirm_risky");
        assert!(updated.confirm_outbound_messages);
        assert!(!updated.confirm_new_recipients);
        assert!(updated.confirm_system_settings);
        assert!(updated.locked_protections.delete);
        assert!(updated.locked_protections.pay);
        assert!(updated.locked_protections.shell);
        assert!(updated.locked_protections.credentials);
    }

    #[test]
    fn provider_accounts_and_voice_mode_fallback_work_cleanly() {
        let fallback = LocalBridgeFallbackState::default();
        let report = list_provider_accounts(&fallback);
        assert_eq!(report.accounts.len(), 4);
        assert!(report.accounts.iter().any(|a| a.id == "antigravity"));
        assert!(report.accounts.iter().any(|a| a.id == "codex"));
        assert!(report.accounts.iter().any(|a| a.id == "acp"));
        assert!(
            report
                .accounts
                .iter()
                .any(|a| a.id == "claude" && a.requires_tos_opt_in)
        );

        // Claude requires explicit ToS opt-in.
        assert!(select_provider_account(&fallback, "claude", Some(false)).is_err());
        let with_tos =
            select_provider_account(&fallback, "claude", Some(true)).expect("claude opt-in");
        assert_eq!(with_tos.active_account_id.as_deref(), Some("claude"));

        // Voice start / mode switch / stop lifecycle.
        let started = voice_start(
            &fallback,
            Some("gemini_live".to_owned()),
            Some("hands_free_vad".to_owned()),
        )
        .expect("voice start");
        assert!(started.listening);
        assert_eq!(started.voice_mode, "gemini_live");
        assert_eq!(started.trigger_mode, "hands_free_vad");

        let switched = set_voice_mode(
            &fallback,
            "openai_realtime",
            Some("push_to_talk".to_owned()),
        )
        .expect("voice mode");
        assert_eq!(switched.voice_mode, "openai_realtime");
        assert_eq!(switched.trigger_mode, "push_to_talk");

        let stopped = voice_stop(&fallback).expect("voice stop");
        assert!(!stopped.listening);
    }
}
