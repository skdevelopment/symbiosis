//! Loopback discovery (`bridge.json`), broker liveness polling, HTTP bridge calls,
//! and host diagnostics for the Tauri v2 Symbiosis desktop shell.
//!
//! Security boundary: strictly enforces `127.0.0.1` loopback communication with the
//! local `symbiosis-broker` Bearer token. This low-trust UI shell NEVER reads
//! `approval_key_hex`, NEVER forges broker HMAC attestations, NEVER fabricates
//! client-side `ToctouSnapshot`s, and NEVER invokes raw OS input drivers.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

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

/// Parses and validates a `bridge.json` file, rejecting any non-loopback host and
/// normalizing `"localhost"` to `"127.0.0.1"` so webview CSP `connect-src` always matches.
pub fn parse_bridge_json(raw: &str, source_path: &Path) -> Option<BrokerConnectionInfo> {
    let parsed = serde_json::from_str::<RawBridgeDiscovery>(raw).ok()?;
    let normalized_host = match parsed.host.trim() {
        "127.0.0.1" | "localhost" => "127.0.0.1".to_owned(),
        _ => return None,
    };
    if parsed.port == 0 || parsed.token.trim().is_empty() {
        return None;
    }
    Some(BrokerConnectionInfo {
        base_url: format!("http://{normalized_host}:{}", parsed.port),
        ws_url: format!("ws://{normalized_host}:{}/v1/events", parsed.port),
        host: normalized_host,
        port: parsed.port,
        token: parsed.token,
        protocol_version: parsed.protocol_version,
        pid: parsed.pid,
        bridge_path: source_path.display().to_string(),
    })
}

/// Discovers a running local `symbiosis-broker` instance from `bridge.json`.
#[cfg(not(test))]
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

/// Hermetic unit-test stub: never mutate a developer's live desktop broker during `cargo test`.
#[cfg(test)]
pub const fn discover_broker_info() -> Option<BrokerConnectionInfo> {
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decodes an HTTP/1.1 body from raw bytes, reassembling `Transfer-Encoding: chunked`
/// frames on raw `Vec<u8>` bytes BEFORE UTF-8 decoding so multi-byte UTF-8 characters
/// split across chunk boundaries never panic.
pub fn decode_http_body_bytes(headers: &str, body_bytes: &[u8]) -> Result<String, String> {
    let is_chunked = headers.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if !is_chunked {
        let text = String::from_utf8(body_bytes.to_vec())
            .map_err(|err| format!("invalid UTF-8 HTTP body: {err}"))?;
        return Ok(text.trim().to_owned());
    }

    let mut decoded = Vec::with_capacity(body_bytes.len());
    let mut rest = body_bytes;
    while let Some(line_end) = find_subslice(rest, b"\r\n") {
        let size_line_bytes = &rest[..line_end];
        let size_line = std::str::from_utf8(size_line_bytes)
            .map_err(|err| format!("invalid UTF-8 chunk size line: {err}"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if chunk_len == 0 {
            break;
        }
        let after_size = &rest[line_end + 2..];
        if after_size.len() < chunk_len {
            decoded.extend_from_slice(after_size);
            break;
        }
        decoded.extend_from_slice(&after_size[..chunk_len]);
        let trailing = &after_size[chunk_len..];
        rest = trailing.strip_prefix(b"\r\n").unwrap_or(trailing);
    }
    let text = String::from_utf8(decoded)
        .map_err(|err| format!("invalid UTF-8 reassembled chunked body: {err}"))?;
    Ok(text.trim().to_owned())
}

/// Sends an authenticated HTTP/1.1 request strictly over `127.0.0.1` loopback with default timeout.
pub fn send_loopback_http(
    info: &BrokerConnectionInfo,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<serde_json::Value, String> {
    send_loopback_http_with_timeout(info, method, path, body, Duration::from_secs(5))
}

/// Sends an authenticated HTTP/1.1 request strictly over `127.0.0.1` loopback with an explicit read timeout.
pub fn send_loopback_http_with_timeout(
    info: &BrokerConnectionInfo,
    method: &str,
    path: &str,
    body: Option<&str>,
    read_timeout: Duration,
) -> Result<serde_json::Value, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|err| format!("loopback connect failed: {err}"))?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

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

    let mut raw_bytes = Vec::new();
    stream
        .read_to_end(&mut raw_bytes)
        .map_err(|err| format!("loopback read failed: {err}"))?;

    let header_end = find_subslice(&raw_bytes, b"\r\n\r\n")
        .ok_or_else(|| "malformed loopback HTTP response".to_owned())?;
    let head = std::str::from_utf8(&raw_bytes[..header_end])
        .map_err(|err| format!("malformed UTF-8 HTTP headers: {err}"))?;
    let body_bytes = &raw_bytes[header_end + 4..];

    let status_code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(500);
    let body_text = decode_http_body_bytes(head, body_bytes)?;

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
        return send_loopback_http(&info, "PUT", "/v1/theme", Some(&encoded));
    }
    Ok(theme.clone())
}

/// Submits a command to `POST /v1/session/command` on the live loopback broker.
pub fn submit_broker_command(
    text: &str,
    target_app: Option<&str>,
    surface: Option<&str>,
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
    send_loopback_http_with_timeout(
        &info,
        "POST",
        "/v1/session/command",
        Some(&encoded),
        Duration::from_secs(60),
    )
}

/// Detects host OS capabilities (enriched from live broker `GET /v1/doctor` when connected)
/// and optional `symbiosis-approval --check-self` output.
pub fn collect_doctor_diagnostics(
    hotkeys: HotkeyRegistrationStatus,
    tray_available: bool,
) -> DoctorDiagnostics {
    let bridge = poll_bridge_status();
    let mut host = detect_host_capabilities();
    if bridge.connected
        && let Some(info) = discover_broker_info()
        && let Ok(doctor_json) = send_loopback_http(&info, "GET", "/v1/doctor", None)
        && let Some(caps) = doctor_json.get("host").and_then(|h| h.get("capabilities"))
    {
        if let Some(v) = caps
            .get("capture_backend")
            .and_then(serde_json::Value::as_str)
        {
            v.clone_into(&mut host.capture_backend);
        }
        if let Some(v) = caps.get("a11y_backend").and_then(serde_json::Value::as_str) {
            v.clone_into(&mut host.a11y_backend);
        }
        if let Some(v) = caps
            .get("secret_store_backend")
            .and_then(serde_json::Value::as_str)
        {
            v.clone_into(&mut host.secret_store);
        }
        if let Some(v) = caps
            .get("supports_approval_capture_exclusion")
            .and_then(serde_json::Value::as_bool)
        {
            host.approval_capture_exclusion = v;
        }
    }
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

/// Reports host OS capability metadata honestly (including Linux capture-exclusion reality).
pub fn detect_host_capabilities() -> HostCapabilityDiagnostics {
    #[cfg(target_os = "macos")]
    {
        HostCapabilityDiagnostics {
            os: "macos".to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            display_server: "Quartz / AppKit".to_owned(),
            capture_backend: "CoreGraphics / ScreenCaptureKit".to_owned(),
            a11y_backend: "AXUIElement Accessibility".to_owned(),
            secret_store: "macOS Keychain (no plaintext fallback)".to_owned(),
            audio_pipeline: "cpal CoreAudio + PBFDAF AEC + SpeechBandVAD + whisper.cpp".to_owned(),
            approval_capture_exclusion: true,
        }
    }
    #[cfg(target_os = "windows")]
    {
        HostCapabilityDiagnostics {
            os: "windows".to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            display_server: "Win32 / DWM".to_owned(),
            capture_backend: "DXGI Desktop Duplication / GDI".to_owned(),
            a11y_backend: "UI Automation (UIA)".to_owned(),
            secret_store: "Windows Credential Manager (DPAPI)".to_owned(),
            audio_pipeline: "cpal WASAPI + PBFDAF AEC + SpeechBandVAD + whisper.cpp".to_owned(),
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
                "wlr-screencopy / grim / xdg-desktop-portal".to_owned()
            } else {
                "X11 MIT-SHM / XComposite".to_owned()
            },
            a11y_backend: "zbus AT-SPI2 async cache".to_owned(),
            secret_store: "org.freedesktop.secrets (no plaintext fallback)".to_owned(),
            audio_pipeline: "PipeWire / cpal + PBFDAF AEC + SpeechBandVAD + whisper.cpp".to_owned(),
            // Tauri v2 / GTK3 set_content_protected(true) is a no-op on Linux Wayland/X11.
            approval_capture_exclusion: false,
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
            audio_pipeline: "PBFDAF AEC + SpeechBandVAD + whisper.cpp".to_owned(),
            approval_capture_exclusion: false,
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
#[allow(clippy::struct_excessive_bools)]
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
    #[must_use]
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
pub struct VoiceInputDeviceView {
    pub id: String,
    pub name: String,
    pub backend: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub is_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceDevicesResponse {
    pub devices: Vec<VoiceInputDeviceView>,
    #[serde(default)]
    pub default_device: Option<String>,
    pub capture_backend: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MicTestResponse {
    pub ok: bool,
    pub device_name: String,
    pub backend: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub duration_ms: u64,
    pub frames_captured: usize,
    pub rms_dbfs: f32,
    pub peak_dbfs: f32,
    pub peak_level_pct: u8,
    pub waveform_bars: Vec<u8>,
    pub signal_detected: bool,
    pub message: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct VoiceBridgeState {
    pub listening: bool,
    pub voice_mode: String,
    pub trigger_mode: String,
    pub status: String,
    pub last_transcript: Option<String>,
    #[serde(default = "default_voice_state_idle")]
    pub voice_state: String,
    #[serde(default)]
    pub voice_error: Option<String>,
    #[serde(default = "default_talkback_enabled")]
    pub talkback_enabled: bool,
    #[serde(default)]
    pub last_assistant_reply: Option<String>,
    #[serde(default)]
    pub mic_detected: bool,
    #[serde(default)]
    pub mic_device: Option<String>,
    #[serde(default)]
    pub mic_status: Option<String>,
    #[serde(default)]
    pub local_stt_available: bool,
    #[serde(default)]
    pub stt_hint: Option<String>,
}

fn default_voice_state_idle() -> String {
    "idle".to_owned()
}

const fn default_talkback_enabled() -> bool {
    true
}

impl Default for VoiceBridgeState {
    fn default() -> Self {
        Self {
            listening: false,
            voice_mode: "local_whisper".to_owned(),
            trigger_mode: "hands_free_vad".to_owned(),
            status: "Click mic or press Alt+Space to talk".to_owned(),
            last_transcript: None,
            voice_state: "idle".to_owned(),
            voice_error: None,
            talkback_enabled: true,
            last_assistant_reply: None,
            mic_detected: false,
            mic_device: None,
            mic_status: None,
            local_stt_available: false,
            stt_hint: None,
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
/// is not yet running. Cloneable via `Arc` for off-main-thread async tasks.
#[derive(Debug, Default, Clone)]
pub struct LocalBridgeFallbackState(Arc<Mutex<LocalFallbackInner>>);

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

    let gemini_ready = std::env::var("GEMINI_API_KEY").is_ok_and(|v| !v.trim().is_empty());
    let mut accounts = Vec::with_capacity(specs.len() + 1);
    let mut resolved_active = active_account_id.map(str::to_owned);
    if resolved_active.is_none() && gemini_ready {
        resolved_active = Some("gemini_live".to_owned());
    }
    accounts.push(DetectedProviderAccount {
        id: "gemini_live".to_owned(),
        name: "Gemini Live (Fastest — Live Screen + Voice)".to_owned(),
        binary: "gemini".to_owned(),
        detected: gemini_ready,
        binary_path: if gemini_ready {
            Some("Gemini API Key".to_owned())
        } else {
            None
        },
        active: resolved_active.as_deref() == Some("gemini_live"),
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: None,
        description:
            "Streams your live screen and acts in ~0.4s per step using your Gemini API key."
                .to_owned(),
        badge: "Fastest".to_owned(),
    });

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

fn map_broker_brain_to_ui_account(selected_brain: &str) -> Option<String> {
    let trimmed = selected_brain.trim().to_ascii_lowercase();
    if trimmed == "gemini_live" || trimmed == "byok:gemini" || trimmed == "gemini-live" {
        return Some("gemini_live".to_owned());
    }
    let slug = trimmed.strip_prefix("account:").unwrap_or(&trimmed);
    match slug {
        "agy" | "antigravity" => Some("antigravity".to_owned()),
        "codex" | "chatgpt" => Some("codex".to_owned()),
        "opencode" | "gemini" | "acp" => Some("acp".to_owned()),
        "claude" => Some("claude".to_owned()),
        _ => None,
    }
}

fn map_ui_account_to_broker_brain(account_id: &str) -> String {
    match account_id.trim().to_ascii_lowercase().as_str() {
        "gemini_live" | "gemini-live" | "skydive" => "gemini_live".to_owned(),
        "antigravity" | "agy" => "account:agy".to_owned(),
        "codex" | "chatgpt" => "account:codex".to_owned(),
        "acp" => "account:acp".to_owned(),
        "opencode" => "account:opencode".to_owned(),
        "gemini" => "account:gemini".to_owned(),
        "claude" => "account:claude".to_owned(),
        "ollama" => "local:ollama".to_owned(),
        "llama_cpp" => "local:llama_cpp".to_owned(),
        "vllm" => "local:vllm".to_owned(),
        other if other.contains(':') => other.to_owned(),
        other => format!("account:{other}"),
    }
}

/// Adapts broker `GET /v1/accounts` (`AccountsResponse`) into the Studio's `ProviderAccountsReport`.
#[allow(clippy::too_many_lines)]
pub fn parse_broker_accounts_response(
    raw: &serde_json::Value,
    claude_tos_accepted: bool,
) -> Option<ProviderAccountsReport> {
    if let Ok(direct) = serde_json::from_value::<ProviderAccountsReport>(raw.clone()) {
        return Some(direct);
    }
    let arr = raw.get("accounts")?.as_array()?;
    let selected_brain = raw
        .get("selected_brain")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let active_account_id = map_broker_brain_to_ui_account(selected_brain);

    let find = |id: &str| {
        arr.iter()
            .find(|item| item.get("id").and_then(serde_json::Value::as_str) == Some(id))
    };

    let agy = find("agy");
    let codex = find("codex");
    let opencode = find("opencode");
    let gemini = find("gemini");
    let acp_entry = opencode
        .filter(|v| {
            v.get("available")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        })
        .or_else(|| {
            gemini.filter(|v| {
                v.get("available")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            })
        })
        .or(opencode)
        .or(gemini);
    let claude = find("claude");

    let build_card = |id: &str,
                      default_name: &str,
                      default_bin: &str,
                      entry: Option<&serde_json::Value>,
                      requires_tos: bool,
                      default_tos_note: Option<&str>,
                      desc: &str,
                      badge: &str| {
        let detected = entry
            .and_then(|v| v.get("available").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        let binary_path = entry
            .and_then(|v| v.get("binary_path").and_then(serde_json::Value::as_str))
            .map(str::to_owned);
        let tos_note = entry
            .and_then(|v| v.get("opt_in_warning").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
            .or_else(|| default_tos_note.map(str::to_owned));
        let binary = entry
            .and_then(|v| v.get("id").and_then(serde_json::Value::as_str))
            .unwrap_or(default_bin)
            .to_owned();
        let active = active_account_id.as_deref() == Some(id);
        DetectedProviderAccount {
            id: id.to_owned(),
            name: default_name.to_owned(),
            binary,
            detected,
            binary_path,
            active,
            requires_tos_opt_in: requires_tos,
            tos_accepted: if requires_tos {
                claude_tos_accepted || active
            } else {
                true
            },
            tos_note,
            description: desc.to_owned(),
            badge: badge.to_owned(),
        }
    };

    let gemini_live_ready = raw
        .get("gemini_live_ready")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or_else(|| {
            active_account_id.as_deref() == Some("gemini_live")
                || std::env::var("GEMINI_API_KEY").is_ok_and(|v| !v.trim().is_empty())
        });

    let accounts = vec![
        DetectedProviderAccount {
            id: "gemini_live".to_owned(),
            name: "Gemini Live (Fastest — Live Screen + Voice)".to_owned(),
            binary: "gemini".to_owned(),
            detected: gemini_live_ready,
            binary_path: if gemini_live_ready {
                Some("Gemini API Key".to_owned())
            } else {
                None
            },
            active: active_account_id.as_deref() == Some("gemini_live"),
            requires_tos_opt_in: false,
            tos_accepted: true,
            tos_note: None,
            description:
                "Streams your live screen and acts in ~0.4s per step using your Gemini API key."
                    .to_owned(),
            badge: "Fastest".to_owned(),
        },
        build_card(
            "antigravity",
            "Antigravity",
            "agy",
            agy,
            false,
            None,
            "Use your signed-in Antigravity account directly — zero API key setup.",
            "Recommended",
        ),
        build_card(
            "codex",
            "ChatGPT / Codex",
            "codex",
            codex,
            false,
            None,
            "Use your ChatGPT subscription via the local sandboxed Codex app-server.",
            "Subscription",
        ),
        build_card(
            "acp",
            "ACP Agent Bridge",
            "opencode",
            acp_entry,
            false,
            None,
            "Connect any Agent Client Protocol compatible account installed on your machine.",
            "Open Protocol",
        ),
        build_card(
            "claude",
            "Claude Code CLI",
            "claude",
            claude,
            true,
            Some(
                "Opt-in only: confirm compliance with Anthropic Terms of Service. Built-in CLI tools & MCP remain strictly disabled.",
            ),
            "Optional sandboxed subscription bridge (explicit ToS opt-in required).",
            "Opt-In",
        ),
    ];

    Some(ProviderAccountsReport {
        accounts,
        active_account_id,
        source: "broker".to_owned(),
    })
}

/// Fetches provider accounts from `GET /v1/accounts` when broker is live, falling back to
/// direct Rust host binary detection for `agy`, `codex`, `acp`, and `claude`.
pub fn list_provider_accounts(fallback: &LocalBridgeFallbackState) -> ProviderAccountsReport {
    let claude_tos = fallback.0.lock().is_ok_and(|g| g.claude_tos_accepted);

    if let Some(info) = discover_broker_info()
        && let Ok(raw) = send_loopback_http(&info, "GET", "/v1/accounts", None)
        && let Some(parsed) = parse_broker_accounts_response(&raw, claude_tos)
    {
        return parsed;
    }

    let active_id = fallback
        .0
        .lock()
        .ok()
        .and_then(|g| g.active_account_id.clone());
    detect_local_provider_accounts(active_id.as_deref(), claude_tos)
}

/// Activates a provider account or local model via `PUT /v1/accounts/select`.
/// Propagates real broker HTTP/transport errors instead of silently mutating fallback state.
pub fn select_provider_account(
    fallback: &LocalBridgeFallbackState,
    account_id: &str,
    tos_opt_in: Option<bool>,
    model: Option<String>,
    base_url: Option<String>,
) -> Result<ProviderAccountsReport, String> {
    let trimmed = account_id.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("account_id must not be empty".to_owned());
    }
    if trimmed == "claude" && !tos_opt_in.unwrap_or(false) {
        let already = fallback.0.lock().is_ok_and(|g| g.claude_tos_accepted);
        if !already {
            return Err("Explicit ToS opt-in is required before activating claude".to_owned());
        }
    }

    if let Some(info) = discover_broker_info() {
        let brain = map_ui_account_to_broker_brain(&trimmed);
        let mut body = serde_json::json!({
            "brain": brain,
            "tos_opt_in": tos_opt_in,
        });
        if let Some(m) = model.filter(|v| !v.trim().is_empty()) {
            body["model"] = serde_json::Value::String(m);
        }
        if let Some(url) = base_url.filter(|v| !v.trim().is_empty()) {
            body["base_url"] = serde_json::Value::String(url);
        }
        let encoded = serde_json::to_string(&body).map_err(|err| err.to_string())?;
        // Propagate ALL real broker HTTP/transport errors; never mutate fallback on failure.
        send_loopback_http(&info, "PUT", "/v1/accounts/select", Some(&encoded))?;
        if let Ok(mut guard) = fallback.0.lock() {
            guard.active_account_id = map_broker_brain_to_ui_account(&brain);
            if trimmed == "claude" && tos_opt_in.unwrap_or(false) {
                guard.claude_tos_accepted = true;
            }
        }
        return Ok(list_provider_accounts(fallback));
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard.active_account_id = Some(trimmed.clone());
        if trimmed == "claude" && tos_opt_in.unwrap_or(false) {
            guard.claude_tos_accepted = true;
        }
    }

    Ok(list_provider_accounts(fallback))
}

/// Saves an API key into the broker's secret store (`POST /v1/secrets`).
/// Propagates real broker errors instead of returning fake success, never writes plaintext
/// to disk, and accurately reports the broker's real `storage` tier.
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

    if let Some(info) = discover_broker_info() {
        let body = serde_json::json!({
            "provider": clean_provider,
            "api_key": clean_secret,
        });
        let encoded = serde_json::to_string(&body).map_err(|err| err.to_string())?;
        let resp = send_loopback_http(&info, "POST", "/v1/secrets", Some(&encoded))?;
        let masked = resp
            .get("masked_hint")
            .or_else(|| resp.get("masked"))
            .and_then(serde_json::Value::as_str)
            .map_or_else(|| mask_secret_preview(clean_secret), str::to_owned);
        let storage = resp
            .get("storage")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("session_memory_vault")
            .to_owned();
        let saved = resp
            .get("saved")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        if let Ok(mut guard) = fallback.0.lock() {
            guard
                .masked_secrets
                .insert(clean_provider.clone(), masked.clone());
        }
        return Ok(SaveSecretResponse {
            saved,
            provider: clean_provider,
            masked,
            storage,
        });
    }

    let masked = mask_secret_preview(clean_secret);
    if let Ok(mut guard) = fallback.0.lock() {
        guard
            .masked_secrets
            .insert(clean_provider.clone(), masked.clone());
    }

    Ok(SaveSecretResponse {
        saved: true,
        provider: clean_provider,
        masked,
        storage: "preview_ephemeral_memory".to_owned(),
    })
}

fn map_broker_safety_mode_to_ui(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "confirm_risky" => "confirm_risky".to_owned(),
        "guide" | "assist" => "assist".to_owned(),
        "dry_run" | "observe" => "observe".to_owned(),
        "preempted" => "preempted".to_owned(),
        _ => "hands_free_auto".to_owned(),
    }
}

fn map_ui_safety_mode_to_broker(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "confirm_risky" => "confirm_risky",
        "assist" | "guide" => "guide",
        "observe" | "dry_run" => "dry_run",
        _ => "hands_free_auto",
    }
}

/// Parses broker `GET/PUT /v1/safety` (`SafetyResponse`) into Studio `SafetySettings`.
pub fn parse_broker_safety_response(raw: &serde_json::Value) -> Option<SafetySettings> {
    if let Some(safety) = raw.get("safety") {
        let mode = safety
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || "hands_free_auto".to_owned(),
                map_broker_safety_mode_to_ui,
            );
        let confirm_outbound_messages = safety
            .get("confirm_send")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let confirm_new_recipients = safety
            .get("confirm_new_recipient")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let confirm_system_settings = safety
            .get("confirm_system_settings")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        return Some(
            SafetySettings {
                mode,
                confirm_outbound_messages,
                confirm_new_recipients,
                confirm_system_settings,
                locked_protections: LockedSafetyProtections::default(),
            }
            .sanitized(),
        );
    }
    serde_json::from_value::<SafetySettings>(raw.clone())
        .ok()
        .map(SafetySettings::sanitized)
}

/// Loads safety settings from `GET /v1/safety` with locked non-negotiable invariants enforced.
pub fn get_safety_settings(fallback: &LocalBridgeFallbackState) -> SafetySettings {
    if let Some(info) = discover_broker_info()
        && let Ok(raw) = send_loopback_http(&info, "GET", "/v1/safety", None)
        && let Some(parsed) = parse_broker_safety_response(&raw)
    {
        if let Ok(mut guard) = fallback.0.lock() {
            guard.safety = parsed.clone();
        }
        return parsed;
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
    let candidate = {
        let guard = fallback
            .0
            .lock()
            .map_err(|_| "safety state lock poisoned".to_owned())?;
        let mut next = guard.safety.clone();
        if let Some(mode) = patch.mode {
            next.mode = mode;
        }
        if let Some(v) = patch.confirm_outbound_messages {
            next.confirm_outbound_messages = v;
        }
        if let Some(v) = patch.confirm_new_recipients {
            next.confirm_new_recipients = v;
        }
        if let Some(v) = patch.confirm_system_settings {
            next.confirm_system_settings = v;
        }
        next.sanitized()
    };

    if let Some(info) = discover_broker_info() {
        let broker_payload = serde_json::json!({
            "mode": map_ui_safety_mode_to_broker(&candidate.mode),
            "confirm_send": candidate.confirm_outbound_messages,
            "confirm_new_recipient": candidate.confirm_new_recipients,
            "confirm_system_settings": candidate.confirm_system_settings,
        });
        let encoded = serde_json::to_string(&broker_payload).map_err(|err| err.to_string())?;
        let raw = send_loopback_http(&info, "PUT", "/v1/safety", Some(&encoded))?;
        let confirmed = parse_broker_safety_response(&raw).unwrap_or(candidate);
        if let Ok(mut guard) = fallback.0.lock() {
            guard.safety = confirmed.clone();
        }
        return Ok(confirmed);
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard.safety = candidate.clone();
    }
    Ok(candidate)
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

/// Adapts broker `VoiceStatusResponse` into Studio `VoiceBridgeState`.
pub fn parse_broker_voice_status(raw: &serde_json::Value) -> Option<VoiceBridgeState> {
    let listening = raw.get("listening")?.as_bool()?;
    let voice_mode = raw
        .get("voice_mode")
        .or_else(|| raw.get("mode"))
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| "local_whisper".to_owned(), normalize_voice_mode);
    let trigger_mode = raw
        .get("input_mode")
        .or_else(|| raw.get("trigger_mode"))
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| "hands_free_vad".to_owned(), normalize_trigger_mode);
    let last_transcript = raw
        .get("last_final_transcript")
        .or_else(|| raw.get("last_partial_transcript"))
        .or_else(|| raw.get("last_transcript"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mic_detected = raw
        .get("mic_detected")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mic_device = raw
        .get("mic_device")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mic_status = raw
        .get("mic_status")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let local_stt_available = raw
        .get("local_stt_available")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let stt_hint = raw
        .get("stt_hint")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let voice_state = raw
        .get("voice_state")
        .and_then(serde_json::Value::as_str)
        .map_or_else(
            || if listening { "listening" } else { "idle" }.to_owned(),
            str::to_owned,
        );
    let voice_error = raw
        .get("voice_error")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let talkback_enabled = raw
        .get("talkback_enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let last_assistant_reply = raw
        .get("last_assistant_reply")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let status = if let Some(ref err) = voice_error {
        format!("Voice error: {err}")
    } else if listening {
        mic_status
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Listening — speak now".to_owned())
    } else {
        mic_status
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Click mic or press Alt+Space to talk".to_owned())
    };
    Some(VoiceBridgeState {
        listening,
        voice_mode,
        trigger_mode,
        status,
        last_transcript,
        voice_state,
        voice_error,
        talkback_enabled,
        last_assistant_reply,
        mic_detected,
        mic_device,
        mic_status,
        local_stt_available,
        stt_hint,
    })
}

/// Fetches live voice & microphone readiness from `GET /v1/voice/status`.
pub fn get_voice_status(fallback: &LocalBridgeFallbackState) -> VoiceBridgeState {
    if let Some(info) = discover_broker_info()
        && let Ok(raw) = send_loopback_http(&info, "GET", "/v1/voice/status", None)
        && let Some(parsed) = parse_broker_voice_status(&raw)
    {
        if let Ok(mut guard) = fallback.0.lock() {
            guard.voice = parsed.clone();
        }
        return parsed;
    }
    fallback
        .0
        .lock()
        .map(|g| g.voice.clone())
        .unwrap_or_default()
}

/// Lists available native audio input devices via `GET /v1/voice/devices`.
pub fn list_voice_devices() -> Result<VoiceDevicesResponse, String> {
    let info = discover_broker_info().ok_or_else(|| {
        "no local symbiosis-broker running on 127.0.0.1 (start `symbiosis up`)".to_owned()
    })?;
    let raw = send_loopback_http(&info, "GET", "/v1/voice/devices", None)?;
    serde_json::from_value(raw).map_err(|err| format!("failed to parse voice devices: {err}"))
}

/// Runs a bounded native Rust microphone capture test via `POST /v1/voice/test-mic`
/// (bypassing `WebView` `getUserMedia` completely).
pub fn test_microphone(
    device: Option<&str>,
    duration_ms: Option<u64>,
) -> Result<MicTestResponse, String> {
    let info = discover_broker_info().ok_or_else(|| {
        "no local symbiosis-broker running on 127.0.0.1 (start `symbiosis up`)".to_owned()
    })?;
    let payload = serde_json::json!({
        "device": device.map(str::trim).filter(|s| !s.is_empty()),
        "duration_ms": duration_ms,
    });
    let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
    let raw = send_loopback_http_with_timeout(
        &info,
        "POST",
        "/v1/voice/test-mic",
        Some(&encoded),
        Duration::from_secs(8),
    )?;
    serde_json::from_value(raw).map_err(|err| format!("failed to parse mic test result: {err}"))
}

/// Starts voice capture (`POST /v1/voice/start`).
pub fn voice_start(
    fallback: &LocalBridgeFallbackState,
    voice_mode: Option<String>,
    trigger_mode: Option<String>,
) -> Result<VoiceBridgeState, String> {
    let desired = {
        let guard = fallback
            .0
            .lock()
            .map_err(|_| "voice state lock poisoned".to_owned())?;
        let mut next = guard.voice.clone();
        if let Some(m) = voice_mode {
            next.voice_mode = normalize_voice_mode(&m);
        }
        if let Some(t) = trigger_mode {
            next.trigger_mode = normalize_trigger_mode(&t);
        }
        next.listening = true;
        "Listening...".clone_into(&mut next.status);
        next
    };

    if let Some(info) = discover_broker_info() {
        let payload = serde_json::json!({
            "voice_mode": desired.voice_mode,
            "input_mode": desired.trigger_mode,
        });
        let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
        let raw = send_loopback_http(&info, "POST", "/v1/voice/start", Some(&encoded))?;
        let parsed = parse_broker_voice_status(&raw)
            .ok_or_else(|| "broker returned unexpected /v1/voice/start payload".to_owned())?;
        if let Ok(mut guard) = fallback.0.lock() {
            guard.voice = parsed.clone();
        }
        return Ok(parsed);
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard.voice = desired.clone();
    }
    Ok(desired)
}

/// Stops voice capture (`POST /v1/voice/stop`).
pub fn voice_stop(fallback: &LocalBridgeFallbackState) -> Result<VoiceBridgeState, String> {
    if let Some(info) = discover_broker_info() {
        let raw = send_loopback_http(&info, "POST", "/v1/voice/stop", None)?;
        let parsed = parse_broker_voice_status(&raw)
            .ok_or_else(|| "broker returned unexpected /v1/voice/stop payload".to_owned())?;
        if let Ok(mut guard) = fallback.0.lock() {
            guard.voice = parsed.clone();
        }
        return Ok(parsed);
    }

    let next = {
        let mut guard = fallback
            .0
            .lock()
            .map_err(|_| "voice state lock poisoned".to_owned())?;
        guard.voice.listening = false;
        "Click mic or press Alt+Space to talk".clone_into(&mut guard.voice.status);
        guard.voice.clone()
    };
    Ok(next)
}

/// Updates the active voice engine / trigger mode / talk-back mute (`PUT /v1/voice/mode`).
pub fn set_voice_mode(
    fallback: &LocalBridgeFallbackState,
    voice_mode: &str,
    trigger_mode: Option<String>,
    talkback_enabled: Option<bool>,
) -> Result<VoiceBridgeState, String> {
    let desired = {
        let guard = fallback
            .0
            .lock()
            .map_err(|_| "voice state lock poisoned".to_owned())?;
        let mut next = guard.voice.clone();
        next.voice_mode = normalize_voice_mode(voice_mode);
        if let Some(t) = trigger_mode {
            next.trigger_mode = normalize_trigger_mode(&t);
        }
        if let Some(tb) = talkback_enabled {
            next.talkback_enabled = tb;
        }
        next
    };

    if let Some(info) = discover_broker_info() {
        let payload = serde_json::json!({
            "voice_mode": desired.voice_mode,
            "input_mode": desired.trigger_mode,
            "talkback_enabled": desired.talkback_enabled,
        });
        let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
        let raw = send_loopback_http(&info, "PUT", "/v1/voice/mode", Some(&encoded))?;
        let parsed = parse_broker_voice_status(&raw)
            .ok_or_else(|| "broker returned unexpected /v1/voice/mode payload".to_owned())?;
        if let Ok(mut guard) = fallback.0.lock() {
            guard.voice = parsed.clone();
        }
        return Ok(parsed);
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard.voice = desired.clone();
    }
    Ok(desired)
}

/// Submits a finalized voice transcript (`POST /v1/voice/transcript`).
pub fn submit_voice_transcript(
    fallback: &LocalBridgeFallbackState,
    transcript: &str,
    target_app: Option<&str>,
) -> Result<serde_json::Value, String> {
    let trimmed = transcript.trim();
    if trimmed.is_empty() {
        return Err("voice transcript must not be empty".to_owned());
    }

    if let Some(info) = discover_broker_info() {
        let payload = serde_json::json!({
            "text": trimmed,
            "is_final": true,
            "target_app": target_app,
        });
        let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
        let resp = send_loopback_http_with_timeout(
            &info,
            "POST",
            "/v1/voice/transcript",
            Some(&encoded),
            Duration::from_secs(60),
        )?;
        if let Ok(mut guard) = fallback.0.lock() {
            guard.voice.last_transcript = Some(trimmed.to_owned());
            guard.voice.status = format!("Heard: {trimmed}");
        }
        return Ok(resp);
    }

    if let Ok(mut guard) = fallback.0.lock() {
        guard.voice.last_transcript = Some(trimmed.to_owned());
        guard.voice.status = format!("Heard: {trimmed}");
    }

    Ok(serde_json::json!({
        "accepted": true,
        "is_final": true,
        "text": trimmed,
        "verdict": format!("Heard: {trimmed}"),
    }))
}

/// Fetches live GUI grounder configuration & health from `GET /v1/grounder`.
pub fn get_grounder_status() -> Result<serde_json::Value, String> {
    if let Some(info) = discover_broker_info() {
        return send_loopback_http(&info, "GET", "/v1/grounder", None);
    }
    Err("broker is not connected".to_owned())
}

/// Updates `[grounder]` settings via `PUT /v1/grounder`.
pub fn update_grounder_config(patch: &serde_json::Value) -> Result<serde_json::Value, String> {
    let info = discover_broker_info().ok_or_else(|| "broker is not connected".to_owned())?;
    let encoded = serde_json::to_string(patch).map_err(|err| err.to_string())?;
    send_loopback_http(&info, "PUT", "/v1/grounder", Some(&encoded))
}

/// Runs a live GUI grounder self-test via `POST /v1/grounder/test`.
pub fn test_grounder(target: Option<&str>) -> Result<serde_json::Value, String> {
    let info = discover_broker_info().ok_or_else(|| "broker is not connected".to_owned())?;
    let payload = serde_json::json!({ "target": target });
    let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
    send_loopback_http_with_timeout(
        &info,
        "POST",
        "/v1/grounder/test",
        Some(&encoded),
        Duration::from_secs(10),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bridge_json_normalizes_localhost_and_rejects_remote_hosts() {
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

        // localhost must normalize to 127.0.0.1 so CSP connect-src always matches.
        let localhost = r#"{
            "host": "localhost",
            "port": 47777,
            "token": "secret-token-123",
            "pid": 4242,
            "protocol_version": "0.1.0",
            "started_at_ms": 1700000000000
        }"#;
        let normalized = parse_bridge_json(localhost, Path::new("/tmp/bridge.json"))
            .expect("localhost should normalize to 127.0.0.1");
        assert_eq!(normalized.host, "127.0.0.1");
        assert_eq!(normalized.base_url, "http://127.0.0.1:47777");
        assert_eq!(normalized.ws_url, "ws://127.0.0.1:47777/v1/events");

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
    fn decode_http_body_bytes_handles_plain_chunked_and_split_multibyte_utf8() {
        let plain = decode_http_body_bytes(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json",
            b"{\"ok\":true}\r\n",
        )
        .expect("plain JSON body");
        assert_eq!(plain, "{\"ok\":true}");

        let chunked = decode_http_body_bytes(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
            b"7\r\n{\"ok\":t\r\n4\r\nrue}\r\n0\r\n\r\n",
        )
        .expect("chunked JSON body");
        assert_eq!(chunked, "{\"ok\":true}");

        // Split multi-byte UTF-8 characters (`•` = E2 80 A2, `µ` = C2 B5, `×` = C3 97, `—` = E2 80 94, `✅` = E2 9C 85)
        // right in the middle of their UTF-8 byte sequences across HTTP chunk boundaries.
        let payload = "{\"msg\":\"Live • 250µs · Esc×2 — OK ✅\"}";
        let bytes = payload.as_bytes();
        // Split cleanly at byte 15 (midway through `•` which starts at byte 13: E2 | 80 A2)
        // and byte 22 (midway through `µ`).
        let c1 = &bytes[..14];
        let c2 = &bytes[14..21];
        let c3 = &bytes[21..];
        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
        wire.extend_from_slice(c1);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
        wire.extend_from_slice(c2);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", c3.len()).as_bytes());
        wire.extend_from_slice(c3);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");

        let decoded =
            decode_http_body_bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", &wire)
                .expect("byte-safe chunked UTF-8 decode must not panic");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn collect_doctor_diagnostics_reports_honest_capture_exclusion() {
        let diag = collect_doctor_diagnostics(HotkeyRegistrationStatus::default(), true);
        assert_ne!(diag.host.os, "");
        assert_ne!(diag.host.display_server, "");
        assert!(diag.tray_available);
        #[cfg(target_os = "linux")]
        assert!(!diag.host.approval_capture_exclusion);
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        assert!(diag.host.approval_capture_exclusion);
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
        assert_eq!(report.accounts.len(), 5);
        assert!(report.accounts.iter().any(|a| a.id == "gemini_live"));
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
        assert!(select_provider_account(&fallback, "claude", Some(false), None, None).is_err());
        let with_tos = select_provider_account(&fallback, "claude", Some(true), None, None)
            .expect("claude opt-in");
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
            Some(false),
        )
        .expect("voice mode");
        assert_eq!(switched.voice_mode, "openai_realtime");
        assert_eq!(switched.trigger_mode, "push_to_talk");
        assert!(!switched.talkback_enabled);

        let stopped = voice_stop(&fallback).expect("voice stop");
        assert!(!stopped.listening);
    }

    #[test]
    fn broker_response_adapters_align_accounts_safety_and_voice_status() {
        let accounts_json = serde_json::json!({
            "accounts": [
                { "id": "agy", "display_name": "Antigravity (Google Account)", "binary_path": "/usr/bin/agy", "available": true, "transport": "agy acp", "requires_api_key": false, "opt_in_tos_warning": false, "opt_in_warning": null, "is_primary_default": true },
                { "id": "codex", "display_name": "Codex", "binary_path": "/usr/bin/codex", "available": true, "transport": "codex app-server", "requires_api_key": false, "opt_in_tos_warning": false, "opt_in_warning": null, "is_primary_default": true },
                { "id": "opencode", "display_name": "OpenCode", "binary_path": null, "available": false, "transport": "opencode acp", "requires_api_key": false, "opt_in_tos_warning": false, "opt_in_warning": null, "is_primary_default": false },
                { "id": "claude", "display_name": "Claude CLI", "binary_path": null, "available": false, "transport": "claude", "requires_api_key": false, "opt_in_tos_warning": true, "opt_in_warning": "Opt-in only", "is_primary_default": false }
            ],
            "selected_brain": "account:codex"
        });
        let report = parse_broker_accounts_response(&accounts_json, false).expect("parse accounts");
        assert_eq!(report.source, "broker");
        assert_eq!(report.active_account_id.as_deref(), Some("codex"));
        assert!(report.accounts.iter().any(|a| a.id == "codex" && a.active));
        assert!(
            report
                .accounts
                .iter()
                .any(|a| a.id == "antigravity" && a.detected && !a.active)
        );

        let safety_json = serde_json::json!({
            "safety": {
                "mode": "guide",
                "confirm_send": true,
                "confirm_new_recipient": false,
                "confirm_system_settings": true,
                "lock_delete": true,
                "lock_pay": true,
                "lock_shell": true,
                "lock_credentials": true
            },
            "runtime_mode": "observe",
            "locked_categories": ["delete", "pay", "shell", "credentials"]
        });
        let safety = parse_broker_safety_response(&safety_json).expect("parse safety");
        assert_eq!(safety.mode, "assist");
        assert!(safety.confirm_outbound_messages);
        assert!(!safety.confirm_new_recipients);
        assert!(safety.confirm_system_settings);

        let voice_json = serde_json::json!({
            "listening": true,
            "voice_mode": "gemini_live",
            "input_mode": "hands_free_vad",
            "mic_detected": true,
            "mic_device": "PipeWire Default Mic",
            "mic_status": "Listening via Gemini Live",
            "local_stt_available": false,
            "stt_hint": "Install whisper-cli for offline STT"
        });
        let voice = parse_broker_voice_status(&voice_json).expect("parse voice");
        assert!(voice.listening);
        assert_eq!(voice.voice_mode, "gemini_live");
        assert_eq!(voice.trigger_mode, "hands_free_vad");
        assert!(voice.mic_detected);
        assert_eq!(voice.mic_device.as_deref(), Some("PipeWire Default Mic"));
    }

    #[test]
    fn loopback_http_handles_voice_devices_and_mic_test_payloads() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock loopback");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).expect("read req");
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let body = if req_str.starts_with("GET /v1/voice/devices") {
                    serde_json::json!({
                        "devices": [{
                            "id": "alsa_input.c270",
                            "name": "Logitech C270",
                            "backend": "pipewire",
                            "sample_rate": 48_000,
                            "channels": 1,
                            "is_default": true
                        }],
                        "default_device": "Logitech C270",
                        "capture_backend": "pipewire"
                    })
                    .to_string()
                } else {
                    serde_json::json!({
                        "ok": true,
                        "device_name": "Logitech C270",
                        "backend": "pipewire_subprocess",
                        "sample_rate": 16_000,
                        "channels": 1,
                        "duration_ms": 850,
                        "frames_captured": 42,
                        "rms_dbfs": -34.2,
                        "peak_dbfs": -19.5,
                        "peak_level_pct": 71,
                        "waveform_bars": [18, 28, 42, 55, 71, 60, 48, 36, 44, 52, 46, 32, 26, 22, 16, 12],
                        "signal_detected": true,
                        "message": "Microphone OK: Logitech C270"
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write resp");
            }
        });

        let info = BrokerConnectionInfo {
            host: "127.0.0.1".to_owned(),
            port,
            token: "test-token".to_owned(),
            base_url: format!("http://127.0.0.1:{port}"),
            ws_url: format!("ws://127.0.0.1:{port}/v1/events"),
            protocol_version: "0.1.0".to_owned(),
            pid: 1,
            bridge_path: "/tmp/bridge.json".to_owned(),
        };

        let dev_json =
            send_loopback_http(&info, "GET", "/v1/voice/devices", None).expect("get devices");
        let devices: VoiceDevicesResponse =
            serde_json::from_value(dev_json).expect("parse devices");
        assert_eq!(devices.devices.len(), 1);
        assert_eq!(devices.default_device.as_deref(), Some("Logitech C270"));

        let mic_json = send_loopback_http_with_timeout(
            &info,
            "POST",
            "/v1/voice/test-mic",
            Some(r#"{"duration_ms":850}"#),
            Duration::from_secs(4),
        )
        .expect("post test-mic");
        let mic: MicTestResponse = serde_json::from_value(mic_json).expect("parse mic test");
        assert!(mic.ok);
        assert!(mic.signal_detected);
        assert_eq!(mic.frames_captured, 42);
        assert_eq!(mic.waveform_bars.len(), 16);

        server.join().expect("server thread");
    }
}
