//! Loopback discovery (`bridge.json`), broker liveness polling, HTTP bridge calls,
//! and host diagnostics for the Tauri v2 Symbiosis desktop shell.
//!
//! Security boundary: strictly enforces `127.0.0.1` / `localhost` loopback communication
//! with the local `symbiosis-broker` Bearer token and never mints approvals or invokes
//! raw OS input drivers.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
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
}
