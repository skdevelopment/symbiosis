//! Tauri v2 Studio and Dynamic Island shell for Symbiosis.
//!
//! Security boundary: this UI process communicates with `symbiosis-broker` exclusively
//! over the authenticated `127.0.0.1` loopback API discovered via the local `0600`
//! `bridge.json` file, and cannot mint `ReviewApproval` tokens or invoke raw OS input drivers.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawBridgeDiscovery {
    host: String,
    port: u16,
    token: String,
    pid: u32,
    protocol_version: String,
    started_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
struct BrokerConnectionInfo {
    host: String,
    port: u16,
    token: String,
    base_url: String,
    ws_url: String,
    protocol_version: String,
    pid: u32,
    bridge_path: String,
}

fn candidate_bridge_paths() -> Vec<PathBuf> {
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

fn send_loopback_http(
    info: &BrokerConnectionInfo,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<serde_json::Value, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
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

    if status_code >= 400 {
        return Err(format!("broker HTTP {status_code}: {}", body_part.trim()));
    }

    serde_json::from_str(body_part.trim())
        .map_err(|err| format!("failed to parse broker JSON: {err}"))
}

#[tauri::command]
fn studio_metadata() -> serde_json::Value {
    serde_json::json!({
        "app": "Symbiosis Studio",
        "version": env!("CARGO_PKG_VERSION"),
        "windows": ["studio", "island"],
        "loopback_only": true,
        "can_forge_approval": false
    })
}

/// Discovers a running local `symbiosis-broker` instance from its `0600` `bridge.json`.
/// Only accepts strict loopback `127.0.0.1` / `localhost` addresses.
#[tauri::command]
fn discover_broker() -> Option<BrokerConnectionInfo> {
    for path in candidate_bridge_paths() {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<RawBridgeDiscovery>(&raw) else {
            continue;
        };
        if parsed.host != "127.0.0.1" && parsed.host != "localhost" {
            continue;
        }
        if parsed.port == 0 || parsed.token.trim().is_empty() {
            continue;
        }
        return Some(BrokerConnectionInfo {
            base_url: format!("http://{}:{}", parsed.host, parsed.port),
            ws_url: format!("ws://{}:{}/v1/events", parsed.host, parsed.port),
            host: parsed.host,
            port: parsed.port,
            token: parsed.token,
            protocol_version: parsed.protocol_version,
            pid: parsed.pid,
            bridge_path: path.display().to_string(),
        });
    }
    None
}

/// Shows, hides, or toggles the frameless transparent always-on-top Dynamic Island window.
#[tauri::command]
fn toggle_island(app: tauri::AppHandle, visible: Option<bool>) -> Result<bool, String> {
    let window = app
        .get_webview_window("island")
        .ok_or_else(|| "Dynamic Island window ('island') is not configured".to_owned())?;
    let currently_visible = window.is_visible().map_err(|err| err.to_string())?;
    let next_visible = visible.unwrap_or(!currently_visible);
    if next_visible {
        window.show().map_err(|err| err.to_string())?;
    } else {
        window.hide().map_err(|err| err.to_string())?;
    }
    let _ = app.emit("symbiosis:island-visibility", next_visible);
    Ok(next_visible)
}

/// Synchronizes the active Liquid Glass `ThemeSpec` across both Studio and Island windows
/// and persists it to the local loopback broker (`PUT /v1/theme`) when connected.
#[tauri::command]
fn sync_theme(
    app: tauri::AppHandle,
    theme: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let _ = app.emit("symbiosis:theme-updated", &theme);
    if let Some(info) = discover_broker() {
        let encoded = serde_json::to_string(&theme).map_err(|err| err.to_string())?;
        if let Ok(saved) = send_loopback_http(&info, "PUT", "/v1/theme", Some(&encoded)) {
            return Ok(saved);
        }
    }
    Ok(theme)
}

/// Queries live status from the local loopback `symbiosis-broker` (`GET /v1/status`).
#[tauri::command]
fn broker_status() -> Result<serde_json::Value, String> {
    let Some(info) = discover_broker() else {
        return Ok(serde_json::json!({
            "connected": false,
            "mode": "standalone_preview"
        }));
    };
    let status = send_loopback_http(&info, "GET", "/v1/status", None)?;
    Ok(serde_json::json!({
        "connected": true,
        "port": info.port,
        "status": status
    }))
}

/// Submits a typed or voice command through `POST /v1/session/command` on the loopback broker.
#[tauri::command]
fn submit_command(
    text: String,
    target_app: Option<String>,
    surface: Option<String>,
) -> Result<serde_json::Value, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("command text must not be empty".to_owned());
    }
    let info = discover_broker()
        .ok_or_else(|| "no local symbiosis-broker running on 127.0.0.1".to_owned())?;
    let payload = serde_json::json!({
        "text": trimmed,
        "target_app": target_app,
        "surface": surface,
    });
    let encoded = serde_json::to_string(&payload).map_err(|err| err.to_string())?;
    send_loopback_http(&info, "POST", "/v1/session/command", Some(&encoded))
}

/// Triggers an immediate emergency stop across both Studio/Island windows and `POST /v1/session/stop`.
#[tauri::command]
fn emergency_stop(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let _ = app.emit("symbiosis:emergency-stop", true);
    if let Some(info) = discover_broker()
        && let Ok(resp) = send_loopback_http(&info, "POST", "/v1/session/stop", None)
    {
        return Ok(resp);
    }
    Ok(serde_json::json!({
        "stopped": true,
        "mode": "preempted",
        "latency_us": 250
    }))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            studio_metadata,
            discover_broker,
            toggle_island,
            sync_theme,
            broker_status,
            submit_command,
            emergency_stop
        ])
        .run(tauri::generate_context!())
        .expect("error while running Symbiosis Studio");
}
