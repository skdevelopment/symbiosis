//! Tauri v2 Studio shell for Symbiosis.
//!
//! Security boundary: this UI process communicates with `symbiosis-broker` exclusively
//! over the authenticated `127.0.0.1` loopback API discovered via the local `0600`
//! `bridge.json` file, and cannot mint `ReviewApproval` tokens or invoke raw OS input drivers.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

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
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        if !runtime.is_empty() {
            paths.push(PathBuf::from(runtime).join("symbiosis").join("bridge.json"));
        }
    }

    #[cfg(target_os = "windows")]
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        if !local_app_data.is_empty() {
            paths.push(
                PathBuf::from(local_app_data)
                    .join("symbiosis")
                    .join("bridge.json"),
            );
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg_cfg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg_cfg.is_empty() {
                paths.push(PathBuf::from(xdg_cfg).join("symbiosis").join("bridge.json"));
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            if !home.is_empty() {
                paths.push(
                    PathBuf::from(home)
                        .join(".config")
                        .join("symbiosis")
                        .join("bridge.json"),
                );
            }
        }
    }

    paths.push(std::env::temp_dir().join("symbiosis").join("bridge.json"));
    paths
}

#[tauri::command]
fn studio_metadata() -> serde_json::Value {
    serde_json::json!({
        "app": "Symbiosis Studio",
        "version": env!("CARGO_PKG_VERSION"),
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![studio_metadata, discover_broker])
        .run(tauri::generate_context!())
        .expect("error while running Symbiosis Studio");
}
