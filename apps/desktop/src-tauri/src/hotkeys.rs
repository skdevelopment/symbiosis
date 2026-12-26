//! Cross-platform global hotkey registration with graceful fallback on Wayland.
//!
//! - Default summon shortcut: `Alt+Space` (configurable via `SYMBIOSIS_SUMMON_HOTKEY`)
//!   summons & focuses the Floating Dynamic Island and signals voice listening.
//! - Default emergency stop shortcut: `Alt+Shift+Escape` (configurable via `SYMBIOSIS_STOP_HOTKEY`)
//!   triggers `POST /v1/session/stop` on the live broker and emits `symbiosis:emergency-stop`.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};

use crate::broker_bridge;

pub const DEFAULT_SUMMON_SHORTCUT: &str = "Alt+Space";
pub const DEFAULT_EMERGENCY_STOP_SHORTCUT: &str = "Alt+Shift+Escape";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyConfig {
    pub summon_shortcut: String,
    pub emergency_stop_shortcut: String,
}

impl Default for HotkeyConfig {
    fn default() -> Self {
        Self {
            summon_shortcut: DEFAULT_SUMMON_SHORTCUT.to_owned(),
            emergency_stop_shortcut: DEFAULT_EMERGENCY_STOP_SHORTCUT.to_owned(),
        }
    }
}

impl HotkeyConfig {
    pub fn from_env() -> Self {
        let summon = std::env::var("SYMBIOSIS_SUMMON_HOTKEY")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_SUMMON_SHORTCUT.to_owned());
        let stop = std::env::var("SYMBIOSIS_STOP_HOTKEY")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_EMERGENCY_STOP_SHORTCUT.to_owned());
        Self {
            summon_shortcut: summon,
            emergency_stop_shortcut: stop,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeyRegistrationStatus {
    pub wayland_session: bool,
    pub summon_shortcut: String,
    pub summon_registered: bool,
    pub emergency_stop_shortcut: String,
    pub emergency_stop_registered: bool,
    pub fallback_notice: Option<String>,
}

impl Default for HotkeyRegistrationStatus {
    fn default() -> Self {
        let cfg = HotkeyConfig::default();
        Self {
            wayland_session: is_wayland_session(),
            summon_shortcut: cfg.summon_shortcut,
            summon_registered: false,
            emergency_stop_shortcut: cfg.emergency_stop_shortcut,
            emergency_stop_registered: false,
            fallback_notice: None,
        }
    }
}

/// Managed Tauri state storing the live hotkey registration status.
#[derive(Debug, Default)]
pub struct HotkeyState(pub Mutex<HotkeyRegistrationStatus>);

pub fn is_wayland_session() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var("XDG_SESSION_TYPE")
                .map(|v| v.eq_ignore_ascii_case("wayland"))
                .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Summons and focuses the Floating Dynamic Island, snapping it to top-center and
/// notifying the frontend to start listening.
pub fn summon_dynamic_island(app: &AppHandle) {
    let _ = crate::position_island_window_top_center(app);
    if let Some(window) = app.get_webview_window("island") {
        let _ = window.set_ignore_cursor_events(false);
        let _ = window.show();
        let _ = window.set_focus();
    }
    let _ = app.emit("symbiosis:island-visibility", true);
    let _ = app.emit(
        "symbiosis:island-summon",
        serde_json::json!({
            "source": "global_hotkey",
            "start_listening": true
        }),
    );
}

/// Executes an instant emergency stop against the live loopback broker and notifies windows.
pub fn trigger_hotkey_emergency_stop(app: &AppHandle) {
    let _ = app.emit("symbiosis:emergency-stop", true);
    let _ = broker_bridge::trigger_broker_emergency_stop();
}

/// Registers configured global shortcuts via `tauri-plugin-global-shortcut` with graceful
/// fallback when running under Wayland compositors that restrict global key grabs.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn register_global_hotkeys(app: &tauri::App) -> HotkeyRegistrationStatus {
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

    let config = HotkeyConfig::from_env();
    let wayland = is_wayland_session();
    let mut status = HotkeyRegistrationStatus {
        wayland_session: wayland,
        summon_shortcut: config.summon_shortcut.clone(),
        summon_registered: false,
        emergency_stop_shortcut: config.emergency_stop_shortcut.clone(),
        emergency_stop_registered: false,
        fallback_notice: None,
    };

    let mut errors: Vec<String> = Vec::new();
    let global_shortcut = app.global_shortcut();

    match global_shortcut.on_shortcut(
        config.summon_shortcut.as_str(),
        |app_handle, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                summon_dynamic_island(app_handle);
            }
        },
    ) {
        Ok(()) => status.summon_registered = true,
        Err(err) => errors.push(format!("summon ({}): {err}", config.summon_shortcut)),
    }

    match global_shortcut.on_shortcut(
        config.emergency_stop_shortcut.as_str(),
        |app_handle, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                trigger_hotkey_emergency_stop(app_handle);
            }
        },
    ) {
        Ok(()) => status.emergency_stop_registered = true,
        Err(err) => errors.push(format!(
            "emergency_stop ({}): {err}",
            config.emergency_stop_shortcut
        )),
    }

    if !errors.is_empty() {
        let prefix = if wayland {
            "Wayland compositor restricted global shortcut grab; bind compositor shortcut or use tray / Esc×2 fallback: "
        } else {
            "Global shortcut fallback active: "
        };
        status.fallback_notice = Some(format!("{prefix}{}", errors.join("; ")));
    }

    if let Some(state) = app.try_state::<HotkeyState>()
        && let Ok(mut guard) = state.0.lock()
    {
        *guard = status.clone();
    }

    status
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn register_global_hotkeys(_app: &tauri::App) -> HotkeyRegistrationStatus {
    HotkeyRegistrationStatus {
        fallback_notice: Some(
            "Global desktop shortcuts are unavailable on mobile targets".to_owned(),
        ),
        ..HotkeyRegistrationStatus::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_hotkey_config_has_expected_chords() {
        let cfg = HotkeyConfig::default();
        assert_eq!(cfg.summon_shortcut, "Alt+Space");
        assert_eq!(cfg.emergency_stop_shortcut, "Alt+Shift+Escape");
    }

    #[test]
    fn default_hotkey_status_serializes_cleanly() {
        let status = HotkeyRegistrationStatus::default();
        let json = serde_json::to_value(&status).expect("serialize hotkey status");
        assert_eq!(json["summon_shortcut"], "Alt+Space");
        assert_eq!(json["emergency_stop_shortcut"], "Alt+Shift+Escape");
    }
}
