//! Cross-platform global hotkey registration with clean Wayland gating.
//!
//! - On X11, macOS, and Windows, registers configured shortcuts via `tauri-plugin-global-shortcut`:
//!   - Default summon shortcut: `Alt+Space` (`SYMBIOSIS_SUMMON_HOTKEY`)
//!   - Default emergency stop shortcut: `Alt+Shift+Escape` (`SYMBIOSIS_STOP_HOTKEY`)
//! - On Linux Wayland, skips the X11 `global-hotkey` backend completely (eliminating
//!   `Couldn't get key from code: AudioVolumeMute` log spam and false `XWayland` registration)
//!   and provides concrete compositor/Hyprland binding guidance in `fallback_notice`.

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

/// Returns `true` when running inside a Linux Wayland session.
pub fn is_wayland_session() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v.eq_ignore_ascii_case("wayland"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Returns `true` only when the X11/Win32/macOS `tauri-plugin-global-shortcut` backend
/// should be loaded and invoked (explicitly disabled on Linux Wayland).
pub const fn should_register_global_shortcut_plugin(wayland_session: bool) -> bool {
    !wayland_session
}

/// Returns clear Wayland compositor binding instructions (Hyprland / portal fallback).
pub fn wayland_fallback_notice(config: &HotkeyConfig) -> String {
    format!(
        "Wayland session detected — X11 global-shortcut grabber disabled to avoid XWayland keymap errors. \
Bind compositor shortcuts (e.g. Hyprland: `bind = ALT, SPACE, exec, symbiosis status` / \
`org.freedesktop.portal.GlobalShortcuts`) or use the system tray, Island mic, and Esc×2 stop \
(configured chords: {}, {}).",
        config.summon_shortcut, config.emergency_stop_shortcut
    )
}

/// Summons and focuses the Floating Dynamic Island, snapping it to its active edge anchor
/// and notifying the frontend to start listening.
pub fn summon_dynamic_island(app: &AppHandle) {
    let _ = crate::position_island_window_top_center(app);
    if let Some(window) = app.get_webview_window("island") {
        let _ = window.set_background_color(Some(tauri::window::Color(0, 0, 0, 0)));
        let _ = window.show();
        if let Some(state) = app.try_state::<crate::island::IslandRuntimeState>() {
            state
                .visible
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let _ = crate::island::safe_set_island_ignore_cursor_events(app, false);
        let _ = window.set_focus();
    } else if let Some(state) = app.try_state::<crate::island::IslandRuntimeState>() {
        state
            .visible
            .store(true, std::sync::atomic::Ordering::SeqCst);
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

/// Executes an instant emergency stop off the GUI thread and notifies all windows immediately.
pub fn trigger_hotkey_emergency_stop(app: &AppHandle) {
    let _ = app.emit("symbiosis:emergency-stop", true);
    tauri::async_runtime::spawn(async {
        let _ = tauri::async_runtime::spawn_blocking(broker_bridge::trigger_broker_emergency_stop)
            .await;
    });
}

/// Registers configured global shortcuts via `tauri-plugin-global-shortcut` on non-Wayland
/// desktops; on Wayland, skips the X11 grabber cleanly and populates `fallback_notice`.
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

    if !should_register_global_shortcut_plugin(wayland) {
        status.fallback_notice = Some(wayland_fallback_notice(&config));
        if let Some(state) = app.try_state::<HotkeyState>()
            && let Ok(mut guard) = state.0.lock()
        {
            *guard = status.clone();
        }
        return status;
    }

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
        status.fallback_notice = Some(format!(
            "Global shortcut fallback active: {}",
            errors.join("; ")
        ));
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

    #[test]
    fn wayland_gates_x11_global_shortcut_plugin_and_includes_hyprland_guidance() {
        assert!(!should_register_global_shortcut_plugin(true));
        assert!(should_register_global_shortcut_plugin(false));

        let notice = wayland_fallback_notice(&HotkeyConfig::default());
        assert!(notice.contains("Wayland"));
        assert!(notice.contains("Hyprland"));
        assert!(notice.contains("Alt+Space"));
    }
}
