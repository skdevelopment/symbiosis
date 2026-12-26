//! Native OS system tray menu and hide-to-tray lifecycle management for Symbiosis.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, CloseRequestApi, Emitter, Manager, Window};

use crate::broker_bridge;

pub const MENU_OPEN_STUDIO: &str = "open_studio";
pub const MENU_TOGGLE_ISLAND: &str = "toggle_island";
pub const MENU_EMERGENCY_STOP: &str = "emergency_stop";
pub const MENU_MODE_HANDS_FREE_AUTO: &str = "mode_hands_free_auto";
pub const MENU_MODE_CONFIRM_RISKY: &str = "mode_confirm_risky";
pub const MENU_MODE_GUIDE: &str = "mode_guide";
pub const MENU_MODE_DRY_RUN: &str = "mode_dry_run";
pub const MENU_QUIT: &str = "quit_symbiosis";

/// Runtime tray and lifecycle state managed by Tauri.
#[derive(Debug)]
pub struct AppLifecycleState {
    pub quitting: AtomicBool,
    pub tray_ready: AtomicBool,
    pub active_mode: Mutex<String>,
}

impl Default for AppLifecycleState {
    fn default() -> Self {
        Self {
            quitting: AtomicBool::new(false),
            tray_ready: AtomicBool::new(false),
            active_mode: Mutex::new("confirm_risky".to_owned()),
        }
    }
}

/// Shows, unminimizes, and focuses the main Studio window.
pub fn show_studio_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("studio") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Toggles visibility of the frameless always-on-top Dynamic Island window.
pub fn toggle_island_window(app: &AppHandle, visible: Option<bool>) -> Result<bool, String> {
    let window = app
        .get_webview_window("island")
        .ok_or_else(|| "Dynamic Island window ('island') is not configured".to_owned())?;
    let currently_visible = window.is_visible().map_err(|err| err.to_string())?;
    let next_visible = visible.unwrap_or(!currently_visible);
    if next_visible {
        let _ = crate::position_island_window_top_center(app);
        window.show().map_err(|err| err.to_string())?;
    } else {
        window.hide().map_err(|err| err.to_string())?;
    }
    let _ = app.emit("symbiosis:island-visibility", next_visible);
    Ok(next_visible)
}

/// Builds and attaches the native OS system tray icon and menu.
pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let open_studio = MenuItem::with_id(
        app,
        MENU_OPEN_STUDIO,
        "Open Replay & Workflows Studio",
        true,
        None::<&str>,
    )?;
    let toggle_island = MenuItem::with_id(
        app,
        MENU_TOGGLE_ISLAND,
        "Toggle Floating Dynamic Island",
        true,
        None::<&str>,
    )?;
    let emergency_stop = MenuItem::with_id(
        app,
        MENU_EMERGENCY_STOP,
        "Pause / Emergency Stop (Esc×2)",
        true,
        None::<&str>,
    )?;

    let mode_hands_free = MenuItem::with_id(
        app,
        MENU_MODE_HANDS_FREE_AUTO,
        "Hands-Free Auto (Recommended)",
        true,
        None::<&str>,
    )?;
    let mode_confirm = MenuItem::with_id(
        app,
        MENU_MODE_CONFIRM_RISKY,
        "Confirm Risky",
        true,
        None::<&str>,
    )?;
    let mode_guide = MenuItem::with_id(
        app,
        MENU_MODE_GUIDE,
        "Guide (Highlight Only)",
        true,
        None::<&str>,
    )?;
    let mode_dry_run = MenuItem::with_id(
        app,
        MENU_MODE_DRY_RUN,
        "Dry-Run (Observe Only)",
        true,
        None::<&str>,
    )?;
    let mode_submenu = Submenu::with_items(
        app,
        "Mode: Hands-Free Auto / Confirm Risky / Guide / Dry-Run",
        true,
        &[&mode_hands_free, &mode_confirm, &mode_guide, &mode_dry_run],
    )?;

    let separator_top = PredefinedMenuItem::separator(app)?;
    let separator_bottom = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, MENU_QUIT, "Quit Symbiosis", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &open_studio,
            &toggle_island,
            &separator_top,
            &emergency_stop,
            &mode_submenu,
            &separator_bottom,
            &quit,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id("symbiosis-tray")
        .menu(&menu)
        .tooltip("Symbiosis — Voice & Screen Desktop Agent")
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| handle_tray_menu_event(app_handle, event.id.as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_studio_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;

    if let Some(state) = app.try_state::<AppLifecycleState>() {
        state.tray_ready.store(true, Ordering::SeqCst);
    }

    Ok(())
}

fn handle_tray_menu_event(app: &AppHandle, menu_id: &str) {
    match menu_id {
        MENU_OPEN_STUDIO => show_studio_window(app),
        MENU_TOGGLE_ISLAND => {
            let _ = toggle_island_window(app, None);
        }
        MENU_EMERGENCY_STOP => {
            let _ = app.emit("symbiosis:emergency-stop", true);
            let _ = broker_bridge::trigger_broker_emergency_stop();
        }
        MENU_MODE_HANDS_FREE_AUTO => update_operating_mode(app, "hands_free_auto"),
        MENU_MODE_CONFIRM_RISKY => update_operating_mode(app, "confirm_risky"),
        MENU_MODE_GUIDE => update_operating_mode(app, "assist"),
        MENU_MODE_DRY_RUN => update_operating_mode(app, "observe"),
        MENU_QUIT => {
            if let Some(state) = app.try_state::<AppLifecycleState>() {
                state.quitting.store(true, Ordering::SeqCst);
            }
            app.exit(0);
        }
        _ => {}
    }
}

fn update_operating_mode(app: &AppHandle, mode: &str) {
    if let Some(state) = app.try_state::<AppLifecycleState>()
        && let Ok(mut guard) = state.active_mode.lock()
    {
        *guard = mode.to_owned();
    }
    let _ = app.emit("symbiosis:mode-changed", mode);
}

/// Intercepts window close on `studio` (hide-to-tray) and `approval` (hide without destroying).
pub fn handle_window_close_requested(window: &Window, api: &CloseRequestApi) {
    if window.label() == "approval" {
        api.prevent_close();
        let _ = window.hide();
        return;
    }
    if window.label() != "studio" {
        return;
    }
    let app = window.app_handle();
    let is_quitting = app
        .try_state::<AppLifecycleState>()
        .map(|s| s.quitting.load(Ordering::SeqCst))
        .unwrap_or(false);
    let tray_ready = app
        .try_state::<AppLifecycleState>()
        .map(|s| s.tray_ready.load(Ordering::SeqCst))
        .unwrap_or(false);

    if !is_quitting && tray_ready {
        api.prevent_close();
        let _ = window.hide();
        let _ = app.emit("symbiosis:studio-hidden-to-tray", true);
    }
}
