//! Tauri v2 Studio and Floating Dynamic Island shell for Symbiosis.
//!
//! Security boundary: this UI process communicates with `symbiosis-broker` exclusively
//! over the authenticated `127.0.0.1` loopback API discovered via the local `0600`
//! `bridge.json` file, and cannot mint `ReviewApproval` tokens or invoke raw OS input drivers.

pub mod approval_window;
pub mod broker_bridge;
pub mod hotkeys;
pub mod tray;

use std::sync::atomic::Ordering;

use tauri::{Emitter, LogicalPosition, Manager, State, WindowEvent};

use crate::approval_window::{
    ActiveApprovalPayload, ApprovalWindowState, OpenApprovalRequest, ResolveApprovalResult,
};
use crate::broker_bridge::{
    BridgeStatusReport, BrokerConnectionInfo, DoctorDiagnostics, LocalBridgeFallbackState,
    ProviderAccountsReport, SafetySettings, SafetySettingsPatch, SaveSecretResponse,
    VoiceBridgeState,
};
use crate::hotkeys::{HotkeyRegistrationStatus, HotkeyState};
use crate::tray::AppLifecycleState;

#[tauri::command]
fn studio_metadata() -> serde_json::Value {
    serde_json::json!({
        "app": "Symbiosis Studio",
        "version": env!("CARGO_PKG_VERSION"),
        "windows": ["studio", "island", "approval"],
        "loopback_only": true,
        "can_forge_approval": false
    })
}

/// Discovers a running local `symbiosis-broker` instance from its `0600` `bridge.json`.
/// Only accepts strict loopback `127.0.0.1` / `localhost` addresses.
#[tauri::command]
fn discover_broker() -> Option<BrokerConnectionInfo> {
    broker_bridge::discover_broker_info()
}

/// Polls liveness and status from the local loopback `symbiosis-broker` (`GET /v1/status`).
#[tauri::command]
fn get_bridge_status() -> BridgeStatusReport {
    broker_bridge::poll_bridge_status()
}

/// Backwards-compatible alias for [`get_bridge_status`].
#[tauri::command]
fn broker_status() -> BridgeStatusReport {
    broker_bridge::poll_bridge_status()
}

/// Shows, hides, or toggles the frameless transparent always-on-top Dynamic Island window.
#[tauri::command]
fn toggle_island(app: tauri::AppHandle, visible: Option<bool>) -> Result<bool, String> {
    tray::toggle_island_window(&app, visible)
}

/// Snaps the Floating Dynamic Island window to the top-center of the active display.
pub fn position_island_window_top_center(
    app: &tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let window = app
        .get_webview_window("island")
        .ok_or_else(|| "Dynamic Island window ('island') is not configured".to_owned())?;
    let monitor = window
        .current_monitor()
        .map_err(|err| err.to_string())?
        .or_else(|| app.primary_monitor().ok().flatten())
        .ok_or_else(|| "unable to resolve active display monitor".to_owned())?;

    let scale = monitor.scale_factor().max(0.5);
    let monitor_pos = monitor.position().to_logical::<f64>(scale);
    let monitor_size = monitor.size().to_logical::<f64>(scale);
    let window_size = window
        .outer_size()
        .map(|s| s.to_logical::<f64>(scale))
        .unwrap_or(tauri::LogicalSize::new(620.0, 152.0));

    let x = monitor_pos.x + ((monitor_size.width - window_size.width) * 0.5).max(0.0);
    let y = monitor_pos.y + 18.0;

    window
        .set_position(LogicalPosition::new(x, y))
        .map_err(|err| err.to_string())?;

    Ok(serde_json::json!({
        "x": x,
        "y": y,
        "scale_factor": scale,
        "monitor_width": monitor_size.width,
        "monitor_height": monitor_size.height
    }))
}

/// Positions the Floating Dynamic Island window at the top-center of the active display.
#[tauri::command]
fn position_island_top_center(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    position_island_window_top_center(&app)
}

/// Toggles pointer click-through (`set_ignore_cursor_events`) on the Dynamic Island window.
#[tauri::command]
fn set_island_click_through(app: tauri::AppHandle, ignore: bool) -> Result<bool, String> {
    let window = app
        .get_webview_window("island")
        .ok_or_else(|| "Dynamic Island window ('island') is not configured".to_owned())?;
    window
        .set_ignore_cursor_events(ignore)
        .map_err(|err| err.to_string())?;
    let _ = app.emit("symbiosis:island-click-through", ignore);
    Ok(ignore)
}

/// Synchronizes the active Liquid Glass `ThemeSpec` across both Studio and Island windows
/// and persists it to the local loopback broker (`PUT /v1/theme`) when connected.
#[tauri::command]
fn sync_theme(
    app: tauri::AppHandle,
    theme: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let _ = app.emit("symbiosis:theme-updated", &theme);
    broker_bridge::put_broker_theme(&theme)
}

/// Submits a typed or voice command through `POST /v1/session/command` on the loopback broker.
#[tauri::command]
fn submit_command(
    text: String,
    target_app: Option<String>,
    surface: Option<String>,
) -> Result<serde_json::Value, String> {
    broker_bridge::submit_broker_command(&text, target_app, surface)
}

/// Triggers an immediate emergency stop across both Studio/Island windows and `POST /v1/session/stop`.
#[tauri::command]
fn emergency_stop(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let _ = app.emit("symbiosis:emergency-stop", true);
    Ok(broker_bridge::trigger_broker_emergency_stop())
}

/// Lists detected provider accounts (`GET /v1/accounts` with direct host binary fallback).
#[tauri::command]
fn list_provider_accounts(fallback: State<'_, LocalBridgeFallbackState>) -> ProviderAccountsReport {
    broker_bridge::list_provider_accounts(&fallback)
}

/// Activates an existing provider account (`PUT /v1/accounts/select`).
#[tauri::command]
fn select_provider_account(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    account_id: String,
    tos_opt_in: Option<bool>,
) -> Result<ProviderAccountsReport, String> {
    let report = broker_bridge::select_provider_account(&fallback, &account_id, tos_opt_in)?;
    let _ = app.emit("symbiosis:account-changed", &report);
    Ok(report)
}

/// Saves a write-only provider API key to the OS Keychain (`POST /v1/secrets`).
#[tauri::command]
fn save_provider_secret(
    fallback: State<'_, LocalBridgeFallbackState>,
    provider: String,
    secret: String,
) -> Result<SaveSecretResponse, String> {
    broker_bridge::save_provider_secret(&fallback, &provider, &secret)
}

/// Returns current safety & approval settings (`GET /v1/safety`).
#[tauri::command]
fn get_safety_settings(fallback: State<'_, LocalBridgeFallbackState>) -> SafetySettings {
    broker_bridge::get_safety_settings(&fallback)
}

/// Updates editable safety settings (`PUT /v1/safety`) while locking Delete/Pay/Shell/Credentials.
#[tauri::command]
fn update_safety_settings(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    patch: SafetySettingsPatch,
) -> Result<SafetySettings, String> {
    let updated = broker_bridge::update_safety_settings(&fallback, patch)?;
    let _ = app.emit("symbiosis:safety-updated", &updated);
    let _ = app.emit("symbiosis:mode-changed", &updated.mode);
    Ok(updated)
}

/// Returns live voice & microphone readiness (`GET /v1/voice/status`).
#[tauri::command]
fn get_voice_status(fallback: State<'_, LocalBridgeFallbackState>) -> VoiceBridgeState {
    broker_bridge::get_voice_status(&fallback)
}

/// Starts voice capture (`POST /v1/voice/start`).
#[tauri::command]
fn voice_start(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    voice_mode: Option<String>,
    trigger_mode: Option<String>,
) -> Result<VoiceBridgeState, String> {
    let state = broker_bridge::voice_start(&fallback, voice_mode, trigger_mode)?;
    let _ = app.emit("symbiosis:voice-updated", &state);
    Ok(state)
}

/// Stops voice capture (`POST /v1/voice/stop`).
#[tauri::command]
fn voice_stop(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
) -> Result<VoiceBridgeState, String> {
    let state = broker_bridge::voice_stop(&fallback)?;
    let _ = app.emit("symbiosis:voice-updated", &state);
    Ok(state)
}

/// Updates the active voice engine (`local_whisper` | `gemini_live` | `openai_realtime`)
/// and listening trigger mode (`push_to_talk` | `hands_free_vad`).
#[tauri::command]
fn set_voice_mode(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    voice_mode: String,
    trigger_mode: Option<String>,
) -> Result<VoiceBridgeState, String> {
    let state = broker_bridge::set_voice_mode(&fallback, &voice_mode, trigger_mode)?;
    let _ = app.emit("symbiosis:voice-updated", &state);
    Ok(state)
}

/// Submits a spoken voice transcript (`POST /v1/voice/transcript`).
#[tauri::command]
fn submit_voice_transcript(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    transcript: String,
    target_app: Option<String>,
) -> Result<serde_json::Value, String> {
    let resp = broker_bridge::submit_voice_transcript(&fallback, &transcript, target_app)?;
    let _ = app.emit(
        "symbiosis:voice-transcript",
        serde_json::json!({ "transcript": transcript, "result": resp }),
    );
    Ok(resp)
}

/// Returns the active challenge currently armed in the `#approval` popup window, if any.
#[tauri::command]
fn get_active_approval(state: State<'_, ApprovalWindowState>) -> Option<ActiveApprovalPayload> {
    state.active_payload()
}

/// Opens the dedicated capture-excluded `#approval` window for a pending action challenge.
#[tauri::command]
fn open_approval_popup(
    app: tauri::AppHandle,
    state: State<'_, ApprovalWindowState>,
    payload: OpenApprovalRequest,
) -> Result<ActiveApprovalPayload, String> {
    approval_window::open_approval_popup_window(&app, &state, payload)
}

/// Opens a realistic Approval Popup (backed by live `POST /v1/approvals/test` when connected)
/// so the user can live-test the 350 ms dwell, HMAC signing, & F8 flow end-to-end.
#[tauri::command]
fn trigger_test_approval(
    app: tauri::AppHandle,
    state: State<'_, ApprovalWindowState>,
    category: Option<String>,
) -> Result<ActiveApprovalPayload, String> {
    let req = approval_window::build_live_or_fallback_test_approval_request(category);
    approval_window::open_approval_popup_window(&app, &state, req)
}

/// Resolves the active approval challenge through `symbiosis-approval`'s `ApprovalPillMachine`,
/// signs the `ApprovalAttestation`, forwards to `/v1/approvals/attest`, and closes the popup.
#[tauri::command]
fn resolve_approval_physical(
    app: tauri::AppHandle,
    state: State<'_, ApprovalWindowState>,
    challenge_id: String,
    approved: bool,
    dwell_ms: u64,
    via_f8: bool,
    scrolled_to_end: Option<bool>,
) -> Result<ResolveApprovalResult, String> {
    approval_window::resolve_physical_approval(
        &app,
        &state,
        challenge_id,
        approved,
        dwell_ms,
        via_f8,
        scrolled_to_end.unwrap_or(true),
    )
}

/// Collects live host diagnostics (OS/display/capture/A11y/SecretStore/Audio, hotkeys, tray, broker).
#[tauri::command]
fn get_doctor_diagnostics(app: tauri::AppHandle) -> DoctorDiagnostics {
    let hotkeys = app
        .try_state::<HotkeyState>()
        .and_then(|s| s.0.lock().ok().map(|g| g.clone()))
        .unwrap_or_else(HotkeyRegistrationStatus::default);
    let tray_ready = app
        .try_state::<AppLifecycleState>()
        .map(|s| s.tray_ready.load(Ordering::SeqCst))
        .unwrap_or(false);
    broker_bridge::collect_doctor_diagnostics(hotkeys, tray_ready)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .manage(AppLifecycleState::default())
        .manage(HotkeyState::default())
        .manage(ApprovalWindowState::default())
        .manage(LocalBridgeFallbackState::default());

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder.plugin(tauri_plugin_global_shortcut::Builder::new().build());

    builder
        .setup(|app| {
            // Gracefully tolerate headless / tray-less environments without crashing startup.
            let _ = tray::setup_tray(app);
            let _ = hotkeys::register_global_hotkeys(app);
            let _ = position_island_window_top_center(app.handle());
            let _ = approval_window::position_approval_window_centered(app.handle());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                tray::handle_window_close_requested(window, api);
            }
        })
        .invoke_handler(tauri::generate_handler![
            studio_metadata,
            discover_broker,
            get_bridge_status,
            broker_status,
            toggle_island,
            position_island_top_center,
            set_island_click_through,
            sync_theme,
            submit_command,
            emergency_stop,
            list_provider_accounts,
            select_provider_account,
            save_provider_secret,
            get_safety_settings,
            update_safety_settings,
            get_voice_status,
            voice_start,
            voice_stop,
            set_voice_mode,
            submit_voice_transcript,
            get_active_approval,
            open_approval_popup,
            trigger_test_approval,
            resolve_approval_physical,
            get_doctor_diagnostics
        ])
        .run(tauri::generate_context!())
        .expect("error while running Symbiosis Studio");
}
