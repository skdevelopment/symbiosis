//! Tauri v2 Studio and Floating Dynamic Island shell for Symbiosis.
//!
//! Security boundary: this low-trust UI process communicates with `symbiosis-broker`
//! exclusively over the authenticated `127.0.0.1` loopback API discovered via the local
//! `0600` `bridge.json` file. It NEVER reads `approval_key_hex`, NEVER forges broker
//! `ReviewApproval` tokens, NEVER fabricates client-side `ToctouSnapshot`s, and NEVER
//! invokes raw OS input drivers.

pub mod approval_window;
pub mod broker_bridge;
pub mod hotkeys;
pub mod island;
pub mod tray;

use std::sync::atomic::Ordering;

use tauri::{Emitter, Manager, State, WindowEvent};

use crate::approval_window::{
    ActiveApprovalPayload, ApprovalWindowState, OpenApprovalRequest, ResolveApprovalResult,
};
use crate::broker_bridge::{
    BridgeStatusReport, BrokerConnectionInfo, DoctorDiagnostics, LocalBridgeFallbackState,
    MicTestResponse, ProviderAccountsReport, SafetySettings, SafetySettingsPatch,
    SaveSecretResponse, VoiceBridgeState, VoiceDevicesResponse,
};
use crate::hotkeys::HotkeyState;
use crate::island::{IslandAnchor, IslandPreferencesPayload, IslandRuntimeState};
use crate::tray::AppLifecycleState;

async fn run_blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|err| format!("background task failed: {err}"))
}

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
/// Only accepts strict loopback `127.0.0.1` / `localhost` (normalized to `127.0.0.1`).
#[tauri::command]
async fn discover_broker() -> Option<BrokerConnectionInfo> {
    run_blocking(broker_bridge::discover_broker_info)
        .await
        .ok()
        .flatten()
}

/// Polls liveness and status from the local loopback `symbiosis-broker` (`GET /v1/status`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn get_bridge_status(app: tauri::AppHandle) -> BridgeStatusReport {
    let report = run_blocking(broker_bridge::poll_bridge_status)
        .await
        .unwrap_or_else(|err| BridgeStatusReport {
            connected: false,
            alive: false,
            mode: "broker_unreachable".to_owned(),
            port: None,
            pid: None,
            bridge_path: None,
            status: None,
            error: Some(err),
        });
    if report.connected
        && let Some(state) = app.try_state::<AppLifecycleState>()
        && let Ok(mut guard) = state.active_mode.lock()
    {
        (*guard).clone_from(&report.mode);
    }
    report
}

/// Backwards-compatible alias for [`get_bridge_status`].
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn broker_status(app: tauri::AppHandle) -> BridgeStatusReport {
    get_bridge_status(app).await
}

/// Shows, hides, or toggles the frameless transparent always-on-top Dynamic Island window.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn toggle_island(app: tauri::AppHandle, visible: Option<bool>) -> Result<bool, String> {
    tray::toggle_island_window(&app, visible)
}

/// Snaps the Floating Dynamic Island window flush to the top-center of the active display.
pub fn position_island_window_top_center(
    app: &tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let anchor = app
        .try_state::<IslandRuntimeState>()
        .and_then(|s| s.prefs.lock().ok().map(|p| p.anchor))
        .unwrap_or(IslandAnchor::TopCenter);
    island::position_island_window_for_anchor(app, anchor)
}

/// Positions the Floating Dynamic Island window at the active (or top-center) anchor.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn position_island_top_center(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    position_island_window_top_center(&app)
}

/// Positions the Floating Dynamic Island window flush against the requested monitor edge.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn position_island_anchor(
    app: tauri::AppHandle,
    anchor: String,
) -> Result<serde_json::Value, String> {
    let parsed = IslandAnchor::parse(&anchor);
    if let Some(state) = app.try_state::<IslandRuntimeState>()
        && let Ok(mut guard) = state.prefs.lock()
    {
        guard.anchor = parsed;
    }
    let res = island::position_island_window_for_anchor(&app, parsed)?;
    let _ = app.emit("symbiosis:island-anchor-updated", parsed.as_str());
    Ok(res)
}

/// Updates Dynamic Island anchor, auto-hide, and edge-hover preferences across Studio & Island.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn set_island_preferences(
    app: tauri::AppHandle,
    anchor: String,
    auto_hide: bool,
    edge_hover: bool,
) -> IslandPreferencesPayload {
    let parsed = IslandAnchor::parse(&anchor);
    let next = IslandPreferencesPayload {
        anchor: parsed,
        auto_hide,
        edge_hover,
    };
    if let Some(state) = app.try_state::<IslandRuntimeState>()
        && let Ok(mut guard) = state.prefs.lock()
    {
        *guard = next.clone();
    }
    let _ = island::position_island_window_for_anchor(&app, parsed);
    let _ = app.emit("symbiosis:island-preferences-updated", &next);
    next
}

/// Resizes the main Studio window between Small Mode (`410×620`) and Large Mode (`1040×720`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn set_studio_window_mode(
    app: tauri::AppHandle,
    mode: String,
) -> Result<serde_json::Value, String> {
    island::resize_studio_window_mode(&app, &mode)
}

/// Shows, unminimizes, and focuses the main Studio window (called from the Dynamic Island).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn show_studio_window(app: tauri::AppHandle) -> bool {
    tray::show_studio_window(&app);
    true
}

/// Broadcasts rich UI appearance preferences (theme preset, font, style, glass level,
/// island settings, speak replies) live between Studio and Dynamic Island windows.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn sync_appearance(app: tauri::AppHandle, appearance: serde_json::Value) -> bool {
    let _ = app.emit("symbiosis:appearance-updated", &appearance);
    true
}

/// Toggles pointer click-through (`set_ignore_cursor_events`) on the Dynamic Island window.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn set_island_click_through(app: tauri::AppHandle, ignore: bool) -> Result<bool, String> {
    island::safe_set_island_ignore_cursor_events(&app, ignore)
}

/// Synchronizes the active Liquid Glass `ThemeSpec` across both Studio and Island windows
/// and persists it to the local loopback broker (`PUT /v1/theme`) off the GUI thread.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn sync_theme(
    app: tauri::AppHandle,
    theme: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let _ = app.emit("symbiosis:theme-updated", &theme);
    run_blocking(move || broker_bridge::put_broker_theme(&theme)).await?
}

/// Submits a typed or voice command through `POST /v1/session/command` on the loopback broker.
#[tauri::command]
async fn submit_command(
    text: String,
    target_app: Option<String>,
    surface: Option<String>,
) -> Result<serde_json::Value, String> {
    run_blocking(move || {
        broker_bridge::submit_broker_command(&text, target_app.as_deref(), surface.as_deref())
    })
    .await?
}

/// Triggers an immediate emergency stop across both Studio/Island windows and `POST /v1/session/stop`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn emergency_stop(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let _ = app.emit("symbiosis:emergency-stop", true);
    run_blocking(broker_bridge::trigger_broker_emergency_stop).await
}

/// Lists detected provider accounts (`GET /v1/accounts` with direct host binary fallback).
#[tauri::command]
async fn list_provider_accounts(
    fallback: State<'_, LocalBridgeFallbackState>,
) -> Result<ProviderAccountsReport, String> {
    let state = fallback.inner().clone();
    run_blocking(move || broker_bridge::list_provider_accounts(&state)).await
}

/// Activates an existing provider account or local model (`PUT /v1/accounts/select`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn select_provider_account(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    account_id: String,
    tos_opt_in: Option<bool>,
    model: Option<String>,
    base_url: Option<String>,
) -> Result<ProviderAccountsReport, String> {
    let state = fallback.inner().clone();
    let report = run_blocking(move || {
        broker_bridge::select_provider_account(&state, &account_id, tos_opt_in, model, base_url)
    })
    .await??;
    let _ = app.emit("symbiosis:account-changed", &report);
    Ok(report)
}

/// Saves a write-only provider API key (`POST /v1/secrets`) and reports real storage tier.
#[tauri::command]
async fn save_provider_secret(
    fallback: State<'_, LocalBridgeFallbackState>,
    provider: String,
    secret: String,
) -> Result<SaveSecretResponse, String> {
    let state = fallback.inner().clone();
    run_blocking(move || broker_bridge::save_provider_secret(&state, &provider, &secret)).await?
}

/// Returns current safety & approval settings (`GET /v1/safety`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn get_safety_settings(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
) -> Result<SafetySettings, String> {
    let state = fallback.inner().clone();
    let safety = run_blocking(move || broker_bridge::get_safety_settings(&state)).await?;
    if let Some(lifecycle) = app.try_state::<AppLifecycleState>()
        && let Ok(mut guard) = lifecycle.active_mode.lock()
    {
        (*guard).clone_from(&safety.mode);
    }
    Ok(safety)
}

/// Updates editable safety settings (`PUT /v1/safety`) while locking Delete/Pay/Shell/Credentials.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn update_safety_settings(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    patch: SafetySettingsPatch,
) -> Result<SafetySettings, String> {
    let state = fallback.inner().clone();
    let updated =
        run_blocking(move || broker_bridge::update_safety_settings(&state, patch)).await??;
    if let Some(lifecycle) = app.try_state::<AppLifecycleState>()
        && let Ok(mut guard) = lifecycle.active_mode.lock()
    {
        (*guard).clone_from(&updated.mode);
    }
    let _ = app.emit("symbiosis:safety-updated", &updated);
    let _ = app.emit("symbiosis:mode-changed", &updated.mode);
    Ok(updated)
}

/// Returns live voice & microphone readiness (`GET /v1/voice/status`).
#[tauri::command]
async fn get_voice_status(
    fallback: State<'_, LocalBridgeFallbackState>,
) -> Result<VoiceBridgeState, String> {
    let state = fallback.inner().clone();
    run_blocking(move || broker_bridge::get_voice_status(&state)).await
}

/// Lists native host audio input devices (`GET /v1/voice/devices`).
#[tauri::command]
async fn list_voice_devices() -> Result<VoiceDevicesResponse, String> {
    run_blocking(broker_bridge::list_voice_devices).await?
}

/// Runs a bounded native Rust microphone test (`POST /v1/voice/test-mic`), completely
/// eliminating `WebKitGTK` / `WebView` `getUserMedia` permission errors.
#[tauri::command]
async fn test_microphone(
    device: Option<String>,
    duration_ms: Option<u64>,
) -> Result<MicTestResponse, String> {
    run_blocking(move || broker_bridge::test_microphone(device.as_deref(), duration_ms)).await?
}

/// Starts voice capture (`POST /v1/voice/start`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn voice_start(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    voice_mode: Option<String>,
    trigger_mode: Option<String>,
) -> Result<VoiceBridgeState, String> {
    let state = fallback.inner().clone();
    let voice = run_blocking(move || broker_bridge::voice_start(&state, voice_mode, trigger_mode))
        .await??;
    let _ = app.emit("symbiosis:voice-updated", &voice);
    Ok(voice)
}

/// Stops voice capture (`POST /v1/voice/stop`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn voice_stop(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
) -> Result<VoiceBridgeState, String> {
    let state = fallback.inner().clone();
    let voice = run_blocking(move || broker_bridge::voice_stop(&state)).await??;
    let _ = app.emit("symbiosis:voice-updated", &voice);
    Ok(voice)
}

/// Updates the active voice engine (`local_whisper` | `gemini_live` | `openai_realtime`)
/// and listening trigger mode (`push_to_talk` | `hands_free_vad`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn set_voice_mode(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    voice_mode: String,
    trigger_mode: Option<String>,
    talkback_enabled: Option<bool>,
) -> Result<VoiceBridgeState, String> {
    let state = fallback.inner().clone();
    let voice = run_blocking(move || {
        broker_bridge::set_voice_mode(&state, &voice_mode, trigger_mode, talkback_enabled)
    })
    .await??;
    let _ = app.emit("symbiosis:voice-updated", &voice);
    Ok(voice)
}

/// Submits a spoken voice transcript (`POST /v1/voice/transcript`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn submit_voice_transcript(
    app: tauri::AppHandle,
    fallback: State<'_, LocalBridgeFallbackState>,
    transcript: String,
    target_app: Option<String>,
) -> Result<serde_json::Value, String> {
    let state = fallback.inner().clone();
    let transcript_copy = transcript.clone();
    let resp = run_blocking(move || {
        broker_bridge::submit_voice_transcript(&state, &transcript_copy, target_app.as_deref())
    })
    .await??;
    let _ = app.emit(
        "symbiosis:voice-transcript",
        serde_json::json!({ "transcript": transcript, "result": resp }),
    );
    Ok(resp)
}

/// Returns the active challenge currently armed in the `#approval` popup window, if any.
/// Strictly restricted to the `"approval"` window.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn get_active_approval(
    window: tauri::WebviewWindow,
    state: State<'_, ApprovalWindowState>,
) -> Result<Option<ActiveApprovalPayload>, String> {
    approval_window::verify_approval_window_label(window.label())?;
    Ok(state.active_payload())
}

/// Opens the dedicated `#approval` window for a pending action preview or local simulation.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn open_approval_popup(
    app: tauri::AppHandle,
    state: State<'_, ApprovalWindowState>,
    payload: OpenApprovalRequest,
) -> Result<ActiveApprovalPayload, String> {
    approval_window::open_approval_popup_window(&app, &state, payload)
}

/// Opens a realistic local simulation Approval Popup so the user can test the 350 ms dwell,
/// scroll-to-bottom lock, Enter/Space blocking, and F8 UX safely without touching the live broker.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn trigger_test_approval(
    app: tauri::AppHandle,
    state: State<'_, ApprovalWindowState>,
    category: Option<String>,
) -> Result<ActiveApprovalPayload, String> {
    let req = approval_window::build_test_approval_request(category.as_deref());
    approval_window::open_approval_popup_window(&app, &state, req)
}

/// Resolves the active approval challenge strictly from the `"approval"` window.
#[tauri::command]
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
fn resolve_approval_physical(
    window: tauri::WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, ApprovalWindowState>,
    challenge_id: String,
    approved: bool,
    dwell_ms: u64,
    via_f8: bool,
    scrolled_to_end: Option<bool>,
) -> Result<ResolveApprovalResult, String> {
    approval_window::resolve_physical_approval(
        window.label(),
        &app,
        &state,
        challenge_id,
        approved,
        dwell_ms,
        via_f8,
        scrolled_to_end.unwrap_or(true),
    )
}

#[tauri::command]
async fn get_grounder_status() -> Result<serde_json::Value, String> {
    run_blocking(broker_bridge::get_grounder_status).await?
}

#[tauri::command]
async fn update_grounder_config(patch: serde_json::Value) -> Result<serde_json::Value, String> {
    run_blocking(move || broker_bridge::update_grounder_config(&patch)).await?
}

#[tauri::command]
async fn test_grounder(target: Option<String>) -> Result<serde_json::Value, String> {
    run_blocking(move || broker_bridge::test_grounder(target.as_deref())).await?
}

/// Collects live host diagnostics off the GUI thread (OS/display/capture/A11y/SecretStore/Audio,
/// hotkeys, tray, broker, and optional `symbiosis-approval --check-self`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
async fn get_doctor_diagnostics(app: tauri::AppHandle) -> Result<DoctorDiagnostics, String> {
    let hotkeys = app
        .try_state::<HotkeyState>()
        .and_then(|s| s.0.lock().ok().map(|g| g.clone()))
        .unwrap_or_default();
    let tray_ready = app
        .try_state::<AppLifecycleState>()
        .is_some_and(|s| s.tray_ready.load(Ordering::SeqCst));
    run_blocking(move || broker_bridge::collect_doctor_diagnostics(hotkeys, tray_ready)).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .manage(AppLifecycleState::default())
        .manage(HotkeyState::default())
        .manage(ApprovalWindowState::default())
        .manage(IslandRuntimeState::default())
        .manage(LocalBridgeFallbackState::default());

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = if hotkeys::should_register_global_shortcut_plugin(hotkeys::is_wayland_session())
    {
        builder.plugin(tauri_plugin_global_shortcut::Builder::new().build())
    } else {
        builder
    };

    builder
        .setup(|app| {
            // Gracefully tolerate headless / tray-less environments without crashing startup.
            let _ = tray::setup_tray(app);
            let _ = hotkeys::register_global_hotkeys(app);
            island::configure_transparent_overlay_windows(app.handle());
            let _ = position_island_window_top_center(app.handle());
            let _ = approval_window::position_approval_window_centered(app.handle());
            island::spawn_edge_hover_monitor(app.handle().clone());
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
            position_island_anchor,
            set_island_preferences,
            set_studio_window_mode,
            show_studio_window,
            sync_appearance,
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
            list_voice_devices,
            test_microphone,
            voice_start,
            voice_stop,
            set_voice_mode,
            submit_voice_transcript,
            get_active_approval,
            open_approval_popup,
            trigger_test_approval,
            resolve_approval_physical,
            get_grounder_status,
            update_grounder_config,
            test_grounder,
            get_doctor_diagnostics
        ])
        .run(tauri::generate_context!())
        .expect("error while running Symbiosis Studio");
}
