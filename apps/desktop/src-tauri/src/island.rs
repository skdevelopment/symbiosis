//! True borderless auto-hiding Liquid-Drop Dynamic Island window management,
//! monitor-edge anchoring, cross-platform cursor edge-hover detection, and
//! Small/Large Studio window sizing.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, window::Color};

pub const ISLAND_WINDOW_WIDTH: f64 = 560.0;
pub const ISLAND_WINDOW_HEIGHT: f64 = 144.0;
pub const STUDIO_SMALL_SIZE: (f64, f64) = (410.0, 620.0);
pub const STUDIO_LARGE_SIZE: (f64, f64) = (1040.0, 720.0);
const EDGE_TRIGGER_PX: f64 = 8.0;
const EDGE_HORIZONTAL_MARGIN_PX: f64 = 64.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum IslandAnchor {
    #[default]
    TopCenter,
    TopLeft,
    TopRight,
    BottomCenter,
}

impl IslandAnchor {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "top-left" | "top_left" => Self::TopLeft,
            "top-right" | "top_right" => Self::TopRight,
            "bottom-center" | "bottom_center" => Self::BottomCenter,
            _ => Self::TopCenter,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TopCenter => "top-center",
            Self::TopLeft => "top-left",
            Self::TopRight => "top-right",
            Self::BottomCenter => "bottom-center",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IslandGeometry {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub monitor_x: f64,
    pub monitor_y: f64,
    pub monitor_width: f64,
    pub monitor_height: f64,
    pub scale_factor: f64,
}

impl Default for IslandGeometry {
    fn default() -> Self {
        Self {
            x: 680.0,
            y: 0.0,
            width: ISLAND_WINDOW_WIDTH,
            height: ISLAND_WINDOW_HEIGHT,
            monitor_x: 0.0,
            monitor_y: 0.0,
            monitor_width: 1920.0,
            monitor_height: 1080.0,
            scale_factor: 1.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IslandPreferencesPayload {
    pub anchor: IslandAnchor,
    pub auto_hide: bool,
    pub edge_hover: bool,
}

impl Default for IslandPreferencesPayload {
    fn default() -> Self {
        Self {
            anchor: IslandAnchor::TopCenter,
            auto_hide: true,
            edge_hover: true,
        }
    }
}

#[derive(Debug)]
pub struct IslandRuntimeState {
    pub prefs: Mutex<IslandPreferencesPayload>,
    pub geometry: Mutex<IslandGeometry>,
    pub visible: AtomicBool,
    pub hyprctl_unavailable: AtomicBool,
}

impl Default for IslandRuntimeState {
    fn default() -> Self {
        Self {
            prefs: Mutex::new(IslandPreferencesPayload::default()),
            geometry: Mutex::new(IslandGeometry::default()),
            visible: AtomicBool::new(false),
            hyprctl_unavailable: AtomicBool::new(false),
        }
    }
}

/// Pure anchor layout calculator placing the island flush against the monitor edge
/// (`0px` gap on the anchored edge) so the liquid-drop animation emerges out of the bezel.
pub fn compute_anchor_position(
    monitor_x: f64,
    monitor_y: f64,
    monitor_width: f64,
    monitor_height: f64,
    window_width: f64,
    window_height: f64,
    anchor: IslandAnchor,
) -> (f64, f64) {
    match anchor {
        IslandAnchor::TopCenter => (
            monitor_x + ((monitor_width - window_width) * 0.5).max(0.0),
            monitor_y,
        ),
        IslandAnchor::TopLeft => (monitor_x + 16.0, monitor_y),
        IslandAnchor::TopRight => (
            monitor_x + (monitor_width - window_width - 16.0).max(0.0),
            monitor_y,
        ),
        IslandAnchor::BottomCenter => (
            monitor_x + ((monitor_width - window_width) * 0.5).max(0.0),
            monitor_y + (monitor_height - window_height).max(0.0),
        ),
    }
}

/// Pure hit-test returning `true` when the cursor touches the screen edge hot zone
/// corresponding to the active island anchor.
pub fn is_cursor_in_edge_hot_zone(
    cursor_x: f64,
    cursor_y: f64,
    geom: IslandGeometry,
    anchor: IslandAnchor,
) -> bool {
    let min_x = (geom.x - EDGE_HORIZONTAL_MARGIN_PX).max(geom.monitor_x);
    let max_x =
        (geom.x + geom.width + EDGE_HORIZONTAL_MARGIN_PX).min(geom.monitor_x + geom.monitor_width);
    if cursor_x < min_x || cursor_x > max_x {
        return false;
    }

    match anchor {
        IslandAnchor::TopCenter | IslandAnchor::TopLeft | IslandAnchor::TopRight => {
            cursor_y >= geom.monitor_y && cursor_y <= geom.monitor_y + EDGE_TRIGGER_PX
        }
        IslandAnchor::BottomCenter => {
            let bottom_edge = geom.monitor_y + geom.monitor_height;
            cursor_y <= bottom_edge && cursor_y >= bottom_edge - EDGE_TRIGGER_PX
        }
    }
}

/// Pure hit-test returning `true` when the cursor is hovering inside the island window bounds.
pub fn is_cursor_in_island_zone(cursor_x: f64, cursor_y: f64, geom: IslandGeometry) -> bool {
    cursor_x >= geom.x
        && cursor_x <= geom.x + geom.width
        && cursor_y >= geom.y
        && cursor_y <= geom.y + geom.height
}

/// Parses `hyprctl cursorpos` stdout (e.g. `"642, 3\n"`).
pub fn parse_hyprctl_cursorpos(raw: &str) -> Option<(f64, f64)> {
    let trimmed = raw.trim();
    let (x_str, y_str) = trimmed.split_once(',')?;
    let x = x_str.trim().parse::<f64>().ok()?;
    let y = y_str.trim().parse::<f64>().ok()?;
    if x.is_finite() && y.is_finite() {
        Some((x, y))
    } else {
        None
    }
}

/// Pure guard deciding whether native click-through (`set_ignore_cursor_events`) is safe
/// to invoke on the Dynamic Island window.
///
/// On Linux GTK/Wayland (`tao` 0.35), calling `WindowRequest::CursorIgnoreEvents(true)` on
/// a hidden or unrealized `gtk::ApplicationWindow` unwraps `gtk_window.window()` (`None`)
/// inside a `GLib` FFI callback and aborts the process. Requiring tracked visibility, OS
/// window visibility, and a realized native surface (`GdkWindow`) prevents this crash.
#[allow(clippy::fn_params_excessive_bools)]
pub const fn can_set_island_ignore_cursor_events(
    state_visible: bool,
    window_visible: bool,
    native_surface_ready: bool,
) -> bool {
    state_visible && window_visible && native_surface_ready
}

/// Safely updates pointer click-through (`set_ignore_cursor_events`) on the Dynamic Island
/// window without ever invoking it while the window is hidden or unrealized on GTK/Wayland.
///
/// Returns `Ok(ignore)` when the update is dispatched for a visible island window, or
/// `Ok(false)` when skipped because the island window is currently hidden.
pub fn safe_set_island_ignore_cursor_events(app: &AppHandle, ignore: bool) -> Result<bool, String> {
    let window = app
        .get_webview_window("island")
        .ok_or_else(|| "Dynamic Island window ('island') is not configured".to_owned())?;

    let state_visible = app
        .try_state::<IslandRuntimeState>()
        .is_none_or(|state| state.visible.load(Ordering::SeqCst));
    let window_visible = window.is_visible().unwrap_or(false);
    if !can_set_island_ignore_cursor_events(state_visible, window_visible, true) {
        return Ok(false);
    }

    let app_handle = app.clone();
    app.run_on_main_thread(move || {
        let state_still_visible = app_handle
            .try_state::<IslandRuntimeState>()
            .is_none_or(|state| state.visible.load(Ordering::SeqCst));
        let Some(island_window) = app_handle.get_webview_window("island") else {
            return;
        };
        let still_visible = island_window.is_visible().unwrap_or(false);

        #[cfg(target_os = "linux")]
        let native_surface_ready = {
            use gtk::prelude::WidgetExt;
            island_window
                .gtk_window()
                .is_ok_and(|gtk_win| gtk_win.is_realized() && gtk_win.window().is_some())
        };
        #[cfg(not(target_os = "linux"))]
        let native_surface_ready = true;

        if can_set_island_ignore_cursor_events(
            state_still_visible,
            still_visible,
            native_surface_ready,
        ) {
            let _ = island_window.set_ignore_cursor_events(ignore);
            let _ = app_handle.emit("symbiosis:island-click-through", ignore);
        }
    })
    .map_err(|err| err.to_string())?;

    Ok(ignore)
}

/// Enforces true borderless, chromeless, fully transparent `WebView` styling on the
/// `island` and `approval` windows (critical on Linux `WebKitGTK` so no gray/white box paints).
pub fn configure_transparent_overlay_windows(app: &AppHandle) {
    for label in ["island", "approval"] {
        if let Some(window) = app.get_webview_window(label) {
            let _ = window.set_background_color(Some(Color(0, 0, 0, 0)));
            let _ = window.set_decorations(false);
            let _ = window.set_shadow(false);
            let _ = window.set_always_on_top(true);
            let _ = window.set_skip_taskbar(true);
        }
    }
}

/// Positions the Floating Dynamic Island window flush against the requested monitor edge.
pub fn position_island_window_for_anchor(
    app: &AppHandle,
    anchor: IslandAnchor,
) -> Result<serde_json::Value, String> {
    let window = app
        .get_webview_window("island")
        .ok_or_else(|| "Dynamic Island window ('island') is not configured".to_owned())?;
    let _ = window.set_background_color(Some(Color(0, 0, 0, 0)));
    let _ = window.set_decorations(false);
    let _ = window.set_shadow(false);

    let monitor = window
        .current_monitor()
        .map_err(|err| err.to_string())?
        .or_else(|| app.primary_monitor().ok().flatten())
        .ok_or_else(|| "unable to resolve active display monitor".to_owned())?;

    let scale = monitor.scale_factor().max(0.5);
    let monitor_pos = monitor.position().to_logical::<f64>(scale);
    let monitor_size = monitor.size().to_logical::<f64>(scale);
    let window_size = window.outer_size().map_or(
        LogicalSize::new(ISLAND_WINDOW_WIDTH, ISLAND_WINDOW_HEIGHT),
        |s| s.to_logical::<f64>(scale),
    );

    let (x, y) = compute_anchor_position(
        monitor_pos.x,
        monitor_pos.y,
        monitor_size.width,
        monitor_size.height,
        window_size.width,
        window_size.height,
        anchor,
    );

    window
        .set_position(LogicalPosition::new(x, y))
        .map_err(|err| err.to_string())?;

    let geom = IslandGeometry {
        x,
        y,
        width: window_size.width,
        height: window_size.height,
        monitor_x: monitor_pos.x,
        monitor_y: monitor_pos.y,
        monitor_width: monitor_size.width,
        monitor_height: monitor_size.height,
        scale_factor: scale,
    };

    if let Some(state) = app.try_state::<IslandRuntimeState>()
        && let Ok(mut guard) = state.geometry.lock()
    {
        *guard = geom;
    }

    Ok(serde_json::json!({
        "anchor": anchor.as_str(),
        "x": x,
        "y": y,
        "scale_factor": scale,
        "monitor_width": monitor_size.width,
        "monitor_height": monitor_size.height
    }))
}

/// Resizes the main `studio` window smoothly between Small Mode (`410×620`) and
/// Large Mode (`1040×720`), clamped to the active monitor bounds.
pub fn resize_studio_window_mode(app: &AppHandle, mode: &str) -> Result<serde_json::Value, String> {
    let window = app
        .get_webview_window("studio")
        .ok_or_else(|| "Studio window ('studio') is not configured".to_owned())?;

    let is_large = mode.eq_ignore_ascii_case("large");
    let (target_w, target_h) = if is_large {
        STUDIO_LARGE_SIZE
    } else {
        STUDIO_SMALL_SIZE
    };

    let (clamped_w, clamped_h) =
        if let Ok(Some(monitor)) = window.current_monitor().or_else(|_| app.primary_monitor()) {
            let scale = monitor.scale_factor().max(0.5);
            let mon_size = monitor.size().to_logical::<f64>(scale);
            (
                target_w.min((mon_size.width - 48.0).max(360.0)),
                target_h.min((mon_size.height - 64.0).max(520.0)),
            )
        } else {
            (target_w, target_h)
        };

    window
        .set_size(LogicalSize::new(clamped_w, clamped_h))
        .map_err(|err| err.to_string())?;

    Ok(serde_json::json!({
        "mode": if is_large { "large" } else { "small" },
        "width": clamped_w,
        "height": clamped_h
    }))
}

#[cfg(target_os = "linux")]
fn query_hyprctl_cursorpos(state: &IslandRuntimeState) -> Option<(f64, f64)> {
    if state.hyprctl_unavailable.load(Ordering::Relaxed) {
        return None;
    }
    if std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_none() {
        state.hyprctl_unavailable.store(true, Ordering::Relaxed);
        return None;
    }
    match std::process::Command::new("hyprctl")
        .arg("cursorpos")
        .output()
    {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_hyprctl_cursorpos(&text)
        }
        _ => {
            state.hyprctl_unavailable.store(true, Ordering::Relaxed);
            None
        }
    }
}

fn sample_logical_cursor_position(app: &AppHandle, scale: f64) -> Option<(f64, f64)> {
    if let Ok(phys) = app.cursor_position() {
        let logical = phys.to_logical::<f64>(scale.max(0.5));
        return Some((logical.x, logical.y));
    }

    #[cfg(target_os = "linux")]
    {
        let state = app.try_state::<IslandRuntimeState>()?;
        query_hyprctl_cursorpos(&state)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = scale;
        None
    }
}

/// Spawns a lightweight background edge-hover monitor that detects when the mouse reaches
/// the anchored screen edge and emits edge-triggered `symbiosis:island-edge-hover` events.
pub fn spawn_edge_hover_monitor(app: AppHandle) {
    let _ = std::thread::Builder::new()
        .name("symbiosis-island-edge-hover".to_owned())
        .spawn(move || {
            let mut last_in_edge = false;
            let mut last_in_island = false;

            loop {
                let (is_visible, prefs, geom) = {
                    let Some(state) = app.try_state::<IslandRuntimeState>() else {
                        std::thread::sleep(Duration::from_millis(500));
                        continue;
                    };
                    let visible = state.visible.load(Ordering::Relaxed);
                    let prefs = state.prefs.lock().map(|g| g.clone()).unwrap_or_default();
                    let geom = state.geometry.lock().map(|g| *g).unwrap_or_default();
                    (visible, prefs, geom)
                };

                if !is_visible || !prefs.edge_hover {
                    last_in_edge = false;
                    last_in_island = false;
                    std::thread::sleep(Duration::from_millis(450));
                    continue;
                }

                if let Some((cx, cy)) = sample_logical_cursor_position(&app, geom.scale_factor) {
                    let in_edge = is_cursor_in_edge_hot_zone(cx, cy, geom, prefs.anchor);
                    let in_island = is_cursor_in_island_zone(cx, cy, geom);

                    if in_edge != last_in_edge || in_island != last_in_island {
                        last_in_edge = in_edge;
                        last_in_island = in_island;

                        if in_edge {
                            let _ = safe_set_island_ignore_cursor_events(&app, false);
                        }

                        let _ = app.emit(
                            "symbiosis:island-edge-hover",
                            serde_json::json!({
                                "in_edge_zone": in_edge,
                                "in_island_zone": in_island,
                                "anchor": prefs.anchor.as_str(),
                            }),
                        );
                    }
                }

                std::thread::sleep(Duration::from_millis(160));
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_positions_flush_against_selected_monitor_edge() {
        let (x, y) = compute_anchor_position(
            0.0,
            0.0,
            1920.0,
            1080.0,
            560.0,
            144.0,
            IslandAnchor::TopCenter,
        );
        assert!((x - 680.0).abs() < 0.01);
        assert!((y - 0.0).abs() < 0.01);

        let (lx, ly) = compute_anchor_position(
            0.0,
            0.0,
            1920.0,
            1080.0,
            560.0,
            144.0,
            IslandAnchor::TopLeft,
        );
        assert!((lx - 16.0).abs() < 0.01);
        assert!((ly - 0.0).abs() < 0.01);

        let (rx, ry) = compute_anchor_position(
            0.0,
            0.0,
            1920.0,
            1080.0,
            560.0,
            144.0,
            IslandAnchor::TopRight,
        );
        assert!((rx - 1344.0).abs() < 0.01);
        assert!((ry - 0.0).abs() < 0.01);

        let (bx, by) = compute_anchor_position(
            0.0,
            0.0,
            1920.0,
            1080.0,
            560.0,
            144.0,
            IslandAnchor::BottomCenter,
        );
        assert!((bx - 680.0).abs() < 0.01);
        assert!((by - 936.0).abs() < 0.01);
    }

    #[test]
    fn edge_hot_zone_triggers_only_near_anchored_edge_span() {
        let geom = IslandGeometry::default();
        assert!(is_cursor_in_edge_hot_zone(
            960.0,
            2.0,
            geom,
            IslandAnchor::TopCenter
        ));
        assert!(!is_cursor_in_edge_hot_zone(
            960.0,
            42.0,
            geom,
            IslandAnchor::TopCenter
        ));
        assert!(!is_cursor_in_edge_hot_zone(
            100.0,
            2.0,
            geom,
            IslandAnchor::TopCenter
        ));

        let bottom_geom = IslandGeometry {
            x: 680.0,
            y: 936.0,
            ..IslandGeometry::default()
        };
        assert!(is_cursor_in_edge_hot_zone(
            960.0,
            1078.0,
            bottom_geom,
            IslandAnchor::BottomCenter
        ));
        assert!(!is_cursor_in_edge_hot_zone(
            960.0,
            2.0,
            bottom_geom,
            IslandAnchor::BottomCenter
        ));
    }

    #[test]
    fn parses_hyprctl_cursorpos_output_safely() {
        assert_eq!(parse_hyprctl_cursorpos("642, 3\n"), Some((642.0, 3.0)));
        assert_eq!(
            parse_hyprctl_cursorpos(" 1919 , 1079 "),
            Some((1919.0, 1079.0))
        );
        assert_eq!(parse_hyprctl_cursorpos("invalid"), None);
    }

    #[test]
    fn guards_ignore_cursor_events_against_hidden_or_unrealized_gtk_windows() {
        // Must refuse click-through updates whenever hidden or GTK surface is unrealized
        // (prevents tao 0.35 Linux event_loop panic on `window.window().unwrap()`).
        assert!(!can_set_island_ignore_cursor_events(false, false, false));
        assert!(!can_set_island_ignore_cursor_events(false, true, true));
        assert!(!can_set_island_ignore_cursor_events(true, false, true));
        assert!(!can_set_island_ignore_cursor_events(true, true, false));
        assert!(can_set_island_ignore_cursor_events(true, true, true));
    }
}
