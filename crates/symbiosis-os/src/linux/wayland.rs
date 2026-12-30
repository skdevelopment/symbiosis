//! First-class Linux Wayland capture, input, and preemption driver.
//!
//! - **Capture:**
//!   - Native `wlr-screencopy` (`zwlr_screencopy_manager_v1` + `wl_shm`) honoring exact
//!     `wl_shm::Format` (`Xrgb8888`, `Argb8888`, `Xbgr8888`, `Abgr8888`, `Xrgb2101010`) and
//!     `Flags::YInvert`, `wl_output::Mode::Current`, and multi-monitor `zxdg_output_manager_v1`
//!     + Hyprland/Sway IPC bounds.
//!   - `grim -t ppm -` fallback for wlroots compositors when screencopy SHM capture is unavailable.
//!   - Real Hyprland/Sway active-window metadata, self-PID & password-manager vault exclusion,
//!     global-offset AT-SPI2 `+4 px` password blackout, 64x40 box-averaged `LumaGrid`, and
//!     masked JPEG encoding for planners.
//!   - Explicit `OsError::Unsupported` on non-wlroots GNOME/KDE `ScreenCast` until `PipeWire` frame
//!     reading is wired (never fabricates all-zero `LumaGrid` frames).
//! - **Input (Foreground Primary!):**
//!   - Persistent background Wayland input worker holding persistent `zwlr_virtual_pointer_v1`
//!     and `zwp_virtual_keyboard_v1` (zero Tokio worker blocking), complete US QWERTY XKB keymap
//!     via `memfd_create`, multi-monitor logical extent mapping, RAII modifier release, and
//!     same-device emergency key/button release.
//!   - `xdg-desktop-portal` `RemoteDesktop` fallback with race-free pre-subscribed `Response`
//!     signals, separate restore tokens, cached `zbus::Connection`, full modifier chords, and
//!     `HeldInputLedger` tracking.
//! - **Preemption (`<5 ms`):**
//!   - Live physical input monitor reading `/dev/input/event*` (excluding virtual/uinput devices)
//!     plus Hyprland IPC cursor fallback, driving `MotionRing`, `DoubleEscapeDetector`, and
//!     `PriorityReleaseChannel::trigger_release()`.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use symbiosis_protocol::{Action, ActionKind, ControlNode, FrameSignature, Point, Rect};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use wayland_client::protocol::{wl_buffer, wl_output, wl_registry, wl_seat, wl_shm, wl_shm_pool};
use wayland_client::{Connection as WlConnection, Dispatch, QueueHandle, WEnum};
use wayland_protocols::xdg::xdg_output::zv1::client::{zxdg_output_manager_v1, zxdg_output_v1};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{
    zwp_virtual_keyboard_manager_v1, zwp_virtual_keyboard_v1,
};
use wayland_protocols_wlr::screencopy::v1::client::{
    zwlr_screencopy_frame_v1, zwlr_screencopy_manager_v1,
};
use wayland_protocols_wlr::virtual_pointer::v1::client::{
    zwlr_virtual_pointer_manager_v1, zwlr_virtual_pointer_v1,
};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

use crate::app_launch::levenshtein_distance;
use crate::drivers::linux::wayland::capabilities as wayland_capabilities;
use crate::imaging::{
    LumaGrid, blackout_bgra_rects, blackout_rgb_rects, encode_bgra_region_to_jpeg_scaled,
    encode_bgra_to_jpeg_scaled, encode_rgb_region_to_jpeg_scaled, encode_rgb_to_jpeg_scaled,
    is_excluded_vault_window, should_exclude_window,
};
use crate::input_common::{
    DynamicXkbKeymapBuilder, HeldInputLedger, KeyModifier, LogicalKey, OwnedHeldInput,
    PreemptionGate, PriorityReleaseChannel, logical_key_to_x11_keysym, parse_key_chord,
    parse_scroll_payload, unicode_to_x11_keysym, us_qwerty_evdev_for_char,
};
use crate::linux::atspi::AtSpiDriver;
use crate::linux::{LinuxSessionInfo, WaylandCompositor};
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, DesktopEnvironmentInfo, InputDriver,
    MonitorSummary, OsCapabilities, OsError, PreemptionMonitor, PreemptionSignal,
    VisibleWindowBounds, WindowAction, WindowManagementOutcome, WindowManagementRequest,
    is_symbiosis_own_window, password_blackout_rects,
};

const PORTAL_BUS: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const PORTAL_SCREENCAST_IFACE: &str = "org.freedesktop.portal.ScreenCast";
const PORTAL_REMOTE_DESKTOP_IFACE: &str = "org.freedesktop.portal.RemoteDesktop";
const PORTAL_REQUEST_IFACE: &str = "org.freedesktop.portal.Request";

/// Linux input-event-codes button constants.
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const BTN_MIDDLE: u32 = 0x112;

/// Linux evdev constants for live hardware preemption monitoring.
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const KEY_ESC: u16 = 1;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const BUS_VIRTUAL: u16 = 0x06;

/// Persistent storage for `xdg-desktop-portal` `restore_token` (0600 permissions).
#[derive(Debug, Clone)]
pub struct PortalRestoreTokenStore {
    path: PathBuf,
}

impl Default for PortalRestoreTokenStore {
    fn default() -> Self {
        Self::default_with_filename("portal-restore-token")
    }
}

impl PortalRestoreTokenStore {
    fn default_with_filename(name: &str) -> Self {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .unwrap_or_else(std::env::temp_dir);
        Self::new(base.join("symbiosis").join(name))
    }

    pub fn default_screencast() -> Self {
        Self::default_with_filename("portal-screencast-restore-token")
    }

    pub fn default_remote_desktop() -> Self {
        Self::default_with_filename("portal-remote-desktop-restore-token")
    }

    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load(&self) -> Option<String> {
        fs::read_to_string(&self.path)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    pub fn save(&self, token: &str) -> Result<(), OsError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                OsError::Driver(format!(
                    "failed to create portal token dir '{}': {e}",
                    parent.display()
                ))
            })?;
        }
        let tmp = self
            .path
            .with_extension(format!("{}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| OsError::Driver(format!("failed to create portal token file: {e}")))?;
        file.write_all(token.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| OsError::Driver(format!("failed to write portal token: {e}")))?;
        fs::rename(&tmp, &self.path)
            .map_err(|e| OsError::Driver(format!("failed to rename portal token: {e}")))?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Active `xdg-desktop-portal` `ScreenCast` / `RemoteDesktop` session handles.
#[derive(Debug, Clone)]
pub struct PortalSessionHandles {
    pub screencast_session: Option<OwnedObjectPath>,
    pub screencast_node_id: Option<u32>,
    pub remote_desktop_session: Option<OwnedObjectPath>,
    pub remote_desktop_stream_node: Option<u32>,
}

/// Async `zbus` client for `xdg-desktop-portal` `ScreenCast` + `RemoteDesktop`
/// with cached D-Bus connection, pre-subscribed `Response` signals, and separate restore tokens.
#[derive(Debug)]
pub struct XdgPortalClient {
    screencast_tokens: PortalRestoreTokenStore,
    remote_desktop_tokens: PortalRestoreTokenStore,
    conn_cache: AsyncMutex<Option<zbus::Connection>>,
    state: AsyncMutex<PortalSessionHandles>,
}

impl XdgPortalClient {
    pub fn new(token_store: PortalRestoreTokenStore) -> Self {
        let rd_path = token_store
            .path()
            .with_file_name("portal-remote-desktop-restore-token");
        Self {
            screencast_tokens: token_store,
            remote_desktop_tokens: PortalRestoreTokenStore::new(rd_path),
            conn_cache: AsyncMutex::new(None),
            state: AsyncMutex::new(PortalSessionHandles {
                screencast_session: None,
                screencast_node_id: None,
                remote_desktop_session: None,
                remote_desktop_stream_node: None,
            }),
        }
    }

    pub fn with_separate_stores(
        screencast_tokens: PortalRestoreTokenStore,
        remote_desktop_tokens: PortalRestoreTokenStore,
    ) -> Self {
        Self {
            screencast_tokens,
            remote_desktop_tokens,
            conn_cache: AsyncMutex::new(None),
            state: AsyncMutex::new(PortalSessionHandles {
                screencast_session: None,
                screencast_node_id: None,
                remote_desktop_session: None,
                remote_desktop_stream_node: None,
            }),
        }
    }

    fn fresh_token(prefix: &str) -> String {
        format!("{prefix}_{}", Uuid::new_v4().simple())
    }

    async fn session_connection(&self) -> Result<zbus::Connection, OsError> {
        let mut guard = self.conn_cache.lock().await;
        if let Some(conn) = guard.as_ref() {
            return Ok(conn.clone());
        }
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| OsError::Driver(format!("D-Bus session bus error: {e}")))?;
        *guard = Some(conn.clone());
        Ok(conn)
    }

    /// Computes the deterministic xdg-desktop-portal Request object path for `handle_token`
    /// so callers can subscribe to `Response` BEFORE invoking the portal method (eliminating
    /// the fast-response signal race).
    fn predict_request_path(
        conn: &zbus::Connection,
        handle_token: &str,
    ) -> Result<OwnedObjectPath, OsError> {
        let unique = conn
            .unique_name()
            .ok_or_else(|| OsError::Driver("D-Bus connection missing unique_name".to_owned()))?;
        let sender_part = unique.as_str().trim_start_matches(':').replace('.', "_");
        let path_str =
            format!("/org/freedesktop/portal/desktop/request/{sender_part}/{handle_token}");
        OwnedObjectPath::try_from(path_str)
            .map_err(|e| OsError::Driver(format!("invalid predicted portal request path: {e}")))
    }

    async fn subscribe_portal_response(
        conn: &zbus::Connection,
        request_path: &OwnedObjectPath,
    ) -> Result<zbus::proxy::SignalStream<'static>, OsError> {
        let req_proxy = zbus::Proxy::new(
            conn,
            PORTAL_BUS,
            request_path.as_str(),
            PORTAL_REQUEST_IFACE,
        )
        .await
        .map_err(|e| OsError::Driver(format!("portal Request proxy error: {e}")))?;
        req_proxy
            .receive_signal("Response")
            .await
            .map_err(|e| OsError::Driver(format!("portal Response signal error: {e}")))
    }

    async fn wait_for_portal_response(
        mut stream: zbus::proxy::SignalStream<'static>,
    ) -> Result<(u32, HashMap<String, OwnedValue>), OsError> {
        let msg = tokio::time::timeout(Duration::from_secs(15), stream.next())
            .await
            .map_err(|_| {
                OsError::Driver("timed out waiting for xdg-desktop-portal response".to_owned())
            })?
            .ok_or_else(|| {
                OsError::Driver("xdg-desktop-portal Response stream closed".to_owned())
            })?;

        let (response_code, results): (u32, HashMap<String, OwnedValue>) = msg
            .body()
            .deserialize()
            .map_err(|e| OsError::Driver(format!("portal Response decode failed: {e}")))?;

        if response_code != 0 {
            return Err(OsError::PermissionDenied(format!(
                "xdg-desktop-portal request denied or cancelled (code={response_code})"
            )));
        }
        Ok((response_code, results))
    }

    /// Negotiates or reuses a `ScreenCast` portal session with persisted `restore_token`.
    pub async fn ensure_screencast_session(
        &self,
    ) -> Result<(OwnedObjectPath, Option<u32>), OsError> {
        {
            let guard = self.state.lock().await;
            if let Some(session) = &guard.screencast_session {
                return Ok((session.clone(), guard.screencast_node_id));
            }
        }

        let conn = self.session_connection().await?;
        let sc_proxy = zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_SCREENCAST_IFACE)
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast portal proxy error: {e}")))?;

        // 1. CreateSession (pre-subscribe to predicted Request path BEFORE calling)
        let handle_tok = Self::fresh_token("symb_sc");
        let sess_tok = Self::fresh_token("symb_sc_sess");
        let predicted = Self::predict_request_path(&conn, &handle_tok)?;
        let resp_stream = Self::subscribe_portal_response(&conn, &predicted).await?;
        let mut create_opts: HashMap<&str, Value<'_>> = HashMap::new();
        create_opts.insert("handle_token", Value::from(handle_tok.as_str()));
        create_opts.insert("session_handle_token", Value::from(sess_tok.as_str()));
        let _: OwnedObjectPath = sc_proxy
            .call("CreateSession", &(create_opts,))
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast CreateSession failed: {e}")))?;
        let (_, create_res) = Self::wait_for_portal_response(resp_stream).await?;

        let session_str = create_res
            .get("session_handle")
            .and_then(|v| <&str>::try_from(v).ok())
            .ok_or_else(|| {
                OsError::Driver("portal CreateSession missing session_handle".to_owned())
            })?;
        let session_path = OwnedObjectPath::try_from(session_str)
            .map_err(|e| OsError::Driver(format!("invalid portal session path: {e}")))?;

        // 2. SelectSources
        let sel_tok = Self::fresh_token("symb_sel");
        let sel_pred = Self::predict_request_path(&conn, &sel_tok)?;
        let sel_stream = Self::subscribe_portal_response(&conn, &sel_pred).await?;
        let mut select_opts: HashMap<&str, Value<'_>> = HashMap::new();
        select_opts.insert("handle_token", Value::from(sel_tok.as_str()));
        select_opts.insert("types", Value::from(1u32)); // MONITOR
        select_opts.insert("multiple", Value::from(false));
        select_opts.insert("cursor_mode", Value::from(2u32)); // EMBEDDED
        select_opts.insert("persist_mode", Value::from(2u32));
        let saved_restore = self.screencast_tokens.load();
        if let Some(ref tok) = saved_restore {
            select_opts.insert("restore_token", Value::from(tok.as_str()));
        }
        let _: OwnedObjectPath = sc_proxy
            .call("SelectSources", &(session_path.clone(), select_opts))
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast SelectSources failed: {e}")))?;
        Self::wait_for_portal_response(sel_stream).await?;

        // 3. Start
        let start_tok = Self::fresh_token("symb_start");
        let start_pred = Self::predict_request_path(&conn, &start_tok)?;
        let start_stream = Self::subscribe_portal_response(&conn, &start_pred).await?;
        let mut start_opts: HashMap<&str, Value<'_>> = HashMap::new();
        start_opts.insert("handle_token", Value::from(start_tok.as_str()));
        let _: OwnedObjectPath = sc_proxy
            .call("Start", &(session_path.clone(), "", start_opts))
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast Start failed: {e}")))?;
        let (_, start_results) = Self::wait_for_portal_response(start_stream).await?;

        if let Some(new_token) = start_results
            .get("restore_token")
            .and_then(|v| <&str>::try_from(v).ok())
            && !new_token.is_empty()
        {
            let _ = self.screencast_tokens.save(new_token);
        }

        let node_id = extract_pipewire_node_id(&start_results);

        let mut guard = self.state.lock().await;
        guard.screencast_session = Some(session_path.clone());
        guard.screencast_node_id = node_id;
        Ok((session_path, node_id))
    }

    /// Negotiates or reuses a combined `RemoteDesktop` + `ScreenCast` portal session
    /// so `NotifyPointerMotionAbsolute` receives a valid same-session `PipeWire` stream node ID.
    pub async fn ensure_remote_desktop_session(
        &self,
    ) -> Result<(OwnedObjectPath, Option<u32>), OsError> {
        {
            let guard = self.state.lock().await;
            if let Some(session) = &guard.remote_desktop_session {
                return Ok((session.clone(), guard.remote_desktop_stream_node));
            }
        }

        let conn = self.session_connection().await?;
        let rd_proxy =
            zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_REMOTE_DESKTOP_IFACE)
                .await
                .map_err(|e| OsError::Driver(format!("RemoteDesktop portal proxy error: {e}")))?;

        let handle_tok = Self::fresh_token("symb_rd");
        let sess_tok = Self::fresh_token("symb_rd_sess");
        let create_pred = Self::predict_request_path(&conn, &handle_tok)?;
        let create_stream = Self::subscribe_portal_response(&conn, &create_pred).await?;
        let mut create_opts: HashMap<&str, Value<'_>> = HashMap::new();
        create_opts.insert("handle_token", Value::from(handle_tok.as_str()));
        create_opts.insert("session_handle_token", Value::from(sess_tok.as_str()));
        let _: OwnedObjectPath = rd_proxy
            .call("CreateSession", &(create_opts,))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop CreateSession failed: {e}")))?;
        let (_, create_res) = Self::wait_for_portal_response(create_stream).await?;
        let session_str = create_res
            .get("session_handle")
            .and_then(|v| <&str>::try_from(v).ok())
            .ok_or_else(|| {
                OsError::Driver("RemoteDesktop CreateSession missing session_handle".to_owned())
            })?;
        let session_path = OwnedObjectPath::try_from(session_str)
            .map_err(|e| OsError::Driver(format!("invalid RemoteDesktop session path: {e}")))?;

        // SelectDevices: 1 (KEYBOARD) | 2 (POINTER) = 3
        let dev_tok = Self::fresh_token("symb_dev");
        let dev_pred = Self::predict_request_path(&conn, &dev_tok)?;
        let dev_stream = Self::subscribe_portal_response(&conn, &dev_pred).await?;
        let mut dev_opts: HashMap<&str, Value<'_>> = HashMap::new();
        dev_opts.insert("handle_token", Value::from(dev_tok.as_str()));
        dev_opts.insert("types", Value::from(3u32));
        dev_opts.insert("persist_mode", Value::from(2u32));
        let saved_restore = self.remote_desktop_tokens.load();
        if let Some(ref tok) = saved_restore {
            dev_opts.insert("restore_token", Value::from(tok.as_str()));
        }
        let _: OwnedObjectPath = rd_proxy
            .call("SelectDevices", &(session_path.clone(), dev_opts))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop SelectDevices failed: {e}")))?;
        Self::wait_for_portal_response(dev_stream).await?;

        // Combine ScreenCast.SelectSources on the SAME RemoteDesktop session so
        // NotifyPointerMotionAbsolute receives a valid stream_node ID.
        if let Ok(sc_proxy) =
            zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_SCREENCAST_IFACE).await
        {
            let sc_sel_tok = Self::fresh_token("symb_rd_sc");
            if let Ok(sc_pred) = Self::predict_request_path(&conn, &sc_sel_tok)
                && let Ok(sc_stream) = Self::subscribe_portal_response(&conn, &sc_pred).await
            {
                let mut sc_opts: HashMap<&str, Value<'_>> = HashMap::new();
                sc_opts.insert("handle_token", Value::from(sc_sel_tok.as_str()));
                sc_opts.insert("types", Value::from(1u32));
                sc_opts.insert("multiple", Value::from(false));
                if sc_proxy
                    .call::<_, _, OwnedObjectPath>(
                        "SelectSources",
                        &(session_path.clone(), sc_opts),
                    )
                    .await
                    .is_ok()
                {
                    let _ = Self::wait_for_portal_response(sc_stream).await;
                }
            }
        }

        let start_tok = Self::fresh_token("symb_rd_start");
        let start_pred = Self::predict_request_path(&conn, &start_tok)?;
        let start_stream = Self::subscribe_portal_response(&conn, &start_pred).await?;
        let mut start_opts: HashMap<&str, Value<'_>> = HashMap::new();
        start_opts.insert("handle_token", Value::from(start_tok.as_str()));
        let _: OwnedObjectPath = rd_proxy
            .call("Start", &(session_path.clone(), "", start_opts))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop Start failed: {e}")))?;
        let (_, start_results) = Self::wait_for_portal_response(start_stream).await?;
        if let Some(new_token) = start_results
            .get("restore_token")
            .and_then(|v| <&str>::try_from(v).ok())
            && !new_token.is_empty()
        {
            let _ = self.remote_desktop_tokens.save(new_token);
        }

        let stream_node = extract_pipewire_node_id(&start_results);
        let mut guard = self.state.lock().await;
        guard.remote_desktop_session = Some(session_path.clone());
        guard.remote_desktop_stream_node = stream_node;
        Ok((session_path, stream_node))
    }

    pub async fn notify_pointer_motion_absolute(&self, x: f64, y: f64) -> Result<(), OsError> {
        let (session, stream_node) = self.ensure_remote_desktop_session().await?;
        let node = stream_node.ok_or_else(|| {
            OsError::Driver(
                "RemoteDesktop portal session has no ScreenCast stream_node for absolute pointer motion"
                    .to_owned(),
            )
        })?;
        let conn = self.session_connection().await?;
        let proxy = zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_REMOTE_DESKTOP_IFACE)
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop proxy error: {e}")))?;
        let empty: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>("NotifyPointerMotionAbsolute", &(session, empty, node, x, y))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop pointer motion failed: {e}")))
    }

    pub async fn notify_pointer_button(&self, button: i32, pressed: bool) -> Result<(), OsError> {
        let (session, _) = self.ensure_remote_desktop_session().await?;
        let conn = self.session_connection().await?;
        let proxy = zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_REMOTE_DESKTOP_IFACE)
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop proxy error: {e}")))?;
        let empty: HashMap<&str, Value<'_>> = HashMap::new();
        let state = u32::from(pressed);
        proxy
            .call::<_, _, ()>("NotifyPointerButton", &(session, empty, button, state))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop pointer button failed: {e}")))
    }

    pub async fn notify_pointer_axis(&self, dx: f64, dy: f64) -> Result<(), OsError> {
        let (session, _) = self.ensure_remote_desktop_session().await?;
        let conn = self.session_connection().await?;
        let proxy = zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_REMOTE_DESKTOP_IFACE)
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop proxy error: {e}")))?;
        let empty: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>("NotifyPointerAxis", &(session, empty, dx, dy))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop pointer axis failed: {e}")))
    }

    pub async fn notify_keyboard_keysym(&self, keysym: i32, pressed: bool) -> Result<(), OsError> {
        let (session, _) = self.ensure_remote_desktop_session().await?;
        let conn = self.session_connection().await?;
        let proxy = zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_REMOTE_DESKTOP_IFACE)
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop proxy error: {e}")))?;
        let empty: HashMap<&str, Value<'_>> = HashMap::new();
        let state = u32::from(pressed);
        proxy
            .call::<_, _, ()>("NotifyKeyboardKeysym", &(session, empty, keysym, state))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop keyboard keysym failed: {e}")))
    }

    pub async fn has_active_remote_desktop_session(&self) -> bool {
        self.state.lock().await.remote_desktop_session.is_some()
    }
}

fn extract_pipewire_node_id(results: &HashMap<String, OwnedValue>) -> Option<u32> {
    let streams = results.get("streams")?;
    let vec_val: Vec<(u32, HashMap<String, OwnedValue>)> = streams.clone().try_into().ok()?;
    vec_val.first().map(|(node_id, _)| *node_id)
}

/// Multi-monitor logical desktop layout bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DesktopExtents {
    origin_x: i32,
    origin_y: i32,
    width: u32,
    height: u32,
}

impl Default for DesktopExtents {
    fn default() -> Self {
        Self {
            origin_x: 0,
            origin_y: 0,
            width: 1920,
            height: 1080,
        }
    }
}

/// Compositor window/client snapshot queried from Hyprland or Sway IPC.
#[derive(Debug, Clone, Default)]
struct CompositorSnapshot {
    active_window_id: Option<String>,
    active_app_name: Option<String>,
    active_window_title: Option<String>,
    active_window_bounds: Option<Rect>,
    focused_monitor_name: Option<String>,
    focused_monitor_bounds: Option<Rect>,
    excluded_rects: Vec<Rect>,
    visible_windows: Vec<VisibleWindowBounds>,
    all_visible_windows: Vec<VisibleWindowBounds>,
    open_windows: Vec<String>,
    extents: Option<DesktopExtents>,
}

fn hyprland_socket_path() -> Option<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")?;
    let sig = std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE")?;
    let path = PathBuf::from(runtime)
        .join("hypr")
        .join(sig)
        .join(".socket.sock");
    path.exists().then_some(path)
}

fn hyprland_ipc_request(command: &str) -> Option<String> {
    let path = hyprland_socket_path()?;
    let mut stream = UnixStream::connect(path).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
    stream.write_all(command.as_bytes()).ok()?;
    let mut out = String::new();
    stream.read_to_string(&mut out).ok()?;
    Some(out)
}

fn query_hyprland_cursor_pos() -> Option<Point> {
    let raw = hyprland_ipc_request("j/cursorpos")?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    #[allow(clippy::cast_possible_truncation)]
    let x = val.get("x")?.as_i64()? as i32;
    #[allow(clippy::cast_possible_truncation)]
    let y = val.get("y")?.as_i64()? as i32;
    Some(Point { x, y })
}

#[derive(Debug, Clone)]
struct ParsedHyprMonitor {
    id: Option<i64>,
    name: Option<String>,
    bounds: Rect,
    focused: bool,
    active_workspace_id: Option<i64>,
}

fn rect_contains_pt(rect: Rect, pt: Point) -> bool {
    let max_x = rect
        .x
        .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX));
    let max_y = rect
        .y
        .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX));
    pt.x >= rect.x && pt.x < max_x && pt.y >= rect.y && pt.y < max_y
}

#[allow(clippy::too_many_lines)]
fn parse_hyprland_snapshot_json(
    active_raw: Option<&str>,
    monitors_raw: Option<&str>,
    clients_raw: Option<&str>,
    self_pid: u32,
) -> CompositorSnapshot {
    let mut snap = CompositorSnapshot::default();

    let mut active_workspace_id: Option<i64> = None;
    let mut active_monitor_id: Option<i64> = None;
    if let Some(raw) = active_raw
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(raw)
    {
        if let Some(addr) = val.get("address").and_then(serde_json::Value::as_str)
            && !addr.is_empty()
        {
            snap.active_window_id = Some(format!("hypr:{addr}"));
        }
        if let Some(cls) = val
            .get("class")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| val.get("initialClass").and_then(serde_json::Value::as_str))
        {
            snap.active_app_name = Some(cls.to_owned());
        }
        if let Some(title) = val
            .get("title")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            snap.active_window_title = Some(title.to_owned());
        }
        active_workspace_id = val
            .get("workspace")
            .and_then(|w| w.get("id"))
            .and_then(serde_json::Value::as_i64);
        active_monitor_id = val.get("monitor").and_then(serde_json::Value::as_i64);
        if let (Some(at), Some(size)) = (
            val.get("at").and_then(serde_json::Value::as_array),
            val.get("size").and_then(serde_json::Value::as_array),
        ) && at.len() >= 2
            && size.len() >= 2
        {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let rect = Rect {
                x: at[0].as_i64().unwrap_or(0) as i32,
                y: at[1].as_i64().unwrap_or(0) as i32,
                width: size[0].as_i64().unwrap_or(0).max(0) as u32,
                height: size[1].as_i64().unwrap_or(0).max(0) as u32,
            };
            if rect.width > 0 && rect.height > 0 {
                snap.active_window_bounds = Some(rect);
            }
        }
    }

    let mut chosen_monitor_ws_id = active_workspace_id;
    let mut parsed_monitors: Vec<ParsedHyprMonitor> = Vec::new();
    if let Some(raw) = monitors_raw
        && let Ok(monitors) = serde_json::from_str::<Vec<serde_json::Value>>(raw)
    {
        let mut min_x = i32::MAX;
        let mut min_y = i32::MAX;
        let mut max_x = i32::MIN;
        let mut max_y = i32::MIN;
        parsed_monitors.reserve(monitors.len());

        for m in monitors {
            if m.get("disabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            let x = m.get("x").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32;
            #[allow(clippy::cast_possible_truncation)]
            let y = m.get("y").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32;
            let raw_w = m
                .get("width")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(1920.0);
            let raw_h = m
                .get("height")
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(1080.0);
            let scale = m
                .get("scale")
                .and_then(serde_json::Value::as_f64)
                .filter(|&s| s > 0.0)
                .unwrap_or(1.0);
            let transform = m
                .get("transform")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0);
            let (phys_w, phys_h) = if transform % 2 == 1 {
                (raw_h, raw_w)
            } else {
                (raw_w, raw_h)
            };
            #[allow(clippy::cast_possible_truncation)]
            let log_w = (phys_w / scale).round().max(1.0) as i32;
            #[allow(clippy::cast_possible_truncation)]
            let log_h = (phys_h / scale).round().max(1.0) as i32;
            let bounds = Rect {
                x,
                y,
                width: u32::try_from(log_w).unwrap_or(1920),
                height: u32::try_from(log_h).unwrap_or(1080),
            };
            parsed_monitors.push(ParsedHyprMonitor {
                id: m.get("id").and_then(serde_json::Value::as_i64),
                name: m
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                bounds,
                focused: m
                    .get("focused")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                active_workspace_id: m
                    .get("activeWorkspace")
                    .and_then(|w| w.get("id"))
                    .and_then(serde_json::Value::as_i64),
            });
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x.saturating_add(log_w));
            max_y = max_y.max(y.saturating_add(log_h));
        }

        // CRITICAL MULTI-MONITOR FIX: Always capture the monitor containing the active window
        // (matching `activewindow.monitor` ID first, then `active_window_bounds.center()`),
        // falling back to `focused: true` only when no active window is present!
        let chosen = active_monitor_id
            .and_then(|aid| parsed_monitors.iter().find(|pm| pm.id == Some(aid)))
            .or_else(|| {
                let win_center = snap.active_window_bounds?.center();
                parsed_monitors
                    .iter()
                    .find(|pm| rect_contains_pt(pm.bounds, win_center))
            })
            .or_else(|| parsed_monitors.iter().find(|pm| pm.focused))
            .or_else(|| parsed_monitors.first());

        if let Some(mon) = chosen {
            snap.focused_monitor_name.clone_from(&mon.name);
            snap.focused_monitor_bounds = Some(mon.bounds);
            if chosen_monitor_ws_id.is_none() {
                chosen_monitor_ws_id = mon.active_workspace_id;
            }
        }

        if min_x < max_x && min_y < max_y {
            snap.extents = Some(DesktopExtents {
                origin_x: min_x,
                origin_y: min_y,
                width: u32::try_from(max_x - min_x).unwrap_or(1920),
                height: u32::try_from(max_y - min_y).unwrap_or(1080),
            });
        }
    }

    if let Some(raw) = clients_raw
        && let Ok(clients) = serde_json::from_str::<Vec<serde_json::Value>>(raw)
    {
        for c in clients {
            let mapped = c
                .get("mapped")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let hidden = c
                .get("hidden")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if !mapped || hidden {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            let pid = c
                .get("pid")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u32;
            let class = c
                .get("class")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            let title = c
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();

            // Collect compact open-window list across workspaces (excluding vaults).
            if !is_excluded_vault_window(class, title) && snap.open_windows.len() < 32 {
                let ws_name = c
                    .get("workspace")
                    .and_then(|w| w.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let label = if !class.is_empty() && !title.is_empty() {
                    if ws_name.is_empty() {
                        format!("{class}: {title}")
                    } else {
                        format!("[ws {ws_name}] {class}: {title}")
                    }
                } else if !class.is_empty() {
                    class.to_owned()
                } else if !title.is_empty() {
                    title.to_owned()
                } else {
                    String::new()
                };
                if !label.is_empty() {
                    snap.open_windows.push(label);
                }
            }

            let rect = if let (Some(at), Some(size)) = (
                c.get("at").and_then(serde_json::Value::as_array),
                c.get("size").and_then(serde_json::Value::as_array),
            ) && at.len() >= 2
                && size.len() >= 2
            {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let r = Rect {
                    x: at[0].as_i64().unwrap_or(0) as i32,
                    y: at[1].as_i64().unwrap_or(0) as i32,
                    width: size[0].as_i64().unwrap_or(0).max(0) as u32,
                    height: size[1].as_i64().unwrap_or(0).max(0) as u32,
                };
                (r.width > 0 && r.height > 0).then_some(r)
            } else {
                None
            };

            let client_ws_id = c
                .get("workspace")
                .and_then(|w| w.get("id"))
                .and_then(serde_json::Value::as_i64);
            let client_mon_id = c.get("monitor").and_then(serde_json::Value::as_i64);
            let client_monitor = client_mon_id
                .and_then(|mid| parsed_monitors.iter().find(|pm| pm.id == Some(mid)))
                .or_else(|| {
                    let center = rect?.center();
                    parsed_monitors
                        .iter()
                        .find(|pm| rect_contains_pt(pm.bounds, center))
                });
            let on_its_monitor_active_ws = match (client_monitor, client_ws_id) {
                (Some(pm), Some(ws)) => pm.active_workspace_id == Some(ws),
                (None, Some(ws)) => chosen_monitor_ws_id.is_none_or(|aws| aws == ws),
                _ => true,
            };
            let on_chosen_monitor_ws = match (chosen_monitor_ws_id, client_ws_id) {
                (Some(aws), Some(ws)) => ws == aws,
                _ => true,
            };

            if let Some(rect) = rect {
                if should_exclude_window(pid, self_pid, class, title) {
                    if on_its_monitor_active_ws {
                        snap.excluded_rects.push(rect);
                    }
                } else {
                    let addr = c
                        .get("address")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    let focused = !addr.is_empty()
                        && snap.active_window_id.as_deref()
                            == Some(format!("hypr:{addr}").as_str());
                    let vis = VisibleWindowBounds {
                        app_name: class.to_owned(),
                        title: title.to_owned(),
                        bounds: rect,
                        focused,
                        monitor_name: client_monitor.and_then(|pm| pm.name.clone()),
                        monitor_bounds: client_monitor.map(|pm| pm.bounds),
                    };
                    if on_its_monitor_active_ws && snap.all_visible_windows.len() < 32 {
                        snap.all_visible_windows.push(vis.clone());
                    }
                    if on_chosen_monitor_ws && snap.visible_windows.len() < 16 {
                        snap.visible_windows.push(vis);
                    }
                }
            }
        }
    }

    snap
}

fn query_hyprland_snapshot() -> CompositorSnapshot {
    let active_raw = hyprland_ipc_request("j/activewindow");
    let monitors_raw = hyprland_ipc_request("j/monitors");
    let clients_raw = hyprland_ipc_request("j/clients");
    parse_hyprland_snapshot_json(
        active_raw.as_deref(),
        monitors_raw.as_deref(),
        clients_raw.as_deref(),
        std::process::id(),
    )
}

fn sway_ipc_request(msg_type: u32, payload: &str) -> Option<String> {
    let sock = std::env::var_os("SWAYSOCK")?;
    let mut stream = UnixStream::connect(sock).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(120)));
    let payload_bytes = payload.as_bytes();
    let len = u32::try_from(payload_bytes.len()).ok()?;
    let mut header = Vec::with_capacity(14 + payload_bytes.len());
    header.extend_from_slice(b"i3-ipc");
    header.extend_from_slice(&len.to_ne_bytes());
    header.extend_from_slice(&msg_type.to_ne_bytes());
    header.extend_from_slice(payload_bytes);
    stream.write_all(&header).ok()?;

    let mut resp_hdr = [0u8; 14];
    stream.read_exact(&mut resp_hdr).ok()?;
    if &resp_hdr[..6] != b"i3-ipc" {
        return None;
    }
    let resp_len =
        u32::from_ne_bytes([resp_hdr[6], resp_hdr[7], resp_hdr[8], resp_hdr[9]]) as usize;
    if resp_len > 4 * 1024 * 1024 {
        return None;
    }
    let mut body = vec![0u8; resp_len];
    stream.read_exact(&mut body).ok()?;
    String::from_utf8(body).ok()
}

fn collect_sway_nodes(node: &serde_json::Value, self_pid: u32, snap: &mut CompositorSnapshot) {
    let focused = node
        .get("focused")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let visible = node
        .get("visible")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let app_id = node
        .get("app_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            node.get("window_properties")
                .and_then(|wp| wp.get("class"))
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or("");
    let title = node
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    #[allow(clippy::cast_possible_truncation)]
    let pid = node
        .get("pid")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as u32;

    let rect = node.get("rect").map(|r| {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Rect {
            x: r.get("x").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32,
            y: r.get("y").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32,
            width: r
                .get("width")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0)
                .max(0) as u32,
            height: r
                .get("height")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0)
                .max(0) as u32,
        }
    });

    if focused && !app_id.is_empty() {
        let id = node
            .get("id")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        snap.active_window_id = Some(format!("sway:{id}"));
        snap.active_app_name = Some(app_id.to_owned());
        if let Some(r) = rect
            && r.width > 0
            && r.height > 0
        {
            snap.active_window_bounds = Some(r);
        }
    }

    if visible
        && (!app_id.is_empty() || pid != 0)
        && should_exclude_window(pid, self_pid, app_id, title)
        && let Some(r) = rect
        && r.width > 0
        && r.height > 0
    {
        snap.excluded_rects.push(r);
    }

    for key in ["nodes", "floating_nodes"] {
        if let Some(children) = node.get(key).and_then(serde_json::Value::as_array) {
            for child in children {
                collect_sway_nodes(child, self_pid, snap);
            }
        }
    }
}

fn query_sway_snapshot() -> CompositorSnapshot {
    let mut snap = CompositorSnapshot::default();
    let self_pid = std::process::id();
    // Sway IPC message type 4 = GET_TREE
    if let Some(raw) = sway_ipc_request(4, "")
        && let Ok(root) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        collect_sway_nodes(&root, self_pid, &mut snap);
        if let Some(r) = root.get("rect") {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let w = r
                .get("width")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0)
                .max(0) as u32;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let h = r
                .get("height")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0)
                .max(0) as u32;
            #[allow(clippy::cast_possible_truncation)]
            let x = r.get("x").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32;
            #[allow(clippy::cast_possible_truncation)]
            let y = r.get("y").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32;
            if w > 0 && h > 0 {
                snap.extents = Some(DesktopExtents {
                    origin_x: x,
                    origin_y: y,
                    width: w,
                    height: h,
                });
            }
        }
    }
    snap
}

fn query_compositor_snapshot(compositor: WaylandCompositor) -> CompositorSnapshot {
    match compositor {
        WaylandCompositor::Hyprland => query_hyprland_snapshot(),
        WaylandCompositor::Sway => query_sway_snapshot(),
        _ => CompositorSnapshot::default(),
    }
}

/// Offsets a Wayland AT-SPI2 rect by the active window's global `(x, y)` origin when AT-SPI2
/// reported window-relative coordinates (the common case on Wayland-native GTK/Qt/Electron apps).
pub fn translate_wayland_atspi_rect(rect: Rect, active_window_bounds: Option<Rect>) -> Rect {
    let Some(win) = active_window_bounds else {
        return rect;
    };
    if win.x == 0 && win.y == 0 {
        return rect;
    }
    let win_right = win
        .x
        .saturating_add(i32::try_from(win.width).unwrap_or(i32::MAX));
    let win_bottom = win
        .y
        .saturating_add(i32::try_from(win.height).unwrap_or(i32::MAX));
    let already_inside_global =
        rect.x >= win.x && rect.y >= win.y && rect.x < win_right && rect.y < win_bottom;
    if already_inside_global {
        rect
    } else {
        Rect {
            x: rect.x.saturating_add(win.x),
            y: rect.y.saturating_add(win.y),
            width: rect.width,
            height: rect.height,
        }
    }
}

/// Raw captured RGB/BGRA image from `wlr-screencopy` or `grim`.
#[derive(Clone)]
struct RawWaylandFrame {
    width: u32,
    height: u32,
    stride: usize,
    is_rgb3: bool,
    monitor_name: Option<String>,
    origin_x: i32,
    origin_y: i32,
    logical_width: u32,
    logical_height: u32,
    pixels: Vec<u8>,
}

/// Short-TTL cache of the latest masked raw frame + AT-SPI2 controls so a single turn's
/// `capture_frame()` -> `focused_controls()` -> `capture_masked_jpeg()` -> `list_open_windows()`
/// performs only ONE screencopy, ONE AT-SPI2 walk, and ONE compositor query.
struct CachedWaylandCapture {
    captured_at: Instant,
    raw: RawWaylandFrame,
    controls: Vec<ControlNode>,
    open_windows: Vec<String>,
}

/// Maximum width (px) of JPEG screenshots sent to multimodal planners and `GuiGrounder`
/// (`1920px` keeps ultrawide `3440x1440` sidebars like Orca's left panel crisp and readable).
const PLANNER_JPEG_MAX_WIDTH: u32 = 1920;
/// JPEG quality (10..=100) for planner and `GuiGrounder` screenshots.
const PLANNER_JPEG_QUALITY: u8 = 75;
/// Compact maximum width (px) for Gemini Live `realtimeInput.video` streaming (`<= 1024px`
/// cuts WebSocket frame bytes by ~65% and prevents oversized-frame WS `1011` errors while
/// `GuiGrounder` still receives the razor-sharp `1920px` Q75 frame).
const LIVE_STREAM_JPEG_MAX_WIDTH: u32 = 1024;
/// Compact JPEG quality for Gemini Live `realtimeInput.video` frames.
const LIVE_STREAM_JPEG_QUALITY: u8 = 65;
/// Reuse window for raw frame + AT-SPI2 controls within a single turn (invalidated on any OS input).
const CAPTURE_CACHE_TTL: Duration = Duration::from_millis(1_500);
/// Maximum bounded wait for a cold-launched application window to map & focus on Hyprland.
const HYPRLAND_COLD_LAUNCH_TIMEOUT: Duration = Duration::from_millis(1_200);
/// Poll interval while waiting for a cold-launched window to appear on Hyprland.
const HYPRLAND_COLD_LAUNCH_POLL_MS: u64 = 40;

/// Per-output geometry tracked via `wl_output` + `zxdg_output_v1`.
#[derive(Debug, Default, Clone)]
struct OutputGeometry {
    name: Option<String>,
    phys_width: u32,
    phys_height: u32,
    logical_x: Option<i32>,
    logical_y: Option<i32>,
    logical_w: Option<u32>,
    logical_h: Option<u32>,
}

/// Wayland registry state binding wlroots screencopy + virtual pointer + virtual keyboard + outputs.
#[derive(Default)]
struct WlrRegistryState {
    shm: Option<wl_shm::WlShm>,
    seat: Option<wl_seat::WlSeat>,
    xdg_output_mgr: Option<zxdg_output_manager_v1::ZxdgOutputManagerV1>,
    outputs: Vec<wl_output::WlOutput>,
    output_geoms: Vec<OutputGeometry>,
    xdg_outputs: Vec<zxdg_output_v1::ZxdgOutputV1>,
    screencopy_mgr: Option<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1>,
    virtual_pointer_mgr: Option<zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1>,
    virtual_keyboard_mgr: Option<zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1>,
    frame_buffer_info: Option<(wl_shm::Format, u32, u32, u32)>, // (format, width, height, stride)
    frame_y_invert: bool,
    frame_ready: bool,
    frame_failed: bool,
}

impl WlrRegistryState {
    fn logical_desktop_extents(&self) -> Option<DesktopExtents> {
        let mut min_x = i32::MAX;
        let mut min_y = i32::MAX;
        let mut max_x = i32::MIN;
        let mut max_y = i32::MIN;
        for g in &self.output_geoms {
            let x = g.logical_x.unwrap_or(0);
            let y = g.logical_y.unwrap_or(0);
            let w = g.logical_w.unwrap_or(g.phys_width);
            let h = g.logical_h.unwrap_or(g.phys_height);
            if w == 0 || h == 0 {
                continue;
            }
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x.saturating_add(i32::try_from(w).unwrap_or(0)));
            max_y = max_y.max(y.saturating_add(i32::try_from(h).unwrap_or(0)));
        }
        if min_x < max_x && min_y < max_y {
            Some(DesktopExtents {
                origin_x: min_x,
                origin_y: min_y,
                width: u32::try_from(max_x - min_x).unwrap_or(1920),
                height: u32::try_from(max_y - min_y).unwrap_or(1080),
            })
        } else {
            None
        }
    }

    fn bind_xdg_outputs(&mut self, qh: &QueueHandle<Self>) {
        if let Some(mgr) = self.xdg_output_mgr.clone() {
            while self.xdg_outputs.len() < self.outputs.len() {
                let idx = self.xdg_outputs.len();
                let xout = mgr.get_xdg_output(&self.outputs[idx], qh, idx);
                self.xdg_outputs.push(xout);
            }
        }
    }
}

impl Dispatch<wl_registry::WlRegistry, ()> for WlrRegistryState {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &WlConnection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            match interface.as_str() {
                "wl_shm" => {
                    state.shm =
                        Some(registry.bind::<wl_shm::WlShm, _, _>(name, version.min(1), qh, ()));
                }
                "wl_seat" => {
                    state.seat =
                        Some(registry.bind::<wl_seat::WlSeat, _, _>(name, version.min(5), qh, ()));
                }
                "wl_output" => {
                    let idx = state.outputs.len();
                    let out =
                        registry.bind::<wl_output::WlOutput, _, _>(name, version.min(3), qh, idx);
                    state.outputs.push(out);
                    state.output_geoms.push(OutputGeometry::default());
                    state.bind_xdg_outputs(qh);
                }
                "zxdg_output_manager_v1" => {
                    state.xdg_output_mgr = Some(
                        registry.bind::<zxdg_output_manager_v1::ZxdgOutputManagerV1, _, _>(
                            name,
                            version.min(3),
                            qh,
                            (),
                        ),
                    );
                    state.bind_xdg_outputs(qh);
                }
                "zwlr_screencopy_manager_v1" => {
                    state.screencopy_mgr = Some(
                        registry.bind::<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1, _, _>(
                            name,
                            version.min(3),
                            qh,
                            (),
                        ),
                    );
                }
                "zwlr_virtual_pointer_manager_v1" => {
                    state.virtual_pointer_mgr = Some(
                        registry.bind::<zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1, _, _>(
                            name,
                            version.min(2),
                            qh,
                            (),
                        ),
                    );
                }
                "zwp_virtual_keyboard_manager_v1" => {
                    state.virtual_keyboard_mgr = Some(
                        registry.bind::<zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1, _, _>(
                            name,
                            version.min(1),
                            qh,
                            (),
                        ),
                    );
                }
                _ => {}
            }
        }
    }
}

impl Dispatch<wl_shm::WlShm, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &wl_shm::WlShm,
        _: wl_shm::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_shm_pool::WlShmPool, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &wl_shm_pool::WlShmPool,
        _: wl_shm_pool::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_buffer::WlBuffer, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &wl_buffer::WlBuffer,
        _: wl_buffer::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_seat::WlSeat, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &wl_seat::WlSeat,
        _: wl_seat::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_output::WlOutput, usize> for WlrRegistryState {
    fn event(
        state: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        &idx: &usize,
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_output::Event::Mode {
            flags,
            width,
            height,
            ..
        } = event
        {
            // Honor wl_output::Mode::Current so non-current modes never overwrite active dimensions.
            let is_current = match flags {
                WEnum::Value(mode_flags) => mode_flags.contains(wl_output::Mode::Current),
                WEnum::Unknown(bits) => (bits & 0x1) != 0,
            };
            if is_current && let Some(geom) = state.output_geoms.get_mut(idx) {
                geom.phys_width = u32::try_from(width).unwrap_or(1920);
                geom.phys_height = u32::try_from(height).unwrap_or(1080);
            }
        }
    }
}

impl Dispatch<zxdg_output_manager_v1::ZxdgOutputManagerV1, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &zxdg_output_manager_v1::ZxdgOutputManagerV1,
        _: zxdg_output_manager_v1::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zxdg_output_v1::ZxdgOutputV1, usize> for WlrRegistryState {
    fn event(
        state: &mut Self,
        _: &zxdg_output_v1::ZxdgOutputV1,
        event: zxdg_output_v1::Event,
        &idx: &usize,
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
        if let Some(geom) = state.output_geoms.get_mut(idx) {
            match event {
                zxdg_output_v1::Event::Name { name } => {
                    geom.name = Some(name);
                }
                zxdg_output_v1::Event::LogicalPosition { x, y } => {
                    geom.logical_x = Some(x);
                    geom.logical_y = Some(y);
                }
                zxdg_output_v1::Event::LogicalSize { width, height } => {
                    geom.logical_w = u32::try_from(width).ok();
                    geom.logical_h = u32::try_from(height).ok();
                }
                _ => {}
            }
        }
    }
}

impl Dispatch<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1,
        _: zwlr_screencopy_manager_v1::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zwlr_screencopy_frame_v1::ZwlrScreencopyFrameV1, ()> for WlrRegistryState {
    fn event(
        state: &mut Self,
        _: &zwlr_screencopy_frame_v1::ZwlrScreencopyFrameV1,
        event: zwlr_screencopy_frame_v1::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_screencopy_frame_v1::Event::Buffer {
                format: WEnum::Value(fmt),
                width,
                height,
                stride,
            } => {
                // Prefer standard 32-bit formats we know how to normalize.
                if state.frame_buffer_info.is_none() || is_supported_shm_format(fmt) {
                    state.frame_buffer_info = Some((fmt, width, height, stride));
                }
            }
            zwlr_screencopy_frame_v1::Event::Flags { flags } => {
                let y_inv = match flags {
                    WEnum::Value(f) => f.contains(zwlr_screencopy_frame_v1::Flags::YInvert),
                    WEnum::Unknown(bits) => (bits & 0x1) != 0,
                };
                state.frame_y_invert = y_inv;
            }
            zwlr_screencopy_frame_v1::Event::Ready { .. } => {
                state.frame_ready = true;
            }
            zwlr_screencopy_frame_v1::Event::Failed => {
                state.frame_failed = true;
            }
            _ => {}
        }
    }
}

impl Dispatch<zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1, ()>
    for WlrRegistryState
{
    fn event(
        _: &mut Self,
        _: &zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1,
        _: zwlr_virtual_pointer_manager_v1::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1,
        _: zwlr_virtual_pointer_v1::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1, ()>
    for WlrRegistryState
{
    fn event(
        _: &mut Self,
        _: &zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
        _: zwp_virtual_keyboard_manager_v1::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1, ()> for WlrRegistryState {
    fn event(
        _: &mut Self,
        _: &zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
        _: zwp_virtual_keyboard_v1::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
    }
}

fn is_supported_shm_format(fmt: wl_shm::Format) -> bool {
    matches!(
        fmt,
        wl_shm::Format::Xrgb8888
            | wl_shm::Format::Argb8888
            | wl_shm::Format::Xbgr8888
            | wl_shm::Format::Abgr8888
            | wl_shm::Format::Xrgb2101010
            | wl_shm::Format::Argb2101010
            | wl_shm::Format::Xbgr2101010
            | wl_shm::Format::Abgr2101010
    )
}

/// Normalizes a `wlr-screencopy` SHM pixel buffer into canonical top-down BGRA8 (`[B, G, R, 255]`).
pub fn normalize_shm_pixels_to_bgra8(
    pixels: &mut [u8],
    format: wl_shm::Format,
    width: u32,
    height: u32,
    stride: usize,
    y_invert: bool,
) -> Result<(), OsError> {
    let width_px = width as usize;
    let height_px = height as usize;
    let row_bytes = width_px.saturating_mul(4);
    if stride < row_bytes || pixels.len() < stride.saturating_mul(height_px) {
        return Err(OsError::Driver(
            "invalid wlr-screencopy SHM buffer dimensions".to_owned(),
        ));
    }

    match format {
        wl_shm::Format::Xrgb8888 | wl_shm::Format::Argb8888 => {
            // On little-endian Linux, XRGB8888 / ARGB8888 memory order is [B, G, R, X/A].
            for y in 0..height_px {
                let row = &mut pixels[y * stride..y * stride + row_bytes];
                for px in row.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }
        }
        wl_shm::Format::Xbgr8888 | wl_shm::Format::Abgr8888 => {
            // Little-endian memory order is [R, G, B, X/A]; swap R and B into BGRA8.
            for y in 0..height_px {
                let row = &mut pixels[y * stride..y * stride + row_bytes];
                for px in row.chunks_exact_mut(4) {
                    px.swap(0, 2);
                    px[3] = 255;
                }
            }
        }
        wl_shm::Format::Xrgb2101010 | wl_shm::Format::Argb2101010 => {
            // 32-bit packed: bits [29:20]=R, [19:10]=G, [9:0]=B.
            for y in 0..height_px {
                let row = &mut pixels[y * stride..y * stride + row_bytes];
                for px in row.chunks_exact_mut(4) {
                    let word = u32::from_le_bytes([px[0], px[1], px[2], px[3]]);
                    let blue = ((word & 0x3FF) >> 2) as u8;
                    let green = (((word >> 10) & 0x3FF) >> 2) as u8;
                    let red = (((word >> 20) & 0x3FF) >> 2) as u8;
                    px[0] = blue;
                    px[1] = green;
                    px[2] = red;
                    px[3] = 255;
                }
            }
        }
        wl_shm::Format::Xbgr2101010 | wl_shm::Format::Abgr2101010 => {
            // 32-bit packed: bits [29:20]=B, [19:10]=G, [9:0]=R.
            for y in 0..height_px {
                let row = &mut pixels[y * stride..y * stride + row_bytes];
                for px in row.chunks_exact_mut(4) {
                    let word = u32::from_le_bytes([px[0], px[1], px[2], px[3]]);
                    let red = ((word & 0x3FF) >> 2) as u8;
                    let green = (((word >> 10) & 0x3FF) >> 2) as u8;
                    let blue = (((word >> 20) & 0x3FF) >> 2) as u8;
                    px[0] = blue;
                    px[1] = green;
                    px[2] = red;
                    px[3] = 255;
                }
            }
        }
        other => {
            return Err(OsError::Unsupported(format!(
                "unsupported wlr-screencopy wl_shm format: {other:?}"
            )));
        }
    }

    if y_invert && height_px > 1 {
        let mut row_tmp = vec![0u8; stride];
        for y in 0..(height_px / 2) {
            let top_off = y * stride;
            let bot_off = (height_px - 1 - y) * stride;
            row_tmp.copy_from_slice(&pixels[top_off..top_off + stride]);
            pixels.copy_within(bot_off..bot_off + stride, top_off);
            pixels[bot_off..bot_off + stride].copy_from_slice(&row_tmp);
        }
    }

    Ok(())
}

/// Parses a binary PPM (`P6`) frame produced by `grim -t ppm -`.
pub fn parse_ppm_p6(data: &[u8]) -> Result<(u32, u32, Vec<u8>), OsError> {
    let mut cursor = 0usize;
    let mut tokens = Vec::with_capacity(4);
    while tokens.len() < 4 && cursor < data.len() {
        while cursor < data.len() && data[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor < data.len() && data[cursor] == b'#' {
            while cursor < data.len() && data[cursor] != b'\n' {
                cursor += 1;
            }
            continue;
        }
        let start = cursor;
        while cursor < data.len() && !data[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if start < cursor {
            tokens.push(&data[start..cursor]);
        }
    }
    if tokens.len() < 4 || tokens[0] != b"P6" {
        return Err(OsError::Driver(
            "invalid PPM P6 header from grim capture".to_owned(),
        ));
    }
    if cursor < data.len() && data[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    let parse_u32 = |b: &[u8]| {
        std::str::from_utf8(b)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| OsError::Driver("invalid PPM dimension".to_owned()))
    };
    let width = parse_u32(tokens[1])?;
    let height = parse_u32(tokens[2])?;
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(3);
    if data.len().saturating_sub(cursor) < expected {
        return Err(OsError::Driver("truncated PPM P6 pixel payload".to_owned()));
    }
    Ok((width, height, data[cursor..cursor + expected].to_vec()))
}

/// Creates an anonymous in-memory file via `memfd_create` (with `$XDG_RUNTIME_DIR` unlinked fallback,
/// never leaving files in `/tmp`).
#[allow(unsafe_code)]
fn create_memfd_file(name: &str, size: usize) -> Result<File, OsError> {
    if let Ok(cname) = CString::new(name) {
        // SAFETY: `cname` is a valid NUL-terminated C string; `MFD_CLOEXEC` creates a private
        // anonymous in-memory file descriptor owned by this process.
        let fd = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC) };
        if fd >= 0 {
            // SAFETY: `fd` is a newly created valid file descriptor.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            let file = File::from(owned);
            file.set_len(size as u64)
                .map_err(|e| OsError::Driver(format!("memfd set_len failed: {e}")))?;
            return Ok(file);
        }
    }

    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let path = dir.join(format!(
        "symbiosis-{name}-{}-{}.bin",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| OsError::Driver(format!("failed creating shm fallback file: {e}")))?;
    let _ = fs::remove_file(&path);
    file.set_len(size as u64)
        .map_err(|e| OsError::Driver(format!("failed sizing shm fallback file: {e}")))?;
    Ok(file)
}

#[allow(clippy::too_many_lines)]
fn capture_via_wlr_screencopy(
    preferred_output_name: Option<&str>,
) -> Result<RawWaylandFrame, OsError> {
    let conn = WlConnection::connect_to_env()
        .map_err(|e| OsError::Driver(format!("Wayland connection failed: {e}")))?;
    let display = conn.display();
    let mut event_queue = conn.new_event_queue::<WlrRegistryState>();
    let qh = event_queue.handle();
    let _registry = display.get_registry(&qh, ());
    let mut state = WlrRegistryState::default();
    event_queue
        .roundtrip(&mut state)
        .map_err(|e| OsError::Driver(format!("Wayland registry roundtrip failed: {e}")))?;
    // Second roundtrip to receive wl_output::Mode + zxdg_output name/geometry events.
    let _ = event_queue.roundtrip(&mut state);

    let chosen_idx = preferred_output_name
        .and_then(|wanted| {
            state.output_geoms.iter().position(|g| {
                g.name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(wanted))
            })
        })
        .unwrap_or(0);
    let chosen_geom = state.output_geoms.get(chosen_idx).cloned();
    let chosen_origin = chosen_geom.as_ref().map_or((0, 0), |g| {
        (g.logical_x.unwrap_or(0), g.logical_y.unwrap_or(0))
    });

    let (Some(shm), Some(output), Some(mgr)) = (
        state.shm.clone(),
        state
            .outputs
            .get(chosen_idx)
            .cloned()
            .or_else(|| state.outputs.first().cloned()),
        state.screencopy_mgr.clone(),
    ) else {
        return Err(OsError::Unsupported(
            "compositor does not expose zwlr_screencopy_manager_v1".to_owned(),
        ));
    };

    let frame = mgr.capture_output(0, &output, &qh, ());
    event_queue.roundtrip(&mut state).map_err(|e| {
        OsError::Driver(format!("wlr-screencopy buffer info roundtrip failed: {e}"))
    })?;

    let (format, width, height, stride) = state.frame_buffer_info.ok_or_else(|| {
        OsError::Driver("wlr-screencopy did not receive buffer geometry".to_owned())
    })?;
    if !is_supported_shm_format(format) {
        frame.destroy();
        return Err(OsError::Unsupported(format!(
            "unsupported wlr-screencopy wl_shm format: {format:?}"
        )));
    }

    let byte_len = (stride as usize).saturating_mul(height as usize);
    let file = create_memfd_file("wl-screencopy", byte_len)?;

    let pool_size = i32::try_from(byte_len)
        .map_err(|_| OsError::Driver("wl_shm buffer exceeds i32 size".to_owned()))?;
    let pool = shm.create_pool(file.as_fd(), pool_size, &qh, ());
    let buffer = pool.create_buffer(
        0,
        i32::try_from(width).unwrap_or(1),
        i32::try_from(height).unwrap_or(1),
        i32::try_from(stride).unwrap_or(4),
        format,
        &qh,
        (),
    );
    frame.copy(&buffer);
    let _ = event_queue.flush();

    let deadline = Instant::now() + Duration::from_millis(800);
    while !state.frame_ready && !state.frame_failed {
        event_queue
            .dispatch_pending(&mut state)
            .map_err(|e| OsError::Driver(format!("wlr-screencopy dispatch failed: {e}")))?;
        if state.frame_ready || state.frame_failed {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if let Some(read_guard) = event_queue.prepare_read() {
            let fd = read_guard.connection_fd().as_raw_fd();
            let timeout_ms = i32::try_from(remaining.as_millis()).unwrap_or(800).max(1);
            let ready_to_read = poll_fd_readable(fd, timeout_ms);
            if ready_to_read {
                let _ = read_guard.read();
            } else {
                drop(read_guard);
                break;
            }
        }
    }

    buffer.destroy();
    pool.destroy();
    frame.destroy();

    if state.frame_failed {
        return Err(OsError::Driver(
            "wlr-screencopy frame copy failed".to_owned(),
        ));
    }
    if !state.frame_ready {
        return Err(OsError::Driver(
            "wlr-screencopy timed out (monitor may be asleep/DPMS off or session locked)"
                .to_owned(),
        ));
    }

    let mut pixels = vec![0u8; byte_len];
    let mut reader = file;
    reader
        .seek(SeekFrom::Start(0))
        .and_then(|_| reader.read_exact(&mut pixels))
        .map_err(|e| OsError::Driver(format!("failed reading wl_shm captured pixels: {e}")))?;

    normalize_shm_pixels_to_bgra8(
        &mut pixels,
        format,
        width,
        height,
        stride as usize,
        state.frame_y_invert,
    )?;

    let logical_width = chosen_geom
        .as_ref()
        .and_then(|g| g.logical_w)
        .filter(|&w| w > 0)
        .unwrap_or(width);
    let logical_height = chosen_geom
        .as_ref()
        .and_then(|g| g.logical_h)
        .filter(|&h| h > 0)
        .unwrap_or(height);

    Ok(RawWaylandFrame {
        width,
        height,
        stride: stride as usize,
        is_rgb3: false,
        monitor_name: chosen_geom
            .as_ref()
            .and_then(|g| g.name.clone())
            .or_else(|| preferred_output_name.map(str::to_owned)),
        origin_x: chosen_origin.0,
        origin_y: chosen_origin.1,
        logical_width,
        logical_height,
        pixels,
    })
}

#[allow(unsafe_code)]
fn poll_fd_readable(fd: i32, timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid stack `libc::pollfd` for a single descriptor.
    let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & libc::POLLIN) != 0
}

fn capture_via_grim(
    preferred_output_name: Option<&str>,
    fallback_bounds: Option<Rect>,
) -> Result<RawWaylandFrame, OsError> {
    let mut cmd = Command::new("grim");
    if let Some(output_name) = preferred_output_name
        && !output_name.is_empty()
        && output_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        cmd.args(["-o", output_name]);
    }
    let out = cmd
        .args(["-t", "ppm", "-"])
        .output()
        .map_err(|e| OsError::Driver(format!("grim fallback failed to launch: {e}")))?;
    if !out.status.success() {
        return Err(OsError::Driver(format!(
            "grim exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let (width, height, pixels) = parse_ppm_p6(&out.stdout)?;
    let (origin_x, origin_y, logical_width, logical_height) = fallback_bounds
        .map_or((0, 0, width, height), |b| {
            (b.x, b.y, b.width.max(1), b.height.max(1))
        });
    Ok(RawWaylandFrame {
        width,
        height,
        stride: (width as usize).saturating_mul(3),
        is_rgb3: true,
        monitor_name: preferred_output_name.map(str::to_owned),
        origin_x,
        origin_y,
        logical_width,
        logical_height,
        pixels,
    })
}

fn evdev_for_modifier(m: KeyModifier) -> (u32, &'static str) {
    match m {
        KeyModifier::Control => (29, "Control_L"),
        KeyModifier::Shift => (42, "Shift_L"),
        KeyModifier::Alt => (56, "Alt_L"),
        KeyModifier::Meta => (125, "Super_L"),
    }
}

fn keysym_for_modifier(m: KeyModifier) -> i32 {
    match m {
        KeyModifier::Control => 0xFFE3,
        KeyModifier::Shift => 0xFFE1,
        KeyModifier::Alt => 0xFFE9,
        KeyModifier::Meta => 0xFFEB,
    }
}

fn modifier_xkb_mask(m: KeyModifier) -> u32 {
    match m {
        KeyModifier::Shift => 1 << 0,
        KeyModifier::Control => 1 << 2,
        KeyModifier::Alt => 1 << 3,
        KeyModifier::Meta => 1 << 6,
    }
}

fn evdev_for_logical_key(key: &LogicalKey) -> Option<(u32, &'static str)> {
    Some(match key {
        LogicalKey::Enter => (28, "Return"),
        LogicalKey::Tab => (15, "Tab"),
        LogicalKey::Escape => (1, "Escape"),
        LogicalKey::Backspace => (14, "BackSpace"),
        LogicalKey::Delete => (111, "Delete"),
        LogicalKey::Space => (57, "space"),
        LogicalKey::Up => (103, "Up"),
        LogicalKey::Down => (108, "Down"),
        LogicalKey::Left => (105, "Left"),
        LogicalKey::Right => (106, "Right"),
        LogicalKey::Home => (102, "Home"),
        LogicalKey::End => (107, "End"),
        LogicalKey::PageUp => (104, "Prior"),
        LogicalKey::PageDown => (109, "Next"),
        LogicalKey::Function(1) => (59, "F1"),
        LogicalKey::Function(2) => (60, "F2"),
        LogicalKey::Function(3) => (61, "F3"),
        LogicalKey::Function(4) => (62, "F4"),
        LogicalKey::Function(5) => (63, "F5"),
        LogicalKey::Function(6) => (64, "F6"),
        LogicalKey::Function(7) => (65, "F7"),
        LogicalKey::Function(8) => (66, "F8"),
        LogicalKey::Function(9) => (67, "F9"),
        LogicalKey::Function(10) => (68, "F10"),
        LogicalKey::Function(11) => (87, "F11"),
        LogicalKey::Function(12) => (88, "F12"),
        _ => return None,
    })
}

fn upload_xkb_keymap(
    vkbd: &zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
    keymap_text: &str,
) -> Result<(), OsError> {
    let mut bytes = keymap_text.as_bytes().to_vec();
    bytes.push(0); // NUL terminator required by libxkbcommon keymap protocol
    let mut file = create_memfd_file("xkb-keymap", bytes.len())?;
    file.write_all(&bytes)
        .map_err(|e| OsError::Driver(format!("failed writing XKB keymap memfd: {e}")))?;
    let size = u32::try_from(bytes.len())
        .map_err(|_| OsError::Driver("XKB keymap exceeds u32 size".to_owned()))?;
    // format = 1 => WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1
    vkbd.keymap(1, file.as_fd(), size);
    Ok(())
}

/// Commands executed on the persistent Wayland virtual input worker thread so Tokio worker
/// threads never block and emergency key/button releases hit the exact same virtual devices.
enum WlrInputCommand {
    MovePointer {
        point: Point,
        extents: DesktopExtents,
        reply: tokio::sync::oneshot::Sender<Result<(), OsError>>,
    },
    Click {
        point: Point,
        extents: DesktopExtents,
        button: u32,
        double: bool,
        reply: tokio::sync::oneshot::Sender<Result<(), OsError>>,
    },
    Scroll {
        dx: f64,
        dy: f64,
        discrete_x: i32,
        discrete_y: i32,
        reply: tokio::sync::oneshot::Sender<Result<(), OsError>>,
    },
    TypeText {
        text: String,
        reply: tokio::sync::oneshot::Sender<Result<(), OsError>>,
    },
    KeyChord {
        spec: String,
        reply: tokio::sync::oneshot::Sender<Result<(), OsError>>,
    },
    ReleaseInputs {
        inputs: Vec<OwnedHeldInput>,
        reply: tokio::sync::oneshot::Sender<Result<(), OsError>>,
    },
    Shutdown,
}

/// Computes smooth ease-out cubic cursor glide waypoints between `from` and `to`.
///
/// When the distance is small (`<= 16 px`), returns `[to]` directly; otherwise emits
/// `steps` intermediate points ending strictly at `to` so the user visually sees the
/// cursor glide smoothly across the desktop.
pub fn compute_glide_waypoints(from: Point, to: Point, steps: usize) -> Vec<Point> {
    let dx = i64::from(to.x) - i64::from(from.x);
    let dy = i64::from(to.y) - i64::from(from.y);
    let dist_sq = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
    if steps <= 1 || dist_sq <= 16 * 16 {
        return vec![to];
    }
    let count = steps.clamp(2, 16);
    let mut out = Vec::with_capacity(count);
    for i in 1..=count {
        if i == count {
            out.push(to);
        } else {
            #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
            let t = i as f64 / count as f64;
            // Ease-out cubic: starts briskly and settles gently onto the target.
            let ease = 1.0 - (1.0 - t).powi(3);
            #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
            let px = (f64::from(from.x) + (dx as f64) * ease).round() as i32;
            #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
            let py = (f64::from(from.y) + (dy as f64) * ease).round() as i32;
            out.push(Point { x: px, y: py });
        }
    }
    out
}

fn hyprland_dispatch_movecursor(point: Point) -> bool {
    // Hyprland >= 0.57 Lua IPC dispatcher syntax (verified 0px error across multi-monitor setups):
    let lua_cmd = format!(
        "dispatch hl.dsp.cursor.move({{x={},y={}}})",
        point.x, point.y
    );
    if hyprland_ipc_request(&lua_cmd).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok")) {
        return true;
    }
    // Legacy Hyprland <= 0.56 IPC dispatcher syntax:
    let legacy_cmd = format!("dispatch movecursor {} {}", point.x, point.y);
    hyprland_ipc_request(&legacy_cmd).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok"))
}

fn hyprland_glide_movecursor(
    to: Point,
    release_channel: &PriorityReleaseChannel,
    preemption_gate: &PreemptionGate,
    last_synthetic_cursor: &Mutex<Option<(Point, Instant)>>,
) -> Result<(), OsError> {
    let from = query_hyprland_cursor_pos().unwrap_or(to);
    let waypoints = compute_glide_waypoints(from, to, 6);
    let mut any_ok = false;
    for (idx, step_pt) in waypoints.iter().copied().enumerate() {
        if release_channel.is_cancelled() {
            return Err(OsError::Driver(
                "pointer glide preempted by priority release".to_owned(),
            ));
        }
        preemption_gate.on_synthetic_pointer(step_pt, unix_now_ms());
        *last_synthetic_cursor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((step_pt, Instant::now()));
        if hyprland_dispatch_movecursor(step_pt) {
            any_ok = true;
        }
        if idx + 1 < waypoints.len() {
            std::thread::sleep(Duration::from_millis(7));
        }
    }
    if any_ok {
        Ok(())
    } else {
        Err(OsError::Driver("Hyprland IPC movecursor failed".to_owned()))
    }
}

fn wtype_modifier_name(m: KeyModifier) -> &'static str {
    match m {
        KeyModifier::Control => "ctrl",
        KeyModifier::Shift => "shift",
        KeyModifier::Alt => "alt",
        KeyModifier::Meta => "logo",
    }
}

fn wtype_key_name(key: &LogicalKey) -> Option<String> {
    Some(match key {
        LogicalKey::Enter => "Return".to_owned(),
        LogicalKey::Tab => "Tab".to_owned(),
        LogicalKey::Escape => "Escape".to_owned(),
        LogicalKey::Backspace => "BackSpace".to_owned(),
        LogicalKey::Delete => "Delete".to_owned(),
        LogicalKey::Space => "space".to_owned(),
        LogicalKey::Up => "Up".to_owned(),
        LogicalKey::Down => "Down".to_owned(),
        LogicalKey::Left => "Left".to_owned(),
        LogicalKey::Right => "Right".to_owned(),
        LogicalKey::Home => "Home".to_owned(),
        LogicalKey::End => "End".to_owned(),
        LogicalKey::PageUp => "Prior".to_owned(),
        LogicalKey::PageDown => "Next".to_owned(),
        LogicalKey::Function(n) => format!("F{n}"),
        LogicalKey::Char(ch) if ch.is_ascii_alphanumeric() => ch.to_ascii_lowercase().to_string(),
        LogicalKey::Char('+') => "plus".to_owned(),
        LogicalKey::Char('-') => "minus".to_owned(),
        LogicalKey::Char('=') => "equal".to_owned(),
        LogicalKey::Char('[') => "bracketleft".to_owned(),
        LogicalKey::Char(']') => "bracketright".to_owned(),
        LogicalKey::Char(ch) if ch.is_ascii_graphic() => ch.to_string(),
        LogicalKey::Char(_) => return None,
    })
}

/// Safe fallback keyboard chord injection via `/usr/bin/wtype` (zero shell invocation)
/// when `zwp_virtual_keyboard_v1` is unavailable or fails on a Wayland compositor.
fn execute_wtype_chord(chord_spec: &str) -> Result<(), OsError> {
    let chord = parse_key_chord(chord_spec)?;
    let key_name = wtype_key_name(&chord.key).ok_or_else(|| {
        OsError::Driver(format!(
            "wtype cannot represent key in chord '{chord_spec}'"
        ))
    })?;
    let mut args: Vec<String> = Vec::new();
    for &m in &chord.modifiers {
        args.push("-M".to_owned());
        args.push(wtype_modifier_name(m).to_owned());
    }
    args.push("-k".to_owned());
    args.push(key_name);
    for &m in chord.modifiers.iter().rev() {
        args.push("-m".to_owned());
        args.push(wtype_modifier_name(m).to_owned());
    }
    let status = Command::new("wtype")
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| {
            OsError::Driver(format!("wtype chord '{chord_spec}' failed to launch: {e}"))
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(OsError::Driver(format!(
            "wtype chord '{chord_spec}' exited with {status}"
        )))
    }
}

/// Safe fallback text typing via `/usr/bin/wtype -- <text>` (zero shell invocation).
fn execute_wtype_text(text: &str) -> Result<(), OsError> {
    if text.is_empty() {
        return Ok(());
    }
    let status = Command::new("wtype")
        .arg("--")
        .arg(text)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| OsError::Driver(format!("wtype text failed to launch: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(OsError::Driver(format!("wtype text exited with {status}")))
    }
}

/// Persistent background Wayland worker thread owning long-lived `zwlr_virtual_pointer_v1`
/// and `zwp_virtual_keyboard_v1` protocol objects.
struct PersistentWlrInputWorker {
    tx: Mutex<Option<std_mpsc::Sender<WlrInputCommand>>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl PersistentWlrInputWorker {
    fn spawn(
        compositor: WaylandCompositor,
        ledger: Arc<HeldInputLedger>,
        release_channel: Arc<PriorityReleaseChannel>,
        preemption_gate: Arc<PreemptionGate>,
        last_synthetic_cursor: Arc<Mutex<Option<(Point, Instant)>>>,
    ) -> Self {
        let (tx, rx) = std_mpsc::channel::<WlrInputCommand>();
        let handle = std::thread::Builder::new()
            .name("symbiosis-wlr-input".to_owned())
            .spawn(move || {
                wlr_input_worker_loop(
                    compositor,
                    &rx,
                    &ledger,
                    &release_channel,
                    &preemption_gate,
                    &last_synthetic_cursor,
                );
            })
            .ok();
        Self {
            tx: Mutex::new(Some(tx)),
            join_handle: Mutex::new(handle),
        }
    }

    async fn send_command(
        &self,
        make_cmd: impl FnOnce(tokio::sync::oneshot::Sender<Result<(), OsError>>) -> WlrInputCommand,
    ) -> Result<(), OsError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let cmd = make_cmd(reply_tx);
        {
            let guard = self
                .tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(sender) = guard.as_ref() else {
                return Err(OsError::Driver("Wayland input worker shut down".to_owned()));
            };
            sender.send(cmd).map_err(|_| {
                OsError::Driver("Wayland input worker thread disconnected".to_owned())
            })?;
        }
        reply_rx
            .await
            .map_err(|_| OsError::Driver("Wayland input worker dropped reply".to_owned()))?
    }
}

impl Drop for PersistentWlrInputWorker {
    fn drop(&mut self) {
        if let Some(sender) = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = sender.send(WlrInputCommand::Shutdown);
        }
        if let Some(handle) = self
            .join_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

struct PersistentWlrDevices {
    _conn: WlConnection,
    eq: wayland_client::EventQueue<WlrRegistryState>,
    state: WlrRegistryState,
    vp: Option<zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1>,
    vkbd: Option<zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1>,
    xkb_builder: DynamicXkbKeymapBuilder,
    uploaded_gen: Option<u64>,
}

impl PersistentWlrDevices {
    fn connect() -> Result<Self, OsError> {
        let conn = WlConnection::connect_to_env()
            .map_err(|e| OsError::Driver(format!("Wayland connect failed: {e}")))?;
        let mut eq = conn.new_event_queue::<WlrRegistryState>();
        let qh = eq.handle();
        let _ = conn.display().get_registry(&qh, ());
        let mut state = WlrRegistryState::default();
        eq.roundtrip(&mut state)
            .map_err(|e| OsError::Driver(format!("Wayland roundtrip failed: {e}")))?;

        let vp = state
            .virtual_pointer_mgr
            .as_ref()
            .map(|mgr| mgr.create_virtual_pointer(state.seat.as_ref(), &qh, ()));
        let vkbd = match (state.virtual_keyboard_mgr.as_ref(), state.seat.as_ref()) {
            (Some(mgr), Some(seat)) => Some(mgr.create_virtual_keyboard(seat, &qh, ())),
            _ => None,
        };

        let xkb_builder = DynamicXkbKeymapBuilder::new();
        let mut uploaded_gen = None;
        if let Some(ref kbd) = vkbd {
            let km = xkb_builder.render_xkb_v1_keymap();
            if upload_xkb_keymap(kbd, &km).is_ok() {
                let _ = eq.roundtrip(&mut state);
                uploaded_gen = Some(xkb_builder.generation());
            }
        }

        Ok(Self {
            _conn: conn,
            eq,
            state,
            vp,
            vkbd,
            xkb_builder,
            uploaded_gen,
        })
    }

    fn ensure_keymap_current(&mut self) -> Result<(), OsError> {
        let Some(ref kbd) = self.vkbd else {
            return Err(OsError::Unsupported(
                "zwp_virtual_keyboard_manager_v1 unavailable".to_owned(),
            ));
        };
        let keymap_gen = self.xkb_builder.generation();
        if self.uploaded_gen != Some(keymap_gen) {
            let km = self.xkb_builder.render_xkb_v1_keymap();
            upload_xkb_keymap(kbd, &km)?;
            let _ = self.eq.roundtrip(&mut self.state);
            self.uploaded_gen = Some(keymap_gen);
        }
        Ok(())
    }

    fn move_pointer(
        &mut self,
        compositor: WaylandCompositor,
        point: Point,
        extents: DesktopExtents,
        release_channel: &PriorityReleaseChannel,
        preemption_gate: &PreemptionGate,
        last_synthetic_cursor: &Mutex<Option<(Point, Instant)>>,
    ) -> Result<(), OsError> {
        let Some(ref vp) = self.vp else {
            if compositor == WaylandCompositor::Hyprland {
                return hyprland_glide_movecursor(
                    point,
                    release_channel,
                    preemption_gate,
                    last_synthetic_cursor,
                );
            }
            return Err(OsError::Unsupported(
                "zwlr_virtual_pointer_manager_v1 unavailable".to_owned(),
            ));
        };

        let start_pt = if compositor == WaylandCompositor::Hyprland {
            query_hyprland_cursor_pos()
        } else {
            None
        }
        .or_else(|| {
            last_synthetic_cursor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .map(|(p, _)| p)
        })
        .unwrap_or(point);

        let waypoints = compute_glide_waypoints(start_pt, point, 6);
        let w = extents.width.max(1);
        let h = extents.height.max(1);

        for (idx, step_pt) in waypoints.iter().copied().enumerate() {
            if release_channel.is_cancelled() {
                return Err(OsError::Driver(
                    "pointer glide preempted by priority release".to_owned(),
                ));
            }
            preemption_gate.on_synthetic_pointer(step_pt, unix_now_ms());
            *last_synthetic_cursor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((step_pt, Instant::now()));

            let rel_x = step_pt.x.saturating_sub(extents.origin_x).max(0);
            let rel_y = step_pt.y.saturating_sub(extents.origin_y).max(0);
            let x = u32::try_from(rel_x).unwrap_or(0).min(w.saturating_sub(1));
            let y = u32::try_from(rel_y).unwrap_or(0).min(h.saturating_sub(1));
            vp.motion_absolute(now_ms_u32(), x, y, w, h);
            vp.frame();
            if idx + 1 < waypoints.len() {
                let _ = self.eq.flush();
                std::thread::sleep(Duration::from_millis(7));
            } else {
                self.eq
                    .roundtrip(&mut self.state)
                    .map_err(|e| OsError::Driver(format!("virtual pointer move failed: {e}")))?;
            }
        }

        // Verify on Hyprland that the cursor landed pixel-exact (±1 px) at `point`
        // (handles non-rectangular dual-monitor heights like 1920x1080 + 3440x1440 and HiDPI
        // scale factors cleanly, and flushes Wayland pointer focus via roundtrip before any click).
        if compositor == WaylandCompositor::Hyprland
            && let Some(actual) = query_hyprland_cursor_pos()
            && (actual.x.abs_diff(point.x) > 1 || actual.y.abs_diff(point.y) > 1)
        {
            preemption_gate.on_synthetic_pointer(point, unix_now_ms());
            *last_synthetic_cursor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((point, Instant::now()));
            if hyprland_dispatch_movecursor(point) {
                let _ = self.eq.roundtrip(&mut self.state);
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn click(
        &mut self,
        compositor: WaylandCompositor,
        point: Point,
        extents: DesktopExtents,
        button: u32,
        double: bool,
        ledger: &HeldInputLedger,
        release_channel: &PriorityReleaseChannel,
        preemption_gate: &PreemptionGate,
        last_synthetic_cursor: &Mutex<Option<(Point, Instant)>>,
    ) -> Result<(), OsError> {
        self.move_pointer(
            compositor,
            point,
            extents,
            release_channel,
            preemption_gate,
            last_synthetic_cursor,
        )?;
        // Guarantee zero drift between glide landing and button press on Hyprland, and give the
        // target Wayland client ~8ms to process wl_pointer.enter/motion before clicking.
        if compositor == WaylandCompositor::Hyprland
            && let Some(actual) = query_hyprland_cursor_pos()
            && (actual.x.abs_diff(point.x) > 1 || actual.y.abs_diff(point.y) > 1)
        {
            preemption_gate.on_synthetic_pointer(point, unix_now_ms());
            *last_synthetic_cursor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((point, Instant::now()));
            if hyprland_dispatch_movecursor(point) {
                let _ = self.eq.roundtrip(&mut self.state);
            }
        }
        std::thread::sleep(Duration::from_millis(8));
        let Some(ref vp) = self.vp else {
            return Err(OsError::Unsupported(
                "zwlr_virtual_pointer_manager_v1 unavailable".to_owned(),
            ));
        };
        let btn_id = match button {
            BTN_RIGHT => 3u8,
            BTN_MIDDLE => 2u8,
            _ => 1u8,
        };
        let clicks = if double { 2 } else { 1 };
        for i in 0..clicks {
            if release_channel.is_cancelled() {
                break;
            }
            ledger.record_button_down(btn_id);
            vp.button(
                now_ms_u32(),
                button,
                wayland_client::protocol::wl_pointer::ButtonState::Pressed,
            );
            vp.frame();
            let _ = self.eq.roundtrip(&mut self.state);
            vp.button(
                now_ms_u32(),
                button,
                wayland_client::protocol::wl_pointer::ButtonState::Released,
            );
            vp.frame();
            ledger.record_button_up(btn_id);
            let _ = self.eq.roundtrip(&mut self.state);
            if i + 1 < clicks {
                std::thread::sleep(Duration::from_millis(40));
            }
        }
        Ok(())
    }

    fn scroll(
        &mut self,
        dx: f64,
        dy: f64,
        discrete_x: i32,
        discrete_y: i32,
    ) -> Result<(), OsError> {
        use wayland_client::protocol::wl_pointer::{Axis, AxisSource};
        let Some(ref vp) = self.vp else {
            return Err(OsError::Unsupported(
                "zwlr_virtual_pointer_manager_v1 unavailable".to_owned(),
            ));
        };
        let ts = now_ms_u32();
        vp.axis_source(AxisSource::Wheel);
        if dy.abs() > f64::EPSILON || discrete_y != 0 {
            if discrete_y != 0 {
                vp.axis_discrete(ts, Axis::VerticalScroll, dy, discrete_y);
            } else {
                vp.axis(ts, Axis::VerticalScroll, dy);
            }
        }
        if dx.abs() > f64::EPSILON || discrete_x != 0 {
            if discrete_x != 0 {
                vp.axis_discrete(ts, Axis::HorizontalScroll, dx, discrete_x);
            } else {
                vp.axis(ts, Axis::HorizontalScroll, dx);
            }
        }
        vp.frame();
        self.eq
            .roundtrip(&mut self.state)
            .map_err(|e| OsError::Driver(format!("virtual pointer scroll failed: {e}")))?;
        Ok(())
    }

    fn type_text(
        &mut self,
        text: &str,
        ledger: &HeldInputLedger,
        release_channel: &PriorityReleaseChannel,
    ) -> Result<(), OsError> {
        self.ensure_keymap_current()?;

        for ch in text.chars() {
            if release_channel.is_cancelled() {
                break;
            }
            if let Some((evdev, needs_shift)) = us_qwerty_evdev_for_char(ch) {
                let Some(ref kbd) = self.vkbd else {
                    return Err(OsError::Unsupported(
                        "zwp_virtual_keyboard_manager_v1 unavailable".to_owned(),
                    ));
                };
                if needs_shift {
                    let (sh_ev, sh_lbl) = evdev_for_modifier(KeyModifier::Shift);
                    ledger.record_key_down(sh_ev, sh_lbl);
                    kbd.key(now_ms_u32(), sh_ev, 1);
                    kbd.modifiers(modifier_xkb_mask(KeyModifier::Shift), 0, 0, 0);
                }
                let label = format!("U{:04X}", u32::from(ch));
                ledger.record_key_down(evdev, label.clone());
                kbd.key(now_ms_u32(), evdev, 1);
                let _ = self.eq.roundtrip(&mut self.state);
                kbd.key(now_ms_u32(), evdev, 0);
                ledger.record_key_up(evdev, &label);
                if needs_shift {
                    let (sh_ev, sh_lbl) = evdev_for_modifier(KeyModifier::Shift);
                    kbd.key(now_ms_u32(), sh_ev, 0);
                    kbd.modifiers(0, 0, 0, 0);
                    ledger.record_key_up(sh_ev, sh_lbl);
                }
                let _ = self.eq.roundtrip(&mut self.state);
            } else {
                // Non-ASCII Unicode character: allocate rotating spare slot and re-upload keymap if dirty.
                let (_xkb, evdev, dirty) = self.xkb_builder.allocate_unicode_keycode(ch);
                if dirty {
                    self.ensure_keymap_current()?;
                }
                let Some(ref kbd) = self.vkbd else {
                    return Err(OsError::Unsupported(
                        "zwp_virtual_keyboard_manager_v1 unavailable".to_owned(),
                    ));
                };
                let label = format!("U{:04X}", u32::from(ch));
                ledger.record_key_down(evdev, label.clone());
                kbd.key(now_ms_u32(), evdev, 1);
                let _ = self.eq.roundtrip(&mut self.state);
                kbd.key(now_ms_u32(), evdev, 0);
                ledger.record_key_up(evdev, &label);
                let _ = self.eq.roundtrip(&mut self.state);
            }
        }
        Ok(())
    }

    fn key_chord(
        &mut self,
        chord_spec: &str,
        ledger: &HeldInputLedger,
        release_channel: &PriorityReleaseChannel,
    ) -> Result<(), OsError> {
        let chord = parse_key_chord(chord_spec)?;
        if release_channel.is_cancelled() {
            return Err(OsError::Driver(
                "input sequence preempted by priority release".to_owned(),
            ));
        }

        // Resolve primary key BEFORE pressing any modifiers so invalid chords never leak held keys.
        let mut effective_mods = chord.modifiers.clone();
        let (primary_evdev, primary_label) = if let Some((ev, lbl)) =
            evdev_for_logical_key(&chord.key)
        {
            (ev, lbl.to_owned())
        } else if let LogicalKey::Char(ch) = chord.key {
            if ch.is_ascii_alphabetic() {
                // In chords like "Ctrl+C", send Control_L + lowercase 'c' unless Shift was explicitly requested.
                let lower = ch.to_ascii_lowercase();
                let (ev, _) = us_qwerty_evdev_for_char(lower)
                    .ok_or_else(|| OsError::Driver(format!("unmapped ASCII chord char '{ch}'")))?;
                (ev, lower.to_string())
            } else if let Some((ev, needs_shift)) = us_qwerty_evdev_for_char(ch) {
                if needs_shift && !effective_mods.contains(&KeyModifier::Shift) {
                    effective_mods.push(KeyModifier::Shift);
                }
                (ev, ch.to_string())
            } else {
                let (_xkb, ev, _) = self.xkb_builder.allocate_unicode_keycode(ch);
                (ev, ch.to_string())
            }
        } else {
            return Err(OsError::Driver(format!(
                "unsupported logical key in Wayland chord '{chord_spec}'"
            )));
        };

        self.ensure_keymap_current()?;
        let Some(ref kbd) = self.vkbd else {
            return Err(OsError::Unsupported(
                "zwp_virtual_keyboard_manager_v1 unavailable".to_owned(),
            ));
        };

        let mut depressed_mods = 0u32;
        let mut held_mods = Vec::new();
        for &m in &effective_mods {
            if release_channel.is_cancelled() {
                break;
            }
            let (ev, lbl) = evdev_for_modifier(m);
            depressed_mods |= modifier_xkb_mask(m);
            ledger.record_key_down(ev, lbl);
            kbd.key(now_ms_u32(), ev, 1);
            held_mods.push((ev, lbl));
        }

        if !release_channel.is_cancelled() {
            kbd.modifiers(depressed_mods, 0, 0, 0);
            let _ = self.eq.roundtrip(&mut self.state);
            std::thread::sleep(Duration::from_millis(12));

            ledger.record_key_down(primary_evdev, primary_label.clone());
            kbd.key(now_ms_u32(), primary_evdev, 1);
            let _ = self.eq.roundtrip(&mut self.state);
            std::thread::sleep(Duration::from_millis(12));
            kbd.key(now_ms_u32(), primary_evdev, 0);
            ledger.record_key_up(primary_evdev, &primary_label);
        }

        // Always release every modifier pressed in reverse order.
        for (ev, lbl) in held_mods.into_iter().rev() {
            kbd.key(now_ms_u32(), ev, 0);
            ledger.record_key_up(ev, lbl);
        }
        kbd.modifiers(0, 0, 0, 0);
        let _ = self.eq.roundtrip(&mut self.state);
        Ok(())
    }

    fn release_inputs(&mut self, inputs: &[OwnedHeldInput]) {
        if inputs.is_empty() {
            return;
        }
        if let Some(ref kbd) = self.vkbd {
            let mut any_key = false;
            for item in inputs {
                if let OwnedHeldInput::Key { scancode, .. } = item {
                    kbd.key(now_ms_u32(), *scancode, 0);
                    any_key = true;
                }
            }
            if any_key {
                kbd.modifiers(0, 0, 0, 0);
            }
        }
        if let Some(ref vp) = self.vp {
            let mut any_btn = false;
            for item in inputs {
                if let OwnedHeldInput::MouseButton { button } = item {
                    let code = match button {
                        2 => BTN_MIDDLE,
                        3 => BTN_RIGHT,
                        _ => BTN_LEFT,
                    };
                    vp.button(
                        now_ms_u32(),
                        code,
                        wayland_client::protocol::wl_pointer::ButtonState::Released,
                    );
                    any_btn = true;
                }
            }
            if any_btn {
                vp.frame();
            }
        }
        let _ = self.eq.roundtrip(&mut self.state);
    }
}

impl Drop for PersistentWlrDevices {
    fn drop(&mut self) {
        if let Some(vkbd) = self.vkbd.take() {
            vkbd.destroy();
        }
        if let Some(vp) = self.vp.take() {
            vp.destroy();
        }
    }
}

#[allow(clippy::too_many_lines)]
fn wlr_input_worker_loop(
    compositor: WaylandCompositor,
    rx: &std_mpsc::Receiver<WlrInputCommand>,
    ledger: &Arc<HeldInputLedger>,
    release_channel: &Arc<PriorityReleaseChannel>,
    preemption_gate: &Arc<PreemptionGate>,
    last_synthetic_cursor: &Arc<Mutex<Option<(Point, Instant)>>>,
) {
    let mut devices: Option<PersistentWlrDevices> = None;

    while let Ok(cmd) = rx.recv() {
        if matches!(cmd, WlrInputCommand::Shutdown) {
            break;
        }

        if devices.is_none()
            && let Ok(dev) = PersistentWlrDevices::connect()
        {
            devices = Some(dev);
        }

        match cmd {
            WlrInputCommand::MovePointer {
                point,
                extents,
                reply,
            } => {
                let res = match devices.as_mut() {
                    Some(dev) => dev.move_pointer(
                        compositor,
                        point,
                        extents,
                        release_channel,
                        preemption_gate,
                        last_synthetic_cursor,
                    ),
                    None if compositor == WaylandCompositor::Hyprland => hyprland_glide_movecursor(
                        point,
                        release_channel,
                        preemption_gate,
                        last_synthetic_cursor,
                    ),
                    None => Err(OsError::Unsupported(
                        "Wayland virtual pointer unavailable".to_owned(),
                    )),
                };
                if matches!(res, Err(OsError::Driver(_))) {
                    devices = None;
                }
                let _ = reply.send(res);
            }
            WlrInputCommand::Click {
                point,
                extents,
                button,
                double,
                reply,
            } => {
                let res = match devices.as_mut() {
                    Some(dev) => dev.click(
                        compositor,
                        point,
                        extents,
                        button,
                        double,
                        ledger,
                        release_channel,
                        preemption_gate,
                        last_synthetic_cursor,
                    ),
                    None => Err(OsError::Unsupported(
                        "Wayland virtual pointer unavailable".to_owned(),
                    )),
                };
                if matches!(res, Err(OsError::Driver(_))) {
                    devices = None;
                }
                let _ = reply.send(res);
            }
            WlrInputCommand::Scroll {
                dx,
                dy,
                discrete_x,
                discrete_y,
                reply,
            } => {
                let res = match devices.as_mut() {
                    Some(dev) => dev.scroll(dx, dy, discrete_x, discrete_y),
                    None => Err(OsError::Unsupported(
                        "Wayland virtual pointer unavailable".to_owned(),
                    )),
                };
                if matches!(res, Err(OsError::Driver(_))) {
                    devices = None;
                }
                let _ = reply.send(res);
            }
            WlrInputCommand::TypeText { text, reply } => {
                let res = match devices.as_mut() {
                    Some(dev) => dev.type_text(&text, ledger, release_channel),
                    None => Err(OsError::Unsupported(
                        "Wayland virtual keyboard unavailable".to_owned(),
                    )),
                };
                let final_res = match res {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        if matches!(err, OsError::Driver(_)) {
                            devices = None;
                        }
                        execute_wtype_text(&text).or(Err(err))
                    }
                };
                let _ = reply.send(final_res);
            }
            WlrInputCommand::KeyChord { spec, reply } => {
                let res = match devices.as_mut() {
                    Some(dev) => dev.key_chord(&spec, ledger, release_channel),
                    None => Err(OsError::Unsupported(
                        "Wayland virtual keyboard unavailable".to_owned(),
                    )),
                };
                let final_res = match res {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        if matches!(err, OsError::Driver(_)) {
                            devices = None;
                        }
                        execute_wtype_chord(&spec).or(Err(err))
                    }
                };
                let _ = reply.send(final_res);
            }
            WlrInputCommand::ReleaseInputs { inputs, reply } => {
                if let Some(dev) = devices.as_mut() {
                    dev.release_inputs(&inputs);
                }
                let _ = reply.send(Ok(()));
            }
            WlrInputCommand::Shutdown => break,
        }
    }
}

/// Linux `struct input_event` layout on 64-bit / 32-bit Linux matching `libc::timeval`.
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxInputEvent {
    tv_sec: libc::time_t,
    tv_usec: libc::suseconds_t,
    ev_type: u16,
    code: u16,
    value: i32,
}

#[repr(C)]
#[derive(Default)]
struct EvdevInputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

/// Checks whether an evdev device name or bus type belongs to a virtual/injected device that
/// must be excluded from physical preemption monitoring.
pub fn is_virtual_evdev_device(bustype: u16, name: &str) -> bool {
    if bustype == BUS_VIRTUAL {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    lower.contains("virtual")
        || lower.contains("uinput")
        || lower.contains("ydotool")
        || lower.contains("symbiosis")
        || lower.contains("wlr")
        || lower.contains("xdotool")
}

#[allow(unsafe_code)]
fn open_physical_evdev_devices() -> Vec<File> {
    // ioctl request numbers for EVIOCGID and EVIOCGNAME(256) on Linux.
    // _IOR('E', 0x02, struct input_id) = 0x8008_4502
    // _IOR('E', 0x06, 256) = 0x8100_4506
    const EVIOCGID: libc::c_ulong = 0x8008_4502;
    const EVIOCGNAME_256: libc::c_ulong = 0x8100_4506;

    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir("/dev/input") else {
        return files;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("event") {
            continue;
        }
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(entry.path())
        else {
            continue;
        };

        let mut id = EvdevInputId::default();
        let mut dev_name = [0u8; 256];
        // SAFETY: `file` is a valid evdev fd; `id` and `dev_name` match EVIOCGID/EVIOCGNAME sizes.
        unsafe {
            let _ = libc::ioctl(file.as_raw_fd(), EVIOCGID as _, &raw mut id);
            let _ = libc::ioctl(file.as_raw_fd(), EVIOCGNAME_256 as _, dev_name.as_mut_ptr());
        }
        let end = dev_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(dev_name.len());
        let name_utf8 = String::from_utf8_lossy(&dev_name[..end]);
        if is_virtual_evdev_device(id.bustype, &name_utf8) {
            continue;
        }
        files.push(file);
    }
    files
}

/// Spawns a live Wayland physical preemption monitor:
/// 1. Reads `/dev/input/event*` (excluding virtual/uinput devices) via `poll()` for `<5 ms`
///    hardware mouse takeover (`PreemptionGate` / `MotionRing`) and `Esc x2` (`DoubleEscapeDetector`).
/// 2. Falls back to Hyprland IPC `j/cursorpos` polling when `/dev/input` is not readable
///    (filtering out synthetic pointer moves).
///
/// Only fires when `preemption_gate` is armed for an active execution turn; moving the mouse
/// while idle or clicking the Studio "Run" button never causes false-positive preemption.
#[allow(unsafe_code, clippy::too_many_lines)]
fn spawn_wayland_preemption_thread(
    compositor: WaylandCompositor,
    preemption_gate: Arc<PreemptionGate>,
    release_channel: Arc<PriorityReleaseChannel>,
    last_synthetic_cursor: Arc<Mutex<Option<(Point, Instant)>>>,
    stop_flag: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("symbiosis-wl-preempt".to_owned())
        .spawn(move || {
            let mut evdev_files = open_physical_evdev_devices();
            if !evdev_files.is_empty() {
                let mut cursor_x = 0i32;
                let mut cursor_y = 0i32;
                let mut pollfds: Vec<libc::pollfd> = evdev_files
                    .iter()
                    .map(|f| libc::pollfd {
                        fd: f.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    })
                    .collect();

                let mut ev_buf = [0u8; std::mem::size_of::<LinuxInputEvent>() * 16];
                while !stop_flag.load(Ordering::Relaxed) {
                    // SAFETY: `pollfds` points to valid open fds for the duration of `poll`.
                    let rc = unsafe {
                        libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 50)
                    };
                    if rc <= 0 {
                        continue;
                    }
                    for (idx, pfd) in pollfds.iter_mut().enumerate() {
                        if (pfd.revents & libc::POLLIN) == 0 {
                            continue;
                        }
                        pfd.revents = 0;
                        let Ok(n) = evdev_files[idx].read(&mut ev_buf) else {
                            continue;
                        };
                        let ev_size = std::mem::size_of::<LinuxInputEvent>();
                        let count = n / ev_size;
                        let mut moved = false;
                        for i in 0..count {
                            // SAFETY: `ev_buf` contains `count` kernel-written `LinuxInputEvent`s.
                            let ev = unsafe {
                                std::ptr::read_unaligned(
                                    ev_buf.as_ptr().add(i * ev_size).cast::<LinuxInputEvent>(),
                                )
                            };
                            match ev.ev_type {
                                EV_REL => match ev.code {
                                    REL_X => {
                                        cursor_x = cursor_x.saturating_add(ev.value);
                                        moved = true;
                                    }
                                    REL_Y => {
                                        cursor_y = cursor_y.saturating_add(ev.value);
                                        moved = true;
                                    }
                                    _ => {}
                                },
                                EV_ABS => match ev.code {
                                    ABS_X => {
                                        cursor_x = ev.value;
                                        moved = true;
                                    }
                                    ABS_Y => {
                                        cursor_y = ev.value;
                                        moved = true;
                                    }
                                    _ => {}
                                },
                                EV_KEY
                                    if ev.code == KEY_ESC
                                        && ev.value == 1
                                        && preemption_gate
                                            .on_physical_escape(Instant::now())
                                            .is_some() =>
                                {
                                    release_channel.trigger_release();
                                }
                                _ => {}
                            }
                        }
                        if moved && preemption_gate.is_armed() {
                            let is_recent_synthetic = last_synthetic_cursor
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_some_and(|(_, ts)| ts.elapsed() < Duration::from_millis(150));
                            if !is_recent_synthetic {
                                let pt = Point {
                                    x: cursor_x,
                                    y: cursor_y,
                                };
                                if preemption_gate
                                    .on_physical_pointer(pt, unix_now_ms(), 1_000)
                                    .is_some()
                                {
                                    release_channel.trigger_release();
                                }
                            }
                        }
                    }
                }
                return;
            }

            // Fallback: when /dev/input/event* is not readable, poll Hyprland cursor position
            // over the compositor socket ONLY while armed so physical mouse takeover fires live
            // during active execution without ever false-triggering while idle.
            if compositor == WaylandCompositor::Hyprland && hyprland_socket_path().is_some() {
                let mut last_seen: Option<Point> = None;
                let mut was_armed = false;
                while !stop_flag.load(Ordering::Relaxed) {
                    let armed = preemption_gate.is_armed();
                    if !armed {
                        was_armed = false;
                        last_seen = None;
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    if let Some(pt) = query_hyprland_cursor_pos() {
                        if !was_armed {
                            was_armed = true;
                            last_seen = Some(pt);
                            preemption_gate.anchor_baseline(pt, unix_now_ms());
                        } else if last_seen != Some(pt) {
                            last_seen = Some(pt);
                            let now_ms = unix_now_ms();
                            let is_synthetic = preemption_gate.is_synthetic_suppressed(now_ms) || {
                                let guard = last_synthetic_cursor
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.is_some_and(|(s_pt, ts)| {
                                    ts.elapsed() < Duration::from_millis(180)
                                        && s_pt.x.abs_diff(pt.x) <= 12
                                        && s_pt.y.abs_diff(pt.y) <= 12
                                })
                            };
                            if is_synthetic {
                                preemption_gate.anchor_baseline(pt, now_ms);
                            } else if preemption_gate
                                .on_physical_pointer(pt, now_ms, 4_000)
                                .is_some()
                            {
                                release_channel.trigger_release();
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        })
        .ok()
}

/// Input backend preference selected for a Wayland compositor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaylandInputStrategy {
    /// Use native wlroots virtual input protocols (`zwlr_virtual_pointer_v1` /
    /// `zwp_virtual_keyboard_v1`) first; only fall back to `xdg-desktop-portal`
    /// `RemoteDesktop` if the compositor does not advertise wlroots virtual input globals.
    WlrVirtualInputFirst,
    /// Use `xdg-desktop-portal` `RemoteDesktop` directly (GNOME / KDE where wlroots
    /// virtual input protocols are absent).
    PortalRemoteDesktop,
}

/// Selects the preferred Wayland input injection strategy for `compositor`.
pub const fn select_wayland_input_strategy(compositor: WaylandCompositor) -> WaylandInputStrategy {
    match compositor {
        WaylandCompositor::Hyprland
        | WaylandCompositor::Sway
        | WaylandCompositor::WlrootsOther
        | WaylandCompositor::Unknown => WaylandInputStrategy::WlrVirtualInputFirst,
        WaylandCompositor::Gnome | WaylandCompositor::Kde => {
            WaylandInputStrategy::PortalRemoteDesktop
        }
    }
}

/// Parses a Symbiosis `ActionKind::Scroll` payload using the canonical cross-OS parser
/// (`dy > 0` = down, `dx > 0` = right).
pub fn parse_wayland_scroll_delta(payload: Option<&str>) -> (f64, f64, i32, i32) {
    let s = parse_scroll_payload(payload);
    (s.dx, s.dy, s.ticks_x, s.ticks_y)
}

/// First-class Linux Wayland [`DesktopDriver`].
pub struct WaylandDesktopDriver {
    compositor: WaylandCompositor,
    session: LinuxSessionInfo,
    portal: XdgPortalClient,
    atspi: AtSpiDriver,
    epoch: AtomicU64,
    last_grid: Mutex<Option<LumaGrid>>,
    last_raw_capture: Mutex<Option<CachedWaylandCapture>>,
    desktop_extents: Mutex<DesktopExtents>,
    ledger: Arc<HeldInputLedger>,
    release_channel: Arc<PriorityReleaseChannel>,
    wlr_worker: PersistentWlrInputWorker,
    preemption_gate: Arc<PreemptionGate>,
    last_synthetic_cursor: Arc<Mutex<Option<(Point, Instant)>>>,
    preempt_stop: Arc<AtomicBool>,
    preempt_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl WaylandDesktopDriver {
    /// Connects to the active Wayland session, discovers multi-monitor logical extents,
    /// starts the persistent virtual-input worker, and spawns live hardware preemption monitoring.
    pub fn connect(
        compositor: WaylandCompositor,
        session: LinuxSessionInfo,
    ) -> Result<Self, OsError> {
        let mut extents = DesktopExtents::default();
        if let Ok(conn) = WlConnection::connect_to_env() {
            let mut eq = conn.new_event_queue::<WlrRegistryState>();
            let qh = eq.handle();
            let _ = conn.display().get_registry(&qh, ());
            let mut st = WlrRegistryState::default();
            if eq.roundtrip(&mut st).is_ok() {
                let _ = eq.roundtrip(&mut st);
                if let Some(ex) = st.logical_desktop_extents() {
                    extents = ex;
                }
            }
        } else if session.wayland_display.is_none() {
            return Err(OsError::Driver(
                "Wayland session detected in env, but WAYLAND_DISPLAY socket could not be opened"
                    .to_owned(),
            ));
        }

        if let Some(ipc_extents) = query_compositor_snapshot(compositor).extents {
            extents = ipc_extents;
        }

        let ledger = Arc::new(HeldInputLedger::with_default_journal());
        let release_channel = Arc::new(PriorityReleaseChannel::new());
        let preemption_gate = Arc::new(PreemptionGate::new());
        let last_synthetic_cursor = Arc::new(Mutex::new(None));
        let preempt_stop = Arc::new(AtomicBool::new(false));

        let wlr_worker = PersistentWlrInputWorker::spawn(
            compositor,
            Arc::clone(&ledger),
            Arc::clone(&release_channel),
            Arc::clone(&preemption_gate),
            Arc::clone(&last_synthetic_cursor),
        );

        let preempt_thread = spawn_wayland_preemption_thread(
            compositor,
            Arc::clone(&preemption_gate),
            Arc::clone(&release_channel),
            Arc::clone(&last_synthetic_cursor),
            Arc::clone(&preempt_stop),
        );

        Ok(Self {
            compositor,
            session,
            portal: XdgPortalClient::with_separate_stores(
                PortalRestoreTokenStore::default_screencast(),
                PortalRestoreTokenStore::default_remote_desktop(),
            ),
            atspi: AtSpiDriver::new(),
            epoch: AtomicU64::new(0),
            last_grid: Mutex::new(None),
            last_raw_capture: Mutex::new(None),
            desktop_extents: Mutex::new(extents),
            ledger,
            release_channel,
            wlr_worker,
            preemption_gate,
            last_synthetic_cursor,
            preempt_stop,
            preempt_thread: Mutex::new(preempt_thread),
        })
    }

    pub fn compositor(&self) -> WaylandCompositor {
        self.compositor
    }

    pub fn session_info(&self) -> &LinuxSessionInfo {
        &self.session
    }

    /// Feeds an external physical pointer sample into the Wayland preemption gate.
    pub fn record_physical_pointer(&self, point: Point, timestamp_ms: u64) {
        if self
            .preemption_gate
            .on_physical_pointer(point, timestamp_ms, 1_000)
            .is_some()
        {
            self.release_channel.trigger_release();
        }
    }

    /// Feeds a physical Escape key press into the Wayland `Esc x2` detector.
    pub fn record_physical_escape(&self, now: Instant) {
        if self.preemption_gate.on_physical_escape(now).is_some() {
            self.release_channel.trigger_release();
        }
    }

    fn current_extents(&self) -> DesktopExtents {
        *self
            .desktop_extents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn capture_masked_raw_frame(
        &self,
    ) -> Result<
        (
            RawWaylandFrame,
            Vec<Rect>,
            CompositorSnapshot,
            Vec<ControlNode>,
        ),
        OsError,
    > {
        let compositor = self.compositor;
        if !compositor.is_wlroots() {
            return Err(OsError::Unsupported(
                "xdg-desktop-portal ScreenCast PipeWire frame reader is not implemented on non-wlroots Wayland compositors"
                    .to_owned(),
            ));
        }

        // Overlap AT-SPI2 accessibility lookup and wlroots screencopy + Hyprland IPC concurrently!
        let screencopy_task = tokio::task::spawn_blocking(move || {
            let snap = query_compositor_snapshot(compositor);
            let preferred_output = snap.focused_monitor_name.as_deref();
            let fallback_bounds = snap.focused_monitor_bounds;
            let frame = match capture_via_wlr_screencopy(preferred_output) {
                Ok(f) => f,
                Err(OsError::Unsupported(_)) => {
                    capture_via_grim(preferred_output, fallback_bounds)?
                }
                Err(err) => return Err(err),
            };
            Ok::<_, OsError>((frame, snap))
        });
        let (atspi_res, capture_join_res) =
            tokio::join!(self.atspi.focused_controls(), screencopy_task);
        let raw_controls = atspi_res.unwrap_or_default();
        let (mut raw, snap) = capture_join_res
            .map_err(|e| OsError::Driver(format!("Wayland capture task panicked: {e}")))??;

        // Authoritative logical bounds of the captured monitor (accounts for Hyprland multi-monitor
        // layout offsets and HiDPI scale/transform).
        if let Some(ref mon_name) = snap.focused_monitor_name {
            raw.monitor_name = Some(mon_name.clone());
        }
        if let Some(mon_bounds) = snap.focused_monitor_bounds {
            raw.origin_x = mon_bounds.x;
            raw.origin_y = mon_bounds.y;
            raw.logical_width = mon_bounds.width.max(1);
            raw.logical_height = mon_bounds.height.max(1);
        }
        let origin_x = raw.origin_x;
        let origin_y = raw.origin_y;
        let logical_w = raw.logical_width.max(1);
        let logical_h = raw.logical_height.max(1);

        // Translate window-local AT-SPI2 controls into global logical desktop coordinates so
        // `ui_elements` and hit-testing align across both monitors.
        let controls: Vec<ControlNode> = raw_controls
            .into_iter()
            .map(|mut c| {
                c.bounds = translate_wayland_atspi_rect(c.bounds, snap.active_window_bounds);
                c
            })
            .collect();

        // Global logical blackout rects (for policy hit-testing against logical desktop points).
        let mut blackout_rects_global: Vec<Rect> = password_blackout_rects(&controls);
        blackout_rects_global.extend(snap.excluded_rects.iter().copied());

        // Convert logical desktop blackout rects into physical buffer coordinates on `raw.pixels`.
        let scale_x = f64::from(raw.width) / f64::from(logical_w);
        let scale_y = f64::from(raw.height) / f64::from(logical_h);
        let blackout_rects_phys: Vec<Rect> = blackout_rects_global
            .iter()
            .map(|r| {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                Rect {
                    x: (f64::from(r.x.saturating_sub(origin_x)) * scale_x).floor() as i32,
                    y: (f64::from(r.y.saturating_sub(origin_y)) * scale_y).floor() as i32,
                    width: (f64::from(r.width) * scale_x).ceil().max(1.0) as u32,
                    height: (f64::from(r.height) * scale_y).ceil().max(1.0) as u32,
                }
            })
            .collect();

        if raw.is_rgb3 {
            blackout_rgb_rects(&mut raw.pixels, raw.width, raw.height, &blackout_rects_phys);
        } else {
            blackout_bgra_rects(
                &mut raw.pixels,
                raw.width,
                raw.height,
                raw.stride,
                &blackout_rects_phys,
            );
        }

        if let Some(ex) = snap.extents {
            *self
                .desktop_extents
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = ex;
        } else {
            let mut ex = self
                .desktop_extents
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ex.width = raw.logical_width;
            ex.height = raw.logical_height;
        }

        *self
            .last_raw_capture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedWaylandCapture {
            captured_at: Instant::now(),
            raw: raw.clone(),
            controls: controls.clone(),
            open_windows: snap.open_windows.clone(),
        });

        Ok((raw, blackout_rects_global, snap, controls))
    }

    fn invalidate_capture_cache(&self) {
        *self
            .last_raw_capture
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    async fn execute_portal_click(
        &self,
        point: Point,
        button: u32,
        double: bool,
    ) -> Result<(), OsError> {
        *self
            .last_synthetic_cursor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((point, Instant::now()));
        self.portal
            .notify_pointer_motion_absolute(f64::from(point.x), f64::from(point.y))
            .await?;
        let portal_btn = i32::try_from(button).unwrap_or(0x110);
        let btn_id = match button {
            BTN_RIGHT => 3u8,
            BTN_MIDDLE => 2u8,
            _ => 1u8,
        };
        let clicks = if double { 2 } else { 1 };
        for i in 0..clicks {
            if self.release_channel.is_cancelled() {
                break;
            }
            self.ledger.record_button_down(btn_id);
            let press_res = self.portal.notify_pointer_button(portal_btn, true).await;
            let rel_res = self.portal.notify_pointer_button(portal_btn, false).await;
            self.ledger.record_button_up(btn_id);
            press_res?;
            rel_res?;
            if i + 1 < clicks {
                self.release_channel
                    .cancellable_sleep(Duration::from_millis(40))
                    .await?;
            }
        }
        Ok(())
    }

    async fn execute_portal_text(&self, text: &str) -> Result<(), OsError> {
        for ch in text.chars() {
            if self.release_channel.is_cancelled() {
                break;
            }
            let ks_u32 = unicode_to_x11_keysym(ch);
            let keysym = i32::try_from(ks_u32).unwrap_or(0);
            let label = format!("U{:04X}", u32::from(ch));
            self.ledger.record_key_down(ks_u32, label.clone());
            let press_res = self.portal.notify_keyboard_keysym(keysym, true).await;
            let rel_res = self.portal.notify_keyboard_keysym(keysym, false).await;
            self.ledger.record_key_up(ks_u32, &label);
            press_res?;
            rel_res?;
        }
        Ok(())
    }

    async fn execute_portal_chord(&self, spec: &str) -> Result<(), OsError> {
        let chord = parse_key_chord(spec)?;
        let primary_ks_u32 = match chord.key {
            LogicalKey::Char(ch) if ch.is_ascii_alphabetic() => {
                unicode_to_x11_keysym(ch.to_ascii_lowercase())
            }
            ref other => logical_key_to_x11_keysym(other),
        };
        let primary_ks = i32::try_from(primary_ks_u32).unwrap_or(0);

        let mut held_mods = Vec::new();
        let mut first_err: Option<OsError> = None;

        for &m in &chord.modifiers {
            if self.release_channel.is_cancelled() {
                break;
            }
            let ks = keysym_for_modifier(m);
            let ks_u32 = u32::try_from(ks).unwrap_or(0);
            let (_, lbl) = evdev_for_modifier(m);
            self.ledger.record_key_down(ks_u32, lbl);
            if let Err(err) = self.portal.notify_keyboard_keysym(ks, true).await {
                self.ledger.record_key_up(ks_u32, lbl);
                first_err = Some(err);
                break;
            }
            held_mods.push((ks, ks_u32, lbl));
        }

        if first_err.is_none() && !self.release_channel.is_cancelled() {
            self.ledger.record_key_down(primary_ks_u32, spec);
            if let Err(err) = self.portal.notify_keyboard_keysym(primary_ks, true).await {
                first_err = Some(err);
            }
            let _ = self.portal.notify_keyboard_keysym(primary_ks, false).await;
            self.ledger.record_key_up(primary_ks_u32, spec);
        }

        for (ks, ks_u32, lbl) in held_mods.into_iter().rev() {
            let _ = self.portal.notify_keyboard_keysym(ks, false).await;
            self.ledger.record_key_up(ks_u32, lbl);
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    async fn release_portal_inputs(&self, inputs: &[OwnedHeldInput]) {
        if inputs.is_empty() || !self.portal.has_active_remote_desktop_session().await {
            return;
        }
        for item in inputs {
            match item {
                OwnedHeldInput::Key { scancode, .. } => {
                    if let Ok(ks) = i32::try_from(*scancode) {
                        let _ = self.portal.notify_keyboard_keysym(ks, false).await;
                    }
                }
                OwnedHeldInput::MouseButton { button } => {
                    let code = match button {
                        2 => BTN_MIDDLE,
                        3 => BTN_RIGHT,
                        _ => BTN_LEFT,
                    };
                    if let Ok(b) = i32::try_from(code) {
                        let _ = self.portal.notify_pointer_button(b, false).await;
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn focus_window(&self, action: &Action) -> Result<(), OsError> {
        let app = action
            .target
            .as_ref()
            .map(|t| t.app_name.trim())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                action
                    .payload
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                OsError::Driver("FocusWindow requires target app_name or payload".to_owned())
            })?
            .to_owned();
        let window_id = action
            .target
            .as_ref()
            .map(|t| t.window_id.trim().to_owned())
            .filter(|s| !s.is_empty());
        let compositor = self.compositor;
        let preemption_gate = Arc::clone(&self.preemption_gate);
        let last_synthetic_cursor = Arc::clone(&self.last_synthetic_cursor);

        tokio::task::spawn_blocking(move || match compositor {
            WaylandCompositor::Hyprland => {
                let monitors_json = hyprland_ipc_request("j/monitors");
                if let Some(addr) = window_id.as_deref().and_then(|id| id.strip_prefix("hypr:")) {
                    let client_match = hyprland_ipc_request("j/clients")
                        .as_deref()
                        .and_then(|cj| {
                            find_hyprland_client_by_address(cj, monitors_json.as_deref(), addr)
                        })
                        .unwrap_or_else(|| HyprlandClientMatch {
                            address: addr.to_owned(),
                            class: app.clone(),
                            title: String::new(),
                            monitor_name: None,
                            workspace_id: None,
                            workspace_active_on_monitor: true,
                            bounds: None,
                            focus_history_id: 0,
                        });
                    return focus_hyprland_client_verified(
                        &client_match,
                        &app,
                        &preemption_gate,
                        &last_synthetic_cursor,
                    );
                }
                let sanitized: String = app
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
                    .collect();
                if sanitized.is_empty() {
                    return Err(OsError::Driver("invalid window focus target".to_owned()));
                }
                if let Some(clients_json) = hyprland_ipc_request("j/clients") {
                    if let Some(client_match) = match_hyprland_client_from_json(
                        &clients_json,
                        monitors_json.as_deref(),
                        &sanitized,
                    ) {
                        return focus_hyprland_client_verified(
                            &client_match,
                            &sanitized,
                            &preemption_gate,
                            &last_synthetic_cursor,
                        );
                    }
                    return Err(OsError::Driver(format!(
                        "Hyprland has no open window matching '{sanitized}'"
                    )));
                }
                // Fallback when `j/clients` is unavailable: try Hyprland 0.57+ Lua IPC first,
                // then legacy `dispatch focuswindow` syntax for older Hyprland releases.
                for selector in [
                    format!("class:^(?i){sanitized}$"),
                    format!("class:^(?i).*{sanitized}.*$"),
                    format!("title:^(?i).*{sanitized}.*$"),
                ] {
                    if hyprland_dispatch_focus_selector(&selector)
                        && hyprland_ipc_request("j/activewindow")
                            .is_some_and(|raw| hyprland_active_window_matches_app(&raw, &sanitized))
                    {
                        return Ok(());
                    }
                }
                Err(OsError::Driver(format!(
                    "Hyprland could not focus window matching '{sanitized}'"
                )))
            }
            WaylandCompositor::Sway => {
                let sanitized: String = app
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    .collect();
                if sanitized.is_empty() {
                    return Err(OsError::Driver(
                        "invalid Sway window focus target".to_owned(),
                    ));
                }
                let cmd = format!("[app_id=\"(?i){sanitized}\"] focus");
                if sway_ipc_request(0, &cmd).is_some() {
                    Ok(())
                } else {
                    Err(OsError::Driver(format!(
                        "Sway IPC could not focus '{sanitized}'"
                    )))
                }
            }
            _ => Err(OsError::Unsupported(format!(
                "FocusWindow is not supported on Wayland compositor {compositor:?}"
            ))),
        })
        .await
        .map_err(|e| OsError::Driver(format!("FocusWindow task panicked: {e}")))?
    }
}

impl Drop for WaylandDesktopDriver {
    fn drop(&mut self) {
        self.preempt_stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self
            .preempt_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

#[allow(clippy::too_many_lines)]
#[async_trait]
impl CaptureDriver for WaylandDesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let (raw, blackout_rects, snap, controls) = self.capture_masked_raw_frame().await?;

        let grid = if raw.is_rgb3 {
            LumaGrid::from_rgb(&raw.pixels, raw.width, raw.height)
        } else {
            LumaGrid::from_bgra(&raw.pixels, raw.width, raw.height, raw.stride)
        };

        let dirty_rects = {
            let mut prev_guard = self
                .last_grid
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dirty = prev_guard
                .as_ref()
                .map(|prev| grid.dirty_rects(prev, raw.width, raw.height, 6))
                .unwrap_or_default();
            *prev_guard = Some(grid.clone());
            dirty
        };

        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let active_window_id = snap
            .active_window_id
            .or_else(|| controls.first().map(|c| c.window_id.clone()))
            .unwrap_or_else(|| "wayland-active".to_owned());
        let active_app_name = snap
            .active_app_name
            .unwrap_or_else(|| format!("{:?}", self.compositor));
        let active_window_title = snap.active_window_title.unwrap_or_default();

        let monitor_bounds = Some(Rect {
            x: raw.origin_x,
            y: raw.origin_y,
            width: raw.logical_width.max(1),
            height: raw.logical_height.max(1),
        });

        Ok(CapturedFrame {
            signature: FrameSignature {
                epoch,
                width: raw.width,
                height: raw.height,
                pixel_hash: grid.sha256_hex(),
                dirty_rects,
                captured_at_ms: unix_now_ms(),
            },
            blackout_rects,
            active_window_id,
            active_app_name,
            active_window_title,
            monitor_name: raw.monitor_name.or(snap.focused_monitor_name),
            monitor_bounds,
            visible_windows: snap.visible_windows,
            all_visible_windows: snap.all_visible_windows,
        })
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        self.encode_cached_or_fresh_jpeg(PLANNER_JPEG_MAX_WIDTH, PLANNER_JPEG_QUALITY)
            .await
    }

    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        self.encode_cached_or_fresh_jpeg(LIVE_STREAM_JPEG_MAX_WIDTH, LIVE_STREAM_JPEG_QUALITY)
            .await
    }

    async fn capture_masked_region_jpeg(
        &self,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        let cached_raw = {
            let guard = self
                .last_raw_capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .filter(|c| c.captured_at.elapsed() <= CAPTURE_CACHE_TTL)
                .map(|c| c.raw.clone())
        };
        let raw = match cached_raw {
            Some(r) => r,
            None => self.capture_masked_raw_frame().await?.0,
        };
        encode_wayland_region_from_raw(raw, region, max_width, quality).await
    }

    async fn capture_monitor_region_jpeg(
        &self,
        monitor_name: Option<&str>,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        let wanted = monitor_name.map(str::trim).filter(|s| !s.is_empty());
        let cached_matches = {
            let guard = self
                .last_raw_capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .filter(|c| c.captured_at.elapsed() <= CAPTURE_CACHE_TTL)
                .filter(|c| match (wanted, c.raw.monitor_name.as_deref()) {
                    (None, _) => true,
                    (Some(w), Some(cached_mon)) => w.eq_ignore_ascii_case(cached_mon),
                    (Some(_), None) => false,
                })
                .map(|c| c.raw.clone())
        };
        if let Some(raw) = cached_matches {
            return encode_wayland_region_from_raw(raw, region, max_width, quality).await;
        }
        let Some(target_mon) = wanted.map(str::to_owned) else {
            return self
                .capture_masked_region_jpeg(region, max_width, quality)
                .await;
        };

        let compositor = self.compositor;
        if !compositor.is_wlroots() {
            return Ok(None);
        }
        let raw = tokio::task::spawn_blocking(move || {
            let snap = query_compositor_snapshot(compositor);
            // Resolve authoritative monitor logical bounds from Hyprland/Sway snapshot if available.
            let target_mon_bounds = snap
                .all_visible_windows
                .iter()
                .find(|w| {
                    w.monitor_name
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(&target_mon))
                })
                .and_then(|w| w.monitor_bounds)
                .or_else(|| {
                    if compositor == WaylandCompositor::Hyprland
                        && let Some(monitors_raw) = hyprland_ipc_request("j/monitors")
                        && let Ok(monitors) =
                            serde_json::from_str::<Vec<serde_json::Value>>(&monitors_raw)
                    {
                        for m in monitors {
                            if m.get("name")
                                .and_then(serde_json::Value::as_str)
                                .is_some_and(|n| n.eq_ignore_ascii_case(&target_mon))
                            {
                                #[allow(clippy::cast_possible_truncation)]
                                let x = m.get("x").and_then(serde_json::Value::as_i64).unwrap_or(0)
                                    as i32;
                                #[allow(clippy::cast_possible_truncation)]
                                let y = m.get("y").and_then(serde_json::Value::as_i64).unwrap_or(0)
                                    as i32;
                                let raw_w = m
                                    .get("width")
                                    .and_then(serde_json::Value::as_f64)
                                    .unwrap_or(1920.0);
                                let raw_h = m
                                    .get("height")
                                    .and_then(serde_json::Value::as_f64)
                                    .unwrap_or(1080.0);
                                let scale = m
                                    .get("scale")
                                    .and_then(serde_json::Value::as_f64)
                                    .filter(|&s| s > 0.0)
                                    .unwrap_or(1.0);
                                let transform = m
                                    .get("transform")
                                    .and_then(serde_json::Value::as_i64)
                                    .unwrap_or(0);
                                let (pw, ph) = if transform % 2 == 1 {
                                    (raw_h, raw_w)
                                } else {
                                    (raw_w, raw_h)
                                };
                                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                                return Some(Rect {
                                    x,
                                    y,
                                    width: (pw / scale).round().max(1.0) as u32,
                                    height: (ph / scale).round().max(1.0) as u32,
                                });
                            }
                        }
                    }
                    None
                });

            let mut frame = match capture_via_wlr_screencopy(Some(&target_mon)) {
                Ok(f) => f,
                Err(OsError::Unsupported(_)) => {
                    capture_via_grim(Some(&target_mon), target_mon_bounds)?
                }
                Err(err) => return Err(err),
            };
            frame.monitor_name = Some(target_mon);
            if let Some(mb) = target_mon_bounds {
                frame.origin_x = mb.x;
                frame.origin_y = mb.y;
                frame.logical_width = mb.width.max(1);
                frame.logical_height = mb.height.max(1);
            }

            // Apply self-PID and password-vault window blackouts on the captured monitor!
            let logical_w = frame.logical_width.max(1);
            let logical_h = frame.logical_height.max(1);
            let scale_x = f64::from(frame.width) / f64::from(logical_w);
            let scale_y = f64::from(frame.height) / f64::from(logical_h);
            let blackout_phys: Vec<Rect> = snap
                .excluded_rects
                .iter()
                .map(|r| {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    Rect {
                        x: (f64::from(r.x.saturating_sub(frame.origin_x)) * scale_x).floor() as i32,
                        y: (f64::from(r.y.saturating_sub(frame.origin_y)) * scale_y).floor() as i32,
                        width: (f64::from(r.width) * scale_x).ceil().max(1.0) as u32,
                        height: (f64::from(r.height) * scale_y).ceil().max(1.0) as u32,
                    }
                })
                .collect();
            if frame.is_rgb3 {
                blackout_rgb_rects(&mut frame.pixels, frame.width, frame.height, &blackout_phys);
            } else {
                blackout_bgra_rects(
                    &mut frame.pixels,
                    frame.width,
                    frame.height,
                    frame.stride,
                    &blackout_phys,
                );
            }
            Ok::<_, OsError>(frame)
        })
        .await
        .map_err(|e| OsError::Driver(format!("cross-monitor capture task panicked: {e}")))??;

        encode_wayland_region_from_raw(raw, region, max_width, quality).await
    }
}

async fn encode_wayland_region_from_raw(
    raw: RawWaylandFrame,
    region: Rect,
    max_width: u32,
    quality: u8,
) -> Result<Option<Vec<u8>>, OsError> {
    let logical_w = raw.logical_width.max(1);
    let logical_h = raw.logical_height.max(1);
    let scale_x = f64::from(raw.width) / f64::from(logical_w);
    let scale_y = f64::from(raw.height) / f64::from(logical_h);

    let mon_right = raw
        .origin_x
        .saturating_add(i32::try_from(logical_w).unwrap_or(i32::MAX));
    let mon_bottom = raw
        .origin_y
        .saturating_add(i32::try_from(logical_h).unwrap_or(i32::MAX));
    let rx0 = region.x.max(raw.origin_x).min(mon_right);
    let ry0 = region.y.max(raw.origin_y).min(mon_bottom);
    let rx1 = region
        .x
        .saturating_add(i32::try_from(region.width).unwrap_or(i32::MAX))
        .max(raw.origin_x)
        .min(mon_right);
    let ry1 = region
        .y
        .saturating_add(i32::try_from(region.height).unwrap_or(i32::MAX))
        .max(raw.origin_y)
        .min(mon_bottom);
    if rx1 <= rx0 || ry1 <= ry0 {
        return Ok(None);
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let phys_crop = Rect {
        x: (f64::from(rx0.saturating_sub(raw.origin_x)) * scale_x).floor() as i32,
        y: (f64::from(ry0.saturating_sub(raw.origin_y)) * scale_y).floor() as i32,
        width: (f64::from(rx1 - rx0) * scale_x).round().max(1.0) as u32,
        height: (f64::from(ry1 - ry0) * scale_y).round().max(1.0) as u32,
    };

    let jpeg = tokio::task::spawn_blocking(move || {
        if raw.is_rgb3 {
            encode_rgb_region_to_jpeg_scaled(
                &raw.pixels,
                raw.width,
                raw.height,
                phys_crop,
                max_width,
                quality,
            )
        } else {
            encode_bgra_region_to_jpeg_scaled(
                &raw.pixels,
                raw.width,
                raw.height,
                raw.stride,
                phys_crop,
                max_width,
                quality,
            )
        }
    })
    .await
    .map_err(|e| OsError::Driver(format!("region JPEG encode task panicked: {e}")))??;
    Ok(Some(jpeg))
}

impl WaylandDesktopDriver {
    async fn encode_cached_or_fresh_jpeg(
        &self,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        // Reuse the freshly captured masked raw frame from `capture_frame()` within the same turn
        // so we never pay for a second screencopy + AT-SPI2 walk.
        let cached_raw = {
            let guard = self
                .last_raw_capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .filter(|c| c.captured_at.elapsed() <= CAPTURE_CACHE_TTL)
                .map(|c| c.raw.clone())
        };
        let raw = match cached_raw {
            Some(r) => r,
            None => self.capture_masked_raw_frame().await?.0,
        };
        let jpeg = tokio::task::spawn_blocking(move || {
            if raw.is_rgb3 {
                encode_rgb_to_jpeg_scaled(&raw.pixels, raw.width, raw.height, max_width, quality)
            } else {
                encode_bgra_to_jpeg_scaled(
                    &raw.pixels,
                    raw.width,
                    raw.height,
                    raw.stride,
                    max_width,
                    quality,
                )
            }
        })
        .await
        .map_err(|e| OsError::Driver(format!("JPEG encode task panicked: {e}")))??;
        Ok(Some(jpeg))
    }
}

#[async_trait]
impl A11yDriver for WaylandDesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        let cached = {
            let guard = self
                .last_raw_capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .filter(|c| c.captured_at.elapsed() <= CAPTURE_CACHE_TTL)
                .map(|c| c.controls.clone())
        };
        if let Some(controls) = cached {
            return Ok(controls);
        }
        self.atspi.focused_controls().await
    }

    async fn list_open_windows(&self) -> Vec<String> {
        let cached = {
            let guard = self
                .last_raw_capture
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .filter(|c| {
                    c.captured_at.elapsed() <= CAPTURE_CACHE_TTL && !c.open_windows.is_empty()
                })
                .map(|c| c.open_windows.clone())
        };
        if let Some(windows) = cached {
            return windows;
        }
        let compositor = self.compositor;
        tokio::task::spawn_blocking(move || list_wayland_open_windows(compositor))
            .await
            .unwrap_or_default()
    }
}

fn list_wayland_open_windows(compositor: WaylandCompositor) -> Vec<String> {
    let mut windows = Vec::new();
    if compositor == WaylandCompositor::Hyprland
        && let Some(raw) = hyprland_ipc_request("j/clients")
        && let Ok(clients) = serde_json::from_str::<Vec<serde_json::Value>>(&raw)
    {
        for c in clients {
            let mapped = c
                .get("mapped")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let hidden = c
                .get("hidden")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if !mapped || hidden {
                continue;
            }
            let class = c
                .get("class")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            let title = c
                .get("title")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            if is_excluded_vault_window(class, title) {
                continue;
            }
            let ws_name = c
                .get("workspace")
                .and_then(|w| w.get("name"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let label = if !class.is_empty() && !title.is_empty() {
                if ws_name.is_empty() {
                    format!("{class}: {title}")
                } else {
                    format!("[ws {ws_name}] {class}: {title}")
                }
            } else if !class.is_empty() {
                class.to_owned()
            } else if !title.is_empty() {
                title.to_owned()
            } else {
                continue;
            };
            windows.push(label);
            if windows.len() >= 32 {
                break;
            }
        }
    }
    windows
}

#[async_trait]
impl InputDriver for WaylandDesktopDriver {
    #[allow(clippy::too_many_lines)]
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.invalidate_capture_cache();
        self.release_channel.arm_for_action();

        // Opportunistic best-effort AT-SPI2 Action bonus for targeted clicks without blocking foreground.
        if action.kind == ActionKind::Click
            && let Some(target) = &action.target
            && let Some(control_id) = &target.control_id
            && self
                .atspi
                .try_invoke_background_action(control_id)
                .await
                .unwrap_or(false)
        {
            return Ok(());
        }

        let strategy = select_wayland_input_strategy(self.compositor);

        match action.kind {
            ActionKind::Click | ActionKind::DoubleClick | ActionKind::RightClick => {
                let bounds = action
                    .target
                    .as_ref()
                    .and_then(|t| t.bounds)
                    .ok_or_else(|| {
                        OsError::Driver(format!(
                            "Wayland {:?} action requires grounded target bounds",
                            action.kind
                        ))
                    })?;
                let point = bounds.center();
                let button = if action.kind == ActionKind::RightClick {
                    BTN_RIGHT
                } else {
                    BTN_LEFT
                };
                let double = action.kind == ActionKind::DoubleClick;
                let extents = self.current_extents();
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match self
                        .wlr_worker
                        .send_command(|reply| WlrInputCommand::Click {
                            point,
                            extents,
                            button,
                            double,
                            reply,
                        })
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(OsError::Unsupported(wlr_msg)) => {
                            return self
                                .execute_portal_click(point, button, double)
                                .await
                                .map_err(|portal_err| {
                                    OsError::Driver(format!(
                                        "{wlr_msg}; RemoteDesktop fallback also failed: {portal_err}"
                                    ))
                                });
                        }
                        Err(err) => return Err(err),
                    }
                }
                self.execute_portal_click(point, button, double).await
            }
            ActionKind::Send | ActionKind::Delete | ActionKind::Pay => {
                if let Some(bounds) = action.target.as_ref().and_then(|t| t.bounds) {
                    let point = bounds.center();
                    let extents = self.current_extents();
                    if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                        match self
                            .wlr_worker
                            .send_command(|reply| WlrInputCommand::Click {
                                point,
                                extents,
                                button: BTN_LEFT,
                                double: false,
                                reply,
                            })
                            .await
                        {
                            Ok(()) => return Ok(()),
                            Err(OsError::Unsupported(_)) => {
                                return self.execute_portal_click(point, BTN_LEFT, false).await;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    return self.execute_portal_click(point, BTN_LEFT, false).await;
                }
                if let Some(payload) = action.payload.as_deref().filter(|s| !s.trim().is_empty()) {
                    let spec = payload.to_owned();
                    if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                        match self
                            .wlr_worker
                            .send_command(|reply| WlrInputCommand::KeyChord {
                                spec: spec.clone(),
                                reply,
                            })
                            .await
                        {
                            Ok(()) => return Ok(()),
                            Err(OsError::Unsupported(_)) => {
                                return self.execute_portal_chord(&spec).await;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    return self.execute_portal_chord(&spec).await;
                }
                Err(OsError::Driver(format!(
                    "grounded {:?} action requires target bounds or key-chord payload",
                    action.kind
                )))
            }
            ActionKind::TypeText => {
                let text = action.payload.as_deref().unwrap_or("").to_owned();
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match self
                        .wlr_worker
                        .send_command(|reply| WlrInputCommand::TypeText {
                            text: text.clone(),
                            reply,
                        })
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(OsError::Unsupported(wlr_msg)) => {
                            return self.execute_portal_text(&text).await.map_err(|portal_err| {
                                OsError::Driver(format!(
                                    "{wlr_msg}; RemoteDesktop fallback also failed: {portal_err}"
                                ))
                            });
                        }
                        Err(err) => return Err(err),
                    }
                }
                self.execute_portal_text(&text).await
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("").to_owned();
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match self
                        .wlr_worker
                        .send_command(|reply| WlrInputCommand::KeyChord {
                            spec: spec.clone(),
                            reply,
                        })
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(OsError::Unsupported(wlr_msg)) => {
                            return self.execute_portal_chord(&spec).await.map_err(|portal_err| {
                                OsError::Driver(format!(
                                    "{wlr_msg}; RemoteDesktop fallback also failed: {portal_err}"
                                ))
                            });
                        }
                        Err(err) => return Err(err),
                    }
                }
                self.execute_portal_chord(&spec).await
            }
            ActionKind::Scroll => {
                let s = parse_scroll_payload(action.payload.as_deref());
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match self
                        .wlr_worker
                        .send_command(|reply| WlrInputCommand::Scroll {
                            dx: s.dx,
                            dy: s.dy,
                            discrete_x: s.ticks_x,
                            discrete_y: s.ticks_y,
                            reply,
                        })
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(OsError::Unsupported(wlr_msg)) => {
                            return self.portal.notify_pointer_axis(s.dx, s.dy).await.map_err(
                                |portal_err| {
                                    OsError::Driver(format!(
                                        "{wlr_msg}; RemoteDesktop fallback also failed: {portal_err}"
                                    ))
                                },
                            );
                        }
                        Err(err) => return Err(err),
                    }
                }
                self.portal.notify_pointer_axis(s.dx, s.dy).await
            }
            ActionKind::FocusWindow => self.focus_window(action).await,
            ActionKind::LaunchApp => {
                let target = crate::app_launch::extract_safe_launch_target(action)?;
                // If an app window is already open on Hyprland/Sway, focus it first (< 60 ms)
                // and NEVER hide a real compositor focus failure by silently spawning duplicates;
                // only cold-launch when no matching window is currently open!
                if let crate::app_launch::SafeLaunchTarget::App(ref app_name) = target {
                    match self.focus_window(action).await {
                        Ok(()) => {
                            self.invalidate_capture_cache();
                            return Ok(());
                        }
                        Err(OsError::Driver(ref msg))
                            if msg.contains("has no open window matching") =>
                        {
                            // App is genuinely not running yet -> proceed to cold-launch below.
                        }
                        Err(err) if self.compositor == WaylandCompositor::Hyprland => {
                            // Window existed, yet focus verification failed -> report honestly!
                            tracing::warn!(
                                app = %app_name,
                                error = %err,
                                "Hyprland focus failed for already-open app window"
                            );
                            return Err(err);
                        }
                        Err(_) => {}
                    }
                }
                let is_hyprland = self.compositor == WaylandCompositor::Hyprland;
                let launched_app = match &target {
                    crate::app_launch::SafeLaunchTarget::App(name) => Some(name.clone()),
                    crate::app_launch::SafeLaunchTarget::HttpUrl(_) => None,
                };
                let preemption_gate = Arc::clone(&self.preemption_gate);
                let last_synthetic_cursor = Arc::clone(&self.last_synthetic_cursor);
                let launch_res = tokio::task::spawn_blocking(move || {
                    let prev_addr = if is_hyprland {
                        hyprland_active_window_address()
                    } else {
                        None
                    };
                    crate::app_launch::launch_linux_target(&target)?;
                    if is_hyprland && let Some(ref app_name) = launched_app {
                        wait_for_hyprland_cold_launch_ready(
                            app_name,
                            prev_addr.as_deref(),
                            HYPRLAND_COLD_LAUNCH_TIMEOUT,
                            &preemption_gate,
                            &last_synthetic_cursor,
                        );
                    }
                    Ok::<(), OsError>(())
                })
                .await
                .map_err(|e| OsError::Driver(format!("LaunchApp task panicked: {e}")))?;
                self.invalidate_capture_cache();
                launch_res
            }
            ActionKind::Observe => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not a Wayland input operation"
            ))),
        }
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.invalidate_capture_cache();
        self.release_channel.arm_for_action();
        let extents = self.current_extents();
        if select_wayland_input_strategy(self.compositor)
            == WaylandInputStrategy::WlrVirtualInputFirst
        {
            match self
                .wlr_worker
                .send_command(|reply| WlrInputCommand::MovePointer {
                    point,
                    extents,
                    reply,
                })
                .await
            {
                Ok(()) => return Ok(()),
                Err(OsError::Unsupported(wlr_msg)) => {
                    return self
                        .portal
                        .notify_pointer_motion_absolute(f64::from(point.x), f64::from(point.y))
                        .await
                        .map_err(|portal_err| {
                            OsError::Driver(format!(
                                "{wlr_msg}; RemoteDesktop fallback also failed: {portal_err}"
                            ))
                        });
                }
                Err(err) => return Err(err),
            }
        }
        self.portal
            .notify_pointer_motion_absolute(f64::from(point.x), f64::from(point.y))
            .await
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.release_channel.trigger_release();
        let drained = self.ledger.drain_all();
        self.release_specific_inputs(&drained).await
    }

    async fn release_specific_inputs(&self, inputs: &[OwnedHeldInput]) -> Result<(), OsError> {
        if inputs.is_empty() {
            return Ok(());
        }
        let owned = inputs.to_vec();
        let _ = self
            .wlr_worker
            .send_command(|reply| WlrInputCommand::ReleaseInputs {
                inputs: owned,
                reply,
            })
            .await;
        self.release_portal_inputs(inputs).await;
        Ok(())
    }

    async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        self.invalidate_capture_cache();
        let req_owned = req.clone();
        let compositor = self.compositor;
        let preemption_gate = Arc::clone(&self.preemption_gate);
        let last_synthetic_cursor = Arc::clone(&self.last_synthetic_cursor);
        let res = tokio::task::spawn_blocking(move || match compositor {
            WaylandCompositor::Hyprland => {
                manage_hyprland_window(&req_owned, &preemption_gate, &last_synthetic_cursor)
            }
            WaylandCompositor::Sway => manage_sway_window(&req_owned),
            other => Err(OsError::Unsupported(format!(
                "manage_window({}) is not supported on Wayland compositor {other:?}",
                req_owned.action.as_str()
            ))),
        })
        .await
        .map_err(|e| OsError::Driver(format!("manage_window task panicked: {e}")))?;
        self.invalidate_capture_cache();
        res
    }
}

#[async_trait]
impl PreemptionMonitor for WaylandDesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.preemption_gate.poll()
    }

    fn set_preemption_armed(&self, armed: bool) {
        self.preemption_gate.set_armed(armed);
        if armed
            && self.compositor == WaylandCompositor::Hyprland
            && let Some(pt) = query_hyprland_cursor_pos()
        {
            self.preemption_gate.anchor_baseline(pt, unix_now_ms());
        }
    }

    fn set_escape_preemption_armed(&self, armed: bool) {
        self.preemption_gate.set_escape_armed(armed);
    }

    fn reset_preemption_baseline(&self) {
        self.preemption_gate.reset_baseline();
    }
}

impl DesktopDriver for WaylandDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        wayland_capabilities()
    }

    fn desktop_environment(&self) -> DesktopEnvironmentInfo {
        let is_omarchy = detect_linux_omarchy();
        let wm_label = match self.compositor {
            WaylandCompositor::Hyprland => "Hyprland".to_owned(),
            WaylandCompositor::Sway => "Sway".to_owned(),
            WaylandCompositor::Gnome => "GNOME Wayland".to_owned(),
            WaylandCompositor::Kde => "KDE Plasma Wayland".to_owned(),
            WaylandCompositor::WlrootsOther => "wlroots Wayland".to_owned(),
            WaylandCompositor::Unknown => "Wayland".to_owned(),
        };
        let os_label = if is_omarchy {
            "Omarchy (Arch Linux)".to_owned()
        } else {
            detect_linux_distro_name().unwrap_or_else(|| "Linux".to_owned())
        };
        let monitors = if self.compositor == WaylandCompositor::Hyprland {
            query_hyprland_monitor_summaries()
        } else {
            Vec::new()
        };
        DesktopEnvironmentInfo {
            os_label,
            wm_label,
            is_omarchy,
            monitors,
        }
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn now_ms_u32() -> u32 {
    #[allow(clippy::cast_possible_truncation)]
    {
        unix_now_ms() as u32
    }
}

fn normalize_hypr_match_token(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[derive(Debug, Clone)]
struct HyprlandClientMatch {
    address: String,
    class: String,
    title: String,
    monitor_name: Option<String>,
    workspace_id: Option<i64>,
    workspace_active_on_monitor: bool,
    bounds: Option<Rect>,
    focus_history_id: i64,
}

fn is_bare_browser_profile_picker_title(class: &str, title: &str) -> bool {
    let cls = class.to_ascii_lowercase();
    let t = title.trim().to_ascii_lowercase();
    if t.is_empty() {
        return false;
    }
    let is_chromium_family = cls.contains("brave")
        || cls.contains("chrome")
        || cls.contains("chromium")
        || cls.contains("edge")
        || cls.contains("vivaldi");
    if is_chromium_family {
        return matches!(
            t.as_str(),
            "brave"
                | "brave browser"
                | "google chrome"
                | "chromium"
                | "microsoft edge"
                | "vivaldi"
                | "profile picker"
        ) || t.contains("who's using")
            || t.contains("who is using")
            || t.contains("select a profile");
    }
    if cls.contains("firefox") || cls.contains("zen") {
        return t.contains("choose user profile") || t.contains("profile manager");
    }
    false
}

fn parse_hyprland_monitors_lookup(
    monitors_json: Option<&str>,
) -> HashMap<i64, (Option<String>, Option<i64>)> {
    let mut map = HashMap::new();
    let Some(raw) = monitors_json else {
        return map;
    };
    let Ok(monitors) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return map;
    };
    for m in monitors {
        if let Some(id) = m.get("id").and_then(serde_json::Value::as_i64) {
            let name = m
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let active_ws = m
                .get("activeWorkspace")
                .and_then(|w| w.get("id"))
                .and_then(serde_json::Value::as_i64);
            map.insert(id, (name, active_ws));
        }
    }
    map
}

fn extract_client_match(
    client: &serde_json::Value,
    monitors: &HashMap<i64, (Option<String>, Option<i64>)>,
) -> Option<HyprlandClientMatch> {
    let addr = client
        .get("address")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|a| {
            !a.is_empty()
                && a.chars()
                    .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X')
        })?;
    let class = client
        .get("class")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let title = client
        .get("title")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let workspace_id = client
        .get("workspace")
        .and_then(|w| w.get("id"))
        .and_then(serde_json::Value::as_i64);
    let mon_id = client.get("monitor").and_then(serde_json::Value::as_i64);
    let (monitor_name, active_ws) = mon_id
        .and_then(|mid| monitors.get(&mid))
        .cloned()
        .unwrap_or((None, None));
    let workspace_active_on_monitor = match (active_ws, workspace_id) {
        (Some(aws), Some(ws)) => aws == ws,
        _ => true,
    };
    let bounds = if let (Some(at), Some(size)) = (
        client.get("at").and_then(serde_json::Value::as_array),
        client.get("size").and_then(serde_json::Value::as_array),
    ) && at.len() >= 2
        && size.len() >= 2
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let r = Rect {
            x: at[0].as_i64().unwrap_or(0) as i32,
            y: at[1].as_i64().unwrap_or(0) as i32,
            width: size[0].as_i64().unwrap_or(0).max(0) as u32,
            height: size[1].as_i64().unwrap_or(0).max(0) as u32,
        };
        (r.width > 0 && r.height > 0).then_some(r)
    } else {
        None
    };
    let focus_history_id = client
        .get("focusHistoryID")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(i64::MAX);
    Some(HyprlandClientMatch {
        address: addr.to_owned(),
        class,
        title,
        monitor_name,
        workspace_id,
        workspace_active_on_monitor,
        bounds,
        focus_history_id,
    })
}

fn find_hyprland_client_by_address(
    clients_json: &str,
    monitors_json: Option<&str>,
    target_addr: &str,
) -> Option<HyprlandClientMatch> {
    let clients = serde_json::from_str::<Vec<serde_json::Value>>(clients_json).ok()?;
    let monitors = parse_hyprland_monitors_lookup(monitors_json);
    clients
        .iter()
        .filter_map(|c| extract_client_match(c, &monitors))
        .find(|m| m.address.eq_ignore_ascii_case(target_addr.trim()))
}

fn match_hyprland_client_from_json(
    clients_json: &str,
    monitors_json: Option<&str>,
    app: &str,
) -> Option<HyprlandClientMatch> {
    let clients = serde_json::from_str::<Vec<serde_json::Value>>(clients_json).ok()?;
    let monitors = parse_hyprland_monitors_lookup(monitors_json);
    let needle = normalize_hypr_match_token(app);
    if needle.is_empty() {
        return None;
    }
    let generic_browser_req = crate::app_launch::is_generic_browser_request(app);

    let mut best: Option<((u8, u8, i64), HyprlandClientMatch)> = None;
    for client in clients {
        let mapped = client
            .get("mapped")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let hidden = client
            .get("hidden")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if !mapped || hidden {
            continue;
        }
        let Some(matched) = extract_client_match(&client, &monitors) else {
            continue;
        };
        let initial_class = client
            .get("initialClass")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");

        // Strictly exclude Chromium/Brave/Chrome/Edge PWA web-app windows (e.g.
        // `brave-<32char>-Default` / `servicebay`) when the user asks for the generic browser!
        // They remain matchable when the user specifically requests the PWA's name/title.
        if generic_browser_req
            && (crate::app_launch::is_chromium_pwa_class(&matched.class)
                || crate::app_launch::is_chromium_pwa_class(initial_class))
        {
            continue;
        }

        let class_norm = normalize_hypr_match_token(&matched.class);
        let class_tail_norm = matched
            .class
            .rsplit('.')
            .next()
            .map(normalize_hypr_match_token)
            .unwrap_or_default();
        let initial_norm = normalize_hypr_match_token(initial_class);
        let title_norm = normalize_hypr_match_token(&matched.title);

        let is_exact_canonical_browser = generic_browser_req
            && ((needle.starts_with("brave") && class_norm == "bravebrowser")
                || (needle.contains("chrome") && class_norm == "googlechrome")
                || (needle.starts_with("chromium")
                    && (class_norm == "chromium" || class_norm == "chromiumbrowser"))
                || (needle.contains("edge")
                    && (class_norm == "microsoftedge" || class_norm == "msedge")));

        let rank = if is_exact_canonical_browser
            || class_norm == needle
            || class_tail_norm == needle
            || initial_norm == needle
        {
            Some(0)
        } else if class_norm.contains(&needle) || initial_norm.contains(&needle) {
            Some(1)
        } else if title_norm.contains(&needle) {
            Some(2)
        } else if needle.len() >= 4 && !is_excluded_vault_window(&matched.class, &matched.title) {
            let max_dist = if needle.len() >= 5 { 2 } else { 1 };
            let min_dist = [&class_tail_norm, &class_norm, &initial_norm]
                .iter()
                .filter(|c| !c.is_empty() && c.len().abs_diff(needle.len()) <= max_dist)
                .map(|c| levenshtein_distance(&needle, c))
                .min()
                .unwrap_or(usize::MAX);
            (min_dist <= max_dist).then_some(3)
        } else {
            None
        };

        if let Some(rank) = rank {
            // Prefer real tabbed browser windows over a bare Profile Picker if both exist,
            // and prefer the most recently focused window (`focusHistoryID` lowest).
            let picker_penalty = u8::from(is_bare_browser_profile_picker_title(
                &matched.class,
                &matched.title,
            ));
            let key = (rank, picker_penalty, matched.focus_history_id);
            if best.as_ref().is_none_or(|(best_key, _)| key < *best_key) {
                best = Some((key, matched));
            }
        }
    }
    best.map(|(_, m)| m)
}

#[cfg(test)]
fn match_hyprland_client_address_from_json(clients_json: &str, app: &str) -> Option<String> {
    match_hyprland_client_from_json(clients_json, None, app).map(|m| m.address)
}

fn hyprland_dispatch_focus_monitor(monitor_name: &str) -> bool {
    let trimmed = monitor_name.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return false;
    }
    let lua_cmd = format!(r#"dispatch hl.dsp.focus({{monitor="{trimmed}"}})"#);
    if hyprland_ipc_request(&lua_cmd).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok")) {
        return true;
    }
    let legacy_cmd = format!("dispatch focusmonitor {trimmed}");
    hyprland_ipc_request(&legacy_cmd).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok"))
}

fn hyprland_dispatch_focus_workspace(workspace_id: i64) -> bool {
    let lua_cmd = format!(r#"dispatch hl.dsp.focus({{workspace="{workspace_id}"}})"#);
    if hyprland_ipc_request(&lua_cmd).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok")) {
        return true;
    }
    let legacy_cmd = format!("dispatch workspace {workspace_id}");
    hyprland_ipc_request(&legacy_cmd).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok"))
}

fn hyprland_dispatch_focus_address(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X')
    {
        return false;
    }
    hyprland_dispatch_focus_selector(&format!("address:{trimmed}"))
}

fn hyprland_dispatch_focus_get_window_address(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X')
    {
        return false;
    }
    let lua_cmd =
        format!(r#"dispatch hl.dsp.focus({{window=hl.get_window("address:{trimmed}")}})"#);
    hyprland_ipc_request(&lua_cmd).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok"))
}

fn record_synthetic_cursor_for_focus(
    pt: Point,
    preemption_gate: &PreemptionGate,
    last_synthetic_cursor: &Mutex<Option<(Point, Instant)>>,
) {
    preemption_gate.on_synthetic_pointer(pt, unix_now_ms());
    *last_synthetic_cursor
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((pt, Instant::now()));
}

/// Focuses a Hyprland client across monitors and workspaces using Hyprland 0.57+ Lua IPC
/// (with legacy fallback), protects against false cursor-warp preemption, and verifies that
/// `j/activewindow` actually landed on `target.address` before returning `Ok(())`.
fn focus_hyprland_client_verified(
    target: &HyprlandClientMatch,
    requested_label: &str,
    preemption_gate: &PreemptionGate,
    last_synthetic_cursor: &Mutex<Option<(Point, Instant)>>,
) -> Result<(), OsError> {
    // Already focused -> fast no-op.
    if hyprland_active_window_address().is_some_and(|cur| cur.eq_ignore_ascii_case(&target.address))
    {
        return Ok(());
    }

    preemption_gate.suppress_synthetic_pointer_for(600, unix_now_ms());
    if let Some(b) = target.bounds {
        record_synthetic_cursor_for_focus(b.center(), preemption_gate, last_synthetic_cursor);
    }

    // 1. Focus target monitor & workspace first when crossing monitors or hidden workspaces.
    if let Some(ref mon_name) = target.monitor_name {
        let _ = hyprland_dispatch_focus_monitor(mon_name);
    }
    if !target.workspace_active_on_monitor
        && let Some(ws_id) = target.workspace_id
    {
        let _ = hyprland_dispatch_focus_workspace(ws_id);
    }

    // 2. Focus exact window address.
    let _ = hyprland_dispatch_focus_address(&target.address);
    let mut focused = wait_for_hyprland_focus_address(&target.address, Duration::from_millis(160));

    // 3. Recovery path: move cursor into target window bounds FIRST (so `input:follow_mouse`
    //    settles onto the target monitor & window), then re-focus via `hl.get_window("address:...")`.
    if !focused {
        if let Some(b) = target.bounds {
            let center = b.center();
            record_synthetic_cursor_for_focus(center, preemption_gate, last_synthetic_cursor);
            let _ = hyprland_dispatch_movecursor(center);
        }
        let _ = hyprland_dispatch_focus_get_window_address(&target.address);
        focused = wait_for_hyprland_focus_address(&target.address, Duration::from_millis(180));
    }

    if focused {
        // Match Omarchy Dock behavior: raise floating windows to top z-order once focused.
        let raise_cmd = format!(
            r#"dispatch hl.dsp.window.alter_zorder({{mode="top",window=hl.get_window("address:{}")}})"#,
            target.address
        );
        let _ = hyprland_ipc_request(&raise_cmd);
    }

    if let Some(cur_pos) = query_hyprland_cursor_pos() {
        record_synthetic_cursor_for_focus(cur_pos, preemption_gate, last_synthetic_cursor);
    }

    if focused {
        Ok(())
    } else {
        let locked_hint = hyprland_ipc_request("j/monitors")
            .and_then(|raw| serde_json::from_str::<Vec<serde_json::Value>>(&raw).ok())
            .is_some_and(|mons| {
                mons.iter().any(|m| {
                    m.get("solitaryBlockedBy")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter()
                                .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("LOCK")))
                        })
                })
            });
        let actual = hyprland_ipc_request("j/activewindow")
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .map_or_else(
                || "unknown".to_owned(),
                |v| {
                    let cls = v
                        .get("class")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown");
                    let addr = v
                        .get("address")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("?");
                    format!("{cls} ({addr})")
                },
            );
        let lock_suffix = if locked_hint {
            " (Hyprland desktop session is locked)"
        } else {
            ""
        };
        Err(OsError::Driver(format!(
            "Hyprland failed to focus '{requested_label}' (target={} [{}]); active window remained {actual}{lock_suffix}",
            target.class, target.address
        )))
    }
}

/// Polls Hyprland `j/activewindow` in crisp `20 ms` increments up to `timeout` and returns
/// `true` immediately as soon as focus lands on `target_addr` (or `false` on timeout).
fn wait_for_hyprland_focus_address(target_addr: &str, timeout: Duration) -> bool {
    let normalized = target_addr.trim();
    if normalized.is_empty() {
        return false;
    }
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(raw) = hyprland_ipc_request("j/activewindow")
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && val
                .get("address")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|a| a.eq_ignore_ascii_case(normalized))
        {
            return true;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        std::thread::sleep(remaining.min(Duration::from_millis(20)));
    }
}

fn hyprland_active_window_address() -> Option<String> {
    let raw = hyprland_ipc_request("j/activewindow")?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    val.get("address")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn hyprland_active_window_matches_app(active_json: &str, app_name: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(active_json) else {
        return false;
    };
    let needle = normalize_hypr_match_token(app_name);
    if needle.is_empty() {
        return false;
    }
    let class = val
        .get("class")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let initial_class = val
        .get("initialClass")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let title = val
        .get("title")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if crate::app_launch::is_generic_browser_request(app_name)
        && (crate::app_launch::is_chromium_pwa_class(class)
            || crate::app_launch::is_chromium_pwa_class(initial_class))
    {
        return false;
    }
    let class_norm = normalize_hypr_match_token(class);
    let class_tail = class
        .rsplit('.')
        .next()
        .map(normalize_hypr_match_token)
        .unwrap_or_default();
    let initial_norm = normalize_hypr_match_token(initial_class);
    let title_norm = normalize_hypr_match_token(title);

    class_norm == needle
        || class_tail == needle
        || initial_norm == needle
        || class_norm.contains(&needle)
        || initial_norm.contains(&needle)
        || title_norm.contains(&needle)
}

/// Polls Hyprland `j/activewindow` (and `j/clients` if the window mapped without auto-focusing)
/// in `40 ms` increments up to `timeout` after a cold launch, returning immediately the moment
/// the newly launched app appears and focuses.
fn wait_for_hyprland_cold_launch_ready(
    app_name: &str,
    prev_active_addr: Option<&str>,
    timeout: Duration,
    preemption_gate: &PreemptionGate,
    last_synthetic_cursor: &Mutex<Option<(Point, Instant)>>,
) {
    // Suppress compositor cursor-warp false preemption while Hyprland maps & focuses the new app.
    preemption_gate.suppress_synthetic_pointer_for(
        u64::try_from(timeout.as_millis())
            .unwrap_or(2_000)
            .saturating_add(400),
        unix_now_ms(),
    );
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(active_raw) = hyprland_ipc_request("j/activewindow") {
            if hyprland_active_window_matches_app(&active_raw, app_name) {
                if let Some(pt) = query_hyprland_cursor_pos() {
                    record_synthetic_cursor_for_focus(pt, preemption_gate, last_synthetic_cursor);
                }
                return;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&active_raw)
                && let Some(addr) = val
                    .get("address")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                && prev_active_addr.is_some_and(|prev| !prev.eq_ignore_ascii_case(addr))
            {
                let class_lower = val
                    .get("class")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !class_lower.contains("symbiosis") && !class_lower.is_empty() {
                    if let Some(pt) = query_hyprland_cursor_pos() {
                        record_synthetic_cursor_for_focus(
                            pt,
                            preemption_gate,
                            last_synthetic_cursor,
                        );
                    }
                    return;
                }
            }
        }

        if let Some(clients_raw) = hyprland_ipc_request("j/clients") {
            let monitors_raw = hyprland_ipc_request("j/monitors");
            if let Some(matched) =
                match_hyprland_client_from_json(&clients_raw, monitors_raw.as_deref(), app_name)
            {
                let _ = focus_hyprland_client_verified(
                    &matched,
                    app_name,
                    preemption_gate,
                    last_synthetic_cursor,
                );
                return;
            }
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            if let Some(pt) = query_hyprland_cursor_pos() {
                record_synthetic_cursor_for_focus(pt, preemption_gate, last_synthetic_cursor);
            }
            return;
        };
        std::thread::sleep(remaining.min(Duration::from_millis(HYPRLAND_COLD_LAUNCH_POLL_MS)));
    }
}

fn hyprland_dispatch_focus_selector(selector: &str) -> bool {
    // Reject quotes/newlines so the selector cannot escape the Lua string literal.
    if selector.is_empty()
        || selector
            .chars()
            .any(|c| matches!(c, '"' | '\'' | '\\' | '\n' | '\r'))
    {
        return false;
    }
    // Hyprland >= 0.57 Lua IPC dispatcher syntax:
    let lua_cmd = format!(r#"dispatch hl.dsp.focus({{window="{selector}"}})"#);
    if let Some(resp) = hyprland_ipc_request(&lua_cmd)
        && resp.trim().eq_ignore_ascii_case("ok")
    {
        return true;
    }
    // Legacy Hyprland <= 0.56 IPC dispatcher syntax:
    let legacy_cmd = format!("dispatch focuswindow {selector}");
    hyprland_ipc_request(&legacy_cmd).is_some_and(|resp| resp.trim().eq_ignore_ascii_case("ok"))
}

fn detect_linux_omarchy() -> bool {
    if Path::new("/usr/share/omarchy").is_dir() {
        return true;
    }
    if let Ok(os_rel) = fs::read_to_string("/etc/os-release") {
        let lower = os_rel.to_ascii_lowercase();
        if lower.contains("id=omarchy") || lower.contains("name=\"omarchy") {
            return true;
        }
    }
    false
}

fn detect_linux_distro_name() -> Option<String> {
    let os_rel = fs::read_to_string("/etc/os-release").ok()?;
    for line in os_rel.lines() {
        if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
            let trimmed = rest.trim().trim_matches('"').trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct HyprMonitorDetailed {
    id: i64,
    name: String,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    focused: bool,
    active_workspace_id: Option<i64>,
    active_workspace_name: Option<String>,
}

fn parse_hyprland_monitors_detailed(raw: &str) -> Vec<HyprMonitorDetailed> {
    let Ok(monitors) = serde_json::from_str::<Vec<serde_json::Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for m in monitors {
        if m.get("disabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let Some(name) = m
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let id = m
            .get("id")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(-1);
        #[allow(clippy::cast_possible_truncation)]
        let x = m.get("x").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32;
        #[allow(clippy::cast_possible_truncation)]
        let y = m.get("y").and_then(serde_json::Value::as_i64).unwrap_or(0) as i32;
        let raw_w = m
            .get("width")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(1920.0);
        let raw_h = m
            .get("height")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(1080.0);
        let scale = m
            .get("scale")
            .and_then(serde_json::Value::as_f64)
            .filter(|&s| s > 0.0)
            .unwrap_or(1.0);
        let transform = m
            .get("transform")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let (pw, ph) = if transform % 2 == 1 {
            (raw_h, raw_w)
        } else {
            (raw_w, raw_h)
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let width = (pw / scale).round().max(1.0) as u32;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let height = (ph / scale).round().max(1.0) as u32;
        let focused = m
            .get("focused")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let active_workspace_id = m
            .get("activeWorkspace")
            .and_then(|w| w.get("id"))
            .and_then(serde_json::Value::as_i64);
        let active_workspace_name = m
            .get("activeWorkspace")
            .and_then(|w| w.get("name"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        out.push(HyprMonitorDetailed {
            id,
            name: name.to_owned(),
            x,
            y,
            width,
            height,
            focused,
            active_workspace_id,
            active_workspace_name,
        });
    }
    out.sort_by_key(|m| (m.x, m.y, m.id));
    out
}

fn query_hyprland_monitor_summaries() -> Vec<MonitorSummary> {
    let Some(raw) = hyprland_ipc_request("j/monitors") else {
        return Vec::new();
    };
    parse_hyprland_monitors_detailed(&raw)
        .into_iter()
        .map(|m| MonitorSummary {
            name: m.name,
            x: m.x,
            y: m.y,
            width: m.width,
            height: m.height,
            focused: m.focused,
            active_workspace: m
                .active_workspace_name
                .or_else(|| m.active_workspace_id.map(|id| id.to_string())),
        })
        .collect()
}

fn resolve_target_hypr_monitor<'a>(
    monitors: &'a [HyprMonitorDetailed],
    current_mon_id: Option<i64>,
    target_spec: Option<&str>,
) -> Option<&'a HyprMonitorDetailed> {
    if monitors.is_empty() {
        return None;
    }
    let cur_idx = current_mon_id
        .and_then(|cid| monitors.iter().position(|m| m.id == cid))
        .or_else(|| monitors.iter().position(|m| m.focused))
        .unwrap_or(0);
    let cur = &monitors[cur_idx];
    let spec = target_spec.map_or("other", str::trim).to_ascii_lowercase();

    // 1. Explicit monitor name match (e.g. "HDMI-A-1", "DP-1").
    if let Some(exact) = monitors.iter().find(|m| m.name.eq_ignore_ascii_case(&spec)) {
        return Some(exact);
    }

    match spec.as_str() {
        "" | "other" | "next" | "+1" => {
            if monitors.len() > 1 {
                Some(&monitors[(cur_idx + 1) % monitors.len()])
            } else {
                Some(cur)
            }
        }
        "prev" | "previous" | "-1" => {
            if monitors.len() > 1 {
                Some(&monitors[(cur_idx + monitors.len() - 1) % monitors.len()])
            } else {
                Some(cur)
            }
        }
        "left" | "l" => monitors
            .iter()
            .filter(|m| m.x < cur.x)
            .max_by_key(|m| m.x)
            .or_else(|| (monitors.len() == 2).then(|| &monitors[(cur_idx + 1) % 2])),
        "right" | "r" => monitors
            .iter()
            .filter(|m| m.x > cur.x)
            .min_by_key(|m| m.x)
            .or_else(|| (monitors.len() == 2).then(|| &monitors[(cur_idx + 1) % 2])),
        "up" | "u" => monitors.iter().filter(|m| m.y < cur.y).max_by_key(|m| m.y),
        "down" | "d" => monitors.iter().filter(|m| m.y > cur.y).min_by_key(|m| m.y),
        _ => None,
    }
}

fn hypr_sanitize_ident(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '+' | ' '))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn hypr_dispatch_lua_or_legacy(lua_expr: &str, legacy_cmd: &str) -> bool {
    let lua = format!("dispatch {lua_expr}");
    if hyprland_ipc_request(&lua).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok")) {
        return true;
    }
    if !legacy_cmd.is_empty() {
        let leg = format!("dispatch {legacy_cmd}");
        if hyprland_ipc_request(&leg).is_some_and(|r| r.trim().eq_ignore_ascii_case("ok")) {
            return true;
        }
    }
    false
}

fn hypr_client_state_by_addr(addr: &str) -> Option<(Option<i64>, Option<i64>, bool, i64)> {
    let raw = hyprland_ipc_request("j/clients")?;
    let clients = serde_json::from_str::<Vec<serde_json::Value>>(&raw).ok()?;
    let target = addr.trim();
    clients.into_iter().find_map(|c| {
        let a = c.get("address").and_then(serde_json::Value::as_str)?;
        if !a.eq_ignore_ascii_case(target) {
            return None;
        }
        let mon = c.get("monitor").and_then(serde_json::Value::as_i64);
        let ws = c
            .get("workspace")
            .and_then(|w| w.get("id"))
            .and_then(serde_json::Value::as_i64);
        let floating = c
            .get("floating")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let fullscreen = c
            .get("fullscreen")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        Some((mon, ws, floating, fullscreen))
    })
}

fn resolve_hypr_target_client(
    clients_json: &str,
    monitors_json: Option<&str>,
    active_json: Option<&str>,
    req: &WindowManagementRequest,
) -> Result<HyprlandClientMatch, OsError> {
    let self_pid = std::process::id();
    let monitors_map = parse_hyprland_monitors_lookup(monitors_json);
    if let Some(app) = req.app.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if is_excluded_vault_window(app, app) {
            return Err(OsError::PermissionDenied(format!(
                "refusing window management on excluded password vault '{app}'"
            )));
        }
        // When multiple windows match `app` (e.g. multiple `brave-browser` windows or a Profile
        // Picker alongside a tabbed window), strictly prefer the CURRENTLY FOCUSED matching
        // window (never a background window or excluded Chromium/Brave PWA!).
        if let Some(raw_active) = active_json
            && hyprland_active_window_matches_app(raw_active, app)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_active)
            && let Some(active) = extract_client_match(&val, &monitors_map)
            && !is_excluded_vault_window(&active.class, &active.title)
        {
            return Ok(active);
        }
        return match_hyprland_client_from_json(clients_json, monitors_json, app).ok_or_else(
            || OsError::Driver(format!("Hyprland has no open window matching '{app}'")),
        );
    }

    if let Some(raw_active) = active_json
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_active)
        && let Some(active) = extract_client_match(&val, &monitors_map)
    {
        #[allow(clippy::cast_possible_truncation)]
        let active_pid = val
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32;
        if is_excluded_vault_window(&active.class, &active.title) {
            return Err(OsError::PermissionDenied(format!(
                "refusing window management on excluded password vault '{}'",
                active.class
            )));
        }
        if !is_symbiosis_own_window(&active.class, &active.title, active_pid, self_pid) {
            return Ok(active);
        }
        if req.action == WindowAction::Close {
            return Err(OsError::PermissionDenied(
                "Refusing to close Symbiosis itself unless explicitly requested; specify the app name (for example app='Brave')".to_owned(),
            ));
        }
    }

    // When `symbiosis-desktop` holds focus and the user issues a non-close window command like
    // "move it to the other screen", gracefully pick the most recently focused non-Symbiosis window!
    let clients = serde_json::from_str::<Vec<serde_json::Value>>(clients_json).unwrap_or_default();
    let mut best: Option<HyprlandClientMatch> = None;
    for c in clients {
        let mapped = c
            .get("mapped")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let hidden = c
            .get("hidden")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if !mapped || hidden {
            continue;
        }
        #[allow(clippy::cast_possible_truncation)]
        let pid = c
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32;
        let Some(matched) = extract_client_match(&c, &monitors_map) else {
            continue;
        };
        if is_symbiosis_own_window(&matched.class, &matched.title, pid, self_pid)
            || is_excluded_vault_window(&matched.class, &matched.title)
        {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|b| matched.focus_history_id < b.focus_history_id)
        {
            best = Some(matched);
        }
    }
    best.ok_or_else(|| {
        OsError::Driver(
            "no active non-Symbiosis window found to manage; specify the target app name"
                .to_owned(),
        )
    })
}

fn resolve_omarchy_workspace_id(
    monitors: &[HyprMonitorDetailed],
    current_mon_id: Option<i64>,
    current_ws_id: Option<i64>,
    raw_target: &str,
    is_omarchy: bool,
) -> Option<String> {
    let trimmed = raw_target.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "next" | "+1" => return Some("m+1".to_owned()),
        "prev" | "previous" | "-1" => return Some("m-1".to_owned()),
        "former" | "back" => return Some("previous_per_monitor".to_owned()),
        _ => {}
    }
    if let Ok(slot) = trimmed.parse::<i64>() {
        if (1..=10).contains(&slot) && is_omarchy {
            // Omarchy assigns per-monitor workspace blocks of 10 (monitor 0 -> 1..10,
            // monitor 1 -> 11..20, etc.) based on the monitor's current workspace block!
            let base_ws = current_ws_id
                .or_else(|| {
                    current_mon_id
                        .and_then(|id| monitors.iter().find(|m| m.id == id))
                        .and_then(|m| m.active_workspace_id)
                })
                .or_else(|| {
                    monitors
                        .iter()
                        .find(|m| m.focused)
                        .and_then(|m| m.active_workspace_id)
                })
                .unwrap_or(1);
            let block_base = if base_ws > 0 {
                ((base_ws - 1) / 10) * 10
            } else {
                0
            };
            return Some((block_base + slot).to_string());
        }
        if slot > 0 {
            return Some(slot.to_string());
        }
    }
    hypr_sanitize_ident(raw_target)
}

#[allow(clippy::too_many_lines)]
fn manage_hyprland_window(
    req: &WindowManagementRequest,
    preemption_gate: &PreemptionGate,
    last_synthetic_cursor: &Mutex<Option<(Point, Instant)>>,
) -> Result<WindowManagementOutcome, OsError> {
    preemption_gate.suppress_synthetic_pointer_for(600, unix_now_ms());
    let monitors_raw = hyprland_ipc_request("j/monitors")
        .ok_or_else(|| OsError::Driver("Hyprland IPC j/monitors unavailable".to_owned()))?;
    let monitors = parse_hyprland_monitors_detailed(&monitors_raw);
    let is_omarchy = detect_linux_omarchy();

    // Workspace-only / monitor-focus actions that don't require a target window:
    match req.action {
        WindowAction::SwitchWorkspace => {
            let raw_ws = req
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    OsError::Driver(
                        "switch_workspace requires target workspace (e.g. '1'..'10', 'next', 'prev')"
                            .to_owned(),
                    )
                })?;
            let focused_mon = monitors
                .iter()
                .find(|m| m.focused)
                .or_else(|| monitors.first());
            let ws_before = focused_mon.and_then(|m| m.active_workspace_id);
            let resolved_ws = resolve_omarchy_workspace_id(
                &monitors,
                focused_mon.map(|m| m.id),
                ws_before,
                raw_ws,
                is_omarchy,
            )
            .ok_or_else(|| OsError::Driver(format!("invalid workspace target '{raw_ws}'")))?;
            let ok = hypr_dispatch_lua_or_legacy(
                &format!(r#"hl.dsp.focus({{workspace="{resolved_ws}"}})"#),
                &format!("workspace {resolved_ws}"),
            );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed switching to workspace '{resolved_ws}'"
                )));
            }
            std::thread::sleep(Duration::from_millis(60));
            if let Some(pt) = query_hyprland_cursor_pos() {
                record_synthetic_cursor_for_focus(pt, preemption_gate, last_synthetic_cursor);
            }
            let after_mons = hyprland_ipc_request("j/monitors")
                .map(|r| parse_hyprland_monitors_detailed(&r))
                .unwrap_or_default();
            let after_mon = after_mons
                .iter()
                .find(|m| m.focused)
                .or_else(|| after_mons.first());
            let ws_after = after_mon.and_then(|m| {
                m.active_workspace_name
                    .clone()
                    .or_else(|| m.active_workspace_id.map(|i| i.to_string()))
            });
            return Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!(
                    "Switched to workspace {}",
                    ws_after.as_deref().unwrap_or(&resolved_ws)
                ),
                target_app: None,
                target_window_title: None,
                monitor_before: focused_mon.map(|m| m.name.clone()),
                monitor_after: after_mon.map(|m| m.name.clone()),
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: ws_after,
                verified: true,
            });
        }
        WindowAction::FocusMonitor => {
            let focused_mon = monitors
                .iter()
                .find(|m| m.focused)
                .or_else(|| monitors.first());
            let target_mon = resolve_target_hypr_monitor(
                &monitors,
                focused_mon.map(|m| m.id),
                req.target.as_deref(),
            )
            .ok_or_else(|| {
                OsError::Driver(format!(
                    "no monitor matched '{}'",
                    req.target.as_deref().unwrap_or("next")
                ))
            })?;
            let mon_before = focused_mon.map(|m| m.name.clone());
            let ok = hyprland_dispatch_focus_monitor(&target_mon.name);
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed focusing monitor '{}'",
                    target_mon.name
                )));
            }
            std::thread::sleep(Duration::from_millis(60));
            if let Some(pt) = query_hyprland_cursor_pos() {
                record_synthetic_cursor_for_focus(pt, preemption_gate, last_synthetic_cursor);
            }
            let after_mons = hyprland_ipc_request("j/monitors")
                .map(|r| parse_hyprland_monitors_detailed(&r))
                .unwrap_or_default();
            let after_focused = after_mons.iter().find(|m| m.focused);
            let verified =
                after_focused.is_some_and(|m| m.name.eq_ignore_ascii_case(&target_mon.name));
            return Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!("Focused monitor {}", target_mon.name),
                target_app: None,
                target_window_title: None,
                monitor_before: mon_before,
                monitor_after: after_focused
                    .map(|m| m.name.clone())
                    .or_else(|| Some(target_mon.name.clone())),
                workspace_before: focused_mon
                    .and_then(|m| m.active_workspace_id.map(|w| w.to_string())),
                workspace_after: after_focused
                    .and_then(|m| m.active_workspace_id.map(|w| w.to_string())),
                verified,
            });
        }
        _ => {}
    }

    // Window-scoped actions: resolve target client cleanly across all monitors!
    let clients_raw = hyprland_ipc_request("j/clients")
        .ok_or_else(|| OsError::Driver("Hyprland IPC j/clients unavailable".to_owned()))?;
    let active_raw = hyprland_ipc_request("j/activewindow");
    let target = resolve_hypr_target_client(
        &clients_raw,
        Some(&monitors_raw),
        active_raw.as_deref(),
        req,
    )?;

    let before_state = hypr_client_state_by_addr(&target.address);
    let mon_before_id = before_state.and_then(|s| s.0);
    let mon_before_name = target.monitor_name.clone().or_else(|| {
        mon_before_id.and_then(|mid| {
            monitors
                .iter()
                .find(|m| m.id == mid)
                .map(|m| m.name.clone())
        })
    });
    let ws_before = target
        .workspace_id
        .or_else(|| before_state.and_then(|s| s.1));
    let floating_before = before_state.is_some_and(|s| s.2);
    let fullscreen_before = before_state.map_or(0, |s| s.3);

    match req.action {
        WindowAction::MoveToMonitor => {
            if monitors.len() < 2 {
                return Err(OsError::Driver(
                    "only one active monitor is connected; cannot move window to another monitor"
                        .to_owned(),
                ));
            }
            let dest_mon =
                resolve_target_hypr_monitor(&monitors, mon_before_id, req.target.as_deref())
                    .ok_or_else(|| {
                        OsError::Driver(format!(
                            "no monitor matched target '{}'",
                            req.target.as_deref().unwrap_or("other")
                        ))
                    })?;
            if mon_before_id == Some(dest_mon.id) {
                return Ok(WindowManagementOutcome {
                    ok: true,
                    action: req.action.as_str().to_owned(),
                    summary: format!("{} is already on monitor {}", target.class, dest_mon.name),
                    target_app: Some(target.class),
                    target_window_title: (!target.title.is_empty()).then_some(target.title),
                    monitor_before: mon_before_name,
                    monitor_after: Some(dest_mon.name.clone()),
                    workspace_before: ws_before.map(|w| w.to_string()),
                    workspace_after: ws_before.map(|w| w.to_string()),
                    verified: true,
                });
            }

            // Primary Hyprland 0.57+ path: move window directly onto target monitor's active
            // workspace (or monitor name) via `hl.dsp.window.move` with explicit window address!
            let dest_ws_id = dest_mon.active_workspace_id;
            let moved_by_ws = dest_ws_id.is_some_and(|ws_id| {
                hypr_dispatch_lua_or_legacy(
                    &format!(
                        r#"hl.dsp.window.move({{workspace="{ws_id}",follow=true,window="address:{}"}})"#,
                        target.address
                    ),
                    &format!("movetoworkspace {ws_id},address:{}", target.address),
                )
            });
            if !moved_by_ws {
                let _ = hypr_dispatch_lua_or_legacy(
                    &format!(
                        r#"hl.dsp.window.move({{monitor="{}",window="address:{}"}})"#,
                        dest_mon.name, target.address
                    ),
                    &format!("movewindow mon:{}", dest_mon.name),
                );
            }

            // Poll up to 240 ms for Hyprland to report the window on `dest_mon.id`.
            let deadline = Instant::now() + Duration::from_millis(240);
            let mut after_state = hypr_client_state_by_addr(&target.address);
            while after_state.and_then(|s| s.0) != Some(dest_mon.id) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(25));
                after_state = hypr_client_state_by_addr(&target.address);
            }

            // Fallback: focus the window first and dispatch `hl.dsp.window.move({monitor=...})`.
            if after_state.and_then(|s| s.0) != Some(dest_mon.id) {
                let _ = focus_hyprland_client_verified(
                    &target,
                    &target.class,
                    preemption_gate,
                    last_synthetic_cursor,
                );
                let _ = hypr_dispatch_lua_or_legacy(
                    &format!(r#"hl.dsp.window.move({{monitor="{}"}})"#, dest_mon.name),
                    &format!("movewindow mon:{}", dest_mon.name),
                );
                let retry_deadline = Instant::now() + Duration::from_millis(200);
                while after_state.and_then(|s| s.0) != Some(dest_mon.id)
                    && Instant::now() < retry_deadline
                {
                    std::thread::sleep(Duration::from_millis(25));
                    after_state = hypr_client_state_by_addr(&target.address);
                }
            }

            if let Some(pt) = query_hyprland_cursor_pos() {
                record_synthetic_cursor_for_focus(pt, preemption_gate, last_synthetic_cursor);
            }

            let actual_mon_id = after_state.and_then(|s| s.0);
            let actual_mon_name = actual_mon_id
                .and_then(|mid| monitors.iter().find(|m| m.id == mid))
                .map(|m| m.name.clone());
            let verified = actual_mon_id == Some(dest_mon.id);
            if !verified {
                return Err(OsError::Driver(format!(
                    "Hyprland failed moving '{}' to monitor {} (still on {})",
                    target.class,
                    dest_mon.name,
                    actual_mon_name.as_deref().unwrap_or("unknown")
                )));
            }
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!("Moved {} to monitor {}", target.class, dest_mon.name),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name,
                monitor_after: actual_mon_name.or_else(|| Some(dest_mon.name.clone())),
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: after_state.and_then(|s| s.1).map(|w| w.to_string()),
                verified: true,
            })
        }
        WindowAction::MoveToWorkspace => {
            let raw_ws = req
                .target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    OsError::Driver(
                        "move_to_workspace requires target workspace (e.g. '1'..'10', 'next', 'prev')"
                            .to_owned(),
                    )
                })?;
            let resolved_ws = resolve_omarchy_workspace_id(
                &monitors,
                mon_before_id,
                ws_before,
                raw_ws,
                is_omarchy,
            )
            .ok_or_else(|| OsError::Driver(format!("invalid workspace target '{raw_ws}'")))?;
            let ok = hypr_dispatch_lua_or_legacy(
                &format!(
                    r#"hl.dsp.window.move({{workspace="{resolved_ws}",follow=true,window="address:{}"}})"#,
                    target.address
                ),
                &format!("movetoworkspace {resolved_ws},address:{}", target.address),
            );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed moving '{}' to workspace '{resolved_ws}'",
                    target.class
                )));
            }
            std::thread::sleep(Duration::from_millis(60));
            if let Some(pt) = query_hyprland_cursor_pos() {
                record_synthetic_cursor_for_focus(pt, preemption_gate, last_synthetic_cursor);
            }
            let after_state = hypr_client_state_by_addr(&target.address);
            let ws_after = after_state.and_then(|s| s.1).map(|w| w.to_string());
            let verified = ws_after.as_deref() != ws_before.map(|w| w.to_string()).as_deref()
                || ws_after.as_deref() == Some(resolved_ws.as_str());
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!(
                    "Moved {} to workspace {}",
                    target.class,
                    ws_after.as_deref().unwrap_or(&resolved_ws)
                ),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name.clone(),
                monitor_after: after_state
                    .and_then(|s| s.0)
                    .and_then(|mid| monitors.iter().find(|m| m.id == mid))
                    .map(|m| m.name.clone())
                    .or(mon_before_name),
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: ws_after,
                verified,
            })
        }
        WindowAction::Close => {
            preemption_gate.suppress_synthetic_pointer_for(700, unix_now_ms());
            let ok = hypr_dispatch_lua_or_legacy(
                &format!(
                    r#"hl.dsp.window.close({{window="address:{}"}})"#,
                    target.address
                ),
                &format!("closewindow address:{}", target.address),
            );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed closing '{}' ({})",
                    target.class, target.address
                )));
            }
            // Poll up to 220 ms for clean close; if the exact window address is STILL present
            // in `j/clients`, retry via `hl.get_window` and legacy `closewindow address:...`!
            let first_deadline = Instant::now() + Duration::from_millis(220);
            let mut closed = hypr_client_state_by_addr(&target.address).is_none();
            while !closed && Instant::now() < first_deadline {
                std::thread::sleep(Duration::from_millis(30));
                closed = hypr_client_state_by_addr(&target.address).is_none();
            }
            if !closed {
                let _ = hyprland_ipc_request(&format!(
                    r#"dispatch hl.dsp.window.close({{window=hl.get_window("address:{}")}})"#,
                    target.address
                ));
                let _ = hyprland_ipc_request(&format!(
                    "dispatch closewindow address:{}",
                    target.address
                ));
                let retry_deadline = Instant::now() + Duration::from_millis(280);
                while !closed && Instant::now() < retry_deadline {
                    std::thread::sleep(Duration::from_millis(35));
                    closed = hypr_client_state_by_addr(&target.address).is_none();
                }
            }
            if let Some(pt) = query_hyprland_cursor_pos() {
                record_synthetic_cursor_for_focus(pt, preemption_gate, last_synthetic_cursor);
            }
            if !closed {
                return Err(OsError::Driver(format!(
                    "Requested close on '{}' (title=\"{}\", address={}), but that window is still open (it may be showing an unsaved-changes confirmation dialog or blocking close)",
                    target.class, target.title, target.address
                )));
            }
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!("Closed {}", target.class),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name,
                monitor_after: None,
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: None,
                verified: true,
            })
        }
        WindowAction::Fullscreen => {
            let ok = hypr_dispatch_lua_or_legacy(
                &format!(
                    r#"hl.dsp.window.fullscreen({{mode="fullscreen",action="toggle",window="address:{}"}})"#,
                    target.address
                ),
                "fullscreen 0",
            );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed toggling fullscreen on '{}'",
                    target.class
                )));
            }
            std::thread::sleep(Duration::from_millis(60));
            let fs_after = hypr_client_state_by_addr(&target.address).map_or(0, |s| s.3);
            let verified = fs_after != fullscreen_before;
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!(
                    "Toggled fullscreen on {} (fullscreen={})",
                    target.class,
                    fs_after != 0
                ),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name.clone(),
                monitor_after: mon_before_name,
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: ws_before.map(|w| w.to_string()),
                verified,
            })
        }
        WindowAction::Maximize => {
            let ok = hypr_dispatch_lua_or_legacy(
                &format!(
                    r#"hl.dsp.window.fullscreen({{mode="maximized",action="toggle",window="address:{}"}})"#,
                    target.address
                ),
                "fullscreen 1",
            );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed toggling maximize on '{}'",
                    target.class
                )));
            }
            std::thread::sleep(Duration::from_millis(60));
            let fs_after = hypr_client_state_by_addr(&target.address).map_or(0, |s| s.3);
            let verified = fs_after != fullscreen_before;
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!(
                    "Toggled maximize on {} (maximized={})",
                    target.class,
                    fs_after != 0
                ),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name.clone(),
                monitor_after: mon_before_name,
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: ws_before.map(|w| w.to_string()),
                verified,
            })
        }
        WindowAction::ToggleFloat => {
            let ok = hypr_dispatch_lua_or_legacy(
                &format!(
                    r#"hl.dsp.window.float({{action="toggle",window="address:{}"}})"#,
                    target.address
                ),
                &format!("togglefloating address:{}", target.address),
            );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed toggling float on '{}'",
                    target.class
                )));
            }
            std::thread::sleep(Duration::from_millis(60));
            let fl_after = hypr_client_state_by_addr(&target.address).is_some_and(|s| s.2);
            let verified = fl_after != floating_before;
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!("Toggled floating on {} (floating={fl_after})", target.class),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name.clone(),
                monitor_after: mon_before_name,
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: ws_before.map(|w| w.to_string()),
                verified,
            })
        }
        WindowAction::Minimize => {
            let minimized_via_omarchy = is_omarchy
                && Command::new("omarchy-hyprland-window-minimize")
                    .arg(&target.address)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success());
            let ok = minimized_via_omarchy
                || hypr_dispatch_lua_or_legacy(
                    &format!(
                        r#"hl.dsp.window.move({{workspace="special:minimized",follow=false,window="address:{}"}})"#,
                        target.address
                    ),
                    &format!(
                        "movetoworkspacesilent special:minimized,address:{}",
                        target.address
                    ),
                );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed minimizing '{}'",
                    target.class
                )));
            }
            std::thread::sleep(Duration::from_millis(60));
            let after_ws = hypr_client_state_by_addr(&target.address).and_then(|s| s.1);
            let verified = after_ws != ws_before;
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!("Minimized {}", target.class),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name,
                monitor_after: None,
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: Some("special:minimized".to_owned()),
                verified,
            })
        }
        WindowAction::Swap => {
            let dir = match req
                .target
                .as_deref()
                .map_or("right", str::trim)
                .to_ascii_lowercase()
                .as_str()
            {
                "left" | "l" => "l",
                "right" | "r" => "r",
                "up" | "u" => "u",
                "down" | "d" => "d",
                other => {
                    return Err(OsError::Driver(format!(
                        "invalid swap direction '{other}' (expected left, right, up, or down)"
                    )));
                }
            };
            let _ = focus_hyprland_client_verified(
                &target,
                &target.class,
                preemption_gate,
                last_synthetic_cursor,
            );
            let ok = hypr_dispatch_lua_or_legacy(
                &format!(r#"hl.dsp.window.swap({{direction="{dir}"}})"#),
                &format!("swapwindow {dir}"),
            );
            if !ok {
                return Err(OsError::Driver(format!(
                    "Hyprland failed swapping '{}' {dir}",
                    target.class
                )));
            }
            Ok(WindowManagementOutcome {
                ok: true,
                action: req.action.as_str().to_owned(),
                summary: format!("Swapped {} ({dir})", target.class),
                target_app: Some(target.class),
                target_window_title: (!target.title.is_empty()).then_some(target.title),
                monitor_before: mon_before_name.clone(),
                monitor_after: mon_before_name,
                workspace_before: ws_before.map(|w| w.to_string()),
                workspace_after: ws_before.map(|w| w.to_string()),
                verified: true,
            })
        }
        WindowAction::SwitchWorkspace | WindowAction::FocusMonitor => unreachable!(),
    }
}

fn manage_sway_window(req: &WindowManagementRequest) -> Result<WindowManagementOutcome, OsError> {
    let prefix = req
        .app
        .as_deref()
        .and_then(hypr_sanitize_ident)
        .map_or_else(String::new, |app| format!("[app_id=\"(?i){app}\"] "));
    let cmd = match req.action {
        WindowAction::Close => format!("{prefix}kill"),
        WindowAction::Fullscreen | WindowAction::Maximize => format!("{prefix}fullscreen toggle"),
        WindowAction::ToggleFloat => format!("{prefix}floating toggle"),
        WindowAction::Minimize => format!("{prefix}move scratchpad"),
        WindowAction::MoveToMonitor => {
            let dir = req
                .target
                .as_deref()
                .and_then(hypr_sanitize_ident)
                .unwrap_or_else(|| "next".to_owned());
            format!("{prefix}move container to output {dir}")
        }
        WindowAction::MoveToWorkspace => {
            let ws = req
                .target
                .as_deref()
                .and_then(hypr_sanitize_ident)
                .unwrap_or_else(|| "next".to_owned());
            format!("{prefix}move container to workspace {ws}")
        }
        WindowAction::SwitchWorkspace => {
            let ws = req
                .target
                .as_deref()
                .and_then(hypr_sanitize_ident)
                .unwrap_or_else(|| "next".to_owned());
            format!("workspace {ws}")
        }
        WindowAction::Swap => {
            let dir = req
                .target
                .as_deref()
                .and_then(hypr_sanitize_ident)
                .unwrap_or_else(|| "right".to_owned());
            format!("{prefix}move {dir}")
        }
        WindowAction::FocusMonitor => {
            let dir = req
                .target
                .as_deref()
                .and_then(hypr_sanitize_ident)
                .unwrap_or_else(|| "next".to_owned());
            format!("focus output {dir}")
        }
    };
    if sway_ipc_request(0, &cmd).is_some() {
        Ok(WindowManagementOutcome {
            ok: true,
            action: req.action.as_str().to_owned(),
            summary: format!("Executed Sway command: {cmd}"),
            target_app: req.app.clone(),
            target_window_title: None,
            monitor_before: None,
            monitor_after: None,
            workspace_before: None,
            workspace_after: None,
            verified: true,
        })
    } else {
        Err(OsError::Driver(format!("Sway IPC command failed: '{cmd}'")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ppm_p6_frame_and_roundtrips_restore_token() {
        let mut ppm = b"P6\n# grim capture\n2 2\n255\n".to_vec();
        ppm.extend_from_slice(&[255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255]);
        let (w, h, rgb) = parse_ppm_p6(&ppm).expect("parse ppm");
        assert_eq!((w, h), (2, 2));
        assert_eq!(rgb.len(), 12);

        let dir =
            std::env::temp_dir().join(format!("symbiosis-portal-tok-{}", Uuid::new_v4().simple()));
        let store = PortalRestoreTokenStore::new(dir.join("restore_token"));
        assert_eq!(store.load(), None);
        store.save("tok-12345").expect("save token");
        assert_eq!(store.load().as_deref(), Some("tok-12345"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn selects_wlr_virtual_input_first_for_hyprland_sway_and_portal_for_gnome_kde() {
        assert_eq!(
            select_wayland_input_strategy(WaylandCompositor::Hyprland),
            WaylandInputStrategy::WlrVirtualInputFirst
        );
        assert_eq!(
            select_wayland_input_strategy(WaylandCompositor::Sway),
            WaylandInputStrategy::WlrVirtualInputFirst
        );
        assert_eq!(
            select_wayland_input_strategy(WaylandCompositor::WlrootsOther),
            WaylandInputStrategy::WlrVirtualInputFirst
        );
        assert_eq!(
            select_wayland_input_strategy(WaylandCompositor::Gnome),
            WaylandInputStrategy::PortalRemoteDesktop
        );
        assert_eq!(
            select_wayland_input_strategy(WaylandCompositor::Kde),
            WaylandInputStrategy::PortalRemoteDesktop
        );
    }

    #[test]
    fn parses_wayland_scroll_payloads_accurately() {
        assert_eq!(
            parse_wayland_scroll_delta(Some("down:3")),
            (0.0, 45.0, 0, 3)
        );
        assert_eq!(
            parse_wayland_scroll_delta(Some("up:10")),
            (0.0, -150.0, 0, -10)
        );
        assert_eq!(
            parse_wayland_scroll_delta(Some("right:2")),
            (30.0, 0.0, 2, 0)
        );
        assert_eq!(
            parse_wayland_scroll_delta(Some("left:4")),
            (-60.0, 0.0, -4, 0)
        );
        assert_eq!(
            parse_wayland_scroll_delta(Some("-120.0")),
            (0.0, -120.0, 0, -8)
        );
        assert_eq!(parse_wayland_scroll_delta(None), (0.0, 45.0, 0, 3));
    }

    #[test]
    fn normalizes_wl_shm_formats_and_y_invert_correctly() {
        // Xbgr8888 (R=10, G=20, B=30) -> BGRA8 (B=30, G=20, R=10, A=255) + YInvert flips rows
        let mut buf = vec![
            10, 20, 30, 0, // row 0: RGB=(10,20,30)
            40, 50, 60, 0, // row 1: RGB=(40,50,60)
        ];
        normalize_shm_pixels_to_bgra8(&mut buf, wl_shm::Format::Xbgr8888, 1, 2, 4, true)
            .expect("normalize Xbgr8888 + YInvert");
        assert_eq!(&buf[0..4], &[60, 50, 40, 255]);
        assert_eq!(&buf[4..8], &[30, 20, 10, 255]);

        // Xrgb2101010: R=1023, G=512, B=0
        let word: u32 = (1023 << 20) | (512 << 10);
        let mut buf10 = word.to_le_bytes().to_vec();
        normalize_shm_pixels_to_bgra8(&mut buf10, wl_shm::Format::Xrgb2101010, 1, 1, 4, false)
            .expect("normalize Xrgb2101010");
        assert_eq!(buf10, vec![0, 128, 255, 255]);
    }

    #[test]
    fn offsets_window_local_atspi_rects_and_filters_virtual_evdev_devices() {
        let win = Rect {
            x: 500,
            y: 200,
            width: 800,
            height: 600,
        };
        let local = Rect {
            x: 40,
            y: 60,
            width: 150,
            height: 30,
        };
        assert_eq!(
            translate_wayland_atspi_rect(local, Some(win)),
            Rect {
                x: 540,
                y: 260,
                width: 150,
                height: 30,
            }
        );

        assert!(is_virtual_evdev_device(BUS_VIRTUAL, "Any Device"));
        assert!(is_virtual_evdev_device(0x03, "ydotool virtual device"));
        assert!(!is_virtual_evdev_device(0x03, "Logitech MX Master 3S"));
    }

    #[test]
    fn matches_hyprland_clients_for_reverse_dns_class_and_title() {
        let json = r#"[
            {"address":"0x55a1cc716fd0","mapped":true,"hidden":false,"class":"org.mozilla.Thunderbird","initialClass":"org.mozilla.Thunderbird","title":"Inbox - Mozilla Thunderbird"},
            {"address":"0x55a1cc3af910","mapped":true,"hidden":false,"class":"brave-browser","initialClass":"brave-browser","title":"Docs - Brave"}
        ]"#;
        assert_eq!(
            match_hyprland_client_address_from_json(json, "Thunderbird").as_deref(),
            Some("0x55a1cc716fd0")
        );
        assert_eq!(
            match_hyprland_client_address_from_json(json, "Thunderboard").as_deref(),
            Some("0x55a1cc716fd0")
        );
        assert_eq!(
            match_hyprland_client_address_from_json(json, "brave").as_deref(),
            Some("0x55a1cc3af910")
        );
        assert_eq!(
            match_hyprland_client_address_from_json(json, "NonExistentApp"),
            None
        );

        // Smooth glide waypoints interpolate smoothly and end strictly at destination.
        let pts = compute_glide_waypoints(Point { x: 100, y: 100 }, Point { x: 500, y: 300 }, 6);
        assert_eq!(pts.len(), 6);
        assert_eq!(pts.last().copied(), Some(Point { x: 500, y: 300 }));
        assert!(pts[0].x > 100 && pts[0].x < 500);
    }

    #[test]
    fn hyprland_snapshot_selects_active_window_monitor_with_offset_and_scale() {
        // Dual-monitor setup: Monitor 0 (HDMI-A-1) at (0,0) 1920x1080 scale=1,
        // Monitor 1 (DP-1) at (1920,0) 3440x1440 scale=1 (focused: true),
        // AND active window is on Monitor 0 (Brave) -> MUST select HDMI-A-1!
        let monitors_dual = r#"[
            {"id":0,"name":"HDMI-A-1","x":0,"y":0,"width":1920,"height":1080,"scale":1.0,"transform":0,"focused":false,"activeWorkspace":{"id":1}},
            {"id":1,"name":"DP-1","x":1920,"y":0,"width":3440,"height":1440,"scale":1.0,"transform":0,"focused":true,"activeWorkspace":{"id":11}}
        ]"#;
        let active_mon0 = r#"{"address":"0xabc","class":"brave-browser","monitor":0,"workspace":{"id":1},"at":[12,38],"size":[1896,1030]}"#;
        let clients = r#"[
            {"address":"0xabc","mapped":true,"hidden":false,"pid":100,"class":"brave-browser","title":"Uber Eats","workspace":{"id":1,"name":"1"},"at":[12,38],"size":[1896,1030]},
            {"address":"0xdef","mapped":true,"hidden":false,"pid":200,"class":"orca-ide","title":"Orca","workspace":{"id":11,"name":"11"},"at":[1932,38],"size":[1622,1390]},
            {"address":"0x999","mapped":true,"hidden":false,"pid":300,"class":"org.mozilla.Thunderbird","title":"Inbox","workspace":{"id":11,"name":"11"},"at":[4223,38],"size":[1125,1390]}
        ]"#;

        let snap0 = parse_hyprland_snapshot_json(
            Some(active_mon0),
            Some(monitors_dual),
            Some(clients),
            9999,
        );
        assert_eq!(snap0.focused_monitor_name.as_deref(), Some("HDMI-A-1"));
        assert_eq!(
            snap0.focused_monitor_bounds,
            Some(Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080
            })
        );
        assert_eq!(
            snap0.extents,
            Some(DesktopExtents {
                origin_x: 0,
                origin_y: 0,
                width: 5360,
                height: 1440
            })
        );

        // Now active window is Thunderbird on Monitor 1 (DP-1) -> MUST capture DP-1 (1920,0 3440x1440)
        // and include visible tiled windows on workspace 11!
        let active_mon1 = r#"{"address":"0x999","class":"org.mozilla.Thunderbird","monitor":1,"workspace":{"id":11},"at":[4223,38],"size":[1125,1390]}"#;
        let snap1 = parse_hyprland_snapshot_json(
            Some(active_mon1),
            Some(monitors_dual),
            Some(clients),
            9999,
        );
        assert_eq!(snap1.focused_monitor_name.as_deref(), Some("DP-1"));
        assert_eq!(
            snap1.focused_monitor_bounds,
            Some(Rect {
                x: 1920,
                y: 0,
                width: 3440,
                height: 1440
            })
        );
        assert_eq!(snap1.visible_windows.len(), 2);
        assert!(
            snap1
                .visible_windows
                .iter()
                .any(|w| w.app_name == "orca-ide")
        );
        assert!(
            snap1
                .visible_windows
                .iter()
                .any(|w| w.app_name == "org.mozilla.Thunderbird" && w.focused)
        );

        // HiDPI Monitor 1 at (3440, 0) with physical 3840x2160 at scale 1.5 -> logical 2560x1440!
        let monitors_hidpi = r#"[
            {"id":0,"name":"DP-1","x":0,"y":0,"width":3440,"height":1440,"scale":1.0,"transform":0,"focused":false,"activeWorkspace":{"id":1}},
            {"id":1,"name":"DP-2","x":3440,"y":0,"width":3840,"height":2160,"scale":1.5,"transform":0,"focused":true,"activeWorkspace":{"id":2}}
        ]"#;
        let active_hidpi = r#"{"address":"0x777","class":"discord","monitor":1,"workspace":{"id":2},"at":[3500,40],"size":[1200,1000]}"#;
        let snap_hi =
            parse_hyprland_snapshot_json(Some(active_hidpi), Some(monitors_hidpi), None, 9999);
        assert_eq!(snap_hi.focused_monitor_name.as_deref(), Some("DP-2"));
        assert_eq!(
            snap_hi.focused_monitor_bounds,
            Some(Rect {
                x: 3440,
                y: 0,
                width: 2560,
                height: 1440
            })
        );
        assert_eq!(
            snap_hi.extents,
            Some(DesktopExtents {
                origin_x: 0,
                origin_y: 0,
                width: 6000,
                height: 1440
            })
        );
    }

    #[test]
    fn cold_launch_active_window_matcher_and_compact_live_stream_jpeg_bounds() {
        let tb_active = r#"{"address":"0x123","class":"org.mozilla.Thunderbird","initialClass":"thunderbird","title":"Inbox - Mozilla Thunderbird"}"#;
        let symb_active = r#"{"address":"0x456","class":"symbiosis-desktop","initialClass":"symbiosis-desktop","title":"Symbiosis"}"#;

        assert!(hyprland_active_window_matches_app(tb_active, "Thunderbird"));
        assert!(hyprland_active_window_matches_app(
            tb_active,
            "org.mozilla.Thunderbird"
        ));
        assert!(!hyprland_active_window_matches_app(
            symb_active,
            "Thunderbird"
        ));

        let rgb = vec![96u8; 1920 * 1080 * 3];
        let full = encode_rgb_to_jpeg_scaled(
            &rgb,
            1920,
            1080,
            PLANNER_JPEG_MAX_WIDTH,
            PLANNER_JPEG_QUALITY,
        )
        .expect("full jpeg");
        let compact = encode_rgb_to_jpeg_scaled(
            &rgb,
            1920,
            1080,
            LIVE_STREAM_JPEG_MAX_WIDTH,
            LIVE_STREAM_JPEG_QUALITY,
        )
        .expect("compact jpeg");
        assert!(compact.len() < full.len());
        assert_eq!(LIVE_STREAM_JPEG_MAX_WIDTH, 1024);
        assert_eq!(PLANNER_JPEG_MAX_WIDTH, 1920);
    }

    #[test]
    fn hyprland_snapshot_populates_all_visible_windows_across_dual_monitors_and_prefers_tabbed_brave()
     {
        let monitors_dual = r#"[
            {"id":0,"name":"HDMI-A-1","x":0,"y":0,"width":1920,"height":1080,"scale":1.0,"transform":0,"focused":false,"activeWorkspace":{"id":1}},
            {"id":1,"name":"DP-1","x":1920,"y":0,"width":3440,"height":1440,"scale":1.0,"transform":0,"focused":true,"activeWorkspace":{"id":11}}
        ]"#;
        let active_dp1 = r#"{"address":"0xdef","class":"orca-ide","title":"Orca IDE","monitor":1,"workspace":{"id":11},"at":[1932,38],"size":[1701,1390]}"#;
        let clients = r#"[
            {"address":"0x111","mapped":true,"hidden":false,"pid":100,"class":"brave-browser","title":"Brave","focusHistoryID":2,"monitor":0,"workspace":{"id":1,"name":"1"},"at":[967,38],"size":[941,1030]},
            {"address":"0x222","mapped":true,"hidden":false,"pid":101,"class":"brave-browser","title":"Uber Eats - Brave","focusHistoryID":5,"monitor":0,"workspace":{"id":1,"name":"1"},"at":[12,38],"size":[941,1030]},
            {"address":"0xdef","mapped":true,"hidden":false,"pid":200,"class":"orca-ide","title":"Orca IDE","focusHistoryID":0,"monitor":1,"workspace":{"id":11,"name":"11"},"at":[1932,38],"size":[1701,1390]},
            {"address":"0x999","mapped":true,"hidden":false,"pid":300,"class":"org.mozilla.Thunderbird","title":"Inbox - Mozilla Thunderbird","focusHistoryID":1,"monitor":1,"workspace":{"id":11,"name":"11"},"at":[4502,38],"size":[846,1390]},
            {"address":"0xoff","mapped":true,"hidden":false,"pid":400,"class":"kitty","title":"Hidden Workspace","focusHistoryID":6,"monitor":0,"workspace":{"id":2,"name":"2"},"at":[12,38],"size":[941,1030]}
        ]"#;

        let snap = parse_hyprland_snapshot_json(
            Some(active_dp1),
            Some(monitors_dual),
            Some(clients),
            9999,
        );
        assert_eq!(snap.focused_monitor_name.as_deref(), Some("DP-1"));
        assert_eq!(snap.active_window_title.as_deref(), Some("Orca IDE"));
        // Active monitor DP-1 has 2 visible windows, while all_visible_windows includes active-workspace
        // windows across BOTH HDMI-A-1 (ws 1) and DP-1 (ws 11), excluding inactive ws 2!
        assert_eq!(snap.visible_windows.len(), 2);
        assert_eq!(snap.all_visible_windows.len(), 4);
        assert!(
            !snap
                .all_visible_windows
                .iter()
                .any(|w| w.app_name == "kitty"),
            "inactive workspace windows must not appear in all_visible_windows"
        );
        let brave_tab = snap
            .all_visible_windows
            .iter()
            .find(|w| w.title == "Uber Eats - Brave")
            .expect("Brave window on HDMI-A-1 must appear in all_visible_windows");
        assert_eq!(brave_tab.monitor_name.as_deref(), Some("HDMI-A-1"));
        assert_eq!(
            brave_tab.monitor_bounds,
            Some(Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            })
        );

        // Profile picker detection + client match tie-breaking: MUST prefer tabbed Brave ("0x222")
        // over bare Profile Picker ("0x111"), even if the picker had a lower focusHistoryID!
        assert!(is_bare_browser_profile_picker_title(
            "brave-browser",
            "Brave"
        ));
        assert!(!is_bare_browser_profile_picker_title(
            "brave-browser",
            "Uber Eats - Brave"
        ));
        let matched = match_hyprland_client_from_json(clients, Some(monitors_dual), "Brave")
            .expect("match Brave");
        assert_eq!(matched.address, "0x222");
        assert_eq!(matched.monitor_name.as_deref(), Some("HDMI-A-1"));
        assert_eq!(matched.workspace_id, Some(1));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hyprland_window_management_resolves_monitors_omarchy_workspaces_and_protects_symbiosis() {
        let monitors_dual = r#"[
            {"id":0,"name":"HDMI-A-1","x":0,"y":0,"width":1920,"height":1080,"scale":1.0,"transform":0,"focused":false,"activeWorkspace":{"id":1}},
            {"id":1,"name":"DP-1","x":1920,"y":0,"width":3440,"height":1440,"scale":1.0,"transform":0,"focused":true,"activeWorkspace":{"id":11}}
        ]"#;
        let active_sym = r#"{"address":"0x5a01","pid":10,"class":"symbiosis-desktop","title":"Symbiosis","focusHistoryID":0,"monitor":1,"workspace":{"id":11,"name":"11"},"at":[2000,100],"size":[900,700]}"#;
        let clients = r#"[
            {"address":"0x5a01","mapped":true,"hidden":false,"pid":10,"class":"symbiosis-desktop","title":"Symbiosis","focusHistoryID":0,"monitor":1,"workspace":{"id":11,"name":"11"},"at":[2000,100],"size":[900,700]},
            {"address":"0xbeef","mapped":true,"hidden":false,"pid":101,"class":"brave-browser","title":"Uber Eats - Brave","focusHistoryID":1,"monitor":0,"workspace":{"id":1,"name":"1"},"at":[12,38],"size":[941,1030]}
        ]"#;
        let mons = parse_hyprland_monitors_detailed(monitors_dual);
        assert_eq!(mons.len(), 2);

        // Moving from HDMI-A-1 ("other" / "right" / "next") resolves to DP-1, and vice versa.
        assert_eq!(
            resolve_target_hypr_monitor(&mons, Some(0), Some("other"))
                .expect("other from HDMI")
                .name,
            "DP-1"
        );
        assert_eq!(
            resolve_target_hypr_monitor(&mons, Some(0), Some("right"))
                .expect("right from HDMI")
                .name,
            "DP-1"
        );
        assert_eq!(
            resolve_target_hypr_monitor(&mons, Some(1), Some("left"))
                .expect("left from DP-1")
                .name,
            "HDMI-A-1"
        );
        assert_eq!(
            resolve_target_hypr_monitor(&mons, Some(1), Some("HDMI-A-1"))
                .expect("named HDMI")
                .name,
            "HDMI-A-1"
        );

        // Omarchy per-monitor workspace blocks: monitor 0 -> 1..10, monitor 1 -> 11..20.
        assert_eq!(
            resolve_omarchy_workspace_id(&mons, Some(0), Some(1), "3", true).as_deref(),
            Some("3")
        );
        assert_eq!(
            resolve_omarchy_workspace_id(&mons, Some(1), Some(11), "3", true).as_deref(),
            Some("13")
        );
        assert_eq!(
            resolve_omarchy_workspace_id(&mons, Some(1), Some(11), "14", true).as_deref(),
            Some("14")
        );
        assert_eq!(
            resolve_omarchy_workspace_id(&mons, Some(1), Some(11), "3", false).as_deref(),
            Some("3")
        );

        // Self-close protection: closing without `app` while Symbiosis is focused MUST be refused!
        let close_req = WindowManagementRequest {
            action: WindowAction::Close,
            app: None,
            target: None,
        };
        assert!(matches!(
            resolve_hypr_target_client(clients, Some(monitors_dual), Some(active_sym), &close_req),
            Err(OsError::PermissionDenied(_))
        ));

        // Non-close window action while Symbiosis holds focus gracefully picks the most recent
        // non-Symbiosis window (`Brave`)!
        let move_req = WindowManagementRequest {
            action: WindowAction::MoveToMonitor,
            app: None,
            target: Some("other".to_owned()),
        };
        let picked =
            resolve_hypr_target_client(clients, Some(monitors_dual), Some(active_sym), &move_req)
                .expect("should fall back to Brave instead of Symbiosis");
        assert_eq!(picked.address, "0xbeef");
        assert_eq!(picked.class, "brave-browser");

        // When explicitly requested by app name, Symbiosis can be matched explicitly.
        let explicit_req = WindowManagementRequest {
            action: WindowAction::MoveToMonitor,
            app: Some("Symbiosis".to_owned()),
            target: Some("other".to_owned()),
        };
        let explicit = resolve_hypr_target_client(
            clients,
            Some(monitors_dual),
            Some(active_sym),
            &explicit_req,
        )
        .expect("explicit Symbiosis match");
        assert_eq!(explicit.address, "0x5a01");

        // Prompt context formatting includes OS, WM, and monitor topology cleanly.
        let env_info = DesktopEnvironmentInfo {
            os_label: "Omarchy (Arch Linux)".to_owned(),
            wm_label: "Hyprland 0.57.2".to_owned(),
            is_omarchy: true,
            monitors: vec![
                MonitorSummary {
                    name: "HDMI-A-1".to_owned(),
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                    focused: false,
                    active_workspace: Some("1".to_owned()),
                },
                MonitorSummary {
                    name: "DP-1".to_owned(),
                    x: 1920,
                    y: 0,
                    width: 3440,
                    height: 1440,
                    focused: true,
                    active_workspace: Some("11".to_owned()),
                },
            ],
        };
        let prompt = env_info.format_prompt_context();
        assert!(prompt.contains("Omarchy"));
        assert!(prompt.contains("HDMI-A-1"));
        assert!(prompt.contains("DP-1"));
        assert!(prompt.contains("manage_window"));
    }

    #[test]
    fn hyprland_matcher_excludes_brave_pwa_for_browser_and_targets_active_brave_on_close() {
        let monitors_dual = r#"[
            {"id":0,"name":"HDMI-A-1","x":0,"y":0,"width":1920,"height":1080,"scale":1.0,"transform":0,"focused":false,"activeWorkspace":{"id":1}},
            {"id":1,"name":"DP-1","x":1920,"y":0,"width":3440,"height":1440,"scale":1.0,"transform":0,"focused":true,"activeWorkspace":{"id":11}}
        ]"#;
        // Scenario observed in live session log: Servicebay Brave PWA has lower focusHistoryID=0
        // than the real `brave-browser` window (focusHistoryID=2)!
        let clients = r#"[
            {"address":"0x5a01","mapped":true,"hidden":false,"pid":201,"class":"brave-nfhoomncaiknghffmciebjnncgiaoomo-Default","initialClass":"brave-nfhoomncaiknghffmciebjnncgiaoomo-Default","title":"servicebay","focusHistoryID":0,"monitor":1,"workspace":{"id":11,"name":"11"},"at":[1920,38],"size":[1700,1380]},
            {"address":"0x5b02","mapped":true,"hidden":false,"pid":202,"class":"brave-browser","initialClass":"brave-browser","title":"(1) YouTube - Brave","focusHistoryID":2,"monitor":1,"workspace":{"id":11,"name":"11"},"at":[3620,38],"size":[1700,1380]},
            {"address":"0x5c03","mapped":true,"hidden":false,"pid":203,"class":"brave-browser","initialClass":"brave-browser","title":"Docs - Brave","focusHistoryID":4,"monitor":0,"workspace":{"id":1,"name":"1"},"at":[12,38],"size":[1896,1030]}
        ]"#;

        // 1. Targeting "Brave" MUST strictly ignore `brave-<32char>-Default` PWA and pick `brave-browser`!
        let brave_match = match_hyprland_client_from_json(clients, Some(monitors_dual), "Brave")
            .expect("must match real brave-browser");
        assert_eq!(brave_match.address, "0x5b02");
        assert_eq!(brave_match.class, "brave-browser");

        // 2. Explicitly requesting "servicebay" MUST still match the Servicebay PWA!
        let pwa_match = match_hyprland_client_from_json(clients, Some(monitors_dual), "servicebay")
            .expect("explicit PWA name must match");
        assert_eq!(pwa_match.address, "0x5a01");
        assert_eq!(
            pwa_match.class,
            "brave-nfhoomncaiknghffmciebjnncgiaoomo-Default"
        );

        // 3. `hyprland_active_window_matches_app` MUST reject the PWA for "Brave"!
        let pwa_active = r#"{"address":"0x5a01","class":"brave-nfhoomncaiknghffmciebjnncgiaoomo-Default","initialClass":"brave-nfhoomncaiknghffmciebjnncgiaoomo-Default","title":"servicebay"}"#;
        assert!(!hyprland_active_window_matches_app(pwa_active, "Brave"));
        assert!(hyprland_active_window_matches_app(pwa_active, "servicebay"));

        // 4. `manage_window(close, app="Brave")` when TWO `brave-browser` windows exist MUST
        //    prefer the CURRENTLY FOCUSED matching `brave-browser` window (`0x5c03`) over any
        //    background browser window (`0x5b02`) or PWA (`0x5a01`)!
        let active_docs_brave = r#"{"address":"0x5c03","pid":203,"class":"brave-browser","initialClass":"brave-browser","title":"Docs - Brave","focusHistoryID":0,"monitor":0,"workspace":{"id":1,"name":"1"},"at":[12,38],"size":[1896,1030]}"#;
        let close_req = WindowManagementRequest {
            action: WindowAction::Close,
            app: Some("Brave".to_owned()),
            target: None,
        };
        let target = resolve_hypr_target_client(
            clients,
            Some(monitors_dual),
            Some(active_docs_brave),
            &close_req,
        )
        .expect("must resolve active Brave window for close");
        assert_eq!(target.address, "0x5c03");
        assert_eq!(target.title, "Docs - Brave");

        // 5. If ONLY the Servicebay PWA is active when user asks to close "Brave", MUST NOT
        //    close the PWA — must select the real `brave-browser` window (`0x5b02`) instead!
        let target_from_pwa =
            resolve_hypr_target_client(clients, Some(monitors_dual), Some(pwa_active), &close_req)
                .expect("must resolve real brave-browser instead of active PWA");
        assert_eq!(target_from_pwa.address, "0x5b02");
        assert_eq!(target_from_pwa.class, "brave-browser");
    }
}
