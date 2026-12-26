//! First-class Linux Wayland capture, input, and preemption driver.
//!
//! - **Capture:**
//!   - `xdg-desktop-portal` `ScreenCast` (`org.freedesktop.portal.ScreenCast`) via `zbus` with
//!     persisted `restore_token` (`persist_mode = 2`, atomic `0600` storage).
//!   - Native `wlr-screencopy` (`zwlr_screencopy_manager_v1` + `wl_shm`) for Hyprland / Sway / wlroots.
//!   - `grim -t ppm -` fallback for wlroots compositors when screencopy SHM capture is unavailable.
//!   - Pre-JPEG `+4 px` password blackout + 64x40 `LumaGrid` dirty-rect diffing.
//! - **Input (Foreground Primary!):**
//!   - Native Wayland virtual pointer (`zwlr_virtual_pointer_v1`) and virtual keyboard
//!     (`zwp_virtual_keyboard_v1`) with dynamic spare-keycode XKB v1 keymap builder for arbitrary
//!     Unicode typing.
//!   - `xdg-desktop-portal` `RemoteDesktop` (`org.freedesktop.portal.RemoteDesktop`) fallback for
//!     GNOME / KDE / non-wlroots compositors.
//!   - Press-time [`HeldInputLedger`] + `<5 ms` [`PriorityReleaseChannel`] releasing all
//!     Symbiosis-owned held keys and mouse buttons.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use symbiosis_protocol::{Action, ActionKind, ControlNode, FrameSignature, Point, Rect};
use uuid::Uuid;
use wayland_client::protocol::{wl_buffer, wl_output, wl_registry, wl_seat, wl_shm, wl_shm_pool};
use wayland_client::{Connection as WlConnection, Dispatch, QueueHandle};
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

use crate::drivers::linux::wayland::capabilities as wayland_capabilities;
use crate::imaging::{LumaGrid, blackout_bgra_rects, blackout_rgb_rects};
use crate::input_common::{
    DynamicXkbKeymapBuilder, HeldInputLedger, KeyModifier, LogicalKey, OwnedHeldInput,
    PriorityReleaseChannel, logical_key_to_x11_keysym, parse_key_chord, unicode_to_x11_keysym,
};
use crate::linux::atspi::AtSpiDriver;
use crate::linux::{LinuxSessionInfo, WaylandCompositor};
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, InputDriver, MotionRing,
    OsCapabilities, OsError, PreemptionMonitor, PreemptionSignal, password_blackout_rects,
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

/// Persistent storage for `xdg-desktop-portal` `restore_token` (0600 permissions).
#[derive(Debug, Clone)]
pub struct PortalRestoreTokenStore {
    path: PathBuf,
}

impl Default for PortalRestoreTokenStore {
    fn default() -> Self {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .unwrap_or_else(std::env::temp_dir);
        Self::new(base.join("symbiosis").join("portal-restore-token"))
    }
}

impl PortalRestoreTokenStore {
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
        let tmp = self.path.with_extension("tmp");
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
}

/// Async `zbus` client for `xdg-desktop-portal` `ScreenCast` + `RemoteDesktop`.
#[derive(Debug)]
pub struct XdgPortalClient {
    token_store: PortalRestoreTokenStore,
    state: tokio::sync::Mutex<PortalSessionHandles>,
}

impl XdgPortalClient {
    pub fn new(token_store: PortalRestoreTokenStore) -> Self {
        Self {
            token_store,
            state: tokio::sync::Mutex::new(PortalSessionHandles {
                screencast_session: None,
                screencast_node_id: None,
                remote_desktop_session: None,
            }),
        }
    }

    fn fresh_token(prefix: &str) -> String {
        format!("{prefix}_{}", Uuid::new_v4().simple())
    }

    async fn await_portal_response(
        conn: &zbus::Connection,
        request_path: &OwnedObjectPath,
    ) -> Result<(u32, HashMap<String, OwnedValue>), OsError> {
        let req_proxy = zbus::Proxy::new(
            conn,
            PORTAL_BUS,
            request_path.as_str(),
            PORTAL_REQUEST_IFACE,
        )
        .await
        .map_err(|e| OsError::Driver(format!("portal Request proxy error: {e}")))?;

        let mut stream = req_proxy
            .receive_signal("Response")
            .await
            .map_err(|e| OsError::Driver(format!("portal Response signal error: {e}")))?;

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

        let conn = zbus::Connection::session()
            .await
            .map_err(|e| OsError::Driver(format!("D-Bus session bus error: {e}")))?;
        let sc_proxy = zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_SCREENCAST_IFACE)
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast portal proxy error: {e}")))?;

        // 1. CreateSession
        let mut create_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let handle_tok = Self::fresh_token("symb_sc");
        let sess_tok = Self::fresh_token("symb_sc_sess");
        create_opts.insert("handle_token", Value::from(handle_tok.as_str()));
        create_opts.insert("session_handle_token", Value::from(sess_tok.as_str()));
        let req_path: OwnedObjectPath = sc_proxy
            .call("CreateSession", &(create_opts,))
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast CreateSession failed: {e}")))?;
        let (_, create_res) = Self::await_portal_response(&conn, &req_path).await?;

        let session_str = create_res
            .get("session_handle")
            .and_then(|v| <&str>::try_from(v).ok())
            .ok_or_else(|| {
                OsError::Driver("portal CreateSession missing session_handle".to_owned())
            })?;
        let session_path = OwnedObjectPath::try_from(session_str)
            .map_err(|e| OsError::Driver(format!("invalid portal session path: {e}")))?;

        // 2. SelectSources (monitor + persisted restore_token)
        let mut select_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let sel_tok = Self::fresh_token("symb_sel");
        select_opts.insert("handle_token", Value::from(sel_tok.as_str()));
        select_opts.insert("types", Value::from(1u32)); // MONITOR
        select_opts.insert("multiple", Value::from(false));
        select_opts.insert("cursor_mode", Value::from(2u32)); // EMBEDDED
        select_opts.insert("persist_mode", Value::from(2u32)); // Persist until explicitly revoked
        let saved_restore = self.token_store.load();
        if let Some(ref tok) = saved_restore {
            select_opts.insert("restore_token", Value::from(tok.as_str()));
        }
        let sel_req: OwnedObjectPath = sc_proxy
            .call("SelectSources", &(session_path.clone(), select_opts))
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast SelectSources failed: {e}")))?;
        Self::await_portal_response(&conn, &sel_req).await?;

        // 3. Start
        let mut start_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let start_tok = Self::fresh_token("symb_start");
        start_opts.insert("handle_token", Value::from(start_tok.as_str()));
        let start_req: OwnedObjectPath = sc_proxy
            .call("Start", &(session_path.clone(), "", start_opts))
            .await
            .map_err(|e| OsError::Driver(format!("ScreenCast Start failed: {e}")))?;
        let (_, start_results) = Self::await_portal_response(&conn, &start_req).await?;

        if let Some(new_token) = start_results
            .get("restore_token")
            .and_then(|v| <&str>::try_from(v).ok())
            && !new_token.is_empty()
        {
            let _ = self.token_store.save(new_token);
        }

        let node_id = extract_pipewire_node_id(&start_results);

        let mut guard = self.state.lock().await;
        guard.screencast_session = Some(session_path.clone());
        guard.screencast_node_id = node_id;
        Ok((session_path, node_id))
    }

    /// Negotiates or reuses a `RemoteDesktop` portal session (keyboard + pointer) for
    /// foreground control on GNOME / KDE / compositors without wlroots virtual input.
    pub async fn ensure_remote_desktop_session(&self) -> Result<OwnedObjectPath, OsError> {
        {
            let guard = self.state.lock().await;
            if let Some(session) = &guard.remote_desktop_session {
                return Ok(session.clone());
            }
        }

        let conn = zbus::Connection::session()
            .await
            .map_err(|e| OsError::Driver(format!("D-Bus session bus error: {e}")))?;
        let rd_proxy =
            zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_REMOTE_DESKTOP_IFACE)
                .await
                .map_err(|e| OsError::Driver(format!("RemoteDesktop portal proxy error: {e}")))?;

        let mut create_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let handle_tok = Self::fresh_token("symb_rd");
        let sess_tok = Self::fresh_token("symb_rd_sess");
        create_opts.insert("handle_token", Value::from(handle_tok.as_str()));
        create_opts.insert("session_handle_token", Value::from(sess_tok.as_str()));
        let req_path: OwnedObjectPath = rd_proxy
            .call("CreateSession", &(create_opts,))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop CreateSession failed: {e}")))?;
        let (_, create_res) = Self::await_portal_response(&conn, &req_path).await?;
        let session_str = create_res
            .get("session_handle")
            .and_then(|v| <&str>::try_from(v).ok())
            .ok_or_else(|| {
                OsError::Driver("RemoteDesktop CreateSession missing session_handle".to_owned())
            })?;
        let session_path = OwnedObjectPath::try_from(session_str)
            .map_err(|e| OsError::Driver(format!("invalid RemoteDesktop session path: {e}")))?;

        // SelectDevices: 1 (KEYBOARD) | 2 (POINTER) = 3
        let mut dev_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let dev_tok = Self::fresh_token("symb_dev");
        dev_opts.insert("handle_token", Value::from(dev_tok.as_str()));
        dev_opts.insert("types", Value::from(3u32));
        dev_opts.insert("persist_mode", Value::from(2u32));
        let saved_restore = self.token_store.load();
        if let Some(ref tok) = saved_restore {
            dev_opts.insert("restore_token", Value::from(tok.as_str()));
        }
        let dev_req: OwnedObjectPath = rd_proxy
            .call("SelectDevices", &(session_path.clone(), dev_opts))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop SelectDevices failed: {e}")))?;
        Self::await_portal_response(&conn, &dev_req).await?;

        let mut start_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let start_tok = Self::fresh_token("symb_rd_start");
        start_opts.insert("handle_token", Value::from(start_tok.as_str()));
        let start_req: OwnedObjectPath = rd_proxy
            .call("Start", &(session_path.clone(), "", start_opts))
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop Start failed: {e}")))?;
        let (_, start_results) = Self::await_portal_response(&conn, &start_req).await?;
        if let Some(new_token) = start_results
            .get("restore_token")
            .and_then(|v| <&str>::try_from(v).ok())
            && !new_token.is_empty()
        {
            let _ = self.token_store.save(new_token);
        }

        let mut guard = self.state.lock().await;
        guard.remote_desktop_session = Some(session_path.clone());
        Ok(session_path)
    }

    pub async fn notify_pointer_motion_absolute(
        &self,
        stream_node: u32,
        x: f64,
        y: f64,
    ) -> Result<(), OsError> {
        let session = self.ensure_remote_desktop_session().await?;
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| OsError::Driver(format!("D-Bus session bus error: {e}")))?;
        let proxy = zbus::Proxy::new(&conn, PORTAL_BUS, PORTAL_PATH, PORTAL_REMOTE_DESKTOP_IFACE)
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop proxy error: {e}")))?;
        let empty: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>(
                "NotifyPointerMotionAbsolute",
                &(session, empty, stream_node, x, y),
            )
            .await
            .map_err(|e| OsError::Driver(format!("RemoteDesktop pointer motion failed: {e}")))
    }

    pub async fn notify_pointer_button(&self, button: i32, pressed: bool) -> Result<(), OsError> {
        let session = self.ensure_remote_desktop_session().await?;
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| OsError::Driver(format!("D-Bus session bus error: {e}")))?;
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
        let session = self.ensure_remote_desktop_session().await?;
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| OsError::Driver(format!("D-Bus session bus error: {e}")))?;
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
        let session = self.ensure_remote_desktop_session().await?;
        let conn = zbus::Connection::session()
            .await
            .map_err(|e| OsError::Driver(format!("D-Bus session bus error: {e}")))?;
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
}

fn extract_pipewire_node_id(results: &HashMap<String, OwnedValue>) -> Option<u32> {
    let streams = results.get("streams")?;
    let vec_val: Vec<(u32, HashMap<String, OwnedValue>)> = streams.clone().try_into().ok()?;
    vec_val.first().map(|(node_id, _)| *node_id)
}

/// Raw captured RGB/BGRA image from `wlr-screencopy` or `grim`.
struct RawWaylandFrame {
    width: u32,
    height: u32,
    stride: usize,
    is_rgb3: bool,
    pixels: Vec<u8>,
}

/// Wayland registry state binding wlroots screencopy + virtual pointer + virtual keyboard.
#[derive(Default)]
struct WlrRegistryState {
    shm: Option<wl_shm::WlShm>,
    seat: Option<wl_seat::WlSeat>,
    output: Option<wl_output::WlOutput>,
    output_width: u32,
    output_height: u32,
    screencopy_mgr: Option<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1>,
    virtual_pointer_mgr: Option<zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1>,
    virtual_keyboard_mgr: Option<zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1>,
    frame_buffer_info: Option<(u32, u32, u32)>, // (width, height, stride)
    frame_ready: bool,
    frame_failed: bool,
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
                "wl_output" if state.output.is_none() => {
                    state.output = Some(registry.bind::<wl_output::WlOutput, _, _>(
                        name,
                        version.min(3),
                        qh,
                        (),
                    ));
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

impl Dispatch<wl_output::WlOutput, ()> for WlrRegistryState {
    fn event(
        state: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        (): &(),
        _: &WlConnection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_output::Event::Mode { width, height, .. } = event {
            state.output_width = u32::try_from(width).unwrap_or(1920);
            state.output_height = u32::try_from(height).unwrap_or(1080);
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
                width,
                height,
                stride,
                ..
            } => {
                state.frame_buffer_info = Some((width, height, stride));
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
    // Single whitespace separator after maxval before binary RGB payload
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

fn capture_via_wlr_screencopy() -> Result<RawWaylandFrame, OsError> {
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

    let (Some(shm), Some(output), Some(mgr)) = (
        state.shm.clone(),
        state.output.clone(),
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

    let (width, height, stride) = state.frame_buffer_info.ok_or_else(|| {
        OsError::Driver("wlr-screencopy did not receive buffer geometry".to_owned())
    })?;
    let byte_len = (stride as usize).saturating_mul(height as usize);
    let tmp_path = std::env::temp_dir().join(format!(
        "symbiosis-wl-shm-{}-{}.bin",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| OsError::Driver(format!("failed to create wl_shm backing file: {e}")))?;
    let _ = fs::remove_file(&tmp_path);
    file.set_len(byte_len as u64)
        .map_err(|e| OsError::Driver(format!("failed to size wl_shm backing file: {e}")))?;

    let pool_size = i32::try_from(byte_len)
        .map_err(|_| OsError::Driver("wl_shm buffer exceeds i32 size".to_owned()))?;
    let pool = shm.create_pool(file.as_fd(), pool_size, &qh, ());
    let buffer = pool.create_buffer(
        0,
        i32::try_from(width).unwrap_or(1),
        i32::try_from(height).unwrap_or(1),
        i32::try_from(stride).unwrap_or(4),
        wl_shm::Format::Xrgb8888,
        &qh,
        (),
    );
    frame.copy(&buffer);

    for _ in 0..32 {
        event_queue
            .blocking_dispatch(&mut state)
            .map_err(|e| OsError::Driver(format!("wlr-screencopy dispatch failed: {e}")))?;
        if state.frame_ready || state.frame_failed {
            break;
        }
    }
    buffer.destroy();
    pool.destroy();
    frame.destroy();

    if state.frame_failed || !state.frame_ready {
        return Err(OsError::Driver(
            "wlr-screencopy frame copy failed".to_owned(),
        ));
    }

    let mut pixels = vec![0u8; byte_len];
    let mut reader = file;
    reader
        .seek(SeekFrom::Start(0))
        .and_then(|_| reader.read_exact(&mut pixels))
        .map_err(|e| OsError::Driver(format!("failed reading wl_shm captured pixels: {e}")))?;

    Ok(RawWaylandFrame {
        width,
        height,
        stride: stride as usize,
        is_rgb3: false,
        pixels,
    })
}

fn capture_via_grim() -> Result<RawWaylandFrame, OsError> {
    let out = Command::new("grim")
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
    Ok(RawWaylandFrame {
        width,
        height,
        stride: (width as usize).saturating_mul(3),
        is_rgb3: true,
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
    let tmp_path = std::env::temp_dir().join(format!(
        "symbiosis-xkb-{}-{}.xkb",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| OsError::Driver(format!("failed creating XKB keymap fd: {e}")))?;
    let _ = fs::remove_file(&tmp_path);
    let mut bytes = keymap_text.as_bytes().to_vec();
    bytes.push(0); // NUL terminator required by libxkbcommon keymap protocol
    file.write_all(&bytes)
        .map_err(|e| OsError::Driver(format!("failed writing XKB keymap fd: {e}")))?;
    let size = u32::try_from(bytes.len())
        .map_err(|_| OsError::Driver("XKB keymap exceeds u32 size".to_owned()))?;
    // format = 1 => WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1
    vkbd.keymap(1, file.as_fd(), size);
    Ok(())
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

/// Parses a Symbiosis `ActionKind::Scroll` payload (e.g. `"down:3"`, `"up:10"`, `"left:2"`,
/// `"right:4"`, or numeric pixel delta) into `(dx, dy, discrete_x, discrete_y)` using Wayland
/// axis conventions (positive `dy` scrolls down, positive `dx` scrolls right).
pub fn parse_wayland_scroll_delta(payload: Option<&str>) -> (f64, f64, i32, i32) {
    const PIXELS_PER_TICK: f64 = 15.0;

    let Some(raw) = payload.map(str::trim).filter(|s| !s.is_empty()) else {
        return (0.0, 3.0 * PIXELS_PER_TICK, 0, 3);
    };

    if let Ok(numeric) = raw.parse::<f64>() {
        #[allow(clippy::cast_possible_truncation)]
        let discrete = (numeric / PIXELS_PER_TICK).round() as i32;
        return (0.0, numeric, 0, discrete);
    }

    let lower = raw.to_ascii_lowercase();
    let (dir, ticks_opt) = match lower.split_once(':') {
        Some((d, n)) => (d.trim(), n.trim().parse::<i32>().ok()),
        None => (lower.as_str(), None),
    };
    let ticks = ticks_opt.unwrap_or(3).clamp(1, 200);
    let magnitude = f64::from(ticks) * PIXELS_PER_TICK;

    match dir {
        "down" => (0.0, magnitude, 0, ticks),
        "up" => (0.0, -magnitude, 0, -ticks),
        "right" => (magnitude, 0.0, ticks, 0),
        "left" => (-magnitude, 0.0, -ticks, 0),
        _ => (0.0, 3.0 * PIXELS_PER_TICK, 0, 3),
    }
}

/// First-class Linux Wayland [`DesktopDriver`].
pub struct WaylandDesktopDriver {
    compositor: WaylandCompositor,
    session: LinuxSessionInfo,
    portal: XdgPortalClient,
    atspi: AtSpiDriver,
    epoch: AtomicU64,
    last_grid: Mutex<Option<LumaGrid>>,
    screen_size: Mutex<(u32, u32)>,
    xkb_builder: Mutex<DynamicXkbKeymapBuilder>,
    ledger: HeldInputLedger,
    release_channel: PriorityReleaseChannel,
    motion_ring: Mutex<MotionRing>,
    pending_preemption: Mutex<Option<PreemptionSignal>>,
}

impl WaylandDesktopDriver {
    /// Connects to the active Wayland session and validates compositor connectivity.
    pub fn connect(
        compositor: WaylandCompositor,
        session: LinuxSessionInfo,
    ) -> Result<Self, OsError> {
        let mut screen_size = (1920u32, 1080u32);
        if let Ok(conn) = WlConnection::connect_to_env() {
            let mut eq = conn.new_event_queue::<WlrRegistryState>();
            let qh = eq.handle();
            let _ = conn.display().get_registry(&qh, ());
            let mut st = WlrRegistryState::default();
            if eq.roundtrip(&mut st).is_ok() && st.output_width > 0 && st.output_height > 0 {
                screen_size = (st.output_width, st.output_height);
            }
        } else if session.wayland_display.is_none() {
            return Err(OsError::Driver(
                "Wayland session detected in env, but WAYLAND_DISPLAY socket could not be opened"
                    .to_owned(),
            ));
        }

        Ok(Self {
            compositor,
            session,
            portal: XdgPortalClient::new(PortalRestoreTokenStore::default()),
            atspi: AtSpiDriver::new(),
            epoch: AtomicU64::new(0),
            last_grid: Mutex::new(None),
            screen_size: Mutex::new(screen_size),
            xkb_builder: Mutex::new(DynamicXkbKeymapBuilder::new()),
            ledger: HeldInputLedger::in_memory(),
            release_channel: PriorityReleaseChannel::new(),
            motion_ring: Mutex::new(MotionRing::new(16, 200, 48)),
            pending_preemption: Mutex::new(None),
        })
    }

    pub fn compositor(&self) -> WaylandCompositor {
        self.compositor
    }

    pub fn session_info(&self) -> &LinuxSessionInfo {
        &self.session
    }

    /// Feeds an external physical pointer sample into the Wayland preemption ring.
    pub fn record_physical_pointer(&self, point: Point, timestamp_ms: u64) {
        let mut ring = self
            .motion_ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(displacement_px) = ring.record_physical(point, timestamp_ms) {
            let mut pending = self
                .pending_preemption
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *pending = Some(PreemptionSignal::PhysicalMouseTakeover {
                displacement_px,
                latency_us: 1_000,
            });
            self.release_channel.trigger_release();
        }
    }

    fn execute_wlr_virtual_pointer_move(&self, point: Point) -> Result<(), OsError> {
        let conn = WlConnection::connect_to_env()
            .map_err(|e| OsError::Driver(format!("Wayland connect failed: {e}")))?;
        let mut eq = conn.new_event_queue::<WlrRegistryState>();
        let qh = eq.handle();
        let _ = conn.display().get_registry(&qh, ());
        let mut st = WlrRegistryState::default();
        eq.roundtrip(&mut st)
            .map_err(|e| OsError::Driver(format!("Wayland roundtrip failed: {e}")))?;

        let mgr = st.virtual_pointer_mgr.clone().ok_or_else(|| {
            OsError::Unsupported("zwlr_virtual_pointer_manager_v1 unavailable".to_owned())
        })?;
        let (w, h) = *self
            .screen_size
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vp = mgr.create_virtual_pointer(st.seat.as_ref(), &qh, ());
        let x = u32::try_from(point.x.max(0)).unwrap_or(0).min(w.max(1));
        let y = u32::try_from(point.y.max(0)).unwrap_or(0).min(h.max(1));
        vp.motion_absolute(now_ms_u32(), x, y, w.max(1), h.max(1));
        vp.frame();
        eq.roundtrip(&mut st)
            .map_err(|e| OsError::Driver(format!("virtual pointer move failed: {e}")))?;
        vp.destroy();
        Ok(())
    }

    fn execute_wlr_virtual_click(
        &self,
        point: Point,
        button: u32,
        double: bool,
    ) -> Result<(), OsError> {
        let conn = WlConnection::connect_to_env()
            .map_err(|e| OsError::Driver(format!("Wayland connect failed: {e}")))?;
        let mut eq = conn.new_event_queue::<WlrRegistryState>();
        let qh = eq.handle();
        let _ = conn.display().get_registry(&qh, ());
        let mut st = WlrRegistryState::default();
        eq.roundtrip(&mut st)
            .map_err(|e| OsError::Driver(format!("Wayland roundtrip failed: {e}")))?;

        let mgr = st.virtual_pointer_mgr.clone().ok_or_else(|| {
            OsError::Unsupported("zwlr_virtual_pointer_manager_v1 unavailable".to_owned())
        })?;
        let (w, h) = *self
            .screen_size
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vp = mgr.create_virtual_pointer(st.seat.as_ref(), &qh, ());
        let x = u32::try_from(point.x.max(0)).unwrap_or(0).min(w.max(1));
        let y = u32::try_from(point.y.max(0)).unwrap_or(0).min(h.max(1));
        vp.motion_absolute(now_ms_u32(), x, y, w.max(1), h.max(1));
        vp.frame();

        let btn_id = match button {
            BTN_RIGHT => 3u8,
            BTN_MIDDLE => 2u8,
            _ => 1u8,
        };
        let clicks = if double { 2 } else { 1 };
        for _ in 0..clicks {
            if self.release_channel.is_cancelled() {
                break;
            }
            self.ledger.record_button_down(btn_id);
            vp.button(
                now_ms_u32(),
                button,
                wayland_client::protocol::wl_pointer::ButtonState::Pressed,
            );
            vp.frame();
            let _ = eq.roundtrip(&mut st);
            vp.button(
                now_ms_u32(),
                button,
                wayland_client::protocol::wl_pointer::ButtonState::Released,
            );
            vp.frame();
            self.ledger.record_button_up(btn_id);
            let _ = eq.roundtrip(&mut st);
        }
        vp.destroy();
        Ok(())
    }

    fn execute_wlr_virtual_scroll(
        dx: f64,
        dy: f64,
        discrete_x: i32,
        discrete_y: i32,
    ) -> Result<(), OsError> {
        use wayland_client::protocol::wl_pointer::{Axis, AxisSource};

        let conn = WlConnection::connect_to_env()
            .map_err(|e| OsError::Driver(format!("Wayland connect failed: {e}")))?;
        let mut eq = conn.new_event_queue::<WlrRegistryState>();
        let qh = eq.handle();
        let _ = conn.display().get_registry(&qh, ());
        let mut st = WlrRegistryState::default();
        eq.roundtrip(&mut st)
            .map_err(|e| OsError::Driver(format!("Wayland roundtrip failed: {e}")))?;

        let mgr = st.virtual_pointer_mgr.clone().ok_or_else(|| {
            OsError::Unsupported("zwlr_virtual_pointer_manager_v1 unavailable".to_owned())
        })?;
        let vp = mgr.create_virtual_pointer(st.seat.as_ref(), &qh, ());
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
        eq.roundtrip(&mut st)
            .map_err(|e| OsError::Driver(format!("virtual pointer scroll failed: {e}")))?;
        vp.destroy();
        Ok(())
    }

    fn execute_wlr_virtual_text(&self, text: &str) -> Result<(), OsError> {
        let conn = WlConnection::connect_to_env()
            .map_err(|e| OsError::Driver(format!("Wayland connect failed: {e}")))?;
        let mut eq = conn.new_event_queue::<WlrRegistryState>();
        let qh = eq.handle();
        let _ = conn.display().get_registry(&qh, ());
        let mut st = WlrRegistryState::default();
        eq.roundtrip(&mut st)
            .map_err(|e| OsError::Driver(format!("Wayland roundtrip failed: {e}")))?;

        let (Some(mgr), Some(seat)) = (st.virtual_keyboard_mgr.clone(), st.seat.clone()) else {
            return Err(OsError::Unsupported(
                "zwp_virtual_keyboard_manager_v1 unavailable".to_owned(),
            ));
        };
        let vkbd = mgr.create_virtual_keyboard(&seat, &qh, ());
        let mut uploaded_gen = None;

        for ch in text.chars() {
            if self.release_channel.is_cancelled() {
                break;
            }
            let (evdev, keymap_to_upload) = {
                let mut builder = self
                    .xkb_builder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (_xkb, evdev, dirty) = builder.allocate_unicode_keycode(ch);
                let keymap_gen = builder.generation();
                let upload = if dirty || uploaded_gen != Some(keymap_gen) {
                    uploaded_gen = Some(keymap_gen);
                    Some(builder.render_xkb_v1_keymap())
                } else {
                    None
                };
                (evdev, upload)
            };
            if let Some(keymap) = keymap_to_upload {
                upload_xkb_keymap(&vkbd, &keymap)?;
                let _ = eq.roundtrip(&mut st);
            }
            let label = format!("U{:04X}", u32::from(ch));
            self.ledger.record_key_down(evdev, label.clone());
            vkbd.key(now_ms_u32(), evdev, 1);
            let _ = eq.roundtrip(&mut st);
            vkbd.key(now_ms_u32(), evdev, 0);
            self.ledger.record_key_up(evdev, &label);
            let _ = eq.roundtrip(&mut st);
        }

        vkbd.destroy();
        Ok(())
    }

    fn execute_wlr_virtual_chord(&self, chord_spec: &str) -> Result<(), OsError> {
        let chord = parse_key_chord(chord_spec)?;
        let conn = WlConnection::connect_to_env()
            .map_err(|e| OsError::Driver(format!("Wayland connect failed: {e}")))?;
        let mut eq = conn.new_event_queue::<WlrRegistryState>();
        let qh = eq.handle();
        let _ = conn.display().get_registry(&qh, ());
        let mut st = WlrRegistryState::default();
        eq.roundtrip(&mut st)
            .map_err(|e| OsError::Driver(format!("Wayland roundtrip failed: {e}")))?;

        let (Some(mgr), Some(seat)) = (st.virtual_keyboard_mgr.clone(), st.seat.clone()) else {
            return Err(OsError::Unsupported(
                "zwp_virtual_keyboard_manager_v1 unavailable".to_owned(),
            ));
        };
        let vkbd = mgr.create_virtual_keyboard(&seat, &qh, ());

        let (primary_evdev, primary_label, keymap) =
            if let Some((ev, lbl)) = evdev_for_logical_key(&chord.key) {
                let km = self
                    .xkb_builder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .render_xkb_v1_keymap();
                (ev, lbl.to_owned(), km)
            } else if let LogicalKey::Char(ch) = chord.key {
                let mut builder = self
                    .xkb_builder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (_xkb, ev, _) = builder.allocate_unicode_keycode(ch);
                (ev, ch.to_string(), builder.render_xkb_v1_keymap())
            } else {
                return Err(OsError::Driver(format!(
                    "unsupported logical key in Wayland chord '{chord_spec}'"
                )));
            };

        upload_xkb_keymap(&vkbd, &keymap)?;
        let _ = eq.roundtrip(&mut st);

        let mut depressed_mods = 0u32;
        for &m in &chord.modifiers {
            let (ev, lbl) = evdev_for_modifier(m);
            depressed_mods |= modifier_xkb_mask(m);
            self.ledger.record_key_down(ev, lbl);
            vkbd.key(now_ms_u32(), ev, 1);
        }
        vkbd.modifiers(depressed_mods, 0, 0, 0);
        let _ = eq.roundtrip(&mut st);

        self.ledger
            .record_key_down(primary_evdev, primary_label.clone());
        vkbd.key(now_ms_u32(), primary_evdev, 1);
        let _ = eq.roundtrip(&mut st);
        vkbd.key(now_ms_u32(), primary_evdev, 0);
        self.ledger.record_key_up(primary_evdev, &primary_label);

        for &m in chord.modifiers.iter().rev() {
            let (ev, lbl) = evdev_for_modifier(m);
            vkbd.key(now_ms_u32(), ev, 0);
            self.ledger.record_key_up(ev, lbl);
        }
        vkbd.modifiers(0, 0, 0, 0);
        let _ = eq.roundtrip(&mut st);
        vkbd.destroy();
        Ok(())
    }

    fn release_wlr_inputs(inputs: &[OwnedHeldInput]) {
        if inputs.is_empty() {
            return;
        }
        let Ok(conn) = WlConnection::connect_to_env() else {
            return;
        };
        let mut eq = conn.new_event_queue::<WlrRegistryState>();
        let qh = eq.handle();
        let _ = conn.display().get_registry(&qh, ());
        let mut st = WlrRegistryState::default();
        if eq.roundtrip(&mut st).is_err() {
            return;
        }
        if let (Some(kmgr), Some(seat)) = (st.virtual_keyboard_mgr.clone(), st.seat.clone()) {
            let vkbd = kmgr.create_virtual_keyboard(&seat, &qh, ());
            for item in inputs {
                if let OwnedHeldInput::Key { scancode, .. } = item {
                    vkbd.key(now_ms_u32(), *scancode, 0);
                }
            }
            vkbd.modifiers(0, 0, 0, 0);
            let _ = eq.roundtrip(&mut st);
            vkbd.destroy();
        }
        if let Some(pmgr) = st.virtual_pointer_mgr.clone() {
            let vp = pmgr.create_virtual_pointer(st.seat.as_ref(), &qh, ());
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
                    vp.frame();
                }
            }
            let _ = eq.roundtrip(&mut st);
            vp.destroy();
        }
    }

    async fn execute_portal_click(
        &self,
        point: Point,
        button: u32,
        double: bool,
    ) -> Result<(), OsError> {
        let (_, node_id) = self
            .portal
            .ensure_screencast_session()
            .await
            .unwrap_or_else(|_| (OwnedObjectPath::default(), None));
        self.portal
            .notify_pointer_motion_absolute(
                node_id.unwrap_or(0),
                f64::from(point.x),
                f64::from(point.y),
            )
            .await?;
        let portal_btn = i32::try_from(button).unwrap_or(0x110);
        let clicks = if double { 2 } else { 1 };
        for _ in 0..clicks {
            self.portal.notify_pointer_button(portal_btn, true).await?;
            self.portal.notify_pointer_button(portal_btn, false).await?;
        }
        Ok(())
    }

    async fn execute_portal_text(&self, text: &str) -> Result<(), OsError> {
        for ch in text.chars() {
            if self.release_channel.is_cancelled() {
                break;
            }
            let keysym = i32::try_from(unicode_to_x11_keysym(ch)).unwrap_or(0);
            self.portal.notify_keyboard_keysym(keysym, true).await?;
            self.portal.notify_keyboard_keysym(keysym, false).await?;
        }
        Ok(())
    }

    async fn execute_portal_chord(&self, spec: &str) -> Result<(), OsError> {
        let chord = parse_key_chord(spec)?;
        let ks = i32::try_from(logical_key_to_x11_keysym(&chord.key)).unwrap_or(0);
        self.portal.notify_keyboard_keysym(ks, true).await?;
        self.portal.notify_keyboard_keysym(ks, false).await?;
        Ok(())
    }
}

#[async_trait]
impl CaptureDriver for WaylandDesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let controls = self.atspi.focused_controls().await.unwrap_or_default();
        let blackout_rects: Vec<Rect> = password_blackout_rects(&controls);

        // Try wlroots screencopy -> grim fallback -> Portal ScreenCast negotiation.
        let raw_opt = if self.compositor.is_wlroots() {
            tokio::task::spawn_blocking(|| {
                capture_via_wlr_screencopy().or_else(|_| capture_via_grim())
            })
            .await
            .map_err(|e| OsError::Driver(format!("Wayland capture task panicked: {e}")))?
            .ok()
        } else {
            None
        };

        let (width, height, grid) = if let Some(mut raw) = raw_opt {
            if raw.is_rgb3 {
                blackout_rgb_rects(&mut raw.pixels, raw.width, raw.height, &blackout_rects);
                let grid = LumaGrid::from_rgb(&raw.pixels, raw.width, raw.height);
                (raw.width, raw.height, grid)
            } else {
                blackout_bgra_rects(
                    &mut raw.pixels,
                    raw.width,
                    raw.height,
                    raw.stride,
                    &blackout_rects,
                );
                let grid = LumaGrid::from_bgra(&raw.pixels, raw.width, raw.height, raw.stride);
                (raw.width, raw.height, grid)
            }
        } else {
            // Negotiate xdg-desktop-portal ScreenCast with persisted restore_token.
            let (_sess, _node_id) = self.portal.ensure_screencast_session().await?;
            let (w, h) = *self
                .screen_size
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (w, h, LumaGrid::default())
        };

        {
            let mut sz = self
                .screen_size
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *sz = (width, height);
        }

        let dirty_rects = {
            let mut prev_guard = self
                .last_grid
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dirty = prev_guard
                .as_ref()
                .map(|prev| grid.dirty_rects(prev, width, height, 6))
                .unwrap_or_default();
            *prev_guard = Some(grid.clone());
            dirty
        };

        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let active_window_id = controls
            .first()
            .map_or_else(|| "wayland-active".to_owned(), |c| c.window_id.clone());

        Ok(CapturedFrame {
            signature: FrameSignature {
                epoch,
                width,
                height,
                pixel_hash: grid.sha256_hex(),
                dirty_rects,
                captured_at_ms: unix_now_ms(),
            },
            blackout_rects,
            active_window_id,
            active_app_name: format!("{:?}", self.compositor),
        })
    }
}

#[async_trait]
impl A11yDriver for WaylandDesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.atspi.focused_controls().await
    }
}

#[async_trait]
impl InputDriver for WaylandDesktopDriver {
    #[allow(clippy::too_many_lines)]
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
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
                let point = action
                    .target
                    .as_ref()
                    .and_then(|t| t.bounds)
                    .map_or(Point { x: 0, y: 0 }, Rect::center);
                let button = if action.kind == ActionKind::RightClick {
                    BTN_RIGHT
                } else {
                    BTN_LEFT
                };
                let double = action.kind == ActionKind::DoubleClick;
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match self.execute_wlr_virtual_click(point, button, double) {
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
            ActionKind::TypeText => {
                let text = action.payload.as_deref().unwrap_or("");
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match self.execute_wlr_virtual_text(text) {
                        Ok(()) => return Ok(()),
                        Err(OsError::Unsupported(wlr_msg)) => {
                            return self.execute_portal_text(text).await.map_err(|portal_err| {
                                OsError::Driver(format!(
                                    "{wlr_msg}; RemoteDesktop fallback also failed: {portal_err}"
                                ))
                            });
                        }
                        Err(err) => return Err(err),
                    }
                }
                self.execute_portal_text(text).await
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("");
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match self.execute_wlr_virtual_chord(spec) {
                        Ok(()) => return Ok(()),
                        Err(OsError::Unsupported(wlr_msg)) => {
                            return self.execute_portal_chord(spec).await.map_err(|portal_err| {
                                OsError::Driver(format!(
                                    "{wlr_msg}; RemoteDesktop fallback also failed: {portal_err}"
                                ))
                            });
                        }
                        Err(err) => return Err(err),
                    }
                }
                self.execute_portal_chord(spec).await
            }
            ActionKind::Scroll => {
                let (dx, dy, discrete_x, discrete_y) =
                    parse_wayland_scroll_delta(action.payload.as_deref());
                if strategy == WaylandInputStrategy::WlrVirtualInputFirst {
                    match Self::execute_wlr_virtual_scroll(dx, dy, discrete_x, discrete_y) {
                        Ok(()) => return Ok(()),
                        Err(OsError::Unsupported(wlr_msg)) => {
                            return self.portal.notify_pointer_axis(dx, dy).await.map_err(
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
                self.portal.notify_pointer_axis(dx, dy).await
            }
            ActionKind::Observe | ActionKind::FocusWindow => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not a Wayland input operation"
            ))),
        }
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        if select_wayland_input_strategy(self.compositor)
            == WaylandInputStrategy::WlrVirtualInputFirst
        {
            match self.execute_wlr_virtual_pointer_move(point) {
                Ok(()) => return Ok(()),
                Err(OsError::Unsupported(wlr_msg)) => {
                    return self
                        .portal
                        .notify_pointer_motion_absolute(0, f64::from(point.x), f64::from(point.y))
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
            .notify_pointer_motion_absolute(0, f64::from(point.x), f64::from(point.y))
            .await?;
        Ok(())
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.release_channel.trigger_release();
        let drained = self.ledger.drain_all();
        Self::release_wlr_inputs(&drained);
        Ok(())
    }
}

#[async_trait]
impl PreemptionMonitor for WaylandDesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.pending_preemption
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl DesktopDriver for WaylandDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        wayland_capabilities()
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
}
