//! Cross-platform desktop perception, input, preemption, and secret-storage traits
//! covering macOS 14+, Windows 10/11, and Linux (Wayland + X11 first-class).

pub mod app_launch;
pub mod diagnostics;
pub mod drivers;
pub mod fake;
pub mod imaging;
pub mod input_common;
pub mod perception;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Action, ControlNode, FrameSignature, Point, Rect};
use thiserror::Error;

pub use app_launch::{
    ResolvedDesktopApp, SafeLaunchTarget, extract_safe_launch_target, is_chromium_pwa_class,
    is_forbidden_binary_name, is_generic_browser_request, is_installed_app_available,
    levenshtein_distance, linux_desktop_application_dirs, parse_desktop_entry_str,
    resolve_linux_desktop_entry_in_dirs, validate_safe_launch_target,
};
pub use diagnostics::{
    CapabilitiesSnapshot, CheckStatus, DiagnosticCheck, HostDiagnostics, LinuxDiagnostics,
    MacOsDiagnostics, SecretStoreDiagnostics, WindowsDiagnostics, classify_windows_integrity_rid,
    detect_host_diagnostics, detect_host_diagnostics_async,
};
pub use fake::FakeDesktop;
pub use imaging::{
    HdrToSdrLut, LUMA_GRID_HEIGHT, LUMA_GRID_LEN, LUMA_GRID_WIDTH, LumaGrid, blackout_bgra_rects,
    blackout_rgb_rects, blackout_rgba_rects, encode_bgra_region_to_jpeg_scaled,
    encode_bgra_to_jpeg, encode_bgra_to_jpeg_scaled, encode_rgb_region_to_jpeg_scaled,
    encode_rgb_to_jpeg, encode_rgb_to_jpeg_scaled, is_excluded_vault_window, should_exclude_window,
};
pub use input_common::{
    DEFAULT_PREEMPTION_GRACE_MS, DoubleEscapeDetector, DynamicXkbKeymapBuilder, HeldInputLedger,
    KeyChord, KeyModifier, LogicalKey, OwnedHeldInput, PreemptionGate, PriorityReleaseChannel,
    SYMBIOSIS_EVENT_TAG, SYMBIOSIS_EVENT_TAG_U64, SYMBIOSIS_EVENT_TAG_USIZE,
    SYNTHETIC_POINTER_SUPPRESS_MS, ScrollDelta, default_input_ledger_journal_path, parse_key_chord,
    parse_scroll_payload, unicode_to_x11_keysym, us_qwerty_evdev_for_char,
};
pub use perception::{
    CaretFlickerDetector, MotionRing, PASSWORD_BLACKOUT_PAD_PX, password_blackout_rects,
};

/// Operating system / display server target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsTarget {
    MacOs,
    Windows,
    LinuxWayland,
    LinuxX11,
    Fake,
}

/// Capability matrix reported by the active OS driver (used by `symbiosis doctor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsCapabilities {
    pub target: OsTarget,
    pub capture_backend: &'static str,
    pub a11y_backend: &'static str,
    pub input_backend: &'static str,
    pub background_bonus_backend: &'static str,
    pub overlay_backend: &'static str,
    pub secret_store_backend: &'static str,
    pub supports_foreground_control: bool,
    pub supports_approval_capture_exclusion: bool,
    pub rejects_plaintext_secret_fallback: bool,
}

/// Visible non-vault tiled/floating window bounds on a monitor's active workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibleWindowBounds {
    pub app_name: String,
    pub title: String,
    pub bounds: Rect,
    pub focused: bool,
    /// Compositor output/monitor name containing this window (e.g. `"HDMI-A-1"`, `"DP-1"`).
    #[serde(default)]
    pub monitor_name: Option<String>,
    /// Logical desktop bounds of the monitor containing this window.
    #[serde(default)]
    pub monitor_bounds: Option<Rect>,
}

/// Captured frame metadata plus password/vault blackout regions applied before encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedFrame {
    pub signature: FrameSignature,
    pub blackout_rects: Vec<Rect>,
    pub active_window_id: String,
    pub active_app_name: String,
    /// Human-readable title of the currently focused window (e.g. `"Brave"` for the Brave
    /// profile picker vs `"Uber Eats - Brave"` for a real browser tab).
    #[serde(default)]
    pub active_window_title: String,
    /// Name of the captured monitor/output when known (e.g. `"HDMI-A-1"`, `"DP-1"`).
    #[serde(default)]
    pub monitor_name: Option<String>,
    /// Logical desktop bounds `(origin_x, origin_y, width, height)` of the captured monitor.
    ///
    /// Critical for multi-monitor layouts (e.g., `HDMI-A-1` at `0,0` + `DP-1` at `1920,0`)
    /// and `HiDPI` scale factors so normalized `0..1000` model coordinates map pixel-exact onto
    /// the captured monitor rather than `(0, 0)`.
    #[serde(default)]
    pub monitor_bounds: Option<Rect>,
    /// Visible non-vault windows on the captured monitor's active workspace in logical coordinates.
    #[serde(default)]
    pub visible_windows: Vec<VisibleWindowBounds>,
    /// Visible non-vault windows across ALL active monitors' active workspaces in logical desktop
    /// coordinates so cross-monitor targeting (e.g. Brave on `HDMI-A-1` while `DP-1` is focused)
    /// finds and captures the right monitor accurately!
    #[serde(default)]
    pub all_visible_windows: Vec<VisibleWindowBounds>,
}

impl CapturedFrame {
    /// Returns the logical desktop bounds `(origin_x, origin_y, width, height)` of the
    /// captured monitor, falling back to `(0, 0, signature.width, signature.height)`.
    pub fn effective_monitor_bounds(&self) -> Rect {
        self.monitor_bounds.unwrap_or(Rect {
            x: 0,
            y: 0,
            width: self.signature.width.max(1),
            height: self.signature.height.max(1),
        })
    }
}

/// Physical hardware preemption event (<5 ms target).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreemptionSignal {
    PhysicalMouseTakeover {
        displacement_px: u32,
        latency_us: u64,
    },
    DoubleEscape {
        latency_us: u64,
    },
    TripleClap {
        latency_us: u64,
    },
}

/// Cross-OS window-manager / compositor actions exposed to Symbiosis tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowAction {
    MoveToMonitor,
    MoveToWorkspace,
    SwitchWorkspace,
    Close,
    Fullscreen,
    ToggleFloat,
    Maximize,
    Minimize,
    Swap,
    FocusMonitor,
}

impl WindowAction {
    /// Parses a tool `action` string into a typed [`WindowAction`].
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "move_to_monitor" | "move_monitor" | "move_screen" => Some(Self::MoveToMonitor),
            "move_to_workspace" | "move_workspace" => Some(Self::MoveToWorkspace),
            "switch_workspace" | "workspace" | "focus_workspace" => Some(Self::SwitchWorkspace),
            "close" | "close_window" => Some(Self::Close),
            "fullscreen" | "toggle_fullscreen" => Some(Self::Fullscreen),
            "toggle_float" | "float" | "toggle_floating" => Some(Self::ToggleFloat),
            "maximize" | "full_width" | "toggle_maximize" => Some(Self::Maximize),
            "minimize" | "hide" => Some(Self::Minimize),
            "swap" | "swap_window" => Some(Self::Swap),
            "focus_monitor" | "switch_monitor" => Some(Self::FocusMonitor),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MoveToMonitor => "move_to_monitor",
            Self::MoveToWorkspace => "move_to_workspace",
            Self::SwitchWorkspace => "switch_workspace",
            Self::Close => "close",
            Self::Fullscreen => "fullscreen",
            Self::ToggleFloat => "toggle_float",
            Self::Maximize => "maximize",
            Self::Minimize => "minimize",
            Self::Swap => "swap",
            Self::FocusMonitor => "focus_monitor",
        }
    }
}

/// Request payload for cross-OS [`InputDriver::manage_window`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowManagementRequest {
    pub action: WindowAction,
    /// Optional target application name (e.g. `"Brave"`, `"Thunderbird"`). When omitted,
    /// operates on the active non-Symbiosis window (refusing to target `symbiosis-desktop`
    /// unless explicitly named).
    #[serde(default)]
    pub app: Option<String>,
    /// Optional direction, monitor name, or workspace target (`"left"`, `"right"`, `"up"`,
    /// `"down"`, `"next"`, `"prev"`, `"other"`, `"HDMI-A-1"`, `"DP-1"`, `"1"`..`"10"`).
    #[serde(default)]
    pub target: Option<String>,
}

/// Verified outcome returned by [`InputDriver::manage_window`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowManagementOutcome {
    pub ok: bool,
    pub action: String,
    pub summary: String,
    #[serde(default)]
    pub target_app: Option<String>,
    #[serde(default)]
    pub target_window_title: Option<String>,
    #[serde(default)]
    pub monitor_before: Option<String>,
    #[serde(default)]
    pub monitor_after: Option<String>,
    #[serde(default)]
    pub workspace_before: Option<String>,
    #[serde(default)]
    pub workspace_after: Option<String>,
    pub verified: bool,
}

/// Concise summary of an active physical monitor / display output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorSummary {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub focused: bool,
    #[serde(default)]
    pub active_workspace: Option<String>,
}

/// Live OS, window-manager, and monitor topology injected into Gemini Live's prompt context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopEnvironmentInfo {
    pub os_label: String,
    pub wm_label: String,
    pub is_omarchy: bool,
    pub monitors: Vec<MonitorSummary>,
}

impl DesktopEnvironmentInfo {
    /// Formats a concise environment summary suitable for live assistant system instructions.
    pub fn format_prompt_context(&self) -> String {
        let mut mons = self.monitors.clone();
        mons.sort_by_key(|m| (m.x, m.y));
        let mon_desc = if mons.is_empty() {
            "primary monitor".to_owned()
        } else {
            let count = mons.len();
            mons.iter()
                .enumerate()
                .map(|(idx, m)| {
                    let pos = if count == 1 {
                        "primary"
                    } else if idx == 0 {
                        "left"
                    } else if idx + 1 == count {
                        "right"
                    } else {
                        "middle"
                    };
                    let ws = m
                        .active_workspace
                        .as_deref()
                        .map(|w| format!(", ws {w}"))
                        .unwrap_or_default();
                    let foc = if m.focused { ", focused" } else { "" };
                    format!("{} ({pos}, {}x{}{ws}{foc})", m.name, m.width, m.height)
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let env_name = if self.is_omarchy {
            format!("{} ({})", self.os_label, self.wm_label)
        } else if self.wm_label.is_empty()
            || self
                .os_label
                .to_ascii_lowercase()
                .contains(&self.wm_label.to_ascii_lowercase())
        {
            self.os_label.clone()
        } else {
            format!("{} ({})", self.os_label, self.wm_label)
        };
        let wm_hint = if self.is_omarchy || self.wm_label.eq_ignore_ascii_case("Hyprland") {
            "ALWAYS use manage_window for moving windows between monitors/workspaces, closing apps, fullscreen, maximize, toggle_float, minimize, swapping windows, switching workspaces, or focusing monitors — NEVER guess Windows shortcuts like Alt+F4, Alt+F10, or Super+Shift+Left (on Omarchy/Hyprland Super+Shift+Left only swaps tiles on the same workspace!)."
        } else {
            "ALWAYS use manage_window for moving windows between monitors/workspaces, closing apps, fullscreen, maximize, toggle_float, minimize, swapping windows, switching workspaces, or focusing monitors instead of guessing OS window-manager shortcuts."
        };
        format!("Live desktop environment: {env_name}. Monitors: {mon_desc}. {wm_hint}")
    }
}

/// Returns `true` if a window class/title/PID belongs to Symbiosis itself (so window-management
/// actions without an explicit `app="Symbiosis"` never accidentally close or relocate Symbiosis).
pub fn is_symbiosis_own_window(class: &str, title: &str, pid: u32, self_pid: u32) -> bool {
    if pid != 0 && pid == self_pid {
        return true;
    }
    let cls_l = class.trim().to_ascii_lowercase();
    let title_l = title.trim().to_ascii_lowercase();
    cls_l.contains("symbiosis-desktop")
        || cls_l == "symbiosis"
        || (cls_l.contains("symbiosis") && !cls_l.contains("orca"))
        || title_l == "symbiosis"
        || title_l.starts_with("symbiosis —")
        || title_l.starts_with("symbiosis -")
}

/// OS driver errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OsError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("unsupported on current OS target: {0}")]
    Unsupported(String),
    #[error("refusing insecure plaintext secret store fallback on Linux")]
    WeakPlaintextSecretStoreRejected,
    #[error("secret '{0}' not found")]
    SecretNotFound(String),
    #[error("driver failure: {0}")]
    Driver(String),
}

#[async_trait]
pub trait CaptureDriver: Send + Sync {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError>;

    /// Captures a crisp password- and vault-blacked-out JPEG screenshot (`<= 1920px` Q75)
    /// for pixel-accurate GUI grounding (`GuiGrounder`) and REST vision planners.
    ///
    /// Drivers that do not support screenshot encoding default to `Ok(None)`.
    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        Ok(None)
    }

    /// Captures a compact password- and vault-blacked-out JPEG screenshot (`<= 1024px` Q65)
    /// optimized for full-duplex WebSocket streaming (`Gemini Live` `realtimeInput.video`),
    /// avoiding oversized WS frames while [`Self::capture_masked_jpeg`] keeps full `1920px`
    /// clarity for `GuiGrounder`.
    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        self.capture_masked_jpeg().await
    }

    /// Captures a cropped password- and vault-blacked-out JPEG screenshot for a specific
    /// global logical desktop region (e.g. a single visible window on an ultrawide monitor),
    /// enabling high-precision GUI grounding without re-capturing the screen when cached.
    async fn capture_masked_region_jpeg(
        &self,
        _region: Rect,
        _max_width: u32,
        _quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        Ok(None)
    }

    /// Captures a cropped password- and vault-blacked-out JPEG screenshot for a region located on
    /// an explicit monitor/output (`monitor_name`, e.g. `"HDMI-A-1"` while `"DP-1"` is focused),
    /// enabling cross-monitor GUI grounding without mis-clicking the active monitor.
    async fn capture_monitor_region_jpeg(
        &self,
        monitor_name: Option<&str>,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        let _ = monitor_name;
        self.capture_masked_region_jpeg(region, max_width, quality)
            .await
    }
}

#[async_trait]
pub trait A11yDriver: Send + Sync {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError>;

    /// Lists human-readable non-vault open window labels across workspaces (best-effort).
    async fn list_open_windows(&self) -> Vec<String> {
        Vec::new()
    }
}

#[async_trait]
pub trait InputDriver: Send + Sync {
    async fn execute(&self, action: &Action) -> Result<(), OsError>;
    async fn move_cursor(&self, point: Point) -> Result<(), OsError>;
    async fn release_all_owned_inputs(&self) -> Result<(), OsError>;

    /// Releases a specific set of Symbiosis-owned keys and mouse buttons (for example,
    /// orphaned inputs drained from a crash-recovery journal by `symbiosis-supervisor`).
    async fn release_specific_inputs(&self, inputs: &[OwnedHeldInput]) -> Result<(), OsError> {
        if inputs.is_empty() {
            return Ok(());
        }
        self.release_all_owned_inputs().await
    }

    /// Executes a native cross-OS window-manager / compositor operation (move across monitors,
    /// switch/move workspaces, close, fullscreen, maximize, minimize, float, swap, focus monitor).
    async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        Err(OsError::Unsupported(format!(
            "manage_window({}) is not supported by this OS driver",
            req.action.as_str()
        )))
    }
}

#[async_trait]
pub trait PreemptionMonitor: Send + Sync {
    async fn poll_preemption(&self) -> Option<PreemptionSignal>;

    /// Arms or disarms physical mouse-takeover monitoring for active execution turns.
    ///
    /// Native drivers start disarmed (idle) so normal mouse motion before submitting a
    /// command never causes false-positive preemption.
    fn set_preemption_armed(&self, _armed: bool) {}

    /// Arms or disarms physical `Esc x2` preemption independently of mouse-takeover
    /// monitoring (used during planning so `Esc x2` cancels immediately without mouse
    /// twitches aborting the turn).
    fn set_escape_preemption_armed(&self, _armed: bool) {}

    /// Clears any stale preemption signal and resets the pointer baseline.
    fn reset_preemption_baseline(&self) {}
}

#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn put_secret(&self, key: &str, value: &str) -> Result<(), OsError>;
    async fn get_secret(&self, key: &str) -> Result<String, OsError>;
    async fn delete_secret(&self, key: &str) -> Result<(), OsError>;
}

/// Unified cross-platform desktop driver combining capture, A11y, input, and preemption.
pub trait DesktopDriver: CaptureDriver + A11yDriver + InputDriver + PreemptionMonitor {
    fn capabilities(&self) -> OsCapabilities;

    /// Returns live OS, window-manager, and monitor topology metadata for assistant prompts.
    fn desktop_environment(&self) -> DesktopEnvironmentInfo {
        let caps = self.capabilities();
        let (os_label, wm_label) = match caps.target {
            OsTarget::MacOs => ("macOS".to_owned(), "WindowServer".to_owned()),
            OsTarget::Windows => ("Windows".to_owned(), "DWM".to_owned()),
            OsTarget::LinuxWayland => ("Linux (Wayland)".to_owned(), "Wayland".to_owned()),
            OsTarget::LinuxX11 => ("Linux (X11)".to_owned(), "X11".to_owned()),
            OsTarget::Fake => ("FakeDesktop".to_owned(), "FakeWM".to_owned()),
        };
        DesktopEnvironmentInfo {
            os_label,
            wm_label,
            is_omarchy: false,
            monitors: Vec::new(),
        }
    }
}

/// Platform-native [`DesktopDriver`] wrapper constructed by [`create_native_driver`].
pub struct NativeDesktopDriver {
    #[cfg(target_os = "linux")]
    inner: linux::LinuxDesktopDriver,
    #[cfg(target_os = "macos")]
    inner: macos::MacOsDesktopDriver,
    #[cfg(target_os = "windows")]
    inner: windows::WindowsDesktopDriver,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    inner: FakeDesktop,
}

#[async_trait]
impl CaptureDriver for NativeDesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        self.inner.capture_frame().await
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        self.inner.capture_masked_jpeg().await
    }

    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        self.inner.capture_live_stream_jpeg().await
    }

    async fn capture_masked_region_jpeg(
        &self,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        self.inner
            .capture_masked_region_jpeg(region, max_width, quality)
            .await
    }

    async fn capture_monitor_region_jpeg(
        &self,
        monitor_name: Option<&str>,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        self.inner
            .capture_monitor_region_jpeg(monitor_name, region, max_width, quality)
            .await
    }
}

#[async_trait]
impl A11yDriver for NativeDesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.inner.focused_controls().await
    }

    async fn list_open_windows(&self) -> Vec<String> {
        self.inner.list_open_windows().await
    }
}

#[async_trait]
impl InputDriver for NativeDesktopDriver {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.inner.execute(action).await
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.inner.move_cursor(point).await
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.inner.release_all_owned_inputs().await
    }

    async fn release_specific_inputs(&self, inputs: &[OwnedHeldInput]) -> Result<(), OsError> {
        self.inner.release_specific_inputs(inputs).await
    }

    async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        self.inner.manage_window(req).await
    }
}

#[async_trait]
impl PreemptionMonitor for NativeDesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.inner.poll_preemption().await
    }

    fn set_preemption_armed(&self, armed: bool) {
        self.inner.set_preemption_armed(armed);
    }

    fn set_escape_preemption_armed(&self, armed: bool) {
        self.inner.set_escape_preemption_armed(armed);
    }

    fn reset_preemption_baseline(&self) {
        self.inner.reset_preemption_baseline();
    }
}

impl DesktopDriver for NativeDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        self.inner.capabilities()
    }

    fn desktop_environment(&self) -> DesktopEnvironmentInfo {
        self.inner.desktop_environment()
    }
}

/// Platform-native [`SecretStore`] wrapper constructed by [`create_native_secret_store`].
pub struct NativeSecretStore {
    #[cfg(target_os = "linux")]
    inner: linux::secrets::LinuxSecretStore,
    #[cfg(target_os = "macos")]
    inner: macos::secrets::MacOsSecretStore,
    #[cfg(target_os = "windows")]
    inner: windows::secrets::WindowsSecretStore,
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    inner: FakeDesktop,
}

#[async_trait]
impl SecretStore for NativeSecretStore {
    async fn put_secret(&self, key: &str, value: &str) -> Result<(), OsError> {
        self.inner.put_secret(key, value).await
    }

    async fn get_secret(&self, key: &str) -> Result<String, OsError> {
        self.inner.get_secret(key).await
    }

    async fn delete_secret(&self, key: &str) -> Result<(), OsError> {
        self.inner.delete_secret(key).await
    }
}

/// Constructs the active host OS's native [`DesktopDriver`].
///
/// Returns graceful structured [`OsError`] diagnostics when running headless (e.g., Linux CI
/// without `WAYLAND_DISPLAY` or `DISPLAY`) or when OS privacy permissions are not yet granted.
pub fn create_native_driver() -> Result<NativeDesktopDriver, OsError> {
    tracing::debug!(target = ?host_capabilities().target, "initializing native Symbiosis desktop driver");
    #[cfg(target_os = "linux")]
    {
        Ok(NativeDesktopDriver {
            inner: linux::LinuxDesktopDriver::connect()?,
        })
    }
    #[cfg(target_os = "macos")]
    {
        Ok(NativeDesktopDriver {
            inner: macos::MacOsDesktopDriver::connect()?,
        })
    }
    #[cfg(target_os = "windows")]
    {
        Ok(NativeDesktopDriver {
            inner: windows::WindowsDesktopDriver::connect()?,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(NativeDesktopDriver {
            inner: FakeDesktop::default(),
        })
    }
}

/// Constructs the active host OS's native [`SecretStore`].
pub fn create_native_secret_store() -> Result<NativeSecretStore, OsError> {
    #[cfg(target_os = "linux")]
    {
        Ok(NativeSecretStore {
            inner: linux::secrets::LinuxSecretStore::default(),
        })
    }
    #[cfg(target_os = "macos")]
    {
        Ok(NativeSecretStore {
            inner: macos::secrets::MacOsSecretStore::default(),
        })
    }
    #[cfg(target_os = "windows")]
    {
        Ok(NativeSecretStore {
            inner: windows::secrets::WindowsSecretStore::default(),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(NativeSecretStore {
            inner: FakeDesktop::default(),
        })
    }
}

/// Detects the current host OS / display-server capability descriptor.
pub fn host_capabilities() -> OsCapabilities {
    #[cfg(target_os = "macos")]
    {
        drivers::macos::capabilities()
    }
    #[cfg(target_os = "windows")]
    {
        drivers::windows::capabilities()
    }
    #[cfg(target_os = "linux")]
    {
        match linux::detect_session().backend {
            linux::LinuxDisplayBackend::Wayland => drivers::linux::wayland::capabilities(),
            linux::LinuxDisplayBackend::X11 | linux::LinuxDisplayBackend::Headless => {
                drivers::linux::x11::capabilities()
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        OsCapabilities {
            target: OsTarget::Fake,
            capture_backend: "fake",
            a11y_backend: "fake",
            input_backend: "fake",
            background_bonus_backend: "none",
            overlay_backend: "headless",
            secret_store_backend: "memory",
            supports_foreground_control: true,
            supports_approval_capture_exclusion: false,
            rejects_plaintext_secret_fallback: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_secret_store_and_reports_host_capabilities() {
        let caps = host_capabilities();
        assert!(caps.supports_foreground_control);
        assert!(caps.rejects_plaintext_secret_fallback);
        let _store = create_native_secret_store().expect("construct native secret store");
    }
}
