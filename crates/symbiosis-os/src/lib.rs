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
    ResolvedDesktopApp, SafeLaunchTarget, extract_safe_launch_target, is_forbidden_binary_name,
    is_installed_app_available, levenshtein_distance, linux_desktop_application_dirs,
    parse_desktop_entry_str, resolve_linux_desktop_entry_in_dirs, validate_safe_launch_target,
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
