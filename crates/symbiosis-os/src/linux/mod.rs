//! First-class Linux desktop drivers (Wayland + X11, pipelined `zbus` AT-SPI2,
//! and fail-closed `org.freedesktop.secrets` encrypted Secret Service).

pub mod atspi;
pub mod secrets;
pub mod wayland;
pub mod x11;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Action, ControlNode, Point, Rect};

use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, DesktopEnvironmentInfo, InputDriver,
    OsCapabilities, OsError, PreemptionMonitor, PreemptionSignal, WindowManagementOutcome,
    WindowManagementRequest,
};

/// Active Linux display server backend detected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxDisplayBackend {
    Wayland,
    X11,
    Headless,
}

/// Wayland compositor family detected from runtime environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaylandCompositor {
    Hyprland,
    Sway,
    WlrootsOther,
    Gnome,
    Kde,
    Unknown,
}

impl WaylandCompositor {
    /// Returns `true` for wlroots-family compositors that expose `zwlr_screencopy_manager_v1`,
    /// `zwlr_virtual_pointer_manager_v1`, and `zwp_virtual_keyboard_manager_v1`.
    pub fn is_wlroots(self) -> bool {
        matches!(self, Self::Hyprland | Self::Sway | Self::WlrootsOther)
    }
}

/// Snapshot of runtime environment variables relevant to Linux session detection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LinuxSessionEnv {
    pub wayland_display: Option<String>,
    pub xdg_session_type: Option<String>,
    pub hyprland_instance_signature: Option<String>,
    pub swaysock: Option<String>,
    pub xdg_current_desktop: Option<String>,
    pub display: Option<String>,
}

impl LinuxSessionEnv {
    /// Captures the current process environment.
    pub fn from_process() -> Self {
        let non_empty = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        Self {
            wayland_display: non_empty("WAYLAND_DISPLAY"),
            xdg_session_type: non_empty("XDG_SESSION_TYPE"),
            hyprland_instance_signature: non_empty("HYPRLAND_INSTANCE_SIGNATURE"),
            swaysock: non_empty("SWAYSOCK"),
            xdg_current_desktop: non_empty("XDG_CURRENT_DESKTOP"),
            display: non_empty("DISPLAY"),
        }
    }
}

/// Detected Linux display session details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSessionInfo {
    pub backend: LinuxDisplayBackend,
    pub compositor: Option<WaylandCompositor>,
    pub has_xwayland: bool,
    pub wayland_display: Option<String>,
    pub x11_display: Option<String>,
}

/// Deterministically classifies a Linux desktop session from environment variables.
pub fn detect_session_from_env(env: &LinuxSessionEnv) -> LinuxSessionInfo {
    let session_type = env.xdg_session_type.as_deref().map(str::to_ascii_lowercase);
    let desktop = env
        .xdg_current_desktop
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let is_wayland = env.wayland_display.is_some()
        || env.hyprland_instance_signature.is_some()
        || env.swaysock.is_some()
        || session_type.as_deref() == Some("wayland");

    if is_wayland {
        let compositor =
            if env.hyprland_instance_signature.is_some() || desktop.contains("hyprland") {
                WaylandCompositor::Hyprland
            } else if env.swaysock.is_some() || desktop.contains("sway") {
                WaylandCompositor::Sway
            } else if desktop.contains("gnome") || desktop.contains("ubuntu") {
                WaylandCompositor::Gnome
            } else if desktop.contains("kde") || desktop.contains("plasma") {
                WaylandCompositor::Kde
            } else if desktop.contains("wlroots")
                || desktop.contains("river")
                || desktop.contains("wayfire")
                || desktop.contains("labwc")
                || desktop.contains("niri")
            {
                WaylandCompositor::WlrootsOther
            } else {
                WaylandCompositor::Unknown
            };

        return LinuxSessionInfo {
            backend: LinuxDisplayBackend::Wayland,
            compositor: Some(compositor),
            has_xwayland: env.display.is_some(),
            wayland_display: env.wayland_display.clone(),
            x11_display: env.display.clone(),
        };
    }

    if env.display.is_some() || session_type.as_deref() == Some("x11") {
        return LinuxSessionInfo {
            backend: LinuxDisplayBackend::X11,
            compositor: None,
            has_xwayland: false,
            wayland_display: None,
            x11_display: env.display.clone(),
        };
    }

    LinuxSessionInfo {
        backend: LinuxDisplayBackend::Headless,
        compositor: None,
        has_xwayland: false,
        wayland_display: None,
        x11_display: None,
    }
}

/// Detects the active Linux display session from the current process environment.
pub fn detect_session() -> LinuxSessionInfo {
    detect_session_from_env(&LinuxSessionEnv::from_process())
}

/// Unified Linux desktop driver dispatching to native Wayland or native X11.
pub enum LinuxDesktopDriver {
    Wayland(Box<wayland::WaylandDesktopDriver>),
    X11(Box<x11::X11DesktopDriver>),
}

impl LinuxDesktopDriver {
    /// Connects to the active Linux display server (Wayland preferred when active, otherwise X11).
    pub fn connect() -> Result<Self, OsError> {
        let session = detect_session();
        match session.backend {
            LinuxDisplayBackend::Wayland => {
                let compositor = session.compositor.unwrap_or(WaylandCompositor::Unknown);
                let driver = wayland::WaylandDesktopDriver::connect(compositor, session)?;
                Ok(Self::Wayland(Box::new(driver)))
            }
            LinuxDisplayBackend::X11 => {
                let driver = x11::X11DesktopDriver::connect(session.x11_display.as_deref())?;
                Ok(Self::X11(Box::new(driver)))
            }
            LinuxDisplayBackend::Headless => Err(OsError::Driver(
                "no Linux display server detected (neither WAYLAND_DISPLAY nor DISPLAY is set); \
                 use FakeDesktop for headless CI"
                    .to_owned(),
            )),
        }
    }
}

#[async_trait]
impl CaptureDriver for LinuxDesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        match self {
            Self::Wayland(d) => d.capture_frame().await,
            Self::X11(d) => d.capture_frame().await,
        }
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        match self {
            Self::Wayland(d) => d.capture_masked_jpeg().await,
            Self::X11(d) => d.capture_masked_jpeg().await,
        }
    }

    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        match self {
            Self::Wayland(d) => d.capture_live_stream_jpeg().await,
            Self::X11(d) => d.capture_live_stream_jpeg().await,
        }
    }

    async fn capture_masked_region_jpeg(
        &self,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        match self {
            Self::Wayland(d) => {
                d.capture_masked_region_jpeg(region, max_width, quality)
                    .await
            }
            Self::X11(d) => {
                d.capture_masked_region_jpeg(region, max_width, quality)
                    .await
            }
        }
    }

    async fn capture_monitor_region_jpeg(
        &self,
        monitor_name: Option<&str>,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        match self {
            Self::Wayland(d) => {
                d.capture_monitor_region_jpeg(monitor_name, region, max_width, quality)
                    .await
            }
            Self::X11(d) => {
                d.capture_monitor_region_jpeg(monitor_name, region, max_width, quality)
                    .await
            }
        }
    }
}

#[async_trait]
impl A11yDriver for LinuxDesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        match self {
            Self::Wayland(d) => d.focused_controls().await,
            Self::X11(d) => d.focused_controls().await,
        }
    }

    async fn list_open_windows(&self) -> Vec<String> {
        match self {
            Self::Wayland(d) => d.list_open_windows().await,
            Self::X11(_) => Vec::new(),
        }
    }
}

#[async_trait]
impl InputDriver for LinuxDesktopDriver {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        match self {
            Self::Wayland(d) => d.execute(action).await,
            Self::X11(d) => d.execute(action).await,
        }
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        match self {
            Self::Wayland(d) => d.move_cursor(point).await,
            Self::X11(d) => d.move_cursor(point).await,
        }
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        match self {
            Self::Wayland(d) => d.release_all_owned_inputs().await,
            Self::X11(d) => d.release_all_owned_inputs().await,
        }
    }

    async fn release_specific_inputs(
        &self,
        inputs: &[crate::OwnedHeldInput],
    ) -> Result<(), OsError> {
        match self {
            Self::Wayland(d) => d.release_specific_inputs(inputs).await,
            Self::X11(d) => d.release_specific_inputs(inputs).await,
        }
    }

    async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        match self {
            Self::Wayland(d) => d.manage_window(req).await,
            Self::X11(d) => d.manage_window(req).await,
        }
    }
}

#[async_trait]
impl PreemptionMonitor for LinuxDesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        match self {
            Self::Wayland(d) => d.poll_preemption().await,
            Self::X11(d) => d.poll_preemption().await,
        }
    }

    fn set_preemption_armed(&self, armed: bool) {
        match self {
            Self::Wayland(d) => d.set_preemption_armed(armed),
            Self::X11(d) => d.set_preemption_armed(armed),
        }
    }

    fn set_escape_preemption_armed(&self, armed: bool) {
        match self {
            Self::Wayland(d) => d.set_escape_preemption_armed(armed),
            Self::X11(d) => d.set_escape_preemption_armed(armed),
        }
    }

    fn reset_preemption_baseline(&self) {
        match self {
            Self::Wayland(d) => d.reset_preemption_baseline(),
            Self::X11(d) => d.reset_preemption_baseline(),
        }
    }
}

impl DesktopDriver for LinuxDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        match self {
            Self::Wayland(d) => d.capabilities(),
            Self::X11(d) => d.capabilities(),
        }
    }

    fn desktop_environment(&self) -> DesktopEnvironmentInfo {
        match self {
            Self::Wayland(d) => d.desktop_environment(),
            Self::X11(d) => d.desktop_environment(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_hyprland_sway_gnome_kde_x11_and_headless() {
        let hypr = detect_session_from_env(&LinuxSessionEnv {
            wayland_display: Some("wayland-1".to_owned()),
            hyprland_instance_signature: Some("abc123".to_owned()),
            display: Some(":0".to_owned()),
            ..Default::default()
        });
        assert_eq!(hypr.backend, LinuxDisplayBackend::Wayland);
        assert_eq!(hypr.compositor, Some(WaylandCompositor::Hyprland));
        assert!(hypr.has_xwayland);

        let sway = detect_session_from_env(&LinuxSessionEnv {
            wayland_display: Some("wayland-0".to_owned()),
            swaysock: Some("/run/user/1000/sway-ipc.sock".to_owned()),
            ..Default::default()
        });
        assert_eq!(sway.backend, LinuxDisplayBackend::Wayland);
        assert_eq!(sway.compositor, Some(WaylandCompositor::Sway));
        assert!(sway.compositor.is_some_and(WaylandCompositor::is_wlroots));

        let gnome = detect_session_from_env(&LinuxSessionEnv {
            wayland_display: Some("wayland-0".to_owned()),
            xdg_current_desktop: Some("ubuntu:GNOME".to_owned()),
            ..Default::default()
        });
        assert_eq!(gnome.compositor, Some(WaylandCompositor::Gnome));
        assert!(!gnome.compositor.is_some_and(WaylandCompositor::is_wlroots));

        let kde = detect_session_from_env(&LinuxSessionEnv {
            xdg_session_type: Some("wayland".to_owned()),
            xdg_current_desktop: Some("KDE".to_owned()),
            ..Default::default()
        });
        assert_eq!(kde.backend, LinuxDisplayBackend::Wayland);
        assert_eq!(kde.compositor, Some(WaylandCompositor::Kde));

        let x11 = detect_session_from_env(&LinuxSessionEnv {
            display: Some(":0".to_owned()),
            xdg_session_type: Some("x11".to_owned()),
            ..Default::default()
        });
        assert_eq!(x11.backend, LinuxDisplayBackend::X11);
        assert_eq!(x11.compositor, None);

        let headless = detect_session_from_env(&LinuxSessionEnv::default());
        assert_eq!(headless.backend, LinuxDisplayBackend::Headless);
    }
}
