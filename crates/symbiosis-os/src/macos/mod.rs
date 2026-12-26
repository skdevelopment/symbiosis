//! macOS 14+ native desktop driver (`ScreenCaptureKit`/CoreGraphics, `AXUIElement`,
//! tagged `CGEvent` + `.listenOnly` preemption tap, and local Keychain `SecretStore`).

pub mod a11y;
pub mod capture;
pub(crate) mod ffi;
pub mod input;
pub mod secrets;

use async_trait::async_trait;
use symbiosis_protocol::{Action, ActionKind, ControlNode, Point};

use crate::drivers::macos::capabilities as macos_capabilities;
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, InputDriver, OsCapabilities, OsError,
    PreemptionMonitor, PreemptionSignal,
};

/// Unified macOS 14+ [`DesktopDriver`].
pub struct MacOsDesktopDriver {
    capture: capture::MacOsCapture,
    a11y: a11y::MacOsA11y,
    input: input::MacOsInput,
}

impl MacOsDesktopDriver {
    /// Initializes the macOS 14+ native driver.
    pub fn connect() -> Result<Self, OsError> {
        Ok(Self {
            capture: capture::MacOsCapture::new(),
            a11y: a11y::MacOsA11y::new(),
            input: input::MacOsInput::new(),
        })
    }

    pub fn is_screencapturekit_available(&self) -> bool {
        self.capture.is_screencapturekit_available()
    }
}

#[async_trait]
impl CaptureDriver for MacOsDesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let controls = self.a11y.walk_focused_controls().unwrap_or_default();
        self.capture.capture(&controls)
    }
}

#[async_trait]
impl A11yDriver for MacOsDesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.a11y.walk_focused_controls()
    }
}

#[async_trait]
impl InputDriver for MacOsDesktopDriver {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        // Best-effort non-hijacking AXPress bonus with occlusion check for targeted clicks.
        if action.kind == ActionKind::Click
            && let Some(target) = &action.target
            && let Some(label) = &target.label
            && let Some(bounds) = target.bounds
            && let Some(pid) = target
                .window_id
                .strip_prefix("pid:")
                .and_then(|s| s.parse::<u32>().ok())
            && self.a11y.try_ax_press_for_pid(pid, label, bounds.center())
        {
            return Ok(());
        }

        // Fallback transparently to primary hands-free foreground CGEvent control.
        self.input.execute(action).await
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.input.move_cursor(point)
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.input.release_all_owned_inputs()
    }
}

#[async_trait]
impl PreemptionMonitor for MacOsDesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.input.poll_preemption()
    }
}

impl DesktopDriver for MacOsDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        macos_capabilities()
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::ControlRole;

    use super::*;

    #[test]
    fn maps_ax_secure_text_field_fail_closed() {
        let (role, is_pwd) = a11y::map_ax_role("AXSecureTextField", "");
        assert_eq!(role, ControlRole::PasswordField);
        assert!(is_pwd);

        let (role2, is_pwd2) = a11y::map_ax_role("AXTextField", "AXSecureTextField");
        assert_eq!(role2, ControlRole::PasswordField);
        assert!(is_pwd2);
    }

    #[test]
    fn macos_driver_constructs_cleanly() {
        let driver = MacOsDesktopDriver::connect().expect("connect macos driver");
        assert_eq!(driver.capabilities().target, crate::OsTarget::MacOs);
    }
}
