//! Windows 10/11 native desktop driver (DXGI + 65,536-entry HDR LUT + GDI fallback,
//! raw COM `IUIAutomation` `CacheRequest`, tagged `SendInput` + UIPI check + LL hooks,
//! and DPAPI Credential Manager `SecretStore`).

pub mod a11y;
pub mod capture;
pub mod input;
pub mod secrets;

use async_trait::async_trait;
use symbiosis_protocol::{Action, ActionKind, ControlNode, Point};

use crate::drivers::windows::capabilities as windows_capabilities;
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, InputDriver, OsCapabilities, OsError,
    PreemptionMonitor, PreemptionSignal,
};

/// Unified Windows 10/11 [`DesktopDriver`].
pub struct WindowsDesktopDriver {
    capture: capture::WindowsCapture,
    a11y: a11y::WindowsA11y,
    input: input::WindowsInput,
}

impl WindowsDesktopDriver {
    /// Initializes the Windows 10/11 native driver.
    pub fn connect() -> Result<Self, OsError> {
        Ok(Self {
            capture: capture::WindowsCapture::new(),
            a11y: a11y::WindowsA11y::new(),
            input: input::WindowsInput::new(),
        })
    }
}

#[async_trait]
impl CaptureDriver for WindowsDesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let controls = self.a11y.focused_controls().await.unwrap_or_default();
        self.capture.capture(&controls)
    }
}

#[async_trait]
impl A11yDriver for WindowsDesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.a11y.focused_controls().await
    }
}

#[async_trait]
impl InputDriver for WindowsDesktopDriver {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        // Opportunistic UIA InvokePattern background bonus for labeled clicks without blocking foreground.
        if action.kind == ActionKind::Click
            && let Some(target) = &action.target
            && let Some(label) = &target.label
            && self.a11y.try_invoke_background(label.clone()).await
        {
            return Ok(());
        }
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
impl PreemptionMonitor for WindowsDesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.input.poll_preemption()
    }
}

impl DesktopDriver for WindowsDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        windows_capabilities()
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::ControlRole;

    use super::*;

    #[test]
    fn windows_driver_and_uia_password_mapping_work() {
        let role = a11y::map_uia_role(0, true);
        assert_eq!(role, ControlRole::PasswordField);

        let driver = WindowsDesktopDriver::connect().expect("connect windows driver");
        assert_eq!(driver.capabilities().target, crate::OsTarget::Windows);
    }
}
