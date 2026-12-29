//! Windows 10/11 native desktop driver (persistent DXGI + 65,536-entry HDR LUT + GDI fallback,
//! dedicated-MTA raw COM `IUIAutomation` `CacheRequest`, tagged `SendInput` + UIPI check +
//! synchronized LL hooks, and DPAPI Credential Manager `SecretStore`).

pub mod a11y;
pub mod capture;
pub mod input;
pub mod secrets;

use std::sync::Arc;

use async_trait::async_trait;
use symbiosis_protocol::{Action, ActionKind, ControlNode, Point, Rect};

use crate::drivers::windows::capabilities as windows_capabilities;
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, DesktopEnvironmentInfo, InputDriver,
    OsCapabilities, OsError, OwnedHeldInput, PreemptionMonitor, PreemptionSignal,
    WindowManagementOutcome, WindowManagementRequest,
};

/// Unified Windows 10/11 [`DesktopDriver`].
pub struct WindowsDesktopDriver {
    capture: Arc<capture::WindowsCapture>,
    a11y: a11y::WindowsA11y,
    input: input::WindowsInput,
}

impl WindowsDesktopDriver {
    /// Initializes the Windows 10/11 native driver.
    pub fn connect() -> Result<Self, OsError> {
        Ok(Self {
            capture: Arc::new(capture::WindowsCapture::new()),
            a11y: a11y::WindowsA11y::new(),
            input: input::WindowsInput::new(),
        })
    }
}

#[async_trait]
impl CaptureDriver for WindowsDesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let controls = self.a11y.focused_controls().await.unwrap_or_default();
        let capture = Arc::clone(&self.capture);
        tokio::task::spawn_blocking(move || capture.capture(&controls))
            .await
            .map_err(|e| OsError::Driver(format!("Windows capture task panicked: {e}")))?
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        let controls = self.a11y.focused_controls().await.unwrap_or_default();
        let capture = Arc::clone(&self.capture);
        let jpeg = tokio::task::spawn_blocking(move || capture.capture_masked_jpeg(&controls))
            .await
            .map_err(|e| OsError::Driver(format!("Windows JPEG capture task panicked: {e}")))??;
        Ok(Some(jpeg))
    }

    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        let controls = self.a11y.focused_controls().await.unwrap_or_default();
        let capture = Arc::clone(&self.capture);
        let jpeg = tokio::task::spawn_blocking(move || capture.capture_live_stream_jpeg(&controls))
            .await
            .map_err(|e| {
                OsError::Driver(format!("Windows live JPEG capture task panicked: {e}"))
            })??;
        Ok(Some(jpeg))
    }

    async fn capture_masked_region_jpeg(
        &self,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        let controls = self.a11y.focused_controls().await.unwrap_or_default();
        let capture = Arc::clone(&self.capture);
        let jpeg = tokio::task::spawn_blocking(move || {
            capture.capture_masked_region_jpeg(&controls, region, max_width, quality)
        })
        .await
        .map_err(|e| {
            OsError::Driver(format!("Windows region JPEG capture task panicked: {e}"))
        })??;
        Ok(Some(jpeg))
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
        // Opportunistic UIA InvokePattern background bonus verified by control_id + label.
        if action.kind == ActionKind::Click
            && let Some(target) = &action.target
            && let Some(control_id) = target.control_id.clone()
            && self
                .a11y
                .try_invoke_background(Some(control_id), target.label.clone().unwrap_or_default())
                .await
        {
            return Ok(());
        }
        self.input.execute(action).await
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.input.move_cursor(point).await
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.input.release_all_owned_inputs().await
    }

    async fn release_specific_inputs(&self, inputs: &[OwnedHeldInput]) -> Result<(), OsError> {
        self.input.release_specific_inputs(inputs).await
    }

    async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        self.input.manage_window(req).await
    }
}

#[async_trait]
impl PreemptionMonitor for WindowsDesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.input.poll_preemption()
    }

    fn set_preemption_armed(&self, armed: bool) {
        self.input.set_preemption_armed(armed);
    }

    fn reset_preemption_baseline(&self) {
        self.input.reset_preemption_baseline();
    }
}

impl DesktopDriver for WindowsDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        windows_capabilities()
    }

    fn desktop_environment(&self) -> DesktopEnvironmentInfo {
        DesktopEnvironmentInfo {
            os_label: "Windows".to_owned(),
            wm_label: "DWM".to_owned(),
            is_omarchy: false,
            monitors: input::enumerate_windows_monitors(),
        }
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

        // Verify virtual desktop normalization hits exact 0 and 65535 boundaries.
        assert_eq!(
            input::normalize_virtual_desktop_coords(Point { x: 0, y: 0 }, 0, 0, 1920, 1080),
            (0, 0)
        );
        assert_eq!(
            input::normalize_virtual_desktop_coords(Point { x: 1919, y: 1079 }, 0, 0, 1920, 1080),
            (65_535, 65_535)
        );

        let driver = WindowsDesktopDriver::connect().expect("connect windows driver");
        assert_eq!(driver.capabilities().target, crate::OsTarget::Windows);
    }
}
