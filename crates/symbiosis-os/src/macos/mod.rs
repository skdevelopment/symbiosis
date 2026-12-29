//! macOS 14+ native desktop driver (`CoreGraphics` filtered capture, `AXUIElement`,
//! tagged `CGEvent` + `.listenOnly` preemption tap, and local Keychain `SecretStore`).

pub mod a11y;
pub mod capture;
pub(crate) mod ffi;
pub mod input;
pub mod secrets;

use std::sync::Arc;

use async_trait::async_trait;
use symbiosis_protocol::{Action, ActionKind, ControlNode, Point, Rect};

use crate::drivers::macos::capabilities as macos_capabilities;
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, InputDriver, OsCapabilities, OsError,
    OwnedHeldInput, PreemptionMonitor, PreemptionSignal, WindowManagementOutcome,
    WindowManagementRequest,
};

/// Unified macOS 14+ [`DesktopDriver`].
pub struct MacOsDesktopDriver {
    capture: Arc<capture::MacOsCapture>,
    a11y: Arc<a11y::MacOsA11y>,
    input: input::MacOsInput,
}

impl MacOsDesktopDriver {
    /// Initializes the macOS 14+ native driver.
    pub fn connect() -> Result<Self, OsError> {
        Ok(Self {
            capture: Arc::new(capture::MacOsCapture::new()),
            a11y: Arc::new(a11y::MacOsA11y::new()),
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
        let a11y = Arc::clone(&self.a11y);
        let capture = Arc::clone(&self.capture);
        tokio::task::spawn_blocking(move || {
            let controls = a11y.walk_focused_controls().unwrap_or_default();
            capture.capture(&controls)
        })
        .await
        .map_err(|e| OsError::Driver(format!("macOS capture task panicked: {e}")))?
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        let a11y = Arc::clone(&self.a11y);
        let capture = Arc::clone(&self.capture);
        let jpeg = tokio::task::spawn_blocking(move || {
            let controls = a11y.walk_focused_controls().unwrap_or_default();
            capture.capture_masked_jpeg(&controls)
        })
        .await
        .map_err(|e| OsError::Driver(format!("macOS JPEG capture task panicked: {e}")))??;
        Ok(Some(jpeg))
    }

    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        let a11y = Arc::clone(&self.a11y);
        let capture = Arc::clone(&self.capture);
        let jpeg = tokio::task::spawn_blocking(move || {
            let controls = a11y.walk_focused_controls().unwrap_or_default();
            capture.capture_live_stream_jpeg(&controls)
        })
        .await
        .map_err(|e| OsError::Driver(format!("macOS live JPEG capture task panicked: {e}")))??;
        Ok(Some(jpeg))
    }

    async fn capture_masked_region_jpeg(
        &self,
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        let a11y = Arc::clone(&self.a11y);
        let capture = Arc::clone(&self.capture);
        let jpeg = tokio::task::spawn_blocking(move || {
            let controls = a11y.walk_focused_controls().unwrap_or_default();
            capture.capture_masked_region_jpeg(&controls, region, max_width, quality)
        })
        .await
        .map_err(|e| OsError::Driver(format!("macOS region JPEG capture task panicked: {e}")))??;
        Ok(Some(jpeg))
    }
}

#[async_trait]
impl A11yDriver for MacOsDesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        let a11y = Arc::clone(&self.a11y);
        tokio::task::spawn_blocking(move || a11y.walk_focused_controls())
            .await
            .map_err(|e| OsError::Driver(format!("macOS A11y task panicked: {e}")))?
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
        {
            let a11y = Arc::clone(&self.a11y);
            let win_id = target.window_id.clone();
            let label = label.clone();
            let center = bounds.center();
            let invoked = tokio::task::spawn_blocking(move || {
                let windows = capture::enumerate_on_screen_windows();
                let Some(pid) = input::parse_pid_from_window_id(&win_id, &windows) else {
                    return false;
                };
                a11y.try_ax_press_for_pid(pid, &label, center)
            })
            .await
            .unwrap_or(false);
            if invoked {
                return Ok(());
            }
        }

        // Fallback transparently to primary hands-free foreground CGEvent control.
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
impl PreemptionMonitor for MacOsDesktopDriver {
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

impl DesktopDriver for MacOsDesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        macos_capabilities()
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{ControlRole, Rect};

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
    fn scales_retina_blackout_rects_accurately() {
        let scaled = capture::scale_logical_rects_to_backing_pixels(
            &[Rect {
                x: 100,
                y: 50,
                width: 200,
                height: 30,
            }],
            10.0,
            5.0,
            2.0,
            2.0,
        );
        assert_eq!(
            scaled,
            vec![Rect {
                x: 180,
                y: 90,
                width: 400,
                height: 60,
            }]
        );
    }

    #[test]
    fn macos_driver_constructs_cleanly() {
        let driver = MacOsDesktopDriver::connect().expect("connect macos driver");
        assert_eq!(driver.capabilities().target, crate::OsTarget::MacOs);
    }
}
