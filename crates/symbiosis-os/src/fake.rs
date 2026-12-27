use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use symbiosis_protocol::{Action, ControlNode, FrameSignature, Point, Rect};

use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, InputDriver, OsCapabilities, OsError,
    OsTarget, PreemptionMonitor, PreemptionSignal, SecretStore, VisibleWindowBounds,
    password_blackout_rects,
};

#[derive(Debug)]
struct FakeState {
    epoch: u64,
    active_window_id: String,
    active_app_name: String,
    monitor_bounds: Option<Rect>,
    visible_windows: Vec<VisibleWindowBounds>,
    controls: Vec<ControlNode>,
    executed_actions: Vec<Action>,
    cursor: Point,
    pending_preemption: Option<PreemptionSignal>,
    secrets: HashMap<String, String>,
    released_count: u32,
    masked_jpeg: Option<Vec<u8>>,
    live_stream_jpeg: Option<Vec<u8>>,
}

/// Deterministic in-memory [`DesktopDriver`] + [`SecretStore`] for cross-OS CI testing.
#[derive(Debug)]
pub struct FakeDesktop {
    state: Mutex<FakeState>,
}

impl Default for FakeDesktop {
    fn default() -> Self {
        Self::new("win-main", "Firefox")
    }
}

impl FakeDesktop {
    pub fn new(window_id: impl Into<String>, app_name: impl Into<String>) -> Self {
        Self {
            state: Mutex::new(FakeState {
                epoch: 0,
                active_window_id: window_id.into(),
                active_app_name: app_name.into(),
                monitor_bounds: None,
                visible_windows: Vec::new(),
                controls: Vec::new(),
                executed_actions: Vec::new(),
                cursor: Point { x: 0, y: 0 },
                pending_preemption: None,
                secrets: HashMap::new(),
                released_count: 0,
                masked_jpeg: None,
                live_stream_jpeg: None,
            }),
        }
    }

    pub fn set_controls(&self, controls: Vec<ControlNode>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.controls = controls;
    }

    pub fn set_monitor_bounds(&self, bounds: Rect) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.monitor_bounds = Some(bounds);
    }

    pub fn set_visible_windows(&self, windows: Vec<VisibleWindowBounds>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.visible_windows = windows;
    }

    pub fn set_active_window(&self, window_id: impl Into<String>, app_name: impl Into<String>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.active_window_id = window_id.into();
        guard.active_app_name = app_name.into();
    }

    pub fn set_masked_jpeg(&self, jpeg: Option<Vec<u8>>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.masked_jpeg = jpeg;
    }

    pub fn set_live_stream_jpeg(&self, jpeg: Option<Vec<u8>>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.live_stream_jpeg = jpeg;
    }

    pub fn inject_preemption(&self, signal: PreemptionSignal) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.pending_preemption = Some(signal);
    }

    pub fn executed_actions(&self) -> Vec<Action> {
        self.state
            .lock()
            .expect("lock fake state")
            .executed_actions
            .clone()
    }

    pub fn cursor(&self) -> Point {
        self.state.lock().expect("lock fake state").cursor
    }

    pub fn released_count(&self) -> u32 {
        self.state.lock().expect("lock fake state").released_count
    }
}

#[async_trait]
impl CaptureDriver for FakeDesktop {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.epoch += 1;
        let blackout_rects = password_blackout_rects(&guard.controls);
        let width = guard.monitor_bounds.map_or(1920, |b| b.width.max(1));
        let height = guard.monitor_bounds.map_or(1080, |b| b.height.max(1));
        Ok(CapturedFrame {
            signature: FrameSignature {
                epoch: guard.epoch,
                width,
                height,
                pixel_hash: format!("fake-epoch-{}", guard.epoch),
                dirty_rects: vec![],
                captured_at_ms: guard.epoch * 100,
            },
            blackout_rects,
            active_window_id: guard.active_window_id.clone(),
            active_app_name: guard.active_app_name.clone(),
            monitor_bounds: guard.monitor_bounds,
            visible_windows: guard.visible_windows.clone(),
        })
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        Ok(self
            .state
            .lock()
            .expect("lock fake state")
            .masked_jpeg
            .clone())
    }

    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        let guard = self.state.lock().expect("lock fake state");
        Ok(guard
            .live_stream_jpeg
            .clone()
            .or_else(|| guard.masked_jpeg.clone()))
    }
}

#[async_trait]
impl A11yDriver for FakeDesktop {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        Ok(self.state.lock().expect("lock fake state").controls.clone())
    }
}

#[async_trait]
impl InputDriver for FakeDesktop {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        let mut guard = self.state.lock().expect("lock fake state");
        if let Some(target) = &action.target
            && let Some(bounds) = target.bounds
        {
            guard.cursor = bounds.center();
        }
        guard.executed_actions.push(action.clone());
        Ok(())
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.state.lock().expect("lock fake state").cursor = point;
        Ok(())
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.state.lock().expect("lock fake state").released_count += 1;
        Ok(())
    }
}

#[async_trait]
impl PreemptionMonitor for FakeDesktop {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.state
            .lock()
            .expect("lock fake state")
            .pending_preemption
            .take()
    }
}

#[async_trait]
impl SecretStore for FakeDesktop {
    async fn put_secret(&self, key: &str, value: &str) -> Result<(), OsError> {
        self.state
            .lock()
            .expect("lock fake state")
            .secrets
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    async fn get_secret(&self, key: &str) -> Result<String, OsError> {
        self.state
            .lock()
            .expect("lock fake state")
            .secrets
            .get(key)
            .cloned()
            .ok_or_else(|| OsError::SecretNotFound(key.to_owned()))
    }

    async fn delete_secret(&self, key: &str) -> Result<(), OsError> {
        self.state
            .lock()
            .expect("lock fake state")
            .secrets
            .remove(key);
        Ok(())
    }
}

impl DesktopDriver for FakeDesktop {
    fn capabilities(&self) -> OsCapabilities {
        OsCapabilities {
            target: OsTarget::Fake,
            capture_backend: "FakeDesktop",
            a11y_backend: "FakeDesktop",
            input_backend: "FakeDesktop",
            background_bonus_backend: "FakeBackgroundBonus",
            overlay_backend: "Headless",
            secret_store_backend: "InMemory",
            supports_foreground_control: true,
            supports_approval_capture_exclusion: true,
            rejects_plaintext_secret_fallback: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{ActionKind, ControlRole, Origin, Rect, TargetRef};

    use super::*;

    #[tokio::test]
    async fn fake_desktop_captures_masks_executes_and_preempts() {
        let desktop = FakeDesktop::new("win-1", "Browser");
        desktop.set_controls(vec![ControlNode {
            id: "c1".to_owned(),
            role: ControlRole::PasswordField,
            label: "Passphrase".to_owned(),
            bounds: Rect {
                x: 20,
                y: 30,
                width: 100,
                height: 24,
            },
            enabled: true,
            focused: false,
            is_password: true,
            window_id: "win-1".to_owned(),
        }]);

        let frame = desktop.capture_frame().await.expect("capture");
        assert_eq!(frame.signature.epoch, 1);
        assert_eq!(frame.blackout_rects.len(), 1);

        let click = Action {
            id: "act-1".to_owned(),
            kind: ActionKind::Click,
            target: Some(TargetRef {
                window_id: "win-1".to_owned(),
                app_name: "Browser".to_owned(),
                domain: None,
                control_id: Some("btn".to_owned()),
                label: Some("Next".to_owned()),
                bounds: Some(Rect {
                    x: 40,
                    y: 60,
                    width: 20,
                    height: 10,
                }),
                is_password_field: false,
            }),
            payload: None,
            origin: Origin::Model,
            semantic_tags: vec![],
        };
        desktop.execute(&click).await.expect("execute");
        assert_eq!(desktop.cursor(), Point { x: 50, y: 65 });
        assert_eq!(desktop.executed_actions().len(), 1);

        desktop.inject_preemption(PreemptionSignal::DoubleEscape { latency_us: 900 });
        assert!(matches!(
            desktop.poll_preemption().await,
            Some(PreemptionSignal::DoubleEscape { .. })
        ));
    }
}
