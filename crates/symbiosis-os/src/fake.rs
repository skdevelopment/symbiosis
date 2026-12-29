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
    active_window_title: String,
    monitor_name: Option<String>,
    monitor_bounds: Option<Rect>,
    visible_windows: Vec<VisibleWindowBounds>,
    all_visible_windows: Vec<VisibleWindowBounds>,
    controls: Vec<ControlNode>,
    executed_actions: Vec<Action>,
    cursor: Point,
    pending_preemption: Option<PreemptionSignal>,
    secrets: HashMap<String, String>,
    released_count: u32,
    masked_jpeg: Option<Vec<u8>>,
    live_stream_jpeg: Option<Vec<u8>>,
    monitor_region_jpegs: HashMap<String, Vec<u8>>,
    captured_monitor_regions: Vec<(Option<String>, Rect)>,
    simulate_focus_failure: bool,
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
                active_window_title: String::new(),
                monitor_name: None,
                monitor_bounds: None,
                visible_windows: Vec::new(),
                all_visible_windows: Vec::new(),
                controls: Vec::new(),
                executed_actions: Vec::new(),
                cursor: Point { x: 0, y: 0 },
                pending_preemption: None,
                secrets: HashMap::new(),
                released_count: 0,
                masked_jpeg: None,
                live_stream_jpeg: None,
                monitor_region_jpegs: HashMap::new(),
                captured_monitor_regions: Vec::new(),
                simulate_focus_failure: false,
            }),
        }
    }

    pub fn set_simulate_focus_failure(&self, fail: bool) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.simulate_focus_failure = fail;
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

    pub fn set_all_visible_windows(&self, windows: Vec<VisibleWindowBounds>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.all_visible_windows = windows;
    }

    pub fn set_monitor_name(&self, name: Option<String>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.monitor_name = name;
    }

    pub fn set_active_window(&self, window_id: impl Into<String>, app_name: impl Into<String>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.active_window_id = window_id.into();
        guard.active_app_name = app_name.into();
    }

    pub fn set_active_window_title(&self, title: impl Into<String>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.active_window_title = title.into();
    }

    pub fn set_monitor_region_jpeg(&self, monitor_name: impl Into<String>, jpeg: Vec<u8>) {
        let mut guard = self.state.lock().expect("lock fake state");
        guard.monitor_region_jpegs.insert(monitor_name.into(), jpeg);
    }

    pub fn captured_monitor_regions(&self) -> Vec<(Option<String>, Rect)> {
        self.state
            .lock()
            .expect("lock fake state")
            .captured_monitor_regions
            .clone()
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
            active_window_title: guard.active_window_title.clone(),
            monitor_name: guard.monitor_name.clone(),
            monitor_bounds: guard.monitor_bounds,
            all_visible_windows: if guard.all_visible_windows.is_empty() {
                guard.visible_windows.clone()
            } else {
                guard.all_visible_windows.clone()
            },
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

    async fn capture_monitor_region_jpeg(
        &self,
        monitor_name: Option<&str>,
        region: Rect,
        _max_width: u32,
        _quality: u8,
    ) -> Result<Option<Vec<u8>>, OsError> {
        let mut guard = self.state.lock().expect("lock fake state");
        guard
            .captured_monitor_regions
            .push((monitor_name.map(str::to_owned), region));
        if let Some(mon) = monitor_name
            && let Some(bytes) = guard.monitor_region_jpegs.get(mon)
        {
            return Ok(Some(bytes.clone()));
        }
        Ok(guard.masked_jpeg.clone())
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
        if matches!(
            action.kind,
            symbiosis_protocol::ActionKind::LaunchApp | symbiosis_protocol::ActionKind::FocusWindow
        ) && !guard.simulate_focus_failure
        {
            let requested = action
                .payload
                .as_deref()
                .or_else(|| action.target.as_ref().map(|t| t.app_name.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(req) = requested {
                let req_lower = req.to_ascii_lowercase();
                let matched = guard
                    .all_visible_windows
                    .iter()
                    .chain(guard.visible_windows.iter())
                    .find(|w| {
                        let app_l = w.app_name.to_ascii_lowercase();
                        app_l == req_lower
                            || app_l.contains(&req_lower)
                            || req_lower.contains(&app_l)
                            || app_l
                                .rsplit('.')
                                .next()
                                .is_some_and(|tail| tail == req_lower || tail.contains(&req_lower))
                    })
                    .cloned();
                if let Some(win) = matched {
                    guard.active_app_name = win.app_name;
                    guard.active_window_title = win.title;
                    if win.monitor_name.is_some() {
                        guard.monitor_name = win.monitor_name;
                    }
                    if win.monitor_bounds.is_some() {
                        guard.monitor_bounds = win.monitor_bounds;
                    }
                } else {
                    req.clone_into(&mut guard.active_app_name);
                    guard.active_window_id = format!("win-{}", req_lower.replace(' ', "-"));
                }
            }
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
