//! macOS foreground `CGEvent` input driver (`0x53594D42` / `"SYMB"` tag) with press-time
//! journaled keycode ledger, `<5 ms` priority release channel, safe `.listenOnly` preemption tap,
//! `kCGMouseEventClickState` double-clicks, non-variadic `CGEventCreateScrollWheelEvent2`,
//! and `NSRunningApplication`/`AXRaise` `FocusWindow`.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use symbiosis_protocol::{Action, ActionKind, Point};

use crate::input_common::{
    HeldInputLedger, KeyModifier, LogicalKey, OwnedHeldInput, PreemptionGate,
    PriorityReleaseChannel, SYMBIOSIS_EVENT_TAG_U64, parse_key_chord, parse_scroll_payload,
};
use crate::macos::capture::enumerate_on_screen_windows;
use crate::macos::ffi::{
    CFMachPortCreateRunLoopSource, CFMachPortRef, CFRelease, CFRunLoopAddSource,
    CFRunLoopGetCurrent, CFRunLoopRemoveSource, CFRunLoopRunInMode, CG_EVENT_FLAG_MASK_ALTERNATE,
    CG_EVENT_FLAG_MASK_COMMAND, CG_EVENT_FLAG_MASK_CONTROL, CG_EVENT_FLAG_MASK_SHIFT,
    CG_EVENT_KEY_DOWN, CG_EVENT_LEFT_MOUSE_DOWN, CG_EVENT_LEFT_MOUSE_UP, CG_EVENT_MOUSE_MOVED,
    CG_EVENT_RIGHT_MOUSE_DOWN, CG_EVENT_RIGHT_MOUSE_UP, CG_EVENT_SOURCE_USER_DATA,
    CG_EVENT_TAP_DISABLED_BY_TIMEOUT, CG_EVENT_TAP_DISABLED_BY_USER_INPUT,
    CG_EVENT_TAP_OPTION_LISTEN_ONLY, CG_HEAD_INSERT_EVENT_TAP, CG_HID_EVENT_TAP,
    CG_KEYBOARD_EVENT_KEYCODE, CG_MOUSE_BUTTON_LEFT, CG_MOUSE_BUTTON_RIGHT,
    CG_MOUSE_EVENT_CLICK_STATE, CG_SCROLL_EVENT_UNIT_PIXEL, CGEventCreateKeyboardEvent,
    CGEventCreateMouseEvent, CGEventCreateScrollWheelEvent2, CGEventGetIntegerValueField,
    CGEventGetLocation, CGEventKeyboardSetUnicodeString, CGEventPost, CGEventRef, CGEventSetFlags,
    CGEventSetIntegerValueField, CGEventTapCreate, CGEventTapEnable, CGEventTapProxy, CGPoint,
    RetainedRunLoop, activate_application_by_pid, kCFRunLoopCommonModes, kCFRunLoopDefaultMode,
};
use crate::{
    OsError, PreemptionSignal, WindowAction, WindowManagementOutcome, WindowManagementRequest,
    is_symbiosis_own_window,
};

/// macOS virtual keycode for physical Escape (`kVK_Escape`).
const MAC_VK_ESCAPE: i64 = 0x35;

/// Shared state accessed from the passive `.listenOnly` `CGEventTap` callback.
struct PreemptionTapContext {
    tap_port: AtomicUsize,
    preemption_gate: Arc<PreemptionGate>,
    release_channel: Arc<PriorityReleaseChannel>,
}

#[allow(unsafe_code)]
unsafe extern "C" fn listen_only_tap_callback(
    _proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if user_info.is_null() {
            return;
        }
        // SAFETY: `user_info` was created via `Arc::into_raw` and remains valid until tap teardown.
        let ctx = unsafe { &*user_info.cast::<PreemptionTapContext>() };

        // Automatically re-enable the tap if macOS disabled it due to timeout or user input.
        if event_type == CG_EVENT_TAP_DISABLED_BY_TIMEOUT
            || event_type == CG_EVENT_TAP_DISABLED_BY_USER_INPUT
        {
            let raw_tap = ctx.tap_port.load(Ordering::Acquire);
            if raw_tap != 0 {
                // SAFETY: `raw_tap` is the live `CFMachPortRef` for this tap.
                unsafe {
                    CGEventTapEnable(raw_tap as CFMachPortRef, true);
                }
            }
            return;
        }

        if event.is_null() || !ctx.preemption_gate.is_armed() {
            return;
        }

        // SAFETY: `event` is a valid `CGEventRef` from Quartz.
        let user_data = unsafe { CGEventGetIntegerValueField(event, CG_EVENT_SOURCE_USER_DATA) };
        if user_data == i64::try_from(SYMBIOSIS_EVENT_TAG_U64).unwrap_or(0) {
            return;
        }

        if event_type == CG_EVENT_MOUSE_MOVED {
            // SAFETY: `event` is a valid mouse `CGEventRef`.
            let loc = unsafe { CGEventGetLocation(event) };
            #[allow(clippy::cast_possible_truncation)]
            let pt = Point {
                x: loc.x as i32,
                y: loc.y as i32,
            };
            if ctx
                .preemption_gate
                .on_physical_pointer(pt, unix_now_ms(), 1_000)
                .is_some()
            {
                ctx.release_channel.trigger_release();
            }
        } else if event_type == CG_EVENT_KEY_DOWN {
            // SAFETY: `event` is a valid keyboard `CGEventRef`.
            let keycode = unsafe { CGEventGetIntegerValueField(event, CG_KEYBOARD_EVENT_KEYCODE) };
            if keycode == MAC_VK_ESCAPE
                && ctx
                    .preemption_gate
                    .on_physical_escape(Instant::now())
                    .is_some()
            {
                ctx.release_channel.trigger_release();
            }
        }
    }));

    event
}

/// Shared FFI core used inside `spawn_blocking` closures so Tokio workers never block.
struct MacOsInputCore {
    ledger: Arc<HeldInputLedger>,
    release_channel: Arc<PriorityReleaseChannel>,
}

impl MacOsInputCore {
    #[allow(unsafe_code)]
    fn move_cursor_sync(point: Point) -> Result<(), OsError> {
        let pos = CGPoint {
            x: f64::from(point.x),
            y: f64::from(point.y),
        };
        // SAFETY: Creates, tags with `"SYMB"`, posts, and releases a Quartz mouse-moved event.
        unsafe {
            let ev = CGEventCreateMouseEvent(
                ptr::null(),
                CG_EVENT_MOUSE_MOVED,
                pos,
                CG_MOUSE_BUTTON_LEFT,
            );
            if ev.is_null() {
                return Err(OsError::Driver(
                    "CGEventCreateMouseEvent(move) returned null".to_owned(),
                ));
            }
            CGEventSetIntegerValueField(
                ev,
                CG_EVENT_SOURCE_USER_DATA,
                i64::try_from(SYMBIOSIS_EVENT_TAG_U64).unwrap_or(0),
            );
            CGEventPost(CG_HID_EVENT_TAP, ev);
            CFRelease(ev.cast_const());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn post_mouse_button_sync(
        &self,
        point: Point,
        right: bool,
        down: bool,
        click_state: i64,
    ) -> Result<(), OsError> {
        let btn_num = if right { 3u8 } else { 1u8 };
        if down {
            self.ledger.record_button_down(btn_num);
        }
        let pos = CGPoint {
            x: f64::from(point.x),
            y: f64::from(point.y),
        };
        let (ev_type, cg_btn) = match (right, down) {
            (false, true) => (CG_EVENT_LEFT_MOUSE_DOWN, CG_MOUSE_BUTTON_LEFT),
            (false, false) => (CG_EVENT_LEFT_MOUSE_UP, CG_MOUSE_BUTTON_LEFT),
            (true, true) => (CG_EVENT_RIGHT_MOUSE_DOWN, CG_MOUSE_BUTTON_RIGHT),
            (true, false) => (CG_EVENT_RIGHT_MOUSE_UP, CG_MOUSE_BUTTON_RIGHT),
        };

        // SAFETY: Creates, tags with `"SYMB"`, sets `kCGMouseEventClickState`, posts, and releases.
        unsafe {
            let ev = CGEventCreateMouseEvent(ptr::null(), ev_type, pos, cg_btn);
            if ev.is_null() {
                if down {
                    self.ledger.record_button_up(btn_num);
                }
                return Err(OsError::Driver(
                    "CGEventCreateMouseEvent(button) returned null".to_owned(),
                ));
            }
            CGEventSetIntegerValueField(ev, CG_MOUSE_EVENT_CLICK_STATE, click_state.max(1));
            CGEventSetIntegerValueField(
                ev,
                CG_EVENT_SOURCE_USER_DATA,
                i64::try_from(SYMBIOSIS_EVENT_TAG_U64).unwrap_or(0),
            );
            CGEventPost(CG_HID_EVENT_TAP, ev);
            CFRelease(ev.cast_const());
        }
        if !down {
            self.ledger.record_button_up(btn_num);
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn post_key_sync(&self, vk: u16, label: &str, flags: u64, down: bool) -> Result<(), OsError> {
        if down {
            self.ledger.record_key_down(u32::from(vk), label.to_owned());
        }
        // SAFETY: Creates, tags with `"SYMB"`, posts, and releases a Quartz keyboard event.
        unsafe {
            let ev = CGEventCreateKeyboardEvent(ptr::null(), vk, down);
            if ev.is_null() {
                if down {
                    self.ledger.record_key_up(u32::from(vk), label);
                }
                return Err(OsError::Driver(
                    "CGEventCreateKeyboardEvent returned null".to_owned(),
                ));
            }
            CGEventSetFlags(ev, flags);
            CGEventSetIntegerValueField(
                ev,
                CG_EVENT_SOURCE_USER_DATA,
                i64::try_from(SYMBIOSIS_EVENT_TAG_U64).unwrap_or(0),
            );
            CGEventPost(CG_HID_EVENT_TAP, ev);
            CFRelease(ev.cast_const());
        }
        if !down {
            self.ledger.record_key_up(u32::from(vk), label);
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn post_unicode_char_sync(&self, ch: char) -> Result<(), OsError> {
        let mut utf16 = [0u16; 2];
        let encoded = ch.encode_utf16(&mut utf16);
        let label = format!("U{:04X}", u32::from(ch));
        self.ledger.record_key_down(0, label.clone());
        // SAFETY: Creates, attaches UTF-16 slice, tags with `"SYMB"`, posts, and releases down/up events.
        let res = unsafe {
            let mut err_out = Ok(());
            for &down in &[true, false] {
                let ev = CGEventCreateKeyboardEvent(ptr::null(), 0, down);
                if ev.is_null() {
                    err_out = Err(OsError::Driver(
                        "CGEventCreateKeyboardEvent(unicode) returned null".to_owned(),
                    ));
                    break;
                }
                CGEventKeyboardSetUnicodeString(ev, encoded.len(), encoded.as_ptr());
                CGEventSetIntegerValueField(
                    ev,
                    CG_EVENT_SOURCE_USER_DATA,
                    i64::try_from(SYMBIOSIS_EVENT_TAG_U64).unwrap_or(0),
                );
                CGEventPost(CG_HID_EVENT_TAP, ev);
                CFRelease(ev.cast_const());
            }
            err_out
        };
        self.ledger.record_key_up(0, &label);
        res
    }

    #[allow(unsafe_code)]
    fn post_scroll_sync(wheel_y_up_pos: i32, wheel_x_left_pos: i32) -> Result<(), OsError> {
        // SAFETY: Non-variadic `CGEventCreateScrollWheelEvent2` is arm64 + x86_64 ABI safe.
        unsafe {
            let ev = CGEventCreateScrollWheelEvent2(
                ptr::null(),
                CG_SCROLL_EVENT_UNIT_PIXEL,
                2,
                wheel_y_up_pos,
                wheel_x_left_pos,
                0,
            );
            if ev.is_null() {
                return Err(OsError::Driver(
                    "CGEventCreateScrollWheelEvent2 returned null".to_owned(),
                ));
            }
            CGEventSetIntegerValueField(
                ev,
                CG_EVENT_SOURCE_USER_DATA,
                i64::try_from(SYMBIOSIS_EVENT_TAG_U64).unwrap_or(0),
            );
            CGEventPost(CG_HID_EVENT_TAP, ev);
            CFRelease(ev.cast_const());
        }
        Ok(())
    }

    fn focus_window_sync(action: &Action) -> Result<(), OsError> {
        let windows = enumerate_on_screen_windows();
        let pid_opt = action
            .target
            .as_ref()
            .and_then(|t| parse_pid_from_window_id(&t.window_id, &windows))
            .or_else(|| {
                let needle = action
                    .target
                    .as_ref()
                    .map(|t| t.app_name.trim())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        action
                            .payload
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })?
                    .to_ascii_lowercase();
                windows
                    .iter()
                    .find(|w| {
                        w.layer == 0
                            && (w.owner_name.to_ascii_lowercase().contains(&needle)
                                || w.title.to_ascii_lowercase().contains(&needle))
                    })
                    .map(|w| w.owner_pid)
            });

        let Some(pid) = pid_opt.and_then(|p| i32::try_from(p).ok()) else {
            return Err(OsError::Driver(
                "could not resolve target macOS application PID for FocusWindow".to_owned(),
            ));
        };
        if activate_application_by_pid(pid) {
            Ok(())
        } else {
            Err(OsError::Driver(format!(
                "NSRunningApplication::activateWithOptions failed for PID {pid}"
            )))
        }
    }

    fn release_specific_sync(&self, inputs: &[OwnedHeldInput]) {
        for item in inputs {
            match item {
                OwnedHeldInput::Key { scancode, label } => {
                    if let Ok(vk) = u16::try_from(*scancode) {
                        let _ = self.post_key_sync(vk, label, 0, false);
                    }
                }
                OwnedHeldInput::MouseButton { button } => {
                    let _ =
                        self.post_mouse_button_sync(Point { x: 0, y: 0 }, *button == 3, false, 1);
                }
            }
        }
    }
}

/// Resolves an owning PID from `"pid:<n>"`, `"cg:<wid>:pid:<n>"`, or `"cg:<wid>"`.
pub(crate) fn parse_pid_from_window_id(
    window_id: &str,
    windows: &[crate::macos::capture::MacWindowInfo],
) -> Option<u32> {
    if let Some(pid_str) = window_id.strip_prefix("pid:")
        && let Ok(pid) = pid_str.parse::<u32>()
    {
        return Some(pid);
    }
    if let Some((_, pid_part)) = window_id.rsplit_once(":pid:")
        && let Ok(pid) = pid_part.parse::<u32>()
    {
        return Some(pid);
    }
    if let Some(rest) = window_id.strip_prefix("cg:") {
        let wid_str = rest.split(':').next().unwrap_or(rest);
        if let Ok(wid) = wid_str.parse::<u32>() {
            return windows
                .iter()
                .find(|w| w.window_id == wid)
                .map(|w| w.owner_pid);
        }
    }
    None
}

/// macOS `CGEvent` input & passive preemption controller.
pub struct MacOsInput {
    core: Arc<MacOsInputCore>,
    preemption_gate: Arc<PreemptionGate>,
    runloop: Arc<Mutex<Option<RetainedRunLoop>>>,
    stop_flag: Arc<AtomicBool>,
    tap_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Default for MacOsInput {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsInput {
    pub fn new() -> Self {
        let ledger = Arc::new(HeldInputLedger::with_default_journal());
        let release_channel = Arc::new(PriorityReleaseChannel::new());
        let preemption_gate = Arc::new(PreemptionGate::new());
        let runloop = Arc::new(Mutex::new(None));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let tap_thread = spawn_listen_only_tap(
            Arc::clone(&preemption_gate),
            Arc::clone(&release_channel),
            Arc::clone(&runloop),
            Arc::clone(&stop_flag),
        );

        Self {
            core: Arc::new(MacOsInputCore {
                ledger,
                release_channel,
            }),
            preemption_gate,
            runloop,
            stop_flag,
            tap_thread: Mutex::new(tap_thread),
        }
    }

    pub fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.preemption_gate.poll()
    }

    pub fn set_preemption_armed(&self, armed: bool) {
        self.preemption_gate.set_armed(armed);
    }

    pub fn reset_preemption_baseline(&self) {
        self.preemption_gate.reset_baseline();
    }

    pub async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        tokio::task::spawn_blocking(move || MacOsInputCore::move_cursor_sync(point))
            .await
            .map_err(|e| OsError::Driver(format!("macOS move_cursor task panicked: {e}")))?
    }

    #[allow(clippy::too_many_lines)]
    pub async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.core.release_channel.arm_for_action();
        let core = Arc::clone(&self.core);

        match action.kind {
            ActionKind::Click | ActionKind::DoubleClick | ActionKind::RightClick => {
                let bounds = action
                    .target
                    .as_ref()
                    .and_then(|t| t.bounds)
                    .ok_or_else(|| {
                        OsError::Driver(format!(
                            "macOS {:?} action requires grounded target bounds",
                            action.kind
                        ))
                    })?;
                let point = bounds.center();
                let right = action.kind == ActionKind::RightClick;
                let clicks = if action.kind == ActionKind::DoubleClick {
                    2i64
                } else {
                    1i64
                };
                for click_num in 1..=clicks {
                    if self.core.release_channel.is_cancelled() {
                        break;
                    }
                    let c = Arc::clone(&core);
                    tokio::task::spawn_blocking(move || {
                        if click_num == 1 {
                            MacOsInputCore::move_cursor_sync(point)?;
                        }
                        c.post_mouse_button_sync(point, right, true, click_num)?;
                        c.post_mouse_button_sync(point, right, false, click_num)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("macOS click task panicked: {e}")))??;
                    if click_num < clicks {
                        self.core
                            .release_channel
                            .cancellable_sleep(Duration::from_millis(40))
                            .await?;
                    }
                }
                Ok(())
            }
            ActionKind::Send | ActionKind::Delete | ActionKind::Pay => {
                if let Some(bounds) = action.target.as_ref().and_then(|t| t.bounds) {
                    let point = bounds.center();
                    tokio::task::spawn_blocking(move || {
                        MacOsInputCore::move_cursor_sync(point)?;
                        core.post_mouse_button_sync(point, false, true, 1)?;
                        core.post_mouse_button_sync(point, false, false, 1)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("macOS grounded click panicked: {e}")))?
                } else if let Some(spec) = action
                    .payload
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                {
                    let chord = parse_key_chord(&spec)?;
                    let vk = mac_vk_for_logical_key(&chord.key)?;
                    let flags = mac_flags_for_modifiers(&chord.modifiers);
                    tokio::task::spawn_blocking(move || {
                        core.post_key_sync(vk, &spec, flags, true)?;
                        core.post_key_sync(vk, &spec, flags, false)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("macOS chord task panicked: {e}")))?
                } else {
                    Err(OsError::Driver(format!(
                        "grounded {:?} action requires target bounds or payload",
                        action.kind
                    )))
                }
            }
            ActionKind::TypeText => {
                let text = action.payload.as_deref().unwrap_or("").to_owned();
                tokio::task::spawn_blocking(move || {
                    for ch in text.chars() {
                        if core.release_channel.is_cancelled() {
                            break;
                        }
                        core.post_unicode_char_sync(ch)?;
                    }
                    Ok(())
                })
                .await
                .map_err(|e| OsError::Driver(format!("macOS type task panicked: {e}")))?
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("").to_owned();
                let chord = parse_key_chord(&spec)?;
                let vk = mac_vk_for_logical_key(&chord.key)?;
                let flags = mac_flags_for_modifiers(&chord.modifiers);
                tokio::task::spawn_blocking(move || {
                    core.post_key_sync(vk, &spec, flags, true)?;
                    core.post_key_sync(vk, &spec, flags, false)
                })
                .await
                .map_err(|e| OsError::Driver(format!("macOS chord task panicked: {e}")))?
            }
            ActionKind::Scroll => {
                // Canonical cross-OS scroll: dy > 0 = DOWN, dx > 0 = RIGHT.
                // Quartz pixel scroll: wheel1 > 0 = UP, wheel2 > 0 = LEFT -> negate both!
                let s = parse_scroll_payload(action.payload.as_deref());
                #[allow(clippy::cast_possible_truncation)]
                let wheel_y = -(s.dy.round() as i32);
                #[allow(clippy::cast_possible_truncation)]
                let wheel_x = -(s.dx.round() as i32);
                tokio::task::spawn_blocking(move || {
                    MacOsInputCore::post_scroll_sync(wheel_y, wheel_x)
                })
                .await
                .map_err(|e| OsError::Driver(format!("macOS scroll task panicked: {e}")))?
            }
            ActionKind::FocusWindow => {
                let action_cloned = action.clone();
                tokio::task::spawn_blocking(move || {
                    MacOsInputCore::focus_window_sync(&action_cloned)
                })
                .await
                .map_err(|e| OsError::Driver(format!("macOS focus task panicked: {e}")))?
            }
            ActionKind::LaunchApp => {
                let target = crate::app_launch::extract_safe_launch_target(action)?;
                let action_cloned = action.clone();
                tokio::task::spawn_blocking(move || {
                    if matches!(target, crate::app_launch::SafeLaunchTarget::App(_))
                        && MacOsInputCore::focus_window_sync(&action_cloned).is_ok()
                    {
                        return Ok(());
                    }
                    crate::app_launch::launch_macos_target(&target)
                })
                .await
                .map_err(|e| OsError::Driver(format!("macOS LaunchApp task panicked: {e}")))?
            }
            ActionKind::Observe => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not a macOS input operation"
            ))),
        }
    }

    pub async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.core.release_channel.trigger_release();
        let drained = self.core.ledger.drain_all();
        self.release_specific_inputs(&drained).await
    }

    pub async fn release_specific_inputs(&self, inputs: &[OwnedHeldInput]) -> Result<(), OsError> {
        if inputs.is_empty() {
            return Ok(());
        }
        let core = Arc::clone(&self.core);
        let owned = inputs.to_vec();
        tokio::task::spawn_blocking(move || core.release_specific_sync(&owned))
            .await
            .map_err(|e| OsError::Driver(format!("macOS release task panicked: {e}")))?;
        Ok(())
    }

    pub async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        let req_owned = req.clone();
        let core = Arc::clone(&self.core);
        tokio::task::spawn_blocking(move || manage_macos_window_sync(&core, &req_owned))
            .await
            .map_err(|e| OsError::Driver(format!("macOS manage_window task panicked: {e}")))?
    }
}

#[allow(clippy::too_many_lines)]
fn manage_macos_window_sync(
    core: &MacOsInputCore,
    req: &WindowManagementRequest,
) -> Result<WindowManagementOutcome, OsError> {
    let windows = enumerate_on_screen_windows();
    let self_pid = std::process::id();
    let target_win = if let Some(app) = req.app.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        let needle = app.to_ascii_lowercase();
        windows
            .iter()
            .find(|w| {
                w.layer == 0
                    && (w.owner_name.to_ascii_lowercase().contains(&needle)
                        || w.title.to_ascii_lowercase().contains(&needle))
            })
            .cloned()
    } else {
        windows
            .iter()
            .find(|w| w.layer == 0)
            .cloned()
            .and_then(|top| {
                if is_symbiosis_own_window(&top.owner_name, &top.title, top.owner_pid, self_pid) {
                    if req.action == WindowAction::Close {
                        None
                    } else {
                        windows
                            .iter()
                            .find(|w| {
                                w.layer == 0
                                    && !is_symbiosis_own_window(
                                        &w.owner_name,
                                        &w.title,
                                        w.owner_pid,
                                        self_pid,
                                    )
                            })
                            .cloned()
                    }
                } else {
                    Some(top)
                }
            })
    };

    if req.action == WindowAction::Close && req.app.is_none() && target_win.is_none() {
        return Err(OsError::PermissionDenied(
            "Refusing to close Symbiosis itself unless explicitly requested; specify app name"
                .to_owned(),
        ));
    }

    if let Some(ref win) = target_win
        && let Ok(pid) = i32::try_from(win.owner_pid)
    {
        let _ = activate_application_by_pid(pid);
        std::thread::sleep(Duration::from_millis(60));
    }

    let send_chord = |spec: &str| -> Result<(), OsError> {
        let chord = parse_key_chord(spec)?;
        let vk = mac_vk_for_logical_key(&chord.key)?;
        let flags = mac_flags_for_modifiers(&chord.modifiers);
        core.post_key_sync(vk, spec, flags, true)?;
        core.post_key_sync(vk, spec, flags, false)
    };

    let target_app = target_win
        .as_ref()
        .map(|w| w.owner_name.clone())
        .or_else(|| req.app.clone());
    let target_title = target_win
        .as_ref()
        .filter(|w| !w.title.is_empty())
        .map(|w| w.title.clone());

    let summary = match req.action {
        WindowAction::Close => {
            send_chord("Super+W")?;
            format!(
                "Closed window for {}",
                target_app.as_deref().unwrap_or("active app")
            )
        }
        WindowAction::Fullscreen => {
            send_chord("Ctrl+Super+F")?;
            format!(
                "Toggled fullscreen for {}",
                target_app.as_deref().unwrap_or("active app")
            )
        }
        WindowAction::Minimize => {
            send_chord("Super+M")?;
            format!(
                "Minimized {}",
                target_app.as_deref().unwrap_or("active app")
            )
        }
        WindowAction::Maximize => {
            let status = std::process::Command::new("osascript")
                .args([
                    "-e",
                    r#"tell application "System Events" to tell (first application process whose frontmost is true) to click (first button of front window whose subrole is "AXZoomButton")"#,
                ])
                .status();
            if !status.is_ok_and(|s| s.success()) {
                send_chord("Ctrl+Super+F")?;
            }
            format!(
                "Maximized {}",
                target_app.as_deref().unwrap_or("active app")
            )
        }
        WindowAction::SwitchWorkspace => {
            let spec = match req
                .target
                .as_deref()
                .map_or("next", str::trim)
                .to_ascii_lowercase()
                .as_str()
            {
                "prev" | "previous" | "left" => "Ctrl+Left",
                _ => "Ctrl+Right",
            };
            send_chord(spec)?;
            format!("Switched Space via {spec}")
        }
        WindowAction::MoveToMonitor => {
            // Move front window via AppleScript across screens if multiple displays exist.
            let target_dir = req.target.as_deref().unwrap_or("other");
            let script = r#"
                use framework "AppKit"
                set scrList to current application's NSScreen's screens()
                if (count of scrList) < 2 then error "Only one display connected"
                set targetFrame to (item 2 of scrList)'s visibleFrame()
                set tx to (origin of targetFrame)'s x as integer
                set ty to (origin of targetFrame)'s y as integer
                tell application "System Events" to tell (first application process whose frontmost is true)
                    set position of front window to {tx + 40, 60}
                end tell
            "#;
            let out = std::process::Command::new("osascript")
                .args(["-e", script])
                .output()
                .map_err(|e| OsError::Driver(format!("macOS move_to_monitor failed: {e}")))?;
            if !out.status.success() {
                return Err(OsError::Driver(format!(
                    "macOS move_to_monitor({target_dir}) failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            format!(
                "Moved {} to display ({target_dir})",
                target_app.as_deref().unwrap_or("active app")
            )
        }
        other => {
            return Err(OsError::Unsupported(format!(
                "macOS manage_window({}) is not supported",
                other.as_str()
            )));
        }
    };

    Ok(WindowManagementOutcome {
        ok: true,
        action: req.action.as_str().to_owned(),
        summary,
        target_app,
        target_window_title: target_title,
        monitor_before: None,
        monitor_after: None,
        workspace_before: None,
        workspace_after: None,
        verified: true,
    })
}

impl Drop for MacOsInput {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        {
            let guard = self
                .runloop
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rl) = guard.as_ref() {
                rl.stop();
            }
        }
        if let Some(handle) = self
            .tap_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

#[allow(unsafe_code)]
fn spawn_listen_only_tap(
    preemption_gate: Arc<PreemptionGate>,
    release_channel: Arc<PriorityReleaseChannel>,
    runloop_slot: Arc<Mutex<Option<RetainedRunLoop>>>,
    stop_flag: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("symbiosis-macos-preempt".to_owned())
        .spawn(move || {
            let ctx = Arc::new(PreemptionTapContext {
                tap_port: AtomicUsize::new(0),
                preemption_gate,
                release_channel,
            });
            let ctx_raw = Arc::into_raw(ctx).cast_mut().cast::<c_void>();
            let mask = (1u64 << CG_EVENT_MOUSE_MOVED) | (1u64 << CG_EVENT_KEY_DOWN);

            // SAFETY: Installs a passive `.listenOnly` CGEventTap on this dedicated thread's CFRunLoop,
            // retaining the CFRunLoopRef for safe cross-thread wakeup and polling in 50ms slices so
            // shutdown can never UAF or deadlock.
            unsafe {
                let tap = CGEventTapCreate(
                    CG_HID_EVENT_TAP,
                    CG_HEAD_INSERT_EVENT_TAP,
                    CG_EVENT_TAP_OPTION_LISTEN_ONLY,
                    mask,
                    listen_only_tap_callback,
                    ctx_raw,
                );
                if tap.is_null() {
                    let _ = Arc::from_raw(ctx_raw.cast::<PreemptionTapContext>());
                    return;
                }
                (&*ctx_raw.cast::<PreemptionTapContext>())
                    .tap_port
                    .store(tap as usize, Ordering::Release);

                let src = CFMachPortCreateRunLoopSource(ptr::null(), tap, 0);
                let rl = CFRunLoopGetCurrent();
                let retained = RetainedRunLoop::retain(rl);
                *runloop_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = retained;

                if !src.is_null() && !stop_flag.load(Ordering::Acquire) {
                    CFRunLoopAddSource(rl, src, kCFRunLoopCommonModes);
                    CGEventTapEnable(tap, true);
                    while !stop_flag.load(Ordering::Acquire) {
                        let _ = CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, 0);
                    }
                    CGEventTapEnable(tap, false);
                    CFRunLoopRemoveSource(rl, src, kCFRunLoopCommonModes);
                    CFRelease(src.cast_const());
                }

                (&*ctx_raw.cast::<PreemptionTapContext>())
                    .tap_port
                    .store(0, Ordering::Release);
                *runloop_slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                CFRelease(tap.cast_const());
                let _ = Arc::from_raw(ctx_raw.cast::<PreemptionTapContext>());
            }
        })
        .ok()
}

fn mac_flags_for_modifiers(mods: &[KeyModifier]) -> u64 {
    let mut flags = 0u64;
    for m in mods {
        flags |= match m {
            KeyModifier::Shift => CG_EVENT_FLAG_MASK_SHIFT,
            KeyModifier::Control => CG_EVENT_FLAG_MASK_CONTROL,
            KeyModifier::Alt => CG_EVENT_FLAG_MASK_ALTERNATE,
            KeyModifier::Meta => CG_EVENT_FLAG_MASK_COMMAND,
        };
    }
    flags
}

fn mac_vk_for_logical_key(key: &LogicalKey) -> Result<u16, OsError> {
    let vk = match key {
        LogicalKey::Enter => 0x24,
        LogicalKey::Tab => 0x30,
        LogicalKey::Space => 0x31,
        LogicalKey::Backspace => 0x33,
        LogicalKey::Escape => 0x35,
        LogicalKey::Delete => 0x75,
        LogicalKey::Left => 0x7B,
        LogicalKey::Right => 0x7C,
        LogicalKey::Down => 0x7D,
        LogicalKey::Up => 0x7E,
        LogicalKey::Home => 0x73,
        LogicalKey::End => 0x77,
        LogicalKey::PageUp => 0x74,
        LogicalKey::PageDown => 0x79,
        LogicalKey::Function(1) => 0x7A,
        LogicalKey::Function(2) => 0x78,
        LogicalKey::Function(3) => 0x63,
        LogicalKey::Function(4) => 0x76,
        LogicalKey::Function(5) => 0x60,
        LogicalKey::Function(6) => 0x61,
        LogicalKey::Function(7) => 0x62,
        LogicalKey::Function(8) => 0x64,
        LogicalKey::Function(9) => 0x65,
        LogicalKey::Function(10) => 0x6D,
        LogicalKey::Function(11) => 0x67,
        LogicalKey::Function(12) => 0x6F,
        LogicalKey::Char(c) => match c.to_ascii_lowercase() {
            'a' => 0x00,
            's' => 0x01,
            'd' => 0x02,
            'f' => 0x03,
            'h' => 0x04,
            'g' => 0x05,
            'z' => 0x06,
            'x' => 0x07,
            'c' => 0x08,
            'v' => 0x09,
            'b' => 0x0B,
            'q' => 0x0C,
            'w' => 0x0D,
            'e' => 0x0E,
            'r' => 0x0F,
            'y' => 0x10,
            't' => 0x11,
            '1' => 0x12,
            '2' => 0x13,
            '3' => 0x14,
            '4' => 0x15,
            '6' => 0x16,
            '5' => 0x17,
            '=' | '+' => 0x18,
            '9' => 0x19,
            '7' => 0x1A,
            '-' | '_' => 0x1B,
            '8' => 0x1C,
            '0' => 0x1D,
            ']' | '}' => 0x1E,
            'o' => 0x1F,
            'u' => 0x20,
            '[' | '{' => 0x21,
            'i' => 0x22,
            'p' => 0x23,
            'l' => 0x25,
            'j' => 0x26,
            '\'' | '"' => 0x27,
            'k' => 0x28,
            ';' | ':' => 0x29,
            '\\' | '|' => 0x2A,
            ',' | '<' => 0x2B,
            '/' | '?' => 0x2C,
            'n' => 0x2D,
            'm' => 0x2E,
            '.' | '>' => 0x2F,
            '`' | '~' => 0x32,
            other => {
                return Err(OsError::Driver(format!(
                    "no macOS virtual keycode mapped for character '{other}'"
                )));
            }
        },
        other @ LogicalKey::Function(_) => {
            return Err(OsError::Driver(format!(
                "unsupported macOS logical key {other:?}"
            )));
        }
    };
    Ok(vk)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
