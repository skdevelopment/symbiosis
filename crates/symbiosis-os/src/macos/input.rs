//! macOS foreground `CGEvent` input driver (`0x53594D42` / `"SYMB"` tag) with press-time
//! keycode ledger, `<5 ms` priority release channel, and passive `.listenOnly` preemption tap.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use symbiosis_protocol::{Action, ActionKind, Point, Rect};

use crate::input_common::{
    DoubleEscapeDetector, HeldInputLedger, KeyModifier, LogicalKey, OwnedHeldInput,
    PriorityReleaseChannel, SYMBIOSIS_EVENT_TAG_U64, parse_key_chord,
};
use crate::macos::ffi::{
    CFMachPortCreateRunLoopSource, CFRelease, CFRunLoopAddSource, CFRunLoopGetCurrent,
    CFRunLoopRef, CFRunLoopRun, CFRunLoopStop, CG_EVENT_FLAG_MASK_ALTERNATE,
    CG_EVENT_FLAG_MASK_COMMAND, CG_EVENT_FLAG_MASK_CONTROL, CG_EVENT_FLAG_MASK_SHIFT,
    CG_EVENT_KEY_DOWN, CG_EVENT_KEY_UP, CG_EVENT_LEFT_MOUSE_DOWN, CG_EVENT_LEFT_MOUSE_UP,
    CG_EVENT_MOUSE_MOVED, CG_EVENT_RIGHT_MOUSE_DOWN, CG_EVENT_RIGHT_MOUSE_UP,
    CG_EVENT_SOURCE_USER_DATA, CG_EVENT_TAP_OPTION_LISTEN_ONLY, CG_HEAD_INSERT_EVENT_TAP,
    CG_HID_EVENT_TAP, CG_KEYBOARD_EVENT_KEYCODE, CG_MOUSE_BUTTON_LEFT, CG_MOUSE_BUTTON_RIGHT,
    CG_SCROLL_EVENT_UNIT_PIXEL, CGEventCreateKeyboardEvent, CGEventCreateMouseEvent,
    CGEventCreateScrollWheelEvent, CGEventGetIntegerValueField, CGEventGetLocation,
    CGEventKeyboardSetUnicodeString, CGEventPost, CGEventRef, CGEventSetFlags,
    CGEventSetIntegerValueField, CGEventTapCreate, CGEventTapEnable, CGEventTapProxy, CGPoint,
    kCFRunLoopCommonModes,
};
use crate::{MotionRing, OsError, PreemptionSignal};

/// macOS virtual keycode for physical Escape (`kVK_Escape`).
const MAC_VK_ESCAPE: i64 = 0x35;

/// Shared state accessed from the passive `.listenOnly` `CGEventTap` callback.
struct PreemptionTapContext {
    motion_ring: Mutex<MotionRing>,
    double_escape: Mutex<DoubleEscapeDetector>,
    pending: Arc<Mutex<Option<PreemptionSignal>>>,
    release_channel: Arc<PriorityReleaseChannel>,
}

#[allow(unsafe_code)]
unsafe extern "C" fn listen_only_tap_callback(
    _proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef {
    if event.is_null() || user_info.is_null() {
        return event;
    }

    // SAFETY: `event` is a valid `CGEventRef` from Quartz; `user_info` points to `PreemptionTapContext`
    // kept alive for the lifetime of the runloop.
    let user_data = unsafe { CGEventGetIntegerValueField(event, CG_EVENT_SOURCE_USER_DATA) };
    if user_data == i64::try_from(SYMBIOSIS_EVENT_TAG_U64).unwrap_or(0) {
        // Ignore Symbiosis-injected synthetic events.
        return event;
    }

    // SAFETY: `user_info` was created via `Arc::into_raw` and remains valid until tap teardown.
    let ctx = unsafe { &*user_info.cast::<PreemptionTapContext>() };

    if event_type == CG_EVENT_MOUSE_MOVED {
        // SAFETY: `event` is a valid mouse `CGEventRef`.
        let loc = unsafe { CGEventGetLocation(event) };
        #[allow(clippy::cast_possible_truncation)]
        let pt = Point {
            x: loc.x as i32,
            y: loc.y as i32,
        };
        let mut ring = ctx
            .motion_ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(displacement_px) = ring.record_physical(pt, unix_now_ms()) {
            *ctx.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(PreemptionSignal::PhysicalMouseTakeover {
                    displacement_px,
                    latency_us: 1_000,
                });
            ctx.release_channel.trigger_release();
        }
    } else if event_type == CG_EVENT_KEY_DOWN {
        // SAFETY: `event` is a valid keyboard `CGEventRef`.
        let keycode = unsafe { CGEventGetIntegerValueField(event, CG_KEYBOARD_EVENT_KEYCODE) };
        if keycode == MAC_VK_ESCAPE {
            let mut det = ctx
                .double_escape
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(sig) = det.record_escape_at(Instant::now()) {
                *ctx.pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sig);
                ctx.release_channel.trigger_release();
            }
        }
    }

    event
}

/// macOS `CGEvent` input & passive preemption controller.
pub struct MacOsInput {
    ledger: Arc<HeldInputLedger>,
    release_channel: Arc<PriorityReleaseChannel>,
    pending_preemption: Arc<Mutex<Option<PreemptionSignal>>>,
    runloop_ptr: Arc<Mutex<usize>>,
    stop_flag: Arc<AtomicBool>,
}

impl Default for MacOsInput {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsInput {
    pub fn new() -> Self {
        let ledger = Arc::new(HeldInputLedger::in_memory());
        let release_channel = Arc::new(PriorityReleaseChannel::new());
        let pending_preemption = Arc::new(Mutex::new(None));
        let runloop_ptr = Arc::new(Mutex::new(0usize));
        let stop_flag = Arc::new(AtomicBool::new(false));

        spawn_listen_only_tap(
            Arc::clone(&pending_preemption),
            Arc::clone(&release_channel),
            Arc::clone(&runloop_ptr),
            Arc::clone(&stop_flag),
        );

        Self {
            ledger,
            release_channel,
            pending_preemption,
            runloop_ptr,
            stop_flag,
        }
    }

    pub fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.pending_preemption
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[allow(unsafe_code)]
    pub fn move_cursor(&self, point: Point) -> Result<(), OsError> {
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
    fn post_mouse_button(&self, point: Point, right: bool, down: bool) -> Result<(), OsError> {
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

        // SAFETY: Creates, tags with `"SYMB"`, posts, and releases a Quartz mouse button event.
        unsafe {
            let ev = CGEventCreateMouseEvent(ptr::null(), ev_type, pos, cg_btn);
            if ev.is_null() {
                return Err(OsError::Driver(
                    "CGEventCreateMouseEvent(button) returned null".to_owned(),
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
        if !down {
            self.ledger.record_button_up(btn_num);
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn post_key(&self, vk: u16, label: &str, flags: u64, down: bool) -> Result<(), OsError> {
        if down {
            self.ledger.record_key_down(u32::from(vk), label.to_owned());
        }
        // SAFETY: Creates, tags with `"SYMB"`, posts, and releases a Quartz keyboard event.
        unsafe {
            let ev = CGEventCreateKeyboardEvent(ptr::null(), vk, down);
            if ev.is_null() {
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
    fn post_unicode_char(&self, ch: char) -> Result<(), OsError> {
        let mut utf16 = [0u16; 2];
        let encoded = ch.encode_utf16(&mut utf16);
        // SAFETY: Creates, attaches UTF-16 slice, tags with `"SYMB"`, posts, and releases down/up events.
        unsafe {
            for &down in &[true, false] {
                let ev = CGEventCreateKeyboardEvent(ptr::null(), 0, down);
                if ev.is_null() {
                    return Err(OsError::Driver(
                        "CGEventCreateKeyboardEvent(unicode) returned null".to_owned(),
                    ));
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
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn post_scroll(&self, delta_px: i32) -> Result<(), OsError> {
        // SAFETY: Creates, tags with `"SYMB"`, posts, and releases a scroll wheel CGEvent.
        unsafe {
            let ev =
                CGEventCreateScrollWheelEvent(ptr::null(), CG_SCROLL_EVENT_UNIT_PIXEL, 1, delta_px);
            if ev.is_null() {
                return Err(OsError::Driver(
                    "CGEventCreateScrollWheelEvent returned null".to_owned(),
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

    pub async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.release_channel.arm_for_action();
        match action.kind {
            ActionKind::Click | ActionKind::DoubleClick | ActionKind::RightClick => {
                let point = action
                    .target
                    .as_ref()
                    .and_then(|t| t.bounds)
                    .map_or(Point { x: 0, y: 0 }, Rect::center);
                self.move_cursor(point)?;
                let right = action.kind == ActionKind::RightClick;
                let clicks = if action.kind == ActionKind::DoubleClick {
                    2
                } else {
                    1
                };
                for i in 0..clicks {
                    if self.release_channel.is_cancelled() {
                        break;
                    }
                    self.post_mouse_button(point, right, true)?;
                    self.post_mouse_button(point, right, false)?;
                    if i + 1 < clicks {
                        self.release_channel
                            .cancellable_sleep(Duration::from_millis(40))
                            .await?;
                    }
                }
                Ok(())
            }
            ActionKind::TypeText => {
                let text = action.payload.as_deref().unwrap_or("");
                for ch in text.chars() {
                    if self.release_channel.is_cancelled() {
                        break;
                    }
                    self.post_unicode_char(ch)?;
                }
                Ok(())
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("");
                let chord = parse_key_chord(spec)?;
                let mut flags = 0u64;
                for m in &chord.modifiers {
                    flags |= match m {
                        KeyModifier::Shift => CG_EVENT_FLAG_MASK_SHIFT,
                        KeyModifier::Control => CG_EVENT_FLAG_MASK_CONTROL,
                        KeyModifier::Alt => CG_EVENT_FLAG_MASK_ALTERNATE,
                        KeyModifier::Meta => CG_EVENT_FLAG_MASK_COMMAND,
                    };
                }
                let vk = mac_vk_for_logical_key(&chord.key)?;
                self.post_key(vk, spec, flags, true)?;
                self.post_key(vk, spec, flags, false)?;
                Ok(())
            }
            ActionKind::Scroll => {
                let delta = action
                    .payload
                    .as_deref()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(-120);
                self.post_scroll(delta)
            }
            ActionKind::Observe | ActionKind::FocusWindow => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not a macOS input operation"
            ))),
        }
    }

    pub fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.release_channel.trigger_release();
        let drained = self.ledger.drain_all();
        for item in drained {
            match item {
                OwnedHeldInput::Key { scancode, label } => {
                    if let Ok(vk) = u16::try_from(scancode) {
                        let _ = self.post_key(vk, &label, 0, false);
                    }
                }
                OwnedHeldInput::MouseButton { button } => {
                    let _ = self.post_mouse_button(Point { x: 0, y: 0 }, button == 3, false);
                }
            }
        }
        Ok(())
    }
}

impl Drop for MacOsInput {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let raw_rl = *self
            .runloop_ptr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if raw_rl != 0 {
            // SAFETY: `raw_rl` was stored by the background CFRunLoop thread and is still valid.
            unsafe {
                CFRunLoopStop(raw_rl as CFRunLoopRef);
            }
        }
    }
}

#[allow(unsafe_code)]
fn spawn_listen_only_tap(
    pending: Arc<Mutex<Option<PreemptionSignal>>>,
    release_channel: Arc<PriorityReleaseChannel>,
    runloop_ptr: Arc<Mutex<usize>>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = std::thread::Builder::new()
        .name("symbiosis-macos-preempt".to_owned())
        .spawn(move || {
            let ctx = Arc::new(PreemptionTapContext {
                motion_ring: Mutex::new(MotionRing::new(16, 200, 48)),
                double_escape: Mutex::new(DoubleEscapeDetector::default()),
                pending,
                release_channel,
            });
            let ctx_raw = Arc::into_raw(ctx).cast_mut().cast::<c_void>();
            let mask = (1u64 << CG_EVENT_MOUSE_MOVED) | (1u64 << CG_EVENT_KEY_DOWN);

            // SAFETY: Installs a passive `.listenOnly` CGEventTap on this dedicated thread's CFRunLoop.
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
                let src = CFMachPortCreateRunLoopSource(ptr::null(), tap, 0);
                let rl = CFRunLoopGetCurrent();
                *runloop_ptr
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = rl as usize;
                if !src.is_null() && !stop_flag.load(Ordering::SeqCst) {
                    CFRunLoopAddSource(rl, src, kCFRunLoopCommonModes);
                    CGEventTapEnable(tap, true);
                    CFRunLoopRun();
                    CFRelease(src.cast_const());
                }
                *runloop_ptr
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = 0;
                CFRelease(tap.cast_const());
                let _ = Arc::from_raw(ctx_raw.cast::<PreemptionTapContext>());
            }
        });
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
            '=' => 0x18,
            '9' => 0x19,
            '7' => 0x1A,
            '-' => 0x1B,
            '8' => 0x1C,
            '0' => 0x1D,
            ']' => 0x1E,
            'o' => 0x1F,
            'u' => 0x20,
            '[' => 0x21,
            'i' => 0x22,
            'p' => 0x23,
            'l' => 0x25,
            'j' => 0x26,
            '\'' => 0x27,
            'k' => 0x28,
            ';' => 0x29,
            '\\' => 0x2A,
            ',' => 0x2B,
            '/' => 0x2C,
            'n' => 0x2D,
            'm' => 0x2E,
            '.' => 0x2F,
            '`' => 0x32,
            other => {
                return Err(OsError::Driver(format!(
                    "no macOS virtual keycode mapped for character '{other}'"
                )));
            }
        },
        other => {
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
