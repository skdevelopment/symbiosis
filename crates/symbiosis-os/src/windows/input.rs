//! Windows 10/11 foreground `SendInput` driver (`dwExtraInfo = 0x53594D42` / `"SYMB"`):
//! - Virtual-desktop normalized mouse coordinates (`MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`).
//! - Arbitrary Unicode typing via `KEYEVENTF_UNICODE` (UTF-16 including surrogate pairs).
//! - UIPI process token integrity pre-check before injecting into foreground windows.
//! - Press-time [`HeldInputLedger`] + `<5 ms` [`PriorityReleaseChannel`].
//! - Physical-only `WH_KEYBOARD_LL` / `WH_MOUSE_LL` (`*_INJECTED == 0`) preemption hooks.

#![allow(unsafe_code)]

use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use symbiosis_protocol::{Action, ActionKind, Point, Rect};
use windows::Win32::Foundation::{CloseHandle, HANDLE, LPARAM, LRESULT, WPARAM};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, MOUSE_EVENT_FLAGS, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, SendInput, VIRTUAL_KEY, VK_BACK,
    VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU,
    VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetForegroundWindow, GetMessageW, GetSystemMetrics, GetWindowThreadProcessId,
    KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT, PostThreadMessageW, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SetWindowsHookExW,
    UnhookWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_KEYDOWN, WM_MOUSEMOVE, WM_QUIT,
};

use crate::input_common::{
    DoubleEscapeDetector, HeldInputLedger, KeyModifier, LogicalKey, OwnedHeldInput,
    PriorityReleaseChannel, SYMBIOSIS_EVENT_TAG_USIZE, parse_key_chord,
};
use crate::{MotionRing, OsError, PreemptionSignal};

const WIN_LLKHF_INJECTED: u32 = 0x0000_0010;
const WIN_LLMHF_INJECTED: u32 = 0x0000_0001;

struct HookSharedState {
    motion_ring: Mutex<MotionRing>,
    double_escape: Mutex<DoubleEscapeDetector>,
    pending: Mutex<Option<PreemptionSignal>>,
    release_channel: Arc<PriorityReleaseChannel>,
}

static HOOK_STATE: OnceLock<HookSharedState> = OnceLock::new();

unsafe extern "system" fn low_level_mouse_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code >= 0 && wparam.0 == usize::try_from(WM_MOUSEMOVE).unwrap_or(0) && lparam.0 != 0 {
        // SAFETY: `lparam` points to a valid `MSLLHOOKSTRUCT` while inside `WH_MOUSE_LL`.
        let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
        let is_physical =
            (ms.flags & WIN_LLMHF_INJECTED) == 0 && ms.dwExtraInfo != SYMBIOSIS_EVENT_TAG_USIZE;
        if is_physical && let Some(state) = HOOK_STATE.get() {
            let pt = Point {
                x: ms.pt.x,
                y: ms.pt.y,
            };
            let mut ring = state
                .motion_ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(displacement_px) = ring.record_physical(pt, unix_now_ms()) {
                *state
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(PreemptionSignal::PhysicalMouseTakeover {
                        displacement_px,
                        latency_us: 1_000,
                    });
                state.release_channel.trigger_release();
            }
        }
    }
    // SAFETY: Chains to next hook in Win32 hook chain.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn low_level_keyboard_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if code >= 0 && wparam.0 == usize::try_from(WM_KEYDOWN).unwrap_or(0) && lparam.0 != 0 {
        // SAFETY: `lparam` points to a valid `KBDLLHOOKSTRUCT` while inside `WH_KEYBOARD_LL`.
        let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        let is_physical =
            (kb.flags.0 & WIN_LLKHF_INJECTED) == 0 && kb.dwExtraInfo != SYMBIOSIS_EVENT_TAG_USIZE;
        if is_physical
            && kb.vkCode == u32::from(VK_ESCAPE.0)
            && let Some(state) = HOOK_STATE.get()
        {
            let mut det = state
                .double_escape
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(sig) = det.record_escape_at(Instant::now()) {
                *state
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sig);
                state.release_channel.trigger_release();
            }
        }
    }
    // SAFETY: Chains to next hook in Win32 hook chain.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// Queries a process token's Windows mandatory integrity level RID (e.g. `0x2000` Medium, `0x3000` High).
fn process_integrity_rid(process_handle: HANDLE) -> Option<u32> {
    // SAFETY: Queries `TokenIntegrityLevel` into a properly sized buffer and closes token handle.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(process_handle, TOKEN_QUERY, &raw mut token).is_err() {
            return None;
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &raw mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
        let ok = GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &raw mut needed,
        )
        .is_ok();
        let _ = CloseHandle(token);
        if !ok {
            return None;
        }
        let label = &*(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>());
        let sid = label.Label.Sid;
        let count_ptr = GetSidSubAuthorityCount(sid);
        if count_ptr.is_null() || *count_ptr == 0 {
            return None;
        }
        let last_idx = u32::from(*count_ptr) - 1;
        let rid_ptr = GetSidSubAuthority(sid, last_idx);
        (!rid_ptr.is_null()).then(|| *rid_ptr)
    }
}

/// Queries the current process token's Windows mandatory integrity level RID
/// (e.g. `0x1000` Low, `0x2000` Medium, `0x3000` High/Elevated, `0x4000` System).
pub fn current_process_integrity_rid() -> Option<u32> {
    // SAFETY: `GetCurrentProcess` returns a valid pseudo-handle requiring no closing.
    unsafe { process_integrity_rid(GetCurrentProcess()) }
}

/// Verifies UIPI allows this process to inject `SendInput` into the current foreground window.
pub fn check_uipi_foreground_integrity() -> Result<(), OsError> {
    // SAFETY: Compares current process token integrity RID against foreground window process token.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return Ok(());
        }
        let mut fg_pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut fg_pid));
        if fg_pid == 0 || fg_pid == std::process::id() {
            return Ok(());
        }
        let Some(self_rid) = process_integrity_rid(GetCurrentProcess()) else {
            return Ok(());
        };
        let Ok(target_proc) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, fg_pid) else {
            return Err(OsError::PermissionDenied(format!(
                "UIPI integrity pre-check: cannot open foreground PID {fg_pid} (likely elevated above current integrity {self_rid:#x})"
            )));
        };
        let target_rid = process_integrity_rid(target_proc);
        let _ = CloseHandle(target_proc);
        if let Some(t_rid) = target_rid
            && t_rid > self_rid
        {
            return Err(OsError::PermissionDenied(format!(
                "UIPI blocked: foreground process PID {fg_pid} runs at higher integrity ({t_rid:#x}) than Symbiosis ({self_rid:#x})"
            )));
        }
    }
    Ok(())
}

/// Windows 10/11 `SendInput` & low-level physical preemption controller.
pub struct WindowsInput {
    ledger: Arc<HeldInputLedger>,
    release_channel: Arc<PriorityReleaseChannel>,
    hook_thread_id: Arc<AtomicU32>,
    stop_flag: Arc<AtomicBool>,
}

impl Default for WindowsInput {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsInput {
    pub fn new() -> Self {
        let release_channel = Arc::new(PriorityReleaseChannel::new());
        let _ = HOOK_STATE.set(HookSharedState {
            motion_ring: Mutex::new(MotionRing::new(16, 200, 48)),
            double_escape: Mutex::new(DoubleEscapeDetector::default()),
            pending: Mutex::new(None),
            release_channel: Arc::clone(&release_channel),
        });
        let hook_thread_id = Arc::new(AtomicU32::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        spawn_ll_hook_thread(Arc::clone(&hook_thread_id), Arc::clone(&stop_flag));

        Self {
            ledger: Arc::new(HeldInputLedger::in_memory()),
            release_channel,
            hook_thread_id,
            stop_flag,
        }
    }

    pub fn poll_preemption(&self) -> Option<PreemptionSignal> {
        HOOK_STATE.get().and_then(|s| {
            s.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        })
    }

    pub fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        check_uipi_foreground_integrity()?;
        let (dx, dy) = normalize_virtual_desktop_point(point);
        send_mouse_input(
            dx,
            dy,
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        )
    }

    fn send_mouse_button(&self, right: bool, down: bool) -> Result<(), OsError> {
        let btn_num = if right { 3u8 } else { 1u8 };
        if down {
            self.ledger.record_button_down(btn_num);
        }
        let flags = match (right, down) {
            (false, true) => MOUSEEVENTF_LEFTDOWN,
            (false, false) => MOUSEEVENTF_LEFTUP,
            (true, true) => MOUSEEVENTF_RIGHTDOWN,
            (true, false) => MOUSEEVENTF_RIGHTUP,
        };
        send_mouse_input(0, 0, 0, flags)?;
        if !down {
            self.ledger.record_button_up(btn_num);
        }
        Ok(())
    }

    fn send_vk(&self, vk: VIRTUAL_KEY, label: &str, down: bool) -> Result<(), OsError> {
        if down {
            self.ledger
                .record_key_down(u32::from(vk.0), label.to_owned());
        }
        let flags = if down {
            KEYBD_EVENT_FLAGS(0)
        } else {
            KEYEVENTF_KEYUP
        };
        send_keyboard_input(vk, 0, flags)?;
        if !down {
            self.ledger.record_key_up(u32::from(vk.0), label);
        }
        Ok(())
    }

    pub async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.release_channel.arm_for_action();
        check_uipi_foreground_integrity()?;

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
                    self.send_mouse_button(right, true)?;
                    self.send_mouse_button(right, false)?;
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
                for unit in text.encode_utf16() {
                    if self.release_channel.is_cancelled() {
                        break;
                    }
                    send_keyboard_input(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE)?;
                    send_keyboard_input(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP)?;
                }
                Ok(())
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("");
                let chord = parse_key_chord(spec)?;
                let mut held = Vec::new();
                for m in &chord.modifiers {
                    let (vk, lbl) = match m {
                        KeyModifier::Control => (VK_CONTROL, "VK_CONTROL"),
                        KeyModifier::Shift => (VK_SHIFT, "VK_SHIFT"),
                        KeyModifier::Alt => (VK_MENU, "VK_MENU"),
                        KeyModifier::Meta => (VK_LWIN, "VK_LWIN"),
                    };
                    self.send_vk(vk, lbl, true)?;
                    held.push((vk, lbl));
                }
                let primary = win_vk_for_logical_key(&chord.key)?;
                self.send_vk(primary, spec, true)?;
                self.send_vk(primary, spec, false)?;
                for (vk, lbl) in held.into_iter().rev() {
                    self.send_vk(vk, lbl, false)?;
                }
                Ok(())
            }
            ActionKind::Scroll => {
                let delta = action
                    .payload
                    .as_deref()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(-120);
                #[allow(clippy::cast_sign_loss)]
                send_mouse_input(0, 0, delta as u32, MOUSEEVENTF_WHEEL)
            }
            ActionKind::Observe | ActionKind::FocusWindow => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not a Windows input operation"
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
                        let _ = self.send_vk(VIRTUAL_KEY(vk), &label, false);
                    }
                }
                OwnedHeldInput::MouseButton { button } => {
                    let _ = self.send_mouse_button(button == 3, false);
                }
            }
        }
        Ok(())
    }
}

impl Drop for WindowsInput {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let tid = self.hook_thread_id.load(Ordering::SeqCst);
        if tid != 0 {
            // SAFETY: Posts `WM_QUIT` to cleanly exit the background low-level hook message loop.
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
    }
}

fn spawn_ll_hook_thread(thread_id_slot: Arc<AtomicU32>, stop_flag: Arc<AtomicBool>) {
    let _ = std::thread::Builder::new()
        .name("symbiosis-win-llhook".to_owned())
        .spawn(move || {
            // SAFETY: Installs physical-only low-level hooks and pumps thread messages until `WM_QUIT`.
            unsafe {
                thread_id_slot.store(GetCurrentThreadId(), Ordering::SeqCst);
                let Ok(mouse_hook) =
                    SetWindowsHookExW(WH_MOUSE_LL, Some(low_level_mouse_proc), None, 0)
                else {
                    return;
                };
                let kbd_hook =
                    SetWindowsHookExW(WH_KEYBOARD_LL, Some(low_level_keyboard_proc), None, 0).ok();

                let mut msg = MSG::default();
                while !stop_flag.load(Ordering::Relaxed)
                    && GetMessageW(&raw mut msg, None, 0, 0).as_bool()
                {}

                let _ = UnhookWindowsHookEx(mouse_hook);
                if let Some(kh) = kbd_hook {
                    let _ = UnhookWindowsHookEx(kh);
                }
                thread_id_slot.store(0, Ordering::SeqCst);
            }
        });
}

fn normalize_virtual_desktop_point(point: Point) -> (i32, i32) {
    // SAFETY: Reads virtual desktop bounds for multi-monitor `MOUSEEVENTF_VIRTUALDESK` normalization.
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
        let rel_x = i64::from(point.x.saturating_sub(vx)).clamp(0, i64::from(vw));
        let rel_y = i64::from(point.y.saturating_sub(vy)).clamp(0, i64::from(vh));
        let nx = i32::try_from((rel_x * 65_535) / i64::from(vw)).unwrap_or(0);
        let ny = i32::try_from((rel_y * 65_535) / i64::from(vh)).unwrap_or(0);
        (nx, ny)
    }
}

fn send_mouse_input(
    dx: i32,
    dy: i32,
    mouse_data: u32,
    flags: MOUSE_EVENT_FLAGS,
) -> Result<(), OsError> {
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: SYMBIOSIS_EVENT_TAG_USIZE,
            },
        },
    };
    let cb = i32::try_from(size_of::<INPUT>()).unwrap_or(40);
    // SAFETY: Single valid `INPUT` struct passed to `SendInput`.
    let sent = unsafe { SendInput(&[input], cb) };
    if sent == 0 {
        return Err(OsError::Driver(
            "Win32 SendInput(mouse) injected 0 events".to_owned(),
        ));
    }
    Ok(())
}

fn send_keyboard_input(
    vk: VIRTUAL_KEY,
    scan: u16,
    flags: KEYBD_EVENT_FLAGS,
) -> Result<(), OsError> {
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: SYMBIOSIS_EVENT_TAG_USIZE,
            },
        },
    };
    let cb = i32::try_from(size_of::<INPUT>()).unwrap_or(40);
    // SAFETY: Single valid `INPUT` struct passed to `SendInput`.
    let sent = unsafe { SendInput(&[input], cb) };
    if sent == 0 {
        return Err(OsError::Driver(
            "Win32 SendInput(keyboard) injected 0 events".to_owned(),
        ));
    }
    Ok(())
}

fn win_vk_for_logical_key(key: &LogicalKey) -> Result<VIRTUAL_KEY, OsError> {
    let vk = match key {
        LogicalKey::Enter => VK_RETURN,
        LogicalKey::Tab => VK_TAB,
        LogicalKey::Escape => VK_ESCAPE,
        LogicalKey::Backspace => VK_BACK,
        LogicalKey::Delete => VK_DELETE,
        LogicalKey::Space => VK_SPACE,
        LogicalKey::Up => VK_UP,
        LogicalKey::Down => VK_DOWN,
        LogicalKey::Left => VK_LEFT,
        LogicalKey::Right => VK_RIGHT,
        LogicalKey::Home => VK_HOME,
        LogicalKey::End => VK_END,
        LogicalKey::PageUp => VK_PRIOR,
        LogicalKey::PageDown => VK_NEXT,
        LogicalKey::Function(n) if (1..=24).contains(n) => VIRTUAL_KEY(VK_F1.0 + u16::from(n - 1)),
        LogicalKey::Char(c) if c.is_ascii_alphanumeric() => {
            VIRTUAL_KEY(u16::from(c.to_ascii_uppercase() as u8))
        }
        other => {
            return Err(OsError::Driver(format!(
                "unsupported Windows virtual key {other:?}"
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
