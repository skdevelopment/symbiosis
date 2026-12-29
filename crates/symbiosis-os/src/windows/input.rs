//! Windows 10/11 foreground `SendInput` driver (`dwExtraInfo = 0x53594D42` / `"SYMB"`):
//! - Accurate `(vw - 1)` virtual-desktop normalized mouse coordinates.
//! - Arbitrary Unicode typing via `KEYEVENTF_UNICODE` tracked in [`HeldInputLedger`].
//! - Punctuation-capable chords via `VkKeyScanExW` resolved BEFORE pressing modifiers with
//!   RAII modifier release guard.
//! - Canonical cross-OS vertical & horizontal scroll (`MOUSEEVENTF_WHEEL` / `MOUSEEVENTF_HWHEEL`).
//! - `SetForegroundWindow` `FocusWindow` support & UIPI integrity pre-check.
//! - Synchronized physical-only `WH_KEYBOARD_LL` / `WH_MOUSE_LL` preemption hooks wrapped in
//!   `catch_unwind`, cleanly replaceable across re-init, and joined in `Drop`.

#![allow(unsafe_code)]

use std::mem::size_of;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc as std_mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use symbiosis_protocol::{Action, ActionKind, Point};
use windows::Win32::Foundation::{BOOL, CloseHandle, HANDLE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyboardLayout, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSE_EVENT_FLAGS, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEINPUT, SendInput, VIRTUAL_KEY, VK_BACK, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE,
    VK_F1, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT,
    VK_SPACE, VK_TAB, VK_UP, VkKeyScanExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, EnumWindows, GetForegroundWindow, GetMessageW, GetSystemMetrics, GetWindowRect,
    GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, IsZoomed, KBDLLHOOKSTRUCT,
    MSG, MSLLHOOKSTRUCT, MoveWindow, PM_NOREMOVE, PeekMessageW, PostMessageW, PostThreadMessageW,
    SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_MAXIMIZE,
    SW_MINIMIZE, SW_RESTORE, SetForegroundWindow, SetWindowsHookExW, ShowWindow,
    UnhookWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_CLOSE, WM_KEYDOWN, WM_MOUSEMOVE, WM_QUIT,
    WM_USER,
};

use crate::input_common::{
    HeldInputLedger, KeyModifier, LogicalKey, OwnedHeldInput, PreemptionGate,
    PriorityReleaseChannel, SYMBIOSIS_EVENT_TAG_USIZE, parse_key_chord, parse_scroll_payload,
};
use crate::windows::capture::query_process_exe_name;
use crate::{
    MonitorSummary, OsError, PreemptionSignal, WindowAction, WindowManagementOutcome,
    WindowManagementRequest, is_symbiosis_own_window,
};

const WIN_LLKHF_INJECTED: u32 = 0x0000_0010;
const WIN_LLMHF_INJECTED: u32 = 0x0000_0001;
const WHEEL_DELTA: i32 = 120;

struct HookSharedState {
    preemption_gate: Arc<PreemptionGate>,
    release_channel: Arc<PriorityReleaseChannel>,
}

/// Replaceable global slot for Win32 LL hook callbacks (replaces non-replaceable `OnceLock`).
static HOOK_STATE: RwLock<Option<Arc<HookSharedState>>> = RwLock::new(None);

unsafe extern "system" fn low_level_mouse_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if code >= 0 && wparam.0 == usize::try_from(WM_MOUSEMOVE).unwrap_or(0) && lparam.0 != 0 {
            // SAFETY: `lparam` points to a valid `MSLLHOOKSTRUCT` while inside `WH_MOUSE_LL`.
            let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
            let is_physical =
                (ms.flags & WIN_LLMHF_INJECTED) == 0 && ms.dwExtraInfo != SYMBIOSIS_EVENT_TAG_USIZE;
            if is_physical
                && let Ok(guard) = HOOK_STATE.read()
                && let Some(state) = guard.as_ref()
                && state.preemption_gate.is_armed()
            {
                let pt = Point {
                    x: ms.pt.x,
                    y: ms.pt.y,
                };
                if state
                    .preemption_gate
                    .on_physical_pointer(pt, unix_now_ms(), 1_000)
                    .is_some()
                {
                    state.release_channel.trigger_release();
                }
            }
        }
    }));
    // SAFETY: Chains to next hook in Win32 hook chain.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

unsafe extern "system" fn low_level_keyboard_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if code >= 0 && wparam.0 == usize::try_from(WM_KEYDOWN).unwrap_or(0) && lparam.0 != 0 {
            // SAFETY: `lparam` points to a valid `KBDLLHOOKSTRUCT` while inside `WH_KEYBOARD_LL`.
            let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
            let is_physical = (kb.flags.0 & WIN_LLKHF_INJECTED) == 0
                && kb.dwExtraInfo != SYMBIOSIS_EVENT_TAG_USIZE;
            if is_physical
                && kb.vkCode == u32::from(VK_ESCAPE.0)
                && let Ok(guard) = HOOK_STATE.read()
                && let Some(state) = guard.as_ref()
                && state
                    .preemption_gate
                    .on_physical_escape(Instant::now())
                    .is_some()
            {
                state.release_channel.trigger_release();
            }
        }
    }));
    // SAFETY: Chains to next hook in Win32 hook chain.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// Queries a process token's Windows mandatory integrity level RID (e.g. `0x2000` Medium, `0x3000` High).
fn process_integrity_rid(process_handle: HANDLE) -> Option<u32> {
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

/// Queries the current process token's Windows mandatory integrity level RID.
pub fn current_process_integrity_rid() -> Option<u32> {
    unsafe { process_integrity_rid(GetCurrentProcess()) }
}

/// Verifies UIPI allows this process to inject `SendInput` into the current foreground window.
pub fn check_uipi_foreground_integrity() -> Result<(), OsError> {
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

struct WinChordGuard<'a> {
    core: &'a WindowsInputCore,
    held: Vec<(VIRTUAL_KEY, &'static str)>,
}

impl Drop for WinChordGuard<'_> {
    fn drop(&mut self) {
        for (vk, lbl) in self.held.drain(..).rev() {
            let _ = self.core.send_vk_sync(vk, lbl, false);
        }
    }
}

struct WindowsInputCore {
    ledger: Arc<HeldInputLedger>,
    release_channel: Arc<PriorityReleaseChannel>,
}

impl WindowsInputCore {
    fn move_cursor_sync(point: Point) -> Result<(), OsError> {
        check_uipi_foreground_integrity()?;
        let (dx, dy) = normalize_virtual_desktop_point(point);
        send_mouse_input(
            dx,
            dy,
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        )
    }

    fn send_mouse_button_sync(&self, right: bool, down: bool) -> Result<(), OsError> {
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
        let res = send_mouse_input(0, 0, 0, flags);
        if !down || res.is_err() {
            self.ledger.record_button_up(btn_num);
        }
        res
    }

    fn send_vk_sync(&self, vk: VIRTUAL_KEY, label: &str, down: bool) -> Result<(), OsError> {
        if down {
            self.ledger
                .record_key_down(u32::from(vk.0), label.to_owned());
        }
        let flags = if down {
            KEYBD_EVENT_FLAGS(0)
        } else {
            KEYEVENTF_KEYUP
        };
        let res = send_keyboard_input(vk, 0, flags);
        if !down || res.is_err() {
            self.ledger.record_key_up(u32::from(vk.0), label);
        }
        res
    }

    fn execute_key_chord_sync(&self, spec: &str) -> Result<(), OsError> {
        let chord = parse_key_chord(spec)?;
        // Resolve primary VK BEFORE pressing any modifiers so errors can never leave modifiers stuck!
        let (primary, needs_shift) = win_vk_for_logical_key(&chord.key)?;
        let mut mod_list = chord.modifiers;
        if needs_shift && !mod_list.contains(&KeyModifier::Shift) {
            mod_list.push(KeyModifier::Shift);
        }

        let mut guard = WinChordGuard {
            core: self,
            held: Vec::with_capacity(mod_list.len()),
        };

        for m in mod_list {
            if self.release_channel.is_cancelled() {
                return Err(OsError::Driver(
                    "input sequence preempted by priority release".to_owned(),
                ));
            }
            let (vk, lbl) = match m {
                KeyModifier::Control => (VK_CONTROL, "VK_CONTROL"),
                KeyModifier::Shift => (VK_SHIFT, "VK_SHIFT"),
                KeyModifier::Alt => (VK_MENU, "VK_MENU"),
                KeyModifier::Meta => (VK_LWIN, "VK_LWIN"),
            };
            self.send_vk_sync(vk, lbl, true)?;
            guard.held.push((vk, lbl));
        }

        self.send_vk_sync(primary, spec, true)?;
        self.send_vk_sync(primary, spec, false)?;
        drop(guard);
        Ok(())
    }

    fn execute_type_text_sync(&self, text: &str) -> Result<(), OsError> {
        for unit in text.encode_utf16() {
            if self.release_channel.is_cancelled() {
                break;
            }
            let scancode = 0x0001_0000 | u32::from(unit);
            let label = format!("UTF16_{unit:04X}");
            self.ledger.record_key_down(scancode, label.clone());
            let down_res = send_keyboard_input(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE);
            let up_res =
                send_keyboard_input(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);
            self.ledger.record_key_up(scancode, &label);
            down_res?;
            up_res?;
        }
        Ok(())
    }

    fn focus_window_sync(action: &Action) -> Result<(), OsError> {
        let explicit_hwnd = action
            .target
            .as_ref()
            .and_then(|t| t.window_id.strip_prefix("hwnd:0x"))
            .and_then(|hex| usize::from_str_radix(hex, 16).ok())
            .map(|raw| HWND(raw as *mut core::ffi::c_void));

        let hwnd = if let Some(h) = explicit_hwnd
            && !h.0.is_null()
        {
            Some(h)
        } else {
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
                })
                .map(str::to_ascii_lowercase);

            if let Some(needle) = needle {
                find_visible_window_by_name(&needle)
            } else {
                None
            }
        };

        let Some(target_hwnd) = hwnd else {
            return Err(OsError::Driver(
                "could not find matching Windows window for FocusWindow".to_owned(),
            ));
        };

        unsafe {
            if IsIconic(target_hwnd).as_bool() {
                let _ = ShowWindow(target_hwnd, SW_RESTORE);
            }
            if SetForegroundWindow(target_hwnd).as_bool() {
                Ok(())
            } else {
                Err(OsError::Driver(
                    "SetForegroundWindow failed for target HWND".to_owned(),
                ))
            }
        }
    }

    fn release_specific_sync(&self, inputs: &[OwnedHeldInput]) {
        for item in inputs {
            match item {
                OwnedHeldInput::Key { scancode, label } => {
                    if (*scancode & 0xFFFF_0000) == 0x0001_0000 {
                        let unit = (*scancode & 0xFFFF) as u16;
                        let _ = send_keyboard_input(
                            VIRTUAL_KEY(0),
                            unit,
                            KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        );
                    } else if let Ok(vk) = u16::try_from(*scancode) {
                        let _ = self.send_vk_sync(VIRTUAL_KEY(vk), label, false);
                    }
                }
                OwnedHeldInput::MouseButton { button } => {
                    let _ = self.send_mouse_button_sync(*button == 3, false);
                }
            }
        }
    }
}

fn find_visible_window_by_name(needle_lower: &str) -> Option<HWND> {
    struct SearchCtx<'a> {
        needle: &'a str,
        found: Option<HWND>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let mut should_continue = true;
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            if !IsWindowVisible(hwnd).as_bool() {
                return;
            }
            let ctx = &mut *(lparam.0 as *mut SearchCtx<'_>);
            let mut pid = 0u32;
            let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
            let exe = query_process_exe_name(pid).to_ascii_lowercase();
            let mut title_buf = [0u16; 256];
            let len = GetWindowTextW(hwnd, &mut title_buf);
            let title = if len > 0 {
                String::from_utf16_lossy(&title_buf[..usize::try_from(len).unwrap_or(0)])
                    .to_ascii_lowercase()
            } else {
                String::new()
            };
            if exe.contains(ctx.needle) || title.contains(ctx.needle) {
                ctx.found = Some(hwnd);
                should_continue = false;
            }
        }));
        BOOL(i32::from(should_continue))
    }

    let mut ctx = SearchCtx {
        needle: needle_lower,
        found: None,
    };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&raw mut ctx as isize));
    }
    ctx.found
}

/// Windows 10/11 `SendInput` & low-level physical preemption controller.
pub struct WindowsInput {
    core: Arc<WindowsInputCore>,
    hook_state: Arc<HookSharedState>,
    hook_thread_id: Arc<AtomicU32>,
    stop_flag: Arc<AtomicBool>,
    hook_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Default for WindowsInput {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsInput {
    pub fn new() -> Self {
        let ledger = Arc::new(HeldInputLedger::with_default_journal());
        let release_channel = Arc::new(PriorityReleaseChannel::new());
        let preemption_gate = Arc::new(PreemptionGate::new());
        let hook_state = Arc::new(HookSharedState {
            preemption_gate,
            release_channel: Arc::clone(&release_channel),
        });
        {
            let mut guard = HOOK_STATE
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(Arc::clone(&hook_state));
        }

        let hook_thread_id = Arc::new(AtomicU32::new(0));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let hook_thread = spawn_ll_hook_thread(Arc::clone(&hook_thread_id), Arc::clone(&stop_flag));

        Self {
            core: Arc::new(WindowsInputCore {
                ledger,
                release_channel,
            }),
            hook_state,
            hook_thread_id,
            stop_flag,
            hook_thread: Mutex::new(hook_thread),
        }
    }

    pub fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.hook_state.preemption_gate.poll()
    }

    pub fn set_preemption_armed(&self, armed: bool) {
        self.hook_state.preemption_gate.set_armed(armed);
    }

    pub fn reset_preemption_baseline(&self) {
        self.hook_state.preemption_gate.reset_baseline();
    }

    pub async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        tokio::task::spawn_blocking(move || WindowsInputCore::move_cursor_sync(point))
            .await
            .map_err(|e| OsError::Driver(format!("Windows move_cursor task panicked: {e}")))?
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
                            "Windows {:?} action requires grounded target bounds",
                            action.kind
                        ))
                    })?;
                let point = bounds.center();
                let right = action.kind == ActionKind::RightClick;
                let clicks = if action.kind == ActionKind::DoubleClick {
                    2
                } else {
                    1
                };
                for i in 0..clicks {
                    if self.core.release_channel.is_cancelled() {
                        break;
                    }
                    let c = Arc::clone(&core);
                    tokio::task::spawn_blocking(move || {
                        if i == 0 {
                            WindowsInputCore::move_cursor_sync(point)?;
                        }
                        c.send_mouse_button_sync(right, true)?;
                        c.send_mouse_button_sync(right, false)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("Windows click task panicked: {e}")))??;
                    if i + 1 < clicks {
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
                        WindowsInputCore::move_cursor_sync(point)?;
                        core.send_mouse_button_sync(false, true)?;
                        core.send_mouse_button_sync(false, false)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("Windows grounded click panicked: {e}")))?
                } else if let Some(spec) = action
                    .payload
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                {
                    tokio::task::spawn_blocking(move || {
                        check_uipi_foreground_integrity()?;
                        core.execute_key_chord_sync(&spec)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("Windows chord task panicked: {e}")))?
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
                    check_uipi_foreground_integrity()?;
                    core.execute_type_text_sync(&text)
                })
                .await
                .map_err(|e| OsError::Driver(format!("Windows type task panicked: {e}")))?
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("").to_owned();
                tokio::task::spawn_blocking(move || {
                    check_uipi_foreground_integrity()?;
                    core.execute_key_chord_sync(&spec)
                })
                .await
                .map_err(|e| OsError::Driver(format!("Windows chord task panicked: {e}")))?
            }
            ActionKind::Scroll => {
                // Canonical cross-OS scroll: dy > 0 = DOWN, dx > 0 = RIGHT.
                // Win32: MOUSEEVENTF_WHEEL positive = UP (negate ticks_y);
                // MOUSEEVENTF_HWHEEL positive = RIGHT (keep ticks_x).
                let s = parse_scroll_payload(action.payload.as_deref());
                tokio::task::spawn_blocking(move || {
                    check_uipi_foreground_integrity()?;
                    if s.ticks_y != 0 {
                        let wheel = s.ticks_y.saturating_neg().saturating_mul(WHEEL_DELTA);
                        #[allow(clippy::cast_sign_loss)]
                        send_mouse_input(0, 0, wheel as u32, MOUSEEVENTF_WHEEL)?;
                    }
                    if s.ticks_x != 0 {
                        let hwheel = s.ticks_x.saturating_mul(WHEEL_DELTA);
                        #[allow(clippy::cast_sign_loss)]
                        send_mouse_input(0, 0, hwheel as u32, MOUSEEVENTF_HWHEEL)?;
                    }
                    Ok(())
                })
                .await
                .map_err(|e| OsError::Driver(format!("Windows scroll task panicked: {e}")))?
            }
            ActionKind::FocusWindow => {
                let action_cloned = action.clone();
                tokio::task::spawn_blocking(move || {
                    WindowsInputCore::focus_window_sync(&action_cloned)
                })
                .await
                .map_err(|e| OsError::Driver(format!("Windows focus task panicked: {e}")))?
            }
            ActionKind::LaunchApp => {
                let target = crate::app_launch::extract_safe_launch_target(action)?;
                let action_cloned = action.clone();
                tokio::task::spawn_blocking(move || {
                    if matches!(target, crate::app_launch::SafeLaunchTarget::App(_))
                        && WindowsInputCore::focus_window_sync(&action_cloned).is_ok()
                    {
                        return Ok(());
                    }
                    crate::app_launch::launch_windows_target(&target)
                })
                .await
                .map_err(|e| OsError::Driver(format!("Windows LaunchApp task panicked: {e}")))?
            }
            ActionKind::Observe => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not a Windows input operation"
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
            .map_err(|e| OsError::Driver(format!("Windows release task panicked: {e}")))?;
        Ok(())
    }

    pub async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        let core = Arc::clone(&self.core);
        let req_owned = req.clone();
        tokio::task::spawn_blocking(move || manage_windows_window_sync(&core, &req_owned))
            .await
            .map_err(|e| OsError::Driver(format!("Windows manage_window task panicked: {e}")))?
    }
}

pub(crate) fn enumerate_windows_monitors() -> Vec<MonitorSummary> {
    unsafe extern "system" fn mon_proc(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            let list = &mut *(lparam.0 as *mut Vec<MonitorSummary>);
            let mut info = MONITORINFO {
                cbSize: u32::try_from(size_of::<MONITORINFO>()).unwrap_or(40),
                ..Default::default()
            };
            if GetMonitorInfoW(hmon, &raw mut info).as_bool() {
                let r = info.rcMonitor;
                let idx = list.len() + 1;
                list.push(MonitorSummary {
                    name: format!("DISPLAY{idx}"),
                    x: r.left,
                    y: r.top,
                    width: u32::try_from((r.right - r.left).max(1)).unwrap_or(1920),
                    height: u32::try_from((r.bottom - r.top).max(1)).unwrap_or(1080),
                    focused: (info.dwFlags & 1) != 0,
                    active_workspace: None,
                });
            }
        }));
        BOOL(1)
    }

    let mut monitors: Vec<MonitorSummary> = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            HDC::default(),
            None,
            Some(mon_proc),
            LPARAM(&raw mut monitors as isize),
        );
    }
    monitors.sort_by_key(|m| (m.x, m.y));
    monitors
}

#[allow(clippy::too_many_lines)]
fn manage_windows_window_sync(
    core: &WindowsInputCore,
    req: &WindowManagementRequest,
) -> Result<WindowManagementOutcome, OsError> {
    let monitors = enumerate_windows_monitors();
    if req.action == WindowAction::SwitchWorkspace {
        let chord = match req
            .target
            .as_deref()
            .map_or("next", str::trim)
            .to_ascii_lowercase()
            .as_str()
        {
            "prev" | "previous" | "left" => "Super+Ctrl+Left",
            _ => "Super+Ctrl+Right",
        };
        core.execute_key_chord_sync(chord)?;
        return Ok(WindowManagementOutcome {
            ok: true,
            action: req.action.as_str().to_owned(),
            summary: format!("Switched virtual desktop via {chord}"),
            target_app: None,
            target_window_title: None,
            monitor_before: None,
            monitor_after: None,
            workspace_before: None,
            workspace_after: None,
            verified: true,
        });
    }

    let hwnd = if let Some(app) = req.app.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        find_visible_window_by_name(&app.to_ascii_lowercase())
            .ok_or_else(|| OsError::Driver(format!("no Windows window matched '{app}'")))?
    } else {
        let fg = unsafe { GetForegroundWindow() };
        if fg.0.is_null() {
            return Err(OsError::Driver(
                "no foreground window available to manage".to_owned(),
            ));
        }
        fg
    };

    let mut pid = 0u32;
    let title = unsafe {
        let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
        let mut buf = [0u16; 256];
        let n = GetWindowTextW(hwnd, &mut buf);
        if n > 0 {
            String::from_utf16_lossy(&buf[..usize::try_from(n).unwrap_or(0)])
        } else {
            String::new()
        }
    };
    let exe = query_process_exe_name(pid);
    if req.action == WindowAction::Close
        && req.app.is_none()
        && is_symbiosis_own_window(&exe, &title, pid, std::process::id())
    {
        return Err(OsError::PermissionDenied(
            "Refusing to close Symbiosis itself unless explicitly requested; specify app name"
                .to_owned(),
        ));
    }

    let mut mon_before = None;
    let mut mon_after = None;
    let summary = match req.action {
        WindowAction::Close => {
            unsafe {
                let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            format!("Closed {exe}")
        }
        WindowAction::Maximize => {
            unsafe {
                let cmd = if IsZoomed(hwnd).as_bool() {
                    SW_RESTORE
                } else {
                    SW_MAXIMIZE
                };
                let _ = ShowWindow(hwnd, cmd);
            }
            format!("Toggled maximize for {exe}")
        }
        WindowAction::Minimize => {
            unsafe {
                let _ = ShowWindow(hwnd, SW_MINIMIZE);
            }
            format!("Minimized {exe}")
        }
        WindowAction::Fullscreen => {
            unsafe {
                let _ = SetForegroundWindow(hwnd);
            }
            core.execute_key_chord_sync("F11")?;
            format!("Toggled fullscreen for {exe}")
        }
        WindowAction::MoveToMonitor => {
            if monitors.len() < 2 {
                return Err(OsError::Driver(
                    "only one display connected; cannot move window to another monitor".to_owned(),
                ));
            }
            let mut rect = RECT::default();
            unsafe {
                let _ = GetWindowRect(hwnd, &raw mut rect);
            }
            let cx = rect.left + (rect.right - rect.left) / 2;
            let cur_idx = monitors
                .iter()
                .position(|m| {
                    let right =
                        m.x.saturating_add(i32::try_from(m.width).unwrap_or(i32::MAX));
                    cx >= m.x && cx < right
                })
                .unwrap_or(0);
            mon_before = Some(monitors[cur_idx].name.clone());
            let spec = req
                .target
                .as_deref()
                .map_or("other", str::trim)
                .to_ascii_lowercase();
            let dest = monitors
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(&spec))
                .or_else(|| match spec.as_str() {
                    "left" | "l" => monitors
                        .iter()
                        .filter(|m| m.x < monitors[cur_idx].x)
                        .max_by_key(|m| m.x),
                    "right" | "r" => monitors
                        .iter()
                        .filter(|m| m.x > monitors[cur_idx].x)
                        .min_by_key(|m| m.x),
                    _ => None,
                })
                .unwrap_or(&monitors[(cur_idx + 1) % monitors.len()]);
            let w = (rect.right - rect.left).clamp(320, i32::try_from(dest.width).unwrap_or(1920));
            let h = (rect.bottom - rect.top).clamp(240, i32::try_from(dest.height).unwrap_or(1080));
            unsafe {
                if IsZoomed(hwnd).as_bool() || IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let _ = MoveWindow(hwnd, dest.x + 24, dest.y + 24, w, h, true);
                let _ = SetForegroundWindow(hwnd);
            }
            mon_after = Some(dest.name.clone());
            format!("Moved {exe} to monitor {}", dest.name)
        }
        other => {
            return Err(OsError::Unsupported(format!(
                "Windows manage_window({}) is not supported",
                other.as_str()
            )));
        }
    };

    Ok(WindowManagementOutcome {
        ok: true,
        action: req.action.as_str().to_owned(),
        summary,
        target_app: Some(exe),
        target_window_title: (!title.is_empty()).then_some(title),
        monitor_before: mon_before,
        monitor_after: mon_after,
        workspace_before: None,
        workspace_after: None,
        verified: true,
    })
}

impl Drop for WindowsInput {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let tid = self.hook_thread_id.load(Ordering::SeqCst);
        if tid != 0 {
            unsafe {
                let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        if let Some(handle) = self
            .hook_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
        if let Ok(mut guard) = HOOK_STATE.write()
            && guard
                .as_ref()
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.hook_state))
        {
            *guard = None;
        }
    }
}

fn spawn_ll_hook_thread(
    thread_id_slot: Arc<AtomicU32>,
    stop_flag: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let (ready_tx, ready_rx) = std_mpsc::sync_channel::<()>(1);
    let handle = std::thread::Builder::new()
        .name("symbiosis-win-llhook".to_owned())
        .spawn(move || {
            unsafe {
                // Force creation of this thread's Win32 message queue BEFORE publishing thread_id
                // so PostThreadMessageW(WM_QUIT) from Drop can never race and fail silently.
                let mut init_msg = MSG::default();
                let _ = PeekMessageW(&raw mut init_msg, None, WM_USER, WM_USER, PM_NOREMOVE);
                thread_id_slot.store(GetCurrentThreadId(), Ordering::SeqCst);

                let mouse_hook =
                    SetWindowsHookExW(WH_MOUSE_LL, Some(low_level_mouse_proc), None, 0).ok();
                let kbd_hook =
                    SetWindowsHookExW(WH_KEYBOARD_LL, Some(low_level_keyboard_proc), None, 0).ok();
                let _ = ready_tx.send(());

                if mouse_hook.is_some() || kbd_hook.is_some() {
                    let mut msg = MSG::default();
                    while !stop_flag.load(Ordering::Acquire)
                        && GetMessageW(&raw mut msg, None, 0, 0).as_bool()
                    {}
                }

                if let Some(mh) = mouse_hook {
                    let _ = UnhookWindowsHookEx(mh);
                }
                if let Some(kh) = kbd_hook {
                    let _ = UnhookWindowsHookEx(kh);
                }
                thread_id_slot.store(0, Ordering::SeqCst);
            }
        })
        .ok()?;
    let _ = ready_rx.recv_timeout(Duration::from_millis(500));
    Some(handle)
}

/// Normalizes `(point)` within virtual screen `(vx, vy, vw, vh)` to `[0, 65535]` using
/// `(vw - 1).max(1)` with rounding so the last pixel column/row reaches exact `65535`.
pub fn normalize_virtual_desktop_coords(
    point: Point,
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
) -> (i32, i32) {
    let denom_x = i64::from(vw.saturating_sub(1).max(1));
    let denom_y = i64::from(vh.saturating_sub(1).max(1));
    let rel_x = i64::from(point.x.saturating_sub(vx)).clamp(0, denom_x);
    let rel_y = i64::from(point.y.saturating_sub(vy)).clamp(0, denom_y);
    let nx = i32::try_from((rel_x * 65_535 + denom_x / 2) / denom_x).unwrap_or(0);
    let ny = i32::try_from((rel_y * 65_535 + denom_y / 2) / denom_y).unwrap_or(0);
    (nx, ny)
}

fn normalize_virtual_desktop_point(point: Point) -> (i32, i32) {
    unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
        normalize_virtual_desktop_coords(point, vx, vy, vw, vh)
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
    let sent = unsafe { SendInput(&[input], cb) };
    if sent == 0 {
        return Err(OsError::Driver(
            "Win32 SendInput(keyboard) injected 0 events".to_owned(),
        ));
    }
    Ok(())
}

/// Resolves a [`LogicalKey`] to `(VIRTUAL_KEY, needs_shift)` using `VkKeyScanExW` for
/// punctuation chords (`Ctrl+-`, `Ctrl+=`, `Ctrl++`, `Ctrl+/`, `Ctrl+[`, etc.).
fn win_vk_for_logical_key(key: &LogicalKey) -> Result<(VIRTUAL_KEY, bool), OsError> {
    match key {
        LogicalKey::Enter => Ok((VK_RETURN, false)),
        LogicalKey::Tab => Ok((VK_TAB, false)),
        LogicalKey::Escape => Ok((VK_ESCAPE, false)),
        LogicalKey::Backspace => Ok((VK_BACK, false)),
        LogicalKey::Delete => Ok((VK_DELETE, false)),
        LogicalKey::Space => Ok((VK_SPACE, false)),
        LogicalKey::Up => Ok((VK_UP, false)),
        LogicalKey::Down => Ok((VK_DOWN, false)),
        LogicalKey::Left => Ok((VK_LEFT, false)),
        LogicalKey::Right => Ok((VK_RIGHT, false)),
        LogicalKey::Home => Ok((VK_HOME, false)),
        LogicalKey::End => Ok((VK_END, false)),
        LogicalKey::PageUp => Ok((VK_PRIOR, false)),
        LogicalKey::PageDown => Ok((VK_NEXT, false)),
        LogicalKey::Function(n) if (1..=24).contains(n) => {
            Ok((VIRTUAL_KEY(VK_F1.0 + u16::from(n - 1)), false))
        }
        LogicalKey::Char(c) if c.is_ascii_alphanumeric() => {
            Ok((VIRTUAL_KEY(u16::from(c.to_ascii_uppercase() as u8)), false))
        }
        LogicalKey::Char(c) => {
            let mut utf16 = [0u16; 2];
            let encoded = c.encode_utf16(&mut utf16);
            if encoded.len() == 1 {
                let layout = unsafe { GetKeyboardLayout(0) };
                let scan = unsafe { VkKeyScanExW(encoded[0], layout) };
                if scan != -1 {
                    let vk_low = u16::try_from(scan & 0xFF).unwrap_or(0);
                    let shift_state = (scan >> 8) & 0xFF;
                    let needs_shift = (shift_state & 1) != 0;
                    return Ok((VIRTUAL_KEY(vk_low), needs_shift));
                }
            }
            Err(OsError::Driver(format!(
                "unsupported Windows virtual key for character '{c}'"
            )))
        }
        other @ LogicalKey::Function(_) => Err(OsError::Driver(format!(
            "unsupported Windows virtual key {other:?}"
        ))),
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
