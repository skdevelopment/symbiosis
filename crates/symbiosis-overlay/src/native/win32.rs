//! Windows 10/11 native transparent click-through layered overlay window via `windows` crate.
//!
//! Soundness & performance invariants (C8, H13, M6):
//! - Spawns a dedicated Win32 UI thread owning `CreateWindowExW`, a real `GetMessageW` /
//!   `DispatchMessageW` message pump, custom `WM_APP` frame/clear/auto-hide commands, and
//!   same-thread `DestroyWindow` on shutdown (eliminating cross-thread HWND leaks & Ghost windows).
//! - Reuses a persistent `HBITMAP` + `HDC` DIB section across frames and explicitly asserts
//!   `bgra.len() == width * height * 4` before `copy_nonoverlapping`.
//! - Calls `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` and verifies enforcement with
//!   `GetWindowDisplayAffinity` readback, automatically enabling auto-hide fallback on
//!   virtual adapters where affinity is not honored.

#![allow(unsafe_code)]

use std::mem::size_of;
use std::ptr;
use std::sync::mpsc as std_mpsc;
use std::sync::{Mutex, Once};

use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, SIZE, WPARAM};
use windows::Win32::Graphics::Gdi::{
    AC_SRC_ALPHA, AC_SRC_OVER, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BLENDFUNCTION,
    CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, HBITMAP,
    HDC, HGDIOBJ, RGBQUAD, ReleaseDC, SelectObject,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWL_EXSTYLE, GetMessageW,
    GetWindowDisplayAffinity, GetWindowLongW, MSG, PostMessageW, RegisterClassW, SW_HIDE,
    SW_SHOWNOACTIVATE, SetWindowDisplayAffinity, SetWindowLongW, ShowWindow, TranslateMessage,
    ULW_ALPHA, UpdateLayeredWindow, WDA_EXCLUDEFROMCAPTURE, WDA_NONE, WM_APP, WM_QUIT, WNDCLASSW,
    WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
};
use windows::core::PCWSTR;

use crate::native::{
    NativeOverlayConfig, StealthAffinityVerification, WDA_EXCLUDE_FROM_CAPTURE_FLAG,
    rgba_premul_to_bgra_premul_into, verify_capture_affinity,
};
use crate::scene_renderer::render_hud_scene;
use crate::{HudScene, OverlayBackend, OverlayError};

static REGISTER_OVERLAY_CLASS: Once = Once::new();
const WM_APP_PROCESS_COMMANDS: u32 = WM_APP + 1;

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe extern "system" fn overlay_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: Delegates unhandled window messages to Win32 default procedure.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

enum UiCommand {
    Present {
        bgra: Vec<u8>,
        width: u32,
        height: u32,
        click_through: bool,
        reply: std_mpsc::SyncSender<Result<(), OverlayError>>,
    },
    Clear {
        reply: std_mpsc::SyncSender<Result<(), OverlayError>>,
    },
    BeginAutoHide,
    EndAutoHide,
    Shutdown,
}

/// Reusable 32-bit top-down DIB section + memory DC owned strictly by the Win32 UI thread.
struct PersistentDib {
    mem_dc: HDC,
    dib: HBITMAP,
    old_obj: HGDIOBJ,
    bits_ptr: *mut u8,
    width: u32,
    height: u32,
    byte_len: usize,
}

impl PersistentDib {
    unsafe fn create(screen_dc: HDC, width: u32, height: u32) -> Result<Self, OverlayError> {
        let width_i32 = i32::try_from(width)
            .map_err(|_| OverlayError::Backend("frame width exceeds i32::MAX".to_owned()))?;
        let height_i32 = i32::try_from(height)
            .map_err(|_| OverlayError::Backend("frame height exceeds i32::MAX".to_owned()))?;
        let byte_len = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| OverlayError::Backend("DIB buffer size overflow".to_owned()))?;

        // SAFETY: Caller guarantees `screen_dc` is a valid HDC owned on this UI thread.
        unsafe {
            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_invalid() {
                return Err(OverlayError::Backend(
                    "CreateCompatibleDC failed".to_owned(),
                ));
            }

            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
                    biWidth: width_i32,
                    biHeight: -height_i32, // Top-down premultiplied BGRA DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                bmiColors: [RGBQUAD::default()],
            };

            let mut bits_raw: *mut core::ffi::c_void = ptr::null_mut();
            let dib = match CreateDIBSection(
                mem_dc,
                &raw const bmi,
                DIB_RGB_COLORS,
                &raw mut bits_raw,
                None,
                0,
            ) {
                Ok(bmp) if !bmp.is_invalid() && !bits_raw.is_null() => bmp,
                Ok(bmp) => {
                    if !bmp.is_invalid() {
                        let _ = DeleteObject(bmp);
                    }
                    let _ = DeleteDC(mem_dc);
                    return Err(OverlayError::Backend(
                        "CreateDIBSection returned null pixel buffer".to_owned(),
                    ));
                }
                Err(err) => {
                    let _ = DeleteDC(mem_dc);
                    return Err(OverlayError::Backend(format!(
                        "CreateDIBSection failed: {err}"
                    )));
                }
            };

            let old_obj = SelectObject(mem_dc, dib);
            Ok(Self {
                mem_dc,
                dib,
                old_obj,
                bits_ptr: bits_raw.cast::<u8>(),
                width,
                height,
                byte_len,
            })
        }
    }

    unsafe fn blit(&mut self, hwnd: HWND, screen_dc: HDC, bgra: &[u8]) -> Result<(), OverlayError> {
        let expected_bytes = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| OverlayError::Backend("DIB byte length overflow".to_owned()))?;
        if bgra.len() != expected_bytes || expected_bytes != self.byte_len {
            return Err(OverlayError::Backend(format!(
                "Win32 overlay BGRA length mismatch: got {}, expected {}",
                bgra.len(),
                expected_bytes
            )));
        }

        let width_i32 = i32::try_from(self.width).unwrap_or(1);
        let height_i32 = i32::try_from(self.height).unwrap_or(1);
        let src_pt = POINT { x: 0, y: 0 };
        let dst_pt = POINT { x: 0, y: 0 };
        let dst_size = SIZE {
            cx: width_i32,
            cy: height_i32,
        };
        let blend = BLENDFUNCTION {
            BlendOp: u8::try_from(AC_SRC_OVER).unwrap_or(0),
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: u8::try_from(AC_SRC_ALPHA).unwrap_or(1),
        };

        // SAFETY: `bgra.len() == self.byte_len` verified above; `self.bits_ptr` points to a
        // live DIB section buffer of `self.byte_len` bytes, and `hwnd`/`screen_dc` are valid.
        unsafe {
            ptr::copy_nonoverlapping(bgra.as_ptr(), self.bits_ptr, expected_bytes);

            UpdateLayeredWindow(
                hwnd,
                screen_dc,
                Some(&raw const dst_pt),
                Some(&raw const dst_size),
                self.mem_dc,
                Some(&raw const src_pt),
                COLORREF(0),
                Some(&raw const blend),
                ULW_ALPHA,
            )
            .map_err(|err| OverlayError::Backend(format!("UpdateLayeredWindow failed: {err}")))?;
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }
        Ok(())
    }
}

impl Drop for PersistentDib {
    fn drop(&mut self) {
        unsafe {
            let _ = SelectObject(self.mem_dc, self.old_obj);
            let _ = DeleteObject(self.dib);
            let _ = DeleteDC(self.mem_dc);
        }
    }
}

fn update_click_through_style(hwnd: HWND, click_through: bool) {
    unsafe {
        let current = GetWindowLongW(hwnd, GWL_EXSTYLE);
        let transparent_bit = i32::try_from(WS_EX_TRANSPARENT.0).unwrap_or(0);
        let next = if click_through {
            current | transparent_bit
        } else {
            current & !transparent_bit
        };
        if next != current {
            let _ = SetWindowLongW(hwnd, GWL_EXSTYLE, next);
        }
    }
}

#[allow(clippy::too_many_lines)]
fn win32_ui_thread_main(
    width: u32,
    height: u32,
    namespace: &str,
    exclude_from_capture: bool,
    cmd_rx: &std_mpsc::Receiver<UiCommand>,
    init_tx: &std_mpsc::SyncSender<Result<(usize, StealthAffinityVerification), OverlayError>>,
) {
    let Ok(width_i32) = i32::try_from(width) else {
        let _ = init_tx.send(Err(OverlayError::Backend(
            "overlay width exceeds i32::MAX".to_owned(),
        )));
        return;
    };
    let Ok(height_i32) = i32::try_from(height) else {
        let _ = init_tx.send(Err(OverlayError::Backend(
            "overlay height exceeds i32::MAX".to_owned(),
        )));
        return;
    };

    let class_name = wide_null("SymbiosisLayeredOverlayWindow");
    let window_title = wide_null(namespace);

    unsafe {
        let hmodule = match GetModuleHandleW(None) {
            Ok(m) => m,
            Err(err) => {
                let _ = init_tx.send(Err(OverlayError::Backend(format!(
                    "GetModuleHandleW failed: {err}"
                ))));
                return;
            }
        };
        let hinstance: HINSTANCE = hmodule.into();

        REGISTER_OVERLAY_CLASS.call_once(|| {
            let wc = WNDCLASSW {
                lpfnWndProc: Some(overlay_wnd_proc),
                hInstance: hinstance,
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..WNDCLASSW::default()
            };
            let _ = RegisterClassW(&raw const wc);
        });

        let ex_style =
            WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;

        let hwnd = match CreateWindowExW(
            ex_style,
            PCWSTR(class_name.as_ptr()),
            PCWSTR(window_title.as_ptr()),
            WS_POPUP,
            0,
            0,
            width_i32,
            height_i32,
            None,
            None,
            Some(&hinstance),
            None,
        ) {
            Ok(h) => h,
            Err(err) => {
                let _ = init_tx.send(Err(OverlayError::Backend(format!(
                    "CreateWindowExW failed: {err}"
                ))));
                return;
            }
        };

        let stealth = if exclude_from_capture {
            let set_ok = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE).is_ok();
            let mut observed = 0_u32;
            let readback = GetWindowDisplayAffinity(hwnd, &raw mut observed)
                .ok()
                .map(|()| observed);
            verify_capture_affinity(true, set_ok, readback, WDA_EXCLUDE_FROM_CAPTURE_FLAG)
        } else {
            let _ = SetWindowDisplayAffinity(hwnd, WDA_NONE);
            StealthAffinityVerification::NotRequested
        };

        let _ = init_tx.send(Ok((hwnd.0 as usize, stealth.clone())));

        let mut cached_dib: Option<PersistentDib> = None;
        let mut auto_hidden_for_capture = false;
        let mut msg = MSG::default();

        // Real Win32 message pump prevents Ghost windows and handles commands on the HWND owner thread.
        while GetMessageW(&raw mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_APP_PROCESS_COMMANDS {
                let mut should_exit = false;
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        UiCommand::Present {
                            bgra,
                            width: fw,
                            height: fh,
                            click_through,
                            reply,
                        } => {
                            update_click_through_style(hwnd, click_through);
                            let res = if auto_hidden_for_capture {
                                Ok(())
                            } else {
                                let screen_dc = GetDC(None);
                                if screen_dc.is_invalid() {
                                    Err(OverlayError::Backend("GetDC(NULL) failed".to_owned()))
                                } else {
                                    let need_new = cached_dib
                                        .as_ref()
                                        .is_none_or(|d| d.width != fw || d.height != fh);
                                    if need_new {
                                        cached_dib = None;
                                        match PersistentDib::create(screen_dc, fw, fh) {
                                            Ok(dib) => cached_dib = Some(dib),
                                            Err(err) => {
                                                let _ = ReleaseDC(None, screen_dc);
                                                let _ = reply.send(Err(err));
                                                continue;
                                            }
                                        }
                                    }
                                    let out = match cached_dib.as_mut() {
                                        Some(dib) => dib.blit(hwnd, screen_dc, &bgra),
                                        None => Err(OverlayError::Backend(
                                            "Win32 DIB unavailable".to_owned(),
                                        )),
                                    };
                                    let _ = ReleaseDC(None, screen_dc);
                                    out
                                }
                            };
                            let _ = reply.send(res);
                        }
                        UiCommand::Clear { reply } => {
                            let _ = ShowWindow(hwnd, SW_HIDE);
                            let _ = reply.send(Ok(()));
                        }
                        UiCommand::BeginAutoHide => {
                            if stealth.requires_auto_hide_fallback() {
                                let _ = ShowWindow(hwnd, SW_HIDE);
                                auto_hidden_for_capture = true;
                            }
                        }
                        UiCommand::EndAutoHide => {
                            if auto_hidden_for_capture {
                                let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                                auto_hidden_for_capture = false;
                            }
                        }
                        UiCommand::Shutdown => {
                            should_exit = true;
                            break;
                        }
                    }
                }
                if should_exit {
                    break;
                }
            } else {
                let _ = TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
        }

        // Release GDI resources and destroy the HWND on the EXACT thread that created it!
        drop(cached_dib);
        let _ = DestroyWindow(hwnd);
    }
}

/// Real Win32 `UpdateLayeredWindow` transparent click-through overlay backend backed by a
/// dedicated Win32 UI message-pump thread.
pub struct Win32OverlayBackend {
    hwnd_raw: usize,
    width: u32,
    height: u32,
    stealth: StealthAffinityVerification,
    cmd_tx: Mutex<Option<std_mpsc::Sender<UiCommand>>>,
    ui_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Win32OverlayBackend {
    /// Spawns a dedicated Win32 UI thread that creates the topmost non-activating click-through
    /// layered window, runs a `GetMessageW` pump, and verifies `WDA_EXCLUDEFROMCAPTURE` readback.
    pub fn new(config: &NativeOverlayConfig) -> Result<Self, OverlayError> {
        let width = config.viewport_width.max(64);
        let height = config.viewport_height.max(64);
        let namespace = config.namespace.clone();
        let exclude_from_capture = config.exclude_from_capture;

        let (cmd_tx, cmd_rx) = std_mpsc::channel::<UiCommand>();
        let (init_tx, init_rx) = std_mpsc::sync_channel(1);

        let handle = std::thread::Builder::new()
            .name("symbiosis-win32-overlay".to_owned())
            .spawn(move || {
                win32_ui_thread_main(
                    width,
                    height,
                    &namespace,
                    exclude_from_capture,
                    &cmd_rx,
                    &init_tx,
                );
            })
            .map_err(|e| OverlayError::Backend(format!("failed spawning Win32 UI thread: {e}")))?;

        let (hwnd_raw, stealth) = match init_rx.recv() {
            Ok(Ok(ok)) => ok,
            Ok(Err(err)) => {
                let _ = handle.join();
                return Err(err);
            }
            Err(_) => {
                let _ = handle.join();
                return Err(OverlayError::Backend(
                    "Win32 overlay UI thread exited during initialization".to_owned(),
                ));
            }
        };

        Ok(Self {
            hwnd_raw,
            width,
            height,
            stealth,
            cmd_tx: Mutex::new(Some(cmd_tx)),
            ui_thread: Mutex::new(Some(handle)),
        })
    }

    fn post_ui_command(&self, cmd: UiCommand) -> Result<(), OverlayError> {
        {
            let guard = self.cmd_tx.lock().map_err(|_| {
                OverlayError::Backend("Win32 overlay command lock poisoned".to_owned())
            })?;
            let Some(tx) = guard.as_ref() else {
                return Err(OverlayError::Backend(
                    "Win32 overlay UI thread shut down".to_owned(),
                ));
            };
            tx.send(cmd).map_err(|_| {
                OverlayError::Backend("Win32 overlay UI thread disconnected".to_owned())
            })?;
        }
        unsafe {
            let hwnd = HWND(self.hwnd_raw as *mut core::ffi::c_void);
            let _ = PostMessageW(hwnd, WM_APP_PROCESS_COMMANDS, WPARAM(0), LPARAM(0));
        }
        Ok(())
    }

    /// Returns the `WDA_EXCLUDEFROMCAPTURE` readback verification outcome.
    pub fn stealth_verification(&self) -> StealthAffinityVerification {
        self.stealth.clone()
    }

    /// Auto-hides the layered window right before screen capture when display affinity
    /// readback was not enforced by the active virtual display adapter.
    pub fn begin_capture_auto_hide(&self) {
        let _ = self.post_ui_command(UiCommand::BeginAutoHide);
    }

    /// Restores the layered window after screen capture completes when auto-hide was active.
    pub fn end_capture_auto_hide(&self) {
        let _ = self.post_ui_command(UiCommand::EndAutoHide);
    }
}

impl Drop for Win32OverlayBackend {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.cmd_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(UiCommand::Shutdown);
            unsafe {
                let hwnd = HWND(self.hwnd_raw as *mut core::ffi::c_void);
                let _ = PostMessageW(hwnd, WM_APP_PROCESS_COMMANDS, WPARAM(0), LPARAM(0));
                let _ = PostMessageW(hwnd, WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
        if let Ok(mut guard) = self.ui_thread.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl OverlayBackend for Win32OverlayBackend {
    fn backend_name(&self) -> &'static str {
        "win32-update-layered-window"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        let frame = render_hud_scene(scene, self.width, self.height)?;
        let expected = (frame.width as usize)
            .checked_mul(frame.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| OverlayError::Backend("frame buffer overflow".to_owned()))?;
        let mut bgra = vec![0u8; expected];
        rgba_premul_to_bgra_premul_into(&frame.rgba_premul, &mut bgra);

        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        self.post_ui_command(UiCommand::Present {
            bgra,
            width: frame.width,
            height: frame.height,
            click_through: scene.click_through,
            reply: reply_tx,
        })?;
        reply_rx.recv().map_err(|_| {
            OverlayError::Backend("Win32 overlay UI thread dropped present reply".to_owned())
        })?
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        self.post_ui_command(UiCommand::Clear { reply: reply_tx })?;
        reply_rx.recv().map_err(|_| {
            OverlayError::Backend("Win32 overlay UI thread dropped clear reply".to_owned())
        })?
    }
}
