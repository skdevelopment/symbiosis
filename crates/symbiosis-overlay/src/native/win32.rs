//! Windows 10/11 native transparent click-through layered overlay window via `windows` crate.
//!
//! - Creates a `WS_POPUP` window with `WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST |
//!   WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW`.
//! - Blits premultiplied BGRA8 frames via `UpdateLayeredWindow` (`ULW_ALPHA` + `AC_SRC_ALPHA`).
//! - Calls `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` and verifies enforcement with
//!   `GetWindowDisplayAffinity` readback, automatically enabling auto-hide fallback on
//!   virtual adapters where affinity is not honored.

#![allow(unsafe_code)]

use std::mem::size_of;
use std::ptr;
use std::sync::{Mutex, Once};

use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, SIZE, WPARAM};
use windows::Win32::Graphics::Gdi::{
    AC_SRC_ALPHA, AC_SRC_OVER, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BLENDFUNCTION,
    CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, RGBQUAD,
    ReleaseDC, SelectObject,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GWL_EXSTYLE, GetWindowDisplayAffinity,
    GetWindowLongW, RegisterClassW, SW_HIDE, SW_SHOWNOACTIVATE, SetWindowDisplayAffinity,
    SetWindowLongW, ShowWindow, ULW_ALPHA, UpdateLayeredWindow, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
    WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
    WS_POPUP,
};
use windows::core::PCWSTR;

use crate::native::{
    NativeOverlayConfig, StealthAffinityVerification, WDA_EXCLUDE_FROM_CAPTURE_FLAG,
    rgba_premul_to_bgra_premul_into, verify_capture_affinity,
};
use crate::scene_renderer::render_hud_scene;
use crate::{HudScene, OverlayBackend, OverlayError};

static REGISTER_OVERLAY_CLASS: Once = Once::new();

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

struct Win32Inner {
    hwnd: HWND,
    width: u32,
    height: u32,
    stealth: StealthAffinityVerification,
    auto_hidden_for_capture: bool,
    scratch_bgra: Vec<u8>,
}

// SAFETY: `HWND` access is serialized by the enclosing `Mutex`.
unsafe impl Send for Win32Inner {}

impl Drop for Win32Inner {
    fn drop(&mut self) {
        if !self.hwnd.is_invalid() {
            // SAFETY: Destroys the owned overlay window created by `CreateWindowExW`.
            unsafe {
                let _ = DestroyWindow(self.hwnd);
            }
            self.hwnd = HWND::default();
        }
    }
}

/// Real Win32 `UpdateLayeredWindow` transparent click-through overlay backend.
pub struct Win32OverlayBackend {
    inner: Mutex<Win32Inner>,
}

impl Win32OverlayBackend {
    /// Creates a topmost non-activating click-through Win32 layered window and verifies
    /// `WDA_EXCLUDEFROMCAPTURE` readback when `config.exclude_from_capture` is enabled.
    pub fn new(config: &NativeOverlayConfig) -> Result<Self, OverlayError> {
        let width = config.viewport_width.max(64);
        let height = config.viewport_height.max(64);
        let width_i32 = i32::try_from(width)
            .map_err(|_| OverlayError::Backend("overlay width exceeds i32::MAX".to_owned()))?;
        let height_i32 = i32::try_from(height)
            .map_err(|_| OverlayError::Backend("overlay height exceeds i32::MAX".to_owned()))?;

        let class_name = wide_null("SymbiosisLayeredOverlayWindow");
        let window_title = wide_null(&config.namespace);

        // SAFETY: Registers the overlay window class once and creates a layered click-through
        // `WS_POPUP` window with verified display affinity.
        unsafe {
            let hmodule = GetModuleHandleW(None)
                .map_err(|err| OverlayError::Backend(format!("GetModuleHandleW failed: {err}")))?;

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

            let ex_style = WS_EX_LAYERED
                | WS_EX_TRANSPARENT
                | WS_EX_TOPMOST
                | WS_EX_NOACTIVATE
                | WS_EX_TOOLWINDOW;

            let hwnd = CreateWindowExW(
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
            )
            .map_err(|err| OverlayError::Backend(format!("CreateWindowExW failed: {err}")))?;

            let stealth = if config.exclude_from_capture {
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

            let buf_len = (width as usize)
                .checked_mul(height as usize)
                .and_then(|px| px.checked_mul(4))
                .ok_or_else(|| OverlayError::Backend("overlay buffer size overflow".to_owned()))?;

            Ok(Self {
                inner: Mutex::new(Win32Inner {
                    hwnd,
                    width,
                    height,
                    stealth,
                    auto_hidden_for_capture: false,
                    scratch_bgra: vec![0_u8; buf_len],
                }),
            })
        }
    }

    /// Returns the `WDA_EXCLUDEFROMCAPTURE` readback verification outcome.
    pub fn stealth_verification(&self) -> StealthAffinityVerification {
        self.inner.lock().map_or(
            StealthAffinityVerification::UnverifiedMustAutoHide {
                observed_affinity: None,
                reason: "overlay lock poisoned".to_owned(),
            },
            |g| g.stealth.clone(),
        )
    }

    /// Auto-hides the layered window right before screen capture when display affinity
    /// readback was not enforced by the active virtual display adapter.
    pub fn begin_capture_auto_hide(&self) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.stealth.requires_auto_hide_fallback()
        {
            // SAFETY: Hides the owned layered window without activating any window.
            unsafe {
                let _ = ShowWindow(guard.hwnd, SW_HIDE);
            }
            guard.auto_hidden_for_capture = true;
        }
    }

    /// Restores the layered window after screen capture completes when auto-hide was active.
    pub fn end_capture_auto_hide(&self) {
        if let Ok(mut guard) = self.inner.lock()
            && guard.auto_hidden_for_capture
        {
            // SAFETY: Restores the owned layered window without stealing focus.
            unsafe {
                let _ = ShowWindow(guard.hwnd, SW_SHOWNOACTIVATE);
            }
            guard.auto_hidden_for_capture = false;
        }
    }
}

fn update_click_through_style(hwnd: HWND, click_through: bool) {
    // SAFETY: Toggles `WS_EX_TRANSPARENT` on the owned overlay window.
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

fn blit_layered_bgra(hwnd: HWND, width: u32, height: u32, bgra: &[u8]) -> Result<(), OverlayError> {
    let width_i32 = i32::try_from(width)
        .map_err(|_| OverlayError::Backend("frame width exceeds i32::MAX".to_owned()))?;
    let height_i32 = i32::try_from(height)
        .map_err(|_| OverlayError::Backend("frame height exceeds i32::MAX".to_owned()))?;

    // SAFETY: Creates a 32-bit top-down DIB section, copies premultiplied BGRA pixels into it,
    // presents via `UpdateLayeredWindow`, and deterministically frees all GDI handles.
    unsafe {
        let screen_dc = GetDC(None);
        if screen_dc.is_invalid() {
            return Err(OverlayError::Backend("GetDC(NULL) failed".to_owned()));
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.is_invalid() {
            let _ = ReleaseDC(None, screen_dc);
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

        let mut bits_ptr: *mut core::ffi::c_void = ptr::null_mut();
        let dib = CreateDIBSection(
            mem_dc,
            &raw const bmi,
            DIB_RGB_COLORS,
            &raw mut bits_ptr,
            None,
            0,
        );
        let dib = match dib {
            Ok(bmp) if !bmp.is_invalid() && !bits_ptr.is_null() => bmp,
            Ok(bmp) => {
                if !bmp.is_invalid() {
                    let _ = DeleteObject(bmp);
                }
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err(OverlayError::Backend(
                    "CreateDIBSection returned null pixel buffer".to_owned(),
                ));
            }
            Err(err) => {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(None, screen_dc);
                return Err(OverlayError::Backend(format!(
                    "CreateDIBSection failed: {err}"
                )));
            }
        };

        ptr::copy_nonoverlapping(bgra.as_ptr(), bits_ptr.cast::<u8>(), bgra.len());

        let old_obj = SelectObject(mem_dc, dib);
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

        let update_res = UpdateLayeredWindow(
            hwnd,
            screen_dc,
            Some(&raw const dst_pt),
            Some(&raw const dst_size),
            mem_dc,
            Some(&raw const src_pt),
            COLORREF(0),
            Some(&raw const blend),
            ULW_ALPHA,
        );

        let _ = SelectObject(mem_dc, old_obj);
        let _ = DeleteObject(dib);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(None, screen_dc);

        update_res
            .map_err(|err| OverlayError::Backend(format!("UpdateLayeredWindow failed: {err}")))?;
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    }

    Ok(())
}

impl OverlayBackend for Win32OverlayBackend {
    fn backend_name(&self) -> &'static str {
        "win32-update-layered-window"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("Win32 overlay state poisoned".to_owned()))?;
        let frame = render_hud_scene(scene, guard.width, guard.height)?;
        update_click_through_style(guard.hwnd, scene.click_through);
        rgba_premul_to_bgra_premul_into(&frame.rgba_premul, &mut guard.scratch_bgra);
        if !guard.auto_hidden_for_capture {
            blit_layered_bgra(guard.hwnd, guard.width, guard.height, &guard.scratch_bgra)?;
        }
        Ok(())
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("Win32 overlay state poisoned".to_owned()))?;
        guard.scratch_bgra.fill(0);
        // SAFETY: Hides the owned layered overlay window.
        unsafe {
            let _ = ShowWindow(guard.hwnd, SW_HIDE);
        }
        Ok(())
    }
}
