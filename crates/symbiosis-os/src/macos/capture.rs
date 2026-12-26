//! macOS 14+ `ScreenCaptureKit` / `CoreGraphics` capture driver with 64x40 Y-plane [`LumaGrid`],
//! self-PID & password-manager window exclusion, and pre-JPEG `+4 px` password blackout.

use std::ffi::c_void;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use symbiosis_protocol::{ControlNode, FrameSignature, Rect};

use crate::imaging::{LumaGrid, blackout_bgra_rects, should_exclude_window};
use crate::macos::ffi::{
    self, CFArrayCreate, CFArrayGetCount, CFArrayGetValueAtIndex, CFDataGetBytePtr,
    CFDataGetLength, CFDictionaryGetValue, CG_NULL_WINDOW_ID,
    CG_WINDOW_IMAGE_BOUNDS_IGNORE_FRAMING, CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
    CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY, CGDataProviderCopyData, CGDisplayBounds,
    CGDisplayCreateImage, CGImageGetBytesPerRow, CGImageGetDataProvider, CGImageGetHeight,
    CGImageGetWidth, CGImageRelease, CGMainDisplayID, CGPreflightScreenCaptureAccess,
    CGWindowListCopyWindowInfo, CGWindowListCreateImageFromArray, OwnedCf, cf_number_i32,
    cf_string, cf_string_to_rust,
};
use crate::{CapturedFrame, OsError, password_blackout_rects};

/// Window metadata collected from `CGWindowListCopyWindowInfo`.
#[derive(Debug, Clone)]
pub struct MacWindowInfo {
    pub window_id: u32,
    pub owner_pid: u32,
    pub layer: i32,
    pub owner_name: String,
    pub title: String,
    pub bounds: Rect,
}

/// Enumerates visible on-screen macOS windows ordered front-to-back.
#[allow(unsafe_code)]
pub fn enumerate_on_screen_windows() -> Vec<MacWindowInfo> {
    let mut result = Vec::new();
    // SAFETY: `CGWindowListCopyWindowInfo` returns a newly created `CFArrayRef` or null.
    let list_ptr = unsafe {
        CGWindowListCopyWindowInfo(
            CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
            CG_NULL_WINDOW_ID,
        )
    };
    let Some(list) = OwnedCf::new(list_ptr) else {
        return result;
    };

    let Some(k_num) = cf_string("kCGWindowNumber") else {
        return result;
    };
    let Some(k_pid) = cf_string("kCGWindowOwnerPID") else {
        return result;
    };
    let Some(k_layer) = cf_string("kCGWindowLayer") else {
        return result;
    };
    let Some(k_owner) = cf_string("kCGWindowOwnerName") else {
        return result;
    };
    let Some(k_name) = cf_string("kCGWindowName") else {
        return result;
    };
    let Some(k_bounds) = cf_string("kCGWindowBounds") else {
        return result;
    };
    let Some(k_x) = cf_string("X") else {
        return result;
    };
    let Some(k_y) = cf_string("Y") else {
        return result;
    };
    let Some(k_w) = cf_string("Width") else {
        return result;
    };
    let Some(k_h) = cf_string("Height") else {
        return result;
    };

    // SAFETY: `list` is a valid `CFArrayRef` of `CFDictionaryRef` entries.
    unsafe {
        let count = CFArrayGetCount(list.as_ptr());
        for idx in 0..count {
            let dict = CFArrayGetValueAtIndex(list.as_ptr(), idx);
            if dict.is_null() {
                continue;
            }
            let win_id = cf_number_i32(CFDictionaryGetValue(dict, k_num.as_ptr()))
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let owner_pid = cf_number_i32(CFDictionaryGetValue(dict, k_pid.as_ptr()))
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let layer = cf_number_i32(CFDictionaryGetValue(dict, k_layer.as_ptr())).unwrap_or(0);
            let owner_name =
                cf_string_to_rust(CFDictionaryGetValue(dict, k_owner.as_ptr())).unwrap_or_default();
            let title =
                cf_string_to_rust(CFDictionaryGetValue(dict, k_name.as_ptr())).unwrap_or_default();

            let bounds_dict = CFDictionaryGetValue(dict, k_bounds.as_ptr());
            let bounds = if bounds_dict.is_null() {
                Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                }
            } else {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                Rect {
                    x: ffi::cf_number_f64(CFDictionaryGetValue(bounds_dict, k_x.as_ptr()))
                        .unwrap_or(0.0) as i32,
                    y: ffi::cf_number_f64(CFDictionaryGetValue(bounds_dict, k_y.as_ptr()))
                        .unwrap_or(0.0) as i32,
                    width: ffi::cf_number_f64(CFDictionaryGetValue(bounds_dict, k_w.as_ptr()))
                        .unwrap_or(0.0)
                        .max(0.0) as u32,
                    height: ffi::cf_number_f64(CFDictionaryGetValue(bounds_dict, k_h.as_ptr()))
                        .unwrap_or(0.0)
                        .max(0.0) as u32,
                }
            };

            result.push(MacWindowInfo {
                window_id: win_id,
                owner_pid,
                layer,
                owner_name,
                title,
                bounds,
            });
        }
    }

    result
}

/// macOS screen capture engine excluding self-PID & password-manager windows.
pub struct MacOsCapture {
    sck_available: bool,
    epoch: AtomicU64,
    last_grid: Mutex<Option<LumaGrid>>,
}

impl Default for MacOsCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsCapture {
    pub fn new() -> Self {
        Self {
            sck_available: ffi::is_screencapturekit_available(),
            epoch: AtomicU64::new(0),
            last_grid: Mutex::new(None),
        }
    }

    pub fn is_screencapturekit_available(&self) -> bool {
        self.sck_available
    }

    #[allow(unsafe_code)]
    fn grab_composite_bgra(
        allowed_window_ids: &[*const c_void],
    ) -> Result<(u32, u32, usize, Vec<u8>), OsError> {
        // SAFETY: Captures composite `CGImageRef` excluding self-PID and vault windows; always released.
        unsafe {
            let main_display = CGMainDisplayID();
            let bounds = CGDisplayBounds(main_display);
            let image = if allowed_window_ids.is_empty() {
                CGDisplayCreateImage(main_display)
            } else {
                let len = isize::try_from(allowed_window_ids.len()).unwrap_or(0);
                let arr = CFArrayCreate(ptr::null(), allowed_window_ids.as_ptr(), len, ptr::null());
                let img = if arr.is_null() {
                    ptr::null_mut()
                } else {
                    let i = CGWindowListCreateImageFromArray(
                        bounds,
                        arr,
                        CG_WINDOW_IMAGE_BOUNDS_IGNORE_FRAMING,
                    );
                    ffi::CFRelease(arr);
                    i
                };
                if img.is_null() {
                    CGDisplayCreateImage(main_display)
                } else {
                    img
                }
            };

            if image.is_null() {
                return Err(OsError::Driver(
                    "macOS ScreenCaptureKit/CoreGraphics returned null CGImage".to_owned(),
                ));
            }

            let w = u32::try_from(CGImageGetWidth(image)).unwrap_or(0);
            let h = u32::try_from(CGImageGetHeight(image)).unwrap_or(0);
            let stride = CGImageGetBytesPerRow(image);
            let provider = CGImageGetDataProvider(image);
            let data = if provider.is_null() {
                None
            } else {
                OwnedCf::new(CGDataProviderCopyData(provider))
            };
            CGImageRelease(image);

            let Some(cf_data) = data else {
                return Err(OsError::Driver(
                    "failed to copy pixel data from CGImage".to_owned(),
                ));
            };
            let byte_len = usize::try_from(CFDataGetLength(cf_data.as_ptr())).unwrap_or(0);
            let ptr_bytes = CFDataGetBytePtr(cf_data.as_ptr());
            let buf = if ptr_bytes.is_null() || byte_len == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(ptr_bytes, byte_len).to_vec()
            };
            Ok((w, h, stride, buf))
        }
    }

    /// Captures the main display excluding self-PID and password-manager windows, applies
    /// `+4 px` password blackout to raw BGRA pixels, and downsamples via 64x40 [`LumaGrid`].
    #[allow(unsafe_code)]
    pub fn capture(&self, controls: &[ControlNode]) -> Result<CapturedFrame, OsError> {
        // SAFETY: `CGPreflightScreenCaptureAccess` checks TCC screen recording entitlement without prompting.
        let permitted = unsafe { CGPreflightScreenCaptureAccess() };
        if !permitted {
            return Err(OsError::PermissionDenied(
                "macOS Screen Recording permission not granted (enable in System Settings -> Privacy & Security -> Screen Recording)".to_owned(),
            ));
        }

        let self_pid = std::process::id();
        let windows = enumerate_on_screen_windows();
        let active_win = windows
            .iter()
            .find(|w| w.layer == 0 && w.owner_pid != self_pid && !w.owner_name.is_empty());

        let allowed_window_ids: Vec<*const c_void> = windows
            .iter()
            .filter(|w| !should_exclude_window(w.owner_pid, self_pid, &w.owner_name, &w.title))
            .map(|w| w.window_id as usize as *const c_void)
            .collect();

        let (width, height, stride, mut pixels) = Self::grab_composite_bgra(&allowed_window_ids)?;

        let blackout_rects = password_blackout_rects(controls);
        blackout_bgra_rects(&mut pixels, width, height, stride, &blackout_rects);
        let grid = LumaGrid::from_bgra(&pixels, width, height, stride);

        let dirty_rects = {
            let mut prev = self
                .last_grid
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dirty = prev
                .as_ref()
                .map(|p| grid.dirty_rects(p, width, height, 6))
                .unwrap_or_default();
            *prev = Some(grid.clone());
            dirty
        };

        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let (active_window_id, active_app_name) = match active_win {
            Some(w) => (format!("cg:{}", w.window_id), w.owner_name.clone()),
            None => ("cg:0".to_owned(), "macOS".to_owned()),
        };

        Ok(CapturedFrame {
            signature: FrameSignature {
                epoch,
                width,
                height,
                pixel_hash: grid.sha256_hex(),
                dirty_rects,
                captured_at_ms: unix_now_ms(),
            },
            blackout_rects,
            active_window_id,
            active_app_name,
        })
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
