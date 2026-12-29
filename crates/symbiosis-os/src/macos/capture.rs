//! macOS `CoreGraphics` capture driver with 64x40 Y-plane [`LumaGrid`],
//! self-PID & password-manager window exclusion (fail-closed!), Retina-scaled pre-JPEG
//! `+4 px` password blackout, and masked JPEG encoding.

use std::ffi::c_void;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use symbiosis_protocol::{ControlNode, FrameSignature, Rect};

use crate::imaging::{
    LumaGrid, blackout_bgra_rects, encode_bgra_region_to_jpeg_scaled, encode_bgra_to_jpeg_scaled,
    should_exclude_window,
};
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
use crate::{CapturedFrame, OsError, VisibleWindowBounds, password_blackout_rects};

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

/// Scales logical `AXUIElement` blackout rectangles into physical Retina pixel coordinates
/// relative to the captured display's logical origin.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn scale_logical_rects_to_backing_pixels(
    rects: &[Rect],
    display_origin_x: f64,
    display_origin_y: f64,
    scale_x: f64,
    scale_y: f64,
) -> Vec<Rect> {
    let sx = if scale_x.is_finite() && scale_x > 0.0 {
        scale_x
    } else {
        1.0
    };
    let sy = if scale_y.is_finite() && scale_y > 0.0 {
        scale_y
    } else {
        1.0
    };
    rects
        .iter()
        .map(|r| Rect {
            x: ((f64::from(r.x) - display_origin_x) * sx).floor() as i32,
            y: ((f64::from(r.y) - display_origin_y) * sy).floor() as i32,
            width: ((f64::from(r.width) * sx).ceil().max(0.0)) as u32,
            height: ((f64::from(r.height) * sy).ceil().max(0.0)) as u32,
        })
        .collect()
}

struct RawMacCapture {
    width: u32,
    height: u32,
    stride: usize,
    pixels: Vec<u8>,
    origin_x: f64,
    origin_y: f64,
    logical_width: u32,
    logical_height: u32,
    scale_x: f64,
    scale_y: f64,
}

struct MaskedMacCapture {
    width: u32,
    height: u32,
    stride: usize,
    pixels: Vec<u8>,
    blackout_rects: Vec<Rect>,
    active_window_id: String,
    active_app_name: String,
    active_window_title: String,
    monitor_bounds: Rect,
    scale_x: f64,
    scale_y: f64,
    visible_windows: Vec<VisibleWindowBounds>,
}

/// macOS screen capture engine excluding self-PID & password-manager windows fail-closed.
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

    /// Captures the main display excluding self-PID and vault windows.
    ///
    /// Security invariant (C7): NEVER falls back to unfiltered `CGDisplayCreateImage` when
    /// excluded windows exist — fails closed with a solid black frame or explicit error so
    /// password-manager vaults and Symbiosis's own windows can never leak in clear pixels!
    #[allow(unsafe_code, clippy::too_many_lines)]
    fn grab_composite_bgra(
        allowed_window_ids: &[*const c_void],
        has_excluded_windows: bool,
    ) -> Result<RawMacCapture, OsError> {
        // SAFETY: Captures composite `CGImageRef` excluding self-PID and vault windows; always released.
        unsafe {
            let main_display = CGMainDisplayID();
            let bounds = CGDisplayBounds(main_display);
            let logical_w = bounds.size.width.max(1.0);
            let logical_h = bounds.size.height.max(1.0);

            if allowed_window_ids.is_empty() && has_excluded_windows {
                // Every on-screen window is excluded (e.g. fullscreen 1Password/Bitwarden).
                // Fail closed with a solid black BGRA buffer.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let w = logical_w.round().max(1.0) as u32;
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let h = logical_h.round().max(1.0) as u32;
                let stride = (w as usize).saturating_mul(4);
                let mut black = vec![0u8; stride.saturating_mul(h as usize)];
                for px in black.chunks_exact_mut(4) {
                    px[3] = 255;
                }
                return Ok(RawMacCapture {
                    width: w,
                    height: h,
                    stride,
                    pixels: black,
                    origin_x: bounds.origin.x,
                    origin_y: bounds.origin.y,
                    logical_width: w,
                    logical_height: h,
                    scale_x: 1.0,
                    scale_y: 1.0,
                });
            }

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
                    if has_excluded_windows {
                        return Err(OsError::Driver(
                            "macOS filtered CGWindowListCreateImageFromArray failed while excluded vault windows are present; refusing unfiltered capture fallback"
                                .to_owned(),
                        ));
                    }
                    CGDisplayCreateImage(main_display)
                } else {
                    img
                }
            };

            if image.is_null() {
                return Err(OsError::Driver(
                    "macOS CoreGraphics capture returned null CGImage".to_owned(),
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
            let scale_x = f64::from(w) / logical_w;
            let scale_y = f64::from(h) / logical_h;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let logical_width = logical_w.round().max(1.0) as u32;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let logical_height = logical_h.round().max(1.0) as u32;
            Ok(RawMacCapture {
                width: w,
                height: h,
                stride,
                pixels: buf,
                origin_x: bounds.origin.x,
                origin_y: bounds.origin.y,
                logical_width,
                logical_height,
                scale_x,
                scale_y,
            })
        }
    }

    #[allow(unsafe_code)]
    fn capture_masked_pixels(controls: &[ControlNode]) -> Result<MaskedMacCapture, OsError> {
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

        let mut has_excluded_windows = false;
        let mut allowed_window_ids: Vec<*const c_void> = Vec::with_capacity(windows.len());
        for w in &windows {
            if should_exclude_window(w.owner_pid, self_pid, &w.owner_name, &w.title) {
                has_excluded_windows = true;
            } else {
                allowed_window_ids.push(w.window_id as usize as *const c_void);
            }
        }

        let mut raw = Self::grab_composite_bgra(&allowed_window_ids, has_excluded_windows)?;

        let logical_blackout = password_blackout_rects(controls);
        let scaled_blackout = scale_logical_rects_to_backing_pixels(
            &logical_blackout,
            raw.origin_x,
            raw.origin_y,
            raw.scale_x,
            raw.scale_y,
        );
        blackout_bgra_rects(
            &mut raw.pixels,
            raw.width,
            raw.height,
            raw.stride,
            &scaled_blackout,
        );

        let (active_window_id, active_app_name, active_window_title) = match active_win {
            Some(w) => (
                format!("cg:{}:pid:{}", w.window_id, w.owner_pid),
                w.owner_name.clone(),
                w.title.clone(),
            ),
            None => ("cg:0".to_owned(), "macOS".to_owned(), String::new()),
        };

        let focused_window_num = active_win.map(|w| w.window_id);
        let visible_windows: Vec<VisibleWindowBounds> = windows
            .iter()
            .filter(|w| {
                w.layer == 0
                    && w.bounds.width > 0
                    && w.bounds.height > 0
                    && !should_exclude_window(w.owner_pid, self_pid, &w.owner_name, &w.title)
            })
            .take(16)
            .map(|w| VisibleWindowBounds {
                app_name: w.owner_name.clone(),
                title: w.title.clone(),
                bounds: w.bounds,
                focused: Some(w.window_id) == focused_window_num,
                monitor_name: None,
                monitor_bounds: None,
            })
            .collect();

        #[allow(clippy::cast_possible_truncation)]
        let monitor_bounds = Rect {
            x: raw.origin_x.round() as i32,
            y: raw.origin_y.round() as i32,
            width: raw.logical_width.max(1),
            height: raw.logical_height.max(1),
        };

        Ok(MaskedMacCapture {
            width: raw.width,
            height: raw.height,
            stride: raw.stride,
            pixels: raw.pixels,
            blackout_rects: logical_blackout,
            active_window_id,
            active_app_name,
            active_window_title,
            monitor_bounds,
            scale_x: raw.scale_x,
            scale_y: raw.scale_y,
            visible_windows,
        })
    }

    /// Captures the main display excluding self-PID and password-manager windows, applies
    /// Retina-scaled `+4 px` password blackout to raw BGRA pixels, and downsamples via 64x40 [`LumaGrid`].
    pub fn capture(&self, controls: &[ControlNode]) -> Result<CapturedFrame, OsError> {
        let cap = Self::capture_masked_pixels(controls)?;
        let grid = LumaGrid::from_bgra(&cap.pixels, cap.width, cap.height, cap.stride);

        let dirty_rects = {
            let mut prev = self
                .last_grid
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dirty = prev
                .as_ref()
                .map(|p| grid.dirty_rects(p, cap.width, cap.height, 6))
                .unwrap_or_default();
            *prev = Some(grid.clone());
            dirty
        };

        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(CapturedFrame {
            signature: FrameSignature {
                epoch,
                width: cap.width,
                height: cap.height,
                pixel_hash: grid.sha256_hex(),
                dirty_rects,
                captured_at_ms: unix_now_ms(),
            },
            blackout_rects: cap.blackout_rects,
            active_window_id: cap.active_window_id,
            active_app_name: cap.active_app_name,
            active_window_title: cap.active_window_title,
            monitor_name: None,
            monitor_bounds: Some(cap.monitor_bounds),
            all_visible_windows: cap.visible_windows.clone(),
            visible_windows: cap.visible_windows,
        })
    }

    /// Captures a password- and vault-blacked-out JPEG screenshot (`<= 1920px` Q75) for
    /// multimodal planners and `GuiGrounder`.
    pub fn capture_masked_jpeg(&self, controls: &[ControlNode]) -> Result<Vec<u8>, OsError> {
        let cap = Self::capture_masked_pixels(controls)?;
        encode_bgra_to_jpeg_scaled(&cap.pixels, cap.width, cap.height, cap.stride, 1920, 75)
    }

    /// Captures a cropped password- and vault-blacked-out JPEG screenshot for a logical region.
    pub fn capture_masked_region_jpeg(
        &self,
        controls: &[ControlNode],
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Vec<u8>, OsError> {
        let cap = Self::capture_masked_pixels(controls)?;
        let phys = scale_logical_rects_to_backing_pixels(
            &[region],
            f64::from(cap.monitor_bounds.x),
            f64::from(cap.monitor_bounds.y),
            cap.scale_x,
            cap.scale_y,
        )[0];
        encode_bgra_region_to_jpeg_scaled(
            &cap.pixels,
            cap.width,
            cap.height,
            cap.stride,
            phys,
            max_width,
            quality,
        )
    }

    /// Captures a compact password- and vault-blacked-out JPEG (`<= 1024px` Q65) for live
    /// full-duplex WebSocket streaming.
    pub fn capture_live_stream_jpeg(&self, controls: &[ControlNode]) -> Result<Vec<u8>, OsError> {
        let cap = Self::capture_masked_pixels(controls)?;
        encode_bgra_to_jpeg_scaled(&cap.pixels, cap.width, cap.height, cap.stride, 1024, 65)
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
