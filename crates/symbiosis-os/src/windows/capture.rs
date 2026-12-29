//! Windows 10/11 capture driver:
//! - Persistent `ID3D11Device` + `IDXGIOutputDuplication` + reusable staging texture with last-frame
//!   caching on `DXGI_ERROR_WAIT_TIMEOUT` (so static desktops never degrade to un-tonemapped GDI).
//! - Explicit FP16 `RowPitch` bounds verification, `R10G10B10A2` / `RGBA8` / `BGRA8` support,
//!   and 65,536-entry [`HdrToSdrLut`] calibrated to `DISPLAYCONFIG_SDR_WHITE_LEVEL`.
//! - Visible top-level window enumeration (`EnumWindows` + executable name) for self-PID and
//!   password-manager vault blackout rects + pre-JPEG `IsPassword` (`+4 px`) BGRA blackout +
//!   64x40 box-averaged [`LumaGrid`] + masked JPEG encoding.

#![allow(unsafe_code)]

use std::mem::size_of;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use symbiosis_protocol::{ControlNode, FrameSignature, Rect};
use windows::Win32::Devices::Display::{
    DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL, DISPLAYCONFIG_DEVICE_INFO_HEADER,
    DISPLAYCONFIG_MODE_INFO, DISPLAYCONFIG_PATH_INFO, DISPLAYCONFIG_SDR_WHITE_LEVEL,
    DisplayConfigGetDeviceInfo, GetDisplayConfigBufferSizes, QDC_ONLY_ACTIVE_PATHS,
    QueryDisplayConfig,
};
use windows::Win32::Foundation::{BOOL, CloseHandle, HWND, LPARAM, RECT};
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_FORMAT_R8G8B8A8_UNORM_SRGB, DXGI_FORMAT_R10G10B10A2_UNORM,
    DXGI_FORMAT_R16G16B16A16_FLOAT,
};
use windows::Win32::Graphics::Dxgi::{
    DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, IDXGIDevice,
    IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, RGBQUAD, ReleaseDC, SRCCOPY,
    SelectObject,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible, SM_CXSCREEN, SM_CYSCREEN,
};
use windows::core::{Interface, PWSTR};

use crate::imaging::{
    HdrToSdrLut, LumaGrid, blackout_bgra_rects, encode_bgra_region_to_jpeg_scaled,
    encode_bgra_to_jpeg_scaled, should_exclude_window,
};
use crate::{CapturedFrame, OsError, password_blackout_rects};

/// Queries the active primary display's Windows SDR white level in nits (defaulting to `80.0` nits).
pub fn query_display_sdr_white_nits() -> f32 {
    let mut path_count = 0u32;
    let mut mode_count = 0u32;
    // SAFETY: Standard `GetDisplayConfigBufferSizes` / `QueryDisplayConfig` pattern.
    unsafe {
        if GetDisplayConfigBufferSizes(
            QDC_ONLY_ACTIVE_PATHS,
            &raw mut path_count,
            &raw mut mode_count,
        )
        .is_err()
            || path_count == 0
        {
            return 80.0;
        }
        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); path_count as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); mode_count as usize];
        if QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &raw mut path_count,
            paths.as_mut_ptr(),
            &raw mut mode_count,
            modes.as_mut_ptr(),
            None,
        )
        .is_err()
        {
            return 80.0;
        }
        if let Some(first) = paths.first() {
            let mut info = DISPLAYCONFIG_SDR_WHITE_LEVEL {
                header: DISPLAYCONFIG_DEVICE_INFO_HEADER {
                    r#type: DISPLAYCONFIG_DEVICE_INFO_GET_SDR_WHITE_LEVEL,
                    size: u32::try_from(size_of::<DISPLAYCONFIG_SDR_WHITE_LEVEL>()).unwrap_or(0),
                    adapterId: first.targetInfo.adapterId,
                    id: first.targetInfo.id,
                },
                SDRWhiteLevel: 1000,
            };
            if DisplayConfigGetDeviceInfo(&raw mut info.header) == 0 && info.SDRWhiteLevel >= 1000 {
                #[allow(clippy::cast_precision_loss)]
                let nits = (info.SDRWhiteLevel as f32 / 1000.0) * 80.0;
                return nits.clamp(80.0, 1000.0);
            }
        }
    }
    80.0
}

struct PersistentDxgi {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: Option<(D3D11_TEXTURE2D_DESC, ID3D11Texture2D)>,
    last_frame: Option<(u32, u32, Vec<u8>)>,
}

// SAFETY: Access to `PersistentDxgi` COM interfaces is strictly serialized via `Mutex`.
unsafe impl Send for PersistentDxgi {}

impl PersistentDxgi {
    fn create() -> Result<Self, OsError> {
        unsafe {
            let mut device_opt: Option<ID3D11Device> = None;
            let mut context_opt: Option<ID3D11DeviceContext> = None;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&raw mut device_opt),
                None,
                Some(&raw mut context_opt),
            )
            .map_err(|e| OsError::Driver(format!("D3D11CreateDevice failed: {e}")))?;

            let device = device_opt.ok_or_else(|| {
                OsError::Driver("D3D11CreateDevice returned no device".to_owned())
            })?;
            let context = context_opt.ok_or_else(|| {
                OsError::Driver("D3D11CreateDevice returned no context".to_owned())
            })?;

            let dxgi_device: IDXGIDevice = device
                .cast()
                .map_err(|e| OsError::Driver(format!("IDXGIDevice cast failed: {e}")))?;
            let adapter = dxgi_device
                .GetAdapter()
                .map_err(|e| OsError::Driver(format!("GetAdapter failed: {e}")))?;
            let output = adapter
                .EnumOutputs(0)
                .map_err(|e| OsError::Driver(format!("EnumOutputs(0) failed: {e}")))?;
            let output1: IDXGIOutput1 = output
                .cast()
                .map_err(|e| OsError::Driver(format!("IDXGIOutput1 cast failed: {e}")))?;
            let duplication = output1
                .DuplicateOutput(&device)
                .map_err(|e| OsError::Driver(format!("DuplicateOutput failed: {e}")))?;

            Ok(Self {
                device,
                context,
                duplication,
                staging: None,
                last_frame: None,
            })
        }
    }

    /// Acquires the next DXGI frame, reusing the staging texture and returning the cached
    /// last frame on `DXGI_ERROR_WAIT_TIMEOUT` (static desktop).
    fn capture_bgra(&mut self, lut: &HdrToSdrLut) -> Result<(u32, u32, Vec<u8>), OsError> {
        unsafe {
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource_opt: Option<IDXGIResource> = None;
            match self
                .duplication
                .AcquireNextFrame(50, &raw mut frame_info, &raw mut resource_opt)
            {
                Ok(()) => {}
                Err(err) if err.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    if let Some(cached) = &self.last_frame {
                        return Ok(cached.clone());
                    }
                    return Err(OsError::Driver(
                        "DXGI AcquireNextFrame timed out before first frame".to_owned(),
                    ));
                }
                Err(err) if err.code() == DXGI_ERROR_ACCESS_LOST => {
                    return Err(OsError::Driver("DXGI_ERROR_ACCESS_LOST".to_owned()));
                }
                Err(err) => {
                    return Err(OsError::Driver(format!("AcquireNextFrame failed: {err}")));
                }
            }

            let result = (|| -> Result<(u32, u32, Vec<u8>), OsError> {
                let resource = resource_opt.ok_or_else(|| {
                    OsError::Driver("AcquireNextFrame returned null resource".to_owned())
                })?;
                let tex: ID3D11Texture2D = resource
                    .cast()
                    .map_err(|e| OsError::Driver(format!("ID3D11Texture2D cast failed: {e}")))?;
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                tex.GetDesc(&raw mut desc);

                let need_new_staging = self.staging.as_ref().is_none_or(|(s_desc, _)| {
                    s_desc.Width != desc.Width
                        || s_desc.Height != desc.Height
                        || s_desc.Format != desc.Format
                });
                if need_new_staging {
                    let staging_desc = D3D11_TEXTURE2D_DESC {
                        Usage: D3D11_USAGE_STAGING,
                        BindFlags: 0,
                        CPUAccessFlags: u32::try_from(D3D11_CPU_ACCESS_READ.0).unwrap_or(0),
                        MiscFlags: 0,
                        ..desc
                    };
                    let mut staging_opt: Option<ID3D11Texture2D> = None;
                    self.device
                        .CreateTexture2D(&raw const staging_desc, None, Some(&raw mut staging_opt))
                        .map_err(|e| {
                            OsError::Driver(format!("CreateTexture2D(staging) failed: {e}"))
                        })?;
                    let staging_tex = staging_opt.ok_or_else(|| {
                        OsError::Driver("CreateTexture2D returned null".to_owned())
                    })?;
                    self.staging = Some((desc, staging_tex));
                }

                let (_, staging) = self
                    .staging
                    .as_ref()
                    .ok_or_else(|| OsError::Driver("missing DXGI staging texture".to_owned()))?;

                self.context.CopyResource(staging, &tex);

                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                self.context
                    .Map(staging, 0, D3D11_MAP_READ, 0, Some(&raw mut mapped))
                    .map_err(|e| {
                        OsError::Driver(format!("ID3D11DeviceContext::Map failed: {e}"))
                    })?;

                let out = copy_mapped_dxgi_pixels(&desc, &mapped, lut);
                self.context.Unmap(staging, 0);
                let pixels = out?;
                Ok((desc.Width, desc.Height, pixels))
            })();

            let _ = self.duplication.ReleaseFrame();
            if let Ok(ref frame) = result {
                self.last_frame = Some(frame.clone());
            }
            result
        }
    }
}

unsafe fn copy_mapped_dxgi_pixels(
    desc: &D3D11_TEXTURE2D_DESC,
    mapped: &D3D11_MAPPED_SUBRESOURCE,
    lut: &HdrToSdrLut,
) -> Result<Vec<u8>, OsError> {
    let width = desc.Width as usize;
    let height = desc.Height as usize;
    let dst_stride = width.saturating_mul(4);
    let mut out = vec![0u8; dst_stride.saturating_mul(height)];
    let src_pitch = mapped.RowPitch as usize;
    let src_base = mapped.pData.cast::<u8>();

    if src_base.is_null() {
        return Ok(out);
    }

    // SAFETY: Caller mapped `staging` with `D3D11_MAP_READ` for `height` rows of `src_pitch` bytes;
    // every branch explicitly checks `src_pitch` before calling `from_raw_parts`.
    unsafe {
        if desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT {
            let row_u16_count = width.saturating_mul(4);
            let required_pitch = row_u16_count.saturating_mul(2);
            if src_pitch < required_pitch {
                return Err(OsError::Driver(format!(
                    "DXGI FP16 RowPitch ({src_pitch}) smaller than required row bytes ({required_pitch})"
                )));
            }
            let mut row_f16 = vec![0u16; row_u16_count];
            for y in 0..height {
                let src_row = src_base.add(y.saturating_mul(src_pitch));
                let src_bytes = std::slice::from_raw_parts(src_row, required_pitch);
                for (slot, chunk) in row_f16.iter_mut().zip(src_bytes.chunks_exact(2)) {
                    *slot = u16::from_le_bytes([chunk[0], chunk[1]]);
                }
                let dst_row = &mut out[y * dst_stride..(y + 1) * dst_stride];
                lut.convert_fp16_rgba_to_bgra8(&row_f16, dst_row);
            }
        } else if desc.Format == DXGI_FORMAT_R10G10B10A2_UNORM {
            if src_pitch < dst_stride {
                return Err(OsError::Driver(format!(
                    "DXGI R10G10B10A2 RowPitch ({src_pitch}) smaller than required ({dst_stride})"
                )));
            }
            for y in 0..height {
                let src_row = src_base.add(y.saturating_mul(src_pitch));
                let src_slice = std::slice::from_raw_parts(src_row, dst_stride);
                let dst_row = &mut out[y * dst_stride..(y + 1) * dst_stride];
                for (src_px, dst_px) in src_slice.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    let word = u32::from_le_bytes([src_px[0], src_px[1], src_px[2], src_px[3]]);
                    let red = ((word & 0x3FF) >> 2) as u8;
                    let green = (((word >> 10) & 0x3FF) >> 2) as u8;
                    let blue = (((word >> 20) & 0x3FF) >> 2) as u8;
                    dst_px[0] = blue;
                    dst_px[1] = green;
                    dst_px[2] = red;
                    dst_px[3] = 255;
                }
            }
        } else if desc.Format == DXGI_FORMAT_R8G8B8A8_UNORM
            || desc.Format == DXGI_FORMAT_R8G8B8A8_UNORM_SRGB
        {
            let copy_len = dst_stride.min(src_pitch);
            for y in 0..height {
                let src_row = src_base.add(y.saturating_mul(src_pitch));
                let src_slice = std::slice::from_raw_parts(src_row, copy_len);
                let dst_row = &mut out[y * dst_stride..y * dst_stride + copy_len];
                for (src_px, dst_px) in src_slice.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    dst_px[0] = src_px[2];
                    dst_px[1] = src_px[1];
                    dst_px[2] = src_px[0];
                    dst_px[3] = 255;
                }
            }
        } else {
            let copy_len = dst_stride.min(src_pitch);
            for y in 0..height {
                let src_row = src_base.add(y.saturating_mul(src_pitch));
                let src_slice = std::slice::from_raw_parts(src_row, copy_len);
                let dst_row = &mut out[y * dst_stride..y * dst_stride + copy_len];
                dst_row.copy_from_slice(src_slice);
            }
        }
    }
    Ok(out)
}

/// Captures the primary display via Win32 GDI (`BitBlt` + `GetDIBits`) as a reliable fallback.
fn capture_gdi_bgra() -> Result<(u32, u32, Vec<u8>), OsError> {
    // SAFETY: Standard Win32 GDI screen capture with deterministic cleanup on every path.
    unsafe {
        let width_i32 = GetSystemMetrics(SM_CXSCREEN);
        let height_i32 = GetSystemMetrics(SM_CYSCREEN);
        if width_i32 <= 0 || height_i32 <= 0 {
            return Err(OsError::Driver(
                "Win32 GetSystemMetrics reported zero display dimensions".to_owned(),
            ));
        }
        let width = u32::try_from(width_i32).unwrap_or(1);
        let height = u32::try_from(height_i32).unwrap_or(1);

        let screen_dc = GetDC(None);
        if screen_dc.is_invalid() {
            return Err(OsError::Driver("GetDC(NULL) failed".to_owned()));
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        let bmp = CreateCompatibleBitmap(screen_dc, width_i32, height_i32);
        if mem_dc.is_invalid() || bmp.is_invalid() {
            if !bmp.is_invalid() {
                let _ = DeleteObject(bmp);
            }
            if !mem_dc.is_invalid() {
                let _ = DeleteDC(mem_dc);
            }
            let _ = ReleaseDC(None, screen_dc);
            return Err(OsError::Driver(
                "CreateCompatibleDC/Bitmap failed".to_owned(),
            ));
        }

        let old = SelectObject(mem_dc, bmp);
        let blit_ok = BitBlt(
            mem_dc, 0, 0, width_i32, height_i32, screen_dc, 0, 0, SRCCOPY,
        );

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: u32::try_from(size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
                biWidth: width_i32,
                biHeight: -height_i32, // Top-down BGRA
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            bmiColors: [RGBQUAD::default()],
        };
        let mut pixels = vec![
            0u8;
            (width as usize)
                .saturating_mul(height as usize)
                .saturating_mul(4)
        ];
        let scanlines = if blit_ok.is_ok() {
            GetDIBits(
                mem_dc,
                bmp,
                0,
                height,
                Some(pixels.as_mut_ptr().cast()),
                &raw mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(None, screen_dc);

        if scanlines == 0 {
            return Err(OsError::Driver(
                "Win32 GDI BitBlt/GetDIBits captured 0 scanlines".to_owned(),
            ));
        }
        Ok((width, height, pixels))
    }
}

pub(crate) fn query_process_exe_name(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return String::new();
        };
        let mut buf = vec![0u16; 512];
        let mut len = u32::try_from(buf.len()).unwrap_or(512);
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        )
        .is_ok();
        let _ = CloseHandle(handle);
        if !ok || len == 0 {
            return String::new();
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        std::path::Path::new(&full)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&full)
            .to_owned()
    }
}

fn foreground_window_meta() -> (String, String, String, u32) {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return (
                "hwnd:0".to_owned(),
                "WindowsDesktop".to_owned(),
                String::new(),
                0,
            );
        }
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
        let mut buf = [0u16; 256];
        let len = GetWindowTextW(hwnd, &mut buf);
        let title = if len > 0 {
            String::from_utf16_lossy(&buf[..usize::try_from(len).unwrap_or(0)])
        } else {
            "WindowsWindow".to_owned()
        };
        let exe_name = query_process_exe_name(pid);
        let app_name = if exe_name.is_empty() {
            title.clone()
        } else {
            exe_name
        };
        (format!("hwnd:{:#x}", hwnd.0 as usize), app_name, title, pid)
    }
}

/// Enumerates all visible top-level windows and returns bounding rects of self-PID or
/// password-manager vault windows so side-by-side vaults are blacked out before vision encoding.
fn collect_excluded_visible_window_rects() -> Vec<Rect> {
    struct EnumCtx {
        self_pid: u32,
        rects: Vec<Rect>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            if !IsWindowVisible(hwnd).as_bool() {
                return;
            }
            let ctx = &mut *(lparam.0 as *mut EnumCtx);
            let mut pid = 0u32;
            let _ = GetWindowThreadProcessId(hwnd, Some(&raw mut pid));
            let mut title_buf = [0u16; 256];
            let len = GetWindowTextW(hwnd, &mut title_buf);
            let title = if len > 0 {
                String::from_utf16_lossy(&title_buf[..usize::try_from(len).unwrap_or(0)])
            } else {
                String::new()
            };
            let exe_name = query_process_exe_name(pid);
            if should_exclude_window(pid, ctx.self_pid, &exe_name, &title) {
                let mut r = RECT::default();
                if GetWindowRect(hwnd, &raw mut r).is_ok() {
                    let w = u32::try_from(r.right.saturating_sub(r.left).max(0)).unwrap_or(0);
                    let h = u32::try_from(r.bottom.saturating_sub(r.top).max(0)).unwrap_or(0);
                    if w > 0 && h > 0 {
                        ctx.rects.push(Rect {
                            x: r.left,
                            y: r.top,
                            width: w,
                            height: h,
                        });
                    }
                }
            }
        }));
        BOOL(1)
    }

    let mut ctx = EnumCtx {
        self_pid: std::process::id(),
        rects: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&raw mut ctx as isize));
    }
    ctx.rects
}

struct MaskedWinCapture {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
    blackout_rects: Vec<Rect>,
    active_window_id: String,
    active_app_name: String,
    active_window_title: String,
}

/// Windows 10/11 persistent DXGI/GDI capture engine with calibrated 65,536-entry HDR LUT.
pub struct WindowsCapture {
    hdr_lut: HdrToSdrLut,
    dxgi: Mutex<Option<PersistentDxgi>>,
    epoch: AtomicU64,
    last_grid: Mutex<Option<LumaGrid>>,
}

impl Default for WindowsCapture {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsCapture {
    pub fn new() -> Self {
        let nits = query_display_sdr_white_nits();
        Self {
            hdr_lut: HdrToSdrLut::new(nits),
            dxgi: Mutex::new(None),
            epoch: AtomicU64::new(0),
            last_grid: Mutex::new(None),
        }
    }

    pub fn hdr_lut(&self) -> &HdrToSdrLut {
        &self.hdr_lut
    }

    fn acquire_raw_bgra(&self) -> Result<(u32, u32, Vec<u8>), OsError> {
        let mut guard = self
            .dxgi
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = PersistentDxgi::create().ok();
        }
        if let Some(dxgi) = guard.as_mut() {
            match dxgi.capture_bgra(&self.hdr_lut) {
                Ok(frame) => return Ok(frame),
                Err(OsError::Driver(ref msg)) if msg == "DXGI_ERROR_ACCESS_LOST" => {
                    *guard = PersistentDxgi::create().ok();
                    if let Some(recreated) = guard.as_mut()
                        && let Ok(frame) = recreated.capture_bgra(&self.hdr_lut)
                    {
                        return Ok(frame);
                    }
                }
                Err(_) => {}
            }
        }
        capture_gdi_bgra()
    }

    fn capture_masked_pixels(&self, controls: &[ControlNode]) -> Result<MaskedWinCapture, OsError> {
        let (width, height, mut pixels) = self.acquire_raw_bgra()?;
        let stride = (width as usize).saturating_mul(4);

        let (active_window_id, active_app_name, fg_title, fg_pid) = foreground_window_meta();
        let mut blackout_rects = password_blackout_rects(controls);
        blackout_rects.extend(collect_excluded_visible_window_rects());

        if should_exclude_window(fg_pid, std::process::id(), &active_app_name, &fg_title) {
            blackout_rects.push(Rect {
                x: 0,
                y: 0,
                width,
                height,
            });
        }

        blackout_bgra_rects(&mut pixels, width, height, stride, &blackout_rects);
        Ok(MaskedWinCapture {
            width,
            height,
            pixels,
            blackout_rects,
            active_window_id,
            active_app_name,
            active_window_title: fg_title,
        })
    }

    pub fn capture(&self, controls: &[ControlNode]) -> Result<CapturedFrame, OsError> {
        let cap = self.capture_masked_pixels(controls)?;
        let stride = (cap.width as usize).saturating_mul(4);
        let grid = LumaGrid::from_bgra(&cap.pixels, cap.width, cap.height, stride);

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
            monitor_bounds: Some(Rect {
                x: 0,
                y: 0,
                width: cap.width.max(1),
                height: cap.height.max(1),
            }),
            visible_windows: Vec::new(),
            all_visible_windows: Vec::new(),
        })
    }

    pub fn capture_masked_jpeg(&self, controls: &[ControlNode]) -> Result<Vec<u8>, OsError> {
        let cap = self.capture_masked_pixels(controls)?;
        let stride = (cap.width as usize).saturating_mul(4);
        encode_bgra_to_jpeg_scaled(&cap.pixels, cap.width, cap.height, stride, 1920, 75)
    }

    pub fn capture_masked_region_jpeg(
        &self,
        controls: &[ControlNode],
        region: Rect,
        max_width: u32,
        quality: u8,
    ) -> Result<Vec<u8>, OsError> {
        let cap = self.capture_masked_pixels(controls)?;
        let stride = (cap.width as usize).saturating_mul(4);
        encode_bgra_region_to_jpeg_scaled(
            &cap.pixels,
            cap.width,
            cap.height,
            stride,
            region,
            max_width,
            quality,
        )
    }

    pub fn capture_live_stream_jpeg(&self, controls: &[ControlNode]) -> Result<Vec<u8>, OsError> {
        let cap = self.capture_masked_pixels(controls)?;
        let stride = (cap.width as usize).saturating_mul(4);
        encode_bgra_to_jpeg_scaled(&cap.pixels, cap.width, cap.height, stride, 1024, 65)
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
