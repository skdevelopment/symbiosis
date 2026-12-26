//! Windows 10/11 capture driver:
//! - DXGI Desktop Duplication (`IDXGIOutputDuplication`) with automatic HDR FP16 scRGB-to-sRGB
//!   conversion via our 65,536-entry [`HdrToSdrLut`] calibrated to `DISPLAYCONFIG_SDR_WHITE_LEVEL`.
//! - Automatic GDI (`BitBlt` + `GetDIBits`) fallback for RDP/headless/session environments.
//! - Self-PID & password-manager window exclusion + pre-JPEG `IsPassword` (`+4 px`) BGRA blackout
//!   + 64x40 [`LumaGrid`] dirty-rect tracking.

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
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_R16G16B16A16_FLOAT;
use windows::Win32::Graphics::Dxgi::{
    DXGI_OUTDUPL_FRAME_INFO, IDXGIDevice, IDXGIOutput1, IDXGIResource,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, RGBQUAD, ReleaseDC, SRCCOPY,
    SelectObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetSystemMetrics, GetWindowTextW, GetWindowThreadProcessId, SM_CXSCREEN,
    SM_CYSCREEN,
};
use windows::core::Interface;

use crate::imaging::{HdrToSdrLut, LumaGrid, blackout_bgra_rects, should_exclude_window};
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

/// Captures a single BGRA8 frame via DXGI Desktop Duplication (handling FP16 HDR scRGB via `lut`).
fn capture_dxgi_bgra(lut: &HdrToSdrLut) -> Result<(u32, u32, Vec<u8>), OsError> {
    // SAFETY: Creates a D3D11 device + DXGI output duplication, copies one frame to a CPU staging
    // texture, converts FP16 scRGB if HDR, and unmaps/releases deterministically.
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

        let device = device_opt
            .ok_or_else(|| OsError::Driver("D3D11CreateDevice returned no device".to_owned()))?;
        let context = context_opt
            .ok_or_else(|| OsError::Driver("D3D11CreateDevice returned no context".to_owned()))?;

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

        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource_opt: Option<IDXGIResource> = None;
        duplication
            .AcquireNextFrame(50, &raw mut frame_info, &raw mut resource_opt)
            .map_err(|e| OsError::Driver(format!("AcquireNextFrame failed: {e}")))?;

        let result = (|| -> Result<(u32, u32, Vec<u8>), OsError> {
            let resource = resource_opt.ok_or_else(|| {
                OsError::Driver("AcquireNextFrame returned null resource".to_owned())
            })?;
            let tex: ID3D11Texture2D = resource
                .cast()
                .map_err(|e| OsError::Driver(format!("ID3D11Texture2D cast failed: {e}")))?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            tex.GetDesc(&raw mut desc);

            let staging_desc = D3D11_TEXTURE2D_DESC {
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: u32::try_from(D3D11_CPU_ACCESS_READ.0).unwrap_or(0),
                MiscFlags: 0,
                ..desc
            };
            let mut staging_opt: Option<ID3D11Texture2D> = None;
            device
                .CreateTexture2D(&raw const staging_desc, None, Some(&raw mut staging_opt))
                .map_err(|e| OsError::Driver(format!("CreateTexture2D(staging) failed: {e}")))?;
            let staging = staging_opt
                .ok_or_else(|| OsError::Driver("CreateTexture2D returned null".to_owned()))?;

            context.CopyResource(&staging, &tex);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&raw mut mapped))
                .map_err(|e| OsError::Driver(format!("ID3D11DeviceContext::Map failed: {e}")))?;

            let out = copy_mapped_dxgi_pixels(&desc, &mapped, lut);
            context.Unmap(&staging, 0);
            Ok((desc.Width, desc.Height, out))
        })();

        let _ = duplication.ReleaseFrame();
        result
    }
}

unsafe fn copy_mapped_dxgi_pixels(
    desc: &D3D11_TEXTURE2D_DESC,
    mapped: &D3D11_MAPPED_SUBRESOURCE,
    lut: &HdrToSdrLut,
) -> Vec<u8> {
    let w = desc.Width;
    let h = desc.Height;
    let dst_stride = (w as usize).saturating_mul(4);
    let mut out = vec![0u8; dst_stride.saturating_mul(h as usize)];
    let src_pitch = mapped.RowPitch as usize;
    let src_base = mapped.pData.cast::<u8>();

    if src_base.is_null() {
        return out;
    }

    // SAFETY: Caller mapped `staging` with `D3D11_MAP_READ` for `h` rows of `src_pitch` bytes.
    unsafe {
        if desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT {
            let row_u16_count = (w as usize).saturating_mul(4);
            let mut row_f16 = vec![0u16; row_u16_count];
            for y in 0..(h as usize) {
                let src_row = src_base.add(y.saturating_mul(src_pitch));
                let src_bytes =
                    std::slice::from_raw_parts(src_row, row_u16_count.saturating_mul(2));
                for (slot, chunk) in row_f16.iter_mut().zip(src_bytes.chunks_exact(2)) {
                    *slot = u16::from_le_bytes([chunk[0], chunk[1]]);
                }
                let dst_row = &mut out[y * dst_stride..(y + 1) * dst_stride];
                lut.convert_fp16_rgba_to_bgra8(&row_f16, dst_row);
            }
        } else {
            for y in 0..(h as usize) {
                let src_row = src_base.add(y.saturating_mul(src_pitch));
                let copy_len = dst_stride.min(src_pitch);
                let src_slice = std::slice::from_raw_parts(src_row, copy_len);
                let dst_row = &mut out[y * dst_stride..y * dst_stride + copy_len];
                dst_row.copy_from_slice(src_slice);
            }
        }
    }
    out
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

fn foreground_window_meta() -> (String, String, u32) {
    // SAFETY: Queries Win32 foreground HWND title and owning PID.
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return ("hwnd:0".to_owned(), "WindowsDesktop".to_owned(), 0);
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
        (format!("hwnd:{:#x}", hwnd.0 as usize), title, pid)
    }
}

/// Windows 10/11 DXGI/GDI capture engine with calibrated 65,536-entry HDR LUT.
pub struct WindowsCapture {
    hdr_lut: HdrToSdrLut,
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
            epoch: AtomicU64::new(0),
            last_grid: Mutex::new(None),
        }
    }

    pub fn hdr_lut(&self) -> &HdrToSdrLut {
        &self.hdr_lut
    }

    pub fn capture(&self, controls: &[ControlNode]) -> Result<CapturedFrame, OsError> {
        let (width, height, mut pixels) =
            capture_dxgi_bgra(&self.hdr_lut).or_else(|_| capture_gdi_bgra())?;
        let stride = (width as usize).saturating_mul(4);

        let (active_window_id, active_app_name, fg_pid) = foreground_window_meta();
        let mut blackout_rects = password_blackout_rects(controls);
        if should_exclude_window(
            fg_pid,
            std::process::id(),
            &active_app_name,
            &active_app_name,
        ) {
            blackout_rects.push(Rect {
                x: 0,
                y: 0,
                width,
                height,
            });
        }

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
