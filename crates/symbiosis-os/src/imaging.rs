//! Cross-platform capture imaging utilities:
//! - 64x40 Y-plane [`LumaGrid`] fast downsampler & dirty-rect differ
//! - 65,536-entry FP16 scRGB-to-sRGB [`HdrToSdrLut`] calibrated to display SDR white level
//! - Pre-JPEG `IsPassword` (+4 px) BGRA/RGBA blackout painter
//! - Self-PID & password-manager vault window exclusion matcher

use jpeg_encoder::{ColorType as JpegColorType, Encoder as JpegEncoder};
use sha2::{Digest, Sha256};
use symbiosis_protocol::{DirtyRect, Rect};

use crate::OsError;

/// Fixed horizontal resolution of the fast Y-plane comparison grid.
pub const LUMA_GRID_WIDTH: usize = 64;
/// Fixed vertical resolution of the fast Y-plane comparison grid.
pub const LUMA_GRID_HEIGHT: usize = 40;
/// Total cell count (`64 * 40 = 2560`).
pub const LUMA_GRID_LEN: usize = LUMA_GRID_WIDTH * LUMA_GRID_HEIGHT;

/// Known password-manager and secret-vault application identifiers excluded from screen capture.
const EXCLUDED_VAULT_APPS: &[&str] = &[
    "1password",
    "bitwarden",
    "keepassxc",
    "keepass",
    "keychain access",
    "passwords",
    "dashlane",
    "lastpass",
    "proton pass",
    "protonpass",
    "enpass",
    "nordpass",
    "roboform",
    "seahorse",
    "gnome-keyring",
    "kwalletmanager",
    "buttercup",
    "authy",
    "yubico authenticator",
];

/// Returns `true` if `app_name` or `window_title` belongs to a known password manager or vault.
pub fn is_excluded_vault_window(app_name: &str, window_title: &str) -> bool {
    let app_lower = app_name.to_ascii_lowercase();
    let title_lower = window_title.to_ascii_lowercase();
    EXCLUDED_VAULT_APPS
        .iter()
        .any(|needle| app_lower.contains(needle) || title_lower.contains(needle))
}

/// Returns `true` if a window should be excluded from screen capture because it belongs
/// to the current Symbiosis process (`self_pid`) or a known password-manager vault.
pub fn should_exclude_window(
    window_pid: u32,
    self_pid: u32,
    app_name: &str,
    window_title: &str,
) -> bool {
    (window_pid != 0 && window_pid == self_pid) || is_excluded_vault_window(app_name, window_title)
}

/// Compact 64x40 Y-plane luma thumbnail used for sub-millisecond dirty-rect detection,
/// frame hashing, and TOCTOU pixel-diff checks across all 3 OS capture drivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LumaGrid {
    cells: [u8; LUMA_GRID_LEN],
}

impl Default for LumaGrid {
    fn default() -> Self {
        Self {
            cells: [0u8; LUMA_GRID_LEN],
        }
    }
}

impl LumaGrid {
    /// Constructs a [`LumaGrid`] from raw 64x40 luma bytes.
    pub fn from_cells(cells: [u8; LUMA_GRID_LEN]) -> Self {
        Self { cells }
    }

    /// Returns the raw 64x40 Y-plane slice.
    pub fn as_slice(&self) -> &[u8; LUMA_GRID_LEN] {
        &self.cells
    }

    /// Downsamples a packed BGRA8 pixel buffer into a 64x40 BT.709 Y-plane grid.
    pub fn from_bgra(pixels: &[u8], width: u32, height: u32, stride_bytes: usize) -> Self {
        Self::from_packed_4ch(pixels, width, height, stride_bytes, 2, 1, 0)
    }

    /// Downsamples a packed RGBA8 pixel buffer into a 64x40 BT.709 Y-plane grid.
    pub fn from_rgba(pixels: &[u8], width: u32, height: u32, stride_bytes: usize) -> Self {
        Self::from_packed_4ch(pixels, width, height, stride_bytes, 0, 1, 2)
    }

    /// Downsamples a packed RGB8 pixel buffer (e.g. `grim` PPM output) into a 64x40 Y-plane grid
    /// using 4x4 box-averaging per cell so small UI/TOCTOU edits do not slip between sample points.
    pub fn from_rgb(pixels: &[u8], width: u32, height: u32) -> Self {
        let mut cells = [0u8; LUMA_GRID_LEN];
        let w = width as usize;
        let h = height as usize;
        if w == 0 || h == 0 || pixels.len() < w.saturating_mul(h).saturating_mul(3) {
            return Self { cells };
        }
        let stride = w * 3;
        for gy in 0..LUMA_GRID_HEIGHT {
            let y0 = (gy * h) / LUMA_GRID_HEIGHT;
            let y1 = (((gy + 1) * h) / LUMA_GRID_HEIGHT).max(y0 + 1).min(h);
            let cell_h = y1 - y0;
            let row_samples = cell_h.min(4);
            for gx in 0..LUMA_GRID_WIDTH {
                let x0 = (gx * w) / LUMA_GRID_WIDTH;
                let x1 = (((gx + 1) * w) / LUMA_GRID_WIDTH).max(x0 + 1).min(w);
                let cell_w = x1 - x0;
                let col_samples = cell_w.min(4);

                let mut sum = 0u32;
                let mut count = 0u32;
                for iy in 0..row_samples {
                    let sy = (y0 + ((2 * iy + 1) * cell_h) / (2 * row_samples)).min(h - 1);
                    let row_off = sy * stride;
                    for ix in 0..col_samples {
                        let sx = (x0 + ((2 * ix + 1) * cell_w) / (2 * col_samples)).min(w - 1);
                        let off = row_off + sx * 3;
                        sum += u32::from(bt709_luma(pixels[off], pixels[off + 1], pixels[off + 2]));
                        count += 1;
                    }
                }
                #[allow(clippy::cast_possible_truncation)]
                {
                    cells[gy * LUMA_GRID_WIDTH + gx] =
                        (sum + count / 2).checked_div(count).unwrap_or(0) as u8;
                }
            }
        }
        Self { cells }
    }

    /// Downsamples an 8-bit single-channel Y-plane buffer (e.g., `ScreenCaptureKit` YCbCr plane 0)
    /// into a 64x40 grid using 4x4 box-averaging per cell.
    pub fn from_y_plane(y_plane: &[u8], width: u32, height: u32, stride_bytes: usize) -> Self {
        let mut cells = [0u8; LUMA_GRID_LEN];
        let w = width as usize;
        let h = height as usize;
        if w == 0 || h == 0 || stride_bytes < w || y_plane.is_empty() {
            return Self { cells };
        }
        for gy in 0..LUMA_GRID_HEIGHT {
            let y0 = (gy * h) / LUMA_GRID_HEIGHT;
            let y1 = (((gy + 1) * h) / LUMA_GRID_HEIGHT).max(y0 + 1).min(h);
            let cell_h = y1 - y0;
            let row_samples = cell_h.min(4);
            for gx in 0..LUMA_GRID_WIDTH {
                let x0 = (gx * w) / LUMA_GRID_WIDTH;
                let x1 = (((gx + 1) * w) / LUMA_GRID_WIDTH).max(x0 + 1).min(w);
                let cell_w = x1 - x0;
                let col_samples = cell_w.min(4);

                let mut sum = 0u32;
                let mut count = 0u32;
                for iy in 0..row_samples {
                    let sy = (y0 + ((2 * iy + 1) * cell_h) / (2 * row_samples)).min(h - 1);
                    let row_off = sy.saturating_mul(stride_bytes);
                    if row_off >= y_plane.len() {
                        continue;
                    }
                    for ix in 0..col_samples {
                        let sx = (x0 + ((2 * ix + 1) * cell_w) / (2 * col_samples)).min(w - 1);
                        if let Some(&luma) = y_plane.get(row_off + sx) {
                            sum += u32::from(luma);
                            count += 1;
                        }
                    }
                }
                #[allow(clippy::cast_possible_truncation)]
                {
                    cells[gy * LUMA_GRID_WIDTH + gx] =
                        (sum + count / 2).checked_div(count).unwrap_or(0) as u8;
                }
            }
        }
        Self { cells }
    }

    fn from_packed_4ch(
        pixels: &[u8],
        width: u32,
        height: u32,
        stride_bytes: usize,
        r_idx: usize,
        g_idx: usize,
        b_idx: usize,
    ) -> Self {
        let mut cells = [0u8; LUMA_GRID_LEN];
        let width_px = width as usize;
        let height_px = height as usize;
        let min_stride = width_px.saturating_mul(4);
        if width_px == 0 || height_px == 0 || stride_bytes < min_stride || pixels.is_empty() {
            return Self { cells };
        }

        for gy in 0..LUMA_GRID_HEIGHT {
            let y0 = (gy * height_px) / LUMA_GRID_HEIGHT;
            let y1 = (((gy + 1) * height_px) / LUMA_GRID_HEIGHT)
                .max(y0 + 1)
                .min(height_px);
            let cell_h = y1 - y0;
            let row_samples = cell_h.min(4);
            for gx in 0..LUMA_GRID_WIDTH {
                let x0 = (gx * width_px) / LUMA_GRID_WIDTH;
                let x1 = (((gx + 1) * width_px) / LUMA_GRID_WIDTH)
                    .max(x0 + 1)
                    .min(width_px);
                let cell_w = x1 - x0;
                let col_samples = cell_w.min(4);

                let mut sum = 0u32;
                let mut count = 0u32;
                for iy in 0..row_samples {
                    let sy = (y0 + ((2 * iy + 1) * cell_h) / (2 * row_samples)).min(height_px - 1);
                    let row_off = sy.saturating_mul(stride_bytes);
                    if row_off.saturating_add(min_stride) > pixels.len() {
                        continue;
                    }
                    for ix in 0..col_samples {
                        let sx =
                            (x0 + ((2 * ix + 1) * cell_w) / (2 * col_samples)).min(width_px - 1);
                        let off = row_off + sx * 4;
                        let red = pixels[off + r_idx];
                        let green = pixels[off + g_idx];
                        let blue = pixels[off + b_idx];
                        sum += u32::from(bt709_luma(red, green, blue));
                        count += 1;
                    }
                }
                #[allow(clippy::cast_possible_truncation)]
                {
                    cells[gy * LUMA_GRID_WIDTH + gx] =
                        (sum + count / 2).checked_div(count).unwrap_or(0) as u8;
                }
            }
        }
        Self { cells }
    }

    /// Fraction of grid cells differing by more than `delta_threshold` luma levels (`0.0..=1.0`).
    pub fn diff_ratio(&self, other: &Self, delta_threshold: u8) -> f32 {
        let changed = self
            .cells
            .iter()
            .zip(other.cells.iter())
            .filter(|&(&a, &b)| a.abs_diff(b) > delta_threshold)
            .count();
        #[allow(clippy::cast_precision_loss)]
        {
            (changed as f32) / (LUMA_GRID_LEN as f32)
        }
    }

    /// Computes a compact bounding [`DirtyRect`] list in full-frame pixel coordinates
    /// for cells whose luma changed beyond `delta_threshold`.
    pub fn dirty_rects(
        &self,
        previous: &Self,
        frame_width: u32,
        frame_height: u32,
        delta_threshold: u8,
    ) -> Vec<DirtyRect> {
        if frame_width == 0 || frame_height == 0 {
            return Vec::new();
        }
        let mut min_x = LUMA_GRID_WIDTH;
        let mut min_y = LUMA_GRID_HEIGHT;
        let mut max_x = 0usize;
        let mut max_y = 0usize;
        let mut changed_cells = 0u32;

        for gy in 0..LUMA_GRID_HEIGHT {
            for gx in 0..LUMA_GRID_WIDTH {
                let idx = gy * LUMA_GRID_WIDTH + gx;
                if self.cells[idx].abs_diff(previous.cells[idx]) > delta_threshold {
                    min_x = min_x.min(gx);
                    min_y = min_y.min(gy);
                    max_x = max_x.max(gx);
                    max_y = max_y.max(gy);
                    changed_cells = changed_cells.saturating_add(1);
                }
            }
        }

        if changed_cells == 0 {
            return Vec::new();
        }

        let cell_w = u64::from(frame_width);
        let cell_h = u64::from(frame_height);
        let x0 = u32::try_from((min_x as u64 * cell_w) / LUMA_GRID_WIDTH as u64).unwrap_or(0);
        let y0 = u32::try_from((min_y as u64 * cell_h) / LUMA_GRID_HEIGHT as u64).unwrap_or(0);
        let x1 = u32::try_from(((max_x + 1) as u64 * cell_w).div_ceil(LUMA_GRID_WIDTH as u64))
            .unwrap_or(frame_width)
            .min(frame_width);
        let y1 = u32::try_from(((max_y + 1) as u64 * cell_h).div_ceil(LUMA_GRID_HEIGHT as u64))
            .unwrap_or(frame_height)
            .min(frame_height);

        let pixels_per_cell =
            (u64::from(frame_width) * u64::from(frame_height)).div_ceil(LUMA_GRID_LEN as u64);
        let approx_pixels = u32::try_from(u64::from(changed_cells).saturating_mul(pixels_per_cell))
            .unwrap_or(u32::MAX);

        vec![DirtyRect {
            bounds: Rect {
                x: i32::try_from(x0).unwrap_or(i32::MAX),
                y: i32::try_from(y0).unwrap_or(i32::MAX),
                width: x1.saturating_sub(x0).max(1),
                height: y1.saturating_sub(y0).max(1),
            },
            changed_pixels: approx_pixels,
        }]
    }

    /// Computes a deterministic SHA-256 hex fingerprint of the 64x40 grid.
    pub fn sha256_hex(&self) -> String {
        let digest = Sha256::digest(self.cells);
        let mut out = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }
}

#[inline]
fn bt709_luma(r: u8, g: u8, b: u8) -> u8 {
    // BT.709 integer approximation: 0.2126 R + 0.7152 G + 0.0722 B
    // (54*R + 183*G + 19*B + 128) >> 8
    let sum = 54u32 * u32::from(r) + 183u32 * u32::from(g) + 19u32 * u32::from(b) + 128;
    #[allow(clippy::cast_possible_truncation)]
    {
        (sum >> 8) as u8
    }
}

/// Fills every rectangle in `blackout_rects` with solid opaque black (`BGRA = [0, 0, 0, 255]`)
/// directly in the raw frame buffer before JPEG encoding or vision transmission.
pub fn blackout_bgra_rects(
    pixels: &mut [u8],
    width: u32,
    height: u32,
    stride_bytes: usize,
    blackout_rects: &[Rect],
) {
    blackout_4ch_rects(pixels, width, height, stride_bytes, blackout_rects);
}

/// Fills every rectangle in `blackout_rects` with solid opaque black (`RGBA = [0, 0, 0, 255]`)
/// directly in the raw frame buffer before JPEG encoding or vision transmission.
pub fn blackout_rgba_rects(
    pixels: &mut [u8],
    width: u32,
    height: u32,
    stride_bytes: usize,
    blackout_rects: &[Rect],
) {
    blackout_4ch_rects(pixels, width, height, stride_bytes, blackout_rects);
}

fn blackout_4ch_rects(
    pixels: &mut [u8],
    width: u32,
    height: u32,
    stride_bytes: usize,
    blackout_rects: &[Rect],
) {
    let w = i64::from(width);
    let h = i64::from(height);
    if w <= 0 || h <= 0 || stride_bytes < (width as usize).saturating_mul(4) {
        return;
    }

    for rect in blackout_rects {
        let x0 = i64::from(rect.x).clamp(0, w);
        let y0 = i64::from(rect.y).clamp(0, h);
        let x1 = i64::from(rect.x)
            .saturating_add(i64::from(rect.width))
            .clamp(0, w);
        let y1 = i64::from(rect.y)
            .saturating_add(i64::from(rect.height))
            .clamp(0, h);
        if x1 <= x0 || y1 <= y0 {
            continue;
        }

        let Ok(ux0) = usize::try_from(x0) else {
            continue;
        };
        let Ok(ux1) = usize::try_from(x1) else {
            continue;
        };
        let Ok(uy0) = usize::try_from(y0) else {
            continue;
        };
        let Ok(uy1) = usize::try_from(y1) else {
            continue;
        };

        for row in uy0..uy1 {
            let row_start = row.saturating_mul(stride_bytes);
            let start_byte = row_start.saturating_add(ux0.saturating_mul(4));
            let end_byte = row_start.saturating_add(ux1.saturating_mul(4));
            if end_byte > pixels.len() {
                continue;
            }
            for px in pixels[start_byte..end_byte].chunks_exact_mut(4) {
                px[0] = 0;
                px[1] = 0;
                px[2] = 0;
                px[3] = 255;
            }
        }
    }
}

/// Fills every rectangle in `blackout_rects` with solid black (`RGB = [0, 0, 0]`) in a packed RGB8 buffer.
pub fn blackout_rgb_rects(pixels: &mut [u8], width: u32, height: u32, blackout_rects: &[Rect]) {
    let w = i64::from(width);
    let h = i64::from(height);
    let stride_bytes = (width as usize).saturating_mul(3);
    if w <= 0 || h <= 0 || pixels.len() < stride_bytes.saturating_mul(height as usize) {
        return;
    }

    for rect in blackout_rects {
        let x0 = i64::from(rect.x).clamp(0, w);
        let y0 = i64::from(rect.y).clamp(0, h);
        let x1 = i64::from(rect.x)
            .saturating_add(i64::from(rect.width))
            .clamp(0, w);
        let y1 = i64::from(rect.y)
            .saturating_add(i64::from(rect.height))
            .clamp(0, h);
        if x1 <= x0 || y1 <= y0 {
            continue;
        }
        let Ok(ux0) = usize::try_from(x0) else {
            continue;
        };
        let Ok(ux1) = usize::try_from(x1) else {
            continue;
        };
        let Ok(uy0) = usize::try_from(y0) else {
            continue;
        };
        let Ok(uy1) = usize::try_from(y1) else {
            continue;
        };

        for row in uy0..uy1 {
            let start = row * stride_bytes + ux0 * 3;
            let end = row * stride_bytes + ux1 * 3;
            if end <= pixels.len() {
                pixels[start..end].fill(0);
            }
        }
    }
}

/// 65,536-entry lookup table mapping every IEEE 754 binary16 (`f16`) scRGB linear channel value
/// directly to an 8-bit sRGB value calibrated to the display's SDR white level (`sdr_white_nits`).
///
/// Windows HDR Desktop Duplication (`DXGI_FORMAT_R16G16B16A16_FLOAT`) produces linear scRGB where
/// `1.0` represents `80 nits`. Scaling by `80.0 / sdr_white_nits` aligns desktop SDR content cleanly
/// while applying smooth highlight rolloff above `1.0` and IEC 61966-2-1 sRGB gamma encoding.
#[derive(Debug, Clone)]
pub struct HdrToSdrLut {
    sdr_white_nits: f32,
    table: Box<[u8; 65_536]>,
}

impl HdrToSdrLut {
    /// Builds the 65,536-entry LUT calibrated to `sdr_white_nits` (clamped to `80.0..=1000.0`,
    /// where `80.0` is canonical scRGB reference white and `240.0` is a typical Windows SDR slider).
    pub fn new(sdr_white_nits: f32) -> Self {
        let clamped_nits = if sdr_white_nits.is_finite() {
            sdr_white_nits.clamp(80.0, 1000.0)
        } else {
            80.0
        };
        let scale = 80.0 / clamped_nits;
        let mut table = vec![0u8; 65_536].into_boxed_slice();
        for (bits, slot) in table.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let linear = decode_ieee754_f16(bits as u16);
            let mapped = if !linear.is_finite() || linear <= 0.0 {
                0.0
            } else {
                let scaled = linear * scale;
                // Preserve exact SDR response in [0.0, 0.85], smoothly roll off HDR highlights > 0.85.
                let tone_mapped = if scaled <= 0.85 {
                    scaled
                } else {
                    let excess = scaled - 0.85;
                    0.85 + 0.15 * (excess / (excess + 0.15))
                };
                linear_to_srgb_channel(tone_mapped.clamp(0.0, 1.0))
            };
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                *slot = (mapped * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
            }
        }
        let table: Box<[u8; 65_536]> = table
            .try_into()
            .expect("65536-element LUT matches fixed array size");
        Self {
            sdr_white_nits: clamped_nits,
            table,
        }
    }

    /// Configured SDR white level in nits.
    pub fn sdr_white_nits(&self) -> f32 {
        self.sdr_white_nits
    }

    /// Looks up a single IEEE 754 binary16 bit pattern in `O(1)`.
    #[inline]
    pub fn map_fp16(&self, fp16_bits: u16) -> u8 {
        self.table[usize::from(fp16_bits)]
    }

    /// Converts packed `DXGI_FORMAT_R16G16B16A16_FLOAT` (`[R, G, B, A]` `u16`s) to packed `BGRA8`.
    pub fn convert_fp16_rgba_to_bgra8(&self, src_fp16_rgba: &[u16], dst_bgra: &mut [u8]) {
        let pixels = (src_fp16_rgba.len() / 4).min(dst_bgra.len() / 4);
        for i in 0..pixels {
            let s = i * 4;
            let d = i * 4;
            dst_bgra[d] = self.map_fp16(src_fp16_rgba[s + 2]);
            dst_bgra[d + 1] = self.map_fp16(src_fp16_rgba[s + 1]);
            dst_bgra[d + 2] = self.map_fp16(src_fp16_rgba[s]);
            dst_bgra[d + 3] = 255;
        }
    }
}

/// Decodes an IEEE 754 binary16 (`f16`) bit pattern into `f32`.
pub fn decode_ieee754_f16(bits: u16) -> f32 {
    let sign = u32::from(bits >> 15);
    let exp = u32::from((bits >> 10) & 0x1F);
    let frac = u32::from(bits & 0x03FF);

    let f32_bits = if exp == 0 {
        if frac == 0 {
            sign << 31
        } else {
            // Subnormal binary16: value = (-1)^s * 2^-14 * (frac / 1024)
            let mut shift = 0u32;
            let mut normalized = frac;
            while (normalized & 0x0400) == 0 {
                normalized <<= 1;
                shift += 1;
            }
            let f32_exp = (127 - 15 - shift) << 23;
            let f32_frac = (normalized & 0x03FF) << 13;
            (sign << 31) | f32_exp | f32_frac
        }
    } else if exp == 0x1F {
        // Infinity or NaN
        (sign << 31) | (0xFF << 23) | (frac << 13)
    } else {
        let f32_exp = (exp + (127 - 15)) << 23;
        let f32_frac = frac << 13;
        (sign << 31) | f32_exp | f32_frac
    };
    f32::from_bits(f32_bits)
}

#[inline]
fn linear_to_srgb_channel(linear: f32) -> f32 {
    if linear <= 0.003_130_8 {
        12.92 * linear
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

/// Encodes a packed RGB8 frame (already password- and vault-blacked-out) to JPEG bytes.
pub fn encode_rgb_to_jpeg(
    pixels: &[u8],
    width: u32,
    height: u32,
    quality: u8,
) -> Result<Vec<u8>, OsError> {
    let w_u16 = u16::try_from(width)
        .map_err(|_| OsError::Driver("frame width exceeds JPEG u16 limit".to_owned()))?;
    let h_u16 = u16::try_from(height)
        .map_err(|_| OsError::Driver("frame height exceeds JPEG u16 limit".to_owned()))?;
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(3);
    if w_u16 == 0 || h_u16 == 0 || pixels.len() < expected {
        return Err(OsError::Driver(
            "invalid RGB buffer dimensions for JPEG encoding".to_owned(),
        ));
    }
    let mut out = Vec::new();
    let encoder = JpegEncoder::new(&mut out, quality.clamp(10, 100));
    encoder
        .encode(&pixels[..expected], w_u16, h_u16, JpegColorType::Rgb)
        .map_err(|e| OsError::Driver(format!("JPEG encoding failed: {e}")))?;
    Ok(out)
}

/// Encodes a strided BGRA8 frame (already password- and vault-blacked-out) to JPEG bytes.
pub fn encode_bgra_to_jpeg(
    pixels: &[u8],
    width: u32,
    height: u32,
    stride_bytes: usize,
    quality: u8,
) -> Result<Vec<u8>, OsError> {
    encode_bgra_to_jpeg_scaled(pixels, width, height, stride_bytes, width.max(1), quality)
}

/// Downscales (when `width > max_width`) and encodes a packed RGB8 frame to JPEG bytes
/// for fast low-latency multimodal planner transmission.
pub fn encode_rgb_to_jpeg_scaled(
    pixels: &[u8],
    width: u32,
    height: u32,
    max_width: u32,
    quality: u8,
) -> Result<Vec<u8>, OsError> {
    if width == 0 || height == 0 {
        return Err(OsError::Driver(
            "invalid RGB buffer dimensions for scaled JPEG encoding".to_owned(),
        ));
    }
    let cap_w = max_width.max(64);
    if width <= cap_w {
        return encode_rgb_to_jpeg(pixels, width, height, quality);
    }
    let dst_w = cap_w;
    let dst_h = u32::try_from(((u64::from(height) * u64::from(dst_w)) / u64::from(width)).max(1))
        .unwrap_or(height);
    let src_w = width as usize;
    let src_h = height as usize;
    let src_stride = src_w.saturating_mul(3);
    if pixels.len() < src_stride.saturating_mul(src_h) {
        return Err(OsError::Driver(
            "truncated RGB buffer for scaled JPEG encoding".to_owned(),
        ));
    }

    let mut scaled = Vec::with_capacity((dst_w as usize) * (dst_h as usize) * 3);
    for dy in 0..(dst_h as usize) {
        let sy = ((dy * src_h) / (dst_h as usize)).min(src_h - 1);
        let row_off = sy * src_stride;
        for dx in 0..(dst_w as usize) {
            let sx = ((dx * src_w) / (dst_w as usize)).min(src_w - 1);
            let off = row_off + sx * 3;
            scaled.push(pixels[off]);
            scaled.push(pixels[off + 1]);
            scaled.push(pixels[off + 2]);
        }
    }
    encode_rgb_to_jpeg(&scaled, dst_w, dst_h, quality)
}

/// Downscales (when `width > max_width`) and encodes a strided BGRA8 frame to JPEG bytes
/// for fast low-latency multimodal planner transmission.
pub fn encode_bgra_to_jpeg_scaled(
    pixels: &[u8],
    width: u32,
    height: u32,
    stride_bytes: usize,
    max_width: u32,
    quality: u8,
) -> Result<Vec<u8>, OsError> {
    let src_w = width as usize;
    let src_h = height as usize;
    let min_stride = src_w.saturating_mul(4);
    if src_w == 0 || src_h == 0 || stride_bytes < min_stride {
        return Err(OsError::Driver(
            "invalid BGRA dimensions or stride for JPEG encoding".to_owned(),
        ));
    }
    if stride_bytes.saturating_mul(src_h) > pixels.len() {
        return Err(OsError::Driver(
            "truncated BGRA buffer for JPEG encoding".to_owned(),
        ));
    }

    let cap_w = max_width.max(64);
    let (dst_w, dst_h) = if width <= cap_w {
        (width, height)
    } else {
        let dh = u32::try_from(((u64::from(height) * u64::from(cap_w)) / u64::from(width)).max(1))
            .unwrap_or(height);
        (cap_w, dh)
    };

    let mut rgb = Vec::with_capacity(
        (dst_w as usize)
            .saturating_mul(dst_h as usize)
            .saturating_mul(3),
    );
    if dst_w == width && dst_h == height {
        for y in 0..src_h {
            let row_start = y.saturating_mul(stride_bytes);
            let row_end = row_start.saturating_add(min_stride);
            for px in pixels[row_start..row_end].chunks_exact(4) {
                rgb.push(px[2]);
                rgb.push(px[1]);
                rgb.push(px[0]);
            }
        }
    } else {
        for dy in 0..(dst_h as usize) {
            let sy = ((dy * src_h) / (dst_h as usize)).min(src_h - 1);
            let row_start = sy.saturating_mul(stride_bytes);
            for dx in 0..(dst_w as usize) {
                let sx = ((dx * src_w) / (dst_w as usize)).min(src_w - 1);
                let off = row_start + sx * 4;
                rgb.push(pixels[off + 2]);
                rgb.push(pixels[off + 1]);
                rgb.push(pixels[off]);
            }
        }
    }
    encode_rgb_to_jpeg(&rgb, dst_w, dst_h, quality)
}

/// Crops `crop` (in pixel coordinates of the source buffer) out of a packed RGB8 frame,
/// optionally downscaling to `max_width`, and encodes it to JPEG bytes.
pub fn encode_rgb_region_to_jpeg_scaled(
    pixels: &[u8],
    width: u32,
    height: u32,
    crop: Rect,
    max_width: u32,
    quality: u8,
) -> Result<Vec<u8>, OsError> {
    let src_w = width as usize;
    let src_h = height as usize;
    let src_stride = src_w.saturating_mul(3);
    if src_w == 0 || src_h == 0 || pixels.len() < src_stride.saturating_mul(src_h) {
        return Err(OsError::Driver(
            "invalid RGB buffer dimensions for region JPEG encoding".to_owned(),
        ));
    }
    let x0 = usize::try_from(crop.x.max(0)).unwrap_or(0).min(src_w);
    let y0 = usize::try_from(crop.y.max(0)).unwrap_or(0).min(src_h);
    let x1 = x0.saturating_add(crop.width as usize).min(src_w);
    let y1 = y0.saturating_add(crop.height as usize).min(src_h);
    let cw = x1.saturating_sub(x0);
    let ch = y1.saturating_sub(y0);
    if cw < 4 || ch < 4 {
        return Err(OsError::Driver(
            "crop region too small for RGB JPEG encoding".to_owned(),
        ));
    }
    let mut cropped = Vec::with_capacity(cw.saturating_mul(ch).saturating_mul(3));
    for y in y0..y1 {
        let start = y * src_stride + x0 * 3;
        let end = start + cw * 3;
        cropped.extend_from_slice(&pixels[start..end]);
    }
    encode_rgb_to_jpeg_scaled(
        &cropped,
        u32::try_from(cw).unwrap_or(1),
        u32::try_from(ch).unwrap_or(1),
        max_width,
        quality,
    )
}

/// Crops `crop` (in pixel coordinates of the source buffer) out of a strided BGRA8 frame,
/// optionally downscaling to `max_width`, and encodes it to JPEG bytes.
pub fn encode_bgra_region_to_jpeg_scaled(
    pixels: &[u8],
    width: u32,
    height: u32,
    stride_bytes: usize,
    crop: Rect,
    max_width: u32,
    quality: u8,
) -> Result<Vec<u8>, OsError> {
    let src_w = width as usize;
    let src_h = height as usize;
    let min_stride = src_w.saturating_mul(4);
    if src_w == 0
        || src_h == 0
        || stride_bytes < min_stride
        || stride_bytes.saturating_mul(src_h) > pixels.len()
    {
        return Err(OsError::Driver(
            "invalid BGRA dimensions or stride for region JPEG encoding".to_owned(),
        ));
    }
    let x0 = usize::try_from(crop.x.max(0)).unwrap_or(0).min(src_w);
    let y0 = usize::try_from(crop.y.max(0)).unwrap_or(0).min(src_h);
    let x1 = x0.saturating_add(crop.width as usize).min(src_w);
    let y1 = y0.saturating_add(crop.height as usize).min(src_h);
    let cw = x1.saturating_sub(x0);
    let ch = y1.saturating_sub(y0);
    if cw < 4 || ch < 4 {
        return Err(OsError::Driver(
            "crop region too small for BGRA JPEG encoding".to_owned(),
        ));
    }

    let crop_w = u32::try_from(cw).unwrap_or(1);
    let crop_h = u32::try_from(ch).unwrap_or(1);
    let cap_w = max_width.max(64);
    let (dst_w, dst_h) = if crop_w <= cap_w {
        (crop_w, crop_h)
    } else {
        let dh = u32::try_from(((u64::from(crop_h) * u64::from(cap_w)) / u64::from(crop_w)).max(1))
            .unwrap_or(crop_h);
        (cap_w, dh)
    };

    let mut rgb = Vec::with_capacity(
        (dst_w as usize)
            .saturating_mul(dst_h as usize)
            .saturating_mul(3),
    );
    for dy in 0..(dst_h as usize) {
        let sy = y0 + ((dy * ch) / (dst_h as usize)).min(ch - 1);
        let row_start = sy.saturating_mul(stride_bytes);
        for dx in 0..(dst_w as usize) {
            let sx = x0 + ((dx * cw) / (dst_w as usize)).min(cw - 1);
            let off = row_start + sx * 4;
            rgb.push(pixels[off + 2]);
            rgb.push(pixels[off + 1]);
            rgb.push(pixels[off]);
        }
    }
    encode_rgb_to_jpeg(&rgb, dst_w, dst_h, quality)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luma_grid_downsamples_and_detects_dirty_rects() {
        let width = 128u32;
        let height = 80u32;
        let stride = (width as usize) * 4;
        let mut frame_a = vec![0u8; stride * (height as usize)];
        // Fill frame_a with mid-gray BGRA (128, 128, 128, 255)
        for px in frame_a.chunks_exact_mut(4) {
            px.copy_from_slice(&[128, 128, 128, 255]);
        }
        let grid_a = LumaGrid::from_bgra(&frame_a, width, height, stride);
        assert!(grid_a.as_slice().iter().all(|&y| y == 128));

        let mut frame_b = frame_a.clone();
        // Paint a white rectangle in the top-left quadrant
        for y in 0..20usize {
            for x in 0..32usize {
                let off = y * stride + x * 4;
                frame_b[off..off + 4].copy_from_slice(&[255, 255, 255, 255]);
            }
        }
        let grid_b = LumaGrid::from_bgra(&frame_b, width, height, stride);
        assert!(grid_b.diff_ratio(&grid_a, 8) > 0.05);
        let dirty = grid_b.dirty_rects(&grid_a, width, height, 8);
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].bounds.x, 0);
        assert_eq!(dirty[0].bounds.y, 0);
        assert!(dirty[0].bounds.width <= 34);
        assert!(dirty[0].bounds.height <= 22);
        assert_ne!(grid_a.sha256_hex(), grid_b.sha256_hex());
    }

    #[test]
    fn hdr_lut_decodes_fp16_and_calibrates_sdr_white() {
        // 0x3C00 = 1.0f16, 0x0000 = 0.0f16, 0x4200 = 3.0f16 (240 nits in scRGB)
        assert!((decode_ieee754_f16(0x3C00) - 1.0).abs() < 1e-5);
        assert!((decode_ieee754_f16(0x4200) - 3.0).abs() < 1e-5);
        assert!((decode_ieee754_f16(0x0000)).abs() < 1e-6);

        let lut_80 = HdrToSdrLut::new(80.0);
        assert_eq!(lut_80.map_fp16(0x0000), 0);
        assert_eq!(lut_80.map_fp16(0xBC00), 0); // -1.0 clamped to 0
        assert!(lut_80.map_fp16(0x3C00) >= 240); // 1.0 at 80 nits near white

        let lut_240 = HdrToSdrLut::new(240.0);
        // At 240 nits SDR white, 1.0 scRGB (80 nits) maps lower than 3.0 scRGB (240 nits).
        let v_80 = lut_240.map_fp16(0x3C00);
        let v_240 = lut_240.map_fp16(0x4200);
        assert!(v_240 > v_80);

        let src = [0x4200u16, 0x3C00, 0x0000, 0x3C00];
        let mut dst = [0u8; 4];
        lut_240.convert_fp16_rgba_to_bgra8(&src, &mut dst);
        assert_eq!(dst[0], 0); // B
        assert_eq!(dst[1], v_80); // G
        assert_eq!(dst[2], v_240); // R
        assert_eq!(dst[3], 255); // A
    }

    #[test]
    fn blackout_bgra_paints_only_masked_region() {
        let width = 16u32;
        let height = 16u32;
        let stride = (width as usize) * 4;
        let mut buf = vec![200u8; stride * (height as usize)];
        blackout_bgra_rects(
            &mut buf,
            width,
            height,
            stride,
            &[Rect {
                x: 4,
                y: 4,
                width: 4,
                height: 4,
            }],
        );
        // Inside blackout rect -> [0, 0, 0, 255]
        let inside = (5 * stride) + (5 * 4);
        assert_eq!(&buf[inside..inside + 4], &[0, 0, 0, 255]);
        // Outside blackout rect -> untouched
        let outside = stride + 4;
        assert_eq!(&buf[outside..outside + 4], &[200, 200, 200, 200]);
    }

    #[test]
    fn excludes_self_pid_and_password_managers() {
        assert!(should_exclude_window(4242, 4242, "Terminal", "bash"));
        assert!(should_exclude_window(999, 4242, "1Password", "Vault"));
        assert!(should_exclude_window(
            999,
            4242,
            "Firefox",
            "Bitwarden Web Vault"
        ));
        assert!(!should_exclude_window(
            999,
            4242,
            "Firefox",
            "Symbiosis Docs"
        ));
    }

    #[test]
    fn luma_grid_box_averaging_catches_small_off_center_toctou_edit_and_encodes_jpeg() {
        // 640x400 frame => each 64x40 cell is 10x10 pixels.
        // Paint an 8x8 white patch in the top-left corner of cell (0,0) (avoiding the center (5,5))
        // or paint a 4x4 patch at (1,1)..(5,5): single-pixel center sampling at (5,5) would miss it,
        // whereas 4x4 box averaging catches it cleanly!
        let width = 640u32;
        let height = 400u32;
        let stride = (width as usize) * 4;
        let frame_a = vec![0u8; stride * (height as usize)];
        let mut frame_b = frame_a.clone();

        for y in 0..4usize {
            for x in 0..4usize {
                let off = y * stride + x * 4;
                frame_b[off..off + 4].copy_from_slice(&[255, 255, 255, 255]);
            }
        }

        let grid_a = LumaGrid::from_bgra(&frame_a, width, height, stride);
        let grid_b = LumaGrid::from_bgra(&frame_b, width, height, stride);
        assert_ne!(
            grid_a.as_slice()[0],
            grid_b.as_slice()[0],
            "4x4 box averaging must detect off-center edits inside cell (0,0)"
        );
        assert_ne!(grid_a.sha256_hex(), grid_b.sha256_hex());

        let jpeg = encode_bgra_to_jpeg(&frame_b, width, height, stride, 75).expect("encode jpeg");
        assert!(jpeg.len() > 100);
        assert_eq!(&jpeg[0..2], &[0xFF, 0xD8], "valid JPEG SOI header");

        let crop = Rect {
            x: 40,
            y: 20,
            width: 120,
            height: 80,
        };
        let bgra_crop =
            encode_bgra_region_to_jpeg_scaled(&frame_b, width, height, stride, crop, 64, 75)
                .expect("bgra region jpeg");
        assert_eq!(&bgra_crop[0..2], &[0xFF, 0xD8]);

        let rgb = vec![110u8; (width as usize) * (height as usize) * 3];
        let rgb_crop = encode_rgb_region_to_jpeg_scaled(&rgb, width, height, crop, 64, 75)
            .expect("rgb region jpeg");
        assert_eq!(&rgb_crop[0..2], &[0xFF, 0xD8]);
    }
}
