//! Click-through spatial ink & annotation rasterizer (`Box`, `Circle`, Bezier `Arrow`,
//! `Badge`, animated `Beacon` + ghost cursor, `AnswerCard`) with dual-stroke
//! opposite-luminance contrast rims, real UTF-8 glyph rasterization, and the mandatory
//! viewport-clamped non-removable `'S'` anti-spoofing mark.

use symbiosis_protocol::{Point, Rect, ThemeSpec};
use tiny_skia::{
    Color as SkColor, FillRule, LineCap, LineJoin, Paint, PathBuilder, Pixmap, Stroke, Transform,
};

use crate::glyphs::{draw_text_line, draw_text_wrapped, measure_text_width};
use crate::island_renderer::{
    IslandLayout, alpha_from_unit, build_rounded_rect_path, parse_hex_color, relative_luminance,
    render_dynamic_island_with_transform, sanitize_scale_factor, to_skia_color,
};
use crate::{AntiSpoofingMark, Color, HudPrimitive, HudScene, OverlayBackend, OverlayError};

/// Premultiplied-RGBA8 rasterized HUD buffer produced by [`SoftwareOverlayBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedFrame {
    pub width: u32,
    pub height: u32,
    /// Premultiplied RGBA8 pixels (`width * height * 4` bytes).
    pub rgba_premul: Vec<u8>,
}

impl RenderedFrame {
    /// Consumes `pixmap` without copying its backing pixel buffer (`pixmap.take()`).
    pub(crate) fn from_pixmap(pixmap: Pixmap) -> Self {
        let width = pixmap.width();
        let height = pixmap.height();
        Self {
            width,
            height,
            rgba_premul: pixmap.take(),
        }
    }

    /// Returns the `[r, g, b, a]` premultiplied pixel at `(x, y)` if in bounds.
    pub fn pixel_at(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        Some([
            self.rgba_premul[idx],
            self.rgba_premul[idx + 1],
            self.rgba_premul[idx + 2],
            self.rgba_premul[idx + 3],
        ])
    }

    /// Counts how many pixels in this frame have non-zero alpha.
    pub fn non_transparent_pixel_count(&self) -> usize {
        self.rgba_premul
            .chunks_exact(4)
            .filter(|px| px[3] > 0)
            .count()
    }

    /// Returns `true` if any pixel inside `rect` (properly clipped to `[0..width) x [0..height)`)
    /// has alpha >= `min_alpha`.
    pub fn region_has_ink(&self, rect: Rect, min_alpha: u8) -> bool {
        let w_i64 = i64::from(self.width);
        let h_i64 = i64::from(self.height);
        let x0_i64 = i64::from(rect.x).clamp(0, w_i64);
        let y0_i64 = i64::from(rect.y).clamp(0, h_i64);
        let x1_i64 = i64::from(rect.x)
            .saturating_add(i64::from(rect.width))
            .clamp(0, w_i64);
        let y1_i64 = i64::from(rect.y)
            .saturating_add(i64::from(rect.height))
            .clamp(0, h_i64);
        if x1_i64 <= x0_i64 || y1_i64 <= y0_i64 {
            return false;
        }

        let x0 = u32::try_from(x0_i64).unwrap_or(0);
        let y0 = u32::try_from(y0_i64).unwrap_or(0);
        let x1 = u32::try_from(x1_i64).unwrap_or(self.width);
        let y1 = u32::try_from(y1_i64).unwrap_or(self.height);

        for y in y0..y1 {
            for x in x0..x1 {
                if let Some(px) = self.pixel_at(x, y)
                    && px[3] >= min_alpha
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Canonical bounding rectangle for a [`HudPrimitive::Badge`], shared identically between
/// the rasterizer and [`crate::hit_test`].
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn badge_bounds(anchor: Point, text: &str) -> Rect {
    let text_w = measure_text_width(text, 11.0).min(32.0 * 11.0 * 0.62);
    let width = (text_w + 20.0).ceil().max(40.0) as u32;
    Rect {
        x: anchor.x,
        y: anchor.y,
        width,
        height: 24,
    }
}

/// Canonical cubic Bezier control points `(c1, c2)` for a [`HudPrimitive::Arrow`] from `from`
/// to `to`, shared identically between the rasterizer and [`crate::hit_test`].
#[allow(clippy::cast_precision_loss)]
pub fn arrow_bezier_control_points(from: Point, to: Point) -> ((f32, f32), (f32, f32)) {
    let x0 = from.x as f32;
    let y0 = from.y as f32;
    let x1 = to.x as f32;
    let y1 = to.y as f32;
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len = dx.hypot(dy).max(1.0);
    let bow = (len * 0.16).clamp(8.0, 42.0);
    let nx = -dy / len;
    let ny = dx / len;
    let c1 = (x0 + dx * 0.33 + nx * bow, y0 + dy * 0.33 + ny * bow);
    let c2 = (
        x0 + dx * 0.67 + nx * bow * 0.6,
        y0 + dy * 0.67 + ny * bow * 0.6,
    );
    (c1, c2)
}

/// Computes an opposite-luminance contrast halo color so strokes stay legible on both
/// light and dark desktop wallpapers.
pub fn opposite_luminance_rim(stroke: Color) -> Color {
    let alpha = stroke.a.saturating_sub(25).max(170);
    if relative_luminance(stroke) > 0.45 {
        Color {
            r: 10,
            g: 14,
            b: 22,
            a: alpha,
        }
    } else {
        Color {
            r: 248,
            g: 250,
            b: 252,
            a: alpha,
        }
    }
}

/// Renders a validated [`HudScene`] onto a premultiplied-RGBA8 [`RenderedFrame`] at scale `1.0`.
pub fn render_hud_scene(
    scene: &HudScene,
    viewport_width: u32,
    viewport_height: u32,
) -> Result<RenderedFrame, OverlayError> {
    render_hud_scene_hidpi(scene, viewport_width, viewport_height, 1.0)
}

/// Renders a validated [`HudScene`] onto a premultiplied-RGBA8 [`RenderedFrame`] at `HiDPI`
/// `scale_factor` (`1.0`, `1.5`, `2.0`, etc.) without panicking.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn render_hud_scene_hidpi(
    scene: &HudScene,
    logical_width: u32,
    logical_height: u32,
    scale_factor: f32,
) -> Result<RenderedFrame, OverlayError> {
    scene.validate()?;
    if logical_width == 0 || logical_height == 0 {
        return Err(OverlayError::Backend(
            "invalid viewport dimensions".to_owned(),
        ));
    }

    let scale = sanitize_scale_factor(scale_factor);
    let phys_width = ((logical_width as f32) * scale).round().max(1.0) as u32;
    let phys_height = ((logical_height as f32) * scale).round().max(1.0) as u32;
    let transform = Transform::from_scale(scale, scale);

    let mut pixmap = Pixmap::new(phys_width, phys_height)
        .ok_or_else(|| OverlayError::Backend("invalid viewport dimensions".to_owned()))?;

    if scene.primitives.is_empty() && scene.dynamic_island.is_none() {
        return Ok(RenderedFrame::from_pixmap(pixmap));
    }

    // 1. Render all spatial ink primitives.
    for primitive in &scene.primitives {
        render_primitive(&mut pixmap, primitive, &scene.theme, transform)?;
    }

    // 2. Render Floating Dynamic Island if present.
    if let Some(island) = &scene.dynamic_island {
        let layout = IslandLayout::top_centered(logical_width);
        render_dynamic_island_with_transform(&mut pixmap, layout, island, &scene.theme, transform)?;
    }

    // 3. Always render the mandatory non-removable `'S'` anti-spoofing mark clamped strictly
    // inside the visible viewport so no scene can push it off-screen!
    let mark = scene
        .anti_spoofing_mark
        .as_ref()
        .ok_or(OverlayError::MissingAntiSpoofingMark)?;
    render_anti_spoofing_mark(
        &mut pixmap,
        mark,
        logical_width,
        logical_height,
        &scene.theme,
        transform,
    )?;

    Ok(RenderedFrame::from_pixmap(pixmap))
}

#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
fn render_primitive(
    pixmap: &mut Pixmap,
    primitive: &HudPrimitive,
    theme: &ThemeSpec,
    transform: Transform,
) -> Result<(), OverlayError> {
    let accent = parse_hex_color(&theme.accent_hex, 240).ok_or(OverlayError::InvalidThemeSpec)?;
    let surface_alpha = alpha_from_unit((theme.glass.surface_opacity + 0.16).clamp(0.20, 0.94));
    let surface =
        parse_hex_color(&theme.surface_hex, surface_alpha).ok_or(OverlayError::InvalidThemeSpec)?;
    let text = parse_hex_color(&theme.text_hex, 235).ok_or(OverlayError::InvalidThemeSpec)?;

    match primitive {
        HudPrimitive::Box {
            bounds,
            stroke,
            stroke_width,
        } => {
            let width = f32::from((*stroke_width).max(1));
            if let Some(path) = build_rounded_rect_path(
                bounds.x as f32,
                bounds.y as f32,
                bounds.width as f32,
                bounds.height as f32,
                8.0,
            ) {
                stroke_with_contrast_rim(pixmap, &path, *stroke, width, transform);
            }
        }
        HudPrimitive::Circle {
            center,
            radius,
            stroke,
        } => {
            let r = f32::from((*radius).max(1));
            if let Some(path) = PathBuilder::from_circle(center.x as f32, center.y as f32, r) {
                stroke_with_contrast_rim(pixmap, &path, *stroke, 3.0, transform);
            }
        }
        HudPrimitive::Arrow { from, to, stroke } => {
            render_bezier_arrow(pixmap, *from, *to, *stroke, transform);
        }
        HudPrimitive::Badge {
            anchor,
            text: label,
            background,
        } => {
            let rect = badge_bounds(*anchor, label);
            let badge_w = rect.width as f32;
            let badge_h = rect.height as f32;
            let x = rect.x as f32;
            let y = rect.y as f32;
            if let Some(path) = build_rounded_rect_path(x, y, badge_w, badge_h, 12.0) {
                let mut fill_paint = Paint::default();
                fill_paint.set_color(to_skia_color(*background));
                fill_paint.anti_alias = true;
                pixmap.fill_path(&path, &fill_paint, FillRule::Winding, transform, None);
                let rim = opposite_luminance_rim(*background);
                let mut rim_paint = Paint::default();
                rim_paint.set_color(to_skia_color(rim));
                rim_paint.anti_alias = true;
                pixmap.stroke_path(
                    &path,
                    &rim_paint,
                    &Stroke {
                        width: 1.5,
                        ..Stroke::default()
                    },
                    transform,
                    None,
                );
                let fg = if relative_luminance(*background) > 0.5 {
                    Color {
                        r: 15,
                        g: 23,
                        b: 42,
                        a: 240,
                    }
                } else {
                    Color {
                        r: 248,
                        g: 250,
                        b: 252,
                        a: 245,
                    }
                };
                draw_text_line(
                    pixmap,
                    label,
                    x + 10.0,
                    y + 6.5,
                    11.0,
                    (badge_w - 20.0).max(8.0),
                    fg,
                    transform,
                );
            }
        }
        HudPrimitive::Beacon {
            center,
            radius,
            pulse_phase_ms,
        } => {
            let cx = center.x as f32;
            let cy = center.y as f32;
            let base_r = f32::from((*radius).max(6));
            let phase = ((*pulse_phase_ms % 1_200) as f32) / 1_200.0;
            let outer_r = base_r * (1.0 + phase * 1.15);
            let outer_alpha = alpha_from_unit((1.0 - phase) * 0.85);

            if let Some(outer_ring) = PathBuilder::from_circle(cx, cy, outer_r) {
                let pulse_color = Color {
                    r: accent.r,
                    g: accent.g,
                    b: accent.b,
                    a: outer_alpha.max(40),
                };
                stroke_with_contrast_rim(pixmap, &outer_ring, pulse_color, 2.5, transform);
            }

            if let Some(inner_ring) = PathBuilder::from_circle(cx, cy, base_r * 0.65) {
                stroke_with_contrast_rim(pixmap, &inner_ring, accent, 2.0, transform);
            }

            render_ghost_cursor(pixmap, cx, cy, accent, transform);
        }
        HudPrimitive::AnswerCard {
            bounds,
            title,
            body,
        } => {
            let x = bounds.x as f32;
            let y = bounds.y as f32;
            let w = bounds.width as f32;
            let h = bounds.height as f32;
            if let Some(card_path) = build_rounded_rect_path(x, y, w, h, 16.0) {
                let mut fill_paint = Paint::default();
                fill_paint.set_color(to_skia_color(surface));
                fill_paint.anti_alias = true;
                pixmap.fill_path(&card_path, &fill_paint, FillRule::Winding, transform, None);

                let border_color = Color {
                    r: accent.r,
                    g: accent.g,
                    b: accent.b,
                    a: alpha_from_unit((theme.glass.border_opacity + 0.30).clamp(0.25, 0.95)),
                };
                stroke_with_contrast_rim(pixmap, &card_path, border_color, 1.5, transform);

                if w > 36.0 && h > 36.0 {
                    // Readable title glyphs in accent color.
                    draw_text_line(
                        pixmap,
                        title,
                        x + 14.0,
                        y + 11.0,
                        12.0,
                        (w - 48.0).max(16.0),
                        accent,
                        transform,
                    );

                    // Wrapped body glyphs inside remaining vertical card height.
                    let avail_h = (h - 36.0).max(0.0);
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let max_lines = ((avail_h / 14.0).floor() as usize).clamp(1, 5);
                    if avail_h >= 10.0 {
                        draw_text_wrapped(
                            pixmap,
                            body,
                            x + 14.0,
                            y + 30.0,
                            10.0,
                            14.0,
                            (w - 28.0).max(16.0),
                            max_lines,
                            Color {
                                r: text.r,
                                g: text.g,
                                b: text.b,
                                a: 230,
                            },
                            transform,
                        );
                    }

                    render_dismiss_pill(pixmap, x + w - 18.0, y + 18.0, text, transform);
                }
            }
        }
    }

    Ok(())
}

/// Strokes `path` twice: first with a wider opposite-luminance contrast rim, then the primary color.
fn stroke_with_contrast_rim(
    pixmap: &mut Pixmap,
    path: &tiny_skia::Path,
    primary: Color,
    width: f32,
    transform: Transform,
) {
    let contrast = opposite_luminance_rim(primary);
    let mut halo_paint = Paint::default();
    halo_paint.set_color(to_skia_color(contrast));
    halo_paint.anti_alias = true;
    let halo_stroke = Stroke {
        width: width + 2.5,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        ..Stroke::default()
    };
    pixmap.stroke_path(path, &halo_paint, &halo_stroke, transform, None);

    let mut fg_paint = Paint::default();
    fg_paint.set_color(to_skia_color(primary));
    fg_paint.anti_alias = true;
    let fg_stroke = Stroke {
        width,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        ..Stroke::default()
    };
    pixmap.stroke_path(path, &fg_paint, &fg_stroke, transform, None);
}

#[allow(clippy::cast_precision_loss)]
fn render_bezier_arrow(
    pixmap: &mut Pixmap,
    from: Point,
    to: Point,
    stroke: Color,
    transform: Transform,
) {
    let x0 = from.x as f32;
    let y0 = from.y as f32;
    let x1 = to.x as f32;
    let y1 = to.y as f32;
    let ((c1x, c1y), (c2x, c2y)) = arrow_bezier_control_points(from, to);

    let mut shaft = PathBuilder::new();
    shaft.move_to(x0, y0);
    shaft.cubic_to(c1x, c1y, c2x, c2y, x1, y1);
    if let Some(shaft_path) = shaft.finish() {
        stroke_with_contrast_rim(pixmap, &shaft_path, stroke, 3.0, transform);
    }

    let tx = x1 - c2x;
    let ty = y1 - c2y;
    let tlen = tx.hypot(ty).max(1.0);
    let ux = tx / tlen;
    let uy = ty / tlen;
    let px = -uy;
    let py = ux;
    let head_len = 13.0;
    let head_half_w = 6.5;

    let mut head = PathBuilder::new();
    head.move_to(x1, y1);
    head.line_to(
        x1 - ux * head_len + px * head_half_w,
        y1 - uy * head_len + py * head_half_w,
    );
    head.line_to(
        x1 - ux * head_len - px * head_half_w,
        y1 - uy * head_len - py * head_half_w,
    );
    head.close();
    if let Some(head_path) = head.finish() {
        stroke_with_contrast_rim(pixmap, &head_path, stroke, 2.0, transform);
        let mut fill = Paint::default();
        fill.set_color(to_skia_color(stroke));
        fill.anti_alias = true;
        pixmap.fill_path(&head_path, &fill, FillRule::Winding, transform, None);
    }
}

fn render_ghost_cursor(pixmap: &mut Pixmap, cx: f32, cy: f32, accent: Color, transform: Transform) {
    let mut pb = PathBuilder::new();
    pb.move_to(cx, cy);
    pb.line_to(cx + 12.0, cy + 9.0);
    pb.line_to(cx + 6.5, cy + 10.5);
    pb.line_to(cx + 9.5, cy + 16.5);
    pb.line_to(cx + 6.5, cy + 18.0);
    pb.line_to(cx + 3.5, cy + 12.0);
    pb.line_to(cx, cy + 15.5);
    pb.close();

    if let Some(cursor_path) = pb.finish() {
        stroke_with_contrast_rim(pixmap, &cursor_path, accent, 1.8, transform);
        let mut fill = Paint::default();
        fill.set_color(SkColor::from_rgba8(accent.r, accent.g, accent.b, 210));
        fill.anti_alias = true;
        pixmap.fill_path(&cursor_path, &fill, FillRule::Winding, transform, None);
    }
}

fn render_dismiss_pill(pixmap: &mut Pixmap, cx: f32, cy: f32, fg: Color, transform: Transform) {
    if let Some(circle) = PathBuilder::from_circle(cx, cy, 8.5) {
        let mut bg = Paint::default();
        bg.set_color(SkColor::from_rgba8(15, 23, 42, 165));
        bg.anti_alias = true;
        pixmap.fill_path(&circle, &bg, FillRule::Winding, transform, None);

        let mut x_pb = PathBuilder::new();
        x_pb.move_to(cx - 3.2, cy - 3.2);
        x_pb.line_to(cx + 3.2, cy + 3.2);
        x_pb.move_to(cx + 3.2, cy - 3.2);
        x_pb.line_to(cx - 3.2, cy + 3.2);
        if let Some(x_path) = x_pb.finish() {
            let mut xp = Paint::default();
            xp.set_color(SkColor::from_rgba8(fg.r, fg.g, fg.b, 235));
            xp.anti_alias = true;
            pixmap.stroke_path(
                &x_path,
                &xp,
                &Stroke {
                    width: 1.6,
                    line_cap: LineCap::Round,
                    ..Stroke::default()
                },
                transform,
                None,
            );
        }
    }
}

/// Renders the mandatory non-removable `'S'` anti-spoofing mark and its label, clamped
/// strictly inside `[8 .. logical_width - 32] x [8 .. logical_height - 32]`.
#[allow(clippy::cast_precision_loss)]
fn render_anti_spoofing_mark(
    pixmap: &mut Pixmap,
    mark: &AntiSpoofingMark,
    logical_width: u32,
    logical_height: u32,
    theme: &ThemeSpec,
    transform: Transform,
) -> Result<(), OverlayError> {
    let accent = parse_hex_color(&theme.accent_hex, mark.opacity_alpha)
        .ok_or(OverlayError::InvalidThemeSpec)?;
    let max_x = (logical_width as f32 - 32.0).max(8.0);
    let max_y = (logical_height as f32 - 32.0).max(8.0);
    let x = (mark.corner_anchor.x as f32).clamp(8.0, max_x);
    let y = (mark.corner_anchor.y as f32).clamp(8.0, max_y);
    let size = 24.0;

    // Translucent dark shield medallion with dual-stroke rim.
    if let Some(badge) = build_rounded_rect_path(x, y, size, size, 7.0) {
        let mut fill = Paint::default();
        fill.set_color(SkColor::from_rgba8(11, 15, 23, mark.opacity_alpha));
        fill.anti_alias = true;
        pixmap.fill_path(&badge, &fill, FillRule::Winding, transform, None);
        stroke_with_contrast_rim(pixmap, &badge, accent, 1.5, transform);
    }

    // Crisp geometric vector `'S'` glyph inside the medallion.
    let mut s_pb = PathBuilder::new();
    s_pb.move_to(x + 17.0, y + 7.2);
    s_pb.cubic_to(x + 15.0, y + 5.0, x + 8.5, y + 5.0, x + 7.6, y + 8.5);
    s_pb.cubic_to(x + 7.0, y + 11.2, x + 10.5, y + 11.6, x + 12.2, y + 12.1);
    s_pb.cubic_to(x + 14.5, y + 12.7, x + 17.4, y + 13.4, x + 16.8, y + 16.3);
    s_pb.cubic_to(x + 16.0, y + 19.4, x + 9.2, y + 19.6, x + 7.2, y + 17.2);
    if let Some(s_path) = s_pb.finish() {
        let mut s_paint = Paint::default();
        s_paint.set_color(SkColor::from_rgba8(
            accent.r,
            accent.g,
            accent.b,
            mark.opacity_alpha,
        ));
        s_paint.anti_alias = true;
        pixmap.stroke_path(
            &s_path,
            &s_paint,
            &Stroke {
                width: 2.3,
                line_cap: LineCap::Round,
                line_join: LineJoin::Round,
                ..Stroke::default()
            },
            transform,
            None,
        );
    }

    // Render readable anti-spoofing label pill beside the `'S'` medallion when room permits.
    let label_x = x + size + 6.0;
    let remaining_w = (logical_width as f32) - label_x - 8.0;
    if remaining_w >= 36.0 {
        let pill_w = (measure_text_width(&mark.label, 9.5) + 12.0).min(remaining_w);
        if let Some(lbl_bg) = build_rounded_rect_path(label_x, y + 3.0, pill_w, 18.0, 6.0) {
            let mut bg_paint = Paint::default();
            bg_paint.set_color(SkColor::from_rgba8(
                11,
                15,
                23,
                mark.opacity_alpha.saturating_sub(20),
            ));
            bg_paint.anti_alias = true;
            pixmap.fill_path(&lbl_bg, &bg_paint, FillRule::Winding, transform, None);
            draw_text_line(
                pixmap,
                &mark.label,
                label_x + 6.0,
                y + 7.0,
                9.5,
                (pill_w - 12.0).max(8.0),
                Color {
                    r: 241,
                    g: 245,
                    b: 249,
                    a: mark.opacity_alpha,
                },
                transform,
            );
        }
    }

    Ok(())
}

/// Real pure-Rust `tiny-skia` software HUD renderer producing premultiplied RGBA8 frames.
#[derive(Debug)]
pub struct SoftwareOverlayBackend {
    viewport_width: u32,
    viewport_height: u32,
    last_scene: Option<HudScene>,
    last_frame: Option<RenderedFrame>,
}

impl SoftwareOverlayBackend {
    pub fn new(viewport_width: u32, viewport_height: u32) -> Self {
        Self {
            viewport_width: viewport_width.max(64),
            viewport_height: viewport_height.max(64),
            last_scene: None,
            last_frame: None,
        }
    }

    pub fn last_scene(&self) -> Option<&HudScene> {
        self.last_scene.as_ref()
    }

    pub fn last_frame(&self) -> Option<&RenderedFrame> {
        self.last_frame.as_ref()
    }
}

impl Default for SoftwareOverlayBackend {
    fn default() -> Self {
        Self::new(1280, 720)
    }
}

impl OverlayBackend for SoftwareOverlayBackend {
    fn backend_name(&self) -> &'static str {
        "tiny-skia-software"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        let frame = render_hud_scene(scene, self.viewport_width, self.viewport_height)?;
        self.last_scene = Some(scene.clone());
        self.last_frame = Some(frame);
        Ok(())
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        self.last_scene = None;
        self.last_frame = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::ThemePreset;

    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn renders_all_primitives_and_mandatory_s_anti_spoofing_mark() {
        let mut backend = SoftwareOverlayBackend::new(800, 600);
        let scene = HudScene::new(vec![
            HudPrimitive::Box {
                bounds: Rect {
                    x: 80,
                    y: 120,
                    width: 180,
                    height: 90,
                },
                stroke: Color {
                    r: 52,
                    g: 211,
                    b: 153,
                    a: 255,
                },
                stroke_width: 3,
            },
            HudPrimitive::Circle {
                center: Point { x: 360, y: 180 },
                radius: 36,
                stroke: Color {
                    r: 14,
                    g: 165,
                    b: 233,
                    a: 255,
                },
            },
            HudPrimitive::Arrow {
                from: Point { x: 180, y: 220 },
                to: Point { x: 340, y: 210 },
                stroke: Color {
                    r: 245,
                    g: 158,
                    b: 11,
                    a: 255,
                },
            },
            HudPrimitive::Badge {
                anchor: Point { x: 420, y: 140 },
                text: "Send".to_owned(),
                background: Color {
                    r: 16,
                    g: 185,
                    b: 129,
                    a: 240,
                },
            },
            HudPrimitive::Beacon {
                center: Point { x: 560, y: 260 },
                radius: 22,
                pulse_phase_ms: 280,
            },
            HudPrimitive::AnswerCard {
                bounds: Rect {
                    x: 420,
                    y: 340,
                    width: 260,
                    height: 110,
                },
                title: "Verification".to_owned(),
                body: "Target button matches Mail Send control".to_owned(),
            },
        ])
        .with_theme(ThemeSpec::from_preset(ThemePreset::ObsidianGlass));

        backend.present(&scene).expect("software rasterization");
        let frame = backend.last_frame().expect("rendered frame");
        assert_eq!(frame.width, 800);
        assert_eq!(frame.height, 600);
        assert_eq!(frame.rgba_premul.len(), 800 * 600 * 4);
        assert!(frame.non_transparent_pixel_count() > 6_000);

        // Mandatory `'S'` anti-spoofing mark at default (16, 16) must have visible ink.
        assert!(frame.region_has_ink(
            Rect {
                x: 16,
                y: 16,
                width: 24,
                height: 24,
            },
            150
        ));

        // Negative off-screen query must NOT falsely inspect [0..50].
        assert!(!frame.region_has_ink(
            Rect {
                x: -100,
                y: 16,
                width: 50,
                height: 24,
            },
            1
        ));

        // Box interior center must stay transparent (hollow click-through ink).
        assert_eq!(frame.pixel_at(170, 165), Some([0, 0, 0, 0]));

        // Beacon center & AnswerCard regions must contain rendered ink.
        assert!(frame.region_has_ink(
            Rect {
                x: 540,
                y: 240,
                width: 40,
                height: 40,
            },
            100
        ));
        assert!(frame.region_has_ink(
            Rect {
                x: 430,
                y: 350,
                width: 120,
                height: 60,
            },
            100
        ));
    }

    #[test]
    fn clamps_oversized_anti_spoofing_anchor_and_rejects_negative_anchor() {
        let mut scene = HudScene::new(vec![HudPrimitive::Beacon {
            center: Point { x: 200, y: 150 },
            radius: 16,
            pulse_phase_ms: 100,
        }]);
        // Negative anchor rejected in validate()
        scene.anti_spoofing_mark = Some(AntiSpoofingMark {
            label: "SYMBIOSIS".to_owned(),
            corner_anchor: Point { x: -500, y: -500 },
            opacity_alpha: 255,
        });
        assert_eq!(scene.validate(), Err(OverlayError::MissingAntiSpoofingMark));

        // Huge positive anchor clamped strictly inside visible 640x480 viewport
        scene.anti_spoofing_mark = Some(AntiSpoofingMark {
            label: "SYMBIOSIS".to_owned(),
            corner_anchor: Point {
                x: 99_999,
                y: 99_999,
            },
            opacity_alpha: 255,
        });
        let frame = render_hud_scene(&scene, 640, 480).expect("clamped mark renders");
        assert!(frame.region_has_ink(
            Rect {
                x: 608,
                y: 448,
                width: 32,
                height: 32,
            },
            150
        ));
    }

    #[test]
    fn badge_and_answer_card_render_real_distinct_text_glyphs() {
        let scene_a = HudScene::new(vec![
            HudPrimitive::Badge {
                anchor: Point { x: 80, y: 120 },
                text: "Send".to_owned(),
                background: Color {
                    r: 16,
                    g: 185,
                    b: 129,
                    a: 240,
                },
            },
            HudPrimitive::AnswerCard {
                bounds: Rect {
                    x: 80,
                    y: 200,
                    width: 260,
                    height: 100,
                },
                title: "Approve".to_owned(),
                body: "Submit order #42".to_owned(),
            },
        ])
        .with_dynamic_island(None);

        let scene_b = HudScene::new(vec![
            HudPrimitive::Badge {
                anchor: Point { x: 80, y: 120 },
                text: "Stop".to_owned(),
                background: Color {
                    r: 16,
                    g: 185,
                    b: 129,
                    a: 240,
                },
            },
            HudPrimitive::AnswerCard {
                bounds: Rect {
                    x: 80,
                    y: 200,
                    width: 260,
                    height: 100,
                },
                title: "Decline".to_owned(),
                body: "Cancel request!".to_owned(),
            },
        ])
        .with_dynamic_island(None);

        // Same lengths ("Send"/"Stop", "Approve"/"Decline"), so placeholder bars would be identical,
        // whereas real glyph rasterization produces distinct pixel output!
        let frame_a = render_hud_scene(&scene_a, 480, 360).expect("render a");
        let frame_b = render_hud_scene(&scene_b, 480, 360).expect("render b");
        assert_ne!(frame_a.rgba_premul, frame_b.rgba_premul);
    }

    #[test]
    fn opposite_luminance_rim_flips_contrast_for_dark_and_light_strokes() {
        let light_stroke = Color {
            r: 240,
            g: 245,
            b: 250,
            a: 255,
        };
        let dark_stroke = Color {
            r: 12,
            g: 18,
            b: 28,
            a: 255,
        };
        assert!(relative_luminance(opposite_luminance_rim(light_stroke)) < 0.2);
        assert!(relative_luminance(opposite_luminance_rim(dark_stroke)) > 0.8);
    }

    #[test]
    fn software_backend_rejects_missing_anti_spoofing_mark() {
        let mut backend = SoftwareOverlayBackend::new(640, 480);
        let mut scene = HudScene::new(vec![HudPrimitive::Circle {
            center: Point { x: 120, y: 120 },
            radius: 20,
            stroke: Color {
                r: 255,
                g: 255,
                b: 255,
                a: 255,
            },
        }]);
        scene.anti_spoofing_mark = None;
        assert_eq!(
            backend.present(&scene),
            Err(OverlayError::MissingAntiSpoofingMark)
        );
        assert!(backend.last_frame().is_none());
    }

    #[test]
    fn renders_full_hud_scene_without_panic_at_hidpi_scale_factors() {
        let scene = HudScene::new(vec![
            HudPrimitive::Box {
                bounds: Rect {
                    x: 40,
                    y: 90,
                    width: 140,
                    height: 60,
                },
                stroke: Color {
                    r: 52,
                    g: 211,
                    b: 153,
                    a: 255,
                },
                stroke_width: 3,
            },
            HudPrimitive::Beacon {
                center: Point { x: 320, y: 180 },
                radius: 20,
                pulse_phase_ms: 420,
            },
            HudPrimitive::AnswerCard {
                bounds: Rect {
                    x: 240,
                    y: 260,
                    width: 240,
                    height: 96,
                },
                title: "HiDPI Check".to_owned(),
                body: "Zero-panic crisp vector rasterization".to_owned(),
            },
        ])
        .with_theme(ThemeSpec::from_preset(ThemePreset::ClearLiquid));

        let mut previous_pixels = 0_usize;
        for (scale, expected_w, expected_h) in [
            (1.0_f32, 640, 400),
            (1.5_f32, 960, 600),
            (2.0_f32, 1280, 800),
        ] {
            let frame = render_hud_scene_hidpi(&scene, 640, 400, scale)
                .expect("HiDPI HUD scene render succeeds");
            assert_eq!(frame.width, expected_w);
            assert_eq!(frame.height, expected_h);
            let ink = frame.non_transparent_pixel_count();
            assert!(
                ink > previous_pixels,
                "Higher HiDPI scale {scale} should cover more physical pixels ({ink} vs {previous_pixels})"
            );
            previous_pixels = ink;
        }
    }
}
