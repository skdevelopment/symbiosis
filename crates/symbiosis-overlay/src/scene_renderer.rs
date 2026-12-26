//! Click-through spatial ink & annotation rasterizer (`Box`, `Circle`, Bezier `Arrow`,
//! `Badge`, animated `Beacon` + ghost cursor, `AnswerCard`) with dual-stroke
//! opposite-luminance contrast rims and the mandatory non-removable `'S'` anti-spoofing mark.

use symbiosis_protocol::{Point, Rect, ThemeSpec};
use tiny_skia::{
    Color as SkColor, FillRule, LineCap, LineJoin, Paint, PathBuilder, Pixmap, Rect as SkRect,
    Stroke, Transform,
};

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
    pub(crate) fn from_pixmap(pixmap: &Pixmap) -> Self {
        Self {
            width: pixmap.width(),
            height: pixmap.height(),
            rgba_premul: pixmap.data().to_vec(),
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

    /// Returns `true` if any pixel inside `rect` has alpha >= `min_alpha`.
    pub fn region_has_ink(&self, rect: Rect, min_alpha: u8) -> bool {
        let x0 = u32::try_from(rect.x.max(0)).unwrap_or(0).min(self.width);
        let y0 = u32::try_from(rect.y.max(0)).unwrap_or(0).min(self.height);
        let x1 = x0.saturating_add(rect.width).min(self.width);
        let y1 = y0.saturating_add(rect.height).min(self.height);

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
        return Ok(RenderedFrame::from_pixmap(&pixmap));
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

    // 3. Always render the mandatory non-removable `'S'` anti-spoofing mark on top.
    let mark = scene
        .anti_spoofing_mark
        .as_ref()
        .ok_or(OverlayError::MissingAntiSpoofingMark)?;
    render_anti_spoofing_mark(&mut pixmap, mark, &scene.theme, transform)?;

    Ok(RenderedFrame::from_pixmap(&pixmap))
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
            let badge_w = ((label.chars().count().clamp(2, 32) as f32) * 7.5 + 20.0).max(40.0);
            let badge_h = 24.0;
            let x = anchor.x as f32;
            let y = anchor.y as f32;
            if let Some(path) = build_rounded_rect_path(x, y, badge_w, badge_h, 12.0) {
                let mut fill_paint = Paint::default();
                fill_paint.set_color(to_skia_color(*background));
                fill_paint.anti_alias = true;
                pixmap.fill_path(&path, &fill_paint, FillRule::Winding, transform, None);
                // Opposite-luminance outer rim.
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
                // Legible contrasting text bar inside badge.
                let fg = if relative_luminance(*background) > 0.5 {
                    SkColor::from_rgba8(15, 23, 42, 230)
                } else {
                    SkColor::from_rgba8(248, 250, 252, 235)
                };
                if let Some(bar) = SkRect::from_xywh(x + 10.0, y + 10.0, badge_w - 20.0, 4.0) {
                    let mut p = Paint::default();
                    p.set_color(fg);
                    pixmap.fill_rect(bar, &p, transform, None);
                }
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

            // Expanding animated outer pulse ring with contrast rim.
            if let Some(outer_ring) = PathBuilder::from_circle(cx, cy, outer_r) {
                let pulse_color = Color {
                    r: accent.r,
                    g: accent.g,
                    b: accent.b,
                    a: outer_alpha.max(40),
                };
                stroke_with_contrast_rim(pixmap, &outer_ring, pulse_color, 2.5, transform);
            }

            // Inner anchor ring.
            if let Some(inner_ring) = PathBuilder::from_circle(cx, cy, base_r * 0.65) {
                stroke_with_contrast_rim(pixmap, &inner_ring, accent, 2.0, transform);
            }

            // Ghost cursor pointer anchored at beacon center.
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
                // Liquid Glass translucent fill.
                let mut fill_paint = Paint::default();
                fill_paint.set_color(to_skia_color(surface));
                fill_paint.anti_alias = true;
                pixmap.fill_path(&card_path, &fill_paint, FillRule::Winding, transform, None);

                // Dual-stroke contrast rim.
                let border_color = Color {
                    r: accent.r,
                    g: accent.g,
                    b: accent.b,
                    a: alpha_from_unit((theme.glass.border_opacity + 0.30).clamp(0.25, 0.95)),
                };
                stroke_with_contrast_rim(pixmap, &card_path, border_color, 1.5, transform);

                // Header accent bar + title/body ink bars.
                if w > 36.0 && h > 36.0 {
                    let title_w = ((title.len() as f32) * 5.2).min(w - 56.0).max(16.0);
                    if let Some(title_rect) = SkRect::from_xywh(x + 14.0, y + 14.0, title_w, 6.0) {
                        let mut tp = Paint::default();
                        tp.set_color(to_skia_color(accent));
                        pixmap.fill_rect(title_rect, &tp, transform, None);
                    }
                    let body_lines = (body.len() / 28).clamp(1, 3);
                    for line in 0..body_lines {
                        let ly = y + 30.0 + (line as f32) * 10.0;
                        if ly + 4.0 < y + h - 8.0
                            && let Some(body_rect) = SkRect::from_xywh(
                                x + 14.0,
                                ly,
                                (w - 28.0) * (1.0 - (line as f32) * 0.14),
                                4.0,
                            )
                        {
                            let mut bp = Paint::default();
                            bp.set_color(SkColor::from_rgba8(text.r, text.g, text.b, 185));
                            pixmap.fill_rect(body_rect, &bp, transform, None);
                        }
                    }

                    // Hover `×` dismiss pill indicator in top-right corner.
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
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len = dx.hypot(dy).max(1.0);
    // Gentle perpendicular bow for smooth spatial Bezier callout curve.
    let bow = (len * 0.16).clamp(8.0, 42.0);
    let nx = -dy / len;
    let ny = dx / len;
    let c1x = x0 + dx * 0.33 + nx * bow;
    let c1y = y0 + dy * 0.33 + ny * bow;
    let c2x = x0 + dx * 0.67 + nx * bow * 0.6;
    let c2y = y0 + dy * 0.67 + ny * bow * 0.6;

    let mut shaft = PathBuilder::new();
    shaft.move_to(x0, y0);
    shaft.cubic_to(c1x, c1y, c2x, c2y, x1, y1);
    if let Some(shaft_path) = shaft.finish() {
        stroke_with_contrast_rim(pixmap, &shaft_path, stroke, 3.0, transform);
    }

    // Arrowhead aligned with tangent at endpoint `(to - c2)`.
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

/// Renders the mandatory non-removable `'S'` anti-spoofing mark at `mark.corner_anchor`.
#[allow(clippy::cast_precision_loss)]
fn render_anti_spoofing_mark(
    pixmap: &mut Pixmap,
    mark: &AntiSpoofingMark,
    theme: &ThemeSpec,
    transform: Transform,
) -> Result<(), OverlayError> {
    let accent = parse_hex_color(&theme.accent_hex, mark.opacity_alpha)
        .ok_or(OverlayError::InvalidThemeSpec)?;
    let x = mark.corner_anchor.x as f32;
    let y = mark.corner_anchor.y as f32;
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
