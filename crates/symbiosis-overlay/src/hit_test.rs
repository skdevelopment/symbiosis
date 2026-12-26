//! Per-pixel and hollow stroke-band hit-testing for click-through HUD overlays.
//!
//! Click-through invariant: pointer clicks ALWAYS pass straight through overlays to the
//! underlying desktop window (`HitTarget::PassThrough`) **except** when hovering/clicking
//! an explicit `×` dismiss pill (`HitTarget::DismissPill`).

use symbiosis_protocol::{Point, Rect};

use crate::scene_renderer::{RenderedFrame, arrow_bezier_control_points, badge_bounds};
use crate::{HudPrimitive, HudScene};

/// Explicit hover `×` dismiss pill region associated with a HUD primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DismissPill {
    pub primitive_index: usize,
    pub bounds: Rect,
}

/// Click-through hit-test outcome for a pointer coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitTarget {
    /// Click passes straight through to the underlying desktop window.
    PassThrough,
    /// Pointer is directly over an explicit `×` dismiss pill.
    DismissPill { primitive_index: usize },
}

/// Hover inspection outcome distinguishing interior pass-through, stroke-band hover,
/// and direct dismiss-pill targeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoverRegion {
    PassThrough,
    StrokeBand { primitive_index: usize },
    DismissPill { primitive_index: usize },
}

/// Computes the explicit `×` dismiss pills for dismissible primitives (e.g. `AnswerCard`).
pub fn dismiss_pills_for_scene(scene: &HudScene) -> Vec<DismissPill> {
    let mut pills = Vec::new();
    for (idx, primitive) in scene.primitives.iter().enumerate() {
        if let HudPrimitive::AnswerCard { bounds, .. } = primitive
            && bounds.width >= 36
            && bounds.height >= 36
        {
            let right = bounds
                .x
                .saturating_add(i32::try_from(bounds.width).unwrap_or(i32::MAX));
            pills.push(DismissPill {
                primitive_index: idx,
                bounds: Rect {
                    x: right.saturating_sub(28),
                    y: bounds.y.saturating_add(8),
                    width: 20,
                    height: 20,
                },
            });
        }
    }
    pills
}

/// Determines whether a click at `point` is intercepted or passes through to the desktop.
///
/// Only explicit `×` dismiss pills intercept clicks; all spatial ink, boxes, circles,
/// arrows, beacons, and interiors ALWAYS return [`HitTarget::PassThrough`].
pub fn hit_test_click(
    scene: &HudScene,
    point: Point,
    explicit_dismiss_pills: &[DismissPill],
) -> HitTarget {
    if let Some(pill) = find_dismiss_pill(point, explicit_dismiss_pills) {
        return HitTarget::DismissPill {
            primitive_index: pill.primitive_index,
        };
    }

    // Check auto-derived dismiss pills (e.g. top-right `×` on AnswerCard).
    for pill in dismiss_pills_for_scene(scene) {
        if rect_contains(pill.bounds, point) {
            return HitTarget::DismissPill {
                primitive_index: pill.primitive_index,
            };
        }
    }

    HitTarget::PassThrough
}

/// Evaluates pointer hover using hollow stroke-band geometry so hovering an overlay border
/// can reveal a `×` dismiss pill without blocking clicks inside the hollow interior.
pub fn hit_test_hover(
    scene: &HudScene,
    point: Point,
    explicit_dismiss_pills: &[DismissPill],
    band_tolerance_px: f32,
) -> HoverRegion {
    if let HitTarget::DismissPill { primitive_index } =
        hit_test_click(scene, point, explicit_dismiss_pills)
    {
        return HoverRegion::DismissPill { primitive_index };
    }

    for (idx, primitive) in scene.primitives.iter().enumerate() {
        if is_on_hollow_stroke_band(primitive, point, band_tolerance_px) {
            return HoverRegion::StrokeBand {
                primitive_index: idx,
            };
        }
    }

    HoverRegion::PassThrough
}

/// Per-pixel alpha check on a rasterized [`RenderedFrame`] confirming whether `(x, y)`
/// contains visible ink (`alpha >= threshold`).
pub fn has_visible_ink_at(frame: &RenderedFrame, point: Point, alpha_threshold: u8) -> bool {
    let Ok(x) = u32::try_from(point.x) else {
        return false;
    };
    let Ok(y) = u32::try_from(point.y) else {
        return false;
    };
    frame
        .pixel_at(x, y)
        .is_some_and(|px| px[3] >= alpha_threshold)
}

/// Hollow stroke-band test: returns `true` ONLY when `point` lies on the stroke rim of
/// `primitive` within `tolerance_px`, NEVER inside a hollow interior.
#[allow(clippy::cast_precision_loss)]
pub fn is_on_hollow_stroke_band(primitive: &HudPrimitive, point: Point, tolerance_px: f32) -> bool {
    let px = point.x as f32;
    let py = point.y as f32;
    let tol = tolerance_px.max(1.0);

    match primitive {
        HudPrimitive::Box {
            bounds,
            stroke_width,
            ..
        } => {
            let half_band = f32::from((*stroke_width).max(1)) * 0.5 + tol;
            is_on_rect_border(*bounds, px, py, half_band)
        }
        HudPrimitive::AnswerCard { bounds, .. } => is_on_rect_border(*bounds, px, py, tol + 2.0),
        HudPrimitive::Circle { center, radius, .. } => {
            let dist = (px - center.x as f32).hypot(py - center.y as f32);
            (dist - f32::from(*radius)).abs() <= tol + 2.0
        }
        HudPrimitive::Beacon { center, radius, .. } => {
            let dist = (px - center.x as f32).hypot(py - center.y as f32);
            (dist - f32::from(*radius)).abs() <= tol + 3.0
        }
        HudPrimitive::Arrow { from, to, .. } => {
            distance_point_to_bezier_arrow(px, py, *from, *to) <= tol + 4.0
        }
        HudPrimitive::Badge { anchor, text, .. } => {
            let bounds = badge_bounds(*anchor, text);
            is_on_rect_border(bounds, px, py, tol + 1.5)
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn is_on_rect_border(bounds: Rect, px: f32, py: f32, half_band: f32) -> bool {
    let left = bounds.x as f32;
    let top = bounds.y as f32;
    let right = left + bounds.width as f32;
    let bottom = top + bounds.height as f32;

    let in_outer = px >= left - half_band
        && px <= right + half_band
        && py >= top - half_band
        && py <= bottom + half_band;
    if !in_outer {
        return false;
    }

    let in_inner = px > left + half_band
        && px < right - half_band
        && py > top + half_band
        && py < bottom - half_band;
    !in_inner
}

/// Evaluates minimum Euclidean distance from `(px, py)` to the exact cubic Bezier curve
/// rendered by `render_bezier_arrow` (16-segment polyline subdivision).
#[allow(clippy::cast_precision_loss)]
fn distance_point_to_bezier_arrow(px: f32, py: f32, from: Point, to: Point) -> f32 {
    const SEGMENTS: usize = 16;
    let x0 = from.x as f32;
    let y0 = from.y as f32;
    let x3 = to.x as f32;
    let y3 = to.y as f32;
    let ((x1, y1), (x2, y2)) = arrow_bezier_control_points(from, to);

    let eval = |t: f32| -> (f32, f32) {
        let u = 1.0 - t;
        let uu = u * u;
        let tt = t * t;
        let bx = uu * u * x0 + 3.0 * uu * t * x1 + 3.0 * u * tt * x2 + tt * t * x3;
        let by = uu * u * y0 + 3.0 * uu * t * y1 + 3.0 * u * tt * y2 + tt * t * y3;
        (bx, by)
    };

    let mut min_dist = f32::INFINITY;
    let mut prev = (x0, y0);
    for i in 1..=SEGMENTS {
        let t = (i as f32) / (SEGMENTS as f32);
        let curr = eval(t);
        let d = distance_point_to_segment(px, py, prev.0, prev.1, curr.0, curr.1);
        if d < min_dist {
            min_dist = d;
        }
        prev = curr;
    }
    min_dist
}

fn distance_point_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let len_sq = abx * abx + aby * aby;
    if len_sq <= f32::EPSILON {
        return (px - ax).hypot(py - ay);
    }
    let t = (((px - ax) * abx + (py - ay) * aby) / len_sq).clamp(0.0, 1.0);
    let proj_x = ax + t * abx;
    let proj_y = ay + t * aby;
    (px - proj_x).hypot(py - proj_y)
}

fn find_dismiss_pill(point: Point, pills: &[DismissPill]) -> Option<DismissPill> {
    pills
        .iter()
        .copied()
        .find(|p| rect_contains(p.bounds, point))
}

fn rect_contains(rect: Rect, point: Point) -> bool {
    let right = rect
        .x
        .saturating_add(i32::try_from(rect.width).unwrap_or(i32::MAX));
    let bottom = rect
        .y
        .saturating_add(i32::try_from(rect.height).unwrap_or(i32::MAX));
    point.x >= rect.x && point.x < right && point.y >= rect.y && point.y < bottom
}

#[cfg(test)]
mod tests {
    use crate::Color;

    use super::*;

    #[test]
    fn hollow_box_passes_interior_clicks_and_only_intercepts_dismiss_pill() {
        let box_prim = HudPrimitive::Box {
            bounds: Rect {
                x: 100,
                y: 100,
                width: 200,
                height: 120,
            },
            stroke: Color {
                r: 52,
                g: 211,
                b: 153,
                a: 255,
            },
            stroke_width: 4,
        };
        let scene = HudScene::new(vec![box_prim.clone()]);

        // Center of box is hollow -> pass-through for both hover and click.
        let interior = Point { x: 200, y: 160 };
        assert!(!is_on_hollow_stroke_band(&box_prim, interior, 3.0));
        assert_eq!(
            hit_test_click(&scene, interior, &[]),
            HitTarget::PassThrough
        );
        assert_eq!(
            hit_test_hover(&scene, interior, &[], 3.0),
            HoverRegion::PassThrough
        );

        // Border of box triggers stroke-band hover, STILL passes clicks through!
        let border = Point { x: 100, y: 160 };
        assert!(is_on_hollow_stroke_band(&box_prim, border, 3.0));
        assert_eq!(
            hit_test_hover(&scene, border, &[], 3.0),
            HoverRegion::StrokeBand { primitive_index: 0 }
        );
        assert_eq!(hit_test_click(&scene, border, &[]), HitTarget::PassThrough);

        // Explicit hover `×` dismiss pill intercepts clicks cleanly.
        let pill = DismissPill {
            primitive_index: 0,
            bounds: Rect {
                x: 286,
                y: 86,
                width: 20,
                height: 20,
            },
        };
        assert_eq!(
            hit_test_click(&scene, Point { x: 294, y: 94 }, &[pill]),
            HitTarget::DismissPill { primitive_index: 0 }
        );
    }

    #[test]
    fn answer_card_auto_dismiss_pill_works_while_body_stays_click_through() {
        let card = HudPrimitive::AnswerCard {
            bounds: Rect {
                x: 300,
                y: 200,
                width: 220,
                height: 100,
            },
            title: "Hint".to_owned(),
            body: "Click through everywhere except close".to_owned(),
        };
        let scene = HudScene::new(vec![card]);

        // Body center passes click through.
        assert_eq!(
            hit_test_click(&scene, Point { x: 400, y: 260 }, &[]),
            HitTarget::PassThrough
        );
        // Top-right `×` pill intercepts click.
        assert_eq!(
            hit_test_click(&scene, Point { x: 502, y: 216 }, &[]),
            HitTarget::DismissPill { primitive_index: 0 }
        );
    }

    #[test]
    fn bezier_arrow_and_badge_hit_test_match_rendered_geometry() {
        let from = Point { x: 100, y: 200 };
        let to = Point { x: 300, y: 200 };
        let arrow = HudPrimitive::Arrow {
            from,
            to,
            stroke: Color {
                r: 245,
                g: 158,
                b: 11,
                a: 255,
            },
        };
        // Evaluate exact Bezier midpoint (t = 0.5) which bows significantly off the straight segment!
        let ((c1x, c1y), (c2x, c2y)) = arrow_bezier_control_points(from, to);
        #[allow(clippy::cast_possible_truncation)]
        let mid = Point {
            x: (0.125 * 100.0 + 0.375 * c1x + 0.375 * c2x + 0.125 * 300.0).round() as i32,
            y: (0.125 * 200.0 + 0.375 * c1y + 0.375 * c2y + 0.125 * 200.0).round() as i32,
        };
        assert!(
            (mid.y - 200).abs() >= 10,
            "arrow should bow off straight line"
        );
        assert!(is_on_hollow_stroke_band(&arrow, mid, 3.0));

        // Badge border matches shared badge_bounds() exact right edge.
        let badge = HudPrimitive::Badge {
            anchor: Point { x: 50, y: 80 },
            text: "Confirm Action".to_owned(),
            background: Color {
                r: 16,
                g: 185,
                b: 129,
                a: 240,
            },
        };
        let bounds = badge_bounds(Point { x: 50, y: 80 }, "Confirm Action");
        let right_edge = Point {
            x: bounds.x + i32::try_from(bounds.width).unwrap_or(0),
            y: bounds.y + 12,
        };
        assert!(is_on_hollow_stroke_band(&badge, right_edge, 2.0));
    }
}
