//! Pure-Rust vector-stroke UTF-8 glyph rasterizer built directly on `tiny-skia`.
//!
//! Zero system-font or font-file runtime dependency: guarantees crisp, readable, anti-aliased
//! glyphs across headless Linux, macOS, and Windows CI as well as live 1x / 1.5x / 2x `HiDPI`
//! desktop overlays.

use tiny_skia::{LineCap, LineJoin, Paint, PathBuilder, Pixmap, Stroke, Transform};

use crate::Color;
use crate::island_renderer::to_skia_color;

/// Horizontal advance ratio relative to `font_size` for monospace-proportioned HUD text.
pub const GLYPH_ADVANCE_RATIO: f32 = 0.62;

/// Measures the logical pixel width of `text` rendered at `font_size` px.
#[allow(clippy::cast_precision_loss)]
pub fn measure_text_width(text: &str, font_size: f32) -> f32 {
    let count = text.chars().count();
    if count == 0 {
        return 0.0;
    }
    let advance = font_size * GLYPH_ADVANCE_RATIO;
    (count as f32) * advance
}

/// Renders single-line UTF-8 text left-aligned starting at `(x, top_y)` clipped to `max_width`.
///
/// Returns the number of visible glyphs drawn.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_line(
    pixmap: &mut Pixmap,
    text: &str,
    x: f32,
    top_y: f32,
    font_size: f32,
    max_width: f32,
    color: Color,
    transform: Transform,
) -> usize {
    if text.is_empty() || font_size <= 2.0 || max_width <= 2.0 {
        return 0;
    }
    let advance = font_size * GLYPH_ADVANCE_RATIO;
    let glyph_w = font_size * 0.50;
    let glyph_h = font_size;
    let stroke_w = (font_size * 0.115).clamp(1.0, 2.4);

    let mut pb = PathBuilder::new();
    let mut cursor_x = x;
    let mut drawn = 0usize;

    for ch in text.chars() {
        if cursor_x + glyph_w > x + max_width {
            break;
        }
        if ch != ' ' && ch != '\t' {
            append_glyph_strokes(&mut pb, ch, cursor_x, top_y, glyph_w, glyph_h);
            drawn += 1;
        }
        cursor_x += advance;
    }

    if let Some(path) = pb.finish() {
        let mut paint = Paint::default();
        paint.set_color(to_skia_color(color));
        paint.anti_alias = true;
        let stroke = Stroke {
            width: stroke_w,
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Stroke::default()
        };
        pixmap.stroke_path(&path, &paint, &stroke, transform, None);
    }

    drawn
}

/// Renders word-wrapped UTF-8 text within `max_width` and at most `max_lines` lines.
#[allow(clippy::too_many_arguments, clippy::cast_precision_loss)]
pub fn draw_text_wrapped(
    pixmap: &mut Pixmap,
    text: &str,
    x: f32,
    top_y: f32,
    font_size: f32,
    line_height: f32,
    max_width: f32,
    max_lines: usize,
    color: Color,
    transform: Transform,
) -> usize {
    if text.is_empty() || max_lines == 0 || max_width <= font_size {
        return 0;
    }
    let advance = font_size * GLYPH_ADVANCE_RATIO;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let max_chars_per_line = ((max_width / advance).floor().max(1.0)) as usize;

    let mut lines: Vec<String> = Vec::with_capacity(max_lines);
    let mut current = String::new();
    let mut current_chars = 0usize;

    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if current_chars == 0 {
            if word_len <= max_chars_per_line {
                current.push_str(word);
                current_chars = word_len;
            } else {
                let clipped: String = word.chars().take(max_chars_per_line).collect();
                current.push_str(&clipped);
                current_chars = clipped.chars().count();
            }
        } else if current_chars + 1 + word_len <= max_chars_per_line {
            current.push(' ');
            current.push_str(word);
            current_chars += 1 + word_len;
        } else {
            lines.push(std::mem::take(&mut current));
            if lines.len() >= max_lines {
                break;
            }
            let clipped: String = word.chars().take(max_chars_per_line).collect();
            current_chars = clipped.chars().count();
            current = clipped;
        }
    }
    if !current.is_empty() && lines.len() < max_lines {
        lines.push(current);
    }

    let mut total_drawn = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let ly = top_y + (idx as f32) * line_height;
        total_drawn += draw_text_line(pixmap, line, x, ly, font_size, max_width, color, transform);
    }
    total_drawn
}

/// Decomposes common Latin-1 accented characters into `(base_ascii, accent_kind)` so UTF-8
/// European text renders legibly alongside full ASCII and UI symbols.
fn decompose_latin(ch: char) -> Option<(char, u8)> {
    match ch {
        'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' => Some(('a', 1)),
        'Á' | 'À' | 'Â' | 'Ä' | 'Ã' | 'Å' => Some(('A', 1)),
        'é' | 'è' | 'ê' | 'ë' => Some(('e', 1)),
        'É' | 'È' | 'Ê' | 'Ë' => Some(('E', 1)),
        'í' | 'ì' | 'î' | 'ï' => Some(('i', 1)),
        'Í' | 'Ì' | 'Î' | 'Ï' => Some(('I', 1)),
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' => Some(('o', 1)),
        'Ó' | 'Ò' | 'Ô' | 'Ö' | 'Õ' | 'Ø' => Some(('O', 1)),
        'ú' | 'ù' | 'û' | 'ü' => Some(('u', 1)),
        'Ú' | 'Ù' | 'Û' | 'Ü' => Some(('U', 1)),
        'ñ' => Some(('n', 2)),
        'Ñ' => Some(('N', 2)),
        'ç' => Some(('c', 0)),
        'Ç' => Some(('C', 0)),
        _ => None,
    }
}

/// Appends normalized vector strokes for a single character inside bounding box `(x, y, w, h)`.
/// Normalized coordinates `(nx, ny)` in `[0.0..=1.0]` map to `(x + nx * w, y + ny * h)`.
#[allow(clippy::too_many_lines)]
fn append_glyph_strokes(pb: &mut PathBuilder, ch: char, x: f32, y: f32, w: f32, h: f32) {
    let seg = |pb: &mut PathBuilder, x0: f32, y0: f32, x1: f32, y1: f32| {
        pb.move_to(x + x0 * w, y + y0 * h);
        pb.line_to(x + x1 * w, y + y1 * h);
    };
    let poly = |pb: &mut PathBuilder, pts: &[(f32, f32)]| {
        if let Some(&(px0, py0)) = pts.first() {
            pb.move_to(x + px0 * w, y + py0 * h);
            for &(px, py) in &pts[1..] {
                pb.line_to(x + px * w, y + py * h);
            }
        }
    };

    if let Some((base, accent)) = decompose_latin(ch) {
        append_glyph_strokes(pb, base, x, y, w, h);
        if accent == 1 {
            seg(pb, 0.35, 0.04, 0.65, -0.06);
        } else if accent == 2 {
            poly(pb, &[(0.2, 0.02), (0.4, -0.06), (0.6, 0.02), (0.8, -0.06)]);
        }
        return;
    }

    match ch {
        // Uppercase A-Z (clean geometric Hershey-style vector strokes)
        'A' => {
            poly(pb, &[(0.05, 0.90), (0.50, 0.10), (0.95, 0.90)]);
            seg(pb, 0.22, 0.62, 0.78, 0.62);
        }
        'B' => {
            poly(
                pb,
                &[
                    (0.12, 0.90),
                    (0.12, 0.10),
                    (0.68, 0.10),
                    (0.88, 0.22),
                    (0.88, 0.38),
                    (0.68, 0.48),
                    (0.12, 0.48),
                ],
            );
            poly(
                pb,
                &[
                    (0.68, 0.48),
                    (0.92, 0.60),
                    (0.92, 0.78),
                    (0.68, 0.90),
                    (0.12, 0.90),
                ],
            );
        }
        'C' => poly(
            pb,
            &[
                (0.90, 0.24),
                (0.70, 0.10),
                (0.32, 0.10),
                (0.10, 0.30),
                (0.10, 0.70),
                (0.32, 0.90),
                (0.70, 0.90),
                (0.90, 0.76),
            ],
        ),
        'D' => poly(
            pb,
            &[
                (0.12, 0.90),
                (0.12, 0.10),
                (0.62, 0.10),
                (0.90, 0.30),
                (0.90, 0.70),
                (0.62, 0.90),
                (0.12, 0.90),
            ],
        ),
        'E' => {
            poly(
                pb,
                &[(0.88, 0.10), (0.14, 0.10), (0.14, 0.90), (0.88, 0.90)],
            );
            seg(pb, 0.14, 0.48, 0.74, 0.48);
        }
        'F' => {
            poly(pb, &[(0.88, 0.10), (0.14, 0.10), (0.14, 0.90)]);
            seg(pb, 0.14, 0.48, 0.74, 0.48);
        }
        'G' => {
            poly(
                pb,
                &[
                    (0.88, 0.24),
                    (0.68, 0.10),
                    (0.30, 0.10),
                    (0.10, 0.30),
                    (0.10, 0.70),
                    (0.30, 0.90),
                    (0.74, 0.90),
                    (0.90, 0.74),
                    (0.90, 0.52),
                    (0.54, 0.52),
                ],
            );
        }
        'H' => {
            seg(pb, 0.12, 0.10, 0.12, 0.90);
            seg(pb, 0.88, 0.10, 0.88, 0.90);
            seg(pb, 0.12, 0.48, 0.88, 0.48);
        }
        'I' => {
            seg(pb, 0.24, 0.10, 0.76, 0.10);
            seg(pb, 0.50, 0.10, 0.50, 0.90);
            seg(pb, 0.24, 0.90, 0.76, 0.90);
        }
        'J' => poly(
            pb,
            &[
                (0.28, 0.10),
                (0.82, 0.10),
                (0.82, 0.72),
                (0.62, 0.90),
                (0.30, 0.90),
                (0.12, 0.74),
            ],
        ),
        'K' => {
            seg(pb, 0.14, 0.10, 0.14, 0.90);
            poly(pb, &[(0.88, 0.10), (0.14, 0.54), (0.90, 0.90)]);
        }
        'L' => poly(pb, &[(0.14, 0.10), (0.14, 0.90), (0.88, 0.90)]),
        'M' => poly(
            pb,
            &[
                (0.08, 0.90),
                (0.08, 0.10),
                (0.50, 0.58),
                (0.92, 0.10),
                (0.92, 0.90),
            ],
        ),
        'N' => poly(
            pb,
            &[(0.12, 0.90), (0.12, 0.10), (0.88, 0.90), (0.88, 0.10)],
        ),
        'O' => poly(
            pb,
            &[
                (0.30, 0.10),
                (0.70, 0.10),
                (0.90, 0.28),
                (0.90, 0.72),
                (0.70, 0.90),
                (0.30, 0.90),
                (0.10, 0.72),
                (0.10, 0.28),
                (0.30, 0.10),
            ],
        ),
        'P' => poly(
            pb,
            &[
                (0.14, 0.90),
                (0.14, 0.10),
                (0.68, 0.10),
                (0.90, 0.22),
                (0.90, 0.42),
                (0.68, 0.54),
                (0.14, 0.54),
            ],
        ),
        'Q' => {
            poly(
                pb,
                &[
                    (0.30, 0.10),
                    (0.70, 0.10),
                    (0.90, 0.28),
                    (0.90, 0.72),
                    (0.70, 0.90),
                    (0.30, 0.90),
                    (0.10, 0.72),
                    (0.10, 0.28),
                    (0.30, 0.10),
                ],
            );
            seg(pb, 0.56, 0.66, 0.94, 0.94);
        }
        'R' => {
            poly(
                pb,
                &[
                    (0.14, 0.90),
                    (0.14, 0.10),
                    (0.68, 0.10),
                    (0.88, 0.22),
                    (0.88, 0.40),
                    (0.68, 0.52),
                    (0.14, 0.52),
                ],
            );
            seg(pb, 0.52, 0.52, 0.90, 0.90);
        }
        'S' => poly(
            pb,
            &[
                (0.86, 0.22),
                (0.68, 0.10),
                (0.30, 0.10),
                (0.12, 0.24),
                (0.12, 0.38),
                (0.30, 0.48),
                (0.70, 0.52),
                (0.88, 0.64),
                (0.88, 0.78),
                (0.70, 0.90),
                (0.30, 0.90),
                (0.12, 0.78),
            ],
        ),
        'T' => {
            seg(pb, 0.08, 0.10, 0.92, 0.10);
            seg(pb, 0.50, 0.10, 0.50, 0.90);
        }
        'U' => poly(
            pb,
            &[
                (0.12, 0.10),
                (0.12, 0.72),
                (0.30, 0.90),
                (0.70, 0.90),
                (0.88, 0.72),
                (0.88, 0.10),
            ],
        ),
        'V' => poly(pb, &[(0.08, 0.10), (0.50, 0.90), (0.92, 0.10)]),
        'W' => poly(
            pb,
            &[
                (0.06, 0.10),
                (0.26, 0.90),
                (0.50, 0.44),
                (0.74, 0.90),
                (0.94, 0.10),
            ],
        ),
        'X' => {
            seg(pb, 0.12, 0.10, 0.88, 0.90);
            seg(pb, 0.88, 0.10, 0.12, 0.90);
        }
        'Y' => {
            poly(pb, &[(0.10, 0.10), (0.50, 0.50), (0.90, 0.10)]);
            seg(pb, 0.50, 0.50, 0.50, 0.90);
        }
        'Z' => poly(
            pb,
            &[(0.12, 0.10), (0.88, 0.10), (0.12, 0.90), (0.88, 0.90)],
        ),

        // Lowercase a-z
        'a' => {
            poly(
                pb,
                &[
                    (0.20, 0.42),
                    (0.42, 0.34),
                    (0.76, 0.34),
                    (0.86, 0.48),
                    (0.86, 0.90),
                ],
            );
            poly(
                pb,
                &[
                    (0.86, 0.60),
                    (0.30, 0.60),
                    (0.14, 0.72),
                    (0.14, 0.82),
                    (0.30, 0.90),
                    (0.68, 0.90),
                    (0.86, 0.78),
                ],
            );
        }
        'b' => {
            seg(pb, 0.14, 0.08, 0.14, 0.90);
            poly(
                pb,
                &[
                    (0.14, 0.48),
                    (0.34, 0.34),
                    (0.70, 0.34),
                    (0.88, 0.50),
                    (0.88, 0.74),
                    (0.70, 0.90),
                    (0.34, 0.90),
                    (0.14, 0.78),
                ],
            );
        }
        'c' => poly(
            pb,
            &[
                (0.86, 0.46),
                (0.68, 0.34),
                (0.34, 0.34),
                (0.14, 0.50),
                (0.14, 0.74),
                (0.34, 0.90),
                (0.68, 0.90),
                (0.86, 0.78),
            ],
        ),
        'd' => {
            seg(pb, 0.86, 0.08, 0.86, 0.90);
            poly(
                pb,
                &[
                    (0.86, 0.48),
                    (0.66, 0.34),
                    (0.30, 0.34),
                    (0.12, 0.50),
                    (0.12, 0.74),
                    (0.30, 0.90),
                    (0.66, 0.90),
                    (0.86, 0.78),
                ],
            );
        }
        'e' => poly(
            pb,
            &[
                (0.14, 0.62),
                (0.88, 0.62),
                (0.88, 0.48),
                (0.70, 0.34),
                (0.32, 0.34),
                (0.14, 0.50),
                (0.14, 0.74),
                (0.34, 0.90),
                (0.74, 0.90),
                (0.86, 0.80),
            ],
        ),
        'f' => {
            poly(
                pb,
                &[(0.82, 0.14), (0.64, 0.08), (0.44, 0.18), (0.44, 0.90)],
            );
            seg(pb, 0.18, 0.40, 0.76, 0.40);
        }
        'g' => {
            poly(
                pb,
                &[
                    (0.86, 0.46),
                    (0.66, 0.34),
                    (0.30, 0.34),
                    (0.14, 0.50),
                    (0.14, 0.72),
                    (0.30, 0.86),
                    (0.66, 0.86),
                    (0.86, 0.72),
                ],
            );
            poly(
                pb,
                &[(0.86, 0.34), (0.86, 0.98), (0.66, 1.08), (0.28, 1.08)],
            );
        }
        'h' => {
            seg(pb, 0.16, 0.08, 0.16, 0.90);
            poly(
                pb,
                &[
                    (0.16, 0.50),
                    (0.36, 0.34),
                    (0.72, 0.34),
                    (0.86, 0.48),
                    (0.86, 0.90),
                ],
            );
        }
        'i' => {
            seg(pb, 0.50, 0.12, 0.50, 0.18);
            seg(pb, 0.50, 0.36, 0.50, 0.90);
        }
        'j' => {
            seg(pb, 0.62, 0.12, 0.62, 0.18);
            poly(
                pb,
                &[(0.62, 0.36), (0.62, 0.98), (0.44, 1.08), (0.22, 1.04)],
            );
        }
        'k' => {
            seg(pb, 0.16, 0.08, 0.16, 0.90);
            poly(pb, &[(0.84, 0.36), (0.18, 0.64), (0.86, 0.90)]);
        }
        'l' => seg(pb, 0.48, 0.08, 0.48, 0.90),
        'm' => {
            seg(pb, 0.06, 0.34, 0.06, 0.90);
            poly(
                pb,
                &[
                    (0.06, 0.46),
                    (0.24, 0.34),
                    (0.44, 0.34),
                    (0.50, 0.46),
                    (0.50, 0.90),
                ],
            );
            poly(
                pb,
                &[
                    (0.50, 0.46),
                    (0.66, 0.34),
                    (0.84, 0.34),
                    (0.94, 0.46),
                    (0.94, 0.90),
                ],
            );
        }
        'n' => {
            seg(pb, 0.16, 0.34, 0.16, 0.90);
            poly(
                pb,
                &[
                    (0.16, 0.48),
                    (0.36, 0.34),
                    (0.72, 0.34),
                    (0.86, 0.48),
                    (0.86, 0.90),
                ],
            );
        }
        'o' => poly(
            pb,
            &[
                (0.32, 0.34),
                (0.68, 0.34),
                (0.88, 0.50),
                (0.88, 0.74),
                (0.68, 0.90),
                (0.32, 0.90),
                (0.12, 0.74),
                (0.12, 0.50),
                (0.32, 0.34),
            ],
        ),
        'p' => {
            seg(pb, 0.14, 0.34, 0.14, 1.08);
            poly(
                pb,
                &[
                    (0.14, 0.48),
                    (0.34, 0.34),
                    (0.70, 0.34),
                    (0.88, 0.50),
                    (0.88, 0.74),
                    (0.70, 0.88),
                    (0.34, 0.88),
                    (0.14, 0.76),
                ],
            );
        }
        'q' => {
            seg(pb, 0.86, 0.34, 0.86, 1.08);
            poly(
                pb,
                &[
                    (0.86, 0.48),
                    (0.66, 0.34),
                    (0.30, 0.34),
                    (0.12, 0.50),
                    (0.12, 0.74),
                    (0.30, 0.88),
                    (0.66, 0.88),
                    (0.86, 0.76),
                ],
            );
        }
        'r' => {
            seg(pb, 0.22, 0.34, 0.22, 0.90);
            poly(
                pb,
                &[(0.22, 0.50), (0.44, 0.34), (0.78, 0.34), (0.86, 0.42)],
            );
        }
        's' => poly(
            pb,
            &[
                (0.82, 0.42),
                (0.64, 0.34),
                (0.30, 0.34),
                (0.16, 0.44),
                (0.16, 0.54),
                (0.34, 0.60),
                (0.70, 0.64),
                (0.84, 0.74),
                (0.84, 0.82),
                (0.66, 0.90),
                (0.28, 0.90),
                (0.14, 0.80),
            ],
        ),
        't' => {
            poly(
                pb,
                &[(0.44, 0.14), (0.44, 0.80), (0.58, 0.90), (0.80, 0.88)],
            );
            seg(pb, 0.20, 0.38, 0.76, 0.38);
        }
        'u' => {
            poly(
                pb,
                &[
                    (0.14, 0.34),
                    (0.14, 0.76),
                    (0.32, 0.90),
                    (0.68, 0.90),
                    (0.86, 0.76),
                ],
            );
            seg(pb, 0.86, 0.34, 0.86, 0.90);
        }
        'v' => poly(pb, &[(0.12, 0.34), (0.50, 0.90), (0.88, 0.34)]),
        'w' => poly(
            pb,
            &[
                (0.06, 0.34),
                (0.26, 0.90),
                (0.50, 0.54),
                (0.74, 0.90),
                (0.94, 0.34),
            ],
        ),
        'x' => {
            seg(pb, 0.14, 0.34, 0.86, 0.90);
            seg(pb, 0.86, 0.34, 0.14, 0.90);
        }
        'y' => {
            poly(pb, &[(0.14, 0.34), (0.50, 0.86), (0.86, 0.34)]);
            poly(pb, &[(0.50, 0.86), (0.36, 1.06), (0.18, 1.08)]);
        }
        'z' => poly(
            pb,
            &[(0.14, 0.34), (0.86, 0.34), (0.14, 0.90), (0.86, 0.90)],
        ),

        // Digits 0-9
        '0' => {
            poly(
                pb,
                &[
                    (0.30, 0.10),
                    (0.70, 0.10),
                    (0.88, 0.28),
                    (0.88, 0.72),
                    (0.70, 0.90),
                    (0.30, 0.90),
                    (0.12, 0.72),
                    (0.12, 0.28),
                    (0.30, 0.10),
                ],
            );
            seg(pb, 0.24, 0.74, 0.76, 0.26);
        }
        '1' => {
            poly(pb, &[(0.26, 0.26), (0.52, 0.10), (0.52, 0.90)]);
            seg(pb, 0.24, 0.90, 0.80, 0.90);
        }
        '2' => poly(
            pb,
            &[
                (0.14, 0.28),
                (0.32, 0.10),
                (0.70, 0.10),
                (0.88, 0.26),
                (0.88, 0.42),
                (0.14, 0.90),
                (0.88, 0.90),
            ],
        ),
        '3' => {
            poly(
                pb,
                &[
                    (0.16, 0.20),
                    (0.36, 0.10),
                    (0.70, 0.10),
                    (0.86, 0.24),
                    (0.86, 0.38),
                    (0.66, 0.48),
                    (0.38, 0.48),
                ],
            );
            poly(
                pb,
                &[
                    (0.66, 0.48),
                    (0.88, 0.60),
                    (0.88, 0.76),
                    (0.70, 0.90),
                    (0.32, 0.90),
                    (0.14, 0.78),
                ],
            );
        }
        '4' => {
            poly(
                pb,
                &[(0.72, 0.90), (0.72, 0.10), (0.12, 0.64), (0.90, 0.64)],
            );
        }
        '5' => poly(
            pb,
            &[
                (0.84, 0.10),
                (0.18, 0.10),
                (0.16, 0.46),
                (0.66, 0.46),
                (0.88, 0.58),
                (0.88, 0.76),
                (0.68, 0.90),
                (0.28, 0.90),
                (0.14, 0.78),
            ],
        ),
        '6' => poly(
            pb,
            &[
                (0.80, 0.18),
                (0.62, 0.10),
                (0.32, 0.10),
                (0.14, 0.30),
                (0.14, 0.74),
                (0.32, 0.90),
                (0.70, 0.90),
                (0.88, 0.74),
                (0.88, 0.58),
                (0.70, 0.46),
                (0.32, 0.46),
                (0.14, 0.58),
            ],
        ),
        '7' => poly(pb, &[(0.12, 0.10), (0.88, 0.10), (0.36, 0.90)]),
        '8' => {
            poly(
                pb,
                &[
                    (0.32, 0.48),
                    (0.16, 0.36),
                    (0.16, 0.22),
                    (0.34, 0.10),
                    (0.66, 0.10),
                    (0.84, 0.22),
                    (0.84, 0.36),
                    (0.68, 0.48),
                    (0.32, 0.48),
                    (0.12, 0.60),
                    (0.12, 0.76),
                    (0.32, 0.90),
                    (0.68, 0.90),
                    (0.88, 0.76),
                    (0.88, 0.60),
                    (0.68, 0.48),
                ],
            );
        }
        '9' => poly(
            pb,
            &[
                (0.20, 0.82),
                (0.38, 0.90),
                (0.68, 0.90),
                (0.86, 0.70),
                (0.86, 0.26),
                (0.68, 0.10),
                (0.30, 0.10),
                (0.14, 0.26),
                (0.14, 0.42),
                (0.30, 0.54),
                (0.68, 0.54),
                (0.86, 0.42),
            ],
        ),

        // Punctuation & UI symbols
        '.' => seg(pb, 0.46, 0.84, 0.54, 0.90),
        ',' => poly(pb, &[(0.52, 0.82), (0.48, 0.94), (0.36, 1.02)]),
        ':' => {
            seg(pb, 0.48, 0.36, 0.52, 0.42);
            seg(pb, 0.48, 0.82, 0.52, 0.88);
        }
        ';' => {
            seg(pb, 0.48, 0.36, 0.52, 0.42);
            poly(pb, &[(0.52, 0.82), (0.46, 0.96), (0.34, 1.02)]);
        }
        '!' => {
            seg(pb, 0.50, 0.10, 0.50, 0.66);
            seg(pb, 0.50, 0.84, 0.50, 0.90);
        }
        '?' => {
            poly(
                pb,
                &[
                    (0.18, 0.26),
                    (0.34, 0.10),
                    (0.68, 0.10),
                    (0.84, 0.24),
                    (0.84, 0.38),
                    (0.50, 0.54),
                    (0.50, 0.68),
                ],
            );
            seg(pb, 0.50, 0.84, 0.50, 0.90);
        }
        '-' | '–' | '—' => seg(pb, 0.14, 0.54, 0.86, 0.54),
        '_' => seg(pb, 0.08, 0.94, 0.92, 0.94),
        '+' => {
            seg(pb, 0.14, 0.52, 0.86, 0.52);
            seg(pb, 0.50, 0.24, 0.50, 0.80);
        }
        '=' => {
            seg(pb, 0.14, 0.40, 0.86, 0.40);
            seg(pb, 0.14, 0.64, 0.86, 0.64);
        }
        '/' => seg(pb, 0.20, 0.90, 0.80, 0.10),
        '\\' => seg(pb, 0.20, 0.10, 0.80, 0.90),
        '|' => seg(pb, 0.50, 0.06, 0.50, 0.94),
        '(' => poly(
            pb,
            &[(0.72, 0.08), (0.38, 0.30), (0.38, 0.72), (0.72, 0.94)],
        ),
        ')' => poly(
            pb,
            &[(0.28, 0.08), (0.62, 0.30), (0.62, 0.72), (0.28, 0.94)],
        ),
        '[' => poly(
            pb,
            &[(0.72, 0.08), (0.34, 0.08), (0.34, 0.94), (0.72, 0.94)],
        ),
        ']' => poly(
            pb,
            &[(0.28, 0.08), (0.66, 0.08), (0.66, 0.94), (0.28, 0.94)],
        ),
        '<' => poly(pb, &[(0.82, 0.24), (0.18, 0.52), (0.82, 0.80)]),
        '>' => poly(pb, &[(0.18, 0.24), (0.82, 0.52), (0.18, 0.80)]),
        '\'' => seg(pb, 0.50, 0.10, 0.46, 0.32),
        '"' => {
            seg(pb, 0.34, 0.10, 0.34, 0.32);
            seg(pb, 0.66, 0.10, 0.66, 0.32);
        }
        '$' => {
            append_glyph_strokes(pb, 'S', x, y, w, h);
            seg(pb, 0.50, 0.02, 0.50, 0.98);
        }
        '#' => {
            seg(pb, 0.34, 0.12, 0.24, 0.88);
            seg(pb, 0.76, 0.12, 0.66, 0.88);
            seg(pb, 0.10, 0.36, 0.90, 0.36);
            seg(pb, 0.10, 0.66, 0.90, 0.66);
        }
        '%' => {
            seg(pb, 0.16, 0.88, 0.84, 0.12);
            poly(
                pb,
                &[
                    (0.20, 0.20),
                    (0.34, 0.20),
                    (0.34, 0.34),
                    (0.20, 0.34),
                    (0.20, 0.20),
                ],
            );
            poly(
                pb,
                &[
                    (0.66, 0.66),
                    (0.80, 0.66),
                    (0.80, 0.80),
                    (0.66, 0.80),
                    (0.66, 0.66),
                ],
            );
        }
        '*' => {
            seg(pb, 0.50, 0.16, 0.50, 0.58);
            seg(pb, 0.22, 0.26, 0.78, 0.48);
            seg(pb, 0.78, 0.26, 0.22, 0.48);
        }
        '@' => {
            poly(
                pb,
                &[
                    (0.72, 0.64),
                    (0.72, 0.38),
                    (0.46, 0.38),
                    (0.32, 0.52),
                    (0.32, 0.66),
                    (0.50, 0.72),
                    (0.84, 0.66),
                    (0.90, 0.44),
                    (0.76, 0.16),
                    (0.36, 0.16),
                    (0.12, 0.40),
                    (0.12, 0.72),
                    (0.36, 0.90),
                    (0.78, 0.90),
                ],
            );
        }
        '&' => poly(
            pb,
            &[
                (0.88, 0.88),
                (0.24, 0.32),
                (0.24, 0.18),
                (0.42, 0.10),
                (0.62, 0.18),
                (0.62, 0.32),
                (0.16, 0.60),
                (0.16, 0.78),
                (0.36, 0.90),
                (0.66, 0.84),
                (0.88, 0.56),
            ],
        ),
        '·' | '•' => {
            poly(
                pb,
                &[
                    (0.44, 0.48),
                    (0.56, 0.48),
                    (0.56, 0.58),
                    (0.44, 0.58),
                    (0.44, 0.48),
                ],
            );
        }
        '×' => {
            seg(pb, 0.20, 0.28, 0.80, 0.78);
            seg(pb, 0.80, 0.28, 0.20, 0.78);
        }
        '…' => {
            seg(pb, 0.14, 0.86, 0.18, 0.86);
            seg(pb, 0.48, 0.86, 0.52, 0.86);
            seg(pb, 0.82, 0.86, 0.86, 0.86);
        }
        '→' => {
            seg(pb, 0.10, 0.52, 0.88, 0.52);
            poly(pb, &[(0.62, 0.30), (0.88, 0.52), (0.62, 0.74)]);
        }
        '←' => {
            seg(pb, 0.12, 0.52, 0.90, 0.52);
            poly(pb, &[(0.38, 0.30), (0.12, 0.52), (0.38, 0.74)]);
        }
        '✓' => poly(pb, &[(0.12, 0.54), (0.40, 0.84), (0.88, 0.20)]),
        _ => {
            // Distinct outlined glyph cell for arbitrary Unicode (never invisible or a solid bar).
            poly(
                pb,
                &[
                    (0.16, 0.18),
                    (0.84, 0.18),
                    (0.84, 0.86),
                    (0.16, 0.86),
                    (0.16, 0.18),
                ],
            );
            seg(pb, 0.32, 0.52, 0.68, 0.52);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_distinct_readable_glyphs_for_different_strings() {
        let mut pm_a = Pixmap::new(160, 32).expect("pixmap a");
        let mut pm_b = Pixmap::new(160, 32).expect("pixmap b");
        let white = Color {
            r: 255,
            g: 255,
            b: 255,
            a: 255,
        };

        let drawn_a = draw_text_line(
            &mut pm_a,
            "SYMBIOSIS",
            8.0,
            8.0,
            12.0,
            140.0,
            white,
            Transform::identity(),
        );
        let drawn_b = draw_text_line(
            &mut pm_b,
            "Esc×2 · OK",
            8.0,
            8.0,
            12.0,
            140.0,
            white,
            Transform::identity(),
        );
        assert_eq!(drawn_a, 9);
        assert_eq!(drawn_b, 8);
        assert_ne!(pm_a.data(), pm_b.data());
        assert!(pm_a.data().chunks_exact(4).filter(|p| p[3] > 0).count() > 80);
    }
}
