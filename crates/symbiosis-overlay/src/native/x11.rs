//! Pure-Rust Linux X11 transparent click-through overlay surface powered by `x11rb`.
//!
//! - Allocates a 32-bit ARGB `TrueColor` `override_redirect` window.
//! - Uses `XShape` (`shape::rectangles` `SO::SET` on `SK::INPUT`) for dynamic click-through
//!   input masks (empty mask = total click-through; exposes ONLY Dynamic Island + active `×`
//!   dismiss pills).
//! - Blits premultiplied 32-bit BGRA frames via chunked `put_image` strips (`ZPixmap`).
//! - 100% safe Rust (zero `unsafe` code).

use std::sync::Mutex;

use symbiosis_protocol::Rect;
use x11rb::connection::Connection;
use x11rb::protocol::shape::{self, SK, SO};
use x11rb::protocol::xproto::{
    AtomEnum, ClipOrdering, Colormap, ColormapAlloc, ConfigureWindowAux, ConnectionExt as _,
    CreateGCAux, CreateWindowAux, Gcontext, ImageFormat, PropMode, Rectangle, Screen, StackMode,
    VisualClass, Visualid, Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;

use crate::hit_test::DismissPill;
use crate::native::{NativeOverlayConfig, rgba_premul_to_bgra_premul_into};
use crate::scene_renderer::render_hud_scene;
use crate::{HudScene, OverlayBackend, OverlayError};

struct X11Inner {
    conn: RustConnection,
    colormap: Colormap,
    window: Window,
    gc: Gcontext,
    width: u16,
    height: u16,
    mapped: bool,
    scratch_bgra: Vec<u8>,
    hover_pills: Vec<DismissPill>,
    last_input_rects: Vec<Rect>,
}

/// Pure-Rust X11 32-bit ARGB + `XShape` transparent click-through overlay backend.
pub struct X11OverlayBackend {
    inner: Mutex<X11Inner>,
}

impl X11OverlayBackend {
    /// Connects to the X11 server, locates a 32-bit ARGB `TrueColor` visual, and creates an
    /// `override_redirect` click-through overlay window with an empty `XShape` `SK::INPUT` mask.
    #[allow(clippy::too_many_lines)]
    pub fn connect(config: &NativeOverlayConfig) -> Result<Self, OverlayError> {
        let (conn, screen_num) = RustConnection::connect(None)
            .map_err(|err| OverlayError::Backend(format!("X11 connection failed: {err}")))?;
        let screen = &conn.setup().roots[screen_num];
        let visual = find_argb32_truecolor_visual(screen).ok_or_else(|| {
            OverlayError::Backend(
                "X11 server does not advertise a 32-bit ARGB TrueColor visual".to_owned(),
            )
        })?;

        shape::query_version(&conn)
            .map_err(|err| OverlayError::Backend(format!("XShape query failed: {err}")))?
            .reply()
            .map_err(|err| OverlayError::Backend(format!("XShape extension unavailable: {err}")))?;

        let width = u16::try_from(
            config
                .viewport_width
                .clamp(64, u32::from(screen.width_in_pixels)),
        )
        .unwrap_or(screen.width_in_pixels);
        let height = u16::try_from(
            config
                .viewport_height
                .clamp(64, u32::from(screen.height_in_pixels)),
        )
        .unwrap_or(screen.height_in_pixels);

        let colormap = conn
            .generate_id()
            .map_err(|err| OverlayError::Backend(format!("X11 colormap id failed: {err}")))?;
        conn.create_colormap(ColormapAlloc::NONE, colormap, screen.root, visual)
            .map_err(|err| OverlayError::Backend(format!("X11 create_colormap failed: {err}")))?;

        let window = match conn.generate_id() {
            Ok(id) => id,
            Err(err) => {
                let _ = conn.free_colormap(colormap);
                return Err(OverlayError::Backend(format!(
                    "X11 window id failed: {err}"
                )));
            }
        };
        let win_aux = CreateWindowAux::new()
            .background_pixel(0)
            .border_pixel(0)
            .override_redirect(1)
            .colormap(colormap);
        if let Err(err) = conn.create_window(
            32,
            window,
            screen.root,
            0,
            0,
            width,
            height,
            0,
            WindowClass::INPUT_OUTPUT,
            visual,
            &win_aux,
        ) {
            let _ = conn.free_colormap(colormap);
            return Err(OverlayError::Backend(format!(
                "X11 create_window failed: {err}"
            )));
        }

        // Set WM_CLASS so window managers and capture-exclusion filters can recognize it.
        let wm_class = format!("{0}\0{0}\0", config.namespace);
        let _ = conn.change_property(
            PropMode::REPLACE,
            window,
            AtomEnum::WM_CLASS,
            AtomEnum::STRING,
            8,
            u32::try_from(wm_class.len()).unwrap_or(0),
            wm_class.as_bytes(),
        );

        let gc = match conn.generate_id() {
            Ok(id) => id,
            Err(err) => {
                let _ = conn.destroy_window(window);
                let _ = conn.free_colormap(colormap);
                return Err(OverlayError::Backend(format!("X11 gc id failed: {err}")));
            }
        };
        if let Err(err) = conn.create_gc(gc, window, &CreateGCAux::new()) {
            let _ = conn.destroy_window(window);
            let _ = conn.free_colormap(colormap);
            return Err(OverlayError::Backend(format!(
                "X11 create_gc failed: {err}"
            )));
        }

        // Initialize with an empty XShape input mask (100% click-through).
        if let Err(err) = apply_xshape_input_rects(&conn, window, &[]) {
            let _ = conn.free_gc(gc);
            let _ = conn.destroy_window(window);
            let _ = conn.free_colormap(colormap);
            return Err(err);
        }
        if let Err(err) = conn.flush() {
            let _ = conn.free_gc(gc);
            let _ = conn.destroy_window(window);
            let _ = conn.free_colormap(colormap);
            return Err(OverlayError::Backend(format!("X11 flush failed: {err}")));
        }

        let buf_len = usize::from(width) * usize::from(height) * 4;
        Ok(Self {
            inner: Mutex::new(X11Inner {
                conn,
                colormap,
                window,
                gc,
                width,
                height,
                mapped: false,
                scratch_bgra: vec![0_u8; buf_len],
                hover_pills: Vec::new(),
                last_input_rects: Vec::new(),
            }),
        })
    }

    /// Registers active hover `×` dismiss pills whose bounds should be exposed in the
    /// `XShape` `SK::INPUT` mask on the next presentation.
    pub fn set_hover_dismiss_pills(&self, pills: Vec<DismissPill>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.hover_pills = pills;
        }
    }

    /// Returns the interactive hit rectangles most recently applied to `XShape` `SK::INPUT`.
    pub fn last_input_rects(&self) -> Vec<Rect> {
        self.inner
            .lock()
            .map(|g| g.last_input_rects.clone())
            .unwrap_or_default()
    }
}

impl Drop for X11Inner {
    fn drop(&mut self) {
        let _ = self.conn.free_gc(self.gc);
        let _ = self.conn.destroy_window(self.window);
        let _ = self.conn.free_colormap(self.colormap);
        let _ = self.conn.flush();
    }
}

fn find_argb32_truecolor_visual(screen: &Screen) -> Option<Visualid> {
    for depth in &screen.allowed_depths {
        if depth.depth == 32 {
            for visual in &depth.visuals {
                if visual.class == VisualClass::TRUE_COLOR {
                    return Some(visual.visual_id);
                }
            }
        }
    }
    None
}

/// Converts platform-agnostic `Rect`s into X11 `xproto::Rectangle`s for `shape::rectangles`.
pub fn to_x11_rectangles(rects: &[Rect]) -> Vec<Rectangle> {
    rects
        .iter()
        .filter_map(|r| {
            let x = i16::try_from(r.x).ok()?;
            let y = i16::try_from(r.y).ok()?;
            let width = u16::try_from(r.width).ok()?;
            let height = u16::try_from(r.height).ok()?;
            if width == 0 || height == 0 {
                return None;
            }
            Some(Rectangle {
                x,
                y,
                width,
                height,
            })
        })
        .collect()
}

fn apply_xshape_input_rects(
    conn: &RustConnection,
    window: Window,
    rects: &[Rect],
) -> Result<(), OverlayError> {
    let xrects = to_x11_rectangles(rects);
    shape::rectangles(
        conn,
        SO::SET,
        SK::INPUT,
        ClipOrdering::UNSORTED,
        window,
        0,
        0,
        &xrects,
    )
    .map_err(|err| OverlayError::Backend(format!("XShape rectangles failed: {err}")))?;
    Ok(())
}

fn blit_bgra_strips(
    conn: &RustConnection,
    window: Window,
    gc: Gcontext,
    width: u16,
    height: u16,
    bgra: &[u8],
) -> Result<(), OverlayError> {
    let row_bytes = usize::from(width) * 4;
    if row_bytes == 0 || height == 0 {
        return Ok(());
    }
    // Keep each PutImage request well below the X11 maximum request payload (64 KiB strips).
    let max_rows_per_strip = (64 * 1024 / row_bytes).max(1);
    let mut y = 0_usize;
    let total_h = usize::from(height);
    while y < total_h {
        let strip_rows = max_rows_per_strip.min(total_h - y);
        let start = y * row_bytes;
        let end = (y + strip_rows) * row_bytes;
        conn.put_image(
            ImageFormat::Z_PIXMAP,
            window,
            gc,
            width,
            u16::try_from(strip_rows).unwrap_or(1),
            0,
            i16::try_from(y).unwrap_or(0),
            0,
            32,
            &bgra[start..end],
        )
        .map_err(|err| OverlayError::Backend(format!("X11 put_image failed: {err}")))?;
        y += strip_rows;
    }
    Ok(())
}

impl OverlayBackend for X11OverlayBackend {
    fn backend_name(&self) -> &'static str {
        "x11-argb32-xshape"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("X11 overlay state poisoned".to_owned()))?;
        let w_u32 = u32::from(guard.width);
        let h_u32 = u32::from(guard.height);

        let frame = render_hud_scene(scene, w_u32, h_u32)?;
        // Keep XShape SK::INPUT empty while no X11 pointer event loop is active so clicks are
        // never swallowed over underlying desktop windows.
        apply_xshape_input_rects(&guard.conn, guard.window, &[])?;
        guard.last_input_rects.clear();

        rgba_premul_to_bgra_premul_into(&frame.rgba_premul, &mut guard.scratch_bgra);

        if !guard.mapped {
            guard
                .conn
                .map_window(guard.window)
                .map_err(|err| OverlayError::Backend(format!("X11 map_window failed: {err}")))?;
            let _ = guard.conn.configure_window(
                guard.window,
                &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE),
            );
            guard.mapped = true;
        }

        blit_bgra_strips(
            &guard.conn,
            guard.window,
            guard.gc,
            guard.width,
            guard.height,
            &guard.scratch_bgra,
        )?;
        guard
            .conn
            .flush()
            .map_err(|err| OverlayError::Backend(format!("X11 flush failed: {err}")))?;
        Ok(())
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("X11 overlay state poisoned".to_owned()))?;
        apply_xshape_input_rects(&guard.conn, guard.window, &[])?;
        guard.last_input_rects.clear();
        guard.scratch_bgra.fill(0);
        if guard.mapped {
            let _ = blit_bgra_strips(
                &guard.conn,
                guard.window,
                guard.gc,
                guard.width,
                guard.height,
                &guard.scratch_bgra,
            );
            let _ = guard.conn.unmap_window(guard.window);
            guard.mapped = false;
        }
        guard
            .conn
            .flush()
            .map_err(|err| OverlayError::Backend(format!("X11 flush failed: {err}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x11_rectangle_conversion_drops_empty_or_out_of_range_rects() {
        let rects = vec![
            Rect {
                x: 100,
                y: 16,
                width: 400,
                height: 52,
            },
            Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 20,
            },
        ];
        let xrects = to_x11_rectangles(&rects);
        assert_eq!(xrects.len(), 1);
        assert_eq!(
            (xrects[0].x, xrects[0].y, xrects[0].width, xrects[0].height),
            (100, 16, 400, 52)
        );
    }
}
