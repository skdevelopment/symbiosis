//! Pure-Rust Linux Wayland click-through overlay surface powered by `wayland-client` +
//! `wayland-protocols-wlr` (`zwlr_layer_shell_v1`).
//!
//! - Uses `Layer::Overlay` with `exclusive_zone = -1` (never reserves screen space).
//! - Double-buffered `wl_shm` `ARGB8888` premultiplied frame presentation (zero `unsafe` code).
//! - Dynamic `wl_region` click-through input mask exposing hit rectangles ONLY for the
//!   Floating Dynamic Island pill and active hover `×` dismiss pills (empty `wl_region`
//!   when rendering pure spatial ink).

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

use symbiosis_protocol::Rect;
use wayland_client::protocol::{
    wl_buffer, wl_compositor, wl_region, wl_registry, wl_shm, wl_shm_pool, wl_surface,
};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};
use wayland_protocols_wlr::layer_shell::v1::client::{
    zwlr_layer_shell_v1::{self, Layer, ZwlrLayerShellV1},
    zwlr_layer_surface_v1::{self, Anchor, KeyboardInteractivity, ZwlrLayerSurfaceV1},
};

use crate::hit_test::DismissPill;
use crate::native::{
    NativeOverlayConfig, interactive_input_rects, rgba_premul_to_bgra_premul_into,
};
use crate::scene_renderer::render_hud_scene;
use crate::{HudScene, OverlayBackend, OverlayError};

struct LayerShellState {
    compositor: Option<wl_compositor::WlCompositor>,
    shm: Option<wl_shm::WlShm>,
    layer_shell: Option<ZwlrLayerShellV1>,
    configured_width: u32,
    configured_height: u32,
    configured: bool,
    closed: bool,
}

impl Dispatch<wl_registry::WlRegistry, ()> for LayerShellState {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            match interface.as_str() {
                "wl_compositor" => {
                    state.compositor = Some(registry.bind::<wl_compositor::WlCompositor, _, _>(
                        name,
                        version.min(4),
                        qh,
                        (),
                    ));
                }
                "wl_shm" => {
                    state.shm =
                        Some(registry.bind::<wl_shm::WlShm, _, _>(name, version.min(1), qh, ()));
                }
                "zwlr_layer_shell_v1" => {
                    state.layer_shell =
                        Some(registry.bind::<ZwlrLayerShellV1, _, _>(name, version.min(4), qh, ()));
                }
                _ => {}
            }
        }
    }
}

impl Dispatch<wl_compositor::WlCompositor, ()> for LayerShellState {
    fn event(
        _: &mut Self,
        _: &wl_compositor::WlCompositor,
        _: wl_compositor::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_surface::WlSurface, ()> for LayerShellState {
    fn event(
        _: &mut Self,
        _: &wl_surface::WlSurface,
        _: wl_surface::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_region::WlRegion, ()> for LayerShellState {
    fn event(
        _: &mut Self,
        _: &wl_region::WlRegion,
        _: wl_region::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_shm::WlShm, ()> for LayerShellState {
    fn event(
        _: &mut Self,
        _: &wl_shm::WlShm,
        _: wl_shm::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_shm_pool::WlShmPool, ()> for LayerShellState {
    fn event(
        _: &mut Self,
        _: &wl_shm_pool::WlShmPool,
        _: wl_shm_pool::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_buffer::WlBuffer, ()> for LayerShellState {
    fn event(
        _: &mut Self,
        _: &wl_buffer::WlBuffer,
        _: wl_buffer::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwlrLayerShellV1, ()> for LayerShellState {
    fn event(
        _: &mut Self,
        _: &ZwlrLayerShellV1,
        _: zwlr_layer_shell_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwlrLayerSurfaceV1, ()> for LayerShellState {
    fn event(
        state: &mut Self,
        layer_surface: &ZwlrLayerSurfaceV1,
        event: zwlr_layer_surface_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_layer_surface_v1::Event::Configure {
                serial,
                width,
                height,
            } => {
                if width > 0 {
                    state.configured_width = width;
                }
                if height > 0 {
                    state.configured_height = height;
                }
                layer_surface.ack_configure(serial);
                state.configured = true;
            }
            zwlr_layer_surface_v1::Event::Closed => {
                state.closed = true;
            }
            _ => {}
        }
    }
}

struct DoubleBufferedShm {
    file: File,
    _pool: wl_shm_pool::WlShmPool,
    buffers: [wl_buffer::WlBuffer; 2],
    slot_bytes: usize,
    active_slot: usize,
    scratch_bgra: Vec<u8>,
}

impl DoubleBufferedShm {
    fn create(
        shm: &wl_shm::WlShm,
        qh: &QueueHandle<LayerShellState>,
        width: u32,
        height: u32,
    ) -> Result<Self, OverlayError> {
        let stride = width
            .checked_mul(4)
            .ok_or_else(|| OverlayError::Backend("overlay width stride overflow".to_owned()))?;
        let slot_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or_else(|| OverlayError::Backend("overlay buffer size overflow".to_owned()))?;
        let total_bytes = slot_bytes
            .checked_mul(2)
            .ok_or_else(|| OverlayError::Backend("double-buffer size overflow".to_owned()))?;
        let total_i32 = i32::try_from(total_bytes)
            .map_err(|_| OverlayError::Backend("wl_shm pool exceeds i32::MAX".to_owned()))?;
        let width_i32 = i32::try_from(width)
            .map_err(|_| OverlayError::Backend("overlay width exceeds i32::MAX".to_owned()))?;
        let height_i32 = i32::try_from(height)
            .map_err(|_| OverlayError::Backend("overlay height exceeds i32::MAX".to_owned()))?;
        let stride_i32 = i32::try_from(stride)
            .map_err(|_| OverlayError::Backend("overlay stride exceeds i32::MAX".to_owned()))?;
        let slot_i32 = i32::try_from(slot_bytes)
            .map_err(|_| OverlayError::Backend("overlay slot exceeds i32::MAX".to_owned()))?;

        let file = create_anonymous_shm_file(total_bytes)?;
        let pool = shm.create_pool(file.as_fd(), total_i32, qh, ());
        let buf0 = pool.create_buffer(
            0,
            width_i32,
            height_i32,
            stride_i32,
            wl_shm::Format::Argb8888,
            qh,
            (),
        );
        let buf1 = pool.create_buffer(
            slot_i32,
            width_i32,
            height_i32,
            stride_i32,
            wl_shm::Format::Argb8888,
            qh,
            (),
        );

        Ok(Self {
            file,
            _pool: pool,
            buffers: [buf0, buf1],
            slot_bytes,
            active_slot: 0,
            scratch_bgra: vec![0_u8; slot_bytes],
        })
    }

    fn write_next_rgba(
        &mut self,
        rgba_premul: &[u8],
    ) -> Result<&wl_buffer::WlBuffer, OverlayError> {
        let next_slot = 1 - self.active_slot;
        rgba_premul_to_bgra_premul_into(rgba_premul, &mut self.scratch_bgra);
        self.write_slot_raw(next_slot)
    }

    fn write_next_clear(&mut self) -> Result<&wl_buffer::WlBuffer, OverlayError> {
        let next_slot = 1 - self.active_slot;
        self.scratch_bgra.fill(0);
        self.write_slot_raw(next_slot)
    }

    fn write_slot_raw(&mut self, slot: usize) -> Result<&wl_buffer::WlBuffer, OverlayError> {
        let offset = u64::try_from(slot * self.slot_bytes)
            .map_err(|_| OverlayError::Backend("buffer offset overflow".to_owned()))?;
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(|err| OverlayError::Backend(format!("wl_shm seek failed: {err}")))?;
        self.file
            .write_all(&self.scratch_bgra)
            .map_err(|err| OverlayError::Backend(format!("wl_shm write failed: {err}")))?;
        self.file
            .flush()
            .map_err(|err| OverlayError::Backend(format!("wl_shm flush failed: {err}")))?;
        self.active_slot = slot;
        Ok(&self.buffers[slot])
    }
}

fn create_anonymous_shm_file(size: usize) -> Result<File, OverlayError> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let unique = format!(
        "symbiosis-wl-hud-{}-{}.shm",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    );
    let path = dir.join(unique);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|err| OverlayError::Backend(format!("failed to create wl_shm file: {err}")))?;
    // Unlink immediately so the backing file is automatically reclaimed on drop/exit.
    let _ = std::fs::remove_file(&path);
    file.set_len(u64::try_from(size).unwrap_or(0))
        .map_err(|err| OverlayError::Backend(format!("failed to size wl_shm file: {err}")))?;
    Ok(file)
}

struct WaylandInner {
    conn: Connection,
    event_queue: EventQueue<LayerShellState>,
    state: LayerShellState,
    compositor: wl_compositor::WlCompositor,
    surface: wl_surface::WlSurface,
    _layer_surface: ZwlrLayerSurfaceV1,
    shm_buffers: DoubleBufferedShm,
    width: u32,
    height: u32,
    hover_pills: Vec<DismissPill>,
    last_input_rects: Vec<Rect>,
}

/// Real Wayland `zwlr_layer_shell_v1` transparent click-through overlay backend.
pub struct WaylandOverlayBackend {
    inner: Mutex<WaylandInner>,
}

impl WaylandOverlayBackend {
    /// Connects to the active Wayland compositor and creates an `Overlay` layer surface
    /// with `exclusive_zone = -1` and double-buffered `wl_shm` `ARGB8888` presentation.
    pub fn connect(config: &NativeOverlayConfig) -> Result<Self, OverlayError> {
        let conn = Connection::connect_to_env()
            .map_err(|err| OverlayError::Backend(format!("Wayland connection failed: {err}")))?;
        let display = conn.display();
        let mut event_queue = conn.new_event_queue::<LayerShellState>();
        let qh = event_queue.handle();

        let width = config.viewport_width.max(64);
        let height = config.viewport_height.max(64);
        let mut state = LayerShellState {
            compositor: None,
            shm: None,
            layer_shell: None,
            configured_width: width,
            configured_height: height,
            configured: false,
            closed: false,
        };

        let _registry = display.get_registry(&qh, ());
        event_queue
            .roundtrip(&mut state)
            .map_err(|err| OverlayError::Backend(format!("Wayland registry roundtrip: {err}")))?;

        let compositor = state
            .compositor
            .clone()
            .ok_or_else(|| OverlayError::Backend("compositor lacks wl_compositor".to_owned()))?;
        let shm = state
            .shm
            .clone()
            .ok_or_else(|| OverlayError::Backend("compositor lacks wl_shm".to_owned()))?;
        let layer_shell = state.layer_shell.clone().ok_or_else(|| {
            OverlayError::Backend("compositor lacks zwlr_layer_shell_v1".to_owned())
        })?;

        let surface = compositor.create_surface(&qh, ());
        let layer_surface = layer_shell.get_layer_surface(
            &surface,
            None,
            Layer::Overlay,
            config.namespace.clone(),
            &qh,
            (),
        );
        layer_surface.set_exclusive_zone(-1);
        layer_surface.set_anchor(Anchor::Top | Anchor::Left);
        layer_surface.set_keyboard_interactivity(KeyboardInteractivity::None);
        layer_surface.set_size(width, height);

        // Start with an empty click-through `wl_region`.
        let empty_region = compositor.create_region(&qh, ());
        surface.set_input_region(Some(&empty_region));
        empty_region.destroy();
        surface.commit();

        event_queue.roundtrip(&mut state).map_err(|err| {
            OverlayError::Backend(format!("Wayland layer surface configure roundtrip: {err}"))
        })?;

        let final_w = state.configured_width.max(64);
        let final_h = state.configured_height.max(64);
        let shm_buffers = DoubleBufferedShm::create(&shm, &qh, final_w, final_h)?;

        Ok(Self {
            inner: Mutex::new(WaylandInner {
                conn,
                event_queue,
                state,
                compositor,
                surface,
                _layer_surface: layer_surface,
                shm_buffers,
                width: final_w,
                height: final_h,
                hover_pills: Vec::new(),
                last_input_rects: Vec::new(),
            }),
        })
    }

    /// Registers active hover `×` dismiss pills whose bounds should be exposed in the
    /// dynamic `wl_region` input mask on the next frame presentation.
    pub fn set_hover_dismiss_pills(&self, pills: Vec<DismissPill>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.hover_pills = pills;
        }
    }

    /// Returns the interactive hit rectangles most recently committed to `wl_region`.
    pub fn last_input_rects(&self) -> Vec<Rect> {
        self.inner
            .lock()
            .map(|g| g.last_input_rects.clone())
            .unwrap_or_default()
    }
}

fn apply_input_region(
    compositor: &wl_compositor::WlCompositor,
    surface: &wl_surface::WlSurface,
    qh: &QueueHandle<LayerShellState>,
    rects: &[Rect],
) {
    let region = compositor.create_region(qh, ());
    for rect in rects {
        let w = i32::try_from(rect.width).unwrap_or(i32::MAX);
        let h = i32::try_from(rect.height).unwrap_or(i32::MAX);
        region.add(rect.x, rect.y, w, h);
    }
    surface.set_input_region(Some(&region));
    region.destroy();
}

impl OverlayBackend for WaylandOverlayBackend {
    fn backend_name(&self) -> &'static str {
        "wayland-wlr-layer-shell"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("Wayland overlay state poisoned".to_owned()))?;
        if guard.state.closed {
            return Err(OverlayError::Backend(
                "Wayland layer surface was closed by compositor".to_owned(),
            ));
        }

        let width = guard.width;
        let height = guard.height;
        let frame = render_hud_scene(scene, width, height)?;
        let input_rects = interactive_input_rects(scene, width, height, &guard.hover_pills);
        let qh = guard.event_queue.handle();

        apply_input_region(&guard.compositor, &guard.surface, &qh, &input_rects);
        guard.last_input_rects = input_rects;

        let inner = &mut *guard;
        let buffer = inner.shm_buffers.write_next_rgba(&frame.rgba_premul)?;
        inner.surface.attach(Some(buffer), 0, 0);
        inner.surface.damage_buffer(
            0,
            0,
            i32::try_from(width).unwrap_or(i32::MAX),
            i32::try_from(height).unwrap_or(i32::MAX),
        );
        inner.surface.commit();
        inner
            .conn
            .flush()
            .map_err(|err| OverlayError::Backend(format!("Wayland flush failed: {err}")))?;
        Ok(())
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("Wayland overlay state poisoned".to_owned()))?;
        let width = guard.width;
        let height = guard.height;
        let qh = guard.event_queue.handle();

        apply_input_region(&guard.compositor, &guard.surface, &qh, &[]);
        guard.last_input_rects.clear();

        let inner = &mut *guard;
        let buffer = inner.shm_buffers.write_next_clear()?;
        inner.surface.attach(Some(buffer), 0, 0);
        inner.surface.damage_buffer(
            0,
            0,
            i32::try_from(width).unwrap_or(i32::MAX),
            i32::try_from(height).unwrap_or(i32::MAX),
        );
        inner.surface.commit();
        inner
            .conn
            .flush()
            .map_err(|err| OverlayError::Backend(format!("Wayland flush failed: {err}")))?;
        Ok(())
    }
}
