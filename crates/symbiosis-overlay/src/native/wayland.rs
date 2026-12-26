//! Pure-Rust Linux Wayland click-through overlay surface powered by `wayland-client` +
//! `wayland-protocols-wlr` (`zwlr_layer_shell_v1`).
//!
//! - Uses `Layer::Overlay` with `exclusive_zone = -1` (never reserves screen space).
//! - Double-buffered `mmap`-backed `wl_shm` `ARGB8888` premultiplied frame presentation.
//! - Tracks `wl_buffer::Event::Release` per slot and dispatches `event_queue` on every present
//!   so in-use compositor buffers are never overwritten.
//! - Handles `zwlr_layer_surface_v1::Event::Configure` resizes and `PreferredBufferScale`
//!   (`wl_surface::set_buffer_scale` + `render_hud_scene_hidpi`).
//! - Keeps `wl_region` empty while no `wl_seat`/`wl_pointer` listener is active so clicks are
//!   NEVER swallowed on top of underlying windows.

use std::fs::{File, OpenOptions};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::ptr;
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
use crate::native::{NativeOverlayConfig, rgba_premul_to_bgra_premul_into};
use crate::scene_renderer::render_hud_scene_hidpi;
use crate::{HudScene, OverlayBackend, OverlayError};

struct LayerShellState {
    compositor: Option<wl_compositor::WlCompositor>,
    shm: Option<wl_shm::WlShm>,
    layer_shell: Option<ZwlrLayerShellV1>,
    configured_width: u32,
    configured_height: u32,
    configured: bool,
    buffer_scale: i32,
    closed: bool,
    /// Per-slot compositor-in-use latch cleared by `wl_buffer::Event::Release`.
    buffer_in_use: [bool; 2],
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
                        version.min(6),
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
        state: &mut Self,
        _: &wl_surface::WlSurface,
        event: wl_surface::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_surface::Event::PreferredBufferScale { factor } = event
            && factor >= 1
        {
            state.buffer_scale = factor.clamp(1, 4);
        }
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

impl Dispatch<wl_buffer::WlBuffer, usize> for LayerShellState {
    fn event(
        state: &mut Self,
        _: &wl_buffer::WlBuffer,
        event: wl_buffer::Event,
        &slot: &usize,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if matches!(event, wl_buffer::Event::Release) && slot < state.buffer_in_use.len() {
            state.buffer_in_use[slot] = false;
        }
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

/// RAII `MAP_SHARED` `mmap` region backing a double-buffered `wl_shm_pool`.
struct ShmMmap {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: Access to `ShmMmap` is strictly serialized through `WaylandOverlayBackend`'s `Mutex`.
#[allow(unsafe_code)]
unsafe impl Send for ShmMmap {}

impl ShmMmap {
    #[allow(unsafe_code)]
    fn map(file: &File, len: usize) -> Result<Self, OverlayError> {
        if len == 0 {
            return Err(OverlayError::Backend(
                "zero-sized wl_shm mapping".to_owned(),
            ));
        }
        // SAFETY: `file` is sized to `len` bytes and stays open for the lifetime of the pool;
        // `MAP_SHARED` maps read/write shared with the Wayland compositor.
        let addr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(OverlayError::Backend(
                "mmap failed for wl_shm pool".to_owned(),
            ));
        }
        Ok(Self {
            ptr: addr.cast::<u8>(),
            len,
        })
    }

    #[allow(unsafe_code)]
    fn slice_mut(&mut self, offset: usize, len: usize) -> Result<&mut [u8], OverlayError> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| OverlayError::Backend("shm slice overflow".to_owned()))?;
        if end > self.len {
            return Err(OverlayError::Backend("shm slice out of bounds".to_owned()));
        }
        // SAFETY: `[offset..offset+len]` is strictly within our valid `mmap` range.
        Ok(unsafe { std::slice::from_raw_parts_mut(self.ptr.add(offset), len) })
    }
}

impl Drop for ShmMmap {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            // SAFETY: `self.ptr` and `self.len` came directly from `libc::mmap`.
            unsafe {
                let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
            self.ptr = ptr::null_mut();
        }
    }
}

struct DoubleBufferedShm {
    _file: File,
    mmap: ShmMmap,
    pool: wl_shm_pool::WlShmPool,
    buffers: [wl_buffer::WlBuffer; 2],
    phys_width: u32,
    phys_height: u32,
    slot_bytes: usize,
    last_slot: usize,
}

impl DoubleBufferedShm {
    fn create(
        shm: &wl_shm::WlShm,
        qh: &QueueHandle<LayerShellState>,
        phys_width: u32,
        phys_height: u32,
    ) -> Result<Self, OverlayError> {
        let stride = phys_width
            .checked_mul(4)
            .ok_or_else(|| OverlayError::Backend("overlay width stride overflow".to_owned()))?;
        let slot_bytes = (stride as usize)
            .checked_mul(phys_height as usize)
            .ok_or_else(|| OverlayError::Backend("overlay buffer size overflow".to_owned()))?;
        let total_bytes = slot_bytes
            .checked_mul(2)
            .ok_or_else(|| OverlayError::Backend("double-buffer size overflow".to_owned()))?;
        let total_i32 = i32::try_from(total_bytes)
            .map_err(|_| OverlayError::Backend("wl_shm pool exceeds i32::MAX".to_owned()))?;
        let width_i32 = i32::try_from(phys_width)
            .map_err(|_| OverlayError::Backend("overlay width exceeds i32::MAX".to_owned()))?;
        let height_i32 = i32::try_from(phys_height)
            .map_err(|_| OverlayError::Backend("overlay height exceeds i32::MAX".to_owned()))?;
        let stride_i32 = i32::try_from(stride)
            .map_err(|_| OverlayError::Backend("overlay stride exceeds i32::MAX".to_owned()))?;
        let slot_i32 = i32::try_from(slot_bytes)
            .map_err(|_| OverlayError::Backend("overlay slot exceeds i32::MAX".to_owned()))?;

        let file = create_anonymous_shm_file(total_bytes)?;
        let mmap = ShmMmap::map(&file, total_bytes)?;
        let pool = shm.create_pool(file.as_fd(), total_i32, qh, ());
        let buf0 = pool.create_buffer(
            0,
            width_i32,
            height_i32,
            stride_i32,
            wl_shm::Format::Argb8888,
            qh,
            0usize,
        );
        let buf1 = pool.create_buffer(
            slot_i32,
            width_i32,
            height_i32,
            stride_i32,
            wl_shm::Format::Argb8888,
            qh,
            1usize,
        );

        Ok(Self {
            _file: file,
            mmap,
            pool,
            buffers: [buf0, buf1],
            phys_width,
            phys_height,
            slot_bytes,
            last_slot: 1,
        })
    }

    fn write_slot_rgba(
        &mut self,
        slot: usize,
        rgba_premul: &[u8],
    ) -> Result<&wl_buffer::WlBuffer, OverlayError> {
        let dst = self
            .mmap
            .slice_mut(slot * self.slot_bytes, self.slot_bytes)?;
        rgba_premul_to_bgra_premul_into(rgba_premul, dst);
        self.last_slot = slot;
        Ok(&self.buffers[slot])
    }

    fn write_slot_clear(&mut self, slot: usize) -> Result<&wl_buffer::WlBuffer, OverlayError> {
        let dst = self
            .mmap
            .slice_mut(slot * self.slot_bytes, self.slot_bytes)?;
        dst.fill(0);
        self.last_slot = slot;
        Ok(&self.buffers[slot])
    }
}

impl Drop for DoubleBufferedShm {
    fn drop(&mut self) {
        self.buffers[0].destroy();
        self.buffers[1].destroy();
        self.pool.destroy();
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
    shm: wl_shm::WlShm,
    surface: wl_surface::WlSurface,
    _layer_surface: ZwlrLayerSurfaceV1,
    shm_buffers: DoubleBufferedShm,
    logical_width: u32,
    logical_height: u32,
    hover_pills: Vec<DismissPill>,
    last_input_rects: Vec<Rect>,
}

impl WaylandInner {
    /// Pumps queued Wayland events (`wl_buffer::Release`, `Configure`, `PreferredBufferScale`,
    /// `Closed`) non-blockingly so protocol state stays fresh on every frame.
    fn pump_events(&mut self) -> Result<(), OverlayError> {
        let _ = self.event_queue.dispatch_pending(&mut self.state);
        if let Some(guard) = self.conn.prepare_read() {
            let _ = guard.read();
        }
        self.event_queue
            .dispatch_pending(&mut self.state)
            .map_err(|err| OverlayError::Backend(format!("Wayland dispatch failed: {err}")))?;
        Ok(())
    }

    /// Selects a free buffer slot not currently held by the compositor, dispatching events if needed.
    fn acquire_free_slot(&mut self) -> Result<usize, OverlayError> {
        let preferred = 1 - self.shm_buffers.last_slot;
        if !self.state.buffer_in_use[preferred] {
            return Ok(preferred);
        }
        let other = self.shm_buffers.last_slot;
        if !self.state.buffer_in_use[other] {
            return Ok(other);
        }
        // Both slots held by compositor — wait for a `wl_buffer::Release` event.
        for _ in 0..8 {
            self.event_queue
                .blocking_dispatch(&mut self.state)
                .map_err(|err| {
                    OverlayError::Backend(format!("Wayland release wait failed: {err}"))
                })?;
            if !self.state.buffer_in_use[preferred] {
                return Ok(preferred);
            }
            if !self.state.buffer_in_use[other] {
                return Ok(other);
            }
        }
        Err(OverlayError::Backend(
            "Wayland compositor did not release double-buffered wl_shm slots".to_owned(),
        ))
    }

    /// Reallocates `DoubleBufferedShm` whenever `Configure` or `PreferredBufferScale` changes
    /// backing physical dimensions.
    fn ensure_buffer_dimensions(&mut self, phys_w: u32, phys_h: u32) -> Result<(), OverlayError> {
        if self.shm_buffers.phys_width == phys_w && self.shm_buffers.phys_height == phys_h {
            return Ok(());
        }
        let qh = self.event_queue.handle();
        let fresh = DoubleBufferedShm::create(&self.shm, &qh, phys_w, phys_h)?;
        self.shm_buffers = fresh;
        self.state.buffer_in_use = [false, false];
        Ok(())
    }
}

/// Real Wayland `zwlr_layer_shell_v1` transparent click-through overlay backend.
pub struct WaylandOverlayBackend {
    inner: Mutex<WaylandInner>,
}

impl WaylandOverlayBackend {
    /// Connects to the active Wayland compositor and creates an `Overlay` layer surface
    /// with `exclusive_zone = -1` and `mmap`-backed double-buffered `wl_shm` `ARGB8888`.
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
            buffer_scale: 1,
            closed: false,
            buffer_in_use: [false, false],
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

        // Always keep `wl_region` empty (100% click-through) since we do not bind `wl_seat`/`wl_pointer`.
        apply_empty_input_region(&compositor, &surface, &qh);
        surface.commit();

        event_queue.roundtrip(&mut state).map_err(|err| {
            OverlayError::Backend(format!("Wayland layer surface configure roundtrip: {err}"))
        })?;

        let final_w = state.configured_width.max(64);
        let final_h = state.configured_height.max(64);
        let scale = u32::try_from(state.buffer_scale.max(1)).unwrap_or(1);
        let shm_buffers = DoubleBufferedShm::create(&shm, &qh, final_w * scale, final_h * scale)?;

        Ok(Self {
            inner: Mutex::new(WaylandInner {
                conn,
                event_queue,
                state,
                compositor,
                shm,
                surface,
                _layer_surface: layer_surface,
                shm_buffers,
                logical_width: final_w,
                logical_height: final_h,
                hover_pills: Vec::new(),
                last_input_rects: Vec::new(),
            }),
        })
    }

    /// Registers active hover `×` dismiss pills for hit-test coordination.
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

fn apply_empty_input_region(
    compositor: &wl_compositor::WlCompositor,
    surface: &wl_surface::WlSurface,
    qh: &QueueHandle<LayerShellState>,
) {
    let region = compositor.create_region(qh, ());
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
        guard.pump_events()?;
        if guard.state.closed {
            return Err(OverlayError::Backend(
                "Wayland layer surface was closed by compositor".to_owned(),
            ));
        }

        // Honor Configure resizes and PreferredBufferScale live.
        guard.logical_width = guard.state.configured_width.max(64);
        guard.logical_height = guard.state.configured_height.max(64);
        let scale_i32 = guard.state.buffer_scale.clamp(1, 4);
        #[allow(clippy::cast_precision_loss)]
        let frame = render_hud_scene_hidpi(
            scene,
            guard.logical_width,
            guard.logical_height,
            scale_i32 as f32,
        )?;
        guard.ensure_buffer_dimensions(frame.width, frame.height)?;

        let qh = guard.event_queue.handle();
        // Keep wl_region empty so clicks are never swallowed without wl_seat/wl_pointer handling.
        apply_empty_input_region(&guard.compositor, &guard.surface, &qh);
        guard.last_input_rects.clear();

        let slot = guard.acquire_free_slot()?;
        let inner = &mut *guard;
        inner.surface.set_buffer_scale(scale_i32);
        let buffer = inner
            .shm_buffers
            .write_slot_rgba(slot, &frame.rgba_premul)?;
        inner.state.buffer_in_use[slot] = true;
        inner.surface.attach(Some(buffer), 0, 0);
        inner.surface.damage_buffer(
            0,
            0,
            i32::try_from(frame.width).unwrap_or(i32::MAX),
            i32::try_from(frame.height).unwrap_or(i32::MAX),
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
        guard.pump_events()?;
        let qh = guard.event_queue.handle();
        apply_empty_input_region(&guard.compositor, &guard.surface, &qh);
        guard.last_input_rects.clear();

        let slot = guard.acquire_free_slot()?;
        let inner = &mut *guard;
        let phys_w = inner.shm_buffers.phys_width;
        let phys_h = inner.shm_buffers.phys_height;
        let buffer = inner.shm_buffers.write_slot_clear(slot)?;
        inner.state.buffer_in_use[slot] = true;
        inner.surface.attach(Some(buffer), 0, 0);
        inner.surface.damage_buffer(
            0,
            0,
            i32::try_from(phys_w).unwrap_or(i32::MAX),
            i32::try_from(phys_h).unwrap_or(i32::MAX),
        );
        inner.surface.commit();
        inner
            .conn
            .flush()
            .map_err(|err| OverlayError::Backend(format!("Wayland flush failed: {err}")))?;
        Ok(())
    }
}
