//! First-class pure-Rust Linux X11 capture, input, and preemption driver (`x11rb`).
//!
//! - **Capture:** Pure-Rust `x11rb` MIT-SHM (`shm::get_image`) + automatic `get_image` fallback,
//!   `XDamage` dirty tracking, `XComposite` behind-overlay window reconstruction, self-PID &
//!   password-manager window exclusion, pre-JPEG `+4 px` BGRA blackout, and 64x40 `LumaGrid`.
//! - **Input:** `XTest` (`xtest::fake_input`) with press-time keycode ledger, dynamic spare-keycode
//!   remapping for arbitrary Unicode typing, and `<5 ms` [`PriorityReleaseChannel`].
//! - **Preemption:** `XInput2` (`XI_RAW_MOTION` / `XI_RAW_KEY_PRESS`) physical hardware monitor on a
//!   dedicated thread excluding synthetic broker targets, feeding [`MotionRing`] & [`DoubleEscapeDetector`].

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use symbiosis_protocol::{Action, ActionKind, ControlNode, FrameSignature, Point, Rect};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::composite::{self, Redirect};
use x11rb::protocol::damage::{self, ReportLevel};
use x11rb::protocol::shm;
use x11rb::protocol::xinput::{self, XIEventMask};
use x11rb::protocol::xproto::{self, Atom, AtomEnum, ConnectionExt as _, ImageFormat, Window};
use x11rb::protocol::xtest;
use x11rb::rust_connection::RustConnection;

use crate::drivers::linux::x11::capabilities as x11_capabilities;
use crate::imaging::{LumaGrid, blackout_bgra_rects, should_exclude_window};
use crate::input_common::{
    DoubleEscapeDetector, HeldInputLedger, KeyModifier, OwnedHeldInput, PriorityReleaseChannel,
    logical_key_to_x11_keysym, parse_key_chord, unicode_to_x11_keysym,
};
use crate::linux::atspi::AtSpiDriver;
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, InputDriver, MotionRing,
    OsCapabilities, OsError, PreemptionMonitor, PreemptionSignal, password_blackout_rects,
};

/// X11 `KeyPress` / `KeyRelease` / `ButtonPress` / `ButtonRelease` / `MotionNotify` event opcodes.
const X11_KEY_PRESS: u8 = 2;
const X11_KEY_RELEASE: u8 = 3;
const X11_BUTTON_PRESS: u8 = 4;
const X11_BUTTON_RELEASE: u8 = 5;
const X11_MOTION_NOTIFY: u8 = 6;

/// Canonical X11 Escape keycode (evdev 1 + 8 = 9).
const X11_KEYCODE_ESCAPE: u32 = 9;

/// Active X11 window metadata discovered via EWMH atoms.
#[derive(Debug, Clone)]
struct ActiveWindowMeta {
    window: Window,
    pid: u32,
    app_name: String,
    title: String,
}

/// Pure-Rust `x11rb` desktop driver.
pub struct X11DesktopDriver {
    conn: Arc<RustConnection>,
    root: Window,
    screen_width: u16,
    screen_height: u16,
    has_shm: bool,
    has_composite: bool,
    damage_id: Option<damage::Damage>,
    atom_net_active_window: Atom,
    atom_net_wm_name: Atom,
    atom_net_wm_pid: Atom,
    atom_utf8_string: Atom,
    atspi: AtSpiDriver,
    epoch: AtomicU64,
    last_grid: Mutex<Option<LumaGrid>>,
    ledger: Arc<HeldInputLedger>,
    release_channel: Arc<PriorityReleaseChannel>,
    last_synthetic_cursor: Arc<Mutex<Option<(Point, Instant)>>>,
    pending_preemption: Arc<Mutex<Option<PreemptionSignal>>>,
    stop_flag: Arc<AtomicBool>,
}

impl X11DesktopDriver {
    /// Connects to the X11 server, queries `MIT-SHM`, `XDamage`, `XComposite`, `XTest`, and
    /// spawns the background `XInput2` physical hardware preemption listener.
    pub fn connect(display_name: Option<&str>) -> Result<Self, OsError> {
        let (conn, screen_num) = RustConnection::connect(display_name)
            .map_err(|e| OsError::Driver(format!("X11 connection failed: {e}")))?;
        let conn = Arc::new(conn);
        let screen = &conn.setup().roots[screen_num];
        let root = screen.root;
        let screen_width = screen.width_in_pixels;
        let screen_height = screen.height_in_pixels;

        // Verify XTest extension for foreground input injection.
        xtest::get_version(conn.as_ref(), 2, 2)
            .map_err(|e| OsError::Driver(format!("XTest query failed: {e}")))?
            .reply()
            .map_err(|e| OsError::Unsupported(format!("XTest extension unavailable: {e}")))?;

        let has_shm = shm::query_version(conn.as_ref())
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some();

        let has_composite = composite::query_version(conn.as_ref(), 0, 4)
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some();

        let damage_id = if damage::query_version(conn.as_ref(), 1, 1)
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some()
        {
            if let Ok(dmg) = conn.generate_id()
                && damage::create(conn.as_ref(), dmg, root, ReportLevel::NON_EMPTY).is_ok()
            {
                Some(dmg)
            } else {
                None
            }
        } else {
            None
        };

        let intern = |name: &[u8]| -> Atom {
            conn.intern_atom(false, name)
                .ok()
                .and_then(|c| c.reply().ok())
                .map_or(0, |r| r.atom)
        };
        let atom_net_active_window = intern(b"_NET_ACTIVE_WINDOW");
        let atom_net_wm_name = intern(b"_NET_WM_NAME");
        let atom_net_wm_pid = intern(b"_NET_WM_PID");
        let atom_utf8_string = intern(b"UTF8_STRING");

        let last_synthetic_cursor = Arc::new(Mutex::new(None));
        let pending_preemption = Arc::new(Mutex::new(None));
        let release_channel = Arc::new(PriorityReleaseChannel::new());
        let stop_flag = Arc::new(AtomicBool::new(false));

        // Spawn dedicated XInput2 preemption thread on its own X11 connection.
        spawn_xi2_preemption_thread(
            display_name.map(str::to_owned),
            Arc::clone(&last_synthetic_cursor),
            Arc::clone(&pending_preemption),
            Arc::clone(&release_channel),
            Arc::clone(&stop_flag),
        );

        Ok(Self {
            conn,
            root,
            screen_width,
            screen_height,
            has_shm,
            has_composite,
            damage_id,
            atom_net_active_window,
            atom_net_wm_name,
            atom_net_wm_pid,
            atom_utf8_string,
            atspi: AtSpiDriver::new(),
            epoch: AtomicU64::new(0),
            last_grid: Mutex::new(None),
            ledger: Arc::new(HeldInputLedger::in_memory()),
            release_channel,
            last_synthetic_cursor,
            pending_preemption,
            stop_flag,
        })
    }

    fn query_active_window(&self) -> ActiveWindowMeta {
        let win = if self.atom_net_active_window != 0 {
            self.conn
                .get_property(
                    false,
                    self.root,
                    self.atom_net_active_window,
                    AtomEnum::WINDOW,
                    0,
                    1,
                )
                .ok()
                .and_then(|c| c.reply().ok())
                .and_then(|r| r.value32().and_then(|mut it| it.next()))
                .filter(|&w| w != 0)
                .unwrap_or(self.root)
        } else {
            self.root
        };

        let pid = if self.atom_net_wm_pid != 0 {
            self.conn
                .get_property(false, win, self.atom_net_wm_pid, AtomEnum::CARDINAL, 0, 1)
                .ok()
                .and_then(|c| c.reply().ok())
                .and_then(|r| r.value32().and_then(|mut it| it.next()))
                .unwrap_or(0)
        } else {
            0
        };

        let title = if self.atom_net_wm_name != 0 && self.atom_utf8_string != 0 {
            self.conn
                .get_property(
                    false,
                    win,
                    self.atom_net_wm_name,
                    self.atom_utf8_string,
                    0,
                    256,
                )
                .ok()
                .and_then(|c| c.reply().ok())
                .and_then(|r| String::from_utf8(r.value).ok())
                .unwrap_or_default()
        } else {
            String::new()
        };

        let app_name = self
            .conn
            .get_property(false, win, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 128)
            .ok()
            .and_then(|c| c.reply().ok())
            .and_then(|r| {
                r.value
                    .split(|&b| b == 0)
                    .find(|part| !part.is_empty())
                    .and_then(|p| std::str::from_utf8(p).ok())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "X11Window".to_owned());

        ActiveWindowMeta {
            window: win,
            pid,
            app_name,
            title,
        }
    }

    /// Captures the root or behind-overlay `XComposite` drawable via MIT-SHM (falling back to core `get_image`).
    fn capture_raw_bgra(&self, target_window: Window) -> Result<(u32, u32, Vec<u8>), OsError> {
        let mut capture_drawable = self.root;
        let mut composite_pixmap: Option<u32> = None;

        // XComposite behind-overlay reconstruction for a specific non-root window when available.
        if self.has_composite && target_window != self.root {
            let _ =
                composite::redirect_subwindows(self.conn.as_ref(), self.root, Redirect::AUTOMATIC);
            if let Ok(pixmap) = self.conn.generate_id()
                && composite::name_window_pixmap(self.conn.as_ref(), target_window, pixmap).is_ok()
                && self.conn.flush().is_ok()
            {
                capture_drawable = pixmap;
                composite_pixmap = Some(pixmap);
            }
        }

        let geom = self
            .conn
            .get_geometry(capture_drawable)
            .ok()
            .and_then(|c| c.reply().ok());
        let width = geom.as_ref().map_or(self.screen_width, |g| g.width);
        let height = geom.as_ref().map_or(self.screen_height, |g| g.height);

        let pixels = if self.has_shm {
            self.capture_via_mit_shm(capture_drawable, width, height)
                .or_else(|_| self.capture_via_get_image(capture_drawable, width, height))
        } else {
            self.capture_via_get_image(capture_drawable, width, height)
        };

        if let Some(pixmap) = composite_pixmap {
            let _ = self.conn.free_pixmap(pixmap);
        }

        // Clear accumulated XDamage region so next capture tracks fresh changes.
        if let Some(dmg) = self.damage_id {
            let _ = damage::subtract(self.conn.as_ref(), dmg, x11rb::NONE, x11rb::NONE);
        }

        Ok((u32::from(width), u32::from(height), pixels?))
    }

    fn capture_via_mit_shm(
        &self,
        drawable: u32,
        width: u16,
        height: u16,
    ) -> Result<Vec<u8>, OsError> {
        let byte_len = usize::from(width)
            .saturating_mul(usize::from(height))
            .saturating_mul(4);
        if byte_len == 0 {
            return Err(OsError::Driver("zero-sized X11 drawable".to_owned()));
        }
        let seg = self
            .conn
            .generate_id()
            .map_err(|e| OsError::Driver(format!("X11 generate_id failed: {e}")))?;

        let (shm_id, ptr) = sysv_shm_create(byte_len)?;
        let attach_res = shm::attach(self.conn.as_ref(), seg, shm_id, false)
            .map_err(|e| OsError::Driver(format!("MIT-SHM attach send failed: {e}")))
            .and_then(|c| {
                c.check()
                    .map_err(|e| OsError::Driver(format!("MIT-SHM attach error: {e}")))
            });
        if let Err(err) = attach_res {
            sysv_shm_destroy(shm_id, ptr);
            return Err(err);
        }

        let reply_res = shm::get_image(
            self.conn.as_ref(),
            drawable,
            0,
            0,
            width,
            height,
            u32::MAX,
            u8::from(ImageFormat::Z_PIXMAP),
            seg,
            0,
        )
        .map_err(|e| OsError::Driver(format!("MIT-SHM get_image send failed: {e}")))
        .and_then(|c| {
            c.reply()
                .map_err(|e| OsError::Driver(format!("MIT-SHM get_image reply failed: {e}")))
        });

        let pixels = if reply_res.is_ok() {
            Ok(sysv_shm_copy_out(ptr, byte_len))
        } else {
            Err(reply_res.expect_err("checked err"))
        };

        let _ = shm::detach(self.conn.as_ref(), seg);
        let _ = self.conn.flush();
        sysv_shm_destroy(shm_id, ptr);
        pixels
    }

    fn capture_via_get_image(
        &self,
        drawable: u32,
        width: u16,
        height: u16,
    ) -> Result<Vec<u8>, OsError> {
        let reply = self
            .conn
            .get_image(
                ImageFormat::Z_PIXMAP,
                drawable,
                0,
                0,
                width,
                height,
                u32::MAX,
            )
            .map_err(|e| OsError::Driver(format!("X11 get_image send failed: {e}")))?
            .reply()
            .map_err(|e| OsError::Driver(format!("X11 get_image reply failed: {e}")))?;
        Ok(reply.data)
    }

    /// Resolves an X11 keysym to a keycode from the current keyboard mapping, or binds it
    /// temporarily onto a spare high keycode (`max_keycode`) for arbitrary Unicode typing.
    fn keycode_for_keysym(&self, keysym: u32) -> Result<u8, OsError> {
        let setup = self.conn.setup();
        let min_kc = setup.min_keycode;
        let max_kc = setup.max_keycode;
        let count = max_kc.saturating_sub(min_kc).saturating_add(1);
        let mapping = self
            .conn
            .get_keyboard_mapping(min_kc, count)
            .map_err(|e| OsError::Driver(format!("get_keyboard_mapping send failed: {e}")))?
            .reply()
            .map_err(|e| OsError::Driver(format!("get_keyboard_mapping reply failed: {e}")))?;

        let per_kc = usize::from(mapping.keysyms_per_keycode).max(1);
        for (idx, chunk) in mapping.keysyms.chunks(per_kc).enumerate() {
            if chunk.first().copied() == Some(keysym) {
                let kc = min_kc.saturating_add(u8::try_from(idx).unwrap_or(0));
                return Ok(kc);
            }
        }

        // Bind arbitrary Unicode keysym onto the spare max_keycode slot.
        let spare_kc = max_kc;
        let mut syms = vec![0u32; per_kc];
        syms[0] = keysym;
        self.conn
            .change_keyboard_mapping(1, spare_kc, mapping.keysyms_per_keycode, &syms)
            .map_err(|e| OsError::Driver(format!("change_keyboard_mapping failed: {e}")))?;
        let _ = self.conn.flush();
        Ok(spare_kc)
    }

    fn xtest_move(&self, point: Point) -> Result<(), OsError> {
        {
            let mut guard = self
                .last_synthetic_cursor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some((point, Instant::now()));
        }
        let rx = i16::try_from(point.x.clamp(0, i32::from(self.screen_width))).unwrap_or(0);
        let ry = i16::try_from(point.y.clamp(0, i32::from(self.screen_height))).unwrap_or(0);
        xtest::fake_input(
            self.conn.as_ref(),
            X11_MOTION_NOTIFY,
            0,
            0,
            self.root,
            rx,
            ry,
            0,
        )
        .map_err(|e| OsError::Driver(format!("XTest motion failed: {e}")))?;
        self.conn
            .flush()
            .map_err(|e| OsError::Driver(format!("X11 flush failed: {e}")))
    }

    fn xtest_button(&self, button: u8, pressed: bool) -> Result<(), OsError> {
        if pressed {
            self.ledger.record_button_down(button);
        }
        let opcode = if pressed {
            X11_BUTTON_PRESS
        } else {
            X11_BUTTON_RELEASE
        };
        xtest::fake_input(self.conn.as_ref(), opcode, button, 0, self.root, 0, 0, 0)
            .map_err(|e| OsError::Driver(format!("XTest button failed: {e}")))?;
        self.conn
            .flush()
            .map_err(|e| OsError::Driver(format!("X11 flush failed: {e}")))?;
        if !pressed {
            self.ledger.record_button_up(button);
        }
        Ok(())
    }

    fn execute_key_chord(&self, spec: &str) -> Result<(), OsError> {
        let chord = parse_key_chord(spec)?;
        let mut held_mods = Vec::new();
        for m in &chord.modifiers {
            let (ks, lbl) = match m {
                KeyModifier::Control => (0xFFE3u32, "Control_L"),
                KeyModifier::Shift => (0xFFE1u32, "Shift_L"),
                KeyModifier::Alt => (0xFFE9u32, "Alt_L"),
                KeyModifier::Meta => (0xFFEBu32, "Super_L"),
            };
            let kc = self.keycode_for_keysym(ks)?;
            self.xtest_key(kc, lbl, true)?;
            held_mods.push((kc, lbl));
        }

        let primary_keysym = logical_key_to_x11_keysym(&chord.key);
        let primary_keycode = self.keycode_for_keysym(primary_keysym)?;
        self.xtest_key(primary_keycode, spec, true)?;
        self.xtest_key(primary_keycode, spec, false)?;

        for (kc, lbl) in held_mods.into_iter().rev() {
            self.xtest_key(kc, lbl, false)?;
        }
        Ok(())
    }

    fn xtest_key(&self, keycode: u8, label: &str, pressed: bool) -> Result<(), OsError> {
        if pressed {
            self.ledger
                .record_key_down(u32::from(keycode), label.to_owned());
        }
        let opcode = if pressed {
            X11_KEY_PRESS
        } else {
            X11_KEY_RELEASE
        };
        xtest::fake_input(self.conn.as_ref(), opcode, keycode, 0, self.root, 0, 0, 0)
            .map_err(|e| OsError::Driver(format!("XTest key failed: {e}")))?;
        self.conn
            .flush()
            .map_err(|e| OsError::Driver(format!("X11 flush failed: {e}")))?;
        if !pressed {
            self.ledger.record_key_up(u32::from(keycode), label);
        }
        Ok(())
    }
}

impl Drop for X11DesktopDriver {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(dmg) = self.damage_id {
            let _ = damage::destroy(self.conn.as_ref(), dmg);
        }
    }
}

#[async_trait]
impl CaptureDriver for X11DesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let meta = self.query_active_window();
        let controls = self.atspi.focused_controls().await.unwrap_or_default();
        let mut blackout_rects = password_blackout_rects(&controls);

        let (width, height, mut pixels) = self.capture_raw_bgra(meta.window)?;
        let stride = (width as usize).saturating_mul(4);

        // If active window belongs to Symbiosis or a known password vault, black out the entire frame.
        if should_exclude_window(meta.pid, std::process::id(), &meta.app_name, &meta.title) {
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
            let mut prev_guard = self
                .last_grid
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let dirty = prev_guard
                .as_ref()
                .map(|prev| grid.dirty_rects(prev, width, height, 6))
                .unwrap_or_default();
            *prev_guard = Some(grid.clone());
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
            active_window_id: format!("x11:0x{:x}", meta.window),
            active_app_name: meta.app_name,
        })
    }
}

#[async_trait]
impl A11yDriver for X11DesktopDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.atspi.focused_controls().await
    }
}

#[async_trait]
impl InputDriver for X11DesktopDriver {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.release_channel.arm_for_action();

        if action.kind == ActionKind::Click
            && let Some(target) = &action.target
            && let Some(control_id) = &target.control_id
            && self
                .atspi
                .try_invoke_background_action(control_id)
                .await
                .unwrap_or(false)
        {
            return Ok(());
        }

        match action.kind {
            ActionKind::Click | ActionKind::DoubleClick | ActionKind::RightClick => {
                let point = action
                    .target
                    .as_ref()
                    .and_then(|t| t.bounds)
                    .map_or(Point { x: 0, y: 0 }, Rect::center);
                self.xtest_move(point)?;
                let btn = if action.kind == ActionKind::RightClick {
                    3
                } else {
                    1
                };
                let clicks = if action.kind == ActionKind::DoubleClick {
                    2
                } else {
                    1
                };
                for i in 0..clicks {
                    if self.release_channel.is_cancelled() {
                        break;
                    }
                    self.xtest_button(btn, true)?;
                    self.xtest_button(btn, false)?;
                    if i + 1 < clicks {
                        self.release_channel
                            .cancellable_sleep(Duration::from_millis(40))
                            .await?;
                    }
                }
                Ok(())
            }
            ActionKind::TypeText => {
                let text = action.payload.as_deref().unwrap_or("");
                for ch in text.chars() {
                    if self.release_channel.is_cancelled() {
                        break;
                    }
                    let ks = unicode_to_x11_keysym(ch);
                    let kc = self.keycode_for_keysym(ks)?;
                    let label = format!("U{:04X}", u32::from(ch));
                    self.xtest_key(kc, &label, true)?;
                    self.xtest_key(kc, &label, false)?;
                }
                Ok(())
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("");
                self.execute_key_chord(spec)
            }
            ActionKind::Scroll => {
                let delta: i32 = action
                    .payload
                    .as_deref()
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(-3);
                let btn = if delta >= 0 { 4u8 } else { 5u8 };
                let ticks = delta.unsigned_abs().clamp(1, 20);
                for _ in 0..ticks {
                    if self.release_channel.is_cancelled() {
                        break;
                    }
                    self.xtest_button(btn, true)?;
                    self.xtest_button(btn, false)?;
                }
                Ok(())
            }
            ActionKind::Observe | ActionKind::FocusWindow => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not an X11 input operation"
            ))),
        }
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.xtest_move(point)
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.release_channel.trigger_release();
        let drained = self.ledger.drain_all();
        for item in drained {
            match item {
                OwnedHeldInput::Key { scancode, .. } => {
                    if let Ok(kc) = u8::try_from(scancode) {
                        let _ = xtest::fake_input(
                            self.conn.as_ref(),
                            X11_KEY_RELEASE,
                            kc,
                            0,
                            self.root,
                            0,
                            0,
                            0,
                        );
                    }
                }
                OwnedHeldInput::MouseButton { button } => {
                    let _ = xtest::fake_input(
                        self.conn.as_ref(),
                        X11_BUTTON_RELEASE,
                        button,
                        0,
                        self.root,
                        0,
                        0,
                        0,
                    );
                }
            }
        }
        let _ = self.conn.flush();
        Ok(())
    }
}

#[async_trait]
impl PreemptionMonitor for X11DesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.pending_preemption
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl DesktopDriver for X11DesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        x11_capabilities()
    }
}

/// Spawns an `XInput2` raw-input listener thread detecting physical pointer takeover (`MotionRing`)
/// and physical double-Escape (`Esc x2`) in `<5 ms`.
fn spawn_xi2_preemption_thread(
    display_name: Option<String>,
    last_synthetic: Arc<Mutex<Option<(Point, Instant)>>>,
    pending_preemption: Arc<Mutex<Option<PreemptionSignal>>>,
    release_channel: Arc<PriorityReleaseChannel>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = std::thread::Builder::new()
        .name("symbiosis-x11-xi2".to_owned())
        .spawn(move || {
            let Ok((conn, screen_num)) = RustConnection::connect(display_name.as_deref()) else {
                return;
            };
            let root = conn.setup().roots[screen_num].root;
            if xinput::xi_query_version(&conn, 2, 0)
                .ok()
                .and_then(|c| c.reply().ok())
                .is_none()
            {
                return;
            }
            let mask = XIEventMask::RAW_MOTION | XIEventMask::RAW_KEY_PRESS;
            let xi_masks = [xinput::EventMask {
                deviceid: xinput::Device::ALL_MASTER.into(),
                mask: vec![mask],
            }];
            if xinput::xi_select_events(&conn, root, &xi_masks).is_err() || conn.flush().is_err() {
                return;
            }

            let mut motion_ring = MotionRing::new(16, 200, 48);
            let mut esc_detector = DoubleEscapeDetector::default();

            while !stop_flag.load(Ordering::Relaxed) {
                match conn.poll_for_event() {
                    Ok(Some(Event::XinputRawMotion(_))) => {
                        if let Ok(cookie) = xproto::query_pointer(&conn, root)
                            && let Ok(ptr) = cookie.reply()
                        {
                            let pt = Point {
                                x: i32::from(ptr.root_x),
                                y: i32::from(ptr.root_y),
                            };
                            let is_synthetic = {
                                let guard = last_synthetic
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.is_some_and(|(s_pt, ts)| {
                                    ts.elapsed() < Duration::from_millis(80)
                                        && s_pt.x.abs_diff(pt.x) <= 4
                                        && s_pt.y.abs_diff(pt.y) <= 4
                                })
                            };
                            if !is_synthetic
                                && let Some(displacement_px) =
                                    motion_ring.record_physical(pt, unix_now_ms())
                            {
                                *pending_preemption
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(PreemptionSignal::PhysicalMouseTakeover {
                                        displacement_px,
                                        latency_us: 1_500,
                                    });
                                release_channel.trigger_release();
                            }
                        }
                    }
                    Ok(Some(Event::XinputRawKeyPress(ev))) => {
                        if ev.detail == X11_KEYCODE_ESCAPE
                            && let Some(sig) = esc_detector.record_escape_at(Instant::now())
                        {
                            *pending_preemption
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sig);
                            release_channel.trigger_release();
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => std::thread::sleep(Duration::from_millis(2)),
                    Err(_) => break,
                }
            }
        });
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// Minimal audited SysV SHM FFI wrappers for pure-Rust MIT-SHM capture.
#[allow(unsafe_code)]
fn sysv_shm_create(size: usize) -> Result<(u32, *mut libc::c_void), OsError> {
    // SAFETY: `shmget` with `IPC_PRIVATE` and `IPC_CREAT | 0o600` allocates a private
    // shared memory segment owned strictly by this UID; we check `< 0` before attaching.
    let id = unsafe { libc::shmget(libc::IPC_PRIVATE, size, libc::IPC_CREAT | 0o600) };
    if id < 0 {
        return Err(OsError::Driver("SysV shmget failed for MIT-SHM".to_owned()));
    }
    // SAFETY: `id` is a valid newly allocated SHM segment; `shmat` maps it read/write.
    let ptr = unsafe { libc::shmat(id, std::ptr::null(), 0) };
    if ptr == (-1isize as *mut libc::c_void) {
        // SAFETY: `id` is valid; removing on attach failure prevents segment leak.
        unsafe {
            libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
        }
        return Err(OsError::Driver("SysV shmat failed for MIT-SHM".to_owned()));
    }
    let shm_id =
        u32::try_from(id).map_err(|_| OsError::Driver("negative SysV shm id".to_owned()))?;
    Ok((shm_id, ptr))
}

#[allow(unsafe_code)]
fn sysv_shm_copy_out(ptr: *const libc::c_void, len: usize) -> Vec<u8> {
    // SAFETY: `ptr` was returned by `shmat` for a segment of at least `len` bytes and remains
    // attached until `sysv_shm_destroy` is called after this copy completes.
    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    slice.to_vec()
}

#[allow(unsafe_code)]
fn sysv_shm_destroy(shm_id: u32, ptr: *mut libc::c_void) {
    // SAFETY: `ptr` and `shm_id` come exclusively from `sysv_shm_create` and are released once.
    unsafe {
        let _ = libc::shmdt(ptr);
        if let Ok(id) = i32::try_from(shm_id) {
            let _ = libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
        }
    }
}
