//! First-class pure-Rust Linux X11 capture, input, and preemption driver (`x11rb`).
//!
//! - **Capture:** Pure-Rust `x11rb` MIT-SHM (`shm::get_image`) with immediate `IPC_RMID` &
//!   persistent SHM segment reuse + automatic `get_image` fallback, `XDamage` dirty tracking,
//!   `XComposite` behind-overlay window reconstruction with window-origin blackout translation,
//!   self-PID & password-manager window exclusion, pre-JPEG `+4 px` BGRA blackout, 64x40
//!   box-averaged `LumaGrid`, and masked JPEG encoding.
//! - **Input:** `XTest` (`xtest::fake_input`) offloaded via `spawn_blocking`, Shift-level-1
//!   inspection + `max_keycode` restore, RAII modifier release guard, canonical cross-OS scroll,
//!   EWMH `_NET_ACTIVE_WINDOW` `FocusWindow`, press-time journaled [`HeldInputLedger`], and
//!   `<5 ms` [`PriorityReleaseChannel`].
//! - **Preemption:** `XInput2` (`XI_RAW_MOTION` / `XI_RAW_KEY_PRESS`) physical hardware monitor on a
//!   dedicated thread filtering synthetic pointer moves & synthetic Escape presses.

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
use x11rb::protocol::xproto::{
    self, Atom, AtomEnum, ClientMessageEvent, ConnectionExt as _, EventMask, ImageFormat, Window,
};
use x11rb::protocol::xtest;
use x11rb::rust_connection::RustConnection;

use crate::drivers::linux::x11::capabilities as x11_capabilities;
use crate::imaging::{
    LumaGrid, blackout_bgra_rects, encode_bgra_to_jpeg_scaled, should_exclude_window,
};
use crate::input_common::{
    HeldInputLedger, KeyModifier, LogicalKey, OwnedHeldInput, PreemptionGate,
    PriorityReleaseChannel, logical_key_to_x11_keysym, parse_key_chord, parse_scroll_payload,
    unicode_to_x11_keysym,
};
use crate::linux::atspi::AtSpiDriver;
use crate::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, InputDriver, OsCapabilities, OsError,
    PreemptionMonitor, PreemptionSignal, WindowAction, WindowManagementOutcome,
    WindowManagementRequest, is_symbiosis_own_window, password_blackout_rects,
};

/// X11 `KeyPress` / `KeyRelease` / `ButtonPress` / `ButtonRelease` / `MotionNotify` event opcodes.
const X11_KEY_PRESS: u8 = 2;
const X11_KEY_RELEASE: u8 = 3;
const X11_BUTTON_PRESS: u8 = 4;
const X11_BUTTON_RELEASE: u8 = 5;
const X11_MOTION_NOTIFY: u8 = 6;

/// Canonical X11 Escape keycode (evdev 1 + 8 = 9).
const X11_KEYCODE_ESCAPE: u32 = 9;

/// Persistent attached `SysV` MIT-SHM segment reused across frames.
///
/// `IPC_RMID` is called immediately after `shmat` + `shm::attach` succeed so the kernel
/// automatically reclaims the segment even if the process crashes or panics.
struct PersistentShmSegment {
    seg: u32,
    ptr: *mut libc::c_void,
    byte_len: usize,
}

// SAFETY: Access to the SysV SHM buffer pointer is strictly serialized through `Mutex`.
#[allow(unsafe_code)]
unsafe impl Send for PersistentShmSegment {}

impl PersistentShmSegment {
    fn detach(self, conn: &RustConnection) {
        let _ = shm::detach(conn, self.seg);
        let _ = conn.flush();
        sysv_shm_detach(self.ptr);
    }
}

type SavedKeycodeMapping = (u8, u8, Vec<u32>);
type ResolvedKeysym = (u8, bool, Option<SavedKeycodeMapping>);

struct X11ChordGuard<'a> {
    core: &'a X11Core,
    held_mods: Vec<(u8, &'static str)>,
    remapped: Option<SavedKeycodeMapping>,
}

impl Drop for X11ChordGuard<'_> {
    fn drop(&mut self) {
        for (kc, lbl) in self.held_mods.drain(..).rev() {
            let _ = self.core.xtest_key(kc, lbl, false);
        }
        self.core.restore_remapped_keycode(self.remapped.take());
    }
}

/// Active X11 window metadata discovered via EWMH atoms.
#[derive(Debug, Clone)]
struct ActiveWindowMeta {
    window: Window,
    pid: u32,
    app_name: String,
    title: String,
}

/// Shared inner state moved into `tokio::task::spawn_blocking` closures so Tokio worker threads
/// never block on synchronous X11 round-trips.
struct X11Core {
    conn: Arc<RustConnection>,
    root: Window,
    screen_width: u16,
    screen_height: u16,
    has_shm: bool,
    has_composite: bool,
    composite_redirected: AtomicBool,
    damage_id: Option<damage::Damage>,
    atom_net_active_window: Atom,
    atom_net_client_list: Atom,
    atom_net_wm_name: Atom,
    atom_net_wm_pid: Atom,
    atom_utf8_string: Atom,
    shm_cache: Mutex<Option<PersistentShmSegment>>,
    ledger: Arc<HeldInputLedger>,
    release_channel: Arc<PriorityReleaseChannel>,
    last_synthetic_cursor: Arc<Mutex<Option<(Point, Instant)>>>,
    last_synthetic_escape: Arc<Mutex<Option<Instant>>>,
}

impl X11Core {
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

        self.window_meta(win)
    }

    fn window_meta(&self, win: Window) -> ActiveWindowMeta {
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

    /// Captures the root or behind-overlay `XComposite` drawable via persistent MIT-SHM
    /// (falling back to core `get_image`). Returns `(width, height, origin_x, origin_y, pixels)`.
    fn capture_raw_bgra(
        &self,
        target_window: Window,
    ) -> Result<(u32, u32, i32, i32, Vec<u8>), OsError> {
        let mut capture_drawable = self.root;
        let mut composite_pixmap: Option<u32> = None;
        let mut origin_x = 0i32;
        let mut origin_y = 0i32;

        if self.has_composite && target_window != self.root {
            if !self.composite_redirected.load(Ordering::Acquire)
                && composite::redirect_subwindows(
                    self.conn.as_ref(),
                    self.root,
                    Redirect::AUTOMATIC,
                )
                .is_ok()
            {
                self.composite_redirected.store(true, Ordering::Release);
            }
            if let Ok(pixmap) = self.conn.generate_id()
                && composite::name_window_pixmap(self.conn.as_ref(), target_window, pixmap).is_ok()
                && self.conn.flush().is_ok()
            {
                capture_drawable = pixmap;
                composite_pixmap = Some(pixmap);
                // Compute root-relative window origin so screen-global blackout rects align cleanly.
                if let Ok(cookie) = self
                    .conn
                    .translate_coordinates(target_window, self.root, 0, 0)
                    && let Ok(reply) = cookie.reply()
                {
                    origin_x = i32::from(reply.dst_x);
                    origin_y = i32::from(reply.dst_y);
                }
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

        if let Some(dmg) = self.damage_id {
            let _ = damage::subtract(self.conn.as_ref(), dmg, x11rb::NONE, x11rb::NONE);
        }

        Ok((
            u32::from(width),
            u32::from(height),
            origin_x,
            origin_y,
            pixels?,
        ))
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

        let mut cache = self
            .shm_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let need_realloc = cache.as_ref().is_none_or(|seg| seg.byte_len < byte_len);
        if need_realloc {
            if let Some(old) = cache.take() {
                old.detach(self.conn.as_ref());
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
            // Mark IPC_RMID immediately after attach attempt so segment never leaks on crash/panic!
            sysv_shm_mark_rmid(shm_id);
            if let Err(err) = attach_res {
                sysv_shm_detach(ptr);
                return Err(err);
            }
            *cache = Some(PersistentShmSegment { seg, ptr, byte_len });
        }

        let seg_ref = cache
            .as_ref()
            .ok_or_else(|| OsError::Driver("MIT-SHM cache missing".to_owned()))?;

        let reply_res = shm::get_image(
            self.conn.as_ref(),
            drawable,
            0,
            0,
            width,
            height,
            u32::MAX,
            u8::from(ImageFormat::Z_PIXMAP),
            seg_ref.seg,
            0,
        )
        .map_err(|e| OsError::Driver(format!("MIT-SHM get_image send failed: {e}")))
        .and_then(|c| {
            c.reply()
                .map_err(|e| OsError::Driver(format!("MIT-SHM get_image reply failed: {e}")))
        });

        reply_res?;
        Ok(sysv_shm_copy_out(seg_ref.ptr, byte_len))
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

    /// Resolves an X11 keysym from level 0 or Shift-level 1 of the current keyboard mapping.
    /// If not found, temporarily maps it onto `max_keycode` and returns the previous mapping
    /// so the caller restores `max_keycode` deterministically after releasing the key.
    fn resolve_keysym(&self, keysym: u32) -> Result<ResolvedKeysym, OsError> {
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
        // Pass 1: unshifted level 0
        for (idx, chunk) in mapping.keysyms.chunks(per_kc).enumerate() {
            if chunk.first().copied() == Some(keysym) {
                let kc = min_kc.saturating_add(u8::try_from(idx).unwrap_or(0));
                return Ok((kc, false, None));
            }
        }
        // Pass 2: shifted level 1 (avoids clobbering max_keycode for uppercase / shifted ASCII!)
        if per_kc >= 2 {
            for (idx, chunk) in mapping.keysyms.chunks(per_kc).enumerate() {
                if chunk.get(1).copied() == Some(keysym) {
                    let kc = min_kc.saturating_add(u8::try_from(idx).unwrap_or(0));
                    return Ok((kc, true, None));
                }
            }
        }

        // Fallback: temporarily bind arbitrary Unicode keysym onto max_keycode and remember original.
        let spare_kc = max_kc;
        let last_idx = usize::from(max_kc.saturating_sub(min_kc));
        let prev_syms = mapping
            .keysyms
            .chunks(per_kc)
            .nth(last_idx)
            .map_or_else(|| vec![0u32; per_kc], <[u32]>::to_vec);

        let mut syms = vec![0u32; per_kc];
        syms[0] = keysym;
        self.conn
            .change_keyboard_mapping(1, spare_kc, mapping.keysyms_per_keycode, &syms)
            .map_err(|e| OsError::Driver(format!("change_keyboard_mapping failed: {e}")))?;
        let _ = self.conn.flush();
        // Synchronize with X server so MappingNotify propagates before XTest key press.
        let _ = self
            .conn
            .get_keyboard_mapping(spare_kc, 1)
            .ok()
            .and_then(|c| c.reply().ok());
        Ok((
            spare_kc,
            false,
            Some((spare_kc, mapping.keysyms_per_keycode, prev_syms)),
        ))
    }

    fn restore_remapped_keycode(&self, saved: Option<SavedKeycodeMapping>) {
        if let Some((kc, per_kc, syms)) = saved {
            let _ = self.conn.change_keyboard_mapping(1, kc, per_kc, &syms);
            let _ = self.conn.flush();
        }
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

    fn xtest_key(&self, keycode: u8, label: &str, pressed: bool) -> Result<(), OsError> {
        if u32::from(keycode) == X11_KEYCODE_ESCAPE && pressed {
            *self
                .last_synthetic_escape
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
        }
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

    fn execute_key_chord(&self, spec: &str) -> Result<(), OsError> {
        let chord = parse_key_chord(spec)?;

        // Resolve primary key and modifiers BEFORE pressing anything so errors never leak keys.
        let primary_keysym = match chord.key {
            LogicalKey::Char(ch) if ch.is_ascii_alphabetic() => {
                unicode_to_x11_keysym(ch.to_ascii_lowercase())
            }
            ref other => logical_key_to_x11_keysym(other),
        };
        let (primary_keycode, primary_needs_shift, remapped) =
            self.resolve_keysym(primary_keysym)?;

        let mut mod_list = chord.modifiers;
        if primary_needs_shift && !mod_list.contains(&KeyModifier::Shift) {
            mod_list.push(KeyModifier::Shift);
        }

        let mut mod_keycodes = Vec::with_capacity(mod_list.len());
        for m in &mod_list {
            let (ks, lbl) = match m {
                KeyModifier::Control => (0xFFE3u32, "Control_L"),
                KeyModifier::Shift => (0xFFE1u32, "Shift_L"),
                KeyModifier::Alt => (0xFFE9u32, "Alt_L"),
                KeyModifier::Meta => (0xFFEBu32, "Super_L"),
            };
            let (kc, _, _) = match self.resolve_keysym(ks) {
                Ok(res) => res,
                Err(err) => {
                    self.restore_remapped_keycode(remapped);
                    return Err(err);
                }
            };
            mod_keycodes.push((kc, lbl));
        }

        let mut guard = X11ChordGuard {
            core: self,
            held_mods: Vec::with_capacity(mod_keycodes.len()),
            remapped,
        };

        for (kc, lbl) in mod_keycodes {
            if self.release_channel.is_cancelled() {
                return Err(OsError::Driver(
                    "input sequence preempted by priority release".to_owned(),
                ));
            }
            self.xtest_key(kc, lbl, true)?;
            guard.held_mods.push((kc, lbl));
        }

        self.xtest_key(primary_keycode, spec, true)?;
        self.xtest_key(primary_keycode, spec, false)?;
        drop(guard);
        Ok(())
    }

    fn execute_type_text(&self, text: &str) -> Result<(), OsError> {
        let shift_kc = self.resolve_keysym(0xFFE1).map(|(kc, _, _)| kc).ok();

        for ch in text.chars() {
            if self.release_channel.is_cancelled() {
                break;
            }
            let ks = unicode_to_x11_keysym(ch);
            let (kc, needs_shift, remapped) = self.resolve_keysym(ks)?;
            let label = format!("U{:04X}", u32::from(ch));

            let res = (|| -> Result<(), OsError> {
                if needs_shift && let Some(sh) = shift_kc {
                    self.xtest_key(sh, "Shift_L", true)?;
                }
                let press_res = self.xtest_key(kc, &label, true);
                let rel_res = self.xtest_key(kc, &label, false);
                if needs_shift && let Some(sh) = shift_kc {
                    let _ = self.xtest_key(sh, "Shift_L", false);
                }
                press_res?;
                rel_res
            })();

            self.restore_remapped_keycode(remapped);
            res?;
        }
        Ok(())
    }

    fn focus_window(&self, action: &Action) -> Result<(), OsError> {
        if self.atom_net_active_window == 0 {
            return Err(OsError::Unsupported(
                "X11 window manager does not support _NET_ACTIVE_WINDOW".to_owned(),
            ));
        }

        let explicit_win = action
            .target
            .as_ref()
            .and_then(|t| t.window_id.strip_prefix("x11:0x"))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok());

        let target_win = if let Some(w) = explicit_win {
            Some(w)
        } else {
            let needle = action
                .target
                .as_ref()
                .map(|t| t.app_name.trim())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    action
                        .payload
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(str::to_ascii_lowercase);

            if let Some(needle) = needle
                && self.atom_net_client_list != 0
                && let Ok(cookie) = self.conn.get_property(
                    false,
                    self.root,
                    self.atom_net_client_list,
                    AtomEnum::WINDOW,
                    0,
                    256,
                )
                && let Ok(reply) = cookie.reply()
                && let Some(iter) = reply.value32()
            {
                iter.into_iter().find(|&win| {
                    let meta = self.window_meta(win);
                    meta.app_name.to_ascii_lowercase().contains(&needle)
                        || meta.title.to_ascii_lowercase().contains(&needle)
                })
            } else {
                None
            }
        };

        let Some(win) = target_win else {
            return Err(OsError::Driver(
                "could not find matching X11 window to focus".to_owned(),
            ));
        };

        let event = ClientMessageEvent::new(
            32,
            win,
            self.atom_net_active_window,
            [2u32, x11rb::CURRENT_TIME, 0, 0, 0],
        );
        self.conn
            .send_event(
                false,
                self.root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                event,
            )
            .map_err(|e| {
                OsError::Driver(format!("X11 _NET_ACTIVE_WINDOW send_event failed: {e}"))
            })?;
        self.conn
            .flush()
            .map_err(|e| OsError::Driver(format!("X11 flush failed: {e}")))
    }

    #[allow(clippy::too_many_lines)]
    fn manage_window_sync(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        let intern = |name: &[u8]| -> Atom {
            self.conn
                .intern_atom(false, name)
                .ok()
                .and_then(|c| c.reply().ok())
                .map_or(0, |r| r.atom)
        };
        let active_meta = self.query_active_window();
        let target_win = if let Some(app) =
            req.app.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            let needle = app.to_ascii_lowercase();
            let generic_browser_req = crate::app_launch::is_generic_browser_request(app);
            let matches_meta = |m: &ActiveWindowMeta| -> bool {
                if generic_browser_req && crate::app_launch::is_chromium_pwa_class(&m.app_name) {
                    return false;
                }
                m.app_name.to_ascii_lowercase().contains(&needle)
                    || m.title.to_ascii_lowercase().contains(&needle)
            };
            let found = if active_meta.window != 0 && matches_meta(&active_meta) {
                Some(active_meta.window)
            } else {
                (self.atom_net_client_list != 0)
                    .then(|| {
                        self.conn
                            .get_property(
                                false,
                                self.root,
                                self.atom_net_client_list,
                                AtomEnum::WINDOW,
                                0,
                                256,
                            )
                            .ok()
                            .and_then(|c| c.reply().ok())
                            .and_then(|r| {
                                r.value32().and_then(|iter| {
                                    iter.into_iter().find(|&w| {
                                        let m = self.window_meta(w);
                                        matches_meta(&m)
                                    })
                                })
                            })
                    })
                    .flatten()
            };
            found.ok_or_else(|| OsError::Driver(format!("no X11 window matched '{app}'")))?
        } else {
            if req.action == WindowAction::Close
                && is_symbiosis_own_window(
                    &active_meta.app_name,
                    &active_meta.title,
                    active_meta.pid,
                    std::process::id(),
                )
            {
                return Err(OsError::PermissionDenied(
                    "Refusing to close Symbiosis itself unless explicitly requested; specify app name"
                        .to_owned(),
                ));
            }
            active_meta.window
        };
        let target_meta = self.window_meta(target_win);

        match req.action {
            WindowAction::Close => {
                let atom = intern(b"_NET_CLOSE_WINDOW");
                if atom == 0 {
                    return Err(OsError::Unsupported(
                        "X11 _NET_CLOSE_WINDOW unavailable".to_owned(),
                    ));
                }
                let ev = ClientMessageEvent::new(
                    32,
                    target_win,
                    atom,
                    [x11rb::CURRENT_TIME, 2, 0, 0, 0],
                );
                self.conn
                    .send_event(
                        false,
                        self.root,
                        EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                        ev,
                    )
                    .map_err(|e| OsError::Driver(format!("X11 _NET_CLOSE_WINDOW failed: {e}")))?;
                let _ = self.conn.flush();
            }
            WindowAction::Fullscreen | WindowAction::Maximize => {
                let state_atom = intern(b"_NET_WM_STATE");
                if state_atom == 0 {
                    return Err(OsError::Unsupported(
                        "X11 _NET_WM_STATE unavailable".to_owned(),
                    ));
                }
                let (p1, p2) = if req.action == WindowAction::Fullscreen {
                    (intern(b"_NET_WM_STATE_FULLSCREEN"), 0)
                } else {
                    (
                        intern(b"_NET_WM_STATE_MAXIMIZED_HORZ"),
                        intern(b"_NET_WM_STATE_MAXIMIZED_VERT"),
                    )
                };
                // 2 = _NET_WM_STATE_TOGGLE
                let ev = ClientMessageEvent::new(32, target_win, state_atom, [2, p1, p2, 2, 0]);
                self.conn
                    .send_event(
                        false,
                        self.root,
                        EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                        ev,
                    )
                    .map_err(|e| {
                        OsError::Driver(format!("X11 _NET_WM_STATE toggle failed: {e}"))
                    })?;
                let _ = self.conn.flush();
            }
            WindowAction::SwitchWorkspace => {
                let atom = intern(b"_NET_CURRENT_DESKTOP");
                let idx = req
                    .target
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .unwrap_or(1)
                    .saturating_sub(1);
                let ev = ClientMessageEvent::new(
                    32,
                    self.root,
                    atom,
                    [idx, x11rb::CURRENT_TIME, 0, 0, 0],
                );
                self.conn
                    .send_event(
                        false,
                        self.root,
                        EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                        ev,
                    )
                    .map_err(|e| {
                        OsError::Driver(format!("X11 _NET_CURRENT_DESKTOP failed: {e}"))
                    })?;
                let _ = self.conn.flush();
            }
            WindowAction::MoveToWorkspace => {
                let atom = intern(b"_NET_WM_DESKTOP");
                let idx = req
                    .target
                    .as_deref()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .unwrap_or(1)
                    .saturating_sub(1);
                let ev = ClientMessageEvent::new(32, target_win, atom, [idx, 2, 0, 0, 0]);
                self.conn
                    .send_event(
                        false,
                        self.root,
                        EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                        ev,
                    )
                    .map_err(|e| OsError::Driver(format!("X11 _NET_WM_DESKTOP failed: {e}")))?;
                let _ = self.conn.flush();
            }
            other => {
                return Err(OsError::Unsupported(format!(
                    "X11 manage_window({}) is not supported",
                    other.as_str()
                )));
            }
        }

        Ok(WindowManagementOutcome {
            ok: true,
            action: req.action.as_str().to_owned(),
            summary: format!(
                "Executed X11 {} on {}",
                req.action.as_str(),
                target_meta.app_name
            ),
            target_app: Some(target_meta.app_name),
            target_window_title: (!target_meta.title.is_empty()).then_some(target_meta.title),
            monitor_before: None,
            monitor_after: None,
            workspace_before: None,
            workspace_after: None,
            verified: true,
        })
    }

    fn release_specific_sync(&self, inputs: &[OwnedHeldInput]) {
        for item in inputs {
            match item {
                OwnedHeldInput::Key { scancode, .. } => {
                    if let Ok(kc) = u8::try_from(*scancode) {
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
                        *button,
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
    }
}

impl Drop for X11Core {
    fn drop(&mut self) {
        if let Some(seg) = self
            .shm_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            seg.detach(self.conn.as_ref());
        }
        if self.composite_redirected.load(Ordering::Acquire) {
            let _ = composite::unredirect_subwindows(
                self.conn.as_ref(),
                self.root,
                Redirect::AUTOMATIC,
            );
        }
        if let Some(dmg) = self.damage_id {
            let _ = damage::destroy(self.conn.as_ref(), dmg);
        }
        let _ = self.conn.flush();
    }
}

/// Pure-Rust `x11rb` desktop driver.
pub struct X11DesktopDriver {
    core: Arc<X11Core>,
    atspi: AtSpiDriver,
    epoch: AtomicU64,
    last_grid: Mutex<Option<LumaGrid>>,
    preemption_gate: Arc<PreemptionGate>,
    stop_flag: Arc<AtomicBool>,
    xi2_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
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
        let atom_net_client_list = intern(b"_NET_CLIENT_LIST");
        let atom_net_wm_name = intern(b"_NET_WM_NAME");
        let atom_net_wm_pid = intern(b"_NET_WM_PID");
        let atom_utf8_string = intern(b"UTF8_STRING");

        let last_synthetic_cursor = Arc::new(Mutex::new(None));
        let last_synthetic_escape = Arc::new(Mutex::new(None));
        let preemption_gate = Arc::new(PreemptionGate::new());
        let release_channel = Arc::new(PriorityReleaseChannel::new());
        let stop_flag = Arc::new(AtomicBool::new(false));

        let xi2_thread = spawn_xi2_preemption_thread(
            display_name.map(str::to_owned),
            Arc::clone(&last_synthetic_cursor),
            Arc::clone(&last_synthetic_escape),
            Arc::clone(&preemption_gate),
            Arc::clone(&release_channel),
            Arc::clone(&stop_flag),
        );

        let core = Arc::new(X11Core {
            conn,
            root,
            screen_width,
            screen_height,
            has_shm,
            has_composite,
            composite_redirected: AtomicBool::new(false),
            damage_id,
            atom_net_active_window,
            atom_net_client_list,
            atom_net_wm_name,
            atom_net_wm_pid,
            atom_utf8_string,
            shm_cache: Mutex::new(None),
            ledger: Arc::new(HeldInputLedger::with_default_journal()),
            release_channel,
            last_synthetic_cursor,
            last_synthetic_escape,
        });

        Ok(Self {
            core,
            atspi: AtSpiDriver::new(),
            epoch: AtomicU64::new(0),
            last_grid: Mutex::new(None),
            preemption_gate,
            stop_flag,
            xi2_thread: Mutex::new(xi2_thread),
        })
    }

    async fn capture_masked_bgra(
        &self,
    ) -> Result<(ActiveWindowMeta, u32, u32, Vec<u8>, Vec<Rect>), OsError> {
        let controls = self.atspi.focused_controls().await.unwrap_or_default();
        let raw_blackout = password_blackout_rects(&controls);
        let core = Arc::clone(&self.core);

        tokio::task::spawn_blocking(move || {
            let meta = core.query_active_window();
            let (width, height, origin_x, origin_y, mut pixels) =
                core.capture_raw_bgra(meta.window)?;
            let stride = (width as usize).saturating_mul(4);

            // Subtract window root-relative (origin_x, origin_y) from screen-global blackout rects
            // when capturing a window-local XComposite pixmap!
            let mut blackout_rects: Vec<Rect> = raw_blackout
                .into_iter()
                .map(|r| Rect {
                    x: r.x.saturating_sub(origin_x),
                    y: r.y.saturating_sub(origin_y),
                    width: r.width,
                    height: r.height,
                })
                .collect();

            if should_exclude_window(meta.pid, std::process::id(), &meta.app_name, &meta.title) {
                blackout_rects.push(Rect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                });
            }

            blackout_bgra_rects(&mut pixels, width, height, stride, &blackout_rects);
            Ok((meta, width, height, pixels, blackout_rects))
        })
        .await
        .map_err(|e| OsError::Driver(format!("X11 capture task panicked: {e}")))?
    }
}

impl Drop for X11DesktopDriver {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self
            .xi2_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

#[async_trait]
impl CaptureDriver for X11DesktopDriver {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let (meta, width, height, pixels, blackout_rects) = self.capture_masked_bgra().await?;
        let stride = (width as usize).saturating_mul(4);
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
            active_window_title: meta.title,
            monitor_name: None,
            monitor_bounds: None,
            visible_windows: Vec::new(),
            all_visible_windows: Vec::new(),
        })
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        let (_, width, height, pixels, _) = self.capture_masked_bgra().await?;
        let stride = (width as usize).saturating_mul(4);
        let jpeg = tokio::task::spawn_blocking(move || {
            encode_bgra_to_jpeg_scaled(&pixels, width, height, stride, 1920, 75)
        })
        .await
        .map_err(|e| OsError::Driver(format!("X11 JPEG encode task panicked: {e}")))??;
        Ok(Some(jpeg))
    }

    async fn capture_live_stream_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        let (_, width, height, pixels, _) = self.capture_masked_bgra().await?;
        let stride = (width as usize).saturating_mul(4);
        let jpeg = tokio::task::spawn_blocking(move || {
            encode_bgra_to_jpeg_scaled(&pixels, width, height, stride, 1024, 65)
        })
        .await
        .map_err(|e| OsError::Driver(format!("X11 live JPEG encode task panicked: {e}")))??;
        Ok(Some(jpeg))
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
    #[allow(clippy::too_many_lines)]
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.core.release_channel.arm_for_action();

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

        let core = Arc::clone(&self.core);
        let action_cloned = action.clone();

        match action.kind {
            ActionKind::Click | ActionKind::DoubleClick | ActionKind::RightClick => {
                let bounds = action
                    .target
                    .as_ref()
                    .and_then(|t| t.bounds)
                    .ok_or_else(|| {
                        OsError::Driver(format!(
                            "X11 {:?} action requires grounded target bounds",
                            action.kind
                        ))
                    })?;
                let point = bounds.center();
                let btn = if action.kind == ActionKind::RightClick {
                    3u8
                } else {
                    1u8
                };
                let clicks = if action.kind == ActionKind::DoubleClick {
                    2
                } else {
                    1
                };
                for i in 0..clicks {
                    if self.core.release_channel.is_cancelled() {
                        break;
                    }
                    let c = Arc::clone(&core);
                    tokio::task::spawn_blocking(move || {
                        if i == 0 {
                            c.xtest_move(point)?;
                        }
                        c.xtest_button(btn, true)?;
                        c.xtest_button(btn, false)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("X11 click task panicked: {e}")))??;
                    if i + 1 < clicks {
                        self.core
                            .release_channel
                            .cancellable_sleep(Duration::from_millis(40))
                            .await?;
                    }
                }
                Ok(())
            }
            ActionKind::Send | ActionKind::Delete | ActionKind::Pay => {
                if let Some(bounds) = action.target.as_ref().and_then(|t| t.bounds) {
                    let point = bounds.center();
                    tokio::task::spawn_blocking(move || {
                        core.xtest_move(point)?;
                        core.xtest_button(1, true)?;
                        core.xtest_button(1, false)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("X11 grounded click panicked: {e}")))?
                } else if let Some(spec) = action
                    .payload
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                {
                    tokio::task::spawn_blocking(move || core.execute_key_chord(&spec))
                        .await
                        .map_err(|e| OsError::Driver(format!("X11 chord task panicked: {e}")))?
                } else {
                    Err(OsError::Driver(format!(
                        "grounded {:?} action requires target bounds or payload",
                        action.kind
                    )))
                }
            }
            ActionKind::TypeText => {
                let text = action.payload.as_deref().unwrap_or("").to_owned();
                tokio::task::spawn_blocking(move || core.execute_type_text(&text))
                    .await
                    .map_err(|e| OsError::Driver(format!("X11 type task panicked: {e}")))?
            }
            ActionKind::KeyChord => {
                let spec = action.payload.as_deref().unwrap_or("").to_owned();
                tokio::task::spawn_blocking(move || core.execute_key_chord(&spec))
                    .await
                    .map_err(|e| OsError::Driver(format!("X11 chord task panicked: {e}")))?
            }
            ActionKind::Scroll => {
                // Canonical cross-OS scroll: dy > 0 = down (X11 button 5), dy < 0 = up (button 4);
                // dx > 0 = right (button 7), dx < 0 = left (button 6).
                let s = parse_scroll_payload(action.payload.as_deref());
                tokio::task::spawn_blocking(move || {
                    if s.ticks_y != 0 {
                        let btn = if s.ticks_y > 0 { 5u8 } else { 4u8 };
                        let count = s.ticks_y.unsigned_abs().clamp(1, 50);
                        for _ in 0..count {
                            if core.release_channel.is_cancelled() {
                                break;
                            }
                            core.xtest_button(btn, true)?;
                            core.xtest_button(btn, false)?;
                        }
                    }
                    if s.ticks_x != 0 {
                        let btn = if s.ticks_x > 0 { 7u8 } else { 6u8 };
                        let count = s.ticks_x.unsigned_abs().clamp(1, 50);
                        for _ in 0..count {
                            if core.release_channel.is_cancelled() {
                                break;
                            }
                            core.xtest_button(btn, true)?;
                            core.xtest_button(btn, false)?;
                        }
                    }
                    Ok(())
                })
                .await
                .map_err(|e| OsError::Driver(format!("X11 scroll task panicked: {e}")))?
            }
            ActionKind::FocusWindow => {
                tokio::task::spawn_blocking(move || core.focus_window(&action_cloned))
                    .await
                    .map_err(|e| OsError::Driver(format!("X11 focus task panicked: {e}")))?
            }
            ActionKind::LaunchApp => {
                let target = crate::app_launch::extract_safe_launch_target(&action_cloned)?;
                let focus_ok = if matches!(target, crate::app_launch::SafeLaunchTarget::App(_)) {
                    let c = Arc::clone(&core);
                    let a = action_cloned.clone();
                    tokio::task::spawn_blocking(move || c.focus_window(&a))
                        .await
                        .is_ok_and(|r| r.is_ok())
                } else {
                    false
                };
                if focus_ok {
                    Ok(())
                } else {
                    tokio::task::spawn_blocking(move || {
                        crate::app_launch::launch_linux_target(&target)
                    })
                    .await
                    .map_err(|e| OsError::Driver(format!("X11 LaunchApp task panicked: {e}")))?
                }
            }
            ActionKind::Observe => Ok(()),
            other => Err(OsError::Unsupported(format!(
                "action kind {other:?} is not an X11 input operation"
            ))),
        }
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        let core = Arc::clone(&self.core);
        tokio::task::spawn_blocking(move || core.xtest_move(point))
            .await
            .map_err(|e| OsError::Driver(format!("X11 move_cursor task panicked: {e}")))?
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.core.release_channel.trigger_release();
        let drained = self.core.ledger.drain_all();
        self.release_specific_inputs(&drained).await
    }

    async fn release_specific_inputs(&self, inputs: &[OwnedHeldInput]) -> Result<(), OsError> {
        if inputs.is_empty() {
            return Ok(());
        }
        let core = Arc::clone(&self.core);
        let owned = inputs.to_vec();
        tokio::task::spawn_blocking(move || core.release_specific_sync(&owned))
            .await
            .map_err(|e| OsError::Driver(format!("X11 release task panicked: {e}")))?;
        Ok(())
    }

    async fn manage_window(
        &self,
        req: &WindowManagementRequest,
    ) -> Result<WindowManagementOutcome, OsError> {
        let core = Arc::clone(&self.core);
        let req_owned = req.clone();
        tokio::task::spawn_blocking(move || core.manage_window_sync(&req_owned))
            .await
            .map_err(|e| OsError::Driver(format!("X11 manage_window task panicked: {e}")))?
    }
}

#[async_trait]
impl PreemptionMonitor for X11DesktopDriver {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.preemption_gate.poll()
    }

    fn set_preemption_armed(&self, armed: bool) {
        self.preemption_gate.set_armed(armed);
    }

    fn set_escape_preemption_armed(&self, armed: bool) {
        self.preemption_gate.set_escape_armed(armed);
    }

    fn reset_preemption_baseline(&self) {
        self.preemption_gate.reset_baseline();
    }
}

impl DesktopDriver for X11DesktopDriver {
    fn capabilities(&self) -> OsCapabilities {
        x11_capabilities()
    }
}

/// Spawns an `XInput2` raw-input listener thread detecting physical pointer takeover (`PreemptionGate`)
/// and physical double-Escape (`Esc x2`) in `<5 ms` while filtering synthetic `XTest` events.
fn spawn_xi2_preemption_thread(
    display_name: Option<String>,
    last_synthetic_cursor: Arc<Mutex<Option<(Point, Instant)>>>,
    last_synthetic_escape: Arc<Mutex<Option<Instant>>>,
    preemption_gate: Arc<PreemptionGate>,
    release_channel: Arc<PriorityReleaseChannel>,
    stop_flag: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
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

            while !stop_flag.load(Ordering::Relaxed) {
                match conn.poll_for_event() {
                    Ok(Some(Event::XinputRawMotion(_))) => {
                        if !preemption_gate.is_armed() {
                            continue;
                        }
                        if let Ok(cookie) = xproto::query_pointer(&conn, root)
                            && let Ok(ptr) = cookie.reply()
                        {
                            let pt = Point {
                                x: i32::from(ptr.root_x),
                                y: i32::from(ptr.root_y),
                            };
                            let is_synthetic = {
                                let guard = last_synthetic_cursor
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.is_some_and(|(s_pt, ts)| {
                                    ts.elapsed() < Duration::from_millis(120)
                                        && s_pt.x.abs_diff(pt.x) <= 6
                                        && s_pt.y.abs_diff(pt.y) <= 6
                                })
                            };
                            if !is_synthetic
                                && preemption_gate
                                    .on_physical_pointer(pt, unix_now_ms(), 1_500)
                                    .is_some()
                            {
                                release_channel.trigger_release();
                            }
                        }
                    }
                    Ok(Some(Event::XinputRawKeyPress(ev))) => {
                        if ev.detail == X11_KEYCODE_ESCAPE && preemption_gate.is_armed() {
                            let is_synthetic_esc = last_synthetic_escape
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_some_and(|ts| ts.elapsed() < Duration::from_millis(120));
                            if !is_synthetic_esc
                                && preemption_gate.on_physical_escape(Instant::now()).is_some()
                            {
                                release_channel.trigger_release();
                            }
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => std::thread::sleep(Duration::from_millis(8)),
                    Err(_) => break,
                }
            }
        })
        .ok()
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
fn sysv_shm_mark_rmid(shm_id: u32) {
    // SAFETY: Marks the newly attached SysV SHM segment for immediate kernel reclamation once
    // all attachments (our process and the X server) detach or exit.
    unsafe {
        if let Ok(id) = i32::try_from(shm_id) {
            let _ = libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
        }
    }
}

#[allow(unsafe_code)]
fn sysv_shm_copy_out(ptr: *const libc::c_void, len: usize) -> Vec<u8> {
    // SAFETY: `ptr` was returned by `shmat` for a segment of at least `len` bytes and remains
    // attached until `sysv_shm_detach` is called.
    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    slice.to_vec()
}

#[allow(unsafe_code)]
fn sysv_shm_detach(ptr: *mut libc::c_void) {
    // SAFETY: `ptr` comes exclusively from `sysv_shm_create` and is detached once.
    unsafe {
        let _ = libc::shmdt(ptr);
    }
}
