//! Shared cross-OS input primitives:
//! - Magic event origin tag (`SYMBIOSIS_EVENT_TAG = 0x53594D42` / `"SYMB"`)
//! - Press-time [`HeldInputLedger`] with non-blocking atomic supervisor-compatible journal persistence
//! - `<5 ms` [`PriorityReleaseChannel`] for instant emergency key/button release
//! - [`DoubleEscapeDetector`] (`Esc x2` physical preemption)
//! - [`parse_key_chord`] normalized keyboard chord parser (including `Ctrl++`)
//! - [`parse_scroll_payload`] canonical cross-OS scroll parser (`dy > 0` = down, `dx > 0` = right)
//! - [`DynamicXkbKeymapBuilder`] with full US QWERTY base map + spare-keycode Unicode slots

use std::collections::{BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use symbiosis_protocol::Point;
use tokio::sync::Notify;

use crate::{MotionRing, OsError, PreemptionSignal};

/// 32-bit magic tag (`"SYMB"`) stamped into synthetic OS input events (`CGEvent` user data,
/// Win32 `SendInput` `dwExtraInfo`) so passive preemption monitors ignore Symbiosis-injected input.
pub const SYMBIOSIS_EVENT_TAG: u32 = 0x5359_4D42;
/// 64-bit representation of [`SYMBIOSIS_EVENT_TAG`].
pub const SYMBIOSIS_EVENT_TAG_U64: u64 = 0x5359_4D42;
/// Pointer-sized representation of [`SYMBIOSIS_EVENT_TAG`].
pub const SYMBIOSIS_EVENT_TAG_USIZE: usize = 0x5359_4D42;

/// Maximum window (ms) between two physical Escape key presses to trigger `Esc x2` preemption.
pub const DOUBLE_ESCAPE_WINDOW_MS: u64 = 400;

/// First spare XKB keycode reserved for dynamic arbitrary-Unicode typing on Wayland.
pub const XKB_SPARE_KEYCODE_BASE: u32 = 245;
/// Number of rotating spare keycode slots (`245..=254`).
pub const XKB_SPARE_KEYCODE_SLOTS: usize = 10;

/// Canonical pixel scroll magnitude per discrete wheel tick.
pub const SCROLL_PIXELS_PER_TICK: f64 = 15.0;

/// Canonical cross-OS scroll delta.
///
/// Sign convention across all OSes:
/// - `dy > 0` / `ticks_y > 0`: scroll **DOWN**
/// - `dy < 0` / `ticks_y < 0`: scroll **UP**
/// - `dx > 0` / `ticks_x > 0`: scroll **RIGHT**
/// - `dx < 0` / `ticks_x < 0`: scroll **LEFT**
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScrollDelta {
    pub dx: f64,
    pub dy: f64,
    pub ticks_x: i32,
    pub ticks_y: i32,
}

/// Parses a Symbiosis `ActionKind::Scroll` payload (`"down:3"`, `"up:10"`, `"left:2"`,
/// `"right:4"`, or signed integer/float pixel delta) into a canonical [`ScrollDelta`] where
/// `dy > 0` scrolls down and `dx > 0` scrolls right.
pub fn parse_scroll_payload(payload: Option<&str>) -> ScrollDelta {
    let Some(raw) = payload.map(str::trim).filter(|s| !s.is_empty()) else {
        return ScrollDelta {
            dx: 0.0,
            dy: 3.0 * SCROLL_PIXELS_PER_TICK,
            ticks_x: 0,
            ticks_y: 3,
        };
    };

    if let Ok(numeric) = raw.parse::<f64>()
        && numeric.is_finite()
    {
        #[allow(clippy::cast_possible_truncation)]
        let mut discrete = (numeric / SCROLL_PIXELS_PER_TICK).round() as i32;
        if discrete == 0 && numeric.abs() >= 0.5 {
            discrete = if numeric > 0.0 { 1 } else { -1 };
        }
        return ScrollDelta {
            dx: 0.0,
            dy: numeric,
            ticks_x: 0,
            ticks_y: discrete.clamp(-200, 200),
        };
    }

    let lower = raw.to_ascii_lowercase();
    let (dir, ticks_opt) = match lower.split_once(':') {
        Some((d, n)) => (d.trim(), n.trim().parse::<i32>().ok()),
        None => (lower.as_str(), None),
    };
    let ticks = ticks_opt.unwrap_or(3).clamp(1, 200);
    let magnitude = f64::from(ticks) * SCROLL_PIXELS_PER_TICK;

    match dir {
        "down" => ScrollDelta {
            dx: 0.0,
            dy: magnitude,
            ticks_x: 0,
            ticks_y: ticks,
        },
        "up" => ScrollDelta {
            dx: 0.0,
            dy: -magnitude,
            ticks_x: 0,
            ticks_y: -ticks,
        },
        "right" => ScrollDelta {
            dx: magnitude,
            dy: 0.0,
            ticks_x: ticks,
            ticks_y: 0,
        },
        "left" => ScrollDelta {
            dx: -magnitude,
            dy: 0.0,
            ticks_x: -ticks,
            ticks_y: 0,
        },
        _ => ScrollDelta {
            dx: 0.0,
            dy: 3.0 * SCROLL_PIXELS_PER_TICK,
            ticks_x: 0,
            ticks_y: 3,
        },
    }
}

/// Returns the default OS-specific crash-recovery journal path for [`HeldInputLedger`].
pub fn default_input_ledger_journal_path() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
        {
            return dir.join("symbiosis").join("input-ledger.json");
        }
        if let Some(dir) = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
        {
            return dir.join("symbiosis").join("input-ledger.json");
        }
        std::env::temp_dir()
            .join(format!("symbiosis-{}", std::process::id()))
            .join("input-ledger.json")
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            return home
                .join("Library")
                .join("Application Support")
                .join("Symbiosis")
                .join("input-ledger.json");
        }
        std::env::temp_dir()
            .join("symbiosis")
            .join("input-ledger.json")
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            return local.join("Symbiosis").join("input-ledger.json");
        }
        std::env::temp_dir()
            .join("Symbiosis")
            .join("input-ledger.json")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        std::env::temp_dir()
            .join("symbiosis")
            .join("input-ledger.json")
    }
}

/// Held input record matching `symbiosis-supervisor`'s atomic `InputLedger` JSON schema.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OwnedHeldInput {
    Key { scancode: u32, label: String },
    MouseButton { button: u8 },
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HeldLedgerSnapshot {
    held_by_symbiosis: BTreeSet<OwnedHeldInput>,
}

/// Thread-safe press-time ledger of currently held Symbiosis-owned keys and mouse buttons.
///
/// When a `journal_path` is configured, every press/release atomically persists via unique
/// temp-file + `sync_all` + rename in the exact schema expected by `symbiosis-supervisor`,
/// releasing the `held` mutex before disk I/O and offloading writes off Tokio worker threads.
#[derive(Debug)]
pub struct HeldInputLedger {
    journal_path: Option<PathBuf>,
    held: Mutex<BTreeSet<OwnedHeldInput>>,
    persist_seq: AtomicU64,
    persist_state: Arc<Mutex<u64>>,
}

impl Default for HeldInputLedger {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl HeldInputLedger {
    pub fn in_memory() -> Self {
        Self {
            journal_path: None,
            held: Mutex::new(BTreeSet::new()),
            persist_seq: AtomicU64::new(0),
            persist_state: Arc::new(Mutex::new(0)),
        }
    }

    pub fn with_journal(path: impl AsRef<Path>) -> Self {
        Self {
            journal_path: Some(path.as_ref().to_path_buf()),
            held: Mutex::new(BTreeSet::new()),
            persist_seq: AtomicU64::new(0),
            persist_state: Arc::new(Mutex::new(0)),
        }
    }

    pub fn with_default_journal() -> Self {
        Self::with_journal(default_input_ledger_journal_path())
    }

    pub fn journal_path(&self) -> Option<&Path> {
        self.journal_path.as_deref()
    }

    pub fn record_key_down(&self, scancode: u32, label: impl Into<String>) {
        let label = label.into();
        let snapshot = {
            let mut guard = self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(
                |item| !matches!(item, OwnedHeldInput::Key { scancode: sc, .. } if *sc == scancode),
            );
            guard.insert(OwnedHeldInput::Key { scancode, label });
            self.journal_path.as_ref().map(|_| guard.clone())
        };
        if let Some(set) = snapshot {
            self.schedule_persist(set);
        }
    }

    /// Removes any held key matching `scancode` regardless of label spelling so mismatched
    /// labels can never leak held entries in the ledger.
    pub fn record_key_up(&self, scancode: u32, _label: &str) {
        let snapshot = {
            let mut guard = self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(
                |item| !matches!(item, OwnedHeldInput::Key { scancode: sc, .. } if *sc == scancode),
            );
            self.journal_path.as_ref().map(|_| guard.clone())
        };
        if let Some(set) = snapshot {
            self.schedule_persist(set);
        }
    }

    pub fn record_button_down(&self, button: u8) {
        let snapshot = {
            let mut guard = self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(OwnedHeldInput::MouseButton { button });
            self.journal_path.as_ref().map(|_| guard.clone())
        };
        if let Some(set) = snapshot {
            self.schedule_persist(set);
        }
    }

    pub fn record_button_up(&self, button: u8) {
        let snapshot = {
            let mut guard = self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&OwnedHeldInput::MouseButton { button });
            self.journal_path.as_ref().map(|_| guard.clone())
        };
        if let Some(set) = snapshot {
            self.schedule_persist(set);
        }
    }

    pub fn snapshot(&self) -> Vec<OwnedHeldInput> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Atomically drains every currently held Symbiosis-owned input for immediate release.
    pub fn drain_all(&self) -> Vec<OwnedHeldInput> {
        let (drained, snapshot) = {
            let mut guard = self
                .held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let drained: Vec<OwnedHeldInput> = guard.iter().cloned().collect();
            guard.clear();
            (drained, self.journal_path.as_ref().map(|_| guard.clone()))
        };
        if let Some(set) = snapshot {
            self.schedule_persist(set);
        }
        drained
    }

    fn schedule_persist(&self, set: BTreeSet<OwnedHeldInput>) {
        let Some(path) = self.journal_path.clone() else {
            return;
        };
        let seq = self.persist_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let state = Arc::clone(&self.persist_state);

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                persist_snapshot_atomic(&path, &set, seq, &state);
            });
        } else {
            persist_snapshot_atomic(&path, &set, seq, &state);
        }
    }
}

fn persist_snapshot_atomic(
    path: &Path,
    set: &BTreeSet<OwnedHeldInput>,
    seq: u64,
    last_written_seq: &Mutex<u64>,
) {
    let mut seq_guard = last_written_seq
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if seq <= *seq_guard {
        return;
    }

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let snapshot = HeldLedgerSnapshot {
        held_by_symbiosis: set.clone(),
    };
    let Ok(bytes) = serde_json::to_vec_pretty(&snapshot) else {
        return;
    };

    let tmp_name = format!(
        "{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("input-ledger.json"),
        std::process::id(),
        seq
    );
    let tmp = path.with_file_name(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    if let Ok(mut file) = opts.open(&tmp) {
        if file.write_all(&bytes).is_ok()
            && file.sync_all().is_ok()
            && fs::rename(&tmp, path).is_ok()
        {
            *seq_guard = seq;
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

/// Lock-free priority release channel ensuring `release_all_owned_inputs()` interrupts in-flight
/// typing/chord execution within `<5 ms`.
#[derive(Debug, Default)]
pub struct PriorityReleaseChannel {
    cancel_requested: AtomicBool,
    release_epoch: AtomicU64,
    notify: Notify,
}

impl PriorityReleaseChannel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals an immediate priority release, waking any waiters and marking in-flight sequences cancelled.
    pub fn trigger_release(&self) -> u64 {
        self.cancel_requested.store(true, Ordering::SeqCst);
        let epoch = self.release_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        self.notify.notify_waiters();
        epoch
    }

    /// Clears the cancellation latch before starting a new explicit action.
    pub fn arm_for_action(&self) {
        self.cancel_requested.store(false, Ordering::SeqCst);
    }

    /// Returns `true` if a priority release was triggered during the current action.
    pub fn is_cancelled(&self) -> bool {
        self.cancel_requested.load(Ordering::SeqCst)
    }

    pub fn release_epoch(&self) -> u64 {
        self.release_epoch.load(Ordering::SeqCst)
    }

    /// Sleeps for `duration` or aborts early if a priority release arrives.
    ///
    /// Registers and enables the `Notify` waiter BEFORE checking `is_cancelled()` so a
    /// concurrent `trigger_release()` can never suffer a missed-wakeup race.
    pub async fn cancellable_sleep(&self, duration: Duration) -> Result<(), OsError> {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if self.is_cancelled() {
            return Err(OsError::Driver(
                "input sequence preempted by priority release".to_owned(),
            ));
        }

        tokio::select! {
            biased;
            () = notified => {
                Err(OsError::Driver(
                    "input sequence preempted by priority release".to_owned(),
                ))
            }
            () = tokio::time::sleep(duration) => Ok(()),
        }
    }
}

/// Default grace window (ms) after arming preemption for a new turn so clicking the Studio
/// "Run" button or releasing a submit key cannot immediately self-preempt.
pub const DEFAULT_PREEMPTION_GRACE_MS: u64 = 250;

/// Duration (ms) after each synthetic Symbiosis cursor step during which physical-takeover
/// polling ignores echo/compositor lag from our own smooth pointer glide.
pub const SYNTHETIC_POINTER_SUPPRESS_MS: u64 = 220;

/// Shared cross-OS physical preemption gate protecting against false-positive mouse takeover.
///
/// Safety & UX invariants:
/// 1. Starts **disarmed** (idle) — moving the mouse while Symbiosis is idle NEVER triggers
///    or latches a stale `PhysicalMouseTakeover` preemption.
/// 2. Supports independent `escape_armed` (active during planning so `Esc x2` always cancels
///    immediately) and `pointer_armed` (armed strictly during Stage 3 OS input execution so
///    accidental mouse twitches while waiting for an LLM planner NEVER abort the turn).
/// 3. Calling [`Self::on_synthetic_pointer`] during smooth visible cursor glides advances the
///    baseline and suppresses self-motion so Symbiosis never mistakes its own glide for a
///    physical mouse takeover.
/// 4. During active execution, any real intentional physical mouse grab (`>= 64 px` within
///    `250 ms`) or physical `Esc x2` immediately latches preemption and fires
///    `PriorityReleaseChannel::trigger_release()`.
#[derive(Debug)]
pub struct PreemptionGate {
    armed: AtomicBool,
    escape_armed: AtomicBool,
    grace_until_ms: AtomicU64,
    synthetic_until_ms: AtomicU64,
    needs_fresh_baseline: AtomicBool,
    motion_ring: Mutex<MotionRing>,
    double_escape: Mutex<DoubleEscapeDetector>,
    pending: Mutex<Option<PreemptionSignal>>,
}

impl Default for PreemptionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl PreemptionGate {
    pub fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            escape_armed: AtomicBool::new(false),
            grace_until_ms: AtomicU64::new(0),
            synthetic_until_ms: AtomicU64::new(0),
            needs_fresh_baseline: AtomicBool::new(true),
            motion_ring: Mutex::new(MotionRing::with_deadzone(16, 250, 64, 4)),
            double_escape: Mutex::new(DoubleEscapeDetector::default()),
            pending: Mutex::new(None),
        }
    }

    /// Returns `true` when physical mouse-takeover preemption is currently armed.
    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    /// Returns `true` when physical `Esc x2` preemption is currently armed.
    pub fn is_escape_armed(&self) -> bool {
        self.escape_armed.load(Ordering::Acquire) || self.armed.load(Ordering::Acquire)
    }

    /// Arms or disarms physical `Esc x2` preemption independently of mouse-takeover preemption
    /// (so `Esc x2` cancels immediately during planning without mouse twitches aborting turns).
    pub fn set_escape_armed(&self, armed: bool) {
        if armed {
            self.double_escape
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reset();
            self.escape_armed.store(true, Ordering::Release);
        } else {
            self.escape_armed.store(false, Ordering::Release);
            self.double_escape
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reset();
        }
    }

    /// Arms or disarms physical preemption monitoring using the default UI-submit grace window.
    pub fn set_armed(&self, armed: bool) {
        let grace = if armed {
            DEFAULT_PREEMPTION_GRACE_MS
        } else {
            0
        };
        self.set_armed_with_grace(armed, grace, gate_unix_now_ms());
    }

    /// Arms or disarms physical preemption monitoring with an explicit grace window and timestamp.
    pub fn set_armed_with_grace(&self, armed: bool, grace_ms: u64, now_ms: u64) {
        if armed {
            self.motion_ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            self.double_escape
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reset();
            *self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            self.needs_fresh_baseline.store(true, Ordering::Release);
            self.grace_until_ms
                .store(now_ms.saturating_add(grace_ms), Ordering::Release);
            self.escape_armed.store(true, Ordering::Release);
            self.armed.store(true, Ordering::Release);
        } else {
            self.armed.store(false, Ordering::Release);
            self.escape_armed.store(false, Ordering::Release);
            self.grace_until_ms.store(0, Ordering::Release);
            self.synthetic_until_ms.store(0, Ordering::Release);
            self.needs_fresh_baseline.store(true, Ordering::Release);
            self.motion_ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
            self.double_escape
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reset();
            // Clear any unconsumed mouse-takeover latch from the just-finished execution scope
            // so synthetic focus/compositor cursor warps from Step 1 NEVER falsely preempt Step 2
            // at latency_ms=0! Preserve explicit DoubleEscape / TripleClap emergency signals.
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(
                *pending,
                Some(PreemptionSignal::PhysicalMouseTakeover { .. })
            ) {
                *pending = None;
            }
        }
    }

    /// Clears any pending preemption signal and forces a fresh cursor baseline on next sample.
    pub fn reset_baseline(&self) {
        self.motion_ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.double_escape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reset();
        *self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.needs_fresh_baseline.store(true, Ordering::Release);
    }

    /// Anchors an immediate live cursor coordinate as the starting baseline for this turn.
    pub fn anchor_baseline(&self, point: Point, now_ms: u64) {
        self.motion_ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .anchor_baseline(point, now_ms);
        self.needs_fresh_baseline.store(false, Ordering::Release);
    }

    /// Records a synthetic Symbiosis pointer step (e.g. during smooth cursor glide), advancing
    /// the motion baseline and suppressing self-motion false positives for [`SYNTHETIC_POINTER_SUPPRESS_MS`].
    pub fn on_synthetic_pointer(&self, point: Point, now_ms: u64) {
        self.anchor_baseline(point, now_ms);
        self.suppress_synthetic_pointer_for(SYNTHETIC_POINTER_SUPPRESS_MS, now_ms);
    }

    /// Suppresses physical-pointer takeover polling for `duration_ms` from `now_ms` and requests
    /// a fresh baseline once the window elapses (used across compositor focus/launch/window-move
    /// warps where Hyprland itself repositions the cursor to a newly mapped or focused window).
    pub fn suppress_synthetic_pointer_for(&self, duration_ms: u64, now_ms: u64) {
        self.needs_fresh_baseline.store(true, Ordering::Release);
        let until = now_ms.saturating_add(duration_ms);
        let mut current = self.synthetic_until_ms.load(Ordering::Acquire);
        while until > current {
            match self.synthetic_until_ms.compare_exchange_weak(
                current,
                until,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// Returns `true` when synthetic pointer/compositor-warp suppression is currently active.
    pub fn is_synthetic_suppressed(&self, now_ms: u64) -> bool {
        now_ms < self.synthetic_until_ms.load(Ordering::Acquire)
    }

    /// Processes a physical (non-synthetic) pointer coordinate sample.
    ///
    /// Returns `Some(PreemptionSignal)` ONLY when armed, past the submit & synthetic-glide
    /// suppression windows, anchored to a fresh baseline, and cumulative non-jitter displacement
    /// exceeds threshold.
    pub fn on_physical_pointer(
        &self,
        point: Point,
        now_ms: u64,
        latency_us: u64,
    ) -> Option<PreemptionSignal> {
        if !self.armed.load(Ordering::Acquire) {
            return None;
        }
        if now_ms < self.grace_until_ms.load(Ordering::Acquire)
            || now_ms < self.synthetic_until_ms.load(Ordering::Acquire)
        {
            self.anchor_baseline(point, now_ms);
            return None;
        }
        if self.needs_fresh_baseline.swap(false, Ordering::AcqRel) {
            self.anchor_baseline(point, now_ms);
            return None;
        }
        let mut ring = self
            .motion_ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(displacement_px) = ring.record_physical(point, now_ms) {
            let sig = PreemptionSignal::PhysicalMouseTakeover {
                displacement_px,
                latency_us,
            };
            *self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sig.clone());
            return Some(sig);
        }
        None
    }

    /// Processes a physical Escape key press.
    ///
    /// Fires whenever either full preemption OR escape-only preemption is armed so `Esc x2`
    /// cancels immediately even while planning.
    pub fn on_physical_escape(&self, now: Instant) -> Option<PreemptionSignal> {
        if !self.is_escape_armed() {
            return None;
        }
        let mut det = self
            .double_escape
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sig) = det.record_escape_at(now) {
            *self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sig.clone());
            return Some(sig);
        }
        None
    }

    /// Pops and returns any latched [`PreemptionSignal`].
    pub fn poll(&self) -> Option<PreemptionSignal> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

fn gate_unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Physical `Esc x2` preemption detector.
#[derive(Debug)]
pub struct DoubleEscapeDetector {
    window: Duration,
    last_press: Option<Instant>,
}

impl Default for DoubleEscapeDetector {
    fn default() -> Self {
        Self::new(Duration::from_millis(DOUBLE_ESCAPE_WINDOW_MS))
    }
}

impl DoubleEscapeDetector {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            last_press: None,
        }
    }

    /// Records a physical Escape keydown at `now`. Returns `Some(PreemptionSignal::DoubleEscape)`
    /// if a previous physical Escape occurred within `window`.
    pub fn record_escape_at(&mut self, now: Instant) -> Option<PreemptionSignal> {
        if let Some(prev) = self.last_press
            && now.saturating_duration_since(prev) <= self.window
        {
            self.last_press = None;
            let latency_us =
                u64::try_from(now.saturating_duration_since(prev).as_micros()).unwrap_or(u64::MAX);
            return Some(PreemptionSignal::DoubleEscape { latency_us });
        }
        self.last_press = Some(now);
        None
    }

    pub fn reset(&mut self) {
        self.last_press = None;
    }
}

/// Normalized keyboard modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyModifier {
    Control,
    Shift,
    Alt,
    Meta,
}

/// Normalized logical key for cross-OS chord execution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LogicalKey {
    Char(char),
    Enter,
    Tab,
    Escape,
    Backspace,
    Delete,
    Space,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Function(u8),
}

/// Parsed keyboard chord (modifiers + primary key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChord {
    pub modifiers: Vec<KeyModifier>,
    pub key: LogicalKey,
}

/// Splits a chord specification into tokens while preserving literal `'+'` keys such as
/// `"+"`, `"Ctrl++"`, `"Ctrl+Shift++"`, or `"Ctrl + +"`.
fn tokenize_chord_spec(spec: &str) -> Vec<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed == "+" {
        return vec!["+".to_owned()];
    }

    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = trimmed.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '+' {
            let part = current.trim();
            if part.is_empty() {
                tokens.push("+".to_owned());
            } else {
                tokens.push(part.to_owned());
                current.clear();
                // Skip whitespace immediately after separator; if the next non-whitespace char is '+'
                // and nothing follows it, that '+' is a literal plus primary key!
                while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
                    chars.next();
                }
                if chars.peek() == Some(&'+') {
                    chars.next();
                    tokens.push("+".to_owned());
                }
            }
        } else {
            current.push(ch);
        }
    }

    let tail = current.trim();
    if !tail.is_empty() {
        tokens.push(tail.to_owned());
    }
    tokens
}

/// Parses chord strings such as `"Ctrl+Shift+P"`, `"Cmd+C"`, `"Ctrl++"`, `"Alt+F4"`, `"Return"`, or `"Escape"`.
pub fn parse_key_chord(spec: &str) -> Result<KeyChord, OsError> {
    let mut modifiers = Vec::new();
    let mut primary: Option<LogicalKey> = None;

    for raw_part in tokenize_chord_spec(spec) {
        let lower = raw_part.to_ascii_lowercase();
        match lower.as_str() {
            "ctrl" | "control" => push_unique(&mut modifiers, KeyModifier::Control),
            "shift" => push_unique(&mut modifiers, KeyModifier::Shift),
            "alt" | "option" | "opt" => push_unique(&mut modifiers, KeyModifier::Alt),
            "cmd" | "command" | "meta" | "super" | "win" => {
                push_unique(&mut modifiers, KeyModifier::Meta);
            }
            "plus" => primary = Some(LogicalKey::Char('+')),
            "minus" => primary = Some(LogicalKey::Char('-')),
            "enter" | "return" => primary = Some(LogicalKey::Enter),
            "tab" => primary = Some(LogicalKey::Tab),
            "esc" | "escape" => primary = Some(LogicalKey::Escape),
            "backspace" | "bs" => primary = Some(LogicalKey::Backspace),
            "del" | "delete" => primary = Some(LogicalKey::Delete),
            "space" => primary = Some(LogicalKey::Space),
            "up" | "arrowup" => primary = Some(LogicalKey::Up),
            "down" | "arrowdown" => primary = Some(LogicalKey::Down),
            "left" | "arrowleft" => primary = Some(LogicalKey::Left),
            "right" | "arrowright" => primary = Some(LogicalKey::Right),
            "home" => primary = Some(LogicalKey::Home),
            "end" => primary = Some(LogicalKey::End),
            "pageup" | "pgup" => primary = Some(LogicalKey::PageUp),
            "pagedown" | "pgdn" => primary = Some(LogicalKey::PageDown),
            other => {
                if let Some(rest) = other.strip_prefix('f')
                    && let Ok(num) = rest.parse::<u8>()
                    && (1..=24).contains(&num)
                {
                    primary = Some(LogicalKey::Function(num));
                } else {
                    let mut chars = raw_part.chars();
                    if let (Some(ch), None) = (chars.next(), chars.next()) {
                        primary = Some(LogicalKey::Char(ch));
                    } else {
                        return Err(OsError::Driver(format!(
                            "unrecognized key chord token '{raw_part}' in '{spec}'"
                        )));
                    }
                }
            }
        }
    }

    let key = primary.ok_or_else(|| {
        OsError::Driver(format!(
            "key chord '{spec}' has no primary non-modifier key"
        ))
    })?;
    Ok(KeyChord { modifiers, key })
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

/// Maps any printable US QWERTY ASCII character (plus control whitespace) to its Linux evdev
/// scancode and whether `Shift` is required on a standard US QWERTY keyboard.
///
/// Using fixed US QWERTY evdev scancodes avoids XKB keymap thrashing for ASCII text and ensures
/// chords like `Ctrl+C` send `Control_L` + evdev `46` (`c`) rather than uppercase `U0043`.
#[allow(clippy::too_many_lines)]
pub const fn us_qwerty_evdev_for_char(ch: char) -> Option<(u32, bool)> {
    Some(match ch {
        '\n' | '\r' => (28, false),
        '\t' => (15, false),
        '\x08' => (14, false),
        '\x1B' => (1, false),
        ' ' => (57, false),
        '1' => (2, false),
        '!' => (2, true),
        '2' => (3, false),
        '@' => (3, true),
        '3' => (4, false),
        '#' => (4, true),
        '4' => (5, false),
        '$' => (5, true),
        '5' => (6, false),
        '%' => (6, true),
        '6' => (7, false),
        '^' => (7, true),
        '7' => (8, false),
        '&' => (8, true),
        '8' => (9, false),
        '*' => (9, true),
        '9' => (10, false),
        '(' => (10, true),
        '0' => (11, false),
        ')' => (11, true),
        '-' => (12, false),
        '_' => (12, true),
        '=' => (13, false),
        '+' => (13, true),
        'q' => (16, false),
        'Q' => (16, true),
        'w' => (17, false),
        'W' => (17, true),
        'e' => (18, false),
        'E' => (18, true),
        'r' => (19, false),
        'R' => (19, true),
        't' => (20, false),
        'T' => (20, true),
        'y' => (21, false),
        'Y' => (21, true),
        'u' => (22, false),
        'U' => (22, true),
        'i' => (23, false),
        'I' => (23, true),
        'o' => (24, false),
        'O' => (24, true),
        'p' => (25, false),
        'P' => (25, true),
        '[' => (26, false),
        '{' => (26, true),
        ']' => (27, false),
        '}' => (27, true),
        'a' => (30, false),
        'A' => (30, true),
        's' => (31, false),
        'S' => (31, true),
        'd' => (32, false),
        'D' => (32, true),
        'f' => (33, false),
        'F' => (33, true),
        'g' => (34, false),
        'G' => (34, true),
        'h' => (35, false),
        'H' => (35, true),
        'j' => (36, false),
        'J' => (36, true),
        'k' => (37, false),
        'K' => (37, true),
        'l' => (38, false),
        'L' => (38, true),
        ';' => (39, false),
        ':' => (39, true),
        '\'' => (40, false),
        '"' => (40, true),
        '`' => (41, false),
        '~' => (41, true),
        '\\' => (43, false),
        '|' => (43, true),
        'z' => (44, false),
        'Z' => (44, true),
        'x' => (45, false),
        'X' => (45, true),
        'c' => (46, false),
        'C' => (46, true),
        'v' => (47, false),
        'V' => (47, true),
        'b' => (48, false),
        'B' => (48, true),
        'n' => (49, false),
        'N' => (49, true),
        'm' => (50, false),
        'M' => (50, true),
        ',' => (51, false),
        '<' => (51, true),
        '.' => (52, false),
        '>' => (52, true),
        '/' => (53, false),
        '?' => (53, true),
        _ => return None,
    })
}

/// Converts any Unicode scalar value to its canonical X11 / XKB keysym.
///
/// Printable Latin-1 (`0x0020..=0x007E`, `0x00A0..=0x00FF`) map directly to their codepoint;
/// control characters map to standard X11 keysyms (`Return`, `Tab`, `BackSpace`, `Escape`);
/// all other Unicode characters (`>= U+0100`, including CJK, Cyrillic, Greek, math, and emoji)
/// use the X11 Unicode keysym range `0x0100_0000 | codepoint`.
pub fn unicode_to_x11_keysym(ch: char) -> u32 {
    match ch {
        '\n' | '\r' => 0xFF0D, // XK_Return
        '\t' => 0xFF09,        // XK_Tab
        '\x08' => 0xFF08,      // XK_BackSpace
        '\x1B' => 0xFF1B,      // XK_Escape
        c => {
            let cp = u32::from(c);
            if (0x0020..=0x007E).contains(&cp) || (0x00A0..=0x00FF).contains(&cp) {
                cp
            } else {
                0x0100_0000 | cp
            }
        }
    }
}

/// Converts a [`LogicalKey`] to its canonical X11 / XKB keysym.
pub fn logical_key_to_x11_keysym(key: &LogicalKey) -> u32 {
    match key {
        LogicalKey::Char(c) => unicode_to_x11_keysym(*c),
        LogicalKey::Enter => 0xFF0D,
        LogicalKey::Tab => 0xFF09,
        LogicalKey::Escape => 0xFF1B,
        LogicalKey::Backspace => 0xFF08,
        LogicalKey::Delete => 0xFFFF,
        LogicalKey::Space => 0x0020,
        LogicalKey::Up => 0xFF52,
        LogicalKey::Down => 0xFF54,
        LogicalKey::Left => 0xFF51,
        LogicalKey::Right => 0xFF53,
        LogicalKey::Home => 0xFF50,
        LogicalKey::End => 0xFF57,
        LogicalKey::PageUp => 0xFF55,
        LogicalKey::PageDown => 0xFF56,
        LogicalKey::Function(n) => 0xFFBD + u32::from(*n),
    }
}

/// Formats a Unicode scalar value as an XKB keysym name (`UXXXX` for general Unicode,
/// or canonical XKB symbol name for control keys).
pub fn unicode_to_xkb_keysym_name(ch: char) -> String {
    match ch {
        '\n' | '\r' => "Return".to_owned(),
        '\t' => "Tab".to_owned(),
        '\x08' => "BackSpace".to_owned(),
        '\x1B' => "Escape".to_owned(),
        ' ' => "space".to_owned(),
        c => format!("U{:04X}", u32::from(c)),
    }
}

/// Dynamic spare-keycode XKB v1 keymap builder for arbitrary Unicode typing over
/// Wayland `zwp_virtual_keyboard_v1`.
///
/// Includes a complete US QWERTY alphanumeric + punctuation base layout so ASCII text and
/// keyboard shortcuts (`Ctrl+c`, `Ctrl+Shift+P`, `Ctrl++`, etc.) use fixed evdev keycodes
/// with zero keymap uploads, while keeping `XKB_SPARE_KEYCODE_SLOTS` rotating spare keycodes
/// (`245..=254`, Linux evdev `237..=246`) strictly for non-ASCII Unicode characters.
#[derive(Debug, Clone)]
pub struct DynamicXkbKeymapBuilder {
    slots: VecDeque<(u32, char)>,
    next_slot_idx: usize,
    generation: u64,
}

impl Default for DynamicXkbKeymapBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicXkbKeymapBuilder {
    pub fn new() -> Self {
        Self {
            slots: VecDeque::with_capacity(XKB_SPARE_KEYCODE_SLOTS),
            next_slot_idx: 0,
            generation: 0,
        }
    }

    /// Ensures `ch` is bound to a spare XKB keycode, returning `(xkb_keycode, evdev_scancode, keymap_dirty)`.
    ///
    /// When `keymap_dirty == true`, the caller should upload [`Self::render_xkb_v1_keymap`] to
    /// `zwp_virtual_keyboard_v1::keymap(...)` before pressing `evdev_scancode`.
    pub fn allocate_unicode_keycode(&mut self, ch: char) -> (u32, u32, bool) {
        if let Some(&(xkb_code, _)) = self.slots.iter().find(|&&(_, c)| c == ch) {
            return (xkb_code, xkb_code.saturating_sub(8), false);
        }

        let slot_offset = u32::try_from(self.next_slot_idx % XKB_SPARE_KEYCODE_SLOTS).unwrap_or(0);
        let xkb_code = XKB_SPARE_KEYCODE_BASE + slot_offset;
        self.next_slot_idx = self.next_slot_idx.wrapping_add(1);
        self.slots.retain(|&(code, _)| code != xkb_code);
        self.slots.push_back((xkb_code, ch));
        self.generation = self.generation.saturating_add(1);
        (xkb_code, xkb_code.saturating_sub(8), true)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Renders a complete, self-contained `XKB_KEYMAP_FORMAT_TEXT_V1` keymap string
    /// containing full US QWERTY alphanumerics, punctuation, modifiers, navigation/function keys,
    /// plus all currently bound spare Unicode slots.
    #[allow(clippy::too_many_lines)]
    pub fn render_xkb_v1_keymap(&self) -> String {
        use std::fmt::Write;
        let mut keycodes_extra = String::new();
        let mut symbols_extra = String::new();

        for (idx, &(xkb_code, ch)) in self.slots.iter().enumerate() {
            let sym = unicode_to_xkb_keysym_name(ch);
            let _ = writeln!(&mut keycodes_extra, "    <SP{idx:02}> = {xkb_code};");
            let _ = writeln!(&mut symbols_extra, "    key <SP{idx:02}> {{ [ {sym} ] }};");
        }

        format!(
            r#"xkb_keymap {{
  xkb_keycodes "(symbiosis)" {{
    minimum = 8;
    maximum = 255;
    <ESC>  = 9;
    <AE01> = 10; <AE02> = 11; <AE03> = 12; <AE04> = 13; <AE05> = 14;
    <AE06> = 15; <AE07> = 16; <AE08> = 17; <AE09> = 18; <AE10> = 19;
    <AE11> = 20; <AE12> = 21;
    <BKSP> = 22;
    <TAB>  = 23;
    <AD01> = 24; <AD02> = 25; <AD03> = 26; <AD04> = 27; <AD05> = 28;
    <AD06> = 29; <AD07> = 30; <AD08> = 31; <AD09> = 32; <AD10> = 33;
    <AD11> = 34; <AD12> = 35;
    <RTRN> = 36;
    <LCTL> = 37;
    <AC01> = 38; <AC02> = 39; <AC03> = 40; <AC04> = 41; <AC05> = 42;
    <AC06> = 43; <AC07> = 44; <AC08> = 45; <AC09> = 46; <AC10> = 47;
    <AC11> = 48; <TLDE> = 49;
    <LFSH> = 50;
    <BKSL> = 51;
    <AB01> = 52; <AB02> = 53; <AB03> = 54; <AB04> = 55; <AB05> = 56;
    <AB06> = 57; <AB07> = 58; <AB08> = 59; <AB09> = 60; <AB10> = 61;
    <RTSH> = 62;
    <LALT> = 64;
    <SPCE> = 65;
    <FK01> = 67; <FK02> = 68; <FK03> = 69; <FK04> = 70;
    <FK05> = 71; <FK06> = 72; <FK07> = 73; <FK08> = 74;
    <FK09> = 75; <FK10> = 76; <FK11> = 95; <FK12> = 96;
    <HOME> = 110;
    <UP>   = 111;
    <PGUP> = 112;
    <LEFT> = 113;
    <RGHT> = 114;
    <END>  = 115;
    <DOWN> = 116;
    <PGDN> = 117;
    <DELE> = 119;
    <LWIN> = 133;
{keycodes_extra}  }};

  xkb_types "(symbiosis)" {{
    virtual_modifiers NumLock, Alt, LevelThree, Super;
    type "ONE_LEVEL" {{
      modifiers = none;
      level_name[Level1] = "Any";
    }};
    type "TWO_LEVEL" {{
      modifiers = Shift;
      map[Shift] = Level2;
      level_name[Level1] = "Base";
      level_name[Level2] = "Shift";
    }};
    type "ALPHABETIC" {{
      modifiers = Shift+Lock;
      map[Shift] = Level2;
      map[Lock] = Level2;
      level_name[Level1] = "Base";
      level_name[Level2] = "Caps";
    }};
  }};

  xkb_compat "(symbiosis)" {{
    interpret Any+AnyOf(all) {{
      action = SetMods(modifiers=modMapMods, clearLocks);
    }};
  }};

  xkb_symbols "(symbiosis)" {{
    key <ESC>  {{ [ Escape ] }};
    key <AE01> {{ [ 1, exclam ] }};
    key <AE02> {{ [ 2, at ] }};
    key <AE03> {{ [ 3, numbersign ] }};
    key <AE04> {{ [ 4, dollar ] }};
    key <AE05> {{ [ 5, percent ] }};
    key <AE06> {{ [ 6, asciicircum ] }};
    key <AE07> {{ [ 7, ampersand ] }};
    key <AE08> {{ [ 8, asterisk ] }};
    key <AE09> {{ [ 9, parenleft ] }};
    key <AE10> {{ [ 0, parenright ] }};
    key <AE11> {{ [ minus, underscore ] }};
    key <AE12> {{ [ equal, plus ] }};
    key <BKSP> {{ [ BackSpace ] }};
    key <TAB>  {{ [ Tab ] }};
    key <AD01> {{ [ q, Q ] }};
    key <AD02> {{ [ w, W ] }};
    key <AD03> {{ [ e, E ] }};
    key <AD04> {{ [ r, R ] }};
    key <AD05> {{ [ t, T ] }};
    key <AD06> {{ [ y, Y ] }};
    key <AD07> {{ [ u, U ] }};
    key <AD08> {{ [ i, I ] }};
    key <AD09> {{ [ o, O ] }};
    key <AD10> {{ [ p, P ] }};
    key <AD11> {{ [ bracketleft, braceleft ] }};
    key <AD12> {{ [ bracketright, braceright ] }};
    key <RTRN> {{ [ Return ] }};
    key <LCTL> {{ [ Control_L ] }};
    key <AC01> {{ [ a, A ] }};
    key <AC02> {{ [ s, S ] }};
    key <AC03> {{ [ d, D ] }};
    key <AC04> {{ [ f, F ] }};
    key <AC05> {{ [ g, G ] }};
    key <AC06> {{ [ h, H ] }};
    key <AC07> {{ [ j, J ] }};
    key <AC08> {{ [ k, K ] }};
    key <AC09> {{ [ l, L ] }};
    key <AC10> {{ [ semicolon, colon ] }};
    key <AC11> {{ [ apostrophe, quotedbl ] }};
    key <TLDE> {{ [ grave, asciitilde ] }};
    key <LFSH> {{ [ Shift_L ] }};
    key <BKSL> {{ [ backslash, bar ] }};
    key <AB01> {{ [ z, Z ] }};
    key <AB02> {{ [ x, X ] }};
    key <AB03> {{ [ c, C ] }};
    key <AB04> {{ [ v, V ] }};
    key <AB05> {{ [ b, B ] }};
    key <AB06> {{ [ n, N ] }};
    key <AB07> {{ [ m, M ] }};
    key <AB08> {{ [ comma, less ] }};
    key <AB09> {{ [ period, greater ] }};
    key <AB10> {{ [ slash, question ] }};
    key <RTSH> {{ [ Shift_R ] }};
    key <LALT> {{ [ Alt_L ] }};
    key <SPCE> {{ [ space ] }};
    key <LWIN> {{ [ Super_L ] }};
    key <UP>   {{ [ Up ] }};
    key <DOWN> {{ [ Down ] }};
    key <LEFT> {{ [ Left ] }};
    key <RGHT> {{ [ Right ] }};
    key <DELE> {{ [ Delete ] }};
    key <HOME> {{ [ Home ] }};
    key <END>  {{ [ End ] }};
    key <PGUP> {{ [ Prior ] }};
    key <PGDN> {{ [ Next ] }};
    key <FK01> {{ [ F1 ] }};  key <FK02> {{ [ F2 ] }};  key <FK03> {{ [ F3 ] }};
    key <FK04> {{ [ F4 ] }};  key <FK05> {{ [ F5 ] }};  key <FK06> {{ [ F6 ] }};
    key <FK07> {{ [ F7 ] }};  key <FK08> {{ [ F8 ] }};  key <FK09> {{ [ F9 ] }};
    key <FK10> {{ [ F10 ] }}; key <FK11> {{ [ F11 ] }}; key <FK12> {{ [ F12 ] }};
    modifier_map Control {{ <LCTL> }};
    modifier_map Shift   {{ <LFSH>, <RTSH> }};
    modifier_map Mod1    {{ <LALT> }};
    modifier_map Mod4    {{ <LWIN> }};
{symbols_extra}  }};
}};
"#
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_key_chords_including_plus_across_platforms() {
        let chord = parse_key_chord("Ctrl+Shift+P").expect("parse ctrl+shift+p");
        assert_eq!(
            chord.modifiers,
            vec![KeyModifier::Control, KeyModifier::Shift]
        );
        assert_eq!(chord.key, LogicalKey::Char('P'));

        let zoom_in = parse_key_chord("Ctrl++").expect("parse ctrl++");
        assert_eq!(zoom_in.modifiers, vec![KeyModifier::Control]);
        assert_eq!(zoom_in.key, LogicalKey::Char('+'));

        let shift_plus = parse_key_chord("Ctrl+Shift++").expect("parse ctrl+shift++");
        assert_eq!(
            shift_plus.modifiers,
            vec![KeyModifier::Control, KeyModifier::Shift]
        );
        assert_eq!(shift_plus.key, LogicalKey::Char('+'));

        let bare_plus = parse_key_chord("+").expect("parse bare +");
        assert_eq!(bare_plus.modifiers, Vec::new());
        assert_eq!(bare_plus.key, LogicalKey::Char('+'));

        let f4 = parse_key_chord("Alt+F4").expect("parse alt+f4");
        assert_eq!(f4.modifiers, vec![KeyModifier::Alt]);
        assert_eq!(f4.key, LogicalKey::Function(4));

        assert!(parse_key_chord("Ctrl+Shift").is_err());
    }

    #[test]
    fn parses_unified_cross_os_scroll_payloads_and_signs() {
        assert_eq!(
            parse_scroll_payload(Some("down:3")),
            ScrollDelta {
                dx: 0.0,
                dy: 45.0,
                ticks_x: 0,
                ticks_y: 3,
            }
        );
        assert_eq!(
            parse_scroll_payload(Some("up:10")),
            ScrollDelta {
                dx: 0.0,
                dy: -150.0,
                ticks_x: 0,
                ticks_y: -10,
            }
        );
        assert_eq!(
            parse_scroll_payload(Some("right:2")),
            ScrollDelta {
                dx: 30.0,
                dy: 0.0,
                ticks_x: 2,
                ticks_y: 0,
            }
        );
        assert_eq!(
            parse_scroll_payload(Some("left:4")),
            ScrollDelta {
                dx: -60.0,
                dy: 0.0,
                ticks_x: -4,
                ticks_y: 0,
            }
        );
        assert_eq!(
            parse_scroll_payload(Some("-120.0")),
            ScrollDelta {
                dx: 0.0,
                dy: -120.0,
                ticks_x: 0,
                ticks_y: -8,
            }
        );
        let small_up = parse_scroll_payload(Some("-3"));
        assert!(small_up.dy < 0.0 && small_up.ticks_y < 0);
        let small_down = parse_scroll_payload(Some("3"));
        assert!(small_down.dy > 0.0 && small_down.ticks_y > 0);
    }

    #[test]
    fn dynamic_xkb_keymap_includes_us_qwerty_and_renders_unicode() {
        let mut builder = DynamicXkbKeymapBuilder::new();
        assert_eq!(us_qwerty_evdev_for_char('c'), Some((46, false)));
        assert_eq!(us_qwerty_evdev_for_char('C'), Some((46, true)));
        assert_eq!(us_qwerty_evdev_for_char('+'), Some((13, true)));
        assert_eq!(us_qwerty_evdev_for_char('🦀'), None);

        let (xkb1, evdev1, dirty1) = builder.allocate_unicode_keycode('é');
        assert!(dirty1);
        assert_eq!(xkb1, XKB_SPARE_KEYCODE_BASE);
        assert_eq!(evdev1, XKB_SPARE_KEYCODE_BASE - 8);

        // Reusing already-mapped character does not require keymap reload
        let (xkb1_again, _, dirty1_again) = builder.allocate_unicode_keycode('é');
        assert!(!dirty1_again);
        assert_eq!(xkb1_again, xkb1);

        let (xkb2, _, dirty2) = builder.allocate_unicode_keycode('🦀');
        assert!(dirty2);
        assert_eq!(xkb2, XKB_SPARE_KEYCODE_BASE + 1);

        let keymap = builder.render_xkb_v1_keymap();
        assert!(keymap.contains("xkb_keymap"));
        assert!(keymap.contains("key <AB03> { [ c, C ] };"));
        assert!(keymap.contains("U00E9"));
        assert!(keymap.contains("U1F980"));
        assert_eq!(unicode_to_x11_keysym('🦀'), 0x0101_F980);
        assert_eq!(unicode_to_x11_keysym('A'), u32::from('A'));
    }

    #[test]
    fn double_escape_triggers_within_window_only() {
        let mut det = DoubleEscapeDetector::new(Duration::from_millis(400));
        let t0 = Instant::now();
        assert!(det.record_escape_at(t0).is_none());
        let sig = det.record_escape_at(t0 + Duration::from_millis(120));
        assert!(matches!(sig, Some(PreemptionSignal::DoubleEscape { .. })));

        // Too slow -> resets and does not trigger
        let t1 = t0 + Duration::from_secs(2);
        assert!(det.record_escape_at(t1).is_none());
        assert!(
            det.record_escape_at(t1 + Duration::from_millis(500))
                .is_none()
        );
    }

    #[tokio::test]
    async fn priority_release_cancels_in_flight_sleep_without_missed_wakeup() {
        let ch = std::sync::Arc::new(PriorityReleaseChannel::new());
        // Stress concurrent trigger_release() vs cancellable_sleep() to verify zero missed wakeups.
        for _ in 0..32 {
            ch.arm_for_action();
            let ch2 = std::sync::Arc::clone(&ch);
            let handle = tokio::spawn(async move {
                tokio::task::yield_now().await;
                ch2.trigger_release();
            });
            let start = Instant::now();
            let res = ch.cancellable_sleep(Duration::from_secs(5)).await;
            assert!(res.is_err());
            assert!(start.elapsed() < Duration::from_millis(250));
            handle.await.expect("join");
        }
    }

    #[test]
    fn held_input_ledger_persists_atomically_and_releases_by_scancode_only() {
        let dir = std::env::temp_dir().join(format!(
            "symbiosis-os-ledger-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let path = dir.join("ledger.json");
        let ledger = HeldInputLedger::with_journal(&path);
        ledger.record_key_down(42, "Shift_L");
        ledger.record_button_down(1);
        assert_eq!(ledger.snapshot().len(), 2);

        // Removing with a different label still clears the key by scancode!
        ledger.record_key_up(42, "DifferentLabel");
        assert_eq!(
            ledger.snapshot(),
            vec![OwnedHeldInput::MouseButton { button: 1 }]
        );

        ledger.record_key_down(29, "Control_L");
        let raw = fs::read_to_string(&path).expect("journal written");
        assert!(raw.contains("held_by_symbiosis"));
        assert!(raw.contains("Control_L"));

        let drained = ledger.drain_all();
        assert_eq!(drained.len(), 2);
        assert_eq!(ledger.snapshot(), Vec::new());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn raii_modifier_release_guard_clears_ledger_on_early_error() {
        struct ModifierGuard<'a> {
            ledger: &'a HeldInputLedger,
            held: Vec<(u32, &'static str)>,
        }
        impl Drop for ModifierGuard<'_> {
            fn drop(&mut self) {
                for (sc, lbl) in self.held.drain(..).rev() {
                    self.ledger.record_key_up(sc, lbl);
                }
            }
        }

        let ledger = HeldInputLedger::in_memory();
        let res: Result<(), OsError> = {
            let mut guard = ModifierGuard {
                ledger: &ledger,
                held: Vec::new(),
            };
            ledger.record_key_down(29, "Control_L");
            guard.held.push((29, "Control_L"));
            ledger.record_key_down(42, "Shift_L");
            guard.held.push((42, "Shift_L"));
            assert_eq!(ledger.snapshot().len(), 2);
            Err(OsError::Driver("simulated chord key failure".to_owned()))
        };

        assert!(res.is_err());
        assert_eq!(
            ledger.snapshot(),
            Vec::new(),
            "RAII guard must release all held modifiers on error"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn preemption_gate_prevents_false_positives_while_preserving_real_takeover() {
        let gate = PreemptionGate::new();

        // 1. While idle (unarmed), huge mouse movements and Esc x2 MUST NOT latch preemption!
        assert!(!gate.is_armed());
        assert_eq!(
            gate.on_physical_pointer(Point { x: 10, y: 10 }, 1_000, 1_000),
            None
        );
        assert_eq!(
            gate.on_physical_pointer(Point { x: 800, y: 600 }, 1_020, 1_000),
            None
        );
        let now_inst = Instant::now();
        assert_eq!(gate.on_physical_escape(now_inst), None);
        assert_eq!(
            gate.on_physical_escape(now_inst + Duration::from_millis(80)),
            None
        );
        assert_eq!(gate.poll(), None);

        // 2. Arming with grace window absorbs UI-submit lift/move & anchors fresh baseline.
        gate.set_armed_with_grace(true, 250, 2_000);
        assert!(gate.is_armed());
        assert_eq!(
            gate.on_physical_pointer(Point { x: 500, y: 500 }, 2_050, 1_000),
            None
        );
        assert_eq!(
            gate.on_physical_pointer(Point { x: 600, y: 550 }, 2_200, 1_000),
            None,
            "motion during submit grace window must re-anchor rather than self-preempt"
        );

        // 3. Past grace window: sub-threshold sensor jitter (<= 4 px) NEVER triggers preemption.
        for step in 0..8 {
            let pt = Point {
                x: 600 + if step % 2 == 0 { 2 } else { 0 },
                y: 550 + i32::from(step % 2 == 0),
            };
            assert_eq!(
                gate.on_physical_pointer(pt, 2_300 + step * 10, 1_000),
                None,
                "micro sensor jitter must not trigger mouse takeover"
            );
        }

        // 4. Real intentional physical mouse takeover (>= 64 px within 250 ms) STILL preempts immediately!
        let sig = gate
            .on_physical_pointer(Point { x: 680, y: 570 }, 2_390, 1_000)
            .expect("real physical mouse takeover must trigger immediately");
        assert!(matches!(
            sig,
            PreemptionSignal::PhysicalMouseTakeover {
                displacement_px,
                ..
            } if displacement_px >= 64
        ));
        assert_eq!(gate.poll(), Some(sig));

        // 5. Real physical Esc x2 while armed ALSO triggers immediately!
        gate.reset_baseline();
        let t0 = Instant::now();
        assert_eq!(gate.on_physical_escape(t0), None);
        let esc = gate
            .on_physical_escape(t0 + Duration::from_millis(120))
            .expect("Esc x2 while armed must trigger");
        assert!(matches!(esc, PreemptionSignal::DoubleEscape { .. }));

        // 6. Disarming returns to idle so subsequent mouse movement is ignored again.
        gate.set_armed(false);
        assert_eq!(
            gate.on_physical_pointer(Point { x: 1200, y: 900 }, 3_000, 1_000),
            None
        );

        // 7. Escape-only mode (during slow planner I/O): mouse movements do NOT false-preempt,
        //    while physical Esc x2 STILL cancels immediately!
        gate.set_escape_armed(true);
        assert!(!gate.is_armed());
        assert!(gate.is_escape_armed());
        assert_eq!(
            gate.on_physical_pointer(Point { x: 100, y: 100 }, 4_000, 1_000),
            None
        );
        assert_eq!(
            gate.on_physical_pointer(Point { x: 1400, y: 900 }, 4_050, 1_000),
            None,
            "mouse motion during planning (escape-only armed) MUST NOT abort the turn"
        );
        let t_esc = Instant::now();
        assert_eq!(gate.on_physical_escape(t_esc), None);
        assert!(
            matches!(
                gate.on_physical_escape(t_esc + Duration::from_millis(90)),
                Some(PreemptionSignal::DoubleEscape { .. })
            ),
            "Esc x2 MUST still work during planning"
        );
        let _ = gate.poll();

        // 8. Synthetic smooth pointer glide (Symbiosis's own mouse movement) MUST NEVER
        //    trigger PhysicalMouseTakeover even across 600px while armed!
        gate.set_armed_with_grace(true, 0, 5_000);
        for step in 0..8_u32 {
            let step_i32 = i32::try_from(step).unwrap_or(0);
            let pt = Point {
                x: 200 + step_i32 * 80,
                y: 200 + step_i32 * 40,
            };
            let ts = 5_000 + u64::from(step) * 10;
            gate.on_synthetic_pointer(pt, ts);
            assert_eq!(
                gate.on_physical_pointer(pt, ts + 2, 1_000),
                None,
                "Symbiosis's own smooth pointer glide must not self-preempt"
            );
        }
        // After synthetic suppression settles (+220ms), a real human yank STILL triggers preemption!
        assert_eq!(
            gate.on_physical_pointer(Point { x: 800, y: 485 }, 5_320, 1_000),
            None
        );
        let yank = gate
            .on_physical_pointer(Point { x: 960, y: 500 }, 5_350, 1_000)
            .expect("real human grab after glide must still preempt");
        assert!(matches!(
            yank,
            PreemptionSignal::PhysicalMouseTakeover { .. }
        ));
    }

    #[test]
    fn preemption_gate_clears_stale_pointer_takeover_on_disarm_and_honors_synthetic_suppression() {
        let gate = PreemptionGate::new();

        // 1. Suppressing synthetic compositor cursor warps (e.g. Hyprland focus/cold-launch)
        //    prevents huge jumps during suppression from latching PhysicalMouseTakeover.
        gate.set_armed_with_grace(true, 0, 10_000);
        gate.suppress_synthetic_pointer_for(600, 10_000);
        assert!(gate.is_synthetic_suppressed(10_200));
        assert_eq!(
            gate.on_physical_pointer(Point { x: 100, y: 100 }, 10_050, 1_000),
            None
        );
        assert_eq!(
            gate.on_physical_pointer(Point { x: 2500, y: 900 }, 10_300, 1_000),
            None,
            "compositor cursor warp during suppression window must not latch preemption"
        );
        assert!(!gate.is_synthetic_suppressed(10_600));

        // 2. If a PhysicalMouseTakeover WAS latched at the end of Step 1 without being consumed,
        //    disarming Step 1 (`set_armed(false)`) MUST clear that stale pointer latch so Step 2
        //    never fails immediately at latency_ms=0!
        assert_eq!(
            gate.on_physical_pointer(Point { x: 2500, y: 900 }, 10_700, 1_000),
            None
        );
        let latched = gate.on_physical_pointer(Point { x: 2700, y: 900 }, 10_720, 1_000);
        assert!(matches!(
            latched,
            Some(PreemptionSignal::PhysicalMouseTakeover { .. })
        ));
        gate.set_armed(false);
        assert_eq!(
            gate.poll(),
            None,
            "disarming must clear stale unconsumed PhysicalMouseTakeover from previous step"
        );

        // 3. Explicit DoubleEscape emergency stop MUST STILL survive disarming!
        gate.set_escape_armed(true);
        let t0 = Instant::now();
        assert_eq!(gate.on_physical_escape(t0), None);
        assert!(matches!(
            gate.on_physical_escape(t0 + Duration::from_millis(80)),
            Some(PreemptionSignal::DoubleEscape { .. })
        ));
        gate.set_armed(false);
        assert!(
            matches!(gate.poll(), Some(PreemptionSignal::DoubleEscape { .. })),
            "DoubleEscape emergency signal must not be silently dropped on disarm"
        );
    }
}
