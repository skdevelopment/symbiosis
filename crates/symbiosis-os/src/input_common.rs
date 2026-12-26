//! Shared cross-OS input primitives:
//! - Magic event origin tag (`SYMBIOSIS_EVENT_TAG = 0x53594D42` / `"SYMB"`)
//! - Press-time [`HeldInputLedger`] with atomic supervisor-compatible journal persistence
//! - `<5 ms` [`PriorityReleaseChannel`] for instant emergency key/button release
//! - [`DoubleEscapeDetector`] (`Esc x2` physical preemption)
//! - [`parse_key_chord`] normalized keyboard chord parser
//! - [`DynamicXkbKeymapBuilder`] spare-keycode XKB keymap builder for arbitrary Unicode typing

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::{OsError, PreemptionSignal};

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
/// When a `journal_path` is configured, every press/release atomically persists via write-temp +
/// rename in the exact schema expected by `symbiosis-supervisor`.
#[derive(Debug)]
pub struct HeldInputLedger {
    journal_path: Option<PathBuf>,
    held: Mutex<BTreeSet<OwnedHeldInput>>,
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
        }
    }

    pub fn with_journal(path: impl AsRef<Path>) -> Self {
        Self {
            journal_path: Some(path.as_ref().to_path_buf()),
            held: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn record_key_down(&self, scancode: u32, label: impl Into<String>) {
        let mut guard = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(OwnedHeldInput::Key {
            scancode,
            label: label.into(),
        });
        self.persist_locked(&guard);
    }

    pub fn record_key_up(&self, scancode: u32, label: &str) {
        let mut guard = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&OwnedHeldInput::Key {
            scancode,
            label: label.to_owned(),
        });
        self.persist_locked(&guard);
    }

    pub fn record_button_down(&self, button: u8) {
        let mut guard = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(OwnedHeldInput::MouseButton { button });
        self.persist_locked(&guard);
    }

    pub fn record_button_up(&self, button: u8) {
        let mut guard = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&OwnedHeldInput::MouseButton { button });
        self.persist_locked(&guard);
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
        let mut guard = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let drained: Vec<OwnedHeldInput> = guard.iter().cloned().collect();
        guard.clear();
        self.persist_locked(&guard);
        drained
    }

    fn persist_locked(&self, set: &BTreeSet<OwnedHeldInput>) {
        let Some(path) = &self.journal_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let snapshot = HeldLedgerSnapshot {
            held_by_symbiosis: set.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&snapshot) {
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, bytes).is_ok() {
                let _ = fs::rename(&tmp, path);
            }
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
    pub async fn cancellable_sleep(&self, duration: Duration) -> Result<(), OsError> {
        if self.is_cancelled() {
            return Err(OsError::Driver(
                "input sequence preempted by priority release".to_owned(),
            ));
        }
        tokio::select! {
            biased;
            () = self.notify.notified() => {
                Err(OsError::Driver(
                    "input sequence preempted by priority release".to_owned(),
                ))
            }
            () = tokio::time::sleep(duration) => Ok(()),
        }
    }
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

/// Parses chord strings such as `"Ctrl+Shift+P"`, `"Cmd+C"`, `"Alt+F4"`, `"Return"`, or `"Escape"`.
pub fn parse_key_chord(spec: &str) -> Result<KeyChord, OsError> {
    let mut modifiers = Vec::new();
    let mut primary: Option<LogicalKey> = None;

    for raw_part in spec.split('+').map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw_part.to_ascii_lowercase();
        match lower.as_str() {
            "ctrl" | "control" => push_unique(&mut modifiers, KeyModifier::Control),
            "shift" => push_unique(&mut modifiers, KeyModifier::Shift),
            "alt" | "option" | "opt" => push_unique(&mut modifiers, KeyModifier::Alt),
            "cmd" | "command" | "meta" | "super" | "win" => {
                push_unique(&mut modifiers, KeyModifier::Meta);
            }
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
/// Keeps a rotating table of `XKB_SPARE_KEYCODE_SLOTS` spare keycodes (`245..=254`, i.e.,
/// Linux evdev scancodes `237..=246`) so typing arbitrary Unicode strings (emoji, accented
/// characters, CJK, mathematical symbols) binds each character to a spare keycode without
/// destroying the base US QWERTY layout or modifier map.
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
    /// containing standard modifiers/navigation keys plus all currently bound spare Unicode slots.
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
    <BKSP> = 22;
    <TAB>  = 23;
    <RTRN> = 36;
    <LCTL> = 37;
    <LFSH> = 50;
    <RTSH> = 62;
    <LALT> = 64;
    <SPCE> = 65;
    <LWIN> = 133;
    <UP>   = 111;
    <LEFT> = 113;
    <RGHT> = 114;
    <DOWN> = 116;
    <DELE> = 119;
    <HOME> = 110;
    <END>  = 115;
    <PGUP> = 112;
    <PGDN> = 117;
    <FK01> = 67;  <FK02> = 68;  <FK03> = 69;  <FK04> = 70;
    <FK05> = 71;  <FK06> = 72;  <FK07> = 73;  <FK08> = 74;
    <FK09> = 75;  <FK10> = 76;  <FK11> = 95;  <FK12> = 96;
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
  }};

  xkb_compat "(symbiosis)" {{
    interpret Any+AnyOf(all) {{
      action = SetMods(modifiers=modMapMods, clearLocks);
    }};
  }};

  xkb_symbols "(symbiosis)" {{
    key <ESC>  {{ [ Escape ] }};
    key <BKSP> {{ [ BackSpace ] }};
    key <TAB>  {{ [ Tab ] }};
    key <RTRN> {{ [ Return ] }};
    key <SPCE> {{ [ space ] }};
    key <LCTL> {{ [ Control_L ] }};
    key <LFSH> {{ [ Shift_L ] }};
    key <RTSH> {{ [ Shift_R ] }};
    key <LALT> {{ [ Alt_L ] }};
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
    fn parses_key_chords_across_platforms() {
        let chord = parse_key_chord("Ctrl+Shift+P").expect("parse ctrl+shift+p");
        assert_eq!(
            chord.modifiers,
            vec![KeyModifier::Control, KeyModifier::Shift]
        );
        assert_eq!(chord.key, LogicalKey::Char('P'));

        let f4 = parse_key_chord("Alt+F4").expect("parse alt+f4");
        assert_eq!(f4.modifiers, vec![KeyModifier::Alt]);
        assert_eq!(f4.key, LogicalKey::Function(4));

        assert!(parse_key_chord("Ctrl+Shift").is_err());
    }

    #[test]
    fn dynamic_xkb_keymap_allocates_and_renders_unicode() {
        let mut builder = DynamicXkbKeymapBuilder::new();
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
    async fn priority_release_cancels_in_flight_sleep_fast() {
        let ch = std::sync::Arc::new(PriorityReleaseChannel::new());
        ch.arm_for_action();
        let ch2 = std::sync::Arc::clone(&ch);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            ch2.trigger_release();
        });
        let start = Instant::now();
        let res = ch.cancellable_sleep(Duration::from_secs(5)).await;
        assert!(res.is_err());
        assert!(start.elapsed() < Duration::from_millis(250));
        handle.await.expect("join");
    }

    #[test]
    fn held_input_ledger_persists_atomically_and_drains() {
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

        let raw = fs::read_to_string(&path).expect("journal written");
        assert!(raw.contains("held_by_symbiosis"));
        assert!(raw.contains("Shift_L"));

        let drained = ledger.drain_all();
        assert_eq!(drained.len(), 2);
        assert_eq!(ledger.snapshot(), Vec::new());
        let _ = fs::remove_dir_all(&dir);
    }
}
