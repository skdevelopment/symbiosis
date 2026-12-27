//! Tier-0 `<1 ms` zero-LLM deterministic local command matcher.
//!
//! Handles instant voice/text desktop commands (stop/pause/resume/cancel, directional scrolling,
//! tab/window switching, zoom, copy/paste/undo/redo, back/forward, and open-app/URL) with zero
//! model round-trips while emitting standard [`Action`] values that ALWAYS pass through
//! `ScopeGuard`, `SafetyGate`, and `CommitGuard` before execution.

use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Action, ActionKind, Origin, TargetRef};

/// Control or desktop action matched at Tier-0 (`<1 ms`, `$0`, zero LLM calls).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "instant_kind", rename_all = "snake_case")]
pub enum InstantCommand {
    /// Immediate emergency stop / preemption.
    Stop,
    /// Pause autonomous activity into Observe mode.
    Pause,
    /// Resume autonomous activity into `ConfirmRisky` mode.
    Resume,
    /// Deterministic desktop [`Action`] ready for `ScopeGuard` + `SafetyGate` evaluation.
    Action(Box<Action>),
    /// Deterministic multi-step desktop [`Action`] sequence (e.g., focus/launch Brave -> `Ctrl+T`).
    Sequence(Vec<Action>),
}

/// Successful match produced by [`InstantMatcher`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstantMatch {
    pub command: InstantCommand,
    pub rule_name: String,
    pub normalized_utterance: String,
}

/// Sub-millisecond deterministic grammar matcher for common hands-free desktop commands.
#[derive(Debug, Default, Clone)]
pub struct InstantMatcher {
    next_id: u64,
}

impl InstantMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Matches a single atomic user utterance against the Tier-0 instant grammar.
    ///
    /// Compound multi-step utterances (e.g. `"scroll down and click send"`) intentionally return
    /// `None` so they flow to Semantic AX Recipes or the Streaming Planner.
    #[allow(clippy::too_many_lines)]
    pub fn match_utterance(
        &mut self,
        raw_utterance: &str,
        active_window_id: &str,
        active_app: &str,
    ) -> Option<InstantMatch> {
        let normalized = normalize_utterance(raw_utterance);
        if normalized.is_empty() {
            return None;
        }

        // Reject multi-clause compound instructions so they route to recipes / planner.
        if is_compound_utterance(&normalized) {
            return None;
        }

        // 1. Stop / Cancel / Abort / Halt
        if matches!(
            normalized.as_str(),
            "stop"
                | "halt"
                | "abort"
                | "cancel"
                | "freeze"
                | "never mind"
                | "nevermind"
                | "emergency stop"
                | "stop now"
                | "stop everything"
        ) {
            return Some(InstantMatch {
                command: InstantCommand::Stop,
                rule_name: "lifecycle.stop".to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 2. Pause
        if matches!(
            normalized.as_str(),
            "pause" | "hold on" | "wait" | "pause agent"
        ) {
            return Some(InstantMatch {
                command: InstantCommand::Pause,
                rule_name: "lifecycle.pause".to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 3. Resume
        if matches!(
            normalized.as_str(),
            "resume" | "continue" | "unpause" | "resume agent"
        ) {
            return Some(InstantMatch {
                command: InstantCommand::Resume,
                rule_name: "lifecycle.resume".to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 4. Directional scrolling
        if let Some((rule, payload)) = match_scroll(&normalized) {
            let action = self.build_action(
                ActionKind::Scroll,
                Some(active_target(active_window_id, active_app, None, None)),
                Some(payload),
                vec!["instant_tier0".to_owned(), "scroll".to_owned()],
            );
            return Some(InstantMatch {
                command: InstantCommand::Action(Box::new(action)),
                rule_name: rule.to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 5. Tab & window switching
        if let Some((rule, kind, chord_or_app)) = match_tab_or_window(&normalized) {
            let (target, payload) = match kind {
                ActionKind::FocusWindow => (
                    Some(TargetRef {
                        window_id: format!("win-{}", chord_or_app.to_ascii_lowercase()),
                        app_name: chord_or_app.clone(),
                        domain: None,
                        control_id: None,
                        label: Some(format!("Focus {chord_or_app}")),
                        bounds: None,
                        is_password_field: false,
                    }),
                    Some(chord_or_app),
                ),
                _ => (
                    Some(active_target(active_window_id, active_app, None, None)),
                    Some(chord_or_app),
                ),
            };
            let action = self.build_action(
                kind,
                target,
                payload,
                vec!["instant_tier0".to_owned(), "window_tab".to_owned()],
            );
            return Some(InstantMatch {
                command: InstantCommand::Action(Box::new(action)),
                rule_name: rule.to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 6. Zoom
        if let Some((rule, chord)) = match_zoom(&normalized) {
            let action = self.build_action(
                ActionKind::KeyChord,
                Some(active_target(active_window_id, active_app, None, None)),
                Some(chord),
                vec!["instant_tier0".to_owned(), "zoom".to_owned()],
            );
            return Some(InstantMatch {
                command: InstantCommand::Action(Box::new(action)),
                rule_name: rule.to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 7. Copy / Paste / Cut / Undo / Redo / Select All / Save
        if let Some((rule, chord)) = match_edit_clipboard(&normalized) {
            let action = self.build_action(
                ActionKind::KeyChord,
                Some(active_target(active_window_id, active_app, None, None)),
                Some(chord),
                vec!["instant_tier0".to_owned(), "edit".to_owned()],
            );
            return Some(InstantMatch {
                command: InstantCommand::Action(Box::new(action)),
                rule_name: rule.to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 8. Browser / App navigation (back, forward, refresh)
        if let Some((rule, chord)) = match_navigation(&normalized) {
            let action = self.build_action(
                ActionKind::KeyChord,
                Some(active_target(active_window_id, active_app, None, None)),
                Some(chord),
                vec!["instant_tier0".to_owned(), "navigation".to_owned()],
            );
            return Some(InstantMatch {
                command: InstantCommand::Action(Box::new(action)),
                rule_name: rule.to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 8b. Multi-step compound app actions (e.g., "open a new tab in Brave", "close tab in Chrome")
        if let Some((rule, actions)) = self.match_compound_app_sequence(&normalized) {
            return Some(InstantMatch {
                command: InstantCommand::Sequence(actions),
                rule_name: rule.to_owned(),
                normalized_utterance: normalized,
            });
        }

        // 9. Open app or URL (focuses existing window if open, otherwise safely launches app/URL)
        if let Some((rule, target, payload)) =
            match_open_app_or_url(&normalized, active_window_id, active_app)
        {
            let action = self.build_action(
                ActionKind::LaunchApp,
                Some(target),
                Some(payload),
                vec!["instant_tier0".to_owned(), "open".to_owned()],
            );
            return Some(InstantMatch {
                command: InstantCommand::Action(Box::new(action)),
                rule_name: rule.to_owned(),
                normalized_utterance: normalized,
            });
        }

        None
    }

    fn match_compound_app_sequence(
        &mut self,
        normalized: &str,
    ) -> Option<(&'static str, Vec<Action>)> {
        let primary_mod = if cfg!(target_os = "macos") {
            "Super"
        } else {
            "Ctrl"
        };

        let (rule, app_raw, chord, use_launch) = if let Some(app) = normalized
            .strip_prefix("open a new tab in ")
            .or_else(|| normalized.strip_prefix("open new tab in "))
            .or_else(|| normalized.strip_prefix("new tab in "))
        {
            ("tab.new_in_app", app, format!("{primary_mod}+T"), true)
        } else if let Some(app) = normalized
            .strip_prefix("close a tab in ")
            .or_else(|| normalized.strip_prefix("close this tab in "))
            .or_else(|| normalized.strip_prefix("close tab in "))
        {
            ("tab.close_in_app", app, format!("{primary_mod}+W"), false)
        } else if let Some(app) = normalized
            .strip_prefix("reopen tab in ")
            .or_else(|| normalized.strip_prefix("reopen closed tab in "))
        {
            (
                "tab.reopen_in_app",
                app,
                format!("{primary_mod}+Shift+T"),
                false,
            )
        } else if let Some(app) = normalized
            .strip_prefix("open a new window in ")
            .or_else(|| normalized.strip_prefix("open new window in "))
            .or_else(|| normalized.strip_prefix("new window in "))
        {
            ("window.new_in_app", app, format!("{primary_mod}+N"), true)
        } else {
            let app = normalized
                .strip_prefix("refresh in ")
                .or_else(|| normalized.strip_prefix("reload in "))?;
            ("nav.refresh_in_app", app, format!("{primary_mod}+R"), false)
        };

        let clean_app = app_raw.trim();
        if !is_plausible_app_target(clean_app) {
            return None;
        }
        let app_display = title_case_app(clean_app);
        let win_id = format!("win-{}", clean_app.replace(' ', "-"));
        let step1 = self.build_action(
            if use_launch {
                ActionKind::LaunchApp
            } else {
                ActionKind::FocusWindow
            },
            Some(TargetRef {
                window_id: win_id.clone(),
                app_name: app_display.clone(),
                domain: None,
                control_id: None,
                label: Some(format!("Focus {app_display}")),
                bounds: None,
                is_password_field: false,
            }),
            Some(app_display.clone()),
            vec!["instant_tier0".to_owned(), "compound_app".to_owned()],
        );
        let step2 = self.build_action(
            ActionKind::KeyChord,
            Some(TargetRef {
                window_id: win_id,
                app_name: app_display,
                domain: None,
                control_id: None,
                label: Some(format!("KeyChord {chord}")),
                bounds: None,
                is_password_field: false,
            }),
            Some(chord),
            vec!["instant_tier0".to_owned(), "compound_app".to_owned()],
        );
        Some((rule, vec![step1, step2]))
    }

    fn build_action(
        &mut self,
        kind: ActionKind,
        target: Option<TargetRef>,
        payload: Option<String>,
        semantic_tags: Vec<String>,
    ) -> Action {
        self.next_id = self.next_id.saturating_add(1);
        Action {
            id: format!("instant-{}", self.next_id),
            kind,
            target,
            payload,
            origin: Origin::User,
            semantic_tags,
        }
    }
}

fn active_target(
    active_window_id: &str,
    active_app: &str,
    domain: Option<String>,
    label: Option<String>,
) -> TargetRef {
    TargetRef {
        window_id: active_window_id.to_owned(),
        app_name: active_app.to_owned(),
        domain,
        control_id: None,
        label,
        bounds: None,
        is_password_field: false,
    }
}

fn normalize_utterance(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['.', '!', '?', ',', ';']);
    let lower = trimmed.to_ascii_lowercase();
    let collapsed = lower.split_whitespace().collect::<Vec<_>>().join(" ");

    let mut s = collapsed.as_str();
    for prefix in [
        "hey symbiosis, ",
        "hey symbiosis ",
        "symbiosis, ",
        "symbiosis ",
        "please ",
        "can you ",
        "could you ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
        }
    }
    s.trim_end_matches(" please").trim().to_owned()
}

fn is_compound_utterance(normalized: &str) -> bool {
    normalized.contains(" and ")
        || normalized.contains(" then ")
        || normalized.contains(';')
        || normalized.contains('\n')
}

fn match_scroll(normalized: &str) -> Option<(&'static str, String)> {
    match normalized {
        "page down" | "scroll page down" => {
            return Some(("scroll.page_down", "down:10".to_owned()));
        }
        "page up" | "scroll page up" => return Some(("scroll.page_up", "up:10".to_owned())),
        "scroll to top" | "scroll top" | "top of page" => {
            return Some(("scroll.top", "up:100".to_owned()));
        }
        "scroll to bottom" | "scroll bottom" | "bottom of page" => {
            return Some(("scroll.bottom", "down:100".to_owned()));
        }
        _ => {}
    }

    let rest = normalized.strip_prefix("scroll ")?;
    let mut parts = rest.split_whitespace();
    let dir = parts.next()?;
    if !matches!(dir, "down" | "up" | "left" | "right") {
        return None;
    }

    let amount = match parts.next() {
        None => 3_u32,
        Some("a" | "little" | "slightly") => 1_u32,
        Some("more" | "far" | "fast") => 8_u32,
        Some(num_str) => {
            let parsed = num_str.parse::<u32>().ok()?;
            // Allow optional unit word like "lines" or "clicks".
            if let Some(unit) = parts.next()
                && !matches!(
                    unit,
                    "line" | "lines" | "tick" | "ticks" | "notch" | "notches"
                )
            {
                return None;
            }
            if parts.next().is_some() {
                return None;
            }
            parsed.clamp(1, 50)
        }
    };

    let rule = match dir {
        "down" => "scroll.down",
        "up" => "scroll.up",
        "left" => "scroll.left",
        "right" => "scroll.right",
        _ => return None,
    };
    Some((rule, format!("{dir}:{amount}")))
}

fn match_tab_or_window(normalized: &str) -> Option<(&'static str, ActionKind, String)> {
    let primary_mod = if cfg!(target_os = "macos") {
        "Super"
    } else {
        "Ctrl"
    };

    match normalized {
        "next tab" | "switch tab" | "switch to next tab" => {
            return Some(("tab.next", ActionKind::KeyChord, "Ctrl+Tab".to_owned()));
        }
        "previous tab" | "prev tab" | "last tab" | "switch to previous tab" => {
            return Some((
                "tab.previous",
                ActionKind::KeyChord,
                "Ctrl+Shift+Tab".to_owned(),
            ));
        }
        "new tab" | "open new tab" | "open a new tab" => {
            return Some(("tab.new", ActionKind::KeyChord, format!("{primary_mod}+T")));
        }
        "close tab" | "close this tab" | "close a tab" | "close current tab" => {
            return Some((
                "tab.close",
                ActionKind::KeyChord,
                format!("{primary_mod}+W"),
            ));
        }
        "reopen tab" | "reopen closed tab" => {
            return Some((
                "tab.reopen",
                ActionKind::KeyChord,
                format!("{primary_mod}+Shift+T"),
            ));
        }
        "switch window" | "next window" | "other window" => {
            let chord = if cfg!(target_os = "macos") {
                "Super+Tab"
            } else {
                "Alt+Tab"
            };
            return Some(("window.next", ActionKind::KeyChord, chord.to_owned()));
        }
        "previous window" | "prev window" => {
            let chord = if cfg!(target_os = "macos") {
                "Super+Shift+Tab"
            } else {
                "Alt+Shift+Tab"
            };
            return Some(("window.previous", ActionKind::KeyChord, chord.to_owned()));
        }
        _ => {}
    }

    if let Some(tab_num) = normalized
        .strip_prefix("tab ")
        .or_else(|| normalized.strip_prefix("switch to tab "))
        .and_then(|s| s.parse::<u8>().ok())
        && (1..=9).contains(&tab_num)
    {
        return Some((
            "tab.index",
            ActionKind::KeyChord,
            format!("{primary_mod}+{tab_num}"),
        ));
    }

    if let Some(app) = normalized
        .strip_prefix("focus ")
        .or_else(|| normalized.strip_prefix("switch to "))
        && is_single_target_name(app)
    {
        return Some(("window.focus", ActionKind::FocusWindow, title_case_app(app)));
    }

    None
}

fn match_zoom(normalized: &str) -> Option<(&'static str, String)> {
    let primary_mod = if cfg!(target_os = "macos") {
        "Super"
    } else {
        "Ctrl"
    };
    match normalized {
        "zoom in" | "bigger" => Some(("zoom.in", format!("{primary_mod}+="))),
        "zoom out" | "smaller" => Some(("zoom.out", format!("{primary_mod}+-"))),
        "reset zoom" | "zoom reset" | "normal zoom" | "actual size" => {
            Some(("zoom.reset", format!("{primary_mod}+0")))
        }
        _ => None,
    }
}

fn match_edit_clipboard(normalized: &str) -> Option<(&'static str, String)> {
    let primary_mod = if cfg!(target_os = "macos") {
        "Super"
    } else {
        "Ctrl"
    };
    match normalized {
        "copy" | "copy that" | "copy selection" => Some(("edit.copy", format!("{primary_mod}+C"))),
        "paste" | "paste that" | "paste here" => Some(("edit.paste", format!("{primary_mod}+V"))),
        "cut" | "cut that" | "cut selection" => Some(("edit.cut", format!("{primary_mod}+X"))),
        "undo" | "undo that" => Some(("edit.undo", format!("{primary_mod}+Z"))),
        "redo" | "redo that" => Some(("edit.redo", format!("{primary_mod}+Shift+Z"))),
        "select all" => Some(("edit.select_all", format!("{primary_mod}+A"))),
        "save" | "save file" => Some(("edit.save", format!("{primary_mod}+S"))),
        _ => None,
    }
}

fn match_navigation(normalized: &str) -> Option<(&'static str, String)> {
    let (back, fwd, reload) = if cfg!(target_os = "macos") {
        ("Super+[", "Super+]", "Super+R")
    } else {
        ("Alt+Left", "Alt+Right", "Ctrl+R")
    };
    match normalized {
        "back" | "go back" | "navigate back" => Some(("nav.back", back.to_owned())),
        "forward" | "go forward" | "navigate forward" => Some(("nav.forward", fwd.to_owned())),
        "refresh" | "reload" | "reload page" => Some(("nav.refresh", reload.to_owned())),
        _ => None,
    }
}

fn match_open_app_or_url(
    normalized: &str,
    active_window_id: &str,
    active_app: &str,
) -> Option<(&'static str, TargetRef, String)> {
    let raw_target = normalized
        .strip_prefix("open ")
        .or_else(|| normalized.strip_prefix("launch "))
        .or_else(|| normalized.strip_prefix("go to "))
        .or_else(|| normalized.strip_prefix("navigate to "))?
        .trim();

    if raw_target.is_empty() || raw_target.split_whitespace().count() > 3 {
        return None;
    }

    // Check if target is a URL or bare domain (e.g., "https://docs.rs", "github.com/org/repo").
    if let Some((full_url, host)) = parse_url_or_domain(raw_target) {
        let target = active_target(
            active_window_id,
            active_app,
            Some(host),
            Some(format!("Open {full_url}")),
        );
        return Some(("open.url", target, full_url));
    }

    // Avoid hijacking conversational / UI-object phrases like "open a new email",
    // "open a new tab in brave", "open the settings dialog in mail", or "open my inbox" -> planner.
    if !is_plausible_app_target(raw_target) {
        return None;
    }

    let app_display = title_case_app(raw_target);
    let target = TargetRef {
        window_id: format!("win-{}", raw_target.replace(' ', "-")),
        app_name: app_display.clone(),
        domain: None,
        control_id: None,
        label: Some(format!("Open {app_display}")),
        bounds: None,
        is_password_field: false,
    };
    Some(("open.app", target, app_display))
}

/// Returns `true` only when `raw_target` looks like a concrete desktop application name
/// rather than a conversational phrase or UI object (`"a new email"`, `"the link"`,
/// `"a new tab in brave"`, `"my inbox"`, `"settings in mail"`, etc.).
fn is_plausible_app_target(raw_target: &str) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return false;
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.is_empty() || words.len() > 3 {
        return false;
    }

    // Leading articles, determiners, pronouns, or adjectives indicate a UI object, not an app.
    if matches!(
        words[0],
        "a" | "an"
            | "the"
            | "my"
            | "this"
            | "that"
            | "some"
            | "new"
            | "another"
            | "next"
            | "previous"
            | "last"
            | "first"
            | "all"
            | "up"
    ) {
        return false;
    }

    // Prepositions inside the phrase mean compound intent ("<object> in <app>").
    if words.iter().any(|w| {
        matches!(
            *w,
            "in" | "on" | "for" | "to" | "from" | "with" | "of" | "at" | "into" | "about"
        )
    }) {
        return false;
    }

    // Reject common UI object nouns so Tier-0 never tries to launch a fake app named "Email" or "Tab".
    if matches!(
        trimmed,
        "email"
            | "new email"
            | "mail message"
            | "message"
            | "draft"
            | "reply"
            | "compose"
            | "inbox"
            | "tab"
            | "tabs"
            | "window"
            | "file"
            | "folder"
            | "link"
            | "page"
            | "document"
            | "chat"
            | "conversation"
            | "menu"
            | "dialog"
            | "popup"
            | "button"
            | "thread"
    ) {
        return false;
    }

    true
}

fn parse_url_or_domain(raw: &str) -> Option<(String, String)> {
    if raw.contains(' ') {
        return None;
    }
    let has_scheme = raw.starts_with("https://") || raw.starts_with("http://");
    let without_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let host = without_scheme.split('/').next().unwrap_or("");
    let (name, tld) = host.rsplit_once('.')?;
    let valid_host = !name.is_empty()
        && tld.len() >= 2
        && tld.len() <= 12
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if !valid_host {
        return None;
    }
    let url = if has_scheme {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    Some((url, host.to_owned()))
}

fn is_single_target_name(s: &str) -> bool {
    let words: Vec<&str> = s.split_whitespace().collect();
    !words.is_empty() && words.len() <= 3 && !matches!(words[0], "the" | "a" | "an" | "tab")
}

fn title_case_app(raw: &str) -> String {
    match raw {
        "vscode" | "vs code" => "VSCode".to_owned(),
        "1password" => "1Password".to_owned(),
        "keychain" | "keychain access" => "Keychain Access".to_owned(),
        other => other
            .split_whitespace()
            .map(|word| {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => {
                        let mut out = first.to_uppercase().to_string();
                        out.push_str(chars.as_str());
                        out
                    }
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use symbiosis_policy::SafetyGate;
    use symbiosis_protocol::RiskTier;

    use super::*;

    #[test]
    fn matches_instant_commands_sub_millisecond() {
        let mut matcher = InstantMatcher::new();
        let start = Instant::now();

        let m_stop = matcher
            .match_utterance("Symbiosis, stop!", "win-1", "Firefox")
            .expect("stop");
        assert_eq!(m_stop.command, InstantCommand::Stop);

        let m_pause = matcher
            .match_utterance("Pause please", "win-1", "Firefox")
            .expect("pause");
        assert_eq!(m_pause.command, InstantCommand::Pause);

        let m_resume = matcher
            .match_utterance("Resume", "win-1", "Firefox")
            .expect("resume");
        assert_eq!(m_resume.command, InstantCommand::Resume);

        let m_scroll = matcher
            .match_utterance("scroll down 5 lines", "win-1", "Firefox")
            .expect("scroll");
        assert!(matches!(
            m_scroll.command,
            InstantCommand::Action(ref act)
                if act.kind == ActionKind::Scroll && act.payload.as_deref() == Some("down:5")
        ));

        let m_tab = matcher
            .match_utterance("next tab", "win-1", "Firefox")
            .expect("next tab");
        assert!(matches!(
            m_tab.command,
            InstantCommand::Action(ref act) if act.kind == ActionKind::KeyChord
        ));

        let m_zoom = matcher
            .match_utterance("zoom in", "win-1", "Firefox")
            .expect("zoom in");
        assert_eq!(m_zoom.rule_name, "zoom.in");

        let m_copy = matcher
            .match_utterance("copy that", "win-1", "Firefox")
            .expect("copy");
        assert_eq!(m_copy.rule_name, "edit.copy");

        let m_back = matcher
            .match_utterance("go back", "win-1", "Firefox")
            .expect("back");
        assert_eq!(m_back.rule_name, "nav.back");

        let m_url = matcher
            .match_utterance("open docs.rs/tokio", "win-1", "Firefox")
            .expect("open url");
        assert_eq!(m_url.rule_name, "open.url");
        if let InstantCommand::Action(act) = m_url.command {
            assert_eq!(
                act.target.as_ref().and_then(|t| t.domain.as_deref()),
                Some("docs.rs")
            );
        } else {
            panic!("expected Action");
        }

        // 9 commands must execute well under a couple milliseconds even in debug builds.
        assert!(start.elapsed().as_millis() < 20);
    }

    #[test]
    fn compound_utterances_bypass_instant_matcher_and_vault_apps_hit_safety_gate() {
        let mut matcher = InstantMatcher::new();
        assert!(
            matcher
                .match_utterance("scroll down and click send", "win-1", "Mail")
                .is_none()
        );

        let vault = matcher
            .match_utterance("open 1Password", "win-1", "Desktop")
            .expect("open 1password matches open.app");
        let InstantCommand::Action(action) = vault.command else {
            panic!("expected action");
        };
        let gate = SafetyGate::new();
        assert_eq!(gate.classify(&action).risk_tier, RiskTier::HardForbidden);
    }

    #[test]
    fn never_hijacks_ui_objects_and_supports_compound_new_tab_in_browser() {
        let mut matcher = InstantMatcher::new();

        // Conversational / UI-object phrases MUST fall through to AI Planner (NEVER fake open.app!).
        for non_app in [
            "Open a new email",
            "open an email",
            "open the settings in mail",
            "open my inbox",
            "open this link",
            "open new message",
            "open draft",
        ] {
            assert!(
                matcher
                    .match_utterance(non_app, "win-1", "Thunderbird")
                    .is_none(),
                "Tier-0 must NOT hijack '{non_app}' as a fake app"
            );
        }

        // "open a new tab" -> single KeyChord
        let new_tab = matcher
            .match_utterance("Open a new tab", "win-1", "Brave")
            .expect("open a new tab");
        assert_eq!(new_tab.rule_name, "tab.new");
        assert!(matches!(
            new_tab.command,
            InstantCommand::Action(ref act) if act.kind == ActionKind::KeyChord
        ));

        // "open a new tab in Brave" -> deterministic 2-step sequence [LaunchApp("Brave"), KeyChord(Ctrl+T)]
        let brave_tab = matcher
            .match_utterance("Open a new tab in Brave.", "win-1", "Desktop")
            .expect("open a new tab in Brave");
        assert_eq!(brave_tab.rule_name, "tab.new_in_app");
        let InstantCommand::Sequence(steps) = brave_tab.command else {
            panic!("expected InstantCommand::Sequence");
        };
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].kind, ActionKind::LaunchApp);
        assert_eq!(steps[0].payload.as_deref(), Some("Brave"));
        assert_eq!(steps[1].kind, ActionKind::KeyChord);
        assert!(
            steps[1]
                .payload
                .as_deref()
                .is_some_and(|p| p.ends_with("+T"))
        );
    }
}
