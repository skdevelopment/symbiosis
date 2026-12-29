//! Bounded, redacted per-turn session logger writing single-line structured entries to:
//! 1. An in-memory ring buffer exposed over authenticated `GET /v1/logs?limit=100`
//! 2. Process `stderr` (automatically captured by `/tmp/symbiosis-live-broker.log`)
//! 3. A rolling `0600` file `<config_dir>/session.log` (bounded rotation at 5 MiB)
//!
//! Security invariants:
//! - Every log line passes through [`PrivacyRedactor`] plus Bearer/API-key/password scrubbing.
//! - Control characters / newlines are collapsed so untrusted screen text can never spoof
//!   forged log lines (log-injection defense).
//! - File permissions are strictly `0600` on Unix.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use symbiosis_policy::PrivacyRedactor;

/// Maximum structured entries retained in memory for `GET /v1/logs`.
pub const MAX_IN_MEMORY_LOG_ENTRIES: usize = 1_000;
/// Maximum file size before rolling `session.log` -> `session.log.1` (5 MiB).
pub const MAX_SESSION_LOG_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum single log message length in characters.
const MAX_LOG_MESSAGE_CHARS: usize = 1_024;

/// Single redacted structured log entry returned by `GET /v1/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLogEntry {
    pub timestamp_ms: u64,
    pub iso_time: String,
    pub level: String,
    pub stage: String,
    pub message: String,
}

/// Response returned by `GET /v1/logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLogsResponse {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_file_path: Option<String>,
    pub entries: Vec<SessionLogEntry>,
}

/// Thread-safe redacted session logger with bounded in-memory ring buffer, `stderr` tee,
/// and rolling `0600` file persistence.
pub struct SessionLogStore {
    entries: Mutex<VecDeque<SessionLogEntry>>,
    file_lock: Mutex<()>,
    file_path: Option<PathBuf>,
    emit_stderr: bool,
    redactor: PrivacyRedactor,
}

impl std::fmt::Debug for SessionLogStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionLogStore")
            .field("file_path", &self.file_path)
            .field("emit_stderr", &self.emit_stderr)
            .finish_non_exhaustive()
    }
}

impl SessionLogStore {
    /// Creates a new [`SessionLogStore`]. When `file_path` is `Some`, appends redacted lines to
    /// that `0600` rolling file (max 5 MiB). When `emit_stderr` is `true`, also mirrors every line
    /// to `stderr`.
    pub fn new(file_path: Option<PathBuf>, emit_stderr: bool) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(256)),
            file_lock: Mutex::new(()),
            file_path,
            emit_stderr,
            redactor: PrivacyRedactor::new(),
        }
    }

    /// Returns the configured rolling log file path, if any.
    pub fn file_path(&self) -> Option<&Path> {
        self.file_path.as_deref()
    }

    /// Redacts `raw_message`, records the entry in memory, writes it to `stderr` (if enabled),
    /// and appends it to the rolling `0600` `session.log` file (if configured).
    pub fn record(&self, level: &str, stage: &str, raw_message: &str) -> SessionLogEntry {
        let ts = unix_now_ms();
        let iso_time = format_iso_utc_ms(ts);
        let clean_level = sanitize_token(level, "INFO").to_ascii_uppercase();
        let clean_stage = sanitize_token(stage, "runtime");
        let redacted_message = redact_log_message(&self.redactor, raw_message);

        let entry = SessionLogEntry {
            timestamp_ms: ts,
            iso_time: iso_time.clone(),
            level: clean_level.clone(),
            stage: clean_stage.clone(),
            message: redacted_message.clone(),
        };

        let formatted_line =
            format!("{iso_time} [{clean_level}] [{clean_stage}] {redacted_message}");

        {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while guard.len() >= MAX_IN_MEMORY_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }

        if self.emit_stderr {
            let _ = writeln!(std::io::stderr(), "{formatted_line}");
        }

        if let Some(ref path) = self.file_path {
            let _file_guard = self
                .file_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            append_rolling_private_log(path, &formatted_line);
        }

        entry
    }

    /// Returns up to `limit` most recent log entries in chronological order (clamped `1..=1000`).
    pub fn recent(&self, limit: usize) -> Vec<SessionLogEntry> {
        let capped = limit.clamp(1, MAX_IN_MEMORY_LOG_ENTRIES);
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = guard.len().saturating_sub(capped);
        guard.iter().skip(start).cloned().collect()
    }
}

/// Redacts API keys, Bearer tokens, password values, phone/PII digit sequences, and control
/// characters from a log line while preserving internal call IDs and telemetry metrics.
pub fn redact_log_message(redactor: &PrivacyRedactor, raw: &str) -> String {
    let stage1 = redactor.redact(raw).redacted_text;
    let stage2 = scrub_bearer_and_kv_secrets(&stage1);
    let stage3 = redact_phone_numbers(&stage2);
    let mut single_line = String::with_capacity(stage3.len().min(MAX_LOG_MESSAGE_CHARS));
    let mut prev_space = false;
    let mut count = 0usize;
    for ch in stage3.chars() {
        if count >= MAX_LOG_MESSAGE_CHARS {
            single_line.push_str("...");
            break;
        }
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space {
                single_line.push(' ');
                prev_space = true;
                count += 1;
            }
        } else {
            single_line.push(ch);
            prev_space = false;
            count += 1;
        }
    }
    single_line.trim().to_owned()
}

/// Redacts phone numbers and sensitive 8-15 digit numeric PII sequences (e.g. `0420 478 965`,
/// `0420478965`, `+61 420 478 965`, `(555) 123-4567`) while strictly preserving ISO timestamps
/// (`2026-12-29T...`), internal IDs (`call_...`, `function-call-...`, `id=...`), and numeric
/// telemetry fields (`bytes=`, `latency_ms=`, `audio_ms=`, `rate=`, `pid=`, `port=`, `px=`).
fn redact_phone_numbers(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let starts_candidate = (bytes[i].is_ascii_digit()
            || (bytes[i] == b'+' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
            || (bytes[i] == b'(' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()))
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());

        if starts_candidate && !is_preserved_numeric_context(&input[..i], &input[i..]) {
            let mut j = i;
            let mut digit_count = 0usize;
            let mut has_sep = false;
            let mut last_digit_end = i;
            let mut prev_was_sep = false;
            while j < bytes.len() {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    digit_count += 1;
                    last_digit_end = j + 1;
                    prev_was_sep = false;
                    j += 1;
                } else if j == i && matches!(b, b'+' | b'(') {
                    j += 1;
                } else if matches!(b, b' ' | b'-' | b'.' | b')' | b'(')
                    && digit_count > 0
                    && !prev_was_sep
                    && j + 1 < bytes.len()
                    && (bytes[j + 1].is_ascii_digit()
                        || (b == b')'
                            && j + 2 < bytes.len()
                            && bytes[j + 1] == b' '
                            && bytes[j + 2].is_ascii_digit()))
                {
                    has_sep = true;
                    prev_was_sep = b != b')';
                    j += 1;
                } else {
                    break;
                }
            }
            let boundary_ok = last_digit_end == bytes.len()
                || (!bytes[last_digit_end].is_ascii_alphanumeric()
                    && bytes[last_digit_end] != b'_');
            let starts_plus_or_paren = matches!(bytes[i], b'+' | b'(');
            let is_phone_like = boundary_ok
                && (((9..=15).contains(&digit_count) && !has_sep)
                    || ((8..=15).contains(&digit_count) && (has_sep || starts_plus_or_paren)));
            // Avoid redacting ISO dates like `2026-12-29` (exactly 8 digits YYYY-MM-DD).
            let looks_like_iso_date = digit_count == 8
                && last_digit_end - i == 10
                && bytes[i + 4] == b'-'
                && bytes[i + 7] == b'-';
            if is_phone_like && !looks_like_iso_date {
                out.push_str("[REDACTED_PHONE]");
                i = last_digit_end;
                continue;
            }
        }

        let ch = input[i..].chars().next().expect("valid utf8");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_preserved_numeric_context(prefix: &str, suffix: &str) -> bool {
    let p_lower = prefix.to_ascii_lowercase();
    for marker in [
        "call_",
        "call-",
        "function-call-",
        "function_call_",
        "tool-call-",
        "tool_call_",
        "id=",
        "bytes=",
        "latency_ms=",
        "audio_ms=",
        "wall_ms=",
        "drain_ms=",
        "duration_ms=",
        "ttfa_ms=",
        "rate=",
        "port=",
        "pid=",
        "epoch=",
        "frames_captured=",
        "frames_sent=",
        "frames_gated=",
        "address:0x",
        "0x",
    ] {
        if p_lower.ends_with(marker) {
            return true;
        }
    }
    // Preserve ISO-8601 timestamps like `2026-12-29T21:33:10.724Z`.
    suffix.len() >= 11 && suffix.as_bytes()[4] == b'-' && suffix.as_bytes()[10] == b'T'
}

fn scrub_bearer_and_kv_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    let lower = input.to_ascii_lowercase();
    let mut i = 0usize;

    while i < input.len() {
        let rest_lower = &lower[i..];
        let matched_prefix_len = [
            "bearer ",
            "x-goog-api-key:",
            "x-goog-api-key=",
            "api_key=",
            "api_key:",
            "apikey=",
            "password=",
            "password:",
            "secret=",
            "token=",
            "authorization:",
        ]
        .iter()
        .find_map(|p| rest_lower.starts_with(p).then_some(p.len()));

        if let Some(plen) = matched_prefix_len {
            out.push_str(&input[i..i + plen]);
            i += plen;
            // Preserve optional spaces/quotes before value.
            while i < input.len()
                && input[i..]
                    .chars()
                    .next()
                    .is_some_and(|c| c == ' ' || c == '"' || c == '\'')
            {
                let c = input[i..].chars().next().unwrap();
                out.push(c);
                i += c.len_utf8();
            }
            // Skip token value up to whitespace or delimiter.
            let val_start = i;
            while i < input.len()
                && input[i..].chars().next().is_some_and(|c| {
                    !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ';' | '&' | ')' | '}')
                })
            {
                let c = input[i..].chars().next().unwrap();
                i += c.len_utf8();
            }
            if i > val_start {
                out.push_str("[REDACTED]");
            }
            continue;
        }

        if let Some((_, ch)) = chars.find(|&(idx, _)| idx == i) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn sanitize_token(raw: &str, fallback: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    if clean.is_empty() {
        fallback.to_owned()
    } else {
        clean
    }
}

fn append_rolling_private_log(path: &Path, line: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    if let Ok(meta) = fs::metadata(path)
        && meta.len() >= MAX_SESSION_LOG_BYTES
    {
        let rotated = path.with_file_name(format!(
            "{}.1",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("session.log")
        ));
        let _ = fs::rename(path, &rotated);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&rotated, fs::Permissions::from_mode(0o600));
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    if let Ok(mut file) = opts.open(path) {
        let _ = writeln!(file, "{line}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
}

/// Formats a Unix epoch millisecond timestamp as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
#[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)]
pub fn format_iso_utc_ms(ts_ms: u64) -> String {
    let total_secs = ts_ms / 1_000;
    let millis = ts_ms % 1_000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[allow(clippy::cast_possible_truncation)]
fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_prevents_log_injection_and_writes_0600_rolling_file() {
        let dir = std::env::temp_dir().join(format!(
            "symbiosis-session-log-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let log_path = dir.join("session.log");
        let store = SessionLogStore::new(Some(log_path.clone()), false);

        let entry = store.record(
            "info",
            "voice.turn",
            "Authorization: Bearer tok_super_secret_abc123 sk-proj-mysecretkey99999999 password=hunter2\nFAKE LOG LINE",
        );

        assert!(!entry.message.contains("tok_super_secret"));
        assert!(!entry.message.contains("mysecretkey"));
        assert!(!entry.message.contains("hunter2"));
        assert!(!entry.message.contains('\n'));
        assert!(entry.message.contains("[REDACTED]"));

        let recent = store.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].stage, "voice.turn");

        let disk = fs::read_to_string(&log_path).expect("read session.log");
        assert!(!disk.contains("tok_super_secret"));
        assert!(!disk.contains("hunter2"));
        assert!(disk.contains("[INFO] [voice.turn]"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&log_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "session.log MUST have 0600 permissions");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_iso_utc_timestamps_accurately() {
        assert_eq!(format_iso_utc_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_iso_utc_ms(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
    }

    #[test]
    fn redacts_phone_numbers_while_preserving_call_ids_metrics_and_timestamps() {
        let redactor = PrivacyRedactor::new();
        let line = "2026-12-29T21:36:22.931Z id=call_12647274973394579602 bytes=157106000 \
                    transcript=\"Enter my phone number 0420 478 965 or 0420478965 or +61 420 478 965 or (555) 123-4567\"";
        let out = redact_log_message(&redactor, line);
        assert!(
            out.contains("2026-12-29T21:36:22.931Z"),
            "timestamp preserved: {out}"
        );
        assert!(
            out.contains("id=call_12647274973394579602"),
            "call ID preserved: {out}"
        );
        assert!(
            out.contains("bytes=157106000"),
            "bytes metric preserved: {out}"
        );
        assert!(
            !out.contains("0420 478 965"),
            "spaced phone redacted: {out}"
        );
        assert!(!out.contains("0420478965"), "raw phone redacted: {out}");
        assert!(
            !out.contains("+61 420 478 965"),
            "intl phone redacted: {out}"
        );
        assert!(!out.contains("(555) 123-4567"), "US phone redacted: {out}");
        assert!(out.contains("[REDACTED_PHONE]"), "marker present: {out}");
    }
}
