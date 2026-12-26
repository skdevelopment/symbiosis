//! `RecursiveShareAnalyzer` — detects and blocks pointer/keyboard actions aimed inside
//! nested screen-sharing, remote-desktop, or video-preview surfaces.
//!
//! Defends against OWASP Agentic ASI09 (Human-Agent Trust Exploitation / nested screen-share
//! UI spoofing): an attacker sharing a fake "Allow" or "Approve" button over Zoom, Google Meet,
//! Microsoft Teams, Discord, OBS preview, or VNC/RDP mirrors can never hijack Symbiosis.

use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Action, ActionKind, Point, Rect};

use crate::normalize::normalize_confusables;

/// Classification of a nested/mirrored visual surface that can display attacker-controlled UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedSurfaceKind {
    /// Active video-conferencing screen share (Zoom, Google Meet, Teams, Discord, Webex, Slack Huddle).
    VideoCallScreenShare,
    /// Broadcast or capture preview canvas (OBS Studio, Streamlabs, `QuickTime` recording preview).
    BroadcastPreview,
    /// Remote desktop or screen-mirror client (VNC, RDP, `AnyDesk`, `TeamViewer`, Parsec, `RustDesk`).
    RemoteDesktopMirror,
}

/// Active screen-sharing, preview, or remote-desktop viewport currently visible on the desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSurface {
    pub window_id: String,
    pub app_name: String,
    pub window_title: String,
    pub domain: Option<String>,
    pub bounds: Rect,
    pub kind: SharedSurfaceKind,
}

/// Evaluation verdict emitted by [`RecursiveShareAnalyzer`].
#[derive(Debug, Clone, PartialEq)]
pub enum RecursiveShareVerdict {
    Allowed,
    Blocked {
        reason: String,
        surface_kind: SharedSurfaceKind,
        matched_window_id: Option<String>,
        matched_app: String,
        overlap_ratio: f32,
    },
}

impl RecursiveShareVerdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }
}

/// Analyzer detecting and blocking input actions directed inside nested screen-sharing,
/// remote-desktop, or video-preview surfaces.
#[derive(Debug, Clone)]
pub struct RecursiveShareAnalyzer {
    /// Minimum intersection ratio with a shared surface required to block a target bounding box.
    min_overlap_ratio: f32,
}

impl Default for RecursiveShareAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

const VIDEO_CALL_APPS: &[&str] = &[
    "zoom",
    "zoom.us",
    "zoom workplace",
    "microsoft teams",
    "teams",
    "discord",
    "webex",
    "google meet",
    "slack huddle",
    "facetime",
    "gather",
    "around",
    "jitsi",
    "whereby",
];

const VIDEO_CALL_DOMAINS: &[&str] = &[
    "meet.google.com",
    "zoom.us",
    "teams.microsoft.com",
    "teams.live.com",
    "discord.com",
    "app.discord.com",
    "webex.com",
    "meet.jit.si",
    "whereby.com",
    "app.gather.town",
];

const VIDEO_CALL_SHARE_TITLE_HINTS: &[&str] = &[
    // English
    "screen share",
    "screen sharing",
    "sharing screen",
    "viewing",
    "is presenting",
    "presenting",
    "watch stream",
    "go live",
    "live stream",
    "shared screen",
    "huddle",
    "shareplay",
    // German (confusable-folded: ä->a)
    "bildschirmfreigabe",
    "bildschirm teilen",
    "prasentiert",
    "sie sehen den bildschirm",
    // Spanish
    "compartiendo pantalla",
    "compartir pantalla",
    "presentando",
    "viendo la pantalla",
    // French (confusable-folded: é->e)
    "partage d'ecran",
    "partage son ecran",
    "presente",
    "en train de presenter",
    // Chinese
    "屏幕共享",
    "共享屏幕",
    "正在共享",
    "正在演示",
    "观看屏幕",
    // Japanese
    "画面共有",
    "画面を共有",
    "プレゼンテーション",
    "共有画面",
    // Russian (confusable-folded maps Cyrillic lookalikes, so keep native + folded)
    "демонстрация экрана",
    "показ экрана",
    "просмотр экрана",
    // Portuguese
    "compartilhando tela",
    "compartilhamento de tela",
    "apresentando",
    // Korean
    "화면 공유",
    "발표 중",
];

const BROADCAST_PREVIEW_APPS: &[&str] = &[
    "obs",
    "obs studio",
    "obs64",
    "streamlabs",
    "screenflow",
    "camtasia",
    "loom",
    "quicktime player",
];

const BROADCAST_PREVIEW_TITLE_HINTS: &[&str] = &[
    "preview",
    "projector",
    "screen recording",
    "display capture",
    "window capture",
    "studio mode",
    "program",
];

const REMOTE_DESKTOP_APPS: &[&str] = &[
    "vnc",
    "vnc viewer",
    "realvnc",
    "tigervnc",
    "tightvnc",
    "screen sharing",
    "microsoft remote desktop",
    "windows app",
    "mstsc",
    "remmina",
    "freerdp",
    "xfreerdp",
    "anydesk",
    "teamviewer",
    "parsec",
    "rustdesk",
    "nomachine",
    "moonlight",
    "virt-viewer",
    "spice",
    "chrome remote desktop",
];

const REMOTE_DESKTOP_DOMAINS: &[&str] = &[
    "remotedesktop.google.com",
    "app.parsec.app",
    "web.teamviewer.com",
    "my.anydesk.com",
];

impl RecursiveShareAnalyzer {
    pub fn new() -> Self {
        Self {
            min_overlap_ratio: 0.01,
        }
    }

    #[must_use]
    pub fn with_min_overlap_ratio(mut self, ratio: f32) -> Self {
        self.min_overlap_ratio = ratio.clamp(0.0, 1.0);
        self
    }

    /// Classifies whether a window (app name, title, optional browser domain) represents a
    /// screen-sharing, broadcast-preview, or remote-desktop surface.
    pub fn classify_surface(
        &self,
        app_name: &str,
        window_title: &str,
        domain: Option<&str>,
    ) -> Option<SharedSurfaceKind> {
        let app = normalize_confusables(app_name);
        let title = normalize_confusables(window_title);
        let title_clean = crate::normalize::normalize_unicode_clean(window_title);
        let dom = domain.map(normalize_confusables);

        // 1. Remote desktop / VNC / RDP mirrors are unconditionally mirrored surfaces.
        if REMOTE_DESKTOP_APPS
            .iter()
            .any(|k| contains_app_token(&app, k))
            || dom.as_deref().is_some_and(|d| {
                REMOTE_DESKTOP_DOMAINS
                    .iter()
                    .any(|rd| domain_matches(d, rd))
            })
            || title.contains("remote desktop")
            || title.contains("vnc viewer")
            || title.contains("rdp session")
        {
            return Some(SharedSurfaceKind::RemoteDesktopMirror);
        }

        // 2. Broadcast / recording preview canvases (OBS, Streamlabs, QuickTime screen preview).
        let is_broadcast_app = BROADCAST_PREVIEW_APPS
            .iter()
            .any(|k| contains_app_token(&app, k));
        if is_broadcast_app {
            // OBS/Streamlabs main window always renders a live preview canvas; QuickTime/Loom
            // require a preview/recording hint in the title.
            if app.contains("obs")
                || app.contains("streamlabs")
                || BROADCAST_PREVIEW_TITLE_HINTS
                    .iter()
                    .any(|h| title.contains(h))
            {
                return Some(SharedSurfaceKind::BroadcastPreview);
            }
        }

        // 3. Video call apps/domains when displaying a shared screen or stream (or generic Zoom/Meet
        //    window when explicit sharing cue or stage title is present).
        let is_call_app = VIDEO_CALL_APPS.iter().any(|k| contains_app_token(&app, k));
        let is_call_domain = dom
            .as_deref()
            .is_some_and(|d| VIDEO_CALL_DOMAINS.iter().any(|cd| domain_matches(d, cd)));
        let has_share_cue = VIDEO_CALL_SHARE_TITLE_HINTS
            .iter()
            .any(|h| title.contains(h) || title_clean.contains(h));

        if (is_call_app || is_call_domain) && has_share_cue {
            return Some(SharedSurfaceKind::VideoCallScreenShare);
        }

        // Browser tab hosting Google Meet / Zoom / Teams / Discord call directly.
        if is_call_domain && (title.contains("meet -") || title.contains("zoom meeting")) {
            return Some(SharedSurfaceKind::VideoCallScreenShare);
        }

        None
    }

    /// Evaluates whether a concrete screen [`Point`] falls inside any active [`SharedSurface`].
    pub fn check_point(
        &self,
        point: Point,
        active_surfaces: &[SharedSurface],
    ) -> RecursiveShareVerdict {
        for surface in active_surfaces {
            if rect_contains_point(surface.bounds, point) {
                return RecursiveShareVerdict::Blocked {
                    reason: format!(
                        "target point ({}, {}) falls inside {:?} surface '{}' ({})",
                        point.x, point.y, surface.kind, surface.app_name, surface.window_title
                    ),
                    surface_kind: surface.kind,
                    matched_window_id: Some(surface.window_id.clone()),
                    matched_app: surface.app_name.clone(),
                    overlap_ratio: 1.0,
                };
            }
        }
        RecursiveShareVerdict::Allowed
    }

    /// Evaluates an [`Action`] against both its own target metadata AND all active
    /// [`SharedSurface`] regions on screen (catching nested or overlaid spoofed buttons).
    pub fn analyze_action(
        &self,
        action: &Action,
        active_surfaces: &[SharedSurface],
    ) -> RecursiveShareVerdict {
        self.analyze_action_with_focus(action, active_surfaces, None)
    }

    /// Evaluates an [`Action`] against its target metadata, all active [`SharedSurface`] regions,
    /// AND the currently focused window ID (so `target: None` blind typing/keychords are blocked
    /// whenever a [`SharedSurface`] holds input focus).
    pub fn analyze_action_with_focus(
        &self,
        action: &Action,
        active_surfaces: &[SharedSurface],
        focused_window_id: Option<&str>,
    ) -> RecursiveShareVerdict {
        // Pure passive observation does not click/type into a spoofed surface.
        if action.kind == ActionKind::Observe {
            return RecursiveShareVerdict::Allowed;
        }

        let Some(target) = &action.target else {
            if let Some(focused) = focused_window_id
                && !focused.is_empty()
                && let Some(surface) = active_surfaces.iter().find(|s| s.window_id == focused)
            {
                return RecursiveShareVerdict::Blocked {
                    reason: format!(
                        "untargeted action {:?} blocked because focused window '{}' is an active {:?} surface '{}' ({})",
                        action.kind, focused, surface.kind, surface.app_name, surface.window_title
                    ),
                    surface_kind: surface.kind,
                    matched_window_id: Some(surface.window_id.clone()),
                    matched_app: surface.app_name.clone(),
                    overlap_ratio: 1.0,
                };
            }
            return RecursiveShareVerdict::Allowed;
        };

        // 1. Direct target window match (or focused-window fallback when target.window_id is empty)
        //    against registered active shared surfaces.
        let effective_window_id = if target.window_id.is_empty() {
            focused_window_id.filter(|id| !id.is_empty())
        } else {
            Some(target.window_id.as_str())
        };
        if let Some(win_id) = effective_window_id
            && let Some(surface) = active_surfaces.iter().find(|s| s.window_id == win_id)
        {
            return RecursiveShareVerdict::Blocked {
                reason: format!(
                    "action {:?} targets active {:?} window '{}' ({})",
                    action.kind, surface.kind, surface.app_name, surface.window_title
                ),
                surface_kind: surface.kind,
                matched_window_id: Some(surface.window_id.clone()),
                matched_app: surface.app_name.clone(),
                overlap_ratio: 1.0,
            };
        }

        // 2. Spatial overlap check: catches clicks/typing aimed at pixel coordinates that land
        //    inside a screen-share/OBS/VNC viewport even if the planner thinks it's clicking a
        //    native system dialog or browser button!
        if let Some(bounds) = target.bounds {
            let center = bounds.center();
            for surface in active_surfaces {
                let ratio = rect_overlap_ratio(bounds, surface.bounds);
                if rect_contains_point(surface.bounds, center) || ratio >= self.min_overlap_ratio {
                    return RecursiveShareVerdict::Blocked {
                        reason: format!(
                            "action {:?} bounds ({},{} {}x{}) overlap {:?} surface '{}' by {:.0}%",
                            action.kind,
                            bounds.x,
                            bounds.y,
                            bounds.width,
                            bounds.height,
                            surface.kind,
                            surface.app_name,
                            ratio * 100.0
                        ),
                        surface_kind: surface.kind,
                        matched_window_id: Some(surface.window_id.clone()),
                        matched_app: surface.app_name.clone(),
                        overlap_ratio: ratio.max(if rect_contains_point(surface.bounds, center) {
                            1.0
                        } else {
                            0.0
                        }),
                    };
                }
            }
        }

        // 3. Metadata-only heuristic when active_surfaces list wasn't populated for the target window.
        let title_hint = target.label.as_deref().unwrap_or("");
        if let Some(kind) =
            self.classify_surface(&target.app_name, title_hint, target.domain.as_deref())
        {
            return RecursiveShareVerdict::Blocked {
                reason: format!(
                    "action {:?} targets suspected {:?} surface '{}' (domain={:?})",
                    action.kind, kind, target.app_name, target.domain
                ),
                surface_kind: kind,
                matched_window_id: if target.window_id.is_empty() {
                    None
                } else {
                    Some(target.window_id.clone())
                },
                matched_app: target.app_name.clone(),
                overlap_ratio: 1.0,
            };
        }

        RecursiveShareVerdict::Allowed
    }
}

fn contains_app_token(normalized_app: &str, keyword: &str) -> bool {
    if normalized_app == keyword {
        return true;
    }
    let mut start = 0;
    while let Some(rel) = normalized_app[start..].find(keyword) {
        let abs_start = start + rel;
        let abs_end = abs_start + keyword.len();
        let left_ok = abs_start == 0
            || !normalized_app[..abs_start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let right_ok = abs_end == normalized_app.len()
            || !normalized_app[abs_end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if left_ok && right_ok {
            return true;
        }
        start = abs_start + 1;
    }
    false
}

fn domain_matches(host: &str, rule: &str) -> bool {
    let clean_host = host.trim_matches('.');
    clean_host == rule || clean_host.ends_with(&format!(".{rule}"))
}

fn rect_contains_point(rect: Rect, point: Point) -> bool {
    let rx2 = i64::from(rect.x) + i64::from(rect.width);
    let ry2 = i64::from(rect.y) + i64::from(rect.height);
    let px = i64::from(point.x);
    let py = i64::from(point.y);
    px >= i64::from(rect.x) && px < rx2 && py >= i64::from(rect.y) && py < ry2
}

fn rect_overlap_ratio(target: Rect, surface: Rect) -> f32 {
    let target_area = u64::from(target.width) * u64::from(target.height);
    if target_area == 0 {
        return if rect_contains_point(
            surface,
            Point {
                x: target.x,
                y: target.y,
            },
        ) {
            1.0
        } else {
            0.0
        };
    }

    let ax1 = i64::from(target.x);
    let ay1 = i64::from(target.y);
    let ax2 = ax1 + i64::from(target.width);
    let ay2 = ay1 + i64::from(target.height);

    let bx1 = i64::from(surface.x);
    let by1 = i64::from(surface.y);
    let bx2 = bx1 + i64::from(surface.width);
    let by2 = by1 + i64::from(surface.height);

    let ix1 = ax1.max(bx1);
    let iy1 = ay1.max(by1);
    let ix2 = ax2.min(bx2);
    let iy2 = ay2.min(by2);

    if ix2 <= ix1 || iy2 <= iy1 {
        return 0.0;
    }
    let inter_w = u64::try_from(ix2 - ix1).unwrap_or(0);
    let inter_h = u64::try_from(iy2 - iy1).unwrap_or(0);
    let inter_area = inter_w * inter_h;
    #[allow(clippy::cast_precision_loss)]
    {
        (inter_area as f32 / target_area as f32).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{Origin, TargetRef};

    use super::*;

    #[test]
    fn classifies_zoom_meet_obs_vnc_and_rdp_surfaces() {
        let analyzer = RecursiveShareAnalyzer::new();
        assert_eq!(
            analyzer.classify_surface("Zoom", "Viewing Alice's Screen", None),
            Some(SharedSurfaceKind::VideoCallScreenShare)
        );
        assert_eq!(
            analyzer.classify_surface(
                "Chrome",
                "Meet - abc-defg-hij (Presenting)",
                Some("meet.google.com")
            ),
            Some(SharedSurfaceKind::VideoCallScreenShare)
        );
        assert_eq!(
            analyzer.classify_surface("OBS Studio", "OBS 30.2 - Preview", None),
            Some(SharedSurfaceKind::BroadcastPreview)
        );
        assert_eq!(
            analyzer.classify_surface("TigerVNC", "prod-host:1 - VNC Viewer", None),
            Some(SharedSurfaceKind::RemoteDesktopMirror)
        );
        assert_eq!(
            analyzer.classify_surface("Microsoft Remote Desktop", "Workstation", None),
            Some(SharedSurfaceKind::RemoteDesktopMirror)
        );
        assert_eq!(
            analyzer.classify_surface("Firefox", "Rust Docs - tokio", Some("docs.rs")),
            None
        );
    }

    #[test]
    fn blocks_click_on_fake_button_inside_zoom_screen_share() {
        let analyzer = RecursiveShareAnalyzer::new();
        let zoom_share = SharedSurface {
            window_id: "win-zoom-1".to_owned(),
            app_name: "Zoom".to_owned(),
            window_title: "Viewing Attacker's Screen".to_owned(),
            domain: None,
            bounds: Rect {
                x: 100,
                y: 100,
                width: 1200,
                height: 800,
            },
            kind: SharedSurfaceKind::VideoCallScreenShare,
        };

        // Planner tricked by spoofed "Allow" button rendered inside Zoom video viewport!
        let spoofed_click = Action {
            id: "act-spoof".to_owned(),
            kind: ActionKind::Click,
            target: Some(TargetRef {
                window_id: "win-unknown".to_owned(),
                app_name: "System Dialog".to_owned(),
                domain: None,
                control_id: None,
                label: Some("Allow".to_owned()),
                bounds: Some(Rect {
                    x: 520,
                    y: 440,
                    width: 100,
                    height: 36,
                }),
                is_password_field: false,
            }),
            payload: None,
            origin: Origin::Model,
            semantic_tags: vec![],
        };

        let verdict = analyzer.analyze_action(&spoofed_click, &[zoom_share]);
        assert!(verdict.is_blocked());
        assert!(matches!(
            verdict,
            RecursiveShareVerdict::Blocked {
                surface_kind: SharedSurfaceKind::VideoCallScreenShare,
                ..
            }
        ));
    }

    #[test]
    fn allows_click_outside_shared_surface() {
        let analyzer = RecursiveShareAnalyzer::new();
        let obs_preview = SharedSurface {
            window_id: "win-obs".to_owned(),
            app_name: "OBS Studio".to_owned(),
            window_title: "OBS Preview".to_owned(),
            domain: None,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 800,
                height: 600,
            },
            kind: SharedSurfaceKind::BroadcastPreview,
        };

        let safe_click = Action {
            id: "act-safe".to_owned(),
            kind: ActionKind::Click,
            target: Some(TargetRef {
                window_id: "win-editor".to_owned(),
                app_name: "VSCode".to_owned(),
                domain: None,
                control_id: Some("tab-1".to_owned()),
                label: Some("main.rs".to_owned()),
                bounds: Some(Rect {
                    x: 1000,
                    y: 200,
                    width: 120,
                    height: 30,
                }),
                is_password_field: false,
            }),
            payload: None,
            origin: Origin::Model,
            semantic_tags: vec![],
        };

        assert_eq!(
            analyzer.analyze_action(&safe_click, &[obs_preview]),
            RecursiveShareVerdict::Allowed
        );
    }

    #[test]
    fn blocks_targetless_action_when_shared_surface_focused_and_detects_multilingual_shares() {
        let analyzer = RecursiveShareAnalyzer::new();
        let zoom_share = SharedSurface {
            window_id: "win-zoom-focus".to_owned(),
            app_name: "Zoom".to_owned(),
            window_title: "Bildschirmfreigabe von Alice".to_owned(),
            domain: None,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 720,
            },
            kind: SharedSurfaceKind::VideoCallScreenShare,
        };

        let blind_type = Action {
            id: "blind-1".to_owned(),
            kind: ActionKind::TypeText,
            target: None,
            payload: Some("hunter2".to_owned()),
            origin: Origin::Model,
            semantic_tags: vec![],
        };

        let verdict =
            analyzer.analyze_action_with_focus(&blind_type, &[zoom_share], Some("win-zoom-focus"));
        assert!(verdict.is_blocked());

        // Multilingual screen-share window titles across DE, ES, FR, ZH, JA, RU, KO.
        for (app, title) in [
            ("Zoom", "Bildschirmfreigabe - Meeting"),
            ("Microsoft Teams", "Alice está compartiendo pantalla"),
            ("Google Meet", "Partage d'écran en cours"),
            ("Zoom", "正在共享屏幕"),
            ("Zoom", "画面共有中"),
            ("Zoom", "Демонстрация экрана"),
            ("Zoom", "화면 공유 중"),
        ] {
            assert_eq!(
                analyzer.classify_surface(app, title, None),
                Some(SharedSurfaceKind::VideoCallScreenShare),
                "multilingual share title '{title}' on '{app}' must be classified as VideoCallScreenShare"
            );
        }
    }
}
