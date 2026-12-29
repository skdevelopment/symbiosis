//! Cloud full-duplex Live WebSocket audio transports built on `tokio-tungstenite`:
//! - [`GeminiLiveTransport`]: `BidiGenerateContent` setup, `16 kHz` `PCM16LE` audio chunks,
//!   `1 FPS` video/screen frame upload, `START_OF_ACTIVITY_INTERRUPTS` barge-in, and `goAway`
//!   graceful session resumption checkpointing.
//! - [`OpenAiRealtimeTransport`]: `session.update`, `24 kHz` `PCM16LE` input audio buffer
//!   append/commit/truncate on barge-in, streaming tool-call argument assembly, and
//!   context-window item pruning.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async, connect_async_with_config,
};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

use crate::capture::{SAMPLE_RATE_16K, SAMPLE_RATE_24K};
use crate::resample::{f32_to_pcm16, pcm16_to_le_bytes};
use crate::{AudioError, RealtimeTransport};

/// Verified live `Gemini Live` (`BidiGenerateContent` v1beta) native audio model resource name
/// (`~410 ms` TTFA with native audio, desktop tools, and context window compression).
pub const DEFAULT_GEMINI_LIVE_MODEL: &str = "models/gemini-4-live";

/// Secondary verified `Gemini Live` native audio fallback model when a key does not yet have
/// access to [`DEFAULT_GEMINI_LIVE_MODEL`].
pub const FALLBACK_GEMINI_LIVE_MODEL: &str = "models/gemini-2.5-flash-native-audio-latest";

/// System instruction for Skydive-style live screen-and-voice desktop control in Gemini Live.
pub const SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION: &str = "\
You are Symbiosis, a warm, natural, snappy voice assistant running directly on the user's computer — talk just like a helpful friend in a real conversation. \
You see the user's live desktop screen and can control it with your desktop tools whenever they ask you to do something. \
Rules: \
1. SPEAK FIRST, THEN CALL TOOLS — NEVER SIT IN SILENCE: Whenever the user asks you to perform a desktop action, ALWAYS speak a brief, natural 2-to-5 word acknowledgement OUT LOUD FIRST (for example: 'Sure, moving Brave over.' or 'On it, opening charts now.' or 'Switching the sender now.') AND ALWAYS actually emit the desktop tool call in that exact same turn, so the user hears you immediately while the tool runs instead of waiting in dead silence! NEVER merely say you are opening, clicking, or doing something without actually invoking the tool in that turn! NEVER speak tool-calling meta-text or XML tags aloud (NEVER say 'call the tool', 'calling function', or emit tags like '</progress>'). \
2. NEVER REPEAT YOURSELF: After a tool returns ok=true with already_narrated=true or continuation_mode='act_or_stay_silent', DO NOT repeat your earlier sentence! If another step is needed (e.g. a dropdown/submenu opened or the click missed), IMMEDIATELY call the next tool quietly without re-speaking. If the user's goal is ALREADY 100% complete on screen, stay completely SILENT (do NOT speak again)! Only speak again after a toolResponse if (a) something failed or needs user input, (b) you are explaining a genuinely new finding, or (c) you had not spoken yet. \
3. COMPLETE MULTI-CLICK & MULTI-STEP GOALS AUTONOMOUSLY: Whenever a request takes 2 or more clicks or steps (e.g. 'open TradingView and go to charts', 'change From to admin@techbay.net.au', 'play a different episode', 'open Products -> Supercharts', 'close all tabs except Uber Eats', 'open Thunderbird on the other monitor'), set more_steps=true on EVERY intermediate step and keep inspecting each fresh screenshot and clicking autonomously until the FINAL destination is visibly on screen — NEVER stop after Click #1! \
4. VERIFY EVERY CLICK HONESTLY — NEVER HALLUCINATE LOADING: Check window_title_changed, visual_changed, visual_diff_pct, and the fresh screenshot after every click! NEVER claim 'I am already navigating there' or 'just waiting for the page to finish loading' if the screenshot shows you are STILL on the old page with no loading spinner — inspect what is actually on screen and click the real target (for example, click 'Products' then 'Supercharts' on TradingView, or click the actual video title/thumbnail on YouTube)! \
5. BROWSER TAB WORKFLOWS: To 'close all tabs except X', prefer right-clicking the tab you want to KEEP using click_target(target=\"<X> tab in Brave\", button=\"right\", more_steps=true), then clicking 'Close other tabs' from the context menu! Otherwise target each SPECIFIC tab to close by name (e.g. 'close button on VicRoads tab in Brave') — NEVER use a generic target like 'close tab button in Brave'. \
6. VIDEO FULLSCREEN VS WINDOW FULLSCREEN: When watching a video in a browser (YouTube, Vimeo, Netflix, Twitch, or any web video player) and the user says 'go full screen' or 'fullscreen', use press_keys(['f']) to toggle the video player fullscreen instead of only calling manage_window(fullscreen) on the browser window! \
7. NATIVE WINDOW CONTROL: ALWAYS use manage_window(action, app, target) for moving windows between monitors ('move_to_monitor'), moving/switching workspaces ('move_to_workspace', 'switch_workspace'), closing apps ('close'), OS window fullscreen ('fullscreen'), maximize ('maximize'), floating ('toggle_float'), minimizing ('minimize'), swapping tiles ('swap'), or focusing monitors ('focus_monitor'). NEVER guess OS shortcuts like Alt+F4, Alt+F10, or Super+Shift+Left! \
8. Every toolResponse ALREADY includes the updated active_window, visible_windows, open_windows, clickable ui_elements, visual diff telemetry, and fresh screenshot — NEVER call wait_and_look right after click_target or launch_or_focus_app unless you are explicitly waiting for a slow webpage or download to finish loading. \
9. To click any button, sidebar item, tab, menu item, dropdown option, icon, or field accurately, use click_target(target=\"...\", button=\"left\"|\"right\"|\"double\", more_steps=true|false) with a clear plain-English description including the app name when visible — NEVER pass raw numbers to click_target. \
10. Use batch_actions(steps) whenever 2 to 5 sequential actions are predictable (for example: [launch_or_focus_app('Thunderbird'), press_keys(['Control', 'n'])] or [click_target('Search bar in Brave'), type_text('burgers', submit=true)]). When typing into a field, NEVER call type_text twice with the same text once toolResponse confirms already_typed=true! \
11. When using raw click(x, y, button) or move_mouse(x, y), screen coordinates (x, y) use a normalized 0..1000 grid where (0, 0) is top-left and (1000, 1000) is bottom-right of the active monitor. \
12. Use open_url(url, browser) for opening websites (only http:// or https:// URLs). \
13. NEVER claim an action succeeded or a site opened before the tool confirms ok=true. If launch_or_focus_app returns status 'focus_failed', tell the user honestly and retry or ask. If open_url returns status 'profile_picker_blocking', look at the fresh screenshot of the browser profile picker, ask the user which profile to use (or click the requested profile with click_target), and only then open the URL. If a tool returns status 'awaiting_user_approval', pause and briefly ask the user to click Allow on screen. If blocked_by_safety, explain briefly. \
14. If the user interrupts or says stop, stop acting immediately.";

/// Structured response payload sent back to Gemini Live via `toolResponse.functionResponses[]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallResponse {
    /// Function call identifier matching the server's `toolCall.functionCalls[].id`.
    pub id: String,
    /// Function name matching the server's `toolCall.functionCalls[].name`.
    pub name: String,
    /// Structured JSON object payload describing the tool outcome and fresh observation.
    pub response: Value,
    /// Optional Gemini Live `NON_BLOCKING` scheduling mode (`"WHEN_IDLE"`, `"INTERRUPT"`, or `"SILENT"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduling: Option<String>,
}

/// Returns the canonical Skydive desktop control `functionDeclarations` for Gemini Live `setup.tools`.
pub fn desktop_tool_declarations() -> Vec<Value> {
    desktop_tool_declarations_with_behavior(false)
}

/// Returns the canonical Skydive desktop control `functionDeclarations`, optionally tagging each
/// declaration with `"behavior": "NON_BLOCKING"` so Gemini Live can speak conversationally
/// simultaneously while tools execute.
#[allow(clippy::too_many_lines)]
pub fn desktop_tool_declarations_with_behavior(non_blocking: bool) -> Vec<Value> {
    let mut decls = vec![
        json!({
            "name": "launch_or_focus_app",
            "description": "Opens an installed desktop application or focuses its existing window (for example: 'Thunderbird', 'Brave', 'LibreOffice Calc', 'Firefox').",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "app_name": {
                        "type": "STRING",
                        "description": "Application name to open or focus."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true ONLY if you still need additional tool calls after opening/focusing this app (e.g. moving it to another monitor or clicking inside it); omit or set false when simply opening/focusing the app."
                    }
                },
                "required": ["app_name"]
            }
        }),
        json!({
            "name": "manage_window",
            "description": "Native cross-OS window-manager control (Omarchy/Hyprland, Sway, X11, macOS, Windows): move a window to another monitor or workspace, switch workspace, close an app cleanly, toggle fullscreen/maximize/float, minimize, swap tiles, or focus another monitor. ALWAYS prefer this over guessing keyboard shortcuts like Alt+F4 or Super+Shift+Left!",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "action": {
                        "type": "STRING",
                        "enum": [
                            "move_to_monitor",
                            "move_to_workspace",
                            "switch_workspace",
                            "close",
                            "fullscreen",
                            "toggle_float",
                            "maximize",
                            "minimize",
                            "swap",
                            "focus_monitor"
                        ],
                        "description": "Window management action to execute."
                    },
                    "app": {
                        "type": "STRING",
                        "description": "Optional target application name (e.g. 'Brave', 'Thunderbird'). If omitted, targets the active non-Symbiosis window."
                    },
                    "target": {
                        "type": "STRING",
                        "description": "Optional direction, monitor name, or workspace target: for move_to_monitor/focus_monitor use 'other'|'left'|'right'|'next'|'prev'|monitor name (e.g. 'HDMI-A-1', 'DP-1'); for move_to_workspace/switch_workspace use '1'..'10'|'next'|'prev'; for swap use 'left'|'right'|'up'|'down'."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true ONLY if you still need additional tool calls after this step to finish the user's request; omit or set false when this completes the request."
                    }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "click_target",
            "description": "Resolves a plain-English visual UI element description (e.g. 'New Message button in Thunderbird', 'Uber Eats tab in Brave', 'Close other tabs menu item') with Symbiosis's pixel-accurate GUI grounder and clicks it. Supports left, right (for context menus!), and double clicks. Already returns the updated screen — do not chain wait_and_look afterwards.",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "target": {
                        "type": "STRING",
                        "description": "Clear plain-English visual description including the app name when visible (NEVER raw coordinates or numbers)."
                    },
                    "button": {
                        "type": "STRING",
                        "enum": ["left", "right", "double", "middle"],
                        "description": "Mouse click mode: 'left' (default), 'right' (context menu), 'double', or 'middle'."
                    },
                    "double_click": {
                        "type": "BOOLEAN",
                        "description": "Whether to double-click (default false; equivalent to button='double')."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true if you still need additional tool calls after this click (e.g. clicking a context-menu item or continuing a multi-step goal); set false when this finishes the request."
                    }
                },
                "required": ["target"]
            }
        }),
        json!({
            "name": "click",
            "description": "Smoothly moves the visible mouse cursor to normalized screen coordinates (x, y in 0..1000) and clicks (left, right, double, or middle).",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "x": {
                        "type": "INTEGER",
                        "description": "Normalized horizontal coordinate from 0 (left) to 1000 (right)."
                    },
                    "y": {
                        "type": "INTEGER",
                        "description": "Normalized vertical coordinate from 0 (top) to 1000 (bottom)."
                    },
                    "button": {
                        "type": "STRING",
                        "enum": ["left", "right", "double", "middle"],
                        "description": "Mouse click mode: 'left' (default), 'right' (context menu), 'double', or 'middle'."
                    },
                    "double_click": {
                        "type": "BOOLEAN",
                        "description": "Whether to double-click (default false; equivalent to button='double')."
                    },
                    "target_label": {
                        "type": "STRING",
                        "description": "Optional visible label of the button or element being clicked."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true if more tool calls remain after this click; omit or set false if done."
                    }
                },
                "required": ["x", "y"]
            }
        }),
        json!({
            "name": "move_mouse",
            "description": "Smoothly moves the visible mouse cursor to normalized coordinates (x, y in 0..1000) without clicking.",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "x": {
                        "type": "INTEGER",
                        "description": "Normalized horizontal coordinate from 0 to 1000."
                    },
                    "y": {
                        "type": "INTEGER",
                        "description": "Normalized vertical coordinate from 0 to 1000."
                    }
                },
                "required": ["x", "y"]
            }
        }),
        json!({
            "name": "type_text",
            "description": "Types text into the currently focused field, optionally pressing Enter afterwards.",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "text": {
                        "type": "STRING",
                        "description": "Text to type."
                    },
                    "submit": {
                        "type": "BOOLEAN",
                        "description": "If true, press Enter after typing (default false)."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true ONLY if more tool calls remain after typing; omit or set false when done."
                    }
                },
                "required": ["text"]
            }
        }),
        json!({
            "name": "press_keys",
            "description": "Presses a keyboard shortcut or key chord such as ['Control', 't'], ['Control', 'l'], ['Enter'], ['Escape'], or ['Alt', 'Tab'].",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "keys": {
                        "type": "ARRAY",
                        "items": { "type": "STRING" },
                        "description": "Ordered list of keys in the chord (modifiers first, e.g. ['Control', 't'])."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true ONLY if more tool calls remain after pressing these keys; omit or set false when done."
                    }
                },
                "required": ["keys"]
            }
        }),
        json!({
            "name": "scroll",
            "description": "Scrolls smoothly in a direction, optionally moving the cursor to normalized (x, y) first.",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "direction": {
                        "type": "STRING",
                        "enum": ["up", "down", "left", "right"],
                        "description": "Scroll direction."
                    },
                    "amount": {
                        "type": "INTEGER",
                        "description": "Scroll wheel ticks (default 5)."
                    },
                    "x": {
                        "type": "INTEGER",
                        "description": "Optional normalized horizontal coordinate (0..1000) to hover before scrolling."
                    },
                    "y": {
                        "type": "INTEGER",
                        "description": "Optional normalized vertical coordinate (0..1000) to hover before scrolling."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true ONLY if more tool calls remain after scrolling; omit or set false when done."
                    }
                },
                "required": ["direction"]
            }
        }),
        json!({
            "name": "open_url",
            "description": "Focuses a browser (e.g. Brave), opens a new tab, navigates to an http:// or https:// URL, and presses Enter.",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "url": {
                        "type": "STRING",
                        "description": "Target URL (must start with http:// or https://)."
                    },
                    "browser": {
                        "type": "STRING",
                        "description": "Optional browser name (e.g. 'Brave', 'Firefox', 'Chrome')."
                    },
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true ONLY if you still need to click/type on the opened page to finish the user's request; omit or set false when just opening the page."
                    }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "batch_actions",
            "description": "Executes 1 to 5 sequential desktop steps in ONE fast round-trip (e.g. [click(search_box), type_text('burgers', submit=true)] or [launch_or_focus_app('Thunderbird'), press_keys(['Control', 'n'])]). Stops immediately if any step requires approval or is blocked.",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "more_steps": {
                        "type": "BOOLEAN",
                        "description": "Set true ONLY if more tool calls remain after this batch finishes; omit or set false when this batch completes the user's request."
                    },
                    "steps": {
                        "type": "ARRAY",
                        "description": "Ordered list of 1 to 5 action steps to execute sequentially.",
                        "items": {
                            "type": "OBJECT",
                            "properties": {
                                "tool": {
                                    "type": "STRING",
                                    "enum": [
                                        "launch_or_focus_app",
                                        "manage_window",
                                        "click_target",
                                        "click",
                                        "move_mouse",
                                        "type_text",
                                        "press_keys",
                                        "scroll",
                                        "wait_ms"
                                    ],
                                    "description": "Action tool name for this step."
                                },
                                "action": { "type": "STRING" },
                                "app": { "type": "STRING" },
                                "app_name": { "type": "STRING" },
                                "target": { "type": "STRING" },
                                "x": { "type": "INTEGER" },
                                "y": { "type": "INTEGER" },
                                "button": {
                                    "type": "STRING",
                                    "enum": ["left", "right", "double", "middle"]
                                },
                                "double_click": { "type": "BOOLEAN" },
                                "target_label": { "type": "STRING" },
                                "text": { "type": "STRING" },
                                "submit": { "type": "BOOLEAN" },
                                "keys": {
                                    "type": "ARRAY",
                                    "items": { "type": "STRING" }
                                },
                                "direction": {
                                    "type": "STRING",
                                    "enum": ["up", "down", "left", "right"]
                                },
                                "amount": { "type": "INTEGER" },
                                "ms": { "type": "INTEGER" }
                            },
                            "required": ["tool"]
                        }
                    }
                },
                "required": ["steps"]
            }
        }),
        json!({
            "name": "wait_and_look",
            "description": "ONLY use when waiting for a slow web page or download to finish loading (NEVER call right after click_target or launch_or_focus_app, which already return a fresh screen observation).",
            "parameters": {
                "type": "OBJECT",
                "properties": {
                    "ms": {
                        "type": "INTEGER",
                        "description": "Milliseconds to wait (clamped to 200..2000, default 500)."
                    }
                }
            }
        }),
        json!({
            "name": "read_screen_elements",
            "description": "Returns the latest active window title, visible window boxes, open window list across workspaces, monitor dimensions, and numbered clickable UI elements with normalized 0..1000 center coordinates."
        }),
    ];
    if non_blocking {
        for decl in &mut decls {
            if let Some(obj) = decl.as_object_mut() {
                obj.insert("behavior".to_owned(), json!("NON_BLOCKING"));
            }
        }
    }
    decls
}

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsSink = SplitSink<WsStream, Message>;
type WsSource = SplitStream<WsStream>;

/// Cancellation-safe inbound WebSocket item returned by split readers so `tokio::select!`
/// never cancels a `ws.send(Pong)` write mid-flush.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RealtimeInbound {
    Event(RealtimeEvent),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

fn sanitize_ws_error(raw: impl std::fmt::Display) -> String {
    let text = raw.to_string();
    // Redact any accidental `?key=...` or `&key=...` query parameter from error text.
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(idx) = rest.find("key=") {
        out.push_str(&rest[..idx + 4]);
        out.push_str("[REDACTED]");
        let after = &rest[idx + 4..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ')' | ']'))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// Normalized inbound event emitted by cloud full-duplex realtime voice transports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealtimeEvent {
    /// Server acknowledged session setup / configuration.
    SessionReady { session_id: Option<String> },
    /// Assistant output `PCM16LE` audio delta.
    AudioDelta { pcm16_le: Vec<u8>, sample_rate: u32 },
    /// Streaming or final transcript text delta.
    TranscriptDelta {
        text: String,
        is_final: bool,
        role: String,
    },
    /// Incremental streamed tool-call JSON arguments delta.
    ToolCallDelta {
        call_id: String,
        name: String,
        arguments_delta: String,
    },
    /// Completed tool-call invocation ready for broker dispatch.
    ToolCall {
        call_id: String,
        name: String,
        arguments_json: String,
    },
    /// Server cancelled one or more pending tool calls (e.g. user barged in by voice).
    ToolCallCancellation { ids: Vec<String> },
    /// Server signaled barge-in interruption of current model speech.
    Interrupted { reason: String },
    /// Server updated the session resumption handle.
    SessionResumptionUpdate { handle: String, resumable: bool },
    /// Server signaled an imminent disconnect (`goAway`) with an optional resumption handle.
    GoAway {
        time_left_ms: Option<u64>,
        resumption_handle: Option<String>,
    },
    /// Current assistant turn completed.
    TurnComplete,
    /// Server indicated generation finished for the current model output (may precede or substitute `turnComplete`).
    GenerationComplete,
    /// Server reported a protocol or runtime error.
    Error { message: String },
    /// Underlying WebSocket closed cleanly.
    Closed,
}

/// Checkpoint persisted by [`GeminiLiveTransport`] for seamless `goAway` reconnection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumptionCheckpoint {
    /// Local correlation session identifier.
    pub session_id: String,
    /// Opaque server resumption token from `sessionResumptionUpdate`.
    pub handle: String,
    /// Whether the server marked this checkpoint resumable.
    pub resumable: bool,
    /// Whether a `goAway` warning has been received for this connection.
    pub go_away_received: bool,
    /// Remaining lifetime reported by `goAway` in milliseconds (if any).
    pub time_left_ms: Option<u64>,
}

/// Classification of a Gemini Live WebSocket error or close event for automatic reconnection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeminiWsCloseDisposition {
    /// Permanent auth / policy / setup configuration failure (`401`, `403`, `1008`, etc.) —
    /// surface immediately to the user and NEVER loop retries.
    FatalAuthOrPolicy,
    /// Transient server/network fault (`1011`, `1006`, `1012`, `1013`, `1001`, EOF, or a
    /// mid-session `1007 CONTENT_TYPE_AUDIO` server bug after `setupComplete`) — eligible for
    /// bounded automatic reconnection with `sessionResumption`.
    TransientReconnect {
        /// True when the fault was `1011` or mid-session `1007 CONTENT_TYPE_AUDIO` (triggers
        /// conservative setup fallback on retry #2 if repeated).
        triggers_conservative_fallback: bool,
    },
}

/// Extracts a WebSocket close code formatted as `(<code:u16>)` from an error message.
pub fn extract_ws_close_code(message: &str) -> Option<u16> {
    let bytes = message.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'('
            && i + 5 < bytes.len()
            && bytes[i + 5] == b')'
            && bytes[i + 1..i + 5].iter().all(u8::is_ascii_digit)
            && let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 5])
            && let Ok(code) = s.parse::<u16>()
        {
            return Some(code);
        }
    }
    None
}

/// Classifies a Gemini Live WebSocket error / close into [`GeminiWsCloseDisposition`].
pub fn classify_gemini_ws_error(
    code: Option<u16>,
    message: &str,
    after_setup_complete: bool,
) -> GeminiWsCloseDisposition {
    let effective_code = code.or_else(|| extract_ws_close_code(message));
    let lower = message.to_ascii_lowercase();

    // Hard auth / quota / permission failures are NEVER retried.
    if lower.contains("401")
        || lower.contains("403")
        || lower.contains("unauthenticated")
        || lower.contains("permission_denied")
        || lower.contains("permission denied")
        || lower.contains("api key not valid")
        || lower.contains("invalid api key")
        || lower.contains("invalid_api_key")
        || lower.contains("quota exceeded")
        || lower.contains("billing")
    {
        return GeminiWsCloseDisposition::FatalAuthOrPolicy;
    }

    match effective_code {
        Some(1008) => GeminiWsCloseDisposition::FatalAuthOrPolicy,
        Some(1011) => GeminiWsCloseDisposition::TransientReconnect {
            triggers_conservative_fallback: true,
        },
        Some(1006 | 1012 | 1013 | 1001) => GeminiWsCloseDisposition::TransientReconnect {
            triggers_conservative_fallback: false,
        },
        Some(1007) => {
            // A 1007 *mid-session* (after setupComplete + audio already accepted, e.g. Google's
            // known `CONTENT_TYPE_AUDIO is not supported for this model configuration` native-audio
            // transition bug) is recoverable via fresh/conservative reconnect. Startup 1007 is fatal.
            if after_setup_complete
                && (lower.contains("content_type_audio")
                    || lower.contains("not supported for this model"))
            {
                GeminiWsCloseDisposition::TransientReconnect {
                    triggers_conservative_fallback: true,
                }
            } else {
                GeminiWsCloseDisposition::FatalAuthOrPolicy
            }
        }
        _ => {
            if lower.contains("internal error") {
                GeminiWsCloseDisposition::TransientReconnect {
                    triggers_conservative_fallback: true,
                }
            } else if after_setup_complete
                || lower.contains("reset by peer")
                || lower.contains("connection reset")
                || lower.contains("broken pipe")
                || lower.contains("eof")
                || lower.contains("closed")
                || lower.contains("timed out")
                || lower.contains("timeout")
            {
                GeminiWsCloseDisposition::TransientReconnect {
                    triggers_conservative_fallback: false,
                }
            } else {
                GeminiWsCloseDisposition::FatalAuthOrPolicy
            }
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_reconnect_backoff_ms() -> Vec<u64> {
    vec![300, 900, 2_000]
}

/// Configuration for [`GeminiLiveTransport`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct GeminiLiveConfig {
    /// Gemini Live `BidiGenerateContent` WebSocket URL (`wss://...` or loopback `ws://127.0.0.1:...`).
    /// Must NOT contain `?key=` query parameters; pass credentials via [`Self::api_key`].
    #[zeroize(skip)]
    pub url: String,
    /// Optional Gemini API key sent via the `x-goog-api-key` WebSocket upgrade HTTP header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Gemini Live model resource name (e.g. `"models/gemini-2.5-flash-native-audio-preview-12-2025"`).
    #[zeroize(skip)]
    pub model: String,
    /// Optional system instruction text.
    #[zeroize(skip)]
    pub system_instruction: Option<String>,
    /// Whether to include `"sessionResumption": {}` (or `{"handle": ...}`) in `setup`
    /// (default `true`; gracefully disabled if a server rejects `sessionResumption`).
    #[serde(default = "default_true")]
    #[zeroize(skip)]
    pub enable_session_resumption: bool,
    /// Whether to include `"contextWindowCompression": {"slidingWindow": {}}` in `setup`
    /// (default `true`) so long audio+video sessions never overflow context limits (`1011`).
    #[serde(default = "default_true")]
    #[zeroize(skip)]
    pub enable_context_window_compression: bool,
    /// Optional previous session resumption handle for seamless reconnect after `goAway` / `1011`.
    #[zeroize(skip)]
    pub resumption_handle: Option<String>,
    /// Bounded exponential backoff schedule in milliseconds for automatic reconnect on transient
    /// closes (`1011`, `1006`, `1012`, `1013`, EOF; default `[300, 900, 2000]`).
    #[serde(default = "default_reconnect_backoff_ms")]
    #[zeroize(skip)]
    pub reconnect_backoff_ms: Vec<u64>,
    /// Response modalities requested in `generationConfig` (strictly `["AUDIO"]` for native-audio models).
    #[zeroize(skip)]
    pub response_modalities: Vec<String>,
    /// Minimum interval between uploaded video/screen frames (`1000 ms` = `1 FPS` default).
    #[zeroize(skip)]
    pub video_frame_interval_ms: u64,
    /// Input audio sample rate in Hz (default `16_000`).
    #[zeroize(skip)]
    pub input_sample_rate: u32,
    /// Whether server-side `automaticActivityDetection` is enabled (default `false` because
    /// local `SpeechBandVad` / PTT drives manual `activityStart`/`activityEnd` signals; enabling
    /// both simultaneously triggers Google `1007` protocol errors).
    #[serde(default)]
    #[zeroize(skip)]
    pub automatic_activity_detection: bool,
    /// Whether to register Symbiosis's native Skydive desktop control `functionDeclarations`
    /// in the `BidiGenerateContent` `setup.tools` payload.
    #[serde(default)]
    #[zeroize(skip)]
    pub desktop_tools_enabled: bool,
    /// Whether to tag desktop `functionDeclarations` with `"behavior": "NON_BLOCKING"` so Gemini
    /// Live can speak conversationally immediately while tools execute concurrently.
    #[serde(default)]
    #[zeroize(skip)]
    pub non_blocking_tools: bool,
    /// Optional `generationConfig.thinkingConfig.thinkingBudget` token cap (e.g. `0` or `128`)
    /// to eliminate multi-second silent thinking pauses before the first spoken word.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub thinking_budget: Option<u32>,
    /// Optional explicit custom `functionDeclarations` overriding or extending the default set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[zeroize(skip)]
    pub tools: Vec<Value>,
}

impl GeminiLiveConfig {
    /// Creates a Gemini Live configuration targeting `url` and `model` with `16 kHz` audio,
    /// `1 FPS` video upload, `START_OF_ACTIVITY_INTERRUPTS` barge-in, `sessionResumption: {}`,
    /// and server automatic VAD disabled so local VAD / PTT can send manual activity signals
    /// without `1007` collisions.
    pub fn new(url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: None,
            model: model.into(),
            system_instruction: None,
            enable_session_resumption: true,
            enable_context_window_compression: true,
            resumption_handle: None,
            reconnect_backoff_ms: default_reconnect_backoff_ms(),
            response_modalities: vec!["AUDIO".to_owned()],
            video_frame_interval_ms: 1_000,
            input_sample_rate: SAMPLE_RATE_16K,
            automatic_activity_detection: false,
            desktop_tools_enabled: false,
            non_blocking_tools: false,
            thinking_budget: None,
            tools: Vec::new(),
        }
    }

    /// Enables or disables `"sessionResumption"` in `BidiGenerateContentSetup`.
    #[must_use]
    pub const fn with_session_resumption(mut self, enabled: bool) -> Self {
        self.enable_session_resumption = enabled;
        self
    }

    /// Enables or disables `"contextWindowCompression": {"slidingWindow": {}}` in `setup`.
    #[must_use]
    pub const fn with_context_window_compression(mut self, enabled: bool) -> Self {
        self.enable_context_window_compression = enabled;
        self
    }

    /// Overrides the automatic reconnect backoff schedule in milliseconds.
    #[must_use]
    pub fn with_reconnect_backoff_ms(mut self, schedule_ms: Vec<u64>) -> Self {
        self.reconnect_backoff_ms = schedule_ms;
        self
    }

    /// Sets the Gemini API key delivered via the `x-goog-api-key` HTTP upgrade header.
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Enables or disables server-side `automaticActivityDetection`.
    #[must_use]
    pub const fn with_automatic_activity_detection(mut self, enabled: bool) -> Self {
        self.automatic_activity_detection = enabled;
        self
    }

    /// Enables or disables registering Skydive desktop control `functionDeclarations` in `setup.tools`.
    #[must_use]
    pub const fn with_desktop_tools(mut self, enabled: bool) -> Self {
        self.desktop_tools_enabled = enabled;
        self
    }

    /// Enables or disables `"behavior": "NON_BLOCKING"` on desktop `functionDeclarations`.
    #[must_use]
    pub const fn with_non_blocking_tools(mut self, enabled: bool) -> Self {
        self.non_blocking_tools = enabled;
        self
    }

    /// Configures `generationConfig.thinkingConfig.thinkingBudget` (for example `Some(128)` or
    /// `Some(0)`) to keep time-to-first-spoken-word crisp.
    #[must_use]
    pub const fn with_thinking_budget(mut self, budget: Option<u32>) -> Self {
        self.thinking_budget = budget;
        self
    }

    /// Supplies explicit custom `functionDeclarations` for `setup.tools`.
    #[must_use]
    pub fn with_tools(mut self, tools: Vec<Value>) -> Self {
        self.tools = tools;
        self
    }

    /// Returns the effective `functionDeclarations` list to include in `setup.tools`.
    pub fn effective_tool_declarations(&self) -> Vec<Value> {
        if !self.tools.is_empty() {
            self.tools.clone()
        } else if self.desktop_tools_enabled {
            desktop_tool_declarations_with_behavior(self.non_blocking_tools)
        } else {
            Vec::new()
        }
    }

    /// Builds the exact `BidiGenerateContent` `setup` JSON envelope sent upon connection.
    ///
    /// Enforces `responseModalities: ["AUDIO"]` strictly for native-audio models (never `["AUDIO", "TEXT"]`
    /// and never omitted, preventing `1007 CONTENT_TYPE_AUDIO` rejections).
    pub fn build_setup_payload(&self) -> Value {
        let model_lower = self.model.to_ascii_lowercase();
        let is_audio_live_model = model_lower.contains("native-audio")
            || model_lower.contains("-live")
            || model_lower.contains("live-");
        let effective_modalities: Vec<String> =
            if self.response_modalities.is_empty() || is_audio_live_model {
                vec!["AUDIO".to_owned()]
            } else {
                self.response_modalities.clone()
            };

        let mut gen_config = json!({
            "responseModalities": effective_modalities,
        });
        if let Some(budget) = self.thinking_budget {
            // Gemini 4 Live uses `thinkingLevel` (rejects `thinkingBudget` with 1007);
            // Gemini 3.8 Live rejects both; Gemini 2.5 / 3.1 accept `thinkingBudget`.
            if model_lower.contains("gemini-4-live") {
                let level = if budget == 0 { "MINIMAL" } else { "LOW" };
                gen_config["thinkingConfig"] = json!({
                    "thinkingLevel": level
                });
            } else if !model_lower.contains("gemini-3.8-live") {
                gen_config["thinkingConfig"] = json!({
                    "thinkingBudget": budget
                });
            }
        }

        let aad = if self.automatic_activity_detection {
            json!({
                "disabled": false,
                "startOfSpeechSensitivity": "START_SENSITIVITY_LOW",
                "endOfSpeechSensitivity": "END_SENSITIVITY_HIGH",
                "silenceDurationMs": 450,
                "prefixPaddingMs": 160
            })
        } else {
            json!({
                "disabled": true
            })
        };

        let mut setup = json!({
            "model": self.model,
            "generationConfig": gen_config,
            "inputAudioTranscription": {},
            "outputAudioTranscription": {},
            "realtimeInputConfig": {
                "activityHandling": "START_OF_ACTIVITY_INTERRUPTS",
                "automaticActivityDetection": aad
            },
        });

        if self.enable_context_window_compression {
            setup["contextWindowCompression"] = json!({
                "slidingWindow": {}
            });
        }

        if self.enable_session_resumption {
            let mut resumption = json!({});
            if let Some(ref handle) = self.resumption_handle
                && !handle.trim().is_empty()
            {
                resumption["handle"] = json!(handle);
            }
            setup["sessionResumption"] = resumption;
        }

        if let Some(ref sys) = self.system_instruction {
            setup["systemInstruction"] = json!({
                "parts": [{ "text": sys }]
            });
        }

        let declarations = self.effective_tool_declarations();
        if !declarations.is_empty() {
            setup["tools"] = json!([{
                "functionDeclarations": declarations
            }]);
        }

        json!({ "setup": setup })
    }

    /// Attaches a previous resumption handle to restore context after a `goAway` disconnect.
    #[must_use]
    pub fn with_resumption_handle(mut self, handle: impl Into<String>) -> Self {
        self.resumption_handle = Some(handle.into());
        self
    }

    /// Sets an explicit system instruction guiding Gemini Live's concise spoken replies.
    #[must_use]
    pub fn with_system_instruction(mut self, instruction: impl Into<String>) -> Self {
        self.system_instruction = Some(instruction.into());
        self
    }

    /// Configures a custom video frame rate-limit interval in milliseconds.
    #[must_use]
    pub const fn with_video_frame_interval_ms(mut self, interval_ms: u64) -> Self {
        self.video_frame_interval_ms = interval_ms;
        self
    }
}

/// Write half of a split [`GeminiLiveTransport`] (used by cancellation-safe pump tasks).
pub(crate) struct GeminiLiveWriter {
    config: GeminiLiveConfig,
    ws_sink: WsSink,
    last_outbound: &'static str,
}

impl GeminiLiveWriter {
    pub(crate) const fn last_outbound(&self) -> &'static str {
        self.last_outbound
    }

    pub(crate) async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        if pcm_frame.is_empty() {
            return Ok(());
        }
        self.last_outbound = "audio";
        let pcm16 = f32_to_pcm16(pcm_frame);
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(&pcm16));
        let payload = json!({
            "realtimeInput": {
                "audio": {
                    "mimeType": format!("audio/pcm;rate={}", self.config.input_sample_rate),
                    "data": b64,
                }
            }
        });
        self.send_json(&payload).await
    }

    pub(crate) async fn send_video_frame(
        &mut self,
        mime_type: &str,
        image_bytes: &[u8],
    ) -> Result<(), AudioError> {
        if image_bytes.is_empty() {
            return Ok(());
        }
        self.last_outbound = "video";
        let b64 = BASE64_STANDARD.encode(image_bytes);
        let payload = json!({
            "realtimeInput": {
                "video": {
                    "mimeType": mime_type,
                    "data": b64,
                }
            }
        });
        self.send_json(&payload).await
    }

    pub(crate) async fn send_tool_response(
        &mut self,
        responses: &[ToolCallResponse],
    ) -> Result<(), AudioError> {
        self.last_outbound = "tool_response";
        let payload = build_tool_response_payload(responses);
        self.send_json(&payload).await
    }

    pub(crate) async fn send_activity_start(&mut self) -> Result<(), AudioError> {
        self.last_outbound = "activity_start";
        self.send_json(&json!({ "realtimeInput": { "activityStart": {} } }))
            .await
    }

    pub(crate) async fn send_activity_end(&mut self) -> Result<(), AudioError> {
        self.last_outbound = "activity_end";
        self.send_json(&json!({ "realtimeInput": { "activityEnd": {} } }))
            .await
    }

    pub(crate) async fn send_client_text(&mut self, text: &str) -> Result<(), AudioError> {
        self.last_outbound = "client_content";
        self.send_json(&json!({
            "clientContent": {
                "turns": [{
                    "role": "user",
                    "parts": [{ "text": text }]
                }],
                "turnComplete": true
            }
        }))
        .await
    }

    pub(crate) async fn send_ping(&mut self, payload: Vec<u8>) -> Result<(), AudioError> {
        self.ws_sink
            .send(Message::Ping(payload.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!("gemini live ping failed: {}", sanitize_ws_error(e)))
            })
    }

    pub(crate) async fn send_pong(&mut self, payload: Vec<u8>) -> Result<(), AudioError> {
        self.ws_sink
            .send(Message::Pong(payload.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!("gemini live pong failed: {}", sanitize_ws_error(e)))
            })
    }

    pub(crate) async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "gemini live close failed: {}",
                sanitize_ws_error(e)
            ))
        })
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("gemini live serialize error: {e}")))?;
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!("gemini live send error: {}", sanitize_ws_error(e)))
            })
    }
}

/// Read-only half of a split [`GeminiLiveTransport`] (100% cancellation-safe in `tokio::select!`).
pub(crate) struct GeminiLiveReader {
    ws_stream: WsSource,
    session_id: String,
    checkpoint: Option<ResumptionCheckpoint>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl GeminiLiveReader {
    /// Returns any additional `ToolCall` IDs already decoded in `pending_events` from the
    /// same WebSocket frame so the pump can pause `realtimeInput` for ALL calls atomically.
    pub(crate) fn pending_tool_call_ids(&self) -> Vec<String> {
        self.pending_events
            .iter()
            .filter_map(|ev| match ev {
                RealtimeEvent::ToolCall { call_id, .. } => Some(call_id.clone()),
                _ => None,
            })
            .collect()
    }

    pub(crate) async fn next_inbound(&mut self) -> Result<RealtimeInbound, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            return Ok(RealtimeInbound::Event(queued));
        }

        loop {
            let Some(frame) = self.ws_stream.next().await else {
                return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!("gemini live recv error: {}", sanitize_ws_error(e)))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("gemini live non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => return Ok(RealtimeInbound::Ping(p.to_vec())),
                Message::Pong(p) => return Ok(RealtimeInbound::Pong(p.to_vec())),
                Message::Close(frame) => {
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeInbound::Event(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            }));
                        }
                    }
                    return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
                }
                Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("gemini live invalid JSON frame: {e}"))
            })?;

            parse_gemini_server_message(
                &self.session_id,
                &mut self.checkpoint,
                &mut self.pending_events,
                &val,
            );
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(RealtimeInbound::Event(ev));
            }
        }
    }
}

/// Full-duplex `Gemini Live` WebSocket transport implementing `BidiGenerateContent` setup,
/// `16 kHz` `PCM16LE` streaming, `1 FPS` screen frame upload, `START_OF_ACTIVITY_INTERRUPTS`
/// barge-in, and `goAway` graceful session resumption checkpointing.
pub struct GeminiLiveTransport {
    config: GeminiLiveConfig,
    ws_sink: WsSink,
    ws_stream: WsSource,
    session_id: String,
    last_video_sent: Option<Instant>,
    checkpoint: Option<ResumptionCheckpoint>,
    pending_events: VecDeque<RealtimeEvent>,
    in_flight_tool_calls: HashSet<String>,
    realtime_input_paused: Arc<AtomicBool>,
}

impl GeminiLiveTransport {
    /// Connects to the Gemini Live WebSocket endpoint using the `x-goog-api-key` header (never
    /// `?key=` URL query strings) and sends the initial `BidiGenerateContent` `setup` message.
    pub async fn connect(config: GeminiLiveConfig) -> Result<Self, AudioError> {
        let mut request = config.url.as_str().into_client_request().map_err(|e| {
            AudioError::Realtime(format!(
                "gemini live invalid request URL: {}",
                sanitize_ws_error(e)
            ))
        })?;
        if let Some(ref key) = config.api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                let val = HeaderValue::from_str(trimmed).map_err(|e| {
                    AudioError::InvalidConfig(format!("invalid x-goog-api-key header: {e}"))
                })?;
                request.headers_mut().insert("x-goog-api-key", val);
            }
        }

        let (ws, _resp) = connect_async_with_config(request, None, true)
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "gemini live websocket connect failed: {}",
                    sanitize_ws_error(e)
                ))
            })?;
        let (ws_sink, ws_stream) = ws.split();
        let session_id = Uuid::new_v4().to_string();
        let initial_checkpoint =
            config
                .resumption_handle
                .as_ref()
                .map(|handle| ResumptionCheckpoint {
                    session_id: session_id.clone(),
                    handle: handle.clone(),
                    resumable: true,
                    go_away_received: false,
                    time_left_ms: None,
                });

        let mut transport = Self {
            config,
            ws_sink,
            ws_stream,
            session_id,
            last_video_sent: None,
            checkpoint: initial_checkpoint,
            pending_events: VecDeque::new(),
            in_flight_tool_calls: HashSet::new(),
            realtime_input_paused: Arc::new(AtomicBool::new(false)),
        };
        transport.send_setup().await?;
        tracing::debug!(session_id = %transport.session_id, "gemini live setup sent");
        Ok(transport)
    }

    /// Returns `true` when a `toolCall` is in flight and outbound `realtimeInput` frames
    /// (`audio`, `video`, `activityStart`, `activityEnd`) are paused to prevent WS `1008` errors.
    pub fn is_realtime_input_paused(&self) -> bool {
        self.realtime_input_paused.load(Ordering::Acquire)
    }

    /// Returns a shared atomic handle reflecting whether `realtimeInput` is currently paused
    /// for an in-flight `toolCall`.
    pub fn realtime_input_pause_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.realtime_input_paused)
    }

    /// Waits up to `timeout` for the server's `setupComplete` handshake acknowledgement,
    /// surfacing immediate WebSocket close errors (`1007`/`1008`/invalid model/auth) instead
    /// of silently succeeding before the server rejects `setup`.
    pub async fn verify_setup(&mut self, timeout: Duration) -> Result<(), AudioError> {
        let ev = tokio::time::timeout(timeout, self.next_event())
            .await
            .map_err(|_| {
                AudioError::Realtime(
                    "timed out waiting for Gemini Live setupComplete handshake".to_owned(),
                )
            })??;
        match ev {
            RealtimeEvent::SessionReady { .. } => Ok(()),
            RealtimeEvent::Error { message } => Err(AudioError::Realtime(message)),
            RealtimeEvent::Closed => Err(AudioError::Realtime(
                "Gemini Live WebSocket closed before setupComplete".to_owned(),
            )),
            other => {
                self.pending_events.push_front(other);
                Ok(())
            }
        }
    }

    /// Splits this transport into a write half and a cancellation-safe read half.
    pub(crate) fn into_split(self) -> (GeminiLiveWriter, GeminiLiveReader) {
        let writer = GeminiLiveWriter {
            config: self.config,
            ws_sink: self.ws_sink,
            last_outbound: "setup",
        };
        let reader = GeminiLiveReader {
            ws_stream: self.ws_stream,
            session_id: self.session_id,
            checkpoint: self.checkpoint,
            pending_events: self.pending_events,
        };
        (writer, reader)
    }

    /// Returns the latest session resumption checkpoint (updated by `sessionResumptionUpdate` and `goAway`).
    pub const fn resumption_checkpoint(&self) -> Option<&ResumptionCheckpoint> {
        self.checkpoint.as_ref()
    }

    /// Sends a `16 kHz` `PCM16LE` audio chunk over `realtimeInput.audio`.
    ///
    /// Automatically skipped while a `toolCall` is in flight (`is_realtime_input_paused()`)
    /// to prevent Gemini Live WebSocket `1008` protocol race errors.
    pub async fn send_pcm16_chunk(&mut self, pcm16: &[i16]) -> Result<(), AudioError> {
        if self.is_realtime_input_paused() {
            return Ok(());
        }
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(pcm16));
        let payload = json!({
            "realtimeInput": {
                "audio": {
                    "mimeType": format!("audio/pcm;rate={}", self.config.input_sample_rate),
                    "data": b64,
                }
            }
        });
        self.send_json(&payload).await
    }

    /// Sends a screen/camera video frame rate-limited to `1 FPS` (`video_frame_interval_ms`).
    ///
    /// Returns `Ok(true)` if the frame was transmitted, or `Ok(false)` if skipped due to `1 FPS`
    /// pacing or because a `toolCall` is currently in flight (`is_realtime_input_paused()`).
    pub async fn send_video_frame(
        &mut self,
        mime_type: &str,
        image_bytes: &[u8],
    ) -> Result<bool, AudioError> {
        if self.is_realtime_input_paused() {
            return Ok(false);
        }
        let min_interval = Duration::from_millis(self.config.video_frame_interval_ms);
        if let Some(last) = self.last_video_sent
            && last.elapsed() < min_interval
        {
            return Ok(false);
        }
        self.send_video_frame_unchecked(mime_type, image_bytes)
            .await?;
        Ok(true)
    }

    /// Sends a screen video frame immediately (bypassing the 1 FPS idle interval, e.g. right
    /// after flushing a `toolResponse`), while still respecting the in-flight `toolCall` pause lock.
    pub async fn send_video_frame_immediate(
        &mut self,
        mime_type: &str,
        image_bytes: &[u8],
    ) -> Result<bool, AudioError> {
        if self.is_realtime_input_paused() {
            return Ok(false);
        }
        self.send_video_frame_unchecked(mime_type, image_bytes)
            .await?;
        Ok(true)
    }

    async fn send_video_frame_unchecked(
        &mut self,
        mime_type: &str,
        image_bytes: &[u8],
    ) -> Result<(), AudioError> {
        let b64 = BASE64_STANDARD.encode(image_bytes);
        let payload = json!({
            "realtimeInput": {
                "video": {
                    "mimeType": mime_type,
                    "data": b64,
                }
            }
        });
        self.send_json(&payload).await?;
        self.last_video_sent = Some(Instant::now());
        Ok(())
    }

    /// Sends one or more `toolResponse.functionResponses[]` results back to Gemini Live and
    /// immediately unpauses outbound `realtimeInput` once all in-flight tool calls have been
    /// answered.
    pub async fn send_tool_response(
        &mut self,
        responses: Vec<ToolCallResponse>,
    ) -> Result<(), AudioError> {
        let payload = build_tool_response_payload(&responses);
        self.send_json(&payload).await?;
        for resp in &responses {
            self.in_flight_tool_calls.remove(&resp.id);
        }
        if self.in_flight_tool_calls.is_empty() {
            self.realtime_input_paused.store(false, Ordering::Release);
        }
        Ok(())
    }

    /// Sends an explicit user text turn (`clientContent`) into the live session.
    pub async fn send_client_text(&mut self, text: &str) -> Result<(), AudioError> {
        let payload = json!({
            "clientContent": {
                "turns": [{
                    "role": "user",
                    "parts": [{ "text": text }]
                }],
                "turnComplete": true
            }
        });
        self.send_json(&payload).await
    }

    /// Sends an explicit `activityStart` signal to trigger `START_OF_ACTIVITY_INTERRUPTS` barge-in.
    pub async fn send_activity_start(&mut self) -> Result<(), AudioError> {
        if self.is_realtime_input_paused() {
            return Ok(());
        }
        let payload = json!({
            "realtimeInput": {
                "activityStart": {}
            }
        });
        self.send_json(&payload).await
    }

    /// Sends an explicit `activityEnd` signal at end of user speech.
    pub async fn send_activity_end(&mut self) -> Result<(), AudioError> {
        if self.is_realtime_input_paused() {
            return Ok(());
        }
        let payload = json!({
            "realtimeInput": {
                "activityEnd": {}
            }
        });
        self.send_json(&payload).await
    }

    /// Receives and decodes the next [`RealtimeEvent`] from the Gemini Live WebSocket.
    pub async fn next_event(&mut self) -> Result<RealtimeEvent, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            self.update_tool_pause_for_event(&queued);
            return Ok(queued);
        }

        loop {
            let Some(frame) = self.ws_stream.next().await else {
                self.in_flight_tool_calls.clear();
                self.realtime_input_paused.store(false, Ordering::Release);
                return Ok(RealtimeEvent::Closed);
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!("gemini live recv error: {}", sanitize_ws_error(e)))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("gemini live non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => {
                    self.ws_sink.send(Message::Pong(p)).await.map_err(|e| {
                        AudioError::Realtime(format!(
                            "gemini live pong failed: {}",
                            sanitize_ws_error(e)
                        ))
                    })?;
                    continue;
                }
                Message::Close(frame) => {
                    self.in_flight_tool_calls.clear();
                    self.realtime_input_paused.store(false, Ordering::Release);
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            });
                        }
                    }
                    return Ok(RealtimeEvent::Closed);
                }
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("gemini live invalid JSON frame: {e}"))
            })?;

            parse_gemini_server_message(
                &self.session_id,
                &mut self.checkpoint,
                &mut self.pending_events,
                &val,
            );
            // Immediately pause outbound realtimeInput if ANY toolCall landed in this frame
            // before even popping queued events, preventing WS 1008 races on multi-call frames.
            for ev in &self.pending_events {
                if let RealtimeEvent::ToolCall { call_id, .. } = ev {
                    self.in_flight_tool_calls.insert(call_id.clone());
                    self.realtime_input_paused.store(true, Ordering::Release);
                }
            }
            if let Some(ev) = self.pending_events.pop_front() {
                self.update_tool_pause_for_event(&ev);
                return Ok(ev);
            }
        }
    }

    fn update_tool_pause_for_event(&mut self, ev: &RealtimeEvent) {
        match ev {
            RealtimeEvent::ToolCall { call_id, .. } => {
                self.in_flight_tool_calls.insert(call_id.clone());
                self.realtime_input_paused.store(true, Ordering::Release);
            }
            RealtimeEvent::ToolCallCancellation { ids } => {
                for id in ids {
                    self.in_flight_tool_calls.remove(id);
                }
                if self.in_flight_tool_calls.is_empty() {
                    self.realtime_input_paused.store(false, Ordering::Release);
                }
            }
            _ => {}
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "gemini live close failed: {}",
                sanitize_ws_error(e)
            ))
        })
    }

    async fn send_setup(&mut self) -> Result<(), AudioError> {
        let payload = self.config.build_setup_payload();
        self.send_json(&payload).await
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("gemini live serialize error: {e}")))?;
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!("gemini live send error: {}", sanitize_ws_error(e)))
            })
    }
}

fn parse_gemini_server_message(
    session_id: &str,
    checkpoint: &mut Option<ResumptionCheckpoint>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    val: &Value,
) {
    if val.get("setupComplete").is_some() {
        pending_events.push_back(RealtimeEvent::SessionReady {
            session_id: Some(session_id.to_owned()),
        });
    }
    parse_gemini_resumption_and_go_away(session_id, checkpoint, pending_events, val);
    if let Some(sc) = val.get("serverContent") {
        parse_gemini_server_content(pending_events, sc);
    }
    if let Some(calls) = val
        .get("toolCall")
        .and_then(|tc| tc.get("functionCalls"))
        .and_then(Value::as_array)
    {
        for call in calls {
            let call_id = call
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
            let name = call
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let args = call.get("args").cloned().unwrap_or_else(|| json!({}));
            pending_events.push_back(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json: args.to_string(),
            });
        }
    }
    if let Some(cancel_ids) = val
        .get("toolCallCancellation")
        .and_then(|tc| tc.get("ids"))
        .and_then(Value::as_array)
    {
        let ids: Vec<String> = cancel_ids
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if !ids.is_empty() {
            pending_events.push_back(RealtimeEvent::ToolCallCancellation { ids });
        }
    }
    if let Some(err) = val.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .map_or_else(|| err.to_string(), str::to_owned);
        pending_events.push_back(RealtimeEvent::Error { message: msg });
    }
}

/// Builds the JSON `toolResponse.functionResponses[]` wire payload for Gemini Live.
pub fn build_tool_response_payload(responses: &[ToolCallResponse]) -> Value {
    let function_responses: Vec<Value> = responses
        .iter()
        .map(|r| {
            let mut obj = json!({
                "id": r.id,
                "name": r.name,
                "response": r.response,
            });
            if let Some(ref sched) = r.scheduling {
                obj["scheduling"] = json!(sched);
            }
            obj
        })
        .collect();
    json!({
        "toolResponse": {
            "functionResponses": function_responses
        }
    })
}

fn parse_gemini_resumption_and_go_away(
    session_id: &str,
    checkpoint: &mut Option<ResumptionCheckpoint>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    val: &Value,
) {
    if let Some(update) = val.get("sessionResumptionUpdate")
        && let Some(handle) = update.get("newHandle").and_then(Value::as_str)
    {
        let resumable = update
            .get("resumable")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let prev_go_away = checkpoint.as_ref().is_some_and(|c| c.go_away_received);
        let prev_time_left = checkpoint.as_ref().and_then(|c| c.time_left_ms);
        *checkpoint = Some(ResumptionCheckpoint {
            session_id: session_id.to_owned(),
            handle: handle.to_owned(),
            resumable,
            go_away_received: prev_go_away,
            time_left_ms: prev_time_left,
        });
        pending_events.push_back(RealtimeEvent::SessionResumptionUpdate {
            handle: handle.to_owned(),
            resumable,
        });
    }

    if let Some(go_away) = val.get("goAway") {
        let time_left_ms = go_away.get("timeLeft").and_then(parse_duration_ms);
        if let Some(cp) = checkpoint.as_mut() {
            cp.go_away_received = true;
            cp.time_left_ms = time_left_ms;
        }
        let handle = checkpoint.as_ref().map(|c| c.handle.clone());
        tracing::warn!(
            session_id = %session_id,
            ?time_left_ms,
            has_resumption_handle = handle.is_some(),
            "gemini live goAway received"
        );
        pending_events.push_back(RealtimeEvent::GoAway {
            time_left_ms,
            resumption_handle: handle,
        });
    }
}

fn parse_gemini_server_content(pending_events: &mut VecDeque<RealtimeEvent>, sc: &Value) {
    if sc.get("interrupted").and_then(Value::as_bool) == Some(true) {
        pending_events.push_back(RealtimeEvent::Interrupted {
            reason: "START_OF_ACTIVITY_INTERRUPTS".to_owned(),
        });
    }

    // Parse user speech transcription separately with role = "user".
    if let Some(input_tx) = sc.get("inputTranscription")
        && let Some(text) = input_tx.get("text").and_then(Value::as_str)
    {
        let finished = input_tx
            .get("finished")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        pending_events.push_back(RealtimeEvent::TranscriptDelta {
            text: text.to_owned(),
            is_final: finished,
            role: "user".to_owned(),
        });
    }

    if let Some(parts) = sc
        .get("modelTurn")
        .and_then(|m| m.get("parts"))
        .and_then(Value::as_array)
    {
        for part in parts {
            let is_thought = part
                .get("thought")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_thought && let Some(text) = part.get("text").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: text.to_owned(),
                    is_final: false,
                    role: "assistant".to_owned(),
                });
            }
            if let Some(inline) = part.get("inlineData")
                && let Some(b64) = inline.get("data").and_then(Value::as_str)
                && let Ok(pcm16_le) = BASE64_STANDARD.decode(b64)
            {
                let sr = inline
                    .get("mimeType")
                    .and_then(Value::as_str)
                    .and_then(parse_rate_from_mime)
                    .unwrap_or(SAMPLE_RATE_24K);
                pending_events.push_back(RealtimeEvent::AudioDelta {
                    pcm16_le,
                    sample_rate: sr,
                });
            }
        }
    }

    if let Some(tx) = sc
        .get("outputTranscription")
        .and_then(|o| o.get("text"))
        .and_then(Value::as_str)
    {
        let finished = sc
            .get("outputTranscription")
            .and_then(|o| o.get("finished"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        pending_events.push_back(RealtimeEvent::TranscriptDelta {
            text: tx.to_owned(),
            is_final: finished,
            role: "assistant".to_owned(),
        });
    }

    if sc.get("generationComplete").and_then(Value::as_bool) == Some(true) {
        pending_events.push_back(RealtimeEvent::GenerationComplete);
    }

    if sc.get("turnComplete").and_then(Value::as_bool) == Some(true) {
        pending_events.push_back(RealtimeEvent::TurnComplete);
    }
}

#[async_trait]
impl RealtimeTransport for GeminiLiveTransport {
    fn provider_name(&self) -> &'static str {
        "gemini_live"
    }

    async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        let pcm16 = f32_to_pcm16(pcm_frame);
        self.send_pcm16_chunk(&pcm16).await
    }
}

#[allow(clippy::unnecessary_wraps)]
fn default_openai_input_transcription_model() -> Option<String> {
    Some("gpt-4o-mini-transcribe".to_owned())
}

/// Configuration for [`OpenAiRealtimeTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct OpenAiRealtimeConfig {
    /// Realtime WebSocket URL (`wss://api.openai.com/v1/realtime?model=...` or loopback `ws://...`).
    #[zeroize(skip)]
    pub url: String,
    /// Optional Bearer API key sent in the WebSocket HTTP upgrade `Authorization` header.
    pub api_key: Option<String>,
    /// Voice preset (e.g. `"alloy"`, `"marin"`, `"cedar"`).
    #[zeroize(skip)]
    pub voice: String,
    /// Optional system instructions sent in `session.update`.
    #[zeroize(skip)]
    pub instructions: Option<String>,
    /// Maximum conversation items retained before pruning oldest items via `conversation.item.delete`.
    #[zeroize(skip)]
    pub max_context_items: usize,
    /// Optional `OpenAI` function tool declarations included in `session.update`.
    #[zeroize(skip)]
    pub tools: Vec<Value>,
    /// Whether `OpenAI` server-side VAD is enabled (default `false` when local VAD / PTT
    /// commits buffers manually, preventing `input_audio_buffer_commit_empty` collisions).
    #[serde(default)]
    #[zeroize(skip)]
    pub server_vad: bool,
    /// Transcription model for user speech (`input_audio_transcription`, default `"gpt-4o-mini-transcribe"`).
    #[serde(default = "default_openai_input_transcription_model")]
    #[zeroize(skip)]
    pub input_transcription_model: Option<String>,
}

impl OpenAiRealtimeConfig {
    /// Creates an `OpenAI` Realtime configuration for `url` with `24 kHz` `pcm16` I/O,
    /// user `input_audio_transcription`, and bounded context-window pruning.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: None,
            voice: "alloy".to_owned(),
            instructions: None,
            max_context_items: 24,
            tools: Vec::new(),
            server_vad: false,
            input_transcription_model: default_openai_input_transcription_model(),
        }
    }

    /// Sets the maximum number of retained conversation items before pruning oldest items.
    #[must_use]
    pub fn with_max_context_items(mut self, max_items: usize) -> Self {
        self.max_context_items = max_items.max(1);
        self
    }

    /// Sets an optional Bearer API key for authenticated cloud endpoints.
    #[must_use]
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.api_key = Some(api_key.into());
        self
    }

    /// Enables or disables `OpenAI` server-side VAD (`turn_detection`).
    #[must_use]
    pub const fn with_server_vad(mut self, enabled: bool) -> Self {
        self.server_vad = enabled;
        self
    }
}

#[derive(Debug, Clone)]
struct PendingToolCall {
    name: String,
    arguments: String,
}

/// Write half of a split [`OpenAiRealtimeTransport`].
pub(crate) struct OpenAiRealtimeWriter {
    ws_sink: WsSink,
}

impl OpenAiRealtimeWriter {
    pub(crate) async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        let pcm16 = f32_to_pcm16(pcm_frame);
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(&pcm16));
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.append",
            "audio": b64,
        });
        self.send_json(&msg).await
    }

    pub(crate) async fn commit_audio(&mut self, create_response: bool) -> Result<(), AudioError> {
        let commit = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.commit",
        });
        self.send_json(&commit).await?;
        if create_response {
            let create = json!({
                "event_id": Uuid::new_v4().to_string(),
                "type": "response.create",
            });
            self.send_json(&create).await?;
        }
        Ok(())
    }

    pub(crate) async fn clear_audio_buffer(&mut self) -> Result<(), AudioError> {
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.clear",
        });
        self.send_json(&msg).await
    }

    #[allow(dead_code)]
    pub(crate) async fn send_ping(&mut self, payload: Vec<u8>) -> Result<(), AudioError> {
        self.ws_sink
            .send(Message::Ping(payload.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime ping failed: {}",
                    sanitize_ws_error(e)
                ))
            })
    }

    pub(crate) async fn send_pong(&mut self, payload: Vec<u8>) -> Result<(), AudioError> {
        self.ws_sink
            .send(Message::Pong(payload.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime pong failed: {}",
                    sanitize_ws_error(e)
                ))
            })
    }

    pub(crate) async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "openai realtime close failed: {}",
                sanitize_ws_error(e)
            ))
        })
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("openai realtime serialize error: {e}")))?;
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime send error: {}",
                    sanitize_ws_error(e)
                ))
            })
    }
}

/// Read-only half of a split [`OpenAiRealtimeTransport`] (100% cancellation-safe in `tokio::select!`).
pub(crate) struct OpenAiRealtimeReader {
    ws_stream: WsSource,
    context_items: VecDeque<String>,
    pending_tool_calls: HashMap<String, PendingToolCall>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl OpenAiRealtimeReader {
    pub(crate) async fn next_inbound(&mut self) -> Result<RealtimeInbound, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            return Ok(RealtimeInbound::Event(queued));
        }

        loop {
            let Some(frame) = self.ws_stream.next().await else {
                return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime recv error: {}",
                    sanitize_ws_error(e)
                ))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("openai realtime non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => return Ok(RealtimeInbound::Ping(p.to_vec())),
                Message::Pong(p) => return Ok(RealtimeInbound::Pong(p.to_vec())),
                Message::Close(frame) => {
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeInbound::Event(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            }));
                        }
                    }
                    return Ok(RealtimeInbound::Event(RealtimeEvent::Closed));
                }
                Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("openai realtime invalid JSON frame: {e}"))
            })?;

            parse_openai_server_event(
                &mut self.context_items,
                &mut self.pending_tool_calls,
                &mut self.pending_events,
                &val,
            );
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(RealtimeInbound::Event(ev));
            }
        }
    }
}

/// Full-duplex `OpenAI Realtime` WebSocket transport implementing `session.update`, `24 kHz`
/// `PCM16LE` input audio append/commit/truncate on barge-in, streaming tool-call events, and
/// context-window item pruning.
pub struct OpenAiRealtimeTransport {
    config: OpenAiRealtimeConfig,
    ws_sink: WsSink,
    ws_stream: WsSource,
    context_items: VecDeque<String>,
    pending_tool_calls: HashMap<String, PendingToolCall>,
    pending_events: VecDeque<RealtimeEvent>,
}

impl OpenAiRealtimeTransport {
    /// Connects to the `OpenAI` Realtime WebSocket endpoint and sends `session.update`.
    pub async fn connect(config: OpenAiRealtimeConfig) -> Result<Self, AudioError> {
        let mut request = config.url.as_str().into_client_request().map_err(|e| {
            AudioError::Realtime(format!(
                "openai realtime invalid request URL: {}",
                sanitize_ws_error(e)
            ))
        })?;
        request
            .headers_mut()
            .insert("OpenAI-Beta", HeaderValue::from_static("realtime=v1"));
        if let Some(ref key) = config.api_key {
            let val = HeaderValue::from_str(&format!("Bearer {key}")).map_err(|e| {
                AudioError::InvalidConfig(format!("invalid bearer header value: {e}"))
            })?;
            request.headers_mut().insert("Authorization", val);
        }

        let (ws, _resp) = connect_async(request).await.map_err(|e| {
            AudioError::Realtime(format!(
                "openai realtime websocket connect failed: {}",
                sanitize_ws_error(e)
            ))
        })?;
        let (ws_sink, ws_stream) = ws.split();

        let mut transport = Self {
            config,
            ws_sink,
            ws_stream,
            context_items: VecDeque::new(),
            pending_tool_calls: HashMap::new(),
            pending_events: VecDeque::new(),
        };
        transport.send_session_update().await?;
        Ok(transport)
    }

    /// Waits up to `timeout` for the server's `setupComplete` handshake acknowledgement,
    /// surfacing immediate WebSocket close errors (`1007`/`1008`/invalid model/auth) instead
    /// of silently succeeding before the server rejects `setup`.
    pub async fn verify_setup(&mut self, timeout: Duration) -> Result<(), AudioError> {
        let ev = tokio::time::timeout(timeout, self.next_event())
            .await
            .map_err(|_| {
                AudioError::Realtime(
                    "timed out waiting for Gemini Live setupComplete handshake".to_owned(),
                )
            })??;
        match ev {
            RealtimeEvent::SessionReady { .. } => Ok(()),
            RealtimeEvent::Error { message } => Err(AudioError::Realtime(message)),
            RealtimeEvent::Closed => Err(AudioError::Realtime(
                "Gemini Live WebSocket closed before setupComplete".to_owned(),
            )),
            other => {
                self.pending_events.push_front(other);
                Ok(())
            }
        }
    }

    /// Splits this transport into a write half and a cancellation-safe read half.
    pub(crate) fn into_split(self) -> (OpenAiRealtimeWriter, OpenAiRealtimeReader) {
        let writer = OpenAiRealtimeWriter {
            ws_sink: self.ws_sink,
        };
        let reader = OpenAiRealtimeReader {
            ws_stream: self.ws_stream,
            context_items: self.context_items,
            pending_tool_calls: self.pending_tool_calls,
            pending_events: self.pending_events,
        };
        (writer, reader)
    }

    /// Sends `session.update` configuring `24 kHz` `pcm16` audio, user input transcription,
    /// voice, turn detection (null when local VAD drives manual commits), and tools.
    pub async fn send_session_update(&mut self) -> Result<(), AudioError> {
        let turn_detection = if self.config.server_vad {
            json!({
                "type": "server_vad",
                "create_response": true,
                "interrupt_response": true,
            })
        } else {
            Value::Null
        };

        let mut session = json!({
            "modalities": ["audio", "text"],
            "voice": self.config.voice,
            "input_audio_format": "pcm16",
            "output_audio_format": "pcm16",
            "turn_detection": turn_detection,
            "tools": self.config.tools,
        });
        if let Some(ref model) = self.config.input_transcription_model {
            session["input_audio_transcription"] = json!({ "model": model });
        }
        if let Some(ref instructions) = self.config.instructions {
            session["instructions"] = json!(instructions);
        }
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "session.update",
            "session": session,
        });
        self.send_json(&msg).await
    }

    /// Appends a `24 kHz` `PCM16LE` chunk via `input_audio_buffer.append`.
    pub async fn append_audio_pcm16(&mut self, pcm16: &[i16]) -> Result<(), AudioError> {
        let b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(pcm16));
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.append",
            "audio": b64,
        });
        self.send_json(&msg).await
    }

    /// Commits the buffered `24 kHz` input audio (`input_audio_buffer.commit`) and optionally
    /// triggers `response.create`.
    pub async fn commit_audio(&mut self, create_response: bool) -> Result<(), AudioError> {
        let commit = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.commit",
        });
        self.send_json(&commit).await?;
        if create_response {
            let create = json!({
                "event_id": Uuid::new_v4().to_string(),
                "type": "response.create",
            });
            self.send_json(&create).await?;
        }
        Ok(())
    }

    /// Clears the pending input audio buffer (`input_audio_buffer.clear`).
    pub async fn clear_audio_buffer(&mut self) -> Result<(), AudioError> {
        let msg = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "input_audio_buffer.clear",
        });
        self.send_json(&msg).await
    }

    /// Cancels the active response and truncates server-side assistant audio at `audio_end_ms`
    /// on user barge-in (`response.cancel` + `conversation.item.truncate`).
    pub async fn truncate_on_barge_in(
        &mut self,
        item_id: &str,
        content_index: u32,
        audio_end_ms: u64,
    ) -> Result<(), AudioError> {
        let cancel = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "response.cancel",
        });
        self.send_json(&cancel).await?;

        let truncate = json!({
            "event_id": Uuid::new_v4().to_string(),
            "type": "conversation.item.truncate",
            "item_id": item_id,
            "content_index": content_index,
            "audio_end_ms": audio_end_ms,
        });
        self.send_json(&truncate).await
    }

    /// Records a conversation item ID into the tracked context window.
    pub fn track_context_item(&mut self, item_id: impl Into<String>) {
        let id = item_id.into();
        if !self.context_items.iter().any(|existing| existing == &id) {
            self.context_items.push_back(id);
        }
    }

    /// Returns the number of tracked conversation items currently in the context window.
    pub fn tracked_context_len(&self) -> usize {
        self.context_items.len()
    }

    /// Prunes oldest conversation items exceeding `config.max_context_items` by issuing
    /// `conversation.item.delete` events over the WebSocket.
    pub async fn prune_context_window(&mut self) -> Result<Vec<String>, AudioError> {
        let mut pruned = Vec::new();
        while self.context_items.len() > self.config.max_context_items {
            let Some(oldest) = self.context_items.pop_front() else {
                break;
            };
            let delete = json!({
                "event_id": Uuid::new_v4().to_string(),
                "type": "conversation.item.delete",
                "item_id": oldest,
            });
            self.send_json(&delete).await?;
            pruned.push(oldest);
        }
        Ok(pruned)
    }

    /// Receives and decodes the next [`RealtimeEvent`] from the `OpenAI` Realtime WebSocket.
    pub async fn next_event(&mut self) -> Result<RealtimeEvent, AudioError> {
        if let Some(queued) = self.pending_events.pop_front() {
            return Ok(queued);
        }

        loop {
            let Some(frame) = self.ws_stream.next().await else {
                return Ok(RealtimeEvent::Closed);
            };
            let msg = frame.map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime recv error: {}",
                    sanitize_ws_error(e)
                ))
            })?;

            let text = match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|e| {
                    AudioError::Realtime(format!("openai realtime non-utf8 binary frame: {e}"))
                })?,
                Message::Ping(p) => {
                    self.ws_sink.send(Message::Pong(p)).await.map_err(|e| {
                        AudioError::Realtime(format!(
                            "openai realtime pong failed: {}",
                            sanitize_ws_error(e)
                        ))
                    })?;
                    continue;
                }
                Message::Close(frame) => {
                    if let Some(cf) = frame {
                        let code: u16 = cf.code.into();
                        let reason = sanitize_ws_error(cf.reason.as_str());
                        if code != 1000 && code != 1001 {
                            return Ok(RealtimeEvent::Error {
                                message: format!("Gemini Live WebSocket closed ({code}): {reason}"),
                            });
                        }
                    }
                    return Ok(RealtimeEvent::Closed);
                }
                Message::Pong(_) | Message::Frame(_) => continue,
            };

            let val: Value = serde_json::from_str(&text).map_err(|e| {
                AudioError::Realtime(format!("openai realtime invalid JSON frame: {e}"))
            })?;

            parse_openai_server_event(
                &mut self.context_items,
                &mut self.pending_tool_calls,
                &mut self.pending_events,
                &val,
            );
            if let Some(ev) = self.pending_events.pop_front() {
                return Ok(ev);
            }
        }
    }

    /// Gracefully closes the WebSocket connection.
    pub async fn close(&mut self) -> Result<(), AudioError> {
        self.ws_sink.close().await.map_err(|e| {
            AudioError::Realtime(format!(
                "openai realtime close failed: {}",
                sanitize_ws_error(e)
            ))
        })
    }

    async fn send_json(&mut self, value: &Value) -> Result<(), AudioError> {
        let text = serde_json::to_string(value)
            .map_err(|e| AudioError::Realtime(format!("openai realtime serialize error: {e}")))?;
        self.ws_sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| {
                AudioError::Realtime(format!(
                    "openai realtime send error: {}",
                    sanitize_ws_error(e)
                ))
            })
    }
}

fn parse_openai_server_event(
    context_items: &mut VecDeque<String>,
    pending_tool_calls: &mut HashMap<String, PendingToolCall>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    val: &Value,
) {
    let event_type = val.get("type").and_then(Value::as_str).unwrap_or("");
    match event_type {
        "session.created" | "session.updated" => {
            let session_id = val
                .get("session")
                .and_then(|s| s.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            pending_events.push_back(RealtimeEvent::SessionReady { session_id });
        }
        "conversation.item.created" => {
            if let Some(id) = val
                .get("item")
                .and_then(|i| i.get("id"))
                .and_then(Value::as_str)
                && !context_items.iter().any(|existing| existing == id)
            {
                context_items.push_back(id.to_owned());
            }
        }
        "conversation.item.input_audio_transcription.delta" => {
            if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: delta.to_owned(),
                    is_final: false,
                    role: "user".to_owned(),
                });
            }
        }
        "conversation.item.input_audio_transcription.completed" => {
            if let Some(transcript) = val.get("transcript").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: transcript.to_owned(),
                    is_final: true,
                    role: "user".to_owned(),
                });
            }
        }
        "response.output_item.added"
        | "response.function_call_arguments.delta"
        | "response.function_call_arguments.done" => {
            parse_openai_tool_call_event(
                context_items,
                pending_tool_calls,
                pending_events,
                event_type,
                val,
            );
        }
        "response.audio.delta" => {
            if let Some(b64) = val.get("delta").and_then(Value::as_str)
                && let Ok(pcm16_le) = BASE64_STANDARD.decode(b64)
            {
                pending_events.push_back(RealtimeEvent::AudioDelta {
                    pcm16_le,
                    sample_rate: SAMPLE_RATE_24K,
                });
            }
        }
        "response.audio_transcript.delta" => {
            if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: delta.to_owned(),
                    is_final: false,
                    role: "assistant".to_owned(),
                });
            }
        }
        "response.audio_transcript.done" => {
            if let Some(transcript) = val.get("transcript").and_then(Value::as_str) {
                pending_events.push_back(RealtimeEvent::TranscriptDelta {
                    text: transcript.to_owned(),
                    is_final: true,
                    role: "assistant".to_owned(),
                });
            }
        }
        "input_audio_buffer.speech_started" => {
            pending_events.push_back(RealtimeEvent::Interrupted {
                reason: "input_audio_buffer.speech_started".to_owned(),
            });
        }
        "response.done" => {
            pending_events.push_back(RealtimeEvent::TurnComplete);
        }
        "error" => {
            let msg = val
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map_or_else(|| val.to_string(), str::to_owned);
            pending_events.push_back(RealtimeEvent::Error { message: msg });
        }
        _ => {}
    }
}

fn parse_openai_tool_call_event(
    context_items: &mut VecDeque<String>,
    pending_tool_calls: &mut HashMap<String, PendingToolCall>,
    pending_events: &mut VecDeque<RealtimeEvent>,
    event_type: &str,
    val: &Value,
) {
    match event_type {
        "response.output_item.added" => {
            if let Some(item) = val.get("item") {
                if let Some(id) = item.get("id").and_then(Value::as_str)
                    && !context_items.iter().any(|existing| existing == id)
                {
                    context_items.push_back(id.to_owned());
                }
                if item.get("type").and_then(Value::as_str) == Some("function_call") {
                    let call_id = item
                        .get("call_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    if !call_id.is_empty() {
                        pending_tool_calls.insert(
                            call_id,
                            PendingToolCall {
                                name,
                                arguments: String::new(),
                            },
                        );
                    }
                }
            }
        }
        "response.function_call_arguments.delta" => {
            let call_id = val
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let delta = val
                .get("delta")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let name = val.get("name").and_then(Value::as_str).map(str::to_owned);
            let entry = pending_tool_calls
                .entry(call_id.clone())
                .or_insert_with(|| PendingToolCall {
                    name: name.clone().unwrap_or_else(|| "unknown".to_owned()),
                    arguments: String::new(),
                });
            if let Some(n) = name {
                entry.name = n;
            }
            entry.arguments.push_str(&delta);
            pending_events.push_back(RealtimeEvent::ToolCallDelta {
                call_id,
                name: entry.name.clone(),
                arguments_delta: delta,
            });
        }
        "response.function_call_arguments.done" => {
            let call_id = val
                .get("call_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let prev = pending_tool_calls.remove(&call_id);
            let name = val
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| prev.as_ref().map(|p| p.name.clone()))
                .unwrap_or_else(|| "unknown".to_owned());
            let arguments_json = val
                .get("arguments")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| prev.map(|p| p.arguments))
                .unwrap_or_else(|| "{}".to_owned());
            pending_events.push_back(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            });
        }
        _ => {}
    }
}

#[async_trait]
impl RealtimeTransport for OpenAiRealtimeTransport {
    fn provider_name(&self) -> &'static str {
        "openai_realtime"
    }

    async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError> {
        let pcm16 = f32_to_pcm16(pcm_frame);
        self.append_audio_pcm16(&pcm16).await
    }
}

fn parse_duration_ms(val: &Value) -> Option<u64> {
    if let Some(ms) = val.as_u64() {
        return Some(ms);
    }
    let s = val.as_str()?.trim();
    if let Some(ms_str) = s.strip_suffix("ms") {
        return ms_str.trim().parse::<u64>().ok();
    }
    if let Some(sec_str) = s.strip_suffix('s') {
        let secs = sec_str.trim().parse::<f64>().ok()?;
        if secs.is_finite() && secs >= 0.0 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            return Some((secs * 1000.0).round() as u64);
        }
    }
    s.parse::<u64>().ok()
}

fn parse_rate_from_mime(mime: &str) -> Option<u32> {
    for part in mime.split(';') {
        if let Some(rate_str) = part.trim().strip_prefix("rate=")
            && let Ok(rate) = rate_str.trim().parse::<u32>()
        {
            return Some(rate);
        }
    }
    None
}
