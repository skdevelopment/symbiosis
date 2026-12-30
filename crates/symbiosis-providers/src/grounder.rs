//! Pluggable dedicated screen-trained GUI grounding layer (`GuiGrounder` trait, zero `unsafe`).
//!
//! Resolves natural-language UI target descriptions (e.g. `"Symbiosis agent in Orca left sidebar"`,
//! `"Write button in Thunderbird"`, `"Search bar in Discord"`) against a redacted active-monitor
//! JPEG screenshot into global multi-monitor desktop pixel coordinates `(x, y)`.
//!
//! Five pluggable backends behind one unified `[grounder]` config:
//! 1. [`AutoCascadeGrounder`]: Tier A (`< 5 ms` native OS A11y match) -> Tier B (Local GPU
//!    `llama-server` running `Dexter-1-0.8B` / `Holo-3.1-0.8B`) -> Tier C (configured cloud
//!    Computer Use / fast vision grounder) -> clean fallback error for caller-supplied `(x, y)`.
//! 2. [`LocalLlamaGrounder`]: OpenAI-compatible loopback `llama-server` (`Dexter-1-0.8B`,
//!    `Holo-3.1-0.8B`, `Open-Skydive-Reflex-4B`) with structured JSON schema + flexible parser
//!    for `{"x","y"}`, `(x, y)`, `<point>x y</point>`, and `[x1, y1, x2, y2]` box centers.
//! 3. [`GeminiComputerUseGrounder`]: Google Gemini Computer Use / fast vision grounder via
//!    `x-goog-api-key` header (zero-SDK pooled HTTPS).
//! 4. [`OpenAiComputerUseGrounder`]: `OpenAI` vision grounding via `Authorization: Bearer`.
//! 5. [`ClaudeComputerUseGrounder`]: Anthropic Messages vision grounding via `x-api-key`.
//! 6. [`OpenRouterGuiGrounder`]: `OpenRouter` hosted screen-trained grounding models
//!    (`Holo-3.1-9B`, `UI-TARS-1.5-7B`, `Fara-7B`, `GroundNext-7B`).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use symbiosis_protocol::{ControlNode, ControlRole, Point, Rect};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::ProviderError;
use crate::anthropic::ANTHROPIC_VERSION;
use crate::http::{HttpTransport, HttpTransportConfig, ProviderSecret};

/// Default loopback `llama-server` URL for local GPU grounding (`Dexter-1-0.8B` / `Holo-3.1-0.8B`).
pub const DEFAULT_LOCAL_LLAMA_URL: &str = "http://127.0.0.1:8090";

/// Default local GPU grounding model label.
pub const DEFAULT_LOCAL_LLAMA_MODEL: &str = "Dexter-1-0.8B";

/// Copy-paste command for starting local GPU `llama-server` with `Dexter-1-0.8B`.
pub const DEFAULT_LOCAL_LLAMA_SETUP_COMMAND: &str =
    "llama-server -hf SteelmanLabs/Dexter-1-0.8B-GGUF --port 8090 -ngl 99";

/// Default Gemini grounding model (verified live `7–9 px` `box_2d` accuracy on ultrawide & cropped windows).
pub const DEFAULT_GEMINI_GROUNDER_MODEL: &str = "gemini-3.5-flash";

/// Secondary Gemini fallback model when the primary model returns HTTP 404/503.
pub const FALLBACK_GEMINI_GROUNDER_MODEL: &str = "gemini-3.5-flash-lite";

/// Default `OpenAI` vision grounding model.
pub const DEFAULT_OPENAI_GROUNDER_MODEL: &str = "gpt-4.1-mini";

/// Default Anthropic vision grounding model.
pub const DEFAULT_CLAUDE_GROUNDER_MODEL: &str = "claude-sonnet-4-6";

/// Default `OpenRouter` hosted screen-trained grounding model.
pub const DEFAULT_OPENROUTER_GROUNDER_MODEL: &str = "bytedance/ui-tars-1.5-7b";

/// Default bounded timeout for any single grounder request (`4500 ms`, giving generous
/// headroom over typical `1.8–3.5 s` cloud vision grounding without spurious timeouts).
pub const DEFAULT_GROUNDER_TIMEOUT_MS: u64 = 4_500;

/// Legacy v0.1 default grounder timeout (`2500 ms`) automatically upgraded for cloud
/// grounders when loaded unchanged from older user configs.
pub const LEGACY_DEFAULT_GROUNDER_TIMEOUT_MS: u64 = 2_500;

/// Maximum configurable grounder timeout (`10000 ms`).
pub const MAX_GROUNDER_TIMEOUT_MS: u64 = 10_000;

/// Health probe timeout for local `llama-server` (`300 ms`).
pub const LOCAL_LLAMA_HEALTH_TIMEOUT_MS: u64 = 300;

/// Cache TTL for local `llama-server` reachability probe inside [`AutoCascadeGrounder`].
const LOCAL_PROBE_CACHE_TTL: Duration = Duration::from_secs(5);

/// Preset metadata for popular hosted screen-trained grounding models on `OpenRouter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRouterGrounderPreset {
    pub id: String,
    pub label: String,
    pub description: String,
}

/// Returns curated `OpenRouter` presets for hosted screen-trained GUI grounding models.
pub fn openrouter_gui_grounder_presets() -> Vec<OpenRouterGrounderPreset> {
    vec![
        OpenRouterGrounderPreset {
            id: "bytedance/ui-tars-1.5-7b".to_owned(),
            label: "UI-TARS 1.5 7B".to_owned(),
            description: "ByteDance screen-trained GUI grounding model".to_owned(),
        },
        OpenRouterGrounderPreset {
            id: "hcompany/holo-3.1-9b".to_owned(),
            label: "Holo 3.1 9B".to_owned(),
            description: "High-precision desktop & web UI localizer".to_owned(),
        },
        OpenRouterGrounderPreset {
            id: "microsoft/fara-7b".to_owned(),
            label: "Fara 7B".to_owned(),
            description: "Compact computer-use grounding model".to_owned(),
        },
        OpenRouterGrounderPreset {
            id: "groundnext/groundnext-7b".to_owned(),
            label: "GroundNext 7B".to_owned(),
            description: "Dedicated dense-screen UI element localizer".to_owned(),
        },
        OpenRouterGrounderPreset {
            id: "qwen/qwen2.5-vl-72b-instruct".to_owned(),
            label: "Qwen2.5-VL 72B".to_owned(),
            description: "Large vision-language fallback on OpenRouter".to_owned(),
        },
    ]
}

/// Lightweight OS Accessibility hint passed to [`GuiGrounder`] for `< 5 ms` Tier-A matching
/// and safety/password verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yHint {
    pub id: String,
    pub role: String,
    pub label: String,
    pub bounds: Rect,
    pub enabled: bool,
    pub is_password: bool,
}

impl From<&ControlNode> for A11yHint {
    fn from(node: &ControlNode) -> Self {
        Self {
            id: node.id.clone(),
            role: format!("{:?}", node.role),
            label: node.label.clone(),
            bounds: node.bounds,
            enabled: node.enabled,
            is_password: node.is_password || node.role == ControlRole::PasswordField,
        }
    }
}

/// Input request submitted to any [`GuiGrounder`] backend.
#[derive(Debug, Clone)]
pub struct GroundingRequest<'a> {
    pub target_description: &'a str,
    pub jpeg_frame: &'a [u8],
    pub image_width: u32,
    pub image_height: u32,
    pub monitor_origin_x: i32,
    pub monitor_origin_y: i32,
    pub monitor_width: u32,
    pub monitor_height: u32,
    pub a11y_candidates: &'a [A11yHint],
}

/// Pixel-accurate grounding output mapped into global multi-monitor desktop space.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundingResult {
    /// Global desktop X pixel (`monitor_origin_x + local_x`).
    pub x: i32,
    /// Global desktop Y pixel (`monitor_origin_y + local_y`).
    pub y: i32,
    /// Normalized `0..=1000` horizontal position within the captured monitor.
    pub normalized_x: u16,
    /// Normalized `0..=1000` vertical position within the captured monitor.
    pub normalized_y: u16,
    pub confidence: f32,
    pub backend: String,
    pub latency_ms: f64,
}

/// Errors emitted by [`GuiGrounder`] implementations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GrounderError {
    #[error("grounder backend '{0}' is not configured")]
    NotConfigured(String),
    #[error("grounder backend unavailable: {0}")]
    Unavailable(String),
    #[error("grounder '{backend}' timed out after {timeout_ms} ms")]
    Timeout { backend: String, timeout_ms: u64 },
    #[error("grounder returned invalid coordinates: {0}")]
    InvalidResponse(String),
    #[error("grounder HTTP {status}: {message}")]
    HttpStatus { status: u16, message: String },
    #[error("grounder transport error: {0}")]
    Transport(String),
    #[error("grounder refused password control '{0}'")]
    PasswordTargetForbidden(String),
    #[error("negation guard refused grounding '{target}' onto opposite control '{matched}'")]
    NegationMismatch { target: String, matched: String },
}

impl From<ProviderError> for GrounderError {
    fn from(err: ProviderError) -> Self {
        match err {
            ProviderError::NotConfigured(s) => Self::NotConfigured(s),
            ProviderError::HttpStatus { status, message } => Self::HttpStatus { status, message },
            ProviderError::InvalidResponse(s) => Self::InvalidResponse(s),
            other => Self::Transport(other.to_string()),
        }
    }
}

/// Pluggable async GUI grounder trait implemented by local GPU and cloud backends.
#[async_trait]
pub trait GuiGrounder: Send + Sync {
    /// Short identifier for this backend (e.g. `"auto"`, `"local_llama"`, `"gemini_computer_use"`).
    fn backend_name(&self) -> &str;

    /// Resolves `req.target_description` against `req.jpeg_frame` (and `req.a11y_candidates`)
    /// into global multi-monitor desktop coordinates.
    async fn ground(&self, req: &GroundingRequest<'_>) -> Result<GroundingResult, GrounderError>;
}

/// Live health probe result for local `llama-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalLlamaHealth {
    pub reachable: bool,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_model: Option<String>,
    pub status_label: String,
    pub setup_command: String,
}

/// Probes a local `llama-server` (`GET /health` + `GET /v1/models`) within `timeout_ms`
/// (default `300 ms`) without ever blocking or leaking credentials.
pub async fn probe_local_llama_health(url: &str, timeout_ms: u64) -> LocalLlamaHealth {
    let trimmed = url.trim().trim_end_matches('/').to_owned();
    let effective_url = if trimmed.is_empty() {
        DEFAULT_LOCAL_LLAMA_URL.to_owned()
    } else {
        trimmed
    };
    let timeout = Duration::from_millis(timeout_ms.clamp(50, 2_000));
    let http_cfg = HttpTransportConfig {
        connect_timeout: timeout,
        request_timeout: timeout,
        ..HttpTransportConfig::default()
    };

    let Ok(transport) = HttpTransport::with_config(&effective_url, &http_cfg) else {
        return LocalLlamaHealth {
            reachable: false,
            url: effective_url,
            loaded_model: None,
            status_label: "Not running".to_owned(),
            setup_command: DEFAULT_LOCAL_LLAMA_SETUP_COMMAND.to_owned(),
        };
    };

    let models_res = transport.get_text("/v1/models", &[], Some(timeout)).await;
    if let Ok(body) = models_res {
        let model_name = extract_llama_model_name(&body);
        let status_label = match model_name.as_deref() {
            Some(m) => format!("Ready: {m}"),
            None => "Ready (local llama-server)".to_owned(),
        };
        return LocalLlamaHealth {
            reachable: true,
            url: effective_url,
            loaded_model: model_name,
            status_label,
            setup_command: DEFAULT_LOCAL_LLAMA_SETUP_COMMAND.to_owned(),
        };
    }

    if let Ok(health_body) = transport.get_text("/health", &[], Some(timeout)).await {
        let ok = serde_json::from_str::<Value>(&health_body)
            .ok()
            .and_then(|v| {
                v.get("status")
                    .and_then(Value::as_str)
                    .map(|s| s.eq_ignore_ascii_case("ok"))
            })
            .unwrap_or(true);
        if ok {
            return LocalLlamaHealth {
                reachable: true,
                url: effective_url,
                loaded_model: None,
                status_label: "Ready (local llama-server)".to_owned(),
                setup_command: DEFAULT_LOCAL_LLAMA_SETUP_COMMAND.to_owned(),
            };
        }
    }

    LocalLlamaHealth {
        reachable: false,
        url: effective_url,
        loaded_model: None,
        status_label: "Not running".to_owned(),
        setup_command: DEFAULT_LOCAL_LLAMA_SETUP_COMMAND.to_owned(),
    }
}

fn extract_llama_model_name(raw_json: &str) -> Option<String> {
    let val: Value = serde_json::from_str(raw_json).ok()?;
    let id = val
        .pointer("/data/0/id")
        .or_else(|| val.pointer("/models/0/name"))
        .or_else(|| val.pointer("/models/0/model"))
        .and_then(Value::as_str)?
        .trim();
    if id.is_empty() {
        return None;
    }
    // Strip path prefix if llama-server reports a local GGUF path.
    let short = id.rsplit(['/', '\\']).next().unwrap_or(id);
    Some(short.to_owned())
}

// ============================================================================
// Coordinate Space & Flexible Multi-Model Response Parser
// ============================================================================

/// Coordinate space reported or inferred from a grounder model's response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordSpace {
    Normalized1000,
    Pixel,
}

/// Intermediate coordinate parsed from a model response before mapping to global desktop pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ParsedCoord {
    pub x: f64,
    pub y: f64,
    pub space: CoordSpace,
    pub confidence: f32,
}

/// Parses coordinates emitted by `Dexter-1`, `Holo-3.1`, `Qwen-VL`, `UI-TARS`, `Gemini`,
/// `OpenAI`, `Claude`, or `OpenRouter` models:
/// - Structured JSON: `{"x": 40, "y": 217, "coord_space": "normalized_1000"|"pixel", "confidence": 0.95}`
/// - Point arrays in JSON: `{"point": [x, y]}` / `{"coordinate": [x, y]}`
/// - Box arrays in JSON: `{"box_2d": [ymin, xmin, ymax, xmax]}` / `{"bbox": [x1, y1, x2, y2]}`
/// - XML point tags: `<point>40 217</point>` / `<point x="40" y="217"/>`
/// - Raw 4-number bounding box: `[x1, y1, x2, y2]` (computes center)
/// - Raw tuple / call syntax: `(40, 217)` / `click(40, 217)` / `click_at(40, 217)`
pub fn parse_grounding_coords(
    raw: &str,
    image_width: u32,
    image_height: u32,
) -> Result<ParsedCoord, GrounderError> {
    let cleaned = strip_markdown_fences(raw);
    if cleaned.is_empty() {
        return Err(GrounderError::InvalidResponse(
            "empty grounding response".to_owned(),
        ));
    }

    // 1. Try direct JSON object / array or first embedded `{ ... }` JSON object.
    if let Some(parsed) = try_parse_json_coords(&cleaned, image_width, image_height) {
        return Ok(parsed);
    }
    if let Some(obj_slice) = extract_first_json_object(&cleaned)
        && let Some(parsed) = try_parse_json_coords(obj_slice, image_width, image_height)
    {
        return Ok(parsed);
    }

    // 2. Try `<point>x y</point>` or `<point x="..." y="..."/>` (Holo-3.1 / Qwen-VL / Molmo).
    if let Some(parsed) = try_parse_point_tag(&cleaned, image_width, image_height) {
        return Ok(parsed);
    }

    // 3. Try `[x1, y1, x2, y2]` box center or `[x, y]` array.
    if let Some(parsed) = try_parse_bracket_coords(&cleaned, image_width, image_height) {
        return Ok(parsed);
    }

    // 4. Try `(x, y)` tuple or `click(x, y)` / `click_at(x, y)`.
    if let Some(parsed) = try_parse_paren_coords(&cleaned, image_width, image_height) {
        return Ok(parsed);
    }

    Err(GrounderError::InvalidResponse(format!(
        "could not parse coordinates from grounder output: {}",
        truncate_preview(&cleaned, 160)
    )))
}

/// Maps a [`ParsedCoord`] into global multi-monitor desktop pixel coordinates and normalized
/// `0..=1000` monitor coordinates.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
pub fn map_parsed_coord_to_result(
    parsed: ParsedCoord,
    req: &GroundingRequest<'_>,
    backend: impl Into<String>,
    latency_ms: f64,
) -> GroundingResult {
    let mon_w = req.monitor_width.max(1);
    let mon_h = req.monitor_height.max(1);
    let img_w = req.image_width.max(1);
    let img_h = req.image_height.max(1);

    let (norm_x, norm_y, local_x, local_y) = match parsed.space {
        CoordSpace::Normalized1000 => {
            let nx = parsed.x.round().clamp(0.0, 1000.0) as u16;
            let ny = parsed.y.round().clamp(0.0, 1000.0) as u16;
            let lx = ((i64::from(nx) * (i64::from(mon_w) - 1)) + 500) / 1000;
            let ly = ((i64::from(ny) * (i64::from(mon_h) - 1)) + 500) / 1000;
            (
                nx,
                ny,
                i32::try_from(lx.clamp(0, i64::from(mon_w) - 1)).unwrap_or(0),
                i32::try_from(ly.clamp(0, i64::from(mon_h) - 1)).unwrap_or(0),
            )
        }
        CoordSpace::Pixel => {
            let max_img_x = f64::from(img_w.saturating_sub(1)).max(1.0);
            let max_img_y = f64::from(img_h.saturating_sub(1)).max(1.0);
            let fx = (parsed.x / max_img_x).clamp(0.0, 1.0);
            let fy = (parsed.y / max_img_y).clamp(0.0, 1.0);
            let nx = (fx * 1000.0).round().clamp(0.0, 1000.0) as u16;
            let ny = (fy * 1000.0).round().clamp(0.0, 1000.0) as u16;
            let lx = (fx * f64::from(mon_w.saturating_sub(1)))
                .round()
                .clamp(0.0, f64::from(mon_w.saturating_sub(1))) as i32;
            let ly = (fy * f64::from(mon_h.saturating_sub(1)))
                .round()
                .clamp(0.0, f64::from(mon_h.saturating_sub(1))) as i32;
            (nx, ny, lx, ly)
        }
    };

    GroundingResult {
        x: req.monitor_origin_x.saturating_add(local_x),
        y: req.monitor_origin_y.saturating_add(local_y),
        normalized_x: norm_x,
        normalized_y: norm_y,
        confidence: parsed.confidence.clamp(0.0, 1.0),
        backend: backend.into(),
        latency_ms,
    }
}

fn infer_coord_space(
    x: f64,
    y: f64,
    explicit: Option<&str>,
    image_width: u32,
    image_height: u32,
) -> (f64, f64, CoordSpace) {
    if let Some(raw_space) = explicit {
        let lower = raw_space.trim().to_ascii_lowercase();
        if lower.contains("pixel") || lower == "px" || lower == "absolute" {
            return (x, y, CoordSpace::Pixel);
        }
        if lower.contains("norm") || lower.contains("1000") {
            if (0.0..=1.0).contains(&x)
                && (0.0..=1.0).contains(&y)
                && (x.fract() != 0.0 || y.fract() != 0.0)
            {
                return (x * 1000.0, y * 1000.0, CoordSpace::Normalized1000);
            }
            return (x, y, CoordSpace::Normalized1000);
        }
    }

    // Values strictly > 1000 are guaranteed pixel coordinates.
    if x > 1000.0 || y > 1000.0 {
        let _ = (image_width, image_height);
        return (x, y, CoordSpace::Pixel);
    }

    // Unit-interval decimals like (0.125, 0.48) -> scale to 0..1000.
    if (0.0..=1.0).contains(&x)
        && (0.0..=1.0).contains(&y)
        && (x.fract() != 0.0 || y.fract() != 0.0)
    {
        return (x * 1000.0, y * 1000.0, CoordSpace::Normalized1000);
    }

    (x, y, CoordSpace::Normalized1000)
}

fn try_parse_json_coords(raw: &str, image_width: u32, image_height: u32) -> Option<ParsedCoord> {
    let val: Value = serde_json::from_str(raw).ok()?;
    extract_coords_from_json_value(&val, image_width, image_height)
}

fn extract_coords_from_json_value(
    val: &Value,
    image_width: u32,
    image_height: u32,
) -> Option<ParsedCoord> {
    if let Some(arr) = val.as_array() {
        return coords_from_number_array(arr, None, 0.88, image_width, image_height, false);
    }
    let obj = val.as_object()?;
    let explicit_space = obj.get("coord_space").and_then(Value::as_str);
    #[allow(clippy::cast_possible_truncation)]
    let confidence = obj
        .get("confidence")
        .and_then(Value::as_f64)
        .map_or(0.9, |c| c as f32);

    // Direct {"x": ..., "y": ...}
    if let (Some(x), Some(y)) = (
        obj.get("x").and_then(Value::as_f64),
        obj.get("y").and_then(Value::as_f64),
    ) {
        let (mx, my, space) = infer_coord_space(x, y, explicit_space, image_width, image_height);
        return Some(ParsedCoord {
            x: mx,
            y: my,
            space,
            confidence,
        });
    }

    // Nested {"point": [x, y]} / {"coordinate": [x, y]} / {"coordinates": [x, y]}
    for key in ["point", "coordinate", "coordinates"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array)
            && let Some(parsed) = coords_from_number_array(
                arr,
                explicit_space,
                confidence,
                image_width,
                image_height,
                false,
            )
        {
            return Some(parsed);
        }
    }

    // Gemini-style {"box_2d": [ymin, xmin, ymax, xmax]}
    if let Some(arr) = obj.get("box_2d").and_then(Value::as_array)
        && let Some(parsed) = coords_from_number_array(
            arr,
            explicit_space,
            confidence,
            image_width,
            image_height,
            true,
        )
    {
        return Some(parsed);
    }

    // Standard {"bbox": [x1, y1, x2, y2]} or {"box": [x1, y1, x2, y2]}
    for key in ["bbox", "box", "bbox_2d"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array)
            && let Some(parsed) = coords_from_number_array(
                arr,
                explicit_space,
                confidence,
                image_width,
                image_height,
                false,
            )
        {
            return Some(parsed);
        }
    }

    None
}

fn coords_from_number_array(
    arr: &[Value],
    explicit_space: Option<&str>,
    confidence: f32,
    image_width: u32,
    image_height: u32,
    y_first_box: bool,
) -> Option<ParsedCoord> {
    if arr.len() == 2 {
        let x = arr[0].as_f64()?;
        let y = arr[1].as_f64()?;
        let (mx, my, space) = infer_coord_space(x, y, explicit_space, image_width, image_height);
        return Some(ParsedCoord {
            x: mx,
            y: my,
            space,
            confidence,
        });
    }
    if arr.len() == 4 {
        let a = arr[0].as_f64()?;
        let b = arr[1].as_f64()?;
        let c = arr[2].as_f64()?;
        let d = arr[3].as_f64()?;
        let (cx, cy) = if y_first_box {
            (f64::midpoint(b, d), f64::midpoint(a, c))
        } else {
            (f64::midpoint(a, c), f64::midpoint(b, d))
        };
        let space_override = if explicit_space.is_some() {
            explicit_space
        } else if a > 1000.0 || b > 1000.0 || c > 1000.0 || d > 1000.0 {
            Some("pixel")
        } else {
            None
        };
        let (mx, my, space) = infer_coord_space(cx, cy, space_override, image_width, image_height);
        return Some(ParsedCoord {
            x: mx,
            y: my,
            space,
            confidence,
        });
    }
    None
}

fn try_parse_point_tag(raw: &str, image_width: u32, image_height: u32) -> Option<ParsedCoord> {
    let lower = raw.to_ascii_lowercase();
    let start = lower.find("<point")?;
    let after = &raw[start + 6..];

    // Attribute form: `<point x="40" y="217"/>` or `<point x1="40" y1="217"/>`
    if let Some(gt) = after.find('>') {
        let attrs = &after[..gt];
        if let (Some(x), Some(y)) = (
            extract_xml_attr_f64(attrs, "x").or_else(|| extract_xml_attr_f64(attrs, "x1")),
            extract_xml_attr_f64(attrs, "y").or_else(|| extract_xml_attr_f64(attrs, "y1")),
        ) {
            let (mx, my, space) = infer_coord_space(x, y, None, image_width, image_height);
            return Some(ParsedCoord {
                x: mx,
                y: my,
                space,
                confidence: 0.9,
            });
        }
        // Body form: `<point>40 217</point>` or `<point>40, 217</point>`
        let body_start = gt + 1;
        let body_rest = &after[body_start..];
        let body_end = body_rest
            .to_ascii_lowercase()
            .find("</point>")
            .unwrap_or(body_rest.len());
        let nums = extract_numbers(&body_rest[..body_end]);
        if nums.len() >= 2 {
            let (mx, my, space) =
                infer_coord_space(nums[0], nums[1], None, image_width, image_height);
            return Some(ParsedCoord {
                x: mx,
                y: my,
                space,
                confidence: 0.9,
            });
        }
    }
    None
}

fn extract_xml_attr_f64(attrs: &str, name: &str) -> Option<f64> {
    let lower = attrs.to_ascii_lowercase();
    let needle = format!("{name}=");
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find(&needle) {
        let abs = search_from + rel;
        let boundary_ok = abs == 0
            || !lower[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary_ok {
            let val_part = attrs[abs + needle.len()..].trim_start();
            let stripped = val_part
                .trim_start_matches(['"', '\''])
                .split(['"', '\'', ' ', '/', '>'])
                .next()?;
            return stripped.parse::<f64>().ok();
        }
        search_from = abs + needle.len();
    }
    None
}

fn try_parse_bracket_coords(raw: &str, image_width: u32, image_height: u32) -> Option<ParsedCoord> {
    let start = raw.find('[')?;
    let end = raw[start..].find(']')? + start;
    let nums = extract_numbers(&raw[start + 1..end]);
    if nums.len() == 4 {
        let cx = f64::midpoint(nums[0], nums[2]);
        let cy = f64::midpoint(nums[1], nums[3]);
        let space_override = if nums.iter().any(|&v| v > 1000.0) {
            Some("pixel")
        } else {
            None
        };
        let (mx, my, space) = infer_coord_space(cx, cy, space_override, image_width, image_height);
        return Some(ParsedCoord {
            x: mx,
            y: my,
            space,
            confidence: 0.85,
        });
    }
    if nums.len() == 2 {
        let (mx, my, space) = infer_coord_space(nums[0], nums[1], None, image_width, image_height);
        return Some(ParsedCoord {
            x: mx,
            y: my,
            space,
            confidence: 0.85,
        });
    }
    None
}

fn try_parse_paren_coords(raw: &str, image_width: u32, image_height: u32) -> Option<ParsedCoord> {
    let mut rest = raw;
    while let Some(start) = rest.find('(') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find(')') {
            let nums = extract_numbers(&after[..end]);
            if nums.len() >= 2 {
                let (mx, my, space) =
                    infer_coord_space(nums[0], nums[1], None, image_width, image_height);
                return Some(ParsedCoord {
                    x: mx,
                    y: my,
                    space,
                    confidence: 0.85,
                });
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    None
}

fn extract_numbers(input: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let mut buf = String::new();
    for ch in input.chars() {
        if ch.is_ascii_digit() || ch == '.' || (ch == '-' && buf.is_empty()) {
            buf.push(ch);
        } else if !buf.is_empty() {
            if let Ok(v) = buf.parse::<f64>()
                && v.is_finite()
            {
                out.push(v);
            }
            buf.clear();
        }
    }
    if !buf.is_empty()
        && let Ok(v) = buf.parse::<f64>()
        && v.is_finite()
    {
        out.push(v);
    }
    out
}

fn strip_markdown_fences(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```") {
        let body = after_open
            .find('\n')
            .map_or(after_open, |idx| &after_open[idx + 1..]);
        let body = body.strip_suffix("```").unwrap_or(body);
        return body.trim().to_owned();
    }
    trimmed.to_owned()
}

fn extract_first_json_object(raw: &str) -> Option<&str> {
    let start = raw.find('{')?;
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in raw[start..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&raw[start..=start + idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

// ============================================================================
// Tier A: Native OS A11y Fast Matcher (< 5 ms, $0) + Negation Parity Guard
// ============================================================================

const NEGATION_PHRASES: &[&str] = &[
    "don't", "dont", "do not", "cannot", "can't", "cant", "won't", "wont", "will not", "never",
    "not now", "opt out", "turn off",
];

const NEGATION_WORDS: &[&str] = &[
    "no", "not", "never", "deny", "decline", "reject", "disallow", "block", "cancel", "disable",
    "disabled", "uncheck", "revoke", "refuse", "dismiss", "ignore", "off", "skip",
];

fn normalize_text(input: &str) -> String {
    input
        .to_ascii_lowercase()
        .replace(['’', '‘', '`'], "'")
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '\'' || c.is_whitespace() {
                c
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Returns `true` if `text` carries negative semantic polarity (`Don't Allow`, `Cancel`, etc.).
pub fn is_negative_label(text: &str) -> bool {
    let norm = normalize_text(text);
    if norm.is_empty() {
        return false;
    }
    for phrase in NEGATION_PHRASES {
        if norm == *phrase
            || norm.starts_with(&format!("{phrase} "))
            || norm.ends_with(&format!(" {phrase}"))
            || norm.contains(&format!(" {phrase} "))
        {
            return true;
        }
    }
    norm.split_whitespace().any(|w| NEGATION_WORDS.contains(&w))
}

/// Returns `true` iff `query` and `candidate_label` have the same negation polarity.
pub fn grounder_has_negation_parity(query: &str, candidate_label: &str) -> bool {
    is_negative_label(query) == is_negative_label(candidate_label)
}

const A11Y_BOILERPLATE_TOKENS: &[&str] = &[
    "button",
    "btn",
    "icon",
    "tab",
    "link",
    "item",
    "field",
    "box",
    "input",
    "menu",
    "toolbar",
    "sidebar",
    "panel",
    "bar",
    "window",
    "app",
    "application",
    "the",
    "a",
    "an",
    "in",
    "on",
    "of",
    "at",
    "for",
    "to",
    "top",
    "bottom",
    "left",
    "right",
    "upper",
    "lower",
    "blue",
    "green",
    "red",
    "primary",
    "main",
];

const UI_SYNONYM_GROUPS: &[&[&str]] = &[
    &[
        "write",
        "new message",
        "compose",
        "compose mail",
        "new email",
        "new mail",
    ],
    &["settings", "preferences", "options"],
    &["search", "find", "filter"],
    &["refresh", "reload", "get messages"],
    &["reply", "respond"],
    &["forward", "fwd"],
    &["delete", "trash", "remove"],
];

fn extract_core_a11y_phrase(query_norm: &str) -> String {
    // Strip trailing " in <app name>" / " on <app name>" qualifiers before token filtering.
    let before_app = query_norm
        .split(" in ")
        .next()
        .unwrap_or(query_norm)
        .split(" on ")
        .next()
        .unwrap_or(query_norm);
    let filtered: Vec<&str> = before_app
        .split_whitespace()
        .filter(|t| !A11Y_BOILERPLATE_TOKENS.contains(t))
        .collect();
    if filtered.is_empty() {
        query_norm.to_owned()
    } else {
        filtered.join(" ")
    }
}

fn are_ui_synonyms(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    UI_SYNONYM_GROUPS
        .iter()
        .any(|group| group.contains(&a) && group.contains(&b))
}

fn score_a11y_match(query_norm: &str, label: &str) -> f32 {
    let cand_norm = normalize_text(label);
    if query_norm.is_empty() || cand_norm.is_empty() {
        return 0.0;
    }
    if query_norm == cand_norm {
        return 1.0;
    }
    let core = extract_core_a11y_phrase(query_norm);
    if !core.is_empty() {
        if core == cand_norm {
            return 0.96;
        }
        if are_ui_synonyms(&core, &cand_norm) {
            return 0.93;
        }
    }
    let q_tokens: Vec<&str> = core.split_whitespace().collect();
    let c_tokens: Vec<&str> = cand_norm.split_whitespace().collect();
    if q_tokens.is_empty() || c_tokens.is_empty() {
        return 0.0;
    }
    let overlap = q_tokens.iter().filter(|t| c_tokens.contains(t)).count();
    #[allow(clippy::cast_precision_loss)]
    let jaccard = overlap as f32 / (q_tokens.len() + c_tokens.len() - overlap).max(1) as f32;
    if cand_norm.contains(&core) && q_tokens.len() >= 2 {
        return jaccard.max(0.88);
    }
    jaccard
}

fn point_inside_monitor(pt: Point, req: &GroundingRequest<'_>) -> bool {
    let right = req
        .monitor_origin_x
        .saturating_add(i32::try_from(req.monitor_width).unwrap_or(i32::MAX));
    let bottom = req
        .monitor_origin_y
        .saturating_add(i32::try_from(req.monitor_height).unwrap_or(i32::MAX));
    pt.x >= req.monitor_origin_x && pt.x < right && pt.y >= req.monitor_origin_y && pt.y < bottom
}

/// Tier A (`< 5 ms`, `$0`): checks for an exact/high-confidence native OS A11y element match
/// with non-zero bounds inside the active monitor.
///
/// Hard-rejects password fields and enforces the negation parity guard (`Allow` vs `Don't Allow`).
pub fn match_a11y_target(
    req: &GroundingRequest<'_>,
) -> Result<Option<GroundingResult>, GrounderError> {
    let started = Instant::now();
    let query_norm = normalize_text(req.target_description);
    if query_norm.is_empty() || req.a11y_candidates.is_empty() {
        return Ok(None);
    }

    let mut scored: Vec<(&A11yHint, f32)> = Vec::new();
    let mut negation_blocked: Option<&A11yHint> = None;

    for hint in req.a11y_candidates {
        if !hint.enabled || hint.bounds.width == 0 || hint.bounds.height == 0 {
            continue;
        }
        let center = hint.bounds.center();
        if !point_inside_monitor(center, req) {
            continue;
        }
        let score = score_a11y_match(&query_norm, &hint.label);
        if hint.is_password {
            if score >= 0.85 {
                return Err(GrounderError::PasswordTargetForbidden(hint.label.clone()));
            }
            continue;
        }
        if !grounder_has_negation_parity(req.target_description, &hint.label) {
            let cand_norm = normalize_text(&hint.label);
            if (score >= 0.40 || cand_norm.contains(&query_norm) || query_norm.contains(&cand_norm))
                && negation_blocked.is_none()
            {
                negation_blocked = Some(hint);
            }
            continue;
        }
        if score < 0.70 {
            continue;
        }
        scored.push((hint, score));
    }

    if scored.is_empty() {
        if let Some(neg) = negation_blocked {
            return Err(GrounderError::NegationMismatch {
                target: req.target_description.to_owned(),
                matched: neg.label.clone(),
            });
        }
        return Ok(None);
    }

    scored.sort_by(|a, b| b.1.total_cmp(&a.1));
    let (best, best_score) = scored[0];
    let ambiguous = scored.len() > 1 && (best_score - scored[1].1) < 0.12;
    if best_score < 0.86 || ambiguous {
        return Ok(None);
    }

    let center = best.bounds.center();
    let local_x = center.x.saturating_sub(req.monitor_origin_x);
    let local_y = center.y.saturating_sub(req.monitor_origin_y);
    let mon_w = i64::from(req.monitor_width.max(1));
    let mon_h = i64::from(req.monitor_height.max(1));
    let nx = if mon_w <= 1 {
        0
    } else {
        ((i64::from(local_x).clamp(0, mon_w - 1) * 1000) + ((mon_w - 1) / 2)) / (mon_w - 1)
    };
    let ny = if mon_h <= 1 {
        0
    } else {
        ((i64::from(local_y).clamp(0, mon_h - 1) * 1000) + ((mon_h - 1) / 2)) / (mon_h - 1)
    };

    Ok(Some(GroundingResult {
        x: center.x,
        y: center.y,
        normalized_x: u16::try_from(nx.clamp(0, 1000)).unwrap_or(0),
        normalized_y: u16::try_from(ny.clamp(0, 1000)).unwrap_or(0),
        confidence: best_score,
        backend: "a11y".to_owned(),
        latency_ms: started.elapsed().as_secs_f64() * 1_000.0,
    }))
}

fn build_grounding_system_prompt() -> &'static str {
    "You are a pixel-accurate GUI grounding model. Given a desktop screenshot and a target UI element description, return ONLY a compact JSON object with the exact center coordinate of that target on the screenshot: {\"x\": <int 0..1000>, \"y\": <int 0..1000>, \"coord_space\": \"normalized_1000\", \"confidence\": <0.0..1.0>}. (0,0) is top-left and (1000,1000) is bottom-right of the image. No prose, no markdown."
}

fn build_grounding_user_prompt(req: &GroundingRequest<'_>) -> String {
    format!(
        "Locate the exact clickable center of: \"{}\". Image dimensions: {}x{}. Return JSON {{\"x\": int, \"y\": int, \"coord_space\": \"normalized_1000\", \"confidence\": number}}.",
        req.target_description, req.image_width, req.image_height
    )
}

fn grounding_json_schema() -> Value {
    json!({
        "type": "json_schema",
        "json_schema": {
            "name": "gui_grounding_point",
            "strict": true,
            "schema": {
                "type": "object",
                "properties": {
                    "x": { "type": "integer", "minimum": 0, "maximum": 10000 },
                    "y": { "type": "integer", "minimum": 0, "maximum": 10000 },
                    "coord_space": {
                        "type": "string",
                        "enum": ["normalized_1000", "pixel"]
                    },
                    "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
                },
                "required": ["x", "y", "coord_space", "confidence"],
                "additionalProperties": false
            }
        }
    })
}

fn extract_openai_chat_content(val: &Value) -> Option<String> {
    let content = val.pointer("/choices/0/message/content")?;
    if let Some(s) = content.as_str() {
        return Some(s.to_owned());
    }
    if let Some(arr) = content.as_array() {
        let joined: String = arr
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.is_empty() {
            return Some(joined);
        }
    }
    None
}

// ============================================================================
// Backend 2: LocalLlamaGrounder (`Dexter-1-0.8B` / `Holo-3.1-0.8B` / `llama-server`)
// ============================================================================

/// Local GPU GUI grounder speaking OpenAI-compatible `/v1/chat/completions` to `llama-server`
/// running `Dexter-1-0.8B`, `Holo-3.1-0.8B`, or `Open-Skydive-Reflex-4B`.
#[derive(Clone)]
pub struct LocalLlamaGrounder {
    transport: HttpTransport,
    base_url: String,
    model: String,
    timeout: Duration,
}

impl fmt::Debug for LocalLlamaGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalLlamaGrounder")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl LocalLlamaGrounder {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, GrounderError> {
        let url = base_url.into();
        let timeout = Duration::from_millis(timeout_ms.clamp(200, MAX_GROUNDER_TIMEOUT_MS));
        let cfg = HttpTransportConfig {
            connect_timeout: Duration::from_millis(500).min(timeout),
            request_timeout: timeout + Duration::from_millis(250),
            ..HttpTransportConfig::default()
        };
        let transport = HttpTransport::with_config(&url, &cfg)?;
        Ok(Self {
            transport,
            base_url: url,
            model: model.into(),
            timeout,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub async fn health(&self) -> LocalLlamaHealth {
        probe_local_llama_health(&self.base_url, LOCAL_LLAMA_HEALTH_TIMEOUT_MS).await
    }

    fn build_request_body(&self, req: &GroundingRequest<'_>, structured: bool) -> Value {
        let b64 = BASE64.encode(req.jpeg_frame);
        let mut body = json!({
            "model": self.model,
            "temperature": 0.0,
            "max_tokens": 96,
            "messages": [
                {
                    "role": "system",
                    "content": build_grounding_system_prompt()
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "text",
                            "text": build_grounding_user_prompt(req)
                        },
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:image/jpeg;base64,{b64}")
                            }
                        }
                    ]
                }
            ]
        });
        if structured {
            body["response_format"] = grounding_json_schema();
        }
        body
    }
}

#[async_trait]
impl GuiGrounder for LocalLlamaGrounder {
    fn backend_name(&self) -> &'static str {
        "local_llama"
    }

    async fn ground(&self, req: &GroundingRequest<'_>) -> Result<GroundingResult, GrounderError> {
        if req.jpeg_frame.is_empty() {
            return Err(GrounderError::InvalidResponse(
                "empty JPEG frame passed to local_llama grounder".to_owned(),
            ));
        }
        let started = Instant::now();
        let body = self.build_request_body(req, true);
        let raw_res = tokio::time::timeout(
            self.timeout,
            self.transport.post_json("/v1/chat/completions", &[], &body),
        )
        .await
        .map_err(|_| GrounderError::Timeout {
            backend: "local_llama".to_owned(),
            timeout_ms: u64::try_from(self.timeout.as_millis())
                .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
        })?;

        // Gracefully retry without `response_format` if a specific local server rejects JSON schema.
        let raw = match raw_res {
            Ok(text) => text,
            Err(ProviderError::HttpStatus {
                status: 400 | 422, ..
            }) => {
                let fallback_body = self.build_request_body(req, false);
                tokio::time::timeout(
                    self.timeout,
                    self.transport
                        .post_json("/v1/chat/completions", &[], &fallback_body),
                )
                .await
                .map_err(|_| GrounderError::Timeout {
                    backend: "local_llama".to_owned(),
                    timeout_ms: u64::try_from(self.timeout.as_millis())
                        .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
                })??
            }
            Err(err) => return Err(err.into()),
        };

        let val: Value = serde_json::from_str(&raw).map_err(|e| {
            GrounderError::InvalidResponse(format!("local_llama invalid JSON: {e}"))
        })?;
        let content = extract_openai_chat_content(&val).ok_or_else(|| {
            GrounderError::InvalidResponse(
                "local_llama response missing message content".to_owned(),
            )
        })?;
        let parsed = parse_grounding_coords(&content, req.image_width, req.image_height)?;
        Ok(map_parsed_coord_to_result(
            parsed,
            req,
            "local_llama",
            started.elapsed().as_secs_f64() * 1_000.0,
        ))
    }
}

// ============================================================================
// Backend 3: GeminiComputerUseGrounder (`GEMINI_API_KEY`)
// ============================================================================

/// Google Gemini Computer Use / fast vision grounder using `x-goog-api-key` header and
/// `responseMimeType: "application/json"` with `thinkingBudget: 0` (plus automatic support
/// for `gemini-2.5-computer-use-preview-10-2025` `click_at` function calls).
#[derive(Clone)]
pub struct GeminiComputerUseGrounder {
    transport: HttpTransport,
    api_key: ProviderSecret,
    model: String,
    timeout: Duration,
    use_fallback_model: Arc<AtomicBool>,
}

impl fmt::Debug for GeminiComputerUseGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiComputerUseGrounder")
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl GeminiComputerUseGrounder {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ProviderSecret,
        model: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, GrounderError> {
        let timeout = Duration::from_millis(timeout_ms.clamp(200, MAX_GROUNDER_TIMEOUT_MS));
        let cfg = HttpTransportConfig {
            connect_timeout: timeout,
            request_timeout: timeout + Duration::from_millis(250),
            ..HttpTransportConfig::default()
        };
        let transport = HttpTransport::with_config(base_url, &cfg)?;
        Ok(Self {
            transport,
            api_key,
            model: model.into(),
            timeout,
            use_fallback_model: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub async fn warm_connection(&self) -> Result<(), GrounderError> {
        self.transport.warm_connection().await.map_err(Into::into)
    }

    fn build_request_body(model: &str, req: &GroundingRequest<'_>) -> Value {
        let b64 = BASE64.encode(req.jpeg_frame);
        if model.to_ascii_lowercase().contains("computer-use") {
            return json!({
                "tools": [{
                    "computer_use": {
                        "environment": "ENVIRONMENT_BROWSER"
                    }
                }],
                "contents": [{
                    "role": "user",
                    "parts": [
                        {
                            "text": format!(
                                "Click the exact center of: \"{}\". Call click_at(x, y) immediately.",
                                req.target_description
                            )
                        },
                        {
                            "inlineData": {
                                "mimeType": "image/jpeg",
                                "data": b64
                            }
                        }
                    ]
                }],
                "generationConfig": {
                    "temperature": 0.0
                }
            });
        }

        let mut gen_config = json!({
            "temperature": 0.0,
            "maxOutputTokens": 128,
            "responseMimeType": "application/json",
            "responseSchema": {
                "type": "OBJECT",
                "properties": {
                    "box_2d": {
                        "type": "ARRAY",
                        "items": { "type": "INTEGER" }
                    },
                    "confidence": { "type": "NUMBER" }
                },
                "required": ["box_2d"]
            }
        });
        if model.contains("2.5") && model.contains("flash") {
            gen_config["thinkingConfig"] = json!({ "thinkingBudget": 0 });
        } else if model.contains("flash") {
            gen_config["thinkingConfig"] = json!({ "thinkingLevel": "MINIMAL" });
            gen_config["mediaResolution"] = json!("MEDIA_RESOLUTION_HIGH");
        }

        json!({
            "systemInstruction": {
                "parts": [{
                    "text": "You are a pixel-accurate GUI element localizer. Return ONLY compact JSON {\"box_2d\":[ymin,xmin,ymax,xmax],\"confidence\":0.95} with tight normalized 0..1000 bounding box coordinates (0=top/left, 1000=bottom/right) around the requested UI control. Recognize common UI synonyms (e.g. Write/Compose/New Message, Settings/Preferences, Close/X). No prose or markdown."
                }]
            },
            "contents": [{
                "role": "user",
                "parts": [
                    {
                        "text": format!(
                            "Return tight box_2d [ymin, xmin, ymax, xmax] (0..1000) for: \"{}\". Image dimensions: {}x{}.",
                            req.target_description, req.image_width, req.image_height
                        )
                    },
                    {
                        "inlineData": {
                            "mimeType": "image/jpeg",
                            "data": b64
                        }
                    }
                ]
            }],
            "generationConfig": gen_config
        })
    }

    async fn call_model(
        &self,
        model: &str,
        req: &GroundingRequest<'_>,
    ) -> Result<ParsedCoord, GrounderError> {
        let path = format!("/v1beta/models/{model}:generateContent");
        let body = Self::build_request_body(model, req);
        let headers = [("x-goog-api-key", self.api_key.expose())];
        let raw = tokio::time::timeout(
            self.timeout,
            self.transport.post_json(&path, &headers, &body),
        )
        .await
        .map_err(|_| GrounderError::Timeout {
            backend: "gemini_computer_use".to_owned(),
            timeout_ms: u64::try_from(self.timeout.as_millis())
                .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
        })??;

        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| GrounderError::InvalidResponse(format!("gemini invalid JSON: {e}")))?;

        let parts = val
            .pointer("/candidates/0/content/parts")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                GrounderError::InvalidResponse(
                    "gemini response missing candidates[0].content.parts".to_owned(),
                )
            })?;

        // 1. Check for native Computer Use `functionCall` (e.g. `click_at(x, y)`).
        for part in parts {
            if let Some(fc) = part.get("functionCall")
                && let Some(args) = fc.get("args")
                && let Some(parsed) =
                    extract_coords_from_json_value(args, req.image_width, req.image_height)
            {
                return Ok(parsed);
            }
        }

        // 2. Parse structured JSON / point text from non-thought text parts.
        let text: String = parts
            .iter()
            .filter(|p| !p.get("thought").and_then(Value::as_bool).unwrap_or(false))
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        parse_grounding_coords(&text, req.image_width, req.image_height)
    }
}

#[async_trait]
impl GuiGrounder for GeminiComputerUseGrounder {
    fn backend_name(&self) -> &'static str {
        "gemini_computer_use"
    }

    async fn ground(&self, req: &GroundingRequest<'_>) -> Result<GroundingResult, GrounderError> {
        if req.jpeg_frame.is_empty() {
            return Err(GrounderError::InvalidResponse(
                "empty JPEG frame passed to gemini_computer_use grounder".to_owned(),
            ));
        }
        let started = Instant::now();
        let fallback = if self.model == DEFAULT_GEMINI_GROUNDER_MODEL {
            FALLBACK_GEMINI_GROUNDER_MODEL
        } else {
            DEFAULT_GEMINI_GROUNDER_MODEL
        };
        let parsed = if self.use_fallback_model.load(Ordering::Acquire) {
            self.call_model(fallback, req).await?
        } else {
            match self.call_model(&self.model, req).await {
                Ok(p) => p,
                Err(GrounderError::HttpStatus {
                    status: 400 | 404 | 503,
                    ..
                }) => {
                    tracing::warn!(
                        model = %self.model,
                        fallback,
                        "configured Gemini grounder model rejected/unavailable; switching to fallback"
                    );
                    self.use_fallback_model.store(true, Ordering::Release);
                    self.call_model(fallback, req).await?
                }
                Err(err) => return Err(err),
            }
        };

        Ok(map_parsed_coord_to_result(
            parsed,
            req,
            "gemini_computer_use",
            started.elapsed().as_secs_f64() * 1_000.0,
        ))
    }
}

// ============================================================================
// Backend 4: OpenAiComputerUseGrounder (`OPENAI_API_KEY`)
// ============================================================================

/// `OpenAI` vision / Computer Use grounding adapter using `Authorization: Bearer`.
#[derive(Clone)]
pub struct OpenAiComputerUseGrounder {
    transport: HttpTransport,
    api_key: ProviderSecret,
    model: String,
    timeout: Duration,
}

impl fmt::Debug for OpenAiComputerUseGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiComputerUseGrounder")
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl OpenAiComputerUseGrounder {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ProviderSecret,
        model: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, GrounderError> {
        let timeout = Duration::from_millis(timeout_ms.clamp(200, MAX_GROUNDER_TIMEOUT_MS));
        let cfg = HttpTransportConfig {
            connect_timeout: timeout,
            request_timeout: timeout + Duration::from_millis(250),
            ..HttpTransportConfig::default()
        };
        let transport = HttpTransport::with_config(base_url, &cfg)?;
        Ok(Self {
            transport,
            api_key,
            model: model.into(),
            timeout,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }
}

#[async_trait]
impl GuiGrounder for OpenAiComputerUseGrounder {
    fn backend_name(&self) -> &'static str {
        "openai_computer_use"
    }

    async fn ground(&self, req: &GroundingRequest<'_>) -> Result<GroundingResult, GrounderError> {
        if req.jpeg_frame.is_empty() {
            return Err(GrounderError::InvalidResponse(
                "empty JPEG frame passed to openai_computer_use grounder".to_owned(),
            ));
        }
        let started = Instant::now();
        let b64 = BASE64.encode(req.jpeg_frame);
        let body = json!({
            "model": self.model,
            "temperature": 0.0,
            "max_tokens": 96,
            "response_format": { "type": "json_object" },
            "messages": [
                {
                    "role": "system",
                    "content": build_grounding_system_prompt()
                },
                {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": build_grounding_user_prompt(req) },
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:image/jpeg;base64,{b64}"),
                                "detail": "high"
                            }
                        }
                    ]
                }
            ]
        });
        let auth = format!("Bearer {}", self.api_key.expose());
        let headers = [("authorization", auth.as_str())];
        let raw = tokio::time::timeout(
            self.timeout,
            self.transport
                .post_json("/v1/chat/completions", &headers, &body),
        )
        .await
        .map_err(|_| GrounderError::Timeout {
            backend: "openai_computer_use".to_owned(),
            timeout_ms: u64::try_from(self.timeout.as_millis())
                .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
        })??;

        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| GrounderError::InvalidResponse(format!("openai invalid JSON: {e}")))?;
        let content = extract_openai_chat_content(&val).ok_or_else(|| {
            GrounderError::InvalidResponse("openai response missing message content".to_owned())
        })?;
        let parsed = parse_grounding_coords(&content, req.image_width, req.image_height)?;
        Ok(map_parsed_coord_to_result(
            parsed,
            req,
            "openai_computer_use",
            started.elapsed().as_secs_f64() * 1_000.0,
        ))
    }
}

// ============================================================================
// Backend 5: ClaudeComputerUseGrounder (`ANTHROPIC_API_KEY`)
// ============================================================================

/// Anthropic Messages vision / Computer Use grounding adapter using `x-api-key`.
#[derive(Clone)]
pub struct ClaudeComputerUseGrounder {
    transport: HttpTransport,
    api_key: ProviderSecret,
    model: String,
    timeout: Duration,
}

impl fmt::Debug for ClaudeComputerUseGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaudeComputerUseGrounder")
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl ClaudeComputerUseGrounder {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ProviderSecret,
        model: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, GrounderError> {
        let timeout = Duration::from_millis(timeout_ms.clamp(200, MAX_GROUNDER_TIMEOUT_MS));
        let cfg = HttpTransportConfig {
            connect_timeout: timeout,
            request_timeout: timeout + Duration::from_millis(250),
            ..HttpTransportConfig::default()
        };
        let transport = HttpTransport::with_config(base_url, &cfg)?;
        Ok(Self {
            transport,
            api_key,
            model: model.into(),
            timeout,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }
}

#[async_trait]
impl GuiGrounder for ClaudeComputerUseGrounder {
    fn backend_name(&self) -> &'static str {
        "claude_computer_use"
    }

    async fn ground(&self, req: &GroundingRequest<'_>) -> Result<GroundingResult, GrounderError> {
        if req.jpeg_frame.is_empty() {
            return Err(GrounderError::InvalidResponse(
                "empty JPEG frame passed to claude_computer_use grounder".to_owned(),
            ));
        }
        let started = Instant::now();
        let b64 = BASE64.encode(req.jpeg_frame);
        let body = json!({
            "model": self.model,
            "max_tokens": 128,
            "temperature": 0.0,
            "system": build_grounding_system_prompt(),
            "messages": [{
                "role": "user",
                "content": [
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": "image/jpeg",
                            "data": b64
                        }
                    },
                    {
                        "type": "text",
                        "text": build_grounding_user_prompt(req)
                    }
                ]
            }]
        });
        let headers = [
            ("x-api-key", self.api_key.expose()),
            ("anthropic-version", ANTHROPIC_VERSION),
        ];
        let raw = tokio::time::timeout(
            self.timeout,
            self.transport.post_json("/v1/messages", &headers, &body),
        )
        .await
        .map_err(|_| GrounderError::Timeout {
            backend: "claude_computer_use".to_owned(),
            timeout_ms: u64::try_from(self.timeout.as_millis())
                .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
        })??;

        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| GrounderError::InvalidResponse(format!("claude invalid JSON: {e}")))?;
        let text: String = val
            .get("content")
            .and_then(Value::as_array)
            .map(|blocks| {
                blocks
                    .iter()
                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let parsed = parse_grounding_coords(&text, req.image_width, req.image_height)?;
        Ok(map_parsed_coord_to_result(
            parsed,
            req,
            "claude_computer_use",
            started.elapsed().as_secs_f64() * 1_000.0,
        ))
    }
}

// ============================================================================
// Backend 6: OpenRouterGuiGrounder (`OPENROUTER_API_KEY`)
// ============================================================================

/// `OpenRouter` hosted GUI grounding adapter (`Holo-3.1-9B`, `UI-TARS-1.5-7B`, `Fara-7B`,
/// `GroundNext-7B`) with ZDR `data_collection: deny`.
#[derive(Clone)]
pub struct OpenRouterGuiGrounder {
    transport: HttpTransport,
    api_key: ProviderSecret,
    model: String,
    timeout: Duration,
}

impl fmt::Debug for OpenRouterGuiGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenRouterGuiGrounder")
            .field("model", &self.model)
            .field("timeout", &self.timeout)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl OpenRouterGuiGrounder {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ProviderSecret,
        model: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self, GrounderError> {
        let timeout = Duration::from_millis(timeout_ms.clamp(200, MAX_GROUNDER_TIMEOUT_MS));
        let cfg = HttpTransportConfig {
            connect_timeout: timeout,
            request_timeout: timeout + Duration::from_millis(250),
            ..HttpTransportConfig::default()
        };
        let transport = HttpTransport::with_config(base_url, &cfg)?;
        Ok(Self {
            transport,
            api_key,
            model: model.into(),
            timeout,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    fn build_request_body(&self, req: &GroundingRequest<'_>, json_mode: bool) -> Value {
        let b64 = BASE64.encode(req.jpeg_frame);
        let mut body = json!({
            "model": self.model,
            "temperature": 0.0,
            "max_tokens": 96,
            "provider": { "data_collection": "deny" },
            "messages": [
                {
                    "role": "system",
                    "content": build_grounding_system_prompt()
                },
                {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": build_grounding_user_prompt(req) },
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": format!("data:image/jpeg;base64,{b64}")
                            }
                        }
                    ]
                }
            ]
        });
        if json_mode {
            body["response_format"] = json!({ "type": "json_object" });
        }
        body
    }
}

#[async_trait]
impl GuiGrounder for OpenRouterGuiGrounder {
    fn backend_name(&self) -> &'static str {
        "openrouter_gui"
    }

    async fn ground(&self, req: &GroundingRequest<'_>) -> Result<GroundingResult, GrounderError> {
        if req.jpeg_frame.is_empty() {
            return Err(GrounderError::InvalidResponse(
                "empty JPEG frame passed to openrouter_gui grounder".to_owned(),
            ));
        }
        let started = Instant::now();
        let auth = format!("Bearer {}", self.api_key.expose());
        let headers = [("authorization", auth.as_str())];
        let body = self.build_request_body(req, true);
        let raw_res = tokio::time::timeout(
            self.timeout,
            self.transport
                .post_json("/v1/chat/completions", &headers, &body),
        )
        .await
        .map_err(|_| GrounderError::Timeout {
            backend: "openrouter_gui".to_owned(),
            timeout_ms: u64::try_from(self.timeout.as_millis())
                .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
        })?;

        let raw = match raw_res {
            Ok(text) => text,
            Err(ProviderError::HttpStatus {
                status: 400 | 422, ..
            }) => {
                let fallback = self.build_request_body(req, false);
                tokio::time::timeout(
                    self.timeout,
                    self.transport
                        .post_json("/v1/chat/completions", &headers, &fallback),
                )
                .await
                .map_err(|_| GrounderError::Timeout {
                    backend: "openrouter_gui".to_owned(),
                    timeout_ms: u64::try_from(self.timeout.as_millis())
                        .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
                })??
            }
            Err(err) => return Err(err.into()),
        };

        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| GrounderError::InvalidResponse(format!("openrouter invalid JSON: {e}")))?;
        let content = extract_openai_chat_content(&val).ok_or_else(|| {
            GrounderError::InvalidResponse("openrouter response missing message content".to_owned())
        })?;
        let parsed = parse_grounding_coords(&content, req.image_width, req.image_height)?;
        Ok(map_parsed_coord_to_result(
            parsed,
            req,
            "openrouter_gui",
            started.elapsed().as_secs_f64() * 1_000.0,
        ))
    }
}

// ============================================================================
// Backend 1: AutoCascadeGrounder (Tier A A11y -> Tier B Local GPU -> Tier C Cloud)
// ============================================================================

/// Recommended default cascade grounder:
/// - **Tier A (`< 5 ms`, `$0`):** Exact/high-confidence native OS A11y match inside the active
///   monitor (with password exclusion + negation parity guard).
/// - **Tier B (`~150–300 ms`, `$0`):** Local GPU `llama-server` (`Dexter-1-0.8B` / `Holo-3.1-0.8B`)
///   when reachable (cached health probe so offline local servers add ~0 ms).
/// - **Tier C (`~350–700 ms`):** Configured cloud Computer Use grounder (`gemini_computer_use`,
///   `openai_computer_use`, `claude_computer_use`, or `openrouter_gui`).
/// - **Tier D:** Returns `GrounderError::Unavailable` / `Timeout` so caller falls back cleanly
///   to model-supplied `(x, y)` coordinates.
pub struct AutoCascadeGrounder {
    local: Option<Arc<LocalLlamaGrounder>>,
    cloud: Option<Arc<dyn GuiGrounder>>,
    timeout: Duration,
    local_health_cache: RwLock<Option<(Instant, bool)>>,
}

impl fmt::Debug for AutoCascadeGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutoCascadeGrounder")
            .field("has_local", &self.local.is_some())
            .field(
                "cloud_backend",
                &self.cloud.as_ref().map(|c| c.backend_name()),
            )
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl AutoCascadeGrounder {
    pub fn new(
        local: Option<Arc<LocalLlamaGrounder>>,
        cloud: Option<Arc<dyn GuiGrounder>>,
        timeout_ms: u64,
    ) -> Self {
        Self {
            local,
            cloud,
            timeout: Duration::from_millis(timeout_ms.clamp(200, MAX_GROUNDER_TIMEOUT_MS)),
            local_health_cache: RwLock::new(None),
        }
    }

    async fn is_local_reachable(&self, local: &LocalLlamaGrounder) -> bool {
        {
            let guard = self.local_health_cache.read().await;
            if let Some((ts, ok)) = *guard
                && ts.elapsed() < LOCAL_PROBE_CACHE_TTL
            {
                return ok;
            }
        }
        let health = local.health().await;
        *self.local_health_cache.write().await = Some((Instant::now(), health.reachable));
        health.reachable
    }
}

#[async_trait]
impl GuiGrounder for AutoCascadeGrounder {
    fn backend_name(&self) -> &'static str {
        "auto"
    }

    async fn ground(&self, req: &GroundingRequest<'_>) -> Result<GroundingResult, GrounderError> {
        // Tier A (<5ms, free): high-confidence native OS A11y match inside the active monitor.
        if let Some(a11y_hit) = match_a11y_target(req)? {
            return Ok(a11y_hit);
        }

        let mut last_err: Option<GrounderError> = None;

        // Tier B (~150-300ms, free): local GPU llama-server if reachable.
        if let Some(ref local) = self.local
            && self.is_local_reachable(local).await
        {
            match tokio::time::timeout(self.timeout, local.ground(req)).await {
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "local_llama grounder failed; falling back to cloud");
                    *self.local_health_cache.write().await = Some((Instant::now(), false));
                    last_err = Some(err);
                }
                Err(_) => {
                    tracing::warn!("local_llama grounder timed out; falling back to cloud");
                    *self.local_health_cache.write().await = Some((Instant::now(), false));
                    last_err = Some(GrounderError::Timeout {
                        backend: "local_llama".to_owned(),
                        timeout_ms: u64::try_from(self.timeout.as_millis())
                            .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
                    });
                }
            }
        }

        // Tier C (~350-700ms): configured cloud Computer Use / fast vision grounder.
        if let Some(ref cloud) = self.cloud {
            return match tokio::time::timeout(self.timeout, cloud.ground(req)).await {
                Ok(res) => res,
                Err(_) => Err(GrounderError::Timeout {
                    backend: cloud.backend_name().to_owned(),
                    timeout_ms: u64::try_from(self.timeout.as_millis())
                        .unwrap_or(DEFAULT_GROUNDER_TIMEOUT_MS),
                }),
            };
        }

        // Tier D: no local or cloud grounder available -> caller falls back to model's (x, y).
        Err(last_err.unwrap_or_else(|| {
            GrounderError::Unavailable(
                "no local llama-server or cloud GUI grounder configured".to_owned(),
            )
        }))
    }
}
