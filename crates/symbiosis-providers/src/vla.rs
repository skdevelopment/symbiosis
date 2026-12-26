//! Local Visual-Motor & Grounding VLA clients (`VisualGrounder` trait).
//!
//! Provides visual grounding for canvas apps, games, and custom toolkits when OS Accessibility
//! and OCR alone are insufficient:
//! - [`DexterVlaClient`]: HTTP & WebSocket client for `SteelmanLabs/Dexter-1-0.8B` motor cortex
//!   with 4-step action chunks and a SHA-256 frame + fovea LRU cache (`0 ms` cache hits).
//! - [`OpenAiCompatVlaGrounder`]: Local `Holo-3.1-0.8B`, `Deixis-0.8B/4B`, `Swooplet-Omni-2B`,
//!   `UI-TARS-1.5-7B`, and `Qwen3-VL` via Ollama / `llama-server` / vLLM with `0..1000`
//!   normalized coordinate parsing, 2-pass coarse-to-fine 2x crop zoom (`<3%` display area),
//!   and `coordinate_spread` uncertainty calibration over `top_logprobs`.
//! - [`LabelContradictionGuard`]: Cross-checks predicted pixels against live AX/OCR labels to
//!   block `Allow` vs `Don't Allow` / `Delete` vs `Cancel` contradictions.
//! - [`EnsembleGrounder`]: Runs two grounders concurrently and flags `>64 px` divergence for
//!   referee arbitration or user confirmation.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use symbiosis_protocol::{ControlNode, Point, Rect};
use thiserror::Error;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::ProviderError;
use crate::http::{HttpTransport, HttpTransportConfig, NormalizedCoordScaler, ProviderSecret};

/// Default maximum area ratio (`3%` of display area) below which 2-pass 2x crop zoom activates.
pub const DEFAULT_SMALL_CONTROL_AREA_RATIO: f32 = 0.03;

/// Default magnification factor for coarse-to-fine 2-pass zoom cropping.
pub const DEFAULT_ZOOM_FACTOR: f32 = 2.0;

/// Default maximum allowable `coordinate_spread` standard deviation (in pixels) over `top_logprobs`.
pub const DEFAULT_MAX_COORDINATE_SPREAD_PX: f32 = 40.0;

/// Default maximum divergence (in pixels) before [`EnsembleGrounder`] flags disagreement.
pub const DEFAULT_MAX_ENSEMBLE_DIVERGENCE_PX: f32 = 64.0;

/// Default action chunk horizon emitted by `Dexter-1-0.8B`.
pub const DEFAULT_DEXTER_CHUNK_SIZE: usize = 4;

/// Default LRU cache capacity for SHA-256 frame + fovea grounding results.
pub const DEFAULT_FRAME_CACHE_CAPACITY: usize = 64;

/// Image encoding of frame bytes passed to a [`VisualGrounder`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameEncoding {
    #[default]
    Jpeg,
    Png,
    RawRgb,
    RawRgba,
}

impl FrameEncoding {
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Jpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::RawRgb | Self::RawRgba => "application/octet-stream",
        }
    }
}

/// Optional callback allowing callers to supply custom JPEG/PNG cropping for 2-pass zoom.
pub type CropCallback = Arc<dyn Fn(&[u8], Rect) -> Option<Vec<u8>> + Send + Sync>;

/// Input request sent to any [`VisualGrounder`].
#[derive(Clone)]
pub struct GroundRequest {
    pub frame_bytes: Vec<u8>,
    pub frame_width: u32,
    pub frame_height: u32,
    pub encoding: FrameEncoding,
    pub target_prompt: String,
    /// Optional explicit semantic label expected at the target (used by [`LabelContradictionGuard`]).
    pub expected_label: Option<String>,
    /// Optional fovea region of interest hashed alongside the frame and used to guide zoom.
    pub fovea_region: Option<Rect>,
    /// Live OS Accessibility / OCR nodes for [`LabelContradictionGuard`] verification.
    pub ax_ocr_candidates: Vec<ControlNode>,
    /// Optional custom cropper for compressed frames (`Jpeg`/`Png`) during 2-pass 2x zoom.
    pub crop_callback: Option<CropCallback>,
}

impl fmt::Debug for GroundRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroundRequest")
            .field("frame_bytes_len", &self.frame_bytes.len())
            .field("frame_width", &self.frame_width)
            .field("frame_height", &self.frame_height)
            .field("encoding", &self.encoding)
            .field("target_prompt", &self.target_prompt)
            .field("expected_label", &self.expected_label)
            .field("fovea_region", &self.fovea_region)
            .field("ax_ocr_candidates_len", &self.ax_ocr_candidates.len())
            .finish_non_exhaustive()
    }
}

impl GroundRequest {
    pub fn new(
        frame_bytes: Vec<u8>,
        frame_width: u32,
        frame_height: u32,
        target_prompt: impl Into<String>,
    ) -> Self {
        Self {
            frame_bytes,
            frame_width,
            frame_height,
            encoding: FrameEncoding::Jpeg,
            target_prompt: target_prompt.into(),
            expected_label: None,
            fovea_region: None,
            ax_ocr_candidates: Vec::new(),
            crop_callback: None,
        }
    }

    #[must_use]
    pub fn with_encoding(mut self, encoding: FrameEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    #[must_use]
    pub fn with_expected_label(mut self, label: impl Into<String>) -> Self {
        self.expected_label = Some(label.into());
        self
    }

    #[must_use]
    pub fn with_fovea_region(mut self, fovea: Rect) -> Self {
        self.fovea_region = Some(fovea);
        self
    }

    #[must_use]
    pub fn with_ax_ocr_candidates(mut self, candidates: Vec<ControlNode>) -> Self {
        self.ax_ocr_candidates = candidates;
        self
    }

    #[must_use]
    pub fn with_crop_callback(mut self, cb: CropCallback) -> Self {
        self.crop_callback = Some(cb);
        self
    }
}

/// Kind of low-level motor step emitted in a `Dexter-1-0.8B` 4-step action chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotorStepKind {
    Move,
    Click,
    DoubleClick,
    RightClick,
    Drag,
    KeyPress,
    Scroll,
    Wait,
}

/// Single step in a visual-motor action chunk (e.g., 4-step horizon from `Dexter-1-0.8B`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MotorActionStep {
    pub kind: MotorStepKind,
    pub point: Point,
    /// Normalized `(x, y)` in `[0.0, 1.0]`.
    pub normalized: (f32, f32),
    pub duration_ms: u32,
    pub payload: Option<String>,
}

/// Ensemble agreement metadata attached by [`EnsembleGrounder`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnsembleAgreement {
    pub primary_name: String,
    pub secondary_name: String,
    pub primary_point: Point,
    pub secondary_point: Point,
    pub distance_px: f32,
    pub agreed: bool,
    pub referee_used: Option<String>,
}

/// Output produced by a [`VisualGrounder`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundResult {
    pub point: Point,
    pub bounds: Option<Rect>,
    pub confidence: f32,
    /// Uncertainty spread (in pixels) estimated from `top_logprobs`, when available.
    pub coordinate_spread_px: Option<f32>,
    /// Multi-step visual-motor chunk (populated by `Dexter-1-0.8B`).
    pub action_chunk: Vec<MotorActionStep>,
    /// True when 2-pass coarse-to-fine 2x crop zoom refined the coordinate.
    pub zoom_pass_used: bool,
    /// Crop rectangle used during pass 2 refinement, if any.
    pub zoom_crop_rect: Option<Rect>,
    /// True when served in `0 ms` from the SHA-256 frame + fovea LRU cache.
    pub cache_hit: bool,
    pub grounder_name: String,
    pub agreement: Option<EnsembleAgreement>,
}

/// Errors emitted by VLA visual grounders and safety cross-checks.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum VlaError {
    #[error("VLA HTTP redirect blocked to prevent credential leakage")]
    RedirectBlocked,
    #[error("VLA endpoint returned HTTP {status}: {message}")]
    HttpStatus { status: u16, message: String },
    #[error("VLA transport error: {0}")]
    Transport(String),
    #[error("invalid VLA response: {0}")]
    InvalidResponse(String),
    #[error(
        "uncertain VLA coordinate spread {spread_px:.1} px exceeded threshold {max_spread_px:.1} px"
    )]
    UncertainCoordinates { spread_px: f32, max_spread_px: f32 },
    #[error(
        "label contradiction at ({}, {}): expected '{expected}', but AX/OCR target is '{observed}'",
        point.x,
        point.y
    )]
    LabelContradiction {
        expected: String,
        observed: String,
        point: Point,
    },
    #[error(
        "ensemble grounders '{primary_name}' ({}, {}) and '{secondary_name}' ({}, {}) diverged by {distance_px:.1} px (max {max_divergence_px:.1} px); referee arbitration or user confirmation required",
        primary_point.x,
        primary_point.y,
        secondary_point.x,
        secondary_point.y
    )]
    GrounderDisagreement {
        primary_name: String,
        secondary_name: String,
        primary_point: Point,
        secondary_point: Point,
        distance_px: f32,
        max_divergence_px: f32,
    },
    #[error("predicted point ({}, {}) is outside {frame_width}x{frame_height} frame", point.x, point.y)]
    OutOfBounds {
        point: Point,
        frame_width: u32,
        frame_height: u32,
    },
}

impl From<ProviderError> for VlaError {
    fn from(err: ProviderError) -> Self {
        match err {
            ProviderError::RedirectBlocked => Self::RedirectBlocked,
            ProviderError::HttpStatus { status, message } => Self::HttpStatus { status, message },
            ProviderError::InvalidResponse(m) => Self::InvalidResponse(m),
            other => Self::Transport(other.to_string()),
        }
    }
}

/// Pluggable async visual grounding trait implemented by local/remote VLA grounders.
#[async_trait]
pub trait VisualGrounder: Send + Sync {
    fn name(&self) -> &'static str;

    async fn ground(&self, request: &GroundRequest) -> Result<GroundResult, VlaError>;
}

// ============================================================================
// 1. SHA-256 Frame + Fovea LRU Cache
// ============================================================================

/// Bounded LRU cache keyed by SHA-256(frame bytes + fovea rect + frame dims + prompt).
///
/// Allows unchanged frames/foveas to resolve in `0 ms` with zero network/GPU round-trips.
#[derive(Debug, Clone)]
pub struct FrameFoveaLruCache {
    capacity: usize,
    inner: Arc<Mutex<LruInner>>,
    hits: Arc<AtomicU64>,
    misses: Arc<AtomicU64>,
}

#[derive(Debug)]
struct LruInner {
    order: VecDeque<[u8; 32]>,
    entries: HashMap<[u8; 32], GroundResult>,
}

impl FrameFoveaLruCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Arc::new(Mutex::new(LruInner {
                order: VecDeque::with_capacity(capacity.max(1)),
                entries: HashMap::with_capacity(capacity.max(1)),
            })),
            hits: Arc::new(AtomicU64::new(0)),
            misses: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Computes a deterministic SHA-256 cache key combining frame pixels, fovea rectangle,
    /// dimensions, and target prompt.
    pub fn compute_key(request: &GroundRequest) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(request.frame_width.to_le_bytes());
        hasher.update(request.frame_height.to_le_bytes());
        hasher.update([request.encoding as u8]);
        hasher.update(request.target_prompt.as_bytes());
        hasher.update([0xff]);
        if let Some(fovea) = request.fovea_region {
            hasher.update([1u8]);
            hasher.update(fovea.x.to_le_bytes());
            hasher.update(fovea.y.to_le_bytes());
            hasher.update(fovea.width.to_le_bytes());
            hasher.update(fovea.height.to_le_bytes());
            // For raw pixel buffers, also hash the exact fovea patch bytes for extra sensitivity.
            if let Some(patch) = crop_raw_frame_bytes(
                &request.frame_bytes,
                request.frame_width,
                request.frame_height,
                request.encoding,
                fovea,
            ) {
                hasher.update(&patch);
            }
        } else {
            hasher.update([0u8]);
        }
        hasher.update(&request.frame_bytes);
        let digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        key
    }

    pub fn get(&self, key: &[u8; 32]) -> Option<GroundResult> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut found = guard.entries.get(key).cloned()?;
        // Move accessed key to MRU back.
        if let Some(pos) = guard.order.iter().position(|k| k == key) {
            guard.order.remove(pos);
        }
        guard.order.push_back(*key);
        self.hits.fetch_add(1, Ordering::Relaxed);
        found.cache_hit = true;
        Some(found)
    }

    pub fn insert(&self, key: [u8; 32], mut value: GroundResult) {
        value.cache_hit = false;
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.entries.contains_key(&key) {
            if let Some(pos) = guard.order.iter().position(|k| k == &key) {
                guard.order.remove(pos);
            }
        } else if guard.entries.len() >= self.capacity
            && let Some(evicted) = guard.order.pop_front()
        {
            guard.entries.remove(&evicted);
        }
        guard.order.push_back(key);
        guard.entries.insert(key, value);
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    pub fn clear(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.order.clear();
        guard.entries.clear();
    }
}

// ============================================================================
// 2. LabelContradictionGuard
// ============================================================================

/// Cross-checks predicted pixel targets against live AX/OCR control labels to prevent
/// semantic contradictions such as clicking `Don't Allow` when asked for `Allow`, or clicking
/// `Delete` when asked for `Cancel`.
#[derive(Debug, Default, Clone)]
pub struct LabelContradictionGuard {
    /// Pixel margin around a control's bounding box used when locating nearby AX/OCR labels.
    hit_tolerance_px: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SemanticPolarity {
    ApproveAllow,
    DenyCancel,
    DestructiveDelete,
    CommitPaySend,
    EnableOn,
    DisableOff,
}

impl LabelContradictionGuard {
    pub fn new() -> Self {
        Self {
            hit_tolerance_px: 4,
        }
    }

    #[must_use]
    pub fn with_hit_tolerance_px(mut self, px: u32) -> Self {
        self.hit_tolerance_px = px;
        self
    }

    /// Checks whether clicking `point` contradicts `expected_intent` given live `ax_ocr_candidates`.
    pub fn verify(
        &self,
        expected_intent: &str,
        point: Point,
        ax_ocr_candidates: &[ControlNode],
    ) -> Result<(), VlaError> {
        let Some(expected_pol) = classify_polarity(expected_intent) else {
            return Ok(());
        };
        let Some(hit_node) = self.find_node_at_point(point, ax_ocr_candidates) else {
            return Ok(());
        };
        let Some(observed_pol) = classify_polarity(&hit_node.label) else {
            return Ok(());
        };

        if polarities_contradict(expected_pol, observed_pol) {
            return Err(VlaError::LabelContradiction {
                expected: expected_intent.to_owned(),
                observed: hit_node.label.clone(),
                point,
            });
        }
        Ok(())
    }

    /// Convenience helper checking a [`GroundResult`] against a [`GroundRequest`].
    pub fn verify_ground_result(
        &self,
        request: &GroundRequest,
        result: &GroundResult,
    ) -> Result<(), VlaError> {
        let expected = request
            .expected_label
            .as_deref()
            .unwrap_or(&request.target_prompt);
        self.verify(expected, result.point, &request.ax_ocr_candidates)
    }

    fn find_node_at_point<'a>(
        &self,
        point: Point,
        candidates: &'a [ControlNode],
    ) -> Option<&'a ControlNode> {
        // Prefer exact containment (smallest area node first so nested buttons beat parent windows).
        let mut exact: Vec<&ControlNode> = candidates
            .iter()
            .filter(|c| !c.label.trim().is_empty() && rect_contains(c.bounds, point))
            .collect();
        if !exact.is_empty() {
            exact.sort_by_key(|c| u64::from(c.bounds.width) * u64::from(c.bounds.height));
            return exact.first().copied();
        }

        // Fall back to expanded tolerance rect.
        let mut nearby: Vec<&ControlNode> = candidates
            .iter()
            .filter(|c| {
                !c.label.trim().is_empty()
                    && rect_contains(c.bounds.expand(self.hit_tolerance_px), point)
            })
            .collect();
        nearby.sort_by_key(|c| u64::from(c.bounds.width) * u64::from(c.bounds.height));
        nearby.first().copied()
    }
}

fn classify_polarity(raw: &str) -> Option<SemanticPolarity> {
    let lower = raw.to_ascii_lowercase().replace(['’', '‘', '`'], "'");

    // IMPORTANT: Match negated approval phrases BEFORE positive "allow"/"approve" substrings!
    for deny_phrase in [
        "don't allow",
        "dont allow",
        "do not allow",
        "disallow",
        "not allow",
        "don't save",
        "do not save",
        "deny",
        "reject",
        "decline",
        "cancel",
        "abort",
        "dismiss",
        "refuse",
        "block",
        "keep",
        "never",
    ] {
        if contains_phrase(&lower, deny_phrase) {
            return Some(SemanticPolarity::DenyCancel);
        }
    }

    for destructive in [
        "delete",
        "remove",
        "erase",
        "destroy",
        "uninstall",
        "format",
        "wipe",
        "purge",
        "trash",
    ] {
        if contains_phrase(&lower, destructive) {
            return Some(SemanticPolarity::DestructiveDelete);
        }
    }

    for commit in [
        "pay",
        "purchase",
        "checkout",
        "wire transfer",
        "send",
        "submit",
        "place order",
    ] {
        if contains_phrase(&lower, commit) {
            return Some(SemanticPolarity::CommitPaySend);
        }
    }

    for disable in [
        "disable", "turn off", "unmute", "revoke", "sign out", "log out",
    ] {
        if contains_phrase(&lower, disable) {
            return Some(SemanticPolarity::DisableOff);
        }
    }

    for enable in ["enable", "turn on", "mute", "sign in", "log in"] {
        if contains_phrase(&lower, enable) {
            return Some(SemanticPolarity::EnableOn);
        }
    }

    for approve in [
        "allow", "approve", "accept", "confirm", "grant", "continue", "yes", "ok", "agree",
    ] {
        if contains_phrase(&lower, approve) {
            return Some(SemanticPolarity::ApproveAllow);
        }
    }

    if contains_phrase(&lower, "no") {
        return Some(SemanticPolarity::DenyCancel);
    }

    None
}

const fn polarities_contradict(expected: SemanticPolarity, observed: SemanticPolarity) -> bool {
    matches!(
        (expected, observed),
        (
            SemanticPolarity::ApproveAllow
                | SemanticPolarity::DestructiveDelete
                | SemanticPolarity::CommitPaySend,
            SemanticPolarity::DenyCancel
        ) | (
            SemanticPolarity::DenyCancel,
            SemanticPolarity::ApproveAllow
                | SemanticPolarity::DestructiveDelete
                | SemanticPolarity::CommitPaySend
        ) | (SemanticPolarity::EnableOn, SemanticPolarity::DisableOff)
            | (SemanticPolarity::DisableOff, SemanticPolarity::EnableOn)
    )
}

fn contains_phrase(haystack: &str, phrase: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(phrase) {
        let abs_start = start + rel;
        let abs_end = abs_start + phrase.len();
        let left_ok = abs_start == 0
            || !haystack[..abs_start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '\'');
        let right_ok = abs_end == haystack.len()
            || !haystack[abs_end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '\'');
        if left_ok && right_ok {
            return true;
        }
        start = abs_start + 1;
    }
    false
}

fn rect_contains(rect: Rect, point: Point) -> bool {
    let rx2 = i64::from(rect.x) + i64::from(rect.width);
    let ry2 = i64::from(rect.y) + i64::from(rect.height);
    let px = i64::from(point.x);
    let py = i64::from(point.y);
    px >= i64::from(rect.x) && px < rx2 && py >= i64::from(rect.y) && py < ry2
}

// ============================================================================
// 3. DexterVlaClient (`SteelmanLabs/Dexter-1-0.8B` HTTP + WebSocket + LRU Cache)
// ============================================================================

/// Transport selected by [`DexterVlaClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DexterTransport {
    /// Local HTTP JSON endpoint (`POST /v1/motor/act`).
    Http,
    /// Persistent/request-response WebSocket endpoint (`ws://...` or `wss://...`).
    WebSocket,
}

/// Client for local `SteelmanLabs/Dexter-1-0.8B` visual-motor cortex.
///
/// Sends downscaled frames + target prompt over HTTP or WebSocket, parses normalized coordinates
/// and 4-step visual-motor action chunks, and caches results in a SHA-256 frame + fovea LRU
/// cache so unchanged frames cost `0 ms`.
#[derive(Clone)]
pub struct DexterVlaClient {
    endpoint_url: String,
    transport_kind: DexterTransport,
    http: Option<HttpTransport>,
    endpoint_path: String,
    model: String,
    chunk_size: usize,
    api_key: Option<ProviderSecret>,
    cache: FrameFoveaLruCache,
    label_guard: LabelContradictionGuard,
}

impl fmt::Debug for DexterVlaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DexterVlaClient")
            .field("endpoint_url", &self.endpoint_url)
            .field("transport_kind", &self.transport_kind)
            .field("model", &self.model)
            .field("chunk_size", &self.chunk_size)
            .field("cache_len", &self.cache.len())
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl DexterVlaClient {
    pub const DEFAULT_MODEL: &'static str = "SteelmanLabs/Dexter-1-0.8B";
    pub const DEFAULT_HTTP_PATH: &'static str = "/v1/motor/act";

    /// Creates a new `Dexter-1-0.8B` client. Automatically selects WebSocket transport for
    /// `ws://`/`wss://` URLs and pooled HTTP transport for `http://`/`https://` URLs.
    pub fn new(endpoint_url: impl Into<String>) -> Result<Self, VlaError> {
        Self::with_http_config(endpoint_url, &HttpTransportConfig::default())
    }

    pub fn with_http_config(
        endpoint_url: impl Into<String>,
        config: &HttpTransportConfig,
    ) -> Result<Self, VlaError> {
        let url = endpoint_url.into();
        let lower = url.to_ascii_lowercase();
        let (transport_kind, http) = if lower.starts_with("ws://") || lower.starts_with("wss://") {
            (DexterTransport::WebSocket, None)
        } else {
            (
                DexterTransport::Http,
                Some(HttpTransport::with_config(&url, config)?),
            )
        };

        Ok(Self {
            endpoint_url: url,
            transport_kind,
            http,
            endpoint_path: Self::DEFAULT_HTTP_PATH.to_owned(),
            model: Self::DEFAULT_MODEL.to_owned(),
            chunk_size: DEFAULT_DEXTER_CHUNK_SIZE,
            api_key: None,
            cache: FrameFoveaLruCache::new(DEFAULT_FRAME_CACHE_CAPACITY),
            label_guard: LabelContradictionGuard::new(),
        })
    }

    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = model.into();
        self
    }

    #[must_use]
    pub fn with_http_path(mut self, path: impl Into<String>) -> Self {
        self.endpoint_path = path.into();
        self
    }

    #[must_use]
    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        self.chunk_size = chunk_size.max(1);
        self
    }

    #[must_use]
    pub fn with_cache_capacity(mut self, capacity: usize) -> Self {
        self.cache = FrameFoveaLruCache::new(capacity);
        self
    }

    #[must_use]
    pub fn with_api_key(mut self, api_key: ProviderSecret) -> Self {
        self.api_key = Some(api_key);
        self
    }

    pub fn cache(&self) -> &FrameFoveaLruCache {
        &self.cache
    }

    pub fn transport_kind(&self) -> DexterTransport {
        self.transport_kind
    }

    /// Builds the Dexter visual-motor request JSON payload.
    pub fn build_payload(&self, request: &GroundRequest) -> Value {
        let b64 = BASE64.encode(&request.frame_bytes);
        let mut payload = json!({
            "model": self.model,
            "prompt": request.target_prompt,
            "image_base64": b64,
            "image_mime": request.encoding.mime_type(),
            "frame_size": {
                "width": request.frame_width,
                "height": request.frame_height,
            },
            "chunk_size": self.chunk_size,
        });
        if let Some(fovea) = request.fovea_region {
            payload["fovea"] = json!({
                "x": fovea.x,
                "y": fovea.y,
                "width": fovea.width,
                "height": fovea.height,
            });
        }
        payload
    }

    async fn call_http(&self, payload: &Value) -> Result<String, VlaError> {
        let http = self
            .http
            .as_ref()
            .ok_or_else(|| VlaError::Transport("HTTP transport not initialized".to_owned()))?;
        let auth = self
            .api_key
            .as_ref()
            .filter(|k| !k.is_empty())
            .map(|k| format!("Bearer {}", k.expose()));
        let mut headers = Vec::new();
        if let Some(auth_val) = auth.as_deref() {
            headers.push(("authorization", auth_val));
        }
        http.post_json(&self.endpoint_path, &headers, payload)
            .await
            .map_err(VlaError::from)
    }

    async fn call_websocket(&self, payload: &Value) -> Result<String, VlaError> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::HeaderValue;

        let ws_timeout = std::time::Duration::from_secs(15);
        let mut request = self
            .endpoint_url
            .as_str()
            .into_client_request()
            .map_err(|e| VlaError::Transport(format!("invalid Dexter WebSocket URL: {e}")))?;
        if let Some(ref key) = self.api_key
            && !key.is_empty()
        {
            let val = HeaderValue::from_str(&format!("Bearer {}", key.expose()))
                .map_err(|e| VlaError::Transport(format!("invalid Dexter Bearer header: {e}")))?;
            request.headers_mut().insert("Authorization", val);
        }

        let (mut ws_stream, _) =
            tokio::time::timeout(ws_timeout, tokio_tungstenite::connect_async(request))
                .await
                .map_err(|_| {
                    VlaError::Transport(format!(
                        "Dexter WebSocket connect timed out after {} ms",
                        ws_timeout.as_millis()
                    ))
                })?
                .map_err(|e| {
                    VlaError::Transport(format!("Dexter WebSocket connect failed: {e}"))
                })?;

        let serialized =
            serde_json::to_string(payload).map_err(|e| VlaError::InvalidResponse(e.to_string()))?;
        tokio::time::timeout(
            ws_timeout,
            ws_stream.send(WsMessage::Text(serialized.into())),
        )
        .await
        .map_err(|_| VlaError::Transport("Dexter WebSocket send timed out".to_owned()))?
        .map_err(|e| VlaError::Transport(format!("Dexter WebSocket send failed: {e}")))?;

        let deadline = tokio::time::Instant::now() + ws_timeout;
        while let Some(msg) = tokio::time::timeout_at(deadline, ws_stream.next())
            .await
            .map_err(|_| VlaError::Transport("Dexter WebSocket read timed out".to_owned()))?
        {
            match msg {
                Ok(WsMessage::Text(text)) => {
                    let _ = ws_stream.close(None).await;
                    return Ok(text.to_string());
                }
                Ok(WsMessage::Binary(bin)) => {
                    let _ = ws_stream.close(None).await;
                    let text = String::from_utf8(bin.to_vec()).map_err(|e| {
                        VlaError::InvalidResponse(format!("non-UTF8 Dexter binary frame: {e}"))
                    })?;
                    return Ok(text);
                }
                Ok(WsMessage::Ping(p)) => {
                    let _ = ws_stream.send(WsMessage::Pong(p)).await;
                }
                Ok(WsMessage::Close(_)) => {
                    return Err(VlaError::Transport(
                        "Dexter WebSocket closed before response".to_owned(),
                    ));
                }
                Ok(_) => {}
                Err(e) => {
                    return Err(VlaError::Transport(format!(
                        "Dexter WebSocket read failed: {e}"
                    )));
                }
            }
        }

        Err(VlaError::Transport(
            "Dexter WebSocket stream ended without response".to_owned(),
        ))
    }

    fn parse_response(
        &self,
        raw: &str,
        frame_width: u32,
        frame_height: u32,
    ) -> Result<GroundResult, VlaError> {
        let val: Value = serde_json::from_str(raw)
            .map_err(|e| VlaError::InvalidResponse(format!("invalid Dexter JSON: {e}")))?;

        let confidence = val
            .get("confidence")
            .and_then(Value::as_f64)
            .map_or(0.9, clamp_unit_f64);

        let mut action_chunk = Vec::new();
        if let Some(arr) = val
            .get("action_chunk")
            .or_else(|| val.get("actions"))
            .or_else(|| val.get("steps"))
            .and_then(Value::as_array)
        {
            for step in arr.iter().take(self.chunk_size) {
                if let Some(parsed) = parse_dexter_step(step, frame_width, frame_height) {
                    action_chunk.push(parsed);
                }
            }
        }

        let point = if let Some((nx, ny)) = extract_normalized_xy_from_value(&val) {
            denormalize_flexible_xy(nx, ny, frame_width, frame_height)
        } else if let Some(first) = action_chunk.first() {
            first.point
        } else {
            return Err(VlaError::InvalidResponse(
                "Dexter response contained neither target coordinates nor action_chunk".to_owned(),
            ));
        };

        validate_point_in_bounds(point, frame_width, frame_height)?;

        let bounds = extract_box_from_value(&val, frame_width, frame_height);

        Ok(GroundResult {
            point,
            bounds,
            confidence,
            coordinate_spread_px: None,
            action_chunk,
            zoom_pass_used: false,
            zoom_crop_rect: None,
            cache_hit: false,
            grounder_name: format!("dexter:{}", self.model),
            agreement: None,
        })
    }
}

#[async_trait]
impl VisualGrounder for DexterVlaClient {
    fn name(&self) -> &'static str {
        "dexter-vla"
    }

    async fn ground(&self, request: &GroundRequest) -> Result<GroundResult, VlaError> {
        let cache_key = FrameFoveaLruCache::compute_key(request);
        if let Some(cached) = self.cache.get(&cache_key) {
            self.label_guard.verify_ground_result(request, &cached)?;
            return Ok(cached);
        }

        let payload = self.build_payload(request);
        let raw = match self.transport_kind {
            DexterTransport::Http => self.call_http(&payload).await?,
            DexterTransport::WebSocket => self.call_websocket(&payload).await?,
        };

        let result = self.parse_response(&raw, request.frame_width, request.frame_height)?;
        self.label_guard.verify_ground_result(request, &result)?;
        self.cache.insert(cache_key, result.clone());
        Ok(result)
    }
}

fn parse_dexter_step(step: &Value, frame_width: u32, frame_height: u32) -> Option<MotorActionStep> {
    let kind_str = step
        .get("action")
        .or_else(|| step.get("kind"))
        .or_else(|| step.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("click");
    let kind = match kind_str.to_ascii_lowercase().as_str() {
        "move" | "mouse_move" => MotorStepKind::Move,
        "double_click" | "doubleclick" => MotorStepKind::DoubleClick,
        "right_click" | "rightclick" => MotorStepKind::RightClick,
        "drag" => MotorStepKind::Drag,
        "key" | "key_press" | "keypress" => MotorStepKind::KeyPress,
        "scroll" => MotorStepKind::Scroll,
        "wait" | "pause" => MotorStepKind::Wait,
        _ => MotorStepKind::Click,
    };

    let (raw_x, raw_y) = extract_normalized_xy_from_value(step)?;
    let point = denormalize_flexible_xy(raw_x, raw_y, frame_width, frame_height);
    let norm = to_unit_pair(raw_x, raw_y);
    let duration_ms = step
        .get("duration_ms")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(50);
    let payload = step
        .get("payload")
        .or_else(|| step.get("text"))
        .or_else(|| step.get("key"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    Some(MotorActionStep {
        kind,
        point,
        normalized: norm,
        duration_ms,
        payload,
    })
}

// ============================================================================
// 4. OpenAiCompatVlaGrounder (Holo / Deixis / Swooplet / UI-TARS / Qwen3-VL)
// ============================================================================

/// Local open-weight visual grounding model family served via Ollama / `llama-server` / vLLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VlaModelFamily {
    Holo31_08B,
    Deixis08B,
    Deixis4B,
    SwoopletOmni2B,
    UiTars15_7B,
    Qwen3Vl,
}

impl VlaModelFamily {
    pub const fn default_model_id(self) -> &'static str {
        match self {
            Self::Holo31_08B => "Hcompany/Holo-3.1-0.8B",
            Self::Deixis08B => "deixis-0.8b",
            Self::Deixis4B => "deixis-4b",
            Self::SwoopletOmni2B => "swooplet-omni-2b",
            Self::UiTars15_7B => "ByteDance-Seed/UI-TARS-1.5-7B",
            Self::Qwen3Vl => "qwen3-vl:8b",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Holo31_08B => "Holo-3.1-0.8B",
            Self::Deixis08B => "Deixis-0.8B",
            Self::Deixis4B => "Deixis-4B",
            Self::SwoopletOmni2B => "Swooplet-Omni-2B",
            Self::UiTars15_7B => "UI-TARS-1.5-7B",
            Self::Qwen3Vl => "Qwen3-VL",
        }
    }
}

/// OpenAI-compatible (`/v1/chat/completions`) local VLA visual grounder supporting:
/// - `Holo-3.1-0.8B`, `Deixis-0.8B/4B`, `Swooplet-Omni-2B`, `UI-TARS-1.5-7B`, `Qwen3-VL`
/// - `0..1000` normalized coordinate parsing across JSON, `<point>`, `box_2d`, and DSL formats
/// - 2-pass coarse-to-fine 2x crop zoom for small UI controls (`<3%` display area)
/// - `coordinate_spread` uncertainty calibration over `top_logprobs`
/// - [`LabelContradictionGuard`] verification against live AX/OCR nodes
#[derive(Clone)]
pub struct OpenAiCompatVlaGrounder {
    transport: HttpTransport,
    family: VlaModelFamily,
    model: String,
    api_key: Option<ProviderSecret>,
    small_control_area_ratio: f32,
    zoom_factor: f32,
    enable_two_pass_zoom: bool,
    max_coordinate_spread_px: f32,
    top_logprobs: u8,
    label_guard: LabelContradictionGuard,
}

impl fmt::Debug for OpenAiCompatVlaGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatVlaGrounder")
            .field("base_url", &self.transport.base_url())
            .field("family", &self.family)
            .field("model", &self.model)
            .field("small_control_area_ratio", &self.small_control_area_ratio)
            .field("max_coordinate_spread_px", &self.max_coordinate_spread_px)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatVlaGrounder {
    pub const ENDPOINT_PATH: &'static str = "/v1/chat/completions";

    pub fn new(
        base_url: impl Into<String>,
        family: VlaModelFamily,
        model: impl Into<String>,
    ) -> Result<Self, VlaError> {
        Self::with_http_config(base_url, family, model, &HttpTransportConfig::default())
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        family: VlaModelFamily,
        model: impl Into<String>,
        config: &HttpTransportConfig,
    ) -> Result<Self, VlaError> {
        let transport = HttpTransport::with_config(base_url, config)?;
        Ok(Self {
            transport,
            family,
            model: model.into(),
            api_key: None,
            small_control_area_ratio: DEFAULT_SMALL_CONTROL_AREA_RATIO,
            zoom_factor: DEFAULT_ZOOM_FACTOR,
            enable_two_pass_zoom: true,
            max_coordinate_spread_px: DEFAULT_MAX_COORDINATE_SPREAD_PX,
            top_logprobs: 10,
            label_guard: LabelContradictionGuard::new(),
        })
    }

    pub fn preset(base_url: impl Into<String>, family: VlaModelFamily) -> Result<Self, VlaError> {
        Self::new(base_url, family, family.default_model_id())
    }

    #[must_use]
    pub fn with_api_key(mut self, api_key: ProviderSecret) -> Self {
        self.api_key = Some(api_key);
        self
    }

    #[must_use]
    pub fn with_small_control_area_ratio(mut self, ratio: f32) -> Self {
        self.small_control_area_ratio = ratio.clamp(0.0, 1.0);
        self
    }

    #[must_use]
    pub fn with_two_pass_zoom(mut self, enabled: bool) -> Self {
        self.enable_two_pass_zoom = enabled;
        self
    }

    #[must_use]
    pub fn with_max_coordinate_spread_px(mut self, max_spread_px: f32) -> Self {
        self.max_coordinate_spread_px = max_spread_px.max(1.0);
        self
    }

    pub fn family(&self) -> VlaModelFamily {
        self.family
    }

    /// Builds the OpenAI-compatible `/v1/chat/completions` JSON request with `logprobs: true`.
    pub fn build_chat_request(
        &self,
        image_bytes: &[u8],
        encoding: FrameEncoding,
        target_prompt: &str,
        crop_rect: Option<Rect>,
    ) -> Value {
        let b64 = BASE64.encode(image_bytes);
        let mime = encoding.mime_type();
        let pass_instruction = if let Some(crop) = crop_rect {
            format!(
                "Pass 2 zoomed crop ({}x{} at origin {},{}): locate '{}' in normalized 0..1000 coordinates within this zoomed crop. Reply ONLY with JSON {{\"x\": <0..1000>, \"y\": <0..1000>, \"box_2d\": [ymin, xmin, ymax, xmax]}}.",
                crop.width, crop.height, crop.x, crop.y, target_prompt
            )
        } else {
            format!(
                "Locate '{target_prompt}' in normalized 0..1000 coordinates (top-left 0,0; bottom-right 1000,1000). Reply ONLY with JSON {{\"x\": <0..1000>, \"y\": <0..1000>, \"box_2d\": [ymin, xmin, ymax, xmax]}}."
            )
        };

        json!({
            "model": self.model,
            "temperature": 0.0,
            "max_tokens": 64,
            "logprobs": true,
            "top_logprobs": self.top_logprobs,
            "messages": [
                {
                    "role": "system",
                    "content": format!("You are a precision {} UI grounding model. Output normalized 0..1000 screen coordinates.", self.family.display_name()),
                },
                {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": pass_instruction },
                        { "type": "image_url", "image_url": { "url": format!("data:{mime};base64,{b64}") } }
                    ]
                }
            ]
        })
    }

    async fn run_single_pass(
        &self,
        image_bytes: &[u8],
        encoding: FrameEncoding,
        target_prompt: &str,
        region_width: u32,
        region_height: u32,
        crop_rect: Option<Rect>,
    ) -> Result<ParsedVlaPass, VlaError> {
        let body = self.build_chat_request(image_bytes, encoding, target_prompt, crop_rect);
        let auth = self
            .api_key
            .as_ref()
            .filter(|k| !k.is_empty())
            .map(|k| format!("Bearer {}", k.expose()));
        let mut headers = Vec::new();
        if let Some(auth_val) = auth.as_deref() {
            headers.push(("authorization", auth_val));
        }

        let raw = self
            .transport
            .post_json(Self::ENDPOINT_PATH, &headers, &body)
            .await?;

        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| VlaError::InvalidResponse(format!("invalid VLA chat JSON: {e}")))?;

        let content = val
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                VlaError::InvalidResponse("missing choices[0].message.content".to_owned())
            })?;

        let (norm_x, norm_y, norm_box) = parse_normalized_0_1000_output(content)?;
        let scaler = NormalizedCoordScaler::new(region_width, region_height);
        let (px, py) = scaler.denormalize_point(norm_x, norm_y);
        let bounds = norm_box.map(|b| scaler.denormalize_box_2d(b));

        // Compute `coordinate_spread` uncertainty from `choices[0].logprobs.content`.
        let spread_px = compute_coordinate_spread_px(&val, region_width, region_height);
        if let Some(spread) = spread_px
            && spread > self.max_coordinate_spread_px
        {
            return Err(VlaError::UncertainCoordinates {
                spread_px: spread,
                max_spread_px: self.max_coordinate_spread_px,
            });
        }

        let confidence = spread_px.map_or(0.9, |s| {
            (1.0 - (s / (self.max_coordinate_spread_px * 2.0))).clamp(0.05, 0.99)
        });

        Ok(ParsedVlaPass {
            local_point: Point { x: px, y: py },
            local_bounds: bounds,
            confidence,
            spread_px,
        })
    }

    fn should_run_zoom_pass(&self, request: &GroundRequest, pass1: &ParsedVlaPass) -> bool {
        if !self.enable_two_pass_zoom || request.frame_width < 4 || request.frame_height < 4 {
            return false;
        }
        let frame_area = f64::from(request.frame_width) * f64::from(request.frame_height);
        if frame_area <= 0.0 {
            return false;
        }

        let candidate_box = pass1.local_bounds.or(request.fovea_region).or_else(|| {
            request
                .ax_ocr_candidates
                .iter()
                .find(|n| rect_contains(n.bounds, pass1.local_point))
                .map(|n| n.bounds)
        });

        if let Some(b) = candidate_box {
            let box_area = f64::from(b.width) * f64::from(b.height);
            #[allow(clippy::cast_possible_truncation)]
            let area_ratio = (box_area / frame_area) as f32;
            return area_ratio < self.small_control_area_ratio;
        }
        false
    }
}

#[derive(Debug, Clone)]
struct ParsedVlaPass {
    local_point: Point,
    local_bounds: Option<Rect>,
    confidence: f32,
    spread_px: Option<f32>,
}

#[async_trait]
impl VisualGrounder for OpenAiCompatVlaGrounder {
    fn name(&self) -> &'static str {
        self.family.display_name()
    }

    async fn ground(&self, request: &GroundRequest) -> Result<GroundResult, VlaError> {
        let pass1 = self
            .run_single_pass(
                &request.frame_bytes,
                request.encoding,
                &request.target_prompt,
                request.frame_width,
                request.frame_height,
                None,
            )
            .await?;

        let (final_point, final_bounds, final_confidence, final_spread, zoom_used, zoom_crop) =
            if self.should_run_zoom_pass(request, &pass1) {
                let crop = compute_zoom_crop_rect(
                    pass1.local_point,
                    request.frame_width,
                    request.frame_height,
                    self.zoom_factor,
                );
                // Only run Pass-2 zoom if we can actually crop the image bytes! Sending an
                // uncropped full-frame JPEG/PNG while mapping results onto `crop` corrupts coords.
                if let Some(cropped_bytes) = try_extract_zoom_crop_bytes(request, crop) {
                    let pass2 = self
                        .run_single_pass(
                            &cropped_bytes,
                            request.encoding,
                            &request.target_prompt,
                            crop.width,
                            crop.height,
                            Some(crop),
                        )
                        .await?;

                    let mapped_point = Point {
                        x: crop.x.saturating_add(pass2.local_point.x),
                        y: crop.y.saturating_add(pass2.local_point.y),
                    };
                    let mapped_bounds = pass2.local_bounds.map(|b| Rect {
                        x: crop.x.saturating_add(b.x),
                        y: crop.y.saturating_add(b.y),
                        width: b.width,
                        height: b.height,
                    });

                    (
                        mapped_point,
                        mapped_bounds.or(pass1.local_bounds),
                        pass2.confidence,
                        pass2.spread_px.or(pass1.spread_px),
                        true,
                        Some(crop),
                    )
                } else {
                    (
                        pass1.local_point,
                        pass1.local_bounds,
                        pass1.confidence,
                        pass1.spread_px,
                        false,
                        None,
                    )
                }
            } else {
                (
                    pass1.local_point,
                    pass1.local_bounds,
                    pass1.confidence,
                    pass1.spread_px,
                    false,
                    None,
                )
            };

        validate_point_in_bounds(final_point, request.frame_width, request.frame_height)?;

        let result = GroundResult {
            point: final_point,
            bounds: final_bounds,
            confidence: final_confidence,
            coordinate_spread_px: final_spread,
            action_chunk: Vec::new(),
            zoom_pass_used: zoom_used,
            zoom_crop_rect: zoom_crop,
            cache_hit: false,
            grounder_name: format!("{}:{}", self.family.display_name(), self.model),
            agreement: None,
        };

        self.label_guard.verify_ground_result(request, &result)?;
        Ok(result)
    }
}

/// Computes a `zoom_factor` crop rectangle centered on `center`, clamped inside the frame.
pub fn compute_zoom_crop_rect(
    center: Point,
    frame_width: u32,
    frame_height: u32,
    zoom_factor: f32,
) -> Rect {
    let factor = f64::from(zoom_factor.max(1.0));
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let crop_w = ((f64::from(frame_width) / factor).round() as u32)
        .max(1)
        .min(frame_width);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let crop_h = ((f64::from(frame_height) / factor).round() as u32)
        .max(1)
        .min(frame_height);

    let half_w = i64::from(crop_w) / 2;
    let half_h = i64::from(crop_h) / 2;
    let max_x = i64::from(frame_width.saturating_sub(crop_w));
    let max_y = i64::from(frame_height.saturating_sub(crop_h));

    let x = (i64::from(center.x) - half_w).clamp(0, max_x);
    let y = (i64::from(center.y) - half_h).clamp(0, max_y);

    Rect {
        x: i32::try_from(x).unwrap_or(0),
        y: i32::try_from(y).unwrap_or(0),
        width: crop_w,
        height: crop_h,
    }
}

fn try_extract_zoom_crop_bytes(request: &GroundRequest, crop: Rect) -> Option<Vec<u8>> {
    if let Some(cb) = &request.crop_callback
        && let Some(cropped) = cb(&request.frame_bytes, crop)
    {
        return Some(cropped);
    }
    crop_raw_frame_bytes(
        &request.frame_bytes,
        request.frame_width,
        request.frame_height,
        request.encoding,
        crop,
    )
}

fn crop_raw_frame_bytes(
    bytes: &[u8],
    frame_width: u32,
    frame_height: u32,
    encoding: FrameEncoding,
    crop: Rect,
) -> Option<Vec<u8>> {
    let bpp: usize = match encoding {
        FrameEncoding::RawRgb => 3,
        FrameEncoding::RawRgba => 4,
        FrameEncoding::Jpeg | FrameEncoding::Png => return None,
    };
    let fw = usize::try_from(frame_width).ok()?;
    let fh = usize::try_from(frame_height).ok()?;
    if bytes.len() < fw.checked_mul(fh)?.checked_mul(bpp)? {
        return None;
    }
    let cx = usize::try_from(crop.x.max(0)).ok()?.min(fw);
    let cy = usize::try_from(crop.y.max(0)).ok()?.min(fh);
    let cw = usize::try_from(crop.width).ok()?.min(fw.saturating_sub(cx));
    let ch = usize::try_from(crop.height)
        .ok()?
        .min(fh.saturating_sub(cy));
    let mut out = Vec::with_capacity(cw * ch * bpp);
    for row in cy..cy + ch {
        let row_start = (row * fw + cx) * bpp;
        let row_end = row_start + cw * bpp;
        out.extend_from_slice(&bytes[row_start..row_end]);
    }
    Some(out)
}

/// Parses `0..1000` normalized coordinates from JSON, `<point>x y</point>`, `box_2d`,
/// `click(start_box='(x,y)')`, `CLICK(x, y)`, or `(x, y)` model outputs.
pub fn parse_normalized_0_1000_output(
    content: &str,
) -> Result<(i32, i32, Option<[i32; 4]>), VlaError> {
    let trimmed = content.trim();

    // 1. Try direct or embedded JSON object.
    if let Some(json_slice) = extract_first_json_object(trimmed)
        && let Ok(val) = serde_json::from_str::<Value>(json_slice)
    {
        let box_2d = extract_norm_box_2d(&val);
        if let Some((nx, ny)) = extract_normalized_xy_from_value(&val) {
            let (ix, iy) = pair_to_0_1000(nx, ny);
            return Ok((ix, iy, box_2d));
        }
        if let Some(b) = box_2d {
            let cx = (b[1] + b[3]) / 2;
            let cy = (b[0] + b[2]) / 2;
            return Ok((cx.clamp(0, 1000), cy.clamp(0, 1000), Some(b)));
        }
    }

    // 2. Try Qwen3-VL / Holo `<point>x y</point>` tag.
    if let Some(start) = trimmed.find("<point>")
        && let Some(end) = trimmed[start + 7..].find("</point>")
    {
        let inner = &trimmed[start + 7..start + 7 + end];
        let nums = extract_numbers(inner);
        if nums.len() >= 2 {
            let (ix, iy) = pair_to_0_1000(nums[0], nums[1]);
            return Ok((ix, iy, None));
        }
    }

    // 3. Try box tags or UI-TARS / DSL `(x, y)` / `(x1, y1), (x2, y2)` coordinate tuples.
    let nums = extract_numbers(trimmed);
    if nums.len() == 4 && (trimmed.contains("box") || trimmed.contains("bbox")) {
        let [x1, y1, x2, y2] = quad_to_0_1000([nums[0], nums[1], nums[2], nums[3]]);
        return Ok((
            (x1 + x2) / 2,
            (y1 + y2) / 2,
            Some([y1.min(y2), x1.min(x2), y1.max(y2), x1.max(x2)]),
        ));
    }
    if nums.len() >= 2 {
        let (ix, iy) = pair_to_0_1000(nums[0], nums[1]);
        return Ok((ix, iy, None));
    }

    Err(VlaError::InvalidResponse(format!(
        "could not parse 0..1000 normalized coordinates from VLA output: '{trimmed}'"
    )))
}

/// Computes uncertainty spread (in desktop pixels) over `choices[0].logprobs.content`
/// for predicted numeric coordinate tokens, grouping contiguous BPE multi-token numeric spans
/// (e.g. `"5"` + `"00"` for `500`) so each coordinate's leading/contributing token variance is
/// scaled cleanly into `0..1000` normalized units and then into pixels.
#[allow(clippy::too_many_lines)]
pub fn compute_coordinate_spread_px(
    response_json: &Value,
    region_width: u32,
    region_height: u32,
) -> Option<f32> {
    let tokens = response_json
        .pointer("/choices/0/logprobs/content")
        .and_then(Value::as_array)?;

    // Group contiguous digit/decimal tokens into multi-token numeric spans.
    // A new span starts whenever the raw token has leading whitespace/punctuation or follows
    // a non-numeric token (preserving single-token mocks like ["750", "250"] while also
    // reassembling BPE splits like ["5", "00", ",", "2", "50"] -> [("5","00"), ("2","50")]!).
    let mut spans: Vec<Vec<(String, &Value)>> = Vec::new();
    let mut current_span: Vec<(String, &Value)> = Vec::new();

    for token_entry in tokens {
        let Some(chosen) = token_entry.get("token").and_then(Value::as_str) else {
            if !current_span.is_empty() {
                spans.push(std::mem::take(&mut current_span));
            }
            continue;
        };
        let has_leading_delim = chosen
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || matches!(c, ',' | ':' | '(' | '[' | '"' | '\''));
        let has_trailing_delim = chosen
            .chars()
            .last()
            .is_some_and(|c| c.is_whitespace() || matches!(c, ',' | ')' | ']' | '}' | '"' | '\''));
        let cleaned = chosen.trim().trim_matches(|c: char| {
            matches!(c, ',' | '"' | '\'' | '(' | ')' | '[' | ']' | ':' | '}')
        });
        let is_pure_digits = !cleaned.is_empty() && cleaned.chars().all(|c| c.is_ascii_digit());

        if parse_numeric_token(chosen).is_some() {
            // Two back-to-back multi-digit tokens without delimiters only happen in single-token
            // synthetic/full-number tokenizers if the combined string would exceed 1000 (>3 digits).
            let existing_digits: usize = current_span.iter().map(|(s, _)| s.len()).sum();
            let would_overflow_coord =
                is_pure_digits && !current_span.is_empty() && existing_digits + cleaned.len() > 4;

            if (has_leading_delim || would_overflow_coord || !is_pure_digits)
                && !current_span.is_empty()
            {
                spans.push(std::mem::take(&mut current_span));
            }
            current_span.push((cleaned.to_owned(), token_entry));
            if has_trailing_delim {
                spans.push(std::mem::take(&mut current_span));
            }
        } else if !current_span.is_empty() {
            spans.push(std::mem::take(&mut current_span));
        }
    }
    if !current_span.is_empty() {
        spans.push(current_span);
    }

    let mut coord_stds_norm: Vec<f64> = Vec::new();
    for span in spans {
        // Compute variance across the span by scaling each token's local digit spread by its
        // place-value multiplier (10^(trailing_digits)) and combining variances in quadrature.
        let total_digits: usize = span.iter().map(|(s, _)| s.len()).sum();
        let mut remaining_digits = total_digits;
        let mut span_variance = 0.0_f64;

        for (cleaned, token_entry) in span {
            remaining_digits = remaining_digits.saturating_sub(cleaned.len());
            let place_scale = if remaining_digits > 0 && remaining_digits <= 4 {
                10_f64.powi(i32::try_from(remaining_digits).unwrap_or(0))
            } else {
                1.0
            };

            let Some(top) = token_entry.get("top_logprobs").and_then(Value::as_array) else {
                continue;
            };
            let mut candidates: Vec<(f64, f64)> = Vec::new();
            for alt in top {
                let Some(alt_tok) = alt.get("token").and_then(Value::as_str) else {
                    continue;
                };
                let Some(alt_lp) = alt.get("logprob").and_then(Value::as_f64) else {
                    continue;
                };
                if !alt_lp.is_finite() {
                    continue;
                }
                if let Some(val) = parse_numeric_token(alt_tok) {
                    candidates.push((val * place_scale, alt_lp));
                }
            }

            if candidates.len() < 2 {
                continue;
            }
            let max_lp = candidates
                .iter()
                .map(|(_, lp)| *lp)
                .fold(f64::NEG_INFINITY, f64::max);
            let weights: Vec<f64> = candidates
                .iter()
                .map(|(_, lp)| (lp - max_lp).exp())
                .collect();
            let sum_w: f64 = weights.iter().sum();
            if sum_w <= 0.0 || !sum_w.is_finite() {
                continue;
            }
            let mean: f64 = candidates
                .iter()
                .zip(&weights)
                .map(|((v, _), w)| v * (w / sum_w))
                .sum();
            let variance: f64 = candidates
                .iter()
                .zip(&weights)
                .map(|((v, _), w)| (v - mean).powi(2) * (w / sum_w))
                .sum();
            span_variance += variance.max(0.0);
        }

        coord_stds_norm.push(span_variance.sqrt());
    }

    if coord_stds_norm.is_empty() {
        return None;
    }

    let horizontal_std_norm = coord_stds_norm.first().copied().unwrap_or(0.0);
    let vertical_std_norm = coord_stds_norm.get(1).copied().unwrap_or(0.0);
    let horizontal_std_px = horizontal_std_norm * f64::from(region_width) / 1000.0;
    let vertical_std_px = vertical_std_norm * f64::from(region_height) / 1000.0;

    #[allow(clippy::cast_possible_truncation)]
    Some(horizontal_std_px.hypot(vertical_std_px) as f32)
}

fn parse_numeric_token(raw: &str) -> Option<f64> {
    let cleaned = raw
        .trim()
        .trim_matches(|c: char| matches!(c, ',' | '"' | '\'' | '(' | ')' | '[' | ']'));
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
}

// ============================================================================
// 5. EnsembleGrounder (Dual-Grounder Consensus + >64 px Disagreement & Referee)
// ============================================================================

/// Detailed outcome returned by [`EnsembleGrounder::ground_detailed`].
#[derive(Debug, Clone, PartialEq)]
pub enum EnsembleOutcome {
    Agreed(GroundResult),
    Disagreement {
        primary: Box<GroundResult>,
        secondary: Box<GroundResult>,
        distance_px: f32,
        max_divergence_px: f32,
    },
}

/// Runs two [`VisualGrounder`] implementations concurrently (e.g. local Deixis + Qwen3-VL, or
/// AX + VLA) and verifies spatial consensus.
///
/// When the two grounders diverge by more than `max_divergence_px` (default `64.0 px`):
/// - If a `referee` grounder is configured, invokes the referee to break the tie (accepting the
///   consensus pair within `max_divergence_px`, or failing closed if all three diverge).
/// - Otherwise flags disagreement (`VlaError::GrounderDisagreement` / `EnsembleOutcome::Disagreement`)
///   for referee arbitration or human confirmation!
#[derive(Clone)]
pub struct EnsembleGrounder {
    primary: Arc<dyn VisualGrounder>,
    secondary: Arc<dyn VisualGrounder>,
    referee: Option<Arc<dyn VisualGrounder>>,
    max_divergence_px: f32,
    label_guard: LabelContradictionGuard,
}

impl fmt::Debug for EnsembleGrounder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnsembleGrounder")
            .field("primary", &self.primary.name())
            .field("secondary", &self.secondary.name())
            .field("has_referee", &self.referee.is_some())
            .field("max_divergence_px", &self.max_divergence_px)
            .finish_non_exhaustive()
    }
}

impl EnsembleGrounder {
    pub fn new(primary: Arc<dyn VisualGrounder>, secondary: Arc<dyn VisualGrounder>) -> Self {
        Self {
            primary,
            secondary,
            referee: None,
            max_divergence_px: DEFAULT_MAX_ENSEMBLE_DIVERGENCE_PX,
            label_guard: LabelContradictionGuard::new(),
        }
    }

    #[must_use]
    pub fn with_max_divergence_px(mut self, max_divergence_px: f32) -> Self {
        self.max_divergence_px = max_divergence_px.max(1.0);
        self
    }

    #[must_use]
    pub fn with_referee(mut self, referee: Arc<dyn VisualGrounder>) -> Self {
        self.referee = Some(referee);
        self
    }

    /// Runs both grounders concurrently and returns either an agreed fused [`GroundResult`] or
    /// an explicit [`EnsembleOutcome::Disagreement`] for arbitration/confirmation.
    pub async fn ground_detailed(
        &self,
        request: &GroundRequest,
    ) -> Result<EnsembleOutcome, VlaError> {
        let (res_primary, res_secondary) =
            tokio::join!(self.primary.ground(request), self.secondary.ground(request));

        let primary = res_primary?;
        let secondary = res_secondary?;

        let distance_px = euclidean_distance_px(primary.point, secondary.point);
        if distance_px <= self.max_divergence_px {
            let fused = fuse_pair(&primary, &secondary, distance_px, None);
            self.label_guard.verify_ground_result(request, &fused)?;
            return Ok(EnsembleOutcome::Agreed(fused));
        }

        // Optional 3rd referee arbitration when primary & secondary diverge by >64 px.
        if let Some(referee) = &self.referee {
            let ref_res = referee.ground(request).await?;
            let d_prim = euclidean_distance_px(primary.point, ref_res.point);
            let d_sec = euclidean_distance_px(secondary.point, ref_res.point);

            if d_prim <= self.max_divergence_px && d_prim <= d_sec {
                let fused = fuse_pair(&primary, &ref_res, d_prim, Some(referee.name().to_owned()));
                self.label_guard.verify_ground_result(request, &fused)?;
                return Ok(EnsembleOutcome::Agreed(fused));
            }
            if d_sec <= self.max_divergence_px {
                let fused = fuse_pair(&secondary, &ref_res, d_sec, Some(referee.name().to_owned()));
                self.label_guard.verify_ground_result(request, &fused)?;
                return Ok(EnsembleOutcome::Agreed(fused));
            }
        }

        Ok(EnsembleOutcome::Disagreement {
            primary: Box::new(primary),
            secondary: Box::new(secondary),
            distance_px,
            max_divergence_px: self.max_divergence_px,
        })
    }
}

#[async_trait]
impl VisualGrounder for EnsembleGrounder {
    fn name(&self) -> &'static str {
        "ensemble-grounder"
    }

    async fn ground(&self, request: &GroundRequest) -> Result<GroundResult, VlaError> {
        match self.ground_detailed(request).await? {
            EnsembleOutcome::Agreed(res) => Ok(res),
            EnsembleOutcome::Disagreement {
                primary,
                secondary,
                distance_px,
                max_divergence_px,
            } => Err(VlaError::GrounderDisagreement {
                primary_name: primary.grounder_name,
                secondary_name: secondary.grounder_name,
                primary_point: primary.point,
                secondary_point: secondary.point,
                distance_px,
                max_divergence_px,
            }),
        }
    }
}

fn fuse_pair(
    first: &GroundResult,
    second: &GroundResult,
    distance_px: f32,
    referee_used: Option<String>,
) -> GroundResult {
    let weight_first = f64::from(first.confidence.max(0.05));
    let weight_second = f64::from(second.confidence.max(0.05));
    let weight_sum = weight_first + weight_second;
    #[allow(clippy::cast_possible_truncation)]
    let fused_x = ((f64::from(first.point.x) * weight_first
        + f64::from(second.point.x) * weight_second)
        / weight_sum)
        .round() as i32;
    #[allow(clippy::cast_possible_truncation)]
    let fused_y = ((f64::from(first.point.y) * weight_first
        + f64::from(second.point.y) * weight_second)
        / weight_sum)
        .round() as i32;

    GroundResult {
        point: Point {
            x: fused_x,
            y: fused_y,
        },
        bounds: first.bounds.or(second.bounds),
        confidence: f32::midpoint(first.confidence, second.confidence),
        coordinate_spread_px: match (first.coordinate_spread_px, second.coordinate_spread_px) {
            (Some(sa), Some(sb)) => Some(sa.max(sb)),
            (Some(spread), None) | (None, Some(spread)) => Some(spread),
            (None, None) => None,
        },
        action_chunk: if first.action_chunk.is_empty() {
            second.action_chunk.clone()
        } else {
            first.action_chunk.clone()
        },
        zoom_pass_used: first.zoom_pass_used || second.zoom_pass_used,
        zoom_crop_rect: first.zoom_crop_rect.or(second.zoom_crop_rect),
        cache_hit: first.cache_hit && second.cache_hit,
        grounder_name: format!("ensemble({}+{})", first.grounder_name, second.grounder_name),
        agreement: Some(EnsembleAgreement {
            primary_name: first.grounder_name.clone(),
            secondary_name: second.grounder_name.clone(),
            primary_point: first.point,
            secondary_point: second.point,
            distance_px,
            agreed: true,
            referee_used,
        }),
    }
}

/// Computes Euclidean pixel distance between two screen points.
pub fn euclidean_distance_px(a: Point, b: Point) -> f32 {
    let dx = f64::from(a.x) - f64::from(b.x);
    let dy = f64::from(a.y) - f64::from(b.y);
    #[allow(clippy::cast_possible_truncation)]
    {
        dx.hypot(dy) as f32
    }
}

// ============================================================================
// Shared parsing & coordinate helpers
// ============================================================================

fn validate_point_in_bounds(
    point: Point,
    frame_width: u32,
    frame_height: u32,
) -> Result<(), VlaError> {
    let max_x = i64::from(frame_width);
    let max_y = i64::from(frame_height);
    if i64::from(point.x) < 0
        || i64::from(point.y) < 0
        || i64::from(point.x) > max_x
        || i64::from(point.y) > max_y
    {
        return Err(VlaError::OutOfBounds {
            point,
            frame_width,
            frame_height,
        });
    }
    Ok(())
}

fn extract_normalized_xy_from_value(val: &Value) -> Option<(f64, f64)> {
    if let (Some(x), Some(y)) = (
        val.get("x").and_then(Value::as_f64),
        val.get("y").and_then(Value::as_f64),
    ) {
        return Some((x, y));
    }
    if let Some(arr) = val
        .get("point")
        .or_else(|| val.get("coords"))
        .or_else(|| val.get("coordinate"))
        .and_then(Value::as_array)
        && arr.len() >= 2
        && let (Some(x), Some(y)) = (arr[0].as_f64(), arr[1].as_f64())
    {
        return Some((x, y));
    }
    None
}

fn extract_norm_box_2d(val: &Value) -> Option<[i32; 4]> {
    // Gemini / Qwen `box_2d: [ymin, xmin, ymax, xmax]`
    if let Some(arr) = val.get("box_2d").and_then(Value::as_array)
        && arr.len() == 4
    {
        let nums: Option<Vec<f64>> = arr.iter().map(Value::as_f64).collect();
        if let Some(n) = nums {
            return Some(quad_to_0_1000([n[0], n[1], n[2], n[3]]));
        }
    }
    // `bbox_2d: [xmin, ymin, xmax, ymax]` -> reorder to `[ymin, xmin, ymax, xmax]`
    if let Some(arr) = val.get("bbox_2d").and_then(Value::as_array)
        && arr.len() == 4
    {
        let nums: Option<Vec<f64>> = arr.iter().map(Value::as_f64).collect();
        if let Some(n) = nums {
            return Some(quad_to_0_1000([n[1], n[0], n[3], n[2]]));
        }
    }
    None
}

fn extract_box_from_value(val: &Value, frame_width: u32, frame_height: u32) -> Option<Rect> {
    let b = extract_norm_box_2d(val)?;
    Some(NormalizedCoordScaler::new(frame_width, frame_height).denormalize_box_2d(b))
}

fn denormalize_flexible_xy(raw_x: f64, raw_y: f64, frame_width: u32, frame_height: u32) -> Point {
    let (ux, uy) = to_unit_pair(raw_x, raw_y);
    #[allow(clippy::cast_possible_truncation)]
    let x = (f64::from(ux) * f64::from(frame_width)).round() as i32;
    #[allow(clippy::cast_possible_truncation)]
    let y = (f64::from(uy) * f64::from(frame_height)).round() as i32;
    Point { x, y }
}

/// Converts a coordinate pair to unit `[0.0, 1.0]` scale using pair-level disambiguation:
/// only treats `[0.0..=1.0]` as unit-normalized when BOTH coordinates are in `0.0..=1.0` AND
/// at least one is fractional (or both are `0.0`/`1.0` with neither appearing as an integer `1`
/// pixel index alongside `0` in `0..1000` space when explicitly fractional).
fn to_unit_pair(raw_x: f64, raw_y: f64) -> (f32, f32) {
    let both_in_unit = (0.0..=1.0).contains(&raw_x) && (0.0..=1.0).contains(&raw_y);
    let any_fractional = raw_x.fract() != 0.0 || raw_y.fract() != 0.0;
    if both_in_unit && (any_fractional || (raw_x == 0.0 && raw_y == 0.0)) {
        (clamp_unit_f64(raw_x), clamp_unit_f64(raw_y))
    } else {
        (
            clamp_unit_f64(raw_x / 1000.0),
            clamp_unit_f64(raw_y / 1000.0),
        )
    }
}

fn pair_to_0_1000(raw_x: f64, raw_y: f64) -> (i32, i32) {
    let both_in_unit = (0.0..=1.0).contains(&raw_x) && (0.0..=1.0).contains(&raw_y);
    let any_fractional = raw_x.fract() != 0.0 || raw_y.fract() != 0.0;
    if both_in_unit && any_fractional {
        #[allow(clippy::cast_possible_truncation)]
        (
            (raw_x * 1000.0).round().clamp(0.0, 1000.0) as i32,
            (raw_y * 1000.0).round().clamp(0.0, 1000.0) as i32,
        )
    } else {
        #[allow(clippy::cast_possible_truncation)]
        (
            raw_x.round().clamp(0.0, 1000.0) as i32,
            raw_y.round().clamp(0.0, 1000.0) as i32,
        )
    }
}

fn quad_to_0_1000(vals: [f64; 4]) -> [i32; 4] {
    let all_in_unit = vals.iter().all(|v| (0.0..=1.0).contains(v));
    let any_fractional = vals.iter().any(|v| v.fract() != 0.0);
    if all_in_unit && any_fractional {
        vals.map(|v| {
            #[allow(clippy::cast_possible_truncation)]
            {
                (v * 1000.0).round().clamp(0.0, 1000.0) as i32
            }
        })
    } else {
        vals.map(|v| {
            #[allow(clippy::cast_possible_truncation)]
            {
                v.round().clamp(0.0, 1000.0) as i32
            }
        })
    }
}

fn clamp_unit_f64(v: f64) -> f32 {
    #[allow(clippy::cast_possible_truncation)]
    {
        v.clamp(0.0, 1.0) as f32
    }
}

fn extract_first_json_object(input: &str) -> Option<&str> {
    let start = input.find('{')?;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (offset, ch) in input[start..].char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&input[start..=start + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_numbers(input: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let mut buf = String::new();
    for ch in input.chars() {
        if ch.is_ascii_digit() || (ch == '.' && !buf.is_empty() && !buf.contains('.')) {
            buf.push(ch);
        } else if !buf.is_empty() {
            if let Ok(v) = buf.parse::<f64>() {
                out.push(v);
            }
            buf.clear();
        }
    }
    if !buf.is_empty()
        && let Ok(v) = buf.parse::<f64>()
    {
        out.push(v);
    }
    out
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::ControlRole;

    use super::*;

    #[test]
    fn parses_0_1000_coordinates_across_vla_formats() {
        let (x, y, b) = parse_normalized_0_1000_output(
            r#"{"x": 500, "y": 250, "box_2d": [230, 480, 270, 520]}"#,
        )
        .expect("json");
        assert_eq!((x, y), (500, 250));
        assert_eq!(b, Some([230, 480, 270, 520]));

        let (x2, y2, _) =
            parse_normalized_0_1000_output("<point>712 188</point>").expect("point tag");
        assert_eq!((x2, y2), (712, 188));

        let (x3, y3, _) =
            parse_normalized_0_1000_output("click(start_box='(320, 640)')").expect("ui-tars");
        assert_eq!((x3, y3), (320, 640));
    }

    #[test]
    fn label_contradiction_guard_blocks_allow_vs_dont_allow_and_delete_vs_cancel() {
        let guard = LabelContradictionGuard::new();
        let nodes = vec![
            ControlNode {
                id: "btn-allow".to_owned(),
                role: ControlRole::Button,
                label: "Allow".to_owned(),
                bounds: Rect {
                    x: 100,
                    y: 200,
                    width: 100,
                    height: 40,
                },
                enabled: true,
                focused: false,
                is_password: false,
                window_id: "w1".to_owned(),
            },
            ControlNode {
                id: "btn-deny".to_owned(),
                role: ControlRole::Button,
                label: "Don't Allow".to_owned(),
                bounds: Rect {
                    x: 220,
                    y: 200,
                    width: 120,
                    height: 40,
                },
                enabled: true,
                focused: false,
                is_password: false,
                window_id: "w1".to_owned(),
            },
            ControlNode {
                id: "btn-delete".to_owned(),
                role: ControlRole::Button,
                label: "Delete".to_owned(),
                bounds: Rect {
                    x: 400,
                    y: 200,
                    width: 100,
                    height: 40,
                },
                enabled: true,
                focused: false,
                is_password: false,
                window_id: "w1".to_owned(),
            },
        ];

        // Asked for "Allow", landed on "Don't Allow" -> BLOCKED!
        assert!(matches!(
            guard.verify("Click Allow", Point { x: 260, y: 220 }, &nodes),
            Err(VlaError::LabelContradiction { .. })
        ));
        // Asked for "Don't Allow", landed on "Allow" -> BLOCKED!
        assert!(matches!(
            guard.verify("Click Don't Allow", Point { x: 150, y: 220 }, &nodes),
            Err(VlaError::LabelContradiction { .. })
        ));
        // Asked for "Cancel", landed on "Delete" -> BLOCKED!
        assert!(matches!(
            guard.verify("Click Cancel", Point { x: 450, y: 220 }, &nodes),
            Err(VlaError::LabelContradiction { .. })
        ));
        // Asked for "Allow", landed on "Allow" -> OK!
        assert!(
            guard
                .verify("Click Allow", Point { x: 150, y: 220 }, &nodes)
                .is_ok()
        );
    }

    #[test]
    fn coordinate_spread_rejects_high_uncertainty_top_logprobs() {
        let tight = json!({
            "choices": [{
                "logprobs": {
                    "content": [
                        { "token": "500", "logprob": -0.05, "top_logprobs": [
                            { "token": "500", "logprob": -0.05 },
                            { "token": "502", "logprob": -3.1 }
                        ]},
                        { "token": "300", "logprob": -0.04, "top_logprobs": [
                            { "token": "300", "logprob": -0.04 },
                            { "token": "301", "logprob": -3.5 }
                        ]}
                    ]
                }
            }]
        });
        let tight_spread = compute_coordinate_spread_px(&tight, 1920, 1080).expect("spread");
        assert!(
            tight_spread < 5.0,
            "tight spread expected < 5 px, got {tight_spread}"
        );

        let wide = json!({
            "choices": [{
                "logprobs": {
                    "content": [
                        { "token": "200", "logprob": -0.7, "top_logprobs": [
                            { "token": "200", "logprob": -0.7 },
                            { "token": "850", "logprob": -0.75 }
                        ]},
                        { "token": "300", "logprob": -0.7, "top_logprobs": [
                            { "token": "300", "logprob": -0.7 },
                            { "token": "700", "logprob": -0.8 }
                        ]}
                    ]
                }
            }]
        });
        let wide_spread = compute_coordinate_spread_px(&wide, 1920, 1080).expect("spread");
        assert!(
            wide_spread > DEFAULT_MAX_COORDINATE_SPREAD_PX,
            "uncertain logprobs should produce wide spread > 40 px, got {wide_spread}"
        );
    }
}
