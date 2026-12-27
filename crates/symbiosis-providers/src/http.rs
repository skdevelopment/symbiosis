//! Shared zero-SDK pooled HTTP/SSE transport and incremental streaming action parser.
//!
//! Enforces:
//! - Pooled `reqwest` (`rustls-tls`) with 120 s keep-alive
//! - `redirect::Policy::none()` to prevent API-key leakage on redirects
//! - TLS `HEAD /` connection pre-warm (`warm_connection`)
//! - Line-by-line async SSE parser ([`SseParser`])
//! - Incremental [`ActionStreamParser`] emitting complete DSL lines and JSON action objects
//!   mid-stream as soon as each line or object closes

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::time::Duration;

use futures_core::Stream;
use futures_util::StreamExt;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use serde_json::Value;
use symbiosis_protocol::{Action, ActionKind, Origin, Rect, TargetRef};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ProviderError;

/// Default HTTP keep-alive idle pool duration (120 seconds).
pub const DEFAULT_POOL_IDLE_TIMEOUT_SECS: u64 = 120;

/// Zeroizing provider API secret wrapper that redacts itself in `Debug` and `Display`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ProviderSecret {
    inner: String,
}

impl ProviderSecret {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            inner: secret.into(),
        }
    }

    pub fn expose(&self) -> &str {
        &self.inner
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for ProviderSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProviderSecret(\"[REDACTED]\")")
    }
}

impl fmt::Display for ProviderSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Configuration for [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct HttpTransportConfig {
    pub pool_idle_timeout: Duration,
    pub tcp_keepalive: Option<Duration>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub pool_max_idle_per_host: usize,
}

impl Default for HttpTransportConfig {
    fn default() -> Self {
        Self {
            pool_idle_timeout: Duration::from_secs(DEFAULT_POOL_IDLE_TIMEOUT_SECS),
            tcp_keepalive: Some(Duration::from_secs(DEFAULT_POOL_IDLE_TIMEOUT_SECS)),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(90),
            pool_max_idle_per_host: 16,
        }
    }
}

/// Boxed async stream of parsed SSE events.
pub type SseStream = Pin<Box<dyn Stream<Item = Result<SseEvent, ProviderError>> + Send>>;

/// Pooled HTTP/SSE transport shared across all live zero-SDK providers.
#[derive(Clone)]
pub struct HttpTransport {
    base_url: String,
    client: reqwest::Client,
}

impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl HttpTransport {
    pub fn new(base_url: impl Into<String>) -> Result<Self, ProviderError> {
        Self::with_config(base_url, &HttpTransportConfig::default())
    }

    pub fn with_config(
        base_url: impl Into<String>,
        config: &HttpTransportConfig,
    ) -> Result<Self, ProviderError> {
        let trimmed = base_url.into().trim_end_matches('/').to_owned();
        let mut builder = reqwest::Client::builder()
            .redirect(Policy::none())
            .pool_idle_timeout(config.pool_idle_timeout)
            .tcp_keepalive(config.tcp_keepalive)
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout);

        if is_loopback_url(&trimmed) {
            builder = builder.no_proxy();
        }

        let client = builder
            .build()
            .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;

        Ok(Self {
            base_url: trimmed,
            client,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn endpoint_url(&self, path: &str) -> String {
        join_endpoint(&self.base_url, path)
    }

    /// Pre-warms TCP + TLS keep-alive connection with an unauthenticated `HEAD /`.
    pub async fn warm_connection(&self) -> Result<(), ProviderError> {
        let url = format!("{}/", self.base_url);
        let response = self
            .client
            .head(&url)
            .send()
            .await
            .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;
        if response.status().is_redirection() {
            return Err(ProviderError::RedirectBlocked);
        }
        Ok(())
    }

    /// Sends a `GET` request with an optional per-request timeout and returns the raw UTF-8 body.
    pub async fn get_text(
        &self,
        endpoint_path: &str,
        extra_headers: &[(&str, &str)],
        timeout_override: Option<Duration>,
    ) -> Result<String, ProviderError> {
        let url = self.endpoint_url(endpoint_path);
        let headers = build_headers(extra_headers, false)?;
        let mut req = self.client.get(&url).headers(headers);
        if let Some(t) = timeout_override {
            req = req.timeout(t);
        }
        let response = req
            .send()
            .await
            .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(ProviderError::RedirectBlocked);
        }

        let text = response
            .text()
            .await
            .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;

        if !status.is_success() {
            return Err(ProviderError::HttpStatus {
                status: status.as_u16(),
                message: truncate_for_error(&text, 512),
            });
        }

        Ok(text)
    }

    /// Sends a JSON `POST` and returns the raw UTF-8 response body.
    pub async fn post_json(
        &self,
        endpoint_path: &str,
        extra_headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<String, ProviderError> {
        let url = self.endpoint_url(endpoint_path);
        let headers = build_headers(extra_headers, false)?;
        let response = self
            .client
            .post(&url)
            .headers(headers)
            .json(body)
            .send()
            .await
            .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(ProviderError::RedirectBlocked);
        }

        let text = response
            .text()
            .await
            .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;

        if !status.is_success() {
            return Err(ProviderError::HttpStatus {
                status: status.as_u16(),
                message: truncate_for_error(&text, 512),
            });
        }

        Ok(text)
    }

    /// Sends a JSON `POST` expecting `text/event-stream` and returns a live incremental SSE stream.
    pub async fn post_sse(
        &self,
        endpoint_path: &str,
        extra_headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<SseStream, ProviderError> {
        let url = self.endpoint_url(endpoint_path);
        let headers = build_headers(extra_headers, true)?;
        let response = self
            .client
            .post(&url)
            .headers(headers)
            .json(body)
            .send()
            .await
            .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(ProviderError::RedirectBlocked);
        }

        if !status.is_success() {
            let text = response
                .text()
                .await
                .map_err(|e| ProviderError::Transport(sanitize_reqwest_error(e)))?;
            return Err(ProviderError::HttpStatus {
                status: status.as_u16(),
                message: truncate_for_error(&text, 512),
            });
        }

        let bytes_stream = response.bytes_stream();
        let stream = futures_util::stream::unfold(
            (bytes_stream, SseParser::new(), VecDeque::new(), false),
            |(mut inner, mut parser, mut pending, mut eof)| async move {
                loop {
                    if let Some(ev) = pending.pop_front() {
                        return Some((Ok(ev), (inner, parser, pending, eof)));
                    }
                    if eof {
                        return None;
                    }
                    match inner.next().await {
                        Some(Ok(chunk)) => {
                            for ev in parser.push_bytes(&chunk) {
                                pending.push_back(ev);
                            }
                        }
                        Some(Err(err)) => {
                            eof = true;
                            return Some((
                                Err(ProviderError::Transport(sanitize_reqwest_error(err))),
                                (inner, parser, pending, eof),
                            ));
                        }
                        None => {
                            eof = true;
                            for ev in parser.finish() {
                                pending.push_back(ev);
                            }
                        }
                    }
                }
            },
        );

        Ok(Box::pin(stream))
    }
}

fn build_headers(extra_headers: &[(&str, &str)], sse: bool) -> Result<HeaderMap, ProviderError> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if sse {
        headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
    }
    for &(name, value) in extra_headers {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| ProviderError::Transport(format!("invalid HTTP header name '{name}'")))?;
        let header_val = HeaderValue::from_str(value).map_err(|_| {
            ProviderError::Transport(format!("invalid HTTP header value for '{name}'"))
        })?;
        headers.insert(header_name, header_val);
    }
    Ok(headers)
}

pub(crate) fn join_endpoint(base_url: &str, endpoint_path: &str) -> String {
    let base = base_url.trim_end_matches('/');
    let path = if endpoint_path.starts_with('/') {
        endpoint_path
    } else {
        return format!("{base}/{endpoint_path}");
    };

    for prefix in ["/api/v1", "/v1beta", "/v1"] {
        if base.ends_with(prefix)
            && let Some(stripped) = path.strip_prefix(prefix)
        {
            return format!("{base}{stripped}");
        }
    }

    format!("{base}{path}")
}

fn is_loopback_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or(&lower);
    rest.starts_with("127.0.0.1") || rest.starts_with("localhost") || rest.starts_with("[::1]")
}

fn sanitize_reqwest_error(err: reqwest::Error) -> String {
    err.without_url().to_string()
}

fn truncate_for_error(input: &str, max_chars: usize) -> String {
    let mut out: String = input.chars().take(max_chars).collect();
    if input.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

/// Parsed Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
}

/// Maximum buffered SSE line length (`4 MiB`) before dropping runaway lines to prevent OOM.
const MAX_SSE_RAW_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Maximum buffered JSON action object/array size (`16 KiB`) before resetting wedged parser state.
const MAX_JSON_ACTION_BYTES: usize = 16 * 1024;

/// Incremental line-by-line SSE parser tolerant of arbitrary chunk splits, `\r\n`, and bare `\r`
/// line endings, retaining `Last-Event-ID` per WHATWG SSE specification.
#[derive(Debug, Default)]
pub struct SseParser {
    raw_buf: Vec<u8>,
    event_name: Option<String>,
    event_id: Option<String>,
    data_lines: Vec<String>,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.raw_buf.extend_from_slice(bytes);
        let mut events = Vec::new();
        loop {
            let mut sep_idx = None;
            for (idx, &b) in self.raw_buf.iter().enumerate() {
                if b == b'\n' {
                    sep_idx = Some((idx, 1));
                    break;
                }
                if b == b'\r' {
                    if idx + 1 < self.raw_buf.len() {
                        if self.raw_buf[idx + 1] == b'\n' {
                            sep_idx = Some((idx, 2));
                        } else {
                            sep_idx = Some((idx, 1));
                        }
                        break;
                    }
                    // Trailing '\r' at end of current chunk: wait for next chunk to distinguish `\r\n`.
                    break;
                }
            }
            let Some((pos, sep_len)) = sep_idx else {
                break;
            };
            let line_bytes: Vec<u8> = self.raw_buf.drain(..pos).collect();
            self.raw_buf.drain(..sep_len);
            let line = String::from_utf8_lossy(&line_bytes);
            if let Some(ev) = self.process_line(&line) {
                events.push(ev);
            }
        }
        // Cap runaway single-line buffers at 4 MiB so hostile/corrupt servers cannot OOM the broker.
        if self.raw_buf.len() > MAX_SSE_RAW_BUF_BYTES {
            self.raw_buf.clear();
        }
        events
    }

    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if !self.raw_buf.is_empty() {
            let leftover = std::mem::take(&mut self.raw_buf);
            let line = String::from_utf8_lossy(&leftover);
            if let Some(ev) = self.process_line(line.trim_end_matches('\r')) {
                events.push(ev);
            }
        }
        if let Some(ev) = self.flush_event() {
            events.push(ev);
        }
        events
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_name = Some(value.to_owned()),
            "data" => self.data_lines.push(value.to_owned()),
            "id" if !value.contains('\0') => self.event_id = Some(value.to_owned()),
            _ => {}
        }
        None
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() && self.event_name.is_none() {
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let event = self.event_name.take();
        // Retain `event_id` across events per WHATWG SSE Last-Event-ID spec.
        let id = self.event_id.clone();
        Some(SseEvent { event, data, id })
    }
}

/// Optional screen coordinate scaling for providers using normalized `0..1000` coordinates
/// (e.g., Google Gemini computer use).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizedCoordScaler {
    pub screen_width: u32,
    pub screen_height: u32,
}

impl NormalizedCoordScaler {
    pub const fn new(screen_width: u32, screen_height: u32) -> Self {
        Self {
            screen_width,
            screen_height,
        }
    }

    /// Converts a `[0..=1000]` normalized `(x, y)` coordinate into screen pixels.
    pub fn denormalize_point(self, x_norm: i32, y_norm: i32) -> (i32, i32) {
        let xn = i64::from(x_norm.clamp(0, 1000));
        let yn = i64::from(y_norm.clamp(0, 1000));
        let x = (xn * i64::from(self.screen_width) + 500) / 1000;
        let y = (yn * i64::from(self.screen_height) + 500) / 1000;
        (
            i32::try_from(x).unwrap_or(i32::MAX),
            i32::try_from(y).unwrap_or(i32::MAX),
        )
    }

    /// Converts a Gemini `box_2d = [ymin, xmin, ymax, xmax]` in `0..=1000` into a screen [`Rect`].
    pub fn denormalize_box_2d(self, box_2d: [i32; 4]) -> Rect {
        let (x1, y1) = self.denormalize_point(box_2d[1], box_2d[0]);
        let (x2, y2) = self.denormalize_point(box_2d[3], box_2d[2]);
        let left = x1.min(x2);
        let top = y1.min(y2);
        let width = x1.abs_diff(x2).max(1);
        let height = y1.abs_diff(y2).max(1);
        Rect {
            x: left,
            y: top,
            width,
            height,
        }
    }
}

/// Incremental streaming action parser that emits complete DSL lines and JSON action objects
/// as soon as each line or balanced JSON object closes, enabling action execution to overlap
/// with model generation.
#[derive(Debug, Default)]
pub struct ActionStreamParser {
    line_buf: String,
    json_buf: String,
    json_depth: usize,
    json_array_depth: usize,
    in_json_string: bool,
    json_escape: bool,
    next_id: u64,
    coord_scaler: Option<NormalizedCoordScaler>,
    saw_done: bool,
}

impl ActionStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_coord_scaler(mut self, scaler: NormalizedCoordScaler) -> Self {
        self.coord_scaler = Some(scaler);
        self
    }

    /// Returns true if the stream explicitly emitted a `done` sentinel action.
    pub const fn saw_done(&self) -> bool {
        self.saw_done
    }

    /// Feeds a streamed text delta and immediately returns any complete actions closed within it.
    pub fn push_delta(&mut self, delta: &str) -> Vec<Action> {
        let mut emitted = Vec::new();
        for ch in delta.chars() {
            if self.json_array_depth > 0 {
                // Guard against prose brackets like `[Note: ...` or `[MODE: FAST_ACT]` wedging
                // the parser: a valid JSON action array starts with `{`, `[`, `]`, or whitespace.
                if self.json_buf.len() == 1 && !ch.is_whitespace() && !matches!(ch, '{' | '[' | ']')
                {
                    let prev = std::mem::take(&mut self.json_buf);
                    self.json_array_depth = 0;
                    self.in_json_string = false;
                    self.json_escape = false;
                    self.line_buf.push_str(&prev);
                    if ch == '\n' {
                        let line = std::mem::take(&mut self.line_buf);
                        if let Some(action) = self.parse_dsl_line(&line) {
                            emitted.push(action);
                        }
                    } else {
                        self.line_buf.push(ch);
                    }
                    continue;
                }
                self.json_buf.push(ch);
                self.advance_json_array_state(ch);
                if self.json_array_depth == 0 {
                    let raw = std::mem::take(&mut self.json_buf);
                    emitted.extend(self.parse_json_action_array(&raw));
                } else if self.json_buf.len() >= MAX_JSON_ACTION_BYTES {
                    // Reset wedged unmatched `[` buffer cleanly so subsequent actions still parse.
                    self.json_buf.clear();
                    self.json_array_depth = 0;
                    self.in_json_string = false;
                    self.json_escape = false;
                }
                continue;
            }

            if self.json_depth > 0 {
                // Valid JSON object after `{` must begin with `"`, `}`, or whitespace.
                if self.json_buf.len() == 1 && !ch.is_whitespace() && !matches!(ch, '"' | '}') {
                    let prev = std::mem::take(&mut self.json_buf);
                    self.json_depth = 0;
                    self.in_json_string = false;
                    self.json_escape = false;
                    self.line_buf.push_str(&prev);
                    if ch == '\n' {
                        let line = std::mem::take(&mut self.line_buf);
                        if let Some(action) = self.parse_dsl_line(&line) {
                            emitted.push(action);
                        }
                    } else {
                        self.line_buf.push(ch);
                    }
                    continue;
                }
                self.json_buf.push(ch);
                self.advance_json_state(ch);
                if self.json_depth == 0 {
                    let raw = std::mem::take(&mut self.json_buf);
                    if let Some(action) = self.parse_json_action(&raw) {
                        emitted.push(action);
                    }
                } else if self.json_buf.len() >= MAX_JSON_ACTION_BYTES {
                    self.json_buf.clear();
                    self.json_depth = 0;
                    self.in_json_string = false;
                    self.json_escape = false;
                }
                continue;
            }

            if ch == '[' && self.line_buf.trim().is_empty() {
                self.line_buf.clear();
                self.json_buf.clear();
                self.json_buf.push('[');
                self.json_array_depth = 1;
                self.in_json_string = false;
                self.json_escape = false;
                continue;
            }

            if ch == '{' && self.line_buf.trim().is_empty() {
                self.line_buf.clear();
                self.json_buf.clear();
                self.json_buf.push('{');
                self.json_depth = 1;
                self.in_json_string = false;
                self.json_escape = false;
                continue;
            }

            if ch == '\n' {
                let line = std::mem::take(&mut self.line_buf);
                if let Some(action) = self.parse_dsl_line(&line) {
                    emitted.push(action);
                }
            } else {
                self.line_buf.push(ch);
            }
        }
        emitted
    }

    /// Flushes any trailing unterminated DSL line or balanced JSON object at stream end.
    pub fn finish(&mut self) -> Vec<Action> {
        let mut emitted = Vec::new();
        let line = std::mem::take(&mut self.line_buf);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                emitted.extend(self.parse_json_action_array(trimmed));
            } else if trimmed.starts_with('{') && trimmed.ends_with('}') {
                if let Some(action) = self.parse_json_action(trimmed) {
                    emitted.push(action);
                }
            } else if let Some(action) = self.parse_dsl_line(trimmed) {
                emitted.push(action);
            }
        }
        emitted
    }

    fn advance_json_array_state(&mut self, ch: char) {
        if self.in_json_string {
            if self.json_escape {
                self.json_escape = false;
            } else if ch == '\\' {
                self.json_escape = true;
            } else if ch == '"' {
                self.in_json_string = false;
            }
            return;
        }
        match ch {
            '"' => self.in_json_string = true,
            '[' => self.json_array_depth += 1,
            ']' => self.json_array_depth = self.json_array_depth.saturating_sub(1),
            _ => {}
        }
    }

    fn parse_json_action_array(&mut self, raw: &str) -> Vec<Action> {
        let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for item in items {
            if let Ok(encoded) = serde_json::to_string(&item)
                && let Some(action) = self.parse_json_action(&encoded)
            {
                out.push(action);
            }
        }
        out
    }

    fn advance_json_state(&mut self, ch: char) {
        if self.in_json_string {
            if self.json_escape {
                self.json_escape = false;
            } else if ch == '\\' {
                self.json_escape = true;
            } else if ch == '"' {
                self.in_json_string = false;
            }
            return;
        }
        match ch {
            '"' => self.in_json_string = true,
            '{' => self.json_depth += 1,
            '}' => self.json_depth = self.json_depth.saturating_sub(1),
            _ => {}
        }
    }

    fn alloc_id(&mut self) -> String {
        self.next_id += 1;
        format!("stream-act-{}", self.next_id)
    }

    fn parse_json_action(&mut self, raw: &str) -> Option<Action> {
        // First try full canonical `symbiosis_protocol::Action`.
        if let Ok(mut action) = serde_json::from_str::<Action>(raw) {
            if action.id.is_empty() {
                action.id = self.alloc_id();
            }
            return Some(action);
        }

        // Next try compact planner action JSON:
        // e.g. `{"action":"click","x":420,"y":310,"label":"Send"}` or `{"kind":"type_text","text":"hi"}`
        let val: Value = serde_json::from_str(raw).ok()?;
        let obj = val.as_object()?;
        let kind_str = obj
            .get("kind")
            .or_else(|| obj.get("action"))
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)?;
        if kind_str.eq_ignore_ascii_case("done") {
            self.saw_done = true;
            return None;
        }
        let kind = parse_action_kind(kind_str)?;

        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| self.alloc_id(), str::to_owned);

        let payload = obj
            .get("payload")
            .or_else(|| obj.get("text"))
            .or_else(|| obj.get("keys"))
            .or_else(|| obj.get("key"))
            .or_else(|| obj.get("direction"))
            .or_else(|| obj.get("command"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                let dx = obj.get("dx").and_then(Value::as_i64);
                let dy = obj.get("dy").and_then(Value::as_i64);
                if dx.is_some() || dy.is_some() {
                    Some(format!("dx={} dy={}", dx.unwrap_or(0), dy.unwrap_or(0)))
                } else {
                    None
                }
            });

        let bounds = self.extract_bounds_from_json(obj);
        let label = obj
            .get("label")
            .or_else(|| obj.get("target_label"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let control_id = obj
            .get("control_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let app_name = obj
            .get("app")
            .or_else(|| obj.get("app_name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let window_id = obj
            .get("window_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let domain = obj.get("domain").and_then(Value::as_str).map(str::to_owned);

        let target = if bounds.is_some()
            || label.is_some()
            || control_id.is_some()
            || !app_name.is_empty()
            || !window_id.is_empty()
            || domain.is_some()
        {
            Some(TargetRef {
                window_id,
                app_name,
                domain,
                control_id,
                label,
                bounds,
                is_password_field: false,
            })
        } else {
            None
        };

        let semantic_tags = obj
            .get("semantic_tags")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        Some(Action {
            id,
            kind,
            target,
            payload,
            origin: Origin::Model,
            semantic_tags,
        })
    }

    fn extract_bounds_from_json(&self, obj: &serde_json::Map<String, Value>) -> Option<Rect> {
        if let Some(arr) = obj.get("box_2d").and_then(Value::as_array)
            && arr.len() == 4
        {
            let vals: Option<Vec<i32>> = arr
                .iter()
                .map(|v| v.as_i64().and_then(|n| i32::try_from(n).ok()))
                .collect();
            if let Some(v) = vals {
                let b = [v[0], v[1], v[2], v[3]];
                if let Some(scaler) = self.coord_scaler {
                    return Some(scaler.denormalize_box_2d(b));
                }
                return Some(Rect {
                    x: b[1].min(b[3]),
                    y: b[0].min(b[2]),
                    width: b[1].abs_diff(b[3]).max(1),
                    height: b[0].abs_diff(b[2]).max(1),
                });
            }
        }

        let x = obj
            .get("x")
            .and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok());
        let y = obj
            .get("y")
            .and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok());
        if let (Some(raw_x), Some(raw_y)) = (x, y) {
            let (px, py) = if let Some(scaler) = self.coord_scaler {
                scaler.denormalize_point(raw_x, raw_y)
            } else {
                (raw_x, raw_y)
            };
            let width = obj
                .get("width")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(1);
            let height = obj
                .get("height")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(1);
            return Some(Rect {
                x: px,
                y: py,
                width,
                height,
            });
        }
        None
    }

    #[allow(clippy::too_many_lines)]
    fn parse_dsl_line(&mut self, line: &str) -> Option<Action> {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("```")
        {
            return None;
        }

        // Also handle single-line JSON embedded after whitespace or prefixes.
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            return self.parse_json_action(trimmed);
        }

        // Extract verb before whitespace or `(`.
        let verb_end = trimmed
            .find(|c: char| c.is_whitespace() || c == '(')
            .unwrap_or(trimmed.len());
        let verb = &trimmed[..verb_end];
        if verb.eq_ignore_ascii_case("done") {
            self.saw_done = true;
            return None;
        }
        let Some(kind) = parse_action_kind(verb) else {
            // Fall back to scanning for an embedded JSON object after prose prefixes
            // (e.g. `Next step: {"action":"click","x":10,"y":20}`).
            if let Some(json_slice) = extract_embedded_json_object(trimmed) {
                return self.parse_json_action(json_slice);
            }
            return None;
        };
        let rest = trimmed[verb_end..].trim();

        // Parse `(x, y)` or `x y` or `x=10 y=20` or quoted strings.
        let mut x: Option<i32> = None;
        let mut y: Option<i32> = None;
        let mut label: Option<String> = None;
        let mut app_name: Option<String> = None;
        let mut payload: Option<String> = None;

        if let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
            if parts.len() >= 2
                && let (Ok(px), Ok(py)) = (parts[0].parse::<i32>(), parts[1].parse::<i32>())
            {
                x = Some(px);
                y = Some(py);
                if let Some(lbl) = parts.get(2) {
                    label = Some(unquote(lbl));
                }
            } else if !inner.is_empty() {
                if matches!(kind, ActionKind::FocusWindow | ActionKind::LaunchApp) {
                    app_name = Some(unquote(inner));
                } else {
                    payload = Some(unquote(inner));
                }
            }
        } else if !rest.is_empty() {
            let tokens = split_dsl_tokens(rest);
            // Handle bare positional coordinates like `click 120 240` or `click 120 240 "Search"`.
            if matches!(
                kind,
                ActionKind::Click | ActionKind::DoubleClick | ActionKind::RightClick
            ) && tokens.len() >= 2
                && let (Ok(px), Ok(py)) = (tokens[0].parse::<i32>(), tokens[1].parse::<i32>())
            {
                x = Some(px);
                y = Some(py);
                if let Some(lbl) = tokens.get(2) {
                    label = Some(unquote(lbl));
                }
            } else if matches!(kind, ActionKind::FocusWindow | ActionKind::LaunchApp)
                && tokens.len() == 1
                && !tokens[0].contains('=')
            {
                app_name = Some(unquote(&tokens[0]));
            } else {
                for token in tokens {
                    if let Some((k, v)) = token.split_once('=') {
                        let clean_v = unquote(v);
                        match k.to_ascii_lowercase().as_str() {
                            "x" => x = clean_v.parse().ok(),
                            "y" => y = clean_v.parse().ok(),
                            "label" => label = Some(clean_v),
                            "app" | "app_name" => app_name = Some(clean_v),
                            "text" | "payload" | "keys" | "key" | "cmd" => payload = Some(clean_v),
                            _ => {}
                        }
                    } else if matches!(kind, ActionKind::FocusWindow | ActionKind::LaunchApp)
                        && app_name.is_none()
                    {
                        app_name = Some(unquote(&token));
                    } else if payload.is_none() {
                        payload = Some(unquote(&token));
                    }
                }
            }
        }

        let bounds = if let (Some(raw_x), Some(raw_y)) = (x, y) {
            let (px, py) = if let Some(scaler) = self.coord_scaler {
                scaler.denormalize_point(raw_x, raw_y)
            } else {
                (raw_x, raw_y)
            };
            Some(Rect {
                x: px,
                y: py,
                width: 1,
                height: 1,
            })
        } else {
            None
        };

        let target = if bounds.is_some() || label.is_some() || app_name.is_some() {
            Some(TargetRef {
                window_id: String::new(),
                app_name: app_name.unwrap_or_default(),
                domain: None,
                control_id: None,
                label,
                bounds,
                is_password_field: false,
            })
        } else {
            None
        };

        Some(Action {
            id: self.alloc_id(),
            kind,
            target,
            payload,
            origin: Origin::Model,
            semantic_tags: Vec::new(),
        })
    }
}

fn parse_action_kind(raw: &str) -> Option<ActionKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "observe" => Some(ActionKind::Observe),
        "focus" | "focus_window" => Some(ActionKind::FocusWindow),
        "launch" | "launch_app" | "open_app" | "open" => Some(ActionKind::LaunchApp),
        "click" => Some(ActionKind::Click),
        "double_click" | "dblclick" => Some(ActionKind::DoubleClick),
        "right_click" | "rclick" => Some(ActionKind::RightClick),
        "type" | "type_text" => Some(ActionKind::TypeText),
        "key" | "key_chord" | "hotkey" | "press" => Some(ActionKind::KeyChord),
        "scroll" => Some(ActionKind::Scroll),
        "shell" | "shell_command" => Some(ActionKind::ShellCommand),
        "clipboard" | "clipboard_write" => Some(ActionKind::ClipboardWrite),
        "send" => Some(ActionKind::Send),
        "delete" => Some(ActionKind::Delete),
        "pay" => Some(ActionKind::Pay),
        "system_settings" => Some(ActionKind::SystemSettings),
        "credential_access" => Some(ActionKind::CredentialAccess),
        _ => None,
    }
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn extract_embedded_json_object(input: &str) -> Option<&str> {
    let start = input.find('{')?;
    let bytes = input.as_bytes();
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;

    for (rel_idx, &b) in bytes[start..].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&input[start..=start + rel_idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_dsl_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    for ch in input.chars() {
        if in_quotes {
            cur.push(ch);
            if ch == quote_char {
                in_quotes = false;
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
            cur.push(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_handles_fragmented_chunks_and_crlf() {
        let mut parser = SseParser::new();
        assert_eq!(parser.push_bytes(b"event: delta\r\nda"), Vec::new());
        assert_eq!(parser.push_bytes(b"ta: {\"t\":\"hi\"}\r\n"), Vec::new());
        let events = parser.push_bytes(b"\r\ndata: [DONE]\n\n");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event.as_deref(), Some("delta"));
        assert_eq!(events[0].data, r#"{"t":"hi"}"#);
        assert_eq!(events[1].data, "[DONE]");
    }

    #[test]
    fn action_stream_parser_emits_dsl_and_json_mid_stream() {
        let mut parser = ActionStreamParser::new();
        assert_eq!(parser.push_delta("CLICK(120, "), Vec::new());
        let first = parser.push_delta("240)\nTYPE ");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, ActionKind::Click);
        assert_eq!(first[0].target.as_ref().unwrap().bounds.unwrap().x, 120);

        let second = parser.push_delta("\"hello world\"\n{\"action\":\"key_");
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].kind, ActionKind::TypeText);
        assert_eq!(second[0].payload.as_deref(), Some("hello world"));

        let third = parser.push_delta("chord\",\"keys\":\"Ctrl+S\"} trailing rationale");
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].kind, ActionKind::KeyChord);
        assert_eq!(third[0].payload.as_deref(), Some("Ctrl+S"));
    }

    #[test]
    fn normalized_coord_scaler_converts_0_to_1000_space() {
        let scaler = NormalizedCoordScaler::new(1920, 1080);
        assert_eq!(scaler.denormalize_point(500, 500), (960, 540));
        let rect = scaler.denormalize_box_2d([100, 200, 300, 400]);
        assert_eq!(rect.x, 384);
        assert_eq!(rect.y, 108);
        assert_eq!(rect.width, 384);
        assert_eq!(rect.height, 216);
    }
}
