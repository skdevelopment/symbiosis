//! Live zero-SDK `OpenAI`-compatible streaming provider (`POST /v1/chat/completions`).
//!
//! Covers:
//! - `OpenRouter` with ZDR (`provider: { "data_collection": "deny" }`)
//! - `DeepSeek` with fast mode (`thinking: { "type": "disabled" }`) and `reasoning_content` preservation
//! - `Groq`, `Cerebras`, `Qwen`, `Ollama` (`think: false`), `LM Studio`, `vLLM`, `SGLang`, `llama.cpp`, `MLX`
//! - Self-caching HTTP 400 parameter prober: gracefully strips unsupported thinking/reasoning
//!   parameters on the first HTTP 400 and caches per `(base_url, model)`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::StreamExt;
use serde_json::{Value, json};

use crate::http::{ActionStreamParser, HttpTransport, HttpTransportConfig, ProviderSecret};
use crate::{
    DEFAULT_SYSTEM_PROMPT, PlanOptions, PlannerProvider, PlannerRequest, PlannerResponse,
    PlannerStream, PlannerStreamEvent, ProviderError, ProviderKind, ProviderProfile,
    ReasoningEffort, TokenUsage, collect_stream_to_response, finalize_response_from_text,
    format_planner_user_message,
};

/// Cached optional parameter support flags discovered via HTTP 400 self-healing probes.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbedModelCaps {
    pub allow_think_bool: bool,
    pub allow_thinking_obj: bool,
    pub allow_reasoning_effort: bool,
    pub allow_stream_options: bool,
}

impl Default for ProbedModelCaps {
    fn default() -> Self {
        Self {
            allow_think_bool: true,
            allow_thinking_obj: true,
            allow_reasoning_effort: true,
            allow_stream_options: true,
        }
    }
}

/// Live streaming client for `/v1/chat/completions` backends with ZDR, `DeepSeek`, `Ollama`,
/// and self-caching HTTP 400 parameter probing.
#[derive(Clone)]
pub struct OpenAiCompatProvider {
    profile: ProviderProfile,
    transport: HttpTransport,
    api_key: Option<ProviderSecret>,
    probed_caps: Arc<RwLock<HashMap<String, ProbedModelCaps>>>,
}

impl fmt::Debug for OpenAiCompatProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatProvider")
            .field("profile", &self.profile)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatProvider {
    pub const ENDPOINT_PATH: &'static str = "/v1/chat/completions";

    pub fn new(
        profile: ProviderProfile,
        api_key: Option<ProviderSecret>,
    ) -> Result<Self, ProviderError> {
        Self::with_http_config(profile, api_key, &HttpTransportConfig::default())
    }

    pub fn with_http_config(
        profile: ProviderProfile,
        api_key: Option<ProviderSecret>,
        config: &HttpTransportConfig,
    ) -> Result<Self, ProviderError> {
        let transport = HttpTransport::with_config(&profile.base_url, config)?;
        Ok(Self {
            profile,
            transport,
            api_key,
            probed_caps: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub async fn warm_connection(&self) -> Result<(), ProviderError> {
        self.transport.warm_connection().await
    }

    /// Returns the cached probed capabilities for this provider's current `(base_url, model)`.
    pub fn cached_capabilities(&self) -> ProbedModelCaps {
        let key = self.cache_key();
        self.probed_caps
            .read()
            .ok()
            .and_then(|map| map.get(&key).copied())
            .unwrap_or_default()
    }

    fn cache_key(&self) -> String {
        format!("{}::{}", self.profile.base_url, self.profile.default_model)
    }

    fn update_capabilities(&self, caps: ProbedModelCaps) {
        if let Ok(mut map) = self.probed_caps.write() {
            map.insert(self.cache_key(), caps);
        }
    }

    /// Builds the `/v1/chat/completions` JSON request respecting provider dialect and probed caps.
    pub fn build_request_body(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
        caps: ProbedModelCaps,
    ) -> Value {
        let system_prompt = options
            .system_prompt
            .as_deref()
            .unwrap_or(DEFAULT_SYSTEM_PROMPT);

        let mut messages: Vec<Value> = vec![json!({
            "role": "system",
            "content": system_prompt,
        })];

        for turn in &options.history {
            let mut msg = json!({
                "role": turn.role,
                "content": turn.content,
            });
            // Preserve DeepSeek `reasoning_content` across assistant turns.
            if let Some(rc) = &turn.reasoning_content {
                msg["reasoning_content"] = json!(rc);
            }
            messages.push(msg);
        }

        let user_text = format_planner_user_message(request, options);
        if let Some(jpeg) = &options.image_jpeg {
            let b64 = BASE64.encode(jpeg);
            messages.push(json!({
                "role": "user",
                "content": [
                    { "type": "text", "text": user_text },
                    { "type": "image_url", "image_url": { "url": format!("data:image/jpeg;base64,{b64}") } }
                ]
            }));
        } else {
            messages.push(json!({
                "role": "user",
                "content": user_text,
            }));
        }

        let mut body = json!({
            "model": self.profile.default_model,
            "messages": messages,
            "stream": true,
        });

        if caps.allow_stream_options {
            body["stream_options"] = json!({ "include_usage": true });
        }

        // OpenRouter ZDR enforcement: deny upstream data collection.
        if self.profile.kind == ProviderKind::OpenRouterZdr {
            body["provider"] = json!({ "data_collection": "deny" });
        }

        // Provider-specific thinking / reasoning controls (stripped automatically if a server returns 400).
        match self.profile.kind {
            ProviderKind::DeepSeek => {
                if caps.allow_thinking_obj {
                    if options.reasoning_effort == ReasoningEffort::None {
                        body["thinking"] = json!({ "type": "disabled" });
                    } else {
                        body["thinking"] = json!({ "type": "enabled" });
                    }
                }
            }
            ProviderKind::Ollama => {
                if caps.allow_think_bool && options.reasoning_effort == ReasoningEffort::None {
                    body["think"] = json!(false);
                }
            }
            _ => {
                if caps.allow_reasoning_effort && options.reasoning_effort != ReasoningEffort::None
                {
                    body["reasoning_effort"] = json!(options.reasoning_effort.as_str());
                }
            }
        }

        body
    }

    async fn open_sse_with_probe(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<crate::http::SseStream, ProviderError> {
        let auth = self
            .api_key
            .as_ref()
            .filter(|k| !k.is_empty())
            .map(|k| format!("Bearer {}", k.expose()));
        let mut headers = Vec::new();
        if let Some(auth_val) = auth.as_deref() {
            headers.push(("authorization", auth_val));
        }

        let mut caps = self.cached_capabilities();
        for _attempt in 0..4 {
            let body = self.build_request_body(request, options, caps);
            match self
                .transport
                .post_sse(Self::ENDPOINT_PATH, &headers, &body)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(ProviderError::HttpStatus {
                    status: 400,
                    message,
                }) => {
                    if let Some(next_caps) = strip_unsupported_fields_from_400(caps, &message) {
                        caps = next_caps;
                        self.update_capabilities(caps);
                        continue;
                    }
                    return Err(ProviderError::HttpStatus {
                        status: 400,
                        message,
                    });
                }
                Err(other) => return Err(other),
            }
        }

        Err(ProviderError::Transport(
            "exhausted HTTP 400 parameter probe retries".to_owned(),
        ))
    }
}

/// Inspects an HTTP 400 error body and disables any unsupported thinking/reasoning/stream field.
/// Returns `Some(updated_caps)` if at least one active flag was stripped so the caller can cache & retry.
fn strip_unsupported_fields_from_400(
    mut caps: ProbedModelCaps,
    error_body: &str,
) -> Option<ProbedModelCaps> {
    let lower = error_body.to_ascii_lowercase();
    let mut changed = false;

    if caps.allow_reasoning_effort && lower.contains("reasoning_effort") {
        caps.allow_reasoning_effort = false;
        changed = true;
    }
    if caps.allow_think_bool && mentions_think_field(&lower) {
        caps.allow_think_bool = false;
        changed = true;
    }
    if caps.allow_thinking_obj && lower.contains("thinking") {
        caps.allow_thinking_obj = false;
        changed = true;
    }
    if caps.allow_stream_options && lower.contains("stream_options") {
        caps.allow_stream_options = false;
        changed = true;
    }

    // Generic fallback when server says "unknown field" or "extra_forbidden" without naming a specific one.
    if !changed
        && (lower.contains("unknown")
            || lower.contains("unsupported")
            || lower.contains("unrecognized")
            || lower.contains("extra_forbidden"))
    {
        if caps.allow_think_bool || caps.allow_thinking_obj || caps.allow_reasoning_effort {
            caps.allow_think_bool = false;
            caps.allow_thinking_obj = false;
            caps.allow_reasoning_effort = false;
            changed = true;
        } else if caps.allow_stream_options {
            caps.allow_stream_options = false;
            changed = true;
        }
    }

    changed.then_some(caps)
}

fn mentions_think_field(lower: &str) -> bool {
    if lower.contains("\"think\"") || lower.contains("'think'") || lower.contains("`think`") {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == "think")
}

#[async_trait]
impl PlannerProvider for OpenAiCompatProvider {
    fn profile(&self) -> &ProviderProfile {
        &self.profile
    }

    async fn plan(&self, request: &PlannerRequest) -> Result<PlannerResponse, ProviderError> {
        let stream = self.plan_stream(request).await?;
        collect_stream_to_response(stream).await
    }

    async fn plan_stream_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        let sse = self.open_sse_with_probe(request, options).await?;
        let stream = futures_util::stream::unfold(
            (
                sse,
                ActionStreamParser::new(),
                VecDeque::<PlannerStreamEvent>::new(),
                String::new(),
                None,
                false,
            ),
            |(mut sse, mut parser, mut queue, mut text, mut first_action, mut done)| async move {
                loop {
                    if let Some(ev) = queue.pop_front() {
                        return Some((Ok(ev), (sse, parser, queue, text, first_action, done)));
                    }
                    if done {
                        return None;
                    }
                    match sse.next().await {
                        Some(Ok(frame)) => {
                            if frame.data == "[DONE]" {
                                flush_compat_done(
                                    &mut parser,
                                    &mut queue,
                                    &text,
                                    &mut first_action,
                                );
                                done = true;
                                continue;
                            }
                            if let Ok(val) = serde_json::from_str::<Value>(&frame.data) {
                                if let Some(err_obj) = val.get("error").filter(|e| !e.is_null()) {
                                    let msg = err_obj
                                        .get("message")
                                        .and_then(Value::as_str)
                                        .map_or_else(|| err_obj.to_string(), str::to_owned);
                                    done = true;
                                    return Some((
                                        Err(ProviderError::Transport(format!(
                                            "openai-compat SSE error: {msg}"
                                        ))),
                                        (sse, parser, queue, text, first_action, done),
                                    ));
                                }
                                handle_compat_chunk(
                                    &val,
                                    &mut parser,
                                    &mut queue,
                                    &mut text,
                                    &mut first_action,
                                );
                            }
                        }
                        Some(Err(err)) => {
                            done = true;
                            return Some((
                                Err(err),
                                (sse, parser, queue, text, first_action, done),
                            ));
                        }
                        None => {
                            flush_compat_done(&mut parser, &mut queue, &text, &mut first_action);
                            done = true;
                        }
                    }
                }
            },
        );

        Ok(Box::pin(stream))
    }
}

fn handle_compat_chunk(
    val: &Value,
    parser: &mut ActionStreamParser,
    queue: &mut VecDeque<PlannerStreamEvent>,
    text: &mut String,
    first_action: &mut Option<symbiosis_protocol::Action>,
) {
    if let Some(delta) = val.pointer("/choices/0/delta") {
        if let Some(reasoning) = delta
            .get("reasoning_content")
            .or_else(|| delta.get("reasoning"))
            .and_then(Value::as_str)
            && !reasoning.is_empty()
        {
            queue.push_back(PlannerStreamEvent::ReasoningDelta(reasoning.to_owned()));
        }

        if let Some(content) = delta.get("content").and_then(Value::as_str)
            && !content.is_empty()
        {
            text.push_str(content);
            queue.push_back(PlannerStreamEvent::TextDelta(content.to_owned()));
            for action in parser.push_delta(content) {
                if first_action.is_none() {
                    *first_action = Some(action.clone());
                }
                queue.push_back(PlannerStreamEvent::ActionEmitted(action));
            }
        }
    }

    if let Some(usage) = val.get("usage")
        && usage.is_object()
    {
        let u = TokenUsage {
            input_tokens: usage
                .get("prompt_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: usage
                .get("completion_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cached_input_tokens: usage
                .pointer("/prompt_tokens_details/cached_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            reasoning_tokens: usage
                .pointer("/completion_tokens_details/reasoning_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        queue.push_back(PlannerStreamEvent::Usage(u));
    }
}

fn flush_compat_done(
    parser: &mut ActionStreamParser,
    queue: &mut VecDeque<PlannerStreamEvent>,
    text: &str,
    first_action: &mut Option<symbiosis_protocol::Action>,
) {
    for action in parser.finish() {
        if first_action.is_none() {
            *first_action = Some(action.clone());
        }
        queue.push_back(PlannerStreamEvent::ActionEmitted(action));
    }
    queue.push_back(PlannerStreamEvent::Done(finalize_response_from_text(
        first_action.clone(),
        text,
    )));
}
