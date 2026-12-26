//! Live zero-SDK Anthropic Messages streaming provider (`POST /v1/messages`).
//!
//! Keeps the system prompt immutable with ephemeral `cache_control` breakpoints so per-turn
//! effort escalation (`thinking` / `output_config.effort`) never busts the cached KV prefix.

use std::collections::VecDeque;
use std::fmt;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::StreamExt;
use serde_json::{Value, json};

use crate::http::{ActionStreamParser, HttpTransport, HttpTransportConfig, ProviderSecret};
use crate::{
    DEFAULT_SYSTEM_PROMPT, PlanOptions, PlannerProvider, PlannerRequest, PlannerResponse,
    PlannerStream, PlannerStreamEvent, ProviderError, ProviderKind, ProviderProfile,
    ReasoningEffort, TokenUsage, WireProtocol, collect_stream_to_response,
    finalize_response_from_text, format_planner_user_message,
};

/// Default Anthropic API version header.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Live streaming client for Anthropic `POST /v1/messages`.
#[derive(Clone)]
pub struct AnthropicMessagesProvider {
    profile: ProviderProfile,
    transport: HttpTransport,
    api_key: ProviderSecret,
    immutable_system_prompt: String,
    max_tokens: u32,
}

impl fmt::Debug for AnthropicMessagesProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnthropicMessagesProvider")
            .field("profile", &self.profile)
            .field("max_tokens", &self.max_tokens)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl AnthropicMessagesProvider {
    pub const ENDPOINT_PATH: &'static str = "/v1/messages";

    pub fn new(
        base_url: impl Into<String>,
        api_key: ProviderSecret,
        model: impl Into<String>,
    ) -> Result<Self, ProviderError> {
        Self::with_http_config(base_url, api_key, model, &HttpTransportConfig::default())
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        api_key: ProviderSecret,
        model: impl Into<String>,
        config: &HttpTransportConfig,
    ) -> Result<Self, ProviderError> {
        let base = base_url.into();
        let transport = HttpTransport::with_config(&base, config)?;
        let profile = ProviderProfile {
            kind: ProviderKind::Anthropic,
            display_name: "Anthropic".to_owned(),
            base_url: base,
            protocol: WireProtocol::AnthropicMessages,
            is_local: false,
            zero_data_retention: false,
            default_model: model.into(),
        };
        Ok(Self {
            profile,
            transport,
            api_key,
            immutable_system_prompt: DEFAULT_SYSTEM_PROMPT.to_owned(),
            max_tokens: 4096,
        })
    }

    #[must_use]
    pub fn with_immutable_system_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.immutable_system_prompt = prompt.into();
        self
    }

    #[must_use]
    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = max_tokens.max(128);
        self
    }

    pub async fn warm_connection(&self) -> Result<(), ProviderError> {
        self.transport.warm_connection().await
    }

    /// Builds the `POST /v1/messages` payload with immutable system prompt + ephemeral
    /// `cache_control` breakpoints and per-turn effort escalation without mutating the prefix.
    pub fn build_request_body(&self, request: &PlannerRequest, options: &PlanOptions) -> Value {
        let system_text = options
            .system_prompt
            .as_deref()
            .unwrap_or(&self.immutable_system_prompt);

        let system_blocks = json!([
            {
                "type": "text",
                "text": system_text,
                "cache_control": { "type": "ephemeral" }
            }
        ]);

        let mut messages: Vec<Value> = Vec::new();
        for (idx, turn) in options.history.iter().enumerate() {
            let is_last_history = idx + 1 == options.history.len();
            let block = if is_last_history {
                json!({
                    "type": "text",
                    "text": turn.content,
                    "cache_control": { "type": "ephemeral" }
                })
            } else {
                json!({
                    "type": "text",
                    "text": turn.content
                })
            };
            messages.push(json!({
                "role": turn.role,
                "content": [block]
            }));
        }

        let user_text = format_planner_user_message(request, options);
        let mut user_blocks = vec![json!({
            "type": "text",
            "text": user_text,
        })];
        if let Some(jpeg) = &options.image_jpeg {
            user_blocks.push(json!({
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": "image/jpeg",
                    "data": BASE64.encode(jpeg),
                }
            }));
        }
        messages.push(json!({
            "role": "user",
            "content": user_blocks,
        }));

        let mut body = json!({
            "model": self.profile.default_model,
            "max_tokens": self.max_tokens,
            "stream": true,
            "system": system_blocks,
            "messages": messages,
        });

        // Per-turn effort escalation without touching the cached system prefix.
        // Anthropic requires `max_tokens > thinking.budget_tokens`; always ensure headroom >= 1024.
        let budget =
            options
                .thinking_budget_tokens
                .filter(|&b| b > 0)
                .or(match options.reasoning_effort {
                    ReasoningEffort::Minimal | ReasoningEffort::Low => Some(1024),
                    ReasoningEffort::Medium => Some(2048),
                    ReasoningEffort::High => Some(4096),
                    ReasoningEffort::None => None,
                });
        if let Some(budget_tokens) = budget {
            let required_max_tokens = self.max_tokens.max(budget_tokens.saturating_add(1024));
            body["max_tokens"] = json!(required_max_tokens);
            body["thinking"] = json!({
                "type": "enabled",
                "budget_tokens": budget_tokens,
            });
        }

        body
    }
}

#[async_trait]
impl PlannerProvider for AnthropicMessagesProvider {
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
        let body = self.build_request_body(request, options);
        let headers = [
            ("x-api-key", self.api_key.expose()),
            ("anthropic-version", ANTHROPIC_VERSION),
        ];
        let sse = self
            .transport
            .post_sse(Self::ENDPOINT_PATH, &headers, &body)
            .await?;

        let stream = futures_util::stream::unfold(
            (
                sse,
                ActionStreamParser::new(),
                VecDeque::<PlannerStreamEvent>::new(),
                String::new(),
                None,
                TokenUsage::default(),
                false,
            ),
            |(mut sse, mut parser, mut queue, mut text, mut first_action, mut usage, mut done)| async move {
                loop {
                    if let Some(ev) = queue.pop_front() {
                        return Some((
                            Ok(ev),
                            (sse, parser, queue, text, first_action, usage, done),
                        ));
                    }
                    if done {
                        return None;
                    }
                    match sse.next().await {
                        Some(Ok(frame)) => {
                            if let Ok(val) = serde_json::from_str::<Value>(&frame.data) {
                                let kind = val
                                    .get("type")
                                    .and_then(Value::as_str)
                                    .or(frame.event.as_deref())
                                    .unwrap_or_default();
                                if kind == "error" || val.get("error").is_some() {
                                    let msg = val
                                        .pointer("/error/message")
                                        .and_then(Value::as_str)
                                        .map_or_else(|| val.to_string(), str::to_owned);
                                    done = true;
                                    return Some((
                                        Err(ProviderError::Transport(format!(
                                            "anthropic SSE error: {msg}"
                                        ))),
                                        (sse, parser, queue, text, first_action, usage, done),
                                    ));
                                }
                                let finished = handle_anthropic_event(
                                    frame.event.as_deref(),
                                    &val,
                                    &mut parser,
                                    &mut queue,
                                    &mut text,
                                    &mut first_action,
                                    &mut usage,
                                );
                                if finished {
                                    done = true;
                                }
                            }
                        }
                        Some(Err(err)) => {
                            done = true;
                            return Some((
                                Err(err),
                                (sse, parser, queue, text, first_action, usage, done),
                            ));
                        }
                        None => {
                            for action in parser.finish() {
                                if first_action.is_none() {
                                    first_action = Some(action.clone());
                                }
                                queue.push_back(PlannerStreamEvent::ActionEmitted(action));
                            }
                            if usage.input_tokens > 0 || usage.output_tokens > 0 {
                                queue.push_back(PlannerStreamEvent::Usage(usage));
                            }
                            queue.push_back(PlannerStreamEvent::Done(finalize_response_from_text(
                                first_action.clone(),
                                &text,
                            )));
                            done = true;
                        }
                    }
                }
            },
        );

        Ok(Box::pin(stream))
    }
}

fn handle_anthropic_event(
    event_name: Option<&str>,
    val: &Value,
    parser: &mut ActionStreamParser,
    queue: &mut VecDeque<PlannerStreamEvent>,
    text: &mut String,
    first_action: &mut Option<symbiosis_protocol::Action>,
    usage: &mut TokenUsage,
) -> bool {
    let kind = val
        .get("type")
        .and_then(Value::as_str)
        .or(event_name)
        .unwrap_or_default();

    match kind {
        "message_start" => {
            if let Some(u) = val.pointer("/message/usage") {
                let raw_in = u.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                let cache_create = u
                    .get("cache_creation_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let cache_read = u
                    .get("cache_read_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                usage.input_tokens = raw_in.saturating_add(cache_create);
                usage.cached_input_tokens = cache_read;
            }
            false
        }
        "content_block_delta" => {
            if let Some(delta_obj) = val.get("delta") {
                match delta_obj.get("type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        if let Some(delta) = delta_obj.get("text").and_then(Value::as_str) {
                            text.push_str(delta);
                            queue.push_back(PlannerStreamEvent::TextDelta(delta.to_owned()));
                            for action in parser.push_delta(delta) {
                                if first_action.is_none() {
                                    *first_action = Some(action.clone());
                                }
                                queue.push_back(PlannerStreamEvent::ActionEmitted(action));
                            }
                        }
                    }
                    Some("thinking_delta") => {
                        if let Some(delta) = delta_obj.get("thinking").and_then(Value::as_str) {
                            queue.push_back(PlannerStreamEvent::ReasoningDelta(delta.to_owned()));
                        }
                    }
                    _ => {}
                }
            }
            false
        }
        "message_delta" => {
            if let Some(u) = val.get("usage") {
                usage.output_tokens = u
                    .get("output_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(usage.output_tokens);
            }
            false
        }
        "message_stop" => {
            for action in parser.finish() {
                if first_action.is_none() {
                    *first_action = Some(action.clone());
                }
                queue.push_back(PlannerStreamEvent::ActionEmitted(action));
            }
            if usage.input_tokens > 0 || usage.output_tokens > 0 {
                queue.push_back(PlannerStreamEvent::Usage(*usage));
            }
            queue.push_back(PlannerStreamEvent::Done(finalize_response_from_text(
                first_action.clone(),
                text,
            )));
            true
        }
        _ => false,
    }
}
