//! Live zero-SDK `OpenAI` Responses API streaming provider (`POST /v1/responses`).
//!
//! Enforces `"store": false`, supports per-turn reasoning effort toggles, passes through
//! encrypted reasoning tokens across turns, and emits actions mid-stream via [`ActionStreamParser`].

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

/// Live streaming client for `OpenAI` `POST /v1/responses`.
#[derive(Clone)]
pub struct OpenAiResponsesProvider {
    profile: ProviderProfile,
    transport: HttpTransport,
    api_key: ProviderSecret,
}

impl fmt::Debug for OpenAiResponsesProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiResponsesProvider")
            .field("profile", &self.profile)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl OpenAiResponsesProvider {
    pub const ENDPOINT_PATH: &'static str = "/v1/responses";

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
            kind: ProviderKind::OpenAi,
            display_name: "OpenAI Responses".to_owned(),
            base_url: base,
            protocol: WireProtocol::OpenAiResponses,
            is_local: false,
            zero_data_retention: true,
            default_model: model.into(),
        };
        Ok(Self {
            profile,
            transport,
            api_key,
        })
    }

    pub async fn warm_connection(&self) -> Result<(), ProviderError> {
        self.transport.warm_connection().await
    }

    /// Builds the `POST /v1/responses` JSON payload with `store: false`, reasoning effort toggle,
    /// and encrypted reasoning passthrough.
    pub fn build_request_body(&self, request: &PlannerRequest, options: &PlanOptions) -> Value {
        let system_prompt = options
            .system_prompt
            .as_deref()
            .unwrap_or(DEFAULT_SYSTEM_PROMPT);

        let mut input_items: Vec<Value> = Vec::new();
        for encrypted in &options.prior_encrypted_reasoning {
            input_items.push(json!({
                "type": "reasoning",
                "summary": [],
                "encrypted_content": encrypted,
            }));
        }
        for turn in &options.history {
            input_items.push(json!({
                "role": turn.role,
                "content": turn.content,
            }));
        }

        let user_text = format_planner_user_message(request, options);
        let mut user_content = vec![json!({
            "type": "input_text",
            "text": user_text,
        })];
        if let Some(jpeg) = &options.image_jpeg {
            let b64 = BASE64.encode(jpeg);
            user_content.push(json!({
                "type": "input_image",
                "image_url": format!("data:image/jpeg;base64,{b64}"),
            }));
        }
        input_items.push(json!({
            "role": "user",
            "content": user_content,
        }));

        let mut body = json!({
            "model": self.profile.default_model,
            "instructions": system_prompt,
            "input": input_items,
            "stream": true,
            "store": false,
        });

        if options.reasoning_effort != ReasoningEffort::None
            || !options.prior_encrypted_reasoning.is_empty()
        {
            body["include"] = json!(["reasoning.encrypted_content"]);
        }

        if options.reasoning_effort != ReasoningEffort::None {
            body["reasoning"] = json!({
                "effort": options.reasoning_effort.as_str(),
            });
        }

        body
    }
}

#[async_trait]
impl PlannerProvider for OpenAiResponsesProvider {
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
        let auth = format!("Bearer {}", self.api_key.expose());
        let headers = [("authorization", auth.as_str())];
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
                                flush_responses_done(
                                    &mut parser,
                                    &mut queue,
                                    &text,
                                    &mut first_action,
                                );
                                done = true;
                                continue;
                            }
                            if let Ok(val) = serde_json::from_str::<Value>(&frame.data) {
                                let kind = val
                                    .get("type")
                                    .and_then(Value::as_str)
                                    .or(frame.event.as_deref())
                                    .unwrap_or_default();
                                if matches!(kind, "response.failed" | "error")
                                    || val.get("error").is_some_and(|e| !e.is_null())
                                {
                                    let msg = val
                                        .pointer("/response/error/message")
                                        .or_else(|| val.pointer("/error/message"))
                                        .or_else(|| val.get("message"))
                                        .and_then(Value::as_str)
                                        .map_or_else(|| val.to_string(), str::to_owned);
                                    done = true;
                                    return Some((
                                        Err(ProviderError::Transport(format!(
                                            "openai responses SSE error ({kind}): {msg}"
                                        ))),
                                        (sse, parser, queue, text, first_action, done),
                                    ));
                                }
                                handle_responses_event(
                                    frame.event.as_deref(),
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
                            flush_responses_done(&mut parser, &mut queue, &text, &mut first_action);
                            done = true;
                        }
                    }
                }
            },
        );

        Ok(Box::pin(stream))
    }
}

fn handle_responses_event(
    event_name: Option<&str>,
    val: &Value,
    parser: &mut ActionStreamParser,
    queue: &mut VecDeque<PlannerStreamEvent>,
    text: &mut String,
    first_action: &mut Option<symbiosis_protocol::Action>,
) {
    let kind = val
        .get("type")
        .and_then(Value::as_str)
        .or(event_name)
        .unwrap_or_default();

    match kind {
        "response.output_text.delta" => {
            if let Some(delta) = val.get("delta").and_then(Value::as_str) {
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
        "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
            if let Some(delta) = val.get("delta").and_then(Value::as_str) {
                queue.push_back(PlannerStreamEvent::ReasoningDelta(delta.to_owned()));
            }
        }
        "response.output_item.done" => {
            if let Some(enc) = val
                .pointer("/item/encrypted_content")
                .and_then(Value::as_str)
            {
                queue.push_back(PlannerStreamEvent::EncryptedReasoning(enc.to_owned()));
            }
        }
        "response.completed" => {
            if let Some(usage) = val.pointer("/response/usage") {
                let u = TokenUsage {
                    input_tokens: usage
                        .get("input_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    output_tokens: usage
                        .get("output_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    cached_input_tokens: usage
                        .pointer("/input_tokens_details/cached_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    reasoning_tokens: usage
                        .pointer("/output_tokens_details/reasoning_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                };
                queue.push_back(PlannerStreamEvent::Usage(u));
            }
        }
        _ => {}
    }
}

fn flush_responses_done(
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
