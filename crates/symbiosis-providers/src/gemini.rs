//! Live zero-SDK Google Gemini streaming provider (`streamGenerateContent?alt=sse`).
//!
//! Features:
//! - `0..1000` normalized coordinate scaling via [`NormalizedCoordScaler`]
//! - Thinking budget toggle (`generationConfig.thinkingConfig.thinkingBudget`)
//! - API key passed strictly via `x-goog-api-key` header (never in URL query string)
//! - Mid-stream incremental action emission via [`ActionStreamParser`]

use std::collections::VecDeque;
use std::fmt;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::StreamExt;
use serde_json::{Value, json};

use crate::http::{
    ActionStreamParser, HttpTransport, HttpTransportConfig, NormalizedCoordScaler, ProviderSecret,
};
use crate::{
    DEFAULT_SYSTEM_PROMPT, PlanOptions, PlannerProvider, PlannerRequest, PlannerResponse,
    PlannerStream, PlannerStreamEvent, ProviderError, ProviderKind, ProviderProfile,
    ReasoningEffort, TokenUsage, WireProtocol, collect_stream_to_response,
    finalize_response_from_text, format_planner_user_message,
};

/// Live streaming client for Google Gemini `POST /v1beta/models/{model}:streamGenerateContent?alt=sse`.
#[derive(Clone)]
pub struct GeminiProvider {
    profile: ProviderProfile,
    transport: HttpTransport,
    api_key: ProviderSecret,
    default_screen_size: Option<(u32, u32)>,
}

impl fmt::Debug for GeminiProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiProvider")
            .field("profile", &self.profile)
            .field("default_screen_size", &self.default_screen_size)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl GeminiProvider {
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
            kind: ProviderKind::Gemini,
            display_name: "Google Gemini".to_owned(),
            base_url: base,
            protocol: WireProtocol::GeminiGenerateContent,
            is_local: false,
            zero_data_retention: false,
            default_model: model.into(),
        };
        Ok(Self {
            profile,
            transport,
            api_key,
            default_screen_size: None,
        })
    }

    /// Enables automatic `0..1000` normalized coordinate denormalization to `(width, height)`.
    #[must_use]
    pub fn with_screen_size(mut self, width: u32, height: u32) -> Self {
        self.default_screen_size = Some((width, height));
        self
    }

    pub async fn warm_connection(&self) -> Result<(), ProviderError> {
        self.transport.warm_connection().await
    }

    pub fn endpoint_path(&self) -> String {
        format!(
            "/v1beta/models/{}:streamGenerateContent?alt=sse",
            self.profile.default_model
        )
    }

    pub fn build_request_body(&self, request: &PlannerRequest, options: &PlanOptions) -> Value {
        let system_text = options
            .system_prompt
            .as_deref()
            .unwrap_or(DEFAULT_SYSTEM_PROMPT);

        let mut contents: Vec<Value> = Vec::new();
        for turn in &options.history {
            let role = if turn.role == "assistant" {
                "model"
            } else {
                "user"
            };
            contents.push(json!({
                "role": role,
                "parts": [{ "text": turn.content }],
            }));
        }

        let mut user_parts = vec![json!({
            "text": format_planner_user_message(request, options),
        })];
        if let Some(jpeg) = &options.image_jpeg {
            user_parts.push(json!({
                "inlineData": {
                    "mimeType": "image/jpeg",
                    "data": BASE64.encode(jpeg),
                }
            }));
        }
        contents.push(json!({
            "role": "user",
            "parts": user_parts,
        }));

        let mut body = json!({
            "systemInstruction": {
                "parts": [{ "text": system_text }]
            },
            "contents": contents,
        });

        // Only include `thinkingConfig` when explicitly requested (budget or non-None effort).
        // Omitting it when ReasoningEffort::None prevents HTTP 400 on models like `gemini-2.5-pro`
        // that reject `thinkingBudget: 0`.
        let explicit_budget = options
            .thinking_budget_tokens
            .or(match options.reasoning_effort {
                ReasoningEffort::None => None,
                ReasoningEffort::Minimal | ReasoningEffort::Low => Some(1024),
                ReasoningEffort::Medium => Some(2048),
                ReasoningEffort::High => Some(4096),
            });
        if let Some(thinking_budget) = explicit_budget {
            body["generationConfig"] = json!({
                "thinkingConfig": {
                    "thinkingBudget": thinking_budget
                }
            });
        }

        body
    }
}

#[async_trait]
impl PlannerProvider for GeminiProvider {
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
        let path = self.endpoint_path();
        let headers = [("x-goog-api-key", self.api_key.expose())];
        let sse = self.transport.post_sse(&path, &headers, &body).await?;

        let mut parser = ActionStreamParser::new();
        if let Some((w, h)) = options.screen_size.or(self.default_screen_size) {
            parser = parser.with_coord_scaler(NormalizedCoordScaler::new(w, h));
        }

        let stream = futures_util::stream::unfold(
            (
                sse,
                parser,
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
                                flush_gemini_done(
                                    &mut parser,
                                    &mut queue,
                                    &text,
                                    &mut first_action,
                                );
                                done = true;
                                continue;
                            }
                            if let Ok(val) = serde_json::from_str::<Value>(&frame.data) {
                                if let Some(err_obj) = val.get("error") {
                                    let msg = err_obj
                                        .get("message")
                                        .and_then(Value::as_str)
                                        .map_or_else(|| err_obj.to_string(), str::to_owned);
                                    let status = err_obj
                                        .get("code")
                                        .and_then(Value::as_u64)
                                        .and_then(|c| u16::try_from(c).ok());
                                    done = true;
                                    let provider_err = match status {
                                        Some(code) => ProviderError::HttpStatus {
                                            status: code,
                                            message: msg,
                                        },
                                        None => ProviderError::Transport(format!(
                                            "gemini SSE error: {msg}"
                                        )),
                                    };
                                    return Some((
                                        Err(provider_err),
                                        (sse, parser, queue, text, first_action, done),
                                    ));
                                }
                                handle_gemini_chunk(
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
                            flush_gemini_done(&mut parser, &mut queue, &text, &mut first_action);
                            done = true;
                        }
                    }
                }
            },
        );

        Ok(Box::pin(stream))
    }
}

fn handle_gemini_chunk(
    val: &Value,
    parser: &mut ActionStreamParser,
    queue: &mut VecDeque<PlannerStreamEvent>,
    text: &mut String,
    first_action: &mut Option<symbiosis_protocol::Action>,
) {
    if let Some(parts) = val
        .pointer("/candidates/0/content/parts")
        .and_then(Value::as_array)
    {
        for part in parts {
            let is_thought = part
                .get("thought")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(chunk) = part.get("text").and_then(Value::as_str) {
                if is_thought {
                    queue.push_back(PlannerStreamEvent::ReasoningDelta(chunk.to_owned()));
                } else {
                    text.push_str(chunk);
                    queue.push_back(PlannerStreamEvent::TextDelta(chunk.to_owned()));
                    for action in parser.push_delta(chunk) {
                        if first_action.is_none() {
                            *first_action = Some(action.clone());
                        }
                        queue.push_back(PlannerStreamEvent::ActionEmitted(action));
                    }
                }
            }
        }
    }

    if let Some(usage) = val.get("usageMetadata") {
        let u = TokenUsage {
            input_tokens: usage
                .get("promptTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: usage
                .get("candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cached_input_tokens: usage
                .get("cachedContentTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            reasoning_tokens: usage
                .get("thoughtsTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        queue.push_back(PlannerStreamEvent::Usage(u));
    }
}

fn flush_gemini_done(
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

/// Default fast multimodal vision-action model for Skydive closed-loop typed commands.
pub const DEFAULT_GEMINI_FAST_VISION_MODEL: &str = "gemini-3.5-flash-lite";

/// Single function call emitted by [`GeminiFastVisionClient::generate_step`].
#[derive(Debug, Clone, PartialEq)]
pub struct FastVisionToolCall {
    pub id: String,
    pub name: String,
    pub args: Value,
}

/// Decoded single round response from [`GeminiFastVisionClient::generate_step`].
#[derive(Debug, Clone, PartialEq)]
pub struct FastVisionStepResponse {
    pub tool_calls: Vec<FastVisionToolCall>,
    pub text: Option<String>,
    pub model_content: Value,
    pub usage: TokenUsage,
}

/// Pooled zero-SDK HTTP client for fast closed-loop Gemini 2.5 Flash multimodal function calling
/// (`thinkingBudget: 0`, native `tools[].functionDeclarations`, `x-goog-api-key` header).
#[derive(Clone)]
pub struct GeminiFastVisionClient {
    transport: HttpTransport,
    api_key: ProviderSecret,
    model: String,
}

impl fmt::Debug for GeminiFastVisionClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiFastVisionClient")
            .field("model", &self.model)
            .field("api_key", &self.api_key)
            .finish_non_exhaustive()
    }
}

impl GeminiFastVisionClient {
    /// Creates a fast vision-action client targeting `base_url` (e.g.
    /// `"https://generativelanguage.googleapis.com"`).
    pub fn new(
        base_url: impl Into<String>,
        api_key: ProviderSecret,
        model: impl Into<String>,
    ) -> Result<Self, ProviderError> {
        let cfg = HttpTransportConfig::default();
        let base: String = base_url.into();
        let transport = HttpTransport::with_config(&base, &cfg)?;
        Ok(Self {
            transport,
            api_key,
            model: model.into(),
        })
    }

    /// Pre-warms the underlying HTTPS/TLS connection pool.
    pub async fn warm_connection(&self) -> Result<(), ProviderError> {
        self.transport.warm_connection().await
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    /// Builds a Gemini `contents` user turn containing text and an optional masked JPEG screenshot.
    pub fn build_user_turn(text: &str, jpeg_bytes: Option<&[u8]>) -> Value {
        let mut parts = vec![json!({ "text": text })];
        if let Some(jpeg) = jpeg_bytes
            && !jpeg.is_empty()
        {
            parts.push(json!({
                "inlineData": {
                    "mimeType": "image/jpeg",
                    "data": BASE64.encode(jpeg),
                }
            }));
        }
        json!({
            "role": "user",
            "parts": parts
        })
    }

    /// Builds a Gemini `contents` function-response turn pairing tool responses with an optional
    /// fresh post-action masked JPEG screenshot so the next step sees the updated screen immediately.
    pub fn build_function_response_turn(
        responses: &[(String, Value)],
        post_jpeg_bytes: Option<&[u8]>,
    ) -> Value {
        let mut parts: Vec<Value> = responses
            .iter()
            .map(|(name, resp)| {
                json!({
                    "functionResponse": {
                        "name": name,
                        "response": resp
                    }
                })
            })
            .collect();
        if let Some(jpeg) = post_jpeg_bytes
            && !jpeg.is_empty()
        {
            parts.push(json!({
                "inlineData": {
                    "mimeType": "image/jpeg",
                    "data": BASE64.encode(jpeg),
                }
            }));
        }
        json!({
            "role": "user",
            "parts": parts
        })
    }

    /// Executes one fast closed-loop `generateContent` turn with minimal/zero thinking and
    /// native `functionDeclarations`.
    pub async fn generate_step(
        &self,
        system_instruction: &str,
        tools: &[Value],
        contents: &[Value],
    ) -> Result<FastVisionStepResponse, ProviderError> {
        match self
            .generate_step_with_model(&self.model, system_instruction, tools, contents)
            .await
        {
            Err(ProviderError::HttpStatus { status: 404, .. })
                if self.model != "gemini-flash-latest" =>
            {
                let fallback = if self.model == DEFAULT_GEMINI_FAST_VISION_MODEL {
                    "gemini-flash-latest"
                } else {
                    DEFAULT_GEMINI_FAST_VISION_MODEL
                };
                tracing::warn!(
                    model = %self.model,
                    fallback,
                    "Gemini fast-vision model returned HTTP 404; retrying with fallback model"
                );
                self.generate_step_with_model(fallback, system_instruction, tools, contents)
                    .await
            }
            other => other,
        }
    }

    async fn generate_step_with_model(
        &self,
        model: &str,
        system_instruction: &str,
        tools: &[Value],
        contents: &[Value],
    ) -> Result<FastVisionStepResponse, ProviderError> {
        let path = format!("/v1beta/models/{model}:generateContent");
        let mut generation_config = json!({
            "temperature": 0.1
        });
        // Disable/minimize internal thinking tokens on Flash models for sub-second (~0.4-0.8s) steps.
        if model.contains("2.5") && model.contains("flash") {
            generation_config["thinkingConfig"] = json!({ "thinkingBudget": 0 });
        } else if model.contains("flash") {
            generation_config["thinkingConfig"] = json!({ "thinkingLevel": "MINIMAL" });
        }
        let body = json!({
            "systemInstruction": {
                "parts": [{ "text": system_instruction }]
            },
            "tools": [{
                "functionDeclarations": tools
            }],
            "contents": contents,
            "generationConfig": generation_config
        });
        let headers = [("x-goog-api-key", self.api_key.expose())];
        let raw = self.transport.post_json(&path, &headers, &body).await?;
        let val: Value = serde_json::from_str(&raw).map_err(|e| {
            ProviderError::InvalidResponse(format!("gemini fast-vision invalid JSON: {e}"))
        })?;
        parse_fast_vision_response(&val)
    }
}

fn parse_fast_vision_response(val: &Value) -> Result<FastVisionStepResponse, ProviderError> {
    if let Some(err_obj) = val.get("error") {
        let msg = err_obj
            .get("message")
            .and_then(Value::as_str)
            .map_or_else(|| err_obj.to_string(), str::to_owned);
        let status = err_obj
            .get("code")
            .and_then(Value::as_u64)
            .and_then(|c| u16::try_from(c).ok());
        return Err(match status {
            Some(code) => ProviderError::HttpStatus {
                status: code,
                message: msg,
            },
            None => ProviderError::Transport(format!("gemini fast-vision error: {msg}")),
        });
    }

    let model_content = val
        .pointer("/candidates/0/content")
        .cloned()
        .unwrap_or_else(|| json!({ "role": "model", "parts": [] }));

    let mut tool_calls = Vec::new();
    let mut text_parts = Vec::new();
    if let Some(parts) = model_content.get("parts").and_then(Value::as_array) {
        for (idx, part) in parts.iter().enumerate() {
            if let Some(fc) = part.get("functionCall") {
                let name = fc
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned();
                let id = fc
                    .get("id")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("fv-{idx}"), str::to_owned);
                let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                tool_calls.push(FastVisionToolCall { id, name, args });
            } else if let Some(t) = part.get("text").and_then(Value::as_str)
                && !part
                    .get("thought")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    text_parts.push(trimmed.to_owned());
                }
            }
        }
    }

    let usage = val
        .get("usageMetadata")
        .map_or_else(TokenUsage::default, |u| TokenUsage {
            input_tokens: u
                .get("promptTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: u
                .get("candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cached_input_tokens: u
                .get("cachedContentTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            reasoning_tokens: u
                .get("thoughtsTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        });

    let text = if text_parts.is_empty() {
        None
    } else {
        Some(text_parts.join(" "))
    };

    Ok(FastVisionStepResponse {
        tool_calls,
        text,
        model_content,
        usage,
    })
}
