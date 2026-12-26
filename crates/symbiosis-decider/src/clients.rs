//! Live zero-SDK pooled HTTP System-1 `Decider` clients.
//!
//! Includes:
//! - [`GeminiDecision2Client`] (`POST /v1beta/decisions`, multimodal JPEG/WAV + batch)
//! - [`OpenAiDecisionsClient`] (`POST /v1/decisions`, batched typed questions + prompt cache hints)
//! - [`SystemOneJevClient`] (`POST /v1/systemone` / `OpenRouter` `/api/v1/decisions` / Liquid `d1.3-ultra` / Cloudflare Clef / local Nemotron 3.5 Decision 8B text-only)
//! - [`OllamaLogprobsDecider`] (`POST /v1/chat/completions` or `/api/chat`, `max_tokens: 1`, `top_logprobs: 20`, `think: false`, temperature calibration + automatic order-shuffled JSON voting fallback)

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;

use crate::codecs::{
    GeminiDecision2Codec, GeminiLogprobsCodec, MAX_SINGLE_LETTER_OPTIONS, OllamaLogprobsCodec,
    OpenAiDecisionsCodec, SystemOneJevCodec,
};
use crate::http::{ApiSecret, DeciderHttpConfig, DeciderHttpPool};
use crate::{
    Decider, DeciderError, DecisionOutcome, DecisionQuery, MultimodalPayload, argmax,
    validate_choice_probabilities, validate_noul_probabilities, validate_outcome,
    validate_unit_probability,
};

/// Default Gemini 2.5 Flash-Lite model used for 1-token logprobs System-1 decisions.
pub const DEFAULT_GEMINI_LOGPROBS_MODEL: &str = "gemini-2.5-flash-lite";

/// Default `OpenAI` model used for 1-token logprobs System-1 decisions.
pub const DEFAULT_OPENAI_LOGPROBS_MODEL: &str = "gpt-4.1-nano";

/// Default request timeout (ms) for local Ollama / `llama.cpp` System-1 logprobs deciders.
pub const DEFAULT_OLLAMA_DECIDER_TIMEOUT_MS: u64 = 1_500;

/// Production Google Gemini 2.5 Flash-Lite 1-token logprobs System-1 decider
/// (`POST /v1beta/models/{model}:generateContent` with `responseLogprobs: true`,
/// `logprobs: 20`, `maxOutputTokens: 1`, `temperature: 0.0`).
#[derive(Clone)]
pub struct GeminiLogprobsDecider {
    pool: DeciderHttpPool,
    api_key: ApiSecret,
    model: String,
    temperature: f32,
}

impl fmt::Debug for GeminiLogprobsDecider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiLogprobsDecider")
            .field("base_url", &self.pool.base_url())
            .field("model", &self.model)
            .field("temperature", &self.temperature)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl GeminiLogprobsDecider {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
    ) -> Result<Self, DeciderError> {
        Self::with_http_config(base_url, api_key, model, &DeciderHttpConfig::default())
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
        config: &DeciderHttpConfig,
    ) -> Result<Self, DeciderError> {
        let model_str = model.into();
        let model = if model_str.trim().is_empty() {
            DEFAULT_GEMINI_LOGPROBS_MODEL.to_owned()
        } else {
            model_str
        };
        Ok(Self {
            pool: DeciderHttpPool::with_config(base_url, config)?,
            api_key,
            model,
            temperature: 1.0,
        })
    }

    #[must_use]
    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.temperature = temperature;
        self
    }

    pub async fn warm_connection(&self) -> Result<(), DeciderError> {
        self.pool.warm_connection().await
    }

    async fn decide_choice_single_pass(
        &self,
        context: &str,
        options: &[String],
        media: Option<&MultimodalPayload>,
    ) -> Result<DecisionOutcome, DeciderError> {
        let body = GeminiLogprobsCodec::build_choice_request(context, options, media);
        let endpoint = GeminiLogprobsCodec::endpoint_path(&self.model);
        let headers = [("x-goog-api-key", self.api_key.expose())];
        let raw = self.pool.post_json(&endpoint, &headers, &body).await?;

        if let Some(outcome) = GeminiLogprobsCodec::try_parse_choice_logprobs_with_temperature(
            &raw,
            options.len(),
            self.temperature,
        )? {
            return Ok(outcome);
        }

        // Single-letter text fallback if the Gemini-compatible server omitted logprobsResult.
        let voted = GeminiLogprobsCodec::parse_text_fallback_choice(&raw, options.len())?;
        let mut probs = vec![0.0_f32; options.len()];
        probs[voted] = 1.0;
        validate_choice_probabilities(&probs)?;
        Ok(DecisionOutcome::Choice {
            probabilities: probs,
            selected_index: voted,
            positional_disagreement: 0.0,
        })
    }

    async fn decide_choice_internal(
        &self,
        context: &str,
        options: &[String],
        media: Option<&MultimodalPayload>,
    ) -> Result<DecisionOutcome, DeciderError> {
        if options.is_empty() {
            return Err(DeciderError::EmptyOptions);
        }
        if options.len() <= MAX_SINGLE_LETTER_OPTIONS {
            return self
                .decide_choice_single_pass(context, options, media)
                .await;
        }
        // Deterministic two-stage tournament for > 26 options so A..Z letters never collide.
        let mut finalists: Vec<(usize, String)> = Vec::new();
        for (chunk_idx, chunk) in options.chunks(MAX_SINGLE_LETTER_OPTIONS).enumerate() {
            let out = self
                .decide_choice_single_pass(context, chunk, media)
                .await?;
            let DecisionOutcome::Choice {
                selected_index: winner,
                ..
            } = out
            else {
                return Err(DeciderError::MalformedDecision(
                    "unexpected tournament chunk outcome".to_owned(),
                ));
            };
            let orig_idx = chunk_idx * MAX_SINGLE_LETTER_OPTIONS + winner;
            finalists.push((orig_idx, options[orig_idx].clone()));
        }
        let finalist_labels: Vec<String> = finalists.iter().map(|(_, s)| s.clone()).collect();
        let final_out = self
            .decide_choice_single_pass(context, &finalist_labels, media)
            .await?;
        expand_tournament_outcome(options.len(), &finalists, final_out)
    }

    pub async fn decide_batch_with_media(
        &self,
        queries: &[DecisionQuery],
        media: Option<&MultimodalPayload>,
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        let mut outcomes = Vec::with_capacity(queries.len());
        for query in queries {
            match query {
                DecisionQuery::Choice { context, options } => {
                    outcomes.push(self.decide_choice_internal(context, options, media).await?);
                }
                DecisionQuery::Noul {
                    context,
                    proposition,
                } => {
                    let combined = format!("{context}\nProposition: {proposition}");
                    let options = vec!["Yes".to_owned(), "No".to_owned(), "Uncertain".to_owned()];
                    let choice = self
                        .decide_choice_internal(&combined, &options, media)
                        .await?;
                    outcomes.push(choice_to_noul(choice)?);
                }
                DecisionQuery::Score { context, rubric } => {
                    let combined = format!("{context}\nRubric: {rubric}");
                    let buckets = score_buckets();
                    let choice = self
                        .decide_choice_internal(&combined, &buckets, media)
                        .await?;
                    outcomes.push(choice_to_score(choice)?);
                }
            }
        }
        Ok(outcomes)
    }
}

#[async_trait]
impl Decider for GeminiLogprobsDecider {
    fn name(&self) -> &'static str {
        "gemini-2.5-flash-lite-logprobs"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        self.decide_batch_with_media(queries, None).await
    }
}

/// Production `OpenAI` / `OpenRouter` 1-token logprobs System-1 decider
/// (`POST /v1/chat/completions` with `max_tokens: 1`, `logprobs: true`, `top_logprobs: 20`,
/// omitting non-standard `"think": false`).
#[derive(Clone, Debug)]
pub struct OpenAiLogprobsDecider {
    inner: OllamaLogprobsDecider,
    provider_label: &'static str,
}

impl OpenAiLogprobsDecider {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
    ) -> Result<Self, DeciderError> {
        Self::with_http_config(base_url, api_key, model, &DeciderHttpConfig::default())
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
        config: &DeciderHttpConfig,
    ) -> Result<Self, DeciderError> {
        let model_str = model.into();
        let model = if model_str.trim().is_empty() {
            DEFAULT_OPENAI_LOGPROBS_MODEL.to_owned()
        } else {
            model_str
        };
        let base_str = base_url.into();
        let provider_label = if base_str.to_ascii_lowercase().contains("openrouter") {
            "openrouter-logprobs"
        } else {
            "openai-logprobs"
        };
        let inner = OllamaLogprobsDecider::with_http_config(base_str, model, config)?
            .with_api_key(api_key)
            .with_send_think_field(false);
        Ok(Self {
            inner,
            provider_label,
        })
    }

    #[must_use]
    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.inner = self.inner.with_temperature(temperature);
        self
    }

    pub async fn warm_connection(&self) -> Result<(), DeciderError> {
        self.inner.warm_connection().await
    }
}

#[async_trait]
impl Decider for OpenAiLogprobsDecider {
    fn name(&self) -> &'static str {
        self.provider_label
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        self.inner.decide_batch(queries).await
    }
}

/// Live client for Google `Gemini Decision 2` (`POST /v1beta/decisions`).
#[derive(Clone)]
pub struct GeminiDecision2Client {
    pool: DeciderHttpPool,
    api_key: ApiSecret,
    model: String,
}

impl fmt::Debug for GeminiDecision2Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeminiDecision2Client")
            .field("base_url", &self.pool.base_url())
            .field("model", &self.model)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl GeminiDecision2Client {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
    ) -> Result<Self, DeciderError> {
        Self::with_http_config(base_url, api_key, model, &DeciderHttpConfig::default())
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
        config: &DeciderHttpConfig,
    ) -> Result<Self, DeciderError> {
        Ok(Self {
            pool: DeciderHttpPool::with_config(base_url, config)?,
            api_key,
            model: model.into(),
        })
    }

    pub async fn warm_connection(&self) -> Result<(), DeciderError> {
        self.pool.warm_connection().await
    }

    /// Evaluates a batch of `noul`/`choice`/`score` queries sharing a multimodal payload
    /// (text + base64 JPEG image + optional base64 WAV audio clip).
    pub async fn decide_batch_with_media(
        &self,
        queries: &[DecisionQuery],
        media: Option<&MultimodalPayload>,
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let body = GeminiDecision2Codec::build_multimodal_request(&self.model, queries, media);
        let headers = [("x-goog-api-key", self.api_key.expose())];
        let raw = self
            .pool
            .post_json(GeminiDecision2Codec::ENDPOINT_PATH, &headers, &body)
            .await?;
        let outcomes = GeminiDecision2Codec::parse_response(&raw)?;
        validate_batch_outcomes(queries, &outcomes)?;
        Ok(outcomes)
    }
}

#[async_trait]
impl Decider for GeminiDecision2Client {
    fn name(&self) -> &'static str {
        "gemini-decision-2"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        self.decide_batch_with_media(queries, None).await
    }
}

/// Live client for `OpenAI Decisions` (`POST /v1/decisions`, e.g., `gpt-6-luna`).
#[derive(Clone)]
pub struct OpenAiDecisionsClient {
    pool: DeciderHttpPool,
    api_key: ApiSecret,
    model: String,
    prompt_cache_key: Option<String>,
    prompt_cache_retention: Option<String>,
}

impl fmt::Debug for OpenAiDecisionsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiDecisionsClient")
            .field("base_url", &self.pool.base_url())
            .field("model", &self.model)
            .field("api_key", &self.api_key)
            .field("prompt_cache_key", &self.prompt_cache_key)
            .field("prompt_cache_retention", &self.prompt_cache_retention)
            .finish()
    }
}

impl OpenAiDecisionsClient {
    pub fn new(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
    ) -> Result<Self, DeciderError> {
        Self::with_http_config(base_url, api_key, model, &DeciderHttpConfig::default())
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        api_key: ApiSecret,
        model: impl Into<String>,
        config: &DeciderHttpConfig,
    ) -> Result<Self, DeciderError> {
        Ok(Self {
            pool: DeciderHttpPool::with_config(base_url, config)?,
            api_key,
            model: model.into(),
            prompt_cache_key: None,
            prompt_cache_retention: None,
        })
    }

    #[must_use]
    pub fn with_prompt_cache_key(mut self, key: impl Into<String>) -> Self {
        self.prompt_cache_key = Some(key.into());
        self
    }

    #[must_use]
    pub fn with_prompt_cache_retention(mut self, retention: impl Into<String>) -> Self {
        self.prompt_cache_retention = Some(retention.into());
        self
    }

    pub async fn warm_connection(&self) -> Result<(), DeciderError> {
        self.pool.warm_connection().await
    }
}

#[async_trait]
impl Decider for OpenAiDecisionsClient {
    fn name(&self) -> &'static str {
        "openai-decisions"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let body = OpenAiDecisionsCodec::build_batch_request(
            &self.model,
            queries,
            self.prompt_cache_key.as_deref(),
            self.prompt_cache_retention.as_deref(),
        );
        let auth = format!("Bearer {}", self.api_key.expose());
        let headers = [("authorization", auth.as_str())];
        let raw = self
            .pool
            .post_json(OpenAiDecisionsCodec::ENDPOINT_PATH, &headers, &body)
            .await?;
        let outcomes = OpenAiDecisionsCodec::parse_batch_response(&raw)?;
        validate_batch_outcomes(queries, &outcomes)?;
        Ok(outcomes)
    }
}

/// Backend flavor for [`SystemOneJevClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemOneJevBackend {
    /// `TypeSafe` Jev direct (`POST /v1/systemone`).
    TypeSafeJev,
    /// `OpenRouter` Decisions (`POST /api/v1/decisions`).
    OpenRouterDecisions,
    /// Liquid AI `d1.3-ultra` (`POST /v1/decisions`).
    LiquidD13Ultra,
    /// Cloudflare Clef (`POST /v1/systemone`).
    CloudflareClef,
    /// Local NVIDIA Nemotron 3.5 Decision 8B via `vLLM`/`SGLang` (text-only; strips images).
    NemotronDecision8bTextOnly,
}

impl SystemOneJevBackend {
    pub const fn default_endpoint_path(self) -> &'static str {
        match self {
            Self::TypeSafeJev | Self::CloudflareClef | Self::NemotronDecision8bTextOnly => {
                SystemOneJevCodec::ENDPOINT_PATH
            }
            Self::OpenRouterDecisions => SystemOneJevCodec::OPENROUTER_ENDPOINT_PATH,
            Self::LiquidD13Ultra => "/v1/decisions",
        }
    }

    pub const fn allows_images_by_default(self) -> bool {
        !matches!(self, Self::NemotronDecision8bTextOnly)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::TypeSafeJev => "systemone-jev",
            Self::OpenRouterDecisions => "openrouter-decisions",
            Self::LiquidD13Ultra => "liquid-d1.3-ultra",
            Self::CloudflareClef => "cloudflare-clef",
            Self::NemotronDecision8bTextOnly => "nemotron-3.5-decision-8b",
        }
    }
}

/// Live client for `SystemOne` decision APIs (`TypeSafe` Jev, `OpenRouter` `/api/v1/decisions`,
/// Liquid AI `d1.3-ultra`, Cloudflare Clef, and local text-only NVIDIA Nemotron 3.5 Decision 8B).
#[derive(Clone)]
pub struct SystemOneJevClient {
    pool: DeciderHttpPool,
    api_key: Option<ApiSecret>,
    model: String,
    backend: SystemOneJevBackend,
    endpoint_path: String,
    include_images: bool,
}

impl fmt::Debug for SystemOneJevClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemOneJevClient")
            .field("base_url", &self.pool.base_url())
            .field("model", &self.model)
            .field("backend", &self.backend)
            .field("endpoint_path", &self.endpoint_path)
            .field("include_images", &self.include_images)
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl SystemOneJevClient {
    pub fn new(
        base_url: impl Into<String>,
        api_key: Option<ApiSecret>,
        model: impl Into<String>,
        backend: SystemOneJevBackend,
    ) -> Result<Self, DeciderError> {
        Self::with_http_config(
            base_url,
            api_key,
            model,
            backend,
            &DeciderHttpConfig::default(),
        )
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        api_key: Option<ApiSecret>,
        model: impl Into<String>,
        backend: SystemOneJevBackend,
        config: &DeciderHttpConfig,
    ) -> Result<Self, DeciderError> {
        Ok(Self {
            pool: DeciderHttpPool::with_config(base_url, config)?,
            api_key,
            model: model.into(),
            backend,
            endpoint_path: backend.default_endpoint_path().to_owned(),
            include_images: backend.allows_images_by_default(),
        })
    }

    /// Convenience constructor for local text-only NVIDIA Nemotron 3.5 Decision 8B (`vLLM`/`SGLang`).
    pub fn nemotron_local(
        base_url: impl Into<String>,
        model: impl Into<String>,
    ) -> Result<Self, DeciderError> {
        Self::new(
            base_url,
            None,
            model,
            SystemOneJevBackend::NemotronDecision8bTextOnly,
        )
    }

    #[must_use]
    pub fn with_endpoint_path(mut self, path: impl Into<String>) -> Self {
        self.endpoint_path = path.into();
        self
    }

    #[must_use]
    pub fn with_include_images(mut self, include_images: bool) -> Self {
        self.include_images = include_images;
        self
    }

    pub async fn warm_connection(&self) -> Result<(), DeciderError> {
        self.pool.warm_connection().await
    }

    pub async fn decide_batch_with_media(
        &self,
        queries: &[DecisionQuery],
        media: Option<&MultimodalPayload>,
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }
        let body = SystemOneJevCodec::build_batch_request(
            &self.model,
            queries,
            media,
            self.include_images,
        );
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
            .pool
            .post_json(&self.endpoint_path, &headers, &body)
            .await?;
        let outcomes = SystemOneJevCodec::parse_batch_response(&raw, queries)?;
        validate_batch_outcomes(queries, &outcomes)?;
        Ok(outcomes)
    }
}

#[async_trait]
impl Decider for SystemOneJevClient {
    fn name(&self) -> &'static str {
        self.backend.name()
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        self.decide_batch_with_media(queries, None).await
    }
}

/// Endpoint dialect for [`OllamaLogprobsDecider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OllamaEndpointStyle {
    /// OpenAI-compatible `POST /v1/chat/completions` (`Ollama`, `llama.cpp`, `vLLM`, `SGLang`, `LM Studio`).
    OpenAiChatCompletions,
    /// Native Ollama `POST /api/chat`.
    OllamaNativeChat,
}

/// Universal 100% local decider running on any Ollama / `llama.cpp` / `vLLM` model using
/// `max_tokens: 1`, `top_logprobs: 20`, `think: false`, temperature-calibrated softmax over
/// option tokens (`A`, `B`, `C`, ...), and automatic order-shuffled JSON voting fallback if
/// the backend omits `logprobs`.
#[derive(Clone)]
pub struct OllamaLogprobsDecider {
    pool: DeciderHttpPool,
    api_key: Option<ApiSecret>,
    model: String,
    endpoint_style: OllamaEndpointStyle,
    temperature: f32,
    fallback_vote_rounds: usize,
    send_think_field: Arc<AtomicBool>,
}

impl fmt::Debug for OllamaLogprobsDecider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OllamaLogprobsDecider")
            .field("base_url", &self.pool.base_url())
            .field("model", &self.model)
            .field("endpoint_style", &self.endpoint_style)
            .field("temperature", &self.temperature)
            .field("fallback_vote_rounds", &self.fallback_vote_rounds)
            .field(
                "send_think_field",
                &self.send_think_field.load(Ordering::Relaxed),
            )
            .field("api_key", &self.api_key)
            .finish()
    }
}

impl OllamaLogprobsDecider {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
    ) -> Result<Self, DeciderError> {
        let cfg = DeciderHttpConfig {
            request_timeout: Duration::from_millis(DEFAULT_OLLAMA_DECIDER_TIMEOUT_MS),
            ..DeciderHttpConfig::default()
        };
        Self::with_http_config(base_url, model, &cfg)
    }

    pub fn with_http_config(
        base_url: impl Into<String>,
        model: impl Into<String>,
        config: &DeciderHttpConfig,
    ) -> Result<Self, DeciderError> {
        Ok(Self {
            pool: DeciderHttpPool::with_config(base_url, config)?,
            api_key: None,
            model: model.into(),
            endpoint_style: OllamaEndpointStyle::OpenAiChatCompletions,
            temperature: 1.0,
            fallback_vote_rounds: 3,
            send_think_field: Arc::new(AtomicBool::new(true)),
        })
    }

    #[must_use]
    pub fn with_api_key(mut self, api_key: ApiSecret) -> Self {
        self.api_key = Some(api_key);
        self
    }

    #[must_use]
    pub fn with_endpoint_style(mut self, style: OllamaEndpointStyle) -> Self {
        self.endpoint_style = style;
        self
    }

    /// Controls whether the non-standard `"think": false` field is sent on requests.
    #[must_use]
    pub fn with_send_think_field(self, send_think: bool) -> Self {
        self.send_think_field.store(send_think, Ordering::Relaxed);
        self
    }

    /// Sets the scalar logit calibration temperature (`T > 0.0`).
    #[must_use]
    pub fn with_temperature(mut self, temperature: f32) -> Self {
        self.temperature = temperature;
        self
    }

    /// Number of deterministic order-shuffled JSON voting rounds if the server omits `logprobs`.
    #[must_use]
    pub fn with_fallback_vote_rounds(mut self, rounds: usize) -> Self {
        self.fallback_vote_rounds = rounds.max(1);
        self
    }

    pub async fn warm_connection(&self) -> Result<(), DeciderError> {
        self.pool.warm_connection().await
    }

    fn endpoint_path(&self) -> &'static str {
        match self.endpoint_style {
            OllamaEndpointStyle::OpenAiChatCompletions => OllamaLogprobsCodec::ENDPOINT_PATH,
            OllamaEndpointStyle::OllamaNativeChat => OllamaLogprobsCodec::NATIVE_CHAT_PATH,
        }
    }

    fn is_native(&self) -> bool {
        matches!(self.endpoint_style, OllamaEndpointStyle::OllamaNativeChat)
    }

    async fn post(&self, body: &serde_json::Value) -> Result<String, DeciderError> {
        let auth = self
            .api_key
            .as_ref()
            .filter(|k| !k.is_empty())
            .map(|k| format!("Bearer {}", k.expose()));
        let mut headers = Vec::new();
        if let Some(auth_val) = auth.as_deref() {
            headers.push(("authorization", auth_val));
        }
        match self
            .pool
            .post_json(self.endpoint_path(), &headers, body)
            .await
        {
            Ok(raw) => Ok(raw),
            Err(DeciderError::Transport(msg))
                if msg.contains("HTTP 400") && body.get("think").is_some() =>
            {
                // Auto-strip non-standard `"think": false` for strict OpenAI-compatible servers
                // (`llama.cpp`, `vLLM`, `LM Studio`) and cache the fallback for future turns.
                self.send_think_field.store(false, Ordering::Relaxed);
                let mut stripped = body.clone();
                if let Some(obj) = stripped.as_object_mut() {
                    obj.remove("think");
                }
                self.pool
                    .post_json(self.endpoint_path(), &headers, &stripped)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn decide_choice_single_pass(
        &self,
        context: &str,
        options: &[String],
    ) -> Result<DecisionOutcome, DeciderError> {
        let include_think = self.send_think_field.load(Ordering::Relaxed);
        let body = if self.is_native() {
            let mut b = OllamaLogprobsCodec::build_native_ollama_choice_request(
                &self.model,
                context,
                options,
            );
            if !include_think && let Some(obj) = b.as_object_mut() {
                obj.remove("think");
            }
            b
        } else {
            OllamaLogprobsCodec::build_choice_request_with_think(
                &self.model,
                context,
                options,
                include_think,
            )
        };

        let raw = self.post(&body).await?;
        if let Some(outcome) = OllamaLogprobsCodec::try_parse_choice_logprobs_with_temperature(
            &raw,
            options.len(),
            self.temperature,
        )? {
            return Ok(outcome);
        }

        // Automatic order-shuffled JSON voting fallback when backend omits logprobs or returns
        // no matching option letter tokens.
        self.run_shuffled_json_voting(context, options).await
    }

    async fn decide_choice_internal(
        &self,
        context: &str,
        options: &[String],
    ) -> Result<DecisionOutcome, DeciderError> {
        if options.is_empty() {
            return Err(DeciderError::EmptyOptions);
        }
        if options.len() <= MAX_SINGLE_LETTER_OPTIONS {
            return self.decide_choice_single_pass(context, options).await;
        }
        // Deterministic two-stage tournament for > 26 options so A..Z letters never collide.
        let mut finalists: Vec<(usize, String)> = Vec::new();
        for (chunk_idx, chunk) in options.chunks(MAX_SINGLE_LETTER_OPTIONS).enumerate() {
            let out = self.decide_choice_single_pass(context, chunk).await?;
            let DecisionOutcome::Choice {
                selected_index: winner,
                ..
            } = out
            else {
                return Err(DeciderError::MalformedDecision(
                    "unexpected tournament chunk outcome".to_owned(),
                ));
            };
            let orig_idx = chunk_idx * MAX_SINGLE_LETTER_OPTIONS + winner;
            finalists.push((orig_idx, options[orig_idx].clone()));
        }
        let finalist_labels: Vec<String> = finalists.iter().map(|(_, s)| s.clone()).collect();
        let final_out = self
            .decide_choice_single_pass(context, &finalist_labels)
            .await?;
        expand_tournament_outcome(options.len(), &finalists, final_out)
    }

    async fn run_shuffled_json_voting(
        &self,
        context: &str,
        options: &[String],
    ) -> Result<DecisionOutcome, DeciderError> {
        let n = options.len();
        let rounds = self.fallback_vote_rounds.max(1);
        let mut vote_counts = vec![0_u32; n];

        for round in 0..rounds {
            let perm = deterministic_permutation(n, round);
            let shuffled: Vec<String> = perm.iter().map(|&idx| options[idx].clone()).collect();
            let body = OllamaLogprobsCodec::build_json_vote_request_with_think(
                &self.model,
                context,
                &shuffled,
                self.is_native(),
                self.send_think_field.load(Ordering::Relaxed),
            );
            let raw = self.post(&body).await?;
            let voted_pos = OllamaLogprobsCodec::parse_json_vote_choice(&raw, n)?;
            let original_idx = perm[voted_pos];
            vote_counts[original_idx] += 1;
        }

        #[allow(clippy::cast_precision_loss)]
        let total = rounds as f32;
        #[allow(clippy::cast_precision_loss)]
        let probabilities: Vec<f32> = vote_counts.iter().map(|&c| c as f32 / total).collect();
        validate_choice_probabilities(&probabilities)?;
        let selected_index = argmax(&probabilities);

        Ok(DecisionOutcome::Choice {
            probabilities,
            selected_index,
            positional_disagreement: 0.0,
        })
    }
}

#[async_trait]
impl Decider for OllamaLogprobsDecider {
    fn name(&self) -> &'static str {
        "ollama-logprobs"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        let mut outcomes = Vec::with_capacity(queries.len());
        for query in queries {
            match query {
                DecisionQuery::Choice { context, options } => {
                    outcomes.push(self.decide_choice_internal(context, options).await?);
                }
                DecisionQuery::Noul {
                    context,
                    proposition,
                } => {
                    let combined = format!("{context}\nProposition: {proposition}");
                    let options = vec!["Yes".to_owned(), "No".to_owned(), "Uncertain".to_owned()];
                    let choice = self.decide_choice_internal(&combined, &options).await?;
                    match choice {
                        DecisionOutcome::Choice { probabilities, .. }
                            if probabilities.len() == 3 =>
                        {
                            validate_noul_probabilities(
                                probabilities[0],
                                probabilities[1],
                                probabilities[2],
                            )?;
                            outcomes.push(DecisionOutcome::Noul {
                                p_yes: probabilities[0],
                                p_no: probabilities[1],
                                p_uncertain: probabilities[2],
                            });
                        }
                        _ => {
                            return Err(DeciderError::MalformedDecision(
                                "unexpected noul conversion outcome".to_owned(),
                            ));
                        }
                    }
                }
                DecisionQuery::Score { context, rubric } => {
                    let combined = format!("{context}\nRubric: {rubric}");
                    let buckets = vec![
                        "0.00 (None)".to_owned(),
                        "0.25 (Low)".to_owned(),
                        "0.50 (Medium)".to_owned(),
                        "0.75 (High)".to_owned(),
                        "1.00 (Complete)".to_owned(),
                    ];
                    let choice = self.decide_choice_internal(&combined, &buckets).await?;
                    match choice {
                        DecisionOutcome::Choice { probabilities, .. }
                            if probabilities.len() == 5 =>
                        {
                            let weights = [0.0_f32, 0.25, 0.5, 0.75, 1.0];
                            let value: f32 = probabilities
                                .iter()
                                .zip(weights.iter())
                                .map(|(p, w)| p * w)
                                .sum();
                            let clamped = value.clamp(0.0, 1.0);
                            validate_unit_probability(clamped, "score")?;
                            outcomes.push(DecisionOutcome::Score { value: clamped });
                        }
                        _ => {
                            return Err(DeciderError::MalformedDecision(
                                "unexpected score conversion outcome".to_owned(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(outcomes)
    }
}

fn score_buckets() -> Vec<String> {
    vec![
        "0.00 (None)".to_owned(),
        "0.25 (Low)".to_owned(),
        "0.50 (Medium)".to_owned(),
        "0.75 (High)".to_owned(),
        "1.00 (Complete)".to_owned(),
    ]
}

fn choice_to_noul(choice: DecisionOutcome) -> Result<DecisionOutcome, DeciderError> {
    match choice {
        DecisionOutcome::Choice { probabilities, .. } if probabilities.len() == 3 => {
            validate_noul_probabilities(probabilities[0], probabilities[1], probabilities[2])?;
            Ok(DecisionOutcome::Noul {
                p_yes: probabilities[0],
                p_no: probabilities[1],
                p_uncertain: probabilities[2],
            })
        }
        _ => Err(DeciderError::MalformedDecision(
            "unexpected noul conversion outcome".to_owned(),
        )),
    }
}

fn choice_to_score(choice: DecisionOutcome) -> Result<DecisionOutcome, DeciderError> {
    match choice {
        DecisionOutcome::Choice { probabilities, .. } if probabilities.len() == 5 => {
            let weights = [0.0_f32, 0.25, 0.5, 0.75, 1.0];
            let value: f32 = probabilities
                .iter()
                .zip(weights.iter())
                .map(|(p, w)| p * w)
                .sum();
            let clamped = value.clamp(0.0, 1.0);
            validate_unit_probability(clamped, "score")?;
            Ok(DecisionOutcome::Score { value: clamped })
        }
        _ => Err(DeciderError::MalformedDecision(
            "unexpected score conversion outcome".to_owned(),
        )),
    }
}

fn expand_tournament_outcome(
    total_options: usize,
    finalists: &[(usize, String)],
    final_out: DecisionOutcome,
) -> Result<DecisionOutcome, DeciderError> {
    let DecisionOutcome::Choice {
        probabilities: final_probs,
        positional_disagreement,
        ..
    } = final_out
    else {
        return Err(DeciderError::MalformedDecision(
            "unexpected tournament finals outcome".to_owned(),
        ));
    };
    let mut expanded = vec![0.0_f32; total_options];
    for ((orig_idx, _), prob) in finalists.iter().zip(final_probs.iter()) {
        if *orig_idx < total_options {
            expanded[*orig_idx] = *prob;
        }
    }
    validate_choice_probabilities(&expanded)?;
    let selected_index = argmax(&expanded);
    Ok(DecisionOutcome::Choice {
        probabilities: expanded,
        selected_index,
        positional_disagreement,
    })
}

/// Deterministic order-shuffled permutation for JSON voting fallback:
/// round 0 = forward, round 1 = reversed, round >= 2 = cyclic shifts.
fn deterministic_permutation(len: usize, round: usize) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..len).collect();
    if len <= 1 {
        return indices;
    }
    match round {
        0 => indices,
        1 => {
            indices.reverse();
            indices
        }
        r => {
            let shift = (r - 1) % len;
            indices.rotate_left(shift);
            indices
        }
    }
}

fn validate_batch_outcomes(
    queries: &[DecisionQuery],
    outcomes: &[DecisionOutcome],
) -> Result<(), DeciderError> {
    if outcomes.len() != queries.len() {
        return Err(DeciderError::MalformedDecision(format!(
            "batch length mismatch: sent {} queries, got {} outcomes",
            queries.len(),
            outcomes.len()
        )));
    }
    for (query, outcome) in queries.iter().zip(outcomes.iter()) {
        validate_outcome(outcome)?;
        if let (
            DecisionQuery::Choice { options, .. },
            DecisionOutcome::Choice { probabilities, .. },
        ) = (query, outcome)
            && probabilities.len() != options.len()
        {
            return Err(DeciderError::MalformedDecision(format!(
                "choice option count mismatch: sent {}, got {}",
                options.len(),
                probabilities.len()
            )));
        }
    }
    Ok(())
}
