use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    DeciderError, DecisionOutcome, DecisionQuery, MultimodalPayload, argmax,
    validate_choice_probabilities, validate_noul_probabilities, validate_unit_probability,
};

/// Wire builder & parser for Google `Gemini Decision 2` (`POST /v1beta/decisions`).
pub struct GeminiDecision2Codec;

impl GeminiDecision2Codec {
    pub const ENDPOINT_PATH: &'static str = "/v1beta/decisions";

    pub fn build_request(model: &str, queries: &[DecisionQuery]) -> Value {
        Self::build_multimodal_request(model, queries, None)
    }

    /// Builds a batched `noul`/`choice`/`score` request with optional shared multimodal
    /// context (text + base64 JPEG image + optional base64 WAV audio clip).
    pub fn build_multimodal_request(
        model: &str,
        queries: &[DecisionQuery],
        media: Option<&MultimodalPayload>,
    ) -> Value {
        let requests: Vec<Value> = queries
            .iter()
            .map(|q| match q {
                DecisionQuery::Noul {
                    context,
                    proposition,
                } => json!({
                    "mode": "NOUL",
                    "context": context,
                    "proposition": proposition,
                }),
                DecisionQuery::Choice { context, options } => json!({
                    "mode": "CHOICE",
                    "context": context,
                    "options": options,
                }),
                DecisionQuery::Score { context, rubric } => json!({
                    "mode": "SCORE",
                    "context": context,
                    "rubric": rubric,
                }),
            })
            .collect();

        let mut payload = json!({
            "model": model,
            "outputTokens": 0,
            "requests": requests,
        });

        if let Some(m) = media
            && !m.is_empty()
        {
            let mut parts = Vec::new();
            if let Some(text) = &m.text {
                parts.push(json!({ "text": text }));
            }
            if let Some(jpeg) = &m.image_jpeg {
                parts.push(json!({
                    "inlineData": {
                        "mimeType": "image/jpeg",
                        "data": BASE64.encode(jpeg),
                    }
                }));
            }
            if let Some(wav) = &m.audio_wav {
                parts.push(json!({
                    "inlineData": {
                        "mimeType": "audio/wav",
                        "data": BASE64.encode(wav),
                    }
                }));
            }
            payload["sharedContext"] = json!({ "parts": parts });
        }

        payload
    }

    pub fn parse_response(payload: &str) -> Result<Vec<DecisionOutcome>, DeciderError> {
        #[derive(Deserialize)]
        struct Resp {
            decisions: Vec<Item>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Item {
            mode: String,
            #[serde(default)]
            probabilities: Vec<f32>,
            #[serde(default)]
            score: Option<f32>,
        }

        let resp: Resp = serde_json::from_str(payload)
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;

        resp.decisions
            .into_iter()
            .map(|item| match item.mode.as_str() {
                "NOUL" => {
                    if item.probabilities.len() < 2 {
                        return Err(DeciderError::MalformedDecision(
                            "NOUL requires >= 2 probabilities".to_owned(),
                        ));
                    }
                    let p_yes = item.probabilities[0];
                    let p_no = item.probabilities[1];
                    let p_uncertain = item.probabilities.get(2).copied().unwrap_or(0.0);
                    validate_noul_probabilities(p_yes, p_no, p_uncertain)?;
                    Ok(DecisionOutcome::Noul {
                        p_yes,
                        p_no,
                        p_uncertain,
                    })
                }
                "CHOICE" => {
                    validate_choice_probabilities(&item.probabilities)?;
                    let selected_index = argmax(&item.probabilities);
                    Ok(DecisionOutcome::Choice {
                        probabilities: item.probabilities,
                        selected_index,
                        positional_disagreement: 0.0,
                    })
                }
                "SCORE" => {
                    let value = item
                        .score
                        .or_else(|| item.probabilities.first().copied())
                        .ok_or_else(|| {
                            DeciderError::MalformedDecision("SCORE missing value".to_owned())
                        })?;
                    validate_unit_probability(value, "score")?;
                    Ok(DecisionOutcome::Score { value })
                }
                other => Err(DeciderError::MalformedDecision(format!(
                    "unknown Gemini Decision mode '{other}'"
                ))),
            })
            .collect()
    }
}

/// Wire builder & parser for `OpenAI Decisions` (`POST /v1/decisions`, e.g., `gpt-6-luna`).
pub struct OpenAiDecisionsCodec;

impl OpenAiDecisionsCodec {
    pub const ENDPOINT_PATH: &'static str = "/v1/decisions";

    pub fn build_request(model: &str, query: &DecisionQuery) -> Value {
        match query {
            DecisionQuery::Noul {
                context,
                proposition,
            } => json!({
                "model": model,
                "decision_type": "noul",
                "input": context,
                "proposition": proposition,
                "max_output_tokens": 0,
            }),
            DecisionQuery::Choice { context, options } => json!({
                "model": model,
                "decision_type": "choice",
                "input": context,
                "choices": options,
                "max_output_tokens": 0,
            }),
            DecisionQuery::Score { context, rubric } => json!({
                "model": model,
                "decision_type": "score",
                "input": context,
                "rubric": rubric,
                "max_output_tokens": 0,
            }),
        }
    }

    /// Builds a batched typed-question request with optional prompt-cache hints.
    pub fn build_batch_request(
        model: &str,
        queries: &[DecisionQuery],
        prompt_cache_key: Option<&str>,
        prompt_cache_retention: Option<&str>,
    ) -> Value {
        let questions: Vec<Value> = queries
            .iter()
            .enumerate()
            .map(|(idx, q)| match q {
                DecisionQuery::Noul {
                    context,
                    proposition,
                } => json!({
                    "id": format!("q{idx}"),
                    "decision_type": "noul",
                    "input": context,
                    "proposition": proposition,
                }),
                DecisionQuery::Choice { context, options } => json!({
                    "id": format!("q{idx}"),
                    "decision_type": "choice",
                    "input": context,
                    "choices": options,
                }),
                DecisionQuery::Score { context, rubric } => json!({
                    "id": format!("q{idx}"),
                    "decision_type": "score",
                    "input": context,
                    "rubric": rubric,
                }),
            })
            .collect();

        let mut payload = json!({
            "model": model,
            "max_output_tokens": 0,
            "store": false,
            "questions": questions,
        });

        if let Some(key) = prompt_cache_key {
            payload["prompt_cache_key"] = json!(key);
        }
        if let Some(retention) = prompt_cache_retention {
            payload["prompt_cache_retention"] = json!(retention);
        }

        payload
    }

    pub fn parse_response(payload: &str) -> Result<DecisionOutcome, DeciderError> {
        let item: OpenAiDecisionItem = serde_json::from_str(payload)
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;
        item.into_outcome()
    }

    pub fn parse_batch_response(payload: &str) -> Result<Vec<DecisionOutcome>, DeciderError> {
        #[derive(Deserialize)]
        struct BatchResp {
            #[serde(default)]
            decisions: Option<Vec<OpenAiDecisionItem>>,
            #[serde(default)]
            results: Option<Vec<OpenAiDecisionItem>>,
        }

        if let Ok(batch) = serde_json::from_str::<BatchResp>(payload)
            && let Some(items) = batch.decisions.or(batch.results)
        {
            return items
                .into_iter()
                .map(OpenAiDecisionItem::into_outcome)
                .collect();
        }

        let single = Self::parse_response(payload)?;
        Ok(vec![single])
    }
}

#[derive(Deserialize)]
struct OpenAiDecisionItem {
    decision_type: String,
    #[serde(default)]
    scores: Vec<f32>,
    #[serde(default)]
    value: Option<f32>,
}

impl OpenAiDecisionItem {
    fn into_outcome(self) -> Result<DecisionOutcome, DeciderError> {
        match self.decision_type.as_str() {
            "noul" => {
                if self.scores.len() < 2 {
                    return Err(DeciderError::MalformedDecision(
                        "noul requires yes/no scores".to_owned(),
                    ));
                }
                let p_yes = self.scores[0];
                let p_no = self.scores[1];
                let p_uncertain = self.scores.get(2).copied().unwrap_or(0.0);
                validate_noul_probabilities(p_yes, p_no, p_uncertain)?;
                Ok(DecisionOutcome::Noul {
                    p_yes,
                    p_no,
                    p_uncertain,
                })
            }
            "choice" => {
                validate_choice_probabilities(&self.scores)?;
                let selected_index = argmax(&self.scores);
                Ok(DecisionOutcome::Choice {
                    probabilities: self.scores,
                    selected_index,
                    positional_disagreement: 0.0,
                })
            }
            "score" => {
                let value = self.value.ok_or_else(|| {
                    DeciderError::MalformedDecision("score response missing value".to_owned())
                })?;
                validate_unit_probability(value, "score")?;
                Ok(DecisionOutcome::Score { value })
            }
            other => Err(DeciderError::MalformedDecision(format!(
                "unknown OpenAI decision_type '{other}'"
            ))),
        }
    }
}

/// Wire builder & parser for `TypeSafe Jev` (`POST /v1/systemone`), `OpenRouter` `/api/v1/decisions`,
/// Liquid AI `d1.3-ultra`, Cloudflare Clef, and local NVIDIA Nemotron 3.5 Decision 8B.
pub struct SystemOneJevCodec;

impl SystemOneJevCodec {
    pub const ENDPOINT_PATH: &'static str = "/v1/systemone";
    pub const OPENROUTER_ENDPOINT_PATH: &'static str = "/api/v1/decisions";

    pub fn build_request(model: &str, query: &DecisionQuery) -> Value {
        Self::build_query_item(model, query, None, true)
    }

    pub fn build_batch_request(
        model: &str,
        queries: &[DecisionQuery],
        media: Option<&MultimodalPayload>,
        include_images: bool,
    ) -> Value {
        let items: Vec<Value> = queries
            .iter()
            .map(|q| Self::build_query_item(model, q, None, include_images))
            .collect();

        let mut payload = json!({
            "model": model,
            "output_tokens": 0,
            "tasks": items,
        });

        if let Some(m) = media
            && !m.is_empty()
        {
            let mut shared = serde_json::Map::new();
            if let Some(text) = &m.text {
                shared.insert("text".to_owned(), json!(text));
            }
            if include_images && let Some(jpeg) = &m.image_jpeg {
                shared.insert("image_jpeg_base64".to_owned(), json!(BASE64.encode(jpeg)));
            }
            if let Some(wav) = &m.audio_wav {
                shared.insert("audio_wav_base64".to_owned(), json!(BASE64.encode(wav)));
            }
            if !shared.is_empty() {
                payload["shared_context"] = Value::Object(shared);
            }
        }

        payload
    }

    fn build_query_item(
        model: &str,
        query: &DecisionQuery,
        media: Option<&MultimodalPayload>,
        include_images: bool,
    ) -> Value {
        let mut obj = match query {
            DecisionQuery::Choice { context, options } => json!({
                "model": model,
                "task": "choice",
                "context": context,
                "candidates": options,
            }),
            DecisionQuery::Noul {
                context,
                proposition,
            } => json!({
                "model": model,
                "task": "noul",
                "context": context,
                "proposition": proposition,
            }),
            DecisionQuery::Score { context, rubric } => json!({
                "model": model,
                "task": "score",
                "context": context,
                "rubric": rubric,
            }),
        };

        if let Some(m) = media
            && include_images
            && let Some(jpeg) = &m.image_jpeg
        {
            obj["image_jpeg_base64"] = json!(BASE64.encode(jpeg));
        }

        obj
    }

    pub fn parse_choice_response(payload: &str) -> Result<DecisionOutcome, DeciderError> {
        #[derive(Deserialize)]
        struct Resp {
            calibrated_probs: Vec<f32>,
        }
        let resp: Resp = serde_json::from_str(payload)
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;
        validate_choice_probabilities(&resp.calibrated_probs)?;
        let selected_index = argmax(&resp.calibrated_probs);
        Ok(DecisionOutcome::Choice {
            probabilities: resp.calibrated_probs,
            selected_index,
            positional_disagreement: 0.0,
        })
    }

    pub fn parse_batch_response(
        payload: &str,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        #[derive(Deserialize)]
        struct BatchResp {
            #[serde(default)]
            results: Option<Vec<JevItem>>,
            #[serde(default)]
            decisions: Option<Vec<JevItem>>,
        }

        if let Ok(batch) = serde_json::from_str::<BatchResp>(payload)
            && let Some(items) = batch.results.or(batch.decisions)
        {
            if items.len() != queries.len() {
                return Err(DeciderError::MalformedDecision(format!(
                    "expected {} SystemOne results, got {}",
                    queries.len(),
                    items.len()
                )));
            }
            return items
                .into_iter()
                .zip(queries.iter())
                .map(|(item, q)| item.into_outcome(q))
                .collect();
        }

        if queries.len() == 1 {
            let item: JevItem = serde_json::from_str(payload)
                .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;
            return Ok(vec![item.into_outcome(&queries[0])?]);
        }

        Err(DeciderError::MalformedDecision(
            "expected batch results/decisions array from SystemOne endpoint".to_owned(),
        ))
    }
}

#[derive(Deserialize)]
struct JevItem {
    #[serde(default)]
    task: Option<String>,
    #[serde(default)]
    calibrated_probs: Vec<f32>,
    #[serde(default)]
    probabilities: Vec<f32>,
    #[serde(default)]
    score: Option<f32>,
}

impl JevItem {
    fn into_outcome(self, query: &DecisionQuery) -> Result<DecisionOutcome, DeciderError> {
        let probs = if self.calibrated_probs.is_empty() {
            self.probabilities
        } else {
            self.calibrated_probs
        };
        let task = self.task.as_deref().unwrap_or(match query {
            DecisionQuery::Noul { .. } => "noul",
            DecisionQuery::Choice { .. } => "choice",
            DecisionQuery::Score { .. } => "score",
        });

        match task {
            "noul" => {
                if probs.len() < 2 {
                    return Err(DeciderError::MalformedDecision(
                        "SystemOne noul requires >= 2 probabilities".to_owned(),
                    ));
                }
                let p_yes = probs[0];
                let p_no = probs[1];
                let p_uncertain = probs.get(2).copied().unwrap_or(0.0);
                validate_noul_probabilities(p_yes, p_no, p_uncertain)?;
                Ok(DecisionOutcome::Noul {
                    p_yes,
                    p_no,
                    p_uncertain,
                })
            }
            "choice" => {
                validate_choice_probabilities(&probs)?;
                let selected_index = argmax(&probs);
                Ok(DecisionOutcome::Choice {
                    probabilities: probs,
                    selected_index,
                    positional_disagreement: 0.0,
                })
            }
            "score" => {
                let value = self
                    .score
                    .or_else(|| probs.first().copied())
                    .ok_or_else(|| {
                        DeciderError::MalformedDecision("SystemOne score missing value".to_owned())
                    })?;
                validate_unit_probability(value, "score")?;
                Ok(DecisionOutcome::Score { value })
            }
            other => Err(DeciderError::MalformedDecision(format!(
                "unknown SystemOne task '{other}'"
            ))),
        }
    }
}

/// Maximum number of single-letter options (`A`..=`Z`) supported in a single 1-token logprobs pass.
pub const MAX_SINGLE_LETTER_OPTIONS: usize = 26;

/// Production Google Gemini 2.5 Flash-Lite 1-token logprobs System-1 codec
/// (`POST /v1beta/models/{model}:generateContent` with `responseLogprobs: true`,
/// `logprobs: 20`, `maxOutputTokens: 1`, `temperature: 0.0`).
pub struct GeminiLogprobsCodec;

impl GeminiLogprobsCodec {
    /// Returns the `:generateContent` path for `model` under `/v1beta`.
    pub fn endpoint_path(model: &str) -> String {
        let clean = model.trim().trim_start_matches("models/");
        format!("/v1beta/models/{clean}:generateContent")
    }

    /// Builds a 1-token logprobs choice request for Gemini `generateContent`,
    /// optionally attaching shared multimodal context (text, JPEG image, WAV audio).
    pub fn build_choice_request(
        context: &str,
        options: &[String],
        media: Option<&MultimodalPayload>,
    ) -> Value {
        let prompt = format_letter_choice_prompt(context, options);
        let mut parts = Vec::new();
        if let Some(m) = media {
            if let Some(text) = &m.text {
                parts.push(json!({ "text": text }));
            }
            if let Some(jpeg) = &m.image_jpeg {
                parts.push(json!({
                    "inlineData": {
                        "mimeType": "image/jpeg",
                        "data": BASE64.encode(jpeg),
                    }
                }));
            }
            if let Some(wav) = &m.audio_wav {
                parts.push(json!({
                    "inlineData": {
                        "mimeType": "audio/wav",
                        "data": BASE64.encode(wav),
                    }
                }));
            }
        }
        parts.push(json!({ "text": prompt }));

        json!({
            "contents": [
                {
                    "role": "user",
                    "parts": parts,
                }
            ],
            "generationConfig": {
                "responseLogprobs": true,
                "logprobs": 20,
                "maxOutputTokens": 1,
                "temperature": 0.0,
            }
        })
    }

    /// Parses calibrated choice probabilities from Gemini's `logprobsResult.topCandidates[0].candidates`
    /// via temperature-scaled log-sum-exp softmax.
    ///
    /// Returns `Ok(None)` if `logprobsResult` is absent or no candidate matched a valid option letter.
    pub fn try_parse_choice_logprobs_with_temperature(
        payload: &str,
        option_count: usize,
        temperature: f32,
    ) -> Result<Option<DecisionOutcome>, DeciderError> {
        if option_count == 0 {
            return Err(DeciderError::EmptyOptions);
        }
        if option_count > MAX_SINGLE_LETTER_OPTIONS {
            return Err(DeciderError::MalformedDecision(format!(
                "single-pass letter logprobs support at most {MAX_SINGLE_LETTER_OPTIONS} options, got {option_count}"
            )));
        }
        if !temperature.is_finite() || temperature <= 0.0 {
            return Err(DeciderError::MalformedDecision(format!(
                "temperature must be finite and > 0.0, got {temperature}"
            )));
        }

        let value: Value = serde_json::from_str(payload)
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;

        let Some(entries) = extract_gemini_top_logprobs(&value)? else {
            return Ok(None);
        };
        if entries.is_empty() {
            return Ok(None);
        }
        softmax_option_logprobs(&entries, option_count, temperature)
    }

    /// Parses a single-letter text fallback from `candidates[0].content.parts[0].text` when
    /// `logprobsResult` was omitted by a custom Gemini-compatible server.
    pub fn parse_text_fallback_choice(
        payload: &str,
        option_count: usize,
    ) -> Result<usize, DeciderError> {
        if option_count == 0 {
            return Err(DeciderError::EmptyOptions);
        }
        if option_count > MAX_SINGLE_LETTER_OPTIONS {
            return Err(DeciderError::MalformedDecision(format!(
                "single-pass letter choice supports at most {MAX_SINGLE_LETTER_OPTIONS} options, got {option_count}"
            )));
        }
        let root: Value = serde_json::from_str(payload)
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;
        let text = root
            .pointer("/candidates/0/content/parts/0/text")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                DeciderError::MalformedDecision(
                    "missing Gemini candidate text in fallback response".to_owned(),
                )
            })?;
        extract_letter_index_from_content(text, option_count)
    }
}

/// Universal local `Ollama` / `llama.cpp` / `vLLM` first-token logprobs adapter
/// (`max_tokens: 1`, `top_logprobs: 20`, `think: false`) with JSON-voting fallback.
pub struct OllamaLogprobsCodec;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogprobEntry {
    token: String,
    logprob: f32,
}

impl OllamaLogprobsCodec {
    pub const ENDPOINT_PATH: &'static str = "/v1/chat/completions";
    pub const NATIVE_CHAT_PATH: &'static str = "/api/chat";

    pub fn build_choice_request(model: &str, context: &str, options: &[String]) -> Value {
        Self::build_choice_request_with_think(model, context, options, true)
    }

    /// Builds an OpenAI-compatible `/v1/chat/completions` 1-token logprobs request,
    /// omitting the non-standard `"think": false` field when `include_think` is `false`
    /// (required for `OpenAI`, `OpenRouter`, and strict `OpenAI`-compatible servers).
    pub fn build_choice_request_with_think(
        model: &str,
        context: &str,
        options: &[String],
        include_think: bool,
    ) -> Value {
        let prompt = format_letter_choice_prompt(context, options);
        let mut req = json!({
            "model": model,
            "max_tokens": 1,
            "temperature": 0.0,
            "logprobs": true,
            "top_logprobs": 20,
            "messages": [
                { "role": "user", "content": prompt }
            ]
        });
        if include_think {
            req["think"] = json!(false);
        }
        req
    }

    pub fn build_native_ollama_choice_request(
        model: &str,
        context: &str,
        options: &[String],
    ) -> Value {
        let prompt = format_letter_choice_prompt(context, options);
        json!({
            "model": model,
            "stream": false,
            "think": false,
            "logprobs": true,
            "top_logprobs": 20,
            "options": {
                "num_predict": 1,
                "temperature": 0.0,
            },
            "messages": [
                { "role": "user", "content": prompt }
            ]
        })
    }

    /// Builds a strict JSON voting request for servers that omit `logprobs`.
    pub fn build_json_vote_request(
        model: &str,
        context: &str,
        options: &[String],
        native_ollama: bool,
    ) -> Value {
        Self::build_json_vote_request_with_think(model, context, options, native_ollama, true)
    }

    /// Builds a strict JSON voting request with optional `"think": false`.
    pub fn build_json_vote_request_with_think(
        model: &str,
        context: &str,
        options: &[String],
        native_ollama: bool,
        include_think: bool,
    ) -> Value {
        let mut prompt = format!(
            "Select the single best option letter for the context below. Respond ONLY with JSON {{\"choice\":\"<LETTER>\"}}.\nContext: {context}\n"
        );
        for (idx, opt) in options.iter().take(MAX_SINGLE_LETTER_OPTIONS).enumerate() {
            let letter = index_to_letter(idx);
            let _ = writeln!(&mut prompt, "{letter}: {opt}");
        }

        if native_ollama {
            let mut req = json!({
                "model": model,
                "stream": false,
                "format": "json",
                "options": {
                    "num_predict": 16,
                    "temperature": 0.0,
                },
                "messages": [
                    { "role": "user", "content": prompt }
                ]
            });
            if include_think {
                req["think"] = json!(false);
            }
            req
        } else {
            let mut req = json!({
                "model": model,
                "max_tokens": 16,
                "temperature": 0.0,
                "response_format": { "type": "json_object" },
                "messages": [
                    { "role": "user", "content": prompt }
                ]
            });
            if include_think {
                req["think"] = json!(false);
            }
            req
        }
    }

    /// Extracts calibrated choice probabilities over option labels `A`, `B`, `C`, ...
    /// from an OpenAI-compatible or native Ollama first-token `top_logprobs` JSON payload
    /// via temperature-scaled log-sum-exp softmax.
    pub fn parse_choice_logprobs(
        payload: &str,
        option_count: usize,
    ) -> Result<DecisionOutcome, DeciderError> {
        Self::parse_choice_logprobs_with_temperature(payload, option_count, 1.0)
    }

    /// Extracts calibrated choice probabilities with scalar logit temperature `temperature > 0`.
    /// Returns `Ok(None)` if the response is valid JSON but omits `logprobs` or contains no
    /// matching option letter tokens (triggering automatic order-shuffled JSON voting fallback).
    pub fn try_parse_choice_logprobs_with_temperature(
        payload: &str,
        option_count: usize,
        temperature: f32,
    ) -> Result<Option<DecisionOutcome>, DeciderError> {
        if option_count == 0 {
            return Err(DeciderError::EmptyOptions);
        }
        if option_count > MAX_SINGLE_LETTER_OPTIONS {
            return Err(DeciderError::MalformedDecision(format!(
                "single-pass letter logprobs support at most {MAX_SINGLE_LETTER_OPTIONS} options, got {option_count}"
            )));
        }
        if !temperature.is_finite() || temperature <= 0.0 {
            return Err(DeciderError::MalformedDecision(format!(
                "temperature must be finite and > 0.0, got {temperature}"
            )));
        }

        let value: Value = serde_json::from_str(payload)
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;

        let entries = extract_top_logprobs(&value)?;
        let Some(top) = entries else {
            return Ok(None);
        };
        if top.is_empty() {
            return Ok(None);
        }

        softmax_option_logprobs(&top, option_count, temperature)
    }

    pub fn parse_choice_logprobs_with_temperature(
        payload: &str,
        option_count: usize,
        temperature: f32,
    ) -> Result<DecisionOutcome, DeciderError> {
        Self::try_parse_choice_logprobs_with_temperature(payload, option_count, temperature)?
            .ok_or_else(|| {
                DeciderError::InvalidWirePayload("missing first-token top_logprobs".to_owned())
            })
    }

    /// Parses a single JSON vote response (`{"choice":"B"}` or single-letter content) into
    /// the voted option index in `0..option_count`.
    pub fn parse_json_vote_choice(
        payload: &str,
        option_count: usize,
    ) -> Result<usize, DeciderError> {
        if option_count == 0 {
            return Err(DeciderError::EmptyOptions);
        }
        if option_count > MAX_SINGLE_LETTER_OPTIONS {
            return Err(DeciderError::MalformedDecision(format!(
                "single-pass JSON vote supports at most {MAX_SINGLE_LETTER_OPTIONS} options, got {option_count}"
            )));
        }
        let root: Value = serde_json::from_str(payload)
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;

        let content = root
            .pointer("/choices/0/message/content")
            .or_else(|| root.pointer("/message/content"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                DeciderError::MalformedDecision("missing assistant content in JSON vote".to_owned())
            })?;

        extract_letter_index_from_content(content, option_count)
    }
}

fn softmax_option_logprobs(
    top: &[LogprobEntry],
    option_count: usize,
    temperature: f32,
) -> Result<Option<DecisionOutcome>, DeciderError> {
    let mut logits = vec![-20.0_f32; option_count];
    let mut matched_any_option_token = false;
    for entry in top {
        if !entry.logprob.is_finite() {
            return Err(DeciderError::MalformedDecision(format!(
                "non-finite logprob {} for token '{}'",
                entry.logprob, entry.token
            )));
        }
        let trimmed = entry.token.trim();
        if trimmed.len() == 1 {
            let b = trimmed.as_bytes()[0].to_ascii_uppercase();
            if b.is_ascii_uppercase() {
                let idx = usize::from(b - b'A');
                if idx < option_count {
                    matched_any_option_token = true;
                    if entry.logprob > logits[idx] {
                        logits[idx] = entry.logprob;
                    }
                }
            }
        }
    }

    if !matched_any_option_token {
        return Ok(None);
    }

    let scaled: Vec<f32> = logits.iter().map(|&l| l / temperature).collect();
    let max_logit = scaled.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let exps: Vec<f32> = scaled.iter().map(|&l| (l - max_logit).exp()).collect();
    let denom: f32 = exps.iter().sum();
    if !denom.is_finite() || denom <= 0.0 {
        return Err(DeciderError::MalformedDecision(
            "softmax denominator was non-positive or non-finite".to_owned(),
        ));
    }
    let probabilities: Vec<f32> = exps.into_iter().map(|e| e / denom).collect();
    validate_choice_probabilities(&probabilities)?;
    let selected_index = argmax(&probabilities);

    Ok(Some(DecisionOutcome::Choice {
        probabilities,
        selected_index,
        positional_disagreement: 0.0,
    }))
}

fn extract_gemini_top_logprobs(root: &Value) -> Result<Option<Vec<LogprobEntry>>, DeciderError> {
    let Some(arr) = root
        .pointer("/candidates/0/logprobsResult/topCandidates/0/candidates")
        .and_then(Value::as_array)
    else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(token) = item.get("token").and_then(Value::as_str) else {
            continue;
        };
        let Some(lp) = item
            .get("logProbability")
            .or_else(|| item.get("logprob"))
            .and_then(Value::as_f64)
        else {
            return Err(DeciderError::MalformedDecision(
                "Gemini logprobs candidate missing logProbability".to_owned(),
            ));
        };
        #[allow(clippy::cast_possible_truncation)]
        out.push(LogprobEntry {
            token: token.to_owned(),
            logprob: lp as f32,
        });
    }
    Ok(Some(out))
}

fn format_letter_choice_prompt(context: &str, options: &[String]) -> String {
    let mut prompt = format!(
        "Select the single best option letter for the context below. Reply with ONE letter only.\nContext: {context}\n"
    );
    for (idx, opt) in options.iter().take(MAX_SINGLE_LETTER_OPTIONS).enumerate() {
        let letter = index_to_letter(idx);
        let _ = writeln!(&mut prompt, "{letter}: {opt}");
    }
    prompt
}

fn index_to_letter(idx: usize) -> char {
    debug_assert!(idx < MAX_SINGLE_LETTER_OPTIONS);
    char::from(b'A' + u8::try_from(idx.min(MAX_SINGLE_LETTER_OPTIONS - 1)).unwrap_or(0))
}

fn extract_top_logprobs(root: &Value) -> Result<Option<Vec<LogprobEntry>>, DeciderError> {
    // OpenAI /v1/chat/completions shape: choices[0].logprobs.content[0].top_logprobs
    if let Some(arr) = root.pointer("/choices/0/logprobs/content/0/top_logprobs") {
        if arr.is_null() {
            return Ok(None);
        }
        let parsed: Vec<LogprobEntry> = serde_json::from_value(arr.clone())
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;
        return Ok(Some(parsed));
    }

    // Native Ollama /api/chat shape: logprobs[0].top_logprobs
    if let Some(arr) = root.pointer("/logprobs/0/top_logprobs") {
        if arr.is_null() {
            return Ok(None);
        }
        let parsed: Vec<LogprobEntry> = serde_json::from_value(arr.clone())
            .map_err(|e| DeciderError::MalformedDecision(e.to_string()))?;
        return Ok(Some(parsed));
    }

    Ok(None)
}

fn extract_letter_index_from_content(
    content: &str,
    option_count: usize,
) -> Result<usize, DeciderError> {
    let trimmed = content.trim();
    if let Ok(obj) = serde_json::from_str::<Value>(trimmed)
        && let Some(letter_str) = obj
            .get("choice")
            .or_else(|| obj.get("option"))
            .or_else(|| obj.get("answer"))
            .and_then(Value::as_str)
        && let Some(idx) = parse_single_letter_idx(letter_str, option_count)
    {
        return Ok(idx);
    }

    if let Some(idx) = parse_single_letter_idx(trimmed, option_count) {
        return Ok(idx);
    }

    Err(DeciderError::MalformedDecision(format!(
        "could not parse valid option letter from vote content '{trimmed}'"
    )))
}

fn parse_single_letter_idx(raw: &str, option_count: usize) -> Option<usize> {
    let trimmed = raw.trim();
    let ch = trimmed.chars().next()?;
    if trimmed.len() == 1 && ch.is_ascii_alphabetic() {
        let idx = usize::from(ch.to_ascii_uppercase() as u8 - b'A');
        if idx < option_count {
            return Some(idx);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemini_decision_2_round_trip() {
        let req = GeminiDecision2Codec::build_request(
            "gemini-decision-2",
            &[DecisionQuery::Choice {
                context: "Click Send".to_owned(),
                options: vec!["Cancel".to_owned(), "Send".to_owned()],
            }],
        );
        assert_eq!(req["outputTokens"], 0);
        let mock_resp = r#"{"decisions":[{"mode":"CHOICE","probabilities":[0.08,0.92]}]}"#;
        let out = GeminiDecision2Codec::parse_response(mock_resp).expect("parse gemini");
        assert!(matches!(
            out.as_slice(),
            [DecisionOutcome::Choice {
                selected_index: 1,
                ..
            }]
        ));
    }

    #[test]
    fn gemini_multimodal_payload_encodes_jpeg_and_wav() {
        let media = MultimodalPayload::new()
            .with_text("Screen capture of Mail")
            .with_image_jpeg(vec![0xFF, 0xD8, 0xFF])
            .with_audio_wav(vec![b'R', b'I', b'F', b'F']);
        let req = GeminiDecision2Codec::build_multimodal_request(
            "gemini-decision-2",
            &[DecisionQuery::Score {
                context: "Check progress".to_owned(),
                rubric: "progress".to_owned(),
            }],
            Some(&media),
        );
        let parts = req["sharedContext"]["parts"].as_array().expect("parts");
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[1]["inlineData"]["mimeType"], "image/jpeg");
        assert_eq!(parts[2]["inlineData"]["mimeType"], "audio/wav");
    }

    #[test]
    fn gemini_rejects_bad_probability_sum_and_range() {
        let bad_sum = r#"{"decisions":[{"mode":"CHOICE","probabilities":[0.6,0.7]}]}"#;
        assert!(matches!(
            GeminiDecision2Codec::parse_response(bad_sum),
            Err(DeciderError::MalformedDecision(_))
        ));

        let bad_range = r#"{"decisions":[{"mode":"SCORE","score":1.4}]}"#;
        assert!(matches!(
            GeminiDecision2Codec::parse_response(bad_range),
            Err(DeciderError::MalformedDecision(_))
        ));
    }

    #[test]
    fn openai_decisions_and_jev_codecs() {
        let req = OpenAiDecisionsCodec::build_request(
            "gpt-6-luna",
            &DecisionQuery::Noul {
                context: "Dialog says Pay $200".to_owned(),
                proposition: "is payment".to_owned(),
            },
        );
        assert_eq!(req["max_output_tokens"], 0);
        let parsed = OpenAiDecisionsCodec::parse_response(
            r#"{"decision_type":"noul","scores":[0.97,0.03]}"#,
        )
        .expect("parse openai");
        assert!(matches!(parsed, DecisionOutcome::Noul { p_yes, .. } if p_yes > 0.95));

        let jev_out =
            SystemOneJevCodec::parse_choice_response(r#"{"calibrated_probs":[0.1,0.75,0.15]}"#)
                .expect("parse jev");
        assert!(matches!(
            jev_out,
            DecisionOutcome::Choice {
                selected_index: 1,
                ..
            }
        ));
    }

    #[test]
    fn ollama_first_token_logprobs_normalizes_cleanly() {
        let req = OllamaLogprobsCodec::build_choice_request(
            "nemotron-3.5-decision-8b",
            "Click Save",
            &["Cancel".to_owned(), "Save".to_owned()],
        );
        assert_eq!(req["max_tokens"], 1);
        assert_eq!(req["top_logprobs"], 20);
        assert_eq!(req["think"], false);

        let mock = r#"{
            "choices": [{
                "logprobs": {
                    "content": [{
                        "top_logprobs": [
                            {"token": "B", "logprob": -0.05},
                            {"token": " A", "logprob": -3.10}
                        ]
                    }]
                }
            }]
        }"#;
        let out = OllamaLogprobsCodec::parse_choice_logprobs(mock, 2).expect("parse logprobs");
        match out {
            DecisionOutcome::Choice {
                probabilities,
                selected_index,
                ..
            } => {
                assert_eq!(selected_index, 1);
                assert!((probabilities[0] + probabilities[1] - 1.0).abs() < 1e-5);
                assert!(probabilities[1] > 0.94);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}
