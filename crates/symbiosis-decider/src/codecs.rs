use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{DeciderError, DecisionOutcome, DecisionQuery, argmax};

/// Wire builder & parser for Google `Gemini Decision 2` (`POST /v1beta/decisions`).
pub struct GeminiDecision2Codec;

impl GeminiDecision2Codec {
    pub const ENDPOINT_PATH: &'static str = "/v1beta/decisions";

    pub fn build_request(model: &str, queries: &[DecisionQuery]) -> Value {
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
        json!({
            "model": model,
            "outputTokens": 0,
            "requests": requests,
        })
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
            .map_err(|e| DeciderError::InvalidWirePayload(e.to_string()))?;

        resp.decisions
            .into_iter()
            .map(|item| match item.mode.as_str() {
                "NOUL" => {
                    if item.probabilities.len() < 2 {
                        return Err(DeciderError::InvalidWirePayload(
                            "NOUL requires >= 2 probabilities".to_owned(),
                        ));
                    }
                    Ok(DecisionOutcome::Noul {
                        p_yes: item.probabilities[0],
                        p_no: item.probabilities[1],
                        p_uncertain: item.probabilities.get(2).copied().unwrap_or(0.0),
                    })
                }
                "CHOICE" => {
                    if item.probabilities.is_empty() {
                        return Err(DeciderError::EmptyOptions);
                    }
                    let selected_index = argmax(&item.probabilities);
                    Ok(DecisionOutcome::Choice {
                        probabilities: item.probabilities,
                        selected_index,
                        positional_disagreement: 0.0,
                    })
                }
                "SCORE" => Ok(DecisionOutcome::Score {
                    value: item
                        .score
                        .or_else(|| item.probabilities.first().copied())
                        .ok_or_else(|| {
                            DeciderError::InvalidWirePayload("SCORE missing value".to_owned())
                        })?,
                }),
                other => Err(DeciderError::InvalidWirePayload(format!(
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

    pub fn parse_response(payload: &str) -> Result<DecisionOutcome, DeciderError> {
        #[derive(Deserialize)]
        struct Resp {
            decision_type: String,
            #[serde(default)]
            scores: Vec<f32>,
            #[serde(default)]
            value: Option<f32>,
        }

        let resp: Resp = serde_json::from_str(payload)
            .map_err(|e| DeciderError::InvalidWirePayload(e.to_string()))?;

        match resp.decision_type.as_str() {
            "noul" => {
                if resp.scores.len() < 2 {
                    return Err(DeciderError::InvalidWirePayload(
                        "noul requires yes/no scores".to_owned(),
                    ));
                }
                Ok(DecisionOutcome::Noul {
                    p_yes: resp.scores[0],
                    p_no: resp.scores[1],
                    p_uncertain: resp.scores.get(2).copied().unwrap_or(0.0),
                })
            }
            "choice" => {
                if resp.scores.is_empty() {
                    return Err(DeciderError::EmptyOptions);
                }
                let selected_index = argmax(&resp.scores);
                Ok(DecisionOutcome::Choice {
                    probabilities: resp.scores,
                    selected_index,
                    positional_disagreement: 0.0,
                })
            }
            "score" => Ok(DecisionOutcome::Score {
                value: resp.value.ok_or_else(|| {
                    DeciderError::InvalidWirePayload("score response missing value".to_owned())
                })?,
            }),
            other => Err(DeciderError::InvalidWirePayload(format!(
                "unknown OpenAI decision_type '{other}'"
            ))),
        }
    }
}

/// Wire builder & parser for `TypeSafe Jev` (`POST /v1/systemone`, compatible with Liquid/Clef).
pub struct SystemOneJevCodec;

impl SystemOneJevCodec {
    pub const ENDPOINT_PATH: &'static str = "/v1/systemone";

    pub fn build_request(model: &str, query: &DecisionQuery) -> Value {
        match query {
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
        }
    }

    pub fn parse_choice_response(payload: &str) -> Result<DecisionOutcome, DeciderError> {
        #[derive(Deserialize)]
        struct Resp {
            calibrated_probs: Vec<f32>,
        }
        let resp: Resp = serde_json::from_str(payload)
            .map_err(|e| DeciderError::InvalidWirePayload(e.to_string()))?;
        if resp.calibrated_probs.is_empty() {
            return Err(DeciderError::EmptyOptions);
        }
        let selected_index = argmax(&resp.calibrated_probs);
        Ok(DecisionOutcome::Choice {
            probabilities: resp.calibrated_probs,
            selected_index,
            positional_disagreement: 0.0,
        })
    }
}

/// Universal local `Ollama` / `llama.cpp` first-token logprobs adapter
/// (`max_tokens: 1`, `top_logprobs: 20`, `think: false`).
pub struct OllamaLogprobsCodec;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogprobEntry {
    token: String,
    logprob: f32,
}

impl OllamaLogprobsCodec {
    pub const ENDPOINT_PATH: &'static str = "/v1/chat/completions";

    pub fn build_choice_request(model: &str, context: &str, options: &[String]) -> Value {
        let mut prompt = format!(
            "Select the single best option letter for the context below. Reply with ONE letter only.\nContext: {context}\n"
        );
        for (idx, opt) in options.iter().enumerate() {
            let letter = char::from(b'A' + u8::try_from(idx % 26).unwrap_or(0));
            let _ = writeln!(&mut prompt, "{letter}: {opt}");
        }

        json!({
            "model": model,
            "max_tokens": 1,
            "temperature": 0.0,
            "logprobs": true,
            "top_logprobs": 20,
            "think": false,
            "messages": [
                { "role": "user", "content": prompt }
            ]
        })
    }

    /// Extracts calibrated choice probabilities over option labels `A`, `B`, `C`, ...
    /// from an OpenAI-compatible first-token `top_logprobs` JSON payload via log-sum-exp.
    pub fn parse_choice_logprobs(
        payload: &str,
        option_count: usize,
    ) -> Result<DecisionOutcome, DeciderError> {
        #[derive(Deserialize)]
        struct Resp {
            choices: Vec<ChoiceItem>,
        }
        #[derive(Deserialize)]
        struct ChoiceItem {
            logprobs: LogprobsContainer,
        }
        #[derive(Deserialize)]
        struct LogprobsContainer {
            content: Vec<ContentToken>,
        }
        #[derive(Deserialize)]
        struct ContentToken {
            top_logprobs: Vec<LogprobEntry>,
        }

        if option_count == 0 {
            return Err(DeciderError::EmptyOptions);
        }

        let resp: Resp = serde_json::from_str(payload)
            .map_err(|e| DeciderError::InvalidWirePayload(e.to_string()))?;

        let top = resp
            .choices
            .first()
            .and_then(|c| c.logprobs.content.first())
            .map(|c| c.top_logprobs.as_slice())
            .ok_or_else(|| {
                DeciderError::InvalidWirePayload("missing first-token top_logprobs".to_owned())
            })?;

        let mut logits = vec![-20.0_f32; option_count];
        for entry in top {
            let trimmed = entry.token.trim();
            if trimmed.len() == 1 {
                let b = trimmed.as_bytes()[0].to_ascii_uppercase();
                if b.is_ascii_uppercase() {
                    let idx = usize::from(b - b'A');
                    if idx < option_count && entry.logprob > logits[idx] {
                        logits[idx] = entry.logprob;
                    }
                }
            }
        }

        let max_logit = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let exps: Vec<f32> = logits.iter().map(|&l| (l - max_logit).exp()).collect();
        let denom: f32 = exps.iter().sum();
        let probabilities: Vec<f32> = exps.into_iter().map(|e| e / denom).collect();
        let selected_index = argmax(&probabilities);

        Ok(DecisionOutcome::Choice {
            probabilities,
            selected_index,
            positional_disagreement: 0.0,
        })
    }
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
