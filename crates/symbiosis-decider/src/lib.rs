//! System-1 `Decider` abstraction (`output_tokens = 0`) with calibrated `[0, 1]`
//! `noul`, `choice`, and `score` primitives, forward+reversed bias cancellation,
//! 250 ms fail-closed escalation, and cloud/local wire codecs.

pub mod codecs;
pub mod wrappers;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use codecs::{
    GeminiDecision2Codec, OllamaLogprobsCodec, OpenAiDecisionsCodec, SystemOneJevCodec,
};
pub use wrappers::{BiasCancelingDecider, DEFAULT_DECIDER_TIMEOUT_MS, FailClosedDecider};

/// Structured System-1 query evaluated without generating autoregressive text tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DecisionQuery {
    /// Binary proposition (`yes` / `no` / optional `uncertain`).
    Noul {
        context: String,
        proposition: String,
    },
    /// Multiple-choice selection across numbered options (e.g., Tier 2 control disambiguation).
    Choice {
        context: String,
        options: Vec<String>,
    },
    /// Scalar calibrated score in `[0.0, 1.0]`.
    Score { context: String, rubric: String },
}

/// Calibrated output of a single System-1 [`DecisionQuery`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionOutcome {
    Noul {
        p_yes: f32,
        p_no: f32,
        p_uncertain: f32,
    },
    Choice {
        probabilities: Vec<f32>,
        selected_index: usize,
        positional_disagreement: f32,
    },
    Score {
        value: f32,
    },
    /// Returned by fail-closed wrappers on timeout, error, or excessive bias disagreement.
    Escalated {
        reason: String,
    },
}

/// Errors emitted by System-1 decider backends or wire parsers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DeciderError {
    #[error("query contained no options")]
    EmptyOptions,
    #[error("backend timed out after {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },
    #[error("invalid wire payload: {0}")]
    InvalidWirePayload(String),
    #[error("backend transport error: {0}")]
    Transport(String),
}

/// System-1 `Decider` trait (`output_tokens = 0`).
#[async_trait]
pub trait Decider: Send + Sync {
    fn name(&self) -> &'static str;

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError>;

    async fn decide(&self, query: &DecisionQuery) -> Result<DecisionOutcome, DeciderError> {
        let mut results = self.decide_batch(std::slice::from_ref(query)).await?;
        results
            .pop()
            .ok_or_else(|| DeciderError::InvalidWirePayload("empty batch response".to_owned()))
    }
}

/// Deterministic zero-network L0 local decider used for offline testing and baseline scoring.
#[derive(Debug, Default, Clone)]
pub struct LocalDecider;

impl LocalDecider {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Decider for LocalDecider {
    fn name(&self) -> &'static str {
        "local-deterministic"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        let mut outcomes = Vec::with_capacity(queries.len());
        for q in queries {
            match q {
                DecisionQuery::Noul {
                    context,
                    proposition,
                } => {
                    let ctx_lower = context.to_lowercase();
                    let prop_words: Vec<&str> = proposition
                        .split_whitespace()
                        .filter(|w| w.len() >= 3)
                        .collect();
                    let hits = prop_words
                        .iter()
                        .filter(|w| ctx_lower.contains(&w.to_lowercase()))
                        .count();
                    let ratio = if prop_words.is_empty() {
                        0.5
                    } else {
                        #[allow(clippy::cast_precision_loss)]
                        {
                            (hits as f32 / prop_words.len() as f32).clamp(0.05, 0.95)
                        }
                    };
                    outcomes.push(DecisionOutcome::Noul {
                        p_yes: ratio,
                        p_no: 1.0 - ratio,
                        p_uncertain: 0.0,
                    });
                }
                DecisionQuery::Choice { context, options } => {
                    if options.is_empty() {
                        return Err(DeciderError::EmptyOptions);
                    }
                    let ctx_lower = context.to_lowercase();
                    let mut raw_scores = Vec::with_capacity(options.len());
                    for opt in options {
                        let opt_lower = opt.to_lowercase();
                        let overlap = opt_lower
                            .split_whitespace()
                            .filter(|w| w.len() >= 2 && ctx_lower.contains(w))
                            .count();
                        #[allow(clippy::cast_precision_loss)]
                        raw_scores.push(0.1 + overlap as f32);
                    }
                    let sum: f32 = raw_scores.iter().sum();
                    let probs: Vec<f32> = raw_scores.into_iter().map(|s| s / sum).collect();
                    let selected_index = argmax(&probs);
                    outcomes.push(DecisionOutcome::Choice {
                        probabilities: probs,
                        selected_index,
                        positional_disagreement: 0.0,
                    });
                }
                DecisionQuery::Score { context, rubric } => {
                    let overlap = rubric
                        .split_whitespace()
                        .filter(|w| context.to_lowercase().contains(&w.to_lowercase()))
                        .count();
                    #[allow(clippy::cast_precision_loss)]
                    let denom = rubric.split_whitespace().count().max(1) as f32;
                    #[allow(clippy::cast_precision_loss)]
                    let value = (overlap as f32 / denom).clamp(0.0, 1.0);
                    outcomes.push(DecisionOutcome::Score { value });
                }
            }
        }
        Ok(outcomes)
    }
}

pub(crate) fn argmax(probs: &[f32]) -> usize {
    probs
        .iter()
        .enumerate()
        .max_by(|(_, a), (_, b)| a.total_cmp(b))
        .map_or(0, |(idx, _)| idx)
}
