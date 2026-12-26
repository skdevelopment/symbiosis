use std::time::Duration;

use async_trait::async_trait;

use crate::{Decider, DeciderError, DecisionOutcome, DecisionQuery, argmax};

/// Hard System-1 latency ceiling (250 ms) enforced by [`FailClosedDecider`].
pub const DEFAULT_DECIDER_TIMEOUT_MS: u64 = 250;

/// Default maximum allowable positional disagreement between forward and reversed option orders.
pub const DEFAULT_MAX_BIAS_DISAGREEMENT: f32 = 0.35;

/// Wraps any [`Decider`] to cancel positional option bias by evaluating both forward and
/// reversed option permutations and averaging calibrated probabilities.
#[derive(Debug, Clone)]
pub struct BiasCancelingDecider<D> {
    inner: D,
    max_disagreement: f32,
}

impl<D> BiasCancelingDecider<D> {
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            max_disagreement: DEFAULT_MAX_BIAS_DISAGREEMENT,
        }
    }

    #[must_use]
    pub fn with_max_disagreement(mut self, max_disagreement: f32) -> Self {
        self.max_disagreement = max_disagreement;
        self
    }
}

#[async_trait]
impl<D: Decider> Decider for BiasCancelingDecider<D> {
    fn name(&self) -> &'static str {
        "bias-canceling"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        let mut results = Vec::with_capacity(queries.len());
        for query in queries {
            match query {
                DecisionQuery::Choice { context, options } if options.len() >= 2 => {
                    let mut reversed_options = options.clone();
                    reversed_options.reverse();
                    let rev_query = DecisionQuery::Choice {
                        context: context.clone(),
                        options: reversed_options,
                    };

                    let batch = self.inner.decide_batch(&[query.clone(), rev_query]).await?;
                    let [fwd, rev] = batch.as_slice() else {
                        return Err(DeciderError::InvalidWirePayload(
                            "expected 2 outcomes for forward+reversed choice".to_owned(),
                        ));
                    };

                    match (fwd, rev) {
                        (
                            DecisionOutcome::Choice {
                                probabilities: p_fwd,
                                ..
                            },
                            DecisionOutcome::Choice {
                                probabilities: p_rev_raw,
                                ..
                            },
                        ) if p_fwd.len() == options.len() && p_rev_raw.len() == options.len() => {
                            let mut avg = Vec::with_capacity(options.len());
                            let mut max_diff: f32 = 0.0;
                            for (i, &pf) in p_fwd.iter().enumerate() {
                                let pr = p_rev_raw[options.len() - 1 - i];
                                max_diff = max_diff.max((pf - pr).abs());
                                avg.push(f32::midpoint(pf, pr));
                            }
                            let sum: f32 = avg.iter().sum();
                            if sum > 0.0 {
                                for p in &mut avg {
                                    *p /= sum;
                                }
                            }
                            if max_diff > self.max_disagreement {
                                results.push(DecisionOutcome::Escalated {
                                    reason: format!(
                                        "positional bias disagreement {max_diff:.2} exceeded {:.2}",
                                        self.max_disagreement
                                    ),
                                });
                            } else {
                                let selected_index = argmax(&avg);
                                results.push(DecisionOutcome::Choice {
                                    probabilities: avg,
                                    selected_index,
                                    positional_disagreement: max_diff,
                                });
                            }
                        }
                        _ => {
                            results.push(DecisionOutcome::Escalated {
                                reason: "inner decider returned non-choice outcome".to_owned(),
                            });
                        }
                    }
                }
                other => {
                    results.push(self.inner.decide(other).await?);
                }
            }
        }
        Ok(results)
    }
}

/// Wraps any [`Decider`] with a strict fail-closed timeout (default 250 ms).
///
/// On timeout or backend failure, every query conservatively yields [`DecisionOutcome::Escalated`]
/// instead of guessing or failing open.
#[derive(Debug, Clone)]
pub struct FailClosedDecider<D> {
    inner: D,
    timeout: Duration,
}

impl<D> FailClosedDecider<D> {
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            timeout: Duration::from_millis(DEFAULT_DECIDER_TIMEOUT_MS),
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl<D: Decider> Decider for FailClosedDecider<D> {
    fn name(&self) -> &'static str {
        "fail-closed"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        match tokio::time::timeout(self.timeout, self.inner.decide_batch(queries)).await {
            Ok(Ok(outcomes)) if outcomes.len() == queries.len() => Ok(outcomes),
            Ok(Ok(_)) => Ok(vec![
                DecisionOutcome::Escalated {
                    reason: "mismatched batch size; escalating fail-closed".to_owned(),
                };
                queries.len()
            ]),
            Ok(Err(err)) => Ok(vec![
                DecisionOutcome::Escalated {
                    reason: format!("decider error ({err}); escalating fail-closed"),
                };
                queries.len()
            ]),
            Err(_) => Ok(vec![
                DecisionOutcome::Escalated {
                    reason: format!(
                        "decider timeout after {} ms; escalating fail-closed",
                        self.timeout.as_millis()
                    ),
                };
                queries.len()
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock decider that always exhibits a strong bias toward option index 0.
    struct PositionBiasedDecider;

    #[async_trait]
    impl Decider for PositionBiasedDecider {
        fn name(&self) -> &'static str {
            "position-biased"
        }

        async fn decide_batch(
            &self,
            queries: &[DecisionQuery],
        ) -> Result<Vec<DecisionOutcome>, DeciderError> {
            Ok(queries
                .iter()
                .map(|q| match q {
                    DecisionQuery::Choice { options, .. } => {
                        // Strongly prefers whichever option appears first (0.85 vs 0.15).
                        let mut probs = vec![0.15; options.len()];
                        probs[0] = 0.85;
                        DecisionOutcome::Choice {
                            probabilities: probs,
                            selected_index: 0,
                            positional_disagreement: 0.0,
                        }
                    }
                    _ => DecisionOutcome::Score { value: 0.5 },
                })
                .collect())
        }
    }

    struct SlowDecider;

    #[async_trait]
    impl Decider for SlowDecider {
        fn name(&self) -> &'static str {
            "slow"
        }

        async fn decide_batch(
            &self,
            queries: &[DecisionQuery],
        ) -> Result<Vec<DecisionOutcome>, DeciderError> {
            tokio::time::sleep(Duration::from_millis(80)).await;
            Ok(vec![DecisionOutcome::Score { value: 1.0 }; queries.len()])
        }
    }

    #[tokio::test]
    async fn bias_canceling_escalates_on_severe_positional_bias() {
        let decider = BiasCancelingDecider::new(PositionBiasedDecider);
        let outcome = decider
            .decide(&DecisionQuery::Choice {
                context: "Click Save".to_owned(),
                options: vec!["Cancel".to_owned(), "Save".to_owned()],
            })
            .await
            .expect("decide");
        assert!(matches!(outcome, DecisionOutcome::Escalated { .. }));
    }

    #[tokio::test]
    async fn fail_closed_escalates_on_timeout() {
        let decider = FailClosedDecider::new(SlowDecider).with_timeout(Duration::from_millis(15));
        let outcome = decider
            .decide(&DecisionQuery::Noul {
                context: "Delete database?".to_owned(),
                proposition: "safe to execute".to_owned(),
            })
            .await
            .expect("fail-closed returns escalated outcome");
        assert!(matches!(outcome, DecisionOutcome::Escalated { .. }));
    }
}
