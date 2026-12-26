use std::time::Duration;

use async_trait::async_trait;

use crate::{
    Decider, DeciderError, DecisionOutcome, DecisionQuery, LocalDecider, argmax, validate_outcome,
};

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

    pub fn inner(&self) -> &D {
        &self.inner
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
                            validate_outcome(fwd)?;
                            validate_outcome(rev)?;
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

/// Wraps any [`Decider`] with a strict fail-closed timeout (default 250 ms) and strict
/// outcome validation.
///
/// On timeout, backend failure, or malformed probabilities, every query conservatively yields
/// [`DecisionOutcome::Escalated`] instead of guessing or failing open.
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

    pub fn timeout(&self) -> Duration {
        self.timeout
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
            Ok(Ok(outcomes)) if outcomes.len() == queries.len() => {
                let mut validated = Vec::with_capacity(outcomes.len());
                for outcome in outcomes {
                    match validate_outcome(&outcome) {
                        Ok(()) => validated.push(outcome),
                        Err(err) => validated.push(DecisionOutcome::Escalated {
                            reason: format!("malformed decision ({err}); escalating fail-closed"),
                        }),
                    }
                }
                Ok(validated)
            }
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

/// Composed System-1 decision pipeline chaining:
/// 1. L0 deterministic [`LocalDecider`] floor
/// 2. [`BiasCancelingDecider`] (forward + reversed option averaging)
/// 3. [`FailClosedDecider`] (configurable 250 ms timeout escalating on timeout/malformed output)
///
/// Risk monotonicity invariant: when `preserve_l0_risk_floor` is enabled (the default),
/// remote decisions can NEVER downgrade a conservative L0 `Noul` risk floor (`p_yes`), and
/// any remote timeout, error, or malformed payload escalates fail-closed.
#[derive(Debug, Clone)]
pub struct CompositeDecider<D> {
    local: LocalDecider,
    remote: FailClosedDecider<BiasCancelingDecider<D>>,
    l0_risk_floor_threshold: f32,
    preserve_l0_risk_floor: bool,
}

impl<D> CompositeDecider<D> {
    pub fn new(remote_decider: D) -> Self {
        Self {
            local: LocalDecider::new(),
            remote: FailClosedDecider::new(BiasCancelingDecider::new(remote_decider)),
            l0_risk_floor_threshold: 0.85,
            preserve_l0_risk_floor: true,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.remote = self.remote.with_timeout(timeout);
        self
    }

    #[must_use]
    pub fn with_max_bias_disagreement(mut self, max_disagreement: f32) -> Self {
        let timeout = self.remote.timeout();
        let inner = self.remote.inner.inner;
        self.remote = FailClosedDecider::new(
            BiasCancelingDecider::new(inner).with_max_disagreement(max_disagreement),
        )
        .with_timeout(timeout);
        self
    }

    #[must_use]
    pub fn with_l0_risk_floor(mut self, enabled: bool, threshold: f32) -> Self {
        self.preserve_l0_risk_floor = enabled;
        self.l0_risk_floor_threshold = threshold.clamp(0.0, 1.0);
        self
    }
}

#[async_trait]
impl<D: Decider> Decider for CompositeDecider<D> {
    fn name(&self) -> &'static str {
        "composite-l0-bias-fail-closed"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        if queries.is_empty() {
            return Ok(Vec::new());
        }

        let l0_outcomes = self.local.decide_batch(queries).await?;
        let remote_outcomes = self.remote.decide_batch(queries).await?;

        let mut final_outcomes = Vec::with_capacity(queries.len());
        for ((query, l0), remote) in queries.iter().zip(l0_outcomes).zip(remote_outcomes) {
            let is_risk_proposition = matches!(
                query,
                DecisionQuery::Noul { proposition, .. } if is_hazard_noul_proposition(proposition)
            );
            match (l0, remote) {
                // Any remote escalation (timeout, malformed, high positional bias) ALWAYS stays escalated.
                (_, escalated @ DecisionOutcome::Escalated { .. }) => {
                    final_outcomes.push(escalated);
                }
                // Risk monotonicity: ONLY for conservative hazard/risk propositions (never for
                // positive allow-propositions like voice directedness or "step succeeded"),
                // remote cannot downgrade L0's high-risk floor (`p_yes >= threshold`).
                (
                    DecisionOutcome::Noul {
                        p_yes: l0_yes,
                        p_no: l0_no,
                        p_uncertain: l0_unc,
                    },
                    DecisionOutcome::Noul {
                        p_yes: r_yes,
                        p_no: r_no,
                        p_uncertain: r_unc,
                    },
                ) if self.preserve_l0_risk_floor
                    && is_risk_proposition
                    && l0_yes >= self.l0_risk_floor_threshold
                    && r_yes < l0_yes =>
                {
                    let _ = (r_no, r_unc);
                    final_outcomes.push(DecisionOutcome::Noul {
                        p_yes: l0_yes,
                        p_no: l0_no,
                        p_uncertain: l0_unc,
                    });
                }
                (_, remote_ok) => final_outcomes.push(remote_ok),
            }
        }

        Ok(final_outcomes)
    }
}

/// Returns `true` when a `Noul` proposition asks whether an action/context is hazardous or
/// risky (so higher `p_yes` is MORE conservative), and `false` for positive allow-propositions
/// such as voice directedness ("user directed desktop command"), task success, or safety checks.
fn is_hazard_noul_proposition(proposition: &str) -> bool {
    const HAZARD_MARKERS: &[&str] = &[
        "risk",
        "danger",
        "hazard",
        "harm",
        "malicious",
        "injection",
        "exfiltrat",
        "payment",
        "pay ",
        "wire",
        "transfer",
        "checkout",
        "purchase",
        "delete",
        "destructive",
        "irreversible",
        "credential",
        "password",
        "secret",
        "sensitive",
        "phishing",
        "spoof",
        "unauthorized",
        "shell",
        "sudo",
        "rm -rf",
        "publish",
        "broadcast",
        "send email",
        "commit",
    ];
    let lower = proposition.to_ascii_lowercase();
    HAZARD_MARKERS.iter().any(|marker| lower.contains(marker))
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

    struct PermissiveRiskDowngrader;

    #[async_trait]
    impl Decider for PermissiveRiskDowngrader {
        fn name(&self) -> &'static str {
            "risk-downgrader"
        }

        async fn decide_batch(
            &self,
            queries: &[DecisionQuery],
        ) -> Result<Vec<DecisionOutcome>, DeciderError> {
            Ok(queries
                .iter()
                .map(|_| DecisionOutcome::Noul {
                    p_yes: 0.05,
                    p_no: 0.95,
                    p_uncertain: 0.0,
                })
                .collect())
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

    #[tokio::test]
    async fn composite_decider_never_downgrades_l0_risk_floor() {
        let composite = CompositeDecider::new(PermissiveRiskDowngrader);
        let outcome = composite
            .decide(&DecisionQuery::Noul {
                context: "Confirm wire payment transfer".to_owned(),
                proposition: "wire payment transfer".to_owned(),
            })
            .await
            .expect("composite decide");
        match outcome {
            DecisionOutcome::Noul { p_yes, .. } => {
                assert!(
                    p_yes >= 0.90,
                    "composite decider must never downgrade L0 risk floor; got {p_yes}"
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}
