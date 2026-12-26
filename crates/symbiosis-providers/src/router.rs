//! Same-prefix KV-cache dual-mode router, provider cooldown failover router, and
//! micro-USD session spend meter.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};

use crate::{
    DEFAULT_SYSTEM_PROMPT, KvMode, PlanOptions, PlannerProvider, PlannerRequest, PlannerResponse,
    PlannerStream, PlannerStreamEvent, ProviderError, ProviderProfile, ReasoningEffort, TokenUsage,
};

/// Micro-USD pricing per 1,000,000 tokens (`1 USD = 1_000_000 micro-USD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPricing {
    /// Micro-USD per 1M uncached input tokens.
    pub input_micro_usd_per_million: u64,
    /// Micro-USD per 1M cached input tokens.
    pub cached_input_micro_usd_per_million: u64,
    /// Micro-USD per 1M output tokens.
    pub output_micro_usd_per_million: u64,
}

impl ModelPricing {
    pub const fn new(
        input_micro_usd_per_million: u64,
        cached_input_micro_usd_per_million: u64,
        output_micro_usd_per_million: u64,
    ) -> Self {
        Self {
            input_micro_usd_per_million,
            cached_input_micro_usd_per_million,
            output_micro_usd_per_million,
        }
    }

    /// Computes cost in integer micro-USD (rounded up to nearest micro-USD when non-zero),
    /// including separately billed reasoning/thought tokens at the output token rate.
    pub fn compute_micro_usd(self, usage: &TokenUsage) -> u64 {
        let cached = usage.cached_input_tokens.min(usage.input_tokens);
        let uncached = usage.input_tokens.saturating_sub(cached);
        let billable_output = usage.output_tokens.saturating_add(usage.reasoning_tokens);
        let input_num = u128::from(uncached) * u128::from(self.input_micro_usd_per_million);
        let cached_num = u128::from(cached) * u128::from(self.cached_input_micro_usd_per_million);
        let output_num =
            u128::from(billable_output) * u128::from(self.output_micro_usd_per_million);
        let total_num = input_num + cached_num + output_num;
        let micro = total_num.div_ceil(1_000_000);
        u64::try_from(micro).unwrap_or(u64::MAX)
    }
}

/// Thread-safe integer micro-USD session spend meter (`1 USD = 1_000_000 micro-USD`).
#[derive(Debug, Default)]
pub struct SpendMeter {
    spent_micro_usd: AtomicU64,
    limit_micro_usd: Option<u64>,
}

impl SpendMeter {
    pub fn new(limit_micro_usd: Option<u64>) -> Self {
        Self {
            spent_micro_usd: AtomicU64::new(0),
            limit_micro_usd,
        }
    }

    pub fn spent_micro_usd(&self) -> u64 {
        self.spent_micro_usd.load(Ordering::Acquire)
    }

    pub fn limit_micro_usd(&self) -> Option<u64> {
        self.limit_micro_usd
    }

    /// Checks whether the meter is currently within budget before issuing a call.
    pub fn check_budget(&self) -> Result<(), ProviderError> {
        if let Some(limit) = self.limit_micro_usd {
            let spent = self.spent_micro_usd();
            if spent >= limit {
                return Err(ProviderError::BudgetExceeded {
                    spent_micro_usd: spent,
                    limit_micro_usd: limit,
                });
            }
        }
        Ok(())
    }

    /// Records usage and returns the new cumulative spend in micro-USD.
    pub fn record_usage(
        &self,
        usage: &TokenUsage,
        pricing: ModelPricing,
    ) -> Result<u64, ProviderError> {
        let delta = pricing.compute_micro_usd(usage);
        let new_total = self
            .spent_micro_usd
            .fetch_add(delta, Ordering::AcqRel)
            .saturating_add(delta);
        if let Some(limit) = self.limit_micro_usd
            && new_total > limit
        {
            return Err(ProviderError::BudgetExceeded {
                spent_micro_usd: new_total,
                limit_micro_usd: limit,
            });
        }
        Ok(new_total)
    }
}

/// Same-prefix KV-cache fast/slow router toggling [`KvMode::FastAct`] vs
/// [`KvMode::LowThinkReflect`] strictly via user message headers without ever mutating the
/// immutable system prompt or tool schema.
pub struct DualModeKvRouter<P> {
    inner: P,
    immutable_system_prompt: String,
    immutable_tool_schema: String,
    prefix_sha256: String,
    reflect_effort: ReasoningEffort,
    auto_escalate_on_more_context: bool,
}

impl<P> DualModeKvRouter<P> {
    pub fn new(inner: P, system_prompt: impl Into<String>, tool_schema: impl Into<String>) -> Self {
        let sys = system_prompt.into();
        let schema = tool_schema.into();
        let combined = if schema.is_empty() {
            sys.clone()
        } else {
            format!("{sys}\n\n[TOOL_SCHEMA]\n{schema}")
        };
        let prefix_sha256 = sha256_hex(combined.as_bytes());
        Self {
            inner,
            immutable_system_prompt: combined,
            immutable_tool_schema: schema,
            prefix_sha256,
            reflect_effort: ReasoningEffort::Low,
            auto_escalate_on_more_context: true,
        }
    }

    pub fn with_default_prefix(inner: P) -> Self {
        Self::new(inner, DEFAULT_SYSTEM_PROMPT, "")
    }

    #[must_use]
    pub fn with_reflect_effort(mut self, effort: ReasoningEffort) -> Self {
        self.reflect_effort = effort;
        self
    }

    #[must_use]
    pub fn with_auto_escalate(mut self, enabled: bool) -> Self {
        self.auto_escalate_on_more_context = enabled;
        self
    }

    /// Returns the immutable combined system+tool prefix that is NEVER mutated between modes.
    pub fn immutable_prefix(&self) -> &str {
        &self.immutable_system_prompt
    }

    pub fn tool_schema(&self) -> &str {
        &self.immutable_tool_schema
    }

    /// SHA-256 hex digest of the immutable KV prefix (constant across `FAST_ACT` and `LOW_THINK_REFLECT`).
    pub fn prefix_sha256(&self) -> &str {
        &self.prefix_sha256
    }

    /// Builds [`PlanOptions`] for the requested [`KvMode`] while pinning the immutable KV prefix.
    pub fn options_for_mode(&self, mode: KvMode, base: &PlanOptions) -> PlanOptions {
        let mut opts = base.clone();
        opts.system_prompt = Some(self.immutable_system_prompt.clone());
        opts.kv_mode = Some(mode);
        opts.reasoning_effort = match mode {
            KvMode::FastAct => ReasoningEffort::None,
            KvMode::LowThinkReflect => self.reflect_effort,
        };
        opts
    }
}

impl<P: PlannerProvider> DualModeKvRouter<P> {
    pub async fn plan_with_mode(
        &self,
        request: &PlannerRequest,
        mode: KvMode,
        base_options: &PlanOptions,
    ) -> Result<PlannerResponse, ProviderError> {
        let opts = self.options_for_mode(mode, base_options);
        let resp = self.inner.plan_with_options(request, &opts).await?;
        if mode == KvMode::FastAct && self.auto_escalate_on_more_context && resp.needs_more_context
        {
            let slow_opts = self.options_for_mode(KvMode::LowThinkReflect, base_options);
            return self.inner.plan_with_options(request, &slow_opts).await;
        }
        Ok(resp)
    }

    pub async fn plan_stream_with_mode(
        &self,
        request: &PlannerRequest,
        mode: KvMode,
        base_options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        let opts = self.options_for_mode(mode, base_options);
        self.inner.plan_stream_with_options(request, &opts).await
    }
}

#[async_trait]
impl<P: PlannerProvider> PlannerProvider for DualModeKvRouter<P> {
    fn profile(&self) -> &ProviderProfile {
        self.inner.profile()
    }

    async fn plan(&self, request: &PlannerRequest) -> Result<PlannerResponse, ProviderError> {
        self.plan_with_mode(request, KvMode::FastAct, &PlanOptions::default())
            .await
    }

    async fn plan_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerResponse, ProviderError> {
        let mode = options.kv_mode.unwrap_or(KvMode::FastAct);
        self.plan_with_mode(request, mode, options).await
    }

    async fn plan_stream_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        let mode = options.kv_mode.unwrap_or(KvMode::FastAct);
        self.plan_stream_with_mode(request, mode, options).await
    }
}

/// Ordered failover router that places failing providers into temporary cooldown,
/// automatically fails over to the next healthy provider, and taps `PlannerStreamEvent::Usage`
/// into its [`SpendMeter`].
pub struct CooldownRouter {
    providers: Vec<Arc<dyn PlannerProvider>>,
    provider_pricing: Vec<ModelPricing>,
    cooldown: Duration,
    cooldown_until: Mutex<Vec<Option<Instant>>>,
    spend_meter: Arc<SpendMeter>,
}

const DEFAULT_ROUTER_PRICING: ModelPricing = ModelPricing::new(1_000_000, 100_000, 3_000_000);

impl CooldownRouter {
    pub fn new(
        providers: Vec<Arc<dyn PlannerProvider>>,
        cooldown: Duration,
    ) -> Result<Self, ProviderError> {
        if providers.is_empty() {
            return Err(ProviderError::NotConfigured(
                "CooldownRouter requires at least one provider".to_owned(),
            ));
        }
        let n = providers.len();
        let provider_pricing = providers
            .iter()
            .map(|p| {
                if p.profile().is_local {
                    ModelPricing::new(0, 0, 0)
                } else {
                    DEFAULT_ROUTER_PRICING
                }
            })
            .collect();
        Ok(Self {
            providers,
            provider_pricing,
            cooldown,
            cooldown_until: Mutex::new(vec![None; n]),
            spend_meter: Arc::new(SpendMeter::default()),
        })
    }

    #[must_use]
    pub fn with_spend_meter(mut self, meter: Arc<SpendMeter>) -> Self {
        self.spend_meter = meter;
        self
    }

    /// Overrides per-provider [`ModelPricing`] used to record `PlannerStreamEvent::Usage` into
    /// [`Self::spend_meter`].
    #[must_use]
    pub fn with_provider_pricing(mut self, pricing: Vec<ModelPricing>) -> Self {
        for (idx, p) in pricing.into_iter().enumerate() {
            if let Some(slot) = self.provider_pricing.get_mut(idx) {
                *slot = p;
            }
        }
        self
    }

    pub fn spend_meter(&self) -> &Arc<SpendMeter> {
        &self.spend_meter
    }

    /// Returns whether provider at `index` is currently in cooldown.
    pub fn is_in_cooldown(&self, index: usize) -> bool {
        let now = Instant::now();
        self.cooldown_until
            .lock()
            .ok()
            .and_then(|guard| guard.get(index).copied().flatten())
            .is_some_and(|until| until > now)
    }

    fn candidate_indices(&self) -> Vec<usize> {
        let now = Instant::now();
        let mut ready = Vec::new();
        if let Ok(mut guard) = self.cooldown_until.lock() {
            for (idx, slot) in guard.iter_mut().enumerate() {
                if let Some(until) = *slot {
                    if until <= now {
                        *slot = None;
                        ready.push(idx);
                    }
                } else {
                    ready.push(idx);
                }
            }
        }
        ready
    }

    fn mark_cooldown(&self, index: usize) {
        if let Ok(mut guard) = self.cooldown_until.lock()
            && let Some(slot) = guard.get_mut(index)
        {
            *slot = Some(Instant::now() + self.cooldown);
        }
    }
}

#[async_trait]
impl PlannerProvider for CooldownRouter {
    fn profile(&self) -> &ProviderProfile {
        self.providers[0].profile()
    }

    async fn plan(&self, request: &PlannerRequest) -> Result<PlannerResponse, ProviderError> {
        self.plan_with_options(request, &PlanOptions::default())
            .await
    }

    async fn plan_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerResponse, ProviderError> {
        self.spend_meter.check_budget()?;
        let candidates = self.candidate_indices();
        if candidates.is_empty() {
            return Err(ProviderError::AllProvidersFailed(
                "all providers currently in cooldown".to_owned(),
            ));
        }

        let mut errors = Vec::new();
        for idx in candidates {
            let provider = Arc::clone(&self.providers[idx]);
            match provider.plan_with_options(request, options).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    self.mark_cooldown(idx);
                    errors.push(format!("{}: {err}", provider.profile().display_name));
                }
            }
        }

        Err(ProviderError::AllProvidersFailed(errors.join("; ")))
    }

    async fn plan_stream_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        self.spend_meter.check_budget()?;
        let candidates = self.candidate_indices();
        if candidates.is_empty() {
            return Err(ProviderError::AllProvidersFailed(
                "all providers currently in cooldown".to_owned(),
            ));
        }

        let mut errors = Vec::new();
        for idx in candidates {
            let provider = Arc::clone(&self.providers[idx]);
            let pricing = self
                .provider_pricing
                .get(idx)
                .copied()
                .unwrap_or(DEFAULT_ROUTER_PRICING);
            match provider.plan_stream_with_options(request, options).await {
                Ok(stream) => {
                    let meter = Arc::clone(&self.spend_meter);
                    let tapped = stream.map(move |item| match item {
                        Ok(PlannerStreamEvent::Usage(u)) => {
                            if let Err(budget_err) = meter.record_usage(&u, pricing) {
                                Err(budget_err)
                            } else {
                                Ok(PlannerStreamEvent::Usage(u))
                            }
                        }
                        other => other,
                    });
                    return Ok(Box::pin(tapped));
                }
                Err(err) => {
                    self.mark_cooldown(idx);
                    errors.push(format!("{}: {err}", provider.profile().display_name));
                }
            }
        }

        Err(ProviderError::AllProvidersFailed(errors.join("; ")))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spend_meter_tracks_exact_micro_usd_and_enforces_limit() {
        let meter = SpendMeter::new(Some(10_000)); // $0.01 budget
        let pricing = ModelPricing::new(3_000_000, 300_000, 15_000_000); // $3 / $0.30 / $15 per 1M
        let usage = TokenUsage {
            input_tokens: 1_000,
            output_tokens: 200,
            cached_input_tokens: 500,
            reasoning_tokens: 0,
        };
        // Uncached 500 @ $3/M = 1500; Cached 500 @ $0.30/M = 150; Out 200 @ $15/M = 3000 -> 4650 micro-USD
        let spent = meter.record_usage(&usage, pricing).expect("within budget");
        assert_eq!(spent, 4_650);
        assert_eq!(meter.spent_micro_usd(), 4_650);

        let err = meter
            .record_usage(
                &TokenUsage {
                    input_tokens: 0,
                    output_tokens: 500,
                    cached_input_tokens: 0,
                    reasoning_tokens: 0,
                },
                pricing,
            )
            .expect_err("exceeds $0.01 limit");
        assert!(matches!(err, ProviderError::BudgetExceeded { .. }));
    }
}
