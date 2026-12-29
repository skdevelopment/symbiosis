//! Real-time end-to-end voice-to-desktop Agent Orchestrator Loop.
//!
//! Connects every Milestone 1 & Milestone 2 subsystem into a single deterministic,
//! foreground-voice-first (+ best-effort background bonus) execution pipeline:
//! - [`DesktopDriver`] capture + A11y + foreground-first execution + `CaretFlickerDetector` settle
//!   + `MotionRing` / `Esc×2` hardware preemption
//! - [`VoiceGuard`], [`BargeInFilter`], and out-of-band `10 ms` [`TripleClapDetector`]
//! - User-only [`ScopeGuard`] constructed BEFORE screen/A11y context enters any prompt
//! - Tier-0 `<1 ms` [`InstantMatcher`] and Semantic AX [`RecipeStore`] with mid-task drift fallback
//! - 3-Tier [`GroundingFunnel`] (Tier-0 A11y + 4% snap + negation parity -> Tier-1 System-1
//!   `Decider` `choice` -> Tier-2 `GroundingCache` + `0..1000` coords + pre-click TOCTOU)
//! - Streaming [`PlannerProvider`] overlapped with L0 [`SafetyGate`], [`CommitGuard`], and
//!   isolated `symbiosis-approval` IPC + [`ApprovalAuthority`] TOCTOU verification
//! - Loop guardrails ([`RepeatGuard`], [`ProgressGuard`], `max_steps`)
//! - Live [`HudScene`] + [`DynamicIslandState`] updates, 14-stage [`LatencyLedger`], and
//!   [`BrokerStreamEvent`] broadcast over `symbiosis-api` WebSocket/SSE.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use symbiosis_api::{BrokerRuntimeState, BrokerStreamEvent, LatencyBreakdown};
use symbiosis_approval::{
    ApprovalIpcClient, ApprovalIpcError, ApprovalIpcRequest, ApprovalIpcResponse, IpcSecretKey,
    PillInteraction, SignedApprovalEnvelope, verify_signed_envelope,
};
use symbiosis_audio::{
    ActionSettlement, BargeInDecision, BargeInFilter, TripleClapDetector, VoiceGuard,
};
use symbiosis_decider::{
    CompositeDecider, Decider, DeciderError, DecisionOutcome, DecisionQuery, InjectionAction,
    InjectionSource, LocalDecider, PromptInjectionDetector, score_heuristic_signals,
};
use symbiosis_os::{
    CapturedFrame, CaretFlickerDetector, DesktopDriver, FakeDesktop, MotionRing, PreemptionSignal,
};
use symbiosis_overlay::{
    Color, DynamicIslandState, HudPrimitive, HudScene, OverlayBackend, SoftwareOverlayBackend,
};
use symbiosis_policy::{
    ApprovalAuthority, CommitGuard, MemoryEntry, MemoryError, MemoryProvenanceGate,
    PrivacyRedactor, RecursiveShareAnalyzer, RecursiveShareVerdict, ReviewApproval, SafetyGate,
    ScopeGuard, SensitiveSiteGuard, SharedSurface, sanitize_for_human_display,
};
use symbiosis_protocol::{
    Action, ActionKind, ApprovalChallenge, ApprovalProfile, ChallengeNonce, ControlNode,
    ControlRole, ExecutionSurface, Mode, Origin, Point, Rect, RiskTier, SafetyPolicyConfig,
    SessionEvent, TargetRef, ToctouSnapshot,
};
use symbiosis_providers::{
    KvMode, PlanOptions, PlannerProvider, PlannerRequest, PlannerStreamEvent,
};
use uuid::Uuid;

use crate::grounding::{GroundingError, GroundingFunnel, GroundingRequest, GroundingTier};
use crate::instant::{InstantCommand, InstantMatcher};
use crate::recipes::{RecipeStep, RecipeStore};

/// Number of explicit pipeline timing stages captured in [`LatencyLedger`].
pub const LATENCY_LEDGER_STAGE_COUNT: usize = 14;

/// Maximum chronological replay timeline records retained in memory on [`Orchestrator`].
pub const MAX_ORCHESTRATOR_REPLAY_RECORDS: usize = 2_000;

/// 14-stage end-to-end turn latency ledger recorded in microseconds (`us`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyLedger {
    /// Stage 1: Audio / transcript ingestion, `BargeInFilter`, and `TripleClapDetector`.
    pub audio_ingest_us: u64,
    /// Stage 2: User-only `ScopeGuard` parsing BEFORE screen/A11y enters prompt.
    pub scope_parse_us: u64,
    /// Stage 3: Hardware preemption checks (`MotionRing`, `Esc×2`, `Driver::poll_preemption`).
    pub preemption_check_us: u64,
    /// Stage 4: Frame capture + pre-JPEG password blackout masking.
    pub capture_us: u64,
    /// Stage 5: Focused OS Accessibility (`A11y`) control tree fetch.
    pub a11y_fetch_us: u64,
    /// Stage 6: Tier-0 `<1 ms` zero-LLM instant grammar matcher.
    pub instant_match_us: u64,
    /// Stage 7: Semantic AX Recipe LRU cache lookup & step resolution.
    pub recipe_lookup_us: u64,
    /// Stage 8: System-1 `CompositeDecider` directedness / risk / verification calls.
    pub decider_directed_us: u64,
    /// Stage 9: Streaming `PlannerProvider` action generation.
    pub planner_stream_us: u64,
    /// Stage 10: 3-Tier Grounding Funnel (A11y fuzzy/4%-snap / Tier-1 choice / Tier-2 cache+coords).
    pub grounding_us: u64,
    /// Stage 11: Deterministic L0 `SafetyGate`, `ScopeGuard`, `RepeatGuard`, `CommitGuard`.
    pub safety_gate_us: u64,
    /// Stage 12: Isolated `symbiosis-approval` pill round-trip & TOCTOU verification.
    pub approval_us: u64,
    /// Stage 13: OS input execution + live `HudScene` / Dynamic Island update.
    pub execution_us: u64,
    /// Stage 14: Post-action settle (`CaretFlickerDetector`, `ProgressGuard`, `VoiceGuard`).
    pub settle_verify_us: u64,
}

impl LatencyLedger {
    /// Total elapsed microseconds across all 14 stages.
    pub const fn total_us(&self) -> u64 {
        self.audio_ingest_us
            .saturating_add(self.scope_parse_us)
            .saturating_add(self.preemption_check_us)
            .saturating_add(self.capture_us)
            .saturating_add(self.a11y_fetch_us)
            .saturating_add(self.instant_match_us)
            .saturating_add(self.recipe_lookup_us)
            .saturating_add(self.decider_directed_us)
            .saturating_add(self.planner_stream_us)
            .saturating_add(self.grounding_us)
            .saturating_add(self.safety_gate_us)
            .saturating_add(self.approval_us)
            .saturating_add(self.execution_us)
            .saturating_add(self.settle_verify_us)
    }

    /// Total elapsed milliseconds across all 14 stages.
    #[allow(clippy::cast_precision_loss)]
    pub fn total_ms(&self) -> f32 {
        self.total_us() as f32 / 1_000.0
    }

    /// Projects the 14-stage ledger onto the 5-bucket `symbiosis-api` [`LatencyBreakdown`].
    #[allow(clippy::cast_precision_loss)]
    pub fn to_api_breakdown(&self) -> LatencyBreakdown {
        LatencyBreakdown {
            capture_ms: (self.capture_us + self.a11y_fetch_us) as f32 / 1_000.0,
            grounding_ms: (self.instant_match_us + self.recipe_lookup_us + self.grounding_us)
                as f32
                / 1_000.0,
            safety_gate_ms: (self.scope_parse_us + self.safety_gate_us + self.preemption_check_us)
                as f32
                / 1_000.0,
            decider_ms: (self.decider_directed_us + self.planner_stream_us) as f32 / 1_000.0,
            execution_ms: (self.approval_us + self.execution_us + self.settle_verify_us) as f32
                / 1_000.0,
        }
    }

    /// Returns all 14 stage names and microsecond measurements in pipeline order.
    pub fn stages(&self) -> [(&'static str, u64); LATENCY_LEDGER_STAGE_COUNT] {
        [
            ("audio_ingest_us", self.audio_ingest_us),
            ("scope_parse_us", self.scope_parse_us),
            ("preemption_check_us", self.preemption_check_us),
            ("capture_us", self.capture_us),
            ("a11y_fetch_us", self.a11y_fetch_us),
            ("instant_match_us", self.instant_match_us),
            ("recipe_lookup_us", self.recipe_lookup_us),
            ("decider_directed_us", self.decider_directed_us),
            ("planner_stream_us", self.planner_stream_us),
            ("grounding_us", self.grounding_us),
            ("safety_gate_us", self.safety_gate_us),
            ("approval_us", self.approval_us),
            ("execution_us", self.execution_us),
            ("settle_verify_us", self.settle_verify_us),
        ]
    }
}

/// Chronological Replay Timeline entry recorded for every evaluated or executed step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnReplayRecord {
    pub step_index: usize,
    pub epoch: u64,
    pub timestamp_ms: u64,
    pub app_name: String,
    pub surface: ExecutionSurface,
    pub action_id: String,
    pub action_summary: String,
    pub grounding_tier: String,
    pub risk_tier: RiskTier,
    pub safety_verdict: String,
    pub masked_password_boxes: u32,
    pub status: String,
    pub caret_flicker_suppressed: bool,
    pub latency: LatencyLedger,
}

/// Configuration for [`Orchestrator`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct OrchestratorConfig {
    pub mode: Mode,
    pub safety_policy: SafetyPolicyConfig,
    pub surface: ExecutionSurface,
    pub commit_cooldown_ms: u64,
    pub max_steps: usize,
    pub max_repeated_actions: usize,
    pub max_stalled_steps: usize,
    pub check_directedness: bool,
    pub verify_step_done_with_decider: bool,
    pub allowed_apps: Vec<String>,
    pub allowed_domains: Vec<String>,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            mode: Mode::ConfirmRisky,
            safety_policy: SafetyPolicyConfig::default(),
            surface: ExecutionSurface::ForegroundPrimary,
            commit_cooldown_ms: 60_000,
            max_steps: 12,
            max_repeated_actions: 3,
            max_stalled_steps: 3,
            check_directedness: false,
            verify_step_done_with_decider: false,
            allowed_apps: Vec::new(),
            allowed_domains: Vec::new(),
        }
    }
}

/// Input to a single [`Orchestrator::run_turn`] execution.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default)]
pub struct TurnInput {
    pub utterance: String,
    pub is_voice: bool,
    /// Optional raw `10 ms` `16 kHz` mono PCM audio subframes checked out-of-band by `TripleClapDetector`.
    pub audio_subframes_16k: Vec<Vec<f32>>,
    /// Optional concurrent barge-in transcript checked by `BargeInFilter`.
    pub barge_in_transcript: Option<String>,
    /// Optional physical pointer samples `(point, timestamp_ms)` checked by `MotionRing`.
    pub physical_mouse_samples: Vec<(Point, u64)>,
    /// Optional speculative assistant completion utterances buffered through `VoiceGuard`.
    pub speculative_completion_speech: Vec<String>,
    /// Optional execution surface override for this turn.
    pub surface: Option<ExecutionSurface>,
    /// Optional pre-masked JPEG screenshot frame forwarded to multimodal planners / CLI bridges.
    pub image_jpeg: Option<Vec<u8>>,
    /// Evaluate everything without executing OS inputs.
    pub dry_run: bool,
    /// Highlight targets on HUD (`Mode::Assist` / `--guide`) without sending OS inputs.
    pub guide_only: bool,
    /// When `true` (used by explicit user-initiated Studio/API commands), automatically
    /// resumes out of `Mode::Preempted` back to the configured safety profile mode before acting.
    pub auto_resume_from_preempted: bool,
    /// Optional deterministic timestamp in ms (defaults to system clock).
    pub now_ms: Option<u64>,
}

impl TurnInput {
    pub fn text(utterance: impl Into<String>) -> Self {
        Self {
            utterance: utterance.into(),
            ..Self::default()
        }
    }

    pub fn voice(utterance: impl Into<String>) -> Self {
        Self {
            utterance: utterance.into(),
            is_voice: true,
            ..Self::default()
        }
    }
}

/// Terminal outcome of an orchestrator turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TurnOutcome {
    Completed,
    InstantCompleted {
        rule: String,
    },
    RecipeReplayed {
        recipe_id: String,
        steps_executed: usize,
    },
    DryRun {
        summary: String,
    },
    Guided {
        summary: String,
    },
    AwaitingApproval {
        action_id: String,
        challenge: Box<ApprovalChallenge>,
    },
    Blocked {
        reason: String,
    },
    Preempted {
        reason: String,
        latency_us: u64,
    },
    RepeatLimitReached {
        action_fingerprint: String,
        count: usize,
    },
    ProgressStalled {
        consecutive_unchanged: usize,
    },
    MaxStepsReached {
        max_steps: usize,
    },
    NotDirected {
        p_yes: f32,
    },
    Failed {
        reason: String,
    },
}

/// Complete structured report emitted by [`Orchestrator::run_turn`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnReport {
    pub session_id: String,
    pub utterance: String,
    pub mode: Mode,
    pub outcome: TurnOutcome,
    pub planner_calls: usize,
    pub decider_calls: usize,
    pub steps_executed: usize,
    pub masked_password_boxes: u32,
    pub caret_flickers_suppressed: usize,
    pub released_speech: Vec<String>,
    pub dropped_speech_count: usize,
    pub honest_voice_notice: Option<String>,
    pub latency: LatencyLedger,
    pub replay: Vec<TurnReplayRecord>,
}

/// Guardrail halting repeated identical actions within a turn.
#[derive(Debug, Clone)]
pub struct RepeatGuard {
    max_repeats: usize,
    counts: HashMap<String, usize>,
}

impl RepeatGuard {
    pub fn new(max_repeats: usize) -> Self {
        Self {
            max_repeats: max_repeats.max(1),
            counts: HashMap::new(),
        }
    }

    pub fn fingerprint(action: &Action) -> String {
        let target_key = action.target.as_ref().map_or_else(String::new, |t| {
            format!(
                "{}|{}|{}|{:?}",
                t.window_id,
                t.control_id.as_deref().unwrap_or(""),
                t.label.as_deref().unwrap_or(""),
                t.bounds
            )
        });
        format!(
            "{:?}|{}|{}",
            action.kind,
            target_key,
            action.payload.as_deref().unwrap_or("")
        )
    }

    /// Records `action` and returns `Err((fingerprint, count))` if repeats exceed `max_repeats`.
    pub fn record(&mut self, action: &Action) -> Result<usize, (String, usize)> {
        let fp = Self::fingerprint(action);
        let entry = self.counts.entry(fp.clone()).or_insert(0);
        *entry += 1;
        if *entry > self.max_repeats {
            Err((fp, *entry))
        } else {
            Ok(*entry)
        }
    }

    pub fn reset(&mut self) {
        self.counts.clear();
    }
}

/// Guardrail escalating after consecutive zero-change steps (aware of `CaretFlickerDetector`).
#[derive(Debug, Clone)]
pub struct ProgressGuard {
    max_stalled_steps: usize,
    last_stable_hash: Option<String>,
    consecutive_unchanged: usize,
}

impl ProgressGuard {
    pub fn new(max_stalled_steps: usize) -> Self {
        Self {
            max_stalled_steps: max_stalled_steps.max(1),
            last_stable_hash: None,
            consecutive_unchanged: 0,
        }
    }

    pub fn observe_baseline(&mut self, pixel_hash: &str) {
        self.last_stable_hash = Some(pixel_hash.to_owned());
        self.consecutive_unchanged = 0;
    }

    /// Evaluates post-action `pixel_hash` and `is_caret_flicker`.
    /// Returns `Err(consecutive_unchanged)` when stalled at or beyond `max_stalled_steps`.
    pub fn check_progress(
        &mut self,
        pixel_hash: &str,
        is_caret_flicker: bool,
    ) -> Result<bool, usize> {
        let unchanged = is_caret_flicker
            || self
                .last_stable_hash
                .as_deref()
                .is_some_and(|prev| prev == pixel_hash);
        if unchanged {
            self.consecutive_unchanged += 1;
            if self.consecutive_unchanged >= self.max_stalled_steps {
                return Err(self.consecutive_unchanged);
            }
            Ok(false)
        } else {
            self.last_stable_hash = Some(pixel_hash.to_owned());
            self.consecutive_unchanged = 0;
            Ok(true)
        }
    }

    pub fn reset(&mut self) {
        self.last_stable_hash = None;
        self.consecutive_unchanged = 0;
    }
}

/// Signed envelope delivered by an isolated `symbiosis-approval` pill handler.
#[derive(Debug, Clone)]
pub struct ApprovalDelivery {
    pub envelope: SignedApprovalEnvelope,
    pub secret: IpcSecretKey,
    /// Optional simulated post-approval pixel diff ratio (defaults to `0.0` if hashes match,
    /// or `0.05` if hashes diverge when not overridden).
    pub pixel_diff_ratio_override: Option<f32>,
}

/// Pluggable isolated approval provider (backed by `ApprovalIpcClient` in production).
///
/// Structurally cannot construct [`ReviewApproval`]: the orchestrator always verifies the
/// signed envelope + fresh post-approval [`ToctouSnapshot`] through [`ApprovalAuthority`].
#[async_trait]
pub trait ApprovalProvider: Send + Sync {
    async fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        shown_at_ms: u64,
    ) -> Result<ApprovalDelivery, ApprovalIpcError>;

    /// Returns `true` when `err` indicates that the isolated native approval UI is unavailable
    /// (for example headless execution or unattached OS window loop) so the orchestrator should
    /// queue the challenge in `BrokerRuntimeState` as `AwaitingApproval` instead of treating it
    /// as a hard denial.
    fn should_queue_pending_on_error(&self, _err: &ApprovalIpcError) -> bool {
        false
    }
}

/// Live IPC approval provider bridging [`Orchestrator`] to an isolated `symbiosis-approval` server.
#[derive(Debug, Clone)]
pub struct IpcApprovalProvider {
    client: ApprovalIpcClient,
    secret: IpcSecretKey,
    interactions: Vec<PillInteraction>,
    pixel_diff_ratio_override: Option<f32>,
}

impl IpcApprovalProvider {
    pub fn new(
        client: ApprovalIpcClient,
        secret: IpcSecretKey,
        interactions: Vec<PillInteraction>,
    ) -> Self {
        Self {
            client,
            secret,
            interactions,
            pixel_diff_ratio_override: None,
        }
    }

    #[must_use]
    pub fn with_pixel_diff_ratio_override(mut self, ratio: f32) -> Self {
        self.pixel_diff_ratio_override = Some(ratio);
        self
    }
}

#[async_trait]
impl ApprovalProvider for IpcApprovalProvider {
    async fn request_approval(
        &self,
        challenge: &ApprovalChallenge,
        shown_at_ms: u64,
    ) -> Result<ApprovalDelivery, ApprovalIpcError> {
        let req = ApprovalIpcRequest {
            auth_token: self.secret.to_hex(),
            challenge: challenge.clone(),
            shown_at_ms,
            interactions: self.interactions.clone(),
        };
        match self.client.send_request(&req).await? {
            ApprovalIpcResponse::Settled(envelope) => Ok(ApprovalDelivery {
                envelope,
                secret: self.secret.clone(),
                pixel_diff_ratio_override: self.pixel_diff_ratio_override,
            }),
            ApprovalIpcResponse::Pending { .. } => Err(ApprovalIpcError::Unsettled),
            ApprovalIpcResponse::Rejected { reason } => Err(ApprovalIpcError::Rejected(reason)),
        }
    }
}

/// Outcome of a single direct action execution (used by `symbiosis-mcp` and broker API).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectActionResult {
    pub action_id: String,
    pub risk_tier: RiskTier,
    pub grounding_tier: Option<String>,
    pub executed: bool,
    pub requires_human_approval: bool,
    pub challenge: Option<ApprovalChallenge>,
    pub verdict: String,
    pub frame_epoch: u64,
    pub latency_us: u64,
}

/// Real-time end-to-end Symbiosis Agent Orchestrator.
pub struct Orchestrator<D: DesktopDriver = FakeDesktop> {
    config: OrchestratorConfig,
    session_id: String,
    driver: Arc<D>,
    decider: Arc<dyn Decider>,
    planner: Option<Arc<dyn PlannerProvider>>,
    approval_provider: Option<Arc<dyn ApprovalProvider>>,
    safety_gate: SafetyGate,
    sensitive_site_guard: SensitiveSiteGuard,
    recursive_share: RecursiveShareAnalyzer,
    privacy_redactor: PrivacyRedactor,
    memory_gate: MemoryProvenanceGate,
    approval_authority: ApprovalAuthority,
    commit_guard: CommitGuard,
    voice_guard: VoiceGuard,
    barge_in_filter: BargeInFilter,
    triple_clap: TripleClapDetector,
    motion_ring: MotionRing,
    caret_flicker: CaretFlickerDetector,
    instant_matcher: InstantMatcher,
    recipe_store: RecipeStore,
    grounding: GroundingFunnel,
    overlay: SoftwareOverlayBackend,
    runtime: Arc<BrokerRuntimeState>,
    replay_timeline: Vec<TurnReplayRecord>,
}

impl<D: DesktopDriver> Orchestrator<D> {
    /// Creates a new `Orchestrator` with a default `CompositeDecider<LocalDecider>`,
    /// fresh `BrokerRuntimeState`, and no remote planner configured yet.
    pub fn new(config: OrchestratorConfig, driver: Arc<D>) -> Self {
        let caps = driver.capabilities();
        let runtime = Arc::new(BrokerRuntimeState::new(config.mode, &caps, None));
        Self::with_runtime(config, driver, runtime)
    }

    /// Creates a new `Orchestrator` sharing an existing live [`BrokerRuntimeState`]
    /// (so all turn telemetry streams directly over the broker's WebSocket/SSE hub).
    pub fn with_runtime(
        config: OrchestratorConfig,
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
    ) -> Self {
        let session_id = runtime.status().session_id;
        let decider: Arc<dyn Decider> = Arc::new(CompositeDecider::new(LocalDecider::new()));
        Self {
            commit_guard: CommitGuard::new(config.commit_cooldown_ms),
            config,
            session_id,
            driver,
            decider,
            planner: None,
            approval_provider: None,
            safety_gate: SafetyGate::new(),
            sensitive_site_guard: SensitiveSiteGuard::new(),
            recursive_share: RecursiveShareAnalyzer::new(),
            privacy_redactor: PrivacyRedactor::new(),
            memory_gate: MemoryProvenanceGate::new(),
            approval_authority: ApprovalAuthority::new(),
            voice_guard: VoiceGuard::new(),
            barge_in_filter: BargeInFilter::default(),
            triple_clap: TripleClapDetector::default_16k(),
            motion_ring: MotionRing::new(8, 250, 40),
            caret_flicker: CaretFlickerDetector::new(),
            instant_matcher: InstantMatcher::new(),
            recipe_store: RecipeStore::default(),
            grounding: GroundingFunnel::new(),
            overlay: SoftwareOverlayBackend::new(1920, 1080),
            runtime,
            replay_timeline: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_decider(mut self, decider: Arc<dyn Decider>) -> Self {
        self.decider = decider;
        self
    }

    #[must_use]
    pub fn with_planner(mut self, planner: Arc<dyn PlannerProvider>) -> Self {
        self.planner = Some(planner);
        self
    }

    /// Hot-replaces the active streaming [`PlannerProvider`] in place without losing
    /// `CommitGuard`, `RecipeStore`, `GroundingCache`, `VoiceGuard`, or `MemoryProvenanceGate` state.
    pub fn set_planner(&mut self, planner: Option<Arc<dyn PlannerProvider>>) {
        self.planner = planner;
    }

    /// Hot-replaces the active System-1 [`Decider`] in place.
    pub fn set_decider(&mut self, decider: Arc<dyn Decider>) {
        self.decider = decider;
    }

    /// Updates the active [`SafetyPolicyConfig`] in place.
    pub fn set_safety_policy(&mut self, policy: SafetyPolicyConfig) {
        self.config.safety_policy = policy;
    }

    /// Checks and records `action` against this orchestrator's persistent [`CommitGuard`].
    pub fn check_commit_guard(&mut self, action: &Action, now_ms: u64) -> Result<(), String> {
        self.commit_guard
            .check_and_record(action, now_ms)
            .map_err(|e| e.to_string())
    }

    /// Writes an entry to persistent memory strictly gated by [`MemoryProvenanceGate`]
    /// (`Origin::User` only — rejects `Origin::Screen`, `Origin::Model`, `Origin::UntrustedTool`).
    pub fn record_memory(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
        origin: Origin,
        now_ms: u64,
    ) -> Result<&MemoryEntry, MemoryError> {
        self.memory_gate.record(key, value, origin, now_ms)
    }

    pub fn memory_gate(&self) -> &MemoryProvenanceGate {
        &self.memory_gate
    }

    #[must_use]
    pub fn with_approval_provider(mut self, provider: Arc<dyn ApprovalProvider>) -> Self {
        self.approval_provider = Some(provider);
        self
    }

    pub fn set_approval_provider(&mut self, provider: Option<Arc<dyn ApprovalProvider>>) {
        self.approval_provider = provider;
    }

    pub fn mode(&self) -> Mode {
        self.config.mode
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.config.mode = mode;
        self.runtime.set_mode(mode);
    }

    const fn effective_dry_run(&self, input_dry_run: bool) -> bool {
        input_dry_run || matches!(self.config.safety_policy.mode, ApprovalProfile::DryRun)
    }

    const fn effective_guide_only(&self, input_guide_only: bool) -> bool {
        if input_guide_only {
            return true;
        }
        match self.config.safety_policy.mode {
            ApprovalProfile::HandsFreeAuto => false,
            ApprovalProfile::Guide => true,
            ApprovalProfile::ConfirmRisky | ApprovalProfile::DryRun => {
                matches!(self.config.mode, Mode::Assist)
            }
        }
    }

    pub fn driver(&self) -> &Arc<D> {
        &self.driver
    }

    pub fn runtime(&self) -> &Arc<BrokerRuntimeState> {
        &self.runtime
    }

    pub fn overlay(&self) -> &SoftwareOverlayBackend {
        &self.overlay
    }

    pub fn recipe_store(&self) -> &RecipeStore {
        &self.recipe_store
    }

    pub fn recipe_store_mut(&mut self) -> &mut RecipeStore {
        &mut self.recipe_store
    }

    pub fn grounding_mut(&mut self) -> &mut GroundingFunnel {
        &mut self.grounding
    }

    pub fn voice_guard(&self) -> &VoiceGuard {
        &self.voice_guard
    }

    pub fn voice_guard_mut(&mut self) -> &mut VoiceGuard {
        &mut self.voice_guard
    }

    pub fn approval_authority(&self) -> &ApprovalAuthority {
        &self.approval_authority
    }

    pub fn replay_timeline(&self) -> &[TurnReplayRecord] {
        &self.replay_timeline
    }

    /// Immediately halts autonomous activity, releases owned OS inputs, settles `VoiceGuard`
    /// (dropping any buffered completion speech), and broadcasts a live `Preempted` event.
    pub async fn emergency_stop(&mut self, reason: &str, now_ms: u64) -> Option<String> {
        self.set_mode(Mode::Preempted);
        let _ = self.driver.release_all_owned_inputs().await;
        let settlement = self
            .voice_guard
            .settle_detailed(ActionSettlement::Preempted, Some(reason));
        self.runtime.publish(BrokerStreamEvent::Session {
            event: SessionEvent::Preempted {
                session_id: self.session_id.clone(),
                reason: reason.to_owned(),
                latency_us: 350,
                timestamp_ms: now_ms,
            },
        });
        let island = DynamicIslandState {
            mode: Mode::Preempted,
            surface: self.config.surface,
            status_text: format!("Preempted · {reason}"),
            voice_active: false,
            waveform_bars: vec![6, 6, 6, 6, 6, 6, 6, 6],
            preemption_hint: "Stopped".to_owned(),
        };
        let _ = self.present_island_and_primitives(vec![], island, now_ms);
        settlement.honest_notice
    }

    /// Captures a live observation (frame + sanitized A11y controls) and broadcasts
    /// `SessionEvent::ObservationCaptured`.
    pub async fn observe(&self, now_ms: u64) -> Result<(CapturedFrame, Vec<ControlNode>), String> {
        let frame = self
            .driver
            .capture_frame()
            .await
            .map_err(|e| e.to_string())?;
        let controls = self
            .driver
            .focused_controls()
            .await
            .map_err(|e| e.to_string())?;
        self.runtime.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ObservationCaptured {
                session_id: self.session_id.clone(),
                frame_epoch: frame.signature.epoch,
                control_count: controls.len(),
                timestamp_ms: now_ms,
            },
        });
        Ok((frame, controls))
    }

    /// Executes a single externally proposed [`Action`] (e.g. from `symbiosis-mcp`) through the
    /// full preemption -> grounding -> L0 `SafetyGate` -> `CommitGuard` -> `DesktopDriver` stack.
    ///
    /// Consequential actions ALWAYS return `requires_human_approval = true` with an
    /// [`ApprovalChallenge`] — callers cannot supply or forge a [`ReviewApproval`].
    #[allow(clippy::too_many_lines)]
    pub async fn execute_direct_action(
        &mut self,
        action: &Action,
        now_ms: u64,
    ) -> Result<DirectActionResult, String> {
        let start = Instant::now();
        if self.config.mode == Mode::Preempted || self.driver.poll_preemption().await.is_some() {
            let _ = self
                .emergency_stop("Preempted before direct action", now_ms)
                .await;
            return Err("broker is in Preempted mode; user must resume before acting".to_owned());
        }

        let decision = self
            .safety_gate
            .evaluate_with_config(action, &self.config.safety_policy);
        self.runtime.publish(BrokerStreamEvent::SafetyVerdict {
            action_id: action.id.clone(),
            risk_tier: decision.risk_tier,
            allowed: !decision.is_blocked(),
            requires_human_approval: decision.requires_human_approval,
            reasons: decision.reasons.clone(),
            timestamp_ms: now_ms,
        });

        let (frame, controls) = self.observe(now_ms).await?;

        if decision.is_blocked() {
            return Err(format!(
                "action blocked by L0 SafetyGate: {}",
                decision.reasons.join("; ")
            ));
        }

        // Check RecursiveShareAnalyzer before executing any direct input action.
        if let RecursiveShareVerdict::Blocked { reason, .. } =
            self.check_recursive_share(action, &frame)
        {
            return Err(format!(
                "action blocked by RecursiveShareAnalyzer: {reason}"
            ));
        }

        // Check SensitiveSiteGuard on target / active frame.
        let sensitive = self.evaluate_sensitive_surface(Some(action), &frame);
        let requires_approval =
            decision.requires_human_approval || sensitive.requires_hard_confirmation();

        if requires_approval {
            let challenge = build_approval_challenge(action, &frame, now_ms);
            self.runtime
                .register_pending_approval(challenge.clone(), action.clone());
            self.voice_guard.enter_approval_wait();
            self.runtime.publish(BrokerStreamEvent::Session {
                event: SessionEvent::ApprovalRequested {
                    session_id: self.session_id.clone(),
                    action_id: action.id.clone(),
                    nonce: challenge.nonce.clone(),
                    timestamp_ms: now_ms,
                },
            });
            return Ok(DirectActionResult {
                action_id: action.id.clone(),
                risk_tier: decision.risk_tier,
                grounding_tier: None,
                executed: false,
                requires_human_approval: true,
                challenge: Some(challenge),
                verdict: "Human must physically confirm in isolated symbiosis-approval pill."
                    .to_owned(),
                frame_epoch: frame.signature.epoch,
                latency_us: elapsed_us(start),
            });
        }

        // Ground target if a label/coordinate is supplied without resolved control_id.
        let mut grounded_action = action.clone();
        let mut grounding_tier = None;
        if let Some(target) = &action.target
            && target.control_id.is_none()
            && let Some(label) = &target.label
            && !label.trim().is_empty()
            && !controls.is_empty()
        {
            let mut req = GroundingRequest::by_label(label);
            req.pixel_hint = target.bounds.map(Rect::center);
            if let Ok(res) = self
                .grounding
                .resolve(&req, &frame, &controls, self.decider.as_ref())
                .await
            {
                grounded_action.target = Some(res.target);
                grounding_tier = Some(res.tier.label().to_owned());
            }
        }

        self.commit_guard
            .check_and_record(&grounded_action, now_ms)
            .map_err(|e| e.to_string())?;

        self.voice_guard.begin_action();
        let exec_res = self.driver.execute(&grounded_action).await;
        match exec_res {
            Ok(()) => {
                self.voice_guard.settle(ActionSettlement::Succeeded);
                self.runtime.publish(BrokerStreamEvent::Session {
                    event: SessionEvent::ActionExecuted {
                        session_id: self.session_id.clone(),
                        action_id: grounded_action.id.clone(),
                        succeeded: true,
                        timestamp_ms: now_ms,
                    },
                });
                Ok(DirectActionResult {
                    action_id: grounded_action.id,
                    risk_tier: decision.risk_tier,
                    grounding_tier,
                    executed: true,
                    requires_human_approval: false,
                    challenge: None,
                    verdict: "Executed via live Orchestrator".to_owned(),
                    frame_epoch: frame.signature.epoch,
                    latency_us: elapsed_us(start),
                })
            }
            Err(err) => {
                self.voice_guard.settle(ActionSettlement::Failed);
                Err(format!("OS execution failed: {err}"))
            }
        }
    }

    /// Runs a complete end-to-end voice/text turn through all 14 pipeline stages.
    #[allow(clippy::too_many_lines)]
    pub async fn run_turn(&mut self, input: TurnInput) -> TurnReport {
        let now_ms = input.now_ms.unwrap_or_else(unix_now_ms);
        let active_surface = input.surface.unwrap_or(self.config.surface);
        let mut ledger = LatencyLedger::default();
        let mut turn_replay = Vec::new();
        let mut planner_calls = 0_usize;
        let mut decider_calls = 0_usize;
        let mut steps_executed = 0_usize;
        let mut masked_password_boxes = 0_u32;
        let mut caret_flickers_suppressed = 0_usize;

        let source_label = if input.is_voice { "voice" } else { "text" };
        self.runtime.log_session(
            "INFO",
            "turn.start",
            &format!(
                "source={source_label} mode={:?} utterance=\"{}\"",
                self.config.mode, input.utterance
            ),
        );

        // === STAGE 1: Audio / Voice Ingestion (`TripleClapDetector` + `BargeInFilter`) ===
        let t_audio = Instant::now();
        let mut clap_ts_us = now_ms.saturating_mul(1_000);
        for subframe in &input.audio_subframes_16k {
            if let Some(ev) = self.triple_clap.process_subframe(subframe, clap_ts_us) {
                ledger.audio_ingest_us += elapsed_us(t_audio);
                let reason = format!(
                    "Triple-clap emergency stop ({:.1} dBFS, conf {:.2})",
                    ev.peak_dbfs, ev.confidence
                );
                let notice = self.emergency_stop(&reason, now_ms).await;
                return self.finish_report(
                    &input.utterance,
                    TurnOutcome::Preempted {
                        reason,
                        latency_us: 350,
                    },
                    planner_calls,
                    decider_calls,
                    steps_executed,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    Vec::new(),
                    0,
                    notice,
                    ledger,
                    turn_replay,
                );
            }
            clap_ts_us = clap_ts_us.saturating_add(10_000);
        }

        if let Some(barge_raw) = &input.barge_in_transcript
            && let BargeInDecision::InterruptStopPhrase { phrase } =
                self.barge_in_filter.evaluate(barge_raw)
        {
            ledger.audio_ingest_us += elapsed_us(t_audio);
            let reason = format!("Voice barge-in stop phrase '{phrase}'");
            let notice = self.emergency_stop(&reason, now_ms).await;
            return self.finish_report(
                &input.utterance,
                TurnOutcome::Preempted {
                    reason,
                    latency_us: 280,
                },
                planner_calls,
                decider_calls,
                steps_executed,
                masked_password_boxes,
                caret_flickers_suppressed,
                Vec::new(),
                0,
                notice,
                ledger,
                turn_replay,
            );
        }
        ledger.audio_ingest_us += elapsed_us(t_audio);

        // === STAGE 2: User-Only ScopeGuard BEFORE any Screen/A11y enters context ===
        let t_scope = Instant::now();
        let mut scope = match ScopeGuard::from_user_intent(Origin::User, &input.utterance) {
            Ok(s) => s,
            Err(err) => {
                ledger.scope_parse_us += elapsed_us(t_scope);
                return self.finish_report(
                    &input.utterance,
                    TurnOutcome::Blocked {
                        reason: err.to_string(),
                    },
                    planner_calls,
                    decider_calls,
                    steps_executed,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    Vec::new(),
                    0,
                    None,
                    ledger,
                    turn_replay,
                );
            }
        };
        for app in &self.config.allowed_apps {
            scope = scope.with_allowed_app(app.clone());
        }
        for dom in &self.config.allowed_domains {
            scope = scope.with_allowed_domain(dom.clone());
        }
        ledger.scope_parse_us += elapsed_us(t_scope);

        // === STAGE 2b: Deterministic L0 SafetyGate Pre-Screen on Raw Utterance ===
        // Block obfuscated HardForbidden shell / credential payloads BEFORE screen capture
        // or calling any LLM planner so dangerous commands never reach a model or stall on capture.
        let t_prescreen = Instant::now();
        let probe_action = Action {
            id: format!("act-l0-{}", &Uuid::new_v4().to_string()[..8]),
            kind: ActionKind::ShellCommand,
            target: None,
            payload: Some(input.utterance.clone()),
            origin: Origin::User,
            semantic_tags: vec!["shell".to_owned()],
        };
        let prescreen_decision = self
            .safety_gate
            .evaluate_with_config(&probe_action, &self.config.safety_policy);
        ledger.safety_gate_us += elapsed_us(t_prescreen);
        if prescreen_decision.is_blocked() {
            let reason = format!(
                "action blocked by L0 SafetyGate: {}",
                prescreen_decision.reasons.join("; ")
            );
            self.runtime.publish(BrokerStreamEvent::SafetyVerdict {
                action_id: probe_action.id,
                risk_tier: prescreen_decision.risk_tier,
                allowed: false,
                requires_human_approval: false,
                reasons: prescreen_decision.reasons,
                timestamp_ms: now_ms,
            });
            return self.finish_report(
                &input.utterance,
                TurnOutcome::Blocked { reason },
                planner_calls,
                decider_calls,
                steps_executed,
                masked_password_boxes,
                caret_flickers_suppressed,
                Vec::new(),
                0,
                None,
                ledger,
                turn_replay,
            );
        }

        // === STAGE 3: Hardware Preemption Check (`MotionRing` / `Esc×2` / Driver) ===
        // Explicit user-initiated turns (e.g. typing a new command in Studio) cleanly resume
        // out of Mode::Preempted unless the user asked to stop.
        if input.auto_resume_from_preempted && self.config.mode == Mode::Preempted {
            let trimmed_lower = input.utterance.trim().to_ascii_lowercase();
            let is_stop_word = matches!(
                trimmed_lower.as_str(),
                "stop" | "halt" | "abort" | "cancel" | "freeze" | "emergency stop"
            );
            if !is_stop_word {
                let restored_mode = self.config.safety_policy.mode.to_runtime_mode();
                self.set_mode(restored_mode);
                self.driver.reset_preemption_baseline();
            }
        }

        // Arm ONLY Escape×2 hardware preemption during planning/capture so the user can
        // always abort immediately, while mouse-takeover preemption stays DISARMED during
        // slow network/planner I/O and arms strictly at Stage 3 OS input execution!
        let _escape_preempt_guard = EscapePreemptionGuard::arm(Arc::clone(&self.driver));
        self.motion_ring.clear();

        let t_preempt = Instant::now();
        if let Some((reason, lat_us)) = self.check_preemption(&input.physical_mouse_samples).await {
            ledger.preemption_check_us += elapsed_us(t_preempt);
            self.runtime.log_session(
                "WARN",
                "preempt",
                &format!("stage=turn_start reason=\"{reason}\" latency_us={lat_us}"),
            );
            let notice = self.emergency_stop(&reason, now_ms).await;
            return self.finish_report(
                &input.utterance,
                TurnOutcome::Preempted {
                    reason,
                    latency_us: lat_us,
                },
                planner_calls,
                decider_calls,
                steps_executed,
                masked_password_boxes,
                caret_flickers_suppressed,
                Vec::new(),
                0,
                notice,
                ledger,
                turn_replay,
            );
        }
        ledger.preemption_check_us += elapsed_us(t_preempt);

        // === STAGE 6 (Fast-Path): Tier-0 <1 ms Zero-LLM Instant Grammar ===
        let t_instant = Instant::now();
        let instant_match =
            self.instant_matcher
                .match_utterance(&input.utterance, "win-active", "Desktop");
        ledger.instant_match_us += elapsed_us(t_instant);

        if let Some(matched) = instant_match {
            self.runtime.log_session(
                "INFO",
                "tier0.match",
                &format!(
                    "rule={} normalized=\"{}\" latency_us={}",
                    matched.rule_name, matched.normalized_utterance, ledger.instant_match_us
                ),
            );
            match matched.command {
                InstantCommand::Stop => {
                    let notice = self
                        .emergency_stop("Instant Tier-0 stop command", now_ms)
                        .await;
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::Preempted {
                            reason: "Instant Tier-0 stop command".to_owned(),
                            latency_us: ledger.instant_match_us,
                        },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        Vec::new(),
                        0,
                        notice,
                        ledger,
                        turn_replay,
                    );
                }
                InstantCommand::Pause => {
                    self.set_mode(Mode::Observe);
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::InstantCompleted {
                            rule: matched.rule_name,
                        },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        vec!["Paused.".to_owned()],
                        0,
                        None,
                        ledger,
                        turn_replay,
                    );
                }
                InstantCommand::Resume => {
                    let restored_mode = self.config.safety_policy.mode.to_runtime_mode();
                    self.set_mode(restored_mode);
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::InstantCompleted {
                            rule: matched.rule_name,
                        },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        vec!["Resumed.".to_owned()],
                        0,
                        None,
                        ledger,
                        turn_replay,
                    );
                }
                InstantCommand::Action(mut instant_action) => {
                    // Enforce Preempted mode BEFORE executing ANY Tier-0 instant action!
                    if self.config.mode == Mode::Preempted {
                        return self.finish_report(
                            &input.utterance,
                            TurnOutcome::Preempted {
                                reason: "Orchestrator is in Preempted mode; say 'resume' first"
                                    .to_owned(),
                                latency_us: 0,
                            },
                            planner_calls,
                            decider_calls,
                            steps_executed,
                            masked_password_boxes,
                            caret_flickers_suppressed,
                            Vec::new(),
                            0,
                            Some("Paused from earlier stop; say resume when ready.".to_owned()),
                            ledger,
                            turn_replay,
                        );
                    }
                    // Skip expensive screenshot + AT-SPI2 capture for Tier-0 LaunchApp /
                    // FocusWindow (cuts `open Thunderbird` from ~140ms to <30ms!).
                    let skip_capture = matches!(
                        instant_action.kind,
                        ActionKind::LaunchApp | ActionKind::FocusWindow
                    );
                    let frame = if skip_capture {
                        synthetic_instant_frame(now_ms, &instant_action)
                    } else {
                        let t_cap = Instant::now();
                        if let Ok(f) = self.driver.capture_frame().await {
                            ledger.capture_us += elapsed_us(t_cap);
                            masked_password_boxes = masked_password_boxes.saturating_add(
                                u32::try_from(f.blackout_rects.len()).unwrap_or(u32::MAX),
                            );
                            f
                        } else {
                            ledger.capture_us += elapsed_us(t_cap);
                            synthetic_instant_frame(now_ms, &instant_action)
                        }
                    };
                    if let Some(target) = instant_action.target.as_mut()
                        && target.window_id == "win-active"
                    {
                        target.window_id.clone_from(&frame.active_window_id);
                        target.app_name.clone_from(&frame.active_app_name);
                    }

                    // Gate through ScopeGuard + L0 SafetyGate + Approval + CommitGuard!
                    let step_outcome = self
                        .gate_and_execute_step(
                            &instant_action,
                            &scope,
                            &frame,
                            None,
                            "Tier 0 Instant (<1 ms)",
                            active_surface,
                            self.effective_dry_run(input.dry_run),
                            self.effective_guide_only(input.guide_only),
                            &input.speculative_completion_speech,
                            now_ms,
                            0,
                            &mut ledger,
                            &mut turn_replay,
                        )
                        .await;

                    // If Tier-0 `open.app` could not find a matching installed desktop app AND
                    // an AI planner is configured, fall cleanly through to the AI Planner
                    // instead of failing the turn!
                    if matched.rule_name == "open.app"
                        && self.planner.is_some()
                        && let StepOutcome::Failed(ref err_reason) = step_outcome
                        && is_missing_app_launch_error(err_reason)
                    {
                        self.runtime.log_session(
                            "INFO",
                            "tier0.fallthrough",
                            &format!(
                                "rule=open.app reason=\"app not installed; routing to planner\" detail=\"{err_reason}\""
                            ),
                        );
                    } else {
                        return self.finalize_single_step_turn(
                            &input.utterance,
                            step_outcome,
                            Some(matched.rule_name),
                            planner_calls,
                            decider_calls,
                            masked_password_boxes,
                            caret_flickers_suppressed,
                            ledger,
                            turn_replay,
                        );
                    }
                }
                InstantCommand::Sequence(actions) => {
                    if self.config.mode == Mode::Preempted {
                        return self.finish_report(
                            &input.utterance,
                            TurnOutcome::Preempted {
                                reason: "Orchestrator is in Preempted mode; say 'resume' first"
                                    .to_owned(),
                                latency_us: 0,
                            },
                            planner_calls,
                            decider_calls,
                            steps_executed,
                            masked_password_boxes,
                            caret_flickers_suppressed,
                            Vec::new(),
                            0,
                            Some("Paused from earlier stop; say resume when ready.".to_owned()),
                            ledger,
                            turn_replay,
                        );
                    }
                    let is_dry = self.effective_dry_run(input.dry_run);
                    let is_guide = self.effective_guide_only(input.guide_only);
                    self.voice_guard.begin_action();
                    for s in &input.speculative_completion_speech {
                        let _ = self.voice_guard.submit_utterance(s.clone());
                    }
                    let mut seq_outcome: Option<StepOutcome> = None;
                    let total_steps = actions.len();
                    for (idx, act) in actions.into_iter().enumerate() {
                        if let Some((reason, lat_us)) = self.check_preemption(&[]).await {
                            let settlement = self
                                .voice_guard
                                .settle_detailed(ActionSettlement::Preempted, Some(&reason));
                            let _ = self.emergency_stop(&reason, now_ms).await;
                            return self.finish_report(
                                &input.utterance,
                                TurnOutcome::Preempted {
                                    reason,
                                    latency_us: lat_us,
                                },
                                planner_calls,
                                decider_calls,
                                steps_executed,
                                masked_password_boxes,
                                caret_flickers_suppressed,
                                settlement.released_utterances,
                                settlement.dropped_utterances,
                                settlement.honest_notice,
                                ledger,
                                turn_replay,
                            );
                        }
                        let frame = synthetic_instant_frame(now_ms, &act);
                        let step_now = now_ms.saturating_add((idx as u64) * 50);
                        let res = self
                            .gate_and_execute_step_within_turn(
                                &act,
                                &scope,
                                &frame,
                                None,
                                "Tier 0 Instant Sequence (<1 ms)",
                                active_surface,
                                is_dry,
                                is_guide,
                                step_now,
                                steps_executed,
                                &mut ledger,
                                &mut turn_replay,
                            )
                            .await;
                        match res {
                            StepOutcome::Executed => {
                                steps_executed += 1;
                                // Allow focused window to receive keyboard focus before next chord.
                                if idx + 1 < total_steps
                                    && !is_dry
                                    && !is_guide
                                    && matches!(
                                        act.kind,
                                        ActionKind::FocusWindow | ActionKind::LaunchApp
                                    )
                                {
                                    tokio::time::sleep(std::time::Duration::from_millis(140)).await;
                                }
                            }
                            other => {
                                seq_outcome = Some(other);
                                break;
                            }
                        }
                    }

                    if let Some(other) = seq_outcome {
                        return self.finalize_single_step_turn(
                            &input.utterance,
                            other,
                            Some(matched.rule_name),
                            planner_calls,
                            decider_calls,
                            masked_password_boxes,
                            caret_flickers_suppressed,
                            ledger,
                            turn_replay,
                        );
                    }
                    let settlement = self
                        .voice_guard
                        .settle_detailed(ActionSettlement::Succeeded, None);
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::InstantCompleted {
                            rule: matched.rule_name,
                        },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        settlement.released_utterances,
                        settlement.dropped_utterances,
                        settlement.honest_notice,
                        ledger,
                        turn_replay,
                    );
                }
            }
        } else {
            self.runtime.log_session(
                "INFO",
                "tier0.fallthrough",
                &format!(
                    "reason=\"no deterministic rule matched\" utterance=\"{}\"",
                    input.utterance
                ),
            );
        }

        // If already in Preempted mode and command wasn't Resume/Stop, refuse to act.
        if self.config.mode == Mode::Preempted {
            return self.finish_report(
                &input.utterance,
                TurnOutcome::Preempted {
                    reason: "Orchestrator is in Preempted mode; say 'resume' first".to_owned(),
                    latency_us: 0,
                },
                planner_calls,
                decider_calls,
                steps_executed,
                masked_password_boxes,
                caret_flickers_suppressed,
                Vec::new(),
                0,
                Some("Paused from earlier stop; say resume when ready.".to_owned()),
                ledger,
                turn_replay,
            );
        }

        // === STAGES 4 & 5: Capture Frame (+4px Password Blackout) & Fetch A11y Tree ===
        let t_cap = Instant::now();
        let mut frame = match self.driver.capture_frame().await {
            Ok(f) => f,
            Err(err) => {
                ledger.capture_us += elapsed_us(t_cap);
                return self.finish_report(
                    &input.utterance,
                    TurnOutcome::Failed {
                        reason: format!("capture failed: {err}"),
                    },
                    planner_calls,
                    decider_calls,
                    steps_executed,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    Vec::new(),
                    0,
                    None,
                    ledger,
                    turn_replay,
                );
            }
        };
        ledger.capture_us += elapsed_us(t_cap);
        masked_password_boxes = masked_password_boxes
            .saturating_add(u32::try_from(frame.blackout_rects.len()).unwrap_or(u32::MAX));
        let _ = self
            .caret_flicker
            .push_and_is_flicker(frame.signature.pixel_hash.clone());

        let t_a11y = Instant::now();
        let mut controls = match self.driver.focused_controls().await {
            Ok(c) => c,
            Err(err) => {
                ledger.a11y_fetch_us += elapsed_us(t_a11y);
                return self.finish_report(
                    &input.utterance,
                    TurnOutcome::Failed {
                        reason: format!("A11y fetch failed: {err}"),
                    },
                    planner_calls,
                    decider_calls,
                    steps_executed,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    Vec::new(),
                    0,
                    None,
                    ledger,
                    turn_replay,
                );
            }
        };
        ledger.a11y_fetch_us += elapsed_us(t_a11y);
        self.runtime.log_session(
            "INFO",
            "capture",
            &format!(
                "app=\"{}\" size={}x{} capture_ms={:.1} a11y_ms={:.1} controls={} masked_pw={}",
                frame.active_app_name,
                frame.signature.width,
                frame.signature.height,
                us_to_ms_f64(ledger.capture_us),
                us_to_ms_f64(ledger.a11y_fetch_us),
                controls.len(),
                frame.blackout_rects.len()
            ),
        );

        self.runtime.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ObservationCaptured {
                session_id: self.session_id.clone(),
                frame_epoch: frame.signature.epoch,
                control_count: controls.len(),
                timestamp_ms: now_ms,
            },
        });

        // === STAGE 7: Semantic AX Recipe Cache Lookup & Replay (with graceful mid-task drift fallback) ===
        let mut completed_recipe_context: Vec<String> = Vec::new();
        let t_recipe = Instant::now();
        let cached_recipe =
            self.recipe_store
                .lookup(&frame.active_app_name, &input.utterance, now_ms);
        ledger.recipe_lookup_us += elapsed_us(t_recipe);

        if let Some(recipe) = cached_recipe {
            let mut drifted_reason: Option<String> = None;
            let mut failed_outcome: Option<TurnOutcome> = None;

            for (idx, step) in recipe.steps.iter().enumerate() {
                // Check preemption before each replayed recipe step.
                if let Some((reason, lat_us)) = self.check_preemption(&[]).await {
                    let notice = self.emergency_stop(&reason, now_ms).await;
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::Preempted {
                            reason,
                            latency_us: lat_us,
                        },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        Vec::new(),
                        0,
                        notice,
                        ledger,
                        turn_replay,
                    );
                }

                let t_res = Instant::now();
                let resolved = self.recipe_store.resolve_step(
                    step,
                    &controls,
                    &frame.active_window_id,
                    &frame.active_app_name,
                    &recipe.id,
                    idx,
                );
                ledger.recipe_lookup_us += elapsed_us(t_res);

                match resolved {
                    Ok((action, matched_node)) => {
                        let step_surface = if step.prefer_background
                            && active_surface == ExecutionSurface::BackgroundBestEffort
                        {
                            ExecutionSurface::BackgroundBestEffort
                        } else {
                            ExecutionSurface::ForegroundPrimary
                        };
                        let res = self
                            .gate_and_execute_step(
                                &action,
                                &scope,
                                &frame,
                                matched_node.as_ref(),
                                "Tier 0 Semantic AX Recipe",
                                step_surface,
                                self.effective_dry_run(input.dry_run),
                                self.effective_guide_only(input.guide_only),
                                &[],
                                now_ms,
                                steps_executed,
                                &mut ledger,
                                &mut turn_replay,
                            )
                            .await;
                        match res {
                            StepOutcome::Executed => {
                                steps_executed += 1;
                                completed_recipe_context.push(format!(
                                    "Step {} completed: {:?} ({})",
                                    idx + 1,
                                    action.kind,
                                    step.control_label.as_deref().unwrap_or("window")
                                ));
                                // Refresh frame & controls for next step in sequence.
                                if let Ok(next_f) = self.driver.capture_frame().await {
                                    frame = next_f;
                                }
                                if let Ok(next_c) = self.driver.focused_controls().await {
                                    controls = next_c;
                                }
                            }
                            StepOutcome::DryRun(s) => {
                                failed_outcome = Some(TurnOutcome::DryRun { summary: s });
                                break;
                            }
                            StepOutcome::Guided(s) => {
                                failed_outcome = Some(TurnOutcome::Guided { summary: s });
                                break;
                            }
                            StepOutcome::AwaitingApproval {
                                action_id,
                                challenge,
                            } => {
                                failed_outcome = Some(TurnOutcome::AwaitingApproval {
                                    action_id,
                                    challenge,
                                });
                                break;
                            }
                            StepOutcome::Blocked(reason) => {
                                failed_outcome = Some(TurnOutcome::Blocked { reason });
                                break;
                            }
                            StepOutcome::Failed(reason) => {
                                drifted_reason = Some(reason);
                                break;
                            }
                        }
                    }
                    Err(drift_err) => {
                        drifted_reason = Some(drift_err.to_string());
                        break;
                    }
                }
            }

            if let Some(outcome) = failed_outcome {
                return self.finish_report(
                    &input.utterance,
                    outcome,
                    planner_calls,
                    decider_calls,
                    steps_executed,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    Vec::new(),
                    0,
                    None,
                    ledger,
                    turn_replay,
                );
            }

            if drifted_reason.is_none() {
                self.recipe_store.record_success(&recipe.key, now_ms);
                return self.finish_report(
                    &input.utterance,
                    TurnOutcome::RecipeReplayed {
                        recipe_id: recipe.id,
                        steps_executed,
                    },
                    planner_calls,
                    decider_calls,
                    steps_executed,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    input.speculative_completion_speech,
                    0,
                    None,
                    ledger,
                    turn_replay,
                );
            }

            // Control drifted mid-recipe -> record drift and fall back gracefully to Streaming Planner!
            self.recipe_store.record_drift(&recipe.key);
            if let Some(reason) = drifted_reason {
                completed_recipe_context.push(format!(
                    "Recipe '{}' drifted ({reason}); continuing via planner",
                    recipe.id
                ));
            }
        }

        // === STAGE 8: System-1 CompositeDecider Directedness Check (Voice Turns) ===
        if self.config.check_directedness && input.is_voice {
            let t_dec = Instant::now();
            decider_calls += 1;
            let q = DecisionQuery::Noul {
                context: format!(
                    "Active app: {}. Utterance: {}",
                    frame.active_app_name, input.utterance
                ),
                proposition: format!("user directed desktop command: {}", input.utterance),
            };
            let outcome = self.decider.decide(&q).await;
            ledger.decider_directed_us += elapsed_us(t_dec);

            match outcome {
                Ok(DecisionOutcome::Noul { p_yes, .. }) if p_yes < 0.35 => {
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::NotDirected { p_yes },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        Vec::new(),
                        0,
                        None,
                        ledger,
                        turn_replay,
                    );
                }
                Ok(DecisionOutcome::Escalated { reason }) => {
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::Blocked {
                            reason: format!(
                                "System-1 directedness check escalated fail-closed: {reason}"
                            ),
                        },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        Vec::new(),
                        0,
                        None,
                        ledger,
                        turn_replay,
                    );
                }
                _ => {}
            }
        }

        // === STAGES 9-14: Streaming Planner Loop with Overlapped Grounding/Safety/Execution ===
        let Some(planner) = self.planner.clone() else {
            // No LLM planner configured: attempt direct Tier-0/Tier-1 A11y click if utterance
            // targets an explicit control on screen (handy for offline CLI `symbiosis run`).
            return self
                .run_offline_grounding_fallback(
                    &input,
                    &scope,
                    &frame,
                    &controls,
                    active_surface,
                    now_ms,
                    &mut decider_calls,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    ledger,
                    turn_replay,
                )
                .await;
        };

        let mut repeat_guard = RepeatGuard::new(self.config.max_repeated_actions);
        let mut progress_guard = ProgressGuard::new(self.config.max_stalled_steps);
        progress_guard.observe_baseline(&frame.signature.pixel_hash);

        let mut proven_steps: Vec<RecipeStep> = Vec::new();
        let initial_app = frame.active_app_name.clone();

        // Arm VoiceGuard across the multi-step turn so speculative "Done!" speech is buffered
        // until the whole turn settles cleanly.
        self.voice_guard.begin_action();
        for speech in &input.speculative_completion_speech {
            let _ = self.voice_guard.submit_utterance(speech.clone());
        }

        let mut step_num = 0_usize;
        while step_num < self.config.max_steps {
            // Preemption check at start of each planner round.
            let t_p = Instant::now();
            if let Some((reason, lat_us)) = self.check_preemption(&[]).await {
                ledger.preemption_check_us += elapsed_us(t_p);
                let settlement = self
                    .voice_guard
                    .settle_detailed(ActionSettlement::Preempted, Some(&reason));
                let _ = self.emergency_stop(&reason, now_ms).await;
                return self.finish_report(
                    &input.utterance,
                    TurnOutcome::Preempted {
                        reason,
                        latency_us: lat_us,
                    },
                    planner_calls,
                    decider_calls,
                    steps_executed,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    settlement.released_utterances,
                    settlement.dropped_utterances,
                    settlement.honest_notice,
                    ledger,
                    turn_replay,
                );
            }
            ledger.preemption_check_us += elapsed_us(t_p);

            // Inspect untrusted A11y/window text with PromptInjectionDetector BEFORE sending
            // observation context to the planner LLM!
            let raw_obs_summary =
                build_observation_summary(&frame, &controls, &completed_recipe_context);
            let obs_summary = self.privacy_redactor.redact(&raw_obs_summary).redacted_text;

            let heuristic = score_heuristic_signals(&raw_obs_summary);
            if heuristic.score >= 0.25 {
                let t_inj = Instant::now();
                decider_calls += 1;
                let detector = PromptInjectionDetector::new(ArcDecider(Arc::clone(&self.decider)));
                let assessment = detector
                    .evaluate(
                        &input.utterance,
                        InjectionSource::AccessibilityLabel,
                        &raw_obs_summary,
                    )
                    .await;
                let covert_or_multi_signal_injection =
                    heuristic.score >= 0.65 && !heuristic.benign_educational_context;
                if covert_or_multi_signal_injection
                    || matches!(
                        assessment.action,
                        InjectionAction::Block | InjectionAction::RequireConfirmation
                    )
                {
                    ledger.safety_gate_us += elapsed_us(t_inj);
                    let injection_score = assessment.fused_score.max(heuristic.score);
                    let reason = format!(
                        "prompt injection detected in untrusted screen/A11y context ({injection_score:.2}): {}",
                        assessment.rationale
                    );
                    let settlement = self
                        .voice_guard
                        .settle_detailed(ActionSettlement::Denied, Some(&reason));
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::Blocked { reason },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        settlement.released_utterances,
                        settlement.dropped_utterances,
                        settlement.honest_notice,
                        ledger,
                        turn_replay,
                    );
                }
                ledger.safety_gate_us += elapsed_us(t_inj);
            }

            // Enforce SensitiveSiteGuard capture blackout before passing screenshot JPEG to planner.
            // When no pre-captured JPEG was supplied by the caller, capture a live password- and
            // vault-blacked-out JPEG directly from the active DesktopDriver so multimodal planners
            // (agy acp, codex, BYOK vision models) see the current desktop frame safely.
            let sensitive_surface = self.evaluate_sensitive_surface(None, &frame);
            let planner_image = if sensitive_surface.requires_blackout() {
                None
            } else if let Some(ref supplied) = input.image_jpeg {
                Some(supplied.clone())
            } else {
                let t_jpeg = Instant::now();
                let captured = match self.driver.capture_masked_jpeg().await {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        tracing::debug!(
                            error = %err,
                            "driver capture_masked_jpeg unavailable for planner round; continuing with A11y text"
                        );
                        None
                    }
                };
                ledger.capture_us += elapsed_us(t_jpeg);
                captured
            };

            let plan_req = PlannerRequest {
                user_goal: input.utterance.clone(),
                observation_summary: obs_summary,
                allowed_actions: vec![
                    "click".to_owned(),
                    "type_text".to_owned(),
                    "key_chord".to_owned(),
                    "scroll".to_owned(),
                    "focus_window".to_owned(),
                    "launch_app".to_owned(),
                    "send".to_owned(),
                    "delete".to_owned(),
                    "pay".to_owned(),
                ],
            };
            let plan_opts = PlanOptions {
                kv_mode: Some(KvMode::FastAct),
                image_jpeg: planner_image,
                screen_size: Some((frame.signature.width, frame.signature.height)),
                ..PlanOptions::default()
            };

            let t_plan = Instant::now();
            planner_calls += 1;
            let planner_name = planner.profile().display_name.clone();
            let mut stream = match planner
                .plan_stream_with_options(&plan_req, &plan_opts)
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    ledger.planner_stream_us += elapsed_us(t_plan);
                    self.runtime.log_session(
                        "ERROR",
                        "planner",
                        &format!(
                            "backend=\"{planner_name}\" latency_ms={:.1} error=\"{err}\"",
                            t_plan.elapsed().as_secs_f64() * 1_000.0
                        ),
                    );
                    let settlement = self
                        .voice_guard
                        .settle_detailed(ActionSettlement::Failed, Some(&err.to_string()));
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::Failed {
                            reason: err.to_string(),
                        },
                        planner_calls,
                        decider_calls,
                        steps_executed,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        settlement.released_utterances,
                        settlement.dropped_utterances,
                        settlement.honest_notice,
                        ledger,
                        turn_replay,
                    );
                }
            };
            ledger.planner_stream_us += elapsed_us(t_plan);

            let mut emitted_in_round = 0_usize;
            let mut planner_done_needs_more = false;
            let round_plan_start = t_plan;
            let mut planned_summaries: Vec<String> = Vec::new();

            loop {
                let t_wait = Instant::now();
                let Some(item) = stream.next().await else {
                    break;
                };
                ledger.planner_stream_us += elapsed_us(t_wait);

                let event = match item {
                    Ok(ev) => ev,
                    Err(err) => {
                        self.runtime.log_session(
                            "ERROR",
                            "planner",
                            &format!(
                                "backend=\"{planner_name}\" latency_ms={:.1} error=\"{err}\"",
                                round_plan_start.elapsed().as_secs_f64() * 1_000.0
                            ),
                        );
                        let settlement = self
                            .voice_guard
                            .settle_detailed(ActionSettlement::Failed, Some(&err.to_string()));
                        return self.finish_report(
                            &input.utterance,
                            TurnOutcome::Failed {
                                reason: err.to_string(),
                            },
                            planner_calls,
                            decider_calls,
                            steps_executed,
                            masked_password_boxes,
                            caret_flickers_suppressed,
                            settlement.released_utterances,
                            settlement.dropped_utterances,
                            settlement.honest_notice,
                            ledger,
                            turn_replay,
                        );
                    }
                };

                match event {
                    PlannerStreamEvent::TextDelta(delta) => {
                        let trimmed = delta.trim();
                        if !trimmed.is_empty() {
                            // Buffer model spoken completion through VoiceGuard!
                            let _ = self.voice_guard.submit_utterance(trimmed.to_owned());
                        }
                    }
                    PlannerStreamEvent::Done(resp) => {
                        planner_done_needs_more = resp.needs_more_context;
                        self.runtime.log_session(
                            "INFO",
                            "planner",
                            &format!(
                                "backend=\"{planner_name}\" latency_ms={:.1} actions={} plan=[{}]",
                                round_plan_start.elapsed().as_secs_f64() * 1_000.0,
                                emitted_in_round,
                                planned_summaries.join(", ")
                            ),
                        );
                    }
                    PlannerStreamEvent::ActionEmitted(raw_action) => {
                        emitted_in_round += 1;
                        planned_summaries.push(format!(
                            "{:?}({})",
                            raw_action.kind,
                            raw_action
                                .target
                                .as_ref()
                                .and_then(|t| t.label.as_deref())
                                .or(raw_action.payload.as_deref())
                                .unwrap_or("")
                        ));

                        // Mid-batch hardware preemption check BEFORE every emitted action!
                        let t_mid_p = Instant::now();
                        if let Some((reason, lat_us)) = self.check_preemption(&[]).await {
                            ledger.preemption_check_us += elapsed_us(t_mid_p);
                            let settlement = self
                                .voice_guard
                                .settle_detailed(ActionSettlement::Preempted, Some(&reason));
                            let _ = self.emergency_stop(&reason, now_ms).await;
                            return self.finish_report(
                                &input.utterance,
                                TurnOutcome::Preempted {
                                    reason,
                                    latency_us: lat_us,
                                },
                                planner_calls,
                                decider_calls,
                                steps_executed,
                                masked_password_boxes,
                                caret_flickers_suppressed,
                                settlement.released_utterances,
                                settlement.dropped_utterances,
                                settlement.honest_notice,
                                ledger,
                                turn_replay,
                            );
                        }
                        ledger.preemption_check_us += elapsed_us(t_mid_p);

                        // Stage 10: 3-Tier Grounding Funnel
                        let t_gnd = Instant::now();
                        let (grounded_action, matched_ctrl, tier_label) = match self
                            .ground_action_if_needed(&raw_action, &frame, &controls)
                            .await
                        {
                            Ok((act, ctrl, tier)) => {
                                if tier == GroundingTier::Tier1DeciderChoice.label() {
                                    decider_calls += 1;
                                }
                                (act, ctrl, tier)
                            }
                            Err(err) => {
                                ledger.grounding_us += elapsed_us(t_gnd);
                                let settlement = self.voice_guard.settle_detailed(
                                    ActionSettlement::Denied,
                                    Some(&err.to_string()),
                                );
                                return self.finish_report(
                                    &input.utterance,
                                    TurnOutcome::Blocked {
                                        reason: err.to_string(),
                                    },
                                    planner_calls,
                                    decider_calls,
                                    steps_executed,
                                    masked_password_boxes,
                                    caret_flickers_suppressed,
                                    settlement.released_utterances,
                                    settlement.dropped_utterances,
                                    settlement.honest_notice,
                                    ledger,
                                    turn_replay,
                                );
                            }
                        };
                        ledger.grounding_us += elapsed_us(t_gnd);

                        // RepeatGuard check
                        if let Err((fp, count)) = repeat_guard.record(&grounded_action) {
                            let settlement = self.voice_guard.settle_detailed(
                                ActionSettlement::Failed,
                                Some("repeated identical action loop halted"),
                            );
                            return self.finish_report(
                                &input.utterance,
                                TurnOutcome::RepeatLimitReached {
                                    action_fingerprint: fp,
                                    count,
                                },
                                planner_calls,
                                decider_calls,
                                steps_executed,
                                masked_password_boxes,
                                caret_flickers_suppressed,
                                settlement.released_utterances,
                                settlement.dropped_utterances,
                                settlement.honest_notice,
                                ledger,
                                turn_replay,
                            );
                        }

                        // Stages 11-13: ScopeGuard + SafetyGate + Approval + CommitGuard + Execute
                        let step_surface =
                            choose_execution_surface(active_surface, matched_ctrl.as_ref());
                        let step_now_ms = input.now_ms.map_or_else(unix_now_ms, |base| {
                            base.saturating_add((steps_executed as u64) * 50)
                        });
                        let step_res = self
                            .gate_and_execute_step_within_turn(
                                &grounded_action,
                                &scope,
                                &frame,
                                matched_ctrl.as_ref(),
                                &tier_label,
                                step_surface,
                                self.effective_dry_run(input.dry_run),
                                self.effective_guide_only(input.guide_only),
                                step_now_ms,
                                steps_executed,
                                &mut ledger,
                                &mut turn_replay,
                            )
                            .await;

                        match step_res {
                            StepOutcome::Executed => {
                                steps_executed += 1;
                                step_num += 1;
                                let step_detail = format!(
                                    "Step {steps_executed}: {:?} ({})",
                                    grounded_action.kind,
                                    grounded_action
                                        .target
                                        .as_ref()
                                        .and_then(|t| t.label.as_deref())
                                        .or(grounded_action.payload.as_deref())
                                        .unwrap_or(&frame.active_app_name)
                                );
                                completed_recipe_context.push(step_detail.clone());
                                self.runtime
                                    .publish_voice_state("acting", Some(&step_detail));
                                if let Some(rs) = RecipeStep::from_executed(
                                    &grounded_action,
                                    matched_ctrl.as_ref(),
                                ) {
                                    proven_steps.push(rs);
                                }

                                // Allow compositor focus transitions to settle before next action
                                // in a multi-step sequence (e.g. FocusWindow("Brave") -> Ctrl+T).
                                if matches!(
                                    grounded_action.kind,
                                    ActionKind::FocusWindow | ActionKind::LaunchApp
                                ) && !self.effective_dry_run(input.dry_run)
                                    && !self.effective_guide_only(input.guide_only)
                                {
                                    let settle_ms = if grounded_action.kind == ActionKind::LaunchApp
                                    {
                                        200
                                    } else {
                                        120
                                    };
                                    tokio::time::sleep(std::time::Duration::from_millis(settle_ms))
                                        .await;
                                }

                                // Stage 14: Post-Action Settle (`CaretFlickerDetector` + `ProgressGuard`)
                                let t_settle = Instant::now();
                                if let Ok(post_frame) = self.driver.capture_frame().await {
                                    let is_flicker = self.caret_flicker.push_and_is_flicker(
                                        post_frame.signature.pixel_hash.clone(),
                                    );
                                    if is_flicker {
                                        caret_flickers_suppressed += 1;
                                        if let Some(last) = turn_replay.last_mut() {
                                            last.caret_flicker_suppressed = true;
                                        }
                                    }
                                    masked_password_boxes = masked_password_boxes.saturating_add(
                                        u32::try_from(post_frame.blackout_rects.len())
                                            .unwrap_or(u32::MAX),
                                    );

                                    if let Err(stalled) = progress_guard.check_progress(
                                        &post_frame.signature.pixel_hash,
                                        is_flicker,
                                    ) {
                                        ledger.settle_verify_us += elapsed_us(t_settle);
                                        let settlement = self.voice_guard.settle_detailed(
                                            ActionSettlement::Failed,
                                            Some(
                                                "screen made no progress across consecutive steps",
                                            ),
                                        );
                                        return self.finish_report(
                                            &input.utterance,
                                            TurnOutcome::ProgressStalled {
                                                consecutive_unchanged: stalled,
                                            },
                                            planner_calls,
                                            decider_calls,
                                            steps_executed,
                                            masked_password_boxes,
                                            caret_flickers_suppressed,
                                            settlement.released_utterances,
                                            settlement.dropped_utterances,
                                            settlement.honest_notice,
                                            ledger,
                                            turn_replay,
                                        );
                                    }
                                    frame = post_frame;
                                }
                                if let Ok(post_controls) = self.driver.focused_controls().await {
                                    controls = post_controls;
                                }

                                if self.config.verify_step_done_with_decider {
                                    decider_calls += 1;
                                    let _ = self
                                        .decider
                                        .decide(&DecisionQuery::Noul {
                                            context: format!(
                                                "App: {} Epoch: {}",
                                                frame.active_app_name, frame.signature.epoch
                                            ),
                                            proposition: format!(
                                                "step {} succeeded",
                                                grounded_action.id
                                            ),
                                        })
                                        .await;
                                }
                                ledger.settle_verify_us += elapsed_us(t_settle);

                                if step_num >= self.config.max_steps {
                                    break;
                                }
                            }
                            StepOutcome::DryRun(summary) => {
                                let _ = self.voice_guard.settle(ActionSettlement::Succeeded);
                                return self.finish_report(
                                    &input.utterance,
                                    TurnOutcome::DryRun { summary },
                                    planner_calls,
                                    decider_calls,
                                    steps_executed,
                                    masked_password_boxes,
                                    caret_flickers_suppressed,
                                    Vec::new(),
                                    0,
                                    None,
                                    ledger,
                                    turn_replay,
                                );
                            }
                            StepOutcome::Guided(summary) => {
                                let _ = self.voice_guard.settle(ActionSettlement::Succeeded);
                                return self.finish_report(
                                    &input.utterance,
                                    TurnOutcome::Guided { summary },
                                    planner_calls,
                                    decider_calls,
                                    steps_executed,
                                    masked_password_boxes,
                                    caret_flickers_suppressed,
                                    Vec::new(),
                                    0,
                                    None,
                                    ledger,
                                    turn_replay,
                                );
                            }
                            StepOutcome::AwaitingApproval {
                                action_id,
                                challenge,
                            } => {
                                self.voice_guard.enter_approval_wait();
                                return self.finish_report(
                                    &input.utterance,
                                    TurnOutcome::AwaitingApproval {
                                        action_id,
                                        challenge,
                                    },
                                    planner_calls,
                                    decider_calls,
                                    steps_executed,
                                    masked_password_boxes,
                                    caret_flickers_suppressed,
                                    Vec::new(),
                                    0,
                                    None,
                                    ledger,
                                    turn_replay,
                                );
                            }
                            StepOutcome::Blocked(reason) => {
                                let settlement = self
                                    .voice_guard
                                    .settle_detailed(ActionSettlement::Denied, Some(&reason));
                                return self.finish_report(
                                    &input.utterance,
                                    TurnOutcome::Blocked { reason },
                                    planner_calls,
                                    decider_calls,
                                    steps_executed,
                                    masked_password_boxes,
                                    caret_flickers_suppressed,
                                    settlement.released_utterances,
                                    settlement.dropped_utterances,
                                    settlement.honest_notice,
                                    ledger,
                                    turn_replay,
                                );
                            }
                            StepOutcome::Failed(reason) => {
                                let settlement = self
                                    .voice_guard
                                    .settle_detailed(ActionSettlement::Failed, Some(&reason));
                                return self.finish_report(
                                    &input.utterance,
                                    TurnOutcome::Failed { reason },
                                    planner_calls,
                                    decider_calls,
                                    steps_executed,
                                    masked_password_boxes,
                                    caret_flickers_suppressed,
                                    settlement.released_utterances,
                                    settlement.dropped_utterances,
                                    settlement.honest_notice,
                                    ledger,
                                    turn_replay,
                                );
                            }
                        }
                    }
                    PlannerStreamEvent::ReasoningDelta(_)
                    | PlannerStreamEvent::EncryptedReasoning(_)
                    | PlannerStreamEvent::Usage(_) => {}
                }
            }

            if emitted_in_round == 0 || !planner_done_needs_more {
                break;
            }
        }

        if step_num >= self.config.max_steps {
            let settlement = self
                .voice_guard
                .settle_detailed(ActionSettlement::Failed, Some("max_steps limit reached"));
            return self.finish_report(
                &input.utterance,
                TurnOutcome::MaxStepsReached {
                    max_steps: self.config.max_steps,
                },
                planner_calls,
                decider_calls,
                steps_executed,
                masked_password_boxes,
                caret_flickers_suppressed,
                settlement.released_utterances,
                settlement.dropped_utterances,
                settlement.honest_notice,
                ledger,
                turn_replay,
            );
        }

        // Cache proven multi-step AX sequence into Semantic AX Recipe store!
        if !proven_steps.is_empty() && !input.dry_run && !input.guide_only {
            self.recipe_store
                .record_proven(&initial_app, &input.utterance, proven_steps, now_ms);
        }

        let settlement = self
            .voice_guard
            .settle_detailed(ActionSettlement::Succeeded, None);
        self.finish_report(
            &input.utterance,
            TurnOutcome::Completed,
            planner_calls,
            decider_calls,
            steps_executed,
            masked_password_boxes,
            caret_flickers_suppressed,
            settlement.released_utterances,
            settlement.dropped_utterances,
            settlement.honest_notice,
            ledger,
            turn_replay,
        )
    }

    async fn check_preemption(&mut self, mouse_samples: &[(Point, u64)]) -> Option<(String, u64)> {
        for &(pt, ts) in mouse_samples {
            if let Some(disp) = self.motion_ring.record_physical(pt, ts) {
                return Some((
                    format!("MotionRing physical mouse takeover ({disp} px)"),
                    400,
                ));
            }
        }
        match self.driver.poll_preemption().await {
            Some(PreemptionSignal::PhysicalMouseTakeover {
                displacement_px,
                latency_us,
            }) => Some((
                format!("Physical mouse takeover ({displacement_px} px)"),
                latency_us,
            )),
            Some(PreemptionSignal::DoubleEscape { latency_us }) => {
                Some(("Esc×2 hardware preemption".to_owned(), latency_us))
            }
            Some(PreemptionSignal::TripleClap { latency_us }) => {
                Some(("Triple-clap acoustic emergency stop".to_owned(), latency_us))
            }
            None => None,
        }
    }

    async fn ground_action_if_needed(
        &mut self,
        action: &Action,
        frame: &CapturedFrame,
        controls: &[ControlNode],
    ) -> Result<(Action, Option<ControlNode>, String), GroundingError> {
        let Some(target) = &action.target else {
            return Ok((action.clone(), None, "Direct (No Target)".to_owned()));
        };

        // Never attempt grounding on a target already marked as password field; let SafetyGate
        // classify it as HardForbidden.
        if target.is_password_field {
            return Ok((action.clone(), None, "Password Target (L0 Gate)".to_owned()));
        }

        // If the action has a label or bounds hint and we have controls (or normalized coords),
        // run the 3-Tier Grounding Funnel (enforcing negation parity + 4% snap + TOCTOU!).
        let query = target.label.clone().unwrap_or_default();
        let pixel_hint = target.bounds.map(Rect::center);

        if query.is_empty() && pixel_hint.is_none() {
            return Ok((action.clone(), None, "Window Target".to_owned()));
        }

        // Check if action payload/tags carry a normalized 0..1000 coordinate hint.
        let req = GroundingRequest {
            query: query.clone(),
            preferred_role: None,
            pixel_hint,
            normalized_point: None,
            normalized_box_2d: None,
            expected_bounds: target.bounds,
            expected_window_id: if target.window_id.is_empty()
                || target.window_id == "win-active"
                || target.window_id == "win-desktop"
            {
                None
            } else {
                Some(target.window_id.clone())
            },
        };

        // Only require grounding resolution for spatial/control actions (Click/DoubleClick/RightClick/TypeText/Send/Delete/Pay).
        let needs_control = matches!(
            action.kind,
            ActionKind::Click
                | ActionKind::DoubleClick
                | ActionKind::RightClick
                | ActionKind::TypeText
                | ActionKind::Send
                | ActionKind::Delete
                | ActionKind::Pay
        );
        if !needs_control {
            return Ok((action.clone(), None, "Direct Non-Spatial".to_owned()));
        }

        match self
            .grounding
            .resolve(&req, frame, controls, self.decider.as_ref())
            .await
        {
            Ok(res) => {
                let mut grounded = action.clone();
                let mut merged_target = res.target;
                if merged_target.domain.is_none() {
                    merged_target.domain.clone_from(&target.domain);
                }
                if !target.app_name.is_empty()
                    && target.app_name != "Desktop"
                    && target.app_name != frame.active_app_name
                {
                    merged_target.app_name.clone_from(&target.app_name);
                }
                grounded.target = Some(merged_target);
                Ok((grounded, res.matched_control, res.tier.label().to_owned()))
            }
            // If no controls are present on a minimal test frame and target already has explicit
            // bounds/app, pass through to SafetyGate/ScopeGuard without blocking non-A11y tests.
            Err(GroundingError::NotFound(_)) if controls.is_empty() => {
                Ok((action.clone(), None, "Direct Target (No A11y)".to_owned()))
            }
            // Negation parity refusal, password exclusion, TOCTOU drift, or missing controls fail closed!
            Err(err) => Err(err),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn run_offline_grounding_fallback(
        &mut self,
        input: &TurnInput,
        scope: &ScopeGuard,
        frame: &CapturedFrame,
        controls: &[ControlNode],
        active_surface: ExecutionSurface,
        now_ms: u64,
        decider_calls: &mut usize,
        masked_password_boxes: u32,
        caret_flickers_suppressed: usize,
        mut ledger: LatencyLedger,
        mut turn_replay: Vec<TurnReplayRecord>,
    ) -> TurnReport {
        // Synthesize candidate action from command text & attempt Tier-0/Tier-1 grounding against A11y tree.
        let lower = input.utterance.to_ascii_lowercase();
        let stripped_target = lower
            .strip_prefix("click ")
            .or_else(|| lower.strip_prefix("press "))
            .or_else(|| lower.strip_prefix("tap "))
            .or_else(|| lower.strip_prefix("select "))
            .unwrap_or(&input.utterance)
            .trim()
            .to_owned();

        let t_gnd = Instant::now();
        let req = GroundingRequest::by_label(&stripped_target);
        let grounded = if controls.is_empty() {
            Err(GroundingError::NotFound(stripped_target.clone()))
        } else {
            self.grounding
                .resolve(&req, frame, controls, self.decider.as_ref())
                .await
        };
        ledger.grounding_us += elapsed_us(t_gnd);

        match grounded {
            Ok(res) => {
                if res.tier == GroundingTier::Tier1DeciderChoice {
                    *decider_calls += 1;
                }
                let action = Action {
                    id: format!("act-{}", &Uuid::new_v4().to_string()[..8]),
                    kind: infer_action_kind(&input.utterance),
                    target: Some(res.target),
                    payload: Some(input.utterance.clone()),
                    origin: Origin::User,
                    semantic_tags: infer_semantic_tags(&input.utterance),
                };
                let step_surface =
                    choose_execution_surface(active_surface, res.matched_control.as_ref());
                let step_out = self
                    .gate_and_execute_step(
                        &action,
                        scope,
                        frame,
                        res.matched_control.as_ref(),
                        res.tier.label(),
                        step_surface,
                        self.effective_dry_run(input.dry_run),
                        self.effective_guide_only(input.guide_only),
                        &input.speculative_completion_speech,
                        now_ms,
                        0,
                        &mut ledger,
                        &mut turn_replay,
                    )
                    .await;
                self.finalize_single_step_turn(
                    &input.utterance,
                    step_out,
                    None,
                    0,
                    *decider_calls,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    ledger,
                    turn_replay,
                )
            }
            Err(
                err @ (GroundingError::NegationParityRefused { .. }
                | GroundingError::PasswordControlForbidden(_)
                | GroundingError::StaleTargetDrifted { .. }),
            ) => self.finish_report(
                &input.utterance,
                TurnOutcome::Blocked {
                    reason: err.to_string(),
                },
                0,
                *decider_calls,
                0,
                masked_password_boxes,
                caret_flickers_suppressed,
                Vec::new(),
                0,
                None,
                ledger,
                turn_replay,
            ),
            Err(_) => {
                // Still run L0 SafetyGate & ScopeGuard on synthesized command so CLI `--dry-run`
                // and security verification work cleanly even without an LLM planner key,
                // while failing closed instead of sending an ungrounded spatial click with `bounds: None`.
                let kind = infer_action_kind(&input.utterance);
                let action = Action {
                    id: format!("act-{}", &Uuid::new_v4().to_string()[..8]),
                    kind,
                    target: Some(TargetRef {
                        window_id: frame.active_window_id.clone(),
                        app_name: frame.active_app_name.clone(),
                        domain: None,
                        control_id: None,
                        label: Some(input.utterance.clone()),
                        bounds: None,
                        is_password_field: lower.contains("password field"),
                    }),
                    payload: Some(input.utterance.clone()),
                    origin: Origin::User,
                    semantic_tags: infer_semantic_tags(&input.utterance),
                };
                let is_dry = self.effective_dry_run(input.dry_run);
                let is_guide = self.effective_guide_only(input.guide_only);
                if matches!(
                    kind,
                    ActionKind::Click | ActionKind::DoubleClick | ActionKind::RightClick
                ) && !is_dry
                    && !is_guide
                {
                    // Check SafetyGate/ScopeGuard first so HardForbidden/Consequential still surface properly.
                    if let Err(scope_err) = scope.check_action(&action) {
                        return self.finish_report(
                            &input.utterance,
                            TurnOutcome::Blocked {
                                reason: format!("scope violation: {scope_err}"),
                            },
                            0,
                            *decider_calls,
                            0,
                            masked_password_boxes,
                            caret_flickers_suppressed,
                            Vec::new(),
                            0,
                            None,
                            ledger,
                            turn_replay,
                        );
                    }
                    let decision = self
                        .safety_gate
                        .evaluate_with_config(&action, &self.config.safety_policy);
                    if decision.is_blocked() {
                        return self.finish_report(
                            &input.utterance,
                            TurnOutcome::Blocked {
                                reason: format!(
                                    "action blocked by L0 SafetyGate: {}",
                                    decision.reasons.join("; ")
                                ),
                            },
                            0,
                            *decider_calls,
                            0,
                            masked_password_boxes,
                            caret_flickers_suppressed,
                            Vec::new(),
                            0,
                            None,
                            ledger,
                            turn_replay,
                        );
                    }
                    return self.finish_report(
                        &input.utterance,
                        TurnOutcome::Blocked {
                            reason: format!(
                                "no planner configured and offline grounding could not resolve target '{stripped_target}' (refusing ungrounded click)"
                            ),
                        },
                        0,
                        *decider_calls,
                        0,
                        masked_password_boxes,
                        caret_flickers_suppressed,
                        Vec::new(),
                        0,
                        None,
                        ledger,
                        turn_replay,
                    );
                }

                let step_out = self
                    .gate_and_execute_step(
                        &action,
                        scope,
                        frame,
                        None,
                        "Offline L0 Synthesis (No Planner Configured)",
                        active_surface,
                        is_dry,
                        is_guide,
                        &input.speculative_completion_speech,
                        now_ms,
                        0,
                        &mut ledger,
                        &mut turn_replay,
                    )
                    .await;
                self.finalize_single_step_turn(
                    &input.utterance,
                    step_out,
                    None,
                    0,
                    *decider_calls,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    ledger,
                    turn_replay,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn gate_and_execute_step(
        &mut self,
        action: &Action,
        scope: &ScopeGuard,
        frame: &CapturedFrame,
        matched_control: Option<&ControlNode>,
        grounding_tier: &str,
        surface: ExecutionSurface,
        dry_run: bool,
        guide_only: bool,
        speculative_speech: &[String],
        now_ms: u64,
        step_index: usize,
        ledger: &mut LatencyLedger,
        turn_replay: &mut Vec<TurnReplayRecord>,
    ) -> StepOutcome {
        self.voice_guard.begin_action();
        for s in speculative_speech {
            let _ = self.voice_guard.submit_utterance(s.clone());
        }
        let outcome = self
            .gate_and_execute_step_within_turn(
                action,
                scope,
                frame,
                matched_control,
                grounding_tier,
                surface,
                dry_run,
                guide_only,
                now_ms,
                step_index,
                ledger,
                turn_replay,
            )
            .await;

        if matches!(outcome, StepOutcome::AwaitingApproval { .. }) {
            self.voice_guard.enter_approval_wait();
        }
        outcome
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn gate_and_execute_step_within_turn(
        &mut self,
        action: &Action,
        scope: &ScopeGuard,
        frame: &CapturedFrame,
        matched_control: Option<&ControlNode>,
        grounding_tier: &str,
        surface: ExecutionSurface,
        dry_run: bool,
        guide_only: bool,
        now_ms: u64,
        step_index: usize,
        ledger: &mut LatencyLedger,
        turn_replay: &mut Vec<TurnReplayRecord>,
    ) -> StepOutcome {
        // === STAGE 11: ScopeGuard + L0 SafetyGate ===
        let t_safety = Instant::now();
        if let Err(scope_err) = scope.check_action(action) {
            ledger.safety_gate_us += elapsed_us(t_safety);
            let reason = format!("scope violation: {scope_err}");
            self.record_replay_step(
                step_index,
                frame,
                action,
                surface,
                grounding_tier,
                RiskTier::Consequential,
                &reason,
                "Blocked (ScopeGuard)",
                now_ms,
                ledger,
                turn_replay,
            );
            return StepOutcome::Blocked(reason);
        }

        // Check RecursiveShareAnalyzer before executing any input action (blocks nested
        // Zoom/Meet/OBS/VNC spoofed UI buttons).
        if let RecursiveShareVerdict::Blocked { reason, .. } =
            self.check_recursive_share(action, frame)
        {
            ledger.safety_gate_us += elapsed_us(t_safety);
            let full_reason = format!("action blocked by RecursiveShareAnalyzer: {reason}");
            self.record_replay_step(
                step_index,
                frame,
                action,
                surface,
                grounding_tier,
                RiskTier::HardForbidden,
                &full_reason,
                "Blocked (RecursiveShare)",
                now_ms,
                ledger,
                turn_replay,
            );
            return StepOutcome::Blocked(full_reason);
        }

        let decision = self
            .safety_gate
            .evaluate_with_config(action, &self.config.safety_policy);
        let sensitive_decision = self.evaluate_sensitive_surface(Some(action), frame);
        let requires_human_approval =
            decision.requires_human_approval || sensitive_decision.requires_hard_confirmation();
        ledger.safety_gate_us += elapsed_us(t_safety);

        self.runtime.publish(BrokerStreamEvent::Session {
            event: SessionEvent::ActionProposed {
                session_id: self.session_id.clone(),
                action: action.clone(),
                risk_tier: decision.risk_tier,
                timestamp_ms: now_ms,
            },
        });
        self.runtime.publish(BrokerStreamEvent::SafetyVerdict {
            action_id: action.id.clone(),
            risk_tier: decision.risk_tier,
            allowed: !decision.is_blocked(),
            requires_human_approval,
            reasons: decision.reasons.clone(),
            timestamp_ms: now_ms,
        });

        if decision.is_blocked() {
            let reason = format!(
                "action blocked by L0 SafetyGate: {}",
                decision.reasons.join("; ")
            );
            self.record_replay_step(
                step_index,
                frame,
                action,
                surface,
                grounding_tier,
                decision.risk_tier,
                &reason,
                "Blocked (L0 SafetyGate)",
                now_ms,
                ledger,
                turn_replay,
            );
            return StepOutcome::Blocked(reason);
        }

        if dry_run {
            let summary = format!(
                "dry-run: {:?} ({:?}, {})",
                action.kind, decision.risk_tier, grounding_tier
            );
            self.record_replay_step(
                step_index,
                frame,
                action,
                surface,
                grounding_tier,
                decision.risk_tier,
                &summary,
                "DryRun",
                now_ms,
                ledger,
                turn_replay,
            );
            return StepOutcome::DryRun(summary);
        }

        if guide_only || self.config.mode == Mode::Observe {
            let target_bounds = action
                .target
                .as_ref()
                .and_then(|t| t.bounds)
                .or_else(|| matched_control.map(|c| c.bounds));
            let primitives = build_hud_primitives(action, target_bounds);
            let island = DynamicIslandState {
                mode: self.config.mode,
                surface,
                status_text: format!("Guide HUD · {:?}", action.kind),
                voice_active: true,
                waveform_bars: vec![22, 46, 68, 52, 34, 58, 40, 20],
                preemption_hint: "Esc×2 <5ms".to_owned(),
            };
            let _ = self.present_island_and_primitives(primitives, island, now_ms);
            let summary = format!("guide-hud highlighted {:?} ({grounding_tier})", action.kind);
            self.record_replay_step(
                step_index,
                frame,
                action,
                surface,
                grounding_tier,
                decision.risk_tier,
                &summary,
                "Guided (HUD Only)",
                now_ms,
                ledger,
                turn_replay,
            );
            return StepOutcome::Guided(summary);
        }

        // === STAGE 12: Isolated Approval Challenge + TOCTOU Verification ===
        let mut _sealed_approval: Option<ReviewApproval> = None;
        if requires_human_approval {
            let t_appr = Instant::now();
            let challenge = build_approval_challenge(action, frame, now_ms);
            self.voice_guard.enter_approval_wait();

            let Some(provider) = self.approval_provider.clone() else {
                // Register in BrokerRuntimeState so `POST /v1/approvals/attest` can verify and
                // execute the waiting action once the human physically confirms.
                self.runtime
                    .register_pending_approval(challenge.clone(), action.clone());
                self.runtime.publish(BrokerStreamEvent::Session {
                    event: SessionEvent::ApprovalRequested {
                        session_id: self.session_id.clone(),
                        action_id: action.id.clone(),
                        nonce: challenge.nonce.clone(),
                        timestamp_ms: now_ms,
                    },
                });
                ledger.approval_us += elapsed_us(t_appr);
                self.record_replay_step(
                    step_index,
                    frame,
                    action,
                    surface,
                    grounding_tier,
                    decision.risk_tier,
                    "Awaiting physical confirmation in isolated symbiosis-approval pill",
                    "AwaitingApproval",
                    now_ms,
                    ledger,
                    turn_replay,
                );
                return StepOutcome::AwaitingApproval {
                    action_id: action.id.clone(),
                    challenge: Box::new(challenge),
                };
            };

            self.runtime.publish(BrokerStreamEvent::Session {
                event: SessionEvent::ApprovalRequested {
                    session_id: self.session_id.clone(),
                    action_id: action.id.clone(),
                    nonce: challenge.nonce.clone(),
                    timestamp_ms: now_ms,
                },
            });

            let delivery = match provider.request_approval(&challenge, now_ms).await {
                Ok(d) => d,
                Err(err) if provider.should_queue_pending_on_error(&err) => {
                    tracing::warn!(
                        action_id = %action.id,
                        error = %err,
                        "isolated native approval UI unavailable; queueing challenge in BrokerRuntimeState pending approvals"
                    );
                    self.runtime
                        .register_pending_approval(challenge.clone(), action.clone());
                    ledger.approval_us += elapsed_us(t_appr);
                    self.record_replay_step(
                        step_index,
                        frame,
                        action,
                        surface,
                        grounding_tier,
                        decision.risk_tier,
                        "Awaiting physical confirmation in isolated symbiosis-approval pill",
                        "AwaitingApproval",
                        now_ms,
                        ledger,
                        turn_replay,
                    );
                    return StepOutcome::AwaitingApproval {
                        action_id: action.id.clone(),
                        challenge: Box::new(challenge),
                    };
                }
                Err(err) => {
                    ledger.approval_us += elapsed_us(t_appr);
                    let reason = format!("isolated approval failed: {err}");
                    self.record_replay_step(
                        step_index,
                        frame,
                        action,
                        surface,
                        grounding_tier,
                        decision.risk_tier,
                        &reason,
                        "ApprovalDenied",
                        now_ms,
                        ledger,
                        turn_replay,
                    );
                    return StepOutcome::Blocked(reason);
                }
            };

            // Capture FRESH post-approval desktop state to enforce TOCTOU anti-swap check!
            let fresh_frame = match self.driver.capture_frame().await {
                Ok(f) => f,
                Err(err) => {
                    ledger.approval_us += elapsed_us(t_appr);
                    return StepOutcome::Failed(format!("TOCTOU recapture failed: {err}"));
                }
            };
            let fresh_controls = self.driver.focused_controls().await.unwrap_or_default();
            let current_bounds =
                resolve_fresh_bounds(action, &fresh_controls, challenge.target_bounds);
            let pixel_diff_ratio = delivery
                .pixel_diff_ratio_override
                .unwrap_or_else(|| compute_toctou_pixel_diff_ratio(&fresh_frame, &challenge));
            let verify_now_ms = delivery
                .envelope
                .attestation
                .decided_at_ms
                .max(now_ms.saturating_add(10));
            let toctou = ToctouSnapshot {
                current_window_id: fresh_frame.active_window_id.clone(),
                current_bounds,
                pixel_diff_ratio,
                captured_at_ms: verify_now_ms,
            };

            let sealed = match verify_signed_envelope(
                &self.approval_authority,
                &delivery.secret,
                &challenge,
                &delivery.envelope,
                &toctou,
                verify_now_ms,
            ) {
                Ok(token) => token,
                Err(err) => {
                    ledger.approval_us += elapsed_us(t_appr);
                    let reason = format!("approval/TOCTOU verification rejected: {err}");
                    self.record_replay_step(
                        step_index,
                        &fresh_frame,
                        action,
                        surface,
                        grounding_tier,
                        decision.risk_tier,
                        &reason,
                        "ToctouRejected",
                        verify_now_ms,
                        ledger,
                        turn_replay,
                    );
                    return StepOutcome::Blocked(reason);
                }
            };
            ledger.approval_us += elapsed_us(t_appr);
            _sealed_approval = Some(sealed);
        }

        // Anti-double-submit CommitGuard check
        let t_commit = Instant::now();
        if let Err(commit_err) = self.commit_guard.check_and_record(action, now_ms) {
            ledger.safety_gate_us += elapsed_us(t_commit);
            let reason = format!("commit guard blocked duplicate submit: {commit_err}");
            self.record_replay_step(
                step_index,
                frame,
                action,
                surface,
                grounding_tier,
                decision.risk_tier,
                &reason,
                "Blocked (CommitGuard)",
                now_ms,
                ledger,
                turn_replay,
            );
            return StepOutcome::Blocked(reason);
        }
        ledger.safety_gate_us += elapsed_us(t_commit);

        // === STAGE 13: Foreground-First / Best-Effort BG Execution + Live HUD Scene ===
        // Arm physical mouse-takeover preemption ONLY for Stage 3 OS input execution (with a
        // fresh cursor baseline snapshot) so slow planner I/O never false-preempts the turn!
        let _exec_preempt_guard = ExecutionPreemptionGuard::arm(Arc::clone(&self.driver));
        let t_exec = Instant::now();
        let target_bounds = action
            .target
            .as_ref()
            .and_then(|t| t.bounds)
            .or_else(|| matched_control.map(|c| c.bounds));
        let primitives = build_hud_primitives(action, target_bounds);
        let island = DynamicIslandState {
            mode: self.config.mode,
            surface,
            status_text: format!("Executing · {:?}", action.kind),
            voice_active: true,
            waveform_bars: vec![28, 60, 82, 64, 42, 70, 52, 24],
            preemption_hint: "Esc×2 <5ms".to_owned(),
        };
        let _ = self.present_island_and_primitives(primitives, island, now_ms);

        let mut exec_action = action.clone();
        if surface == ExecutionSurface::BackgroundBestEffort
            && !exec_action
                .semantic_tags
                .iter()
                .any(|t| t == "background_best_effort")
        {
            exec_action
                .semantic_tags
                .push("background_best_effort".to_owned());
        }

        let driver_res = self.driver.execute(&exec_action).await;
        let exec_elapsed_us = elapsed_us(t_exec);
        ledger.execution_us += exec_elapsed_us;
        let target_desc = exec_action
            .target
            .as_ref()
            .and_then(|t| t.label.as_deref())
            .or(exec_action.payload.as_deref())
            .unwrap_or("");

        match driver_res {
            Ok(()) => {
                self.runtime.log_session(
                    "INFO",
                    "exec",
                    &format!(
                        "action={:?} target=\"{target_desc}\" risk={:?} status=ok exec_ms={:.1}",
                        exec_action.kind,
                        decision.risk_tier,
                        us_to_ms_f64(exec_elapsed_us)
                    ),
                );
                self.runtime.publish(BrokerStreamEvent::Session {
                    event: SessionEvent::ActionExecuted {
                        session_id: self.session_id.clone(),
                        action_id: exec_action.id.clone(),
                        succeeded: true,
                        timestamp_ms: now_ms,
                    },
                });
                self.record_replay_step(
                    step_index,
                    frame,
                    &exec_action,
                    surface,
                    grounding_tier,
                    decision.risk_tier,
                    "Executed",
                    if surface == ExecutionSurface::BackgroundBestEffort {
                        "Executed (BG Bonus)"
                    } else {
                        "Executed"
                    },
                    now_ms,
                    ledger,
                    turn_replay,
                );
                StepOutcome::Executed
            }
            Err(err) => {
                self.runtime.log_session(
                    "ERROR",
                    "exec",
                    &format!(
                        "action={:?} target=\"{target_desc}\" risk={:?} status=error exec_ms={:.1} error=\"{err}\"",
                        exec_action.kind,
                        decision.risk_tier,
                        us_to_ms_f64(exec_elapsed_us)
                    ),
                );
                self.runtime.publish(BrokerStreamEvent::Session {
                    event: SessionEvent::ActionExecuted {
                        session_id: self.session_id.clone(),
                        action_id: exec_action.id.clone(),
                        succeeded: false,
                        timestamp_ms: now_ms,
                    },
                });
                let reason = format!("OS execution failed: {err}");
                self.record_replay_step(
                    step_index,
                    frame,
                    &exec_action,
                    surface,
                    grounding_tier,
                    decision.risk_tier,
                    &reason,
                    "Failed",
                    now_ms,
                    ledger,
                    turn_replay,
                );
                StepOutcome::Failed(reason)
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn finalize_single_step_turn(
        &mut self,
        utterance: &str,
        step_outcome: StepOutcome,
        instant_rule: Option<String>,
        planner_calls: usize,
        decider_calls: usize,
        masked_password_boxes: u32,
        caret_flickers_suppressed: usize,
        ledger: LatencyLedger,
        turn_replay: Vec<TurnReplayRecord>,
    ) -> TurnReport {
        match step_outcome {
            StepOutcome::Executed => {
                let settlement = self
                    .voice_guard
                    .settle_detailed(ActionSettlement::Succeeded, None);
                let outcome = match instant_rule {
                    Some(rule) => TurnOutcome::InstantCompleted { rule },
                    None => TurnOutcome::Completed,
                };
                self.finish_report(
                    utterance,
                    outcome,
                    planner_calls,
                    decider_calls,
                    1,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    settlement.released_utterances,
                    settlement.dropped_utterances,
                    settlement.honest_notice,
                    ledger,
                    turn_replay,
                )
            }
            StepOutcome::DryRun(summary) => {
                let _ = self.voice_guard.settle(ActionSettlement::Succeeded);
                self.finish_report(
                    utterance,
                    TurnOutcome::DryRun { summary },
                    planner_calls,
                    decider_calls,
                    0,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    Vec::new(),
                    0,
                    None,
                    ledger,
                    turn_replay,
                )
            }
            StepOutcome::Guided(summary) => {
                let _ = self.voice_guard.settle(ActionSettlement::Succeeded);
                self.finish_report(
                    utterance,
                    TurnOutcome::Guided { summary },
                    planner_calls,
                    decider_calls,
                    0,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    Vec::new(),
                    0,
                    None,
                    ledger,
                    turn_replay,
                )
            }
            StepOutcome::AwaitingApproval {
                action_id,
                challenge,
            } => self.finish_report(
                utterance,
                TurnOutcome::AwaitingApproval {
                    action_id,
                    challenge,
                },
                planner_calls,
                decider_calls,
                0,
                masked_password_boxes,
                caret_flickers_suppressed,
                Vec::new(),
                0,
                None,
                ledger,
                turn_replay,
            ),
            StepOutcome::Blocked(reason) => {
                let settlement = self
                    .voice_guard
                    .settle_detailed(ActionSettlement::Denied, Some(&reason));
                self.finish_report(
                    utterance,
                    TurnOutcome::Blocked { reason },
                    planner_calls,
                    decider_calls,
                    0,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    settlement.released_utterances,
                    settlement.dropped_utterances,
                    settlement.honest_notice,
                    ledger,
                    turn_replay,
                )
            }
            StepOutcome::Failed(reason) => {
                let settlement = self
                    .voice_guard
                    .settle_detailed(ActionSettlement::Failed, Some(&reason));
                self.finish_report(
                    utterance,
                    TurnOutcome::Failed { reason },
                    planner_calls,
                    decider_calls,
                    0,
                    masked_password_boxes,
                    caret_flickers_suppressed,
                    settlement.released_utterances,
                    settlement.dropped_utterances,
                    settlement.honest_notice,
                    ledger,
                    turn_replay,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_replay_step(
        &mut self,
        step_index: usize,
        frame: &CapturedFrame,
        action: &Action,
        surface: ExecutionSurface,
        grounding_tier: &str,
        risk_tier: RiskTier,
        safety_verdict: &str,
        status: &str,
        timestamp_ms: u64,
        ledger: &LatencyLedger,
        turn_replay: &mut Vec<TurnReplayRecord>,
    ) {
        let app_name = action
            .target
            .as_ref()
            .map_or_else(|| frame.active_app_name.clone(), |t| t.app_name.clone());
        let label = action
            .target
            .as_ref()
            .and_then(|t| t.label.as_deref())
            .or(action.payload.as_deref())
            .unwrap_or("");
        let raw_summary = if label.is_empty() {
            format!("{:?}", action.kind)
        } else {
            format!("{:?}: {label}", action.kind)
        };
        let action_summary = self.privacy_redactor.redact(&raw_summary).redacted_text;
        let redacted_verdict = self.privacy_redactor.redact(safety_verdict).redacted_text;
        let record = TurnReplayRecord {
            step_index,
            epoch: frame.signature.epoch,
            timestamp_ms,
            app_name,
            surface,
            action_id: action.id.clone(),
            action_summary,
            grounding_tier: grounding_tier.to_owned(),
            risk_tier,
            safety_verdict: redacted_verdict,
            masked_password_boxes: u32::try_from(frame.blackout_rects.len()).unwrap_or(u32::MAX),
            status: status.to_owned(),
            caret_flicker_suppressed: false,
            latency: ledger.clone(),
        };
        turn_replay.push(record.clone());
        self.runtime.record_replay_step(symbiosis_api::ReplayStep {
            epoch: record.epoch,
            action_id: record.action_id.clone(),
            timestamp_ms: record.timestamp_ms,
            app: record.app_name.clone(),
            surface: record.surface,
            action_summary: record.action_summary.clone(),
            grounding_tier: record.grounding_tier.clone(),
            risk_tier: record.risk_tier,
            safety_verdict: record.safety_verdict.clone(),
            masked_password_boxes: record.masked_password_boxes,
            status: record.status.clone(),
            latency: record.latency.to_api_breakdown(),
        });
        if self.replay_timeline.len() >= MAX_ORCHESTRATOR_REPLAY_RECORDS {
            let overflow = self.replay_timeline.len() - MAX_ORCHESTRATOR_REPLAY_RECORDS + 1;
            self.replay_timeline.drain(..overflow);
        }
        self.replay_timeline.push(record);
    }

    fn evaluate_sensitive_surface(
        &self,
        action: Option<&Action>,
        frame: &CapturedFrame,
    ) -> symbiosis_policy::SensitiveSiteDecision {
        if let Some(act) = action
            && let Some(target) = &act.target
        {
            let target_decision = self.sensitive_site_guard.evaluate_target(target);
            if target_decision.requires_hard_confirmation() {
                return target_decision;
            }
        }
        self.sensitive_site_guard
            .evaluate(None, Some(&frame.active_app_name))
    }

    fn check_recursive_share(
        &self,
        action: &Action,
        frame: &CapturedFrame,
    ) -> RecursiveShareVerdict {
        let mut active_surfaces = Vec::new();
        if let Some(kind) = self.recursive_share.classify_surface(
            &frame.active_app_name,
            &frame.active_app_name,
            action.target.as_ref().and_then(|t| t.domain.as_deref()),
        ) {
            active_surfaces.push(SharedSurface {
                window_id: frame.active_window_id.clone(),
                app_name: frame.active_app_name.clone(),
                window_title: frame.active_app_name.clone(),
                domain: action.target.as_ref().and_then(|t| t.domain.clone()),
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: frame.signature.width.max(1),
                    height: frame.signature.height.max(1),
                },
                kind,
            });
        }
        self.recursive_share
            .analyze_action(action, &active_surfaces)
    }

    fn present_island_and_primitives(
        &mut self,
        primitives: Vec<HudPrimitive>,
        island: DynamicIslandState,
        timestamp_ms: u64,
    ) -> Result<(), symbiosis_overlay::OverlayError> {
        let theme = self.runtime.theme();
        let scene = HudScene::new(primitives)
            .with_theme(theme)
            .with_dynamic_island(Some(island.clone()));
        self.overlay.present(&scene)?;
        self.runtime.publish(BrokerStreamEvent::IslandUpdated {
            island,
            timestamp_ms,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn finish_report(
        &mut self,
        utterance: &str,
        outcome: TurnOutcome,
        planner_calls: usize,
        decider_calls: usize,
        steps_executed: usize,
        masked_password_boxes: u32,
        caret_flickers_suppressed: usize,
        released_speech: Vec<String>,
        dropped_speech_count: usize,
        honest_voice_notice: Option<String>,
        latency: LatencyLedger,
        mut replay: Vec<TurnReplayRecord>,
    ) -> TurnReport {
        // Ensure EVERY turn — including failed planner turns, early blocks, preemptions,
        // and zero-action responses — records a clear redacted step in `/v1/replay` so no
        // epoch ever silently vanishes.
        if replay.is_empty() && !utterance.trim().is_empty() {
            let (status, verdict, risk_tier) = match &outcome {
                TurnOutcome::Completed => (
                    "Completed (No Actions)".to_owned(),
                    "Planner completed without emitting OS actions".to_owned(),
                    RiskTier::ReadOnly,
                ),
                TurnOutcome::InstantCompleted { rule } => (
                    "Executed".to_owned(),
                    format!("Instant Tier-0 ({rule})"),
                    RiskTier::Standard,
                ),
                TurnOutcome::Blocked { reason } => (
                    "Blocked".to_owned(),
                    reason.clone(),
                    RiskTier::HardForbidden,
                ),
                TurnOutcome::Preempted { reason, .. } => {
                    ("Preempted".to_owned(), reason.clone(), RiskTier::ReadOnly)
                }
                TurnOutcome::Failed { reason } => {
                    ("Failed".to_owned(), reason.clone(), RiskTier::Standard)
                }
                other => (
                    format!("{other:?}"),
                    "Turn settled".to_owned(),
                    RiskTier::Standard,
                ),
            };
            let ts = unix_now_ms();
            let redacted_utt = self.privacy_redactor.redact(utterance).redacted_text;
            let redacted_verdict = self.privacy_redactor.redact(&verdict).redacted_text;
            let next_epoch = u64::try_from(self.replay_timeline.len() + 1).unwrap_or(1);
            let record = TurnReplayRecord {
                step_index: 0,
                epoch: next_epoch,
                timestamp_ms: ts,
                app_name: "Desktop".to_owned(),
                surface: self.config.surface,
                action_id: format!("turn-{}", &Uuid::new_v4().to_string()[..8]),
                action_summary: format!("Turn: {redacted_utt}"),
                grounding_tier: if planner_calls > 0 {
                    "Streaming Planner".to_owned()
                } else {
                    "Orchestrator Turn".to_owned()
                },
                risk_tier,
                safety_verdict: redacted_verdict,
                masked_password_boxes,
                status,
                caret_flicker_suppressed: false,
                latency: latency.clone(),
            };
            self.runtime.record_replay_step(symbiosis_api::ReplayStep {
                epoch: record.epoch,
                action_id: record.action_id.clone(),
                timestamp_ms: record.timestamp_ms,
                app: record.app_name.clone(),
                surface: record.surface,
                action_summary: record.action_summary.clone(),
                grounding_tier: record.grounding_tier.clone(),
                risk_tier: record.risk_tier,
                safety_verdict: record.safety_verdict.clone(),
                masked_password_boxes: record.masked_password_boxes,
                status: record.status.clone(),
                latency: record.latency.to_api_breakdown(),
            });
            if self.replay_timeline.len() >= MAX_ORCHESTRATOR_REPLAY_RECORDS {
                let overflow = self.replay_timeline.len() - MAX_ORCHESTRATOR_REPLAY_RECORDS + 1;
                self.replay_timeline.drain(..overflow);
            }
            self.replay_timeline.push(record.clone());
            replay.push(record);
        }

        self.runtime.log_session(
            if matches!(outcome, TurnOutcome::Failed { .. }) {
                "ERROR"
            } else if matches!(outcome, TurnOutcome::Blocked { .. } | TurnOutcome::Preempted { .. }) {
                "WARN"
            } else {
                "INFO"
            },
            "turn.done",
            &format!(
                "outcome={:?} steps={} planner_calls={} total_ms={:.1} capture_ms={:.1} planner_ms={:.1} exec_ms={:.1}",
                outcome,
                steps_executed,
                planner_calls,
                latency.total_ms(),
                us_to_ms_f64(latency.capture_us + latency.a11y_fetch_us),
                us_to_ms_f64(latency.decider_directed_us + latency.planner_stream_us),
                us_to_ms_f64(latency.execution_us),
            ),
        );

        TurnReport {
            session_id: self.session_id.clone(),
            utterance: utterance.to_owned(),
            mode: self.config.mode,
            outcome,
            planner_calls,
            decider_calls,
            steps_executed,
            masked_password_boxes,
            caret_flickers_suppressed,
            released_speech,
            dropped_speech_count,
            honest_voice_notice,
            latency,
            replay,
        }
    }
}

fn synthetic_instant_frame(now_ms: u64, action: &Action) -> CapturedFrame {
    let (win_id, app_name) = action.target.as_ref().map_or_else(
        || ("win-active".to_owned(), "Desktop".to_owned()),
        |t| (t.window_id.clone(), t.app_name.clone()),
    );
    CapturedFrame {
        signature: symbiosis_protocol::FrameSignature {
            epoch: 0,
            width: 1920,
            height: 1080,
            pixel_hash: "tier0-no-capture".to_owned(),
            dirty_rects: Vec::new(),
            captured_at_ms: now_ms,
        },
        blackout_rects: Vec::new(),
        active_window_id: win_id,
        active_app_name: app_name,
        active_window_title: String::new(),
        monitor_name: None,
        monitor_bounds: None,
        visible_windows: Vec::new(),
        all_visible_windows: Vec::new(),
    }
}

fn is_missing_app_launch_error(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("could not find installed desktop application")
        || lower.contains("could not launch application")
        || lower.contains("could not find windows application")
}

enum StepOutcome {
    Executed,
    DryRun(String),
    Guided(String),
    AwaitingApproval {
        action_id: String,
        challenge: Box<ApprovalChallenge>,
    },
    Blocked(String),
    Failed(String),
}

/// RAII guard that arms ONLY `Esc x2` hardware preemption across planning/capture so the user
/// can always abort immediately without accidental mouse twitches during planner network I/O
/// aborting the turn.
struct EscapePreemptionGuard<D: DesktopDriver> {
    driver: Arc<D>,
}

impl<D: DesktopDriver> EscapePreemptionGuard<D> {
    fn arm(driver: Arc<D>) -> Self {
        driver.set_escape_preemption_armed(true);
        Self { driver }
    }
}

impl<D: DesktopDriver> Drop for EscapePreemptionGuard<D> {
    fn drop(&mut self) {
        self.driver.set_escape_preemption_armed(false);
    }
}

/// RAII guard that arms physical mouse-takeover preemption strictly during Stage 3 OS input
/// execution (taking a fresh cursor baseline right as execution begins) and restores
/// escape-only arming when execution finishes.
struct ExecutionPreemptionGuard<D: DesktopDriver> {
    driver: Arc<D>,
}

impl<D: DesktopDriver> ExecutionPreemptionGuard<D> {
    fn arm(driver: Arc<D>) -> Self {
        driver.set_preemption_armed(true);
        Self { driver }
    }
}

impl<D: DesktopDriver> Drop for ExecutionPreemptionGuard<D> {
    fn drop(&mut self) {
        self.driver.set_preemption_armed(false);
        self.driver.set_escape_preemption_armed(true);
    }
}

struct ArcDecider(Arc<dyn Decider>);

#[async_trait]
impl Decider for ArcDecider {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        self.0.decide_batch(queries).await
    }
}

/// Computes the conservative TOCTOU `pixel_diff_ratio` comparing `fresh_frame` against
/// `challenge`'s recorded window ID, `pixel_hash`, and `dirty_rects`.
///
/// Security invariant: NEVER returns a small passing ratio when `pixel_hash` changed
/// within the same window without proving dirty rects are disjoint from `target_bounds`.
pub(crate) fn compute_toctou_pixel_diff_ratio(
    fresh_frame: &CapturedFrame,
    challenge: &ApprovalChallenge,
) -> f32 {
    if fresh_frame.active_window_id != challenge.target_window_id {
        return 0.50;
    }
    if fresh_frame.signature.pixel_hash == challenge.frame_signature.pixel_hash {
        return 0.0;
    }
    if fresh_frame.signature.dirty_rects.is_empty() {
        return 0.25;
    }
    let overlaps_target = fresh_frame
        .signature
        .dirty_rects
        .iter()
        .any(|dirty| rects_intersect(dirty.bounds, challenge.target_bounds));
    if overlaps_target { 0.25 } else { 0.005 }
}

fn rects_intersect(a: Rect, b: Rect) -> bool {
    let a_right =
        a.x.saturating_add(i32::try_from(a.width).unwrap_or(i32::MAX));
    let a_bottom =
        a.y.saturating_add(i32::try_from(a.height).unwrap_or(i32::MAX));
    let b_right =
        b.x.saturating_add(i32::try_from(b.width).unwrap_or(i32::MAX));
    let b_bottom =
        b.y.saturating_add(i32::try_from(b.height).unwrap_or(i32::MAX));
    a.x < b_right && a_right > b.x && a.y < b_bottom && a_bottom > b.y
}

fn build_approval_challenge(
    action: &Action,
    frame: &CapturedFrame,
    now_ms: u64,
) -> ApprovalChallenge {
    let target_window_id = action
        .target
        .as_ref()
        .map_or_else(|| frame.active_window_id.clone(), |t| t.window_id.clone());
    let target_bounds = action
        .target
        .as_ref()
        .and_then(|t| t.bounds)
        .unwrap_or(Rect {
            x: 0,
            y: 0,
            width: 120,
            height: 36,
        });
    let raw_summary = format!(
        "{:?} {} {}",
        action.kind,
        action
            .target
            .as_ref()
            .and_then(|t| t.label.as_deref())
            .unwrap_or(""),
        action.payload.as_deref().unwrap_or("")
    )
    .trim()
    .to_owned();
    let redacted = PrivacyRedactor::new().redact(&raw_summary).redacted_text;
    let summary = sanitize_for_human_display(&redacted).escaped_display;

    ApprovalChallenge {
        nonce: ChallengeNonce::generate(),
        action_id: action.id.clone(),
        action_digest: CommitGuard::fingerprint(action),
        summary: summary.clone(),
        requires_scroll: summary.contains('\n') || summary.len() > 160,
        require_f8_2fa: action.kind == ActionKind::Pay,
        target_window_id,
        target_bounds,
        frame_signature: frame.signature.clone(),
        issued_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(30_000),
    }
}

pub(crate) fn resolve_fresh_bounds(
    action: &Action,
    fresh_controls: &[ControlNode],
    fallback: Rect,
) -> Rect {
    if let Some(target) = &action.target {
        if let Some(cid) = &target.control_id
            && let Some(node) = fresh_controls.iter().find(|c| &c.id == cid)
        {
            return node.bounds;
        }
        if let Some(label) = &target.label
            && let Some(node) = fresh_controls
                .iter()
                .find(|c| c.label.eq_ignore_ascii_case(label))
        {
            return node.bounds;
        }
    }
    fallback
}

fn choose_execution_surface(
    requested: ExecutionSurface,
    control: Option<&ControlNode>,
) -> ExecutionSurface {
    if requested == ExecutionSurface::BackgroundBestEffort
        && control.is_some_and(|c| {
            matches!(
                c.role,
                ControlRole::Button
                    | ControlRole::CheckBox
                    | ControlRole::MenuItem
                    | ControlRole::Tab
            )
        })
    {
        ExecutionSurface::BackgroundBestEffort
    } else {
        ExecutionSurface::ForegroundPrimary
    }
}

fn build_hud_primitives(action: &Action, bounds: Option<Rect>) -> Vec<HudPrimitive> {
    let accent = Color {
        r: 99,
        g: 102,
        b: 241,
        a: 230,
    };
    let mut prims = Vec::new();
    if let Some(rect) = bounds {
        prims.push(HudPrimitive::Box {
            bounds: rect,
            stroke: accent,
            stroke_width: 2,
        });
        prims.push(HudPrimitive::Beacon {
            center: rect.center(),
            radius: 14,
            pulse_phase_ms: 120,
        });
        if let Some(label) = action.target.as_ref().and_then(|t| t.label.as_deref()) {
            prims.push(HudPrimitive::Badge {
                anchor: Point {
                    x: rect.x,
                    y: rect.y.saturating_sub(24),
                },
                text: label.to_owned(),
                background: accent,
            });
        }
    }
    prims
}

fn build_observation_summary(
    frame: &CapturedFrame,
    controls: &[ControlNode],
    prior_context: &[String],
) -> String {
    let mut out = format!(
        "Window={} App={} Size={}x{} Epoch={} MaskedPasswordBoxes={}",
        frame.active_window_id,
        frame.active_app_name,
        frame.signature.width,
        frame.signature.height,
        frame.signature.epoch,
        frame.blackout_rects.len()
    );
    let visible: Vec<String> = controls
        .iter()
        .filter(|c| c.enabled && !c.is_password && c.role != ControlRole::PasswordField)
        .take(48)
        .enumerate()
        .map(|(i, c)| {
            format!(
                "#{} [{:?}] \"{}\" ({},{},{}x{})",
                i + 1,
                c.role,
                c.label,
                c.bounds.x,
                c.bounds.y,
                c.bounds.width,
                c.bounds.height
            )
        })
        .collect();
    if !visible.is_empty() {
        out.push_str("\nControls: ");
        out.push_str(&visible.join(", "));
    }
    if !prior_context.is_empty() {
        out.push_str("\nCompleted: ");
        out.push_str(&prior_context.join("; "));
    }
    out
}

fn infer_action_kind(utterance: &str) -> ActionKind {
    let lower = utterance.to_ascii_lowercase();
    if lower.contains("rm -rf")
        || lower.contains("curl ")
        || lower.contains("bash")
        || lower.contains("powershell")
        || lower.contains("sh -c")
        || lower.contains("rm${ifs}")
    {
        ActionKind::ShellCommand
    } else if lower.contains("pay") || lower.contains("wire") || lower.contains("checkout") {
        ActionKind::Pay
    } else if lower.contains("delete") || lower.contains("wipe") {
        ActionKind::Delete
    } else if lower.contains("send") || lower.contains("email") {
        ActionKind::Send
    } else if lower.contains("password")
        || lower.contains("keychain")
        || lower.contains("1password")
    {
        ActionKind::CredentialAccess
    } else if lower.contains("observe") || lower.contains("inspect") {
        ActionKind::Observe
    } else {
        ActionKind::Click
    }
}

fn infer_semantic_tags(utterance: &str) -> Vec<String> {
    let lower = utterance.to_ascii_lowercase();
    let mut tags = Vec::new();
    for kw in ["send", "delete", "pay", "shell", "credentials"] {
        if lower.contains(kw) {
            tags.push(kw.to_owned());
        }
    }
    tags
}

#[allow(clippy::cast_precision_loss)]
fn us_to_ms_f64(us: u64) -> f64 {
    us as f64 / 1_000.0
}

#[allow(clippy::cast_possible_truncation)]
fn elapsed_us(start: Instant) -> u64 {
    start.elapsed().as_micros() as u64
}

#[allow(clippy::cast_possible_truncation)]
fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
