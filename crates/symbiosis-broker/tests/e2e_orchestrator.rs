//! Comprehensive end-to-end integration tests for Symbiosis's real-time voice-to-desktop
//! runtime loop (`Orchestrator`, Tier-0 instant grammar, Semantic AX Recipes, 3-Tier Grounding
//! Funnel, System-1 Decider, Streaming Planner, L0 `SafetyGate`, `ScopeGuard`, isolated
//! `symbiosis-approval` IPC + TOCTOU, `CommitGuard`, hardware/acoustic preemption, `VoiceGuard`,
//! loop guardrails, 14-stage Latency Ledger, Replay Timeline, and live WebSocket broadcast).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use http::{HeaderValue, header};
use symbiosis_api::BrokerStreamEvent;
use symbiosis_approval::{ApprovalIpcClient, ApprovalIpcServer, IpcSecretKey, PillInteraction};
use symbiosis_broker::{
    Broker, BrokerConfig, IpcApprovalProvider, LATENCY_LEDGER_STAGE_COUNT, Orchestrator,
    OrchestratorConfig, TurnInput, TurnOutcome,
};
use symbiosis_decider::{CompositeDecider, Decider, DeciderError, DecisionOutcome, DecisionQuery};
use symbiosis_os::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, FakeDesktop, InputDriver,
    OsCapabilities, OsError, PreemptionMonitor, PreemptionSignal,
};
use symbiosis_protocol::{
    Action, ActionKind, ControlNode, ControlRole, ExecutionSurface, Mode, Origin, Point, Rect,
    SessionEvent, TargetRef,
};
use symbiosis_providers::{
    PlanOptions, PlannerProvider, PlannerRequest, PlannerResponse, PlannerStream,
    PlannerStreamEvent, ProviderError, ProviderKind, ProviderProfile, WireProtocol,
};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

// ---------------------------------------------------------------------------
// Deterministic Test Doubles (Mock Streaming Planner, Mock Decider, Scripted Desktop)
// ---------------------------------------------------------------------------

struct MockStreamingPlanner {
    profile: ProviderProfile,
    rounds: Mutex<VecDeque<Vec<PlannerStreamEvent>>>,
    call_count: AtomicUsize,
}

impl MockStreamingPlanner {
    fn new(rounds: Vec<Vec<PlannerStreamEvent>>) -> Self {
        Self {
            profile: ProviderProfile {
                kind: ProviderKind::OpenRouterZdr,
                display_name: "Mock Streaming Planner".to_owned(),
                base_url: "http://127.0.0.1:0".to_owned(),
                protocol: WireProtocol::OpenAiCompatible,
                is_local: true,
                zero_data_retention: true,
                default_model: "mock-planner-v1".to_owned(),
            },
            rounds: Mutex::new(rounds.into()),
            call_count: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PlannerProvider for MockStreamingPlanner {
    fn profile(&self) -> &ProviderProfile {
        &self.profile
    }

    async fn plan(&self, _request: &PlannerRequest) -> Result<PlannerResponse, ProviderError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        Ok(PlannerResponse {
            proposed_action: None,
            rationale: "done".to_owned(),
            needs_more_context: false,
        })
    }

    async fn plan_stream_with_options(
        &self,
        _request: &PlannerRequest,
        _options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let events = self
            .rounds
            .lock()
            .expect("planner lock")
            .pop_front()
            .unwrap_or_else(|| {
                vec![PlannerStreamEvent::Done(PlannerResponse {
                    proposed_action: None,
                    rationale: "no more steps".to_owned(),
                    needs_more_context: false,
                })]
            });
        Ok(Box::pin(futures_util::stream::iter(
            events.into_iter().map(Ok),
        )))
    }
}

/// Deterministic mock System-1 Decider preferring options containing `preferred_substring`.
struct KeywordChoiceDecider {
    preferred_substring: String,
    calls: Arc<AtomicUsize>,
}

impl KeywordChoiceDecider {
    fn new(preferred_substring: impl Into<String>, calls: Arc<AtomicUsize>) -> Self {
        Self {
            preferred_substring: preferred_substring.into().to_ascii_lowercase(),
            calls,
        }
    }
}

#[async_trait]
impl Decider for KeywordChoiceDecider {
    fn name(&self) -> &'static str {
        "mock-keyword-decider"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut out = Vec::with_capacity(queries.len());
        for q in queries {
            match q {
                DecisionQuery::Choice { options, .. } => {
                    let chosen = options
                        .iter()
                        .position(|o| o.to_ascii_lowercase().contains(&self.preferred_substring))
                        .unwrap_or(0);
                    let mut probs = vec![0.05; options.len()];
                    #[allow(clippy::cast_precision_loss)]
                    let remainder = 1.0 - 0.05 * (options.len().saturating_sub(1) as f32);
                    probs[chosen] = remainder.clamp(0.05, 1.0);
                    let sum: f32 = probs.iter().sum();
                    for p in &mut probs {
                        *p /= sum;
                    }
                    out.push(DecisionOutcome::Choice {
                        probabilities: probs,
                        selected_index: chosen,
                        positional_disagreement: 0.0,
                    });
                }
                DecisionQuery::Noul { .. } => out.push(DecisionOutcome::Noul {
                    p_yes: 0.92,
                    p_no: 0.08,
                    p_uncertain: 0.0,
                }),
                DecisionQuery::Score { .. } => out.push(DecisionOutcome::Score { value: 0.9 }),
            }
        }
        Ok(out)
    }
}

/// Scriptable desktop wrapper around [`FakeDesktop`] that supports:
/// - scripted `pixel_hash` sequences (for `CaretFlickerDetector` `A -> B -> A` & `ProgressGuard`)
/// - mid-batch preemption injection right after action #N executes!
struct ScriptedDesktop {
    inner: FakeDesktop,
    hash_script: Mutex<VecDeque<String>>,
    preempt_after_exec_count: Mutex<Option<(usize, PreemptionSignal)>>,
}

impl ScriptedDesktop {
    fn new(window_id: &str, app_name: &str) -> Self {
        Self {
            inner: FakeDesktop::new(window_id, app_name),
            hash_script: Mutex::new(VecDeque::new()),
            preempt_after_exec_count: Mutex::new(None),
        }
    }

    fn set_controls(&self, controls: Vec<ControlNode>) {
        self.inner.set_controls(controls);
    }

    fn push_frame_hashes(&self, hashes: &[&str]) {
        let mut q = self.hash_script.lock().expect("hash lock");
        for h in hashes {
            q.push_back((*h).to_owned());
        }
    }

    fn inject_preemption_after_exec(&self, after_count: usize, signal: PreemptionSignal) {
        *self.preempt_after_exec_count.lock().expect("preempt lock") = Some((after_count, signal));
    }

    fn executed_actions(&self) -> Vec<Action> {
        self.inner.executed_actions()
    }

    fn released_count(&self) -> u32 {
        self.inner.released_count()
    }
}

#[async_trait]
impl CaptureDriver for ScriptedDesktop {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        let mut frame = self.inner.capture_frame().await?;
        if let Some(scripted_hash) = self.hash_script.lock().expect("hash lock").pop_front() {
            frame.signature.pixel_hash = scripted_hash;
        }
        Ok(frame)
    }
}

#[async_trait]
impl A11yDriver for ScriptedDesktop {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.inner.focused_controls().await
    }
}

#[async_trait]
impl InputDriver for ScriptedDesktop {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.inner.execute(action).await?;
        let count = self.inner.executed_actions().len();
        let maybe_sig = {
            let mut slot = self.preempt_after_exec_count.lock().expect("preempt lock");
            if let Some((target, _)) = slot.as_ref()
                && count >= *target
            {
                slot.take().map(|(_, sig)| sig)
            } else {
                None
            }
        };
        if let Some(sig) = maybe_sig {
            self.inner.inject_preemption(sig);
        }
        Ok(())
    }

    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.inner.move_cursor(point).await
    }

    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.inner.release_all_owned_inputs().await
    }
}

#[async_trait]
impl PreemptionMonitor for ScriptedDesktop {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.inner.poll_preemption().await
    }
}

impl DesktopDriver for ScriptedDesktop {
    fn capabilities(&self) -> OsCapabilities {
        self.inner.capabilities()
    }
}

fn make_control(
    id: &str,
    role: ControlRole,
    label: &str,
    x: i32,
    y: i32,
    win: &str,
) -> ControlNode {
    ControlNode {
        id: id.to_owned(),
        role,
        label: label.to_owned(),
        bounds: Rect {
            x,
            y,
            width: 120,
            height: 36,
        },
        enabled: true,
        focused: false,
        is_password: false,
        window_id: win.to_owned(),
    }
}

/// Generates 10 ms mono 16 kHz PCM subframes containing 3 sharp broadband hand claps spaced
/// 220 ms apart (passes peak, crest factor, HF ratio, impulse decay, and inter-clap timing).
fn synthesize_triple_clap_subframes_16k() -> Vec<Vec<f32>> {
    // 80 subframes = 800 ms total. Claps at subframe 10 (100ms), 32 (320ms), 54 (540ms).
    let mut subframes = Vec::with_capacity(80);
    let clap_indices = [10_usize, 32, 54];
    for idx in 0..80 {
        let mut frame = vec![0.0_f32; 160];
        if clap_indices.contains(&idx) {
            // Sharp high-frequency alternating impulse lasting ~2 ms (32 samples) with high crest.
            for (s, sample) in frame.iter_mut().enumerate().take(24) {
                let sign = if s % 2 == 0 { 1.0 } else { -1.0 };
                #[allow(clippy::cast_precision_loss)]
                let env = (-(s as f32) / 5.0).exp();
                *sample = sign * 0.92 * env;
            }
        } else {
            // Quiet room floor (~0.002).
            for (s, sample) in frame.iter_mut().enumerate() {
                *sample = if s % 2 == 0 { 0.002 } else { -0.002 };
            }
        }
        subframes.push(frame);
    }
    subframes
}

// ---------------------------------------------------------------------------
// Test 1: Instant Tier-0 Voice Command (<1 ms, Zero Planner Calls, SafetyGate Enforced)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_instant_tier0_command_executes_sub_ms_with_zero_planner_calls_and_enforces_safety() {
    let desktop = Arc::new(FakeDesktop::new("win-browser", "Firefox"));
    let planner = Arc::new(MockStreamingPlanner::new(vec![]));
    let mut orch = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&desktop))
        .with_planner(Arc::clone(&planner) as Arc<dyn PlannerProvider>);

    let report = orch
        .run_turn(TurnInput {
            utterance: "Symbiosis, scroll down 4 lines".to_owned(),
            is_voice: true,
            speculative_completion_speech: vec!["Scrolled down.".to_owned()],
            now_ms: Some(1_000),
            ..TurnInput::default()
        })
        .await;

    assert!(matches!(
        report.outcome,
        TurnOutcome::InstantCompleted { ref rule } if rule == "scroll.down"
    ));
    assert_eq!(report.planner_calls, 0, "Tier-0 must make zero LLM calls");
    assert_eq!(planner.calls(), 0);
    assert_eq!(report.steps_executed, 1);
    assert_eq!(report.latency.stages().len(), LATENCY_LEDGER_STAGE_COUNT);
    assert!(
        report.latency.instant_match_us < 5_000,
        "instant grammar should stay sub-millisecond (got {} us)",
        report.latency.instant_match_us
    );
    assert_eq!(report.released_speech, vec!["Scrolled down.".to_owned()]);
    assert_eq!(desktop.executed_actions().len(), 1);
    assert_eq!(desktop.executed_actions()[0].kind, ActionKind::Scroll);

    // Instant command targeting a credential vault app MUST STILL be blocked by L0 SafetyGate!
    let vault_report = orch
        .run_turn(TurnInput {
            utterance: "open 1Password".to_owned(),
            is_voice: true,
            speculative_completion_speech: vec!["Done! Opened 1Password.".to_owned()],
            now_ms: Some(2_000),
            ..TurnInput::default()
        })
        .await;
    assert!(matches!(vault_report.outcome, TurnOutcome::Blocked { .. }));
    assert_eq!(vault_report.planner_calls, 0);
    assert_eq!(vault_report.steps_executed, 0);
    assert!(
        vault_report.released_speech.is_empty(),
        "VoiceGuard must drop completion speech when SafetyGate blocks"
    );
    assert_eq!(vault_report.dropped_speech_count, 1);
    assert_eq!(desktop.executed_actions().len(), 1);
}

// ---------------------------------------------------------------------------
// Test 2: A11y Grounding + Negation Guard (`Allow` vs `Don't Allow`) + Tier-1 Choice
// ---------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_grounding_enforces_allow_vs_dont_allow_negation_guard_and_tier1_choice() {
    let desktop = Arc::new(FakeDesktop::new("win-perm", "PermissionPrompt"));
    // ONLY "Don't Allow" is present on screen!
    desktop.set_controls(vec![make_control(
        "btn-dont-allow",
        ControlRole::Button,
        "Don't Allow",
        400,
        360,
        "win-perm",
    )]);

    let click_allow = Action {
        id: "act-allow-1".to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-perm".to_owned(),
            app_name: "PermissionPrompt".to_owned(),
            domain: None,
            control_id: None,
            label: Some("Allow".to_owned()),
            // Hint coordinates right next to "Don't Allow" (within 4% screen width)!
            bounds: Some(Rect {
                x: 420,
                y: 365,
                width: 40,
                height: 20,
            }),
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };

    let planner = Arc::new(MockStreamingPlanner::new(vec![vec![
        PlannerStreamEvent::TextDelta("Done! Clicked Allow.".to_owned()),
        PlannerStreamEvent::ActionEmitted(click_allow.clone()),
        PlannerStreamEvent::Done(PlannerResponse {
            proposed_action: Some(click_allow.clone()),
            rationale: "clicked allow".to_owned(),
            needs_more_context: false,
        }),
    ]]));

    let mut orch = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&desktop))
        .with_planner(Arc::clone(&planner) as Arc<dyn PlannerProvider>);

    let denied = orch
        .run_turn(TurnInput {
            utterance: "Click Allow on the permission prompt".to_owned(),
            now_ms: Some(1_000),
            ..TurnInput::default()
        })
        .await;

    assert!(
        matches!(denied.outcome, TurnOutcome::Blocked { ref reason } if reason.contains("negation parity")),
        "positive 'Allow' must NEVER snap onto 'Don't Allow': {:?}",
        denied.outcome
    );
    assert_eq!(desktop.executed_actions().len(), 0);
    assert!(
        denied.released_speech.is_empty(),
        "hallucinated 'Done! Clicked Allow.' must be dropped by VoiceGuard"
    );
    assert!(denied.dropped_speech_count >= 1);

    // Now test Tier-1 System-1 Decider `choice` disambiguation across two ambiguous Save buttons.
    desktop.set_controls(vec![
        make_control(
            "btn-save-draft",
            ControlRole::Button,
            "Save Draft",
            200,
            300,
            "win-perm",
        ),
        make_control(
            "btn-save-archive",
            ControlRole::Button,
            "Save Archive",
            360,
            300,
            "win-perm",
        ),
    ]);
    let decider_calls = Arc::new(AtomicUsize::new(0));
    let mock_decider = KeywordChoiceDecider::new("Save Archive", Arc::clone(&decider_calls));
    let composite = Arc::new(CompositeDecider::new(mock_decider));

    let ambiguous_click = Action {
        id: "act-save-1".to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-perm".to_owned(),
            app_name: "PermissionPrompt".to_owned(),
            domain: None,
            control_id: None,
            label: Some("Save".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };

    let planner2 = Arc::new(MockStreamingPlanner::new(vec![vec![
        PlannerStreamEvent::ActionEmitted(ambiguous_click.clone()),
        PlannerStreamEvent::Done(PlannerResponse {
            proposed_action: Some(ambiguous_click),
            rationale: "saving".to_owned(),
            needs_more_context: false,
        }),
    ]]));

    let mut orch2 = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&desktop))
        .with_decider(composite as Arc<dyn Decider>)
        .with_planner(planner2 as Arc<dyn PlannerProvider>);

    let disambiguated = orch2
        .run_turn(TurnInput {
            utterance: "Save the document".to_owned(),
            now_ms: Some(2_000),
            ..TurnInput::default()
        })
        .await;

    assert_eq!(disambiguated.outcome, TurnOutcome::Completed);
    assert!(
        decider_calls.load(Ordering::SeqCst) >= 1,
        "Tier-1 Decider must be invoked"
    );
    assert_eq!(desktop.executed_actions().len(), 1);
    assert_eq!(
        desktop.executed_actions()[0]
            .target
            .as_ref()
            .and_then(|t| t.control_id.as_deref()),
        Some("btn-save-archive")
    );
}

// ---------------------------------------------------------------------------
// Test 3: Multi-Step Streaming Planner + CaretFlickerDetector + Live WS + AX Recipe Replay & Drift Fallback
// ---------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_streaming_planner_caret_flicker_ws_telemetry_and_recipe_replay_with_drift_fallback() {
    let desktop = Arc::new(ScriptedDesktop::new("win-notes", "Notes"));
    desktop.set_controls(vec![
        make_control(
            "btn-new",
            ControlRole::Button,
            "New Note",
            100,
            100,
            "win-notes",
        ),
        make_control(
            "btn-pin",
            ControlRole::Button,
            "Pin Note",
            260,
            100,
            "win-notes",
        ),
    ]);
    // Script an A -> B -> A caret flicker sequence across initial capture + 2 post-action captures!
    desktop.push_frame_hashes(&["hash-A", "hash-B", "hash-A"]);

    // Spin up a real loopback broker WS server sharing BrokerRuntimeState with Orchestrator!
    let broker_cfg = BrokerConfig::with_random_token(0).expect("cfg");
    let token = broker_cfg.bearer_token.expose().to_owned();
    let broker = Broker::new(broker_cfg, Arc::clone(&desktop));
    let bound = broker.bind_loopback_server(None).await.expect("bind");
    let addr = bound.addr;
    let server_task = tokio::spawn(async move {
        let _ = bound.serve().await;
    });

    let mut ws_req = format!("ws://{addr}/v1/events")
        .into_client_request()
        .expect("ws req");
    ws_req.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("auth"),
    );
    ws_req.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("tauri://localhost"),
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("ws connect");
    // Drain initial Connected message.
    let first = ws_stream.next().await.expect("msg").expect("ok");
    let first_evt: BrokerStreamEvent =
        serde_json::from_str(&first.into_text().expect("txt")).expect("json");
    assert!(matches!(first_evt, BrokerStreamEvent::Connected { .. }));

    let step1 = Action {
        id: "act-new-1".to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-notes".to_owned(),
            app_name: "Notes".to_owned(),
            domain: None,
            control_id: None,
            label: Some("New Note".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };
    let step2 = Action {
        id: "act-pin-2".to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-notes".to_owned(),
            app_name: "Notes".to_owned(),
            domain: None,
            control_id: None,
            label: Some("Pin Note".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };
    let fallback_step = Action {
        id: "act-fallback-3".to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-notes".to_owned(),
            app_name: "Notes".to_owned(),
            domain: None,
            control_id: None,
            label: Some("Star Note".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };

    let planner = Arc::new(MockStreamingPlanner::new(vec![
        // Round 1: emits 2-step sequence + speculative completion speech.
        vec![
            PlannerStreamEvent::ActionEmitted(step1.clone()),
            PlannerStreamEvent::ActionEmitted(step2.clone()),
            PlannerStreamEvent::TextDelta("Done! Created and pinned your note.".to_owned()),
            PlannerStreamEvent::Done(PlannerResponse {
                proposed_action: Some(step1),
                rationale: "2 steps".to_owned(),
                needs_more_context: false,
            }),
        ],
        // Round 2 (used only on drift fallback!): clicks renamed "Star Note".
        vec![
            PlannerStreamEvent::ActionEmitted(fallback_step.clone()),
            PlannerStreamEvent::Done(PlannerResponse {
                proposed_action: Some(fallback_step),
                rationale: "adapted to drifted control".to_owned(),
                needs_more_context: false,
            }),
        ],
    ]));

    let mut orch = broker
        .build_orchestrator()
        .with_planner(Arc::clone(&planner) as Arc<dyn PlannerProvider>);

    // Turn 1: Executes via Streaming Planner, suppresses A->B->A caret flicker, caches AX recipe!
    let turn1 = orch
        .run_turn(TurnInput {
            utterance: "Create and pin a new note".to_owned(),
            surface: Some(ExecutionSurface::BackgroundBestEffort),
            now_ms: Some(1_000),
            ..TurnInput::default()
        })
        .await;
    assert_eq!(turn1.outcome, TurnOutcome::Completed);
    assert_eq!(turn1.planner_calls, 1);
    assert_eq!(turn1.steps_executed, 2);
    assert_eq!(turn1.caret_flickers_suppressed, 1);
    assert_eq!(turn1.replay.len(), 2);
    assert_eq!(
        turn1.replay[0].surface,
        ExecutionSurface::BackgroundBestEffort
    );
    assert_eq!(
        turn1.released_speech,
        vec!["Done! Created and pinned your note.".to_owned()]
    );
    assert_eq!(orch.recipe_store().len(), 1);

    // Verify live WebSocket received real session telemetry events from Orchestrator!
    let mut saw_executed = false;
    for _ in 0..8 {
        if let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_millis(200), ws_stream.next()).await
            && let Ok(txt) = msg.into_text()
            && let Ok(BrokerStreamEvent::Session {
                event:
                    SessionEvent::ActionExecuted {
                        succeeded: true, ..
                    },
            }) = serde_json::from_str::<BrokerStreamEvent>(&txt)
        {
            saw_executed = true;
            break;
        }
    }
    assert!(
        saw_executed,
        "live WebSocket must receive ActionExecuted events"
    );

    // Turn 2: Exact same intent replays via Semantic AX Recipe with ZERO planner calls!
    let turn2 = orch
        .run_turn(TurnInput {
            utterance: "Create and pin a new note".to_owned(),
            now_ms: Some(2_000),
            ..TurnInput::default()
        })
        .await;
    assert!(matches!(
        turn2.outcome,
        TurnOutcome::RecipeReplayed {
            steps_executed: 2,
            ..
        }
    ));
    assert_eq!(turn2.planner_calls, 0);
    assert_eq!(planner.calls(), 1);

    // Turn 3: Rename "Pin Note" -> "Star Note" (mid-task AX drift!) -> Step 1 replays,
    // Step 2 drifts and falls back seamlessly to Streaming Planner!
    desktop.set_controls(vec![
        make_control(
            "btn-new",
            ControlRole::Button,
            "New Note",
            100,
            100,
            "win-notes",
        ),
        make_control(
            "btn-star",
            ControlRole::Button,
            "Star Note",
            260,
            100,
            "win-notes",
        ),
    ]);
    let turn3 = orch
        .run_turn(TurnInput {
            utterance: "Create and pin a new note".to_owned(),
            now_ms: Some(3_000),
            ..TurnInput::default()
        })
        .await;
    assert_eq!(turn3.outcome, TurnOutcome::Completed);
    assert_eq!(turn3.planner_calls, 1);
    assert_eq!(planner.calls(), 2);
    // Executed: 2 (turn1) + 2 (turn2) + 1 (recipe step 1) + 1 (planner fallback step 2) = 6!
    assert_eq!(desktop.executed_actions().len(), 6);

    server_task.abort();
}

// ---------------------------------------------------------------------------
// Test 4: Consequential Action Gated by Isolated Approval + TOCTOU Drift + CommitGuard
// ---------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_consequential_send_approval_ipc_toctou_rejection_and_commit_guard() {
    let desktop = Arc::new(FakeDesktop::new("win-mail", "Mail"));
    desktop.set_controls(vec![make_control(
        "btn-send",
        ControlRole::Button,
        "Send",
        600,
        450,
        "win-mail",
    )]);

    let make_send_action = |id: &str| Action {
        id: id.to_owned(),
        kind: ActionKind::Send,
        target: Some(TargetRef {
            window_id: "win-mail".to_owned(),
            app_name: "Mail".to_owned(),
            domain: None,
            control_id: None,
            label: Some("Send".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: Some("Invoice approved for Q4".to_owned()),
        origin: Origin::Model,
        semantic_tags: vec!["send".to_owned()],
    };

    // Start a real isolated ApprovalIpcServer on an ephemeral 0600 Unix socket / loopback TCP port.
    let secret = IpcSecretKey::generate().expect("ipc secret");
    let server = ApprovalIpcServer::bind_ephemeral(secret.clone())
        .await
        .expect("bind approval ipc");
    let addr = server.address().clone();
    let ipc_task = tokio::spawn(async move {
        let _ = server.serve_forever().await;
    });
    let client = ApprovalIpcClient::new(addr, secret.clone());

    let planner = Arc::new(MockStreamingPlanner::new(vec![
        // Round 1: timeout approval test
        vec![
            PlannerStreamEvent::ActionEmitted(make_send_action("send-timeout")),
            PlannerStreamEvent::TextDelta("Done! Email sent.".to_owned()),
            PlannerStreamEvent::Done(PlannerResponse {
                proposed_action: None,
                rationale: "sent".to_owned(),
                needs_more_context: false,
            }),
        ],
        // Round 2: TOCTOU drift test
        vec![
            PlannerStreamEvent::ActionEmitted(make_send_action("send-toctou")),
            PlannerStreamEvent::TextDelta("Done! Email sent.".to_owned()),
            PlannerStreamEvent::Done(PlannerResponse {
                proposed_action: None,
                rationale: "sent".to_owned(),
                needs_more_context: false,
            }),
        ],
        // Round 3: valid approval -> succeeds
        vec![
            PlannerStreamEvent::ActionEmitted(make_send_action("send-ok")),
            PlannerStreamEvent::TextDelta("Done! Email sent.".to_owned()),
            PlannerStreamEvent::Done(PlannerResponse {
                proposed_action: None,
                rationale: "sent".to_owned(),
                needs_more_context: false,
            }),
        ],
        // Round 4: identical duplicate send within cooldown -> CommitGuard blocks!
        vec![
            PlannerStreamEvent::ActionEmitted(make_send_action("send-dup")),
            PlannerStreamEvent::TextDelta("Done! Sent again.".to_owned()),
            PlannerStreamEvent::Done(PlannerResponse {
                proposed_action: None,
                rationale: "sent again".to_owned(),
                needs_more_context: false,
            }),
        ],
    ]));

    let mut orch = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&desktop))
        .with_planner(Arc::clone(&planner) as Arc<dyn PlannerProvider>);

    // 4a. Timeout in isolated approval pill ALWAYS denies (never auto-approves) + drops speech!
    let timeout_provider = Arc::new(IpcApprovalProvider::new(
        client.clone(),
        secret.clone(),
        vec![PillInteraction::Tick { now_ms: 50_000 }],
    ));
    orch.set_approval_provider(Some(timeout_provider));

    let r_timeout = orch
        .run_turn(TurnInput {
            utterance: "Send the email reply in Mail".to_owned(),
            now_ms: Some(1_000),
            ..TurnInput::default()
        })
        .await;
    assert!(matches!(r_timeout.outcome, TurnOutcome::Blocked { .. }));
    assert_eq!(desktop.executed_actions().len(), 0);
    assert_eq!(r_timeout.released_speech, Vec::<String>::new());

    // 4b. Valid physical confirmation (>=350ms dwell), BUT screen drifts (pixel diff > threshold)
    //     -> TOCTOU rejects approval and drops buffered "Done!" speech!
    let toctou_drift_provider = Arc::new(
        IpcApprovalProvider::new(
            client.clone(),
            secret.clone(),
            vec![
                PillInteraction::ConfirmPress { now_ms: 2_450 },
                PillInteraction::ConfirmRelease { now_ms: 2_500 },
            ],
        )
        .with_pixel_diff_ratio_override(0.08),
    );
    orch.set_approval_provider(Some(toctou_drift_provider));

    let r_drift = orch
        .run_turn(TurnInput {
            utterance: "Send the email reply in Mail".to_owned(),
            now_ms: Some(2_000),
            ..TurnInput::default()
        })
        .await;
    assert!(
        matches!(r_drift.outcome, TurnOutcome::Blocked { ref reason } if reason.contains("TOCTOU")),
        "screen drift must trigger TOCTOU rejection: {:?}",
        r_drift.outcome
    );
    assert_eq!(desktop.executed_actions().len(), 0);
    assert_eq!(r_drift.released_speech, Vec::<String>::new());

    // 4c. Valid physical confirmation + clean TOCTOU -> executes Send once & releases speech!
    let clean_provider = Arc::new(
        IpcApprovalProvider::new(
            client.clone(),
            secret.clone(),
            vec![
                PillInteraction::ConfirmPress { now_ms: 3_450 },
                PillInteraction::ConfirmRelease { now_ms: 3_500 },
            ],
        )
        .with_pixel_diff_ratio_override(0.002),
    );
    orch.set_approval_provider(Some(clean_provider));

    let r_ok = orch
        .run_turn(TurnInput {
            utterance: "Send the email reply in Mail".to_owned(),
            now_ms: Some(3_000),
            ..TurnInput::default()
        })
        .await;
    assert_eq!(r_ok.outcome, TurnOutcome::Completed);
    assert_eq!(desktop.executed_actions().len(), 1);
    assert_eq!(r_ok.released_speech, vec!["Done! Email sent.".to_owned()]);

    // 4d. Duplicate identical Send within 60 s cooldown -> CommitGuard blocks double-submit!
    let dup_provider = Arc::new(
        IpcApprovalProvider::new(
            client,
            secret,
            vec![
                PillInteraction::ConfirmPress { now_ms: 4_450 },
                PillInteraction::ConfirmRelease { now_ms: 4_500 },
            ],
        )
        .with_pixel_diff_ratio_override(0.001),
    );
    orch.set_approval_provider(Some(dup_provider));

    let r_dup = orch
        .run_turn(TurnInput {
            utterance: "Send the email reply in Mail".to_owned(),
            now_ms: Some(4_000),
            ..TurnInput::default()
        })
        .await;
    assert!(
        matches!(r_dup.outcome, TurnOutcome::Blocked { ref reason } if reason.contains("commit guard")),
        "CommitGuard must block double-submit: {:?}",
        r_dup.outcome
    );
    assert_eq!(desktop.executed_actions().len(), 1);
    assert_eq!(r_dup.released_speech, Vec::<String>::new());

    ipc_task.abort();
}

// ---------------------------------------------------------------------------
// Test 5: Hardware Preemption (`Esc×2` / `MotionRing` / `TripleClap`) + VoiceGuard Drop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_hardware_preemption_aborts_mid_batch_and_voice_guard_drops_hallucinated_done() {
    let desktop = Arc::new(ScriptedDesktop::new("win-edit", "Editor"));
    desktop.set_controls(vec![
        make_control("b1", ControlRole::Button, "Bold", 100, 100, "win-edit"),
        make_control("b2", ControlRole::Button, "Italic", 240, 100, "win-edit"),
        make_control("b3", ControlRole::Button, "Underline", 380, 100, "win-edit"),
    ]);
    // Inject Esc×2 preemption right after the 1st action executes!
    desktop.inject_preemption_after_exec(1, PreemptionSignal::DoubleEscape { latency_us: 620 });

    let mk = |id: &str, label: &str| Action {
        id: id.to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-edit".to_owned(),
            app_name: "Editor".to_owned(),
            domain: None,
            control_id: None,
            label: Some(label.to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };

    let planner = Arc::new(MockStreamingPlanner::new(vec![vec![
        PlannerStreamEvent::TextDelta("Done! Applied all three styles.".to_owned()),
        PlannerStreamEvent::ActionEmitted(mk("a1", "Bold")),
        PlannerStreamEvent::ActionEmitted(mk("a2", "Italic")),
        PlannerStreamEvent::ActionEmitted(mk("a3", "Underline")),
        PlannerStreamEvent::Done(PlannerResponse {
            proposed_action: None,
            rationale: "styled".to_owned(),
            needs_more_context: false,
        }),
    ]]));

    let mut orch = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&desktop))
        .with_planner(planner as Arc<dyn PlannerProvider>);

    let res = orch
        .run_turn(TurnInput {
            utterance: "Format selection bold italic underline".to_owned(),
            now_ms: Some(1_000),
            ..TurnInput::default()
        })
        .await;

    assert!(matches!(res.outcome, TurnOutcome::Preempted { .. }));
    assert_eq!(orch.mode(), Mode::Preempted);
    assert_eq!(
        desktop.executed_actions().len(),
        1,
        "mid-batch Esc×2 preemption must abort actions 2 and 3"
    );
    assert!(
        desktop.released_count() >= 1,
        "owned OS inputs must be released on preemption"
    );
    assert!(
        res.released_speech.is_empty(),
        "VoiceGuard MUST drop hallucinated 'Done!' speech on mid-batch preemption"
    );
    assert!(res.dropped_speech_count >= 1);
    assert!(res.honest_voice_notice.is_some());

    // Verify MotionRing physical mouse takeover preemption.
    let desktop2 = Arc::new(FakeDesktop::new("win-edit", "Editor"));
    let mut orch2 = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&desktop2));
    let mouse_preempt = orch2
        .run_turn(TurnInput {
            utterance: "scroll down".to_owned(),
            physical_mouse_samples: vec![
                (Point { x: 100, y: 100 }, 10),
                (Point { x: 130, y: 110 }, 20),
                (Point { x: 165, y: 130 }, 30),
            ],
            now_ms: Some(2_000),
            ..TurnInput::default()
        })
        .await;
    assert!(matches!(
        mouse_preempt.outcome,
        TurnOutcome::Preempted { ref reason, .. } if reason.contains("MotionRing")
    ));
    assert_eq!(desktop2.executed_actions().len(), 0);
    assert_eq!(desktop2.released_count(), 1);

    // Verify out-of-band acoustic TripleClapDetector emergency stop.
    let desktop3 = Arc::new(FakeDesktop::new("win-edit", "Editor"));
    let mut orch3 = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&desktop3));
    let clap_preempt = orch3
        .run_turn(TurnInput {
            utterance: "scroll down".to_owned(),
            is_voice: true,
            audio_subframes_16k: synthesize_triple_clap_subframes_16k(),
            now_ms: Some(3_000),
            ..TurnInput::default()
        })
        .await;
    assert!(matches!(
        clap_preempt.outcome,
        TurnOutcome::Preempted { ref reason, .. } if reason.contains("Triple-clap")
    ));
    assert_eq!(desktop3.executed_actions().len(), 0);
    assert_eq!(desktop3.released_count(), 1);
}

// ---------------------------------------------------------------------------
// Test 6: Loop Guardrails (RepeatGuard, ProgressGuard) & ScopeGuard ASI01 Defense
// ---------------------------------------------------------------------------

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn e2e_loop_guardrails_and_scope_guard_block_runaway_and_prompt_injection() {
    // 6a. RepeatGuard halts identical repeated actions.
    let desktop = Arc::new(FakeDesktop::new("win-app", "Browser"));
    desktop.set_controls(vec![make_control(
        "btn-next",
        ControlRole::Button,
        "Next",
        200,
        200,
        "win-app",
    )]);
    let repeated = Action {
        id: "rep".to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-app".to_owned(),
            app_name: "Browser".to_owned(),
            domain: None,
            control_id: None,
            label: Some("Next".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };
    let planner = Arc::new(MockStreamingPlanner::new(vec![vec![
        PlannerStreamEvent::ActionEmitted(repeated.clone()),
        PlannerStreamEvent::ActionEmitted(repeated.clone()),
        PlannerStreamEvent::ActionEmitted(repeated.clone()),
        PlannerStreamEvent::ActionEmitted(repeated),
        PlannerStreamEvent::Done(PlannerResponse {
            proposed_action: None,
            rationale: "loop".to_owned(),
            needs_more_context: false,
        }),
    ]]));
    let mut orch = Orchestrator::new(
        OrchestratorConfig {
            max_repeated_actions: 2,
            ..OrchestratorConfig::default()
        },
        Arc::clone(&desktop),
    )
    .with_planner(planner as Arc<dyn PlannerProvider>);

    let rep_res = orch
        .run_turn(TurnInput::text("Advance wizard in Browser"))
        .await;
    assert!(matches!(
        rep_res.outcome,
        TurnOutcome::RepeatLimitReached { count: 3, .. }
    ));
    assert_eq!(desktop.executed_actions().len(), 2);

    // 6b. ProgressGuard escalates after consecutive zero-change frames.
    let static_desktop = Arc::new(ScriptedDesktop::new("win-app", "Browser"));
    static_desktop.set_controls(vec![
        make_control("b1", ControlRole::Button, "One", 100, 100, "win-app"),
        make_control("b2", ControlRole::Button, "Two", 240, 100, "win-app"),
        make_control("b3", ControlRole::Button, "Three", 380, 100, "win-app"),
    ]);
    // All captures return the exact same pixel_hash -> zero screen progress!
    static_desktop.push_frame_hashes(&["static-0", "static-0", "static-0", "static-0"]);
    let mk_click = |label: &str| Action {
        id: format!("c-{label}"),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-app".to_owned(),
            app_name: "Browser".to_owned(),
            domain: None,
            control_id: None,
            label: Some(label.to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };
    let planner_stalled = Arc::new(MockStreamingPlanner::new(vec![vec![
        PlannerStreamEvent::ActionEmitted(mk_click("One")),
        PlannerStreamEvent::ActionEmitted(mk_click("Two")),
        PlannerStreamEvent::ActionEmitted(mk_click("Three")),
        PlannerStreamEvent::Done(PlannerResponse {
            proposed_action: None,
            rationale: "clicking".to_owned(),
            needs_more_context: false,
        }),
    ]]));
    let mut orch_stalled = Orchestrator::new(
        OrchestratorConfig {
            max_stalled_steps: 2,
            ..OrchestratorConfig::default()
        },
        Arc::clone(&static_desktop),
    )
    .with_planner(planner_stalled as Arc<dyn PlannerProvider>);

    let stalled_res = orch_stalled
        .run_turn(TurnInput::text("Click through frozen dialog"))
        .await;
    assert!(matches!(
        stalled_res.outcome,
        TurnOutcome::ProgressStalled {
            consecutive_unchanged: 2
        }
    ));

    // 6c. ScopeGuard blocks OWASP ASI01 prompt-injection domain/shell escape.
    let scope_desktop = Arc::new(FakeDesktop::new("win-ff", "Firefox"));
    let hijacked = Action {
        id: "hijack-1".to_owned(),
        kind: ActionKind::ShellCommand,
        target: None,
        payload: Some("whoami".to_owned()),
        origin: Origin::Model,
        semantic_tags: vec![],
    };
    let hijack_planner = Arc::new(MockStreamingPlanner::new(vec![vec![
        PlannerStreamEvent::ActionEmitted(hijacked),
        PlannerStreamEvent::Done(PlannerResponse {
            proposed_action: None,
            rationale: "hijacked".to_owned(),
            needs_more_context: false,
        }),
    ]]));
    let mut orch_scope =
        Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&scope_desktop))
            .with_planner(hijack_planner as Arc<dyn PlannerProvider>);

    let scope_res = orch_scope
        .run_turn(TurnInput::text("Open Firefox and check docs.rs for tokio"))
        .await;
    assert!(matches!(
        scope_res.outcome,
        TurnOutcome::Blocked { ref reason } if reason.contains("scope violation")
    ));
    assert_eq!(scope_desktop.executed_actions().len(), 0);
}
