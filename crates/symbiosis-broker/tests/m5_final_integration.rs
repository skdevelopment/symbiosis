//! Milestone 5 Final Cross-Crate Integration Tests:
//! 1. Masked JPEG screenshots flow from `DesktopDriver::capture_masked_jpeg()` into
//!    `PlannerProvider::plan_stream_with_options()` during `Orchestrator::run_turn()` (and are
//!    blacked out on sensitive vault windows).
//! 2. Server-side live TOCTOU in `BrokerRuntimeState::attest_approval` rejects same-window
//!    `pixel_hash` drift (even with forged client `toctou`), rejects forged client timestamps
//!    (`now_ms` / future `decided_at_ms`), accepts unchanged frames, and `bridge.json` NEVER
//!    writes `approval_key_hex`.
//! 3. `VoiceEvent::AssistantTranscript` streams over `/v1/events` as
//!    `BrokerStreamEvent::AssistantTranscript` without dispatching a user desktop command.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::stream;
use symbiosis_api::{ApprovalAttestRequest, BrokerStreamEvent};
use symbiosis_audio::VoiceEvent;
use symbiosis_broker::{
    Broker, BrokerConfig, BrokerLiveExecutionHook, Orchestrator, OrchestratorConfig, TurnInput,
    TurnOutcome, build_discovery_with_approval_key, dispatch_voice_event_to_runtime,
    write_bridge_discovery,
};
use symbiosis_decider::{CompositeDecider, Decider, LocalDecider};
use symbiosis_os::{
    A11yDriver, CaptureDriver, CapturedFrame, DesktopDriver, FakeDesktop, InputDriver,
    OsCapabilities, OsError, PreemptionMonitor, PreemptionSignal, SecretStore,
};
use symbiosis_policy::SecretString;
use symbiosis_protocol::{
    Action, ActionKind, ApprovalAttestation, ApprovalChallenge, ChallengeNonce, ControlNode,
    ControlRole, Mode, Origin, Point, Rect, TargetRef, ToctouSnapshot,
};
use symbiosis_providers::{
    PlanOptions, PlannerProvider, PlannerRequest, PlannerResponse, PlannerStream,
    PlannerStreamEvent, ProviderError, ProviderKind, ProviderProfile, WireProtocol,
};
use uuid::Uuid;

#[allow(clippy::cast_possible_truncation)]
fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

struct MaskedJpegDesktop {
    inner: FakeDesktop,
    masked_jpeg: Vec<u8>,
    jpeg_calls: AtomicUsize,
}

impl MaskedJpegDesktop {
    fn new(win: &str, app: &str, masked_jpeg: Vec<u8>) -> Self {
        Self {
            inner: FakeDesktop::new(win, app),
            masked_jpeg,
            jpeg_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl CaptureDriver for MaskedJpegDesktop {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
        self.inner.capture_frame().await
    }

    async fn capture_masked_jpeg(&self) -> Result<Option<Vec<u8>>, OsError> {
        self.jpeg_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.masked_jpeg.clone()))
    }
}

#[async_trait]
impl A11yDriver for MaskedJpegDesktop {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.inner.focused_controls().await
    }
}

#[async_trait]
impl InputDriver for MaskedJpegDesktop {
    async fn execute(&self, action: &Action) -> Result<(), OsError> {
        self.inner.execute(action).await
    }
    async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
        self.inner.move_cursor(point).await
    }
    async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
        self.inner.release_all_owned_inputs().await
    }
}

#[async_trait]
impl PreemptionMonitor for MaskedJpegDesktop {
    async fn poll_preemption(&self) -> Option<PreemptionSignal> {
        self.inner.poll_preemption().await
    }
}

impl DesktopDriver for MaskedJpegDesktop {
    fn capabilities(&self) -> OsCapabilities {
        self.inner.capabilities()
    }
}

struct RecordingImagePlanner {
    profile: ProviderProfile,
    seen_images: Mutex<Vec<Option<Vec<u8>>>>,
    action_to_emit: Action,
}

impl RecordingImagePlanner {
    fn new(action_to_emit: Action) -> Self {
        Self {
            profile: ProviderProfile {
                kind: ProviderKind::CliBridge,
                display_name: "Test Vision Planner".to_owned(),
                base_url: "local://test-vision".to_owned(),
                protocol: WireProtocol::SandboxedCliStdio,
                is_local: true,
                zero_data_retention: true,
                default_model: "agy-acp".to_owned(),
            },
            seen_images: Mutex::new(Vec::new()),
            action_to_emit,
        }
    }

    fn seen_images(&self) -> Vec<Option<Vec<u8>>> {
        self.seen_images.lock().expect("lock").clone()
    }
}

#[async_trait]
impl PlannerProvider for RecordingImagePlanner {
    fn profile(&self) -> &ProviderProfile {
        &self.profile
    }

    async fn plan(&self, _request: &PlannerRequest) -> Result<PlannerResponse, ProviderError> {
        Ok(PlannerResponse {
            proposed_action: Some(self.action_to_emit.clone()),
            rationale: "clicked target".to_owned(),
            needs_more_context: false,
        })
    }

    async fn plan_stream_with_options(
        &self,
        _request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        self.seen_images
            .lock()
            .expect("lock")
            .push(options.image_jpeg.clone());
        let action = self.action_to_emit.clone();
        let events: Vec<Result<PlannerStreamEvent, ProviderError>> = vec![
            Ok(PlannerStreamEvent::ActionEmitted(action.clone())),
            Ok(PlannerStreamEvent::Done(PlannerResponse {
                proposed_action: Some(action),
                rationale: "clicked target".to_owned(),
                needs_more_context: false,
            })),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

#[tokio::test]
async fn orchestrator_captures_masked_jpeg_for_planner_and_blacks_out_sensitive_vaults() {
    let fake_jpeg = vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0xFF, 0xD9,
    ];
    let driver = Arc::new(MaskedJpegDesktop::new(
        "win-browser",
        "Firefox",
        fake_jpeg.clone(),
    ));
    driver.inner.set_controls(vec![ControlNode {
        id: "btn-search".to_owned(),
        window_id: "win-browser".to_owned(),
        role: ControlRole::Button,
        label: "Search".to_owned(),
        bounds: Rect {
            x: 120,
            y: 80,
            width: 96,
            height: 34,
        },
        enabled: true,
        focused: false,
        is_password: false,
    }]);

    let click_action = Action {
        id: "act-vision-click-1".to_owned(),
        kind: ActionKind::Click,
        target: Some(TargetRef {
            window_id: "win-browser".to_owned(),
            app_name: "Firefox".to_owned(),
            domain: None,
            control_id: Some("btn-search".to_owned()),
            label: Some("Search".to_owned()),
            bounds: Some(Rect {
                x: 120,
                y: 80,
                width: 96,
                height: 34,
            }),
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };

    let planner = Arc::new(RecordingImagePlanner::new(click_action));
    let mut orch = Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&driver))
        .with_planner(Arc::clone(&planner) as Arc<dyn PlannerProvider>);

    // When input.image_jpeg is None, Orchestrator::run_turn MUST call driver.capture_masked_jpeg()
    // and attach the bytes to PlanOptions::image_jpeg.
    let report = orch
        .run_turn(TurnInput::text("find settings in Firefox"))
        .await;
    assert_eq!(report.outcome, TurnOutcome::Completed);
    assert_eq!(driver.jpeg_calls.load(Ordering::SeqCst), 1);
    assert_eq!(planner.seen_images(), vec![Some(fake_jpeg.clone())]);

    // On a sensitive password vault window (e.g. 1Password), SensitiveSiteGuard MUST suppress
    // screenshot capture and pass `image_jpeg: None` to the planner!
    let vault_driver = Arc::new(MaskedJpegDesktop::new("win-vault", "1Password", fake_jpeg));
    let vault_action = Action {
        id: "act-vault-obs".to_owned(),
        kind: ActionKind::Observe,
        target: None,
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec![],
    };
    let vault_planner = Arc::new(RecordingImagePlanner::new(vault_action));
    let mut vault_orch =
        Orchestrator::new(OrchestratorConfig::default(), Arc::clone(&vault_driver))
            .with_planner(Arc::clone(&vault_planner) as Arc<dyn PlannerProvider>);
    let _ = vault_orch.run_turn(TurnInput::text("inspect window")).await;
    assert_eq!(
        vault_driver.jpeg_calls.load(Ordering::SeqCst),
        0,
        "capture_masked_jpeg must not be invoked on sensitive vault apps"
    );
    assert_eq!(vault_planner.seen_images(), vec![None]);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_toctou_rejects_same_window_pixel_drift_forged_timestamps_and_bridge_omits_key() {
    struct MutableHashDesktop {
        inner: FakeDesktop,
        pixel_hash: Mutex<String>,
    }

    #[async_trait]
    impl CaptureDriver for MutableHashDesktop {
        async fn capture_frame(&self) -> Result<CapturedFrame, OsError> {
            let mut f = self.inner.capture_frame().await?;
            f.signature.pixel_hash = self.pixel_hash.lock().expect("lock").clone();
            Ok(f)
        }
    }

    #[async_trait]
    impl A11yDriver for MutableHashDesktop {
        async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
            self.inner.focused_controls().await
        }
    }

    #[async_trait]
    impl InputDriver for MutableHashDesktop {
        async fn execute(&self, action: &Action) -> Result<(), OsError> {
            self.inner.execute(action).await
        }
        async fn move_cursor(&self, point: Point) -> Result<(), OsError> {
            self.inner.move_cursor(point).await
        }
        async fn release_all_owned_inputs(&self) -> Result<(), OsError> {
            self.inner.release_all_owned_inputs().await
        }
    }

    #[async_trait]
    impl PreemptionMonitor for MutableHashDesktop {
        async fn poll_preemption(&self) -> Option<PreemptionSignal> {
            self.inner.poll_preemption().await
        }
    }

    impl DesktopDriver for MutableHashDesktop {
        fn capabilities(&self) -> OsCapabilities {
            self.inner.capabilities()
        }
    }

    // 1. Verify bridge.json NEVER writes `approval_key_hex` even when passed to legacy builder.
    let temp_dir = std::env::temp_dir().join(format!("symbiosis-m5-bridge-{}", Uuid::new_v4()));
    let bridge_path = temp_dir.join("bridge.json");
    let token = SecretString::new("m5-final-bearer-token");
    let discovery = build_discovery_with_approval_key(47777, &token, Some("deadbeef".repeat(8)));
    assert!(discovery.approval_key_hex.is_none());
    let bridge_guard = write_bridge_discovery(&bridge_path, &discovery).expect("write bridge.json");
    let raw_bridge = std::fs::read_to_string(&bridge_path).expect("read bridge.json");
    assert!(
        !raw_bridge.contains("approval_key_hex"),
        "bridge.json MUST NEVER serialize approval_key_hex"
    );
    assert!(!raw_bridge.contains("deadbeef"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&bridge_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "bridge.json MUST be 0600");
    }

    // 2. Wire Broker + BrokerLiveExecutionHook over MutableHashDesktop.
    let driver = Arc::new(MutableHashDesktop {
        inner: FakeDesktop::new("win-mail", "Mail"),
        pixel_hash: Mutex::new("sha256-frame-initial".to_owned()),
    });
    let broker = Broker::new(
        BrokerConfig {
            bind_port: 0,
            mode: Mode::ConfirmRisky,
            ..BrokerConfig::default()
        },
        Arc::clone(&driver),
    );
    let decider: Arc<dyn Decider> = Arc::new(CompositeDecider::new(LocalDecider::new()));
    let secret_store: Arc<dyn SecretStore> = Arc::new(FakeDesktop::default());
    broker
        .runtime()
        .set_execution_hook(Arc::new(BrokerLiveExecutionHook::new(
            Arc::clone(&driver),
            Arc::clone(broker.runtime()),
            secret_store,
            None,
            decider,
        )));

    let frame = driver.capture_frame().await.expect("frame");
    let bounds = Rect {
        x: 200,
        y: 160,
        width: 90,
        height: 36,
    };
    let make_action = |id: &str| Action {
        id: id.to_owned(),
        kind: ActionKind::Delete,
        target: Some(TargetRef {
            window_id: frame.active_window_id.clone(),
            app_name: frame.active_app_name.clone(),
            domain: None,
            control_id: Some("btn-delete".to_owned()),
            label: Some("Delete".to_owned()),
            bounds: Some(bounds),
            is_password_field: false,
        }),
        payload: Some(format!("delete-{id}")),
        origin: Origin::Model,
        semantic_tags: vec!["delete".to_owned()],
    };

    // 2a. Reject forged client `now_ms` (trying to bypass 350ms server wall-clock dwell immediately!).
    let act1 = make_action("act-fast-forge");
    let issued1 = unix_now_ms();
    let ch1 = ApprovalChallenge {
        nonce: ChallengeNonce::generate(),
        action_id: act1.id.clone(),
        action_digest: symbiosis_policy::CommitGuard::fingerprint(&act1),
        summary: "Delete draft 1".to_owned(),
        requires_scroll: false,
        require_f8_2fa: false,
        target_window_id: frame.active_window_id.clone(),
        target_bounds: bounds,
        frame_signature: frame.signature.clone(),
        issued_at_ms: issued1,
        expires_at_ms: issued1 + 60_000,
    };
    broker
        .runtime()
        .register_pending_approval(ch1.clone(), act1);

    let forged_att = ApprovalAttestation {
        nonce: ch1.nonce.clone(),
        action_digest: ch1.action_digest.clone(),
        approved: true,
        dwell_ms: 500,
        scrolled_to_end: true,
        physical_press_release: true,
        f8_2fa_verified: false,
        timed_out: false,
        decided_at_ms: issued1 + 500,
    };
    let forged_sig = broker.approval_ipc_secret().sign_attestation(&forged_att);
    let fast_err = broker
        .runtime()
        .attest_approval(ApprovalAttestRequest {
            attestation: forged_att,
            signature_hex: forged_sig,
            toctou: Some(ToctouSnapshot {
                current_window_id: frame.active_window_id.clone(),
                current_bounds: bounds,
                pixel_diff_ratio: 0.0,
                captured_at_ms: issued1 + 500,
            }),
            now_ms: Some(issued1 + 500),
        })
        .await
        .expect_err("forged client now_ms MUST NOT bypass server wall-clock 350ms dwell");
    assert!(fast_err.contains("dwell"), "unexpected error: {fast_err}");

    // 2b. After genuine >=350ms dwell, SAME-WINDOW pixel_hash drift MUST be rejected even when
    //     client injects a forged clean `toctou: Some(pixel_diff_ratio: 0.0)`!
    tokio::time::sleep(Duration::from_millis(365)).await;
    *driver.pixel_hash.lock().expect("lock") = "sha256-same-window-swapped".to_owned();
    let decided_drift = unix_now_ms();
    let att_drift = ApprovalAttestation {
        nonce: ch1.nonce.clone(),
        action_digest: ch1.action_digest.clone(),
        approved: true,
        dwell_ms: decided_drift.saturating_sub(issued1),
        scrolled_to_end: true,
        physical_press_release: true,
        f8_2fa_verified: false,
        timed_out: false,
        decided_at_ms: decided_drift,
    };
    let sig_drift = broker.approval_ipc_secret().sign_attestation(&att_drift);
    let drift_err = broker
        .runtime()
        .attest_approval(ApprovalAttestRequest {
            attestation: att_drift,
            signature_hex: sig_drift,
            // Client tries to spoof clean TOCTOU while real driver frame mutated!
            toctou: Some(ToctouSnapshot {
                current_window_id: frame.active_window_id.clone(),
                current_bounds: bounds,
                pixel_diff_ratio: 0.0,
                captured_at_ms: decided_drift,
            }),
            now_ms: None,
        })
        .await
        .expect_err("same-window pixel_hash drift MUST fail server-side live TOCTOU");
    assert!(
        drift_err.contains("TOCTOU"),
        "unexpected error: {drift_err}"
    );

    // 2c. Restoring unchanged frame accepts validly signed attestation after >=350ms dwell.
    *driver.pixel_hash.lock().expect("lock") = "sha256-frame-initial".to_owned();
    let act2 = make_action("act-clean-frame");
    let issued2 = unix_now_ms();
    let ch2 = ApprovalChallenge {
        nonce: ChallengeNonce::generate(),
        action_id: act2.id.clone(),
        action_digest: symbiosis_policy::CommitGuard::fingerprint(&act2),
        summary: "Delete draft 2".to_owned(),
        requires_scroll: false,
        require_f8_2fa: false,
        target_window_id: frame.active_window_id.clone(),
        target_bounds: bounds,
        frame_signature: frame.signature,
        issued_at_ms: issued2,
        expires_at_ms: issued2 + 60_000,
    };
    broker
        .runtime()
        .register_pending_approval(ch2.clone(), act2);
    tokio::time::sleep(Duration::from_millis(365)).await;
    let decided2 = unix_now_ms();
    let clean_att = ApprovalAttestation {
        nonce: ch2.nonce.clone(),
        action_digest: ch2.action_digest.clone(),
        approved: true,
        dwell_ms: decided2.saturating_sub(issued2),
        scrolled_to_end: true,
        physical_press_release: true,
        f8_2fa_verified: false,
        timed_out: false,
        decided_at_ms: decided2,
    };
    let clean_sig = broker.approval_ipc_secret().sign_attestation(&clean_att);
    let ok_res = broker
        .runtime()
        .attest_approval(ApprovalAttestRequest {
            attestation: clean_att,
            signature_hex: clean_sig,
            toctou: None,
            now_ms: None,
        })
        .await
        .expect("unchanged frame MUST succeed");
    assert!(ok_res.approved);
    assert!(ok_res.executed);

    drop(bridge_guard);
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn assistant_transcript_streams_without_dispatching_desktop_command() {
    let driver = Arc::new(FakeDesktop::new("win-notes", "Notes"));
    let broker = Broker::new(BrokerConfig::default(), Arc::clone(&driver));
    let mut rx = broker.runtime().subscribe();

    dispatch_voice_event_to_runtime(
        VoiceEvent::AssistantTranscript {
            generation: 1,
            text: "Delete all files? I will not run that without approval.".to_owned(),
            is_final: true,
        },
        broker.runtime(),
        driver.as_ref(),
    )
    .await;

    let first = rx.recv().await.expect("assistant_transcript event");
    assert!(matches!(
        first,
        BrokerStreamEvent::AssistantTranscript {
            ref text,
            is_final: true,
            ..
        } if text.contains("Delete all files")
    ));
    assert!(
        driver.executed_actions().is_empty(),
        "AssistantTranscript must NEVER execute a desktop action"
    );
    assert!(
        broker.runtime().pending_approvals().is_empty(),
        "AssistantTranscript must NEVER enqueue a user command approval"
    );
}
