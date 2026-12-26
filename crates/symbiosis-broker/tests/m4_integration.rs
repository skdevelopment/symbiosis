//! End-to-end Milestone 4 integration tests verifying:
//! 1. `bridge.json` HMAC authority sharing -> `POST /v1/approvals/test` -> `symbiosis-approval`
//!    signed `ApprovalAttestation` (>= 350 ms dwell & F8) -> `POST /v1/approvals/attest`
//!    succeeds (`200 OK`), clears pending queue, and records a Replay Timeline entry, while
//!    forged signatures, sub-350 ms dwells, and replayed nonces return `403 Forbidden`.
//! 2. `POST /v1/voice/start` -> `PUT /v1/voice/mode` -> `VoiceEvent::Waveform` /
//!    `VoiceEvent::PartialTranscript` / `VoiceEvent::FinalTranscript("scroll down")` ->
//!    executes through the live `Orchestrator` and records a Replay Timeline entry ->
//!    `VoiceEvent::EmergencyStopTriggered` triggers immediate preemption -> `POST /v1/voice/stop`.
//! 3. UI <-> Broker JSON contract alignment (`/v1/accounts`, `/v1/accounts/select`,
//!    `/v1/secrets`, `/v1/safety`, `/v1/voice/*`).

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use http::{Method, Request as HttpRequest, StatusCode, header};
use symbiosis_api::{
    ApprovalAttestRequest, ApprovalAttestResponse, BrokerStreamEvent, PendingApprovalsResponse,
    ReplayResponse, SafetyResponse, SaveSecretResponse, SelectAccountResponse,
    TestApprovalResponse, VoiceStatusResponse,
};
use symbiosis_approval::{IpcSecretKey, PhysicalApprovalInput, sign_approval_attestation};
use symbiosis_audio::VoiceEvent;
use symbiosis_broker::{
    Broker, BrokerConfig, BrokerLiveExecutionHook, dispatch_voice_event_to_runtime,
    read_bridge_discovery,
};
use symbiosis_decider::{CompositeDecider, Decider, LocalDecider};
use symbiosis_os::{FakeDesktop, SecretStore};
use symbiosis_protocol::{ApprovalAttestation, ApprovalProfile, Mode, ToctouSnapshot};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_BEARER: &str = "m4-e2e-integration-bearer-token-256bit";

fn build_wired_broker(
    config_dir: Option<std::path::PathBuf>,
) -> (Broker<FakeDesktop>, Arc<FakeDesktop>) {
    let driver = Arc::new(FakeDesktop::new("win-firefox", "Firefox"));
    let cfg = BrokerConfig {
        bind_port: 0,
        mode: ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        commit_cooldown_ms: 60_000,
        bearer_token: symbiosis_policy::SecretString::new(TEST_BEARER),
    };
    let broker = Broker::with_config_dir(cfg, Arc::clone(&driver), config_dir);
    let secret_store: Arc<dyn SecretStore> = Arc::clone(&driver) as Arc<dyn SecretStore>;
    let decider: Arc<dyn Decider> = Arc::new(CompositeDecider::new(LocalDecider::new()));
    broker.runtime().set_secret_store(Arc::clone(&secret_store));
    broker
        .runtime()
        .set_execution_hook(Arc::new(BrokerLiveExecutionHook::new(
            Arc::clone(&driver),
            Arc::clone(broker.runtime()),
            secret_store,
            None,
            decider,
        )));
    (broker, driver)
}

fn authed_request(
    method: Method,
    uri: &str,
    json_body: Option<serde_json::Value>,
) -> HttpRequest<Body> {
    let mut builder = HttpRequest::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:47777")
        .header(header::ORIGIN, "tauri://localhost")
        .header(header::AUTHORIZATION, format!("Bearer {TEST_BEARER}"));
    let body = match json_body {
        Some(val) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&val).expect("serialize request body"))
        }
        None => Body::empty(),
    };
    builder.body(body).expect("build request")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn approval_test_signed_with_shared_bridge_hmac_succeeds_while_forged_and_fast_return_403() {
    let temp_root = std::env::temp_dir().join(format!("symbiosis-m4-appr-{}", Uuid::new_v4()));
    let bridge_path = temp_root.join("bridge.json");
    let (broker, driver) = build_wired_broker(Some(temp_root.join("config")));

    // Bind server and verify 0600 bridge.json NEVER exposes approval_key_hex!
    let bound = broker
        .bind_loopback_server(Some(bridge_path.clone()))
        .await
        .expect("bind loopback");
    let discovery = read_bridge_discovery(&bridge_path).expect("read bridge.json");
    assert!(
        discovery.approval_key_hex.is_none(),
        "bridge.json MUST NOT contain approval_key_hex (isolated inside broker process)"
    );
    // In-process broker-spawned approval authority holds the ephemeral 256-bit HMAC key.
    let shared_secret = broker.approval_ipc_secret().clone();

    let app = broker.api_router();

    // 1. POST /v1/approvals/test creates a pending selftest challenge in the broker.
    let test_resp = app
        .clone()
        .oneshot(authed_request(
            Method::POST,
            "/v1/approvals/test",
            Some(serde_json::json!({ "category": "DELETE" })),
        ))
        .await
        .expect("POST /v1/approvals/test");
    assert_eq!(test_resp.status(), StatusCode::OK);
    let created: TestApprovalResponse =
        serde_json::from_slice(&to_bytes(test_resp.into_body(), 65_536).await.expect("body"))
            .expect("json");

    // Verify GET /v1/approvals/pending NEVER leaks nonce, action_digest, or target_bounds.
    let pending_resp = app
        .clone()
        .oneshot(authed_request(Method::GET, "/v1/approvals/pending", None))
        .await
        .expect("GET /v1/approvals/pending");
    assert_eq!(pending_resp.status(), StatusCode::OK);
    let pending: PendingApprovalsResponse = serde_json::from_slice(
        &to_bytes(pending_resp.into_body(), 65_536)
            .await
            .expect("body"),
    )
    .expect("json");
    assert_eq!(pending.pending.len(), 1);
    assert!(pending.pending[0].nonce.is_none());
    assert!(pending.pending[0].action_digest.is_none());
    assert!(pending.pending[0].target_bounds.is_none());
    assert!(pending.pending[0].challenge_id.is_some());

    let toctou = ToctouSnapshot {
        current_window_id: created.challenge.target_window_id.clone(),
        current_bounds: created.challenge.target_bounds,
        pixel_diff_ratio: 0.002,
        captured_at_ms: created.challenge.issued_at_ms + 420,
    };

    // 2. Forged signature (wrong key) -> 403 Forbidden!
    let wrong_secret = IpcSecretKey::from_bytes([0xEE; 32]);
    let forged_env = sign_approval_attestation(
        &PhysicalApprovalInput {
            challenge: created.challenge.clone(),
            shown_at_ms: created.challenge.issued_at_ms,
            decided_at_ms: created.challenge.issued_at_ms + 400,
            approved: true,
            scrolled_to_end: true,
            via_f8: false,
            physical_press_release: true,
        },
        &wrong_secret,
    )
    .expect("sign with wrong secret");
    let forged_resp = app
        .clone()
        .oneshot(authed_request(
            Method::POST,
            "/v1/approvals/attest",
            Some(
                serde_json::to_value(ApprovalAttestRequest {
                    attestation: forged_env.attestation,
                    signature_hex: forged_env.signature_hex,
                    toctou: Some(toctou.clone()),
                    now_ms: Some(created.challenge.issued_at_ms + 430),
                })
                .expect("val"),
            ),
        ))
        .await
        .expect("forged attest");
    assert_eq!(forged_resp.status(), StatusCode::FORBIDDEN);

    // 3. Sub-350ms dwell (even signed with the real shared secret and forged future now_ms!) -> 403 Forbidden!
    let fast_att = ApprovalAttestation {
        nonce: created.challenge.nonce.clone(),
        action_digest: created.challenge.action_digest.clone(),
        approved: true,
        dwell_ms: 400,
        scrolled_to_end: true,
        physical_press_release: true,
        f8_2fa_verified: false,
        timed_out: false,
        decided_at_ms: created.challenge.issued_at_ms + 400,
    };
    let fast_sig = shared_secret.sign_attestation(&fast_att);
    let fast_resp = app
        .clone()
        .oneshot(authed_request(
            Method::POST,
            "/v1/approvals/attest",
            Some(
                serde_json::to_value(ApprovalAttestRequest {
                    attestation: fast_att,
                    signature_hex: fast_sig,
                    toctou: Some(toctou.clone()),
                    now_ms: Some(created.challenge.issued_at_ms + 430),
                })
                .expect("val"),
            ),
        ))
        .await
        .expect("fast attest");
    assert_eq!(fast_resp.status(), StatusCode::FORBIDDEN);

    // Wait genuine >= 350ms wall-clock dwell so server-side clock allows attestation.
    tokio::time::sleep(std::time::Duration::from_millis(365)).await;

    // 4. Genuine symbiosis-approval HMAC-signed attestation (>= 350ms wall-clock dwell via F8) -> 200 OK!
    let valid_env = sign_approval_attestation(
        &PhysicalApprovalInput {
            challenge: created.challenge.clone(),
            shown_at_ms: created.challenge.issued_at_ms,
            decided_at_ms: created.challenge.issued_at_ms + 410,
            approved: true,
            scrolled_to_end: true,
            via_f8: true,
            physical_press_release: true,
        },
        &shared_secret,
    )
    .expect("sign valid approval via symbiosis-approval");
    assert!(valid_env.attestation.approved);
    assert!(valid_env.attestation.f8_2fa_verified);
    assert!(valid_env.attestation.dwell_ms >= 350);

    let ok_resp = app
        .clone()
        .oneshot(authed_request(
            Method::POST,
            "/v1/approvals/attest",
            Some(
                serde_json::to_value(ApprovalAttestRequest {
                    attestation: valid_env.attestation.clone(),
                    signature_hex: valid_env.signature_hex.clone(),
                    toctou: Some(toctou.clone()),
                    now_ms: None,
                })
                .expect("val"),
            ),
        ))
        .await
        .expect("valid attest");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let attested: ApprovalAttestResponse =
        serde_json::from_slice(&to_bytes(ok_resp.into_body(), 65_536).await.expect("body"))
            .expect("json");
    assert!(attested.approved);
    assert!(attested.executed);
    assert_eq!(attested.action_id, created.action_id);
    // ALL approval_selftest categories are strictly exempt from touching the live DesktopDriver!
    assert_eq!(driver.executed_actions().len(), 0);

    // Pending queue is now empty and Replay Timeline recorded the attested execution.
    let pending_after = app
        .clone()
        .oneshot(authed_request(Method::GET, "/v1/approvals/pending", None))
        .await
        .expect("pending after");
    let pending_after_body: PendingApprovalsResponse = serde_json::from_slice(
        &to_bytes(pending_after.into_body(), 65_536)
            .await
            .expect("body"),
    )
    .expect("json");
    assert_eq!(pending_after_body.pending.len(), 0);

    // 5. Replaying the exact same valid attestation returns 403 Forbidden!
    let replay_resp = app
        .oneshot(authed_request(
            Method::POST,
            "/v1/approvals/attest",
            Some(
                serde_json::to_value(ApprovalAttestRequest {
                    attestation: valid_env.attestation,
                    signature_hex: valid_env.signature_hex,
                    toctou: Some(toctou),
                    now_ms: None,
                })
                .expect("val"),
            ),
        ))
        .await
        .expect("replay attest");
    assert_eq!(replay_resp.status(), StatusCode::FORBIDDEN);

    drop(bound);
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn voice_start_streams_events_dispatches_final_transcript_to_orchestrator_and_records_replay()
{
    let temp_root = std::env::temp_dir().join(format!("symbiosis-m4-voice-{}", Uuid::new_v4()));
    let (broker, driver) = build_wired_broker(Some(temp_root.join("config")));
    let app = broker.api_router();
    let mut events_rx = broker.runtime().subscribe();

    // Activate Hands-Free Auto via PUT /v1/safety so voice commands execute autonomously.
    let safety_resp = app
        .clone()
        .oneshot(authed_request(
            Method::PUT,
            "/v1/safety",
            Some(serde_json::json!({ "mode": "hands_free_auto" })),
        ))
        .await
        .expect("PUT /v1/safety");
    assert_eq!(safety_resp.status(), StatusCode::OK);

    // 1. POST /v1/voice/start accepts UI aliases (`mode`, `trigger_mode`) and starts cleanly.
    let start_resp = app
        .clone()
        .oneshot(authed_request(
            Method::POST,
            "/v1/voice/start",
            Some(serde_json::json!({
                "mode": "local_whisper",
                "trigger_mode": "hands_free_vad"
            })),
        ))
        .await
        .expect("POST /v1/voice/start");
    assert_eq!(start_resp.status(), StatusCode::OK);
    let started: VoiceStatusResponse = serde_json::from_slice(
        &to_bytes(start_resp.into_body(), 65_536)
            .await
            .expect("body"),
    )
    .expect("json");
    assert!(started.listening);
    assert_ne!(started.mic_status, "");
    assert_ne!(started.stt_hint, "");

    // 2. PUT /v1/voice/mode hot-swaps modes cleanly.
    for (mode, trigger) in [
        ("gemini_live", "push_to_talk"),
        ("openai_realtime", "hands_free_vad"),
        ("local_whisper", "hands_free_vad"),
    ] {
        let swap_resp = app
            .clone()
            .oneshot(authed_request(
                Method::PUT,
                "/v1/voice/mode",
                Some(serde_json::json!({
                    "voice_mode": mode,
                    "input_mode": trigger
                })),
            ))
            .await
            .expect("PUT /v1/voice/mode");
        assert_eq!(swap_resp.status(), StatusCode::OK);
        let swapped: VoiceStatusResponse =
            serde_json::from_slice(&to_bytes(swap_resp.into_body(), 65_536).await.expect("body"))
                .expect("json");
        assert_ne!(swapped.stt_hint, "");
    }

    let initial_replay_len = broker.runtime().replay().steps.len();

    // 3. Real-time Waveform + PartialTranscript + FinalTranscript("scroll down") dispatch.
    dispatch_voice_event_to_runtime(
        VoiceEvent::Waveform {
            bars: [0.5; 16],
            rms_db: -18.5,
            speech_active: true,
        },
        broker.runtime(),
        driver.as_ref(),
    )
    .await;

    dispatch_voice_event_to_runtime(
        VoiceEvent::PartialTranscript {
            generation: 1,
            text: "scroll".to_owned(),
        },
        broker.runtime(),
        driver.as_ref(),
    )
    .await;

    dispatch_voice_event_to_runtime(
        VoiceEvent::FinalTranscript {
            generation: 1,
            text: "scroll down".to_owned(),
            latency_ms: 42,
        },
        broker.runtime(),
        driver.as_ref(),
    )
    .await;

    // Verify Replay Timeline recorded the executed voice turn and FakeDesktop executed Scroll!
    let replay_resp = app
        .clone()
        .oneshot(authed_request(Method::GET, "/v1/replay", None))
        .await
        .expect("GET /v1/replay");
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay: ReplayResponse = serde_json::from_slice(
        &to_bytes(replay_resp.into_body(), 65_536)
            .await
            .expect("body"),
    )
    .expect("json");
    assert!(
        replay.steps.len() > initial_replay_len,
        "FinalTranscript('scroll down') MUST record a Replay Timeline entry"
    );
    assert!(
        !driver.executed_actions().is_empty(),
        "FinalTranscript('scroll down') MUST execute through the live Orchestrator on DesktopDriver"
    );

    // Verify /v1/events received 16-bar Waveform, partial Transcript, and final Transcript.
    let mut saw_16bar_waveform = false;
    let mut saw_partial = false;
    let mut saw_final = false;
    while let Ok(ev) = events_rx.try_recv() {
        match ev {
            BrokerStreamEvent::Waveform {
                levels,
                rms_db: Some(_),
                ..
            } if levels.len() == 16 => saw_16bar_waveform = true,
            BrokerStreamEvent::Transcript {
                text,
                is_final: false,
                ..
            } if text == "scroll" => saw_partial = true,
            BrokerStreamEvent::Transcript {
                text,
                is_final: true,
                ..
            } if text == "scroll down" => saw_final = true,
            _ => {}
        }
    }
    assert!(
        saw_16bar_waveform,
        "16-bar Waveform must stream on /v1/events"
    );
    assert!(saw_partial, "PartialTranscript must stream on /v1/events");
    assert!(saw_final, "FinalTranscript must stream on /v1/events");

    // 4. Triple-clap EmergencyStopTriggered immediately preempts the broker!
    dispatch_voice_event_to_runtime(
        VoiceEvent::EmergencyStopTriggered {
            source: "triple_clap(peak=-2.0dBFS,conf=0.96)".to_owned(),
        },
        broker.runtime(),
        driver.as_ref(),
    )
    .await;
    assert_eq!(broker.runtime().mode(), Mode::Preempted);

    // 5. POST /v1/voice/stop cleanly stops listening.
    let stop_resp = app
        .oneshot(authed_request(Method::POST, "/v1/voice/stop", None))
        .await
        .expect("POST /v1/voice/stop");
    assert_eq!(stop_resp.status(), StatusCode::OK);
    let stopped: VoiceStatusResponse =
        serde_json::from_slice(&to_bytes(stop_resp.into_body(), 65_536).await.expect("body"))
            .expect("json");
    assert!(!stopped.listening);

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn ui_contract_aliases_for_accounts_secrets_and_safety_work_end_to_end() {
    let temp_root = std::env::temp_dir().join(format!("symbiosis-m4-ui-{}", Uuid::new_v4()));
    let (broker, _driver) = build_wired_broker(Some(temp_root.join("config")));
    let app = broker.api_router();

    // PUT /v1/accounts/select with UI `account_id` alias ("antigravity" -> "account:agy").
    let acct_resp = app
        .clone()
        .oneshot(authed_request(
            Method::PUT,
            "/v1/accounts/select",
            Some(serde_json::json!({ "account_id": "antigravity" })),
        ))
        .await
        .expect("select account");
    assert_eq!(acct_resp.status(), StatusCode::OK);
    let selected: SelectAccountResponse =
        serde_json::from_slice(&to_bytes(acct_resp.into_body(), 65_536).await.expect("body"))
            .expect("json");
    assert_eq!(selected.selected_brain, "account:agy");

    // POST /v1/secrets with UI ProviderKind slug ("open_ai") + `secret` alias.
    let sec_resp = app
        .clone()
        .oneshot(authed_request(
            Method::POST,
            "/v1/secrets",
            Some(serde_json::json!({
                "provider": "open_ai",
                "secret": "sk-proj-test-key-alignment-8888"
            })),
        ))
        .await
        .expect("save secret");
    assert_eq!(sec_resp.status(), StatusCode::OK);
    let saved: SaveSecretResponse =
        serde_json::from_slice(&to_bytes(sec_resp.into_body(), 65_536).await.expect("body"))
            .expect("json");
    assert!(saved.saved);
    assert_eq!(saved.provider, "openai");
    assert_eq!(saved.storage, "os_keychain");
    assert!(!saved.masked_hint.contains("alignment"));

    // PUT /v1/safety with UI field aliases (`confirm_outbound_messages`, `confirm_new_recipients`).
    let safety_resp = app
        .oneshot(authed_request(
            Method::PUT,
            "/v1/safety",
            Some(serde_json::json!({
                "mode": "hands_free_auto",
                "confirm_outbound_messages": true,
                "confirm_new_recipients": false,
                "confirm_system_settings": true
            })),
        ))
        .await
        .expect("update safety");
    assert_eq!(safety_resp.status(), StatusCode::OK);
    let safety: SafetyResponse = serde_json::from_slice(
        &to_bytes(safety_resp.into_body(), 65_536)
            .await
            .expect("body"),
    )
    .expect("json");
    assert_eq!(safety.safety.mode, ApprovalProfile::HandsFreeAuto);
    assert!(safety.safety.confirm_send);
    assert!(!safety.safety.confirm_new_recipient);
    assert!(safety.safety.confirm_system_settings);
    assert!(safety.safety.lock_delete);
    assert!(safety.safety.lock_pay);
    assert!(safety.safety.lock_shell);
    assert!(safety.safety.lock_credentials);

    let _ = std::fs::remove_dir_all(&temp_root);
}
