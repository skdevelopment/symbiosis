//! Comprehensive tests for hybrid local STT (`SpeculativeStt`, `WhisperArtefactFilter`,
//! `BargeInFilter`, `LoopbackWhisperStt`, `SherpaWorkerStt` SHA-256 + 180 s idle reclaim),
//! enhanced `VoiceGuard`, and real loopback WebSocket tests for `GeminiLiveTransport` and
//! `OpenAiRealtimeTransport`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use symbiosis_audio::{
    ActionAudioState, ActionSettlement, AudioError, BargeInDecision, BargeInFilter,
    BufferedAudioChunk, DEFAULT_MAX_BUFFER_DURATION_MS, FRAME_SAMPLES_16K, FRAME_SAMPLES_24K,
    GeminiLiveConfig, GeminiLiveTransport, LoopbackWhisperConfig, LoopbackWhisperStt,
    OVERLAP_DUCK_GAIN, OpenAiRealtimeConfig, OpenAiRealtimeTransport, RealtimeEvent,
    RealtimeTransport, SAMPLE_RATE_16K, SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION, SherpaModelKind,
    SherpaWorkerConfig, SherpaWorkerStt, SpeculativeStt, SttEngine, ToolCallResponse,
    TranscriptChunk, VerifiedModelArchive, VoiceGuard, WhisperArtefactFilter, compute_bytes_sha256,
    compute_dynamic_audio_ctx, desktop_tool_declarations, verify_model_archive_sha256,
};

struct DelayedMockStt {
    delay_ms: u64,
    response: String,
    calls: usize,
}

#[async_trait]
impl SttEngine for DelayedMockStt {
    async fn transcribe_chunk(
        &mut self,
        _pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        self.calls += 1;
        tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        Ok(Some(TranscriptChunk {
            text: self.response.clone(),
            speculative: true,
            pre_pause_lead_ms: 220,
        }))
    }

    async fn reclaim_if_idle(&mut self, _idle_ms: u64) -> bool {
        false
    }
}

#[test]
fn whisper_artefact_filter_and_word_gated_barge_in() {
    let filter = WhisperArtefactFilter::new();
    for hallucination in [
        "",
        "   ",
        "Thank you.",
        "Thanks for watching!",
        "Please subscribe.",
        "[BLANK_AUDIO]",
        "(coughing)",
        "*door slam*",
        "you you you you",
        "Subtitles by Amara.org",
    ] {
        assert_eq!(
            filter.clean(hallucination),
            None,
            "hallucination '{hallucination}' must be dropped"
        );
    }
    assert_eq!(
        filter.clean("  [noise] Open Firefox please  "),
        Some("Open Firefox please".to_owned())
    );

    let barge_in = BargeInFilter::new(2);
    // Coughs, door slams, fillers, and single non-stop words must NEVER abort an active run
    assert!(matches!(
        barge_in.evaluate("[cough]"),
        BargeInDecision::Ignore { .. }
    ));
    assert!(matches!(
        barge_in.evaluate("uh um hmm"),
        BargeInDecision::Ignore { .. }
    ));
    assert!(matches!(
        barge_in.evaluate("Thank you."),
        BargeInDecision::Ignore { .. }
    ));
    assert!(matches!(
        barge_in.evaluate("actually"),
        BargeInDecision::Ignore { .. }
    ));

    // Explicit multilingual stop phrases trigger immediate interrupt even as a single word
    for stop_input in [
        "Stop!",
        "cancel",
        "Hold on!",
        "para",
        "arrête",
        "stopp",
        "止めて",
        "停止",
        "멈춰",
    ] {
        assert!(
            matches!(
                barge_in.evaluate(stop_input),
                BargeInDecision::InterruptStopPhrase { .. }
            ),
            "expected stop phrase '{stop_input}' to interrupt"
        );
    }

    // Verified multi-word human speech triggers InterruptSpeech
    assert_eq!(
        barge_in.evaluate("Open my calendar instead"),
        BargeInDecision::InterruptSpeech { word_count: 4 }
    );
}

#[tokio::test]
async fn speculative_stt_generation_fenced_retraction_and_commit() {
    let spec = SpeculativeStt::new();
    let slow_engine = Arc::new(Mutex::new(DelayedMockStt {
        delay_ms: 250,
        response: "send the draft".to_owned(),
        calls: 0,
    }));

    let gen1 = spec
        .start_speculative(Arc::clone(&slow_engine), vec![0.1; 1600], 220)
        .await;
    // User keeps talking -> retract before transcription finishes
    let retracted_gen = spec.retract().await;
    assert!(retracted_gen > gen1);
    assert_eq!(
        spec.commit(gen1)
            .await
            .expect("commit retracted returns None"),
        None
    );

    // Start fresh speculative transcription that finishes cleanly
    let fast_engine = Arc::new(Mutex::new(DelayedMockStt {
        delay_ms: 15,
        response: "  Open terminal window  ".to_owned(),
        calls: 0,
    }));
    let gen2 = spec
        .start_speculative(Arc::clone(&fast_engine), vec![0.2; 1600], 230)
        .await;
    let committed = spec
        .commit(gen2)
        .await
        .expect("commit valid gen")
        .expect("expected transcript chunk");
    assert_eq!(committed.text, "Open terminal window");
    assert!(!committed.speculative);
    assert_eq!(committed.pre_pause_lead_ms, 230);
}

async fn run_mock_whisper_server(listener: TcpListener) {
    for _ in 0..2 {
        let (mut sock, _) = listener.accept().await.expect("accept client");
        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        let mut expected_total: Option<usize> = None;
        loop {
            let n = sock.read(&mut chunk).await.expect("read http req");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if expected_total.is_none()
                && let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let headers = String::from_utf8_lossy(&raw[..hdr_end]);
                let content_len = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                expected_total = Some(hdr_end + 4 + content_len);
            }
            if let Some(total) = expected_total
                && raw.len() >= total
            {
                break;
            }
        }
        let req = String::from_utf8_lossy(&raw);
        assert!(
            req.contains("name=\"audio_ctx\""),
            "expected dynamic audio_ctx in multipart upload"
        );

        let (ctype, body) = if req.starts_with("POST /sse ") {
            (
                "text/event-stream",
                "data: {\"delta\":\"Open \"}\n\ndata: {\"delta\":\"the settings\"}\n\ndata: [DONE]\n\n",
            )
        } else {
            ("application/json", "{\"text\":\"Click confirm button\"}")
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes())
            .await
            .expect("write mock whisper response");
    }
}

#[tokio::test]
async fn loopback_whisper_stt_sse_streaming_and_json_fallback() {
    // Reject non-loopback endpoint by default
    let non_loopback = LoopbackWhisperStt::new(LoopbackWhisperConfig {
        endpoint_url: "https://remote.example.com/v1/audio/transcriptions".to_owned(),
        ..LoopbackWhisperConfig::default()
    });
    assert!(non_loopback.is_err());

    // Spawn mock loopback HTTP server serving SSE on /sse and JSON on /json
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback whisper mock");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(run_mock_whisper_server(listener));

    // 1. Streaming SSE delta path
    let mut sse_client = LoopbackWhisperStt::new(LoopbackWhisperConfig {
        endpoint_url: format!("http://{addr}/sse"),
        ..LoopbackWhisperConfig::default()
    })
    .expect("create sse whisper client");

    let audio_1s = vec![0.05_f32; SAMPLE_RATE_16K as usize];
    let mut seen_deltas = Vec::new();
    let chunk = sse_client
        .transcribe_with_deltas(&audio_1s, |d| seen_deltas.push(d.to_owned()))
        .await
        .expect("sse transcribe")
        .expect("non-empty sse chunk");
    assert_eq!(
        seen_deltas,
        vec!["Open ".to_owned(), "the settings".to_owned()]
    );
    assert_eq!(chunk.text, "Open the settings");
    assert_eq!(
        sse_client.last_audio_ctx(),
        Some(compute_dynamic_audio_ctx(1_000))
    );

    // 2. Non-streaming JSON fallback path
    let mut json_client = LoopbackWhisperStt::new(LoopbackWhisperConfig {
        endpoint_url: format!("http://{addr}/json"),
        ..LoopbackWhisperConfig::default()
    })
    .expect("create json whisper client");

    let fallback_chunk = json_client
        .transcribe_chunk(&audio_1s)
        .await
        .expect("json fallback transcribe")
        .expect("non-empty json chunk");
    assert_eq!(fallback_chunk.text, "Click confirm button");

    server.await.expect("mock whisper server finished");
}

#[cfg(unix)]
fn cross_os_mock_worker_command() -> (PathBuf, Vec<String>, Option<PathBuf>) {
    (
        PathBuf::from("/bin/sh"),
        vec![
            "-c".to_owned(),
            "while IFS= read -r _line; do printf '%s\\n' '{\"text\":\"open terminal\"}'; done"
                .to_owned(),
        ],
        None,
    )
}

#[cfg(windows)]
fn cross_os_mock_worker_command() -> (PathBuf, Vec<String>, Option<PathBuf>) {
    let script_path =
        std::env::temp_dir().join(format!("symbiosis-sherpa-mock-{}.ps1", Uuid::new_v4()));
    let script = concat!(
        "while ($null -ne ($line = [Console]::In.ReadLine())) {\r\n",
        "    if ($line.Length -gt 0) {\r\n",
        "        [Console]::Out.WriteLine('{\"text\":\"open terminal\"}')\r\n",
        "        [Console]::Out.Flush()\r\n",
        "    }\r\n",
        "}\r\n"
    );
    std::fs::write(&script_path, script).expect("write temp ps1 worker shim");
    (
        PathBuf::from("powershell"),
        vec![
            "-NoProfile".to_owned(),
            "-NonInteractive".to_owned(),
            "-ExecutionPolicy".to_owned(),
            "Bypass".to_owned(),
            "-File".to_owned(),
            script_path.to_string_lossy().into_owned(),
        ],
        Some(script_path),
    )
}

#[tokio::test]
async fn sherpa_worker_sha256_verification_and_180s_idle_reclaim() {
    let tmp_path = std::env::temp_dir().join(format!("symbiosis-sherpa-{}.bin", Uuid::new_v4()));
    let model_payload = b"mock-sherpa-parakeet-tdt-v3-onnx-archive-bytes";
    tokio::fs::write(&tmp_path, model_payload)
        .await
        .expect("write temp model file");

    let valid_sha = compute_bytes_sha256(model_payload);
    let wrong_sha = "0".repeat(64);

    // 1. Tampered/mismatched SHA-256 must fail verification BEFORE spawning any subprocess
    let bad_archive = VerifiedModelArchive {
        path: tmp_path.clone(),
        expected_sha256: wrong_sha,
        kind: SherpaModelKind::ParakeetTdtV3,
    };
    assert!(matches!(
        verify_model_archive_sha256(&bad_archive).await,
        Err(AudioError::Verification(_))
    ));

    let (bin, args, cleanup_script) = cross_os_mock_worker_command();
    let mut bad_cfg = SherpaWorkerConfig::new(&bin, bad_archive);
    bad_cfg.extra_args.clone_from(&args);
    let mut bad_worker = SherpaWorkerStt::new(bad_cfg);
    assert!(matches!(
        bad_worker.transcribe_chunk(&[0.1; 320]).await,
        Err(AudioError::Verification(_))
    ));
    assert!(!bad_worker.is_worker_running());

    // 2. Verified archive spawns isolated subprocess lazily, transcribes, and auto-terminates at 180 s idle
    let good_archive = VerifiedModelArchive {
        path: tmp_path.clone(),
        expected_sha256: valid_sha.clone(),
        kind: SherpaModelKind::ParakeetTdtV3,
    };
    let mut good_cfg = SherpaWorkerConfig::new(&bin, good_archive);
    good_cfg.extra_args = args;
    let mut worker = SherpaWorkerStt::new(good_cfg);
    assert_eq!(worker.idle_timeout_ms(), 180_000);
    assert!(!worker.is_worker_running());

    let out = worker
        .transcribe_chunk(&[0.1; FRAME_SAMPLES_16K])
        .await
        .expect("sherpa transcribe")
        .expect("expected transcript");
    assert_eq!(out.text, "open terminal");
    assert!(worker.is_worker_running());
    assert_eq!(worker.verified_digest(), Some(valid_sha.as_str()));

    // Below 180 s idle threshold -> stays warm
    assert!(!worker.reclaim_if_idle(179_999).await);
    assert!(worker.is_worker_running());

    // At 180 s idle threshold -> terminates subprocess to reclaim ONNX RAM
    assert!(worker.reclaim_if_idle(180_000).await);
    assert!(!worker.is_worker_running());
    assert_eq!(worker.reclaim_count(), 1);

    // Cleanly respawns on next utterance
    let out2 = worker
        .transcribe_chunk(&[0.2; FRAME_SAMPLES_16K])
        .await
        .expect("sherpa respawn transcribe")
        .expect("expected respawn transcript");
    assert_eq!(out2.text, "open terminal");
    assert!(worker.shutdown().await);

    let _ = tokio::fs::remove_file(&tmp_path).await;
    if let Some(script_path) = cleanup_script {
        let _ = tokio::fs::remove_file(&script_path).await;
    }
}

#[test]
fn voice_guard_2500ms_buffer_drop_on_failure_honest_notice_and_overlap_ducking() {
    let mut guard = VoiceGuard::new();
    assert_eq!(
        guard.max_buffer_duration_ms(),
        DEFAULT_MAX_BUFFER_DURATION_MS
    );
    assert_eq!(guard.submit_utterance("Ready."), Some("Ready.".to_owned()));

    // Executing action: hold up to 2.5 s of speculative completion TTS/transcript
    guard.begin_action();
    assert_eq!(guard.state(), ActionAudioState::Executing);
    assert_eq!(guard.submit_utterance("Done! Email sent."), None);

    // Submit 6 x 500 ms chunks = 3.0 s -> buffer must stay capped at <= 2500 ms
    for idx in 0..6 {
        let chunk = BufferedAudioChunk::new(
            vec![0.5; (SAMPLE_RATE_16K / 2) as usize],
            SAMPLE_RATE_16K,
            Some(format!("chunk-{idx}")),
        );
        assert!(guard.submit_audio_chunk(chunk).is_none());
    }
    assert_eq!(guard.buffered_audio_ms(), 2_500);

    // On failure: drop all hallucinated completion audio/transcripts and substitute honest notice
    let failed = guard.settle_detailed(ActionSettlement::Failed, Some("SMTP timeout"));
    assert_eq!(failed.released_utterances, Vec::<String>::new());
    assert_eq!(failed.released_audio, Vec::<BufferedAudioChunk>::new());
    assert_eq!(failed.dropped_audio_ms, 2_500);
    assert!(failed.dropped_utterances >= 1);
    let notice = failed.honest_notice.expect("must emit honest notice");
    assert!(notice.contains("SMTP timeout"));
    assert_eq!(guard.state(), ActionAudioState::Idle);

    // On denial: also drops buffered completion speech & emits denial notice
    guard.begin_action();
    guard.enter_approval_wait();
    assert_eq!(guard.submit_utterance("Wire transfer complete!"), None);
    let denied = guard.settle_detailed(ActionSettlement::Denied, None);
    assert_eq!(denied.released_utterances, Vec::<String>::new());
    assert!(
        denied
            .honest_notice
            .expect("denial notice")
            .to_lowercase()
            .contains("denied")
    );

    // On success with 0.15x overlap ducking active: flushes ducked audio
    guard.begin_action();
    guard.set_user_overlapping(true);
    let tts_chunk =
        BufferedAudioChunk::new(vec![0.8; 320], SAMPLE_RATE_16K, Some("Sent.".to_owned()));
    assert!(guard.submit_audio_chunk(tts_chunk).is_none());
    let ok = guard.settle_detailed(ActionSettlement::Succeeded, None);
    assert_eq!(ok.released_utterances, vec!["Sent.".to_owned()]);
    assert_eq!(ok.released_audio.len(), 1);
    assert!(ok.honest_notice.is_none());
    let expected_ducked = 0.8 * OVERLAP_DUCK_GAIN;
    assert!((ok.released_audio[0].pcm_f32[0] - expected_ducked).abs() < 1e-5);

    let ducked = guard.duck_playback(&[1.0, -0.5], true);
    assert!((ducked[0] - 0.15).abs() < 1e-5);
    assert!((ducked[1] - (-0.075)).abs() < 1e-5);
}

async fn run_mock_gemini_server(listener: TcpListener) {
    // Connection 1: initial session -> audio -> 1 FPS video -> barge-in -> resumption + goAway
    let (tcp1, _) = listener.accept().await.expect("accept gemini conn 1");
    let mut ws1 = accept_async(tcp1).await.expect("ws handshake 1");

    let setup_msg = ws1.next().await.expect("setup frame").expect("setup ok");
    let setup_json: Value =
        serde_json::from_str(&setup_msg.into_text().expect("text")).expect("json");
    assert_eq!(
        setup_json["setup"]["realtimeInputConfig"]["activityHandling"],
        "START_OF_ACTIVITY_INTERRUPTS"
    );
    ws1.send(Message::Text(
        json!({ "setupComplete": {} }).to_string().into(),
    ))
    .await
    .expect("send setupComplete");

    let audio_msg = ws1.next().await.expect("audio frame").expect("audio ok");
    let audio_json: Value =
        serde_json::from_str(&audio_msg.into_text().expect("text")).expect("json");
    assert_eq!(
        audio_json["realtimeInput"]["audio"]["mimeType"],
        "audio/pcm;rate=16000"
    );
    let audio_bytes = BASE64_STANDARD
        .decode(
            audio_json["realtimeInput"]["audio"]["data"]
                .as_str()
                .expect("b64"),
        )
        .expect("decode audio b64");
    assert_eq!(audio_bytes.len(), FRAME_SAMPLES_16K * 2);

    let video_msg = ws1.next().await.expect("video frame").expect("video ok");
    let video_json: Value =
        serde_json::from_str(&video_msg.into_text().expect("text")).expect("json");
    assert_eq!(
        video_json["realtimeInput"]["video"]["mimeType"],
        "image/jpeg"
    );

    let act_msg = ws1
        .next()
        .await
        .expect("activity frame")
        .expect("activity ok");
    let act_json: Value = serde_json::from_str(&act_msg.into_text().expect("text")).expect("json");
    assert!(act_json["realtimeInput"]["activityStart"].is_object());

    for payload in [
        json!({ "serverContent": { "interrupted": true } }),
        json!({
            "sessionResumptionUpdate": {
                "newHandle": "resume-handle-99",
                "resumable": true
            }
        }),
        json!({ "goAway": { "timeLeft": "12s" } }),
    ] {
        ws1.send(Message::Text(payload.to_string().into()))
            .await
            .expect("send server event");
    }

    // Connection 2: resumed session carrying resumption handle
    let (tcp2, _) = listener.accept().await.expect("accept gemini conn 2");
    let mut ws2 = accept_async(tcp2).await.expect("ws handshake 2");
    let setup2 = ws2.next().await.expect("setup2").expect("setup2 ok");
    let setup2_json: Value =
        serde_json::from_str(&setup2.into_text().expect("text")).expect("json");
    assert_eq!(
        setup2_json["setup"]["sessionResumption"]["handle"],
        "resume-handle-99"
    );
    ws2.send(Message::Text(
        json!({ "setupComplete": {} }).to_string().into(),
    ))
    .await
    .expect("send setupComplete 2");
}

#[tokio::test]
async fn gemini_live_transport_loopback_ws_audio_video_barge_in_and_go_away_resumption() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock gemini ws");
    let addr = listener.local_addr().expect("gemini mock addr");
    let server = tokio::spawn(run_mock_gemini_server(listener));

    let cfg = GeminiLiveConfig::new(
        format!("ws://{addr}"),
        "models/gemini-2.5-flash-native-audio-preview",
    );
    let mut client = GeminiLiveTransport::connect(cfg)
        .await
        .expect("connect gemini live");
    assert_eq!(client.provider_name(), "gemini_live");

    assert!(matches!(
        client.next_event().await.expect("ready"),
        RealtimeEvent::SessionReady { .. }
    ));

    client
        .send_audio(&vec![0.25_f32; FRAME_SAMPLES_16K])
        .await
        .expect("send 16k audio");

    // 1 FPS video frame upload: 1st uploads, immediate 2nd is rate-limited
    assert!(
        client
            .send_video_frame("image/jpeg", &[0xFF, 0xD8, 0xFF, 0xD9])
            .await
            .expect("video 1")
    );
    assert!(
        !client
            .send_video_frame("image/jpeg", &[0xFF, 0xD8, 0xFF, 0xD9])
            .await
            .expect("video 2 throttled")
    );

    client.send_activity_start().await.expect("activityStart");
    assert!(matches!(
        client.next_event().await.expect("interrupted"),
        RealtimeEvent::Interrupted { .. }
    ));
    assert_eq!(
        client.next_event().await.expect("resumption update"),
        RealtimeEvent::SessionResumptionUpdate {
            handle: "resume-handle-99".to_owned(),
            resumable: true,
        }
    );
    assert_eq!(
        client.next_event().await.expect("goAway"),
        RealtimeEvent::GoAway {
            time_left_ms: Some(12_000),
            resumption_handle: Some("resume-handle-99".to_owned()),
        }
    );

    let checkpoint = client
        .resumption_checkpoint()
        .expect("checkpoint persisted")
        .clone();
    assert!(checkpoint.go_away_received);
    assert_eq!(checkpoint.handle, "resume-handle-99");
    let _ = client.close().await;

    // Reconnect seamlessly using saved resumption handle
    let resume_cfg = GeminiLiveConfig::new(
        format!("ws://{addr}"),
        "models/gemini-2.5-flash-native-audio-preview",
    )
    .with_resumption_handle(checkpoint.handle);
    let mut resumed = GeminiLiveTransport::connect(resume_cfg)
        .await
        .expect("reconnect gemini live");
    assert!(matches!(
        resumed.next_event().await.expect("resumed ready"),
        RealtimeEvent::SessionReady { .. }
    ));

    server.await.expect("gemini mock server completed");
}

async fn run_mock_openai_server(listener: TcpListener) {
    let (tcp, _) = listener.accept().await.expect("accept openai conn");
    let mut ws = accept_async(tcp).await.expect("openai ws handshake");

    let msg = ws.next().await.expect("session.update").expect("ok");
    let val: Value = serde_json::from_str(&msg.into_text().expect("text")).expect("json");
    assert_eq!(val["type"], "session.update");
    assert_eq!(val["session"]["input_audio_format"], "pcm16");
    assert_eq!(val["session"]["output_audio_format"], "pcm16");

    ws.send(Message::Text(
        json!({ "type": "session.created", "session": { "id": "sess_oa_1" } })
            .to_string()
            .into(),
    ))
    .await
    .expect("send session.created");

    let append = ws.next().await.expect("append").expect("ok");
    let append_json: Value =
        serde_json::from_str(&append.into_text().expect("text")).expect("json");
    assert_eq!(append_json["type"], "input_audio_buffer.append");
    let decoded = BASE64_STANDARD
        .decode(append_json["audio"].as_str().expect("b64"))
        .expect("decode pcm");
    assert_eq!(decoded.len(), FRAME_SAMPLES_24K * 2);

    let commit = ws.next().await.expect("commit").expect("ok");
    let commit_json: Value =
        serde_json::from_str(&commit.into_text().expect("text")).expect("json");
    assert_eq!(commit_json["type"], "input_audio_buffer.commit");
    let create = ws.next().await.expect("create").expect("ok");
    let create_json: Value =
        serde_json::from_str(&create.into_text().expect("text")).expect("json");
    assert_eq!(create_json["type"], "response.create");

    for payload in [
        json!({ "type": "conversation.item.created", "item": { "id": "item_1" } }),
        json!({ "type": "conversation.item.created", "item": { "id": "item_2" } }),
        json!({ "type": "conversation.item.created", "item": { "id": "item_3" } }),
        json!({
            "type": "response.output_item.added",
            "item": {
                "id": "item_tool_4",
                "type": "function_call",
                "call_id": "call_click_1",
                "name": "desktop_click"
            }
        }),
        json!({
            "type": "response.function_call_arguments.delta",
            "call_id": "call_click_1",
            "delta": "{\"target\":"
        }),
        json!({
            "type": "response.function_call_arguments.delta",
            "call_id": "call_click_1",
            "delta": "\"Send\"}"
        }),
        json!({
            "type": "response.function_call_arguments.done",
            "call_id": "call_click_1",
            "arguments": "{\"target\":\"Send\"}"
        }),
    ] {
        ws.send(Message::Text(payload.to_string().into()))
            .await
            .expect("send openai server event");
    }

    let cancel = ws.next().await.expect("cancel").expect("ok");
    let cancel_json: Value =
        serde_json::from_str(&cancel.into_text().expect("text")).expect("json");
    assert_eq!(cancel_json["type"], "response.cancel");

    let truncate = ws.next().await.expect("truncate").expect("ok");
    let truncate_json: Value =
        serde_json::from_str(&truncate.into_text().expect("text")).expect("json");
    assert_eq!(truncate_json["type"], "conversation.item.truncate");
    assert_eq!(truncate_json["item_id"], "item_3");
    assert_eq!(truncate_json["audio_end_ms"], 420);

    for expected_id in ["item_1", "item_2"] {
        let del = ws.next().await.expect("delete").expect("ok");
        let del_json: Value = serde_json::from_str(&del.into_text().expect("text")).expect("json");
        assert_eq!(del_json["type"], "conversation.item.delete");
        assert_eq!(del_json["item_id"], expected_id);
    }
}

#[tokio::test]
async fn openai_realtime_transport_loopback_ws_24k_barge_in_tools_and_pruning() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock openai ws");
    let addr = listener.local_addr().expect("openai mock addr");
    let server = tokio::spawn(run_mock_openai_server(listener));

    let cfg = OpenAiRealtimeConfig::new(format!("ws://{addr}")).with_max_context_items(2);
    let mut client = OpenAiRealtimeTransport::connect(cfg)
        .await
        .expect("connect openai realtime");
    assert_eq!(client.provider_name(), "openai_realtime");

    assert_eq!(
        client.next_event().await.expect("ready"),
        RealtimeEvent::SessionReady {
            session_id: Some("sess_oa_1".to_owned()),
        }
    );

    client
        .send_audio(&vec![0.1_f32; FRAME_SAMPLES_24K])
        .await
        .expect("append 24k audio");
    client.commit_audio(true).await.expect("commit audio");

    assert_eq!(
        client.next_event().await.expect("delta 1"),
        RealtimeEvent::ToolCallDelta {
            call_id: "call_click_1".to_owned(),
            name: "desktop_click".to_owned(),
            arguments_delta: "{\"target\":".to_owned(),
        }
    );
    assert_eq!(
        client.next_event().await.expect("delta 2"),
        RealtimeEvent::ToolCallDelta {
            call_id: "call_click_1".to_owned(),
            name: "desktop_click".to_owned(),
            arguments_delta: "\"Send\"}".to_owned(),
        }
    );
    assert_eq!(
        client.next_event().await.expect("tool call done"),
        RealtimeEvent::ToolCall {
            call_id: "call_click_1".to_owned(),
            name: "desktop_click".to_owned(),
            arguments_json: "{\"target\":\"Send\"}".to_owned(),
        }
    );

    client
        .truncate_on_barge_in("item_3", 0, 420)
        .await
        .expect("truncate on barge-in");

    assert_eq!(client.tracked_context_len(), 4);
    let pruned = client.prune_context_window().await.expect("prune context");
    assert_eq!(pruned, vec!["item_1".to_owned(), "item_2".to_owned()]);
    assert_eq!(client.tracked_context_len(), 2);

    let _ = client.close().await;
    server.await.expect("openai mock server completed");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gemini_live_skydive_tools_setup_video_tool_response_and_ws1008_pause_lock() {
    // 1. Verify setup payload serialization includes all 10 Skydive desktop functionDeclarations.
    let declarations = desktop_tool_declarations();
    let names: Vec<&str> = declarations
        .iter()
        .filter_map(|d| d.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(
        names,
        vec![
            "launch_or_focus_app",
            "manage_window",
            "click_target",
            "click",
            "move_mouse",
            "type_text",
            "press_keys",
            "scroll",
            "open_url",
            "batch_actions",
            "wait_and_look",
            "read_screen_elements",
        ]
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock skydive gemini ws");
    let addr = listener.local_addr().expect("mock addr");

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(stream).await.expect("ws handshake");

        // Expect setup message with tools[].functionDeclarations
        let setup_msg = ws.next().await.expect("setup").expect("ok");
        let setup_json: Value =
            serde_json::from_str(&setup_msg.into_text().expect("text")).expect("json");
        let fn_decls = setup_json
            .pointer("/setup/tools/0/functionDeclarations")
            .and_then(Value::as_array)
            .expect("setup.tools[0].functionDeclarations present");
        assert_eq!(fn_decls.len(), 12);
        ws.send(Message::Text(
            json!({ "setupComplete": {} }).to_string().into(),
        ))
        .await
        .expect("send setupComplete");

        // Expect initial realtimeInput.video frame
        let vid_msg = ws.next().await.expect("video").expect("ok");
        let vid_json: Value =
            serde_json::from_str(&vid_msg.into_text().expect("text")).expect("json");
        assert_eq!(
            vid_json
                .pointer("/realtimeInput/video/mimeType")
                .and_then(Value::as_str),
            Some("image/jpeg")
        );

        // Emit a toolCall -> client MUST pause all realtimeInput until toolResponse arrives!
        ws.send(Message::Text(
            json!({
                "toolCall": {
                    "functionCalls": [{
                        "id": "call_open_brave_1",
                        "name": "launch_or_focus_app",
                        "args": { "app_name": "Brave" }
                    }]
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send toolCall");

        // Next frame from client MUST be toolResponse (NOT realtimeInput audio/video)!
        let resp_msg = ws.next().await.expect("toolResponse").expect("ok");
        let resp_json: Value =
            serde_json::from_str(&resp_msg.into_text().expect("text")).expect("json");
        assert!(
            resp_json.get("realtimeInput").is_none(),
            "WS 1008 violation: received realtimeInput while toolCall was in flight!"
        );
        assert_eq!(
            resp_json
                .pointer("/toolResponse/functionResponses/0/id")
                .and_then(Value::as_str),
            Some("call_open_brave_1")
        );
        assert_eq!(
            resp_json
                .pointer("/toolResponse/functionResponses/0/response/ok")
                .and_then(Value::as_bool),
            Some(true)
        );

        // Next frame after toolResponse is the resumed post-action realtimeInput.video frame
        let post_vid = ws.next().await.expect("post video").expect("ok");
        let post_vid_json: Value =
            serde_json::from_str(&post_vid.into_text().expect("text")).expect("json");
        assert_eq!(
            post_vid_json
                .pointer("/realtimeInput/video/mimeType")
                .and_then(Value::as_str),
            Some("image/jpeg")
        );

        // Emit another toolCall followed immediately by toolCallCancellation
        ws.send(Message::Text(
            json!({
                "toolCall": {
                    "functionCalls": [{
                        "id": "call_cancel_2",
                        "name": "click",
                        "args": { "x": 500, "y": 500 }
                    }]
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send second toolCall");
        ws.send(Message::Text(
            json!({
                "toolCallCancellation": {
                    "ids": ["call_cancel_2"]
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .expect("send toolCallCancellation");
    });

    let cfg = GeminiLiveConfig::new(
        format!("ws://{addr}"),
        "models/gemini-2.5-flash-native-audio-preview-12-2025",
    )
    .with_system_instruction(SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION)
    .with_desktop_tools(true)
    .with_video_frame_interval_ms(100);

    let mut client = GeminiLiveTransport::connect(cfg)
        .await
        .expect("connect skydive gemini");
    client
        .verify_setup(Duration::from_secs(3))
        .await
        .expect("setupComplete");

    assert!(!client.is_realtime_input_paused());
    assert!(
        client
            .send_video_frame("image/jpeg", b"\xff\xd8\xff\xe0jpeg1")
            .await
            .expect("send initial jpeg")
    );

    // Receive toolCall -> realtimeInput pause lock MUST engage immediately!
    let ev = client.next_event().await.expect("toolCall event");
    assert_eq!(
        ev,
        RealtimeEvent::ToolCall {
            call_id: "call_open_brave_1".to_owned(),
            name: "launch_or_focus_app".to_owned(),
            arguments_json: "{\"app_name\":\"Brave\"}".to_owned(),
        }
    );
    assert!(
        client.is_realtime_input_paused(),
        "realtimeInput MUST be paused while toolCall is in flight"
    );

    // Attempting to send audio/video/activity while paused MUST silently skip (zero WS frames)!
    client
        .send_pcm16_chunk(&vec![42_i16; FRAME_SAMPLES_16K])
        .await
        .expect("paused audio skipped");
    assert!(
        !client
            .send_video_frame_immediate("image/jpeg", b"\xff\xd8\xff\xe0blocked")
            .await
            .expect("paused video skipped")
    );
    client
        .send_activity_start()
        .await
        .expect("paused activityStart skipped");

    // Flush toolResponse -> pause lock releases -> immediate post-action frame transmits cleanly!
    client
        .send_tool_response(vec![ToolCallResponse {
            id: "call_open_brave_1".to_owned(),
            name: "launch_or_focus_app".to_owned(),
            response: json!({ "ok": true, "active_window": "Brave" }),
            scheduling: None,
        }])
        .await
        .expect("send toolResponse");
    assert!(
        !client.is_realtime_input_paused(),
        "realtimeInput MUST resume immediately after toolResponse"
    );
    assert!(
        client
            .send_video_frame_immediate("image/jpeg", b"\xff\xd8\xff\xe0jpeg2")
            .await
            .expect("send post-action jpeg")
    );

    // Receive second toolCall then cancellation -> pause engages then cleanly releases!
    let ev2 = client.next_event().await.expect("toolCall 2");
    assert!(matches!(ev2, RealtimeEvent::ToolCall { .. }));
    assert!(client.is_realtime_input_paused());

    let ev3 = client.next_event().await.expect("toolCallCancellation");
    assert_eq!(
        ev3,
        RealtimeEvent::ToolCallCancellation {
            ids: vec!["call_cancel_2".to_owned()],
        }
    );
    assert!(
        !client.is_realtime_input_paused(),
        "toolCallCancellation MUST release realtimeInput pause lock"
    );

    let _ = client.close().await;
    server.await.expect("mock skydive server completed");
}

#[test]
fn gemini_live_non_blocking_thinking_budget_fast_vad_and_scheduling_payload() {
    let cfg = GeminiLiveConfig::new("wss://example.test/ws", "models/gemini-live-test")
        .with_desktop_tools(true)
        .with_non_blocking_tools(true)
        .with_thinking_budget(Some(128))
        .with_automatic_activity_detection(true);

    let setup = cfg.build_setup_payload();
    assert_eq!(
        setup.pointer("/setup/generationConfig/thinkingConfig/thinkingBudget"),
        Some(&json!(128))
    );
    assert_eq!(
        setup.pointer("/setup/realtimeInputConfig/automaticActivityDetection/disabled"),
        Some(&json!(false))
    );
    assert_eq!(
        setup.pointer(
            "/setup/realtimeInputConfig/automaticActivityDetection/startOfSpeechSensitivity"
        ),
        Some(&json!("START_SENSITIVITY_LOW"))
    );
    assert_eq!(
        setup.pointer("/setup/realtimeInputConfig/automaticActivityDetection/silenceDurationMs"),
        Some(&json!(450))
    );
    assert_eq!(
        setup.pointer("/setup/realtimeInputConfig/automaticActivityDetection/prefixPaddingMs"),
        Some(&json!(160))
    );
    assert_eq!(
        setup.pointer("/setup/contextWindowCompression/slidingWindow"),
        Some(&json!({}))
    );

    // Gemini 4 Live uses `thinkingLevel: "MINIMAL"` instead of `thinkingBudget` (preventing 1007).
    let g4_setup = GeminiLiveConfig::new("wss://example.test/ws", "models/gemini-4-live")
        .with_thinking_budget(Some(0))
        .build_setup_payload();
    assert_eq!(
        g4_setup.pointer("/setup/generationConfig/thinkingConfig/thinkingLevel"),
        Some(&json!("MINIMAL"))
    );
    assert_eq!(
        g4_setup.pointer("/setup/generationConfig/thinkingConfig/thinkingBudget"),
        None
    );
    assert_eq!(
        setup.pointer(
            "/setup/realtimeInputConfig/automaticActivityDetection/endOfSpeechSensitivity"
        ),
        Some(&json!("END_SENSITIVITY_HIGH"))
    );
    let decls = setup
        .pointer("/setup/tools/0/functionDeclarations")
        .and_then(Value::as_array)
        .expect("functionDeclarations");
    assert_eq!(decls.len(), 12);
    assert!(
        decls
            .iter()
            .all(|d| d.get("behavior").and_then(Value::as_str) == Some("NON_BLOCKING")),
        "all desktop declarations must carry behavior=NON_BLOCKING when enabled"
    );

    let payload = symbiosis_audio::build_tool_response_payload(&[
        ToolCallResponse {
            id: "c1".to_owned(),
            name: "click".to_owned(),
            response: json!({ "ok": true }),
            scheduling: Some("WHEN_IDLE".to_owned()),
        },
        ToolCallResponse {
            id: "c2".to_owned(),
            name: "click".to_owned(),
            response: json!({ "ok": false }),
            scheduling: Some("INTERRUPT".to_owned()),
        },
    ]);
    assert_eq!(
        payload.pointer("/toolResponse/functionResponses/0/scheduling"),
        Some(&json!("WHEN_IDLE"))
    );
    assert_eq!(
        payload.pointer("/toolResponse/functionResponses/1/scheduling"),
        Some(&json!("INTERRUPT"))
    );
}
