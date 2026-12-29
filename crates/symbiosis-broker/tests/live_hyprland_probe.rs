#![cfg(target_os = "linux")]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use symbiosis_audio::{
    AudioSpeaker, EarconKind, PlaybackCompletion, SAMPLE_RATE_24K, synthesize_earcon_pcm16,
};
use symbiosis_os::{
    A11yDriver, CaptureDriver, InputDriver, PreemptionMonitor, create_native_driver,
};
use symbiosis_protocol::Point;

fn query_hyprctl_cursor() -> Option<Point> {
    let out = std::process::Command::new("hyprctl")
        .arg("cursorpos")
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let (xs, ys) = text.trim().split_once(',')?;
    Some(Point {
        x: xs.trim().parse().ok()?,
        y: ys.trim().parse().ok()?,
    })
}

#[tokio::test]
#[ignore = "requires live Hyprland Wayland session and PipeWire audio sink"]
#[allow(clippy::too_many_lines)]
async fn live_hyprland_cursor_glide_fast_capture_and_pipewire_drain() {
    let driver = create_native_driver().expect("connect native Wayland driver");

    // 1. Live capture + A11y + scaled JPEG benchmark (target: dramatically faster than 879ms!).
    let t_cap = Instant::now();
    let frame = driver.capture_frame().await.expect("capture_frame");
    let cap_ms = t_cap.elapsed().as_secs_f64() * 1_000.0;

    let t_a11y = Instant::now();
    let controls = driver.focused_controls().await.expect("focused_controls");
    let a11y_ms = t_a11y.elapsed().as_secs_f64() * 1_000.0;

    let t_jpeg = Instant::now();
    let jpeg = driver
        .capture_masked_jpeg()
        .await
        .expect("capture_masked_jpeg")
        .expect("some jpeg");
    let jpeg_ms = t_jpeg.elapsed().as_secs_f64() * 1_000.0;
    let jpeg_kb = u32::try_from(jpeg.len()).unwrap_or(u32::MAX);
    println!(
        "LIVE_CAPTURE: size={}x{} app={} cap_ms={:.1} a11y_ms={:.1} jpeg_ms={:.1} total_ms={:.1} jpeg_kb={:.1} controls={}",
        frame.signature.width,
        frame.signature.height,
        frame.active_app_name,
        cap_ms,
        a11y_ms,
        jpeg_ms,
        cap_ms + a11y_ms + jpeg_ms,
        f64::from(jpeg_kb) / 1024.0,
        controls.len(),
    );
    assert!(
        cap_ms + a11y_ms + jpeg_ms < 400.0,
        "capture + a11y + scaled jpeg should be fast (<400ms)"
    );

    // 2. Live visible smooth cursor glide + ZERO false preemption!
    let orig = query_hyprctl_cursor().expect("hyprctl cursorpos");
    let target = Point {
        x: if orig.x > 400 {
            orig.x - 220
        } else {
            orig.x + 220
        },
        y: if orig.y > 300 {
            orig.y - 120
        } else {
            orig.y + 120
        },
    };
    driver.set_preemption_armed(true);
    let t_move = Instant::now();
    driver.move_cursor(target).await.expect("move_cursor");
    let move_ms = t_move.elapsed().as_secs_f64() * 1_000.0;
    tokio::time::sleep(Duration::from_millis(60)).await;
    let landed = query_hyprctl_cursor().expect("hyprctl cursorpos after move");
    let preempt_after = driver.poll_preemption().await;
    println!(
        "LIVE_CURSOR: orig=({},{}) target=({},{}) landed=({},{}) glide_ms={:.1} false_preempt={:?}",
        orig.x, orig.y, target.x, target.y, landed.x, landed.y, move_ms, preempt_after
    );
    // Restore cursor smoothly back to original position.
    driver.move_cursor(orig).await.expect("restore cursor");
    driver.set_preemption_armed(false);

    assert!(
        landed.x.abs_diff(target.x) <= 32 && landed.y.abs_diff(target.y) <= 32,
        "cursor must visibly move to target ({target:?}), landed at ({landed:?})"
    );
    assert!(
        preempt_after.is_none(),
        "smooth cursor glide MUST NOT trigger false preemption; got {preempt_after:?}"
    );

    // 3. Live PipeWire `pw-cat` AudioSpeaker playback with trailing silence & clean EOF drain!
    let speaker = AudioSpeaker::spawn_host();
    let completions: Arc<Mutex<Vec<PlaybackCompletion>>> = Arc::new(Mutex::new(Vec::new()));
    let cb_list = Arc::clone(&completions);
    speaker.set_completion_listener(move |ev| {
        cb_list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ev);
    });
    let chime = synthesize_earcon_pcm16(EarconKind::ListenStart, SAMPLE_RATE_24K);
    let mut phrase = Vec::with_capacity(chime.len() * 2);
    phrase.extend_from_slice(&chime);
    phrase.extend_from_slice(&chime);
    speaker.play_pcm16(phrase, SAMPLE_RATE_24K);
    speaker.finish_turn();
    assert!(
        speaker.wait_drained(Duration::from_secs(5)).await,
        "pw-cat speaker must drain cleanly to EOF"
    );
    let done = completions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    println!("LIVE_AUDIO: {done:?}");
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].sink, "pw-cat");
    assert_eq!(done[0].reason, "drained");
    assert!(
        done[0].drain_duration_ms <= 50,
        "persistent pw-cat must drain with ~0ms teardown stall (got {}ms)",
        done[0].drain_duration_ms
    );
    assert_eq!(
        speaker.spawn_count(),
        1,
        "persistent pw-cat must spawn exactly once"
    );
}

#[tokio::test]
#[ignore = "requires live Hyprland session and GEMINI_API_KEY"]
#[allow(clippy::too_many_lines)]
async fn live_gemini_live_skydive_ws_setup_video_tool_call_and_audio_reply() {
    use symbiosis_api::{BrokerRuntimeState, UpdateSafetyRequest};
    use symbiosis_audio::{
        DEFAULT_GEMINI_LIVE_MODEL, GeminiLiveConfig, GeminiLiveTransport, RealtimeEvent,
        SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION,
    };
    use symbiosis_broker::DesktopToolExecutor;
    use symbiosis_os::{
        DesktopDriver, FakeDesktop, SecretStore, create_native_secret_store, encode_rgb_to_jpeg,
    };
    use symbiosis_protocol::ApprovalProfile;

    let mut api_key = std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if api_key.is_none()
        && let Ok(store) = create_native_secret_store()
    {
        for key_name in ["provider.gemini.api_key", "voice.gemini_live.api_key"] {
            if let Ok(val) = store.get_secret(key_name).await
                && !val.trim().is_empty()
            {
                api_key = Some(val.trim().to_owned());
                break;
            }
        }
    }
    let api_key = api_key.expect(
        "GEMINI_API_KEY env var or OS SecretStore (provider.gemini.api_key) required for live Gemini Live probe",
    );
    let native_driver = Arc::new(create_native_driver().expect("connect native Wayland driver"));
    let open_windows = native_driver.list_open_windows().await;
    println!("LIVE_HYPRLAND: open_windows_count={}", open_windows.len());

    let (jpeg, use_native_executor) = match native_driver.capture_masked_jpeg().await {
        Ok(Some(bytes)) if !bytes.is_empty() => {
            println!(
                "LIVE_GEMINI_WS: capture_source=native_wayland bytes={}",
                bytes.len()
            );
            (bytes, true)
        }
        other => {
            println!("LIVE_GEMINI_WS: capture_source=dpms_fallback (monitor asleep: {other:?})");
            let rgb = vec![32_u8; 640 * 360 * 3];
            let fallback_jpeg =
                encode_rgb_to_jpeg(&rgb, 640, 360, 65).expect("encode fallback jpeg");
            (fallback_jpeg, false)
        }
    };

    let fake_driver = Arc::new(FakeDesktop::new("win-brave", "Brave"));
    let runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &native_driver.capabilities(),
        None,
    ));
    let _ = runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let native_executor =
        DesktopToolExecutor::new(Arc::clone(&native_driver), Arc::clone(&runtime));
    let fake_executor = DesktopToolExecutor::new(Arc::clone(&fake_driver), Arc::clone(&runtime));

    let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
    let cfg = GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
        .with_api_key(api_key)
        .with_system_instruction(SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION)
        .with_desktop_tools(true)
        .with_automatic_activity_detection(true);

    let t0 = Instant::now();
    let mut transport = GeminiLiveTransport::connect(cfg)
        .await
        .expect("connect live Gemini Live WS");
    transport
        .verify_setup(Duration::from_secs(10))
        .await
        .expect("live Gemini Live setupComplete (must accept 9 desktop tools without 1007/1008)");
    let setup_ms = t0.elapsed().as_millis();
    println!("LIVE_GEMINI_WS: setupComplete_ms={setup_ms}");

    // Stream masked desktop JPEG via realtimeInput.video
    let sent_vid = transport
        .send_video_frame("image/jpeg", &jpeg)
        .await
        .expect("send realtimeInput.video");
    assert!(sent_vid, "initial realtimeInput.video frame must transmit");
    println!("LIVE_GEMINI_WS: sent_masked_jpeg_bytes={}", jpeg.len());

    // Ask Gemini Live to invoke read_screen_elements and reply concisely
    let t_prompt = Instant::now();
    transport
        .send_client_text(
            "Call read_screen_elements right now, then briefly tell me in 5 words what window is active.",
        )
        .await
        .expect("send_client_text");

    let mut saw_tool_call = false;
    let mut saw_audio_bytes = 0_usize;
    let mut assistant_text = String::new();

    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline {
        let ev = tokio::time::timeout(Duration::from_secs(12), transport.next_event())
            .await
            .expect("live Gemini Live event timeout")
            .expect("live Gemini Live recv");

        match ev {
            RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            } => {
                saw_tool_call = true;
                let t_tool = Instant::now();
                assert!(
                    transport.is_realtime_input_paused(),
                    "realtimeInput MUST be paused while toolCall is in flight"
                );
                // Verify paused realtimeInput frames are silently skipped (0 WS 1008 errors!)
                let skipped = transport
                    .send_video_frame_immediate("image/jpeg", &jpeg)
                    .await
                    .expect("paused video skip");
                assert!(
                    !skipped,
                    "paused video frame must not be sent during toolCall"
                );

                let args: serde_json::Value =
                    serde_json::from_str(&arguments_json).unwrap_or_else(|_| serde_json::json!({}));
                let outcome = if use_native_executor {
                    native_executor
                        .execute_tool_call(&call_id, &name, &args)
                        .await
                } else {
                    fake_executor
                        .execute_tool_call(&call_id, &name, &args)
                        .await
                };
                let (resp, post_jpeg) = outcome.into_gemini_tool_response();
                transport
                    .send_tool_response(vec![resp])
                    .await
                    .expect("send toolResponse");
                assert!(
                    !transport.is_realtime_input_paused(),
                    "realtimeInput MUST resume after toolResponse"
                );
                let post_bytes = post_jpeg.unwrap_or_else(|| jpeg.clone());
                let _ = transport
                    .send_video_frame_immediate("image/jpeg", &post_bytes)
                    .await
                    .expect("send post-action video frame");
                let tool_roundtrip_ms = t_tool.elapsed().as_millis();
                println!(
                    "LIVE_GEMINI_WS: toolCall={name} id={call_id} exec_and_respond_ms={tool_roundtrip_ms} first_call_ms={}",
                    t_prompt.elapsed().as_millis()
                );
            }
            RealtimeEvent::AudioDelta { pcm16_le, .. } => {
                saw_audio_bytes += pcm16_le.len();
            }
            RealtimeEvent::TranscriptDelta { text, role, .. } if role != "user" => {
                assistant_text.push_str(&text);
            }
            RealtimeEvent::TurnComplete => {
                println!(
                    "LIVE_GEMINI_WS: turnComplete audio_bytes={saw_audio_bytes} reply=\"{}\" total_ms={}",
                    assistant_text.trim(),
                    t_prompt.elapsed().as_millis()
                );
                if saw_tool_call && (saw_audio_bytes > 0 || !assistant_text.trim().is_empty()) {
                    break;
                }
            }
            RealtimeEvent::Error { message } => {
                panic!("LIVE_GEMINI_WS error (must be 0 WS 1007/1008 errors!): {message}");
            }
            RealtimeEvent::Closed => {
                panic!("LIVE_GEMINI_WS closed unexpectedly before TurnComplete");
            }
            _ => {}
        }
    }

    let _ = transport.close().await;
    assert!(
        saw_tool_call,
        "expected Gemini Live to emit a real toolCall (read_screen_elements)"
    );
    assert!(
        saw_audio_bytes > 0 || !assistant_text.trim().is_empty(),
        "expected spoken audio or assistant transcript after toolResponse"
    );
    assert!(
        !assistant_text.contains("**Initiating"),
        "internal thought tokens must be filtered out of AssistantTranscript; got: {assistant_text}"
    );
}

#[tokio::test]
#[ignore = "requires live Gemini key in OS SecretStore or GEMINI_API_KEY"]
#[allow(clippy::too_many_lines)]
async fn live_broker_port_47792_fast_vision_multi_step_command() {
    use symbiosis_broker::{LiveBrokerOptions, run_live_broker};
    use symbiosis_protocol::ApprovalProfile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_req(
        port: u16,
        token: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut sock = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect broker 47792");
        let payload = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        sock.write_all(req.as_bytes()).await.expect("write req");
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.expect("read resp");
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body_str = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status, body_str)
    }

    // Detect if monitors are awake for full native capture vs DPMS-asleep fallback.
    let monitor_awake = create_native_driver().is_ok_and(|d| {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().ok()?;
            rt.block_on(async { d.capture_masked_jpeg().await.ok().flatten() })
        })
        .join()
        .ok()
        .flatten()
        .is_some()
    });

    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47792-{}", uuid::Uuid::new_v4()));
    let config_dir = temp_root.join("config");
    let bridge_path = temp_root.join("bridge.json");
    let token = "live-probe-47792-token".to_owned();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<(u16, String)>();
    let opts = LiveBrokerOptions {
        bind_port: 47792,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(config_dir.clone()),
        bridge_path: Some(bridge_path.clone()),
        fake_desktop: !monitor_awake,
        spawn_supervisor: false,
    };

    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send((info.addr.port(), info.driver_kind.as_str().to_owned()));
            }
        })
        .await;
    });

    let (port, driver_kind) = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker startup timeout")
        .expect("broker ready");
    assert_eq!(port, 47792);
    println!(
        "LIVE_BROKER_47792: ready port={port} driver={driver_kind} monitor_awake={monitor_awake}"
    );

    // 1. Verify GET /v1/accounts defaults to gemini_live automatically!
    let (acc_status, acc_body) = http_req(port, &token, "GET", "/v1/accounts", None).await;
    assert_eq!(acc_status, 200);
    let acc_json: serde_json::Value = serde_json::from_str(&acc_body).expect("accounts json");
    println!(
        "LIVE_BROKER_47792: selected_brain={} active_provider={} gemini_live_ready={}",
        acc_json["selected_brain"], acc_json["active_provider_name"], acc_json["gemini_live_ready"]
    );
    assert_eq!(acc_json["selected_brain"], serde_json::json!("gemini_live"));
    assert_eq!(acc_json["gemini_live_ready"], serde_json::json!(true));

    // 2. Execute a real multi-step command via POST /v1/session/command!
    let cmd_body = serde_json::json!({
        "text": "open Brave, open a new tab, and go to example.com"
    })
    .to_string();
    let t_cmd = Instant::now();
    let (cmd_status, cmd_resp) =
        http_req(port, &token, "POST", "/v1/session/command", Some(&cmd_body)).await;
    let total_ms = t_cmd.elapsed().as_millis();
    assert_eq!(cmd_status, 200, "command response: {cmd_resp}");
    let cmd_json: serde_json::Value = serde_json::from_str(&cmd_resp).expect("cmd json");
    println!(
        "LIVE_BROKER_47792: total_ms={total_ms} executed={} allowed={} verdict={}",
        cmd_json["executed"], cmd_json["allowed"], cmd_json["verdict"]
    );
    assert_eq!(cmd_json["executed"], serde_json::json!(true));
    assert_eq!(cmd_json["allowed"], serde_json::json!(true));

    // 3. Inspect GET /v1/logs for step latency & zero false preemption!
    let (log_status, log_body) = http_req(port, &token, "GET", "/v1/logs?limit=50", None).await;
    assert_eq!(log_status, 200);
    let log_json: serde_json::Value = serde_json::from_str(&log_body).expect("logs json");
    let entries = log_json["entries"].as_array().expect("log entries");
    let mut saw_fast_vision_complete = false;
    for entry in entries {
        let stage = entry["stage"].as_str().unwrap_or("");
        let msg = entry["message"].as_str().unwrap_or("");
        if stage.starts_with("fast_vision") || stage.starts_with("live_tool") || stage == "preempt"
        {
            println!("LIVE_BROKER_47792_LOG: [{stage}] {msg}");
        }
        assert_ne!(stage, "preempt", "expected ZERO false preemption: {msg}");
        if stage == "fast_vision.complete" {
            saw_fast_vision_complete = true;
        }
    }
    assert!(
        saw_fast_vision_complete,
        "expected fast_vision.complete entry in /v1/logs"
    );

    // Clean up test tab if we actually ran on live native desktop
    if monitor_awake {
        let cleanup_body = serde_json::json!({ "text": "close tab in Brave" }).to_string();
        let _ = http_req(
            port,
            &token,
            "POST",
            "/v1/session/command",
            Some(&cleanup_body),
        )
        .await;
    }

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[ignore = "requires live Hyprland dual-monitor session and GEMINI_API_KEY"]
#[allow(clippy::too_many_lines)]
async fn live_item275_dual_monitor_gemini_non_blocking_latency_and_port_47793() {
    use symbiosis_api::{BrokerRuntimeState, UpdateSafetyRequest};
    use symbiosis_audio::{
        DEFAULT_GEMINI_LIVE_MODEL, GeminiLiveConfig, GeminiLiveTransport, RealtimeEvent,
        SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION,
    };
    use symbiosis_broker::{
        DesktopToolExecutor, DesktopToolStatus, LiveBrokerOptions, ToolCancellationRegistry,
        run_live_broker,
    };
    use symbiosis_os::{DesktopDriver, SecretStore, create_native_secret_store};
    use symbiosis_protocol::ApprovalProfile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn query_active_window_addr() -> Option<String> {
        let out = std::process::Command::new("hyprctl")
            .args(["activewindow", "-j"])
            .output()
            .ok()?;
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        val.get("address")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    }

    async fn req47793(
        port: u16,
        token: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> String {
        let mut sock = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let payload = body.unwrap_or("");
        let r = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        sock.write_all(r.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.expect("read");
        String::from_utf8_lossy(&buf)
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned())
    }

    let orig_cursor = query_hyprctl_cursor();
    let orig_win_addr = query_active_window_addr();

    let driver = Arc::new(create_native_driver().expect("connect native Wayland driver"));
    let runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &driver.capabilities(),
        None,
    ));
    let _ = runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    // 1. Live Capture + 1920px Q75 JPEG benchmark
    let t_cap = Instant::now();
    let frame = driver.capture_frame().await.expect("capture_frame");
    let cap_ms = t_cap.elapsed().as_millis();
    let t_jpeg = Instant::now();
    let jpeg = driver
        .capture_masked_jpeg()
        .await
        .expect("capture_masked_jpeg")
        .expect("some jpeg");
    let jpeg_ms = t_jpeg.elapsed().as_millis();
    let jpeg_len_u32 = u32::try_from(jpeg.len()).unwrap_or(u32::MAX);
    println!(
        "ITEM275_CAPTURE: size={}x{} monitor_bounds={:?} visible_windows={} cap_ms={cap_ms} jpeg_ms={jpeg_ms} jpeg_kb={:.1}",
        frame.signature.width,
        frame.signature.height,
        frame.monitor_bounds,
        frame.visible_windows.len(),
        f64::from(jpeg_len_u32) / 1024.0
    );

    // 2. Dual-monitor normalized coordinate proof on Monitor 0 (HDMI-A-1) and Monitor 1 (DP-1)
    let launch_brave = executor
        .execute_tool_call(
            "dual-focus-m0",
            "launch_or_focus_app",
            &serde_json::json!({ "app_name": "Brave" }),
        )
        .await;
    println!(
        "ITEM275_DUAL_M0_FOCUS: status={:?} latency_ms={} bounds={}",
        launch_brave.status, launch_brave.latency_ms, launch_brave.response_json["monitor_bounds"]
    );
    let move_m0 = executor
        .execute_tool_call(
            "dual-move-m0",
            "move_mouse",
            &serde_json::json!({ "x": 500, "y": 500 }),
        )
        .await;
    let pos_m0 = query_hyprctl_cursor().expect("cursorpos m0");
    println!(
        "ITEM275_DUAL_M0_MOVE: norm=(500,500) landed=({},{}) latency_ms={}",
        pos_m0.x, pos_m0.y, move_m0.latency_ms
    );
    assert!(
        pos_m0.x < 1920 && pos_m0.x.abs_diff(960) <= 20 && pos_m0.y.abs_diff(540) <= 20,
        "Monitor 0 (500,500) MUST land on HDMI-A-1 (~960,540), landed at {pos_m0:?}"
    );

    let launch_orca = executor
        .execute_tool_call(
            "dual-focus-m1",
            "launch_or_focus_app",
            &serde_json::json!({ "app_name": "orca-ide" }),
        )
        .await;
    println!(
        "ITEM275_DUAL_M1_FOCUS: status={:?} latency_ms={} bounds={}",
        launch_orca.status, launch_orca.latency_ms, launch_orca.response_json["monitor_bounds"]
    );
    let move_m1_tb = executor
        .execute_tool_call(
            "dual-move-m1-700",
            "move_mouse",
            &serde_json::json!({ "x": 700, "y": 700 }),
        )
        .await;
    let pos_m1_tb = query_hyprctl_cursor().expect("cursorpos m1 700");
    println!(
        "ITEM275_DUAL_M1_MOVE_700: norm=(700,700) landed=({},{}) latency_ms={}",
        pos_m1_tb.x, pos_m1_tb.y, move_m1_tb.latency_ms
    );
    assert!(
        pos_m1_tb.x >= 4300 && pos_m1_tb.x <= 4350 && pos_m1_tb.y.abs_diff(1007) <= 20,
        "Monitor 1 (700,700) MUST land at ~(4327,1007) on DP-1 (NOT 2408!), landed at {pos_m1_tb:?}"
    );

    let move_m1_side = executor
        .execute_tool_call(
            "dual-move-m1-sidebar",
            "move_mouse",
            &serde_json::json!({ "x": 40, "y": 500 }),
        )
        .await;
    let pos_m1_side = query_hyprctl_cursor().expect("cursorpos m1 sidebar");
    println!(
        "ITEM275_DUAL_M1_SIDEBAR: norm=(40,500) landed=({},{}) latency_ms={}",
        pos_m1_side.x, pos_m1_side.y, move_m1_side.latency_ms
    );
    assert!(
        pos_m1_side.x >= 1932 && pos_m1_side.x <= 2180,
        "Monitor 1 (40,500) MUST land on Orca left sidebar on DP-1 (NOT HDMI-A-1!), landed at {pos_m1_side:?}"
    );

    // 3. Verify batch_actions + cancelled-tool skip on live driver
    let batch_res = executor
        .execute_tool_call(
            "live-batch-1",
            "batch_actions",
            &serde_json::json!({
                "steps": [
                    { "tool": "move_mouse", "x": 500, "y": 500 },
                    { "tool": "wait_ms", "ms": 50 }
                ]
            }),
        )
        .await;
    println!(
        "ITEM275_BATCH: status={:?} latency_ms={} completed={}",
        batch_res.status, batch_res.latency_ms, batch_res.response_json["completed_steps"]
    );
    assert_eq!(batch_res.status, DesktopToolStatus::Executed);

    let cancel_reg = ToolCancellationRegistry::new();
    let ep = cancel_reg.current_epoch();
    cancel_reg.cancel_ids(&["function-call-4532015112830366"]);
    let skipped_outcome = executor
        .execute_tool_call_checked(
            "function-call-4532015112830366",
            "open_url",
            &serde_json::json!({ "url": "https://example.com" }),
            Some(&cancel_reg),
            ep,
        )
        .await;
    assert_eq!(skipped_outcome.status, DesktopToolStatus::Cancelled);
    let logs = runtime.session_logs(20).entries;
    let skipped_line = logs
        .iter()
        .find(|e| e.stage == "live_tool.skipped")
        .expect("live_tool.skipped log entry");
    println!(
        "ITEM275_CANCEL_LOG: [{}] {}",
        skipped_line.stage, skipped_line.message
    );
    assert!(
        skipped_line
            .message
            .contains("function-call-4532015112830366"),
        "function-call ID must NOT be false-positive redacted as card: {}",
        skipped_line.message
    );

    // Restore cursor & focus cleanly before cloud WS tests
    if let Some(addr) = orig_win_addr {
        let _ = std::process::Command::new("hyprctl")
            .args(["dispatch", "focuswindow", &format!("address:{addr}")])
            .output();
    }
    if let Some(pt) = orig_cursor {
        let _ = driver.move_cursor(pt).await;
    }

    // 4. LIVE Gemini Live WebSocket Probe: test NON_BLOCKING + thinkingBudget=128 vs 0 + fast VAD
    let mut api_key = std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if api_key.is_none()
        && let Ok(store) = create_native_secret_store()
    {
        for key_name in ["provider.gemini.api_key", "voice.gemini_live.api_key"] {
            if let Ok(val) = store.get_secret(key_name).await
                && !val.trim().is_empty()
            {
                api_key = Some(val.trim().to_owned());
                break;
            }
        }
    }
    let api_key = api_key.expect("GEMINI_API_KEY or SecretStore key required");
    let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";

    for (label, non_blocking, budget) in [
        ("NON_BLOCKING_tb128", true, Some(128)),
        ("NON_BLOCKING_tb0", true, Some(0)),
    ] {
        let cfg = GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
            .with_api_key(api_key.clone())
            .with_system_instruction(SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION)
            .with_desktop_tools(true)
            .with_non_blocking_tools(non_blocking)
            .with_thinking_budget(budget)
            .with_automatic_activity_detection(true);

        let t_setup = Instant::now();
        let mut transport = GeminiLiveTransport::connect(cfg)
            .await
            .expect("connect Gemini Live WS");
        match transport.verify_setup(Duration::from_secs(10)).await {
            Ok(()) => {
                println!(
                    "ITEM275_GEMINI[{label}]: setupComplete=OK ms={}",
                    t_setup.elapsed().as_millis()
                );
            }
            Err(err) => {
                println!("ITEM275_GEMINI[{label}]: setupComplete=REJECTED err={err}");
                continue;
            }
        }

        let _ = transport.send_video_frame("image/jpeg", &jpeg).await;
        let t_turn = Instant::now();
        transport
            .send_client_text("Read the screen elements and tell me what app is active.")
            .await
            .expect("send prompt");

        let mut first_audio_ms: Option<u128> = None;
        let mut first_tool_ms: Option<u128> = None;
        let mut audio_bytes = 0usize;
        let mut spoken = String::new();
        let mut tool_calls = 0usize;
        let mut ws_error: Option<String> = None;

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            let Ok(Ok(ev)) =
                tokio::time::timeout(Duration::from_secs(10), transport.next_event()).await
            else {
                break;
            };
            match ev {
                RealtimeEvent::AudioDelta { pcm16_le, .. } => {
                    if first_audio_ms.is_none() {
                        first_audio_ms = Some(t_turn.elapsed().as_millis());
                    }
                    audio_bytes += pcm16_le.len();
                }
                RealtimeEvent::TranscriptDelta { text, role, .. } if role != "user" => {
                    spoken.push_str(&text);
                }
                RealtimeEvent::ToolCall {
                    call_id,
                    name,
                    arguments_json,
                } => {
                    if first_tool_ms.is_none() {
                        first_tool_ms = Some(t_turn.elapsed().as_millis());
                    }
                    tool_calls += 1;
                    let args: serde_json::Value = serde_json::from_str(&arguments_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    let out = executor.execute_tool_call(&call_id, &name, &args).await;
                    let (resp, _) = out.into_gemini_tool_response_with_scheduling(non_blocking);
                    if let Err(err) = transport.send_tool_response(vec![resp]).await {
                        ws_error = Some(err.to_string());
                        break;
                    }
                }
                RealtimeEvent::TurnComplete => {
                    if audio_bytes > 0 || tool_calls > 0 {
                        break;
                    }
                }
                RealtimeEvent::Error { message } => {
                    ws_error = Some(message);
                    break;
                }
                RealtimeEvent::Closed => break,
                _ => {}
            }
        }
        let _ = transport.close().await;
        println!(
            "ITEM275_GEMINI[{label}]: first_audio_ms={first_audio_ms:?} first_tool_ms={first_tool_ms:?} tool_calls={tool_calls} audio_bytes={audio_bytes} ws_error={ws_error:?} spoken=\"{}\"",
            spoken.trim()
        );
        assert!(
            ws_error.is_none(),
            "Gemini Live {label} MUST have 0 WS errors, got {ws_error:?}"
        );
    }

    // 5. Ephemeral broker on port 47793: verify /v1/safety round-trip for all 3 Control Levels
    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47793-{}", uuid::Uuid::new_v4()));
    let token = "live-probe-47793-token".to_owned();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u16>();
    let opts = LiveBrokerOptions {
        bind_port: 47793,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(temp_root.join("config")),
        bridge_path: Some(temp_root.join("bridge.json")),
        fake_desktop: true,
        spawn_supervisor: false,
    };
    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send(info.addr.port());
            }
        })
        .await;
    });
    let port = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker 47793 ready")
        .expect("port");
    assert_eq!(port, 47793);

    for (send_mode, expect_safety_mode, expect_runtime) in [
        ("hands_free_auto", "hands_free_auto", "assist"),
        ("confirm_risky", "confirm_risky", "confirm_risky"),
        ("guide", "guide", "observe"),
    ] {
        let body = serde_json::json!({ "mode": send_mode }).to_string();
        let resp = req47793(port, &token, "PUT", "/v1/safety", Some(&body)).await;
        let val: serde_json::Value = serde_json::from_str(&resp).expect("safety json");
        println!("ITEM275_47793_SAFETY[{send_mode}]: {val}");
        assert_eq!(val["safety"]["mode"], serde_json::json!(expect_safety_mode));
        assert_eq!(val["runtime_mode"], serde_json::json!(expect_runtime));
    }

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[ignore = "requires live Hyprland dual-monitor session and GEMINI_API_KEY"]
#[allow(clippy::too_many_lines)]
async fn live_item276_pluggable_gui_grounder_dp1_orca_sidebar_and_port_47794() {
    use symbiosis_broker::{
        LiveBrokerOptions, capture_desktop_observation, extract_jpeg_dimensions, run_live_broker,
    };
    use symbiosis_os::{SecretStore, create_native_secret_store};
    use symbiosis_protocol::ApprovalProfile;
    use symbiosis_providers::{
        AutoCascadeGrounder, DEFAULT_GEMINI_GROUNDER_MODEL, DEFAULT_LOCAL_LLAMA_URL,
        GeminiComputerUseGrounder, GuiGrounder, GuiGroundingRequest, LOCAL_LLAMA_HEALTH_TIMEOUT_MS,
        LocalLlamaGrounder, ProviderSecret, probe_local_llama_health,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn req47794(
        port: u16,
        token: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut sock = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect 47794");
        let payload = body.unwrap_or("");
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        sock.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.expect("read");
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body_str = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status, body_str)
    }

    // 1. Resolve GEMINI_API_KEY from env or OS SecretStore (NEVER printing the key!)
    let mut api_key = std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if api_key.is_none()
        && let Ok(store) = create_native_secret_store()
    {
        for key_name in ["provider.gemini.api_key", "voice.gemini_live.api_key"] {
            if let Ok(val) = store.get_secret(key_name).await
                && !val.trim().is_empty()
            {
                api_key = Some(val.trim().to_owned());
                break;
            }
        }
    }
    let api_key = api_key.expect("GEMINI_API_KEY or SecretStore key required for Item 276 probe");

    // 2. Capture live DP-1 (3440x1440 at (1920, 0)) where orca-ide sits on the left half!
    let prev_addr = std::process::Command::new("hyprctl")
        .args(["activewindow", "-j"])
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        .and_then(|v| v.get("address")?.as_str().map(str::to_owned));

    // Focus orca-ide briefly if active monitor isn't DP-1 so capture targets DP-1.
    let driver = Arc::new(create_native_driver().expect("connect native Wayland driver"));
    let mut obs = capture_desktop_observation(driver.as_ref(), true)
        .await
        .expect("capture initial observation");
    if obs.monitor_bounds.x < 1920 {
        let _ = std::process::Command::new("hyprctl")
            .args(["dispatch", "focuswindow", "class:^(orca-ide)$"])
            .output();
        tokio::time::sleep(Duration::from_millis(120)).await;
        obs = capture_desktop_observation(driver.as_ref(), true)
            .await
            .expect("capture DP-1 observation");
    }

    // Restore previous window immediately after capture so we leave the desktop undisturbed!
    if let Some(ref addr) = prev_addr {
        let _ = std::process::Command::new("hyprctl")
            .args(["dispatch", "focuswindow", &format!("address:{addr}")])
            .output();
    }

    let jpeg = obs
        .masked_jpeg
        .as_ref()
        .expect("DP-1 masked JPEG must be present");
    let (img_w, img_h) =
        extract_jpeg_dimensions(jpeg).unwrap_or((obs.screen_width, obs.screen_height));
    println!(
        "ITEM276_CAPTURE: monitor=({}, {}, {}x{}) jpeg={}x{} bytes={} active_window={}",
        obs.monitor_bounds.x,
        obs.monitor_bounds.y,
        obs.monitor_bounds.width,
        obs.monitor_bounds.height,
        img_w,
        img_h,
        jpeg.len(),
        obs.active_window
    );
    assert_eq!(obs.monitor_bounds.x, 1920, "expected DP-1 origin x=1920");
    assert_eq!(obs.monitor_bounds.width, 3440, "expected DP-1 width=3440");

    // 3. Verify local llama-server health detection (gracefully reports Not running when offline)
    let local_health =
        probe_local_llama_health(DEFAULT_LOCAL_LLAMA_URL, LOCAL_LLAMA_HEALTH_TIMEOUT_MS).await;
    println!(
        "ITEM276_LOCAL_HEALTH: reachable={} status=\"{}\" cmd=\"{}\"",
        local_health.reachable, local_health.status_label, local_health.setup_command
    );

    let target = "coding agent in the left sidebar of Orca";
    let req = GuiGroundingRequest {
        target_description: target,
        jpeg_frame: jpeg,
        image_width: img_w,
        image_height: img_h,
        monitor_origin_x: obs.monitor_bounds.x,
        monitor_origin_y: obs.monitor_bounds.y,
        monitor_width: obs.monitor_bounds.width,
        monitor_height: obs.monitor_bounds.height,
        a11y_candidates: &[],
    };

    // 4. Probe candidate Gemini models (default + computer-use preview + flash-latest) without exposing key!
    for model in [
        DEFAULT_GEMINI_GROUNDER_MODEL,
        "gemini-flash-latest",
        "gemini-2.5-computer-use-preview-10-2025",
    ] {
        let g = GeminiComputerUseGrounder::new(
            "https://generativelanguage.googleapis.com",
            ProviderSecret::new(api_key.clone()),
            model,
            4_500,
        )
        .expect("gemini grounder");
        let _ = g.warm_connection().await;
        match g.ground(&req).await {
            Ok(res) => {
                println!(
                    "ITEM276_GEMINI_PROBE[{}]: px=({}, {}) norm=({}, {}) conf={:.2} latency_ms={:.1}",
                    model,
                    res.x,
                    res.y,
                    res.normalized_x,
                    res.normalized_y,
                    res.confidence,
                    res.latency_ms
                );
            }
            Err(err) => {
                println!("ITEM276_GEMINI_PROBE[{model}]: err={err}");
            }
        }
    }

    // 5. Verify AutoCascadeGrounder (offline local_llama -> graceful fallback to warm Gemini cloud!)
    let offline_local = Arc::new(
        LocalLlamaGrounder::new(DEFAULT_LOCAL_LLAMA_URL, "Dexter-1-0.8B", 500).expect("local"),
    );
    let warm_gemini = Arc::new(
        GeminiComputerUseGrounder::new(
            "https://generativelanguage.googleapis.com",
            ProviderSecret::new(api_key.clone()),
            DEFAULT_GEMINI_GROUNDER_MODEL,
            2_500,
        )
        .expect("warm gemini"),
    );
    let _ = warm_gemini.warm_connection().await;
    // Warm up one call so TLS + HTTP/2 connection pool is hot, then measure live grounded call.
    let _ = warm_gemini.ground(&req).await;

    let cascade = AutoCascadeGrounder::new(Some(offline_local), Some(warm_gemini), 2_500);
    let grounded = cascade
        .ground(&req)
        .await
        .expect("AutoCascadeGrounder must resolve Orca left sidebar via Gemini cloud fallback");
    println!(
        "ITEM276_AUTO_CASCADE: backend={} px=({}, {}) norm=({}, {}) latency_ms={:.1}",
        grounded.backend,
        grounded.x,
        grounded.y,
        grounded.normalized_x,
        grounded.normalized_y,
        grounded.latency_ms
    );
    assert_eq!(grounded.backend, "gemini_computer_use");
    assert!(
        (1932..=2250).contains(&grounded.x),
        "grounded Orca left sidebar X must lie strictly inside 1932..=2250, got x={} (norm_x={})",
        grounded.x,
        grounded.normalized_x
    );
    assert!(
        grounded.latency_ms < 2_500.0,
        "grounded call must stay within bounded timeout (got {:.1} ms)",
        grounded.latency_ms
    );

    // 6. Ephemeral live broker on port 47794 (leaving port 47777 untouched!): verify /v1/grounder API
    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47794-{}", uuid::Uuid::new_v4()));
    let token = "live-probe-47794-token".to_owned();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u16>();
    let opts = LiveBrokerOptions {
        bind_port: 47794,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(temp_root.join("config")),
        bridge_path: Some(temp_root.join("bridge.json")),
        fake_desktop: false,
        spawn_supervisor: false,
    };
    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send(info.addr.port());
            }
        })
        .await;
    });
    let port = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker 47794 ready")
        .expect("port");
    assert_eq!(port, 47794);

    let (st_get, body_get) = req47794(port, &token, "GET", "/v1/grounder", None).await;
    assert_eq!(st_get, 200);
    let get_json: serde_json::Value = serde_json::from_str(&body_get).expect("get grounder json");
    println!(
        "ITEM276_47794_GET: backend={} resolved={} badge=\"{}\" local_reachable={}",
        get_json["config"]["backend"],
        get_json["resolved_backend"],
        get_json["status_badge"],
        get_json["local_health"]["reachable"]
    );
    assert_eq!(get_json["gemini_ready"], serde_json::json!(true));
    assert_eq!(get_json["status_badge"], serde_json::json!("Gemini Ready"));

    let put_body = serde_json::json!({
        "backend": "auto",
        "gemini_model": DEFAULT_GEMINI_GROUNDER_MODEL,
        "timeout_ms": 2500
    })
    .to_string();
    let (st_put, _) = req47794(port, &token, "PUT", "/v1/grounder", Some(&put_body)).await;
    assert_eq!(st_put, 200);

    let test_body = serde_json::json!({ "target": target }).to_string();
    let (st_test, body_test) =
        req47794(port, &token, "POST", "/v1/grounder/test", Some(&test_body)).await;
    assert_eq!(st_test, 200);
    let test_json: serde_json::Value =
        serde_json::from_str(&body_test).expect("test grounder json");
    println!("ITEM276_47794_TEST: {test_json}");
    assert_eq!(test_json["ok"], serde_json::json!(true));

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[ignore = "requires live Hyprland session and GEMINI_API_KEY (Item 277 verification on port 47795)"]
#[allow(clippy::too_many_lines)]
async fn live_item277_gemini_live_click_target_resumption_and_port_47795() {
    use symbiosis_api::BrokerRuntimeState;
    use symbiosis_audio::{
        DEFAULT_GEMINI_LIVE_MODEL, GeminiLiveConfig, GeminiLiveTransport, RealtimeEvent,
        SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION, VoiceEvent,
    };
    use symbiosis_broker::{
        DesktopToolExecutor, DesktopToolStatus, LiveBrokerOptions, capture_desktop_observation,
        capture_desktop_observation_for_live_stream, dispatch_voice_event_to_runtime,
        extract_jpeg_dimensions, run_live_broker,
    };
    use symbiosis_os::{DesktopDriver, FakeDesktop, SecretStore, create_native_secret_store};
    use symbiosis_protocol::{ActionKind, ApprovalProfile, Mode};
    use symbiosis_providers::{
        DEFAULT_GEMINI_GROUNDER_MODEL, DEFAULT_GROUNDER_TIMEOUT_MS, GeminiComputerUseGrounder,
        ProviderSecret,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn req47795(port: u16, token: &str, method: &str, path: &str) -> (u16, String) {
        let mut sock = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect 47795");
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.expect("read");
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body_str = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status, body_str)
    }

    // 1. Resolve GEMINI_API_KEY from env or OS SecretStore (never logging the secret!).
    let mut api_key = std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if api_key.is_none()
        && let Ok(store) = create_native_secret_store()
    {
        for key_name in ["provider.gemini.api_key", "voice.gemini_live.api_key"] {
            if let Ok(val) = store.get_secret(key_name).await
                && !val.trim().is_empty()
            {
                api_key = Some(val.trim().to_owned());
                break;
            }
        }
    }
    let api_key = api_key.expect("GEMINI_API_KEY or SecretStore key required for Item 277 probe");

    // 2. Capture REAL Hyprland active monitor in BOTH resolutions:
    //    - Full crisp 1920px Q75 for GuiGrounder
    //    - Compact <= 1024px Q65 for Gemini Live realtimeInput.video
    let native_driver = Arc::new(create_native_driver().expect("connect native Wayland driver"));
    let full_obs = capture_desktop_observation(native_driver.as_ref(), true)
        .await
        .expect("capture full obs");
    let live_obs = capture_desktop_observation_for_live_stream(native_driver.as_ref())
        .await
        .expect("capture live stream obs");

    let grounder_jpeg = full_obs.masked_jpeg.clone().expect("1920px grounder jpeg");
    let live_jpeg = live_obs
        .live_stream_jpeg
        .clone()
        .expect("compact live stream jpeg");
    let (g_w, g_h) = extract_jpeg_dimensions(&grounder_jpeg).expect("grounder dims");
    let (l_w, l_h) = extract_jpeg_dimensions(&live_jpeg).expect("live dims");
    #[allow(clippy::cast_precision_loss)]
    let reduction_pct =
        (1.0 - (live_jpeg.len() as f64 / grounder_jpeg.len().max(1) as f64)) * 100.0;
    println!(
        "ITEM277_JPEG_SPLIT: grounder={}x{} ({} bytes) live_stream={}x{} ({} bytes) reduction={reduction_pct:.1}%",
        g_w,
        g_h,
        grounder_jpeg.len(),
        l_w,
        l_h,
        live_jpeg.len(),
    );
    assert!(
        l_w <= 1024,
        "live stream JPEG must stay <= 1024px, got {l_w}"
    );
    assert!(
        live_jpeg.len() < grounder_jpeg.len(),
        "compact live stream JPEG must be smaller than 1920px grounder JPEG"
    );

    // 3. Build a real DesktopToolExecutor backed by the REAL live GeminiComputerUseGrounder and
    //    real live captured JPEGs + monitor bounds (executing Click safely on FakeDesktop so we
    //    don't disrupt the user's open windows while verifying the full click_target pipeline!).
    let safe_driver = Arc::new(FakeDesktop::new(
        full_obs.frame.active_window_id.clone(),
        full_obs.frame.active_app_name.clone(),
    ));
    safe_driver.set_monitor_bounds(full_obs.monitor_bounds);
    safe_driver.set_masked_jpeg(Some(grounder_jpeg.clone()));
    safe_driver.set_live_stream_jpeg(Some(live_jpeg.clone()));

    let runtime = Arc::new(BrokerRuntimeState::new(
        Mode::Assist,
        &safe_driver.capabilities(),
        None,
    ));
    let grounder = Arc::new(
        GeminiComputerUseGrounder::new(
            "https://generativelanguage.googleapis.com",
            ProviderSecret::new(api_key.clone()),
            DEFAULT_GEMINI_GROUNDER_MODEL,
            DEFAULT_GROUNDER_TIMEOUT_MS,
        )
        .expect("gemini grounder"),
    );
    let _ = grounder.warm_connection().await;
    let executor = DesktopToolExecutor::new(Arc::clone(&safe_driver), Arc::clone(&runtime))
        .with_grounder(grounder);
    executor.seed_observation(live_obs).await;

    // 4. Connect LIVE to models/gemini-2.5-flash-native-audio-preview-12-2025 with
    //    sessionResumption: {}, NON_BLOCKING desktop tools, thinkingBudget: 128, and stream
    //    compact <= 1024px video + 16kHz PCM audio + real click_target + post-turn audio/video!
    let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
    let cfg = GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
        .with_api_key(api_key.clone())
        .with_system_instruction(SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION)
        .with_desktop_tools(true)
        .with_non_blocking_tools(true)
        .with_thinking_budget(Some(128))
        .with_session_resumption(true)
        .with_automatic_activity_detection(true);

    let mut transport = GeminiLiveTransport::connect(cfg)
        .await
        .expect("connect live Gemini Live WS");
    transport
        .verify_setup(Duration::from_secs(10))
        .await
        .expect("live Gemini Live setupComplete with sessionResumption must succeed");
    println!(
        "ITEM277_LIVE_WS: setupComplete OK (sessionResumption={{}}, responseModalities=[AUDIO])"
    );

    // Stream compact <= 1024px frame + 16kHz PCM audio frames before turn 1
    let sent_vid = transport
        .send_video_frame("image/jpeg", &live_jpeg)
        .await
        .expect("send compact video");
    assert!(sent_vid);
    let silence = vec![0i16; 320];
    for _ in 0..5 {
        transport
            .send_pcm16_chunk(&silence)
            .await
            .expect("send pcm16");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Trigger real click_target tool call end-to-end!
    transport
        .send_client_text("Use click_target right now to click the most prominent button or tab visible on screen, then briefly confirm.")
        .await
        .expect("send turn 1");

    let mut saw_click_target = false;
    let mut saw_spoken_followup = false;
    let mut ws_error: Option<String> = None;
    let mut resumption_updates = 0_usize;
    let mut audio_bytes = 0_usize;
    let mut spoken_text = String::new();

    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem.min(Duration::from_secs(4)), transport.next_event()).await {
            Ok(Ok(RealtimeEvent::SessionResumptionUpdate { handle, resumable })) => {
                resumption_updates += 1;
                println!(
                    "ITEM277_LIVE_WS: sessionResumptionUpdate resumable={resumable} handle_len={}",
                    handle.len()
                );
            }
            Ok(Ok(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            })) => {
                println!(
                    "ITEM277_LIVE_WS: ToolCall id={call_id} name={name} args={arguments_json} paused={}",
                    transport.is_realtime_input_paused()
                );
                assert!(
                    transport.is_realtime_input_paused(),
                    "realtimeInput MUST be paused while toolCall is in flight"
                );
                let args: serde_json::Value =
                    serde_json::from_str(&arguments_json).unwrap_or_else(|_| serde_json::json!({}));
                let outcome = executor.execute_tool_call(&call_id, &name, &args).await;
                if name == "click_target" {
                    assert_eq!(
                        outcome.status,
                        DesktopToolStatus::Executed,
                        "click_target must succeed via live GuiGrounder: {:?}",
                        outcome.response_json
                    );
                    saw_click_target = true;
                }
                let (resp, post_ws_jpeg) = outcome.into_gemini_tool_response_with_scheduling(true);
                transport
                    .send_tool_response(vec![resp])
                    .await
                    .expect("send toolResponse");
                assert!(
                    !transport.is_realtime_input_paused(),
                    "realtimeInput must unpause after toolResponse flush"
                );
                if let Some(post_bytes) = post_ws_jpeg {
                    let (pw, _) = extract_jpeg_dimensions(&post_bytes).expect("post ws dims");
                    assert!(pw <= 1024, "post-tool WS frame must stay <= 1024px");
                    let _ = transport
                        .send_video_frame_immediate("image/jpeg", &post_bytes)
                        .await;
                }
            }
            Ok(Ok(RealtimeEvent::AudioDelta { pcm16_le, .. })) => {
                audio_bytes += pcm16_le.len();
                if saw_click_target {
                    saw_spoken_followup = true;
                }
            }
            Ok(Ok(RealtimeEvent::TranscriptDelta { text, role, .. })) if role != "user" => {
                spoken_text.push_str(&text);
                if saw_click_target && !text.trim().is_empty() {
                    saw_spoken_followup = true;
                }
            }
            Ok(Ok(RealtimeEvent::TurnComplete)) | Err(_) => {
                if saw_click_target && saw_spoken_followup {
                    break;
                }
            }
            Ok(Ok(RealtimeEvent::Error { message })) => {
                ws_error = Some(message);
                break;
            }
            Ok(Ok(RealtimeEvent::Closed)) => {
                ws_error = Some("unexpected close".to_owned());
                break;
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                ws_error = Some(e.to_string());
                break;
            }
        }
    }

    // 5. Post-turn multi-turn audio + compact video stress (verifying 0 mid-session 1007 CONTENT_TYPE_AUDIO!)
    if ws_error.is_none() {
        for _ in 0..8 {
            transport
                .send_pcm16_chunk(&silence)
                .await
                .expect("post-turn pcm16");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = transport
            .send_video_frame_immediate("image/jpeg", &live_jpeg)
            .await;
        for _ in 0..8 {
            transport
                .send_pcm16_chunk(&silence)
                .await
                .expect("post-video pcm16");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let drain_end = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < drain_end {
            match tokio::time::timeout(Duration::from_millis(300), transport.next_event()).await {
                Ok(Ok(RealtimeEvent::Error { message })) => {
                    ws_error = Some(message);
                    break;
                }
                Ok(Ok(RealtimeEvent::Closed)) => {
                    ws_error = Some("closed after post-turn audio".to_owned());
                    break;
                }
                Ok(Err(e)) => {
                    ws_error = Some(e.to_string());
                    break;
                }
                _ => {}
            }
        }
    }
    let _ = transport.close().await;

    // Verify [gemini_live.ws_close] session logging path cleanly.
    dispatch_voice_event_to_runtime(
        VoiceEvent::WebSocketClosed {
            code: Some(1000),
            reason: "clean probe shutdown".to_owned(),
            last_outbound: "audio".to_owned(),
        },
        &runtime,
        safe_driver.as_ref(),
    )
    .await;

    println!(
        "ITEM277_LIVE_WS: RESULT click_target={saw_click_target} followup={saw_spoken_followup} audio_bytes={audio_bytes} resumption_updates={resumption_updates} ws_error={ws_error:?} spoken=\"{}\"",
        spoken_text.trim()
    );
    assert!(
        ws_error.is_none(),
        "MUST have 0 WS 1011/1008/1007 errors, got {ws_error:?}"
    );
    assert!(saw_click_target, "expected live click_target tool call");
    assert!(
        saw_spoken_followup,
        "expected spoken follow-up after click_target toolResponse"
    );
    assert!(
        safe_driver
            .executed_actions()
            .iter()
            .any(|a| a.kind == ActionKind::Click),
        "expected executed Click action from click_target"
    );

    let logs = runtime.session_logs(50).entries;
    assert!(
        logs.iter().any(|l| l.stage == "grounder"),
        "expected [grounder] session log"
    );
    assert!(
        logs.iter().any(|l| l.stage == "live_tool.done"),
        "expected [live_tool.done] session log"
    );
    assert!(
        logs.iter()
            .any(|l| l.stage == "gemini_live.ws_close" && l.message.contains("last_outbound=audio")),
        "expected [gemini_live.ws_close] session log with last_outbound"
    );

    // 6. Ephemeral live broker on port 47795 (leaving port 47777 untouched!)
    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47795-{}", uuid::Uuid::new_v4()));
    let token = "live-probe-47795-token".to_owned();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u16>();
    let opts = LiveBrokerOptions {
        bind_port: 47795,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(temp_root.join("config")),
        bridge_path: Some(temp_root.join("bridge.json")),
        fake_desktop: false,
        spawn_supervisor: false,
    };
    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send(info.addr.port());
            }
        })
        .await;
    });
    let port = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker 47795 ready")
        .expect("port");
    assert_eq!(port, 47795);

    let (st_voice, body_voice) = req47795(port, &token, "GET", "/v1/voice/status").await;
    assert_eq!(st_voice, 200);
    let (st_grounder, body_grounder) = req47795(port, &token, "GET", "/v1/grounder").await;
    assert_eq!(st_grounder, 200);
    println!("ITEM277_47795_VOICE: {body_voice}");
    println!("ITEM277_47795_GROUNDER: {body_grounder}");

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[ignore = "requires live Hyprland dual-monitor session, PipeWire audio, and GEMINI_API_KEY (port 47796)"]
#[allow(clippy::too_many_lines)]
async fn live_dual_monitor_cursor_thunderbird_click_target_persistent_audio_aec_and_60s_gemini_live_port_47796()
 {
    use symbiosis_api::BrokerRuntimeState;
    use symbiosis_audio::{
        AecConfig, AudioSpeaker, DEFAULT_GEMINI_LIVE_MODEL, EarconKind, EchoCanceller,
        FRAME_SAMPLES_16K, GeminiLiveConfig, GeminiLiveTransport, PbfdafAec, PlaybackCompletion,
        RealtimeEvent, SAMPLE_RATE_24K, SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION,
        synthesize_earcon_pcm16,
    };
    use symbiosis_broker::{
        DesktopToolExecutor, DesktopToolStatus, LiveBrokerOptions, capture_desktop_observation,
        capture_desktop_observation_for_live_stream, run_live_broker,
    };
    use symbiosis_os::{DesktopDriver, FakeDesktop, SecretStore, create_native_secret_store};
    use symbiosis_protocol::{Action, ActionKind, ApprovalProfile, Mode, Origin, TargetRef};
    use symbiosis_providers::{
        DEFAULT_GEMINI_GROUNDER_MODEL, DEFAULT_GROUNDER_TIMEOUT_MS, GeminiComputerUseGrounder,
        ProviderSecret,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn query_active_window() -> Option<(String, String, String)> {
        let out = std::process::Command::new("hyprctl")
            .args(["activewindow", "-j"])
            .output()
            .ok()?;
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        Some((
            val.get("address")?.as_str()?.to_owned(),
            val.get("class")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            val.get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
        ))
    }

    async fn req47796(port: u16, token: &str, method: &str, path: &str) -> (u16, String) {
        let mut sock = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect 47796");
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.expect("read");
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body_str = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status, body_str)
    }

    let orig_cursor = query_hyprctl_cursor().expect("initial cursorpos");
    let orig_win = query_active_window();

    // =========================================================================
    // 1. MULTI-MONITOR CURSOR MOVE & CLICK ACCURACY (±1 px) ON HDMI-A-1 & DP-1
    // =========================================================================
    let native_driver = Arc::new(create_native_driver().expect("connect native Wayland driver"));
    let _ = native_driver.capture_frame().await.expect("prime extents");

    let test_points = [
        ("HDMI-A-1 top-left", Point { x: 120, y: 120 }),
        ("HDMI-A-1 center", Point { x: 960, y: 540 }),
        ("HDMI-A-1 bottom-right", Point { x: 1860, y: 1020 }),
        ("DP-1 top-left", Point { x: 2050, y: 140 }),
        ("DP-1 center", Point { x: 3640, y: 720 }),
        ("DP-1 Thunderbird region", Point { x: 4224, y: 166 }),
        ("DP-1 bottom-right", Point { x: 5280, y: 1380 }),
    ];
    let mut max_err_px = 0_u32;
    for (label, target) in test_points {
        let mut actual = Point { x: 0, y: 0 };
        let mut dx = u32::MAX;
        let mut dy = u32::MAX;
        // Retry once if the user physically nudged the mouse during the live desktop test.
        for _attempt in 0..2 {
            native_driver
                .move_cursor(target)
                .await
                .expect("move_cursor");
            actual = query_hyprctl_cursor().expect("cursorpos");
            dx = actual.x.abs_diff(target.x);
            dy = actual.y.abs_diff(target.y);
            if dx <= 1 && dy <= 1 {
                break;
            }
        }
        max_err_px = max_err_px.max(dx).max(dy);
        println!(
            "VERIFY_CURSOR[{label}]: target=({},{}) actual=({},{}) err=({dx},{dy})",
            target.x, target.y, actual.x, actual.y
        );
        assert!(
            dx <= 1 && dy <= 1,
            "cursor move on {label} exceeded ±1 px: target={target:?} actual={actual:?}"
        );
    }
    println!(
        "VERIFY_CURSOR_SUMMARY: points={} max_err_px={max_err_px}",
        test_points.len()
    );

    // =========================================================================
    // 2. LIVE `click_target("Write button in Thunderbird")` + EXACT HIT CHECK
    // =========================================================================
    let mut api_key = std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if api_key.is_none()
        && let Ok(store) = create_native_secret_store()
    {
        for key_name in ["provider.gemini.api_key", "voice.gemini_live.api_key"] {
            if let Ok(val) = store.get_secret(key_name).await
                && !val.trim().is_empty()
            {
                api_key = Some(val.trim().to_owned());
                break;
            }
        }
    }
    let api_key = api_key.expect("GEMINI_API_KEY or SecretStore key required");

    // Ensure Thunderbird is visible on DP-1 (if already open, focus it; otherwise launch
    // temporarily on DP-1 and close cleanly afterwards with zero side effects).
    let mut spawned_thunderbird: Option<std::process::Child> = None;
    let mut obs = capture_desktop_observation(native_driver.as_ref(), true)
        .await
        .expect("capture initial obs");
    if !obs
        .frame
        .visible_windows
        .iter()
        .any(|w| w.app_name.to_ascii_lowercase().contains("thunderbird"))
    {
        let focus_tb = Action {
            id: "focus-tb-verify".to_owned(),
            kind: ActionKind::FocusWindow,
            target: Some(TargetRef {
                window_id: String::new(),
                app_name: "Thunderbird".to_owned(),
                domain: None,
                control_id: None,
                label: None,
                bounds: None,
                is_password_field: false,
            }),
            payload: Some("Thunderbird".to_owned()),
            origin: Origin::System,
            semantic_tags: vec![],
        };
        let _ = native_driver.execute(&focus_tb).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        obs = capture_desktop_observation(native_driver.as_ref(), true)
            .await
            .expect("capture obs after focus");
    }
    if !obs
        .frame
        .visible_windows
        .iter()
        .any(|w| w.app_name.to_ascii_lowercase().contains("thunderbird"))
    {
        // Focus DP-1 (via orca-ide) so Thunderbird opens on DP-1 just like the owner's session.
        let _ = std::process::Command::new("hyprctl")
            .args(["dispatch", r#"hl.dsp.focus({window="class:^(orca-ide)$"})"#])
            .output();
        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Ok(child) = std::process::Command::new("thunderbird")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            spawned_thunderbird = Some(child);
            for _ in 0..24 {
                tokio::time::sleep(Duration::from_millis(350)).await;
                obs = capture_desktop_observation(native_driver.as_ref(), true)
                    .await
                    .expect("capture obs while waiting for thunderbird");
                if obs
                    .frame
                    .visible_windows
                    .iter()
                    .any(|w| w.app_name.to_ascii_lowercase().contains("thunderbird"))
                {
                    // Let Thunderbird finish painting its toolbar & "+ New Message" button.
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    obs = capture_desktop_observation(native_driver.as_ref(), true)
                        .await
                        .expect("capture painted thunderbird obs");
                    break;
                }
            }
        }
    }

    let tb_win = obs
        .frame
        .visible_windows
        .iter()
        .find(|w| w.app_name.to_ascii_lowercase().contains("thunderbird"))
        .cloned()
        .expect("Thunderbird window must be visible");

    let live_runtime = Arc::new(BrokerRuntimeState::new(
        Mode::Assist,
        &native_driver.capabilities(),
        None,
    ));
    let grounder = Arc::new(
        GeminiComputerUseGrounder::new(
            "https://generativelanguage.googleapis.com",
            ProviderSecret::new(api_key.clone()),
            DEFAULT_GEMINI_GROUNDER_MODEL,
            DEFAULT_GROUNDER_TIMEOUT_MS,
        )
        .expect("gemini grounder"),
    );
    let _ = grounder.warm_connection().await;
    let live_executor =
        DesktopToolExecutor::new(Arc::clone(&native_driver), Arc::clone(&live_runtime))
            .with_grounder(Arc::clone(&grounder) as Arc<dyn symbiosis_providers::GuiGrounder>);
    live_executor.seed_observation(obs.clone()).await;

    let click_outcome = live_executor
        .execute_tool_call(
            "verify-tb-write",
            "click_target",
            &serde_json::json!({ "target": "Write button in Thunderbird" }),
        )
        .await;
    let post_click_cursor = query_hyprctl_cursor().expect("cursorpos after click_target");
    println!(
        "VERIFY_TB_CLICK: status={:?} tb_bounds={:?} grounder={} cursor=({},{}) latency_ms={}",
        click_outcome.status,
        tb_win.bounds,
        click_outcome.response_json["grounder"],
        post_click_cursor.x,
        post_click_cursor.y,
        click_outcome.latency_ms
    );
    assert_eq!(click_outcome.status, DesktopToolStatus::Executed);
    #[allow(clippy::cast_possible_truncation)]
    let gx = click_outcome.response_json["grounder"]["x"]
        .as_i64()
        .expect("grounded x") as i32;
    #[allow(clippy::cast_possible_truncation)]
    let gy = click_outcome.response_json["grounder"]["y"]
        .as_i64()
        .expect("grounded y") as i32;
    // Verify click landed pixel-exact (±1 px) at grounded target (zero glide-vs-click drift)!
    assert!(
        post_click_cursor.x.abs_diff(gx) <= 1 && post_click_cursor.y.abs_diff(gy) <= 1,
        "glide-vs-click drift! grounded=({gx},{gy}) cursor={post_click_cursor:?}"
    );
    // Verify grounded target is in Thunderbird's top-left toolbar where '+ New Message' lives
    // (NOT 900-1200 px off to the right!).
    let rel_x = gx - tb_win.bounds.x;
    let rel_y = gy - tb_win.bounds.y;
    println!(
        "VERIFY_TB_LOCAL: rel=({rel_x},{rel_y}) within tb_size={}x{}",
        tb_win.bounds.width, tb_win.bounds.height
    );
    assert!(
        (40..=320).contains(&rel_x) && (70..=220).contains(&rel_y),
        "Thunderbird '+ New Message' button must land in top-left sidebar (rel 40..320, 70..220), got rel=({rel_x},{rel_y})"
    );

    // If Thunderbird opened a Write/Compose window, close it cleanly via Ctrl+W (NEVER send email!).
    tokio::time::sleep(Duration::from_millis(500)).await;
    if let Some((addr, cls, title)) = query_active_window() {
        println!("VERIFY_TB_AFTER_CLICK_WIN: addr={addr} class={cls} title={title:?}");
        if title.to_ascii_lowercase().contains("write:")
            || title.to_ascii_lowercase().contains("compose")
        {
            let close_compose = Action {
                id: "close-tb-compose".to_owned(),
                kind: ActionKind::KeyChord,
                target: None,
                payload: Some("Ctrl+w".to_owned()),
                origin: Origin::System,
                semantic_tags: vec![],
            };
            let _ = native_driver.execute(&close_compose).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    // If this verification test spawned Thunderbird itself, close it cleanly so zero side effects remain.
    if let Some(mut child) = spawned_thunderbird {
        let _ = child.kill();
        let _ = child.wait();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Restore original window & cursor cleanly.
    if let Some((ref addr, _, _)) = orig_win {
        let _ = std::process::Command::new("hyprctl")
            .args([
                "dispatch",
                &format!("hl.dsp.focus({{window=\"address:{addr}\"}})"),
            ])
            .output();
    }
    let _ = native_driver.move_cursor(orig_cursor).await;

    // =========================================================================
    // 3. PERSISTENT LOW-LATENCY AUDIO SPEAKER + SYNCHRONIZED REAL AEC PROOF
    // =========================================================================
    let speaker = AudioSpeaker::spawn_host();
    speaker.warm_up();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let completions: Arc<Mutex<Vec<PlaybackCompletion>>> = Arc::new(Mutex::new(Vec::new()));
    let cb_list = Arc::clone(&completions);
    speaker.set_completion_listener(move |ev| {
        cb_list
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ev);
    });

    let chime = synthesize_earcon_pcm16(EarconKind::CommandHeard, SAMPLE_RATE_24K);
    let mut aec_refs_collected: Vec<Vec<f32>> = Vec::new();
    for turn in 0..3 {
        let t_start = Instant::now();
        speaker.play_pcm16(chime.clone(), SAMPLE_RATE_24K);
        let enqueue_us = t_start.elapsed().as_micros();
        speaker.finish_turn();
        assert!(
            speaker.wait_drained(Duration::from_secs(3)).await,
            "persistent speaker turn {turn} must drain cleanly"
        );
        while let Some(r) = speaker.take_aec_reference_frame() {
            aec_refs_collected.push(r);
        }
        println!(
            "VERIFY_AUDIO_TURN[{turn}]: enqueue_us={enqueue_us} spawn_count={}",
            speaker.spawn_count()
        );
    }
    let done_audio = completions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    println!(
        "VERIFY_AUDIO_SUMMARY: turns={} spawns={} aec_ref_frames={} completions={done_audio:?}",
        done_audio.len(),
        speaker.spawn_count(),
        aec_refs_collected.len()
    );
    assert_eq!(done_audio.len(), 3);
    assert_eq!(
        speaker.spawn_count(),
        1,
        "persistent speaker MUST spawn pw-cat ONCE across all 3 turns (zero per-turn spawns!)"
    );
    for c in &done_audio {
        assert_eq!(c.reason, "drained");
        assert_eq!(
            c.drain_duration_ms, 0,
            "persistent speaker MUST have 0ms drain stall (got {}ms)",
            c.drain_duration_ms
        );
    }
    assert!(
        !aec_refs_collected.is_empty(),
        "persistent speaker must supply synchronized 16 kHz AEC render reference frames"
    );

    // Verify PbfdafAec suppresses playback echo cleanly without false self-barge-in!
    let mut aec = PbfdafAec::new(AecConfig::default());
    let mut far_stream = Vec::new();
    for f in &aec_refs_collected {
        far_stream.extend_from_slice(f);
    }
    // Extend to 1.6s of realistic far-end voice signal if earcon was short.
    while far_stream.len() < FRAME_SAMPLES_16K * 80 {
        let idx = far_stream.len();
        #[allow(clippy::cast_precision_loss)]
        let t = idx as f32 / 16_000.0;
        let s = 0.45 * (2.0 * std::f32::consts::PI * 440.0 * t).sin()
            + 0.25 * (2.0 * std::f32::consts::PI * 1180.0 * t).sin();
        far_stream.push(s);
    }
    let mut mic_echo = vec![0.0_f32; far_stream.len()];
    for i in 0..far_stream.len() {
        let mut e = 0.0_f32;
        if i >= 64 {
            e += 0.50 * far_stream[i - 64];
        }
        if i >= 192 {
            e -= 0.22 * far_stream[i - 192];
        }
        mic_echo[i] = e;
    }
    let mut false_dt_count = 0usize;
    let mut mic_e = 0.0_f64;
    let mut err_e = 0.0_f64;
    for (idx, (m, f)) in mic_echo
        .chunks_exact(FRAME_SAMPLES_16K)
        .zip(far_stream.chunks_exact(FRAME_SAMPLES_16K))
        .enumerate()
    {
        let out = aec.process_frame(m, f);
        if idx >= 40 {
            if aec.telemetry().double_talk_detected {
                false_dt_count += 1;
            }
            mic_e += m.iter().map(|&x| f64::from(x) * f64::from(x)).sum::<f64>();
            err_e += out
                .iter()
                .map(|&x| f64::from(x) * f64::from(x))
                .sum::<f64>();
        }
    }
    let erle_db = 10.0 * (mic_e / err_e.max(1e-12)).log10();
    println!("VERIFY_AEC: erle_db={erle_db:.1} false_self_barge_in_frames={false_dt_count}");
    assert!(
        erle_db > 14.0,
        "AEC must achieve >14 dB echo rejection during playback, got {erle_db:.1} dB"
    );
    assert_eq!(
        false_dt_count, 0,
        "playback echo must cause ZERO false double-talk self-barge-in"
    );

    // =========================================================================
    // 4. LIVE 60s+ GEMINI LIVE WS STABILITY + PHONE-GRADE TTFA + PORT 47796
    // =========================================================================
    let live_obs = capture_desktop_observation_for_live_stream(native_driver.as_ref())
        .await
        .expect("capture compact live obs");
    let live_jpeg = live_obs.live_stream_jpeg.clone().expect("live stream jpeg");
    let safe_driver = Arc::new(FakeDesktop::new(
        obs.frame.active_window_id.clone(),
        obs.frame.active_app_name.clone(),
    ));
    safe_driver.set_monitor_bounds(obs.monitor_bounds);
    safe_driver.set_masked_jpeg(obs.masked_jpeg.clone());
    safe_driver.set_live_stream_jpeg(Some(live_jpeg.clone()));
    let safe_rt = Arc::new(BrokerRuntimeState::new(
        Mode::Assist,
        &safe_driver.capabilities(),
        None,
    ));
    let safe_exec = DesktopToolExecutor::new(Arc::clone(&safe_driver), Arc::clone(&safe_rt))
        .with_grounder(Arc::clone(&grounder) as Arc<dyn symbiosis_providers::GuiGrounder>);

    let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
    let cfg = GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
        .with_api_key(api_key)
        .with_system_instruction(SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION)
        .with_desktop_tools(true)
        .with_non_blocking_tools(true)
        .with_thinking_budget(Some(0))
        .with_context_window_compression(true)
        .with_session_resumption(true)
        .with_automatic_activity_detection(true);

    let mut transport = GeminiLiveTransport::connect(cfg)
        .await
        .expect("connect live Gemini Live WS");
    transport
        .verify_setup(Duration::from_secs(10))
        .await
        .expect("Gemini Live setupComplete");
    let _ = transport
        .send_video_frame("image/jpeg", &live_jpeg)
        .await
        .expect("initial video");

    let start_60s = Instant::now();
    let silence_40ms = vec![0_i16; FRAME_SAMPLES_16K * 2];
    let mut last_audio = Instant::now();
    let mut last_video = Instant::now();
    let mut turns_sent = 0_u32;
    let mut turn_t0: Option<Instant> = None;
    let mut ttfas_ms: Vec<u128> = Vec::new();
    let mut tool_calls_completed = 0_u32;
    let mut resumption_updates = 0_u32;
    let mut ws_error: Option<String> = None;

    while start_60s.elapsed() < Duration::from_secs(62) {
        if !transport.is_realtime_input_paused()
            && last_audio.elapsed() >= Duration::from_millis(40)
        {
            if let Err(err) = transport.send_pcm16_chunk(&silence_40ms).await {
                ws_error = Some(err.to_string());
                break;
            }
            last_audio = Instant::now();
        }
        if !transport.is_realtime_input_paused() && last_video.elapsed() >= Duration::from_secs(10)
        {
            let _ = transport
                .send_video_frame_immediate("image/jpeg", &live_jpeg)
                .await;
            last_video = Instant::now();
        }

        let elapsed_s = start_60s.elapsed().as_secs();
        if turns_sent == 0 && elapsed_s >= 2 {
            turn_t0 = Some(Instant::now());
            transport
                .send_client_text("Hey, how are you doing?")
                .await
                .expect("turn 1");
            turns_sent = 1;
        } else if turns_sent == 1 && elapsed_s >= 18 {
            turn_t0 = Some(Instant::now());
            transport
                .send_client_text(
                    "Use click_target right now to click the New Message button in Thunderbird.",
                )
                .await
                .expect("turn 2");
            turns_sent = 2;
        } else if turns_sent == 2 && elapsed_s >= 42 {
            turn_t0 = Some(Instant::now());
            transport
                .send_client_text("Awesome, thanks! Give me a quick 4-word sign-off.")
                .await
                .expect("turn 3");
            turns_sent = 3;
        }

        match tokio::time::timeout(Duration::from_millis(35), transport.next_event()).await {
            Ok(Ok(RealtimeEvent::AudioDelta { .. })) => {
                if let Some(t0) = turn_t0.take() {
                    let ms = t0.elapsed().as_millis();
                    println!(
                        "VERIFY_60S_WS: TTFA={ms}ms at t={}s",
                        start_60s.elapsed().as_secs()
                    );
                    ttfas_ms.push(ms);
                }
            }
            Ok(Ok(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            })) => {
                let args: serde_json::Value =
                    serde_json::from_str(&arguments_json).unwrap_or_else(|_| serde_json::json!({}));
                let outcome = safe_exec.execute_tool_call(&call_id, &name, &args).await;
                let (resp, _) = outcome.into_gemini_tool_response_with_scheduling(true);
                if let Err(err) = transport.send_tool_response(vec![resp]).await {
                    ws_error = Some(err.to_string());
                    break;
                }
                tool_calls_completed += 1;
                println!(
                    "VERIFY_60S_WS: toolCall={name} completed at t={}s",
                    start_60s.elapsed().as_secs()
                );
            }
            Ok(Ok(RealtimeEvent::SessionResumptionUpdate { .. })) => {
                resumption_updates += 1;
            }
            Ok(Ok(RealtimeEvent::Error { message })) => {
                ws_error = Some(message);
                break;
            }
            Ok(Ok(RealtimeEvent::Closed)) => {
                ws_error = Some("closed prematurely before 62s".to_owned());
                break;
            }
            Ok(Err(e)) => {
                ws_error = Some(e.to_string());
                break;
            }
            _ => {}
        }
    }
    let _ = transport.close().await;
    println!(
        "VERIFY_60S_WS_SUMMARY: model={DEFAULT_GEMINI_LIVE_MODEL} elapsed_s={} ttfas_ms={ttfas_ms:?} tool_calls={tool_calls_completed} resumption_updates={resumption_updates} ws_error={ws_error:?}",
        start_60s.elapsed().as_secs()
    );
    assert!(
        ws_error.is_none(),
        "60s+ Gemini Live session MUST have ZERO WS 1011/1007/1008 errors, got {ws_error:?}"
    );
    assert!(
        !ttfas_ms.is_empty() && ttfas_ms.iter().any(|&ms| ms < 1_000),
        "expected sub-1000ms mobile-grade TTFA, got {ttfas_ms:?}"
    );

    // Boot ephemeral live broker on port 47796 (leaving owner's port 47777 untouched!).
    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47796-{}", uuid::Uuid::new_v4()));
    let token = "live-probe-47796-token".to_owned();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u16>();
    let opts = LiveBrokerOptions {
        bind_port: 47796,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(temp_root.join("config")),
        bridge_path: Some(temp_root.join("bridge.json")),
        fake_desktop: false,
        spawn_supervisor: false,
    };
    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send(info.addr.port());
            }
        })
        .await;
    });
    let port = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker 47796 ready")
        .expect("port");
    assert_eq!(port, 47796);
    let (st_health, _) = req47796(port, &token, "GET", "/v1/health").await;
    let (st_voice, body_voice) = req47796(port, &token, "GET", "/v1/voice/status").await;
    let (st_grounder, body_grounder) = req47796(port, &token, "GET", "/v1/grounder").await;
    assert_eq!(st_health, 200);
    assert_eq!(st_voice, 200);
    assert_eq!(st_grounder, 200);
    println!("VERIFY_47796_VOICE: {body_voice}");
    println!("VERIFY_47796_GROUNDER: {body_grounder}");

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[ignore = "live PipeWire WebRTC AEC3 acoustic echo proof + Luhn redactor + ephemeral port 47797 release broker"]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
async fn verify_live_acoustic_echo_redactor_and_broker_47797() {
    use futures_util::{SinkExt, StreamExt};
    use std::process::Command;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use symbiosis_api::BrokerRuntimeState;
    use symbiosis_audio::{
        AudioDeviceBackend, AudioSpeaker, GeminiLiveConfig, ListeningTrigger, LiveVoiceConfig,
        LiveVoiceController, PipeWireAecConfig, PipeWireEchoCancelSession,
        PipeWireSubprocessConfig, PipeWireSubprocessMic, VoiceMode,
    };
    use symbiosis_broker::{LiveBrokerOptions, run_live_broker};
    use symbiosis_os::DesktopDriver;
    use symbiosis_protocol::ApprovalProfile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    fn decode_b64_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 3 / 4);
        let mut buf = 0_u32;
        let mut bits = 0_u32;
        for b in s.bytes() {
            let val = match b {
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'a'..=b'z' => u32::from(b - b'a' + 26),
                b'0'..=b'9' => u32::from(b - b'0' + 52),
                b'+' => 62,
                b'/' => 63,
                b'=' => break,
                _ => continue,
            };
            buf = (buf << 6) | val;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xFF) as u8);
            }
        }
        out
    }

    async fn http_req(port: u16, token: &str, method: &str, path: &str) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect ephemeral broker");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.expect("write req");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("read resp");
        let text = String::from_utf8_lossy(&buf).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|n| n.parse::<u16>().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status, body)
    }

    fn run_cmd_stdout(prog: &str, args: &[&str]) -> String {
        Command::new(prog)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    }

    // =========================================================================
    // 1. REAL ACOUSTIC ECHO / SELF-BARGE-IN PROOF (Live USB DAC + C270 Mic + PipeWire WebRTC AEC3)
    // =========================================================================
    let default_sink_before = run_cmd_stdout("pactl", &["get-default-sink"]);
    let default_source_before = run_cmd_stdout("pactl", &["get-default-source"]);
    println!(
        "LIVE_PROOF_1_AUDIO_BEFORE: sink={default_sink_before} source={default_source_before}"
    );

    let mut aec = PipeWireEchoCancelSession::try_start(PipeWireAecConfig::default())
        .await
        .expect("PipeWire WebRTC AEC3 must start cleanly on this host");
    let aec_sink = aec.sink_name().to_owned();
    let aec_source = aec.source_name().to_owned();
    println!("LIVE_PROOF_1_AEC_STARTED: sink={aec_sink} source={aec_source}");

    assert_eq!(
        run_cmd_stdout("pactl", &["get-default-sink"]),
        default_sink_before,
        "PipeWire AEC must NEVER mutate global default sink"
    );
    assert_eq!(
        run_cmd_stdout("pactl", &["get-default-source"]),
        default_source_before,
        "PipeWire AEC must NEVER mutate global default source"
    );

    // Loopback mock Gemini Live WS auditing every `realtimeInput.audio` PCM chunk sent by LiveVoiceController!
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback gemini ws");
    let ws_addr = ws_listener.local_addr().expect("ws addr");
    let sent_chunks = Arc::new(StdMutex::new(Vec::<(bool, f32)>::new()));
    let playback_flag = Arc::new(AtomicBool::new(false));
    let srv_chunks = Arc::clone(&sent_chunks);
    let srv_pb = Arc::clone(&playback_flag);
    let ws_task = tokio::spawn(async move {
        let Ok((stream, _)) = ws_listener.accept().await else {
            return;
        };
        let mut ws = accept_async(stream).await.expect("accept ws");
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Text(txt) = msg {
                let val: serde_json::Value = serde_json::from_str(&txt).unwrap_or_default();
                if val.get("setup").is_some() {
                    let _ = ws
                        .send(Message::Text(
                            serde_json::json!({ "setupComplete": {} })
                                .to_string()
                                .into(),
                        ))
                        .await;
                } else if let Some(b64) = val
                    .pointer("/realtimeInput/audio/data")
                    .and_then(serde_json::Value::as_str)
                {
                    let bytes = decode_b64_bytes(b64);
                    let sum_sq: f64 = bytes
                        .chunks_exact(2)
                        .map(|c| {
                            let x = f64::from(i16::from_le_bytes([c[0], c[1]])) / 32_768.0;
                            x * x
                        })
                        .sum();
                    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
                    let rms = ((sum_sq / (bytes.len() / 2).max(1) as f64).sqrt()) as f32;
                    srv_chunks
                        .lock()
                        .expect("lock")
                        .push((srv_pb.load(Ordering::Acquire), rms));
                }
            }
        }
    });

    let mut controller = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::GeminiLive,
        trigger: ListeningTrigger::HandsFreeVad,
        gemini_live: Some(
            GeminiLiveConfig::new(format!("ws://{ws_addr}"), "models/gemini-4-live")
                .with_automatic_activity_detection(true),
        ),
        ..LiveVoiceConfig::default()
    });
    controller.set_hardware_aec_active(true);
    controller
        .start_listening()
        .await
        .expect("start voice controller");

    let speaker = AudioSpeaker::spawn_host();
    speaker.set_target_sink(Some(aec_sink.clone()));

    let mut mic_cfg = PipeWireSubprocessConfig::default();
    mic_cfg.device.input_device_name = Some(aec_source.clone());
    let mut mic = PipeWireSubprocessMic::new(mic_cfg);
    mic.start().await.expect("start live AEC mic");

    // Warm up AEC stream with 400 ms of live ambient room frames first.
    for _ in 0..20 {
        if let Ok(frame) = mic.next_frame().await {
            let _ = controller
                .process_frame_with_playback_state(&frame, None, false)
                .await;
        }
    }

    // Play 2.6 s of formant-rich human speech audio (24 kHz PCM16, -14 dBFS) out loud through
    // the REAL USB speakers -> room air -> REAL Logitech C270 webcam mic -> PipeWire WebRTC AEC3!
    let sr_out = 24_000_usize;
    let speech_samples: Vec<i16> = (0..(sr_out * 26 / 10))
        .map(|i| {
            #[allow(clippy::cast_precision_loss)]
            let t = i as f32 / sr_out as f32;
            let env = 0.55 + 0.45 * (2.0 * std::f32::consts::PI * 3.7 * t).sin();
            let sig = 0.40 * (2.0 * std::f32::consts::PI * 190.0 * t).sin()
                + 0.30 * (2.0 * std::f32::consts::PI * 620.0 * t).sin()
                + 0.20 * (2.0 * std::f32::consts::PI * 1450.0 * t).sin()
                + 0.10 * (2.0 * std::f32::consts::PI * 2400.0 * t).sin();
            #[allow(clippy::cast_possible_truncation)]
            ((sig * env * 0.35 * 32767.0).clamp(-32767.0, 32767.0) as i16)
        })
        .collect();
    for chunk in speech_samples.chunks(2400) {
        let mut bytes = Vec::with_capacity(chunk.len() * 2);
        for &s in chunk {
            bytes.extend_from_slice(&s.to_le_bytes());
        }
        speaker.play_pcm16(bytes, SAMPLE_RATE_24K);
    }
    speaker.finish_turn();

    let mut playback_frames_seen = 0_u32;
    let mut max_raw_aec_rms_during_pb = 0.0_f32;
    let mut pb_started = false;
    let pb_deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < pb_deadline {
        let frame = mic.next_frame().await.expect("live mic frame");
        let pb_active = speaker.is_playback_active_with_tail_ms(400);
        if pb_active {
            pb_started = true;
            playback_frames_seen += 1;
            let f32s = frame.to_f32();
            #[allow(clippy::cast_precision_loss)]
            let rms = (f32s.iter().map(|s| s * s).sum::<f32>() / f32s.len().max(1) as f32).sqrt();
            if rms > max_raw_aec_rms_during_pb {
                max_raw_aec_rms_during_pb = rms;
            }
        }
        playback_flag.store(pb_active, Ordering::Release);
        let spk_ref = speaker.take_aec_reference_frame();
        controller
            .process_frame_with_playback_state(&frame, spk_ref.as_deref(), pb_active)
            .await
            .expect("process playback frame");
        if pb_started && !pb_active {
            break;
        }
    }

    // Capture 500 ms of idle room frames after playback + tail finished to verify raw pass-through!
    playback_flag.store(false, Ordering::Release);
    for _ in 0..25 {
        let frame = mic.next_frame().await.expect("idle live mic frame");
        controller
            .process_frame_with_playback_state(&frame, None, false)
            .await
            .expect("process idle frame");
    }

    let _ = mic.stop().await;
    speaker.set_target_sink(None);
    speaker.flush_and_stop();
    controller.shutdown().await;
    ws_task.abort();
    aec.stop().await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let chunks_snapshot = sent_chunks.lock().expect("lock").clone();
    let leaked_echo_chunks = chunks_snapshot
        .iter()
        .filter(|&&(during_pb, rms)| during_pb && rms > 0.001)
        .count();
    let idle_chunks = chunks_snapshot
        .iter()
        .filter(|&&(during_pb, _)| !during_pb)
        .count();
    println!(
        "LIVE_PROOF_1_ECHO_RESULT: playback_frames={playback_frames_seen} max_aec_mic_rms={max_raw_aec_rms_during_pb:.5} leaked_echo_chunks={leaked_echo_chunks} idle_chunks={idle_chunks}"
    );
    assert!(
        playback_frames_seen >= 80,
        "expected >=80 live frames during speaker playback, got {playback_frames_seen}"
    );
    assert_eq!(
        leaked_echo_chunks, 0,
        "ZERO self-echo audio chunks may leak into Gemini Live during speaker playback + 400ms tail!"
    );
    assert!(
        idle_chunks >= 20,
        "idle live mic capture must pass through cleanly after playback ends"
    );

    let sinks_after = run_cmd_stdout("pactl", &["list", "short", "sinks"]);
    let sources_after = run_cmd_stdout("pactl", &["list", "short", "sources"]);
    assert!(
        !sinks_after.contains(&aec_sink),
        "AEC sink must vanish after stop"
    );
    assert!(
        !sources_after.contains(&aec_source),
        "AEC source must vanish after stop"
    );
    assert_eq!(
        run_cmd_stdout("pactl", &["get-default-sink"]),
        default_sink_before
    );
    assert_eq!(
        run_cmd_stdout("pactl", &["get-default-source"]),
        default_source_before
    );

    // =========================================================================
    // 4. LUHN REDACTOR PROOF (`call_<digits>` preserved, real card redacted)
    // =========================================================================
    let redactor_driver = symbiosis_os::FakeDesktop::default();
    let redactor_runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &redactor_driver.capabilities(),
        None,
    ));
    redactor_runtime.log_session(
        "INFO",
        "gemini_live.tool_call",
        "id=call_4532015112830366 tool=open_url card=4532015112830366",
    );
    let logs = redactor_runtime.session_logs(20).entries;
    let tc_log = logs
        .iter()
        .find(|e| e.stage == "gemini_live.tool_call")
        .expect("gemini_live.tool_call log");
    println!("LIVE_PROOF_4_REDACTOR: {}", tc_log.message);
    assert!(
        tc_log.message.contains("id=call_4532015112830366"),
        "call_<digits> MUST NOT be redacted to call_[REDACTED_CARD]"
    );
    assert!(
        tc_log.message.contains("card=[REDACTED_CARD]"),
        "real standalone card number MUST still be redacted"
    );

    // =========================================================================
    // 5. EPHEMERAL RELEASE BROKER SMOKE TEST ON PORT 47797 (port 47777 untouched!)
    // =========================================================================
    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47797-{}", uuid::Uuid::new_v4()));
    let token = "live-probe-47797-token".to_owned();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u16>();
    let opts = LiveBrokerOptions {
        bind_port: 47797,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(temp_root.join("config")),
        bridge_path: Some(temp_root.join("bridge.json")),
        fake_desktop: false,
        spawn_supervisor: false,
    };
    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send(info.addr.port());
            }
        })
        .await;
    });
    let port = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker 47797 ready")
        .expect("port");
    assert_eq!(port, 47797);
    let (st_health, body_health) = http_req(port, &token, "GET", "/v1/health").await;
    let (st_voice, body_voice) = http_req(port, &token, "GET", "/v1/voice/status").await;
    assert_eq!(st_health, 200);
    assert_eq!(st_voice, 200);
    println!("LIVE_PROOF_5_BROKER_47797: health={body_health} voice={body_voice}");

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[ignore = "live unlocked Hyprland dual-monitor focus, cross-monitor click_target, and open_url verification"]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
async fn verify_live_hyprland_focus_multimonitor_open_url() {
    use async_trait::async_trait;
    use std::collections::HashSet;
    use std::process::Command;
    use std::sync::Mutex as StdMutex;
    use std::time::{Duration, Instant};
    use symbiosis_api::{BrokerRuntimeState, UpdateSafetyRequest};
    use symbiosis_broker::{
        DesktopToolExecutor, DesktopToolStatus, capture_desktop_observation,
        extract_jpeg_dimensions, select_target_window_across_monitors,
    };
    use symbiosis_os::{DesktopDriver, create_native_driver};
    use symbiosis_policy::SafetyGate;
    use symbiosis_protocol::{Action, ActionKind, ApprovalProfile, Origin, TargetRef};
    use symbiosis_providers::{
        GrounderError, GuiGrounder, GuiGroundingRequest, GuiGroundingResult,
    };

    fn run_cmd_stdout(prog: &str, args: &[&str]) -> String {
        Command::new(prog)
            .args(args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    }

    fn hypr_active_class_and_mon() -> (String, String, i64, String) {
        let raw = run_cmd_stdout("hyprctl", &["activewindow", "-j"]);
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
        (
            v["address"].as_str().unwrap_or("").to_owned(),
            v["class"].as_str().unwrap_or("").to_owned(),
            v["monitor"].as_i64().unwrap_or(-1),
            v["title"].as_str().unwrap_or("").to_owned(),
        )
    }

    fn hypr_client_addresses() -> HashSet<String> {
        let raw = run_cmd_stdout("hyprctl", &["clients", "-j"]);
        let arr: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap_or_default();
        arr.into_iter()
            .filter_map(|c| c["address"].as_str().map(str::to_owned))
            .collect()
    }

    fn hypr_find_class_addr(needle: &str, exclude: &HashSet<String>) -> Option<String> {
        let raw = run_cmd_stdout("hyprctl", &["clients", "-j"]);
        let arr: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap_or_default();
        let needle_l = needle.to_ascii_lowercase();
        arr.into_iter().find_map(|c| {
            let addr = c["address"].as_str()?.to_owned();
            if exclude.contains(&addr) {
                return None;
            }
            let cls = c["class"].as_str().unwrap_or("").to_ascii_lowercase();
            cls.contains(&needle_l).then_some(addr)
        })
    }

    fn hypr_focus_addr(addr: &str) {
        let _ = Command::new("hyprctl")
            .args([
                "dispatch",
                &format!("hl.dsp.focus({{window=\"address:{addr}\"}})"),
            ])
            .output();
    }

    fn hypr_focus_mon_ws(mon: &str, ws: &str) {
        let _ = Command::new("hyprctl")
            .args(["dispatch", &format!("hl.dsp.focus({{monitor=\"{mon}\"}})")])
            .output();
        let _ = Command::new("hyprctl")
            .args(["dispatch", &format!("hl.dsp.focus({{workspace=\"{ws}\"}})")])
            .output();
    }

    fn hypr_close_addr(addr: &str) {
        let _ = Command::new("hyprctl")
            .args([
                "dispatch",
                &format!("hl.dsp.window.close({{window=\"address:{addr}\"}})"),
            ])
            .output();
    }

    struct HyprCleanupGuard {
        original_addr: String,
        baseline_addrs: HashSet<String>,
        spawned_pids: Vec<u32>,
    }

    impl Drop for HyprCleanupGuard {
        fn drop(&mut self) {
            let now = hypr_client_addresses();
            for addr in now.difference(&self.baseline_addrs) {
                hypr_close_addr(addr);
            }
            std::thread::sleep(Duration::from_millis(250));
            for pid in &self.spawned_pids {
                let _ = Command::new("kill")
                    .args(["-TERM", &pid.to_string()])
                    .output();
            }
            if !self.original_addr.is_empty() {
                hypr_focus_addr(&self.original_addr);
            }
        }
    }

    let monitors_raw = run_cmd_stdout("hyprctl", &["monitors", "-j"]);
    assert!(
        !monitors_raw.contains("\"LOCK\""),
        "Hyprland desktop session is currently screen-locked (ext-session-lock-v1); unlock desktop to run live focus & cross-monitor capture verification"
    );

    // =========================================================================
    // 2 & 3. LIVE CROSS-MONITOR FOCUS, THUNDERBIRD CTRL+N, CROSS-MONITOR CLICK_TARGET & OPEN_URL
    // =========================================================================
    let (orig_addr, orig_cls, _, _) = hypr_active_class_and_mon();
    let baseline_addrs = hypr_client_addresses();
    println!("LIVE_PROOF_2_BASELINE: active={orig_addr} ({orig_cls})");

    let mut cleanup = HyprCleanupGuard {
        original_addr: orig_addr.clone(),
        baseline_addrs: baseline_addrs.clone(),
        spawned_pids: Vec::new(),
    };

    // Spawn temporary `foot` and `brave` on HDMI-A-1 (mon=0, ws=1), and `thunderbird` on DP-1 (mon=1, ws=11).
    hypr_focus_mon_ws("HDMI-A-1", "1");
    tokio::time::sleep(Duration::from_millis(120)).await;
    if let Ok(ch) = Command::new("foot")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        cleanup.spawned_pids.push(ch.id());
    }
    let _ = Command::new("brave")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();

    let mut foot_addr = None;
    let mut brave_addr = None;
    let deadline_hm = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline_hm && (foot_addr.is_none() || brave_addr.is_none()) {
        if foot_addr.is_none() {
            foot_addr = hypr_find_class_addr("foot", &baseline_addrs);
        }
        if brave_addr.is_none() {
            brave_addr = hypr_find_class_addr("brave", &baseline_addrs);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    let foot_addr = foot_addr.expect("temporary foot window must open on HDMI-A-1");
    let brave_addr = brave_addr.expect("temporary brave window must open on HDMI-A-1");

    // Open Thunderbird on DP-1 (mon=1, ws=11), or reuse an existing Thunderbird window cleanly
    // without disturbing or closing it on cleanup (Thunderbird is single-instance on Linux!).
    let existing_tb: Option<(String, i64)> = {
        let raw = run_cmd_stdout("hyprctl", &["clients", "-j"]);
        serde_json::from_str::<Vec<serde_json::Value>>(&raw)
            .unwrap_or_default()
            .into_iter()
            .find_map(|c| {
                let cls = c
                    .get("class")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if cls.to_ascii_lowercase().contains("thunderbird") {
                    let addr = c
                        .get("address")
                        .and_then(serde_json::Value::as_str)?
                        .to_owned();
                    let mon = c
                        .get("monitor")
                        .and_then(serde_json::Value::as_i64)
                        .unwrap_or(1);
                    Some((addr, mon))
                } else {
                    None
                }
            })
    };
    let (tb_addr, tb_expected_mon) = if let Some((addr, mon)) = existing_tb {
        (addr, mon)
    } else {
        hypr_focus_mon_ws("DP-1", "11");
        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Ok(ch) = Command::new("thunderbird")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            cleanup.spawned_pids.push(ch.id());
        }
        let mut tb_addr = None;
        let deadline_tb = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline_tb && tb_addr.is_none() {
            tb_addr = hypr_find_class_addr("thunderbird", &baseline_addrs);
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        (
            tb_addr.expect("temporary thunderbird window must open on DP-1"),
            1,
        )
    };
    tokio::time::sleep(Duration::from_millis(400)).await;

    let driver = Arc::new(create_native_driver().expect("native Wayland driver"));
    let runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &driver.capabilities(),
        None,
    ));
    let _ = runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    // Proof 2a: Focus `foot` on mon=0, then call `launch_or_focus_app("Thunderbird")` -> MUST focus Thunderbird on mon=1!
    hypr_focus_addr(&foot_addr);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (_, pre_cls, pre_mon, _) = hypr_active_class_and_mon();
    assert_eq!(pre_cls, "foot", "precondition: foot focused on mon 0");
    assert_eq!(pre_mon, 0);
    driver.reset_preemption_baseline();

    let tb_focus = executor
        .execute_tool_call(
            "call_4532015112830366",
            "launch_or_focus_app",
            &serde_json::json!({ "app_name": "Thunderbird" }),
        )
        .await;
    let (_, post_tb_cls, post_tb_mon, post_tb_title) = hypr_active_class_and_mon();
    println!(
        "LIVE_PROOF_2A_THUNDERBIRD_FOCUS: status={:?} active={post_tb_cls} mon={post_tb_mon} title={post_tb_title:?} latency_ms={}",
        tb_focus.status, tb_focus.latency_ms
    );
    assert_eq!(tb_focus.status, DesktopToolStatus::Executed);
    assert!(
        post_tb_cls.to_ascii_lowercase().contains("thunderbird"),
        "expected Thunderbird focused on mon={tb_expected_mon}, got {post_tb_cls}"
    );
    assert_eq!(post_tb_mon, tb_expected_mon);
    assert!(
        driver.poll_preemption().await.is_none(),
        "focus cursor warp must NOT trigger false PhysicalMouseTakeover preemption"
    );

    // Proof 2b: Verify KeyChord(Ctrl+N) on newly-focused Thunderbird is Allowed (NOT blocked as terminal!),
    // while ActionKind::Send remains gated!
    let tb_compose_action = Action {
        id: "live-tb-compose".to_owned(),
        kind: ActionKind::KeyChord,
        target: Some(TargetRef {
            window_id: format!("hypr:{tb_addr}"),
            app_name: post_tb_cls.clone(),
            domain: None,
            control_id: None,
            label: Some("Ctrl+N".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: Some("Ctrl+N".to_owned()),
        origin: Origin::Model,
        semantic_tags: vec!["live_tool".to_owned(), "press_keys".to_owned()],
    };
    let compose_verdict =
        SafetyGate::new().evaluate_with_config(&tb_compose_action, &runtime.safety().safety);
    assert!(
        !compose_verdict.is_blocked() && !compose_verdict.requires_human_approval,
        "Ctrl+N in focused Thunderbird MUST be Allowed in HandsFreeAuto, got {compose_verdict:?}"
    );
    let tb_send_action = Action {
        id: "live-tb-send".to_owned(),
        kind: ActionKind::Send,
        target: Some(TargetRef {
            window_id: format!("hypr:{tb_addr}"),
            app_name: post_tb_cls.clone(),
            domain: None,
            control_id: None,
            label: Some("Send".to_owned()),
            bounds: None,
            is_password_field: false,
        }),
        payload: None,
        origin: Origin::Model,
        semantic_tags: vec!["live_tool".to_owned(), "send".to_owned()],
    };
    let send_verdict =
        SafetyGate::new().evaluate_with_config(&tb_send_action, &runtime.safety().safety);
    assert!(
        send_verdict.requires_human_approval,
        "Sending email MUST remain approval-gated"
    );

    // Proof 2c: Refocus `foot` on mon=0, then call `launch_or_focus_app("Brave")` -> MUST focus Brave on mon=0!
    hypr_focus_addr(&foot_addr);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(hypr_active_class_and_mon().1, "foot");
    driver.reset_preemption_baseline();

    let brave_focus = executor
        .execute_tool_call(
            "call_4532015112830367",
            "launch_or_focus_app",
            &serde_json::json!({ "app_name": "Brave" }),
        )
        .await;
    let (_, post_br_cls, post_br_mon, post_br_title) = hypr_active_class_and_mon();
    println!(
        "LIVE_PROOF_2C_BRAVE_FOCUS: status={:?} active={post_br_cls} mon={post_br_mon} title={post_br_title:?} latency_ms={}",
        brave_focus.status, brave_focus.latency_ms
    );
    assert_eq!(brave_focus.status, DesktopToolStatus::Executed);
    assert!(
        post_br_cls.to_ascii_lowercase().contains("brave"),
        "expected brave-browser focused on mon=0, got {post_br_cls} (addr={brave_addr})"
    );
    assert_eq!(post_br_mon, 0);

    // Proof 3a: Focus `orca-ide` on DP-1 (mon=1), verify targeting Brave on HDMI-A-1 (mon=0)
    // captures HDMI-A-1 (NOT DP-1 / orca-ide!)!
    hypr_focus_addr(&orig_addr);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let dp1_obs = capture_desktop_observation(driver.as_ref(), false)
        .await
        .expect("live DP-1 observation");
    assert_eq!(dp1_obs.monitor_name.as_deref(), Some("DP-1"));
    assert_eq!(dp1_obs.monitor_bounds.x, 1920);
    let brave_crop = select_target_window_across_monitors("URL bar in Brave", &dp1_obs)
        .expect("must find brave-browser on HDMI-A-1 from DP-1 observation");
    assert!(brave_crop.cross_monitor);
    assert_eq!(brave_crop.monitor_name.as_deref(), Some("HDMI-A-1"));
    assert!(
        brave_crop.bounds.x < 1920,
        "Brave bounds must be on HDMI-A-1 (<1920), got {:?}",
        brave_crop.bounds
    );

    struct LiveCrossMonRecorder {
        seen_origin: StdMutex<Option<(i32, i32, u32, u32)>>,
        seen_jpeg_dims: StdMutex<Option<(u32, u32)>>,
    }

    #[async_trait]
    impl GuiGrounder for LiveCrossMonRecorder {
        fn backend_name(&self) -> &'static str {
            "live_cross_mon_recorder"
        }

        async fn ground(
            &self,
            req: &GuiGroundingRequest<'_>,
        ) -> Result<GuiGroundingResult, GrounderError> {
            *self.seen_origin.lock().expect("lock") = Some((
                req.monitor_origin_x,
                req.monitor_origin_y,
                req.monitor_width,
                req.monitor_height,
            ));
            *self.seen_jpeg_dims.lock().expect("lock") = extract_jpeg_dimensions(req.jpeg_frame);
            Ok(GuiGroundingResult {
                x: req.monitor_origin_x + 200,
                y: req.monitor_origin_y + 60,
                normalized_x: 500,
                normalized_y: 100,
                confidence: 0.99,
                backend: "live_cross_mon_recorder".to_owned(),
                latency_ms: 10.0,
            })
        }
    }

    let rec = Arc::new(LiveCrossMonRecorder {
        seen_origin: StdMutex::new(None),
        seen_jpeg_dims: StdMutex::new(None),
    });
    executor.set_grounder(Some(rec.clone()));
    let grounded = executor
        .ground_target_on_observation("URL bar in Brave", &dp1_obs)
        .await
        .expect("cross-monitor grounding on live Hyprland must succeed");
    let seen_origin = *rec.seen_origin.lock().expect("lock");
    let seen_dims = *rec.seen_jpeg_dims.lock().expect("lock");
    println!(
        "LIVE_PROOF_3A_CROSS_MON_GROUND: seen_origin={seen_origin:?} seen_jpeg_dims={seen_dims:?} grounded_px=({}, {})",
        grounded.x, grounded.y
    );
    assert!(
        seen_dims.is_some(),
        "cross-monitor HDMI-A-1 JPEG must be valid"
    );
    assert!(
        seen_origin.is_some_and(|(ox, _, _, _)| ox < 1920),
        "grounder MUST receive HDMI-A-1 origin (<1920), NOT DP-1 (1920)"
    );
    assert!(
        grounded.x < 1920,
        "grounded click pixel MUST be on HDMI-A-1 (<1920), got {}",
        grounded.x
    );

    // Proof 3b: Live `open_url` while Brave is on HDMI-A-1 (testing Brave Profile Picker honesty + HDMI-A-1 frame!)
    driver.reset_preemption_baseline();
    let open_url_res = executor
        .execute_tool_call(
            "call_4532015112830368",
            "open_url",
            &serde_json::json!({ "url": "https://www.ubereats.com", "browser": "Brave" }),
        )
        .await;
    println!(
        "LIVE_PROOF_3B_OPEN_URL: status={:?} resp_status={} window_title={} monitor={} has_ws_jpeg={}",
        open_url_res.status,
        open_url_res.response_json["status"],
        open_url_res.response_json["window_title"],
        open_url_res.response_json["monitor_name"],
        open_url_res.post_live_stream_jpeg.is_some(),
    );
    assert_eq!(
        open_url_res.response_json["monitor_name"],
        serde_json::json!("HDMI-A-1")
    );
    assert!(
        open_url_res.post_live_stream_jpeg.is_some(),
        "open_url MUST attach fresh HDMI-A-1 frame for Gemini Live"
    );
    if post_br_title.trim().eq_ignore_ascii_case("brave") {
        assert_eq!(
            open_url_res.response_json["status"],
            serde_json::json!("profile_picker_blocking"),
            "Brave Profile Picker MUST be surfaced honestly as profile_picker_blocking!"
        );
        assert_eq!(open_url_res.response_json["ok"], serde_json::json!(false));
    }

    // Explicitly clean up temporary Hyprland windows and restore `orca-ide`.
    drop(cleanup);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (restored_addr, restored_cls, _, _) = hypr_active_class_and_mon();
    println!("LIVE_PROOF_CLEANUP: restored_active={restored_addr} ({restored_cls})");
}

#[tokio::test]
#[ignore = "requires unlocked live Hyprland 0.57+ dual-monitor desktop"]
#[allow(clippy::too_many_lines)]
async fn verify_live_hyprland_manage_window_dual_monitor_and_close() {
    use symbiosis_api::{BrokerRuntimeState, UpdateSafetyRequest};
    use symbiosis_broker::{DesktopToolExecutor, DesktopToolStatus};
    use symbiosis_os::DesktopDriver;
    use symbiosis_protocol::ApprovalProfile;

    fn hypr_clients_json() -> Vec<serde_json::Value> {
        let out = std::process::Command::new("hyprctl")
            .args(["clients", "-j"])
            .output()
            .expect("hyprctl clients -j");
        serde_json::from_slice(&out.stdout).unwrap_or_default()
    }

    fn hypr_active_addr() -> String {
        let out = std::process::Command::new("hyprctl")
            .args(["activewindow", "-j"])
            .output()
            .expect("hyprctl activewindow -j");
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        val.get("address")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned()
    }

    fn hypr_find_probe(app_id: &str) -> Option<(String, i64, bool, i64)> {
        hypr_clients_json().into_iter().find_map(|c| {
            let cls = c.get("class").and_then(serde_json::Value::as_str)?;
            if !cls.eq_ignore_ascii_case(app_id) {
                return None;
            }
            let addr = c
                .get("address")
                .and_then(serde_json::Value::as_str)?
                .to_owned();
            let mon = c
                .get("monitor")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(-1);
            let floating = c
                .get("floating")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let fullscreen = c
                .get("fullscreen")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0);
            Some((addr, mon, floating, fullscreen))
        })
    }

    struct ProbeCleanup {
        orig_addr: String,
        child: Option<std::process::Child>,
    }

    impl Drop for ProbeCleanup {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            if !self.orig_addr.is_empty() {
                let _ = std::process::Command::new("hyprctl")
                    .args([
                        "dispatch",
                        "focuswindow",
                        &format!("address:{}", self.orig_addr),
                    ])
                    .output();
            }
        }
    }

    let orig_addr = hypr_active_addr();
    let driver = Arc::new(create_native_driver().expect("native Linux Wayland driver"));

    // 1. Verify live desktop environment detection (Omarchy + Hyprland + dual monitors).
    let env_info = driver.desktop_environment();
    let env_prompt = env_info.format_prompt_context();
    println!(
        "LIVE_ENV: os={} wm={} omarchy={} monitors={:?}",
        env_info.os_label, env_info.wm_label, env_info.is_omarchy, env_info.monitors
    );
    assert!(
        env_info.wm_label.to_ascii_lowercase().contains("hyprland"),
        "expected Hyprland WM, got {}",
        env_info.wm_label
    );
    assert!(
        env_info.monitors.len() >= 2,
        "expected dual monitors on host, got {:?}",
        env_info.monitors
    );
    assert!(env_prompt.contains("manage_window"));

    // 2. Spawn a harmless temporary `foot` window (NEVER touching user Brave/Orca/Thunderbird!).
    let probe_app_id = "symbiosis-window-probe";
    let child = std::process::Command::new("foot")
        .args([
            "--app-id",
            probe_app_id,
            "--title",
            "Symbiosis Window Probe",
            "sh",
            "-c",
            "sleep 30",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn temporary foot probe window");
    let cleanup = ProbeCleanup {
        orig_addr: orig_addr.clone(),
        child: Some(child),
    };

    let mut initial_state = None;
    for _ in 0..30 {
        if let Some(st) = hypr_find_probe(probe_app_id) {
            initial_state = Some(st);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (probe_addr, mon0, _, _) =
        initial_state.expect("temporary foot probe window must appear in hyprctl clients -j");
    println!("LIVE_MW_START: addr={probe_addr} initial_mon={mon0}");

    let runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &driver.capabilities(),
        None,
    ));
    let _ = runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    // 3. Move probe window to the OTHER monitor (`HDMI-A-1` <-> `DP-1`) and verify via hyprctl!
    driver.reset_preemption_baseline();
    let move1 = executor
        .execute_tool_call(
            "live-mw-move1",
            "manage_window",
            &serde_json::json!({
                "action": "move_to_monitor",
                "app": probe_app_id,
                "target": "other"
            }),
        )
        .await;
    let (_, mon1, _, _) = hypr_find_probe(probe_app_id).expect("probe still open after move1");
    println!(
        "LIVE_MW_MOVE1: status={:?} mon_before={mon0} mon_after={mon1} latency_ms={} result={}",
        move1.status, move1.latency_ms, move1.response_json["window_result"]
    );
    assert_eq!(move1.status, DesktopToolStatus::Executed);
    assert_ne!(
        mon1, mon0,
        "window MUST actually move to the other monitor!"
    );
    assert_eq!(
        move1.response_json["window_result"]["verified"],
        serde_json::json!(true)
    );

    // 4. Move probe window BACK to original monitor and verify!
    driver.reset_preemption_baseline();
    let move2 = executor
        .execute_tool_call(
            "live-mw-move2",
            "manage_window",
            &serde_json::json!({
                "action": "move_to_monitor",
                "app": probe_app_id,
                "target": "other"
            }),
        )
        .await;
    let (_, mon2, _, _) = hypr_find_probe(probe_app_id).expect("probe still open after move2");
    println!(
        "LIVE_MW_MOVE2: status={:?} mon_before={mon1} mon_after={mon2} latency_ms={}",
        move2.status, move2.latency_ms
    );
    assert_eq!(move2.status, DesktopToolStatus::Executed);
    assert_eq!(mon2, mon0, "window MUST return to original monitor!");

    // 5. Toggle float ON then OFF and verify via hyprctl!
    driver.reset_preemption_baseline();
    let flt1 = executor
        .execute_tool_call(
            "live-mw-float1",
            "manage_window",
            &serde_json::json!({ "action": "toggle_float", "app": probe_app_id }),
        )
        .await;
    let (_, _, floating_after, _) = hypr_find_probe(probe_app_id).expect("probe after float");
    println!(
        "LIVE_MW_FLOAT: status={:?} floating_after={floating_after} latency_ms={}",
        flt1.status, flt1.latency_ms
    );
    assert_eq!(flt1.status, DesktopToolStatus::Executed);
    assert!(floating_after, "toggle_float must float the window");
    let _ = executor
        .execute_tool_call(
            "live-mw-float2",
            "manage_window",
            &serde_json::json!({ "action": "toggle_float", "app": probe_app_id }),
        )
        .await;

    // 6. Toggle fullscreen ON then OFF and verify via hyprctl!
    driver.reset_preemption_baseline();
    let fs1 = executor
        .execute_tool_call(
            "live-mw-fs1",
            "manage_window",
            &serde_json::json!({ "action": "fullscreen", "app": probe_app_id }),
        )
        .await;
    let (_, _, _, fs_after) = hypr_find_probe(probe_app_id).expect("probe after fullscreen");
    println!(
        "LIVE_MW_FULLSCREEN: status={:?} fullscreen_after={fs_after} latency_ms={}",
        fs1.status, fs1.latency_ms
    );
    assert_eq!(fs1.status, DesktopToolStatus::Executed);
    assert!(fs_after > 0, "fullscreen must enable fullscreen state");
    let _ = executor
        .execute_tool_call(
            "live-mw-fs2",
            "manage_window",
            &serde_json::json!({ "action": "fullscreen", "app": probe_app_id }),
        )
        .await;

    // 7. Close the temporary probe window natively via `manage_window(close)` and verify it's GONE!
    driver.reset_preemption_baseline();
    let closed = executor
        .execute_tool_call(
            "live-mw-close",
            "manage_window",
            &serde_json::json!({ "action": "close", "app": probe_app_id }),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let still_open = hypr_find_probe(probe_app_id);
    println!(
        "LIVE_MW_CLOSE: status={:?} still_open={still_open:?} latency_ms={}",
        closed.status, closed.latency_ms
    );
    assert_eq!(closed.status, DesktopToolStatus::Executed);
    assert!(
        still_open.is_none(),
        "manage_window(close) must close the probe window!"
    );

    drop(cleanup);
}

#[tokio::test]
#[ignore = "requires live Gemini key in OS SecretStore or GEMINI_API_KEY"]
#[allow(clippy::too_many_lines)]
async fn verify_live_gemini4_concurrent_narration_zero_repeat_watchdog_and_flight_logs() {
    use symbiosis_api::{
        BrokerRuntimeState, UpdateSafetyRequest, VoiceInputMode, VoiceMode as ApiVoiceMode,
    };
    use symbiosis_audio::{
        DEFAULT_GEMINI_LIVE_MODEL, GeminiLiveConfig, GeminiLiveTransport, RealtimeEvent,
        SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION,
    };
    use symbiosis_broker::{
        DesktopToolExecutor, DesktopToolStatus, LiveBrokerOptions, LiveVoiceBridge, run_live_broker,
    };
    use symbiosis_os::{
        DesktopDriver, FakeDesktop, MonitorSummary, SecretStore, VisibleWindowBounds,
        create_native_secret_store, encode_rgb_to_jpeg,
    };
    use symbiosis_protocol::{ApprovalProfile, Rect};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    // Resolve Gemini API key strictly from OS SecretStore or env (NEVER printed!).
    let mut api_key = std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if api_key.is_none()
        && let Ok(store) = create_native_secret_store()
    {
        for key_name in ["provider.gemini.api_key", "voice.gemini_live.api_key"] {
            if let Ok(val) = store.get_secret(key_name).await
                && !val.trim().is_empty()
            {
                api_key = Some(val.trim().to_owned());
                break;
            }
        }
    }
    let api_key = api_key.expect("Gemini API key required in OS SecretStore or GEMINI_API_KEY");

    let hdmi = Rect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    };
    let fake_driver = Arc::new(FakeDesktop::new("hypr:0xbeef", "brave-browser"));
    fake_driver.set_monitor_name(Some("HDMI-A-1".to_owned()));
    fake_driver.set_monitor_bounds(hdmi);
    fake_driver.set_monitors(vec![
        MonitorSummary {
            name: "HDMI-A-1".to_owned(),
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
            focused: true,
            active_workspace: Some("1".to_owned()),
        },
        MonitorSummary {
            name: "DP-1".to_owned(),
            x: 1920,
            y: 0,
            width: 3440,
            height: 1440,
            focused: false,
            active_workspace: Some("11".to_owned()),
        },
    ]);
    fake_driver.set_all_visible_windows(vec![VisibleWindowBounds {
        app_name: "brave-browser".to_owned(),
        title: "Uber Eats - Brave".to_owned(),
        bounds: Rect {
            x: 12,
            y: 38,
            width: 941,
            height: 1030,
        },
        focused: true,
        monitor_name: Some("HDMI-A-1".to_owned()),
        monitor_bounds: Some(hdmi),
    }]);
    let rgb = vec![40_u8; 640 * 360 * 3];
    let frame_jpeg = encode_rgb_to_jpeg(&rgb, 640, 360, 65).expect("encode jpeg");
    fake_driver.set_live_stream_jpeg(Some(frame_jpeg.clone()));

    let env_prompt = fake_driver.desktop_environment().format_prompt_context();
    let full_sys_prompt = format!("{SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION}\n\n{env_prompt}");

    let runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &fake_driver.capabilities(),
        None,
    ));
    let _ = runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let executor = DesktopToolExecutor::new(Arc::clone(&fake_driver), Arc::clone(&runtime));

    // === Proof A: Live models/gemini-4-live concurrent narration + manage_window + zero repeat ===
    let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
    let cfg = GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
        .with_api_key(api_key.clone())
        .with_system_instruction(full_sys_prompt)
        .with_desktop_tools(true)
        .with_non_blocking_tools(true)
        .with_thinking_budget(Some(0))
        .with_automatic_activity_detection(true);

    let mut transport = GeminiLiveTransport::connect(cfg)
        .await
        .expect("connect live gemini-4-live");
    transport
        .verify_setup(Duration::from_secs(10))
        .await
        .expect("live gemini-4-live setupComplete with 12 NON_BLOCKING tools");
    let _ = transport
        .send_video_frame("image/jpeg", &frame_jpeg)
        .await
        .expect("send initial jpeg");

    let prompt_sent_at = Instant::now();
    transport
        .send_client_text("Move Brave to my other monitor right now.")
        .await
        .expect("send move Brave prompt");

    let mut tool_called: Option<(String, String, serde_json::Value, Instant)> = None;
    let mut first_audio_at: Option<Instant> = None;
    let spoke_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut tool_response_sent_at: Option<Instant> = None;
    let mut audio_turns_completed: usize = 0;
    let mut current_turn_audio_bytes: usize = 0;
    let mut assistant_transcripts: Vec<String> = Vec::new();
    let mut current_transcript = String::new();
    let mut pending_tool_task: Option<
        tokio::task::JoinHandle<(symbiosis_audio::ToolCallResponse, Option<Vec<u8>>)>,
    > = None;

    let deadline = Instant::now() + Duration::from_secs(16);
    while Instant::now() < deadline {
        // Poll completed simulated 1.5s tool task without EVER blocking the WS audio read loop!
        if let Some(ref handle) = pending_tool_task
            && handle.is_finished()
        {
            let h = pending_tool_task.take().expect("handle");
            let (resp, post_jpeg) = h.await.expect("tool join");
            println!(
                "LIVE_G4_TOOL_RESP: id={} tool={} scheduling={:?} assistant_already_spoke={} at_ms={}",
                resp.id,
                resp.name,
                resp.scheduling,
                first_audio_at.is_some(),
                prompt_sent_at.elapsed().as_millis()
            );
            transport
                .send_tool_response(vec![resp])
                .await
                .expect("send toolResponse");
            tool_response_sent_at = Some(Instant::now());
            if let Some(jpg) = post_jpeg {
                let _ = transport
                    .send_video_frame_immediate("image/jpeg", &jpg)
                    .await;
            }
        }

        // After toolResponse has been sent and 3s have passed with at least 1 audio turn, stop listening.
        if let Some(resp_at) = tool_response_sent_at
            && audio_turns_completed >= 1
            && resp_at.elapsed() >= Duration::from_secs(3)
        {
            break;
        }

        match tokio::time::timeout(Duration::from_millis(120), transport.next_event()).await {
            Ok(Ok(ev)) => match ev {
                RealtimeEvent::ToolCall {
                    call_id,
                    name,
                    arguments_json,
                } => {
                    let args: serde_json::Value = serde_json::from_str(&arguments_json)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    println!(
                        "LIVE_G4_TOOL_CALL: id={call_id} tool={name} args={args} at_ms={}",
                        prompt_sent_at.elapsed().as_millis()
                    );
                    tool_called =
                        Some((call_id.clone(), name.clone(), args.clone(), Instant::now()));
                    let exec_clone =
                        DesktopToolExecutor::new(Arc::clone(&fake_driver), Arc::clone(&runtime));
                    let spoke_ref = Arc::clone(&spoke_flag);
                    pending_tool_task = Some(tokio::spawn(async move {
                        // Simulate a 1.5s tool (like click_target grounding) to prove audio streams concurrently!
                        tokio::time::sleep(Duration::from_millis(1_500)).await;
                        let outcome = exec_clone.execute_tool_call(&call_id, &name, &args).await;
                        let assistant_spoke = spoke_ref.load(std::sync::atomic::Ordering::Acquire);
                        outcome.into_gemini_tool_response_with_context(
                            true,
                            assistant_spoke,
                            Some(&args),
                            Some("Move Brave to my other monitor right now."),
                        )
                    }));
                }
                RealtimeEvent::AudioDelta { pcm16_le, .. } => {
                    spoke_flag.store(true, std::sync::atomic::Ordering::Release);
                    if first_audio_at.is_none() {
                        first_audio_at = Some(Instant::now());
                        println!(
                            "LIVE_G4_FIRST_AUDIO: at_ms={} (tool_response_sent={})",
                            prompt_sent_at.elapsed().as_millis(),
                            tool_response_sent_at.is_some()
                        );
                    }
                    current_turn_audio_bytes += pcm16_le.len();
                }
                RealtimeEvent::TranscriptDelta { text, role, .. } if role != "user" => {
                    current_transcript.push_str(&text);
                }
                RealtimeEvent::GenerationComplete | RealtimeEvent::TurnComplete => {
                    if current_turn_audio_bytes > 0 {
                        audio_turns_completed += 1;
                        let tr = current_transcript.trim().to_owned();
                        println!(
                            "LIVE_G4_UTTERANCE_DONE: turn={audio_turns_completed} audio_bytes={current_turn_audio_bytes} transcript=\"{tr}\" at_ms={}",
                            prompt_sent_at.elapsed().as_millis()
                        );
                        if !tr.is_empty() {
                            assistant_transcripts.push(tr);
                        }
                        current_turn_audio_bytes = 0;
                        current_transcript.clear();
                    }
                }
                RealtimeEvent::Error { message } => {
                    panic!(
                        "LIVE_G4 unexpected WS error (must accept SILENT with 0 1007/1008 errors!): {message}"
                    );
                }
                RealtimeEvent::Closed => {
                    panic!("LIVE_G4 closed unexpectedly!");
                }
                _ => {}
            },
            Ok(Err(e)) => panic!("LIVE_G4 recv error: {e}"),
            _ => {}
        }
    }
    let _ = transport.close().await;

    let (_, called_name, _, _) =
        tool_called.expect("models/gemini-4-live MUST invoke a tool for moving Brave");
    assert_eq!(
        called_name, "manage_window",
        "with Omarchy desktop context injected, models/gemini-4-live MUST choose manage_window (not press_keys!)"
    );
    let audio_ts = first_audio_at.expect("models/gemini-4-live MUST emit spoken audio");
    let resp_ts = tool_response_sent_at.expect("toolResponse must have been sent");
    println!(
        "LIVE_G4_SUMMARY: tool={called_name} concurrent_audio_before_tool_done={} audio_turns={} transcripts={assistant_transcripts:?}",
        audio_ts < resp_ts,
        audio_turns_completed
    );
    assert!(
        audio_ts < resp_ts,
        "CONCURRENT NARRATION FAILED: first audio arrived AFTER the 1.5s tool finished!"
    );
    assert_eq!(
        audio_turns_completed, 1,
        "ZERO-REPEAT FAILED: expected exactly 1 spoken utterance with SILENT scheduling, got {audio_turns_completed} ({assistant_transcripts:?})"
    );

    // === Proof A2: Live models/gemini-4-live multi-step right-click tab closing ===
    let cfg_ms = GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
        .with_api_key(api_key.clone())
        .with_system_instruction(format!(
            "{SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION}\n\n{env_prompt}"
        ))
        .with_desktop_tools(true)
        .with_non_blocking_tools(true)
        .with_thinking_budget(Some(0))
        .with_automatic_activity_detection(true);
    let mut tr_ms = GeminiLiveTransport::connect(cfg_ms)
        .await
        .expect("connect live gemini-4-live multi-step");
    tr_ms
        .verify_setup(Duration::from_secs(10))
        .await
        .expect("multi-step setupComplete");
    let _ = tr_ms
        .send_video_frame("image/jpeg", &frame_jpeg)
        .await
        .expect("send initial multi-step jpeg");
    tr_ms
        .send_client_text(
            "Close all tabs except Uber Eats in Brave. Right-click the Uber Eats tab first, and once the context menu opens, click Close other tabs.",
        )
        .await
        .expect("send multi-step prompt");

    let mut ms_steps: Vec<(String, serde_json::Value)> = Vec::new();
    let ms_deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < ms_deadline && ms_steps.len() < 2 {
        match tokio::time::timeout(Duration::from_millis(250), tr_ms.next_event()).await {
            Ok(Ok(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            })) => {
                let args: serde_json::Value =
                    serde_json::from_str(&arguments_json).unwrap_or_else(|_| serde_json::json!({}));
                println!(
                    "LIVE_G4_MULTISTEP_CALL #{}: tool={name} args={args}",
                    ms_steps.len() + 1
                );
                let is_complete_batch = name == "batch_actions"
                    && args
                        .get("steps")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|arr| arr.len() >= 2);
                ms_steps.push((name.clone(), args.clone()));
                let step_no = ms_steps.len();
                let resp_body = if is_complete_batch || step_no >= 2 {
                    serde_json::json!({
                        "ok": true,
                        "status": "executed",
                        "step": step_no,
                        "summary": "Right-clicked Uber Eats tab and clicked 'Close other tabs'; only Uber Eats tab remains open."
                    })
                } else {
                    serde_json::json!({
                        "ok": true,
                        "status": "executed",
                        "step": 1,
                        "summary": "Right-clicked Uber Eats tab in Brave; context menu is now open with visible item 'Close other tabs'."
                    })
                };
                let scheduling = if is_complete_batch || step_no >= 2 {
                    Some("SILENT".to_owned())
                } else {
                    Some("WHEN_IDLE".to_owned())
                };
                tr_ms
                    .send_tool_response(vec![symbiosis_audio::ToolCallResponse {
                        id: call_id,
                        name,
                        response: resp_body,
                        scheduling,
                    }])
                    .await
                    .expect("send multi-step toolResponse");
                let _ = tr_ms
                    .send_video_frame_immediate("image/jpeg", &frame_jpeg)
                    .await;
                if is_complete_batch {
                    break;
                }
            }
            Ok(Ok(RealtimeEvent::Error { message })) => {
                panic!("LIVE_G4_MULTISTEP unexpected error: {message}");
            }
            Ok(Ok(RealtimeEvent::Closed)) => break,
            _ => {}
        }
    }
    let _ = tr_ms.close().await;
    println!("LIVE_G4_MULTISTEP_SUMMARY: steps={ms_steps:?}");
    let did_right_click_then_close = if ms_steps.first().is_some_and(|(n, _)| n == "batch_actions")
    {
        ms_steps[0]
            .1
            .get("steps")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|arr| {
                arr.len() >= 2
                    && arr[0].get("button").and_then(serde_json::Value::as_str) == Some("right")
            })
    } else {
        ms_steps.len() >= 2
            && ms_steps[0]
                .1
                .get("button")
                .and_then(serde_json::Value::as_str)
                == Some("right")
    };
    assert!(
        did_right_click_then_close,
        "MULTI-STEP RIGHT-CLICK FAILED: expected right-click + close-other-tabs sequence (2 chained calls or 2-step batch_actions), got {ms_steps:?}"
    );

    // === Proof B: Duplicate type_text is blocked in <4s window ===
    let t1 = executor
        .execute_tool_call(
            "dup-1",
            "type_text",
            &serde_json::json!({ "text": "0412345678" }),
        )
        .await;
    let t2 = executor
        .execute_tool_call(
            "dup-2",
            "type_text",
            &serde_json::json!({ "text": "0412345678" }),
        )
        .await;
    assert_eq!(t1.status, DesktopToolStatus::Executed);
    assert_eq!(
        t2.response_json["status"],
        serde_json::json!("duplicate_skipped")
    );

    // === Proof C: AudioSpeaker playback-idle watchdog auto-drains an unclosed utterance ===
    let speaker = AudioSpeaker::spawn_null();
    speaker.set_idle_watchdog_ms(300);
    let watchdog_events: Arc<Mutex<Vec<PlaybackCompletion>>> = Arc::new(Mutex::new(Vec::new()));
    let wd_ref = Arc::clone(&watchdog_events);
    speaker.set_completion_listener(move |ev| {
        wd_ref.lock().expect("lock").push(ev);
    });
    speaker.play_pcm16(vec![0u8; 4800], SAMPLE_RATE_24K); // 100ms audio, NEVER call finish_turn()!
    assert!(
        speaker.wait_drained(Duration::from_secs(2)).await,
        "playback-idle watchdog MUST drain unclosed utterance automatically!"
    );
    let wd_done = watchdog_events.lock().expect("lock").clone();
    assert_eq!(wd_done.len(), 1);
    assert_eq!(wd_done[0].reason, "watchdog_drain");
    assert!(!speaker.is_playback_active());

    // === Proof D: Live ephemeral broker on port 47798 + LiveVoiceBridge flight-recorder logs ===
    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47798-{}", uuid::Uuid::new_v4()));
    let log_dir = temp_root.join("logs");
    let log_file = log_dir.join("session.log");
    let config_dir = temp_root.join("config");
    let bridge_path = temp_root.join("bridge.json");
    let token = "live-probe-47798-token".to_owned();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u16>();
    let opts = LiveBrokerOptions {
        bind_port: 47798,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(config_dir.clone()),
        bridge_path: Some(bridge_path.clone()),
        fake_desktop: true,
        spawn_supervisor: false,
    };
    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send(info.addr.port());
            }
        })
        .await;
    });
    let bound_port = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker 47798 startup")
        .expect("ready");
    assert_eq!(bound_port, 47798);

    // Run a brief real LiveVoiceBridge session on isolated temp log dir to capture live stages!
    let log_runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &fake_driver.capabilities(),
        Some(log_dir.clone()),
    ));
    log_runtime.set_active_brain_display("gemini_live", "Gemini Live");
    let _ = log_runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let native_secret_store: Option<Arc<dyn SecretStore>> = create_native_secret_store()
        .ok()
        .map(|s| Arc::new(s) as Arc<dyn SecretStore>);
    let bridge = LiveVoiceBridge::with_optional_secret_store(
        Arc::clone(&fake_driver),
        Arc::clone(&log_runtime),
        native_secret_store,
    );
    let _ = bridge
        .start(ApiVoiceMode::GeminiLive, VoiceInputMode::HandsFreeVad)
        .await;
    // Let live mic capture, video frame stream, and 10s stats heartbeat fire cleanly!
    tokio::time::sleep(Duration::from_secs(11)).await;
    let _ = bridge.stop().await;

    let entries = log_runtime.session_logs(200).entries;
    let stages: Vec<&str> = entries.iter().map(|e| e.stage.as_str()).collect();
    println!("LIVE_FLIGHT_RECORDER_STAGES: {stages:?}");
    for required in [
        "session.start",
        "gemini_live.ws_open",
        "gemini_live.setup_sent",
        "gemini_live.setup_ok",
        "mic.on",
        "mic.gate",
        "mic.stats",
        "gemini_live.video_frame",
        "mic.off",
        "session.stop",
    ] {
        assert!(
            stages.contains(&required),
            "missing required flight-recorder stage '{required}' in {stages:?}"
        );
    }
    // Verify PII/secret redaction on temp session.log file.
    let raw_file = std::fs::read_to_string(&log_file).expect("read temp session.log");
    assert!(raw_file.contains("[session.start]"));
    assert!(raw_file.contains("[session.stop]"));
    assert!(
        !raw_file.contains("AIza"),
        "API key must NEVER appear in session.log!"
    );

    // Verify GET /v1/logs works over HTTP on ephemeral port 47798!
    let mut sock = TcpStream::connect(("127.0.0.1", 47798))
        .await
        .expect("connect 47798");
    let req = format!(
        "GET /v1/logs?limit=20 HTTP/1.1\r\nHost: 127.0.0.1:47798\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes())
        .await
        .expect("write GET /v1/logs");
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp)
        .await
        .expect("read GET /v1/logs");
    let resp_text = String::from_utf8_lossy(&resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 200"),
        "expected 200 OK from port 47798 /v1/logs, got: {}",
        resp_text.lines().next().unwrap_or("")
    );

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}

#[tokio::test]
#[ignore = "requires live Hyprland session and Gemini API key in OS SecretStore or GEMINI_API_KEY"]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
async fn live_probe_multiclick_pwa_focus_and_port_47799_release() {
    use async_trait::async_trait;
    use symbiosis_api::{BrokerRuntimeState, UpdateSafetyRequest, sanitize_assistant_transcript};
    use symbiosis_audio::{
        DEFAULT_GEMINI_LIVE_MODEL, GeminiLiveConfig, GeminiLiveTransport, RealtimeEvent,
        SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION,
    };
    use symbiosis_broker::{
        DesktopToolExecutor, DesktopToolStatus, LiveBrokerOptions, run_live_broker,
    };
    use symbiosis_os::{
        DesktopDriver, FakeDesktop, MonitorSummary, SecretStore, VisibleWindowBounds,
        create_native_secret_store, encode_rgb_to_jpeg, is_chromium_pwa_class,
    };
    use symbiosis_protocol::{ApprovalProfile, Rect};
    use symbiosis_providers::{
        DEFAULT_GROUNDER_TIMEOUT_MS, GrounderError, GuiGrounder, GuiGroundingRequest,
        GuiGroundingResult,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    // Resolve Gemini API key strictly from OS SecretStore or env (NEVER printed!).
    let mut api_key = std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    if api_key.is_none()
        && let Ok(store) = create_native_secret_store()
    {
        for key_name in ["provider.gemini.api_key", "voice.gemini_live.api_key"] {
            if let Ok(val) = store.get_secret(key_name).await
                && !val.trim().is_empty()
            {
                api_key = Some(val.trim().to_owned());
                break;
            }
        }
    }
    let api_key = api_key.expect("Gemini API key required in OS SecretStore or GEMINI_API_KEY");
    let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";

    let hdmi = Rect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    };
    let dp1 = Rect {
        x: 1920,
        y: 0,
        width: 3440,
        height: 1440,
    };
    let monitors = vec![
        MonitorSummary {
            name: "HDMI-A-1".to_owned(),
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
            focused: true,
            active_workspace: Some("1".to_owned()),
        },
        MonitorSummary {
            name: "DP-1".to_owned(),
            x: 1920,
            y: 0,
            width: 3440,
            height: 1440,
            focused: false,
            active_workspace: Some("11".to_owned()),
        },
    ];

    // =========================================================================
    // Proof 1: Live models/gemini-4-live 2-step multi-click autonomous continuation
    //          (From dropdown -> admin@techbay.net.au) with real DesktopToolExecutor
    //          visual diff + WHEN_IDLE continuation + zero double-speech!
    // =========================================================================
    struct MockMultiClickGrounder;
    #[async_trait]
    impl GuiGrounder for MockMultiClickGrounder {
        fn backend_name(&self) -> &'static str {
            "mock_multiclick"
        }

        async fn ground(
            &self,
            req: &GuiGroundingRequest<'_>,
        ) -> Result<GuiGroundingResult, GrounderError> {
            let lower = req.target_description.to_ascii_lowercase();
            let (x, y) = if lower.contains("admin") || lower.contains("techbay") {
                (340, 260)
            } else {
                (340, 190)
            };
            Ok(GuiGroundingResult {
                x,
                y,
                normalized_x: 177,
                normalized_y: 176,
                confidence: 0.96,
                backend: "mock_multiclick".to_owned(),
                latency_ms: 42.0,
            })
        }
    }

    let fake_mc = Arc::new(FakeDesktop::new("hypr:0xtb", "org.mozilla.Thunderbird"));
    fake_mc.set_active_window_title("Write: Invoice - Thunderbird");
    fake_mc.set_monitor_name(Some("HDMI-A-1".to_owned()));
    fake_mc.set_monitor_bounds(hdmi);
    fake_mc.set_monitors(monitors.clone());
    fake_mc.set_all_visible_windows(vec![VisibleWindowBounds {
        app_name: "org.mozilla.Thunderbird".to_owned(),
        title: "Write: Invoice - Thunderbird".to_owned(),
        bounds: Rect {
            x: 12,
            y: 38,
            width: 1400,
            height: 980,
        },
        focused: true,
        monitor_name: Some("HDMI-A-1".to_owned()),
        monitor_bounds: Some(hdmi),
    }]);
    let frame_before = encode_rgb_to_jpeg(&vec![45_u8; 640 * 360 * 3], 640, 360, 65).expect("jpg");
    let frame_dropdown =
        encode_rgb_to_jpeg(&vec![135_u8; 640 * 360 * 3], 640, 360, 65).expect("jpg2");
    fake_mc.set_masked_jpeg(Some(frame_before.clone()));
    fake_mc.set_live_stream_jpeg(Some(frame_before.clone()));

    let mc_runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &fake_mc.capabilities(),
        None,
    ));
    let _ = mc_runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let mc_exec = DesktopToolExecutor::new(Arc::clone(&fake_mc), Arc::clone(&mc_runtime))
        .with_grounder(Arc::new(MockMultiClickGrounder));
    let mc_env = fake_mc.desktop_environment().format_prompt_context();
    let mc_prompt = "Change the From address in Thunderbird to admin@techbay.net.au. Click the From dropdown first, then select admin@techbay.net.au once the dropdown opens.";

    let mut tr_mc = GeminiLiveTransport::connect(
        GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
            .with_api_key(api_key.clone())
            .with_system_instruction(format!(
                "{SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION}\n\n{mc_env}"
            ))
            .with_desktop_tools(true)
            .with_non_blocking_tools(true)
            .with_thinking_budget(Some(0))
            .with_automatic_activity_detection(true),
    )
    .await
    .expect("connect gemini-4-live multiclick");
    tr_mc
        .verify_setup(Duration::from_secs(10))
        .await
        .expect("multiclick setupComplete");
    tr_mc
        .send_video_frame("image/jpeg", &frame_before)
        .await
        .expect("send initial frame");
    tr_mc
        .send_client_text(mc_prompt)
        .await
        .expect("send multiclick prompt");

    let mut mc_calls: Vec<(String, serde_json::Value, Option<String>)> = Vec::new();
    let mut mc_click_steps: usize = 0;
    let mc_spoke = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut mc_audio_turns: usize = 0;
    let mut mc_turn_audio_bytes: usize = 0;
    let mut mc_transcript = String::new();
    let mut mc_transcripts: Vec<String> = Vec::new();
    let mut mc_step2_sent_at: Option<Instant> = None;

    let mc_deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < mc_deadline {
        if let Some(done_at) = mc_step2_sent_at
            && done_at.elapsed() >= Duration::from_secs(3)
        {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(120), tr_mc.next_event()).await {
            Ok(Ok(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            })) => {
                let args: serde_json::Value =
                    serde_json::from_str(&arguments_json).unwrap_or_else(|_| serde_json::json!({}));
                let step_no = mc_calls.len() + 1;
                println!("LIVE_PROBE1_CALL #{step_no}: tool={name} args={args}");
                let is_click = matches!(name.as_str(), "click" | "click_target");
                let is_complete_batch = name == "batch_actions"
                    && args
                        .get("steps")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|arr| arr.len() >= 2);
                if is_click {
                    mc_click_steps += 1;
                }
                if is_click && mc_click_steps == 1 {
                    fake_mc.set_live_stream_jpeg(Some(frame_dropdown.clone()));
                } else if (is_click && mc_click_steps >= 2) || is_complete_batch {
                    fake_mc.set_active_window_title(
                        "Write: Invoice (From: admin@techbay.net.au) - Thunderbird",
                    );
                }

                // Drain any already-arriving concurrent audio for 250ms while tool runs,
                // mirroring voice_bridge.rs's non-blocking tool execution!
                let exec_fut = mc_exec.execute_tool_call(&call_id, &name, &args);
                tokio::pin!(exec_fut);
                let mut outcome_opt = None;
                let tool_wait_start = Instant::now();
                while outcome_opt.is_none()
                    || tool_wait_start.elapsed() < Duration::from_millis(450)
                {
                    if outcome_opt.is_none() {
                        tokio::select! {
                            res = &mut exec_fut => {
                                outcome_opt = Some(res);
                            }
                            ev = tr_mc.next_event() => {
                                if let Ok(ev) = ev {
                                    match ev {
                                        RealtimeEvent::AudioDelta { pcm16_le, .. } => {
                                            mc_spoke.store(true, std::sync::atomic::Ordering::Release);
                                            mc_turn_audio_bytes += pcm16_le.len();
                                        }
                                        RealtimeEvent::TranscriptDelta { text, role, .. } if role != "user" => {
                                            mc_transcript.push_str(&text);
                                        }
                                        RealtimeEvent::GenerationComplete | RealtimeEvent::TurnComplete
                                            if mc_turn_audio_bytes > 0 =>
                                        {
                                            mc_audio_turns += 1;
                                            let tr = sanitize_assistant_transcript(&mc_transcript);
                                            println!(
                                                "LIVE_PROBE1_AUDIO_TURN #{mc_audio_turns}: bytes={mc_turn_audio_bytes} transcript=\"{tr}\""
                                            );
                                            if !tr.is_empty() {
                                                mc_transcripts.push(tr);
                                            }
                                            mc_turn_audio_bytes = 0;
                                            mc_transcript.clear();
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    } else if let Ok(Ok(ev)) =
                        tokio::time::timeout(Duration::from_millis(60), tr_mc.next_event()).await
                    {
                        match ev {
                            RealtimeEvent::AudioDelta { pcm16_le, .. } => {
                                mc_spoke.store(true, std::sync::atomic::Ordering::Release);
                                mc_turn_audio_bytes += pcm16_le.len();
                            }
                            RealtimeEvent::TranscriptDelta { text, role, .. } if role != "user" => {
                                mc_transcript.push_str(&text);
                            }
                            RealtimeEvent::GenerationComplete | RealtimeEvent::TurnComplete
                                if mc_turn_audio_bytes > 0 =>
                            {
                                mc_audio_turns += 1;
                                let tr = sanitize_assistant_transcript(&mc_transcript);
                                println!(
                                    "LIVE_PROBE1_AUDIO_TURN #{mc_audio_turns}: bytes={mc_turn_audio_bytes} transcript=\"{tr}\""
                                );
                                if !tr.is_empty() {
                                    mc_transcripts.push(tr);
                                }
                                mc_turn_audio_bytes = 0;
                                mc_transcript.clear();
                            }
                            _ => {}
                        }
                    }
                }
                let mut outcome = outcome_opt.expect("tool outcome");

                if is_click && mc_click_steps == 1 {
                    assert!(
                        outcome.response_json.get("window_title_changed").is_some(),
                        "Click #1 response MUST contain window_title_changed: {}",
                        outcome.response_json
                    );
                    assert!(
                        outcome.response_json.get("visual_changed").is_some(),
                        "Click #1 response MUST contain visual_changed: {}",
                        outcome.response_json
                    );
                    assert!(
                        outcome.response_json.get("visual_diff_pct").is_some(),
                        "Click #1 response MUST contain visual_diff_pct: {}",
                        outcome.response_json
                    );
                    if let Some(obj) = outcome.response_json.as_object_mut() {
                        obj.insert(
                            "summary".to_owned(),
                            serde_json::json!(
                                "Clicked From dropdown in Thunderbird; dropdown menu is now open showing admin@techbay.net.au."
                            ),
                        );
                    }
                } else if is_click && mc_click_steps >= 2 {
                    if let Some(obj) = outcome.response_json.as_object_mut() {
                        obj.insert(
                            "summary".to_owned(),
                            serde_json::json!(
                                "Clicked admin@techbay.net.au in the dropdown; From address is now set to admin@techbay.net.au. Goal complete."
                            ),
                        );
                    }
                }

                let already_spoke = mc_spoke.load(std::sync::atomic::Ordering::Acquire);
                let (resp, post_jpeg) = outcome.into_gemini_tool_response_with_context(
                    true,
                    already_spoke,
                    Some(&args),
                    Some(mc_prompt),
                );
                if name == "launch_or_focus_app" {
                    assert_eq!(
                        resp.scheduling.as_deref(),
                        Some("WHEN_IDLE"),
                        "Compound launch_or_focus_app before clicking MUST schedule WHEN_IDLE!"
                    );
                } else if is_click && mc_click_steps == 1 {
                    assert_eq!(
                        resp.scheduling.as_deref(),
                        Some("WHEN_IDLE"),
                        "Click #1 dropdown click MUST schedule WHEN_IDLE for autonomous continuation!"
                    );
                    assert_eq!(
                        resp.response.get("continuation_mode"),
                        Some(&serde_json::json!("act_or_stay_silent")),
                        "Click #1 WHEN_IDLE response MUST include continuation_mode=act_or_stay_silent"
                    );
                } else if (is_click && mc_click_steps >= 2) || is_complete_batch {
                    mc_step2_sent_at = Some(Instant::now());
                }
                println!(
                    "LIVE_PROBE1_RESP #{step_no}: tool={name} click_step={mc_click_steps} spoke={already_spoke} scheduling={:?} visual_changed={:?} title_changed={:?} diff_pct={:?}",
                    resp.scheduling,
                    resp.response.get("visual_changed"),
                    resp.response.get("window_title_changed"),
                    resp.response.get("visual_diff_pct")
                );
                mc_calls.push((name.clone(), args.clone(), resp.scheduling.clone()));
                tr_mc
                    .send_tool_response(vec![resp])
                    .await
                    .expect("send multiclick toolResponse");
                if let Some(jpg) = post_jpeg {
                    let _ = tr_mc.send_video_frame_immediate("image/jpeg", &jpg).await;
                }
            }
            Ok(Ok(RealtimeEvent::AudioDelta { pcm16_le, .. })) => {
                mc_spoke.store(true, std::sync::atomic::Ordering::Release);
                mc_turn_audio_bytes += pcm16_le.len();
            }
            Ok(Ok(RealtimeEvent::TranscriptDelta { text, role, .. })) if role != "user" => {
                mc_transcript.push_str(&text);
            }
            Ok(Ok(RealtimeEvent::GenerationComplete | RealtimeEvent::TurnComplete)) => {
                if mc_turn_audio_bytes > 0 {
                    mc_audio_turns += 1;
                    let tr = sanitize_assistant_transcript(&mc_transcript);
                    println!(
                        "LIVE_PROBE1_AUDIO_TURN #{mc_audio_turns}: bytes={mc_turn_audio_bytes} transcript=\"{tr}\""
                    );
                    if !tr.is_empty() {
                        mc_transcripts.push(tr);
                    }
                    mc_turn_audio_bytes = 0;
                    mc_transcript.clear();
                }
            }
            Ok(Ok(RealtimeEvent::Error { message })) => {
                panic!("LIVE_PROBE1 unexpected Gemini Live error: {message}");
            }
            Ok(Ok(RealtimeEvent::Closed)) => break,
            _ => {}
        }
    }
    let _ = tr_mc.close().await;
    println!(
        "LIVE_PROBE1_SUMMARY: calls={} click_steps={mc_click_steps} audio_turns={mc_audio_turns} transcripts={mc_transcripts:?}",
        mc_calls.len()
    );
    let completed_two_steps = mc_click_steps >= 2
        || mc_calls.first().is_some_and(|(n, args, _)| {
            n == "batch_actions"
                && args
                    .get("steps")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|arr| arr.len() >= 2)
        });
    assert!(
        completed_two_steps,
        "PROOF 1 FAILED: multi-click command stopped after <2 clicks! calls={mc_calls:?}"
    );
    assert!(
        mc_audio_turns <= 1,
        "PROOF 1 FAILED: double-speech detected during 2-click command ({mc_audio_turns} turns: {mc_transcripts:?})"
    );

    // =========================================================================
    // Proof 2: Live models/gemini-4-live standalone "Can you open Brave?"
    //          ignores Brave PWA (`brave-<32char>-Default`), selects `brave-browser`,
    //          returns scheduling=SILENT, and produces ZERO double-speech!
    // =========================================================================
    assert!(is_chromium_pwa_class(
        "brave-nfhoomncaiknghffmciebjnncgiaoomo-Default"
    ));
    assert!(!is_chromium_pwa_class("brave-browser"));

    let fake_brave = Arc::new(FakeDesktop::new("hypr:0xorca", "orca-ide"));
    fake_brave.set_active_window_title("Orca");
    fake_brave.set_monitor_name(Some("HDMI-A-1".to_owned()));
    fake_brave.set_monitor_bounds(hdmi);
    fake_brave.set_monitors(monitors.clone());
    fake_brave.set_all_visible_windows(vec![
        VisibleWindowBounds {
            app_name: "brave-nfhoomncaiknghffmciebjnncgiaoomo-Default".to_owned(),
            title: "servicebay".to_owned(),
            bounds: Rect {
                x: 12,
                y: 38,
                width: 900,
                height: 980,
            },
            focused: false,
            monitor_name: Some("HDMI-A-1".to_owned()),
            monitor_bounds: Some(hdmi),
        },
        VisibleWindowBounds {
            app_name: "brave-browser".to_owned(),
            title: "New Tab - Brave".to_owned(),
            bounds: Rect {
                x: 1932,
                y: 38,
                width: 1600,
                height: 1380,
            },
            focused: false,
            monitor_name: Some("DP-1".to_owned()),
            monitor_bounds: Some(dp1),
        },
    ]);
    fake_brave.set_live_stream_jpeg(Some(frame_before.clone()));

    let brave_runtime = Arc::new(BrokerRuntimeState::new(
        ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
        &fake_brave.capabilities(),
        None,
    ));
    let _ = brave_runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let brave_env = fake_brave.desktop_environment().format_prompt_context();
    let brave_prompt = "Can you open Brave?";

    let mut tr_brave = GeminiLiveTransport::connect(
        GeminiLiveConfig::new(url, DEFAULT_GEMINI_LIVE_MODEL)
            .with_api_key(api_key)
            .with_system_instruction(format!(
                "{SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION}\n\n{brave_env}"
            ))
            .with_desktop_tools(true)
            .with_non_blocking_tools(true)
            .with_thinking_budget(Some(0))
            .with_automatic_activity_detection(true),
    )
    .await
    .expect("connect gemini-4-live brave");
    tr_brave
        .verify_setup(Duration::from_secs(10))
        .await
        .expect("brave setupComplete");
    tr_brave
        .send_video_frame("image/jpeg", &frame_before)
        .await
        .expect("send brave initial frame");
    tr_brave
        .send_client_text(brave_prompt)
        .await
        .expect("send Can you open Brave?");

    let brave_spoke = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut brave_tool_task: Option<
        tokio::task::JoinHandle<(symbiosis_audio::ToolCallResponse, Option<Vec<u8>>)>,
    > = None;
    let mut brave_resp_sent_at: Option<Instant> = None;
    let mut brave_sched: Option<String> = None;
    let mut brave_focused_app: Option<String> = None;
    let mut brave_audio_turns: usize = 0;
    let mut brave_turn_bytes: usize = 0;
    let mut brave_transcript = String::new();
    let mut brave_transcripts: Vec<String> = Vec::new();

    let brave_deadline = Instant::now() + Duration::from_secs(18);
    while Instant::now() < brave_deadline {
        if let Some(ref handle) = brave_tool_task
            && handle.is_finished()
        {
            let h = brave_tool_task.take().expect("handle");
            let (resp, post_jpeg) = h.await.expect("brave tool join");
            brave_sched.clone_from(&resp.scheduling);
            brave_focused_app = resp
                .response
                .get("active_window")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            println!(
                "LIVE_PROBE2_RESP: tool={} scheduling={:?} active_window={:?}",
                resp.name, resp.scheduling, brave_focused_app
            );
            tr_brave
                .send_tool_response(vec![resp])
                .await
                .expect("send brave toolResponse");
            brave_resp_sent_at = Some(Instant::now());
            if let Some(jpg) = post_jpeg {
                let _ = tr_brave
                    .send_video_frame_immediate("image/jpeg", &jpg)
                    .await;
            }
        }
        if let Some(sent_at) = brave_resp_sent_at
            && brave_audio_turns >= 1
            && sent_at.elapsed() >= Duration::from_secs(3)
        {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(120), tr_brave.next_event()).await {
            Ok(Ok(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            })) => {
                let args: serde_json::Value =
                    serde_json::from_str(&arguments_json).unwrap_or_else(|_| serde_json::json!({}));
                println!("LIVE_PROBE2_CALL: tool={name} args={args}");
                let exec =
                    DesktopToolExecutor::new(Arc::clone(&fake_brave), Arc::clone(&brave_runtime));
                let spoke_ref = Arc::clone(&brave_spoke);
                brave_tool_task = Some(tokio::spawn(async move {
                    // Brief settle like real Hyprland focus so concurrent narration streams in.
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    let outcome = exec.execute_tool_call(&call_id, &name, &args).await;
                    let spoke = spoke_ref.load(std::sync::atomic::Ordering::Acquire);
                    outcome.into_gemini_tool_response_with_context(
                        true,
                        spoke,
                        Some(&args),
                        Some(brave_prompt),
                    )
                }));
            }
            Ok(Ok(RealtimeEvent::AudioDelta { pcm16_le, .. })) => {
                brave_spoke.store(true, std::sync::atomic::Ordering::Release);
                brave_turn_bytes += pcm16_le.len();
            }
            Ok(Ok(RealtimeEvent::TranscriptDelta { text, role, .. })) if role != "user" => {
                brave_transcript.push_str(&text);
            }
            Ok(Ok(RealtimeEvent::GenerationComplete | RealtimeEvent::TurnComplete)) => {
                if brave_turn_bytes > 0 {
                    brave_audio_turns += 1;
                    let tr = sanitize_assistant_transcript(&brave_transcript);
                    println!(
                        "LIVE_PROBE2_AUDIO_TURN #{brave_audio_turns}: bytes={brave_turn_bytes} transcript=\"{tr}\""
                    );
                    if !tr.is_empty() {
                        brave_transcripts.push(tr);
                    }
                    brave_turn_bytes = 0;
                    brave_transcript.clear();
                }
            }
            Ok(Ok(RealtimeEvent::Error { message })) => {
                panic!("LIVE_PROBE2 unexpected Gemini Live error: {message}");
            }
            Ok(Ok(RealtimeEvent::Closed)) => break,
            _ => {}
        }
    }
    let _ = tr_brave.close().await;
    println!(
        "LIVE_PROBE2_SUMMARY: focused={brave_focused_app:?} scheduling={brave_sched:?} audio_turns={brave_audio_turns} transcripts={brave_transcripts:?}"
    );
    assert_eq!(
        brave_focused_app.as_deref(),
        Some("brave-browser"),
        "PROOF 2 FAILED: launch_or_focus_app(Brave) must select brave-browser, NOT servicebay PWA!"
    );
    assert_eq!(
        brave_sched.as_deref(),
        Some("SILENT"),
        "PROOF 2 FAILED: standalone launch_or_focus_app must return SILENT when assistant already spoke!"
    );
    assert_eq!(
        brave_audio_turns, 1,
        "PROOF 2 FAILED: expected exactly 1 spoken turn (0 double-speech), got {brave_audio_turns} ({brave_transcripts:?})"
    );

    // =========================================================================
    // Proof 3: Live Hyprland WaylandDesktopDriver back-to-back Step 1 -> Step 2
    //          (0 false preempted errors!) + verified manage_window(close) on a
    //          SAFE isolated temporary `foot` window (NEVER touching user windows!).
    // =========================================================================
    struct ProbeWindowGuard {
        child: Option<std::process::Child>,
    }
    impl Drop for ProbeWindowGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let probe_app_id = format!("wm-live-probe-{}", std::process::id());
    let child = std::process::Command::new("foot")
        .args([
            "--app-id",
            &probe_app_id,
            "--title",
            "WM Live Probe Window",
            "sh",
            "-c",
            "sleep 45",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn temporary foot probe window");
    let _probe_guard = ProbeWindowGuard { child: Some(child) };

    let query_probe_client = |app_id: &str| -> Option<(String, i64)> {
        let out = std::process::Command::new("hyprctl")
            .args(["clients", "-j"])
            .output()
            .ok()?;
        let clients: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).ok()?;
        clients.into_iter().find_map(|c| {
            let cls = c.get("class").and_then(serde_json::Value::as_str)?;
            if cls == app_id {
                let addr = c
                    .get("address")
                    .and_then(serde_json::Value::as_str)?
                    .to_owned();
                let mon = c.get("monitor").and_then(serde_json::Value::as_i64)?;
                Some((addr, mon))
            } else {
                None
            }
        })
    };

    let wait_start = Instant::now();
    let mut probe_info = None;
    while wait_start.elapsed() < Duration::from_secs(4) {
        if let Some(info) = query_probe_client(&probe_app_id) {
            probe_info = Some(info);
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    let (probe_addr, initial_mon) =
        probe_info.expect("temporary foot probe window must appear in hyprctl clients -j");
    println!(
        "LIVE_PROBE3_WINDOW: app_id={probe_app_id} addr={probe_addr} initial_monitor={initial_mon}"
    );

    let native_driver = Arc::new(create_native_driver().expect("connect native Wayland driver"));
    let displays_awake = native_driver.capture_frame().await.is_ok();
    println!("LIVE_PROBE3_DISPLAYS_AWAKE: {displays_awake}");

    if displays_awake {
        let hypr_runtime = Arc::new(BrokerRuntimeState::new(
            ApprovalProfile::HandsFreeAuto.to_runtime_mode(),
            &native_driver.capabilities(),
            None,
        ));
        let _ = hypr_runtime.update_safety(UpdateSafetyRequest {
            mode: Some(ApprovalProfile::HandsFreeAuto),
            ..UpdateSafetyRequest::default()
        });
        let hypr_exec =
            DesktopToolExecutor::new(Arc::clone(&native_driver), Arc::clone(&hypr_runtime));

        // Step 1: launch_or_focus_app on our temporary probe window.
        let s1 = hypr_exec
            .execute_tool_call(
                "hypr-step-1",
                "launch_or_focus_app",
                &serde_json::json!({ "app_name": probe_app_id, "more_steps": true }),
            )
            .await;
        println!(
            "LIVE_PROBE3_STEP1: status={:?} latency_ms={} json={}",
            s1.status, s1.latency_ms, s1.response_json
        );
        let session_locked = matches!(
            &s1.status,
            DesktopToolStatus::Failed { reason } if reason.contains("desktop session is locked")
        );
        assert!(
            s1.status == DesktopToolStatus::Executed || session_locked,
            "Step 1 launch_or_focus_app must succeed (or report locked session honestly): {}",
            s1.response_json
        );
        assert!(
            native_driver.poll_preemption().await.is_none(),
            "PROOF 3 FAILED: Step 1 tripped PreemptionGate before Step 2!"
        );

        // Step 2 IMMEDIATELY back-to-back (0ms delay): move_to_monitor -> MUST have 0 false preemption!
        let s2 = hypr_exec
            .execute_tool_call(
                "hypr-step-2",
                "manage_window",
                &serde_json::json!({
                    "action": "move_to_monitor",
                    "app": probe_app_id,
                    "target": "other"
                }),
            )
            .await;
        println!(
            "LIVE_PROBE3_STEP2: status={:?} latency_ms={} json={}",
            s2.status, s2.latency_ms, s2.response_json
        );
        assert_eq!(
            s2.status,
            DesktopToolStatus::Executed,
            "PROOF 3 FAILED: Step 2 move_to_monitor must NOT falsely preempt after Step 1! got {:?}",
            s2.status
        );
        if let Some((_, moved_mon)) = query_probe_client(&probe_app_id) {
            println!("LIVE_PROBE3_MOVED: initial_mon={initial_mon} -> moved_mon={moved_mon}");
            assert_ne!(
                moved_mon, initial_mon,
                "temporary probe window must move to the other Hyprland monitor"
            );
        }

        // Step 3: manage_window(close) on our temporary probe window -> verified gone from hyprctl!
        let s3 = hypr_exec
            .execute_tool_call(
                "hypr-step-3",
                "manage_window",
                &serde_json::json!({
                    "action": "close",
                    "app": probe_app_id
                }),
            )
            .await;
        println!(
            "LIVE_PROBE3_STEP3_CLOSE: status={:?} latency_ms={} json={}",
            s3.status, s3.latency_ms, s3.response_json
        );
        assert_eq!(
            s3.status,
            DesktopToolStatus::Executed,
            "PROOF 3 FAILED: manage_window(close) on temporary probe window must execute cleanly"
        );
    } else {
        // Monitors are currently DPMS-asleep (do NOT wake the owner's monitors!):
        // Exercise the live WaylandDesktopDriver Hyprland IPC + PreemptionGate directly!
        use symbiosis_os::{WindowAction, WindowManagementRequest};
        use symbiosis_protocol::{Action, ActionKind, Origin};

        native_driver.set_preemption_armed(true);
        let launch_action = Action {
            id: "hypr-live-step-1".to_owned(),
            kind: ActionKind::LaunchApp,
            target: None,
            payload: Some(probe_app_id.clone()),
            origin: Origin::User,
            semantic_tags: vec!["live_probe".to_owned()],
        };
        if let Err(err) = native_driver.execute(&launch_action).await {
            let msg = err.to_string();
            assert!(
                msg.contains("desktop session is locked"),
                "live WaylandDesktopDriver LaunchApp/focus failed unexpectedly: {msg}"
            );
            println!("LIVE_PROBE3_STEP1_IPC: LaunchApp reported locked session honestly");
        } else {
            println!("LIVE_PROBE3_STEP1_IPC: LaunchApp/focus ok");
        }
        native_driver.set_preemption_armed(false);
        assert!(
            native_driver.poll_preemption().await.is_none(),
            "PROOF 3 FAILED: Step 1 Hyprland focus/cursor warp tripped PreemptionGate before Step 2!"
        );

        let move_out = native_driver
            .manage_window(&WindowManagementRequest {
                action: WindowAction::MoveToMonitor,
                app: Some(probe_app_id.clone()),
                target: Some("other".to_owned()),
            })
            .await
            .expect("live WaylandDesktopDriver move_to_monitor must succeed");
        assert!(
            move_out.ok,
            "live move_to_monitor must succeed: {move_out:?}"
        );
        assert!(
            native_driver.poll_preemption().await.is_none(),
            "PROOF 3 FAILED: Step 2 move_to_monitor tripped PreemptionGate!"
        );
        if let Some((_, moved_mon)) = query_probe_client(&probe_app_id) {
            println!(
                "LIVE_PROBE3_STEP2_IPC: move_to_monitor ok ({initial_mon} -> {moved_mon}), verified={}",
                move_out.verified
            );
            assert_ne!(
                moved_mon, initial_mon,
                "temporary probe window must move to the other Hyprland monitor"
            );
        }

        let close_out = native_driver
            .manage_window(&WindowManagementRequest {
                action: WindowAction::Close,
                app: Some(probe_app_id.clone()),
                target: None,
            })
            .await
            .expect("live WaylandDesktopDriver close must succeed");
        println!(
            "LIVE_PROBE3_STEP3_IPC: close ok={} verified={} summary={}",
            close_out.ok, close_out.verified, close_out.summary
        );
        assert!(close_out.ok && close_out.verified);
    }
    assert!(
        query_probe_client(&probe_app_id).is_none(),
        "PROOF 3 FAILED: closed temporary probe window must disappear from hyprctl clients -j!"
    );

    // =========================================================================
    // Proof 4: Live --release ephemeral broker on port 47799 -> 4500ms grounder
    //          timeout + clean transcript sanitization (\u{200b}, </progress>).
    // =========================================================================
    assert_eq!(DEFAULT_GROUNDER_TIMEOUT_MS, 4_500);
    assert_eq!(
        symbiosis_broker::live_wiring::effective_cloud_grounder_timeout_ms(2_500),
        4_500
    );
    assert_eq!(sanitize_assistant_transcript("\u{200b}"), "");
    assert_eq!(sanitize_assistant_transcript("</progress>"), "");
    assert_eq!(
        sanitize_assistant_transcript("Going to YouTube.</progress>\u{200b}"),
        "Going to YouTube."
    );

    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-live-47799-{}", uuid::Uuid::new_v4()));
    let config_dir = temp_root.join("config");
    let bridge_path = temp_root.join("bridge.json");
    let token = "live-probe-47799-token".to_owned();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<u16>();
    let opts = LiveBrokerOptions {
        bind_port: 47799,
        mode_override: None,
        safety_profile_override: Some(ApprovalProfile::HandsFreeAuto),
        bearer_token: Some(symbiosis_policy::SecretString::new(token.clone())),
        config_dir: Some(config_dir),
        bridge_path: Some(bridge_path),
        fake_desktop: true,
        spawn_supervisor: false,
    };
    let broker_task = tokio::spawn(async move {
        let mut tx = Some(ready_tx);
        let _ = run_live_broker(opts, |info| {
            if let Some(ch) = tx.take() {
                let _ = ch.send(info.addr.port());
            }
        })
        .await;
    });
    let bound_port = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("broker 47799 startup")
        .expect("ready");
    assert_eq!(bound_port, 47799);

    let mut sock = TcpStream::connect(("127.0.0.1", 47799))
        .await
        .expect("connect 47799");
    let req = format!(
        "GET /v1/grounder HTTP/1.1\r\nHost: 127.0.0.1:47799\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes())
        .await
        .expect("write GET /v1/grounder");
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp)
        .await
        .expect("read GET /v1/grounder");
    let resp_text = String::from_utf8_lossy(&resp);
    println!("LIVE_PROBE4_GROUNDER_47799: {resp_text}");
    assert!(
        resp_text.starts_with("HTTP/1.1 200"),
        "expected 200 OK from port 47799 /v1/grounder"
    );
    assert!(
        resp_text.contains("\"timeout_ms\":4500"),
        "port 47799 /v1/grounder MUST report default timeout_ms=4500, got: {resp_text}"
    );

    broker_task.abort();
    let _ = std::fs::remove_dir_all(&temp_root);
}
