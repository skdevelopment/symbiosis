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
        done[0].drain_duration_ms >= 200,
        "pw-cat must drain trailing silence cleanly without premature kill (got {}ms)",
        done[0].drain_duration_ms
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
                if saw_tool_call {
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
