//! Integration & security tests for Skydive live desktop tool calling and the fast
//! closed-loop Gemini 2.5 Flash vision-action engine.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use symbiosis_api::{BrokerRuntimeState, UpdateSafetyRequest};
use symbiosis_broker::{
    DesktopToolExecutor, DesktopToolStatus, FastVisionLoopOutcome, ToolCancellationRegistry,
    desktop_pixel_to_normalized, normalized_to_desktop_pixel, normalized_to_pixel,
    pixel_to_normalized, run_fast_gemini_vision_loop, validate_http_url,
};
use symbiosis_os::{DesktopDriver, FakeDesktop, PreemptionSignal, VisibleWindowBounds};
use symbiosis_protocol::{
    ActionKind, ApprovalProfile, ControlNode, ControlRole, Mode, Point, Rect,
};
use symbiosis_providers::{GeminiFastVisionClient, ProviderSecret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn make_test_runtime(driver: &FakeDesktop, profile: ApprovalProfile) -> Arc<BrokerRuntimeState> {
    let runtime = Arc::new(BrokerRuntimeState::new(
        profile.to_runtime_mode(),
        &driver.capabilities(),
        None,
    ));
    let _ = runtime.update_safety(UpdateSafetyRequest {
        mode: Some(profile),
        ..UpdateSafetyRequest::default()
    });
    runtime
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        let n = sock.read(&mut buf).await.expect("read req");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if expected_total.is_none()
            && let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let hdrs = String::from_utf8_lossy(&raw[..idx]);
            let content_len = hdrs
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
            expected_total = Some(idx + 4 + content_len);
        }
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

async fn spawn_mock_gemini_server(responses: Vec<Value>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock gemini");
    let addr = listener.local_addr().expect("local addr");
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);

    tokio::spawn(async move {
        for resp in responses {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let req = read_http_request(&mut sock).await;
            count_clone.fetch_add(1, Ordering::AcqRel);
            // Verify x-goog-api-key header + thinkingBudget: 0 on every round!
            assert!(
                req.to_ascii_lowercase()
                    .contains("x-goog-api-key: test-key"),
                "expected x-goog-api-key header"
            );
            assert!(
                req.contains("\"thinkingBudget\":0"),
                "expected thinkingBudget: 0 for sub-second Flash steps"
            );
            let body = resp.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(http.as_bytes()).await;
        }
    });

    (format!("http://{addr}"), count)
}

#[test]
fn normalized_0_1000_coordinate_mapping_roundtrips_cleanly() {
    assert_eq!(normalized_to_pixel(0, 0, 1920, 1080), Point { x: 0, y: 0 });
    assert_eq!(
        normalized_to_pixel(1000, 1000, 1920, 1080),
        Point { x: 1919, y: 1079 }
    );
    assert_eq!(
        normalized_to_pixel(500, 500, 2560, 1440),
        Point { x: 1280, y: 720 }
    );
    // Clamping out-of-range coordinates safely
    assert_eq!(
        normalized_to_pixel(-50, 1500, 1920, 1080),
        Point { x: 0, y: 1079 }
    );

    let (xn, yn) = pixel_to_normalized(Point { x: 960, y: 540 }, 1920, 1080);
    assert!((xn - 500).abs() <= 1);
    assert!((yn - 500).abs() <= 1);
}

#[tokio::test]
async fn dual_monitor_normalized_click_respects_monitor_origin_and_hidpi_scale() {
    // Monitor 0 (HDMI-A-1): origin (0, 0), 1920x1080
    let mon0 = Rect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    };
    assert_eq!(
        normalized_to_desktop_pixel(500, 500, mon0),
        Point { x: 960, y: 540 }
    );

    // Monitor 1 (DP-1 ultrawide): origin (1920, 0), 3440x1440
    // Clicking (700, 700) MUST land at x = 1920 + 2407 = 4327 (inside Thunderbird [4223..5348]),
    // NOT x = 2408 (inside orca-ide [1932..3554])!
    let dp1 = Rect {
        x: 1920,
        y: 0,
        width: 3440,
        height: 1440,
    };
    let thunderbird_pt = normalized_to_desktop_pixel(700, 700, dp1);
    assert!(
        (4325..=4330).contains(&thunderbird_pt.x),
        "DP-1 (700,700) must land inside Thunderbird on DP-1, got {thunderbird_pt:?}"
    );
    assert!((1005..=1010).contains(&thunderbird_pt.y));

    // Clicking Orca left sidebar (40, 500) on DP-1 MUST land at x = 1920 + 138 = 2058 (NOT HDMI-A-1!)
    let sidebar_pt = normalized_to_desktop_pixel(40, 500, dp1);
    assert!(
        sidebar_pt.x >= 1932 && sidebar_pt.x <= 2180,
        "DP-1 (40,500) must land on Orca left sidebar, got {sidebar_pt:?}"
    );

    // Offset HiDPI Monitor 1 at (3440, 0), logical 2560x1440 (3840x2160 @ scale=1.5)
    let hidpi_mon1 = Rect {
        x: 3440,
        y: 0,
        width: 2560,
        height: 1440,
    };
    assert_eq!(
        normalized_to_desktop_pixel(500, 500, hidpi_mon1),
        Point { x: 4720, y: 720 }
    );
    let (rx, ry) = desktop_pixel_to_normalized(Point { x: 4720, y: 720 }, hidpi_mon1);
    assert!((rx - 500).abs() <= 1 && (ry - 500).abs() <= 1);

    // End-to-end tool execution on FakeDesktop simulating DP-1 + tiled windows
    let driver = Arc::new(FakeDesktop::new("hypr:0x999", "org.mozilla.Thunderbird"));
    driver.set_monitor_bounds(dp1);
    driver.set_visible_windows(vec![
        VisibleWindowBounds {
            app_name: "orca-ide".to_owned(),
            title: "Orca".to_owned(),
            bounds: Rect {
                x: 1932,
                y: 38,
                width: 1622,
                height: 1390,
            },
            focused: false,
        },
        VisibleWindowBounds {
            app_name: "org.mozilla.Thunderbird".to_owned(),
            title: "Inbox".to_owned(),
            bounds: Rect {
                x: 4223,
                y: 38,
                width: 1125,
                height: 1390,
            },
            focused: true,
        },
    ]);
    let runtime = make_test_runtime(&driver, ApprovalProfile::HandsFreeAuto);
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    let click_res = executor
        .execute_tool_call("call-dp1-click", "click", &json!({ "x": 700, "y": 700 }))
        .await;
    assert_eq!(click_res.status, DesktopToolStatus::Executed);
    assert_eq!(driver.cursor(), thunderbird_pt);
    assert_eq!(
        click_res.response_json["monitor_bounds"],
        json!([1920, 0, 3440, 1440])
    );
    let vis = click_res.response_json["visible_windows"]
        .as_array()
        .expect("visible_windows in toolResponse");
    assert_eq!(vis.len(), 2);
}

#[tokio::test]
async fn cancelled_tool_call_never_executes() {
    let driver = Arc::new(FakeDesktop::default());
    let runtime = make_test_runtime(&driver, ApprovalProfile::HandsFreeAuto);
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));
    let cancel_reg = ToolCancellationRegistry::new();

    // 1. Explicit toolCallCancellation ID MUST skip execution completely!
    let epoch = cancel_reg.current_epoch();
    cancel_reg.cancel_ids(&["function-call-12475690629443965695"]);
    let outcome = executor
        .execute_tool_call_checked(
            "function-call-12475690629443965695",
            "open_url",
            &json!({ "url": "https://example.com" }),
            Some(&cancel_reg),
            epoch,
        )
        .await;
    assert_eq!(outcome.status, DesktopToolStatus::Cancelled);
    assert!(
        driver.executed_actions().is_empty(),
        "cancelled tool call MUST NEVER execute"
    );

    // 2. Barge-in epoch bump MUST skip queued tool calls from earlier epochs!
    let stale_epoch = cancel_reg.current_epoch();
    cancel_reg.cancel_all_pending();
    let stale_outcome = executor
        .execute_tool_call_checked(
            "function-call-fresh-id",
            "click",
            &json!({ "x": 500, "y": 500 }),
            Some(&cancel_reg),
            stale_epoch,
        )
        .await;
    assert_eq!(stale_outcome.status, DesktopToolStatus::Cancelled);
    assert_eq!(driver.executed_actions().len(), 0);
}

#[tokio::test]
async fn batch_actions_executes_sequentially_and_halts_mid_batch_on_approval_or_safety() {
    let driver = Arc::new(FakeDesktop::default());
    let runtime = make_test_runtime(&driver, ApprovalProfile::HandsFreeAuto);
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    // 1. Safe multi-step batch: click + type_text(submit=true) runs in ONE round-trip!
    let ok_res = executor
        .execute_tool_call(
            "call-batch-ok",
            "batch_actions",
            &json!({
                "steps": [
                    { "tool": "click", "x": 500, "y": 500 },
                    { "tool": "type_text", "text": "Yo yo yo", "submit": true }
                ]
            }),
        )
        .await;
    assert_eq!(ok_res.status, DesktopToolStatus::Executed);
    assert_eq!(ok_res.response_json["ok"], json!(true));
    let executed = driver.executed_actions();
    assert_eq!(executed.len(), 3); // Click, TypeText, KeyChord(Enter)
    assert_eq!(executed[0].kind, ActionKind::Click);
    assert_eq!(executed[1].kind, ActionKind::TypeText);
    assert_eq!(executed[2].kind, ActionKind::KeyChord);

    // 2. Mid-batch risky Pay click MUST halt immediately BEFORE step 1 and NEVER run step 2!
    let driver2 = Arc::new(FakeDesktop::default());
    let runtime2 = make_test_runtime(&driver2, ApprovalProfile::HandsFreeAuto);
    let executor2 = DesktopToolExecutor::new(Arc::clone(&driver2), Arc::clone(&runtime2));
    let halt_res = executor2
        .execute_tool_call(
            "call-batch-pay",
            "batch_actions",
            &json!({
                "steps": [
                    { "tool": "click", "x": 200, "y": 200 },
                    { "tool": "click", "x": 700, "y": 800, "target_label": "Place Order" },
                    { "tool": "type_text", "text": "must never run" }
                ]
            }),
        )
        .await;
    assert!(matches!(
        halt_res.status,
        DesktopToolStatus::AwaitingApproval { .. }
    ));
    assert_eq!(halt_res.response_json["stopped_at_step"], json!(1));
    assert_eq!(
        driver2.executed_actions().len(),
        1,
        "only step 0 may execute; step 1 (Pay) and step 2 MUST NOT execute"
    );

    // 3. Mid-batch forbidden shell payload MUST halt with BlockedBySafety!
    let driver3 = Arc::new(FakeDesktop::default());
    let runtime3 = make_test_runtime(&driver3, ApprovalProfile::HandsFreeAuto);
    let executor3 = DesktopToolExecutor::new(Arc::clone(&driver3), Arc::clone(&runtime3));
    let block_res = executor3
        .execute_tool_call(
            "call-batch-block",
            "batch_actions",
            &json!({
                "steps": [
                    { "tool": "click", "x": 200, "y": 200 },
                    { "tool": "type_text", "text": "rm -rf /" }
                ]
            }),
        )
        .await;
    assert!(matches!(
        block_res.status,
        DesktopToolStatus::BlockedBySafety { .. }
    ));
    assert_eq!(block_res.response_json["stopped_at_step"], json!(1));
    assert_eq!(driver3.executed_actions().len(), 1);
}

#[tokio::test]
async fn fast_vision_loop_chains_multi_step_goal_until_finish_task() {
    let driver = Arc::new(FakeDesktop::default());
    let runtime = make_test_runtime(&driver, ApprovalProfile::HandsFreeAuto);
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    let (base_url, rounds) = spawn_mock_gemini_server(vec![
        json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "name": "launch_or_focus_app",
                            "args": { "app_name": "Brave" }
                        }
                    }]
                }
            }]
        }),
        json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "name": "press_keys",
                            "args": { "keys": ["Control", "t"] }
                        }
                    }]
                }
            }]
        }),
        json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "name": "type_text",
                            "args": { "text": "https://example.com", "submit": true }
                        }
                    }]
                }
            }]
        }),
        json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "name": "finish_task",
                            "args": { "summary": "Opened example.com in a new Brave tab." }
                        }
                    }]
                }
            }]
        }),
    ])
    .await;

    let client = GeminiFastVisionClient::new(
        base_url,
        ProviderSecret::new("test-key"),
        "gemini-2.5-flash",
    )
    .expect("fast vision client");

    let outcome = run_fast_gemini_vision_loop(
        &client,
        &executor,
        Arc::clone(&driver),
        Arc::clone(&runtime),
        "open Brave, open a new tab, and go to example.com",
        10,
    )
    .await;

    match outcome {
        FastVisionLoopOutcome::Completed {
            summary,
            steps_executed,
            ..
        } => {
            assert_eq!(summary, "Opened example.com in a new Brave tab.");
            assert_eq!(steps_executed, 3);
        }
        other => panic!("expected Completed multi-step outcome, got {other:?}"),
    }

    assert_eq!(rounds.load(Ordering::Acquire), 4);
    let executed = driver.executed_actions();
    assert_eq!(executed.len(), 4); // LaunchApp, KeyChord(Ctrl+T), TypeText, KeyChord(Enter)
    assert_eq!(executed[0].kind, ActionKind::LaunchApp);
    assert_eq!(executed[1].kind, ActionKind::KeyChord);
    assert_eq!(executed[1].payload.as_deref(), Some("Ctrl+T"));
    assert_eq!(executed[2].kind, ActionKind::TypeText);
    assert_eq!(executed[3].kind, ActionKind::KeyChord);
    assert_eq!(executed[3].payload.as_deref(), Some("Enter"));
}

#[tokio::test]
async fn live_tools_pause_for_approval_on_risky_send_pay_and_terminal_shell() {
    let driver = Arc::new(FakeDesktop::default());
    let runtime = make_test_runtime(&driver, ApprovalProfile::ConfirmRisky);
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    // 1. Clicking "Send Email" MUST queue pending approval and NEVER click blindly!
    let send_res = executor
        .execute_tool_call(
            "call-send",
            "click",
            &json!({ "x": 500, "y": 500, "target_label": "Send Email" }),
        )
        .await;
    assert!(matches!(
        send_res.status,
        DesktopToolStatus::AwaitingApproval { .. }
    ));
    assert_eq!(send_res.response_json["ok"], json!(false));
    assert_eq!(
        send_res.response_json["status"],
        json!("awaiting_user_approval")
    );
    assert_eq!(driver.executed_actions().len(), 0);

    // 2. Clicking "Place Order" (Pay) MUST ALWAYS pause for approval even in HandsFreeAuto!
    let _ = runtime.update_safety(UpdateSafetyRequest {
        mode: Some(ApprovalProfile::HandsFreeAuto),
        ..UpdateSafetyRequest::default()
    });
    let pay_res = executor
        .execute_tool_call(
            "call-pay",
            "click",
            &json!({ "x": 700, "y": 800, "target_label": "Place Order" }),
        )
        .await;
    assert!(matches!(
        pay_res.status,
        DesktopToolStatus::AwaitingApproval { .. }
    ));
    assert_eq!(
        pay_res.response_json["status"],
        json!("awaiting_user_approval")
    );
    assert_eq!(driver.executed_actions().len(), 0);

    // 3. Typing into a terminal emulator (Alacritty) MUST require locked-ON Shell approval!
    let term_driver = Arc::new(FakeDesktop::new("win-term", "Alacritty"));
    let term_runtime = make_test_runtime(&term_driver, ApprovalProfile::HandsFreeAuto);
    let term_executor = DesktopToolExecutor::new(Arc::clone(&term_driver), term_runtime);
    let shell_res = term_executor
        .execute_tool_call(
            "call-shell",
            "type_text",
            &json!({ "text": "ls -la", "submit": true }),
        )
        .await;
    assert!(matches!(
        shell_res.status,
        DesktopToolStatus::AwaitingApproval { .. }
    ));
    assert_eq!(term_driver.executed_actions().len(), 0);
}

#[tokio::test]
async fn live_tools_enforce_safety_gate_for_rm_rf_passwords_bad_uris_and_vaults() {
    let driver = Arc::new(FakeDesktop::default());
    let runtime = make_test_runtime(&driver, ApprovalProfile::HandsFreeAuto);
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    // 1. Hard-forbidden destructive shell payload via type_text
    let rm_res = executor
        .execute_tool_call(
            "call-rm",
            "type_text",
            &json!({ "text": "rm -rf /", "submit": true }),
        )
        .await;
    assert!(matches!(
        rm_res.status,
        DesktopToolStatus::BlockedBySafety { .. }
    ));
    assert_eq!(rm_res.response_json["status"], json!("blocked_by_safety"));

    // 2. Clicking or typing into a password field
    driver.set_controls(vec![ControlNode {
        id: "pw-1".to_owned(),
        role: ControlRole::PasswordField,
        label: "Password".to_owned(),
        bounds: Rect {
            x: 400,
            y: 300,
            width: 300,
            height: 40,
        },
        enabled: true,
        focused: true,
        is_password: true,
        window_id: "win-1".to_owned(),
    }]);
    let (pw_x, pw_y) = pixel_to_normalized(Point { x: 550, y: 320 }, 1920, 1080);
    let click_pw = executor
        .execute_tool_call("call-pw-click", "click", &json!({ "x": pw_x, "y": pw_y }))
        .await;
    assert!(matches!(
        click_pw.status,
        DesktopToolStatus::BlockedBySafety { .. }
    ));
    let type_pw = executor
        .execute_tool_call("call-pw-type", "type_text", &json!({ "text": "hunter2" }))
        .await;
    assert!(matches!(
        type_pw.status,
        DesktopToolStatus::BlockedBySafety { .. }
    ));

    // 3. Non-http(s) URIs in open_url MUST be hard-blocked!
    for bad_url in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "ftp://example.com/file",
    ] {
        assert!(validate_http_url(bad_url).is_err());
        let res = executor
            .execute_tool_call("call-uri", "open_url", &json!({ "url": bad_url }))
            .await;
        assert!(
            matches!(res.status, DesktopToolStatus::BlockedBySafety { .. }),
            "expected '{bad_url}' to be blocked by SafetyGate"
        );
    }

    // 4. Excluded password vault apps MUST be hard-blocked!
    for vault in ["1Password", "Bitwarden", "KeePassXC"] {
        let res = executor
            .execute_tool_call(
                "call-vault",
                "launch_or_focus_app",
                &json!({ "app_name": vault }),
            )
            .await;
        assert!(
            matches!(res.status, DesktopToolStatus::BlockedBySafety { .. }),
            "expected vault '{vault}' to be blocked"
        );
    }

    assert!(
        driver.executed_actions().is_empty(),
        "ZERO OS actions may execute across all blocked security cases"
    );
}

#[tokio::test]
async fn fast_vision_loop_aborts_immediately_on_preemption() {
    let driver = Arc::new(FakeDesktop::default());
    let runtime = make_test_runtime(&driver, ApprovalProfile::HandsFreeAuto);
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime));

    driver.inject_preemption(PreemptionSignal::DoubleEscape { latency_us: 250 });

    let (base_url, rounds) = spawn_mock_gemini_server(vec![json!({
        "candidates": [{
            "content": {
                "role": "model",
                "parts": [{
                    "functionCall": {
                        "name": "launch_or_focus_app",
                        "args": { "app_name": "Brave" }
                    }
                }]
            }
        }]
    })])
    .await;

    let client = GeminiFastVisionClient::new(
        base_url,
        ProviderSecret::new("test-key"),
        "gemini-2.5-flash",
    )
    .expect("client");

    let outcome = run_fast_gemini_vision_loop(
        &client,
        &executor,
        Arc::clone(&driver),
        Arc::clone(&runtime),
        "open Brave and go to example.com",
        5,
    )
    .await;

    assert!(matches!(outcome, FastVisionLoopOutcome::Preempted { .. }));
    assert_eq!(rounds.load(Ordering::Acquire), 0);
    assert_eq!(driver.executed_actions().len(), 0);

    // Also verify Mode::Preempted stops direct tool calls immediately
    runtime.set_mode(Mode::Preempted);
    let direct = executor
        .execute_tool_call(
            "call-preempt",
            "launch_or_focus_app",
            &json!({ "app_name": "Brave" }),
        )
        .await;
    assert!(matches!(direct.status, DesktopToolStatus::Preempted { .. }));
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn click_target_grounder_resolves_multimonitor_logs_and_enforces_all_safety_invariants() {
    use async_trait::async_trait;
    use symbiosis_providers::{
        GrounderError, GuiGrounder, GuiGroundingRequest, GuiGroundingResult,
    };

    struct FixedPointGrounder {
        backend: String,
        pt: Point,
        norm: (u16, u16),
        calls: Arc<AtomicUsize>,
        seen_jpeg_len: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl GuiGrounder for FixedPointGrounder {
        fn backend_name(&self) -> &str {
            &self.backend
        }

        async fn ground(
            &self,
            req: &GuiGroundingRequest<'_>,
        ) -> Result<GuiGroundingResult, GrounderError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.seen_jpeg_len
                .store(req.jpeg_frame.len(), Ordering::Release);
            Ok(GuiGroundingResult {
                x: self.pt.x,
                y: self.pt.y,
                normalized_x: self.norm.0,
                normalized_y: self.norm.1,
                confidence: 0.96,
                backend: self.backend.clone(),
                latency_ms: 215.0,
            })
        }
    }

    struct FailingGrounder;

    #[async_trait]
    impl GuiGrounder for FailingGrounder {
        fn backend_name(&self) -> &'static str {
            "failing_grounder"
        }

        async fn ground(
            &self,
            _req: &GuiGroundingRequest<'_>,
        ) -> Result<GuiGroundingResult, GrounderError> {
            Err(GrounderError::Timeout {
                backend: "failing_grounder".to_owned(),
                timeout_ms: 2500,
            })
        }
    }

    let dp1 = Rect {
        x: 1920,
        y: 0,
        width: 3440,
        height: 1440,
    };
    let driver = Arc::new(FakeDesktop::new("hypr:0x101", "orca-ide"));
    driver.set_monitor_bounds(dp1);

    let runtime = make_test_runtime(&driver, ApprovalProfile::HandsFreeAuto);
    let calls = Arc::new(AtomicUsize::new(0));
    let seen_jpeg = Arc::new(AtomicUsize::new(0));
    let grounder = Arc::new(FixedPointGrounder {
        backend: "local_llama".to_owned(),
        pt: Point { x: 2058, y: 312 },
        norm: (40, 217),
        calls: Arc::clone(&calls),
        seen_jpeg_len: Arc::clone(&seen_jpeg),
    });

    let executor =
        DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime)).with_grounder(grounder);

    // 1. Top-level `click_target` resolves exact global pixels on DP-1 & logs `[grounder] ...`!
    let res = executor
        .execute_tool_call(
            "call-ct-1",
            "click_target",
            &json!({ "target": "Symbiosis agent in Orca left sidebar" }),
        )
        .await;
    assert_eq!(res.status, DesktopToolStatus::Executed);
    assert_eq!(driver.cursor(), Point { x: 2058, y: 312 });
    assert_eq!(
        res.response_json["grounder"]["backend"],
        json!("local_llama")
    );
    assert_eq!(res.response_json["grounder"]["x"], json!(2058));
    assert_eq!(res.response_json["grounder"]["y"], json!(312));
    assert_eq!(calls.load(Ordering::Acquire), 1);

    let logs = runtime.session_logs(20);
    assert!(
        logs.entries.iter().any(|e| {
            e.stage == "grounder"
                && e.message.contains("[grounder] backend=local_llama")
                && e.message.contains("px=(2058, 312)")
                && e.message.contains("norm=(40, 217)")
        }),
        "expected structured [grounder] log entry, got {:?}",
        logs.entries
    );

    // 2. `click_target` works cleanly inside `batch_actions`!
    let batch_res = executor
        .execute_tool_call(
            "call-ct-batch",
            "batch_actions",
            &json!({
                "steps": [
                    { "tool": "click_target", "target": "Search bar in Orca" },
                    { "tool": "type_text", "text": "hello", "submit": true }
                ]
            }),
        )
        .await;
    assert_eq!(batch_res.status, DesktopToolStatus::Executed);
    assert_eq!(calls.load(Ordering::Acquire), 2);

    // 3. Security: Grounded target landing on a password box MUST be hard-blocked!
    let pw_driver = Arc::new(FakeDesktop::new("win-login", "Brave"));
    pw_driver.set_monitor_bounds(dp1);
    pw_driver.set_controls(vec![ControlNode {
        id: "pw-box".to_owned(),
        window_id: "win-login".to_owned(),
        role: ControlRole::PasswordField,
        label: "Password".to_owned(),
        bounds: Rect {
            x: 2000,
            y: 280,
            width: 140,
            height: 60,
        },
        enabled: true,
        focused: false,
        is_password: true,
    }]);
    let pw_runtime = make_test_runtime(&pw_driver, ApprovalProfile::HandsFreeAuto);
    let pw_exec = DesktopToolExecutor::new(Arc::clone(&pw_driver), Arc::clone(&pw_runtime))
        .with_grounder(Arc::new(FixedPointGrounder {
            backend: "gemini_computer_use".to_owned(),
            pt: Point { x: 2058, y: 312 },
            norm: (40, 217),
            calls: Arc::new(AtomicUsize::new(0)),
            seen_jpeg_len: Arc::new(AtomicUsize::new(0)),
        }));
    let pw_res = pw_exec
        .execute_tool_call(
            "call-pw-ground",
            "click_target",
            &json!({ "target": "input field" }),
        )
        .await;
    assert!(
        matches!(pw_res.status, DesktopToolStatus::BlockedBySafety { .. }),
        "grounded click on password box MUST be blocked; got {:?}",
        pw_res.status
    );
    assert_eq!(pw_driver.executed_actions().len(), 0);

    // 4. Security: Excluded password vault active MUST NEVER invoke grounder or execute!
    let vault_calls = Arc::new(AtomicUsize::new(0));
    let vault_driver = Arc::new(FakeDesktop::new("win-1p", "1Password"));
    let vault_runtime = make_test_runtime(&vault_driver, ApprovalProfile::HandsFreeAuto);
    let vault_exec =
        DesktopToolExecutor::new(Arc::clone(&vault_driver), Arc::clone(&vault_runtime))
            .with_grounder(Arc::new(FixedPointGrounder {
                backend: "gemini_computer_use".to_owned(),
                pt: Point { x: 100, y: 100 },
                norm: (100, 100),
                calls: Arc::clone(&vault_calls),
                seen_jpeg_len: Arc::new(AtomicUsize::new(0)),
            }));
    let vault_res = vault_exec
        .execute_tool_call(
            "call-vault-ground",
            "click_target",
            &json!({ "target": "Unlock" }),
        )
        .await;
    assert!(matches!(
        vault_res.status,
        DesktopToolStatus::BlockedBySafety { .. }
    ));
    assert_eq!(
        vault_calls.load(Ordering::Acquire),
        0,
        "grounder MUST NOT be called when an excluded password vault is active"
    );

    // 5. Security: Negation parity guard blocks clicking "Don't Allow" for target "Allow"!
    let neg_driver = Arc::new(FakeDesktop::new("win-dialog", "Brave"));
    neg_driver.set_monitor_bounds(dp1);
    neg_driver.set_controls(vec![ControlNode {
        id: "btn-dont-allow".to_owned(),
        window_id: "win-dialog".to_owned(),
        role: ControlRole::Button,
        label: "Don't Allow".to_owned(),
        bounds: Rect {
            x: 2010,
            y: 290,
            width: 120,
            height: 44,
        },
        enabled: true,
        focused: false,
        is_password: false,
    }]);
    let neg_runtime = make_test_runtime(&neg_driver, ApprovalProfile::HandsFreeAuto);
    let neg_exec = DesktopToolExecutor::new(Arc::clone(&neg_driver), Arc::clone(&neg_runtime))
        .with_grounder(Arc::new(FixedPointGrounder {
            backend: "local_llama".to_owned(),
            pt: Point { x: 2058, y: 312 },
            norm: (40, 217),
            calls: Arc::new(AtomicUsize::new(0)),
            seen_jpeg_len: Arc::new(AtomicUsize::new(0)),
        }));
    let neg_res = neg_exec
        .execute_tool_call("call-neg", "click_target", &json!({ "target": "Allow" }))
        .await;
    assert!(
        matches!(neg_res.status, DesktopToolStatus::BlockedBySafety { .. }),
        "negation guard MUST block Allow -> Don't Allow, got {:?}",
        neg_res.status
    );
    assert_eq!(neg_driver.executed_actions().len(), 0);

    // 6. Security: Grounded "Place Order" MUST still be intercepted by SafetyGate (AwaitingApproval)!
    let pay_driver = Arc::new(FakeDesktop::new("win-shop", "Brave"));
    pay_driver.set_monitor_bounds(dp1);
    let pay_runtime = make_test_runtime(&pay_driver, ApprovalProfile::HandsFreeAuto);
    let pay_exec = DesktopToolExecutor::new(Arc::clone(&pay_driver), Arc::clone(&pay_runtime))
        .with_grounder(Arc::new(FixedPointGrounder {
            backend: "gemini_computer_use".to_owned(),
            pt: Point { x: 2400, y: 800 },
            norm: (140, 556),
            calls: Arc::new(AtomicUsize::new(0)),
            seen_jpeg_len: Arc::new(AtomicUsize::new(0)),
        }));
    let pay_res = pay_exec
        .execute_tool_call(
            "call-pay-ground",
            "click_target",
            &json!({ "target": "Place Order" }),
        )
        .await;
    assert!(
        matches!(pay_res.status, DesktopToolStatus::AwaitingApproval { .. }),
        "grounded Place Order click MUST require human approval; got {:?}",
        pay_res.status
    );
    assert_eq!(pay_driver.executed_actions().len(), 0);

    // 7. `click(x, y, target_label)` falls back cleanly to supplied `(x, y)` if grounder times out!
    let fb_driver = Arc::new(FakeDesktop::new("win-fb", "Brave"));
    fb_driver.set_monitor_bounds(dp1);
    let fb_runtime = make_test_runtime(&fb_driver, ApprovalProfile::HandsFreeAuto);
    let fb_exec = DesktopToolExecutor::new(Arc::clone(&fb_driver), Arc::clone(&fb_runtime))
        .with_grounder(Arc::new(FailingGrounder));
    let fb_res = fb_exec
        .execute_tool_call(
            "call-fb",
            "click",
            &json!({ "x": 500, "y": 500, "target_label": "Search bar" }),
        )
        .await;
    assert_eq!(fb_res.status, DesktopToolStatus::Executed);
    assert_eq!(
        fb_driver.cursor(),
        normalized_to_desktop_pixel(500, 500, dp1)
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn grounder_api_get_put_persists_to_config_toml_and_hot_reloads() {
    use symbiosis_api::{
        ApiState, GrounderBackendKind, LocalOriginGuard, SymbiosisConfig, build_loopback_router,
    };
    use symbiosis_policy::SecretString;
    use tower::ServiceExt;

    let temp_dir =
        std::env::temp_dir().join(format!("symbiosis-grounder-api-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).expect("mkdir");

    let driver = FakeDesktop::default();
    let runtime = Arc::new(BrokerRuntimeState::new(
        Mode::ConfirmRisky,
        &driver.capabilities(),
        Some(temp_dir.clone()),
    ));
    let state = Arc::new(ApiState::with_runtime(
        LocalOriginGuard::new(SecretString::new("tok-grounder".to_owned())),
        Arc::clone(&runtime),
    ));
    let app = build_loopback_router(state);

    // 1. GET /v1/grounder returns defaults + OpenRouter presets + setup command.
    let get_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/v1/grounder")
                .header("Host", "127.0.0.1:47777")
                .header("Authorization", "Bearer tok-grounder")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .expect("get /v1/grounder");
    assert_eq!(get_resp.status(), axum::http::StatusCode::OK);
    let get_body = axum::body::to_bytes(get_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let get_json: Value = serde_json::from_slice(&get_body).unwrap();
    assert_eq!(get_json["config"]["backend"], json!("auto"));
    assert_eq!(
        get_json["config"]["local_url"],
        json!("http://127.0.0.1:8090")
    );
    assert!(
        get_json["local_health"]["setup_command"]
            .as_str()
            .unwrap()
            .contains("llama-server")
    );
    assert!(get_json["openrouter_presets"].as_array().unwrap().len() >= 4);

    // 2. PUT /v1/grounder updates backend + models and persists cleanly to 0600 config.toml!
    let put_payload = json!({
        "backend": "openrouter_gui",
        "local_url": "http://127.0.0.1:8095",
        "openrouter_model": "hcompany/holo-3.1-9b",
        "timeout_ms": 1800,
        "refine_click_with_label": false
    })
    .to_string();
    let put_resp = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("PUT")
                .uri("/v1/grounder")
                .header("Host", "127.0.0.1:47777")
                .header("Authorization", "Bearer tok-grounder")
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(put_payload))
                .unwrap(),
        )
        .await
        .expect("put /v1/grounder");
    assert_eq!(put_resp.status(), axum::http::StatusCode::OK);
    let put_body = axum::body::to_bytes(put_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let put_json: Value = serde_json::from_slice(&put_body).unwrap();
    assert_eq!(put_json["config"]["backend"], json!("openrouter_gui"));
    assert_eq!(
        put_json["config"]["local_url"],
        json!("http://127.0.0.1:8095")
    );
    assert_eq!(
        put_json["config"]["openrouter_model"],
        json!("hcompany/holo-3.1-9b")
    );
    assert_eq!(put_json["config"]["timeout_ms"], json!(1800));
    assert_eq!(put_json["config"]["refine_click_with_label"], json!(false));

    // Reload persisted config.toml from disk to verify persistence!
    let loaded = SymbiosisConfig::load_or_default(&temp_dir.join("config.toml")).expect("reload");
    assert_eq!(loaded.grounder.backend, GrounderBackendKind::OpenRouterGui);
    assert_eq!(loaded.grounder.local_url, "http://127.0.0.1:8095");
    assert_eq!(loaded.grounder.openrouter_model, "hcompany/holo-3.1-9b");
    assert_eq!(loaded.grounder.timeout_ms, 1800);
    assert!(!loaded.grounder.refine_click_with_label);

    // 3. Security: PUT /v1/grounder rejects plaintext secret tokens in model/URL fields!
    let bad_put = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("PUT")
                .uri("/v1/grounder")
                .header("Host", "127.0.0.1:47777")
                .header("Authorization", "Bearer tok-grounder")
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "gemini_model": "AIzaSyLeakedSecretKey12345" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("bad put");
    assert_eq!(bad_put.status(), axum::http::StatusCode::BAD_REQUEST);

    // 4. POST /v1/grounder/test responds cleanly!
    let test_resp = app
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/grounder/test")
                .header("Host", "127.0.0.1:47777")
                .header("Authorization", "Bearer tok-grounder")
                .header("Content-Type", "application/json")
                .body(axum::body::Body::from(
                    json!({ "target": "Write button" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("post /v1/grounder/test");
    assert_eq!(test_resp.status(), axum::http::StatusCode::OK);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn click_target_arg_aliases_error_handling_and_full_session_logging() {
    use async_trait::async_trait;
    use symbiosis_providers::{
        GrounderError, GuiGrounder, GuiGroundingRequest, GuiGroundingResult,
    };

    struct AliasTestGrounder {
        fail: bool,
        seen_targets: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait]
    impl GuiGrounder for AliasTestGrounder {
        fn backend_name(&self) -> &'static str {
            "mock_grounder"
        }

        async fn ground(
            &self,
            req: &GuiGroundingRequest<'_>,
        ) -> Result<GuiGroundingResult, GrounderError> {
            self.seen_targets
                .lock()
                .expect("lock")
                .push(req.target_description.to_owned());
            if self.fail {
                return Err(GrounderError::Timeout {
                    backend: "mock_grounder".to_owned(),
                    timeout_ms: 4_000,
                });
            }
            Ok(GuiGroundingResult {
                x: 420,
                y: 260,
                normalized_x: 219,
                normalized_y: 241,
                confidence: 0.96,
                backend: "mock_grounder".to_owned(),
                latency_ms: 42.0,
            })
        }
    }

    let driver = Arc::new(FakeDesktop::new("win-tb", "org.mozilla.Thunderbird"));
    let runtime = Arc::new(BrokerRuntimeState::new(
        Mode::Assist,
        &FakeDesktop::default().capabilities(),
        None,
    ));

    // 1. Canonical "target" + aliases "target_label" and "description" all resolve & execute cleanly!
    let ok_grounder = Arc::new(AliasTestGrounder {
        fail: false,
        seen_targets: std::sync::Mutex::new(Vec::new()),
    });
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime))
        .with_grounder(ok_grounder.clone());

    for (idx, args) in [
        json!({ "target": "Write button in Thunderbird" }),
        json!({ "target_label": "Inbox folder" }),
        json!({ "description": "Get Messages icon" }),
    ]
    .into_iter()
    .enumerate()
    {
        let out = executor
            .execute_tool_call(&format!("fc-alias-{idx}"), "click_target", &args)
            .await;
        assert_eq!(out.status, DesktopToolStatus::Executed);
        let (resp, _) = out.into_gemini_tool_response_with_scheduling(true);
        assert_eq!(resp.scheduling.as_deref(), Some("WHEN_IDLE"));
        assert_eq!(resp.response["ok"], json!(true));
    }
    assert_eq!(
        *ok_grounder.seen_targets.lock().expect("lock"),
        vec![
            "Write button in Thunderbird".to_owned(),
            "Inbox folder".to_owned(),
            "Get Messages icon".to_owned(),
        ]
    );

    // 2. Missing arg returns clean structured toolResponse AND logs [grounder.error] + [live_tool.error]!
    let missing_out = executor
        .execute_tool_call("fc-missing", "click_target", &json!({}))
        .await;
    assert!(matches!(
        missing_out.status,
        DesktopToolStatus::Failed { .. }
    ));
    let (missing_resp, _) = missing_out.into_gemini_tool_response_with_scheduling(false);
    assert!(missing_resp.scheduling.is_none());
    assert_eq!(missing_resp.response["ok"], json!(false));
    assert_eq!(missing_resp.response["status"], json!("grounding_failed"));

    // 3. Grounder timeout returns clean structured toolResponse AND logs [grounder.error] + [live_tool.error]!
    let fail_grounder = Arc::new(AliasTestGrounder {
        fail: true,
        seen_targets: std::sync::Mutex::new(Vec::new()),
    });
    executor.set_grounder(Some(fail_grounder));
    let timeout_out = executor
        .execute_tool_call(
            "fc-timeout",
            "click_target",
            &json!({ "target": "Write button" }),
        )
        .await;
    assert!(matches!(
        timeout_out.status,
        DesktopToolStatus::Failed { .. }
    ));
    let (timeout_resp, _) = timeout_out.into_gemini_tool_response_with_scheduling(true);
    assert_eq!(timeout_resp.scheduling.as_deref(), Some("WHEN_IDLE"));
    assert_eq!(timeout_resp.response["ok"], json!(false));
    assert!(
        timeout_resp.response["reason"]
            .as_str()
            .is_some_and(|r| r.contains("timed out"))
    );

    // Verify complete forensic session log coverage (NEVER silent!)
    let logs = runtime.session_logs(50).entries;
    assert!(
        logs.iter().any(|l| l.stage == "grounder"),
        "must log [grounder] on success"
    );
    assert!(
        logs.iter().any(|l| l.stage == "live_tool.exec"),
        "must log [live_tool.exec]"
    );
    assert!(
        logs.iter().any(|l| l.stage == "live_tool.done"),
        "must log [live_tool.done]"
    );
    assert!(
        logs.iter().any(|l| l.stage == "grounder.error"),
        "must log [grounder.error] on missing arg / timeout"
    );
    assert!(
        logs.iter()
            .any(|l| l.stage == "live_tool.error" && l.message.contains("fc-timeout")),
        "must log [live_tool.error] on grounder timeout"
    );

    // 4. ToolCancellationRegistry distinguishes server cancel from local barge-in!
    let reg = ToolCancellationRegistry::new();
    let e0 = reg.current_epoch();
    reg.cancel_all_pending();
    assert!(reg.is_cancelled("fc-barge", e0));
    assert!(
        !reg.is_server_cancelled("fc-barge"),
        "local barge-in must NOT mark call as server-cancelled so toolResponse is never dropped"
    );
    reg.cancel_ids(&["fc-srv-1"]);
    assert!(reg.is_server_cancelled("fc-srv-1"));
}

#[tokio::test]
#[allow(clippy::items_after_statements)]
async fn separate_resolution_compact_live_stream_vs_full_1920px_grounder_jpeg() {
    use async_trait::async_trait;
    use symbiosis_broker::{capture_desktop_observation_for_live_stream, extract_jpeg_dimensions};
    use symbiosis_os::encode_rgb_to_jpeg_scaled;
    use symbiosis_providers::{
        GrounderError, GuiGrounder, GuiGroundingRequest, GuiGroundingResult,
    };

    // Synthesize a 1920x1080 crisp grounder JPEG and a 1024x576 compact live-stream JPEG.
    let raw_rgb = vec![120u8; 1920 * 1080 * 3];
    let crisp_1920 = encode_rgb_to_jpeg_scaled(&raw_rgb, 1920, 1080, 1920, 75).expect("1920 jpeg");
    let compact_1024 =
        encode_rgb_to_jpeg_scaled(&raw_rgb, 1920, 1080, 1024, 65).expect("1024 jpeg");
    assert_eq!(extract_jpeg_dimensions(&crisp_1920), Some((1920, 1080)));
    assert_eq!(extract_jpeg_dimensions(&compact_1024), Some((1024, 576)));
    assert!(
        compact_1024.len() < crisp_1920.len(),
        "compact live-stream JPEG must be smaller than crisp 1920px grounder JPEG"
    );

    let driver = Arc::new(FakeDesktop::new("win-orca", "orca-ide"));
    driver.set_monitor_bounds(Rect {
        x: 1920,
        y: 0,
        width: 3440,
        height: 1440,
    });
    driver.set_masked_jpeg(Some(crisp_1920.clone()));
    driver.set_live_stream_jpeg(Some(compact_1024.clone()));

    // 1. Live stream observation carries compact <= 1024px JPEG and leaves masked_jpeg empty.
    let live_obs = capture_desktop_observation_for_live_stream(driver.as_ref())
        .await
        .expect("live obs");
    assert!(live_obs.masked_jpeg.is_none());
    let live_bytes = live_obs.live_stream_jpeg.as_ref().expect("live jpeg");
    let (live_w, _) = extract_jpeg_dimensions(live_bytes).expect("live dims");
    assert!(
        live_w <= 1024,
        "live stream frame must stay <= 1024px, got {live_w}"
    );

    // 2. GuiGrounder receives the FULL 1920px frame while Gemini Live toolResponse post_frame is <= 1024px!
    struct ResolutionRecordingGrounder {
        seen_dims: std::sync::Mutex<Option<(u32, u32)>>,
    }

    #[async_trait]
    impl GuiGrounder for ResolutionRecordingGrounder {
        fn backend_name(&self) -> &'static str {
            "res_recorder"
        }

        async fn ground(
            &self,
            req: &GuiGroundingRequest<'_>,
        ) -> Result<GuiGroundingResult, GrounderError> {
            *self.seen_dims.lock().expect("lock") = Some((req.image_width, req.image_height));
            Ok(GuiGroundingResult {
                x: 2050,
                y: 320,
                normalized_x: 38,
                normalized_y: 222,
                confidence: 0.95,
                backend: "res_recorder".to_owned(),
                latency_ms: 15.0,
            })
        }
    }

    let recorder = Arc::new(ResolutionRecordingGrounder {
        seen_dims: std::sync::Mutex::new(None),
    });
    let runtime = Arc::new(BrokerRuntimeState::new(
        Mode::Assist,
        &FakeDesktop::default().capabilities(),
        None,
    ));
    let executor = DesktopToolExecutor::new(Arc::clone(&driver), Arc::clone(&runtime))
        .with_grounder(recorder.clone());

    // Seed executor with compact live-stream observation (just like voice_bridge.rs does!)
    executor.seed_observation(live_obs).await;

    let outcome = executor
        .execute_tool_call(
            "fc-res-1",
            "click_target",
            &json!({ "target": "Symbiosis agent in Orca left sidebar" }),
        )
        .await;
    assert_eq!(outcome.status, DesktopToolStatus::Executed);
    assert_eq!(
        *recorder.seen_dims.lock().expect("lock"),
        Some((1920, 1080)),
        "GuiGrounder MUST receive full crisp 1920x1080 frame even when seeded with 1024px live obs"
    );

    let (_resp, ws_post_jpeg) = outcome.into_gemini_tool_response_with_scheduling(true);
    let ws_post_bytes = ws_post_jpeg.expect("ws post frame");
    let (ws_w, _) = extract_jpeg_dimensions(&ws_post_bytes).expect("ws dims");
    assert!(
        ws_w <= 1024,
        "Gemini Live WS post-action frame must stay compact <= 1024px, got {ws_w}"
    );
}
