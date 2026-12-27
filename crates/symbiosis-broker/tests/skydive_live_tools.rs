//! Integration & security tests for Skydive live desktop tool calling and the fast
//! closed-loop Gemini 2.5 Flash vision-action engine.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use symbiosis_api::{BrokerRuntimeState, UpdateSafetyRequest};
use symbiosis_broker::{
    DesktopToolExecutor, DesktopToolStatus, FastVisionLoopOutcome, normalized_to_pixel,
    pixel_to_normalized, run_fast_gemini_vision_loop, validate_http_url,
};
use symbiosis_os::{DesktopDriver, FakeDesktop, PreemptionSignal};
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
