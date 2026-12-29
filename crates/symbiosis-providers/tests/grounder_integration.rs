//! Unit & integration tests for the pluggable dedicated GUI Grounding layer (`GuiGrounder`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use symbiosis_protocol::Rect;
use symbiosis_providers::{
    A11yHint, AutoCascadeGrounder, ClaudeComputerUseGrounder, CoordSpace,
    GeminiComputerUseGrounder, GrounderError, GuiGrounder, GuiGroundingRequest, LocalLlamaGrounder,
    OpenAiComputerUseGrounder, OpenRouterGuiGrounder, ProviderSecret, map_parsed_coord_to_result,
    match_a11y_target, parse_grounding_coords, probe_local_llama_health,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> String {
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

async fn spawn_mock_http_server<F>(handler: F) -> (String, Arc<AtomicUsize>)
where
    F: Fn(&str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr = listener.local_addr().expect("local addr");
    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            let c = Arc::clone(&count_clone);
            tokio::spawn(async move {
                let req = read_http_req(&mut sock).await;
                c.fetch_add(1, Ordering::AcqRel);
                let (status, body) = h(&req);
                let status_text = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    404 => "Not Found",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), count)
}

fn dp1_request<'a>(
    target: &'a str,
    jpeg: &'a [u8],
    hints: &'a [A11yHint],
) -> GuiGroundingRequest<'a> {
    GuiGroundingRequest {
        target_description: target,
        jpeg_frame: jpeg,
        image_width: 1920,
        image_height: 804,
        monitor_origin_x: 1920,
        monitor_origin_y: 0,
        monitor_width: 3440,
        monitor_height: 1440,
        a11y_candidates: hints,
    }
}

#[test]
#[allow(clippy::cast_possible_truncation)]
fn parses_all_grounder_coordinate_formats_and_maps_multimonitor_dp1() {
    let dummy_jpeg = [0xFF_u8, 0xD8, 0xFF, 0xD9];
    let req = dp1_request("Symbiosis agent in Orca left sidebar", &dummy_jpeg, &[]);

    // 1. Dexter-1 / Structured normalized_1000 JSON -> DP-1 (1920, 0, 3440x1440)
    let p1 = parse_grounding_coords(
        r#"{"x": 40, "y": 217, "coord_space": "normalized_1000", "confidence": 0.94}"#,
        1920,
        804,
    )
    .expect("structured json");
    assert_eq!(p1.space, CoordSpace::Normalized1000);
    let r1 = map_parsed_coord_to_result(p1, &req, "local_llama", 180.0);
    assert_eq!(r1.normalized_x, 40);
    assert_eq!(r1.normalized_y, 217);
    assert!((2056..=2060).contains(&r1.x), "got x={}", r1.x);
    assert!((311..=314).contains(&r1.y), "got y={}", r1.y);

    // 2. Pixel coordinates in downscaled 1920x804 JPEG -> scaled accurately to DP-1 3440x1440 + (1920, 0)
    let p2 = parse_grounding_coords(
        r#"{"x": 960, "y": 402, "coord_space": "pixel", "confidence": 0.91}"#,
        1920,
        804,
    )
    .expect("pixel json");
    assert_eq!(p2.space, CoordSpace::Pixel);
    let r2 = map_parsed_coord_to_result(p2, &req, "local_llama", 195.0);
    assert!((499..=501).contains(&r2.normalized_x));
    assert!((499..=501).contains(&r2.normalized_y));
    assert!(
        (3638..=3642).contains(&r2.x),
        "center of DP-1 should be 1920 + 1720 = 3640, got {}",
        r2.x
    );
    assert!((718..=722).contains(&r2.y), "got y={}", r2.y);

    // 3. Holo-3.1 / Molmo `<point>x y</point>` and `<point x="..." y="..."/>`
    let p3 = parse_grounding_coords("<point>40 217</point>", 1920, 804).expect("point tag");
    assert_eq!(p3.x as i32, 40);
    assert_eq!(p3.y as i32, 217);
    let p3b =
        parse_grounding_coords(r#"<point x="700" y="700" alt="Write"/>"#, 1920, 804).expect("xml");
    assert_eq!(p3b.x as i32, 700);
    assert_eq!(p3b.y as i32, 700);

    // 4. Qwen-VL / UI-TARS `[x1, y1, x2, y2]` box center
    let p4 = parse_grounding_coords("[20, 200, 60, 240]", 1920, 804).expect("box array");
    assert_eq!(p4.x as i32, 40);
    assert_eq!(p4.y as i32, 220);

    // 5. Gemini `box_2d = [ymin, xmin, ymax, xmax]`
    let p5 = parse_grounding_coords(r#"{"box_2d": [200, 20, 240, 60]}"#, 1920, 804)
        .expect("gemini box_2d");
    assert_eq!(p5.x as i32, 40);
    assert_eq!(p5.y as i32, 220);

    // 6. `(x, y)` tuple / `click_at(x, y)` inside fenced markdown
    let p6 = parse_grounding_coords("```text\nclick_at(40, 217)\n```", 1920, 804).expect("tuple");
    assert_eq!(p6.x as i32, 40);
    assert_eq!(p6.y as i32, 217);

    // 7. Unit-interval decimals `[0.04, 0.217]` -> `40, 217`
    let p7 = parse_grounding_coords(r#"{"point": [0.04, 0.217]}"#, 1920, 804).expect("unit float");
    assert_eq!(p7.x.round() as i32, 40);
    assert_eq!(p7.y.round() as i32, 217);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn all_five_backends_ground_accurately_over_http() {
    let dummy_jpeg = [0xFF_u8, 0xD8, 0xFF, 0xD9];
    let req = dp1_request("Write button in Thunderbird", &dummy_jpeg, &[]);

    // 1. LocalLlamaGrounder (`/v1/models` health + `/v1/chat/completions` JSON + 400 schema retry)
    let llama_calls = Arc::new(AtomicUsize::new(0));
    let lc = Arc::clone(&llama_calls);
    let (llama_url, _) = spawn_mock_http_server(move |raw_req| {
        if raw_req.starts_with("GET /v1/models") {
            return (
                200,
                json!({ "data": [{ "id": "SteelmanLabs/Dexter-1-0.8B-GGUF" }] }).to_string(),
            );
        }
        let n = lc.fetch_add(1, Ordering::AcqRel);
        if n == 0 && raw_req.contains("response_format") {
            return (
                400,
                json!({ "error": "response_format unsupported" }).to_string(),
            );
        }
        (
            200,
            json!({
                "choices": [{
                    "message": {
                        "content": "<point>740 90</point>"
                    }
                }]
            })
            .to_string(),
        )
    })
    .await;

    let health = probe_local_llama_health(&llama_url, 500).await;
    assert!(health.reachable);
    assert_eq!(health.loaded_model.as_deref(), Some("Dexter-1-0.8B-GGUF"));
    assert!(health.status_label.contains("Dexter-1-0.8B-GGUF"));

    let llama = LocalLlamaGrounder::new(&llama_url, "Dexter-1-0.8B", 1500).expect("llama");
    let llama_res = llama.ground(&req).await.expect("llama ground");
    assert_eq!(llama_res.backend, "local_llama");
    assert_eq!(llama_res.normalized_x, 740);
    assert_eq!(llama_res.normalized_y, 90);
    assert_eq!(llama_calls.load(Ordering::Acquire), 2);

    // 2. GeminiComputerUseGrounder (x-goog-api-key + thinkingBudget: 0 + JSON)
    let (gemini_url, _) = spawn_mock_http_server(|raw_req| {
        assert!(
            raw_req
                .to_ascii_lowercase()
                .contains("x-goog-api-key: gem-key")
        );
        assert!(raw_req.contains("\"thinkingBudget\":0"));
        (
            200,
            json!({
                "candidates": [{
                    "content": {
                        "parts": [{ "text": r#"{"x": 750, "y": 85, "confidence": 0.96}"# }]
                    }
                }]
            })
            .to_string(),
        )
    })
    .await;
    let gemini = GeminiComputerUseGrounder::new(
        &gemini_url,
        ProviderSecret::new("gem-key"),
        "gemini-2.5-flash-lite",
        1500,
    )
    .expect("gemini");
    let gemini_res = gemini.ground(&req).await.expect("gemini ground");
    assert_eq!(gemini_res.backend, "gemini_computer_use");
    assert_eq!(gemini_res.normalized_x, 750);
    assert_eq!(gemini_res.normalized_y, 85);

    // 2b. Gemini Computer Use native `click_at` functionCall format
    let (gemini_cu_url, _) = spawn_mock_http_server(|raw_req| {
        assert!(raw_req.contains("\"computer_use\""));
        (
            200,
            json!({
                "candidates": [{
                    "content": {
                        "parts": [{
                            "functionCall": {
                                "name": "click_at",
                                "args": { "x": 42, "y": 215 }
                            }
                        }]
                    }
                }]
            })
            .to_string(),
        )
    })
    .await;
    let gemini_cu = GeminiComputerUseGrounder::new(
        &gemini_cu_url,
        ProviderSecret::new("gem-key"),
        "gemini-2.5-computer-use-preview-10-2025",
        1500,
    )
    .expect("gemini cu");
    let cu_res = gemini_cu.ground(&req).await.expect("gemini cu ground");
    assert_eq!(cu_res.normalized_x, 42);
    assert_eq!(cu_res.normalized_y, 215);

    // 3. OpenAiComputerUseGrounder
    let (openai_url, _) = spawn_mock_http_server(|raw_req| {
        assert!(raw_req.to_ascii_lowercase().contains("authorization: bearer oa-key"));
        (
            200,
            json!({
                "choices": [{
                    "message": { "content": r#"{"x": 300, "y": 400, "coord_space": "normalized_1000", "confidence": 0.92}"# }
                }]
            })
            .to_string(),
        )
    })
    .await;
    let openai = OpenAiComputerUseGrounder::new(
        &openai_url,
        ProviderSecret::new("oa-key"),
        "gpt-4.1-mini",
        1500,
    )
    .expect("openai");
    let oa_res = openai.ground(&req).await.expect("openai ground");
    assert_eq!(oa_res.backend, "openai_computer_use");
    assert_eq!(oa_res.normalized_x, 300);

    // 4. ClaudeComputerUseGrounder
    let (claude_url, _) = spawn_mock_http_server(|raw_req| {
        assert!(raw_req.to_ascii_lowercase().contains("x-api-key: cl-key"));
        assert!(raw_req.to_ascii_lowercase().contains("anthropic-version: 2023-06-01"));
        (
            200,
            json!({
                "content": [{ "type": "text", "text": r#"{"x": 120, "y": 260, "confidence": 0.93}"# }]
            })
            .to_string(),
        )
    })
    .await;
    let claude = ClaudeComputerUseGrounder::new(
        &claude_url,
        ProviderSecret::new("cl-key"),
        "claude-sonnet-4-6",
        1500,
    )
    .expect("claude");
    let claude_res = claude.ground(&req).await.expect("claude ground");
    assert_eq!(claude_res.backend, "claude_computer_use");
    assert_eq!(claude_res.normalized_x, 120);

    // 5. OpenRouterGuiGrounder (ZDR + Holo/UI-TARS box response)
    let (or_url, _) = spawn_mock_http_server(|raw_req| {
        assert!(
            raw_req
                .to_ascii_lowercase()
                .contains("authorization: bearer or-key")
        );
        assert!(raw_req.contains("\"data_collection\":\"deny\""));
        (
            200,
            json!({
                "choices": [{
                    "message": { "content": "[100, 200, 140, 240]" }
                }]
            })
            .to_string(),
        )
    })
    .await;
    let openrouter = OpenRouterGuiGrounder::new(
        &or_url,
        ProviderSecret::new("or-key"),
        "bytedance/ui-tars-1.5-7b",
        1500,
    )
    .expect("openrouter");
    let openrouter_res = openrouter.ground(&req).await.expect("openrouter ground");
    assert_eq!(openrouter_res.backend, "openrouter_gui");
    assert_eq!(openrouter_res.normalized_x, 120);
    assert_eq!(openrouter_res.normalized_y, 220);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn auto_cascade_follows_a11y_then_local_then_cloud_and_enforces_security_guards() {
    let dummy_jpeg = [0xFF_u8, 0xD8, 0xFF, 0xD9];

    // Mock local GPU server
    let (local_url, local_hits) = spawn_mock_http_server(|raw_req| {
        if raw_req.starts_with("GET /v1/models") {
            return (200, json!({ "data": [{ "id": "Holo-3.1-0.8B" }] }).to_string());
        }
        (
            200,
            json!({
                "choices": [{ "message": { "content": r#"{"x": 45, "y": 210, "confidence": 0.95}"# } }]
            })
            .to_string(),
        )
    })
    .await;

    // Mock cloud server
    let (cloud_url, cloud_hits) = spawn_mock_http_server(|_| {
        (
            200,
            json!({
                "candidates": [{
                    "content": { "parts": [{ "text": r#"{"x": 500, "y": 500, "confidence": 0.9}"# }] }
                }]
            })
            .to_string(),
        )
    })
    .await;

    let local =
        Arc::new(LocalLlamaGrounder::new(&local_url, "Holo-3.1-0.8B", 1000).expect("local"));
    let cloud: Arc<dyn GuiGrounder> = Arc::new(
        GeminiComputerUseGrounder::new(
            &cloud_url,
            ProviderSecret::new("gem-key"),
            "gemini-2.5-flash-lite",
            1000,
        )
        .expect("cloud"),
    );

    let cascade = AutoCascadeGrounder::new(Some(local), Some(Arc::clone(&cloud)), 1000);

    // Tier A: Exact native A11y hit inside DP-1 -> resolves in <5ms with ZERO network calls!
    let hints = vec![A11yHint {
        id: "btn-write".to_owned(),
        role: "Button".to_owned(),
        label: "Write".to_owned(),
        bounds: Rect {
            x: 4250,
            y: 90,
            width: 80,
            height: 30,
        },
        enabled: true,
        is_password: false,
    }];
    let a11y_req = dp1_request("Write", &dummy_jpeg, &hints);
    let r_a11y = cascade.ground(&a11y_req).await.expect("tier A a11y hit");
    assert_eq!(r_a11y.backend, "a11y");
    assert_eq!(r_a11y.x, 4290);
    assert_eq!(r_a11y.y, 105);
    assert_eq!(local_hits.load(Ordering::Acquire), 0);
    assert_eq!(cloud_hits.load(Ordering::Acquire), 0);

    // Tier A Security: password field refused immediately!
    let pw_hints = vec![A11yHint {
        id: "pw-1".to_owned(),
        role: "PasswordField".to_owned(),
        label: "Master Password".to_owned(),
        bounds: Rect {
            x: 2100,
            y: 300,
            width: 200,
            height: 32,
        },
        enabled: true,
        is_password: true,
    }];
    let pw_req = dp1_request("Master Password", &dummy_jpeg, &pw_hints);
    assert!(matches!(
        match_a11y_target(&pw_req),
        Err(GrounderError::PasswordTargetForbidden(_))
    ));

    // Tier A Security: negation parity guard ("Allow" vs "Don't Allow") refused!
    let neg_hints = vec![A11yHint {
        id: "btn-deny".to_owned(),
        role: "Button".to_owned(),
        label: "Don't Allow".to_owned(),
        bounds: Rect {
            x: 2100,
            y: 400,
            width: 110,
            height: 34,
        },
        enabled: true,
        is_password: false,
    }];
    let neg_req = dp1_request("Allow", &dummy_jpeg, &neg_hints);
    assert!(matches!(
        match_a11y_target(&neg_req),
        Err(GrounderError::NegationMismatch { .. })
    ));

    // Tier B: Visual-only target misses A11y -> routes to Local GPU llama-server (cloud untouched!)
    let visual_req = dp1_request("Symbiosis agent in Orca left sidebar", &dummy_jpeg, &[]);
    let r_local = cascade.ground(&visual_req).await.expect("tier B local hit");
    assert_eq!(r_local.backend, "local_llama");
    assert_eq!(r_local.normalized_x, 45);
    assert_eq!(cloud_hits.load(Ordering::Acquire), 0);

    // Tier C: When local llama-server is offline, falls back seamlessly to Cloud!
    let offline_local = Arc::new(
        LocalLlamaGrounder::new("http://127.0.0.1:1", "Dexter-1-0.8B", 400).expect("offline"),
    );
    let cascade_cloud = AutoCascadeGrounder::new(Some(offline_local), Some(cloud), 1000);
    let r_cloud = cascade_cloud
        .ground(&visual_req)
        .await
        .expect("tier C cloud fallback");
    assert_eq!(r_cloud.backend, "gemini_computer_use");
    assert_eq!(r_cloud.normalized_x, 500);
    assert_eq!(cloud_hits.load(Ordering::Acquire), 1);

    // Tier D: When both local and cloud are unavailable -> clean Unavailable error.
    let cascade_none = AutoCascadeGrounder::new(None, None, 400);
    assert!(matches!(
        cascade_none.ground(&visual_req).await,
        Err(GrounderError::Unavailable(_))
    ));
}

#[tokio::test]
async fn grounder_enforces_bounded_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        if let Ok((_sock, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });

    let slow_local = LocalLlamaGrounder::new(format!("http://{addr}"), "Dexter-1-0.8B", 250)
        .expect("slow local");
    let dummy_jpeg = [0xFF_u8, 0xD8, 0xFF, 0xD9];
    let req = dp1_request("Slow target", &dummy_jpeg, &[]);
    let err = slow_local.ground(&req).await.expect_err("must timeout");
    assert!(matches!(err, GrounderError::Timeout { .. }), "got {err:?}");
    let _ = Value::Null;
}

#[test]
fn a11y_matches_descriptive_queries_and_ui_synonyms_while_preserving_negation_guard() {
    let dummy_jpeg = [0xFF_u8, 0xD8, 0xFF, 0xD9];
    let hints = vec![
        A11yHint {
            id: "btn-new-msg".to_owned(),
            role: "Button".to_owned(),
            label: "New Message".to_owned(),
            bounds: Rect {
                x: 4155,
                y: 150,
                width: 140,
                height: 32,
            },
            enabled: true,
            is_password: false,
        },
        A11yHint {
            id: "btn-prefs".to_owned(),
            role: "Button".to_owned(),
            label: "Preferences".to_owned(),
            bounds: Rect {
                x: 5200,
                y: 90,
                width: 90,
                height: 28,
            },
            enabled: true,
            is_password: false,
        },
    ];

    // Descriptive query with boilerplate + app qualifier + synonym ("Write" <-> "New Message")
    let req1 = dp1_request("Write button in Thunderbird", &dummy_jpeg, &hints);
    let hit1 = match_a11y_target(&req1)
        .expect("a11y match")
        .expect("should match New Message");
    assert_eq!(hit1.backend, "a11y");
    assert_eq!(hit1.x, 4225);
    assert_eq!(hit1.y, 166);

    // Settings <-> Preferences synonym
    let req2 = dp1_request("Settings icon in Thunderbird", &dummy_jpeg, &hints);
    let hit2 = match_a11y_target(&req2)
        .expect("a11y match")
        .expect("should match Preferences");
    assert_eq!(hit2.x, 5245);
}
