//! Real loopback `TcpListener` mock-server integration tests for `symbiosis-decider`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use symbiosis_decider::{
    ApiSecret, BiasCancelingDecider, CompositeDecider, Decider, DeciderError, DecisionOutcome,
    DecisionQuery, FailClosedDecider, GeminiDecision2Client, MultimodalPayload,
    OllamaEndpointStyle, OllamaLogprobsDecider, OpenAiDecisionsClient, SystemOneJevBackend,
    SystemOneJevClient,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Debug, Clone)]
struct MockResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: String,
    delay: Duration,
}

impl MockResponse {
    fn ok_json(body: &Value) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: body.to_string(),
            delay: Duration::ZERO,
        }
    }

    fn raw(status: u16, reason: &'static str, body: impl Into<String>) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: 302,
            reason: "Found",
            headers: vec![("Location".to_owned(), location.to_owned())],
            body: String::new(),
            delay: Duration::ZERO,
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

async fn spawn_mock_http<F>(handler: F) -> (SocketAddr, Arc<Mutex<Vec<RecordedRequest>>>)
where
    F: Fn(&RecordedRequest, usize) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        let counter = Arc::new(Mutex::new(0usize));
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let recorded_conn = Arc::clone(&recorded_clone);
            let handler_conn = Arc::clone(&handler);
            let counter_conn = Arc::clone(&counter);
            tokio::spawn(async move {
                while let Some(req) = read_http_request(&mut socket).await {
                    let idx = {
                        let mut c = counter_conn.lock().expect("lock counter");
                        let cur = *c;
                        *c += 1;
                        cur
                    };
                    recorded_conn
                        .lock()
                        .expect("lock recorded")
                        .push(req.clone());
                    let resp = handler_conn(&req, idx);
                    if !resp.delay.is_zero() {
                        tokio::time::sleep(resp.delay).await;
                    }
                    let mut raw = format!(
                        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
                        resp.status,
                        resp.reason,
                        resp.body.len()
                    );
                    for (k, v) in &resp.headers {
                        let _ = write!(raw, "{k}: {v}\r\n");
                    }
                    raw.push_str("\r\n");
                    if req.method != "HEAD" {
                        raw.push_str(&resp.body);
                    }
                    if socket.write_all(raw.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, recorded)
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Option<RecordedRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end - 4]);
    let mut lines = head.lines();
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_length {
        let n = socket.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length]).to_string();
    Some(RecordedRequest {
        method,
        path,
        headers,
        body,
    })
}

#[tokio::test]
async fn gemini_decision_2_multimodal_batch_and_prewarm() {
    let (addr, recorded) = spawn_mock_http(|req, _| {
        if req.method == "HEAD" {
            return MockResponse::raw(200, "OK", "");
        }
        MockResponse::ok_json(&json!({
            "decisions": [
                { "mode": "NOUL", "probabilities": [0.91, 0.08, 0.01] },
                { "mode": "CHOICE", "probabilities": [0.05, 0.90, 0.05] },
                { "mode": "SCORE", "score": 0.87 }
            ]
        }))
    })
    .await;

    let secret = "goog-secret-key-do-not-leak";
    let client = GeminiDecision2Client::new(
        format!("http://{addr}"),
        ApiSecret::new(secret),
        "gemini-decision-2",
    )
    .expect("create gemini client");

    assert!(!format!("{client:?}").contains(secret));

    client.warm_connection().await.expect("warm HEAD /");

    let queries = vec![
        DecisionQuery::Noul {
            context: "Pay $45 dialog".to_owned(),
            proposition: "implies payment".to_owned(),
        },
        DecisionQuery::Choice {
            context: "Click Send".to_owned(),
            options: vec!["Cancel".to_owned(), "Send".to_owned(), "Draft".to_owned()],
        },
        DecisionQuery::Score {
            context: "File saved toast visible".to_owned(),
            rubric: "save succeeded".to_owned(),
        },
    ];
    let media = MultimodalPayload::new()
        .with_text("Active window: Mail")
        .with_image_jpeg(vec![0xFF, 0xD8, 0xFF, 0xE0])
        .with_audio_wav(vec![b'R', b'I', b'F', b'F', 0x00, 0x01]);

    let outcomes = client
        .decide_batch_with_media(&queries, Some(&media))
        .await
        .expect("multimodal batch");

    assert_eq!(outcomes.len(), 3);
    assert!(matches!(
        outcomes[0],
        DecisionOutcome::Noul { p_yes, .. } if (p_yes - 0.91).abs() < 1e-4
    ));
    assert!(matches!(
        outcomes[1],
        DecisionOutcome::Choice {
            selected_index: 1,
            ..
        }
    ));
    assert!(matches!(
        outcomes[2],
        DecisionOutcome::Score { value } if (value - 0.87).abs() < 1e-4
    ));

    let reqs = recorded.lock().expect("lock");
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].method, "HEAD");
    assert!(!reqs[0].headers.contains_key("x-goog-api-key"));
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].path, "/v1beta/decisions");
    assert_eq!(
        reqs[1].headers.get("x-goog-api-key").map(String::as_str),
        Some(secret)
    );
    let body_json: Value = serde_json::from_str(&reqs[1].body).expect("json body");
    assert_eq!(body_json["outputTokens"], 0);
    assert_eq!(
        body_json["sharedContext"]["parts"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn openai_decisions_batch_prompt_cache_and_redirect_blocked() {
    let (addr, recorded) = spawn_mock_http(|req, _| {
        if req.path == "/v1/decisions" {
            MockResponse::ok_json(&json!({
                "decisions": [
                    { "decision_type": "noul", "scores": [0.96, 0.04] },
                    { "decision_type": "choice", "scores": [0.15, 0.85] }
                ]
            }))
        } else {
            MockResponse::raw(404, "Not Found", "{}")
        }
    })
    .await;

    let client = OpenAiDecisionsClient::new(
        format!("http://{addr}/v1"),
        ApiSecret::new("sk-openai-test-secret"),
        "gpt-6-luna",
    )
    .expect("create openai client")
    .with_prompt_cache_key("symbiosis-desktop-v1")
    .with_prompt_cache_retention("24h");

    assert!(!format!("{client:?}").contains("sk-openai-test-secret"));

    let out = client
        .decide_batch(&[
            DecisionQuery::Noul {
                context: "Wire transfer button".to_owned(),
                proposition: "is financial".to_owned(),
            },
            DecisionQuery::Choice {
                context: "Select Export".to_owned(),
                options: vec!["Close".to_owned(), "Export".to_owned()],
            },
        ])
        .await
        .expect("openai batch");
    assert_eq!(out.len(), 2);
    assert!(matches!(
        out[1],
        DecisionOutcome::Choice {
            selected_index: 1,
            ..
        }
    ));

    {
        let reqs = recorded.lock().expect("lock");
        let body_json: Value = serde_json::from_str(&reqs[0].body).expect("json");
        assert_eq!(body_json["prompt_cache_key"], "symbiosis-desktop-v1");
        assert_eq!(body_json["prompt_cache_retention"], "24h");
        assert_eq!(body_json["max_output_tokens"], 0);
        assert_eq!(body_json["store"], false);
    }

    // Verify redirects are NEVER followed (prevents API key leakage).
    let (redir_addr, redir_reqs) =
        spawn_mock_http(|_, _| MockResponse::redirect("http://127.0.0.1:9/steal-key")).await;
    let redir_client = OpenAiDecisionsClient::new(
        format!("http://{redir_addr}"),
        ApiSecret::new("sk-never-redirect"),
        "gpt-6-luna",
    )
    .expect("create redir client");
    let err = redir_client
        .decide(&DecisionQuery::Score {
            context: "x".to_owned(),
            rubric: "y".to_owned(),
        })
        .await
        .expect_err("redirect must fail");
    assert_eq!(err, DeciderError::RedirectBlocked);
    assert_eq!(redir_reqs.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn systemone_jev_openrouter_and_nemotron_text_only_strips_images() {
    let (addr, recorded) = spawn_mock_http(|_, _| {
        MockResponse::ok_json(&json!({
            "results": [
                { "task": "choice", "calibrated_probs": [0.12, 0.88] }
            ]
        }))
    })
    .await;

    // 1. OpenRouter /api/v1/decisions with images enabled.
    let or_client = SystemOneJevClient::new(
        format!("http://{addr}"),
        Some(ApiSecret::new("sk-or-secret")),
        "liquid/d1.3-ultra",
        SystemOneJevBackend::OpenRouterDecisions,
    )
    .expect("openrouter client");
    let media = MultimodalPayload::new()
        .with_text("Toolbar controls")
        .with_image_jpeg(vec![1, 2, 3, 4]);
    let q = vec![DecisionQuery::Choice {
        context: "Save file".to_owned(),
        options: vec!["Cancel".to_owned(), "Save".to_owned()],
    }];
    let out = or_client
        .decide_batch_with_media(&q, Some(&media))
        .await
        .expect("openrouter decide");
    assert!(matches!(
        out[0],
        DecisionOutcome::Choice {
            selected_index: 1,
            ..
        }
    ));

    // 2. Local Nemotron 3.5 Decision 8B text-only strips image bytes!
    let nemotron =
        SystemOneJevClient::nemotron_local(format!("http://{addr}"), "nemotron-3.5-decision-8b")
            .expect("nemotron client");
    let out2 = nemotron
        .decide_batch_with_media(&q, Some(&media))
        .await
        .expect("nemotron decide");
    assert!(matches!(
        out2[0],
        DecisionOutcome::Choice {
            selected_index: 1,
            ..
        }
    ));

    let reqs = recorded.lock().expect("lock");
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].path, "/api/v1/decisions");
    let body0: Value = serde_json::from_str(&reqs[0].body).expect("json 0");
    assert!(body0["shared_context"]["image_jpeg_base64"].is_string());

    assert_eq!(reqs[1].path, "/v1/systemone");
    let body1: Value = serde_json::from_str(&reqs[1].body).expect("json 1");
    assert!(body1["shared_context"]["image_jpeg_base64"].is_null());
    assert_eq!(body1["shared_context"]["text"], "Toolbar controls");
}

#[tokio::test]
async fn ollama_logprobs_with_temperature_and_native_chat() {
    let (addr, recorded) = spawn_mock_http(|req, _| {
        if req.path == "/api/chat" {
            MockResponse::ok_json(&json!({
                "logprobs": [{
                    "top_logprobs": [
                        { "token": "A", "logprob": -2.0 },
                        { "token": "B", "logprob": -0.1 }
                    ]
                }]
            }))
        } else {
            MockResponse::ok_json(&json!({
                "choices": [{
                    "logprobs": {
                        "content": [{
                            "top_logprobs": [
                                { "token": "A", "logprob": -2.0 },
                                { "token": "B", "logprob": -0.1 }
                            ]
                        }]
                    }
                }]
            }))
        }
    })
    .await;

    let q = DecisionQuery::Choice {
        context: "Choose Save".to_owned(),
        options: vec!["Cancel".to_owned(), "Save".to_owned()],
    };

    let sharp = OllamaLogprobsDecider::new(format!("http://{addr}"), "qwen3:8b")
        .expect("sharp")
        .with_temperature(0.5);
    let smooth = OllamaLogprobsDecider::new(format!("http://{addr}"), "qwen3:8b")
        .expect("smooth")
        .with_temperature(2.0);
    let native = OllamaLogprobsDecider::new(format!("http://{addr}"), "qwen3:8b")
        .expect("native")
        .with_endpoint_style(OllamaEndpointStyle::OllamaNativeChat);

    let DecisionOutcome::Choice {
        probabilities: p_sharp,
        selected_index: idx_sharp,
        ..
    } = sharp.decide(&q).await.expect("sharp decide")
    else {
        panic!("expected choice");
    };
    let DecisionOutcome::Choice {
        probabilities: p_smooth,
        selected_index: idx_smooth,
        ..
    } = smooth.decide(&q).await.expect("smooth decide")
    else {
        panic!("expected choice");
    };
    let DecisionOutcome::Choice {
        selected_index: idx_native,
        ..
    } = native.decide(&q).await.expect("native decide")
    else {
        panic!("expected choice");
    };

    assert_eq!(idx_sharp, 1);
    assert_eq!(idx_smooth, 1);
    assert_eq!(idx_native, 1);
    assert!(
        p_sharp[1] > p_smooth[1],
        "lower temperature must sharpen probability distribution ({} vs {})",
        p_sharp[1],
        p_smooth[1]
    );

    let reqs = recorded.lock().expect("lock");
    let body0: Value = serde_json::from_str(&reqs[0].body).expect("json");
    assert_eq!(body0["max_tokens"], 1);
    assert_eq!(body0["top_logprobs"], 20);
    assert_eq!(body0["think"], false);
    assert_eq!(reqs[2].path, "/api/chat");
}

#[tokio::test]
async fn ollama_automatic_order_shuffled_json_voting_fallback_when_logprobs_omitted() {
    let (addr, recorded) = spawn_mock_http(|req, _| {
        let body: Value = serde_json::from_str(&req.body).expect("json");
        // First request asks for logprobs: true -> return response WITHOUT logprobs!
        if body.get("logprobs") == Some(&json!(true)) {
            return MockResponse::ok_json(&json!({
                "choices": [{
                    "message": { "role": "assistant", "content": "B" },
                    "logprobs": null
                }]
            }));
        }

        // JSON voting fallback: find which letter corresponds to "Save" in the shuffled prompt!
        let prompt = body["messages"][0]["content"].as_str().unwrap_or_default();
        let chosen_letter = prompt
            .lines()
            .find_map(|line| {
                let (letter, rest) = line.split_once(": ")?;
                if rest.trim() == "Save" {
                    Some(letter.trim().to_owned())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| "A".to_owned());

        MockResponse::ok_json(&json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": format!(r#"{{"choice":"{chosen_letter}"}}"#)
                }
            }]
        }))
    })
    .await;

    let decider = OllamaLogprobsDecider::new(format!("http://{addr}"), "llama3.2:3b")
        .expect("ollama fallback")
        .with_fallback_vote_rounds(3);

    let outcome = decider
        .decide(&DecisionQuery::Choice {
            context: "Save document".to_owned(),
            options: vec!["Cancel".to_owned(), "Save".to_owned(), "Delete".to_owned()],
        })
        .await
        .expect("fallback voting succeeds");

    match outcome {
        DecisionOutcome::Choice {
            probabilities,
            selected_index,
            ..
        } => {
            assert_eq!(selected_index, 1);
            assert!((probabilities[1] - 1.0).abs() < 1e-5);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // 1 initial logprobs probe + 3 shuffled JSON voting rounds = 4 requests.
    let reqs = recorded.lock().expect("lock");
    assert_eq!(reqs.len(), 4);
    let p1 = serde_json::from_str::<Value>(&reqs[1].body).unwrap()["messages"][0]["content"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2 = serde_json::from_str::<Value>(&reqs[2].body).unwrap()["messages"][0]["content"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(p1, p2, "fallback voting rounds must shuffle option order");
}

#[tokio::test]
async fn composite_decider_cancels_mild_bias_and_escalates_malformed_json() {
    // 1. Mild bias cancels cleanly over real HTTP server.
    let (bias_addr, _) = spawn_mock_http(|req, _| {
        let body: Value = serde_json::from_str(&req.body).expect("json");
        let requests = body["requests"].as_array().expect("requests");
        let decisions: Vec<Value> = requests
            .iter()
            .map(|r| {
                let opts = r["options"].as_array().expect("options");
                // Mild +0.05 bias toward index 0, but strongly prefers "Save"
                let save_idx = opts
                    .iter()
                    .position(|o| o.as_str() == Some("Save"))
                    .unwrap_or(0);
                let probs = if save_idx == 0 {
                    vec![0.92, 0.08]
                } else {
                    vec![0.14, 0.86]
                };
                json!({ "mode": "CHOICE", "probabilities": probs })
            })
            .collect();
        MockResponse::ok_json(&json!({ "decisions": decisions }))
    })
    .await;

    let bias_client = GeminiDecision2Client::new(
        format!("http://{bias_addr}"),
        ApiSecret::new("k"),
        "gemini-decision-2",
    )
    .expect("client");
    let composite = CompositeDecider::new(bias_client);
    let out = composite
        .decide(&DecisionQuery::Choice {
            context: "Click Save".to_owned(),
            options: vec!["Cancel".to_owned(), "Save".to_owned()],
        })
        .await
        .expect("bias canceled");
    match out {
        DecisionOutcome::Choice {
            probabilities,
            selected_index,
            positional_disagreement,
        } => {
            assert_eq!(selected_index, 1);
            assert!((probabilities[1] - 0.89).abs() < 0.01);
            assert!((positional_disagreement - 0.06).abs() < 0.01);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // 2. Malformed JSON / invalid sum fails closed to Escalated.
    let (bad_addr, _) = spawn_mock_http(|_, _| {
        MockResponse::raw(
            200,
            "OK",
            r#"{"decisions":[{"mode":"CHOICE","probabilities":[0.9,0.9]}]}"#,
        )
    })
    .await;
    let bad_client = GeminiDecision2Client::new(
        format!("http://{bad_addr}"),
        ApiSecret::new("k"),
        "gemini-decision-2",
    )
    .expect("bad client");
    let bad_composite = CompositeDecider::new(bad_client);
    let escalated = bad_composite
        .decide(&DecisionQuery::Choice {
            context: "Delete".to_owned(),
            options: vec!["No".to_owned(), "Yes".to_owned()],
        })
        .await
        .expect("fail-closed");
    assert!(matches!(escalated, DecisionOutcome::Escalated { .. }));
}

#[tokio::test]
async fn fail_closed_decider_escalates_on_slow_http_timeout() {
    let (slow_addr, _) = spawn_mock_http(|_, _| {
        MockResponse::ok_json(&json!({
            "decisions": [{ "mode": "SCORE", "score": 0.99 }]
        }))
        .with_delay(Duration::from_millis(600))
    })
    .await;
    let slow_client = GeminiDecision2Client::new(
        format!("http://{slow_addr}"),
        ApiSecret::new("k"),
        "gemini-decision-2",
    )
    .expect("slow client");
    let guarded = FailClosedDecider::new(BiasCancelingDecider::new(slow_client))
        .with_timeout(Duration::from_millis(120));
    let start = Instant::now();
    let timed_out = guarded
        .decide(&DecisionQuery::Score {
            context: "Check".to_owned(),
            rubric: "done".to_owned(),
        })
        .await
        .expect("timeout escalates");
    let elapsed = start.elapsed();
    assert!(
        matches!(timed_out, DecisionOutcome::Escalated { reason } if reason.contains("timeout"))
    );
    assert!(
        elapsed < Duration::from_millis(450),
        "fail-closed timeout took too long: {elapsed:?}"
    );
}
