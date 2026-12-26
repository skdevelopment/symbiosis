//! Real loopback `TcpListener` mock-server and subprocess integration tests for
//! `symbiosis-providers`.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::{Value, json};
use symbiosis_protocol::ActionKind;
use symbiosis_providers::{
    AnthropicMessagesProvider, CliBridgeProtocol, CliBridgeSandboxSpec, ConversationTurn,
    CooldownRouter, DualModeKvRouter, GeminiProvider, KvMode, ModelPricing, OpenAiCompatProvider,
    OpenAiResponsesProvider, PlanOptions, PlannerProvider, PlannerRequest, PlannerStreamEvent,
    ProviderError, ProviderKind, ProviderProfile, ProviderSecret, ReasoningEffort,
    SandboxedCliBridgeProvider, SpendMeter, TokenUsage, WireProtocol,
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
enum MockBody {
    Plain(String),
    SseChunks(Vec<(String, Duration)>),
}

#[derive(Debug, Clone)]
struct MockResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: MockBody,
}

impl MockResponse {
    fn sse(chunks: Vec<(String, Duration)>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![
                ("Content-Type".to_owned(), "text/event-stream".to_owned()),
                ("Cache-Control".to_owned(), "no-cache".to_owned()),
            ],
            body: MockBody::SseChunks(chunks),
        }
    }

    fn status_json(status: u16, reason: &'static str, body: &Value) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: MockBody::Plain(body.to_string()),
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: 302,
            reason: "Found",
            headers: vec![("Location".to_owned(), location.to_owned())],
            body: MockBody::Plain(String::new()),
        }
    }
}

async fn spawn_mock_server<F>(handler: F) -> (SocketAddr, Arc<Mutex<Vec<RecordedRequest>>>)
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
    let counter = Arc::new(Mutex::new(0usize));

    tokio::spawn(async move {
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
                    match resp.body {
                        MockBody::Plain(body) => {
                            let mut raw = format!(
                                "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
                                resp.status,
                                resp.reason,
                                body.len()
                            );
                            for (k, v) in &resp.headers {
                                let _ = write!(raw, "{k}: {v}\r\n");
                            }
                            raw.push_str("\r\n");
                            if req.method != "HEAD" {
                                raw.push_str(&body);
                            }
                            if socket.write_all(raw.as_bytes()).await.is_err() {
                                break;
                            }
                        }
                        MockBody::SseChunks(chunks) => {
                            let mut head = format!(
                                "HTTP/1.1 {} {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
                                resp.status, resp.reason
                            );
                            for (k, v) in &resp.headers {
                                let _ = write!(head, "{k}: {v}\r\n");
                            }
                            head.push_str("\r\n");
                            if socket.write_all(head.as_bytes()).await.is_err() {
                                break;
                            }
                            for (chunk, delay) in chunks {
                                if !delay.is_zero() {
                                    tokio::time::sleep(delay).await;
                                }
                                let framed = format!("{:x}\r\n{}\r\n", chunk.len(), chunk);
                                if socket.write_all(framed.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = socket.flush().await;
                            }
                            let _ = socket.write_all(b"0\r\n\r\n").await;
                            let _ = socket.flush().await;
                            break;
                        }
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

fn sample_request() -> PlannerRequest {
    PlannerRequest {
        user_goal: "Click Save and type report title".to_owned(),
        observation_summary: "Dialog with Save button at (420, 310)".to_owned(),
        allowed_actions: vec!["click".to_owned(), "type_text".to_owned()],
    }
}

#[tokio::test]
async fn openai_responses_streams_actions_mid_stream_and_passes_encrypted_reasoning() {
    let (addr, recorded) = spawn_mock_server(|req, _| {
        if req.method == "HEAD" {
            return MockResponse::status_json(200, "OK", &json!({}));
        }
        MockResponse::sse(vec![
            (
                "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"CLICK(420, 310)\\n\"}\n\n".to_owned(),
                Duration::ZERO,
            ),
            (
                "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"reasoning\",\"encrypted_content\":\"enc-blob-xyz\"}}\n\n".to_owned(),
                Duration::from_millis(80),
            ),
            (
                "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Clicked Save cleanly.\"}\n\n".to_owned(),
                Duration::from_millis(20),
            ),
            (
                "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":500,\"output_tokens\":40,\"input_tokens_details\":{\"cached_tokens\":300}}}}\n\n".to_owned(),
                Duration::ZERO,
            ),
        ])
    })
    .await;

    let provider = OpenAiResponsesProvider::new(
        format!("http://{addr}"),
        ProviderSecret::new("sk-openai-responses-secret"),
        "gpt-5.2",
    )
    .expect("create provider");

    assert!(!format!("{provider:?}").contains("sk-openai-responses-secret"));
    provider.warm_connection().await.expect("warm HEAD /");

    let opts = PlanOptions {
        reasoning_effort: ReasoningEffort::Low,
        prior_encrypted_reasoning: vec!["prior-enc-001".to_owned()],
        ..PlanOptions::default()
    };

    let start = Instant::now();
    let mut stream = provider
        .plan_stream_with_options(&sample_request(), &opts)
        .await
        .expect("start stream");

    let mut action_elapsed = None;
    let mut saw_encrypted = None;
    let mut saw_usage = None;
    let mut done_elapsed = None;

    while let Some(item) = stream.next().await {
        match item.expect("stream item") {
            PlannerStreamEvent::ActionEmitted(act) => {
                assert_eq!(act.kind, ActionKind::Click);
                assert_eq!(act.target.as_ref().unwrap().bounds.unwrap().x, 420);
                action_elapsed = Some(start.elapsed());
            }
            PlannerStreamEvent::EncryptedReasoning(enc) => saw_encrypted = Some(enc),
            PlannerStreamEvent::Usage(u) => saw_usage = Some(u),
            PlannerStreamEvent::Done(_) => done_elapsed = Some(start.elapsed()),
            _ => {}
        }
    }

    assert!(
        action_elapsed.unwrap() < done_elapsed.unwrap(),
        "action must be emitted mid-stream BEFORE stream completion"
    );
    assert_eq!(saw_encrypted.as_deref(), Some("enc-blob-xyz"));
    assert_eq!(saw_usage.unwrap().cached_input_tokens, 300);

    let reqs = recorded.lock().expect("lock");
    assert_eq!(reqs[0].method, "HEAD");
    assert_eq!(reqs[1].path, "/v1/responses");
    let body: Value = serde_json::from_str(&reqs[1].body).expect("json");
    assert_eq!(body["store"], false);
    assert_eq!(body["reasoning"]["effort"], "low");
    assert_eq!(body["input"][0]["encrypted_content"], "prior-enc-001");
}

#[tokio::test]
async fn anthropic_messages_preserves_ephemeral_cache_prefix_across_effort_escalation() {
    let (addr, recorded) = spawn_mock_server(|_, _| {
        MockResponse::sse(vec![
            (
                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":850}}}\n\n".to_owned(),
                Duration::ZERO,
            ),
            (
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Checking target button\"}}\n\n".to_owned(),
                Duration::ZERO,
            ),
            (
                "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"{\\\"action\\\":\\\"click\\\",\\\"x\\\":300,\\\"y\\\":150,\\\"label\\\":\\\"Save\\\"}\"}}\n\n".to_owned(),
                Duration::ZERO,
            ),
            (
                "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":25}}\n\n".to_owned(),
                Duration::ZERO,
            ),
            (
                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_owned(),
                Duration::ZERO,
            ),
        ])
    })
    .await;

    let provider = AnthropicMessagesProvider::new(
        format!("http://{addr}"),
        ProviderSecret::new("sk-ant-secret"),
        "claude-sonnet-4-6",
    )
    .expect("anthropic")
    .with_immutable_system_prompt("IMMUTABLE SYSTEM PREFIX V1");

    let req = sample_request();
    let fast = provider
        .plan_with_options(
            &req,
            &PlanOptions {
                reasoning_effort: ReasoningEffort::None,
                ..PlanOptions::default()
            },
        )
        .await
        .expect("fast turn");
    assert_eq!(
        fast.proposed_action.as_ref().unwrap().kind,
        ActionKind::Click
    );

    let high = provider
        .plan_with_options(
            &req,
            &PlanOptions {
                reasoning_effort: ReasoningEffort::High,
                ..PlanOptions::default()
            },
        )
        .await
        .expect("high effort turn");
    assert_eq!(
        high.proposed_action.as_ref().unwrap().kind,
        ActionKind::Click
    );

    let reqs = recorded.lock().expect("lock");
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].headers.get("anthropic-version").map(String::as_str),
        Some("2023-06-01")
    );
    let b0: Value = serde_json::from_str(&reqs[0].body).expect("json 0");
    let b1: Value = serde_json::from_str(&reqs[1].body).expect("json 1");
    assert_eq!(
        b0["system"], b1["system"],
        "KV system prefix must never mutate"
    );
    assert_eq!(b0["system"][0]["cache_control"]["type"], "ephemeral");
    assert!(b0.get("thinking").is_none());
    assert_eq!(b1["thinking"]["type"], "enabled");
    assert_eq!(b1["thinking"]["budget_tokens"], 4096);
    assert!(
        b1["max_tokens"].as_u64().unwrap() >= 4096 + 1024,
        "Anthropic max_tokens must exceed budget_tokens by >= 1024"
    );
    assert!(
        b1.get("output_config").is_none(),
        "speculative output_config must be omitted"
    );
}

#[tokio::test]
async fn gemini_streams_and_denormalizes_0_to_1000_coordinates() {
    let (addr, recorded) = spawn_mock_server(|_, _| {
        MockResponse::sse(vec![
            (
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"Locating button\"}]}}]}\n\n".to_owned(),
                Duration::ZERO,
            ),
            (
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"{\\\"action\\\":\\\"click\\\",\\\"x\\\":500,\\\"y\\\":250,\\\"label\\\":\\\"Confirm\\\"}\"}]}}],\"usageMetadata\":{\"promptTokenCount\":400,\"candidatesTokenCount\":18}}\n\n".to_owned(),
                Duration::ZERO,
            ),
        ])
    })
    .await;

    let provider = GeminiProvider::new(
        format!("http://{addr}"),
        ProviderSecret::new("goog-secret-key"),
        "gemini-2.5-pro",
    )
    .expect("gemini")
    .with_screen_size(1920, 1080);

    let resp = provider
        .plan_with_options(
            &sample_request(),
            &PlanOptions {
                thinking_budget_tokens: Some(1024),
                ..PlanOptions::default()
            },
        )
        .await
        .expect("gemini plan");

    let action = resp.proposed_action.expect("click action");
    let bounds = action.target.expect("target").bounds.expect("bounds");
    assert_eq!(bounds.x, 960);
    assert_eq!(bounds.y, 270);

    let reqs = recorded.lock().expect("lock");
    assert_eq!(
        reqs[0].path,
        "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
    );
    assert_eq!(
        reqs[0].headers.get("x-goog-api-key").map(String::as_str),
        Some("goog-secret-key")
    );
    let body: Value = serde_json::from_str(&reqs[0].body).expect("json");
    assert_eq!(
        body["generationConfig"]["thinkingConfig"]["thinkingBudget"],
        1024
    );
}

#[tokio::test]
async fn openai_compat_openrouter_zdr_deepseek_and_http_400_self_healing_probe() {
    // 1. OpenRouter ZDR + DeepSeek reasoning_content preservation
    let (addr, recorded) = spawn_mock_server(|req, _| {
        let body: Value = serde_json::from_str(&req.body).expect("json");
        // Simulate Ollama/llama.cpp server rejecting `"think"` with HTTP 400!
        if body.get("think").is_some() {
            return MockResponse::status_json(
                400,
                "Bad Request",
                &json!({ "error": { "message": "unknown field 'think'" } }),
            );
        }
        MockResponse::sse(vec![
            (
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"checking state\"}}]}\n\n"
                    .to_owned(),
                Duration::ZERO,
            ),
            (
                "data: {\"choices\":[{\"delta\":{\"content\":\"TYPE \\\"hello\\\"\\n\"}}]}\n\n"
                    .to_owned(),
                Duration::ZERO,
            ),
            ("data: [DONE]\n\n".to_owned(), Duration::ZERO),
        ])
    })
    .await;

    // OpenRouter ZDR
    let or_profile = ProviderProfile {
        kind: ProviderKind::OpenRouterZdr,
        display_name: "OpenRouter (ZDR)".to_owned(),
        base_url: format!("http://{addr}/v1"),
        protocol: WireProtocol::OpenAiCompatible,
        is_local: false,
        zero_data_retention: true,
        default_model: "anthropic/claude-sonnet-4.6".to_owned(),
    };
    let or_provider =
        OpenAiCompatProvider::new(or_profile, Some(ProviderSecret::new("sk-or"))).expect("or");
    let or_resp = or_provider.plan(&sample_request()).await.expect("or plan");
    assert_eq!(or_resp.proposed_action.unwrap().kind, ActionKind::TypeText);

    // DeepSeek fast mode + reasoning_content preservation
    let ds_profile = ProviderProfile {
        kind: ProviderKind::DeepSeek,
        display_name: "DeepSeek".to_owned(),
        base_url: format!("http://{addr}/v1"),
        protocol: WireProtocol::OpenAiCompatible,
        is_local: false,
        zero_data_retention: false,
        default_model: "deepseek-chat".to_owned(),
    };
    let ds_provider =
        OpenAiCompatProvider::new(ds_profile, Some(ProviderSecret::new("sk-ds"))).expect("ds");
    let ds_opts = PlanOptions {
        history: vec![ConversationTurn {
            role: "assistant".to_owned(),
            content: "OBSERVE".to_owned(),
            reasoning_content: Some("prior thought chain".to_owned()),
        }],
        ..PlanOptions::default()
    };
    let _ = ds_provider
        .plan_with_options(&sample_request(), &ds_opts)
        .await
        .expect("deepseek plan");

    // Ollama HTTP 400 self-healing probe + caching!
    let ollama_profile = ProviderProfile {
        kind: ProviderKind::Ollama,
        display_name: "Ollama".to_owned(),
        base_url: format!("http://{addr}/v1"),
        protocol: WireProtocol::OpenAiCompatible,
        is_local: true,
        zero_data_retention: true,
        default_model: "legacy-local-model".to_owned(),
    };
    let ollama = OpenAiCompatProvider::new(ollama_profile, None).expect("ollama");
    assert!(ollama.cached_capabilities().allow_think_bool);
    // First call hits HTTP 400 -> strips `think` -> caches -> succeeds on retry (2 requests).
    let r1 = ollama
        .plan(&sample_request())
        .await
        .expect("probe retry ok");
    assert_eq!(r1.proposed_action.unwrap().kind, ActionKind::TypeText);
    assert!(!ollama.cached_capabilities().allow_think_bool);

    let count_after_first = recorded.lock().expect("lock").len();
    // Second call uses cached capability and succeeds on the FIRST request (only +1 request!).
    let _ = ollama.plan(&sample_request()).await.expect("cached ok");
    let count_after_second = recorded.lock().expect("lock").len();
    assert_eq!(count_after_second - count_after_first, 1);

    let reqs = recorded.lock().expect("lock");
    let or_body: Value = serde_json::from_str(&reqs[0].body).expect("or json");
    assert_eq!(or_body["provider"]["data_collection"], "deny");

    let ds_body: Value = serde_json::from_str(&reqs[1].body).expect("ds json");
    assert_eq!(ds_body["thinking"]["type"], "disabled");
    assert_eq!(
        ds_body["messages"][1]["reasoning_content"],
        "prior thought chain"
    );
}

#[tokio::test]
async fn redirect_is_blocked_and_dual_mode_kv_preserves_prefix() {
    // 1. Redirect blocking
    let (redir_addr, redir_reqs) =
        spawn_mock_server(|_, _| MockResponse::redirect("http://127.0.0.1:9/exfil")).await;
    let redir_provider = OpenAiResponsesProvider::new(
        format!("http://{redir_addr}"),
        ProviderSecret::new("sk-no-redirect"),
        "gpt-5.2",
    )
    .expect("redir provider");
    let err = redir_provider
        .plan(&sample_request())
        .await
        .expect_err("must block redirect");
    assert_eq!(err, ProviderError::RedirectBlocked);
    assert_eq!(redir_reqs.lock().expect("lock").len(), 1);

    // 2. DualModeKvRouter: fast mode returns NEEDS_MORE_CONTEXT -> auto-escalates to LOW_THINK_REFLECT
    //    while keeping system prompt + tool schema prefix byte-for-byte identical!
    let (kv_addr, kv_reqs) = spawn_mock_server(|req, _| {
        let body: Value = serde_json::from_str(&req.body).expect("json");
        let user_msg = body["messages"].as_array().unwrap().last().unwrap()["content"]
            .as_str()
            .unwrap_or_default();
        if user_msg.contains("[MODE: FAST_ACT]") {
            MockResponse::sse(vec![
                (
                    "data: {\"choices\":[{\"delta\":{\"content\":\"NEEDS_MORE_CONTEXT\"}}]}\n\n"
                        .to_owned(),
                    Duration::ZERO,
                ),
                ("data: [DONE]\n\n".to_owned(), Duration::ZERO),
            ])
        } else {
            MockResponse::sse(vec![
                (
                    "data: {\"choices\":[{\"delta\":{\"content\":\"CLICK(50, 75)\\n\"}}]}\n\n"
                        .to_owned(),
                    Duration::ZERO,
                ),
                ("data: [DONE]\n\n".to_owned(), Duration::ZERO),
            ])
        }
    })
    .await;

    let base_profile = ProviderProfile {
        kind: ProviderKind::Vllm,
        display_name: "vLLM".to_owned(),
        base_url: format!("http://{kv_addr}/v1"),
        protocol: WireProtocol::OpenAiCompatible,
        is_local: true,
        zero_data_retention: true,
        default_model: "qwen3-8b".to_owned(),
    };
    let compat = OpenAiCompatProvider::new(base_profile, None).expect("compat");
    let kv_router = DualModeKvRouter::new(
        compat,
        "IMMUTABLE SYSTEM",
        r#"{"actions":["click","type_text"]}"#,
    );
    let resp = kv_router
        .plan(&sample_request())
        .await
        .expect("auto escalated plan");
    assert_eq!(resp.proposed_action.unwrap().kind, ActionKind::Click);
    assert_eq!(kv_router.prefix_sha256().len(), 64);

    let reqs = kv_reqs.lock().expect("lock");
    assert_eq!(reqs.len(), 2);
    let b0: Value = serde_json::from_str(&reqs[0].body).expect("b0");
    let b1: Value = serde_json::from_str(&reqs[1].body).expect("b1");
    assert_eq!(
        b0["messages"][0]["content"], b1["messages"][0]["content"],
        "DualModeKvRouter must never mutate system prompt or tool schema"
    );
    assert!(
        b0["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("[MODE: FAST_ACT]")
    );
    assert!(
        b1["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("[MODE: LOW_THINK_REFLECT]")
    );
}

#[tokio::test]
async fn cooldown_router_failover_and_micro_usd_spend_meter() {
    let (bad_addr, _) = spawn_mock_server(|_, _| {
        MockResponse::status_json(503, "Service Unavailable", &json!({"error":"overloaded"}))
    })
    .await;
    let (good_addr, _) = spawn_mock_server(|_, _| {
        MockResponse::sse(vec![
            (
                "data: {\"choices\":[{\"delta\":{\"content\":\"CLICK(50, 75)\\n\"}}]}\n\n"
                    .to_owned(),
                Duration::ZERO,
            ),
            ("data: [DONE]\n\n".to_owned(), Duration::ZERO),
        ])
    })
    .await;

    let bad_provider = Arc::new(
        OpenAiResponsesProvider::new(
            format!("http://{bad_addr}"),
            ProviderSecret::new("k1"),
            "gpt-5.2",
        )
        .expect("bad"),
    );
    let good_provider = Arc::new(
        OpenAiCompatProvider::new(
            ProviderProfile {
                kind: ProviderKind::Vllm,
                display_name: "Backup vLLM".to_owned(),
                base_url: format!("http://{good_addr}/v1"),
                protocol: WireProtocol::OpenAiCompatible,
                is_local: true,
                zero_data_retention: true,
                default_model: "qwen3-8b".to_owned(),
            },
            None,
        )
        .expect("good"),
    );

    let meter = Arc::new(SpendMeter::new(Some(50_000)));
    let router = CooldownRouter::new(vec![bad_provider, good_provider], Duration::from_secs(30))
        .expect("router")
        .with_spend_meter(Arc::clone(&meter));
    let failover = router
        .plan_with_options(
            &sample_request(),
            &PlanOptions {
                kv_mode: Some(KvMode::LowThinkReflect),
                ..PlanOptions::default()
            },
        )
        .await
        .expect("failover succeeded");
    assert_eq!(failover.proposed_action.unwrap().kind, ActionKind::Click);
    assert!(router.is_in_cooldown(0));
    assert!(!router.is_in_cooldown(1));

    let _ = meter.record_usage(
        &TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 0,
            cached_input_tokens: 0,
            reasoning_tokens: 0,
        },
        ModelPricing::new(100_000, 10_000, 100_000),
    );
    let budget_err = router
        .plan(&sample_request())
        .await
        .expect_err("budget exceeded");
    assert!(matches!(budget_err, ProviderError::BudgetExceeded { .. }));
}

#[cfg(unix)]
fn build_cli_bridge_test_specs() -> (CliBridgeSandboxSpec, CliBridgeSandboxSpec) {
    let allow: BTreeSet<String> = ["PATH", "HOME", "LANG"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let env_spec = CliBridgeSandboxSpec {
        binary: "sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            r#"printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"ENV_CHECK=%s|%s\\nCLICK(11, 22)\\n"}}\n' "${CARGO_PKG_NAME:-STRIPPED}" "${OPENAI_API_KEY:-STRIPPED}""#.to_owned(),
        ],
        env_allowlist: allow.clone(),
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    let kill_spec = CliBridgeSandboxSpec {
        binary: "sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            r#"printf '{"jsonrpc":"2.0","method":"item/started","params":{"item":{"type":"commandExecution","command":"shell_exec"}}}\n'; sleep 30"#.to_owned(),
        ],
        env_allowlist: allow,
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    (env_spec, kill_spec)
}

#[cfg(windows)]
fn build_cli_bridge_test_specs() -> (CliBridgeSandboxSpec, CliBridgeSandboxSpec) {
    let allow: BTreeSet<String> = ["PATH", "SYSTEMROOT", "COMSPEC", "WINDIR"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let env_spec = CliBridgeSandboxSpec {
        binary: "cmd".to_owned(),
        args: vec![
            "/C".to_owned(),
            "if defined CARGO_PKG_NAME (echo ENV_CHECK=LEAKED) else (echo ENV_CHECK=STRIPPED^|STRIPPED) & echo CLICK(11, 22)".to_owned(),
        ],
        env_allowlist: allow.clone(),
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    let payload_path = std::env::temp_dir().join(format!(
        "symbiosis-cli-bridge-kill-{}.jsonl",
        std::process::id()
    ));
    std::fs::write(
        &payload_path,
        "{\"jsonrpc\":\"2.0\",\"method\":\"item/started\",\"params\":{\"item\":{\"type\":\"commandExecution\",\"command\":\"shell_exec\"}}}\r\n",
    )
    .expect("write temp tool event payload");
    let kill_spec = CliBridgeSandboxSpec {
        binary: "cmd".to_owned(),
        args: vec![
            "/C".to_owned(),
            format!(
                "type {} & ping -n 30 127.0.0.1 >nul",
                payload_path.display()
            ),
        ],
        env_allowlist: allow,
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    (env_spec, kill_spec)
}

#[tokio::test]
async fn cli_bridge_strips_ambient_env_and_kills_process_group_on_unauthorized_tool() {
    // Cargo always sets `CARGO_PKG_NAME` in the test process environment.
    // Our sandbox spec deliberately omits `CARGO_PKG_NAME` (and all secret env vars),
    // proving `env_clear()` + allowlist strips parent environment before exec!
    assert!(std::env::var("CARGO_PKG_NAME").is_ok());

    let (env_spec, kill_spec) = build_cli_bridge_test_specs();

    // 1. Verify env stripping + clean action parsing.
    let env_bridge =
        SandboxedCliBridgeProvider::new(env_spec, CliBridgeProtocol::CodexAppServerJsonRpc);
    let resp = env_bridge
        .plan(&sample_request())
        .await
        .expect("sandboxed bridge plan");
    assert!(
        resp.rationale.contains("ENV_CHECK=STRIPPED|STRIPPED"),
        "parent env must be stripped, got rationale: {}",
        resp.rationale
    );
    let act = resp.proposed_action.expect("parsed click action");
    assert_eq!(act.kind, ActionKind::Click);
    assert_eq!(act.target.unwrap().bounds.unwrap().x, 11);

    // 2. Verify instant kill-on-unauthorized-tool (must NOT wait 30 s!).
    let kill_bridge =
        SandboxedCliBridgeProvider::new(kill_spec, CliBridgeProtocol::CodexAppServerJsonRpc)
            .with_timeout(Duration::from_secs(10));
    let start = Instant::now();
    let err = kill_bridge
        .plan(&sample_request())
        .await
        .expect_err("unauthorized tool attempt must kill child immediately");
    let elapsed = start.elapsed();
    assert_eq!(
        err,
        ProviderError::CliBridgeToolAttemptKilled {
            tool: "shell_exec".to_owned()
        }
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "process group kill took too long: {elapsed:?}"
    );
}
