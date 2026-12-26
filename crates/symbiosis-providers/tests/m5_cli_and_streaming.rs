//! Milestone 5 Track B tests for `symbiosis-providers`:
//! - Real stateful ACP (`initialize` -> `session/new` -> `session/prompt`) handshake
//! - Real stateful Codex App-Server (`initialize` -> `initialized` -> `thread/start` -> `turn/start`)
//!   handshake and streaming `codex exec` fallback on handshake failure
//! - Gemini omitted `thinkingConfig`, Anthropic `max_tokens` headroom, mid-stream SSE errors,
//!   `ActionStreamParser` prose-prefixed JSON & unmatched bracket recovery, and `CooldownRouter`
//!   usage -> `SpendMeter` accounting.

#[cfg(unix)]
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::Value;
use symbiosis_protocol::ActionKind;
use symbiosis_providers::{
    ActionStreamParser, AnthropicMessagesProvider, CooldownRouter, GeminiProvider, ModelPricing,
    PlanOptions, PlannerProvider, PlannerRequest, ProviderError, ProviderSecret, ReasoningEffort,
    TokenUsage,
};
#[cfg(unix)]
use symbiosis_providers::{
    CliBridgeProtocol, CliBridgeSandboxSpec, PlannerStreamEvent, SandboxedCliBridgeProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_sse_server<F>(handler: F) -> String
where
    F: Fn(&str, Value) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let path = req_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .split('?')
                    .next()
                    .unwrap_or("/")
                    .to_owned();
                let mut content_len = 0_usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                while buf.len() < header_end + content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let body: Value =
                    serde_json::from_slice(&buf[header_end..header_end + content_len])
                        .unwrap_or(Value::Null);
                let sse_body = h(&path, body);
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse_body}",
                    sse_body.len()
                );
                let _ = stream.write_all(raw.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

fn sample_req() -> PlannerRequest {
    PlannerRequest {
        user_goal: "Click Search".to_owned(),
        observation_summary: "#1 [Button] \"Search\"".to_owned(),
        allowed_actions: vec!["click".to_owned()],
    }
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stateful_acp_and_codex_app_server_handshakes_and_exec_streaming_fallback() {
    let allow: BTreeSet<String> = ["PATH", "HOME", "LANG"]
        .into_iter()
        .map(str::to_owned)
        .collect();

    // 1. Real multi-turn ACP stdio handshake: initialize -> session/new -> session/prompt -> session/update.
    let acp_script = r#"
read line1
echo "$line1" | grep -q '"method":"initialize"' || exit 11
printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
read line2
echo "$line2" | grep -q '"method":"session/new"' || exit 12
printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"sess-42"}}\n'
read line3
echo "$line3" | grep -q '"method":"session/prompt"' || exit 13
echo "$line3" | grep -q '"sessionId":"sess-42"' || exit 14
echo "$line3" | grep -q '"type":"image"' || exit 15
printf '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"click 120 240\\ndone\\n"}}}}\n'
printf '{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}\n'
"#;
    let acp_spec = CliBridgeSandboxSpec {
        binary: "sh".to_owned(),
        args: vec!["-c".to_owned(), acp_script.to_owned()],
        env_allowlist: allow.clone(),
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    let acp = SandboxedCliBridgeProvider::new(acp_spec, CliBridgeProtocol::AgyAcp)
        .with_timeout(Duration::from_secs(5));
    let opts = PlanOptions {
        image_jpeg: Some(b"\xFF\xD8\xFF\xE0mockjpeg".to_vec()),
        ..PlanOptions::default()
    };
    let resp = acp
        .plan_with_options(&sample_req(), &opts)
        .await
        .expect("stateful ACP handshake");
    assert_eq!(
        resp.proposed_action.as_ref().map(|a| a.kind),
        Some(ActionKind::Click)
    );

    // 2. Real Codex App-Server handshake: initialize -> initialized -> thread/start -> turn/start -> turn/completed.
    let codex_script = r#"
read line1
echo "$line1" | grep -q '"method":"initialize"' || exit 21
printf '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"codex"}}}\n'
read line2
echo "$line2" | grep -q '"method":"initialized"' || exit 22
read line3
echo "$line3" | grep -q '"method":"thread/start"' || exit 23
printf '{"jsonrpc":"2.0","id":2,"result":{"thread":{"id":"thr-99"}}}\n'
read line4
echo "$line4" | grep -q '"method":"turn/start"' || exit 24
echo "$line4" | grep -q '"threadId":"thr-99"' || exit 25
printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"delta":"click 300 400\\ndone\\n"}}\n'
printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"status":"completed"}}\n'
"#;
    let codex_spec = CliBridgeSandboxSpec {
        binary: "sh".to_owned(),
        args: vec!["-c".to_owned(), codex_script.to_owned()],
        env_allowlist: allow.clone(),
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    let codex =
        SandboxedCliBridgeProvider::new(codex_spec, CliBridgeProtocol::CodexAppServerJsonRpc)
            .with_timeout(Duration::from_secs(5));
    let codex_resp = codex
        .plan(&sample_req())
        .await
        .expect("stateful Codex app-server handshake");
    assert_eq!(
        codex_resp.proposed_action.as_ref().map(|a| a.kind),
        Some(ActionKind::Click)
    );

    // 3. Streaming fallback: primary fails handshake with JSON-RPC error + stderr before any action,
    //    `plan_stream_with_options` seamlessly falls back to `CodexExecFallback`!
    let failing_primary = CliBridgeSandboxSpec {
        binary: "sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            r#"echo "app-server auth missing" >&2; printf '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"handshake rejected"}}\n'; exit 1"#.to_owned(),
        ],
        env_allowlist: allow.clone(),
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    let working_fallback = CliBridgeSandboxSpec {
        binary: "sh".to_owned(),
        args: vec!["-c".to_owned(), r"printf 'click 50 60\ndone\n'".to_owned()],
        env_allowlist: allow,
        disable_builtin_tools: true,
        disable_mcp_servers: true,
        kill_on_tool_attempt: true,
    };
    let with_fb = SandboxedCliBridgeProvider::new(
        failing_primary.clone(),
        CliBridgeProtocol::CodexAppServerJsonRpc,
    )
    .with_single_turn_fallback(working_fallback, CliBridgeProtocol::CodexExecFallback)
    .with_timeout(Duration::from_secs(5));

    let mut stream = with_fb
        .plan_stream_with_options(&sample_req(), &PlanOptions::default())
        .await
        .expect("fallback stream");
    let mut actions = Vec::new();
    while let Some(ev) = stream.next().await {
        if let PlannerStreamEvent::ActionEmitted(act) = ev.expect("ok fallback event") {
            actions.push(act);
        }
    }
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].kind, ActionKind::Click);

    // 4. Without fallback, JSON-RPC error + stderr is surfaced cleanly as Err.
    let no_fb =
        SandboxedCliBridgeProvider::new(failing_primary, CliBridgeProtocol::CodexAppServerJsonRpc)
            .with_timeout(Duration::from_secs(5));
    let err = no_fb
        .plan(&sample_req())
        .await
        .expect_err("JSON-RPC error must surface");
    assert!(err.to_string().contains("handshake rejected"));
}

#[tokio::test]
async fn gemini_omits_thinking_config_on_none_and_surfaces_mid_stream_sse_errors_and_router_tracks_spend()
 {
    let base = spawn_mock_sse_server(|path, body| match path {
        "/v1beta/models/gemini-2.5-pro:streamGenerateContent" => {
            assert!(
                body["generationConfig"].get("thinkingConfig").is_none(),
                "Gemini MUST omit thinkingConfig when reasoning_effort is None and budget is None"
            );
            concat!(
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"click 10 20\\n\"}]}}],\"usageMetadata\":{\"promptTokenCount\":100,\"candidatesTokenCount\":20,\"thoughtsTokenCount\":30}}\n\n",
                "data: {\"candidates\":[{\"finishReason\":\"STOP\",\"content\":{\"parts\":[{\"text\":\"done\\n\"}]}}]}\n\n"
            )
            .to_owned()
        }
        "/v1beta/models/gemini-err:streamGenerateContent" => {
            "data: {\"error\":{\"code\":500,\"message\":\"backend stream failure\"}}\n\n".to_owned()
        }
        "/v1/messages" => {
            let max_toks = body["max_tokens"].as_u64().unwrap_or(0);
            let budget = body["thinking"]["budget_tokens"].as_u64().unwrap_or(0);
            assert!(
                max_toks >= budget + 1024,
                "Anthropic max_tokens ({max_toks}) MUST be >= budget_tokens ({budget}) + 1024"
            );
            assert!(
                body.get("output_config").is_none(),
                "Anthropic must not emit speculative output_config"
            );
            concat!(
                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":50,\"cache_creation_input_tokens\":12,\"cache_read_input_tokens\":8}}}\n\n",
                "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"overloaded_error\"}}\n\n"
            )
            .to_owned()
        }
        other => panic!("unexpected mock path: {other}"),
    })
    .await;

    // 1. Gemini omits thinkingConfig when ReasoningEffort::None & router records reasoning tokens into SpendMeter!
    let gemini = Arc::new(
        GeminiProvider::new(&base, ProviderSecret::new("AIza-test"), "gemini-2.5-pro")
            .expect("gemini"),
    );
    let router = CooldownRouter::new(
        vec![gemini as Arc<dyn PlannerProvider>],
        Duration::from_secs(30),
    )
    .expect("router")
    .with_provider_pricing(vec![ModelPricing::new(1_000_000, 100_000, 2_000_000)]);
    let mut stream = router
        .plan_stream_with_options(
            &sample_req(),
            &PlanOptions {
                reasoning_effort: ReasoningEffort::None,
                ..PlanOptions::default()
            },
        )
        .await
        .expect("router stream");
    while let Some(item) = stream.next().await {
        item.expect("ok event");
    }
    // 100 input ($1/M => 100 micro-USD) + (20 output + 30 reasoning) ($2/M => 100 micro-USD) = 200 micro-USD.
    assert_eq!(router.spend_meter().spent_micro_usd(), 200);

    // 2. Pricing includes reasoning_tokens.
    let pricing = ModelPricing::new(1_000_000, 100_000, 2_000_000);
    let micros = pricing.compute_micro_usd(&TokenUsage {
        input_tokens: 0,
        output_tokens: 0,
        reasoning_tokens: 1_000_000,
        cached_input_tokens: 0,
    });
    assert_eq!(micros, 2_000_000);

    // 3. Mid-stream Gemini SSE error emits Err.
    let gemini_err =
        GeminiProvider::new(&base, ProviderSecret::new("AIza-test"), "gemini-err").expect("err");
    let res = gemini_err.plan(&sample_req()).await;
    assert!(matches!(
        res,
        Err(ProviderError::HttpStatus { .. }
            | ProviderError::InvalidResponse(_)
            | ProviderError::Transport(_))
    ));

    // 4. Anthropic respects max_tokens >= budget_tokens + 1024 and emits Err on mid-stream error.
    let anth = AnthropicMessagesProvider::new(
        &base,
        ProviderSecret::new("sk-ant-test"),
        "claude-sonnet-4-5",
    )
    .expect("anth");
    let anth_res = anth
        .plan_with_options(
            &sample_req(),
            &PlanOptions {
                reasoning_effort: ReasoningEffort::High,
                thinking_budget_tokens: Some(4096),
                ..PlanOptions::default()
            },
        )
        .await;
    assert!(anth_res.is_err());
}

#[test]
fn action_stream_parser_handles_prose_prefixed_json_and_unmatched_brackets_without_wedging() {
    let mut parser = ActionStreamParser::new();

    // Unmatched '[' in prose must NOT wedge subsequent actions!
    let a1 = parser.push_delta("Step [1: clicking button\nclick 100 200\n");
    assert_eq!(a1.len(), 1);
    assert_eq!(a1[0].kind, ActionKind::Click);

    // Prose-prefixed JSON object must parse cleanly.
    let a2 = parser.push_delta("Next action: {\"action\":\"type\",\"text\":\"hello\"}\n");
    assert_eq!(a2.len(), 1);
    assert_eq!(a2[0].kind, ActionKind::TypeText);
    assert_eq!(a2[0].payload.as_deref(), Some("hello"));
}
