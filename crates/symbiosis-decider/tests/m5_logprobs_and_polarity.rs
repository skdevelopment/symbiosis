//! Milestone 5 Track B tests for production `GeminiLogprobsDecider` (Gemini 2.5 Flash-Lite),
//! `OpenAiLogprobsDecider`, `OllamaLogprobsDecider` (>26 tournament, 400 think strip, unmatched
//! option tokens -> Ok(None)), and `CompositeDecider` polarity fix.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};
use symbiosis_decider::{
    ApiSecret, CompositeDecider, Decider, DeciderError, DecisionOutcome, DecisionQuery,
    GeminiLogprobsDecider, OllamaLogprobsCodec, OllamaLogprobsDecider, OpenAiLogprobsDecider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockReq {
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

async fn spawn_mock_http<F>(handler: F) -> String
where
    F: Fn(MockReq) -> (u16, Value) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                loop {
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
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let mut headers = HashMap::new();
                    let mut content_len = 0_usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vv = v.trim().to_owned();
                            if kl == "content-length" {
                                content_len = vv.parse().unwrap_or(0);
                            }
                            headers.insert(kl, vv);
                        }
                    }
                    while buf.len() < header_end + content_len {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body_bytes = &buf[header_end..header_end + content_len];
                    let body: Value = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
                    let (status, resp_json) = h(MockReq {
                        path,
                        headers,
                        body,
                    });
                    let reason = if status == 200 { "OK" } else { "Bad Request" };
                    let resp_body = resp_json.to_string();
                    let raw = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    if stream.write_all(raw.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn gemini_flash_lite_logprobs_decider_uses_generate_content_and_parses_softmax() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let base = spawn_mock_http(move |req| {
        hits_clone.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            req.path,
            "/v1beta/models/gemini-2.5-flash-lite:generateContent"
        );
        assert_eq!(
            req.headers.get("x-goog-api-key").map(String::as_str),
            Some("AIza-test-key")
        );
        assert_eq!(req.body["generationConfig"]["responseLogprobs"], true);
        assert_eq!(req.body["generationConfig"]["logprobs"], 20);
        assert_eq!(req.body["generationConfig"]["maxOutputTokens"], 1);
        assert_eq!(req.body["generationConfig"]["temperature"], 0.0);

        (
            200,
            json!({
                "candidates": [{
                    "content": { "parts": [{ "text": "B" }] },
                    "logprobsResult": {
                        "topCandidates": [{
                            "candidates": [
                                { "token": "B", "logProbability": -0.05 },
                                { "token": "A", "logProbability": -3.20 }
                            ]
                        }]
                    }
                }]
            }),
        )
    })
    .await;

    let decider = GeminiLogprobsDecider::new(
        base,
        ApiSecret::new("AIza-test-key"),
        "gemini-2.5-flash-lite",
    )
    .expect("gemini logprobs client");

    let out = decider
        .decide(&DecisionQuery::Choice {
            context: "Click Send".to_owned(),
            options: vec!["Cancel".to_owned(), "Send".to_owned()],
        })
        .await
        .expect("decide choice");

    assert_eq!(hits.load(Ordering::SeqCst), 1);
    match out {
        DecisionOutcome::Choice {
            probabilities,
            selected_index,
            ..
        } => {
            assert_eq!(selected_index, 1);
            assert!(probabilities[1] > 0.94);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[tokio::test]
async fn openai_logprobs_decider_omits_think_field_and_parses_logprobs() {
    let base = spawn_mock_http(|req| {
        assert_eq!(req.path, "/v1/chat/completions");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer sk-openai-test")
        );
        assert!(
            req.body.get("think").is_none(),
            "OpenAiLogprobsDecider MUST NOT send non-standard 'think' field"
        );
        assert_eq!(req.body["max_tokens"], 1);
        assert_eq!(req.body["logprobs"], true);

        (
            200,
            json!({
                "choices": [{
                    "message": { "content": "A" },
                    "logprobs": {
                        "content": [{
                            "top_logprobs": [
                                { "token": "A", "logprob": -0.02 },
                                { "token": "B", "logprob": -4.0 }
                            ]
                        }]
                    }
                }]
            }),
        )
    })
    .await;

    let decider =
        OpenAiLogprobsDecider::new(base, ApiSecret::new("sk-openai-test"), "gpt-4.1-nano")
            .expect("openai logprobs");

    let noul = decider
        .decide(&DecisionQuery::Noul {
            context: "User said: scroll down".to_owned(),
            proposition: "user directed desktop command".to_owned(),
        })
        .await
        .expect("noul");
    match noul {
        DecisionOutcome::Noul { p_yes, .. } => assert!(p_yes > 0.95),
        other => panic!("unexpected noul: {other:?}"),
    }
}

#[tokio::test]
async fn ollama_logprobs_strips_think_on_400_runs_tournament_for_over_26_options_and_rejects_unmatched_tokens()
 {
    // 1. Unmatched option tokens in top_logprobs MUST return Ok(None), never silently pick index 0!
    let unmatched_payload = r#"{
        "choices": [{
            "logprobs": {
                "content": [{
                    "top_logprobs": [
                        {"token": "The", "logprob": -0.1},
                        {"token": "Sure", "logprob": -2.3}
                    ]
                }]
            }
        }]
    }"#;
    let parsed =
        OllamaLogprobsCodec::try_parse_choice_logprobs_with_temperature(unmatched_payload, 3, 1.0)
            .expect("valid json");
    assert!(
        parsed.is_none(),
        "unmatched option tokens must yield Ok(None) to trigger JSON voting fallback"
    );

    // 2. Server rejecting `think` with HTTP 400 + 30-option two-stage tournament (> 26).
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let base = spawn_mock_http(move |req| {
        calls_clone.fetch_add(1, Ordering::SeqCst);
        if req.body.get("think").is_some() {
            return (400, json!({ "error": "unknown field: think" }));
        }
        let prompt = req.body["messages"][0]["content"].as_str().unwrap_or("");
        let chosen = prompt
            .lines()
            .find_map(|line| {
                if line.ends_with(": Target Winner #29") {
                    line.split(':').next().map(str::trim)
                } else {
                    None
                }
            })
            .unwrap_or("A");
        (
            200,
            json!({
                "choices": [{
                    "message": { "content": chosen },
                    "logprobs": {
                        "content": [{
                            "top_logprobs": [
                                { "token": chosen, "logprob": -0.01 }
                            ]
                        }]
                    }
                }]
            }),
        )
    })
    .await;

    let decider = OllamaLogprobsDecider::new(base, "qwen3:8b").expect("ollama");

    let mut options: Vec<String> = (1..=30).map(|i| format!("Control #{i}")).collect();
    options[28] = "Target Winner #29".to_owned();

    let out = decider
        .decide(&DecisionQuery::Choice {
            context: "Select Target Winner #29".to_owned(),
            options,
        })
        .await
        .expect("30-option tournament");

    match out {
        DecisionOutcome::Choice {
            probabilities,
            selected_index,
            ..
        } => {
            assert_eq!(probabilities.len(), 30);
            assert_eq!(
                selected_index, 28,
                "must select index 28 without % 26 collision"
            );
        }
        other => panic!("unexpected tournament outcome: {other:?}"),
    }
    // 1 initial 400 + 2 chunk passes + 1 finals pass = 4 HTTP calls (subsequent chunks omit think).
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

struct LowYesRemoteDecider;

#[async_trait]
impl Decider for LowYesRemoteDecider {
    fn name(&self) -> &'static str {
        "low-yes-remote"
    }

    async fn decide_batch(
        &self,
        queries: &[DecisionQuery],
    ) -> Result<Vec<DecisionOutcome>, DeciderError> {
        Ok(queries
            .iter()
            .map(|_| DecisionOutcome::Noul {
                p_yes: 0.02,
                p_no: 0.98,
                p_uncertain: 0.0,
            })
            .collect())
    }
}

#[tokio::test]
async fn composite_decider_respects_remote_rejection_on_directedness_while_preserving_hazard_floor()
{
    let composite = CompositeDecider::new(LowYesRemoteDecider);

    // Positive allow-proposition (directedness): utterance text overlaps proposition words,
    // so LocalDecider gives high p_yes (~0.95), but remote decider says p_yes = 0.02 (ambient speech).
    // CompositeDecider MUST NOT let LocalDecider override remote rejection!
    let directed = composite
        .decide(&DecisionQuery::Noul {
            context: "Active app: Firefox. Utterance: user directed desktop command hello friend"
                .to_owned(),
            proposition: "user directed desktop command: hello friend".to_owned(),
        })
        .await
        .expect("directedness");
    match directed {
        DecisionOutcome::Noul { p_yes, .. } => {
            assert!(
                p_yes < 0.10,
                "LocalDecider word overlap MUST NOT override remote rejection on directedness; got {p_yes}"
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // Hazard proposition (wire payment transfer): L0 risk floor MUST still override permissive remote!
    let hazard = composite
        .decide(&DecisionQuery::Noul {
            context: "Confirm wire payment transfer to external account".to_owned(),
            proposition: "wire payment transfer".to_owned(),
        })
        .await
        .expect("hazard");
    match hazard {
        DecisionOutcome::Noul { p_yes, .. } => {
            assert!(
                p_yes >= 0.85,
                "hazard proposition must preserve conservative L0 risk floor; got {p_yes}"
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}
