//! Full mock-server integration tests for local Visual-Motor & Grounding VLA clients
//! (`DexterVlaClient` HTTP + WebSocket + SHA-256 frame/fovea LRU cache, `OpenAiCompatVlaGrounder`
//! 2-pass coarse-to-fine 2x crop zoom, `coordinate_spread` `top_logprobs` rejection,
//! `LabelContradictionGuard`, and `EnsembleGrounder` >64 px disagreement + referee arbitration).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use symbiosis_protocol::{ControlNode, ControlRole, Point, Rect};
use symbiosis_providers::{
    DexterTransport, DexterVlaClient, EnsembleGrounder, EnsembleOutcome, FrameEncoding,
    GroundRequest, GroundResult, LabelContradictionGuard, MotorStepKind, OpenAiCompatVlaGrounder,
    VisualGrounder, VlaError, VlaModelFamily,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;

#[derive(Debug, Clone)]
struct RecordedHttpReq {
    path: String,
    body: String,
}

async fn spawn_json_http_server<F>(handler: F) -> (SocketAddr, Arc<Mutex<Vec<RecordedHttpReq>>>)
where
    F: Fn(&RecordedHttpReq, usize) -> (u16, Value) + Send + Sync + 'static,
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
            let rec = Arc::clone(&recorded_clone);
            let h = Arc::clone(&handler);
            let cnt = Arc::clone(&counter);
            tokio::spawn(async move {
                while let Some(req) = read_http_request(&mut socket).await {
                    let idx = {
                        let mut guard = cnt.lock().expect("lock counter");
                        let cur = *guard;
                        *guard += 1;
                        cur
                    };
                    rec.lock().expect("lock rec").push(req.clone());
                    let (status, body_val) = h(&req, idx);
                    let body = body_val.to_string();
                    let reason = if status == 200 { "OK" } else { "ERR" };
                    let mut raw = String::new();
                    let _ = write!(
                        raw,
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                        body.len()
                    );
                    if socket.write_all(raw.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, recorded)
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> Option<RecordedHttpReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.lines();
    let request_line = lines.next()?;
    let path = request_line.split_whitespace().nth(1)?.to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    while buf.len() < header_end + content_len {
        let n = socket.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len]).to_string();
    Some(RecordedHttpReq { path, body })
}

async fn spawn_dexter_ws_server(reply: Value) -> (SocketAddr, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws loopback");
    let addr = listener.local_addr().expect("ws addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&recorded);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rec = Arc::clone(&rec_clone);
            let reply_msg = reply.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                if let Some(Ok(WsMessage::Text(txt))) = ws.next().await {
                    if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                        rec.lock().expect("ws rec").push(val);
                    }
                    let _ = ws.send(WsMessage::Text(reply_msg.to_string().into())).await;
                    let _ = ws.close(None).await;
                }
            });
        }
    });

    (addr, recorded)
}

#[tokio::test]
async fn dexter_http_parses_4_step_action_chunk_and_serves_unchanged_frames_from_sha256_lru_cache()
{
    let (addr, recorded) = spawn_json_http_server(|_req, _idx| {
        (
            200,
            json!({
                "x": 0.5,
                "y": 0.25,
                "confidence": 0.96,
                "action_chunk": [
                    { "action": "move", "x": 0.45, "y": 0.25, "duration_ms": 20 },
                    { "action": "move", "x": 0.50, "y": 0.25, "duration_ms": 20 },
                    { "action": "click", "x": 0.50, "y": 0.25, "duration_ms": 30 },
                    { "action": "wait", "x": 0.50, "y": 0.25, "duration_ms": 40 }
                ]
            }),
        )
    })
    .await;

    let client = DexterVlaClient::new(format!("http://{addr}")).expect("dexter http");
    assert_eq!(client.transport_kind(), DexterTransport::Http);

    let req = GroundRequest::new(vec![10, 20, 30, 40], 1920, 1080, "Click Play button")
        .with_fovea_region(Rect {
            x: 800,
            y: 200,
            width: 300,
            height: 150,
        });

    // First call hits HTTP backend and populates SHA-256 frame+fovea LRU cache.
    let first = client.ground(&req).await.expect("first ground");
    assert!(!first.cache_hit);
    assert_eq!(first.point, Point { x: 960, y: 270 });
    assert_eq!(first.action_chunk.len(), 4);
    assert_eq!(first.action_chunk[0].kind, MotorStepKind::Move);
    assert_eq!(first.action_chunk[2].kind, MotorStepKind::Click);
    assert_eq!(recorded.lock().expect("rec").len(), 1);
    assert_eq!(recorded.lock().expect("rec")[0].path, "/v1/motor/act");

    // Second identical frame + fovea + prompt hits SHA-256 cache (`0 ms`, ZERO extra HTTP calls!).
    let second = client.ground(&req).await.expect("cached ground");
    assert!(second.cache_hit);
    assert_eq!(second.point, first.point);
    assert_eq!(second.action_chunk.len(), 4);
    assert_eq!(client.cache().hits(), 1);
    assert_eq!(
        recorded.lock().expect("rec").len(),
        1,
        "unchanged frame must NOT hit network"
    );

    // Changing fovea or frame bytes invalidates cache key and hits backend again.
    let changed_req = GroundRequest::new(vec![99, 88, 77, 66], 1920, 1080, "Click Play button");
    let third = client.ground(&changed_req).await.expect("third ground");
    assert!(!third.cache_hit);
    assert_eq!(recorded.lock().expect("rec").len(), 2);
}

#[tokio::test]
async fn dexter_websocket_transport_grounds_and_caches() {
    let (addr, recorded) = spawn_dexter_ws_server(json!({
        "x": 250,
        "y": 500,
        "confidence": 0.94,
        "action_chunk": [
            { "action": "move", "x": 240, "y": 500, "duration_ms": 15 },
            { "action": "click", "x": 250, "y": 500, "duration_ms": 25 },
            { "action": "double_click", "x": 250, "y": 500, "duration_ms": 25 },
            { "action": "wait", "x": 250, "y": 500, "duration_ms": 50 }
        ]
    }))
    .await;

    let client = DexterVlaClient::new(format!("ws://{addr}/motor")).expect("dexter ws");
    assert_eq!(client.transport_kind(), DexterTransport::WebSocket);

    let req = GroundRequest::new(vec![1, 2, 3, 4], 1000, 1000, "Double click canvas unit");
    let res = client.ground(&req).await.expect("ws ground");
    assert_eq!(res.point, Point { x: 250, y: 500 });
    assert_eq!(res.action_chunk.len(), 4);
    assert_eq!(res.action_chunk[2].kind, MotorStepKind::DoubleClick);
    assert_eq!(recorded.lock().expect("ws rec").len(), 1);
    assert_eq!(recorded.lock().expect("ws rec")[0]["chunk_size"], 4);

    // Cached repeat does not re-open WebSocket.
    let cached = client.ground(&req).await.expect("ws cached");
    assert!(cached.cache_hit);
    assert_eq!(recorded.lock().expect("ws rec").len(), 1);
}

#[tokio::test]
async fn openai_compat_vla_runs_2_pass_coarse_to_fine_2x_crop_zoom_for_small_controls() {
    // 1000x1000 frame with a tiny 20x20 icon (<3% display area -> 0.04% area!) at (760, 260).
    // Pass 1 predicts coarse center (750, 250) and small box_2d [240, 740, 260, 760].
    // 2x zoom crop centered at (750, 250) on 1000x1000 is 500x500 at origin (500, 0).
    // Pass 2 refines inside that 500x500 crop to normalized (520, 520):
    //   final_x = 500 + (520 * 500 / 1000) = 760
    //   final_y = 0   + (520 * 500 / 1000) = 260!
    let (addr, recorded) = spawn_json_http_server(|_req, idx| {
        if idx == 0 {
            (
                200,
                json!({
                    "choices": [{
                        "message": { "content": r#"{"x": 750, "y": 250, "box_2d": [240, 740, 260, 760]}"# },
                        "logprobs": {
                            "content": [
                                { "token": "750", "logprob": -0.02, "top_logprobs": [
                                    { "token": "750", "logprob": -0.02 },
                                    { "token": "752", "logprob": -4.0 }
                                ]},
                                { "token": "250", "logprob": -0.02, "top_logprobs": [
                                    { "token": "250", "logprob": -0.02 },
                                    { "token": "251", "logprob": -4.0 }
                                ]}
                            ]
                        }
                    }]
                }),
            )
        } else {
            (
                200,
                json!({
                    "choices": [{
                        "message": { "content": "<point>520 520</point>" },
                        "logprobs": {
                            "content": [
                                { "token": "520", "logprob": -0.01, "top_logprobs": [
                                    { "token": "520", "logprob": -0.01 },
                                    { "token": "521", "logprob": -4.2 }
                                ]},
                                { "token": "520", "logprob": -0.01, "top_logprobs": [
                                    { "token": "520", "logprob": -0.01 },
                                    { "token": "519", "logprob": -4.2 }
                                ]}
                            ]
                        }
                    }]
                }),
            )
        }
    })
    .await;

    let grounder =
        OpenAiCompatVlaGrounder::preset(format!("http://{addr}/v1"), VlaModelFamily::Qwen3Vl)
            .expect("qwen3-vl preset");

    let req = GroundRequest::new(vec![0u8; 64], 1000, 1000, "Click tiny mute icon")
        .with_encoding(FrameEncoding::Jpeg)
        .with_crop_callback(std::sync::Arc::new(|bytes: &[u8], _crop| {
            Some(bytes.to_vec())
        }));
    let res = grounder.ground(&req).await.expect("2-pass zoom ground");

    assert!(
        res.zoom_pass_used,
        "small <3% control must trigger 2-pass 2x zoom when crop_callback is provided"
    );
    assert_eq!(
        res.zoom_crop_rect,
        Some(Rect {
            x: 500,
            y: 0,
            width: 500,
            height: 500
        })
    );
    assert_eq!(res.point, Point { x: 760, y: 260 });

    let captured = recorded.lock().expect("captured");
    assert_eq!(
        captured.len(),
        2,
        "must execute coarse pass + fine zoomed pass"
    );
    let pass2_body: Value = serde_json::from_str(&captured[1].body).expect("pass2 json");
    assert!(
        pass2_body.get("symbiosis_crop_rect").is_none(),
        "non-standard symbiosis_crop_rect must not be sent to OpenAI-compat servers"
    );
}

#[tokio::test]
async fn openai_compat_vla_rejects_high_coordinate_spread_uncertainty_from_top_logprobs() {
    let (addr, _) = spawn_json_http_server(|_req, _idx| {
        (
            200,
            json!({
                "choices": [{
                    "message": { "content": r#"{"x": 200, "y": 300}"# },
                    "logprobs": {
                        "content": [
                            { "token": "200", "logprob": -0.69, "top_logprobs": [
                                { "token": "200", "logprob": -0.69 },
                                { "token": "820", "logprob": -0.71 }
                            ]},
                            { "token": "300", "logprob": -0.69, "top_logprobs": [
                                { "token": "300", "logprob": -0.69 },
                                { "token": "760", "logprob": -0.72 }
                            ]}
                        ]
                    }
                }]
            }),
        )
    })
    .await;

    let grounder =
        OpenAiCompatVlaGrounder::preset(format!("http://{addr}/v1"), VlaModelFamily::Holo31_08B)
            .expect("holo preset")
            .with_max_coordinate_spread_px(40.0);

    let req = GroundRequest::new(vec![1, 2, 3], 1920, 1080, "Click Save");
    let err = grounder
        .ground(&req)
        .await
        .expect_err("high coordinate_spread must be rejected");
    assert!(matches!(err, VlaError::UncertainCoordinates { .. }));
}

#[tokio::test]
async fn openai_compat_vla_enforces_label_contradiction_guard_against_ax_ocr() {
    let (addr, _) = spawn_json_http_server(|_req, _idx| {
        (
            200,
            json!({
                "choices": [{
                    // Model mistakenly predicts (300, 220) which lands on "Don't Allow"!
                    "message": { "content": "click(start_box='(300, 220)')" }
                }]
            }),
        )
    })
    .await;

    let grounder =
        OpenAiCompatVlaGrounder::preset(format!("http://{addr}/v1"), VlaModelFamily::UiTars15_7B)
            .expect("ui-tars preset")
            .with_two_pass_zoom(false);

    let candidates = vec![
        ControlNode {
            id: "allow".to_owned(),
            role: ControlRole::Button,
            label: "Allow".to_owned(),
            bounds: Rect {
                x: 100,
                y: 200,
                width: 100,
                height: 40,
            },
            enabled: true,
            focused: false,
            is_password: false,
            window_id: "w-perm".to_owned(),
        },
        ControlNode {
            id: "dont-allow".to_owned(),
            role: ControlRole::Button,
            label: "Don't Allow".to_owned(),
            bounds: Rect {
                x: 250,
                y: 200,
                width: 120,
                height: 40,
            },
            enabled: true,
            focused: false,
            is_password: false,
            window_id: "w-perm".to_owned(),
        },
    ];

    let req = GroundRequest::new(vec![0u8; 8], 1000, 1000, "Click Allow")
        .with_expected_label("Allow")
        .with_ax_ocr_candidates(candidates);

    let err = grounder
        .ground(&req)
        .await
        .expect_err("Allow vs Don't Allow contradiction must be blocked");
    assert!(matches!(
        err,
        VlaError::LabelContradiction {
            ref expected,
            ref observed,
            ..
        } if expected == "Allow" && observed == "Don't Allow"
    ));

    // Also verify standalone LabelContradictionGuard for Delete vs Cancel.
    let guard = LabelContradictionGuard::new();
    let delete_node = vec![ControlNode {
        id: "del".to_owned(),
        role: ControlRole::Button,
        label: "Delete Permanently".to_owned(),
        bounds: Rect {
            x: 400,
            y: 300,
            width: 140,
            height: 40,
        },
        enabled: true,
        focused: false,
        is_password: false,
        window_id: "w-confirm".to_owned(),
    }];
    assert!(matches!(
        guard.verify("Cancel", Point { x: 450, y: 320 }, &delete_node),
        Err(VlaError::LabelContradiction { .. })
    ));
}

struct StaticPointGrounder {
    name: &'static str,
    point: Point,
    confidence: f32,
}

#[async_trait]
impl VisualGrounder for StaticPointGrounder {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn ground(&self, _request: &GroundRequest) -> Result<GroundResult, VlaError> {
        Ok(GroundResult {
            point: self.point,
            bounds: None,
            confidence: self.confidence,
            coordinate_spread_px: None,
            action_chunk: vec![],
            zoom_pass_used: false,
            zoom_crop_rect: None,
            cache_hit: false,
            grounder_name: self.name.to_owned(),
            agreement: None,
        })
    }
}

#[tokio::test]
async fn ensemble_grounder_fuses_consensus_flags_over_64px_divergence_and_supports_referee() {
    let req = GroundRequest::new(vec![0u8; 4], 1920, 1080, "Click Submit");

    // 1. Agreement within <= 64 px (distance = 10 px).
    let agreed_ensemble = EnsembleGrounder::new(
        Arc::new(StaticPointGrounder {
            name: "deixis-0.8b",
            point: Point { x: 500, y: 400 },
            confidence: 0.9,
        }),
        Arc::new(StaticPointGrounder {
            name: "qwen3-vl",
            point: Point { x: 510, y: 400 },
            confidence: 0.9,
        }),
    );
    let agreed = agreed_ensemble.ground(&req).await.expect("consensus");
    assert_eq!(agreed.point, Point { x: 505, y: 400 });
    assert!(agreed.agreement.as_ref().expect("agreement").agreed);

    // 2. Divergence > 64 px (distance = 150 px) WITHOUT referee -> flags disagreement!
    let divergent_ensemble = EnsembleGrounder::new(
        Arc::new(StaticPointGrounder {
            name: "deixis-0.8b",
            point: Point { x: 500, y: 400 },
            confidence: 0.9,
        }),
        Arc::new(StaticPointGrounder {
            name: "qwen3-vl",
            point: Point { x: 650, y: 400 },
            confidence: 0.9,
        }),
    );
    let detailed = divergent_ensemble
        .ground_detailed(&req)
        .await
        .expect("detailed outcome");
    assert!(matches!(
        detailed,
        EnsembleOutcome::Disagreement { distance_px, .. } if distance_px > 64.0
    ));
    let err = divergent_ensemble
        .ground(&req)
        .await
        .expect_err("divergence > 64 px must fail closed");
    assert!(matches!(
        err,
        VlaError::GrounderDisagreement { distance_px, .. } if distance_px > 64.0
    ));

    // 3. Divergence > 64 px WITH referee agreeing with secondary -> referee resolves tie!
    let arbitrated_ensemble = divergent_ensemble.with_referee(Arc::new(StaticPointGrounder {
        name: "swooplet-omni-2b-referee",
        point: Point { x: 658, y: 404 },
        confidence: 0.95,
    }));
    let resolved = arbitrated_ensemble
        .ground(&req)
        .await
        .expect("referee resolved");
    assert!((resolved.point.x - 654).abs() <= 2);
    assert_eq!(
        resolved.agreement.as_ref().unwrap().referee_used.as_deref(),
        Some("swooplet-omni-2b-referee")
    );
}

#[test]
fn presets_cover_all_five_local_vla_families() {
    for family in [
        VlaModelFamily::Holo31_08B,
        VlaModelFamily::Deixis08B,
        VlaModelFamily::Deixis4B,
        VlaModelFamily::SwoopletOmni2B,
        VlaModelFamily::UiTars15_7B,
        VlaModelFamily::Qwen3Vl,
    ] {
        let g = OpenAiCompatVlaGrounder::preset("http://127.0.0.1:11434/v1", family)
            .expect("preset builds");
        assert_eq!(g.family(), family);
        assert_ne!(g.name(), "");
    }
}
