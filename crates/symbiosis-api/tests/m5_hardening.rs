//! Milestone 5 Track B security & runtime hardening tests for `symbiosis-api`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use http::{Method, Request as HttpRequest, StatusCode, header};
use symbiosis_api::{
    ApiState, BrokerRuntimeState, LiveExecutionHook, LocalOriginGuard, McpAgentKind,
    McpConnectRequest, ProvidersResponse, ReplayResponse, SaveSecretResponse,
    SessionCommandRequest, SessionCommandResponse, StatusResponse, SymbiosisConfig,
    apply_mcp_config_merge, build_loopback_router, generate_mcp_connect_response,
};
use symbiosis_os::{FakeDesktop, SecretStore, host_capabilities};
use symbiosis_policy::SecretString;
use symbiosis_protocol::{Mode, RiskTier};
use tower::ServiceExt;
use uuid::Uuid;

const BEARER: &str = "m5-api-hardening-test-bearer-token-256bit";

fn req(
    method: Method,
    uri: &str,
    origin: Option<&str>,
    body: Option<serde_json::Value>,
) -> HttpRequest<Body> {
    let mut b = HttpRequest::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:47777")
        .header(header::AUTHORIZATION, format!("Bearer {BEARER}"));
    if let Some(orig) = origin {
        b = b.header(header::ORIGIN, orig);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).expect("ser"))
        }
        None => Body::empty(),
    };
    b.body(body).expect("req")
}

#[tokio::test]
async fn origin_guard_rejects_arbitrary_localhost_ports_and_invalid_host_ports() {
    let runtime = Arc::new(BrokerRuntimeState::new(
        Mode::ConfirmRisky,
        &host_capabilities(),
        None,
    ));
    let guard = LocalOriginGuard::new(SecretString::new(BEARER))
        .with_allowed_origin("http://127.0.0.1:1420");
    let app = build_loopback_router(Arc::new(ApiState::with_runtime(guard, runtime)));

    // Arbitrary localhost dev port (e.g. malicious local webpage on :3000) MUST be rejected!
    let bad_origin = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/v1/status",
            Some("http://localhost:3000"),
            None,
        ))
        .await
        .expect("resp");
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // Explicit allowlisted origin and tauri://localhost MUST succeed.
    let ok_tauri = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/v1/status",
            Some("tauri://localhost"),
            None,
        ))
        .await
        .expect("resp");
    assert_eq!(ok_tauri.status(), StatusCode::OK);

    let ok_explicit = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/v1/status",
            Some("http://127.0.0.1:1420"),
            None,
        ))
        .await
        .expect("resp");
    assert_eq!(ok_explicit.status(), StatusCode::OK);

    // Invalid Host port 0 or out-of-range u16 MUST be rejected!
    let bad_port_zero = HttpRequest::builder()
        .method(Method::GET)
        .uri("/v1/status")
        .header(header::HOST, "127.0.0.1:0")
        .header(header::AUTHORIZATION, format!("Bearer {BEARER}"))
        .body(Body::empty())
        .expect("req");
    let res_zero = app.clone().oneshot(bad_port_zero).await.expect("resp");
    assert_eq!(res_zero.status(), StatusCode::FORBIDDEN);

    let bad_port_overflow = HttpRequest::builder()
        .method(Method::GET)
        .uri("/v1/status")
        .header(header::HOST, "localhost:70000")
        .header(header::AUTHORIZATION, format!("Bearer {BEARER}"))
        .body(Body::empty())
        .expect("req");
    let res_over = app.oneshot(bad_port_overflow).await.expect("resp");
    assert_eq!(res_over.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn fresh_runtime_starts_with_empty_replay_and_zero_spend_and_honest_memory_vault() {
    let runtime = Arc::new(BrokerRuntimeState::new(
        Mode::ConfirmRisky,
        &host_capabilities(),
        None,
    ));
    let app = build_loopback_router(Arc::new(ApiState::with_runtime(
        LocalOriginGuard::new(SecretString::new(BEARER)),
        Arc::clone(&runtime),
    )));

    let replay_resp = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/v1/replay",
            Some("tauri://localhost"),
            None,
        ))
        .await
        .expect("replay");
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay: ReplayResponse =
        serde_json::from_slice(&to_bytes(replay_resp.into_body(), 65_536).await.expect("b"))
            .expect("json");
    assert!(
        replay.steps.is_empty(),
        "fresh broker must not fabricate demo replay rows"
    );

    let status_resp = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/v1/status",
            Some("tauri://localhost"),
            None,
        ))
        .await
        .expect("status");
    let status: StatusResponse =
        serde_json::from_slice(&to_bytes(status_resp.into_body(), 65_536).await.expect("b"))
            .expect("json");
    assert_eq!(status.spend.prompt_tokens, 0);
    assert_eq!(status.spend.completion_tokens, 0);
    assert!(status.spend.estimated_usd.abs() < f64::EPSILON);

    // Without OS SecretStore wired, POST /v1/secrets must honestly report session_memory_vault
    // and mask_secret_hint must NOT leak the trailing 4 characters!
    let secret_resp = app
        .oneshot(req(
            Method::POST,
            "/v1/secrets",
            Some("tauri://localhost"),
            Some(serde_json::json!({
                "provider": "gemini",
                "api_key": "AIzaSySecretTail9876"
            })),
        ))
        .await
        .expect("save secret");
    assert_eq!(secret_resp.status(), StatusCode::OK);
    let saved: SaveSecretResponse =
        serde_json::from_slice(&to_bytes(secret_resp.into_body(), 65_536).await.expect("b"))
            .expect("json");
    assert_eq!(saved.storage, "session_memory_vault");
    assert!(
        !saved.masked_hint.contains("9876"),
        "masked_hint must not leak trailing secret chars: {}",
        saved.masked_hint
    );
}

struct CountingHook {
    provider_changes: AtomicUsize,
    commands_routed: AtomicUsize,
}

#[async_trait]
impl LiveExecutionHook for CountingHook {
    async fn on_provider_changed(&self, _config: &SymbiosisConfig) {
        self.provider_changes.fetch_add(1, Ordering::SeqCst);
    }

    async fn on_execute_command(
        &self,
        req: &SessionCommandRequest,
    ) -> Option<SessionCommandResponse> {
        self.commands_routed.fetch_add(1, Ordering::SeqCst);
        Some(SessionCommandResponse {
            action_id: "hook-cmd-1".to_owned(),
            risk_tier: RiskTier::Standard,
            allowed: true,
            requires_human_approval: false,
            executed: true,
            verdict: format!("Routed via hook: {}", req.text),
            reasons: vec![],
        })
    }
}

#[tokio::test]
async fn put_providers_validates_persists_triggers_reload_and_get_providers_checks_secret_store() {
    let temp_dir = std::env::temp_dir().join(format!("symbiosis-api-prov-{}", Uuid::new_v4()));
    let runtime = Arc::new(BrokerRuntimeState::new(
        Mode::ConfirmRisky,
        &host_capabilities(),
        Some(temp_dir.clone()),
    ));
    let store = Arc::new(FakeDesktop::default());
    store
        .put_secret(
            "provider.anthropic.api_key",
            "sk-ant-persisted-across-restart",
        )
        .await
        .expect("put secret");
    runtime.set_secret_store(store);

    let hook = Arc::new(CountingHook {
        provider_changes: AtomicUsize::new(0),
        commands_routed: AtomicUsize::new(0),
    });
    runtime.set_execution_hook(Arc::clone(&hook) as Arc<dyn LiveExecutionHook>);

    let app = build_loopback_router(Arc::new(ApiState::with_runtime(
        LocalOriginGuard::new(SecretString::new(BEARER)),
        Arc::clone(&runtime),
    )));

    // 1. GET /v1/providers probes OS SecretStore so persisted secrets show has_api_key = true.
    let get_resp = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/v1/providers",
            Some("tauri://localhost"),
            None,
        ))
        .await
        .expect("get providers");
    assert_eq!(get_resp.status(), StatusCode::OK);
    let provs: ProvidersResponse =
        serde_json::from_slice(&to_bytes(get_resp.into_body(), 65_536).await.expect("b"))
            .expect("json");
    let anthropic = provs
        .providers
        .iter()
        .find(|p| p.profile.kind == symbiosis_providers::ProviderKind::Anthropic)
        .expect("anthropic entry");
    assert!(
        anthropic.api_key_configured,
        "GET /v1/providers must report api_key_configured=true for OS SecretStore entries"
    );

    // 2. PUT /v1/providers rejects embedded credentials in base_url.
    let bad_put = app
        .clone()
        .oneshot(req(
            Method::PUT,
            "/v1/providers",
            Some("tauri://localhost"),
            Some(serde_json::json!({
                "provider_updates": [{
                    "kind": "open_ai",
                    "base_url": "https://user:pass@api.openai.com/v1"
                }]
            })),
        ))
        .await
        .expect("bad put");
    assert_eq!(bad_put.status(), StatusCode::BAD_REQUEST);

    // 3. Valid PUT /v1/providers updates config.toml and invokes on_provider_changed.
    let good_put = app
        .clone()
        .oneshot(req(
            Method::PUT,
            "/v1/providers",
            Some("tauri://localhost"),
            Some(serde_json::json!({
                "active_planner": "gemini",
                "provider_updates": [{
                    "kind": "gemini",
                    "default_model": "gemini-2.5-flash",
                    "enabled": true
                }]
            })),
        ))
        .await
        .expect("good put");
    assert_eq!(good_put.status(), StatusCode::OK);
    assert_eq!(hook.provider_changes.load(Ordering::SeqCst), 1);
    assert!(temp_dir.join("config.toml").exists());

    // 4. POST /v1/session/command routes through LiveExecutionHook.
    let cmd_resp = app
        .oneshot(req(
            Method::POST,
            "/v1/session/command",
            Some("tauri://localhost"),
            Some(serde_json::json!({ "text": "scroll down" })),
        ))
        .await
        .expect("cmd");
    assert_eq!(cmd_resp.status(), StatusCode::OK);
    assert_eq!(hook.commands_routed.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn mcp_connect_codex_toml_safely_escapes_special_characters() {
    let temp_dir = std::env::temp_dir().join(format!("symbiosis-toml-esc-{}", Uuid::new_v4()));
    let json_path = temp_dir.join("mcp.json");

    // Path containing quotes, backslashes, and control chars must produce valid escaped TOML and JSON.
    let resp = generate_mcp_connect_response(&McpConnectRequest {
        agent: McpAgentKind::Codex,
        binary_path: Some("C:\\Program Files\\Symbiosis \"Agent\"\\symbiosis.exe\n".to_owned()),
        fake_desktop: false,
    });
    let raw_toml = resp
        .toml_alternative
        .as_deref()
        .expect("Codex must emit toml_alternative");
    let parsed: toml::Value = toml::from_str(raw_toml).expect("Codex TOML must parse cleanly");
    assert_eq!(
        parsed["mcp_servers"]["symbiosis"]["command"].as_str(),
        Some(r#"C:\Program Files\Symbiosis "Agent"\symbiosis.exe"#)
    );

    apply_mcp_config_merge(&json_path, &resp.snippet).expect("apply json merge");
    let merged_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_path).expect("read json"))
            .expect("valid merged JSON");
    assert_eq!(
        merged_json["mcpServers"]["symbiosis"]["command"].as_str(),
        Some(r#"C:\Program Files\Symbiosis "Agent"\symbiosis.exe"#)
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
