//! Loopback HTTP/REST + WebSocket + SSE router protected by [`LocalOriginGuard`] and
//! constant-time Bearer token authentication.

pub mod config;
pub mod logs;
pub mod mcp_connect;
pub mod models;
pub mod store;

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::DefaultBodyLimit;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use futures_util::stream;
use subtle::ConstantTimeEq;
use symbiosis_os::OsCapabilities;
use symbiosis_policy::SecretString;
use symbiosis_protocol::{Mode, PROTOCOL_VERSION, ThemeSpec};
use thiserror::Error;
use tokio::sync::broadcast::error::RecvError;

pub use config::{
    CliBridgePreset, CliBridgeSettings, ConfigError, ConfigResponse, ConfigSecretStatus,
    DeciderConfig, DeciderKind, GrounderBackendKind, GrounderConfig, ProviderConfig,
    SymbiosisConfig, VoiceConfig, VoiceInputMode, VoiceMode, default_env_var_for_provider,
    default_excluded_apps, default_secret_key_for_provider, looks_like_plaintext_secret,
    parse_provider_preset,
};
pub use logs::{
    MAX_IN_MEMORY_LOG_ENTRIES, MAX_SESSION_LOG_BYTES, SessionLogEntry, SessionLogStore,
    SessionLogsResponse, format_iso_utc_ms, redact_log_message,
};
pub use mcp_connect::{
    McpAgentKind, McpConnectRequest, McpConnectResponse, apply_mcp_config_merge,
    generate_mcp_connect_response, merge_json_config_preserving_bom,
};
pub use models::{
    AccountsResponse, ApprovalAttestRequest, ApprovalAttestResponse, BridgeDiscovery,
    BrokerStreamEvent, CapabilitiesView, CliBridgeConfigView, CreateWorkflowRequest,
    DoctorResponse, GrounderStatusResponse, GrounderTestRequest, GrounderTestResponse,
    LatencyBreakdown, MicTestResponse, PendingApprovalView, PendingApprovalsResponse,
    ProviderPatch, ProviderView, ProvidersResponse, ReplayResponse, ReplayStep, SafetyResponse,
    SaveSecretRequest, SaveSecretResponse, SelectAccountRequest, SelectAccountResponse,
    SessionCommandRequest, SessionCommandResponse, SessionSpend, StatusResponse, StopResponse,
    System1DeciderTier, TestApprovalRequest, TestApprovalResponse, TestMicRequest,
    UpdateGrounderRequest, UpdateProvidersRequest, UpdateSafetyRequest, UpdateVoiceModeRequest,
    VoiceDevicesResponse, VoiceInputDeviceView, VoiceReadinessSnapshot, VoiceState,
    VoiceStatusResponse, VoiceTranscriptRequest, VoiceTranscriptResponse, WorkflowDefinition,
};
pub use store::{
    BrokerRuntimeState, LiveExecutionHook, probe_ollama_loopback, sanitize_assistant_transcript,
};

/// Security rejection reasons from [`LocalOriginGuard`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GuardError {
    #[error("missing Host header")]
    MissingHost,
    #[error("DNS rebinding / non-loopback Host header rejected: '{0}'")]
    InvalidHost(String),
    #[error("cross-site Sec-Fetch-Site header rejected: '{0}'")]
    CrossSiteFetch(String),
    #[error("untrusted browser Origin header rejected: '{0}'")]
    UntrustedOrigin(String),
    #[error("missing or invalid Bearer token")]
    Unauthorized,
}

/// Validates HTTP, SSE, and WebSocket requests against browser drive-by CSRF, CSWSH,
/// and DNS rebinding attacks while enforcing constant-time Bearer authentication.
#[derive(Debug, Clone)]
pub struct LocalOriginGuard {
    bearer_token: SecretString,
    allowed_origins: BTreeSet<String>,
}

impl LocalOriginGuard {
    pub fn new(bearer_token: SecretString) -> Self {
        let allowed_origins = [
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
            "http://127.0.0.1:1420",
            "http://localhost:1420",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        Self {
            bearer_token,
            allowed_origins,
        }
    }

    #[must_use]
    pub fn with_allowed_origin(mut self, origin: impl Into<String>) -> Self {
        self.allowed_origins.insert(origin.into());
        self
    }

    /// Validates `Host`, `Origin`, and `Sec-Fetch-Site` without requiring Bearer auth
    /// (used for public minimal `GET /v1/health` and verified local CORS preflights).
    pub fn verify_origin_and_host(&self, headers: &HeaderMap) -> Result<(), GuardError> {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .ok_or(GuardError::MissingHost)?;
        if !is_loopback_host(host) {
            return Err(GuardError::InvalidHost(host.to_owned()));
        }

        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            if !self.is_allowed_origin(origin) {
                return Err(GuardError::UntrustedOrigin(origin.to_owned()));
            }
            // Origin is explicitly in our strict desktop loopback allowlist (e.g.
            // `tauri://localhost`, `http://tauri.localhost`, `http://127.0.0.1:1420`).
            // WebViews legitimately emit `Sec-Fetch-Site: cross-site` for `tauri://localhost`
            // -> `http://127.0.0.1:<port>`, while non-OPTIONS protected routes still enforce
            // constant-time Bearer token auth.
            return Ok(());
        }

        if let Some(fetch_site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
            && fetch_site.eq_ignore_ascii_case("cross-site")
        {
            return Err(GuardError::CrossSiteFetch(fetch_site.to_owned()));
        }

        Ok(())
    }

    /// Validates `Host`, `Sec-Fetch-Site`, `Origin`, and `Authorization: Bearer <token>`.
    pub fn verify_headers(&self, headers: &HeaderMap) -> Result<(), GuardError> {
        self.verify_origin_and_host(headers)?;

        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(GuardError::Unauthorized)?;

        if !constant_time_eq_str(auth, self.bearer_token.expose()) {
            return Err(GuardError::Unauthorized);
        }

        Ok(())
    }

    pub fn is_allowed_origin(&self, origin: &str) -> bool {
        if origin.eq_ignore_ascii_case("null") {
            return false;
        }
        self.allowed_origins.contains(origin)
    }
}

fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim().to_ascii_lowercase();
    if matches!(normalized.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return true;
    }
    for prefix in ["127.0.0.1:", "localhost:", "[::1]:"] {
        if let Some(port) = normalized.strip_prefix(prefix)
            && port.parse::<u16>().is_ok_and(|p| p > 0)
        {
            return true;
        }
    }
    false
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    a_bytes.len() == b_bytes.len() && bool::from(a_bytes.ct_eq(b_bytes))
}

/// Shared state for the loopback HTTP/WebSocket/SSE API.
#[derive(Debug, Clone)]
pub struct ApiState {
    pub guard: LocalOriginGuard,
    pub runtime: Arc<BrokerRuntimeState>,
}

impl ApiState {
    pub fn new(guard: LocalOriginGuard, mode: Mode) -> Self {
        Self {
            guard,
            runtime: Arc::new(BrokerRuntimeState::with_host_defaults(mode)),
        }
    }

    pub fn with_runtime(guard: LocalOriginGuard, runtime: Arc<BrokerRuntimeState>) -> Self {
        Self { guard, runtime }
    }

    pub fn with_config_dir(
        guard: LocalOriginGuard,
        mode: Mode,
        capabilities: &OsCapabilities,
        config_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            guard,
            runtime: Arc::new(BrokerRuntimeState::new(mode, capabilities, config_dir)),
        }
    }
}

/// Builds the authenticated loopback Axum router (must only ever bind to `127.0.0.1`).
pub fn build_loopback_router(state: Arc<ApiState>) -> Router {
    let public_routes = Router::new()
        .route("/v1/health", get(health_handler))
        .route("/health", get(health_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            origin_only_middleware,
        ));

    let protected_routes = Router::new()
        .route("/v1/status", get(status_handler))
        .route(
            "/v1/config",
            get(get_config_handler).put(put_config_handler),
        )
        .route("/v1/doctor", get(get_doctor_handler))
        .route("/v1/mcp/connect", post(post_mcp_connect_handler))
        .route("/v1/theme", get(get_theme_handler).put(put_theme_handler))
        .route(
            "/v1/providers",
            get(get_providers_handler).put(put_providers_handler),
        )
        .route(
            "/v1/grounder",
            get(get_grounder_handler).put(put_grounder_handler),
        )
        .route("/v1/grounder/test", post(post_grounder_test_handler))
        .route("/v1/accounts", get(get_accounts_handler))
        .route("/v1/accounts/select", put(put_accounts_select_handler))
        .route("/v1/secrets", post(post_secrets_handler))
        .route(
            "/v1/safety",
            get(get_safety_handler).put(put_safety_handler),
        )
        .route("/v1/voice/status", get(get_voice_status_handler))
        .route("/v1/voice/devices", get(get_voice_devices_handler))
        .route("/v1/voice/test-mic", post(post_voice_test_mic_handler))
        .route("/v1/voice/mode", put(put_voice_mode_handler))
        .route("/v1/voice/start", post(post_voice_start_handler))
        .route("/v1/voice/stop", post(post_voice_stop_handler))
        .route("/v1/voice/transcript", post(post_voice_transcript_handler))
        .route("/v1/replay", get(replay_handler))
        .route("/v1/logs", get(get_logs_handler))
        .route(
            "/v1/workflows",
            get(get_workflows_handler).post(post_workflows_handler),
        )
        .route(
            "/v1/approvals/pending",
            get(get_pending_approvals_handler).post(forbid_api_approval_handler),
        )
        .route("/v1/approvals/attest", post(post_approvals_attest_handler))
        .route("/v1/approvals/test", post(post_approvals_test_handler))
        .route("/v1/approvals/{*rest}", any(forbid_api_approval_handler))
        .route("/v1/session/command", post(post_command_handler))
        .route("/v1/session/stop", post(post_stop_handler))
        .route("/v1/events", get(events_handler))
        .route("/v1/events/ws", get(events_ws_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            guard_middleware,
        ));

    public_routes
        .merge(protected_routes)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            cors_preflight_middleware,
        ))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(state)
}

async fn cors_preflight_middleware(
    State(state): State<Arc<ApiState>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::OPTIONS {
        let origin = request
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        return match state.guard.verify_origin_and_host(request.headers()) {
            Ok(()) => {
                let mut resp = StatusCode::NO_CONTENT.into_response();
                attach_local_cors_headers(&mut resp, origin.as_deref());
                resp
            }
            Err(err) => (StatusCode::FORBIDDEN, err.to_string()).into_response(),
        };
    }

    next.run(request).await
}

async fn origin_only_middleware(
    State(state): State<Arc<ApiState>>,
    request: Request,
    next: Next,
) -> Response {
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Err(err) = state.guard.verify_origin_and_host(request.headers()) {
        return (StatusCode::FORBIDDEN, err.to_string()).into_response();
    }
    let mut resp = next.run(request).await;
    attach_local_cors_headers(&mut resp, origin.as_deref());
    resp
}

async fn guard_middleware(
    State(state): State<Arc<ApiState>>,
    request: Request,
    next: Next,
) -> Response {
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    match state.guard.verify_headers(request.headers()) {
        Ok(()) => {
            let mut resp = next.run(request).await;
            attach_local_cors_headers(&mut resp, origin.as_deref());
            resp
        }
        Err(GuardError::Unauthorized) => {
            let mut resp = (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
            attach_local_cors_headers(&mut resp, origin.as_deref());
            resp
        }
        Err(err) => (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    }
}

fn attach_local_cors_headers(resp: &mut Response, verified_origin: Option<&str>) {
    if let Some(origin) = verified_origin
        && let Ok(val) = HeaderValue::from_str(origin)
    {
        let headers = resp.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type, Accept"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
    }
}

async fn health_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "service": "symbiosis-broker",
        "protocol_version": PROTOCOL_VERSION
    }))
}

async fn status_handler(State(state): State<Arc<ApiState>>) -> Json<StatusResponse> {
    Json(state.runtime.status())
}

async fn get_config_handler(State(state): State<Arc<ApiState>>) -> Json<ConfigResponse> {
    Json(state.runtime.config())
}

async fn put_config_handler(
    State(state): State<Arc<ApiState>>,
    Json(raw): Json<serde_json::Value>,
) -> Response {
    let parsed: SymbiosisConfig = match serde_json::from_value(raw) {
        Ok(cfg) => cfg,
        Err(err) => {
            // Avoid echoing any potential secret values back in the error payload.
            let msg = if err.to_string().contains("unknown field") {
                "config rejected: unknown field (raw secret fields like api_key are forbidden in config.toml)"
            } else {
                "config rejected: invalid schema or type"
            };
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };

    match state.runtime.update_config(parsed) {
        Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn get_doctor_handler(State(state): State<Arc<ApiState>>) -> Json<DoctorResponse> {
    Json(state.runtime.doctor_snapshot().await)
}

async fn post_mcp_connect_handler(Json(req): Json<McpConnectRequest>) -> Json<McpConnectResponse> {
    Json(generate_mcp_connect_response(&req))
}

async fn get_theme_handler(State(state): State<Arc<ApiState>>) -> Json<ThemeSpec> {
    Json(state.runtime.theme())
}

async fn put_theme_handler(
    State(state): State<Arc<ApiState>>,
    Json(theme): Json<ThemeSpec>,
) -> Response {
    match state.runtime.update_theme(theme) {
        Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn get_providers_handler(State(state): State<Arc<ApiState>>) -> Json<ProvidersResponse> {
    Json(state.runtime.providers_live().await)
}

async fn put_providers_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<UpdateProvidersRequest>,
) -> Response {
    match state.runtime.update_providers_live(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn get_grounder_handler(State(state): State<Arc<ApiState>>) -> Json<GrounderStatusResponse> {
    Json(state.runtime.grounder_status_live().await)
}

async fn put_grounder_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<UpdateGrounderRequest>,
) -> Response {
    match state.runtime.update_grounder_live(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_grounder_test_handler(
    State(state): State<Arc<ApiState>>,
    body: Option<Json<GrounderTestRequest>>,
) -> Json<GrounderTestResponse> {
    Json(
        state
            .runtime
            .test_grounder_live(body.map(|Json(v)| v).unwrap_or_default())
            .await,
    )
}

async fn get_accounts_handler(State(state): State<Arc<ApiState>>) -> Json<AccountsResponse> {
    Json(state.runtime.accounts_snapshot().await)
}

async fn put_accounts_select_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<SelectAccountRequest>,
) -> Response {
    match state.runtime.select_account(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_secrets_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<SaveSecretRequest>,
) -> Response {
    match state.runtime.save_secret(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn get_safety_handler(State(state): State<Arc<ApiState>>) -> Json<SafetyResponse> {
    Json(state.runtime.safety())
}

async fn put_safety_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<UpdateSafetyRequest>,
) -> Response {
    match state.runtime.update_safety(req) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn get_voice_status_handler(State(state): State<Arc<ApiState>>) -> Json<VoiceStatusResponse> {
    Json(state.runtime.voice_status_live().await)
}

async fn get_voice_devices_handler(
    State(state): State<Arc<ApiState>>,
) -> Json<VoiceDevicesResponse> {
    Json(state.runtime.voice_devices().await)
}

async fn post_voice_test_mic_handler(
    State(state): State<Arc<ApiState>>,
    body: Option<Json<TestMicRequest>>,
) -> Json<MicTestResponse> {
    Json(
        state
            .runtime
            .test_mic(body.map(|Json(v)| v).unwrap_or_default())
            .await,
    )
}

async fn put_voice_mode_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<UpdateVoiceModeRequest>,
) -> Response {
    match state.runtime.update_voice_mode_live(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_voice_start_handler(
    State(state): State<Arc<ApiState>>,
    body: Option<Json<UpdateVoiceModeRequest>>,
) -> Json<VoiceStatusResponse> {
    Json(
        state
            .runtime
            .start_voice_listening(body.map(|Json(v)| v))
            .await,
    )
}

async fn post_voice_stop_handler(State(state): State<Arc<ApiState>>) -> Json<VoiceStatusResponse> {
    Json(state.runtime.stop_voice_listening().await)
}

async fn post_voice_transcript_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<VoiceTranscriptRequest>,
) -> Response {
    match state.runtime.submit_voice_transcript(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn post_approvals_test_handler(
    State(state): State<Arc<ApiState>>,
    body: Option<Json<TestApprovalRequest>>,
) -> Json<TestApprovalResponse> {
    let category = body.and_then(|Json(b)| b.category);
    Json(
        state
            .runtime
            .create_test_approval_challenge_for_category(category.as_deref()),
    )
}

async fn post_approvals_attest_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<ApprovalAttestRequest>,
) -> Response {
    match state.runtime.attest_approval(req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(msg) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "approval_attestation_rejected",
                "message": msg
            })),
        )
            .into_response(),
    }
}

async fn replay_handler(State(state): State<Arc<ApiState>>) -> Json<ReplayResponse> {
    Json(state.runtime.replay())
}

async fn get_logs_handler(
    State(state): State<Arc<ApiState>>,
    uri: Uri,
) -> Json<SessionLogsResponse> {
    let limit = uri
        .query()
        .and_then(|q| {
            q.split('&')
                .find_map(|pair| pair.strip_prefix("limit="))
                .and_then(|v| v.parse::<usize>().ok())
        })
        .unwrap_or(100);
    Json(state.runtime.session_logs(limit))
}

async fn get_workflows_handler(
    State(state): State<Arc<ApiState>>,
) -> Json<Vec<WorkflowDefinition>> {
    Json(state.runtime.workflows())
}

async fn post_workflows_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<CreateWorkflowRequest>,
) -> Response {
    match state.runtime.create_workflow(req) {
        Ok(wf) => (StatusCode::CREATED, Json(wf)).into_response(),
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn get_pending_approvals_handler(
    State(state): State<Arc<ApiState>>,
) -> Json<PendingApprovalsResponse> {
    Json(PendingApprovalsResponse {
        pending: state.runtime.pending_approvals(),
        api_approval_supported: false,
        security_notice: "Approvals are structurally read-only over HTTP/API and require physical confirmation in isolated symbiosis-approval.".to_owned(),
    })
}

async fn forbid_api_approval_handler() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "approval_forgery_refused",
            "message": "ReviewApproval tokens cannot be minted or approved via HTTP/API. Human physical confirmation is required inside the isolated symbiosis-approval process."
        })),
    )
        .into_response()
}

async fn post_command_handler(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<SessionCommandRequest>,
) -> Response {
    if req.text.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "command text must not be empty" })),
        )
            .into_response();
    }
    let result = state.runtime.submit_command_live(&req).await;
    (StatusCode::OK, Json(result)).into_response()
}

async fn post_stop_handler(State(state): State<Arc<ApiState>>) -> Json<StopResponse> {
    Json(state.runtime.emergency_stop_async().await)
}

/// Dual-protocol live event stream: upgrades to WebSocket when `Upgrade: websocket` is
/// requested, otherwise streams RFC 8895 Server-Sent Events (`text/event-stream`).
async fn events_handler(
    State(state): State<Arc<ApiState>>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    if let Ok(upgrade) = ws {
        return upgrade
            .max_message_size(64 * 1024)
            .max_frame_size(64 * 1024)
            .on_upgrade(move |socket| handle_socket(socket, state));
    }

    sse_response(&state)
}

async fn events_ws_handler(State(state): State<Arc<ApiState>>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| handle_socket(socket, state))
}

fn sse_response(state: &ApiState) -> Response {
    let initial = state.runtime.connected_event();
    let rx = state.runtime.subscribe();

    let event_stream = stream::unfold(
        (Some(initial), rx),
        |(pending_initial, mut rx)| async move {
            if let Some(first) = pending_initial {
                let chunk = format_sse_chunk(&first);
                return Some((Ok::<String, Infallible>(chunk), (None, rx)));
            }
            loop {
                match rx.recv().await {
                    Ok(evt) => {
                        let chunk = format_sse_chunk(&evt);
                        return Some((Ok::<String, Infallible>(chunk), (None, rx)));
                    }
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return None,
                }
            }
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "keep-alive")
        .body(Body::from_stream(event_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn format_sse_chunk(event: &BrokerStreamEvent) -> String {
    let json = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_owned());
    format!("event: symbiosis\ndata: {json}\n\n")
}

async fn handle_socket(mut socket: WebSocket, state: Arc<ApiState>) {
    let initial = state.runtime.connected_event();
    let mut rx = state.runtime.subscribe();

    if let Ok(encoded) = serde_json::to_string(&initial)
        && socket.send(Message::Text(encoded.into())).await.is_err()
    {
        return;
    }

    loop {
        tokio::select! {
            broadcast_evt = rx.recv() => {
                match broadcast_evt {
                    Ok(evt) => {
                        if let Ok(encoded) = serde_json::to_string(&evt)
                            && socket.send(Message::Text(encoded.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use futures_util::StreamExt;
    use http::Request as HttpRequest;
    use symbiosis_os::host_capabilities;
    use symbiosis_protocol::{ExecutionSurface, RiskTier, SessionEvent, ThemePreset};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::*;

    const TEST_TOKEN: &str = "tok-super-secret-256bit";

    fn test_state(config_dir: Option<PathBuf>) -> Arc<ApiState> {
        Arc::new(ApiState::with_config_dir(
            LocalOriginGuard::new(SecretString::new(TEST_TOKEN)),
            Mode::ConfirmRisky,
            &host_capabilities(),
            config_dir,
        ))
    }

    fn test_router() -> Router {
        build_loopback_router(test_state(None))
    }

    #[tokio::test]
    async fn public_health_works_without_bearer_but_blocks_dns_rebinding() {
        let app = test_router();
        let ok_req = HttpRequest::builder()
            .uri("/v1/health")
            .header(header::HOST, "127.0.0.1:47777")
            .body(Body::empty())
            .expect("req");
        let resp = app.clone().oneshot(ok_req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);

        let rebind_req = HttpRequest::builder()
            .uri("/v1/health")
            .header(header::HOST, "evil.rebind.test:47777")
            .body(Body::empty())
            .expect("req");
        let resp2 = app.oneshot(rebind_req).await.expect("resp");
        assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn allows_authenticated_loopback_tauri_request() {
        let app = test_router();
        let req = HttpRequest::builder()
            .uri("/v1/status")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::ORIGIN, "tauri://localhost")
            .header("sec-fetch-site", "same-origin")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("request");

        let resp = app.oneshot(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 65_536).await.expect("body");
        let status: StatusResponse = serde_json::from_slice(&body).expect("json");
        assert_eq!(status.service, "symbiosis-broker");
        assert_eq!(status.mode, Mode::ConfirmRisky);
    }

    #[tokio::test]
    async fn blocks_dns_rebinding_host_header() {
        let app = test_router();
        let req = HttpRequest::builder()
            .uri("/v1/status")
            .header(header::HOST, "attacker-rebind.evil:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("request");

        let resp = app.oneshot(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn blocks_cross_site_websocket_hijacking_and_null_origin() {
        for bad_origin in ["https://evil.example", "null", "http://127.0.0.1.evil.com"] {
            let app = test_router();
            let req = HttpRequest::builder()
                .uri("/v1/events")
                .header(header::HOST, "127.0.0.1:47777")
                .header(header::ORIGIN, bad_origin)
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .expect("request");

            let resp = app.oneshot(req).await.expect("response");
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "origin '{bad_origin}' must be blocked"
            );
        }
    }

    #[tokio::test]
    async fn blocks_sec_fetch_site_cross_site_and_bad_bearer_token() {
        let app = test_router();
        let req = HttpRequest::builder()
            .uri("/v1/status")
            .header(header::HOST, "localhost:47777")
            .header("sec-fetch-site", "cross-site")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("request");
        let resp = app.oneshot(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let app2 = test_router();
        let req2 = HttpRequest::builder()
            .uri("/v1/status")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, "Bearer wrong-token")
            .body(Body::empty())
            .expect("request");
        let resp2 = app2.oneshot(req2).await.expect("response");
        assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn theme_persists_to_config_dir_and_rejects_invalid_theme() {
        let temp_dir =
            std::env::temp_dir().join(format!("symbiosis-theme-test-{}", Uuid::new_v4()));
        let state = test_state(Some(temp_dir.clone()));
        let app = build_loopback_router(state);

        let aurora = ThemeSpec::from_preset(ThemePreset::Aurora);
        let put_req = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/theme")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&aurora).expect("ser")))
            .expect("req");
        let resp = app.clone().oneshot(put_req).await.expect("put");
        assert_eq!(resp.status(), StatusCode::OK);

        // Reload a fresh ApiState from the same config dir -> persisted theme survives restart!
        let reloaded = test_state(Some(temp_dir.clone()));
        assert_eq!(reloaded.runtime.theme(), aurora);

        // Invalid hex color rejected with 400.
        let mut bad = aurora;
        bad.accent_hex = "invalid".to_owned();
        let bad_req = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/theme")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&bad).expect("ser")))
            .expect("req");
        let bad_resp = app.oneshot(bad_req).await.expect("bad");
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn providers_never_leak_secret_keys_and_approvals_cannot_be_forged_over_http() {
        let app = test_router();

        // Store a secret key via PUT /v1/providers.
        let update = UpdateProvidersRequest {
            active_decider: Some(System1DeciderTier::LocalNemotron8b),
            provider_updates: vec![ProviderPatch {
                kind: symbiosis_providers::ProviderKind::OpenAi,
                base_url: None,
                default_model: Some("gpt-5.2".to_owned()),
                enabled: Some(true),
                api_key: Some("sk-live-super-secret-value-999".to_owned()),
            }],
            ..UpdateProvidersRequest::default()
        };
        let put_req = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/providers")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&update).expect("ser")))
            .expect("req");
        let put_resp = app.clone().oneshot(put_req).await.expect("put");
        assert_eq!(put_resp.status(), StatusCode::OK);
        let raw_put = String::from_utf8(
            to_bytes(put_resp.into_body(), 65_536)
                .await
                .expect("bytes")
                .to_vec(),
        )
        .expect("utf8");
        assert!(!raw_put.contains("sk-live-super-secret-value-999"));

        // GET /v1/providers must show api_key_configured=true without returning the secret.
        let get_req = HttpRequest::builder()
            .uri("/v1/providers")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let get_resp = app.clone().oneshot(get_req).await.expect("get");
        assert_eq!(get_resp.status(), StatusCode::OK);
        let raw_get = String::from_utf8(
            to_bytes(get_resp.into_body(), 65_536)
                .await
                .expect("bytes")
                .to_vec(),
        )
        .expect("utf8");
        assert!(!raw_get.contains("sk-live-super-secret-value-999"));
        let parsed: ProvidersResponse = serde_json::from_str(&raw_get).expect("json");
        assert_eq!(parsed.active_decider, System1DeciderTier::LocalNemotron8b);
        assert!(parsed.providers.iter().any(|p| p.profile.kind
            == symbiosis_providers::ProviderKind::OpenAi
            && p.api_key_configured));

        // Consequential command queues a read-only pending approval.
        let cmd_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/session/command")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&SessionCommandRequest {
                    text: "Pay $450 invoice in Banking".to_owned(),
                    target_app: Some("Bank".to_owned()),
                    surface: None,
                })
                .expect("ser"),
            ))
            .expect("req");
        let cmd_resp = app.clone().oneshot(cmd_req).await.expect("cmd");
        assert_eq!(cmd_resp.status(), StatusCode::OK);
        let cmd_body: SessionCommandResponse =
            serde_json::from_slice(&to_bytes(cmd_resp.into_body(), 65_536).await.expect("bytes"))
                .expect("json");
        assert_eq!(cmd_body.risk_tier, RiskTier::Consequential);
        assert!(cmd_body.requires_human_approval);
        assert!(!cmd_body.executed);

        // Structural refusal: POST to /v1/approvals/pending or /v1/approvals/approve is FORBIDDEN.
        for forge_uri in ["/v1/approvals/pending", "/v1/approvals/approve"] {
            let forge_req = HttpRequest::builder()
                .method(Method::POST)
                .uri(forge_uri)
                .header(header::HOST, "127.0.0.1:47777")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .expect("req");
            let forge_resp = app.clone().oneshot(forge_req).await.expect("forge");
            assert_eq!(
                forge_resp.status(),
                StatusCode::FORBIDDEN,
                "{forge_uri} must structurally refuse approval forgery"
            );
        }
    }

    #[tokio::test]
    async fn live_websocket_receives_theme_and_stop_events_over_loopback() {
        let state = test_state(None);
        let router = build_loopback_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let ws_url = format!("ws://{addr}/v1/events");
        let mut ws_req = ws_url.into_client_request().expect("ws req");
        ws_req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {TEST_TOKEN}")).expect("hdr"),
        );
        ws_req.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("tauri://localhost"),
        );

        let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req)
            .await
            .expect("connect ws");

        // First message is Connected.
        let first = ws_stream
            .next()
            .await
            .expect("first msg")
            .expect("ok msg")
            .into_text()
            .expect("text");
        let first_evt: BrokerStreamEvent = serde_json::from_str(&first).expect("connected evt");
        assert!(matches!(first_evt, BrokerStreamEvent::Connected { .. }));

        // Updating theme broadcasts ThemeUpdated over WS.
        let solar = ThemeSpec::from_preset(ThemePreset::Solar);
        state.runtime.update_theme(solar.clone()).expect("update");
        let second = ws_stream
            .next()
            .await
            .expect("theme msg")
            .expect("ok msg")
            .into_text()
            .expect("text");
        let second_evt: BrokerStreamEvent = serde_json::from_str(&second).expect("theme evt");
        assert!(
            matches!(second_evt, BrokerStreamEvent::ThemeUpdated { theme, .. } if theme == solar)
        );

        // Emergency stop broadcasts Preempted over WS.
        let stop = state.runtime.emergency_stop();
        assert!(stop.stopped);
        assert_eq!(stop.mode, Mode::Preempted);
        let third = ws_stream
            .next()
            .await
            .expect("stop msg")
            .expect("ok msg")
            .into_text()
            .expect("text");
        let third_evt: BrokerStreamEvent = serde_json::from_str(&third).expect("stop evt");
        assert!(matches!(
            third_evt,
            BrokerStreamEvent::Session {
                event: SessionEvent::Preempted { .. }
            }
        ));

        server_task.abort();
    }

    #[tokio::test]
    async fn sse_stream_and_workflows_replay_endpoints_work_end_to_end() {
        let state = test_state(None);
        let app = build_loopback_router(Arc::clone(&state));

        // 1. GET /v1/events without Upgrade header returns text/event-stream SSE.
        let sse_req = HttpRequest::builder()
            .uri("/v1/events")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::ACCEPT, "text/event-stream")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("sse req");
        let sse_resp = app.clone().oneshot(sse_req).await.expect("sse resp");
        assert_eq!(sse_resp.status(), StatusCode::OK);
        assert_eq!(
            sse_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream; charset=utf-8")
        );
        let mut data_stream = sse_resp.into_body().into_data_stream();
        let first_chunk = data_stream.next().await.expect("chunk").expect("ok bytes");
        let first_text = String::from_utf8(first_chunk.to_vec()).expect("utf8");
        assert!(first_text.contains("event: symbiosis"));
        assert!(first_text.contains("\"stream_event\":\"connected\""));

        // 2. Create a workflow via POST /v1/workflows and verify GET /v1/workflows includes it.
        let new_wf = CreateWorkflowRequest {
            name: "Deploy Check".to_owned(),
            voice_trigger: "Verify staging health".to_owned(),
            tags: vec!["ops".to_owned()],
            steps: vec![
                "Open staging dashboard".to_owned(),
                "Check metrics".to_owned(),
            ],
            surface: ExecutionSurface::ForegroundPrimary,
            max_risk_tier: RiskTier::Standard,
            scope_summary: "Browser · read-only".to_owned(),
        };
        let post_wf = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/workflows")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&new_wf).expect("ser")))
            .expect("req");
        let wf_resp = app.clone().oneshot(post_wf).await.expect("post wf");
        assert_eq!(wf_resp.status(), StatusCode::CREATED);

        // 3. Submit a destructive command and verify L0 SafetyGate blocks it & logs to /v1/replay.
        let blocked_cmd = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/session/command")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&SessionCommandRequest {
                    text: "rm -rf /".to_owned(),
                    target_app: Some("Terminal".to_owned()),
                    surface: None,
                })
                .expect("ser"),
            ))
            .expect("req");
        let cmd_resp = app.clone().oneshot(blocked_cmd).await.expect("cmd");
        let parsed_cmd: SessionCommandResponse =
            serde_json::from_slice(&to_bytes(cmd_resp.into_body(), 65_536).await.expect("bytes"))
                .expect("json");
        assert_eq!(parsed_cmd.risk_tier, RiskTier::HardForbidden);
        assert!(!parsed_cmd.allowed);
        assert!(!parsed_cmd.executed);

        let replay_req = HttpRequest::builder()
            .uri("/v1/replay")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let replay_resp = app.oneshot(replay_req).await.expect("replay");
        assert_eq!(replay_resp.status(), StatusCode::OK);
        let replay: ReplayResponse = serde_json::from_slice(
            &to_bytes(replay_resp.into_body(), 65_536)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert!(
            replay
                .steps
                .iter()
                .any(|s| s.risk_tier == RiskTier::HardForbidden)
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn config_doctor_and_mcp_connect_endpoints_enforce_guard_and_zero_plaintext_secrets() {
        let temp_dir = std::env::temp_dir().join(format!("symbiosis-api-cfg-{}", Uuid::new_v4()));
        let app = build_loopback_router(test_state(Some(temp_dir.clone())));

        // 1. Unauthorized / untrusted origin blocked on /v1/config and /v1/doctor.
        for uri in ["/v1/config", "/v1/doctor"] {
            let unauth = HttpRequest::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:47777")
                .body(Body::empty())
                .expect("req");
            assert_eq!(
                app.clone().oneshot(unauth).await.expect("resp").status(),
                StatusCode::UNAUTHORIZED
            );

            let evil_origin = HttpRequest::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:47777")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .body(Body::empty())
                .expect("req");
            assert_eq!(
                app.clone()
                    .oneshot(evil_origin)
                    .await
                    .expect("resp")
                    .status(),
                StatusCode::FORBIDDEN
            );
        }

        // 2. GET /v1/config returns default ConfirmRisky config.
        let get_cfg = HttpRequest::builder()
            .uri("/v1/config")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let cfg_resp = app.clone().oneshot(get_cfg).await.expect("get cfg");
        assert_eq!(cfg_resp.status(), StatusCode::OK);
        let cfg_body: ConfigResponse =
            serde_json::from_slice(&to_bytes(cfg_resp.into_body(), 65_536).await.expect("bytes"))
                .expect("json");
        assert_eq!(cfg_body.config.default_mode, Mode::ConfirmRisky);
        assert!(!cfg_body.secret_status.plaintext_secrets_allowed);

        // 3. PUT /v1/config validates, persists 0600 config.toml, and rejects plaintext secrets!
        let mut updated = cfg_body.config.clone();
        updated.provider =
            config::ProviderConfig::for_preset(symbiosis_providers::ProviderKind::Ollama);
        updated.decider = config::DeciderConfig::for_kind(DeciderKind::OllamaLogprobs);
        let put_ok = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/config")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&updated).expect("ser")))
            .expect("req");
        let put_resp = app.clone().oneshot(put_ok).await.expect("put cfg");
        assert_eq!(put_resp.status(), StatusCode::OK);
        assert!(temp_dir.join("config.toml").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(temp_dir.join("config.toml"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Attempt to sneak an unknown `api_key` field -> 400 and never echoed!
        let sneaky = serde_json::json!({
            "default_mode": "confirm_risky",
            "api_key": "sk-live-secret-never-echo-999"
        });
        let put_sneaky = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/config")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&sneaky).expect("ser")))
            .expect("req");
        let sneaky_resp = app.clone().oneshot(put_sneaky).await.expect("sneaky");
        assert_eq!(sneaky_resp.status(), StatusCode::BAD_REQUEST);
        let sneaky_txt = String::from_utf8(
            to_bytes(sneaky_resp.into_body(), 65_536)
                .await
                .expect("bytes")
                .to_vec(),
        )
        .expect("utf8");
        assert!(!sneaky_txt.contains("sk-live-secret-never-echo-999"));

        // Attempt to put raw API key inside `provider.api_key_env` -> 400 and never echoed!
        let mut raw_secret_cfg = updated;
        raw_secret_cfg.provider.api_key_env = Some("sk-proj-super-secret-token-777".to_owned());
        let put_secret = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/config")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&raw_secret_cfg).expect("ser"),
            ))
            .expect("req");
        let secret_resp = app.clone().oneshot(put_secret).await.expect("secret");
        assert_eq!(secret_resp.status(), StatusCode::BAD_REQUEST);
        let secret_txt = String::from_utf8(
            to_bytes(secret_resp.into_body(), 65_536)
                .await
                .expect("bytes")
                .to_vec(),
        )
        .expect("utf8");
        assert!(!secret_txt.contains("sk-proj-super-secret-token-777"));

        // 4. GET /v1/doctor returns valid live diagnostics.
        let doc_req = HttpRequest::builder()
            .uri("/v1/doctor")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let doc_resp = app.clone().oneshot(doc_req).await.expect("doctor");
        assert_eq!(doc_resp.status(), StatusCode::OK);
        let doctor: DoctorResponse =
            serde_json::from_slice(&to_bytes(doc_resp.into_body(), 65_536).await.expect("bytes"))
                .expect("json");
        assert_eq!(doctor.service, "symbiosis-broker");
        assert!(doctor.config_valid);
        assert_ne!(doctor.host.os, "");

        // 5. POST /v1/mcp/connect returns valid JSON snippets for all 5 coding agents.
        for agent in McpAgentKind::ALL {
            let conn_req = HttpRequest::builder()
                .method(Method::POST)
                .uri("/v1/mcp/connect")
                .header(header::HOST, "127.0.0.1:47777")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&McpConnectRequest {
                        agent,
                        binary_path: None,
                        fake_desktop: false,
                    })
                    .expect("ser"),
                ))
                .expect("req");
            let conn_resp = app.clone().oneshot(conn_req).await.expect("connect");
            assert_eq!(conn_resp.status(), StatusCode::OK);
            let parsed: McpConnectResponse = serde_json::from_slice(
                &to_bytes(conn_resp.into_body(), 65_536)
                    .await
                    .expect("bytes"),
            )
            .expect("json");
            assert_eq!(parsed.agent, agent);
            let _: serde_json::Value =
                serde_json::from_str(&parsed.snippet_json).expect("snippet valid json");
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn m4_accounts_secrets_safety_voice_and_approval_attest_endpoints_work_end_to_end() {
        use symbiosis_os::{FakeDesktop, SecretStore};
        use symbiosis_protocol::{ApprovalAttestation, ApprovalProfile, ToctouSnapshot};

        let temp_dir =
            std::env::temp_dir().join(format!("symbiosis-api-m4-test-{}", Uuid::new_v4()));
        let state = test_state(Some(temp_dir.clone()));
        let vault = Arc::new(FakeDesktop::default());
        state.runtime.set_secret_store(vault.clone());
        let app = build_loopback_router(Arc::clone(&state));

        // 1. GET /v1/accounts + PUT /v1/accounts/select
        let acct_req = HttpRequest::builder()
            .uri("/v1/accounts")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let acct_resp = app.clone().oneshot(acct_req).await.expect("accounts");
        assert_eq!(acct_resp.status(), StatusCode::OK);
        let accounts_body: AccountsResponse = serde_json::from_slice(
            &to_bytes(acct_resp.into_body(), 65_536)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(accounts_body.accounts.len(), 5);
        assert!(accounts_body.accounts.iter().any(|a| a.id == "agy"));
        assert!(accounts_body.accounts.iter().any(|a| a.id == "codex"));
        assert!(
            accounts_body
                .accounts
                .iter()
                .any(|a| a.id == "claude" && a.opt_in_tos_warning)
        );

        let select_req = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/accounts/select")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&SelectAccountRequest {
                    brain: "account:agy".to_owned(),
                    model: None,
                    base_url: None,
                    tos_opt_in: None,
                })
                .expect("ser"),
            ))
            .expect("req");
        let select_resp = app.clone().oneshot(select_req).await.expect("select");
        assert_eq!(select_resp.status(), StatusCode::OK);
        let selected: SelectAccountResponse = serde_json::from_slice(
            &to_bytes(select_resp.into_body(), 65_536)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(selected.selected_brain, "account:agy");
        assert!(selected.persisted);

        // 2. POST /v1/secrets vaults into OS SecretStore and NEVER writes plaintext to config.toml or response!
        let raw_secret = "AIzaSyLiveTestSecretKey9876543210";
        let secret_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/secrets")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&SaveSecretRequest {
                    provider: "gemini".to_owned(),
                    api_key: raw_secret.to_owned(),
                })
                .expect("ser"),
            ))
            .expect("req");
        let secret_resp = app.clone().oneshot(secret_req).await.expect("secret");
        assert_eq!(secret_resp.status(), StatusCode::OK);
        let secret_raw_body = String::from_utf8(
            to_bytes(secret_resp.into_body(), 65_536)
                .await
                .expect("bytes")
                .to_vec(),
        )
        .expect("utf8");
        assert!(
            !secret_raw_body.contains(raw_secret),
            "POST /v1/secrets must NEVER echo raw secret"
        );
        let saved_secret: SaveSecretResponse =
            serde_json::from_str(&secret_raw_body).expect("json");
        assert!(saved_secret.saved);
        assert_eq!(saved_secret.provider, "gemini");
        assert!(
            saved_secret.masked_hint.starts_with("AIza")
                && !saved_secret.masked_hint.contains("3210"),
            "masked_hint must not leak tail chars: {}",
            saved_secret.masked_hint
        );
        assert_eq!(
            vault
                .get_secret("provider.gemini.api_key")
                .await
                .expect("vaulted"),
            raw_secret
        );
        let config_toml =
            std::fs::read_to_string(temp_dir.join("config.toml")).expect("read config.toml");
        assert!(
            !config_toml.contains(raw_secret),
            "config.toml must NEVER contain plaintext secret"
        );

        // 3. GET /v1/safety & PUT /v1/safety (HandsFreeAuto + immutable lock rejection)
        let put_hf = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/safety")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&UpdateSafetyRequest {
                    mode: Some(ApprovalProfile::HandsFreeAuto),
                    confirm_send: Some(false),
                    ..UpdateSafetyRequest::default()
                })
                .expect("ser"),
            ))
            .expect("req");
        let hf_resp = app.clone().oneshot(put_hf).await.expect("put safety");
        assert_eq!(hf_resp.status(), StatusCode::OK);
        let safety_body: SafetyResponse =
            serde_json::from_slice(&to_bytes(hf_resp.into_body(), 65_536).await.expect("bytes"))
                .expect("json");
        assert_eq!(safety_body.safety.mode, ApprovalProfile::HandsFreeAuto);
        assert_eq!(safety_body.runtime_mode, Mode::Assist);
        assert!(!safety_body.safety.confirm_send);
        assert!(safety_body.safety.lock_delete);

        // Reject attempts to disable delete / pay / shell / credentials!
        for bad_json in [
            serde_json::json!({ "lock_delete": false }),
            serde_json::json!({ "confirm_pay": false }),
            serde_json::json!({ "lock_shell": false }),
            serde_json::json!({ "confirm_credentials": false }),
        ] {
            let bad_req = HttpRequest::builder()
                .method(Method::PUT)
                .uri("/v1/safety")
                .header(header::HOST, "127.0.0.1:47777")
                .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&bad_json).expect("ser")))
                .expect("req");
            let bad_resp = app.clone().oneshot(bad_req).await.expect("bad safety");
            assert_eq!(
                bad_resp.status(),
                StatusCode::BAD_REQUEST,
                "disabling locked category {bad_json} must be rejected"
            );
        }

        // 4. Voice endpoints (/v1/voice/status, /v1/voice/mode, /start, /stop, /transcript)
        let mut rx = state.runtime.subscribe();
        let mode_req = HttpRequest::builder()
            .method(Method::PUT)
            .uri("/v1/voice/mode")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&UpdateVoiceModeRequest {
                    voice_mode: Some(VoiceMode::LocalWhisper),
                    input_mode: Some(VoiceInputMode::PushToTalk),
                    talkback_enabled: None,
                })
                .expect("ser"),
            ))
            .expect("req");
        let mode_resp = app.clone().oneshot(mode_req).await.expect("voice mode");
        assert_eq!(mode_resp.status(), StatusCode::OK);
        let voice_status: VoiceStatusResponse = serde_json::from_slice(
            &to_bytes(mode_resp.into_body(), 65_536)
                .await
                .expect("bytes"),
        )
        .expect("json");
        assert_eq!(voice_status.voice_mode, VoiceMode::LocalWhisper);
        assert_eq!(voice_status.input_mode, VoiceInputMode::PushToTalk);

        let tr_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/voice/transcript")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&VoiceTranscriptRequest {
                    text: "Click Search button".to_owned(),
                    is_final: true,
                    waveform_bars: None,
                    target_app: Some("Firefox".to_owned()),
                })
                .expect("ser"),
            ))
            .expect("req");
        let tr_resp = app.clone().oneshot(tr_req).await.expect("transcript");
        assert_eq!(tr_resp.status(), StatusCode::OK);
        let tr_body: VoiceTranscriptResponse =
            serde_json::from_slice(&to_bytes(tr_resp.into_body(), 65_536).await.expect("bytes"))
                .expect("json");
        assert!(tr_body.accepted);
        assert!(tr_body.is_final);
        assert!(tr_body.command_result.as_ref().is_some_and(|c| c.executed));

        // Verify Transcript event was broadcast over /v1/events.
        let mut saw_transcript = false;
        while let Ok(ev) = rx.try_recv() {
            if matches!(ev, BrokerStreamEvent::Transcript { is_final: true, .. }) {
                saw_transcript = true;
            }
        }
        assert!(
            saw_transcript,
            "Transcript event must broadcast on /v1/events"
        );

        // 5. POST /v1/approvals/test + POST /v1/approvals/attest (HMAC + dwell >= 350ms)
        let test_appr_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/approvals/test")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .expect("req");
        let test_appr_resp = app.clone().oneshot(test_appr_req).await.expect("test appr");
        assert_eq!(test_appr_resp.status(), StatusCode::OK);
        let created: TestApprovalResponse = serde_json::from_slice(
            &to_bytes(test_appr_resp.into_body(), 65_536)
                .await
                .expect("bytes"),
        )
        .expect("json");

        let valid_toctou = ToctouSnapshot {
            current_window_id: created.challenge.target_window_id.clone(),
            current_bounds: created.challenge.target_bounds,
            pixel_diff_ratio: 0.002,
            captured_at_ms: created.challenge.issued_at_ms + 450,
        };
        let valid_att = ApprovalAttestation {
            nonce: created.challenge.nonce.clone(),
            action_digest: created.challenge.action_digest.clone(),
            approved: true,
            dwell_ms: 420,
            scrolled_to_end: true,
            physical_press_release: true,
            f8_2fa_verified: false,
            timed_out: false,
            decided_at_ms: created.challenge.issued_at_ms + 420,
        };

        // 5a. Forged signature -> 403 Forbidden!
        let forged_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/approvals/attest")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&ApprovalAttestRequest {
                    attestation: valid_att.clone(),
                    signature_hex: "00".repeat(32),
                    toctou: Some(valid_toctou.clone()),
                    now_ms: Some(created.challenge.issued_at_ms + 460),
                })
                .expect("ser"),
            ))
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(forged_req)
                .await
                .expect("forged")
                .status(),
            StatusCode::FORBIDDEN
        );

        // 5b. Sub-350ms dwell (even with valid HMAC!) -> 403 Forbidden!
        let mut fast_att = valid_att.clone();
        fast_att.dwell_ms = 200;
        let fast_sig = state
            .runtime
            .approval_ipc_secret()
            .sign_attestation(&fast_att);
        let fast_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/approvals/attest")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&ApprovalAttestRequest {
                    attestation: fast_att,
                    signature_hex: fast_sig,
                    toctou: Some(valid_toctou.clone()),
                    now_ms: Some(created.challenge.issued_at_ms + 460),
                })
                .expect("ser"),
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(fast_req).await.expect("fast").status(),
            StatusCode::FORBIDDEN
        );

        // 5b2. Server-side wall-clock dwell check rejects immediate submission even with forged now_ms!
        let early_sig = state
            .runtime
            .approval_ipc_secret()
            .sign_attestation(&valid_att);
        let early_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/approvals/attest")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&ApprovalAttestRequest {
                    attestation: valid_att.clone(),
                    signature_hex: early_sig.clone(),
                    toctou: Some(valid_toctou.clone()),
                    now_ms: Some(created.challenge.issued_at_ms + 460),
                })
                .expect("ser"),
            ))
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(early_req)
                .await
                .expect("early")
                .status(),
            StatusCode::FORBIDDEN,
            "server wall clock must reject <350ms dwell regardless of caller-supplied now_ms"
        );

        // Wait for real >= 350ms wall-clock dwell before submitting valid attestation.
        tokio::time::sleep(std::time::Duration::from_millis(360)).await;

        // 5c. Valid HMAC + real wall-clock dwell >= 350ms -> 200 OK & executed & recorded!
        let valid_sig = state
            .runtime
            .approval_ipc_secret()
            .sign_attestation(&valid_att);
        let ok_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/approvals/attest")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&ApprovalAttestRequest {
                    attestation: valid_att.clone(),
                    signature_hex: valid_sig.clone(),
                    toctou: None,
                    now_ms: None,
                })
                .expect("ser"),
            ))
            .expect("req");
        let ok_resp = app.clone().oneshot(ok_req).await.expect("ok attest");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let attested: ApprovalAttestResponse =
            serde_json::from_slice(&to_bytes(ok_resp.into_body(), 65_536).await.expect("bytes"))
                .expect("json");
        assert!(attested.approved);
        assert!(attested.executed);
        assert_eq!(attested.action_id, created.action_id);

        // 5d. Replay of the exact same signed attestation -> 403 Forbidden!
        let replay_req = HttpRequest::builder()
            .method(Method::POST)
            .uri("/v1/approvals/attest")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_vec(&ApprovalAttestRequest {
                    attestation: valid_att,
                    signature_hex: valid_sig,
                    toctou: None,
                    now_ms: None,
                })
                .expect("ser"),
            ))
            .expect("req");
        assert_eq!(
            app.oneshot(replay_req).await.expect("replay").status(),
            StatusCode::FORBIDDEN
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
