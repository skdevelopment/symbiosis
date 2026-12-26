//! Loopback HTTP/REST + WebSocket router protected by [`LocalOriginGuard`] and
//! constant-time Bearer token authentication.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use symbiosis_policy::SecretString;
use symbiosis_protocol::{Mode, PROTOCOL_VERSION};
use thiserror::Error;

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

/// Validates HTTP and WebSocket requests against browser drive-by CSRF, CSWSH,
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
            "http://127.0.0.1",
            "http://localhost",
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

    /// Validates `Host`, `Sec-Fetch-Site`, `Origin`, and `Authorization: Bearer <token>`.
    pub fn verify_headers(&self, headers: &HeaderMap) -> Result<(), GuardError> {
        // 1. Host check (blocks DNS rebinding such as `Host: evil.example:7777`).
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .ok_or(GuardError::MissingHost)?;
        if !is_loopback_host(host) {
            return Err(GuardError::InvalidHost(host.to_owned()));
        }

        // 2. Fetch metadata check (blocks cross-site browser requests).
        if let Some(fetch_site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
            && fetch_site.eq_ignore_ascii_case("cross-site")
        {
            return Err(GuardError::CrossSiteFetch(fetch_site.to_owned()));
        }

        // 3. Origin check (blocks browser CSRF and Cross-Site WebSocket Hijacking).
        if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
            && !self.is_allowed_origin(origin)
        {
            return Err(GuardError::UntrustedOrigin(origin.to_owned()));
        }

        // 4. Constant-time Bearer token check.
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

    fn is_allowed_origin(&self, origin: &str) -> bool {
        if origin.eq_ignore_ascii_case("null") {
            return false;
        }
        if self.allowed_origins.contains(origin) {
            return true;
        }
        // Allow explicit loopback origins with a port (e.g., `http://127.0.0.1:1420`).
        for prefix in ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"] {
            if let Some(port) = origin.strip_prefix(prefix)
                && !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
            {
                return true;
            }
        }
        false
    }
}

fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim().to_ascii_lowercase();
    if matches!(normalized.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return true;
    }
    for prefix in ["127.0.0.1:", "localhost:", "[::1]:"] {
        if let Some(port) = normalized.strip_prefix(prefix)
            && !port.is_empty()
            && port.chars().all(|c| c.is_ascii_digit())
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

/// Shared state for the loopback HTTP/WebSocket API.
#[derive(Debug, Clone)]
pub struct ApiState {
    pub guard: LocalOriginGuard,
    pub mode: Mode,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusResponse {
    pub service: String,
    pub protocol_version: String,
    pub mode: Mode,
    pub bind_policy: String,
}

/// Builds the authenticated loopback Axum router (must only ever bind to `127.0.0.1`).
pub fn build_loopback_router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/status", get(status_handler))
        .route("/v1/events/ws", get(ws_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            guard_middleware,
        ))
        .with_state(state)
}

async fn guard_middleware(
    State(state): State<Arc<ApiState>>,
    request: Request,
    next: Next,
) -> Response {
    match state.guard.verify_headers(request.headers()) {
        Ok(()) => next.run(request).await,
        Err(GuardError::Unauthorized) => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
        Err(err) => (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    }
}

async fn health_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true }))
}

async fn status_handler(State(state): State<Arc<ApiState>>) -> Json<StatusResponse> {
    Json(StatusResponse {
        service: "symbiosis-broker".to_owned(),
        protocol_version: PROTOCOL_VERSION.to_owned(),
        mode: state.mode,
        bind_policy: "127.0.0.1-only".to_owned(),
    })
}

async fn ws_handler(ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(handle_socket)
}

async fn handle_socket(mut socket: WebSocket) {
    let _ = socket
        .send(Message::Text(
            serde_json::json!({
                "event": "connected",
                "protocol_version": PROTOCOL_VERSION
            })
            .to_string()
            .into(),
        ))
        .await;
    while let Some(Ok(msg)) = socket.recv().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use http::Request as HttpRequest;
    use tower::ServiceExt;

    use super::*;

    fn test_router() -> Router {
        let state = Arc::new(ApiState {
            guard: LocalOriginGuard::new(SecretString::new("tok-super-secret-256bit")),
            mode: Mode::ConfirmRisky,
        });
        build_loopback_router(state)
    }

    #[tokio::test]
    async fn allows_authenticated_loopback_tauri_request() {
        let app = test_router();
        let req = HttpRequest::builder()
            .uri("/v1/status")
            .header(header::HOST, "127.0.0.1:47777")
            .header(header::ORIGIN, "tauri://localhost")
            .header("sec-fetch-site", "same-origin")
            .header(header::AUTHORIZATION, "Bearer tok-super-secret-256bit")
            .body(Body::empty())
            .expect("request");

        let resp = app.oneshot(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn blocks_dns_rebinding_host_header() {
        let app = test_router();
        let req = HttpRequest::builder()
            .uri("/v1/status")
            .header(header::HOST, "attacker-rebind.evil:47777")
            .header(header::AUTHORIZATION, "Bearer tok-super-secret-256bit")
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
                .uri("/v1/events/ws")
                .header(header::HOST, "127.0.0.1:47777")
                .header(header::ORIGIN, bad_origin)
                .header(header::AUTHORIZATION, "Bearer tok-super-secret-256bit")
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
            .header(header::AUTHORIZATION, "Bearer tok-super-secret-256bit")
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
}
