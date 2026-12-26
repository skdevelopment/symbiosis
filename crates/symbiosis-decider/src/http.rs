//! Pooled zero-SDK `reqwest` (`rustls-tls`) HTTP transport hygiene for System-1 deciders.
//!
//! Enforces:
//! - 120 s keep-alive pooling per base URL
//! - `redirect::Policy::none()` to prevent API-key leakage on HTTP 3xx redirects
//! - TLS `HEAD /` connection pre-warming
//! - Redacted `ApiSecret` storage (`zeroize`) with zero key material in `Debug` or error logs

use std::fmt;
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::DeciderError;

/// Default HTTP keep-alive idle pool duration (120 seconds).
pub const DEFAULT_POOL_IDLE_TIMEOUT_SECS: u64 = 120;

/// Zeroizing API secret wrapper that never reveals its contents in `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ApiSecret {
    inner: String,
}

impl ApiSecret {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            inner: secret.into(),
        }
    }

    pub fn expose(&self) -> &str {
        &self.inner
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for ApiSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiSecret(\"[REDACTED]\")")
    }
}

impl fmt::Display for ApiSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Configuration for [`DeciderHttpPool`].
#[derive(Debug, Clone)]
pub struct DeciderHttpConfig {
    pub pool_idle_timeout: Duration,
    pub tcp_keepalive: Option<Duration>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub pool_max_idle_per_host: usize,
}

impl Default for DeciderHttpConfig {
    fn default() -> Self {
        Self {
            pool_idle_timeout: Duration::from_secs(DEFAULT_POOL_IDLE_TIMEOUT_SECS),
            tcp_keepalive: Some(Duration::from_secs(DEFAULT_POOL_IDLE_TIMEOUT_SECS)),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            pool_max_idle_per_host: 16,
        }
    }
}

/// Pooled HTTP client scoped to a single base URL with redirect blocking and TLS pre-warm.
#[derive(Clone)]
pub struct DeciderHttpPool {
    base_url: String,
    client: reqwest::Client,
}

impl fmt::Debug for DeciderHttpPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeciderHttpPool")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl DeciderHttpPool {
    pub fn new(base_url: impl Into<String>) -> Result<Self, DeciderError> {
        Self::with_config(base_url, &DeciderHttpConfig::default())
    }

    pub fn with_config(
        base_url: impl Into<String>,
        config: &DeciderHttpConfig,
    ) -> Result<Self, DeciderError> {
        let trimmed = base_url.into().trim_end_matches('/').to_owned();
        let mut builder = reqwest::Client::builder()
            .redirect(Policy::none())
            .pool_idle_timeout(config.pool_idle_timeout)
            .tcp_keepalive(config.tcp_keepalive)
            .pool_max_idle_per_host(config.pool_max_idle_per_host)
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout);

        if is_loopback_url(&trimmed) {
            builder = builder.no_proxy();
        }

        let client = builder
            .build()
            .map_err(|e| DeciderError::Transport(sanitize_reqwest_error(e)))?;

        Ok(Self {
            base_url: trimmed,
            client,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Pre-warms the TCP + TLS connection pool via an unauthenticated `HEAD /`.
    ///
    /// Any HTTP response (including `404`/`405`) proves the TLS handshake and pooled
    /// keep-alive socket are established; redirects are not followed.
    pub async fn warm_connection(&self) -> Result<(), DeciderError> {
        let url = format!("{}/", self.base_url);
        let response = self
            .client
            .head(&url)
            .send()
            .await
            .map_err(|e| DeciderError::Transport(sanitize_reqwest_error(e)))?;
        if response.status().is_redirection() {
            return Err(DeciderError::RedirectBlocked);
        }
        Ok(())
    }

    /// Joins `endpoint_path` onto `base_url` without duplicating trailing version prefixes
    /// such as `/v1`, `/v1beta`, or `/api/v1`.
    pub fn endpoint_url(&self, endpoint_path: &str) -> String {
        join_endpoint(&self.base_url, endpoint_path)
    }

    /// Sends a JSON `POST` request with redirect blocking and secret-safe error reporting.
    pub async fn post_json(
        &self,
        endpoint_path: &str,
        extra_headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<String, DeciderError> {
        let url = self.endpoint_url(endpoint_path);
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        for &(name, value) in extra_headers {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                DeciderError::Transport(format!("invalid HTTP header name '{name}'"))
            })?;
            let header_val = HeaderValue::from_str(value).map_err(|_| {
                DeciderError::Transport(format!("invalid HTTP header value for '{name}'"))
            })?;
            headers.insert(header_name, header_val);
        }

        let response = self
            .client
            .post(&url)
            .headers(headers)
            .json(body)
            .send()
            .await
            .map_err(|e| DeciderError::Transport(sanitize_reqwest_error(e)))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(DeciderError::RedirectBlocked);
        }

        let text = response
            .text()
            .await
            .map_err(|e| DeciderError::Transport(sanitize_reqwest_error(e)))?;

        if !status.is_success() {
            let snippet = truncate_for_error(&text, 256);
            return Err(DeciderError::Transport(format!(
                "HTTP {} from decider endpoint: {snippet}",
                status.as_u16()
            )));
        }

        Ok(text)
    }
}

pub(crate) fn join_endpoint(base_url: &str, endpoint_path: &str) -> String {
    let base = base_url.trim_end_matches('/');
    let path = if endpoint_path.starts_with('/') {
        endpoint_path
    } else {
        return format!("{base}/{endpoint_path}");
    };

    for prefix in ["/api/v1", "/v1beta", "/v1"] {
        if base.ends_with(prefix)
            && let Some(stripped) = path.strip_prefix(prefix)
        {
            return format!("{base}{stripped}");
        }
    }

    format!("{base}{path}")
}

fn is_loopback_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or(&lower);
    rest.starts_with("127.0.0.1") || rest.starts_with("localhost") || rest.starts_with("[::1]")
}

fn sanitize_reqwest_error(err: reqwest::Error) -> String {
    // Strip URL query strings and never print Authorization or API key headers.
    err.without_url().to_string()
}

fn truncate_for_error(input: &str, max_chars: usize) -> String {
    let mut out: String = input.chars().take(max_chars).collect();
    if input.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_secret_redacts_debug_and_display() {
        let secret = ApiSecret::new("sk-live-super-secret-999");
        let dbg = format!("{secret:?}");
        let disp = format!("{secret}");
        assert!(!dbg.contains("sk-live"));
        assert!(!disp.contains("sk-live"));
        assert_eq!(secret.expose(), "sk-live-super-secret-999");
    }

    #[test]
    fn join_endpoint_avoids_duplicate_version_prefixes() {
        assert_eq!(
            join_endpoint("https://api.openai.com/v1", "/v1/decisions"),
            "https://api.openai.com/v1/decisions"
        );
        assert_eq!(
            join_endpoint("http://127.0.0.1:8080", "/v1/decisions"),
            "http://127.0.0.1:8080/v1/decisions"
        );
        assert_eq!(
            join_endpoint(
                "https://generativelanguage.googleapis.com/v1beta",
                "/v1beta/decisions"
            ),
            "https://generativelanguage.googleapis.com/v1beta/decisions"
        );
        assert_eq!(
            join_endpoint("https://openrouter.ai/api/v1", "/api/v1/decisions"),
            "https://openrouter.ai/api/v1/decisions"
        );
    }
}
