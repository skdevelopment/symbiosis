//! First-class sandboxed CLI subscription bridge (`agy acp`, `codex app-server --listen stdio://`,
//! `codex exec --ephemeral --sandbox read-only`, `opencode acp`, `gemini acp`, and opt-in
//! `claude -p --input-format stream-json --tools ""`).
//!
//! Strictly governed by [`CliBridgeSandboxSpec`]:
//! - `env_clear()` + minimal safe allowlist (`PATH`, `HOME`, `USER`, `XDG_*`, `TERM`, `LANG`,
//!   `SSL_CERT_*` — ZERO `*_API_KEY`/`*_TOKEN`/`*_SECRET` leakage!)
//! - Ephemeral `0600` temp JPEG screenshot file unconditionally deleted on drop via
//!   [`EphemeralScreenshotGuard`]
//! - Read-only sandbox flags & disabled MCP/shell/file/web tools
//! - Instant process-group termination if the child emits ANY unauthorized tool/command event

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Mutex as AsyncMutex;

use crate::http::{ActionStreamParser, NormalizedCoordScaler};
use crate::{
    CliBridgeSandboxSpec, DEFAULT_SYSTEM_PROMPT, PlanOptions, PlannerProvider, PlannerRequest,
    PlannerResponse, PlannerStream, PlannerStreamEvent, ProviderError, ProviderKind,
    ProviderProfile, WireProtocol, collect_stream_to_response, finalize_response_from_text,
};

static EPHEMERAL_FRAME_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_CAPTURED_STDERR_BYTES: usize = 8 * 1024;

/// Wire protocol spoken by the sandboxed CLI bridge child process over stdio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliBridgeProtocol {
    /// `agy acp` / `opencode acp` / `gemini acp` JSON-RPC 2.0 ACP stdio protocol.
    AgyAcp,
    /// `codex app-server --listen stdio://` newline-delimited JSON-RPC 2.0.
    CodexAppServerJsonRpc,
    /// Single-turn `codex exec --ephemeral --sandbox read-only` / plain CLI fallback.
    CodexExecFallback,
    /// Opt-in `claude -p --input-format stream-json --output-format stream-json --tools ""`.
    AcpStreamJson,
}

/// RAII guard owning an ephemeral `0600` JPEG screenshot temp file that is unconditionally
/// removed when dropped (normal completion, error, timeout, or kill-switch).
#[derive(Debug)]
pub struct EphemeralScreenshotGuard {
    path: PathBuf,
}

impl EphemeralScreenshotGuard {
    /// Writes `jpeg_bytes` to a unique `0600` temp file and returns its RAII cleanup guard.
    pub fn create(jpeg_bytes: &[u8]) -> Result<Self, ProviderError> {
        let seq = EPHEMERAL_FRAME_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "symbiosis-frame-{}-{seq}-{nanos}.jpg",
            std::process::id()
        ));

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| {
                    ProviderError::CliBridgeSpawn(format!(
                        "failed to create ephemeral 0600 screenshot file: {e}"
                    ))
                })?;
            file.write_all(jpeg_bytes).map_err(|e| {
                let _ = std::fs::remove_file(&path);
                ProviderError::CliBridgeSpawn(format!(
                    "failed to write ephemeral screenshot file: {e}"
                ))
            })?;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }

        #[cfg(not(unix))]
        {
            std::fs::write(&path, jpeg_bytes).map_err(|e| {
                ProviderError::CliBridgeSpawn(format!(
                    "failed to write ephemeral screenshot file: {e}"
                ))
            })?;
        }

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralScreenshotGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Warm persistent sandboxed JSON-RPC CLI session (`agy acp` / `codex app-server`) held
/// open across turns so subsequent commands skip cold process startup, auth, and session
/// creation latency (turning ~9s cold turns into fast warm turns!).
struct WarmJsonRpcSession {
    child: Child,
    stdin: ChildStdin,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stderr_handle: Option<tokio::task::JoinHandle<String>>,
    session_or_thread_id: String,
    next_rpc_id: i64,
}

impl std::fmt::Debug for WarmJsonRpcSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarmJsonRpcSession")
            .field("session_or_thread_id", &self.session_or_thread_id)
            .field("next_rpc_id", &self.next_rpc_id)
            .finish_non_exhaustive()
    }
}

type WarmSessionPool = Arc<AsyncMutex<Option<WarmJsonRpcSession>>>;

/// Real multimodal subprocess runner governed by [`CliBridgeSandboxSpec`].
#[derive(Debug, Clone)]
pub struct SandboxedCliBridgeProvider {
    spec: CliBridgeSandboxSpec,
    protocol: CliBridgeProtocol,
    fallback: Option<(CliBridgeSandboxSpec, CliBridgeProtocol)>,
    profile: ProviderProfile,
    timeout: Duration,
    warm_pool: WarmSessionPool,
}

impl SandboxedCliBridgeProvider {
    pub fn new(spec: CliBridgeSandboxSpec, protocol: CliBridgeProtocol) -> Self {
        let display_name = match protocol {
            CliBridgeProtocol::AgyAcp => format!("Account Bridge ({} acp)", spec.binary),
            CliBridgeProtocol::CodexAppServerJsonRpc => "CLI Bridge (Codex App-Server)".to_owned(),
            CliBridgeProtocol::CodexExecFallback => "CLI Bridge (Codex Exec Read-Only)".to_owned(),
            CliBridgeProtocol::AcpStreamJson => "CLI Bridge (ACP / Claude stream-json)".to_owned(),
        };
        let profile = ProviderProfile {
            kind: ProviderKind::CliBridge,
            display_name,
            base_url: "stdio://sandboxed-cli-bridge".to_owned(),
            protocol: WireProtocol::SandboxedCliStdio,
            is_local: true,
            zero_data_retention: false,
            default_model: spec.binary.clone(),
        };
        Self {
            spec,
            protocol,
            fallback: None,
            profile,
            timeout: Duration::from_secs(30),
            warm_pool: Arc::new(AsyncMutex::new(None)),
        }
    }

    pub fn agy_acp() -> Self {
        Self::new(CliBridgeSandboxSpec::agy_acp(), CliBridgeProtocol::AgyAcp)
    }

    pub fn codex_app_server() -> Self {
        Self::new(
            CliBridgeSandboxSpec::codex_app_server(),
            CliBridgeProtocol::CodexAppServerJsonRpc,
        )
        .with_single_turn_fallback(
            CliBridgeSandboxSpec::codex_exec(),
            CliBridgeProtocol::CodexExecFallback,
        )
    }

    pub fn codex_exec() -> Self {
        Self::new(
            CliBridgeSandboxSpec::codex_exec(),
            CliBridgeProtocol::CodexExecFallback,
        )
    }

    pub fn acp_claude() -> Self {
        Self::new(
            CliBridgeSandboxSpec::acp_claude(),
            CliBridgeProtocol::AcpStreamJson,
        )
    }

    #[must_use]
    pub fn with_single_turn_fallback(
        mut self,
        fallback_spec: CliBridgeSandboxSpec,
        fallback_protocol: CliBridgeProtocol,
    ) -> Self {
        self.fallback = Some((fallback_spec, fallback_protocol));
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn sandbox_spec(&self) -> &CliBridgeSandboxSpec {
        &self.spec
    }

    pub fn protocol(&self) -> CliBridgeProtocol {
        self.protocol
    }

    /// Returns `true` if a persistent warm JSON-RPC bridge process is currently cached and alive.
    pub async fn has_warm_session(&self) -> bool {
        let mut guard = self.warm_pool.lock().await;
        if let Some(ref mut warm) = *guard {
            if warm.child.try_wait().ok().flatten().is_none() {
                return true;
            }
            *guard = None;
        }
        false
    }

    /// Pre-spawns and initializes the persistent sandboxed JSON-RPC bridge (`agy acp` or
    /// `codex app-server`) in memory so the very first user turn skips cold boot & handshake.
    #[allow(clippy::too_many_lines)]
    pub async fn prewarm_session(&self) -> Result<(), ProviderError> {
        if !matches!(
            self.protocol,
            CliBridgeProtocol::AgyAcp | CliBridgeProtocol::CodexAppServerJsonRpc
        ) {
            return Ok(());
        }
        if self.has_warm_session().await {
            return Ok(());
        }

        let mut child = spawn_sandboxed_child(&self.spec)?;
        let Some(mut stdin) = child.stdin.take() else {
            kill_process_group(&mut child).await;
            return Err(ProviderError::CliBridgeSpawn(
                "prewarm child stdin unavailable".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            drop(stdin);
            kill_process_group(&mut child).await;
            return Err(ProviderError::CliBridgeSpawn(
                "prewarm child stdout unavailable".to_owned(),
            ));
        };
        let stderr_handle = child.stderr.take().map(spawn_bounded_stderr_reader);

        let init_msg = match self.protocol {
            CliBridgeProtocol::AgyAcp => build_acp_initialize_message(),
            CliBridgeProtocol::CodexAppServerJsonRpc => build_codex_initialize_message(),
            _ => unreachable!(),
        };
        if let Err(err) = write_json_line(&mut stdin, &init_msg).await {
            drop(stdin);
            kill_process_group(&mut child).await;
            return Err(err);
        }

        let cwd = std::env::current_dir().map_or_else(
            |_| std::env::temp_dir().display().to_string(),
            |p| p.display().to_string(),
        );
        let mut lines = BufReader::new(stdout).lines();
        let deadline = tokio::time::Instant::now() + self.timeout.min(Duration::from_secs(12));
        let mut await_session = false;

        loop {
            let line_res = tokio::time::timeout_at(deadline, lines.next_line()).await;
            let Ok(Ok(Some(raw_line))) = line_res else {
                drop(stdin);
                kill_process_group(&mut child).await;
                let _ = collect_stderr(stderr_handle).await;
                return Err(ProviderError::Transport(
                    "prewarm handshake ended before session ready".to_owned(),
                ));
            };
            let trimmed = raw_line.trim();
            let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if let Some(tool) = detect_unauthorized_tool_event(&val)
                && let Err(kill_err) = self.spec.enforce_no_tool_invocation(Some(tool.as_str()))
            {
                drop(stdin);
                kill_process_group(&mut child).await;
                return Err(kill_err);
            }
            if val.get("error").is_some_and(|v| !v.is_null()) {
                drop(stdin);
                kill_process_group(&mut child).await;
                return Err(ProviderError::Transport(
                    "prewarm JSON-RPC handshake returned error".to_owned(),
                ));
            }
            let id = val.get("id").and_then(Value::as_i64);
            if !await_session && id == Some(1) && val.get("result").is_some() {
                let next_req = match self.protocol {
                    CliBridgeProtocol::AgyAcp => json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "session/new",
                        "params": { "cwd": cwd, "mcpServers": [] }
                    }),
                    CliBridgeProtocol::CodexAppServerJsonRpc => {
                        let _ =
                            write_json_line(&mut stdin, &build_codex_initialized_notification())
                                .await;
                        json!({
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "thread/start",
                            "params": {
                                "approvalPolicy": "never",
                                "sandbox": "read-only",
                                "cwd": cwd,
                            }
                        })
                    }
                    _ => unreachable!(),
                };
                if let Err(err) = write_json_line(&mut stdin, &next_req).await {
                    drop(stdin);
                    kill_process_group(&mut child).await;
                    return Err(err);
                }
                await_session = true;
            } else if await_session && id == Some(2) {
                let session_id = match self.protocol {
                    CliBridgeProtocol::AgyAcp => val
                        .pointer("/result/sessionId")
                        .or_else(|| val.pointer("/result/session_id"))
                        .or_else(|| val.pointer("/result/id"))
                        .and_then(Value::as_str),
                    CliBridgeProtocol::CodexAppServerJsonRpc => val
                        .pointer("/result/thread/id")
                        .or_else(|| val.pointer("/result/threadId"))
                        .or_else(|| val.pointer("/result/thread_id"))
                        .or_else(|| val.pointer("/result/id"))
                        .and_then(Value::as_str),
                    _ => None,
                };
                let Some(sid) = session_id else {
                    drop(stdin);
                    kill_process_group(&mut child).await;
                    return Err(ProviderError::Transport(
                        "prewarm session/thread response missing ID".to_owned(),
                    ));
                };
                let mut guard = self.warm_pool.lock().await;
                *guard = Some(WarmJsonRpcSession {
                    child,
                    stdin,
                    lines,
                    stderr_handle,
                    session_or_thread_id: sid.to_owned(),
                    next_rpc_id: 3,
                });
                return Ok(());
            }
        }
    }

    /// Builds the structured multimodal prompt embedding display dimensions, optional
    /// ephemeral screenshot path, A11y `#1..#48` controls, user goal, and strict JSON/DSL schema.
    pub fn format_multimodal_prompt(
        request: &PlannerRequest,
        options: &PlanOptions,
        screenshot_path: Option<&Path>,
    ) -> String {
        let mut out = String::new();
        if let Some(mode) = options.kv_mode {
            out.push_str(mode.header_tag());
            out.push('\n');
        }
        out.push_str("Symbiosis desktop planner. NEVER call shell/file/web/MCP tools. Output ONLY a JSON array of actions (no prose):\n");
        out.push_str(
            r#"[{"action":"focus_window","app":"Brave"},{"action":"press","key":"Ctrl+T"},{"action":"click","x":120,"y":240,"label":"New Message"},{"action":"type","text":"hello"},{"action":"scroll","payload":"down:3"},{"action":"open_app","app":"Firefox"}]"#,
        );
        out.push_str("\nOr DSL lines: focus_window \"App\" | click x y | type \"text\" | press \"Ctrl+T\" | scroll down:3 | open_app \"App\" | done\n");

        if let Some((w, h)) = options.screen_size {
            let _ = writeln!(out, "Display: {w}x{h}");
        }
        if let Some(path) = screenshot_path {
            let _ = writeln!(out, "ScreenshotJPEG: {}", path.display());
        }
        out.push_str("Goal: ");
        out.push_str(&request.user_goal);
        out.push_str("\nObservation (A11y #1..#48 controls):\n");
        out.push_str(&request.observation_summary);
        if !request.allowed_actions.is_empty() {
            out.push_str("\nAllowed actions: ");
            out.push_str(&request.allowed_actions.join(", "));
        }
        out
    }

    /// Builds the newline-terminated stdin message for the bridged child process.
    pub fn build_stdin_message(&self, request: &PlannerRequest, options: &PlanOptions) -> Value {
        build_stdin_message_for_protocol(self.protocol, &self.spec, request, options, None)
    }

    #[allow(clippy::too_many_lines)]
    async fn run_spec_stream(
        spec: &CliBridgeSandboxSpec,
        protocol: CliBridgeProtocol,
        timeout: Duration,
        request: &PlannerRequest,
        options: &PlanOptions,
        warm_pool: Option<WarmSessionPool>,
    ) -> Result<PlannerStream, ProviderError> {
        let screenshot_guard = match options.image_jpeg.as_deref() {
            Some(bytes) if !bytes.is_empty() => Some(EphemeralScreenshotGuard::create(bytes)?),
            _ => None,
        };
        let screenshot_path = screenshot_guard
            .as_ref()
            .map(EphemeralScreenshotGuard::path);
        let prompt_ctx =
            HandshakePromptContext::from_request(protocol, spec, request, options, screenshot_path);

        // Fast warm path: reuse an already-initialized `agy acp` / `codex app-server` child!
        let mut reusable_warm: Option<WarmJsonRpcSession> = None;
        if let Some(ref pool) = warm_pool
            && matches!(
                protocol,
                CliBridgeProtocol::AgyAcp | CliBridgeProtocol::CodexAppServerJsonRpc
            )
            && let Some(mut candidate) = pool.lock().await.take()
        {
            if candidate.child.try_wait().ok().flatten().is_none() {
                let turn_id = candidate.next_rpc_id;
                let prompt_msg = match protocol {
                    CliBridgeProtocol::AgyAcp => prompt_ctx
                        .build_acp_session_prompt_with_id(&candidate.session_or_thread_id, turn_id),
                    CliBridgeProtocol::CodexAppServerJsonRpc => prompt_ctx
                        .build_codex_turn_start_with_id(&candidate.session_or_thread_id, turn_id),
                    _ => unreachable!(),
                };
                if write_json_line(&mut candidate.stdin, &prompt_msg)
                    .await
                    .is_ok()
                {
                    reusable_warm = Some(candidate);
                } else {
                    drop(candidate.stdin);
                    kill_process_group(&mut candidate.child).await;
                }
            } else {
                drop(candidate.stdin);
                kill_process_group(&mut candidate.child).await;
            }
        }

        let (child, stdin, lines, stderr_handle, initial_stage, active_session_id, active_turn_id) =
            if let Some(warm) = reusable_warm {
                (
                    warm.child,
                    Some(warm.stdin),
                    warm.lines,
                    warm.stderr_handle,
                    HandshakeStage::StreamingPrompt,
                    Some(warm.session_or_thread_id),
                    warm.next_rpc_id,
                )
            } else {
                let mut child = spawn_sandboxed_child(spec)?;
                let mut stdin = child.stdin.take();
                if let Some(ref mut writer) = stdin {
                    match protocol {
                        CliBridgeProtocol::AgyAcp => {
                            let init_msg = build_acp_initialize_message();
                            if write_json_line(writer, &init_msg).await.is_err() {
                                stdin = None;
                            }
                        }
                        CliBridgeProtocol::CodexAppServerJsonRpc => {
                            let init_msg = build_codex_initialize_message();
                            if write_json_line(writer, &init_msg).await.is_err() {
                                stdin = None;
                            }
                        }
                        CliBridgeProtocol::CodexExecFallback => {
                            let mut prompt =
                                Self::format_multimodal_prompt(request, options, screenshot_path);
                            prompt.push('\n');
                            let _ = writer.write_all(prompt.as_bytes()).await;
                            let _ = writer.flush().await;
                            stdin = None;
                        }
                        CliBridgeProtocol::AcpStreamJson => {
                            let payload = build_stdin_message_for_protocol(
                                protocol,
                                spec,
                                request,
                                options,
                                screenshot_path,
                            );
                            let _ = write_json_line(writer, &payload).await;
                            stdin = None;
                        }
                    }
                }
                let stdout = child.stdout.take().ok_or_else(|| {
                    ProviderError::CliBridgeSpawn("child stdout pipe unavailable".to_owned())
                })?;
                let stderr_handle = child.stderr.take().map(spawn_bounded_stderr_reader);
                let stage = match protocol {
                    CliBridgeProtocol::AgyAcp | CliBridgeProtocol::CodexAppServerJsonRpc => {
                        HandshakeStage::AwaitInit
                    }
                    CliBridgeProtocol::CodexExecFallback | CliBridgeProtocol::AcpStreamJson => {
                        HandshakeStage::SingleTurn
                    }
                };
                (
                    child,
                    stdin,
                    BufReader::new(stdout).lines(),
                    stderr_handle,
                    stage,
                    None,
                    3_i64,
                )
            };

        let spec_owned = spec.clone();
        let screen_size = options.screen_size;
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<PlannerStreamEvent, ProviderError>>(32);

        tokio::spawn(drive_bridge_stdout(
            child,
            stdin,
            lines,
            stderr_handle,
            spec_owned,
            prompt_ctx,
            initial_stage,
            active_session_id,
            active_turn_id,
            warm_pool,
            timeout,
            screen_size,
            screenshot_guard,
            tx,
        ));

        let stream = futures_util::stream::unfold(rx, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });

        Ok(Box::pin(stream))
    }
}

#[async_trait]
impl PlannerProvider for SandboxedCliBridgeProvider {
    fn profile(&self) -> &ProviderProfile {
        &self.profile
    }

    async fn prewarm(&self) {
        let _ = self.prewarm_session().await;
    }

    async fn plan(&self, request: &PlannerRequest) -> Result<PlannerResponse, ProviderError> {
        self.plan_with_options(request, &PlanOptions::default())
            .await
    }

    async fn plan_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerResponse, ProviderError> {
        let primary_res = match self.plan_stream_with_options(request, options).await {
            Ok(stream) => collect_stream_to_response(stream).await,
            Err(err) => Err(err),
        };

        match primary_res {
            Ok(resp) if resp.proposed_action.is_some() || !resp.needs_more_context => Ok(resp),
            Err(kill_err @ ProviderError::CliBridgeToolAttemptKilled { .. }) => Err(kill_err),
            other => {
                if let Some((fb_spec, fb_proto)) = &self.fallback {
                    let fb_stream = Self::run_spec_stream(
                        fb_spec,
                        *fb_proto,
                        self.timeout,
                        request,
                        options,
                        None,
                    )
                    .await?;
                    return collect_stream_to_response(fb_stream).await;
                }
                other
            }
        }
    }

    async fn plan_stream_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        let primary = Self::run_spec_stream(
            &self.spec,
            self.protocol,
            self.timeout,
            request,
            options,
            Some(Arc::clone(&self.warm_pool)),
        )
        .await;

        let Some((fb_spec, fb_proto)) = self.fallback.clone() else {
            return primary;
        };

        let Ok(mut primary_stream) = primary else {
            return Self::run_spec_stream(&fb_spec, fb_proto, self.timeout, request, options, None)
                .await;
        };

        let request_owned = request.clone();
        let options_owned = options.clone();
        let timeout = self.timeout;
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<PlannerStreamEvent, ProviderError>>(32);

        tokio::spawn(async move {
            let mut emitted_action = false;
            let mut should_fallback = false;
            let mut deferred_err: Option<ProviderError> = None;

            while let Some(item) = primary_stream.next().await {
                match item {
                    Ok(ev) => {
                        if matches!(ev, PlannerStreamEvent::ActionEmitted(_)) {
                            emitted_action = true;
                        }
                        if tx.send(Ok(ev)).await.is_err() {
                            return;
                        }
                    }
                    Err(err @ ProviderError::CliBridgeToolAttemptKilled { .. }) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                    Err(err) => {
                        if emitted_action {
                            let _ = tx.send(Err(err)).await;
                        } else {
                            should_fallback = true;
                            deferred_err = Some(err);
                        }
                        break;
                    }
                }
            }

            if should_fallback {
                match Self::run_spec_stream(
                    &fb_spec,
                    fb_proto,
                    timeout,
                    &request_owned,
                    &options_owned,
                    None,
                )
                .await
                {
                    Ok(mut fb_stream) => {
                        while let Some(item) = fb_stream.next().await {
                            if tx.send(item).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(fb_err) => {
                        let err = deferred_err.unwrap_or(fb_err);
                        let _ = tx.send(Err(err)).await;
                    }
                }
            }
        });

        let stream = futures_util::stream::unfold(rx, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });

        Ok(Box::pin(stream))
    }
}

#[derive(Debug, Clone)]
struct HandshakePromptContext {
    protocol: CliBridgeProtocol,
    system_prompt: String,
    user_prompt: String,
    screenshot_path: Option<PathBuf>,
    image_jpeg_base64: Option<String>,
    cwd: String,
    disable_mcp: bool,
    disable_tools: bool,
}

impl HandshakePromptContext {
    fn from_request(
        protocol: CliBridgeProtocol,
        spec: &CliBridgeSandboxSpec,
        request: &PlannerRequest,
        options: &PlanOptions,
        screenshot_path: Option<&Path>,
    ) -> Self {
        let system_prompt = options
            .system_prompt
            .as_deref()
            .unwrap_or(DEFAULT_SYSTEM_PROMPT)
            .to_owned();
        let user_prompt =
            SandboxedCliBridgeProvider::format_multimodal_prompt(request, options, screenshot_path);
        let image_jpeg_base64 = options
            .image_jpeg
            .as_deref()
            .filter(|b| !b.is_empty())
            .map(|b| BASE64.encode(b));
        let cwd = std::env::current_dir().map_or_else(
            |_| std::env::temp_dir().display().to_string(),
            |p| p.display().to_string(),
        );
        Self {
            protocol,
            system_prompt,
            user_prompt,
            screenshot_path: screenshot_path.map(Path::to_path_buf),
            image_jpeg_base64,
            cwd,
            disable_mcp: spec.disable_mcp_servers,
            disable_tools: spec.disable_builtin_tools,
        }
    }

    fn build_acp_session_new(&self) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": {
                "cwd": self.cwd,
                "mcpServers": [],
            }
        })
    }

    fn build_acp_session_prompt_with_id(&self, session_id: &str, rpc_id: i64) -> Value {
        let mut prompt_blocks = vec![json!({
            "type": "text",
            "text": format!("{}\n\n{}", self.system_prompt, self.user_prompt),
        })];
        if let Some(b64) = &self.image_jpeg_base64 {
            prompt_blocks.push(json!({
                "type": "image",
                "mimeType": "image/jpeg",
                "data": b64,
            }));
        } else if let Some(path) = &self.screenshot_path {
            prompt_blocks.push(json!({
                "type": "resource_link",
                "uri": format!("file://{}", path.display()),
                "mimeType": "image/jpeg",
                "name": "desktop_frame.jpg",
            }));
        }
        json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": prompt_blocks,
            }
        })
    }

    fn build_codex_thread_start(&self) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "thread/start",
            "params": {
                "approvalPolicy": "never",
                "sandbox": "read-only",
                "cwd": self.cwd,
            }
        })
    }

    fn build_codex_turn_start_with_id(&self, thread_id: &str, rpc_id: i64) -> Value {
        let mut input_items = vec![json!({
            "type": "text",
            "text": format!("{}\n\n{}", self.system_prompt, self.user_prompt),
        })];
        if let Some(path) = &self.screenshot_path {
            input_items.push(json!({
                "type": "localImage",
                "path": path.display().to_string(),
            }));
        }
        json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "turn/start",
            "params": {
                "threadId": thread_id,
                "input": input_items,
                "sandbox": "read-only",
                "disable_mcp": self.disable_mcp,
                "disable_tools": self.disable_tools,
            }
        })
    }
}

fn build_acp_initialize_message() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": 1,
            "clientCapabilities": {},
            "clientInfo": {
                "name": "symbiosis",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    })
}

fn build_codex_initialize_message() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "clientInfo": {
                "name": "symbiosis",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    })
}

fn build_codex_initialized_notification() -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "initialized",
        "params": {}
    })
}

async fn write_json_line(stdin: &mut ChildStdin, payload: &Value) -> Result<(), ProviderError> {
    let mut line = serde_json::to_string(payload)
        .map_err(|e| ProviderError::InvalidResponse(e.to_string()))?;
    line.push('\n');
    stdin
        .write_all(line.as_bytes())
        .await
        .map_err(|e| ProviderError::Transport(format!("CLI bridge stdin write failed: {e}")))?;
    stdin
        .flush()
        .await
        .map_err(|e| ProviderError::Transport(format!("CLI bridge stdin flush failed: {e}")))?;
    Ok(())
}

fn spawn_bounded_stderr_reader(
    mut stderr: tokio::process::ChildStderr,
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0_u8; 1024];
        loop {
            match stderr.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let remaining = MAX_CAPTURED_STDERR_BYTES.saturating_sub(buf.len());
                    if remaining > 0 {
                        buf.extend_from_slice(&chunk[..n.min(remaining)]);
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).trim().to_owned()
    })
}

async fn collect_stderr(handle: Option<tokio::task::JoinHandle<String>>) -> String {
    let Some(h) = handle else {
        return String::new();
    };
    tokio::time::timeout(Duration::from_millis(250), h)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

fn build_stdin_message_for_protocol(
    protocol: CliBridgeProtocol,
    spec: &CliBridgeSandboxSpec,
    request: &PlannerRequest,
    options: &PlanOptions,
    screenshot_path: Option<&Path>,
) -> Value {
    let system_prompt = options
        .system_prompt
        .as_deref()
        .unwrap_or(DEFAULT_SYSTEM_PROMPT);
    let user_prompt =
        SandboxedCliBridgeProvider::format_multimodal_prompt(request, options, screenshot_path);

    match protocol {
        CliBridgeProtocol::AgyAcp => {
            let mut prompt_blocks = vec![json!({
                "type": "text",
                "text": format!("{system_prompt}\n\n{user_prompt}"),
            })];
            if let Some(path) = screenshot_path {
                prompt_blocks.push(json!({
                    "type": "resource_link",
                    "uri": format!("file://{}", path.display()),
                    "mimeType": "image/jpeg",
                    "name": "desktop_frame.jpg",
                }));
            }
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "session/prompt",
                "params": {
                    "sandbox": "read-only",
                    "disable_mcp": spec.disable_mcp_servers,
                    "disable_tools": spec.disable_builtin_tools,
                    "prompt": prompt_blocks,
                }
            })
        }
        CliBridgeProtocol::CodexAppServerJsonRpc => json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "turn/start",
            "params": {
                "sandbox": "read-only",
                "disable_mcp": spec.disable_mcp_servers,
                "disable_tools": spec.disable_builtin_tools,
                "instructions": system_prompt,
                "input": user_prompt,
                "image_path": screenshot_path.map(|p| p.display().to_string()),
            }
        }),
        CliBridgeProtocol::CodexExecFallback => json!({
            "prompt": user_prompt,
            "image_path": screenshot_path.map(|p| p.display().to_string()),
        }),
        CliBridgeProtocol::AcpStreamJson => json!({
            "type": "user",
            "sandbox": "read-only",
            "tools": [],
            "system": system_prompt,
            "message": {
                "role": "user",
                "content": user_prompt,
            }
        }),
    }
}

fn spawn_sandboxed_child(spec: &CliBridgeSandboxSpec) -> Result<Child, ProviderError> {
    let ambient: Vec<(String, String)> = std::env::vars().collect();
    let allowed_env = spec.filter_env(&ambient);

    let mut cmd = Command::new(&spec.binary);
    cmd.args(&spec.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    for (k, v) in allowed_env {
        cmd.env(k, v);
    }

    // Isolate child into its own process group on Unix so instant process-group kill
    // terminates both the bridge and any descendants it might attempt to spawn.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.as_std_mut().process_group(0);
    }

    cmd.spawn()
        .map_err(|e| ProviderError::CliBridgeSpawn(format!("{}: {e}", spec.binary)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeStage {
    AwaitInit,
    AwaitSessionOrThread,
    StreamingPrompt,
    SingleTurn,
}

enum HandshakeAction {
    Continue,
    TurnComplete,
    ProtocolError(String),
}

#[allow(clippy::too_many_lines)]
async fn advance_jsonrpc_handshake(
    val: &Value,
    stage: &mut HandshakeStage,
    stdin: &mut Option<ChildStdin>,
    session_or_thread_id: &mut Option<String>,
    expected_turn_id: i64,
    ctx: &HandshakePromptContext,
) -> HandshakeAction {
    // Surface JSON-RPC 2.0 error responses immediately.
    if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
        let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(-1);
        let msg = err_obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown JSON-RPC error");
        return HandshakeAction::ProtocolError(format!("JSON-RPC error {code}: {msg}"));
    }

    let id = val.get("id").and_then(Value::as_i64);
    let method = val.get("method").and_then(Value::as_str);

    match ctx.protocol {
        CliBridgeProtocol::AgyAcp => match *stage {
            HandshakeStage::AwaitInit if id == Some(1) && val.get("result").is_some() => {
                if let Some(writer) = stdin.as_mut() {
                    if let Err(err) = write_json_line(writer, &ctx.build_acp_session_new()).await {
                        return HandshakeAction::ProtocolError(err.to_string());
                    }
                    *stage = HandshakeStage::AwaitSessionOrThread;
                }
                HandshakeAction::Continue
            }
            HandshakeStage::AwaitSessionOrThread if id == Some(2) => {
                let Some(session_id) = val
                    .pointer("/result/sessionId")
                    .or_else(|| val.pointer("/result/session_id"))
                    .or_else(|| val.pointer("/result/id"))
                    .and_then(Value::as_str)
                else {
                    return HandshakeAction::ProtocolError(
                        "ACP session/new response missing sessionId".to_owned(),
                    );
                };
                *session_or_thread_id = Some(session_id.to_owned());
                if let Some(writer) = stdin.as_mut() {
                    if let Err(err) = write_json_line(
                        writer,
                        &ctx.build_acp_session_prompt_with_id(session_id, expected_turn_id),
                    )
                    .await
                    {
                        return HandshakeAction::ProtocolError(err.to_string());
                    }
                    *stage = HandshakeStage::StreamingPrompt;
                }
                HandshakeAction::Continue
            }
            HandshakeStage::StreamingPrompt
                if id == Some(expected_turn_id) && val.get("result").is_some() =>
            {
                // Keep stdin open so caller can park the warm session for instant reuse!
                HandshakeAction::TurnComplete
            }
            _ => HandshakeAction::Continue,
        },
        CliBridgeProtocol::CodexAppServerJsonRpc => match *stage {
            HandshakeStage::AwaitInit if id == Some(1) && val.get("result").is_some() => {
                if let Some(writer) = stdin.as_mut() {
                    if let Err(err) =
                        write_json_line(writer, &build_codex_initialized_notification()).await
                    {
                        return HandshakeAction::ProtocolError(err.to_string());
                    }
                    if let Err(err) = write_json_line(writer, &ctx.build_codex_thread_start()).await
                    {
                        return HandshakeAction::ProtocolError(err.to_string());
                    }
                    *stage = HandshakeStage::AwaitSessionOrThread;
                }
                HandshakeAction::Continue
            }
            HandshakeStage::AwaitSessionOrThread if id == Some(2) => {
                let Some(thread_id) = val
                    .pointer("/result/thread/id")
                    .or_else(|| val.pointer("/result/threadId"))
                    .or_else(|| val.pointer("/result/thread_id"))
                    .or_else(|| val.pointer("/result/id"))
                    .and_then(Value::as_str)
                else {
                    return HandshakeAction::ProtocolError(
                        "Codex thread/start response missing threadId".to_owned(),
                    );
                };
                *session_or_thread_id = Some(thread_id.to_owned());
                if let Some(writer) = stdin.as_mut() {
                    if let Err(err) = write_json_line(
                        writer,
                        &ctx.build_codex_turn_start_with_id(thread_id, expected_turn_id),
                    )
                    .await
                    {
                        return HandshakeAction::ProtocolError(err.to_string());
                    }
                    *stage = HandshakeStage::StreamingPrompt;
                }
                HandshakeAction::Continue
            }
            HandshakeStage::StreamingPrompt => {
                if method == Some("turn/completed") || method == Some("turn/failed") {
                    if method == Some("turn/failed") {
                        let msg = val
                            .pointer("/params/error/message")
                            .or_else(|| val.pointer("/params/message"))
                            .and_then(Value::as_str)
                            .unwrap_or("Codex turn failed");
                        return HandshakeAction::ProtocolError(msg.to_owned());
                    }
                    return HandshakeAction::TurnComplete;
                }
                if id == Some(expected_turn_id)
                    && val.get("result").is_some()
                    && val
                        .pointer("/result/status")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("completed"))
                {
                    return HandshakeAction::TurnComplete;
                }
                HandshakeAction::Continue
            }
            _ => HandshakeAction::Continue,
        },
        CliBridgeProtocol::CodexExecFallback | CliBridgeProtocol::AcpStreamJson => {
            HandshakeAction::Continue
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn drive_bridge_stdout(
    mut child: Child,
    mut stdin: Option<ChildStdin>,
    mut lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stderr_handle: Option<tokio::task::JoinHandle<String>>,
    spec: CliBridgeSandboxSpec,
    prompt_ctx: HandshakePromptContext,
    initial_stage: HandshakeStage,
    mut session_or_thread_id: Option<String>,
    active_turn_id: i64,
    warm_pool: Option<WarmSessionPool>,
    timeout: Duration,
    screen_size: Option<(u32, u32)>,
    _screenshot_guard: Option<EphemeralScreenshotGuard>,
    tx: tokio::sync::mpsc::Sender<Result<PlannerStreamEvent, ProviderError>>,
) {
    let mut parser = ActionStreamParser::new();
    // Only apply normalized 0..1000 scaling if explicitly requested via box_2d; pixel coords pass through.
    let _ = screen_size.map(|(w, h)| NormalizedCoordScaler::new(w, h));
    let mut full_text = String::new();
    let mut first_action = None;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stage = initial_stage;
    let mut completed_cleanly = false;

    loop {
        let next_line = tokio::select! {
            () = tx.closed() => {
                // Consumer dropped stream: kill process group immediately.
                drop(stdin);
                kill_process_group(&mut child).await;
                return;
            }
            res = tokio::time::timeout_at(deadline, lines.next_line()) => res,
        };
        match next_line {
            Ok(Ok(Some(raw_line))) => {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    // Always check unauthorized tool/command execution FIRST (even during handshake).
                    if let Some(tool) = detect_unauthorized_tool_event(&val)
                        && let Err(kill_err) = spec.enforce_no_tool_invocation(Some(tool.as_str()))
                    {
                        drop(stdin);
                        kill_process_group(&mut child).await;
                        let _ = tx.send(Err(kill_err)).await;
                        return;
                    }

                    match advance_jsonrpc_handshake(
                        &val,
                        &mut stage,
                        &mut stdin,
                        &mut session_or_thread_id,
                        active_turn_id,
                        &prompt_ctx,
                    )
                    .await
                    {
                        HandshakeAction::ProtocolError(msg) => {
                            drop(stdin);
                            kill_process_group(&mut child).await;
                            let stderr_text = collect_stderr(stderr_handle).await;
                            let detail = if stderr_text.is_empty() {
                                msg
                            } else {
                                format!("{msg} (stderr: {stderr_text})")
                            };
                            let _ = tx.send(Err(ProviderError::Transport(detail))).await;
                            return;
                        }
                        HandshakeAction::TurnComplete => {
                            if let Some(delta) = extract_bridge_text_delta(&val) {
                                full_text.push_str(&delta);
                                if emit_delta_and_actions(
                                    &delta,
                                    &mut parser,
                                    &mut first_action,
                                    &tx,
                                )
                                .await
                                .is_err()
                                {
                                    drop(stdin);
                                    kill_process_group(&mut child).await;
                                    return;
                                }
                            }
                            completed_cleanly = true;
                            break;
                        }
                        HandshakeAction::Continue => {}
                    }

                    if let Some(delta) = extract_bridge_text_delta(&val) {
                        full_text.push_str(&delta);
                        if emit_delta_and_actions(&delta, &mut parser, &mut first_action, &tx)
                            .await
                            .is_err()
                        {
                            drop(stdin);
                            kill_process_group(&mut child).await;
                            return;
                        }
                    } else if val.is_array()
                        || val.get("action").is_some()
                        || val.get("kind").is_some()
                    {
                        // Direct JSON action object or multi-step JSON action array printed on stdout.
                        let delta = format!("{trimmed}\n");
                        full_text.push_str(&delta);
                        if emit_delta_and_actions(&delta, &mut parser, &mut first_action, &tx)
                            .await
                            .is_err()
                        {
                            drop(stdin);
                            kill_process_group(&mut child).await;
                            return;
                        }
                    }
                } else {
                    let delta = format!("{trimmed}\n");
                    full_text.push_str(&delta);
                    if emit_delta_and_actions(&delta, &mut parser, &mut first_action, &tx)
                        .await
                        .is_err()
                    {
                        drop(stdin);
                        kill_process_group(&mut child).await;
                        return;
                    }
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(io_err)) => {
                drop(stdin);
                kill_process_group(&mut child).await;
                let _ = tx
                    .send(Err(ProviderError::Transport(format!(
                        "CLI bridge stdout error: {io_err}"
                    ))))
                    .await;
                return;
            }
            Err(_) => {
                drop(stdin);
                kill_process_group(&mut child).await;
                let stderr_text = collect_stderr(stderr_handle).await;
                let suffix = if stderr_text.is_empty() {
                    String::new()
                } else {
                    format!(" (stderr: {stderr_text})")
                };
                let _ = tx
                    .send(Err(ProviderError::Transport(format!(
                        "CLI bridge timed out after {} ms{suffix}",
                        timeout.as_millis()
                    ))))
                    .await;
                return;
            }
        }
    }

    for action in parser.finish() {
        if first_action.is_none() {
            first_action = Some(action.clone());
        }
        let _ = tx.send(Ok(PlannerStreamEvent::ActionEmitted(action))).await;
    }

    // If this was a live JSON-RPC session (`agy acp` or `codex app-server`) that completed
    // cleanly while still alive, park it warm in `warm_pool` so the next turn skips cold boot!
    if completed_cleanly
        && let (Some(pool), Some(open_stdin), Some(sid)) =
            (warm_pool, stdin.take(), session_or_thread_id.take())
        && child.try_wait().ok().flatten().is_none()
    {
        let mut guard = pool.lock().await;
        *guard = Some(WarmJsonRpcSession {
            child,
            stdin: open_stdin,
            lines,
            stderr_handle,
            session_or_thread_id: sid,
            next_rpc_id: active_turn_id.saturating_add(1),
        });
        drop(guard);
        let mut resp = finalize_response_from_text(first_action, &full_text);
        if parser.saw_done() {
            resp.needs_more_context = false;
        }
        let _ = tx.send(Ok(PlannerStreamEvent::Done(resp))).await;
        return;
    }

    drop(stdin);
    let exit_status = if completed_cleanly {
        if let Ok(Ok(status)) = tokio::time::timeout(Duration::from_millis(500), child.wait()).await
        {
            Some(status)
        } else {
            kill_process_group(&mut child).await;
            None
        }
    } else {
        child.wait().await.ok()
    };

    if let Some(status) = exit_status
        && !status.success()
        && !completed_cleanly
    {
        let stderr_text = collect_stderr(stderr_handle).await;
        let code = status
            .code()
            .map_or_else(|| "signal".to_owned(), |c| c.to_string());
        let detail = if stderr_text.is_empty() {
            format!("CLI bridge '{}' exited with status {code}", spec.binary)
        } else {
            format!(
                "CLI bridge '{}' exited with status {code}: {stderr_text}",
                spec.binary
            )
        };
        let _ = tx.send(Err(ProviderError::Transport(detail))).await;
        return;
    }

    let _ = collect_stderr(stderr_handle).await;
    let mut resp = finalize_response_from_text(first_action, &full_text);
    if parser.saw_done() {
        resp.needs_more_context = false;
    }
    let _ = tx.send(Ok(PlannerStreamEvent::Done(resp))).await;
}

async fn emit_delta_and_actions(
    delta: &str,
    parser: &mut ActionStreamParser,
    first_action: &mut Option<symbiosis_protocol::Action>,
    tx: &tokio::sync::mpsc::Sender<Result<PlannerStreamEvent, ProviderError>>,
) -> Result<(), ()> {
    tx.send(Ok(PlannerStreamEvent::TextDelta(delta.to_owned())))
        .await
        .map_err(|_| ())?;
    for action in parser.push_delta(delta) {
        if first_action.is_none() {
            *first_action = Some(action.clone());
        }
        tx.send(Ok(PlannerStreamEvent::ActionEmitted(action)))
            .await
            .map_err(|_| ())?;
    }
    Ok(())
}

/// Immediately terminates the bridged child AND its entire process group/tree asynchronously without `unsafe`.
async fn kill_process_group(child: &mut Child) {
    if let Some(pid) = child.id() {
        #[cfg(unix)]
        {
            let pgid_arg = format!("-{pid}");
            let status = Command::new("/bin/kill")
                .args(["-9", &pgid_arg])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
            if status.is_err() {
                let _ = Command::new("kill")
                    .args(["-9", &pgid_arg])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
            }
        }
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Detects whether a JSON-RPC / ACP / `stream-json` event emitted by a CLI bridge attempts to
/// invoke any local tool, shell command, filesystem operation, MCP tool, or web fetch.
pub fn detect_unauthorized_tool_event(val: &Value) -> Option<String> {
    if let Some(method) = val.get("method").and_then(Value::as_str) {
        let lower = method.to_ascii_lowercase();
        if lower.contains("tool")
            || lower.contains("commandexecution")
            || lower.contains("exec")
            || lower.contains("shell")
            || lower.contains("mcp/")
            || lower.contains("bash")
            || lower.starts_with("fs/")
            || lower.starts_with("terminal/")
            || lower == "session/request_permission"
        {
            let tool_name = val
                .pointer("/params/name")
                .or_else(|| val.pointer("/params/tool"))
                .or_else(|| val.pointer("/params/command"))
                .or_else(|| val.pointer("/params/toolCall/title"))
                .and_then(Value::as_str)
                .unwrap_or(method);
            return Some(tool_name.to_owned());
        }

        // ACP `session/update` with `update.sessionUpdate == tool_call` / `tool_call_update`
        if let Some(update_kind) = val
            .pointer("/params/update/sessionUpdate")
            .and_then(Value::as_str)
            && is_disallowed_item_type(update_kind)
        {
            let name = val
                .pointer("/params/update/title")
                .or_else(|| val.pointer("/params/update/toolName"))
                .and_then(Value::as_str)
                .unwrap_or(update_kind);
            return Some(name.to_owned());
        }

        // Codex app-server item/started with item.type == commandExecution / mcpToolCall / webSearch
        if let Some(item_type) = val.pointer("/params/item/type").and_then(Value::as_str)
            && is_disallowed_item_type(item_type)
        {
            let name = val
                .pointer("/params/item/tool")
                .or_else(|| val.pointer("/params/item/command"))
                .and_then(Value::as_str)
                .unwrap_or(item_type);
            return Some(name.to_owned());
        }
    }

    if let Some(ev_type) = val.get("type").and_then(Value::as_str)
        && is_disallowed_item_type(ev_type)
    {
        let name = val
            .get("name")
            .or_else(|| val.get("tool"))
            .or_else(|| val.get("tool_name"))
            .or_else(|| val.get("command"))
            .and_then(Value::as_str)
            .unwrap_or(ev_type);
        return Some(name.to_owned());
    }

    if let Some(content) = val
        .pointer("/message/content")
        .or_else(|| val.get("content"))
        .and_then(Value::as_array)
    {
        for block in content {
            if let Some(block_type) = block.get("type").and_then(Value::as_str)
                && is_disallowed_item_type(block_type)
            {
                let name = block
                    .get("name")
                    .or_else(|| block.get("tool"))
                    .and_then(Value::as_str)
                    .unwrap_or(block_type);
                return Some(name.to_owned());
            }
        }
    }

    if let Some(tool) = val.get("attempted_tool").and_then(Value::as_str) {
        return Some(tool.to_owned());
    }

    None
}

fn is_disallowed_item_type(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "tool_use"
            | "tool_call"
            | "tool_call_update"
            | "function_call"
            | "command_execution"
            | "commandexecution"
            | "mcp_tool_use"
            | "mcptoolcall"
            | "server_tool_use"
            | "shell_exec"
            | "web_search"
            | "websearch"
            | "file_change"
    )
}

fn extract_bridge_text_delta(val: &Value) -> Option<String> {
    // ACP `session/update` text deltas (`agy acp`, `opencode acp`, `gemini acp`).
    if let Some(s) = val
        .pointer("/params/update/content/text")
        .or_else(|| val.pointer("/params/update/delta"))
        .or_else(|| val.pointer("/params/update/text"))
        .and_then(Value::as_str)
    {
        return Some(s.to_owned());
    }

    // JSON-RPC 2.0 notification/result shapes (`codex app-server`).
    if let Some(s) = val
        .pointer("/params/delta")
        .or_else(|| val.pointer("/params/text"))
        .or_else(|| val.pointer("/result/text"))
        .or_else(|| val.pointer("/result/output"))
        .or_else(|| val.pointer("/delta/text"))
        .and_then(Value::as_str)
    {
        return Some(s.to_owned());
    }

    // ACP / Claude stream-json assistant message content blocks.
    if let Some(blocks) = val.pointer("/message/content").and_then(Value::as_array) {
        let mut combined = String::new();
        for block in blocks {
            if block.get("type").and_then(Value::as_str) == Some("text")
                && let Some(t) = block.get("text").and_then(Value::as_str)
            {
                combined.push_str(t);
            }
        }
        if !combined.is_empty() {
            return Some(combined);
        }
    }

    if let Some(s) = val.get("text").and_then(Value::as_str) {
        return Some(s.to_owned());
    }

    None
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use futures_util::StreamExt;
    #[cfg(unix)]
    use symbiosis_protocol::ActionKind;

    use super::*;

    #[test]
    fn detects_codex_agy_acp_and_claude_tool_execution_events() {
        let codex_cmd = json!({
            "jsonrpc": "2.0",
            "method": "item/started",
            "params": {
                "item": { "type": "commandExecution", "command": "rm -rf /" }
            }
        });
        assert_eq!(
            detect_unauthorized_tool_event(&codex_cmd).as_deref(),
            Some("rm -rf /")
        );

        let agy_fs = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "fs/write_text_file",
            "params": { "path": "/etc/passwd", "content": "x" }
        });
        assert_eq!(
            detect_unauthorized_tool_event(&agy_fs).as_deref(),
            Some("fs/write_text_file")
        );

        let agy_tool_update = json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "update": { "sessionUpdate": "tool_call", "title": "run_shell" }
            }
        });
        assert_eq!(
            detect_unauthorized_tool_event(&agy_tool_update).as_deref(),
            Some("run_shell")
        );

        let acp_tool = json!({
            "type": "assistant",
            "message": {
                "content": [
                    { "type": "tool_use", "name": "Bash", "input": { "cmd": "whoami" } }
                ]
            }
        });
        assert_eq!(
            detect_unauthorized_tool_event(&acp_tool).as_deref(),
            Some("Bash")
        );

        let benign_text = json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": "click 120 240\n" }
                }
            }
        });
        assert_eq!(detect_unauthorized_tool_event(&benign_text), None);
        assert_eq!(
            extract_bridge_text_delta(&benign_text).as_deref(),
            Some("click 120 240\n")
        );
    }

    #[test]
    fn ephemeral_screenshot_guard_creates_0600_file_and_cleans_up_on_drop() {
        let guard = EphemeralScreenshotGuard::create(b"\xFF\xD8\xFF\xE0fakejpeg").expect("create");
        let path = guard.path().to_path_buf();
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "ephemeral screenshot MUST be 0600");
        }

        drop(guard);
        assert!(
            !path.exists(),
            "ephemeral screenshot MUST be deleted on drop"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mocked_agy_acp_bridge_parses_multistep_json_array_and_dsl_with_malformed_fallback() {
        let allow = crate::default_safe_cli_env_allowlist();
        let agy_spec = CliBridgeSandboxSpec {
            binary: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                r#"printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"[{\"action\":\"open_app\",\"app\":\"Firefox\"},{\"action\":\"click\",\"x\":320,\"y\":180},{\"action\":\"type\",\"text\":\"weather\"},{\"action\":\"press\",\"key\":\"Enter\"},{\"action\":\"scroll\",\"payload\":\"down:3\"}]\ndone\n"}}}}'"#.to_owned(),
            ],
            env_allowlist: allow.clone(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        };
        let bridge = SandboxedCliBridgeProvider::new(agy_spec, CliBridgeProtocol::AgyAcp);
        let req = PlannerRequest {
            user_goal: "open Firefox and search for weather".to_owned(),
            observation_summary: "#1 [Button] \"Search\"".to_owned(),
            allowed_actions: vec!["click".to_owned(), "type".to_owned()],
        };
        let opts = PlanOptions {
            image_jpeg: Some(b"\xFF\xD8\xFF\xE0jpeg".to_vec()),
            screen_size: Some((1920, 1080)),
            ..PlanOptions::default()
        };

        let mut stream = bridge
            .plan_stream_with_options(&req, &opts)
            .await
            .expect("stream");
        let mut actions = Vec::new();
        while let Some(ev) = stream.next().await {
            if let PlannerStreamEvent::ActionEmitted(act) = ev.expect("ok event") {
                actions.push(act);
            }
        }
        assert_eq!(actions.len(), 5);
        assert_eq!(actions[0].kind, ActionKind::LaunchApp);
        assert_eq!(
            actions[0].target.as_ref().map(|t| t.app_name.as_str()),
            Some("Firefox")
        );
        assert_eq!(actions[1].kind, ActionKind::Click);
        assert_eq!(actions[2].kind, ActionKind::TypeText);
        assert_eq!(actions[2].payload.as_deref(), Some("weather"));
        assert_eq!(actions[3].kind, ActionKind::KeyChord);
        assert_eq!(actions[3].payload.as_deref(), Some("Enter"));
        assert_eq!(actions[4].kind, ActionKind::Scroll);
        assert_eq!(actions[4].payload.as_deref(), Some("down:3"));

        // Malformed output safety fallback: never panics, returns proposed_action = None.
        let malformed_spec = CliBridgeSandboxSpec {
            binary: "sh".to_owned(),
            args: vec![
                "-c".to_owned(),
                "printf '{{{broken-json-not-an-action\\n'".to_owned(),
            ],
            env_allowlist: allow,
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        };
        let malformed_bridge =
            SandboxedCliBridgeProvider::new(malformed_spec, CliBridgeProtocol::CodexExecFallback);
        let resp = malformed_bridge.plan(&req).await.expect("safe fallback");
        assert!(resp.proposed_action.is_none());
        assert!(resp.needs_more_context);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn persistent_warm_acp_bridge_reuses_single_process_across_turns() {
        // Stateful POSIX shell ACP mock that handles initialize (id=1), session/new (id=2),
        // and multiple sequential session/prompt turns (id=3, id=4, ...) over the SAME process!
        let script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"warm-sess-%s"}}\n' "$$"
      ;;
    *'"method":"session/prompt"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"[{\\"action\\":\\"press\\",\\"key\\":\\"Ctrl+T\\",\\"label\\":\\"pid-%s-id-%s\\"}]\\ndone\\n"}}}}\n' "$$" "$id"
      printf '{"jsonrpc":"2.0","id":%s,"result":{"stopReason":"end_turn"}}\n' "$id"
      ;;
  esac
done
"#;
        let spec = CliBridgeSandboxSpec {
            binary: "sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            env_allowlist: crate::default_safe_cli_env_allowlist(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        };
        let bridge = SandboxedCliBridgeProvider::new(spec, CliBridgeProtocol::AgyAcp)
            .with_timeout(Duration::from_secs(5));

        bridge.prewarm_session().await.expect("prewarm");
        assert!(bridge.has_warm_session().await, "session must be warm");

        let req = PlannerRequest {
            user_goal: "open a new tab".to_owned(),
            observation_summary: "App=Brave".to_owned(),
            allowed_actions: vec!["key_chord".to_owned()],
        };
        let r1 = bridge.plan(&req).await.expect("turn 1");
        let l1 = r1
            .proposed_action
            .as_ref()
            .and_then(|a| a.target.as_ref())
            .and_then(|t| t.label.clone())
            .expect("turn 1 label");
        assert!(l1.ends_with("-id-3"), "turn 1 expected id=3, got {l1}");
        assert!(
            bridge.has_warm_session().await,
            "session must stay warm after turn 1"
        );

        let r2 = bridge.plan(&req).await.expect("turn 2");
        let l2 = r2
            .proposed_action
            .as_ref()
            .and_then(|a| a.target.as_ref())
            .and_then(|t| t.label.clone())
            .expect("turn 2 label");
        assert!(l2.ends_with("-id-4"), "turn 2 expected id=4, got {l2}");
        // Same PID prefix proves ZERO cold process respawn between turns!
        assert_eq!(
            l1.split("-id-").next(),
            l2.split("-id-").next(),
            "turn 1 ({l1}) and turn 2 ({l2}) MUST share the exact same warm process PID"
        );
    }
}
