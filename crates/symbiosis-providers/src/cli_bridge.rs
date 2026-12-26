//! Opt-in sandboxed CLI subscription bridge (`codex app-server --listen stdio://` JSON-RPC 2.0
//! and ACP / `claude -p --input-format stream-json --tools ""`).
//!
//! Strictly governed by [`CliBridgeSandboxSpec`]:
//! - `env_clear()` + explicit allowlist (ZERO API keys passed to child)
//! - Read-only sandbox flags & disabled MCP/shell/web tools
//! - Instant process-group termination if the child emits ANY unauthorized tool/command event

use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

use crate::http::ActionStreamParser;
use crate::{
    CliBridgeSandboxSpec, DEFAULT_SYSTEM_PROMPT, PlanOptions, PlannerProvider, PlannerRequest,
    PlannerResponse, PlannerStream, PlannerStreamEvent, ProviderError, ProviderKind,
    ProviderProfile, WireProtocol, collect_stream_to_response, finalize_response_from_text,
    format_planner_user_message,
};

/// Wire protocol spoken by the sandboxed CLI bridge child process over stdio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliBridgeProtocol {
    /// `codex app-server --listen stdio://` newline-delimited JSON-RPC 2.0.
    CodexAppServerJsonRpc,
    /// ACP / `claude -p --input-format stream-json --output-format stream-json --tools ""`.
    AcpStreamJson,
}

/// Real subprocess runner governed by [`CliBridgeSandboxSpec`].
#[derive(Debug, Clone)]
pub struct SandboxedCliBridgeProvider {
    spec: CliBridgeSandboxSpec,
    protocol: CliBridgeProtocol,
    profile: ProviderProfile,
    timeout: Duration,
}

impl SandboxedCliBridgeProvider {
    pub fn new(spec: CliBridgeSandboxSpec, protocol: CliBridgeProtocol) -> Self {
        let display_name = match protocol {
            CliBridgeProtocol::CodexAppServerJsonRpc => "CLI Bridge (Codex App-Server)",
            CliBridgeProtocol::AcpStreamJson => "CLI Bridge (ACP / Claude stream-json)",
        };
        let profile = ProviderProfile {
            kind: ProviderKind::CliBridge,
            display_name: display_name.to_owned(),
            base_url: "stdio://sandboxed-cli-bridge".to_owned(),
            protocol: WireProtocol::SandboxedCliStdio,
            is_local: true,
            zero_data_retention: false,
            default_model: spec.binary.clone(),
        };
        Self {
            spec,
            protocol,
            profile,
            timeout: Duration::from_secs(30),
        }
    }

    pub fn codex_app_server() -> Self {
        Self::new(
            CliBridgeSandboxSpec::codex_app_server(),
            CliBridgeProtocol::CodexAppServerJsonRpc,
        )
    }

    pub fn acp_claude() -> Self {
        Self::new(
            CliBridgeSandboxSpec::acp_claude(),
            CliBridgeProtocol::AcpStreamJson,
        )
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn sandbox_spec(&self) -> &CliBridgeSandboxSpec {
        &self.spec
    }

    /// Builds the newline-terminated stdin message for the bridged child process.
    pub fn build_stdin_message(&self, request: &PlannerRequest, options: &PlanOptions) -> Value {
        let system_prompt = options
            .system_prompt
            .as_deref()
            .unwrap_or(DEFAULT_SYSTEM_PROMPT);
        let user_prompt = format_planner_user_message(request, options);

        match self.protocol {
            CliBridgeProtocol::CodexAppServerJsonRpc => json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "turn/start",
                "params": {
                    "sandbox": "read-only",
                    "disable_mcp": self.spec.disable_mcp_servers,
                    "disable_tools": self.spec.disable_builtin_tools,
                    "instructions": system_prompt,
                    "input": user_prompt,
                }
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

    fn spawn_sandboxed_child(&self) -> Result<Child, ProviderError> {
        let ambient: Vec<(String, String)> = std::env::vars().collect();
        let allowed_env = self.spec.filter_env(&ambient);

        let mut cmd = Command::new(&self.spec.binary);
        cmd.args(&self.spec.args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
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
            .map_err(|e| ProviderError::CliBridgeSpawn(format!("{}: {e}", self.spec.binary)))
    }
}

#[async_trait]
impl PlannerProvider for SandboxedCliBridgeProvider {
    fn profile(&self) -> &ProviderProfile {
        &self.profile
    }

    async fn plan(&self, request: &PlannerRequest) -> Result<PlannerResponse, ProviderError> {
        let stream = self.plan_stream(request).await?;
        collect_stream_to_response(stream).await
    }

    async fn plan_stream_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        let mut child = self.spawn_sandboxed_child()?;
        let stdin_payload = self.build_stdin_message(request, options);

        if let Some(mut stdin) = child.stdin.take() {
            let mut line = serde_json::to_string(&stdin_payload)
                .map_err(|e| ProviderError::InvalidResponse(e.to_string()))?;
            line.push('\n');
            let _ = stdin.write_all(line.as_bytes()).await;
            let _ = stdin.flush().await;
            drop(stdin);
        }

        let stdout = child.stdout.take().ok_or_else(|| {
            ProviderError::CliBridgeSpawn("child stdout pipe unavailable".to_owned())
        })?;

        let spec = self.spec.clone();
        let timeout = self.timeout;

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<PlannerStreamEvent, ProviderError>>(32);

        tokio::spawn(drive_bridge_stdout(child, stdout, spec, timeout, tx));

        let stream = futures_util::stream::unfold(rx, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });

        Ok(Box::pin(stream))
    }
}

async fn drive_bridge_stdout(
    mut child: Child,
    stdout: tokio::process::ChildStdout,
    spec: CliBridgeSandboxSpec,
    timeout: Duration,
    tx: tokio::sync::mpsc::Sender<Result<PlannerStreamEvent, ProviderError>>,
) {
    let mut lines = BufReader::new(stdout).lines();
    let mut parser = ActionStreamParser::new();
    let mut full_text = String::new();
    let mut first_action = None;
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let next_line = tokio::time::timeout_at(deadline, lines.next_line()).await;
        match next_line {
            Ok(Ok(Some(raw_line))) => {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    if let Some(tool) = detect_unauthorized_tool_event(&val)
                        && let Err(kill_err) = spec.enforce_no_tool_invocation(Some(tool.as_str()))
                    {
                        kill_process_group(&mut child).await;
                        let _ = tx.send(Err(kill_err)).await;
                        return;
                    }

                    if let Some(delta) = extract_bridge_text_delta(&val) {
                        full_text.push_str(&delta);
                        if emit_delta_and_actions(&delta, &mut parser, &mut first_action, &tx)
                            .await
                            .is_err()
                        {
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
                        kill_process_group(&mut child).await;
                        return;
                    }
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(io_err)) => {
                kill_process_group(&mut child).await;
                let _ = tx
                    .send(Err(ProviderError::Transport(format!(
                        "CLI bridge stdout error: {io_err}"
                    ))))
                    .await;
                return;
            }
            Err(_) => {
                kill_process_group(&mut child).await;
                let _ = tx
                    .send(Err(ProviderError::Transport(format!(
                        "CLI bridge timed out after {} ms",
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

    let _ = child.wait().await;
    let resp = finalize_response_from_text(first_action, &full_text);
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

/// Immediately terminates the bridged child AND its entire process group/tree without `unsafe`.
async fn kill_process_group(child: &mut Child) {
    if let Some(pid) = child.id() {
        #[cfg(unix)]
        {
            let pgid_arg = format!("-{pid}");
            let status = std::process::Command::new("/bin/kill")
                .args(["-9", &pgid_arg])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if status.is_err() {
                let _ = std::process::Command::new("kill")
                    .args(["-9", &pgid_arg])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        #[cfg(windows)]
        {
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/T", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Detects whether a JSON-RPC / `stream-json` event emitted by a CLI bridge attempts to
/// invoke any local tool, shell command, MCP tool, or web fetch.
pub fn detect_unauthorized_tool_event(val: &Value) -> Option<String> {
    if let Some(method) = val.get("method").and_then(Value::as_str) {
        let lower = method.to_ascii_lowercase();
        if lower.contains("tool")
            || lower.contains("commandexecution")
            || lower.contains("exec")
            || lower.contains("shell")
            || lower.contains("mcp/")
            || lower.contains("bash")
        {
            let tool_name = val
                .pointer("/params/name")
                .or_else(|| val.pointer("/params/tool"))
                .or_else(|| val.pointer("/params/command"))
                .and_then(Value::as_str)
                .unwrap_or(method);
            return Some(tool_name.to_owned());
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
    // JSON-RPC 2.0 notification/result shapes (`codex app-server`).
    if let Some(s) = val
        .pointer("/params/delta")
        .or_else(|| val.pointer("/params/text"))
        .or_else(|| val.pointer("/result/text"))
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
    use super::*;

    #[test]
    fn detects_codex_and_acp_tool_execution_events() {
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
            "method": "item/agentMessage/delta",
            "params": { "delta": "CLICK(120, 240)\n" }
        });
        assert_eq!(detect_unauthorized_tool_event(&benign_text), None);
    }
}
