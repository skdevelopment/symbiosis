//! Stdio JSON-RPC 2.0 MCP server supporting the `2026-07-28` and `2024-11-05` MCP specs.
//!
//! Connects MCP tools (`symbiosis_observe`, `symbiosis_propose_action`, `symbiosis_status`,
//! `symbiosis_stop`) to a live [`Orchestrator`] / [`DesktopDriver`] session while enforcing:
//! - Observe-First single-use 30-second epoch tokens (`symbiosis_observe` -> `symbiosis_propose_action`)
//! - L0 [`SafetyGate`] risk classification and `CommitGuard` anti-double-submit protection
//! - Structural compile-time inability to forge [`symbiosis_policy::ReviewApproval`] tokens

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use symbiosis_broker::{Orchestrator, OrchestratorConfig};
use symbiosis_os::{DesktopDriver, FakeDesktop};
use symbiosis_policy::SafetyGate;
use symbiosis_protocol::{
    Action, ChallengeNonce, ControlRole, Mode, OBSERVE_TOKEN_TTL_MS, ObserveToken, RiskTier,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub const SUPPORTED_MCP_VERSIONS: &[&str] = &["2026-07-28", "2024-11-05"];

#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

/// Stateful MCP handler backed by a live [`Orchestrator`] / [`DesktopDriver`] enforcing
/// Observe-First single-use 30 s epoch tokens and L0 safety gating.
pub struct McpServer<D: DesktopDriver = FakeDesktop> {
    orchestrator: Orchestrator<D>,
    frame_epoch: u64,
    active_tokens: HashMap<String, ObserveToken>,
    safety_gate: SafetyGate,
}

impl Default for McpServer<FakeDesktop> {
    fn default() -> Self {
        Self::new()
    }
}

impl McpServer<FakeDesktop> {
    /// Creates an MCP server backed by a fresh in-memory [`FakeDesktop`] orchestrator.
    pub fn new() -> Self {
        Self::with_driver(Arc::new(FakeDesktop::default()))
    }
}

impl<D: DesktopDriver> McpServer<D> {
    /// Creates an MCP server wired to the supplied live [`DesktopDriver`].
    pub fn with_driver(driver: Arc<D>) -> Self {
        Self::with_orchestrator(Orchestrator::new(OrchestratorConfig::default(), driver))
    }

    /// Creates an MCP server wired to an existing [`Orchestrator`] session.
    pub fn with_orchestrator(orchestrator: Orchestrator<D>) -> Self {
        Self {
            orchestrator,
            frame_epoch: 0,
            active_tokens: HashMap::new(),
            safety_gate: SafetyGate::new(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.orchestrator.mode()
    }

    pub fn orchestrator(&self) -> &Orchestrator<D> {
        &self.orchestrator
    }

    pub fn orchestrator_mut(&mut self) -> &mut Orchestrator<D> {
        &mut self.orchestrator
    }

    /// Processes a single JSON-RPC 2.0 request synchronously (policy/token validation path).
    /// Prefer [`Self::handle_request_async`] or [`Self::run_stdio`] for live OS driver execution.
    pub fn handle_request(&mut self, req: JsonRpcRequest, now_ms: u64) -> Option<JsonRpcResponse> {
        let id = req.id?;

        if req.jsonrpc != "2.0" {
            return Some(error_resp(id, -32600, "invalid JSON-RPC version"));
        }

        let resp = match req.method.as_str() {
            "initialize" => Self::handle_initialize(id, &req.params),
            "tools/list" => Self::handle_tools_list(id),
            "tools/call" => self.handle_tools_call_sync(id, &req.params, now_ms),
            other => error_resp(id, -32601, format!("method not found: {other}")),
        };
        Some(resp)
    }

    /// Processes a single JSON-RPC 2.0 request against the live [`Orchestrator`] & [`DesktopDriver`].
    pub async fn handle_request_async(
        &mut self,
        req: JsonRpcRequest,
        now_ms: u64,
    ) -> Option<JsonRpcResponse> {
        let id = req.id?;

        if req.jsonrpc != "2.0" {
            return Some(error_resp(id, -32600, "invalid JSON-RPC version"));
        }

        let resp = match req.method.as_str() {
            "initialize" => Self::handle_initialize(id, &req.params),
            "tools/list" => Self::handle_tools_list(id),
            "tools/call" => self.handle_tools_call_async(id, &req.params, now_ms).await,
            other => error_resp(id, -32601, format!("method not found: {other}")),
        };
        Some(resp)
    }

    fn handle_initialize(id: Value, params: &Value) -> JsonRpcResponse {
        let requested = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(SUPPORTED_MCP_VERSIONS[0]);
        let negotiated = if SUPPORTED_MCP_VERSIONS.contains(&requested) {
            requested
        } else {
            SUPPORTED_MCP_VERSIONS[0]
        };

        ok_resp(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "symbiosis-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )
    }

    fn handle_tools_list(id: Value) -> JsonRpcResponse {
        ok_resp(
            id,
            json!({
                "tools": [
                    {
                        "name": "symbiosis_status",
                        "description": "Report current Symbiosis mode, capabilities, frame epoch, and security posture.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "symbiosis_observe",
                        "description": "Capture live desktop observation (with password blackout) and mint a single-use 30s Observe-First epoch token.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "symbiosis_propose_action",
                        "description": "Propose and execute a desktop action via the live Orchestrator using a single-use Observe-First token. Consequential actions require isolated human approval.",
                        "inputSchema": {
                            "type": "object",
                            "required": ["observe_token", "action"],
                            "properties": {
                                "observe_token": { "type": "string" },
                                "action": { "type": "object" }
                            }
                        }
                    },
                    {
                        "name": "symbiosis_stop",
                        "description": "Immediately halt autonomous activity, release all owned OS inputs, and enter Preempted mode.",
                        "inputSchema": { "type": "object", "properties": {} }
                    }
                ]
            }),
        )
    }

    async fn handle_tools_call_async(
        &mut self,
        id: Value,
        params: &Value,
        now_ms: u64,
    ) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error_resp(id, -32602, "missing tool name");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match name {
            "symbiosis_status" => self.build_status_response(id),
            "symbiosis_observe" => self.handle_observe_async(id, now_ms).await,
            "symbiosis_propose_action" => self.handle_propose_action_async(id, &args, now_ms).await,
            "symbiosis_stop" => {
                self.active_tokens.clear();
                let notice = self
                    .orchestrator
                    .emergency_stop("MCP symbiosis_stop", now_ms)
                    .await;
                ok_resp(
                    id,
                    tool_result(&json!({
                        "stopped": true,
                        "mode": self.orchestrator.mode(),
                        "inputs_released": true,
                        "honest_notice": notice
                    })),
                )
            }
            unknown => error_resp(id, -32602, format!("unknown tool: {unknown}")),
        }
    }

    fn handle_tools_call_sync(
        &mut self,
        id: Value,
        params: &Value,
        now_ms: u64,
    ) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error_resp(id, -32602, "missing tool name");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match name {
            "symbiosis_status" => self.build_status_response(id),
            "symbiosis_observe" => {
                self.frame_epoch += 1;
                let token = ObserveToken::generate(self.frame_epoch, now_ms, OBSERVE_TOKEN_TTL_MS);
                self.active_tokens
                    .insert(token.token_id.clone(), token.clone());
                ok_resp(
                    id,
                    tool_result(&json!({
                        "frame_epoch": self.frame_epoch,
                        "observe_token": token.token_id,
                        "expires_at_ms": token.expires_at_ms,
                        "ttl_ms": OBSERVE_TOKEN_TTL_MS
                    })),
                )
            }
            "symbiosis_propose_action" => self.handle_propose_action_sync(id, &args, now_ms),
            "symbiosis_stop" => {
                self.orchestrator.set_mode(Mode::Preempted);
                self.active_tokens.clear();
                ok_resp(
                    id,
                    tool_result(&json!({
                        "stopped": true,
                        "mode": self.orchestrator.mode()
                    })),
                )
            }
            unknown => error_resp(id, -32602, format!("unknown tool: {unknown}")),
        }
    }

    fn build_status_response(&self, id: Value) -> JsonRpcResponse {
        let caps = self.orchestrator.driver().capabilities();
        ok_resp(
            id,
            tool_result(&json!({
                "mode": self.orchestrator.mode(),
                "frame_epoch": self.frame_epoch,
                "active_observe_tokens": self.active_tokens.len(),
                "replay_steps": self.orchestrator.replay_timeline().len(),
                "os_target": caps.target,
                "input_backend": caps.input_backend,
                "self_approve_possible": false
            })),
        )
    }

    async fn handle_observe_async(&mut self, id: Value, now_ms: u64) -> JsonRpcResponse {
        match self.orchestrator.observe(now_ms).await {
            Ok((frame, controls)) => {
                self.frame_epoch = frame.signature.epoch;
                let token = ObserveToken::generate(self.frame_epoch, now_ms, OBSERVE_TOKEN_TTL_MS);
                self.active_tokens
                    .insert(token.token_id.clone(), token.clone());

                // Redact password controls completely from MCP observation output.
                let safe_controls: Vec<Value> = controls
                    .iter()
                    .filter(|c| !c.is_password && c.role != ControlRole::PasswordField)
                    .map(|c| {
                        json!({
                            "id": c.id,
                            "role": c.role,
                            "label": c.label,
                            "bounds": c.bounds,
                            "enabled": c.enabled,
                            "focused": c.focused,
                            "window_id": c.window_id
                        })
                    })
                    .collect();

                ok_resp(
                    id,
                    tool_result(&json!({
                        "frame_epoch": self.frame_epoch,
                        "observe_token": token.token_id,
                        "expires_at_ms": token.expires_at_ms,
                        "ttl_ms": OBSERVE_TOKEN_TTL_MS,
                        "active_window_id": frame.active_window_id,
                        "active_app_name": frame.active_app_name,
                        "screen_size": [frame.signature.width, frame.signature.height],
                        "masked_password_boxes": frame.blackout_rects.len(),
                        "controls": safe_controls
                    })),
                )
            }
            Err(err) => ok_resp(id, tool_error(format!("observation failed: {err}"))),
        }
    }

    fn consume_observe_token(
        &mut self,
        args: &Value,
        now_ms: u64,
    ) -> Result<ObserveToken, &'static str> {
        let Some(token_id) = args.get("observe_token").and_then(Value::as_str) else {
            return Err("Observe-First violation: missing observe_token");
        };
        let Some(token) = self.active_tokens.remove(token_id) else {
            return Err("Observe-First violation: unknown or already-consumed observe_token");
        };
        if token.is_expired(now_ms) {
            return Err("Observe-First violation: observe_token expired (>30s)");
        }
        Ok(token)
    }

    async fn handle_propose_action_async(
        &mut self,
        id: Value,
        args: &Value,
        now_ms: u64,
    ) -> JsonRpcResponse {
        if self.orchestrator.mode() == Mode::Preempted {
            return ok_resp(
                id,
                tool_error("broker is in Preempted mode; user must resume before acting"),
            );
        }

        let token = match self.consume_observe_token(args, now_ms) {
            Ok(t) => t,
            Err(msg) => return ok_resp(id, tool_error(msg)),
        };

        let Some(action_val) = args.get("action") else {
            return ok_resp(id, tool_error("missing action object"));
        };
        let action: Action = match serde_json::from_value(action_val.clone()) {
            Ok(a) => a,
            Err(err) => return ok_resp(id, tool_error(format!("invalid action payload: {err}"))),
        };

        match self
            .orchestrator
            .execute_direct_action(&action, now_ms)
            .await
        {
            Ok(res) if res.requires_human_approval => {
                // MCP structurally cannot construct ReviewApproval; it may only surface the challenge.
                let challenge_nonce = res.challenge.as_ref().map_or_else(
                    || ChallengeNonce::generate().as_str().to_owned(),
                    |c| c.nonce.as_str().to_owned(),
                );
                ok_resp(
                    id,
                    tool_result(&json!({
                        "status": "requires_human_approval",
                        "risk_tier": res.risk_tier,
                        "challenge_nonce": challenge_nonce,
                        "frame_epoch": res.frame_epoch,
                        "observe_epoch": token.frame_epoch,
                        "note": res.verdict
                    })),
                )
            }
            Ok(res) => {
                self.frame_epoch = res.frame_epoch;
                ok_resp(
                    id,
                    tool_result(&json!({
                        "status": "executed",
                        "risk_tier": res.risk_tier,
                        "grounding_tier": res.grounding_tier,
                        "frame_epoch": res.frame_epoch,
                        "observe_epoch": token.frame_epoch,
                        "action_id": res.action_id,
                        "latency_us": res.latency_us
                    })),
                )
            }
            Err(err) => ok_resp(id, tool_error(err)),
        }
    }

    fn handle_propose_action_sync(
        &mut self,
        id: Value,
        args: &Value,
        now_ms: u64,
    ) -> JsonRpcResponse {
        if self.orchestrator.mode() == Mode::Preempted {
            return ok_resp(
                id,
                tool_error("broker is in Preempted mode; user must resume before acting"),
            );
        }

        let token = match self.consume_observe_token(args, now_ms) {
            Ok(t) => t,
            Err(msg) => return ok_resp(id, tool_error(msg)),
        };

        let Some(action_val) = args.get("action") else {
            return ok_resp(id, tool_error("missing action object"));
        };
        let action: Action = match serde_json::from_value(action_val.clone()) {
            Ok(a) => a,
            Err(err) => return ok_resp(id, tool_error(format!("invalid action payload: {err}"))),
        };

        let decision = self.safety_gate.classify(&action);
        match decision.risk_tier {
            RiskTier::HardForbidden => ok_resp(
                id,
                tool_error(format!(
                    "action blocked by L0 SafetyGate: {}",
                    decision.reasons.join("; ")
                )),
            ),
            RiskTier::Consequential => {
                // MCP structurally cannot construct ReviewApproval; it may only queue a challenge.
                let nonce = ChallengeNonce::generate();
                ok_resp(
                    id,
                    tool_result(&json!({
                        "status": "requires_human_approval",
                        "risk_tier": decision.risk_tier,
                        "challenge_nonce": nonce.as_str(),
                        "reasons": decision.reasons,
                        "note": "Human must physically confirm in isolated symbiosis-approval pill."
                    })),
                )
            }
            RiskTier::ReadOnly | RiskTier::Standard => ok_resp(
                id,
                tool_result(&json!({
                    "status": "accepted",
                    "risk_tier": decision.risk_tier,
                    "frame_epoch": token.frame_epoch,
                    "action_id": action.id
                })),
            ),
        }
    }

    /// Runs the JSON-RPC 2.0 server over stdin/stdout (one JSON object per line), dispatching
    /// every tool call to the live [`Orchestrator`] and [`DesktopDriver`].
    pub async fn run_stdio(&mut self) -> std::io::Result<()> {
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut lines = BufReader::new(stdin).lines();

        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let now_ms = unix_now_ms();
            let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                Ok(req) => self.handle_request_async(req, now_ms).await,
                Err(err) => Some(error_resp(
                    Value::Null,
                    -32700,
                    format!("parse error: {err}"),
                )),
            };
            if let Some(resp) = resp {
                let mut encoded = serde_json::to_string(&resp).unwrap_or_default();
                encoded.push('\n');
                stdout.write_all(encoded.as_bytes()).await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }
}

fn unix_now_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn ok_resp(id: Value, result: Value) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_owned(),
        id,
        result: Some(result),
        error: None,
    }
}

fn error_resp(id: Value, code: i32, message: impl Into<String>) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_owned(),
        id,
        result: None,
        error: Some(JsonRpcError {
            code,
            message: message.into(),
        }),
    }
}

fn tool_result(payload: &Value) -> Value {
    json!({
        "content": [{ "type": "text", "text": payload.to_string() }],
        "structuredContent": payload,
        "isError": false
    })
}

fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true
    })
}

#[cfg(test)]
mod tests {
    use symbiosis_protocol::{ActionKind, ControlNode, Origin, Rect, TargetRef};

    use super::*;

    fn call(method: &str, params: Value) -> JsonRpcRequest {
        JsonRpcRequest {
            jsonrpc: "2.0".to_owned(),
            id: Some(json!(1)),
            method: method.to_owned(),
            params,
        }
    }

    #[test]
    fn negotiates_2026_and_2024_mcp_versions() {
        let mut srv = McpServer::new();
        let r1 = srv
            .handle_request(
                call("initialize", json!({"protocolVersion": "2026-07-28"})),
                1000,
            )
            .expect("resp");
        assert_eq!(r1.result.unwrap()["protocolVersion"], "2026-07-28");

        let r2 = srv
            .handle_request(
                call("initialize", json!({"protocolVersion": "2024-11-05"})),
                1000,
            )
            .expect("resp");
        assert_eq!(r2.result.unwrap()["protocolVersion"], "2024-11-05");
    }

    #[test]
    fn enforces_observe_first_single_use_and_no_self_approval() {
        let mut srv = McpServer::new();

        // 1. Proposing without observing fails.
        let no_tok = srv
            .handle_request(
                call(
                    "tools/call",
                    json!({
                        "name": "symbiosis_propose_action",
                        "arguments": {
                            "observe_token": "forged",
                            "action": {
                                "id": "a1",
                                "kind": "scroll",
                                "target": null,
                                "payload": "down",
                                "origin": "untrusted_tool",
                                "semantic_tags": []
                            }
                        }
                    }),
                ),
                1_000,
            )
            .expect("resp");
        assert_eq!(no_tok.result.unwrap()["isError"], true);

        // 2. Observe mints single-use token.
        let obs = srv
            .handle_request(
                call(
                    "tools/call",
                    json!({"name": "symbiosis_observe", "arguments": {}}),
                ),
                2_000,
            )
            .expect("resp");
        let tok = obs.result.unwrap()["structuredContent"]["observe_token"]
            .as_str()
            .unwrap()
            .to_owned();

        // 3. Proposing consequential Pay action requires human approval (cannot self-approve).
        let pay_action = Action {
            id: "pay-1".to_owned(),
            kind: ActionKind::Pay,
            target: None,
            payload: Some("$99".to_owned()),
            origin: Origin::UntrustedTool,
            semantic_tags: vec!["pay".to_owned()],
        };
        let prop = srv
            .handle_request(
                call(
                    "tools/call",
                    json!({
                        "name": "symbiosis_propose_action",
                        "arguments": {
                            "observe_token": tok,
                            "action": pay_action
                        }
                    }),
                ),
                5_000,
            )
            .expect("resp");
        let sc = &prop.result.unwrap()["structuredContent"];
        assert_eq!(sc["status"], "requires_human_approval");

        // 4. Replaying the exact same observe token fails (single-use).
        let replay = srv
            .handle_request(
                call(
                    "tools/call",
                    json!({
                        "name": "symbiosis_propose_action",
                        "arguments": {
                            "observe_token": tok,
                            "action": pay_action
                        }
                    }),
                ),
                6_000,
            )
            .expect("resp");
        assert_eq!(replay.result.unwrap()["isError"], true);
    }

    #[test]
    fn rejects_expired_observe_token_and_honors_stop() {
        let mut srv = McpServer::new();
        let obs = srv
            .handle_request(
                call(
                    "tools/call",
                    json!({"name": "symbiosis_observe", "arguments": {}}),
                ),
                1_000,
            )
            .expect("resp");
        let tok = obs.result.unwrap()["structuredContent"]["observe_token"]
            .as_str()
            .unwrap()
            .to_owned();

        // Expired (> 30_000 ms later).
        let expired = srv
            .handle_request(
                call(
                    "tools/call",
                    json!({
                        "name": "symbiosis_propose_action",
                        "arguments": {
                            "observe_token": tok,
                            "action": {
                                "id": "a2",
                                "kind": "scroll",
                                "target": null,
                                "payload": null,
                                "origin": "untrusted_tool",
                                "semantic_tags": []
                            }
                        }
                    }),
                ),
                35_000,
            )
            .expect("resp");
        assert_eq!(expired.result.unwrap()["isError"], true);

        let stopped = srv
            .handle_request(
                call(
                    "tools/call",
                    json!({"name": "symbiosis_stop", "arguments": {}}),
                ),
                36_000,
            )
            .expect("resp");
        assert_eq!(
            stopped.result.unwrap()["structuredContent"]["stopped"],
            true
        );
        assert_eq!(srv.mode(), Mode::Preempted);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_async_mcp_wires_observe_grounding_execution_and_stop_to_driver() {
        let desktop = Arc::new(FakeDesktop::new("win-browser", "Firefox"));
        desktop.set_controls(vec![
            ControlNode {
                id: "btn-search".to_owned(),
                role: ControlRole::Button,
                label: "Search Docs".to_owned(),
                bounds: Rect {
                    x: 200,
                    y: 120,
                    width: 140,
                    height: 36,
                },
                enabled: true,
                focused: false,
                is_password: false,
                window_id: "win-browser".to_owned(),
            },
            ControlNode {
                id: "pwd-secret".to_owned(),
                role: ControlRole::PasswordField,
                label: "Master Password".to_owned(),
                bounds: Rect {
                    x: 200,
                    y: 220,
                    width: 180,
                    height: 32,
                },
                enabled: true,
                focused: false,
                is_password: true,
                window_id: "win-browser".to_owned(),
            },
        ]);

        let mut srv = McpServer::with_driver(Arc::clone(&desktop));

        // 1. Live observe returns real frame epoch, masks password field, omits password control.
        let obs = srv
            .handle_request_async(
                call(
                    "tools/call",
                    json!({"name": "symbiosis_observe", "arguments": {}}),
                ),
                1_000,
            )
            .await
            .expect("obs");
        let sc = &obs.result.unwrap()["structuredContent"];
        assert_eq!(sc["active_app_name"], "Firefox");
        assert_eq!(sc["masked_password_boxes"], 1);
        assert_eq!(sc["controls"].as_array().unwrap().len(), 1);
        let token = sc["observe_token"].as_str().unwrap().to_owned();

        // 2. Live propose_action grounds "Search Docs" and executes on FakeDesktop!
        let click_action = Action {
            id: "mcp-click-1".to_owned(),
            kind: ActionKind::Click,
            target: Some(TargetRef {
                window_id: "win-browser".to_owned(),
                app_name: "Firefox".to_owned(),
                domain: None,
                control_id: None,
                label: Some("Search Docs".to_owned()),
                bounds: None,
                is_password_field: false,
            }),
            payload: None,
            origin: Origin::UntrustedTool,
            semantic_tags: vec![],
        };
        let exec = srv
            .handle_request_async(
                call(
                    "tools/call",
                    json!({
                        "name": "symbiosis_propose_action",
                        "arguments": {
                            "observe_token": token,
                            "action": click_action
                        }
                    }),
                ),
                2_000,
            )
            .await
            .expect("exec");
        let exec_sc = &exec.result.unwrap()["structuredContent"];
        assert_eq!(exec_sc["status"], "executed");
        assert_eq!(desktop.executed_actions().len(), 1);
        assert_eq!(
            desktop.executed_actions()[0]
                .target
                .as_ref()
                .and_then(|t| t.control_id.as_deref()),
            Some("btn-search")
        );

        // 3. Live stop releases owned inputs on DesktopDriver!
        let stop = srv
            .handle_request_async(
                call(
                    "tools/call",
                    json!({"name": "symbiosis_stop", "arguments": {}}),
                ),
                3_000,
            )
            .await
            .expect("stop");
        assert_eq!(
            stop.result.unwrap()["structuredContent"]["inputs_released"],
            true
        );
        assert_eq!(desktop.released_count(), 1);
    }
}
