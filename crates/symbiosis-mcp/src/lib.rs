//! Stdio JSON-RPC 2.0 MCP server supporting the `2026-07-28` and `2024-11-05` MCP specs.
//!
//! Enforces:
//! - Observe-First single-use 30-second epoch tokens (`symbiosis_observe` -> `symbiosis_propose_action`)
//! - L0 [`SafetyGate`] risk classification
//! - Structural inability to forge [`symbiosis_policy::ReviewApproval`] tokens

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use symbiosis_policy::SafetyGate;
use symbiosis_protocol::{
    Action, ChallengeNonce, Mode, OBSERVE_TOKEN_TTL_MS, ObserveToken, RiskTier,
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

/// Stateful MCP handler enforcing Observe-First single-use epoch tokens and L0 safety gating.
#[derive(Debug)]
pub struct McpServer {
    mode: Mode,
    frame_epoch: u64,
    active_tokens: HashMap<String, ObserveToken>,
    safety_gate: SafetyGate,
}

impl Default for McpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl McpServer {
    pub fn new() -> Self {
        Self {
            mode: Mode::ConfirmRisky,
            frame_epoch: 0,
            active_tokens: HashMap::new(),
            safety_gate: SafetyGate::new(),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Processes a single JSON-RPC 2.0 request at timestamp `now_ms`.
    /// Returns `None` for notifications (requests without an `id`).
    pub fn handle_request(&mut self, req: JsonRpcRequest, now_ms: u64) -> Option<JsonRpcResponse> {
        let id = req.id?;

        if req.jsonrpc != "2.0" {
            return Some(error_resp(id, -32600, "invalid JSON-RPC version"));
        }

        let resp = match req.method.as_str() {
            "initialize" => Self::handle_initialize(id, &req.params),
            "tools/list" => Self::handle_tools_list(id),
            "tools/call" => self.handle_tools_call(id, &req.params, now_ms),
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
                        "description": "Report current Symbiosis mode, frame epoch, and security posture.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "symbiosis_observe",
                        "description": "Capture current desktop observation and mint a single-use 30s Observe-First epoch token.",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "symbiosis_propose_action",
                        "description": "Propose a desktop action using a valid Observe-First token. Consequential actions require isolated human approval.",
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
                        "description": "Immediately halt autonomous activity and enter Preempted mode.",
                        "inputSchema": { "type": "object", "properties": {} }
                    }
                ]
            }),
        )
    }

    fn handle_tools_call(&mut self, id: Value, params: &Value, now_ms: u64) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error_resp(id, -32602, "missing tool name");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match name {
            "symbiosis_status" => ok_resp(
                id,
                tool_result(&json!({
                    "mode": self.mode,
                    "frame_epoch": self.frame_epoch,
                    "active_observe_tokens": self.active_tokens.len(),
                    "self_approve_possible": false
                })),
            ),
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
            "symbiosis_propose_action" => self.handle_propose_action(id, &args, now_ms),
            "symbiosis_stop" => {
                self.mode = Mode::Preempted;
                self.active_tokens.clear();
                ok_resp(
                    id,
                    tool_result(&json!({
                        "stopped": true,
                        "mode": self.mode
                    })),
                )
            }
            unknown => error_resp(id, -32602, format!("unknown tool: {unknown}")),
        }
    }

    fn handle_propose_action(&mut self, id: Value, args: &Value, now_ms: u64) -> JsonRpcResponse {
        if self.mode == Mode::Preempted {
            return ok_resp(
                id,
                tool_error("broker is in Preempted mode; user must resume before acting"),
            );
        }

        let Some(token_id) = args.get("observe_token").and_then(Value::as_str) else {
            return ok_resp(
                id,
                tool_error("Observe-First violation: missing observe_token"),
            );
        };

        // Single-use consumption of the Observe-First token.
        let Some(token) = self.active_tokens.remove(token_id) else {
            return ok_resp(
                id,
                tool_error("Observe-First violation: unknown or already-consumed observe_token"),
            );
        };
        if token.is_expired(now_ms) {
            return ok_resp(
                id,
                tool_error("Observe-First violation: observe_token expired (>30s)"),
            );
        }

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

    /// Runs the JSON-RPC 2.0 server over stdin/stdout (one JSON object per line).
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
                Ok(req) => self.handle_request(req, now_ms),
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
    use symbiosis_protocol::{ActionKind, Origin};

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
}
