//! Safe MCP stdio client config generation and UTF-8 BOM-preserving JSON merging
//! for Claude Code, Codex, Cursor, `OpenCode`, and Antigravity.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// UTF-8 Byte Order Mark bytes (`U+FEFF`).
const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Coding agent client supported by `symbiosis connect` and `POST /v1/mcp/connect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpAgentKind {
    ClaudeCode,
    Codex,
    Cursor,
    OpenCode,
    Antigravity,
}

impl McpAgentKind {
    pub const ALL: [Self; 5] = [
        Self::ClaudeCode,
        Self::Codex,
        Self::Cursor,
        Self::OpenCode,
        Self::Antigravity,
    ];

    pub fn parse_cli_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude-code" | "claude_code" | "claude" => Some(Self::ClaudeCode),
            "codex" => Some(Self::Codex),
            "cursor" => Some(Self::Cursor),
            "opencode" | "open-code" | "open_code" => Some(Self::OpenCode),
            "antigravity" | "agy" => Some(Self::Antigravity),
            _ => None,
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::OpenCode => "opencode",
            Self::Antigravity => "antigravity",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::Cursor => "Cursor",
            Self::OpenCode => "OpenCode",
            Self::Antigravity => "Antigravity",
        }
    }

    /// Resolves the default user-level MCP configuration file path for this coding agent.
    pub fn default_config_path(self) -> PathBuf {
        let home = user_home_dir();
        match self {
            Self::ClaudeCode => home.join(".claude.json"),
            Self::Codex => home.join(".codex").join("mcp.json"),
            Self::Cursor => home.join(".cursor").join("mcp.json"),
            Self::OpenCode => {
                #[cfg(not(target_os = "windows"))]
                if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
                    && !xdg.is_empty()
                {
                    return PathBuf::from(xdg).join("opencode").join("opencode.json");
                }
                home.join(".config").join("opencode").join("opencode.json")
            }
            Self::Antigravity => home
                .join(".gemini")
                .join("antigravity")
                .join("mcp_config.json"),
        }
    }
}

impl fmt::Display for McpAgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// Request payload for `POST /v1/mcp/connect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConnectRequest {
    pub agent: McpAgentKind,
    /// Optional explicit path to the `symbiosis` executable (defaults to `"symbiosis"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// Whether to include `--fake-desktop` in the generated MCP args.
    #[serde(default)]
    pub fake_desktop: bool,
}

/// Response returned by `POST /v1/mcp/connect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConnectResponse {
    pub agent: McpAgentKind,
    pub display_name: String,
    pub target_path: String,
    pub server_name: String,
    pub snippet: Value,
    pub snippet_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toml_alternative: Option<String>,
    pub instructions: String,
}

/// Generates a safe, secret-free MCP stdio config snippet pointing to `symbiosis mcp`.
pub fn generate_mcp_connect_response(req: &McpConnectRequest) -> McpConnectResponse {
    let raw_command = req
        .binary_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("symbiosis");
    // Strip any ASCII control characters (e.g. \r, \n, \0) so binary_path can never
    // inject lines or control sequences into JSON/TOML output.
    let sanitized_cmd: String = raw_command.chars().filter(|c| !c.is_control()).collect();
    let command = if sanitized_cmd.is_empty() {
        "symbiosis"
    } else {
        sanitized_cmd.as_str()
    };

    let mut args = vec!["mcp".to_owned()];
    if req.fake_desktop {
        args.push("--fake-desktop".to_owned());
    }

    let snippet = match req.agent {
        McpAgentKind::ClaudeCode => json!({
            "mcpServers": {
                "symbiosis": {
                    "type": "stdio",
                    "command": command,
                    "args": args
                }
            }
        }),
        McpAgentKind::Codex | McpAgentKind::Cursor | McpAgentKind::Antigravity => json!({
            "mcpServers": {
                "symbiosis": {
                    "command": command,
                    "args": args
                }
            }
        }),
        McpAgentKind::OpenCode => {
            let mut full_cmd = Vec::with_capacity(args.len() + 1);
            full_cmd.push(command.to_owned());
            full_cmd.extend(args.iter().cloned());
            json!({
                "mcp": {
                    "symbiosis": {
                        "type": "local",
                        "command": full_cmd,
                        "enabled": true
                    }
                }
            })
        }
    };

    let snippet_json = serde_json::to_string_pretty(&snippet).unwrap_or_else(|_| "{}".to_owned());
    let target_path = req.agent.default_config_path();

    let toml_alternative = (req.agent == McpAgentKind::Codex).then(|| {
        let mut server_tbl = toml::map::Map::new();
        server_tbl.insert(
            "command".to_owned(),
            toml::Value::String(command.to_owned()),
        );
        server_tbl.insert(
            "args".to_owned(),
            toml::Value::Array(args.iter().cloned().map(toml::Value::String).collect()),
        );
        let mut mcp_servers = toml::map::Map::new();
        mcp_servers.insert("symbiosis".to_owned(), toml::Value::Table(server_tbl));
        let mut root = toml::map::Map::new();
        root.insert("mcp_servers".to_owned(), toml::Value::Table(mcp_servers));
        toml::to_string_pretty(&toml::Value::Table(root)).unwrap_or_default()
    });

    let instructions = format!(
        "Run `symbiosis connect {}` to merge this entry safely into {}, or paste the snippet manually.",
        req.agent.slug(),
        target_path.display()
    );

    McpConnectResponse {
        agent: req.agent,
        display_name: req.agent.display_name().to_owned(),
        target_path: target_path.display().to_string(),
        server_name: "symbiosis".to_owned(),
        snippet,
        snippet_json,
        toml_alternative,
        instructions,
    }
}

/// Deep-merges `snippet` into `existing_bytes` (an optional existing JSON config file)
/// while preserving any leading UTF-8 BOM (`0xEF 0xBB 0xBF`) and unrelated keys.
pub fn merge_json_config_preserving_bom(
    existing_bytes: Option<&[u8]>,
    snippet: &Value,
) -> Result<Vec<u8>, String> {
    let (had_bom, mut root) = match existing_bytes {
        Some(bytes) if !bytes.is_empty() => {
            let (had_bom, body) = match bytes.strip_prefix(UTF8_BOM) {
                Some(stripped) => (true, stripped),
                None => (false, bytes),
            };
            let text = std::str::from_utf8(body)
                .map_err(|err| format!("existing MCP config is not valid UTF-8: {err}"))?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                (had_bom, Value::Object(Map::new()))
            } else {
                let parsed: Value = serde_json::from_str(trimmed)
                    .map_err(|err| format!("existing MCP config is not valid JSON: {err}"))?;
                if !parsed.is_object() {
                    return Err("existing MCP config root must be a JSON object".to_owned());
                }
                (had_bom, parsed)
            }
        }
        _ => (false, Value::Object(Map::new())),
    };

    deep_merge_json(&mut root, snippet);

    let mut rendered = serde_json::to_string_pretty(&root)
        .map_err(|err| format!("failed to serialize merged MCP config: {err}"))?;
    rendered.push('\n');

    let mut out = Vec::with_capacity(rendered.len() + if had_bom { UTF8_BOM.len() } else { 0 });
    if had_bom {
        out.extend_from_slice(UTF8_BOM);
    }
    out.extend_from_slice(rendered.as_bytes());
    Ok(out)
}

/// Safely reads (if present), BOM-preservingly merges, and atomically writes an MCP JSON config file.
pub fn apply_mcp_config_merge(path: &Path, snippet: &Value) -> Result<(), io::Error> {
    let existing = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };

    let merged = merge_json_config_preserving_bom(existing.as_deref(), snippet)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;

    crate::config::atomic_write_private(path, &merged)?;
    Ok(())
}

fn deep_merge_json(dst: &mut Value, src: &Value) {
    if let (Value::Object(dst_map), Value::Object(src_map)) = (dst, src) {
        for (k, v) in src_map {
            match dst_map.get_mut(k) {
                Some(existing) if existing.is_object() && v.is_object() => {
                    deep_merge_json(existing, v);
                }
                _ => {
                    dst_map.insert(k.clone(), v.clone());
                }
            }
        }
    }
}

fn user_home_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    if let Some(profile) = std::env::var_os("USERPROFILE")
        && !profile.is_empty()
    {
        return PathBuf::from(profile);
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home);
    }
    std::env::temp_dir()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_json_snippets_for_all_five_agents() {
        for agent in McpAgentKind::ALL {
            let resp = generate_mcp_connect_response(&McpConnectRequest {
                agent,
                binary_path: None,
                fake_desktop: false,
            });
            let parsed: Value = serde_json::from_str(&resp.snippet_json).expect("valid JSON");
            assert_eq!(parsed, resp.snippet);
            if agent == McpAgentKind::OpenCode {
                assert_eq!(parsed["mcp"]["symbiosis"]["command"][0], "symbiosis");
                assert_eq!(parsed["mcp"]["symbiosis"]["command"][1], "mcp");
            } else {
                assert_eq!(parsed["mcpServers"]["symbiosis"]["command"], "symbiosis");
                assert_eq!(parsed["mcpServers"]["symbiosis"]["args"][0], "mcp");
            }
        }
    }

    #[test]
    fn merge_preserves_utf8_bom_and_existing_servers() {
        let mut original = UTF8_BOM.to_vec();
        original.extend_from_slice(
            br#"{
  "theme": "dark",
  "mcpServers": {
    "existing": { "command": "npx", "args": ["foo"] }
  }
}"#,
        );
        let resp = generate_mcp_connect_response(&McpConnectRequest {
            agent: McpAgentKind::Cursor,
            binary_path: None,
            fake_desktop: false,
        });

        let merged =
            merge_json_config_preserving_bom(Some(&original), &resp.snippet).expect("merge");
        assert!(merged.starts_with(UTF8_BOM), "UTF-8 BOM must be preserved");
        let parsed: Value =
            serde_json::from_slice(&merged[UTF8_BOM.len()..]).expect("valid merged JSON");
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(parsed["mcpServers"]["existing"]["command"], "npx");
        assert_eq!(parsed["mcpServers"]["symbiosis"]["command"], "symbiosis");
    }
}
