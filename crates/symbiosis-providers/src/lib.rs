//! Zero-SDK Planner & Verifier provider contracts, BYOK/local provider catalog,
//! and opt-in sandboxed CLI subscription bridge specifications.

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use symbiosis_protocol::Action;
use thiserror::Error;

/// Supported zero-SDK HTTP/WS or local inference backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAi,
    Anthropic,
    Gemini,
    OpenRouterZdr,
    DeepSeek,
    Groq,
    Cerebras,
    Qwen,
    Ollama,
    LmStudio,
    Vllm,
    Sglang,
    LlamaCpp,
    Mlx,
    CliBridge,
}

/// Wire dialect spoken by a zero-SDK pooled HTTP/WS provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireProtocol {
    OpenAiCompatible,
    AnthropicMessages,
    GeminiGenerateContent,
    SandboxedCliStdio,
}

/// Configuration profile for a Planner or Verifier provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderProfile {
    pub kind: ProviderKind,
    pub display_name: String,
    pub base_url: String,
    pub protocol: WireProtocol,
    pub is_local: bool,
    pub zero_data_retention: bool,
    pub default_model: String,
}

/// Request sent to a [`PlannerProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannerRequest {
    pub user_goal: String,
    pub observation_summary: String,
    pub allowed_actions: Vec<String>,
}

/// Structured action plan returned by a [`PlannerProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannerResponse {
    pub proposed_action: Option<Action>,
    pub rationale: String,
    pub needs_more_context: bool,
}

/// Provider errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProviderError {
    #[error("provider '{0}' is not configured")]
    NotConfigured(String),
    #[error("CLI bridge attempted disallowed tool call '{tool}'; process killed")]
    CliBridgeToolAttemptKilled { tool: String },
    #[error("transport error: {0}")]
    Transport(String),
}

/// Pluggable Planner / Verifier inference trait.
#[async_trait]
pub trait PlannerProvider: Send + Sync {
    fn profile(&self) -> &ProviderProfile;

    async fn plan(&self, request: &PlannerRequest) -> Result<PlannerResponse, ProviderError>;
}

impl ProviderProfile {
    fn cloud(
        kind: ProviderKind,
        display_name: &str,
        base_url: &str,
        protocol: WireProtocol,
        zero_data_retention: bool,
        default_model: &str,
    ) -> Self {
        Self {
            kind,
            display_name: display_name.to_owned(),
            base_url: base_url.to_owned(),
            protocol,
            is_local: false,
            zero_data_retention,
            default_model: default_model.to_owned(),
        }
    }

    fn local(kind: ProviderKind, display_name: &str, base_url: &str, default_model: &str) -> Self {
        Self {
            kind,
            display_name: display_name.to_owned(),
            base_url: base_url.to_owned(),
            protocol: WireProtocol::OpenAiCompatible,
            is_local: true,
            zero_data_retention: true,
            default_model: default_model.to_owned(),
        }
    }
}

/// Built-in zero-SDK provider catalog covering BYOK cloud and local runtimes.
pub fn builtin_provider_catalog() -> Vec<ProviderProfile> {
    use ProviderKind::{
        Anthropic, Cerebras, DeepSeek, Gemini, Groq, LlamaCpp, LmStudio, Mlx, Ollama, OpenAi,
        OpenRouterZdr, Qwen, Sglang, Vllm,
    };
    use WireProtocol::{AnthropicMessages, GeminiGenerateContent, OpenAiCompatible};

    vec![
        ProviderProfile::cloud(
            OpenAi,
            "OpenAI",
            "https://api.openai.com/v1",
            OpenAiCompatible,
            false,
            "gpt-5.2",
        ),
        ProviderProfile::cloud(
            Anthropic,
            "Anthropic",
            "https://api.anthropic.com/v1",
            AnthropicMessages,
            false,
            "claude-sonnet-4-6",
        ),
        ProviderProfile::cloud(
            Gemini,
            "Google Gemini",
            "https://generativelanguage.googleapis.com/v1beta",
            GeminiGenerateContent,
            false,
            "gemini-2.5-pro",
        ),
        ProviderProfile::cloud(
            OpenRouterZdr,
            "OpenRouter (ZDR)",
            "https://openrouter.ai/api/v1",
            OpenAiCompatible,
            true,
            "anthropic/claude-sonnet-4.6",
        ),
        ProviderProfile::cloud(
            DeepSeek,
            "DeepSeek",
            "https://api.deepseek.com/v1",
            OpenAiCompatible,
            false,
            "deepseek-chat",
        ),
        ProviderProfile::cloud(
            Groq,
            "Groq",
            "https://api.groq.com/openai/v1",
            OpenAiCompatible,
            false,
            "llama-3.3-70b-versatile",
        ),
        ProviderProfile::cloud(
            Cerebras,
            "Cerebras",
            "https://api.cerebras.ai/v1",
            OpenAiCompatible,
            false,
            "qwen-3-235b",
        ),
        ProviderProfile::cloud(
            Qwen,
            "Qwen (DashScope)",
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
            OpenAiCompatible,
            false,
            "qwen3-vl-max",
        ),
        ProviderProfile::local(Ollama, "Ollama", "http://127.0.0.1:11434/v1", "qwen3:8b"),
        ProviderProfile::local(
            LmStudio,
            "LM Studio",
            "http://127.0.0.1:1234/v1",
            "local-model",
        ),
        ProviderProfile::local(Vllm, "vLLM", "http://127.0.0.1:8000/v1", "local-model"),
        ProviderProfile::local(Sglang, "SGLang", "http://127.0.0.1:30000/v1", "local-model"),
        ProviderProfile::local(
            LlamaCpp,
            "llama.cpp Server",
            "http://127.0.0.1:8080/v1",
            "local-gguf",
        ),
        ProviderProfile::local(
            Mlx,
            "MLX Server",
            "http://127.0.0.1:8088/v1",
            "mlx-community/qwen3-8b",
        ),
    ]
}

/// Hardened sandbox policy for opt-in CLI subscription bridges (`codex app-server`, `acp`, etc.).
///
/// Strips ambient environment variables, disables built-in CLI tools & MCPs,
/// and enforces immediate kill-on-tool-attempt so a bridged CLI can only return text plans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliBridgeSandboxSpec {
    pub binary: String,
    pub args: Vec<String>,
    pub env_allowlist: BTreeSet<String>,
    pub disable_builtin_tools: bool,
    pub disable_mcp_servers: bool,
    pub kill_on_tool_attempt: bool,
}

impl CliBridgeSandboxSpec {
    /// Preset for `codex app-server` with stripped env and tools disabled.
    pub fn codex_app_server() -> Self {
        Self {
            binary: "codex".to_owned(),
            args: vec![
                "app-server".to_owned(),
                "--sandbox".to_owned(),
                "read-only".to_owned(),
                "--disable-mcp".to_owned(),
            ],
            env_allowlist: ["PATH", "HOME", "LANG"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }

    /// Filters ambient environment variables down strictly to `env_allowlist`.
    pub fn filter_env<'a>(&self, ambient: &'a [(String, String)]) -> Vec<(&'a str, &'a str)> {
        ambient
            .iter()
            .filter(|(k, _)| self.env_allowlist.contains(k))
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    /// Evaluates a streamed event from the bridged CLI; returns an error requiring immediate
    /// process termination if the bridge attempts to invoke any local tool.
    pub fn enforce_no_tool_invocation(
        &self,
        attempted_tool: Option<&str>,
    ) -> Result<(), ProviderError> {
        if self.kill_on_tool_attempt
            && let Some(tool) = attempted_tool
        {
            return Err(ProviderError::CliBridgeToolAttemptKilled {
                tool: tool.to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_byok_and_local_providers() {
        let catalog = builtin_provider_catalog();
        assert!(catalog.len() >= 14);
        assert!(
            catalog
                .iter()
                .any(|p| p.kind == ProviderKind::OpenRouterZdr && p.zero_data_retention)
        );
        assert!(
            catalog
                .iter()
                .any(|p| p.kind == ProviderKind::Ollama && p.is_local)
        );
        assert!(
            catalog
                .iter()
                .any(|p| p.kind == ProviderKind::Mlx && p.is_local)
        );
    }

    #[test]
    fn cli_bridge_strips_secrets_and_kills_on_tool_attempt() {
        let spec = CliBridgeSandboxSpec::codex_app_server();
        let ambient = vec![
            ("PATH".to_owned(), "/usr/bin".to_owned()),
            ("AWS_SECRET_ACCESS_KEY".to_owned(), "leak".to_owned()),
            ("OPENAI_API_KEY".to_owned(), "sk-secret".to_owned()),
            ("HOME".to_owned(), "/home/user".to_owned()),
        ];
        let filtered = spec.filter_env(&ambient);
        assert_eq!(filtered.len(), 2);
        assert!(!filtered.iter().any(|(k, _)| *k == "AWS_SECRET_ACCESS_KEY"));

        assert_eq!(
            spec.enforce_no_tool_invocation(Some("shell_exec")),
            Err(ProviderError::CliBridgeToolAttemptKilled {
                tool: "shell_exec".to_owned()
            })
        );
    }
}
