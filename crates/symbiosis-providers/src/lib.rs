//! Zero-SDK streaming Planner & Verifier providers, KV/cooldown routers, BYOK/local catalog,
//! and opt-in sandboxed CLI subscription bridge.

pub mod accounts;
pub mod anthropic;
pub mod cli_bridge;
pub mod gemini;
pub mod grounder;
pub mod http;
pub mod openai_compat;
pub mod openai_responses;
pub mod router;
pub mod vla;

use std::collections::BTreeSet;
use std::pin::Pin;

use async_trait::async_trait;
use futures_core::Stream;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use symbiosis_protocol::Action;
use thiserror::Error;

pub use accounts::{
    DetectedAccount, build_account_bridge_provider, detect_provider_accounts,
    detect_provider_accounts_in_dirs, primary_available_account, standard_account_search_dirs,
};
pub use anthropic::AnthropicMessagesProvider;
pub use cli_bridge::{CliBridgeProtocol, EphemeralScreenshotGuard, SandboxedCliBridgeProvider};
pub use gemini::{
    DEFAULT_GEMINI_FAST_VISION_MODEL, FastVisionStepResponse, FastVisionToolCall,
    GeminiFastVisionClient, GeminiProvider,
};
pub use grounder::{
    A11yHint, AutoCascadeGrounder, ClaudeComputerUseGrounder, CoordSpace,
    DEFAULT_CLAUDE_GROUNDER_MODEL, DEFAULT_GEMINI_GROUNDER_MODEL, DEFAULT_GROUNDER_TIMEOUT_MS,
    DEFAULT_LOCAL_LLAMA_MODEL, DEFAULT_LOCAL_LLAMA_SETUP_COMMAND, DEFAULT_LOCAL_LLAMA_URL,
    DEFAULT_OPENAI_GROUNDER_MODEL, DEFAULT_OPENROUTER_GROUNDER_MODEL,
    FALLBACK_GEMINI_GROUNDER_MODEL, GeminiComputerUseGrounder, GrounderError,
    GroundingRequest as GuiGroundingRequest, GroundingResult as GuiGroundingResult, GuiGrounder,
    LEGACY_DEFAULT_GROUNDER_TIMEOUT_MS, LOCAL_LLAMA_HEALTH_TIMEOUT_MS, LocalLlamaGrounder,
    LocalLlamaHealth, MAX_GROUNDER_TIMEOUT_MS, OpenAiComputerUseGrounder, OpenRouterGrounderPreset,
    OpenRouterGuiGrounder, ParsedCoord, grounder_has_negation_parity, is_negative_label,
    map_parsed_coord_to_result, match_a11y_target, openrouter_gui_grounder_presets,
    parse_grounding_coords, probe_local_llama_health,
};
pub use http::{
    ActionStreamParser, DEFAULT_POOL_IDLE_TIMEOUT_SECS, HttpTransport, HttpTransportConfig,
    NormalizedCoordScaler, ProviderSecret, SseEvent, SseParser, SseStream,
};
pub use openai_compat::{OpenAiCompatProvider, ProbedModelCaps};
pub use openai_responses::OpenAiResponsesProvider;
pub use router::{CooldownRouter, DualModeKvRouter, ModelPricing, SpendMeter};
pub use vla::{
    CropCallback, DEFAULT_DEXTER_CHUNK_SIZE, DEFAULT_FRAME_CACHE_CAPACITY,
    DEFAULT_MAX_COORDINATE_SPREAD_PX, DEFAULT_MAX_ENSEMBLE_DIVERGENCE_PX,
    DEFAULT_SMALL_CONTROL_AREA_RATIO, DEFAULT_ZOOM_FACTOR, DexterTransport, DexterVlaClient,
    EnsembleAgreement, EnsembleGrounder, EnsembleOutcome, FrameEncoding, FrameFoveaLruCache,
    GroundRequest, GroundResult, LabelContradictionGuard, MotorActionStep, MotorStepKind,
    OpenAiCompatVlaGrounder, VisualGrounder, VlaError, VlaModelFamily,
    compute_coordinate_spread_px, compute_zoom_crop_rect, euclidean_distance_px,
    parse_normalized_0_1000_output,
};

/// Default immutable system prompt used when callers do not supply a custom prefix.
pub const DEFAULT_SYSTEM_PROMPT: &str = "You are Symbiosis, a fast precision desktop vision-to-action planner. Respond ONLY with a compact JSON array of executable desktop actions (no prose, no markdown). Supported actions: focus_window, open_app, click, double_click, right_click, type, press (key_chord), scroll, done. Append {\"action\":\"done\"} at the end ONLY once the user's entire goal is complete; omit \"done\" if you need another screen observation step. Example for 'open a new tab in Brave': [{\"action\":\"focus_window\",\"app\":\"Brave\"},{\"action\":\"press\",\"key\":\"Ctrl+T\"},{\"action\":\"done\"}]";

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
    OpenAiResponses,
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

/// Per-turn reasoning effort level for models that support effort toggling.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    #[default]
    None,
    Minimal,
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Same-prefix KV-cache routing mode switched via message headers rather than mutating the
/// cached system prompt or tool schema.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KvMode {
    #[default]
    FastAct,
    LowThinkReflect,
}

impl KvMode {
    pub const fn header_tag(self) -> &'static str {
        match self {
            Self::FastAct => "[MODE: FAST_ACT]",
            Self::LowThinkReflect => "[MODE: LOW_THINK_REFLECT]",
        }
    }
}

/// Prior conversation turn passed for multi-turn planning, preserving provider-specific
/// reasoning fields such as `DeepSeek` `reasoning_content`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTurn {
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
}

/// Per-turn options controlling caching, reasoning effort, multimodal screenshot input,
/// coordinate scaling, and encrypted reasoning passthrough.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanOptions {
    pub system_prompt: Option<String>,
    pub kv_mode: Option<KvMode>,
    pub reasoning_effort: ReasoningEffort,
    pub thinking_budget_tokens: Option<u32>,
    pub prior_encrypted_reasoning: Vec<String>,
    pub history: Vec<ConversationTurn>,
    pub image_jpeg: Option<Vec<u8>>,
    pub screen_size: Option<(u32, u32)>,
}

/// Token usage counters reported by streaming providers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub reasoning_tokens: u64,
}

/// Incremental event emitted during live streaming inference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannerStreamEvent {
    TextDelta(String),
    ReasoningDelta(String),
    EncryptedReasoning(String),
    /// Emitted immediately as soon as a complete DSL line or JSON action closes mid-stream.
    ActionEmitted(Action),
    Usage(TokenUsage),
    Done(PlannerResponse),
}

/// Boxed async stream of [`PlannerStreamEvent`] items.
pub type PlannerStream =
    Pin<Box<dyn Stream<Item = Result<PlannerStreamEvent, ProviderError>> + Send>>;

/// Provider errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProviderError {
    #[error("provider '{0}' is not configured")]
    NotConfigured(String),
    #[error("CLI bridge attempted disallowed tool call '{tool}'; process killed")]
    CliBridgeToolAttemptKilled { tool: String },
    #[error("HTTP redirect blocked to prevent credential leakage")]
    RedirectBlocked,
    #[error("HTTP {status} from provider: {message}")]
    HttpStatus { status: u16, message: String },
    #[error("invalid provider response: {0}")]
    InvalidResponse(String),
    #[error("all fallback providers failed or are in cooldown: {0}")]
    AllProvidersFailed(String),
    #[error("session spend {spent_micro_usd} micro-USD exceeded limit {limit_micro_usd} micro-USD")]
    BudgetExceeded {
        spent_micro_usd: u64,
        limit_micro_usd: u64,
    },
    #[error("CLI bridge spawn error: {0}")]
    CliBridgeSpawn(String),
    #[error("transport error: {0}")]
    Transport(String),
}

/// Pluggable Planner / Verifier inference trait supporting both single-shot and live streaming.
#[async_trait]
pub trait PlannerProvider: Send + Sync {
    fn profile(&self) -> &ProviderProfile;

    async fn plan(&self, request: &PlannerRequest) -> Result<PlannerResponse, ProviderError>;

    async fn plan_with_options(
        &self,
        request: &PlannerRequest,
        options: &PlanOptions,
    ) -> Result<PlannerResponse, ProviderError> {
        let stream = self.plan_stream_with_options(request, options).await?;
        collect_stream_to_response(stream).await
    }

    async fn plan_stream(&self, request: &PlannerRequest) -> Result<PlannerStream, ProviderError> {
        self.plan_stream_with_options(request, &PlanOptions::default())
            .await
    }

    async fn plan_stream_with_options(
        &self,
        request: &PlannerRequest,
        _options: &PlanOptions,
    ) -> Result<PlannerStream, ProviderError> {
        let resp = self.plan(request).await?;
        let mut events = Vec::new();
        if let Some(action) = resp.proposed_action.clone() {
            events.push(Ok(PlannerStreamEvent::ActionEmitted(action)));
        }
        events.push(Ok(PlannerStreamEvent::Done(resp)));
        Ok(Box::pin(futures_util::stream::iter(events)))
    }

    /// Optionally pre-warms underlying persistent connections or sandboxed CLI sessions in the
    /// background so the first user turn avoids cold-boot / TLS handshake latency.
    async fn prewarm(&self) {}
}

/// Consumes a [`PlannerStream`] into a consolidated [`PlannerResponse`].
pub async fn collect_stream_to_response(
    mut stream: PlannerStream,
) -> Result<PlannerResponse, ProviderError> {
    let mut first_action: Option<Action> = None;
    let mut text = String::new();
    let mut final_resp: Option<PlannerResponse> = None;

    while let Some(item) = stream.next().await {
        match item? {
            PlannerStreamEvent::TextDelta(delta) => text.push_str(&delta),
            PlannerStreamEvent::ActionEmitted(action) => {
                if first_action.is_none() {
                    first_action = Some(action);
                }
            }
            PlannerStreamEvent::Done(resp) => {
                final_resp = Some(resp);
            }
            PlannerStreamEvent::ReasoningDelta(_)
            | PlannerStreamEvent::EncryptedReasoning(_)
            | PlannerStreamEvent::Usage(_) => {}
        }
    }

    if let Some(mut resp) = final_resp {
        if resp.proposed_action.is_none() {
            resp.proposed_action = first_action;
        }
        return Ok(resp);
    }

    let needs_more_context = text.contains("NEEDS_MORE_CONTEXT") || first_action.is_none();
    Ok(PlannerResponse {
        proposed_action: first_action,
        rationale: text.trim().to_owned(),
        needs_more_context,
    })
}

pub(crate) fn format_planner_user_message(
    request: &PlannerRequest,
    options: &PlanOptions,
) -> String {
    let mut out = String::new();
    if let Some(mode) = options.kv_mode {
        out.push_str(mode.header_tag());
        out.push('\n');
    }
    out.push_str("Goal: ");
    out.push_str(&request.user_goal);
    out.push_str("\nObservation: ");
    out.push_str(&request.observation_summary);
    if !request.allowed_actions.is_empty() {
        out.push_str("\nAllowed actions: ");
        out.push_str(&request.allowed_actions.join(", "));
    }
    out
}

pub(crate) fn finalize_response_from_text(
    first_action: Option<Action>,
    accumulated_text: &str,
) -> PlannerResponse {
    let trimmed = accumulated_text.trim();
    let needs_more_context = trimmed.contains("NEEDS_MORE_CONTEXT") || first_action.is_none();
    PlannerResponse {
        proposed_action: first_action,
        rationale: trimmed.to_owned(),
        needs_more_context,
    }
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
            "gemini-2.5-flash",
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

fn default_safe_cli_env_allowlist() -> BTreeSet<String> {
    [
        "PATH",
        "HOME",
        "USER",
        "TERM",
        "LANG",
        "XDG_*",
        "SSL_CERT_*",
        #[cfg(windows)]
        "SYSTEMROOT",
        #[cfg(windows)]
        "COMSPEC",
        #[cfg(windows)]
        "WINDIR",
        #[cfg(windows)]
        "USERPROFILE",
        #[cfg(windows)]
        "APPDATA",
        #[cfg(windows)]
        "LOCALAPPDATA",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

impl CliBridgeSandboxSpec {
    /// Preset for Antigravity (`agy acp`) with stripped env and tools disabled.
    pub fn agy_acp() -> Self {
        Self {
            binary: "agy".to_owned(),
            args: vec!["acp".to_owned()],
            env_allowlist: default_safe_cli_env_allowlist(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }

    /// Preset for `codex app-server --listen stdio://` with stripped env and tools disabled.
    /// Read-only sandbox & approval policies are enforced inside the `thread/start` JSON-RPC handshake.
    pub fn codex_app_server() -> Self {
        Self {
            binary: "codex".to_owned(),
            args: vec![
                "app-server".to_owned(),
                "--listen".to_owned(),
                "stdio://".to_owned(),
            ],
            env_allowlist: default_safe_cli_env_allowlist(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }

    /// Preset for single-turn `codex exec --ephemeral --sandbox read-only -` fallback.
    pub fn codex_exec() -> Self {
        Self {
            binary: "codex".to_owned(),
            args: vec![
                "exec".to_owned(),
                "--ephemeral".to_owned(),
                "--sandbox".to_owned(),
                "read-only".to_owned(),
                "-".to_owned(),
            ],
            env_allowlist: default_safe_cli_env_allowlist(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }

    /// Preset for `opencode acp` with stripped env and tools disabled.
    pub fn opencode_acp() -> Self {
        Self {
            binary: "opencode".to_owned(),
            args: vec!["acp".to_owned()],
            env_allowlist: default_safe_cli_env_allowlist(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }

    /// Preset for `gemini acp` with stripped env and tools disabled.
    pub fn gemini_acp() -> Self {
        Self {
            binary: "gemini".to_owned(),
            args: vec!["acp".to_owned()],
            env_allowlist: default_safe_cli_env_allowlist(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }

    /// Preset for ACP / `claude -p --input-format stream-json --output-format stream-json --tools ""`
    /// with stripped env and built-in tools / MCP disabled.
    pub fn acp_claude() -> Self {
        Self {
            binary: "claude".to_owned(),
            args: vec![
                "-p".to_owned(),
                "--verbose".to_owned(),
                "--input-format".to_owned(),
                "stream-json".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
                "--tools".to_owned(),
                String::new(),
            ],
            env_allowlist: default_safe_cli_env_allowlist(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }

    /// Filters ambient environment variables down strictly to `env_allowlist` (supporting
    /// trailing `*` prefixes like `XDG_*` and `SSL_CERT_*`) and NEVER passes known
    /// secret/API-key variable names.
    pub fn filter_env<'a>(&self, ambient: &'a [(String, String)]) -> Vec<(&'a str, &'a str)> {
        ambient
            .iter()
            .filter(|(k, _)| {
                let allowed = self.env_allowlist.iter().any(|entry| {
                    if let Some(prefix) = entry.strip_suffix('*') {
                        #[cfg(windows)]
                        {
                            k.len() >= prefix.len()
                                && k[..prefix.len()].eq_ignore_ascii_case(prefix)
                        }
                        #[cfg(not(windows))]
                        {
                            k.starts_with(prefix)
                        }
                    } else {
                        #[cfg(windows)]
                        {
                            entry.eq_ignore_ascii_case(k)
                        }
                        #[cfg(not(windows))]
                        {
                            entry == k
                        }
                    }
                });
                allowed && !is_forbidden_secret_env_name(k)
            })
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

pub(crate) fn is_forbidden_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.ends_with("_API_KEY")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_SECRET_KEY")
        || upper.ends_with("_ACCESS_KEY")
        || upper.ends_with("_TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("PRIVATE_KEY")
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
