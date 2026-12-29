//! Typed persistent user configuration (`config.toml`) with strict `deny_unknown_fields`,
//! `0600` POSIX permissions, and zero-plaintext-secret enforcement.
//!
//! Security invariant: raw API keys or bearer tokens are NEVER stored in `config.toml`.
//! Configuration files reference environment variable names (`api_key_env`) or OS encrypted
//! `SecretStore` key identifiers (`secret_store_key`) only.

use std::fmt;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Mode, SafetyPolicyConfig, ThemeSpec};
use symbiosis_providers::{
    DEFAULT_CLAUDE_GROUNDER_MODEL, DEFAULT_GEMINI_GROUNDER_MODEL, DEFAULT_GROUNDER_TIMEOUT_MS,
    DEFAULT_LOCAL_LLAMA_MODEL, DEFAULT_LOCAL_LLAMA_URL, DEFAULT_OPENAI_GROUNDER_MODEL,
    DEFAULT_OPENROUTER_GROUNDER_MODEL, MAX_GROUNDER_TIMEOUT_MS, ProviderKind,
    builtin_provider_catalog,
};
use thiserror::Error;

/// Active System-1 zero-output-token decider selection persisted in `config.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeciderKind {
    #[default]
    LocalOnly,
    GeminiDecision2,
    OpenAiDecisions,
    SystemOneJev,
    OllamaLogprobs,
}

impl DeciderKind {
    pub fn parse_cli_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" | "local-only" | "local_only" => Some(Self::LocalOnly),
            "gemini" | "gemini-decision-2" | "gemini-decision2" | "gemini_decision2" => {
                Some(Self::GeminiDecision2)
            }
            "openai" | "openai-decisions" | "open-ai-decisions" | "open_ai_decisions" | "luna" => {
                Some(Self::OpenAiDecisions)
            }
            "jev" | "system-one-jev" | "system_one_jev" | "systemone" | "nemotron" => {
                Some(Self::SystemOneJev)
            }
            "ollama" | "ollama-logprobs" | "ollama_logprobs" => Some(Self::OllamaLogprobs),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::GeminiDecision2 => "gemini_decision2",
            Self::OpenAiDecisions => "open_ai_decisions",
            Self::SystemOneJev => "system_one_jev",
            Self::OllamaLogprobs => "ollama_logprobs",
        }
    }
}

impl fmt::Display for DeciderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Active voice pipeline mode persisted in `config.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceMode {
    #[default]
    HybridLocal,
    LocalOnly,
    LocalWhisper,
    GeminiLive,
    #[serde(rename = "openai_realtime", alias = "open_ai_realtime")]
    OpenAiRealtime,
}

impl VoiceMode {
    pub fn parse_cli_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hybrid" | "hybrid-local" | "hybrid_local" => Some(Self::HybridLocal),
            "local" | "local-only" | "local_only" => Some(Self::LocalOnly),
            "whisper" | "local-whisper" | "local_whisper" => Some(Self::LocalWhisper),
            "gemini" | "gemini-live" | "gemini_live" => Some(Self::GeminiLive),
            "openai" | "openai-realtime" | "openai_realtime" | "open_ai_realtime" | "realtime" => {
                Some(Self::OpenAiRealtime)
            }
            _ => None,
        }
    }
}

/// Microphone trigger mode (`push_to_talk` vs `hands_free_vad`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceInputMode {
    #[default]
    HandsFreeVad,
    PushToTalk,
}

impl VoiceInputMode {
    pub fn parse_compat(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hands_free_vad" | "hands-free-vad" | "vad" => Some(Self::HandsFreeVad),
            "push_to_talk" | "push-to-talk" | "ptt" => Some(Self::PushToTalk),
            _ => None,
        }
    }
}

/// Preset for the sandboxed CLI subscription bridge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliBridgePreset {
    AgyAcp,
    #[default]
    CodexAppServer,
    CodexExec,
    OpencodeAcp,
    GeminiAcp,
    AcpClaude,
}

/// Active Planner provider configuration (references env var / OS `SecretStore` key names only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProviderConfig {
    pub preset: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Environment variable name holding the provider API key (e.g. `OPENAI_API_KEY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    /// Symbolic key name inside the OS encrypted `SecretStore` (e.g. `provider.openai.api_key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_store_key: Option<String>,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self::for_preset(ProviderKind::OpenRouterZdr)
    }
}

impl ProviderConfig {
    /// Builds safe defaults for `preset` using the built-in provider catalog and standard
    /// environment variable / OS `SecretStore` key names (never raw secrets).
    pub fn for_preset(preset: ProviderKind) -> Self {
        let catalog = builtin_provider_catalog();
        let profile = catalog.into_iter().find(|p| p.kind == preset);
        let (base_url, model) = match profile {
            Some(p) => (Some(p.base_url), Some(p.default_model)),
            None => (None, None),
        };
        let api_key_env = default_env_var_for_provider(preset).map(str::to_owned);
        let secret_store_key = default_secret_key_for_provider(preset);
        Self {
            preset,
            base_url,
            model,
            api_key_env,
            secret_store_key,
        }
    }

    /// Resolves effective `(base_url, model)` falling back to the built-in provider catalog.
    pub fn effective_endpoint(&self) -> (String, String) {
        let catalog = builtin_provider_catalog();
        let profile = catalog.into_iter().find(|p| p.kind == self.preset);
        let base_url = self
            .base_url
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| profile.as_ref().map(|p| p.base_url.clone()))
            .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_owned());
        let model = self
            .model
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| profile.as_ref().map(|p| p.default_model.clone()))
            .unwrap_or_else(|| "qwen3:8b".to_owned());
        (base_url, model)
    }
}

/// Active System-1 decider configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DeciderConfig {
    pub kind: DeciderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_store_key: Option<String>,
    pub timeout_ms: u64,
    pub bias_cancellation: bool,
}

impl Default for DeciderConfig {
    fn default() -> Self {
        Self::for_kind(DeciderKind::LocalOnly)
    }
}

impl DeciderConfig {
    pub fn for_kind(kind: DeciderKind) -> Self {
        match kind {
            DeciderKind::LocalOnly => Self {
                kind,
                base_url: None,
                model: None,
                api_key_env: None,
                secret_store_key: None,
                timeout_ms: 250,
                bias_cancellation: true,
            },
            DeciderKind::GeminiDecision2 => Self {
                kind,
                base_url: Some("https://generativelanguage.googleapis.com".to_owned()),
                model: Some("gemini-2.5-flash-lite".to_owned()),
                api_key_env: Some("GEMINI_API_KEY".to_owned()),
                secret_store_key: Some("decider.gemini_decision2.api_key".to_owned()),
                timeout_ms: 800,
                bias_cancellation: true,
            },
            DeciderKind::OpenAiDecisions => Self {
                kind,
                base_url: Some("https://api.openai.com".to_owned()),
                model: Some("gpt-4.1-nano".to_owned()),
                api_key_env: Some("OPENAI_API_KEY".to_owned()),
                secret_store_key: Some("decider.openai_decisions.api_key".to_owned()),
                timeout_ms: 800,
                bias_cancellation: true,
            },
            DeciderKind::SystemOneJev => Self {
                kind,
                base_url: Some("https://openrouter.ai".to_owned()),
                model: Some("openai/gpt-4.1-nano".to_owned()),
                api_key_env: Some("OPENROUTER_API_KEY".to_owned()),
                secret_store_key: Some("decider.systemone_jev.api_key".to_owned()),
                timeout_ms: 800,
                bias_cancellation: true,
            },
            DeciderKind::OllamaLogprobs => Self {
                kind,
                base_url: Some("http://127.0.0.1:11434".to_owned()),
                model: Some("qwen3:8b".to_owned()),
                api_key_env: None,
                secret_store_key: None,
                timeout_ms: 1_500,
                bias_cancellation: true,
            },
        }
    }
}

fn default_true() -> bool {
    true
}

/// Active voice pipeline configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct VoiceConfig {
    pub mode: VoiceMode,
    pub input_mode: VoiceInputMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_store_key: Option<String>,
    pub triple_clap_stop: bool,
    pub voice_guard_enabled: bool,
    /// When `true` (default), Symbiosis speaks concise confirmations & status replies
    /// back through the host speakers (via Gemini Live audio, Gemini TTS, or OS TTS).
    #[serde(default = "default_true")]
    pub talkback_enabled: bool,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            mode: VoiceMode::HybridLocal,
            input_mode: VoiceInputMode::HandsFreeVad,
            api_key_env: None,
            secret_store_key: None,
            triple_clap_stop: true,
            voice_guard_enabled: true,
            talkback_enabled: true,
        }
    }
}

/// Opt-in sandboxed CLI subscription bridge settings persisted in `config.toml`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CliBridgeSettings {
    pub enabled: bool,
    pub preset: CliBridgePreset,
    pub binary: String,
    pub disable_builtin_tools: bool,
    pub disable_mcp_servers: bool,
    pub kill_on_tool_attempt: bool,
}

impl Default for CliBridgeSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: CliBridgePreset::CodexAppServer,
            binary: "codex".to_owned(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }
}

/// Pluggable dedicated GUI grounding backend persisted under `[grounder]` in `config.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrounderBackendKind {
    /// Fastest accurate cascade: Native OS A11y -> Local GPU `llama-server` -> Cloud Computer Use -> fallback.
    #[default]
    Auto,
    /// Local GPU `llama-server` (`Dexter-1-0.8B` / `Holo-3.1-0.8B` / `Open-Skydive-Reflex-4B`).
    LocalLlama,
    /// Google Gemini Computer Use / fast vision grounder (`GEMINI_API_KEY`).
    GeminiComputerUse,
    /// `OpenAI` vision / Computer Use grounder (`OPENAI_API_KEY`).
    #[serde(rename = "openai_computer_use", alias = "open_ai_computer_use")]
    OpenAiComputerUse,
    /// Anthropic Claude vision / Computer Use grounder (`ANTHROPIC_API_KEY`).
    ClaudeComputerUse,
    /// `OpenRouter` hosted GUI grounders (`Holo-3.1-9B`, `UI-TARS-1.5-7B`, `Fara-7B`, `GroundNext-7B`).
    #[serde(rename = "openrouter_gui", alias = "open_router_gui")]
    OpenRouterGui,
}

impl GrounderBackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::LocalLlama => "local_llama",
            Self::GeminiComputerUse => "gemini_computer_use",
            Self::OpenAiComputerUse => "openai_computer_use",
            Self::ClaudeComputerUse => "claude_computer_use",
            Self::OpenRouterGui => "openrouter_gui",
        }
    }

    pub const fn is_cloud(self) -> bool {
        matches!(
            self,
            Self::GeminiComputerUse
                | Self::OpenAiComputerUse
                | Self::ClaudeComputerUse
                | Self::OpenRouterGui
        )
    }
}

fn default_grounder_local_url() -> String {
    DEFAULT_LOCAL_LLAMA_URL.to_owned()
}

fn default_grounder_local_model() -> String {
    DEFAULT_LOCAL_LLAMA_MODEL.to_owned()
}

fn default_grounder_cloud_fallback() -> GrounderBackendKind {
    GrounderBackendKind::GeminiComputerUse
}

fn default_grounder_gemini_model() -> String {
    DEFAULT_GEMINI_GROUNDER_MODEL.to_owned()
}

fn default_grounder_openai_model() -> String {
    DEFAULT_OPENAI_GROUNDER_MODEL.to_owned()
}

fn default_grounder_claude_model() -> String {
    DEFAULT_CLAUDE_GROUNDER_MODEL.to_owned()
}

fn default_grounder_openrouter_model() -> String {
    DEFAULT_OPENROUTER_GROUNDER_MODEL.to_owned()
}

fn default_grounder_timeout_ms() -> u64 {
    DEFAULT_GROUNDER_TIMEOUT_MS
}

/// Persistent `[grounder]` settings controlling dedicated pixel-accurate GUI grounding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GrounderConfig {
    pub backend: GrounderBackendKind,
    #[serde(default = "default_grounder_local_url")]
    pub local_url: String,
    #[serde(default = "default_grounder_local_model")]
    pub local_model: String,
    /// Cloud grounder tier used by `auto` when local `llama-server` is not running.
    #[serde(default = "default_grounder_cloud_fallback")]
    pub cloud_fallback: GrounderBackendKind,
    #[serde(default = "default_grounder_gemini_model")]
    pub gemini_model: String,
    #[serde(default = "default_grounder_openai_model")]
    pub openai_model: String,
    #[serde(default = "default_grounder_claude_model")]
    pub claude_model: String,
    #[serde(default = "default_grounder_openrouter_model")]
    pub openrouter_model: String,
    #[serde(default = "default_grounder_timeout_ms")]
    pub timeout_ms: u64,
    /// When `true` (default), `click(x, y, target_label)` with a non-empty `target_label`
    /// can refine coordinates through the active dedicated grounder.
    #[serde(default = "default_true")]
    pub refine_click_with_label: bool,
}

impl Default for GrounderConfig {
    fn default() -> Self {
        Self {
            backend: GrounderBackendKind::Auto,
            local_url: default_grounder_local_url(),
            local_model: default_grounder_local_model(),
            cloud_fallback: default_grounder_cloud_fallback(),
            gemini_model: default_grounder_gemini_model(),
            openai_model: default_grounder_openai_model(),
            claude_model: default_grounder_claude_model(),
            openrouter_model: default_grounder_openrouter_model(),
            timeout_ms: default_grounder_timeout_ms(),
            refine_click_with_label: true,
        }
    }
}

/// Top-level persistent Symbiosis user configuration (`config.toml`).
///
/// Strictly uses `#[serde(deny_unknown_fields)]` so accidental plaintext fields such as
/// `api_key = "sk-..."` are rejected fail-closed at parse time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SymbiosisConfig {
    pub default_mode: Mode,
    /// Optional explicit brain identifier (e.g. `"account:agy"`, `"account:codex"`,
    /// `"byok:gemini"`, `"local:ollama"`). When `None`, auto-selects the first available
    /// primary provider account or configured provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_brain: Option<String>,
    pub safety: SafetyPolicyConfig,
    pub provider: ProviderConfig,
    pub decider: DeciderConfig,
    pub voice: VoiceConfig,
    pub grounder: GrounderConfig,
    pub cli_bridge: CliBridgeSettings,
    pub theme: ThemeSpec,
    pub excluded_apps: Vec<String>,
}

impl Default for SymbiosisConfig {
    fn default() -> Self {
        Self {
            default_mode: Mode::ConfirmRisky,
            selected_brain: None,
            safety: SafetyPolicyConfig::default(),
            provider: ProviderConfig::default(),
            decider: DeciderConfig::default(),
            voice: VoiceConfig::default(),
            grounder: GrounderConfig::default(),
            cli_bridge: CliBridgeSettings::default(),
            theme: ThemeSpec::default(),
            excluded_apps: default_excluded_apps(),
        }
    }
}

/// Default privacy-excluded applications (password vaults & credential managers).
pub fn default_excluded_apps() -> Vec<String> {
    vec![
        "1Password".to_owned(),
        "Bitwarden".to_owned(),
        "KeePassXC".to_owned(),
        "Keychain Access".to_owned(),
        "Proton Pass".to_owned(),
    ]
}

/// Non-secret credential readiness summary returned alongside `GET /v1/config`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSecretStatus {
    pub provider_env_configured: bool,
    pub decider_env_configured: bool,
    pub voice_env_configured: bool,
    pub plaintext_secrets_allowed: bool,
}

/// Response returned by `GET /v1/config` and `PUT /v1/config` (never contains secret values).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigResponse {
    pub config: SymbiosisConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    pub secret_status: ConfigSecretStatus,
}

/// Errors encountered while parsing, validating, or persisting `config.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("configuration I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid config.toml syntax or unknown field: {0}")]
    TomlDecode(#[from] toml::de::Error),
    #[error("failed to encode config.toml: {0}")]
    TomlEncode(#[from] toml::ser::Error),
    #[error("refusing to persist plaintext secret material in field '{field}': {reason}")]
    PlaintextSecretRejected { field: String, reason: String },
    #[error("invalid configuration value in '{field}': {reason}")]
    Validation { field: String, reason: String },
}

impl SymbiosisConfig {
    /// Parses a TOML string with strict `deny_unknown_fields` and zero-plaintext-secret checks.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates and serializes this config to TOML (refusing any plaintext secret material).
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        self.validate()?;
        let rendered = toml::to_string_pretty(self)?;
        Ok(rendered)
    }

    /// Loads `config.toml` from `path`, returning `Ok(Self::default())` if the file does not exist.
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(raw) => Self::from_toml_str(&raw),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(ConfigError::Io(err)),
        }
    }

    /// Validates and atomically writes `config.toml` to `path` with strict `0600` owner-only
    /// permissions inside a `0700` parent directory on POSIX.
    pub fn save_to_path(&self, path: &Path) -> Result<(), ConfigError> {
        let rendered = self.to_toml_string()?;
        atomic_write_private(path, rendered.as_bytes())?;
        Ok(())
    }

    /// Computes a redacted boolean readiness view for configured env var names.
    pub fn secret_status(&self) -> ConfigSecretStatus {
        let env_set = |name: Option<&str>| {
            name.is_some_and(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
        };
        ConfigSecretStatus {
            provider_env_configured: env_set(self.provider.api_key_env.as_deref()),
            decider_env_configured: env_set(self.decider.api_key_env.as_deref()),
            voice_env_configured: env_set(self.voice.api_key_env.as_deref()),
            plaintext_secrets_allowed: false,
        }
    }

    /// Validates all configuration invariants and rejects any raw plaintext secret material.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.theme.is_valid() {
            return Err(ConfigError::Validation {
                field: "theme".to_owned(),
                reason: "Liquid Glass ThemeSpec hex colors or optical values are out of range"
                    .to_owned(),
            });
        }

        if let Err(reason) = self.safety.validate() {
            return Err(ConfigError::Validation {
                field: "safety".to_owned(),
                reason,
            });
        }

        validate_no_secret_in_text("selected_brain", self.selected_brain.as_deref())?;

        if !(50..=5_000).contains(&self.decider.timeout_ms) {
            return Err(ConfigError::Validation {
                field: "decider.timeout_ms".to_owned(),
                reason: "must be between 50 and 5000 ms".to_owned(),
            });
        }

        validate_optional_env_var_name(
            "provider.api_key_env",
            self.provider.api_key_env.as_deref(),
        )?;
        validate_optional_secret_store_key(
            "provider.secret_store_key",
            self.provider.secret_store_key.as_deref(),
        )?;
        validate_optional_url("provider.base_url", self.provider.base_url.as_deref())?;
        validate_no_secret_in_text("provider.model", self.provider.model.as_deref())?;

        validate_optional_env_var_name("decider.api_key_env", self.decider.api_key_env.as_deref())?;
        validate_optional_secret_store_key(
            "decider.secret_store_key",
            self.decider.secret_store_key.as_deref(),
        )?;
        validate_optional_url("decider.base_url", self.decider.base_url.as_deref())?;
        validate_no_secret_in_text("decider.model", self.decider.model.as_deref())?;

        validate_optional_env_var_name("voice.api_key_env", self.voice.api_key_env.as_deref())?;
        validate_optional_secret_store_key(
            "voice.secret_store_key",
            self.voice.secret_store_key.as_deref(),
        )?;

        if !(200..=MAX_GROUNDER_TIMEOUT_MS).contains(&self.grounder.timeout_ms) {
            return Err(ConfigError::Validation {
                field: "grounder.timeout_ms".to_owned(),
                reason: format!("must be between 200 and {MAX_GROUNDER_TIMEOUT_MS} ms"),
            });
        }
        validate_optional_url("grounder.local_url", Some(self.grounder.local_url.as_str()))?;
        validate_no_secret_in_text(
            "grounder.local_model",
            Some(self.grounder.local_model.as_str()),
        )?;
        validate_no_secret_in_text(
            "grounder.gemini_model",
            Some(self.grounder.gemini_model.as_str()),
        )?;
        validate_no_secret_in_text(
            "grounder.openai_model",
            Some(self.grounder.openai_model.as_str()),
        )?;
        validate_no_secret_in_text(
            "grounder.claude_model",
            Some(self.grounder.claude_model.as_str()),
        )?;
        validate_no_secret_in_text(
            "grounder.openrouter_model",
            Some(self.grounder.openrouter_model.as_str()),
        )?;

        if self.cli_bridge.binary.trim().is_empty() {
            return Err(ConfigError::Validation {
                field: "cli_bridge.binary".to_owned(),
                reason: "binary name must not be empty".to_owned(),
            });
        }
        validate_no_secret_in_text("cli_bridge.binary", Some(self.cli_bridge.binary.as_str()))?;
        if self.cli_bridge.enabled
            && (!self.cli_bridge.disable_builtin_tools
                || !self.cli_bridge.disable_mcp_servers
                || !self.cli_bridge.kill_on_tool_attempt)
        {
            return Err(ConfigError::Validation {
                field: "cli_bridge".to_owned(),
                reason: "opt-in CLI bridge requires disable_builtin_tools=true, disable_mcp_servers=true, and kill_on_tool_attempt=true".to_owned(),
            });
        }

        for app in &self.excluded_apps {
            validate_no_secret_in_text("excluded_apps", Some(app.as_str()))?;
        }

        Ok(())
    }
}

/// Parses a CLI/user preset string (e.g. `"openai"`, `"anthropic"`, `"gemini"`, `"ollama"`,
/// `"openrouter"`, `"cli-bridge"`) into [`ProviderKind`].
pub fn parse_provider_preset(raw: &str) -> Option<ProviderKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "openai" | "open_ai" | "openai-responses" => Some(ProviderKind::OpenAi),
        "anthropic" | "claude" => Some(ProviderKind::Anthropic),
        "gemini" | "google" => Some(ProviderKind::Gemini),
        "openrouter" | "openrouter-zdr" | "open_router_zdr" => Some(ProviderKind::OpenRouterZdr),
        "deepseek" | "deep_seek" => Some(ProviderKind::DeepSeek),
        "groq" => Some(ProviderKind::Groq),
        "cerebras" => Some(ProviderKind::Cerebras),
        "qwen" | "dashscope" => Some(ProviderKind::Qwen),
        "ollama" => Some(ProviderKind::Ollama),
        "lmstudio" | "lm-studio" | "lm_studio" => Some(ProviderKind::LmStudio),
        "vllm" => Some(ProviderKind::Vllm),
        "sglang" => Some(ProviderKind::Sglang),
        "llamacpp" | "llama-cpp" | "llama_cpp" => Some(ProviderKind::LlamaCpp),
        "mlx" => Some(ProviderKind::Mlx),
        "cli-bridge" | "cli_bridge" | "clibridge" => Some(ProviderKind::CliBridge),
        _ => None,
    }
}

/// Default environment variable name for a given [`ProviderKind`] (None for local/CLI providers).
pub const fn default_env_var_for_provider(kind: ProviderKind) -> Option<&'static str> {
    match kind {
        ProviderKind::OpenAi => Some("OPENAI_API_KEY"),
        ProviderKind::Anthropic => Some("ANTHROPIC_API_KEY"),
        ProviderKind::Gemini => Some("GEMINI_API_KEY"),
        ProviderKind::OpenRouterZdr => Some("OPENROUTER_API_KEY"),
        ProviderKind::DeepSeek => Some("DEEPSEEK_API_KEY"),
        ProviderKind::Groq => Some("GROQ_API_KEY"),
        ProviderKind::Cerebras => Some("CEREBRAS_API_KEY"),
        ProviderKind::Qwen => Some("DASHSCOPE_API_KEY"),
        ProviderKind::Ollama
        | ProviderKind::LmStudio
        | ProviderKind::Vllm
        | ProviderKind::Sglang
        | ProviderKind::LlamaCpp
        | ProviderKind::Mlx
        | ProviderKind::CliBridge => None,
    }
}

/// Default OS `SecretStore` key identifier for a given [`ProviderKind`].
pub fn default_secret_key_for_provider(kind: ProviderKind) -> Option<String> {
    let slug = match kind {
        ProviderKind::OpenAi => "openai",
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::Gemini => "gemini",
        ProviderKind::OpenRouterZdr => "openrouter_zdr",
        ProviderKind::DeepSeek => "deepseek",
        ProviderKind::Groq => "groq",
        ProviderKind::Cerebras => "cerebras",
        ProviderKind::Qwen => "qwen",
        ProviderKind::Ollama
        | ProviderKind::LmStudio
        | ProviderKind::Vllm
        | ProviderKind::Sglang
        | ProviderKind::LlamaCpp
        | ProviderKind::Mlx
        | ProviderKind::CliBridge => return None,
    };
    Some(format!("provider.{slug}.api_key"))
}

/// Heuristic detector catching raw plaintext API keys, bearer tokens, JWTs, or PEM keys
/// before they can ever be written to `config.toml`.
pub fn looks_like_plaintext_secret(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    let prefixes = [
        "sk-",
        "sk_",
        "pk_live_",
        "rk_live_",
        "AIza",
        "gsk_",
        "xai-",
        "hf_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "glpat-",
        "AKIA",
        "ASIA",
        "csk-",
        "eyJ",
        "-----BEGIN ",
    ];
    if prefixes.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("bearer ") || lower.starts_with("basic ")
}

fn validate_optional_env_var_name(field: &str, value: Option<&str>) -> Result<(), ConfigError> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if looks_like_plaintext_secret(raw) {
        return Err(ConfigError::PlaintextSecretRejected {
            field: field.to_owned(),
            reason: "expected an environment variable NAME (e.g. OPENAI_API_KEY), not a raw secret"
                .to_owned(),
        });
    }
    let valid_env_ident = raw.len() <= 128
        && raw
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && raw
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if !valid_env_ident {
        return Err(ConfigError::PlaintextSecretRejected {
            field: field.to_owned(),
            reason: "api_key_env must be an uppercase POSIX env var identifier (e.g. OPENAI_API_KEY), never a secret token".to_owned(),
        });
    }
    Ok(())
}

fn validate_optional_secret_store_key(field: &str, value: Option<&str>) -> Result<(), ConfigError> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if looks_like_plaintext_secret(raw) {
        return Err(ConfigError::PlaintextSecretRejected {
            field: field.to_owned(),
            reason:
                "expected a SecretStore key name (e.g. provider.openai.api_key), not a raw API key"
                    .to_owned(),
        });
    }
    let valid_key = raw.len() <= 128
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'));
    if !valid_key {
        return Err(ConfigError::Validation {
            field: field.to_owned(),
            reason: "secret_store_key may only contain ASCII alphanumerics and '.', '_', '-', '/'"
                .to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_optional_url(field: &str, value: Option<&str>) -> Result<(), ConfigError> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if !(raw.starts_with("https://") || raw.starts_with("http://")) {
        return Err(ConfigError::Validation {
            field: field.to_owned(),
            reason: "URL must start with http:// or https://".to_owned(),
        });
    }
    let after_scheme = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(ConfigError::PlaintextSecretRejected {
            field: field.to_owned(),
            reason: "embedded credentials in URL authority are forbidden".to_owned(),
        });
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("api_key=") || lower.contains("key=") || lower.contains("token=") {
        return Err(ConfigError::PlaintextSecretRejected {
            field: field.to_owned(),
            reason: "credentials in URL query parameters are forbidden".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_no_secret_in_text(
    field: &str,
    value: Option<&str>,
) -> Result<(), ConfigError> {
    if let Some(raw) = value
        && looks_like_plaintext_secret(raw)
    {
        return Err(ConfigError::PlaintextSecretRejected {
            field: field.to_owned(),
            reason: "raw secret token detected in configuration text".to_owned(),
        });
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` via an exclusive (`O_CREAT | O_EXCL | O_NOFOLLOW`)
/// `0600` sibling temporary file inside a `0700` parent directory, calling `sync_all()`,
/// atomic `rename`, and parent-directory `fsync`.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        std::fs::create_dir_all(dir)?;
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write private file inside symlink directory '{}'",
                    dir.display()
                ),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("symbiosis");
    let tmp_name = format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => std::path::PathBuf::from(tmp_name),
    };

    let write_result = (|| -> io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
            const O_NOFOLLOW: i32 = 0o400_000;
            #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
            const O_NOFOLLOW: i32 = 0o100_000;
            #[cfg(target_os = "macos")]
            const O_NOFOLLOW: i32 = 0x0100;
            #[cfg(not(any(
                all(
                    target_os = "linux",
                    any(
                        target_arch = "x86_64",
                        target_arch = "x86",
                        target_arch = "aarch64",
                        target_arch = "arm"
                    )
                ),
                target_os = "macos"
            )))]
            const O_NOFOLLOW: i32 = 0;

            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            if O_NOFOLLOW != 0 {
                opts.custom_flags(O_NOFOLLOW);
            }
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    if let Some(dir) = parent
        && let Ok(dir_file) = std::fs::File::open(dir)
    {
        let _ = dir_file.sync_all();
    }

    Ok(())
}
