//! Typed REST, WebSocket, and SSE wire contracts for the loopback Symbiosis Broker API.

use serde::{Deserialize, Serialize};
use symbiosis_os::{HostDiagnostics, OsCapabilities, OsTarget};
use symbiosis_overlay::DynamicIslandState;
use symbiosis_protocol::{
    ApprovalAttestation, ApprovalChallenge, ApprovalProfile, ExecutionSurface, Mode, Rect,
    RiskTier, SafetyPolicyConfig, SessionEvent, ThemeSpec, ToctouSnapshot,
};
use symbiosis_providers::{
    DetectedAccount, LocalLlamaHealth, OpenRouterGrounderPreset, ProviderKind, ProviderProfile,
};
use zeroize::ZeroizeOnDrop;

use crate::config::{GrounderBackendKind, GrounderConfig, VoiceInputMode, VoiceMode};

/// Owned, JSON-deserializable snapshot of host [`OsCapabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesView {
    pub target: OsTarget,
    pub capture_backend: String,
    pub a11y_backend: String,
    pub input_backend: String,
    pub background_bonus_backend: String,
    pub overlay_backend: String,
    pub secret_store_backend: String,
    pub supports_foreground_control: bool,
    pub supports_approval_capture_exclusion: bool,
    pub rejects_plaintext_secret_fallback: bool,
}

impl From<&OsCapabilities> for CapabilitiesView {
    fn from(caps: &OsCapabilities) -> Self {
        Self {
            target: caps.target,
            capture_backend: caps.capture_backend.to_owned(),
            a11y_backend: caps.a11y_backend.to_owned(),
            input_backend: caps.input_backend.to_owned(),
            background_bonus_backend: caps.background_bonus_backend.to_owned(),
            overlay_backend: caps.overlay_backend.to_owned(),
            secret_store_backend: caps.secret_store_backend.to_owned(),
            supports_foreground_control: caps.supports_foreground_control,
            supports_approval_capture_exclusion: caps.supports_approval_capture_exclusion,
            rejects_plaintext_secret_fallback: caps.rejects_plaintext_secret_fallback,
        }
    }
}

/// Live discovery file (`0600` `bridge.json`) written by `symbiosis-broker` on startup.
///
/// Secrets (`token` and any legacy `approval_key_hex`) are zeroized on drop.
/// Production brokers NEVER populate `approval_key_hex` in `bridge.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct BridgeDiscovery {
    #[zeroize(skip)]
    pub host: String,
    #[zeroize(skip)]
    pub port: u16,
    pub token: String,
    #[zeroize(skip)]
    pub pid: u32,
    #[zeroize(skip)]
    pub protocol_version: String,
    #[zeroize(skip)]
    pub started_at_ms: u64,
    /// Legacy field retained strictly for backwards deserialization; NEVER written by production
    /// brokers (`always None`). Approval isolation uses in-process / inherited-FD broker keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_key_hex: Option<String>,
}

/// Live microphone & voice pipeline telemetry reported by `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceState {
    pub listening: bool,
    pub pipeline: String,
    pub voice_guard_armed: bool,
    pub waveform_bars: Vec<u8>,
}

impl Default for VoiceState {
    fn default() -> Self {
        Self {
            listening: false,
            pipeline: "PipeWire/cpal + AEC3 + SpeechBandVAD + Local CPU Whisper".to_owned(),
            voice_guard_armed: true,
            waveform_bars: vec![4; 16],
        }
    }
}

/// Cumulative session inference & action budget counters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSpend {
    pub estimated_usd: f64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub zero_token_decider_calls: u64,
}

impl Default for SessionSpend {
    fn default() -> Self {
        Self {
            estimated_usd: 0.0,
            prompt_tokens: 0,
            completion_tokens: 0,
            zero_token_decider_calls: 0,
        }
    }
}

/// Response returned by `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusResponse {
    pub service: String,
    pub protocol_version: String,
    pub session_id: String,
    pub mode: Mode,
    pub surface: ExecutionSurface,
    pub bind_policy: String,
    pub capabilities: CapabilitiesView,
    pub voice: VoiceState,
    pub theme: ThemeSpec,
    pub dynamic_island: DynamicIslandState,
    pub spend: SessionSpend,
    pub pending_approval_count: usize,
}

/// System-1 zero-output-token Decision Model tier selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum System1DeciderTier {
    GeminiDecision2,
    OpenAiLuna,
    Jev,
    LocalNemotron8b,
    OllamaLogprobs,
}

impl System1DeciderTier {
    pub fn label(self) -> &'static str {
        match self {
            Self::GeminiDecision2 => "Gemini Decision 2",
            Self::OpenAiLuna => "OpenAI Luna",
            Self::Jev => "Jev",
            Self::LocalNemotron8b => "Local Nemotron 8B",
            Self::OllamaLogprobs => "Ollama Logprobs",
        }
    }
}

/// Sanitized provider view returned by `GET /v1/providers` (NEVER exposes secret keys!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderView {
    pub profile: ProviderProfile,
    pub enabled: bool,
    pub api_key_configured: bool,
}

/// Opt-in sandboxed CLI subscription bridge status.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliBridgeConfigView {
    pub enabled: bool,
    pub binary: String,
    pub disable_builtin_tools: bool,
    pub disable_mcp_servers: bool,
    pub kill_on_tool_attempt: bool,
}

impl Default for CliBridgeConfigView {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: "codex".to_owned(),
            disable_builtin_tools: true,
            disable_mcp_servers: true,
            kill_on_tool_attempt: true,
        }
    }
}

/// Full provider & System-1 decider configuration returned by `GET /v1/providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvidersResponse {
    pub active_planner: ProviderKind,
    pub active_decider: System1DeciderTier,
    pub decider_timeout_ms: u64,
    pub bias_cancellation_enabled: bool,
    pub cli_bridge: CliBridgeConfigView,
    pub providers: Vec<ProviderView>,
}

/// Update payload accepted by `PUT /v1/providers`.
///
/// Any `api_key` supplied inside `provider_updates` is vaulted in memory as a `SecretString`
/// and NEVER echoed back by `GET /v1/providers`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProvidersRequest {
    pub active_planner: Option<ProviderKind>,
    pub active_decider: Option<System1DeciderTier>,
    pub decider_timeout_ms: Option<u64>,
    pub bias_cancellation_enabled: Option<bool>,
    pub cli_bridge_enabled: Option<bool>,
    #[serde(default)]
    pub provider_updates: Vec<ProviderPatch>,
}

/// Per-provider configuration patch for `PUT /v1/providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct ProviderPatch {
    #[zeroize(skip)]
    pub kind: ProviderKind,
    #[zeroize(skip)]
    pub base_url: Option<String>,
    #[zeroize(skip)]
    pub default_model: Option<String>,
    #[zeroize(skip)]
    pub enabled: Option<bool>,
    /// Write-only secret key update; zeroized on drop and never serialized in responses.
    #[serde(default)]
    pub api_key: Option<String>,
}

/// Per-stage latency breakdown recorded for each Replay Studio step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyBreakdown {
    pub capture_ms: f32,
    pub grounding_ms: f32,
    pub safety_gate_ms: f32,
    pub decider_ms: f32,
    pub execution_ms: f32,
}

impl LatencyBreakdown {
    pub fn total_ms(&self) -> f32 {
        self.capture_ms
            + self.grounding_ms
            + self.safety_gate_ms
            + self.decider_ms
            + self.execution_ms
    }
}

/// Chronological session replay entry returned by `GET /v1/replay`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayStep {
    pub epoch: u64,
    pub action_id: String,
    pub timestamp_ms: u64,
    pub app: String,
    pub surface: ExecutionSurface,
    pub action_summary: String,
    pub grounding_tier: String,
    pub risk_tier: RiskTier,
    pub safety_verdict: String,
    pub masked_password_boxes: u32,
    pub status: String,
    pub latency: LatencyBreakdown,
}

/// Response returned by `GET /v1/replay`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub session_id: String,
    pub steps: Vec<ReplayStep>,
}

/// Saved voice-callable desktop workflow definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowDefinition {
    pub id: String,
    pub name: String,
    pub voice_trigger: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub steps: Vec<String>,
    pub surface: ExecutionSurface,
    pub max_risk_tier: RiskTier,
    pub scope_summary: String,
    pub created_at_ms: u64,
}

/// Request payload for `POST /v1/workflows`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateWorkflowRequest {
    pub name: String,
    pub voice_trigger: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub steps: Vec<String>,
    #[serde(default)]
    pub surface: ExecutionSurface,
    pub max_risk_tier: RiskTier,
    pub scope_summary: String,
}

/// Read-only view of a pending human confirmation returned by `GET /v1/approvals/pending`.
///
/// Crucially omits `nonce`, `action_digest`, and any approval minting capability: only the
/// isolated `symbiosis-approval` process can satisfy a pending challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    pub action_id: String,
    pub summary: String,
    #[serde(default = "default_pending_risk_tier")]
    pub risk_tier: RiskTier,
    pub target_window_id: String,
    pub requires_scroll: bool,
    pub require_f8_2fa: bool,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_bounds: Option<Rect>,
}

fn default_pending_risk_tier() -> RiskTier {
    RiskTier::Consequential
}

/// Response returned by `GET /v1/approvals/pending`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalsResponse {
    pub pending: Vec<PendingApprovalView>,
    pub api_approval_supported: bool,
    pub security_notice: String,
}

/// Request payload for `POST /v1/session/command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCommandRequest {
    pub text: String,
    #[serde(default)]
    pub target_app: Option<String>,
    #[serde(default)]
    pub surface: Option<ExecutionSurface>,
}

/// Response returned by `POST /v1/session/command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCommandResponse {
    pub action_id: String,
    pub risk_tier: RiskTier,
    pub allowed: bool,
    pub requires_human_approval: bool,
    pub executed: bool,
    pub verdict: String,
    pub reasons: Vec<String>,
}

/// Response returned by `POST /v1/session/stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopResponse {
    pub stopped: bool,
    pub mode: Mode,
    pub latency_us: u64,
}

/// Real-time event broadcast over `GET /v1/events` (both WebSocket and SSE).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "stream_event", rename_all = "snake_case")]
pub enum BrokerStreamEvent {
    Connected {
        protocol_version: String,
        session_id: String,
        mode: Mode,
        theme: ThemeSpec,
        island: DynamicIslandState,
    },
    Session {
        event: SessionEvent,
    },
    Waveform {
        levels: Vec<u8>,
        voice_active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rms_db: Option<f32>,
        timestamp_ms: u64,
    },
    IslandUpdated {
        island: DynamicIslandState,
        timestamp_ms: u64,
    },
    ThemeUpdated {
        theme: ThemeSpec,
        timestamp_ms: u64,
    },
    SafetyVerdict {
        action_id: String,
        risk_tier: RiskTier,
        allowed: bool,
        requires_human_approval: bool,
        reasons: Vec<String>,
        timestamp_ms: u64,
    },
    Transcript {
        text: String,
        is_final: bool,
        timestamp_ms: u64,
    },
    AssistantTranscript {
        text: String,
        is_final: bool,
        timestamp_ms: u64,
    },
    VoiceState {
        /// Pipeline state: `"idle"`, `"listening"`, `"hearing"`, `"thinking"`, `"acting"`, `"speaking"`, `"error"`.
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        timestamp_ms: u64,
    },
    SafetyPolicyUpdated {
        safety: SafetyPolicyConfig,
        mode: Mode,
        timestamp_ms: u64,
    },
    AccountSelected {
        brain: String,
        provider_name: String,
        timestamp_ms: u64,
    },
}

/// Response returned by `GET /v1/accounts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountsResponse {
    pub accounts: Vec<DetectedAccount>,
    pub selected_brain: String,
    pub active_provider_name: String,
    pub active_planner: ProviderKind,
    pub active_decider: System1DeciderTier,
    pub ollama_reachable: bool,
    #[serde(default)]
    pub gemini_live_ready: bool,
}

/// Request payload for `PUT /v1/accounts/select`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectAccountRequest {
    /// Brain identifier such as `account:agy`, `account:codex`, `account:opencode`,
    /// `account:gemini`, `account:claude`, `byok:gemini`, `byok:openai`, `byok:anthropic`,
    /// `byok:openrouter`, `byok:deepseek`, or `local:ollama` (also accepts bare `account_id`
    /// aliases such as `antigravity`, `codex`, `acp`, or `claude`).
    #[serde(alias = "account_id")]
    pub brain: String,
    /// Optional explicit model override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional explicit base URL override (validated against embedded credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Optional explicit `ToS` opt-in confirmation for opt-in accounts such as `claude`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tos_opt_in: Option<bool>,
}

/// Response returned by `PUT /v1/accounts/select`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectAccountResponse {
    pub selected_brain: String,
    pub active_provider_name: String,
    pub active_planner: ProviderKind,
    pub persisted: bool,
}

/// Request payload for `POST /v1/secrets`.
///
/// Write-only: the raw `api_key` is zeroized on drop, vaulted in OS `SecretStore` (or
/// zeroizing memory vault fallback when headless), and NEVER written to `config.toml` or
/// echoed in any response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct SaveSecretRequest {
    /// Target provider slug (`gemini`, `openai`/`open_ai`, `anthropic`, `openrouter`/`open_router_zdr`, `deepseek`, `jev`).
    #[zeroize(skip)]
    pub provider: String,
    #[serde(alias = "secret")]
    pub api_key: String,
}

fn default_secret_storage() -> String {
    "os_keychain".to_owned()
}

/// Sanitized response returned by `POST /v1/secrets` (NEVER contains the raw secret!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveSecretResponse {
    pub saved: bool,
    pub provider: String,
    pub masked_hint: String,
    #[serde(default = "default_secret_storage")]
    pub storage: String,
}

/// Response returned by `GET /v1/safety` and `PUT /v1/safety`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyResponse {
    pub safety: SafetyPolicyConfig,
    pub runtime_mode: Mode,
    pub locked_categories: Vec<String>,
}

/// Partial or full update payload accepted by `PUT /v1/safety`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSafetyRequest {
    #[serde(default)]
    pub mode: Option<ApprovalProfile>,
    #[serde(default, alias = "confirm_outbound_messages")]
    pub confirm_send: Option<bool>,
    #[serde(default, alias = "confirm_new_recipients")]
    pub confirm_new_recipient: Option<bool>,
    #[serde(default)]
    pub confirm_system_settings: Option<bool>,
    /// Explicit attempt to toggle locked categories is validated and rejected if `Some(false)`.
    #[serde(default, alias = "confirm_delete")]
    pub lock_delete: Option<bool>,
    #[serde(default, alias = "confirm_pay")]
    pub lock_pay: Option<bool>,
    #[serde(default, alias = "confirm_shell")]
    pub lock_shell: Option<bool>,
    #[serde(default, alias = "confirm_credentials")]
    pub lock_credentials: Option<bool>,
}

/// Live microphone and STT readiness snapshot supplied by `symbiosis-broker` (`symbiosis-audio`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceReadinessSnapshot {
    pub mic_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mic_device: Option<String>,
    pub mic_status: String,
    pub local_stt_available: bool,
    pub stt_hint: String,
}

impl Default for VoiceReadinessSnapshot {
    fn default() -> Self {
        Self {
            mic_detected: false,
            mic_device: None,
            mic_status: "Microphone standby — click Start Listening or press Alt+Space".to_owned(),
            local_stt_available: false,
            stt_hint: "Install whisper-server/whisper-cli + a GGML model for $0 offline STT, or switch to Gemini Live / OpenAI Realtime.".to_owned(),
        }
    }
}

fn default_voice_state_str() -> String {
    "idle".to_owned()
}

fn default_talkback_true() -> bool {
    true
}

/// Response returned by `GET /v1/voice/status`, `PUT /v1/voice/mode`, `POST /v1/voice/start`, and `POST /v1/voice/stop`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceStatusResponse {
    pub listening: bool,
    pub voice_mode: VoiceMode,
    pub input_mode: VoiceInputMode,
    pub pipeline: String,
    pub voice_guard_armed: bool,
    pub waveform_bars: Vec<u8>,
    #[serde(default = "default_voice_state_str")]
    pub voice_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_error: Option<String>,
    #[serde(default = "default_talkback_true")]
    pub talkback_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_partial_transcript: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_final_transcript: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_assistant_reply: Option<String>,
    #[serde(default)]
    pub mic_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mic_device: Option<String>,
    #[serde(default)]
    pub mic_status: String,
    #[serde(default)]
    pub local_stt_available: bool,
    #[serde(default)]
    pub stt_hint: String,
}

/// Request payload for `PUT /v1/voice/mode` (and optional body for `POST /v1/voice/start`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateVoiceModeRequest {
    #[serde(default, alias = "mode")]
    pub voice_mode: Option<VoiceMode>,
    #[serde(default, alias = "trigger_mode")]
    pub input_mode: Option<VoiceInputMode>,
    #[serde(default)]
    pub talkback_enabled: Option<bool>,
}

/// Request payload for `POST /v1/voice/transcript`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceTranscriptRequest {
    #[serde(alias = "transcript")]
    pub text: String,
    #[serde(default)]
    pub is_final: bool,
    #[serde(default)]
    pub waveform_bars: Option<Vec<u8>>,
    #[serde(default)]
    pub target_app: Option<String>,
}

/// Response returned by `POST /v1/voice/transcript`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceTranscriptResponse {
    pub accepted: bool,
    pub is_final: bool,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_result: Option<SessionCommandResponse>,
}

/// Sanitized native audio input device view returned by `GET /v1/voice/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceInputDeviceView {
    pub id: String,
    pub name: String,
    pub backend: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub is_default: bool,
}

/// Response returned by `GET /v1/voice/devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceDevicesResponse {
    pub devices: Vec<VoiceInputDeviceView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_device: Option<String>,
    pub capture_backend: String,
}

/// Optional request payload accepted by `POST /v1/voice/test-mic`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestMicRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Structured result returned by `POST /v1/voice/test-mic` using native Rust audio capture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MicTestResponse {
    pub ok: bool,
    pub device_name: String,
    pub backend: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub duration_ms: u64,
    pub frames_captured: usize,
    pub rms_dbfs: f32,
    pub peak_dbfs: f32,
    pub peak_level_pct: u8,
    pub waveform_bars: Vec<u8>,
    pub signal_detected: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Cryptographically attested approval submission for `POST /v1/approvals/attest`.
///
/// Any caller-supplied `toctou` or `now_ms` is ignored by the broker; the broker enforces
/// server-side wall-clock dwell/expiry and captures live TOCTOU state directly from `DesktopDriver`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalAttestRequest {
    pub attestation: ApprovalAttestation,
    /// RFC 2104 HMAC-SHA256 hex signature produced by the isolated approval authority key.
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toctou: Option<ToctouSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_ms: Option<u64>,
}

/// Response returned by `POST /v1/approvals/attest` when verification succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAttestResponse {
    pub approved: bool,
    pub action_id: String,
    pub executed: bool,
    pub verdict: String,
}

/// Optional request payload for `POST /v1/approvals/test`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestApprovalRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

/// Response returned by `POST /v1/approvals/test`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestApprovalResponse {
    pub action_id: String,
    pub summary: String,
    pub challenge: ApprovalChallenge,
}

/// Live diagnostic snapshot returned by `GET /v1/doctor` for the Studio UI and CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorResponse {
    pub service: String,
    pub protocol_version: String,
    pub host: HostDiagnostics,
    pub config_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_error: Option<String>,
    pub ollama_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_store_warning: Option<String>,
    pub timestamp_ms: u64,
}

/// Live GUI grounder configuration and readiness snapshot returned by `GET /v1/grounder`
/// and `PUT /v1/grounder`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrounderStatusResponse {
    pub config: GrounderConfig,
    pub local_health: LocalLlamaHealth,
    pub gemini_ready: bool,
    pub openai_ready: bool,
    pub claude_ready: bool,
    pub openrouter_ready: bool,
    /// Human-readable active status badge (e.g. `"Local GPU Ready"`, `"Gemini Ready"`, `"Not Configured"`).
    pub status_badge: String,
    /// Active backend currently resolved for grounding calls (e.g. `"local_llama"`, `"gemini_computer_use"`, `"fallback_only"`).
    pub resolved_backend: String,
    pub openrouter_presets: Vec<OpenRouterGrounderPreset>,
}

/// Partial or full update payload accepted by `PUT /v1/grounder`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateGrounderRequest {
    #[serde(default)]
    pub backend: Option<GrounderBackendKind>,
    #[serde(default)]
    pub local_url: Option<String>,
    #[serde(default)]
    pub local_model: Option<String>,
    #[serde(default)]
    pub cloud_fallback: Option<GrounderBackendKind>,
    #[serde(default)]
    pub gemini_model: Option<String>,
    #[serde(default)]
    pub openai_model: Option<String>,
    #[serde(default)]
    pub claude_model: Option<String>,
    #[serde(default)]
    pub openrouter_model: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub refine_click_with_label: Option<bool>,
}

/// Optional request payload for `POST /v1/grounder/test`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrounderTestRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Structured live self-test result returned by `POST /v1/grounder/test`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrounderTestResponse {
    pub ok: bool,
    pub backend: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_x: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_y: Option<u16>,
    pub latency_ms: f64,
    pub message: String,
}
