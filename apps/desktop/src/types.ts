export type StudioWindowMode = "small" | "large";

export type StudioNavTab = "home" | "routines" | "activity" | "settings";

export type SettingsSubTab = "look" | "voice" | "accounts" | "safety" | "advanced";

/** Legacy alias kept for compatibility with older imports. */
export type StudioTab =
  | "overview"
  | "replay"
  | "workflows"
  | "providers"
  | "voice"
  | "safety"
  | "appearance"
  | "mcp";

export type OperatingMode =
  | "hands_free_auto"
  | "observe"
  | "assist"
  | "confirm_risky"
  | "preempted";

export type VoiceEngineMode = "local_whisper" | "gemini_live" | "openai_realtime";

export type VoiceTriggerMode = "push_to_talk" | "hands_free_vad";

export type VoicePipelineState =
  | "idle"
  | "listening"
  | "hearing"
  | "thinking"
  | "acting"
  | "speaking"
  | "reconnecting"
  | "error";

export interface VoiceBridgeState {
  listening: boolean;
  voice_mode: VoiceEngineMode;
  trigger_mode: VoiceTriggerMode;
  status: string;
  voice_state?: VoicePipelineState;
  voice_error?: string | null;
  talkback_enabled?: boolean;
  waveform_bars?: number[];
  last_transcript?: string | null;
  last_final_transcript?: string | null;
  last_assistant_reply?: string | null;
  last_assistant_transcript?: string | null;
  mic_detected?: boolean;
  mic_device?: string | null;
  mic_status?: string | null;
  local_stt_available?: boolean;
  stt_hint?: string | null;
  speaking?: boolean;
  last_reply?: string | null;
  voice_level?: number;
}

export interface VoiceInputDeviceView {
  id: string;
  name: string;
  backend: string;
  sample_rate: number;
  channels: number;
  is_default: boolean;
}

export interface VoiceDevicesResponse {
  devices: VoiceInputDeviceView[];
  default_device: string | null;
  capture_backend: string;
}

export interface MicTestResponse {
  ok: boolean;
  device_name: string;
  backend: string;
  sample_rate: number;
  channels: number;
  duration_ms: number;
  frames_captured: number;
  rms_dbfs: number;
  peak_dbfs: number;
  peak_level_pct: number;
  waveform_bars: number[];
  signal_detected: boolean;
  message: string;
  error?: string | null;
}

export type ProviderAccountKind = "gemini_live" | "antigravity" | "codex" | "acp" | "claude";

export interface DetectedProviderAccount {
  id: ProviderAccountKind;
  name: string;
  binary: string;
  detected: boolean;
  binary_path: string | null;
  active: boolean;
  requires_tos_opt_in: boolean;
  tos_accepted: boolean;
  tos_note?: string | null;
  description: string;
  badge: string;
}

export interface ProviderAccountsReport {
  accounts: DetectedProviderAccount[];
  active_account_id: ProviderAccountKind | null;
  source: string;
}

export interface SaveSecretResponse {
  saved: boolean;
  provider: string;
  masked: string;
  storage: string;
}

export interface LockedSafetyProtections {
  delete: true;
  pay: true;
  shell: true;
  credentials: true;
}

export interface SafetySettings {
  mode: OperatingMode;
  confirm_outbound_messages: boolean;
  confirm_new_recipients: boolean;
  confirm_system_settings: boolean;
  locked_protections: LockedSafetyProtections;
}

export interface SafetySettingsPatch {
  mode?: OperatingMode;
  confirm_outbound_messages?: boolean;
  confirm_new_recipients?: boolean;
  confirm_system_settings?: boolean;
}

export type ApprovalCategory =
  | "DELETE"
  | "PAY"
  | "SHELL"
  | "SEND"
  | "CREDENTIALS"
  | "SYSTEM";

export interface ApprovalBounds {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface ActiveApprovalPayload {
  challenge_id: string;
  action_id: string;
  category: ApprovalCategory;
  summary: string;
  target_app: string;
  target_window_id: string;
  target_bounds: ApprovalBounds;
  risk_tier: RiskTier | string;
  requires_scroll: boolean;
  require_f8_2fa: boolean;
  toctou_fresh: boolean;
  toctou_diff_pct: number;
  shown_at_ms: number;
  expires_at_ms: number;
  is_test: boolean;
  broker_backed?: boolean;
  capture_excluded?: boolean;
}

export interface OpenApprovalRequest {
  challenge_id?: string;
  action_id?: string;
  action_digest?: string;
  category: ApprovalCategory;
  summary: string;
  target_app: string;
  target_window_id?: string;
  target_bounds?: ApprovalBounds;
  risk_tier?: string;
  requires_scroll?: boolean;
  require_f8_2fa?: boolean;
  toctou_fresh?: boolean;
  toctou_diff_pct?: number;
  expires_in_ms?: number;
  is_test?: boolean;
  broker_backed?: boolean;
}

export interface ResolveApprovalResult {
  challenge_id: string;
  approved: boolean;
  dwell_ms: number;
  via_f8: boolean;
  timed_out: boolean;
  forwarded_to_broker: boolean;
  message: string;
}

export type ExecutionSurface = "foreground_primary" | "background_best_effort";

export type RiskTier =
  | "read_only"
  | "standard"
  | "consequential"
  | "hard_forbidden";

export type ThemeMode = "light" | "dark" | "system";

export type WireThemePresetId =
  | "clear_liquid"
  | "obsidian_glass"
  | "aurora"
  | "solar"
  | "midnight"
  | "custom";

export type ThemePresetId =
  | "obsidian_glass"
  | "tokyo_night"
  | "catppuccin_mocha"
  | "catppuccin_latte"
  | "nord"
  | "rose_pine"
  | "gruvbox"
  | "pure_light"
  | "clear_liquid"
  | "aurora"
  | "solar"
  | "midnight"
  | "custom";

export type UiStyleId = "vega" | "maia" | "nova";

export type FontFamilyId =
  | "inter"
  | "plus_jakarta_sans"
  | "dm_sans"
  | "space_grotesk"
  | "system_sans"
  | "jetbrains_mono";

export type IslandAnchor = "top-center" | "top-left" | "top-right" | "bottom-center";

export interface IslandPreferences {
  anchor: IslandAnchor;
  autoHide: boolean;
  edgeHover: boolean;
}

export interface GlassParams {
  surfaceOpacity: number;
  blurRadiusPx: number;
  borderOpacity: number;
  glowIntensity: number;
}

export interface ThemeSpec {
  preset: ThemePresetId;
  label: string;
  mode: ThemeMode;
  accentHex: string;
  secondaryHex: string;
  surfaceHex: string;
  cardHex?: string;
  mutedHex?: string;
  textHex: string;
  fontFamily?: FontFamilyId;
  uiStyle?: UiStyleId;
  glassLevel?: number;
  island?: IslandPreferences;
  glass: GlassParams;
}

/** Wire representation matching `symbiosis_protocol::ThemeSpec`. */
export interface WireThemeSpec {
  preset: WireThemePresetId;
  mode: ThemeMode;
  accent_hex: string;
  surface_hex: string;
  text_hex: string;
  glass: {
    surface_opacity: number;
    blur_radius_px: number;
    border_opacity: number;
    glow_intensity: number;
  };
}

export interface DynamicIslandState {
  mode: OperatingMode;
  surface: ExecutionSurface;
  status_text: string;
  voice_active: boolean;
  waveform_bars: number[];
  preemption_hint: string;
  speaking?: boolean;
  assistant_text?: string | null;
}

export interface CapabilitiesView {
  target: string;
  capture_backend: string;
  a11y_backend: string;
  input_backend: string;
  background_bonus_backend: string;
  overlay_backend: string;
  secret_store_backend: string;
  supports_foreground_control: boolean;
  supports_approval_capture_exclusion: boolean;
  rejects_plaintext_secret_fallback: boolean;
}

export interface VoiceState {
  listening: boolean;
  pipeline: string;
  voice_guard_armed: boolean;
  waveform_bars: number[];
}

export interface SessionSpend {
  estimated_usd: number;
  prompt_tokens: number;
  completion_tokens: number;
  zero_token_decider_calls: number;
}

export interface StatusResponse {
  service: string;
  protocol_version: string;
  session_id: string;
  mode: OperatingMode;
  surface: ExecutionSurface;
  bind_policy: string;
  capabilities: CapabilitiesView;
  voice: VoiceState;
  theme: WireThemeSpec;
  dynamic_island: DynamicIslandState;
  spend: SessionSpend;
  pending_approval_count: number;
}

export type ProviderKind =
  | "open_ai"
  | "anthropic"
  | "gemini"
  | "open_router_zdr"
  | "deep_seek"
  | "groq"
  | "cerebras"
  | "qwen"
  | "ollama"
  | "lm_studio"
  | "vllm"
  | "sglang"
  | "llama_cpp"
  | "mlx"
  | "cli_bridge";

export type System1DeciderTier =
  | "gemini_decision2"
  | "open_ai_luna"
  | "jev"
  | "local_nemotron8b"
  | "ollama_logprobs";

export interface ProviderProfile {
  kind: ProviderKind;
  display_name: string;
  base_url: string;
  protocol: string;
  is_local: boolean;
  zero_data_retention: boolean;
  default_model: string;
}

export interface ProviderView {
  profile: ProviderProfile;
  enabled: boolean;
  api_key_configured: boolean;
}

export interface CliBridgeConfigView {
  enabled: boolean;
  binary: string;
  disable_builtin_tools: boolean;
  disable_mcp_servers: boolean;
  kill_on_tool_attempt: boolean;
}

export interface ProvidersResponse {
  active_planner: ProviderKind;
  active_decider: System1DeciderTier;
  decider_timeout_ms: number;
  bias_cancellation_enabled: boolean;
  cli_bridge: CliBridgeConfigView;
  providers: ProviderView[];
}

export interface ProviderPatch {
  kind: ProviderKind;
  base_url?: string;
  default_model?: string;
  enabled?: boolean;
  api_key?: string;
}

export interface UpdateProvidersRequest {
  active_planner?: ProviderKind;
  active_decider?: System1DeciderTier;
  decider_timeout_ms?: number;
  bias_cancellation_enabled?: boolean;
  cli_bridge_enabled?: boolean;
  provider_updates?: ProviderPatch[];
}

export interface LatencyBreakdown {
  capture_ms: number;
  vad_stt_ms?: number;
  grounding_ms: number;
  planner_ms?: number;
  safety_gate_ms: number;
  decider_ms: number;
  execution_ms: number;
}

export interface ReplayStep {
  epoch: number;
  action_id: string;
  timestamp_ms: number;
  app: string;
  surface: ExecutionSurface;
  action_summary: string;
  action_payload?: Record<string, unknown>;
  grounding_tier: string;
  risk_tier: RiskTier;
  safety_verdict: string;
  masked_password_boxes: number;
  status: string;
  latency: LatencyBreakdown;
}

export interface ReplayResponse {
  session_id: string;
  steps: ReplayStep[];
}

export interface SessionLogEntry {
  timestamp_ms: number;
  iso_time: string;
  level: string;
  stage: string;
  message: string;
}

export interface SessionLogsResponse {
  session_id: string;
  log_file_path?: string | null;
  entries: SessionLogEntry[];
}

export interface WorkflowDefinition {
  id: string;
  name: string;
  voice_trigger: string;
  tags: string[];
  steps: string[];
  surface: ExecutionSurface;
  max_risk_tier: RiskTier;
  scope_summary: string;
  created_at_ms: number;
}

export interface CreateWorkflowRequest {
  name: string;
  voice_trigger: string;
  tags: string[];
  steps: string[];
  surface: ExecutionSurface;
  max_risk_tier: RiskTier;
  scope_summary: string;
}

export interface PendingApprovalView {
  challenge_id?: string;
  action_id: string;
  summary: string;
  risk_tier?: RiskTier;
  target_window_id: string;
  requires_scroll: boolean;
  require_f8_2fa: boolean;
  issued_at_ms: number;
  expires_at_ms: number;
  note: string;
  nonce?: string;
  action_digest?: string;
  target_bounds?: ApprovalBounds;
}

export interface PendingApprovalsResponse {
  pending: PendingApprovalView[];
  api_approval_supported: boolean;
  security_notice: string;
}

export interface SessionCommandResponse {
  action_id: string;
  risk_tier: RiskTier;
  allowed: boolean;
  requires_human_approval: boolean;
  executed: boolean;
  verdict: string;
  reasons: string[];
  reply?: string;
}

export interface StopResponse {
  stopped: boolean;
  mode: OperatingMode;
  latency_us: number;
}

/** Matches `symbiosis_protocol::SessionEvent` (`#[serde(tag = "event", rename_all = "snake_case")]`). */
export type BrokerSessionEvent =
  | {
      event: "mode_changed";
      session_id: string;
      mode: OperatingMode | "guide" | "dry_run";
      timestamp_ms: number;
    }
  | {
      event: "observation_captured";
      session_id: string;
      frame_epoch: number;
      control_count: number;
      timestamp_ms: number;
    }
  | {
      event: "action_proposed";
      session_id: string;
      action: Record<string, unknown>;
      risk_tier: RiskTier;
      timestamp_ms: number;
    }
  | {
      event: "approval_requested";
      session_id: string;
      action_id: string;
      nonce: string;
      timestamp_ms: number;
    }
  | {
      event: "action_executed";
      session_id: string;
      action_id: string;
      succeeded: boolean;
      timestamp_ms: number;
    }
  | {
      event: "preempted";
      session_id: string;
      reason: string;
      latency_us: number;
      timestamp_ms: number;
    };

export type BrokerStreamEvent =
  | {
      stream_event: "connected";
      protocol_version: string;
      session_id: string;
      mode: OperatingMode;
      theme: WireThemeSpec;
      island: DynamicIslandState;
    }
  | {
      stream_event: "waveform";
      levels: number[];
      voice_active: boolean;
      rms_db?: number;
      timestamp_ms: number;
    }
  | {
      stream_event: "island_updated";
      island: DynamicIslandState;
      timestamp_ms: number;
    }
  | {
      stream_event: "theme_updated";
      theme: WireThemeSpec;
      timestamp_ms: number;
    }
  | {
      stream_event: "safety_verdict";
      action_id: string;
      risk_tier: RiskTier;
      allowed: boolean;
      requires_human_approval: boolean;
      reasons: string[];
      timestamp_ms: number;
    }
  | {
      stream_event: "transcript";
      text: string;
      is_final: boolean;
      timestamp_ms: number;
    }
  | {
      stream_event: "assistant_transcript";
      text: string;
      is_final: boolean;
      speaking?: boolean;
      timestamp_ms: number;
    }
  | {
      stream_event: "voice_state";
      state: VoicePipelineState;
      detail?: string | null;
      error?: string | null;
      timestamp_ms: number;
    }
  | {
      stream_event: "safety_policy_updated";
      safety: {
        mode: string;
        confirm_send: boolean;
        confirm_new_recipient: boolean;
        confirm_system_settings: boolean;
        lock_delete: boolean;
        lock_pay: boolean;
        lock_shell: boolean;
        lock_credentials: boolean;
      };
      mode: OperatingMode;
      timestamp_ms: number;
    }
  | {
      stream_event: "account_selected";
      brain: string;
      provider_name: string;
      timestamp_ms: number;
    }
  | {
      stream_event: "session";
      event: BrokerSessionEvent;
    };

export interface BrokerConnectionInfo {
  host: string;
  port: number;
  token: string;
  base_url: string;
  ws_url: string;
  protocol_version: string;
  pid: number;
  bridge_path?: string;
}

export interface BridgeStatusReport {
  connected: boolean;
  alive: boolean;
  mode: string;
  port: number | null;
  pid: number | null;
  bridge_path: string | null;
  status: StatusResponse | null;
  error: string | null;
}

export interface HotkeyRegistrationStatus {
  wayland_session: boolean;
  summon_shortcut: string;
  summon_registered: boolean;
  emergency_stop_shortcut: string;
  emergency_stop_registered: boolean;
  fallback_notice: string | null;
}

export interface HostCapabilityDiagnostics {
  os: string;
  arch: string;
  display_server: string;
  capture_backend: string;
  a11y_backend: string;
  secret_store: string;
  audio_pipeline: string;
  approval_capture_exclusion: boolean;
}

export interface DoctorDiagnostics {
  app_version: string;
  host: HostCapabilityDiagnostics;
  broker_connected: boolean;
  broker_port: number | null;
  bridge_path: string | null;
  hotkeys: HotkeyRegistrationStatus;
  tray_available: boolean;
  approval_self_check: Record<string, unknown> | null;
}

export type IslandActivityState =
  | "idle"
  | "listening"
  | "hearing"
  | "thinking"
  | "acting"
  | "speaking"
  | "reconnecting"
  | "error"
  | "confirm"
  | "preempted";

export type VoicePipelineChoice = "hybrid_local" | "cloud_live_ws";

export interface OnboardingState {
  completed: boolean;
  currentStep: number;
  plannerKind: ProviderKind;
  deciderTier: System1DeciderTier;
  cliBridgeOptIn: boolean;
  voicePipeline: VoicePipelineChoice;
  operatingMode: OperatingMode;
  themePreset: ThemePresetId;
  customAccentHex: string;
}

export interface ConversationEntry {
  id: string;
  role: "user" | "assistant";
  text: string;
  timestampMs: number;
  pending?: boolean;
}

export type GrounderBackendKind =
  | "auto"
  | "local_llama"
  | "gemini_computer_use"
  | "openai_computer_use"
  | "claude_computer_use"
  | "openrouter_gui";

export interface GrounderConfig {
  backend: GrounderBackendKind;
  local_url: string;
  local_model: string;
  cloud_fallback: GrounderBackendKind;
  gemini_model: string;
  openai_model: string;
  claude_model: string;
  openrouter_model: string;
  timeout_ms: number;
  refine_click_with_label: boolean;
}

export interface LocalLlamaHealth {
  reachable: boolean;
  url: string;
  loaded_model?: string | null;
  status_label: string;
  setup_command: string;
}

export interface OpenRouterGrounderPreset {
  id: string;
  label: string;
  description: string;
}

export interface GrounderStatusResponse {
  config: GrounderConfig;
  local_health: LocalLlamaHealth;
  gemini_ready: boolean;
  openai_ready: boolean;
  claude_ready: boolean;
  openrouter_ready: boolean;
  status_badge: string;
  resolved_backend: string;
  openrouter_presets: OpenRouterGrounderPreset[];
}

export interface UpdateGrounderRequest {
  backend?: GrounderBackendKind;
  local_url?: string;
  local_model?: string;
  cloud_fallback?: GrounderBackendKind;
  gemini_model?: string;
  openai_model?: string;
  claude_model?: string;
  openrouter_model?: string;
  timeout_ms?: number;
  refine_click_with_label?: boolean;
}

export interface GrounderTestResponse {
  ok: boolean;
  backend: string;
  target: string;
  x?: number | null;
  y?: number | null;
  normalized_x?: number | null;
  normalized_y?: number | null;
  latency_ms: number;
  message: string;
}
