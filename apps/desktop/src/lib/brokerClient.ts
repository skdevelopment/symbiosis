import { invoke } from "@tauri-apps/api/core";
import {
  DEFAULT_ISLAND_PREFERENCES,
  fromWireThemeSpec,
  presetById,
  toWireThemeSpec,
} from "../theme";
import type {
  ActiveApprovalPayload,
  ApprovalCategory,
  BridgeStatusReport,
  BrokerConnectionInfo,
  BrokerStreamEvent,
  CreateWorkflowRequest,
  DoctorDiagnostics,
  ExecutionSurface,
  GrounderStatusResponse,
  GrounderTestResponse,
  IslandAnchor,
  IslandPreferences,
  MicTestResponse,
  OpenApprovalRequest,
  PendingApprovalsResponse,
  ProviderAccountKind,
  ProviderAccountsReport,
  ProviderKind,
  ProvidersResponse,
  ReplayResponse,
  ReplayStep,
  ResolveApprovalResult,
  RiskTier,
  SafetySettings,
  SafetySettingsPatch,
  SaveSecretResponse,
  SessionCommandResponse,
  SessionLogsResponse,
  StatusResponse,
  StopResponse,
  StudioWindowMode,
  ThemeSpec,
  UpdateGrounderRequest,
  UpdateProvidersRequest,
  VoiceBridgeState,
  VoiceDevicesResponse,
  VoiceEngineMode,
  VoiceTriggerMode,
  WireThemeSpec,
  WorkflowDefinition,
} from "../types";

const PREVIEW_THEME_STORAGE_KEY = "symbiosis.studio.theme.v1";
const THEME_SYNC_DEBOUNCE_MS = 120;
const SSE_INITIAL_BACKOFF_MS = 500;
const SSE_MAX_BACKOFF_MS = 10_000;

export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    "__TAURI_INTERNALS__" in (window as unknown as Record<string, unknown>)
  );
}

/**
 * Pure SSE frame parser handling both `\r\n\r\n` and `\n\n` delimiters and concatenating
 * multi-line `data:` fields per the HTML EventSource specification.
 */
export function parseSseBuffer(buffer: string): {
  events: BrokerStreamEvent[];
  remainder: string;
} {
  const normalized = buffer.replace(/\r\n/g, "\n");
  const frames = normalized.split("\n\n");
  const remainder = frames.pop() ?? "";
  const events: BrokerStreamEvent[] = [];

  for (const frame of frames) {
    const dataLines: string[] = [];
    for (const line of frame.split("\n")) {
      if (line.startsWith("data:")) {
        const value = line.slice(5);
        dataLines.push(value.startsWith(" ") ? value.slice(1) : value);
      }
    }
    if (dataLines.length === 0) continue;
    const raw = dataLines.join("\n").trim();
    if (!raw) continue;
    try {
      events.push(JSON.parse(raw) as BrokerStreamEvent);
    } catch {
      // ignore malformed JSON frames
    }
  }

  return { events, remainder };
}

export function loadSavedThemeSpec(): ThemeSpec {
  try {
    const raw = window.localStorage.getItem(PREVIEW_THEME_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<ThemeSpec>;
      if (parsed && typeof parsed.accentHex === "string" && parsed.glass) {
        const base = presetById(parsed.preset ?? "obsidian_glass");
        return {
          ...base,
          ...parsed,
          secondaryHex: parsed.secondaryHex ?? base.secondaryHex,
          fontFamily: parsed.fontFamily ?? base.fontFamily ?? "inter",
          uiStyle: parsed.uiStyle ?? base.uiStyle ?? "vega",
          glassLevel: parsed.glassLevel ?? base.glassLevel ?? 55,
          island: {
            ...DEFAULT_ISLAND_PREFERENCES,
            ...(base.island ?? {}),
            ...(parsed.island ?? {}),
          },
          glass: { ...base.glass, ...parsed.glass },
        };
      }
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
  return presetById("obsidian_glass");
}

function loadPreviewTheme(): ThemeSpec {
  return loadSavedThemeSpec();
}

function savePreviewTheme(theme: ThemeSpec): void {
  try {
    window.localStorage.setItem(PREVIEW_THEME_STORAGE_KEY, JSON.stringify(theme));
  } catch {
    // ignore storage errors
  }
}

function maskSecretPreview(secret: string): string {
  const trimmed = secret.trim();
  if (trimmed.length <= 4) return "••••";
  return `••••${trimmed.slice(-4)}`;
}

function mapBrokerBrainToUiAccount(selectedBrain: string): ProviderAccountKind | null {
  const lower = selectedBrain.trim().toLowerCase();
  if (lower === "gemini_live" || lower === "gemini-live" || lower === "byok:gemini") {
    return "gemini_live";
  }
  const slug = lower.replace(/^account:/, "");
  if (slug === "agy" || slug === "antigravity") return "antigravity";
  if (slug === "codex" || slug === "chatgpt") return "codex";
  if (slug === "opencode" || slug === "gemini" || slug === "acp") return "acp";
  if (slug === "claude") return "claude";
  return null;
}

function mapUiAccountToBrokerBrain(accountId: ProviderAccountKind): string {
  switch (accountId) {
    case "gemini_live":
      return "gemini_live";
    case "antigravity":
      return "account:agy";
    case "codex":
      return "account:codex";
    case "acp":
      return "account:acp";
    case "claude":
      return "account:claude";
  }
}

function adaptBrokerAccountsResponse(
  raw: Record<string, unknown>,
  fallback: ProviderAccountsReport
): ProviderAccountsReport {
  if ("active_account_id" in raw && Array.isArray(raw.accounts)) {
    return raw as unknown as ProviderAccountsReport;
  }
  const brokerAccounts = Array.isArray(raw.accounts)
    ? (raw.accounts as Record<string, unknown>[])
    : [];
  const selectedBrain = typeof raw.selected_brain === "string" ? raw.selected_brain : "";
  const activeId = mapBrokerBrainToUiAccount(selectedBrain);
  const find = (id: string) => brokerAccounts.find((a) => a.id === id);
  const opencode = find("opencode");
  const gemini = find("gemini");
  const acpEntry =
    (opencode?.available ? opencode : undefined) ??
    (gemini?.available ? gemini : undefined) ??
    opencode ??
    gemini;

  const mapEntry = (
    base: ProviderAccountsReport["accounts"][number],
    entry: Record<string, unknown> | undefined
  ) => {
    const active = activeId === base.id;
    return {
      ...base,
      binary: typeof entry?.id === "string" ? entry.id : base.binary,
      detected: typeof entry?.available === "boolean" ? entry.available : false,
      binary_path: typeof entry?.binary_path === "string" ? entry.binary_path : null,
      active,
      tos_accepted: base.requires_tos_opt_in ? base.tos_accepted || active : true,
      tos_note:
        typeof entry?.opt_in_warning === "string" ? entry.opt_in_warning : base.tos_note,
    };
  };

  const geminiLiveReady =
    typeof raw.gemini_live_ready === "boolean"
      ? raw.gemini_live_ready
      : activeId === "gemini_live";

  return {
    source: "broker",
    active_account_id: activeId,
    accounts: fallback.accounts.map((acc) => {
      if (acc.id === "gemini_live") {
        const active = activeId === "gemini_live";
        return {
          ...acc,
          detected: geminiLiveReady || active,
          binary_path: geminiLiveReady || active ? "Gemini API Key" : null,
          active,
        };
      }
      if (acc.id === "antigravity") return mapEntry(acc, find("agy"));
      if (acc.id === "codex") return mapEntry(acc, find("codex"));
      if (acc.id === "acp") return mapEntry(acc, acpEntry);
      if (acc.id === "claude") return mapEntry(acc, find("claude"));
      return acc;
    }),
  };
}

function adaptBrokerSafetyResponse(raw: Record<string, unknown>): SafetySettings {
  const inner =
    raw.safety && typeof raw.safety === "object"
      ? (raw.safety as Record<string, unknown>)
      : raw;
  const rawMode = typeof inner.mode === "string" ? inner.mode : "hands_free_auto";
  const mode =
    rawMode === "guide"
      ? "assist"
      : rawMode === "dry_run"
        ? "observe"
        : rawMode === "confirm_risky" ||
            rawMode === "hands_free_auto" ||
            rawMode === "assist" ||
            rawMode === "observe" ||
            rawMode === "preempted"
          ? rawMode
          : "hands_free_auto";
  return {
    mode,
    confirm_outbound_messages: Boolean(
      inner.confirm_send ?? inner.confirm_outbound_messages ?? false
    ),
    confirm_new_recipients: Boolean(
      inner.confirm_new_recipient ?? inner.confirm_new_recipients ?? true
    ),
    confirm_system_settings: Boolean(inner.confirm_system_settings ?? false),
    locked_protections: { delete: true, pay: true, shell: true, credentials: true },
  };
}

function adaptBrokerVoiceStatus(raw: Record<string, unknown>): VoiceBridgeState {
  const listening = Boolean(raw.listening);
  const rawMode = String(raw.voice_mode ?? raw.mode ?? "local_whisper");
  const voiceMode: VoiceEngineMode =
    rawMode === "gemini_live" || rawMode === "openai_realtime" ? rawMode : "local_whisper";
  const rawTrigger = String(raw.input_mode ?? raw.trigger_mode ?? "hands_free_vad");
  const triggerMode: VoiceTriggerMode =
    rawTrigger === "push_to_talk" ? "push_to_talk" : "hands_free_vad";
  const micStatus = typeof raw.mic_status === "string" ? raw.mic_status : null;
  const lastTranscript =
    typeof raw.last_final_transcript === "string"
      ? raw.last_final_transcript
      : typeof raw.last_partial_transcript === "string"
        ? raw.last_partial_transcript
        : typeof raw.last_transcript === "string"
          ? raw.last_transcript
          : null;
  const voiceStateRaw = String(raw.voice_state ?? (listening ? "listening" : "idle"));
  const voiceState =
    voiceStateRaw === "listening" ||
    voiceStateRaw === "hearing" ||
    voiceStateRaw === "thinking" ||
    voiceStateRaw === "acting" ||
    voiceStateRaw === "speaking" ||
    voiceStateRaw === "reconnecting" ||
    voiceStateRaw === "error"
      ? voiceStateRaw
      : "idle";
  const voiceError = typeof raw.voice_error === "string" ? raw.voice_error : null;
  const talkbackEnabled =
    typeof raw.talkback_enabled === "boolean" ? raw.talkback_enabled : true;
  const lastAssistantReply =
    typeof raw.last_assistant_reply === "string"
      ? raw.last_assistant_reply
      : typeof raw.last_assistant_transcript === "string"
        ? raw.last_assistant_transcript
        : typeof raw.last_reply === "string"
          ? raw.last_reply
          : null;
  const waveformBars = Array.isArray(raw.waveform_bars)
    ? raw.waveform_bars.filter((n): n is number => typeof n === "number")
    : undefined;
  return {
    listening,
    voice_mode: voiceMode,
    trigger_mode: triggerMode,
    voice_state: voiceState,
    voice_error: voiceError,
    talkback_enabled: talkbackEnabled,
    waveform_bars: waveformBars,
    status: voiceError
      ? `Voice error: ${voiceError}`
      : micStatus && micStatus.length > 0
        ? micStatus
        : listening
          ? "Listening — speak now"
          : "Click mic or press Alt+Space to talk",
    last_transcript: lastTranscript,
    last_final_transcript:
      typeof raw.last_final_transcript === "string" ? raw.last_final_transcript : null,
    last_assistant_reply: lastAssistantReply,
    last_assistant_transcript:
      typeof raw.last_assistant_transcript === "string"
        ? raw.last_assistant_transcript
        : lastAssistantReply,
    mic_detected: typeof raw.mic_detected === "boolean" ? raw.mic_detected : undefined,
    mic_device: typeof raw.mic_device === "string" ? raw.mic_device : null,
    mic_status: micStatus,
    local_stt_available:
      typeof raw.local_stt_available === "boolean" ? raw.local_stt_available : undefined,
    stt_hint: typeof raw.stt_hint === "string" ? raw.stt_hint : null,
    speaking: typeof raw.speaking === "boolean" ? raw.speaking : voiceState === "speaking",
    last_reply: lastAssistantReply,
    voice_level: typeof raw.voice_level === "number" ? raw.voice_level : undefined,
  };
}

function createDefaultProviderAccounts(): ProviderAccountsReport {
  return {
    active_account_id: "antigravity",
    source: "standalone_preview",
    accounts: [
      {
        id: "gemini_live",
        name: "Gemini Live (Fastest — Live Screen + Voice)",
        binary: "gemini",
        detected: true,
        binary_path: "Gemini API Key",
        active: false,
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: null,
        description:
          "Streams your live screen and acts in ~0.4s per step using your Gemini key.",
        badge: "Fastest",
      },
      {
        id: "antigravity",
        name: "Antigravity",
        binary: "agy",
        detected: true,
        binary_path: "Preview Mock",
        active: true,
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: null,
        description:
          "Standalone Preview Mock — run `symbiosis up` + `npm run tauri:dev` to probe real host CLIs.",
        badge: "Preview Mock",
      },
      {
        id: "codex",
        name: "ChatGPT / Codex",
        binary: "codex",
        detected: true,
        binary_path: "Preview Mock",
        active: false,
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: null,
        description:
          "Standalone Preview Mock — uses local sandboxed Codex app-server when broker is live.",
        badge: "Preview Mock",
      },
      {
        id: "acp",
        name: "ACP Agent Bridge",
        binary: "acp",
        detected: true,
        binary_path: "Preview Mock",
        active: false,
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: null,
        description:
          "Standalone Preview Mock — connects ACP-compatible accounts installed on your host.",
        badge: "Preview Mock",
      },
      {
        id: "claude",
        name: "Claude Code CLI",
        binary: "claude",
        detected: false,
        binary_path: null,
        active: false,
        requires_tos_opt_in: true,
        tos_accepted: false,
        tos_note:
          "Opt-in only: confirm compliance with Anthropic Terms of Service. Built-in CLI tools & MCP remain strictly disabled.",
        description: "Optional sandboxed subscription bridge (explicit ToS opt-in required).",
        badge: "Opt-In",
      },
    ],
  };
}

function createDefaultSafetySettings(): SafetySettings {
  return {
    mode: "hands_free_auto",
    confirm_outbound_messages: false,
    confirm_new_recipients: true,
    confirm_system_settings: false,
    locked_protections: {
      delete: true,
      pay: true,
      shell: true,
      credentials: true,
    },
  };
}

function createDefaultVoiceState(): VoiceBridgeState {
  return {
    listening: false,
    voice_mode: "local_whisper",
    trigger_mode: "hands_free_vad",
    voice_state: "idle",
    voice_error: null,
    talkback_enabled: true,
    status: "Click mic or press Alt+Space to talk",
    last_transcript: null,
    last_assistant_reply: null,
  };
}

export function createDefaultGrounderStatus(): GrounderStatusResponse {
  return {
    config: {
      backend: "auto",
      local_url: "http://127.0.0.1:8090",
      local_model: "Dexter-1-0.8B",
      cloud_fallback: "gemini_computer_use",
      gemini_model: "gemini-3.5-flash-lite",
      openai_model: "gpt-4.1-mini",
      claude_model: "claude-sonnet-4-6",
      openrouter_model: "bytedance/ui-tars-1.5-7b",
      timeout_ms: 2500,
      refine_click_with_label: true,
    },
    local_health: {
      reachable: false,
      url: "http://127.0.0.1:8090",
      loaded_model: null,
      status_label: "Not running",
      setup_command: "llama-server -hf SteelmanLabs/Dexter-1-0.8B-GGUF --port 8090 -ngl 99",
    },
    gemini_ready: false,
    openai_ready: false,
    claude_ready: false,
    openrouter_ready: false,
    status_badge: "Not Configured",
    resolved_backend: "a11y_fallback",
    openrouter_presets: [
      {
        id: "bytedance/ui-tars-1.5-7b",
        label: "UI-TARS 1.5 7B",
        description: "ByteDance screen-trained GUI grounding model",
      },
      {
        id: "hcompany/holo-3.1-9b",
        label: "Holo 3.1 9B",
        description: "High-precision desktop & web UI localizer",
      },
      {
        id: "microsoft/fara-7b",
        label: "Fara 7B",
        description: "Compact computer-use grounding model",
      },
      {
        id: "groundnext/groundnext-7b",
        label: "GroundNext 7B",
        description: "Dedicated dense-screen UI element localizer",
      },
      {
        id: "qwen/qwen2.5-vl-72b-instruct",
        label: "Qwen2.5-VL 72B",
        description: "Large vision-language fallback on OpenRouter",
      },
    ],
  };
}

function createPreviewSnapshot(): {
  status: StatusResponse;
  providers: ProvidersResponse;
  replay: ReplayResponse;
  workflows: WorkflowDefinition[];
  approvals: PendingApprovalsResponse;
  accounts: ProviderAccountsReport;
  safety: SafetySettings;
  voice: VoiceBridgeState;
  grounder: GrounderStatusResponse;
  savedSecrets: Record<string, string>;
  activeApproval: ActiveApprovalPayload | null;
} {
  const theme = loadPreviewTheme();
  const now = Date.now();
  const status: StatusResponse = {
    service: "symbiosis-broker (standalone preview)",
    protocol_version: "0.1.0",
    session_id: "sess-preview",
    mode: "hands_free_auto",
    surface: "foreground_primary",
    bind_policy: "127.0.0.1-only",
    capabilities: {
      target: "linux_wayland",
      capture_backend: "wlr-screencopy / grim / xdg-desktop-portal",
      a11y_backend: "zbus AT-SPI2 async cache",
      input_backend: "zwlr_virtual_pointer / zwp_virtual_keyboard",
      background_bonus_backend: "AT-SPI2 Action / CDP",
      overlay_backend: "tiny-skia + wlr-layer-shell",
      secret_store_backend: "org.freedesktop.secrets (no plaintext fallback)",
      supports_foreground_control: true,
      supports_approval_capture_exclusion: false,
      rejects_plaintext_secret_fallback: true,
    },
    voice: {
      listening: false,
      pipeline: "Local CPU Whisper ($0 Offline) + PBFDAF AEC + SpeechBandVAD",
      voice_guard_armed: true,
      waveform_bars: [12, 16, 18, 14, 16, 20, 18, 14, 16, 18, 16, 14, 16, 18, 14, 12],
    },
    theme: toWireThemeSpec(theme),
    dynamic_island: {
      mode: "hands_free_auto",
      surface: "foreground_primary",
      status_text: "Click mic or press Alt+Space to talk",
      voice_active: false,
      waveform_bars: [12, 16, 18, 14, 16, 20, 18, 14, 16, 18, 16, 14, 16, 18, 14, 12],
      preemption_hint: "Esc×2 <5ms",
    },
    spend: {
      estimated_usd: 0.0,
      prompt_tokens: 0,
      completion_tokens: 0,
      zero_token_decider_calls: 0,
    },
    pending_approval_count: 0,
  };

  const providers: ProvidersResponse = {
    active_planner: "open_router_zdr",
    active_decider: "gemini_decision2",
    decider_timeout_ms: 250,
    bias_cancellation_enabled: true,
    cli_bridge: {
      enabled: false,
      binary: "codex",
      disable_builtin_tools: true,
      disable_mcp_servers: true,
      kill_on_tool_attempt: true,
    },
    providers: [
      {
        profile: {
          kind: "open_ai",
          display_name: "OpenAI",
          base_url: "https://api.openai.com/v1",
          protocol: "open_ai_compatible",
          is_local: false,
          zero_data_retention: false,
          default_model: "gpt-5.2",
        },
        enabled: true,
        api_key_configured: false,
      },
      {
        profile: {
          kind: "anthropic",
          display_name: "Anthropic",
          base_url: "https://api.anthropic.com/v1",
          protocol: "anthropic_messages",
          is_local: false,
          zero_data_retention: false,
          default_model: "claude-sonnet-4-6",
        },
        enabled: true,
        api_key_configured: false,
      },
      {
        profile: {
          kind: "gemini",
          display_name: "Google Gemini",
          base_url: "https://generativelanguage.googleapis.com/v1beta",
          protocol: "gemini_generate_content",
          is_local: false,
          zero_data_retention: false,
          default_model: "gemini-2.5-flash-lite",
        },
        enabled: true,
        api_key_configured: false,
      },
      {
        profile: {
          kind: "open_router_zdr",
          display_name: "OpenRouter (ZDR)",
          base_url: "https://openrouter.ai/api/v1",
          protocol: "open_ai_compatible",
          is_local: false,
          zero_data_retention: true,
          default_model: "anthropic/claude-sonnet-4.6",
        },
        enabled: true,
        api_key_configured: false,
      },
      {
        profile: {
          kind: "ollama",
          display_name: "Ollama",
          base_url: "http://127.0.0.1:11434/v1",
          protocol: "open_ai_compatible",
          is_local: true,
          zero_data_retention: true,
          default_model: "qwen3:8b",
        },
        enabled: true,
        api_key_configured: false,
      },
      {
        profile: {
          kind: "lm_studio",
          display_name: "LM Studio",
          base_url: "http://127.0.0.1:1234/v1",
          protocol: "open_ai_compatible",
          is_local: true,
          zero_data_retention: true,
          default_model: "local-model",
        },
        enabled: false,
        api_key_configured: false,
      },
      {
        profile: {
          kind: "vllm",
          display_name: "vLLM",
          base_url: "http://127.0.0.1:8000/v1",
          protocol: "open_ai_compatible",
          is_local: true,
          zero_data_retention: true,
          default_model: "local-model",
        },
        enabled: false,
        api_key_configured: false,
      },
    ],
  };

  const replay: ReplayResponse = {
    session_id: "sess-preview",
    steps: [
      {
        epoch: 101,
        action_id: "act-101",
        timestamp_ms: now - 14000,
        app: "Firefox · docs.rs",
        surface: "foreground_primary",
        action_summary: "Capture + Pre-JPEG Password Blackout (+4 px)",
        action_payload: {
          kind: "observe_frame",
          window_id: "win-firefox-docs",
          redacted_regions: [{ role: "PasswordField", padding_px: 4 }],
        },
        grounding_tier: "Tier 0 (<1 ms)",
        risk_tier: "read_only",
        safety_verdict: "Verified (1 password box masked +4px)",
        masked_password_boxes: 1,
        status: "Verified",
        latency: {
          capture_ms: 1.8,
          vad_stt_ms: 0,
          grounding_ms: 0.4,
          planner_ms: 0,
          safety_gate_ms: 0.2,
          decider_ms: 0,
          execution_ms: 0,
        },
      },
      {
        epoch: 102,
        action_id: "act-102",
        timestamp_ms: now - 8500,
        app: "Firefox · docs.rs",
        surface: "foreground_primary",
        action_summary: "Move pointer & click 'Search' input (foreground voice)",
        action_payload: {
          kind: "click",
          target_control: "textbox[name='Search']",
          point: { x: 412, y: 128 },
          origin: "voice_command",
        },
        grounding_tier: "Tier 1 A11y+OCR",
        risk_tier: "standard",
        safety_verdict: "Allowed (reversible navigation)",
        masked_password_boxes: 0,
        status: "Executed",
        latency: {
          capture_ms: 1.2,
          vad_stt_ms: 14.6,
          grounding_ms: 1.9,
          planner_ms: 4.2,
          safety_gate_ms: 0.2,
          decider_ms: 12.1,
          execution_ms: 0.8,
        },
      },
    ],
  };

  const workflows: WorkflowDefinition[] = [
    {
      id: "wf-morning-triage",
      name: "Morning Triage & Inbox Drafts",
      voice_trigger: "Symbiosis, triage my unread messages",
      tags: ["mail", "daily", "voice"],
      steps: [
        "Focus Mail window and scan unread headers",
        "Summarize priority threads in AnswerCard HUD",
        "Draft concise replies (auto-allowed)",
        "Hold outbound Send actions for 350ms approval pill",
      ],
      surface: "foreground_primary",
      max_risk_tier: "consequential",
      scope_summary: "Mail, Slack · draft replies auto, sends require sealed approval",
      created_at_ms: now - 86400000,
    },
    {
      id: "wf-pr-sweep",
      name: "PR Review & Local Test Sweep",
      voice_trigger: "Check open pull requests and run tests",
      tags: ["dev", "git"],
      steps: [
        "Inspect open PR checks on github.com",
        "Switch to terminal and run cargo test --workspace",
        "Highlight any failing test output on HUD",
      ],
      surface: "foreground_primary",
      max_risk_tier: "standard",
      scope_summary: "Browser (github.com), Terminal · read-only + cargo test",
      created_at_ms: now - 43200000,
    },
  ];

  const approvals: PendingApprovalsResponse = {
    pending: [],
    api_approval_supported: false,
    security_notice:
      "Approvals are structurally read-only over HTTP/API and require physical confirmation in isolated symbiosis-approval.",
  };

  return {
    status,
    providers,
    replay,
    workflows,
    approvals,
    accounts: createDefaultProviderAccounts(),
    safety: createDefaultSafetySettings(),
    voice: createDefaultVoiceState(),
    grounder: createDefaultGrounderStatus(),
    savedSecrets: {},
    activeApproval: null,
  };
}

function abortableSleep(ms: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const timer = window.setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve(true);
    }, ms);
    const onAbort = () => {
      window.clearTimeout(timer);
      resolve(false);
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export class BrokerClient {
  private connection: BrokerConnectionInfo | null = null;
  private lastConnectError: string | null = null;
  private preview = createPreviewSnapshot();
  private previewSubscribers = new Set<(event: BrokerStreamEvent) => void>();
  private themeSyncTimer: number | null = null;

  public isLive(): boolean {
    return this.connection !== null;
  }

  public connectionInfo(): BrokerConnectionInfo | null {
    return this.connection;
  }

  public connectError(): string | null {
    return this.lastConnectError;
  }

  public async discoverConnection(): Promise<BrokerConnectionInfo | null> {
    let discovered: BrokerConnectionInfo | null = null;

    if (isTauriRuntime()) {
      try {
        discovered = await invoke<BrokerConnectionInfo | null>("discover_broker");
      } catch {
        discovered = null;
      }
    }

    if (!discovered) {
      const envUrl = import.meta.env.VITE_BROKER_URL as string | undefined;
      const envToken = import.meta.env.VITE_BROKER_TOKEN as string | undefined;
      if (envUrl && envToken) {
        try {
          const parsed = new URL(envUrl);
          const host = parsed.hostname === "localhost" ? "127.0.0.1" : parsed.hostname;
          const port = Number(parsed.port || 47777);
          discovered = {
            host,
            port,
            token: envToken,
            base_url: `${parsed.protocol}//${host}:${port}`,
            ws_url: `${parsed.protocol === "https:" ? "wss:" : "ws:"}//${host}:${port}/v1/events`,
            protocol_version: "0.1.0",
            pid: 0,
          };
        } catch {
          discovered = null;
        }
      }
    }

    return discovered;
  }

  public async connect(): Promise<{
    live: boolean;
    connection: BrokerConnectionInfo | null;
    connectError: string | null;
    status: StatusResponse;
    providers: ProvidersResponse;
    replay: ReplayResponse;
    workflows: WorkflowDefinition[];
    approvals: PendingApprovalsResponse;
  }> {
    const discovered = await this.discoverConnection();

    if (discovered) {
      try {
        this.connection = discovered;
        const [status, providers, replay, workflows, approvals] = await Promise.all([
          this.fetchJson<StatusResponse>("/v1/status"),
          this.fetchJson<ProvidersResponse>("/v1/providers"),
          this.fetchJson<ReplayResponse>("/v1/replay"),
          this.fetchJson<WorkflowDefinition[]>("/v1/workflows"),
          this.fetchJson<PendingApprovalsResponse>("/v1/approvals/pending"),
        ]);
        this.lastConnectError = null;
        return {
          live: true,
          connection: discovered,
          connectError: null,
          status,
          providers,
          replay,
          workflows,
          approvals,
        };
      } catch (err) {
        this.connection = null;
        this.lastConnectError = err instanceof Error ? err.message : String(err);
      }
    } else {
      this.lastConnectError = null;
    }

    return {
      live: false,
      connection: null,
      connectError: this.lastConnectError,
      status: this.preview.status,
      providers: this.preview.providers,
      replay: this.preview.replay,
      workflows: this.preview.workflows,
      approvals: this.preview.approvals,
    };
  }

  public async fetchProviders(): Promise<ProvidersResponse> {
    if (this.connection) {
      return this.fetchJson<ProvidersResponse>("/v1/providers");
    }
    return this.preview.providers;
  }

  public async toggleNativeIsland(visible?: boolean): Promise<boolean | null> {
    if (!isTauriRuntime()) return null;
    try {
      return await invoke<boolean>("toggle_island", { visible: visible ?? null });
    } catch {
      return null;
    }
  }

  public async positionIslandTopCenter(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    try {
      await invoke("position_island_top_center");
      return true;
    } catch {
      return false;
    }
  }

  public async positionIslandAnchor(anchor: IslandAnchor): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    try {
      await invoke("position_island_anchor", { anchor });
      return true;
    } catch {
      return false;
    }
  }

  public async setIslandPreferences(prefs: IslandPreferences): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    try {
      await invoke("set_island_preferences", {
        anchor: prefs.anchor,
        autoHide: prefs.autoHide,
        edgeHover: prefs.edgeHover,
      });
      return true;
    } catch {
      return false;
    }
  }

  public async setStudioWindowMode(mode: StudioWindowMode): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    try {
      await invoke("set_studio_window_mode", { mode });
      return true;
    } catch {
      return false;
    }
  }

  public async showStudioWindow(): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    try {
      return await invoke<boolean>("show_studio_window");
    } catch {
      return false;
    }
  }

  public async syncAppearance(appearance: {
    theme: ThemeSpec;
    speakReplies?: boolean;
  }): Promise<boolean> {
    if (!isTauriRuntime()) return false;
    try {
      return await invoke<boolean>("sync_appearance", { appearance });
    } catch {
      return false;
    }
  }

  public async setIslandClickThrough(ignore: boolean): Promise<boolean | null> {
    if (!isTauriRuntime()) return null;
    try {
      return await invoke<boolean>("set_island_click_through", { ignore });
    } catch {
      return null;
    }
  }

  public async getBridgeStatus(): Promise<BridgeStatusReport> {
    if (isTauriRuntime()) {
      try {
        return await invoke<BridgeStatusReport>("get_bridge_status");
      } catch {
        // fall through to HTTP/preview fallback
      }
    }

    if (this.connection) {
      try {
        const status = await this.fetchJson<StatusResponse>("/v1/status");
        return {
          connected: true,
          alive: true,
          mode: status.mode,
          port: this.connection.port,
          pid: this.connection.pid,
          bridge_path: this.connection.bridge_path ?? null,
          status,
          error: null,
        };
      } catch (err) {
        return {
          connected: false,
          alive: false,
          mode: "broker_unreachable",
          port: this.connection.port,
          pid: this.connection.pid,
          bridge_path: this.connection.bridge_path ?? null,
          status: null,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }

    return {
      connected: false,
      alive: false,
      mode: "standalone_preview",
      port: null,
      pid: null,
      bridge_path: null,
      status: this.preview.status,
      error: null,
    };
  }

  public async getDoctorDiagnostics(): Promise<DoctorDiagnostics> {
    if (isTauriRuntime()) {
      try {
        return await invoke<DoctorDiagnostics>("get_doctor_diagnostics");
      } catch {
        // fallback below
      }
    }

    let caps = this.preview.status.capabilities;
    if (this.connection) {
      try {
        const liveDoctor = await this.fetchJson<{
          host?: { capabilities?: typeof caps };
        }>("/v1/doctor");
        if (liveDoctor.host?.capabilities) {
          caps = liveDoctor.host.capabilities;
        }
      } catch {
        // keep cached capabilities if /v1/doctor fails transiently
      }
    }
    const targetLower = caps.target.toLowerCase();
    const displayServer = targetLower.includes("wayland")
      ? "Wayland"
      : targetLower.includes("x11")
        ? "X11"
        : targetLower.includes("macos")
          ? "Quartz / AppKit"
          : targetLower.includes("windows")
            ? "Win32 / DWM"
            : caps.target;

    return {
      app_version: "0.1.0",
      host: {
        os: targetLower.includes("macos")
          ? "macos"
          : targetLower.includes("windows")
            ? "windows"
            : "linux",
        arch: "x86_64",
        display_server: displayServer,
        capture_backend: caps.capture_backend,
        a11y_backend: caps.a11y_backend,
        secret_store: caps.secret_store_backend,
        audio_pipeline: this.preview.status.voice.pipeline,
        approval_capture_exclusion: caps.supports_approval_capture_exclusion,
      },
      broker_connected: this.connection !== null,
      broker_port: this.connection?.port ?? null,
      bridge_path: this.connection?.bridge_path ?? null,
      hotkeys: {
        wayland_session: displayServer === "Wayland",
        summon_shortcut: "Alt+Space",
        summon_registered: false,
        emergency_stop_shortcut: "Alt+Shift+Escape",
        emergency_stop_registered: false,
        fallback_notice:
          "Running in standalone browser preview; global OS hotkeys activate inside native Tauri desktop builds (or via Wayland compositor shortcuts).",
      },
      tray_available: isTauriRuntime(),
      approval_self_check: {
        binary: "symbiosis-approval",
        status: "ok",
        capture_excluded: caps.supports_approval_capture_exclusion,
        invariants: {
          min_dwell_ms: 350,
          enter_space_confirm_blocked: true,
          f8_hardware_2fa_supported: true,
          auto_approve_on_timeout: false,
        },
      },
    };
  }

  /**
   * Saves the theme locally right away and debounces the single broker write (`120 ms`)
   * without duplicating Tauri `sync_theme` + direct HTTP `PUT /v1/theme`.
   */
  public saveTheme(theme: ThemeSpec): Promise<ThemeSpec> {
    const wire = toWireThemeSpec(theme);
    savePreviewTheme(theme);

    if (this.themeSyncTimer !== null && typeof window !== "undefined") {
      window.clearTimeout(this.themeSyncTimer);
      this.themeSyncTimer = null;
    }

    if (!isTauriRuntime() && !this.connection) {
      this.preview.status = { ...this.preview.status, theme: wire };
      this.emitPreview({
        stream_event: "theme_updated",
        theme: wire,
        timestamp_ms: Date.now(),
      });
      return Promise.resolve(theme);
    }

    return new Promise((resolve) => {
      const flush = async () => {
        this.themeSyncTimer = null;
        const preserve = {
          preset: theme.preset,
          label: theme.label,
          fontFamily: theme.fontFamily,
          uiStyle: theme.uiStyle,
          glassLevel: theme.glassLevel,
          island: theme.island,
          cardHex: theme.cardHex,
          mutedHex: theme.mutedHex,
        };
        if (isTauriRuntime()) {
          void this.syncAppearance({ theme });
          try {
            const saved = await invoke<WireThemeSpec>("sync_theme", { theme: wire });
            resolve(fromWireThemeSpec(saved, theme.secondaryHex, preserve));
            return;
          } catch {
            // fall through to direct HTTP only if Tauri invoke fails
          }
        }
        if (this.connection) {
          try {
            const saved = await this.fetchJson<WireThemeSpec>("/v1/theme", {
              method: "PUT",
              body: JSON.stringify(wire),
            });
            resolve(fromWireThemeSpec(saved, theme.secondaryHex, preserve));
            return;
          } catch {
            // keep local theme on transient broker error
          }
        }
        resolve(theme);
      };

      if (typeof window !== "undefined") {
        this.themeSyncTimer = window.setTimeout(() => void flush(), THEME_SYNC_DEBOUNCE_MS);
      } else {
        void flush();
      }
    });
  }

  public async getSessionLogs(limit = 100): Promise<SessionLogsResponse> {
    const safeLimit = Math.max(1, Math.min(1000, Math.floor(limit)));
    if (this.connection) {
      return this.fetchJson<SessionLogsResponse>(`/v1/logs?limit=${safeLimit}`);
    }
    return {
      session_id: this.preview.status.session_id,
      log_file_path: null,
      entries: [],
    };
  }

  public async saveProviders(update: UpdateProvidersRequest): Promise<ProvidersResponse> {
    if (this.connection) {
      return this.fetchJson<ProvidersResponse>("/v1/providers", {
        method: "PUT",
        body: JSON.stringify(update),
      });
    }

    const next: ProvidersResponse = {
      ...this.preview.providers,
      active_planner: update.active_planner ?? this.preview.providers.active_planner,
      active_decider: update.active_decider ?? this.preview.providers.active_decider,
      decider_timeout_ms: update.decider_timeout_ms ?? this.preview.providers.decider_timeout_ms,
      bias_cancellation_enabled:
        update.bias_cancellation_enabled ?? this.preview.providers.bias_cancellation_enabled,
      cli_bridge: {
        ...this.preview.providers.cli_bridge,
        enabled: update.cli_bridge_enabled ?? this.preview.providers.cli_bridge.enabled,
      },
      providers: this.preview.providers.providers.map((item) => {
        const patch = update.provider_updates?.find((p) => p.kind === item.profile.kind);
        if (!patch) return item;
        return {
          profile: {
            ...item.profile,
            base_url: patch.base_url?.trim() || item.profile.base_url,
            default_model: patch.default_model?.trim() || item.profile.default_model,
          },
          enabled: patch.enabled ?? item.enabled,
          api_key_configured:
            patch.api_key !== undefined
              ? patch.api_key.trim().length > 0
              : item.api_key_configured,
        };
      }),
    };
    this.preview.providers = next;
    return next;
  }

  public async listProviderAccounts(): Promise<ProviderAccountsReport> {
    if (isTauriRuntime()) {
      try {
        return await invoke<ProviderAccountsReport>("list_provider_accounts");
      } catch {
        // fall through to HTTP/preview fallback
      }
    }
    if (this.connection) {
      const raw = await this.fetchJson<Record<string, unknown>>("/v1/accounts");
      return adaptBrokerAccountsResponse(raw, this.preview.accounts);
    }
    return this.preview.accounts;
  }

  /**
   * Activates a provider account via `PUT /v1/accounts/select` and propagates real broker
   * errors rather than silently mutating preview state.
   */
  public async selectProviderAccount(
    accountId: ProviderAccountKind,
    tosOptIn?: boolean
  ): Promise<ProviderAccountsReport> {
    if (isTauriRuntime()) {
      return invoke<ProviderAccountsReport>("select_provider_account", {
        accountId,
        tosOptIn: tosOptIn ?? null,
        model: null,
        baseUrl: null,
      });
    }
    if (this.connection) {
      await this.fetchJson<Record<string, unknown>>("/v1/accounts/select", {
        method: "PUT",
        body: JSON.stringify({
          brain: mapUiAccountToBrokerBrain(accountId),
          tos_opt_in: tosOptIn ?? undefined,
        }),
      });
      return this.listProviderAccounts();
    }

    const existing = this.preview.accounts.accounts.find((a) => a.id === accountId);
    if (existing && !existing.detected) {
      throw new Error(`${existing.name} (${existing.binary}) is not installed on this machine`);
    }
    if (existing?.requires_tos_opt_in && !tosOptIn && !existing.tos_accepted) {
      throw new Error("Explicit ToS opt-in is required before activating claude");
    }

    this.preview.accounts = {
      ...this.preview.accounts,
      active_account_id: accountId,
      accounts: this.preview.accounts.accounts.map((acc) => ({
        ...acc,
        active: acc.id === accountId,
        tos_accepted: acc.id === accountId && tosOptIn ? true : acc.tos_accepted,
      })),
    };
    return this.preview.accounts;
  }

  /**
   * Routes local model selection (`Ollama`, `llama.cpp`, `vLLM`) through `PUT /v1/accounts/select`
   * with `model` and `base_url` so the live broker persists `config.toml` and hot-reloads.
   */
  public async selectLocalModel(
    backend: ProviderKind,
    baseUrl: string,
    model: string
  ): Promise<{ accounts: ProviderAccountsReport; providers: ProvidersResponse }> {
    const cleanUrl = baseUrl.trim();
    const cleanModel = model.trim();
    if (!cleanUrl || !cleanModel) {
      throw new Error("Local model base URL and model name are required");
    }
    const brain = `local:${backend}`;

    if (isTauriRuntime()) {
      const accounts = await invoke<ProviderAccountsReport>("select_provider_account", {
        accountId: brain,
        tosOptIn: null,
        model: cleanModel,
        baseUrl: cleanUrl,
      });
      const providers = await this.fetchProviders();
      return { accounts, providers };
    }

    if (this.connection) {
      await this.fetchJson<Record<string, unknown>>("/v1/accounts/select", {
        method: "PUT",
        body: JSON.stringify({
          brain,
          model: cleanModel,
          base_url: cleanUrl,
        }),
      });
      const [accounts, providers] = await Promise.all([
        this.listProviderAccounts(),
        this.fetchProviders(),
      ]);
      return { accounts, providers };
    }

    const providers = await this.saveProviders({
      active_planner: backend,
      provider_updates: [
        {
          kind: backend,
          base_url: cleanUrl,
          default_model: cleanModel,
          enabled: true,
        },
      ],
    });
    this.preview.accounts = {
      ...this.preview.accounts,
      active_account_id: null,
      accounts: this.preview.accounts.accounts.map((acc) => ({ ...acc, active: false })),
    };
    return { accounts: this.preview.accounts, providers };
  }

  /**
   * Saves a BYOK provider secret via `POST /v1/secrets`. Propagates real broker errors
   * instead of swallowing failures and returns honest `storage` values.
   */
  public async saveProviderSecret(
    provider: string,
    secret: string
  ): Promise<SaveSecretResponse> {
    const cleanSecret = secret.trim();
    if (!cleanSecret) {
      throw new Error("API key secret must not be empty");
    }

    if (isTauriRuntime()) {
      return invoke<SaveSecretResponse>("save_provider_secret", {
        provider,
        secret: cleanSecret,
      });
    }
    if (this.connection) {
      const resp = await this.fetchJson<Record<string, unknown>>("/v1/secrets", {
        method: "POST",
        body: JSON.stringify({ provider, api_key: cleanSecret }),
      });
      return {
        saved: Boolean(resp.saved ?? true),
        provider: typeof resp.provider === "string" ? resp.provider : provider,
        masked:
          typeof resp.masked_hint === "string"
            ? resp.masked_hint
            : typeof resp.masked === "string"
              ? resp.masked
              : maskSecretPreview(cleanSecret),
        storage: typeof resp.storage === "string" ? resp.storage : "session_memory_vault",
      };
    }

    const masked = maskSecretPreview(cleanSecret);
    this.preview.savedSecrets = {
      ...this.preview.savedSecrets,
      [provider]: masked,
    };
    this.preview.providers = {
      ...this.preview.providers,
      providers: this.preview.providers.providers.map((item) =>
        item.profile.kind === provider
          ? { ...item, enabled: true, api_key_configured: true }
          : item
      ),
    };
    return {
      saved: true,
      provider,
      masked,
      storage: "preview_ephemeral_memory",
    };
  }

  public async getSafetySettings(): Promise<SafetySettings> {
    if (isTauriRuntime()) {
      try {
        return await invoke<SafetySettings>("get_safety_settings");
      } catch {
        // fall through
      }
    }
    if (this.connection) {
      try {
        const raw = await this.fetchJson<Record<string, unknown>>("/v1/safety");
        return adaptBrokerSafetyResponse(raw);
      } catch {
        // fallback below
      }
    }
    return this.preview.safety;
  }

  public async updateSafetySettings(patch: SafetySettingsPatch): Promise<SafetySettings> {
    if (isTauriRuntime()) {
      return invoke<SafetySettings>("update_safety_settings", { patch });
    }
    const next: SafetySettings = {
      ...this.preview.safety,
      ...patch,
      locked_protections: {
        delete: true,
        pay: true,
        shell: true,
        credentials: true,
      },
    };
    if (this.connection) {
      const brokerMode =
        next.mode === "assist"
          ? "guide"
          : next.mode === "observe"
            ? "dry_run"
            : next.mode === "confirm_risky"
              ? "confirm_risky"
              : "hands_free_auto";
      const saved = await this.fetchJson<Record<string, unknown>>("/v1/safety", {
        method: "PUT",
        body: JSON.stringify({
          mode: brokerMode,
          confirm_send: next.confirm_outbound_messages,
          confirm_new_recipient: next.confirm_new_recipients,
          confirm_system_settings: next.confirm_system_settings,
        }),
      });
      this.preview.safety = adaptBrokerSafetyResponse(saved);
      return this.preview.safety;
    }
    this.preview.safety = next;
    this.preview.status = {
      ...this.preview.status,
      mode: next.mode,
      dynamic_island: { ...this.preview.status.dynamic_island, mode: next.mode },
    };
    return next;
  }

  public async getVoiceStatus(): Promise<VoiceBridgeState> {
    if (isTauriRuntime()) {
      try {
        return await invoke<VoiceBridgeState>("get_voice_status");
      } catch {
        // fall through
      }
    }
    if (this.connection) {
      try {
        const raw = await this.fetchJson<Record<string, unknown>>("/v1/voice/status");
        this.preview.voice = adaptBrokerVoiceStatus(raw);
        return this.preview.voice;
      } catch {
        // fallback below
      }
    }
    return this.preview.voice;
  }

  public async listVoiceDevices(): Promise<VoiceDevicesResponse> {
    if (isTauriRuntime()) {
      return invoke<VoiceDevicesResponse>("list_voice_devices");
    }
    if (this.connection) {
      return this.fetchJson<VoiceDevicesResponse>("/v1/voice/devices");
    }
    return {
      devices: [],
      default_device: null,
      capture_backend: "standalone_preview",
    };
  }

  /**
   * Runs a bounded native Rust microphone capture test (`POST /v1/voice/test-mic`),
   * completely eliminating WebKitGTK / WebView `getUserMedia` `NotAllowedError` failures.
   */
  public async testMicrophone(device?: string, durationMs = 900): Promise<MicTestResponse> {
    const cleanDevice = device?.trim() || null;
    if (isTauriRuntime()) {
      return invoke<MicTestResponse>("test_microphone", {
        device: cleanDevice,
        durationMs,
      });
    }
    if (this.connection) {
      return this.fetchJson<MicTestResponse>("/v1/voice/test-mic", {
        method: "POST",
        body: JSON.stringify({
          device: cleanDevice,
          duration_ms: durationMs,
        }),
      });
    }
    return {
      ok: false,
      device_name: cleanDevice ?? "Broker not connected",
      backend: "standalone_preview",
      sample_rate: 16_000,
      channels: 1,
      duration_ms: 0,
      frames_captured: 0,
      rms_dbfs: -96.0,
      peak_dbfs: -96.0,
      peak_level_pct: 0,
      waveform_bars: [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4],
      signal_detected: false,
      message:
        "No live symbiosis-broker connected. Run `symbiosis up` so native Rust audio capture can test your microphone.",
      error: "Broker unreachable — run `symbiosis up` to enable native microphone testing",
    };
  }

  public async voiceStart(
    voiceMode?: VoiceEngineMode,
    triggerMode?: VoiceTriggerMode
  ): Promise<VoiceBridgeState> {
    if (isTauriRuntime()) {
      return invoke<VoiceBridgeState>("voice_start", {
        voiceMode: voiceMode ?? null,
        triggerMode: triggerMode ?? null,
      });
    }
    if (this.connection) {
      const raw = await this.fetchJson<Record<string, unknown>>("/v1/voice/start", {
        method: "POST",
        body: JSON.stringify({
          voice_mode: voiceMode ?? this.preview.voice.voice_mode,
          input_mode: triggerMode ?? this.preview.voice.trigger_mode,
        }),
      });
      this.preview.voice = adaptBrokerVoiceStatus(raw);
      return this.preview.voice;
    }
    this.preview.voice = {
      ...this.preview.voice,
      voice_mode: voiceMode ?? this.preview.voice.voice_mode,
      trigger_mode: triggerMode ?? this.preview.voice.trigger_mode,
      listening: true,
      last_transcript: null,
      status: "Listening...",
    };
    this.preview.status = {
      ...this.preview.status,
      voice: { ...this.preview.status.voice, listening: true },
      dynamic_island: {
        ...this.preview.status.dynamic_island,
        voice_active: true,
        status_text: "Listening...",
      },
    };
    return this.preview.voice;
  }

  public async voiceStop(): Promise<VoiceBridgeState> {
    if (isTauriRuntime()) {
      return invoke<VoiceBridgeState>("voice_stop");
    }
    if (this.connection) {
      const raw = await this.fetchJson<Record<string, unknown>>("/v1/voice/stop", {
        method: "POST",
      });
      this.preview.voice = adaptBrokerVoiceStatus(raw);
      return this.preview.voice;
    }
    this.preview.voice = {
      ...this.preview.voice,
      listening: false,
      status: "Click mic or press Alt+Space to talk",
    };
    this.preview.status = {
      ...this.preview.status,
      voice: { ...this.preview.status.voice, listening: false },
      dynamic_island: {
        ...this.preview.status.dynamic_island,
        voice_active: false,
        status_text: "Click mic or press Alt+Space to talk",
      },
    };
    return this.preview.voice;
  }

  public async setVoiceMode(
    voiceMode: VoiceEngineMode,
    triggerMode?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ): Promise<VoiceBridgeState> {
    if (isTauriRuntime()) {
      return invoke<VoiceBridgeState>("set_voice_mode", {
        voiceMode,
        triggerMode: triggerMode ?? null,
        talkbackEnabled: talkbackEnabled ?? null,
      });
    }
    if (this.connection) {
      const raw = await this.fetchJson<Record<string, unknown>>("/v1/voice/mode", {
        method: "PUT",
        body: JSON.stringify({
          voice_mode: voiceMode,
          input_mode: triggerMode ?? this.preview.voice.trigger_mode,
          talkback_enabled: talkbackEnabled ?? this.preview.voice.talkback_enabled ?? true,
        }),
      });
      this.preview.voice = adaptBrokerVoiceStatus(raw);
      return this.preview.voice;
    }
    this.preview.voice = {
      ...this.preview.voice,
      voice_mode: voiceMode,
      trigger_mode: triggerMode ?? this.preview.voice.trigger_mode,
      talkback_enabled: talkbackEnabled ?? this.preview.voice.talkback_enabled ?? true,
    };
    return this.preview.voice;
  }

  public async submitVoiceTranscript(
    transcript: string,
    targetApp?: string
  ): Promise<SessionCommandResponse> {
    const clean = transcript.trim();
    this.preview.voice = {
      ...this.preview.voice,
      last_transcript: clean,
      status: `Heard: ${clean}`,
    };
    if (isTauriRuntime()) {
      const res = await invoke<Record<string, unknown>>("submit_voice_transcript", {
        transcript: clean,
        targetApp: targetApp ?? null,
      });
      if (res && typeof res === "object" && "command_result" in res && res.command_result) {
        return res.command_result as SessionCommandResponse;
      }
      if (res && typeof res === "object" && "action_id" in res) {
        return res as unknown as SessionCommandResponse;
      }
    }
    if (this.connection) {
      const res = await this.fetchJson<{ command_result?: SessionCommandResponse }>(
        "/v1/voice/transcript",
        {
          method: "POST",
          body: JSON.stringify({
            text: clean,
            is_final: true,
            target_app: targetApp,
          }),
        }
      );
      if (res.command_result) {
        return res.command_result;
      }
    }
    return this.submitCommand(clean, targetApp);
  }

  public async getActiveApproval(): Promise<ActiveApprovalPayload | null> {
    if (isTauriRuntime()) {
      try {
        return await invoke<ActiveApprovalPayload | null>("get_active_approval");
      } catch {
        // fall through
      }
    }
    return this.preview.activeApproval;
  }

  public async openApprovalPopup(payload: OpenApprovalRequest): Promise<ActiveApprovalPayload> {
    if (isTauriRuntime()) {
      try {
        return await invoke<ActiveApprovalPayload>("open_approval_popup", { payload });
      } catch {
        // fall through
      }
    }
    const now = Date.now();
    const challenge: ActiveApprovalPayload = {
      challenge_id: payload.challenge_id ?? `appr-${now}`,
      action_id: payload.action_id ?? `act-${Math.random().toString(36).slice(2, 7)}`,
      category: payload.category,
      summary: payload.summary,
      target_app: payload.target_app || "Desktop",
      target_window_id: payload.target_window_id ?? "win-desktop",
      target_bounds: payload.target_bounds ?? { x: 420, y: 310, width: 148, height: 40 },
      risk_tier: payload.risk_tier ?? "consequential",
      requires_scroll:
        Boolean(payload.requires_scroll) ||
        payload.summary.includes("\n") ||
        payload.summary.length > 160,
      require_f8_2fa: Boolean(payload.require_f8_2fa),
      toctou_fresh: payload.toctou_fresh ?? true,
      toctou_diff_pct: payload.toctou_diff_pct ?? 0.3,
      shown_at_ms: now,
      expires_at_ms: now + (payload.expires_in_ms ?? 30000),
      is_test: Boolean(payload.is_test),
      broker_backed: Boolean(payload.broker_backed),
      capture_excluded: false,
    };
    this.preview.activeApproval = challenge;
    return challenge;
  }

  public async triggerTestApproval(
    category: ApprovalCategory = "PAY"
  ): Promise<ActiveApprovalPayload> {
    if (isTauriRuntime()) {
      try {
        return await invoke<ActiveApprovalPayload>("trigger_test_approval", { category });
      } catch {
        // fall through
      }
    }
    const summaries: Record<ApprovalCategory, { app: string; text: string; scroll: boolean }> = {
      PAY: {
        app: "Firefox · Billing",
        text: "Authorize $125.00 payment to Acme Cloud Services (Test Approval Popup — simulated action only)",
        scroll: false,
      },
      DELETE: {
        app: "Files",
        text: "Permanently delete 14 files in ~/Documents/Taxes-2025/ (irreversible test simulation)",
        scroll: false,
      },
      SHELL: {
        app: "Terminal",
        text: "Execute privileged shell command:\nsudo systemctl restart pipewire-pulse.service\n(Test Approval Popup — no command will actually run)",
        scroll: true,
      },
      SEND: {
        app: "Mail",
        text: 'Send email reply to finance@external.example: "Q4 invoice approved for processing"',
        scroll: false,
      },
      CREDENTIALS: {
        app: "Keychain",
        text: "Read saved password entry for banking.example.com (Test Approval Popup)",
        scroll: false,
      },
      SYSTEM: {
        app: "System Settings",
        text: "Modify firewall and network proxy configuration (Test Approval Popup)",
        scroll: false,
      },
    };
    const spec = summaries[category];
    return this.openApprovalPopup({
      category,
      target_app: spec.app,
      summary: spec.text,
      requires_scroll: spec.scroll,
      is_test: true,
      broker_backed: false,
    });
  }

  public async resolveApprovalPhysical(
    challengeId: string,
    approved: boolean,
    dwellMs: number,
    viaF8: boolean,
    scrolledToEnd = true
  ): Promise<ResolveApprovalResult> {
    if (isTauriRuntime()) {
      return invoke<ResolveApprovalResult>("resolve_approval_physical", {
        challengeId,
        approved,
        dwellMs,
        viaF8,
        scrolledToEnd,
      });
    }

    const active = this.preview.activeApproval;
    if (approved && active?.broker_backed) {
      throw new Error(
        "Broker-backed approvals must be confirmed in the isolated native symbiosis-approval process"
      );
    }
    if (approved && active && !active.toctou_fresh) {
      throw new Error("confirm blocked: target screen changed since challenge was captured");
    }
    if (approved && active?.require_f8_2fa && !viaF8) {
      throw new Error("confirm blocked: F8 hardware 2FA key required before approving");
    }
    if (approved && dwellMs < 350) {
      throw new Error(`confirm blocked: arming dwell not yet met (${dwellMs} ms < 350 ms)`);
    }
    if (approved && active?.requires_scroll && !scrolledToEnd) {
      throw new Error("confirm blocked: overflowing summary must be scrolled to bottom first");
    }

    if (active) {
      this.preview.approvals = {
        ...this.preview.approvals,
        pending: this.preview.approvals.pending.filter(
          (item) => item.action_id !== active.action_id
        ),
      };
    }
    this.preview.activeApproval = null;

    return {
      challenge_id: challengeId,
      approved,
      dwell_ms: dwellMs,
      via_f8: viaF8,
      timed_out: false,
      forwarded_to_broker: false,
      message: approved
        ? `Allowed once after ${dwellMs} ms dwell${viaF8 ? " via F8" : ""}`
        : "Denied immediately",
    };
  }

  public async fetchReplay(): Promise<ReplayResponse> {
    if (this.connection) {
      return this.fetchJson<ReplayResponse>("/v1/replay");
    }
    return this.preview.replay;
  }

  public async fetchPendingApprovals(): Promise<PendingApprovalsResponse> {
    if (this.connection) {
      return this.fetchJson<PendingApprovalsResponse>("/v1/approvals/pending");
    }
    return this.preview.approvals;
  }

  public async createWorkflow(req: CreateWorkflowRequest): Promise<WorkflowDefinition> {
    if (this.connection) {
      return this.fetchJson<WorkflowDefinition>("/v1/workflows", {
        method: "POST",
        body: JSON.stringify(req),
      });
    }

    const wf: WorkflowDefinition = {
      id: `wf-${Math.random().toString(36).slice(2, 8)}`,
      ...req,
      created_at_ms: Date.now(),
    };
    this.preview.workflows = [...this.preview.workflows, wf];
    return wf;
  }

  public async submitCommand(
    text: string,
    targetApp?: string,
    surface?: ExecutionSurface
  ): Promise<SessionCommandResponse> {
    if (this.connection) {
      return this.fetchJson<SessionCommandResponse>("/v1/session/command", {
        method: "POST",
        body: JSON.stringify({ text, target_app: targetApp, surface }),
      });
    }
    if (isTauriRuntime()) {
      return invoke<SessionCommandResponse>("submit_command", {
        text,
        targetApp: targetApp ?? null,
        surface: surface ?? null,
      });
    }

    const lower = text.toLowerCase();
    let riskTier: RiskTier = "standard";
    let allowed = true;
    let requiresApproval = false;
    let executed = true;
    let verdict = "Executed via foreground voice control";

    if (lower.includes("rm -rf") || lower.includes("curl ") || lower.includes("password")) {
      riskTier = "hard_forbidden";
      allowed = false;
      executed = false;
      verdict = "Blocked deterministically by L0 SafetyGate";
    } else if (
      lower.includes("pay") ||
      lower.includes("send") ||
      lower.includes("delete") ||
      lower.includes("wire")
    ) {
      riskTier = "consequential";
      requiresApproval = true;
      executed = false;
      verdict = "Held for isolated symbiosis-approval pill (350ms dwell)";
    }

    const actionId = `act-${Math.random().toString(36).slice(2, 8)}`;
    const nextEpoch =
      (this.preview.replay.steps[this.preview.replay.steps.length - 1]?.epoch ?? 100) + 1;
    const step: ReplayStep = {
      epoch: nextEpoch,
      action_id: actionId,
      timestamp_ms: Date.now(),
      app: targetApp || "Desktop",
      surface: surface ?? this.preview.status.surface,
      action_summary: text,
      action_payload: {
        command: text,
        target_app: targetApp ?? "Desktop",
        surface: surface ?? this.preview.status.surface,
        risk_tier: riskTier,
      },
      grounding_tier: requiresApproval ? "Tier 2 System-1 Choice (p=0.96)" : "Tier 1 A11y+OCR",
      risk_tier: riskTier,
      safety_verdict: verdict,
      masked_password_boxes: 0,
      status: executed
        ? "Executed"
        : requiresApproval
          ? "Pending Approval Pill"
          : "Blocked (L0)",
      latency: {
        capture_ms: 1.7,
        vad_stt_ms: 14.2,
        grounding_ms: 2.8,
        planner_ms: requiresApproval ? 11.4 : 4.6,
        safety_gate_ms: 0.3,
        decider_ms: requiresApproval ? 36.2 : 11.4,
        execution_ms: executed ? 2.4 : 0,
      },
    };
    this.preview.replay = {
      ...this.preview.replay,
      steps: [...this.preview.replay.steps, step],
    };

    const burstLevels = [38, 72, 91, 66, 84, 58, 79, 44];
    this.preview.status = {
      ...this.preview.status,
      dynamic_island: {
        ...this.preview.status.dynamic_island,
        status_text: verdict,
        waveform_bars: burstLevels,
      },
    };
    this.emitPreview({
      stream_event: "island_updated",
      island: this.preview.status.dynamic_island,
      timestamp_ms: Date.now(),
    });

    if (requiresApproval) {
      this.preview.approvals = {
        ...this.preview.approvals,
        pending: [
          ...this.preview.approvals.pending,
          {
            action_id: actionId,
            summary: text,
            target_window_id: `win-${(targetApp || "desktop").toLowerCase()}`,
            requires_scroll: text.includes("\n") || text.length > 120,
            require_f8_2fa: lower.includes("pay"),
            issued_at_ms: Date.now(),
            expires_at_ms: Date.now() + 30000,
            note: "Physical confirmation required in isolated symbiosis-approval pill",
          },
        ],
      };
    }

    this.emitPreview({
      stream_event: "safety_verdict",
      action_id: actionId,
      risk_tier: riskTier,
      allowed,
      requires_human_approval: requiresApproval,
      reasons: [verdict],
      timestamp_ms: Date.now(),
    });

    return {
      action_id: actionId,
      risk_tier: riskTier,
      allowed,
      requires_human_approval: requiresApproval,
      executed,
      verdict,
      reasons: [verdict],
    };
  }

  /**
   * Fetches live GUI grounder config, local GPU `llama-server` health, and cloud readiness
   * from `GET /v1/grounder`.
   */
  public async getGrounderStatus(): Promise<GrounderStatusResponse> {
    if (isTauriRuntime()) {
      try {
        return await invoke<GrounderStatusResponse>("get_grounder_status");
      } catch {
        // fall through to direct HTTP or preview
      }
    }
    if (this.connection) {
      return this.fetchJson<GrounderStatusResponse>("/v1/grounder");
    }
    return this.preview.grounder;
  }

  /**
   * Updates `[grounder]` settings via `PUT /v1/grounder` (persists to `0600 config.toml`
   * and hot-reloads the live grounder).
   */
  public async updateGrounderConfig(
    patch: UpdateGrounderRequest
  ): Promise<GrounderStatusResponse> {
    if (isTauriRuntime()) {
      try {
        return await invoke<GrounderStatusResponse>("update_grounder_config", { patch });
      } catch {
        // fall through to direct HTTP or preview
      }
    }
    if (this.connection) {
      return this.fetchJson<GrounderStatusResponse>("/v1/grounder", {
        method: "PUT",
        body: JSON.stringify(patch),
      });
    }
    const nextConfig = {
      ...this.preview.grounder.config,
      ...patch,
    };
    const nextBadge =
      nextConfig.backend === "local_llama"
        ? this.preview.grounder.local_health.reachable
          ? "Local GPU Ready"
          : "Not Running"
        : nextConfig.backend === "gemini_computer_use"
          ? this.preview.grounder.gemini_ready
            ? "Gemini Ready"
            : "Not Configured"
          : nextConfig.backend === "openai_computer_use"
            ? this.preview.grounder.openai_ready
              ? "OpenAI Ready"
              : "Not Configured"
            : nextConfig.backend === "claude_computer_use"
              ? this.preview.grounder.claude_ready
                ? "Claude Ready"
                : "Not Configured"
              : nextConfig.backend === "openrouter_gui"
                ? this.preview.grounder.openrouter_ready
                  ? "OpenRouter Ready"
                  : "Not Configured"
                : this.preview.grounder.gemini_ready
                  ? "Gemini Ready"
                  : "Not Configured";

    this.preview.grounder = {
      ...this.preview.grounder,
      config: nextConfig,
      local_health: {
        ...this.preview.grounder.local_health,
        url: nextConfig.local_url,
      },
      status_badge: nextBadge,
      resolved_backend:
        nextConfig.backend === "auto" ? nextConfig.cloud_fallback : nextConfig.backend,
    };
    return this.preview.grounder;
  }

  /**
   * Runs a non-destructive live GUI grounder self-test (`POST /v1/grounder/test`).
   */
  public async testGrounder(target?: string): Promise<GrounderTestResponse> {
    if (isTauriRuntime()) {
      try {
        return await invoke<GrounderTestResponse>("test_grounder", {
          target: target ?? null,
        });
      } catch {
        // fall through to direct HTTP or preview
      }
    }
    if (this.connection) {
      return this.fetchJson<GrounderTestResponse>("/v1/grounder/test", {
        method: "POST",
        body: JSON.stringify({ target: target ?? null }),
      });
    }
    const effTarget = target?.trim() || "most prominent button or sidebar item";
    return {
      ok: true,
      backend: this.preview.grounder.resolved_backend,
      target: effTarget,
      x: 2058,
      y: 312,
      normalized_x: 40,
      normalized_y: 217,
      latency_ms: 215,
      message: `Preview test grounded "${effTarget}" to (2058, 312) [norm 40, 217] in 215 ms`,
    };
  }

  /**
   * Triggers emergency stop without issuing duplicate Tauri + direct HTTP POSTs.
   */
  public async emergencyStop(): Promise<StopResponse> {
    if (isTauriRuntime()) {
      try {
        return await invoke<StopResponse>("emergency_stop");
      } catch {
        // fall through to direct HTTP only if Tauri invoke fails
      }
    }
    if (this.connection) {
      return this.fetchJson<StopResponse>("/v1/session/stop", {
        method: "POST",
      });
    }

    const muted = [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4];
    this.preview.status = {
      ...this.preview.status,
      mode: "preempted",
      voice: { ...this.preview.status.voice, listening: false, waveform_bars: muted },
      dynamic_island: {
        ...this.preview.status.dynamic_island,
        mode: "preempted",
        voice_active: false,
        waveform_bars: muted,
        status_text: "Preempted · Emergency Stop",
      },
    };
    this.emitPreview({
      stream_event: "island_updated",
      island: this.preview.status.dynamic_island,
      timestamp_ms: Date.now(),
    });
    return { stopped: true, mode: "preempted", latency_us: 380 };
  }

  /**
   * Subscribes to real-time broker events via authenticated SSE (`GET /v1/events`) with
   * cancellable exponential-backoff reconnect (`500 ms -> 10 s`) and live `bridge.json`
   * rediscovery on broker restart/late start.
   */
  public subscribeEvents(
    onEvent: (event: BrokerStreamEvent) => void,
    onConnectionChange?: (live: boolean, connection: BrokerConnectionInfo | null) => void
  ): () => void {
    const canDiscoverLive =
      this.connection !== null ||
      isTauriRuntime() ||
      Boolean(import.meta.env.VITE_BROKER_URL && import.meta.env.VITE_BROKER_TOKEN);

    if (!canDiscoverLive) {
      this.previewSubscribers.add(onEvent);
      let tick = 0;
      const timer = window.setInterval(() => {
        tick += 1;
        if (!this.preview.status.voice.listening) return;
        const levels = Array.from({ length: 16 }, (_, idx) => {
          const wave = Math.sin(tick * 0.55 + idx * 0.6) * 28 + 44;
          return Math.round(Math.max(12, Math.min(92, wave)));
        });
        onEvent({
          stream_event: "waveform",
          levels,
          voice_active: true,
          timestamp_ms: Date.now(),
        });
      }, 420);

      return () => {
        window.clearInterval(timer);
        this.previewSubscribers.delete(onEvent);
      };
    }

    const controller = new AbortController();
    let backoffMs = SSE_INITIAL_BACKOFF_MS;
    let wasLive = this.connection !== null;

    void (async () => {
      while (!controller.signal.aborted) {
        let conn = this.connection;
        if (!conn) {
          conn = await this.discoverConnection();
          if (controller.signal.aborted) break;
          if (!conn) {
            if (wasLive) {
              wasLive = false;
              onConnectionChange?.(false, null);
            }
            const keptWaiting = await abortableSleep(backoffMs, controller.signal);
            if (!keptWaiting) break;
            backoffMs = Math.min(SSE_MAX_BACKOFF_MS, backoffMs * 2);
            continue;
          }
          this.connection = conn;
        }

        try {
          const res = await fetch(`${conn.base_url}/v1/events`, {
            method: "GET",
            headers: {
              Authorization: `Bearer ${conn.token}`,
              Accept: "text/event-stream",
            },
            signal: controller.signal,
          });
          if (!res.ok || !res.body) {
            throw new Error(`SSE HTTP ${res.status}`);
          }

          backoffMs = SSE_INITIAL_BACKOFF_MS;
          if (!wasLive) {
            wasLive = true;
            onConnectionChange?.(true, conn);
          }

          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";

          while (!controller.signal.aborted) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const parsed = parseSseBuffer(buffer);
            buffer = parsed.remainder;
            for (const evt of parsed.events) {
              onEvent(evt);
            }
          }
        } catch {
          // stream aborted, network drop, or broker restarted
        }

        if (controller.signal.aborted) break;

        this.connection = null;
        if (wasLive) {
          wasLive = false;
          onConnectionChange?.(false, null);
        }

        const keptWaiting = await abortableSleep(backoffMs, controller.signal);
        if (!keptWaiting) break;
        backoffMs = Math.min(SSE_MAX_BACKOFF_MS, backoffMs * 2);
      }
    })();

    return () => {
      controller.abort();
    };
  }

  private emitPreview(event: BrokerStreamEvent): void {
    for (const listener of this.previewSubscribers) {
      listener(event);
    }
  }

  private async fetchJson<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.connection) {
      throw new Error("No active broker connection");
    }
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${this.connection.token}`);
    if (init.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(`${this.connection.base_url}${path}`, {
      ...init,
      headers,
    });
    if (!resp.ok) {
      const detail = await resp.text();
      throw new Error(`Broker ${resp.status}: ${detail}`);
    }
    return (await resp.json()) as T;
  }
}

export const brokerClient = new BrokerClient();
