import { invoke } from "@tauri-apps/api/core";
import { fromWireThemeSpec, presetById, toWireThemeSpec } from "../theme";
import type {
  ActiveApprovalPayload,
  ApprovalCategory,
  BridgeStatusReport,
  BrokerConnectionInfo,
  BrokerStreamEvent,
  CreateWorkflowRequest,
  DoctorDiagnostics,
  ExecutionSurface,
  OpenApprovalRequest,
  PendingApprovalsResponse,
  ProviderAccountKind,
  ProviderAccountsReport,
  ProvidersResponse,
  ReplayResponse,
  ReplayStep,
  ResolveApprovalResult,
  RiskTier,
  SafetySettings,
  SafetySettingsPatch,
  SaveSecretResponse,
  SessionCommandResponse,
  StatusResponse,
  StopResponse,
  ThemeSpec,
  UpdateProvidersRequest,
  VoiceBridgeState,
  VoiceEngineMode,
  VoiceTriggerMode,
  WireThemeSpec,
  WorkflowDefinition,
} from "../types";

const PREVIEW_THEME_STORAGE_KEY = "symbiosis.studio.theme.v1";

export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    "__TAURI_INTERNALS__" in (window as unknown as Record<string, unknown>)
  );
}

function loadPreviewTheme(): ThemeSpec {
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
          glass: { ...base.glass, ...parsed.glass },
        };
      }
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
  return presetById("obsidian_glass");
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
  const slug = selectedBrain.trim().toLowerCase().replace(/^account:/, "");
  if (slug === "agy" || slug === "antigravity") return "antigravity";
  if (slug === "codex" || slug === "chatgpt") return "codex";
  if (slug === "opencode" || slug === "gemini" || slug === "acp") return "acp";
  if (slug === "claude") return "claude";
  return null;
}

function mapUiAccountToBrokerBrain(accountId: ProviderAccountKind): string {
  switch (accountId) {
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
      detected: typeof entry?.available === "boolean" ? entry.available : base.detected,
      binary_path: typeof entry?.binary_path === "string" ? entry.binary_path : null,
      active,
      tos_accepted: base.requires_tos_opt_in ? base.tos_accepted || active : true,
      tos_note:
        typeof entry?.opt_in_warning === "string" ? entry.opt_in_warning : base.tos_note,
    };
  };

  return {
    source: "broker",
    active_account_id: activeId,
    accounts: fallback.accounts.map((acc) => {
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
  return {
    listening,
    voice_mode: voiceMode,
    trigger_mode: triggerMode,
    status:
      micStatus && micStatus.length > 0
        ? micStatus
        : listening
          ? "Listening..."
          : "Click mic or press Alt+Space to talk",
    last_transcript: lastTranscript,
    mic_detected: typeof raw.mic_detected === "boolean" ? raw.mic_detected : undefined,
    mic_device: typeof raw.mic_device === "string" ? raw.mic_device : null,
    mic_status: micStatus,
    local_stt_available:
      typeof raw.local_stt_available === "boolean" ? raw.local_stt_available : undefined,
    stt_hint: typeof raw.stt_hint === "string" ? raw.stt_hint : null,
  };
}

function createDefaultProviderAccounts(): ProviderAccountsReport {
  return {
    active_account_id: "antigravity",
    source: "local_probe",
    accounts: [
      {
        id: "antigravity",
        name: "Antigravity",
        binary: "agy",
        detected: true,
        binary_path: "/usr/local/bin/agy",
        active: true,
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: null,
        description: "Use your signed-in Antigravity account directly — zero API key setup.",
        badge: "Recommended",
      },
      {
        id: "codex",
        name: "ChatGPT / Codex",
        binary: "codex",
        detected: true,
        binary_path: "/usr/local/bin/codex",
        active: false,
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: null,
        description: "Use your ChatGPT subscription via the local sandboxed Codex app-server.",
        badge: "Subscription",
      },
      {
        id: "acp",
        name: "ACP Agent Bridge",
        binary: "acp",
        detected: true,
        binary_path: "/usr/local/bin/acp",
        active: false,
        requires_tos_opt_in: false,
        tos_accepted: true,
        tos_note: null,
        description: "Connect any Agent Client Protocol compatible account installed on your machine.",
        badge: "Open Protocol",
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
    trigger_mode: "push_to_talk",
    status: "Click mic or press Alt+Space to talk",
    last_transcript: null,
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
      capture_backend: "xdg-desktop-portal + PipeWire DMA-BUF",
      a11y_backend: "zbus AT-SPI2 async cache",
      input_backend: "zwlr_virtual_pointer / libei",
      background_bonus_backend: "AT-SPI2 Action / CDP",
      overlay_backend: "tiny-skia + wlr-layer-shell",
      secret_store_backend: "org.freedesktop.secrets (no plaintext fallback)",
      supports_foreground_control: true,
      supports_approval_capture_exclusion: true,
      rejects_plaintext_secret_fallback: true,
    },
    voice: {
      listening: false,
      pipeline: "Local CPU Whisper ($0 Offline, Default) + AEC3 + Silero VAD",
      voice_guard_armed: true,
      waveform_bars: [16, 28, 44, 62, 50, 38, 66, 74, 58, 42, 60, 48, 34, 46, 28, 18],
    },
    theme: toWireThemeSpec(theme),
    dynamic_island: {
      mode: "hands_free_auto",
      surface: "foreground_primary",
      status_text: "Click mic or press Alt+Space to talk",
      voice_active: false,
      waveform_bars: [16, 28, 44, 62, 50, 38, 66, 74, 58, 42, 60, 48, 34, 46, 28, 18],
      preemption_hint: "Esc×2 <5ms",
    },
    spend: {
      estimated_usd: 0.0042,
      prompt_tokens: 1840,
      completion_tokens: 162,
      zero_token_decider_calls: 14,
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
          default_model: "gemini-2.5-pro",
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
      {
        epoch: 103,
        action_id: "act-103",
        timestamp_ms: now - 4200,
        app: "Slack",
        surface: "background_best_effort",
        action_summary: "Invoke 'Mark Thread Read' via AT-SPI Action bonus",
        action_payload: {
          kind: "a11y_action",
          action: "press",
          control_id: "ax-thread-read",
          surface: "background_best_effort",
        },
        grounding_tier: "Tier 1 A11y",
        risk_tier: "standard",
        safety_verdict: "Allowed (BG best-effort bonus)",
        masked_password_boxes: 0,
        status: "Executed (BG Bonus)",
        latency: {
          capture_ms: 0.8,
          vad_stt_ms: 11.2,
          grounding_ms: 1.4,
          planner_ms: 3.1,
          safety_gate_ms: 0.2,
          decider_ms: 8.4,
          execution_ms: 0.8,
        },
      },
      {
        epoch: 104,
        action_id: "act-104",
        timestamp_ms: now - 1800,
        app: "Mail",
        surface: "foreground_primary",
        action_summary: "Propose 'Send' to external recipient -> symbiosis-approval pill",
        action_payload: {
          kind: "click",
          target_control: "button[name='Send']",
          recipient: "finance@external.example",
          requires_approval_dwell_ms: 350,
          toctou_max_diff: 0.02,
        },
        grounding_tier: "Tier 2 System-1 Choice (p=0.96)",
        risk_tier: "consequential",
        safety_verdict: "Held for 350ms physical dwell + TOCTOU <= 2%",
        masked_password_boxes: 0,
        status: "Pending Approval Pill",
        latency: {
          capture_ms: 1.6,
          vad_stt_ms: 16.4,
          grounding_ms: 2.3,
          planner_ms: 11.8,
          safety_gate_ms: 0.3,
          decider_ms: 36.8,
          execution_ms: 0,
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
    {
      id: "wf-tab-cleanup",
      name: "Quick Tab Cleanup",
      voice_trigger: "Group research tabs and close duplicates",
      tags: ["browser", "background"],
      steps: [
        "Enumerate open browser tabs via CDP/A11y",
        "Detect exact duplicate URLs",
        "Close duplicates with foreground fallback",
      ],
      surface: "background_best_effort",
      max_risk_tier: "standard",
      scope_summary: "Firefox / Chrome · best-effort CDP with foreground fallback",
      created_at_ms: now - 12000000,
    },
  ];

  const approvals: PendingApprovalsResponse = {
    pending: [
      {
        action_id: "act-104",
        summary: "Send email reply to external recipient in Mail",
        target_window_id: "win-mail",
        requires_scroll: false,
        require_f8_2fa: false,
        issued_at_ms: now - 1800,
        expires_at_ms: now + 28200,
        note: "Physical confirmation required in isolated symbiosis-approval pill",
      },
    ],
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
    savedSecrets: {},
    activeApproval: null,
  };
}

export class BrokerClient {
  private connection: BrokerConnectionInfo | null = null;
  private preview = createPreviewSnapshot();
  private previewSubscribers = new Set<(event: BrokerStreamEvent) => void>();

  public isLive(): boolean {
    return this.connection !== null;
  }

  public connectionInfo(): BrokerConnectionInfo | null {
    return this.connection;
  }

  public async connect(): Promise<{
    live: boolean;
    connection: BrokerConnectionInfo | null;
    status: StatusResponse;
    providers: ProvidersResponse;
    replay: ReplayResponse;
    workflows: WorkflowDefinition[];
    approvals: PendingApprovalsResponse;
  }> {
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
        const parsed = new URL(envUrl);
        discovered = {
          host: parsed.hostname,
          port: Number(parsed.port || 47777),
          token: envToken,
          base_url: envUrl.replace(/\/$/, ""),
          ws_url: `${envUrl.replace(/^http/, "ws").replace(/\/$/, "")}/v1/events`,
          protocol_version: "0.1.0",
          pid: 0,
        };
      }
    }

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
        return {
          live: true,
          connection: discovered,
          status,
          providers,
          replay,
          workflows,
          approvals,
        };
      } catch {
        this.connection = null;
      }
    }

    return {
      live: false,
      connection: null,
      status: this.preview.status,
      providers: this.preview.providers,
      replay: this.preview.replay,
      workflows: this.preview.workflows,
      approvals: this.preview.approvals,
    };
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

    const caps = this.preview.status.capabilities;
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
        summon_registered: isTauriRuntime(),
        emergency_stop_shortcut: "Alt+Shift+Escape",
        emergency_stop_registered: isTauriRuntime(),
        fallback_notice: isTauriRuntime()
          ? null
          : "Running in standalone browser preview; global OS hotkeys activate inside native Tauri desktop build.",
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

  public async saveTheme(theme: ThemeSpec): Promise<ThemeSpec> {
    const wire = toWireThemeSpec(theme);
    savePreviewTheme(theme);

    if (isTauriRuntime()) {
      try {
        await invoke("sync_theme", { theme: wire });
      } catch {
        // fallback to direct HTTP below
      }
    }

    if (this.connection) {
      const saved = await this.fetchJson<WireThemeSpec>("/v1/theme", {
        method: "PUT",
        body: JSON.stringify(wire),
      });
      return fromWireThemeSpec(saved, theme.secondaryHex);
    }

    this.preview.status = { ...this.preview.status, theme: wire };
    this.emitPreview({
      stream_event: "theme_updated",
      theme: wire,
      timestamp_ms: Date.now(),
    });
    return theme;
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
      try {
        const raw = await this.fetchJson<Record<string, unknown>>("/v1/accounts");
        return adaptBrokerAccountsResponse(raw, this.preview.accounts);
      } catch {
        // fall through when broker predates /v1/accounts
      }
    }
    return this.preview.accounts;
  }

  public async selectProviderAccount(
    accountId: ProviderAccountKind,
    tosOptIn?: boolean
  ): Promise<ProviderAccountsReport> {
    if (isTauriRuntime()) {
      try {
        return await invoke<ProviderAccountsReport>("select_provider_account", {
          accountId,
          tosOptIn: tosOptIn ?? null,
        });
      } catch (err) {
        if (accountId === "claude" && !tosOptIn) {
          throw err;
        }
      }
    }
    if (this.connection) {
      try {
        await this.fetchJson<Record<string, unknown>>("/v1/accounts/select", {
          method: "PUT",
          body: JSON.stringify({
            brain: mapUiAccountToBrokerBrain(accountId),
            tos_opt_in: tosOptIn ?? undefined,
          }),
        });
        return await this.listProviderAccounts();
      } catch (err) {
        if (accountId === "claude" && !tosOptIn) {
          throw err;
        }
        // fallback below
      }
    }

    const existing = this.preview.accounts.accounts.find((a) => a.id === accountId);
    if (existing?.requires_tos_opt_in && !tosOptIn && !existing.tos_accepted) {
      throw new Error("Explicit ToS opt-in is required before activating claude");
    }

    this.preview.accounts = {
      ...this.preview.accounts,
      active_account_id: accountId,
      accounts: this.preview.accounts.accounts.map((acc) => ({
        ...acc,
        active: acc.id === accountId,
        tos_accepted:
          acc.id === accountId && tosOptIn ? true : acc.tos_accepted,
      })),
    };
    return this.preview.accounts;
  }

  public async saveProviderSecret(
    provider: string,
    secret: string
  ): Promise<SaveSecretResponse> {
    const cleanSecret = secret.trim();
    if (!cleanSecret) {
      throw new Error("API key secret must not be empty");
    }

    if (isTauriRuntime()) {
      try {
        return await invoke<SaveSecretResponse>("save_provider_secret", {
          provider,
          secret: cleanSecret,
        });
      } catch {
        // fall through
      }
    }
    if (this.connection) {
      try {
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
          storage: typeof resp.storage === "string" ? resp.storage : "os_keychain",
        };
      } catch {
        // fallback to local preview when broker predates /v1/secrets
      }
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
      storage: "os_keychain",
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
      try {
        return await invoke<SafetySettings>("update_safety_settings", { patch });
      } catch {
        // fall through
      }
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
      try {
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
      } catch {
        // fallback to local preview state
      }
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

  public async voiceStart(
    voiceMode?: VoiceEngineMode,
    triggerMode?: VoiceTriggerMode
  ): Promise<VoiceBridgeState> {
    if (isTauriRuntime()) {
      try {
        return await invoke<VoiceBridgeState>("voice_start", {
          voiceMode: voiceMode ?? null,
          triggerMode: triggerMode ?? null,
        });
      } catch {
        // fall through
      }
    }
    if (this.connection) {
      try {
        const raw = await this.fetchJson<Record<string, unknown>>("/v1/voice/start", {
          method: "POST",
          body: JSON.stringify({
            voice_mode: voiceMode ?? this.preview.voice.voice_mode,
            input_mode: triggerMode ?? this.preview.voice.trigger_mode,
          }),
        });
        this.preview.voice = adaptBrokerVoiceStatus(raw);
        return this.preview.voice;
      } catch {
        // tolerate older broker
      }
    }
    this.preview.voice = {
      ...this.preview.voice,
      voice_mode: voiceMode ?? this.preview.voice.voice_mode,
      trigger_mode: triggerMode ?? this.preview.voice.trigger_mode,
      listening: true,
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
      try {
        return await invoke<VoiceBridgeState>("voice_stop");
      } catch {
        // fall through
      }
    }
    if (this.connection) {
      try {
        const raw = await this.fetchJson<Record<string, unknown>>("/v1/voice/stop", {
          method: "POST",
        });
        this.preview.voice = adaptBrokerVoiceStatus(raw);
        return this.preview.voice;
      } catch {
        // tolerate older broker
      }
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
    triggerMode?: VoiceTriggerMode
  ): Promise<VoiceBridgeState> {
    if (isTauriRuntime()) {
      try {
        return await invoke<VoiceBridgeState>("set_voice_mode", {
          voiceMode,
          triggerMode: triggerMode ?? null,
        });
      } catch {
        // fall through
      }
    }
    if (this.connection) {
      try {
        const raw = await this.fetchJson<Record<string, unknown>>("/v1/voice/mode", {
          method: "PUT",
          body: JSON.stringify({
            voice_mode: voiceMode,
            input_mode: triggerMode ?? this.preview.voice.trigger_mode,
          }),
        });
        this.preview.voice = adaptBrokerVoiceStatus(raw);
        return this.preview.voice;
      } catch {
        // tolerate older broker
      }
    }
    this.preview.voice = {
      ...this.preview.voice,
      voice_mode: voiceMode,
      trigger_mode: triggerMode ?? this.preview.voice.trigger_mode,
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
      try {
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
      } catch {
        // fall through to direct HTTP / submitCommand
      }
    }
    if (this.connection) {
      try {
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
      } catch {
        // fall through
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
      signature_hex: `preview-hmac-${challengeId}`,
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

  public async emergencyStop(): Promise<StopResponse> {
    if (isTauriRuntime()) {
      try {
        await invoke("emergency_stop");
      } catch {
        // continue with HTTP/preview stop
      }
    }
    if (this.connection) {
      return this.fetchJson<StopResponse>("/v1/session/stop", {
        method: "POST",
      });
    }

    const muted = [8, 8, 8, 8, 8, 8, 8, 8];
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
   * Subscribes to real-time broker events via authenticated SSE (`GET /v1/events`) when
   * connected, or drives smooth local waveform updates in standalone preview mode.
   */
  public subscribeEvents(onEvent: (event: BrokerStreamEvent) => void): () => void {
    const conn = this.connection;
    if (!conn) {
      this.previewSubscribers.add(onEvent);
      let tick = 0;
      const timer = window.setInterval(() => {
        tick += 1;
        if (!this.preview.status.voice.listening) return;
        const levels = Array.from({ length: 8 }, (_, idx) => {
          const wave = Math.sin(tick * 0.55 + idx * 0.85) * 32 + 46;
          return Math.round(Math.max(14, Math.min(96, wave)));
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
    void (async () => {
      try {
        const res = await fetch(`${conn.base_url}/v1/events`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${conn.token}`,
            Accept: "text/event-stream",
          },
          signal: controller.signal,
        });
        if (!res.ok || !res.body) return;
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (!controller.signal.aborted) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";
          for (const frame of frames) {
            const dataLine = frame
              .split("\n")
              .find((line) => line.startsWith("data:"));
            if (!dataLine) continue;
            const raw = dataLine.slice(5).trim();
            if (!raw) continue;
            try {
              onEvent(JSON.parse(raw) as BrokerStreamEvent);
            } catch {
              // ignore malformed chunks
            }
          }
        }
      } catch {
        // stream aborted or broker restarted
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
