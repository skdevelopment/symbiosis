import { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  ExternalLink,
  Layers,
  LayoutDashboard,
  PauseCircle,
  Radio,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { ApprovalPopupWindow } from "./components/ApprovalPopupWindow";
import { DynamicIslandWindow } from "./components/DynamicIslandWindow";
import { LiveCommandPanel, type StreamFeedItem } from "./components/LiveCommandPanel";
import { OnboardingWizard, loadOnboardingState } from "./components/OnboardingWizard";
import { StudioConsole } from "./components/StudioConsole";
import { brokerClient, isTauriRuntime } from "./lib/brokerClient";
import { buildThemeCssVars, fromWireThemeSpec, presetById, resolveIsLight } from "./theme";
import type {
  ActiveApprovalPayload,
  ApprovalCategory,
  BrokerSessionEvent,
  CapabilitiesView,
  CreateWorkflowRequest,
  ExecutionSurface,
  MicTestResponse,
  OnboardingState,
  OperatingMode,
  PendingApprovalView,
  PendingApprovalsResponse,
  ProviderAccountKind,
  ProviderAccountsReport,
  ProviderKind,
  ProvidersResponse,
  ReplayResponse,
  ResolveApprovalResult,
  SafetySettings,
  SafetySettingsPatch,
  SaveSecretResponse,
  SessionCommandResponse,
  SessionSpend,
  StudioTab,
  ThemeSpec,
  UpdateProvidersRequest,
  VoiceBridgeState,
  VoiceDevicesResponse,
  VoiceEngineMode,
  VoiceTriggerMode,
  WireThemeSpec,
  WorkflowDefinition,
} from "./types";

function detectHashWindowRoute(): "studio" | "island" | "approval" {
  if (typeof window === "undefined") return "studio";
  const hash = window.location.hash.toLowerCase();
  if (hash.startsWith("#approval")) return "approval";
  if (hash.startsWith("#island")) return "island";
  return "studio";
}

function inferCategoryFromSummary(summary: string): ApprovalCategory {
  const lower = summary.toLowerCase();
  if (lower.includes("delete") || lower.includes("rm ")) return "DELETE";
  if (lower.includes("pay") || lower.includes("wire") || lower.includes("invoice")) return "PAY";
  if (lower.includes("shell") || lower.includes("sudo") || lower.includes("terminal"))
    return "SHELL";
  if (lower.includes("password") || lower.includes("keychain") || lower.includes("credential"))
    return "CREDENTIALS";
  return "SEND";
}

function mapBrokerModeToUi(raw: string): OperatingMode {
  switch (raw) {
    case "guide":
    case "assist":
      return "assist";
    case "dry_run":
    case "observe":
      return "observe";
    case "confirm_risky":
      return "confirm_risky";
    case "preempted":
      return "preempted";
    case "hands_free_auto":
    default:
      return "hands_free_auto";
  }
}

export interface SessionEventAction {
  refreshReplay?: boolean;
  refreshApprovals?: boolean;
  autoOpenApproval?: { actionId: string; nonce: string };
  preempted?: { reason: string };
  modeChanged?: OperatingMode;
}

/**
 * Pure dispatcher for `symbiosis_protocol::SessionEvent` frames tagged with `inner.event`
 * (fixing the dead `inner.type` bug).
 */
export function routeBrokerSessionEvent(
  inner: BrokerSessionEvent,
  windowRoute: "studio" | "island" | "approval"
): SessionEventAction {
  switch (inner.event) {
    case "action_executed":
      return { refreshReplay: true, refreshApprovals: true };
    case "approval_requested":
      return {
        refreshApprovals: true,
        autoOpenApproval:
          windowRoute === "studio"
            ? { actionId: inner.action_id, nonce: inner.nonce }
            : undefined,
      };
    case "preempted":
      return { preempted: { reason: inner.reason } };
    case "mode_changed":
      return { modeChanged: mapBrokerModeToUi(inner.mode) };
    case "observation_captured":
    case "action_proposed":
    default:
      return {};
  }
}

export function App() {
  const [windowRoute, setWindowRoute] = useState<"studio" | "island" | "approval">(
    detectHashWindowRoute
  );
  const [viewMode, setViewMode] = useState<"studio" | "island">("studio");
  const [nativeIslandVisible, setNativeIslandVisible] = useState(false);
  const [activeTab, setActiveTab] = useState<StudioTab>("overview");
  const [onboardingState, setOnboardingState] = useState<OnboardingState>(() =>
    loadOnboardingState()
  );
  const [onboardingOpen, setOnboardingOpen] = useState<boolean>(
    () => detectHashWindowRoute() === "studio" && !loadOnboardingState().completed
  );
  const [mode, setMode] = useState<OperatingMode>("hands_free_auto");
  const [surface, setSurface] = useState<ExecutionSurface>("foreground_primary");
  const [voiceState, setVoiceState] = useState<VoiceBridgeState>({
    listening: false,
    voice_mode: "local_whisper",
    trigger_mode: "hands_free_vad",
    voice_state: "idle",
    voice_error: null,
    talkback_enabled: true,
    status: "Click mic or press Alt+Space to talk",
    last_transcript: null,
    last_assistant_reply: null,
  });
  const [waveformBars, setWaveformBars] = useState<number[]>([
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
  ]);
  const [statusText, setStatusText] = useState("Click mic or press Alt+Space to talk");
  const [theme, setTheme] = useState<ThemeSpec>(() => presetById("obsidian_glass"));
  const [, setSystemThemeTick] = useState(0);
  const [liveBroker, setLiveBroker] = useState(false);
  const [brokerPort, setBrokerPort] = useState<number | null>(null);
  const [brokerConnectError, setBrokerConnectError] = useState<string | null>(null);
  const [capabilities, setCapabilities] = useState<CapabilitiesView | null>(null);
  const [spend, setSpend] = useState<SessionSpend | null>(null);
  const [replay, setReplay] = useState<ReplayResponse>({ session_id: "sess-init", steps: [] });
  const [workflows, setWorkflows] = useState<WorkflowDefinition[]>([]);
  const [recentEvents, setRecentEvents] = useState<StreamFeedItem[]>([]);
  const [providers, setProviders] = useState<ProvidersResponse>({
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
    providers: [],
  });
  const [accounts, setAccounts] = useState<ProviderAccountsReport>({
    active_account_id: null,
    source: "standalone_preview",
    accounts: [],
  });
  const [savedSecrets, setSavedSecrets] = useState<Record<string, string>>({});
  const [safetySettings, setSafetySettings] = useState<SafetySettings>({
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
  });
  const [approvals, setApprovals] = useState<PendingApprovalsResponse>({
    pending: [],
    api_approval_supported: false,
    security_notice:
      "Approvals require physical confirmation inside the isolated symbiosis-approval process.",
  });
  const [activeApproval, setActiveApproval] = useState<ActiveApprovalPayload | null>(null);
  const [lastApprovalResolution, setLastApprovalResolution] =
    useState<ResolveApprovalResult | null>(null);
  const openApprovalRef = useRef<((item: PendingApprovalView) => Promise<void>) | null>(null);

  const pushStreamEvent = (
    kind: string,
    summary: string,
    tone: StreamFeedItem["tone"] = "neutral"
  ) => {
    const item: StreamFeedItem = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestampMs: Date.now(),
      kind,
      summary,
      tone,
    };
    setRecentEvents((prev) => [item, ...prev].slice(0, 12));
  };

  useEffect(() => {
    const onHash = () => setWindowRoute(detectHashWindowRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // Subscribe to OS prefers-color-scheme changes so "System" mode stays live.
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => setSystemThemeTick((n) => n + 1);
    if (typeof mq.addEventListener === "function") {
      mq.addEventListener("change", onChange);
      return () => mq.removeEventListener("change", onChange);
    }
    return undefined;
  }, []);

  useEffect(() => {
    if (windowRoute === "island" || windowRoute === "approval") {
      document.body.classList.add("island-transparent");
    } else {
      document.body.classList.remove("island-transparent");
    }
    return () => document.body.classList.remove("island-transparent");
  }, [windowRoute]);

  const isLight = resolveIsLight(theme);
  const themeVars = useMemo(() => buildThemeCssVars(theme), [theme]);

  // Dynamically toggle `<html class="dark">` so scrollbars and native selects match theme.
  useEffect(() => {
    document.documentElement.classList.toggle("dark", !isLight);
    document.documentElement.style.colorScheme = isLight ? "light" : "dark";
  }, [isLight]);

  useEffect(() => {
    let unsubscribe = () => {};
    const unlisteners: (() => void)[] = [];
    let cancelled = false;

    // Short-circuit full broker bootstrap & SSE connection inside the hidden #approval window.
    if (windowRoute === "approval") {
      void (async () => {
        const pendingActive = await brokerClient.getActiveApproval();
        if (cancelled) return;
        if (pendingActive) setActiveApproval(pendingActive);

        if (isTauriRuntime()) {
          try {
            unlisteners.push(
              await listen<WireThemeSpec>("symbiosis:theme-updated", (event) => {
                setTheme((prev) => fromWireThemeSpec(event.payload, prev.secondaryHex));
              })
            );
            unlisteners.push(
              await listen<ActiveApprovalPayload>("symbiosis:approval-challenge", (event) => {
                setActiveApproval(event.payload);
              })
            );
            unlisteners.push(
              await listen<ResolveApprovalResult>("symbiosis:approval-resolved", () => {
                setActiveApproval(null);
              })
            );
          } catch {
            // ignore if Tauri event plugin is unavailable
          }
        }
      })();

      return () => {
        cancelled = true;
        for (const unlisten of unlisteners) unlisten();
      };
    }

    const hydrateBrokerSnapshot = async () => {
      const [snapshot, accs, safety, voiceStatus] = await Promise.all([
        brokerClient.connect(),
        brokerClient.listProviderAccounts(),
        brokerClient.getSafetySettings(),
        brokerClient.getVoiceStatus(),
      ]);
      if (cancelled) return;
      setLiveBroker(snapshot.live);
      setBrokerPort(snapshot.connection?.port ?? null);
      setBrokerConnectError(snapshot.connectError);
      setMode(safety.mode ?? snapshot.status.mode);
      setSurface(snapshot.status.surface);
      setVoiceState({
        ...voiceStatus,
        listening: snapshot.live ? voiceStatus.listening : snapshot.status.voice.listening,
      });
      setWaveformBars(snapshot.status.dynamic_island.waveform_bars);
      setStatusText(snapshot.status.dynamic_island.status_text);
      setTheme((prev) => fromWireThemeSpec(snapshot.status.theme, prev.secondaryHex));
      setCapabilities(snapshot.status.capabilities);
      setSpend(snapshot.status.spend);
      setProviders(snapshot.providers);
      setReplay(snapshot.replay);
      setWorkflows(snapshot.workflows);
      setApprovals(snapshot.approvals);
      setAccounts(accs);
      setSafetySettings(safety);

      pushStreamEvent(
        "connected",
        snapshot.live
          ? `Connected to loopback broker on 127.0.0.1:${snapshot.connection?.port ?? 47777}`
          : snapshot.connectError
            ? `Broker connection failed: ${snapshot.connectError}`
            : "Standalone Liquid Glass preview active",
        snapshot.connectError ? "danger" : "accent"
      );
    };

    void (async () => {
      await hydrateBrokerSnapshot();
      if (cancelled) return;

      if (isTauriRuntime()) {
        try {
          unlisteners.push(
            await listen<WireThemeSpec>("symbiosis:theme-updated", (event) => {
              setTheme((prev) => fromWireThemeSpec(event.payload, prev.secondaryHex));
            })
          );
          unlisteners.push(
            await listen<boolean>("symbiosis:emergency-stop", () => {
              setMode("preempted");
              setVoiceState((prev) => ({ ...prev, listening: false }));
              setStatusText("Stopped · Emergency Stop");
            })
          );
          unlisteners.push(
            await listen<OperatingMode>("symbiosis:mode-changed", (event) => {
              const nextMode = mapBrokerModeToUi(event.payload);
              setMode(nextMode);
              setSafetySettings((prev) => ({ ...prev, mode: nextMode }));
              setStatusText(`Mode switched to ${nextMode.replace(/_/g, " ")}`);
            })
          );
          unlisteners.push(
            await listen<string>("symbiosis:safety-error", (event) => {
              pushStreamEvent("safety", `Safety update failed: ${event.payload}`, "danger");
            })
          );
          unlisteners.push(
            await listen<{ start_listening?: boolean }>(
              "symbiosis:island-summon",
              (event) => {
                if (event.payload?.start_listening) {
                  setVoiceState((prev) => ({
                    ...prev,
                    listening: true,
                    last_transcript: null,
                    status: "Listening...",
                  }));
                  setStatusText("Listening...");
                }
              }
            )
          );
          unlisteners.push(
            await listen<boolean>("symbiosis:island-visibility", (event) => {
              setNativeIslandVisible(Boolean(event.payload));
            })
          );
          unlisteners.push(
            await listen<ResolveApprovalResult>("symbiosis:approval-resolved", (event) => {
              setActiveApproval(null);
              setLastApprovalResolution(event.payload);
              pushStreamEvent(
                "approval",
                event.payload.message,
                event.payload.approved ? "accent" : "warn"
              );
              void brokerClient.fetchPendingApprovals().then(setApprovals);
            })
          );
          unlisteners.push(
            await listen<SafetySettings>("symbiosis:safety-updated", (event) => {
              setSafetySettings(event.payload);
              setMode(event.payload.mode);
            })
          );
          unlisteners.push(
            await listen<VoiceBridgeState>("symbiosis:voice-updated", (event) => {
              setVoiceState(event.payload);
              setStatusText(event.payload.status);
            })
          );
          unlisteners.push(
            await listen<ProviderAccountsReport>("symbiosis:account-changed", (event) => {
              setAccounts(event.payload);
            })
          );
        } catch {
          // ignore if Tauri event plugin is unavailable
        }
      }

      unsubscribe = brokerClient.subscribeEvents(
        (evt) => {
          if (evt.stream_event === "waveform") {
            setWaveformBars(evt.levels);
            setVoiceState((prev) => ({ ...prev, listening: prev.listening || evt.voice_active }));
          } else if (evt.stream_event === "transcript") {
            setVoiceState((prev) => ({
              ...prev,
              voice_state: evt.is_final ? "thinking" : "hearing",
              voice_error: null,
              last_transcript: evt.text,
              status: evt.is_final ? `Heard: ${evt.text}` : `Hearing: ${evt.text}`,
            }));
            setStatusText(evt.is_final ? `Heard: ${evt.text}` : `Hearing: ${evt.text}`);
            pushStreamEvent(
              evt.is_final ? "voice" : "hearing",
              `${evt.is_final ? "Heard" : "Hearing"}: "${evt.text}"`,
              "accent"
            );
            if (evt.is_final) {
              void brokerClient.fetchReplay().then(setReplay);
            }
          } else if (evt.stream_event === "assistant_transcript") {
            setVoiceState((prev) => ({
              ...prev,
              voice_state: "speaking",
              last_assistant_reply: evt.text,
              status: `Speaking: ${evt.text}`,
            }));
            setStatusText(`Speaking: ${evt.text}`);
            pushStreamEvent("assistant", `Symbiosis: "${evt.text}"`, "accent");
          } else if (evt.stream_event === "voice_state") {
            setVoiceState((prev) => ({
              ...prev,
              voice_state: evt.state,
              voice_error: evt.error ?? (evt.state === "error" ? prev.voice_error : null),
              status: evt.detail ?? prev.status,
            }));
            if (evt.detail) {
              setStatusText(evt.detail);
            }
            if (evt.state === "error" && evt.error) {
              pushStreamEvent("voice", `Voice error: ${evt.error}`, "danger");
            }
          } else if (evt.stream_event === "island_updated") {
            setMode(evt.island.mode);
            setSurface(evt.island.surface);
            setVoiceState((prev) => ({ ...prev, listening: evt.island.voice_active }));
            setWaveformBars(evt.island.waveform_bars);
            setStatusText(evt.island.status_text);
            pushStreamEvent(
              "island",
              `${evt.island.mode} · ${evt.island.status_text}`,
              evt.island.mode === "preempted" ? "danger" : "accent"
            );
          } else if (evt.stream_event === "theme_updated") {
            setTheme((prev) => fromWireThemeSpec(evt.theme, prev.secondaryHex));
            pushStreamEvent("theme", `Synced preset '${evt.theme.preset}'`, "accent");
          } else if (evt.stream_event === "safety_policy_updated") {
            const uiMode = mapBrokerModeToUi(evt.safety.mode);
            setMode(uiMode);
            setSafetySettings({
              mode: uiMode,
              confirm_outbound_messages: evt.safety.confirm_send,
              confirm_new_recipients: evt.safety.confirm_new_recipient,
              confirm_system_settings: evt.safety.confirm_system_settings,
              locked_protections: { delete: true, pay: true, shell: true, credentials: true },
            });
          } else if (evt.stream_event === "account_selected") {
            pushStreamEvent("account", `Active brain: ${evt.provider_name}`, "accent");
            void brokerClient.listProviderAccounts().then(setAccounts);
            void brokerClient.fetchProviders().then(setProviders);
          } else if (evt.stream_event === "safety_verdict") {
            pushStreamEvent(
              "safety",
              `${evt.action_id} (${evt.risk_tier}): ${evt.reasons[0] ?? "evaluated"}`,
              !evt.allowed ? "danger" : evt.requires_human_approval ? "warn" : "accent"
            );
          } else if (evt.stream_event === "session") {
            const routed = routeBrokerSessionEvent(evt.event, windowRoute);
            if (routed.refreshReplay) {
              void brokerClient.fetchReplay().then(setReplay);
            }
            if (routed.refreshApprovals) {
              void brokerClient.fetchPendingApprovals().then((nextApprovals) => {
                setApprovals(nextApprovals);
                if (routed.autoOpenApproval && openApprovalRef.current) {
                  const target =
                    nextApprovals.pending.find(
                      (item) =>
                        item.action_id === routed.autoOpenApproval?.actionId ||
                        item.nonce === routed.autoOpenApproval?.nonce
                    ) ?? nextApprovals.pending[nextApprovals.pending.length - 1];
                  if (target) {
                    pushStreamEvent(
                      "approval",
                      `Approval requested: ${target.summary}`,
                      "warn"
                    );
                    void openApprovalRef.current(target);
                  }
                }
              });
            }
            if (routed.preempted) {
              setMode("preempted");
              setVoiceState((prev) => ({ ...prev, listening: false }));
              setStatusText(`Stopped · ${routed.preempted.reason || "Emergency Stop"}`);
              pushStreamEvent(
                "stop",
                `Preempted: ${routed.preempted.reason || "Hardware Stop"}`,
                "danger"
              );
            }
            if (routed.modeChanged) {
              setMode(routed.modeChanged);
              setSafetySettings((prev) => ({ ...prev, mode: routed.modeChanged! }));
            }
          } else if (evt.stream_event === "connected") {
            setMode(evt.mode);
            setTheme((prev) => fromWireThemeSpec(evt.theme, prev.secondaryHex));
            setWaveformBars(evt.island.waveform_bars);
            setStatusText(evt.island.status_text);
          }
        },
        (connected, conn) => {
          if (cancelled) return;
          setLiveBroker(connected);
          setBrokerPort(conn?.port ?? null);
          if (connected) {
            void hydrateBrokerSnapshot();
          } else {
            pushStreamEvent(
              "disconnected",
              "Broker stream disconnected — reconnecting automatically…",
              "warn"
            );
          }
        }
      );
    })();

    return () => {
      cancelled = true;
      unsubscribe();
      for (const unlisten of unlisteners) unlisten();
    };
  }, [windowRoute]);

  const handleThemeChange = (next: ThemeSpec) => {
    setTheme(next);
    void brokerClient.saveTheme(next);
  };

  const handleStartVoice = () => {
    void (async () => {
      // Clear stale "Heard:" copy when starting a fresh listening turn.
      setVoiceState((prev) => ({
        ...prev,
        listening: true,
        last_transcript: null,
        status: "Listening...",
      }));
      setStatusText("Listening...");
      try {
        const next = await brokerClient.voiceStart(
          voiceState.voice_mode,
          voiceState.trigger_mode
        );
        setVoiceState({ ...next, last_transcript: null });
        setStatusText(next.status);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setVoiceState((prev) => ({ ...prev, listening: false, status: `Voice error: ${msg}` }));
        setStatusText(`Voice error: ${msg}`);
        pushStreamEvent("voice", `Start voice failed: ${msg}`, "danger");
      }
    })();
  };

  const handleStopVoice = () => {
    void (async () => {
      try {
        const next = await brokerClient.voiceStop();
        setVoiceState(next);
        setStatusText(next.status);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setVoiceState((prev) => ({ ...prev, listening: false }));
        setStatusText(`Stop voice failed: ${msg}`);
        pushStreamEvent("voice", `Stop voice failed: ${msg}`, "danger");
      }
    })();
  };

  const handleTestMicrophone = async (
    device?: string,
    durationMs?: number
  ): Promise<MicTestResponse> => {
    const res = await brokerClient.testMicrophone(device, durationMs);
    if (res.ok) {
      if (res.waveform_bars.length > 0) {
        setWaveformBars(res.waveform_bars);
      }
      setVoiceState((prev) => ({
        ...prev,
        mic_detected: true,
        mic_device: res.device_name,
        mic_status: res.message,
      }));
      pushStreamEvent("mic", res.message, res.signal_detected ? "accent" : "warn");
    } else {
      pushStreamEvent("mic", res.error || res.message, "danger");
    }
    return res;
  };

  const handleListVoiceDevices = async (): Promise<VoiceDevicesResponse> => {
    return brokerClient.listVoiceDevices();
  };

  const handleToggleVoice = () => {
    if (voiceState.listening) {
      handleStopVoice();
    } else {
      handleStartVoice();
    }
  };

  const handleSetVoiceMode = async (
    engine: VoiceEngineMode,
    triggerMode?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ) => {
    const next = await brokerClient.setVoiceMode(engine, triggerMode, talkbackEnabled);
    setVoiceState(next);
    pushStreamEvent(
      "voice",
      `Voice set to ${engine} (${next.trigger_mode}, talk-back ${next.talkback_enabled !== false ? "on" : "muted"})`,
      "accent"
    );
  };

  const handleToggleTalkback = async () => {
    const nextEnabled = voiceState.talkback_enabled === false;
    await handleSetVoiceMode(voiceState.voice_mode, voiceState.trigger_mode, nextEnabled);
  };

  const handleSaveProviders = async (update: UpdateProvidersRequest) => {
    const saved = await brokerClient.saveProviders(update);
    setProviders(saved);
  };

  const handleSelectAccount = async (
    accountId: ProviderAccountKind,
    tosOptIn?: boolean
  ) => {
    const report = await brokerClient.selectProviderAccount(accountId, tosOptIn);
    setAccounts(report);
    pushStreamEvent("account", `Active provider account: ${accountId}`, "accent");
  };

  const handleSelectLocalModel = async (
    backend: ProviderKind,
    baseUrl: string,
    model: string
  ) => {
    const res = await brokerClient.selectLocalModel(backend, baseUrl, model);
    setAccounts(res.accounts);
    setProviders(res.providers);
    pushStreamEvent("account", `Active local model: ${backend} (${model})`, "accent");
  };

  const handleRefreshAccounts = async () => {
    const report = await brokerClient.listProviderAccounts();
    setAccounts(report);
  };

  const handleSaveSecret = async (
    provider: string,
    secret: string
  ): Promise<SaveSecretResponse> => {
    const resp = await brokerClient.saveProviderSecret(provider, secret);
    setSavedSecrets((prev) => ({ ...prev, [provider]: resp.masked }));
    try {
      const refreshed = await brokerClient.fetchProviders();
      setProviders(refreshed);
    } catch {
      // keep current provider list if refresh fails
    }
    const storageLabel =
      resp.storage === "os_keychain"
        ? "in OS Keychain"
        : `in ${resp.storage} (session RAM only)`;
    pushStreamEvent(
      "secret",
      `Saved ${provider} key (${resp.masked}) ${storageLabel}`,
      resp.storage === "os_keychain" ? "accent" : "warn"
    );
    return resp;
  };

  const handleUpdateSafetySettings = async (patch: SafetySettingsPatch) => {
    const updated = await brokerClient.updateSafetySettings(patch);
    setSafetySettings(updated);
    setMode(updated.mode);
    pushStreamEvent("safety", `Safety mode: ${updated.mode}`, "accent");
  };

  const handleModeChange = (nextMode: OperatingMode) => {
    const previousMode = mode;
    setMode(nextMode);
    void handleUpdateSafetySettings({ mode: nextMode }).catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      setMode(previousMode);
      setStatusText(`Mode switch failed: ${msg}`);
      pushStreamEvent("safety", `Mode switch failed: ${msg}`, "danger");
    });
  };

  const handleTriggerTestApproval = async (category: ApprovalCategory) => {
    const challenge = await brokerClient.triggerTestApproval(category);
    if (!isTauriRuntime()) {
      setActiveApproval(challenge);
    }
    pushStreamEvent("approval", `Opened local test Approval Popup (${category})`, "warn");
  };

  const handleOpenPendingApproval = async (item: PendingApprovalView) => {
    const remainingMs = Math.max(0, item.expires_at_ms - Date.now());
    const challenge = await brokerClient.openApprovalPopup({
      challenge_id: item.nonce,
      action_id: item.action_id,
      action_digest: item.action_digest,
      category: inferCategoryFromSummary(item.summary),
      summary: item.summary,
      target_app: item.target_window_id.replace(/^win-/, ""),
      target_window_id: item.target_window_id,
      target_bounds: item.target_bounds,
      requires_scroll: item.requires_scroll,
      require_f8_2fa: item.require_f8_2fa,
      expires_in_ms: remainingMs,
      is_test: false,
      broker_backed: true,
    });
    if (!isTauriRuntime()) {
      setActiveApproval(challenge);
    }
  };

  openApprovalRef.current = handleOpenPendingApproval;

  const handleResolveApproval = async (
    challengeId: string,
    approved: boolean,
    dwellMs: number,
    viaF8: boolean,
    scrolledToEnd: boolean
  ): Promise<ResolveApprovalResult> => {
    const res = await brokerClient.resolveApprovalPhysical(
      challengeId,
      approved,
      dwellMs,
      viaF8,
      scrolledToEnd
    );
    setActiveApproval(null);
    setLastApprovalResolution(res);
    setApprovals(await brokerClient.fetchPendingApprovals());
    pushStreamEvent("approval", res.message, res.approved ? "accent" : "warn");
    return res;
  };

  const handleCreateWorkflow = async (req: CreateWorkflowRequest) => {
    const created = await brokerClient.createWorkflow(req);
    setWorkflows((prev) => [...prev, created]);
  };

  const handleSubmitCommand = async (
    text: string,
    targetApp?: string
  ): Promise<SessionCommandResponse> => {
    setVoiceState((prev) => ({ ...prev, last_transcript: text }));
    const res = await brokerClient.submitCommand(text, targetApp, surface);
    setStatusText(res.verdict);
    const [nextReplay, nextApprovals] = await Promise.all([
      brokerClient.fetchReplay(),
      brokerClient.fetchPendingApprovals(),
    ]);
    setReplay(nextReplay);
    setApprovals(nextApprovals);

    if (res.requires_human_approval) {
      const pendingItem =
        nextApprovals.pending.find((p) => p.action_id === res.action_id) ??
        nextApprovals.pending[nextApprovals.pending.length - 1];
      if (pendingItem) {
        await handleOpenPendingApproval(pendingItem);
      }
    }
    return res;
  };

  const handleSubmitVoiceTranscript = async (transcript: string) => {
    setVoiceState((prev) => ({
      ...prev,
      last_transcript: transcript,
      status: `Heard: ${transcript}`,
    }));
    const res = await brokerClient.submitVoiceTranscript(transcript, "Desktop");
    setStatusText(res.verdict);
    const [nextReplay, nextApprovals] = await Promise.all([
      brokerClient.fetchReplay(),
      brokerClient.fetchPendingApprovals(),
    ]);
    setReplay(nextReplay);
    setApprovals(nextApprovals);
    if (res.requires_human_approval) {
      const pendingItem =
        nextApprovals.pending.find((p) => p.action_id === res.action_id) ??
        nextApprovals.pending[nextApprovals.pending.length - 1];
      if (pendingItem) {
        await handleOpenPendingApproval(pendingItem);
      }
    }
  };

  const handleTriggerWorkflow = async (wf: WorkflowDefinition) => {
    await handleSubmitCommand(`Run workflow "${wf.name}": ${wf.voice_trigger}`, wf.name);
  };

  const handleEmergencyStop = () => {
    void (async () => {
      try {
        const stop = await brokerClient.emergencyStop();
        setMode(stop.mode);
        setVoiceState((prev) => ({
          ...prev,
          listening: false,
          status: "Stopped · Emergency Stop",
        }));
        setStatusText(`Stopped · Emergency Stop (${stop.latency_us}µs)`);
        pushStreamEvent("stop", `Emergency stop triggered (${stop.latency_us}µs)`, "danger");
        const nextReplay = await brokerClient.fetchReplay();
        setReplay(nextReplay);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setStatusText(`Emergency stop error: ${msg}`);
        pushStreamEvent("stop", `Emergency stop error: ${msg}`, "danger");
      }
    })();
  };

  const handleToggleNativeIsland = async () => {
    const visible = await brokerClient.toggleNativeIsland();
    if (visible !== null) {
      setNativeIslandVisible(visible);
    } else {
      setViewMode((cur) => (cur === "island" ? "studio" : "island"));
    }
  };

  const handleOnboardingComplete = (result: OnboardingState, chosenTheme: ThemeSpec) => {
    setOnboardingState(result);
    setOnboardingOpen(false);
    setMode(result.operatingMode);
    handleThemeChange(chosenTheme);
    void handleUpdateSafetySettings({ mode: result.operatingMode }).catch((err) => {
      pushStreamEvent(
        "safety",
        `Onboarding safety sync failed: ${err instanceof Error ? err.message : String(err)}`,
        "danger"
      );
    });
    void handleSetVoiceMode(
      result.voicePipeline === "cloud_live_ws" ? "gemini_live" : "local_whisper"
    ).catch((err) => {
      pushStreamEvent(
        "voice",
        `Onboarding voice sync failed: ${err instanceof Error ? err.message : String(err)}`,
        "danger"
      );
    });
    void handleSaveProviders({
      active_planner: result.plannerKind,
      active_decider: result.deciderTier,
      cli_bridge_enabled: result.cliBridgeOptIn,
    }).catch((err) => {
      pushStreamEvent(
        "account",
        `Onboarding provider sync failed: ${err instanceof Error ? err.message : String(err)}`,
        "danger"
      );
    });
    pushStreamEvent(
      "onboarding",
      `Configured ${result.plannerKind} + ${result.deciderTier} (${result.operatingMode}, ${result.voicePipeline})`,
      "accent"
    );
  };

  // Dedicated Approval Popup Window Route (`index.html#approval`).
  if (windowRoute === "approval") {
    return (
      <div style={themeVars}>
        <ApprovalPopupWindow
          challenge={activeApproval}
          onResolve={handleResolveApproval}
          framelessWindow
        />
      </div>
    );
  }

  // Dedicated Floating Dynamic Island Window Route (`index.html#island`).
  if (windowRoute === "island") {
    return (
      <div style={{ ...themeVars, color: "var(--lg-text)" }}>
        <DynamicIslandWindow
          mode={mode}
          onModeChange={handleModeChange}
          voiceListening={voiceState.listening}
          onToggleVoice={handleToggleVoice}
          onStartVoice={handleStartVoice}
          onStopVoice={handleStopVoice}
          voiceMode={voiceState.voice_mode}
          voicePipelineState={voiceState.voice_state}
          voiceError={voiceState.voice_error}
          lastAssistantReply={voiceState.last_assistant_reply}
          onVoiceModeChange={(nextEngine) => void handleSetVoiceMode(nextEngine)}
          surface={surface}
          waveformBars={waveformBars}
          statusText={statusText}
          lastTranscript={voiceState.last_transcript}
          pendingApprovalCount={approvals.pending.length}
          onOpenApprovalPopup={() => {
            if (approvals.pending[0]) {
              void handleOpenPendingApproval(approvals.pending[0]);
            }
          }}
          onSubmitCommand={async (text) => handleSubmitCommand(text)}
          onEmergencyStop={handleEmergencyStop}
          liveBroker={liveBroker}
          framelessWindow
          isLight={isLight}
        />
      </div>
    );
  }

  const backdropGradient = isLight
    ? `radial-gradient(circle at 16% 12%, rgba(var(--lg-accent-rgb), 0.22), transparent 44%), radial-gradient(circle at 86% 80%, rgba(var(--lg-secondary-rgb), 0.16), transparent 48%), linear-gradient(160deg, #f1f5f9 0%, #e2e8f0 100%)`
    : `radial-gradient(circle at 16% 10%, rgba(var(--lg-accent-rgb), 0.22), transparent 42%), radial-gradient(circle at 84% 86%, rgba(var(--lg-secondary-rgb), 0.16), transparent 46%), linear-gradient(165deg, #05070d 0%, #0b101b 100%)`;

  return (
    <div
      style={{ ...themeVars, color: "var(--lg-text)", backgroundImage: backdropGradient }}
      className="min-h-screen transition-colors duration-300"
    >
      <header className="sticky top-0 z-20 px-4 pt-4 sm:px-6">
        <div className="lg-glass mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 rounded-2xl px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div
              className="flex h-9 w-9 items-center justify-center rounded-xl"
              style={{
                backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                boxShadow: "inset 0 0 0 1px rgba(var(--lg-accent-rgb), 0.35)",
              }}
            >
              <ShieldCheck className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-semibold tracking-tight">Symbiosis Studio</h1>
                <span
                  className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium"
                  style={{
                    backgroundColor: liveBroker
                      ? "rgba(var(--lg-accent-rgb), 0.16)"
                      : isLight
                        ? "rgba(15, 23, 42, 0.07)"
                        : "rgba(255, 255, 255, 0.08)",
                    color: liveBroker ? "var(--lg-accent-ink)" : undefined,
                  }}
                >
                  <Radio className="h-2.5 w-2.5" />
                  {liveBroker && brokerPort
                    ? `Live · 127.0.0.1:${brokerPort}`
                    : "Standalone Preview"}
                </span>
              </div>
              <p className={`text-xs ${isLight ? "text-slate-600" : "text-zinc-400"}`}>
                Liquid Glass · {theme.label} · {statusText}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className={`flex items-center gap-1 rounded-full p-1 ${
                isLight ? "bg-slate-900/5" : "bg-white/5"
              }`}
            >
              <button
                type="button"
                onClick={() => setViewMode("studio")}
                className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition"
                style={
                  viewMode === "studio"
                    ? {
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                        color: "var(--lg-accent-ink)",
                      }
                    : undefined
                }
              >
                <LayoutDashboard className="h-3.5 w-3.5" />
                Studio
              </button>
              <button
                type="button"
                onClick={() => setViewMode("island")}
                className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition"
                style={
                  viewMode === "island"
                    ? {
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                        color: "var(--lg-accent-ink)",
                      }
                    : undefined
                }
              >
                <Layers className="h-3.5 w-3.5" />
                Dynamic Island
              </button>
            </div>

            <button
              type="button"
              onClick={() => setOnboardingOpen(true)}
              className="flex items-center gap-1 rounded-full border border-current/15 px-3 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)]"
            >
              <Sparkles className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
              Setup
            </button>

            {isTauriRuntime() && (
              <button
                type="button"
                onClick={() => void handleToggleNativeIsland()}
                className="flex items-center gap-1 rounded-full border border-current/15 px-3 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)]"
                style={nativeIslandVisible ? { color: "var(--lg-accent-ink)" } : undefined}
              >
                <ExternalLink className="h-3.5 w-3.5" />
                {nativeIslandVisible ? "Hide Island HUD" : "Pop Out Island"}
              </button>
            )}

            <button
              type="button"
              onClick={handleEmergencyStop}
              className={`flex items-center gap-1 rounded-full px-3 py-1.5 text-xs font-medium transition ${
                isLight
                  ? "bg-rose-500/15 text-rose-700 hover:bg-rose-500/25"
                  : "bg-rose-500/15 text-rose-400 hover:bg-rose-500/25"
              }`}
            >
              <PauseCircle className="h-3.5 w-3.5" />
              Stop
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6">
        {brokerConnectError && !liveBroker && (
          <div
            role="alert"
            className={`mb-4 flex items-center justify-between gap-3 rounded-2xl border px-4 py-3 text-xs ${
              isLight
                ? "border-rose-500/35 bg-rose-500/15 text-rose-900"
                : "border-rose-500/35 bg-rose-500/15 text-rose-200"
            }`}
          >
            <span>
              <strong>Broker bridge error:</strong> {brokerConnectError}
            </span>
            <button
              type="button"
              onClick={() => setBrokerConnectError(null)}
              className="rounded-full border border-current/25 px-2.5 py-0.5 text-[11px] font-medium"
            >
              Dismiss
            </button>
          </div>
        )}
        {viewMode === "studio" ? (
          <StudioConsole
            activeTab={activeTab}
            onSelectTab={setActiveTab}
            mode={mode}
            onModeChange={handleModeChange}
            surface={surface}
            onSurfaceChange={setSurface}
            voiceListening={voiceState.listening}
            onToggleVoice={handleToggleVoice}
            voiceState={voiceState}
            onSetVoiceMode={handleSetVoiceMode}
            onToggleTalkback={handleToggleTalkback}
            onTestMicrophone={handleTestMicrophone}
            onListVoiceDevices={handleListVoiceDevices}
            onSubmitVoiceTranscript={handleSubmitVoiceTranscript}
            waveformBars={waveformBars}
            statusText={statusText}
            capabilities={capabilities}
            spend={spend}
            replay={replay}
            workflows={workflows}
            providers={providers}
            accounts={accounts}
            savedSecrets={savedSecrets}
            onSelectAccount={handleSelectAccount}
            onSelectLocalModel={handleSelectLocalModel}
            onRefreshAccounts={handleRefreshAccounts}
            onSaveSecret={handleSaveSecret}
            safetySettings={safetySettings}
            onUpdateSafetySettings={handleUpdateSafetySettings}
            onTriggerTestApproval={handleTriggerTestApproval}
            onOpenPendingApproval={handleOpenPendingApproval}
            lastApprovalResolution={lastApprovalResolution}
            approvals={approvals}
            recentEvents={recentEvents}
            theme={theme}
            onThemeChange={handleThemeChange}
            themeSyncedLive={liveBroker}
            onSaveProviders={handleSaveProviders}
            onCreateWorkflow={handleCreateWorkflow}
            onTriggerWorkflow={handleTriggerWorkflow}
            onSubmitCommand={handleSubmitCommand}
            onEmergencyStop={handleEmergencyStop}
            onRefreshDiagnostics={() => brokerClient.getDoctorDiagnostics()}
            onOpenOnboarding={() => setOnboardingOpen(true)}
            isLight={isLight}
          />
        ) : (
          <div className="space-y-6">
            <DynamicIslandWindow
              mode={mode}
              onModeChange={handleModeChange}
              voiceListening={voiceState.listening}
              onToggleVoice={handleToggleVoice}
              onStartVoice={handleStartVoice}
              onStopVoice={handleStopVoice}
              voiceMode={voiceState.voice_mode}
              voicePipelineState={voiceState.voice_state}
              voiceError={voiceState.voice_error}
              lastAssistantReply={voiceState.last_assistant_reply}
              onVoiceModeChange={(nextEngine) => void handleSetVoiceMode(nextEngine)}
              surface={surface}
              waveformBars={waveformBars}
              statusText={statusText}
              lastTranscript={voiceState.last_transcript}
              pendingApprovalCount={approvals.pending.length}
              onOpenApprovalPopup={() => {
                if (approvals.pending[0]) {
                  void handleOpenPendingApproval(approvals.pending[0]);
                }
              }}
              onSubmitCommand={async (text) => handleSubmitCommand(text)}
              onEmergencyStop={handleEmergencyStop}
              liveBroker={liveBroker}
              framelessWindow={false}
              isLight={isLight}
            />
            <div className="mx-auto max-w-4xl">
              <LiveCommandPanel
                mode={mode}
                onModeChange={handleModeChange}
                voiceListening={voiceState.listening}
                onToggleVoice={handleToggleVoice}
                voiceMode={voiceState.voice_mode}
                voicePipelineState={voiceState.voice_state}
                voiceError={voiceState.voice_error}
                lastTranscript={voiceState.last_transcript}
                lastAssistantReply={voiceState.last_assistant_reply}
                talkbackEnabled={voiceState.talkback_enabled !== false}
                onToggleTalkback={() => void handleToggleTalkback()}
                waveformBars={waveformBars}
                statusText={statusText}
                liveBroker={liveBroker}
                recentEvents={recentEvents}
                recentSteps={replay.steps}
                onSubmitCommand={handleSubmitCommand}
                onEmergencyStop={handleEmergencyStop}
                isLight={isLight}
              />
            </div>
          </div>
        )}
      </main>

      {/* In-browser preview overlay when Approval Popup is triggered outside native Tauri */}
      {!isTauriRuntime() && activeApproval && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-sm p-4">
          <ApprovalPopupWindow
            challenge={activeApproval}
            onResolve={handleResolveApproval}
            framelessWindow={false}
          />
        </div>
      )}

      <OnboardingWizard
        open={onboardingOpen}
        initialState={onboardingState}
        currentTheme={theme}
        onPreviewTheme={setTheme}
        onComplete={handleOnboardingComplete}
        onDismiss={() => setOnboardingOpen(false)}
        isLight={isLight}
      />
    </div>
  );
}
