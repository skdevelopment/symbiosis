import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { ApprovalPopupWindow } from "./components/ApprovalPopupWindow";
import { DynamicIslandWindow } from "./components/DynamicIslandWindow";
import { LargeModeView } from "./components/LargeModeView";
import type { StreamFeedItem } from "./components/LiveCommandPanel";
import { SmallModeView } from "./components/SmallModeView";
import {
  brokerClient,
  createDefaultGrounderStatus,
  isTauriRuntime,
  loadSavedThemeSpec,
} from "./lib/brokerClient";
import {
  DEFAULT_ISLAND_PREFERENCES,
  applyThemeToDocument,
  buildThemeCssVars,
  fromWireThemeSpec,
  resolveIsLight,
} from "./theme";
import type {
  ActiveApprovalPayload,
  ApprovalCategory,
  BrokerSessionEvent,
  ConversationEntry,
  CreateWorkflowRequest,
  ExecutionSurface,
  GrounderStatusResponse,
  GrounderTestResponse,
  IslandPreferences,
  MicTestResponse,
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
  SettingsSubTab,
  StudioNavTab,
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
} from "./types";

const WINDOW_MODE_STORAGE_KEY = "symbiosis.studio.windowMode.v1";

function detectHashWindowRoute(): "studio" | "island" | "approval" {
  if (typeof window === "undefined") return "studio";
  const hash = window.location.hash.toLowerCase();
  if (hash.startsWith("#approval")) return "approval";
  if (hash.startsWith("#island")) return "island";
  return "studio";
}

function loadSavedWindowMode(): StudioWindowMode {
  try {
    const raw = window.localStorage.getItem(WINDOW_MODE_STORAGE_KEY);
    if (raw === "large" || raw === "small") return raw;
  } catch {
    // ignore storage errors
  }
  return "small";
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

/**
 * Reconciles low-level broker runtime mode (`assist` | `confirm_risky` | `observe` | `preempted`)
 * from SSE `connected` / `island_updated` / `mode_changed` frames with the authoritative
 * user-selected safety profile from `/v1/safety`.
 *
 * Crucially, `ApprovalProfile::HandsFreeAuto` runs in runtime `Mode::Assist` ("assist") on the
 * broker, so runtime `"assist"` MUST NEVER overwrite `"hands_free_auto"` into Watch Only!
 */
export function mergeRuntimeModeWithSafety(
  runtimeMode: string,
  safetyMode: OperatingMode
): OperatingMode {
  if (runtimeMode === "preempted") {
    return "preempted";
  }
  return safetyMode;
}

export interface SessionEventAction {
  refreshReplay?: boolean;
  refreshApprovals?: boolean;
  autoOpenApproval?: { actionId: string; nonce: string };
  preempted?: { reason: string };
  modeChanged?: OperatingMode;
}

/**
 * Pure dispatcher for `symbiosis_protocol::SessionEvent` frames tagged with `inner.event`.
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
  const [windowMode, setWindowMode] = useState<StudioWindowMode>(loadSavedWindowMode);
  const [activeTab, setActiveTab] = useState<StudioNavTab>("home");
  const [settingsSubTab, setSettingsSubTab] = useState<SettingsSubTab>("look");
  const [nativeIslandVisible, setNativeIslandVisible] = useState(false);

  const [mode, setMode] = useState<OperatingMode>("hands_free_auto");
  const [surface, setSurface] = useState<ExecutionSurface>("foreground_primary");
  const [liveHearingText, setLiveHearingText] = useState<string | null>(null);
  const [conversation, setConversation] = useState<ConversationEntry[]>([]);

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
  const [theme, setTheme] = useState<ThemeSpec>(loadSavedThemeSpec);
  const [, setSystemThemeTick] = useState(0);

  const [islandEdgeHovered, setIslandEdgeHovered] = useState(false);
  const [islandSummonNonce, setIslandSummonNonce] = useState(0);

  const [liveBroker, setLiveBroker] = useState(false);
  const [brokerConnectError, setBrokerConnectError] = useState<string | null>(null);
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
  const [grounder, setGrounder] = useState<GrounderStatusResponse>(createDefaultGrounderStatus);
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
  const openApprovalRef = useRef<((item: PendingApprovalView) => Promise<void>) | null>(null);
  const safetyModeRef = useRef<OperatingMode>("hands_free_auto");

  const pushConversation = useCallback((role: "user" | "assistant", text: string) => {
    const clean = text.trim();
    if (!clean) return;
    setConversation((prev) => {
      const last = prev[prev.length - 1];
      if (last && last.role === role && last.text === clean) {
        return prev;
      }
      return [
        ...prev.slice(-19),
        {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          role,
          text: clean,
          timestampMs: Date.now(),
        },
      ];
    });
  }, []);

  const pushStreamEvent = useCallback(
    (kind: string, summary: string, tone: StreamFeedItem["tone"] = "neutral") => {
      const item: StreamFeedItem = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestampMs: Date.now(),
        kind,
        summary,
        tone,
      };
      setRecentEvents((prev) => [item, ...prev].slice(0, 24));
    },
    []
  );

  // Hash route listener
  useEffect(() => {
    const onHash = () => setWindowRoute(detectHashWindowRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  // OS prefers-color-scheme watcher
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

  // Enforce strict transparent root on #island and #approval routes
  useEffect(() => {
    const isTransparent = windowRoute === "island" || windowRoute === "approval";
    document.documentElement.classList.toggle("island-transparent", isTransparent);
    document.body.classList.toggle("island-transparent", isTransparent);
    return () => {
      document.documentElement.classList.remove("island-transparent");
      document.body.classList.remove("island-transparent");
    };
  }, [windowRoute]);

  const isLight = resolveIsLight(theme);
  const themeVars = useMemo(() => buildThemeCssVars(theme), [theme]);

  // Apply theme CSS vars, font family, dark class, and Vega/Maia/Nova style live to <html>
  useEffect(() => {
    applyThemeToDocument(theme);
  }, [theme, isLight]);

  // Sync persisted Small/Large Studio window size & Island preferences on initial Studio mount
  useEffect(() => {
    if (windowRoute !== "studio") return;
    void brokerClient.setStudioWindowMode(windowMode);
    if (theme.island) {
      void brokerClient.setIslandPreferences(theme.island);
    }
  }, [windowRoute]);

  // Listen for cross-window localStorage theme updates in browser preview
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === "symbiosis.studio.theme.v1") {
        setTheme(loadSavedThemeSpec());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  useEffect(() => {
    let unsubscribe = () => {};
    const unlisteners: (() => void)[] = [];
    let cancelled = false;

    if (windowRoute === "approval") {
      void (async () => {
        const pendingActive = await brokerClient.getActiveApproval();
        if (cancelled) return;
        if (pendingActive) setActiveApproval(pendingActive);

        if (isTauriRuntime()) {
          try {
            unlisteners.push(
              await listen<WireThemeSpec>("symbiosis:theme-updated", (event) => {
                setTheme((prev) =>
                  fromWireThemeSpec(event.payload, prev.secondaryHex, {
                    preset: prev.preset,
                    label: prev.label,
                    fontFamily: prev.fontFamily,
                    uiStyle: prev.uiStyle,
                    glassLevel: prev.glassLevel,
                    island: prev.island,
                    cardHex: prev.cardHex,
                    mutedHex: prev.mutedHex,
                  })
                );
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
            // ignore when event plugin unavailable
          }
        }
      })();

      return () => {
        cancelled = true;
        for (const unlisten of unlisteners) unlisten();
      };
    }

    const hydrateBrokerSnapshot = async () => {
      const [snapshot, accs, safety, voiceStatus, grounderStatus] = await Promise.all([
        brokerClient.connect(),
        brokerClient.listProviderAccounts(),
        brokerClient.getSafetySettings(),
        brokerClient.getVoiceStatus(),
        brokerClient.getGrounderStatus().catch(() => createDefaultGrounderStatus()),
      ]);
      if (cancelled) return;
      setGrounder(grounderStatus);
      setLiveBroker(snapshot.live);
      setBrokerConnectError(snapshot.connectError);
      const authoritativeSafetyMode = safety.mode ?? "hands_free_auto";
      safetyModeRef.current = authoritativeSafetyMode;
      setMode(mergeRuntimeModeWithSafety(snapshot.status.mode, authoritativeSafetyMode));
      setSurface(snapshot.status.surface);

      const hydratedListening = snapshot.live
        ? voiceStatus.listening
        : snapshot.status.voice.listening;
      setVoiceState({
        ...voiceStatus,
        listening: hydratedListening,
        trigger_mode: voiceStatus.trigger_mode ?? "hands_free_vad",
        talkback_enabled: voiceStatus.talkback_enabled !== false,
        voice_state:
          voiceStatus.voice_state ?? (hydratedListening ? "listening" : "idle"),
      });

      const initialBars =
        voiceStatus.waveform_bars && voiceStatus.waveform_bars.length > 0
          ? voiceStatus.waveform_bars
          : snapshot.status.dynamic_island.waveform_bars;
      setWaveformBars(initialBars);
      setStatusText(voiceStatus.status || snapshot.status.dynamic_island.status_text);

      // Hydrate real conversation from broker's latest final transcript & spoken reply if present
      const realHeard = voiceStatus.last_final_transcript ?? voiceStatus.last_transcript;
      if (realHeard) {
        pushConversation("user", realHeard);
      }
      const realReply =
        voiceStatus.last_assistant_reply ??
        voiceStatus.last_assistant_transcript ??
        voiceStatus.last_reply;
      if (realReply) {
        pushConversation("assistant", realReply);
      }

      setTheme((prev) => {
        const localSaved = loadSavedThemeSpec();
        if (!snapshot.live) return localSaved;
        return fromWireThemeSpec(snapshot.status.theme, prev.secondaryHex, {
          preset: localSaved.preset,
          label: localSaved.label,
          fontFamily: localSaved.fontFamily,
          uiStyle: localSaved.uiStyle,
          glassLevel: localSaved.glassLevel,
          island: localSaved.island,
          cardHex: localSaved.cardHex,
          mutedHex: localSaved.mutedHex,
        });
      });
      setProviders(snapshot.providers);
      setReplay(snapshot.replay);
      setWorkflows(snapshot.workflows);
      setApprovals(snapshot.approvals);
      setAccounts(accs);
      setSafetySettings(safety);

      pushStreamEvent(
        "connected",
        snapshot.live
          ? `Connected to local broker on 127.0.0.1:${snapshot.connection?.port ?? 47777}`
          : snapshot.connectError
            ? `Broker connection issue: ${snapshot.connectError}`
            : "Preview mode active",
        snapshot.connectError ? "danger" : "accent"
      );
    };

    void (async () => {
      await hydrateBrokerSnapshot();
      if (cancelled) return;

      if (isTauriRuntime()) {
        try {
          unlisteners.push(
            await listen<{ theme?: ThemeSpec; speakReplies?: boolean }>(
              "symbiosis:appearance-updated",
              (event) => {
                if (event.payload?.theme) {
                  setTheme(event.payload.theme);
                }
                if (typeof event.payload?.speakReplies === "boolean") {
                  setVoiceState((prev) => ({
                    ...prev,
                    talkback_enabled: event.payload.speakReplies,
                  }));
                }
              }
            )
          );
          unlisteners.push(
            await listen<WireThemeSpec>("symbiosis:theme-updated", (event) => {
              setTheme((prev) =>
                fromWireThemeSpec(event.payload, prev.secondaryHex, {
                  preset: prev.preset,
                  label: prev.label,
                  fontFamily: prev.fontFamily,
                  uiStyle: prev.uiStyle,
                  glassLevel: prev.glassLevel,
                  island: prev.island,
                  cardHex: prev.cardHex,
                  mutedHex: prev.mutedHex,
                })
              );
            })
          );
          unlisteners.push(
            await listen<{
              anchor: IslandPreferences["anchor"];
              auto_hide: boolean;
              edge_hover: boolean;
            }>("symbiosis:island-preferences-updated", (event) => {
              setTheme((prev) => ({
                ...prev,
                island: {
                  anchor: event.payload.anchor,
                  autoHide: event.payload.auto_hide,
                  edgeHover: event.payload.edge_hover,
                },
              }));
            })
          );
          unlisteners.push(
            await listen<{ in_edge_zone?: boolean; in_island_zone?: boolean }>(
              "symbiosis:island-edge-hover",
              (event) => {
                setIslandEdgeHovered(
                  Boolean(event.payload?.in_edge_zone || event.payload?.in_island_zone)
                );
              }
            )
          );
          unlisteners.push(
            await listen<boolean>("symbiosis:emergency-stop", () => {
              setMode("preempted");
              setLiveHearingText(null);
              setVoiceState((prev) => ({
                ...prev,
                listening: false,
                voice_state: "idle",
              }));
              setStatusText("Stopped");
            })
          );
          unlisteners.push(
            await listen<OperatingMode>("symbiosis:mode-changed", (event) => {
              const nextMode = mergeRuntimeModeWithSafety(event.payload, safetyModeRef.current);
              setMode(nextMode);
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
                setIslandSummonNonce((n) => n + 1);
                if (event.payload?.start_listening) {
                  setVoiceState((prev) => ({
                    ...prev,
                    listening: true,
                    voice_state: "listening",
                    voice_error: null,
                    last_transcript: null,
                    status: "Listening — speak now",
                  }));
                  setStatusText("Listening — speak now");
                }
              }
            )
          );
          unlisteners.push(
            await listen<boolean>("symbiosis:island-visibility", (event) => {
              const vis = Boolean(event.payload);
              setNativeIslandVisible(vis);
              if (vis) setIslandSummonNonce((n) => n + 1);
            })
          );
          unlisteners.push(
            await listen<ResolveApprovalResult>("symbiosis:approval-resolved", (event) => {
              setActiveApproval(null);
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
              safetyModeRef.current = event.payload.mode;
              setSafetySettings(event.payload);
              setMode(event.payload.mode);
            })
          );
          unlisteners.push(
            await listen<VoiceBridgeState>("symbiosis:voice-updated", (event) => {
              setVoiceState((prev) => ({
                ...prev,
                ...event.payload,
                talkback_enabled: event.payload.talkback_enabled !== false,
              }));
              if (event.payload.waveform_bars && event.payload.waveform_bars.length > 0) {
                setWaveformBars(event.payload.waveform_bars);
              }
              setStatusText(event.payload.status);
            })
          );
          unlisteners.push(
            await listen<ProviderAccountsReport>("symbiosis:account-changed", (event) => {
              setAccounts(event.payload);
            })
          );
        } catch {
          // ignore if event plugin unavailable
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
              last_final_transcript: evt.is_final ? evt.text : prev.last_final_transcript,
              status: evt.is_final ? `Heard: ${evt.text}` : `Hearing: ${evt.text}`,
            }));
            setStatusText(evt.is_final ? `Heard: ${evt.text}` : `Hearing: ${evt.text}`);
            if (evt.is_final) {
              setLiveHearingText(null);
              pushConversation("user", evt.text);
              void brokerClient.fetchReplay().then(setReplay);
            } else {
              setLiveHearingText(evt.text);
            }
            pushStreamEvent(
              evt.is_final ? "voice" : "hearing",
              `${evt.is_final ? "Heard" : "Hearing"}: "${evt.text}"`,
              "accent"
            );
          } else if (evt.stream_event === "assistant_transcript") {
            setVoiceState((prev) => ({
              ...prev,
              voice_state: "speaking",
              last_assistant_reply: evt.text,
              last_assistant_transcript: evt.text,
              status: `Speaking: ${evt.text}`,
            }));
            setStatusText(`Speaking: ${evt.text}`);
            if (evt.is_final) {
              pushConversation("assistant", evt.text);
            }
            pushStreamEvent("assistant", `Symbiosis: "${evt.text}"`, "accent");
          } else if (evt.stream_event === "voice_state") {
            if (evt.state !== "hearing") {
              setLiveHearingText(null);
            }
            setVoiceState((prev) => ({
              ...prev,
              voice_state: evt.state,
              voice_error: evt.error ?? (evt.state === "error" ? prev.voice_error : null),
              listening:
                evt.state === "listening" ||
                evt.state === "hearing" ||
                evt.state === "speaking" ||
                evt.state === "thinking" ||
                evt.state === "acting" ||
                evt.state === "reconnecting"
                  ? true
                  : evt.state === "idle" || evt.state === "error"
                    ? false
                    : prev.listening,
              status: evt.detail ?? (evt.error ? `Voice error: ${evt.error}` : prev.status),
            }));
            if (evt.detail) {
              setStatusText(evt.detail);
            } else if (evt.error) {
              setStatusText(`Voice error: ${evt.error}`);
            }
            if (evt.state === "error" && evt.error) {
              pushStreamEvent("voice", `Voice error: ${evt.error}`, "danger");
            }
          } else if (evt.stream_event === "island_updated") {
            setMode(mergeRuntimeModeWithSafety(evt.island.mode, safetyModeRef.current));
            setSurface(evt.island.surface);
            setVoiceState((prev) => ({
              ...prev,
              listening: evt.island.voice_active,
              voice_state:
                evt.island.speaking === true
                  ? "speaking"
                  : evt.island.voice_active && prev.voice_state === "idle"
                    ? "listening"
                    : prev.voice_state,
              last_assistant_reply:
                evt.island.assistant_text ?? prev.last_assistant_reply,
            }));
            setWaveformBars(evt.island.waveform_bars);
            setStatusText(evt.island.status_text);
            pushStreamEvent(
              "island",
              `${evt.island.mode} · ${evt.island.status_text}`,
              evt.island.mode === "preempted" ? "danger" : "accent"
            );
          } else if (evt.stream_event === "theme_updated") {
            setTheme((prev) =>
              fromWireThemeSpec(evt.theme, prev.secondaryHex, {
                preset: prev.preset,
                label: prev.label,
                fontFamily: prev.fontFamily,
                uiStyle: prev.uiStyle,
                glassLevel: prev.glassLevel,
                island: prev.island,
                cardHex: prev.cardHex,
                mutedHex: prev.mutedHex,
              })
            );
          } else if (evt.stream_event === "safety_policy_updated") {
            const uiMode = mapBrokerModeToUi(evt.safety.mode);
            safetyModeRef.current = uiMode;
            setMode(uiMode);
            setSafetySettings({
              mode: uiMode,
              confirm_outbound_messages: evt.safety.confirm_send,
              confirm_new_recipients: evt.safety.confirm_new_recipient,
              confirm_system_settings: evt.safety.confirm_system_settings,
              locked_protections: { delete: true, pay: true, shell: true, credentials: true },
            });
          } else if (evt.stream_event === "account_selected") {
            pushStreamEvent("account", `Active AI: ${evt.provider_name}`, "accent");
            void brokerClient.listProviderAccounts().then(setAccounts);
            void brokerClient.fetchProviders().then(setProviders);
          } else if (evt.stream_event === "safety_verdict") {
            pushStreamEvent(
              "safety",
              `${evt.action_id} (${evt.risk_tier}): ${evt.reasons[0] ?? "checked"}`,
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
                    pushStreamEvent("approval", `Approval requested: ${target.summary}`, "warn");
                    void openApprovalRef.current(target);
                  }
                }
              });
            }
            if (routed.preempted) {
              setMode("preempted");
              setLiveHearingText(null);
              setVoiceState((prev) => ({
                ...prev,
                listening: false,
                voice_state: "idle",
              }));
              setStatusText(`Stopped · ${routed.preempted.reason || "Emergency Stop"}`);
            }
            if (routed.modeChanged) {
              setMode(mergeRuntimeModeWithSafety(routed.modeChanged, safetyModeRef.current));
            }
          } else if (evt.stream_event === "connected") {
            setMode(mergeRuntimeModeWithSafety(evt.mode, safetyModeRef.current));
            setWaveformBars(evt.island.waveform_bars);
            setStatusText(evt.island.status_text);
          }
        },
        (connected) => {
          if (cancelled) return;
          setLiveBroker(connected);
          if (connected) {
            void hydrateBrokerSnapshot();
          } else {
            pushStreamEvent("disconnected", "Reconnecting to local broker…", "warn");
          }
        }
      );
    })();

    return () => {
      cancelled = true;
      unsubscribe();
      for (const unlisten of unlisteners) unlisten();
    };
  }, [windowRoute, pushConversation, pushStreamEvent]);

  const speakReplies = voiceState.talkback_enabled !== false;
  const isSpeaking = voiceState.voice_state === "speaking";

  const handleWindowModeChange = (next: StudioWindowMode) => {
    setWindowMode(next);
    try {
      window.localStorage.setItem(WINDOW_MODE_STORAGE_KEY, next);
    } catch {
      // ignore
    }
    void brokerClient.setStudioWindowMode(next);
  };

  const handleSetVoiceMode = async (
    engine: VoiceEngineMode,
    triggerMode?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ) => {
    const next = await brokerClient.setVoiceMode(engine, triggerMode, talkbackEnabled);
    setVoiceState((prev) => ({
      ...prev,
      ...next,
      talkback_enabled: next.talkback_enabled !== false,
    }));
    pushStreamEvent(
      "voice",
      `Voice set to ${engine} (${next.trigger_mode}, talk-back ${
        next.talkback_enabled !== false ? "on" : "muted"
      })`,
      "accent"
    );
  };

  const handleSpeakRepliesChange = (next: boolean) => {
    // Optimistically update UI & sync across Studio/Island, then persist to broker PUT /v1/voice/mode
    setVoiceState((prev) => ({ ...prev, talkback_enabled: next }));
    void brokerClient.syncAppearance({ theme, speakReplies: next });
    void handleSetVoiceMode(voiceState.voice_mode, voiceState.trigger_mode, next).catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      setVoiceState((prev) => ({ ...prev, talkback_enabled: !next, voice_error: msg }));
      pushStreamEvent("voice", `Talk-back toggle failed: ${msg}`, "danger");
    });
  };

  const handleThemeChange = (next: ThemeSpec) => {
    setTheme(next);
    void brokerClient.saveTheme(next);
    void brokerClient.syncAppearance({ theme: next, speakReplies });
  };

  const handleIslandPreferencesChange = (prefs: IslandPreferences) => {
    void brokerClient.setIslandPreferences(prefs);
  };

  const handleStartVoice = () => {
    void (async () => {
      setLiveHearingText(null);
      setVoiceState((prev) => ({
        ...prev,
        listening: true,
        voice_state: "listening",
        voice_error: null,
        last_transcript: null,
        status: "Listening — speak now",
      }));
      setStatusText("Listening — speak now");
      try {
        const next = await brokerClient.voiceStart(
          voiceState.voice_mode,
          voiceState.trigger_mode
        );
        setVoiceState((prev) => ({
          ...prev,
          ...next,
          last_transcript: null,
          talkback_enabled: next.talkback_enabled !== false,
        }));
        setStatusText(next.status);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setVoiceState((prev) => ({
          ...prev,
          listening: false,
          voice_state: "error",
          voice_error: msg,
          status: `Voice error: ${msg}`,
        }));
        setStatusText(`Voice error: ${msg}`);
        pushStreamEvent("voice", `Start voice failed: ${msg}`, "danger");
      }
    })();
  };

  const handleStopVoice = () => {
    void (async () => {
      setLiveHearingText(null);
      try {
        const next = await brokerClient.voiceStop();
        setVoiceState((prev) => ({
          ...prev,
          ...next,
          voice_state: next.voice_state ?? "idle",
          talkback_enabled: next.talkback_enabled !== false,
        }));
        setStatusText(next.status);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        setVoiceState((prev) => ({
          ...prev,
          listening: false,
          voice_state: "error",
          voice_error: msg,
        }));
        setStatusText(`Stop voice failed: ${msg}`);
        pushStreamEvent("voice", `Stop voice failed: ${msg}`, "danger");
      }
    })();
  };

  const handleToggleVoice = () => {
    if (voiceState.listening) {
      handleStopVoice();
    } else {
      handleStartVoice();
    }
  };

  const handleListVoiceDevices = async (): Promise<VoiceDevicesResponse> => {
    return brokerClient.listVoiceDevices();
  };

  const handleTestMicrophone = async (
    device?: string,
    durationMs?: number
  ): Promise<MicTestResponse> => {
    const res = await brokerClient.testMicrophone(device, durationMs);
    if (res.ok) {
      if (res.waveform_bars.length > 0) setWaveformBars(res.waveform_bars);
      setVoiceState((prev) => ({
        ...prev,
        mic_detected: true,
        mic_device: res.device_name,
        mic_status: res.message,
        voice_error: null,
      }));
      pushStreamEvent("mic", res.message, res.signal_detected ? "accent" : "warn");
    } else {
      pushStreamEvent("mic", res.error || res.message, "danger");
    }
    return res;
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
    pushStreamEvent("account", `Switched AI account to ${accountId}`, "accent");
  };

  const handleSelectLocalModel = async (
    backend: ProviderKind,
    baseUrl: string,
    model: string
  ) => {
    const res = await brokerClient.selectLocalModel(backend, baseUrl, model);
    setAccounts(res.accounts);
    setProviders(res.providers);
    pushStreamEvent("account", `Switched to local model ${backend} (${model})`, "accent");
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
      const [nextProviders, nextGrounder] = await Promise.all([
        brokerClient.fetchProviders(),
        brokerClient.getGrounderStatus(),
      ]);
      setProviders(nextProviders);
      setGrounder(nextGrounder);
    } catch {
      // keep existing providers if transient refresh fails
    }
    return resp;
  };

  const handleUpdateGrounder = async (patch: UpdateGrounderRequest) => {
    const next = await brokerClient.updateGrounderConfig(patch);
    setGrounder(next);
    pushStreamEvent(
      "grounder",
      `Click Precision set to ${next.config.backend} (${next.status_badge})`,
      "accent"
    );
  };

  const handleRefreshGrounder = async () => {
    const next = await brokerClient.getGrounderStatus();
    setGrounder(next);
  };

  const handleTestGrounder = async (target?: string): Promise<GrounderTestResponse> => {
    const res = await brokerClient.testGrounder(target);
    pushStreamEvent(
      "grounder",
      res.message,
      res.ok ? "accent" : "warn"
    );
    return res;
  };

  const handleUpdateSafetySettings = async (patch: SafetySettingsPatch) => {
    const updated = await brokerClient.updateSafetySettings(patch);
    safetyModeRef.current = updated.mode;
    setSafetySettings(updated);
    setMode(updated.mode);
  };

  const handleModeChange = (nextMode: OperatingMode) => {
    const prevMode = mode;
    const prevSafetyMode = safetyModeRef.current;
    safetyModeRef.current = nextMode;
    setMode(nextMode);
    setSafetySettings((prev) => ({ ...prev, mode: nextMode }));
    void handleUpdateSafetySettings({ mode: nextMode }).catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      safetyModeRef.current = prevSafetyMode;
      setMode(prevMode);
      setSafetySettings((prev) => ({ ...prev, mode: prevSafetyMode }));
      setStatusText(msg);
      pushStreamEvent("safety", `Mode switch failed: ${msg}`, "danger");
    });
  };

  const handleTriggerTestApproval = async (category: ApprovalCategory) => {
    const challenge = await brokerClient.triggerTestApproval(category);
    if (!isTauriRuntime()) {
      setActiveApproval(challenge);
    }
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
    pushConversation("user", text);
    setVoiceState((prev) => ({ ...prev, last_transcript: text }));
    const res = await brokerClient.submitCommand(text, targetApp, surface);
    const replyText = res.reply || res.verdict;
    setStatusText(replyText);
    setVoiceState((prev) => ({ ...prev, last_assistant_reply: replyText }));
    pushConversation("assistant", replyText);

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

  const handleRunWorkflow = async (wf: WorkflowDefinition) => {
    await handleSubmitCommand(wf.voice_trigger || wf.name);
  };

  const handleEmergencyStop = () => {
    void (async () => {
      const res = await brokerClient.emergencyStop();
      setMode(res.mode);
      setLiveHearingText(null);
      setVoiceState((prev) => ({
        ...prev,
        listening: false,
        voice_state: "idle",
      }));
      setStatusText("Stopped");
      pushStreamEvent("stop", "Emergency stop triggered", "danger");
    })();
  };

  const handleToggleIsland = () => {
    void (async () => {
      if (isTauriRuntime()) {
        const nextVisible = await brokerClient.toggleNativeIsland();
        if (nextVisible !== null) {
          setNativeIslandVisible(nextVisible);
        }
      } else {
        setNativeIslandVisible((v) => !v);
      }
    })();
  };

  const activeAccountLabel = useMemo(() => {
    const active = accounts.accounts.find((a) => a.active);
    if (active) return active.id === "gemini_live" ? "Gemini Live" : active.name;
    const planner = providers.providers.find(
      (p) => p.profile.kind === providers.active_planner
    );
    return planner?.profile.display_name ?? "Antigravity";
  }, [accounts, providers]);

  const liveStepText = useMemo(() => {
    if (voiceState.voice_state === "acting" || voiceState.voice_state === "thinking") {
      return statusText && statusText !== "Click mic or press Alt+Space to talk"
        ? statusText
        : null;
    }
    return null;
  }, [voiceState.voice_state, statusText]);

  const micLabel = useMemo(() => {
    if (voiceState.mic_device) return voiceState.mic_device;
    if (voiceState.mic_detected === false) return "No mic detected";
    return "Default Mic";
  }, [voiceState]);

  const islandPrefs = theme.island ?? DEFAULT_ISLAND_PREFERENCES;
  const firstPending = approvals.pending[0] ?? null;

  // Isolated #approval route
  if (windowRoute === "approval") {
    return (
      <div style={themeVars} className="bg-transparent">
        <ApprovalPopupWindow
          challenge={activeApproval}
          onResolve={handleResolveApproval}
          framelessWindow
        />
      </div>
    );
  }

  // True Borderless Liquid-Drop Dynamic Island (#island route)
  if (windowRoute === "island") {
    return (
      <div style={themeVars} className="bg-transparent">
        <DynamicIslandWindow
          mode={mode}
          onModeChange={handleModeChange}
          voiceListening={voiceState.listening}
          voicePipelineState={voiceState.voice_state}
          voiceError={voiceState.voice_error}
          isSpeaking={isSpeaking}
          lastAssistantReply={voiceState.last_assistant_reply}
          onToggleVoice={handleToggleVoice}
          onStartVoice={handleStartVoice}
          onStopVoice={handleStopVoice}
          voiceMode={voiceState.voice_mode}
          onVoiceModeChange={(next) => {
            void handleSetVoiceMode(next, voiceState.trigger_mode, speakReplies);
          }}
          surface={surface}
          waveformBars={waveformBars}
          statusText={statusText}
          lastTranscript={voiceState.last_transcript}
          pendingApprovalCount={approvals.pending.length}
          pendingApprovalSummary={firstPending?.summary ?? null}
          onOpenApprovalPopup={() => {
            if (firstPending) void handleOpenPendingApproval(firstPending);
          }}
          onDenyQuickConfirm={handleEmergencyStop}
          onEmergencyStop={handleEmergencyStop}
          onOpenStudio={() => {
            void brokerClient.showStudioWindow();
          }}
          onSetClickThrough={(ignore) => {
            void brokerClient.setIslandClickThrough(ignore);
          }}
          anchor={islandPrefs.anchor}
          autoHide={islandPrefs.autoHide}
          edgeHover={islandPrefs.edgeHover}
          edgeHovered={islandEdgeHovered}
          summonNonce={islandSummonNonce}
          liveBroker={liveBroker}
          framelessWindow
          windowVisible={nativeIslandVisible}
          isLight={isLight}
        />
      </div>
    );
  }

  // Main Studio Window (#studio route): Small Mode <-> Large Mode
  return (
    <div style={themeVars} className="min-h-screen w-full bg-background text-foreground">
      {windowMode === "small" ? (
        <SmallModeView
          mode={mode}
          onModeChange={handleModeChange}
          voiceListening={voiceState.listening}
          voicePipelineState={voiceState.voice_state}
          voiceError={voiceState.voice_error}
          liveHearingText={liveHearingText}
          liveStepText={liveStepText}
          isSpeaking={isSpeaking}
          speakReplies={speakReplies}
          onSpeakRepliesChange={handleSpeakRepliesChange}
          onToggleVoice={handleToggleVoice}
          onEmergencyStop={handleEmergencyStop}
          waveformBars={waveformBars}
          conversation={conversation}
          onSubmitCommand={handleSubmitCommand}
          pendingApprovalCount={approvals.pending.length}
          onOpenPendingApproval={() => {
            if (firstPending) void handleOpenPendingApproval(firstPending);
          }}
          nativeIslandVisible={nativeIslandVisible}
          onToggleIsland={handleToggleIsland}
          onExpandLargeMode={() => handleWindowModeChange("large")}
          onOpenSettings={() => {
            setActiveTab("settings");
            handleWindowModeChange("large");
          }}
          activeAccountLabel={activeAccountLabel}
          micLabel={micLabel}
          liveBroker={liveBroker}
          statusBannerError={brokerConnectError}
        />
      ) : (
        <LargeModeView
          activeTab={activeTab}
          onTabChange={setActiveTab}
          settingsSubTab={settingsSubTab}
          onSettingsSubTabChange={setSettingsSubTab}
          mode={mode}
          onModeChange={handleModeChange}
          voiceState={voiceState}
          liveHearingText={liveHearingText}
          liveStepText={liveStepText}
          isSpeaking={isSpeaking}
          speakReplies={speakReplies}
          onSpeakRepliesChange={handleSpeakRepliesChange}
          onToggleVoice={handleToggleVoice}
          onSetVoiceMode={handleSetVoiceMode}
          onListVoiceDevices={handleListVoiceDevices}
          onTestMicrophone={handleTestMicrophone}
          onEmergencyStop={handleEmergencyStop}
          waveformBars={waveformBars}
          conversation={conversation}
          onSubmitCommand={handleSubmitCommand}
          pendingApprovalCount={approvals.pending.length}
          onOpenPendingApproval={() => {
            if (firstPending) void handleOpenPendingApproval(firstPending);
          }}
          nativeIslandVisible={nativeIslandVisible}
          onToggleIsland={handleToggleIsland}
          onSwitchSmallMode={() => handleWindowModeChange("small")}
          activeAccountLabel={activeAccountLabel}
          micLabel={micLabel}
          liveBroker={liveBroker}
          statusBannerError={brokerConnectError}
          theme={theme}
          onThemeChange={handleThemeChange}
          onIslandPreferencesChange={handleIslandPreferencesChange}
          replay={replay}
          workflows={workflows}
          onCreateWorkflow={handleCreateWorkflow}
          onRunWorkflow={handleRunWorkflow}
          accounts={accounts}
          providers={providers}
          savedSecrets={savedSecrets}
          grounder={grounder}
          onSelectAccount={handleSelectAccount}
          onRefreshAccounts={handleRefreshAccounts}
          onSaveSecret={handleSaveSecret}
          onSelectLocalModel={handleSelectLocalModel}
          onSaveProviders={handleSaveProviders}
          onUpdateGrounder={handleUpdateGrounder}
          onTestGrounder={handleTestGrounder}
          onRefreshGrounder={handleRefreshGrounder}
          safety={safetySettings}
          onUpdateSafety={handleUpdateSafetySettings}
          onTriggerTestApproval={handleTriggerTestApproval}
          recentEvents={recentEvents}
        />
      )}

      {/* Standalone Browser Preview Dynamic Island Floating Overlay */}
      {!isTauriRuntime() && nativeIslandVisible && (
        <div className="fixed inset-x-0 top-0 z-40 pointer-events-none flex justify-center">
          <div className="pointer-events-auto">
            <DynamicIslandWindow
              mode={mode}
              onModeChange={handleModeChange}
              voiceListening={voiceState.listening}
              voicePipelineState={voiceState.voice_state}
              voiceError={voiceState.voice_error}
              isSpeaking={isSpeaking}
              lastAssistantReply={voiceState.last_assistant_reply}
              onToggleVoice={handleToggleVoice}
              onStartVoice={handleStartVoice}
              onStopVoice={handleStopVoice}
              surface={surface}
              waveformBars={waveformBars}
              statusText={statusText}
              lastTranscript={voiceState.last_transcript}
              pendingApprovalCount={approvals.pending.length}
              pendingApprovalSummary={firstPending?.summary ?? null}
              onOpenApprovalPopup={() => {
                if (firstPending) void handleOpenPendingApproval(firstPending);
              }}
              onDenyQuickConfirm={handleEmergencyStop}
              onEmergencyStop={handleEmergencyStop}
              onOpenStudio={() => setNativeIslandVisible(false)}
              anchor={islandPrefs.anchor}
              autoHide={false}
              edgeHover={false}
              liveBroker={liveBroker}
              framelessWindow={false}
              isLight={isLight}
            />
          </div>
        </div>
      )}

      {/* Standalone Browser Preview Approval Popup Overlay */}
      {!isTauriRuntime() && activeApproval && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 backdrop-blur-xs p-4">
          <ApprovalPopupWindow
            challenge={activeApproval}
            onResolve={handleResolveApproval}
            framelessWindow={false}
          />
        </div>
      )}
    </div>
  );
}
