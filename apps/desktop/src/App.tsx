import { useEffect, useMemo, useState } from "react";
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
import { DynamicIslandWindow } from "./components/DynamicIslandWindow";
import { FloatingIslandPreview } from "./components/FloatingIslandPreview";
import { LiveCommandPanel, type StreamFeedItem } from "./components/LiveCommandPanel";
import { OnboardingWizard, loadOnboardingState } from "./components/OnboardingWizard";
import { StudioConsole } from "./components/StudioConsole";
import { brokerClient, isTauriRuntime } from "./lib/brokerClient";
import { buildThemeCssVars, fromWireThemeSpec, presetById, resolveIsLight } from "./theme";
import type {
  CapabilitiesView,
  CreateWorkflowRequest,
  ExecutionSurface,
  OnboardingState,
  OperatingMode,
  PendingApprovalsResponse,
  ProvidersResponse,
  ReplayResponse,
  SessionCommandResponse,
  SessionSpend,
  StudioTab,
  ThemeSpec,
  UpdateProvidersRequest,
  WireThemeSpec,
  WorkflowDefinition,
} from "./types";

function detectHashWindowRoute(): "studio" | "island" {
  if (typeof window === "undefined") return "studio";
  return window.location.hash.toLowerCase().startsWith("#island") ? "island" : "studio";
}

export function App() {
  const [windowRoute, setWindowRoute] = useState<"studio" | "island">(detectHashWindowRoute);
  const [viewMode, setViewMode] = useState<"studio" | "island">("studio");
  const [nativeIslandVisible, setNativeIslandVisible] = useState(false);
  const [activeTab, setActiveTab] = useState<StudioTab>("overview");
  const [onboardingState, setOnboardingState] = useState<OnboardingState>(() =>
    loadOnboardingState()
  );
  const [onboardingOpen, setOnboardingOpen] = useState<boolean>(
    () => detectHashWindowRoute() === "studio" && !loadOnboardingState().completed
  );
  const [mode, setMode] = useState<OperatingMode>("confirm_risky");
  const [surface, setSurface] = useState<ExecutionSurface>("foreground_primary");
  const [voiceListening, setVoiceListening] = useState(true);
  const [waveformBars, setWaveformBars] = useState<number[]>([18, 42, 74, 56, 30, 62, 48, 22]);
  const [statusText, setStatusText] = useState("Ready · Foreground Voice");
  const [theme, setTheme] = useState<ThemeSpec>(() => presetById("obsidian_glass"));
  const [liveBroker, setLiveBroker] = useState(false);
  const [brokerPort, setBrokerPort] = useState<number | null>(null);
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
  const [approvals, setApprovals] = useState<PendingApprovalsResponse>({
    pending: [],
    api_approval_supported: false,
    security_notice:
      "Approvals are structurally read-only over HTTP/API and require physical confirmation in isolated symbiosis-approval.",
  });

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

  useEffect(() => {
    if (windowRoute === "island") {
      document.body.classList.add("island-transparent");
    } else {
      document.body.classList.remove("island-transparent");
    }
    return () => document.body.classList.remove("island-transparent");
  }, [windowRoute]);

  useEffect(() => {
    let unsubscribe = () => {};
    let unlistenTheme: (() => void) | null = null;
    let unlistenStop: (() => void) | null = null;
    let unlistenMode: (() => void) | null = null;
    let unlistenSummon: (() => void) | null = null;
    let unlistenVisibility: (() => void) | null = null;
    let cancelled = false;

    void (async () => {
      const snapshot = await brokerClient.connect();
      if (cancelled) return;
      setLiveBroker(snapshot.live);
      setBrokerPort(snapshot.connection?.port ?? null);
      setMode(snapshot.status.mode);
      setSurface(snapshot.status.surface);
      setVoiceListening(snapshot.status.voice.listening);
      setWaveformBars(snapshot.status.dynamic_island.waveform_bars);
      setStatusText(snapshot.status.dynamic_island.status_text);
      setTheme((prev) => fromWireThemeSpec(snapshot.status.theme, prev.secondaryHex));
      setCapabilities(snapshot.status.capabilities);
      setSpend(snapshot.status.spend);
      setProviders(snapshot.providers);
      setReplay(snapshot.replay);
      setWorkflows(snapshot.workflows);
      setApprovals(snapshot.approvals);
      pushStreamEvent(
        "connected",
        snapshot.live
          ? `Connected to loopback broker on 127.0.0.1:${snapshot.connection?.port ?? 47777}`
          : "Standalone Liquid Glass preview stream active",
        "accent"
      );

      if (isTauriRuntime()) {
        try {
          unlistenTheme = await listen<WireThemeSpec>("symbiosis:theme-updated", (event) => {
            setTheme((prev) => fromWireThemeSpec(event.payload, prev.secondaryHex));
          });
          unlistenStop = await listen<boolean>("symbiosis:emergency-stop", () => {
            setMode("preempted");
            setVoiceListening(false);
            setStatusText("Preempted · Emergency Stop");
          });
          unlistenMode = await listen<OperatingMode>("symbiosis:mode-changed", (event) => {
            setMode(event.payload);
            setStatusText(`Mode switched to ${event.payload.replace("_", " ")}`);
          });
          unlistenSummon = await listen<{ start_listening?: boolean }>(
            "symbiosis:island-summon",
            (event) => {
              if (event.payload?.start_listening) {
                setVoiceListening(true);
                setStatusText("Listening · Summoned via Alt+Space");
              }
            }
          );
          unlistenVisibility = await listen<boolean>(
            "symbiosis:island-visibility",
            (event) => {
              setNativeIslandVisible(Boolean(event.payload));
            }
          );
        } catch {
          // ignore if Tauri event plugin is unavailable
        }
      }

      unsubscribe = brokerClient.subscribeEvents((evt) => {
        if (evt.stream_event === "waveform") {
          setWaveformBars(evt.levels);
          setVoiceListening(evt.voice_active);
        } else if (evt.stream_event === "island_updated") {
          setMode(evt.island.mode);
          setSurface(evt.island.surface);
          setVoiceListening(evt.island.voice_active);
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
        } else if (evt.stream_event === "safety_verdict") {
          pushStreamEvent(
            "safety",
            `${evt.action_id} (${evt.risk_tier}): ${evt.reasons[0] ?? "evaluated"}`,
            !evt.allowed ? "danger" : evt.requires_human_approval ? "warn" : "accent"
          );
        } else if (evt.stream_event === "connected") {
          setMode(evt.mode);
          setTheme((prev) => fromWireThemeSpec(evt.theme, prev.secondaryHex));
          setWaveformBars(evt.island.waveform_bars);
          setStatusText(evt.island.status_text);
        }
      });
    })();

    return () => {
      cancelled = true;
      unsubscribe();
      if (unlistenTheme) unlistenTheme();
      if (unlistenStop) unlistenStop();
      if (unlistenMode) unlistenMode();
      if (unlistenSummon) unlistenSummon();
      if (unlistenVisibility) unlistenVisibility();
    };
  }, []);

  const isLight = resolveIsLight(theme);
  const themeVars = useMemo(() => buildThemeCssVars(theme), [theme]);

  const handleThemeChange = (next: ThemeSpec) => {
    setTheme(next);
    void brokerClient.saveTheme(next);
  };

  const handleSaveProviders = async (update: UpdateProvidersRequest) => {
    const saved = await brokerClient.saveProviders(update);
    setProviders(saved);
  };

  const handleCreateWorkflow = async (req: CreateWorkflowRequest) => {
    const created = await brokerClient.createWorkflow(req);
    setWorkflows((prev) => [...prev, created]);
  };

  const handleSubmitCommand = async (
    text: string,
    targetApp?: string
  ): Promise<SessionCommandResponse> => {
    const res = await brokerClient.submitCommand(text, targetApp, surface);
    setStatusText(res.verdict);
    const [nextReplay, nextApprovals] = await Promise.all([
      brokerClient.fetchReplay(),
      brokerClient.fetchPendingApprovals(),
    ]);
    setReplay(nextReplay);
    setApprovals(nextApprovals);
    return res;
  };

  const handleTriggerWorkflow = async (wf: WorkflowDefinition) => {
    await handleSubmitCommand(`Run workflow "${wf.name}": ${wf.voice_trigger}`, wf.name);
  };

  const handleEmergencyStop = () => {
    void (async () => {
      const stop = await brokerClient.emergencyStop();
      setMode(stop.mode);
      setVoiceListening(false);
      setStatusText(`Preempted · Emergency Stop (${stop.latency_us}µs)`);
      pushStreamEvent("stop", `Emergency stop triggered (${stop.latency_us}µs)`, "danger");
      const nextReplay = await brokerClient.fetchReplay();
      setReplay(nextReplay);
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
    void handleSaveProviders({
      active_planner: result.plannerKind,
      active_decider: result.deciderTier,
      cli_bridge_enabled: result.cliBridgeOptIn,
    });
    pushStreamEvent(
      "onboarding",
      `Configured ${result.plannerKind} + ${result.deciderTier} (${result.operatingMode})`,
      "accent"
    );
  };

  // Dedicated second Tauri window route (`index.html#island`): transparent always-on-top Liquid Glass pill.
  if (windowRoute === "island") {
    return (
      <div style={themeVars} className={isLight ? "text-slate-900" : "text-zinc-100"}>
        <DynamicIslandWindow
          mode={mode}
          onModeChange={setMode}
          voiceListening={voiceListening}
          onToggleVoice={() => setVoiceListening((v) => !v)}
          surface={surface}
          waveformBars={waveformBars}
          statusText={statusText}
          pendingApprovalCount={approvals.pending.length}
          onSubmitCommand={async (text) => handleSubmitCommand(text)}
          onEmergencyStop={handleEmergencyStop}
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
      style={{ ...themeVars, backgroundImage: backdropGradient }}
      className={`min-h-screen transition-colors duration-300 ${
        isLight ? "text-slate-900" : "text-zinc-100"
      }`}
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
              <ShieldCheck className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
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
                    color: liveBroker ? "var(--lg-accent)" : undefined,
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
                        color: "var(--lg-accent)",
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
                        color: "var(--lg-accent)",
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
              <Sparkles className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
              Setup
            </button>

            {isTauriRuntime() && (
              <button
                type="button"
                onClick={() => void handleToggleNativeIsland()}
                className="flex items-center gap-1 rounded-full border border-current/15 px-3 py-1.5 text-xs font-medium transition hover:border-[var(--lg-accent)]"
                style={nativeIslandVisible ? { color: "var(--lg-accent)" } : undefined}
              >
                <ExternalLink className="h-3.5 w-3.5" />
                {nativeIslandVisible ? "Hide Island HUD" : "Pop Out Island"}
              </button>
            )}

            <button
              type="button"
              onClick={handleEmergencyStop}
              className="flex items-center gap-1 rounded-full bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-400 hover:bg-rose-500/25 transition"
            >
              <PauseCircle className="h-3.5 w-3.5" />
              Stop
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6">
        {viewMode === "studio" ? (
          <StudioConsole
            activeTab={activeTab}
            onSelectTab={setActiveTab}
            mode={mode}
            onModeChange={setMode}
            surface={surface}
            onSurfaceChange={setSurface}
            voiceListening={voiceListening}
            onToggleVoice={() => setVoiceListening((v) => !v)}
            waveformBars={waveformBars}
            statusText={statusText}
            capabilities={capabilities}
            spend={spend}
            replay={replay}
            workflows={workflows}
            providers={providers}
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
              onModeChange={setMode}
              voiceListening={voiceListening}
              onToggleVoice={() => setVoiceListening((v) => !v)}
              surface={surface}
              waveformBars={waveformBars}
              statusText={statusText}
              pendingApprovalCount={approvals.pending.length}
              onSubmitCommand={async (text) => handleSubmitCommand(text)}
              onEmergencyStop={handleEmergencyStop}
              framelessWindow={false}
              isLight={isLight}
            />
            <FloatingIslandPreview
              mode={mode}
              onModeChange={setMode}
              voiceListening={voiceListening}
              onToggleVoice={() => setVoiceListening((v) => !v)}
              surface={surface}
              waveformBars={waveformBars}
              statusText={statusText}
              onEmergencyStop={handleEmergencyStop}
              onSubmitCommand={async (text) => {
                await handleSubmitCommand(text);
              }}
              isLight={isLight}
            />
            <div className="mx-auto max-w-4xl">
              <LiveCommandPanel
                mode={mode}
                onModeChange={setMode}
                voiceListening={voiceListening}
                onToggleVoice={() => setVoiceListening((v) => !v)}
                waveformBars={waveformBars}
                statusText={statusText}
                liveBroker={liveBroker}
                recentEvents={recentEvents}
                onSubmitCommand={handleSubmitCommand}
                onEmergencyStop={handleEmergencyStop}
                isLight={isLight}
              />
            </div>
          </div>
        )}
      </main>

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
