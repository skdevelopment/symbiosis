import { useEffect, useMemo, useState } from "react";
import { Layers, LayoutDashboard, PauseCircle, Radio, ShieldCheck } from "lucide-react";
import { FloatingIslandPreview } from "./components/FloatingIslandPreview";
import { StudioConsole } from "./components/StudioConsole";
import { brokerClient } from "./lib/brokerClient";
import { buildThemeCssVars, fromWireThemeSpec, presetById, resolveIsLight } from "./theme";
import type {
  CapabilitiesView,
  CreateWorkflowRequest,
  ExecutionSurface,
  OperatingMode,
  PendingApprovalsResponse,
  ProvidersResponse,
  ReplayResponse,
  SessionSpend,
  StudioTab,
  ThemeSpec,
  UpdateProvidersRequest,
  WorkflowDefinition,
} from "./types";

export function App() {
  const [viewMode, setViewMode] = useState<"studio" | "island">("studio");
  const [activeTab, setActiveTab] = useState<StudioTab>("overview");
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

  useEffect(() => {
    let unsubscribe = () => {};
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
      setTheme(fromWireThemeSpec(snapshot.status.theme));
      setCapabilities(snapshot.status.capabilities);
      setSpend(snapshot.status.spend);
      setProviders(snapshot.providers);
      setReplay(snapshot.replay);
      setWorkflows(snapshot.workflows);
      setApprovals(snapshot.approvals);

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
        } else if (evt.stream_event === "theme_updated") {
          setTheme(fromWireThemeSpec(evt.theme));
        } else if (evt.stream_event === "connected") {
          setMode(evt.mode);
          setTheme(fromWireThemeSpec(evt.theme));
          setWaveformBars(evt.island.waveform_bars);
          setStatusText(evt.island.status_text);
        }
      });
    })();

    return () => {
      cancelled = true;
      unsubscribe();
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

  const handleSubmitCommand = async (text: string, targetApp?: string) => {
    const res = await brokerClient.submitCommand(text, targetApp, surface);
    setStatusText(res.verdict);
    const [nextReplay, nextApprovals] = await Promise.all([
      brokerClient.fetchReplay(),
      brokerClient.fetchPendingApprovals(),
    ]);
    setReplay(nextReplay);
    setApprovals(nextApprovals);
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
      const nextReplay = await brokerClient.fetchReplay();
      setReplay(nextReplay);
    })();
  };

  const backdropGradient = isLight
    ? `radial-gradient(circle at 18% 12%, rgba(var(--lg-accent-rgb), 0.22), transparent 44%), radial-gradient(circle at 84% 80%, rgba(var(--lg-accent-rgb), 0.14), transparent 48%), linear-gradient(160deg, #f1f5f9 0%, #e2e8f0 100%)`
    : `radial-gradient(circle at 18% 10%, rgba(var(--lg-accent-rgb), 0.20), transparent 42%), radial-gradient(circle at 82% 86%, rgba(var(--lg-accent-rgb), 0.12), transparent 46%), linear-gradient(165deg, #05070d 0%, #0b101b 100%)`;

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
            theme={theme}
            onThemeChange={handleThemeChange}
            themeSyncedLive={liveBroker}
            onSaveProviders={handleSaveProviders}
            onCreateWorkflow={handleCreateWorkflow}
            onTriggerWorkflow={handleTriggerWorkflow}
            onEmergencyStop={handleEmergencyStop}
            isLight={isLight}
          />
        ) : (
          <FloatingIslandPreview
            mode={mode}
            onModeChange={setMode}
            voiceListening={voiceListening}
            onToggleVoice={() => setVoiceListening((v) => !v)}
            surface={surface}
            waveformBars={waveformBars}
            statusText={statusText}
            onEmergencyStop={handleEmergencyStop}
            onSubmitCommand={(text) => handleSubmitCommand(text)}
            isLight={isLight}
          />
        )}
      </main>
    </div>
  );
}
