import {
  Activity,
  Cpu,
  Mic,
  Shield,
  Terminal,
  CheckCircle2,
  Lock,
  Film,
  Workflow,
  Palette,
  MousePointer2,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import type {
  CapabilitiesView,
  CreateWorkflowRequest,
  DoctorDiagnostics,
  ExecutionSurface,
  OperatingMode,
  PendingApprovalsResponse,
  ProvidersResponse,
  ReplayResponse,
  SessionCommandResponse,
  SessionSpend,
  StudioTab,
  ThemeSpec,
  UpdateProvidersRequest,
  WorkflowDefinition,
} from "../types";
import { AppearancePanel } from "./AppearancePanel";
import { DiagnosticsPanel } from "./DiagnosticsPanel";
import { LiveCommandPanel, type StreamFeedItem } from "./LiveCommandPanel";
import { ProvidersPanel } from "./ProvidersPanel";
import { ReplayPanel } from "./ReplayPanel";
import { WorkflowsPanel } from "./WorkflowsPanel";

interface StudioConsoleProps {
  activeTab: StudioTab;
  onSelectTab: (tab: StudioTab) => void;
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  surface: ExecutionSurface;
  onSurfaceChange: (surface: ExecutionSurface) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  waveformBars: number[];
  statusText: string;
  capabilities: CapabilitiesView | null;
  spend: SessionSpend | null;
  replay: ReplayResponse;
  workflows: WorkflowDefinition[];
  providers: ProvidersResponse;
  approvals: PendingApprovalsResponse;
  recentEvents: StreamFeedItem[];
  theme: ThemeSpec;
  onThemeChange: (next: ThemeSpec) => void;
  themeSyncedLive: boolean;
  onSaveProviders: (update: UpdateProvidersRequest) => Promise<void>;
  onCreateWorkflow: (req: CreateWorkflowRequest) => Promise<void>;
  onTriggerWorkflow: (wf: WorkflowDefinition) => Promise<void>;
  onSubmitCommand: (text: string, targetApp?: string) => Promise<SessionCommandResponse>;
  onEmergencyStop: () => void;
  onRefreshDiagnostics: () => Promise<DoctorDiagnostics>;
  onOpenOnboarding: () => void;
  isLight: boolean;
}

const NAV_ITEMS: { id: StudioTab; label: string; icon: typeof Activity }[] = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "replay", label: "Replay Studio", icon: Film },
  { id: "workflows", label: "Workflows", icon: Workflow },
  { id: "providers", label: "Providers & Deciders", icon: Cpu },
  { id: "voice", label: "Voice & Audio", icon: Mic },
  { id: "safety", label: "Safety & Approvals", icon: Shield },
  { id: "appearance", label: "Appearance", icon: Palette },
  { id: "mcp", label: "Diagnostics & MCP", icon: Terminal },
];

export function StudioConsole({
  activeTab,
  onSelectTab,
  mode,
  onModeChange,
  surface,
  onSurfaceChange,
  voiceListening,
  onToggleVoice,
  waveformBars,
  statusText,
  capabilities,
  spend,
  replay,
  workflows,
  providers,
  approvals,
  recentEvents,
  theme,
  onThemeChange,
  themeSyncedLive,
  onSaveProviders,
  onCreateWorkflow,
  onTriggerWorkflow,
  onSubmitCommand,
  onEmergencyStop,
  onRefreshDiagnostics,
  onOpenOnboarding,
  isLight,
}: StudioConsoleProps) {
  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-[232px_1fr]">
      {/* Liquid Glass Sidebar */}
      <nav className="lg-glass flex flex-row gap-1 overflow-x-auto rounded-2xl p-2 lg:flex-col h-fit">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onSelectTab(id)}
              className="flex items-center justify-between gap-2.5 rounded-xl px-3 py-2 text-sm font-medium transition whitespace-nowrap"
              style={
                active
                  ? {
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                      color: "var(--lg-accent)",
                    }
                  : undefined
              }
            >
              <span className="flex items-center gap-2.5">
                <Icon
                  className="h-4 w-4 shrink-0"
                  style={{ color: active ? "var(--lg-accent)" : undefined }}
                />
                <span>{label}</span>
              </span>
              {id === "safety" && approvals.pending.length > 0 && (
                <span className="rounded-full bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-400">
                  {approvals.pending.length}
                </span>
              )}
            </button>
          );
        })}

        <div className="hidden lg:block my-1 border-t border-current/10" />
        <button
          type="button"
          onClick={onOpenOnboarding}
          className="flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium opacity-80 transition hover:opacity-100 whitespace-nowrap"
        >
          <Sparkles className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--lg-accent)" }} />
          <span>Setup Wizard</span>
        </button>
      </nav>

      {/* Main Liquid Glass Content Surface */}
      <section className="lg-glass rounded-2xl p-6 sm:p-7">
        {activeTab === "overview" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h2 className="text-lg font-semibold tracking-tight">
                  Foreground Voice-First Runtime
                </h2>
                <p className={`text-sm ${muted}`}>
                  Full hands-free desktop control is the #1 primary surface across macOS, Windows,
                  and Linux, paired with best-effort background acting and always-on{" "}
                  <code>&lt;5 ms</code> preemption.
                </p>
              </div>
              <div className="flex items-center gap-1.5 rounded-full border border-current/10 p-1 text-xs">
                <button
                  type="button"
                  onClick={() => onSurfaceChange("foreground_primary")}
                  className="rounded-full px-3 py-1 font-medium transition"
                  style={
                    surface === "foreground_primary"
                      ? {
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                          color: "var(--lg-accent)",
                        }
                      : undefined
                  }
                >
                  Foreground Primary
                </button>
                <button
                  type="button"
                  onClick={() => onSurfaceChange("background_best_effort")}
                  className="rounded-full px-3 py-1 font-medium transition"
                  style={
                    surface === "background_best_effort"
                      ? {
                          backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                          color: "var(--lg-accent)",
                        }
                      : undefined
                  }
                >
                  BG Bonus Eligible
                </button>
              </div>
            </div>

            <LiveCommandPanel
              mode={mode}
              onModeChange={onModeChange}
              voiceListening={voiceListening}
              onToggleVoice={onToggleVoice}
              waveformBars={waveformBars}
              statusText={statusText}
              liveBroker={themeSyncedLive}
              recentEvents={recentEvents}
              onSubmitCommand={onSubmitCommand}
              onEmergencyStop={onEmergencyStop}
              isLight={isLight}
            />

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <StatCard
                title="Primary Control"
                value="Foreground"
                detail="Voice mouse + keyboard · BG bonus opportunistic"
                cardBg={cardBg}
                muted={muted}
              />
              <StatCard
                title="Hardware Preemption"
                value="< 5 ms"
                detail="MotionRing + Esc×2 always armed"
                cardBg={cardBg}
                muted={muted}
              />
              <StatCard
                title="Session Spend"
                value={spend ? `$${spend.estimated_usd.toFixed(4)}` : "$0.0000"}
                detail={
                  spend
                    ? `${spend.zero_token_decider_calls} zero-token System-1 calls`
                    : "System-1 0-token deciders active"
                }
                cardBg={cardBg}
                muted={muted}
              />
            </div>

            {capabilities && (
              <div className={`rounded-xl border p-4 text-xs space-y-2 ${cardBg}`}>
                <div className="font-semibold flex items-center gap-2">
                  <MousePointer2 className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
                  Active Host Native Drivers ({capabilities.target})
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <p className={muted}>
                    <strong className="opacity-100">Capture:</strong> {capabilities.capture_backend}
                  </p>
                  <p className={muted}>
                    <strong className="opacity-100">Accessibility:</strong> {capabilities.a11y_backend}
                  </p>
                  <p className={muted}>
                    <strong className="opacity-100">Input:</strong> {capabilities.input_backend}
                  </p>
                  <p className={muted}>
                    <strong className="opacity-100">Overlay HUD:</strong> {capabilities.overlay_backend}
                  </p>
                </div>
              </div>
            )}

            {approvals.pending.length > 0 && (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs space-y-1.5">
                <div className="flex items-center gap-2 font-semibold text-amber-400">
                  <ShieldAlert className="h-4 w-4" />
                  {approvals.pending.length} Pending Human Confirmation(s) — Read-Only View
                </div>
                <p className={muted}>{approvals.security_notice}</p>
              </div>
            )}
          </div>
        )}

        {activeTab === "replay" && (
          <ReplayPanel
            steps={replay.steps}
            sessionId={replay.session_id}
            isLight={isLight}
          />
        )}

        {activeTab === "workflows" && (
          <WorkflowsPanel
            workflows={workflows}
            onCreateWorkflow={onCreateWorkflow}
            onTriggerWorkflow={onTriggerWorkflow}
            isLight={isLight}
          />
        )}

        {activeTab === "providers" && (
          <ProvidersPanel
            config={providers}
            onSaveProviders={onSaveProviders}
            isLight={isLight}
          />
        )}

        {activeTab === "voice" && (
          <div className="space-y-4">
            <h2 className="text-lg font-semibold tracking-tight">
              Hybrid Voice Pipeline &amp; VoiceGuard
            </h2>
            <p className={`text-sm ${muted}`}>
              Defaults to local cpal + WebRTC AEC3 (<code>sonora-aec3</code>) + Silero VAD + Smart
              Turn + idle-reclaimable <code>sherpa-onnx</code> speculative STT (140–250 ms
              pre-pause), with optional Gemini Live / OpenAI Realtime / Qwen Omni WebSockets.
            </p>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className={`rounded-xl border p-4 space-y-1.5 ${cardBg}`}>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <CheckCircle2 className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
                  VoiceGuard Completion Gate
                </div>
                <p className={`text-xs ${muted}`}>
                  Buffers assistant completion audio while actions execute or await confirmation.
                  Automatically drops hallucinated &ldquo;Done!&rdquo; utterances on failure, denial,
                  or preemption.
                </p>
              </div>
              <div className={`rounded-xl border p-4 space-y-1.5 ${cardBg}`}>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <Lock className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
                  Idle Worker Reclamation
                </div>
                <p className={`text-xs ${muted}`}>
                  Local <code>sherpa-onnx</code> STT worker releases model buffers after inactivity
                  to preserve desktop RAM while keeping wake latency minimal.
                </p>
              </div>
            </div>
          </div>
        )}

        {activeTab === "safety" && (
          <div className="space-y-5">
            <div>
              <h2 className="text-lg font-semibold tracking-tight">
                Safety Boundary &amp; Pending Approvals (Read-Only)
              </h2>
              <p className={`text-sm ${muted}`}>
                Compile-time sealed <code>ReviewApproval</code>, L0 <code>SafetyGate</code>,
                user-only <code>ScopeGuard</code>, <code>PrivacyRedactor</code>, and isolated{" "}
                <code>symbiosis-approval</code> pill.
              </p>
            </div>

            <div className={`rounded-xl border p-4 space-y-3 ${cardBg}`}>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
                  GET /v1/approvals/pending (Read-Only)
                </span>
                <span className="rounded-full bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-medium text-amber-400">
                  API Approval Structurally Disabled
                </span>
              </div>
              <p className={`text-xs ${muted}`}>{approvals.security_notice}</p>

              {approvals.pending.length === 0 ? (
                <div className={`text-xs italic ${muted}`}>No pending approvals in queue.</div>
              ) : (
                <div className="space-y-2">
                  {approvals.pending.map((item) => (
                    <div
                      key={item.action_id}
                      className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-3 text-xs space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold">{item.summary}</span>
                        <span className="font-mono opacity-75">{item.action_id}</span>
                      </div>
                      <div className={muted}>
                        Window: <code className="font-mono">{item.target_window_id}</code> ·{" "}
                        {item.requires_scroll ? "Scroll-to-bottom required · " : ""}
                        {item.require_f8_2fa ? "F8 2FA required · " : ""}
                        {item.note}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === "appearance" && (
          <AppearancePanel
            theme={theme}
            onThemeChange={onThemeChange}
            themeSyncedLive={themeSyncedLive}
            mode={mode}
            onModeChange={onModeChange}
            voiceListening={voiceListening}
            onToggleVoice={onToggleVoice}
            surface={surface}
            waveformBars={waveformBars}
            statusText={statusText}
            onEmergencyStop={onEmergencyStop}
            isLight={isLight}
          />
        )}

        {activeTab === "mcp" && (
          <DiagnosticsPanel
            capabilities={capabilities}
            liveBroker={themeSyncedLive}
            onRefreshDiagnostics={onRefreshDiagnostics}
            isLight={isLight}
          />
        )}
      </section>
    </div>
  );
}

function StatCard({
  title,
  value,
  detail,
  cardBg,
  muted,
}: {
  title: string;
  value: string;
  detail: string;
  cardBg: string;
  muted: string;
}) {
  return (
    <div className={`rounded-xl border p-4 ${cardBg}`}>
      <div className={`text-xs ${muted}`}>{title}</div>
      <div className="mt-1 text-xl font-semibold tracking-tight">{value}</div>
      <div className={`mt-1 text-xs ${muted}`}>{detail}</div>
    </div>
  );
}
