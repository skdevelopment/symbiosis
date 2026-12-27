import {
  Activity,
  Cpu,
  ExternalLink,
  Film,
  Mic,
  MousePointer2,
  Palette,
  Shield,
  ShieldAlert,
  Sparkles,
  Terminal,
  Workflow,
} from "lucide-react";
import type {
  ApprovalCategory,
  CapabilitiesView,
  CreateWorkflowRequest,
  DoctorDiagnostics,
  ExecutionSurface,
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
  SessionSpend,
  StudioTab,
  ThemeSpec,
  UpdateProvidersRequest,
  VoiceBridgeState,
  VoiceDevicesResponse,
  VoiceEngineMode,
  VoiceTriggerMode,
  WorkflowDefinition,
} from "../types";
import { AppearancePanel } from "./AppearancePanel";
import { DiagnosticsPanel } from "./DiagnosticsPanel";
import { LiveCommandPanel, type StreamFeedItem } from "./LiveCommandPanel";
import { ProvidersPanel } from "./ProvidersPanel";
import { ReplayPanel } from "./ReplayPanel";
import { SafetyApprovalsPanel } from "./SafetyApprovalsPanel";
import { VoicePanel } from "./VoicePanel";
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
  voiceState: VoiceBridgeState;
  onSetVoiceMode: (
    engine: VoiceEngineMode,
    triggerMode?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ) => Promise<void>;
  onToggleTalkback?: () => Promise<void>;
  onTestMicrophone: (device?: string, durationMs?: number) => Promise<MicTestResponse>;
  onListVoiceDevices: () => Promise<VoiceDevicesResponse>;
  onSubmitVoiceTranscript: (transcript: string) => Promise<void>;
  waveformBars: number[];
  statusText: string;
  capabilities: CapabilitiesView | null;
  spend: SessionSpend | null;
  replay: ReplayResponse;
  workflows: WorkflowDefinition[];
  providers: ProvidersResponse;
  accounts: ProviderAccountsReport;
  savedSecrets: Record<string, string>;
  onSelectAccount: (accountId: ProviderAccountKind, tosOptIn?: boolean) => Promise<void>;
  onSelectLocalModel: (backend: ProviderKind, baseUrl: string, model: string) => Promise<void>;
  onRefreshAccounts: () => Promise<void>;
  onSaveSecret: (provider: string, secret: string) => Promise<SaveSecretResponse>;
  safetySettings: SafetySettings;
  onUpdateSafetySettings: (patch: SafetySettingsPatch) => Promise<void>;
  onTriggerTestApproval: (category: ApprovalCategory) => Promise<void>;
  onOpenPendingApproval: (item: PendingApprovalView) => Promise<void>;
  lastApprovalResolution: ResolveApprovalResult | null;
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
  { id: "overview", label: "Talk & Act", icon: Activity },
  { id: "providers", label: "Accounts & Providers", icon: Cpu },
  { id: "voice", label: "Voice & Mic", icon: Mic },
  { id: "safety", label: "Safety & Approvals", icon: Shield },
  { id: "replay", label: "Replay Studio", icon: Film },
  { id: "workflows", label: "Workflows", icon: Workflow },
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
  voiceState,
  onSetVoiceMode,
  onToggleTalkback,
  onTestMicrophone,
  onListVoiceDevices,
  onSubmitVoiceTranscript,
  waveformBars,
  statusText,
  capabilities,
  spend,
  replay,
  workflows,
  providers,
  accounts,
  savedSecrets,
  onSelectAccount,
  onSelectLocalModel,
  onRefreshAccounts,
  onSaveSecret,
  safetySettings,
  onUpdateSafetySettings,
  onTriggerTestApproval,
  onOpenPendingApproval,
  lastApprovalResolution,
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

  // 4-Dot Live Readiness Status
  const activeAccount = accounts.accounts.find((a) => a.active);
  const hasAnyKey =
    Object.keys(savedSecrets).length > 0 ||
    providers.providers.some((p) => p.api_key_configured || (p.profile.is_local && p.enabled));

  const readinessDots: {
    id: string;
    label: string;
    detail: string;
    ready: boolean;
    targetTab: StudioTab;
  }[] = [
    {
      id: "mic",
      label: "Mic",
      detail: voiceListening
        ? voiceState.mic_device ?? "Listening"
        : voiceState.mic_detected
          ? voiceState.mic_device ?? "Ready"
          : "Click to test",
      ready: voiceListening || Boolean(voiceState.mic_detected),
      targetTab: "voice",
    },
    {
      id: "stt",
      label: "Voice STT",
      detail:
        voiceState.voice_mode === "local_whisper"
          ? voiceState.local_stt_available === false
            ? "Install whisper / switch"
            : "Local Whisper ($0)"
          : voiceState.voice_mode === "gemini_live"
            ? "Gemini Live"
            : "OpenAI Realtime",
      ready:
        voiceState.voice_mode !== "local_whisper" || voiceState.local_stt_available !== false,
      targetTab: "voice",
    },
    {
      id: "brain",
      label: "Brain Account",
      detail: activeAccount
        ? `${activeAccount.name} (${activeAccount.binary})`
        : hasAnyKey
          ? "BYOK / Local"
          : "Pick account",
      ready: Boolean(activeAccount || hasAnyKey),
      targetTab: "providers",
    },
    {
      id: "control",
      label: "Desktop Control",
      detail:
        mode === "preempted"
          ? "Stopped"
          : safetySettings.mode === "hands_free_auto"
            ? "Hands-Free Auto"
            : safetySettings.mode.replace("_", " "),
      ready: mode !== "preempted" && Boolean(capabilities?.supports_foreground_control ?? true),
      targetTab: "safety",
    },
  ];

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
              aria-current={active ? "page" : undefined}
              onClick={() => onSelectTab(id)}
              className="flex items-center justify-between gap-2.5 rounded-xl px-3 py-2 text-sm font-medium transition whitespace-nowrap"
              style={
                active
                  ? {
                      backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                      color: "var(--lg-accent-ink)",
                    }
                  : undefined
              }
            >
              <span className="flex items-center gap-2.5">
                <Icon
                  className="h-4 w-4 shrink-0"
                  style={{ color: active ? "var(--lg-accent-ink)" : undefined }}
                />
                <span>{label}</span>
              </span>
              {id === "safety" && approvals.pending.length > 0 && (
                <span
                  className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                    isLight
                      ? "bg-amber-500/20 text-amber-800"
                      : "bg-amber-500/20 text-amber-300"
                  }`}
                >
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
          <Sparkles className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--lg-accent-ink)" }} />
          <span>Setup Wizard</span>
        </button>
      </nav>

      {/* Main Liquid Glass Content Surface */}
      <section className="lg-glass rounded-2xl p-6 sm:p-7">
        {activeTab === "overview" && (
          <div className="space-y-6">
            {/* Crystal-Clear Talk-to-Act Quick-Start Banner + 4-Dot Readiness Bar */}
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h2 className="text-lg font-semibold tracking-tight">
                    Just Talk — Symbiosis Acts on Your Screen
                  </h2>
                  <p className={`text-sm ${muted}`}>
                    Click <strong>Start Listening</strong> below or press{" "}
                    <kbd className="rounded border border-current/20 px-1.5 py-0.5 font-mono text-[11px]">
                      Alt+Space
                    </kbd>{" "}
                    anywhere. Sensitive actions (Delete, Pay, Shell, Credentials) open a clickable
                    confirmation popup.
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
                            color: "var(--lg-accent-ink)",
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
                            color: "var(--lg-accent-ink)",
                          }
                        : undefined
                    }
                  >
                    BG Bonus Eligible
                  </button>
                </div>
              </div>

              {/* Clickable 4-Dot Live Readiness Bar */}
              <div
                className="grid grid-cols-2 gap-2.5 sm:grid-cols-4"
                role="region"
                aria-label="Live readiness bar"
              >
                {readinessDots.map((dot) => (
                  <button
                    key={dot.id}
                    type="button"
                    onClick={() => onSelectTab(dot.targetTab)}
                    className={`flex items-center gap-2.5 rounded-xl border px-3 py-2.5 text-left transition hover:border-[var(--lg-accent)] ${cardBg}`}
                  >
                    <span
                      className="h-2.5 w-2.5 rounded-full shrink-0"
                      style={{
                        backgroundColor: dot.ready ? "#34D399" : "#F59E0B",
                        boxShadow: dot.ready
                          ? "0 0 8px rgba(52, 211, 153, 0.75)"
                          : "0 0 8px rgba(245, 158, 11, 0.75)",
                      }}
                    />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold leading-tight">{dot.label}</div>
                      <div className={`text-[10px] truncate ${muted}`}>{dot.detail}</div>
                    </div>
                  </button>
                ))}
              </div>
            </div>

            <LiveCommandPanel
              mode={mode}
              onModeChange={onModeChange}
              voiceListening={voiceListening}
              onToggleVoice={onToggleVoice}
              voiceMode={voiceState.voice_mode}
              voicePipelineState={voiceState.voice_state}
              voiceError={voiceState.voice_error}
              lastTranscript={voiceState.last_transcript}
              lastAssistantReply={voiceState.last_assistant_reply}
              talkbackEnabled={voiceState.talkback_enabled !== false}
              onToggleTalkback={onToggleTalkback ? () => void onToggleTalkback() : undefined}
              waveformBars={waveformBars}
              statusText={statusText}
              liveBroker={themeSyncedLive}
              recentEvents={recentEvents}
              recentSteps={replay.steps}
              onSubmitCommand={onSubmitCommand}
              onEmergencyStop={onEmergencyStop}
              isLight={isLight}
            />

            {approvals.pending.length > 0 && (
              <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 font-semibold text-amber-400">
                    <ShieldAlert className="h-4 w-4" />
                    {approvals.pending.length} Action Waiting for Physical Confirmation
                  </div>
                  <p className={muted}>{approvals.pending[0]?.summary}</p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    if (approvals.pending[0]) {
                      void onOpenPendingApproval(approvals.pending[0]);
                    }
                  }}
                  className="flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-bold shrink-0"
                  style={{
                    background: "linear-gradient(135deg, #F59E0B, #EA580C)",
                    color: "#1A0E04",
                  }}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Open Approval Window
                </button>
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <StatCard
                title="Active Brain"
                value={activeAccount ? activeAccount.name : providers.active_planner}
                detail={
                  activeAccount
                    ? `Signed-in CLI (${activeAccount.binary}) — no API key needed`
                    : "Configured in Accounts & Providers"
                }
                cardBg={cardBg}
                muted={muted}
              />
              <StatCard
                title="Hardware Preemption"
                value="< 5 ms"
                detail="Move mouse or tap Esc×2 anytime to halt"
                cardBg={cardBg}
                muted={muted}
              />
              <StatCard
                title="Session Spend"
                value={spend ? `$${spend.estimated_usd.toFixed(4)}` : "$0.0000"}
                detail={
                  spend
                    ? `${spend.zero_token_decider_calls} zero-token System-1 calls`
                    : "Local Whisper + 0-token deciders"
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
            accounts={accounts}
            savedSecrets={savedSecrets}
            onSelectAccount={onSelectAccount}
            onSelectLocalModel={onSelectLocalModel}
            onRefreshAccounts={onRefreshAccounts}
            onSaveSecret={onSaveSecret}
            onSaveProviders={onSaveProviders}
            isLight={isLight}
          />
        )}

        {activeTab === "voice" && (
          <VoicePanel
            voiceState={voiceState}
            waveformBars={waveformBars}
            liveBroker={themeSyncedLive}
            onSetVoiceMode={onSetVoiceMode}
            onToggleTalkback={onToggleTalkback}
            onToggleListening={async () => onToggleVoice()}
            onTestMicrophone={onTestMicrophone}
            onListVoiceDevices={onListVoiceDevices}
            onSubmitTranscript={onSubmitVoiceTranscript}
            isLight={isLight}
          />
        )}

        {activeTab === "safety" && (
          <SafetyApprovalsPanel
            settings={safetySettings}
            approvals={approvals}
            lastResolution={lastApprovalResolution}
            onUpdateSettings={onUpdateSafetySettings}
            onTriggerTestApproval={onTriggerTestApproval}
            onOpenPendingApproval={onOpenPendingApproval}
            isLight={isLight}
          />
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
