import { useState } from "react";
import {
  AlertCircle,
  Clock,
  Home,
  ListChecks,
  Mic,
  MicOff,
  Minimize2,
  PictureInPicture2,
  RotateCcw,
  Send,
  Settings,
  ShieldAlert,
  Sparkles,
  Square,
  Volume2,
  VolumeX,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { normalizeWaveform16 } from "../lib/useMicAnalyser";
import { ActivityPanel } from "./ActivityPanel";
import type { StreamFeedItem } from "./LiveCommandPanel";
import { RoutinesPanel } from "./RoutinesPanel";
import { SettingsPanel } from "./SettingsPanel";
import { QUICK_ACTION_CHIPS, toSimpleControlLevel, type SimpleControlLevel } from "./SmallModeView";
import type {
  ApprovalCategory,
  ConversationEntry,
  CreateWorkflowRequest,
  GrounderStatusResponse,
  GrounderTestResponse,
  IslandPreferences,
  MicTestResponse,
  OperatingMode,
  ProviderAccountKind,
  ProviderAccountsReport,
  ProviderKind,
  ProvidersResponse,
  ReplayResponse,
  SafetySettings,
  SafetySettingsPatch,
  SaveSecretResponse,
  SessionCommandResponse,
  SettingsSubTab,
  StudioNavTab,
  ThemeSpec,
  UpdateGrounderRequest,
  UpdateProvidersRequest,
  VoiceBridgeState,
  VoiceDevicesResponse,
  VoiceEngineMode,
  VoiceTriggerMode,
  WorkflowDefinition,
} from "../types";

export interface LargeModeViewProps {
  activeTab: StudioNavTab;
  onTabChange: (tab: StudioNavTab) => void;
  settingsSubTab: SettingsSubTab;
  onSettingsSubTabChange: (tab: SettingsSubTab) => void;
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceState: VoiceBridgeState;
  liveHearingText?: string | null;
  liveStepText?: string | null;
  isSpeaking: boolean;
  speakReplies: boolean;
  onSpeakRepliesChange: (next: boolean) => void;
  onToggleVoice: () => void;
  onSetVoiceMode: (
    engine: VoiceEngineMode,
    trigger?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ) => Promise<void>;
  onListVoiceDevices: () => Promise<VoiceDevicesResponse>;
  onTestMicrophone: (device?: string, durationMs?: number) => Promise<MicTestResponse>;
  onEmergencyStop: () => void;
  waveformBars: number[];
  conversation: ConversationEntry[];
  onSubmitCommand: (text: string) => Promise<SessionCommandResponse | void>;
  pendingApprovalCount: number;
  onOpenPendingApproval: () => void;
  nativeIslandVisible: boolean;
  onToggleIsland: () => void;
  onSwitchSmallMode: () => void;
  activeAccountLabel: string;
  micLabel: string;
  liveBroker: boolean;
  statusBannerError?: string | null;
  theme: ThemeSpec;
  onThemeChange: (next: ThemeSpec) => void;
  onIslandPreferencesChange: (prefs: IslandPreferences) => void;
  replay: ReplayResponse;
  workflows: WorkflowDefinition[];
  onCreateWorkflow: (req: CreateWorkflowRequest) => Promise<void>;
  onRunWorkflow: (wf: WorkflowDefinition) => Promise<void>;
  accounts: ProviderAccountsReport;
  providers: ProvidersResponse;
  savedSecrets: Record<string, string>;
  grounder?: GrounderStatusResponse;
  onSelectAccount: (accountId: ProviderAccountKind, tosOptIn?: boolean) => Promise<void>;
  onRefreshAccounts: () => Promise<void>;
  onSaveSecret: (provider: string, secret: string) => Promise<SaveSecretResponse>;
  onSelectLocalModel: (backend: ProviderKind, baseUrl: string, model: string) => Promise<void>;
  onSaveProviders: (update: UpdateProvidersRequest) => Promise<void>;
  onUpdateGrounder?: (patch: UpdateGrounderRequest) => Promise<void>;
  onTestGrounder?: (target?: string) => Promise<GrounderTestResponse>;
  onRefreshGrounder?: () => Promise<void>;
  safety: SafetySettings;
  onUpdateSafety: (patch: SafetySettingsPatch) => Promise<void>;
  onTriggerTestApproval: (category: ApprovalCategory) => Promise<void>;
  recentEvents: StreamFeedItem[];
}

const NAV_ITEMS: { id: StudioNavTab; label: string; icon: typeof Home }[] = [
  { id: "home", label: "Home", icon: Home },
  { id: "routines", label: "Routines", icon: ListChecks },
  { id: "activity", label: "Activity", icon: Clock },
  { id: "settings", label: "Settings", icon: Settings },
];

export function LargeModeView({
  activeTab,
  onTabChange,
  settingsSubTab,
  onSettingsSubTabChange,
  mode,
  onModeChange,
  voiceState,
  liveHearingText = null,
  liveStepText = null,
  isSpeaking,
  speakReplies,
  onSpeakRepliesChange,
  onToggleVoice,
  onSetVoiceMode,
  onListVoiceDevices,
  onTestMicrophone,
  onEmergencyStop,
  waveformBars,
  conversation,
  onSubmitCommand,
  pendingApprovalCount,
  onOpenPendingApproval,
  nativeIslandVisible,
  onToggleIsland,
  onSwitchSmallMode,
  activeAccountLabel,
  micLabel,
  liveBroker,
  statusBannerError,
  theme,
  onThemeChange,
  onIslandPreferencesChange,
  replay,
  workflows,
  onCreateWorkflow,
  onRunWorkflow,
  accounts,
  providers,
  savedSecrets,
  grounder,
  onSelectAccount,
  onRefreshAccounts,
  onSaveSecret,
  onSelectLocalModel,
  onSaveProviders,
  onUpdateGrounder,
  onTestGrounder,
  onRefreshGrounder,
  safety,
  onUpdateSafety,
  onTriggerTestApproval,
  recentEvents,
}: LargeModeViewProps) {
  const [draft, setDraft] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [commandError, setCommandError] = useState<string | null>(null);

  const isStopped = mode === "preempted";
  const bars = normalizeWaveform16(waveformBars);
  const controlLevel = toSimpleControlLevel(mode);
  const pipelineState = voiceState.voice_state ?? (voiceState.listening ? "listening" : "idle");
  const isErrorState = pipelineState === "error" || Boolean(voiceState.voice_error);
  const effectiveSpeaking = isSpeaking || pipelineState === "speaking";
  const effectiveListening =
    voiceState.listening || pipelineState === "listening" || pipelineState === "hearing";

  const statusMeta = isStopped
    ? { label: "Stopped", dot: "#F43F5E", variant: "destructive" as const }
    : isErrorState
      ? { label: "Voice Error", dot: "#F43F5E", variant: "destructive" as const }
      : pipelineState === "reconnecting"
        ? { label: "Reconnecting", dot: "#F59E0B", variant: "secondary" as const }
        : effectiveSpeaking
          ? { label: "Speaking", dot: "var(--lg-accent)", variant: "default" as const }
          : pipelineState === "acting"
            ? { label: "Acting", dot: "#34D399", variant: "default" as const }
            : pipelineState === "hearing"
              ? { label: "Hearing", dot: "var(--lg-accent)", variant: "default" as const }
              : effectiveListening
                ? { label: "Listening", dot: "var(--lg-accent)", variant: "default" as const }
                : { label: "Ready", dot: "#34D399", variant: "secondary" as const };

  const activeErrorMessage = commandError || voiceState.voice_error || statusBannerError;

  const runCommand = async (raw: string) => {
    const text = raw.trim();
    if (!text || submitting) return;
    setCommandError(null);
    setSubmitting(true);
    try {
      await onSubmitCommand(text);
      setDraft("");
    } catch (err) {
      setCommandError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex h-screen w-full bg-background text-foreground overflow-hidden">
      {/* Sleek Left Sidebar */}
      <aside className="flex w-56 shrink-0 flex-col justify-between border-r border-border/70 bg-sidebar text-sidebar-foreground p-3.5">
        <div className="flex flex-col gap-4">
          {/* Brand Header */}
          <div className="flex items-center gap-2.5 px-1.5 py-1">
            <div
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl shadow-xs"
              style={{
                background: "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))",
                color: "#071018",
              }}
            >
              <Sparkles className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold tracking-tight truncate">Symbiosis</div>
              <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    effectiveListening || effectiveSpeaking ? "animate-pulse" : ""
                  }`}
                  style={{ backgroundColor: statusMeta.dot }}
                />
                <span>{statusMeta.label}</span>
              </div>
            </div>
          </div>

          <Separator />

          {/* 4 Plain Navigation Tabs */}
          <nav className="flex flex-col gap-1" aria-label="Main navigation">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <Button
                  key={item.id}
                  type="button"
                  variant={active ? "secondary" : "ghost"}
                  onClick={() => onTabChange(item.id)}
                  className={`justify-start gap-2.5 px-3 text-sm ${
                    active ? "font-semibold" : "font-normal text-muted-foreground"
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  <span>{item.label}</span>
                </Button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Sidebar Actions */}
        <div className="flex flex-col gap-2">
          <div className="rounded-lg border border-border/60 bg-background/45 px-2.5 py-2 text-[11px] space-y-1.5">
            <div className="flex items-center justify-between gap-1.5">
              <span className="text-muted-foreground">AI</span>
              <span className="truncate font-medium max-w-[120px]">{activeAccountLabel}</span>
            </div>
            <div className="flex items-center justify-between gap-1.5">
              <span className="text-muted-foreground">Mic</span>
              <span className="truncate font-medium max-w-[120px]">{micLabel}</span>
            </div>
            <div className="flex items-center justify-between gap-1.5">
              <span className="text-muted-foreground">Status</span>
              <span className="flex items-center gap-1 font-medium">
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{ backgroundColor: liveBroker ? "#34D399" : "#94A3B8" }}
                />
                {liveBroker ? "Connected" : "Preview"}
              </span>
            </div>
            <Separator />
            <label className="flex items-center justify-between gap-1.5 cursor-pointer select-none pt-0.5">
              <span className="flex items-center gap-1.5 text-muted-foreground">
                {speakReplies ? (
                  <Volume2 className="h-3 w-3 text-primary" />
                ) : (
                  <VolumeX className="h-3 w-3" />
                )}
                <span>Speak Replies</span>
              </span>
              <Switch
                size="sm"
                checked={speakReplies}
                onCheckedChange={onSpeakRepliesChange}
                aria-label="Speak Replies (Sidebar)"
              />
            </label>
          </div>

          <Button
            type="button"
            size="sm"
            variant={nativeIslandVisible ? "secondary" : "outline"}
            onClick={onToggleIsland}
            className="w-full justify-start gap-2 text-xs"
          >
            <PictureInPicture2 className="h-3.5 w-3.5" />
            {nativeIslandVisible ? "Hide Island" : "Pop Out Island"}
          </Button>

          <Button
            type="button"
            size="sm"
            variant="ghost"
            onClick={onSwitchSmallMode}
            className="w-full justify-start gap-2 text-xs text-muted-foreground"
          >
            <Minimize2 className="h-3.5 w-3.5" />
            Small Mode
          </Button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 overflow-hidden">
        <ScrollArea className="h-full w-full">
          <div className="mx-auto flex w-full max-w-3xl flex-col gap-5 p-6">
            {pendingApprovalCount > 0 && (
              <div className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-amber-500 shrink-0" />
                  <span className="font-medium">
                    {pendingApprovalCount} action is waiting for your confirmation
                  </span>
                </div>
                <Button
                  type="button"
                  size="xs"
                  onClick={onOpenPendingApproval}
                  className="bg-amber-500 text-slate-950 hover:bg-amber-400"
                >
                  Review Now
                </Button>
              </div>
            )}

            {activeTab === "home" && (
              <div className="flex flex-col gap-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h1 className="text-xl font-semibold tracking-tight">Home</h1>
                    <p className="text-sm text-muted-foreground">
                      Talk or type what you want done on your computer.
                    </p>
                  </div>
                  <Badge variant={statusMeta.variant} className="gap-1.5">
                    <span
                      className={`h-2 w-2 rounded-full ${
                        effectiveListening || effectiveSpeaking ? "animate-pulse" : ""
                      }`}
                      style={{ backgroundColor: statusMeta.dot }}
                    />
                    {statusMeta.label}
                  </Badge>
                </div>

                {/* Voice Hero Card */}
                <Card className="lg-surface border">
                  <CardContent className="flex flex-col items-center gap-4 pt-2">
                    <div className="relative flex items-center justify-center py-2">
                      {effectiveListening && !isStopped && (
                        <span
                          className="absolute h-24 w-24 rounded-full animate-ping opacity-20"
                          style={{ backgroundColor: "var(--lg-accent)" }}
                        />
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          if (isStopped) {
                            onModeChange("hands_free_auto");
                          } else {
                            onToggleVoice();
                          }
                        }}
                        aria-label={effectiveListening ? "Stop listening" : "Start listening"}
                        className="relative flex h-20 w-20 items-center justify-center rounded-full transition-all duration-200 cursor-pointer active:scale-95"
                        style={{
                          background:
                            effectiveListening && !isStopped
                              ? "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))"
                              : "var(--muted)",
                          color:
                            effectiveListening && !isStopped ? "#071018" : "var(--foreground)",
                          boxShadow:
                            effectiveListening && !isStopped
                              ? "0 0 36px -2px rgba(var(--lg-accent-rgb), 0.75)"
                              : "0 8px 24px -12px rgba(0, 0, 0, 0.35)",
                        }}
                      >
                        {effectiveListening && !isStopped ? (
                          <Mic className="h-8 w-8" />
                        ) : (
                          <MicOff className="h-7 w-7 opacity-80" />
                        )}
                      </button>
                    </div>

                    {/* Live 16-Bar PipeWire Waveform */}
                    <div className="flex h-8 w-full items-center justify-center gap-1.5">
                      {bars.map((amp, idx) => {
                        const active = (effectiveListening || effectiveSpeaking) && !isStopped;
                        const heightPx = active ? Math.max(4, Math.round((amp / 100) * 28)) : 4;
                        return (
                          <span
                            key={idx}
                            className="w-1 rounded-full transition-all duration-75"
                            style={{
                              height: `${heightPx}px`,
                              opacity: active ? 0.95 : 0.25,
                              backgroundColor:
                                isStopped || isErrorState
                                  ? "#F43F5E"
                                  : idx % 2 === 0
                                    ? "var(--lg-accent)"
                                    : "var(--lg-secondary)",
                            }}
                          />
                        );
                      })}
                    </div>

                    {/* Speak Replies + Stop Controls */}
                    <div className="flex w-full max-w-md items-center justify-between gap-3">
                      <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                        {speakReplies ? (
                          <Volume2 className="h-4 w-4 text-primary" />
                        ) : (
                          <VolumeX className="h-4 w-4" />
                        )}
                        <span>Speak Replies</span>
                        <Switch
                          size="sm"
                          checked={speakReplies}
                          onCheckedChange={onSpeakRepliesChange}
                          aria-label="Speak Replies"
                        />
                      </label>

                      {isStopped ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          onClick={() => onModeChange("hands_free_auto")}
                          className="gap-1.5"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          Resume
                        </Button>
                      ) : (
                        <Button
                          type="button"
                          size="sm"
                          variant="destructive"
                          onClick={onEmergencyStop}
                          className="gap-1.5"
                        >
                          <Square className="h-3 w-3 fill-current" />
                          Stop
                        </Button>
                      )}
                    </div>

                    {/* Live Multi-Step Execution Progress */}
                    {liveStepText && (
                      <div className="flex w-full items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-foreground">
                        <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse shrink-0" />
                        <span className="truncate font-medium">{liveStepText}</span>
                      </div>
                    )}

                    {/* Live Conversation Bubble (Zero Fake Transcripts) */}
                    <div className="w-full rounded-xl border border-border/70 bg-background/55 p-3">
                      {conversation.length === 0 && !liveHearingText ? (
                        <p className="text-center text-xs text-muted-foreground py-3">
                          Tap the mic or type a request below to begin.
                        </p>
                      ) : (
                        <div className="flex flex-col gap-2.5 max-h-40 overflow-y-auto">
                          {conversation.slice(-6).map((entry) => (
                            <div
                              key={entry.id}
                              className={`flex flex-col gap-0.5 text-xs ${
                                entry.role === "user" ? "items-end" : "items-start"
                              }`}
                            >
                              <span className="text-[10px] font-medium text-muted-foreground">
                                {entry.role === "user" ? "You" : "Symbiosis"}
                              </span>
                              <div
                                className={`rounded-lg px-3 py-2 max-w-[85%] leading-relaxed ${
                                  entry.role === "user"
                                    ? "bg-primary text-primary-foreground"
                                    : "bg-muted text-foreground"
                                }`}
                              >
                                {entry.text}
                              </div>
                            </div>
                          ))}
                          {liveHearingText && (
                            <div className="flex flex-col gap-0.5 text-xs items-end opacity-80">
                              <span className="text-[10px] font-medium text-muted-foreground">
                                Hearing…
                              </span>
                              <div className="rounded-lg border border-primary/40 bg-primary/15 px-3 py-2 max-w-[85%] leading-relaxed text-foreground">
                                {liveHearingText}
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </CardContent>
                </Card>

                {/* Command Bar & Quick Actions */}
                <Card size="sm" className="lg-surface border">
                  <CardContent className="gap-3">
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        void runCommand(draft);
                      }}
                      className="flex items-center gap-2"
                    >
                      <Input
                        value={draft}
                        onChange={(e) => setDraft(e.target.value)}
                        placeholder="Or type what you want done…"
                        disabled={submitting}
                        className="flex-1"
                      />
                      <Button type="submit" disabled={!draft.trim() || submitting} className="gap-1.5">
                        <Send className="h-3.5 w-3.5" />
                        Run
                      </Button>
                    </form>

                    <div className="flex flex-wrap gap-1.5">
                      {QUICK_ACTION_CHIPS.map((chip) => (
                        <Button
                          key={chip}
                          type="button"
                          variant="outline"
                          size="xs"
                          disabled={submitting}
                          onClick={() => void runCommand(chip)}
                          className="rounded-full font-normal"
                        >
                          {chip}
                        </Button>
                      ))}
                    </div>

                    {activeErrorMessage && (
                      <div
                        role="alert"
                        className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
                      >
                        <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                        <span>{activeErrorMessage}</span>
                      </div>
                    )}
                  </CardContent>
                </Card>

                {/* Control Level */}
                <Card size="sm" className="lg-surface border">
                  <CardHeader>
                    <CardTitle>Control Level</CardTitle>
                    <CardDescription>
                      Decide whether Symbiosis acts right away, asks first, or only watches.
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <ToggleGroup
                      multiple={false}
                      variant="outline"
                      size="sm"
                      spacing={0}
                      aria-label="Control Level"
                      value={[controlLevel]}
                      onValueChange={(vals) => {
                        const selected = vals[0] as SimpleControlLevel | undefined;
                        if (selected && selected !== controlLevel) {
                          onModeChange(selected);
                        }
                      }}
                      className="grid w-full grid-cols-3"
                    >
                      <ToggleGroupItem value="hands_free_auto" className="text-xs">
                        Auto
                      </ToggleGroupItem>
                      <ToggleGroupItem value="confirm_risky" className="text-xs">
                        Ask First
                      </ToggleGroupItem>
                      <ToggleGroupItem value="assist" className="text-xs">
                        Watch Only
                      </ToggleGroupItem>
                    </ToggleGroup>
                  </CardContent>
                </Card>
              </div>
            )}

            {activeTab === "routines" && (
              <RoutinesPanel
                workflows={workflows}
                onCreateWorkflow={onCreateWorkflow}
                onRunWorkflow={onRunWorkflow}
              />
            )}

            {activeTab === "activity" && <ActivityPanel replay={replay} />}

            {activeTab === "settings" && (
              <SettingsPanel
                activeSubTab={settingsSubTab}
                onSubTabChange={onSettingsSubTabChange}
                theme={theme}
                onThemeChange={onThemeChange}
                onIslandPreferencesChange={onIslandPreferencesChange}
                nativeIslandVisible={nativeIslandVisible}
                onToggleIsland={onToggleIsland}
                voiceState={voiceState}
                waveformBars={waveformBars}
                speakReplies={speakReplies}
                onSpeakRepliesChange={onSpeakRepliesChange}
                onSetVoiceMode={onSetVoiceMode}
                onListVoiceDevices={onListVoiceDevices}
                onTestMicrophone={onTestMicrophone}
                accounts={accounts}
                providers={providers}
                savedSecrets={savedSecrets}
                grounder={grounder}
                onSelectAccount={onSelectAccount}
                onRefreshAccounts={onRefreshAccounts}
                onSaveSecret={onSaveSecret}
                onSelectLocalModel={onSelectLocalModel}
                onSaveProviders={onSaveProviders}
                onUpdateGrounder={onUpdateGrounder}
                onTestGrounder={onTestGrounder}
                onRefreshGrounder={onRefreshGrounder}
                safety={safety}
                onUpdateSafety={onUpdateSafety}
                onTriggerTestApproval={onTriggerTestApproval}
                recentEvents={recentEvents}
              />
            )}
          </div>
        </ScrollArea>
      </main>
    </div>
  );
}
