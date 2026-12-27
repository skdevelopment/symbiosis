import { useState } from "react";
import {
  AlertCircle,
  Maximize2,
  Mic,
  MicOff,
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
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { normalizeWaveform16 } from "../lib/useMicAnalyser";
import type {
  ConversationEntry,
  OperatingMode,
  SessionCommandResponse,
  VoicePipelineState,
} from "../types";

export const QUICK_ACTION_CHIPS = [
  "Open Thunderbird",
  "Scroll down",
  "Switch window",
  "Summarize screen",
];

export type SimpleControlLevel = "hands_free_auto" | "confirm_risky" | "assist";

export function toSimpleControlLevel(mode: OperatingMode): SimpleControlLevel {
  if (mode === "confirm_risky") return "confirm_risky";
  if (mode === "assist" || mode === "observe") return "assist";
  return "hands_free_auto";
}

export interface SmallModeViewProps {
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  voicePipelineState?: VoicePipelineState;
  voiceError?: string | null;
  liveHearingText?: string | null;
  liveStepText?: string | null;
  isSpeaking: boolean;
  speakReplies: boolean;
  onSpeakRepliesChange: (next: boolean) => void;
  onToggleVoice: () => void;
  onEmergencyStop: () => void;
  waveformBars: number[];
  conversation: ConversationEntry[];
  onSubmitCommand: (text: string) => Promise<SessionCommandResponse | void>;
  pendingApprovalCount: number;
  onOpenPendingApproval: () => void;
  nativeIslandVisible: boolean;
  onToggleIsland: () => void;
  onExpandLargeMode: () => void;
  onOpenSettings: () => void;
  activeAccountLabel: string;
  micLabel: string;
  liveBroker: boolean;
  statusBannerError?: string | null;
}

export function SmallModeView({
  mode,
  onModeChange,
  voiceListening,
  voicePipelineState = "idle",
  voiceError = null,
  liveHearingText = null,
  liveStepText = null,
  isSpeaking,
  speakReplies,
  onSpeakRepliesChange,
  onToggleVoice,
  onEmergencyStop,
  waveformBars,
  conversation,
  onSubmitCommand,
  pendingApprovalCount,
  onOpenPendingApproval,
  nativeIslandVisible,
  onToggleIsland,
  onExpandLargeMode,
  onOpenSettings,
  activeAccountLabel,
  micLabel,
  liveBroker,
  statusBannerError,
}: SmallModeViewProps) {
  const [draft, setDraft] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [commandError, setCommandError] = useState<string | null>(null);

  const isStopped = mode === "preempted";
  const bars = normalizeWaveform16(waveformBars);
  const controlLevel = toSimpleControlLevel(mode);
  const isErrorState = voicePipelineState === "error" || Boolean(voiceError);
  const effectiveSpeaking = isSpeaking || voicePipelineState === "speaking";
  const effectiveListening =
    voiceListening || voicePipelineState === "listening" || voicePipelineState === "hearing";

  const statusPill = isStopped
    ? { label: "Stopped", tone: "destructive" as const, dot: "#F43F5E" }
    : isErrorState
      ? { label: "Voice Error", tone: "destructive" as const, dot: "#F43F5E" }
      : voicePipelineState === "reconnecting"
        ? { label: "Reconnecting", tone: "secondary" as const, dot: "#F59E0B" }
        : pendingApprovalCount > 0
          ? { label: "Ask First", tone: "secondary" as const, dot: "#F59E0B" }
          : effectiveSpeaking
            ? { label: "Speaking", tone: "default" as const, dot: "var(--lg-accent)" }
            : voicePipelineState === "acting"
              ? { label: "Acting", tone: "default" as const, dot: "#34D399" }
              : voicePipelineState === "hearing"
                ? { label: "Hearing", tone: "default" as const, dot: "var(--lg-accent)" }
                : effectiveListening
                  ? { label: "Listening", tone: "default" as const, dot: "var(--lg-accent)" }
                  : { label: "Ready", tone: "secondary" as const, dot: "#34D399" };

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

  const activeErrorMessage = commandError || voiceError || statusBannerError;

  return (
    <div className="flex h-screen w-full flex-col bg-background text-foreground overflow-hidden">
      {/* Compact Header */}
      <header className="flex items-center justify-between gap-2 border-b border-border/70 px-4 py-3 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl text-xs font-bold shadow-xs"
            style={{
              background: "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))",
              color: "#071018",
            }}
          >
            <Sparkles className="h-4 w-4" />
          </div>
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-sm font-semibold tracking-tight truncate">Symbiosis</span>
            <Badge variant={statusPill.tone} className="gap-1.5 px-2 py-0.5 text-[11px]">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  effectiveListening || effectiveSpeaking || voicePipelineState === "acting"
                    ? "animate-pulse"
                    : ""
                }`}
                style={{ backgroundColor: statusPill.dot }}
              />
              {statusPill.label}
            </Badge>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  type="button"
                  variant={nativeIslandVisible ? "secondary" : "ghost"}
                  size="icon-sm"
                  onClick={onToggleIsland}
                  aria-label="Pop Out Dynamic Island"
                />
              }
            >
              <PictureInPicture2 className="h-4 w-4" />
            </TooltipTrigger>
            <TooltipContent>
              {nativeIslandVisible ? "Hide Dynamic Island" : "Pop Out Dynamic Island"}
            </TooltipContent>
          </Tooltip>

          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  onClick={onExpandLargeMode}
                  aria-label="Expand to Large Mode"
                />
              }
            >
              <Maximize2 className="h-4 w-4" />
            </TooltipTrigger>
            <TooltipContent>Expand to Large Mode</TooltipContent>
          </Tooltip>

          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  onClick={onOpenSettings}
                  aria-label="Open Settings"
                />
              }
            >
              <Settings className="h-4 w-4" />
            </TooltipTrigger>
            <TooltipContent>Settings</TooltipContent>
          </Tooltip>
        </div>
      </header>

      {/* Main Scrollable Companion Body */}
      <div className="flex flex-1 flex-col gap-3.5 overflow-y-auto px-4 py-3.5">
        {/* Pending Approval Banner (if any) */}
        {pendingApprovalCount > 0 && (
          <div className="flex items-center justify-between gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <ShieldAlert className="h-4 w-4 text-amber-500 shrink-0" />
              <span className="truncate font-medium">
                {pendingApprovalCount} action waiting for your OK
              </span>
            </div>
            <Button
              type="button"
              size="xs"
              onClick={onOpenPendingApproval}
              className="shrink-0 bg-amber-500 text-slate-950 hover:bg-amber-400"
            >
              Review
            </Button>
          </div>
        )}

        {/* Voice Hero Card */}
        <Card size="sm" className="lg-surface border">
          <CardContent className="flex flex-col items-center gap-3.5 pt-2">
            {/* Tactile Glowing Mic Orb */}
            <div className="relative flex items-center justify-center py-1">
              {effectiveListening && !isStopped && (
                <span
                  className="absolute h-20 w-20 rounded-full animate-ping opacity-20"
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
                aria-label={
                  isStopped
                    ? "Resume Symbiosis"
                    : effectiveListening
                      ? "Stop listening"
                      : "Start listening"
                }
                className="relative flex h-16 w-16 items-center justify-center rounded-full transition-all duration-200 cursor-pointer active:scale-95"
                style={{
                  background:
                    effectiveListening && !isStopped
                      ? "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))"
                      : "var(--muted)",
                  color: effectiveListening && !isStopped ? "#071018" : "var(--foreground)",
                  boxShadow:
                    effectiveListening && !isStopped
                      ? "0 0 32px -2px rgba(var(--lg-accent-rgb), 0.75)"
                      : "0 6px 20px -10px rgba(0, 0, 0, 0.35)",
                }}
              >
                {effectiveListening && !isStopped ? (
                  <Mic className="h-7 w-7" />
                ) : (
                  <MicOff className="h-6 w-6 opacity-80" />
                )}
              </button>
            </div>

            {/* Live 16-Bar PipeWire / Native Audio Waveform */}
            <div
              className="flex h-7 w-full items-center justify-center gap-1"
              aria-label="Live voice waveform"
            >
              {bars.map((amp, idx) => {
                const active = (effectiveListening || effectiveSpeaking) && !isStopped;
                const heightPx = active ? Math.max(4, Math.round((amp / 100) * 24)) : 4;
                return (
                  <span
                    key={idx}
                    className="w-1 rounded-full transition-all duration-75"
                    style={{
                      height: `${heightPx}px`,
                      opacity: active ? 0.95 : 0.28,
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

            {/* Speak Replies Toggle (wired to talkback_enabled) + Stop/Resume */}
            <div className="flex w-full items-center justify-between gap-2 pt-0.5">
              <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
                {speakReplies ? (
                  <Volume2 className="h-3.5 w-3.5 text-primary" />
                ) : (
                  <VolumeX className="h-3.5 w-3.5" />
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
                  size="xs"
                  variant="secondary"
                  onClick={() => onModeChange("hands_free_auto")}
                  className="gap-1"
                >
                  <RotateCcw className="h-3 w-3" />
                  Resume
                </Button>
              ) : (
                <Button
                  type="button"
                  size="xs"
                  variant="destructive"
                  onClick={onEmergencyStop}
                  className="gap-1"
                >
                  <Square className="h-2.5 w-2.5 fill-current" />
                  Stop
                </Button>
              )}
            </div>

            {/* Live Multi-Step Execution Progress */}
            {liveStepText && (
              <div className="flex w-full items-center gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs text-foreground">
                <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse shrink-0" />
                <span className="truncate font-medium">{liveStepText}</span>
              </div>
            )}

            {/* Live You / Symbiosis Conversation Bubble (Strictly Real Transcripts/Replies) */}
            <div className="w-full rounded-lg border border-border/70 bg-background/55 p-2.5">
              {conversation.length === 0 && !liveHearingText ? (
                <p className="text-center text-xs text-muted-foreground py-2">
                  Tap the mic or type below to get started.
                </p>
              ) : (
                <ScrollArea className="max-h-28 pr-1">
                  <div className="flex flex-col gap-2">
                    {conversation.slice(-4).map((entry) => (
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
                          className={`rounded-lg px-2.5 py-1.5 max-w-[92%] leading-relaxed ${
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
                        <div className="rounded-lg border border-primary/40 bg-primary/15 px-2.5 py-1.5 max-w-[92%] leading-relaxed text-foreground">
                          {liveHearingText}
                        </div>
                      </div>
                    )}
                  </div>
                </ScrollArea>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Command Bar + Quick Action Chips */}
        <div className="flex flex-col gap-2">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runCommand(draft);
            }}
            className="flex items-center gap-1.5"
          >
            <Input
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="Or type what you want done…"
              disabled={submitting}
              className="flex-1 text-xs h-9"
            />
            <Button
              type="submit"
              size="icon"
              disabled={!draft.trim() || submitting}
              aria-label="Send command"
            >
              <Send className="h-4 w-4" />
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
                className="rounded-full text-[11px] font-normal"
              >
                {chip}
              </Button>
            ))}
          </div>

          {activeErrorMessage && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-2.5 py-2 text-xs text-destructive"
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
              <span className="leading-snug">{activeErrorMessage}</span>
            </div>
          )}
        </div>

        {/* Simple 3-State Control Level */}
        <div className="flex flex-col gap-1.5">
          <span className="text-[11px] font-medium text-muted-foreground">Control Level</span>
          <ToggleGroup
            multiple={false}
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Control Level"
            value={[controlLevel]}
            onValueChange={(nextValues) => {
              const selected = nextValues[0] as SimpleControlLevel | undefined;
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
        </div>
      </div>

      {/* Clean Minimal Footer */}
      <footer className="flex items-center justify-between gap-2 border-t border-border/70 px-4 py-2.5 text-[11px] text-muted-foreground shrink-0">
        <div className="flex items-center gap-1.5 min-w-0">
          <span
            className="h-2 w-2 rounded-full shrink-0"
            style={{ backgroundColor: liveBroker ? "#34D399" : "#94A3B8" }}
          />
          <span className="truncate font-medium text-foreground">{activeAccountLabel}</span>
        </div>
        <div className="flex items-center gap-1.5 min-w-0">
          <Mic className="h-3 w-3 shrink-0 opacity-70" />
          <span className="truncate max-w-[165px]">{micLabel}</span>
        </div>
      </footer>
    </div>
  );
}
