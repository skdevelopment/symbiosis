import { useEffect, useRef, useState } from "react";
import {
  Command,
  Mic,
  MicOff,
  Send,
  ShieldAlert,
  Sparkles,
  Square,
  Volume2,
} from "lucide-react";
import { normalizeWaveform16, useMicAnalyser } from "../lib/useMicAnalyser";
import type {
  ExecutionSurface,
  IslandActivityState,
  OperatingMode,
  SessionCommandResponse,
  VoiceEngineMode,
  VoicePipelineState,
} from "../types";

export interface DynamicIslandWindowProps {
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  onStartVoice?: () => void;
  onStopVoice?: () => void;
  voiceMode?: VoiceEngineMode;
  voicePipelineState?: VoicePipelineState;
  voiceError?: string | null;
  lastAssistantReply?: string | null;
  onVoiceModeChange?: (next: VoiceEngineMode) => void;
  surface: ExecutionSurface;
  waveformBars: number[];
  statusText: string;
  lastTranscript?: string | null;
  pendingApprovalCount?: number;
  onOpenApprovalPopup?: () => void;
  onSubmitCommand?: (text: string) => Promise<SessionCommandResponse | void>;
  onEmergencyStop: () => void;
  liveBroker?: boolean;
  framelessWindow?: boolean;
  isLight: boolean;
}

export interface IslandActivityPresentation {
  state: IslandActivityState;
  label: string;
  dotColor: string;
  pulse: boolean;
}

const VOICE_MODES: { id: VoiceEngineMode; shortLabel: string; detail: string }[] = [
  { id: "local_whisper", shortLabel: "Local Whisper", detail: "Local CPU Whisper ($0 Offline)" },
  { id: "gemini_live", shortLabel: "Gemini Live", detail: "Gemini Live Full-Duplex" },
  { id: "openai_realtime", shortLabel: "OpenAI Realtime", detail: "OpenAI Realtime Full-Duplex" },
];

/**
 * Returns `true` when keyboard Spacebar should NOT be hijacked for Push-to-Talk
 * because the user is focused on a typing input or interactive control.
 */
export function isInteractiveOrTypingTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as {
    tagName?: string;
    isContentEditable?: boolean;
    getAttribute?: (name: string) => string | null;
    closest?: (selector: string) => unknown;
  };
  const tag = (el.tagName ?? "").toLowerCase();
  if (
    tag === "input" ||
    tag === "textarea" ||
    tag === "select" ||
    tag === "button" ||
    tag === "a" ||
    Boolean(el.isContentEditable)
  ) {
    return true;
  }
  const role = el.getAttribute?.("role")?.toLowerCase();
  if (role === "button" || role === "switch" || role === "checkbox" || role === "menuitem") {
    return true;
  }
  if (
    typeof el.closest === "function" &&
    Boolean(el.closest('button, a, select, input, textarea, [role="button"], [role="switch"]'))
  ) {
    return true;
  }
  return false;
}

/** Pure state derivation mapping runtime mode, voice, command busy state, and pending approvals to Island indicator state. */
export function deriveIslandActivityState(input: {
  mode: OperatingMode;
  voiceListening: boolean;
  isThinking: boolean;
  isActing: boolean;
  pendingApprovalCount: number;
}): IslandActivityState {
  if (input.mode === "preempted") return "preempted";
  if (input.pendingApprovalCount > 0) return "confirm";
  if (input.isThinking) return "thinking";
  if (input.isActing) return "acting";
  if (input.voiceListening) return "listening";
  return "idle";
}

/** Pure human-readable "Talk & Act" status copy for the Dynamic Island. */
export function deriveIslandTalkStatus(input: {
  activity: IslandActivityState;
  lastTranscript?: string | null;
  statusText?: string;
}): string {
  switch (input.activity) {
    case "preempted":
      return "Stopped · Click Resume";
    case "confirm":
      return "Approval needed";
    case "acting":
      return "Acting...";
    case "thinking":
      return input.lastTranscript ? `Heard: ${input.lastTranscript}` : "Thinking...";
    case "listening":
      return input.lastTranscript ? `Heard: ${input.lastTranscript}` : "Listening...";
    case "idle":
    default:
      return input.statusText?.startsWith("Heard:")
        ? input.statusText
        : "Click mic or press Alt+Space to talk";
  }
}

/** Pure state transition helper for Dynamic Island lifecycle events. */
export function transitionIslandActivity(
  current: IslandActivityState,
  event:
    | { type: "summon" }
    | { type: "toggle_voice"; listening: boolean }
    | { type: "command_submitted" }
    | { type: "command_result"; requiresApproval: boolean; executed: boolean }
    | { type: "action_settled" }
    | { type: "emergency_stop" }
    | { type: "resume" }
): IslandActivityState {
  switch (event.type) {
    case "emergency_stop":
      return "preempted";
    case "resume":
      return current === "preempted" ? "idle" : current;
    case "summon":
      return "listening";
    case "toggle_voice":
      if (current === "preempted") return "preempted";
      return event.listening ? "listening" : "idle";
    case "command_submitted":
      return "thinking";
    case "command_result":
      if (event.requiresApproval) return "confirm";
      if (event.executed) return "acting";
      return "idle";
    case "action_settled":
      return current === "acting" ? "listening" : current;
  }
}

export function activityPresentation(state: IslandActivityState): IslandActivityPresentation {
  switch (state) {
    case "idle":
      return { state, label: "Ready", dotColor: "#94A3B8", pulse: false };
    case "listening":
      return { state, label: "Listening", dotColor: "var(--lg-accent)", pulse: true };
    case "thinking":
      return { state, label: "Thinking", dotColor: "var(--lg-secondary)", pulse: true };
    case "acting":
      return { state, label: "Acting", dotColor: "#34D399", pulse: true };
    case "confirm":
      return { state, label: "Confirm", dotColor: "#F59E0B", pulse: true };
    case "preempted":
      return { state, label: "Stopped", dotColor: "#F43F5E", pulse: false };
  }
}

export function DynamicIslandWindow({
  mode,
  onModeChange,
  voiceListening,
  onToggleVoice,
  onStartVoice,
  onStopVoice,
  voiceMode = "local_whisper",
  voicePipelineState = "idle",
  voiceError = null,
  lastAssistantReply = null,
  onVoiceModeChange,
  surface: _surface,
  waveformBars,
  statusText,
  lastTranscript,
  pendingApprovalCount = 0,
  onOpenApprovalPopup,
  onSubmitCommand,
  onEmergencyStop,
  liveBroker = false,
  framelessWindow = true,
  isLight,
}: DynamicIslandWindowProps) {
  const [inputExpanded, setInputExpanded] = useState(false);
  const [draft, setDraft] = useState("");
  const [isThinking, setIsThinking] = useState(false);
  const [isActing, setIsActing] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [pttHeld, setPttHeld] = useState(false);
  const [lastEscAt, setLastEscAt] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const pttStartedCaptureRef = useRef(false);
  const actingTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (actingTimerRef.current !== null) {
        window.clearTimeout(actingTimerRef.current);
      }
    };
  }, []);

  // Only open browser getUserMedia in standalone preview; when liveBroker is connected,
  // drive waveforms strictly from broker /v1/events to prevent duplicate mic contention.
  const mic = useMicAnalyser(!liveBroker && voiceListening && mode !== "preempted");

  const activity = deriveIslandActivityState({
    mode,
    voiceListening: voiceListening || pttHeld,
    isThinking,
    isActing,
    pendingApprovalCount,
  });
  const badge = activityPresentation(activity);
  const liveStatusLine = submitError
    ? `Error: ${submitError}`
    : voiceError
      ? `Voice error: ${voiceError}`
      : voicePipelineState === "speaking" && lastAssistantReply
        ? `Speaking: ${lastAssistantReply}`
        : voicePipelineState === "hearing" && lastTranscript
          ? `Hearing: ${lastTranscript}`
          : deriveIslandTalkStatus({
              activity,
              lastTranscript,
              statusText,
            });

  const brokerBars16 = normalizeWaveform16(waveformBars);
  const bars16 =
    !liveBroker && mic.micActive
      ? mic.bars.map((val, idx) => Math.max(val, Math.round((brokerBars16[idx] ?? 12) * 0.45)))
      : brokerBars16;

  const activeVoiceInfo =
    VOICE_MODES.find((v) => v.id === voiceMode) ?? VOICE_MODES[0];

  const cycleVoiceMode = () => {
    if (!onVoiceModeChange) return;
    const idx = VOICE_MODES.findIndex((v) => v.id === voiceMode);
    const next = VOICE_MODES[(idx + 1) % VOICE_MODES.length];
    onVoiceModeChange(next.id);
  };

  useEffect(() => {
    if (inputExpanded) {
      inputRef.current?.focus();
    }
  }, [inputExpanded]);

  // Hold Space (only when not on typing or interactive elements) for Push-to-Talk,
  // release cleanly on window blur, and handle Double-Escape instant preemption.
  useEffect(() => {
    const releasePtt = () => {
      if (!pttStartedCaptureRef.current && !pttHeld) return;
      const startedHere = pttStartedCaptureRef.current;
      pttStartedCaptureRef.current = false;
      setPttHeld(false);
      if (startedHere) {
        if (onStopVoice) {
          onStopVoice();
        } else if (voiceListening) {
          onToggleVoice();
        }
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        const now = Date.now();
        if (now - lastEscAt <= 450) {
          onEmergencyStop();
          setInputExpanded(false);
          setLastEscAt(0);
        } else {
          setLastEscAt(now);
          if (inputExpanded) setInputExpanded(false);
        }
        return;
      }

      if (
        e.code === "Space" &&
        !e.repeat &&
        !isInteractiveOrTypingTarget(e.target) &&
        !inputExpanded
      ) {
        e.preventDefault();
        setPttHeld(true);
        if (!voiceListening && mode !== "preempted") {
          pttStartedCaptureRef.current = true;
          if (onStartVoice) {
            onStartVoice();
          } else {
            onToggleVoice();
          }
        }
      }
    };

    const onKeyUp = (e: KeyboardEvent) => {
      if (e.code === "Space" && (pttHeld || pttStartedCaptureRef.current)) {
        e.preventDefault();
        releasePtt();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("keyup", onKeyUp);
    window.addEventListener("blur", releasePtt);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
      window.removeEventListener("blur", releasePtt);
    };
  }, [
    lastEscAt,
    inputExpanded,
    onEmergencyStop,
    pttHeld,
    voiceListening,
    mode,
    onToggleVoice,
    onStartVoice,
    onStopVoice,
  ]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || !onSubmitCommand) return;
    setDraft("");
    setSubmitError(null);
    setIsThinking(true);
    try {
      const res = await onSubmitCommand(text);
      setIsThinking(false);
      if (res && res.executed) {
        setIsActing(true);
        if (actingTimerRef.current !== null) {
          window.clearTimeout(actingTimerRef.current);
        }
        actingTimerRef.current = window.setTimeout(() => {
          actingTimerRef.current = null;
          setIsActing(false);
        }, 1800);
      }
    } catch (err) {
      setIsThinking(false);
      setSubmitError(err instanceof Error ? err.message : String(err));
    }
  };

  const mutedText = isLight ? "text-slate-600" : "text-zinc-400";
  const subtleBtn = isLight
    ? "bg-slate-900/6 text-slate-700 hover:bg-slate-900/12"
    : "bg-white/8 text-zinc-200 hover:bg-white/14";

  const activeWave = (voiceListening || pttHeld) && mode !== "preempted";

  const content = (
    <div className="flex flex-col items-center gap-2 w-full max-w-[656px]">
      {/* Primary Floating Liquid Glass Pill */}
      <div
        data-tauri-drag-region={framelessWindow ? "" : undefined}
        className="lg-island flex w-full items-center justify-between gap-2.5 rounded-full px-3 py-2 select-none transition-all duration-300"
      >
        {/* Prominent Glowing Mic Button */}
        <div className="flex items-center gap-2.5 min-w-0">
          <button
            type="button"
            onClick={() => {
              if (mode === "preempted") {
                onModeChange("hands_free_auto");
              } else {
                onToggleVoice();
              }
            }}
            aria-label={activeWave ? "Stop listening" : "Start talking"}
            title={
              activeWave
                ? "Listening — click to mute (or release Space)"
                : "Click mic or press Alt+Space to talk"
            }
            className="relative flex h-10 w-10 shrink-0 items-center justify-center rounded-full transition-all duration-200"
            style={{
              background: activeWave
                ? "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))"
                : isLight
                  ? "rgba(15, 23, 42, 0.1)"
                  : "rgba(255, 255, 255, 0.12)",
              color: activeWave ? "#071018" : undefined,
              boxShadow: activeWave
                ? "0 0 22px 2px rgba(var(--lg-accent-rgb), 0.65)"
                : undefined,
            }}
          >
            {activeWave && (
              <span
                className="absolute inset-0 rounded-full animate-ping opacity-30"
                style={{ backgroundColor: "var(--lg-accent)" }}
              />
            )}
            {activeWave ? (
              <Mic className="relative h-4 w-4" />
            ) : (
              <MicOff className="relative h-4 w-4 opacity-75" />
            )}
          </button>

          {/* Live 16-Bar Liquid Glass Acoustic Waveform */}
          <div
            className="flex items-center gap-[2.5px] h-7 px-1"
            aria-label="Live 16-bar acoustic waveform"
          >
            {bars16.map((amp, idx) => {
              const clamped = Math.max(10, Math.min(100, amp));
              const heightPx = activeWave ? Math.round((clamped / 100) * 24) : 4;
              return (
                <span
                  key={idx}
                  className="w-[2.5px] rounded-full transition-all duration-100"
                  style={{
                    height: `${Math.max(4, heightPx)}px`,
                    opacity: activeWave ? 0.95 : 0.3,
                    backgroundColor:
                      activity === "preempted"
                        ? "#F43F5E"
                        : activity === "confirm"
                          ? "#F59E0B"
                          : idx % 2 === 0
                            ? "var(--lg-accent)"
                            : "var(--lg-secondary)",
                  }}
                />
              );
            })}
          </div>

          {/* Crystal-Clear Talk & Act Status Line */}
          <button
            type="button"
            onClick={() => {
              if (activity === "confirm" && onOpenApprovalPopup) {
                onOpenApprovalPopup();
              } else {
                setInputExpanded((v) => !v);
              }
            }}
            className="flex flex-col text-left min-w-0 group"
            title={
              activity === "confirm"
                ? "Click to inspect pending approval"
                : "Click to type a command silently"
            }
          >
            <div className="flex items-center gap-1.5">
              <span
                className="inline-flex h-2 w-2 rounded-full shrink-0"
                style={{
                  backgroundColor: badge.dotColor,
                  boxShadow: `0 0 8px ${badge.dotColor}`,
                }}
              />
              <span className="text-xs font-semibold tracking-tight">{badge.label}</span>
              {activity === "confirm" && (
                <span
                  className={`inline-flex items-center gap-0.5 rounded-full px-1.5 py-0.5 text-[9px] font-bold ${
                    isLight
                      ? "bg-amber-500/20 text-amber-800"
                      : "bg-amber-500/20 text-amber-300"
                  }`}
                >
                  <ShieldAlert className="h-2.5 w-2.5" />
                  {pendingApprovalCount}
                </span>
              )}
            </div>
            <span className={`text-[11px] truncate max-w-[205px] ${mutedText}`}>
              {liveStatusLine}
            </span>
          </button>
        </div>

        {/* Right Controls: Voice Mode Pill + Expand Type Box + Emergency Stop */}
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={cycleVoiceMode}
            title={`Voice engine: ${activeVoiceInfo.detail} (click to switch)`}
            className={`hidden sm:inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[10px] font-semibold transition ${subtleBtn}`}
          >
            <Volume2 className="h-3 w-3" style={{ color: "var(--lg-accent-ink)" }} />
            <span>{activeVoiceInfo.shortLabel}</span>
          </button>

          <button
            type="button"
            onClick={() => setInputExpanded((v) => !v)}
            aria-label="Toggle inline command input"
            title="Type a command silently"
            className={`flex h-8 w-8 items-center justify-center rounded-full transition ${subtleBtn}`}
            style={
              inputExpanded
                ? {
                    backgroundColor: "rgba(var(--lg-accent-rgb), 0.22)",
                    color: "var(--lg-accent-ink)",
                  }
                : undefined
            }
          >
            <Command className="h-3.5 w-3.5" />
          </button>

          <button
            type="button"
            onClick={() => {
              if (mode === "preempted") {
                onModeChange("hands_free_auto");
              } else {
                onEmergencyStop();
              }
            }}
            aria-label={mode === "preempted" ? "Resume session" : "Emergency Stop (Escx2)"}
            title={mode === "preempted" ? "Resume session" : "Emergency Stop (Esc×2)"}
            className={`flex h-8 items-center justify-center gap-1 rounded-full px-2.5 text-[11px] font-semibold transition ${
              mode === "preempted"
                ? isLight
                  ? "bg-emerald-500/20 text-emerald-800 hover:bg-emerald-500/30"
                  : "bg-emerald-500/20 text-emerald-300 hover:bg-emerald-500/30"
                : isLight
                  ? "bg-rose-500/15 text-rose-700 hover:bg-rose-500/25"
                  : "bg-rose-500/20 text-rose-400 hover:bg-rose-500/30"
            }`}
          >
            {mode === "preempted" ? (
              <>
                <Sparkles className="h-3 w-3" />
                <span>Resume</span>
              </>
            ) : (
              <>
                <Square className="h-2.5 w-2.5 fill-current" />
                <span className="hidden sm:inline">Esc×2</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Clean Expandable Inline Text Command Box */}
      {inputExpanded && (
        <form
          onSubmit={handleSubmit}
          className="lg-island flex w-full items-center gap-2 rounded-full px-4 py-1.5 transition-all"
        >
          <input
            ref={inputRef}
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Type silently (e.g. 'scroll down', 'open mail') · Enter to run · Esc to close"
            className="flex-1 bg-transparent text-xs outline-none placeholder:opacity-60"
          />
          <button
            type="submit"
            disabled={!draft.trim() || isThinking}
            className="flex items-center gap-1 rounded-full px-3 py-1 text-[11px] font-semibold transition disabled:opacity-40"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.22)",
              color: "var(--lg-accent-ink)",
            }}
          >
            <Send className="h-3 w-3" />
            {isThinking ? "Thinking…" : "Act"}
          </button>
        </form>
      )}
    </div>
  );

  if (framelessWindow) {
    return (
      <div className="flex h-screen w-screen items-start justify-center bg-transparent px-2 pt-2">
        {content}
      </div>
    );
  }

  return <div className="flex w-full justify-center py-2">{content}</div>;
}
