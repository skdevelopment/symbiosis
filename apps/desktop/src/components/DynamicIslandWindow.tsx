import { useEffect, useRef, useState } from "react";
import {
  Command,
  Mic,
  MicOff,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import type {
  ExecutionSurface,
  IslandActivityState,
  OperatingMode,
  SessionCommandResponse,
} from "../types";

export interface DynamicIslandWindowProps {
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  surface: ExecutionSurface;
  waveformBars: number[];
  statusText: string;
  pendingApprovalCount?: number;
  onSubmitCommand?: (text: string) => Promise<SessionCommandResponse | void>;
  onEmergencyStop: () => void;
  framelessWindow?: boolean;
  isLight: boolean;
}

export interface IslandActivityPresentation {
  state: IslandActivityState;
  label: string;
  dotColor: string;
  pulse: boolean;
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
      return { state, label: "Idle", dotColor: "#94A3B8", pulse: false };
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
  surface,
  waveformBars,
  statusText,
  pendingApprovalCount = 0,
  onSubmitCommand,
  onEmergencyStop,
  framelessWindow = true,
  isLight,
}: DynamicIslandWindowProps) {
  const [inputExpanded, setInputExpanded] = useState(false);
  const [draft, setDraft] = useState("");
  const [isThinking, setIsThinking] = useState(false);
  const [isActing, setIsActing] = useState(false);
  const [lastEscAt, setLastEscAt] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const activity = deriveIslandActivityState({
    mode,
    voiceListening,
    isThinking,
    isActing,
    pendingApprovalCount,
  });
  const badge = activityPresentation(activity);
  const bars = waveformBars.length > 0 ? waveformBars : [18, 42, 74, 56, 30, 62, 48, 22];

  useEffect(() => {
    if (inputExpanded) {
      inputRef.current?.focus();
    }
  }, [inputExpanded]);

  // Double-Escape preemption fallback inside the Dynamic Island window.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      const now = Date.now();
      if (now - lastEscAt <= 450) {
        onEmergencyStop();
        setInputExpanded(false);
        setLastEscAt(0);
      } else {
        setLastEscAt(now);
        if (inputExpanded) {
          setInputExpanded(false);
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [lastEscAt, inputExpanded, onEmergencyStop]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || !onSubmitCommand) return;
    setDraft("");
    setIsThinking(true);
    try {
      const res = await onSubmitCommand(text);
      setIsThinking(false);
      if (res && res.executed) {
        setIsActing(true);
        window.setTimeout(() => setIsActing(false), 1800);
      }
    } catch {
      setIsThinking(false);
    }
  };

  const mutedText = isLight ? "text-slate-600" : "text-zinc-400";
  const subtleBtn = isLight
    ? "bg-slate-900/5 text-slate-700 hover:bg-slate-900/10"
    : "bg-white/8 text-zinc-200 hover:bg-white/14";

  const content = (
    <div className="flex flex-col items-center gap-2 w-full max-w-[596px]">
      {/* Primary Floating Liquid Glass Pill */}
      <div
        data-tauri-drag-region={framelessWindow ? "" : undefined}
        className="lg-island flex w-full items-center justify-between gap-3 rounded-full px-4 py-2.5 select-none transition-all duration-300"
      >
        {/* Glowing Status Indicator + Mic / Waveform */}
        <div className="flex items-center gap-2.5 min-w-0">
          <button
            type="button"
            onClick={() => {
              if (mode === "preempted") {
                onModeChange("confirm_risky");
              } else {
                onToggleVoice();
              }
            }}
            title={voiceListening ? "Mute voice" : "Start listening"}
            className={`flex items-center gap-2 rounded-full px-3 py-1.5 text-xs font-medium transition ${subtleBtn}`}
          >
            <span className="relative flex h-2.5 w-2.5 shrink-0">
              {badge.pulse && (
                <span
                  className="absolute inline-flex h-full w-full animate-ping rounded-full opacity-60"
                  style={{ backgroundColor: badge.dotColor }}
                />
              )}
              <span
                className="relative inline-flex h-2.5 w-2.5 rounded-full"
                style={{
                  backgroundColor: badge.dotColor,
                  boxShadow: `0 0 10px ${badge.dotColor}`,
                }}
              />
            </span>

            {voiceListening && mode !== "preempted" ? (
              <Mic className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--lg-accent)" }} />
            ) : (
              <MicOff className="h-3.5 w-3.5 shrink-0 opacity-60" />
            )}

            <div className="flex items-center gap-[3px] h-5" aria-label="Live acoustic waveform">
              {bars.slice(0, 8).map((amp, idx) => {
                const clamped = Math.max(12, Math.min(100, amp));
                const activeWave = voiceListening && mode !== "preempted";
                const heightPx = activeWave ? Math.round((clamped / 100) * 20) : 4;
                return (
                  <span
                    key={idx}
                    className="w-[2.5px] rounded-full transition-all duration-150"
                    style={{
                      height: `${Math.max(4, heightPx)}px`,
                      opacity: activeWave ? 0.95 : 0.35,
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
          </button>

          {/* Status Readout (click to expand inline text command input) */}
          <button
            type="button"
            onClick={() => setInputExpanded((v) => !v)}
            className="flex flex-col text-left min-w-0 group"
            title="Click to expand quick command input"
          >
            <div className="flex items-center gap-1.5">
              <span className="text-xs font-semibold tracking-tight">{badge.label}</span>
              <span
                className={`rounded-full px-1.5 py-0.2 text-[9px] font-medium ${
                  isLight ? "bg-slate-900/8 text-slate-600" : "bg-white/10 text-zinc-300"
                }`}
              >
                {surface === "foreground_primary" ? "FG" : "BG"}
              </span>
              {activity === "confirm" ? (
                <ShieldAlert className="h-3 w-3 text-amber-400" />
              ) : (
                <ShieldCheck className="h-3 w-3" style={{ color: "var(--lg-accent)" }} />
              )}
            </div>
            <span className={`text-[10px] truncate max-w-[190px] ${mutedText}`}>
              {statusText || "Click to type a command · Alt+Space"}
            </span>
          </button>
        </div>

        {/* Right Controls: Quick Input Toggle + 1-Click Emergency Stop (×) */}
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={() => setInputExpanded((v) => !v)}
            aria-label="Toggle quick command input"
            title="Quick command input"
            className={`flex h-7 w-7 items-center justify-center rounded-full transition ${subtleBtn}`}
            style={
              inputExpanded
                ? {
                    backgroundColor: "rgba(var(--lg-accent-rgb), 0.22)",
                    color: "var(--lg-accent)",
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
                onModeChange("confirm_risky");
              } else {
                onEmergencyStop();
              }
            }}
            aria-label={mode === "preempted" ? "Resume session" : "Emergency Stop"}
            title={mode === "preempted" ? "Resume session" : "Emergency Stop (Esc×2)"}
            className={`flex h-7 items-center justify-center gap-1 rounded-full px-2.5 text-xs font-semibold transition ${
              mode === "preempted"
                ? "bg-emerald-500/20 text-emerald-300 hover:bg-emerald-500/30"
                : "bg-rose-500/20 text-rose-400 hover:bg-rose-500/30"
            }`}
          >
            {mode === "preempted" ? (
              <>
                <Sparkles className="h-3 w-3" />
                <span>Resume</span>
              </>
            ) : (
              <X className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Expand-on-Click Inline Quick Command Bar */}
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
            placeholder="Command Symbiosis (Enter to run · Esc to close · Esc×2 Stop)..."
            className="flex-1 bg-transparent text-xs outline-none placeholder:opacity-55"
          />
          <button
            type="submit"
            disabled={!draft.trim() || isThinking}
            className="flex items-center gap-1 rounded-full px-3 py-1 text-[11px] font-semibold transition disabled:opacity-40"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.22)",
              color: "var(--lg-accent)",
            }}
          >
            <Send className="h-3 w-3" />
            {isThinking ? "Thinking…" : "Run"}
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
