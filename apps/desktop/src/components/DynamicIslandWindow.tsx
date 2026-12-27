import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowUpRight,
  Mic,
  MicOff,
  RotateCcw,
  ShieldAlert,
  Square,
  Volume2,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { normalizeWaveform16, useMicAnalyser } from "../lib/useMicAnalyser";
import type {
  ExecutionSurface,
  IslandActivityState,
  IslandAnchor,
  OperatingMode,
  SessionCommandResponse,
  VoiceEngineMode,
  VoicePipelineState,
} from "../types";

export const ISLAND_IDLE_HIDE_DELAY_MS = 4000;
export const ISLAND_HOVER_LEAVE_HIDE_DELAY_MS = 1200;

export interface DynamicIslandWindowProps {
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  voicePipelineState?: VoicePipelineState;
  voiceError?: string | null;
  isSpeaking?: boolean;
  assistantReply?: string | null;
  lastAssistantReply?: string | null;
  onToggleVoice: () => void;
  onStartVoice?: () => void;
  onStopVoice?: () => void;
  voiceMode?: VoiceEngineMode;
  onVoiceModeChange?: (next: VoiceEngineMode) => void;
  surface: ExecutionSurface;
  waveformBars: number[];
  statusText: string;
  lastTranscript?: string | null;
  pendingApprovalCount?: number;
  pendingApprovalSummary?: string | null;
  onOpenApprovalPopup?: () => void;
  onDenyQuickConfirm?: () => void;
  onSubmitCommand?: (text: string) => Promise<SessionCommandResponse | void>;
  onEmergencyStop: () => void;
  onOpenStudio?: () => void;
  onSetClickThrough?: (ignore: boolean) => void;
  anchor?: IslandAnchor;
  autoHide?: boolean;
  edgeHover?: boolean;
  edgeHovered?: boolean;
  summonNonce?: number;
  liveBroker?: boolean;
  framelessWindow?: boolean;
  windowVisible?: boolean;
  isLight: boolean;
}

export interface IslandActivityPresentation {
  state: IslandActivityState;
  label: string;
  dotColor: string;
  pulse: boolean;
}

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

/** Pure state derivation mapping runtime mode, voice pipeline state, and pending approvals to Island state. */
export function deriveIslandActivityState(input: {
  mode: OperatingMode;
  voiceListening: boolean;
  voicePipelineState?: VoicePipelineState;
  isThinking: boolean;
  isActing: boolean;
  isSpeaking?: boolean;
  pendingApprovalCount: number;
}): IslandActivityState {
  if (input.mode === "preempted") return "preempted";
  if (input.pendingApprovalCount > 0) return "confirm";
  if (input.voicePipelineState === "error") return "error";
  if (input.voicePipelineState === "reconnecting") return "reconnecting";
  if (input.isThinking || input.voicePipelineState === "thinking") return "thinking";
  if (input.isActing || input.voicePipelineState === "acting") return "acting";
  if (input.isSpeaking || input.voicePipelineState === "speaking") return "speaking";
  if (input.voicePipelineState === "hearing") return "hearing";
  if (input.voiceListening || input.voicePipelineState === "listening") return "listening";
  return "idle";
}

/** Pure helper determining whether the Dynamic Island should remain pulled out from the screen edge. */
export function shouldIslandBeRevealed(input: {
  activity: IslandActivityState;
  voicePipelineState?: VoicePipelineState;
  autoHide: boolean;
  pointerInside: boolean;
  edgeHovered: boolean;
  recentActivityActive: boolean;
}): boolean {
  if (!input.autoHide) return true;
  if (input.activity !== "idle") return true;
  if (input.voicePipelineState && input.voicePipelineState !== "idle") return true;
  if (input.pointerInside || input.edgeHovered) return true;
  if (input.recentActivityActive) return true;
  return false;
}

/**
 * Pure guard deciding whether the Dynamic Island should invoke native click-through IPC
 * (`set_island_click_through`). Avoids invoking it while the native island window or document
 * is hidden (preventing GTK/Wayland click-through updates on unrealized windows).
 */
export function shouldApplyIslandClickThrough(input: {
  framelessWindow: boolean;
  windowVisible: boolean;
  documentHidden?: boolean;
}): boolean {
  return input.framelessWindow && input.windowVisible && input.documentHidden !== true;
}

/** Pure human-readable status copy for the Dynamic Island. */
export function deriveIslandTalkStatus(input: {
  activity: IslandActivityState;
  voiceError?: string | null;
  lastTranscript?: string | null;
  assistantReply?: string | null;
  pendingApprovalSummary?: string | null;
  statusText?: string;
}): string {
  if (input.activity === "error" || input.voiceError) {
    return `Voice error: ${input.voiceError || input.statusText || "Check microphone"}`;
  }
  switch (input.activity) {
    case "preempted":
      return "Stopped · Tap Resume";
    case "confirm":
      return input.pendingApprovalSummary || "Approval needed";
    case "speaking":
      return input.assistantReply ? `Speaking: ${input.assistantReply}` : "Speaking reply…";
    case "acting":
      return input.statusText && input.statusText !== "Click mic or press Alt+Space to talk"
        ? input.statusText
        : "Acting...";
    case "thinking":
      return input.lastTranscript ? `Heard: ${input.lastTranscript}` : "Thinking...";
    case "hearing":
      return input.lastTranscript ? `Hearing: ${input.lastTranscript}` : "Hearing speech…";
    case "reconnecting":
      return input.statusText && input.statusText !== "Click mic or press Alt+Space to talk"
        ? input.statusText
        : "Reconnecting voice…";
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
    | { type: "speaking_started" }
    | { type: "speaking_finished" }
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
    case "speaking_started":
      return current === "preempted" ? "preempted" : "speaking";
    case "speaking_finished":
      return current === "speaking" ? "idle" : current;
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
    case "hearing":
      return { state, label: "Hearing", dotColor: "var(--lg-accent)", pulse: true };
    case "thinking":
      return { state, label: "Thinking", dotColor: "var(--lg-secondary)", pulse: true };
    case "acting":
      return { state, label: "Acting", dotColor: "#34D399", pulse: true };
    case "speaking":
      return { state, label: "Speaking", dotColor: "var(--lg-accent)", pulse: true };
    case "reconnecting":
      return { state, label: "Reconnecting", dotColor: "#F59E0B", pulse: true };
    case "error":
      return { state, label: "Voice Error", dotColor: "#F43F5E", pulse: true };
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
  voicePipelineState = "idle",
  voiceError = null,
  isSpeaking = false,
  assistantReply = null,
  lastAssistantReply = null,
  onToggleVoice,
  onStartVoice,
  onStopVoice,
  surface: _surface,
  waveformBars,
  statusText,
  lastTranscript,
  pendingApprovalCount = 0,
  pendingApprovalSummary = null,
  onOpenApprovalPopup,
  onDenyQuickConfirm,
  onEmergencyStop,
  onOpenStudio,
  onSetClickThrough,
  anchor = "top-center",
  autoHide = true,
  edgeHover = true,
  edgeHovered = false,
  summonNonce = 0,
  liveBroker = false,
  framelessWindow = true,
  windowVisible = true,
  isLight,
}: DynamicIslandWindowProps) {
  const [pointerInside, setPointerInside] = useState(false);
  const [recentActivityActive, setRecentActivityActive] = useState(true);
  const [pttHeld, setPttHeld] = useState(false);
  const [lastEscAt, setLastEscAt] = useState(0);
  const [dropCycle, setDropCycle] = useState(1);
  const pttStartedCaptureRef = useRef(false);
  const hideTimerRef = useRef<number | null>(null);
  const wasRevealedRef = useRef(true);

  const mic = useMicAnalyser(!liveBroker && voiceListening && mode !== "preempted");
  const effectiveReply = lastAssistantReply ?? assistantReply;

  const activity = deriveIslandActivityState({
    mode,
    voiceListening: voiceListening || pttHeld,
    voicePipelineState,
    isThinking: false,
    isActing: false,
    isSpeaking,
    pendingApprovalCount,
  });
  const badge = activityPresentation(activity);
  const liveStatusLine = deriveIslandTalkStatus({
    activity,
    voiceError,
    lastTranscript,
    assistantReply: effectiveReply,
    pendingApprovalSummary,
    statusText,
  });

  const isBottom = anchor === "bottom-center";

  // Keep island awake briefly after summoning or activity finishes, then smoothly tuck away.
  useEffect(() => {
    if (hideTimerRef.current !== null) {
      window.clearTimeout(hideTimerRef.current);
      hideTimerRef.current = null;
    }

    if (!autoHide) {
      setRecentActivityActive(true);
      return;
    }

    if (
      activity !== "idle" ||
      voicePipelineState !== "idle" ||
      pointerInside ||
      (edgeHover && edgeHovered)
    ) {
      setRecentActivityActive(true);
      return;
    }

    const delay =
      summonNonce > 0 ? ISLAND_IDLE_HIDE_DELAY_MS : ISLAND_HOVER_LEAVE_HIDE_DELAY_MS;
    hideTimerRef.current = window.setTimeout(() => {
      hideTimerRef.current = null;
      setRecentActivityActive(false);
    }, delay);

    return () => {
      if (hideTimerRef.current !== null) {
        window.clearTimeout(hideTimerRef.current);
        hideTimerRef.current = null;
      }
    };
  }, [activity, voicePipelineState, autoHide, pointerInside, edgeHover, edgeHovered, summonNonce]);

  useEffect(() => {
    if (summonNonce > 0) {
      setRecentActivityActive(true);
    }
  }, [summonNonce]);

  const revealed = shouldIslandBeRevealed({
    activity,
    voicePipelineState,
    autoHide,
    pointerInside,
    edgeHovered: edgeHover && edgeHovered,
    recentActivityActive,
  });

  // Trigger liquid-drop meniscus animation when pulling out & toggle click-through when tucked.
  useEffect(() => {
    if (revealed && !wasRevealedRef.current) {
      setDropCycle((n) => n + 1);
    }
    wasRevealedRef.current = revealed;

    const docHidden = typeof document !== "undefined" ? document.hidden : false;
    if (
      !onSetClickThrough ||
      !shouldApplyIslandClickThrough({
        framelessWindow,
        windowVisible,
        documentHidden: docHidden,
      })
    ) {
      return undefined;
    }
    if (revealed) {
      onSetClickThrough(false);
    } else {
      const timer = window.setTimeout(() => {
        if (typeof document !== "undefined" && document.hidden) return;
        onSetClickThrough(true);
      }, 310);
      return () => window.clearTimeout(timer);
    }
    return undefined;
  }, [revealed, framelessWindow, windowVisible, onSetClickThrough]);

  // Keyboard shortcuts: Double-Escape stops immediately; Space hold for Push-to-Talk.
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
          setLastEscAt(0);
        } else {
          setLastEscAt(now);
        }
        return;
      }

      if (e.code === "Space" && !e.repeat && !isInteractiveOrTypingTarget(e.target)) {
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
    onEmergencyStop,
    pttHeld,
    voiceListening,
    mode,
    onToggleVoice,
    onStartVoice,
    onStopVoice,
  ]);

  const brokerBars16 = normalizeWaveform16(waveformBars);
  const bars16 =
    !liveBroker && mic.micActive
      ? mic.bars.map((val, idx) => Math.max(val, Math.round((brokerBars16[idx] ?? 12) * 0.45)))
      : brokerBars16;

  const activeWave =
    (voiceListening ||
      pttHeld ||
      activity === "hearing" ||
      activity === "listening" ||
      activity === "speaking") &&
    mode !== "preempted" &&
    activity !== "error";
  const mutedText = isLight ? "text-slate-600" : "text-zinc-300/80";

  const alignClass =
    anchor === "top-left"
      ? "items-start justify-start pl-2"
      : anchor === "top-right"
        ? "items-start justify-end pr-2"
        : isBottom
          ? "items-end justify-center"
          : "items-start justify-center";

  const pillAnimClass = revealed
    ? isBottom
      ? "island-pill-revealed-bottom"
      : "island-pill-revealed-top"
    : isBottom
      ? "island-pill-hidden-bottom"
      : "island-pill-hidden-top";

  const pill = (
    <div
      className="relative flex flex-col items-center"
      onMouseEnter={() => setPointerInside(true)}
      onMouseLeave={() => setPointerInside(false)}
    >
      {/* Hidden SVG Metaball Gooey Filter for liquid-drop edge pull-out & snap */}
      <svg className="sr-only" width="0" height="0" aria-hidden="true">
        <defs>
          <filter id="liquid-goo">
            <feGaussianBlur in="SourceGraphic" stdDeviation="6" result="blur" />
            <feColorMatrix
              in="blur"
              mode="matrix"
              values="1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  0 0 0 22 -9"
              result="goo"
            />
            <feComposite in="SourceGraphic" in2="goo" operator="atop" />
          </filter>
        </defs>
      </svg>

      {/* Edge-attached Liquid Meniscus Droplet (stretches from monitor bezel & snaps off) */}
      {revealed && (
        <div
          key={`meniscus-${dropCycle}`}
          aria-hidden="true"
          style={{ filter: "url(#liquid-goo)" }}
          className={`pointer-events-none absolute left-1/2 -translate-x-1/2 z-0 ${
            isBottom ? "bottom-0" : "top-0"
          }`}
        >
          <div
            className={`h-5 w-24 rounded-full ${
              isBottom ? "island-meniscus-bottom" : "island-meniscus-top"
            }`}
            style={{
              background:
                "linear-gradient(180deg, rgba(var(--lg-surface-rgb, 11, 15, 23), 0.96), rgba(var(--lg-accent-rgb, 52, 211, 153), 0.52))",
            }}
          />
        </div>
      )}

      {/* Chromeless Floating Liquid Glass Pill — ZERO X button, ZERO OS toolbar */}
      <div
        key={`pill-${revealed ? dropCycle : "hidden"}`}
        role="region"
        aria-label="Symbiosis Dynamic Island"
        className={`lg-island-pill relative z-10 flex items-center gap-2.5 rounded-full px-2.5 py-2 select-none ${pillAnimClass}`}
        style={{
          minWidth: activity === "idle" ? "268px" : "352px",
          maxWidth: "528px",
        }}
      >
        {/* Left: Tactile Mic / Speaking / Error / Confirm Orb */}
        {activity === "speaking" ? (
          <div
            className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-full"
            style={{
              background: "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))",
              color: "#071018",
              boxShadow: "0 0 18px 1px rgba(var(--lg-accent-rgb), 0.55)",
            }}
          >
            <Volume2 className="h-4 w-4 animate-pulse" />
          </div>
        ) : activity === "error" ? (
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-rose-500/20 text-rose-400">
            <AlertCircle className="h-4 w-4" />
          </div>
        ) : activity === "confirm" ? (
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-amber-500/20 text-amber-400">
            <ShieldAlert className="h-4 w-4" />
          </div>
        ) : (
          <button
            type="button"
            onClick={() => {
              if (mode === "preempted") {
                onModeChange("hands_free_auto");
              } else {
                onToggleVoice();
              }
            }}
            aria-label={activeWave ? "Stop listening" : "Start listening"}
            className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-full transition-all duration-200 cursor-pointer"
            style={{
              background: activeWave
                ? "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))"
                : isLight
                  ? "rgba(15, 23, 42, 0.1)"
                  : "rgba(255, 255, 255, 0.12)",
              color: activeWave ? "#071018" : "var(--foreground)",
              boxShadow: activeWave
                ? "0 0 20px 2px rgba(var(--lg-accent-rgb), 0.65)"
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
              <MicOff className="relative h-4 w-4 opacity-80" />
            )}
          </button>
        )}

        {/* Center: Live 16-Bar Acoustic Waveform (Listening / Hearing / Speaking) */}
        {(activity === "listening" || activity === "hearing" || activity === "speaking") && (
          <div
            className="flex items-center gap-[2px] h-6 px-0.5 shrink-0"
            aria-label="Live 16-bar voice waveform"
          >
            {bars16.map((amp, idx) => {
              const clamped = Math.max(8, Math.min(100, amp));
              const heightPx = Math.round((clamped / 100) * 20);
              return (
                <span
                  key={idx}
                  className="w-[2px] rounded-full transition-all duration-75"
                  style={{
                    height: `${Math.max(4, heightPx)}px`,
                    backgroundColor:
                      idx % 2 === 0 ? "var(--lg-accent)" : "var(--lg-secondary)",
                  }}
                />
              );
            })}
          </div>
        )}

        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex items-center gap-1.5">
            <span
              className={`inline-flex h-2 w-2 rounded-full shrink-0 ${
                badge.pulse ? "animate-pulse" : ""
              }`}
              style={{
                backgroundColor: badge.dotColor,
                boxShadow: `0 0 8px ${badge.dotColor}`,
              }}
            />
            <span className="text-xs font-semibold tracking-tight text-foreground">
              {badge.label}
            </span>
          </div>
          <span
            className={`truncate text-[11px] max-w-[230px] ${
              activity === "error" ? "text-rose-400" : mutedText
            }`}
          >
            {liveStatusLine}
          </span>
        </div>

        {/* Right: Context-Aware Minimal Controls — ZERO X, ZERO OS Chrome */}
        <div className="flex items-center gap-1.5 shrink-0">
          {activity === "confirm" ? (
            <>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                onClick={() => {
                  if (onDenyQuickConfirm) {
                    onDenyQuickConfirm();
                  } else {
                    onEmergencyStop();
                  }
                }}
                className="rounded-full px-2.5 text-[11px]"
              >
                Cancel
              </Button>
              <Button
                type="button"
                size="xs"
                onClick={() => onOpenApprovalPopup?.()}
                className="rounded-full px-3 text-[11px] bg-amber-500 text-slate-950 hover:bg-amber-400"
              >
                Allow
              </Button>
            </>
          ) : activity === "preempted" ? (
            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={() => onModeChange("hands_free_auto")}
              className="rounded-full px-2.5 text-[11px] gap-1"
            >
              <RotateCcw className="h-3 w-3" />
              Resume
            </Button>
          ) : activity === "error" ? (
            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={() => onOpenStudio?.()}
              className="rounded-full px-2.5 text-[11px] gap-1"
            >
              <span>Open App</span>
              <ArrowUpRight className="h-3 w-3" />
            </Button>
          ) : activity === "acting" ||
            activity === "thinking" ||
            activity === "speaking" ||
            activity === "hearing" ||
            activity === "listening" ? (
            <Button
              type="button"
              size="xs"
              variant="destructive"
              onClick={onEmergencyStop}
              aria-label="Stop"
              className="rounded-full px-2.5 text-[11px] gap-1"
            >
              <Square className="h-2.5 w-2.5 fill-current" />
              Stop
            </Button>
          ) : (
            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={() => onOpenStudio?.()}
              aria-label="Open App"
              className="rounded-full px-2.5 text-[11px] gap-1"
            >
              <span>Open App</span>
              <ArrowUpRight className="h-3 w-3" />
            </Button>
          )}
        </div>
      </div>
    </div>
  );

  if (framelessWindow) {
    return (
      <div
        className={`flex h-screen w-screen bg-transparent overflow-hidden ${alignClass}`}
      >
        {pill}
      </div>
    );
  }

  return (
    <div className="relative flex w-full min-h-[76px] items-start justify-center overflow-visible">
      {pill}
    </div>
  );
}
