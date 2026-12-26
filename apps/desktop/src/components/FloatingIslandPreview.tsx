import { useState } from "react";
import { Mic, MicOff, ShieldCheck, PauseCircle, MousePointer2, Send } from "lucide-react";
import type { ExecutionSurface, OperatingMode } from "../types";

interface FloatingIslandPreviewProps {
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  surface: ExecutionSurface;
  waveformBars: number[];
  statusText: string;
  onEmergencyStop: () => void;
  onSubmitCommand?: (text: string) => Promise<void>;
  compact?: boolean;
  framelessWindow?: boolean;
  isLight: boolean;
}

const MODE_LABELS: Record<OperatingMode, string> = {
  hands_free_auto: "Hands-Free Auto",
  observe: "Dry-Run",
  assist: "Guide",
  confirm_risky: "Confirm Risky",
  preempted: "Preempted",
};

export function FloatingIslandPreview({
  mode,
  onModeChange,
  voiceListening,
  onToggleVoice,
  surface,
  waveformBars,
  statusText,
  onEmergencyStop,
  onSubmitCommand,
  compact = false,
  framelessWindow = false,
  isLight,
}: FloatingIslandPreviewProps) {
  const [commandDraft, setCommandDraft] = useState("");
  const mutedText = isLight ? "text-slate-600" : "text-zinc-400";
  const subtlePill = isLight
    ? "bg-slate-900/5 text-slate-700 hover:bg-slate-900/10"
    : "bg-white/5 text-zinc-200 hover:bg-white/10";

  const bars = waveformBars.length > 0 ? waveformBars : [18, 42, 74, 56, 30, 62, 48, 22];

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commandDraft.trim() || !onSubmitCommand) return;
    const text = commandDraft.trim();
    setCommandDraft("");
    await onSubmitCommand(text);
  };

  const islandPill = (
    <div
      data-tauri-drag-region={framelessWindow ? "" : undefined}
      className="lg-island flex flex-wrap items-center justify-center gap-3.5 rounded-full px-5 py-3 transition-all duration-300 select-none"
    >
      {/* Mic + Live Acoustic Waveform */}
      <button
        type="button"
        onClick={onToggleVoice}
        className={`flex items-center gap-2.5 rounded-full px-3.5 py-1.5 text-xs font-medium transition ${subtlePill}`}
      >
        {voiceListening ? (
          <Mic className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
        ) : (
          <MicOff className="h-3.5 w-3.5 opacity-60" />
        )}

        <div className="flex items-center gap-1 h-6" aria-label="Live acoustic waveform">
          {bars.slice(0, 10).map((amp, idx) => {
            const clamped = Math.max(12, Math.min(100, amp));
            const heightPx = voiceListening ? Math.round((clamped / 100) * 24) : 5;
            return (
              <span
                key={idx}
                className="w-0.5 rounded-full transition-all duration-200"
                style={{
                  height: `${Math.max(4, heightPx)}px`,
                  opacity: voiceListening ? 0.95 : 0.3,
                  backgroundColor:
                    mode === "preempted"
                      ? "#F43F5E"
                      : idx % 2 === 0
                        ? "var(--lg-accent)"
                        : "var(--lg-secondary)",
                }}
              />
            );
          })}
        </div>

        <span>{voiceListening ? "Listening" : "Muted"}</span>
      </button>

      <div className={`h-5 w-px ${isLight ? "bg-slate-900/15" : "bg-white/15"}`} />

      {/* Status & Primary Foreground Control Readout */}
      <div className="flex items-center gap-2.5 text-xs">
        <MousePointer2
          className="h-3.5 w-3.5"
          style={{ color: mode === "preempted" ? "#F43F5E" : "var(--lg-accent)" }}
        />
        <div className="flex flex-col leading-tight max-w-[200px]">
          <span className="font-semibold tracking-tight">{MODE_LABELS[mode]}</span>
          <span className={`text-[10px] truncate ${mutedText}`}>
            {statusText ||
              (surface === "foreground_primary"
                ? "Foreground Voice · BG Bonus Ready"
                : "Best-Effort Background Active")}
          </span>
        </div>
        <span
          className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            isLight ? "bg-slate-900/8 text-slate-700" : "bg-white/10 text-zinc-300"
          }`}
        >
          Esc×2 &lt;5ms
        </span>
      </div>

      <div className={`h-5 w-px ${isLight ? "bg-slate-900/15" : "bg-white/15"}`} />

      {/* Sealed Safety Indicator */}
      <div
        className="flex items-center gap-1.5 text-xs font-medium"
        style={{ color: "var(--lg-accent-ink)" }}
      >
        <ShieldCheck className="h-3.5 w-3.5" />
        <span>Sealed L0</span>
      </div>

      <button
        type="button"
        onClick={() => {
          if (mode === "preempted") {
            onModeChange("confirm_risky");
          } else {
            onEmergencyStop();
          }
        }}
        className="flex items-center gap-1 rounded-full bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-400 hover:bg-rose-500/25 transition"
      >
        <PauseCircle className="h-3.5 w-3.5" />
        {mode === "preempted" ? "Resume" : "Stop"}
      </button>
    </div>
  );

  if (framelessWindow) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-transparent p-2">
        {islandPill}
      </div>
    );
  }

  return (
    <div className={`flex flex-col items-center justify-center ${compact ? "gap-4 py-3" : "gap-6 py-4"}`}>
      {!compact && (
        <div className="text-center max-w-lg space-y-1.5">
          <p
            className="text-xs uppercase tracking-[0.2em] font-semibold"
            style={{ color: "var(--lg-accent)" }}
          >
            Liquid Glass Floating Dynamic Island
          </p>
          <p className={`text-sm ${mutedText}`}>
            Ambient hands-free voice HUD with live acoustic waveform, foreground control feedback,
            and instant hardware preemption. Consequential confirmations stay isolated inside{" "}
            <code className="font-mono text-xs opacity-90">symbiosis-approval</code>.
          </p>
        </div>
      )}

      {islandPill}

      {/* Quick Voice/Text Command Bar in Island View */}
      {!compact && onSubmitCommand && (
        <form
          onSubmit={handleSend}
          className="lg-glass flex w-full max-w-xl items-center gap-2 rounded-full px-4 py-2"
        >
          <input
            type="text"
            value={commandDraft}
            onChange={(e) => setCommandDraft(e.target.value)}
            placeholder="Speak or type a command through L0 SafetyGate (e.g. 'Focus docs tab' or 'Pay $450 invoice')..."
            className="flex-1 bg-transparent text-xs outline-none placeholder:opacity-55"
          />
          <button
            type="submit"
            disabled={!commandDraft.trim()}
            className="flex items-center gap-1 rounded-full px-3 py-1 text-xs font-semibold transition disabled:opacity-40"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
              color: "var(--lg-accent)",
            }}
          >
            <Send className="h-3 w-3" />
            Run
          </button>
        </form>
      )}

      {/* Mode Switcher */}
      {!compact && (
        <div className="flex flex-wrap items-center justify-center gap-2">
          {(Object.keys(MODE_LABELS) as OperatingMode[]).map((item) => {
            const selected = mode === item;
            return (
              <button
                key={item}
                type="button"
                onClick={() =>
                  item === "preempted" ? onEmergencyStop() : onModeChange(item)
                }
                className="lg-glass rounded-full px-3.5 py-1.5 text-xs font-medium transition"
                style={
                  selected
                    ? {
                        borderColor: "var(--lg-accent)",
                        color: "var(--lg-accent)",
                      }
                    : undefined
                }
              >
                {MODE_LABELS[item]}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
