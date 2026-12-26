import { Mic, MicOff, ShieldCheck, PauseCircle, MousePointer2 } from "lucide-react";
import type { ExecutionSurface, OperatingMode } from "../types";

interface FloatingIslandPreviewProps {
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  surface: ExecutionSurface;
  compact?: boolean;
  isLight: boolean;
}

const MODE_LABELS: Record<OperatingMode, string> = {
  observe: "Observe",
  assist: "Assist HUD",
  confirm_risky: "Confirm Risky",
  preempted: "Preempted",
};

const WAVE_BARS = [
  { h: 10, delay: "0ms" },
  { h: 20, delay: "120ms" },
  { h: 26, delay: "240ms" },
  { h: 16, delay: "80ms" },
  { h: 24, delay: "300ms" },
  { h: 18, delay: "180ms" },
  { h: 12, delay: "60ms" },
];

export function FloatingIslandPreview({
  mode,
  onModeChange,
  voiceListening,
  onToggleVoice,
  surface,
  compact = false,
  isLight,
}: FloatingIslandPreviewProps) {
  const mutedText = isLight ? "text-slate-600" : "text-zinc-400";
  const subtlePill = isLight
    ? "bg-slate-900/5 text-slate-700 hover:bg-slate-900/10"
    : "bg-white/5 text-zinc-200 hover:bg-white/10";

  return (
    <div className={`flex flex-col items-center justify-center ${compact ? "gap-4 py-3" : "gap-7 py-10"}`}>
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

      {/* Floating Dynamic Island */}
      <div className="lg-island flex flex-wrap items-center justify-center gap-3.5 rounded-full px-5 py-3 transition-all duration-300">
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

          <div className="flex items-center gap-0.5 h-6" aria-label="Acoustic waveform">
            {WAVE_BARS.map((bar, idx) => (
              <span
                key={idx}
                className={voiceListening ? "lg-wave-bar w-0.5 rounded-full" : "w-0.5 rounded-full opacity-30"}
                style={{
                  height: voiceListening ? `${bar.h}px` : "5px",
                  animationDelay: bar.delay,
                  backgroundColor: "var(--lg-accent)",
                }}
              />
            ))}
          </div>

          <span>{voiceListening ? "Listening" : "Muted"}</span>
        </button>

        <div className={`h-5 w-px ${isLight ? "bg-slate-900/15" : "bg-white/15"}`} />

        {/* Status & Primary Foreground Control Readout */}
        <div className="flex items-center gap-2.5 text-xs">
          <MousePointer2 className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
          <div className="flex flex-col leading-tight">
            <span className="font-semibold tracking-tight">{MODE_LABELS[mode]}</span>
            <span className={`text-[10px] ${mutedText}`}>
              {surface === "foreground_primary"
                ? "Foreground Voice · BG Bonus Ready"
                : "Best-Effort Background Active"}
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
        <div className="flex items-center gap-1.5 text-xs font-medium" style={{ color: "var(--lg-accent)" }}>
          <ShieldCheck className="h-3.5 w-3.5" />
          <span>Sealed L0</span>
        </div>

        <button
          type="button"
          onClick={() => onModeChange(mode === "preempted" ? "confirm_risky" : "preempted")}
          className="flex items-center gap-1 rounded-full bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-400 hover:bg-rose-500/25 transition"
        >
          <PauseCircle className="h-3.5 w-3.5" />
          {mode === "preempted" ? "Resume" : "Stop"}
        </button>
      </div>

      {/* Mode Switcher */}
      {!compact && (
        <div className="flex flex-wrap items-center justify-center gap-2">
          {(Object.keys(MODE_LABELS) as OperatingMode[]).map((item) => {
            const selected = mode === item;
            return (
              <button
                key={item}
                type="button"
                onClick={() => onModeChange(item)}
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
