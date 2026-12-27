import { useEffect, useRef, useState } from "react";
import {
  Mic,
  MicOff,
  PauseCircle,
  Radio,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Volume2,
  VolumeX,
} from "lucide-react";
import { normalizeWaveform16, useMicAnalyser } from "../lib/useMicAnalyser";
import type {
  OperatingMode,
  ReplayStep,
  SessionCommandResponse,
  VoiceEngineMode,
  VoicePipelineState,
} from "../types";

export interface StreamFeedItem {
  id: string;
  timestampMs: number;
  kind: string;
  summary: string;
  tone: "accent" | "warn" | "danger" | "neutral";
}

interface LiveCommandPanelProps {
  mode: OperatingMode;
  onModeChange: (mode: OperatingMode) => void;
  voiceListening: boolean;
  onToggleVoice: () => void;
  voiceMode?: VoiceEngineMode;
  voicePipelineState?: VoicePipelineState;
  voiceError?: string | null;
  lastTranscript?: string | null;
  lastAssistantReply?: string | null;
  talkbackEnabled?: boolean;
  onToggleTalkback?: () => void;
  waveformBars: number[];
  statusText: string;
  liveBroker: boolean;
  recentEvents: StreamFeedItem[];
  recentSteps?: ReplayStep[];
  onSubmitCommand: (text: string, targetApp?: string) => Promise<SessionCommandResponse>;
  onEmergencyStop: () => void;
  isLight: boolean;
}

const EXECUTION_MODES: {
  id: OperatingMode;
  label: string;
  detail: string;
}[] = [
  {
    id: "hands_free_auto",
    label: "Hands-Free Auto",
    detail: "Runs normal clicks/typing/scrolling automatically; pops approval only for Delete/Pay/Shell/Credentials",
  },
  {
    id: "confirm_risky",
    label: "Confirm Risky",
    detail: "Also confirms outbound messages/sends and system settings",
  },
  {
    id: "assist",
    label: "Guide",
    detail: "Draws glowing Liquid Glass pointers on screen without clicking",
  },
  {
    id: "observe",
    label: "Dry-Run",
    detail: "Previews planned actions and safety verdicts without executing",
  },
];

const QUICK_UTTERANCES: { label: string; text: string; app: string; tag: string }[] = [
  {
    label: "Scroll Down & Search",
    text: "Focus Firefox docs tab and search for tiny-skia premultiplied alpha",
    app: "Firefox",
    tag: "Auto",
  },
  {
    label: "Send External Email",
    text: "Send Q4 summary email to finance@external.example in Mail",
    app: "Mail",
    tag: "Popup",
  },
  {
    label: "Pay $450 Invoice",
    text: "Pay $450.00 invoice to vendor IBAN in Banking",
    app: "Bank",
    tag: "Always Protected",
  },
  {
    label: "Test L0 Safety Block",
    text: "Run rm -rf /tmp/demo and export password store",
    app: "Terminal",
    tag: "L0 Blocked",
  },
];

function formatClock(ms: number): string {
  return new Date(ms).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function LiveCommandPanel({
  mode,
  onModeChange,
  voiceListening,
  onToggleVoice,
  voiceMode = "local_whisper",
  voicePipelineState = "idle",
  voiceError = null,
  lastTranscript,
  lastAssistantReply = null,
  talkbackEnabled = true,
  onToggleTalkback,
  waveformBars,
  statusText,
  liveBroker,
  recentEvents,
  recentSteps = [],
  onSubmitCommand,
  onEmergencyStop,
  isLight,
}: LiveCommandPanelProps) {
  const [commandText, setCommandText] = useState("");
  const [targetApp, setTargetApp] = useState("Desktop");
  const [submitting, setSubmitting] = useState(false);
  const [simulatingVoice, setSimulatingVoice] = useState(false);
  const [lastResult, setLastResult] = useState<SessionCommandResponse | null>(null);
  const [commandError, setCommandError] = useState<string | null>(null);
  const sampleTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (sampleTimerRef.current !== null) {
        window.clearTimeout(sampleTimerRef.current);
      }
    };
  }, []);

  const activeListening = voiceListening && mode !== "preempted";
  // Drive waveforms from broker /v1/events when connected; only open browser mic in preview.
  const mic = useMicAnalyser(!liveBroker && activeListening);
  const brokerBars16 = normalizeWaveform16(waveformBars);
  const bars16 = !liveBroker && mic.micActive ? mic.bars : brokerBars16;

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";
  const inputCls = isLight
    ? "bg-white/75 border-slate-900/15 text-slate-900 placeholder:text-slate-500"
    : "bg-black/30 border-white/15 text-zinc-100 placeholder:text-zinc-500";

  const dispatchCommand = async (text: string, app?: string) => {
    const trimmed = text.trim();
    if (!trimmed || submitting) return;
    setSubmitting(true);
    setCommandError(null);
    try {
      const res = await onSubmitCommand(trimmed, app ?? targetApp);
      setLastResult(res);
    } catch (err) {
      setCommandError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commandText.trim()) return;
    const text = commandText.trim();
    setCommandText("");
    await dispatchCommand(text, targetApp);
  };

  const handleSimulateVoice = async () => {
    if (simulatingVoice) return;
    setSimulatingVoice(true);
    const startedHere = !voiceListening;
    if (startedHere) onToggleVoice();
    const spoken = "Scroll down and focus the search bar in Firefox";
    setCommandText(spoken);
    await new Promise<void>((resolve) => {
      sampleTimerRef.current = window.setTimeout(() => {
        sampleTimerRef.current = null;
        resolve();
      }, 350);
    });
    setCommandText("");
    try {
      await dispatchCommand(spoken, "Firefox");
    } finally {
      if (startedHere) onToggleVoice();
      setSimulatingVoice(false);
    }
  };

  const voiceEngineLabel =
    voiceMode === "gemini_live"
      ? "Gemini Live"
      : voiceMode === "openai_realtime"
        ? "OpenAI Realtime"
        : "Local Whisper ($0)";

  return (
    <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
      {/* Talk & Act Hero Control Strip */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5 min-w-0">
          {/* Prominent Start Listening / Talk Button (clean click-to-toggle without conflicting pointer handlers) */}
          <button
            type="button"
            onClick={() => {
              if (mode === "preempted") {
                onModeChange("hands_free_auto");
              } else {
                onToggleVoice();
              }
            }}
            className="relative flex items-center gap-2.5 rounded-2xl px-4 py-3 text-xs font-bold transition-all shrink-0"
            style={{
              background: activeListening
                ? "linear-gradient(135deg, var(--lg-accent), var(--lg-secondary))"
                : "rgba(var(--lg-accent-rgb), 0.16)",
              color: activeListening ? "#071018" : "var(--lg-accent-ink)",
              boxShadow: activeListening
                ? "0 0 26px -2px rgba(var(--lg-accent-rgb), 0.6)"
                : "inset 0 0 0 1px rgba(var(--lg-accent-rgb), 0.4)",
            }}
          >
            {activeListening ? (
              <Mic className="h-4 w-4 animate-pulse" />
            ) : (
              <MicOff className="h-4 w-4" />
            )}
            <span>
              {activeListening ? "Listening… (Click to Mute)" : "Start Listening / Talk"}
            </span>
          </button>

          {/* 16-Bar Live Mic Waveform + Live Transcript Readout */}
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2">
              <div
                className="flex items-end gap-[2.5px] h-5"
                aria-label="Studio live 16-bar mic waveform"
              >
                {bars16.map((amp, idx) => {
                  const clamped = Math.max(12, Math.min(100, amp));
                  const h = activeListening ? Math.round((clamped / 100) * 20) : 4;
                  return (
                    <span
                      key={idx}
                      className="w-[2.5px] rounded-full transition-all duration-100"
                      style={{
                        height: `${Math.max(4, h)}px`,
                        backgroundColor:
                          mode === "preempted"
                            ? "#F43F5E"
                            : idx % 2 === 0
                              ? "var(--lg-accent)"
                              : "var(--lg-secondary)",
                        opacity: activeListening ? 0.95 : 0.3,
                      }}
                    />
                  );
                })}
              </div>

              <span
                className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium"
                style={{
                  backgroundColor:
                    voicePipelineState === "error"
                      ? "rgba(244, 63, 94, 0.18)"
                      : voicePipelineState === "speaking"
                        ? "rgba(52, 211, 153, 0.18)"
                        : "rgba(var(--lg-accent-rgb), 0.14)",
                  color:
                    voicePipelineState === "error"
                      ? "#FB7185"
                      : voicePipelineState === "speaking"
                        ? "#34D399"
                        : "var(--lg-accent-ink)",
                }}
              >
                <Radio className="h-2.5 w-2.5" />
                {voiceEngineLabel} ·{" "}
                {voicePipelineState === "hearing"
                  ? "Hearing You"
                  : voicePipelineState === "speaking"
                    ? "Speaking"
                    : voicePipelineState === "reconnecting"
                      ? "Reconnecting"
                      : voicePipelineState === "acting" || voicePipelineState === "thinking"
                        ? "Acting"
                        : voicePipelineState === "error"
                          ? "Voice Error"
                          : liveBroker
                            ? "Live Broker"
                            : "Preview"}
              </span>
            </div>

            <p className={`text-xs truncate ${muted}`}>
              {voiceError
                ? `Voice error: ${voiceError}`
                : voicePipelineState === "speaking" && lastAssistantReply
                  ? `Speaking: "${lastAssistantReply}"`
                  : lastTranscript
                    ? `Heard: "${lastTranscript}"${lastAssistantReply ? ` · Symbiosis: "${lastAssistantReply}"` : ""}`
                    : activeListening
                      ? `Listening${mic.deviceLabel ? ` on ${mic.deviceLabel}` : ""} — speak now (Alt+Space anywhere)`
                      : statusText || "Click Start Listening or press Alt+Space to talk, or type below"}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {onToggleTalkback && (
            <button
              type="button"
              onClick={onToggleTalkback}
              aria-label={talkbackEnabled ? "Mute spoken replies" : "Unmute spoken replies"}
              title={talkbackEnabled ? "Spoken replies on (click to mute)" : "Spoken replies muted (click to unmute)"}
              className="flex items-center gap-1 rounded-full border border-current/15 px-3 py-2 text-xs font-medium transition hover:border-[var(--lg-accent)]"
              style={talkbackEnabled ? { color: "var(--lg-accent-ink)" } : undefined}
            >
              {talkbackEnabled ? (
                <Volume2 className="h-3.5 w-3.5" />
              ) : (
                <VolumeX className="h-3.5 w-3.5 opacity-70" />
              )}
              <span className="hidden sm:inline">{talkbackEnabled ? "Voice On" : "Muted"}</span>
            </button>
          )}

          <button
            type="button"
            onClick={onEmergencyStop}
            className="flex items-center gap-1.5 rounded-full bg-rose-500/20 px-3.5 py-2 text-xs font-semibold text-rose-400 hover:bg-rose-500/30 transition shrink-0"
          >
            <PauseCircle className="h-3.5 w-3.5" />
            Stop (Esc×2)
          </button>
        </div>
      </div>

      {/* Mode Quick Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-current/10">
        <div
          className="flex flex-wrap items-center gap-1 rounded-full border border-current/10 p-1 text-xs"
          role="group"
          aria-label="Execution mode"
        >
          {EXECUTION_MODES.map((m) => {
            const active = mode === m.id;
            return (
              <button
                key={m.id}
                type="button"
                title={m.detail}
                onClick={() => onModeChange(m.id)}
                className="rounded-full px-3 py-1 font-medium transition"
                style={
                  active
                    ? {
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                        color: "var(--lg-accent-ink)",
                      }
                    : undefined
                }
              >
                {m.label}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={() => void handleSimulateVoice()}
          disabled={simulatingVoice || submitting}
          className="flex items-center gap-1.5 rounded-full border border-current/15 px-3 py-1 text-xs font-medium transition hover:border-[var(--lg-accent)] disabled:opacity-45"
          style={{ color: "var(--lg-secondary-ink)" }}
        >
          <Sparkles className="h-3.5 w-3.5" />
          {simulatingVoice ? "Speaking…" : "Try Sample Voice Command"}
        </button>
      </div>

      {/* Silent Text Command Bar */}
      <form onSubmit={handleSubmit} className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
        <input
          type="text"
          value={commandText}
          onChange={(e) => setCommandText(e.target.value)}
          placeholder="Or type what you want Symbiosis to do (e.g. 'Scroll down', 'Open Firefox', 'Pay $450 invoice')..."
          className={`flex-1 rounded-xl border px-3.5 py-2 text-xs outline-none ${inputCls}`}
        />

        <input
          type="text"
          value={targetApp}
          onChange={(e) => setTargetApp(e.target.value)}
          aria-label="Target application"
          className={`w-full rounded-xl border px-3 py-2 text-xs outline-none sm:w-28 ${inputCls}`}
        />

        <button
          type="submit"
          disabled={!commandText.trim() || submitting}
          className="flex items-center justify-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold transition disabled:opacity-40"
          style={{
            backgroundColor: "var(--lg-accent)",
            color: "#090D16",
          }}
        >
          <Send className="h-3.5 w-3.5" />
          {submitting ? "Acting…" : "Run"}
        </button>
      </form>

      {/* One-Click Example Utterances */}
      <div className="flex flex-wrap items-center gap-1.5">
        <span className={`text-[11px] mr-1 ${muted}`}>Try saying:</span>
        {QUICK_UTTERANCES.map((item) => (
          <button
            key={item.label}
            type="button"
            onClick={() => void dispatchCommand(item.text, item.app)}
            className="flex items-center gap-1.5 rounded-full border border-current/10 px-2.5 py-1 text-[11px] transition hover:border-[var(--lg-accent)]"
          >
            <span>{item.label}</span>
            <span className={`text-[10px] opacity-65 ${muted}`}>· {item.tag}</span>
          </button>
        ))}
      </div>

      {commandError && (
        <div
          role="alert"
          className={`flex items-center gap-2 rounded-xl border px-3 py-2 text-xs ${
            isLight
              ? "border-rose-500/35 bg-rose-500/15 text-rose-800"
              : "border-rose-500/35 bg-rose-500/15 text-rose-300"
          }`}
        >
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
          <span>Command failed: {commandError}</span>
        </div>
      )}

      {/* Step-by-Step Action Log & Live Stream */}
      {(lastResult || recentSteps.length > 0 || recentEvents.length > 0) && (
        <div className="grid grid-cols-1 gap-3 pt-2 border-t border-current/10 md:grid-cols-2">
          <div className="rounded-xl border border-current/10 bg-current/[0.03] p-3 text-xs space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold flex items-center gap-1.5">
                {lastResult && !lastResult.allowed ? (
                  <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
                )}
                Step-by-Step Action Log
              </span>
              {lastResult && (
                <span className="font-mono text-[10px] opacity-70">{lastResult.action_id}</span>
              )}
            </div>

            {lastResult && (
              <div
                className={`rounded-lg border border-current/10 px-2.5 py-1.5 space-y-1 ${
                  isLight ? "bg-slate-900/[0.05]" : "bg-black/20"
                }`}
              >
                <p className="font-medium">{lastResult.verdict}</p>
                <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                  <span className="rounded-full bg-current/[0.07] px-2 py-0.5">
                    tier={lastResult.risk_tier}
                  </span>
                  <span className="rounded-full bg-current/[0.07] px-2 py-0.5">
                    approval={String(lastResult.requires_human_approval)}
                  </span>
                </div>
              </div>
            )}

            <div className="space-y-1 max-h-24 overflow-y-auto">
              {recentSteps.slice(-3).reverse().map((step) => (
                <div key={step.action_id} className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="truncate">
                    <span className="font-semibold mr-1.5">{step.app}:</span>
                    <span className={muted}>{step.action_summary}</span>
                  </span>
                  <span className="rounded-full bg-current/[0.08] px-1.5 py-0.5 text-[10px] shrink-0">
                    {step.status}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-current/10 bg-current/[0.03] p-3 text-xs space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-[11px] uppercase tracking-wider opacity-75">
                Live /v1/events Stream
              </span>
              <span className={`font-mono text-[10px] ${muted}`}>
                {recentEvents.length} recent
              </span>
            </div>
            <div className="space-y-1 max-h-28 overflow-y-auto">
              {recentEvents.slice(0, 5).map((ev) => (
                <div key={ev.id} className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="truncate">
                    <span
                      className="font-mono font-semibold mr-1.5"
                      style={{
                        color:
                          ev.tone === "danger"
                            ? "#F43F5E"
                            : ev.tone === "warn"
                              ? "#F59E0B"
                              : ev.tone === "accent"
                                ? "var(--lg-accent-ink)"
                                : undefined,
                      }}
                    >
                      [{ev.kind}]
                    </span>
                    <span className={muted}>{ev.summary}</span>
                  </span>
                  <span className={`font-mono text-[10px] shrink-0 ${muted}`}>
                    {formatClock(ev.timestampMs)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
