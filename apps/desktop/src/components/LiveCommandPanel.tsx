import { useState } from "react";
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
} from "lucide-react";
import type { OperatingMode, SessionCommandResponse } from "../types";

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
  waveformBars: number[];
  statusText: string;
  liveBroker: boolean;
  recentEvents: StreamFeedItem[];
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
    id: "confirm_risky",
    label: "Confirm Risky",
    detail: "Auto-executes reversible actions; holds consequential actions in approval pill",
  },
  {
    id: "assist",
    label: "Guide",
    detail: "Renders spatial HUD arrows, beacons & AnswerCards without clicking",
  },
  {
    id: "observe",
    label: "Dry-Run",
    detail: "Read-only capture, grounding & L0 SafetyGate simulation with zero input",
  },
];

const QUICK_UTTERANCES: { label: string; text: string; app: string; tag: string }[] = [
  {
    label: "Focus & Search Docs",
    text: "Focus Firefox docs tab and search for tiny-skia premultiplied alpha",
    app: "Firefox",
    tag: "Standard",
  },
  {
    label: "Send External Email",
    text: "Send Q4 summary email to finance@external.example in Mail",
    app: "Mail",
    tag: "Approval Pill",
  },
  {
    label: "Pay $450 Invoice",
    text: "Pay $450.00 invoice to vendor IBAN in Banking",
    app: "Bank",
    tag: "F8 2FA",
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
  waveformBars,
  statusText,
  liveBroker,
  recentEvents,
  onSubmitCommand,
  onEmergencyStop,
  isLight,
}: LiveCommandPanelProps) {
  const [commandText, setCommandText] = useState("");
  const [targetApp, setTargetApp] = useState("Desktop");
  const [submitting, setSubmitting] = useState(false);
  const [simulatingVoice, setSimulatingVoice] = useState(false);
  const [lastResult, setLastResult] = useState<SessionCommandResponse | null>(null);

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";
  const inputCls = isLight
    ? "bg-white/75 border-slate-900/15 text-slate-900 placeholder:text-slate-500"
    : "bg-black/30 border-white/15 text-zinc-100 placeholder:text-zinc-500";

  const bars = waveformBars.length > 0 ? waveformBars : [18, 42, 74, 56, 30, 62, 48, 22];

  const dispatchCommand = async (text: string, app?: string) => {
    const trimmed = text.trim();
    if (!trimmed || submitting) return;
    setSubmitting(true);
    try {
      const res = await onSubmitCommand(trimmed, app ?? targetApp);
      setLastResult(res);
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
    if (!voiceListening) onToggleVoice();
    const spoken = "Focus Firefox docs tab and highlight the Send button";
    setCommandText(spoken);
    await new Promise((resolve) => window.setTimeout(resolve, 420));
    setCommandText("");
    await dispatchCommand(spoken, "Firefox");
    setSimulatingVoice(false);
  };

  return (
    <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
      {/* Header + Execution Mode Toggle + Emergency Stop */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div
            className="flex h-8 w-8 items-center justify-center rounded-xl"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
              color: "var(--lg-accent)",
            }}
          >
            <Volume2 className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-semibold tracking-tight">
                Live Command &amp; Voice Bar
              </h3>
              <span
                className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-medium"
                style={{
                  backgroundColor: "rgba(var(--lg-accent-rgb), 0.14)",
                  color: "var(--lg-accent)",
                }}
              >
                <Radio className="h-2.5 w-2.5" />
                {liveBroker ? "POST /v1/session/command" : "Live Simulator"}
              </span>
            </div>
            <p className={`text-xs ${muted}`}>{statusText}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Execution Mode Switcher: Confirm Risky / Guide / Dry-Run */}
          <div
            className="flex items-center gap-1 rounded-full border border-current/10 p-1 text-xs"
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
                          color: "var(--lg-accent)",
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
            onClick={onEmergencyStop}
            className="flex items-center gap-1.5 rounded-full bg-rose-500/20 px-3.5 py-1.5 text-xs font-semibold text-rose-400 hover:bg-rose-500/30 transition"
          >
            <PauseCircle className="h-3.5 w-3.5" />
            Emergency Stop
          </button>
        </div>
      </div>

      {/* Interactive Command Input + Live Acoustic Waveform + Voice Simulator */}
      <form onSubmit={handleSubmit} className="flex flex-col gap-2.5 sm:flex-row sm:items-center">
        <div className="flex items-center gap-2 rounded-xl border border-current/10 px-3 py-2">
          <button
            type="button"
            onClick={onToggleVoice}
            title={voiceListening ? "Mute voice pipeline" : "Unmute voice pipeline"}
            className="flex items-center gap-1.5 text-xs font-medium"
          >
            {voiceListening ? (
              <Mic className="h-4 w-4" style={{ color: "var(--lg-accent)" }} />
            ) : (
              <MicOff className="h-4 w-4 opacity-50" />
            )}
          </button>
          <div className="flex items-end gap-0.5 h-5" aria-label="Live command acoustic bars">
            {bars.slice(0, 8).map((amp, idx) => {
              const clamped = Math.max(12, Math.min(100, amp));
              const h = voiceListening ? Math.round((clamped / 100) * 20) : 4;
              return (
                <span
                  key={idx}
                  className="w-0.5 rounded-full transition-all duration-200"
                  style={{
                    height: `${Math.max(4, h)}px`,
                    backgroundColor:
                      mode === "preempted"
                        ? "#F43F5E"
                        : idx % 2 === 0
                          ? "var(--lg-accent)"
                          : "var(--lg-secondary)",
                    opacity: voiceListening ? 0.95 : 0.3,
                  }}
                />
              );
            })}
          </div>
        </div>

        <input
          type="text"
          value={commandText}
          onChange={(e) => setCommandText(e.target.value)}
          placeholder="Type a desktop command or simulate voice into L0 SafetyGate..."
          className={`flex-1 rounded-xl border px-3.5 py-2 text-xs outline-none ${inputCls}`}
        />

        <input
          type="text"
          value={targetApp}
          onChange={(e) => setTargetApp(e.target.value)}
          aria-label="Target application"
          className={`w-full rounded-xl border px-3 py-2 text-xs outline-none sm:w-28 ${inputCls}`}
        />

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleSimulateVoice()}
            disabled={simulatingVoice || submitting}
            className="flex items-center gap-1.5 rounded-xl border border-current/15 px-3 py-2 text-xs font-medium transition hover:opacity-90 disabled:opacity-45"
            style={{ color: "var(--lg-secondary)" }}
          >
            <Sparkles className="h-3.5 w-3.5" />
            {simulatingVoice ? "Speaking..." : "Sim Voice"}
          </button>

          <button
            type="submit"
            disabled={!commandText.trim() || submitting}
            className="flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold transition disabled:opacity-40"
            style={{
              backgroundColor: "var(--lg-accent)",
              color: "#090D16",
            }}
          >
            <Send className="h-3.5 w-3.5" />
            {submitting ? "Sending..." : "Dispatch"}
          </button>
        </div>
      </form>

      {/* One-Click Utterance Pills */}
      <div className="flex flex-wrap items-center gap-1.5">
        <span className={`text-[11px] mr-1 ${muted}`}>Quick probes:</span>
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

      {/* Latest Verdict + Live /v1/events Stream Ticker */}
      {(lastResult || recentEvents.length > 0) && (
        <div className="grid grid-cols-1 gap-3 pt-2 border-t border-current/10 md:grid-cols-2">
          {lastResult && (
            <div className="rounded-xl border border-current/10 bg-current/[0.03] p-3 text-xs space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold flex items-center gap-1.5">
                  {lastResult.allowed ? (
                    <ShieldCheck className="h-3.5 w-3.5" style={{ color: "var(--lg-accent)" }} />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
                  )}
                  Last Dispatch Verdict
                </span>
                <span className="font-mono text-[10px] opacity-70">{lastResult.action_id}</span>
              </div>
              <p className={muted}>{lastResult.verdict}</p>
              <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                <span className="rounded-full bg-current/[0.07] px-2 py-0.5">
                  tier={lastResult.risk_tier}
                </span>
                <span className="rounded-full bg-current/[0.07] px-2 py-0.5">
                  approval={String(lastResult.requires_human_approval)}
                </span>
                <span className="rounded-full bg-current/[0.07] px-2 py-0.5">
                  executed={String(lastResult.executed)}
                </span>
              </div>
            </div>
          )}

          <div
            className={`rounded-xl border border-current/10 bg-current/[0.03] p-3 text-xs space-y-1.5 ${
              lastResult ? "" : "md:col-span-2"
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-[11px] uppercase tracking-wider opacity-75">
                Live /v1/events Stream
              </span>
              <span className={`font-mono text-[10px] ${muted}`}>
                {recentEvents.length} recent
              </span>
            </div>
            <div className="space-y-1 max-h-24 overflow-y-auto">
              {recentEvents.slice(0, 4).map((ev) => (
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
                                ? "var(--lg-accent)"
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
