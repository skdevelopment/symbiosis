import { useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  Lock,
  Mic,
  MicOff,
  Radio,
  Send,
  Sparkles,
  Volume2,
  Waves,
} from "lucide-react";
import { normalizeWaveform16, useMicAnalyser } from "../lib/useMicAnalyser";
import type {
  VoiceBridgeState,
  VoiceEngineMode,
  VoiceTriggerMode,
} from "../types";

export interface VoiceEngineOption {
  id: VoiceEngineMode;
  title: string;
  badge: string;
  subtitle: string;
  detail: string;
}

export const VOICE_ENGINE_OPTIONS: VoiceEngineOption[] = [
  {
    id: "local_whisper",
    title: "Local CPU Whisper",
    badge: "$0 Offline · Default",
    subtitle: "PipeWire / cpal + PBFDAF AEC + SpeechBandVAD + whisper.cpp",
    detail:
      "Runs 100% locally on your CPU with zero API cost using whisper-server / whisper-cli.",
  },
  {
    id: "gemini_live",
    title: "Gemini Live",
    badge: "Full-Duplex",
    subtitle: "Bidirectional streaming audio via Google AI Studio",
    detail:
      "Ultra-low-latency conversational voice & interruption handling backed by VoiceGuard.",
  },
  {
    id: "openai_realtime",
    title: "OpenAI Realtime",
    badge: "Full-Duplex",
    subtitle: "Realtime WebSocket audio streaming",
    detail:
      "Natural full-duplex speech-to-speech with VoiceGuard holding completion until actions settle.",
  },
];

export const VOICE_TRIGGER_OPTIONS: {
  id: VoiceTriggerMode;
  title: string;
  detail: string;
}[] = [
  {
    id: "push_to_talk",
    title: "Push-to-Talk (Alt+Space)",
    detail: "Press Alt+Space or click/hold the mic pill when you want Symbiosis to listen.",
  },
  {
    id: "hands_free_vad",
    title: "Hands-Free VAD (Always Listening)",
    detail:
      "SpeechBandVAD + PBFDAF AEC listens continuously and suppresses speaker playback automatically.",
  },
];

export function resolveVoiceEngineOption(id: VoiceEngineMode): VoiceEngineOption {
  return VOICE_ENGINE_OPTIONS.find((v) => v.id === id) ?? VOICE_ENGINE_OPTIONS[0];
}

interface VoicePanelProps {
  voiceState: VoiceBridgeState;
  waveformBars: number[];
  liveBroker?: boolean;
  onSetVoiceMode: (engine: VoiceEngineMode, triggerMode?: VoiceTriggerMode) => Promise<void>;
  onToggleListening: () => Promise<void>;
  onSubmitTranscript: (transcript: string) => Promise<void>;
  isLight: boolean;
}

export function VoicePanel({
  voiceState,
  waveformBars,
  liveBroker = false,
  onSetVoiceMode,
  onToggleListening,
  onSubmitTranscript,
  isLight,
}: VoicePanelProps) {
  const [testingPreviewMic, setTestingPreviewMic] = useState(false);
  const [testPhrase, setTestPhrase] = useState("Scroll down and open the next tab");
  const [sendingPhrase, setSendingPhrase] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const noticeTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
      }
    };
  }, []);

  // When liveBroker is true, drive waveforms strictly from broker /v1/events (zero duplicate getUserMedia).
  // Browser WebAudio mic check is reserved strictly for standalone offline preview.
  const mic = useMicAnalyser(!liveBroker && testingPreviewMic);
  const brokerBars16 = normalizeWaveform16(waveformBars);
  const activeMeter = liveBroker ? voiceState.listening : testingPreviewMic && mic.micActive;
  const meterBars = liveBroker
    ? voiceState.listening
      ? brokerBars16
      : brokerBars16.map(() => 10)
    : mic.micActive
      ? mic.bars
      : brokerBars16.map(() => 10);
  // Never fabricate a 74% fallback signal level when mic capture is unavailable or idle.
  const effectivePeak = liveBroker
    ? voiceState.listening
      ? Math.max(0, ...brokerBars16)
      : 0
    : mic.micActive
      ? mic.peakLevel
      : 0;

  const muted = isLight ? "text-slate-600" : "text-zinc-400";
  const cardBg = isLight
    ? "bg-slate-900/[0.04] border-slate-900/10"
    : "bg-white/[0.03] border-white/10";
  const meterSurface = isLight
    ? "border-slate-900/12 bg-slate-900/[0.05]"
    : "border-white/10 bg-black/25";
  const inputCls = isLight
    ? "bg-white/80 border-slate-900/15 text-slate-900"
    : "bg-black/30 border-white/15 text-zinc-100";

  const flash = (msg: string) => {
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    setSavedNotice(msg);
    noticeTimerRef.current = window.setTimeout(() => {
      noticeTimerRef.current = null;
      setSavedNotice(null);
    }, 2400);
  };

  const handleEngineSwitch = async (engine: VoiceEngineMode) => {
    await onSetVoiceMode(engine, voiceState.trigger_mode);
    flash(`Voice engine switched to ${resolveVoiceEngineOption(engine).title}`);
  };

  const handleTriggerSwitch = async (trigger: VoiceTriggerMode) => {
    await onSetVoiceMode(voiceState.voice_mode, trigger);
    flash(
      trigger === "hands_free_vad"
        ? "Hands-Free VAD (Always Listening) enabled"
        : "Push-to-Talk (Alt+Space) enabled"
    );
  };

  const handleTestMicrophone = async () => {
    if (liveBroker) {
      await onToggleListening();
      flash(
        voiceState.listening
          ? "Stopped live broker microphone test"
          : "Started live broker microphone pipeline"
      );
    } else {
      setTestingPreviewMic((v) => !v);
    }
  };

  const handleSendPhrase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testPhrase.trim() || sendingPhrase) return;
    setSendingPhrase(true);
    try {
      await onSubmitTranscript(testPhrase.trim());
      flash(`Sent transcript: "${testPhrase.trim()}"`);
    } finally {
      setSendingPhrase(false);
    }
  };

  const testingActive = liveBroker ? voiceState.listening : testingPreviewMic;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Mic className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
            Voice &amp; Microphone
          </h2>
          <p className={`text-sm ${muted}`}>
            Just talk and Symbiosis acts. Pick your speech engine, choose Push-to-Talk or
            Hands-Free VAD, and test your USB or built-in microphone live.
          </p>
        </div>

        {savedNotice && (
          <span
            className="inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium"
            style={{
              backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
              color: "var(--lg-accent-ink)",
            }}
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            {savedNotice}
          </span>
        )}
      </div>

      {/* 1-Click Voice Engine Switcher */}
      <div className="space-y-2.5">
        <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
          Voice Engine (1-Click Switch)
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {VOICE_ENGINE_OPTIONS.map((opt) => {
            const active = voiceState.voice_mode === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => void handleEngineSwitch(opt.id)}
                className={`rounded-2xl border p-4 text-left transition space-y-2 ${cardBg}`}
                style={
                  active
                    ? {
                        borderColor: "var(--lg-accent)",
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.12)",
                        boxShadow: "0 0 0 1px var(--lg-accent)",
                      }
                    : undefined
                }
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold">{opt.title}</span>
                  <span
                    className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                    style={{
                      backgroundColor: active
                        ? "rgba(var(--lg-accent-rgb), 0.22)"
                        : "rgba(148, 163, 184, 0.15)",
                      color: active ? "var(--lg-accent-ink)" : undefined,
                    }}
                  >
                    {opt.badge}
                  </span>
                </div>
                <div className="text-[11px] font-mono opacity-80">{opt.subtitle}</div>
                <p className={`text-xs leading-snug ${muted}`}>{opt.detail}</p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Push-to-Talk vs Hands-Free VAD */}
      <div className="space-y-2.5">
        <div className="text-xs font-semibold uppercase tracking-wider opacity-75">
          Listening Trigger Mode
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {VOICE_TRIGGER_OPTIONS.map((opt) => {
            const active = voiceState.trigger_mode === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => void handleTriggerSwitch(opt.id)}
                className={`rounded-2xl border p-4 text-left transition space-y-1.5 ${cardBg}`}
                style={
                  active
                    ? {
                        borderColor: "var(--lg-accent)",
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.12)",
                      }
                    : undefined
                }
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold flex items-center gap-2">
                    <Radio
                      className="h-3.5 w-3.5"
                      style={{ color: active ? "var(--lg-accent-ink)" : undefined }}
                    />
                    {opt.title}
                  </span>
                  {active && (
                    <span
                      className="rounded-full px-2 py-0.5 text-[10px] font-semibold"
                      style={{
                        backgroundColor: "rgba(var(--lg-accent-rgb), 0.18)",
                        color: "var(--lg-accent-ink)",
                      }}
                    >
                      Active
                    </span>
                  )}
                </div>
                <p className={`text-xs ${muted}`}>{opt.detail}</p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Live Test Microphone Meter */}
      <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Waves className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
              Live Microphone Test Meter
            </div>
            <p className={`text-xs ${muted}`}>
              {liveBroker
                ? voiceState.listening
                  ? `Broker audio active: ${voiceState.mic_device ?? "Default System Microphone"} — waveform driven by /v1/events`
                  : voiceState.mic_status ||
                    "Click Test Microphone to start the live broker PipeWire/cpal capture pipeline."
                : mic.micActive
                  ? `Browser preview input: ${mic.deviceLabel ?? "System Microphone"} — speak now to test.`
                  : "Standalone preview — click Test Microphone for a browser-only mic check."}
            </p>
            {voiceState.stt_hint && (
              <p className={`text-[11px] ${muted}`}>
                <strong>STT Readiness:</strong> {voiceState.stt_hint}
              </p>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleTestMicrophone()}
              className="flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold transition"
              style={{
                backgroundColor: testingActive
                  ? "rgba(244, 63, 94, 0.18)"
                  : "var(--lg-accent)",
                color: testingActive ? (isLight ? "#BE123C" : "#FB7185") : "#071018",
              }}
            >
              {testingActive ? <MicOff className="h-3.5 w-3.5" /> : <Mic className="h-3.5 w-3.5" />}
              {testingActive ? "Stop Mic Test" : "Test Microphone"}
            </button>

            {!liveBroker && (
              <button
                type="button"
                onClick={() => void onToggleListening()}
                className="flex items-center gap-1.5 rounded-xl border border-current/15 px-3.5 py-2 text-xs font-medium transition hover:border-[var(--lg-accent)]"
              >
                <Volume2 className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
                {voiceState.listening ? "Pause Voice Control" : "Start Listening"}
              </button>
            )}
          </div>
        </div>

        {/* 16-Bar Live Frequency Meter */}
        <div className={`rounded-xl border p-4 space-y-3 ${meterSurface}`}>
          <div
            className="flex items-end justify-between gap-1.5 h-16"
            aria-label="Microphone 16-bar test meter"
          >
            {meterBars.map((val, idx) => (
              <div key={idx} className="flex-1 flex flex-col justify-end h-full">
                <div
                  className="w-full rounded-full transition-all duration-75"
                  style={{
                    height: `${Math.max(10, val)}%`,
                    background:
                      val > 80
                        ? "linear-gradient(180deg, #F59E0B, var(--lg-accent))"
                        : idx % 2 === 0
                          ? "var(--lg-accent)"
                          : "var(--lg-secondary)",
                    opacity: activeMeter ? 0.95 : 0.35,
                  }}
                />
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span className={muted}>
              Signal Level:{" "}
              <strong className="font-mono">{effectivePeak}%</strong>
              {!liveBroker && mic.error ? ` · ${mic.error}` : ""}
            </span>
            <span className="font-mono opacity-80">
              {voiceState.last_transcript
                ? `Last heard: "${voiceState.last_transcript}"`
                : voiceState.status}
            </span>
          </div>
        </div>

        {/* Test Voice Transcript Dispatch */}
        <form onSubmit={handleSendPhrase} className="flex flex-col gap-2 sm:flex-row">
          <input
            type="text"
            value={testPhrase}
            onChange={(e) => setTestPhrase(e.target.value)}
            placeholder="Test a spoken command phrase..."
            className={`flex-1 rounded-xl border px-3 py-2 text-xs outline-none ${inputCls}`}
          />
          <button
            type="submit"
            disabled={!testPhrase.trim() || sendingPhrase}
            className="flex items-center justify-center gap-1.5 rounded-xl border border-current/15 px-4 py-2 text-xs font-semibold transition hover:border-[var(--lg-accent)] disabled:opacity-45"
            style={{ color: "var(--lg-accent-ink)" }}
          >
            <Send className="h-3.5 w-3.5" />
            {sendingPhrase ? "Sending…" : "Send Test Transcript"}
          </button>
        </form>
      </div>

      {/* Compact VoiceGuard & Local Whisper Badges */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className={`rounded-xl border p-3.5 space-y-1 ${cardBg}`}>
          <div className="flex items-center gap-2 text-xs font-semibold">
            <Sparkles className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
            VoiceGuard Completion Gate
          </div>
          <p className={`text-[11px] ${muted}`}>
            Holds assistant &ldquo;Done!&rdquo; speech until desktop actions succeed and drops
            stale speech immediately on cancel or preemption.
          </p>
        </div>
        <div className={`rounded-xl border p-3.5 space-y-1 ${cardBg}`}>
          <div className="flex items-center gap-2 text-xs font-semibold">
            <Lock className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
            Zero-Cloud Local whisper.cpp
          </div>
          <p className={`text-[11px] ${muted}`}>
            Local whisper-server / whisper-cli transcribes offline on your CPU with pure-Rust
            PBFDAF echo cancellation and SpeechBandVAD endpointing.
          </p>
        </div>
      </div>
    </div>
  );
}
