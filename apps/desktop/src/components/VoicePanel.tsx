import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  Mic,
  MicOff,
  Radio,
  RefreshCw,
  Send,
  Sparkles,
  Volume2,
  VolumeX,
  Waves,
} from "lucide-react";
import { normalizeWaveform16 } from "../lib/useMicAnalyser";
import type {
  MicTestResponse,
  VoiceBridgeState,
  VoiceDevicesResponse,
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

/** Formats a concise, human-readable summary of a native Rust microphone test result. */
export function formatMicTestSummary(result: MicTestResponse): {
  kind: "ok" | "warn" | "err";
  headline: string;
  detail: string;
} {
  if (!result.ok) {
    return {
      kind: "err",
      headline: "Microphone test failed",
      detail: result.error || result.message || "Unable to open native microphone input.",
    };
  }
  if (!result.signal_detected) {
    return {
      kind: "warn",
      headline: `Captured ${result.frames_captured} frames (near silent)`,
      detail: `${result.device_name} · ${result.sample_rate} Hz · ${result.channels}ch · Peak ${result.peak_dbfs.toFixed(1)} dBFS — check mute switch or input gain.`,
    };
  }
  return {
    kind: "ok",
    headline: `Microphone OK — ${result.device_name}`,
    detail: `${result.backend} · ${result.sample_rate} Hz · ${result.channels}ch · ${result.frames_captured} frames · RMS ${result.rms_dbfs.toFixed(1)} dBFS · Peak ${result.peak_dbfs.toFixed(1)} dBFS`,
  };
}

interface VoicePanelProps {
  voiceState: VoiceBridgeState;
  waveformBars: number[];
  liveBroker?: boolean;
  onSetVoiceMode: (
    engine: VoiceEngineMode,
    triggerMode?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ) => Promise<void>;
  onToggleTalkback?: () => Promise<void>;
  onToggleListening: () => Promise<void>;
  onTestMicrophone?: (device?: string, durationMs?: number) => Promise<MicTestResponse>;
  onListVoiceDevices?: () => Promise<VoiceDevicesResponse>;
  onSubmitTranscript: (transcript: string) => Promise<void>;
  isLight: boolean;
}

export function VoicePanel({
  voiceState,
  waveformBars,
  liveBroker = false,
  onSetVoiceMode,
  onToggleTalkback,
  onToggleListening,
  onTestMicrophone,
  onListVoiceDevices,
  onSubmitTranscript,
  isLight,
}: VoicePanelProps) {
  const [devicesInfo, setDevicesInfo] = useState<VoiceDevicesResponse | null>(null);
  const [selectedDevice, setSelectedDevice] = useState<string>("");
  const [testingMic, setTestingMic] = useState(false);
  const [togglingVoice, setTogglingVoice] = useState(false);
  const [micTestResult, setMicTestResult] = useState<MicTestResponse | null>(null);
  const [testPhrase, setTestPhrase] = useState("");
  const [sendingPhrase, setSendingPhrase] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "warn" | "err"; text: string } | null>(null);
  const noticeTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current !== null) {
        window.clearTimeout(noticeTimerRef.current);
      }
    };
  }, []);

  const refreshDevices = async () => {
    if (!onListVoiceDevices) return;
    try {
      const res = await onListVoiceDevices();
      setDevicesInfo(res);
    } catch {
      // keep existing device info if probe fails
    }
  };

  useEffect(() => {
    void refreshDevices();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [liveBroker]);

  // 100% native Rust audio levels — NEVER calls WebView `navigator.mediaDevices.getUserMedia`.
  const brokerBars16 = normalizeWaveform16(waveformBars);
  const testBars16 = micTestResult?.waveform_bars?.length
    ? normalizeWaveform16(micTestResult.waveform_bars)
    : null;
  const activeMeter = voiceState.listening || Boolean(micTestResult?.ok);
  const meterBars = voiceState.listening
    ? brokerBars16
    : testBars16 ?? brokerBars16.map(() => 10);
  const effectivePeak = voiceState.listening
    ? Math.max(0, ...brokerBars16)
    : micTestResult?.ok
      ? micTestResult.peak_level_pct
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
  const errBadgeCls = isLight
    ? "bg-rose-500/15 text-rose-700 border-rose-500/30"
    : "bg-rose-500/15 text-rose-300 border-rose-500/30";
  const warnBadgeCls = isLight
    ? "bg-amber-500/15 text-amber-800 border-amber-500/30"
    : "bg-amber-500/15 text-amber-300 border-amber-500/30";
  const okBadgeCls = isLight
    ? "bg-emerald-500/15 text-emerald-800 border-emerald-500/30"
    : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";

  const flash = (kind: "ok" | "warn" | "err", text: string) => {
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    setNotice({ kind, text });
    noticeTimerRef.current = window.setTimeout(() => {
      noticeTimerRef.current = null;
      setNotice(null);
    }, 4500);
  };

  const handleEngineSwitch = async (engine: VoiceEngineMode) => {
    try {
      await onSetVoiceMode(engine, voiceState.trigger_mode);
      flash("ok", `Voice engine switched to ${resolveVoiceEngineOption(engine).title}`);
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleTriggerSwitch = async (trigger: VoiceTriggerMode) => {
    try {
      await onSetVoiceMode(voiceState.voice_mode, trigger);
      flash(
        "ok",
        trigger === "hands_free_vad"
          ? "Hands-Free VAD (Always Listening) enabled"
          : "Push-to-Talk (Alt+Space) enabled"
      );
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    }
  };

  const handleQuickTestMicrophone = async () => {
    if (testingMic) return;
    setTestingMic(true);
    try {
      if (onTestMicrophone) {
        const res = await onTestMicrophone(selectedDevice || undefined, 900);
        setMicTestResult(res);
        const formatted = formatMicTestSummary(res);
        flash(formatted.kind, formatted.headline);
      } else {
        await onToggleListening();
        flash(
          "ok",
          voiceState.listening
            ? "Stopped live broker microphone"
            : "Started live broker microphone pipeline"
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setMicTestResult({
        ok: false,
        device_name: selectedDevice || "System Default",
        backend: "error",
        sample_rate: 16_000,
        channels: 1,
        duration_ms: 0,
        frames_captured: 0,
        rms_dbfs: -96,
        peak_dbfs: -96,
        peak_level_pct: 0,
        waveform_bars: [4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4],
        signal_detected: false,
        message: msg,
        error: msg,
      });
      flash("err", msg);
    } finally {
      setTestingMic(false);
    }
  };

  const handleToggleLiveVoice = async () => {
    if (togglingVoice) return;
    setTogglingVoice(true);
    try {
      await onToggleListening();
      if (!voiceState.listening && voiceState.stt_hint) {
        const needsKey =
          voiceState.stt_hint.toLowerCase().includes("save your") ||
          voiceState.stt_hint.toLowerCase().includes("not installed");
        flash(needsKey ? "warn" : "ok", voiceState.stt_hint);
      } else {
        flash(
          "ok",
          voiceState.listening
            ? "Stopped live voice capture"
            : "Live voice capture started via native Rust audio"
        );
      }
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    } finally {
      setTogglingVoice(false);
    }
  };

  const handleSendPhrase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testPhrase.trim() || sendingPhrase) return;
    setSendingPhrase(true);
    try {
      await onSubmitTranscript(testPhrase.trim());
      flash("ok", `Sent transcript: "${testPhrase.trim()}"`);
    } catch (err) {
      flash("err", err instanceof Error ? err.message : String(err));
    } finally {
      setSendingPhrase(false);
    }
  };

  const formattedTest = micTestResult ? formatMicTestSummary(micTestResult) : null;
  const sttNeedsAction =
    Boolean(voiceState.stt_hint) &&
    (voiceState.stt_hint!.toLowerCase().includes("save your") ||
      voiceState.stt_hint!.toLowerCase().includes("not installed") ||
      voiceState.stt_hint!.toLowerCase().includes("no ggml model"));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight flex items-center gap-2">
            <Mic className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
            Voice &amp; Microphone
          </h2>
          <p className={`text-sm ${muted}`}>
            Just talk and Symbiosis acts. Microphone capture runs 100% natively via the Rust
            broker (PipeWire / PulseAudio / CoreAudio / WASAPI) with zero WebView permission popups.
          </p>
        </div>

        {notice && (
          <span
            role="status"
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
              notice.kind === "err"
                ? errBadgeCls
                : notice.kind === "warn"
                  ? warnBadgeCls
                  : ""
            }`}
            style={
              notice.kind === "ok"
                ? {
                    borderColor: "rgba(var(--lg-accent-rgb), 0.35)",
                    backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                    color: "var(--lg-accent-ink)",
                  }
                : undefined
            }
          >
            {notice.kind === "ok" ? (
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            )}
            <span>{notice.text}</span>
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

        {voiceState.voice_error && (
          <div role="alert" className={`flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs ${errBadgeCls}`}>
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>
              <strong>Voice Connection Error:</strong> {voiceState.voice_error}
            </span>
          </div>
        )}

        {voiceState.stt_hint && (
          <div
            className={`flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs ${
              sttNeedsAction ? warnBadgeCls : cardBg
            }`}
          >
            {sttNeedsAction ? (
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" style={{ color: "var(--lg-accent-ink)" }} />
            )}
            <span>
              <strong>STT Readiness:</strong> {voiceState.stt_hint}
            </span>
          </div>
        )}

        {/* Spoken Talk-Back Toggle */}
        <div className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs ${cardBg}`}>
          <div className="space-y-0.5">
            <div className="font-semibold flex items-center gap-1.5">
              {voiceState.talkback_enabled !== false ? (
                <Volume2 className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
              ) : (
                <VolumeX className="h-3.5 w-3.5 opacity-70" />
              )}
              Spoken Talk-Back &amp; Audio Chimes
            </div>
            <p className={muted}>
              {voiceState.last_assistant_reply
                ? `Last reply: "${voiceState.last_assistant_reply}"`
                : "Speaks concise confirmations and plays subtle listening chimes through your speakers (with echo suppression)."}
            </p>
          </div>
          <button
            type="button"
            aria-pressed={voiceState.talkback_enabled !== false}
            onClick={() => {
              if (onToggleTalkback) {
                void onToggleTalkback();
              } else {
                void onSetVoiceMode(
                  voiceState.voice_mode,
                  voiceState.trigger_mode,
                  voiceState.talkback_enabled === false
                );
              }
            }}
            className="flex items-center gap-1.5 rounded-xl border border-current/15 px-3 py-1.5 text-xs font-semibold transition hover:border-[var(--lg-accent)]"
            style={
              voiceState.talkback_enabled !== false
                ? {
                    borderColor: "rgba(var(--lg-accent-rgb), 0.45)",
                    backgroundColor: "rgba(var(--lg-accent-rgb), 0.16)",
                    color: "var(--lg-accent-ink)",
                  }
                : undefined
            }
          >
            {voiceState.talkback_enabled !== false ? (
              <>
                <Volume2 className="h-3.5 w-3.5" />
                Talk-Back On
              </>
            ) : (
              <>
                <VolumeX className="h-3.5 w-3.5" />
                Muted
              </>
            )}
          </button>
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

      {/* Native Rust Quick Test Microphone & Live Voice Capture */}
      <div className={`rounded-2xl border p-5 space-y-4 ${cardBg}`}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Waves className="h-4 w-4" style={{ color: "var(--lg-accent-ink)" }} />
              Native Microphone Test &amp; Live Capture
            </div>
            <p className={`text-xs ${muted}`}>
              {liveBroker
                ? voiceState.listening
                  ? `Live capture active: ${voiceState.mic_device ?? "Default System Microphone"} — waveform driven by /v1/events`
                  : voiceState.mic_status ||
                    "Click Quick Test Microphone to sample real frames via native Rust audio (no API keys required)."
                : "Broker offline — start `symbiosis up` so native Rust audio can test your microphone."}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={testingMic}
              onClick={() => void handleQuickTestMicrophone()}
              className="flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold transition disabled:opacity-55"
              style={{
                backgroundColor: "var(--lg-accent)",
                color: "#071018",
              }}
            >
              {testingMic ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Mic className="h-3.5 w-3.5" />
              )}
              {testingMic ? "Testing Mic (1s)…" : "Quick Test Microphone"}
            </button>

            <button
              type="button"
              disabled={togglingVoice}
              onClick={() => void handleToggleLiveVoice()}
              className="flex items-center gap-1.5 rounded-xl border border-current/15 px-3.5 py-2 text-xs font-semibold transition hover:border-[var(--lg-accent)] disabled:opacity-55"
              style={
                voiceState.listening
                  ? {
                      borderColor: "rgba(244, 63, 94, 0.45)",
                      backgroundColor: "rgba(244, 63, 94, 0.16)",
                      color: isLight ? "#BE123C" : "#FB7185",
                    }
                  : undefined
              }
            >
              {voiceState.listening ? (
                <MicOff className="h-3.5 w-3.5" />
              ) : (
                <Volume2 className="h-3.5 w-3.5" style={{ color: "var(--lg-accent-ink)" }} />
              )}
              {voiceState.listening ? "Stop Live Voice" : "Start Live Voice"}
            </button>
          </div>
        </div>

        {/* Native Input Device Selector */}
        {devicesInfo && devicesInfo.devices.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="flex items-center gap-2 flex-1 min-w-[220px]">
              <span className={`shrink-0 ${muted}`}>Input Device:</span>
              <select
                aria-label="Microphone input device"
                value={selectedDevice}
                onChange={(e) => setSelectedDevice(e.target.value)}
                className={`flex-1 rounded-xl border px-3 py-1.5 text-xs outline-none ${inputCls}`}
              >
                <option value="">
                  System Default ({devicesInfo.default_device ?? devicesInfo.devices[0]?.name})
                </option>
                {devicesInfo.devices.map((dev) => (
                  <option key={dev.id} value={dev.id}>
                    {dev.name} ({dev.backend} · {dev.sample_rate} Hz · {dev.channels}ch)
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              onClick={() => void refreshDevices()}
              className="inline-flex items-center gap-1 rounded-xl border border-current/15 px-2.5 py-1.5 text-[11px] font-medium hover:border-[var(--lg-accent)]"
            >
              <RefreshCw className="h-3 w-3" />
              Refresh
            </button>
          </div>
        )}

        {/* Structured Quick Test Result Banner */}
        {formattedTest && (
          <div
            role="status"
            className={`rounded-xl border px-3.5 py-2.5 text-xs space-y-1 ${
              formattedTest.kind === "ok"
                ? okBadgeCls
                : formattedTest.kind === "warn"
                  ? warnBadgeCls
                  : errBadgeCls
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold">
              {formattedTest.kind === "ok" ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              ) : (
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              )}
              <span>{formattedTest.headline}</span>
            </div>
            <p className="font-mono text-[11px] opacity-90">{formattedTest.detail}</p>
          </div>
        )}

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
              Signal Level: <strong className="font-mono">{effectivePeak}%</strong>
              {micTestResult?.ok
                ? ` · RMS ${micTestResult.rms_dbfs.toFixed(1)} dBFS · Peak ${micTestResult.peak_dbfs.toFixed(1)} dBFS`
                : ""}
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
            placeholder="Type a spoken command phrase to test (e.g. 'open Thunderbird')..."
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
