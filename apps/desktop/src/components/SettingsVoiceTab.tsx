import { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Mic, RefreshCw, Volume2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { normalizeWaveform16 } from "../lib/useMicAnalyser";
import { formatMicTestSummary, VOICE_ENGINE_OPTIONS } from "./VoicePanel";
import type {
  MicTestResponse,
  VoiceBridgeState,
  VoiceDevicesResponse,
  VoiceEngineMode,
  VoiceTriggerMode,
} from "../types";

export interface SettingsVoiceTabProps {
  voiceState: VoiceBridgeState;
  waveformBars: number[];
  speakReplies: boolean;
  onSpeakRepliesChange: (next: boolean) => void;
  onSetVoiceMode: (
    engine: VoiceEngineMode,
    trigger?: VoiceTriggerMode,
    talkbackEnabled?: boolean
  ) => Promise<void>;
  onListVoiceDevices: () => Promise<VoiceDevicesResponse>;
  onTestMicrophone: (device?: string, durationMs?: number) => Promise<MicTestResponse>;
}

export function SettingsVoiceTab({
  voiceState,
  waveformBars,
  speakReplies,
  onSpeakRepliesChange,
  onSetVoiceMode,
  onListVoiceDevices,
  onTestMicrophone,
}: SettingsVoiceTabProps) {
  const [devices, setDevices] = useState<VoiceDevicesResponse>({
    devices: [],
    default_device: null,
    capture_backend: "",
  });
  const [selectedDevice, setSelectedDevice] = useState<string>("default");
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [testingMic, setTestingMic] = useState(false);
  const [micResult, setMicResult] = useState<MicTestResponse | null>(null);
  const [savingEngine, setSavingEngine] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const refreshDevices = async () => {
    setLoadingDevices(true);
    setErrorMsg(null);
    try {
      const res = await onListVoiceDevices();
      setDevices(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingDevices(false);
    }
  };

  useEffect(() => {
    void refreshDevices();
  }, []);

  const runMicTest = async () => {
    setTestingMic(true);
    setErrorMsg(null);
    try {
      const devArg = selectedDevice === "default" ? undefined : selectedDevice;
      const res = await onTestMicrophone(devArg, 900);
      setMicResult(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setTestingMic(false);
    }
  };

  const micSummary = micResult ? formatMicTestSummary(micResult) : null;
  const handsFree = voiceState.trigger_mode === "hands_free_vad";
  const pipelineState = voiceState.voice_state ?? (voiceState.listening ? "listening" : "idle");
  const bars = normalizeWaveform16(waveformBars);
  const liveActive =
    pipelineState === "listening" ||
    pipelineState === "hearing" ||
    pipelineState === "speaking" ||
    voiceState.listening;

  return (
    <div className="flex flex-col gap-5">
      {/* Live Voice Status & Real-Time Waveform */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Live Voice Status</CardTitle>
              <CardDescription>{voiceState.status}</CardDescription>
            </div>
            <Badge
              variant={
                pipelineState === "error"
                  ? "destructive"
                  : liveActive
                    ? "default"
                    : "secondary"
              }
              className="capitalize"
            >
              {pipelineState}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="gap-3">
          <div
            className="flex h-8 w-full items-center justify-center gap-1 rounded-lg border border-border/60 bg-background/50 px-3"
            aria-label="Live microphone waveform"
          >
            {bars.map((amp, idx) => {
              const heightPx = liveActive ? Math.max(4, Math.round((amp / 100) * 24)) : 4;
              return (
                <span
                  key={idx}
                  className="w-1.5 rounded-full transition-all duration-75"
                  style={{
                    height: `${heightPx}px`,
                    opacity: liveActive ? 0.95 : 0.3,
                    backgroundColor:
                      pipelineState === "error"
                        ? "#F43F5E"
                        : idx % 2 === 0
                          ? "var(--lg-accent)"
                          : "var(--lg-secondary)",
                  }}
                />
              );
            })}
          </div>

          {voiceState.voice_error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
            >
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{voiceState.voice_error}</span>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Microphone & Native Rust Test */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle>Microphone</CardTitle>
          <CardDescription>
            Choose your microphone and run a quick 1-second level check.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-4">
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={selectedDevice}
              onValueChange={(val) => {
                if (val) setSelectedDevice(val);
              }}
            >
              <SelectTrigger className="flex-1 min-w-[220px]">
                <SelectValue placeholder="System Default Microphone" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="default">
                  {devices.default_device
                    ? `System Default (${devices.default_device})`
                    : voiceState.mic_device
                      ? `System Default (${voiceState.mic_device})`
                      : "System Default Microphone"}
                </SelectItem>
                {devices.devices.map((dev) => (
                  <SelectItem key={dev.id} value={dev.id}>
                    {dev.name} {dev.is_default ? "(Default)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Button
              type="button"
              variant="outline"
              size="icon"
              disabled={loadingDevices}
              onClick={() => void refreshDevices()}
              aria-label="Refresh microphones"
            >
              <RefreshCw className={`h-4 w-4 ${loadingDevices ? "animate-spin" : ""}`} />
            </Button>

            <Button
              type="button"
              size="sm"
              disabled={testingMic}
              onClick={() => void runMicTest()}
              className="gap-1.5"
            >
              <Mic className="h-3.5 w-3.5" />
              {testingMic ? "Listening…" : "Test Mic"}
            </Button>
          </div>

          {micResult && micSummary && (
            <div
              className={`flex flex-col gap-2.5 rounded-lg border p-3 text-xs ${
                micSummary.kind === "ok"
                  ? "border-emerald-500/40 bg-emerald-500/10"
                  : micSummary.kind === "warn"
                    ? "border-amber-500/40 bg-amber-500/10"
                    : "border-destructive/40 bg-destructive/10"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-medium">
                  {micSummary.kind === "ok" ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" />
                  ) : (
                    <AlertCircle className="h-4 w-4 text-amber-500 shrink-0" />
                  )}
                  <span>{micSummary.headline}</span>
                </div>
                {micResult.ok && (
                  <Badge variant="outline" className="font-mono text-[11px]">
                    {micResult.rms_dbfs.toFixed(1)} dBFS
                  </Badge>
                )}
              </div>

              {micResult.ok && (
                <div className="h-2 w-full overflow-hidden rounded-full bg-background/70">
                  <div
                    className="h-full rounded-full transition-all duration-300"
                    style={{
                      width: `${Math.max(4, Math.min(100, micResult.peak_level_pct))}%`,
                      background: "linear-gradient(90deg, var(--lg-accent), var(--lg-secondary))",
                    }}
                  />
                </div>
              )}

              <p className="text-muted-foreground">{micSummary.detail}</p>
            </div>
          )}

          {errorMsg && <p className="text-xs text-destructive">{errorMsg}</p>}
        </CardContent>
      </Card>

      {/* Listening & Talkback Behavior */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle>Listening &amp; Talkback</CardTitle>
          <CardDescription>
            Control how Symbiosis listens and whether it speaks replies aloud via native audio.
          </CardDescription>
        </CardHeader>
        <CardContent className="gap-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium">Hands-Free Listening</div>
              <div className="text-[11px] text-muted-foreground">
                Automatically detect when you start speaking. Turn off for Push-to-Talk.
              </div>
            </div>
            <Switch
              checked={handsFree}
              disabled={savingEngine}
              onCheckedChange={async (checked) => {
                setSavingEngine(true);
                try {
                  await onSetVoiceMode(
                    voiceState.voice_mode,
                    checked ? "hands_free_vad" : "push_to_talk",
                    speakReplies
                  );
                } catch (err) {
                  setErrorMsg(err instanceof Error ? err.message : String(err));
                } finally {
                  setSavingEngine(false);
                }
              }}
              aria-label="Hands-Free Listening"
            />
          </div>

          <Separator />

          <div className="flex items-center justify-between gap-3">
            <div className="flex items-start gap-2.5">
              <Volume2 className="h-4 w-4 text-primary shrink-0 mt-0.5" />
              <div>
                <div className="text-xs font-medium">Speak Back to Me</div>
                <div className="text-[11px] text-muted-foreground">
                  Plays Symbiosis voice replies aloud on your speakers (synced with broker
                  talk-back).
                </div>
              </div>
            </div>
            <Switch
              checked={speakReplies}
              disabled={savingEngine}
              onCheckedChange={onSpeakRepliesChange}
              aria-label="Speak Back to Me"
            />
          </div>
        </CardContent>
      </Card>

      {/* Voice Engine Picker */}
      <Card size="sm" className="lg-surface border">
        <CardHeader>
          <CardTitle>Voice Engine</CardTitle>
          <CardDescription>
            Pick cloud live voice for conversational replies or Local Whisper for 100% offline.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            {VOICE_ENGINE_OPTIONS.map((opt) => {
              const active = voiceState.voice_mode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  disabled={savingEngine}
                  onClick={async () => {
                    setSavingEngine(true);
                    setErrorMsg(null);
                    try {
                      await onSetVoiceMode(opt.id, voiceState.trigger_mode, speakReplies);
                    } catch (err) {
                      setErrorMsg(err instanceof Error ? err.message : String(err));
                    } finally {
                      setSavingEngine(false);
                    }
                  }}
                  className={`flex flex-col gap-1.5 rounded-lg border p-3 text-left transition cursor-pointer ${
                    active
                      ? "border-primary bg-accent/60 ring-1 ring-primary/30"
                      : "border-border/70 hover:border-foreground/30"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold">{opt.title}</span>
                    <Badge variant={active ? "default" : "outline"} className="text-[10px]">
                      {active ? "Active" : opt.badge}
                    </Badge>
                  </div>
                  <span className="text-[11px] text-muted-foreground leading-snug">
                    {opt.detail}
                  </span>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
