import { useEffect, useState } from "react";

export interface MicAnalyserResult {
  bars: number[];
  peakLevel: number;
  micActive: boolean;
  deviceLabel: string | null;
  error: string | null;
}

const DEFAULT_IDLE_16 = [
  12, 16, 20, 18, 14, 22, 18, 15, 14, 19, 22, 17, 15, 18, 15, 12,
];

/** Normalizes any broker or audio bar array to exactly 16 bars in [8, 100]. */
export function normalizeWaveform16(input: number[]): number[] {
  if (!input || input.length === 0) return [...DEFAULT_IDLE_16];
  if (input.length === 16) {
    return input.map((v) => Math.round(Math.max(8, Math.min(100, v))));
  }
  return Array.from({ length: 16 }, (_, idx) => {
    const mapped = (idx / 16) * input.length;
    const lo = Math.floor(mapped);
    const hi = Math.min(input.length - 1, lo + 1);
    const frac = mapped - lo;
    const val = (input[lo] ?? 18) * (1 - frac) + (input[hi] ?? 18) * frac;
    return Math.round(Math.max(8, Math.min(100, val)));
  });
}

/**
 * Live WebAudio microphone analyser (`getUserMedia` + `AnalyserNode`) returning 16
 * frequency bars in `0..100` plus peak level and active device name.
 * Gracefully degrades when microphone access is denied or unavailable (e.g. headless tests).
 */
export function useMicAnalyser(enabled: boolean): MicAnalyserResult {
  const [bars, setBars] = useState<number[]>(DEFAULT_IDLE_16);
  const [peakLevel, setPeakLevel] = useState(0);
  const [micActive, setMicActive] = useState(false);
  const [deviceLabel, setDeviceLabel] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!enabled) {
      setMicActive(false);
      setPeakLevel(0);
      setError(null);
      return;
    }

    if (
      typeof navigator === "undefined" ||
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getUserMedia !== "function"
    ) {
      setMicActive(false);
      setError("Browser audio capture unavailable — using broker audio stream");
      return;
    }

    let cancelled = false;
    let rafId = 0;
    let stream: MediaStream | null = null;
    let audioCtx: AudioContext | null = null;

    void (async () => {
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          audio: {
            echoCancellation: true,
            noiseSuppression: true,
            autoGainControl: true,
          },
        });
        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }

        const track = stream.getAudioTracks()[0];
        setDeviceLabel(track?.label?.trim() || "System Default Microphone");
        setMicActive(true);
        setError(null);

        const AudioCtor =
          window.AudioContext ||
          (window as unknown as { webkitAudioContext?: typeof AudioContext })
            .webkitAudioContext;
        if (!AudioCtor) return;

        audioCtx = new AudioCtor();
        const source = audioCtx.createMediaStreamSource(stream);
        const analyser = audioCtx.createAnalyser();
        analyser.fftSize = 64;
        analyser.smoothingTimeConstant = 0.72;
        source.connect(analyser);

        const freqData = new Uint8Array(analyser.frequencyBinCount);

        const sample = () => {
          if (cancelled) return;
          analyser.getByteFrequencyData(freqData);
          const nextBars: number[] = [];
          let peak = 0;
          const stride = Math.max(1, Math.floor(freqData.length / 16));
          for (let i = 0; i < 16; i += 1) {
            const raw = freqData[Math.min(freqData.length - 1, i * stride)] ?? 0;
            const pct = Math.round(Math.max(10, Math.min(100, (raw / 255) * 100)));
            nextBars.push(pct);
            if (pct > peak) peak = pct;
          }
          setBars(nextBars);
          setPeakLevel(peak);
          rafId = window.requestAnimationFrame(sample);
        };
        rafId = window.requestAnimationFrame(sample);
      } catch (err) {
        if (!cancelled) {
          setMicActive(false);
          setError(
            err instanceof Error
              ? err.message
              : "Microphone permission denied — enable mic access or use broker audio"
          );
        }
      }
    })();

    return () => {
      cancelled = true;
      if (rafId) window.cancelAnimationFrame(rafId);
      if (stream) {
        stream.getTracks().forEach((t) => t.stop());
      }
      if (audioCtx) {
        void audioCtx.close();
      }
    };
  }, [enabled]);

  return { bars, peakLevel, micActive, deviceLabel, error };
}
