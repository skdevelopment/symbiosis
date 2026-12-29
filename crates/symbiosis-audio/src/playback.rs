//! Cross-platform persistent low-latency native audio output playback, pure-Rust synthesized
//! earcon chimes, Gemini TTS (`24 kHz` `PCM16LE`), OS TTS fallback, and synchronized `16 kHz`
//! Acoustic Echo Cancellation (AEC) render reference tapping.
//!
//! Zero `unsafe` code:
//! - **Linux:** Opens ONE persistent low-latency `pw-cat --playback --latency 20ms` (or `paplay` /
//!   `aplay`) stream driven by a steady `20 ms` (`480` samples @ `24 kHz`) real-time pacing loop
//!   over a shared PCM ring buffer. Eliminates per-turn subprocess spawning and `300–800 ms` drain
//!   stalls: first audio plays within `< 20 ms`, consecutive turns flow gaplessly with `0 ms` drain
//!   overhead, and barge-in flushes the ring in `< 1 ms` without killing or respawning OS processes.
//! - **macOS & Windows (and Linux `--features native-audio`):** Opens ONE persistent native `cpal`
//!   output stream (`CoreAudio` / WASAPI / ALSA) pulling from the exact same PCM ring buffer with
//!   real-time resampling to device sample rate, falling back cleanly if headless.
//! - **Synchronized AEC Reference:** Downsamples every `20 ms` (`480`-sample `24 kHz`) rendered
//!   block to exact `16 kHz` (`320`-sample `f32`) and publishes it to [`AudioSpeaker::take_aec_reference_frame`]
//!   so [`crate::PbfdafAec`] receives sample-accurate speaker playback reference frames.

use std::collections::VecDeque;
use std::f32::consts::PI;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Notify, mpsc};

use crate::AudioError;
use crate::capture::{FRAME_SAMPLES_16K, FRAME_SAMPLES_24K, SAMPLE_RATE_24K};
use crate::resample::{
    ResampleQuality, f32_to_pcm16, le_bytes_to_pcm16, pcm16_to_f32, pcm16_to_le_bytes, resample_f32,
};
use crate::stt::encode_wav_pcm16_mono;

#[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
use cpal as native_cpal;

/// Default Gemini TTS model returning raw `24 kHz` mono `PCM16LE` directly over HTTPS.
pub const DEFAULT_GEMINI_TTS_MODEL: &str = "gemini-2.5-flash-preview-tts";

/// Default room-echo tail (ms) kept active after audible speaker bytes finish rendering so
/// playback-aware echo protection covers PipeWire/USB DAC + room reverb + USB webcam capture lag.
pub const DEFAULT_SELF_HEAR_TAIL_MS: u64 = 400;

/// Strict playback-idle watchdog (ms): if no new audio chunks arrive for this duration after
/// the ring buffer empties and `finish_turn()` was never received (e.g. Gemini Live omitted
/// `turnComplete`), automatically drain/finalize the utterance so the mic echo guard can NEVER
/// stay latched!
pub const DEFAULT_PLAYBACK_IDLE_WATCHDOG_MS: u64 = 1_200;

/// Maximum time a single `20 ms` Linux `pw-cat`/`paplay`/`aplay` pipe write may block before
/// being treated as a stalled audio sink and reopened cleanly.
const PERSISTENT_PIPE_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Legacy trailing zero-amplitude silence duration constant (ms) retained for API compatibility
/// and one-shot WAV fallback sinks (`afplay` / Windows `SoundPlayer`).
pub const TRAILING_SILENCE_DRAIN_MS: u32 = 300;

/// Maximum buffered audio in the playback ring (`15 s` at `24 kHz`).
const MAX_RING_SAMPLES_24K: usize = (SAMPLE_RATE_24K as usize) * 15;

/// Clickless fade-out ramp length (`2 ms` = `48` samples at `24 kHz`) applied on barge-in flush.
const FADE_OUT_SAMPLES_24K: usize = 48;

/// Maximum queued `20 ms` `16 kHz` AEC reference frames (`16 * 20 ms = 320 ms`).
const MAX_AEC_REF_FRAMES: usize = 16;

/// Idle close timeout for persistent Linux `pw-cat` (`60 s` of complete silence lets the desktop
/// audio server suspend cleanly when idle, while staying hot across entire multi-turn chats).
const PERSISTENT_PIPE_IDLE_SUSPEND: Duration = Duration::from_secs(60);

/// Synthesizes `duration_ms` of zero-amplitude mono `PCM16LE` silence at `sample_rate` Hz.
pub fn trailing_silence_pcm16(sample_rate: u32, duration_ms: u32) -> Vec<u8> {
    let sr = u64::from(sample_rate.clamp(8_000, 48_000));
    let samples = (sr.saturating_mul(u64::from(duration_ms))) / 1_000;
    vec![0u8; (samples as usize).saturating_mul(2)]
}

/// Structured completion telemetry emitted when an audio playback turn finishes draining
/// or is explicitly interrupted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybackCompletion {
    pub sink: String,
    pub sample_rate: u32,
    pub bytes_written: usize,
    pub audio_duration_ms: u64,
    pub wall_duration_ms: u64,
    pub drain_duration_ms: u64,
    /// `"drained"` for clean turn drain, `"interrupted"` for barge-in/emergency-stop/mute,
    /// `"watchdog_drain"` when the idle watchdog auto-finalized an unclosed turn,
    /// or `"write_timeout"` / `"write_error"` if the audio sink pipe stalled or closed.
    pub reason: String,
}

type PlaybackCompletionCallback = Arc<dyn Fn(PlaybackCompletion) + Send + Sync>;
type StreamOpenCallback = Arc<dyn Fn(&str, u32, Option<&str>) + Send + Sync>;
type UtteranceStartCallback = Arc<dyn Fn(&str, u32) + Send + Sync>;

/// Subtle pure-Rust synthesized audio earcons giving instant audible feedback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EarconKind {
    /// Soft two-note rising chime (`C5 -> E5`) played when listening begins.
    ListenStart,
    /// Gentle single chime (`G5`) played when a command is heard/accepted.
    CommandHeard,
    /// Soft descending two-note tone (`D5 -> G4`) played on emergency stop / preemption.
    EmergencyStop,
}

/// Synthesizes a pleasant, click-free mono `PCM16LE` earcon chime in pure Rust (zero deps).
pub fn synthesize_earcon_pcm16(kind: EarconKind, sample_rate: u32) -> Vec<u8> {
    let sr = sample_rate.clamp(8_000, 48_000);
    let mut pcm16 = Vec::new();
    match kind {
        EarconKind::ListenStart => {
            append_tone(&mut pcm16, sr, 523.25, 70, 0.16);
            append_silence(&mut pcm16, sr, 18);
            append_tone(&mut pcm16, sr, 659.25, 95, 0.18);
        }
        EarconKind::CommandHeard => {
            append_tone(&mut pcm16, sr, 783.99, 85, 0.14);
        }
        EarconKind::EmergencyStop => {
            append_tone(&mut pcm16, sr, 587.33, 85, 0.16);
            append_silence(&mut pcm16, sr, 18);
            append_tone(&mut pcm16, sr, 392.00, 120, 0.16);
        }
    }
    pcm16_to_le_bytes(&pcm16)
}

fn append_tone(out: &mut Vec<i16>, sample_rate: u32, freq_hz: f32, duration_ms: u32, gain: f32) {
    let total_samples = ((u64::from(sample_rate) * u64::from(duration_ms)) / 1_000) as usize;
    if total_samples == 0 {
        return;
    }
    #[allow(clippy::cast_precision_loss)]
    let sr_f = sample_rate as f32;
    let fade_len = (total_samples / 5).max(1);
    for i in 0..total_samples {
        #[allow(clippy::cast_precision_loss)]
        let t = i as f32 / sr_f;
        let env = if i < fade_len {
            #[allow(clippy::cast_precision_loss)]
            let frac = i as f32 / fade_len as f32;
            0.5 * (1.0 - (PI * frac).cos())
        } else if i + fade_len >= total_samples {
            #[allow(clippy::cast_precision_loss)]
            let rem = (total_samples - 1 - i) as f32 / fade_len as f32;
            0.5 * (1.0 - (PI * rem).cos())
        } else {
            1.0
        };
        let wave =
            0.82 * (2.0 * PI * freq_hz * t).sin() + 0.18 * (2.0 * PI * freq_hz * 2.0 * t).sin();
        let sample = (wave * env * gain * 32_767.0).clamp(-32_768.0, 32_767.0);
        #[allow(clippy::cast_possible_truncation)]
        out.push(sample as i16);
    }
}

fn append_silence(out: &mut Vec<i16>, sample_rate: u32, duration_ms: u32) {
    let total_samples = ((u64::from(sample_rate) * u64::from(duration_ms)) / 1_000) as usize;
    out.resize(out.len().saturating_add(total_samples), 0);
}

/// Computes the exact playback duration in milliseconds for mono `PCM16LE` bytes.
pub fn pcm16_duration_ms(byte_len: usize, sample_rate: u32) -> u64 {
    let sr = u64::from(sample_rate.max(8_000));
    let samples = (byte_len / 2) as u64;
    (samples.saturating_mul(1_000)).div_ceil(sr)
}

/// Downsamples a `480`-sample `24 kHz` mono `i16` block to exact `320`-sample `16 kHz` `f32`
/// (`3:2` ratio, zero allocation beyond output vector) for synchronized AEC render reference.
pub fn downsample_24k_i16_to_16k_f32(samples_24k: &[i16]) -> Vec<f32> {
    const SCALE: f32 = 1.0 / 32_768.0;
    if samples_24k.is_empty() {
        return Vec::new();
    }
    let out_len = (samples_24k.len() * 2) / 3;
    let mut out = Vec::with_capacity(out_len);
    for chunk in samples_24k.chunks_exact(3) {
        let s0 = f32::from(chunk[0]) * SCALE;
        let s1 = f32::from(chunk[1]) * SCALE;
        let s2 = f32::from(chunk[2]) * SCALE;
        // Exact 3:2 linear phase interpolation at positions 0.0 and 1.5
        out.push(s0);
        out.push(f32::midpoint(s1, s2));
    }
    out
}

/// Concrete audio playback sink resolved for the current OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybackSinkKind {
    /// Persistent native `cpal` `CoreAudio`/WASAPI/ALSA output stream.
    NativeCpal,
    /// Persistent low-latency `PipeWire` `pw-cat --playback --latency 20ms` stream.
    PipeWireCat,
    /// Persistent low-latency `PulseAudio` `paplay --latency-msec=20` stream.
    PulseAudioPlay,
    /// Persistent ALSA `aplay` stream.
    AlsaAplay,
    /// macOS `afplay` one-shot fallback when native `cpal` output is unavailable.
    MacOsAfplay,
    /// Windows `SoundPlayer` one-shot fallback when native `cpal` output is unavailable.
    WindowsSoundPlayer,
    /// Silent headless sink (unit tests / headless CI).
    HeadlessNull,
}

impl PlaybackSinkKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NativeCpal => "cpal",
            Self::PipeWireCat => "pw-cat",
            Self::PulseAudioPlay => "paplay",
            Self::AlsaAplay => "aplay",
            Self::MacOsAfplay => "afplay",
            Self::WindowsSoundPlayer => "windows_soundplayer",
            Self::HeadlessNull => "null",
        }
    }

    /// Resolves the best available persistent low-latency output sink on this host.
    pub fn resolve_host() -> Self {
        #[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
        {
            if has_cpal_output_device() {
                return Self::NativeCpal;
            }
        }
        #[cfg(target_os = "linux")]
        {
            if find_exec("pw-cat").is_some() {
                return Self::PipeWireCat;
            }
            if find_exec("paplay").is_some() {
                return Self::PulseAudioPlay;
            }
            if find_exec("aplay").is_some() {
                return Self::AlsaAplay;
            }
            Self::HeadlessNull
        }
        #[cfg(target_os = "macos")]
        {
            if find_exec("afplay").is_some() {
                return Self::MacOsAfplay;
            }
            Self::HeadlessNull
        }
        #[cfg(target_os = "windows")]
        {
            Self::WindowsSoundPlayer
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Self::HeadlessNull
        }
    }
}

#[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
fn has_cpal_output_device() -> bool {
    use native_cpal::traits::HostTrait;
    native_cpal::default_host()
        .default_output_device()
        .is_some()
}

/// Shared real-time playback ring buffer & synchronized AEC render reference queue.
struct PlaybackRingState {
    pcm_24k: VecDeque<i16>,
    turn_bytes_written: usize,
    turn_audio_ms: u64,
    turn_finishing: bool,
    utterance_started_at: Option<Instant>,
    last_audio_pushed_at: Option<Instant>,
    fade_out_remaining: usize,
    last_sample: i16,
    aec_ref_16k: VecDeque<Vec<f32>>,
    last_nonzero_render_at: Option<Instant>,
    last_aec_tail_synth_at: Option<Instant>,
}

impl PlaybackRingState {
    fn new() -> Self {
        Self {
            pcm_24k: VecDeque::with_capacity(SAMPLE_RATE_24K as usize),
            turn_bytes_written: 0,
            turn_audio_ms: 0,
            turn_finishing: false,
            utterance_started_at: None,
            last_audio_pushed_at: None,
            fade_out_remaining: 0,
            last_sample: 0,
            aec_ref_16k: VecDeque::with_capacity(MAX_AEC_REF_FRAMES),
            last_nonzero_render_at: None,
            last_aec_tail_synth_at: None,
        }
    }

    fn push_pcm24(&mut self, samples: &[i16], raw_bytes: usize, dur_ms: u64) -> bool {
        let started_new = self.turn_bytes_written == 0;
        let now = Instant::now();
        if started_new {
            self.utterance_started_at = Some(now);
        }
        self.last_audio_pushed_at = Some(now);
        self.turn_finishing = false;
        self.fade_out_remaining = 0;
        self.turn_bytes_written = self.turn_bytes_written.saturating_add(raw_bytes);
        self.turn_audio_ms = self.turn_audio_ms.saturating_add(dur_ms);
        let overflow = self
            .pcm_24k
            .len()
            .saturating_add(samples.len())
            .saturating_sub(MAX_RING_SAMPLES_24K);
        if overflow > 0 {
            for _ in 0..overflow.min(self.pcm_24k.len()) {
                let _ = self.pcm_24k.pop_front();
            }
        }
        self.pcm_24k.extend(samples.iter().copied());
        started_new
    }

    fn take_completion(&mut self, sink_label: &str, reason: &str) -> PlaybackCompletion {
        let wall_duration_ms = self.utterance_started_at.take().map_or(0, |ts| {
            u64::try_from(ts.elapsed().as_millis()).unwrap_or(u64::MAX)
        });
        self.last_audio_pushed_at = None;
        self.turn_finishing = false;
        PlaybackCompletion {
            sink: sink_label.to_owned(),
            sample_rate: SAMPLE_RATE_24K,
            bytes_written: std::mem::take(&mut self.turn_bytes_written),
            audio_duration_ms: std::mem::take(&mut self.turn_audio_ms),
            wall_duration_ms,
            drain_duration_ms: 0,
            reason: reason.to_owned(),
        }
    }

    fn check_idle_watchdog(
        &mut self,
        idle_watchdog: Duration,
        sink_label: &str,
    ) -> Option<PlaybackCompletion> {
        if self.turn_finishing || !self.pcm_24k.is_empty() || self.turn_bytes_written == 0 {
            return None;
        }
        // Measure idle timeout from the LATER of the last audio push and the last actually
        // rendered audible frame, so buffered utterances still playing out in real time
        // never prematurely trigger `watchdog_drain` right after audio finishes playing!
        let last_activity = match (self.last_audio_pushed_at, self.last_nonzero_render_at) {
            (Some(p), Some(r)) => Some(p.max(r)),
            (Some(p), None) => Some(p),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        };
        let idle_elapsed = last_activity.is_some_and(|ts| ts.elapsed() >= idle_watchdog);
        if idle_elapsed {
            self.last_nonzero_render_at = None;
            Some(self.take_completion(sink_label, "watchdog_drain"))
        } else {
            None
        }
    }

    /// Pulls exactly `count` `24 kHz` mono `i16` samples (zero-padded if idle/underrun),
    /// applying a clickless `2 ms` fade-out ramp after barge-in flushes, and returns
    /// `(samples, had_audible_audio, turn_drained_report)`.
    fn pull_frame_24k(
        &mut self,
        count: usize,
        sink_label: &str,
    ) -> (Vec<i16>, bool, Option<PlaybackCompletion>) {
        let mut out = Vec::with_capacity(count);
        let mut had_audio = false;

        for _ in 0..count {
            if let Some(s) = self.pcm_24k.pop_front() {
                out.push(s);
                self.last_sample = s;
                if s != 0 {
                    had_audio = true;
                }
            } else if self.fade_out_remaining > 0 {
                #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
                let gain = (self.fade_out_remaining as f32) / (FADE_OUT_SAMPLES_24K as f32);
                #[allow(clippy::cast_possible_truncation)]
                let s = (f32::from(self.last_sample) * gain).round() as i16;
                out.push(s);
                self.fade_out_remaining -= 1;
                if self.fade_out_remaining == 0 {
                    self.last_sample = 0;
                }
            } else {
                out.push(0);
                self.last_sample = 0;
            }
        }

        if had_audio {
            self.last_nonzero_render_at = Some(Instant::now());
        }

        // Push synchronized 16 kHz AEC reference frame when audio or reverb tail is active.
        let tail_active = self
            .last_nonzero_render_at
            .is_some_and(|ts| ts.elapsed() < Duration::from_millis(450));
        if had_audio || tail_active {
            let ref_16k = downsample_24k_i16_to_16k_f32(&out);
            if self.aec_ref_16k.len() >= MAX_AEC_REF_FRAMES {
                let _ = self.aec_ref_16k.pop_front();
            }
            self.aec_ref_16k.push_back(ref_16k);
        }

        let completion =
            if self.turn_finishing && self.pcm_24k.is_empty() && self.turn_bytes_written > 0 {
                Some(self.take_completion(sink_label, "drained"))
            } else {
                None
            };

        (out, had_audio, completion)
    }

    fn flush_immediate(&mut self, sink_label: &str) -> Option<PlaybackCompletion> {
        self.flush_with_reason(sink_label, "interrupted")
    }

    fn flush_with_reason(&mut self, sink_label: &str, reason: &str) -> Option<PlaybackCompletion> {
        let had_data = !self.pcm_24k.is_empty() || self.turn_bytes_written > 0;
        self.pcm_24k.clear();
        self.turn_finishing = false;
        self.last_nonzero_render_at = None;
        self.aec_ref_16k.clear();
        if self.last_sample != 0 {
            self.fade_out_remaining = FADE_OUT_SAMPLES_24K;
        }
        if had_data {
            Some(self.take_completion(sink_label, reason))
        } else {
            self.utterance_started_at = None;
            self.last_audio_pushed_at = None;
            None
        }
    }
}

enum SpeakerCommand {
    WarmUp,
    Wake,
    ReopenSink,
    FinishTurn,
    FlushAndStop,
    Shutdown,
}

struct SpeakerDropGuard {
    tx: mpsc::Sender<SpeakerCommand>,
}

impl Drop for SpeakerDropGuard {
    fn drop(&mut self) {
        let _ = self.tx.try_send(SpeakerCommand::Shutdown);
    }
}

/// Asynchronous, cross-platform persistent low-latency speaker player with `< 20 ms` start,
/// `0 ms` inter-turn drain stalls, `< 1 ms` barge-in ring flush, pure-Rust earcon chimes,
/// and synchronized `16 kHz` AEC playback reference tapping.
#[derive(Clone)]
pub struct AudioSpeaker {
    tx: mpsc::Sender<SpeakerCommand>,
    ring: Arc<StdMutex<PlaybackRingState>>,
    muted: Arc<AtomicBool>,
    audio_end_ms: Arc<AtomicU64>,
    idle_watchdog_ms: Arc<AtomicU64>,
    target_sink: Arc<StdMutex<Option<String>>>,
    sink_kind: PlaybackSinkKind,
    drain_notify: Arc<Notify>,
    in_flight: Arc<AtomicBool>,
    spawn_counter: Arc<AtomicU64>,
    completion_cb: Arc<StdMutex<Option<PlaybackCompletionCallback>>>,
    stream_open_cb: Arc<StdMutex<Option<StreamOpenCallback>>>,
    utterance_start_cb: Arc<StdMutex<Option<UtteranceStartCallback>>>,
    _drop_guard: Arc<SpeakerDropGuard>,
}

impl std::fmt::Debug for AudioSpeaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioSpeaker")
            .field("sink", &self.sink_kind)
            .field("muted", &self.is_muted())
            .field("playback_active", &self.is_playback_active())
            .field("spawn_count", &self.spawn_count())
            .finish_non_exhaustive()
    }
}

impl AudioSpeaker {
    /// Spawns a live host [`AudioSpeaker`] using the best available persistent OS playback sink.
    pub fn spawn_host() -> Self {
        Self::spawn_with_sink(PlaybackSinkKind::resolve_host())
    }

    /// Spawns a silent headless [`AudioSpeaker`] (useful for deterministic unit tests).
    pub fn spawn_null() -> Self {
        Self::spawn_with_sink(PlaybackSinkKind::HeadlessNull)
    }

    /// Spawns an [`AudioSpeaker`] targeting an explicit [`PlaybackSinkKind`].
    pub fn spawn_with_sink(sink_kind: PlaybackSinkKind) -> Self {
        let (tx, rx) = mpsc::channel::<SpeakerCommand>(256);
        let ring = Arc::new(StdMutex::new(PlaybackRingState::new()));
        let muted = Arc::new(AtomicBool::new(false));
        let audio_end_ms = Arc::new(AtomicU64::new(0));
        let idle_watchdog_ms = Arc::new(AtomicU64::new(DEFAULT_PLAYBACK_IDLE_WATCHDOG_MS));
        let target_sink: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let drain_notify = Arc::new(Notify::new());
        let in_flight = Arc::new(AtomicBool::new(false));
        let spawn_counter = Arc::new(AtomicU64::new(0));
        let completion_cb: Arc<StdMutex<Option<PlaybackCompletionCallback>>> =
            Arc::new(StdMutex::new(None));
        let stream_open_cb: Arc<StdMutex<Option<StreamOpenCallback>>> =
            Arc::new(StdMutex::new(None));
        let utterance_start_cb: Arc<StdMutex<Option<UtteranceStartCallback>>> =
            Arc::new(StdMutex::new(None));

        let worker_sink = sink_kind.clone();
        let worker_ring = Arc::clone(&ring);
        let worker_muted = Arc::clone(&muted);
        let worker_audio_end_ms = Arc::clone(&audio_end_ms);
        let worker_idle_watchdog_ms = Arc::clone(&idle_watchdog_ms);
        let worker_target_sink = Arc::clone(&target_sink);
        let worker_notify = Arc::clone(&drain_notify);
        let worker_in_flight = Arc::clone(&in_flight);
        let worker_spawns = Arc::clone(&spawn_counter);
        let worker_cb = Arc::clone(&completion_cb);
        let worker_stream_open_cb = Arc::clone(&stream_open_cb);

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                run_persistent_speaker_worker(
                    worker_sink,
                    worker_ring,
                    worker_muted,
                    worker_audio_end_ms,
                    worker_idle_watchdog_ms,
                    worker_target_sink,
                    worker_notify,
                    worker_in_flight,
                    worker_spawns,
                    worker_cb,
                    worker_stream_open_cb,
                    rx,
                )
                .await;
            });
        }

        let drop_guard = Arc::new(SpeakerDropGuard { tx: tx.clone() });

        Self {
            tx,
            ring,
            muted,
            audio_end_ms,
            idle_watchdog_ms,
            target_sink,
            sink_kind,
            drain_notify,
            in_flight,
            spawn_counter,
            completion_cb,
            stream_open_cb,
            utterance_start_cb,
            _drop_guard: drop_guard,
        }
    }

    /// Pre-warms the persistent OS playback stream when a voice session starts so Turn 1
    /// plays with `0 ms` process/stream startup latency.
    pub fn warm_up(&self) {
        let _ = self.tx.try_send(SpeakerCommand::WarmUp);
    }

    /// Routes Linux `pw-cat` / `paplay` output to a specific PipeWire/PulseAudio sink node
    /// (for example a scoped WebRTC AEC3 reference sink) or resets back to the OS default (`None`).
    pub fn set_target_sink(&self, target: Option<String>) {
        let sanitized = target
            .map(|s| s.trim().to_owned())
            .filter(|s| crate::pipewire_aec::is_safe_pipewire_node_name(s));
        let changed = {
            let mut guard = self
                .target_sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *guard == sanitized {
                false
            } else {
                *guard = sanitized;
                true
            }
        };
        if changed {
            let _ = self.tx.try_send(SpeakerCommand::ReopenSink);
        }
    }

    /// Returns the currently configured explicit target playback sink, if any.
    pub fn target_sink(&self) -> Option<String> {
        self.target_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the number of times the underlying OS playback sink/stream was opened.
    pub fn spawn_count(&self) -> u64 {
        self.spawn_counter.load(Ordering::Acquire)
    }

    /// Registers a completion callback invoked whenever a playback turn finishes draining
    /// or is explicitly interrupted.
    pub fn set_completion_listener<F>(&self, cb: F)
    where
        F: Fn(PlaybackCompletion) + Send + Sync + 'static,
    {
        *self
            .completion_cb
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(cb));
    }

    /// Registers a callback invoked whenever the persistent OS audio output stream opens.
    pub fn set_stream_open_listener<F>(&self, cb: F)
    where
        F: Fn(&str, u32, Option<&str>) + Send + Sync + 'static,
    {
        *self
            .stream_open_cb
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(cb));
    }

    /// Registers a callback invoked when the first audio chunk of a new utterance begins playing.
    pub fn set_utterance_start_listener<F>(&self, cb: F)
    where
        F: Fn(&str, u32) + Send + Sync + 'static,
    {
        *self
            .utterance_start_cb
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(cb));
    }

    /// Configures the playback-idle watchdog timeout (ms) that auto-drains an unclosed utterance
    /// if no new chunks arrive after the ring buffer empties (default `1200 ms`).
    pub fn set_idle_watchdog_ms(&self, ms: u64) {
        self.idle_watchdog_ms
            .store(ms.clamp(80, 30_000), Ordering::Release);
    }

    pub const fn sink_kind(&self) -> &PlaybackSinkKind {
        &self.sink_kind
    }

    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Acquire)
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Release);
        if muted {
            self.flush_and_stop();
        }
    }

    /// Returns `true` while speaker output (plus real-time DAC/room-echo tail) is active.
    pub fn is_playback_active(&self) -> bool {
        self.is_playback_active_with_tail_ms(DEFAULT_SELF_HEAR_TAIL_MS)
    }

    /// Returns `true` while speaker output is queued, actively rendering, or within `tail_ms`
    /// of the last real-time rendered audio frame.
    pub fn is_playback_active_with_tail_ms(&self, tail_ms: u64) -> bool {
        {
            let guard = self
                .ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.pcm_24k.is_empty() {
                return true;
            }
            if guard
                .last_nonzero_render_at
                .is_some_and(|ts| ts.elapsed() < Duration::from_millis(tail_ms))
            {
                return true;
            }
        }
        let end = self.audio_end_ms.load(Ordering::Acquire);
        end > 0 && unix_now_ms() < end.saturating_add(tail_ms)
    }

    /// Returns `true` if unrendered PCM audio samples are currently queued in the ring buffer.
    pub fn has_queued_audio(&self) -> bool {
        !self
            .ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pcm_24k
            .is_empty()
    }

    /// Pops the next synchronized `20 ms` (`320`-sample) `16 kHz` `f32` speaker render reference
    /// frame for [`crate::PbfdafAec`], returning `None` when the speaker is completely silent.
    pub fn take_aec_reference_frame(&self) -> Option<Vec<f32>> {
        let mut guard = self
            .ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(frame) = guard.aec_ref_16k.pop_front() {
            guard.last_aec_tail_synth_at = Some(Instant::now());
            return Some(frame);
        }
        // Keep supplying at most one zero reference frame per ~18 ms during the 450 ms reverb
        // hangover so 50 Hz mic loops complete AEC cleanly while drain loops never spin.
        let now = Instant::now();
        let in_tail = guard
            .last_nonzero_render_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < Duration::from_millis(450));
        let cadence_ready = guard
            .last_aec_tail_synth_at
            .is_none_or(|ts| now.saturating_duration_since(ts) >= Duration::from_millis(18));
        if in_tail && cadence_ready {
            guard.last_aec_tail_synth_at = Some(now);
            return Some(vec![0.0_f32; FRAME_SAMPLES_16K]);
        }
        None
    }

    /// Accumulates `duration_ms` onto the playback activity window cleanly.
    pub fn mark_speaking_for_ms(&self, duration_ms: u64) {
        let now = unix_now_ms();
        let mut current = self.audio_end_ms.load(Ordering::Acquire);
        loop {
            let base = current.max(now);
            let next = base.saturating_add(duration_ms);
            match self.audio_end_ms.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// Queues raw mono `PCM16LE` bytes (e.g. `24 kHz` Gemini Live audio delta or Gemini TTS)
    /// directly into the persistent playback ring buffer for `< 20 ms` gapless output.
    #[allow(clippy::needless_pass_by_value)]
    pub fn play_pcm16(&self, pcm16_le: Vec<u8>, sample_rate: u32) {
        if self.is_muted() || pcm16_le.is_empty() {
            return;
        }
        let raw_len = pcm16_le.len();
        let dur = pcm16_duration_ms(raw_len, sample_rate);
        let Ok(samples) = le_bytes_to_pcm16(&pcm16_le) else {
            return;
        };
        let samples_24k = if sample_rate == SAMPLE_RATE_24K {
            samples
        } else {
            let f32_in = pcm16_to_f32(&samples);
            match resample_f32(
                &f32_in,
                sample_rate.clamp(8_000, 48_000),
                SAMPLE_RATE_24K,
                ResampleQuality::Linear,
            ) {
                Ok(res) => f32_to_pcm16(&res),
                Err(_) => samples,
            }
        };

        let has_nonzero_signal = samples_24k.iter().any(|&s| s != 0);
        if has_nonzero_signal {
            self.mark_speaking_for_ms(dur);
        }
        self.in_flight.store(true, Ordering::Release);
        let started_new = {
            let mut guard = self
                .ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push_pcm24(&samples_24k, raw_len, dur)
        };
        if started_new {
            let listener = self
                .utterance_start_cb
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(f) = listener {
                f(self.sink_kind.as_str(), SAMPLE_RATE_24K);
            }
        }
        let _ = self.tx.try_send(SpeakerCommand::Wake);
    }

    /// Signals that the current spoken turn has sent its final audio chunk.
    ///
    /// Keeps the persistent OS audio stream open (zero teardown or `300 ms` drain stall!) and
    /// emits completion telemetry cleanly as soon as the final buffered samples finish rendering.
    pub fn finish_turn(&self) {
        if self.is_muted() {
            return;
        }
        {
            let mut guard = self
                .ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.turn_finishing = true;
        }
        let _ = self.tx.try_send(SpeakerCommand::FinishTurn);
    }

    /// Plays a short pure-Rust synthesized earcon chime through the persistent output stream.
    pub fn play_earcon(&self, kind: EarconKind) {
        if self.is_muted() {
            return;
        }
        let pcm16_le = synthesize_earcon_pcm16(kind, SAMPLE_RATE_24K);
        self.play_pcm16(pcm16_le, SAMPLE_RATE_24K);
        self.finish_turn();
    }

    /// Immediately clears queued speaker audio in `< 1 ms` (with clickless `2 ms` fade-out)
    /// without killing or respawning the persistent OS playback stream!
    pub fn flush_and_stop(&self) {
        self.audio_end_ms.store(0, Ordering::Release);
        let report = {
            let mut guard = self
                .ring
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.flush_immediate(self.sink_kind.as_str())
        };
        if let Some(ev) = report {
            emit_completion(&self.completion_cb, ev);
        }
        self.in_flight.store(false, Ordering::Release);
        self.drain_notify.notify_waiters();
        let _ = self.tx.try_send(SpeakerCommand::FlushAndStop);
    }

    /// Waits up to `timeout` for the active speaker turn to finish draining cleanly.
    pub async fn wait_drained(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.in_flight.load(Ordering::Acquire) {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return !self.in_flight.load(Ordering::Acquire);
            }
        }
    }
}

struct PersistentLinuxPipe {
    child: Child,
    stdin: ChildStdin,
    last_active: Instant,
}

impl PersistentLinuxPipe {
    async fn write_frame(&mut self, samples_24k: &[i16]) -> Result<(), std::io::Error> {
        let bytes = pcm16_to_le_bytes(samples_24k);
        self.stdin.write_all(&bytes).await?;
        self.stdin.flush().await
    }

    async fn close_cleanly(mut self) {
        drop(self.stdin);
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(200), self.child.wait()).await;
    }
}

fn emit_completion(cb: &StdMutex<Option<PlaybackCompletionCallback>>, ev: PlaybackCompletion) {
    let listener = cb
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(f) = listener {
        f(ev);
    }
}

#[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
struct PersistentCpalHandle {
    stop_tx: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
impl PersistentCpalHandle {
    #[allow(clippy::too_many_lines)]
    fn spawn(
        ring: Arc<StdMutex<PlaybackRingState>>,
        in_flight: Arc<AtomicBool>,
        drain_notify: Arc<Notify>,
        completion_cb: Arc<StdMutex<Option<PlaybackCompletionCallback>>>,
    ) -> Result<Self, AudioError> {
        use native_cpal::traits::{DeviceTrait, HostTrait, StreamTrait};

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

        let thread = std::thread::Builder::new()
            .name("symbiosis-cpal-playback".to_owned())
            .spawn(move || {
                let host = native_cpal::default_host();
                let Some(device) = host.default_output_device() else {
                    let _ = ready_tx.send(Err("no default cpal output device".to_owned()));
                    return;
                };
                let Ok(default_cfg) = device.default_output_config() else {
                    let _ = ready_tx.send(Err("no default cpal output config".to_owned()));
                    return;
                };
                let channels = usize::from(default_cfg.channels().max(1));
                let out_rate = default_cfg.sample_rate().0.max(8_000);
                let sample_format = default_cfg.sample_format();
                let stream_cfg: native_cpal::StreamConfig = default_cfg.into();

                let mut phase: f64 = 0.0;
                let step = f64::from(SAMPLE_RATE_24K) / f64::from(out_rate);
                let mut prev_s: f32 = 0.0;
                let mut next_s: f32 = 0.0;
                let mut aec_accum_24k: Vec<i16> = Vec::with_capacity(FRAME_SAMPLES_24K);

                let err_fn = |err| {
                    tracing::warn!(error = %err, "cpal persistent playback stream error");
                };

                let mut pull_next_f32 = move || -> f32 {
                    while phase >= 1.0 {
                        phase -= 1.0;
                        prev_s = next_s;
                        let mut guard = ring
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let raw_i16 = if let Some(s) = guard.pcm_24k.pop_front() {
                            guard.last_sample = s;
                            if s != 0 {
                                guard.last_nonzero_render_at = Some(Instant::now());
                            }
                            s
                        } else if guard.fade_out_remaining > 0 {
                            #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
                            let g =
                                (guard.fade_out_remaining as f32) / (FADE_OUT_SAMPLES_24K as f32);
                            #[allow(clippy::cast_possible_truncation)]
                            let s = (f32::from(guard.last_sample) * g).round() as i16;
                            guard.fade_out_remaining -= 1;
                            if guard.fade_out_remaining == 0 {
                                guard.last_sample = 0;
                            }
                            s
                        } else {
                            guard.last_sample = 0;
                            0
                        };

                        aec_accum_24k.push(raw_i16);
                        if aec_accum_24k.len() >= FRAME_SAMPLES_24K {
                            let has_energy = aec_accum_24k.iter().any(|&s| s != 0);
                            let tail = guard
                                .last_nonzero_render_at
                                .is_some_and(|ts| ts.elapsed() < Duration::from_millis(450));
                            if has_energy || tail {
                                let ref_16k = downsample_24k_i16_to_16k_f32(&aec_accum_24k);
                                if guard.aec_ref_16k.len() >= MAX_AEC_REF_FRAMES {
                                    let _ = guard.aec_ref_16k.pop_front();
                                }
                                guard.aec_ref_16k.push_back(ref_16k);
                            }
                            aec_accum_24k.clear();
                        }

                        if guard.turn_finishing
                            && guard.pcm_24k.is_empty()
                            && guard.turn_bytes_written > 0
                        {
                            let report = guard.take_completion("cpal", "drained");
                            drop(guard);
                            emit_completion(&completion_cb, report);
                            in_flight.store(false, Ordering::Release);
                            drain_notify.notify_waiters();
                        }

                        next_s = f32::from(raw_i16) / 32_768.0;
                    }
                    #[allow(clippy::cast_possible_truncation)]
                    let frac = phase as f32;
                    phase += step;
                    (prev_s + (next_s - prev_s) * frac).clamp(-1.0, 1.0)
                };

                let stream_res = match sample_format {
                    native_cpal::SampleFormat::F32 => device.build_output_stream(
                        &stream_cfg,
                        move |data: &mut [f32], _| {
                            for frame in data.chunks_mut(channels) {
                                let s = pull_next_f32();
                                for ch in frame.iter_mut() {
                                    *ch = s;
                                }
                            }
                        },
                        err_fn,
                        None,
                    ),
                    native_cpal::SampleFormat::I16 => device.build_output_stream(
                        &stream_cfg,
                        move |data: &mut [i16], _| {
                            for frame in data.chunks_mut(channels) {
                                #[allow(clippy::cast_possible_truncation)]
                                let s =
                                    (pull_next_f32() * 32_767.0).clamp(-32_768.0, 32_767.0) as i16;
                                for ch in frame.iter_mut() {
                                    *ch = s;
                                }
                            }
                        },
                        err_fn,
                        None,
                    ),
                    native_cpal::SampleFormat::U16 => device.build_output_stream(
                        &stream_cfg,
                        move |data: &mut [u16], _| {
                            for frame in data.chunks_mut(channels) {
                                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                                let s = ((pull_next_f32() * 0.5 + 0.5) * 65_535.0)
                                    .clamp(0.0, 65_535.0)
                                    as u16;
                                for ch in frame.iter_mut() {
                                    *ch = s;
                                }
                            }
                        },
                        err_fn,
                        None,
                    ),
                    other => {
                        let _ = ready_tx
                            .send(Err(format!("unsupported cpal output format: {other:?}")));
                        return;
                    }
                };

                let stream = match stream_res {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("cpal build_output_stream failed: {e}")));
                        return;
                    }
                };
                if let Err(e) = stream.play() {
                    let _ = ready_tx.send(Err(format!("cpal stream.play failed: {e}")));
                    return;
                }
                let _ = ready_tx.send(Ok(()));
                let _ = stop_rx.recv();
                drop(stream);
            })
            .map_err(|e| AudioError::DeviceUnavailable(format!("cpal thread spawn failed: {e}")))?;

        match ready_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => Ok(Self {
                stop_tx,
                thread: Some(thread),
            }),
            Ok(Err(msg)) => Err(AudioError::DeviceUnavailable(msg)),
            Err(_) => Err(AudioError::DeviceUnavailable(
                "cpal playback init timed out".to_owned(),
            )),
        }
    }

    fn shutdown(mut self) {
        let _ = self.stop_tx.send(());
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_persistent_speaker_worker(
    sink_kind: PlaybackSinkKind,
    ring: Arc<StdMutex<PlaybackRingState>>,
    muted: Arc<AtomicBool>,
    audio_end_ms: Arc<AtomicU64>,
    idle_watchdog_ms: Arc<AtomicU64>,
    target_sink: Arc<StdMutex<Option<String>>>,
    drain_notify: Arc<Notify>,
    in_flight: Arc<AtomicBool>,
    spawn_counter: Arc<AtomicU64>,
    completion_cb: Arc<StdMutex<Option<PlaybackCompletionCallback>>>,
    stream_open_cb: Arc<StdMutex<Option<StreamOpenCallback>>>,
    mut rx: mpsc::Receiver<SpeakerCommand>,
) {
    let mut linux_pipe: Option<PersistentLinuxPipe> = None;
    #[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
    let mut cpal_handle: Option<PersistentCpalHandle> = None;

    let mut ticker = tokio::time::interval(Duration::from_millis(20));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let has_active_stream = {
            let linux_open = linux_pipe.is_some();
            let ring_nonempty = {
                let g = ring
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                !g.pcm_24k.is_empty()
                    || g.turn_finishing
                    || g.turn_bytes_written > 0
                    || g.fade_out_remaining > 0
            };
            linux_open || ring_nonempty
        };

        if !has_active_stream {
            let Some(cmd) = rx.recv().await else {
                break;
            };
            match cmd {
                SpeakerCommand::Shutdown => break,
                SpeakerCommand::WarmUp | SpeakerCommand::Wake => {
                    let sink_target = target_sink
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    ensure_persistent_sink_open(
                        &sink_kind,
                        sink_target.as_deref(),
                        &mut linux_pipe,
                        #[cfg(any(
                            feature = "native-audio",
                            target_os = "macos",
                            target_os = "windows"
                        ))]
                        &mut cpal_handle,
                        &ring,
                        &in_flight,
                        &drain_notify,
                        &completion_cb,
                        &stream_open_cb,
                        &spawn_counter,
                    );
                }
                SpeakerCommand::ReopenSink => {
                    if let Some(old) = linux_pipe.take() {
                        old.close_cleanly().await;
                    }
                }
                SpeakerCommand::FinishTurn => {
                    let report = {
                        let mut g = ring
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if g.pcm_24k.is_empty() && g.turn_bytes_written > 0 {
                            Some(g.take_completion(sink_kind.as_str(), "drained"))
                        } else {
                            None
                        }
                    };
                    if let Some(ev) = report {
                        emit_completion(&completion_cb, ev);
                        in_flight.store(false, Ordering::Release);
                        drain_notify.notify_waiters();
                    }
                }
                SpeakerCommand::FlushAndStop => {}
            }
            continue;
        }

        tokio::select! {
            biased;
            cmd = rx.recv() => {
                match cmd {
                    None | Some(SpeakerCommand::Shutdown) => break,
                    Some(SpeakerCommand::WarmUp | SpeakerCommand::Wake) => {
                        let sink_target = target_sink
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        ensure_persistent_sink_open(
                            &sink_kind,
                            sink_target.as_deref(),
                            &mut linux_pipe,
                            #[cfg(any(
                                feature = "native-audio",
                                target_os = "macos",
                                target_os = "windows"
                            ))]
                            &mut cpal_handle,
                            &ring,
                            &in_flight,
                            &drain_notify,
                            &completion_cb,
                            &stream_open_cb,
                            &spawn_counter,
                        );
                    }
                    Some(SpeakerCommand::ReopenSink) => {
                        if let Some(old) = linux_pipe.take() {
                            old.close_cleanly().await;
                        }
                    }
                    Some(SpeakerCommand::FinishTurn | SpeakerCommand::FlushAndStop) => {}
                }
            }
            _ = ticker.tick() => {
                if muted.load(Ordering::Acquire) {
                    continue;
                }

                let watchdog_dur = Duration::from_millis(idle_watchdog_ms.load(Ordering::Acquire).max(80));

                match sink_kind {
                    PlaybackSinkKind::NativeCpal => {
                        #[cfg(any(
                            feature = "native-audio",
                            target_os = "macos",
                            target_os = "windows"
                        ))]
                        if cpal_handle.is_none() {
                            ensure_persistent_sink_open(
                                &sink_kind,
                                None,
                                &mut linux_pipe,
                                &mut cpal_handle,
                                &ring,
                                &in_flight,
                                &drain_notify,
                                &completion_cb,
                                &stream_open_cb,
                                &spawn_counter,
                            );
                        }
                        // cpal audio callback drains `ring` directly at hardware clock cadence;
                        // check playback-idle watchdog so unclosed turns still clear cleanly!
                        let watchdog_ev = {
                            let mut g = ring
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            g.check_idle_watchdog(watchdog_dur, sink_kind.as_str())
                        };
                        if let Some(ev) = watchdog_ev {
                            audio_end_ms.store(0, Ordering::Release);
                            emit_completion(&completion_cb, ev);
                            in_flight.store(false, Ordering::Release);
                            drain_notify.notify_waiters();
                        }
                    }
                    PlaybackSinkKind::PipeWireCat
                    | PlaybackSinkKind::PulseAudioPlay
                    | PlaybackSinkKind::AlsaAplay => {
                        if linux_pipe.is_none() {
                            let sink_target = target_sink
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone();
                            ensure_persistent_sink_open(
                                &sink_kind,
                                sink_target.as_deref(),
                                &mut linux_pipe,
                                #[cfg(any(
                                    feature = "native-audio",
                                    target_os = "macos",
                                    target_os = "windows"
                                ))]
                                &mut cpal_handle,
                                &ring,
                                &in_flight,
                                &drain_notify,
                                &completion_cb,
                                &stream_open_cb,
                                &spawn_counter,
                            );
                        }
                        let (frame_24k, had_audio, mut completion) = {
                            let mut g = ring
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let (f, ha, c) = g.pull_frame_24k(FRAME_SAMPLES_24K, sink_kind.as_str());
                            let final_c = c.or_else(|| g.check_idle_watchdog(watchdog_dur, sink_kind.as_str()));
                            (f, ha, final_c)
                        };

                        if let Some(pipe) = linux_pipe.as_mut() {
                            if had_audio {
                                pipe.last_active = Instant::now();
                            }
                            let write_res = tokio::time::timeout(
                                PERSISTENT_PIPE_WRITE_TIMEOUT,
                                pipe.write_frame(&frame_24k),
                            )
                            .await;
                            let stalled_reason = match write_res {
                                Ok(Ok(())) => None,
                                Ok(Err(_)) => Some("write_error"),
                                Err(_) => Some("write_timeout"),
                            };
                            let idle_close = stalled_reason.is_none()
                                && !had_audio
                                && pipe.last_active.elapsed() >= PERSISTENT_PIPE_IDLE_SUSPEND;
                            if (stalled_reason.is_some() || idle_close)
                                && let Some(old) = linux_pipe.take()
                            {
                                old.close_cleanly().await;
                            }
                            if let Some(err_reason) = stalled_reason {
                                audio_end_ms.store(0, Ordering::Release);
                                let flushed = {
                                    let mut g = ring
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    g.flush_with_reason(sink_kind.as_str(), err_reason)
                                };
                                if completion.is_none() {
                                    completion = flushed;
                                }
                                in_flight.store(false, Ordering::Release);
                                drain_notify.notify_waiters();
                            }
                        }

                        if let Some(ev) = completion {
                            if ev.reason == "watchdog_drain" {
                                audio_end_ms.store(0, Ordering::Release);
                            }
                            emit_completion(&completion_cb, ev);
                            in_flight.store(false, Ordering::Release);
                            drain_notify.notify_waiters();
                        }
                    }
                    PlaybackSinkKind::MacOsAfplay | PlaybackSinkKind::WindowsSoundPlayer => {
                        // One-shot fallback only used if native cpal output device failed to open.
                        let (drained_pcm, report) = {
                            let mut g = ring
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if g.pcm_24k.is_empty() && !g.turn_finishing {
                                (Vec::new(), g.check_idle_watchdog(watchdog_dur, sink_kind.as_str()))
                            } else if g.turn_finishing || g.pcm_24k.len() >= FRAME_SAMPLES_24K * 10
                            {
                                let samples: Vec<i16> = g.pcm_24k.drain(..).collect();
                                let bytes = pcm16_to_le_bytes(&samples);
                                let rep = if g.turn_finishing && g.turn_bytes_written > 0 {
                                    Some(g.take_completion(sink_kind.as_str(), "drained"))
                                } else {
                                    None
                                };
                                (bytes, rep)
                            } else {
                                (Vec::new(), None)
                            }
                        };
                        if !drained_pcm.is_empty() {
                            if sink_kind == PlaybackSinkKind::MacOsAfplay {
                                let _ =
                                    play_wav_via_command(&drained_pcm, SAMPLE_RATE_24K, "afplay", &[])
                                        .await;
                            } else {
                                let _ = play_wav_windows(&drained_pcm, SAMPLE_RATE_24K).await;
                            }
                        }
                        if let Some(ev) = report {
                            if ev.reason == "watchdog_drain" {
                                audio_end_ms.store(0, Ordering::Release);
                            }
                            emit_completion(&completion_cb, ev);
                            in_flight.store(false, Ordering::Release);
                            drain_notify.notify_waiters();
                        }
                    }
                    PlaybackSinkKind::HeadlessNull => {
                        // Drain quickly in headless tests while still updating AEC reference ring
                        // and honoring the playback-idle watchdog for unclosed turns!
                        let completion = {
                            let mut g = ring
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let mut done = None;
                            while !g.pcm_24k.is_empty() || g.turn_finishing {
                                let (_, _, comp) =
                                    g.pull_frame_24k(FRAME_SAMPLES_24K, sink_kind.as_str());
                                if comp.is_some() {
                                    done = comp;
                                    break;
                                }
                                if g.pcm_24k.is_empty() {
                                    break;
                                }
                            }
                            done.or_else(|| g.check_idle_watchdog(watchdog_dur, sink_kind.as_str()))
                        };
                        if let Some(ev) = completion {
                            if ev.reason == "watchdog_drain" {
                                audio_end_ms.store(0, Ordering::Release);
                            }
                            emit_completion(&completion_cb, ev);
                            in_flight.store(false, Ordering::Release);
                            drain_notify.notify_waiters();
                        }
                    }
                }
            }
        }
    }

    if let Some(pipe) = linux_pipe.take() {
        pipe.close_cleanly().await;
    }
    #[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
    if let Some(cpal) = cpal_handle.take() {
        cpal.shutdown();
    }
    in_flight.store(false, Ordering::Release);
    drain_notify.notify_waiters();
}

#[allow(clippy::too_many_arguments)]
fn ensure_persistent_sink_open(
    sink_kind: &PlaybackSinkKind,
    target_sink: Option<&str>,
    linux_pipe: &mut Option<PersistentLinuxPipe>,
    #[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
    cpal_handle: &mut Option<PersistentCpalHandle>,
    ring: &Arc<StdMutex<PlaybackRingState>>,
    in_flight: &Arc<AtomicBool>,
    drain_notify: &Arc<Notify>,
    completion_cb: &Arc<StdMutex<Option<PlaybackCompletionCallback>>>,
    stream_open_cb: &Arc<StdMutex<Option<StreamOpenCallback>>>,
    spawn_counter: &Arc<AtomicU64>,
) {
    match sink_kind {
        PlaybackSinkKind::PipeWireCat
        | PlaybackSinkKind::PulseAudioPlay
        | PlaybackSinkKind::AlsaAplay => {
            if linux_pipe.is_none()
                && let Some(pipe) =
                    spawn_persistent_linux_pipe(sink_kind, SAMPLE_RATE_24K, target_sink)
            {
                spawn_counter.fetch_add(1, Ordering::AcqRel);
                *linux_pipe = Some(pipe);
                if let Some(f) = stream_open_cb
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
                {
                    f(sink_kind.as_str(), SAMPLE_RATE_24K, target_sink);
                }
            }
        }
        PlaybackSinkKind::NativeCpal => {
            #[cfg(any(feature = "native-audio", target_os = "macos", target_os = "windows"))]
            if cpal_handle.is_none() {
                match PersistentCpalHandle::spawn(
                    Arc::clone(ring),
                    Arc::clone(in_flight),
                    Arc::clone(drain_notify),
                    Arc::clone(completion_cb),
                ) {
                    Ok(h) => {
                        spawn_counter.fetch_add(1, Ordering::AcqRel);
                        *cpal_handle = Some(h);
                        if let Some(f) = stream_open_cb
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone()
                        {
                            f(sink_kind.as_str(), SAMPLE_RATE_24K, None);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "cpal persistent playback unavailable");
                    }
                }
            }
            #[cfg(not(any(feature = "native-audio", target_os = "macos", target_os = "windows")))]
            {
                let _ = (
                    ring,
                    in_flight,
                    drain_notify,
                    completion_cb,
                    stream_open_cb,
                    spawn_counter,
                );
            }
        }
        _ => {
            let _ = (
                ring,
                in_flight,
                drain_notify,
                completion_cb,
                stream_open_cb,
                spawn_counter,
            );
        }
    }
}

fn spawn_persistent_linux_pipe(
    sink_kind: &PlaybackSinkKind,
    sample_rate: u32,
    target_sink: Option<&str>,
) -> Option<PersistentLinuxPipe> {
    let rate_str = sample_rate.to_string();
    let safe_target = target_sink
        .map(str::trim)
        .filter(|s| crate::pipewire_aec::is_safe_pipewire_node_name(s));
    let mut cmd = match sink_kind {
        PlaybackSinkKind::PipeWireCat => {
            let mut c = Command::new("pw-cat");
            c.args([
                "--playback",
                "--raw",
                "--format",
                "s16",
                "--rate",
                &rate_str,
                "--channels",
                "1",
                "--latency",
                "20ms",
            ]);
            if let Some(target) = safe_target {
                c.args(["--target", target]);
            }
            c.arg("-");
            c
        }
        PlaybackSinkKind::PulseAudioPlay => {
            let mut c = Command::new("paplay");
            c.args([
                "--raw",
                "--format=s16le",
                &format!("--rate={rate_str}"),
                "--channels=1",
                "--latency-msec=20",
            ]);
            if let Some(target) = safe_target {
                c.arg(format!("--device={target}"));
            }
            c
        }
        PlaybackSinkKind::AlsaAplay => {
            let mut c = Command::new("aplay");
            c.args([
                "-q", "-f", "S16_LE", "-r", &rate_str, "-c", "1", "-t", "raw", "-",
            ]);
            c
        }
        _ => return None,
    };

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let stdin = child.stdin.take()?;
    Some(PersistentLinuxPipe {
        child,
        stdin,
        last_active: Instant::now(),
    })
}

async fn play_wav_via_command(
    pcm16_le: &[u8],
    sample_rate: u32,
    program: &str,
    extra_args: &[&str],
) -> Result<(), AudioError> {
    let pcm16 = le_bytes_to_pcm16(pcm16_le)?;
    let samples = pcm16_to_f32(&pcm16);
    let wav = encode_wav_pcm16_mono(&samples, sample_rate);
    let tmp = std::env::temp_dir().join(format!("symbiosis-tts-{}.wav", uuid::Uuid::new_v4()));
    tokio::fs::write(&tmp, wav)
        .await
        .map_err(|e| AudioError::DeviceUnavailable(format!("failed writing temp wav: {e}")))?;

    let mut cmd = Command::new(program);
    cmd.args(extra_args)
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let _ = tokio::time::timeout(Duration::from_secs(12), cmd.status()).await;
    let _ = tokio::fs::remove_file(&tmp).await;
    Ok(())
}

async fn play_wav_windows(pcm16_le: &[u8], sample_rate: u32) -> Result<(), AudioError> {
    let pcm16 = le_bytes_to_pcm16(pcm16_le)?;
    let samples = pcm16_to_f32(&pcm16);
    let wav = encode_wav_pcm16_mono(&samples, sample_rate);
    let tmp = std::env::temp_dir().join(format!("symbiosis-tts-{}.wav", uuid::Uuid::new_v4()));
    tokio::fs::write(&tmp, wav)
        .await
        .map_err(|e| AudioError::DeviceUnavailable(format!("failed writing temp wav: {e}")))?;

    let escaped = tmp.display().to_string().replace('\'', "''");
    let script = format!("(New-Object Media.SoundPlayer '{escaped}').PlaySync()");
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let _ = tokio::time::timeout(Duration::from_secs(12), cmd.status()).await;
    let _ = tokio::fs::remove_file(&tmp).await;
    Ok(())
}

/// Synthesizes concise spoken feedback via Gemini TTS (`models/gemini-2.5-flash-preview-tts`),
/// returning raw mono `PCM16LE` bytes and sample rate (`24_000 Hz`).
///
/// Security invariant: sends the API key strictly in the `x-goog-api-key` HTTP header and
/// NEVER logs or includes the key in any URL or error message.
pub async fn synthesize_gemini_tts_pcm16(
    api_key: &str,
    text: &str,
    voice_name: Option<&str>,
) -> Result<(Vec<u8>, u32), AudioError> {
    let trimmed_text = text.trim();
    if trimmed_text.is_empty() {
        return Err(AudioError::InvalidConfig("TTS text is empty".to_owned()));
    }
    let trimmed_key = api_key.trim();
    if trimmed_key.is_empty() {
        return Err(AudioError::InvalidConfig(
            "Gemini API key missing for TTS".to_owned(),
        ));
    }

    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{DEFAULT_GEMINI_TTS_MODEL}:generateContent"
    );
    let voice = voice_name.unwrap_or("Kore");
    let body = json!({
        "contents": [{ "parts": [{ "text": trimmed_text }] }],
        "generationConfig": {
            "responseModalities": ["AUDIO"],
            "speechConfig": {
                "voiceConfig": {
                    "prebuiltVoiceConfig": { "voiceName": voice }
                }
            }
        }
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| AudioError::Realtime(format!("TTS HTTP client init failed: {e}")))?;

    let resp = client
        .post(&url)
        .header("x-goog-api-key", trimmed_key)
        .json(&body)
        .send()
        .await
        .map_err(|e| AudioError::Realtime(format!("Gemini TTS request failed: {e}")))?;

    if !resp.status().is_success() {
        let code = resp.status();
        return Err(AudioError::Realtime(format!(
            "Gemini TTS HTTP error {code}"
        )));
    }

    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AudioError::Realtime(format!("Gemini TTS JSON decode failed: {e}")))?;

    let inline = val
        .get("candidates")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(serde_json::Value::as_array)
        .and_then(|parts| parts.iter().find_map(|p| p.get("inlineData")))
        .ok_or_else(|| {
            AudioError::Realtime("Gemini TTS response missing inlineData audio".to_owned())
        })?;

    let b64 = inline
        .get("data")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AudioError::Realtime("Gemini TTS missing base64 data".to_owned()))?;
    let pcm16_le = BASE64_STANDARD
        .decode(b64)
        .map_err(|e| AudioError::Realtime(format!("Gemini TTS base64 decode failed: {e}")))?;
    let sample_rate = inline
        .get("mimeType")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_rate_from_mime)
        .unwrap_or(SAMPLE_RATE_24K);

    Ok((pcm16_le, sample_rate))
}

/// Speaks a concise confirmation or status reply to the user through `speaker`:
/// 1. Uses Gemini TTS (`24 kHz` `PCM16LE`) when a Gemini API key is configured.
/// 2. Falls back cleanly to native OS TTS (`spd-say` / `espeak-ng` / `espeak` on Linux,
///    `say` on macOS) if installed.
/// 3. Falls back to a gentle earcon chime if offline and no OS TTS binary is installed.
pub async fn speak_text_reply(speaker: &AudioSpeaker, gemini_api_key: Option<&str>, text: &str) {
    let clean = sanitize_tts_text(text);
    if speaker.is_muted() || clean.is_empty() {
        return;
    }

    if let Some(key) = gemini_api_key.map(str::trim).filter(|k| !k.is_empty()) {
        match synthesize_gemini_tts_pcm16(key, &clean, None).await {
            Ok((pcm, sr)) if !pcm.is_empty() => {
                speaker.play_pcm16(pcm, sr);
                speaker.finish_turn();
                return;
            }
            Err(err) => {
                tracing::debug!(error = %err, "Gemini TTS unavailable; falling back to OS TTS / earcon");
            }
            Ok(_) => {}
        }
    }

    if try_os_tts_speak(speaker, &clean).await {
        return;
    }

    speaker.play_earcon(EarconKind::CommandHeard);
    speaker.finish_turn();
}

#[allow(clippy::unused_async)]
async fn try_os_tts_speak(speaker: &AudioSpeaker, text: &str) -> bool {
    let est_ms = (text.len() as u64).saturating_mul(75).clamp(600, 4_000);

    #[cfg(target_os = "linux")]
    {
        for (prog, args) in [
            ("spd-say", vec!["-w", text]),
            ("espeak-ng", vec![text]),
            ("espeak", vec![text]),
        ] {
            if find_exec(prog).is_some() {
                speaker.mark_speaking_for_ms(est_ms);
                let res = Command::new(prog)
                    .args(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .status()
                    .await;
                if res.is_ok_and(|s| s.success()) {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        if find_exec("say").is_some() {
            speaker.mark_speaking_for_ms(est_ms);
            let res = Command::new("say")
                .arg(text)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status()
                .await;
            return res.is_ok_and(|s| s.success());
        }
        false
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (speaker, text, est_ms);
        false
    }
}

fn sanitize_tts_text(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).take(200).collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_rate_from_mime(mime: &str) -> Option<u32> {
    for part in mime.split(';') {
        if let Some(rate) = part.trim().strip_prefix("rate=")
            && let Ok(hz) = rate.trim().parse::<u32>()
            && (8_000..=48_000).contains(&hz)
        {
            return Some(hz);
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn find_exec(name: &str) -> Option<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_non_empty_pcm16_earcons_with_valid_duration() {
        for kind in [
            EarconKind::ListenStart,
            EarconKind::CommandHeard,
            EarconKind::EmergencyStop,
        ] {
            let pcm = synthesize_earcon_pcm16(kind, SAMPLE_RATE_24K);
            assert!(pcm.len() > 1_000, "{kind:?} earcon must have audio bytes");
            assert_eq!(pcm.len() % 2, 0, "PCM16LE must be even byte length");
            let dur = pcm16_duration_ms(pcm.len(), SAMPLE_RATE_24K);
            assert!((60..=350).contains(&dur), "unexpected duration {dur} ms");
            let samples = le_bytes_to_pcm16(&pcm).expect("valid pcm16");
            let peak = samples.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
            assert!(peak > 1_000 && peak < 20_000, "earcon peak={peak}");
        }
    }

    #[test]
    fn downsamples_24k_i16_to_exact_16k_f32_aec_reference_frame() {
        let samples_24k: Vec<i16> = (0..FRAME_SAMPLES_24K)
            .map(|i| if i % 2 == 0 { 8_192 } else { -8_192 })
            .collect();
        let ref_16k = downsample_24k_i16_to_16k_f32(&samples_24k);
        assert_eq!(ref_16k.len(), FRAME_SAMPLES_16K);
        assert!(ref_16k.iter().all(|s| s.is_finite() && s.abs() <= 1.0));
    }

    #[tokio::test]
    async fn audio_speaker_tracks_self_hearing_window_and_clears_on_flush_or_mute() {
        let speaker = AudioSpeaker::spawn_null();
        assert!(!speaker.is_playback_active());

        speaker.play_pcm16(vec![0u8; 24_000], SAMPLE_RATE_24K);
        assert!(
            speaker.is_playback_active(),
            "playback window must be active for self-hearing suppression"
        );

        speaker.flush_and_stop();
        assert!(
            !speaker.is_playback_active(),
            "flush_and_stop must clear self-hearing suppression immediately"
        );

        speaker.set_muted(true);
        speaker.play_pcm16(vec![0u8; 24_000], SAMPLE_RATE_24K);
        assert!(
            !speaker.is_playback_active(),
            "muted speaker must not arm playback window"
        );
    }

    #[tokio::test]
    async fn persistent_speaker_drains_cleanly_with_zero_drain_stall_and_produces_aec_reference() {
        let silence = trailing_silence_pcm16(SAMPLE_RATE_24K, TRAILING_SILENCE_DRAIN_MS);
        assert_eq!(silence.len(), 14_400);
        assert!(silence.iter().all(|&b| b == 0));

        let speaker = AudioSpeaker::spawn_null();
        let completions: Arc<StdMutex<Vec<PlaybackCompletion>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let cb_list = Arc::clone(&completions);
        speaker.set_completion_listener(move |ev| {
            cb_list
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(ev);
        });

        // Stream two 250ms chunks with non-zero tone and signal end-of-turn.
        let chunk_a = synthesize_earcon_pcm16(EarconKind::ListenStart, SAMPLE_RATE_24K);
        let chunk_b = synthesize_earcon_pcm16(EarconKind::CommandHeard, SAMPLE_RATE_24K);
        let expected_bytes = chunk_a.len() + chunk_b.len();
        speaker.play_pcm16(chunk_a, SAMPLE_RATE_24K);
        speaker.play_pcm16(chunk_b, SAMPLE_RATE_24K);
        speaker.finish_turn();

        assert!(
            speaker.wait_drained(Duration::from_secs(2)).await,
            "speaker must drain cleanly after finish_turn"
        );
        let events = completions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].bytes_written, expected_bytes);
        assert_eq!(events[0].drain_duration_ms, 0);
        assert_eq!(events[0].reason, "drained");

        // Synchronized 16 kHz AEC render reference frames must have been recorded.
        let aec_ref = speaker
            .take_aec_reference_frame()
            .expect("persistent speaker must supply 16 kHz AEC reference frames");
        assert_eq!(aec_ref.len(), FRAME_SAMPLES_16K);
    }

    #[tokio::test]
    async fn playback_idle_watchdog_drains_unclosed_utterance_and_clears_playback_gate() {
        let speaker = AudioSpeaker::spawn_null();
        speaker.set_idle_watchdog_ms(140);

        let completions: Arc<StdMutex<Vec<PlaybackCompletion>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let cb_list = Arc::clone(&completions);
        speaker.set_completion_listener(move |ev| {
            cb_list
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(ev);
        });

        let started = Arc::new(AtomicU64::new(0));
        let started_cb = Arc::clone(&started);
        speaker.set_utterance_start_listener(move |_, _| {
            started_cb.fetch_add(1, Ordering::AcqRel);
        });

        // Push audio WITHOUT ever calling `finish_turn()` (simulates Gemini omitting turnComplete).
        let chime = synthesize_earcon_pcm16(EarconKind::CommandHeard, SAMPLE_RATE_24K);
        let expected_bytes = chime.len();
        speaker.play_pcm16(chime, SAMPLE_RATE_24K);

        assert!(
            speaker.wait_drained(Duration::from_secs(2)).await,
            "idle watchdog MUST automatically drain an unclosed utterance"
        );
        assert!(
            !speaker.is_playback_active(),
            "playback_active MUST be false after watchdog_drain so mic gate can never stay stuck"
        );
        assert_eq!(started.load(Ordering::Acquire), 1);

        let events = completions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].bytes_written, expected_bytes);
        assert_eq!(events[0].reason, "watchdog_drain");
    }

    #[tokio::test]
    async fn idle_watchdog_waits_after_last_render_and_silent_prefix_does_not_gate_mic() {
        // 1. A 2-byte zero-amplitude PCM prefix from Gemini Live must NOT needlessly keep
        //    `is_playback_active()` latched via `audio_end_ms` once popped!
        let speaker = AudioSpeaker::spawn_null();
        speaker.play_pcm16(vec![0u8, 0u8], SAMPLE_RATE_24K);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !speaker.is_playback_active(),
            "zero-amplitude 2-byte prefix must not latch playback_echo_guard for 400ms"
        );

        // 2. If audio was pushed 1.5s ago, yet the last audible sample rendered only 50ms ago,
        //    `check_idle_watchdog(1200ms)` MUST NOT prematurely fire `watchdog_drain`!
        let mut ring = PlaybackRingState::new();
        ring.turn_bytes_written = 87_842;
        ring.last_audio_pushed_at = Instant::now().checked_sub(Duration::from_millis(1_500));
        ring.last_nonzero_render_at = Instant::now().checked_sub(Duration::from_millis(50));
        assert!(
            ring.check_idle_watchdog(Duration::from_millis(1_200), "pw-cat")
                .is_none(),
            "watchdog must measure idle time after last rendered audio, not while buffered audio was playing"
        );

        // Once both push and render have been idle past `idle_watchdog`, watchdog fires cleanly.
        ring.last_nonzero_render_at = Instant::now().checked_sub(Duration::from_millis(1_250));
        let ev = ring
            .check_idle_watchdog(Duration::from_millis(1_200), "pw-cat")
            .expect("watchdog must fire once both push and render are idle");
        assert_eq!(ev.reason, "watchdog_drain");
    }
}
