//! Cross-platform native audio output playback, pure-Rust synthesized earcon chimes,
//! Gemini TTS (`24 kHz` `PCM16LE`), OS TTS fallback, and self-hearing echo suppression.
//!
//! Zero `unsafe` code: uses native OS audio sinks (`pw-cat --playback` / `paplay` / `aplay` on
//! Linux, `afplay` on macOS, PowerShell `SoundPlayer` on Windows) with gapless streaming for
//! continuous `24 kHz` Gemini Live audio deltas and instant cancellation on barge-in / emergency
//! stop.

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
use crate::capture::SAMPLE_RATE_24K;
use crate::resample::pcm16_to_le_bytes;
use crate::stt::encode_wav_pcm16_mono;

/// Default Gemini TTS model returning raw `24 kHz` mono `PCM16LE` directly over HTTPS.
pub const DEFAULT_GEMINI_TTS_MODEL: &str = "gemini-2.5-flash-preview-tts";

/// Default room-echo tail (ms) kept active after audible speaker bytes finish so Symbiosis's
/// microphone does not re-ingest its own trailing room reflections while reopening immediately
/// when the user speaks right after a reply (never waiting for `pw-cat` silent drain teardown).
pub const DEFAULT_SELF_HEAR_TAIL_MS: u64 = 120;

/// Trailing zero-amplitude silence (ms) written to `PipeWire` / `PulseAudio` / ALSA before closing
/// `stdin` so the OS audio sink ring buffer fully drains the final syllables without clipping.
pub const TRAILING_SILENCE_DRAIN_MS: u32 = 300;

/// Synthesizes `duration_ms` of zero-amplitude mono `PCM16LE` silence at `sample_rate` Hz.
///
/// Used before closing `pw-cat` / `paplay` / `aplay` `stdin` so PipeWire/ALSA finishes draining
/// the final 150–300 ms of speech instead of tearing down the sink mid-word.
pub fn trailing_silence_pcm16(sample_rate: u32, duration_ms: u32) -> Vec<u8> {
    let sr = u64::from(sample_rate.clamp(8_000, 48_000));
    let samples = (sr.saturating_mul(u64::from(duration_ms))) / 1_000;
    vec![0u8; (samples as usize).saturating_mul(2)]
}

/// Structured completion telemetry emitted when an audio playback stream finishes draining
/// or is explicitly interrupted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybackCompletion {
    pub sink: String,
    pub sample_rate: u32,
    pub bytes_written: usize,
    pub audio_duration_ms: u64,
    pub drain_duration_ms: u64,
    /// `"drained"` for clean EOF drain, `"interrupted"` for barge-in/emergency-stop/mute,
    /// or `"write_error"` if the audio sink pipe closed unexpectedly.
    pub reason: String,
}

type PlaybackCompletionCallback = Arc<dyn Fn(PlaybackCompletion) + Send + Sync>;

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
        // Blend fundamental + gentle 2nd harmonic for a warm marimba-like glass chime.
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

/// Concrete subprocess audio playback sink resolved for the current OS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybackSinkKind {
    PipeWireCat,
    PulseAudioPlay,
    AlsaAplay,
    MacOsAfplay,
    WindowsSoundPlayer,
    HeadlessNull,
}

impl PlaybackSinkKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PipeWireCat => "pw-cat",
            Self::PulseAudioPlay => "paplay",
            Self::AlsaAplay => "aplay",
            Self::MacOsAfplay => "afplay",
            Self::WindowsSoundPlayer => "windows_soundplayer",
            Self::HeadlessNull => "null",
        }
    }

    /// Resolves the best available zero-C-dep audio output sink on this host.
    pub fn resolve_host() -> Self {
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

enum SpeakerCommand {
    PlayPcm16 {
        pcm16_le: Vec<u8>,
        sample_rate: u32,
        suppress_mic: bool,
    },
    /// Signals end of an assistant spoken turn: flushes stdin, appends trailing silence,
    /// closes stdin cleanly, and waits for PipeWire/OS sink to drain completely (never kills early).
    FinishTurn,
    FlushAndStop,
}

/// Asynchronous, cross-platform speaker output player with gapless streaming for `24 kHz`
/// Gemini Live audio, pure-Rust earcon chimes, mute control, and self-hearing echo suppression.
#[derive(Clone)]
pub struct AudioSpeaker {
    tx: mpsc::Sender<SpeakerCommand>,
    muted: Arc<AtomicBool>,
    audio_end_ms: Arc<AtomicU64>,
    sink_kind: PlaybackSinkKind,
    drain_notify: Arc<Notify>,
    in_flight: Arc<AtomicBool>,
    completion_cb: Arc<StdMutex<Option<PlaybackCompletionCallback>>>,
}

impl std::fmt::Debug for AudioSpeaker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AudioSpeaker")
            .field("sink", &self.sink_kind)
            .field("muted", &self.is_muted())
            .field("playback_active", &self.is_playback_active())
            .finish_non_exhaustive()
    }
}

impl AudioSpeaker {
    /// Spawns a live host [`AudioSpeaker`] using the best available OS playback sink.
    pub fn spawn_host() -> Self {
        Self::spawn_with_sink(PlaybackSinkKind::resolve_host())
    }

    /// Spawns a silent headless [`AudioSpeaker`] (useful for deterministic unit tests).
    pub fn spawn_null() -> Self {
        Self::spawn_with_sink(PlaybackSinkKind::HeadlessNull)
    }

    /// Spawns an [`AudioSpeaker`] targeting an explicit [`PlaybackSinkKind`].
    pub fn spawn_with_sink(sink_kind: PlaybackSinkKind) -> Self {
        let (tx, rx) = mpsc::channel::<SpeakerCommand>(512);
        let muted = Arc::new(AtomicBool::new(false));
        let audio_end_ms = Arc::new(AtomicU64::new(0));
        let drain_notify = Arc::new(Notify::new());
        let in_flight = Arc::new(AtomicBool::new(false));
        let completion_cb: Arc<StdMutex<Option<PlaybackCompletionCallback>>> =
            Arc::new(StdMutex::new(None));

        let worker_sink = sink_kind.clone();
        let worker_muted = Arc::clone(&muted);
        let worker_end = Arc::clone(&audio_end_ms);
        let worker_notify = Arc::clone(&drain_notify);
        let worker_in_flight = Arc::clone(&in_flight);
        let worker_cb = Arc::clone(&completion_cb);

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                run_speaker_worker(
                    worker_sink,
                    worker_muted,
                    worker_end,
                    worker_notify,
                    worker_in_flight,
                    worker_cb,
                    rx,
                )
                .await;
            });
        }

        Self {
            tx,
            muted,
            audio_end_ms,
            sink_kind,
            drain_notify,
            in_flight,
            completion_cb,
        }
    }

    /// Registers a completion callback invoked whenever a playback stream finishes draining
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

    /// Returns `true` while speaker output (plus echo tail) is active so the microphone
    /// capture loop can suppress self-hearing feedback loops.
    pub fn is_playback_active(&self) -> bool {
        let end = self.audio_end_ms.load(Ordering::Acquire);
        end > 0 && unix_now_ms() < end.saturating_add(DEFAULT_SELF_HEAR_TAIL_MS)
    }

    /// Accumulates `duration_ms` onto the self-hearing suppression window cleanly so rapid
    /// streamed chunks do not overwrite each other's tail duration.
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
    /// for gapless playback, automatically arming self-hearing suppression for its duration.
    pub fn play_pcm16(&self, pcm16_le: Vec<u8>, sample_rate: u32) {
        if self.is_muted() || pcm16_le.is_empty() {
            return;
        }
        let dur = pcm16_duration_ms(pcm16_le.len(), sample_rate);
        self.mark_speaking_for_ms(dur);
        self.in_flight.store(true, Ordering::Release);
        let _ = self.tx.try_send(SpeakerCommand::PlayPcm16 {
            pcm16_le,
            sample_rate,
            suppress_mic: true,
        });
    }

    /// Signals that the current spoken turn has sent its final audio chunk.
    ///
    /// Never kills the sink early: appends [`TRAILING_SILENCE_DRAIN_MS`] of zero-amplitude
    /// PCM16 silence, flushes `stdin`, closes EOF cleanly, and waits for `PipeWire` / OS audio
    /// buffers to drain to completion.
    pub fn finish_turn(&self) {
        if self.is_muted() {
            return;
        }
        let _ = self.tx.try_send(SpeakerCommand::FinishTurn);
    }

    /// Plays a short pure-Rust synthesized earcon chime without muting ongoing mic listening
    /// longer than the tiny chime duration.
    pub fn play_earcon(&self, kind: EarconKind) {
        if self.is_muted() {
            return;
        }
        let pcm16_le = synthesize_earcon_pcm16(kind, SAMPLE_RATE_24K);
        let dur = pcm16_duration_ms(pcm16_le.len(), SAMPLE_RATE_24K);
        self.mark_speaking_for_ms(dur);
        self.in_flight.store(true, Ordering::Release);
        let _ = self.tx.try_send(SpeakerCommand::PlayPcm16 {
            pcm16_le,
            sample_rate: SAMPLE_RATE_24K,
            suppress_mic: false,
        });
    }

    /// Immediately stops active speaker playback and clears the self-hearing suppression timer
    /// (called ONLY on barge-in interruption, mute, or emergency stop — NEVER on `turnComplete`).
    pub fn flush_and_stop(&self) {
        self.audio_end_ms.store(0, Ordering::Release);
        let _ = self.tx.try_send(SpeakerCommand::FlushAndStop);
    }

    /// Waits up to `timeout` for the active speaker stream to finish draining cleanly.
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

struct ActiveStreamPipe {
    sink_label: String,
    sample_rate: u32,
    child: Child,
    stdin: ChildStdin,
    bytes_written: usize,
    total_audio_ms: u64,
    estimated_end_at: Instant,
}

impl ActiveStreamPipe {
    fn record_chunk(&mut self, byte_len: usize) {
        let dur_ms = pcm16_duration_ms(byte_len, self.sample_rate);
        self.bytes_written = self.bytes_written.saturating_add(byte_len);
        self.total_audio_ms = self.total_audio_ms.saturating_add(dur_ms);
        let now = Instant::now();
        let base = if self.estimated_end_at > now {
            self.estimated_end_at
        } else {
            now
        };
        self.estimated_end_at = base + Duration::from_millis(dur_ms);
    }

    /// Writes `TRAILING_SILENCE_DRAIN_MS` of zero-amplitude PCM16 silence, flushes and closes
    /// `stdin` cleanly, and waits for `PipeWire` / `PulseAudio` / ALSA to drain its output ring
    /// buffer completely without truncating the spoken tail.
    async fn close_gracefully(mut self) -> PlaybackCompletion {
        let drain_start = Instant::now();
        let silence = trailing_silence_pcm16(self.sample_rate, TRAILING_SILENCE_DRAIN_MS);
        let _ = self.stdin.write_all(&silence).await;
        let _ = self.stdin.flush().await;
        drop(self.stdin);

        let remaining = self
            .estimated_end_at
            .saturating_duration_since(Instant::now());
        // Wait for remaining queued audio + trailing silence + generous 2.5s OS drain slack.
        let drain_timeout = (remaining
            + Duration::from_millis(u64::from(TRAILING_SILENCE_DRAIN_MS) + 2_500))
        .clamp(Duration::from_secs(3), Duration::from_secs(30));

        let reason = if tokio::time::timeout(drain_timeout, self.child.wait())
            .await
            .is_ok()
        {
            "drained"
        } else {
            let _ = self.child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(250), self.child.wait()).await;
            "drain_timeout"
        };

        PlaybackCompletion {
            sink: self.sink_label,
            sample_rate: self.sample_rate,
            bytes_written: self.bytes_written,
            audio_duration_ms: self.total_audio_ms,
            drain_duration_ms: u64::try_from(drain_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            reason: reason.to_owned(),
        }
    }

    async fn kill_immediately(mut self, reason: &str) -> PlaybackCompletion {
        let drain_start = Instant::now();
        drop(self.stdin);
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(200), self.child.wait()).await;
        PlaybackCompletion {
            sink: self.sink_label,
            sample_rate: self.sample_rate,
            bytes_written: self.bytes_written,
            audio_duration_ms: self.total_audio_ms,
            drain_duration_ms: u64::try_from(drain_start.elapsed().as_millis()).unwrap_or(u64::MAX),
            reason: reason.to_owned(),
        }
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

#[allow(clippy::too_many_lines)]
async fn run_speaker_worker(
    sink_kind: PlaybackSinkKind,
    muted: Arc<AtomicBool>,
    audio_end_ms: Arc<AtomicU64>,
    drain_notify: Arc<Notify>,
    in_flight: Arc<AtomicBool>,
    completion_cb: Arc<StdMutex<Option<PlaybackCompletionCallback>>>,
    mut rx: mpsc::Receiver<SpeakerCommand>,
) {
    let mut active_pipe: Option<ActiveStreamPipe> = None;
    let mut null_bytes: usize = 0;
    let mut null_audio_ms: u64 = 0;
    let mut null_sample_rate: u32 = SAMPLE_RATE_24K;

    loop {
        let next_cmd = if let Some(ref pipe) = active_pipe {
            // Never trigger idle close while queued audio is still playing out of PipeWire!
            // Wait until estimated playback end + 600 ms of idle silence before closing gracefully.
            let remaining = pipe
                .estimated_end_at
                .saturating_duration_since(Instant::now());
            let idle_deadline = remaining + Duration::from_millis(600);
            if let Ok(cmd) = tokio::time::timeout(idle_deadline, rx.recv()).await {
                cmd
            } else {
                if let Some(pipe) = active_pipe.take() {
                    let report = pipe.close_gracefully().await;
                    emit_completion(&completion_cb, report);
                }
                in_flight.store(false, Ordering::Release);
                drain_notify.notify_waiters();
                continue;
            }
        } else {
            rx.recv().await
        };

        let Some(cmd) = next_cmd else {
            break;
        };

        match cmd {
            SpeakerCommand::FlushAndStop => {
                audio_end_ms.store(0, Ordering::Release);
                if let Some(pipe) = active_pipe.take() {
                    let report = pipe.kill_immediately("interrupted").await;
                    emit_completion(&completion_cb, report);
                } else if null_bytes > 0 {
                    emit_completion(
                        &completion_cb,
                        PlaybackCompletion {
                            sink: sink_kind.as_str().to_owned(),
                            sample_rate: null_sample_rate,
                            bytes_written: std::mem::take(&mut null_bytes),
                            audio_duration_ms: std::mem::take(&mut null_audio_ms),
                            drain_duration_ms: 0,
                            reason: "interrupted".to_owned(),
                        },
                    );
                }
                // Drain queued stale audio frames.
                while rx.try_recv().is_ok() {}
                in_flight.store(false, Ordering::Release);
                drain_notify.notify_waiters();
            }
            SpeakerCommand::FinishTurn => {
                if let Some(pipe) = active_pipe.take() {
                    let report = pipe.close_gracefully().await;
                    emit_completion(&completion_cb, report);
                } else if null_bytes > 0 {
                    emit_completion(
                        &completion_cb,
                        PlaybackCompletion {
                            sink: sink_kind.as_str().to_owned(),
                            sample_rate: null_sample_rate,
                            bytes_written: std::mem::take(&mut null_bytes),
                            audio_duration_ms: std::mem::take(&mut null_audio_ms),
                            drain_duration_ms: 0,
                            reason: "drained".to_owned(),
                        },
                    );
                }
                in_flight.store(false, Ordering::Release);
                drain_notify.notify_waiters();
            }
            SpeakerCommand::PlayPcm16 {
                pcm16_le,
                sample_rate,
                suppress_mic,
            } => {
                if muted.load(Ordering::Acquire) || pcm16_le.is_empty() {
                    if active_pipe.is_none() {
                        in_flight.store(false, Ordering::Release);
                        drain_notify.notify_waiters();
                    }
                    continue;
                }
                let _ = suppress_mic;
                let dur = pcm16_duration_ms(pcm16_le.len(), sample_rate);

                match sink_kind {
                    PlaybackSinkKind::PipeWireCat
                    | PlaybackSinkKind::PulseAudioPlay
                    | PlaybackSinkKind::AlsaAplay => {
                        let needs_respawn = active_pipe
                            .as_ref()
                            .is_none_or(|p| p.sample_rate != sample_rate);
                        if needs_respawn {
                            if let Some(old) = active_pipe.take() {
                                let report = old.close_gracefully().await;
                                emit_completion(&completion_cb, report);
                            }
                            active_pipe = spawn_linux_stream_pipe(&sink_kind, sample_rate);
                        }
                        if let Some(pipe) = active_pipe.as_mut() {
                            if pipe.stdin.write_all(&pcm16_le).await.is_err() {
                                if let Some(dead) = active_pipe.take() {
                                    let report = dead.kill_immediately("write_error").await;
                                    emit_completion(&completion_cb, report);
                                }
                                in_flight.store(false, Ordering::Release);
                                drain_notify.notify_waiters();
                            } else {
                                pipe.record_chunk(pcm16_le.len());
                            }
                        } else {
                            in_flight.store(false, Ordering::Release);
                            drain_notify.notify_waiters();
                        }
                    }
                    PlaybackSinkKind::MacOsAfplay => {
                        let start = Instant::now();
                        let mut padded = pcm16_le;
                        padded.extend_from_slice(&trailing_silence_pcm16(
                            sample_rate,
                            TRAILING_SILENCE_DRAIN_MS,
                        ));
                        let _ = play_wav_via_command(&padded, sample_rate, "afplay", &[]).await;
                        emit_completion(
                            &completion_cb,
                            PlaybackCompletion {
                                sink: sink_kind.as_str().to_owned(),
                                sample_rate,
                                bytes_written: padded.len(),
                                audio_duration_ms: dur,
                                drain_duration_ms: u64::try_from(start.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                reason: "drained".to_owned(),
                            },
                        );
                        in_flight.store(false, Ordering::Release);
                        drain_notify.notify_waiters();
                    }
                    PlaybackSinkKind::WindowsSoundPlayer => {
                        let start = Instant::now();
                        let mut padded = pcm16_le;
                        padded.extend_from_slice(&trailing_silence_pcm16(
                            sample_rate,
                            TRAILING_SILENCE_DRAIN_MS,
                        ));
                        let _ = play_wav_windows(&padded, sample_rate).await;
                        emit_completion(
                            &completion_cb,
                            PlaybackCompletion {
                                sink: sink_kind.as_str().to_owned(),
                                sample_rate,
                                bytes_written: padded.len(),
                                audio_duration_ms: dur,
                                drain_duration_ms: u64::try_from(start.elapsed().as_millis())
                                    .unwrap_or(u64::MAX),
                                reason: "drained".to_owned(),
                            },
                        );
                        in_flight.store(false, Ordering::Release);
                        drain_notify.notify_waiters();
                    }
                    PlaybackSinkKind::HeadlessNull => {
                        null_sample_rate = sample_rate;
                        null_bytes = null_bytes.saturating_add(pcm16_le.len());
                        null_audio_ms = null_audio_ms.saturating_add(dur);
                    }
                }
            }
        }
    }

    if let Some(pipe) = active_pipe.take() {
        let _ = pipe.kill_immediately("shutdown").await;
    }
    in_flight.store(false, Ordering::Release);
    drain_notify.notify_waiters();
}

fn spawn_linux_stream_pipe(
    sink_kind: &PlaybackSinkKind,
    sample_rate: u32,
) -> Option<ActiveStreamPipe> {
    let rate_str = sample_rate.to_string();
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
                "40ms",
                "-",
            ]);
            c
        }
        PlaybackSinkKind::PulseAudioPlay => {
            let mut c = Command::new("paplay");
            c.args([
                "--raw",
                "--format=s16le",
                &format!("--rate={rate_str}"),
                "--channels=1",
            ]);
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
    Some(ActiveStreamPipe {
        sink_label: sink_kind.as_str().to_owned(),
        sample_rate,
        child,
        stdin,
        bytes_written: 0,
        total_audio_ms: 0,
        estimated_end_at: Instant::now(),
    })
}

async fn play_wav_via_command(
    pcm16_le: &[u8],
    sample_rate: u32,
    program: &str,
    extra_args: &[&str],
) -> Result<(), AudioError> {
    let pcm16 = crate::resample::le_bytes_to_pcm16(pcm16_le)?;
    let samples = crate::resample::pcm16_to_f32(&pcm16);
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
    let pcm16 = crate::resample::le_bytes_to_pcm16(pcm16_le)?;
    let samples = crate::resample::pcm16_to_f32(&pcm16);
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
    // Estimate duration (~75 ms per char, bounded 600..4000 ms) so mic suppresses self-hearing.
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
            // Ensure samples are audible (non-zero) and do not clip.
            let samples = crate::resample::le_bytes_to_pcm16(&pcm).expect("valid pcm16");
            let peak = samples.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
            assert!(peak > 1_000 && peak < 20_000, "earcon peak={peak}");
        }
    }

    #[tokio::test]
    async fn audio_speaker_tracks_self_hearing_window_and_clears_on_flush_or_mute() {
        let speaker = AudioSpeaker::spawn_null();
        assert!(!speaker.is_playback_active());

        // 24000 Hz mono PCM16: 24000 bytes = 12000 samples = 500 ms audio (+ 350 ms echo tail).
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
    async fn trailing_silence_and_turn_complete_drain_cleanly_without_truncation() {
        // 300 ms at 24 kHz mono PCM16LE = 7200 samples = 14400 zero bytes.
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

        // Stream two 250ms chunks and signal end-of-turn (simulating Gemini Live turnComplete).
        speaker.play_pcm16(vec![1u8; 12_000], SAMPLE_RATE_24K);
        speaker.play_pcm16(vec![2u8; 12_000], SAMPLE_RATE_24K);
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
        assert_eq!(events[0].bytes_written, 24_000);
        assert_eq!(events[0].audio_duration_ms, 500);
        assert_eq!(events[0].reason, "drained");
    }
}
