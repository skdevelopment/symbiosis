//! Cross-platform native audio output playback, pure-Rust synthesized earcon chimes,
//! Gemini TTS (`24 kHz` `PCM16LE`), OS TTS fallback, and self-hearing echo suppression.
//!
//! Zero `unsafe` code: uses native OS audio sinks (`pw-cat --playback` / `paplay` / `aplay` on
//! Linux, `afplay` on macOS, PowerShell `SoundPlayer` on Windows) with gapless streaming for
//! continuous `24 kHz` Gemini Live audio deltas and instant cancellation on barge-in / emergency
//! stop.

use std::f32::consts::PI;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;

use crate::AudioError;
use crate::capture::SAMPLE_RATE_24K;
use crate::resample::pcm16_to_le_bytes;
use crate::stt::encode_wav_pcm16_mono;

/// Default Gemini TTS model returning raw `24 kHz` mono `PCM16LE` directly over HTTPS.
pub const DEFAULT_GEMINI_TTS_MODEL: &str = "gemini-2.5-flash-preview-tts";

/// Default room-echo tail (ms) kept active after speaker audio finishes so Symbiosis's
/// microphone does not re-ingest its own trailing room reflections.
pub const DEFAULT_SELF_HEAR_TAIL_MS: u64 = 350;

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
    FlushAndStop,
}

/// Asynchronous, cross-platform speaker output player with gapless streaming for `24 kHz`
/// Gemini Live audio, pure-Rust earcon chimes, mute control, and self-hearing echo suppression.
#[derive(Clone)]
pub struct AudioSpeaker {
    tx: mpsc::Sender<SpeakerCommand>,
    muted: Arc<AtomicBool>,
    speaking_until_ms: Arc<AtomicU64>,
    sink_kind: PlaybackSinkKind,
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
        let (tx, rx) = mpsc::channel::<SpeakerCommand>(256);
        let muted = Arc::new(AtomicBool::new(false));
        let speaking_until_ms = Arc::new(AtomicU64::new(0));

        let worker_sink = sink_kind.clone();
        let worker_muted = Arc::clone(&muted);
        let worker_until = Arc::clone(&speaking_until_ms);

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                run_speaker_worker(worker_sink, worker_muted, worker_until, rx).await;
            });
        }

        Self {
            tx,
            muted,
            speaking_until_ms,
            sink_kind,
        }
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
        unix_now_ms() < self.speaking_until_ms.load(Ordering::Acquire)
    }

    /// Extends the self-hearing suppression window explicitly (e.g., during OS TTS playback).
    pub fn mark_speaking_for_ms(&self, duration_ms: u64) {
        let until = unix_now_ms()
            .saturating_add(duration_ms)
            .saturating_add(DEFAULT_SELF_HEAR_TAIL_MS);
        let mut current = self.speaking_until_ms.load(Ordering::Acquire);
        while until > current {
            match self.speaking_until_ms.compare_exchange_weak(
                current,
                until,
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
        let _ = self.tx.try_send(SpeakerCommand::PlayPcm16 {
            pcm16_le,
            sample_rate,
            suppress_mic: true,
        });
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
        let _ = self.tx.try_send(SpeakerCommand::PlayPcm16 {
            pcm16_le,
            sample_rate: SAMPLE_RATE_24K,
            suppress_mic: false,
        });
    }

    /// Immediately stops active speaker playback and clears the self-hearing suppression timer
    /// (called on barge-in interruption or emergency stop).
    pub fn flush_and_stop(&self) {
        self.speaking_until_ms.store(0, Ordering::Release);
        let _ = self.tx.try_send(SpeakerCommand::FlushAndStop);
    }
}

struct ActiveStreamPipe {
    sample_rate: u32,
    child: Child,
    stdin: ChildStdin,
}

impl ActiveStreamPipe {
    async fn close_gracefully(mut self) {
        drop(self.stdin);
        let _ = tokio::time::timeout(Duration::from_millis(400), self.child.wait()).await;
        let _ = self.child.start_kill();
    }

    async fn kill_immediately(mut self) {
        drop(self.stdin);
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_millis(150), self.child.wait()).await;
    }
}

async fn run_speaker_worker(
    sink_kind: PlaybackSinkKind,
    muted: Arc<AtomicBool>,
    speaking_until_ms: Arc<AtomicU64>,
    mut rx: mpsc::Receiver<SpeakerCommand>,
) {
    let mut active_pipe: Option<ActiveStreamPipe> = None;
    let idle_close = Duration::from_millis(450);

    loop {
        let next_cmd = if active_pipe.is_some() {
            if let Ok(cmd) = tokio::time::timeout(idle_close, rx.recv()).await {
                cmd
            } else {
                if let Some(pipe) = active_pipe.take() {
                    pipe.close_gracefully().await;
                }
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
                speaking_until_ms.store(0, Ordering::Release);
                if let Some(pipe) = active_pipe.take() {
                    pipe.kill_immediately().await;
                }
                // Drain queued stale audio frames.
                while rx.try_recv().is_ok() {}
            }
            SpeakerCommand::PlayPcm16 {
                pcm16_le,
                sample_rate,
                suppress_mic,
            } => {
                if muted.load(Ordering::Acquire) || pcm16_le.is_empty() {
                    continue;
                }
                if suppress_mic {
                    let dur = pcm16_duration_ms(pcm16_le.len(), sample_rate);
                    let until = unix_now_ms()
                        .saturating_add(dur)
                        .saturating_add(DEFAULT_SELF_HEAR_TAIL_MS);
                    let current = speaking_until_ms.load(Ordering::Acquire);
                    if until > current {
                        speaking_until_ms.store(until, Ordering::Release);
                    }
                }

                match sink_kind {
                    PlaybackSinkKind::PipeWireCat
                    | PlaybackSinkKind::PulseAudioPlay
                    | PlaybackSinkKind::AlsaAplay => {
                        let needs_respawn = active_pipe
                            .as_ref()
                            .is_none_or(|p| p.sample_rate != sample_rate);
                        if needs_respawn {
                            if let Some(old) = active_pipe.take() {
                                old.close_gracefully().await;
                            }
                            active_pipe = spawn_linux_stream_pipe(&sink_kind, sample_rate);
                        }
                        if let Some(pipe) = active_pipe.as_mut()
                            && pipe.stdin.write_all(&pcm16_le).await.is_err()
                            && let Some(dead) = active_pipe.take()
                        {
                            dead.kill_immediately().await;
                        }
                    }
                    PlaybackSinkKind::MacOsAfplay => {
                        let _ = play_wav_via_command(&pcm16_le, sample_rate, "afplay", &[]).await;
                    }
                    PlaybackSinkKind::WindowsSoundPlayer => {
                        let _ = play_wav_windows(&pcm16_le, sample_rate).await;
                    }
                    PlaybackSinkKind::HeadlessNull => {}
                }
            }
        }
    }

    if let Some(pipe) = active_pipe.take() {
        pipe.kill_immediately().await;
    }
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
        sample_rate,
        child,
        stdin,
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
}
