//! Hybrid local STT engines:
//! - [`LoopbackWhisperStt`]: zero-SDK `reqwest` (`rustls-tls`) client for loopback
//!   `/v1/audio/transcriptions` with SSE streaming delta parsing, non-streaming JSON/text
//!   fallback, and dynamic `audio_ctx` sizing.
//! - [`SherpaWorkerStt`]: subprocess-isolated local `sherpa-onnx` worker manager
//!   (`Parakeet TDT v3`, `SenseVoice-Small`, `Moonshine v2`) with `SHA-256` model archive
//!   verification and `180 s` idle worker auto-termination to reclaim ~300 MB ONNX RAM.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use futures_util::StreamExt;
use reqwest::multipart::{Form, Part};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::capture::SAMPLE_RATE_16K;
use crate::resample::{f32_to_pcm16, pcm16_to_le_bytes};
use crate::speculative::WhisperArtefactFilter;
use crate::{AudioError, SttEngine, TranscriptChunk};

/// Default idle worker reclamation timeout (`180 s`) for [`SherpaWorkerStt`].
pub const DEFAULT_IDLE_RECLAIM_SECS: u64 = 180;

/// Encodes mono `f32` PCM samples into a standard `PCM16LE` WAV byte buffer.
pub fn encode_wav_pcm16_mono(samples: &[f32], sample_rate: u32) -> Vec<u8> {
    let pcm16 = f32_to_pcm16(samples);
    let data = pcm16_to_le_bytes(&pcm16);
    #[allow(clippy::cast_possible_truncation)]
    let data_len = data.len() as u32;
    let riff_len = 36_u32.saturating_add(data_len);
    let byte_rate = sample_rate.saturating_mul(2);

    let mut wav = Vec::with_capacity(44 + data.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_len.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16_u32.to_le_bytes()); // PCM chunk size
    wav.extend_from_slice(&1_u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1_u16.to_le_bytes()); // mono
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&2_u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16_u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(&data);
    wav
}

/// Computes a dynamic Whisper `audio_ctx` encoder context size for an audio duration in ms.
///
/// Full 30 s Whisper context is `1500` frames (`50 frames/sec`). Shrinking `audio_ctx` for short
/// voice commands (rounded up to a multiple of `64` with safety margin) cuts latency sharply.
pub fn compute_dynamic_audio_ctx(duration_ms: u32) -> u32 {
    let clamped_ms = duration_ms.clamp(200, 30_000);
    // 50 encoder frames per second + 1.0 s safety margin, rounded up to multiple of 64.
    let raw_frames = ((u64::from(clamped_ms) + 1_000) * 50) / 1_000;
    #[allow(clippy::cast_possible_truncation)]
    let rounded = (((raw_frames as u32).div_ceil(64)) * 64).clamp(128, 1_500);
    rounded
}

/// Configuration for [`LoopbackWhisperStt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopbackWhisperConfig {
    /// Loopback endpoint URL (default `http://127.0.0.1:8080/v1/audio/transcriptions`).
    pub endpoint_url: String,
    /// Model identifier sent in multipart form (`whisper-1` / `ggml-large-v3-turbo`).
    pub model: String,
    /// Input audio sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Optional ISO-639-1 language hint (e.g. `"en"`).
    pub language: Option<String>,
    /// Optional prompt hint for domain vocabulary.
    pub prompt: Option<String>,
    /// Request SSE streaming deltas when supported by the server (automatically falls back to JSON).
    pub prefer_streaming_sse: bool,
    /// Enable dynamic `audio_ctx` sizing based on utterance duration.
    pub dynamic_audio_ctx: bool,
    /// HTTP request timeout in milliseconds.
    pub timeout_ms: u64,
    /// Require the endpoint host to be a loopback address (`127.0.0.1`, `localhost`, `::1`).
    pub enforce_loopback: bool,
}

impl Default for LoopbackWhisperConfig {
    fn default() -> Self {
        Self {
            endpoint_url: "http://127.0.0.1:8080/v1/audio/transcriptions".to_owned(),
            model: "whisper-1".to_owned(),
            sample_rate: SAMPLE_RATE_16K,
            language: None,
            prompt: None,
            prefer_streaming_sse: true,
            dynamic_audio_ctx: true,
            timeout_ms: 15_000,
            enforce_loopback: true,
        }
    }
}

/// Zero-SDK `reqwest` (`rustls-tls`) STT client for local `whisper-server` / OpenAI-compatible
/// `/v1/audio/transcriptions` with streaming SSE deltas, non-streaming fallback, and dynamic
/// `audio_ctx` sizing.
#[derive(Debug, Clone)]
pub struct LoopbackWhisperStt {
    config: LoopbackWhisperConfig,
    client: reqwest::Client,
    artefact_filter: WhisperArtefactFilter,
    last_audio_ctx: Option<u32>,
    last_streamed_deltas: Vec<String>,
}

impl LoopbackWhisperStt {
    /// Creates a new loopback Whisper STT client after validating the endpoint URL.
    pub fn new(config: LoopbackWhisperConfig) -> Result<Self, AudioError> {
        let parsed = reqwest::Url::parse(&config.endpoint_url)
            .map_err(|e| AudioError::InvalidConfig(format!("invalid whisper endpoint URL: {e}")))?;

        if config.enforce_loopback && !is_loopback_host(parsed.host_str()) {
            return Err(AudioError::InvalidConfig(format!(
                "refusing non-loopback whisper endpoint: {}",
                config.endpoint_url
            )));
        }

        let mut client_builder =
            reqwest::Client::builder().timeout(Duration::from_millis(config.timeout_ms.max(500)));
        if is_loopback_host(parsed.host_str()) {
            client_builder = client_builder.no_proxy();
        }
        let client = client_builder
            .build()
            .map_err(|e| AudioError::Stt(format!("failed to build reqwest client: {e}")))?;

        Ok(Self {
            config,
            client,
            artefact_filter: WhisperArtefactFilter::new(),
            last_audio_ctx: None,
            last_streamed_deltas: Vec::new(),
        })
    }

    /// Returns the most recently computed dynamic `audio_ctx` value.
    pub const fn last_audio_ctx(&self) -> Option<u32> {
        self.last_audio_ctx
    }

    /// Returns the SSE delta segments received during the most recent streaming call.
    pub fn last_streamed_deltas(&self) -> &[String] {
        &self.last_streamed_deltas
    }

    /// Transcribes mono `f32` PCM audio, invoking `on_delta` for each SSE delta if streaming.
    pub async fn transcribe_with_deltas<F>(
        &mut self,
        pcm_audio: &[f32],
        mut on_delta: F,
    ) -> Result<Option<TranscriptChunk>, AudioError>
    where
        F: FnMut(&str) + Send,
    {
        if pcm_audio.is_empty() {
            return Ok(None);
        }
        self.last_streamed_deltas.clear();

        let duration_ms = {
            let sr = u64::from(self.config.sample_rate.max(1));
            #[allow(clippy::cast_possible_truncation)]
            let ms = ((pcm_audio.len() as u64) * 1000 / sr) as u32;
            ms.max(20)
        };

        let wav_bytes = encode_wav_pcm16_mono(pcm_audio, self.config.sample_rate);
        let file_part = Part::bytes(wav_bytes)
            .file_name("utterance.wav")
            .mime_str("audio/wav")
            .map_err(|e| AudioError::Stt(format!("multipart mime error: {e}")))?;

        let mut form = Form::new()
            .part("file", file_part)
            .text("model", self.config.model.clone())
            .text("response_format", "json");

        if let Some(ref lang) = self.config.language {
            form = form.text("language", lang.clone());
        }
        if let Some(ref prompt) = self.config.prompt {
            form = form.text("prompt", prompt.clone());
        }
        if self.config.dynamic_audio_ctx {
            let ctx = compute_dynamic_audio_ctx(duration_ms);
            self.last_audio_ctx = Some(ctx);
            form = form.text("audio_ctx", ctx.to_string());
        } else {
            self.last_audio_ctx = None;
        }
        if self.config.prefer_streaming_sse {
            form = form.text("stream", "true");
        }

        let response = self
            .client
            .post(&self.config.endpoint_url)
            .multipart(form)
            .send()
            .await
            .map_err(|e| AudioError::Stt(format!("whisper HTTP request failed: {e}")))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AudioError::Stt(format!(
                "whisper server returned {status}: {body}"
            )));
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        let raw_text = if content_type.contains("text/event-stream") {
            self.consume_sse_stream(response, &mut on_delta).await?
        } else {
            let body = response
                .text()
                .await
                .map_err(|e| AudioError::Stt(format!("failed reading whisper response: {e}")))?;
            parse_non_streaming_transcript(&body)
        };

        Ok(self
            .artefact_filter
            .clean(&raw_text)
            .map(|text| TranscriptChunk {
                text,
                speculative: false,
                pre_pause_lead_ms: 0,
            }))
    }

    async fn consume_sse_stream<F>(
        &mut self,
        response: reqwest::Response,
        on_delta: &mut F,
    ) -> Result<String, AudioError>
    where
        F: FnMut(&str) + Send,
    {
        const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;
        let mut stream = response.bytes_stream();
        // Buffer raw bytes until '\n' so multi-byte UTF-8 characters split across TCP chunks
        // never corrupt into U+FFFD.
        let mut raw_buf: Vec<u8> = Vec::new();
        let mut assembled = String::new();
        let mut final_override: Option<String> = None;

        while let Some(chunk_res) = stream.next().await {
            let bytes =
                chunk_res.map_err(|e| AudioError::Stt(format!("whisper SSE stream error: {e}")))?;
            if raw_buf.len().saturating_add(bytes.len()) > MAX_SSE_LINE_BYTES {
                return Err(AudioError::Stt(
                    "whisper SSE line exceeded 4 MiB limit".to_owned(),
                ));
            }
            raw_buf.extend_from_slice(&bytes);

            while let Some(newline_idx) = raw_buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = raw_buf.drain(..=newline_idx).collect();
                let line = String::from_utf8_lossy(&line_bytes).trim().to_owned();
                if let Some(payload) = line.strip_prefix("data:") {
                    let payload = payload.trim();
                    if payload.is_empty() || payload == "[DONE]" {
                        continue;
                    }
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(payload) {
                        if let Some(delta) = json.get("delta").and_then(serde_json::Value::as_str) {
                            assembled.push_str(delta);
                            self.last_streamed_deltas.push(delta.to_owned());
                            on_delta(delta);
                        } else if let Some(text_val) =
                            json.get("text").and_then(serde_json::Value::as_str)
                        {
                            final_override = Some(text_val.to_owned());
                        }
                    } else {
                        assembled.push_str(payload);
                        self.last_streamed_deltas.push(payload.to_owned());
                        on_delta(payload);
                    }
                }
            }
        }

        if !raw_buf.is_empty() {
            let line = String::from_utf8_lossy(&raw_buf).trim().to_owned();
            if let Some(payload) = line.strip_prefix("data:") {
                let payload = payload.trim();
                if !payload.is_empty() && payload != "[DONE]" {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(payload) {
                        if let Some(delta) = json.get("delta").and_then(serde_json::Value::as_str) {
                            assembled.push_str(delta);
                            self.last_streamed_deltas.push(delta.to_owned());
                            on_delta(delta);
                        } else if let Some(text_val) =
                            json.get("text").and_then(serde_json::Value::as_str)
                        {
                            final_override = Some(text_val.to_owned());
                        }
                    } else {
                        assembled.push_str(payload);
                        self.last_streamed_deltas.push(payload.to_owned());
                        on_delta(payload);
                    }
                }
            }
        }

        Ok(final_override.unwrap_or(assembled))
    }
}

#[async_trait]
impl SttEngine for LoopbackWhisperStt {
    async fn transcribe_chunk(
        &mut self,
        pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        self.transcribe_with_deltas(pcm_frame, |_| {}).await
    }

    async fn reclaim_if_idle(&mut self, _idle_ms: u64) -> bool {
        // Loopback HTTP server manages its own memory; client holds no heavy model weights.
        false
    }
}

fn parse_non_streaming_transcript(body: &str) -> String {
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(text) = json.get("text").and_then(serde_json::Value::as_str)
    {
        return text.to_owned();
    }
    body.trim().to_owned()
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(host, Some("127.0.0.1" | "localhost" | "::1" | "[::1]"))
}

/// Supported local `sherpa-onnx` speech recognition model families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SherpaModelKind {
    /// NVIDIA Parakeet TDT v3 (high-accuracy fast transducer).
    ParakeetTdtV3,
    /// `FunASR` SenseVoice-Small (ultra-fast multilingual + emotion/event tags).
    SenseVoiceSmall,
    /// Useful Sensors Moonshine v2 (compact streaming encoder-decoder).
    MoonshineV2,
}

impl SherpaModelKind {
    /// Returns the canonical CLI model profile identifier passed to the worker subprocess.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParakeetTdtV3 => "parakeet-tdt-v3",
            Self::SenseVoiceSmall => "sensevoice-small",
            Self::MoonshineV2 => "moonshine-v2",
        }
    }
}

/// Model archive specification with mandatory `SHA-256` integrity digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedModelArchive {
    /// Path to the local model archive or ONNX weights file.
    pub path: PathBuf,
    /// Expected lowercase hex `SHA-256` digest (`64` hex chars).
    pub expected_sha256: String,
    /// Model architecture family.
    pub kind: SherpaModelKind,
}

/// Computes the lowercase hexadecimal `SHA-256` digest of a local file asynchronously.
pub async fn compute_file_sha256(path: &Path) -> Result<String, AudioError> {
    let bytes = tokio::fs::read(path).await.map_err(|e| {
        AudioError::Verification(format!(
            "failed to read model archive '{}': {e}",
            path.display()
        ))
    })?;
    Ok(compute_bytes_sha256(&bytes))
}

/// Computes the lowercase hexadecimal `SHA-256` digest of an in-memory byte slice.
pub fn compute_bytes_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Verifies that `archive.path` exists and its `SHA-256` digest matches `archive.expected_sha256`.
pub async fn verify_model_archive_sha256(
    archive: &VerifiedModelArchive,
) -> Result<String, AudioError> {
    let expected = archive.expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AudioError::Verification(format!(
            "invalid expected SHA-256 format: '{}'",
            archive.expected_sha256
        )));
    }
    let actual = compute_file_sha256(&archive.path).await?;
    if actual != expected {
        return Err(AudioError::Verification(format!(
            "SHA-256 mismatch for '{}': expected {expected}, got {actual}",
            archive.path.display()
        )));
    }
    Ok(actual)
}

/// Configuration for subprocess-isolated [`SherpaWorkerStt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SherpaWorkerConfig {
    /// Executable path for the isolated `sherpa-onnx` worker binary (or test shim).
    pub worker_binary: PathBuf,
    /// Additional arguments passed before `--model-kind` / `--model-path`.
    pub extra_args: Vec<String>,
    /// Verified model archive with mandatory `SHA-256` digest.
    pub model: VerifiedModelArchive,
    /// Input audio sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Idle timeout in seconds before terminating the worker subprocess to reclaim ~300 MB ONNX RAM
    /// (default `180 s`).
    pub idle_timeout_secs: u64,
}

impl SherpaWorkerConfig {
    /// Creates a new worker config with default `16 kHz` sample rate and `180 s` idle auto-reclaim.
    pub fn new(worker_binary: impl Into<PathBuf>, model: VerifiedModelArchive) -> Self {
        Self {
            worker_binary: worker_binary.into(),
            extra_args: Vec::new(),
            model,
            sample_rate: SAMPLE_RATE_16K,
            idle_timeout_secs: DEFAULT_IDLE_RECLAIM_SECS,
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkerTranscribeRequest<'a> {
    cmd: &'a str,
    model_kind: &'a str,
    sample_rate: u32,
    pcm16_b64: String,
}

#[derive(Debug, Deserialize)]
struct WorkerTranscribeResponse {
    text: Option<String>,
    error: Option<String>,
}

struct RunningWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    last_activity: Instant,
}

/// Subprocess-isolated `sherpa-onnx` STT worker manager with mandatory `SHA-256` archive
/// verification and `180 s` idle worker auto-termination to reclaim ~300 MB ONNX RAM.
pub struct SherpaWorkerStt {
    config: SherpaWorkerConfig,
    verified_digest: Option<String>,
    worker: Option<RunningWorker>,
    artefact_filter: WhisperArtefactFilter,
    reclaim_count: u64,
}

impl SherpaWorkerStt {
    /// Creates a new lazy `SherpaWorkerStt` manager (worker spawns on first transcription after
    /// `SHA-256` model verification).
    pub fn new(config: SherpaWorkerConfig) -> Self {
        Self {
            config,
            verified_digest: None,
            worker: None,
            artefact_filter: WhisperArtefactFilter::new(),
            reclaim_count: 0,
        }
    }

    /// Returns `true` if the isolated worker subprocess is currently running.
    pub const fn is_worker_running(&self) -> bool {
        self.worker.is_some()
    }

    /// Returns the verified `SHA-256` digest once verification has succeeded.
    pub fn verified_digest(&self) -> Option<&str> {
        self.verified_digest.as_deref()
    }

    /// Returns how many times the worker subprocess was auto-terminated due to idleness.
    pub const fn reclaim_count(&self) -> u64 {
        self.reclaim_count
    }

    /// Returns configured idle reclamation timeout in milliseconds.
    pub const fn idle_timeout_ms(&self) -> u64 {
        self.config.idle_timeout_secs.saturating_mul(1_000)
    }

    /// Returns the elapsed idle duration since last transcription, or `None` if not running.
    pub fn idle_elapsed(&self) -> Option<Duration> {
        self.worker.as_ref().map(|w| w.last_activity.elapsed())
    }

    /// Verifies the configured model archive `SHA-256` digest explicitly.
    pub async fn verify_model(&mut self) -> Result<String, AudioError> {
        let digest = verify_model_archive_sha256(&self.config.model).await?;
        self.verified_digest = Some(digest.clone());
        Ok(digest)
    }

    /// Terminates the worker subprocess immediately if running.
    pub async fn shutdown(&mut self) -> bool {
        if let Some(mut running) = self.worker.take() {
            let _ = running.child.kill().await;
            let _ = running.child.wait().await;
            true
        } else {
            false
        }
    }

    /// Checks real wall-clock idle time and terminates the subprocess if idle `>= idle_timeout_secs`.
    pub async fn reclaim_if_wall_idle(&mut self) -> bool {
        let elapsed_ms = self
            .idle_elapsed()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self.reclaim_if_idle(elapsed_ms).await
    }

    async fn ensure_worker(&mut self) -> Result<&mut RunningWorker, AudioError> {
        if self.verified_digest.is_none() {
            let _ = self.verify_model().await?;
        }

        if self.worker.is_none() {
            let mut cmd = Command::new(&self.config.worker_binary);
            cmd.args(&self.config.extra_args)
                .arg("--model-kind")
                .arg(self.config.model.kind.as_str())
                .arg("--model-path")
                .arg(&self.config.model.path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);

            let mut child = cmd.spawn().map_err(|e| {
                AudioError::Stt(format!(
                    "failed to spawn sherpa worker '{}': {e}",
                    self.config.worker_binary.display()
                ))
            })?;

            let stdin = child.stdin.take().ok_or_else(|| {
                AudioError::Stt("sherpa worker stdin pipe unavailable".to_owned())
            })?;
            let stdout = child.stdout.take().ok_or_else(|| {
                AudioError::Stt("sherpa worker stdout pipe unavailable".to_owned())
            })?;

            self.worker = Some(RunningWorker {
                child,
                stdin,
                stdout: BufReader::new(stdout),
                last_activity: Instant::now(),
            });
        }

        self.worker
            .as_mut()
            .ok_or_else(|| AudioError::Stt("sherpa worker failed to initialize".to_owned()))
    }
}

#[async_trait]
impl SttEngine for SherpaWorkerStt {
    async fn transcribe_chunk(
        &mut self,
        pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        if pcm_frame.is_empty() {
            return Ok(None);
        }

        let pcm16 = f32_to_pcm16(pcm_frame);
        let pcm16_b64 = BASE64_STANDARD.encode(pcm16_to_le_bytes(&pcm16));
        let req = WorkerTranscribeRequest {
            cmd: "transcribe",
            model_kind: self.config.model.kind.as_str(),
            sample_rate: self.config.sample_rate,
            pcm16_b64,
        };
        let mut line = serde_json::to_string(&req)
            .map_err(|e| AudioError::Stt(format!("failed serializing worker request: {e}")))?;
        line.push('\n');

        let worker = self.ensure_worker().await?;
        if let Err(err) = worker.stdin.write_all(line.as_bytes()).await {
            let _ = self.shutdown().await;
            return Err(AudioError::Stt(format!(
                "failed writing to sherpa worker stdin: {err}"
            )));
        }
        if let Err(err) = worker.stdin.flush().await {
            let _ = self.shutdown().await;
            return Err(AudioError::Stt(format!(
                "failed flushing sherpa worker stdin: {err}"
            )));
        }

        let mut resp_line = String::new();
        loop {
            resp_line.clear();
            let read_bytes = match worker.stdout.read_line(&mut resp_line).await {
                Ok(n) => n,
                Err(err) => {
                    let _ = self.shutdown().await;
                    return Err(AudioError::Stt(format!(
                        "failed reading sherpa worker stdout: {err}"
                    )));
                }
            };

            if read_bytes == 0 {
                let _ = self.shutdown().await;
                return Err(AudioError::Stt(
                    "sherpa worker exited unexpectedly before replying".to_owned(),
                ));
            }
            if !resp_line.trim().is_empty() {
                break;
            }
        }

        worker.last_activity = Instant::now();
        let parsed: WorkerTranscribeResponse =
            serde_json::from_str(resp_line.trim()).map_err(|e| {
                AudioError::Stt(format!(
                    "invalid JSON response from sherpa worker '{}': {e}",
                    resp_line.trim()
                ))
            })?;

        if let Some(err_msg) = parsed.error {
            return Err(AudioError::Stt(err_msg));
        }

        Ok(parsed
            .text
            .and_then(|t| self.artefact_filter.clean(&t))
            .map(|text| TranscriptChunk {
                text,
                speculative: false,
                pre_pause_lead_ms: 0,
            }))
    }

    async fn reclaim_if_idle(&mut self, idle_ms: u64) -> bool {
        if self.worker.is_none() {
            return false;
        }
        if idle_ms >= self.idle_timeout_ms() {
            let stopped = self.shutdown().await;
            if stopped {
                self.reclaim_count = self.reclaim_count.saturating_add(1);
            }
            stopped
        } else {
            false
        }
    }
}
