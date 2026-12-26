//! Auto-managed local CPU `whisper.cpp` lifecycle & SHA-256-verified GGML model catalog:
//! - [`WhisperModelCatalog`] with pinned Hugging Face URLs and exact LFS `SHA-256` digests for
//!   `ggml-tiny.en-q5_1`, `ggml-base.en-q5_1`, and `ggml-small.en-q5_1`, plus pure-Rust streaming
//!   [`download_and_verify_model`] (zero `curl | sh`).
//! - [`LocalWhisperManager`] discovering `whisper-server` / `whisper-cli` across `PATH`,
//!   `~/.local/bin`, and `~/.local/share/symbiosis/bin/`, and cached GGML models in
//!   `~/.local/share/symbiosis/models/`.
//! - [`ManagedWhisperServer`] spawning loopback-only `whisper-server --host 127.0.0.1 --port <ephemeral> --model <path>`
//!   with `/health` + `/` readiness polling, process-group termination on [`Drop`], and idle
//!   auto-reclaim timeout, plus per-utterance [`WhisperCliStt`] fallback when only `whisper-cli`
//!   is installed.

use std::fmt::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::capture::SAMPLE_RATE_16K;
use crate::live_mic::{check_executable_in_dir, find_executable_in_path};
use crate::speculative::WhisperArtefactFilter;
use crate::stt::{
    DEFAULT_IDLE_RECLAIM_SECS, LoopbackWhisperConfig, LoopbackWhisperStt, compute_file_sha256,
    encode_wav_pcm16_mono,
};
use crate::{AudioError, SttEngine, TranscriptChunk};

/// Default startup health-poll timeout (`15 s`) when spawning `whisper-server`.
pub const DEFAULT_WHISPER_STARTUP_TIMEOUT_MS: u64 = 15_000;

/// Pinned catalog entry for a local `whisper.cpp` GGML model with mandatory `SHA-256` digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhisperModelEntry {
    /// Stable catalog identifier (e.g. `"ggml-base.en-q5_1"`).
    pub id: String,
    /// Filename stored inside the Symbiosis models directory (e.g. `"ggml-base.en-q5_1.bin"`).
    pub filename: String,
    /// Pinned download URL (`https://...` or loopback `http://127.0.0.1:...` in tests).
    pub url: String,
    /// Exact lowercase hexadecimal `SHA-256` digest (`64` hex chars).
    pub sha256: String,
    /// Exact expected binary size in bytes.
    pub size_bytes: u64,
    /// Human-friendly quality/speed summary.
    pub description: String,
}

/// SHA-256-verified catalog of official `ggerganov/whisper.cpp` English quantized GGML models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhisperModelCatalog {
    entries: Vec<WhisperModelEntry>,
    default_model_id: String,
}

impl Default for WhisperModelCatalog {
    fn default() -> Self {
        Self::builtin()
    }
}

impl WhisperModelCatalog {
    /// Returns the built-in catalog with verified Hugging Face LFS `SHA-256` hashes for
    /// `ggml-tiny.en-q5_1`, `ggml-base.en-q5_1` (recommended default), and `ggml-small.en-q5_1`.
    pub fn builtin() -> Self {
        Self {
            entries: vec![
                WhisperModelEntry {
                    id: "ggml-tiny.en-q5_1".to_owned(),
                    filename: "ggml-tiny.en-q5_1.bin".to_owned(),
                    url: "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-tiny.en-q5_1.bin".to_owned(),
                    sha256: "c77c5766f1cef09b6b7d47f21b546cbddd4157886b3b5d6d4f709e91e66c7c2b".to_owned(),
                    size_bytes: 32_166_155,
                    description: "Ultra-fast English model (~32 MB, lowest CPU latency)".to_owned(),
                },
                WhisperModelEntry {
                    id: "ggml-base.en-q5_1".to_owned(),
                    filename: "ggml-base.en-q5_1.bin".to_owned(),
                    url: "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.en-q5_1.bin".to_owned(),
                    sha256: "4baf70dd0d7c4247ba2b81fafd9c01005ac77c2f9ef064e00dcf195d0e2fdd2f".to_owned(),
                    size_bytes: 59_721_011,
                    description: "Balanced default English model (~57 MiB / 59.7 MB, fast & accurate on CPU)".to_owned(),
                },
                WhisperModelEntry {
                    id: "ggml-small.en-q5_1".to_owned(),
                    filename: "ggml-small.en-q5_1.bin".to_owned(),
                    url: "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-small.en-q5_1.bin".to_owned(),
                    sha256: "bfdff4894dcb76bbf647d56263ea2a96645423f1669176f4844a1bf8e478ad30".to_owned(),
                    size_bytes: 190_098_681,
                    description: "High-accuracy English model (~181 MiB / 190.1 MB, best punctuation & rare words)".to_owned(),
                },
            ],
            default_model_id: "ggml-base.en-q5_1".to_owned(),
        }
    }

    /// Creates a custom catalog (useful for offline mirrors and deterministic loopback tests).
    pub fn with_entries(
        entries: Vec<WhisperModelEntry>,
        default_model_id: impl Into<String>,
    ) -> Self {
        Self {
            entries,
            default_model_id: default_model_id.into(),
        }
    }

    /// Returns all entries in this catalog.
    pub fn entries(&self) -> &[WhisperModelEntry] {
        &self.entries
    }

    /// Looks up a model entry by catalog `id` (e.g. `"ggml-base.en-q5_1"`) or `filename`
    /// (e.g. `"ggml-base.en-q5_1.bin"`).
    pub fn find(&self, id_or_filename: &str) -> Option<&WhisperModelEntry> {
        let needle = id_or_filename.trim();
        self.entries
            .iter()
            .find(|e| e.id == needle || e.filename == needle)
    }

    /// Returns the recommended default catalog entry (`ggml-base.en-q5_1` for built-in catalog).
    pub fn default_model(&self) -> Option<&WhisperModelEntry> {
        self.find(&self.default_model_id)
            .or_else(|| self.entries.first())
    }
}

/// Verifies an existing local GGML model file against an expected lowercase hex `SHA-256` digest.
pub async fn verify_whisper_model_sha256(
    path: &Path,
    expected_sha256: &str,
) -> Result<String, AudioError> {
    let expected = validate_sha256_hex(expected_sha256)?;
    let actual = compute_file_sha256(path).await?;
    if actual != expected {
        return Err(AudioError::Verification(format!(
            "whisper model SHA-256 mismatch for '{}': expected {expected}, got {actual}",
            path.display()
        )));
    }
    Ok(actual)
}

/// Pure-Rust streaming HTTPS download & `SHA-256` verification helper for [`WhisperModelEntry`].
///
/// If the target file already exists and matches `entry.sha256`, returns immediately without
/// network traffic. Otherwise streams chunks into a temporary `.part` file while hashing
/// incrementally, deletes the `.part` file on any digest mismatch, and atomically renames on
/// verification success.
pub async fn download_and_verify_model(
    entry: &WhisperModelEntry,
    models_dir: &Path,
) -> Result<PathBuf, AudioError> {
    download_and_verify_model_with_progress(entry, models_dir, |_, _| {}).await
}

/// Streaming variant of [`download_and_verify_model`] invoking `on_progress(downloaded, total)`.
pub async fn download_and_verify_model_with_progress<F>(
    entry: &WhisperModelEntry,
    models_dir: &Path,
    mut on_progress: F,
) -> Result<PathBuf, AudioError>
where
    F: FnMut(u64, Option<u64>) + Send,
{
    let expected_sha = validate_sha256_hex(&entry.sha256)?;
    validate_download_url(&entry.url)?;

    tokio::fs::create_dir_all(models_dir).await.map_err(|e| {
        AudioError::Stt(format!(
            "failed creating whisper models directory '{}': {e}",
            models_dir.display()
        ))
    })?;

    let dest_path = models_dir.join(&entry.filename);
    if dest_path.is_file() {
        if verify_whisper_model_sha256(&dest_path, &expected_sha)
            .await
            .is_ok()
        {
            on_progress(entry.size_bytes, Some(entry.size_bytes));
            return Ok(dest_path);
        }
        // Remove corrupted cached file before re-downloading.
        let _ = tokio::fs::remove_file(&dest_path).await;
    }

    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("too many redirects");
        }
        let next_url = attempt.url();
        let allowed = match next_url.scheme() {
            "https" => true,
            "http" => matches!(
                next_url.host_str(),
                Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
            ),
            _ => false,
        };
        if allowed {
            attempt.follow()
        } else {
            attempt.error("refusing insecure redirect scheme downgrade")
        }
    });

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .redirect(redirect_policy)
        .build()
        .map_err(|e| AudioError::Stt(format!("failed creating download client: {e}")))?;

    let response = client
        .get(&entry.url)
        .send()
        .await
        .map_err(|e| AudioError::Stt(format!("whisper model download failed: {e}")))?;

    if !response.status().is_success() {
        return Err(AudioError::Stt(format!(
            "whisper model download HTTP {} from {}",
            response.status(),
            entry.url
        )));
    }

    let total_bytes = response.content_length().or(Some(entry.size_bytes));
    let part_path = models_dir.join(format!("{}.part.{}", entry.filename, Uuid::new_v4()));
    let actual_sha =
        match stream_response_to_part_file(response, &part_path, total_bytes, &mut on_progress)
            .await
        {
            Ok(sha) => sha,
            Err(err) => {
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err(err);
            }
        };

    if actual_sha != expected_sha {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(AudioError::Verification(format!(
            "downloaded whisper model '{}' failed SHA-256 verification: expected {expected_sha}, got {actual_sha}",
            entry.filename
        )));
    }

    // Replace destination atomically (removing any pre-existing file on Windows first).
    #[cfg(target_os = "windows")]
    if dest_path.exists() {
        let _ = tokio::fs::remove_file(&dest_path).await;
    }

    tokio::fs::rename(&part_path, &dest_path)
        .await
        .map_err(|e| {
            AudioError::Stt(format!(
                "failed moving verified model '{}' into '{}': {e}",
                part_path.display(),
                dest_path.display()
            ))
        })?;

    Ok(dest_path)
}

async fn stream_response_to_part_file<F>(
    response: reqwest::Response,
    part_path: &Path,
    total_bytes: Option<u64>,
    on_progress: &mut F,
) -> Result<String, AudioError>
where
    F: FnMut(u64, Option<u64>) + Send,
{
    let mut file = tokio::fs::File::create(part_path).await.map_err(|e| {
        AudioError::Stt(format!(
            "failed creating temp model file '{}': {e}",
            part_path.display()
        ))
    })?;

    let mut hasher = Sha256::new();
    let mut downloaded = 0_u64;
    let mut stream = response.bytes_stream();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| AudioError::Stt(format!("error reading whisper model stream: {e}")))?;
        file.write_all(&chunk).await.map_err(|e| {
            AudioError::Stt(format!(
                "error writing temp model file '{}': {e}",
                part_path.display()
            ))
        })?;
        hasher.update(&chunk);
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        on_progress(downloaded, total_bytes);
    }

    file.flush().await.map_err(|e| {
        AudioError::Stt(format!(
            "failed flushing temp model file '{}': {e}",
            part_path.display()
        ))
    })?;
    Ok(format_sha256_hex(&hasher.finalize()))
}

fn validate_sha256_hex(raw: &str) -> Result<String, AudioError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AudioError::Verification(format!(
            "invalid expected SHA-256 digest '{raw}' (must be 64 hex characters)"
        )));
    }
    Ok(normalized)
}

fn validate_download_url(raw: &str) -> Result<(), AudioError> {
    let parsed = reqwest::Url::parse(raw).map_err(|e| {
        AudioError::InvalidConfig(format!("invalid model download URL '{raw}': {e}"))
    })?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http"
            if matches!(
                parsed.host_str(),
                Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
            ) =>
        {
            Ok(())
        }
        other => Err(AudioError::InvalidConfig(format!(
            "refusing insecure model download URL scheme '{other}' for non-loopback host"
        ))),
    }
}

fn format_sha256_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for &byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Discovered local `whisper.cpp` installation state returned by [`LocalWhisperManager::discover`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalWhisperDiscovery {
    /// Path to discovered `whisper-server` executable, if installed.
    pub server_binary: Option<PathBuf>,
    /// Path to discovered `whisper-cli` executable, if installed.
    pub cli_binary: Option<PathBuf>,
    /// All cached `.bin` GGML model files found in `models_dir`.
    pub cached_models: Vec<PathBuf>,
    /// Highest-priority cached GGML model (`base.en-q5_1` -> `small.en-q5_1` -> `tiny.en-q5_1` -> other).
    pub preferred_model: Option<PathBuf>,
    /// Directory scanned for cached GGML models.
    pub models_dir: PathBuf,
}

impl LocalWhisperDiscovery {
    /// Returns `true` if at least one `whisper.cpp` binary (`whisper-server` or `whisper-cli`)
    /// AND at least one cached GGML model are ready for offline `$0` transcription.
    pub const fn is_ready(&self) -> bool {
        (self.server_binary.is_some() || self.cli_binary.is_some())
            && self.preferred_model.is_some()
    }
}

/// Configuration for [`ManagedWhisperServer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedWhisperServerConfig {
    /// Path to `whisper-server` executable.
    pub server_binary: PathBuf,
    /// Path to GGML model file passed to `--model`.
    pub model_path: PathBuf,
    /// Extra arguments appended to `whisper-server` CLI invocation.
    pub extra_args: Vec<String>,
    /// Primary HTTP transcription path (default `"/v1/audio/transcriptions"`; auto-falls back to
    /// `"/inference"` on HTTP 404 for stock `whisper.cpp` builds).
    pub inference_path: String,
    /// Input audio sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Optional ISO-639-1 language hint (e.g. `"en"`).
    pub language: Option<String>,
    /// Maximum startup health-poll duration in milliseconds (default `15_000`).
    pub startup_timeout_ms: u64,
    /// Idle timeout in seconds before auto-reclaiming the server subprocess (default `180 s`).
    pub idle_timeout_secs: u64,
}

impl ManagedWhisperServerConfig {
    /// Creates a new loopback `whisper-server` configuration with sensible defaults.
    pub fn new(server_binary: impl Into<PathBuf>, model_path: impl Into<PathBuf>) -> Self {
        Self {
            server_binary: server_binary.into(),
            model_path: model_path.into(),
            extra_args: Vec::new(),
            inference_path: "/v1/audio/transcriptions".to_owned(),
            sample_rate: SAMPLE_RATE_16K,
            language: Some("en".to_owned()),
            startup_timeout_ms: DEFAULT_WHISPER_STARTUP_TIMEOUT_MS,
            idle_timeout_secs: DEFAULT_IDLE_RECLAIM_SECS,
        }
    }
}

/// Managed loopback-only `whisper-server` child process (`127.0.0.1:<ephemeral>`).
///
/// Guarantees:
/// - Loopback-only binding (`--host 127.0.0.1 --port <ephemeral>`)
/// - Readiness polling on `/health` and `/` before serving transcriptions
/// - Clean process-group termination on [`Drop`] (zero orphaned `whisper-server` processes)
/// - Idle auto-reclaim via [`SttEngine::reclaim_if_idle`] with automatic lazy respawn
pub struct ManagedWhisperServer {
    config: Option<ManagedWhisperServerConfig>,
    child: Option<Child>,
    base_url: String,
    active_inference_path: String,
    client: LoopbackWhisperStt,
    last_activity: Instant,
    idle_timeout_secs: u64,
    reclaim_count: u64,
}

impl ManagedWhisperServer {
    /// Spawns a loopback-only `whisper-server --host 127.0.0.1 --port <ephemeral> --model <path>`
    /// process (with ephemeral port retry on bind collision) and waits until `/health` or `/` responds.
    pub async fn spawn(config: ManagedWhisperServerConfig) -> Result<Self, AudioError> {
        let (base_url, child) = spawn_with_port_retry(&config).await?;

        let endpoint_url = format!("{base_url}{}", normalize_path(&config.inference_path));
        let client =
            build_loopback_client(&endpoint_url, config.sample_rate, config.language.clone())?;
        let idle_timeout_secs = config.idle_timeout_secs;
        let active_inference_path = normalize_path(&config.inference_path);

        Ok(Self {
            config: Some(config),
            child: Some(child),
            base_url,
            active_inference_path,
            client,
            last_activity: Instant::now(),
            idle_timeout_secs,
            reclaim_count: 0,
        })
    }

    /// Attaches to an already-running loopback `whisper-server` endpoint (e.g. user-managed
    /// daemon or loopback integration test server) without spawning a child process.
    pub fn attach_loopback(
        endpoint_url: impl Into<String>,
        sample_rate: u32,
        language: Option<String>,
    ) -> Result<Self, AudioError> {
        let endpoint = endpoint_url.into();
        let parsed = reqwest::Url::parse(&endpoint)
            .map_err(|e| AudioError::InvalidConfig(format!("invalid loopback whisper URL: {e}")))?;
        let base_url = format!(
            "{}://{}{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or("127.0.0.1"),
            parsed.port().map_or_else(String::new, |p| format!(":{p}"))
        );
        let active_inference_path = parsed.path().to_owned();
        let client = build_loopback_client(&endpoint, sample_rate, language)?;
        Ok(Self {
            config: None,
            child: None,
            base_url,
            active_inference_path,
            client,
            last_activity: Instant::now(),
            idle_timeout_secs: DEFAULT_IDLE_RECLAIM_SECS,
            reclaim_count: 0,
        })
    }

    /// Returns the loopback base URL (`http://127.0.0.1:<port>`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the active HTTP transcription URL.
    pub fn endpoint_url(&self) -> String {
        format!("{}{}", self.base_url, self.active_inference_path)
    }

    /// Returns `true` if a managed child process is currently alive.
    pub fn is_child_running(&mut self) -> bool {
        let Some(ref mut child) = self.child else {
            return false;
        };
        matches!(child.try_wait(), Ok(None))
    }

    /// Returns how many times the managed child process was reclaimed due to idleness.
    pub const fn reclaim_count(&self) -> u64 {
        self.reclaim_count
    }

    /// Returns elapsed idle duration since the last transcription call.
    pub fn idle_elapsed(&self) -> Duration {
        self.last_activity.elapsed()
    }

    /// Terminates the managed `whisper-server` process group asynchronously without blocking
    /// Tokio worker threads (sends `SIGTERM`, waits up to `250 ms`, then `SIGKILL`).
    pub async fn shutdown_async(&mut self) -> bool {
        if let Some(mut child) = self.child.take() {
            let _ = tokio::task::spawn_blocking(move || {
                terminate_child_process_group(&mut child);
            })
            .await;
            true
        } else {
            false
        }
    }

    /// Terminates the managed `whisper-server` process group immediately.
    pub fn shutdown(&mut self) -> bool {
        if let Some(mut child) = self.child.take() {
            terminate_child_process_group(&mut child);
            true
        } else {
            false
        }
    }

    async fn ensure_running(&mut self) -> Result<(), AudioError> {
        if self.config.is_none() {
            return Ok(());
        }
        if self.is_child_running() {
            return Ok(());
        }
        // Clean up any exited handle and respawn lazily on a fresh ephemeral loopback port.
        let _ = self.shutdown_async().await;
        let Some(cfg) = self.config.clone() else {
            return Ok(());
        };
        let (base_url, child) = spawn_with_port_retry(&cfg).await?;

        let endpoint_url = format!("{base_url}{}", self.active_inference_path);
        self.client = build_loopback_client(&endpoint_url, cfg.sample_rate, cfg.language)?;
        self.base_url = base_url;
        self.child = Some(child);
        self.last_activity = Instant::now();
        Ok(())
    }
}

impl Drop for ManagedWhisperServer {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Avoid blocking a Tokio runtime worker on Drop if inside an async runtime.
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    terminate_child_process_group(&mut child);
                });
            } else {
                terminate_child_process_group(&mut child);
            }
        }
    }
}

#[async_trait]
impl SttEngine for ManagedWhisperServer {
    async fn transcribe_chunk(
        &mut self,
        pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        if pcm_frame.is_empty() {
            return Ok(None);
        }
        self.ensure_running().await?;
        self.last_activity = Instant::now();

        match self.client.transcribe_chunk(pcm_frame).await {
            Ok(res) => Ok(res),
            Err(AudioError::Stt(msg))
                if msg.contains("404") && self.active_inference_path != "/inference" =>
            {
                // Stock whisper.cpp `whisper-server` serves `/inference` rather than
                // `/v1/audio/transcriptions`; automatically fall back on HTTP 404.
                let fallback_path = "/inference".to_owned();
                let fallback_url = format!("{}{fallback_path}", self.base_url);
                let (sr, lang) = self
                    .config
                    .as_ref()
                    .map_or((SAMPLE_RATE_16K, Some("en".to_owned())), |c| {
                        (c.sample_rate, c.language.clone())
                    });
                self.client = build_loopback_client(&fallback_url, sr, lang)?;
                self.active_inference_path = fallback_path;
                self.client.transcribe_chunk(pcm_frame).await
            }
            Err(err) => Err(err),
        }
    }

    async fn reclaim_if_idle(&mut self, idle_ms: u64) -> bool {
        if self.child.is_none() {
            return false;
        }
        let threshold_ms = self.idle_timeout_secs.saturating_mul(1_000);
        if idle_ms >= threshold_ms && self.shutdown_async().await {
            self.reclaim_count = self.reclaim_count.saturating_add(1);
            return true;
        }
        false
    }
}

/// Per-utterance local `whisper-cli` fallback engine when `whisper-server` is not installed.
#[derive(Debug, Clone)]
pub struct WhisperCliStt {
    cli_binary: PathBuf,
    model_path: PathBuf,
    sample_rate: u32,
    language: Option<String>,
    extra_args: Vec<String>,
    artefact_filter: WhisperArtefactFilter,
}

impl WhisperCliStt {
    /// Creates a new per-utterance `whisper-cli` STT fallback engine.
    pub fn new(cli_binary: impl Into<PathBuf>, model_path: impl Into<PathBuf>) -> Self {
        Self {
            cli_binary: cli_binary.into(),
            model_path: model_path.into(),
            sample_rate: SAMPLE_RATE_16K,
            language: Some("en".to_owned()),
            extra_args: Vec::new(),
            artefact_filter: WhisperArtefactFilter::new(),
        }
    }

    /// Configures additional CLI flags passed to `whisper-cli`.
    #[must_use]
    pub fn with_extra_args(mut self, args: Vec<String>) -> Self {
        self.extra_args = args;
        self
    }

    /// Configures the input sample rate in Hz (default `16_000`).
    #[must_use]
    pub const fn with_sample_rate(mut self, sample_rate: u32) -> Self {
        self.sample_rate = sample_rate;
        self
    }

    /// Configures an optional ISO-639-1 language code.
    #[must_use]
    pub fn with_language(mut self, language: Option<String>) -> Self {
        self.language = language;
        self
    }
}

#[async_trait]
impl SttEngine for WhisperCliStt {
    async fn transcribe_chunk(
        &mut self,
        pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        if pcm_frame.is_empty() {
            return Ok(None);
        }

        let wav = encode_wav_pcm16_mono(pcm_frame, self.sample_rate);
        let wav_path =
            std::env::temp_dir().join(format!("symbiosis-whisper-{}.wav", Uuid::new_v4()));
        write_private_temp_wav(&wav_path, &wav).await?;
        let _cleanup_guard = TempFileGuard(wav_path.clone());

        let mut cmd = tokio::process::Command::new(&self.cli_binary);
        cmd.arg("-m")
            .arg(&self.model_path)
            .arg("-f")
            .arg(&wav_path)
            .arg("-nt")
            .arg("--no-prints");
        if let Some(ref lang) = self.language {
            cmd.arg("-l").arg(lang);
        }
        cmd.args(&self.extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let output_res = cmd.output().await;

        let output = output_res.map_err(|e| {
            AudioError::Stt(format!(
                "failed running whisper-cli '{}': {e}",
                self.cli_binary.display()
            ))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AudioError::Stt(format!(
                "whisper-cli exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(self
            .artefact_filter
            .clean(&stdout)
            .map(|text| TranscriptChunk {
                text,
                speculative: false,
                pre_pause_lead_ms: 0,
            }))
    }

    async fn reclaim_if_idle(&mut self, _idle_ms: u64) -> bool {
        // Per-utterance CLI spawns and exits cleanly on each utterance.
        false
    }
}

/// Unified local CPU `whisper.cpp` STT engine backed either by a persistent loopback
/// [`ManagedWhisperServer`] or per-utterance [`WhisperCliStt`] fallback.
pub enum ManagedWhisperStt {
    /// Persistent loopback `whisper-server` child process.
    Server(Box<ManagedWhisperServer>),
    /// Per-utterance `whisper-cli` subprocess fallback.
    Cli(WhisperCliStt),
}

impl ManagedWhisperStt {
    /// Returns `"whisper-server"` or `"whisper-cli"` describing the active backend.
    pub const fn backend_kind(&self) -> &'static str {
        match self {
            Self::Server(_) => "whisper-server",
            Self::Cli(_) => "whisper-cli",
        }
    }
}

#[async_trait]
impl SttEngine for ManagedWhisperStt {
    async fn transcribe_chunk(
        &mut self,
        pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        match self {
            Self::Server(server) => server.transcribe_chunk(pcm_frame).await,
            Self::Cli(cli) => cli.transcribe_chunk(pcm_frame).await,
        }
    }

    async fn reclaim_if_idle(&mut self, idle_ms: u64) -> bool {
        match self {
            Self::Server(server) => server.reclaim_if_idle(idle_ms).await,
            Self::Cli(cli) => cli.reclaim_if_idle(idle_ms).await,
        }
    }
}

/// Auto-manager for local CPU `whisper.cpp` binaries, verified GGML model downloads, and
/// managed loopback server / CLI fallback spawning.
#[derive(Debug, Clone)]
pub struct LocalWhisperManager {
    extra_bin_dirs: Vec<PathBuf>,
    models_dir: PathBuf,
    catalog: WhisperModelCatalog,
    idle_timeout_secs: u64,
    startup_timeout_ms: u64,
    search_system_path: bool,
}

impl Default for LocalWhisperManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalWhisperManager {
    /// Creates a manager using standard Symbiosis user paths (`~/.local/bin`,
    /// `~/.local/share/symbiosis/bin`, `~/.local/share/symbiosis/models`) and the built-in
    /// SHA-256-verified [`WhisperModelCatalog`].
    pub fn new() -> Self {
        Self {
            extra_bin_dirs: default_binary_search_dirs(),
            models_dir: default_models_dir(),
            catalog: WhisperModelCatalog::builtin(),
            idle_timeout_secs: DEFAULT_IDLE_RECLAIM_SECS,
            startup_timeout_ms: DEFAULT_WHISPER_STARTUP_TIMEOUT_MS,
            search_system_path: true,
        }
    }

    /// Overrides the directory storing cached GGML model binaries.
    #[must_use]
    pub fn with_models_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.models_dir = dir.into();
        self
    }

    /// Replaces the additional binary search directories checked alongside `PATH`.
    #[must_use]
    pub fn with_bin_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.extra_bin_dirs = dirs;
        self
    }

    /// Controls whether system `PATH` is searched in addition to explicit binary directories
    /// (useful in isolated tests).
    #[must_use]
    pub const fn with_system_path_search(mut self, enabled: bool) -> Self {
        self.search_system_path = enabled;
        self
    }

    /// Overrides the [`WhisperModelCatalog`] (e.g. for loopback download tests).
    #[must_use]
    pub fn with_catalog(mut self, catalog: WhisperModelCatalog) -> Self {
        self.catalog = catalog;
        self
    }

    /// Sets the idle timeout before [`ManagedWhisperServer`] auto-reclaims its subprocess.
    #[must_use]
    pub const fn with_idle_timeout_secs(mut self, secs: u64) -> Self {
        self.idle_timeout_secs = secs;
        self
    }

    /// Sets the startup readiness timeout in milliseconds for spawned `whisper-server` instances.
    #[must_use]
    pub const fn with_startup_timeout_ms(mut self, ms: u64) -> Self {
        self.startup_timeout_ms = ms;
        self
    }

    /// Returns a reference to the configured [`WhisperModelCatalog`].
    pub const fn catalog(&self) -> &WhisperModelCatalog {
        &self.catalog
    }

    /// Returns the configured GGML models directory.
    pub fn models_dir(&self) -> &Path {
        &self.models_dir
    }

    /// Discovers installed `whisper-server` / `whisper-cli` binaries and cached GGML models.
    pub fn discover(&self) -> LocalWhisperDiscovery {
        let server_binary = self.find_binary(&["whisper-server"]);
        let cli_binary = self.find_binary(&["whisper-cli", "whisper-cpp"]);
        let cached_models = scan_cached_models(&self.models_dir);
        let preferred_model = select_preferred_model(&cached_models);

        LocalWhisperDiscovery {
            server_binary,
            cli_binary,
            cached_models,
            preferred_model,
            models_dir: self.models_dir.clone(),
        }
    }

    /// Ensures the requested catalog model (e.g. `"ggml-base.en-q5_1"`) is downloaded and
    /// `SHA-256` verified inside [`Self::models_dir`].
    pub async fn ensure_model(&self, model_id: &str) -> Result<PathBuf, AudioError> {
        let entry = self.catalog.find(model_id).ok_or_else(|| {
            AudioError::InvalidConfig(format!("unknown whisper model catalog entry '{model_id}'"))
        })?;
        download_and_verify_model(entry, &self.models_dir).await
    }

    /// Spawns a loopback [`ManagedWhisperServer`] using the discovered `whisper-server` binary
    /// and either `model_path` or the highest-priority cached GGML model.
    pub async fn spawn_managed_server(
        &self,
        model_path: Option<PathBuf>,
    ) -> Result<ManagedWhisperServer, AudioError> {
        let status = self.discover();
        let server_bin = status.server_binary.ok_or_else(|| {
            AudioError::Stt(
                "whisper-server binary not found in PATH, ~/.local/bin, or ~/.local/share/symbiosis/bin"
                    .to_owned(),
            )
        })?;
        let model = model_path.or(status.preferred_model).ok_or_else(|| {
            AudioError::Stt(format!(
                "no cached GGML whisper model found in '{}'",
                self.models_dir.display()
            ))
        })?;

        let mut cfg = ManagedWhisperServerConfig::new(server_bin, model);
        cfg.idle_timeout_secs = self.idle_timeout_secs;
        cfg.startup_timeout_ms = self.startup_timeout_ms;
        ManagedWhisperServer::spawn(cfg).await
    }

    /// Creates the best available local `whisper.cpp` [`ManagedWhisperStt`] engine:
    /// prefers persistent loopback [`ManagedWhisperServer`], falling back cleanly to
    /// per-utterance [`WhisperCliStt`] if only `whisper-cli` is installed.
    pub async fn create_stt_engine(
        &self,
        model_path: Option<PathBuf>,
    ) -> Result<ManagedWhisperStt, AudioError> {
        let status = self.discover();
        let model = model_path.or(status.preferred_model).ok_or_else(|| {
            AudioError::Stt(format!(
                "no cached GGML whisper model found in '{}'",
                self.models_dir.display()
            ))
        })?;

        if let Some(server_bin) = status.server_binary {
            let mut cfg = ManagedWhisperServerConfig::new(server_bin, model);
            cfg.idle_timeout_secs = self.idle_timeout_secs;
            cfg.startup_timeout_ms = self.startup_timeout_ms;
            let server = ManagedWhisperServer::spawn(cfg).await?;
            return Ok(ManagedWhisperStt::Server(Box::new(server)));
        }

        if let Some(cli_bin) = status.cli_binary {
            return Ok(ManagedWhisperStt::Cli(WhisperCliStt::new(cli_bin, model)));
        }

        Err(AudioError::Stt(
            "neither whisper-server nor whisper-cli found in PATH, ~/.local/bin, or ~/.local/share/symbiosis/bin"
                .to_owned(),
        ))
    }

    fn find_binary(&self, names: &[&str]) -> Option<PathBuf> {
        for &name in names {
            for dir in &self.extra_bin_dirs {
                if let Some(found) = check_executable_in_dir(dir, name) {
                    return Some(found);
                }
            }
            if self.search_system_path
                && let Some(found) = find_executable_in_path(name)
            {
                return Some(found);
            }
        }
        None
    }
}

/// Returns the default Symbiosis local models directory (`~/.local/share/symbiosis/models`).
pub fn default_models_dir() -> PathBuf {
    user_data_root().join("symbiosis").join("models")
}

/// Returns the default user binary search directories (`~/.local/share/symbiosis/bin`,
/// `~/.local/bin`).
pub fn default_binary_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    dirs.push(user_data_root().join("symbiosis").join("bin"));
    if let Some(home) = user_home_dir() {
        dirs.push(home.join(".local").join("bin"));
    }
    dirs
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn user_data_root() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg);
    }
    #[cfg(target_os = "windows")]
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local_app_data);
    }
    user_home_dir().map_or_else(std::env::temp_dir, |home| home.join(".local").join("share"))
}

fn scan_cached_models(models_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(models_dir) else {
        return Vec::new();
    };
    let mut models: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("bin"))
        })
        .collect();
    models.sort();
    models
}

fn select_preferred_model(models: &[PathBuf]) -> Option<PathBuf> {
    const PRIORITY: &[&str] = &[
        "ggml-base.en-q5_1.bin",
        "ggml-small.en-q5_1.bin",
        "ggml-tiny.en-q5_1.bin",
    ];
    for wanted in PRIORITY {
        if let Some(found) = models
            .iter()
            .find(|p| p.file_name().and_then(|n| n.to_str()) == Some(*wanted))
        {
            return Some(found.clone());
        }
    }
    models.first().cloned()
}

fn allocate_ephemeral_loopback_port() -> Result<u16, AudioError> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| AudioError::Stt(format!("failed binding ephemeral loopback TCP port: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| AudioError::Stt(format!("failed reading ephemeral port: {e}")))?
        .port();
    drop(listener);
    Ok(port)
}

fn spawn_whisper_server_process(
    config: &ManagedWhisperServerConfig,
    port: u16,
) -> Result<Child, AudioError> {
    let mut cmd = Command::new(&config.server_binary);
    cmd.arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .arg("--model")
        .arg(&config.model_path)
        .args(&config.extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Put whisper-server in its own process group (safe std API) so Drop cleans up cleanly.
        cmd.process_group(0);
    }

    cmd.spawn().map_err(|e| {
        AudioError::Stt(format!(
            "failed spawning whisper-server '{}': {e}",
            config.server_binary.display()
        ))
    })
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn write_private_temp_wav(path: &Path, wav_bytes: &[u8]) -> Result<(), AudioError> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let mut file = opts.open(path).await.map_err(|e| {
        AudioError::Stt(format!(
            "failed creating 0600 temp utterance WAV '{}': {e}",
            path.display()
        ))
    })?;
    if let Err(e) = file.write_all(wav_bytes).await {
        let _ = tokio::fs::remove_file(path).await;
        return Err(AudioError::Stt(format!(
            "failed writing temp utterance WAV '{}': {e}",
            path.display()
        )));
    }
    if let Err(e) = file.flush().await {
        let _ = tokio::fs::remove_file(path).await;
        return Err(AudioError::Stt(format!(
            "failed flushing temp utterance WAV '{}': {e}",
            path.display()
        )));
    }
    Ok(())
}

async fn spawn_with_port_retry(
    config: &ManagedWhisperServerConfig,
) -> Result<(String, Child), AudioError> {
    const MAX_PORT_RETRIES: usize = 3;
    let mut last_err = None;
    for attempt in 0..MAX_PORT_RETRIES {
        let port = allocate_ephemeral_loopback_port()?;
        let base_url = format!("http://127.0.0.1:{port}");
        let mut child = spawn_whisper_server_process(config, port)?;

        match wait_for_whisper_health(
            &mut child,
            &base_url,
            Duration::from_millis(config.startup_timeout_ms.max(200)),
        )
        .await
        {
            Ok(()) => return Ok((base_url, child)),
            Err(err) => {
                let exited_fast = matches!(child.try_wait(), Ok(Some(_)));
                let _ = tokio::task::spawn_blocking(move || {
                    terminate_child_process_group(&mut child);
                })
                .await;
                last_err = Some(err);
                if !exited_fast || attempt + 1 >= MAX_PORT_RETRIES {
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        AudioError::Stt("failed starting whisper-server after port retries".to_owned())
    }))
}

fn terminate_child_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id();
        // Best-effort SIGTERM to the isolated process group with brief grace period before SIGKILL.
        let _ = Command::new("kill")
            .args(["-TERM", &format!("-{pid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for _ in 0..5 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

async fn wait_for_whisper_health(
    child: &mut Child,
    base_url: &str,
    timeout: Duration,
) -> Result<(), AudioError> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
        .map_err(|e| AudioError::Stt(format!("failed creating health-poll client: {e}")))?;

    let health_url = format!("{base_url}/health");
    let root_url = format!("{base_url}/");
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(AudioError::Stt(format!(
                "whisper-server exited prematurely during startup with {status}"
            )));
        }

        if let Ok(resp) = client.get(&health_url).send().await
            && (resp.status().is_success() || resp.status().as_u16() == 404)
        {
            if resp.status().is_success() {
                return Ok(());
            }
            if let Ok(root_resp) = client.get(&root_url).send().await
                && (root_resp.status().is_success() || root_resp.status().as_u16() == 405)
            {
                return Ok(());
            }
        } else if let Ok(root_resp) = client.get(&root_url).send().await
            && (root_resp.status().is_success() || root_resp.status().as_u16() == 405)
        {
            return Ok(());
        }

        if tokio::time::Instant::now() >= deadline {
            return Err(AudioError::Stt(format!(
                "timed out after {} ms waiting for whisper-server health at {base_url}",
                timeout.as_millis()
            )));
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn normalize_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn build_loopback_client(
    endpoint_url: &str,
    sample_rate: u32,
    language: Option<String>,
) -> Result<LoopbackWhisperStt, AudioError> {
    LoopbackWhisperStt::new(LoopbackWhisperConfig {
        endpoint_url: endpoint_url.to_owned(),
        sample_rate,
        language,
        enforce_loopback: true,
        ..LoopbackWhisperConfig::default()
    })
}
