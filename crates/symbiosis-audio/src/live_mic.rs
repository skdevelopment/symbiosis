//! Cross-OS live microphone device discovery, zero-C-dependency PipeWire/PulseAudio/`ffmpeg`
//! subprocess capture (`PipeWireSubprocessMic`), and 16-bar `40 ms` Liquid Glass Floating
//! Dynamic Island waveform metering (`WaveformMeter`).
//!
//! Default builds require zero C audio system libraries (`libasound2-dev` is NOT needed) so
//! CI and developer machines work out of the box across Linux, macOS, and Windows while
//! optionally supporting `cpal` when compiled with `--features native-audio`.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::capture::{
    AudioDeviceBackend, AudioDeviceConfig, AudioRouteEvent, FRAME_DURATION_MS, FrameRingBuffer,
    MonotonicClock, Pcm16Frame, RingOverflowPolicy, RouteRecoveryAction, SAMPLE_RATE_16K,
    SyntheticAudioBackend, frame_samples_for_rate,
};
use crate::resample::{
    DynamicIslandWaveformMeter, MIN_DBFS, amplitude_to_dbfs, measure_pcm16, pcm16_to_f32,
};
use crate::{AudioCapture, AudioError};

/// Bounded thread-safe ring buffer holding `20 ms` `PCM16LE` frames from live microphones.
pub type AudioRingBuffer = FrameRingBuffer;

/// Fixed bar count rendered in the Liquid Glass Floating Dynamic Island waveform.
pub const WAVEFORM_BAR_COUNT: usize = 16;

/// Default emission cadence (`40 ms` = `25 Hz`) for [`WaveformMeter`].
pub const DEFAULT_WAVEFORM_INTERVAL_MS: u32 = 40;

/// Underlying OS or virtual backend providing a [`LiveMicDevice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveMicBackendKind {
    /// Linux `PipeWire` (`pw-record` / `pactl`).
    PipeWire,
    /// Linux `PulseAudio` (`parec` / `pactl`).
    PulseAudio,
    /// Cross-platform `ffmpeg` capture fallback.
    Ffmpeg,
    /// Native `cpal` host backend (`--features native-audio`).
    Cpal,
    /// macOS `CoreAudio` / `AVFoundation` metadata discovery.
    CoreAudio,
    /// Headless deterministic fallback ([`SyntheticAudioBackend`]).
    Synthetic,
}

/// Metadata describing an available audio input device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveMicDevice {
    /// Stable OS source identifier (e.g. PipeWire/PulseAudio source name or device ID).
    pub id: String,
    /// Human-readable device label.
    pub name: String,
    /// Backend that discovered or serves this device.
    pub backend: LiveMicBackendKind,
    /// Native or preferred sample rate in Hz.
    pub sample_rate: u32,
    /// Input channel count.
    pub channels: u16,
    /// Whether this device is the current OS default input source.
    pub is_default: bool,
    /// Whether this source is an output loopback monitor rather than a physical microphone.
    pub is_monitor: bool,
}

impl LiveMicDevice {
    /// Returns the headless fallback descriptor used when no OS capture device is available.
    pub fn synthetic_fallback() -> Self {
        Self {
            id: "synthetic-default".to_owned(),
            name: "Synthetic Headless Microphone".to_owned(),
            backend: LiveMicBackendKind::Synthetic,
            sample_rate: SAMPLE_RATE_16K,
            channels: 1,
            is_default: true,
            is_monitor: false,
        }
    }
}

/// Enumerates live audio input devices across Linux `PipeWire`/`PulseAudio`, macOS `CoreAudio`,
/// Windows, or `cpal` (when `native-audio` is enabled).
///
/// Gracefully falls back to a single [`LiveMicDevice::synthetic_fallback`] entry in headless
/// CI environments without audio hardware so callers always receive a usable device list.
pub fn list_input_devices() -> Vec<LiveMicDevice> {
    let mut devices = Vec::new();

    #[cfg(feature = "native-audio")]
    {
        devices.extend(probe_cpal_input_devices());
    }

    #[cfg(target_os = "linux")]
    if devices.is_empty() {
        devices.extend(probe_linux_pactl_sources());
    }

    #[cfg(target_os = "macos")]
    if devices.is_empty() {
        devices.extend(probe_macos_coreaudio_devices());
    }

    #[cfg(target_os = "windows")]
    if devices.is_empty() {
        devices.extend(probe_windows_dshow_devices());
    }

    if devices.is_empty() {
        devices.push(LiveMicDevice::synthetic_fallback());
    }
    devices
}

/// Asynchronous wrapper around [`list_input_devices`] running OS device probing on a blocking
/// thread pool so async runtimes never stall.
pub async fn list_input_devices_async() -> Vec<LiveMicDevice> {
    tokio::task::spawn_blocking(list_input_devices)
        .await
        .unwrap_or_else(|_| vec![LiveMicDevice::synthetic_fallback()])
}

/// Parses `pactl list short sources` output into [`LiveMicDevice`] entries, skipping `.monitor`
/// loopback sinks so physical microphones (such as USB webcams and headsets) are prioritized.
pub fn parse_pactl_short_sources(stdout: &str, default_source: Option<&str>) -> Vec<LiveMicDevice> {
    let default_trimmed = default_source.map(str::trim).filter(|s| !s.is_empty());
    let mut devices = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 2 {
            continue;
        }
        let source_name = cols[1].trim();
        if source_name.is_empty() {
            continue;
        }
        let is_monitor = source_name.ends_with(".monitor") || source_name.contains(".monitor.");
        if is_monitor || crate::pipewire_aec::is_internal_symbiosis_aec_node(source_name) {
            continue;
        }

        let driver = cols.get(2).copied().unwrap_or("");
        let backend = if driver.eq_ignore_ascii_case("pipewire")
            || driver.to_ascii_lowercase().contains("pipewire")
        {
            LiveMicBackendKind::PipeWire
        } else {
            LiveMicBackendKind::PulseAudio
        };

        let (channels, sample_rate) = cols
            .get(3)
            .map_or((1, SAMPLE_RATE_16K), |spec| parse_pactl_sample_spec(spec));

        let is_default = default_trimmed == Some(source_name);
        devices.push(LiveMicDevice {
            id: source_name.to_owned(),
            name: humanize_source_name(source_name),
            backend,
            sample_rate,
            channels,
            is_default,
            is_monitor: false,
        });
    }

    // If no device matched the default source explicitly, promote the first microphone as default.
    if !devices.is_empty() && !devices.iter().any(|d| d.is_default) {
        devices[0].is_default = true;
    }

    // Place the default device first for ergonomic UI presentation.
    devices.sort_by_key(|d| !d.is_default);
    devices
}

fn parse_pactl_sample_spec(spec: &str) -> (u16, u32) {
    let mut channels = 1_u16;
    let mut sample_rate = SAMPLE_RATE_16K;
    for token in spec.split_whitespace() {
        if let Some(ch_str) = token.strip_suffix("ch")
            && let Ok(ch) = ch_str.parse::<u16>()
        {
            channels = ch.max(1);
        } else if let Some(hz_str) = token
            .strip_suffix("Hz")
            .or_else(|| token.strip_suffix("hz"))
            && let Ok(hz) = hz_str.parse::<u32>()
        {
            sample_rate = hz.max(8_000);
        }
    }
    (channels, sample_rate)
}

fn humanize_source_name(source_name: &str) -> String {
    let stripped = source_name
        .strip_prefix("alsa_input.")
        .or_else(|| source_name.strip_prefix("bluez_input."))
        .unwrap_or(source_name);
    stripped.replace(['_', '.'], " ")
}

/// Parses `system_profiler SPAudioDataType -json` output on macOS into [`LiveMicDevice`]s.
pub fn parse_macos_system_profiler_audio(json_text: &str) -> Vec<LiveMicDevice> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return Vec::new();
    };
    let Some(groups) = root
        .get("SPAudioDataType")
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };

    let mut devices = Vec::new();
    for group in groups {
        let Some(items) = group.get("_items").and_then(serde_json::Value::as_array) else {
            continue;
        };
        for item in items {
            let input_channels = item
                .get("coreaudio_device_input")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            if input_channels == 0 {
                continue;
            }
            let name = item
                .get("_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("CoreAudio Input")
                .to_owned();
            let sample_rate = item
                .get("coreaudio_device_srate")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(48_000);
            let is_default = item
                .get("coreaudio_default_audio_input_device")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("spaudio_yes"));
            let channels = u16::try_from(input_channels).unwrap_or(1).max(1);
            devices.push(LiveMicDevice {
                id: name.clone(),
                name,
                backend: LiveMicBackendKind::CoreAudio,
                sample_rate,
                channels,
                is_default,
                is_monitor: false,
            });
        }
    }

    if !devices.is_empty() && !devices.iter().any(|d| d.is_default) {
        devices[0].is_default = true;
    }
    devices.sort_by_key(|d| !d.is_default);
    devices
}

#[cfg(feature = "native-audio")]
fn probe_cpal_input_devices() -> Vec<LiveMicDevice> {
    use cpal::traits::{DeviceTrait, HostTrait};

    let host = cpal::default_host();
    let default_name = host.default_input_device().and_then(|d| d.name().ok());
    let Ok(iter) = host.input_devices() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for device in iter {
        let Ok(name) = device.name() else {
            continue;
        };
        let (channels, sample_rate) = device
            .default_input_config()
            .map_or((1, SAMPLE_RATE_16K), |cfg| {
                (cfg.channels().max(1), cfg.sample_rate().0)
            });
        let is_default = default_name.as_deref() == Some(name.as_str());
        out.push(LiveMicDevice {
            id: name.clone(),
            name,
            backend: LiveMicBackendKind::Cpal,
            sample_rate,
            channels,
            is_default,
            is_monitor: false,
        });
    }
    out.sort_by_key(|d| !d.is_default);
    out
}

#[cfg(target_os = "linux")]
fn probe_linux_pactl_sources() -> Vec<LiveMicDevice> {
    let default_source = Command::new("pactl")
        .arg("get-default-source")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned());

    let Ok(output) = Command::new("pactl")
        .args(["list", "short", "sources"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_pactl_short_sources(&stdout, default_source.as_deref())
}

#[cfg(target_os = "macos")]
fn probe_macos_coreaudio_devices() -> Vec<LiveMicDevice> {
    let Ok(output) = Command::new("system_profiler")
        .args(["SPAudioDataType", "-json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_macos_system_profiler_audio(&stdout)
}

#[cfg(target_os = "windows")]
fn probe_windows_dshow_devices() -> Vec<LiveMicDevice> {
    let Ok(output) = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-list_devices",
            "true",
            "-f",
            "dshow",
            "-i",
            "dummy",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    parse_windows_ffmpeg_dshow_audio(&stderr)
}

/// Parses `ffmpeg -list_devices true -f dshow -i dummy` stderr output on Windows into audio
/// input [`LiveMicDevice`] entries.
pub fn parse_windows_ffmpeg_dshow_audio(stderr: &str) -> Vec<LiveMicDevice> {
    let mut devices = Vec::new();
    for line in stderr.lines() {
        if !line.contains("(audio)") {
            continue;
        }
        let Some(first_quote) = line.find('"') else {
            continue;
        };
        let rest = &line[first_quote + 1..];
        let Some(end_quote) = rest.find('"') else {
            continue;
        };
        let name = rest[..end_quote].trim();
        if name.is_empty() {
            continue;
        }
        devices.push(LiveMicDevice {
            id: name.to_owned(),
            name: name.to_owned(),
            backend: LiveMicBackendKind::Ffmpeg,
            sample_rate: SAMPLE_RATE_16K,
            channels: 1,
            is_default: devices.is_empty(),
            is_monitor: false,
        });
    }
    devices
}

/// Concrete subprocess command specification used by [`PipeWireSubprocessMic`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubprocessCaptureCommand {
    /// Executable path or name (e.g. `pw-record`, `parec`, `ffmpeg`).
    pub program: PathBuf,
    /// Arguments producing raw mono `PCM16LE` on stdout.
    pub args: Vec<String>,
    /// Backend label reported in logs and telemetry.
    pub backend: LiveMicBackendKind,
}

impl SubprocessCaptureCommand {
    /// Builds a `pw-record` raw mono `PCM16LE` capture command (`16 kHz` default).
    pub fn pw_record(sample_rate: u32, input_device: Option<&str>) -> Self {
        let mut args = vec![
            "--raw".to_owned(),
            "--format".to_owned(),
            "s16".to_owned(),
            "--rate".to_owned(),
            sample_rate.to_string(),
            "--channels".to_owned(),
            "1".to_owned(),
            "--latency".to_owned(),
            format!("{FRAME_DURATION_MS}ms"),
        ];
        if let Some(dev) = input_device.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--target".to_owned());
            args.push(dev.to_owned());
        }
        args.push("-".to_owned());
        Self {
            program: PathBuf::from("pw-record"),
            args,
            backend: LiveMicBackendKind::PipeWire,
        }
    }

    /// Builds a `parec` raw mono `PCM16LE` capture command with crisp `20 ms` latency.
    pub fn parec(sample_rate: u32, input_device: Option<&str>) -> Self {
        let mut args = vec![
            "--format=s16le".to_owned(),
            format!("--rate={sample_rate}"),
            "--channels=1".to_owned(),
            "--raw".to_owned(),
            format!("--latency-msec={FRAME_DURATION_MS}"),
        ];
        if let Some(dev) = input_device.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("-d".to_owned());
            args.push(dev.to_owned());
        }
        Self {
            program: PathBuf::from("parec"),
            args,
            backend: LiveMicBackendKind::PulseAudio,
        }
    }

    /// Builds an OS-appropriate `ffmpeg` raw mono `PCM16LE` capture command.
    pub fn ffmpeg(sample_rate: u32, input_device: Option<&str>) -> Self {
        let rate_str = sample_rate.to_string();
        let dev = input_device.map(str::trim).filter(|s| !s.is_empty());
        let args = if cfg!(target_os = "macos") {
            let input_spec = dev.map_or_else(|| ":0".to_owned(), |d| format!(":{d}"));
            vec![
                "-hide_banner".to_owned(),
                "-loglevel".to_owned(),
                "error".to_owned(),
                "-f".to_owned(),
                "avfoundation".to_owned(),
                "-i".to_owned(),
                input_spec,
                "-ac".to_owned(),
                "1".to_owned(),
                "-ar".to_owned(),
                rate_str,
                "-f".to_owned(),
                "s16le".to_owned(),
                "-".to_owned(),
            ]
        } else if cfg!(target_os = "windows") {
            let input_spec =
                dev.map_or_else(|| "audio=default".to_owned(), |d| format!("audio={d}"));
            vec![
                "-hide_banner".to_owned(),
                "-loglevel".to_owned(),
                "error".to_owned(),
                "-f".to_owned(),
                "dshow".to_owned(),
                "-i".to_owned(),
                input_spec,
                "-ac".to_owned(),
                "1".to_owned(),
                "-ar".to_owned(),
                rate_str,
                "-f".to_owned(),
                "s16le".to_owned(),
                "-".to_owned(),
            ]
        } else {
            let input_spec = dev.unwrap_or("default").to_owned();
            vec![
                "-hide_banner".to_owned(),
                "-loglevel".to_owned(),
                "error".to_owned(),
                "-f".to_owned(),
                "pulse".to_owned(),
                "-i".to_owned(),
                input_spec,
                "-ac".to_owned(),
                "1".to_owned(),
                "-ar".to_owned(),
                rate_str,
                "-f".to_owned(),
                "s16le".to_owned(),
                "-".to_owned(),
            ]
        };

        Self {
            program: PathBuf::from("ffmpeg"),
            args,
            backend: LiveMicBackendKind::Ffmpeg,
        }
    }

    /// Resolves the best available zero-C-dep capture command on the current machine in order:
    /// `pw-record` -> `parec` -> `ffmpeg`.
    pub fn resolve_available(sample_rate: u32, input_device: Option<&str>) -> Option<Self> {
        if find_executable_in_path("pw-record").is_some() {
            return Some(Self::pw_record(sample_rate, input_device));
        }
        if find_executable_in_path("parec").is_some() {
            return Some(Self::parec(sample_rate, input_device));
        }
        if find_executable_in_path("ffmpeg").is_some() {
            return Some(Self::ffmpeg(sample_rate, input_device));
        }
        None
    }
}

/// Configuration for [`PipeWireSubprocessMic`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeWireSubprocessConfig {
    /// Core capture framing and ring configuration (default `16 kHz`, `20 ms`, `128` frames).
    pub device: AudioDeviceConfig,
    /// Optional explicit capture command (if `None`, auto-resolves `pw-record` -> `parec` -> `ffmpeg`).
    pub command_override: Option<SubprocessCaptureCommand>,
    /// Maximum consecutive automatic restarts after unexpected stream disconnect / EOF.
    pub max_restart_attempts: u32,
    /// Backoff delay in milliseconds before respawning after a disconnect.
    pub restart_backoff_ms: u64,
    /// Timeout waiting for a frame in [`AudioDeviceBackend::next_frame`] (milliseconds).
    pub read_timeout_ms: u64,
}

impl Default for PipeWireSubprocessConfig {
    fn default() -> Self {
        Self {
            device: AudioDeviceConfig::default(),
            command_override: None,
            max_restart_attempts: 5,
            restart_backoff_ms: 250,
            read_timeout_ms: 2_000,
        }
    }
}

/// Zero-C-dependency live microphone capture backend spawning `pw-record` (falling back to
/// `parec` or `ffmpeg`) and streaming continuous `20 ms` (`320`-sample / `640`-byte at `16 kHz`)
/// mono `PCM16LE` frames into a bounded [`AudioRingBuffer`].
///
/// Guarantees deterministic async child-process termination on [`AudioDeviceBackend::stop`] /
/// [`Drop`] (zero blocking `child.wait()` or `thread::join()` on Tokio worker threads) and
/// automatic recovery when the underlying OS audio route disconnects.
pub struct PipeWireSubprocessMic {
    config: PipeWireSubprocessConfig,
    ring: AudioRingBuffer,
    frame_notify: Arc<Notify>,
    stop_flag: Arc<AtomicBool>,
    shutdown_tx: Option<watch::Sender<bool>>,
    running: bool,
    headphone_output: bool,
    reader_task: Option<JoinHandle<()>>,
    reconnect_count: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    active_command: Option<SubprocessCaptureCommand>,
}

impl PipeWireSubprocessMic {
    /// Creates a new [`PipeWireSubprocessMic`] backed by a bounded [`AudioRingBuffer`].
    pub fn new(config: PipeWireSubprocessConfig) -> Self {
        let ring = AudioRingBuffer::new(
            config.device.ring_capacity_frames,
            RingOverflowPolicy::OverwriteOldest,
        );
        Self {
            config,
            ring,
            frame_notify: Arc::new(Notify::new()),
            stop_flag: Arc::new(AtomicBool::new(false)),
            shutdown_tx: None,
            running: false,
            headphone_output: false,
            reader_task: None,
            reconnect_count: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            active_command: None,
        }
    }

    /// Creates a [`PipeWireSubprocessMic`] with default `16 kHz` / `20 ms` `PipeWire` settings.
    pub fn default_16k() -> Self {
        Self::new(PipeWireSubprocessConfig::default())
    }

    /// Returns a handle to the underlying bounded [`AudioRingBuffer`].
    pub fn ring_buffer(&self) -> AudioRingBuffer {
        self.ring.clone()
    }

    /// Returns the number of automatic disconnect recoveries performed so far.
    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::Acquire)
    }

    /// Returns the resolved capture command currently in use (after [`AudioDeviceBackend::start`]).
    pub fn active_command(&self) -> Option<&SubprocessCaptureCommand> {
        self.active_command.as_ref()
    }

    /// Returns `true` if the capture task and subprocess are active.
    pub const fn is_running(&self) -> bool {
        self.running
    }

    fn resolve_command(&self) -> Result<SubprocessCaptureCommand, AudioError> {
        if let Some(ref custom) = self.config.command_override {
            return Ok(custom.clone());
        }
        SubprocessCaptureCommand::resolve_available(
            self.config.device.target_sample_rate,
            self.config.device.input_device_name.as_deref(),
        )
        .ok_or_else(|| {
            AudioError::DeviceUnavailable(
                "no subprocess audio capture binary found (tried pw-record, parec, ffmpeg)"
                    .to_owned(),
            )
        })
    }

    fn signal_stop_nonblocking(&mut self) {
        self.running = false;
        self.stop_flag.store(true, Ordering::Release);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.frame_notify.notify_waiters();
    }
}

impl Drop for PipeWireSubprocessMic {
    fn drop(&mut self) {
        self.signal_stop_nonblocking();
        if let Some(task) = self.reader_task.take() {
            // Aborting the async task drops `tokio::process::Child` (which has `kill_on_drop(true)`)
            // cleanly without ever blocking a Tokio worker thread!
            task.abort();
        }
    }
}

#[async_trait]
impl AudioDeviceBackend for PipeWireSubprocessMic {
    fn backend_name(&self) -> &'static str {
        match self.active_command.as_ref().map(|c| c.backend) {
            Some(LiveMicBackendKind::PulseAudio) => "pulseaudio_subprocess",
            Some(LiveMicBackendKind::Ffmpeg) => "ffmpeg_subprocess",
            _ => "pipewire_subprocess",
        }
    }

    fn sample_rate(&self) -> u32 {
        self.config.device.target_sample_rate
    }

    async fn start(&mut self) -> Result<(), AudioError> {
        if self.running {
            return Ok(());
        }
        let command = self.resolve_command()?;

        // Spawn the initial async child immediately so missing binaries fail fast inside `start()`.
        let initial_child = spawn_async_capture_child(&command)?;

        self.stop_flag.store(false, Ordering::Release);
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = None;
        }
        self.active_command = Some(command.clone());

        let frame_samples = frame_samples_for_rate(
            self.config.device.target_sample_rate,
            self.config.device.frame_duration_ms,
        )
        .max(1);
        let frame_bytes = frame_samples * 2;
        let sample_rate = self.config.device.target_sample_rate;
        let max_restarts = self.config.max_restart_attempts;
        let backoff = Duration::from_millis(self.config.restart_backoff_ms.max(10));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ring = self.ring.clone();
        let notify = Arc::clone(&self.frame_notify);
        let stop_flag = Arc::clone(&self.stop_flag);
        let reconnects = Arc::clone(&self.reconnect_count);
        let last_err = Arc::clone(&self.last_error);

        let task = tokio::spawn(async move {
            run_async_subprocess_capture_loop(
                initial_child,
                command,
                sample_rate,
                frame_bytes,
                max_restarts,
                backoff,
                ring,
                notify,
                stop_flag,
                shutdown_rx,
                reconnects,
                last_err,
            )
            .await;
        });

        self.shutdown_tx = Some(shutdown_tx);
        self.reader_task = Some(task);
        self.running = true;
        Ok(())
    }

    async fn stop(&mut self) -> Result<(), AudioError> {
        self.signal_stop_nonblocking();
        if let Some(mut task) = self.reader_task.take()
            && tokio::time::timeout(Duration::from_millis(500), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        Ok(())
    }

    async fn next_frame(&mut self) -> Result<Pcm16Frame, AudioError> {
        if !self.running {
            return Err(AudioError::DeviceUnavailable(
                "PipeWireSubprocessMic is not started".to_owned(),
            ));
        }

        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(self.config.read_timeout_ms.max(50));

        loop {
            // Register the Notify waiter BEFORE checking the ring/error/stop state to eliminate
            // any lost-wakeup race between `try_pop()` and `.notified().await`!
            let notified = self.frame_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some(frame) = self.ring.try_pop() {
                return Ok(frame);
            }
            if let Ok(mut guard) = self.last_error.lock()
                && let Some(err) = guard.take()
            {
                return Err(AudioError::DeviceUnavailable(err));
            }
            if self.stop_flag.load(Ordering::Acquire) {
                return Err(AudioError::DeviceUnavailable(
                    "PipeWireSubprocessMic stopped".to_owned(),
                ));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(AudioError::DeviceUnavailable(
                    "timed out waiting for live microphone frame".to_owned(),
                ));
            }
            let _ = tokio::time::timeout(remaining, notified).await;
        }
    }

    async fn handle_route_change(
        &mut self,
        event: AudioRouteEvent,
    ) -> Result<RouteRecoveryAction, AudioError> {
        let (headphone, summary, new_device) = match &event {
            AudioRouteEvent::DefaultDeviceChanged {
                device_name,
                is_headphones,
            } => (
                *is_headphones,
                format!("rebound subprocess mic to {device_name}"),
                Some(device_name.clone()),
            ),
            AudioRouteEvent::BluetoothHfpScoActivated {
                device_name,
                sco_sample_rate,
            } => (
                true,
                format!(
                    "rebound subprocess mic for Bluetooth HFP/SCO {device_name} ({sco_sample_rate} Hz)"
                ),
                Some(device_name.clone()),
            ),
            AudioRouteEvent::BluetoothA2dpRestored {
                device_name,
                sample_rate,
            } => (
                true,
                format!(
                    "rebound subprocess mic after Bluetooth A2DP restore {device_name} ({sample_rate} Hz)"
                ),
                None,
            ),
            AudioRouteEvent::StreamDisconnected { reason } => (
                self.headphone_output,
                format!("restarted subprocess mic after disconnect: {reason}"),
                None,
            ),
        };

        self.headphone_output = headphone;
        if self.config.command_override.is_none()
            && let Some(dev) = new_device
        {
            self.config.device.input_device_name = Some(dev);
        }

        let was_running = self.running;
        if was_running {
            self.stop().await?;
            self.start().await?;
        }

        Ok(RouteRecoveryAction {
            reinitialized: was_running,
            headphone_bypass_recommended: headphone,
            active_hardware_rate: self.config.device.target_sample_rate,
            summary,
        })
    }

    fn is_headphone_output(&self) -> bool {
        self.headphone_output
    }
}

#[async_trait]
impl AudioCapture for PipeWireSubprocessMic {
    async fn read_pcm_frame(&mut self) -> Result<Vec<f32>, AudioError> {
        let frame = self.next_frame().await?;
        Ok(frame.to_f32())
    }
}

fn spawn_async_capture_child(
    cmd_spec: &SubprocessCaptureCommand,
) -> Result<tokio::process::Child, AudioError> {
    let mut cmd = tokio::process::Command::new(&cmd_spec.program);
    cmd.args(&cmd_spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    cmd.spawn().map_err(|e| {
        AudioError::DeviceUnavailable(format!(
            "failed to spawn audio capture subprocess '{}': {e}",
            cmd_spec.program.display()
        ))
    })
}

async fn kill_async_child(child: &mut tokio::process::Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

#[allow(clippy::too_many_arguments)]
async fn run_async_subprocess_capture_loop(
    initial_child: tokio::process::Child,
    command: SubprocessCaptureCommand,
    sample_rate: u32,
    frame_bytes: usize,
    max_restarts: u32,
    backoff: Duration,
    ring: AudioRingBuffer,
    notify: Arc<Notify>,
    stop_flag: Arc<AtomicBool>,
    mut shutdown_rx: watch::Receiver<bool>,
    reconnect_count: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
) {
    let mut clock = MonotonicClock::realtime();
    let mut sequence = 0_u64;
    let mut consecutive_restarts = 0_u32;
    let mut pending_child = Some(initial_child);
    let mut buf = vec![0_u8; frame_bytes];

    while !stop_flag.load(Ordering::Acquire) && !*shutdown_rx.borrow() {
        let mut child = match pending_child.take() {
            Some(c) => c,
            None => match spawn_async_capture_child(&command) {
                Ok(c) => c,
                Err(err) => {
                    consecutive_restarts = consecutive_restarts.saturating_add(1);
                    if consecutive_restarts > max_restarts {
                        if let Ok(mut guard) = last_error.lock() {
                            *guard = Some(err.to_string());
                        }
                        notify.notify_one();
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        () = tokio::time::sleep(backoff) => {}
                    }
                    continue;
                }
            },
        };

        let Some(mut stdout) = child.stdout.take() else {
            kill_async_child(&mut child).await;
            if let Ok(mut guard) = last_error.lock() {
                *guard = Some("audio capture subprocess stdout pipe unavailable".to_owned());
            }
            notify.notify_one();
            break;
        };

        let mut got_frame_in_session = false;
        while !stop_flag.load(Ordering::Acquire) && !*shutdown_rx.borrow() {
            let read_res = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                res = stdout.read_exact(&mut buf) => res,
            };
            match read_res {
                Ok(_) => {
                    got_frame_in_session = true;
                    consecutive_restarts = 0;
                    let ts = clock.now_us();
                    let seq = sequence;
                    sequence = sequence.saturating_add(1);
                    if let Ok(frame) = Pcm16Frame::from_le_bytes(&buf, sample_rate, ts, seq) {
                        let _ = ring.push(frame);
                        notify.notify_one();
                    }
                }
                Err(_) => {
                    // Subprocess closed stdout (device unplugged / PipeWire daemon restarted).
                    break;
                }
            }
        }

        // Clean up exited/broken child before checking restart policy.
        kill_async_child(&mut child).await;

        if stop_flag.load(Ordering::Acquire) || *shutdown_rx.borrow() {
            break;
        }

        consecutive_restarts = consecutive_restarts.saturating_add(1);
        if consecutive_restarts > max_restarts {
            if let Ok(mut guard) = last_error.lock() {
                *guard = Some(format!(
                    "audio capture subprocess '{}' disconnected after {max_restarts} recovery attempts",
                    command.program.display()
                ));
            }
            notify.notify_one();
            break;
        }

        if got_frame_in_session {
            tracing::warn!(
                program = %command.program.display(),
                attempt = consecutive_restarts,
                "live microphone stream disconnected; attempting automatic recovery"
            );
        }
        reconnect_count.fetch_add(1, Ordering::AcqRel);
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            () = tokio::time::sleep(backoff) => {}
        }
    }
    notify.notify_waiters();
}

/// Structured result from a bounded native microphone diagnostic capture test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MicTestReport {
    /// Whether the native audio backend opened and captured real frames cleanly.
    pub ok: bool,
    /// Human-readable device label that was tested.
    pub device_name: String,
    /// Capture backend name (e.g. `pipewire_subprocess`, `pulseaudio_subprocess`, `cpal`, `ffmpeg_subprocess`).
    pub backend: String,
    /// Actual sample rate used for capture in Hz.
    pub sample_rate: u32,
    /// Number of input channels captured.
    pub channels: u16,
    /// Actual bounded capture duration in milliseconds.
    pub duration_ms: u64,
    /// Number of 20 ms PCM16 frames captured during the test window.
    pub frames_captured: usize,
    /// Aggregate RMS loudness across captured frames in dBFS (`[-96.0, 0.0]`).
    pub rms_dbfs: f32,
    /// Peak sample amplitude across captured frames in dBFS (`[-96.0, 0.0]`).
    pub peak_dbfs: f32,
    /// Normalized 0..=100 visual meter peak level derived from `peak_dbfs`.
    pub peak_level_pct: u8,
    /// 16-bar smoothed spectrum snapshot in `8..=100` for UI display.
    pub waveform_bars: Vec<u8>,
    /// True when real non-silent audio frames were captured (`frames_captured > 0 && peak_dbfs > -85.0`).
    pub signal_detected: bool,
    /// Human-readable status summary.
    pub message: String,
    /// Optional actionable error detail when `ok == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Runs a bounded cross-OS native microphone capture test (`300..=2500 ms`, default `900 ms`)
/// directly via `symbiosis-audio` (`cpal` when `native-audio` is enabled, or `PipeWire`/`PulseAudio`/`ffmpeg`
/// subprocess capture) without touching any `WebView` `getUserMedia` APIs or requiring cloud API keys.
///
/// Guarantees a strict wall-clock bound and clean backend teardown even if the device is silent,
/// disconnected, or absent (e.g. headless CI).
#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
pub async fn run_bounded_mic_test(device_name: Option<&str>, duration_ms: u64) -> MicTestReport {
    let clamped_ms = duration_ms.clamp(300, 2_500);
    let devices = list_input_devices_async().await;
    let real_devices: Vec<LiveMicDevice> = devices
        .into_iter()
        .filter(|d| d.backend != LiveMicBackendKind::Synthetic)
        .collect();

    let requested = device_name.map(str::trim).filter(|s| !s.is_empty());
    let selected = if let Some(req_dev) = requested {
        real_devices
            .iter()
            .find(|d| d.id == req_dev || d.name.eq_ignore_ascii_case(req_dev))
            .cloned()
    } else {
        real_devices
            .iter()
            .find(|d| d.is_default)
            .or_else(|| real_devices.first())
            .cloned()
    };

    let Some(device) = selected else {
        let err_msg = match requested {
            Some(req_dev) => format!(
                "Requested microphone '{req_dev}' was not found. Connect a microphone or choose the system default input."
            ),
            None => "No physical microphone detected on this system. Connect a USB/built-in mic and check PipeWire/OS audio settings.".to_owned(),
        };
        return MicTestReport {
            ok: false,
            device_name: requested.unwrap_or("None detected").to_owned(),
            backend: "none".to_owned(),
            sample_rate: SAMPLE_RATE_16K,
            channels: 1,
            duration_ms: 0,
            frames_captured: 0,
            rms_dbfs: MIN_DBFS,
            peak_dbfs: MIN_DBFS,
            peak_level_pct: 0,
            waveform_bars: vec![8; WAVEFORM_BAR_COUNT],
            signal_detected: false,
            message: err_msg.clone(),
            error: Some(err_msg),
        };
    };

    let capture_cfg = AudioDeviceConfig {
        target_sample_rate: SAMPLE_RATE_16K,
        frame_duration_ms: FRAME_DURATION_MS,
        input_device_name: Some(device.id.clone()),
        ..AudioDeviceConfig::default()
    };

    let mut backend = open_best_live_backend(capture_cfg);
    let backend_label = backend.backend_name().to_owned();
    let sample_rate = backend.sample_rate();

    if backend_label == "synthetic" {
        let err_msg = format!(
            "Microphone '{}' detected, but no native capture backend (pw-record, parec, ffmpeg, or cpal) is available.",
            device.name
        );
        return MicTestReport {
            ok: false,
            device_name: device.name,
            backend: backend_label,
            sample_rate,
            channels: device.channels,
            duration_ms: 0,
            frames_captured: 0,
            rms_dbfs: MIN_DBFS,
            peak_dbfs: MIN_DBFS,
            peak_level_pct: 0,
            waveform_bars: vec![8; WAVEFORM_BAR_COUNT],
            signal_detected: false,
            message: err_msg.clone(),
            error: Some(err_msg),
        };
    }

    let started = tokio::time::Instant::now();
    if let Err(err) = backend.start().await {
        let err_msg = format!(
            "Failed to open microphone '{}' via {backend_label}: {err}",
            device.name
        );
        return MicTestReport {
            ok: false,
            device_name: device.name,
            backend: backend_label,
            sample_rate,
            channels: device.channels,
            duration_ms: 0,
            frames_captured: 0,
            rms_dbfs: MIN_DBFS,
            peak_dbfs: MIN_DBFS,
            peak_level_pct: 0,
            waveform_bars: vec![8; WAVEFORM_BAR_COUNT],
            signal_detected: false,
            message: err_msg.clone(),
            error: Some(err_msg),
        };
    }

    let target_frames =
        usize::try_from((clamped_ms / u64::from(FRAME_DURATION_MS)).max(1)).unwrap_or(45);
    let overall_deadline = started + Duration::from_millis(clamped_ms.saturating_add(650));

    let mut meter = WaveformMeter::new(sample_rate);
    let mut frames_captured = 0_usize;
    let mut sum_sq = 0.0_f64;
    let mut total_samples = 0_usize;
    let mut max_peak = 0.0_f32;
    let mut latest_bars = [0.0_f32; WAVEFORM_BAR_COUNT];
    let mut read_error: Option<String> = None;

    while frames_captured < target_frames {
        let now = tokio::time::Instant::now();
        if now >= overall_deadline {
            break;
        }
        let remaining = overall_deadline.saturating_duration_since(now);
        let step_timeout = remaining.min(Duration::from_millis(600));
        match tokio::time::timeout(step_timeout, backend.next_frame()).await {
            Ok(Ok(frame)) => {
                frames_captured += 1;
                let reading = measure_pcm16(&frame.samples);
                if reading.peak.is_finite() && reading.peak > max_peak {
                    max_peak = reading.peak;
                }
                for &s in &frame.samples {
                    let norm = f64::from(s) / 32_768.0;
                    sum_sq += norm * norm;
                }
                total_samples += frame.samples.len();
                if let Some(wf) = meter.push_pcm16(&frame.samples) {
                    latest_bars = wf.bars;
                }
            }
            Ok(Err(err)) => {
                read_error = Some(err.to_string());
                break;
            }
            Err(_) => {
                // Bounded timeout waiting for frame; break cleanly if overall deadline reached.
                if tokio::time::Instant::now() >= overall_deadline {
                    break;
                }
            }
        }
    }

    let _ = backend.stop().await;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(clamped_ms);

    if frames_captured == 0 {
        let err_msg = read_error.map_or_else(
            || {
                format!(
                    "Microphone '{}' opened via {backend_label}, but no audio frames arrived within {} ms (check if mic is muted or in use).",
                    device.name, elapsed_ms
                )
            },
            |e| format!("Microphone '{}' capture failed: {e}", device.name),
        );
        return MicTestReport {
            ok: false,
            device_name: device.name,
            backend: backend_label,
            sample_rate,
            channels: 1,
            duration_ms: elapsed_ms,
            frames_captured: 0,
            rms_dbfs: MIN_DBFS,
            peak_dbfs: MIN_DBFS,
            peak_level_pct: 0,
            waveform_bars: vec![8; WAVEFORM_BAR_COUNT],
            signal_detected: false,
            message: err_msg.clone(),
            error: Some(err_msg),
        };
    }

    let rms_amp = if total_samples > 0 {
        (sum_sq / (total_samples as f64)).sqrt() as f32
    } else {
        0.0
    };
    let rms_dbfs = amplitude_to_dbfs(rms_amp).clamp(MIN_DBFS, 0.0);
    let peak_dbfs = amplitude_to_dbfs(max_peak).clamp(MIN_DBFS, 0.0);
    // Map [-60 dBFS, -3 dBFS] onto [0%, 100%] so normal room/voice levels display clearly.
    let peak_level_pct = (((peak_dbfs + 60.0) / 57.0).clamp(0.0, 1.0) * 100.0).round() as u8;
    let signal_detected = peak_dbfs > -85.0;

    let waveform_bars: Vec<u8> = latest_bars
        .iter()
        .map(|&v| {
            let clamped = if v.is_finite() {
                v.clamp(0.0, 1.0)
            } else {
                0.0
            };
            (8.0 + clamped * 92.0).round() as u8
        })
        .collect();

    let message = if signal_detected {
        format!(
            "Microphone OK: {} ({sample_rate} Hz, {frames_captured} frames, RMS {rms_dbfs:.1} dBFS, Peak {peak_dbfs:.1} dBFS)",
            device.name
        )
    } else {
        format!(
            "Microphone captured {frames_captured} frames from {}, but signal is near digital silence ({peak_dbfs:.1} dBFS) — check hardware mute switch or input gain",
            device.name
        )
    };

    MicTestReport {
        ok: true,
        device_name: device.name,
        backend: backend_label,
        sample_rate,
        channels: 1,
        duration_ms: elapsed_ms,
        frames_captured,
        rms_dbfs,
        peak_dbfs,
        peak_level_pct,
        waveform_bars,
        signal_detected,
        message,
        error: None,
    }
}

/// Opens the best available live microphone backend for the current machine, gracefully falling
/// back to [`SyntheticAudioBackend`] in headless CI environments.
pub fn open_best_live_backend(config: AudioDeviceConfig) -> Box<dyn AudioDeviceBackend> {
    let devices = list_input_devices();
    let has_real_device = devices
        .iter()
        .any(|d| d.backend != LiveMicBackendKind::Synthetic);

    if !has_real_device {
        return Box::new(SyntheticAudioBackend::new(config));
    }

    #[cfg(feature = "native-audio")]
    {
        Box::new(crate::capture::native::CpalAudioBackend::new(config))
    }

    #[cfg(not(feature = "native-audio"))]
    {
        if SubprocessCaptureCommand::resolve_available(
            config.target_sample_rate,
            config.input_device_name.as_deref(),
        )
        .is_some()
        {
            return Box::new(PipeWireSubprocessMic::new(PipeWireSubprocessConfig {
                device: config,
                ..PipeWireSubprocessConfig::default()
            }));
        }
        Box::new(SyntheticAudioBackend::new(config))
    }
}

/// Single `40 ms` waveform snapshot produced by [`WaveformMeter`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WaveformFrame {
    /// 16 smoothed normalized acoustic spectrum bars in `0.0..=1.0`.
    pub bars: [f32; WAVEFORM_BAR_COUNT],
    /// Frame loudness in dBFS (`[MIN_DBFS, 0.0]`), guaranteed finite.
    pub rms_db: f32,
    /// Peak sample amplitude in `0.0..=1.0`.
    pub peak: f32,
}

/// Real-time 16-bar acoustic spectrum & envelope meter emitting smooth `[f32; 16]` frames every
/// `40 ms` (`25 Hz`) for the Liquid Glass Floating Dynamic Island.
#[derive(Debug, Clone)]
pub struct WaveformMeter {
    inner: DynamicIslandWaveformMeter,
    sample_rate: u32,
    window_samples: usize,
    pending: Vec<f32>,
    last_bars: [f32; WAVEFORM_BAR_COUNT],
    last_rms_db: f32,
}

impl WaveformMeter {
    /// Creates a new 16-bar waveform meter with the default `40 ms` cadence.
    pub fn new(sample_rate: u32) -> Self {
        Self::with_interval_ms(sample_rate, DEFAULT_WAVEFORM_INTERVAL_MS)
    }

    /// Creates a new 16-bar waveform meter emitting one [`WaveformFrame`] every `interval_ms`.
    pub fn with_interval_ms(sample_rate: u32, interval_ms: u32) -> Self {
        let sr = sample_rate.max(1);
        let window_samples = frame_samples_for_rate(sr, interval_ms.max(1)).max(1);
        Self {
            inner: DynamicIslandWaveformMeter::new(sr, WAVEFORM_BAR_COUNT),
            sample_rate: sr,
            window_samples,
            pending: Vec::with_capacity(window_samples * 2),
            last_bars: [0.0; WAVEFORM_BAR_COUNT],
            last_rms_db: MIN_DBFS,
        }
    }

    /// Customizes attack and release smoothing coefficients (`0.01..=1.0`).
    #[must_use]
    pub fn with_smoothing(mut self, attack: f32, release: f32) -> Self {
        self.inner = self.inner.with_smoothing(attack, release);
        self
    }

    /// Returns the configured sample rate in Hz.
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Returns the number of mono samples required per emitted waveform frame (`640` at `16 kHz` / `40 ms`).
    pub const fn window_samples(&self) -> usize {
        self.window_samples
    }

    /// Feeds mono `f32` PCM samples; returns the latest [`WaveformFrame`] whenever at least one
    /// `40 ms` window completes.
    pub fn push_f32(&mut self, samples: &[f32]) -> Option<WaveformFrame> {
        if samples.is_empty() {
            return None;
        }
        // Sanitize non-finite values up front so downstream Goertzel/RMS math never emits NaN.
        self.pending
            .extend(samples.iter().map(|&s| if s.is_finite() { s } else { 0.0 }));

        let mut latest = None;
        while self.pending.len() >= self.window_samples {
            let chunk: Vec<f32> = self.pending.drain(0..self.window_samples).collect();
            latest = Some(self.compute_now_f32(&chunk));
        }
        latest
    }

    /// Feeds mono `i16` PCM samples; returns a [`WaveformFrame`] every `40 ms`.
    pub fn push_pcm16(&mut self, samples: &[i16]) -> Option<WaveformFrame> {
        let f32_buf = pcm16_to_f32(samples);
        self.push_f32(&f32_buf)
    }

    /// Immediately evaluates a sample slice into a sanitized `[f32; 16]` [`WaveformFrame`].
    pub fn compute_now_f32(&mut self, samples: &[f32]) -> WaveformFrame {
        let sanitized: Vec<f32> = samples
            .iter()
            .map(|&s| if s.is_finite() { s } else { 0.0 })
            .collect();
        let snap = self.inner.update_f32(&sanitized);
        let mut bars = [0.0_f32; WAVEFORM_BAR_COUNT];
        for (dst, &src) in bars.iter_mut().zip(&snap.bars) {
            *dst = if src.is_finite() {
                src.clamp(0.0, 1.0)
            } else {
                0.0
            };
        }
        let rms_db = if snap.reading.dbfs.is_finite() {
            snap.reading.dbfs.clamp(MIN_DBFS, 0.0)
        } else {
            MIN_DBFS
        };
        let peak = if snap.reading.peak.is_finite() {
            snap.reading.peak.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.last_bars = bars;
        self.last_rms_db = rms_db;
        WaveformFrame { bars, rms_db, peak }
    }

    /// Returns the most recently computed 16 smoothed bar levels.
    pub const fn current_bars(&self) -> [f32; WAVEFORM_BAR_COUNT] {
        self.last_bars
    }

    /// Returns the most recently computed loudness in dBFS.
    pub const fn last_rms_db(&self) -> f32 {
        self.last_rms_db
    }

    /// Resets accumulated samples and bar levels to silence.
    pub fn reset(&mut self) {
        self.pending.clear();
        self.inner.reset();
        self.last_bars = [0.0; WAVEFORM_BAR_COUNT];
        self.last_rms_db = MIN_DBFS;
    }
}

/// Searches `PATH` for an executable binary name (handling `.exe` on Windows).
pub(crate) fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if let Some(found) = check_executable_in_dir(&dir, name) {
            return Some(found);
        }
    }
    None
}

pub(crate) fn check_executable_in_dir(dir: &std::path::Path, name: &str) -> Option<PathBuf> {
    let candidate = dir.join(name);
    if is_executable_file(&candidate) {
        return Some(candidate);
    }
    #[cfg(target_os = "windows")]
    {
        if !name.to_ascii_lowercase().ends_with(".exe") {
            let exe = dir.join(format!("{name}.exe"));
            if is_executable_file(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}
