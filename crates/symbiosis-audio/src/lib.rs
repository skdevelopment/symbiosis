//! Hybrid local/cloud voice and audio pipeline for Symbiosis:
//! - Cross-OS zero-C-dep live microphone discovery & capture ([`live_mic::LiveMicDevice`],
//!   [`live_mic::PipeWireSubprocessMic`], [`live_mic::WaveformMeter`]) plus bounded
//!   `16 kHz`/`24 kHz` `20 ms` `PCM16LE` frame rings, `300 ms` pre-roll buffer, and pluggable
//!   [`capture::AudioDeviceBackend`] (`NullAudioBackend`, `SyntheticAudioBackend`, and
//!   feature-gated `CpalAudioBackend`)
//! - Pure-Rust linear & windowed-sinc resampling (`48 kHz <-> 24 kHz <-> 16 kHz`), stereo-to-mono
//!   mixing, and real-time RMS/dBFS + Liquid Glass Dynamic Island waveform metering
//! - Pure-Rust DSP stack: adaptive `300-3400 Hz` [`vad::SpeechBandVad`], [`aec::PbfdafAec`]
//!   echo canceller with Ochiai two-path double-talk protection, and out-of-band `10 ms`
//!   [`emergency_stop::TripleClapDetector`]
//! - Auto-managed local CPU `whisper.cpp` ([`local_stt_manager::LocalWhisperManager`],
//!   [`local_stt_manager::ManagedWhisperServer`], [`local_stt_manager::WhisperModelCatalog`]),
//!   [`speculative::SpeculativeStt`], [`speculative::WhisperArtefactFilter`],
//!   [`speculative::BargeInFilter`], [`stt::LoopbackWhisperStt`], and [`stt::SherpaWorkerStt`]
//! - Cloud full-duplex Live `WebSockets`: [`realtime::GeminiLiveTransport`] and
//!   [`realtime::OpenAiRealtimeTransport`]
//! - Unified hot-swappable [`controller::LiveVoiceController`]
//! - Enhanced [`VoiceGuard`] completion audio & transcript gate with `2.5 s` buffer cap and
//!   `0.15x` overlap ducking.

pub mod aec;
pub mod capture;
pub mod controller;
pub mod emergency_stop;
pub mod live_mic;
pub mod local_stt_manager;
pub mod pipewire_aec;
pub mod playback;
pub mod realtime;
pub mod resample;
pub mod speculative;
pub mod stt;
pub mod vad;
pub mod voice_guard;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use aec::{AecConfig, AecTelemetry, PbfdafAec, PlaybackDelayRing};
pub use capture::{
    AudioDeviceBackend, AudioDeviceConfig, AudioRouteEvent, FRAME_DURATION_MS, FRAME_SAMPLES_16K,
    FRAME_SAMPLES_24K, FrameRingBuffer, FrameRingConsumer, FrameRingProducer, MonotonicClock,
    NullAudioBackend, PRE_ROLL_FRAMES, PRE_ROLL_MS, Pcm16Frame, PreRollBuffer, RingOverflowPolicy,
    RouteRecoveryAction, SAMPLE_RATE_16K, SAMPLE_RATE_24K, SAMPLE_RATE_48K, SyntheticAudioBackend,
    frame_samples_for_rate,
};
pub use controller::{
    FrameProcessTelemetry, ListeningTrigger, LiveVoiceConfig, LiveVoiceController, MicGateState,
    VoiceControllerState, VoiceEvent,
};
pub use emergency_stop::{EmergencyStopEvent, TripleClapConfig, TripleClapDetector};
pub use live_mic::{
    AudioRingBuffer, DEFAULT_WAVEFORM_INTERVAL_MS, LiveMicBackendKind, LiveMicDevice,
    MicTestReport, PipeWireSubprocessConfig, PipeWireSubprocessMic, SubprocessCaptureCommand,
    WAVEFORM_BAR_COUNT, WaveformFrame, WaveformMeter, list_input_devices, list_input_devices_async,
    open_best_live_backend, parse_macos_system_profiler_audio, parse_pactl_short_sources,
    parse_windows_ffmpeg_dshow_audio, run_bounded_mic_test,
};
pub use local_stt_manager::{
    DEFAULT_WHISPER_STARTUP_TIMEOUT_MS, LocalWhisperDiscovery, LocalWhisperManager,
    ManagedWhisperServer, ManagedWhisperServerConfig, ManagedWhisperStt, WhisperCliStt,
    WhisperModelCatalog, WhisperModelEntry, default_binary_search_dirs, default_models_dir,
    download_and_verify_model, download_and_verify_model_with_progress,
    verify_whisper_model_sha256,
};
pub use pipewire_aec::{
    PipeWireAecConfig, PipeWireEchoCancelSession, SYMBIOSIS_AEC_NODE_PREFIX,
    is_internal_symbiosis_aec_node, is_pipewire_webrtc_aec_available, is_safe_pipewire_node_name,
    render_pipewire_aec_config,
};
pub use playback::{
    AudioSpeaker, DEFAULT_GEMINI_TTS_MODEL, DEFAULT_PLAYBACK_IDLE_WATCHDOG_MS,
    DEFAULT_SELF_HEAR_TAIL_MS, EarconKind, PlaybackCompletion, PlaybackSinkKind,
    TRAILING_SILENCE_DRAIN_MS, downsample_24k_i16_to_16k_f32, pcm16_duration_ms, speak_text_reply,
    synthesize_earcon_pcm16, synthesize_gemini_tts_pcm16, trailing_silence_pcm16,
};
pub use realtime::{
    DEFAULT_GEMINI_LIVE_MODEL, FALLBACK_GEMINI_LIVE_MODEL, GeminiLiveConfig, GeminiLiveTransport,
    GeminiWsCloseDisposition, OpenAiRealtimeConfig, OpenAiRealtimeTransport, RealtimeEvent,
    ResumptionCheckpoint, SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION, ToolCallResponse,
    build_tool_response_payload, classify_gemini_ws_error, desktop_tool_declarations,
    desktop_tool_declarations_with_behavior, extract_ws_close_code,
};
pub use resample::{
    AudioMeterReading, DynamicIslandWaveformMeter, MIN_DBFS, ResampleQuality, Resampler,
    WaveformSnapshot, amplitude_to_dbfs, f32_to_pcm16, interleaved_to_mono_f32, le_bytes_to_pcm16,
    measure_pcm_f32, measure_pcm16, pcm16_to_f32, pcm16_to_le_bytes, resample_f32,
    stereo_to_mono_f32, stereo_to_mono_i16,
};
pub use speculative::{
    BargeInDecision, BargeInFilter, SpeculativeResult, SpeculativeStt, WhisperArtefactFilter,
};
pub use stt::{
    DEFAULT_IDLE_RECLAIM_SECS, LoopbackWhisperConfig, LoopbackWhisperStt, SherpaModelKind,
    SherpaWorkerConfig, SherpaWorkerStt, VerifiedModelArchive, compute_bytes_sha256,
    compute_dynamic_audio_ctx, compute_file_sha256, encode_wav_pcm16_mono,
    verify_model_archive_sha256,
};
pub use vad::{BiquadDf2t, RoomFloor, SpeechBandVad, VadConfig, VadDecision, VadEvent, VadState};
pub use voice_guard::{
    ActionAudioState, ActionSettlement, BufferedAudioChunk, DEFAULT_MAX_BUFFER_DURATION_MS,
    OVERLAP_DUCK_GAIN, VoiceGuard, VoiceGuardSettlement, apply_overlap_ducking,
    apply_overlap_ducking_in_place,
};

#[cfg(feature = "native-audio")]
pub use capture::native::CpalAudioBackend;

/// Audio transport mode for [`LiveVoiceController`] and audio pipelines.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceMode {
    /// Default (`$0` offline): live mic -> pure-Rust VAD/AEC/triple-clap -> local CPU `whisper.cpp`.
    #[default]
    LocalWhisper,
    /// Cloud full-duplex `Gemini Live` (`BidiGenerateContent`) WebSocket transport.
    GeminiLive,
    /// Cloud full-duplex `OpenAI Realtime` (`session.update`) WebSocket transport.
    #[serde(rename = "openai_realtime", alias = "open_ai_realtime")]
    OpenAiRealtime,
    /// Hybrid local microphone + local STT alias.
    HybridLocal,
    /// Generic cloud full-duplex Live WebSocket alias.
    FullDuplexCloud,
    /// Disabled / text-only.
    Disabled,
}

/// Partial or final transcript chunk emitted by [`SttEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptChunk {
    pub text: String,
    pub speculative: bool,
    pub pre_pause_lead_ms: u32,
}

/// Audio subsystem errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AudioError {
    #[error("audio device unavailable: {0}")]
    DeviceUnavailable(String),
    #[error("STT worker error: {0}")]
    Stt(String),
    #[error("realtime transport error: {0}")]
    Realtime(String),
    #[error("audio buffer error: {0}")]
    Buffer(String),
    #[error("invalid audio configuration: {0}")]
    InvalidConfig(String),
    #[error("model integrity verification failed: {0}")]
    Verification(String),
    #[error("operation cancelled")]
    Cancelled,
}

#[async_trait]
pub trait AudioCapture: Send + Sync {
    async fn read_pcm_frame(&mut self) -> Result<Vec<f32>, AudioError>;
}

pub trait EchoCanceller: Send + Sync {
    fn process_frame(&mut self, mic_pcm: &[f32], speaker_ref: &[f32]) -> Vec<f32>;
}

pub trait Vad: Send + Sync {
    fn speech_probability(&mut self, pcm_frame: &[f32]) -> f32;
}

#[async_trait]
pub trait SttEngine: Send + Sync {
    async fn transcribe_chunk(
        &mut self,
        pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError>;
    async fn reclaim_if_idle(&mut self, idle_ms: u64) -> bool;
}

#[async_trait]
pub trait RealtimeTransport: Send + Sync {
    fn provider_name(&self) -> &'static str;
    async fn send_audio(&mut self, pcm_frame: &[f32]) -> Result<(), AudioError>;
}
