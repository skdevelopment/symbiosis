//! Hybrid local/cloud voice and audio pipeline for Symbiosis:
//! - Bounded `16 kHz`/`24 kHz` `20 ms` `PCM16LE` frame rings, `300 ms` pre-roll buffer, and
//!   pluggable [`capture::AudioDeviceBackend`] (`NullAudioBackend`, `SyntheticAudioBackend`, and
//!   feature-gated `CpalAudioBackend`)
//! - Pure-Rust linear & windowed-sinc resampling (`48 kHz <-> 24 kHz <-> 16 kHz`), stereo-to-mono
//!   mixing, and real-time RMS/dBFS + Liquid Glass Dynamic Island waveform metering
//! - Pure-Rust DSP stack: adaptive `300-3400 Hz` [`vad::SpeechBandVad`], [`aec::PbfdafAec`]
//!   echo canceller with Ochiai two-path double-talk protection, and out-of-band `10 ms`
//!   [`emergency_stop::TripleClapDetector`]
//! - Hybrid local STT: [`speculative::SpeculativeStt`], [`speculative::WhisperArtefactFilter`],
//!   [`speculative::BargeInFilter`], [`stt::LoopbackWhisperStt`], and [`stt::SherpaWorkerStt`]
//! - Cloud full-duplex Live `WebSockets`: [`realtime::GeminiLiveTransport`] and
//!   [`realtime::OpenAiRealtimeTransport`]
//! - Enhanced [`VoiceGuard`] completion audio & transcript gate with `2.5 s` buffer cap and
//!   `0.15x` overlap ducking.

pub mod aec;
pub mod capture;
pub mod emergency_stop;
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
pub use emergency_stop::{EmergencyStopEvent, TripleClapConfig, TripleClapDetector};
pub use realtime::{
    GeminiLiveConfig, GeminiLiveTransport, OpenAiRealtimeConfig, OpenAiRealtimeTransport,
    RealtimeEvent, ResumptionCheckpoint,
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

/// Audio transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceMode {
    /// Default: local `cpal` + PBFDAF AEC + speech-band VAD + speculative local STT.
    HybridLocal,
    /// Optional cloud full-duplex Live WebSocket (`Gemini Live`, `OpenAI Realtime`, `Qwen Omni`).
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
