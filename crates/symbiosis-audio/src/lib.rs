//! Voice and audio pipeline abstractions (`cpal`, WebRTC AEC3 `sonora-aec3`, Silero VAD,
//! Smart Turn, speculative `sherpa-onnx` STT, optional full-duplex Live `WebSockets`)
//! plus [`VoiceGuard`] completion audio gating.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Audio transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceMode {
    /// Default: local `cpal` + AEC3 + Silero VAD + Smart Turn + speculative `sherpa-onnx` STT.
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

/// Execution state tracked by [`VoiceGuard`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ActionAudioState {
    #[default]
    Idle,
    Executing,
    AwaitingApproval,
}

/// Completion outcome delivered to [`VoiceGuard`] when an action settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionSettlement {
    Succeeded,
    Failed,
    Denied,
    Preempted,
}

/// Buffers speculative assistant completion speech ("Done!", "Sent!") while a desktop action
/// is executing or awaiting confirmation.
///
/// - On [`ActionSettlement::Succeeded`]: flushes buffered audio chunks for playback.
/// - On [`ActionSettlement::Failed`], [`ActionSettlement::Denied`], or [`ActionSettlement::Preempted`]:
///   drops buffered completion utterances so Symbiosis never hallucinates success aloud.
#[derive(Debug, Default, Clone)]
pub struct VoiceGuard {
    state: ActionAudioState,
    buffered_utterances: Vec<String>,
}

impl VoiceGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn begin_action(&mut self) {
        self.state = ActionAudioState::Executing;
        self.buffered_utterances.clear();
    }

    pub fn enter_approval_wait(&mut self) {
        self.state = ActionAudioState::AwaitingApproval;
    }

    /// Accepts an assistant utterance. Returns `Some(text)` if it may be spoken immediately,
    /// or `None` if it is held in the gate until the active action settles.
    pub fn submit_utterance(&mut self, text: impl Into<String>) -> Option<String> {
        let text = text.into();
        match self.state {
            ActionAudioState::Idle => Some(text),
            ActionAudioState::Executing | ActionAudioState::AwaitingApproval => {
                self.buffered_utterances.push(text);
                None
            }
        }
    }

    /// Settles the active action, either releasing buffered speech on success or dropping it.
    pub fn settle(&mut self, outcome: ActionSettlement) -> Vec<String> {
        self.state = ActionAudioState::Idle;
        match outcome {
            ActionSettlement::Succeeded => std::mem::take(&mut self.buffered_utterances),
            ActionSettlement::Failed | ActionSettlement::Denied | ActionSettlement::Preempted => {
                self.buffered_utterances.clear();
                Vec::new()
            }
        }
    }

    pub fn state(&self) -> ActionAudioState {
        self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_guard_buffers_and_drops_hallucinated_done_on_failure() {
        let mut guard = VoiceGuard::new();
        assert_eq!(
            guard.submit_utterance("Listening..."),
            Some("Listening...".to_owned())
        );

        guard.begin_action();
        assert_eq!(guard.submit_utterance("Done! Email sent."), None);
        let released = guard.settle(ActionSettlement::Denied);
        assert_eq!(released, Vec::<String>::new());
        assert_eq!(guard.state(), ActionAudioState::Idle);
    }

    #[test]
    fn voice_guard_flushes_buffered_completion_only_on_success() {
        let mut guard = VoiceGuard::new();
        guard.begin_action();
        guard.enter_approval_wait();
        assert_eq!(guard.submit_utterance("Transfer completed."), None);

        let released = guard.settle(ActionSettlement::Succeeded);
        assert_eq!(released, vec!["Transfer completed.".to_owned()]);
    }
}
