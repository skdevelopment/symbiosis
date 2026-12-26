//! Enhanced [`VoiceGuard`] completion audio/transcript gate with:
//! - Speculative completion audio & transcript buffering up to `2.5 s` (`2500 ms`) while actions run
//! - Automatic drop of hallucinated `"Done!"` audio/transcripts on failure, denial, or preemption
//!   with honest spoken notice substitution
//! - `0.15x` overlap ducking for assistant TTS playback when the user speaks over the assistant.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Maximum duration (`2.5 s` / `2500 ms`) of speculative completion TTS audio held by [`VoiceGuard`].
pub const DEFAULT_MAX_BUFFER_DURATION_MS: u32 = 2_500;

/// Linear attenuation gain applied to assistant TTS playback during user overlap (`0.15x`).
pub const OVERLAP_DUCK_GAIN: f32 = 0.15;

/// Execution state tracked by [`VoiceGuard`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionAudioState {
    #[default]
    Idle,
    Executing,
    AwaitingApproval,
}

/// Completion outcome delivered to [`VoiceGuard`] when an action settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSettlement {
    Succeeded,
    Failed,
    Denied,
    Preempted,
}

/// A speculative assistant TTS audio chunk held in [`VoiceGuard`]'s `2.5 s` ring while an action runs.
#[derive(Debug, Clone, PartialEq)]
pub struct BufferedAudioChunk {
    /// Mono `f32` TTS samples in `[-1.0, 1.0]`.
    pub pcm_f32: Vec<f32>,
    /// Sample rate in Hz (e.g. `24_000` or `16_000`).
    pub sample_rate: u32,
    /// Duration of this chunk in milliseconds.
    pub duration_ms: u32,
    /// Optional aligned transcript text for this TTS chunk.
    pub transcript: Option<String>,
}

impl BufferedAudioChunk {
    /// Creates a new `BufferedAudioChunk`, deriving `duration_ms` from `pcm_f32.len()` and `sample_rate`.
    pub fn new(pcm_f32: Vec<f32>, sample_rate: u32, transcript: Option<String>) -> Self {
        let sr = u64::from(sample_rate.max(1));
        #[allow(clippy::cast_possible_truncation)]
        let duration_ms = ((pcm_f32.len() as u64) * 1_000 / sr) as u32;
        Self {
            pcm_f32,
            sample_rate,
            duration_ms,
            transcript,
        }
    }
}

/// Detailed settlement report emitted by [`VoiceGuard::settle_detailed`].
#[derive(Debug, Clone, PartialEq)]
pub struct VoiceGuardSettlement {
    /// Action outcome that settled the gate.
    pub outcome: ActionSettlement,
    /// Released completion utterances (non-empty only on [`ActionSettlement::Succeeded`]).
    pub released_utterances: Vec<String>,
    /// Released buffered TTS audio chunks (non-empty only on [`ActionSettlement::Succeeded`]).
    pub released_audio: Vec<BufferedAudioChunk>,
    /// Count of buffered utterances dropped because the action did not succeed.
    pub dropped_utterances: usize,
    /// Milliseconds of buffered speculative TTS audio dropped because the action did not succeed.
    pub dropped_audio_ms: u32,
    /// Honest spoken replacement notice when completion speech was dropped on failure/rejection/preemption.
    pub honest_notice: Option<String>,
}

/// Maximum number of buffered speculative assistant utterances retained while an action is pending.
pub const MAX_BUFFERED_UTTERANCES: usize = 64;

/// Buffers speculative assistant completion speech ("Done!", "Sent!") and TTS audio up to `2.5 s`
/// while a desktop action is executing or awaiting confirmation.
///
/// - On [`ActionSettlement::Succeeded`]: flushes buffered utterances and audio chunks for playback.
/// - On [`ActionSettlement::Failed`], [`ActionSettlement::Denied`], or [`ActionSettlement::Preempted`]:
///   drops buffered completion utterances/audio so Symbiosis never hallucinates success aloud, and
///   optionally substitutes an honest notice via [`Self::settle_detailed`].
#[derive(Debug, Clone)]
pub struct VoiceGuard {
    state: ActionAudioState,
    buffered_utterances: VecDeque<String>,
    buffered_audio: VecDeque<BufferedAudioChunk>,
    buffered_audio_ms: u32,
    max_buffer_duration_ms: u32,
    user_overlapping: bool,
    duck_gain: f32,
}

impl Default for VoiceGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl VoiceGuard {
    /// Creates a new `VoiceGuard` with the default `2.5 s` (`2500 ms`) speculative audio cap
    /// and `0.15x` overlap ducking gain.
    pub fn new() -> Self {
        Self {
            state: ActionAudioState::Idle,
            buffered_utterances: VecDeque::new(),
            buffered_audio: VecDeque::new(),
            buffered_audio_ms: 0,
            max_buffer_duration_ms: DEFAULT_MAX_BUFFER_DURATION_MS,
            user_overlapping: false,
            duck_gain: OVERLAP_DUCK_GAIN,
        }
    }

    /// Configures a custom maximum speculative audio buffer duration in milliseconds (clamped to `100..=10_000`).
    #[must_use]
    pub fn with_max_buffer_duration_ms(mut self, max_ms: u32) -> Self {
        self.max_buffer_duration_ms = max_ms.clamp(100, 10_000);
        self
    }

    /// Configures the linear gain applied during overlap ducking (default `0.15`).
    #[must_use]
    pub fn with_duck_gain(mut self, gain: f32) -> Self {
        self.duck_gain = gain.clamp(0.0, 1.0);
        self
    }

    /// Transitions to [`ActionAudioState::Executing`] and clears any prior speculative buffer.
    pub fn begin_action(&mut self) {
        self.state = ActionAudioState::Executing;
        self.buffered_utterances.clear();
        self.buffered_audio.clear();
        self.buffered_audio_ms = 0;
    }

    /// Transitions to [`ActionAudioState::AwaitingApproval`].
    pub fn enter_approval_wait(&mut self) {
        self.state = ActionAudioState::AwaitingApproval;
    }

    /// Updates whether the user is currently speaking over assistant playback (enables `0.15x` ducking).
    pub const fn set_user_overlapping(&mut self, overlapping: bool) {
        self.user_overlapping = overlapping;
    }

    /// Returns `true` if `0.15x` overlap ducking is active.
    pub const fn is_user_overlapping(&self) -> bool {
        self.user_overlapping
    }

    /// Returns total buffered speculative TTS audio duration in milliseconds.
    pub const fn buffered_audio_ms(&self) -> u32 {
        self.buffered_audio_ms
    }

    /// Returns configured maximum speculative TTS buffer duration in milliseconds (`2500 ms` default).
    pub const fn max_buffer_duration_ms(&self) -> u32 {
        self.max_buffer_duration_ms
    }

    fn push_bounded_utterance(&mut self, text: String) {
        while self.buffered_utterances.len() >= MAX_BUFFERED_UTTERANCES {
            self.buffered_utterances.pop_front();
        }
        self.buffered_utterances.push_back(text);
    }

    /// Accepts an assistant utterance. Returns `Some(text)` if it may be spoken immediately,
    /// or `None` if it is held in the gate until the active action settles.
    pub fn submit_utterance(&mut self, text: impl Into<String>) -> Option<String> {
        let text = text.into();
        match self.state {
            ActionAudioState::Idle => Some(text),
            ActionAudioState::Executing | ActionAudioState::AwaitingApproval => {
                self.push_bounded_utterance(text);
                None
            }
        }
    }

    /// Accepts an assistant TTS audio chunk.
    ///
    /// - When [`ActionAudioState::Idle`]: returns the chunk immediately (with `0.15x` overlap
    ///   ducking applied if [`Self::is_user_overlapping`] is true).
    /// - When [`ActionAudioState::Executing`] or [`ActionAudioState::AwaitingApproval`]: buffers
    ///   the chunk up to [`Self::max_buffer_duration_ms`] (`2.5 s`), evicting oldest chunks (and
    ///   matching transcripts) if necessary to keep latency bounded, and returns `None`.
    pub fn submit_audio_chunk(
        &mut self,
        mut chunk: BufferedAudioChunk,
    ) -> Option<BufferedAudioChunk> {
        match self.state {
            ActionAudioState::Idle => {
                if self.user_overlapping {
                    apply_overlap_ducking_in_place(&mut chunk.pcm_f32, self.duck_gain);
                }
                Some(chunk)
            }
            ActionAudioState::Executing | ActionAudioState::AwaitingApproval => {
                // Reject single chunks exceeding the buffer cap BEFORE evicting valid audio!
                if chunk.duration_ms > self.max_buffer_duration_ms {
                    return None;
                }
                // Enforce 2.5 s buffer cap by evicting oldest buffered audio & matching transcripts.
                while self.buffered_audio_ms.saturating_add(chunk.duration_ms)
                    > self.max_buffer_duration_ms
                {
                    let Some(evicted) = self.buffered_audio.pop_front() else {
                        break;
                    };
                    self.buffered_audio_ms =
                        self.buffered_audio_ms.saturating_sub(evicted.duration_ms);
                    if let Some(evicted_tx) = evicted.transcript
                        && let Some(pos) = self
                            .buffered_utterances
                            .iter()
                            .position(|u| u == &evicted_tx)
                    {
                        self.buffered_utterances.remove(pos);
                    }
                }
                if let Some(ref text) = chunk.transcript {
                    self.push_bounded_utterance(text.clone());
                }
                self.buffered_audio_ms = self.buffered_audio_ms.saturating_add(chunk.duration_ms);
                self.buffered_audio.push_back(chunk);
                None
            }
        }
    }

    /// Settles the active action, releasing buffered utterances on [`ActionSettlement::Succeeded`]
    /// or dropping them on failure/denial/preemption.
    pub fn settle(&mut self, outcome: ActionSettlement) -> Vec<String> {
        self.settle_detailed(outcome, None).released_utterances
    }

    /// Settles the active action with full audio + transcript release/drop details and an honest
    /// spoken replacement notice whenever speculative completion audio was dropped.
    pub fn settle_detailed(
        &mut self,
        outcome: ActionSettlement,
        detail: Option<&str>,
    ) -> VoiceGuardSettlement {
        self.state = ActionAudioState::Idle;
        match outcome {
            ActionSettlement::Succeeded => {
                let released_utterances: Vec<String> = self.buffered_utterances.drain(..).collect();
                let mut released_audio: Vec<BufferedAudioChunk> =
                    self.buffered_audio.drain(..).collect();
                self.buffered_audio_ms = 0;
                if self.user_overlapping {
                    for chunk in &mut released_audio {
                        apply_overlap_ducking_in_place(&mut chunk.pcm_f32, self.duck_gain);
                    }
                }
                VoiceGuardSettlement {
                    outcome,
                    released_utterances,
                    released_audio,
                    dropped_utterances: 0,
                    dropped_audio_ms: 0,
                    honest_notice: None,
                }
            }
            ActionSettlement::Failed | ActionSettlement::Denied | ActionSettlement::Preempted => {
                let dropped_utterances = self.buffered_utterances.len();
                let dropped_audio_ms = self.buffered_audio_ms;
                self.buffered_utterances.clear();
                self.buffered_audio.clear();
                self.buffered_audio_ms = 0;

                let notice = build_honest_notice(outcome, detail);
                VoiceGuardSettlement {
                    outcome,
                    released_utterances: Vec::new(),
                    released_audio: Vec::new(),
                    dropped_utterances,
                    dropped_audio_ms,
                    honest_notice: Some(notice),
                }
            }
        }
    }

    /// Applies `0.15x` overlap ducking to a playback PCM slice when `user_speaking` is true.
    pub fn duck_playback(&self, pcm_f32: &[f32], user_speaking: bool) -> Vec<f32> {
        if user_speaking || self.user_overlapping {
            apply_overlap_ducking(pcm_f32, self.duck_gain)
        } else {
            pcm_f32.to_vec()
        }
    }

    /// Returns the current [`ActionAudioState`].
    pub const fn state(&self) -> ActionAudioState {
        self.state
    }
}

/// Scales a TTS playback buffer by `gain` (default `0.15` = [`OVERLAP_DUCK_GAIN`]).
pub fn apply_overlap_ducking(pcm_f32: &[f32], gain: f32) -> Vec<f32> {
    let g = gain.clamp(0.0, 1.0);
    pcm_f32.iter().map(|&s| (s * g).clamp(-1.0, 1.0)).collect()
}

/// Scales a TTS playback buffer in place by `gain` (default `0.15` = [`OVERLAP_DUCK_GAIN`]).
pub fn apply_overlap_ducking_in_place(pcm_f32: &mut [f32], gain: f32) {
    let g = gain.clamp(0.0, 1.0);
    for sample in pcm_f32.iter_mut() {
        *sample = (*sample * g).clamp(-1.0, 1.0);
    }
}

fn build_honest_notice(outcome: ActionSettlement, detail: Option<&str>) -> String {
    let detail_clean = detail.map(str::trim).filter(|s| !s.is_empty());
    match (outcome, detail_clean) {
        (ActionSettlement::Failed, Some(reason)) => {
            format!("I could not complete that action: {reason}.")
        }
        (ActionSettlement::Failed, None) => {
            "I could not complete that action because it failed.".to_owned()
        }
        (ActionSettlement::Denied, Some(reason)) => {
            format!("Action cancelled because approval was denied: {reason}.")
        }
        (ActionSettlement::Denied, None) => {
            "Action cancelled because approval was denied.".to_owned()
        }
        (ActionSettlement::Preempted, Some(reason)) => {
            format!("Stopped because you took control: {reason}.")
        }
        (ActionSettlement::Preempted, None) => "Stopped because you took control.".to_owned(),
        (ActionSettlement::Succeeded, _) => String::new(),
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
