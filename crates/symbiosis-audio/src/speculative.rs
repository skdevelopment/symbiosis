//! Speculative pre-pause STT runner (`SpeculativeStt`), Whisper silence-hallucination
//! cleaner (`WhisperArtefactFilter`), and word-gated barge-in filter (`BargeInFilter`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};

use crate::{AudioError, SttEngine, TranscriptChunk};

/// Known Whisper silence-hallucination phrases (normalized lowercase, stripped of trailing punctuation).
const WHISPER_HALLUCINATIONS: &[&str] = &[
    "thank you",
    "thank you very much",
    "thank you for watching",
    "thanks for watching",
    "please subscribe",
    "like and subscribe",
    "subscribe to my channel",
    "you",
    "bye",
    "bye bye",
    "mbc 뉴스",
    "mbc news",
    "subtitles by",
    "amara.org",
    "transcript by",
    "captioned by",
    "copyright",
    "silence",
    "music",
    "applause",
    "laughter",
    "blank_audio",
    "inaudible",
    "unintelligible",
];

/// Multilingual explicit stop phrases that immediately trigger barge-in even as a single word.
const STOP_PHRASES: &[&str] = &[
    // English
    "stop",
    "cancel",
    "wait",
    "hold on",
    "abort",
    "pause",
    "never mind",
    "nevermind",
    "freeze",
    "halt",
    "dont",
    "don't",
    // Spanish
    "para",
    "detente",
    "cancela",
    "espera",
    // French
    "arrête",
    "arrete",
    "annule",
    "attends",
    // German
    "stopp",
    "abbrechen",
    "warte",
    "halt an",
    // Japanese
    "止めて",
    "やめて",
    "キャンセル",
    "待って",
    // Chinese
    "停止",
    "取消",
    "等等",
    "别动",
    // Korean
    "멈춰",
    "취소",
    "잠깐",
];

/// Non-speech filler sounds or acoustic event tags that must NOT interrupt an active agent run.
const NON_SPEECH_FILLERS: &[&str] = &[
    "uh", "um", "umm", "uhh", "hmm", "hm", "mm", "mhm", "ah", "ahh", "eh", "er", "oh", "cough",
    "sneeze", "sigh", "gasp", "throat", "sniff", "click", "thud", "slam", "bang", "noise",
];

/// Cleans Whisper silence-hallucination artefacts and empty/bracketed non-speech output.
#[derive(Debug, Clone, Default)]
pub struct WhisperArtefactFilter {
    extra_blocked_phrases: Vec<String>,
}

impl WhisperArtefactFilter {
    /// Creates a default Whisper silence-hallucination filter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a custom lowercase hallucination phrase to reject.
    #[must_use]
    pub fn with_blocked_phrase(mut self, phrase: impl Into<String>) -> Self {
        self.extra_blocked_phrases
            .push(normalize_phrase(&phrase.into()));
        self
    }

    /// Cleans `raw_text`, returning `None` if it is a Whisper silence hallucination, non-speech
    /// bracketed tag (e.g. `[BLANK_AUDIO]`, `(cough)`), repeated-word loop, or punctuation-only.
    pub fn clean(&self, raw_text: &str) -> Option<String> {
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Reject pure bracketed or parenthesized acoustic event annotations like `[MUSIC]` or `(coughing)`.
        if (trimmed.starts_with('[') && trimmed.ends_with(']'))
            || (trimmed.starts_with('(') && trimmed.ends_with(')'))
            || (trimmed.starts_with('*') && trimmed.ends_with('*'))
        {
            return None;
        }

        let stripped = strip_bracketed_tags(trimmed);
        let normalized = normalize_phrase(&stripped);
        if normalized.is_empty() {
            return None;
        }

        if WHISPER_HALLUCINATIONS
            .iter()
            .any(|&h| normalized == h || normalized.starts_with("subtitles by "))
        {
            return None;
        }
        if self.extra_blocked_phrases.contains(&normalized) {
            return None;
        }

        // Reject degenerate Whisper hallucination loops like "you you you you" or "the the the".
        let words: Vec<&str> = normalized.split_whitespace().collect();
        if words.len() >= 3 && words.iter().all(|&w| w == words[0]) {
            return None;
        }

        let cleaned = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    }
}

/// Decision emitted by [`BargeInFilter`] for an active agent run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BargeInDecision {
    /// Immediate interrupt triggered by an explicit multilingual stop phrase.
    InterruptStopPhrase { phrase: String },
    /// Interrupt triggered by verified multi-word human speech.
    InterruptSpeech { word_count: usize },
    /// Non-speech noise, cough, door slam, filler, or hallucination: do NOT abort the active run.
    Ignore { reason: String },
}

/// Word-gated barge-in filter ensuring coughs, door slams, and Whisper hallucinations never abort
/// an active agent run—only verified speech words or explicit stop phrases interrupt.
#[derive(Debug, Clone)]
pub struct BargeInFilter {
    min_words: usize,
    artefact_filter: WhisperArtefactFilter,
    extra_stop_phrases: Vec<String>,
}

impl Default for BargeInFilter {
    fn default() -> Self {
        Self {
            min_words: 2,
            artefact_filter: WhisperArtefactFilter::new(),
            extra_stop_phrases: Vec::new(),
        }
    }
}

impl BargeInFilter {
    /// Creates a new word-gated barge-in filter requiring `min_words` verified words
    /// (unless an explicit multilingual stop phrase matches).
    pub fn new(min_words: usize) -> Self {
        Self {
            min_words: min_words.max(1),
            ..Self::default()
        }
    }

    /// Registers an additional custom stop phrase.
    #[must_use]
    pub fn with_stop_phrase(mut self, phrase: impl Into<String>) -> Self {
        self.extra_stop_phrases
            .push(normalize_phrase(&phrase.into()));
        self
    }

    /// Evaluates a candidate transcript against stop phrases and verified speech-word rules.
    pub fn evaluate(&self, raw_transcript: &str) -> BargeInDecision {
        let Some(cleaned) = self.artefact_filter.clean(raw_transcript) else {
            return BargeInDecision::Ignore {
                reason: "artefact_or_non_speech".to_owned(),
            };
        };

        let normalized = normalize_phrase(&cleaned);
        if let Some(phrase) = self.match_stop_phrase(&normalized) {
            return BargeInDecision::InterruptStopPhrase { phrase };
        }

        let real_words: Vec<&str> = normalized
            .split_whitespace()
            .filter(|w| !is_non_speech_token(w))
            .collect();

        if real_words.len() >= self.min_words {
            BargeInDecision::InterruptSpeech {
                word_count: real_words.len(),
            }
        } else {
            BargeInDecision::Ignore {
                reason: format!(
                    "insufficient_verified_words({}/{})",
                    real_words.len(),
                    self.min_words
                ),
            }
        }
    }

    fn match_stop_phrase(&self, normalized: &str) -> Option<String> {
        let tokens: Vec<&str> = normalized.split_whitespace().collect();
        for &phrase in STOP_PHRASES {
            if phrase_matches(normalized, &tokens, phrase) {
                return Some(phrase.to_owned());
            }
        }
        for phrase in &self.extra_stop_phrases {
            if phrase_matches(normalized, &tokens, phrase) {
                return Some(phrase.clone());
            }
        }
        None
    }
}

/// Outcome of a generation-fenced speculative pre-pause STT run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeculativeResult {
    /// Generation fence at which this speculative run was started.
    pub generation: u64,
    /// Cleaned transcript chunk, or `None` if filtered as silence/hallucination.
    pub chunk: Option<TranscriptChunk>,
}

type InFlightTask = (
    u64,
    tokio::task::JoinHandle<Result<SpeculativeResult, AudioError>>,
);

/// Generation-fenced speculative pre-pause STT runner.
///
/// Triggered at the `200-250 ms` VAD `EndpointCandidate` micro-pause before full endpointing
/// completes. If the user keeps talking, [`Self::retract`] increments the generation fence and
/// signals cancellation so stale speculative transcripts are cleanly discarded.
pub struct SpeculativeStt {
    generation: Arc<AtomicU64>,
    cancel_tx: watch::Sender<u64>,
    in_flight: Mutex<Option<InFlightTask>>,
    artefact_filter: WhisperArtefactFilter,
}

impl Default for SpeculativeStt {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeculativeStt {
    /// Creates a new speculative pre-pause STT coordinator.
    pub fn new() -> Self {
        let (cancel_tx, _) = watch::channel(0_u64);
        Self {
            generation: Arc::new(AtomicU64::new(0)),
            cancel_tx,
            in_flight: Mutex::new(None),
            artefact_filter: WhisperArtefactFilter::new(),
        }
    }

    /// Returns the current monotonic generation fence.
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Starts a speculative transcription task at the `200-250 ms` pre-pause mark.
    ///
    /// Any previously running speculative task is automatically retracted and cancelled.
    pub async fn start_speculative<E>(
        &self,
        engine: Arc<Mutex<E>>,
        pcm_audio: Vec<f32>,
        pre_pause_lead_ms: u32,
    ) -> u64
    where
        E: SttEngine + 'static,
    {
        let generation_id = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.cancel_tx.send_replace(generation_id);

        let mut cancel_rx = self.cancel_tx.subscribe();
        let gen_counter = Arc::clone(&self.generation);
        let filter = self.artefact_filter.clone();

        let handle = tokio::spawn(async move {
            let mut guard = engine.lock().await;
            let raw = tokio::select! {
                biased;
                () = wait_for_retraction(&mut cancel_rx, generation_id) => {
                    return Err(AudioError::Cancelled);
                }
                res = guard.transcribe_chunk(&pcm_audio) => res?,
            };

            // Generation fence check after async transcription completes.
            if gen_counter.load(Ordering::Acquire) != generation_id {
                return Err(AudioError::Cancelled);
            }

            let cleaned = raw.and_then(|chunk| {
                filter.clean(&chunk.text).map(|text| TranscriptChunk {
                    text,
                    speculative: true,
                    pre_pause_lead_ms,
                })
            });

            Ok(SpeculativeResult {
                generation: generation_id,
                chunk: cleaned,
            })
        });

        let mut slot = self.in_flight.lock().await;
        if let Some((_, prev)) = slot.replace((generation_id, handle)) {
            prev.abort();
        }
        generation_id
    }

    /// Retracts and cancels any in-flight speculative transcription (e.g. on `VadEvent::SpeechResumed`).
    /// Returns the new generation fence.
    pub async fn retract(&self) -> u64 {
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.cancel_tx.send_replace(next_gen);
        let mut slot = self.in_flight.lock().await;
        if let Some((_, prev)) = slot.take() {
            prev.abort();
        }
        next_gen
    }

    /// Commits the in-flight speculative result for `expected_generation` when `VadEvent::SpeechEnd`
    /// fires. Returns `Ok(None)` if retracted or stale, or the finalized [`TranscriptChunk`].
    pub async fn commit(
        &self,
        expected_generation: u64,
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        if self.generation.load(Ordering::Acquire) != expected_generation {
            return Ok(None);
        }

        let handle = {
            let mut slot = self.in_flight.lock().await;
            match slot.take() {
                Some((generation_id, handle)) if generation_id == expected_generation => handle,
                Some((generation_id, handle)) => {
                    *slot = Some((generation_id, handle));
                    return Ok(None);
                }
                None => return Ok(None),
            }
        };

        match handle.await {
            Ok(Ok(spec)) => {
                if self.generation.load(Ordering::Acquire) != expected_generation
                    || spec.generation != expected_generation
                {
                    return Ok(None);
                }
                Ok(spec.chunk.map(|mut c| {
                    c.speculative = false;
                    c
                }))
            }
            Ok(Err(AudioError::Cancelled)) => Ok(None),
            Ok(Err(err)) => Err(err),
            Err(join_err) if join_err.is_cancelled() => Ok(None),
            Err(join_err) => Err(AudioError::Stt(format!(
                "speculative STT task failed: {join_err}"
            ))),
        }
    }
}

async fn wait_for_retraction(rx: &mut watch::Receiver<u64>, my_gen: u64) {
    loop {
        if *rx.borrow() != my_gen {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn strip_bracketed_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut depth_sq = 0usize;
    let mut depth_paren = 0usize;
    for ch in input.chars() {
        match ch {
            '[' => depth_sq += 1,
            ']' => depth_sq = depth_sq.saturating_sub(1),
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            _ if depth_sq == 0 && depth_paren == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn normalize_phrase(input: &str) -> String {
    let lower = input.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if ch.is_alphanumeric() || ch.is_whitespace() || ch == '\'' || ch == '_' {
            out.push(ch);
        } else {
            out.push(' ');
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_non_speech_token(token: &str) -> bool {
    if token.is_empty() {
        return true;
    }
    if token.chars().count() == 1 && token.is_ascii() {
        return true;
    }
    NON_SPEECH_FILLERS.contains(&token)
}

fn phrase_matches(normalized: &str, tokens: &[&str], phrase: &str) -> bool {
    if phrase.contains(' ') {
        normalized == phrase
            || normalized.starts_with(&format!("{phrase} "))
            || normalized.ends_with(&format!(" {phrase}"))
            || normalized.contains(&format!(" {phrase} "))
    } else if phrase.is_ascii() {
        tokens.contains(&phrase)
    } else {
        normalized.contains(phrase)
    }
}
