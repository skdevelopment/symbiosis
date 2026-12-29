//! Unified high-level async [`LiveVoiceController`] tying together live microphone capture,
//! pure-Rust DSP (`PbfdafAec`, `SpeechBandVad`, `TripleClapDetector`, `WaveformMeter`),
//! generation-fenced [`SpeculativeStt`], word-gated [`BargeInFilter`], local CPU `whisper.cpp`,
//! and hot-swappable cloud full-duplex transports (`GeminiLiveTransport`,
//! `OpenAiRealtimeTransport`).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use tokio::task::JoinHandle;

use crate::aec::{AecConfig, PbfdafAec};
use crate::capture::{
    AudioDeviceBackend, FRAME_DURATION_MS, PRE_ROLL_MS, Pcm16Frame, PreRollBuffer, SAMPLE_RATE_16K,
    SAMPLE_RATE_24K,
};
use crate::emergency_stop::{TripleClapConfig, TripleClapDetector};
use crate::live_mic::{DEFAULT_WAVEFORM_INTERVAL_MS, WAVEFORM_BAR_COUNT, WaveformMeter};
use crate::realtime::{
    DEFAULT_GEMINI_LIVE_MODEL, FALLBACK_GEMINI_LIVE_MODEL, GeminiLiveConfig, GeminiLiveTransport,
    GeminiWsCloseDisposition, OpenAiRealtimeConfig, OpenAiRealtimeTransport, RealtimeEvent,
    RealtimeInbound, ToolCallResponse, classify_gemini_ws_error, extract_ws_close_code,
};
use crate::resample::{ResampleQuality, Resampler};
use crate::speculative::{BargeInDecision, BargeInFilter, SpeculativeStt, WhisperArtefactFilter};
use crate::stt::{LoopbackWhisperConfig, LoopbackWhisperStt};
use crate::vad::{SpeechBandVad, VadConfig, VadEvent, VadState};
use crate::{AudioError, EchoCanceller, SttEngine, TranscriptChunk, VoiceMode};

/// Hard upper bound (`30 s`) on buffered local utterance audio so sustained speech or a stuck
/// push-to-talk key can never grow RAM unboundedly.
const MAX_UTTERANCE_SECONDS: usize = 30;

/// Trigger mode controlling when microphone speech is segmented and transcribed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListeningTrigger {
    /// Audio is captured and committed strictly between [`LiveVoiceController::begin_push_to_talk`]
    /// and [`LiveVoiceController::end_push_to_talk`].
    PushToTalk,
    /// Continuous hands-free capture driven by [`SpeechBandVad`] onset, `220 ms` speculative
    /// pre-pause, and hangover endpointing.
    #[default]
    HandsFreeVad,
}

/// Healthy uptime threshold (`15 s`) after which consecutive WebSocket reconnect counters reset.
const HEALTHY_UPTIME_RESET: Duration = Duration::from_secs(15);

/// High-level lifecycle state of [`LiveVoiceController`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceControllerState {
    #[default]
    Idle,
    Listening,
    Transcribing,
    Speaking,
    Reconnecting,
    Error,
}

/// Current microphone upload gate state reported by [`LiveVoiceController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicGateState {
    /// Raw live microphone audio is flowing freely to STT / cloud Live transport.
    Open,
    /// Speaker output / echo tail is active; echo guard is actively filtering mic audio.
    PlaybackEchoGuard,
    /// Outbound `realtimeInput` is temporarily paused while a Gemini Live `toolCall` executes.
    RealtimeInputPaused,
}

impl MicGateState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::PlaybackEchoGuard => "playback_echo_guard",
            Self::RealtimeInputPaused => "realtime_input_paused",
        }
    }
}

/// Per-frame mic gate & RMS summary returned by [`LiveVoiceController::process_frame_with_telemetry`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameProcessTelemetry {
    pub gate_state: MicGateState,
    pub sent_to_cloud: bool,
    pub gated: bool,
    pub raw_rms: f32,
}

/// Typed voice pipeline events broadcast to the desktop UI, Floating Dynamic Island, and broker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceEvent {
    /// Cloud full-duplex Live session connected and acknowledged `setupComplete`.
    SessionOpened {
        model: String,
        non_blocking: bool,
        vad_mode: String,
        thinking_budget: Option<u32>,
    },
    /// 16-bar smoothed spectrum & loudness emitted every `40 ms` for the Dynamic Island.
    Waveform {
        bars: [f32; WAVEFORM_BAR_COUNT],
        rms_db: f32,
        speech_active: bool,
    },
    /// High-level controller state transition.
    StateChanged(VoiceControllerState),
    /// Incremental / speculative partial **user** transcript for a generation.
    PartialTranscript { generation: u64, text: String },
    /// Finalized **user** transcript ready for agent planning / command execution.
    FinalTranscript {
        generation: u64,
        text: String,
        latency_ms: u64,
    },
    /// Assistant spoken/text response transcript from cloud full-duplex transports (NEVER
    /// dispatched as a user desktop command!).
    AssistantTranscript {
        generation: u64,
        text: String,
        is_final: bool,
    },
    /// Word-gated barge-in interrupt while the assistant is speaking.
    BargeInInterrupt { reason: String },
    /// Out-of-band acoustic emergency stop (fired ahead of VAD/STT queues).
    EmergencyStopTriggered { source: String },
    /// Assistant output audio delta streamed from a cloud full-duplex Live WebSocket.
    AssistantAudioDelta { pcm16_le: Vec<u8>, sample_rate: u32 },
    /// Assistant finished generating model output for the current turn.
    AssistantGenerationComplete,
    /// Assistant finished streaming audio for the current turn (drain cleanly to EOF, NEVER kill!).
    AssistantTurnComplete,
    /// Native desktop tool call emitted by a multimodal cloud Live transport (e.g. Gemini Live).
    ToolCall {
        call_id: String,
        name: String,
        arguments_json: String,
    },
    /// Cloud Live transport cancelled one or more pending tool calls (e.g. user barged in).
    ToolCallCancelled { ids: Vec<String> },
    /// Underlying cloud Live WebSocket closed or errored (always logged with code, reason,
    /// and last outbound frame kind so no failure vanishes silently).
    WebSocketClosed {
        code: Option<u16>,
        reason: String,
        last_outbound: String,
    },
    /// WebSocket / tool-pause liveness watchdog triggered automatic session recovery.
    WatchdogRecovery { reason: String },
    /// Automatic background reconnection attempt for a transient Gemini Live disconnect
    /// (`goAway`, `1011`, `1006`, `1012`, `1013`, EOF, or mid-session `1007 CONTENT_TYPE_AUDIO`).
    Reconnecting {
        attempt: u32,
        max_attempts: u32,
        backoff_ms: u64,
        reason: String,
        resumed_with_handle: bool,
        conservative_fallback: bool,
    },
    /// Actionable voice / cloud WebSocket error surfaced immediately to UI & `/v1/voice/status`.
    Error { message: String },
    /// Active voice mode hot-swapped cleanly at runtime.
    ModeChanged { mode: VoiceMode },
}

/// Configuration for [`LiveVoiceController`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveVoiceConfig {
    /// Initial transport mode (default `$0` offline [`VoiceMode::LocalWhisper`]).
    pub mode: VoiceMode,
    /// Trigger mode (default [`ListeningTrigger::HandsFreeVad`]).
    pub trigger: ListeningTrigger,
    /// Input audio sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Speech-band VAD settings.
    pub vad: VadConfig,
    /// Echo canceller settings.
    pub aec: AecConfig,
    /// Out-of-band triple-clap emergency stop settings.
    pub triple_clap: TripleClapConfig,
    /// Minimum verified human words required for non-stop-phrase barge-in (default `2`).
    pub barge_in_min_words: usize,
    /// Broadcast channel capacity for [`VoiceEvent`] subscribers (default `256`).
    pub broadcast_capacity: usize,
    /// Waveform emission interval in milliseconds (default `40 ms`).
    pub waveform_interval_ms: u32,
    /// Whether AEC runs when a speaker playback reference frame is provided (default `true`).
    pub enable_aec: bool,
    /// Optional loopback `whisper-server` configuration used automatically if no custom local
    /// [`SttEngine`] is injected.
    pub local_whisper: Option<LoopbackWhisperConfig>,
    /// Optional `Gemini Live` WebSocket configuration for one-click cloud switching.
    pub gemini_live: Option<GeminiLiveConfig>,
    /// Optional `OpenAI Realtime` WebSocket configuration for one-click cloud switching.
    pub openai_realtime: Option<OpenAiRealtimeConfig>,
}

impl Default for LiveVoiceConfig {
    fn default() -> Self {
        Self {
            mode: VoiceMode::LocalWhisper,
            trigger: ListeningTrigger::HandsFreeVad,
            sample_rate: SAMPLE_RATE_16K,
            vad: VadConfig::default(),
            aec: AecConfig::default(),
            triple_clap: TripleClapConfig::default(),
            barge_in_min_words: 2,
            broadcast_capacity: 2_048,
            waveform_interval_ms: DEFAULT_WAVEFORM_INTERVAL_MS,
            enable_aec: true,
            local_whisper: None,
            gemini_live: None,
            openai_realtime: None,
        }
    }
}

struct BoxedSttEngine {
    inner: Box<dyn SttEngine>,
}

#[async_trait]
impl SttEngine for BoxedSttEngine {
    async fn transcribe_chunk(
        &mut self,
        pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        self.inner.transcribe_chunk(pcm_frame).await
    }

    async fn reclaim_if_idle(&mut self, idle_ms: u64) -> bool {
        self.inner.reclaim_if_idle(idle_ms).await
    }
}

enum CloudOutbound {
    Audio(Vec<f32>),
    VideoFrame(Vec<u8>),
    ToolResponse {
        responses: Vec<ToolCallResponse>,
        post_frame_jpeg: Option<Vec<u8>>,
    },
    ActivityStart,
    ActivityEnd,
    ClientText(String),
    CommitAudio {
        create_response: bool,
    },
    ClearAudio,
}

struct ActiveCloudTransport {
    mode: VoiceMode,
    outbound_tx: mpsc::Sender<CloudOutbound>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Unified async controller tying live microphone frames, pure-Rust DSP (`TripleClapDetector`,
/// `PbfdafAec`, `SpeechBandVad`, `WaveformMeter`), generation-fenced [`SpeculativeStt`],
/// word-gated [`BargeInFilter`], local CPU `whisper.cpp`, and hot-swappable cloud full-duplex
/// Live `WebSockets` (`GeminiLive` / `OpenAiRealtime`) together.
pub struct LiveVoiceController {
    config: LiveVoiceConfig,
    mode: VoiceMode,
    trigger: ListeningTrigger,
    state: VoiceControllerState,
    events_tx: broadcast::Sender<VoiceEvent>,

    // Pure-Rust real-time DSP pipeline
    triple_clap: TripleClapDetector,
    aec: PbfdafAec,
    vad: SpeechBandVad,
    pre_roll: PreRollBuffer,
    waveform: WaveformMeter,
    barge_in: BargeInFilter,
    artefact_filter: WhisperArtefactFilter,
    resampler_to_24k: Resampler,

    // Playback-aware echo guard state (works with both Linux PipeWire WebRTC AEC3
    // and cross-platform software fallback on Linux/macOS/Windows)
    hardware_aec_active: bool,
    echo_barge_streak: usize,
    echo_barge_hangover: usize,

    // Local STT + speculative pipeline
    local_stt: Option<Arc<Mutex<BoxedSttEngine>>>,
    speculative: SpeculativeStt,
    active_speculative_gen: Option<u64>,
    utterance_pcm: Vec<f32>,
    gemini_audio_accum: Vec<f32>,
    utterance_started_at: Option<Instant>,
    speech_active: bool,
    ptt_pressed: bool,
    speaking: Arc<AtomicBool>,
    tool_call_paused: Arc<AtomicBool>,
    gemini_non_blocking_active: Arc<AtomicBool>,
    generation_counter: Arc<AtomicU64>,

    // Active cloud full-duplex transport (torn down cleanly on set_mode / shutdown / Drop)
    active_cloud: Option<ActiveCloudTransport>,
}

impl LiveVoiceController {
    /// Creates a new [`LiveVoiceController`] in the configured initial mode (`LocalWhisper` by
    /// default). Call [`Self::start_listening`] or [`Self::set_mode`] to activate cloud transports.
    pub fn new(config: LiveVoiceConfig) -> Self {
        let (events_tx, _) = broadcast::channel(config.broadcast_capacity.max(16));
        let local_stt = config
            .local_whisper
            .clone()
            .and_then(|cfg| LoopbackWhisperStt::new(cfg).ok())
            .map(|engine| {
                Arc::new(Mutex::new(BoxedSttEngine {
                    inner: Box::new(engine),
                }))
            });

        let sample_rate = config.sample_rate.max(8_000);
        let resampler_to_24k =
            Resampler::new(sample_rate, SAMPLE_RATE_24K, ResampleQuality::Linear).unwrap_or_else(
                |_| {
                    // Safe fallback: 16 kHz -> 24 kHz is always valid.
                    Resampler::linear(SAMPLE_RATE_16K, SAMPLE_RATE_24K)
                        .expect("valid 16k->24k resampler")
                },
            );

        let mode = config.mode;
        let trigger = config.trigger;

        Self {
            triple_clap: TripleClapDetector::new(config.triple_clap.clone()),
            aec: PbfdafAec::new(config.aec.clone()),
            vad: SpeechBandVad::new(config.vad.clone()),
            pre_roll: PreRollBuffer::from_duration_ms(PRE_ROLL_MS, FRAME_DURATION_MS),
            waveform: WaveformMeter::with_interval_ms(sample_rate, config.waveform_interval_ms),
            barge_in: BargeInFilter::new(config.barge_in_min_words),
            artefact_filter: WhisperArtefactFilter::new(),
            resampler_to_24k,
            hardware_aec_active: false,
            echo_barge_streak: 0,
            echo_barge_hangover: 0,
            local_stt,
            speculative: SpeculativeStt::new(),
            active_speculative_gen: None,
            utterance_pcm: Vec::new(),
            gemini_audio_accum: Vec::with_capacity(640),
            utterance_started_at: None,
            speech_active: false,
            ptt_pressed: false,
            speaking: Arc::new(AtomicBool::new(false)),
            tool_call_paused: Arc::new(AtomicBool::new(false)),
            gemini_non_blocking_active: Arc::new(AtomicBool::new(false)),
            generation_counter: Arc::new(AtomicU64::new(0)),
            active_cloud: None,
            config,
            mode,
            trigger,
            state: VoiceControllerState::Idle,
            events_tx,
        }
    }

    /// Injects a local [`SttEngine`] (e.g. [`crate::ManagedWhisperServer`], [`crate::ManagedWhisperStt`],
    /// [`LoopbackWhisperStt`], or a test double) using builder style.
    #[must_use]
    pub fn with_local_stt<E>(mut self, engine: E) -> Self
    where
        E: SttEngine + 'static,
    {
        self.set_local_stt(engine);
        self
    }

    /// Replaces the local [`SttEngine`] used in [`VoiceMode::LocalWhisper`].
    pub fn set_local_stt<E>(&mut self, engine: E)
    where
        E: SttEngine + 'static,
    {
        self.local_stt = Some(Arc::new(Mutex::new(BoxedSttEngine {
            inner: Box::new(engine),
        })));
    }

    /// Subscribes to the [`VoiceEvent`] broadcast channel.
    pub fn subscribe(&self) -> broadcast::Receiver<VoiceEvent> {
        self.events_tx.subscribe()
    }

    /// Returns the currently active [`VoiceMode`].
    pub const fn mode(&self) -> VoiceMode {
        self.mode
    }

    /// Returns the current [`ListeningTrigger`] (`PushToTalk` or `HandsFreeVad`).
    pub const fn trigger(&self) -> ListeningTrigger {
        self.trigger
    }

    /// Returns the current [`VoiceControllerState`].
    pub const fn state(&self) -> VoiceControllerState {
        self.state
    }

    /// Returns `true` if a cloud full-duplex transport background task is currently active.
    pub fn has_active_cloud_transport(&self) -> bool {
        self.active_cloud
            .as_ref()
            .is_some_and(|c| !c.task.is_finished())
    }

    /// Returns `true` while Gemini Live has an in-flight `toolCall` and outbound `realtimeInput`
    /// (`audio`/`video`) is paused to avoid WebSocket `1008` protocol races.
    pub fn is_tool_call_paused(&self) -> bool {
        self.tool_call_paused.load(Ordering::Acquire)
    }

    /// Returns the shared atomic pause flag reflecting in-flight Gemini Live tool execution.
    pub fn tool_call_pause_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.tool_call_paused)
    }

    /// Returns `true` when the active Gemini Live transport has native desktop tools enabled.
    pub fn gemini_desktop_tools_active(&self) -> bool {
        self.mode == VoiceMode::GeminiLive
            && self.has_active_cloud_transport()
            && self
                .config
                .gemini_live
                .as_ref()
                .is_some_and(|cfg| !cfg.effective_tool_declarations().is_empty())
    }

    /// Returns `true` when the active Gemini Live transport negotiated `NON_BLOCKING` desktop tools.
    pub fn gemini_non_blocking_tools_active(&self) -> bool {
        self.gemini_desktop_tools_active()
            && self.gemini_non_blocking_active.load(Ordering::Acquire)
    }

    /// Returns a shared atomic handle updated live whenever Gemini Live negotiates or falls
    /// back between `NON_BLOCKING` and conservative `BLOCKING` desktop tool declarations.
    pub fn gemini_non_blocking_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.gemini_non_blocking_active)
    }

    /// Updates whether an OS/PipeWire hardware-grade AEC (such as `libspa-aec-webrtc`) is
    /// actively processing the microphone stream ahead of [`LiveVoiceController`].
    pub const fn set_hardware_aec_active(&mut self, active: bool) {
        self.hardware_aec_active = active;
    }

    /// Returns `true` when OS/PipeWire AEC is confirmed active for this session.
    pub const fn hardware_aec_active(&self) -> bool {
        self.hardware_aec_active
    }

    /// Updates the trigger mode (`PushToTalk` vs `HandsFreeVad`).
    pub fn set_trigger(&mut self, trigger: ListeningTrigger) {
        self.trigger = trigger;
        if trigger == ListeningTrigger::HandsFreeVad {
            self.ptt_pressed = false;
        }
    }

    /// Updates the `Gemini Live` WebSocket configuration for runtime hot-swapping.
    pub fn set_gemini_live_config(&mut self, config: GeminiLiveConfig) {
        self.config.gemini_live = Some(config);
    }

    /// Updates the `OpenAI Realtime` WebSocket configuration for runtime hot-swapping.
    pub fn set_openai_realtime_config(&mut self, config: OpenAiRealtimeConfig) {
        self.config.openai_realtime = Some(config);
    }

    /// Marks whether the assistant is currently speaking (enabling word-gated [`BargeInFilter`]
    /// checks on incoming user speech).
    pub fn set_speaking(&mut self, speaking: bool) {
        self.speaking.store(speaking, Ordering::Release);
        if speaking {
            self.transition_state(VoiceControllerState::Speaking);
        } else if self.state == VoiceControllerState::Speaking {
            self.transition_state(VoiceControllerState::Listening);
        }
    }

    /// Evaluates a candidate user transcript against [`BargeInFilter`] while the assistant is
    /// speaking, emitting [`VoiceEvent::BargeInInterrupt`] when triggered.
    pub fn evaluate_barge_in(&mut self, raw_transcript: &str) -> BargeInDecision {
        let decision = self.barge_in.evaluate(raw_transcript);
        if self.speaking.load(Ordering::Acquire) {
            match &decision {
                BargeInDecision::InterruptStopPhrase { phrase } => {
                    self.speaking.store(false, Ordering::Release);
                    self.emit(VoiceEvent::BargeInInterrupt {
                        reason: format!("stop_phrase:{phrase}"),
                    });
                    self.transition_state(VoiceControllerState::Listening);
                }
                BargeInDecision::InterruptSpeech { word_count } => {
                    self.speaking.store(false, Ordering::Release);
                    self.emit(VoiceEvent::BargeInInterrupt {
                        reason: format!("verified_speech:{word_count}_words"),
                    });
                    self.transition_state(VoiceControllerState::Listening);
                }
                BargeInDecision::Ignore { .. } => {}
            }
        }
        decision
    }

    /// Sends a short text prompt into an active `Gemini Live` session so the model can speak
    /// a concise confirmation back to the user.
    pub fn send_cloud_prompt(&self, text: impl Into<String>) -> bool {
        if let Some(ref cloud) = self.active_cloud
            && cloud.mode == VoiceMode::GeminiLive
        {
            return cloud
                .outbound_tx
                .try_send(CloudOutbound::ClientText(text.into()))
                .is_ok();
        }
        false
    }

    /// Streams a masked desktop JPEG frame into an active `Gemini Live` session via
    /// `realtimeInput.video`. Skips cleanly while a `toolCall` is in flight.
    pub fn send_cloud_video_frame(&self, jpeg_bytes: Vec<u8>) -> bool {
        if self.tool_call_paused.load(Ordering::Acquire) {
            return false;
        }
        if let Some(ref cloud) = self.active_cloud
            && cloud.mode == VoiceMode::GeminiLive
        {
            return cloud
                .outbound_tx
                .try_send(CloudOutbound::VideoFrame(jpeg_bytes))
                .is_ok();
        }
        false
    }

    /// Sends one or more `toolResponse` results back to an active `Gemini Live` session,
    /// resuming outbound `realtimeInput` and optionally pushing a fresh post-action masked JPEG
    /// immediately after the `toolResponse` flushes.
    pub async fn send_cloud_tool_response(
        &self,
        responses: Vec<ToolCallResponse>,
        post_frame_jpeg: Option<Vec<u8>>,
    ) -> bool {
        let tx = self
            .active_cloud
            .as_ref()
            .filter(|c| c.mode == VoiceMode::GeminiLive)
            .map(|c| c.outbound_tx.clone());
        if let Some(tx) = tx {
            return tx
                .send(CloudOutbound::ToolResponse {
                    responses,
                    post_frame_jpeg,
                })
                .await
                .is_ok();
        }
        false
    }

    /// Starts listening in the currently configured mode (connecting cloud WebSocket if
    /// configured for [`VoiceMode::GeminiLive`] or [`VoiceMode::OpenAiRealtime`]).
    pub async fn start_listening(&mut self) -> Result<(), AudioError> {
        let target_mode = self.mode;
        self.activate_mode(target_mode, false).await
    }

    /// Hot-swaps the active [`VoiceMode`] at runtime (`LocalWhisper` <-> `GeminiLive` <->
    /// `OpenAiRealtime`), validating target configuration first and cleanly tearing down any
    /// previous cloud WebSocket transport or speculative STT task with zero leaked tasks.
    pub async fn set_mode(&mut self, new_mode: VoiceMode) -> Result<(), AudioError> {
        self.activate_mode(new_mode, true).await
    }

    async fn activate_mode(
        &mut self,
        new_mode: VoiceMode,
        emit_mode_event: bool,
    ) -> Result<(), AudioError> {
        // Resolve generic FullDuplexCloud to whichever cloud config is present.
        let resolved_mode = match new_mode {
            VoiceMode::FullDuplexCloud => {
                if self.config.gemini_live.is_some() {
                    VoiceMode::GeminiLive
                } else if self.config.openai_realtime.is_some() {
                    VoiceMode::OpenAiRealtime
                } else {
                    return Err(AudioError::InvalidConfig(
                        "FullDuplexCloud requested but neither GeminiLive nor OpenAiRealtime is configured"
                            .to_owned(),
                    ));
                }
            }
            other => other,
        };

        // Validate target cloud configuration BEFORE tearing down the active transport so a
        // misconfigured switch leaves the current session untouched.
        match resolved_mode {
            VoiceMode::GeminiLive if self.config.gemini_live.is_none() => {
                return Err(AudioError::InvalidConfig(
                    "GeminiLive mode requires gemini_live config".to_owned(),
                ));
            }
            VoiceMode::OpenAiRealtime if self.config.openai_realtime.is_none() => {
                return Err(AudioError::InvalidConfig(
                    "OpenAiRealtime mode requires openai_realtime config".to_owned(),
                ));
            }
            _ => {}
        }

        // Tear down any previous cloud transport & in-flight speculative STT task cleanly.
        self.teardown_active_transports().await;
        self.reset_utterance_buffers();

        match resolved_mode {
            VoiceMode::GeminiLive => {
                let mut cfg = self.config.gemini_live.clone().ok_or_else(|| {
                    AudioError::InvalidConfig("GeminiLive config missing".to_owned())
                })?;
                let transport = connect_gemini_live_verified(&mut cfg).await?;
                self.config.gemini_live = Some(cfg.clone());
                self.gemini_non_blocking_active
                    .store(cfg.non_blocking_tools, Ordering::Release);
                self.emit(VoiceEvent::SessionOpened {
                    model: cfg.model.clone(),
                    non_blocking: cfg.non_blocking_tools,
                    vad_mode: if cfg.automatic_activity_detection {
                        "server_aad".to_owned()
                    } else {
                        "manual_vad".to_owned()
                    },
                    thinking_budget: cfg.thinking_budget,
                });
                self.active_cloud = Some(self.spawn_gemini_pump(transport, cfg));
                self.mode = VoiceMode::GeminiLive;
                if emit_mode_event {
                    self.emit(VoiceEvent::ModeChanged {
                        mode: VoiceMode::GeminiLive,
                    });
                }
                self.transition_state(VoiceControllerState::Listening);
            }
            VoiceMode::OpenAiRealtime => {
                let cfg = self.config.openai_realtime.clone().ok_or_else(|| {
                    AudioError::InvalidConfig("OpenAiRealtime config missing".to_owned())
                })?;
                let transport = OpenAiRealtimeTransport::connect(cfg).await?;
                self.active_cloud = Some(self.spawn_openai_pump(transport));
                self.mode = VoiceMode::OpenAiRealtime;
                if emit_mode_event {
                    self.emit(VoiceEvent::ModeChanged {
                        mode: VoiceMode::OpenAiRealtime,
                    });
                }
                self.transition_state(VoiceControllerState::Listening);
            }
            VoiceMode::LocalWhisper | VoiceMode::HybridLocal => {
                self.mode = resolved_mode;
                if emit_mode_event {
                    self.emit(VoiceEvent::ModeChanged {
                        mode: resolved_mode,
                    });
                }
                self.transition_state(VoiceControllerState::Listening);
            }
            VoiceMode::Disabled => {
                self.mode = VoiceMode::Disabled;
                if emit_mode_event {
                    self.emit(VoiceEvent::ModeChanged {
                        mode: VoiceMode::Disabled,
                    });
                }
                self.transition_state(VoiceControllerState::Idle);
            }
            VoiceMode::FullDuplexCloud => unreachable!("resolved above"),
        }

        Ok(())
    }

    /// Gracefully closes active transports, cancels any speculative STT tasks, and enters `Idle`.
    pub async fn shutdown(&mut self) {
        self.teardown_active_transports().await;
        self.reset_utterance_buffers();
        self.speaking.store(false, Ordering::Release);
        self.ptt_pressed = false;
        self.transition_state(VoiceControllerState::Idle);
    }

    /// Begins a push-to-talk utterance (active when `trigger == ListeningTrigger::PushToTalk`).
    pub fn begin_push_to_talk(&mut self) {
        self.ptt_pressed = true;
        self.speech_active = true;
        self.utterance_pcm.clear();
        self.utterance_started_at = Some(Instant::now());
        if !self.speaking.load(Ordering::Acquire) {
            self.transition_state(VoiceControllerState::Listening);
        }
        if let Some(ref cloud) = self.active_cloud {
            match cloud.mode {
                VoiceMode::GeminiLive => {
                    let _ = cloud.outbound_tx.try_send(CloudOutbound::ActivityStart);
                }
                VoiceMode::OpenAiRealtime => {
                    let _ = cloud.outbound_tx.try_send(CloudOutbound::ClearAudio);
                }
                _ => {}
            }
        }
    }

    /// Ends a push-to-talk utterance, transcribing buffered local audio or committing cloud audio.
    pub async fn end_push_to_talk(&mut self) -> Result<Option<String>, AudioError> {
        self.ptt_pressed = false;
        self.speech_active = false;

        match self.mode {
            VoiceMode::LocalWhisper | VoiceMode::HybridLocal => {
                self.finalize_local_utterance().await
            }
            VoiceMode::GeminiLive => {
                if let Some(ref cloud) = self.active_cloud {
                    if !self.gemini_audio_accum.is_empty() {
                        let tail = std::mem::take(&mut self.gemini_audio_accum);
                        let _ = cloud.outbound_tx.try_send(CloudOutbound::Audio(tail));
                    }
                    let _ = cloud.outbound_tx.try_send(CloudOutbound::ActivityEnd);
                }
                Ok(None)
            }
            VoiceMode::OpenAiRealtime => {
                if let Some(ref cloud) = self.active_cloud {
                    let _ = cloud.outbound_tx.try_send(CloudOutbound::CommitAudio {
                        create_response: true,
                    });
                }
                Ok(None)
            }
            VoiceMode::Disabled | VoiceMode::FullDuplexCloud => Ok(None),
        }
    }

    /// Pulls the next `20 ms` frame from an [`AudioDeviceBackend`] and runs the full voice pipeline.
    pub async fn process_backend_frame<B>(&mut self, backend: &mut B) -> Result<(), AudioError>
    where
        B: AudioDeviceBackend + ?Sized,
    {
        let frame = backend.next_frame().await?;
        self.process_frame(&frame).await
    }

    /// Processes one `20 ms` mono [`Pcm16Frame`] without speaker playback AEC reference.
    pub async fn process_frame(&mut self, frame: &Pcm16Frame) -> Result<(), AudioError> {
        self.process_frame_with_reference(frame, None).await
    }

    /// Processes one `20 ms` mono [`Pcm16Frame`] while optionally suppressing STT / cloud
    /// audio upload (e.g., while [`crate::AudioSpeaker::is_playback_active`] is `true` so
    /// Symbiosis cannot hear its own speaker output and loop into executing its own voice).
    ///
    /// Out-of-band `TripleClapDetector` emergency stop and waveform metering remain active!
    pub async fn process_frame_with_suppression(
        &mut self,
        frame: &Pcm16Frame,
        suppress_stt_upload: bool,
    ) -> Result<(), AudioError> {
        if !suppress_stt_upload {
            return self.process_frame_with_reference(frame, None).await;
        }
        if frame.samples.is_empty() {
            return Ok(());
        }
        let raw_pcm = frame.to_f32();
        if let Some(stop_ev) = self
            .triple_clap
            .process_frame_20ms(&raw_pcm, frame.timestamp_us)
        {
            let _ = self.speculative.retract().await;
            self.active_speculative_gen = None;
            self.reset_utterance_buffers();
            self.speaking.store(false, Ordering::Release);
            self.ptt_pressed = false;
            self.emit(VoiceEvent::EmergencyStopTriggered {
                source: format!(
                    "triple_clap(peak={:.1}dBFS,conf={:.2})",
                    stop_ev.peak_dbfs, stop_ev.confidence
                ),
            });
            self.transition_state(VoiceControllerState::Idle);
            return Ok(());
        }
        if let Some(wf) = self.waveform.push_f32(&raw_pcm) {
            self.emit(VoiceEvent::Waveform {
                bars: wf.bars,
                rms_db: wf.rms_db,
                speech_active: false,
            });
        }
        Ok(())
    }

    /// Processes one `20 ms` mono [`Pcm16Frame`] with an optional speaker playback reference frame
    /// for echo cancellation (`PbfdafAec`).
    pub async fn process_frame_with_reference(
        &mut self,
        frame: &Pcm16Frame,
        speaker_ref: Option<&[f32]>,
    ) -> Result<(), AudioError> {
        let playback_active = speaker_ref.is_some_and(|r| !r.is_empty());
        self.process_frame_with_playback_state(frame, speaker_ref, playback_active)
            .await
    }

    /// Processes one `20 ms` mono [`Pcm16Frame`] with explicit speaker playback state and
    /// cross-platform playback-aware echo protection:
    /// - When `playback_active == false`: **100% raw unclipped mic audio** flows straight through
    ///   (never clipping the start of a spoken user command!).
    /// - When `playback_active == true` and OS/PipeWire WebRTC AEC3 is confirmed active
    ///   (`hardware_aec_active == true`): skips redundant software `PbfdafAec` and applies a light
    ///   residual-echo / convergence-transient gate (`~-28 dBFS` for `60 ms`) so speaker bleed and
    ///   micro-noises NEVER fire `START_OF_ACTIVITY_INTERRUPTS`, while real near-field human
    ///   barge-in still passes cleanly!
    /// - When `playback_active == true` and OS/PipeWire AEC is unavailable (`hardware_aec_active == false`,
    ///   e.g. Linux fallback, macOS, Windows): runs `PbfdafAec` and suppresses unconverged speaker
    ///   echo to silence unless `PbfdafAec` achieved real convergence (`ERLE >= 6 dB`) with double-talk
    ///   OR sustained loud near-field human speech (`>= 0.14` RMS for `80 ms`) is detected!
    /// - Out-of-band `TripleClapDetector` emergency stop ALWAYS runs on raw mic audio!
    #[allow(clippy::too_many_lines)]
    pub async fn process_frame_with_playback_state(
        &mut self,
        frame: &Pcm16Frame,
        speaker_ref: Option<&[f32]>,
        playback_active: bool,
    ) -> Result<(), AudioError> {
        self.process_frame_with_telemetry(frame, speaker_ref, playback_active)
            .await
            .map(|_| ())
    }

    /// Same as [`Self::process_frame_with_playback_state`], returning concise per-frame mic gate
    /// and RMS telemetry for flight-recorder logging (state transitions + 10 s heartbeats).
    #[allow(clippy::too_many_lines)]
    pub async fn process_frame_with_telemetry(
        &mut self,
        frame: &Pcm16Frame,
        speaker_ref: Option<&[f32]>,
        playback_active: bool,
    ) -> Result<FrameProcessTelemetry, AudioError> {
        if frame.samples.is_empty() {
            return Ok(FrameProcessTelemetry {
                gate_state: MicGateState::Open,
                sent_to_cloud: false,
                gated: false,
                raw_rms: 0.0,
            });
        }

        let raw_pcm = frame.to_f32();
        let raw_rms = frame_rms_f32(&raw_pcm);

        // 1. Out-of-band triple-clap emergency stop runs on RAW 10 ms sub-frames AHEAD of VAD & STT.
        if let Some(stop_ev) = self
            .triple_clap
            .process_frame_20ms(&raw_pcm, frame.timestamp_us)
        {
            let _ = self.speculative.retract().await;
            self.active_speculative_gen = None;
            self.reset_utterance_buffers();
            self.speaking.store(false, Ordering::Release);
            self.ptt_pressed = false;
            self.emit(VoiceEvent::EmergencyStopTriggered {
                source: format!(
                    "triple_clap(peak={:.1}dBFS,conf={:.2})",
                    stop_ev.peak_dbfs, stop_ev.confidence
                ),
            });
            self.transition_state(VoiceControllerState::Idle);
            return Ok(FrameProcessTelemetry {
                gate_state: MicGateState::Open,
                sent_to_cloud: false,
                gated: true,
                raw_rms,
            });
        }

        // 2. Playback-aware acoustic echo cancellation & residual echo guard.
        let mut echo_gated = false;
        let clean_pcm = if !playback_active {
            // Speaker + DAC/room echo tail is completely silent -> 100% raw unclipped mic!
            self.echo_barge_streak = 0;
            self.echo_barge_hangover = 0;
            raw_pcm
        } else if self.hardware_aec_active {
            // PipeWire WebRTC AEC3 already cancelled speaker echo (-35 to -48 dB). Guard ONLY
            // against faint residual echo / initial ~100ms convergence transient (~-47 dBFS)
            // while allowing real near-field human speech (~-24 to -10 dBFS) to barge in cleanly.
            let rms = raw_rms;
            if rms >= 0.040 {
                self.echo_barge_streak = self.echo_barge_streak.saturating_add(1);
                if self.echo_barge_streak >= 3 {
                    self.echo_barge_hangover = 12; // 240 ms hold
                }
            } else {
                self.echo_barge_streak = 0;
                self.echo_barge_hangover = self.echo_barge_hangover.saturating_sub(1);
            }
            if self.echo_barge_hangover > 0 {
                raw_pcm
            } else {
                echo_gated = true;
                vec![0.0_f32; raw_pcm.len()]
            }
        } else {
            // Cross-platform fallback (Linux without PipeWire WebRTC AEC, macOS, Windows):
            // run pure-Rust PbfdafAec when reference frames are available, and keep speaker echo
            // firmly suppressed unless linear AEC converged (>= 6 dB ERLE) with double-talk OR
            // sustained loud near-field human speech breaks through.
            let candidate = match (self.config.enable_aec, speaker_ref) {
                (true, Some(ref_pcm)) if !ref_pcm.is_empty() => {
                    self.aec.process_frame(&raw_pcm, ref_pcm)
                }
                _ => raw_pcm.clone(),
            };
            let cand_rms = frame_rms_f32(&candidate);
            let aec_tel = self.aec.telemetry();
            let linear_barge = speaker_ref.is_some_and(|r| !r.is_empty())
                && aec_tel.erle_db >= 6.0
                && aec_tel.double_talk_detected
                && cand_rms >= 0.045;
            let loud_near_field = raw_rms >= 0.14;
            if linear_barge || loud_near_field {
                self.echo_barge_streak = self.echo_barge_streak.saturating_add(1);
                if self.echo_barge_streak >= 4 {
                    self.echo_barge_hangover = 14; // 280 ms hold
                }
            } else {
                self.echo_barge_streak = 0;
                self.echo_barge_hangover = self.echo_barge_hangover.saturating_sub(1);
            }
            if self.echo_barge_hangover > 0 {
                candidate
            } else {
                echo_gated = true;
                vec![0.0_f32; raw_pcm.len()]
            }
        };

        // 3. Speech-band VAD.
        let vad_decision = self.vad.process_frame(&clean_pcm);
        let speech_active = match self.trigger {
            ListeningTrigger::PushToTalk => self.ptt_pressed,
            ListeningTrigger::HandsFreeVad => {
                matches!(
                    vad_decision.state,
                    VadState::Speech | VadState::PauseHangover
                )
            }
        };
        self.speech_active = speech_active;

        // 4. 16-bar Dynamic Island waveform every 40 ms.
        if let Some(wf) = self.waveform.push_f32(&clean_pcm) {
            self.emit(VoiceEvent::Waveform {
                bars: wf.bars,
                rms_db: wf.rms_db,
                speech_active,
            });
        }

        let paused_for_tool = self.tool_call_paused.load(Ordering::Acquire);
        let gate_state = if paused_for_tool {
            MicGateState::RealtimeInputPaused
        } else if echo_gated {
            MicGateState::PlaybackEchoGuard
        } else {
            MicGateState::Open
        };

        // 5. Mode-specific voice pipeline dispatch.
        let sent_to_cloud = match self.mode {
            VoiceMode::LocalWhisper | VoiceMode::HybridLocal => {
                self.handle_local_whisper_frame(frame, &clean_pcm, vad_decision.event)
                    .await?;
                false
            }
            VoiceMode::GeminiLive => {
                self.handle_gemini_live_frame(&clean_pcm, vad_decision.event.as_ref());
                !paused_for_tool && self.has_active_cloud_transport()
            }
            VoiceMode::OpenAiRealtime => {
                self.handle_openai_realtime_frame(&clean_pcm, vad_decision.event.as_ref());
                self.has_active_cloud_transport()
            }
            VoiceMode::Disabled | VoiceMode::FullDuplexCloud => false,
        };

        Ok(FrameProcessTelemetry {
            gate_state,
            sent_to_cloud,
            gated: paused_for_tool || echo_gated,
            raw_rms,
        })
    }

    fn max_utterance_samples(&self) -> usize {
        (self.config.sample_rate.max(8_000) as usize).saturating_mul(MAX_UTTERANCE_SECONDS)
    }

    fn append_bounded_utterance_pcm(&mut self, samples: &[f32]) -> bool {
        let cap = self.max_utterance_samples();
        if self.utterance_pcm.len() >= cap {
            return true;
        }
        let remaining = cap - self.utterance_pcm.len();
        let take = samples.len().min(remaining);
        self.utterance_pcm.extend_from_slice(&samples[..take]);
        self.utterance_pcm.len() >= cap
    }

    async fn handle_local_whisper_frame(
        &mut self,
        raw_frame: &Pcm16Frame,
        clean_pcm: &[f32],
        vad_event: Option<VadEvent>,
    ) -> Result<(), AudioError> {
        if self.trigger == ListeningTrigger::PushToTalk {
            if self.ptt_pressed && self.append_bounded_utterance_pcm(clean_pcm) {
                // Hit 30 s cap during held PTT -> flush safely without unbounded growth.
                let _ = self.finalize_local_utterance().await?;
                self.utterance_started_at = Some(Instant::now());
            }
            return Ok(());
        }

        // Hands-free VAD mode
        match vad_event {
            Some(VadEvent::SpeechStart) => {
                if !self.speaking.load(Ordering::Acquire) {
                    self.transition_state(VoiceControllerState::Listening);
                }
                self.utterance_pcm.clear();
                for pre in self.pre_roll.drain_ordered() {
                    let _ = self.append_bounded_utterance_pcm(&pre.to_f32());
                }
                let _ = self.append_bounded_utterance_pcm(clean_pcm);
                self.utterance_started_at = Some(Instant::now());
            }
            Some(VadEvent::EndpointCandidate { pause_ms }) => {
                let _ = self.append_bounded_utterance_pcm(clean_pcm);
                if let Some(ref stt) = self.local_stt {
                    let generation = self
                        .speculative
                        .start_speculative(Arc::clone(stt), self.utterance_pcm.clone(), pause_ms)
                        .await;
                    self.active_speculative_gen = Some(generation);
                    if !self.speaking.load(Ordering::Acquire) {
                        self.transition_state(VoiceControllerState::Transcribing);
                    }
                }
            }
            Some(VadEvent::SpeechResumed) => {
                let _ = self.speculative.retract().await;
                self.active_speculative_gen = None;
                let _ = self.append_bounded_utterance_pcm(clean_pcm);
                if !self.speaking.load(Ordering::Acquire) {
                    self.transition_state(VoiceControllerState::Listening);
                }
            }
            Some(VadEvent::SpeechEnd { .. }) => {
                let _ = self.append_bounded_utterance_pcm(clean_pcm);
                let _ = self.finalize_local_utterance().await?;
            }
            Some(VadEvent::SteadyNoiseEscaped { .. }) => {
                let _ = self.speculative.retract().await;
                self.active_speculative_gen = None;
                self.utterance_pcm.clear();
                self.utterance_started_at = None;
            }
            None => {
                if matches!(self.vad.state(), VadState::Speech | VadState::PauseHangover) {
                    if self.append_bounded_utterance_pcm(clean_pcm) {
                        // Force-flush at 30 s cap to prevent OOM on continuous speech.
                        let _ = self.finalize_local_utterance().await?;
                        self.utterance_started_at = Some(Instant::now());
                    }
                } else {
                    self.pre_roll.push(raw_frame.clone());
                }
            }
        }
        Ok(())
    }

    async fn finalize_local_utterance(&mut self) -> Result<Option<String>, AudioError> {
        let pcm = std::mem::take(&mut self.utterance_pcm);
        let _started = self.utterance_started_at.take();
        let spec_gen = self.active_speculative_gen.take();

        if pcm.is_empty() && spec_gen.is_none() {
            return Ok(None);
        }

        let Some(stt) = self.local_stt.clone() else {
            return Ok(None);
        };

        if !self.speaking.load(Ordering::Acquire) {
            self.transition_state(VoiceControllerState::Transcribing);
        }

        let t0 = Instant::now();
        let mut from_speculative = false;
        let chunk = if let Some(gen_id) = spec_gen {
            match self.speculative.commit(gen_id).await {
                Ok(Some(committed)) => {
                    from_speculative = true;
                    Some(committed)
                }
                Ok(None) => {
                    let mut guard = stt.lock().await;
                    guard.transcribe_chunk(&pcm).await?
                }
                Err(err) => {
                    self.transition_state(VoiceControllerState::Error);
                    return Err(err);
                }
            }
        } else {
            let mut guard = stt.lock().await;
            match guard.transcribe_chunk(&pcm).await {
                Ok(res) => res,
                Err(err) => {
                    self.transition_state(VoiceControllerState::Error);
                    return Err(err);
                }
            }
        };

        let latency_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let cleaned = chunk.and_then(|c| self.artefact_filter.clean(&c.text));

        if let Some(text) = cleaned {
            let generation = self.generation_counter.fetch_add(1, Ordering::AcqRel) + 1;

            // Check word-gated barge-in if assistant was speaking.
            let _ = self.evaluate_barge_in(&text);

            if from_speculative {
                self.emit(VoiceEvent::PartialTranscript {
                    generation,
                    text: text.clone(),
                });
            }
            self.emit(VoiceEvent::FinalTranscript {
                generation,
                text: text.clone(),
                latency_ms,
            });

            if !self.speaking.load(Ordering::Acquire) {
                self.transition_state(VoiceControllerState::Listening);
            }
            return Ok(Some(text));
        }

        if !self.speaking.load(Ordering::Acquire) {
            self.transition_state(VoiceControllerState::Listening);
        }
        Ok(None)
    }

    fn handle_gemini_live_frame(&mut self, clean_pcm: &[f32], vad_event: Option<&VadEvent>) {
        if self.tool_call_paused.load(Ordering::Acquire) {
            self.gemini_audio_accum.clear();
            return;
        }
        let Some(ref cloud) = self.active_cloud else {
            return;
        };
        let server_vad = self
            .config
            .gemini_live
            .as_ref()
            .is_some_and(|c| c.automatic_activity_detection);
        let should_send = match self.trigger {
            ListeningTrigger::PushToTalk => self.ptt_pressed,
            ListeningTrigger::HandsFreeVad => true,
        };
        // Only send manual activityStart/activityEnd when server automatic VAD is disabled!
        if self.trigger == ListeningTrigger::HandsFreeVad && !server_vad {
            match vad_event {
                Some(VadEvent::SpeechStart) => {
                    let _ = cloud.outbound_tx.try_send(CloudOutbound::ActivityStart);
                }
                Some(VadEvent::SpeechEnd { .. }) => {
                    if !self.gemini_audio_accum.is_empty() {
                        let tail = std::mem::take(&mut self.gemini_audio_accum);
                        let _ = cloud.outbound_tx.try_send(CloudOutbound::Audio(tail));
                    }
                    let _ = cloud.outbound_tx.try_send(CloudOutbound::ActivityEnd);
                }
                _ => {}
            }
        }
        if should_send && !clean_pcm.is_empty() {
            // Pace steady 40 ms (640 samples @ 16 kHz) audio chunks to cut WebSocket JSON
            // framing overhead in half (25 msg/s vs 50 msg/s) while keeping latency snappy.
            let target_chunk = ((self.config.sample_rate.max(8_000) as usize) * 40) / 1_000;
            self.gemini_audio_accum.extend_from_slice(clean_pcm);
            if self.gemini_audio_accum.len() >= target_chunk {
                let chunk = std::mem::take(&mut self.gemini_audio_accum);
                let _ = cloud.outbound_tx.try_send(CloudOutbound::Audio(chunk));
            }
        }
    }

    fn handle_openai_realtime_frame(&mut self, clean_pcm: &[f32], vad_event: Option<&VadEvent>) {
        let Some(ref cloud) = self.active_cloud else {
            return;
        };
        let server_vad = self
            .config
            .openai_realtime
            .as_ref()
            .is_some_and(|c| c.server_vad);
        let should_send = match self.trigger {
            ListeningTrigger::PushToTalk => self.ptt_pressed,
            ListeningTrigger::HandsFreeVad => true,
        };
        if should_send {
            let pcm_24k = self.resampler_to_24k.process_f32(clean_pcm);
            if !pcm_24k.is_empty() {
                let _ = cloud.outbound_tx.try_send(CloudOutbound::Audio(pcm_24k));
            }
        }
        // Only send manual input_audio_buffer.commit when server_vad is disabled!
        if self.trigger == ListeningTrigger::HandsFreeVad
            && !server_vad
            && matches!(vad_event, Some(VadEvent::SpeechEnd { .. }))
        {
            let _ = cloud.outbound_tx.try_send(CloudOutbound::CommitAudio {
                create_response: true,
            });
        }
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_gemini_pump(
        &self,
        transport: GeminiLiveTransport,
        base_config: GeminiLiveConfig,
    ) -> ActiveCloudTransport {
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<CloudOutbound>(128);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let events_tx = self.events_tx.clone();
        let speaking = Arc::clone(&self.speaking);
        let tool_call_paused = Arc::clone(&self.tool_call_paused);
        let gemini_non_blocking_active = Arc::clone(&self.gemini_non_blocking_active);
        let gen_counter = Arc::clone(&self.generation_counter);

        let task = tokio::spawn(async move {
            let mut state = CloudPumpState::new(gen_counter);
            let mut in_flight_tool_ids: HashSet<String> = HashSet::new();
            tool_call_paused.store(false, Ordering::Release);
            let (mut writer, mut reader) = transport.into_split();
            let mut current_cfg = base_config;
            let mut connected_at = Instant::now();
            let mut last_inbound_at = Instant::now();
            let mut awaiting_pong_since: Option<Instant> = None;
            let mut tool_call_paused_since: Option<Instant> = None;
            let mut pending_response_since: Option<Instant> = None;
            let mut mid_turn_last_activity: Option<Instant> = None;
            let mut watchdog_tick = tokio::time::interval(Duration::from_secs(2));
            watchdog_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut consecutive_retries: u32 = 0;
            let mut consecutive_1011_count: u32 = 0;
            let backoff_schedule: Vec<u64> = if current_cfg.reconnect_backoff_ms.is_empty() {
                vec![300, 900, 2_000]
            } else {
                current_cfg.reconnect_backoff_ms.clone()
            };
            let max_retries = u32::try_from(backoff_schedule.len()).unwrap_or(3).max(1);

            loop {
                enum DisconnectTrigger {
                    GoAway {
                        handle: Option<String>,
                        reason: String,
                    },
                    Fault {
                        code: Option<u16>,
                        reason: String,
                        last_outbound: String,
                    },
                    Watchdog {
                        reason: String,
                    },
                    CleanStop,
                }

                let trigger: DisconnectTrigger = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            tool_call_paused.store(false, Ordering::Release);
                            let _ = writer.close().await;
                            DisconnectTrigger::CleanStop
                        } else {
                            continue;
                        }
                    }
                    _ = watchdog_tick.tick() => {
                        if let Some(since) = tool_call_paused_since
                            && since.elapsed() >= Duration::from_secs(30)
                        {
                            tracing::warn!(
                                elapsed_ms = since.elapsed().as_millis(),
                                in_flight = in_flight_tool_ids.len(),
                                "gemini live tool_call_paused watchdog fired; clearing pause and recovering session"
                            );
                            in_flight_tool_ids.clear();
                            tool_call_paused.store(false, Ordering::Release);
                            DisconnectTrigger::Watchdog {
                                reason: "tool_call_pause_timeout_30s".to_owned(),
                            }
                        } else if let Some(since) = pending_response_since
                            && !speaking.load(Ordering::Acquire)
                            && since.elapsed() >= Duration::from_secs(12)
                        {
                            tracing::warn!(
                                elapsed_ms = since.elapsed().as_millis(),
                                "gemini live turn response stall watchdog fired; reconnecting"
                            );
                            DisconnectTrigger::Watchdog {
                                reason: "server_response_timeout_12s".to_owned(),
                            }
                        } else if let Some(ping_ts) = awaiting_pong_since
                            && ping_ts.elapsed() >= Duration::from_secs(5)
                        {
                            tracing::warn!(
                                "gemini live WebSocket ping/pong timeout; reconnecting dead socket"
                            );
                            DisconnectTrigger::Watchdog {
                                reason: "ws_ping_pong_timeout_5s".to_owned(),
                            }
                        } else if awaiting_pong_since.is_none()
                            && mid_turn_last_activity
                                .is_some_and(|ts| ts.elapsed() >= Duration::from_secs(4))
                            && !tool_call_paused.load(Ordering::Acquire)
                        {
                            // Mid-turn stall probe: if server started emitting audio/text (e.g. a
                            // tiny 160ms prefix) and then went silent for >= 4s without finishing
                            // the turn or calling a tool, actively probe TCP/WS liveness right away
                            // instead of sitting silent for 15-25 seconds!
                            match tokio::time::timeout(
                                Duration::from_secs(3),
                                writer.send_ping(b"mid".to_vec()),
                            )
                            .await
                            {
                                Ok(Ok(())) => {
                                    awaiting_pong_since = Some(Instant::now());
                                    continue;
                                }
                                Ok(Err(err)) => DisconnectTrigger::Fault {
                                    code: extract_ws_close_code(&err.to_string()),
                                    reason: format!("Gemini Live mid-turn ping error: {err}"),
                                    last_outbound: "ping".to_owned(),
                                },
                                Err(_) => DisconnectTrigger::Watchdog {
                                    reason: "ws_mid_turn_ping_write_timeout".to_owned(),
                                },
                            }
                        } else if awaiting_pong_since.is_none()
                            && last_inbound_at.elapsed() >= Duration::from_secs(10)
                        {
                            match tokio::time::timeout(
                                Duration::from_secs(3),
                                writer.send_ping(b"symb".to_vec()),
                            )
                            .await
                            {
                                Ok(Ok(())) => {
                                    awaiting_pong_since = Some(Instant::now());
                                    continue;
                                }
                                Ok(Err(err)) => DisconnectTrigger::Fault {
                                    code: extract_ws_close_code(&err.to_string()),
                                    reason: format!("Gemini Live ping error: {err}"),
                                    last_outbound: "ping".to_owned(),
                                },
                                Err(_) => DisconnectTrigger::Watchdog {
                                    reason: "ws_ping_write_timeout".to_owned(),
                                },
                            }
                        } else {
                            continue;
                        }
                    }
                    // Prioritize INBOUND server audio, tool calls, and interrupts ahead of
                    // outbound mic audio frames so buffered outbound frames can NEVER starve
                    // or delay server responses!
                    inbound = reader.next_inbound() => {
                        last_inbound_at = Instant::now();
                        awaiting_pong_since = None;
                        match inbound {
                            Ok(RealtimeInbound::Ping(payload)) => {
                                match tokio::time::timeout(
                                    Duration::from_secs(4),
                                    writer.send_pong(payload),
                                )
                                .await
                                {
                                    Ok(Ok(())) => continue,
                                    Ok(Err(err)) => {
                                        tracing::warn!(error = %err, "gemini live pong send error");
                                        DisconnectTrigger::Fault {
                                            code: extract_ws_close_code(&err.to_string()),
                                            reason: format!("Gemini Live pong error: {err}"),
                                            last_outbound: "pong".to_owned(),
                                        }
                                    }
                                    Err(_) => DisconnectTrigger::Watchdog {
                                        reason: "ws_pong_write_timeout".to_owned(),
                                    },
                                }
                            }
                            Ok(RealtimeInbound::Pong(_)) => {
                                continue;
                            }
                            Ok(RealtimeInbound::Event(ev)) => {
                                match &ev {
                                    RealtimeEvent::AudioDelta { .. }
                                    | RealtimeEvent::TranscriptDelta { .. } => {
                                        pending_response_since = None;
                                        mid_turn_last_activity = Some(Instant::now());
                                    }
                                    RealtimeEvent::ToolCall { .. }
                                    | RealtimeEvent::TurnComplete
                                    | RealtimeEvent::GenerationComplete
                                    | RealtimeEvent::Interrupted { .. } => {
                                        pending_response_since = None;
                                        mid_turn_last_activity = None;
                                    }
                                    _ => {}
                                }
                                match &ev {
                                    RealtimeEvent::ToolCall { call_id, .. } => {
                                        in_flight_tool_ids.insert(call_id.clone());
                                        for extra_id in reader.pending_tool_call_ids() {
                                            in_flight_tool_ids.insert(extra_id);
                                        }
                                        tool_call_paused.store(true, Ordering::Release);
                                        if tool_call_paused_since.is_none() {
                                            tool_call_paused_since = Some(Instant::now());
                                        }
                                    }
                                    RealtimeEvent::ToolCallCancellation { ids } => {
                                        for id in ids {
                                            in_flight_tool_ids.remove(id);
                                        }
                                        if in_flight_tool_ids.is_empty() {
                                            tool_call_paused.store(false, Ordering::Release);
                                            tool_call_paused_since = None;
                                        }
                                    }
                                    RealtimeEvent::TurnComplete
                                    | RealtimeEvent::GenerationComplete => {
                                        consecutive_retries = 0;
                                        consecutive_1011_count = 0;
                                    }
                                    _ => {}
                                }
                                match state.handle_event(Ok(ev), &events_tx, &speaking, true) {
                                    PumpAction::Continue => continue,
                                    PumpAction::ReconnectGemini { handle } => {
                                        DisconnectTrigger::GoAway {
                                            handle,
                                            reason: "server goAway".to_owned(),
                                        }
                                    }
                                    PumpAction::Fault { code, reason } => {
                                        DisconnectTrigger::Fault {
                                            code,
                                            reason,
                                            last_outbound: writer.last_outbound().to_owned(),
                                        }
                                    }
                                    PumpAction::ClosedUnexpectedly => {
                                        DisconnectTrigger::Fault {
                                            code: Some(1006),
                                            reason: "Gemini Live WebSocket closed unexpectedly (EOF)"
                                                .to_owned(),
                                            last_outbound: writer.last_outbound().to_owned(),
                                        }
                                    }
                                    PumpAction::Stop => DisconnectTrigger::CleanStop,
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    error = %err,
                                    last_outbound = writer.last_outbound(),
                                    "gemini live inbound error"
                                );
                                DisconnectTrigger::Fault {
                                    code: extract_ws_close_code(&err.to_string()),
                                    reason: format!("Gemini Live connection error: {err}"),
                                    last_outbound: writer.last_outbound().to_owned(),
                                }
                            }
                        }
                    }
                    outbound = outbound_rx.recv() => {
                        let Some(cmd) = outbound else {
                            tool_call_paused.store(false, Ordering::Release);
                            let _ = writer.close().await;
                            break;
                        };
                        let paused = tool_call_paused.load(Ordering::Acquire);
                        let send_fut = async {
                            match cmd {
                                CloudOutbound::Audio(_)
                                | CloudOutbound::VideoFrame(_)
                                | CloudOutbound::ActivityStart
                                | CloudOutbound::ActivityEnd
                                    if paused =>
                                {
                                    Ok(())
                                }
                                CloudOutbound::Audio(pcm) => writer.send_audio(&pcm).await,
                                CloudOutbound::VideoFrame(jpeg) => {
                                    writer.send_video_frame("image/jpeg", &jpeg).await
                                }
                                CloudOutbound::ToolResponse {
                                    responses,
                                    post_frame_jpeg,
                                } => {
                                    let all_silent = !responses.is_empty()
                                        && responses
                                            .iter()
                                            .all(|r| r.scheduling.as_deref() == Some("SILENT"));
                                    let res = writer.send_tool_response(&responses).await;
                                    for r in &responses {
                                        in_flight_tool_ids.remove(&r.id);
                                    }
                                    if in_flight_tool_ids.is_empty() {
                                        tool_call_paused.store(false, Ordering::Release);
                                        tool_call_paused_since = None;
                                        if res.is_ok() && !all_silent {
                                            pending_response_since = Some(Instant::now());
                                        }
                                    }
                                    if res.is_ok()
                                        && in_flight_tool_ids.is_empty()
                                        && let Some(jpeg) = post_frame_jpeg
                                    {
                                        writer.send_video_frame("image/jpeg", &jpeg).await
                                    } else {
                                        res
                                    }
                                }
                                CloudOutbound::ActivityStart => {
                                    state.turn_started = Instant::now();
                                    writer.send_activity_start().await
                                }
                                CloudOutbound::ActivityEnd => writer.send_activity_end().await,
                                CloudOutbound::ClientText(text) => writer.send_client_text(&text).await,
                                CloudOutbound::CommitAudio { .. } | CloudOutbound::ClearAudio => Ok(()),
                            }
                        };
                        match tokio::time::timeout(Duration::from_secs(4), send_fut).await {
                            Ok(Ok(())) => continue,
                            Ok(Err(err)) => {
                                tracing::warn!(
                                    error = %err,
                                    last_outbound = writer.last_outbound(),
                                    "gemini live send error"
                                );
                                DisconnectTrigger::Fault {
                                    code: extract_ws_close_code(&err.to_string()),
                                    reason: format!("Gemini Live send error: {err}"),
                                    last_outbound: writer.last_outbound().to_owned(),
                                }
                            }
                            Err(_) => {
                                tracing::warn!(
                                    last_outbound = writer.last_outbound(),
                                    "gemini live outbound write timed out after 4s; recovering socket"
                                );
                                DisconnectTrigger::Watchdog {
                                    reason: "ws_outbound_write_timeout_4s".to_owned(),
                                }
                            }
                        }
                    }
                };

                in_flight_tool_ids.clear();
                tool_call_paused.store(false, Ordering::Release);
                tool_call_paused_since = None;
                pending_response_since = None;
                mid_turn_last_activity = None;
                awaiting_pong_since = None;
                speaking.store(false, Ordering::Release);
                let _ = writer.close().await;

                let (is_go_away, mut fault_reason, mut triggers_conservative) = match trigger {
                    DisconnectTrigger::CleanStop => break,
                    DisconnectTrigger::Watchdog { reason } => {
                        let _ = events_tx.send(VoiceEvent::WatchdogRecovery {
                            reason: reason.clone(),
                        });
                        let _ = events_tx.send(VoiceEvent::AssistantTurnComplete);
                        (true, format!("watchdog recovery: {reason}"), false)
                    }
                    DisconnectTrigger::GoAway { handle, reason } => {
                        if let Some(h) = handle {
                            state.latest_resumption_handle = Some(h);
                        }
                        let _ = events_tx.send(VoiceEvent::WebSocketClosed {
                            code: Some(1001),
                            reason: reason.clone(),
                            last_outbound: writer.last_outbound().to_owned(),
                        });
                        (true, reason, false)
                    }
                    DisconnectTrigger::Fault {
                        code,
                        reason,
                        last_outbound,
                    } => {
                        let _ = events_tx.send(VoiceEvent::WebSocketClosed {
                            code,
                            reason: reason.clone(),
                            last_outbound,
                        });
                        match classify_gemini_ws_error(code, &reason, true) {
                            GeminiWsCloseDisposition::FatalAuthOrPolicy => {
                                let _ = events_tx.send(VoiceEvent::Error { message: reason });
                                let _ = events_tx
                                    .send(VoiceEvent::StateChanged(VoiceControllerState::Error));
                                break;
                            }
                            GeminiWsCloseDisposition::TransientReconnect {
                                triggers_conservative_fallback,
                            } => (false, reason, triggers_conservative_fallback),
                        }
                    }
                };

                // Reset retry counter after >= 15 s of healthy session uptime!
                if connected_at.elapsed() >= HEALTHY_UPTIME_RESET {
                    consecutive_retries = 0;
                    consecutive_1011_count = 0;
                }

                let mut reconnected = false;
                let mut first_attempt_is_go_away = is_go_away;
                loop {
                    let backoff_ms = if first_attempt_is_go_away {
                        first_attempt_is_go_away = false;
                        0
                    } else {
                        consecutive_retries = consecutive_retries.saturating_add(1);
                        if triggers_conservative {
                            consecutive_1011_count = consecutive_1011_count.saturating_add(1);
                        }
                        if consecutive_retries > max_retries {
                            let _ = events_tx.send(VoiceEvent::Error {
                                message: fault_reason.clone(),
                            });
                            let _ = events_tx
                                .send(VoiceEvent::StateChanged(VoiceControllerState::Error));
                            break;
                        }
                        let idx = usize::try_from(consecutive_retries.saturating_sub(1))
                            .unwrap_or(0)
                            .min(backoff_schedule.len().saturating_sub(1));
                        backoff_schedule[idx]
                    };

                    // On retry #2 after repeated 1011 / mid-session 1007 CONTENT_TYPE_AUDIO,
                    // fall back cleanly to conservative BLOCKING setup without thinkingConfig!
                    let mut conservative_fallback = false;
                    if consecutive_1011_count >= 2
                        && (current_cfg.non_blocking_tools || current_cfg.thinking_budget.is_some())
                    {
                        tracing::warn!(
                            consecutive_1011_count,
                            "Gemini Live hit repeated 1011/mid-session 1007; falling back to conservative BLOCKING setup without thinkingConfig"
                        );
                        current_cfg.non_blocking_tools = false;
                        current_cfg.thinking_budget = None;
                        gemini_non_blocking_active.store(false, Ordering::Release);
                        conservative_fallback = true;
                    }

                    let resumed_with_handle = current_cfg.enable_session_resumption
                        && state
                            .latest_resumption_handle
                            .as_deref()
                            .is_some_and(|h| !h.trim().is_empty());

                    let _ = events_tx.send(VoiceEvent::Reconnecting {
                        attempt: consecutive_retries.max(1),
                        max_attempts: max_retries,
                        backoff_ms,
                        reason: fault_reason.clone(),
                        resumed_with_handle,
                        conservative_fallback,
                    });
                    let _ = events_tx
                        .send(VoiceEvent::StateChanged(VoiceControllerState::Reconnecting));

                    if backoff_ms > 0 {
                        let sleep = tokio::time::sleep(Duration::from_millis(backoff_ms));
                        tokio::select! {
                            biased;
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            () = sleep => {}
                        }
                    }
                    if *shutdown_rx.borrow() {
                        break;
                    }

                    let mut attempt_cfg = current_cfg.clone();
                    attempt_cfg.resumption_handle = if resumed_with_handle {
                        state.latest_resumption_handle.clone()
                    } else {
                        None
                    };

                    match reconnect_gemini_live_verified(
                        &mut attempt_cfg,
                        &mut state.latest_resumption_handle,
                    )
                    .await
                    {
                        Ok(new_transport) => {
                            current_cfg.enable_session_resumption =
                                attempt_cfg.enable_session_resumption;
                            current_cfg.non_blocking_tools = attempt_cfg.non_blocking_tools;
                            current_cfg.thinking_budget = attempt_cfg.thinking_budget;
                            gemini_non_blocking_active
                                .store(current_cfg.non_blocking_tools, Ordering::Release);
                            let (w, r) = new_transport.into_split();
                            writer = w;
                            reader = r;
                            connected_at = Instant::now();
                            last_inbound_at = Instant::now();
                            awaiting_pong_since = None;
                            tool_call_paused_since = None;
                            pending_response_since = None;
                            mid_turn_last_activity = None;
                            let _ = events_tx.send(VoiceEvent::SessionOpened {
                                model: current_cfg.model.clone(),
                                non_blocking: current_cfg.non_blocking_tools,
                                vad_mode: if current_cfg.automatic_activity_detection {
                                    "server_aad".to_owned()
                                } else {
                                    "manual_vad".to_owned()
                                },
                                thinking_budget: current_cfg.thinking_budget,
                            });
                            let _ = events_tx
                                .send(VoiceEvent::StateChanged(VoiceControllerState::Listening));
                            reconnected = true;
                            break;
                        }
                        Err(err) => {
                            let err_str = err.to_string();
                            let err_code = extract_ws_close_code(&err_str);
                            tracing::warn!(
                                error = %err_str,
                                attempt = consecutive_retries,
                                "gemini live reconnect attempt failed"
                            );
                            match classify_gemini_ws_error(err_code, &err_str, false) {
                                GeminiWsCloseDisposition::FatalAuthOrPolicy => {
                                    let _ = events_tx.send(VoiceEvent::Error { message: err_str });
                                    let _ = events_tx.send(VoiceEvent::StateChanged(
                                        VoiceControllerState::Error,
                                    ));
                                    break;
                                }
                                GeminiWsCloseDisposition::TransientReconnect {
                                    triggers_conservative_fallback,
                                } => {
                                    fault_reason = err_str;
                                    triggers_conservative = triggers_conservative_fallback;
                                }
                            }
                        }
                    }
                }

                if !reconnected {
                    break;
                }
            }
        });

        ActiveCloudTransport {
            mode: VoiceMode::GeminiLive,
            outbound_tx,
            shutdown_tx,
            task,
        }
    }

    fn spawn_openai_pump(&self, transport: OpenAiRealtimeTransport) -> ActiveCloudTransport {
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<CloudOutbound>(128);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let events_tx = self.events_tx.clone();
        let speaking = Arc::clone(&self.speaking);
        let gen_counter = Arc::clone(&self.generation_counter);

        let task = tokio::spawn(async move {
            let mut state = CloudPumpState::new(gen_counter);
            let (mut writer, mut reader) = transport.into_split();
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            let _ = writer.close().await;
                            break;
                        }
                    }
                    outbound = outbound_rx.recv() => {
                        let Some(cmd) = outbound else {
                            let _ = writer.close().await;
                            break;
                        };
                        let send_res = match cmd {
                            CloudOutbound::Audio(pcm) => writer.send_audio(&pcm).await,
                            CloudOutbound::CommitAudio { create_response } => {
                                state.turn_started = Instant::now();
                                writer.commit_audio(create_response).await
                            }
                            CloudOutbound::ClearAudio => writer.clear_audio_buffer().await,
                            CloudOutbound::ActivityStart
                            | CloudOutbound::ActivityEnd
                            | CloudOutbound::ClientText(_)
                            | CloudOutbound::VideoFrame(_)
                            | CloudOutbound::ToolResponse { .. } => Ok(()),
                        };
                        if let Err(err) = send_res {
                            tracing::warn!(error = %err, "openai realtime send error");
                            let _ = events_tx.send(VoiceEvent::Error {
                                message: format!("OpenAI Realtime send error: {err}"),
                            });
                            let _ = events_tx.send(VoiceEvent::StateChanged(VoiceControllerState::Error));
                            break;
                        }
                    }
                    inbound = reader.next_inbound() => {
                        match inbound {
                            Ok(RealtimeInbound::Ping(payload)) => {
                                if let Err(err) = writer.send_pong(payload).await {
                                    tracing::warn!(error = %err, "openai realtime pong send error");
                                    break;
                                }
                            }
                            Ok(RealtimeInbound::Pong(_)) => {}
                            Ok(RealtimeInbound::Event(ev)) => {
                                if matches!(
                                    state.handle_event(Ok(ev), &events_tx, &speaking, false),
                                    PumpAction::Stop
                                ) {
                                    break;
                                }
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "openai realtime inbound error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        ActiveCloudTransport {
            mode: VoiceMode::OpenAiRealtime,
            outbound_tx,
            shutdown_tx,
            task,
        }
    }

    async fn teardown_active_transports(&mut self) {
        let _ = self.speculative.retract().await;
        self.active_speculative_gen = None;
        self.tool_call_paused.store(false, Ordering::Release);

        if let Some(cloud) = self.active_cloud.take() {
            let _ = cloud.shutdown_tx.send(true);
            drop(cloud.outbound_tx);
            let mut handle = cloud.task;
            if tokio::time::timeout(Duration::from_millis(400), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }

    fn reset_utterance_buffers(&mut self) {
        self.utterance_pcm.clear();
        self.gemini_audio_accum.clear();
        self.utterance_started_at = None;
        self.pre_roll.clear();
        self.vad.reset();
        self.resampler_to_24k.reset();
        self.speech_active = false;
        self.echo_barge_streak = 0;
        self.echo_barge_hangover = 0;
    }

    fn transition_state(&mut self, next: VoiceControllerState) {
        if self.state != next {
            self.state = next;
            self.emit(VoiceEvent::StateChanged(next));
        }
    }

    fn emit(&self, event: VoiceEvent) {
        let _ = self.events_tx.send(event);
    }
}

impl Drop for LiveVoiceController {
    fn drop(&mut self) {
        if let Some(cloud) = self.active_cloud.take() {
            let _ = cloud.shutdown_tx.send(true);
            cloud.task.abort();
        }
    }
}

fn frame_rms_f32(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum_sq: f32 = samples
        .iter()
        .map(|&s| if s.is_finite() { s * s } else { 0.0 })
        .sum();
    #[allow(clippy::cast_precision_loss)]
    (sum_sq / samples.len() as f32).sqrt()
}

/// Connects to Gemini Live and verifies `setupComplete`, gracefully omitting `sessionResumption`
/// or falling back from `NON_BLOCKING`/`thinkingConfig` to conservative `BLOCKING` setup if
/// rejected, while ALWAYS preserving `responseModalities: ["AUDIO"]`.
async fn connect_gemini_live_verified(
    cfg: &mut GeminiLiveConfig,
) -> Result<GeminiLiveTransport, AudioError> {
    let model_lower = cfg.model.to_ascii_lowercase();
    if cfg.response_modalities.is_empty()
        || model_lower.contains("native-audio")
        || model_lower.contains("-live")
        || model_lower.contains("live-")
    {
        cfg.response_modalities = vec!["AUDIO".to_owned()];
    }
    let mut transport = GeminiLiveTransport::connect(cfg.clone()).await?;
    match transport.verify_setup(Duration::from_secs(5)).await {
        Ok(()) => Ok(transport),
        Err(setup_err) => {
            let err_str = setup_err.to_string();
            let err_lower = err_str.to_ascii_lowercase();
            let is_hard_auth = err_lower.contains("401")
                || err_lower.contains("403")
                || err_lower.contains("api key")
                || err_lower.contains("unauthenticated")
                || err_lower.contains("permission_denied");
            if is_hard_auth {
                return Err(setup_err);
            }

            // If the default model (`models/gemini-4-live`) is not yet enabled on a user's key,
            // fall back transparently to `FALLBACK_GEMINI_LIVE_MODEL` (`gemini-2.5-flash-native-audio-latest`).
            if cfg.model == DEFAULT_GEMINI_LIVE_MODEL
                && (err_lower.contains("not found")
                    || err_lower.contains("not supported")
                    || err_lower.contains("1008"))
            {
                tracing::warn!(
                    model = %cfg.model,
                    fallback = FALLBACK_GEMINI_LIVE_MODEL,
                    error = %err_str,
                    "primary Gemini Live model unavailable on key; switching to fallback model"
                );
                FALLBACK_GEMINI_LIVE_MODEL.clone_into(&mut cfg.model);
                let mut retry = GeminiLiveTransport::connect(cfg.clone()).await?;
                retry.verify_setup(Duration::from_secs(5)).await?;
                return Ok(retry);
            }

            if cfg.enable_context_window_compression
                && (err_lower.contains("contextwindowcompression")
                    || err_lower.contains("context_window_compression")
                    || err_lower.contains("slidingwindow"))
            {
                tracing::warn!(
                    error = %err_str,
                    "Gemini Live setup rejected contextWindowCompression; retrying without it"
                );
                cfg.enable_context_window_compression = false;
                let mut retry = GeminiLiveTransport::connect(cfg.clone()).await?;
                retry.verify_setup(Duration::from_secs(5)).await?;
                return Ok(retry);
            }

            if cfg.enable_session_resumption
                && (err_lower.contains("sessionresumption")
                    || err_lower.contains("session_resumption")
                    || err_lower.contains("resumption"))
            {
                tracing::warn!(
                    error = %err_str,
                    "Gemini Live setup rejected sessionResumption; retrying without sessionResumption"
                );
                cfg.enable_session_resumption = false;
                cfg.resumption_handle = None;
                let mut retry = GeminiLiveTransport::connect(cfg.clone()).await?;
                retry.verify_setup(Duration::from_secs(5)).await?;
                return Ok(retry);
            }

            if cfg.non_blocking_tools || cfg.thinking_budget.is_some() {
                tracing::warn!(
                    error = %err_str,
                    "Gemini Live setup rejected NON_BLOCKING/thinkingConfig; retrying with standard blocking setup"
                );
                cfg.non_blocking_tools = false;
                cfg.thinking_budget = None;
                let mut retry = GeminiLiveTransport::connect(cfg.clone()).await?;
                retry.verify_setup(Duration::from_secs(5)).await?;
                return Ok(retry);
            }

            Err(setup_err)
        }
    }
}

/// Reconnects Gemini Live with a saved `sessionResumption` handle when available, falling back
/// immediately to a clean fresh session (without handle) if the server rejects the handle with
/// `1007`, `1008`, or `1011`.
async fn reconnect_gemini_live_verified(
    cfg: &mut GeminiLiveConfig,
    saved_handle: &mut Option<String>,
) -> Result<GeminiLiveTransport, AudioError> {
    if cfg.response_modalities.is_empty() || cfg.model.to_ascii_lowercase().contains("native-audio")
    {
        cfg.response_modalities = vec!["AUDIO".to_owned()];
    }
    let attempted_with_handle = cfg.resumption_handle.is_some();
    let mut transport = GeminiLiveTransport::connect(cfg.clone()).await?;
    match transport.verify_setup(Duration::from_secs(5)).await {
        Ok(()) => Ok(transport),
        Err(setup_err) => {
            let err_str = setup_err.to_string();
            let err_lower = err_str.to_ascii_lowercase();
            let err_code = extract_ws_close_code(&err_str);

            if attempted_with_handle
                && (matches!(err_code, Some(1007 | 1008 | 1011))
                    || err_lower.contains("resum")
                    || err_lower.contains("handle"))
            {
                tracing::warn!(
                    error = %err_str,
                    "Gemini Live rejected sessionResumption handle; falling back to clean fresh session"
                );
                *saved_handle = None;
                cfg.resumption_handle = None;
                return connect_gemini_live_verified(cfg).await;
            }

            if cfg.enable_session_resumption
                && (err_lower.contains("sessionresumption")
                    || err_lower.contains("session_resumption"))
            {
                *saved_handle = None;
                cfg.enable_session_resumption = false;
                cfg.resumption_handle = None;
                return connect_gemini_live_verified(cfg).await;
            }

            Err(setup_err)
        }
    }
}

enum PumpAction {
    Continue,
    ReconnectGemini { handle: Option<String> },
    Fault { code: Option<u16>, reason: String },
    ClosedUnexpectedly,
    Stop,
}

struct CloudPumpState {
    gen_counter: Arc<AtomicU64>,
    active_gen: u64,
    user_turn_text: String,
    turn_started: Instant,
    latest_resumption_handle: Option<String>,
}

impl CloudPumpState {
    fn new(gen_counter: Arc<AtomicU64>) -> Self {
        let active_gen = gen_counter.fetch_add(1, Ordering::AcqRel) + 1;
        Self {
            gen_counter,
            active_gen,
            user_turn_text: String::new(),
            turn_started: Instant::now(),
            latest_resumption_handle: None,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn handle_event(
        &mut self,
        event: Result<RealtimeEvent, AudioError>,
        events_tx: &broadcast::Sender<VoiceEvent>,
        speaking: &Arc<AtomicBool>,
        flush_on_turn_complete: bool,
    ) -> PumpAction {
        match event {
            Ok(RealtimeEvent::SessionReady { .. }) => {
                let _ = events_tx.send(VoiceEvent::AssistantTurnComplete);
                let _ = events_tx.send(VoiceEvent::StateChanged(VoiceControllerState::Listening));
            }
            Ok(RealtimeEvent::TranscriptDelta {
                text,
                is_final,
                role,
            }) => {
                // CRITICAL SECURITY & CORRECTNESS INVARIANT:
                // Only `role == "user"` input transcription may emit `PartialTranscript` /
                // `FinalTranscript` (which drive desktop commands). Assistant speech output is
                // routed strictly to `AssistantTranscript` so replies NEVER execute commands!
                if role.eq_ignore_ascii_case("user") {
                    if is_final {
                        let final_text = if self.user_turn_text.is_empty() {
                            text
                        } else if text.is_empty() {
                            std::mem::take(&mut self.user_turn_text)
                        } else {
                            let mut combined = std::mem::take(&mut self.user_turn_text);
                            if !combined.ends_with(' ') && !text.starts_with(' ') {
                                combined.push(' ');
                            }
                            combined.push_str(&text);
                            combined
                        };
                        let latency_ms = u64::try_from(self.turn_started.elapsed().as_millis())
                            .unwrap_or(u64::MAX);
                        if !final_text.trim().is_empty() {
                            let _ = events_tx.send(VoiceEvent::FinalTranscript {
                                generation: self.active_gen,
                                text: final_text.trim().to_owned(),
                                latency_ms,
                            });
                        }
                        self.user_turn_text.clear();
                        self.active_gen = self.gen_counter.fetch_add(1, Ordering::AcqRel) + 1;
                    } else {
                        if flush_on_turn_complete {
                            self.user_turn_text.push_str(&text);
                        }
                        let preview = if flush_on_turn_complete {
                            self.user_turn_text.trim().to_owned()
                        } else {
                            text
                        };
                        if !preview.is_empty() {
                            let _ = events_tx.send(VoiceEvent::PartialTranscript {
                                generation: self.active_gen,
                                text: preview,
                            });
                        }
                    }
                } else {
                    // If Gemini Live starts replying after streaming user `inputTranscription`
                    // without an explicit `finished: true`, flush the user's command immediately
                    // so desktop execution starts in parallel with Gemini's spoken acknowledgement!
                    if flush_on_turn_complete && !self.user_turn_text.trim().is_empty() {
                        let final_text = std::mem::take(&mut self.user_turn_text);
                        let latency_ms = u64::try_from(self.turn_started.elapsed().as_millis())
                            .unwrap_or(u64::MAX);
                        let _ = events_tx.send(VoiceEvent::FinalTranscript {
                            generation: self.active_gen,
                            text: final_text.trim().to_owned(),
                            latency_ms,
                        });
                        self.active_gen = self.gen_counter.fetch_add(1, Ordering::AcqRel) + 1;
                    }
                    let _ = events_tx.send(VoiceEvent::AssistantTranscript {
                        generation: self.active_gen,
                        text,
                        is_final,
                    });
                }
            }
            Ok(RealtimeEvent::AudioDelta {
                pcm16_le,
                sample_rate,
            }) => {
                if flush_on_turn_complete && !self.user_turn_text.trim().is_empty() {
                    let final_text = std::mem::take(&mut self.user_turn_text);
                    let latency_ms =
                        u64::try_from(self.turn_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let _ = events_tx.send(VoiceEvent::FinalTranscript {
                        generation: self.active_gen,
                        text: final_text.trim().to_owned(),
                        latency_ms,
                    });
                    self.active_gen = self.gen_counter.fetch_add(1, Ordering::AcqRel) + 1;
                }
                if !speaking.swap(true, Ordering::AcqRel) {
                    let _ =
                        events_tx.send(VoiceEvent::StateChanged(VoiceControllerState::Speaking));
                }
                let _ = events_tx.send(VoiceEvent::AssistantAudioDelta {
                    pcm16_le,
                    sample_rate,
                });
            }
            Ok(RealtimeEvent::Interrupted { reason }) => {
                speaking.store(false, Ordering::Release);
                let _ = events_tx.send(VoiceEvent::BargeInInterrupt { reason });
                let _ = events_tx.send(VoiceEvent::AssistantTurnComplete);
                let _ = events_tx.send(VoiceEvent::StateChanged(VoiceControllerState::Listening));
            }
            Ok(RealtimeEvent::GenerationComplete) => {
                let _ = events_tx.send(VoiceEvent::AssistantGenerationComplete);
            }
            Ok(RealtimeEvent::TurnComplete) => {
                speaking.store(false, Ordering::Release);
                if flush_on_turn_complete && !self.user_turn_text.trim().is_empty() {
                    let final_text = std::mem::take(&mut self.user_turn_text);
                    let latency_ms =
                        u64::try_from(self.turn_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let _ = events_tx.send(VoiceEvent::FinalTranscript {
                        generation: self.active_gen,
                        text: final_text,
                        latency_ms,
                    });
                    self.active_gen = self.gen_counter.fetch_add(1, Ordering::AcqRel) + 1;
                }
                let _ = events_tx.send(VoiceEvent::AssistantTurnComplete);
                let _ = events_tx.send(VoiceEvent::StateChanged(VoiceControllerState::Listening));
            }
            Ok(RealtimeEvent::SessionResumptionUpdate { handle, resumable }) => {
                if resumable && !handle.is_empty() {
                    self.latest_resumption_handle = Some(handle);
                }
            }
            Ok(RealtimeEvent::GoAway {
                resumption_handle, ..
            }) => {
                let handle = resumption_handle.or_else(|| self.latest_resumption_handle.clone());
                return PumpAction::ReconnectGemini { handle };
            }
            Ok(RealtimeEvent::Error { message }) => {
                tracing::warn!(message = %message, "realtime transport error event");
                if flush_on_turn_complete {
                    return PumpAction::Fault {
                        code: extract_ws_close_code(&message),
                        reason: message,
                    };
                }
                let _ = events_tx.send(VoiceEvent::Error { message });
                let _ = events_tx.send(VoiceEvent::StateChanged(VoiceControllerState::Error));
                return PumpAction::Stop;
            }
            Ok(RealtimeEvent::Closed) => {
                if flush_on_turn_complete {
                    return PumpAction::ClosedUnexpectedly;
                }
                return PumpAction::Stop;
            }
            Err(_) => return PumpAction::Stop,
            Ok(RealtimeEvent::ToolCall {
                call_id,
                name,
                arguments_json,
            }) => {
                if flush_on_turn_complete && !self.user_turn_text.trim().is_empty() {
                    let final_text = std::mem::take(&mut self.user_turn_text);
                    let latency_ms =
                        u64::try_from(self.turn_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let _ = events_tx.send(VoiceEvent::FinalTranscript {
                        generation: self.active_gen,
                        text: final_text.trim().to_owned(),
                        latency_ms,
                    });
                    self.active_gen = self.gen_counter.fetch_add(1, Ordering::AcqRel) + 1;
                }
                let _ = events_tx.send(VoiceEvent::ToolCall {
                    call_id,
                    name,
                    arguments_json,
                });
            }
            Ok(RealtimeEvent::ToolCallCancellation { ids }) => {
                let _ = events_tx.send(VoiceEvent::ToolCallCancelled { ids });
            }
            Ok(RealtimeEvent::ToolCallDelta { .. }) => {}
        }
        PumpAction::Continue
    }
}
