//! Live voice bridge connecting `symbiosis-audio`'s [`LiveVoiceController`]
//! (`PipeWireSubprocessMic` + `WaveformMeter` + `SpeechBandVad` + `TripleClapDetector` +
//! `LocalWhisperManager` + `GeminiLiveTransport` / `OpenAiRealtimeTransport` + `AudioSpeaker`)
//! directly into `symbiosis-broker`'s live [`BrokerRuntimeState`], `/v1/events` stream, and
//! [`DesktopDriver`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use symbiosis_api::{
    BrokerRuntimeState, MicTestResponse, VoiceDevicesResponse, VoiceInputDeviceView,
    VoiceInputMode, VoiceMode as ApiVoiceMode, VoiceReadinessSnapshot, VoiceTranscriptRequest,
};
use symbiosis_audio::{
    AudioDeviceBackend, AudioDeviceConfig, AudioSpeaker, DEFAULT_GEMINI_LIVE_MODEL, EarconKind,
    GeminiLiveConfig, ListeningTrigger, LiveMicBackendKind, LiveVoiceConfig, LiveVoiceController,
    LocalWhisperManager, OpenAiRealtimeConfig, PipeWireAecConfig, PipeWireEchoCancelSession,
    PipeWireSubprocessConfig, PipeWireSubprocessMic, SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION,
    SubprocessCaptureCommand, ToolCallResponse, VoiceControllerState, VoiceEvent,
    VoiceMode as AudioVoiceMode, list_input_devices_async, run_bounded_mic_test, speak_text_reply,
};
use symbiosis_os::{DesktopDriver, SecretStore};
use symbiosis_protocol::Mode;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

use crate::live_tools::{
    DesktopToolExecutor, ToolCancellationRegistry, capture_desktop_observation_for_live_stream,
    extract_click_target_arg,
};

const GEMINI_LIVE_SYSTEM_INSTRUCTION: &str = "You are Symbiosis, a fast, helpful hands-free desktop assistant. \
Acknowledge the user's desktop command concisely in 2 to 6 natural spoken words (for example: 'Opening Thunderbird.' or 'Scrolling down.'). \
Keep replies brief and direct.";

enum VoiceTaskCmd {
    HotSwap {
        mode: AudioVoiceMode,
        trigger: ListeningTrigger,
        gemini: Option<Box<GeminiLiveConfig>>,
        openai: Option<Box<OpenAiRealtimeConfig>>,
        gemini_tools_enabled: bool,
    },
    SendVideoFrame(Vec<u8>),
    SendToolResponse {
        responses: Vec<ToolCallResponse>,
        post_frame_jpeg: Option<Vec<u8>>,
    },
}

struct ActiveVoiceSession {
    shutdown_tx: watch::Sender<bool>,
    cmd_tx: mpsc::Sender<VoiceTaskCmd>,
    task: JoinHandle<()>,
}

/// Manages a live [`LiveVoiceController`], microphone capture loop, live screen streamer,
/// safe Skydive [`DesktopToolExecutor`], and native [`AudioSpeaker`] attached to a running
/// `symbiosis-broker` daemon.
pub struct LiveVoiceBridge<D: DesktopDriver> {
    driver: Arc<D>,
    runtime: Arc<BrokerRuntimeState>,
    secret_store: Option<Arc<dyn SecretStore>>,
    tool_executor: Arc<DesktopToolExecutor<D>>,
    speaker: Arc<AudioSpeaker>,
    session: Mutex<Option<ActiveVoiceSession>>,
    last_readiness: Mutex<VoiceReadinessSnapshot>,
}

impl<D: DesktopDriver + 'static> LiveVoiceBridge<D> {
    pub fn new(
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
        secret_store: Arc<dyn SecretStore>,
    ) -> Self {
        Self::with_optional_secret_store(driver, runtime, Some(secret_store))
    }

    pub fn with_optional_secret_store(
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
        secret_store: Option<Arc<dyn SecretStore>>,
    ) -> Self {
        let tool_executor = Arc::new(DesktopToolExecutor::new(
            Arc::clone(&driver),
            Arc::clone(&runtime),
        ));
        Self::with_services(driver, runtime, secret_store, tool_executor)
    }

    pub fn with_services(
        driver: Arc<D>,
        runtime: Arc<BrokerRuntimeState>,
        secret_store: Option<Arc<dyn SecretStore>>,
        tool_executor: Arc<DesktopToolExecutor<D>>,
    ) -> Self {
        let speaker = Arc::new(AudioSpeaker::spawn_host());
        speaker.set_muted(!runtime.talkback_enabled());
        let log_runtime = Arc::clone(&runtime);
        speaker.set_completion_listener(move |ev| {
            log_runtime.log_session(
                "INFO",
                "speaker",
                &format!(
                    "sink={} rate={}Hz bytes={} audio_ms={} drain_ms={} reason={}",
                    ev.sink,
                    ev.sample_rate,
                    ev.bytes_written,
                    ev.audio_duration_ms,
                    ev.drain_duration_ms,
                    ev.reason
                ),
            );
        });
        Self {
            driver,
            runtime,
            secret_store,
            tool_executor,
            speaker,
            session: Mutex::new(None),
            last_readiness: Mutex::new(VoiceReadinessSnapshot::default()),
        }
    }

    pub fn speaker(&self) -> &Arc<AudioSpeaker> {
        &self.speaker
    }

    /// Synchronizes mute state with the runtime's `talkback_enabled` toggle.
    pub fn sync_talkback_mute(&self) {
        self.speaker.set_muted(!self.runtime.talkback_enabled());
    }

    /// Speaks a concise confirmation or status reply asynchronously through the host speakers
    /// (Gemini TTS when configured, falling back to OS TTS or subtle earcon chime).
    ///
    /// Security invariant: assistant speech is published strictly as `AssistantTranscript`
    /// and played to speakers with self-hearing suppression; it NEVER dispatches commands.
    pub fn speak_reply_in_background(&self, text: impl Into<String>) {
        let reply = text.into();
        let clean = reply.trim().to_owned();
        if clean.is_empty() {
            return;
        }
        self.runtime.publish_assistant_transcript(&clean, true);
        self.sync_talkback_mute();
        if !self.runtime.talkback_enabled() {
            return;
        }

        let speaker = Arc::clone(&self.speaker);
        let runtime = Arc::clone(&self.runtime);
        let secret_store = self.secret_store.clone();
        tokio::spawn(async move {
            let api_key = resolve_gemini_key(&runtime, secret_store.as_deref()).await;
            speak_text_reply(&speaker, api_key.as_deref(), &clean).await;
            if runtime.voice_status().listening {
                runtime.publish_voice_state("listening", Some("Listening — speak now"));
            } else {
                runtime.publish_voice_state("idle", None);
            }
        });
    }

    /// Immediately stops speaker playback and plays the soft descending emergency-stop earcon.
    pub async fn emergency_stop_audio(&self) {
        self.speaker.flush_and_stop();
        if self.runtime.talkback_enabled() {
            self.speaker.play_earcon(EarconKind::EmergencyStop);
        }
        let _ = self.stop().await;
    }

    /// Probes microphone devices, `whisper-server`/`whisper-cli` + GGML model availability,
    /// and cloud Live WebSocket API key readiness without blocking the async runtime.
    pub async fn probe_readiness(
        &self,
        voice_mode: ApiVoiceMode,
        _input_mode: VoiceInputMode,
    ) -> VoiceReadinessSnapshot {
        let devices = list_input_devices_async().await;
        let real_device = devices
            .iter()
            .find(|d| d.backend != LiveMicBackendKind::Synthetic);

        let mic_detected = real_device.is_some();
        let mic_device = real_device.map(|d| d.name.clone());
        let mic_backend = real_device.map(|d| d.backend);

        let discovery = tokio::task::spawn_blocking(|| LocalWhisperManager::new().discover())
            .await
            .ok();

        let local_stt_available = discovery
            .as_ref()
            .is_some_and(symbiosis_audio::LocalWhisperDiscovery::is_ready);

        let has_capture_bin = tokio::task::spawn_blocking(|| {
            SubprocessCaptureCommand::resolve_available(16_000, None).is_some()
        })
        .await
        .unwrap_or(false);

        let mic_status = match (&mic_device, mic_backend) {
            (Some(name), Some(backend)) if has_capture_bin => {
                format!("Microphone ready: {name} ({backend:?})")
            }
            (Some(name), _) => {
                format!(
                    "Microphone detected ({name}), but pw-record/parec/ffmpeg is missing — install PipeWire/PulseAudio utils or ffmpeg"
                )
            }
            _ => "Headless fallback: no physical microphone detected (use text or /v1/voice/transcript)"
                .to_owned(),
        };

        let stt_hint = match voice_mode {
            ApiVoiceMode::GeminiLive => {
                if self.resolve_gemini_api_key().await.is_some() {
                    format!(
                        "Gemini Live ready ({DEFAULT_GEMINI_LIVE_MODEL}, speaker: {})",
                        self.speaker.sink_kind().as_str()
                    )
                } else {
                    "Gemini Live selected — save your Gemini API key in Accounts & Providers (or set GEMINI_API_KEY)"
                        .to_owned()
                }
            }
            ApiVoiceMode::OpenAiRealtime => {
                if self.resolve_openai_api_key().await.is_some() {
                    format!(
                        "OpenAI Realtime ready (speaker: {})",
                        self.speaker.sink_kind().as_str()
                    )
                } else {
                    "OpenAI Realtime selected — save your OpenAI API key in Accounts & Providers (or set OPENAI_API_KEY)"
                        .to_owned()
                }
            }
            ApiVoiceMode::LocalWhisper | ApiVoiceMode::HybridLocal | ApiVoiceMode::LocalOnly => {
                match discovery {
                    Some(ref d) if d.is_ready() => {
                        let bin_label = if d.server_binary.is_some() {
                            "whisper-server"
                        } else {
                            "whisper-cli"
                        };
                        let model_label = d
                            .preferred_model
                            .as_ref()
                            .and_then(|p| p.file_name())
                            .and_then(|n| n.to_str())
                            .unwrap_or("ggml-model.bin");
                        format!("Local CPU Whisper ready ({bin_label} + {model_label})")
                    }
                    Some(ref d) if d.server_binary.is_none() && d.cli_binary.is_none() => {
                        "Local STT not installed yet (whisper-server/whisper-cli not found) — install whisper.cpp or switch to Gemini Live / OpenAI Realtime"
                            .to_owned()
                    }
                    Some(ref d) => {
                        format!(
                            "whisper.cpp found, but no GGML model cached in {} — download ggml-base.en-q5_1.bin or switch to Gemini Live",
                            d.models_dir.display()
                        )
                    }
                    None => {
                        "Local STT status unavailable — install whisper-server/whisper-cli or switch to Gemini Live"
                            .to_owned()
                    }
                }
            }
        };

        let snapshot = VoiceReadinessSnapshot {
            mic_detected,
            mic_device,
            mic_status,
            local_stt_available,
            stt_hint,
        };
        *self.last_readiness.lock().await = snapshot.clone();
        snapshot
    }

    /// Starts live microphone capture, connects Gemini Live / `OpenAI` Realtime / local Whisper,
    /// plays a subtle rising start-listening earcon, and streams [`VoiceEvent`]s onto `/v1/events`.
    #[allow(clippy::too_many_lines)]
    pub async fn start(
        &self,
        voice_mode: ApiVoiceMode,
        input_mode: VoiceInputMode,
    ) -> VoiceReadinessSnapshot {
        // Cleanly stop any prior session before starting a fresh one.
        let _ = self.stop().await;
        self.sync_talkback_mute();

        let mut readiness = self.probe_readiness(voice_mode, input_mode).await;
        let audio_mode = map_api_voice_mode(voice_mode);
        let trigger = map_api_input_mode(input_mode);
        let gemini_cfg = self.build_gemini_live_config(input_mode).await;
        let openai_cfg = self.build_openai_realtime_config(input_mode).await;

        let effective_mode = match audio_mode {
            AudioVoiceMode::GeminiLive if gemini_cfg.is_none() => {
                self.runtime.publish_voice_error(
                    "Gemini Live API key is missing — save it in Accounts & Providers or set GEMINI_API_KEY",
                );
                AudioVoiceMode::LocalWhisper
            }
            AudioVoiceMode::OpenAiRealtime if openai_cfg.is_none() => {
                self.runtime.publish_voice_error(
                    "OpenAI Realtime API key is missing — save it in Accounts & Providers or set OPENAI_API_KEY",
                );
                AudioVoiceMode::LocalWhisper
            }
            other => other,
        };

        let mut controller = LiveVoiceController::new(LiveVoiceConfig {
            mode: effective_mode,
            trigger,
            gemini_live: gemini_cfg,
            openai_realtime: openai_cfg,
            ..LiveVoiceConfig::default()
        });

        // Attach local CPU whisper.cpp STT engine automatically when installed & model is cached.
        if readiness.local_stt_available {
            let manager = LocalWhisperManager::new();
            match manager.create_stt_engine(None).await {
                Ok(stt) => {
                    controller.set_local_stt(stt);
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to initialize local whisper STT engine; mic waveform remains active");
                    readiness.stt_hint = format!("Local Whisper init failed: {err}");
                }
            }
        }

        // Start LiveVoiceController; surface any cloud WebSocket error explicitly over SSE + status!
        if let Err(err) = controller.start_listening().await {
            let err_msg = format!("Cloud voice connect failed: {err}");
            tracing::warn!(error = %err, "LiveVoiceController cloud start failed; falling back to local waveform");
            readiness.stt_hint.clone_from(&err_msg);
            self.runtime.publish_voice_error(&err_msg);
            let _ = controller.set_mode(AudioVoiceMode::LocalWhisper).await;
        } else {
            self.runtime
                .publish_voice_state("listening", Some("Listening — speak now"));
        }

        // In Push-to-Talk mode, clicking "Start Listening" actively opens the utterance gate
        // until "Stop Listening" is clicked (preventing silent dropped frames!).
        if trigger == ListeningTrigger::PushToTalk {
            controller.begin_push_to_talk();
        }

        // On Linux with PipeWire WebRTC AEC3 (`libpipewire-module-echo-cancel` + `libspa-aec-webrtc`),
        // spin up a cleanly scoped virtual sink/source pair (priority 0 -> NEVER alters global OS
        // defaults!) so speaker audio is sample-synchronized and cancelled before reaching Gemini!
        let mut pw_aec_session: Option<PipeWireEchoCancelSession> = None;
        if readiness.mic_detected {
            if let Some(aec) =
                PipeWireEchoCancelSession::try_start(PipeWireAecConfig::default()).await
            {
                self.speaker
                    .set_target_sink(Some(aec.sink_name().to_owned()));
                controller.set_hardware_aec_active(true);
                self.runtime.log_session(
                    "INFO",
                    "voice.aec",
                    &format!(
                        "backend=pipewire_webrtc_aec3 sink={} source={}",
                        aec.sink_name(),
                        aec.source_name()
                    ),
                );
                pw_aec_session = Some(aec);
            } else {
                self.speaker.set_target_sink(None);
                controller.set_hardware_aec_active(false);
                self.runtime
                    .log_session("INFO", "voice.aec", "backend=software_playback_guard");
            }
        }

        // Pre-warm persistent speaker output stream so Turn 1 plays with 0 ms spawn latency.
        if self.runtime.talkback_enabled() {
            self.speaker.warm_up();
        }

        // Open real PipeWire/PulseAudio/ffmpeg microphone capture when a real device is present.
        let mut live_mic: Option<PipeWireSubprocessMic> = None;
        if readiness.mic_detected {
            let preferred_source = pw_aec_session
                .as_ref()
                .map(|aec| aec.source_name().to_owned());
            let mut mic = PipeWireSubprocessMic::new(PipeWireSubprocessConfig {
                device: AudioDeviceConfig {
                    target_sample_rate: 16_000,
                    input_device_name: preferred_source.clone(),
                    ..AudioDeviceConfig::default()
                },
                ..PipeWireSubprocessConfig::default()
            });
            match mic.start().await {
                Ok(()) => {
                    let aec_label = if pw_aec_session.is_some() {
                        " + WebRTC AEC3"
                    } else {
                        ""
                    };
                    readiness.mic_status = format!(
                        "Live capture active via {}{aec_label} ({})",
                        mic.backend_name(),
                        readiness.mic_device.as_deref().unwrap_or("default mic")
                    );
                    live_mic = Some(mic);
                    if self.runtime.talkback_enabled() {
                        self.speaker.play_earcon(EarconKind::ListenStart);
                    }
                }
                Err(err) => {
                    // If scoped AEC capture failed unexpectedly, fall back cleanly to default mic.
                    if let Some(mut aec) = pw_aec_session.take() {
                        self.speaker.set_target_sink(None);
                        controller.set_hardware_aec_active(false);
                        aec.stop().await;
                        let mut fallback_mic =
                            PipeWireSubprocessMic::new(PipeWireSubprocessConfig {
                                device: AudioDeviceConfig {
                                    target_sample_rate: 16_000,
                                    ..AudioDeviceConfig::default()
                                },
                                ..PipeWireSubprocessConfig::default()
                            });
                        if fallback_mic.start().await.is_ok() {
                            readiness.mic_status = format!(
                                "Live capture active via {} ({})",
                                fallback_mic.backend_name(),
                                readiness.mic_device.as_deref().unwrap_or("default mic")
                            );
                            live_mic = Some(fallback_mic);
                            if self.runtime.talkback_enabled() {
                                self.speaker.play_earcon(EarconKind::ListenStart);
                            }
                        } else {
                            tracing::info!(error = %err, "live subprocess mic unavailable; running in headless standby");
                            readiness.mic_status = format!(
                                "Headless fallback: {err} (use text or /v1/voice/transcript)"
                            );
                        }
                    } else {
                        tracing::info!(error = %err, "live subprocess mic unavailable; running in headless standby");
                        readiness.mic_status =
                            format!("Headless fallback: {err} (use text or /v1/voice/transcript)");
                    }
                }
            }
        }

        *self.last_readiness.lock().await = readiness.clone();

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<VoiceTaskCmd>(64);
        let runtime = Arc::clone(&self.runtime);
        let driver = Arc::clone(&self.driver);
        let speaker = Arc::clone(&self.speaker);
        let tool_executor = Arc::clone(&self.tool_executor);
        let initial_gemini_tools = controller.gemini_desktop_tools_active();
        let gemini_tools_active = Arc::new(AtomicBool::new(initial_gemini_tools));
        // Share the controller's live non-blocking flag so automatic conservative fallback on
        // repeated 1011 / mid-session 1007 immediately stops sending `scheduling` in toolResponse!
        let gemini_non_blocking = controller.gemini_non_blocking_flag();
        let tool_call_paused = controller.tool_call_pause_flag();
        let forwarder_cmd_tx = cmd_tx.clone();
        let streamer_cmd_tx = cmd_tx.clone();
        let streamer_tools_active = Arc::clone(&gemini_tools_active);
        let streamer_paused = Arc::clone(&tool_call_paused);
        let streamer_driver = Arc::clone(&driver);
        let streamer_runtime = Arc::clone(&runtime);
        let streamer_executor = Arc::clone(&tool_executor);
        let streamer_speaker = Arc::clone(&speaker);
        let mut streamer_shutdown = shutdown_rx.clone();
        let last_video_push = Arc::new(Mutex::new(None::<Instant>));
        let streamer_last_push = Arc::clone(&last_video_push);

        let task = tokio::spawn(async move {
            // Smart change-detecting masked JPEG live screen streamer for Skydive Gemini Live.
            // Never floods unchanged frames during pure voice chat (checks meaningful dirty pixel
            // change >= 1.5%, active monitor switch, active window switch, or window title change
            // at a 1.5 s cadence, skipping vault windows, active assistant speech, and in-flight
            // tool execution!).
            let screen_streamer = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_millis(1_500));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut last_pixel_hash: Option<String> = None;
                let mut last_active_window: Option<String> = None;
                let mut last_window_title: Option<String> = None;
                let mut last_monitor_bounds: Option<symbiosis_protocol::Rect> = None;
                loop {
                    tokio::select! {
                        biased;
                        _ = streamer_shutdown.changed() => {
                            if *streamer_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            if !streamer_tools_active.load(Ordering::Acquire)
                                || streamer_paused.load(Ordering::Acquire)
                                || streamer_speaker.is_playback_active()
                                || streamer_runtime.mode() == Mode::Preempted
                            {
                                continue;
                            }
                            let Ok(obs) =
                                capture_desktop_observation_for_live_stream(streamer_driver.as_ref())
                                    .await
                            else {
                                continue;
                            };
                            if obs.excluded_vault_active {
                                continue;
                            }
                            streamer_executor.seed_observation(obs.clone()).await;
                            let window_changed =
                                last_active_window.as_deref() != Some(obs.active_window.as_str());
                            let title_changed = last_window_title.as_deref()
                                != Some(obs.active_window_title.as_str());
                            let monitor_changed = last_monitor_bounds != Some(obs.monitor_bounds);
                            let total_px = u64::from(obs.frame.signature.width.max(1))
                                .saturating_mul(u64::from(obs.frame.signature.height.max(1)));
                            let changed_px: u64 = obs
                                .frame
                                .signature
                                .dirty_rects
                                .iter()
                                .map(|d| u64::from(d.changed_pixels))
                                .sum();
                            // Ignore tiny cursor blinks / clock ticks (<1.5% screen area) when
                            // the active monitor, window, and window title have not changed!
                            let meaningful_change = last_pixel_hash.is_none()
                                || monitor_changed
                                || window_changed
                                || title_changed
                                || (last_pixel_hash.as_deref()
                                    != Some(obs.frame.signature.pixel_hash.as_str())
                                    && changed_px.saturating_mul(1000)
                                        >= total_px.saturating_mul(15));
                            if !meaningful_change {
                                continue;
                            }
                            if let Some(jpeg) = obs.live_stream_jpeg
                                && !jpeg.is_empty()
                                && !streamer_paused.load(Ordering::Acquire)
                            {
                                last_pixel_hash = Some(obs.frame.signature.pixel_hash);
                                last_active_window = Some(obs.active_window);
                                last_window_title = Some(obs.active_window_title);
                                last_monitor_bounds = Some(obs.monitor_bounds);
                                *streamer_last_push.lock().await = Some(Instant::now());
                                let _ = streamer_cmd_tx.try_send(VoiceTaskCmd::SendVideoFrame(jpeg));
                            }
                        }
                    }
                }
            });

            let mut voice_events = controller.subscribe();
            let event_runtime = Arc::clone(&runtime);
            let event_driver = Arc::clone(&driver);
            let event_speaker = Arc::clone(&speaker);
            let event_tools_active = Arc::clone(&gemini_tools_active);
            let event_non_blocking = Arc::clone(&gemini_non_blocking);
            let event_paused = Arc::clone(&tool_call_paused);
            let event_last_push = Arc::clone(&last_video_push);
            let event_tool_executor = Arc::clone(&tool_executor);
            let mut event_shutdown = shutdown_rx.clone();

            let event_forwarder = tokio::spawn(async move {
                // Single-active-turn cancellable worker handles + thread-safe ToolCancellationRegistry
                // so cancelled Gemini Live tool calls NEVER execute and NEVER emit stale responses!
                let mut active_turn: Option<JoinHandle<()>> = None;
                let cancel_registry = Arc::new(ToolCancellationRegistry::new());
                let (tool_q_tx, mut tool_q_rx) =
                    mpsc::unbounded_channel::<(String, String, serde_json::Value, u64)>();
                let tool_worker_exec = Arc::clone(&event_tool_executor);
                let tool_worker_cmd_tx = forwarder_cmd_tx.clone();
                let tool_worker_cancel = Arc::clone(&cancel_registry);
                let tool_worker_runtime = Arc::clone(&event_runtime);
                let tool_worker_non_blocking = Arc::clone(&event_non_blocking);
                let mut tool_worker_shutdown = event_shutdown.clone();

                // Sequential tool queue runner (preserves exact ordering for multi-call frames).
                let tool_runner = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = tool_worker_shutdown.changed() => {
                                if *tool_worker_shutdown.borrow() {
                                    break;
                                }
                            }
                            Some((call_id, name, args, enqueued_epoch)) = tool_q_rx.recv() => {
                                // Only omit `toolResponse` if the SERVER explicitly cancelled this
                                // `call_id` via `toolCallCancellation`! For local barge-in / epoch
                                // interrupts where the server still expects a response, ALWAYS send
                                // a clean structured `toolResponse` so Google never hangs -> 1011!
                                if tool_worker_cancel.is_server_cancelled(&call_id) {
                                    tool_worker_runtime.log_session(
                                        "INFO",
                                        "live_tool.skipped",
                                        &format!("id={call_id} tool={name} reason=server_cancelled"),
                                    );
                                    continue;
                                }
                                if tool_worker_cancel.is_cancelled(&call_id, enqueued_epoch) {
                                    tool_worker_runtime.log_session(
                                        "INFO",
                                        "live_tool.skipped",
                                        &format!("id={call_id} tool={name} reason=local_barge_in"),
                                    );
                                    let use_scheduling =
                                        tool_worker_non_blocking.load(Ordering::Acquire);
                                    let resp = ToolCallResponse {
                                        id: call_id,
                                        name,
                                        response: serde_json::json!({
                                            "ok": false,
                                            "status": "cancelled",
                                            "reason": "Interrupted by user before execution"
                                        }),
                                        scheduling: use_scheduling.then(|| "WHEN_IDLE".to_owned()),
                                    };
                                    let _ = tool_worker_cmd_tx
                                        .send(VoiceTaskCmd::SendToolResponse {
                                            responses: vec![resp],
                                            post_frame_jpeg: None,
                                        })
                                        .await;
                                    continue;
                                }
                                let outcome = tool_worker_exec
                                    .execute_tool_call_checked(
                                        &call_id,
                                        &name,
                                        &args,
                                        Some(tool_worker_cancel.as_ref()),
                                        enqueued_epoch,
                                    )
                                    .await;
                                if tool_worker_cancel.is_server_cancelled(&call_id) {
                                    // Server explicitly cancelled this call ID while executing; omit toolResponse.
                                    continue;
                                }
                                let use_scheduling =
                                    tool_worker_non_blocking.load(Ordering::Acquire);
                                let (resp, post_frame_jpeg) =
                                    outcome.into_gemini_tool_response_with_scheduling(use_scheduling);
                                let _ = tool_worker_cmd_tx
                                    .send(VoiceTaskCmd::SendToolResponse {
                                        responses: vec![resp],
                                        post_frame_jpeg,
                                    })
                                    .await;
                            }
                        }
                    }
                });

                loop {
                    tokio::select! {
                        biased;
                        _ = event_shutdown.changed() => {
                            if *event_shutdown.borrow() {
                                cancel_registry.cancel_all_pending();
                                if let Some(turn) = active_turn.take() {
                                    turn.abort();
                                }
                                break;
                            }
                        }
                        recv = voice_events.recv() => {
                            match recv {
                                Ok(VoiceEvent::EmergencyStopTriggered { source }) => {
                                    cancel_registry.cancel_all_pending();
                                    if let Some(turn) = active_turn.take() {
                                        turn.abort();
                                    }
                                    event_speaker.flush_and_stop();
                                    if event_runtime.talkback_enabled() {
                                        event_speaker.play_earcon(EarconKind::EmergencyStop);
                                    }
                                    tracing::warn!(
                                        source = %source,
                                        "acoustic emergency stop triggered; aborting active turn and releasing all owned inputs"
                                    );
                                    let _ = event_runtime.emergency_stop();
                                    let _ = event_driver.release_all_owned_inputs().await;
                                    break;
                                }
                                Ok(VoiceEvent::ToolCall {
                                    call_id,
                                    name,
                                    arguments_json,
                                }) => {
                                    let args: serde_json::Value =
                                        serde_json::from_str(&arguments_json)
                                            .unwrap_or_else(|_| serde_json::json!({}));
                                    let epoch = cancel_registry.current_epoch();
                                    let detail = if name == "click_target" {
                                        format!(
                                            "id={call_id} tool={name} target=\"{}\"",
                                            extract_click_target_arg(&args).unwrap_or("<missing>")
                                        )
                                    } else {
                                        format!("id={call_id} tool={name}")
                                    };
                                    event_runtime.log_session(
                                        "INFO",
                                        "gemini_live.tool_call",
                                        &detail,
                                    );
                                    if cancel_registry.is_server_cancelled(&call_id) {
                                        event_runtime.log_session(
                                            "INFO",
                                            "live_tool.skipped",
                                            &format!("id={call_id} tool={name} reason=server_cancelled"),
                                        );
                                    } else {
                                        let _ = tool_q_tx.send((call_id, name, args, epoch));
                                    }
                                }
                                Ok(VoiceEvent::WebSocketClosed {
                                    code,
                                    reason,
                                    last_outbound,
                                }) => {
                                    event_runtime.log_session(
                                        "WARN",
                                        "gemini_live.ws_close",
                                        &format!(
                                            "code={} last_outbound={last_outbound} reason=\"{reason}\"",
                                            code.map_or_else(
                                                || "none".to_owned(),
                                                |c| c.to_string()
                                            )
                                        ),
                                    );
                                }
                                Ok(VoiceEvent::Reconnecting {
                                    attempt,
                                    max_attempts,
                                    backoff_ms,
                                    reason,
                                    resumed_with_handle,
                                    conservative_fallback,
                                }) => {
                                    event_runtime.log_session(
                                        "INFO",
                                        "gemini_live.reconnect",
                                        &format!(
                                            "attempt={attempt}/{max_attempts} backoff_ms={backoff_ms} resumed={resumed_with_handle} conservative_fallback={conservative_fallback} reason=\"{reason}\""
                                        ),
                                    );
                                    event_runtime.publish_voice_state(
                                        "reconnecting",
                                        Some(&format!(
                                            "Reconnecting voice ({attempt}/{max_attempts})…"
                                        )),
                                    );
                                }
                                Ok(VoiceEvent::ToolCallCancelled { ids }) => {
                                    cancel_registry.cancel_ids(&ids);
                                    event_runtime.log_session(
                                        "INFO",
                                        "gemini_live.tool_cancel",
                                        &format!("cancelled_ids={}", ids.join(",")),
                                    );
                                    let _ = event_driver.release_all_owned_inputs().await;
                                    event_runtime.publish_voice_state(
                                        "listening",
                                        Some("Cancelled — listening…"),
                                    );
                                }
                                Ok(VoiceEvent::BargeInInterrupt { reason }) => {
                                    cancel_registry.cancel_all_pending();
                                    event_speaker.flush_and_stop();
                                    let _ = event_driver.release_all_owned_inputs().await;
                                    event_runtime.log_session(
                                        "INFO",
                                        "voice.barge_in",
                                        &format!("reason={reason}"),
                                    );
                                    event_runtime.publish_voice_state(
                                        "listening",
                                        Some("Listening — speak now"),
                                    );
                                }
                                Ok(VoiceEvent::PartialTranscript { text, .. }) => {
                                    event_runtime.publish_partial_transcript(&text);
                                    // Proactively push a fresh live screen frame at speech onset
                                    // (if > 1.5s stale) so Gemini ALREADY sees the current screen!
                                    if event_tools_active.load(Ordering::Acquire)
                                        && !event_paused.load(Ordering::Acquire)
                                        && !event_speaker.is_playback_active()
                                        && event_runtime.mode() != Mode::Preempted
                                    {
                                        let should_push = {
                                            let guard = event_last_push.lock().await;
                                            guard.is_none_or(|ts| ts.elapsed() > Duration::from_millis(1_500))
                                        };
                                        if should_push {
                                            *event_last_push.lock().await = Some(Instant::now());
                                            let drv = Arc::clone(&event_driver);
                                            let exec = Arc::clone(&event_tool_executor);
                                            let paused = Arc::clone(&event_paused);
                                            let tx = forwarder_cmd_tx.clone();
                                            tokio::spawn(async move {
                                                if let Ok(obs) = capture_desktop_observation_for_live_stream(drv.as_ref()).await
                                                    && !obs.excluded_vault_active
                                                {
                                                    exec.seed_observation(obs.clone()).await;
                                                    if let Some(jpeg) = obs.live_stream_jpeg
                                                        && !jpeg.is_empty()
                                                        && !paused.load(Ordering::Acquire)
                                                    {
                                                        let _ = tx.try_send(VoiceTaskCmd::SendVideoFrame(jpeg));
                                                    }
                                                }
                                            });
                                        }
                                    }
                                }
                                Ok(VoiceEvent::FinalTranscript { text, .. }) => {
                                    let clean = text.trim().to_owned();
                                    if !clean.is_empty() {
                                        event_runtime.log_session(
                                            "INFO",
                                            "voice.turn",
                                            &format!("source=voice transcript=\"{clean}\""),
                                        );
                                        let lower = clean.to_ascii_lowercase();
                                        let is_stop = matches!(
                                            lower.trim_end_matches(['.', '!', '?']),
                                            "stop"
                                                | "halt"
                                                | "abort"
                                                | "cancel"
                                                | "emergency stop"
                                                | "stop everything"
                                        );
                                        if is_stop {
                                            cancel_registry.cancel_all_pending();
                                            if let Some(turn) = active_turn.take() {
                                                turn.abort();
                                            }
                                            event_speaker.flush_and_stop();
                                            let _ = event_runtime.emergency_stop();
                                            let _ = event_driver.release_all_owned_inputs().await;
                                            continue;
                                        }
                                        // STOP DOUBLE-EXECUTION: When Gemini Live runs in Skydive
                                        // desktop-tool mode, Gemini Live executes tools directly
                                        // via VoiceEvent::ToolCall and speaks live audio — do NOT
                                        // ALSO re-dispatch the raw transcript into the secondary CLI
                                        // planner!
                                        if event_tools_active.load(Ordering::Acquire) {
                                            event_tool_executor.reset_step_counter();
                                            event_runtime.publish_final_transcript_display(&clean);
                                            continue;
                                        }
                                        if event_runtime.talkback_enabled()
                                            && !event_speaker.is_playback_active()
                                        {
                                            event_speaker.play_earcon(EarconKind::CommandHeard);
                                        }
                                        event_runtime.publish_voice_state(
                                            "thinking",
                                            Some(&format!("Heard: \"{clean}\" — planning…")),
                                        );
                                        if let Some(prev) = active_turn.take() {
                                            prev.abort();
                                        }
                                        let turn_runtime = Arc::clone(&event_runtime);
                                        active_turn = Some(tokio::spawn(async move {
                                            let _ = turn_runtime
                                                .submit_voice_transcript(VoiceTranscriptRequest {
                                                    text: clean,
                                                    is_final: true,
                                                    waveform_bars: None,
                                                    target_app: None,
                                                })
                                                .await;
                                        }));
                                    }
                                }
                                Ok(ev) => {
                                    dispatch_voice_event_with_speaker(
                                        ev,
                                        &event_runtime,
                                        event_driver.as_ref(),
                                        Some(&event_speaker),
                                    )
                                    .await;
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                    if let Some(turn) = active_turn.take() {
                                        turn.abort();
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                tool_runner.abort();
            });

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            if controller.trigger() == ListeningTrigger::PushToTalk {
                                let _ = controller.end_push_to_talk().await;
                            }
                            break;
                        }
                    }
                    Some(cmd) = cmd_rx.recv() => {
                        match cmd {
                            VoiceTaskCmd::HotSwap {
                                mode,
                                trigger,
                                gemini,
                                openai,
                                gemini_tools_enabled,
                            } => {
                                if let Some(cfg) = gemini {
                                    controller.set_gemini_live_config(*cfg);
                                }
                                if let Some(cfg) = openai {
                                    controller.set_openai_realtime_config(*cfg);
                                }
                                controller.set_trigger(trigger);
                                if let Err(err) = controller.set_mode(mode).await {
                                    let msg = format!("Voice mode switch failed: {err}");
                                    tracing::warn!(error = %err, ?mode, "voice mode hot-swap failed; retaining current transport");
                                    runtime.publish_voice_error(&msg);
                                } else {
                                    gemini_tools_active.store(
                                        mode == AudioVoiceMode::GeminiLive && gemini_tools_enabled,
                                        Ordering::Release,
                                    );
                                    gemini_non_blocking.store(
                                        controller.gemini_non_blocking_tools_active(),
                                        Ordering::Release,
                                    );
                                    if trigger == ListeningTrigger::PushToTalk {
                                        controller.begin_push_to_talk();
                                    }
                                    runtime.publish_voice_state("listening", Some("Listening — speak now"));
                                }
                            }
                            VoiceTaskCmd::SendVideoFrame(jpeg) => {
                                let _ = controller.send_cloud_video_frame(jpeg);
                            }
                            VoiceTaskCmd::SendToolResponse {
                                responses,
                                post_frame_jpeg,
                            } => {
                                let _ = controller
                                    .send_cloud_tool_response(responses, post_frame_jpeg)
                                    .await;
                            }
                        }
                    }
                    frame_res = async {
                        match live_mic.as_mut() {
                            Some(mic) => Some(mic.next_frame().await),
                            None => std::future::pending().await,
                        }
                    } => {
                        if let Some(res) = frame_res {
                            match res {
                                Ok(frame) => {
                                    // Playback-aware acoustic echo protection:
                                    // - With Linux PipeWire WebRTC AEC3 active, speaker echo is
                                    //   already cancelled inside PipeWire; pass playback state for
                                    //   light convergence-transient & residual guarding.
                                    // - On cross-platform fallback (Linux without AEC3 / macOS /
                                    //   Windows), feed synchronized 16 kHz render reference frames
                                    //   + real-time playback state so speaker echo NEVER loops!
                                    let playback_active = speaker.is_playback_active();
                                    let aec_ref = if controller.hardware_aec_active() {
                                        None
                                    } else {
                                        speaker.take_aec_reference_frame()
                                    };
                                    if let Err(err) = controller
                                        .process_frame_with_playback_state(
                                            &frame,
                                            aec_ref.as_deref(),
                                            playback_active,
                                        )
                                        .await
                                    {
                                        tracing::debug!(error = %err, "voice frame processing warning");
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "live mic stream stopped; keeping voice controller standby");
                                    runtime.publish_voice_error(&format!("Microphone stream interrupted: {err}"));
                                    if let Some(mut mic) = live_mic.take() {
                                        let _ = mic.stop().await;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(mut mic) = live_mic.take() {
                let _ = mic.stop().await;
            }
            speaker.set_target_sink(None);
            if let Some(mut aec) = pw_aec_session.take() {
                aec.stop().await;
            }
            controller.shutdown().await;
            screen_streamer.abort();
            event_forwarder.abort();
        });

        *self.session.lock().await = Some(ActiveVoiceSession {
            shutdown_tx,
            cmd_tx,
            task,
        });

        readiness
    }

    /// Hot-swaps the active voice engine (`local_whisper` / `gemini_live` / `openai_realtime`),
    /// trigger mode (`push_to_talk` / `hands_free_vad`), and speaker mute on any running session.
    pub async fn set_mode(
        &self,
        voice_mode: ApiVoiceMode,
        input_mode: VoiceInputMode,
    ) -> VoiceReadinessSnapshot {
        self.sync_talkback_mute();
        let readiness = self.probe_readiness(voice_mode, input_mode).await;
        let gemini = self.build_gemini_live_config(input_mode).await;
        let openai = self.build_openai_realtime_config(input_mode).await;
        let requested_mode = map_api_voice_mode(voice_mode);
        let effective_mode = match requested_mode {
            AudioVoiceMode::GeminiLive if gemini.is_none() => AudioVoiceMode::LocalWhisper,
            AudioVoiceMode::OpenAiRealtime if openai.is_none() => AudioVoiceMode::LocalWhisper,
            other => other,
        };
        let trigger = map_api_input_mode(input_mode);
        let gemini_tools_enabled = self.should_enable_gemini_desktop_tools();

        if let Some(ref active) = *self.session.lock().await {
            let _ = active
                .cmd_tx
                .send(VoiceTaskCmd::HotSwap {
                    mode: effective_mode,
                    trigger,
                    gemini: gemini.map(Box::new),
                    openai: openai.map(Box::new),
                    gemini_tools_enabled,
                })
                .await;
        }
        readiness
    }

    fn should_enable_gemini_desktop_tools(&self) -> bool {
        let brain = self.runtime.selected_brain();
        brain == "gemini_live" || brain == "byok:gemini"
    }

    /// Lists physical native host audio input devices without blocking the async runtime.
    pub async fn list_devices(&self) -> VoiceDevicesResponse {
        let all = list_input_devices_async().await;
        let devices: Vec<VoiceInputDeviceView> = all
            .into_iter()
            .filter(|d| d.backend != LiveMicBackendKind::Synthetic)
            .map(|d| VoiceInputDeviceView {
                id: d.id,
                name: d.name,
                backend: format!("{:?}", d.backend).to_ascii_lowercase(),
                sample_rate: d.sample_rate,
                channels: d.channels,
                is_default: d.is_default,
            })
            .collect();
        let default_device = devices
            .iter()
            .find(|d| d.is_default)
            .or_else(|| devices.first())
            .map(|d| d.name.clone());
        let has_cpal = devices.iter().any(|d| d.backend == "cpal");
        let capture_backend = if has_cpal {
            "cpal".to_owned()
        } else {
            tokio::task::spawn_blocking(|| {
                if let Some(cmd) = SubprocessCaptureCommand::resolve_available(16_000, None) {
                    format!("{:?}", cmd.backend).to_ascii_lowercase()
                } else {
                    "unavailable".to_owned()
                }
            })
            .await
            .unwrap_or_else(|_| "unavailable".to_owned())
        };

        VoiceDevicesResponse {
            devices,
            default_device,
            capture_backend,
        }
    }

    /// Runs a bounded cross-OS native microphone capture test (`~900 ms` default) directly via
    /// `symbiosis-audio` with zero `WebView` `getUserMedia` dependencies and zero cloud API keys.
    pub async fn test_mic(
        &self,
        device: Option<&str>,
        duration_ms: Option<u64>,
    ) -> MicTestResponse {
        let report = run_bounded_mic_test(device, duration_ms.unwrap_or(900)).await;
        MicTestResponse {
            ok: report.ok,
            device_name: report.device_name,
            backend: report.backend,
            sample_rate: report.sample_rate,
            channels: report.channels,
            duration_ms: report.duration_ms,
            frames_captured: report.frames_captured,
            rms_dbfs: report.rms_dbfs,
            peak_dbfs: report.peak_dbfs,
            peak_level_pct: report.peak_level_pct,
            waveform_bars: report.waveform_bars,
            signal_detected: report.signal_detected,
            message: report.message,
            error: report.error,
        }
    }

    /// Cleanly stops microphone capture, terminates any `pw-record`/`parec`/`ffmpeg` subprocess,
    /// and shuts down [`LiveVoiceController`], aborting timed-out tasks so nothing ever leaks.
    pub async fn stop(&self) -> VoiceReadinessSnapshot {
        let active = self.session.lock().await.take();
        if let Some(mut sess) = active {
            let _ = sess.shutdown_tx.send(true);
            if tokio::time::timeout(Duration::from_millis(800), &mut sess.task)
                .await
                .is_err()
            {
                tracing::warn!("timed out waiting for LiveVoiceController shutdown; aborting task");
                sess.task.abort();
                let _ = sess.task.await;
            }
        }
        self.speaker.set_target_sink(None);
        let mut snap = self.last_readiness.lock().await.clone();
        if snap.mic_detected {
            snap.mic_status = format!(
                "Microphone standby: {}",
                snap.mic_device.as_deref().unwrap_or("default mic")
            );
        }
        *self.last_readiness.lock().await = snap.clone();
        snap
    }

    async fn resolve_gemini_api_key(&self) -> Option<String> {
        resolve_gemini_key(&self.runtime, self.secret_store.as_deref()).await
    }

    async fn resolve_openai_api_key(&self) -> Option<String> {
        for key in ["voice.openai_realtime.api_key", "provider.openai.api_key"] {
            if let Some(s) = self.runtime.get_vaulted_secret(key) {
                let val = s.expose().trim().to_owned();
                if !val.is_empty() {
                    return Some(val);
                }
            }
            if let Some(store) = &self.secret_store
                && let Ok(val) = store.get_secret(key).await
                && !val.trim().is_empty()
            {
                return Some(val.trim().to_owned());
            }
        }
        std::env::var("OPENAI_API_KEY")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    }

    async fn build_gemini_live_config(
        &self,
        input_mode: VoiceInputMode,
    ) -> Option<GeminiLiveConfig> {
        let key = self.resolve_gemini_api_key().await?;
        let model = std::env::var("SYMBIOSIS_GEMINI_LIVE_MODEL")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_GEMINI_LIVE_MODEL.to_owned());
        // Pass API key strictly via `x-goog-api-key` WS upgrade header (never `?key=` URL query).
        let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
        let desktop_tools = self.should_enable_gemini_desktop_tools();
        let sys_instruction = if desktop_tools {
            SKYDIVE_GEMINI_LIVE_SYSTEM_INSTRUCTION
        } else {
            GEMINI_LIVE_SYSTEM_INSTRUCTION
        };
        Some(
            GeminiLiveConfig::new(url, model)
                .with_api_key(key)
                .with_system_instruction(sys_instruction)
                .with_desktop_tools(desktop_tools)
                .with_non_blocking_tools(desktop_tools)
                // Zero thinking overhead for instant mobile-grade conversational latency!
                .with_thinking_budget(Some(0))
                .with_context_window_compression(true)
                // Use Gemini's neural server-side VAD in Hands-Free VAD mode for reliable
                // endpointing across accents/rooms; keep manual activityStart/End for PTT.
                .with_automatic_activity_detection(input_mode == VoiceInputMode::HandsFreeVad),
        )
    }

    async fn build_openai_realtime_config(
        &self,
        input_mode: VoiceInputMode,
    ) -> Option<OpenAiRealtimeConfig> {
        let key = self.resolve_openai_api_key().await?;
        Some(
            OpenAiRealtimeConfig::new(
                "wss://api.openai.com/v1/realtime?model=gpt-4o-realtime-preview",
            )
            .with_api_key(key)
            .with_server_vad(input_mode == VoiceInputMode::HandsFreeVad),
        )
    }
}

async fn resolve_gemini_key(
    runtime: &BrokerRuntimeState,
    secret_store: Option<&dyn SecretStore>,
) -> Option<String> {
    for key in ["voice.gemini_live.api_key", "provider.gemini.api_key"] {
        if let Some(s) = runtime.get_vaulted_secret(key) {
            let val = s.expose().trim().to_owned();
            if !val.is_empty() {
                return Some(val);
            }
        }
        if let Some(store) = secret_store
            && let Ok(val) = store.get_secret(key).await
            && !val.trim().is_empty()
        {
            return Some(val.trim().to_owned());
        }
    }
    std::env::var("GEMINI_API_KEY")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Converts a single [`VoiceEvent`] emitted by [`LiveVoiceController`] into live broker actions
/// (backwards-compatible wrapper without speaker playback for unit tests).
pub async fn dispatch_voice_event_to_runtime(
    event: VoiceEvent,
    runtime: &BrokerRuntimeState,
    driver: &dyn DesktopDriver,
) {
    dispatch_voice_event_with_speaker(event, runtime, driver, None).await;
}

/// Converts a [`VoiceEvent`] into live broker telemetry, speaker audio playback, and commands:
/// - `Waveform` -> streams 16-bar real-time mic levels onto `/v1/events`
/// - `PartialTranscript` -> streams live `"Hearing: ..."` onto `/v1/events`
/// - `FinalTranscript` -> streams final transcript AND dispatches into the live Orchestrator
/// - `AssistantAudioDelta` -> plays `24 kHz` `PCM16LE` directly to speakers with self-hearing suppression
/// - `AssistantTranscript` -> streams assistant replies to UI (NEVER executed as user command!)
/// - `Error` -> surfaces exact actionable WebSocket/mic error immediately over SSE & `/v1/voice/status`
/// - `EmergencyStopTriggered` -> stops audio, halts broker, and calls `release_all_owned_inputs()`
#[allow(clippy::too_many_lines)]
pub async fn dispatch_voice_event_with_speaker(
    event: VoiceEvent,
    runtime: &BrokerRuntimeState,
    driver: &dyn DesktopDriver,
    speaker: Option<&AudioSpeaker>,
) {
    match event {
        VoiceEvent::Waveform {
            bars,
            rms_db,
            speech_active,
        } => {
            let levels = waveform_f32_to_u8(&bars);
            runtime.update_live_waveform(levels, Some(rms_db), speech_active);
        }
        VoiceEvent::PartialTranscript { text, .. } => {
            runtime.publish_partial_transcript(&text);
        }
        VoiceEvent::FinalTranscript { text, .. } => {
            let clean = text.trim().to_owned();
            if !clean.is_empty() {
                let _ = runtime
                    .submit_voice_transcript(VoiceTranscriptRequest {
                        text: clean,
                        is_final: true,
                        waveform_bars: None,
                        target_app: None,
                    })
                    .await;
            }
        }
        VoiceEvent::EmergencyStopTriggered { source } => {
            tracing::warn!(source = %source, "acoustic emergency stop triggered; releasing all owned inputs");
            if let Some(sp) = speaker {
                sp.flush_and_stop();
                if runtime.talkback_enabled() {
                    sp.play_earcon(EarconKind::EmergencyStop);
                }
            }
            let _ = runtime.emergency_stop();
            let _ = driver.release_all_owned_inputs().await;
        }
        VoiceEvent::AssistantTranscript { text, is_final, .. } => {
            // Stream assistant replies to the UI without ever dispatching them as user commands.
            runtime.publish_assistant_transcript(&text, is_final);
        }
        VoiceEvent::AssistantAudioDelta {
            pcm16_le,
            sample_rate,
        } => {
            if let Some(sp) = speaker
                && runtime.talkback_enabled()
            {
                sp.play_pcm16(pcm16_le, sample_rate);
            }
        }
        VoiceEvent::AssistantTurnComplete => {
            // NEVER kill playback on turnComplete: flush + append trailing silence + drain cleanly!
            if let Some(sp) = speaker {
                sp.finish_turn();
            }
        }
        VoiceEvent::BargeInInterrupt { .. } => {
            if let Some(sp) = speaker {
                sp.flush_and_stop();
            }
            runtime.publish_voice_state("listening", Some("Listening — speak now"));
        }
        VoiceEvent::StateChanged(state) => {
            let (label, detail) = match state {
                VoiceControllerState::Idle => ("idle", None),
                VoiceControllerState::Listening => ("listening", Some("Listening — speak now")),
                VoiceControllerState::Transcribing => ("hearing", Some("Transcribing…")),
                VoiceControllerState::Speaking => ("speaking", Some("Symbiosis speaking…")),
                VoiceControllerState::Reconnecting => {
                    ("reconnecting", Some("Reconnecting voice session…"))
                }
                VoiceControllerState::Error => ("error", None),
            };
            runtime.publish_voice_state(label, detail);
        }
        VoiceEvent::WebSocketClosed {
            code,
            reason,
            last_outbound,
        } => {
            runtime.log_session(
                "WARN",
                "gemini_live.ws_close",
                &format!(
                    "code={} last_outbound={last_outbound} reason=\"{reason}\"",
                    code.map_or_else(|| "none".to_owned(), |c| c.to_string())
                ),
            );
        }
        VoiceEvent::Reconnecting {
            attempt,
            max_attempts,
            backoff_ms,
            reason,
            resumed_with_handle,
            conservative_fallback,
        } => {
            runtime.log_session(
                "INFO",
                "gemini_live.reconnect",
                &format!(
                    "attempt={attempt}/{max_attempts} backoff_ms={backoff_ms} resumed={resumed_with_handle} conservative_fallback={conservative_fallback} reason=\"{reason}\""
                ),
            );
            runtime.publish_voice_state(
                "reconnecting",
                Some(&format!("Reconnecting voice ({attempt}/{max_attempts})…")),
            );
        }
        VoiceEvent::Error { message } => {
            runtime.log_session("WARN", "voice.error", &format!("error=\"{message}\""));
            runtime.publish_voice_error(&message);
        }
        VoiceEvent::ToolCall { .. }
        | VoiceEvent::ToolCallCancelled { .. }
        | VoiceEvent::ModeChanged { .. } => {}
    }
}

/// Converts `16` normalized `0.0..=1.0` waveform bars into `6..=100` integer levels for the
/// Floating Dynamic Island and Studio meter.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn waveform_f32_to_u8(bars: &[f32]) -> Vec<u8> {
    bars.iter()
        .map(|&v| {
            let clamped = if v.is_finite() {
                v.clamp(0.0, 1.0)
            } else {
                0.0
            };
            (6.0 + clamped * 94.0).round() as u8
        })
        .collect()
}

pub const fn map_api_voice_mode(mode: ApiVoiceMode) -> AudioVoiceMode {
    match mode {
        ApiVoiceMode::LocalWhisper | ApiVoiceMode::LocalOnly => AudioVoiceMode::LocalWhisper,
        ApiVoiceMode::HybridLocal => AudioVoiceMode::HybridLocal,
        ApiVoiceMode::GeminiLive => AudioVoiceMode::GeminiLive,
        ApiVoiceMode::OpenAiRealtime => AudioVoiceMode::OpenAiRealtime,
    }
}

pub const fn map_api_input_mode(mode: VoiceInputMode) -> ListeningTrigger {
    match mode {
        VoiceInputMode::HandsFreeVad => ListeningTrigger::HandsFreeVad,
        VoiceInputMode::PushToTalk => ListeningTrigger::PushToTalk,
    }
}
