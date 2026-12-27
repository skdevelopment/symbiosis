//! Live voice bridge connecting `symbiosis-audio`'s [`LiveVoiceController`]
//! (`PipeWireSubprocessMic` + `WaveformMeter` + `SpeechBandVad` + `TripleClapDetector` +
//! `LocalWhisperManager` + `GeminiLiveTransport` / `OpenAiRealtimeTransport`) directly into
//! `symbiosis-broker`'s live [`BrokerRuntimeState`], `/v1/events` stream, and [`DesktopDriver`].

use std::sync::Arc;
use std::time::Duration;

use symbiosis_api::{
    BrokerRuntimeState, MicTestResponse, VoiceDevicesResponse, VoiceInputDeviceView,
    VoiceInputMode, VoiceMode as ApiVoiceMode, VoiceReadinessSnapshot, VoiceTranscriptRequest,
};
use symbiosis_audio::{
    AudioDeviceBackend, AudioDeviceConfig, GeminiLiveConfig, ListeningTrigger, LiveMicBackendKind,
    LiveVoiceConfig, LiveVoiceController, LocalWhisperManager, OpenAiRealtimeConfig,
    PipeWireSubprocessConfig, PipeWireSubprocessMic, SubprocessCaptureCommand, VoiceEvent,
    VoiceMode as AudioVoiceMode, list_input_devices_async, run_bounded_mic_test,
};
use symbiosis_os::{DesktopDriver, SecretStore};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

enum VoiceTaskCmd {
    HotSwap {
        mode: AudioVoiceMode,
        trigger: ListeningTrigger,
        gemini: Option<GeminiLiveConfig>,
        openai: Option<OpenAiRealtimeConfig>,
    },
}

struct ActiveVoiceSession {
    shutdown_tx: watch::Sender<bool>,
    cmd_tx: mpsc::Sender<VoiceTaskCmd>,
    task: JoinHandle<()>,
}

/// Manages a live [`LiveVoiceController`] + microphone capture loop attached to a running
/// `symbiosis-broker` daemon.
pub struct LiveVoiceBridge<D: DesktopDriver> {
    driver: Arc<D>,
    runtime: Arc<BrokerRuntimeState>,
    secret_store: Option<Arc<dyn SecretStore>>,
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
        Self {
            driver,
            runtime,
            secret_store,
            session: Mutex::new(None),
            last_readiness: Mutex::new(VoiceReadinessSnapshot::default()),
        }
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
                    "Gemini Live API key active — ready for full-duplex cloud voice".to_owned()
                } else {
                    "Gemini Live selected — save your Gemini API key in Accounts & Providers (or set GEMINI_API_KEY)"
                        .to_owned()
                }
            }
            ApiVoiceMode::OpenAiRealtime => {
                if self.resolve_openai_api_key().await.is_some() {
                    "OpenAI Realtime API key active — ready for full-duplex cloud voice".to_owned()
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

    /// Starts live microphone capture and streams [`VoiceEvent`]s onto the broker's
    /// `/v1/events` broadcast channel. Falls back gracefully in headless CI environments.
    #[allow(clippy::too_many_lines)]
    pub async fn start(
        &self,
        voice_mode: ApiVoiceMode,
        input_mode: VoiceInputMode,
    ) -> VoiceReadinessSnapshot {
        // Cleanly stop any prior session before starting a fresh one.
        let _ = self.stop().await;

        let mut readiness = self.probe_readiness(voice_mode, input_mode).await;
        let audio_mode = map_api_voice_mode(voice_mode);
        let trigger = map_api_input_mode(input_mode);
        let gemini_cfg = self.build_gemini_live_config().await;
        let openai_cfg = self.build_openai_realtime_config().await;

        // If a cloud mode was requested without credentials, keep mic waveform + triple-clap
        // running locally while surfacing the clear actionable `stt_hint`!
        let effective_mode = match audio_mode {
            AudioVoiceMode::GeminiLive if gemini_cfg.is_none() => AudioVoiceMode::LocalWhisper,
            AudioVoiceMode::OpenAiRealtime if openai_cfg.is_none() => AudioVoiceMode::LocalWhisper,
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

        // Start LiveVoiceController (if cloud WebSocket connect fails, degrade gracefully to local waveform).
        if let Err(err) = controller.start_listening().await {
            tracing::warn!(error = %err, "LiveVoiceController cloud start failed; falling back to local listening");
            readiness.stt_hint = format!("Cloud voice connect failed ({err}); mic waveform active");
            let _ = controller.set_mode(AudioVoiceMode::LocalWhisper).await;
        }

        // Open real PipeWire/PulseAudio/ffmpeg microphone capture when a real device is present.
        let mut live_mic: Option<PipeWireSubprocessMic> = None;
        if readiness.mic_detected {
            let mut mic = PipeWireSubprocessMic::new(PipeWireSubprocessConfig {
                device: AudioDeviceConfig {
                    target_sample_rate: 16_000,
                    ..AudioDeviceConfig::default()
                },
                ..PipeWireSubprocessConfig::default()
            });
            match mic.start().await {
                Ok(()) => {
                    readiness.mic_status = format!(
                        "Live capture active via {} ({})",
                        mic.backend_name(),
                        readiness.mic_device.as_deref().unwrap_or("default mic")
                    );
                    live_mic = Some(mic);
                }
                Err(err) => {
                    tracing::info!(error = %err, "live subprocess mic unavailable; running in headless standby");
                    readiness.mic_status =
                        format!("Headless fallback: {err} (use text or /v1/voice/transcript)");
                }
            }
        }

        *self.last_readiness.lock().await = readiness.clone();

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<VoiceTaskCmd>(16);
        let runtime = Arc::clone(&self.runtime);
        let driver = Arc::clone(&self.driver);

        let task = tokio::spawn(async move {
            let mut voice_events = controller.subscribe();
            let event_runtime = Arc::clone(&runtime);
            let event_driver = Arc::clone(&driver);
            let mut event_shutdown = shutdown_rx.clone();

            let event_forwarder = tokio::spawn(async move {
                // Single-active-turn cancellable worker handle so multi-step Orchestrator turns
                // NEVER block 25 Hz waveform frames or starve `VoiceEvent::EmergencyStopTriggered`!
                let mut active_turn: Option<JoinHandle<()>> = None;
                loop {
                    tokio::select! {
                        biased;
                        _ = event_shutdown.changed() => {
                            if *event_shutdown.borrow() {
                                if let Some(turn) = active_turn.take() {
                                    turn.abort();
                                }
                                break;
                            }
                        }
                        recv = voice_events.recv() => {
                            match recv {
                                Ok(VoiceEvent::EmergencyStopTriggered { source }) => {
                                    // Immediately abort any running Orchestrator turn, halt broker,
                                    // and release every owned OS input!
                                    if let Some(turn) = active_turn.take() {
                                        turn.abort();
                                    }
                                    tracing::warn!(
                                        source = %source,
                                        "acoustic emergency stop triggered; aborting active turn and releasing all owned inputs"
                                    );
                                    let _ = event_runtime.emergency_stop();
                                    let _ = event_driver.release_all_owned_inputs().await;
                                    break;
                                }
                                Ok(VoiceEvent::FinalTranscript { text, .. }) => {
                                    let clean = text.trim().to_owned();
                                    if !clean.is_empty() {
                                        // Replace any completed or superseded previous turn cleanly.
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
                                    dispatch_voice_event_to_runtime(ev, &event_runtime, event_driver.as_ref()).await;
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
            });

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    Some(cmd) = cmd_rx.recv() => {
                        match cmd {
                            VoiceTaskCmd::HotSwap { mode, trigger, gemini, openai } => {
                                if let Some(cfg) = gemini {
                                    controller.set_gemini_live_config(cfg);
                                }
                                if let Some(cfg) = openai {
                                    controller.set_openai_realtime_config(cfg);
                                }
                                controller.set_trigger(trigger);
                                if let Err(err) = controller.set_mode(mode).await {
                                    tracing::warn!(error = %err, ?mode, "voice mode hot-swap failed; retaining current transport");
                                }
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
                                    if let Err(err) = controller.process_frame(&frame).await {
                                        tracing::debug!(error = %err, "voice frame processing warning");
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "live mic stream stopped; keeping voice controller standby");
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
            controller.shutdown().await;
            event_forwarder.abort();
        });

        *self.session.lock().await = Some(ActiveVoiceSession {
            shutdown_tx,
            cmd_tx,
            task,
        });

        readiness
    }

    /// Hot-swaps the active voice engine (`local_whisper` / `gemini_live` / `openai_realtime`)
    /// and trigger mode (`push_to_talk` / `hands_free_vad`) on any running [`LiveVoiceController`].
    pub async fn set_mode(
        &self,
        voice_mode: ApiVoiceMode,
        input_mode: VoiceInputMode,
    ) -> VoiceReadinessSnapshot {
        let readiness = self.probe_readiness(voice_mode, input_mode).await;
        let gemini = self.build_gemini_live_config().await;
        let openai = self.build_openai_realtime_config().await;
        let requested_mode = map_api_voice_mode(voice_mode);
        let effective_mode = match requested_mode {
            AudioVoiceMode::GeminiLive if gemini.is_none() => AudioVoiceMode::LocalWhisper,
            AudioVoiceMode::OpenAiRealtime if openai.is_none() => AudioVoiceMode::LocalWhisper,
            other => other,
        };
        let trigger = map_api_input_mode(input_mode);

        if let Some(ref active) = *self.session.lock().await {
            let _ = active
                .cmd_tx
                .send(VoiceTaskCmd::HotSwap {
                    mode: effective_mode,
                    trigger,
                    gemini,
                    openai,
                })
                .await;
        }
        readiness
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
        for key in ["voice.gemini_live.api_key", "provider.gemini.api_key"] {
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
        std::env::var("GEMINI_API_KEY")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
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

    async fn build_gemini_live_config(&self) -> Option<GeminiLiveConfig> {
        let key = self.resolve_gemini_api_key().await?;
        let model = std::env::var("SYMBIOSIS_GEMINI_LIVE_MODEL")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "models/gemini-2.5-flash-native-audio-preview".to_owned());
        // Pass API key strictly via `x-goog-api-key` WS upgrade header (never `?key=` URL query).
        let url = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";
        Some(GeminiLiveConfig::new(url, model).with_api_key(key))
    }

    async fn build_openai_realtime_config(&self) -> Option<OpenAiRealtimeConfig> {
        let key = self.resolve_openai_api_key().await?;
        Some(
            OpenAiRealtimeConfig::new(
                "wss://api.openai.com/v1/realtime?model=gpt-4o-realtime-preview",
            )
            .with_api_key(key),
        )
    }
}

/// Converts a single [`VoiceEvent`] emitted by [`LiveVoiceController`] into live broker actions:
/// - `Waveform` -> streams 16-bar real-time mic levels onto `/v1/events`
/// - `PartialTranscript` -> streams live `"Heard: ..."` onto `/v1/events`
/// - `FinalTranscript` -> streams final transcript AND dispatches into the live Orchestrator
/// - `EmergencyStopTriggered` -> invokes emergency stop + `release_all_owned_inputs()` immediately
pub async fn dispatch_voice_event_to_runtime(
    event: VoiceEvent,
    runtime: &BrokerRuntimeState,
    driver: &dyn DesktopDriver,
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
            let _ = runtime.emergency_stop();
            let _ = driver.release_all_owned_inputs().await;
        }
        VoiceEvent::AssistantTranscript { text, is_final, .. } => {
            // Stream assistant replies to the UI without ever dispatching them as user commands.
            runtime.publish_assistant_transcript(&text, is_final);
        }
        VoiceEvent::BargeInInterrupt { .. }
        | VoiceEvent::StateChanged(_)
        | VoiceEvent::AssistantAudioDelta { .. }
        | VoiceEvent::ModeChanged { .. } => {}
    }
}

/// Converts `16` normalized `0.0..=1.0` waveform bars into `8..=100` integer levels for the
/// Floating Dynamic Island.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn waveform_f32_to_u8(bars: &[f32]) -> Vec<u8> {
    bars.iter()
        .map(|&v| {
            let clamped = if v.is_finite() {
                v.clamp(0.0, 1.0)
            } else {
                0.0
            };
            (8.0 + clamped * 92.0).round() as u8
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
