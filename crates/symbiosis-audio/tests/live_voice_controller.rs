//! Comprehensive tests for Milestone 4 Track B:
//! - `WaveformMeter` (16-bar 40 ms Dynamic Island levels on silence, speech bursts, and NaN safety)
//! - `LiveMicDevice` cross-OS enumeration parsers & `PipeWireSubprocessMic` (ring framing,
//!   disconnect auto-recovery, and Drop process kill)
//! - `LocalWhisperManager`, `WhisperModelCatalog` SHA-256 verification (valid vs tampered bytes),
//!   and loopback mock `whisper-server` transcription end-to-end (including `/inference` fallback)
//! - `LiveVoiceController`:
//!   - Speech burst -> `Waveform` events -> `SpeechBandVad` onset -> `SpeculativeStt` -> `FinalTranscript`
//!   - Triple-clap impulse train -> immediate `EmergencyStopTriggered` ahead of STT
//!   - Word-gated `BargeInFilter` & `ListeningTrigger::PushToTalk`
//!   - Runtime hot-swap: `LocalWhisper` -> mock `GeminiLive` WS -> mock `OpenAiRealtime` WS -> `LocalWhisper`

use std::f32::consts::PI;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use symbiosis_audio::{
    AudioDeviceBackend, AudioDeviceConfig, AudioError, BargeInDecision, FRAME_SAMPLES_16K,
    GeminiLiveConfig, ListeningTrigger, LiveMicBackendKind, LiveVoiceConfig, LiveVoiceController,
    LocalWhisperManager, LoopbackWhisperConfig, LoopbackWhisperStt, MIN_DBFS, ManagedWhisperServer,
    OpenAiRealtimeConfig, Pcm16Frame, SAMPLE_RATE_16K, SttEngine, SubprocessCaptureCommand,
    SyntheticAudioBackend, TranscriptChunk, VoiceControllerState, VoiceEvent, VoiceMode,
    WAVEFORM_BAR_COUNT, WaveformMeter, WhisperModelCatalog, WhisperModelEntry,
    compute_bytes_sha256, download_and_verify_model, list_input_devices,
    parse_macos_system_profiler_audio, parse_pactl_short_sources, parse_windows_ffmpeg_dshow_audio,
    verify_whisper_model_sha256,
};

#[allow(clippy::cast_precision_loss)]
fn generate_speech_like_frame(frame_idx: usize, amplitude: f32) -> Vec<f32> {
    // Modulated multi-harmonic speech-band waveform (300-3400 Hz) so adaptive VAD treats it as
    // genuine human speech rather than stationary fan noise.
    let syllabic_env = 0.45 + 0.55 * ((frame_idx as f32 * 0.42).sin().abs());
    let amp = amplitude * syllabic_env;
    (0..FRAME_SAMPLES_16K)
        .map(|i| {
            let t = (frame_idx * FRAME_SAMPLES_16K + i) as f32 / SAMPLE_RATE_16K as f32;
            let f1 = (2.0 * PI * 420.0 * t).sin();
            let f2 = 0.65 * (2.0 * PI * 1180.0 * t).sin();
            let f3 = 0.35 * (2.0 * PI * 2240.0 * t).sin();
            (amp * (f1 + f2 + f3) / 2.0).clamp(-0.98, 0.98)
        })
        .collect()
}

#[allow(clippy::cast_precision_loss)]
fn generate_clap_burst_frame() -> Vec<f32> {
    // Sharp 2.5 ms broadband/high-frequency percussive clap inside the first 10 ms subframe,
    // decaying cleanly to silence in the second 10 ms subframe (crest >= 2.2, hf_ratio >= 0.60).
    let mut samples = vec![0.0_f32; FRAME_SAMPLES_16K];
    let mut lcg: u32 = 0x9E37_79B9;
    for (i, slot) in samples.iter_mut().take(48).enumerate() {
        lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let sign = if (i % 2) == 0 { 1.0_f32 } else { -1.0_f32 };
        let noise = ((lcg >> 16) as f32 / 65535.0) * 0.4 + 0.6;
        let decay = (-((i as f32) / 14.0)).exp();
        *slot = (sign * noise * decay * 0.92).clamp(-0.98, 0.98);
    }
    samples
}

fn make_frame(samples: &[f32], seq: u64) -> Pcm16Frame {
    Pcm16Frame::from_f32(samples, SAMPLE_RATE_16K, seq * 20_000, seq)
}

async fn read_http_request(sock: &mut tokio::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        let n = sock.read(&mut chunk).await.expect("read http req");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let headers = String::from_utf8_lossy(&raw[..hdr_end]);
            let content_len = headers
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            expected_total = Some(hdr_end + 4 + content_len);
        }
        if let Some(total) = expected_total
            && raw.len() >= total
        {
            break;
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

async fn spawn_mock_whisper_http_server(
    transcript: &'static str,
    max_requests: usize,
    require_inference_path: bool,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock whisper server");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        for _ in 0..max_requests {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let req = read_http_request(&mut sock).await;
            let first_line = req.lines().next().unwrap_or("");

            if require_inference_path && first_line.contains("/v1/audio/transcriptions") {
                let body = r#"{"error":"not found"}"#;
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                continue;
            }

            let body = json!({ "text": transcript }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    format!("http://{addr}/v1/audio/transcriptions")
}

struct CountingStt {
    calls: Arc<AtomicUsize>,
    text: String,
}

#[async_trait]
impl SttEngine for CountingStt {
    async fn transcribe_chunk(
        &mut self,
        _pcm_frame: &[f32],
    ) -> Result<Option<TranscriptChunk>, AudioError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(Some(TranscriptChunk {
            text: self.text.clone(),
            speculative: false,
            pre_pause_lead_ms: 0,
        }))
    }

    async fn reclaim_if_idle(&mut self, _idle_ms: u64) -> bool {
        false
    }
}

#[test]
fn waveform_meter_silence_vs_speech_bursts_and_nan_safety() {
    let mut meter = WaveformMeter::new(SAMPLE_RATE_16K);
    assert_eq!(meter.window_samples(), 640); // 40 ms at 16 kHz

    // First 20 ms silence frame should buffer without emitting yet.
    let silence = vec![0.0_f32; FRAME_SAMPLES_16K];
    assert!(meter.push_f32(&silence).is_none());

    // Second 20 ms silence frame completes 40 ms window -> emits quiet bars.
    let silent_wf = meter
        .push_f32(&silence)
        .expect("40 ms waveform frame on 2nd 20 ms push");
    assert_eq!(silent_wf.bars.len(), WAVEFORM_BAR_COUNT);
    assert!(silent_wf.rms_db.is_finite());
    assert!((silent_wf.rms_db - MIN_DBFS).abs() < 0.01);
    for bar in silent_wf.bars {
        assert!(bar.is_finite(), "bar must never be NaN/Inf");
        assert!((0.0..=1.0).contains(&bar), "bar {bar} out of 0..=1");
        assert!(bar < 0.01, "silence bar should be ~0, got {bar}");
    }

    // Feed 200 ms of speech-band bursts -> bars rise smoothly and stay bounded.
    let mut peak_bar = 0.0_f32;
    let mut peak_rms_db = MIN_DBFS;
    for idx in 0..10 {
        let speech = generate_speech_like_frame(idx, 0.45);
        if let Some(wf) = meter.push_f32(&speech) {
            assert!(wf.rms_db.is_finite());
            peak_rms_db = peak_rms_db.max(wf.rms_db);
            for bar in wf.bars {
                assert!(bar.is_finite());
                assert!((0.0..=1.0).contains(&bar));
                peak_bar = peak_bar.max(bar);
            }
        }
    }
    assert!(
        peak_bar > 0.35,
        "speech burst should raise waveform bars, got max {peak_bar}"
    );
    assert!(
        peak_rms_db > -30.0,
        "speech burst rms_db should exceed -30 dBFS, got {peak_rms_db}"
    );

    // Feed trailing silence -> bars decay smoothly back down.
    let mut last_decay = peak_bar;
    for _ in 0..16 {
        if let Some(wf) = meter.push_f32(&silence) {
            last_decay = wf.bars.iter().copied().fold(0.0_f32, f32::max);
        }
    }
    assert!(
        last_decay < peak_bar * 0.4,
        "bars should decay on silence (peak={peak_bar}, decayed={last_decay})"
    );

    // Inject non-finite samples -> meter must sanitize and remain strictly finite in 0.0..=1.0.
    let bad = vec![f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.25];
    let safe = meter.compute_now_f32(&bad);
    assert!(safe.rms_db.is_finite());
    assert!(
        safe.bars
            .iter()
            .all(|b| b.is_finite() && (0.0..=1.0).contains(b))
    );
}

#[test]
fn live_mic_device_enumeration_and_cross_os_parsers() {
    // Always returns at least one usable device (real mic or synthetic CI fallback).
    let devices = list_input_devices();
    assert_ne!(devices.len(), 0);

    // Linux PipeWire `pactl list short sources` output (filtering .monitor loopbacks and
    // broker-internal `symbiosis_aec_*` virtual echo-cancel nodes).
    let pactl_sample = "\
60\talsa_output.usb-Generic_USB_Audio-00.analog-stereo.monitor\tPipeWire\ts32le 2ch 48000Hz\tSUSPENDED
61\talsa_input.usb-Generic_USB_Audio-00.iec958-stereo\tPipeWire\ts24le 2ch 48000Hz\tSUSPENDED
62\talsa_input.usb-046d_C270_HD_WEBCAM_78D23440-02.mono-fallback\tPipeWire\ts16le 1ch 48000Hz\tSUSPENDED
1059\talsa_output.pci-0000_01_00.1.hdmi-stereo.monitor\tPipeWire\ts32le 2ch 48000Hz\tSUSPENDED
1060\tsymbiosis_aec_source_1234_abcd\tPipeWire\tfloat32le 1ch 48000Hz\tRUNNING
1061\tsymbiosis_aec_sink_1234_abcd.monitor\tPipeWire\tfloat32le 2ch 48000Hz\tRUNNING
";
    let linux_devs = parse_pactl_short_sources(
        pactl_sample,
        Some("alsa_input.usb-046d_C270_HD_WEBCAM_78D23440-02.mono-fallback"),
    );
    assert_eq!(
        linux_devs.len(),
        2,
        "monitor sources and internal symbiosis_aec_* nodes must be filtered out"
    );
    assert_eq!(
        linux_devs[0].id,
        "alsa_input.usb-046d_C270_HD_WEBCAM_78D23440-02.mono-fallback"
    );
    assert!(linux_devs[0].is_default);
    assert_eq!(linux_devs[0].backend, LiveMicBackendKind::PipeWire);
    assert_eq!(linux_devs[0].channels, 1);
    assert_eq!(linux_devs[0].sample_rate, 48_000);

    // macOS `system_profiler SPAudioDataType -json` parser.
    let macos_json = r#"{
      "SPAudioDataType": [{
        "_items": [
          {"_name": "MacBook Pro Speakers", "coreaudio_device_output": 2, "coreaudio_device_srate": 48000},
          {"_name": "MacBook Pro Microphone", "coreaudio_device_input": 1, "coreaudio_device_srate": 48000, "coreaudio_default_audio_input_device": "spaudio_yes"}
        ]
      }]
    }"#;
    let mac_devs = parse_macos_system_profiler_audio(macos_json);
    assert_eq!(mac_devs.len(), 1);
    assert_eq!(mac_devs[0].name, "MacBook Pro Microphone");
    assert_eq!(mac_devs[0].backend, LiveMicBackendKind::CoreAudio);
    assert!(mac_devs[0].is_default);

    // Windows ffmpeg dshow parser.
    let win_dshow = "\
[dshow @ 0000] \"Integrated Webcam\" (video)
[dshow @ 0000] \"Microphone (C270 HD WEBCAM)\" (audio)
";
    let win_devs = parse_windows_ffmpeg_dshow_audio(win_dshow);
    assert_eq!(win_devs.len(), 1);
    assert_eq!(win_devs[0].name, "Microphone (C270 HD WEBCAM)");
    assert!(win_devs[0].is_default);

    // Command builders produce exact 16 kHz mono PCM16LE arguments.
    let pw = SubprocessCaptureCommand::pw_record(SAMPLE_RATE_16K, Some("c270"));
    assert_eq!(pw.program, PathBuf::from("pw-record"));
    assert!(pw.args.contains(&"--raw".to_owned()));
    assert!(pw.args.contains(&"16000".to_owned()));
    assert!(pw.args.contains(&"--target".to_owned()));
    assert!(pw.args.contains(&"c270".to_owned()));
}

#[cfg(unix)]
#[tokio::test]
async fn pipewire_subprocess_mic_frames_disconnect_recovery_and_drop_cleanup() {
    use symbiosis_audio::{PipeWireSubprocessConfig, PipeWireSubprocessMic};

    // Emit exactly 2 frames (1280 bytes = 2 * 640 bytes) then exit cleanly to simulate a
    // device disconnect; PipeWireSubprocessMic must auto-reconnect and keep streaming frames!
    let script = "head -c 1280 /dev/zero";
    let cmd = SubprocessCaptureCommand {
        program: PathBuf::from("/bin/sh"),
        args: vec!["-c".to_owned(), script.to_owned()],
        backend: LiveMicBackendKind::PipeWire,
    };

    let cfg = PipeWireSubprocessConfig {
        device: AudioDeviceConfig::default(),
        command_override: Some(cmd),
        max_restart_attempts: 4,
        restart_backoff_ms: 20,
        read_timeout_ms: 2_000,
    };

    let mut mic = PipeWireSubprocessMic::new(cfg);
    mic.start().await.expect("start subprocess mic");

    // Read 4 frames -> forces at least 1 automatic disconnect recovery after frame 2.
    for expected_seq in 0..4_u64 {
        let frame = mic.next_frame().await.expect("read 20ms frame");
        assert!(frame.is_valid_20ms_frame());
        assert_eq!(frame.samples.len(), FRAME_SAMPLES_16K);
        assert_eq!(frame.sample_rate, SAMPLE_RATE_16K);
        assert_eq!(frame.sequence, expected_seq);
    }
    assert!(
        mic.reconnect_count() >= 1,
        "expected automatic disconnect recovery, got {}",
        mic.reconnect_count()
    );

    // Dropping a running mic with a long-lived child must terminate cleanly without hanging.
    drop(mic);

    let long_cmd = SubprocessCaptureCommand {
        program: PathBuf::from("/bin/sh"),
        args: vec!["-c".to_owned(), "sleep 30".to_owned()],
        backend: LiveMicBackendKind::PipeWire,
    };
    let mut long_mic = PipeWireSubprocessMic::new(PipeWireSubprocessConfig {
        command_override: Some(long_cmd),
        ..PipeWireSubprocessConfig::default()
    });
    long_mic.start().await.expect("start long-lived child");
    drop(long_mic);
}

#[test]
fn whisper_model_catalog_builtin_entries_are_pinned_and_valid() {
    let builtin = WhisperModelCatalog::builtin();
    assert_eq!(builtin.entries().len(), 3);
    for id in [
        "ggml-tiny.en-q5_1",
        "ggml-base.en-q5_1",
        "ggml-small.en-q5_1",
    ] {
        let entry = builtin.find(id).expect("catalog model present");
        assert!(
            entry
                .url
                .starts_with("https://huggingface.co/ggerganov/whisper.cpp/")
        );
        assert_eq!(entry.sha256.len(), 64);
        assert!(entry.sha256.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(entry.size_bytes > 10_000_000);
    }
    assert_eq!(
        builtin.default_model().expect("default").id,
        "ggml-base.en-q5_1"
    );
}

#[tokio::test]
async fn local_whisper_manager_download_sha256_valid_vs_tampered_and_discovery() {
    // Spin up a loopback HTTP server serving valid bytes first, then tampered bytes.
    let valid_bytes = b"GGML-MOCK-WHISPER-MODEL-PAYLOAD-v1".to_vec();
    let valid_sha = compute_bytes_sha256(&valid_bytes);
    let tampered_bytes = b"GGML-TAMPERED-WHISPER-MODEL-BYTES!".to_vec();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock model server");
    let addr = listener.local_addr().expect("addr");
    let valid_clone = valid_bytes.clone();
    let tampered_clone = tampered_bytes.clone();

    tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let req = read_http_request(&mut sock).await;
            let payload = if req.contains("/tampered.bin") {
                &tampered_clone
            } else {
                &valid_clone
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(payload).await;
        }
    });

    let temp_root = std::env::temp_dir().join(format!("symbiosis-whisper-test-{}", Uuid::new_v4()));
    let models_dir = temp_root.join("models");
    let bin_dir = temp_root.join("bin");
    tokio::fs::create_dir_all(&bin_dir)
        .await
        .expect("create bin dir");

    // Valid download succeeds and passes SHA-256 verification.
    let valid_entry = WhisperModelEntry {
        id: "ggml-base.en-q5_1".to_owned(),
        filename: "ggml-base.en-q5_1.bin".to_owned(),
        url: format!("http://{addr}/ggml-base.en-q5_1.bin"),
        sha256: valid_sha.clone(),
        size_bytes: valid_bytes.len() as u64,
        description: "Test valid model".to_owned(),
    };
    let downloaded = download_and_verify_model(&valid_entry, &models_dir)
        .await
        .expect("valid SHA-256 download succeeds");
    assert!(downloaded.is_file());
    assert_eq!(
        verify_whisper_model_sha256(&downloaded, &valid_sha)
            .await
            .expect("verify downloaded file"),
        valid_sha
    );

    // Tampered download MUST be rejected and must NOT persist a corrupt file.
    let tampered_entry = WhisperModelEntry {
        id: "tampered".to_owned(),
        filename: "tampered.bin".to_owned(),
        url: format!("http://{addr}/tampered.bin"),
        sha256: valid_sha.clone(),
        size_bytes: tampered_bytes.len() as u64,
        description: "Tampered payload test".to_owned(),
    };
    let err = download_and_verify_model(&tampered_entry, &models_dir)
        .await
        .expect_err("tampered bytes must fail SHA-256 verification");
    assert!(matches!(err, AudioError::Verification(_)));
    assert!(!models_dir.join("tampered.bin").exists());

    // 3. Discovery finds local whisper-server/whisper-cli binaries and cached GGML models.
    let fake_server_bin = bin_dir.join(if cfg!(windows) {
        "whisper-server.exe"
    } else {
        "whisper-server"
    });
    tokio::fs::write(&fake_server_bin, b"stub")
        .await
        .expect("write fake bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_server_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake server bin");
    }

    let manager = LocalWhisperManager::new()
        .with_models_dir(&models_dir)
        .with_bin_dirs(vec![bin_dir.clone()])
        .with_system_path_search(false);
    let discovery = manager.discover();
    assert!(discovery.is_ready());
    assert_eq!(
        discovery.server_binary.as_deref(),
        Some(fake_server_bin.as_path())
    );
    assert_eq!(
        discovery.preferred_model.as_deref(),
        Some(downloaded.as_path())
    );

    let _ = tokio::fs::remove_dir_all(&temp_root).await;
}

#[tokio::test]
async fn managed_whisper_server_loopback_transcription_and_inference_fallback() {
    // Loopback mock `whisper-server` end-to-end transcription (including 404 -> /inference fallback).
    let endpoint = spawn_mock_whisper_http_server("Open browser and search rust", 2, true).await;
    let mut server =
        ManagedWhisperServer::attach_loopback(endpoint, SAMPLE_RATE_16K, Some("en".to_owned()))
            .expect("attach loopback server");
    let audio = generate_speech_like_frame(0, 0.4);
    let chunk = server
        .transcribe_chunk(&audio)
        .await
        .expect("transcribe via /inference fallback")
        .expect("expected cleaned transcript");
    assert_eq!(chunk.text, "Open browser and search rust");
    assert!(server.endpoint_url().ends_with("/inference"));
}

#[cfg(unix)]
#[tokio::test]
async fn whisper_cli_per_utterance_fallback_transcribes_and_cleans_artefacts() {
    use std::os::unix::fs::PermissionsExt;
    use symbiosis_audio::WhisperCliStt;

    let temp_root = std::env::temp_dir().join(format!("symbiosis-whisper-cli-{}", Uuid::new_v4()));
    let bin_dir = temp_root.join("bin");
    let models_dir = temp_root.join("models");
    tokio::fs::create_dir_all(&bin_dir)
        .await
        .expect("create bin dir");
    tokio::fs::create_dir_all(&models_dir)
        .await
        .expect("create models dir");

    let model_path = models_dir.join("ggml-base.en-q5_1.bin");
    tokio::fs::write(&model_path, b"mock-ggml-model")
        .await
        .expect("write model");

    let cli_script = bin_dir.join("whisper-cli");
    tokio::fs::write(
        &cli_script,
        "#!/bin/sh\necho \"  [noise] Launch calendar app  \"\n",
    )
    .await
    .expect("write cli shim");
    std::fs::set_permissions(&cli_script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod cli shim");

    let cli_manager = LocalWhisperManager::new()
        .with_models_dir(&models_dir)
        .with_bin_dirs(vec![bin_dir])
        .with_system_path_search(false);
    let mut cli_engine = cli_manager
        .create_stt_engine(None)
        .await
        .expect("create whisper-cli fallback engine");
    assert_eq!(cli_engine.backend_kind(), "whisper-cli");
    let cli_chunk = cli_engine
        .transcribe_chunk(&generate_speech_like_frame(0, 0.35))
        .await
        .expect("cli transcribe")
        .expect("cleaned cli transcript");
    assert_eq!(cli_chunk.text, "Launch calendar app");

    let mut direct_cli = WhisperCliStt::new(&cli_script, &model_path);
    let direct_chunk = direct_cli
        .transcribe_chunk(&generate_speech_like_frame(1, 0.35))
        .await
        .expect("direct cli")
        .expect("direct transcript");
    assert_eq!(direct_chunk.text, "Launch calendar app");

    let _ = tokio::fs::remove_dir_all(&temp_root).await;
}

#[cfg(unix)]
#[tokio::test]
async fn managed_whisper_server_spawn_health_reclaim_and_lazy_respawn() {
    use std::os::unix::fs::PermissionsExt;
    use symbiosis_audio::ManagedWhisperServerConfig;

    let has_python3 = std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_python3 {
        return;
    }

    let temp_root =
        std::env::temp_dir().join(format!("symbiosis-whisper-spawn-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&temp_root)
        .await
        .expect("create temp root");
    let model_path = temp_root.join("ggml-base.en-q5_1.bin");
    tokio::fs::write(&model_path, b"mock-ggml-model")
        .await
        .expect("write model");

    let server_script = temp_root.join("whisper-server");
    let py_server = r#"#!/usr/bin/env python3
import http.server, json, socketserver, sys
host, port, args = "127.0.0.1", 0, sys.argv[1:]
for i, a in enumerate(args):
    if a == "--host" and i + 1 < len(args): host = args[i + 1]
    if a == "--port" and i + 1 < len(args): port = int(args[i + 1])
class FastServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        b = b'{"status":"ok"}'
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.send_header("Connection", "close"); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 0: self.rfile.read(n)
        b = json.dumps({"text": "Managed whisper server ready"}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.send_header("Connection", "close"); self.end_headers(); self.wfile.write(b)
FastServer((host, port), H).serve_forever()
"#;
    tokio::fs::write(&server_script, py_server)
        .await
        .expect("write server shim");
    std::fs::set_permissions(&server_script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod server shim");

    let mut cfg = ManagedWhisperServerConfig::new(&server_script, &model_path);
    cfg.idle_timeout_secs = 1;
    cfg.startup_timeout_ms = 10_000;
    let mut spawned = ManagedWhisperServer::spawn(cfg)
        .await
        .expect("spawn managed whisper server");
    assert!(spawned.is_child_running());
    assert!(spawned.base_url().starts_with("http://127.0.0.1:"));

    let first = spawned
        .transcribe_chunk(&generate_speech_like_frame(0, 0.4))
        .await
        .expect("first transcribe")
        .expect("first transcript");
    assert_eq!(first.text, "Managed whisper server ready");

    // Idle auto-reclaim terminates subprocess and increments counter; next call lazily respawns.
    assert!(spawned.reclaim_if_idle(2_000).await);
    assert_eq!(spawned.reclaim_count(), 1);
    assert!(!spawned.is_child_running());

    let second = spawned
        .transcribe_chunk(&generate_speech_like_frame(1, 0.4))
        .await
        .expect("respawn transcribe")
        .expect("second transcript");
    assert_eq!(second.text, "Managed whisper server ready");
    assert!(spawned.is_child_running());

    drop(spawned);
    let _ = tokio::fs::remove_dir_all(&temp_root).await;
}

#[tokio::test]
async fn live_voice_controller_speech_burst_vad_speculative_stt_and_waveform() {
    let endpoint = spawn_mock_whisper_http_server("Open terminal and check status", 4, false).await;
    let stt = LoopbackWhisperStt::new(LoopbackWhisperConfig {
        endpoint_url: endpoint,
        prefer_streaming_sse: false,
        ..LoopbackWhisperConfig::default()
    })
    .expect("build loopback whisper stt");

    let mut controller = LiveVoiceController::new(LiveVoiceConfig::default()).with_local_stt(stt);
    let mut rx = controller.subscribe();
    controller
        .start_listening()
        .await
        .expect("start local whisper listening");

    // Feed through SyntheticAudioBackend so capture ring + controller work together end-to-end.
    let mut backend = SyntheticAudioBackend::new(AudioDeviceConfig::default());
    backend.start().await.expect("start synthetic backend");

    // 10 frames (200 ms) silence -> calibrate noise floor & fill pre-roll.
    let silence = vec![0.0_f32; FRAME_SAMPLES_16K];
    for _ in 0..10 {
        backend.push_f32_samples(&silence);
    }
    // 15 frames (300 ms) modulated speech burst -> triggers VAD onset (> 90 ms).
    for idx in 0..15 {
        let speech = generate_speech_like_frame(idx, 0.55);
        backend.push_f32_samples(&speech);
    }
    // 25 frames (500 ms) trailing silence -> triggers EndpointCandidate (220 ms -> SpeculativeStt)
    // and SpeechEnd (400 ms -> commit FinalTranscript).
    for _ in 0..25 {
        backend.push_f32_samples(&silence);
    }

    for _ in 0..50 {
        controller
            .process_backend_frame(&mut backend)
            .await
            .expect("process frame");
    }

    let mut waveform_count = 0usize;
    let mut saw_speech_active_waveform = false;
    let mut partial_text: Option<String> = None;
    let mut final_text: Option<String> = None;
    let mut non_waveform_events = Vec::new();

    while let Ok(ev) = rx.try_recv() {
        match ev {
            VoiceEvent::Waveform {
                bars,
                rms_db,
                speech_active,
            } => {
                waveform_count += 1;
                assert!(rms_db.is_finite());
                assert!(
                    bars.iter()
                        .all(|b| b.is_finite() && (0.0..=1.0).contains(b))
                );
                if speech_active {
                    saw_speech_active_waveform = true;
                }
            }
            VoiceEvent::PartialTranscript { text, .. } => {
                partial_text = Some(text.clone());
                non_waveform_events.push(format!("Partial({text})"));
            }
            VoiceEvent::FinalTranscript { text, .. } => {
                final_text = Some(text.clone());
                non_waveform_events.push(format!("Final({text})"));
            }
            other => {
                non_waveform_events.push(format!("{other:?}"));
            }
        }
    }

    assert!(
        waveform_count >= 20,
        "expected >= 20 waveform events at 40 ms cadence over 1000 ms, got {waveform_count}"
    );
    assert!(
        saw_speech_active_waveform,
        "expected Waveform event with speech_active=true during speech burst"
    );
    assert_eq!(
        partial_text.as_deref(),
        Some("Open terminal and check status"),
        "expected speculative PartialTranscript on EndpointCandidate commit; events={non_waveform_events:?}"
    );
    assert_eq!(
        final_text.as_deref(),
        Some("Open terminal and check status"),
        "expected FinalTranscript on SpeechEnd"
    );
}

#[tokio::test]
async fn live_voice_controller_triple_clap_emergency_stop_runs_ahead_of_stt() {
    let stt_calls = Arc::new(AtomicUsize::new(0));
    let counting = CountingStt {
        calls: Arc::clone(&stt_calls),
        text: "should never transcribe".to_owned(),
    };

    let mut controller =
        LiveVoiceController::new(LiveVoiceConfig::default()).with_local_stt(counting);
    let mut rx = controller.subscribe();
    controller.start_listening().await.expect("start listening");

    let silence = vec![0.0_f32; FRAME_SAMPLES_16K];
    let clap = generate_clap_burst_frame();

    // 3 claps spaced 200 ms (10 frames) apart, surrounded by quiet frames.
    let mut seq = 0_u64;
    for _ in 0..4 {
        controller
            .process_frame(&make_frame(&silence, seq))
            .await
            .expect("silence");
        seq += 1;
    }

    for clap_idx in 0..3 {
        controller
            .process_frame(&make_frame(&clap, seq))
            .await
            .expect("clap frame");
        seq += 1;
        let gap_frames = if clap_idx < 2 { 9 } else { 2 };
        for _ in 0..gap_frames {
            controller
                .process_frame(&make_frame(&silence, seq))
                .await
                .expect("gap silence");
            seq += 1;
        }
    }

    let mut emergency_source = None;
    while let Ok(ev) = rx.try_recv() {
        if let VoiceEvent::EmergencyStopTriggered { source } = ev {
            emergency_source = Some(source);
        }
    }

    let source = emergency_source.expect("expected EmergencyStopTriggered on triple clap");
    assert!(
        source.starts_with("triple_clap"),
        "unexpected emergency source: {source}"
    );
    assert_eq!(controller.state(), VoiceControllerState::Idle);
    assert_eq!(
        stt_calls.load(Ordering::Acquire),
        0,
        "triple-clap E-stop must intercept ahead of STT"
    );
}

#[tokio::test]
async fn live_voice_controller_word_gated_barge_in_and_push_to_talk() {
    let stt_calls = Arc::new(AtomicUsize::new(0));
    let mut controller = LiveVoiceController::new(LiveVoiceConfig {
        trigger: ListeningTrigger::PushToTalk,
        ..LiveVoiceConfig::default()
    })
    .with_local_stt(CountingStt {
        calls: Arc::clone(&stt_calls),
        text: "Schedule standup tomorrow".to_owned(),
    });
    let mut rx = controller.subscribe();

    // While assistant is Speaking: coughs/hallucinations must NOT interrupt, stop phrase MUST.
    controller.set_speaking(true);
    assert_eq!(controller.state(), VoiceControllerState::Speaking);
    assert!(matches!(
        controller.evaluate_barge_in("[cough]"),
        BargeInDecision::Ignore { .. }
    ));
    assert!(matches!(
        controller.evaluate_barge_in("Thank you."),
        BargeInDecision::Ignore { .. }
    ));
    assert_eq!(controller.state(), VoiceControllerState::Speaking);

    assert!(matches!(
        controller.evaluate_barge_in("Stop!"),
        BargeInDecision::InterruptStopPhrase { .. }
    ));
    assert_eq!(controller.state(), VoiceControllerState::Listening);

    // Push-to-talk captures only while pressed and transcribes on release.
    controller.begin_push_to_talk();
    for idx in 0..5 {
        let speech = generate_speech_like_frame(idx, 0.4);
        controller
            .process_frame(&make_frame(&speech, idx as u64))
            .await
            .expect("ptt frame");
    }
    let result = controller
        .end_push_to_talk()
        .await
        .expect("end ptt")
        .expect("ptt transcript");
    assert_eq!(result, "Schedule standup tomorrow");
    assert_eq!(stt_calls.load(Ordering::Acquire), 1);

    let mut saw_barge_in = false;
    let mut saw_final = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            VoiceEvent::BargeInInterrupt { reason } if reason.contains("stop_phrase") => {
                saw_barge_in = true;
            }
            VoiceEvent::FinalTranscript { text, .. } if text == "Schedule standup tomorrow" => {
                saw_final = true;
            }
            _ => {}
        }
    }
    assert!(saw_barge_in);
    assert!(saw_final);
}

async fn spawn_mock_gemini_ws(closed_flag: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock gemini ws");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut ws = accept_async(stream).await.expect("accept gemini ws");
        let mut sent_reply = false;

        while let Some(Ok(msg)) = ws.next().await {
            match msg {
                Message::Text(txt) => {
                    let val: Value = serde_json::from_str(&txt).expect("valid json");
                    if val.get("setup").is_some() {
                        let _ = ws
                            .send(Message::Text(
                                json!({ "setupComplete": {} }).to_string().into(),
                            ))
                            .await;
                    } else if val.get("realtimeInput").is_some() && !sent_reply {
                        sent_reply = true;
                        // Emit assistant output first (must NOT become FinalTranscript!) and user
                        // inputTranscription (MUST become FinalTranscript!).
                        let reply = json!({
                            "serverContent": {
                                "outputTranscription": { "text": "Sure, I can do that" },
                                "inputTranscription": { "text": "Gemini heard you", "finished": true },
                                "turnComplete": true
                            }
                        });
                        let _ = ws.send(Message::Text(reply.to_string().into())).await;
                    }
                }
                Message::Close(_) => {
                    break;
                }
                _ => {}
            }
        }
        closed_flag.store(true, Ordering::Release);
    });

    format!("ws://{addr}")
}

async fn spawn_mock_openai_ws(closed_flag: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock openai ws");
    let addr = listener.local_addr().expect("addr");

    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut ws = accept_async(stream).await.expect("accept openai ws");

        while let Some(Ok(msg)) = ws.next().await {
            match msg {
                Message::Text(txt) => {
                    let val: Value = serde_json::from_str(&txt).expect("valid json");
                    match val.get("type").and_then(Value::as_str).unwrap_or("") {
                        "session.update" => {
                            let _ = ws
                                .send(Message::Text(
                                    json!({
                                        "type": "session.updated",
                                        "session": { "id": "sess_openai_test" }
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                        }
                        "input_audio_buffer.commit" => {
                            let _ = ws
                                .send(Message::Text(
                                    json!({
                                        "type": "conversation.item.input_audio_transcription.delta",
                                        "delta": "OpenAI "
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            let _ = ws
                                .send(Message::Text(
                                    json!({
                                        "type": "conversation.item.input_audio_transcription.completed",
                                        "transcript": "OpenAI Realtime ready"
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            let _ = ws
                                .send(Message::Text(
                                    json!({
                                        "type": "response.audio_transcript.done",
                                        "transcript": "Assistant reply must never execute as command"
                                    })
                                    .to_string()
                                    .into(),
                                ))
                                .await;
                            let _ = ws
                                .send(Message::Text(
                                    json!({ "type": "response.done" }).to_string().into(),
                                ))
                                .await;
                        }
                        _ => {}
                    }
                }
                Message::Close(_) => {
                    break;
                }
                _ => {}
            }
        }
        closed_flag.store(true, Ordering::Release);
    });

    format!("ws://{addr}")
}

async fn wait_for_final_transcript(
    rx: &mut broadcast::Receiver<VoiceEvent>,
    expected: &str,
) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return false;
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(VoiceEvent::FinalTranscript { text, .. })) if text == expected => return true,
            Ok(Ok(_) | Err(broadcast::error::RecvError::Lagged(_))) => {}
            _ => return false,
        }
    }
}

#[tokio::test]
async fn live_voice_controller_hot_swap_local_gemini_openai_and_back() {
    let local_endpoint = spawn_mock_whisper_http_server("Local whisper works", 4, false).await;
    let gemini_closed = Arc::new(AtomicBool::new(false));
    let openai_closed = Arc::new(AtomicBool::new(false));
    let gemini_url = spawn_mock_gemini_ws(Arc::clone(&gemini_closed)).await;
    let openai_url = spawn_mock_openai_ws(Arc::clone(&openai_closed)).await;

    let mut cfg = LiveVoiceConfig {
        mode: VoiceMode::LocalWhisper,
        trigger: ListeningTrigger::PushToTalk,
        local_whisper: Some(LoopbackWhisperConfig {
            endpoint_url: local_endpoint,
            prefer_streaming_sse: false,
            ..LoopbackWhisperConfig::default()
        }),
        gemini_live: Some(GeminiLiveConfig::new(
            gemini_url,
            "models/gemini-2.5-flash-native-audio-preview",
        )),
        openai_realtime: Some(OpenAiRealtimeConfig::new(openai_url)),
        ..LiveVoiceConfig::default()
    };
    cfg.broadcast_capacity = 256;

    let mut controller = LiveVoiceController::new(cfg);
    let mut rx = controller.subscribe();

    // 1. Start in default LocalWhisper mode and verify local transcription works.
    controller.start_listening().await.expect("start local");
    assert_eq!(controller.mode(), VoiceMode::LocalWhisper);
    assert!(!controller.has_active_cloud_transport());

    controller.begin_push_to_talk();
    controller
        .process_frame(&make_frame(&generate_speech_like_frame(0, 0.4), 0))
        .await
        .expect("local frame");
    let local_tx = controller
        .end_push_to_talk()
        .await
        .expect("local commit")
        .expect("local transcript");
    assert_eq!(local_tx, "Local whisper works");

    // 2. Hot-swap to GeminiLive WS at runtime.
    controller
        .set_mode(VoiceMode::GeminiLive)
        .await
        .expect("hot-swap to GeminiLive");
    assert_eq!(controller.mode(), VoiceMode::GeminiLive);
    assert!(controller.has_active_cloud_transport());

    controller.begin_push_to_talk();
    controller
        .process_frame(&make_frame(&generate_speech_like_frame(1, 0.4), 1))
        .await
        .expect("gemini frame");
    let _ = controller.end_push_to_talk().await.expect("gemini end ptt");
    assert!(
        wait_for_final_transcript(&mut rx, "Gemini heard you").await,
        "expected FinalTranscript from mock GeminiLive WS"
    );

    // 3. Hot-swap to OpenAiRealtime WS -> previous Gemini WS must close cleanly!
    controller
        .set_mode(VoiceMode::OpenAiRealtime)
        .await
        .expect("hot-swap to OpenAiRealtime");
    assert_eq!(controller.mode(), VoiceMode::OpenAiRealtime);
    assert!(controller.has_active_cloud_transport());

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        gemini_closed.load(Ordering::Acquire),
        "previous GeminiLive WS must be cleanly closed on hot-swap"
    );

    controller.begin_push_to_talk();
    for i in 2..5 {
        controller
            .process_frame(&make_frame(&generate_speech_like_frame(i, 0.4), i as u64))
            .await
            .expect("openai frame");
    }
    let _ = controller.end_push_to_talk().await.expect("openai commit");
    assert!(
        wait_for_final_transcript(&mut rx, "OpenAI Realtime ready").await,
        "expected FinalTranscript from mock OpenAiRealtime WS"
    );

    // 4. Hot-swap back to LocalWhisper -> previous OpenAI WS must close cleanly with zero leaked tasks!
    controller
        .set_mode(VoiceMode::LocalWhisper)
        .await
        .expect("hot-swap back to LocalWhisper");
    assert_eq!(controller.mode(), VoiceMode::LocalWhisper);
    assert!(!controller.has_active_cloud_transport());

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        openai_closed.load(Ordering::Acquire),
        "previous OpenAiRealtime WS must be cleanly closed on hot-swap back to LocalWhisper"
    );

    // Verify local Whisper still works cleanly after returning from cloud modes.
    controller.begin_push_to_talk();
    controller
        .process_frame(&make_frame(&generate_speech_like_frame(5, 0.4), 5))
        .await
        .expect("local frame after return");
    let local_tx_again = controller
        .end_push_to_talk()
        .await
        .expect("local commit again")
        .expect("local transcript again");
    assert_eq!(local_tx_again, "Local whisper works");

    controller.shutdown().await;
    assert_eq!(controller.state(), VoiceControllerState::Idle);
}

#[tokio::test]
async fn gemini_live_close_1008_surfaces_actionable_error_and_suppression_blocks_self_hearing() {
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    // 1. Mock Gemini WS server that immediately rejects an invalid model with Close 1008.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind close 1008 mock");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(mut ws) = accept_async(stream).await
        {
            let _ = ws.next().await; // read setup
            let _ = ws
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Policy,
                    reason: "models/invalid-model is not found".into(),
                })))
                .await;
        }
    });

    let mut bad_controller = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::GeminiLive,
        trigger: ListeningTrigger::HandsFreeVad,
        gemini_live: Some(GeminiLiveConfig::new(
            format!("ws://{addr}"),
            "models/invalid-model",
        )),
        ..LiveVoiceConfig::default()
    });
    let err = bad_controller
        .start_listening()
        .await
        .expect_err("1008 close MUST fail start_listening with actionable error");
    assert!(
        err.to_string().contains("1008") && err.to_string().contains("invalid-model"),
        "expected 1008 close reason in error, got: {err}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;

    // 2. Self-hearing suppression gates STT while keeping WaveformMeter responsive.
    let suppressed_calls = Arc::new(AtomicUsize::new(0));
    let mut local_ctrl = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::LocalWhisper,
        trigger: ListeningTrigger::PushToTalk,
        ..LiveVoiceConfig::default()
    })
    .with_local_stt(CountingStt {
        calls: Arc::clone(&suppressed_calls),
        text: "Should not be transcribed".to_owned(),
    });
    local_ctrl.start_listening().await.expect("start local");
    local_ctrl.begin_push_to_talk();
    for i in 0..4 {
        local_ctrl
            .process_frame_with_suppression(
                &make_frame(&generate_speech_like_frame(i, 0.5), i as u64),
                true,
            )
            .await
            .expect("suppressed frame");
    }
    let transcript = local_ctrl.end_push_to_talk().await.expect("end ptt");
    assert_eq!(
        transcript, None,
        "frames captured while speaker playback is active MUST NOT be transcribed"
    );
    assert_eq!(suppressed_calls.load(Ordering::Acquire), 0);
    local_ctrl.shutdown().await;
}

#[tokio::test]
async fn gemini_live_setup_enforces_strict_audio_only_modality_for_native_audio_models() {
    use symbiosis_audio::{
        DEFAULT_GEMINI_LIVE_MODEL, GeminiWsCloseDisposition, classify_gemini_ws_error,
    };

    let mut cfg = GeminiLiveConfig::new("wss://example.test", DEFAULT_GEMINI_LIVE_MODEL)
        .with_desktop_tools(true)
        .with_non_blocking_tools(true)
        .with_thinking_budget(Some(128));
    // Even if a caller accidentally adds TEXT or clears modalities, native-audio enforces ["AUDIO"].
    cfg.response_modalities = vec!["AUDIO".to_owned(), "TEXT".to_owned()];
    let setup = cfg.build_setup_payload();
    assert_eq!(
        setup["setup"]["generationConfig"]["responseModalities"],
        json!(["AUDIO"])
    );
    assert_eq!(setup["setup"]["sessionResumption"], json!({}));
    assert_eq!(setup["setup"]["inputAudioTranscription"], json!({}));
    assert_eq!(setup["setup"]["outputAudioTranscription"], json!({}));

    let no_resume = cfg.with_session_resumption(false).build_setup_payload();
    assert!(no_resume["setup"].get("sessionResumption").is_none());

    // Error classification invariants
    assert_eq!(
        classify_gemini_ws_error(
            Some(1011),
            "Gemini Live WebSocket closed (1011): Internal error occurred.",
            true
        ),
        GeminiWsCloseDisposition::TransientReconnect {
            triggers_conservative_fallback: true
        }
    );
    assert_eq!(
        classify_gemini_ws_error(
            Some(1007),
            "Gemini Live WebSocket closed (1007): The audio content type (CONTENT_TYPE_AUDIO) is not supported for this model configuration.",
            true
        ),
        GeminiWsCloseDisposition::TransientReconnect {
            triggers_conservative_fallback: true
        }
    );
    assert_eq!(
        classify_gemini_ws_error(Some(1007), "invalid setup schema", false),
        GeminiWsCloseDisposition::FatalAuthOrPolicy
    );
    assert_eq!(
        classify_gemini_ws_error(Some(1008), "API key not valid", true),
        GeminiWsCloseDisposition::FatalAuthOrPolicy
    );
    assert_eq!(
        classify_gemini_ws_error(None, "HTTP 403 Forbidden", true),
        GeminiWsCloseDisposition::FatalAuthOrPolicy
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gemini_live_auto_reconnect_on_1011_with_resumption_handle_and_conservative_fallback() {
    use tokio::sync::Mutex as TokioMutex;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reconnect mock");
    let addr = listener.local_addr().expect("addr");
    let setups = Arc::new(TokioMutex::new(Vec::<serde_json::Value>::new()));
    let setups_srv = Arc::clone(&setups);

    let srv = tokio::spawn(async move {
        for conn_idx in 0..4_usize {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                break;
            };
            let Some(Ok(Message::Text(setup_txt))) = ws.next().await else {
                break;
            };
            let setup_val: serde_json::Value =
                serde_json::from_str(&setup_txt).expect("valid setup json");
            setups_srv.lock().await.push(setup_val);

            match conn_idx {
                0 => {
                    // Conn 0: initial setup succeeds, sends resumption handle, then closes 1011!
                    let _ = ws
                        .send(Message::Text(
                            json!({ "setupComplete": {} }).to_string().into(),
                        ))
                        .await;
                    let _ = ws
                        .send(Message::Text(
                            json!({
                                "sessionResumptionUpdate": {
                                    "newHandle": "resume-tok-1",
                                    "resumable": true
                                }
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = ws
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::Error,
                            reason: "Internal error occurred.".into(),
                        })))
                        .await;
                }
                1 => {
                    // Conn 1 (retry #1 with resume-tok-1): reject stale handle with 1008 -> must fall back to clean fresh session!
                    let _ = ws
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::Policy,
                            reason: "invalid resumption handle".into(),
                        })))
                        .await;
                }
                2 => {
                    // Conn 2 (clean fresh fallback from retry #1): setup succeeds, then hits a second 1011!
                    let _ = ws
                        .send(Message::Text(
                            json!({ "setupComplete": {} }).to_string().into(),
                        ))
                        .await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = ws
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::Error,
                            reason: "Internal error occurred.".into(),
                        })))
                        .await;
                }
                3 => {
                    // Conn 3 (retry #2): conservative BLOCKING setup without thinkingConfig succeeds & completes turn!
                    let _ = ws
                        .send(Message::Text(
                            json!({ "setupComplete": {} }).to_string().into(),
                        ))
                        .await;
                    let _ = ws
                        .send(Message::Text(
                            json!({
                                "serverContent": {
                                    "inputTranscription": {
                                        "text": "Recovered after 1011",
                                        "finished": true
                                    },
                                    "turnComplete": true
                                }
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let _ = ws.close(None).await;
                }
                _ => {}
            }
        }
    });

    let cfg = GeminiLiveConfig::new(
        format!("ws://{addr}"),
        "models/gemini-2.5-flash-native-audio-preview-12-2025",
    )
    .with_desktop_tools(true)
    .with_non_blocking_tools(true)
    .with_thinking_budget(Some(128))
    .with_reconnect_backoff_ms(vec![15, 25, 40]);

    let mut controller = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::GeminiLive,
        trigger: ListeningTrigger::HandsFreeVad,
        gemini_live: Some(cfg),
        broadcast_capacity: 256,
        ..LiveVoiceConfig::default()
    });
    let mut rx = controller.subscribe();
    let nb_flag = controller.gemini_non_blocking_flag();
    controller.start_listening().await.expect("start gemini");
    assert!(
        nb_flag.load(Ordering::Acquire),
        "starts in NON_BLOCKING mode"
    );

    let mut saw_ws_close_1011 = false;
    let mut saw_resumed_attempt = false;
    let mut saw_conservative_fallback = false;
    let mut saw_reconnecting_state = false;
    let mut saw_error_event = false;
    let mut saw_recovered_transcript = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline && !saw_recovered_transcript {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, rx.recv()).await {
            Ok(Ok(VoiceEvent::WebSocketClosed {
                code: Some(1011), ..
            })) => {
                saw_ws_close_1011 = true;
            }
            Ok(Ok(VoiceEvent::Reconnecting {
                resumed_with_handle,
                conservative_fallback,
                ..
            })) => {
                if resumed_with_handle {
                    saw_resumed_attempt = true;
                }
                if conservative_fallback {
                    saw_conservative_fallback = true;
                }
            }
            Ok(Ok(VoiceEvent::StateChanged(VoiceControllerState::Reconnecting))) => {
                saw_reconnecting_state = true;
            }
            Ok(Ok(VoiceEvent::Error { .. })) => {
                saw_error_event = true;
            }
            Ok(Ok(VoiceEvent::FinalTranscript { text, .. })) if text == "Recovered after 1011" => {
                saw_recovered_transcript = true;
            }
            Ok(Ok(_) | Err(broadcast::error::RecvError::Lagged(_))) => {}
            _ => break,
        }
    }

    assert!(saw_ws_close_1011, "must emit WebSocketClosed(1011)");
    assert!(
        saw_resumed_attempt,
        "retry #1 must pass saved resumption handle"
    );
    assert!(
        saw_conservative_fallback,
        "retry #2 after repeated 1011 must fall back to conservative BLOCKING setup"
    );
    assert!(saw_reconnecting_state, "must surface Reconnecting state");
    assert!(
        !saw_error_event,
        "must NOT trap user in fatal error while auto-recovering"
    );
    assert!(
        saw_recovered_transcript,
        "must recover and receive transcript on conn 4"
    );
    assert!(
        !nb_flag.load(Ordering::Acquire),
        "shared non-blocking flag must flip false after conservative fallback"
    );

    let recorded = setups.lock().await;
    assert_eq!(recorded.len(), 4, "expected 4 setup handshakes");
    assert_eq!(recorded[0]["setup"]["sessionResumption"], json!({}));
    assert_eq!(
        recorded[1]["setup"]["sessionResumption"]["handle"],
        json!("resume-tok-1")
    );
    assert!(
        recorded[2]["setup"]["sessionResumption"]
            .get("handle")
            .is_none(),
        "clean fresh fallback after rejected handle must omit stale handle"
    );
    assert!(
        recorded[3]["setup"]["generationConfig"]
            .get("thinkingConfig")
            .is_none(),
        "conservative fallback must drop thinkingConfig"
    );
    assert_eq!(
        recorded[3]["setup"]["generationConfig"]["responseModalities"],
        json!(["AUDIO"]),
        "conservative fallback must preserve strict [AUDIO] modality"
    );
    assert!(
        recorded[3]["setup"]["tools"][0]["functionDeclarations"][0]
            .get("behavior")
            .is_none(),
        "conservative fallback must drop NON_BLOCKING behavior"
    );

    controller.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn gemini_live_mid_session_1007_audio_recovers_and_fatal_1008_stops_immediately() {
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    // Part A: mid-session 1007 CONTENT_TYPE_AUDIO recovers cleanly via reconnect!
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind A");
    let addr_a = listener_a.local_addr().expect("addr A");
    let srv_a = tokio::spawn(async move {
        for idx in 0..2_usize {
            let Ok((stream, _)) = listener_a.accept().await else {
                break;
            };
            let Ok(mut ws) = accept_async(stream).await else {
                break;
            };
            let _ = ws.next().await; // setup
            let _ = ws
                .send(Message::Text(
                    json!({ "setupComplete": {} }).to_string().into(),
                ))
                .await;
            if idx == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = ws
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Invalid,
                        reason: "The audio content type (CONTENT_TYPE_AUDIO) is not supported for this model configuration.".into(),
                    })))
                    .await;
            } else {
                let _ = ws
                    .send(Message::Text(
                        json!({
                            "serverContent": {
                                "inputTranscription": {
                                    "text": "Recovered from 1007",
                                    "finished": true
                                },
                                "turnComplete": true
                            }
                        })
                        .to_string()
                        .into(),
                    ))
                    .await;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    });

    let mut ctrl_a = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::GeminiLive,
        trigger: ListeningTrigger::HandsFreeVad,
        gemini_live: Some(
            GeminiLiveConfig::new(
                format!("ws://{addr_a}"),
                "models/gemini-2.5-flash-native-audio-preview-12-2025",
            )
            .with_reconnect_backoff_ms(vec![15, 25, 40]),
        ),
        broadcast_capacity: 128,
        ..LiveVoiceConfig::default()
    });
    let mut rx_a = ctrl_a.subscribe();
    ctrl_a.start_listening().await.expect("start A");
    assert!(
        wait_for_final_transcript(&mut rx_a, "Recovered from 1007").await,
        "mid-session 1007 CONTENT_TYPE_AUDIO must auto-reconnect and recover"
    );
    ctrl_a.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_a).await;

    // Part B: fatal 1008 auth error after setupComplete MUST NOT loop reconnects!
    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind B");
    let addr_b = listener_b.local_addr().expect("addr B");
    let conn_count_b = Arc::new(AtomicUsize::new(0));
    let conn_count_srv = Arc::clone(&conn_count_b);
    let srv_b = tokio::spawn(async move {
        while let Ok((stream, _)) = listener_b.accept().await {
            conn_count_srv.fetch_add(1, Ordering::AcqRel);
            if let Ok(mut ws) = accept_async(stream).await {
                let _ = ws.next().await;
                let _ = ws
                    .send(Message::Text(
                        json!({ "setupComplete": {} }).to_string().into(),
                    ))
                    .await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = ws
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Policy,
                        reason: "API key not valid".into(),
                    })))
                    .await;
            }
        }
    });

    let mut ctrl_b = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::GeminiLive,
        trigger: ListeningTrigger::HandsFreeVad,
        gemini_live: Some(
            GeminiLiveConfig::new(
                format!("ws://{addr_b}"),
                "models/gemini-2.5-flash-native-audio-preview-12-2025",
            )
            .with_reconnect_backoff_ms(vec![15, 25, 40]),
        ),
        broadcast_capacity: 128,
        ..LiveVoiceConfig::default()
    });
    let mut rx_b = ctrl_b.subscribe();
    ctrl_b.start_listening().await.expect("start B");

    let mut saw_fatal_err = false;
    let mut saw_reconnect = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !saw_fatal_err {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, rx_b.recv()).await {
            Ok(Ok(VoiceEvent::Error { message })) if message.contains("1008") => {
                saw_fatal_err = true;
            }
            Ok(Ok(VoiceEvent::Reconnecting { .. })) => {
                saw_reconnect = true;
            }
            Ok(Ok(_) | Err(broadcast::error::RecvError::Lagged(_))) => {}
            _ => break,
        }
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(saw_fatal_err, "fatal 1008 must surface VoiceEvent::Error");
    assert!(!saw_reconnect, "fatal 1008 must NOT trigger reconnect loop");
    assert_eq!(
        conn_count_b.load(Ordering::Acquire),
        1,
        "fatal 1008 must never open a second WebSocket connection"
    );
    ctrl_b.shutdown().await;
    srv_b.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn playback_echo_guard_blocks_self_echo_in_hw_and_sw_modes_while_allowing_barge_in_and_idle_speech()
 {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    // Mock Gemini Live server recording peak PCM amplitude of every inbound realtimeInput.audio chunk.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind echo guard mock");
    let addr = listener.local_addr().expect("addr");
    let chunk_peaks = Arc::new(std::sync::Mutex::new(Vec::<f32>::new()));
    let srv_peaks = Arc::clone(&chunk_peaks);

    let srv = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut ws = accept_async(stream).await.expect("accept ws");
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Text(txt) = msg {
                let val: Value = serde_json::from_str(&txt).unwrap_or(Value::Null);
                if val.get("setup").is_some() {
                    let _ = ws
                        .send(Message::Text(
                            json!({ "setupComplete": {} }).to_string().into(),
                        ))
                        .await;
                } else if let Some(b64) = val
                    .pointer("/realtimeInput/audio/data")
                    .and_then(Value::as_str)
                    && let Ok(bytes) = B64.decode(b64)
                {
                    let peak = bytes
                        .chunks_exact(2)
                        .map(|c| f32::from(i16::from_le_bytes([c[0], c[1]])).abs() / 32_768.0)
                        .fold(0.0_f32, f32::max);
                    srv_peaks.lock().expect("lock peaks").push(peak);
                }
            }
        }
    });

    let mut ctrl = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::GeminiLive,
        trigger: ListeningTrigger::HandsFreeVad,
        gemini_live: Some(
            GeminiLiveConfig::new(format!("ws://{addr}"), "models/gemini-4-live")
                .with_automatic_activity_detection(true),
        ),
        ..LiveVoiceConfig::default()
    });
    ctrl.start_listening().await.expect("start mock gemini");

    // 1. Hardware AEC3 mode: faint residual speaker echo (0.015 amplitude ~ -39 dBFS) during
    //    active playback MUST be silenced to 0.0 before reaching Gemini Live!
    ctrl.set_hardware_aec_active(true);
    for idx in 0..8 {
        let echo = generate_speech_like_frame(idx, 0.015);
        ctrl.process_frame_with_playback_state(&make_frame(&echo, idx as u64), None, true)
            .await
            .expect("hw aec echo frame");
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let peaks = chunk_peaks.lock().expect("lock");
        assert!(
            !peaks.is_empty() && peaks.iter().all(|&p| p < 1e-4),
            "residual echo during hardware AEC3 playback MUST be muted to 0, peaks={peaks:?}"
        );
    }

    // 2. Software fallback mode (macOS/Windows/Linux without PipeWire AEC3): moderate speaker
    //    echo (0.06 amplitude) with unaligned ref MUST NOT leak to Gemini Live!
    chunk_peaks.lock().expect("lock").clear();
    ctrl.set_hardware_aec_active(false);
    let far_ref = generate_speech_like_frame(99, 0.25);
    for idx in 10..18 {
        let echo = generate_speech_like_frame(idx, 0.06);
        ctrl.process_frame_with_playback_state(
            &make_frame(&echo, idx as u64),
            Some(&far_ref),
            true,
        )
        .await
        .expect("sw fallback echo frame");
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let peaks = chunk_peaks.lock().expect("lock");
        assert!(
            !peaks.is_empty() && peaks.iter().all(|&p| p < 1e-4),
            "unconverged speaker echo during software fallback playback MUST be muted to 0, peaks={peaks:?}"
        );
    }

    // 3. Sustained loud near-field human barge-in (amplitude 0.70 -> RMS ~0.19) MUST break through cleanly!
    chunk_peaks.lock().expect("lock").clear();
    for idx in 20..30 {
        let shout = generate_speech_like_frame(idx, 0.70);
        ctrl.process_frame_with_playback_state(&make_frame(&shout, idx as u64), None, true)
            .await
            .expect("loud barge-in frame");
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let peaks = chunk_peaks.lock().expect("lock");
        assert!(
            peaks.iter().any(|&p| p > 0.25),
            "sustained loud near-field human barge-in must pass through, peaks={peaks:?}"
        );
    }

    // 3b. With PipeWire WebRTC AEC3 active, normal-volume human barge-in (amplitude 0.25 -> RMS ~0.07)
    //     ALSO breaks through cleanly while -39 dBFS residual echo stays muted!
    chunk_peaks.lock().expect("lock").clear();
    ctrl.set_hardware_aec_active(true);
    for idx in 31..39 {
        let normal_barge = generate_speech_like_frame(idx, 0.25);
        ctrl.process_frame_with_playback_state(&make_frame(&normal_barge, idx as u64), None, true)
            .await
            .expect("hw aec human barge-in frame");
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let peaks = chunk_peaks.lock().expect("lock");
        assert!(
            peaks.iter().any(|&p| p > 0.08),
            "normal human barge-in with PipeWire AEC3 must pass through, peaks={peaks:?}"
        );
    }

    // 4. When speaker is silent (playback_active == false), quiet human speech (0.03 amplitude)
    //    MUST pass 100% raw & unclipped on the very first chunk!
    chunk_peaks.lock().expect("lock").clear();
    for idx in 40..44 {
        let quiet_voice = generate_speech_like_frame(idx, 0.03);
        ctrl.process_frame_with_playback_state(&make_frame(&quiet_voice, idx as u64), None, false)
            .await
            .expect("idle speech frame");
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let peaks = chunk_peaks.lock().expect("lock");
        assert!(
            !peaks.is_empty() && peaks.iter().all(|&p| p > 0.015),
            "idle microphone speech must pass 100% unclipped without gating, peaks={peaks:?}"
        );
    }

    ctrl.shutdown().await;
    srv.abort();
}

#[tokio::test]
async fn gemini_live_emits_session_opened_generation_complete_and_mic_gate_telemetry() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gen_complete mock");
    let addr = listener.local_addr().expect("addr");

    let srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(mut ws) = accept_async(stream).await
        {
            // Read setup message and respond with setupComplete
            let _ = ws.next().await;
            let _ = ws
                .send(Message::Text(
                    json!({ "setupComplete": {} }).to_string().into(),
                ))
                .await;
            // Send generationComplete WITHOUT turnComplete (simulates non-blocking Gemini turn!)
            let _ = ws
                .send(Message::Text(
                    json!({
                        "serverContent": {
                            "outputTranscription": { "text": "Moving Brave over." },
                            "generationComplete": true
                        }
                    })
                    .to_string()
                    .into(),
                ))
                .await;
            // Keep open briefly until client shuts down.
            while let Some(Ok(_)) = ws.next().await {}
        }
    });

    let mut ctrl = LiveVoiceController::new(LiveVoiceConfig {
        mode: VoiceMode::GeminiLive,
        trigger: ListeningTrigger::HandsFreeVad,
        gemini_live: Some(
            GeminiLiveConfig::new(format!("ws://{addr}"), "models/gemini-4-live")
                .with_desktop_tools(true)
                .with_non_blocking_tools(true),
        ),
        ..LiveVoiceConfig::default()
    });
    let mut rx = ctrl.subscribe();
    ctrl.start_listening().await.expect("connect mock gemini");

    let mut saw_opened = false;
    let mut saw_gen_complete = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !(saw_opened && saw_gen_complete) {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            match ev {
                VoiceEvent::SessionOpened {
                    model,
                    non_blocking,
                    ..
                } => {
                    assert_eq!(model, "models/gemini-4-live");
                    assert!(non_blocking);
                    saw_opened = true;
                }
                VoiceEvent::AssistantGenerationComplete => {
                    saw_gen_complete = true;
                }
                _ => {}
            }
        }
    }
    assert!(saw_opened, "expected VoiceEvent::SessionOpened");
    assert!(
        saw_gen_complete,
        "expected VoiceEvent::AssistantGenerationComplete"
    );

    // Verify MicGateState telemetry transitions: Open -> PlaybackEchoGuard -> RealtimeInputPaused.
    let quiet = generate_speech_like_frame(0, 0.01);
    let tel_open = ctrl
        .process_frame_with_telemetry(&make_frame(&quiet, 0), None, false)
        .await
        .expect("open frame");
    assert_eq!(tel_open.gate_state, symbiosis_audio::MicGateState::Open);
    assert!(tel_open.sent_to_cloud);
    assert!(!tel_open.gated);

    let tel_echo = ctrl
        .process_frame_with_telemetry(&make_frame(&quiet, 1), None, true)
        .await
        .expect("echo gated frame");
    assert_eq!(
        tel_echo.gate_state,
        symbiosis_audio::MicGateState::PlaybackEchoGuard
    );
    assert!(tel_echo.gated);

    ctrl.tool_call_pause_flag().store(true, Ordering::Release);
    let tel_paused = ctrl
        .process_frame_with_telemetry(&make_frame(&quiet, 2), None, false)
        .await
        .expect("paused frame");
    assert_eq!(
        tel_paused.gate_state,
        symbiosis_audio::MicGateState::RealtimeInputPaused
    );
    assert!(!tel_paused.sent_to_cloud);
    assert!(tel_paused.gated);

    ctrl.shutdown().await;
    srv.abort();
}
