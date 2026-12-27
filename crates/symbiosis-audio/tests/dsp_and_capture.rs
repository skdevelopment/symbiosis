//! Comprehensive DSP, capture, resampling, VAD, PBFDAF AEC, and triple-clap emergency stop tests.

use std::f32::consts::PI;

use symbiosis_audio::{
    AecConfig, AudioCapture, AudioDeviceBackend, AudioDeviceConfig, AudioRouteEvent,
    DynamicIslandWaveformMeter, EchoCanceller, FRAME_DURATION_MS, FRAME_SAMPLES_16K,
    FRAME_SAMPLES_24K, FrameRingBuffer, MIN_DBFS, NullAudioBackend, PRE_ROLL_FRAMES, PRE_ROLL_MS,
    PbfdafAec, Pcm16Frame, PreRollBuffer, ResampleQuality, Resampler, RingOverflowPolicy,
    SAMPLE_RATE_16K, SAMPLE_RATE_24K, SAMPLE_RATE_48K, SpeechBandVad, SyntheticAudioBackend,
    TripleClapConfig, TripleClapDetector, Vad, VadConfig, VadEvent, VadState, measure_pcm_f32,
    resample_f32, stereo_to_mono_f32, stereo_to_mono_i16,
};

fn synth_sine(sample_rate: u32, freq_hz: f32, amplitude: f32, num_samples: usize) -> Vec<f32> {
    #[allow(clippy::cast_precision_loss)]
    let sr = sample_rate as f32;
    (0..num_samples)
        .map(|i| {
            #[allow(clippy::cast_precision_loss)]
            let t = (i as f32) / sr;
            amplitude * (2.0 * PI * freq_hz * t).sin()
        })
        .collect()
}

/// Deterministic pseudo-random generator (xorshift64*) in `[-1.0, 1.0]` for repeatable DSP tests.
struct DeterministicRng(u64);

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_f32(&mut self) -> f32 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        let bits = x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 40;
        #[allow(clippy::cast_precision_loss)]
        let unit = (bits as f32) / ((1_u64 << 24) as f32);
        unit * 2.0 - 1.0
    }
}

fn estimate_dominant_freq_via_zero_crossings(samples: &[f32], sample_rate: u32) -> f32 {
    let mut crossings = 0usize;
    for pair in samples.windows(2) {
        if (pair[0] <= 0.0 && pair[1] > 0.0) || (pair[0] >= 0.0 && pair[1] < 0.0) {
            crossings += 1;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let duration_s = (samples.len() as f32) / (sample_rate as f32);
    #[allow(clippy::cast_precision_loss)]
    {
        (crossings as f32) / (2.0 * duration_s)
    }
}

fn rms_energy(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum: f64 = samples.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    {
        (sum / (samples.len() as f64)) as f32
    }
}

#[test]
fn pcm16_frame_ring_and_preroll_buffers() {
    let frame_16k = Pcm16Frame::silence(SAMPLE_RATE_16K, FRAME_DURATION_MS, 20_000, 1);
    assert_eq!(frame_16k.samples.len(), FRAME_SAMPLES_16K);
    assert!(frame_16k.is_valid_20ms_frame());
    assert_eq!(frame_16k.duration_ms(), 20);

    let frame_24k = Pcm16Frame::silence(SAMPLE_RATE_24K, FRAME_DURATION_MS, 40_000, 2);
    assert_eq!(frame_24k.samples.len(), FRAME_SAMPLES_24K);
    assert!(frame_24k.is_valid_20ms_frame());

    // LE bytes round-trip & odd-byte validation
    let raw_bytes = frame_16k.to_le_bytes();
    assert_eq!(raw_bytes.len(), FRAME_SAMPLES_16K * 2);
    let decoded = Pcm16Frame::from_le_bytes(&raw_bytes, SAMPLE_RATE_16K, 20_000, 1)
        .expect("decode valid PCM16LE");
    assert_eq!(decoded, frame_16k);
    assert!(Pcm16Frame::from_le_bytes(&[0, 1, 2], SAMPLE_RATE_16K, 0, 0).is_err());

    // Bounded ring overwrite-oldest policy
    let ring = FrameRingBuffer::new(3, RingOverflowPolicy::OverwriteOldest);
    let (tx, rx) = ring.split();
    for seq in 0..5_u64 {
        assert!(tx.push(Pcm16Frame::silence(
            SAMPLE_RATE_16K,
            FRAME_DURATION_MS,
            seq * 20_000,
            seq
        )));
    }
    assert_eq!(rx.len(), 3);
    assert_eq!(rx.dropped_frames(), 2);
    assert_eq!(rx.try_pop().map(|f| f.sequence), Some(2));
    assert_eq!(rx.try_pop().map(|f| f.sequence), Some(3));
    assert_eq!(rx.try_pop().map(|f| f.sequence), Some(4));
    assert!(rx.try_pop().is_none());

    // Bounded ring drop-newest policy
    let drop_ring = FrameRingBuffer::new(2, RingOverflowPolicy::DropNewest);
    assert!(drop_ring.push(Pcm16Frame::silence(SAMPLE_RATE_16K, 20, 0, 0)));
    assert!(drop_ring.push(Pcm16Frame::silence(SAMPLE_RATE_16K, 20, 20_000, 1)));
    assert!(!drop_ring.push(Pcm16Frame::silence(SAMPLE_RATE_16K, 20, 40_000, 2)));
    assert_eq!(drop_ring.dropped_frames(), 1);
    assert_eq!(drop_ring.try_pop().map(|f| f.sequence), Some(0));

    // 300 ms PreRollBuffer (15 x 20 ms frames)
    let mut pre_roll = PreRollBuffer::default();
    for seq in 0..25_u64 {
        pre_roll.push(Pcm16Frame::silence(
            SAMPLE_RATE_16K,
            FRAME_DURATION_MS,
            seq * 20_000,
            seq,
        ));
    }
    assert_eq!(pre_roll.len(), PRE_ROLL_FRAMES);
    assert_eq!(pre_roll.duration_ms(), PRE_ROLL_MS);
    let drained = pre_roll.drain_ordered();
    assert_eq!(drained.len(), 15);
    assert_eq!(drained.first().map(|f| f.sequence), Some(10));
    assert_eq!(drained.last().map(|f| f.sequence), Some(24));
    assert!(pre_roll.is_empty());
}

#[tokio::test]
async fn null_and_synthetic_backends_with_bluetooth_hfp_sco_route_recovery() {
    let mut null_backend = NullAudioBackend::new(AudioDeviceConfig::default());
    assert!(null_backend.next_frame().await.is_err());
    null_backend.start().await.expect("start null backend");

    let f0 = null_backend.next_frame().await.expect("frame 0");
    let f1 = null_backend.next_frame().await.expect("frame 1");
    assert_eq!(f0.samples.len(), FRAME_SAMPLES_16K);
    assert!(f1.timestamp_us > f0.timestamp_us);
    assert_eq!(f1.timestamp_us - f0.timestamp_us, 20_000);

    let recovery = null_backend
        .handle_route_change(AudioRouteEvent::BluetoothHfpScoActivated {
            device_name: "AirPods Pro".to_owned(),
            sco_sample_rate: 16_000,
        })
        .await
        .expect("handle HFP/SCO route change");
    assert!(recovery.reinitialized);
    assert!(recovery.headphone_bypass_recommended);
    assert!(null_backend.is_headphone_output());

    // SyntheticAudioBackend with 24 kHz audio + pre-roll + AudioCapture trait
    let cfg = AudioDeviceConfig {
        target_sample_rate: SAMPLE_RATE_24K,
        ..AudioDeviceConfig::default()
    };
    let mut synth = SyntheticAudioBackend::new(cfg);
    let tone = synth_sine(SAMPLE_RATE_24K, 440.0, 0.5, FRAME_SAMPLES_24K * 3);
    assert_eq!(synth.push_f32_samples(&tone), 3);
    synth.start().await.expect("start synthetic");

    let captured = synth
        .read_pcm_frame()
        .await
        .expect("read frame via AudioCapture");
    assert_eq!(captured.len(), FRAME_SAMPLES_24K);
    assert_eq!(synth.pre_roll().len(), 1);
    let meter = measure_pcm_f32(&captured);
    assert!(meter.rms > 0.30);

    let disconnect_recovery = synth
        .handle_route_change(AudioRouteEvent::StreamDisconnected {
            reason: "USB mic unplugged".to_owned(),
        })
        .await
        .expect("recover disconnect");
    assert!(disconnect_recovery.reinitialized);
    assert_eq!(synth.route_history().len(), 1);
}

#[test]
fn resampler_48k_24k_16k_quality_anti_aliasing_and_metering() {
    // 1. 48 kHz -> 16 kHz windowed-sinc preserves 440 Hz tone accurately
    let sine_48k = synth_sine(SAMPLE_RATE_48K, 440.0, 0.7, SAMPLE_RATE_48K as usize / 2);
    let down_16k = resample_f32(
        &sine_48k,
        SAMPLE_RATE_48K,
        SAMPLE_RATE_16K,
        ResampleQuality::default(),
    )
    .expect("resample 48k->16k");
    assert_eq!(down_16k.len(), SAMPLE_RATE_16K as usize / 2);
    let est_hz = estimate_dominant_freq_via_zero_crossings(&down_16k[400..7600], SAMPLE_RATE_16K);
    assert!(
        (est_hz - 440.0).abs() < 15.0,
        "expected ~440 Hz after 48k->16k, got {est_hz} Hz"
    );

    // 2. Anti-aliasing check: 10 kHz tone at 48 kHz is above 16 kHz Nyquist (8 kHz) and must be attenuated
    let alias_tone = synth_sine(SAMPLE_RATE_48K, 10_000.0, 0.8, 4_800);
    let filtered_16k = resample_f32(
        &alias_tone,
        SAMPLE_RATE_48K,
        SAMPLE_RATE_16K,
        ResampleQuality::WindowedSinc { half_width: 16 },
    )
    .expect("anti-alias resample");
    let residual_rms = measure_pcm_f32(&filtered_16k[100..1500]).rms;
    assert!(
        residual_rms < 0.05,
        "expected windowed-sinc to attenuate >Nyquist tone, got rms={residual_rms}"
    );

    // 3. 16 kHz -> 24 kHz linear & streaming 20 ms chunk continuity
    let sine_16k = synth_sine(SAMPLE_RATE_16K, 600.0, 0.6, FRAME_SAMPLES_16K * 10);
    let mut linear_resampler =
        Resampler::linear(SAMPLE_RATE_16K, SAMPLE_RATE_24K).expect("linear resampler");
    let mut streamed_out = Vec::new();
    for chunk in sine_16k.chunks(FRAME_SAMPLES_16K) {
        streamed_out.extend_from_slice(&linear_resampler.process_f32(chunk));
    }
    assert!(
        streamed_out.len().abs_diff(FRAME_SAMPLES_24K * 10) <= 4,
        "unexpected streamed length {}",
        streamed_out.len()
    );
    let est_24k =
        estimate_dominant_freq_via_zero_crossings(&streamed_out[200..4400], SAMPLE_RATE_24K);
    assert!(
        (est_24k - 600.0).abs() < 15.0,
        "expected ~600 Hz after 16k->24k, got {est_24k} Hz"
    );

    // 4. Stereo-to-mono mixing
    let stereo_f32 = vec![0.8_f32, -0.2, 0.4, 0.6];
    let mixed_float = stereo_to_mono_f32(&stereo_f32);
    assert!((mixed_float[0] - 0.3).abs() < 1e-5);
    assert!((mixed_float[1] - 0.5).abs() < 1e-5);
    let mixed_pcm16 = stereo_to_mono_i16(&[1000, 3000, -4000, 2000]);
    assert_eq!(mixed_pcm16, vec![2000, -1000]);

    // 5. RMS/dBFS metering + Liquid Glass Dynamic Island waveform bars
    let silence_reading = measure_pcm_f32(&vec![0.0; 320]);
    assert!((silence_reading.dbfs - MIN_DBFS).abs() < 1e-4);
    assert!(!silence_reading.clipped);

    let full_sine = synth_sine(SAMPLE_RATE_16K, 1000.0, 1.0, 320);
    let full_reading = measure_pcm_f32(&full_sine);
    assert!(
        (full_reading.dbfs - (-3.01)).abs() < 0.25,
        "full-scale sine should be ~-3.01 dBFS, got {}",
        full_reading.dbfs
    );

    let mut island_meter = DynamicIslandWaveformMeter::new(SAMPLE_RATE_16K, 12);
    let silent_snap = island_meter.update_f32(&vec![0.0; 320]);
    assert_eq!(silent_snap.bars.len(), 12);
    assert!(silent_snap.bars.iter().all(|&b| b < 0.01));

    let active_snap = island_meter.update_f32(&synth_sine(SAMPLE_RATE_16K, 1000.0, 0.6, 320));
    let max_bar = active_snap.bars.iter().copied().fold(0.0_f32, f32::max);
    assert!(
        max_bar > 0.45,
        "expected Dynamic Island waveform bars to animate on speech tone, max_bar={max_bar}"
    );
}

#[test]
fn speech_band_vad_onset_early_pause_hangover_and_750ms_fan_escape() {
    let mut vad = SpeechBandVad::new(VadConfig::default());
    let silence = vec![0.0_f32; FRAME_SAMPLES_16K];

    // Prime quiet room floor
    for _ in 0..10 {
        let dec = vad.process_frame(&silence);
        assert_eq!(dec.state, VadState::Silence);
    }

    // Out-of-band 60 Hz hum must be rejected by 300-3400 Hz DF2T bandpass
    let hum_60hz = synth_sine(SAMPLE_RATE_16K, 60.0, 0.15, FRAME_SAMPLES_16K * 8);
    for chunk in hum_60hz.chunks_exact(FRAME_SAMPLES_16K) {
        let dec = vad.process_frame(chunk);
        assert_ne!(
            dec.state,
            VadState::Speech,
            "60 Hz mains hum must not trigger speech"
        );
    }

    // Brief 40 ms blip (< 90 ms onset) must NOT trigger SpeechStart
    let blip = synth_sine(SAMPLE_RATE_16K, 900.0, 0.35, FRAME_SAMPLES_16K * 2);
    for chunk in blip.chunks_exact(FRAME_SAMPLES_16K) {
        let dec = vad.process_frame(chunk);
        assert_ne!(dec.event, Some(VadEvent::SpeechStart));
    }
    for _ in 0..2 {
        let dec = vad.process_frame(&silence);
        assert_ne!(dec.event, Some(VadEvent::SpeechStart));
    }
    assert_eq!(vad.state(), VadState::Silence);

    // Modulated speech burst (300 ms) triggers SpeechStart after 90 ms (5 frames = 100 ms)
    let mut events = Vec::new();
    for idx in 0..15 {
        #[allow(clippy::cast_precision_loss)]
        let amp = 0.15 + 0.25 * ((idx as f32) * 0.9).sin().abs();
        let frame = synth_sine(SAMPLE_RATE_16K, 850.0, amp, FRAME_SAMPLES_16K);
        let dec = vad.process_frame(&frame);
        if let Some(ev) = dec.event {
            events.push(ev);
        }
    }
    assert!(events.contains(&VadEvent::SpeechStart));
    assert_eq!(vad.state(), VadState::Speech);

    // Pause 240 ms (12 frames) -> triggers early EndpointCandidate (220 ms) BEFORE 400 ms hangover!
    let mut saw_endpoint_candidate = false;
    for _ in 0..12 {
        let dec = vad.process_frame(&silence);
        if matches!(dec.event, Some(VadEvent::EndpointCandidate { pause_ms }) if (200..=260).contains(&pause_ms))
        {
            saw_endpoint_candidate = true;
        }
        assert_ne!(dec.state, VadState::Silence, "should still be in hangover");
    }
    assert!(
        saw_endpoint_candidate,
        "expected EndpointCandidate during 200-250 ms micro-pause"
    );

    // User resumes talking during hangover -> emits SpeechResumed (retract speculative STT!)
    let resume_frame = synth_sine(SAMPLE_RATE_16K, 1000.0, 0.35, FRAME_SAMPLES_16K);
    let resume_dec = vad.process_frame(&resume_frame);
    assert_eq!(resume_dec.event, Some(VadEvent::SpeechResumed));
    assert_eq!(resume_dec.state, VadState::Speech);

    // Now silence for 460 ms (23 frames) -> EndpointCandidate then SpeechEnd
    let mut saw_end = false;
    for _ in 0..23 {
        let dec = vad.process_frame(&silence);
        if matches!(dec.event, Some(VadEvent::SpeechEnd { .. })) {
            saw_end = true;
        }
    }
    assert!(saw_end, "expected SpeechEnd after 400 ms hangover");
    assert_eq!(vad.state(), VadState::Silence);

    // 750 ms steady-fan noise escape test
    let mut fan_vad = SpeechBandVad::new(VadConfig::default());
    let mut rng = DeterministicRng::new(0xBEEF_CAFE_1234_5678);
    for _ in 0..10 {
        let _ = fan_vad.process_frame(&silence);
    }
    let initial_floor = fan_vad.room_floor().floor_dbfs();
    let mut escaped = false;
    let mut escaped_frame = 0usize;
    for frame_idx in 0..60 {
        // Constant-envelope steady broadband fan noise at ~-24 dBFS
        let fan_frame: Vec<f32> = (0..FRAME_SAMPLES_16K)
            .map(|_| rng.next_f32() * 0.12)
            .collect();
        let dec = fan_vad.process_frame(&fan_frame);
        if matches!(dec.event, Some(VadEvent::SteadyNoiseEscaped { .. })) {
            escaped = true;
            escaped_frame = frame_idx;
            break;
        }
    }
    assert!(
        escaped,
        "expected 750 ms steady-fan noise escape to trigger"
    );
    assert!(
        (35..=45).contains(&escaped_frame),
        "expected escape around 750 ms (~37-38 frames), occurred at frame {escaped_frame}"
    );
    assert_eq!(fan_vad.state(), VadState::Silence);
    assert!(
        fan_vad.room_floor().floor_dbfs() > initial_floor + 20.0,
        "room floor should adapt upward to absorb fan"
    );

    // Verify Vad trait probability works directly
    let prob = fan_vad.speech_probability(&silence);
    assert!(prob < 0.25);
}

#[test]
fn pbfdaf_aec_achieves_strong_erle_and_preserves_double_talk_barge_in() {
    let mut rng = DeterministicRng::new(0x1337_ABCD_9876_5432);
    let total_frames = 120; // 2.4 seconds at 20 ms/frame
    let total_samples = total_frames * FRAME_SAMPLES_16K;

    // Far-end speaker signal: broadband speech-like noise + harmonics
    let far: Vec<f32> = (0..total_samples)
        .map(|i| {
            #[allow(clippy::cast_precision_loss)]
            let t = (i as f32) / 16_000.0;
            let env = 0.55 + 0.35 * (2.0 * PI * 3.5 * t).sin();
            let tonal = 0.25 * (2.0 * PI * 320.0 * t).sin() + 0.15 * (2.0 * PI * 980.0 * t).sin();
            (env * (0.45 * rng.next_f32() + tonal)).clamp(-0.9, 0.9)
        })
        .collect();

    // Simulated acoustic room echo impulse response (delayed multi-tap reflection)
    let mut echo = vec![0.0_f32; total_samples];
    for i in 0..total_samples {
        let mut acc = 0.0_f32;
        if i >= 18 {
            acc += 0.55 * far[i - 18];
        }
        if i >= 45 {
            acc -= 0.24 * far[i - 45];
        }
        if i >= 92 {
            acc += 0.12 * far[i - 92];
        }
        echo[i] = acc;
    }

    let mut aec = PbfdafAec::new(AecConfig {
        sample_rate: SAMPLE_RATE_16K,
        block_size: 64,
        partitions: 16,
        playback_delay_samples: 0,
        step_size: 0.55,
        regularization: 1e-4,
        headphone_bypass: false,
        residual_suppression: true,
        residual_floor_gain: 0.10,
    });

    // Phase 1: Single-talk far-end echo (first 80 frames = 1.6 s)
    let mut mic_late_energy = 0.0_f64;
    let mut err_late_energy = 0.0_f64;
    for frame_idx in 0..80 {
        let start = frame_idx * FRAME_SAMPLES_16K;
        let end = start + FRAME_SAMPLES_16K;
        let out = aec.process_frame(&echo[start..end], &far[start..end]);
        assert_eq!(out.len(), FRAME_SAMPLES_16K);
        if frame_idx >= 50 {
            mic_late_energy += f64::from(rms_energy(&echo[start..end]));
            err_late_energy += f64::from(rms_energy(&out));
        }
    }

    let measured_erle_db = 10.0 * (mic_late_energy / err_late_energy.max(1e-12)).log10();
    let telemetry = aec.telemetry();
    assert!(
        measured_erle_db > 10.0,
        "expected PBFDAF AEC ERLE > 10 dB on converged echo, got {measured_erle_db:.2} dB (telemetry={:.2} dB)",
        telemetry.erle_db
    );
    assert!(telemetry.shadow_transfers > 0);

    // Phase 2: Double-talk barge-in (frames 80..120): user speaks loudly over speaker playback
    let mut near_energy_acc = 0.0_f64;
    let mut out_energy_acc = 0.0_f64;
    let mut saw_double_talk = false;
    for frame_idx in 80..total_frames {
        let start = frame_idx * FRAME_SAMPLES_16K;
        let end = start + FRAME_SAMPLES_16K;
        let near_speech = synth_sine(SAMPLE_RATE_16K, 620.0, 0.50, FRAME_SAMPLES_16K);
        let mic_mix: Vec<f32> = echo[start..end]
            .iter()
            .zip(&near_speech)
            .map(|(&e, &n)| (e + n).clamp(-1.0, 1.0))
            .collect();
        let out = aec.process_frame(&mic_mix, &far[start..end]);
        if aec.telemetry().double_talk_detected {
            saw_double_talk = true;
        }
        near_energy_acc += f64::from(rms_energy(&near_speech));
        out_energy_acc += f64::from(rms_energy(&out));
    }

    let preservation_ratio = out_energy_acc / near_energy_acc.max(1e-12);
    assert!(
        preservation_ratio > 0.50,
        "expected near-end barge-in speech to be preserved during double-talk, ratio={preservation_ratio:.2}"
    );
    assert!(
        saw_double_talk,
        "expected Ochiai double-talk detector to activate"
    );

    // Phase 3: Headphone auto-bypass passes mic straight through unmodified
    aec.set_headphone_bypass(true);
    let probe = synth_sine(SAMPLE_RATE_16K, 700.0, 0.4, FRAME_SAMPLES_16K);
    let bypassed = aec.process_frame(&probe, &far[..FRAME_SAMPLES_16K]);
    assert_eq!(bypassed, probe);
}

#[test]
fn triple_clap_emergency_stop_positive_and_negative_speech_immunity() {
    let mut detector = TripleClapDetector::new(TripleClapConfig::default());
    let mut rng = DeterministicRng::new(0xCAFE_BABE_0001);
    let sub_len = 160; // 10 ms at 16 kHz

    // Build a 1.6 s audio buffer with 3 sharp damped broadband claps at t = 200 ms, 460 ms, 730 ms.
    let total_subframes = 160;
    let mut pcm = vec![0.0_f32; total_subframes * sub_len];
    let clap_positions_ms = [200usize, 460, 730];
    for &clap_ms in &clap_positions_ms {
        let start = clap_ms * 16;
        // Sharp percussive impulse: 12 ms exponential decay of alternating broadband crack
        for offset in 0..192 {
            #[allow(clippy::cast_precision_loss)]
            let decay = (-(offset as f32) / 38.0).exp();
            // High-frequency impulsive spike with sharp crest
            let spike = if offset < 12 {
                if offset % 2 == 0 { 0.95 } else { -0.85 }
            } else {
                rng.next_f32() * 0.55
            };
            pcm[start + offset] = (spike * decay).clamp(-1.0, 1.0);
        }
    }

    let mut triggered = None;
    for (idx, chunk) in pcm.chunks_exact(sub_len).enumerate() {
        let ts_us = (idx as u64) * 10_000;
        if let Some(ev) = detector.process_subframe(chunk, ts_us) {
            triggered = Some(ev);
            break;
        }
    }

    let event = triggered.expect("triple clap must trigger EmergencyStopEvent");
    assert!(event.confidence >= 0.5);
    assert_eq!(detector.total_claps_detected(), 3);
    assert!(event.clap_timestamps_us[2] > event.clap_timestamps_us[1]);
    assert!(event.clap_timestamps_us[1] > event.clap_timestamps_us[0]);
    assert!(event.clap_timestamps_us[2] - event.clap_timestamps_us[0] <= 1_200_000);

    // Negative test 1: Normal sustained speech syllables (low-frequency formants, 180 ms syllables)
    let mut speech_detector = TripleClapDetector::default_16k();
    let speech_total_samples = 16_000 * 2;
    let mut speech = vec![0.0_f32; speech_total_samples];
    for syllable in 0..5 {
        let start = syllable * 5_600 + 800; // 350 ms apart
        for i in 0..2_880 {
            if start + i < speech.len() {
                #[allow(clippy::cast_precision_loss)]
                let t = (i as f32) / 16_000.0;
                #[allow(clippy::cast_precision_loss)]
                let env = (PI * (i as f32) / 2_880.0).sin();
                // Voiced speech formants (160 Hz fundamental + 480 Hz + 1100 Hz)
                let wave = 0.45 * (2.0 * PI * 160.0 * t).sin()
                    + 0.25 * (2.0 * PI * 480.0 * t).sin()
                    + 0.12 * (2.0 * PI * 1100.0 * t).sin();
                speech[start + i] = env * wave;
            }
        }
    }
    for (idx, chunk) in speech.chunks_exact(FRAME_SAMPLES_16K).enumerate() {
        let ev = speech_detector.process_frame_20ms(chunk, (idx as u64) * 20_000);
        assert!(
            ev.is_none(),
            "normal conversational speech must NEVER trigger triple-clap emergency stop"
        );
    }

    // Negative test 2: 3 claps spaced too far apart (700 ms gaps > 500 ms max_inter_clap_ms)
    let mut spaced_detector = TripleClapDetector::default_16k();
    let mut wide_pcm = vec![0.0_f32; 250 * sub_len]; // 2.5 s
    for &clap_ms in &[100usize, 850, 1600] {
        let start = clap_ms * 16;
        for offset in 0..160 {
            #[allow(clippy::cast_precision_loss)]
            let decay = (-(offset as f32) / 30.0).exp();
            let spike = if offset % 2 == 0 { 0.9 } else { -0.8 };
            wide_pcm[start + offset] = (spike * decay).clamp(-1.0, 1.0);
        }
    }
    for (idx, chunk) in wide_pcm.chunks_exact(sub_len).enumerate() {
        assert!(
            spaced_detector
                .process_subframe(chunk, (idx as u64) * 10_000)
                .is_none(),
            "claps outside bounded inter-clap window must not trigger"
        );
    }
}

#[test]
fn dsp_nan_inf_safety_and_24khz_aec_framing_stay_finite() {
    // 1. PbfdafAec at 24 kHz (480 samples/frame, 480 % 64 != 0) + NaN/Inf resilience.
    let mut aec24 = PbfdafAec::new(AecConfig {
        sample_rate: 24_000,
        step_size: 2.5, // intentionally excessive; must clamp <= 0.95 internally
        ..AecConfig::default()
    });
    let mut poisoned_mic = vec![0.1_f32; 480];
    poisoned_mic[10] = f32::NAN;
    poisoned_mic[11] = f32::INFINITY;
    let mut poisoned_ref = vec![0.05_f32; 480];
    poisoned_ref[5] = f32::NEG_INFINITY;

    let out1 = aec24.process_frame(&poisoned_mic, &poisoned_ref);
    assert_eq!(out1.len(), 480);
    assert!(
        out1.iter().all(|s| s.is_finite()),
        "24kHz AEC output must remain 100% finite after NaN/Inf input"
    );

    // Subsequent clean 24 kHz frames stay finite and preserve length across block boundaries.
    let clean = synth_sine(24_000, 600.0, 0.3, 480);
    for _ in 0..8 {
        let out = aec24.process_frame(&clean, &clean);
        assert_eq!(out.len(), 480);
        assert!(out.iter().all(|s| s.is_finite()));
    }

    // 2. SpeechBandVad and TripleClapDetector stay finite after NaN/Inf bursts.
    let mut vad = SpeechBandVad::new(VadConfig::default());
    let bad_vad_frame = vec![f32::NAN; FRAME_SAMPLES_16K];
    let d1 = vad.process_frame(&bad_vad_frame);
    assert!(d1.band_dbfs.is_finite());
    let d2 = vad.process_frame(&vec![0.0_f32; FRAME_SAMPLES_16K]);
    assert!(d2.band_dbfs.is_finite());

    let mut clap = TripleClapDetector::default_16k();
    assert!(
        clap.process_subframe(&vec![f32::NAN; 160], 10_000)
            .is_none()
    );
    assert!(clap.process_subframe(&vec![0.0_f32; 160], 20_000).is_none());
}

#[tokio::test]
async fn run_bounded_mic_test_fails_cleanly_for_missing_device_without_hanging() {
    let report = symbiosis_audio::run_bounded_mic_test(
        Some("definitely-nonexistent-symbiosis-test-device-xyz"),
        500,
    )
    .await;
    assert!(!report.ok);
    assert_eq!(report.frames_captured, 0);
    assert_eq!(report.waveform_bars.len(), 16);
    assert!(report.error.is_some());
    assert!(report.message.contains("not found"));
}
