//! Adaptive speech-band Voice Activity Detection (`SpeechBandVad`):
//! - `20 ms` Direct Form II Transposed (`DF2T`) biquad bandpass filter (`300-3400 Hz`)
//! - Adaptive percentile room noise floor (`RoomFloor`)
//! - `90 ms` speech onset debounce, `200-250 ms` early pause `EndpointCandidate` for speculative STT,
//!   `350-500 ms` hangover, and `750 ms` steady-fan noise escape.

use std::collections::VecDeque;
use std::f64::consts::PI;

use serde::{Deserialize, Serialize};

use crate::Vad;
use crate::resample::{MIN_DBFS, amplitude_to_dbfs, measure_pcm_f32};

/// Direct Form II Transposed (`DF2T`) biquad IIR filter.
#[derive(Debug, Clone, Copy)]
pub struct BiquadDf2t {
    b0: f64,
    b1: f64,
    b2: f64,
    a1: f64,
    a2: f64,
    z1: f64,
    z2: f64,
}

impl BiquadDf2t {
    /// Creates a 2nd-order Butterworth high-pass filter (`Q = 1 / sqrt(2)`).
    pub fn butterworth_highpass(sample_rate: u32, cutoff_hz: f32) -> Self {
        let fs = f64::from(sample_rate.max(1));
        let fc = f64::from(cutoff_hz).clamp(1.0, fs * 0.49);
        let w0 = 2.0 * PI * fc / fs;
        let cos_w0 = w0.cos();
        let sin_w0 = w0.sin();
        let q = std::f64::consts::FRAC_1_SQRT_2;
        let alpha = sin_w0 / (2.0 * q);

        let a0 = 1.0 + alpha;
        Self {
            b0: f64::midpoint(1.0, cos_w0) / a0,
            b1: -(1.0 + cos_w0) / a0,
            b2: f64::midpoint(1.0, cos_w0) / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    /// Creates a 2nd-order Butterworth low-pass filter (`Q = 1 / sqrt(2)`).
    pub fn butterworth_lowpass(sample_rate: u32, cutoff_hz: f32) -> Self {
        let fs = f64::from(sample_rate.max(1));
        let fc = f64::from(cutoff_hz).clamp(1.0, fs * 0.49);
        let w0 = 2.0 * PI * fc / fs;
        let cos_w0 = w0.cos();
        let sin_w0 = w0.sin();
        let q = std::f64::consts::FRAC_1_SQRT_2;
        let alpha = sin_w0 / (2.0 * q);

        let a0 = 1.0 + alpha;
        Self {
            b0: ((1.0 - cos_w0) * 0.5) / a0,
            b1: (1.0 - cos_w0) / a0,
            b2: ((1.0 - cos_w0) * 0.5) / a0,
            a1: (-2.0 * cos_w0) / a0,
            a2: (1.0 - alpha) / a0,
            z1: 0.0,
            z2: 0.0,
        }
    }

    /// Processes one sample through the DF2T biquad (sanitizing non-finite inputs).
    #[inline]
    pub fn process_sample(&mut self, input: f32) -> f32 {
        let clean = if input.is_finite() { input } else { 0.0 };
        let x = f64::from(clean);
        let y = self.b0 * x + self.z1;
        let next_z1 = self.b1 * x - self.a1 * y + self.z2;
        let next_z2 = self.b2 * x - self.a2 * y;
        if y.is_finite() && next_z1.is_finite() && next_z2.is_finite() {
            self.z1 = next_z1;
            self.z2 = next_z2;
            #[allow(clippy::cast_possible_truncation)]
            {
                y as f32
            }
        } else {
            self.z1 = 0.0;
            self.z2 = 0.0;
            0.0
        }
    }

    /// Resets internal filter delay state.
    pub const fn reset(&mut self) {
        self.z1 = 0.0;
        self.z2 = 0.0;
    }
}

/// Adaptive percentile room noise floor estimator.
#[derive(Debug, Clone)]
pub struct RoomFloor {
    window: VecDeque<f32>,
    max_window: usize,
    percentile: f32,
    floor_dbfs: f32,
    min_floor_dbfs: f32,
    max_floor_dbfs: f32,
    alpha_up: f32,
    alpha_down: f32,
}

impl RoomFloor {
    /// Creates a new adaptive percentile room floor tracker.
    pub fn new(max_window: usize, percentile: f32, initial_floor_dbfs: f32) -> Self {
        let cap = max_window.max(8);
        let min_floor_dbfs = -80.0;
        let max_floor_dbfs = -12.0;
        Self {
            window: VecDeque::with_capacity(cap),
            max_window: cap,
            percentile: percentile.clamp(0.05, 0.50),
            floor_dbfs: initial_floor_dbfs.clamp(min_floor_dbfs, max_floor_dbfs),
            min_floor_dbfs,
            max_floor_dbfs,
            alpha_up: 0.03,
            alpha_down: 0.25,
        }
    }

    /// Feeds a background/non-speech frame energy in dBFS and updates the percentile floor.
    pub fn observe(&mut self, frame_dbfs: f32) -> f32 {
        if !frame_dbfs.is_finite() {
            return self.floor_dbfs;
        }
        let clamped = frame_dbfs.clamp(self.min_floor_dbfs, self.max_floor_dbfs);
        if self.window.len() >= self.max_window {
            let _ = self.window.pop_front();
        }
        self.window.push_back(clamped);

        let target = self.compute_percentile();
        if !target.is_finite() {
            return self.floor_dbfs;
        }
        let alpha = if target > self.floor_dbfs {
            self.alpha_up
        } else {
            self.alpha_down
        };
        let updated = self.floor_dbfs + (target - self.floor_dbfs) * alpha;
        if updated.is_finite() {
            self.floor_dbfs = updated.clamp(self.min_floor_dbfs, self.max_floor_dbfs);
        }
        self.floor_dbfs
    }

    /// Rapidly raises the noise floor to absorb steady stationary noise (e.g., laptop fan).
    pub fn absorb_steady_noise(&mut self, steady_dbfs: f32) -> f32 {
        if !steady_dbfs.is_finite() {
            return self.floor_dbfs;
        }
        let target = steady_dbfs.clamp(self.min_floor_dbfs, self.max_floor_dbfs);
        self.floor_dbfs = self.floor_dbfs.max(target);
        self.window.clear();
        for _ in 0..8 {
            self.window.push_back(self.floor_dbfs);
        }
        self.floor_dbfs
    }

    /// Returns the current estimated noise floor in dBFS.
    pub const fn floor_dbfs(&self) -> f32 {
        self.floor_dbfs
    }

    /// Resets the sliding energy history.
    pub fn reset(&mut self, initial_floor_dbfs: f32) {
        self.window.clear();
        self.floor_dbfs = initial_floor_dbfs.clamp(self.min_floor_dbfs, self.max_floor_dbfs);
    }

    fn compute_percentile(&self) -> f32 {
        if self.window.is_empty() {
            return self.floor_dbfs;
        }
        let mut sorted: Vec<f32> = self.window.iter().copied().collect();
        sorted.sort_by(f32::total_cmp);
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let idx = (((sorted.len() - 1) as f32) * self.percentile).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }
}

/// Configuration for [`SpeechBandVad`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VadConfig {
    /// Input audio sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Frame step duration in milliseconds (default `20`).
    pub frame_ms: u32,
    /// Speech bandpass low cutoff in Hz (default `300.0`).
    pub band_low_hz: f32,
    /// Speech bandpass high cutoff in Hz (default `3400.0`).
    pub band_high_hz: f32,
    /// Required SNR above [`RoomFloor`] in dB to classify a frame as active speech.
    pub snr_threshold_db: f32,
    /// Absolute minimum speech-band dBFS to avoid triggering on digital zero jitter.
    pub min_speech_dbfs: f32,
    /// Continuous active duration required for onset (`90 ms` default).
    pub onset_ms: u32,
    /// Early pause threshold to trigger speculative STT (`200-250 ms`, default `220 ms`).
    pub early_pause_ms: u32,
    /// Hangover duration before ending speech (`350-500 ms`, default `400 ms`).
    pub hangover_ms: u32,
    /// Duration of steady unmodulated noise before escaping back to silence (`750 ms` default).
    pub steady_noise_escape_ms: u32,
    /// Maximum dB standard deviation considered stationary fan/HVAC noise (default `1.6 dB`).
    pub steady_noise_max_std_db: f32,
    /// Initial room floor estimate in dBFS (default `-62.0`).
    pub initial_floor_dbfs: f32,
}

impl Default for VadConfig {
    fn default() -> Self {
        Self {
            sample_rate: 16_000,
            frame_ms: 20,
            band_low_hz: 300.0,
            band_high_hz: 3_400.0,
            snr_threshold_db: 9.0,
            min_speech_dbfs: -48.0,
            onset_ms: 90,
            early_pause_ms: 220,
            hangover_ms: 400,
            steady_noise_escape_ms: 750,
            steady_noise_max_std_db: 1.6,
            initial_floor_dbfs: -62.0,
        }
    }
}

/// Internal turn-detection state of [`SpeechBandVad`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VadState {
    Silence,
    OnsetCandidate,
    Speech,
    PauseHangover,
}

/// Discrete event emitted by [`SpeechBandVad`] on state transitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VadEvent {
    /// Confirmed speech onset after `onset_ms` (`90 ms`).
    SpeechStart,
    /// Early micro-pause (`200-250 ms`) indicating a candidate endpoint for speculative STT.
    EndpointCandidate { pause_ms: u32 },
    /// Speech resumed after an early pause before full hangover elapsed (retract speculative STT).
    SpeechResumed,
    /// Speech ended after full hangover (`350-500 ms`).
    SpeechEnd { speech_duration_ms: u32 },
    /// Steady stationary noise (e.g., laptop fan) persisted for `750 ms` and was absorbed into [`RoomFloor`].
    SteadyNoiseEscaped { new_floor_dbfs: f32 },
}

/// Per-frame output returned by [`SpeechBandVad::process_frame`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VadDecision {
    /// Current VAD state after processing the frame.
    pub state: VadState,
    /// Speech probability in `[0.0, 1.0]`.
    pub speech_probability: f32,
    /// Filtered `300-3400 Hz` speech-band energy in dBFS.
    pub band_dbfs: f32,
    /// Current adaptive room noise floor in dBFS.
    pub floor_dbfs: f32,
    /// Instantaneous speech-band SNR above the noise floor in dB.
    pub snr_db: f32,
    /// Optional state-transition event.
    pub event: Option<VadEvent>,
}

/// Adaptive speech-band VAD with `DF2T` `300-3400 Hz` bandpass, adaptive percentile [`RoomFloor`],
/// `90 ms` onset, `200-250 ms` early pause `EndpointCandidate`, `350-500 ms` hangover, and `750 ms`
/// steady-fan noise escape.
#[derive(Debug, Clone)]
pub struct SpeechBandVad {
    config: VadConfig,
    highpass_1: BiquadDf2t,
    highpass_2: BiquadDf2t,
    lowpass_1: BiquadDf2t,
    lowpass_2: BiquadDf2t,
    room_floor: RoomFloor,
    state: VadState,
    onset_accum_ms: u32,
    speech_accum_ms: u32,
    pause_accum_ms: u32,
    endpoint_candidate_emitted: bool,
    continuous_active_ms: u32,
    active_dbfs_history: VecDeque<f32>,
    steady_window_frames: usize,
}

impl SpeechBandVad {
    /// Creates a new `SpeechBandVad` with the provided configuration.
    pub fn new(config: VadConfig) -> Self {
        let highpass_1 = BiquadDf2t::butterworth_highpass(config.sample_rate, config.band_low_hz);
        let highpass_2 = BiquadDf2t::butterworth_highpass(config.sample_rate, config.band_low_hz);
        let lowpass_1 = BiquadDf2t::butterworth_lowpass(config.sample_rate, config.band_high_hz);
        let lowpass_2 = BiquadDf2t::butterworth_lowpass(config.sample_rate, config.band_high_hz);
        let room_floor = RoomFloor::new(150, 0.20, config.initial_floor_dbfs);
        let frame_ms = config.frame_ms.max(1);
        let steady_window_frames =
            (config.steady_noise_escape_ms.div_ceil(frame_ms) as usize).max(4);
        Self {
            config,
            highpass_1,
            highpass_2,
            lowpass_1,
            lowpass_2,
            room_floor,
            state: VadState::Silence,
            onset_accum_ms: 0,
            speech_accum_ms: 0,
            pause_accum_ms: 0,
            endpoint_candidate_emitted: false,
            continuous_active_ms: 0,
            active_dbfs_history: VecDeque::with_capacity(steady_window_frames + 4),
            steady_window_frames,
        }
    }

    /// Creates a `SpeechBandVad` with default `16 kHz` / `20 ms` settings.
    pub fn default_16k() -> Self {
        Self::new(VadConfig::default())
    }

    /// Returns the current VAD state.
    pub const fn state(&self) -> VadState {
        self.state
    }

    /// Returns a reference to the adaptive [`RoomFloor`].
    pub const fn room_floor(&self) -> &RoomFloor {
        &self.room_floor
    }

    /// Resets filter states, timers, and noise floor.
    pub fn reset(&mut self) {
        self.highpass_1.reset();
        self.highpass_2.reset();
        self.lowpass_1.reset();
        self.lowpass_2.reset();
        self.room_floor.reset(self.config.initial_floor_dbfs);
        self.state = VadState::Silence;
        self.onset_accum_ms = 0;
        self.speech_accum_ms = 0;
        self.pause_accum_ms = 0;
        self.endpoint_candidate_emitted = false;
        self.continuous_active_ms = 0;
        self.active_dbfs_history.clear();
    }

    /// Processes a single `20 ms` mono `f32` PCM frame and returns a [`VadDecision`].
    pub fn process_frame(&mut self, pcm_frame: &[f32]) -> VadDecision {
        let band_dbfs = self.filter_and_measure_dbfs(pcm_frame);
        let floor_before = self.room_floor.floor_dbfs();
        let snr_db = band_dbfs - floor_before;
        let is_active =
            snr_db >= self.config.snr_threshold_db && band_dbfs >= self.config.min_speech_dbfs;

        let frame_ms = self.config.frame_ms.max(1);
        if let Some(escaped) = self.check_steady_noise_escape(is_active, band_dbfs, frame_ms) {
            return escaped;
        }

        let event = self.advance_state_machine(is_active, band_dbfs, frame_ms);
        let floor_after = self.room_floor.floor_dbfs();
        let effective_snr = band_dbfs - floor_after;
        let prob = compute_speech_probability(
            effective_snr,
            self.config.snr_threshold_db,
            band_dbfs,
            self.config.min_speech_dbfs,
            self.state,
        );

        VadDecision {
            state: self.state,
            speech_probability: prob,
            band_dbfs,
            floor_dbfs: floor_after,
            snr_db: effective_snr,
            event,
        }
    }

    fn check_steady_noise_escape(
        &mut self,
        is_active: bool,
        band_dbfs: f32,
        frame_ms: u32,
    ) -> Option<VadDecision> {
        if !is_active {
            self.continuous_active_ms = 0;
            self.active_dbfs_history.clear();
            return None;
        }
        self.continuous_active_ms = self.continuous_active_ms.saturating_add(frame_ms);
        if self.active_dbfs_history.len() >= self.steady_window_frames {
            let _ = self.active_dbfs_history.pop_front();
        }
        self.active_dbfs_history.push_back(band_dbfs);

        if self.continuous_active_ms >= self.config.steady_noise_escape_ms
            && self.active_dbfs_history.len() >= self.steady_window_frames
        {
            let (mean_db, std_db) = mean_and_std(&self.active_dbfs_history);
            if std_db <= self.config.steady_noise_max_std_db {
                let new_floor = self.room_floor.absorb_steady_noise(mean_db + 1.5);
                self.state = VadState::Silence;
                self.onset_accum_ms = 0;
                self.speech_accum_ms = 0;
                self.pause_accum_ms = 0;
                self.endpoint_candidate_emitted = false;
                self.continuous_active_ms = 0;
                self.active_dbfs_history.clear();
                return Some(VadDecision {
                    state: self.state,
                    speech_probability: 0.02,
                    band_dbfs,
                    floor_dbfs: new_floor,
                    snr_db: band_dbfs - new_floor,
                    event: Some(VadEvent::SteadyNoiseEscaped {
                        new_floor_dbfs: new_floor,
                    }),
                });
            }
        }
        None
    }

    fn advance_state_machine(
        &mut self,
        is_active: bool,
        band_dbfs: f32,
        frame_ms: u32,
    ) -> Option<VadEvent> {
        match self.state {
            VadState::Silence => {
                if is_active {
                    self.onset_accum_ms = frame_ms;
                    if self.onset_accum_ms >= self.config.onset_ms {
                        self.state = VadState::Speech;
                        self.speech_accum_ms = self.onset_accum_ms;
                        self.pause_accum_ms = 0;
                        self.endpoint_candidate_emitted = false;
                        return Some(VadEvent::SpeechStart);
                    }
                    self.state = VadState::OnsetCandidate;
                } else {
                    let _ = self.room_floor.observe(band_dbfs);
                }
            }
            VadState::OnsetCandidate => {
                if is_active {
                    self.onset_accum_ms = self.onset_accum_ms.saturating_add(frame_ms);
                    if self.onset_accum_ms >= self.config.onset_ms {
                        self.state = VadState::Speech;
                        self.speech_accum_ms = self.onset_accum_ms;
                        self.pause_accum_ms = 0;
                        self.endpoint_candidate_emitted = false;
                        return Some(VadEvent::SpeechStart);
                    }
                } else {
                    self.state = VadState::Silence;
                    self.onset_accum_ms = 0;
                    let _ = self.room_floor.observe(band_dbfs);
                }
            }
            VadState::Speech => {
                if is_active {
                    self.speech_accum_ms = self.speech_accum_ms.saturating_add(frame_ms);
                } else {
                    self.state = VadState::PauseHangover;
                    self.pause_accum_ms = frame_ms;
                    self.endpoint_candidate_emitted = false;
                    if self.pause_accum_ms >= self.config.early_pause_ms {
                        self.endpoint_candidate_emitted = true;
                        return Some(VadEvent::EndpointCandidate {
                            pause_ms: self.pause_accum_ms,
                        });
                    }
                }
            }
            VadState::PauseHangover => {
                if is_active {
                    self.state = VadState::Speech;
                    self.speech_accum_ms = self.speech_accum_ms.saturating_add(frame_ms);
                    self.pause_accum_ms = 0;
                    if self.endpoint_candidate_emitted {
                        self.endpoint_candidate_emitted = false;
                        return Some(VadEvent::SpeechResumed);
                    }
                } else {
                    self.pause_accum_ms = self.pause_accum_ms.saturating_add(frame_ms);
                    let mut event = None;
                    if !self.endpoint_candidate_emitted
                        && self.pause_accum_ms >= self.config.early_pause_ms
                    {
                        self.endpoint_candidate_emitted = true;
                        event = Some(VadEvent::EndpointCandidate {
                            pause_ms: self.pause_accum_ms,
                        });
                    }
                    if self.pause_accum_ms >= self.config.hangover_ms {
                        let duration = self.speech_accum_ms;
                        self.state = VadState::Silence;
                        self.onset_accum_ms = 0;
                        self.speech_accum_ms = 0;
                        self.pause_accum_ms = 0;
                        self.endpoint_candidate_emitted = false;
                        let _ = self.room_floor.observe(band_dbfs);
                        return Some(VadEvent::SpeechEnd {
                            speech_duration_ms: duration,
                        });
                    }
                    return event;
                }
            }
        }
        None
    }

    fn filter_and_measure_dbfs(&mut self, pcm_frame: &[f32]) -> f32 {
        if pcm_frame.is_empty() {
            return MIN_DBFS;
        }
        let mut sum_sq = 0.0_f64;
        for &sample in pcm_frame {
            let hp1 = self.highpass_1.process_sample(sample);
            let hp2 = self.highpass_2.process_sample(hp1);
            let lp1 = self.lowpass_1.process_sample(hp2);
            let bp = self.lowpass_2.process_sample(lp1);
            sum_sq += f64::from(bp) * f64::from(bp);
        }
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let rms = (sum_sq / (pcm_frame.len() as f64)).sqrt() as f32;
        if rms <= 1e-6 {
            let raw = measure_pcm_f32(pcm_frame);
            if raw.rms <= 1e-6 {
                return MIN_DBFS;
            }
        }
        amplitude_to_dbfs(rms)
    }
}

impl Vad for SpeechBandVad {
    fn speech_probability(&mut self, pcm_frame: &[f32]) -> f32 {
        self.process_frame(pcm_frame).speech_probability
    }
}

fn mean_and_std(values: &VecDeque<f32>) -> (f32, f32) {
    if values.is_empty() {
        return (MIN_DBFS, 0.0);
    }
    let sum: f64 = values.iter().map(|&v| f64::from(v)).sum();
    #[allow(clippy::cast_precision_loss)]
    let n = values.len() as f64;
    let mean = sum / n;
    let var: f64 = values
        .iter()
        .map(|&v| {
            let d = f64::from(v) - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    #[allow(clippy::cast_possible_truncation)]
    (mean as f32, var.sqrt() as f32)
}

fn compute_speech_probability(
    snr_db: f32,
    threshold_db: f32,
    band_dbfs: f32,
    min_speech_dbfs: f32,
    state: VadState,
) -> f32 {
    if band_dbfs < min_speech_dbfs - 10.0 {
        return 0.0;
    }
    let margin = (snr_db - threshold_db) * 0.45;
    let raw = 1.0 / (1.0 + (-margin).exp());
    match state {
        VadState::Speech => raw.clamp(0.75, 1.0),
        VadState::PauseHangover => raw.clamp(0.25, 0.70),
        VadState::OnsetCandidate => raw.clamp(0.35, 0.80),
        VadState::Silence => raw.min(0.45),
    }
}
