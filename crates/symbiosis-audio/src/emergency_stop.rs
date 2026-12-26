//! Out-of-band acoustic triple-clap emergency stop detector (`TripleClapDetector`).
//!
//! Runs directly on raw `10 ms` sub-frames ahead of VAD and STT queues so three sharp hand
//! claps within a bounded window immediately fire an [`EmergencyStopEvent`] while remaining
//! immune to normal conversational speech.

use serde::{Deserialize, Serialize};

use crate::resample::amplitude_to_dbfs;

/// Emergency stop event fired when 3 validated sharp claps occur within the bounded window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmergencyStopEvent {
    /// Timestamp (in microseconds) of the 3rd clap that triggered the stop.
    pub triggered_at_us: u64,
    /// Timestamps (in microseconds) of the 3 detected claps.
    pub clap_timestamps_us: [u64; 3],
    /// Peak amplitude across the triple-clap burst in dBFS.
    pub peak_dbfs: f32,
    /// Detection confidence score in `[0.0, 1.0]`.
    pub confidence: f32,
}

/// Configuration for [`TripleClapDetector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TripleClapConfig {
    /// Input audio sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Analysis sub-frame duration in milliseconds (default `10 ms`).
    pub subframe_ms: u32,
    /// Minimum peak amplitude `[0.0, 1.0]` for a clap impulse (default `0.22`).
    pub min_peak: f32,
    /// Minimum crest factor (`peak / rms`) separating sharp impulses from smooth speech (default `2.2`).
    pub min_crest_factor: f32,
    /// Minimum high-pass-to-fullband RMS ratio separating broadband claps from voiced vowels (default `0.60`).
    pub min_hf_ratio: f32,
    /// Minimum energy jump ratio above adaptive local background RMS (default `3.8`).
    pub min_impulse_ratio: f32,
    /// Maximum impulse decay duration in ms; sustained speech stays elevated longer (default `50 ms`).
    pub max_impulse_duration_ms: u32,
    /// Refractory period after a clap to ignore room echo/ringing (default `80 ms`).
    pub min_inter_clap_ms: u32,
    /// Maximum gap between consecutive claps (default `500 ms`).
    pub max_inter_clap_ms: u32,
    /// Maximum total span from clap 1 to clap 3 (default `1200 ms`).
    pub max_total_window_ms: u32,
    /// Cooldown after emitting an [`EmergencyStopEvent`] (default `1500 ms`).
    pub cooldown_ms: u32,
}

impl Default for TripleClapConfig {
    fn default() -> Self {
        Self {
            sample_rate: 16_000,
            subframe_ms: 10,
            min_peak: 0.22,
            min_crest_factor: 2.2,
            min_hf_ratio: 0.60,
            min_impulse_ratio: 3.8,
            max_impulse_duration_ms: 50,
            min_inter_clap_ms: 80,
            max_inter_clap_ms: 500,
            max_total_window_ms: 1_200,
            cooldown_ms: 1_500,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingImpulse {
    start_us: u64,
    peak: f32,
    peak_rms: f32,
    elapsed_ms: u32,
    hf_ratio: f32,
    crest: f32,
}

/// Out-of-band `10 ms` impulsive transient detector for emergency triple-clap stop.
#[derive(Debug, Clone)]
pub struct TripleClapDetector {
    config: TripleClapConfig,
    prev_sample: f32,
    background_rms: f32,
    pending: Option<PendingImpulse>,
    clap_timestamps_us: Vec<u64>,
    clap_peaks: Vec<f32>,
    last_trigger_us: Option<u64>,
    total_claps_detected: u64,
}

impl TripleClapDetector {
    /// Creates a new detector with the supplied [`TripleClapConfig`].
    pub fn new(config: TripleClapConfig) -> Self {
        Self {
            config,
            prev_sample: 0.0,
            background_rms: 0.005,
            pending: None,
            clap_timestamps_us: Vec::with_capacity(3),
            clap_peaks: Vec::with_capacity(3),
            last_trigger_us: None,
            total_claps_detected: 0,
        }
    }

    /// Creates a detector with default `16 kHz` / `10 ms` settings.
    pub fn default_16k() -> Self {
        Self::new(TripleClapConfig::default())
    }

    /// Resets transient history, clap counters, and cooldown state.
    pub fn reset(&mut self) {
        self.prev_sample = 0.0;
        self.background_rms = 0.005;
        self.pending = None;
        self.clap_timestamps_us.clear();
        self.clap_peaks.clear();
        self.last_trigger_us = None;
        self.total_claps_detected = 0;
    }

    /// Returns total individually validated claps observed since creation/reset.
    pub const fn total_claps_detected(&self) -> u64 {
        self.total_claps_detected
    }

    /// Processes a `20 ms` frame by splitting it into `10 ms` sub-frames and advancing timestamps
    /// automatically.
    pub fn process_frame_20ms(
        &mut self,
        pcm_20ms: &[f32],
        frame_timestamp_us: u64,
    ) -> Option<EmergencyStopEvent> {
        let sub_len = ((u64::from(self.config.sample_rate) * u64::from(self.config.subframe_ms))
            / 1000) as usize;
        if sub_len == 0 || pcm_20ms.is_empty() {
            return None;
        }
        let sub_us = u64::from(self.config.subframe_ms) * 1000;
        let mut offset_us = 0_u64;
        for chunk in pcm_20ms.chunks(sub_len) {
            if let Some(ev) = self.process_subframe(chunk, frame_timestamp_us + offset_us) {
                return Some(ev);
            }
            offset_us = offset_us.saturating_add(sub_us);
        }
        None
    }

    /// Processes a single raw `10 ms` mono `f32` sub-frame ahead of VAD/STT queues.
    pub fn process_subframe(
        &mut self,
        subframe: &[f32],
        timestamp_us: u64,
    ) -> Option<EmergencyStopEvent> {
        if subframe.is_empty() {
            return None;
        }

        // Compute raw peak, raw RMS, and 1st-order high-pass transient RMS (sanitizing NaN/Inf).
        let mut peak = 0.0_f32;
        let mut sum_sq = 0.0_f64;
        let mut hp_sum_sq = 0.0_f64;
        for &raw_sample in subframe {
            let sample = if raw_sample.is_finite() {
                raw_sample.clamp(-1.0, 1.0)
            } else {
                0.0
            };
            let abs = sample.abs();
            if abs > peak {
                peak = abs;
            }
            sum_sq += f64::from(sample) * f64::from(sample);
            let hp = sample - 0.92 * self.prev_sample;
            self.prev_sample = sample;
            hp_sum_sq += f64::from(hp) * f64::from(hp);
        }

        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let rms = (sum_sq / (subframe.len() as f64)).sqrt() as f32;
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        let hp_rms = (hp_sum_sq / (subframe.len() as f64)).sqrt() as f32;

        let crest = peak / rms.max(1e-6);
        let hf_ratio = hp_rms / rms.max(1e-6);
        let impulse_ratio = rms / self.background_rms.max(1e-4);

        let sub_ms = self.config.subframe_ms.max(1);
        let mut confirmed: Option<PendingImpulse> = None;

        if let Some(mut pending) = self.pending {
            pending.elapsed_ms = pending.elapsed_ms.saturating_add(sub_ms);
            if peak > pending.peak {
                pending.peak = peak;
            }
            if rms > pending.peak_rms {
                pending.peak_rms = rms;
            }

            if rms < pending.peak_rms * 0.38 {
                // Sharp decay completed within the impulse window -> genuine percussive clap!
                confirmed = Some(pending);
                self.pending = None;
            } else if pending.elapsed_ms > self.config.max_impulse_duration_ms {
                // Sustained energy -> normal speech syllable / shout / continuous noise: reject!
                self.pending = None;
                // Adapt background slightly toward sustained energy to prevent false triggers.
                self.background_rms = 0.85 * self.background_rms + 0.15 * rms;
            } else {
                self.pending = Some(pending);
            }
        } else {
            let is_sharp_transient = peak >= self.config.min_peak
                && crest >= self.config.min_crest_factor
                && hf_ratio >= self.config.min_hf_ratio
                && impulse_ratio >= self.config.min_impulse_ratio;

            if is_sharp_transient {
                self.pending = Some(PendingImpulse {
                    start_us: timestamp_us,
                    peak,
                    peak_rms: rms,
                    elapsed_ms: sub_ms,
                    hf_ratio,
                    crest,
                });
            } else {
                // Smoothly track local background noise floor during non-impulsive frames.
                let alpha = if rms > self.background_rms {
                    0.08
                } else {
                    0.03
                };
                self.background_rms =
                    (self.background_rms + (rms - self.background_rms) * alpha).clamp(1e-4, 0.25);
            }
        }

        let impulse = confirmed?;
        self.register_confirmed_clap(impulse)
    }

    fn register_confirmed_clap(&mut self, impulse: PendingImpulse) -> Option<EmergencyStopEvent> {
        let ts_us = impulse.start_us;
        let cooldown_us = u64::from(self.config.cooldown_ms) * 1000;
        if let Some(last_trig) = self.last_trigger_us
            && ts_us.saturating_sub(last_trig) < cooldown_us
        {
            return None;
        }

        let min_gap_us = u64::from(self.config.min_inter_clap_ms) * 1000;
        let max_gap_us = u64::from(self.config.max_inter_clap_ms) * 1000;
        let max_win_us = u64::from(self.config.max_total_window_ms) * 1000;

        if let Some(&prev_ts) = self.clap_timestamps_us.last() {
            let delta = ts_us.saturating_sub(prev_ts);
            if delta < min_gap_us {
                // Ignore room-reverb double bounce within refractory dead time.
                return None;
            }
            if delta > max_gap_us {
                self.clap_timestamps_us.clear();
                self.clap_peaks.clear();
            }
        }

        self.total_claps_detected = self.total_claps_detected.saturating_add(1);
        self.clap_timestamps_us.push(ts_us);
        self.clap_peaks.push(impulse.peak);

        // Evict stale claps outside the bounded total window.
        while self.clap_timestamps_us.len() > 1 {
            let oldest = self.clap_timestamps_us[0];
            if ts_us.saturating_sub(oldest) > max_win_us {
                let _ = self.clap_timestamps_us.remove(0);
                let _ = self.clap_peaks.remove(0);
            } else {
                break;
            }
        }

        if self.clap_timestamps_us.len() >= 3 {
            let n = self.clap_timestamps_us.len();
            let t0 = self.clap_timestamps_us[n - 3];
            let t1 = self.clap_timestamps_us[n - 2];
            let t2 = self.clap_timestamps_us[n - 1];
            if t2.saturating_sub(t0) <= max_win_us {
                let max_peak = self.clap_peaks.iter().copied().fold(0.0_f32, f32::max);
                let confidence = ((impulse.crest / 4.0).min(1.0) * 0.5
                    + (impulse.hf_ratio / 1.2).min(1.0) * 0.5)
                    .clamp(0.5, 1.0);
                self.clap_timestamps_us.clear();
                self.clap_peaks.clear();
                self.last_trigger_us = Some(t2);
                return Some(EmergencyStopEvent {
                    triggered_at_us: t2,
                    clap_timestamps_us: [t0, t1, t2],
                    peak_dbfs: amplitude_to_dbfs(max_peak),
                    confidence,
                });
            }
        }

        None
    }
}
