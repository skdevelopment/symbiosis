//! Pure-Rust Partitioned Block Frequency-Domain Adaptive Filter (`PbfdafAec`) Acoustic Echo
//! Canceller with:
//! - Overlap-save radix-2 FFT partitioned block NLMS (`B = 64`, `N = 128`, `M = 24` default)
//! - Ochiai two-path (foreground + background shadow filter) double-talk detector
//! - Playback reference delay ring for acoustic loop latency compensation
//! - Headphone auto-bypass mode
//! - Frequency-domain residual echo suppression (disabled during double-talk barge-in).

use std::collections::VecDeque;
use std::f32::consts::PI;

use serde::{Deserialize, Serialize};

use crate::EchoCanceller;

/// Lightweight complex float (`f32`) for pure-Rust radix-2 FFT / PBFDAF math.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct C32 {
    re: f32,
    im: f32,
}

impl C32 {
    const ZERO: Self = Self { re: 0.0, im: 0.0 };

    #[inline]
    const fn new(re: f32, im: f32) -> Self {
        Self { re, im }
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            re: self.re + rhs.re,
            im: self.im + rhs.im,
        }
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            re: self.re - rhs.re,
            im: self.im - rhs.im,
        }
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self {
            re: self.re * rhs.re - self.im * rhs.im,
            im: self.re * rhs.im + self.im * rhs.re,
        }
    }

    #[inline]
    fn conj(self) -> Self {
        Self {
            re: self.re,
            im: -self.im,
        }
    }

    #[inline]
    fn norm_sq(self) -> f32 {
        self.re * self.re + self.im * self.im
    }

    #[inline]
    fn scale(self, s: f32) -> Self {
        Self {
            re: self.re * s,
            im: self.im * s,
        }
    }
}

/// Pure-Rust in-place iterative radix-2 Cooley-Tukey FFT/IFFT (`len` must be a power of 2).
fn fft_in_place(buf: &mut [C32], inverse: bool) {
    let size = buf.len();
    debug_assert!(size.is_power_of_two());
    if size <= 1 {
        return;
    }

    // Bit-reversal permutation.
    let mut rev = 0usize;
    for idx in 1..size {
        let mut bit = size >> 1;
        while rev & bit != 0 {
            rev ^= bit;
            bit >>= 1;
        }
        rev ^= bit;
        if idx < rev {
            buf.swap(idx, rev);
        }
    }

    let sign = if inverse { 1.0_f32 } else { -1.0_f32 };
    let mut len = 2usize;
    while len <= size {
        #[allow(clippy::cast_precision_loss)]
        let angle = sign * 2.0 * PI / (len as f32);
        let wlen = C32::new(angle.cos(), angle.sin());
        let half = len / 2;
        for start in (0..size).step_by(len) {
            let mut twiddle = C32::new(1.0, 0.0);
            for offset in 0..half {
                let even = buf[start + offset];
                let odd = buf[start + offset + half].mul(twiddle);
                buf[start + offset] = even.add(odd);
                buf[start + offset + half] = even.sub(odd);
                twiddle = twiddle.mul(wlen);
            }
        }
        len <<= 1;
    }

    if inverse {
        #[allow(clippy::cast_precision_loss)]
        let inv_size = 1.0_f32 / (size as f32);
        for sample in buf.iter_mut() {
            *sample = sample.scale(inv_size);
        }
    }
}

/// Playback reference delay ring compensating for fixed speaker-to-mic loop latency.
#[derive(Debug, Clone)]
pub struct PlaybackDelayRing {
    delay_samples: usize,
    buf: VecDeque<f32>,
}

impl PlaybackDelayRing {
    /// Creates a delay ring with `delay_samples` samples of playback alignment delay.
    pub fn new(delay_samples: usize) -> Self {
        let mut buf = VecDeque::with_capacity(delay_samples + 1);
        buf.resize(delay_samples, 0.0);
        Self { delay_samples, buf }
    }

    /// Pushes a playback reference slice and returns the delayed slice of identical length.
    pub fn process(&mut self, playback_ref: &[f32]) -> Vec<f32> {
        if self.delay_samples == 0 {
            return playback_ref.to_vec();
        }
        let mut out = Vec::with_capacity(playback_ref.len());
        for &sample in playback_ref {
            self.buf.push_back(sample);
            out.push(self.buf.pop_front().unwrap_or(0.0));
        }
        out
    }

    /// Updates the configured delay length and resets the ring to silence.
    pub fn set_delay_samples(&mut self, delay_samples: usize) {
        self.delay_samples = delay_samples;
        self.buf.clear();
        self.buf.resize(delay_samples, 0.0);
    }

    /// Returns the configured delay in samples.
    pub const fn delay_samples(&self) -> usize {
        self.delay_samples
    }

    /// Clears buffered samples back to zeros.
    pub fn reset(&mut self) {
        self.buf.clear();
        self.buf.resize(self.delay_samples, 0.0);
    }
}

/// Configuration for [`PbfdafAec`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AecConfig {
    /// Sample rate in Hz (default `16_000`).
    pub sample_rate: u32,
    /// Block size `B` (power of 2; default `64` -> `128`-pt FFT and exact `5` blocks per `20 ms` at `16 kHz`).
    pub block_size: usize,
    /// Number of frequency-domain filter partitions `M` (default `24` -> `96 ms` tail at `16 kHz`).
    pub partitions: usize,
    /// Fixed playback reference loop delay in samples (default `0`).
    pub playback_delay_samples: usize,
    /// NLMS step size `mu` in `(0.0, 1.0]` (default `0.55`).
    pub step_size: f32,
    /// Spectral power regularization floor (default `1e-4`).
    pub regularization: f32,
    /// Headphone auto-bypass mode (passes mic straight through untouched).
    pub headphone_bypass: bool,
    /// Enables post-filter echo residual suppression during single-talk far-end periods.
    pub residual_suppression: bool,
    /// Residual suppression floor gain in `[0.02, 1.0]` (default `0.10`).
    pub residual_floor_gain: f32,
}

impl Default for AecConfig {
    fn default() -> Self {
        Self {
            sample_rate: 16_000,
            block_size: 64,
            // 48 partitions x 4 ms = 192 ms adaptive tail covering PipeWire/USB speaker-to-mic loop + room reverb.
            partitions: 48,
            playback_delay_samples: 0,
            step_size: 0.55,
            regularization: 1e-4,
            headphone_bypass: false,
            residual_suppression: true,
            // -30 dB residual echo floor during far-end single-talk so speaker bleed never false-triggers barge-in.
            residual_floor_gain: 0.03,
        }
    }
}

/// Real-time diagnostics emitted by [`PbfdafAec`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AecTelemetry {
    /// Estimated Echo Return Loss Enhancement (`10 * log10(E_mic / E_err)`) in dB.
    pub erle_db: f32,
    /// Whether near-end double-talk (user barge-in over speaker playback) is currently active.
    pub double_talk_detected: bool,
    /// Whether far-end speaker playback is active.
    pub far_end_active: bool,
    /// Whether headphone auto-bypass is currently active.
    pub headphone_bypass: bool,
    /// Number of foreground weight transfers from the Ochiai shadow filter.
    pub shadow_transfers: u64,
}

/// Pure-Rust Partitioned Block Frequency-Domain Adaptive Filter (`PBFDAF`) acoustic echo canceller
/// with Ochiai two-path double-talk protection, playback delay ring, headphone auto-bypass, and
/// echo-residual suppression.
#[derive(Debug, Clone)]
pub struct PbfdafAec {
    config: AecConfig,
    block_size: usize,
    fft_size: usize,
    partitions: usize,
    delay_ring: PlaybackDelayRing,
    far_prev: Vec<f32>,
    /// Ring of `M` most recent far-end spectra (`X_hist[0]` is newest).
    x_hist: Vec<Vec<C32>>,
    /// Foreground (main) partition filter weights.
    w_fg: Vec<Vec<C32>>,
    /// Background (shadow) partition filter weights.
    w_bg: Vec<Vec<C32>>,
    /// Smoothed total partition power spectral density per FFT bin.
    power_psd: Vec<f32>,
    /// Staging queues for arbitrary frame sizes (`20 ms` = `320` or `480` samples).
    mic_fifo: VecDeque<f32>,
    far_fifo: VecDeque<f32>,
    out_fifo: VecDeque<f32>,
    /// Smoothed telemetry energies.
    smooth_mic_energy: f32,
    smooth_err_energy: f32,
    smooth_fg_energy: f32,
    smooth_bg_energy: f32,
    double_talk_detected: bool,
    far_end_active: bool,
    far_end_hangover_blocks: usize,
    double_talk_streak: usize,
    double_talk_hangover_blocks: usize,
    shadow_transfers: u64,
}

impl PbfdafAec {
    /// Creates a new `PbfdafAec` instance with the given [`AecConfig`].
    pub fn new(mut config: AecConfig) -> Self {
        config.step_size = if config.step_size.is_finite() {
            config.step_size.clamp(1e-4, 0.95)
        } else {
            0.55
        };
        config.regularization = if config.regularization.is_finite() {
            config.regularization.clamp(1e-7, 1.0)
        } else {
            1e-4
        };
        let block_size = config.block_size.max(16).next_power_of_two();
        let fft_size = block_size * 2;
        let partitions = config.partitions.max(1);
        let delay_ring = PlaybackDelayRing::new(config.playback_delay_samples);

        Self {
            config,
            block_size,
            fft_size,
            partitions,
            delay_ring,
            far_prev: vec![0.0; block_size],
            x_hist: vec![vec![C32::ZERO; fft_size]; partitions],
            w_fg: vec![vec![C32::ZERO; fft_size]; partitions],
            w_bg: vec![vec![C32::ZERO; fft_size]; partitions],
            power_psd: vec![1e-4; fft_size],
            mic_fifo: VecDeque::with_capacity(block_size * 8),
            far_fifo: VecDeque::with_capacity(block_size * 8),
            out_fifo: VecDeque::with_capacity(block_size * 8),
            smooth_mic_energy: 1e-6,
            smooth_err_energy: 1e-6,
            smooth_fg_energy: 1e-6,
            smooth_bg_energy: 1e-6,
            double_talk_detected: false,
            far_end_active: false,
            far_end_hangover_blocks: 0,
            double_talk_streak: 0,
            double_talk_hangover_blocks: 0,
            shadow_transfers: 0,
        }
    }

    /// Creates a default `16 kHz` `PbfdafAec`.
    pub fn default_16k() -> Self {
        Self::new(AecConfig::default())
    }

    /// Enables or disables headphone auto-bypass mode (e.g., from an `AudioRouteEvent`).
    pub const fn set_headphone_bypass(&mut self, enabled: bool) {
        self.config.headphone_bypass = enabled;
    }

    /// Returns `true` if headphone auto-bypass is enabled.
    pub const fn headphone_bypass(&self) -> bool {
        self.config.headphone_bypass
    }

    /// Adjusts the playback reference loop delay ring in samples.
    pub fn set_playback_delay_samples(&mut self, delay_samples: usize) {
        self.config.playback_delay_samples = delay_samples;
        self.delay_ring.set_delay_samples(delay_samples);
    }

    /// Returns current AEC telemetry (ERLE, double-talk flag, shadow filter transfers).
    pub fn telemetry(&self) -> AecTelemetry {
        let ratio = (self.smooth_mic_energy / self.smooth_err_energy.max(1e-9)).max(1e-6);
        let erle_db = (10.0 * ratio.log10()).clamp(-20.0, 60.0);
        AecTelemetry {
            erle_db,
            double_talk_detected: self.double_talk_detected,
            far_end_active: self.far_end_active,
            headphone_bypass: self.config.headphone_bypass,
            shadow_transfers: self.shadow_transfers,
        }
    }

    /// Resets adaptive weights, history spectra, delay ring, and staging FIFOs.
    pub fn reset(&mut self) {
        self.delay_ring.reset();
        self.far_prev.fill(0.0);
        for slot in &mut self.x_hist {
            slot.fill(C32::ZERO);
        }
        for slot in &mut self.w_fg {
            slot.fill(C32::ZERO);
        }
        for slot in &mut self.w_bg {
            slot.fill(C32::ZERO);
        }
        self.power_psd.fill(self.config.regularization.max(1e-6));
        self.mic_fifo.clear();
        self.far_fifo.clear();
        self.out_fifo.clear();
        self.smooth_mic_energy = 1e-6;
        self.smooth_err_energy = 1e-6;
        self.smooth_fg_energy = 1e-6;
        self.smooth_bg_energy = 1e-6;
        self.double_talk_detected = false;
        self.far_end_active = false;
        self.far_end_hangover_blocks = 0;
        self.double_talk_streak = 0;
        self.double_talk_hangover_blocks = 0;
        self.shadow_transfers = 0;
    }

    /// Processes a single exact `block_size` block of microphone and aligned far-end samples.
    fn process_block(&mut self, mic_block: &[f32], far_block: &[f32]) -> Vec<f32> {
        let b = self.block_size;
        let n = self.fft_size;

        // 1. Shift far-end partition history and FFT the overlap-save block [far_prev | far_curr].
        self.x_hist.rotate_right(1);
        for i in 0..b {
            self.x_hist[0][i] = C32::new(self.far_prev[i], 0.0);
            self.x_hist[0][b + i] = C32::new(far_block[i], 0.0);
        }
        self.far_prev.copy_from_slice(far_block);
        fft_in_place(&mut self.x_hist[0], false);

        // 2. Compute foreground & shadow echo estimates in frequency domain.
        let (fg_echo_spec, shadow_echo_spec) = self.compute_echo_spectra();
        let mut fg_echo_time = fg_echo_spec.clone();
        let mut shadow_echo_time = shadow_echo_spec;
        fft_in_place(&mut fg_echo_time, true);
        fft_in_place(&mut shadow_echo_time, true);

        let mut fg_err = vec![0.0_f32; b];
        let mut shadow_err = vec![0.0_f32; b];
        let mut mic_energy = 0.0_f32;
        let mut far_energy = 0.0_f32;
        let mut fg_energy = 0.0_f32;
        let mut shadow_energy = 0.0_f32;

        for i in 0..b {
            let mic_sample = mic_block[i];
            let far_sample = far_block[i];
            let err_main = mic_sample - fg_echo_time[b + i].re;
            let err_shadow = mic_sample - shadow_echo_time[b + i].re;
            fg_err[i] = err_main;
            shadow_err[i] = err_shadow;
            mic_energy += mic_sample * mic_sample;
            far_energy += far_sample * far_sample;
            fg_energy += err_main * err_main;
            shadow_energy += err_shadow * err_shadow;
        }

        #[allow(clippy::cast_precision_loss)]
        let inv_b = 1.0_f32 / (b as f32);
        let far_rms = (far_energy * inv_b).sqrt();
        self.far_end_active = far_rms > 1e-3;
        if self.far_end_active {
            // 45 blocks x 4 ms = 180 ms acoustic reverb hangover after speaker audio finishes.
            self.far_end_hangover_blocks = 45;
        } else if self.far_end_hangover_blocks > 0 {
            self.far_end_hangover_blocks -= 1;
        }
        let far_or_tail_active = self.far_end_active || self.far_end_hangover_blocks > 0;

        // 3. Update power spectral density across all partitions.
        self.update_power_psd();

        // 4. Ochiai two-path double-talk detection & shadow weight transfer.
        let echo_est_energy: f32 = (0..b).map(|i| fg_echo_time[b + i].re.powi(2)).sum();
        self.update_two_path_control(
            mic_energy,
            far_energy,
            echo_est_energy,
            fg_energy,
            shadow_energy,
            &mut fg_err,
            &shadow_err,
        );

        // 5. Adapt background filter W_bg using gradient-constrained PBFDAF NLMS.
        if self.far_end_active {
            self.adapt_shadow_weights(&shadow_err, n);
        }

        // 6. Optional echo-residual suppression (ONLY during far-end speech/reverb tail without
        //    near-end double-talk; when assistant is silent, mic passes straight through unclipped!).
        let mut out = if far_or_tail_active {
            fg_err
        } else {
            // Assistant is silent and reverb tail expired -> preserve 100% raw mic audio untouched!
            mic_block.to_vec()
        };
        if self.config.residual_suppression && far_or_tail_active && !self.double_talk_detected {
            self.apply_residual_suppression(&mut out, &fg_echo_spec, far_energy);
        }

        let final_err_energy: f32 = out.iter().map(|&s| s * s).sum();
        if self.far_end_active && !self.double_talk_detected {
            self.smooth_mic_energy = 0.85 * self.smooth_mic_energy + 0.15 * mic_energy.max(1e-9);
            self.smooth_err_energy =
                0.85 * self.smooth_err_energy + 0.15 * final_err_energy.max(1e-9);
        }

        for sample in &mut out {
            *sample = if sample.is_finite() {
                sample.clamp(-1.0, 1.0)
            } else {
                0.0
            };
        }
        out
    }

    fn compute_echo_spectra(&self) -> (Vec<C32>, Vec<C32>) {
        let n = self.fft_size;
        let mut fg_echo_spec = vec![C32::ZERO; n];
        let mut shadow_echo_spec = vec![C32::ZERO; n];
        for part in 0..self.partitions {
            let far_spec = &self.x_hist[part];
            let fg_weights = &self.w_fg[part];
            let shadow_weights = &self.w_bg[part];
            for bin in 0..n {
                fg_echo_spec[bin] = fg_echo_spec[bin].add(fg_weights[bin].mul(far_spec[bin]));
                shadow_echo_spec[bin] =
                    shadow_echo_spec[bin].add(shadow_weights[bin].mul(far_spec[bin]));
            }
        }
        (fg_echo_spec, shadow_echo_spec)
    }

    fn update_power_psd(&mut self) {
        let psd_alpha = 0.70_f32;
        for (bin, psd_slot) in self.power_psd.iter_mut().enumerate() {
            let total_bin_power: f32 = self
                .x_hist
                .iter()
                .take(self.partitions)
                .map(|part_spec| part_spec[bin].norm_sq())
                .sum();
            *psd_slot = psd_alpha * *psd_slot + (1.0 - psd_alpha) * total_bin_power;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_two_path_control(
        &mut self,
        mic_energy: f32,
        far_energy: f32,
        echo_est_energy: f32,
        fg_energy: f32,
        shadow_energy: f32,
        fg_err: &mut [f32],
        shadow_err: &[f32],
    ) {
        self.smooth_fg_energy = 0.75 * self.smooth_fg_energy + 0.25 * fg_energy;
        self.smooth_bg_energy = 0.75 * self.smooth_bg_energy + 0.25 * shadow_energy;

        #[allow(clippy::cast_precision_loss)]
        let inv_b = 1.0_f32 / (self.block_size as f32);
        let fg_rms = (fg_energy * inv_b).sqrt();
        let far_or_tail = self.far_end_active || self.far_end_hangover_blocks > 0;

        // Genuine human barge-in during playback:
        // - Only trust linear double-talk detection AFTER the filter has achieved real
        //   cancellation (`erle_db >= 6.0` and `shadow_transfers >= 3`), preventing unconverged
        //   filters (e.g. separate USB DAC/mic clocks or >192 ms room+buffer lag) from falsely
        //   marking speaker echo as double-talk and disabling residual suppression!
        // - When unconverged: require genuinely loud near-field human speech (`fg_rms > 0.14`
        //   and `mic_energy > 2.4 * far_energy + 0.03`) to break through.
        let erle_ratio = (self.smooth_mic_energy / self.smooth_err_energy.max(1e-9)).max(1e-6);
        let current_erle_db = 10.0 * erle_ratio.log10();
        let converged_barge_in = self.shadow_transfers >= 3
            && current_erle_db >= 6.0
            && fg_rms > 0.04
            && (fg_energy > echo_est_energy * 0.80 + 1e-4)
            && (shadow_energy > 0.48 * mic_energy);
        let loud_unconverged_barge_in = fg_rms > 0.14 && mic_energy > far_energy * 2.4 + 0.03;
        let near_end_suspected = far_or_tail && (converged_barge_in || loud_unconverged_barge_in);

        if self.far_end_active {
            if self.smooth_bg_energy < 0.90 * self.smooth_fg_energy
                && self.smooth_bg_energy < 0.92 * mic_energy.max(self.smooth_mic_energy)
            {
                for part in 0..self.partitions {
                    self.w_fg[part].copy_from_slice(&self.w_bg[part]);
                }
                self.shadow_transfers = self.shadow_transfers.saturating_add(1);
                fg_err.copy_from_slice(shadow_err);
            } else if shadow_energy > 1.8 * fg_energy + 1e-4 {
                for part in 0..self.partitions {
                    self.w_bg[part].copy_from_slice(&self.w_fg[part]);
                }
            }
        }

        if near_end_suspected {
            self.double_talk_streak = self.double_talk_streak.saturating_add(1);
            if self.double_talk_streak >= 2 {
                // Hold barge-in open for 140 ms (35 x 4 ms blocks) so user words aren't chopped.
                self.double_talk_hangover_blocks = 35;
                self.double_talk_detected = true;
            }
        } else {
            self.double_talk_streak = 0;
            if self.double_talk_hangover_blocks > 0 {
                self.double_talk_hangover_blocks -= 1;
                self.double_talk_detected = far_or_tail;
            } else {
                self.double_talk_detected = false;
            }
        }
    }

    fn adapt_shadow_weights(&mut self, shadow_err: &[f32], n: usize) {
        let b = self.block_size;
        let mut shadow_err_spec = vec![C32::ZERO; n];
        for i in 0..b {
            shadow_err_spec[b + i] = C32::new(shadow_err[i], 0.0);
        }
        fft_in_place(&mut shadow_err_spec, false);

        let base_mu = if self.config.step_size.is_finite() {
            self.config.step_size.clamp(1e-4, 0.95)
        } else {
            0.55
        };
        let mu = if self.double_talk_detected {
            base_mu * 0.10
        } else {
            base_mu
        };
        let delta = self.config.regularization.max(1e-7);

        let mut grad = vec![C32::ZERO; n];
        let mut diverged = false;
        for part in 0..self.partitions {
            let far_spec = &self.x_hist[part];
            for bin in 0..n {
                let denom = (self.power_psd[bin] + delta).max(1e-7);
                grad[bin] = shadow_err_spec[bin]
                    .mul(far_spec[bin].conj())
                    .scale(mu / denom);
            }
            fft_in_place(&mut grad, true);
            for slot in &mut grad[b..n] {
                *slot = C32::ZERO;
            }
            fft_in_place(&mut grad, false);

            let shadow_weights = &mut self.w_bg[part];
            for bin in 0..n {
                let updated = shadow_weights[bin].add(grad[bin]);
                if !updated.re.is_finite() || !updated.im.is_finite() || updated.norm_sq() > 1e6 {
                    diverged = true;
                    break;
                }
                shadow_weights[bin] = updated;
            }
            if diverged {
                break;
            }
        }
        if diverged {
            // Auto-reset diverging background weights so the filter never poisons itself.
            for slot in &mut self.w_bg {
                slot.fill(C32::ZERO);
            }
        }
    }

    fn apply_residual_suppression(&self, out: &mut [f32], fg_echo_spec: &[C32], far_energy: f32) {
        let b = self.block_size;
        let n = self.fft_size;
        let mut err_spec = vec![C32::ZERO; n];
        for i in 0..b {
            err_spec[b + i] = C32::new(out[i], 0.0);
        }
        fft_in_place(&mut err_spec, false);

        let floor = self.config.residual_floor_gain.clamp(0.01, 1.0);
        // Before the adaptive filter converges (first ~100ms of a new session or reverb tail),
        // also account for recent far-end spectral PSD so initial speaker syllables never leak
        // into cloud server VAD and trigger false START_OF_ACTIVITY_INTERRUPTS!
        let warmup_coupling = if self.shadow_transfers < 4 || far_energy > 1e-5 {
            0.35_f32
        } else {
            0.15_f32
        };
        let mut filtered = vec![C32::ZERO; n];
        for bin in 0..n {
            let err_pow = err_spec[bin].norm_sq();
            let echo_pow = fg_echo_spec[bin].norm_sq();
            let psd_leak = warmup_coupling * self.power_psd[bin];
            let echo_leak = (0.45 * echo_pow).max(psd_leak);
            let gain = if err_pow <= 1e-10 {
                floor
            } else {
                ((err_pow - echo_leak).max(0.0) / err_pow).clamp(floor, 1.0)
            };
            filtered[bin] = err_spec[bin].scale(gain);
        }
        fft_in_place(&mut filtered, true);
        for i in 0..b {
            out[i] = filtered[b + i].re;
        }
    }
}

impl EchoCanceller for PbfdafAec {
    fn process_frame(&mut self, mic_pcm: &[f32], speaker_ref: &[f32]) -> Vec<f32> {
        if mic_pcm.is_empty() {
            return Vec::new();
        }
        // Sanitize all incoming samples so NaN/Inf can never poison filter state.
        let clean_mic: Vec<f32> = mic_pcm
            .iter()
            .map(|&s| {
                if s.is_finite() {
                    s.clamp(-1.0, 1.0)
                } else {
                    0.0
                }
            })
            .collect();

        // Align speaker reference length to mic_pcm (zero-pad if shorter) and sanitize.
        let mut aligned_ref = Vec::with_capacity(clean_mic.len());
        let copy_len = speaker_ref.len().min(clean_mic.len());
        for &s in &speaker_ref[..copy_len] {
            aligned_ref.push(if s.is_finite() {
                s.clamp(-1.0, 1.0)
            } else {
                0.0
            });
        }
        aligned_ref.resize(clean_mic.len(), 0.0);

        if self.config.headphone_bypass {
            // Keep delay ring length-aligned so disabling bypass later starts cleanly.
            let _ = self.delay_ring.process(&aligned_ref);
            self.double_talk_detected = false;
            return clean_mic;
        }

        let delayed_ref = self.delay_ring.process(&aligned_ref);

        self.mic_fifo.extend(clean_mic.iter().copied());
        self.far_fifo.extend(delayed_ref.iter().copied());

        let b = self.block_size;
        let mut mic_blk = vec![0.0_f32; b];
        let mut far_blk = vec![0.0_f32; b];
        while self.mic_fifo.len() >= b && self.far_fifo.len() >= b {
            for i in 0..b {
                mic_blk[i] = self.mic_fifo.pop_front().unwrap_or(0.0);
                far_blk[i] = self.far_fifo.pop_front().unwrap_or(0.0);
            }
            let processed = self.process_block(&mic_blk, &far_blk);
            self.out_fifo.extend(processed);
        }

        // For non-block-aligned frame sizes (e.g. 24 kHz = 480 samples with block_size = 64),
        // prepend the initial constant framing delay ONCE at the front of `out_fifo` rather than
        // inserting mid-stream trailing zero glitches on every odd frame.
        if self.out_fifo.len() < clean_mic.len() {
            let deficit = clean_mic.len() - self.out_fifo.len();
            for _ in 0..deficit {
                self.out_fifo.push_front(0.0);
            }
        }

        let mut output = Vec::with_capacity(clean_mic.len());
        for _ in 0..clean_mic.len() {
            output.push(self.out_fifo.pop_front().unwrap_or(0.0));
        }
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radix2_fft_roundtrip_and_delay_ring() {
        let mut data: Vec<C32> = (0..128)
            .map(|i| {
                #[allow(clippy::cast_precision_loss)]
                let x = (i as f32 * 0.17).sin();
                C32::new(x, 0.0)
            })
            .collect();
        let original = data.clone();
        fft_in_place(&mut data, false);
        fft_in_place(&mut data, true);
        for (a, b) in original.iter().zip(&data) {
            assert!((a.re - b.re).abs() < 1e-4);
            assert!((a.im - b.im).abs() < 1e-4);
        }

        let mut ring = PlaybackDelayRing::new(3);
        let out = ring.process(&[1.0, 2.0, 3.0, 4.0, 5.0]);
        assert_eq!(out, vec![0.0, 0.0, 0.0, 1.0, 2.0]);
        assert_eq!(ring.delay_samples(), 3);
    }
}
