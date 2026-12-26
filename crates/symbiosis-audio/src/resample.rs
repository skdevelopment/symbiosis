//! Pure-Rust streaming resampler (`48 kHz <-> 24 kHz <-> 16 kHz`), stereo-to-mono channel
//! mixing, PCM16LE conversion helpers, and real-time RMS/dBFS + Dynamic Island waveform metering.

use std::f64::consts::PI;

use serde::{Deserialize, Serialize};

use crate::AudioError;

/// Floor value for silence in dBFS.
pub const MIN_DBFS: f32 = -96.0;

/// Resampling interpolation quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResampleQuality {
    /// Fast linear interpolation (lowest CPU, minimal group delay).
    Linear,
    /// Anti-aliased Blackman-windowed sinc interpolation.
    WindowedSinc {
        /// Half-width of the sinc kernel in source samples (typical: `8..=32`).
        half_width: usize,
    },
}

impl Default for ResampleQuality {
    fn default() -> Self {
        Self::WindowedSinc { half_width: 16 }
    }
}

/// Streaming pure-Rust audio resampler with phase continuity across consecutive frames.
#[derive(Debug, Clone)]
pub struct Resampler {
    input_rate: u32,
    output_rate: u32,
    quality: ResampleQuality,
    /// Fractional read position relative to the start of `history`.
    read_pos: f64,
    /// Buffered source samples retained across chunks for boundary-free interpolation.
    history: Vec<f32>,
}

impl Resampler {
    /// Creates a new streaming resampler from `input_rate` Hz to `output_rate` Hz.
    pub fn new(
        input_rate: u32,
        output_rate: u32,
        quality: ResampleQuality,
    ) -> Result<Self, AudioError> {
        if input_rate == 0 || output_rate == 0 {
            return Err(AudioError::InvalidConfig(
                "sample rates must be non-zero".to_owned(),
            ));
        }
        if let ResampleQuality::WindowedSinc { half_width } = quality
            && half_width == 0
        {
            return Err(AudioError::InvalidConfig(
                "windowed-sinc half_width must be >= 1".to_owned(),
            ));
        }

        let padding = match quality {
            ResampleQuality::Linear => 0,
            ResampleQuality::WindowedSinc { half_width } => half_width,
        };

        Ok(Self {
            input_rate,
            output_rate,
            quality,
            #[allow(clippy::cast_precision_loss)]
            read_pos: padding as f64,
            history: vec![0.0; padding],
        })
    }

    /// Creates a default windowed-sinc resampler (`half_width = 16`).
    pub fn high_quality(input_rate: u32, output_rate: u32) -> Result<Self, AudioError> {
        Self::new(input_rate, output_rate, ResampleQuality::default())
    }

    /// Creates a fast linear resampler.
    pub fn linear(input_rate: u32, output_rate: u32) -> Result<Self, AudioError> {
        Self::new(input_rate, output_rate, ResampleQuality::Linear)
    }

    /// Returns the configured input sample rate in Hz.
    pub const fn input_rate(&self) -> u32 {
        self.input_rate
    }

    /// Returns the configured output sample rate in Hz.
    pub const fn output_rate(&self) -> u32 {
        self.output_rate
    }

    /// Returns the configured resampling quality.
    pub const fn quality(&self) -> ResampleQuality {
        self.quality
    }

    /// Resets internal phase and overlap history.
    pub fn reset(&mut self) {
        let padding = match self.quality {
            ResampleQuality::Linear => 0,
            ResampleQuality::WindowedSinc { half_width } => half_width,
        };
        self.history.clear();
        self.history.resize(padding, 0.0);
        #[allow(clippy::cast_precision_loss)]
        {
            self.read_pos = padding as f64;
        }
    }

    /// Resamples a streaming chunk of mono `f32` samples in `[-1.0, 1.0]`.
    pub fn process_f32(&mut self, input: &[f32]) -> Vec<f32> {
        if input.is_empty() {
            return Vec::new();
        }
        if self.input_rate == self.output_rate {
            return input.to_vec();
        }

        self.history.extend_from_slice(input);
        let step = f64::from(self.input_rate) / f64::from(self.output_rate);

        match self.quality {
            ResampleQuality::Linear => self.process_linear(step),
            ResampleQuality::WindowedSinc { half_width } => self.process_sinc(step, half_width),
        }
    }

    /// Resamples a streaming chunk of mono `i16` PCM samples.
    pub fn process_i16(&mut self, input: &[i16]) -> Vec<i16> {
        if input.is_empty() {
            return Vec::new();
        }
        if self.input_rate == self.output_rate {
            return input.to_vec();
        }
        let f32_in = pcm16_to_f32(input);
        let f32_out = self.process_f32(&f32_in);
        f32_to_pcm16(&f32_out)
    }

    /// Flushes any remaining tail samples for finite-buffer (non-streaming) resampling.
    pub fn flush_f32(&mut self) -> Vec<f32> {
        if self.input_rate == self.output_rate {
            return Vec::new();
        }
        let tail = match self.quality {
            ResampleQuality::Linear => 1,
            ResampleQuality::WindowedSinc { half_width } => half_width,
        };
        let zeros = vec![0.0_f32; tail];
        let out = self.process_f32(&zeros);
        self.reset();
        out
    }

    fn process_linear(&mut self, step: f64) -> Vec<f32> {
        if self.history.len() < 2 {
            return Vec::new();
        }
        #[allow(clippy::cast_precision_loss)]
        let limit = (self.history.len() - 1) as f64;
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let est = (((limit - self.read_pos).max(0.0) / step) as usize) + 1;
        let mut out = Vec::with_capacity(est);

        while self.read_pos < limit {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let idx = self.read_pos.floor() as usize;
            #[allow(clippy::cast_precision_loss)]
            let frac = self.read_pos - (idx as f64);
            let s0 = f64::from(self.history[idx]);
            let s1 = f64::from(self.history[idx + 1]);
            #[allow(clippy::cast_possible_truncation)]
            let sample = (s0 + (s1 - s0) * frac) as f32;
            out.push(sample);
            self.read_pos += step;
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let drop_count = (self.read_pos.floor() as usize).min(self.history.len().saturating_sub(1));
        if drop_count > 0 {
            self.history.drain(0..drop_count);
            #[allow(clippy::cast_precision_loss)]
            {
                self.read_pos -= drop_count as f64;
            }
        }

        out
    }

    fn process_sinc(&mut self, step: f64, half_width: usize) -> Vec<f32> {
        if self.history.len() <= half_width * 2 {
            return Vec::new();
        }
        #[allow(clippy::cast_precision_loss)]
        let limit = (self.history.len() - half_width) as f64;
        let cutoff = (f64::from(self.output_rate) / f64::from(self.input_rate)).min(1.0);
        #[allow(clippy::cast_precision_loss)]
        let half_width_f64 = half_width as f64;

        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let est = (((limit - self.read_pos).max(0.0) / step) as usize) + 1;
        let mut out = Vec::with_capacity(est);

        while self.read_pos < limit {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let center = self.read_pos.floor() as usize;
            let start = center.saturating_sub(half_width);
            let end = (center + half_width).min(self.history.len() - 1);

            let mut acc = 0.0_f64;
            let mut weight_sum = 0.0_f64;

            for idx in start..=end {
                #[allow(clippy::cast_precision_loss)]
                let x = self.read_pos - (idx as f64);
                if x.abs() >= half_width_f64 {
                    continue;
                }
                let sinc_val = sinc(cutoff * x) * cutoff;
                let window = blackman_window(x, half_width_f64);
                let weight = sinc_val * window;
                acc += f64::from(self.history[idx]) * weight;
                weight_sum += weight;
            }

            let sample = if weight_sum.abs() > 1e-12 {
                acc / weight_sum
            } else {
                0.0
            };
            #[allow(clippy::cast_possible_truncation)]
            out.push(sample.clamp(-1.0, 1.0) as f32);
            self.read_pos += step;
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let min_keep = (self.read_pos.floor() as usize).saturating_sub(half_width);
        let drop_count = min_keep.min(self.history.len().saturating_sub(half_width * 2));
        if drop_count > 0 {
            self.history.drain(0..drop_count);
            #[allow(clippy::cast_precision_loss)]
            {
                self.read_pos -= drop_count as f64;
            }
        }

        out
    }
}

/// One-shot convenience resampling for a finite mono `f32` buffer.
pub fn resample_f32(
    input: &[f32],
    input_rate: u32,
    output_rate: u32,
    quality: ResampleQuality,
) -> Result<Vec<f32>, AudioError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if input_rate == output_rate {
        return Ok(input.to_vec());
    }
    let mut resampler = Resampler::new(input_rate, output_rate, quality)?;
    let mut out = resampler.process_f32(input);
    let tail = resampler.flush_f32();
    out.extend_from_slice(&tail);
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let expected =
        ((input.len() as f64) * f64::from(output_rate) / f64::from(input_rate)).round() as usize;
    out.truncate(expected);
    Ok(out)
}

#[inline]
fn sinc(x: f64) -> f64 {
    if x.abs() < 1e-12 {
        1.0
    } else {
        let px = PI * x;
        px.sin() / px
    }
}

#[inline]
fn blackman_window(x: f64, half_width: f64) -> f64 {
    let ratio = (x + half_width) / (2.0 * half_width);
    0.42 - 0.5 * (2.0 * PI * ratio).cos() + 0.08 * (4.0 * PI * ratio).cos()
}

/// Downmixes interleaved stereo `f32` samples (`[L0, R0, L1, R1, ...]`) to mono.
pub fn stereo_to_mono_f32(interleaved: &[f32]) -> Vec<f32> {
    interleaved_to_mono_f32(interleaved, 2)
}

/// Downmixes interleaved stereo `i16` samples (`[L0, R0, L1, R1, ...]`) to mono.
pub fn stereo_to_mono_i16(interleaved: &[i16]) -> Vec<i16> {
    let frames = interleaved.len() / 2;
    let mut mono = Vec::with_capacity(frames);
    for pair in interleaved.chunks_exact(2) {
        let avg = (i32::from(pair[0]) + i32::from(pair[1])) / 2;
        #[allow(clippy::cast_possible_truncation)]
        mono.push(avg as i16);
    }
    mono
}

/// Downmixes arbitrary interleaved multi-channel `f32` audio to mono.
pub fn interleaved_to_mono_f32(interleaved: &[f32], channels: usize) -> Vec<f32> {
    if channels <= 1 {
        return interleaved.to_vec();
    }
    let frames = interleaved.len() / channels;
    #[allow(clippy::cast_precision_loss)]
    let inv = 1.0_f32 / (channels as f32);
    let mut mono = Vec::with_capacity(frames);
    for frame in interleaved.chunks_exact(channels) {
        let sum: f32 = frame.iter().copied().sum();
        mono.push(sum * inv);
    }
    mono
}

/// Converts mono `i16` PCM samples to normalized `f32` in `[-1.0, 1.0]`.
pub fn pcm16_to_f32(samples: &[i16]) -> Vec<f32> {
    samples.iter().map(|&s| f32::from(s) / 32768.0).collect()
}

/// Converts normalized `f32` samples in `[-1.0, 1.0]` to mono `i16` PCM samples.
pub fn f32_to_pcm16(samples: &[f32]) -> Vec<i16> {
    samples
        .iter()
        .map(|&s| {
            let clamped = s.clamp(-1.0, 1.0);
            #[allow(clippy::cast_possible_truncation)]
            let scaled = (clamped * 32767.0).round() as i16;
            scaled
        })
        .collect()
}

/// Encodes `i16` samples as little-endian PCM16LE bytes.
pub fn pcm16_to_le_bytes(samples: &[i16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(samples.len() * 2);
    for &sample in samples {
        bytes.extend_from_slice(&sample.to_le_bytes());
    }
    bytes
}

/// Decodes little-endian PCM16LE bytes into `i16` samples.
pub fn le_bytes_to_pcm16(bytes: &[u8]) -> Result<Vec<i16>, AudioError> {
    if bytes.len() % 2 != 0 {
        return Err(AudioError::Buffer(format!(
            "PCM16LE byte slice length {} is not even",
            bytes.len()
        )));
    }
    let mut samples = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        samples.push(i16::from_le_bytes([pair[0], pair[1]]));
    }
    Ok(samples)
}

/// Instantaneous acoustic amplitude metrics for a single PCM frame.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AudioMeterReading {
    /// Root-mean-square amplitude in `[0.0, 1.0+]`.
    pub rms: f32,
    /// Peak absolute sample amplitude in `[0.0, 1.0+]`.
    pub peak: f32,
    /// Loudness in decibels relative to full scale (`[-96.0, 0.0]`).
    pub dbfs: f32,
    /// UI-normalized level in `[0.0, 1.0]` mapped from `[-60 dBFS, -3 dBFS]`.
    pub normalized_level: f32,
    /// True if peak amplitude reached digital clipping (`>= 0.999`).
    pub clipped: bool,
}

/// Converts a linear amplitude (`>= 0.0`) to dBFS clamped to `[MIN_DBFS, 0.0]`.
pub fn amplitude_to_dbfs(amplitude: f32) -> f32 {
    if amplitude <= 1e-5 {
        MIN_DBFS
    } else {
        (20.0 * amplitude.log10()).clamp(MIN_DBFS, 0.0)
    }
}

/// Computes RMS, peak, dBFS, and clipping metrics on a mono `f32` PCM frame.
pub fn measure_pcm_f32(samples: &[f32]) -> AudioMeterReading {
    if samples.is_empty() {
        return AudioMeterReading {
            rms: 0.0,
            peak: 0.0,
            dbfs: MIN_DBFS,
            normalized_level: 0.0,
            clipped: false,
        };
    }

    let mut sum_sq = 0.0_f64;
    let mut peak = 0.0_f32;
    for &s in samples {
        let abs = s.abs();
        if abs > peak {
            peak = abs;
        }
        sum_sq += f64::from(s) * f64::from(s);
    }

    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    let rms = (sum_sq / (samples.len() as f64)).sqrt() as f32;
    let dbfs = amplitude_to_dbfs(rms);
    let normalized_level = ((dbfs + 60.0) / 57.0).clamp(0.0, 1.0);

    AudioMeterReading {
        rms,
        peak,
        dbfs,
        normalized_level,
        clipped: peak >= 0.999,
    }
}

/// Computes RMS, peak, dBFS, and clipping metrics on a mono `i16` PCM frame.
pub fn measure_pcm16(samples: &[i16]) -> AudioMeterReading {
    let f32_buf = pcm16_to_f32(samples);
    measure_pcm_f32(&f32_buf)
}

/// Real-time metering snapshot emitted for the Liquid Glass Floating Dynamic Island waveform.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WaveformSnapshot {
    /// Frame-wide RMS/peak/dBFS measurements.
    pub reading: AudioMeterReading,
    /// Smoothed real-time bar heights in `[0.0, 1.0]` across speech-band frequencies.
    pub bars: Vec<f32>,
}

/// Smoothed multi-band acoustic meter driving the Liquid Glass Floating Dynamic Island waveform.
#[derive(Debug, Clone)]
pub struct DynamicIslandWaveformMeter {
    sample_rate: u32,
    band_frequencies_hz: Vec<f32>,
    bars: Vec<f32>,
    attack: f32,
    release: f32,
    floor_dbfs: f32,
    ceiling_dbfs: f32,
}

impl DynamicIslandWaveformMeter {
    /// Creates a waveform meter with `bar_count` logarithmically spaced speech-band bars
    /// spanning `160 Hz..=3800 Hz`.
    pub fn new(sample_rate: u32, bar_count: usize) -> Self {
        let count = bar_count.max(1);
        let min_hz = 160.0_f32;
        #[allow(clippy::cast_precision_loss)]
        let max_hz = (3800.0_f32).min(sample_rate as f32 * 0.45).max(min_hz);
        let mut band_frequencies_hz = Vec::with_capacity(count);
        for i in 0..count {
            let t = if count == 1 {
                0.5
            } else {
                #[allow(clippy::cast_precision_loss)]
                let denom = (count - 1) as f32;
                #[allow(clippy::cast_precision_loss)]
                {
                    (i as f32) / denom
                }
            };
            let freq = min_hz * (max_hz / min_hz).powf(t);
            band_frequencies_hz.push(freq);
        }

        Self {
            sample_rate: sample_rate.max(1),
            band_frequencies_hz,
            bars: vec![0.0; count],
            attack: 0.65,
            release: 0.25,
            floor_dbfs: -58.0,
            ceiling_dbfs: -6.0,
        }
    }

    /// Customizes attack/release envelope smoothing factors (both clamped to `0.01..=1.0`).
    #[must_use]
    pub fn with_smoothing(mut self, attack: f32, release: f32) -> Self {
        self.attack = attack.clamp(0.01, 1.0);
        self.release = release.clamp(0.01, 1.0);
        self
    }

    /// Processes a mono `f32` frame and returns the updated [`WaveformSnapshot`].
    pub fn update_f32(&mut self, samples: &[f32]) -> WaveformSnapshot {
        let reading = measure_pcm_f32(samples);
        let span = (self.ceiling_dbfs - self.floor_dbfs).max(1.0);

        for (bar, &freq_hz) in self.bars.iter_mut().zip(&self.band_frequencies_hz) {
            let mag = goertzel_magnitude(samples, self.sample_rate, freq_hz);
            // Blend local band energy with overall RMS so broadband speech animates smoothly.
            let blended = (mag * 0.75 + reading.rms * 0.35).min(1.0);
            let db = amplitude_to_dbfs(blended);
            let target = ((db - self.floor_dbfs) / span).clamp(0.0, 1.0);
            let coeff = if target >= *bar {
                self.attack
            } else {
                self.release
            };
            *bar += (target - *bar) * coeff;
        }

        WaveformSnapshot {
            reading,
            bars: self.bars.clone(),
        }
    }

    /// Processes a mono `i16` PCM frame and returns the updated [`WaveformSnapshot`].
    pub fn update_pcm16(&mut self, samples: &[i16]) -> WaveformSnapshot {
        let f32_buf = pcm16_to_f32(samples);
        self.update_f32(&f32_buf)
    }

    /// Returns the current smoothed bar levels without advancing state.
    pub fn current_bars(&self) -> &[f32] {
        &self.bars
    }

    /// Resets all waveform bars to zero.
    pub fn reset(&mut self) {
        self.bars.fill(0.0);
    }
}

/// Evaluates normalized single-bin DFT amplitude via Goertzel's recurrence.
fn goertzel_magnitude(samples: &[f32], sample_rate: u32, target_hz: f32) -> f32 {
    if samples.is_empty() || sample_rate == 0 {
        return 0.0;
    }
    let n = samples.len();
    #[allow(clippy::cast_precision_loss)]
    let omega = 2.0 * PI * f64::from(target_hz) / f64::from(sample_rate);
    let coeff = 2.0 * omega.cos();
    let mut s_prev = 0.0_f64;
    let mut s_prev2 = 0.0_f64;

    for &x in samples {
        let s = f64::from(x) + coeff * s_prev - s_prev2;
        s_prev2 = s_prev;
        s_prev = s;
    }

    let power = (s_prev * s_prev + s_prev2 * s_prev2 - coeff * s_prev * s_prev2).max(0.0);
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
    let mag = (2.0 * power.sqrt() / (n as f64)) as f32;
    mag
}
