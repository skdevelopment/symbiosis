//! Bounded audio frame ring buffers, `300 ms` pre-roll capture history, monotonic frame
//! timestamps, and pluggable [`AudioDeviceBackend`] implementations (`NullAudioBackend`,
//! `SyntheticAudioBackend`, and feature-gated `CpalAudioBackend` with Bluetooth HFP/SCO
//! route-change recovery hooks).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::resample::{f32_to_pcm16, le_bytes_to_pcm16, pcm16_to_f32, pcm16_to_le_bytes};
use crate::{AudioCapture, AudioError};

/// Standard STT sample rate (`16 kHz`).
pub const SAMPLE_RATE_16K: u32 = 16_000;
/// Standard realtime cloud voice sample rate (`24 kHz`).
pub const SAMPLE_RATE_24K: u32 = 24_000;
/// Standard desktop hardware audio rate (`48 kHz`).
pub const SAMPLE_RATE_48K: u32 = 48_000;

/// Standard frame duration (`20 ms`).
pub const FRAME_DURATION_MS: u32 = 20;
/// Number of mono samples in a `20 ms` frame at `16 kHz`.
pub const FRAME_SAMPLES_16K: usize = 320;
/// Number of mono samples in a `20 ms` frame at `24 kHz`.
pub const FRAME_SAMPLES_24K: usize = 480;
/// Default pre-roll history window (`300 ms`).
pub const PRE_ROLL_MS: u32 = 300;
/// Number of `20 ms` frames retained in a `300 ms` pre-roll window.
pub const PRE_ROLL_FRAMES: usize = (PRE_ROLL_MS / FRAME_DURATION_MS) as usize;

/// Computes the exact sample count for a mono frame of `duration_ms` at `sample_rate` Hz.
pub const fn frame_samples_for_rate(sample_rate: u32, duration_ms: u32) -> usize {
    ((sample_rate as u64 * duration_ms as u64) / 1000) as usize
}

/// Mono `PCM16LE` audio frame with a monotonic microsecond timestamp and sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pcm16Frame {
    /// Mono signed 16-bit PCM samples.
    pub samples: Vec<i16>,
    /// Sample rate in Hz (`16_000` or `24_000` for pipeline frames).
    pub sample_rate: u32,
    /// Monotonic capture timestamp in microseconds.
    pub timestamp_us: u64,
    /// Monotonic frame sequence number.
    pub sequence: u64,
}

impl Pcm16Frame {
    /// Creates a silent frame of `duration_ms` at `sample_rate` Hz.
    pub fn silence(sample_rate: u32, duration_ms: u32, timestamp_us: u64, sequence: u64) -> Self {
        Self {
            samples: vec![0; frame_samples_for_rate(sample_rate, duration_ms)],
            sample_rate,
            timestamp_us,
            sequence,
        }
    }

    /// Creates a `Pcm16Frame` from normalized `f32` samples.
    pub fn from_f32(samples: &[f32], sample_rate: u32, timestamp_us: u64, sequence: u64) -> Self {
        Self {
            samples: f32_to_pcm16(samples),
            sample_rate,
            timestamp_us,
            sequence,
        }
    }

    /// Decodes a `Pcm16Frame` from little-endian `PCM16LE` bytes.
    pub fn from_le_bytes(
        bytes: &[u8],
        sample_rate: u32,
        timestamp_us: u64,
        sequence: u64,
    ) -> Result<Self, AudioError> {
        Ok(Self {
            samples: le_bytes_to_pcm16(bytes)?,
            sample_rate,
            timestamp_us,
            sequence,
        })
    }

    /// Encodes the frame as little-endian `PCM16LE` bytes.
    pub fn to_le_bytes(&self) -> Vec<u8> {
        pcm16_to_le_bytes(&self.samples)
    }

    /// Converts the frame to normalized `f32` samples in `[-1.0, 1.0]`.
    pub fn to_f32(&self) -> Vec<f32> {
        pcm16_to_f32(&self.samples)
    }

    /// Returns the frame duration in milliseconds.
    pub fn duration_ms(&self) -> u32 {
        if self.sample_rate == 0 {
            return 0;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            ((self.samples.len() as u64 * 1000) / u64::from(self.sample_rate)) as u32
        }
    }

    /// Returns `true` if this frame matches the exact `20 ms` sample count for its sample rate
    /// (`320` at `16 kHz`, `480` at `24 kHz`).
    pub fn is_valid_20ms_frame(&self) -> bool {
        self.sample_rate > 0
            && self.samples.len() == frame_samples_for_rate(self.sample_rate, FRAME_DURATION_MS)
    }
}

/// Monotonic timestamp generator supporting both real-time wall-monotonic and deterministic clocks.
#[derive(Debug, Clone)]
pub struct MonotonicClock {
    origin: Option<Instant>,
    synthetic_us: u64,
    last_emitted_us: u64,
}

impl MonotonicClock {
    /// Creates a real-time monotonic clock anchored at creation.
    pub fn realtime() -> Self {
        Self {
            origin: Some(Instant::now()),
            synthetic_us: 0,
            last_emitted_us: 0,
        }
    }

    /// Creates a deterministic synthetic clock starting at `start_us`.
    pub const fn synthetic(start_us: u64) -> Self {
        Self {
            origin: None,
            synthetic_us: start_us,
            last_emitted_us: start_us,
        }
    }

    /// Returns a strictly non-decreasing microsecond timestamp.
    pub fn now_us(&mut self) -> u64 {
        let candidate = match self.origin {
            #[allow(clippy::cast_possible_truncation)]
            Some(origin) => origin.elapsed().as_micros() as u64,
            None => self.synthetic_us,
        };
        let mono = candidate.max(self.last_emitted_us);
        self.last_emitted_us = mono;
        mono
    }

    /// Advances a synthetic clock by `delta_us` microseconds and returns the new timestamp.
    pub fn advance_us(&mut self, delta_us: u64) -> u64 {
        self.synthetic_us = self.synthetic_us.saturating_add(delta_us);
        self.now_us()
    }
}

/// Policy when pushing into a full [`FrameRingBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingOverflowPolicy {
    /// Evict the oldest unread frame to preserve the freshest low-latency audio.
    OverwriteOldest,
    /// Reject the incoming frame and return `false`.
    DropNewest,
}

#[derive(Debug)]
struct RingInner {
    capacity: usize,
    policy: RingOverflowPolicy,
    queue: Mutex<VecDeque<Pcm16Frame>>,
    len: AtomicUsize,
    dropped: AtomicU64,
    closed: AtomicBool,
}

/// Bounded thread-safe ring buffer for `20 ms` [`Pcm16Frame`]s with atomic length & drop counters.
#[derive(Debug, Clone)]
pub struct FrameRingBuffer {
    inner: Arc<RingInner>,
}

impl FrameRingBuffer {
    /// Creates a new bounded ring buffer with the given `capacity` (minimum `1`) and overflow policy.
    pub fn new(capacity: usize, policy: RingOverflowPolicy) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Arc::new(RingInner {
                capacity: cap,
                policy,
                queue: Mutex::new(VecDeque::with_capacity(cap)),
                len: AtomicUsize::new(0),
                dropped: AtomicU64::new(0),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// Splits this ring into paired producer and consumer handles sharing the underlying ring.
    pub fn split(&self) -> (FrameRingProducer, FrameRingConsumer) {
        (
            FrameRingProducer {
                ring: Arc::clone(&self.inner),
            },
            FrameRingConsumer {
                ring: Arc::clone(&self.inner),
            },
        )
    }

    /// Pushes a frame according to the ring's [`RingOverflowPolicy`].
    /// Returns `true` if enqueued, or `false` if dropped/closed.
    pub fn push(&self, frame: Pcm16Frame) -> bool {
        push_inner(&self.inner, frame)
    }

    /// Pops the oldest unread frame, or `None` if empty.
    pub fn try_pop(&self) -> Option<Pcm16Frame> {
        pop_inner(&self.inner)
    }

    /// Drains all currently queued frames in FIFO order.
    pub fn drain_all(&self) -> Vec<Pcm16Frame> {
        let Ok(mut guard) = self.inner.queue.lock() else {
            return Vec::new();
        };
        let frames: Vec<Pcm16Frame> = guard.drain(..).collect();
        self.inner.len.store(0, Ordering::Release);
        frames
    }

    /// Returns the ring capacity in frames.
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Returns the approximate current number of buffered frames (lock-free atomic read).
    pub fn len(&self) -> usize {
        self.inner.len.load(Ordering::Acquire)
    }

    /// Returns `true` if no frames are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns total frames dropped due to ring overflow.
    pub fn dropped_frames(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Marks the ring closed so subsequent pushes fail cleanly.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
    }

    /// Returns `true` if the ring has been closed.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }
}

/// Producer handle for [`FrameRingBuffer`].
#[derive(Debug, Clone)]
pub struct FrameRingProducer {
    ring: Arc<RingInner>,
}

impl FrameRingProducer {
    /// Pushes a frame into the shared ring buffer.
    pub fn push(&self, frame: Pcm16Frame) -> bool {
        push_inner(&self.ring, frame)
    }

    /// Marks the ring closed.
    pub fn close(&self) {
        self.ring.closed.store(true, Ordering::Release);
    }

    /// Returns total dropped frames so far.
    pub fn dropped_frames(&self) -> u64 {
        self.ring.dropped.load(Ordering::Relaxed)
    }
}

/// Consumer handle for [`FrameRingBuffer`].
#[derive(Debug, Clone)]
pub struct FrameRingConsumer {
    ring: Arc<RingInner>,
}

impl FrameRingConsumer {
    /// Pops the oldest unread frame.
    pub fn try_pop(&self) -> Option<Pcm16Frame> {
        pop_inner(&self.ring)
    }

    /// Returns current buffered frame count.
    pub fn len(&self) -> usize {
        self.ring.len.load(Ordering::Acquire)
    }

    /// Returns `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns total dropped frames so far.
    pub fn dropped_frames(&self) -> u64 {
        self.ring.dropped.load(Ordering::Relaxed)
    }
}

fn push_inner(inner: &RingInner, frame: Pcm16Frame) -> bool {
    if inner.closed.load(Ordering::Acquire) {
        return false;
    }
    let Ok(mut guard) = inner.queue.lock() else {
        return false;
    };
    if guard.len() >= inner.capacity {
        match inner.policy {
            RingOverflowPolicy::OverwriteOldest => {
                let _ = guard.pop_front();
                inner.dropped.fetch_add(1, Ordering::Relaxed);
            }
            RingOverflowPolicy::DropNewest => {
                inner.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
    }
    guard.push_back(frame);
    inner.len.store(guard.len(), Ordering::Release);
    true
}

fn pop_inner(inner: &RingInner) -> Option<Pcm16Frame> {
    let Ok(mut guard) = inner.queue.lock() else {
        return None;
    };
    let popped = guard.pop_front();
    inner.len.store(guard.len(), Ordering::Release);
    popped
}

/// Rolling `300 ms` pre-roll buffer retaining recent [`Pcm16Frame`]s before VAD speech onset.
#[derive(Debug, Clone)]
pub struct PreRollBuffer {
    max_frames: usize,
    frames: VecDeque<Pcm16Frame>,
}

impl Default for PreRollBuffer {
    fn default() -> Self {
        Self::new(PRE_ROLL_FRAMES)
    }
}

impl PreRollBuffer {
    /// Creates a pre-roll buffer retaining at most `max_frames` frames (`15` = `300 ms` at `20 ms`).
    pub fn new(max_frames: usize) -> Self {
        let cap = max_frames.max(1);
        Self {
            max_frames: cap,
            frames: VecDeque::with_capacity(cap),
        }
    }

    /// Creates a pre-roll buffer sized for `pre_roll_ms` given `frame_duration_ms`.
    pub fn from_duration_ms(pre_roll_ms: u32, frame_duration_ms: u32) -> Self {
        let frame_ms = frame_duration_ms.max(1);
        let max_frames = (pre_roll_ms.div_ceil(frame_ms) as usize).max(1);
        Self::new(max_frames)
    }

    /// Appends a frame, evicting the oldest frame once capacity is reached.
    pub fn push(&mut self, frame: Pcm16Frame) {
        if self.frames.len() >= self.max_frames {
            let _ = self.frames.pop_front();
        }
        self.frames.push_back(frame);
    }

    /// Drains all retained pre-roll frames in chronological order.
    pub fn drain_ordered(&mut self) -> Vec<Pcm16Frame> {
        self.frames.drain(..).collect()
    }

    /// Returns a cloned snapshot of retained pre-roll frames without clearing.
    pub fn snapshot(&self) -> Vec<Pcm16Frame> {
        self.frames.iter().cloned().collect()
    }

    /// Returns the number of frames currently stored.
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns `true` if no frames are stored.
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Returns the total buffered audio duration in milliseconds.
    pub fn duration_ms(&self) -> u32 {
        self.frames.iter().map(Pcm16Frame::duration_ms).sum()
    }

    /// Clears all retained frames.
    pub fn clear(&mut self) {
        self.frames.clear();
    }
}

/// Configuration for opening an [`AudioDeviceBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioDeviceConfig {
    /// Target pipeline output sample rate (`16_000` or `24_000`).
    pub target_sample_rate: u32,
    /// Frame duration in milliseconds (default `20`).
    pub frame_duration_ms: u32,
    /// Optional explicit OS audio input device name.
    pub input_device_name: Option<String>,
    /// Bounded ring capacity in frames.
    pub ring_capacity_frames: usize,
}

impl Default for AudioDeviceConfig {
    fn default() -> Self {
        Self {
            target_sample_rate: SAMPLE_RATE_16K,
            frame_duration_ms: FRAME_DURATION_MS,
            input_device_name: None,
            ring_capacity_frames: 128,
        }
    }
}

/// OS/Bluetooth audio route-change notification delivered to [`AudioDeviceBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioRouteEvent {
    /// System default input/output device switched.
    DefaultDeviceChanged {
        device_name: String,
        is_headphones: bool,
    },
    /// Bluetooth headset switched to HFP/SCO bidirectional voice profile (often `16 kHz` or `8 kHz`).
    BluetoothHfpScoActivated {
        device_name: String,
        sco_sample_rate: u32,
    },
    /// Bluetooth headset returned to high-quality A2DP playback profile.
    BluetoothA2dpRestored {
        device_name: String,
        sample_rate: u32,
    },
    /// Underlying OS audio stream disconnected and requires recovery.
    StreamDisconnected { reason: String },
}

/// Outcome returned by [`AudioDeviceBackend::handle_route_change`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRecoveryAction {
    /// Whether the underlying stream was re-bound or recovered.
    pub reinitialized: bool,
    /// Whether headphone auto-bypass should now be enabled for AEC.
    pub headphone_bypass_recommended: bool,
    /// Active hardware input sample rate after recovery.
    pub active_hardware_rate: u32,
    /// Human-readable diagnostic note.
    pub summary: String,
}

/// Abstraction over real or virtual audio capture hardware.
#[async_trait]
pub trait AudioDeviceBackend: Send + Sync {
    /// Backend identifier (e.g., `"null"`, `"synthetic"`, `"cpal"`).
    fn backend_name(&self) -> &'static str;

    /// Target output sample rate emitted by [`Self::next_frame`].
    fn sample_rate(&self) -> u32;

    /// Starts audio capture.
    async fn start(&mut self) -> Result<(), AudioError>;

    /// Stops audio capture.
    async fn stop(&mut self) -> Result<(), AudioError>;

    /// Reads the next `20 ms` mono [`Pcm16Frame`].
    async fn next_frame(&mut self) -> Result<Pcm16Frame, AudioError>;

    /// Handles OS/Bluetooth HFP/SCO route changes and stream disconnects.
    async fn handle_route_change(
        &mut self,
        event: AudioRouteEvent,
    ) -> Result<RouteRecoveryAction, AudioError>;

    /// Returns `true` when the active output route is headphones/headset (safe to bypass AEC).
    fn is_headphone_output(&self) -> bool;
}

/// Silent headless audio backend always available for CI and text-only testing.
#[derive(Debug)]
pub struct NullAudioBackend {
    config: AudioDeviceConfig,
    running: bool,
    headphone_output: bool,
    clock: MonotonicClock,
    sequence: u64,
    route_events_handled: u64,
}

impl NullAudioBackend {
    /// Creates a new silent audio backend with deterministic `20 ms` monotonic timestamps.
    pub fn new(config: AudioDeviceConfig) -> Self {
        Self {
            config,
            running: false,
            headphone_output: false,
            clock: MonotonicClock::synthetic(0),
            sequence: 0,
            route_events_handled: 0,
        }
    }

    /// Returns the number of route-change events processed.
    pub const fn route_events_handled(&self) -> u64 {
        self.route_events_handled
    }
}

#[async_trait]
impl AudioDeviceBackend for NullAudioBackend {
    fn backend_name(&self) -> &'static str {
        "null"
    }

    fn sample_rate(&self) -> u32 {
        self.config.target_sample_rate
    }

    async fn start(&mut self) -> Result<(), AudioError> {
        self.running = true;
        Ok(())
    }

    async fn stop(&mut self) -> Result<(), AudioError> {
        self.running = false;
        Ok(())
    }

    async fn next_frame(&mut self) -> Result<Pcm16Frame, AudioError> {
        if !self.running {
            return Err(AudioError::DeviceUnavailable(
                "null audio backend is not started".to_owned(),
            ));
        }
        let ts = self.clock.now_us();
        let seq = self.sequence;
        self.sequence = self.sequence.saturating_add(1);
        let _ = self
            .clock
            .advance_us(u64::from(self.config.frame_duration_ms) * 1000);
        Ok(Pcm16Frame::silence(
            self.config.target_sample_rate,
            self.config.frame_duration_ms,
            ts,
            seq,
        ))
    }

    async fn handle_route_change(
        &mut self,
        event: AudioRouteEvent,
    ) -> Result<RouteRecoveryAction, AudioError> {
        self.route_events_handled = self.route_events_handled.saturating_add(1);
        let (headphone, hw_rate, summary) = match event {
            AudioRouteEvent::DefaultDeviceChanged {
                device_name,
                is_headphones,
            } => (
                is_headphones,
                self.config.target_sample_rate,
                format!("switched null backend route to {device_name}"),
            ),
            AudioRouteEvent::BluetoothHfpScoActivated {
                device_name,
                sco_sample_rate,
            } => (
                true,
                sco_sample_rate,
                format!("Bluetooth HFP/SCO active on {device_name} at {sco_sample_rate} Hz"),
            ),
            AudioRouteEvent::BluetoothA2dpRestored {
                device_name,
                sample_rate,
            } => (
                true,
                sample_rate,
                format!("Bluetooth A2DP restored on {device_name} at {sample_rate} Hz"),
            ),
            AudioRouteEvent::StreamDisconnected { reason } => (
                self.headphone_output,
                self.config.target_sample_rate,
                format!("recovered null stream after disconnect: {reason}"),
            ),
        };
        self.headphone_output = headphone;
        Ok(RouteRecoveryAction {
            reinitialized: true,
            headphone_bypass_recommended: headphone,
            active_hardware_rate: hw_rate,
            summary,
        })
    }

    fn is_headphone_output(&self) -> bool {
        self.headphone_output
    }
}

#[async_trait]
impl AudioCapture for NullAudioBackend {
    async fn read_pcm_frame(&mut self) -> Result<Vec<f32>, AudioError> {
        let frame = self.next_frame().await?;
        Ok(frame.to_f32())
    }
}

/// Deterministic scripted audio backend for headless CI, DSP benchmarks, and route-recovery tests.
#[derive(Debug)]
pub struct SyntheticAudioBackend {
    config: AudioDeviceConfig,
    running: bool,
    headphone_output: bool,
    ring: FrameRingBuffer,
    pre_roll: PreRollBuffer,
    clock: MonotonicClock,
    sequence: u64,
    route_history: Vec<AudioRouteEvent>,
    hardware_sample_rate: u32,
}

impl SyntheticAudioBackend {
    /// Creates a new synthetic audio backend backed by a bounded [`FrameRingBuffer`] and
    /// `300 ms` [`PreRollBuffer`].
    pub fn new(config: AudioDeviceConfig) -> Self {
        let ring = FrameRingBuffer::new(
            config.ring_capacity_frames,
            RingOverflowPolicy::OverwriteOldest,
        );
        let pre_roll = PreRollBuffer::from_duration_ms(PRE_ROLL_MS, config.frame_duration_ms);
        let hw_rate = config.target_sample_rate;
        Self {
            config,
            running: false,
            headphone_output: false,
            ring,
            pre_roll,
            clock: MonotonicClock::synthetic(0),
            sequence: 0,
            route_history: Vec::new(),
            hardware_sample_rate: hw_rate,
        }
    }

    /// Pushes mono `f32` PCM audio, automatically slicing it into `20 ms` [`Pcm16Frame`]s with
    /// monotonic timestamps.
    pub fn push_f32_samples(&mut self, samples: &[f32]) -> usize {
        let frame_len = frame_samples_for_rate(
            self.config.target_sample_rate,
            self.config.frame_duration_ms,
        )
        .max(1);
        let mut pushed = 0;
        for chunk in samples.chunks(frame_len) {
            let mut padded = chunk.to_vec();
            if padded.len() < frame_len {
                padded.resize(frame_len, 0.0);
            }
            let ts = self.clock.now_us();
            let seq = self.sequence;
            self.sequence = self.sequence.saturating_add(1);
            let _ = self
                .clock
                .advance_us(u64::from(self.config.frame_duration_ms) * 1000);
            let frame = Pcm16Frame::from_f32(&padded, self.config.target_sample_rate, ts, seq);
            if self.ring.push(frame) {
                pushed += 1;
            }
        }
        pushed
    }

    /// Enqueues a pre-built [`Pcm16Frame`] directly into the capture ring.
    pub fn push_frame(&self, frame: Pcm16Frame) -> bool {
        self.ring.push(frame)
    }

    /// Returns a reference to the `300 ms` rolling pre-roll buffer updated on each `next_frame()`.
    pub const fn pre_roll(&self) -> &PreRollBuffer {
        &self.pre_roll
    }

    /// Returns a mutable reference to the `300 ms` rolling pre-roll buffer.
    pub const fn pre_roll_mut(&mut self) -> &mut PreRollBuffer {
        &mut self.pre_roll
    }

    /// Returns all route-change events received so far.
    pub fn route_history(&self) -> &[AudioRouteEvent] {
        &self.route_history
    }

    /// Returns total ring-buffer dropped frames.
    pub fn dropped_frames(&self) -> u64 {
        self.ring.dropped_frames()
    }
}

#[async_trait]
impl AudioDeviceBackend for SyntheticAudioBackend {
    fn backend_name(&self) -> &'static str {
        "synthetic"
    }

    fn sample_rate(&self) -> u32 {
        self.config.target_sample_rate
    }

    async fn start(&mut self) -> Result<(), AudioError> {
        self.running = true;
        Ok(())
    }

    async fn stop(&mut self) -> Result<(), AudioError> {
        self.running = false;
        Ok(())
    }

    async fn next_frame(&mut self) -> Result<Pcm16Frame, AudioError> {
        if !self.running {
            return Err(AudioError::DeviceUnavailable(
                "synthetic audio backend is not started".to_owned(),
            ));
        }
        let frame = self.ring.try_pop().ok_or_else(|| {
            AudioError::DeviceUnavailable("synthetic audio ring is empty".to_owned())
        })?;
        self.pre_roll.push(frame.clone());
        Ok(frame)
    }

    async fn handle_route_change(
        &mut self,
        event: AudioRouteEvent,
    ) -> Result<RouteRecoveryAction, AudioError> {
        self.route_history.push(event.clone());
        let (headphone, hw_rate, summary) = match event {
            AudioRouteEvent::DefaultDeviceChanged {
                device_name,
                is_headphones,
            } => (
                is_headphones,
                self.config.target_sample_rate,
                format!("synthetic device changed to {device_name}"),
            ),
            AudioRouteEvent::BluetoothHfpScoActivated {
                device_name,
                sco_sample_rate,
            } => (
                true,
                sco_sample_rate,
                format!("synthetic Bluetooth HFP/SCO on {device_name} ({sco_sample_rate} Hz)"),
            ),
            AudioRouteEvent::BluetoothA2dpRestored {
                device_name,
                sample_rate,
            } => (
                true,
                sample_rate,
                format!("synthetic Bluetooth A2DP restored on {device_name} ({sample_rate} Hz)"),
            ),
            AudioRouteEvent::StreamDisconnected { reason } => (
                self.headphone_output,
                self.hardware_sample_rate,
                format!("synthetic stream recovered from disconnect: {reason}"),
            ),
        };
        self.headphone_output = headphone;
        self.hardware_sample_rate = hw_rate;
        Ok(RouteRecoveryAction {
            reinitialized: true,
            headphone_bypass_recommended: headphone,
            active_hardware_rate: hw_rate,
            summary,
        })
    }

    fn is_headphone_output(&self) -> bool {
        self.headphone_output
    }
}

#[async_trait]
impl AudioCapture for SyntheticAudioBackend {
    async fn read_pcm_frame(&mut self) -> Result<Vec<f32>, AudioError> {
        let frame = self.next_frame().await?;
        Ok(frame.to_f32())
    }
}

/// Optional native hardware microphone capture backend backed by `cpal`
/// (enabled via `--features native-audio`).
#[cfg(feature = "native-audio")]
pub mod native {
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use async_trait::async_trait;
    use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};

    use super::{
        AudioDeviceBackend, AudioDeviceConfig, AudioRouteEvent, FrameRingBuffer, FrameRingProducer,
        MonotonicClock, Pcm16Frame, RingOverflowPolicy, RouteRecoveryAction,
        frame_samples_for_rate,
    };
    use crate::resample::{ResampleQuality, Resampler, interleaved_to_mono_f32};
    use crate::{AudioCapture, AudioError};

    struct CallbackState {
        resampler: Resampler,
        channels: usize,
        frame_samples: usize,
        target_rate: u32,
        pending_f32: Vec<f32>,
        clock: MonotonicClock,
        sequence: u64,
    }

    enum StreamCommand {
        Start(mpsc::Sender<Result<u32, AudioError>>),
        Stop(mpsc::Sender<()>),
        Rebind(mpsc::Sender<Result<u32, AudioError>>),
    }

    /// Hardware microphone backend using `cpal` on a dedicated stream-owning OS thread
    /// (keeping `CpalAudioBackend` `Send + Sync` without `unsafe`), with stereo-to-mono mixing,
    /// streaming resampling to `16 kHz`/`24 kHz`, and Bluetooth HFP/SCO route-change recovery hooks.
    pub struct CpalAudioBackend {
        config: AudioDeviceConfig,
        ring: FrameRingBuffer,
        cmd_tx: Mutex<mpsc::Sender<StreamCommand>>,
        headphone_output: bool,
        active_hardware_rate: u32,
        last_error: Arc<Mutex<Option<String>>>,
    }

    impl CpalAudioBackend {
        /// Creates a new `cpal` hardware capture backend.
        pub fn new(config: AudioDeviceConfig) -> Self {
            let ring = FrameRingBuffer::new(
                config.ring_capacity_frames,
                RingOverflowPolicy::OverwriteOldest,
            );
            let active_hardware_rate = config.target_sample_rate;
            let last_error = Arc::new(Mutex::new(None));
            let (cmd_tx, cmd_rx) = mpsc::channel::<StreamCommand>();

            let thread_cfg = config.clone();
            let producer = ring.split().0;
            let err_slot = Arc::clone(&last_error);
            let _ = thread::Builder::new()
                .name("symbiosis-cpal-capture".to_owned())
                .spawn(move || {
                    run_cpal_owner_loop(&thread_cfg, &producer, &err_slot, &cmd_rx);
                });

            Self {
                config,
                ring,
                cmd_tx: Mutex::new(cmd_tx),
                headphone_output: false,
                active_hardware_rate,
                last_error,
            }
        }

        fn send_start(&mut self) -> Result<u32, AudioError> {
            let (reply_tx, reply_rx) = mpsc::channel();
            {
                let tx = self.cmd_tx.lock().map_err(|_| {
                    AudioError::DeviceUnavailable("cpal command channel poisoned".to_owned())
                })?;
                tx.send(StreamCommand::Start(reply_tx)).map_err(|_| {
                    AudioError::DeviceUnavailable("cpal owner thread stopped".to_owned())
                })?;
            }
            let hw_rate = reply_rx.recv().map_err(|_| {
                AudioError::DeviceUnavailable("cpal owner thread did not reply".to_owned())
            })??;
            self.active_hardware_rate = hw_rate;
            Ok(hw_rate)
        }

        fn send_rebind(&mut self) -> Result<u32, AudioError> {
            let (reply_tx, reply_rx) = mpsc::channel();
            {
                let tx = self.cmd_tx.lock().map_err(|_| {
                    AudioError::DeviceUnavailable("cpal command channel poisoned".to_owned())
                })?;
                tx.send(StreamCommand::Rebind(reply_tx)).map_err(|_| {
                    AudioError::DeviceUnavailable("cpal owner thread stopped".to_owned())
                })?;
            }
            let hw_rate = reply_rx.recv().map_err(|_| {
                AudioError::DeviceUnavailable("cpal owner thread did not reply".to_owned())
            })??;
            self.active_hardware_rate = hw_rate;
            Ok(hw_rate)
        }
    }

    fn run_cpal_owner_loop(
        config: &AudioDeviceConfig,
        producer: &FrameRingProducer,
        last_error: &Arc<Mutex<Option<String>>>,
        cmd_rx: &mpsc::Receiver<StreamCommand>,
    ) {
        let mut active_stream: Option<cpal::Stream> = None;
        while let Ok(cmd) = cmd_rx.recv() {
            match cmd {
                StreamCommand::Start(reply) => {
                    active_stream = None;
                    match build_and_play_stream(config, producer, last_error) {
                        Ok((stream, hw_rate)) => {
                            active_stream = Some(stream);
                            let _ = reply.send(Ok(hw_rate));
                        }
                        Err(err) => {
                            let _ = reply.send(Err(err));
                        }
                    }
                }
                StreamCommand::Stop(reply) => {
                    active_stream = None;
                    let _ = reply.send(());
                }
                StreamCommand::Rebind(reply) => {
                    drop(active_stream.take());
                    match build_and_play_stream(config, producer, last_error) {
                        Ok((stream, hw_rate)) => {
                            active_stream = Some(stream);
                            let _ = reply.send(Ok(hw_rate));
                        }
                        Err(err) => {
                            let _ = reply.send(Err(err));
                        }
                    }
                }
            }
        }
        drop(active_stream);
    }

    fn build_and_play_stream(
        config: &AudioDeviceConfig,
        producer: &FrameRingProducer,
        last_error: &Arc<Mutex<Option<String>>>,
    ) -> Result<(cpal::Stream, u32), AudioError> {
        let host = cpal::default_host();
        let device = if let Some(ref wanted) = config.input_device_name {
            host.input_devices()
                .map_err(|e| AudioError::DeviceUnavailable(e.to_string()))?
                .find(|d| d.name().ok().as_deref() == Some(wanted.as_str()))
                .ok_or_else(|| {
                    AudioError::DeviceUnavailable(format!("input device not found: {wanted}"))
                })?
        } else {
            host.default_input_device().ok_or_else(|| {
                AudioError::DeviceUnavailable("no default input audio device".to_owned())
            })?
        };

        let supported = device
            .default_input_config()
            .map_err(|e| AudioError::DeviceUnavailable(e.to_string()))?;
        let hw_rate = supported.sample_rate().0;
        let channels = usize::from(supported.channels());
        let stream_config: cpal::StreamConfig = supported.clone().into();
        let frame_samples =
            frame_samples_for_rate(config.target_sample_rate, config.frame_duration_ms).max(1);

        let state = Arc::new(Mutex::new(CallbackState {
            resampler: Resampler::new(
                hw_rate,
                config.target_sample_rate,
                ResampleQuality::default(),
            )?,
            channels,
            frame_samples,
            target_rate: config.target_sample_rate,
            pending_f32: Vec::with_capacity(frame_samples * 2),
            clock: MonotonicClock::realtime(),
            sequence: 0,
        }));

        let prod = producer.clone();
        let err_slot = Arc::clone(last_error);
        let err_fn = move |err: cpal::StreamError| {
            if let Ok(mut guard) = err_slot.lock() {
                *guard = Some(err.to_string());
            }
        };

        let push_f32_chunk = move |interleaved: &[f32]| {
            let Ok(mut st) = state.lock() else {
                return;
            };
            let mono = interleaved_to_mono_f32(interleaved, st.channels);
            let resampled = st.resampler.process_f32(&mono);
            st.pending_f32.extend_from_slice(&resampled);
            let frame_len = st.frame_samples;
            while st.pending_f32.len() >= frame_len {
                let frame_slice: Vec<f32> = st.pending_f32.drain(0..frame_len).collect();
                let ts = st.clock.now_us();
                let seq = st.sequence;
                st.sequence = st.sequence.saturating_add(1);
                let frame = Pcm16Frame::from_f32(&frame_slice, st.target_rate, ts, seq);
                let _ = prod.push(frame);
            }
        };

        let stream = match supported.sample_format() {
            cpal::SampleFormat::F32 => device.build_input_stream(
                &stream_config,
                move |data: &[f32], _| push_f32_chunk(data),
                err_fn,
                None,
            ),
            cpal::SampleFormat::I16 => device.build_input_stream(
                &stream_config,
                move |data: &[i16], _| {
                    let converted: Vec<f32> =
                        data.iter().map(|&s| f32::from(s) / 32768.0).collect();
                    push_f32_chunk(&converted);
                },
                err_fn,
                None,
            ),
            cpal::SampleFormat::U16 => device.build_input_stream(
                &stream_config,
                move |data: &[u16], _| {
                    let converted: Vec<f32> = data
                        .iter()
                        .map(|&s| (f32::from(s) - 32768.0) / 32768.0)
                        .collect();
                    push_f32_chunk(&converted);
                },
                err_fn,
                None,
            ),
            other => {
                return Err(AudioError::DeviceUnavailable(format!(
                    "unsupported cpal sample format: {other:?}"
                )));
            }
        }
        .map_err(|e| AudioError::DeviceUnavailable(e.to_string()))?;

        stream
            .play()
            .map_err(|e| AudioError::DeviceUnavailable(e.to_string()))?;
        Ok((stream, hw_rate))
    }

    #[async_trait]
    impl AudioDeviceBackend for CpalAudioBackend {
        fn backend_name(&self) -> &'static str {
            "cpal"
        }

        fn sample_rate(&self) -> u32 {
            self.config.target_sample_rate
        }

        async fn start(&mut self) -> Result<(), AudioError> {
            let _ = self.send_start()?;
            Ok(())
        }

        async fn stop(&mut self) -> Result<(), AudioError> {
            let (reply_tx, reply_rx) = mpsc::channel();
            {
                let tx = self.cmd_tx.lock().map_err(|_| {
                    AudioError::DeviceUnavailable("cpal command channel poisoned".to_owned())
                })?;
                let _ = tx.send(StreamCommand::Stop(reply_tx));
            }
            let _ = reply_rx.recv();
            Ok(())
        }

        async fn next_frame(&mut self) -> Result<Pcm16Frame, AudioError> {
            if let Ok(mut guard) = self.last_error.lock()
                && let Some(err) = guard.take()
            {
                return Err(AudioError::DeviceUnavailable(err));
            }
            self.ring.try_pop().ok_or_else(|| {
                AudioError::DeviceUnavailable("no captured cpal frame ready".to_owned())
            })
        }

        async fn handle_route_change(
            &mut self,
            event: AudioRouteEvent,
        ) -> Result<RouteRecoveryAction, AudioError> {
            let (headphone, summary) = match &event {
                AudioRouteEvent::DefaultDeviceChanged {
                    device_name,
                    is_headphones,
                } => (*is_headphones, format!("rebound cpal to {device_name}")),
                AudioRouteEvent::BluetoothHfpScoActivated {
                    device_name,
                    sco_sample_rate,
                } => (
                    true,
                    format!(
                        "rebound cpal for Bluetooth HFP/SCO {device_name} ({sco_sample_rate} Hz)"
                    ),
                ),
                AudioRouteEvent::BluetoothA2dpRestored {
                    device_name,
                    sample_rate,
                } => (
                    true,
                    format!(
                        "rebound cpal after Bluetooth A2DP restore {device_name} ({sample_rate} Hz)"
                    ),
                ),
                AudioRouteEvent::StreamDisconnected { reason } => (
                    self.headphone_output,
                    format!("reopened cpal stream after disconnect: {reason}"),
                ),
            };
            self.headphone_output = headphone;
            let hw_rate = self.send_rebind()?;
            Ok(RouteRecoveryAction {
                reinitialized: true,
                headphone_bypass_recommended: headphone,
                active_hardware_rate: hw_rate,
                summary,
            })
        }

        fn is_headphone_output(&self) -> bool {
            self.headphone_output
        }
    }

    #[async_trait]
    impl AudioCapture for CpalAudioBackend {
        async fn read_pcm_frame(&mut self) -> Result<Vec<f32>, AudioError> {
            let frame = self.next_frame().await?;
            Ok(frame.to_f32())
        }
    }
}
