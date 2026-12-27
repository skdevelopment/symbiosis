use std::collections::VecDeque;

use symbiosis_protocol::{ControlNode, ControlRole, Point, Rect};

/// Mandatory +4 px padding around password controls blacked out before JPEG encoding.
pub const PASSWORD_BLACKOUT_PAD_PX: u32 = 4;

/// Computes pre-JPEG blackout rectangles (+4 px) for every password control node.
pub fn password_blackout_rects(controls: &[ControlNode]) -> Vec<Rect> {
    controls
        .iter()
        .filter(|c| c.is_password || c.role == ControlRole::PasswordField)
        .map(|c| c.bounds.expand(PASSWORD_BLACKOUT_PAD_PX))
        .collect()
}

/// 3-frame `A -> B -> A` caret-flicker detector.
///
/// Suppresses blinking text cursors and two-state spinners so they do not spuriously
/// trigger vision re-encoding or mark the desktop as unstable.
#[derive(Debug, Default, Clone)]
pub struct CaretFlickerDetector {
    recent_hashes: VecDeque<String>,
}

impl CaretFlickerDetector {
    pub fn new() -> Self {
        Self {
            recent_hashes: VecDeque::with_capacity(3),
        }
    }

    /// Records the latest frame hash and returns `true` if it completes an `A -> B -> A`
    /// flicker cycle (where `A != B`).
    pub fn push_and_is_flicker(&mut self, frame_hash: impl Into<String>) -> bool {
        let hash = frame_hash.into();
        if self.recent_hashes.len() == 3 {
            self.recent_hashes.pop_front();
        }
        self.recent_hashes.push_back(hash);

        if self.recent_hashes.len() == 3 {
            let a = &self.recent_hashes[0];
            let b = &self.recent_hashes[1];
            let c = &self.recent_hashes[2];
            return a == c && a != b;
        }
        false
    }
}

/// Rolling ring buffer of physical pointer samples for `<5 ms` hardware takeover detection.
///
/// Ignores synthetic movements placed by Symbiosis and fires immediately when cumulative
/// human displacement exceeds `takeover_threshold_px` within `window_ms`.
#[derive(Debug, Clone)]
pub struct MotionRing {
    capacity: usize,
    window_ms: u64,
    takeover_threshold_px: u32,
    min_sample_delta_px: u32,
    samples: VecDeque<(Point, u64)>,
}

impl MotionRing {
    pub fn new(capacity: usize, window_ms: u64, takeover_threshold_px: u32) -> Self {
        Self::with_deadzone(capacity, window_ms, takeover_threshold_px, 0)
    }

    /// Creates a [`MotionRing`] that ignores per-sample micro-jitter `<= min_sample_delta_px`
    /// (filtering optical sensor jitter and fractional `HiDPI` coordinate rounding).
    pub fn with_deadzone(
        capacity: usize,
        window_ms: u64,
        takeover_threshold_px: u32,
        min_sample_delta_px: u32,
    ) -> Self {
        Self {
            capacity: capacity.max(2),
            window_ms,
            takeover_threshold_px,
            min_sample_delta_px,
            samples: VecDeque::with_capacity(capacity.max(2)),
        }
    }

    /// Anchors a fresh cursor baseline without computing displacement from any prior coordinate.
    pub fn anchor_baseline(&mut self, point: Point, timestamp_ms: u64) {
        self.samples.clear();
        self.samples.push_back((point, timestamp_ms));
    }

    /// Records a physical (non-synthetic) mouse coordinate sample and returns `Some(displacement_px)`
    /// if the human has taken over the pointer.
    pub fn record_physical(&mut self, point: Point, timestamp_ms: u64) -> Option<u32> {
        while let Some(&(_, oldest_ts)) = self.samples.front() {
            if timestamp_ms.saturating_sub(oldest_ts) > self.window_ms {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        if self.min_sample_delta_px > 0
            && let Some(&(last_pt, _)) = self.samples.back()
        {
            let step_delta = last_pt
                .x
                .abs_diff(point.x)
                .saturating_add(last_pt.y.abs_diff(point.y));
            if step_delta <= self.min_sample_delta_px {
                return None;
            }
        }
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back((point, timestamp_ms));

        let total_displacement = self.cumulative_manhattan();
        if total_displacement >= self.takeover_threshold_px {
            Some(total_displacement)
        } else {
            None
        }
    }

    pub fn clear(&mut self) {
        self.samples.clear();
    }

    fn cumulative_manhattan(&self) -> u32 {
        let mut total: u32 = 0;
        let mut prev: Option<Point> = None;
        for &(pt, _) in &self.samples {
            if let Some(p) = prev {
                total = total
                    .saturating_add(pt.x.abs_diff(p.x))
                    .saturating_add(pt.y.abs_diff(p.y));
            }
            prev = Some(pt);
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_aba_caret_flicker_without_false_positive_on_real_change() {
        let mut detector = CaretFlickerDetector::new();
        assert!(!detector.push_and_is_flicker("frame-A"));
        assert!(!detector.push_and_is_flicker("frame-B"));
        assert!(detector.push_and_is_flicker("frame-A"));
        assert!(!detector.push_and_is_flicker("frame-C"));
    }

    #[test]
    fn motion_ring_detects_physical_mouse_takeover() {
        let mut ring = MotionRing::new(8, 250, 40);
        assert_eq!(ring.record_physical(Point { x: 100, y: 100 }, 10), None);
        assert_eq!(ring.record_physical(Point { x: 112, y: 105 }, 20), None);
        let takeover = ring.record_physical(Point { x: 150, y: 120 }, 30);
        assert!(takeover.is_some_and(|d| d >= 40));
    }

    #[test]
    fn expands_password_rects_by_4px() {
        let controls = vec![ControlNode {
            id: "pwd-1".to_owned(),
            role: ControlRole::PasswordField,
            label: "Password".to_owned(),
            bounds: Rect {
                x: 100,
                y: 200,
                width: 150,
                height: 30,
            },
            enabled: true,
            focused: true,
            is_password: true,
            window_id: "w1".to_owned(),
        }];
        let rects = password_blackout_rects(&controls);
        assert_eq!(
            rects,
            vec![Rect {
                x: 96,
                y: 196,
                width: 158,
                height: 38
            }]
        );
    }
}
