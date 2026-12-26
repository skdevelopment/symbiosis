//! Cross-platform desktop perception, input, preemption, and secret-storage traits
//! covering macOS 14+, Windows 10/11, and Linux (Wayland + X11 first-class).

pub mod drivers;
pub mod fake;
pub mod perception;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use symbiosis_protocol::{Action, ControlNode, FrameSignature, Point, Rect};
use thiserror::Error;

pub use fake::FakeDesktop;
pub use perception::{
    CaretFlickerDetector, MotionRing, PASSWORD_BLACKOUT_PAD_PX, password_blackout_rects,
};

/// Operating system / display server target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsTarget {
    MacOs,
    Windows,
    LinuxWayland,
    LinuxX11,
    Fake,
}

/// Capability matrix reported by the active OS driver (used by `symbiosis doctor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsCapabilities {
    pub target: OsTarget,
    pub capture_backend: &'static str,
    pub a11y_backend: &'static str,
    pub input_backend: &'static str,
    pub background_bonus_backend: &'static str,
    pub overlay_backend: &'static str,
    pub secret_store_backend: &'static str,
    pub supports_foreground_control: bool,
    pub supports_approval_capture_exclusion: bool,
    pub rejects_plaintext_secret_fallback: bool,
}

/// Captured frame metadata plus password/vault blackout regions applied before encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedFrame {
    pub signature: FrameSignature,
    pub blackout_rects: Vec<Rect>,
    pub active_window_id: String,
    pub active_app_name: String,
}

/// Physical hardware preemption event (<5 ms target).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreemptionSignal {
    PhysicalMouseTakeover {
        displacement_px: u32,
        latency_us: u64,
    },
    DoubleEscape {
        latency_us: u64,
    },
    TripleClap {
        latency_us: u64,
    },
}

/// OS driver errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OsError {
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("unsupported on current OS target: {0}")]
    Unsupported(String),
    #[error("refusing insecure plaintext secret store fallback on Linux")]
    WeakPlaintextSecretStoreRejected,
    #[error("secret '{0}' not found")]
    SecretNotFound(String),
    #[error("driver failure: {0}")]
    Driver(String),
}

#[async_trait]
pub trait CaptureDriver: Send + Sync {
    async fn capture_frame(&self) -> Result<CapturedFrame, OsError>;
}

#[async_trait]
pub trait A11yDriver: Send + Sync {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError>;
}

#[async_trait]
pub trait InputDriver: Send + Sync {
    async fn execute(&self, action: &Action) -> Result<(), OsError>;
    async fn move_cursor(&self, point: Point) -> Result<(), OsError>;
    async fn release_all_owned_inputs(&self) -> Result<(), OsError>;
}

#[async_trait]
pub trait PreemptionMonitor: Send + Sync {
    async fn poll_preemption(&self) -> Option<PreemptionSignal>;
}

#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn put_secret(&self, key: &str, value: &str) -> Result<(), OsError>;
    async fn get_secret(&self, key: &str) -> Result<String, OsError>;
    async fn delete_secret(&self, key: &str) -> Result<(), OsError>;
}

/// Unified cross-platform desktop driver combining capture, A11y, input, and preemption.
pub trait DesktopDriver: CaptureDriver + A11yDriver + InputDriver + PreemptionMonitor {
    fn capabilities(&self) -> OsCapabilities;
}

/// Detects the current host OS / display-server capability descriptor.
pub fn host_capabilities() -> OsCapabilities {
    #[cfg(target_os = "macos")]
    {
        drivers::macos::capabilities()
    }
    #[cfg(target_os = "windows")]
    {
        drivers::windows::capabilities()
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            drivers::linux::wayland::capabilities()
        } else {
            drivers::linux::x11::capabilities()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        OsCapabilities {
            target: OsTarget::Fake,
            capture_backend: "fake",
            a11y_backend: "fake",
            input_backend: "fake",
            background_bonus_backend: "none",
            overlay_backend: "headless",
            secret_store_backend: "memory",
            supports_foreground_control: true,
            supports_approval_capture_exclusion: false,
            rejects_plaintext_secret_fallback: true,
        }
    }
}
