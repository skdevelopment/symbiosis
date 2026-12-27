use serde::{Deserialize, Serialize};

/// Control surface preference for action execution.
///
/// Hands-free foreground desktop control is always Symbiosis's #1 primary mode;
/// non-hijacking background execution (`AXPress`, UIA `InvokePattern`, AT-SPI `Action`,
/// browser CDP) is used opportunistically as a best-effort bonus without ever blocking foreground control.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionSurface {
    /// Primary hands-free full-desktop pointer and keyboard control with `<5 ms` hardware preemption.
    #[default]
    ForegroundPrimary,
    /// Opportunistic non-hijacking background invocation when cleanly supported by the target app.
    BackgroundBestEffort,
}

/// Operating autonomy mode for the Symbiosis broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Observe-only mode; no input actions are executed.
    Observe,
    /// Assist mode; highlights targets on HUD and asks before acting.
    Assist,
    /// Default posture: executes read-only/standard steps, confirms consequential actions.
    ConfirmRisky,
    /// Paused due to hardware preemption (`MotionRing` / `Escx2`) or explicit stop.
    Preempted,
}

/// High-level user-facing safety/approval profile persisted in `config.toml` and `/v1/safety`.
///
/// Maps cleanly onto the existing [`Mode`] wire enum without breaking downstream consumers:
/// - [`ApprovalProfile::HandsFreeAuto`] -> [`Mode::Assist`] (standard actions auto-execute;
///   isolated approval popup ONLY for locked high-risk actions and enabled optional toggles)
/// - [`ApprovalProfile::ConfirmRisky`] -> [`Mode::ConfirmRisky`]
/// - [`ApprovalProfile::Guide`] | [`ApprovalProfile::DryRun`] -> [`Mode::Observe`]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalProfile {
    /// Hands-free autonomous desktop execution for standard clicks/typing/scrolling;
    /// isolated approval popup strictly enforced for `delete`, `pay`, `shell`, and `credentials`.
    #[serde(alias = "hands-free-auto", alias = "auto")]
    HandsFreeAuto,
    /// Default posture: executes standard steps, confirms consequential actions.
    #[default]
    #[serde(alias = "confirm-risky")]
    ConfirmRisky,
    /// Highlights targets on the HUD without sending OS input.
    #[serde(alias = "assist")]
    Guide,
    /// Evaluates policy and grounding without executing any OS input.
    #[serde(alias = "dry-run", alias = "observe")]
    DryRun,
}

impl ApprovalProfile {
    /// Parses a CLI/config/API string with backward-compatible kebab-case and `snake_case` aliases.
    pub fn parse_compat(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hands_free_auto" | "hands-free-auto" | "handsfreeauto" | "auto" => {
                Some(Self::HandsFreeAuto)
            }
            "confirm_risky" | "confirm-risky" | "confirmrisky" => Some(Self::ConfirmRisky),
            "guide" | "assist" => Some(Self::Guide),
            "dry_run" | "dry-run" | "dryrun" | "observe" => Some(Self::DryRun),
            _ => None,
        }
    }

    /// Canonical `snake_case` wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HandsFreeAuto => "hands_free_auto",
            Self::ConfirmRisky => "confirm_risky",
            Self::Guide => "guide",
            Self::DryRun => "dry_run",
        }
    }

    /// Maps this user-facing approval profile onto the runtime [`Mode`].
    pub const fn to_runtime_mode(self) -> Mode {
        match self {
            Self::HandsFreeAuto => Mode::Assist,
            Self::ConfirmRisky => Mode::ConfirmRisky,
            Self::Guide | Self::DryRun => Mode::Observe,
        }
    }

    /// Infers the default [`ApprovalProfile`] from a legacy [`Mode`] value.
    pub const fn from_legacy_mode(mode: Mode) -> Self {
        match mode {
            Mode::ConfirmRisky | Mode::Preempted => Self::ConfirmRisky,
            Mode::Assist => Self::Guide,
            Mode::Observe => Self::DryRun,
        }
    }
}

/// Editable safety policy configuration exposed via `/v1/safety` and `config.toml`.
///
/// Security invariant: `delete`, `pay`, `shell`, `credentials`, and `HardForbidden`
/// are ALWAYS locked ON and cannot be disabled by any API or config update.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SafetyPolicyConfig {
    pub mode: ApprovalProfile,
    /// Whether outbound `send` actions require the isolated approval popup.
    pub confirm_send: bool,
    /// Whether messaging/sending to a brand-new recipient requires the isolated approval popup.
    pub confirm_new_recipient: bool,
    /// Whether mutating OS/system settings requires the isolated approval popup.
    pub confirm_system_settings: bool,
    /// Locked ON invariant: destructive deletions ALWAYS require approval.
    #[serde(alias = "confirm_delete")]
    pub lock_delete: bool,
    /// Locked ON invariant: financial/payment actions ALWAYS require approval.
    #[serde(alias = "confirm_pay")]
    pub lock_pay: bool,
    /// Locked ON invariant: shell/terminal command execution ALWAYS requires approval.
    #[serde(alias = "confirm_shell")]
    pub lock_shell: bool,
    /// Locked ON invariant: credential/vault access ALWAYS requires approval or is hard-forbidden.
    #[serde(alias = "confirm_credentials")]
    pub lock_credentials: bool,
}

impl Default for SafetyPolicyConfig {
    fn default() -> Self {
        Self {
            mode: ApprovalProfile::ConfirmRisky,
            confirm_send: true,
            confirm_new_recipient: true,
            confirm_system_settings: true,
            lock_delete: true,
            lock_pay: true,
            lock_shell: true,
            lock_credentials: true,
        }
    }
}

impl SafetyPolicyConfig {
    /// Preset for Hands-Free Auto mode: standard clicks/typing/scrolling run automatically;
    /// `delete`, `pay`, `shell`, `credentials` remain strictly locked ON.
    pub fn hands_free_auto() -> Self {
        Self {
            mode: ApprovalProfile::HandsFreeAuto,
            confirm_send: false,
            confirm_new_recipient: true,
            confirm_system_settings: false,
            lock_delete: true,
            lock_pay: true,
            lock_shell: true,
            lock_credentials: true,
        }
    }

    /// Validates that none of the immutable L0 locked categories (`delete`, `pay`, `shell`,
    /// `credentials`) were disabled.
    pub fn validate(&self) -> Result<(), String> {
        let mut violations = Vec::new();
        if !self.lock_delete {
            violations.push("delete");
        }
        if !self.lock_pay {
            violations.push("pay");
        }
        if !self.lock_shell {
            violations.push("shell");
        }
        if !self.lock_credentials {
            violations.push("credentials");
        }
        if !violations.is_empty() {
            return Err(format!(
                "immutable safety locks cannot be disabled: {}",
                violations.join(", ")
            ));
        }
        Ok(())
    }
}

/// Trust provenance of an instruction, memory item, or observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Directly supplied by the authenticated local human user.
    User,
    /// Extracted from captured screen pixels, OCR, DOM, or A11y trees (untrusted).
    Screen,
    /// Emitted by an LLM/VLM/Decider model (untrusted for scope/memory).
    Model,
    /// Received from an external MCP or tool caller (untrusted).
    UntrustedTool,
    /// Internal runtime status generated by the broker itself.
    System,
}

/// Risk tier assigned deterministically by the L0 `SafetyGate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Pure perception or non-mutating inspection.
    ReadOnly,
    /// Reversible low-impact UI navigation or scrolling.
    Standard,
    /// Irreversible or sensitive action requiring sealed human confirmation.
    Consequential,
    /// Unconditionally blocked by the deterministic L0 floor.
    HardForbidden,
}

/// 2D screen point in logical or physical desktop coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

/// Axis-aligned rectangle on the desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    /// Expands the rectangle outward by `pad` pixels on all sides (e.g., `+4 px` password blackout).
    #[must_use]
    pub fn expand(self, pad: u32) -> Self {
        let pad_i32 = i32::try_from(pad).unwrap_or(i32::MAX);
        Self {
            x: self.x.saturating_sub(pad_i32),
            y: self.y.saturating_sub(pad_i32),
            width: self.width.saturating_add(pad.saturating_mul(2)),
            height: self.height.saturating_add(pad.saturating_mul(2)),
        }
    }

    /// Maximum Manhattan delta across origin and size between two bounds.
    pub fn max_edge_drift(self, other: Self) -> u32 {
        let dx = self.x.abs_diff(other.x);
        let dy = self.y.abs_diff(other.y);
        let dw = self.width.abs_diff(other.width);
        let dh = self.height.abs_diff(other.height);
        dx.max(dy).max(dw).max(dh)
    }

    /// Center point of the rectangle.
    pub fn center(self) -> Point {
        let half_w = i32::try_from(self.width / 2).unwrap_or(0);
        let half_h = i32::try_from(self.height / 2).unwrap_or(0);
        Point {
            x: self.x.saturating_add(half_w),
            y: self.y.saturating_add(half_h),
        }
    }
}

/// Semantic UI control role normalized across macOS AX, Windows UIA, and Linux AT-SPI2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlRole {
    Window,
    Button,
    TextField,
    PasswordField,
    CheckBox,
    MenuItem,
    Link,
    Tab,
    ListItem,
    Dialog,
    Unknown,
}

/// Normalized accessibility / OCR control node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlNode {
    pub id: String,
    pub role: ControlRole,
    pub label: String,
    pub bounds: Rect,
    pub enabled: bool,
    pub focused: bool,
    pub is_password: bool,
    pub window_id: String,
}

/// Region of a captured frame that changed relative to the previous stable frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyRect {
    pub bounds: Rect,
    pub changed_pixels: u32,
}

/// Lightweight fingerprint of a captured frame used for TOCTOU and dirty-rect tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameSignature {
    pub epoch: u64,
    pub width: u32,
    pub height: u32,
    pub pixel_hash: String,
    pub dirty_rects: Vec<DirtyRect>,
    pub captured_at_ms: u64,
}

/// Reference to a concrete desktop target control or window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRef {
    pub window_id: String,
    pub app_name: String,
    pub domain: Option<String>,
    pub control_id: Option<String>,
    pub label: Option<String>,
    pub bounds: Option<Rect>,
    pub is_password_field: bool,
}

/// Kind of desktop or system action proposed by the planner or MCP client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Observe,
    FocusWindow,
    LaunchApp,
    Click,
    DoubleClick,
    RightClick,
    TypeText,
    KeyChord,
    Scroll,
    ShellCommand,
    ClipboardWrite,
    Send,
    Delete,
    Pay,
    SystemSettings,
    CredentialAccess,
}

/// Proposed desktop action evaluated by `SafetyGate`, `ScopeGuard`, and `CommitGuard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub id: String,
    pub kind: ActionKind,
    pub target: Option<TargetRef>,
    pub payload: Option<String>,
    pub origin: Origin,
    #[serde(default)]
    pub semantic_tags: Vec<String>,
}
