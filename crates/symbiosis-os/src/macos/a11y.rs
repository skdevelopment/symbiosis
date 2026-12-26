//! macOS `AXUIElement` bounded accessibility tree walker.
//!
//! - Detects `AXSecureTextField` (by role or subrole) fail-closed -> [`ControlRole::PasswordField`]
//!   + `is_password = true` for `+4 px` pre-JPEG blackout rects.
//! - Provides best-effort `AXPress` background bonus with front-to-back window occlusion verification,
//!   never blocking foreground control.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;

use symbiosis_protocol::{ControlNode, ControlRole, Point, Rect};

use crate::OsError;
use crate::macos::capture::enumerate_on_screen_windows;
use crate::macos::ffi::{
    AX_ERROR_SUCCESS, AX_VALUE_TYPE_CGPOINT, AX_VALUE_TYPE_CGSIZE, AXIsProcessTrusted,
    AXUIElementCopyAttributeValue, AXUIElementCreateApplication, AXUIElementCreateSystemWide,
    AXUIElementPerformAction, AXValueGetValue, CFArrayGetCount, CFArrayGetTypeID,
    CFArrayGetValueAtIndex, CFGetTypeID, CFRetain, CFTypeRef, CGPoint, CGSize, OwnedCf, cf_bool,
    cf_string, cf_string_to_rust,
};

const MAX_AX_DEPTH: usize = 8;
const MAX_AX_NODES: usize = 256;

/// Maps macOS `AXRole` / `AXSubrole` strings to Symbiosis [`ControlRole`] + `is_password`.
pub fn map_ax_role(role: &str, subrole: &str) -> (ControlRole, bool) {
    if role == "AXSecureTextField" || subrole == "AXSecureTextField" {
        return (ControlRole::PasswordField, true);
    }
    let mapped = match role {
        "AXWindow" | "AXApplication" => ControlRole::Window,
        "AXButton" | "AXPopUpButton" | "AXRadioButton" => ControlRole::Button,
        "AXTextField" | "AXTextArea" | "AXComboBox" | "AXSearchField" => ControlRole::TextField,
        "AXCheckBox" => ControlRole::CheckBox,
        "AXMenuItem" | "AXMenuBarItem" => ControlRole::MenuItem,
        "AXLink" => ControlRole::Link,
        "AXTab" | "AXTabGroup" => ControlRole::Tab,
        "AXRow" | "AXCell" | "AXStaticText" => ControlRole::ListItem,
        "AXSheet" | "AXDialog" => ControlRole::Dialog,
        _ => ControlRole::Unknown,
    };
    (mapped, false)
}

#[allow(unsafe_code)]
fn copy_ax_attr(elem: CFTypeRef, attr: &str) -> Option<OwnedCf> {
    let key = cf_string(attr)?;
    let mut out: CFTypeRef = ptr::null();
    // SAFETY: `elem` and `key` are valid CF objects; on success `out` is an owned CFTypeRef.
    let err = unsafe { AXUIElementCopyAttributeValue(elem, key.as_ptr(), &raw mut out) };
    if err == AX_ERROR_SUCCESS {
        OwnedCf::new(out)
    } else {
        None
    }
}

#[allow(unsafe_code)]
fn read_ax_bounds(elem: CFTypeRef) -> Rect {
    let mut pos = CGPoint::default();
    let mut size = CGSize::default();
    if let Some(pos_val) = copy_ax_attr(elem, "AXPosition") {
        // SAFETY: `pos_val` is an AXValueRef; `AXValueGetValue` checks type before writing `CGPoint`.
        unsafe {
            let _ = AXValueGetValue(
                pos_val.as_ptr(),
                AX_VALUE_TYPE_CGPOINT,
                ptr::addr_of_mut!(pos).cast::<c_void>(),
            );
        }
    }
    if let Some(size_val) = copy_ax_attr(elem, "AXSize") {
        // SAFETY: `size_val` is an AXValueRef; `AXValueGetValue` checks type before writing `CGSize`.
        unsafe {
            let _ = AXValueGetValue(
                size_val.as_ptr(),
                AX_VALUE_TYPE_CGSIZE,
                ptr::addr_of_mut!(size).cast::<c_void>(),
            );
        }
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Rect {
        x: pos.x as i32,
        y: pos.y as i32,
        width: size.width.max(0.0) as u32,
        height: size.height.max(0.0) as u32,
    }
}

/// Checks whether a screen point in `target_pid`'s window is occluded by any higher-z window.
pub fn is_point_occluded(target_pid: u32, point: Point) -> bool {
    let self_pid = std::process::id();
    for win in enumerate_on_screen_windows() {
        if win.layer != 0 || win.owner_pid == self_pid {
            continue;
        }
        if win.owner_pid == target_pid {
            return false;
        }
        let b = win.bounds;
        let x_in =
            point.x >= b.x && point.x < b.x.saturating_add(i32::try_from(b.width).unwrap_or(0));
        let y_in =
            point.y >= b.y && point.y < b.y.saturating_add(i32::try_from(b.height).unwrap_or(0));
        if x_in && y_in {
            return true;
        }
    }
    false
}

/// macOS `AXUIElement` accessibility driver.
#[derive(Debug, Default, Clone)]
pub struct MacOsA11y;

impl MacOsA11y {
    pub fn new() -> Self {
        Self
    }

    /// Walks the focused application's focused window controls with bounded depth & count.
    #[allow(unsafe_code)]
    pub fn walk_focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        // SAFETY: `AXIsProcessTrusted` queries TCC Accessibility permission.
        if !unsafe { AXIsProcessTrusted() } {
            return Err(OsError::PermissionDenied(
                "macOS Accessibility permission not granted (enable in System Settings -> Privacy & Security -> Accessibility)".to_owned(),
            ));
        }

        // SAFETY: `AXUIElementCreateSystemWide` returns an owned `AXUIElementRef`.
        let Some(sys_wide) = OwnedCf::new(unsafe { AXUIElementCreateSystemWide() }) else {
            return Err(OsError::Driver(
                "AXUIElementCreateSystemWide returned null".to_owned(),
            ));
        };

        let Some(focused_app) = copy_ax_attr(sys_wide.as_ptr(), "AXFocusedApplication") else {
            return Ok(Vec::new());
        };
        let focused_window =
            copy_ax_attr(focused_app.as_ptr(), "AXFocusedWindow").unwrap_or(focused_app);

        let window_title = copy_ax_attr(focused_window.as_ptr(), "AXTitle")
            .and_then(|v| cf_string_to_rust(v.as_ptr()))
            .unwrap_or_else(|| "ax-window".to_owned());
        let window_id = format!("ax:{window_title}");

        let mut controls = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back((focused_window, 0usize, 0usize));
        let mut next_id = 1usize;

        while let Some((elem, depth, node_idx)) = queue.pop_front() {
            if controls.len() >= MAX_AX_NODES || depth > MAX_AX_DEPTH {
                break;
            }

            let role_str = copy_ax_attr(elem.as_ptr(), "AXRole")
                .and_then(|v| cf_string_to_rust(v.as_ptr()))
                .unwrap_or_default();
            let subrole_str = copy_ax_attr(elem.as_ptr(), "AXSubrole")
                .and_then(|v| cf_string_to_rust(v.as_ptr()))
                .unwrap_or_default();
            let (role, is_password) = map_ax_role(&role_str, &subrole_str);

            let label = copy_ax_attr(elem.as_ptr(), "AXTitle")
                .or_else(|| copy_ax_attr(elem.as_ptr(), "AXDescription"))
                .and_then(|v| cf_string_to_rust(v.as_ptr()))
                .unwrap_or_default();
            let enabled = copy_ax_attr(elem.as_ptr(), "AXEnabled")
                .and_then(|v| cf_bool(v.as_ptr()))
                .unwrap_or(true);
            let focused = copy_ax_attr(elem.as_ptr(), "AXFocused")
                .and_then(|v| cf_bool(v.as_ptr()))
                .unwrap_or(false);
            let bounds = read_ax_bounds(elem.as_ptr());

            if is_password || !label.is_empty() || bounds.width > 0 {
                controls.push(ControlNode {
                    id: format!("ax-node-{node_idx}"),
                    role,
                    label: if is_password {
                        "[REDACTED_PASSWORD_FIELD]".to_owned()
                    } else {
                        label
                    },
                    bounds,
                    enabled,
                    focused,
                    is_password,
                    window_id: window_id.clone(),
                });
            }

            if depth < MAX_AX_DEPTH
                && let Some(children_cf) = copy_ax_attr(elem.as_ptr(), "AXChildren")
            {
                // SAFETY: Verifies `CFArrayGetTypeID()` and retains each child before enqueueing.
                unsafe {
                    if CFGetTypeID(children_cf.as_ptr()) == CFArrayGetTypeID() {
                        let count = CFArrayGetCount(children_cf.as_ptr());
                        for i in 0..count {
                            if queue.len() + controls.len() >= MAX_AX_NODES * 2 {
                                break;
                            }
                            let child = CFArrayGetValueAtIndex(children_cf.as_ptr(), i);
                            if !child.is_null() {
                                let retained = CFRetain(child);
                                if let Some(owned) = OwnedCf::new(retained) {
                                    queue.push_back((owned, depth + 1, next_id));
                                    next_id += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(controls)
    }

    /// Best-effort `AXPress` background bonus with occlusion verification.
    ///
    /// Returns `Ok(true)` if `AXPress` succeeded on an unoccluded matching label, or `Ok(false)`
    /// so the caller falls back transparently to foreground `CGEvent` clicking.
    #[allow(unsafe_code)]
    pub fn try_ax_press_for_pid(&self, pid: u32, target_label: &str, target_point: Point) -> bool {
        if !unsafe { AXIsProcessTrusted() } || is_point_occluded(pid, target_point) {
            return false;
        }
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        let Some(app) = OwnedCf::new(unsafe { AXUIElementCreateApplication(pid_i32) }) else {
            return false;
        };
        let Some(win) = copy_ax_attr(app.as_ptr(), "AXFocusedWindow") else {
            return false;
        };
        let Some(press_action) = cf_string("AXPress") else {
            return false;
        };

        let mut queue = VecDeque::new();
        queue.push_back((win, 0usize));
        let mut visited = 0usize;
        while let Some((elem, depth)) = queue.pop_front() {
            visited += 1;
            if visited > MAX_AX_NODES || depth > MAX_AX_DEPTH {
                break;
            }
            let title = copy_ax_attr(elem.as_ptr(), "AXTitle")
                .or_else(|| copy_ax_attr(elem.as_ptr(), "AXDescription"))
                .and_then(|v| cf_string_to_rust(v.as_ptr()))
                .unwrap_or_default();
            if title == target_label {
                // SAFETY: `elem` and `press_action` are valid CF objects.
                let rc = unsafe { AXUIElementPerformAction(elem.as_ptr(), press_action.as_ptr()) };
                return rc == AX_ERROR_SUCCESS;
            }
            if depth < MAX_AX_DEPTH
                && let Some(children_cf) = copy_ax_attr(elem.as_ptr(), "AXChildren")
            {
                // SAFETY: Verified CFArray children are retained while queued.
                unsafe {
                    if CFGetTypeID(children_cf.as_ptr()) == CFArrayGetTypeID() {
                        let count = CFArrayGetCount(children_cf.as_ptr());
                        for i in 0..count {
                            let child = CFArrayGetValueAtIndex(children_cf.as_ptr(), i);
                            if !child.is_null()
                                && let Some(owned) = OwnedCf::new(CFRetain(child))
                            {
                                queue.push_back((owned, depth + 1));
                            }
                        }
                    }
                }
            }
        }
        false
    }
}
