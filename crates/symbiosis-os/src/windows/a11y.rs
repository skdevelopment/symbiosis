//! Windows 10/11 raw COM `IUIAutomation` accessibility driver using single-round-trip
//! `IUIAutomationCacheRequest` on a dedicated MTA (`COINIT_MULTITHREADED`) thread.
//!
//! - Avoids slow managed UIA and per-node cross-process COM round trips.
//! - Scans `CachedIsPassword` so pre-JPEG `+4 px` BGRA blackout covers every password box.
//! - Exposes best-effort `IUIAutomationInvokePattern::Invoke()` background bonus.

#![allow(unsafe_code)]

use std::collections::VecDeque;

use symbiosis_protocol::{ControlNode, ControlRole, Rect};
use windows::Win32::Foundation::BOOL;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationInvokePattern,
    TreeScope_Subtree, UIA_BoundingRectanglePropertyId, UIA_ButtonControlTypeId,
    UIA_CheckBoxControlTypeId, UIA_ControlTypePropertyId, UIA_EditControlTypeId,
    UIA_HasKeyboardFocusPropertyId, UIA_HyperlinkControlTypeId, UIA_InvokePatternId,
    UIA_IsEnabledPropertyId, UIA_IsPasswordPropertyId, UIA_ListItemControlTypeId,
    UIA_MenuItemControlTypeId, UIA_NamePropertyId, UIA_TabItemControlTypeId,
    UIA_WindowControlTypeId,
};
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

use crate::OsError;

const MAX_UIA_NODES: usize = 256;

/// Maps Win32 UIA control type ID + `is_password` flag to [`ControlRole`].
pub fn map_uia_role(control_type_id: i32, is_password: bool) -> ControlRole {
    if is_password {
        return ControlRole::PasswordField;
    }
    if control_type_id == UIA_WindowControlTypeId.0 {
        ControlRole::Window
    } else if control_type_id == UIA_ButtonControlTypeId.0 {
        ControlRole::Button
    } else if control_type_id == UIA_EditControlTypeId.0 {
        ControlRole::TextField
    } else if control_type_id == UIA_CheckBoxControlTypeId.0 {
        ControlRole::CheckBox
    } else if control_type_id == UIA_MenuItemControlTypeId.0 {
        ControlRole::MenuItem
    } else if control_type_id == UIA_HyperlinkControlTypeId.0 {
        ControlRole::Link
    } else if control_type_id == UIA_TabItemControlTypeId.0 {
        ControlRole::Tab
    } else if control_type_id == UIA_ListItemControlTypeId.0 {
        ControlRole::ListItem
    } else {
        ControlRole::Unknown
    }
}

/// Raw COM `IUIAutomation` driver executing single-round-trip `CacheRequest` walks on an MTA thread.
#[derive(Debug, Default, Clone)]
pub struct WindowsA11y;

impl WindowsA11y {
    pub fn new() -> Self {
        Self
    }

    /// Walks the foreground window's cached UIA tree in a single COM round-trip on an MTA worker thread.
    pub async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        tokio::task::spawn_blocking(walk_foreground_uia_mta)
            .await
            .map_err(|e| OsError::Driver(format!("Windows UIA MTA task panicked: {e}")))?
    }

    /// Best-effort non-hijacking `IUIAutomationInvokePattern::Invoke` for a control matching `label`.
    pub async fn try_invoke_background(&self, label: String) -> bool {
        tokio::task::spawn_blocking(move || invoke_foreground_control_mta(&label))
            .await
            .unwrap_or(false)
    }
}

fn walk_foreground_uia_mta() -> Result<Vec<ControlNode>, OsError> {
    // SAFETY: Initializes COM as MTA on this dedicated worker thread, runs a single
    // `ElementFromHandleBuildCache` COM call with `IUIAutomationCacheRequest`, and uninitializes.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let did_init = hr.is_ok();

        let result = (|| -> Result<Vec<ControlNode>, OsError> {
            let hwnd = GetForegroundWindow();
            if hwnd.0.is_null() {
                return Ok(Vec::new());
            }

            let uia: IUIAutomation = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| {
                OsError::Driver(format!("CoCreateInstance(CUIAutomation) failed: {e}"))
            })?;

            let cache_req = uia
                .CreateCacheRequest()
                .map_err(|e| OsError::Driver(format!("CreateCacheRequest failed: {e}")))?;
            cache_req
                .AddProperty(UIA_NamePropertyId)
                .map_err(|e| OsError::Driver(format!("AddProperty(Name) failed: {e}")))?;
            cache_req
                .AddProperty(UIA_ControlTypePropertyId)
                .map_err(|e| OsError::Driver(format!("AddProperty(ControlType) failed: {e}")))?;
            cache_req
                .AddProperty(UIA_BoundingRectanglePropertyId)
                .map_err(|e| OsError::Driver(format!("AddProperty(BoundingRect) failed: {e}")))?;
            cache_req
                .AddProperty(UIA_IsEnabledPropertyId)
                .map_err(|e| OsError::Driver(format!("AddProperty(IsEnabled) failed: {e}")))?;
            cache_req
                .AddProperty(UIA_HasKeyboardFocusPropertyId)
                .map_err(|e| OsError::Driver(format!("AddProperty(HasFocus) failed: {e}")))?;
            cache_req
                .AddProperty(UIA_IsPasswordPropertyId)
                .map_err(|e| OsError::Driver(format!("AddProperty(IsPassword) failed: {e}")))?;
            cache_req
                .SetTreeScope(TreeScope_Subtree)
                .map_err(|e| OsError::Driver(format!("SetTreeScope failed: {e}")))?;

            let root: IUIAutomationElement = uia
                .ElementFromHandleBuildCache(hwnd, &cache_req)
                .map_err(|e| OsError::Driver(format!("ElementFromHandleBuildCache failed: {e}")))?;

            let window_id = format!("hwnd:{:#x}", hwnd.0 as usize);
            Ok(collect_cached_uia_nodes(root, &window_id))
        })();

        if did_init {
            CoUninitialize();
        }
        result
    }
}

fn collect_cached_uia_nodes(root: IUIAutomationElement, window_id: &str) -> Vec<ControlNode> {
    let mut controls = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(root);
    let mut idx = 0usize;

    // SAFETY: Reads strictly cached properties populated during `ElementFromHandleBuildCache`.
    unsafe {
        while let Some(elem) = queue.pop_front() {
            if controls.len() >= MAX_UIA_NODES {
                break;
            }
            let is_password = elem.CachedIsPassword().is_ok_and(BOOL::as_bool);
            let ctrl_type = elem.CachedControlType().map_or(0, |t| t.0);
            let role = map_uia_role(ctrl_type, is_password);
            let name = elem
                .CachedName()
                .map_or_else(|_| String::new(), |b| b.to_string());
            let enabled = elem.CachedIsEnabled().is_ok_and(BOOL::as_bool);
            let focused = elem.CachedHasKeyboardFocus().is_ok_and(BOOL::as_bool);
            let bounds = elem.CachedBoundingRectangle().map_or(
                Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                |r| Rect {
                    x: r.left,
                    y: r.top,
                    width: u32::try_from(r.right.saturating_sub(r.left).max(0)).unwrap_or(0),
                    height: u32::try_from(r.bottom.saturating_sub(r.top).max(0)).unwrap_or(0),
                },
            );

            if is_password || !name.is_empty() || bounds.width > 0 {
                controls.push(ControlNode {
                    id: format!("uia-{idx}"),
                    role,
                    label: if is_password {
                        "[REDACTED_PASSWORD_FIELD]".to_owned()
                    } else {
                        name
                    },
                    bounds,
                    enabled,
                    focused,
                    is_password,
                    window_id: window_id.to_owned(),
                });
                idx += 1;
            }

            if let Ok(children) = elem.GetCachedChildren() {
                let count = children.Length().unwrap_or(0);
                for i in 0..count {
                    if queue.len() + controls.len() >= MAX_UIA_NODES * 2 {
                        break;
                    }
                    if let Ok(child) = children.GetElement(i) {
                        queue.push_back(child);
                    }
                }
            }
        }
    }
    controls
}

fn invoke_foreground_control_mta(target_label: &str) -> bool {
    // SAFETY: Runs best-effort UIA InvokePattern on an MTA thread.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let did_init = hr.is_ok();
        let invoked = (|| -> Option<bool> {
            let hwnd = GetForegroundWindow();
            if hwnd.0.is_null() {
                return Some(false);
            }
            let uia: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok()?;
            let cache_req = uia.CreateCacheRequest().ok()?;
            cache_req.AddProperty(UIA_NamePropertyId).ok()?;
            cache_req.SetTreeScope(TreeScope_Subtree).ok()?;
            let root = uia.ElementFromHandleBuildCache(hwnd, &cache_req).ok()?;

            let mut queue = VecDeque::new();
            queue.push_back(root);
            let mut visited = 0usize;
            while let Some(elem) = queue.pop_front() {
                visited += 1;
                if visited > MAX_UIA_NODES {
                    break;
                }
                if let Ok(name) = elem.CachedName()
                    && name == target_label
                    && let Ok(pattern) =
                        elem.GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                {
                    return Some(pattern.Invoke().is_ok());
                }
                if let Ok(children) = elem.GetCachedChildren() {
                    let count = children.Length().unwrap_or(0);
                    for i in 0..count {
                        if let Ok(child) = children.GetElement(i) {
                            queue.push_back(child);
                        }
                    }
                }
            }
            Some(false)
        })()
        .unwrap_or(false);

        if did_init {
            CoUninitialize();
        }
        invoked
    }
}

/// Non-blocking probe verifying raw COM `IUIAutomation` (`CUIAutomation`) can be instantiated.
pub fn probe_uia_available() -> Result<(), OsError> {
    // SAFETY: Initializes COM on the current thread if needed, instantiates `CUIAutomation`,
    // immediately drops it, and balances `CoUninitialize`.
    unsafe {
        let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let did_init = hr.is_ok();
        let res: Result<IUIAutomation, _> =
            CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER);
        let out = res
            .map(|_| ())
            .map_err(|e| OsError::Driver(format!("CoCreateInstance(CUIAutomation) failed: {e}")));
        if did_init {
            CoUninitialize();
        }
        out
    }
}
