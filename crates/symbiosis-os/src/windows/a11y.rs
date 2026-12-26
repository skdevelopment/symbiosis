//! Windows 10/11 raw COM `IUIAutomation` accessibility driver executing ALL UIA COM calls
//! (including `probe_uia_available`) on a dedicated Symbiosis MTA (`COINIT_MULTITHREADED`)
//! worker thread — eliminating `RPC_E_CHANGED_MODE` STA/MTA apartment conflicts and deadlocks.

#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::sync::mpsc as std_mpsc;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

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
const UIA_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);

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

enum UiaRequest {
    Probe {
        reply: std_mpsc::SyncSender<Result<(), OsError>>,
    },
    WalkForeground {
        reply: std_mpsc::SyncSender<Result<Vec<ControlNode>, OsError>>,
    },
    Invoke {
        control_id: Option<String>,
        label: String,
        reply: std_mpsc::SyncSender<bool>,
    },
}

fn mta_worker_sender() -> Result<&'static Mutex<std_mpsc::Sender<UiaRequest>>, OsError> {
    static WORKER: OnceLock<Result<Mutex<std_mpsc::Sender<UiaRequest>>, String>> = OnceLock::new();
    let res = WORKER.get_or_init(|| {
        let (tx, rx) = std_mpsc::channel::<UiaRequest>();
        std::thread::Builder::new()
            .name("symbiosis-win-uia-mta".to_owned())
            .spawn(move || uia_mta_thread_main(&rx))
            .map_err(|e| format!("failed spawning dedicated UIA MTA thread: {e}"))?;
        Ok(Mutex::new(tx))
    });
    res.as_ref().map_err(|e| OsError::Driver(e.clone()))
}

fn uia_mta_thread_main(rx: &std_mpsc::Receiver<UiaRequest>) {
    // SAFETY: Dedicated Symbiosis-owned thread initialized strictly once as `COINIT_MULTITHREADED`.
    unsafe {
        let init_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
        let init_ok = init_hr.is_ok();
        let uia_res: Result<IUIAutomation, String> = if init_ok {
            CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("CoCreateInstance(CUIAutomation) failed: {e}"))
        } else {
            Err(format!(
                "CoInitializeEx(COINIT_MULTITHREADED) failed: {init_hr:?}"
            ))
        };

        while let Ok(req) = rx.recv() {
            match req {
                UiaRequest::Probe { reply } => {
                    let res = match &uia_res {
                        Ok(_) => Ok(()),
                        Err(e) => Err(OsError::Driver(e.clone())),
                    };
                    let _ = reply.send(res);
                }
                UiaRequest::WalkForeground { reply } => {
                    let res = match &uia_res {
                        Ok(uia) => walk_foreground_with_uia(uia),
                        Err(e) => Err(OsError::Driver(e.clone())),
                    };
                    let _ = reply.send(res);
                }
                UiaRequest::Invoke {
                    control_id,
                    label,
                    reply,
                } => {
                    let ok = match &uia_res {
                        Ok(uia) => invoke_foreground_with_uia(uia, control_id.as_deref(), &label),
                        Err(_) => false,
                    };
                    let _ = reply.send(ok);
                }
            }
        }

        drop(uia_res);
        if init_ok {
            CoUninitialize();
        }
    }
}

fn walk_foreground_with_uia(uia: &IUIAutomation) -> Result<Vec<ControlNode>, OsError> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return Ok(Vec::new());
        }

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
    }
}

fn collect_cached_uia_nodes(root: IUIAutomationElement, window_id: &str) -> Vec<ControlNode> {
    let mut controls = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(root);
    let mut idx = 0usize;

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

fn invoke_foreground_with_uia(
    uia: &IUIAutomation,
    expected_control_id: Option<&str>,
    target_label: &str,
) -> bool {
    // Require an explicit control_id (`uia-<n>`) so unscoped label-only matches cannot
    // inadvertently invoke the wrong identically labeled button.
    let Some(expected_id) = expected_control_id else {
        return false;
    };

    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return false;
        }
        let Ok(cache_req) = uia.CreateCacheRequest() else {
            return false;
        };
        if cache_req.AddProperty(UIA_NamePropertyId).is_err()
            || cache_req.AddProperty(UIA_IsEnabledPropertyId).is_err()
            || cache_req.AddProperty(UIA_IsPasswordPropertyId).is_err()
            || cache_req
                .AddProperty(UIA_BoundingRectanglePropertyId)
                .is_err()
            || cache_req.AddPattern(UIA_InvokePatternId).is_err()
            || cache_req.SetTreeScope(TreeScope_Subtree).is_err()
        {
            return false;
        }
        let Ok(root) = uia.ElementFromHandleBuildCache(hwnd, &cache_req) else {
            return false;
        };

        let mut queue = VecDeque::new();
        queue.push_back(root);
        let mut idx = 0usize;
        let mut visited = 0usize;
        while let Some(elem) = queue.pop_front() {
            visited += 1;
            if visited > MAX_UIA_NODES {
                break;
            }
            let is_password = elem.CachedIsPassword().is_ok_and(BOOL::as_bool);
            let name = elem
                .CachedName()
                .map_or_else(|_| String::new(), |b| b.to_string());
            let bounds_w = elem
                .CachedBoundingRectangle()
                .map_or(0, |r| r.right.saturating_sub(r.left).max(0));
            let counted = is_password || !name.is_empty() || bounds_w > 0;
            if counted {
                let node_id = format!("uia-{idx}");
                idx += 1;
                let enabled = elem.CachedIsEnabled().is_ok_and(BOOL::as_bool);
                if node_id == expected_id
                    && enabled
                    && !is_password
                    && (target_label.is_empty() || name == target_label)
                    && let Ok(pattern) =
                        elem.GetCachedPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                {
                    return pattern.Invoke().is_ok();
                }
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
        false
    }
}

/// Raw COM `IUIAutomation` driver executing single-round-trip `CacheRequest` walks on a
/// dedicated Symbiosis MTA thread.
#[derive(Debug, Default, Clone)]
pub struct WindowsA11y;

impl WindowsA11y {
    pub fn new() -> Self {
        Self
    }

    /// Walks the foreground window's cached UIA tree on the dedicated MTA thread.
    pub async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        tokio::task::spawn_blocking(|| {
            let sender = mta_worker_sender()?;
            let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
            sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .send(UiaRequest::WalkForeground { reply: reply_tx })
                .map_err(|_| OsError::Driver("UIA MTA worker disconnected".to_owned()))?;
            reply_rx
                .recv_timeout(UIA_REQUEST_TIMEOUT)
                .map_err(|_| OsError::Driver("UIA MTA walk timed out".to_owned()))?
        })
        .await
        .map_err(|e| OsError::Driver(format!("Windows UIA MTA task panicked: {e}")))?
    }

    /// Best-effort non-hijacking `IUIAutomationInvokePattern::Invoke` verified by `control_id`.
    pub async fn try_invoke_background(&self, control_id: Option<String>, label: String) -> bool {
        tokio::task::spawn_blocking(move || {
            let Ok(sender) = mta_worker_sender() else {
                return false;
            };
            let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
            if sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .send(UiaRequest::Invoke {
                    control_id,
                    label,
                    reply: reply_tx,
                })
                .is_err()
            {
                return false;
            }
            reply_rx.recv_timeout(UIA_REQUEST_TIMEOUT).unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }
}

/// Non-blocking probe verifying raw COM `IUIAutomation` (`CUIAutomation`) on the dedicated
/// Symbiosis MTA thread (never colliding with a caller's STA GUI thread).
pub fn probe_uia_available() -> Result<(), OsError> {
    let sender = mta_worker_sender()?;
    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
    sender
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .send(UiaRequest::Probe { reply: reply_tx })
        .map_err(|_| OsError::Driver("UIA MTA worker disconnected".to_owned()))?;
    reply_rx
        .recv_timeout(UIA_REQUEST_TIMEOUT)
        .map_err(|_| OsError::Driver("UIA MTA probe timed out".to_owned()))?
}
