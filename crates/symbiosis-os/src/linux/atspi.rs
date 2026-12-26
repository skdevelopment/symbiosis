//! Pipelined `zbus` AT-SPI2 accessibility client for Linux (Wayland & X11).
//!
//! - Connects to the AT-SPI2 accessibility bus (`org.a11y.Bus.GetAddress` or `AT_SPI_BUS_ADDRESS`).
//! - Walks the active application & window control subtree with bounded depth/node budget.
//! - Maps `ATSPI_ROLE_PASSWORD_TEXT` (`38`) deterministically to [`ControlRole::PasswordField`]
//!   with `is_password = true` so the capture pipeline applies `+4 px` pre-JPEG blackout rects.
//! - Exposes best-effort `org.a11y.atspi.Action` background invocation without ever blocking
//!   foreground input control.

use std::collections::VecDeque;

use async_trait::async_trait;
use symbiosis_protocol::{ControlNode, ControlRole, Rect};
use zbus::zvariant::OwnedObjectPath;

use crate::{A11yDriver, OsError};

/// AT-SPI2 canonical role ID for password entry fields (`ATSPI_ROLE_PASSWORD_TEXT`).
pub const ATSPI_ROLE_PASSWORD_TEXT: u32 = 38;
/// Screen-coordinate space flag for `org.a11y.atspi.Component.GetExtents`.
const ATSPI_COORD_TYPE_SCREEN: u32 = 0;

/// Maximum tree depth walked per focus query to stay within the `<5 ms` Tier-1 budget.
const MAX_WALK_DEPTH: usize = 10;
/// Maximum control nodes collected per focus query.
const MAX_WALK_NODES: usize = 256;

/// AT-SPI2 state bit indices (`AtspiStateType`).
const ATSPI_STATE_ACTIVE: u32 = 1;
const ATSPI_STATE_ENABLED: u32 = 8;
const ATSPI_STATE_FOCUSED: u32 = 12;
const ATSPI_STATE_SENSITIVE: u32 = 25;

/// Maps an AT-SPI2 `Role` enum integer to Symbiosis's cross-OS [`ControlRole`].
pub fn map_atspi_role(role_id: u32) -> (ControlRole, bool) {
    match role_id {
        ATSPI_ROLE_PASSWORD_TEXT => (ControlRole::PasswordField, true),
        22 | 68 | 69 => (ControlRole::Window, false), // FRAME, WINDOW, APPLICATION
        42 | 55 | 43 => (ControlRole::Button, false), // PUSH_BUTTON, TOGGLE_BUTTON, RADIO_BUTTON
        60 | 18 => (ControlRole::TextField, false),   // TEXT, ENTRY
        7 => (ControlRole::CheckBox, false),          // CHECK_BOX
        34..=36 => (ControlRole::MenuItem, false),    // MENU_ITEM, CHECK_MENU_ITEM, RADIO_MENU_ITEM
        86 => (ControlRole::Link, false),             // LINK
        37 => (ControlRole::Tab, false),              // PAGE_TAB
        31 => (ControlRole::ListItem, false),         // LIST_ITEM
        16 | 2 => (ControlRole::Dialog, false),       // DIALOG, ALERT
        _ => (ControlRole::Unknown, false),
    }
}

/// Checks whether a bit is set in an AT-SPI2 `GetState` bitset (`Vec<u32>`).
pub fn atspi_state_has(bitset: &[u32], state_bit: u32) -> bool {
    let word_idx = (state_bit / 32) as usize;
    let bit_mask = 1u32 << (state_bit % 32);
    bitset
        .get(word_idx)
        .is_some_and(|&word| (word & bit_mask) != 0)
}

/// Pipelined async `zbus` AT-SPI2 client.
#[derive(Debug, Default, Clone)]
pub struct AtSpiDriver {
    explicit_bus_address: Option<String>,
}

impl AtSpiDriver {
    pub fn new() -> Self {
        Self {
            explicit_bus_address: None,
        }
    }

    pub fn with_bus_address(address: impl Into<String>) -> Self {
        Self {
            explicit_bus_address: Some(address.into()),
        }
    }

    /// Resolves and connects to the AT-SPI2 accessibility D-Bus.
    async fn connect_a11y_bus(&self) -> Result<zbus::Connection, OsError> {
        let addr = if let Some(explicit) = &self.explicit_bus_address {
            explicit.clone()
        } else if let Ok(env_addr) = std::env::var("AT_SPI_BUS_ADDRESS")
            && !env_addr.trim().is_empty()
        {
            env_addr
        } else {
            let session = zbus::Connection::session().await.map_err(|e| {
                OsError::Driver(format!("failed to connect to D-Bus session bus: {e}"))
            })?;
            let proxy = zbus::Proxy::new(&session, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus")
                .await
                .map_err(|e| OsError::Driver(format!("AT-SPI2 bus proxy error: {e}")))?;
            proxy
                .call::<_, _, String>("GetAddress", &())
                .await
                .map_err(|e| OsError::Driver(format!("org.a11y.Bus.GetAddress failed: {e}")))?
        };

        if addr.trim().is_empty() {
            return Err(OsError::Driver(
                "AT-SPI2 accessibility bus address is empty (toolkit accessibility may be disabled)"
                    .to_owned(),
            ));
        }

        zbus::connection::Builder::address(addr.as_str())
            .map_err(|e| OsError::Driver(format!("invalid AT-SPI2 bus address '{addr}': {e}")))?
            .build()
            .await
            .map_err(|e| OsError::Driver(format!("failed to connect to AT-SPI2 bus: {e}")))
    }

    async fn find_active_window(
        conn: &zbus::Connection,
    ) -> Result<Option<(String, OwnedObjectPath, String)>, OsError> {
        let root_proxy = zbus::Proxy::new(
            conn,
            "org.a11y.atspi.Registry",
            "/org/a11y/atspi/accessible/root",
            "org.a11y.atspi.Accessible",
        )
        .await
        .map_err(|e| OsError::Driver(format!("AT-SPI2 root proxy failed: {e}")))?;

        let apps: Vec<(String, OwnedObjectPath)> = root_proxy
            .call("GetChildren", &())
            .await
            .map_err(|e| OsError::Driver(format!("AT-SPI2 GetChildren(root) failed: {e}")))?;

        for (app_bus, app_path) in apps {
            let Ok(app_proxy) = zbus::Proxy::new(
                conn,
                app_bus.as_str(),
                app_path.as_str(),
                "org.a11y.atspi.Accessible",
            )
            .await
            else {
                continue;
            };
            let Ok(windows) = app_proxy
                .call::<_, _, Vec<(String, OwnedObjectPath)>>("GetChildren", &())
                .await
            else {
                continue;
            };

            for (win_bus, win_path) in windows {
                let Ok(win_proxy) = zbus::Proxy::new(
                    conn,
                    win_bus.as_str(),
                    win_path.as_str(),
                    "org.a11y.atspi.Accessible",
                )
                .await
                else {
                    continue;
                };
                let state: Vec<u32> = win_proxy.call("GetState", &()).await.unwrap_or_default();
                if atspi_state_has(&state, ATSPI_STATE_ACTIVE) {
                    let window_id = format!("{win_bus}:{win_path}");
                    return Ok(Some((win_bus, win_path, window_id)));
                }
            }
        }
        Ok(None)
    }

    /// Walks the active window's accessibility subtree using pipelined D-Bus calls.
    async fn walk_active_window(&self) -> Result<Vec<ControlNode>, OsError> {
        let conn = self.connect_a11y_bus().await?;
        let Some((win_bus, win_path, window_id)) = Self::find_active_window(&conn).await? else {
            return Ok(Vec::new());
        };

        // Breadth-first bounded walk pipelining property queries per node.
        let mut queue = VecDeque::new();
        queue.push_back((win_bus, win_path, 0usize));
        let mut controls = Vec::new();

        while let Some((bus, path, depth)) = queue.pop_front() {
            if controls.len() >= MAX_WALK_NODES || depth > MAX_WALK_DEPTH {
                break;
            }

            let Ok(acc_proxy) = zbus::Proxy::new(
                &conn,
                bus.as_str(),
                path.as_str(),
                "org.a11y.atspi.Accessible",
            )
            .await
            else {
                continue;
            };
            let comp_proxy = zbus::Proxy::new(
                &conn,
                bus.as_str(),
                path.as_str(),
                "org.a11y.atspi.Component",
            )
            .await
            .ok();

            // Pipeline role, name, state, extents, and children concurrently for this node.
            let role_fut = acc_proxy.call::<_, _, u32>("GetRole", &());
            let name_fut = acc_proxy.get_property::<String>("Name");
            let state_fut = acc_proxy.call::<_, _, Vec<u32>>("GetState", &());
            let children_fut = async {
                if depth < MAX_WALK_DEPTH {
                    acc_proxy
                        .call::<_, _, Vec<(String, OwnedObjectPath)>>("GetChildren", &())
                        .await
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            };
            let extents_fut = async {
                if let Some(cp) = &comp_proxy {
                    cp.call::<_, _, (i32, i32, i32, i32)>("GetExtents", &(ATSPI_COORD_TYPE_SCREEN,))
                        .await
                        .ok()
                } else {
                    None
                }
            };

            let (role_res, name_res, state_res, children, extents) =
                tokio::join!(role_fut, name_fut, state_fut, children_fut, extents_fut);

            let role_id = role_res.unwrap_or(0);
            let (role, is_password) = map_atspi_role(role_id);
            let label = name_res.unwrap_or_default();
            let state = state_res.unwrap_or_default();
            let enabled = atspi_state_has(&state, ATSPI_STATE_ENABLED)
                || atspi_state_has(&state, ATSPI_STATE_SENSITIVE);
            let focused = atspi_state_has(&state, ATSPI_STATE_FOCUSED);

            let bounds = match extents {
                Some((x, y, w, h)) if w > 0 && h > 0 => Rect {
                    x,
                    y,
                    width: u32::try_from(w).unwrap_or(0),
                    height: u32::try_from(h).unwrap_or(0),
                },
                _ => Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
            };

            // Always retain password fields (even unlabeled) so +4px blackout never misses them.
            if is_password || !label.is_empty() || bounds.width > 0 {
                controls.push(ControlNode {
                    id: format!("{bus}:{path}"),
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

            for (child_bus, child_path) in children {
                if queue.len() + controls.len() >= MAX_WALK_NODES * 2 {
                    break;
                }
                queue.push_back((child_bus, child_path, depth + 1));
            }
        }

        Ok(controls)
    }

    /// Best-effort non-hijacking background invocation via `org.a11y.atspi.Action.DoAction(0)`.
    ///
    /// Returns `Ok(true)` if the action succeeded in the background, `Ok(false)` if the control
    /// does not support `Action` (caller should fall back transparently to foreground input),
    /// and never blocks foreground control.
    pub async fn try_invoke_background_action(&self, control_id: &str) -> Result<bool, OsError> {
        let Some((bus, path)) = control_id.split_once(':') else {
            return Ok(false);
        };
        let Ok(conn) = self.connect_a11y_bus().await else {
            return Ok(false);
        };
        let Ok(proxy) = zbus::Proxy::new(&conn, bus, path, "org.a11y.atspi.Action").await else {
            return Ok(false);
        };
        let n_actions: i32 = proxy.get_property("NActions").await.unwrap_or(0);
        if n_actions <= 0 {
            return Ok(false);
        }
        let invoked: bool = proxy.call("DoAction", &(0i32,)).await.unwrap_or(false);
        Ok(invoked)
    }
}

#[async_trait]
impl A11yDriver for AtSpiDriver {
    async fn focused_controls(&self) -> Result<Vec<ControlNode>, OsError> {
        self.walk_active_window().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_atspi_password_role_and_states() {
        let (role, is_pwd) = map_atspi_role(ATSPI_ROLE_PASSWORD_TEXT);
        assert_eq!(role, ControlRole::PasswordField);
        assert!(is_pwd);

        let (btn_role, btn_pwd) = map_atspi_role(42);
        assert_eq!(btn_role, ControlRole::Button);
        assert!(!btn_pwd);

        let bitset = vec![(1u32 << ATSPI_STATE_ACTIVE) | (1u32 << ATSPI_STATE_FOCUSED)];
        assert!(atspi_state_has(&bitset, ATSPI_STATE_ACTIVE));
        assert!(atspi_state_has(&bitset, ATSPI_STATE_FOCUSED));
        assert!(!atspi_state_has(&bitset, ATSPI_STATE_ENABLED));
    }
}
