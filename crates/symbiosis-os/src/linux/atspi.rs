//! Pipelined `zbus` AT-SPI2 accessibility client for Linux (Wayland & X11).
//!
//! - Caches the AT-SPI2 accessibility bus connection (`org.a11y.Bus.GetAddress` or `AT_SPI_BUS_ADDRESS`).
//! - Walks the active application & window control subtree with bounded depth/node budget and tight
//!   per-app timeouts (`150 ms`) so a hung application cannot freeze `capture_frame()`.
//! - Uses exact verified `atspi-constants.h` enum IDs (`ATSPI_ROLE_PASSWORD_TEXT = 40`,
//!   `ATSPI_STATE_SENSITIVE = 24`, etc.) so password fields are always masked `+4 px` before vision encoding.
//! - Exposes best-effort `org.a11y.atspi.Action` background invocation without ever blocking
//!   foreground input control.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use symbiosis_protocol::{ControlNode, ControlRole, Rect};
use tokio::sync::Mutex as AsyncMutex;
use zbus::zvariant::OwnedObjectPath;

use crate::{A11yDriver, OsError};

// Verified AT-SPI2 `AtspiRole` constants from `/usr/include/at-spi-2.0/atspi/atspi-constants.h`.
pub const ATSPI_ROLE_ALERT: u32 = 2;
pub const ATSPI_ROLE_CHECK_BOX: u32 = 7;
pub const ATSPI_ROLE_CHECK_MENU_ITEM: u32 = 8;
pub const ATSPI_ROLE_DIALOG: u32 = 16;
pub const ATSPI_ROLE_FRAME: u32 = 23;
pub const ATSPI_ROLE_LIST_ITEM: u32 = 32;
pub const ATSPI_ROLE_MENU_ITEM: u32 = 35;
pub const ATSPI_ROLE_PAGE_TAB: u32 = 37;
/// AT-SPI2 canonical role ID for password entry fields (`ATSPI_ROLE_PASSWORD_TEXT = 40`).
pub const ATSPI_ROLE_PASSWORD_TEXT: u32 = 40;
pub const ATSPI_ROLE_PUSH_BUTTON: u32 = 43;
pub const ATSPI_ROLE_RADIO_BUTTON: u32 = 44;
pub const ATSPI_ROLE_RADIO_MENU_ITEM: u32 = 45;
pub const ATSPI_ROLE_TEXT: u32 = 61;
pub const ATSPI_ROLE_TOGGLE_BUTTON: u32 = 62;
pub const ATSPI_ROLE_WINDOW: u32 = 69;
pub const ATSPI_ROLE_APPLICATION: u32 = 75;
pub const ATSPI_ROLE_ENTRY: u32 = 79;
pub const ATSPI_ROLE_LINK: u32 = 88;

/// Screen-coordinate space flag for `org.a11y.atspi.Component.GetExtents`.
const ATSPI_COORD_TYPE_SCREEN: u32 = 0;

/// Maximum tree depth walked per focus query to stay within the Tier-1 budget.
const MAX_WALK_DEPTH: usize = 12;
/// Maximum control nodes collected per focus query.
const MAX_WALK_NODES: usize = 200;
/// Tight per-app / per-call D-Bus timeout so a hung Electron/GTK client cannot freeze capture.
const PER_APP_PROBE_TIMEOUT: Duration = Duration::from_millis(35);
/// Per-node pipelined property query timeout.
const PER_NODE_PROBE_TIMEOUT: Duration = Duration::from_millis(20);
/// Overall active-window walk budget (strictly <= 100 ms cap for snappy live tools).
const WALK_TOTAL_TIMEOUT: Duration = Duration::from_millis(100);

// Verified AT-SPI2 `AtspiStateType` bit indices from `atspi-constants.h`.
pub const ATSPI_STATE_ACTIVE: u32 = 1;
pub const ATSPI_STATE_ENABLED: u32 = 8;
pub const ATSPI_STATE_FOCUSED: u32 = 12;
pub const ATSPI_STATE_SENSITIVE: u32 = 24;

/// Maps an AT-SPI2 `AtspiRole` enum integer to Symbiosis's cross-OS [`ControlRole`].
pub fn map_atspi_role(role_id: u32) -> (ControlRole, bool) {
    match role_id {
        ATSPI_ROLE_PASSWORD_TEXT => (ControlRole::PasswordField, true),
        ATSPI_ROLE_FRAME | ATSPI_ROLE_WINDOW | ATSPI_ROLE_APPLICATION => {
            (ControlRole::Window, false)
        }
        ATSPI_ROLE_PUSH_BUTTON | ATSPI_ROLE_RADIO_BUTTON | ATSPI_ROLE_TOGGLE_BUTTON => {
            (ControlRole::Button, false)
        }
        ATSPI_ROLE_TEXT | ATSPI_ROLE_ENTRY => (ControlRole::TextField, false),
        ATSPI_ROLE_CHECK_BOX => (ControlRole::CheckBox, false),
        ATSPI_ROLE_MENU_ITEM | ATSPI_ROLE_CHECK_MENU_ITEM | ATSPI_ROLE_RADIO_MENU_ITEM => {
            (ControlRole::MenuItem, false)
        }
        ATSPI_ROLE_LINK => (ControlRole::Link, false),
        ATSPI_ROLE_PAGE_TAB => (ControlRole::Tab, false),
        ATSPI_ROLE_LIST_ITEM => (ControlRole::ListItem, false),
        ATSPI_ROLE_DIALOG | ATSPI_ROLE_ALERT => (ControlRole::Dialog, false),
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

/// Pipelined async `zbus` AT-SPI2 client with cached accessibility bus connection.
#[derive(Debug, Clone)]
pub struct AtSpiDriver {
    explicit_bus_address: Option<String>,
    cached_conn: Arc<AsyncMutex<Option<zbus::Connection>>>,
}

impl Default for AtSpiDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl AtSpiDriver {
    pub fn new() -> Self {
        Self {
            explicit_bus_address: None,
            cached_conn: Arc::new(AsyncMutex::new(None)),
        }
    }

    pub fn with_bus_address(address: impl Into<String>) -> Self {
        Self {
            explicit_bus_address: Some(address.into()),
            cached_conn: Arc::new(AsyncMutex::new(None)),
        }
    }

    async fn invalidate_cached_connection(&self) {
        let mut guard = self.cached_conn.lock().await;
        *guard = None;
    }

    /// Resolves and connects to the AT-SPI2 accessibility D-Bus, reusing a cached connection.
    async fn connect_a11y_bus(&self) -> Result<zbus::Connection, OsError> {
        let mut guard = self.cached_conn.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }

        let addr = if let Some(explicit) = &self.explicit_bus_address {
            explicit.clone()
        } else if let Ok(env_addr) = std::env::var("AT_SPI_BUS_ADDRESS")
            && !env_addr.trim().is_empty()
        {
            env_addr
        } else {
            let session = tokio::time::timeout(PER_APP_PROBE_TIMEOUT, zbus::Connection::session())
                .await
                .map_err(|_| {
                    OsError::Driver("timed out connecting to D-Bus session bus".to_owned())
                })?
                .map_err(|e| {
                    OsError::Driver(format!("failed to connect to D-Bus session bus: {e}"))
                })?;
            let proxy = zbus::Proxy::new(&session, "org.a11y.Bus", "/org/a11y/bus", "org.a11y.Bus")
                .await
                .map_err(|e| OsError::Driver(format!("AT-SPI2 bus proxy error: {e}")))?;
            tokio::time::timeout(
                PER_APP_PROBE_TIMEOUT,
                proxy.call::<_, _, String>("GetAddress", &()),
            )
            .await
            .map_err(|_| OsError::Driver("org.a11y.Bus.GetAddress timed out".to_owned()))?
            .map_err(|e| OsError::Driver(format!("org.a11y.Bus.GetAddress failed: {e}")))?
        };

        if addr.trim().is_empty() {
            return Err(OsError::Driver(
                "AT-SPI2 accessibility bus address is empty (toolkit accessibility may be disabled)"
                    .to_owned(),
            ));
        }

        let conn = tokio::time::timeout(
            PER_APP_PROBE_TIMEOUT,
            zbus::connection::Builder::address(addr.as_str())
                .map_err(|e| OsError::Driver(format!("invalid AT-SPI2 bus address '{addr}': {e}")))?
                .build(),
        )
        .await
        .map_err(|_| OsError::Driver("timed out connecting to AT-SPI2 bus".to_owned()))?
        .map_err(|e| OsError::Driver(format!("failed to connect to AT-SPI2 bus: {e}")))?;

        *guard = Some(conn.clone());
        Ok(conn)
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

        let apps: Vec<(String, OwnedObjectPath)> =
            tokio::time::timeout(PER_APP_PROBE_TIMEOUT, root_proxy.call("GetChildren", &()))
                .await
                .map_err(|_| OsError::Driver("AT-SPI2 GetChildren(root) timed out".to_owned()))?
                .map_err(|e| OsError::Driver(format!("AT-SPI2 GetChildren(root) failed: {e}")))?;

        let probes = apps
            .into_iter()
            .take(24)
            .map(|(app_bus, app_path)| async move {
                let app_probe = async {
                    let app_proxy = zbus::Proxy::new(
                        conn,
                        app_bus.as_str(),
                        app_path.as_str(),
                        "org.a11y.atspi.Accessible",
                    )
                    .await
                    .ok()?;
                    let windows: Vec<(String, OwnedObjectPath)> =
                        app_proxy.call("GetChildren", &()).await.ok()?;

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
                        let state: Vec<u32> =
                            win_proxy.call("GetState", &()).await.unwrap_or_default();
                        if atspi_state_has(&state, ATSPI_STATE_ACTIVE) {
                            let window_id = format!("{win_bus}:{win_path}");
                            return Some((win_bus, win_path, window_id));
                        }
                    }
                    None
                };
                tokio::time::timeout(PER_APP_PROBE_TIMEOUT, app_probe)
                    .await
                    .ok()
                    .flatten()
            });

        let results = tokio::time::timeout(
            Duration::from_millis(45),
            futures_util::future::join_all(probes),
        )
        .await
        .unwrap_or_default();
        Ok(results.into_iter().flatten().next())
    }

    /// Walks the active window's accessibility subtree using pipelined bounded D-Bus calls.
    #[allow(clippy::too_many_lines)]
    async fn walk_active_window(&self) -> Result<Vec<ControlNode>, OsError> {
        let conn = self.connect_a11y_bus().await?;
        let active_res = Self::find_active_window(&conn).await;
        let active = match active_res {
            Ok(Some(v)) => v,
            Ok(None) => return Ok(Vec::new()),
            Err(err) => {
                self.invalidate_cached_connection().await;
                return Err(err);
            }
        };
        let (win_bus, win_path, window_id) = active;

        let walk_fut = async {
            let mut queue = VecDeque::new();
            queue.push_back((win_bus, win_path, 0usize));
            let mut controls = Vec::new();

            while let Some((bus, path, depth)) = queue.pop_front() {
                if controls.len() >= MAX_WALK_NODES || depth > MAX_WALK_DEPTH {
                    break;
                }

                let node_probe = async {
                    let acc_proxy = zbus::Proxy::new(
                        &conn,
                        bus.as_str(),
                        path.as_str(),
                        "org.a11y.atspi.Accessible",
                    )
                    .await
                    .ok()?;
                    let comp_proxy = zbus::Proxy::new(
                        &conn,
                        bus.as_str(),
                        path.as_str(),
                        "org.a11y.atspi.Component",
                    )
                    .await
                    .ok();

                    let role_fut = acc_proxy.call::<_, _, u32>("GetRole", &());
                    let name_fut = acc_proxy.get_property::<String>("Name");
                    let desc_fut = acc_proxy.get_property::<String>("Description");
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
                            cp.call::<_, _, (i32, i32, i32, i32)>(
                                "GetExtents",
                                &(ATSPI_COORD_TYPE_SCREEN,),
                            )
                            .await
                            .ok()
                        } else {
                            None
                        }
                    };

                    Some(tokio::join!(
                        role_fut,
                        name_fut,
                        desc_fut,
                        state_fut,
                        children_fut,
                        extents_fut
                    ))
                };

                let Ok(Some((role_res, name_res, desc_res, state_res, children, extents))) =
                    tokio::time::timeout(PER_NODE_PROBE_TIMEOUT, node_probe).await
                else {
                    continue;
                };

                let role_id = role_res.unwrap_or(0);
                let (role, is_password) = map_atspi_role(role_id);
                let raw_name = name_res.unwrap_or_default();
                let label = if raw_name.trim().is_empty() {
                    desc_res.unwrap_or_default()
                } else {
                    raw_name
                };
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

            controls
        };

        let controls = tokio::time::timeout(WALK_TOTAL_TIMEOUT, walk_fut)
            .await
            .unwrap_or_default();
        Ok(controls)
    }

    /// Best-effort non-hijacking background invocation via `org.a11y.atspi.Action.DoAction(0)`.
    pub async fn try_invoke_background_action(&self, control_id: &str) -> Result<bool, OsError> {
        let Some((bus, path)) = control_id.split_once(':') else {
            return Ok(false);
        };
        let Ok(conn) = self.connect_a11y_bus().await else {
            return Ok(false);
        };
        let invoke_fut = async {
            let proxy = zbus::Proxy::new(&conn, bus, path, "org.a11y.atspi.Action")
                .await
                .ok()?;
            let n_actions: i32 = proxy.get_property("NActions").await.unwrap_or(0);
            if n_actions <= 0 {
                return Some(false);
            }
            let invoked: bool = proxy.call("DoAction", &(0i32,)).await.unwrap_or(false);
            Some(invoked)
        };
        let invoked = tokio::time::timeout(PER_APP_PROBE_TIMEOUT, invoke_fut)
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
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
    fn verifies_exact_atspi_spec_role_and_state_ids() {
        // Exact IDs from `/usr/include/at-spi-2.0/atspi/atspi-constants.h`:
        assert_eq!(ATSPI_ROLE_ALERT, 2);
        assert_eq!(ATSPI_ROLE_CHECK_BOX, 7);
        assert_eq!(ATSPI_ROLE_CHECK_MENU_ITEM, 8);
        assert_eq!(ATSPI_ROLE_DIALOG, 16);
        assert_eq!(ATSPI_ROLE_FRAME, 23);
        assert_eq!(ATSPI_ROLE_LIST_ITEM, 32);
        assert_eq!(ATSPI_ROLE_MENU_ITEM, 35);
        assert_eq!(ATSPI_ROLE_PAGE_TAB, 37);
        assert_eq!(ATSPI_ROLE_PASSWORD_TEXT, 40);
        assert_eq!(ATSPI_ROLE_PUSH_BUTTON, 43);
        assert_eq!(ATSPI_ROLE_RADIO_BUTTON, 44);
        assert_eq!(ATSPI_ROLE_RADIO_MENU_ITEM, 45);
        assert_eq!(ATSPI_ROLE_TEXT, 61);
        assert_eq!(ATSPI_ROLE_TOGGLE_BUTTON, 62);
        assert_eq!(ATSPI_ROLE_WINDOW, 69);
        assert_eq!(ATSPI_ROLE_APPLICATION, 75);
        assert_eq!(ATSPI_ROLE_ENTRY, 79);
        assert_eq!(ATSPI_ROLE_LINK, 88);

        assert_eq!(ATSPI_STATE_ACTIVE, 1);
        assert_eq!(ATSPI_STATE_ENABLED, 8);
        assert_eq!(ATSPI_STATE_FOCUSED, 12);
        assert_eq!(ATSPI_STATE_SENSITIVE, 24);

        // Role 40 is PASSWORD_TEXT; role 38 (PAGE_TAB_LIST) must NEVER be misclassified as password!
        assert_eq!(map_atspi_role(40), (ControlRole::PasswordField, true));
        assert_eq!(map_atspi_role(38), (ControlRole::Unknown, false));

        assert_eq!(map_atspi_role(23), (ControlRole::Window, false));
        assert_eq!(map_atspi_role(69), (ControlRole::Window, false));
        assert_eq!(map_atspi_role(75), (ControlRole::Window, false));
        assert_eq!(map_atspi_role(43), (ControlRole::Button, false));
        assert_eq!(map_atspi_role(44), (ControlRole::Button, false));
        assert_eq!(map_atspi_role(62), (ControlRole::Button, false));
        assert_eq!(map_atspi_role(61), (ControlRole::TextField, false));
        assert_eq!(map_atspi_role(79), (ControlRole::TextField, false));
        assert_eq!(map_atspi_role(7), (ControlRole::CheckBox, false));
        assert_eq!(map_atspi_role(8), (ControlRole::MenuItem, false));
        assert_eq!(map_atspi_role(35), (ControlRole::MenuItem, false));
        assert_eq!(map_atspi_role(45), (ControlRole::MenuItem, false));
        assert_eq!(map_atspi_role(88), (ControlRole::Link, false));
        assert_eq!(map_atspi_role(37), (ControlRole::Tab, false));
        assert_eq!(map_atspi_role(32), (ControlRole::ListItem, false));
        assert_eq!(map_atspi_role(16), (ControlRole::Dialog, false));
        assert_eq!(map_atspi_role(2), (ControlRole::Dialog, false));

        // State 24 is SENSITIVE; state 25 (SHOWING) must not trigger sensitive.
        let showing_only = vec![1u32 << 25];
        assert!(!atspi_state_has(&showing_only, ATSPI_STATE_SENSITIVE));
        let sensitive = vec![(1u32 << ATSPI_STATE_ACTIVE) | (1u32 << ATSPI_STATE_SENSITIVE)];
        assert!(atspi_state_has(&sensitive, ATSPI_STATE_ACTIVE));
        assert!(atspi_state_has(&sensitive, ATSPI_STATE_SENSITIVE));
        assert!(!atspi_state_has(&sensitive, ATSPI_STATE_ENABLED));
    }
}
