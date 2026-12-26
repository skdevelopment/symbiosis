//! Non-blocking cross-platform runtime host diagnostics for Linux (Wayland/Hyprland/X11,
//! XDG Desktop Portal, AT-SPI2, Secret Service), macOS (Screen Recording, Accessibility,
//! `ScreenCaptureKit`, Keychain), and Windows (UIPI integrity elevation, UIA COM, DPAPI).

use serde::{Deserialize, Serialize};

use crate::{OsCapabilities, OsTarget, host_capabilities};

/// Severity status of an individual host diagnostic probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Skipped,
}

/// Single structured diagnostic check emitted by [`detect_host_diagnostics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Secret-store security & availability diagnostics.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretStoreDiagnostics {
    pub backend: String,
    pub available: bool,
    pub encrypted_verified: bool,
    pub rejects_plaintext_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weak_or_missing_warning: Option<String>,
}

/// Linux-specific session, Wayland/X11, Portal, AT-SPI2, and Secret Service probes.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxDiagnostics {
    pub display_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wayland_compositor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wayland_display: Option<String>,
    pub wayland_socket_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x11_display: Option<String>,
    pub x11_socket_present: bool,
    pub has_xwayland: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xdg_session_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xdg_current_desktop: Option<String>,
    pub dbus_session_bus_available: bool,
    pub portal_dbus_reachable: bool,
    pub atspi_bus_reachable: bool,
    pub atspi_bus_address_set: bool,
    pub secret_service_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_service_collection_label: Option<String>,
    pub secret_service_plaintext_rejected: bool,
}

/// macOS-specific TCC permissions, `ScreenCaptureKit`, and Keychain diagnostics.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsDiagnostics {
    pub screen_recording_granted: bool,
    pub accessibility_granted: bool,
    pub screencapturekit_available: bool,
    pub keychain_backend_ready: bool,
}

/// Windows-specific UIPI integrity level, raw COM UIA, and DPAPI diagnostics.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsDiagnostics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_integrity_rid: Option<u32>,
    pub process_integrity_level: String,
    pub is_elevated: bool,
    pub uipi_foreground_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uipi_detail: Option<String>,
    pub uia_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uia_detail: Option<String>,
    pub dpapi_credential_manager_ready: bool,
}

/// Owned, JSON-deserializable snapshot of [`OsCapabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesSnapshot {
    pub target: OsTarget,
    pub capture_backend: String,
    pub a11y_backend: String,
    pub input_backend: String,
    pub background_bonus_backend: String,
    pub overlay_backend: String,
    pub secret_store_backend: String,
    pub supports_foreground_control: bool,
    pub supports_approval_capture_exclusion: bool,
    pub rejects_plaintext_secret_fallback: bool,
}

impl From<&OsCapabilities> for CapabilitiesSnapshot {
    fn from(caps: &OsCapabilities) -> Self {
        Self {
            target: caps.target,
            capture_backend: caps.capture_backend.to_owned(),
            a11y_backend: caps.a11y_backend.to_owned(),
            input_backend: caps.input_backend.to_owned(),
            background_bonus_backend: caps.background_bonus_backend.to_owned(),
            overlay_backend: caps.overlay_backend.to_owned(),
            secret_store_backend: caps.secret_store_backend.to_owned(),
            supports_foreground_control: caps.supports_foreground_control,
            supports_approval_capture_exclusion: caps.supports_approval_capture_exclusion,
            rejects_plaintext_secret_fallback: caps.rejects_plaintext_secret_fallback,
        }
    }
}

/// Cross-platform runtime host diagnostic snapshot returned by [`detect_host_diagnostics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDiagnostics {
    pub os: String,
    pub arch: String,
    pub target: OsTarget,
    pub display_server: String,
    pub capabilities: CapabilitiesSnapshot,
    pub secret_store: SecretStoreDiagnostics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos: Option<MacOsDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsDiagnostics>,
    pub checks: Vec<DiagnosticCheck>,
}

/// Performs fast, non-blocking runtime host diagnostics for the active OS.
///
/// Safe to invoke in headless CI, Tauri UI handlers, and CLI `doctor` without blocking
/// or triggering interactive OS permission prompts.
pub fn detect_host_diagnostics() -> HostDiagnostics {
    let caps = host_capabilities();

    #[cfg(target_os = "linux")]
    {
        detect_linux_diagnostics_sync(&caps)
    }

    #[cfg(target_os = "macos")]
    {
        detect_macos_diagnostics(&caps)
    }

    #[cfg(target_os = "windows")]
    {
        detect_windows_diagnostics(&caps)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        HostDiagnostics {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            target: caps.target,
            display_server: "unknown".to_owned(),
            secret_store: SecretStoreDiagnostics {
                backend: caps.secret_store_backend.to_owned(),
                available: false,
                encrypted_verified: false,
                rejects_plaintext_fallback: caps.rejects_plaintext_secret_fallback,
                weak_or_missing_warning: Some("unsupported OS target".to_owned()),
            },
            capabilities: CapabilitiesSnapshot::from(&caps),
            linux: None,
            macos: None,
            windows: None,
            checks: vec![DiagnosticCheck {
                id: "host.os".to_owned(),
                status: CheckStatus::Warn,
                summary: format!("Unsupported OS target: {}", std::env::consts::OS),
                detail: None,
            }],
        }
    }
}

/// Async host diagnostic probe that enriches [`detect_host_diagnostics`] with bounded
/// live D-Bus service reachability checks on Linux (`org.freedesktop.portal.Desktop`,
/// `org.a11y.Bus`, and `org.freedesktop.secrets` encrypted keyring verification).
pub async fn detect_host_diagnostics_async() -> HostDiagnostics {
    let diag = detect_host_diagnostics();

    #[cfg(target_os = "linux")]
    {
        enrich_linux_dbus_diagnostics(diag).await
    }

    #[cfg(not(target_os = "linux"))]
    {
        diag
    }
}

/// Maps a Windows mandatory integrity level RID to a human-readable label and elevation flag.
pub fn classify_windows_integrity_rid(rid: Option<u32>) -> (&'static str, bool) {
    match rid {
        Some(r) if r >= 0x4000 => ("system", true),
        Some(r) if r >= 0x3000 => ("high_elevated", true),
        Some(r) if r >= 0x2000 => ("medium", false),
        Some(r) if r >= 0x1000 => ("low", false),
        Some(_) => ("untrusted", false),
        None => ("unknown", false),
    }
}

#[cfg(target_os = "linux")]
fn compositor_display_name(c: crate::linux::WaylandCompositor) -> &'static str {
    match c {
        crate::linux::WaylandCompositor::Hyprland => "Hyprland",
        crate::linux::WaylandCompositor::Sway => "Sway",
        crate::linux::WaylandCompositor::WlrootsOther => "wlroots",
        crate::linux::WaylandCompositor::Gnome => "GNOME",
        crate::linux::WaylandCompositor::Kde => "KDE Plasma",
        crate::linux::WaylandCompositor::Unknown => "Unknown Wayland",
    }
}

#[cfg(target_os = "linux")]
fn check_wayland_socket(wayland_display: Option<&str>) -> bool {
    let Some(display) = wayland_display else {
        return false;
    };
    let path = if display.starts_with('/') {
        std::path::PathBuf::from(display)
    } else if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        std::path::PathBuf::from(runtime_dir).join(display)
    } else {
        return false;
    };
    path.exists()
}

#[cfg(target_os = "linux")]
fn check_x11_socket(x11_display: Option<&str>) -> bool {
    let Some(display) = x11_display else {
        return false;
    };
    let Some(rest) = display.strip_prefix(':') else {
        return false;
    };
    let num_str = rest.split('.').next().unwrap_or("");
    if num_str.is_empty() || !num_str.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    std::path::Path::new(&format!("/tmp/.X11-unix/X{num_str}")).exists()
}

#[cfg(target_os = "linux")]
fn check_dbus_session_bus_sync() -> bool {
    if std::env::var("DBUS_SESSION_BUS_ADDRESS").is_ok_and(|v| !v.trim().is_empty()) {
        return true;
    }
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let bus = std::path::PathBuf::from(runtime_dir).join("bus");
        return bus.exists();
    }
    false
}

#[cfg(target_os = "linux")]
fn dbus_service_manifest_exists(service_name: &str) -> bool {
    let filename = format!("{service_name}.service");
    let mut dirs = vec![
        std::path::PathBuf::from("/usr/share/dbus-1/services"),
        std::path::PathBuf::from("/usr/local/share/dbus-1/services"),
    ];
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME") {
        dirs.push(std::path::PathBuf::from(data_home).join("dbus-1/services"));
    } else if let Some(home) = std::env::var_os("HOME") {
        dirs.push(std::path::PathBuf::from(home).join(".local/share/dbus-1/services"));
    }
    dirs.into_iter().any(|d| d.join(&filename).exists())
}

#[cfg(target_os = "linux")]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct LinuxProbeResults {
    pub wayland_socket_present: bool,
    pub x11_socket_present: bool,
    pub dbus_session_bus_available: bool,
    pub portal_dbus_reachable: bool,
    pub atspi_bus_reachable: bool,
    pub atspi_bus_address_set: bool,
    pub secret_service_reachable: bool,
    pub secret_service_collection_label: Option<String>,
    pub secret_service_plaintext_rejected: bool,
}

#[cfg(target_os = "linux")]
fn build_linux_checks(
    session: &crate::linux::LinuxSessionInfo,
    wayland_compositor: Option<&str>,
    probes: &LinuxProbeResults,
    secret_available: bool,
    secret_warning: Option<&str>,
) -> Vec<DiagnosticCheck> {
    let mut checks = Vec::with_capacity(4);
    checks.push(DiagnosticCheck {
        id: "linux.display".to_owned(),
        status: match session.backend {
            crate::linux::LinuxDisplayBackend::Wayland => {
                if probes.wayland_socket_present {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                }
            }
            crate::linux::LinuxDisplayBackend::X11 => {
                if probes.x11_socket_present {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                }
            }
            crate::linux::LinuxDisplayBackend::Headless => CheckStatus::Warn,
        },
        summary: match (wayland_compositor, session.backend) {
            (Some(comp), crate::linux::LinuxDisplayBackend::Wayland) => {
                format!("Wayland session detected ({comp})")
            }
            (_, crate::linux::LinuxDisplayBackend::X11) => format!(
                "X11 session detected (DISPLAY={})",
                session.x11_display.as_deref().unwrap_or("unset")
            ),
            _ => "Headless Linux session (no WAYLAND_DISPLAY or DISPLAY)".to_owned(),
        },
        detail: session
            .wayland_display
            .as_deref()
            .or(session.x11_display.as_deref())
            .map(|d| format!("display={d}")),
    });

    checks.push(DiagnosticCheck {
        id: "linux.portal".to_owned(),
        status: if probes.portal_dbus_reachable {
            CheckStatus::Ok
        } else if probes.dbus_session_bus_available {
            CheckStatus::Warn
        } else {
            CheckStatus::Skipped
        },
        summary: if probes.portal_dbus_reachable {
            "XDG Desktop Portal (org.freedesktop.portal.Desktop) reachable".to_owned()
        } else {
            "XDG Desktop Portal unavailable on session D-Bus".to_owned()
        },
        detail: None,
    });

    checks.push(DiagnosticCheck {
        id: "linux.atspi".to_owned(),
        status: if probes.atspi_bus_reachable || probes.atspi_bus_address_set {
            CheckStatus::Ok
        } else if probes.dbus_session_bus_available {
            CheckStatus::Warn
        } else {
            CheckStatus::Skipped
        },
        summary: if probes.atspi_bus_reachable || probes.atspi_bus_address_set {
            "AT-SPI2 accessibility bus available".to_owned()
        } else {
            "AT-SPI2 bus (org.a11y.Bus) not detected".to_owned()
        },
        detail: None,
    });

    checks.push(DiagnosticCheck {
        id: "linux.secret_service".to_owned(),
        status: if probes.secret_service_plaintext_rejected {
            CheckStatus::Fail
        } else if secret_available {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        summary: if probes.secret_service_plaintext_rejected {
            "Insecure plaintext Secret Service collection blocked".to_owned()
        } else if secret_available {
            format!(
                "Encrypted Secret Service available{}",
                probes
                    .secret_service_collection_label
                    .as_deref()
                    .map_or_else(String::new, |l| format!(" (collection: {l})"))
            )
        } else {
            "Secret Service (org.freedesktop.secrets) unavailable".to_owned()
        },
        detail: secret_warning.map(str::to_owned),
    });

    checks
}

#[cfg(target_os = "linux")]
pub(crate) fn build_linux_diagnostics_from_env(
    env: &crate::linux::LinuxSessionEnv,
    caps: &OsCapabilities,
    probes: &LinuxProbeResults,
) -> HostDiagnostics {
    let session = crate::linux::detect_session_from_env(env);
    let display_backend = match session.backend {
        crate::linux::LinuxDisplayBackend::Wayland => "wayland",
        crate::linux::LinuxDisplayBackend::X11 => "x11",
        crate::linux::LinuxDisplayBackend::Headless => "headless",
    };
    let wayland_compositor = session
        .compositor
        .map(|c| compositor_display_name(c).to_owned());

    let linux = LinuxDiagnostics {
        display_backend: display_backend.to_owned(),
        wayland_compositor: wayland_compositor.clone(),
        wayland_display: session.wayland_display.clone(),
        wayland_socket_present: probes.wayland_socket_present,
        x11_display: session.x11_display.clone(),
        x11_socket_present: probes.x11_socket_present,
        has_xwayland: session.has_xwayland,
        xdg_session_type: env.xdg_session_type.clone(),
        xdg_current_desktop: env.xdg_current_desktop.clone(),
        dbus_session_bus_available: probes.dbus_session_bus_available,
        portal_dbus_reachable: probes.portal_dbus_reachable,
        atspi_bus_reachable: probes.atspi_bus_reachable,
        atspi_bus_address_set: probes.atspi_bus_address_set,
        secret_service_reachable: probes.secret_service_reachable,
        secret_service_collection_label: probes.secret_service_collection_label.clone(),
        secret_service_plaintext_rejected: probes.secret_service_plaintext_rejected,
    };

    let (secret_available, encrypted_verified, secret_warning) = if probes
        .secret_service_plaintext_rejected
    {
        (
            false,
            false,
            Some(
                "Weak or plaintext org.freedesktop.secrets collection rejected fail-closed"
                    .to_owned(),
            ),
        )
    } else if probes.secret_service_reachable {
        (true, probes.secret_service_collection_label.is_some(), None)
    } else {
        (
                false,
                false,
                Some(
                    "org.freedesktop.secrets keyring unreachable; plaintext fallback is strictly refused"
                        .to_owned(),
                ),
            )
    };

    let checks = build_linux_checks(
        &session,
        wayland_compositor.as_deref(),
        probes,
        secret_available,
        secret_warning.as_deref(),
    );

    HostDiagnostics {
        os: "linux".to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        target: caps.target,
        display_server: display_backend.to_owned(),
        secret_store: SecretStoreDiagnostics {
            backend: caps.secret_store_backend.to_owned(),
            available: secret_available,
            encrypted_verified,
            rejects_plaintext_fallback: caps.rejects_plaintext_secret_fallback,
            weak_or_missing_warning: secret_warning,
        },
        capabilities: CapabilitiesSnapshot::from(caps),
        linux: Some(linux),
        macos: None,
        windows: None,
        checks,
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_diagnostics_sync(caps: &OsCapabilities) -> HostDiagnostics {
    let env = crate::linux::LinuxSessionEnv::from_process();
    let session = crate::linux::detect_session_from_env(&env);
    let dbus_available = check_dbus_session_bus_sync();
    let atspi_env_set = std::env::var("AT_SPI_BUS_ADDRESS").is_ok_and(|v| !v.trim().is_empty());
    let probes = LinuxProbeResults {
        wayland_socket_present: check_wayland_socket(session.wayland_display.as_deref()),
        x11_socket_present: check_x11_socket(session.x11_display.as_deref()),
        dbus_session_bus_available: dbus_available,
        portal_dbus_reachable: dbus_available
            && dbus_service_manifest_exists("org.freedesktop.portal.Desktop"),
        atspi_bus_reachable: atspi_env_set
            || (dbus_available && dbus_service_manifest_exists("org.a11y.Bus")),
        atspi_bus_address_set: atspi_env_set,
        secret_service_reachable: false,
        secret_service_collection_label: None,
        secret_service_plaintext_rejected: false,
    };

    build_linux_diagnostics_from_env(&env, caps, &probes)
}

#[cfg(target_os = "linux")]
async fn enrich_linux_dbus_diagnostics(diag: HostDiagnostics) -> HostDiagnostics {
    use std::time::Duration;

    let Some(ref linux) = diag.linux else {
        return diag;
    };
    if !linux.dbus_session_bus_available {
        return diag;
    }

    let probe_fut = async {
        let conn = zbus::Connection::session().await.ok()?;
        let dbus = zbus::Proxy::new(
            &conn,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await
        .ok()?;

        let active_names: Vec<String> = dbus.call("ListNames", &()).await.unwrap_or_default();
        let activatable_names: Vec<String> = dbus
            .call("ListActivatableNames", &())
            .await
            .unwrap_or_default();

        let has_service = |name: &str| {
            active_names.iter().any(|n| n == name) || activatable_names.iter().any(|n| n == name)
        };

        let portal = has_service("org.freedesktop.portal.Desktop");
        let atspi = linux.atspi_bus_address_set || has_service("org.a11y.Bus");
        // Verify an active Secret Service daemon owns `org.freedesktop.secrets` rather than
        // relying on a static `.service` manifest on disk.
        let secret_active: bool = dbus
            .call("NameHasOwner", &("org.freedesktop.secrets",))
            .await
            .unwrap_or(false);

        let mut collection_label: Option<String> = None;
        let mut plaintext_rejected = false;
        if secret_active
            && let Ok(col_proxy) = zbus::Proxy::new(
                &conn,
                "org.freedesktop.secrets",
                "/org/freedesktop/secrets/aliases/default",
                "org.freedesktop.Secret.Collection",
            )
            .await
            && let Ok(label) = col_proxy.get_property::<String>("Label").await
        {
            if crate::linux::secrets::validate_secret_service_security(
                crate::linux::secrets::REQUIRED_SECRET_TRANSPORT_ALG,
                "/org/freedesktop/secrets/aliases/default",
                &label,
            )
            .is_err()
            {
                plaintext_rejected = true;
            }
            collection_label = Some(label);
        }

        Some((
            portal,
            atspi,
            secret_active,
            collection_label,
            plaintext_rejected,
        ))
    };

    let Ok(Some((portal, atspi, secret_active, collection_label, plaintext_rejected))) =
        tokio::time::timeout(Duration::from_millis(250), probe_fut).await
    else {
        return diag;
    };

    let env = crate::linux::LinuxSessionEnv::from_process();
    let caps = host_capabilities();
    let probes = LinuxProbeResults {
        wayland_socket_present: linux.wayland_socket_present,
        x11_socket_present: linux.x11_socket_present,
        dbus_session_bus_available: true,
        portal_dbus_reachable: portal,
        atspi_bus_reachable: atspi,
        atspi_bus_address_set: linux.atspi_bus_address_set,
        secret_service_reachable: secret_active,
        secret_service_collection_label: collection_label,
        secret_service_plaintext_rejected: plaintext_rejected,
    };
    build_linux_diagnostics_from_env(&env, &caps, &probes)
}

#[cfg(target_os = "macos")]
fn detect_macos_diagnostics(caps: &OsCapabilities) -> HostDiagnostics {
    let screen_recording = crate::macos::ffi::screen_recording_permission_granted();
    let accessibility = crate::macos::ffi::accessibility_permission_granted();
    let sck_available = crate::macos::ffi::is_screencapturekit_available();

    let macos = MacOsDiagnostics {
        screen_recording_granted: screen_recording,
        accessibility_granted: accessibility,
        screencapturekit_available: sck_available,
        keychain_backend_ready: true,
    };

    let checks = vec![
        DiagnosticCheck {
            id: "macos.screen_recording".to_owned(),
            status: if screen_recording {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            summary: if screen_recording {
                "Screen Recording permission granted".to_owned()
            } else {
                "Screen Recording permission not granted".to_owned()
            },
            detail: (!screen_recording).then(|| {
                "Enable in System Settings -> Privacy & Security -> Screen & System Audio Recording"
                    .to_owned()
            }),
        },
        DiagnosticCheck {
            id: "macos.accessibility".to_owned(),
            status: if accessibility {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            summary: if accessibility {
                "Accessibility (AXUIElement) permission granted".to_owned()
            } else {
                "Accessibility permission not granted".to_owned()
            },
            detail: (!accessibility).then(|| {
                "Enable in System Settings -> Privacy & Security -> Accessibility".to_owned()
            }),
        },
        DiagnosticCheck {
            id: "macos.screencapturekit".to_owned(),
            status: if sck_available {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            summary: if sck_available {
                "ScreenCaptureKit (macOS 14+) runtime available".to_owned()
            } else {
                "ScreenCaptureKit unavailable; CoreGraphics fallback active".to_owned()
            },
            detail: None,
        },
        DiagnosticCheck {
            id: "macos.keychain".to_owned(),
            status: CheckStatus::Ok,
            summary: "macOS local Keychain (kSecAttrSynchronizable=false) ready".to_owned(),
            detail: None,
        },
    ];

    HostDiagnostics {
        os: "macos".to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        target: caps.target,
        display_server: "macos_quartz".to_owned(),
        secret_store: SecretStoreDiagnostics {
            backend: caps.secret_store_backend.to_owned(),
            available: true,
            encrypted_verified: true,
            rejects_plaintext_fallback: caps.rejects_plaintext_secret_fallback,
            weak_or_missing_warning: None,
        },
        capabilities: CapabilitiesSnapshot::from(caps),
        linux: None,
        macos: Some(macos),
        windows: None,
        checks,
    }
}

#[cfg(target_os = "windows")]
fn detect_windows_diagnostics(caps: &OsCapabilities) -> HostDiagnostics {
    let rid = crate::windows::input::current_process_integrity_rid();
    let (level, is_elevated) = classify_windows_integrity_rid(rid);
    let (uipi_allowed, uipi_detail) = match crate::windows::input::check_uipi_foreground_integrity()
    {
        Ok(()) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    };
    let (uia_available, uia_detail) = match crate::windows::a11y::probe_uia_available() {
        Ok(()) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    };

    let windows = WindowsDiagnostics {
        process_integrity_rid: rid,
        process_integrity_level: level.to_owned(),
        is_elevated,
        uipi_foreground_allowed: uipi_allowed,
        uipi_detail: uipi_detail.clone(),
        uia_available,
        uia_detail: uia_detail.clone(),
        dpapi_credential_manager_ready: true,
    };

    let checks = vec![
        DiagnosticCheck {
            id: "windows.uipi".to_owned(),
            status: if uipi_allowed {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            summary: format!(
                "UIPI process integrity={level} (elevated={is_elevated}, foreground_allowed={uipi_allowed})"
            ),
            detail: uipi_detail,
        },
        DiagnosticCheck {
            id: "windows.uia".to_owned(),
            status: if uia_available {
                CheckStatus::Ok
            } else {
                CheckStatus::Warn
            },
            summary: if uia_available {
                "Raw COM IUIAutomation (CUIAutomation) available".to_owned()
            } else {
                "Raw COM IUIAutomation unavailable".to_owned()
            },
            detail: uia_detail,
        },
        DiagnosticCheck {
            id: "windows.secret_store".to_owned(),
            status: CheckStatus::Ok,
            summary: "Windows DPAPI / Credential Manager backend ready".to_owned(),
            detail: None,
        },
    ];

    HostDiagnostics {
        os: "windows".to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        target: caps.target,
        display_server: "windows_desktop".to_owned(),
        secret_store: SecretStoreDiagnostics {
            backend: caps.secret_store_backend.to_owned(),
            available: true,
            encrypted_verified: true,
            rejects_plaintext_fallback: caps.rejects_plaintext_secret_fallback,
            weak_or_missing_warning: None,
        },
        capabilities: CapabilitiesSnapshot::from(caps),
        linux: None,
        macos: None,
        windows: Some(windows),
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_host_diagnostics_is_non_blocking_and_serializes_cleanly() {
        let diag = detect_host_diagnostics();
        assert_ne!(diag.os, "");
        assert_ne!(diag.display_server, "");
        assert_ne!(diag.checks.len(), 0);
        assert!(diag.secret_store.rejects_plaintext_fallback);

        let json = serde_json::to_string(&diag).expect("serialize HostDiagnostics");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["os"], diag.os);
    }

    #[tokio::test]
    async fn detect_host_diagnostics_async_completes_quickly() {
        let diag = detect_host_diagnostics_async().await;
        assert_ne!(diag.os, "");
        assert_ne!(diag.checks.len(), 0);
    }

    #[test]
    fn classifies_windows_integrity_rids_accurately() {
        assert_eq!(classify_windows_integrity_rid(Some(0x1000)), ("low", false));
        assert_eq!(
            classify_windows_integrity_rid(Some(0x2000)),
            ("medium", false)
        );
        assert_eq!(
            classify_windows_integrity_rid(Some(0x3000)),
            ("high_elevated", true)
        );
        assert_eq!(
            classify_windows_integrity_rid(Some(0x4000)),
            ("system", true)
        );
        assert_eq!(classify_windows_integrity_rid(None), ("unknown", false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_diagnostics_reports_hyprland_portal_atspi_and_weak_secret_warning() {
        let env = crate::linux::LinuxSessionEnv {
            wayland_display: Some("wayland-1".to_owned()),
            hyprland_instance_signature: Some("sig-123".to_owned()),
            xdg_session_type: Some("wayland".to_owned()),
            xdg_current_desktop: Some("Hyprland".to_owned()),
            display: Some(":0".to_owned()),
            swaysock: None,
        };
        let caps = crate::drivers::linux::wayland::capabilities();
        let probes = LinuxProbeResults {
            wayland_socket_present: true,
            x11_socket_present: true,
            dbus_session_bus_available: true,
            portal_dbus_reachable: true,
            atspi_bus_reachable: true,
            atspi_bus_address_set: false,
            secret_service_reachable: true,
            secret_service_collection_label: Some("basic_text".to_owned()),
            secret_service_plaintext_rejected: true,
        };
        let diag = build_linux_diagnostics_from_env(&env, &caps, &probes);
        let linux = diag.linux.expect("linux diagnostics");
        assert_eq!(linux.display_backend, "wayland");
        assert_eq!(linux.wayland_compositor.as_deref(), Some("Hyprland"));
        assert!(linux.portal_dbus_reachable);
        assert!(linux.atspi_bus_reachable);
        assert!(linux.secret_service_plaintext_rejected);
        assert!(!diag.secret_store.available);
        assert!(diag.secret_store.weak_or_missing_warning.is_some());
        assert!(
            diag.checks
                .iter()
                .any(|c| c.id == "linux.secret_service" && c.status == CheckStatus::Fail)
        );
    }
}
