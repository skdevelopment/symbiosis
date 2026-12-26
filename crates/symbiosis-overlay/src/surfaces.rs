//! Clean `#[cfg]`-gated OS click-through overlay surface descriptors for Wayland, X11,
//! macOS, and Windows alongside the cross-platform `SoftwareOverlayBackend`.

use serde::{Deserialize, Serialize};
use symbiosis_protocol::Rect;

/// Wayland `wlr-layer-shell` overlay surface configuration (`empty_input_region` click-through).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaylandLayerShellSurface {
    pub namespace: String,
    pub layer: String,
    pub empty_input_region: bool,
    pub exclusive_zone: i32,
    pub bounds: Rect,
}

impl Default for WaylandLayerShellSurface {
    fn default() -> Self {
        Self {
            namespace: "symbiosis-hud".to_owned(),
            layer: "overlay".to_owned(),
            empty_input_region: true,
            exclusive_zone: -1,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
        }
    }
}

/// X11 `XShape` click-through surface configuration (ARGB32 visual + empty input mask).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X11ShapeSurface {
    pub window_class: String,
    pub argb32_visual: bool,
    pub empty_xshape_input_mask: bool,
    pub override_redirect: bool,
    pub bounds: Rect,
}

impl Default for X11ShapeSurface {
    fn default() -> Self {
        Self {
            window_class: "symbiosis-hud".to_owned(),
            argb32_visual: true,
            empty_xshape_input_mask: true,
            override_redirect: true,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
        }
    }
}

/// macOS `AppKit` `NSPanel` floating click-through surface configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsPanelSurface {
    pub ignores_mouse_events: bool,
    pub non_activating_panel: bool,
    pub capture_excluded_sharing_none: bool,
    pub level: String,
    pub bounds: Rect,
}

impl Default for MacOsPanelSurface {
    fn default() -> Self {
        Self {
            ignores_mouse_events: true,
            non_activating_panel: true,
            capture_excluded_sharing_none: false,
            level: "NSStatusWindowLevel".to_owned(),
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
        }
    }
}

/// Win32 `UpdateLayeredWindow` click-through surface configuration.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Win32LayeredSurface {
    pub ws_ex_layered: bool,
    pub ws_ex_transparent: bool,
    pub ws_ex_topmost: bool,
    pub wda_exclude_from_capture: bool,
    pub bounds: Rect,
}

impl Default for Win32LayeredSurface {
    fn default() -> Self {
        Self {
            ws_ex_layered: true,
            ws_ex_transparent: true,
            ws_ex_topmost: true,
            wda_exclude_from_capture: false,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
        }
    }
}

/// Active native overlay surface descriptor selected for the host platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "surface_kind", rename_all = "snake_case")]
pub enum NativeSurfaceDescriptor {
    WaylandLayerShell(WaylandLayerShellSurface),
    X11Shape(X11ShapeSurface),
    MacOsPanel(MacOsPanelSurface),
    Win32Layered(Win32LayeredSurface),
}

impl NativeSurfaceDescriptor {
    pub fn is_click_through(&self) -> bool {
        match self {
            Self::WaylandLayerShell(s) => s.empty_input_region,
            Self::X11Shape(s) => s.empty_xshape_input_mask,
            Self::MacOsPanel(s) => s.ignores_mouse_events,
            Self::Win32Layered(s) => s.ws_ex_layered && s.ws_ex_transparent,
        }
    }
}

/// Detects the recommended native click-through surface descriptor for the current OS.
pub fn host_surface_descriptor() -> NativeSurfaceDescriptor {
    #[cfg(target_os = "macos")]
    {
        NativeSurfaceDescriptor::MacOsPanel(MacOsPanelSurface::default())
    }
    #[cfg(target_os = "windows")]
    {
        NativeSurfaceDescriptor::Win32Layered(Win32LayeredSurface::default())
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            NativeSurfaceDescriptor::WaylandLayerShell(WaylandLayerShellSurface::default())
        } else {
            NativeSurfaceDescriptor::X11Shape(X11ShapeSurface::default())
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        NativeSurfaceDescriptor::WaylandLayerShell(WaylandLayerShellSurface::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_surface_is_always_click_through_by_default() {
        let surface = host_surface_descriptor();
        assert!(surface.is_click_through());
        assert!(
            NativeSurfaceDescriptor::WaylandLayerShell(WaylandLayerShellSurface::default())
                .is_click_through()
        );
        assert!(NativeSurfaceDescriptor::X11Shape(X11ShapeSurface::default()).is_click_through());
        assert!(
            NativeSurfaceDescriptor::MacOsPanel(MacOsPanelSurface::default()).is_click_through()
        );
        assert!(
            NativeSurfaceDescriptor::Win32Layered(Win32LayeredSurface::default())
                .is_click_through()
        );
    }
}
