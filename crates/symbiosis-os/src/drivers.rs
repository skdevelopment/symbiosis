//! OS-gated driver capability modules for macOS, Windows, and Linux (Wayland + X11).

pub mod macos {
    use crate::{OsCapabilities, OsTarget};

    pub fn capabilities() -> OsCapabilities {
        OsCapabilities {
            target: OsTarget::MacOs,
            capture_backend: "ScreenCaptureKit",
            a11y_backend: "AXUIElement",
            input_backend: "CGEventPostToPid",
            background_bonus_backend: "AXPress / browser CDP (best-effort)",
            overlay_backend: "AppKit NSPanel (tiny-skia + cosmic-text Liquid Glass)",
            secret_store_backend: "macOS Keychain Services",
            supports_foreground_control: true,
            supports_approval_capture_exclusion: true,
            rejects_plaintext_secret_fallback: true,
        }
    }
}

pub mod windows {
    use crate::{OsCapabilities, OsTarget};

    pub fn capabilities() -> OsCapabilities {
        OsCapabilities {
            target: OsTarget::Windows,
            capture_backend: "WGC / DXGI + HDR LUT",
            a11y_backend: "COM IUIAutomation2 (CacheRequest)",
            input_backend: "Tagged SendInput",
            background_bonus_backend: "UIA InvokePattern / browser CDP (best-effort)",
            overlay_backend: "Win32 UpdateLayeredWindow (tiny-skia + cosmic-text Liquid Glass)",
            secret_store_backend: "Windows Credential Manager",
            supports_foreground_control: true,
            supports_approval_capture_exclusion: true,
            rejects_plaintext_secret_fallback: true,
        }
    }
}

pub mod linux {
    pub mod wayland {
        use crate::{OsCapabilities, OsTarget};

        pub fn capabilities() -> OsCapabilities {
            OsCapabilities {
                target: OsTarget::LinuxWayland,
                capture_backend: "xdg-desktop-portal ScreenCast + PipeWire DMA-BUF",
                a11y_backend: "zbus AT-SPI2",
                input_backend: "zwlr_virtual_pointer / zwp_virtual_keyboard + Portal RemoteDesktop/libei",
                background_bonus_backend: "AT-SPI2 Action / browser CDP (best-effort)",
                overlay_backend: "wlr-layer-shell (tiny-skia + cosmic-text Liquid Glass)",
                secret_store_backend: "Secret Service (encrypted collection required)",
                supports_foreground_control: true,
                supports_approval_capture_exclusion: true,
                rejects_plaintext_secret_fallback: true,
            }
        }
    }

    pub mod x11 {
        use crate::{OsCapabilities, OsTarget};

        pub fn capabilities() -> OsCapabilities {
            OsCapabilities {
                target: OsTarget::LinuxX11,
                capture_backend: "MIT-SHM / XComposite",
                a11y_backend: "zbus AT-SPI2",
                input_backend: "XTest",
                background_bonus_backend: "AT-SPI2 Action / browser CDP (best-effort)",
                overlay_backend: "XShape (tiny-skia + cosmic-text Liquid Glass)",
                secret_store_backend: "Secret Service (encrypted collection required)",
                supports_foreground_control: true,
                supports_approval_capture_exclusion: true,
                rejects_plaintext_secret_fallback: true,
            }
        }
    }
}
