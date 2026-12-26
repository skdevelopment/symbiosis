//! macOS native transparent click-through `NSPanel` overlay surface via audited Objective-C
//! runtime, `AppKit`, `QuartzCore`, and `CoreGraphics` FFI (zero external C/bindgen deps).
//!
//! - Creates a borderless, non-activating `NSPanel` at `.screenSaver` window level (`1000`).
//! - Configures `setOpaque:NO`, `setBackgroundColor:[NSColor clearColor]`,
//!   `setIgnoresMouseEvents:YES` (for click-through ink canvas), and
//!   `setSharingType:NSWindowSharingNone` when capture exclusion is requested.
//! - Presents `tiny-skia` premultiplied RGBA8 frames directly onto the panel's `CALayer`
//!   via `CGImageCreate` (`kCGBitmapByteOrder32Big | kCGImageAlphaPremultipliedLast`).

#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::Mutex;

use crate::native::NativeOverlayConfig;
use crate::scene_renderer::render_hud_scene;
use crate::{HudScene, OverlayBackend, OverlayError};

type Id = *mut c_void;
type Sel = *mut c_void;
type CFTypeRef = *const c_void;
type CFDataRef = *const c_void;
type CGColorSpaceRef = *mut c_void;
type CGDataProviderRef = *mut c_void;
type CGImageRef = *mut c_void;

const NS_WINDOW_STYLE_MASK_BORDERLESS: usize = 0;
const NS_WINDOW_STYLE_MASK_NONACTIVATING_PANEL: usize = 1 << 7;
const NS_BACKING_STORE_BUFFERED: usize = 2;
/// `NSScreenSaverWindowLevel` (`.screenSaver`).
const NS_SCREEN_SAVER_WINDOW_LEVEL: isize = 1000;
/// `NSWindowSharingNone` (`0`) excludes the panel from `ScreenCaptureKit` / `CGWindowList` capture.
const NS_WINDOW_SHARING_NONE: usize = 0;
/// `NSWindowSharingReadOnly` (`1`).
const NS_WINDOW_SHARING_READ_ONLY: usize = 1;
/// `CanJoinAllSpaces | Stationary | IgnoresCycle | FullScreenAuxiliary`.
const NS_COLLECTION_BEHAVIOR_HUD: usize = (1 << 0) | (1 << 4) | (1 << 6) | (1 << 8);

const K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST: u32 = 1;
const K_CG_BITMAP_BYTE_ORDER_32_BIG: u32 = 4 << 12;
const K_CG_RENDERING_INTENT_DEFAULT: i32 = 0;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct NSPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct NSSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct NSRect {
    origin: NSPoint,
    size: NSSize,
}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend(obj: Id, sel: Sel) -> Id;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: isize) -> CFDataRef;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGColorSpaceCreateDeviceRGB() -> CGColorSpaceRef;
    fn CGColorSpaceRelease(space: CGColorSpaceRef);
    fn CGDataProviderCreateWithCFData(data: CFDataRef) -> CGDataProviderRef;
    fn CGDataProviderRelease(provider: CGDataProviderRef);
    fn CGImageCreate(
        width: usize,
        height: usize,
        bits_per_component: usize,
        bits_per_pixel: usize,
        bytes_per_row: usize,
        space: CGColorSpaceRef,
        bitmap_info: u32,
        provider: CGDataProviderRef,
        decode: *const f64,
        should_interpolate: bool,
        intent: i32,
    ) -> CGImageRef;
    fn CGImageRelease(image: CGImageRef);
}

#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}

#[link(name = "QuartzCore", kind = "framework")]
unsafe extern "C" {}

unsafe fn get_class(name: &CStr) -> Id {
    // SAFETY: `name` is a valid NUL-terminated C string literal.
    unsafe { objc_getClass(name.as_ptr()) }
}

unsafe fn sel(name: &CStr) -> Sel {
    // SAFETY: `name` is a valid NUL-terminated C string literal.
    unsafe { sel_registerName(name.as_ptr()) }
}

unsafe fn msg_id(obj: Id, selector: Sel) -> Id {
    // SAFETY: Caller ensures `obj` responds to `selector` returning an Objective-C object.
    unsafe { objc_msgSend(obj, selector) }
}

unsafe fn msg_bool_ret(obj: Id, selector: Sel) -> bool {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel) -> i8` (arm64 & x86_64 safe).
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel) -> i8,
        >(objc_msgSend);
        f(obj, selector) != 0
    }
}

unsafe fn msg_void(obj: Id, selector: Sel) {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel)`.
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel),
        >(objc_msgSend);
        f(obj, selector);
    }
}

unsafe fn msg_void_bool(obj: Id, selector: Sel, value: bool) {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel, i8)`.
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel, i8),
        >(objc_msgSend);
        f(obj, selector, i8::from(value));
    }
}

unsafe fn msg_void_id(obj: Id, selector: Sel, arg: Id) {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel, Id)`.
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel, Id),
        >(objc_msgSend);
        f(obj, selector, arg);
    }
}

unsafe fn msg_void_isize(obj: Id, selector: Sel, arg: isize) {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel, isize)`.
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel, isize),
        >(objc_msgSend);
        f(obj, selector, arg);
    }
}

unsafe fn msg_void_usize(obj: Id, selector: Sel, arg: usize) {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel, usize)`.
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel, usize),
        >(objc_msgSend);
        f(obj, selector, arg);
    }
}

unsafe fn init_panel_with_rect(
    panel_alloc: Id,
    rect: NSRect,
    style_mask: usize,
    backing: usize,
    defer: bool,
) -> Id {
    // SAFETY: Non-variadic `objc_msgSend` signature matching
    // `-[NSWindow initWithContentRect:styleMask:backing:defer:]`.
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel, NSRect, usize, usize, i8) -> Id,
        >(objc_msgSend);
        f(
            panel_alloc,
            sel(c"initWithContentRect:styleMask:backing:defer:"),
            rect,
            style_mask,
            backing,
            i8::from(defer),
        )
    }
}

struct MacOsInner {
    panel: Id,
    layer: Id,
    width: u32,
    height: u32,
    exclude_from_capture: bool,
}

// SAFETY: Access to `MacOsInner` pointers is serialized through `Mutex`.
unsafe impl Send for MacOsInner {}

impl Drop for MacOsInner {
    fn drop(&mut self) {
        if !self.panel.is_null() {
            // SAFETY: `self.panel` is an owned `NSPanel` returned by `alloc/init`.
            unsafe {
                msg_void_id(self.panel, sel(c"orderOut:"), ptr::null_mut());
                msg_void(self.panel, sel(c"release"));
            }
            self.panel = ptr::null_mut();
        }
    }
}

/// Real macOS `NSPanel` borderless non-activating click-through overlay backend.
pub struct MacOsOverlayBackend {
    inner: Mutex<MacOsInner>,
}

impl MacOsOverlayBackend {
    /// Creates a borderless non-activating `NSPanel` at `.screenSaver` level with
    /// `setOpaque:NO`, `clearColor`, `setIgnoresMouseEvents:YES`, and `CALayer` backing.
    pub fn new(config: &NativeOverlayConfig) -> Result<Self, OverlayError> {
        let width = config.viewport_width.max(64);
        let height = config.viewport_height.max(64);

        // SAFETY: Queries `NSThread.isMainThread` and initializes AppKit `NSPanel` safely.
        unsafe {
            let ns_thread = get_class(c"NSThread");
            if ns_thread.is_null() || !msg_bool_ret(ns_thread, sel(c"isMainThread")) {
                return Err(OverlayError::Backend(
                    "macOS NSPanel overlay must be created on the AppKit main thread".to_owned(),
                ));
            }

            let ns_app_cls = get_class(c"NSApplication");
            let ns_panel_cls = get_class(c"NSPanel");
            let ns_color_cls = get_class(c"NSColor");
            if ns_app_cls.is_null() || ns_panel_cls.is_null() || ns_color_cls.is_null() {
                return Err(OverlayError::Backend(
                    "AppKit runtime classes unavailable in headless macOS environment".to_owned(),
                ));
            }

            let app = msg_id(ns_app_cls, sel(c"sharedApplication"));
            if app.is_null() {
                return Err(OverlayError::Backend(
                    "NSApplication sharedApplication returned nil".to_owned(),
                ));
            }

            let rect = NSRect {
                origin: NSPoint { x: 0.0, y: 0.0 },
                size: NSSize {
                    width: f64::from(width),
                    height: f64::from(height),
                },
            };

            let alloc = msg_id(ns_panel_cls, sel(c"alloc"));
            if alloc.is_null() {
                return Err(OverlayError::Backend("NSPanel alloc failed".to_owned()));
            }
            let panel = init_panel_with_rect(
                alloc,
                rect,
                NS_WINDOW_STYLE_MASK_BORDERLESS | NS_WINDOW_STYLE_MASK_NONACTIVATING_PANEL,
                NS_BACKING_STORE_BUFFERED,
                false,
            );
            if panel.is_null() {
                return Err(OverlayError::Backend("NSPanel init failed".to_owned()));
            }

            msg_void_isize(panel, sel(c"setLevel:"), NS_SCREEN_SAVER_WINDOW_LEVEL);
            msg_void_bool(panel, sel(c"setOpaque:"), false);
            msg_void_bool(panel, sel(c"setHasShadow:"), false);
            msg_void_bool(panel, sel(c"setIgnoresMouseEvents:"), true);
            msg_void_usize(
                panel,
                sel(c"setCollectionBehavior:"),
                NS_COLLECTION_BEHAVIOR_HUD,
            );
            msg_void_usize(
                panel,
                sel(c"setSharingType:"),
                if config.exclude_from_capture {
                    NS_WINDOW_SHARING_NONE
                } else {
                    NS_WINDOW_SHARING_READ_ONLY
                },
            );

            let clear_color = msg_id(ns_color_cls, sel(c"clearColor"));
            msg_void_id(panel, sel(c"setBackgroundColor:"), clear_color);

            let content_view = msg_id(panel, sel(c"contentView"));
            if content_view.is_null() {
                msg_void(panel, sel(c"release"));
                return Err(OverlayError::Backend(
                    "NSPanel contentView returned nil".to_owned(),
                ));
            }
            msg_void_bool(content_view, sel(c"setWantsLayer:"), true);
            let layer = msg_id(content_view, sel(c"layer"));
            if layer.is_null() {
                msg_void(panel, sel(c"release"));
                return Err(OverlayError::Backend(
                    "NSPanel CALayer initialization failed".to_owned(),
                ));
            }

            Ok(Self {
                inner: Mutex::new(MacOsInner {
                    panel,
                    layer,
                    width,
                    height,
                    exclude_from_capture: config.exclude_from_capture,
                }),
            })
        }
    }

    /// Returns whether `NSWindowSharingNone` capture stealth is enabled on this panel.
    pub fn is_capture_excluded(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.exclude_from_capture)
            .unwrap_or(false)
    }
}

impl OverlayBackend for MacOsOverlayBackend {
    fn backend_name(&self) -> &'static str {
        "macos-nspanel-calayer"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("macOS overlay state poisoned".to_owned()))?;
        let frame = render_hud_scene(scene, guard.width, guard.height)?;

        let width_usize = usize::try_from(frame.width)
            .map_err(|_| OverlayError::Backend("frame width conversion failed".to_owned()))?;
        let height_usize = usize::try_from(frame.height)
            .map_err(|_| OverlayError::Backend("frame height conversion failed".to_owned()))?;
        let bytes_per_row = width_usize
            .checked_mul(4)
            .ok_or_else(|| OverlayError::Backend("row stride overflow".to_owned()))?;
        let data_len = isize::try_from(frame.rgba_premul.len())
            .map_err(|_| OverlayError::Backend("frame byte length overflow".to_owned()))?;

        // SAFETY: Creates a CoreGraphics `CGImage` backed by a copied `CFData`, assigns it to
        // `CALayer.contents` (which retains it), and releases all CoreFoundation/CG handles.
        unsafe {
            msg_void_bool(
                guard.panel,
                sel(c"setIgnoresMouseEvents:"),
                scene.click_through,
            );

            let cf_data = CFDataCreate(ptr::null(), frame.rgba_premul.as_ptr(), data_len);
            if cf_data.is_null() {
                return Err(OverlayError::Backend("CFDataCreate failed".to_owned()));
            }
            let provider = CGDataProviderCreateWithCFData(cf_data);
            CFRelease(cf_data);
            if provider.is_null() {
                return Err(OverlayError::Backend(
                    "CGDataProviderCreateWithCFData failed".to_owned(),
                ));
            }
            let color_space = CGColorSpaceCreateDeviceRGB();
            if color_space.is_null() {
                CGDataProviderRelease(provider);
                return Err(OverlayError::Backend(
                    "CGColorSpaceCreateDeviceRGB failed".to_owned(),
                ));
            }

            let cg_image = CGImageCreate(
                width_usize,
                height_usize,
                8,
                32,
                bytes_per_row,
                color_space,
                K_CG_BITMAP_BYTE_ORDER_32_BIG | K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST,
                provider,
                ptr::null(),
                false,
                K_CG_RENDERING_INTENT_DEFAULT,
            );
            CGColorSpaceRelease(color_space);
            CGDataProviderRelease(provider);

            if cg_image.is_null() {
                return Err(OverlayError::Backend("CGImageCreate failed".to_owned()));
            }

            msg_void_id(guard.layer, sel(c"setContents:"), cg_image);
            CGImageRelease(cg_image);
            msg_void(guard.panel, sel(c"orderFrontRegardless"));
        }

        Ok(())
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| OverlayError::Backend("macOS overlay state poisoned".to_owned()))?;
        // SAFETY: Clears layer contents and orders the NSPanel out.
        unsafe {
            msg_void_id(guard.layer, sel(c"setContents:"), ptr::null_mut());
            msg_void_id(guard.panel, sel(c"orderOut:"), ptr::null_mut());
        }
        Ok(())
    }
}
