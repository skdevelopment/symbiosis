//! macOS native transparent click-through `NSPanel` overlay surface via audited Objective-C
//! runtime, `AppKit`, `QuartzCore`, `CoreGraphics`, and Grand Central Dispatch (`libSystem`).
//!
//! Soundness invariants (C5):
//! - Every `NSPanel` / `CALayer` mutation and `release` is dispatched strictly onto the `AppKit`
//!   main queue (`dispatch_get_main_queue()` via bounded `dispatch_async_f`, or inline if already
//!   on the main thread) wrapped in an `objc_autoreleasePoolPush`/`objc_autoreleasePoolPop` guard.
//! - Calls `setReleasedWhenClosed:NO` on the panel so closing never double-releases.
//! - Queries `backingScaleFactor`, renders with `render_hud_scene_hidpi`, and sets
//!   `-[CALayer setContentsScale:]` for sharp Retina `HiDPI` presentation.

#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::Duration;

use crate::native::NativeOverlayConfig;
use crate::scene_renderer::render_hud_scene_hidpi;
use crate::{HudScene, OverlayBackend, OverlayError};

type Id = *mut c_void;
type Sel = *mut c_void;
type CFTypeRef = *const c_void;
type CFDataRef = *const c_void;
type CGColorSpaceRef = *mut c_void;
type CGDataProviderRef = *mut c_void;
type CGImageRef = *mut c_void;
type DispatchQueueRef = *mut c_void;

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

/// Maximum time to wait for the `AppKit` main queue to service a dispatched closure before
/// failing cleanly (prevents deadlocks in headless CLI / `cargo test` processes without a
/// pumping `NSApplication` / `CFRunLoop` on the main thread).
const MAIN_QUEUE_TIMEOUT: Duration = Duration::from_millis(250);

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
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

#[link(name = "System")]
unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(
        queue: DispatchQueueRef,
        context: *mut c_void,
        work: extern "C" fn(*mut c_void),
    );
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

struct AutoreleasePoolGuard(*mut c_void);

impl AutoreleasePoolGuard {
    fn push() -> Self {
        // SAFETY: Pushes an Objective-C autorelease pool popped on drop.
        Self(unsafe { objc_autoreleasePoolPush() })
    }
}

impl Drop for AutoreleasePoolGuard {
    fn drop(&mut self) {
        // SAFETY: Pops the matching Objective-C autorelease pool.
        unsafe {
            objc_autoreleasePoolPop(self.0);
        }
    }
}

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

unsafe fn msg_f64_ret(obj: Id, selector: Sel) -> f64 {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel) -> f64` (arm64 & x86_64 safe).
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel) -> f64,
        >(objc_msgSend);
        f(obj, selector)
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

unsafe fn msg_void_f64(obj: Id, selector: Sel, value: f64) {
    // SAFETY: Transmutes `objc_msgSend` to non-variadic `fn(Id, Sel, f64)`.
    unsafe {
        let f = std::mem::transmute::<
            unsafe extern "C" fn(Id, Sel) -> Id,
            unsafe extern "C" fn(Id, Sel, f64),
        >(objc_msgSend);
        f(obj, selector, value);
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

/// RAII wrapper around a retained `CGImageRef` (`CoreGraphics` images are thread-safe to release).
struct OwnedCgImage(usize);

impl OwnedCgImage {
    fn as_ptr(&self) -> CGImageRef {
        self.0 as CGImageRef
    }
}

impl Drop for OwnedCgImage {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: Releases our owned `CGImageRef` exactly once.
            unsafe {
                CGImageRelease(self.0 as CGImageRef);
            }
            self.0 = 0;
        }
    }
}

fn is_appkit_main_thread() -> bool {
    unsafe {
        let ns_thread = get_class(c"NSThread");
        !ns_thread.is_null() && msg_bool_ret(ns_thread, sel(c"isMainThread"))
    }
}

/// Executes `f` strictly on the `AppKit` main thread inside an `@autoreleasepool`.
///
/// If already on the main thread, executes inline (avoiding main-queue deadlock);
/// otherwise dispatches via `dispatch_async_f` onto `dispatch_get_main_queue()` with a
/// bounded timeout and heap-allocated cancellation state so headless / test processes
/// without an active `CFRunLoop` fail cleanly instead of hanging forever.
fn on_main_thread_sync<R: Send + 'static, F: FnOnce() -> R + Send + 'static>(
    f: F,
) -> Result<R, OverlayError> {
    struct MainQueueTask<F, R> {
        cancelled: AtomicBool,
        func: Mutex<Option<F>>,
        reply: std_mpsc::SyncSender<R>,
    }

    extern "C" fn invoke<F: FnOnce() -> R, R>(ctx: *mut c_void) {
        // SAFETY: `ctx` was produced via `Arc::into_raw` specifically for this dispatch call.
        let task = unsafe { Arc::from_raw(ctx.cast::<MainQueueTask<F, R>>()) };
        let _pool = AutoreleasePoolGuard::push();
        if task.cancelled.load(Ordering::Acquire) {
            if let Ok(mut guard) = task.func.lock() {
                let _ = guard.take();
            }
            return;
        }
        let maybe_fn = task.func.lock().ok().and_then(|mut g| g.take());
        if let Some(func) = maybe_fn {
            let _ = task.reply.send(func());
        }
    }

    if is_appkit_main_thread() {
        let _pool = AutoreleasePoolGuard::push();
        return Ok(f());
    }

    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
    let task = Arc::new(MainQueueTask {
        cancelled: AtomicBool::new(false),
        func: Mutex::new(Some(f)),
        reply: reply_tx,
    });
    let raw = Arc::into_raw(Arc::clone(&task)).cast_mut().cast::<c_void>();
    // SAFETY: `raw` is a leaked `Arc` reference reclaimed exactly once inside `invoke`.
    unsafe {
        let main_q = ptr::addr_of!(_dispatch_main_q).cast_mut();
        dispatch_async_f(main_q, raw, invoke::<F, R>);
    }

    reply_rx.recv_timeout(MAIN_QUEUE_TIMEOUT).map_err(|_| {
        task.cancelled.store(true, Ordering::Release);
        if let Ok(mut guard) = task.func.lock() {
            let _ = guard.take();
        }
        OverlayError::Backend(
            "macOS AppKit main queue did not respond within 250ms (no active GUI runloop)"
                .to_owned(),
        )
    })
}

/// Dispatches a fire-and-forget cleanup closure onto the `AppKit` main thread inside an
/// `@autoreleasepool` without blocking `Drop`.
fn dispatch_main_async<F: FnOnce() + Send + 'static>(f: F) {
    extern "C" fn invoke_drop<F: FnOnce()>(ctx: *mut c_void) {
        let _pool = AutoreleasePoolGuard::push();
        // SAFETY: `ctx` was produced via `Box::into_raw` for this single async dispatch.
        let func = unsafe { Box::from_raw(ctx.cast::<F>()) };
        func();
    }

    if is_appkit_main_thread() {
        let _pool = AutoreleasePoolGuard::push();
        f();
        return;
    }

    let raw = Box::into_raw(Box::new(f)).cast::<c_void>();
    // SAFETY: `raw` is reclaimed exactly once inside `invoke_drop`.
    unsafe {
        let main_q = ptr::addr_of!(_dispatch_main_q).cast_mut();
        dispatch_async_f(main_q, raw, invoke_drop::<F>);
    }
}

struct MacOsInner {
    panel: usize,
    layer: usize,
    width: u32,
    height: u32,
    exclude_from_capture: bool,
}

impl Drop for MacOsInner {
    fn drop(&mut self) {
        let panel_raw = self.panel;
        let layer_raw = self.layer;
        self.panel = 0;
        self.layer = 0;
        if panel_raw != 0 {
            dispatch_main_async(move || {
                // SAFETY: Runs on the AppKit main queue inside an autorelease pool; `panel_raw`
                // is an owned `NSPanel` with `setReleasedWhenClosed:NO`, and `layer_raw` was retained.
                unsafe {
                    if layer_raw != 0 {
                        msg_void_id(layer_raw as Id, sel(c"setContents:"), ptr::null_mut());
                        msg_void(layer_raw as Id, sel(c"release"));
                    }
                    msg_void_id(panel_raw as Id, sel(c"orderOut:"), ptr::null_mut());
                    msg_void(panel_raw as Id, sel(c"release"));
                }
            });
        }
    }
}

/// Real macOS `NSPanel` borderless non-activating click-through overlay backend.
///
/// Safe to hold and drive from async Tokio tasks: every `AppKit` / `CoreAnimation` operation
/// marshals onto `dispatch_get_main_queue()` wrapped in an Objective-C autorelease pool.
pub struct MacOsOverlayBackend {
    inner: Mutex<MacOsInner>,
}

impl MacOsOverlayBackend {
    /// Creates a borderless non-activating `NSPanel` at `.screenSaver` level with
    /// `setOpaque:NO`, `clearColor`, `setIgnoresMouseEvents:YES`, `setReleasedWhenClosed:NO`,
    /// and `HiDPI` `CALayer` backing.
    #[allow(clippy::too_many_lines)]
    pub fn new(config: &NativeOverlayConfig) -> Result<Self, OverlayError> {
        let width = config.viewport_width.max(64);
        let height = config.viewport_height.max(64);
        let exclude_from_capture = config.exclude_from_capture;

        let (panel_raw, layer_raw) = on_main_thread_sync(move || {
            // SAFETY: Executing on the AppKit main thread inside an Objective-C autorelease pool.
            unsafe {
                let ns_app_cls = get_class(c"NSApplication");
                let ns_panel_cls = get_class(c"NSPanel");
                let ns_color_cls = get_class(c"NSColor");
                if ns_app_cls.is_null() || ns_panel_cls.is_null() || ns_color_cls.is_null() {
                    return Err(OverlayError::Backend(
                        "AppKit runtime classes unavailable in headless macOS environment"
                            .to_owned(),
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

                msg_void_bool(panel, sel(c"setReleasedWhenClosed:"), false);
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
                    if exclude_from_capture {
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
                let _ = msg_id(layer, sel(c"retain"));
                Ok((panel as usize, layer as usize))
            }
        })??;

        Ok(Self {
            inner: Mutex::new(MacOsInner {
                panel: panel_raw,
                layer: layer_raw,
                width,
                height,
                exclude_from_capture,
            }),
        })
    }

    /// Returns whether `NSWindowSharingNone` capture stealth is enabled on this panel.
    pub fn is_capture_excluded(&self) -> bool {
        self.inner.lock().is_ok_and(|g| g.exclude_from_capture)
    }
}

impl OverlayBackend for MacOsOverlayBackend {
    fn backend_name(&self) -> &'static str {
        "macos-nspanel-calayer"
    }

    fn present(&mut self, scene: &HudScene) -> Result<(), OverlayError> {
        let (panel_raw, layer_raw, width, height) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| OverlayError::Backend("macOS overlay state poisoned".to_owned()))?;
            (guard.panel, guard.layer, guard.width, guard.height)
        };

        // Query Retina backingScaleFactor on the main thread so HiDPI rendering matches display.
        let backing_scale = on_main_thread_sync(move || unsafe {
            let scale = msg_f64_ret(panel_raw as Id, sel(c"backingScaleFactor"));
            if scale.is_finite() && scale > 0.0 {
                scale
            } else {
                1.0
            }
        })?;

        #[allow(clippy::cast_possible_truncation)]
        let frame = render_hud_scene_hidpi(scene, width, height, backing_scale as f32)?;
        let width_usize = usize::try_from(frame.width)
            .map_err(|_| OverlayError::Backend("frame width conversion failed".to_owned()))?;
        let height_usize = usize::try_from(frame.height)
            .map_err(|_| OverlayError::Backend("frame height conversion failed".to_owned()))?;
        let bytes_per_row = width_usize
            .checked_mul(4)
            .ok_or_else(|| OverlayError::Backend("row stride overflow".to_owned()))?;
        let data_len = isize::try_from(frame.rgba_premul.len())
            .map_err(|_| OverlayError::Backend("frame byte length overflow".to_owned()))?;

        // Build CoreGraphics image on calling thread (CGImage is thread-safe), then commit on main queue.
        let cg_image = OwnedCgImage(unsafe {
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
            cg_image as usize
        });

        let click_through = scene.click_through;
        on_main_thread_sync(move || {
            // SAFETY: Executing on the AppKit main queue inside an autorelease pool; `cg_image`
            // is dropped (releasing the CGImageRef) after `setContents:` retains it, or on timeout.
            unsafe {
                let panel = panel_raw as Id;
                let layer = layer_raw as Id;
                msg_void_bool(panel, sel(c"setIgnoresMouseEvents:"), click_through);
                msg_void_f64(layer, sel(c"setContentsScale:"), backing_scale);
                msg_void_id(layer, sel(c"setContents:"), cg_image.as_ptr());
                msg_void(panel, sel(c"orderFrontRegardless"));
            }
            drop(cg_image);
        })?;

        Ok(())
    }

    fn clear(&mut self) -> Result<(), OverlayError> {
        let (panel_raw, layer_raw) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| OverlayError::Backend("macOS overlay state poisoned".to_owned()))?;
            (guard.panel, guard.layer)
        };
        on_main_thread_sync(move || {
            // SAFETY: Executing on the AppKit main queue inside an autorelease pool.
            unsafe {
                msg_void_id(layer_raw as Id, sel(c"setContents:"), ptr::null_mut());
                msg_void_id(panel_raw as Id, sel(c"orderOut:"), ptr::null_mut());
            }
        })?;
        Ok(())
    }
}
