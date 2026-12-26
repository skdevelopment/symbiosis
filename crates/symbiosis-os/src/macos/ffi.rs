//! Minimal audited macOS FFI wrappers (`CoreFoundation`, `CoreGraphics`,
//! `ApplicationServices`, `Security`, and `ScreenCaptureKit` runtime detection).
//!
//! Every `unsafe` call is strictly confined to this module with explicit `// SAFETY:` invariants.

#![allow(unsafe_code, dead_code)]

use std::ffi::{CStr, c_char, c_void};
use std::ptr;

pub type CFTypeRef = *const c_void;
pub type CFStringRef = *const c_void;
pub type CFArrayRef = *const c_void;
pub type CFDictionaryRef = *const c_void;
pub type CFMutableDictionaryRef = *mut c_void;
pub type CFNumberRef = *const c_void;
pub type CFDataRef = *const c_void;
pub type CFBooleanRef = *const c_void;
pub type CFRunLoopRef = *mut c_void;
pub type CFRunLoopSourceRef = *mut c_void;
pub type CFMachPortRef = *mut c_void;
pub type CGImageRef = *mut c_void;
pub type CGDataProviderRef = *mut c_void;
pub type CGEventRef = *mut c_void;
pub type CGEventTapProxy = *mut c_void;

pub const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
pub const CF_NUMBER_SINT32_TYPE: isize = 3;
pub const CF_NUMBER_FLOAT64_TYPE: isize = 6;

pub const CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
pub const CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;
pub const CG_WINDOW_IMAGE_BOUNDS_IGNORE_FRAMING: u32 = 1 << 0;
pub const CG_NULL_WINDOW_ID: u32 = 0;

pub const CG_HID_EVENT_TAP: u32 = 0;
pub const CG_HEAD_INSERT_EVENT_TAP: u32 = 0;
pub const CG_EVENT_TAP_OPTION_LISTEN_ONLY: u32 = 1;

pub const CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
pub const CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
pub const CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
pub const CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
pub const CG_EVENT_MOUSE_MOVED: u32 = 5;
pub const CG_EVENT_KEY_DOWN: u32 = 10;
pub const CG_EVENT_KEY_UP: u32 = 11;

pub const CG_MOUSE_BUTTON_LEFT: u32 = 0;
pub const CG_MOUSE_BUTTON_RIGHT: u32 = 1;

pub const CG_EVENT_SOURCE_USER_DATA: u32 = 42;
pub const CG_KEYBOARD_EVENT_KEYCODE: u32 = 9;
pub const CG_SCROLL_EVENT_UNIT_PIXEL: u32 = 0;

pub const CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
pub const CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
pub const CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
pub const CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

pub const AX_ERROR_SUCCESS: i32 = 0;
pub const AX_VALUE_TYPE_CGPOINT: u32 = 1;
pub const AX_VALUE_TYPE_CGSIZE: u32 = 2;

pub const ERR_SEC_SUCCESS: i32 = 0;
pub const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
pub const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGPoint {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGSize {
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CGRect {
    pub origin: CGPoint,
    pub size: CGSize,
}

pub type CGEventTapCallBack = unsafe extern "C" fn(
    proxy: CGEventTapProxy,
    event_type: u32,
    event: CGEventRef,
    user_info: *mut c_void,
) -> CGEventRef;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub static kCFBooleanTrue: CFBooleanRef;
    pub static kCFBooleanFalse: CFBooleanRef;
    pub static kCFTypeDictionaryKeyCallBacks: u8;
    pub static kCFTypeDictionaryValueCallBacks: u8;
    pub static kCFRunLoopCommonModes: CFStringRef;

    pub fn CFRelease(cf: CFTypeRef);
    pub fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
    pub fn CFGetTypeID(cf: CFTypeRef) -> usize;
    pub fn CFStringGetTypeID() -> usize;
    pub fn CFBooleanGetTypeID() -> usize;
    pub fn CFArrayGetTypeID() -> usize;
    pub fn CFDataGetTypeID() -> usize;

    pub fn CFStringCreateWithBytes(
        alloc: CFTypeRef,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFStringRef;
    pub fn CFStringGetLength(the_string: CFStringRef) -> isize;
    pub fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;

    pub fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
    pub fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> *const c_void;
    pub fn CFArrayCreate(
        alloc: CFTypeRef,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const c_void,
    ) -> CFArrayRef;

    pub fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    pub fn CFDictionaryCreateMutable(
        alloc: CFTypeRef,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFMutableDictionaryRef;
    pub fn CFDictionarySetValue(
        the_dict: CFMutableDictionaryRef,
        key: *const c_void,
        value: *const c_void,
    );

    pub fn CFNumberGetValue(number: CFNumberRef, the_type: isize, value_ptr: *mut c_void) -> u8;
    pub fn CFBooleanGetValue(boolean: CFBooleanRef) -> u8;

    pub fn CFDataCreate(alloc: CFTypeRef, bytes: *const u8, length: isize) -> CFDataRef;
    pub fn CFDataGetLength(the_data: CFDataRef) -> isize;
    pub fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;

    pub fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    pub fn CFRunLoopRun();
    pub fn CFRunLoopStop(rl: CFRunLoopRef);
    pub fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    pub fn CFMachPortCreateRunLoopSource(
        alloc: CFTypeRef,
        port: CFMachPortRef,
        order: isize,
    ) -> CFRunLoopSourceRef;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub fn CGMainDisplayID() -> u32;
    pub fn CGDisplayBounds(display: u32) -> CGRect;
    pub fn CGPreflightScreenCaptureAccess() -> bool;
    pub fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;
    pub fn CGWindowListCreateImageFromArray(
        screen_bounds: CGRect,
        window_array: CFArrayRef,
        image_option: u32,
    ) -> CGImageRef;
    pub fn CGDisplayCreateImage(display_id: u32) -> CGImageRef;

    pub fn CGImageGetWidth(image: CGImageRef) -> usize;
    pub fn CGImageGetHeight(image: CGImageRef) -> usize;
    pub fn CGImageGetBytesPerRow(image: CGImageRef) -> usize;
    pub fn CGImageGetDataProvider(image: CGImageRef) -> CGDataProviderRef;
    pub fn CGImageRelease(image: CGImageRef);
    pub fn CGDataProviderCopyData(provider: CGDataProviderRef) -> CFDataRef;

    pub fn CGEventCreateMouseEvent(
        source: CFTypeRef,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> CGEventRef;
    pub fn CGEventCreateKeyboardEvent(
        source: CFTypeRef,
        virtual_key: u16,
        key_down: bool,
    ) -> CGEventRef;
    pub fn CGEventKeyboardSetUnicodeString(
        event: CGEventRef,
        string_length: usize,
        unicode_string: *const u16,
    );
    pub fn CGEventCreateScrollWheelEvent(
        source: CFTypeRef,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
    ) -> CGEventRef;
    pub fn CGEventSetFlags(event: CGEventRef, flags: u64);
    pub fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
    pub fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
    pub fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
    pub fn CGEventPost(tap: u32, event: CGEventRef);
    pub fn CGEventPostToPid(pid: i32, event: CGEventRef);
    pub fn CGEventTapCreate(
        tap: u32,
        place: u32,
        options: u32,
        events_of_interest: u64,
        callback: CGEventTapCallBack,
        user_info: *mut c_void,
    ) -> CFMachPortRef;
    pub fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);
}

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    pub fn AXIsProcessTrusted() -> bool;
    pub fn AXUIElementCreateSystemWide() -> CFTypeRef;
    pub fn AXUIElementCreateApplication(pid: i32) -> CFTypeRef;
    pub fn AXUIElementCopyAttributeValue(
        element: CFTypeRef,
        attribute: CFStringRef,
        value: *mut CFTypeRef,
    ) -> i32;
    pub fn AXUIElementPerformAction(element: CFTypeRef, action: CFStringRef) -> i32;
    pub fn AXValueGetValue(value: CFTypeRef, the_type: u32, value_ptr: *mut c_void) -> bool;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    pub static kSecClass: CFStringRef;
    pub static kSecClassGenericPassword: CFStringRef;
    pub static kSecAttrService: CFStringRef;
    pub static kSecAttrAccount: CFStringRef;
    pub static kSecValueData: CFStringRef;
    pub static kSecReturnData: CFStringRef;
    pub static kSecMatchLimit: CFStringRef;
    pub static kSecMatchLimitOne: CFStringRef;
    pub static kSecAttrAccessible: CFStringRef;
    pub static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
    pub static kSecAttrSynchronizable: CFStringRef;

    pub fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
    pub fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> i32;
    pub fn SecItemUpdate(query: CFDictionaryRef, attributes_to_update: CFDictionaryRef) -> i32;
    pub fn SecItemDelete(query: CFDictionaryRef) -> i32;
}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> *const c_void;
}

/// RAII wrapper for owned CoreFoundation references.
pub struct OwnedCf {
    ptr: CFTypeRef,
}

impl OwnedCf {
    /// Wraps a non-null owned `CFTypeRef` that will be released with `CFRelease` on drop.
    pub fn new(ptr: CFTypeRef) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    pub fn as_ptr(&self) -> CFTypeRef {
        self.ptr
    }
}

impl Drop for OwnedCf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` is an owned non-null CoreFoundation object.
            unsafe {
                CFRelease(self.ptr);
            }
        }
    }
}

/// Creates an owned `CFStringRef` from a Rust `&str`.
pub fn cf_string(s: &str) -> Option<OwnedCf> {
    let len = isize::try_from(s.len()).ok()?;
    // SAFETY: `s.as_ptr()` is valid UTF-8 for `len` bytes; CoreFoundation copies the bytes.
    let ptr = unsafe {
        CFStringCreateWithBytes(ptr::null(), s.as_ptr(), len, CF_STRING_ENCODING_UTF8, 0)
    };
    OwnedCf::new(ptr)
}

/// Converts a borrowed `CFStringRef` into a Rust `String`.
pub fn cf_string_to_rust(cf: CFTypeRef) -> Option<String> {
    if cf.is_null() {
        return None;
    }
    // SAFETY: Checks CoreFoundation runtime type ID before reading string contents.
    unsafe {
        if CFGetTypeID(cf) != CFStringGetTypeID() {
            return None;
        }
        let len = CFStringGetLength(cf);
        let cap = usize::try_from(len)
            .ok()?
            .saturating_mul(4)
            .saturating_add(1);
        let mut buf = vec![0u8; cap];
        let buf_len = isize::try_from(buf.len()).ok()?;
        let ok = CFStringGetCString(
            cf,
            buf.as_mut_ptr().cast::<c_char>(),
            buf_len,
            CF_STRING_ENCODING_UTF8,
        );
        if ok == 0 {
            return None;
        }
        let cstr = CStr::from_ptr(buf.as_ptr().cast::<c_char>());
        Some(cstr.to_string_lossy().into_owned())
    }
}

/// Reads an `i32` from a borrowed `CFNumberRef`.
pub fn cf_number_i32(cf: CFTypeRef) -> Option<i32> {
    if cf.is_null() {
        return None;
    }
    let mut val = 0i32;
    // SAFETY: Writes an `i32` into `val` when `cf` is a valid `CFNumberRef`.
    let ok = unsafe {
        CFNumberGetValue(
            cf,
            CF_NUMBER_SINT32_TYPE,
            ptr::addr_of_mut!(val).cast::<c_void>(),
        )
    };
    (ok != 0).then_some(val)
}

/// Reads an `f64` from a borrowed `CFNumberRef`.
pub fn cf_number_f64(cf: CFTypeRef) -> Option<f64> {
    if cf.is_null() {
        return None;
    }
    let mut val = 0.0f64;
    // SAFETY: Writes an `f64` into `val` when `cf` is a valid `CFNumberRef`.
    let ok = unsafe {
        CFNumberGetValue(
            cf,
            CF_NUMBER_FLOAT64_TYPE,
            ptr::addr_of_mut!(val).cast::<c_void>(),
        )
    };
    (ok != 0).then_some(val)
}

/// Reads a `bool` from a borrowed `CFBooleanRef`.
pub fn cf_bool(cf: CFTypeRef) -> Option<bool> {
    if cf.is_null() {
        return None;
    }
    // SAFETY: Verifies `CFBooleanGetTypeID()` before calling `CFBooleanGetValue`.
    unsafe {
        if CFGetTypeID(cf) != CFBooleanGetTypeID() {
            return None;
        }
        Some(CFBooleanGetValue(cf) != 0)
    }
}

/// Detects whether macOS 14+ `ScreenCaptureKit` (`SCScreenshotManager`) is available at runtime.
pub fn is_screencapturekit_available() -> bool {
    const SCK_PATH: &CStr =
        c"/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit";
    const CLASS_NAME: &CStr = c"SCScreenshotManager";
    // SAFETY: `dlopen` loads the system framework lazily; `objc_getClass` checks for the class.
    unsafe {
        let _ = libc::dlopen(SCK_PATH.as_ptr(), libc::RTLD_LAZY);
        !objc_getClass(CLASS_NAME.as_ptr()).is_null()
    }
}

/// Non-blocking TCC Screen Recording permission preflight (`CGPreflightScreenCaptureAccess`).
pub fn screen_recording_permission_granted() -> bool {
    // SAFETY: Read-only TCC permission query with no side effects or prompt.
    unsafe { CGPreflightScreenCaptureAccess() }
}

/// Non-blocking TCC Accessibility permission preflight (`AXIsProcessTrusted`).
pub fn accessibility_permission_granted() -> bool {
    // SAFETY: Read-only TCC permission query with no side effects or prompt.
    unsafe { AXIsProcessTrusted() }
}
