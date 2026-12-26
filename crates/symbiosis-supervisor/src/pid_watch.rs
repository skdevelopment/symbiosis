//! Cross-platform parent-PID liveness watching:
//! - Unix: `kill(pid, 0)` (handles `EPERM` as alive, `ESRCH` as exited).
//! - Windows: `OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)` +
//!   `WaitForSingleObject`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Reason a watched broker parent PID terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessExitReason {
    /// Process was alive when watching began and subsequently exited or crashed.
    Exited,
    /// Process was already gone before watching began.
    AlreadyDead,
}

/// Checks whether a process with OS identifier `pid` is currently alive.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `kill(pid, 0)` sends no signal; it only checks process existence and permissions.
    let rc = unsafe { libc::kill(pid_t, 0) };
    if rc == 0 {
        return true;
    }
    let errno = std::io::Error::last_os_error().raw_os_error();
    errno == Some(libc::EPERM)
}

/// Checks whether a process with OS identifier `pid` is currently alive.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn is_process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    if pid == 0 {
        return false;
    }
    // SAFETY: Opens a limited/synchronize handle, probes exit state with 0ms wait, and closes handle.
    unsafe {
        let Ok(handle) = OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) else {
            return false;
        };
        let wait = WaitForSingleObject(handle, 0);
        let _ = CloseHandle(handle);
        wait == WAIT_TIMEOUT
    }
}

#[cfg(not(any(unix, windows)))]
pub fn is_process_alive(_pid: u32) -> bool {
    false
}

/// Waits asynchronously until `pid` exits.
///
/// On Windows, blocks directly on `WaitForSingleObject(handle, INFINITE)` in a dedicated
/// blocking task for instant crash detection; on Unix, polls `kill(pid, 0)` every `poll_interval`.
pub async fn wait_for_process_exit(pid: u32, poll_interval: Duration) -> ProcessExitReason {
    if !is_process_alive(pid) {
        return ProcessExitReason::AlreadyDead;
    }

    #[cfg(windows)]
    {
        let _ = poll_interval;
        let waited = tokio::task::spawn_blocking(move || wait_windows_process_blocking(pid)).await;
        if matches!(waited, Ok(true)) {
            return ProcessExitReason::Exited;
        }
    }

    let step = poll_interval.max(Duration::from_millis(5));
    while is_process_alive(pid) {
        tokio::time::sleep(step).await;
    }
    ProcessExitReason::Exited
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn wait_windows_process_blocking(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{
        INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    // SAFETY: Opens a synchronize-only handle, waits for process termination, and closes handle.
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) else {
            return false;
        };
        let status = WaitForSingleObject(handle, INFINITE);
        let _ = CloseHandle(handle);
        status == WAIT_OBJECT_0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_process_is_alive_and_zero_pid_is_not() {
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));
    }
}
