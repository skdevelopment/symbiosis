//! Cross-platform parent-PID liveness watching:
//! - Unix (preferred): inherited anonymous pipe EOF watch (`--parent-fd`), which wakes
//!   instantly on parent crash and is 100% immune to unreaped zombies and PID reuse.
//! - Unix (fallback): `kill(pid, 0)` + Linux `/proc/<pid>/stat` zombie detection, treating
//!   `EPERM` (PID reused by another user) as exited so recovery never hangs forever.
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

/// Checks whether a process with OS identifier `pid` is currently alive and owned by the
/// current user (non-zombie).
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
    if rc != 0 {
        // Both ESRCH (gone) and EPERM (PID reused by another UID such as root) indicate our
        // same-UID broker parent is no longer alive.
        return false;
    }

    // On Linux, detect unreaped zombie (`Z`) or dead (`X`/`x`) processes via `/proc/<pid>/stat`
    // because `kill(pid, 0)` still returns 0 for unreaped zombies.
    #[cfg(target_os = "linux")]
    if is_linux_zombie_or_dead(pid) {
        return false;
    }

    true
}

#[cfg(target_os = "linux")]
fn is_linux_zombie_or_dead(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    // Format: `<pid> (<comm>) <state> ...` — `comm` can contain spaces/parens, so find last ')'.
    let Some(after_comm) = stat.rsplit_once(')').map(|(_, rest)| rest.trim_start()) else {
        return false;
    };
    matches!(after_comm.as_bytes().first(), Some(b'Z' | b'X' | b'x'))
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

/// Waits asynchronously until an inherited Unix parent-liveness pipe FD reaches EOF.
///
/// The broker creates an anonymous pipe, keeps the write end open for its lifetime, and passes
/// the read end to `symbiosis-supervisor --parent-fd <fd>`. When the broker exits or crashes
/// (even via `SIGKILL` or becoming an unreaped zombie), the kernel closes the write end
/// immediately and `read(fd)` returns `0` (EOF) with zero polling and zero PID-reuse race.
#[cfg(unix)]
pub async fn wait_for_parent_fd_eof(fd: i32) -> ProcessExitReason {
    if fd < 0 {
        return ProcessExitReason::AlreadyDead;
    }
    tokio::task::spawn_blocking(move || wait_parent_fd_blocking(fd))
        .await
        .unwrap_or(ProcessExitReason::Exited)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn wait_parent_fd_blocking(fd: i32) -> ProcessExitReason {
    let mut buf = [0_u8; 64];
    loop {
        // SAFETY: `buf` is a valid stack buffer of length 64; `fd` is an inherited read-only pipe FD.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n == 0 {
            // SAFETY: Close the inherited read end once EOF is observed.
            let _ = unsafe { libc::close(fd) };
            return ProcessExitReason::Exited;
        }
        if n < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            if errno == Some(libc::EINTR) {
                continue;
            }
            if errno == Some(libc::EBADF) {
                return ProcessExitReason::AlreadyDead;
            }
            let _ = unsafe { libc::close(fd) };
            return ProcessExitReason::Exited;
        }
        // Ignore any heartbeat bytes written by the parent and continue waiting for EOF.
    }
}

/// Waits asynchronously until `pid` exits.
///
/// On Windows, blocks directly on `WaitForSingleObject(handle, INFINITE)` in a dedicated
/// blocking task for instant crash detection; on Unix, polls `is_process_alive(pid)` every
/// `poll_interval` (prefer [`wait_for_parent_fd_eof`] when an inherited pipe FD is available).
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
