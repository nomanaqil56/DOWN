//! Minimal glibc syscall helpers specific to `down-healthd` (`x86_64` and `aarch64`).

#![allow(non_camel_case_types)]

pub type mode_t = u32;

unsafe extern "C" {
    fn umask(mask: mode_t) -> mode_t;
}

/// Temporarily applies `temp_umask` while running `f`, then restores the previous `umask`.
///
/// Safe only in single-threaded execution (matching `down-healthd`'s single-threaded `epoll` design).
pub fn with_umask<T>(temp_umask: mode_t, f: impl FnOnce() -> T) -> T {
    let prev = unsafe { umask(temp_umask) };
    let res = f();
    let _ = unsafe { umask(prev) };
    res
}
