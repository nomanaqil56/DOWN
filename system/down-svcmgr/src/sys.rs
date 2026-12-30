//! Safe internal POSIX/Linux syscall wrappers for `down-svcmgr` (`x86_64` and `aarch64`).

#![allow(non_camel_case_types)]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub type c_char = i8;
pub type c_int = i32;
pub type c_uint = u32;
pub type c_void = core::ffi::c_void;
pub type pid_t = i32;
pub type uid_t = u32;
pub type gid_t = u32;
pub type mode_t = u32;

pub const AT_FDCWD: c_int = -100;
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = 0o100;
pub const O_TRUNC: c_int = 0o1000;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2_000_000;
pub const O_PATH: c_int = 0o10_000_000;

#[cfg(target_arch = "x86_64")]
pub const O_DIRECTORY: c_int = 0o200_000;
#[cfg(target_arch = "aarch64")]
pub const O_DIRECTORY: c_int = 0o40_000;

#[cfg(target_arch = "x86_64")]
pub const O_NOFOLLOW: c_int = 0o400_000;
#[cfg(target_arch = "aarch64")]
pub const O_NOFOLLOW: c_int = 0o100_000;

pub const F_DUPFD: c_int = 0;
pub const F_GETFD: c_int = 1;
pub const F_SETFD: c_int = 2;
pub const FD_CLOEXEC: c_int = 1;
pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const F_DUPFD_CLOEXEC: c_int = 1030;

pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;

pub const PR_SET_PDEATHSIG: c_int = 1;
pub const PR_SET_CHILD_SUBREAPER: c_int = 36;

pub const WNOHANG: c_int = 1;
pub const SIGTERM: c_int = 15;
pub const SIGKILL: c_int = 9;
pub const SIG_SETMASK: c_int = 2;
pub const SIG_DFL: usize = 0;

pub const PIDFD_NONBLOCK: c_uint = O_NONBLOCK as c_uint;
pub const SYS_PIDFD_SEND_SIGNAL: isize = 424;
pub const SYS_PIDFD_OPEN: isize = 434;
pub const SYS_CLOSE_RANGE: isize = 436;

#[cfg(target_arch = "x86_64")]
pub const SYS_GETDENTS64: isize = 217;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETDENTS64: isize = 61;

pub const CLOCK_MONOTONIC: c_int = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdSanitizeMode {
    CloseRangeThenProcFd,
    ProcFdOnly,
    FailSimulated,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SigSet {
    pub val: [u64; 16],
}

impl Default for SigSet {
    fn default() -> Self {
        Self { val: [0; 16] }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TimeSpec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

unsafe extern "C" {
    fn __errno_location() -> *mut c_int;
    fn fork() -> pid_t;
    fn _exit(status: c_int) -> !;
    fn execve(pathname: *const u8, argv: *const *const u8, envp: *const *const u8) -> c_int;
    fn pipe2(pipefd: *mut c_int, flags: c_int) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn openat(dirfd: c_int, pathname: *const u8, flags: c_int, mode: mode_t) -> c_int;
    fn renameat(olddirfd: c_int, oldpath: *const u8, newdirfd: c_int, newpath: *const u8) -> c_int;
    fn unlinkat(dirfd: c_int, pathname: *const u8, flags: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn umask(mask: mode_t) -> mode_t;
    fn fcntl(fd: c_int, cmd: c_int, arg: c_int) -> c_int;
    fn setpgid(pid: pid_t, pgid: pid_t) -> c_int;
    fn getppid() -> pid_t;
    fn getuid() -> uid_t;
    fn geteuid() -> uid_t;
    fn getegid() -> gid_t;
    fn setgroups(size: usize, list: *const gid_t) -> c_int;
    fn setgid(gid: gid_t) -> c_int;
    fn setuid(uid: uid_t) -> c_int;
    fn prctl(option: c_int, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> c_int;
    fn waitpid(pid: pid_t, wstatus: *mut c_int, options: c_int) -> pid_t;
    fn kill(pid: pid_t, sig: c_int) -> c_int;
    fn fsync(fd: c_int) -> c_int;
    fn lseek(fd: c_int, offset: i64, whence: c_int) -> i64;
    fn getgroups(size: c_int, list: *mut gid_t) -> c_int;
    fn chdir(path: *const u8) -> c_int;
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn pthread_sigmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn signal(signum: c_int, handler: usize) -> usize;
    fn clock_gettime(clk_id: c_int, tp: *mut TimeSpec) -> c_int;
    fn syscall(number: isize, ...) -> isize;
}

pub fn last_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid thread-local pointer in glibc.
    unsafe { *__errno_location() }
}

pub fn monotonic_now_ns() -> u64 {
    let mut ts = TimeSpec::default();
    // SAFETY: `ts` points to initialized stack memory matching `struct timespec`.
    let rc = unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    if rc < 0 || ts.tv_sec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.max(0) as u64)
}

pub fn monotonic_now_ms() -> u64 {
    monotonic_now_ns() / 1_000_000
}

pub fn pipe2_cloexec() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element stack buffer.
    if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and returned two newly owned file descriptors.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

pub fn set_nonblocking_fd(fd: &impl AsRawFd) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: Valid owned descriptor queried with `F_GETFL`.
    let flags = unsafe { fcntl(raw, F_GETFL, 0) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Restores existing flags plus `O_NONBLOCK`.
    if unsafe { fcntl(raw, F_SETFL, flags | O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn openat_checked(
    dirfd: RawFd,
    rel_name: &str,
    flags: c_int,
    mode: mode_t,
) -> io::Result<OwnedFd> {
    let c_name = CString::new(rel_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path component"))?;
    // SAFETY: Valid `dirfd` and NUL-terminated path passed to `openat`.
    let fd = unsafe { openat(dirfd, c_name.as_ptr().cast::<u8>(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Kernel returned a fresh file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn path_exists_nofollow(dirfd: RawFd, rel_name: &str) -> io::Result<bool> {
    match openat_checked(dirfd, rel_name, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0) {
        Ok(_fd) => Ok(true),
        Err(err) if err.raw_os_error() == Some(2 /* ENOENT */) => Ok(false),
        // ELOOP means symlink exists at target; anything non-ENOENT counts as present/uncertain.
        Err(_) => Ok(true),
    }
}

pub fn renameat_checked(
    olddirfd: RawFd,
    old_name: &str,
    newdirfd: RawFd,
    new_name: &str,
) -> io::Result<()> {
    let c_old = CString::new(old_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in old name"))?;
    let c_new = CString::new(new_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in new name"))?;
    // SAFETY: Valid dirfds and NUL-terminated strings.
    if unsafe {
        renameat(
            olddirfd,
            c_old.as_ptr().cast::<u8>(),
            newdirfd,
            c_new.as_ptr().cast::<u8>(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn unlinkat_checked(dirfd: RawFd, rel_name: &str) -> io::Result<()> {
    let c_name = CString::new(rel_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in filename"))?;
    // SAFETY: Valid dirfd and NUL-terminated name.
    if unsafe { unlinkat(dirfd, c_name.as_ptr().cast::<u8>(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn flock_nonblocking(fd: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: Valid descriptor locked exclusively without blocking.
    if unsafe { flock(fd.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn fsync_fd(fd: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: Valid descriptor.
    if unsafe { fsync(fd.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn write_all_raw(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: Valid fd and non-empty initialized slice.
        let n = unsafe { write(fd, data.as_ptr().cast::<c_void>(), data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

pub fn read_nonblocking(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    loop {
        // SAFETY: Valid fd and writable slice.
        let n = unsafe { read(fd, buf.as_mut_ptr().cast::<c_void>(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return Ok(None),
                _ => return Err(err),
            }
        }
        return Ok(Some(n as usize));
    }
}

pub fn set_child_subreaper(enable: bool) -> io::Result<()> {
    // SAFETY: Linux `prctl(PR_SET_CHILD_SUBREAPER, 0|1, ...)` takes integer arguments.
    if unsafe { prctl(PR_SET_CHILD_SUBREAPER, usize::from(enable), 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn pidfd_open_nonblock(pid: pid_t) -> io::Result<OwnedFd> {
    if pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pid must be positive",
        ));
    }
    // SAFETY: Linux syscall 434 (`pidfd_open(pid, PIDFD_NONBLOCK)`).
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as isize, PIDFD_NONBLOCK as isize) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Kernel returned an owned pidfd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub fn pidfd_send_signal(pidfd: &OwnedFd, sig: c_int) -> io::Result<()> {
    // SAFETY: Linux syscall 424 (`pidfd_send_signal(pidfd, sig, NULL, 0)`).
    let rc = unsafe {
        syscall(
            SYS_PIDFD_SEND_SIGNAL,
            pidfd.as_raw_fd() as isize,
            sig as isize,
            0usize,
            0usize,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn try_setpgid(pid: pid_t, pgid: pid_t) -> io::Result<()> {
    // SAFETY: POSIX `setpgid`.
    if unsafe { setpgid(pid, pgid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn kill_raw(pid: pid_t, sig: c_int) -> io::Result<()> {
    // SAFETY: POSIX `kill`.
    if unsafe { kill(pid, sig) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitStatus {
    StillRunning,
    Reaped(ExitDisposition),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitDisposition {
    Exited(i32),
    Signaled(i32),
    Other(i32),
}

impl ExitDisposition {
    pub fn from_raw(status: c_int) -> Self {
        let term_sig = status & 0x7f;
        if term_sig == 0 {
            Self::Exited((status & 0xff00) >> 8)
        } else if (((term_sig as i8).wrapping_add(1)) >> 1) > 0 {
            Self::Signaled(term_sig)
        } else {
            Self::Other(status)
        }
    }

    pub fn format_short(self) -> String {
        match self {
            Self::Exited(code) => format!("exit:{code}"),
            Self::Signaled(sig) => format!("sig:{sig}"),
            Self::Other(raw) => format!("raw:{raw}"),
        }
    }
}

pub fn waitpid_nohang(pid: pid_t) -> io::Result<Option<(pid_t, ExitDisposition)>> {
    let mut status: c_int = 0;
    loop {
        // SAFETY: `status` points to initialized stack storage.
        let rc = unsafe { waitpid(pid, &mut status, WNOHANG) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        return Ok(Some((rc, ExitDisposition::from_raw(status))));
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: `getuid` cannot fail.
    unsafe { getuid() }
}

pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` cannot fail.
    unsafe { geteuid() }
}

pub fn current_egid() -> u32 {
    // SAFETY: `getegid` cannot fail.
    unsafe { getegid() }
}

pub fn current_supplementary_groups() -> io::Result<Vec<u32>> {
    // SAFETY: Querying size `0` does not dereference `null_mut`.
    let n = unsafe { getgroups(0, core::ptr::null_mut()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut gids = vec![0u32; n as usize];
    // SAFETY: `gids` holds `n` writable `gid_t` slots.
    let actual = unsafe { getgroups(n, gids.as_mut_ptr()) };
    if actual < 0 {
        return Err(io::Error::last_os_error());
    }
    gids.truncate(actual as usize);
    Ok(gids)
}

pub fn dup_fd_no_cloexec_at(fd: &impl AsRawFd, min_fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD` allocates the lowest free FD `>= min_fd` without `FD_CLOEXEC`.
    let raw = unsafe { fcntl(fd.as_raw_fd(), F_DUPFD, min_fd) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh owned FD.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub fn swap_umask(new_mask: mode_t) -> mode_t {
    // SAFETY: `umask` sets process mask atomically and returns previous mask.
    unsafe { umask(new_mask) }
}

/// Executes `f()` while temporarily setting `umask`, always restoring original mask afterwards.
pub fn with_umask<T>(temp_mask: mode_t, f: impl FnOnce() -> T) -> T {
    let old = swap_umask(temp_mask);
    let out = f();
    let _ = swap_umask(old);
    out
}

/// Forks child cleanly. Returns `Ok(Some(child_pid))` in parent, `Ok(None)` in child.
pub fn fork_process() -> io::Result<Option<pid_t>> {
    // SAFETY: Caller (`down-svcmgr`) is strictly single-threaded with no active threads.
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 { Ok(None) } else { Ok(Some(pid)) }
}

/// Async-signal-safe child setup & `execve` trampoline executed only inside the forked child (`pid == 0`).
/// Never allocates heap memory between `fork()` and `execve()`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn child_exec_trampoline(
    mgr_pid: pid_t,
    devnull_fd: RawFd,
    stdout_wr: RawFd,
    stderr_wr: RawFd,
    exec_wr: RawFd,
    gate_rd: RawFd,
    uid: u32,
    gid: u32,
    drop_privs: bool,
    sup_groups_ptr: *const gid_t,
    sup_groups_len: usize,
    sanitize_mode: FdSanitizeMode,
    exec_cstr_ptr: *const u8,
    argv_ptrs: *const *const u8,
    envp_ptrs: *const *const u8,
) -> ! {
    // 1. Restore default signal dispositions & empty signal mask so blocked parent signals do not leak.
    let mut empty = SigSet::default();
    unsafe {
        sigemptyset(&mut empty);
        pthread_sigmask(SIG_SETMASK, &empty, core::ptr::null_mut());
        for sig in 1..=31 {
            if sig != SIGKILL && sig != 19 {
                let _ = signal(sig, SIG_DFL);
            }
        }
        // 2. Process group isolation + best-effort direct-child PDEATHSIG + pre-prctl parent race guard.
        let _ = setpgid(0, 0);
        let _ = prctl(PR_SET_PDEATHSIG, SIGTERM as usize, 0, 0, 0);
        if getppid() != mgr_pid {
            _exit(127);
        }
    }

    // 3. Block on 1-byte gate_pipe BEFORE relocating FDs or calling execve().
    let mut gate_byte = 0u8;
    loop {
        let n = unsafe { read(gate_rd, (&mut gate_byte as *mut u8).cast::<c_void>(), 1) };
        if n < 0 {
            if last_errno() == 4
            /* EINTR */
            {
                continue;
            }
            unsafe { _exit(127) };
        }
        if n == 0 || gate_byte != b'G' {
            // Parent closed gate_pipe without releasing 'G' (Case B pre-exec abort).
            unsafe { _exit(127) };
        }
        break;
    }

    // 4. Relocate devnull/stdout_wr/stderr_wr/exec_wr above FD 10 to prevent collisions with 0..=3,
    //    then map strictly to 0, 1, 2, 3 (`exec_wr` keeps `FD_CLOEXEC`).
    unsafe {
        let dn_hi = fcntl(devnull_fd, F_DUPFD_CLOEXEC, 10);
        let out_hi = fcntl(stdout_wr, F_DUPFD_CLOEXEC, 10);
        let err_hi = fcntl(stderr_wr, F_DUPFD_CLOEXEC, 10);
        let ex_hi = fcntl(exec_wr, F_DUPFD_CLOEXEC, 10);
        if dn_hi < 0 || out_hi < 0 || err_hi < 0 || ex_hi < 0 {
            let err = last_errno();
            report_errno_and_exit(exec_wr, if err > 0 { err } else { 22 });
        }

        if dup2(dn_hi, 0) < 0 || dup2(out_hi, 1) < 0 || dup2(err_hi, 2) < 0 || dup2(ex_hi, 3) < 0 {
            let err = last_errno();
            report_errno_and_exit(ex_hi, if err > 0 { err } else { 9 });
        }
        if fcntl(3, F_SETFD, FD_CLOEXEC) < 0 {
            let err = last_errno();
            report_errno_and_exit(3, if err > 0 { err } else { 9 });
        }

        if let Err(err) = sanitize_fds_above_three(sanitize_mode) {
            report_errno_and_exit(3, if err > 0 { err } else { 38 });
        }

        let _ = chdir(b"/\0".as_ptr());

        if drop_privs {
            if sup_groups_len == 0 || sup_groups_ptr.is_null() {
                report_errno_and_exit(3, 22 /* EINVAL */);
            }
            if setgroups(sup_groups_len, sup_groups_ptr) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { 1 });
            }
            if setgid(gid) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { 1 });
            }
            if setuid(uid) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { 1 });
            }
        }

        execve(exec_cstr_ptr, argv_ptrs, envp_ptrs);
        let err = last_errno();
        report_errno_and_exit(3, if err > 0 { err } else { 2 });
    }
}

unsafe fn sanitize_fds_above_three(mode: FdSanitizeMode) -> Result<(), i32> {
    match mode {
        FdSanitizeMode::CloseRangeThenProcFd => {
            if unsafe { syscall(SYS_CLOSE_RANGE, 4usize, u32::MAX as usize, 0usize) } == 0 {
                Ok(())
            } else {
                unsafe { close_fds_from_proc_self_fd(4) }
            }
        }
        FdSanitizeMode::ProcFdOnly => unsafe { close_fds_from_proc_self_fd(4) },
        FdSanitizeMode::FailSimulated => Err(38 /* ENOSYS */),
    }
}

/// Closes every open FD `>= min_fd` using `/proc/self/fd` and `SYS_getdents64` with zero heap allocation.
/// Fails closed if `/proc/self/fd` cannot be read reliably.
unsafe fn close_fds_from_proc_self_fd(min_fd: RawFd) -> Result<(), i32> {
    let dir_fd = unsafe {
        openat(
            AT_FDCWD,
            b"/proc/self/fd\0".as_ptr(),
            O_RDONLY | O_DIRECTORY | O_CLOEXEC,
            0,
        )
    };
    if dir_fd < 0 {
        let err = last_errno();
        return Err(if err > 0 { err } else { 2 });
    }

    let mut buf = [0u8; 2048];
    let mut batch = [0i32; 128];

    loop {
        let mut closed_any = false;
        loop {
            let n = unsafe {
                syscall(
                    SYS_GETDENTS64,
                    dir_fd as isize,
                    buf.as_mut_ptr() as isize,
                    buf.len() as isize,
                )
            };
            if n < 0 {
                let err = last_errno();
                if err == 4
                /* EINTR */
                {
                    continue;
                }
                let _ = unsafe { close(dir_fd) };
                return Err(if err > 0 { err } else { 5 });
            }
            let total = n as usize;
            if total == 0 {
                break;
            }

            let mut off = 0usize;
            let mut batch_len = 0usize;
            while off < total {
                if off + 20 > total {
                    let _ = unsafe { close(dir_fd) };
                    return Err(5 /* EIO */);
                }
                let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
                if reclen < 20 || off + reclen > total {
                    let _ = unsafe { close(dir_fd) };
                    return Err(5 /* EIO */);
                }
                let name_bytes = &buf[off + 19..off + reclen];
                let nul_pos = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_bytes.len());
                let entry_name = &name_bytes[..nul_pos];
                if let Some(fd) = parse_positive_fd_name(entry_name)
                    && fd >= min_fd
                    && fd != dir_fd
                {
                    batch[batch_len] = fd;
                    batch_len += 1;
                    if batch_len == batch.len() {
                        for &target in &batch[..batch_len] {
                            let _ = unsafe { close(target) };
                        }
                        closed_any = true;
                        batch_len = 0;
                    }
                }
                off += reclen;
            }

            for &target in &batch[..batch_len] {
                let _ = unsafe { close(target) };
            }
            if batch_len > 0 {
                closed_any = true;
            }
        }

        if !closed_any {
            break;
        }
        if unsafe {
            lseek(dir_fd, 0, 0 /* SEEK_SET */)
        } < 0
        {
            let err = last_errno();
            let _ = unsafe { close(dir_fd) };
            return Err(if err > 0 { err } else { 5 });
        }
    }

    let _ = unsafe { close(dir_fd) };
    Ok(())
}

fn parse_positive_fd_name(name: &[u8]) -> Option<RawFd> {
    if name.is_empty() || name == b"." || name == b".." {
        return None;
    }
    let mut val: i32 = 0;
    for &b in name {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as i32)?;
    }
    Some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_fd_entry_names_and_reads_caller_groups() {
        assert_eq!(parse_positive_fd_name(b"0"), Some(0));
        assert_eq!(parse_positive_fd_name(b"1050"), Some(1050));
        assert_eq!(parse_positive_fd_name(b"65535"), Some(65535));
        assert_eq!(parse_positive_fd_name(b"."), None);
        assert_eq!(parse_positive_fd_name(b".."), None);
        assert_eq!(parse_positive_fd_name(b""), None);
        assert_eq!(parse_positive_fd_name(b"abc"), None);

        let g = current_supplementary_groups().unwrap();
        assert!(!g.is_empty());
    }
}

unsafe fn report_errno_and_exit(exec_wr: RawFd, errno_val: i32) -> ! {
    let bytes = errno_val.to_ne_bytes();
    let mut off = 0usize;
    while off < 4 {
        let n = unsafe { write(exec_wr, bytes[off..].as_ptr().cast::<c_void>(), 4 - off) };
        if n < 0 {
            if last_errno() == 4 {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        off += n as usize;
    }
    unsafe { _exit(127) }
}
