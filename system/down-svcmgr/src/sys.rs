//! Safe internal POSIX/Linux syscall wrappers for `down-svcmgr` (`x86_64` and `aarch64`).

#![allow(non_camel_case_types)]

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::mem::{offset_of, size_of};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;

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

pub const AT_REMOVEDIR: c_int = 0x200;
pub const AT_EMPTY_PATH: c_int = 0x1000;

pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
pub const SYSFS_MAGIC: i64 = 0x6265_6572;

pub const MS_NOSUID: usize = 0x2;
pub const MS_NODEV: usize = 0x4;
pub const MS_NOEXEC: usize = 0x8;

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const EACCES: i32 = 13;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EINVAL: i32 = 22;
pub const ERANGE: i32 = 34;
pub const ENOSYS: i32 = 38;
pub const ELOOP: i32 = 40;
pub const ENODATA: i32 = 61;
pub const EPROTO: i32 = 71;
pub const EOPNOTSUPP: i32 = 95;
pub const ECANCELED: i32 = 125;

pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;

pub const PR_SET_PDEATHSIG: c_int = 1;
pub const PR_CAPBSET_READ: c_int = 23;
pub const PR_CAPBSET_DROP: c_int = 24;
pub const PR_SET_CHILD_SUBREAPER: c_int = 36;
pub const PR_SET_NO_NEW_PRIVS: c_int = 38;
pub const PR_GET_NO_NEW_PRIVS: c_int = 39;
pub const PR_CAP_AMBIENT: c_int = 47;
pub const PR_CAP_AMBIENT_IS_SET: usize = 1;
pub const PR_CAP_AMBIENT_CLEAR_ALL: usize = 4;

pub const _LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
pub const CAP_DEFAULT_LAST_CAP: u32 = 40;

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
pub const SYS_FGETXATTR: isize = 193;
#[cfg(target_arch = "aarch64")]
pub const SYS_FGETXATTR: isize = 10;

#[cfg(target_arch = "x86_64")]
pub const SYS_CAPGET: isize = 125;
#[cfg(target_arch = "aarch64")]
pub const SYS_CAPGET: isize = 90;

#[cfg(target_arch = "x86_64")]
pub const SYS_CAPSET: isize = 126;
#[cfg(target_arch = "aarch64")]
pub const SYS_CAPSET: isize = 91;

#[cfg(target_arch = "x86_64")]
pub const SYS_EXECVEAT: isize = 322;
#[cfg(target_arch = "aarch64")]
pub const SYS_EXECVEAT: isize = 281;

#[cfg(target_arch = "x86_64")]
pub const SYS_GETDENTS64: isize = 217;
#[cfg(target_arch = "aarch64")]
pub const SYS_GETDENTS64: isize = 61;

pub const CLOCK_MONOTONIC: c_int = 1;
pub const POLLIN: i16 = 0x001;
pub const POLLERR: i16 = 0x008;
pub const POLLHUP: i16 = 0x010;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub fd: RawFd,
    pub events: i16,
    pub revents: i16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdSanitizeMode {
    CloseRangeThenProcFd,
    ProcFdOnly,
    FailSimulated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapDropFault {
    None,
    FailAmbientClear,
    FailBsetDrop,
    FailCapset,
    FailNoNewPrivs,
    FailChildSelfCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileCapStatus {
    AbsentNoData,
    UnsupportedFs,
    Present,
    Error(i32),
}

impl FileCapStatus {
    pub fn is_clean(self) -> bool {
        matches!(self, Self::AbsentNoData | Self::UnsupportedFs)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::AbsentNoData => "absent",
            Self::UnsupportedFs => "fs_unsupported",
            Self::Present => "present",
            Self::Error(_) => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecFileAudit {
    pub is_regular: bool,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub is_setid: bool,
    pub is_elf: bool,
    pub is_script: bool,
    pub file_cap: FileCapStatus,
}

impl ExecFileAudit {
    pub fn is_clean_verified_elf(self) -> bool {
        self.is_regular
            && !self.is_setid
            && self.is_elf
            && !self.is_script
            && self.file_cap.is_clean()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildCredConfig {
    pub uid: u32,
    pub gid: u32,
    pub drop_privs: bool,
    pub enforce_cap_zero_and_nnp: bool,
    pub cap_last_cap: u32,
    pub use_execveat: bool,
    pub sanitize_mode: FdSanitizeMode,
    pub cap_fault: CapDropFault,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcSecurityStatus {
    pub uids: [u32; 4],
    pub gids: [u32; 4],
    pub groups: Vec<u32>,
    pub no_new_privs: u64,
    pub cap_inh: u64,
    pub cap_prm: u64,
    pub cap_eff: u64,
    pub cap_bnd: u64,
    pub cap_amb: u64,
}

impl ProcSecurityStatus {
    pub fn verify_verified_confined(
        &self,
        expected_uid: u32,
        expected_gid: u32,
    ) -> Result<(), String> {
        if expected_uid == 0 || expected_gid == 0 {
            return Err("expected non-root uid and gid for VerifiedConfined".to_string());
        }
        if self.uids != [expected_uid; 4] {
            return Err(format!(
                "Uid tuple {:?} does not match expected [{expected_uid}; 4]",
                self.uids
            ));
        }
        if self.gids != [expected_gid; 4] {
            return Err(format!(
                "Gid tuple {:?} does not match expected [{expected_gid}; 4]",
                self.gids
            ));
        }
        if self.groups.contains(&0) {
            return Err(format!(
                "unexpected root group 0 present in child Groups: {:?}",
                self.groups
            ));
        }
        if self.no_new_privs != 1 {
            return Err(format!("NoNewPrivs={} (expected 1)", self.no_new_privs));
        }
        if self.cap_eff != 0 {
            return Err(format!("unexpected non-zero CapEff={:#018x}", self.cap_eff));
        }
        if self.cap_prm != 0 {
            return Err(format!("unexpected non-zero CapPrm={:#018x}", self.cap_prm));
        }
        if self.cap_inh != 0 {
            return Err(format!("unexpected non-zero CapInh={:#018x}", self.cap_inh));
        }
        if self.cap_bnd != 0 {
            return Err(format!("unexpected non-zero CapBnd={:#018x}", self.cap_bnd));
        }
        if self.cap_amb != 0 {
            return Err(format!("unexpected non-zero CapAmb={:#018x}", self.cap_amb));
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatFs {
    pub f_type: i64,
    pub _rest: [u8; 112],
}

impl Default for StatFs {
    fn default() -> Self {
        Self {
            f_type: 0,
            _rest: [0; 112],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

const _: () = {
    assert!(size_of::<StatFs>() == 120);
    assert!(offset_of!(StatFs, f_type) == 0);
    assert!(size_of::<CapUserHeader>() == 8);
    assert!(size_of::<CapUserData>() == 12);
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SigSet {
    pub val: [u64; 16],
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
    fn mkdirat(dirfd: c_int, pathname: *const u8, mode: mode_t) -> c_int;
    fn renameat(olddirfd: c_int, oldpath: *const u8, newdirfd: c_int, newpath: *const u8) -> c_int;
    fn unlinkat(dirfd: c_int, pathname: *const u8, flags: c_int) -> c_int;
    fn fstatfs(fd: c_int, buf: *mut StatFs) -> c_int;
    fn mount(
        source: *const u8,
        target: *const u8,
        filesystemtype: *const u8,
        mountflags: usize,
        data: *const c_void,
    ) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn umask(mask: mode_t) -> mode_t;
    fn fcntl(fd: c_int, cmd: c_int, arg: c_int) -> c_int;
    fn setpgid(pid: pid_t, pgid: pid_t) -> c_int;
    fn getppid() -> pid_t;
    fn getuid() -> uid_t;
    fn geteuid() -> uid_t;
    fn getgid() -> gid_t;
    fn getegid() -> gid_t;
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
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

pub fn mkdirat_checked(dirfd: RawFd, rel_name: &str, mode: mode_t) -> io::Result<()> {
    let c_name = CString::new(rel_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in dirname"))?;
    // SAFETY: Valid dirfd and NUL-terminated name.
    if unsafe { mkdirat(dirfd, c_name.as_ptr().cast::<u8>(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn unlinkat_dir_checked(dirfd: RawFd, rel_name: &str) -> io::Result<()> {
    let c_name = CString::new(rel_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in dirname"))?;
    // SAFETY: Valid dirfd and NUL-terminated name with `AT_REMOVEDIR`.
    if unsafe { unlinkat(dirfd, c_name.as_ptr().cast::<u8>(), AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn fstatfs_type(fd: RawFd) -> io::Result<i64> {
    let mut st = StatFs::default();
    // SAFETY: `st` matches kernel `struct statfs` layout validated at compile time.
    if unsafe { fstatfs(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st.f_type)
}

pub fn mount_cgroup2(target: &str) -> io::Result<()> {
    let c_target = CString::new(target)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in mount target"))?;
    // SAFETY: Valid NUL-terminated strings and read-only mount flags for cgroup2.
    if unsafe {
        mount(
            c"none".as_ptr().cast::<u8>(),
            c_target.as_ptr().cast::<u8>(),
            c"cgroup2".as_ptr().cast::<u8>(),
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            core::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn lseek_set_zero(fd: RawFd) -> io::Result<()> {
    // SAFETY: Valid file descriptor repositioned to byte offset 0.
    if unsafe {
        lseek(fd, 0, 0 /* SEEK_SET */)
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn metadata_from_raw_fd(fd: RawFd) -> io::Result<fs::Metadata> {
    // SAFETY: Temporarily wraps `fd` without taking ownership (`mem::forget`).
    let file = unsafe { File::from_raw_fd(fd) };
    let res = file.metadata();
    std::mem::forget(file);
    res
}

pub fn probe_security_capability_xattr(fd: RawFd) -> FileCapStatus {
    let mut buf = [0u8; 64];
    // SAFETY: Linux `fgetxattr(fd, "security.capability", buf, len)` syscall.
    let rc = unsafe {
        syscall(
            SYS_FGETXATTR,
            fd as isize,
            c"security.capability".as_ptr() as isize,
            buf.as_mut_ptr() as isize,
            buf.len() as isize,
        )
    };
    if rc >= 0 {
        return FileCapStatus::Present;
    }
    let err = last_errno();
    if err == ENODATA {
        FileCapStatus::AbsentNoData
    } else if err == EOPNOTSUPP {
        FileCapStatus::UnsupportedFs
    } else if err == ERANGE {
        FileCapStatus::Present
    } else {
        FileCapStatus::Error(err)
    }
}

/// Opens `path` without symlink traversal (`O_NOFOLLOW`) and audits regular-file permissions,
/// SUID/SGID mode bits, ELF magic, and `security.capability` xattrs atomically on the pinned FD.
pub fn inspect_exec_binary(
    path: &str,
    trusted_uid: Option<u32>,
    check_exec_perm: bool,
) -> io::Result<(OwnedFd, ExecFileAudit)> {
    let fd = openat_checked(AT_FDCWD, path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0)?;
    let meta = metadata_from_raw_fd(fd.as_raw_fd())?;
    let is_regular = meta.file_type().is_file();
    if !is_regular {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("EXEC '{path}' is not a regular file"),
        ));
    }
    let mode = meta.mode();
    if check_exec_perm && (mode & 0o111) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("EXEC '{path}' is not executable"),
        ));
    }
    if (mode & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("EXEC '{path}' is group/world-writable"),
        ));
    }
    if let Some(uid) = trusted_uid
        && meta.uid() != uid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("EXEC '{path}' uid={} != trusted {uid}", meta.uid()),
        ));
    }

    let mut hdr = [0u8; 4];
    let n = {
        // SAFETY: Reads header bytes from the freshly opened owned descriptor, then rewinds.
        let mut f = unsafe { File::from_raw_fd(fd.as_raw_fd()) };
        let read_res = f.read(&mut hdr);
        std::mem::forget(f);
        read_res?
    };
    let _ = lseek_set_zero(fd.as_raw_fd());

    let is_elf = n == 4 && hdr == [0x7f, b'E', b'L', b'F'];
    let is_script = n >= 2 && &hdr[..2] == b"#!";
    let is_setid = (mode & (S_ISUID | S_ISGID)) != 0;
    let file_cap = probe_security_capability_xattr(fd.as_raw_fd());

    Ok((
        fd,
        ExecFileAudit {
            is_regular,
            mode,
            uid: meta.uid(),
            gid: meta.gid(),
            is_setid,
            is_elf,
            is_script,
            file_cap,
        },
    ))
}

pub fn query_cap_last_cap() -> u32 {
    if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        && let Ok(val) = raw.trim().parse::<u32>()
        && val <= 63
    {
        return val;
    }
    let mut last = 0u32;
    for cap in 0..=63usize {
        // SAFETY: `PR_CAPBSET_READ` checks whether capability bit exists (`>=0` valid, `-EINVAL` ends).
        let rc = unsafe { prctl(PR_CAPBSET_READ, cap, 0, 0, 0) };
        if rc < 0 {
            break;
        }
        last = cap as u32;
    }
    if last == 0 {
        CAP_DEFAULT_LAST_CAP
    } else {
        last
    }
}

pub fn query_user_ns_disabled() -> bool {
    matches!(
        fs::symlink_metadata("/proc/self/ns/user"),
        Err(err) if err.kind() == io::ErrorKind::NotFound
    )
}

pub fn read_proc_status_security(pid: pid_t) -> io::Result<ProcSecurityStatus> {
    if pid <= 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
    }
    let path = format!("/proc/{pid}/status");
    let raw = fs::read_to_string(path)?;
    parse_proc_status_security(&raw)
}

pub fn parse_proc_status_security(raw: &str) -> io::Result<ProcSecurityStatus> {
    let mut uids: Option<[u32; 4]> = None;
    let mut gids: Option<[u32; 4]> = None;
    let mut groups: Option<Vec<u32>> = None;
    let mut no_new_privs: Option<u64> = None;
    let mut cap_inh: Option<u64> = None;
    let mut cap_prm: Option<u64> = None;
    let mut cap_eff: Option<u64> = None;
    let mut cap_bnd: Option<u64> = None;
    let mut cap_amb: Option<u64> = None;

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let v = val.trim();
        match key {
            "Uid" => uids = parse_four_u32(v),
            "Gid" => gids = parse_four_u32(v),
            "Groups" => {
                let mut parsed = Vec::new();
                for tok in v.split_whitespace() {
                    let g = tok.parse::<u32>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid Groups entry")
                    })?;
                    parsed.push(g);
                }
                groups = Some(parsed);
            }
            "NoNewPrivs" => {
                no_new_privs = Some(v.parse::<u64>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid NoNewPrivs")
                })?);
            }
            "CapInh" => cap_inh = Some(parse_hex_u64(v)?),
            "CapPrm" => cap_prm = Some(parse_hex_u64(v)?),
            "CapEff" => cap_eff = Some(parse_hex_u64(v)?),
            "CapBnd" => cap_bnd = Some(parse_hex_u64(v)?),
            "CapAmb" => cap_amb = Some(parse_hex_u64(v)?),
            _ => {}
        }
    }

    Ok(ProcSecurityStatus {
        uids: uids.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Uid"))?,
        gids: gids.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Gid"))?,
        groups: groups
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing Groups"))?,
        no_new_privs: no_new_privs
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing NoNewPrivs"))?,
        cap_inh: cap_inh
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CapInh"))?,
        cap_prm: cap_prm
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CapPrm"))?,
        cap_eff: cap_eff
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CapEff"))?,
        cap_bnd: cap_bnd
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CapBnd"))?,
        cap_amb: cap_amb
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing CapAmb"))?,
    })
}

fn parse_four_u32(v: &str) -> Option<[u32; 4]> {
    let mut parts = v.split_whitespace();
    let a = parts.next()?.parse::<u32>().ok()?;
    let b = parts.next()?.parse::<u32>().ok()?;
    let c = parts.next()?.parse::<u32>().ok()?;
    let d = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

fn parse_hex_u64(v: &str) -> io::Result<u64> {
    u64::from_str_radix(v.trim_start_matches("0x"), 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid capability hex"))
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

pub fn poll_two_readable(fd1: RawFd, fd2: Option<RawFd>, timeout_ms: c_int) {
    let mut pfds = [
        PollFd {
            fd: fd1,
            events: POLLIN | POLLERR | POLLHUP,
            revents: 0,
        },
        PollFd {
            fd: fd2.unwrap_or(-1),
            events: POLLIN | POLLERR | POLLHUP,
            revents: 0,
        },
    ];
    let count = if fd2.is_some() { 2 } else { 1 };
    // SAFETY: `pfds` holds `count` initialized `PollFd` entries.
    let _ = unsafe { poll(pfds.as_mut_ptr(), count, timeout_ms) };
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

/// Async-signal-safe child setup, FD sanitization, capability/NoNewPrivs enforcement,
/// `'R'`/`'G'` barrier, and `execveat`/`execve` trampoline executed only inside the forked child (`pid == 0`).
/// Never allocates heap memory between `fork()` and execution.
///
/// # Safety
/// Must be called ONLY in the child process immediately after `fork()` while the parent
/// remains single-threaded; all raw pointers (`sup_groups_ptr`, `exec_cstr_ptr`,
/// `argv_ptrs`, `envp_ptrs`) must remain valid NUL-terminated/aligned buffers until
/// `execveat`/`execve` or `_exit`.
#[allow(clippy::too_many_arguments)]
pub unsafe fn child_exec_trampoline(
    mgr_pid: pid_t,
    devnull_fd: RawFd,
    stdout_wr: RawFd,
    stderr_wr: RawFd,
    exec_wr: RawFd,
    gate_rd: RawFd,
    ack_wr: RawFd,
    exec_fd: RawFd,
    cred_cfg: ChildCredConfig,
    sup_groups_ptr: *const gid_t,
    sup_groups_len: usize,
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

    // 3. Relocate reserved FDs above FD 20 to avoid collisions, then place them at 0..=6
    //    and close EVERY other FD >= min_sanitize while still at initial UID/EUID (`dumpable == 1`).
    unsafe {
        let dn_hi = fcntl(devnull_fd, F_DUPFD_CLOEXEC, 20);
        let out_hi = fcntl(stdout_wr, F_DUPFD_CLOEXEC, 20);
        let err_hi = fcntl(stderr_wr, F_DUPFD_CLOEXEC, 20);
        let ex_hi = fcntl(exec_wr, F_DUPFD_CLOEXEC, 20);
        let gate_hi = fcntl(gate_rd, F_DUPFD_CLOEXEC, 20);
        let ack_hi = fcntl(ack_wr, F_DUPFD_CLOEXEC, 20);
        let prog_hi = if cred_cfg.use_execveat {
            fcntl(exec_fd, F_DUPFD_CLOEXEC, 20)
        } else {
            0
        };
        if dn_hi < 0
            || out_hi < 0
            || err_hi < 0
            || ex_hi < 0
            || gate_hi < 0
            || ack_hi < 0
            || prog_hi < 0
        {
            let err = last_errno();
            report_errno_and_exit(exec_wr, if err > 0 { err } else { EINVAL });
        }

        if dup2(dn_hi, 0) < 0
            || dup2(out_hi, 1) < 0
            || dup2(err_hi, 2) < 0
            || dup2(ex_hi, 3) < 0
            || dup2(gate_hi, 4) < 0
            || dup2(ack_hi, 5) < 0
            || (cred_cfg.use_execveat && dup2(prog_hi, 6) < 0)
        {
            let err = last_errno();
            report_errno_and_exit(ex_hi, if err > 0 { err } else { EBADF });
        }

        if fcntl(3, F_SETFD, FD_CLOEXEC) < 0
            || fcntl(4, F_SETFD, FD_CLOEXEC) < 0
            || fcntl(5, F_SETFD, FD_CLOEXEC) < 0
            || (cred_cfg.use_execveat && fcntl(6, F_SETFD, FD_CLOEXEC) < 0)
        {
            let err = last_errno();
            report_errno_and_exit(3, if err > 0 { err } else { EBADF });
        }

        let min_sanitize = if cred_cfg.use_execveat { 7 } else { 6 };
        if let Err(err) = sanitize_fds_from(min_sanitize, cred_cfg.sanitize_mode) {
            report_errno_and_exit(3, if err > 0 { err } else { ENOSYS });
        }

        let _ = chdir(c"/".as_ptr().cast::<u8>());

        // 4. Enforce capability and privilege transition ordering prior to signaling `'R'` on `ack_wr`.
        if cred_cfg.enforce_cap_zero_and_nnp {
            if cred_cfg.cap_fault == CapDropFault::FailAmbientClear {
                report_errno_and_exit(3, EPERM);
            }
            if prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { EPERM });
            }

            if cred_cfg.cap_fault == CapDropFault::FailBsetDrop {
                report_errno_and_exit(3, EPERM);
            }
            let mut cap = 0u32;
            while cap <= cred_cfg.cap_last_cap {
                if prctl(PR_CAPBSET_DROP, cap as usize, 0, 0, 0) != 0 {
                    let err = last_errno();
                    report_errno_and_exit(3, if err > 0 { err } else { EPERM });
                }
                cap += 1;
            }
        }

        if cred_cfg.drop_privs {
            if sup_groups_len == 0 || sup_groups_ptr.is_null() {
                report_errno_and_exit(3, EINVAL);
            }
            if setgroups(sup_groups_len, sup_groups_ptr) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { EPERM });
            }
            if setgid(cred_cfg.gid) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { EPERM });
            }
            if setuid(cred_cfg.uid) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { EPERM });
            }
        }

        if cred_cfg.enforce_cap_zero_and_nnp {
            if cred_cfg.cap_fault == CapDropFault::FailCapset {
                report_errno_and_exit(3, EPERM);
            }
            let hdr = CapUserHeader {
                version: _LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let zero_data = [CapUserData::default(); 2];
            if syscall(SYS_CAPSET, &hdr as *const CapUserHeader, zero_data.as_ptr()) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { EPERM });
            }

            if cred_cfg.cap_fault == CapDropFault::FailNoNewPrivs {
                report_errno_and_exit(3, EINVAL);
            }
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                let err = last_errno();
                report_errno_and_exit(3, if err > 0 { err } else { EPERM });
            }

            if cred_cfg.cap_fault == CapDropFault::FailChildSelfCheck {
                report_errno_and_exit(3, EPROTO);
            }
            if let Err(err) = verify_child_zero_caps_and_nnp(&cred_cfg) {
                report_errno_and_exit(3, err);
            }
        }

        // 5. Signal pre-gate readiness `'R'` on FD 5 (`ack_wr`) and close `ack_wr`.
        let ready_byte = b'R';
        loop {
            let wn = write(5, (&ready_byte as *const u8).cast::<c_void>(), 1);
            if wn < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                _exit(127);
            }
            if wn != 1 {
                _exit(127);
            }
            break;
        }
        let _ = close(5);

        // 6. Block on `gate_rd` (FD 4) until parent completes 4-part cgroup verification,
        //    `/proc/<pid>/status` verification, and durable `PHASE=forked` `.meta`, then sends `'G'`.
        let mut gate_byte = 0u8;
        loop {
            let n = read(4, (&mut gate_byte as *mut u8).cast::<c_void>(), 1);
            if n < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                _exit(127);
            }
            if n == 0 || gate_byte != b'G' {
                _exit(127);
            }
            break;
        }
        let _ = close(4);

        // 7. Execute pinned ELF binary via `execveat(AT_EMPTY_PATH)` (`O_CLOEXEC` closes FD 3 & FD 6)
        //    or explicit fallback `execve` for non-VerifiedConfined cooperative/Phase 1 codepaths.
        if cred_cfg.use_execveat {
            syscall(
                SYS_EXECVEAT,
                6isize,
                c"".as_ptr() as isize,
                argv_ptrs as isize,
                envp_ptrs as isize,
                AT_EMPTY_PATH as isize,
            );
        } else {
            execve(exec_cstr_ptr, argv_ptrs, envp_ptrs);
        }
        let err = last_errno();
        report_errno_and_exit(3, if err > 0 { err } else { ENOENT });
    }
}

unsafe fn verify_child_zero_caps_and_nnp(cfg: &ChildCredConfig) -> Result<(), i32> {
    let hdr = CapUserHeader {
        version: _LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if unsafe { syscall(SYS_CAPGET, &hdr as *const CapUserHeader, data.as_mut_ptr()) } != 0 {
        let err = last_errno();
        return Err(if err > 0 { err } else { EPERM });
    }
    for word in &data {
        if word.effective != 0 || word.permitted != 0 || word.inheritable != 0 {
            return Err(EPROTO);
        }
    }
    let mut cap = 0u32;
    while cap <= cfg.cap_last_cap {
        let bset = unsafe { prctl(PR_CAPBSET_READ, cap as usize, 0, 0, 0) };
        if bset != 0 {
            return Err(EPROTO);
        }
        let amb = unsafe { prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap as usize, 0, 0) };
        if amb != 0 {
            return Err(EPROTO);
        }
        cap += 1;
    }
    if unsafe { prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1 {
        return Err(EPROTO);
    }
    if unsafe { getuid() } != cfg.uid
        || unsafe { geteuid() } != cfg.uid
        || unsafe { getgid() } != cfg.gid
        || unsafe { getegid() } != cfg.gid
    {
        return Err(EPROTO);
    }
    Ok(())
}

unsafe fn sanitize_fds_from(min_fd: RawFd, mode: FdSanitizeMode) -> Result<(), i32> {
    match mode {
        FdSanitizeMode::CloseRangeThenProcFd => {
            if unsafe { syscall(SYS_CLOSE_RANGE, min_fd as usize, u32::MAX as usize, 0usize) } == 0
            {
                Ok(())
            } else {
                unsafe { close_fds_from_proc_self_fd(min_fd) }
            }
        }
        FdSanitizeMode::ProcFdOnly => unsafe { close_fds_from_proc_self_fd(min_fd) },
        FdSanitizeMode::FailSimulated => Err(ENOSYS),
    }
}

/// Closes every open FD `>= min_fd` using `/proc/self/fd` and `SYS_getdents64` with zero heap allocation.
/// Fails closed if `/proc/self/fd` cannot be read reliably.
unsafe fn close_fds_from_proc_self_fd(min_fd: RawFd) -> Result<(), i32> {
    let dir_fd = unsafe {
        openat(
            AT_FDCWD,
            c"/proc/self/fd".as_ptr().cast::<u8>(),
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

    #[test]
    fn parses_proc_status_security_and_enforces_all_five_cap_sets_and_no_new_privs() {
        let valid = "\
Name:\thelp
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
Groups:\t1000 1001
NoNewPrivs:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
";
        let st = parse_proc_status_security(valid).unwrap();
        assert_eq!(st.uids, [1000; 4]);
        assert_eq!(st.gids, [1000; 4]);
        assert_eq!(st.groups, vec![1000, 1001]);
        assert!(st.verify_verified_confined(1000, 1000).is_ok());

        // Case X: non-zero CapEff / CapPrm / CapInh / CapBnd fails closed.
        for field in [
            ("CapEff", "0000000000000400"),
            ("CapPrm", "0000000000000001"),
            ("CapInh", "0000000000000002"),
            ("CapBnd", "0000000000000004"),
        ] {
            let mut mutated = st.clone();
            match field.0 {
                "CapEff" => mutated.cap_eff = u64::from_str_radix(field.1, 16).unwrap(),
                "CapPrm" => mutated.cap_prm = u64::from_str_radix(field.1, 16).unwrap(),
                "CapInh" => mutated.cap_inh = u64::from_str_radix(field.1, 16).unwrap(),
                "CapBnd" => mutated.cap_bnd = u64::from_str_radix(field.1, 16).unwrap(),
                _ => unreachable!(),
            }
            let err = mutated.verify_verified_confined(1000, 1000).unwrap_err();
            assert!(
                err.contains(field.0),
                "expected {} in error: {err}",
                field.0
            );
        }

        // Case Y: non-zero CapAmb fails closed.
        let mut amb = st.clone();
        amb.cap_amb = 1;
        assert!(
            amb.verify_verified_confined(1000, 1000)
                .unwrap_err()
                .contains("CapAmb")
        );

        // Case AA: NoNewPrivs == 0 fails closed.
        let mut nnp = st.clone();
        nnp.no_new_privs = 0;
        assert!(
            nnp.verify_verified_confined(1000, 1000)
                .unwrap_err()
                .contains("NoNewPrivs")
        );

        // UID=0 / GID=0 / supplementary group 0 never verify as VerifiedConfined.
        let mut root_grp = st.clone();
        root_grp.groups = vec![1000, 0];
        assert!(root_grp.verify_verified_confined(1000, 1000).is_err());
        assert!(st.verify_verified_confined(0, 1000).is_err());
        assert!(st.verify_verified_confined(1000, 0).is_err());
    }

    #[test]
    fn inspects_real_elf_vs_shebang_script_and_file_cap_audit() {
        let dir = std::env::temp_dir().join(format!("down-svcmgr-sys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let elf_copy = dir.join("true-elf");
        std::fs::copy("/bin/true", &elf_copy).unwrap();
        std::fs::set_permissions(
            &elf_copy,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let uid = current_uid();
        let (_fd, elf_audit) =
            inspect_exec_binary(&elf_copy.to_string_lossy(), Some(uid), true).unwrap();
        assert!(elf_audit.is_elf);
        assert!(!elf_audit.is_script);
        assert!(!elf_audit.is_setid);
        assert!(elf_audit.file_cap.is_clean());
        assert!(elf_audit.is_clean_verified_elf());

        let script = dir.join("run.sh");
        std::fs::write(&script, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let (_sfd, script_audit) =
            inspect_exec_binary(&script.to_string_lossy(), Some(uid), true).unwrap();
        assert!(!script_audit.is_elf);
        assert!(script_audit.is_script);
        assert!(!script_audit.is_clean_verified_elf());

        // Simulated file capability or setid rejects clean verified ELF eligibility.
        let mut with_fcap = elf_audit;
        with_fcap.file_cap = FileCapStatus::Present;
        assert!(!with_fcap.is_clean_verified_elf());
        let mut with_setid = elf_audit;
        with_setid.is_setid = true;
        assert!(!with_setid.is_clean_verified_elf());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
