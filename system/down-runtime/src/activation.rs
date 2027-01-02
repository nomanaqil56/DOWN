//! Service-side pre-bound Unix socket activation (`LISTEN_*`) and defense-in-depth FD scan.

use core::mem::{ManuallyDrop, size_of};
use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;

use crate::error::{DownError, Result};
use crate::ffi;
use crate::ipc::{MAX_UNIX_PATH_LEN, UnixDgramSocket, UnixSeqpacketListener, set_fd_nonblocking};

pub const MAX_MANAGED_SOCKETS: usize = 16;
pub const FIRST_ACTIVATED_FD: RawFd = 3;

pub const LISTEN_PID_ENV: &str = "LISTEN_PID";
pub const LISTEN_FDS_ENV: &str = "LISTEN_FDS";
pub const LISTEN_FDNAMES_ENV: &str = "LISTEN_FDNAMES";

const PROC_SELF_FD: &[u8] = b"/proc/self/fd\0";
const MIN_DIRENT64_LEN: usize = 20;
const DIRENT64_NAME_OFFSET: usize = 19;
const RESERVED_RUN_DOWN_NAMES: [&str; 4] = ["svcmgr.sock", "notify.sock", "svcmgr.lock", "state"];

/// Supported `AF_UNIX` socket types for manager-activated sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivatedSocketType {
    Dgram,
    Seqpacket,
    Stream,
}

/// Optional caller-supplied expectation for verifying activated socket roles at adoption time.
///
/// Note on `LISTEN_*` contract boundaries: the `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`
/// environment variables convey target PID, count, and canonical `/run/down/<filename>` paths,
/// but do not encode filesystem mode bits or whether a `SOCK_DGRAM` endpoint explicitly requested
/// `passcred=false`. Passing `ExpectedSocket` allows a daemon to verify exact socket type, name,
/// order, and `SO_PASSCRED` expectation before committing the adopted batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedSocket<'a> {
    pub name: &'a str,
    pub socket_type: ActivatedSocketType,
    /// When `None`, defaults to `true` for `Dgram` and `false` for `Seqpacket`/`Stream`.
    pub require_passcred: Option<bool>,
}

/// Outcome returned by [`adopt_inherited_sockets`] and [`adopt_inherited_sockets_with`].
#[derive(Debug)]
pub enum ActivationOutcome {
    /// None of `LISTEN_PID`, `LISTEN_FDS`, or `LISTEN_FDNAMES` were set in the environment.
    Standalone,
    /// Pre-bound sockets `[3, 3 + K)` passed kernel validation, `FD_CLOEXEC`, and `/proc/self/fd` audit.
    Activated(ActivatedSockets),
}

/// Validated pre-bound Unix socket inherited via `LISTEN_*` activation.
#[derive(Debug)]
pub struct AdoptedSocket {
    name: String,
    socket_type: ActivatedSocketType,
    is_listening: bool,
    passcred_enabled: bool,
    fd: OwnedFd,
}

impl AdoptedSocket {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn socket_type(&self) -> ActivatedSocketType {
        self.socket_type
    }

    pub const fn is_listening(&self) -> bool {
        self.is_listening
    }

    pub const fn passcred_enabled(&self) -> bool {
        self.passcred_enabled
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub fn into_owned_fd(self) -> OwnedFd {
        self.fd
    }

    /// Converts a validated `Dgram` adopted descriptor into [`UnixDgramSocket`].
    pub fn into_dgram(self) -> Result<UnixDgramSocket> {
        if self.socket_type != ActivatedSocketType::Dgram || self.is_listening {
            return Err(DownError::InvalidInput(
                "adopted descriptor is not an AF_UNIX SOCK_DGRAM socket",
            ));
        }
        set_fd_nonblocking(self.fd.as_raw_fd(), true)?;
        Ok(UnixDgramSocket::from_validated_fd(self.fd))
    }

    /// Converts a validated listening `Seqpacket` adopted descriptor into [`UnixSeqpacketListener`].
    pub fn into_seqpacket_listener(self) -> Result<UnixSeqpacketListener> {
        if self.socket_type != ActivatedSocketType::Seqpacket || !self.is_listening {
            return Err(DownError::InvalidInput(
                "adopted descriptor is not a listening AF_UNIX SOCK_SEQPACKET socket",
            ));
        }
        set_fd_nonblocking(self.fd.as_raw_fd(), true)?;
        Ok(UnixSeqpacketListener::from_validated_fd(self.fd))
    }
}

/// Ownership-safe ordered collection of adopted pre-bound sockets (`1 <= K <= MAX_MANAGED_SOCKETS`).
#[derive(Debug)]
pub struct ActivatedSockets {
    sockets: Vec<AdoptedSocket>,
}

impl ActivatedSockets {
    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    pub fn iter(&self) -> core::slice::Iter<'_, AdoptedSocket> {
        self.sockets.iter()
    }

    pub fn get(&self, index: usize) -> Option<&AdoptedSocket> {
        self.sockets.get(index)
    }

    pub fn find_by_name(&self, name: &str) -> Option<&AdoptedSocket> {
        self.sockets.iter().find(|s| s.name == name)
    }

    pub fn take_by_name(&mut self, name: &str) -> Option<AdoptedSocket> {
        let pos = self.sockets.iter().position(|s| s.name == name)?;
        Some(self.sockets.remove(pos))
    }

    pub fn into_vec(self) -> Vec<AdoptedSocket> {
        self.sockets
    }
}

impl IntoIterator for ActivatedSockets {
    type Item = AdoptedSocket;
    type IntoIter = std::vec::IntoIter<AdoptedSocket>;

    fn into_iter(self) -> Self::IntoIter {
        self.sockets.into_iter()
    }
}

#[derive(Clone, Copy, Debug)]
struct AdoptionPolicy {
    require_dgram_passcred: bool,
}

impl Default for AdoptionPolicy {
    fn default() -> Self {
        Self {
            // DOWN OS E2 enables SO_PASSCRED by default on all managed SOCK_DGRAM sockets.
            require_dgram_passcred: true,
        }
    }
}

/// Adopts manager-activated Unix socket descriptors using default validation policy.
///
/// Must be called single-threaded at process initialization before spawning worker threads,
/// launching child processes, opening new descriptors, or signaling readiness.
///
/// - Returns `Ok(ActivationOutcome::Standalone)` only when `LISTEN_PID`, `LISTEN_FDS`, and
///   `LISTEN_FDNAMES` are all absent from the environment.
/// - Fails closed on partial, malformed, contradictory, or mismatched activation metadata
///   without touching descriptors outside `[3, 3 + K)`.
/// - Validates `[3, 3 + K)` kernel socket attributes (`S_IFSOCK`, `AF_UNIX`, supported `SO_TYPE`,
///   `SO_ACCEPTCONN` role match, and `SO_PASSCRED == 1` on `SOCK_DGRAM`), arms `FD_CLOEXEC`,
///   and verifies via `/proc/self/fd` that zero unexpected descriptors exist in `[3 + K, u32::MAX]`.
/// - On any failure after acquiring `[3, 3 + K)`, rolls back the entire batch atomically.
pub fn adopt_inherited_sockets() -> Result<ActivationOutcome> {
    adopt_with_env_and_proc(
        None,
        AdoptionPolicy::default(),
        std::process::id(),
        |key| env::var_os(key),
        PROC_SELF_FD,
    )
}

/// Adopts manager-activated Unix socket descriptors and verifies them against explicit expectations.
///
/// If any slot count, socket name, socket type, listening role, or `SO_PASSCRED` requirement does
/// not match `expectations` (when activated), the entire `[3, 3 + K)` batch is closed atomically
/// and an error is returned. Returns `Ok(ActivationOutcome::Standalone)` when all `LISTEN_*`
/// variables are absent.
pub fn adopt_inherited_sockets_with(
    expectations: &[ExpectedSocket<'_>],
) -> Result<ActivationOutcome> {
    adopt_with_env_and_proc(
        Some(expectations),
        AdoptionPolicy::default(),
        std::process::id(),
        |key| env::var_os(key),
        PROC_SELF_FD,
    )
}

fn adopt_with_env_and_proc<F>(
    expectations: Option<&[ExpectedSocket<'_>]>,
    policy: AdoptionPolicy,
    current_pid: u32,
    mut env_lookup: F,
    proc_fd_path: &[u8],
) -> Result<ActivationOutcome>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let pid_os = env_lookup(LISTEN_PID_ENV);
    let fds_os = env_lookup(LISTEN_FDS_ENV);
    let names_os = env_lookup(LISTEN_FDNAMES_ENV);

    if pid_os.is_none() && fds_os.is_none() && names_os.is_none() {
        return Ok(ActivationOutcome::Standalone);
    }

    // Parse and validate metadata strictly before inspecting or owning any FDs:
    // if metadata itself cannot be trusted (e.g. wrong PID or overflowing LISTEN_FDS),
    // closing FDs in `[3, 3 + K)` could clobber unrelated descriptors or loop unsafely.
    let (count, names) = parse_activation_metadata(pid_os, fds_os, names_os, current_pid)?;

    if let Some(exps) = expectations
        && exps.len() != count
    {
        // Even when expectations count differs from valid LISTEN_FDS, capture and roll back
        // `[3, 3 + K)` if open so activated batch descriptors are not leaked on failure.
        let _batch = capture_activation_batch(count);
        return Err(DownError::InvalidInput(
            "LISTEN_FDS count does not match expected socket specification count",
        ));
    }

    // Take single exclusive ownership of every open descriptor in `[3, 3 + K)`.
    // Rejects any gap (`EBADF`) inside `[3, 3 + K)` while still closing all remaining open
    // batch FDs cleanly via `Vec<OwnedFd>` Drop without ever closing twice or touching `>= 3 + K`.
    let batch = capture_activation_batch(count)?;

    let mut adopted = Vec::with_capacity(count);
    for (idx, (owned_fd, name)) in batch.into_iter().zip(names).enumerate() {
        let raw = owned_fd.as_raw_fd();
        let expected = expectations.map(|exps| exps[idx]);
        let (socket_type, is_listening, passcred_enabled) =
            validate_socket_descriptor(raw, &name, policy, expected)?;

        set_fd_cloexec(raw)?;
        adopted.push(AdoptedSocket {
            name,
            socket_type,
            is_listening,
            passcred_enabled,
            fd: owned_fd,
        });
    }

    // Defense-in-depth scan: ensure only stdio `[0, 3)` and activated `[3, 3 + K)` exist.
    // If `/proc/self/fd` fails or reports any descriptor in `[3 + K, u32::MAX]`, `adopted` drops
    // cleanly, atomically closing `[3, 3 + K)`.
    verify_proc_self_fd_table(count, proc_fd_path)?;

    Ok(ActivationOutcome::Activated(ActivatedSockets {
        sockets: adopted,
    }))
}

fn parse_activation_metadata(
    pid_os: Option<OsString>,
    fds_os: Option<OsString>,
    names_os: Option<OsString>,
    current_pid: u32,
) -> Result<(usize, Vec<String>)> {
    let pid_raw = pid_os.ok_or(DownError::InvalidInput(
        "partial socket activation environment: missing LISTEN_PID",
    ))?;
    let fds_raw = fds_os.ok_or(DownError::InvalidInput(
        "partial socket activation environment: missing LISTEN_FDS",
    ))?;
    let names_raw = names_os.ok_or(DownError::InvalidInput(
        "partial socket activation environment: missing LISTEN_FDNAMES",
    ))?;

    let pid_str = pid_raw
        .to_str()
        .ok_or(DownError::InvalidInput("LISTEN_PID is not valid UTF-8"))?;
    let fds_str = fds_raw
        .to_str()
        .ok_or(DownError::InvalidInput("LISTEN_FDS is not valid UTF-8"))?;
    let names_str = names_raw
        .to_str()
        .ok_or(DownError::InvalidInput("LISTEN_FDNAMES is not valid UTF-8"))?;

    let pid = parse_strict_u32(pid_str, "LISTEN_PID")?;
    if pid != current_pid {
        return Err(DownError::InvalidInput(
            "LISTEN_PID does not match current process PID",
        ));
    }

    let count_u32 = parse_strict_u32(fds_str, "LISTEN_FDS")?;
    let count =
        usize::try_from(count_u32).map_err(|_| DownError::InvalidInput("LISTEN_FDS overflow"))?;
    if count == 0 {
        return Err(DownError::InvalidInput(
            "LISTEN_FDS must be at least 1 when activation is configured",
        ));
    }
    if count > MAX_MANAGED_SOCKETS {
        return Err(DownError::LimitExceeded {
            what: "LISTEN_FDS count",
            actual: count,
            limit: MAX_MANAGED_SOCKETS,
        });
    }

    if names_str.is_empty() {
        return Err(DownError::InvalidInput(
            "LISTEN_FDNAMES cannot be empty during socket activation",
        ));
    }

    let mut names = Vec::with_capacity(count);
    for seg in names_str.split(':') {
        validate_activated_socket_name(seg)?;
        if names.iter().any(|existing: &String| existing == seg) {
            return Err(DownError::InvalidInput(
                "duplicate socket name in LISTEN_FDNAMES",
            ));
        }
        names.push(seg.to_string());
    }

    if names.len() != count {
        return Err(DownError::InvalidInput(
            "LISTEN_FDNAMES entry count does not match LISTEN_FDS",
        ));
    }

    Ok((count, names))
}

fn parse_strict_u32(raw: &str, field: &'static str) -> Result<u32> {
    if raw.is_empty() {
        return Err(DownError::Parse {
            source: field,
            detail: "value is empty".to_string(),
        });
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DownError::Parse {
            source: field,
            detail: "must contain ASCII digits only".to_string(),
        });
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(DownError::Parse {
            source: field,
            detail: "leading zeros are not allowed".to_string(),
        });
    }
    raw.parse::<u32>().map_err(|err| DownError::Parse {
        source: field,
        detail: err.to_string(),
    })
}

/// Validates a canonical DOWN OS managed descriptor path inside `LISTEN_FDNAMES`.
///
/// Follows the `MANAGED_SOCKET` contract (`docs/architecture/non-root-service-sockets.md`
/// Sections 7.3 & 7.5): every entry must be a non-reserved direct filename under `/run/down/`
/// (`<= MAX_UNIX_PATH_LEN` bytes, `[A-Za-z0-9._-]`, non-`.`/`..`). Choosing this canonical
/// grammar avoids inventing permissive non-path descriptor labels unspecified by E2.
fn validate_activated_socket_name(name: &str) -> Result<()> {
    if name.len() > MAX_UNIX_PATH_LEN {
        return Err(DownError::LimitExceeded {
            what: "LISTEN_FDNAMES entry",
            actual: name.len(),
            limit: MAX_UNIX_PATH_LEN,
        });
    }
    let Some(leaf) = name.strip_prefix("/run/down/") else {
        return Err(DownError::InvalidInput(
            "LISTEN_FDNAMES entry must begin with '/run/down/'",
        ));
    };
    if leaf.is_empty()
        || leaf.contains('/')
        || matches!(leaf, "." | "..")
        || !leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DownError::InvalidInput(
            "LISTEN_FDNAMES entry has invalid socket filename component",
        ));
    }
    if RESERVED_RUN_DOWN_NAMES.contains(&leaf) {
        return Err(DownError::InvalidInput(
            "LISTEN_FDNAMES entry collides with reserved manager name",
        ));
    }
    Ok(())
}

fn capture_activation_batch(count: usize) -> Result<Vec<OwnedFd>> {
    let mut batch = Vec::with_capacity(count);
    let mut first_err: Option<DownError> = None;

    for offset in 0..count {
        let fd = FIRST_ACTIVATED_FD + offset as RawFd;
        // SAFETY: `F_GETFD` takes no pointer argument and safely probes descriptor validity.
        let rc = unsafe { ffi::fcntl(fd, ffi::F_GETFD) };
        if rc < 0 {
            if first_err.is_none() {
                first_err = Some(DownError::last_os_error());
            }
            continue;
        }
        // SAFETY: Caller invoked activation single-threaded at initialization, metadata parsed
        // `1 <= count <= MAX_MANAGED_SOCKETS`, and `[3, 3 + count)` is distinct per `offset`,
        // so `fd` is open and captured exclusively once into `batch`.
        batch.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }

    if let Some(err) = first_err {
        drop(batch);
        return Err(err);
    }

    Ok(batch)
}

fn validate_socket_descriptor(
    fd: RawFd,
    name: &str,
    policy: AdoptionPolicy,
    expected: Option<ExpectedSocket<'_>>,
) -> Result<(ActivatedSocketType, bool, bool)> {
    // 1. Confirm `S_IFSOCK` via kernel metadata without closing `fd`.
    // SAFETY: `fd` is owned by the caller's `OwnedFd` for this stack frame, and `ManuallyDrop`
    // prevents `File::drop` from closing `fd`.
    let file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
    let meta = file.metadata()?;
    if !meta.file_type().is_socket() {
        return Err(DownError::InvalidInput(
            "activated descriptor is not a socket",
        ));
    }

    // 2. Confirm kernel socket domain is AF_UNIX.
    let domain = getsockopt_c_int(fd, ffi::SO_DOMAIN)?;
    if domain != ffi::AF_UNIX {
        return Err(DownError::InvalidInput(
            "activated socket domain is not AF_UNIX",
        ));
    }

    // 3. Confirm socket type is supported by E2 (`dgram`, `seqpacket`, `stream`).
    let sock_type_raw = getsockopt_c_int(fd, ffi::SO_TYPE)?;
    let socket_type = parse_supported_socket_type(sock_type_raw)?;

    // 4. Confirm SO_ACCEPTCONN matches expected role (`1` for stream/seqpacket servers, `0` for dgram).
    let is_listening = getsockopt_c_int(fd, ffi::SO_ACCEPTCONN)? != 0;
    match socket_type {
        ActivatedSocketType::Seqpacket | ActivatedSocketType::Stream => {
            if !is_listening {
                return Err(DownError::InvalidInput(
                    "activated stream/seqpacket socket must be listening (SO_ACCEPTCONN=1)",
                ));
            }
        }
        ActivatedSocketType::Dgram => {
            if is_listening {
                return Err(DownError::InvalidInput(
                    "activated datagram socket cannot report SO_ACCEPTCONN != 0",
                ));
            }
        }
    }

    // 5. Inspect caller expectations (if provided) and SO_PASSCRED.
    let passcred_enabled = getsockopt_c_int(fd, ffi::SO_PASSCRED)? != 0;
    let require_passcred = if let Some(exp) = expected {
        if exp.name != name {
            return Err(DownError::InvalidInput(
                "activated descriptor name does not match expected socket name",
            ));
        }
        if exp.socket_type != socket_type {
            return Err(DownError::InvalidInput(
                "activated descriptor socket type does not match expectation",
            ));
        }
        exp.require_passcred
            .unwrap_or(socket_type == ActivatedSocketType::Dgram)
    } else {
        policy.require_dgram_passcred && socket_type == ActivatedSocketType::Dgram
    };

    if require_passcred && !passcred_enabled {
        return Err(DownError::MissingCredential(
            "activated socket requires SO_PASSCRED=1",
        ));
    }

    Ok((socket_type, is_listening, passcred_enabled))
}

fn parse_supported_socket_type(sock_type_raw: ffi::c_int) -> Result<ActivatedSocketType> {
    match sock_type_raw {
        ffi::SOCK_DGRAM => Ok(ActivatedSocketType::Dgram),
        ffi::SOCK_SEQPACKET => Ok(ActivatedSocketType::Seqpacket),
        ffi::SOCK_STREAM => Ok(ActivatedSocketType::Stream),
        _ => Err(DownError::InvalidInput("unsupported activated socket type")),
    }
}

fn getsockopt_c_int(fd: RawFd, optname: ffi::c_int) -> Result<ffi::c_int> {
    let mut val: ffi::c_int = 0;
    let mut len = size_of::<ffi::c_int>() as ffi::socklen_t;
    // SAFETY: Valid initialized `c_int` buffer and length matching `socklen_t`.
    let rc = unsafe {
        ffi::getsockopt(
            fd,
            ffi::SOL_SOCKET,
            optname,
            (&mut val as *mut ffi::c_int).cast::<ffi::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(DownError::last_os_error());
    }
    if len as usize != size_of::<ffi::c_int>() {
        return Err(DownError::InvalidInput(
            "unexpected kernel socket option length",
        ));
    }
    Ok(val)
}

fn set_fd_cloexec(fd: RawFd) -> Result<()> {
    // SAFETY: `F_GETFD` takes no pointer argument.
    let flags = unsafe { ffi::fcntl(fd, ffi::F_GETFD) };
    if flags < 0 {
        return Err(DownError::last_os_error());
    }
    if (flags & ffi::FD_CLOEXEC) == 0 {
        // SAFETY: `F_SETFD` takes an integer flag bitmask.
        let rc = unsafe { ffi::fcntl(fd, ffi::F_SETFD, flags | ffi::FD_CLOEXEC) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
    }
    Ok(())
}

fn verify_proc_self_fd_table(count: usize, proc_fd_path: &[u8]) -> Result<()> {
    if proc_fd_path.last().copied() != Some(0) {
        return Err(DownError::InvalidInput(
            "proc fd directory path must be NUL-terminated",
        ));
    }

    // SAFETY: `proc_fd_path` is checked NUL-terminated above; opens `/proc/self/fd` read-only.
    let dir_fd = unsafe {
        ffi::openat(
            ffi::AT_FDCWD,
            proc_fd_path.as_ptr(),
            ffi::O_RDONLY | ffi::O_DIRECTORY | ffi::O_CLOEXEC,
            0,
        )
    };
    if dir_fd < 0 {
        return Err(DownError::last_os_error());
    }

    let scan_res = scan_proc_fd_stream(dir_fd, count);
    // Explicitly check close(dir_fd); do not retry on EINTR per Linux close(2) semantics.
    // SAFETY: `dir_fd` is owned solely by this function and closed once here.
    let close_rc = unsafe { ffi::close(dir_fd) };
    scan_res?;
    if close_rc < 0 {
        return Err(DownError::last_os_error());
    }
    Ok(())
}

fn scan_proc_fd_stream(dir_fd: RawFd, count: usize) -> Result<()> {
    let mut seen_activated = [false; MAX_MANAGED_SOCKETS];
    let mut buf = [0u8; 2048];
    let unexpected_floor = FIRST_ACTIVATED_FD + count as RawFd;

    loop {
        // SAFETY: Calls Linux `getdents64` with bounded initialized stack slice.
        let n = unsafe {
            ffi::syscall(
                ffi::SYS_GETDENTS64,
                dir_fd as ffi::c_long,
                buf.as_mut_ptr() as ffi::c_long,
                buf.len() as ffi::c_long,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ffi::EINTR) {
                continue;
            }
            return Err(DownError::Io(err));
        }
        let total = n as usize;
        if total == 0 {
            break;
        }
        parse_proc_fd_dirent_chunk(&buf[..total], dir_fd, unexpected_floor, &mut seen_activated)?;
    }

    if !seen_activated[..count].iter().all(|&seen| seen) {
        return Err(DownError::InvalidInput(
            "descriptor gap detected inside activated range via /proc/self/fd",
        ));
    }
    Ok(())
}

fn parse_proc_fd_dirent_chunk(
    chunk: &[u8],
    dir_fd: RawFd,
    unexpected_floor: RawFd,
    seen_activated: &mut [bool; MAX_MANAGED_SOCKETS],
) -> Result<()> {
    let mut off = 0usize;
    while off < chunk.len() {
        if off + MIN_DIRENT64_LEN > chunk.len() {
            return Err(DownError::Parse {
                source: "/proc/self/fd",
                detail: "truncated dirent64 header".to_string(),
            });
        }
        let reclen = u16::from_ne_bytes([chunk[off + 16], chunk[off + 17]]) as usize;
        if reclen < MIN_DIRENT64_LEN || off + reclen > chunk.len() {
            return Err(DownError::Parse {
                source: "/proc/self/fd",
                detail: "invalid dirent64 record length".to_string(),
            });
        }
        let name_region = &chunk[off + DIRENT64_NAME_OFFSET..off + reclen];
        let Some(nul_pos) = name_region.iter().position(|&b| b == 0) else {
            return Err(DownError::Parse {
                source: "/proc/self/fd",
                detail: "missing NUL terminator in dirent64 name".to_string(),
            });
        };
        let entry_name = &name_region[..nul_pos];
        if entry_name != b"." && entry_name != b".." {
            let fd = parse_strict_proc_fd_name(entry_name)?;
            if fd != dir_fd {
                if fd >= unexpected_floor {
                    return Err(DownError::InvalidInput(
                        "unexpected open file descriptor outside [0, 3 + K)",
                    ));
                }
                if fd >= FIRST_ACTIVATED_FD {
                    seen_activated[(fd - FIRST_ACTIVATED_FD) as usize] = true;
                }
            }
        }
        off += reclen;
    }
    Ok(())
}

fn parse_strict_proc_fd_name(name: &[u8]) -> Result<RawFd> {
    if name.is_empty() {
        return Err(DownError::Parse {
            source: "/proc/self/fd",
            detail: "empty directory entry name".to_string(),
        });
    }
    if name.len() > 1 && name[0] == b'0' {
        return Err(DownError::Parse {
            source: "/proc/self/fd",
            detail: "leading zero in proc fd entry name".to_string(),
        });
    }
    let mut val: RawFd = 0;
    for &b in name {
        if !b.is_ascii_digit() {
            return Err(DownError::Parse {
                source: "/proc/self/fd",
                detail: "non-numeric proc fd entry name".to_string(),
            });
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(i32::from(b - b'0')))
            .ok_or_else(|| DownError::Parse {
                source: "/proc/self/fd",
                detail: "proc fd entry name exceeds RawFd bounds".to_string(),
            })?;
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static ACT_SEQ: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" {
        fn dup(oldfd: RawFd) -> RawFd;
    }

    fn temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = ACT_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "down-rt-act-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ))
    }

    fn make_dgram_fd(passcred: bool, listening_impossible: bool) -> OwnedFd {
        let raw = unsafe { ffi::socket(ffi::AF_UNIX, ffi::SOCK_DGRAM | ffi::SOCK_NONBLOCK, 0) };
        assert!(raw >= 0);
        if passcred {
            let on: ffi::c_int = 1;
            let rc = unsafe {
                ffi::setsockopt(
                    raw,
                    ffi::SOL_SOCKET,
                    ffi::SO_PASSCRED,
                    (&on as *const ffi::c_int).cast::<ffi::c_void>(),
                    size_of::<ffi::c_int>() as ffi::socklen_t,
                )
            };
            assert_eq!(rc, 0);
        }
        assert!(!listening_impossible);
        unsafe { OwnedFd::from_raw_fd(raw) }
    }

    fn make_listening_fd(ty: ffi::c_int, sock_path: &PathBuf) -> OwnedFd {
        if ty == ffi::SOCK_SEQPACKET {
            UnixSeqpacketListener::bind(sock_path)
                .unwrap()
                .into_owned_raw()
        } else {
            let l = UnixListener::bind(sock_path).unwrap();
            let fd = OwnedFd::from(l);
            clear_cloexec(fd.as_raw_fd());
            fd
        }
    }

    trait IntoOwnedRaw {
        fn into_owned_raw(self) -> OwnedFd;
    }

    impl IntoOwnedRaw for UnixSeqpacketListener {
        fn into_owned_raw(self) -> OwnedFd {
            let dup_raw = unsafe { dup(self.as_fd().as_raw_fd()) };
            assert!(dup_raw >= 0);
            clear_cloexec(dup_raw);
            unsafe { OwnedFd::from_raw_fd(dup_raw) }
        }
    }

    fn clear_cloexec(fd: RawFd) {
        let flags = unsafe { ffi::fcntl(fd, ffi::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { ffi::fcntl(fd, ffi::F_SETFD, flags & !ffi::FD_CLOEXEC) },
            0
        );
    }

    fn fd_is_open(fd: RawFd) -> bool {
        unsafe { ffi::fcntl(fd, ffi::F_GETFD) >= 0 }
    }

    fn build_fake_dirent64(names: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let raw_len = DIRENT64_NAME_OFFSET + name.len() + 1;
            let reclen = (raw_len + 7) & !7;
            let mut rec = vec![0u8; reclen];
            let ino = (i as u64 + 1).to_ne_bytes();
            let off = ((out.len() + reclen) as i64).to_ne_bytes();
            let rl = (reclen as u16).to_ne_bytes();
            rec[..8].copy_from_slice(&ino);
            rec[8..16].copy_from_slice(&off);
            rec[16..18].copy_from_slice(&rl);
            rec[18] = 10; // DT_LNK
            rec[19..19 + name.len()].copy_from_slice(name);
            rec[19 + name.len()] = 0;
            out.extend_from_slice(&rec);
        }
        out
    }

    fn fake_env(
        pid: Option<&str>,
        fds: Option<&str>,
        names: Option<&str>,
    ) -> BTreeMap<String, OsString> {
        let mut m = BTreeMap::new();
        if let Some(p) = pid {
            m.insert(LISTEN_PID_ENV.to_string(), OsString::from(p));
        }
        if let Some(f) = fds {
            m.insert(LISTEN_FDS_ENV.to_string(), OsString::from(f));
        }
        if let Some(n) = names {
            m.insert(LISTEN_FDNAMES_ENV.to_string(), OsString::from(n));
        }
        m
    }

    #[test]
    fn metadata_parsing_rejects_partial_invalid_and_overflowing_configs() {
        // Standalone when all three env vars are absent.
        let empty: BTreeMap<String, OsString> = BTreeMap::new();
        let outcome = adopt_with_env_and_proc(
            None,
            AdoptionPolicy::default(),
            1234,
            |k| empty.get(k).cloned(),
            PROC_SELF_FD,
        )
        .unwrap();
        assert!(matches!(outcome, ActivationOutcome::Standalone));

        // Partial activation env combinations must fail closed.
        for partial in [
            fake_env(Some("1234"), None, None),
            fake_env(None, Some("1"), None),
            fake_env(None, None, Some("/run/down/a.sock")),
            fake_env(Some("1234"), Some("1"), None),
            fake_env(Some("1234"), None, Some("/run/down/a.sock")),
            fake_env(None, Some("1"), Some("/run/down/a.sock")),
        ] {
            let err = adopt_with_env_and_proc(
                None,
                AdoptionPolicy::default(),
                1234,
                |k| partial.get(k).cloned(),
                PROC_SELF_FD,
            )
            .unwrap_err();
            assert!(matches!(err, DownError::InvalidInput(_)));
        }

        // Wrong LISTEN_PID fails closed.
        let wrong_pid = fake_env(Some("9999"), Some("1"), Some("/run/down/a.sock"));
        assert!(matches!(
            adopt_with_env_and_proc(
                None,
                AdoptionPolicy::default(),
                1234,
                |k| wrong_pid.get(k).cloned(),
                PROC_SELF_FD
            ),
            Err(DownError::InvalidInput(_))
        ));

        // Non-numeric / leading zero / overflow LISTEN_FDS fail closed.
        for bad_fds in ["", "abc", "-1", "+1", "01", "99999999999999999999"] {
            let m = fake_env(Some("1234"), Some(bad_fds), Some("/run/down/a.sock"));
            assert!(
                adopt_with_env_and_proc(
                    None,
                    AdoptionPolicy::default(),
                    1234,
                    |k| m.get(k).cloned(),
                    PROC_SELF_FD
                )
                .is_err()
            );
        }

        // Zero and > MAX_MANAGED_SOCKETS fail closed.
        let zero_fds = fake_env(Some("1234"), Some("0"), Some("/run/down/a.sock"));
        assert!(matches!(
            adopt_with_env_and_proc(
                None,
                AdoptionPolicy::default(),
                1234,
                |k| zero_fds.get(k).cloned(),
                PROC_SELF_FD
            ),
            Err(DownError::InvalidInput(_))
        ));

        let too_many = fake_env(Some("1234"), Some("17"), Some("/run/down/a.sock"));
        assert!(matches!(
            adopt_with_env_and_proc(
                None,
                AdoptionPolicy::default(),
                1234,
                |k| too_many.get(k).cloned(),
                PROC_SELF_FD
            ),
            Err(DownError::LimitExceeded { .. })
        ));

        // Malformed LISTEN_FDNAMES entries, duplicates, reserved names, and mismatched counts fail closed.
        for bad_names in [
            "",
            "/tmp/not-run-down.sock",
            "/run/down/",
            "/run/down/.",
            "/run/down/..",
            "/run/down/sub/a.sock",
            "/run/down/svcmgr.sock",
            "/run/down/notify.sock",
            "/run/down/bad$name.sock",
            "/run/down/a.sock:",
            ":/run/down/a.sock",
            "/run/down/a.sock:/run/down/b.sock",
        ] {
            let m = fake_env(Some("1234"), Some("1"), Some(bad_names));
            assert!(
                adopt_with_env_and_proc(
                    None,
                    AdoptionPolicy::default(),
                    1234,
                    |k| m.get(k).cloned(),
                    PROC_SELF_FD
                )
                .is_err(),
                "expected failure for LISTEN_FDNAMES={bad_names:?}"
            );
        }

        let dup_names = fake_env(
            Some("1234"),
            Some("2"),
            Some("/run/down/a.sock:/run/down/a.sock"),
        );
        assert!(matches!(
            adopt_with_env_and_proc(
                None,
                AdoptionPolicy::default(),
                1234,
                |k| dup_names.get(k).cloned(),
                PROC_SELF_FD
            ),
            Err(DownError::InvalidInput(_))
        ));
    }

    #[test]
    fn dirent_parser_checks_unexpected_fds_gaps_high_fds_dir_fd_and_corruption() {
        let mut seen = [false; MAX_MANAGED_SOCKETS];
        // Clean table for K=2 ([0,1,2], [3,4], and dir_fd=1050 excluded cleanly).
        let clean = build_fake_dirent64(&[b".", b"..", b"0", b"1", b"2", b"3", b"4", b"1050"]);
        parse_proc_fd_dirent_chunk(&clean, 1050, 5, &mut seen).unwrap();
        assert_eq!(seen[..2], [true, true]);

        // Gap in [3, 3 + K) (fd 4 missing) detected cleanly in scan_proc_fd_stream check.
        let mut gap_seen = [false; MAX_MANAGED_SOCKETS];
        let gap = build_fake_dirent64(&[b"0", b"1", b"2", b"3", b"10"]);
        parse_proc_fd_dirent_chunk(&gap, 10, 5, &mut gap_seen).unwrap();
        assert!(!gap_seen[..2].iter().all(|&x| x));

        // Unexpected low descriptor outside [0, 3+K): fd=5 when K=1 (floor=4).
        let mut low_seen = [false; MAX_MANAGED_SOCKETS];
        let low = build_fake_dirent64(&[b"0", b"1", b"2", b"3", b"5", b"8"]);
        let err = parse_proc_fd_dirent_chunk(&low, 8, 4, &mut low_seen).unwrap_err();
        assert!(matches!(err, DownError::InvalidInput(_)));

        // Unexpected high-numbered descriptor (fd=65536 >> 1024).
        let mut hi_seen = [false; MAX_MANAGED_SOCKETS];
        let hi = build_fake_dirent64(&[b"0", b"1", b"2", b"3", b"65536", b"7"]);
        let err = parse_proc_fd_dirent_chunk(&hi, 7, 4, &mut hi_seen).unwrap_err();
        assert!(matches!(err, DownError::InvalidInput(_)));

        // Malformed entry names & corrupt dirent64 headers rejected.
        for bad_name in [b"evil".as_slice(), b"03", b"9999999999999", b""] {
            let mut s = [false; MAX_MANAGED_SOCKETS];
            let chunk = build_fake_dirent64(&[bad_name]);
            assert!(matches!(
                parse_proc_fd_dirent_chunk(&chunk, 9, 4, &mut s),
                Err(DownError::Parse { .. })
            ));
        }

        // Truncated header & missing NUL rejected.
        let mut s = [false; MAX_MANAGED_SOCKETS];
        assert!(matches!(
            parse_proc_fd_dirent_chunk(&[1u8; 10], 9, 4, &mut s),
            Err(DownError::Parse { .. })
        ));
        let mut no_nul = build_fake_dirent64(&[b"3"]);
        for b in &mut no_nul[19..] {
            *b = b'x';
        }
        assert!(matches!(
            parse_proc_fd_dirent_chunk(&no_nul, 9, 4, &mut s),
            Err(DownError::Parse { .. })
        ));

        // Unreadable / non-directory /proc/self/fd fails closed.
        let err = verify_proc_self_fd_table(1, b"/nonexistent-down-proc-self-fd\0").unwrap_err();
        assert!(matches!(err, DownError::Io(_)));
        let regular = temp_path("not-dir");
        fs::write(&regular, b"x").unwrap();
        let mut reg_bytes = regular.to_string_lossy().into_owned().into_bytes();
        reg_bytes.push(0);
        let err = verify_proc_self_fd_table(1, &reg_bytes).unwrap_err();
        assert!(matches!(err, DownError::Io(_)));
        fs::remove_file(&regular).unwrap();
    }

    #[test]
    fn socket_descriptor_validation_and_rollback_handle_all_socket_types_and_errors() {
        // Test descriptor validation directly on freshly opened sockets before moving onto FD slots.
        let dgram_ok = make_dgram_fd(true, false);
        let (ty, listening, pc) = validate_socket_descriptor(
            dgram_ok.as_raw_fd(),
            "/run/down/d.sock",
            AdoptionPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(ty, ActivatedSocketType::Dgram);
        assert!(!listening);
        assert!(pc);

        // Missing SO_PASSCRED on Dgram fails closed when required.
        let dgram_no_pc = make_dgram_fd(false, false);
        assert!(matches!(
            validate_socket_descriptor(
                dgram_no_pc.as_raw_fd(),
                "/run/down/d.sock",
                AdoptionPolicy::default(),
                None,
            ),
            Err(DownError::MissingCredential(_))
        ));

        // Listening seqpacket and stream sockets pass validation.
        let seq_path = temp_path("val-seq");
        let seq_fd = make_listening_fd(ffi::SOCK_SEQPACKET, &seq_path);
        let (ty, listening, _) = validate_socket_descriptor(
            seq_fd.as_raw_fd(),
            "/run/down/q.sock",
            AdoptionPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(ty, ActivatedSocketType::Seqpacket);
        assert!(listening);

        let strm_path = temp_path("val-strm");
        let strm_fd = make_listening_fd(ffi::SOCK_STREAM, &strm_path);
        let (ty, listening, _) = validate_socket_descriptor(
            strm_fd.as_raw_fd(),
            "/run/down/s.sock",
            AdoptionPolicy::default(),
            None,
        )
        .unwrap();
        assert_eq!(ty, ActivatedSocketType::Stream);
        assert!(listening);

        // Non-listening SOCK_SEQPACKET and SOCK_STREAM (SO_ACCEPTCONN=0) fail closed.
        for ty in [ffi::SOCK_SEQPACKET, ffi::SOCK_STREAM] {
            let unconn = unsafe {
                let raw = ffi::socket(ffi::AF_UNIX, ty | ffi::SOCK_NONBLOCK, 0);
                assert!(raw >= 0);
                OwnedFd::from_raw_fd(raw)
            };
            assert!(matches!(
                validate_socket_descriptor(
                    unconn.as_raw_fd(),
                    "/run/down/q.sock",
                    AdoptionPolicy::default(),
                    None,
                ),
                Err(DownError::InvalidInput(_))
            ));
        }

        // Unsupported socket types rejected explicitly.
        for bad_ty in [
            3,  /* SOCK_RAW */
            4,  /* SOCK_RDM */
            10, /* SOCK_PACKET */
            -1,
        ] {
            assert!(matches!(
                parse_supported_socket_type(bad_ty),
                Err(DownError::InvalidInput(_))
            ));
        }

        // Real AF_NETLINK SOCK_RAW (domain != AF_UNIX) fails closed.
        let nl_sock = unsafe {
            let r = ffi::socket(16 /* AF_NETLINK */, 3 /* SOCK_RAW */, 0);
            if r >= 0 {
                Some(OwnedFd::from_raw_fd(r))
            } else {
                None
            }
        };
        if let Some(ref nl) = nl_sock {
            assert!(matches!(
                validate_socket_descriptor(
                    nl.as_raw_fd(),
                    "/run/down/r.sock",
                    AdoptionPolicy::default(),
                    None,
                ),
                Err(DownError::InvalidInput(_))
            ));
        }

        // Explicit ExpectedSocket opt-out `require_passcred: Some(false)` permits Dgram without SO_PASSCRED,
        // while wrong name or wrong socket_type fails closed.
        let ok_no_pc = validate_socket_descriptor(
            dgram_no_pc.as_raw_fd(),
            "/run/down/d.sock",
            AdoptionPolicy::default(),
            Some(ExpectedSocket {
                name: "/run/down/d.sock",
                socket_type: ActivatedSocketType::Dgram,
                require_passcred: Some(false),
            }),
        )
        .unwrap();
        assert_eq!(ok_no_pc, (ActivatedSocketType::Dgram, false, false));

        assert!(matches!(
            validate_socket_descriptor(
                dgram_ok.as_raw_fd(),
                "/run/down/d.sock",
                AdoptionPolicy::default(),
                Some(ExpectedSocket {
                    name: "/run/down/other.sock",
                    socket_type: ActivatedSocketType::Dgram,
                    require_passcred: Some(true),
                }),
            ),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_socket_descriptor(
                dgram_ok.as_raw_fd(),
                "/run/down/d.sock",
                AdoptionPolicy::default(),
                Some(ExpectedSocket {
                    name: "/run/down/d.sock",
                    socket_type: ActivatedSocketType::Seqpacket,
                    require_passcred: None,
                }),
            ),
            Err(DownError::InvalidInput(_))
        ));

        // Non-socket regular file descriptor fails closed.
        let f_path = temp_path("reg");
        let f = fs::File::create(&f_path).unwrap();
        assert!(matches!(
            validate_socket_descriptor(
                f.as_raw_fd(),
                "/run/down/f.sock",
                AdoptionPolicy::default(),
                None,
            ),
            Err(DownError::InvalidInput(_))
        ));
        drop(f);
        fs::remove_file(&f_path).unwrap();
        fs::remove_file(&seq_path).unwrap();
        fs::remove_file(&strm_path).unwrap();
    }

    #[test]
    fn atomic_rollback_closes_batch_without_closing_unrelated_or_missing_fds() {
        // Check rollbacks at high synthetic FD slots via capture/validation/proc-fail without
        // colliding with FDs in Cargo's test runner! Note: here we verify `capture_activation_batch`
        // + `validate` rollback behavior cleanly using an isolated child process in `tests/activation_e2e.rs`,
        // plus direct OwnedFd batch rollback invariants.
        let d0 = make_dgram_fd(true, false);
        let d1 = make_dgram_fd(false, false); // invalid: lacks SO_PASSCRED
        let raw0 = d0.as_raw_fd();
        let raw1 = d1.as_raw_fd();
        assert!(fd_is_open(raw0));
        assert!(fd_is_open(raw1));

        let batch = vec![d0, d1];
        let res: Result<Vec<AdoptedSocket>> = (|| {
            let mut out = Vec::with_capacity(2);
            for (i, fd) in batch.into_iter().enumerate() {
                let r = fd.as_raw_fd();
                validate_socket_descriptor(
                    r,
                    "/run/down/test.sock",
                    AdoptionPolicy::default(),
                    None,
                )?;
                set_fd_cloexec(r)?;
                out.push(AdoptedSocket {
                    name: format!("/run/down/{i}.sock"),
                    socket_type: ActivatedSocketType::Dgram,
                    is_listening: false,
                    passcred_enabled: true,
                    fd,
                });
            }
            Ok(out)
        })();
        assert!(matches!(res, Err(DownError::MissingCredential(_))));

        // Repeated create -> validate-fail -> rollback cycles (256 * 2 = 512 FDs) must not leak.
        let baseline = fs::read_dir("/proc/self/fd").unwrap().count();
        let mut last_fd = 0;
        for _ in 0..256 {
            let a = make_dgram_fd(true, false);
            let b = make_dgram_fd(false, false);
            last_fd = a.as_raw_fd().max(b.as_raw_fd());
            let pair = vec![a, b];
            for fd in pair {
                if validate_socket_descriptor(
                    fd.as_raw_fd(),
                    "/run/down/test.sock",
                    AdoptionPolicy::default(),
                    None,
                )
                .is_err()
                {
                    break;
                }
            }
        }
        let after = fs::read_dir("/proc/self/fd").unwrap().count();
        assert!(
            after < baseline + 128 && last_fd < (baseline as RawFd) + 256,
            "descriptor leak across 512 rollback FDs: baseline={baseline} after={after} last_fd={last_fd}"
        );
    }

    #[test]
    fn set_fd_cloexec_and_adopted_conversions_preserve_ownership_and_type() {
        let dg = make_dgram_fd(true, false);
        clear_cloexec(dg.as_raw_fd());
        let (_, l, pc) = validate_socket_descriptor(
            dg.as_raw_fd(),
            "/run/down/log.sock",
            AdoptionPolicy::default(),
            None,
        )
        .unwrap();
        assert!(!l && pc);
        set_fd_cloexec(dg.as_raw_fd()).unwrap();
        assert_ne!(
            unsafe { ffi::fcntl(dg.as_raw_fd(), ffi::F_GETFD) } & ffi::FD_CLOEXEC,
            0
        );

        let adopted_dg = AdoptedSocket {
            name: "/run/down/log.sock".to_string(),
            socket_type: ActivatedSocketType::Dgram,
            is_listening: false,
            passcred_enabled: true,
            fd: dg,
        };
        assert_eq!(adopted_dg.name(), "/run/down/log.sock");
        // Reject converting Dgram as SeqpacketListener (closes FD cleanly on failure).
        assert!(matches!(
            adopted_dg.into_seqpacket_listener(),
            Err(DownError::InvalidInput(_))
        ));

        let sq_path = temp_path("conv-seq");
        let sq = make_listening_fd(ffi::SOCK_SEQPACKET, &sq_path);
        set_fd_cloexec(sq.as_raw_fd()).unwrap();
        let adopted_sq = AdoptedSocket {
            name: "/run/down/svc.sock".to_string(),
            socket_type: ActivatedSocketType::Seqpacket,
            is_listening: true,
            passcred_enabled: false,
            fd: sq,
        };
        let listener = adopted_sq.into_seqpacket_listener().unwrap();
        let client = crate::ipc::UnixSeqpacketStream::connect(&sq_path).unwrap();
        let accepted = listener.accept().unwrap().unwrap();
        client.send(b"ADOPTED").unwrap();
        let mut buf = [0u8; 16];
        let n = accepted.recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"ADOPTED");
        drop(accepted);
        drop(client);
        drop(listener);
        fs::remove_file(&sq_path).unwrap();

        // Also test AF_INET rejection!
        let inet_raw = unsafe {
            ffi::socket(2 /* AF_INET */, ffi::SOCK_DGRAM, 0)
        };
        if inet_raw >= 0 {
            let inet_fd = unsafe { OwnedFd::from_raw_fd(inet_raw) };
            assert!(matches!(
                validate_socket_descriptor(
                    inet_fd.as_raw_fd(),
                    "/run/down/inet.sock",
                    AdoptionPolicy::default(),
                    None,
                ),
                Err(DownError::InvalidInput(_))
            ));
        }

        // Smoke-check UnixDatagram std conversion compiles with OwnedFd.
        let d_std_raw = make_dgram_fd(true, false);
        let d_std = UnixDatagram::from(d_std_raw);
        drop(d_std);
    }
}
