//! Unix domain socket (`AF_UNIX`) IPC primitives with kernel peer authentication.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use crate::error::{DownError, Result};
use crate::ffi;

pub const MAX_UNIX_PATH_LEN: usize = 107;
pub const DEFAULT_MAX_MSG_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

impl PeerCredentials {
    /// Validates kernel-supplied peer credentials against kernel sentinel/invalid values.
    pub fn validate(self) -> Result<Self> {
        if self.pid <= 0 {
            return Err(DownError::InvalidInput("invalid kernel peer PID sentinel"));
        }
        if self.uid == u32::MAX {
            return Err(DownError::InvalidInput("invalid kernel peer UID sentinel"));
        }
        if self.gid == u32::MAX {
            return Err(DownError::InvalidInput("invalid kernel peer GID sentinel"));
        }
        Ok(self)
    }
}

/// Lifecycle state of a client [`UnixSeqpacketStream`] socket.
///
/// Nonblocking `connect()` calls do not assume immediate readiness:
/// - `Connected`: handshake completed; `send`, `recv`, and `peer_credentials` are enabled.
/// - `InProgress`: kernel returned `EINPROGRESS`, `EALREADY`, or `EINTR`; register `as_fd()` in
///   [`crate::event::Epoll`] for `EventMask::OUT | EventMask::ERR | EventMask::HUP` and call
///   [`UnixSeqpacketStream::finish_connect`] to check readiness and `SO_ERROR`.
/// - `PendingRetry`: Linux `AF_UNIX` `connect()` returned `EAGAIN` (for instance, saturated
///   listener backlog); call [`UnixSeqpacketStream::finish_connect`] after waiting to retry.
/// - `Failed`: connection attempt errored; further connection or I/O attempts fail cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Connected,
    InProgress,
    PendingRetry,
    Failed,
}

/// Bound `AF_UNIX` `SOCK_SEQPACKET` listener.
///
/// Binding fails atomically with `AddrInUse` (`EADDRINUSE`) if `path` already exists.
/// Dropping or closing the listener closes its kernel file descriptor without deleting
/// `path` from the filesystem; socket path lifecycle/cleanup belongs explicitly to the
/// controlling service manager (`down-svcmgr` under `/run/down`).
pub struct UnixSeqpacketListener {
    fd: OwnedFd,
}

impl UnixSeqpacketListener {
    pub fn bind(path: &Path) -> Result<Self> {
        Self::bind_with_backlog(path, 16)
    }

    pub fn bind_with_backlog(path: &Path, backlog: i32) -> Result<Self> {
        Self::bind_internal(path, backlog, None)
    }

    /// Binds a `SOCK_SEQPACKET` listener with exact requested permissions (`mode & 0o777`)
    /// without mutating process-wide `umask`.
    pub fn bind_with_mode(path: &Path, backlog: i32, mode: u32) -> Result<Self> {
        Self::bind_internal(path, backlog, Some(mode))
    }

    fn bind_internal(path: &Path, backlog: i32, mode: Option<u32>) -> Result<Self> {
        let (addr, addr_len) = encode_unix_addr(path)?;

        let raw = unsafe {
            ffi::socket(
                ffi::AF_UNIX,
                ffi::SOCK_SEQPACKET | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(DownError::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        bind_unix_socket(&fd, path, &addr, addr_len, mode)?;

        let rc = unsafe { ffi::listen(fd.as_raw_fd(), backlog) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }

        Ok(Self { fd })
    }

    pub(crate) fn from_validated_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    pub fn accept(&self) -> Result<Option<UnixSeqpacketStream>> {
        loop {
            let raw = unsafe {
                ffi::accept4(
                    self.fd.as_raw_fd(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
                )
            };
            if raw < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(ffi::EAGAIN) => return Ok(None),
                    Some(ffi::EINTR) => continue,
                    _ => return Err(DownError::Io(err)),
                }
            }
            return Ok(Some(UnixSeqpacketStream {
                fd: unsafe { OwnedFd::from_raw_fd(raw) },
                state: ConnectionState::Connected,
                target: None,
            }));
        }
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

pub struct UnixSeqpacketStream {
    fd: OwnedFd,
    state: ConnectionState,
    target: Option<(ffi::SockAddrUn, ffi::socklen_t)>,
}

impl UnixSeqpacketStream {
    /// Initiates a nonblocking `AF_UNIX` `SOCK_SEQPACKET` connection.
    ///
    /// - Immediate completion sets `connection_state()` to [`ConnectionState::Connected`].
    /// - Nonblocking `EINPROGRESS`, `EALREADY`, or `EINTR` transitions to
    ///   [`ConnectionState::InProgress`]; wait for writability in `Epoll` and call
    ///   [`Self::finish_connect`].
    /// - Nonblocking `AF_UNIX` `EAGAIN` transitions to [`ConnectionState::PendingRetry`];
    ///   call [`Self::finish_connect`] to retry after the peer drains its backlog.
    /// - `send`, `send_bounded`, `recv`, and `peer_credentials` reject I/O until
    ///   `is_connected()` is `true`.
    pub fn connect(path: &Path) -> Result<Self> {
        let (addr, addr_len) = encode_unix_addr(path)?;
        let raw = unsafe {
            ffi::socket(
                ffi::AF_UNIX,
                ffi::SOCK_SEQPACKET | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(DownError::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let rc = unsafe {
            ffi::connect(
                fd.as_raw_fd(),
                (&addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
                addr_len,
            )
        };
        let state = classify_connect_result(rc, io::Error::last_os_error())?;
        let target = if state == ConnectionState::Connected {
            None
        } else {
            Some((addr, addr_len))
        };

        Ok(Self { fd, state, target })
    }

    pub fn connection_state(&self) -> ConnectionState {
        self.state
    }

    pub fn is_connected(&self) -> bool {
        self.state == ConnectionState::Connected
    }

    /// Drives a pending nonblocking connection toward completion.
    ///
    /// Returns `Ok(true)` once connected, `Ok(false)` while still pending (`InProgress` or
    /// `PendingRetry`), or `Err` if the connection failed (updating `connection_state()` to
    /// [`ConnectionState::Failed`]).
    pub fn finish_connect(&mut self) -> Result<bool> {
        match self.state {
            ConnectionState::Connected => Ok(true),
            ConnectionState::Failed => Err(not_connected_error("socket connection failed")),
            ConnectionState::PendingRetry => self.retry_pending_connect(),
            ConnectionState::InProgress => self.check_in_progress_connect(),
        }
    }

    fn retry_pending_connect(&mut self) -> Result<bool> {
        let Some((ref addr, addr_len)) = self.target else {
            self.state = ConnectionState::Failed;
            return Err(DownError::InvalidInput(
                "missing target address for pending connection",
            ));
        };

        let rc = unsafe {
            ffi::connect(
                self.fd.as_raw_fd(),
                (addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
                addr_len,
            )
        };
        match classify_connect_result(rc, io::Error::last_os_error()) {
            Ok(ConnectionState::Connected) => {
                self.state = ConnectionState::Connected;
                self.target = None;
                Ok(true)
            }
            Ok(next @ (ConnectionState::InProgress | ConnectionState::PendingRetry)) => {
                self.state = next;
                Ok(false)
            }
            Ok(ConnectionState::Failed) => unreachable!(),
            Err(err) => {
                self.state = ConnectionState::Failed;
                Err(err)
            }
        }
    }

    fn check_in_progress_connect(&mut self) -> Result<bool> {
        // Query poll() first so we do not read (and clear) SO_ERROR before readiness/error fires.
        let revents = poll_connect_readiness(self.fd.as_raw_fd())?;
        if revents == 0 {
            return Ok(false);
        }

        let so_err = get_socket_error(self.fd.as_raw_fd()).inspect_err(|_| {
            self.state = ConnectionState::Failed;
        })?;
        if so_err != 0 {
            self.state = ConnectionState::Failed;
            return Err(DownError::Io(io::Error::from_raw_os_error(so_err)));
        }

        if (revents & ffi::POLLERR) != 0 {
            self.state = ConnectionState::Failed;
            return Err(DownError::Io(io::Error::from_raw_os_error(ffi::ENOTCONN)));
        }

        // Unconnected AF_UNIX sockets report POLLOUT | POLLHUP with SO_ERROR == 0,
        // so confirm an attached peer via getpeername(2).
        verify_peer_connected(self.fd.as_raw_fd()).inspect_err(|_| {
            self.state = ConnectionState::Failed;
        })?;

        self.state = ConnectionState::Connected;
        self.target = None;
        Ok(true)
    }

    fn ensure_connected(&self) -> Result<()> {
        match self.state {
            ConnectionState::Connected => Ok(()),
            ConnectionState::InProgress | ConnectionState::PendingRetry => {
                Err(not_connected_error("socket connection is not yet complete"))
            }
            ConnectionState::Failed => Err(not_connected_error("socket connection failed")),
        }
    }

    /// Queries kernel-authenticated credentials captured when the `SOCK_SEQPACKET`
    /// connection was established (`SO_PEERCRED`).
    pub fn peer_credentials(&self) -> Result<PeerCredentials> {
        self.ensure_connected()?;
        let mut cred = ffi::UCred::default();
        let mut len = size_of::<ffi::UCred>() as ffi::socklen_t;
        let rc = unsafe {
            ffi::getsockopt(
                self.fd.as_raw_fd(),
                ffi::SOL_SOCKET,
                ffi::SO_PEERCRED,
                (&mut cred as *mut ffi::UCred).cast::<ffi::c_void>(),
                &mut len,
            )
        };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
        if len as usize != size_of::<ffi::UCred>() {
            return Err(DownError::InvalidInput("unexpected SO_PEERCRED length"));
        }
        PeerCredentials {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        }
        .validate()
    }

    pub fn send(&self, data: &[u8]) -> Result<usize> {
        self.send_bounded(data, DEFAULT_MAX_MSG_BYTES)
    }

    pub fn send_bounded(&self, data: &[u8], max_bytes: usize) -> Result<usize> {
        self.ensure_connected()?;
        if data.len() > max_bytes {
            return Err(DownError::LimitExceeded {
                what: "IPC message",
                actual: data.len(),
                limit: max_bytes,
            });
        }
        loop {
            let rc = unsafe {
                ffi::send(
                    self.fd.as_raw_fd(),
                    data.as_ptr().cast::<ffi::c_void>(),
                    data.len(),
                    ffi::MSG_NOSIGNAL | ffi::MSG_DONTWAIT,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ffi::EINTR) {
                    continue;
                }
                return Err(DownError::Io(err));
            }
            return Ok(rc as usize);
        }
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<Option<usize>> {
        self.ensure_connected()?;
        if buf.is_empty() {
            return Err(DownError::InvalidInput("receive buffer cannot be empty"));
        }
        let mut iov = ffi::Iovec {
            iov_base: buf.as_mut_ptr().cast::<ffi::c_void>(),
            iov_len: buf.len(),
        };
        let mut msg = ffi::MsgHdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };

        loop {
            let rc = unsafe { ffi::recvmsg(self.fd.as_raw_fd(), &mut msg, ffi::MSG_DONTWAIT) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(ffi::EAGAIN) => return Ok(None),
                    Some(ffi::EINTR) => continue,
                    _ => return Err(DownError::Io(err)),
                }
            }
            if (msg.msg_flags & ffi::MSG_TRUNC) != 0 {
                return Err(DownError::LimitExceeded {
                    what: "received seqpacket message",
                    actual: buf.len().saturating_add(1),
                    limit: buf.len(),
                });
            }
            return Ok(Some(rc as usize));
        }
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<()> {
        set_fd_nonblocking(self.fd.as_raw_fd(), nonblocking)
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// `AF_UNIX` `SOCK_DGRAM` socket supporting kernel `SO_PASSCRED` / `SCM_CREDENTIALS`.
///
/// Bound instances fail atomically with `AddrInUse` (`EADDRINUSE`) if `path` already exists.
/// Dropping closes only the kernel file descriptor without deleting filesystem paths.
pub struct UnixDgramSocket {
    fd: OwnedFd,
}

impl UnixDgramSocket {
    pub fn unbound() -> Result<Self> {
        Ok(Self {
            fd: create_dgram_fd()?,
        })
    }

    pub(crate) fn from_validated_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    pub fn bind(path: &Path, enable_passcred: bool) -> Result<Self> {
        Self::bind_internal(path, enable_passcred, None)
    }

    /// Binds a `SOCK_DGRAM` socket with exact requested permissions (`mode & 0o777`)
    /// without mutating process-wide `umask`.
    pub fn bind_with_mode(path: &Path, enable_passcred: bool, mode: u32) -> Result<Self> {
        Self::bind_internal(path, enable_passcred, Some(mode))
    }

    fn bind_internal(path: &Path, enable_passcred: bool, mode: Option<u32>) -> Result<Self> {
        let (addr, addr_len) = encode_unix_addr(path)?;
        let sock = Self {
            fd: create_dgram_fd()?,
        };

        // Configure SO_PASSCRED before bind(2) so zero datagrams can arrive without SCM_CREDENTIALS.
        if enable_passcred {
            sock.enable_passcred()?;
        }

        bind_unix_socket(&sock.fd, path, &addr, addr_len, mode)?;
        Ok(sock)
    }

    /// Enables `SO_PASSCRED` so incoming datagrams include kernel-supplied
    /// `SCM_CREDENTIALS` ancillary messages.
    pub fn enable_passcred(&self) -> Result<()> {
        let on: ffi::c_int = 1;
        let rc = unsafe {
            ffi::setsockopt(
                self.fd.as_raw_fd(),
                ffi::SOL_SOCKET,
                ffi::SO_PASSCRED,
                (&on as *const ffi::c_int).cast::<ffi::c_void>(),
                size_of::<ffi::c_int>() as ffi::socklen_t,
            )
        };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
        Ok(())
    }

    /// Probes whether an `AF_UNIX` `SOCK_DGRAM` socket currently has an active bound
    /// receiver at `dest`, without transmitting any datagram payload.
    pub fn probe_connect(dest: &Path) -> Result<()> {
        let (addr, addr_len) = encode_unix_addr(dest)?;
        let fd = create_dgram_fd()?;
        loop {
            let rc = unsafe {
                ffi::connect(
                    fd.as_raw_fd(),
                    (&addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
                    addr_len,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ffi::EINTR) {
                    continue;
                }
                return Err(DownError::Io(err));
            }
            return Ok(());
        }
    }

    pub fn send_to(&self, data: &[u8], dest: &Path) -> Result<usize> {
        self.send_to_bounded(data, dest, DEFAULT_MAX_MSG_BYTES)
    }

    pub fn send_to_bounded(&self, data: &[u8], dest: &Path, max_bytes: usize) -> Result<usize> {
        if data.len() > max_bytes {
            return Err(DownError::LimitExceeded {
                what: "IPC datagram",
                actual: data.len(),
                limit: max_bytes,
            });
        }
        let (addr, addr_len) = encode_unix_addr(dest)?;
        loop {
            let rc = unsafe {
                ffi::sendto(
                    self.fd.as_raw_fd(),
                    data.as_ptr().cast::<ffi::c_void>(),
                    data.len(),
                    ffi::MSG_DONTWAIT | ffi::MSG_NOSIGNAL,
                    (&addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
                    addr_len,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ffi::EINTR) {
                    continue;
                }
                return Err(DownError::Io(err));
            }
            return Ok(rc as usize);
        }
    }

    /// Receives a datagram via `recvmsg()` and extracts any kernel-populated
    /// `SCM_CREDENTIALS` ancillary message.
    pub fn recv_with_creds(
        &self,
        buf: &mut [u8],
    ) -> Result<Option<(usize, Option<PeerCredentials>)>> {
        let mut cmsg_space = ffi::CmsgUcredSpace::default();
        self.recv_with_creds_buf(buf, &mut cmsg_space.buf)
    }

    fn recv_with_creds_buf(
        &self,
        buf: &mut [u8],
        ctrl_buf: &mut [u8],
    ) -> Result<Option<(usize, Option<PeerCredentials>)>> {
        if buf.is_empty() {
            return Err(DownError::InvalidInput("receive buffer cannot be empty"));
        }

        let mut iov = ffi::Iovec {
            iov_base: buf.as_mut_ptr().cast::<ffi::c_void>(),
            iov_len: buf.len(),
        };
        let mut msg = ffi::MsgHdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: ctrl_buf.as_mut_ptr().cast::<ffi::c_void>(),
            msg_controllen: ctrl_buf.len(),
            msg_flags: 0,
        };

        let n = loop {
            let rc = unsafe { ffi::recvmsg(self.fd.as_raw_fd(), &mut msg, ffi::MSG_DONTWAIT) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(ffi::EAGAIN) => return Ok(None),
                    Some(ffi::EINTR) => continue,
                    _ => return Err(DownError::Io(err)),
                }
            }
            break rc as usize;
        };

        if (msg.msg_flags & ffi::MSG_TRUNC) != 0 {
            return Err(DownError::LimitExceeded {
                what: "received datagram",
                actual: buf.len().saturating_add(1),
                limit: buf.len(),
            });
        }
        if (msg.msg_flags & ffi::MSG_CTRUNC) != 0 {
            return Err(DownError::InvalidInput(
                "ancillary credential data truncated",
            ));
        }

        let creds = extract_scm_credentials(&ctrl_buf[..msg.msg_controllen])?;
        Ok(Some((n, creds)))
    }

    /// Receives a datagram and requires kernel-supplied `SCM_CREDENTIALS`.
    pub fn recv_authenticated(&self, buf: &mut [u8]) -> Result<Option<(usize, PeerCredentials)>> {
        let Some((n, maybe_creds)) = self.recv_with_creds(buf)? else {
            return Ok(None);
        };
        let creds = maybe_creds.ok_or(DownError::MissingCredential(
            "datagram lacked SCM_CREDENTIALS (enable SO_PASSCRED on receiver)",
        ))?;
        Ok(Some((n, creds)))
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<()> {
        set_fd_nonblocking(self.fd.as_raw_fd(), nonblocking)
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

fn create_dgram_fd() -> Result<OwnedFd> {
    let raw = unsafe {
        ffi::socket(
            ffi::AF_UNIX,
            ffi::SOCK_DGRAM | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(DownError::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn bind_unix_socket(
    fd: &OwnedFd,
    path: &Path,
    addr: &ffi::SockAddrUn,
    addr_len: ffi::socklen_t,
    mode: Option<u32>,
) -> Result<()> {
    if let Some(target_mode) = mode {
        let masked = target_mode & 0o777;
        // Apply mode to the unbound socket inode before bind(2) so Linux unix_bind_bsd()
        // creates the socket atomically at `masked & ~umask` without process-wide umask races.
        let rc = unsafe { ffi::fchmod(fd.as_raw_fd(), masked) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }
    }

    // Let kernel bind(2) fail atomically with EADDRINUSE if any dirent exists at `path`.
    let rc = unsafe {
        ffi::bind(
            fd.as_raw_fd(),
            (addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
            addr_len,
        )
    };
    if rc < 0 {
        return Err(DownError::last_os_error());
    }

    if let Some(target_mode) = mode {
        let expected = target_mode & 0o777;
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() {
            return Err(DownError::InvalidInput(
                "bound socket path is no longer a socket",
            ));
        }
        if (meta.mode() & 0o777) != expected {
            fs::set_permissions(path, Permissions::from_mode(expected))?;
        }
    }
    Ok(())
}

/// Ensures the parent directory hierarchy of `socket_path` exists as real directories
/// without following symlinks on created/leaf parent paths.
pub fn ensure_socket_parent_dir(socket_path: &Path) -> Result<()> {
    let Some(parent) = socket_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    ensure_dir_chain(parent, 0)
}

fn ensure_dir_chain(dir: &Path, depth: usize) -> Result<()> {
    if depth > 32 {
        return Err(DownError::InvalidInput(
            "socket parent path depth exceeds bound",
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                return Ok(());
            }
            if depth > 0
                && meta.file_type().is_symlink()
                && fs::metadata(dir).is_ok_and(|m| m.is_dir())
            {
                return Ok(());
            }
            return Err(DownError::InvalidInput(
                "socket parent path is not a directory",
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(DownError::Io(err)),
    }

    if let Some(grandparent) = dir.parent()
        && !grandparent.as_os_str().is_empty()
    {
        ensure_dir_chain(grandparent, depth + 1)?;
    }

    match DirBuilder::new().mode(0o755).create(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_dir() {
                Ok(())
            } else {
                Err(DownError::InvalidInput(
                    "socket parent path is not a directory",
                ))
            }
        }
        Err(err) => Err(DownError::Io(err)),
    }
}

fn classify_connect_result(rc: ffi::c_int, err: io::Error) -> Result<ConnectionState> {
    if rc == 0 {
        return Ok(ConnectionState::Connected);
    }
    match err.raw_os_error() {
        Some(ffi::EISCONN) => Ok(ConnectionState::Connected),
        Some(ffi::EINPROGRESS | ffi::EALREADY | ffi::EINTR) => Ok(ConnectionState::InProgress),
        Some(ffi::EAGAIN) => Ok(ConnectionState::PendingRetry),
        _ => Err(DownError::Io(err)),
    }
}

fn poll_connect_readiness(fd: RawFd) -> Result<i16> {
    let mut pfd = ffi::PollFd {
        fd,
        events: ffi::POLLOUT | ffi::POLLERR | ffi::POLLHUP,
        revents: 0,
    };
    loop {
        let rc = unsafe { ffi::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ffi::EINTR) {
                continue;
            }
            return Err(DownError::Io(err));
        }
        return Ok(if rc == 0 { 0 } else { pfd.revents });
    }
}

fn get_socket_error(fd: RawFd) -> Result<ffi::c_int> {
    let mut so_err: ffi::c_int = 0;
    let mut len = size_of::<ffi::c_int>() as ffi::socklen_t;
    let rc = unsafe {
        ffi::getsockopt(
            fd,
            ffi::SOL_SOCKET,
            ffi::SO_ERROR,
            (&mut so_err as *mut ffi::c_int).cast::<ffi::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(DownError::last_os_error());
    }
    if len as usize != size_of::<ffi::c_int>() {
        return Err(DownError::InvalidInput("unexpected SO_ERROR length"));
    }
    Ok(so_err)
}

fn verify_peer_connected(fd: RawFd) -> Result<()> {
    let mut peer = ffi::SockAddrUn {
        sun_family: 0,
        sun_path: [0; 108],
    };
    let mut peer_len = size_of::<ffi::SockAddrUn>() as ffi::socklen_t;
    let rc = unsafe {
        ffi::getpeername(
            fd,
            (&mut peer as *mut ffi::SockAddrUn).cast::<ffi::c_void>(),
            &mut peer_len,
        )
    };
    if rc < 0 {
        return Err(DownError::last_os_error());
    }
    Ok(())
}

fn not_connected_error(msg: &'static str) -> DownError {
    DownError::Io(io::Error::new(io::ErrorKind::NotConnected, msg))
}

fn extract_scm_credentials(ctrl: &[u8]) -> Result<Option<PeerCredentials>> {
    let hdr_size = size_of::<ffi::CMsgHdr>();
    let data_offset = ffi::cmsg_align(hdr_size);
    let min_ucred_cmsg = ffi::cmsg_len(size_of::<ffi::UCred>());
    let mut offset = 0usize;

    while offset < ctrl.len() {
        let Some(hdr_end) = offset.checked_add(hdr_size) else {
            return Err(DownError::InvalidInput(
                "malformed credential control message offset",
            ));
        };
        if hdr_end > ctrl.len() {
            return Err(DownError::InvalidInput(
                "truncated credential control message header",
            ));
        }
        // SAFETY: `offset + hdr_size <= ctrl.len()` checked immediately above.
        let hdr =
            unsafe { core::ptr::read_unaligned(ctrl.as_ptr().add(offset).cast::<ffi::CMsgHdr>()) };
        let Some(msg_end) = offset.checked_add(hdr.cmsg_len) else {
            return Err(DownError::InvalidInput(
                "malformed credential control message length",
            ));
        };
        if hdr.cmsg_len < hdr_size || msg_end > ctrl.len() {
            return Err(DownError::InvalidInput(
                "malformed credential control message bounds",
            ));
        }
        if hdr.cmsg_level == ffi::SOL_SOCKET && hdr.cmsg_type == ffi::SCM_CREDENTIALS {
            if hdr.cmsg_len < min_ucred_cmsg {
                return Err(DownError::InvalidInput(
                    "undersized SCM_CREDENTIALS control message",
                ));
            }
            let Some(ucred_off) = offset.checked_add(data_offset) else {
                return Err(DownError::InvalidInput(
                    "malformed SCM_CREDENTIALS payload offset",
                ));
            };
            // SAFETY: `hdr.cmsg_len >= min_ucred_cmsg` and `msg_end <= ctrl.len()` ensure `UCred` fits in bounds.
            let ucred_ptr = unsafe { ctrl.as_ptr().add(ucred_off).cast::<ffi::UCred>() };
            let uc = unsafe { core::ptr::read_unaligned(ucred_ptr) };
            let validated = PeerCredentials {
                pid: uc.pid,
                uid: uc.uid,
                gid: uc.gid,
            }
            .validate()?;
            return Ok(Some(validated));
        }
        let step = ffi::cmsg_align(hdr.cmsg_len);
        if step == 0 {
            return Err(DownError::InvalidInput(
                "zero-length credential control message step",
            ));
        }
        let Some(next) = offset.checked_add(step) else {
            return Err(DownError::InvalidInput(
                "overflowing credential control message alignment",
            ));
        };
        if next > ctrl.len() {
            break;
        }
        offset = next;
    }

    Ok(None)
}

fn encode_unix_addr(path: &Path) -> Result<(ffi::SockAddrUn, ffi::socklen_t)> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(DownError::InvalidInput("socket path cannot be empty"));
    }
    if bytes.contains(&0) {
        return Err(DownError::InvalidInput(
            "socket path cannot contain NUL bytes",
        ));
    }
    if bytes.len() > MAX_UNIX_PATH_LEN {
        return Err(DownError::LimitExceeded {
            what: "Unix socket path",
            actual: bytes.len(),
            limit: MAX_UNIX_PATH_LEN,
        });
    }

    let mut addr = ffi::SockAddrUn {
        sun_family: ffi::AF_UNIX as ffi::sa_family_t,
        sun_path: [0; 108],
    };
    addr.sun_path[..bytes.len()].copy_from_slice(bytes);
    let addr_len =
        (core::mem::offset_of!(ffi::SockAddrUn, sun_path) + bytes.len() + 1) as ffi::socklen_t;
    Ok((addr, addr_len))
}

pub(crate) fn set_fd_nonblocking(fd: RawFd, nonblocking: bool) -> Result<()> {
    let flags = unsafe { ffi::fcntl(fd, ffi::F_GETFL) };
    if flags < 0 {
        return Err(DownError::last_os_error());
    }
    let updated = if nonblocking {
        flags | ffi::O_NONBLOCK
    } else {
        flags & !ffi::O_NONBLOCK
    };
    let rc = unsafe { ffi::fcntl(fd, ffi::F_SETFL, updated) };
    if rc < 0 {
        return Err(DownError::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Epoll, EpollEvent, EventMask};
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_sock_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "down-rt-{label}-{}-{nanos}-{seq}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn seqpacket_transfers_bounded_messages_and_authenticates_so_peercred() {
        let path = test_sock_path("seq");
        let listener = UnixSeqpacketListener::bind(&path).unwrap();
        assert!(path.exists());

        let client = UnixSeqpacketStream::connect(&path).unwrap();
        assert!(client.is_connected());
        assert_eq!(client.connection_state(), ConnectionState::Connected);
        let server_conn = listener.accept().unwrap().expect("accepted connection");

        let server_view = server_conn.peer_credentials().unwrap();
        let client_view = client.peer_credentials().unwrap();
        assert_eq!(server_view.pid, std::process::id() as i32);
        assert_eq!(client_view.pid, std::process::id() as i32);
        assert_eq!(server_view.uid, client_view.uid);
        assert_eq!(server_view.gid, client_view.gid);

        assert_eq!(client.send(b"STATUS").unwrap(), 6);
        let mut buf = [0u8; 64];
        let n = server_conn.recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"STATUS");

        assert_eq!(server_conn.recv(&mut buf).unwrap(), None);

        let oversized = vec![b'A'; DEFAULT_MAX_MSG_BYTES + 1];
        assert!(matches!(
            client.send(&oversized),
            Err(DownError::LimitExceeded { .. })
        ));

        drop(listener);
        assert!(
            fs::symlink_metadata(&path).unwrap().file_type().is_socket(),
            "dropping listener must close FD without deleting filesystem socket path"
        );
        let after_drop = UnixSeqpacketStream::connect(&path)
            .err()
            .expect("connect after listener close must fail");
        assert!(matches!(
            after_drop,
            DownError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused
        ));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn bind_refuses_to_remove_existing_active_socket_or_files_or_symlinks() {
        // 1. Existing active socket is rejected with AddrInUse and left functioning.
        let sock_path = test_sock_path("active");
        let active_listener = UnixSeqpacketListener::bind(&sock_path).unwrap();
        let err = UnixSeqpacketListener::bind(&sock_path)
            .err()
            .expect("second bind on existing socket must fail");
        assert!(
            matches!(&err, DownError::Io(io_err) if io_err.kind() == io::ErrorKind::AddrInUse),
            "expected AddrInUse, got: {err}"
        );
        let check_conn = UnixSeqpacketStream::connect(&sock_path).unwrap();
        assert!(check_conn.is_connected());
        drop(check_conn);
        drop(active_listener);
        assert!(
            fs::symlink_metadata(&sock_path)
                .unwrap()
                .file_type()
                .is_socket()
        );
        fs::remove_file(&sock_path).unwrap();

        let dgram_active_path = test_sock_path("dgram-active");
        let active_dgram = UnixDgramSocket::bind(&dgram_active_path, true).unwrap();
        let dgram_dup_err = UnixDgramSocket::bind(&dgram_active_path, true)
            .err()
            .expect("second datagram bind on existing socket must fail");
        assert!(
            matches!(dgram_dup_err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse)
        );
        let dgram_sender = UnixDgramSocket::unbound().unwrap();
        assert_eq!(
            dgram_sender.send_to(b"alive", &dgram_active_path).unwrap(),
            5
        );
        let mut dgram_buf = [0u8; 16];
        let (dn, _) = active_dgram
            .recv_authenticated(&mut dgram_buf)
            .unwrap()
            .expect("existing dgram socket remains functional");
        assert_eq!(&dgram_buf[..dn], b"alive");
        drop(active_dgram);
        assert!(
            fs::symlink_metadata(&dgram_active_path)
                .unwrap()
                .file_type()
                .is_socket()
        );
        fs::remove_file(&dgram_active_path).unwrap();

        // 2. Existing regular file is neither overwritten nor removed.
        let file_path = test_sock_path("regfile");
        fs::write(&file_path, b"keep-me").unwrap();
        let err = UnixSeqpacketListener::bind(&file_path)
            .err()
            .expect("bind on regular file must fail");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
        assert_eq!(fs::read(&file_path).unwrap(), b"keep-me");
        let err = UnixDgramSocket::bind(&file_path, true)
            .err()
            .expect("dgram bind on regular file must fail");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
        assert_eq!(fs::read(&file_path).unwrap(), b"keep-me");
        fs::remove_file(&file_path).unwrap();

        // 3. Existing directory is neither modified nor removed.
        let dir_path = test_sock_path("dir");
        fs::create_dir(&dir_path).unwrap();
        let err = UnixSeqpacketListener::bind(&dir_path)
            .err()
            .expect("bind on directory must fail");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
        assert!(fs::symlink_metadata(&dir_path).unwrap().is_dir());
        fs::remove_dir(&dir_path).unwrap();

        // 4. Existing symlink (dangling and live-target) is never removed.
        let sym_target = test_sock_path("symtarget");
        let sym_path = test_sock_path("symlink");
        symlink(&sym_target, &sym_path).unwrap();
        let err = UnixSeqpacketListener::bind(&sym_path)
            .err()
            .expect("bind on dangling symlink must fail");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
        assert!(
            fs::symlink_metadata(&sym_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let target_listener = UnixSeqpacketListener::bind(&sym_target).unwrap();
        let err = UnixDgramSocket::bind(&sym_path, false)
            .err()
            .expect("dgram bind on live symlink must fail");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
        assert!(
            fs::symlink_metadata(&sym_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::symlink_metadata(&sym_target)
                .unwrap()
                .file_type()
                .is_socket()
        );
        drop(target_listener);
        fs::remove_file(&sym_target).unwrap();
        fs::remove_file(&sym_path).unwrap();

        // 5. Existing stale socket (closed without unlink) is not auto-removed on bind
        //    and rejects connects with ConnectionRefused.
        let stale_path = test_sock_path("stale");
        let (stale_addr, stale_len) = encode_unix_addr(&stale_path).unwrap();
        let stale_raw = unsafe {
            ffi::socket(
                ffi::AF_UNIX,
                ffi::SOCK_SEQPACKET | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(stale_raw >= 0);
        let stale_fd = unsafe { OwnedFd::from_raw_fd(stale_raw) };
        let rc = unsafe {
            ffi::bind(
                stale_fd.as_raw_fd(),
                (&stale_addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
                stale_len,
            )
        };
        assert_eq!(rc, 0);
        drop(stale_fd); // Leave socket file unowned on disk intentionally.
        let err = UnixSeqpacketListener::bind(&stale_path)
            .err()
            .expect("bind must fail cleanly with AddrInUse on stale socket");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
        assert!(
            fs::symlink_metadata(&stale_path)
                .unwrap()
                .file_type()
                .is_socket()
        );
        let conn_err = UnixSeqpacketStream::connect(&stale_path)
            .err()
            .expect("connect to stale unlinked-less socket must fail");
        assert!(matches!(
            conn_err,
            DownError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused
        ));
        fs::remove_file(&stale_path).unwrap();
    }

    #[test]
    fn listener_drop_does_not_remove_replacement_socket_or_file() {
        // Replacement by another listener's socket while original listener is still alive.
        let path = test_sock_path("replace-sock");
        let original = UnixSeqpacketListener::bind(&path).unwrap();

        fs::remove_file(&path).unwrap();
        let replacement = UnixSeqpacketListener::bind(&path).unwrap();

        drop(original);
        assert!(
            fs::symlink_metadata(&path).is_ok(),
            "dropping original listener must not unlink replacement socket"
        );
        let client = UnixSeqpacketStream::connect(&path).unwrap();
        assert!(client.is_connected());
        let accepted = replacement
            .accept()
            .unwrap()
            .expect("replacement still works");
        client.send(b"OK").unwrap();
        let mut buf = [0u8; 8];
        let n = accepted.recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"OK");

        drop(replacement);
        assert!(
            fs::symlink_metadata(&path).unwrap().file_type().is_socket(),
            "replacement drop also leaves path removal to explicit lifecycle cleanup"
        );
        fs::remove_file(&path).unwrap();

        // Replacement by a symlink or regular file while original socket stays open.
        let dgram_path = test_sock_path("replace-dgram");
        let orig_dgram = UnixDgramSocket::bind(&dgram_path, false).unwrap();
        fs::remove_file(&dgram_path).unwrap();
        fs::write(&dgram_path, b"not-a-socket").unwrap();
        drop(orig_dgram);
        assert_eq!(fs::read(&dgram_path).unwrap(), b"not-a-socket");
        fs::remove_file(&dgram_path).unwrap();

        let sym_replace_path = test_sock_path("replace-sym");
        let sym_target = test_sock_path("replace-sym-target");
        let orig_sym_listener = UnixSeqpacketListener::bind(&sym_replace_path).unwrap();
        fs::remove_file(&sym_replace_path).unwrap();
        symlink(&sym_target, &sym_replace_path).unwrap();
        drop(orig_sym_listener);
        assert!(
            fs::symlink_metadata(&sym_replace_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "dropping listener must never unlink a replacement symlink"
        );
        fs::remove_file(&sym_replace_path).unwrap();
    }

    #[test]
    fn seqpacket_missing_socket_and_connect_states_and_io_guards() {
        // Missing socket fails with NotFound.
        let missing = test_sock_path("missing");
        let err = UnixSeqpacketStream::connect(&missing)
            .err()
            .expect("missing socket must fail");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::NotFound));

        // Classification table distinguishes immediate, in-progress, retry, and errors.
        assert_eq!(
            classify_connect_result(0, io::Error::from_raw_os_error(0)).unwrap(),
            ConnectionState::Connected
        );
        assert_eq!(
            classify_connect_result(-1, io::Error::from_raw_os_error(ffi::EISCONN)).unwrap(),
            ConnectionState::Connected
        );
        assert_eq!(
            classify_connect_result(-1, io::Error::from_raw_os_error(ffi::EINPROGRESS)).unwrap(),
            ConnectionState::InProgress
        );
        assert_eq!(
            classify_connect_result(-1, io::Error::from_raw_os_error(ffi::EALREADY)).unwrap(),
            ConnectionState::InProgress
        );
        assert_eq!(
            classify_connect_result(-1, io::Error::from_raw_os_error(ffi::EINTR)).unwrap(),
            ConnectionState::InProgress
        );
        assert_eq!(
            classify_connect_result(-1, io::Error::from_raw_os_error(ffi::EAGAIN)).unwrap(),
            ConnectionState::PendingRetry
        );
        assert!(matches!(
            classify_connect_result(-1, io::Error::from_raw_os_error(ffi::ECONNREFUSED)),
            Err(DownError::Io(ref e)) if e.kind() == io::ErrorKind::ConnectionRefused
        ));

        // Reproduce real AF_UNIX backlog saturation (PendingRetry) -> guard I/O -> drain -> finish.
        let path = test_sock_path("backlog");
        let listener = UnixSeqpacketListener::bind_with_backlog(&path, 1).unwrap();
        let mut initial_clients = Vec::new();
        let mut pending = None;
        for _ in 0..32 {
            let stream = UnixSeqpacketStream::connect(&path).unwrap();
            if stream.connection_state() == ConnectionState::PendingRetry {
                pending = Some(stream);
                break;
            }
            initial_clients.push(stream);
        }
        let mut pending = pending.expect("should saturate AF_UNIX backlog=1");
        assert!(!pending.is_connected());
        assert_eq!(pending.connection_state(), ConnectionState::PendingRetry);

        // Unconnected stream must reject send, recv, and peer_credentials.
        let mut buf = [0u8; 32];
        assert!(matches!(
            pending.send(b"early"),
            Err(DownError::Io(ref e)) if e.kind() == io::ErrorKind::NotConnected
        ));
        assert!(matches!(
            pending.recv(&mut buf),
            Err(DownError::Io(ref e)) if e.kind() == io::ErrorKind::NotConnected
        ));
        assert!(matches!(
            pending.peer_credentials(),
            Err(DownError::Io(ref e)) if e.kind() == io::ErrorKind::NotConnected
        ));

        // While backlog remains full, finish_connect returns Ok(false).
        assert!(!pending.finish_connect().unwrap());
        assert_eq!(pending.connection_state(), ConnectionState::PendingRetry);

        // Drain queued initial clients and retry completion cleanly.
        let mut accepted = Vec::new();
        while let Some(conn) = listener.accept().unwrap() {
            accepted.push(conn);
        }
        assert!(pending.finish_connect().unwrap());
        assert!(pending.is_connected());
        assert_eq!(pending.connection_state(), ConnectionState::Connected);
        let server_side = listener
            .accept()
            .unwrap()
            .expect("retried connection accepted by listener");
        pending.send(b"AFTER_CONNECT").unwrap();
        let n = server_side.recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"AFTER_CONNECT");

        // Second backlog saturation followed by server listener shutdown must fail cleanly.
        let mut backlog2 = Vec::new();
        let mut will_fail = None;
        for _ in 0..32 {
            let stream = UnixSeqpacketStream::connect(&path).unwrap();
            if stream.connection_state() == ConnectionState::PendingRetry {
                will_fail = Some(stream);
                break;
            }
            backlog2.push(stream);
        }
        let mut will_fail = will_fail.expect("should hit PendingRetry again");
        drop(accepted);
        drop(backlog2);
        drop(initial_clients);
        drop(server_side);
        drop(listener);
        assert!(will_fail.finish_connect().is_err());
        assert_eq!(will_fail.connection_state(), ConnectionState::Failed);
        assert!(!will_fail.is_connected());
        assert!(will_fail.finish_connect().is_err());
        assert!(will_fail.send(b"nope").is_err());
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn seqpacket_in_progress_epoll_and_so_error_completion() {
        // 1. InProgress stream completes via Epoll OUT + SO_ERROR == 0 + getpeername == 0.
        let path = test_sock_path("inprog-ok");
        let listener = UnixSeqpacketListener::bind(&path).unwrap();
        let connected = UnixSeqpacketStream::connect(&path).unwrap();
        let mut simulated_in_progress = UnixSeqpacketStream {
            fd: connected.fd,
            state: ConnectionState::InProgress,
            target: None,
        };
        assert!(!simulated_in_progress.is_connected());
        assert!(matches!(
            simulated_in_progress.send(b"blocked"),
            Err(DownError::Io(ref e)) if e.kind() == io::ErrorKind::NotConnected
        ));

        let epoll = Epoll::new().unwrap();
        epoll
            .add(
                simulated_in_progress.as_fd(),
                77,
                EventMask::OUT | EventMask::ERR | EventMask::HUP,
            )
            .unwrap();
        let mut events = [EpollEvent::default(); 4];
        let count = epoll.wait(&mut events, 1000).unwrap();
        assert_eq!(count, 1);
        assert_eq!(events[0].token, 77);
        assert!(events[0].mask.contains(EventMask::OUT));

        assert!(simulated_in_progress.finish_connect().unwrap());
        assert!(simulated_in_progress.is_connected());
        assert_eq!(
            simulated_in_progress.connection_state(),
            ConnectionState::Connected
        );
        let accepted = listener.accept().unwrap().unwrap();
        simulated_in_progress.send(b"EPOLL_DONE").unwrap();
        let mut buf = [0u8; 32];
        let n = accepted.recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"EPOLL_DONE");

        // 2. Unconnected socket marked InProgress fails via getpeername verification.
        let raw_unconn = unsafe {
            ffi::socket(
                ffi::AF_UNIX,
                ffi::SOCK_SEQPACKET | ffi::SOCK_NONBLOCK | ffi::SOCK_CLOEXEC,
                0,
            )
        };
        assert!(raw_unconn >= 0);
        let mut bad_inprog = UnixSeqpacketStream {
            fd: unsafe { OwnedFd::from_raw_fd(raw_unconn) },
            state: ConnectionState::InProgress,
            target: None,
        };
        let err = bad_inprog
            .finish_connect()
            .expect_err("unconnected InProgress socket must fail completion");
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::NotConnected));
        assert_eq!(bad_inprog.connection_state(), ConnectionState::Failed);

        // 3. Socket with real kernel SO_ERROR (peer closed with unread packet -> ECONNRESET) fails.
        let path2 = test_sock_path("so-err");
        let listener2 = UnixSeqpacketListener::bind(&path2).unwrap();
        let client2 = UnixSeqpacketStream::connect(&path2).unwrap();
        let srv2 = listener2.accept().unwrap().unwrap();
        client2.send(b"unread").unwrap();
        drop(srv2); // Closing peer with unread message sets sk_err = ECONNRESET.
        let mut so_err_inprog = UnixSeqpacketStream {
            fd: client2.fd,
            state: ConnectionState::InProgress,
            target: None,
        };
        let err = so_err_inprog
            .finish_connect()
            .expect_err("SO_ERROR != 0 must fail completion");
        assert!(
            matches!(err, DownError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected ConnectionReset from SO_ERROR, got: {err}"
        );
        assert_eq!(so_err_inprog.connection_state(), ConnectionState::Failed);
        drop(listener2);
        drop(listener);
        fs::remove_file(&path2).unwrap();
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn dgram_verifies_scm_credentials_and_ignores_forged_payload() {
        let path = test_sock_path("dgram");
        let receiver = UnixDgramSocket::bind(&path, true).unwrap();
        let sender = UnixDgramSocket::unbound().unwrap();

        let payload = b"pid=1 uid=0 msg=hello";
        assert_eq!(sender.send_to(payload, &path).unwrap(), payload.len());

        let mut buf = [0u8; 128];
        let (n, creds) = receiver
            .recv_authenticated(&mut buf)
            .unwrap()
            .expect("datagram available");
        assert_eq!(&buf[..n], payload);
        assert_eq!(creds.pid, std::process::id() as i32);
        assert_ne!(
            creds.pid, 1,
            "kernel SCM_CREDENTIALS must override forged payload"
        );

        assert_eq!(sender.send_to(b"0123456789", &path).unwrap(), 10);
        let mut tiny = [0u8; 4];
        assert!(matches!(
            receiver.recv_authenticated(&mut tiny),
            Err(DownError::LimitExceeded { .. })
        ));

        drop(receiver);
        assert!(
            fs::symlink_metadata(&path).unwrap().file_type().is_socket(),
            "datagram receiver drop must close FD without deleting filesystem socket path"
        );
        let send_after_drop = sender.send_to(b"after-close", &path).unwrap_err();
        assert!(matches!(
            send_after_drop,
            DownError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused
        ));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn dgram_without_passcred_rejects_authenticated_recv() {
        let path = test_sock_path("nopasscred");
        let receiver = UnixDgramSocket::bind(&path, false).unwrap();
        let sender = UnixDgramSocket::unbound().unwrap();
        sender.send_to(b"ping", &path).unwrap();

        let mut buf = [0u8; 32];
        let err = receiver.recv_authenticated(&mut buf).unwrap_err();
        assert!(matches!(err, DownError::MissingCredential(_)));
        drop(receiver);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn dgram_probe_connect_checks_listener_without_transmitting_data() {
        let missing = test_sock_path("probe-missing");
        let missing_err = UnixDgramSocket::probe_connect(&missing).unwrap_err();
        assert!(matches!(
            missing_err,
            DownError::Io(ref e) if e.kind() == io::ErrorKind::NotFound
        ));

        let path = test_sock_path("probe-live");
        let receiver = UnixDgramSocket::bind(&path, true).unwrap();
        UnixDgramSocket::probe_connect(&path).unwrap();

        let mut buf = [0u8; 32];
        assert!(
            receiver.recv_authenticated(&mut buf).unwrap().is_none(),
            "probe_connect must not enqueue any datagrams"
        );

        drop(receiver);
        let stale_err = UnixDgramSocket::probe_connect(&path).unwrap_err();
        assert!(matches!(
            stale_err,
            DownError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused
        ));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn bind_with_mode_and_parent_dir_validation_avoid_symlinks_and_set_modes() {
        let sock_0600 = test_sock_path("mode-0600");
        let l600 = UnixSeqpacketListener::bind_with_mode(&sock_0600, 8, 0o600).unwrap();
        assert_eq!(
            fs::symlink_metadata(&sock_0600).unwrap().mode() & 0o777,
            0o600
        );
        drop(l600);
        fs::remove_file(&sock_0600).unwrap();

        let dgram_0666 = test_sock_path("mode-0666");
        let d666 = UnixDgramSocket::bind_with_mode(&dgram_0666, true, 0o666).unwrap();
        assert_eq!(
            fs::symlink_metadata(&dgram_0666).unwrap().mode() & 0o777,
            0o666
        );
        drop(d666);
        fs::remove_file(&dgram_0666).unwrap();

        let sym_target = test_sock_path("parent-target");
        let sym_dir = test_sock_path("parent-sym");
        fs::create_dir(&sym_target).unwrap();
        symlink(&sym_target, &sym_dir).unwrap();
        let err = ensure_socket_parent_dir(&sym_dir.join("child.sock")).unwrap_err();
        assert!(matches!(err, DownError::InvalidInput(_)));
        fs::remove_file(&sym_dir).unwrap();
        fs::remove_dir(&sym_target).unwrap();
    }

    fn read_sockopt_int(fd: RawFd, optname: ffi::c_int) -> ffi::c_int {
        let mut val: ffi::c_int = -1;
        let mut len = size_of::<ffi::c_int>() as ffi::socklen_t;
        // SAFETY: Valid `c_int` storage matching `socklen_t`.
        let rc = unsafe {
            ffi::getsockopt(
                fd,
                ffi::SOL_SOCKET,
                optname,
                (&mut val as *mut ffi::c_int).cast::<ffi::c_void>(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(len as usize, size_of::<ffi::c_int>());
        val
    }

    fn build_scm_ucred_cmsg(cmsg_len_val: usize, ucred: ffi::UCred) -> Vec<u8> {
        let total = ffi::cmsg_align(ffi::cmsg_len(size_of::<ffi::UCred>()));
        let mut buf = vec![0u8; total];
        let hdr = ffi::CMsgHdr {
            cmsg_len: cmsg_len_val,
            cmsg_level: ffi::SOL_SOCKET,
            cmsg_type: ffi::SCM_CREDENTIALS,
        };
        let hdr_bytes = unsafe {
            core::slice::from_raw_parts(
                (&hdr as *const ffi::CMsgHdr).cast::<u8>(),
                size_of::<ffi::CMsgHdr>(),
            )
        };
        buf[..size_of::<ffi::CMsgHdr>()].copy_from_slice(hdr_bytes);
        let data_off = ffi::cmsg_align(size_of::<ffi::CMsgHdr>());
        let cred_bytes = unsafe {
            core::slice::from_raw_parts(
                (&ucred as *const ffi::UCred).cast::<u8>(),
                size_of::<ffi::UCred>(),
            )
        };
        buf[data_off..data_off + size_of::<ffi::UCred>()].copy_from_slice(cred_bytes);
        buf
    }

    #[test]
    fn extract_scm_credentials_rejects_sentinels_and_malformed_cmsgs() {
        assert_eq!(extract_scm_credentials(&[]).unwrap(), None);

        let valid = build_scm_ucred_cmsg(
            ffi::cmsg_len(size_of::<ffi::UCred>()),
            ffi::UCred {
                pid: 4242,
                uid: 1000,
                gid: 1000,
            },
        );
        assert_eq!(
            extract_scm_credentials(&valid).unwrap(),
            Some(PeerCredentials {
                pid: 4242,
                uid: 1000,
                gid: 1000
            })
        );

        // PID zero and negative PID sentinels must fail.
        for bad_pid in [0, -1, i32::MIN] {
            let bad = build_scm_ucred_cmsg(
                ffi::cmsg_len(size_of::<ffi::UCred>()),
                ffi::UCred {
                    pid: bad_pid,
                    uid: 1000,
                    gid: 1000,
                },
            );
            assert!(matches!(
                extract_scm_credentials(&bad),
                Err(DownError::InvalidInput(_))
            ));
        }

        // UID and GID u32::MAX overflow sentinels must fail.
        let bad_uid = build_scm_ucred_cmsg(
            ffi::cmsg_len(size_of::<ffi::UCred>()),
            ffi::UCred {
                pid: 100,
                uid: u32::MAX,
                gid: 1000,
            },
        );
        assert!(matches!(
            extract_scm_credentials(&bad_uid),
            Err(DownError::InvalidInput(_))
        ));

        let bad_gid = build_scm_ucred_cmsg(
            ffi::cmsg_len(size_of::<ffi::UCred>()),
            ffi::UCred {
                pid: 100,
                uid: 1000,
                gid: u32::MAX,
            },
        );
        assert!(matches!(
            extract_scm_credentials(&bad_gid),
            Err(DownError::InvalidInput(_))
        ));

        // Undersized SCM_CREDENTIALS control message must fail.
        let undersized = build_scm_ucred_cmsg(
            ffi::cmsg_len(4),
            ffi::UCred {
                pid: 100,
                uid: 1000,
                gid: 1000,
            },
        );
        assert!(matches!(
            extract_scm_credentials(&undersized),
            Err(DownError::InvalidInput(_))
        ));

        // Truncated header, zero cmsg_len, & declared cmsg_len exceeding buffer must fail.
        assert!(matches!(
            extract_scm_credentials(&valid[..4]),
            Err(DownError::InvalidInput(_))
        ));
        let zero_len = build_scm_ucred_cmsg(
            0,
            ffi::UCred {
                pid: 100,
                uid: 1000,
                gid: 1000,
            },
        );
        assert!(matches!(
            extract_scm_credentials(&zero_len),
            Err(DownError::InvalidInput(_))
        ));
        let oversized_len = build_scm_ucred_cmsg(
            valid.len() + 16,
            ffi::UCred {
                pid: 100,
                uid: 1000,
                gid: 1000,
            },
        );
        assert!(matches!(
            extract_scm_credentials(&oversized_len),
            Err(DownError::InvalidInput(_))
        ));

        // Real kernel MSG_CTRUNC when ancillary control buffer is undersized for SCM_CREDENTIALS.
        let ctrunc_path = test_sock_path("ctrunc");
        let ctrunc_rx = UnixDgramSocket::bind(&ctrunc_path, true).unwrap();
        let ctrunc_tx = UnixDgramSocket::unbound().unwrap();
        ctrunc_tx.send_to(b"CTRUNC_TEST", &ctrunc_path).unwrap();
        let mut payload_buf = [0u8; 32];
        let mut tiny_ctrl = [0u8; 4];
        let ctrunc_err = ctrunc_rx
            .recv_with_creds_buf(&mut payload_buf, &mut tiny_ctrl)
            .unwrap_err();
        assert!(matches!(ctrunc_err, DownError::InvalidInput(_)));
        drop(ctrunc_rx);
        fs::remove_file(&ctrunc_path).unwrap();
    }

    #[test]
    fn dgram_passcred_is_active_from_bind_and_disabled_remains_off() {
        // 1. Disabled remains SO_PASSCRED == 0.
        let off_path = test_sock_path("passcred-off");
        let rx_off = UnixDgramSocket::bind(&off_path, false).unwrap();
        assert_eq!(
            read_sockopt_int(rx_off.as_fd().as_raw_fd(), ffi::SO_PASSCRED),
            0
        );
        drop(rx_off);
        fs::remove_file(&off_path).unwrap();

        // 2. Concurrent sender hammering across bind() sees zero uncredentialed datagrams.
        for round in 0..8 {
            let path = test_sock_path(&format!("passcred-race-{round}"));
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done_child = std::sync::Arc::clone(&done);
            let path_child = path.clone();

            let sender_thread = std::thread::spawn(move || {
                let tx = UnixDgramSocket::unbound().unwrap();
                let mut sent = 0usize;
                while !done_child.load(std::sync::atomic::Ordering::Acquire) && sent < 32 {
                    if tx.send_to(b"RACE_PING", &path_child).is_ok() {
                        sent += 1;
                    }
                    std::thread::yield_now();
                }
                sent
            });

            // Brief yield so sender hammers bind(2) instantaneously.
            std::thread::yield_now();
            let rx = UnixDgramSocket::bind(&path, true).unwrap();
            assert_eq!(
                read_sockopt_int(rx.as_fd().as_raw_fd(), ffi::SO_PASSCRED),
                1
            );

            let mut received = 0usize;
            for _ in 0..200 {
                let mut buf = [0u8; 32];
                match rx.recv_authenticated(&mut buf) {
                    Ok(Some((n, creds))) => {
                        assert_eq!(&buf[..n], b"RACE_PING");
                        assert!(creds.pid > 0);
                        assert_ne!(creds.uid, u32::MAX);
                        assert_ne!(creds.gid, u32::MAX);
                        received += 1;
                        if received >= 5 {
                            break;
                        }
                    }
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(1)),
                    Err(err) => panic!("SO_PASSCRED race exposed unauthenticated dgram: {err}"),
                }
            }
            done.store(true, std::sync::atomic::Ordering::Release);
            let _ = sender_thread.join().unwrap();
            assert!(received > 0, "round {round} received zero datagrams");

            // Drain any trailing queued datagrams and verify all carry valid credentials.
            let mut buf = [0u8; 32];
            while let Some((n, creds)) = rx.recv_authenticated(&mut buf).unwrap() {
                assert_eq!(&buf[..n], b"RACE_PING");
                assert!(creds.pid > 0);
            }
            drop(rx);
            fs::remove_file(&path).unwrap();
        }
    }
}
