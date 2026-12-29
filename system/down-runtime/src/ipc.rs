//! Unix domain socket (`AF_UNIX`) IPC primitives with kernel peer authentication.

use std::fs;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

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

pub struct UnixSeqpacketListener {
    fd: OwnedFd,
    bound_path: Option<PathBuf>,
}

impl UnixSeqpacketListener {
    pub fn bind(path: &Path) -> Result<Self> {
        Self::bind_with_backlog(path, 16)
    }

    pub fn bind_with_backlog(path: &Path, backlog: i32) -> Result<Self> {
        let (addr, addr_len) = encode_unix_addr(path)?;
        remove_stale_socket_if_present(path)?;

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
            ffi::bind(
                fd.as_raw_fd(),
                (&addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
                addr_len,
            )
        };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }

        let listener = Self {
            fd,
            bound_path: Some(path.to_path_buf()),
        };

        let rc = unsafe { ffi::listen(listener.fd.as_raw_fd(), backlog) };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }

        Ok(listener)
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
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(ffi::EAGAIN) => return Ok(None),
                    Some(ffi::EINTR) => continue,
                    _ => return Err(DownError::Io(err)),
                }
            }
            return Ok(Some(UnixSeqpacketStream {
                fd: unsafe { OwnedFd::from_raw_fd(raw) },
            }));
        }
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Drop for UnixSeqpacketListener {
    fn drop(&mut self) {
        if let Some(ref path) = self.bound_path {
            let _ = fs::remove_file(path);
        }
    }
}

pub struct UnixSeqpacketStream {
    fd: OwnedFd,
}

impl UnixSeqpacketStream {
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
        if rc < 0 {
            return Err(DownError::last_os_error());
        }

        Ok(Self { fd })
    }

    /// Queries kernel-authenticated credentials captured when the `SOCK_SEQPACKET`
    /// connection was established (`SO_PEERCRED`).
    pub fn peer_credentials(&self) -> Result<PeerCredentials> {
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
        Ok(PeerCredentials {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    pub fn send(&self, data: &[u8]) -> Result<usize> {
        self.send_bounded(data, DEFAULT_MAX_MSG_BYTES)
    }

    pub fn send_bounded(&self, data: &[u8], max_bytes: usize) -> Result<usize> {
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
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(ffi::EINTR) {
                    continue;
                }
                return Err(DownError::Io(err));
            }
            return Ok(rc as usize);
        }
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<Option<usize>> {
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
                let err = std::io::Error::last_os_error();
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

pub struct UnixDgramSocket {
    fd: OwnedFd,
    bound_path: Option<PathBuf>,
}

impl UnixDgramSocket {
    pub fn unbound() -> Result<Self> {
        Ok(Self {
            fd: create_dgram_fd()?,
            bound_path: None,
        })
    }

    pub fn bind(path: &Path, enable_passcred: bool) -> Result<Self> {
        let (addr, addr_len) = encode_unix_addr(path)?;
        remove_stale_socket_if_present(path)?;

        let fd = create_dgram_fd()?;
        let rc = unsafe {
            ffi::bind(
                fd.as_raw_fd(),
                (&addr as *const ffi::SockAddrUn).cast::<ffi::c_void>(),
                addr_len,
            )
        };
        if rc < 0 {
            return Err(DownError::last_os_error());
        }

        let bound = Self {
            fd,
            bound_path: Some(path.to_path_buf()),
        };

        if enable_passcred {
            bound.enable_passcred()?;
        }

        Ok(bound)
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
                let err = std::io::Error::last_os_error();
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
        if buf.is_empty() {
            return Err(DownError::InvalidInput("receive buffer cannot be empty"));
        }

        let mut iov = ffi::Iovec {
            iov_base: buf.as_mut_ptr().cast::<ffi::c_void>(),
            iov_len: buf.len(),
        };
        let mut cmsg_space = ffi::CmsgUcredSpace::default();
        let mut msg = ffi::MsgHdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: cmsg_space.buf.as_mut_ptr().cast::<ffi::c_void>(),
            msg_controllen: cmsg_space.buf.len(),
            msg_flags: 0,
        };

        let n = loop {
            let rc = unsafe { ffi::recvmsg(self.fd.as_raw_fd(), &mut msg, ffi::MSG_DONTWAIT) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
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

        let creds = extract_scm_credentials(&cmsg_space.buf[..msg.msg_controllen]);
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

impl Drop for UnixDgramSocket {
    fn drop(&mut self) {
        if let Some(ref path) = self.bound_path {
            let _ = fs::remove_file(path);
        }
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

fn extract_scm_credentials(ctrl: &[u8]) -> Option<PeerCredentials> {
    let hdr_size = size_of::<ffi::CMsgHdr>();
    let data_offset = ffi::cmsg_align(hdr_size);
    let min_ucred_cmsg = ffi::cmsg_len(size_of::<ffi::UCred>());
    let mut offset = 0usize;

    while offset + hdr_size <= ctrl.len() {
        let hdr = unsafe { core::ptr::read_unaligned(ctrl.as_ptr().add(offset).cast::<ffi::CMsgHdr>()) };
        if hdr.cmsg_len < hdr_size || offset + hdr.cmsg_len > ctrl.len() {
            break;
        }
        if hdr.cmsg_level == ffi::SOL_SOCKET
            && hdr.cmsg_type == ffi::SCM_CREDENTIALS
            && hdr.cmsg_len >= min_ucred_cmsg
        {
            let ucred_ptr = unsafe { ctrl.as_ptr().add(offset + data_offset).cast::<ffi::UCred>() };
            let uc = unsafe { core::ptr::read_unaligned(ucred_ptr) };
            return Some(PeerCredentials {
                pid: uc.pid,
                uid: uc.uid,
                gid: uc.gid,
            });
        }
        let step = ffi::cmsg_align(hdr.cmsg_len);
        if step == 0 {
            break;
        }
        offset += step;
    }

    None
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
    let addr_len = (core::mem::offset_of!(ffi::SockAddrUn, sun_path) + bytes.len() + 1)
        as ffi::socklen_t;
    Ok((addr, addr_len))
}

fn remove_stale_socket_if_present(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                fs::remove_file(path)?;
                Ok(())
            } else {
                Err(DownError::InvalidInput(
                    "target socket path already exists and is not a socket",
                ))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(DownError::Io(err)),
    }
}

fn set_fd_nonblocking(fd: RawFd, nonblocking: bool) -> Result<()> {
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
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_sock_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("down-rt-{label}-{}-{nanos}.sock", std::process::id()))
    }

    #[test]
    fn seqpacket_transfers_bounded_messages_and_authenticates_so_peercred() {
        let path = test_sock_path("seq");
        let listener = UnixSeqpacketListener::bind(&path).unwrap();
        assert!(path.exists());

        let client = UnixSeqpacketStream::connect(&path).unwrap();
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

        // Verify empty non-blocking recv returns Ok(None) rather than blocking.
        assert_eq!(server_conn.recv(&mut buf).unwrap(), None);

        // Reject oversized send before touching syscall.
        let oversized = vec![b'A'; DEFAULT_MAX_MSG_BYTES + 1];
        assert!(matches!(
            client.send(&oversized),
            Err(DownError::LimitExceeded { .. })
        ));

        drop(listener);
        assert!(!path.exists(), "listener drop must unlink bound socket path");
    }

    #[test]
    fn dgram_verifies_scm_credentials_and_ignores_forged_payload() {
        let path = test_sock_path("dgram");
        let receiver = UnixDgramSocket::bind(&path, true).unwrap();
        let sender = UnixDgramSocket::unbound().unwrap();

        // Simulate untrusted application payload claiming pid=1 uid=0.
        let payload = b"pid=1 uid=0 msg=hello";
        assert_eq!(sender.send_to(payload, &path).unwrap(), payload.len());

        let mut buf = [0u8; 128];
        let (n, creds) = receiver
            .recv_authenticated(&mut buf)
            .unwrap()
            .expect("datagram available");
        assert_eq!(&buf[..n], payload);
        assert_eq!(creds.pid, std::process::id() as i32);
        assert_ne!(creds.pid, 1, "kernel SCM_CREDENTIALS must override forged payload");

        // Verify truncation returns LimitExceeded rather than silent drop.
        assert_eq!(sender.send_to(b"0123456789", &path).unwrap(), 10);
        let mut tiny = [0u8; 4];
        assert!(matches!(
            receiver.recv_authenticated(&mut tiny),
            Err(DownError::LimitExceeded { .. })
        ));

        drop(receiver);
        assert!(!path.exists(), "datagram receiver drop must unlink socket path");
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
    }
}
