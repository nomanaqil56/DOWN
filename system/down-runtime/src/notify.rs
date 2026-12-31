//! Service lifecycle readiness and watchdog notifications (`NOTIFY_SOCKET`).

use std::env;
use std::os::fd::BorrowedFd;
use std::path::Path;

use crate::error::Result;
use crate::ipc::{PeerCredentials, UnixDgramSocket};

pub const NOTIFY_ENV_VAR: &str = "NOTIFY_SOCKET";
pub const DEFAULT_NOTIFY_SOCKET: &str = "/run/down/notify.sock";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyState {
    Ready,
    Stopping,
    Watchdog,
}

impl NotifyState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "READY=1",
            Self::Stopping => "STOPPING=1",
            Self::Watchdog => "WATCHDOG=1",
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let text = core::str::from_utf8(bytes).ok()?.trim();
        match text {
            "READY=1" => Some(Self::Ready),
            "STOPPING=1" => Some(Self::Stopping),
            "WATCHDOG=1" => Some(Self::Watchdog),
            _ => None,
        }
    }
}

/// Sends a lifecycle notification datagram.
///
/// Returns `Ok(false)` if `socket_path` is `None` and `NOTIFY_SOCKET` is unset/empty.
/// Returns `Ok(true)` if the datagram was delivered, or `Err` on socket/delivery failure.
pub fn send_notify(socket_path: Option<&Path>, state: NotifyState) -> Result<bool> {
    let env_path;
    let target = match socket_path {
        Some(p) => p,
        None => {
            let Some(val) = env::var_os(NOTIFY_ENV_VAR) else {
                return Ok(false);
            };
            if val.is_empty() {
                return Ok(false);
            }
            env_path = std::path::PathBuf::from(val);
            env_path.as_path()
        }
    };

    let sock = UnixDgramSocket::unbound()?;
    sock.send_to(state.as_str().as_bytes(), target)?;
    Ok(true)
}

pub fn notify_ready() -> Result<bool> {
    send_notify(None, NotifyState::Ready)
}

pub fn notify_stopping() -> Result<bool> {
    send_notify(None, NotifyState::Stopping)
}

pub fn notify_watchdog() -> Result<bool> {
    send_notify(None, NotifyState::Watchdog)
}

/// Parsed notification state, raw wire payload, and kernel sender credentials.
pub type ReceivedNotify = (Option<NotifyState>, Vec<u8>, PeerCredentials);

/// Supervisor-side authenticated receiver for `NOTIFY_SOCKET` (`SO_PASSCRED` + `SCM_CREDENTIALS`).
pub struct NotifyReceiver {
    socket: UnixDgramSocket,
}

impl NotifyReceiver {
    pub fn bind(path: &Path) -> Result<Self> {
        Ok(Self {
            socket: UnixDgramSocket::bind(path, true)?,
        })
    }

    pub fn bind_with_mode(path: &Path, mode: u32) -> Result<Self> {
        Ok(Self {
            socket: UnixDgramSocket::bind_with_mode(path, true, mode)?,
        })
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<Option<ReceivedNotify>> {
        let Some((n, creds)) = self.socket.recv_authenticated(buf)? else {
            return Ok(None);
        };
        let state = NotifyState::from_bytes(&buf[..n]);
        Ok(Some((state, buf[..n].to_vec(), creds)))
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_notify_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-rt-notify-{label}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn delivers_ready_stopping_watchdog_with_kernel_credentials() {
        let path = test_notify_path("ok");
        let receiver = NotifyReceiver::bind(&path).unwrap();

        for expected in [
            NotifyState::Ready,
            NotifyState::Watchdog,
            NotifyState::Stopping,
        ] {
            assert!(send_notify(Some(&path), expected).unwrap());
            let mut buf = [0u8; 128];
            let (parsed, raw, creds) = receiver
                .recv(&mut buf)
                .unwrap()
                .expect("notification should arrive");
            assert_eq!(parsed, Some(expected));
            assert_eq!(raw, expected.as_str().as_bytes());
            assert_eq!(creds.pid, std::process::id() as i32);
        }
        drop(receiver);
        assert!(fs::symlink_metadata(&path).is_ok());
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn handles_missing_socket_or_missing_env_safely() {
        let missing = test_notify_path("missing");
        let err = send_notify(Some(&missing), NotifyState::Ready).unwrap_err();
        assert!(matches!(err, crate::error::DownError::Io(_)));

        // When no NOTIFY_SOCKET is configured in env (check via explicit guard if unset).
        if env::var_os(NOTIFY_ENV_VAR).is_none() {
            assert!(!notify_ready().unwrap());
        }
    }
}
