//! Authenticated `NOTIFY_SOCKET` receiver (`SCM_CREDENTIALS`) and bounded nonblocking `down-logd` forwarder.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use down_runtime::error::Result;
use down_runtime::ipc::{PeerCredentials, UnixDgramSocket};
use down_runtime::notify::{NotifyReceiver, NotifyState};

use crate::sys;

pub const LOG_MAX_DATAGRAM_BYTES: usize = 576;
pub const LOG_MAX_SERVICE_BYTES: usize = 32;
pub const LOG_MAX_MESSAGE_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Emergency,
    Alert,
    Critical,
    Error,
    Warning,
    Notice,
    Info,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Emergency => "EMERGENCY",
            Self::Alert => "ALERT",
            Self::Critical => "CRITICAL",
            Self::Error => "ERROR",
            Self::Warning => "WARNING",
            Self::Notice => "NOTICE",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendLogOutcome {
    Sent,
    DroppedUnavailable,
    DroppedSaturated,
}

/// Nonblocking bounded datagram client speaking `down-logd`'s `<LEVEL>\0<SERVICE>\0<MESSAGE>` protocol.
pub struct LogForwarder {
    dgram: UnixDgramSocket,
    log_sock: PathBuf,
}

impl LogForwarder {
    pub fn new(log_sock: impl Into<PathBuf>) -> Result<Self> {
        let dgram = UnixDgramSocket::unbound()?;
        dgram.set_nonblocking(true)?;
        Ok(Self {
            dgram,
            log_sock: log_sock.into(),
        })
    }

    pub fn try_send(&self, level: LogLevel, service_id: &str, message: &str) -> SendLogOutcome {
        let mut frame = [0u8; LOG_MAX_DATAGRAM_BYTES];
        let Some(len) = encode_log_frame(level, service_id, message, &mut frame) else {
            return SendLogOutcome::DroppedUnavailable;
        };
        match self
            .dgram
            .send_to_bounded(&frame[..len], &self.log_sock, LOG_MAX_DATAGRAM_BYTES)
        {
            Ok(_) => SendLogOutcome::Sent,
            Err(down_runtime::error::DownError::Io(err)) => match err.kind() {
                ErrorKind::WouldBlock => SendLogOutcome::DroppedSaturated,
                ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
                    SendLogOutcome::DroppedUnavailable
                }
                _ => {
                    // ENOBUFS (105) is a kernel dgram queue saturation condition on AF_UNIX.
                    if err.raw_os_error() == Some(105) {
                        SendLogOutcome::DroppedSaturated
                    } else {
                        SendLogOutcome::DroppedUnavailable
                    }
                }
            },
            Err(_) => SendLogOutcome::DroppedUnavailable,
        }
    }

    pub fn log_manager(&self, level: LogLevel, msg: &str, echo_stderr: bool) -> SendLogOutcome {
        let out = self.try_send(level, "down-svcmgr", msg);
        if echo_stderr || out != SendLogOutcome::Sent {
            eprintln!("down-svcmgr [{}]: {msg}", level.as_str());
        }
        out
    }
}

/// Encodes `<LEVEL>\0<SERVICE>\0<MESSAGE>` safely within `576` bytes without panics or mid-UTF8 cuts.
pub fn encode_log_frame(
    level: LogLevel,
    service_id: &str,
    message: &str,
    out: &mut [u8; LOG_MAX_DATAGRAM_BYTES],
) -> Option<usize> {
    if service_id.is_empty() || service_id.len() > LOG_MAX_SERVICE_BYTES {
        return None;
    }
    let lvl = level.as_str().as_bytes();
    let svc = service_id.as_bytes();
    let sanitized_msg = truncate_utf8_and_strip_nuls(message, LOG_MAX_MESSAGE_BYTES);

    let total = lvl.len() + 1 + svc.len() + 1 + sanitized_msg.len();
    if total > LOG_MAX_DATAGRAM_BYTES {
        return None;
    }
    let mut pos = 0;
    out[pos..pos + lvl.len()].copy_from_slice(lvl);
    pos += lvl.len();
    out[pos] = 0;
    pos += 1;
    out[pos..pos + svc.len()].copy_from_slice(svc);
    pos += svc.len();
    out[pos] = 0;
    pos += 1;
    out[pos..pos + sanitized_msg.len()].copy_from_slice(sanitized_msg.as_bytes());
    pos += sanitized_msg.len();
    Some(pos)
}

fn truncate_utf8_and_strip_nuls(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    for ch in input.chars() {
        let ch = if ch == '\0' || ch == '\n' || ch == '\r' {
            ' '
        } else {
            ch
        };
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

/// Binds `/run/down/notify.sock` safely with mode `0666` so unprivileged services can notify.
pub fn bind_notify_receiver(path: &Path) -> Result<NotifyReceiver> {
    sys::with_umask(0o111, || NotifyReceiver::bind(path))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedNotify {
    pub state: NotifyState,
    pub creds: PeerCredentials,
}

#[cfg(test)]
mod tests {
    use super::*;
    use down_runtime::ipc::UnixDgramSocket;
    use down_runtime::notify::send_notify;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_sock(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-svcmgr-notify-{name}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn encodes_valid_log_frames_and_clamps_utf8_cleanly() {
        let mut buf = [0u8; LOG_MAX_DATAGRAM_BYTES];
        let huge = "ä".repeat(300); // 600 bytes UTF-8
        let len = encode_log_frame(LogLevel::Warning, "svc-utf8", &huge, &mut buf).unwrap();
        assert!(len <= LOG_MAX_DATAGRAM_BYTES);
        let text = std::str::from_utf8(&buf[..len]).unwrap();
        let parts: Vec<&str> = text.split('\0').collect();
        assert_eq!(parts[0], "WARNING");
        assert_eq!(parts[1], "svc-utf8");
        assert!(parts[2].len() <= LOG_MAX_MESSAGE_BYTES);
        assert_eq!(parts[2].len() % 2, 0);
    }

    #[test]
    fn binds_notify_socket_world_writable_and_handles_log_drop_without_blocking() {
        let notify_path = temp_sock("notify");
        let missing_log = temp_sock("missing-log");
        let rec = bind_notify_receiver(&notify_path).unwrap();
        let mode = fs::metadata(&notify_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);

        assert!(send_notify(Some(&notify_path), NotifyState::Ready).unwrap());
        let mut nbuf = [0u8; 256];
        let (state, _, creds) = rec.recv(&mut nbuf).unwrap().unwrap();
        assert_eq!(state, Some(NotifyState::Ready));
        assert_eq!(creds.pid, std::process::id() as i32);

        let fwd = LogForwarder::new(&missing_log).unwrap();
        assert_eq!(
            fwd.try_send(LogLevel::Info, "down-svcmgr", "hello"),
            SendLogOutcome::DroppedUnavailable
        );

        let _ = UnixDgramSocket::unbound();
        let _ = fs::remove_file(&notify_path);
    }
}
