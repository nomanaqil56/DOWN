//! Single-threaded `epoll` daemon loop and graceful shutdown handling for `down-logd`.

use std::io;
use std::path::Path;

use down_runtime::error::{DownError, Result};
use down_runtime::event::{
    Epoll, EpollEvent, EventMask, SignalFd, SignalMaskGuard, SignalSet, signals,
};
use down_runtime::ipc::{UnixDgramSocket, ensure_socket_parent_dir};
use down_runtime::notify::{NotifyState, send_notify};

use crate::config::LogdConfig;
use crate::protocol::{
    MAX_DATAGRAM_BYTES, MAX_FORMATTED_LINE_BYTES, current_timestamp, format_log_record,
    parse_log_datagram,
};
use crate::storage::LogWriter;

const TOKEN_SOCKET: u64 = 1;
const TOKEN_SIGNAL: u64 = 2;
const MAX_BATCH_PER_POLL: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DaemonStats {
    pub accepted: u64,
    pub rejected: u64,
    pub write_errors: u64,
    pub exit_signal: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoopAction {
    Continue,
    Stop(u32),
}

pub struct DownLogd {
    socket: UnixDgramSocket,
    writer: LogWriter,
    epoll: Epoll,
    signal_fd: SignalFd,
    _signal_guard: SignalMaskGuard,
    notify_socket: Option<std::path::PathBuf>,
    stats: DaemonStats,
    ready_notified: bool,
}

impl DownLogd {
    pub fn bind(config: &LogdConfig, notify_socket: Option<&Path>) -> Result<Self> {
        config.validate()?;
        ensure_socket_parent_dir(&config.socket_path)?;
        // Never unlinks an existing path before bind; existing paths fail cleanly with AddrInUse.
        let socket = UnixDgramSocket::bind(&config.socket_path, true)?;
        let writer = LogWriter::open_with_config(
            &config.log_file,
            config.log_file_mode,
            config.max_file_bytes,
            config.backup_count,
        )?;

        let mut sigset = SignalSet::empty()?;
        sigset.add(signals::SIGTERM)?;
        sigset.add(signals::SIGINT)?;
        let signal_guard = sigset.block()?;
        let signal_fd = SignalFd::new(&sigset)?;

        let epoll = Epoll::new()?;
        epoll.add(
            socket.as_fd(),
            TOKEN_SOCKET,
            EventMask::IN | EventMask::ERR | EventMask::HUP,
        )?;
        epoll.add(signal_fd.as_fd(), TOKEN_SIGNAL, EventMask::IN)?;

        Ok(Self {
            socket,
            writer,
            epoll,
            signal_fd,
            _signal_guard: signal_guard,
            notify_socket: notify_socket.map(Path::to_path_buf),
            stats: DaemonStats::default(),
            ready_notified: false,
        })
    }

    pub fn notify_ready_once(&mut self) -> Result<()> {
        if !self.ready_notified {
            let _ = send_notify(self.notify_socket.as_deref(), NotifyState::Ready);
            self.ready_notified = true;
        }
        Ok(())
    }

    /// Polls `epoll_wait` once with `timeout_ms`, returning `Ok(true)` to continue or `Ok(false)`
    /// once `SIGTERM` or `SIGINT` has requested shutdown.
    pub fn step(&mut self, timeout_ms: i32) -> Result<bool> {
        let mut events = [EpollEvent::default(); 8];
        match self.step_with_timeout(timeout_ms, &mut events)? {
            LoopAction::Continue => Ok(true),
            LoopAction::Stop(sig) => {
                self.stats.exit_signal = Some(sig);
                Ok(false)
            }
        }
    }

    /// Runs the main single-threaded `epoll_wait` loop until `SIGTERM` or `SIGINT` triggers shutdown.
    pub fn run(mut self) -> Result<DaemonStats> {
        self.notify_ready_once()?;

        let mut events = [EpollEvent::default(); 8];
        while matches!(
            self.step_with_timeout(-1, &mut events)?,
            LoopAction::Continue
        ) {}

        self.finish_shutdown()
    }

    fn finish_shutdown(mut self) -> Result<DaemonStats> {
        // Stop accepting new messages cleanly before flushing/syncing storage and signaling STOPPING=1.
        self.writer.flush()?;
        let _ = send_notify(self.notify_socket.as_deref(), NotifyState::Stopping);
        Ok(self.stats)
    }

    fn step_with_timeout(
        &mut self,
        timeout_ms: i32,
        events: &mut [EpollEvent],
    ) -> Result<LoopAction> {
        let count = self.epoll.wait(events, timeout_ms)?;

        // Check signal FD first so a concurrent signal halts message intake immediately.
        for ev in &events[..count] {
            if ev.token == TOKEN_SIGNAL
                && let Some(sig) = self.signal_fd.read_signal()?
            {
                self.stats.exit_signal = Some(sig.signo);
                return Ok(LoopAction::Stop(sig.signo));
            }
        }

        for ev in &events[..count] {
            if ev.token == TOKEN_SOCKET {
                self.drain_socket_batch()?;
            }
        }

        Ok(LoopAction::Continue)
    }

    fn drain_socket_batch(&mut self) -> Result<()> {
        let mut recv_buf = [0u8; MAX_DATAGRAM_BYTES];
        let mut line_buf = [0u8; MAX_FORMATTED_LINE_BYTES];

        for _ in 0..MAX_BATCH_PER_POLL {
            match self.socket.recv_authenticated(&mut recv_buf) {
                Ok(None) => break,
                Ok(Some((len, creds))) => {
                    let parsed = match parse_log_datagram(&recv_buf[..len]) {
                        Ok(rec) => rec,
                        Err(_) => {
                            self.stats.rejected += 1;
                            continue;
                        }
                    };
                    let formatted =
                        match format_log_record(&mut line_buf, current_timestamp(), &parsed, creds)
                        {
                            Ok(line) => line,
                            Err(_) => {
                                self.stats.rejected += 1;
                                continue;
                            }
                        };
                    if self.writer.write_record(formatted).is_err() {
                        self.stats.write_errors += 1;
                    } else {
                        self.stats.accepted += 1;
                    }
                }
                Err(
                    DownError::LimitExceeded { .. }
                    | DownError::InvalidInput(_)
                    | DownError::MissingCredential(_),
                ) => {
                    self.stats.rejected += 1;
                }
                Err(DownError::Io(ref e))
                    if matches!(
                        e.raw_os_error(),
                        Some(4 | 11) // EINTR | EAGAIN
                    ) || matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }

    pub fn stats(&self) -> DaemonStats {
        self.stats
    }

    pub fn writer(&self) -> &LogWriter {
        &self.writer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "down-logd-unit-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
        dir
    }

    #[test]
    fn missing_kernel_credentials_datagram_is_rejected_without_writing_log() {
        let dir = test_temp_dir("nocred");
        let sock_path = dir.join("log.sock");
        let log_path = dir.join("down.log");

        let socket = UnixDgramSocket::bind(&sock_path, false).unwrap();
        let writer = LogWriter::open(&log_path, 0o640, 4096).unwrap();
        let mut sigset = SignalSet::empty().unwrap();
        sigset.add(signals::SIGTERM).unwrap();
        let signal_guard = sigset.block().unwrap();
        let signal_fd = SignalFd::new(&sigset).unwrap();
        let epoll = Epoll::new().unwrap();
        epoll
            .add(socket.as_fd(), TOKEN_SOCKET, EventMask::IN)
            .unwrap();

        let mut daemon = DownLogd {
            socket,
            writer,
            epoll,
            signal_fd,
            _signal_guard: signal_guard,
            notify_socket: None,
            stats: DaemonStats::default(),
            ready_notified: false,
        };

        let sender = UnixDgramSocket::unbound().unwrap();
        sender.send_to(b"INFO\0svc\0no-creds", &sock_path).unwrap();
        assert!(daemon.step(1000).unwrap());
        assert_eq!(daemon.stats().accepted, 0);
        assert_eq!(daemon.stats().rejected, 1);
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "");

        drop(daemon);
        fs::remove_file(&sock_path).unwrap();
        fs::remove_file(&log_path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rotates_via_daemon_accounts_errors_and_survives_failed_rotation() {
        let dir = test_temp_dir("daemon-rot-fault");
        let sock_path = dir.join("log.sock");
        let log_path = dir.join("down.log");
        let cfg = LogdConfig {
            socket_path: sock_path.clone(),
            log_file: log_path.clone(),
            log_file_mode: 0o640,
            max_file_bytes: 256,
            ..LogdConfig::default()
        };

        let mut daemon = DownLogd::bind(&cfg, None).unwrap();
        let sender = UnixDgramSocket::unbound().unwrap();

        // 1) Normal append + rotation via daemon counts both as accepted.
        let pad = format!("INFO\0svc\0{}", "a".repeat(120));
        sender.send_to(pad.as_bytes(), &sock_path).unwrap();
        assert!(daemon.step(1000).unwrap());
        sender.send_to(pad.as_bytes(), &sock_path).unwrap();
        assert!(daemon.step(1000).unwrap());
        assert_eq!(daemon.stats().accepted, 2);
        assert_eq!(daemon.stats().write_errors, 0);
        assert_eq!(daemon.writer().rotations(), 1);

        // 2) Simulated active-creation failure during next rotation increments write_errors without crashing.
        daemon.writer.set_fault(Some(
            crate::storage::RotationFault::InterruptAfterRenameBeforeCreate(
                io::ErrorKind::PermissionDenied,
            ),
        ));
        sender.send_to(pad.as_bytes(), &sock_path).unwrap();
        assert!(daemon.step(1000).unwrap());
        assert_eq!(daemon.stats().accepted, 2);
        assert_eq!(daemon.stats().write_errors, 1);
        assert!(daemon.writer().backup_path().exists());

        // 3) Next valid write after transient failure clears recovers cleanly and accepts the record.
        sender
            .send_to(b"INFO\0svc\0recovered-ok", &sock_path)
            .unwrap();
        assert!(daemon.step(1000).unwrap());
        assert_eq!(daemon.stats().accepted, 3);
        assert_eq!(daemon.stats().write_errors, 1);
        assert!(
            fs::read_to_string(&log_path)
                .unwrap()
                .contains("recovered-ok")
        );

        // 4) Graceful flush/shutdown remains functional after rotation and fault recovery.
        daemon.writer.flush().unwrap();
        drop(daemon);
        fs::remove_dir_all(&dir).unwrap();
    }
}
