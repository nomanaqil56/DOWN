//! Bounded, rate-limited nonblocking log client targeting `down-logd` (`/run/down/log.sock`).

use std::io::ErrorKind;
use std::io::Write;
use std::path::{Path, PathBuf};

use down_runtime::error::Result;
use down_runtime::ipc::UnixDgramSocket;

use crate::eval::{CONDITION_COUNT, CONDITION_NAMES, HealthState};

pub const LOG_MAX_DATAGRAM_BYTES: usize = 576;
pub const LOG_SERVICE_ID: &str = "down-healthd";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Critical,
    Error,
    Warning,
    Notice,
    Info,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::Error => "ERROR",
            Self::Warning => "WARNING",
            Self::Notice => "NOTICE",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogStats {
    pub sent: u64,
    pub dropped_unavailable: u64,
    pub dropped_saturated: u64,
    pub suppressed_duplicates: u64,
}

pub struct LogReporter {
    dgram: UnixDgramSocket,
    log_sock: PathBuf,
    cooldown_ms: u64,
    has_reported_eval: bool,
    prev_state: HealthState,
    prev_mask: u32,
    cond_last_logged_ms: [u64; CONDITION_COUNT],
    cond_ever_logged: [bool; CONDITION_COUNT],
    stats: LogStats,
}

impl LogReporter {
    pub fn new(log_sock: impl Into<PathBuf>, cooldown_ms: u64) -> Result<Self> {
        let dgram = UnixDgramSocket::unbound()?;
        dgram.set_nonblocking(true)?;
        Ok(Self {
            dgram,
            log_sock: log_sock.into(),
            cooldown_ms,
            has_reported_eval: false,
            prev_state: HealthState::Unknown,
            prev_mask: 0,
            cond_last_logged_ms: [0; CONDITION_COUNT],
            cond_ever_logged: [false; CONDITION_COUNT],
            stats: LogStats::default(),
        })
    }

    pub fn stats(&self) -> LogStats {
        self.stats
    }

    pub fn log_lifecycle(&mut self, level: LogLevel, msg: &str) {
        let _ = self.send_raw(level, msg);
    }

    /// Probes `/run/down/log.sock` actively bound without writing any log lines.
    pub fn probe_logd_reachable(&self) -> bool {
        UnixDgramSocket::probe_connect(&self.log_sock).is_ok()
    }

    /// Reports health state changes, individual condition onset/recovery, and cooldown-bounded
    /// ongoing condition reminders without flooding `down-logd` on every tick.
    pub fn report_evaluation(
        &mut self,
        now_ms: u64,
        state: HealthState,
        mask: u32,
        reasons: &str,
        summary_note: &str,
    ) {
        if !self.has_reported_eval {
            self.has_reported_eval = true;
            self.prev_state = state;
            self.prev_mask = mask;
            let level = match state {
                HealthState::Critical => LogLevel::Critical,
                HealthState::Degraded | HealthState::Unknown => LogLevel::Warning,
                HealthState::Healthy => LogLevel::Info,
            };
            let mut msg_buf = [0u8; 256];
            let msg = format_stack_msg(
                &mut msg_buf,
                format_args!(
                    "monitoring initialized: state={} reasons={} {}",
                    state.as_str(),
                    reasons,
                    summary_note
                ),
            );
            let _ = self.send_raw(level, msg);
            for (idx, flag) in (0..CONDITION_COUNT).map(|i| (i, (mask & (1u32 << i)) != 0)) {
                if flag {
                    self.cond_last_logged_ms[idx] = now_ms;
                    self.cond_ever_logged[idx] = true;
                }
            }
            return;
        }

        if state != self.prev_state {
            let level = match state {
                HealthState::Critical => LogLevel::Critical,
                HealthState::Degraded | HealthState::Unknown => LogLevel::Warning,
                HealthState::Healthy => LogLevel::Notice,
            };
            let mut msg_buf = [0u8; 256];
            let msg = format_stack_msg(
                &mut msg_buf,
                format_args!(
                    "health state {} -> {} reasons={} {}",
                    self.prev_state.as_str(),
                    state.as_str(),
                    reasons,
                    summary_note
                ),
            );
            let _ = self.send_raw(level, msg);
        }

        for idx in 0..CONDITION_COUNT {
            let bit = 1u32 << idx;
            let was_active = (self.prev_mask & bit) != 0;
            let is_active = (mask & bit) != 0;
            let cond_name = CONDITION_NAMES[idx];

            if !was_active && is_active {
                let level = if state == HealthState::Critical {
                    LogLevel::Critical
                } else {
                    LogLevel::Warning
                };
                let mut msg_buf = [0u8; 192];
                let msg = format_stack_msg(
                    &mut msg_buf,
                    format_args!("condition active: {cond_name} (state={})", state.as_str()),
                );
                let _ = self.send_raw(level, msg);
                self.cond_last_logged_ms[idx] = now_ms;
                self.cond_ever_logged[idx] = true;
            } else if was_active && !is_active {
                let mut msg_buf = [0u8; 192];
                let msg = format_stack_msg(
                    &mut msg_buf,
                    format_args!("condition cleared: {cond_name} (state={})", state.as_str()),
                );
                let _ = self.send_raw(LogLevel::Notice, msg);
                self.cond_ever_logged[idx] = false;
            } else if is_active && self.cooldown_ms > 0 {
                let elapsed = now_ms.saturating_sub(self.cond_last_logged_ms[idx]);
                if !self.cond_ever_logged[idx] || elapsed >= self.cooldown_ms {
                    let level = if state == HealthState::Critical {
                        LogLevel::Critical
                    } else {
                        LogLevel::Warning
                    };
                    let mut msg_buf = [0u8; 192];
                    let msg = format_stack_msg(
                        &mut msg_buf,
                        format_args!("condition persists: {cond_name} (state={})", state.as_str()),
                    );
                    let _ = self.send_raw(level, msg);
                    self.cond_last_logged_ms[idx] = now_ms;
                    self.cond_ever_logged[idx] = true;
                } else {
                    self.stats.suppressed_duplicates =
                        self.stats.suppressed_duplicates.saturating_add(1);
                }
            } else if is_active {
                self.stats.suppressed_duplicates =
                    self.stats.suppressed_duplicates.saturating_add(1);
            }
        }

        self.prev_state = state;
        self.prev_mask = mask;
    }

    pub fn socket_path(&self) -> &Path {
        &self.log_sock
    }

    fn send_raw(&mut self, level: LogLevel, message: &str) -> bool {
        let mut frame = [0u8; LOG_MAX_DATAGRAM_BYTES];
        let Some(len) = encode_stack_log_frame(level, message, &mut frame) else {
            return false;
        };
        match self
            .dgram
            .send_to_bounded(&frame[..len], &self.log_sock, LOG_MAX_DATAGRAM_BYTES)
        {
            Ok(_) => {
                self.stats.sent = self.stats.sent.saturating_add(1);
                true
            }
            Err(down_runtime::error::DownError::Io(err))
                if err.kind() == ErrorKind::WouldBlock || err.raw_os_error() == Some(105) =>
            {
                self.stats.dropped_saturated = self.stats.dropped_saturated.saturating_add(1);
                false
            }
            Err(_) => {
                self.stats.dropped_unavailable = self.stats.dropped_unavailable.saturating_add(1);
                false
            }
        }
    }
}

fn format_stack_msg<'a>(buf: &'a mut [u8], args: core::fmt::Arguments<'_>) -> &'a str {
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let _ = cursor.write_fmt(args);
    let len = (cursor.position() as usize).min(buf.len());
    core::str::from_utf8(&buf[..len]).unwrap_or("health event")
}

fn encode_stack_log_frame(
    level: LogLevel,
    message: &str,
    out: &mut [u8; LOG_MAX_DATAGRAM_BYTES],
) -> Option<usize> {
    let lvl = level.as_str().as_bytes();
    let svc = LOG_SERVICE_ID.as_bytes();
    let header_len = lvl.len() + 1 + svc.len() + 1;
    let max_msg_len = LOG_MAX_DATAGRAM_BYTES.saturating_sub(header_len).min(512);

    out[..lvl.len()].copy_from_slice(lvl);
    out[lvl.len()] = 0;
    let svc_start = lvl.len() + 1;
    out[svc_start..svc_start + svc.len()].copy_from_slice(svc);
    out[svc_start + svc.len()] = 0;

    let mut pos = header_len;
    let mut msg_written = 0usize;
    for ch in message.chars() {
        let ch = if ch == '\0' || ch == '\n' || ch == '\r' {
            ' '
        } else {
            ch
        };
        let mut utf8 = [0u8; 4];
        let enc = ch.encode_utf8(&mut utf8);
        if msg_written + enc.len() > max_msg_len {
            break;
        }
        out[pos..pos + enc.len()].copy_from_slice(enc.as_bytes());
        pos += enc.len();
        msg_written += enc.len();
    }
    if msg_written == 0 {
        return None;
    }
    Some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_sock(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-healthd-log-{label}-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn rate_limits_repeated_conditions_and_handles_missing_logd_safely() {
        let sock = temp_sock("rate");
        let missing = temp_sock("missing");

        // Unavailable socket never panics and counts drops safely
        let mut missing_rep = LogReporter::new(&missing, 60_000).unwrap();
        assert!(!missing_rep.probe_logd_reachable());
        missing_rep.report_evaluation(1000, HealthState::Degraded, 1 << 2, "mem_high", "m=81%");
        assert!(missing_rep.stats().dropped_unavailable >= 1);

        let rx = UnixDgramSocket::bind(&sock, true).unwrap();
        let mut rep = LogReporter::new(&sock, 10_000).unwrap();
        assert!(rep.probe_logd_reachable());

        // Initialization emits once
        rep.report_evaluation(1000, HealthState::Healthy, 0, "none", "ok");
        assert_eq!(rep.stats().sent, 1);

        // Transition Healthy -> Degraded emits state change + condition active (2 msgs)
        rep.report_evaluation(2000, HealthState::Degraded, 1 << 0, "cpu_high", "c=82%");
        assert_eq!(rep.stats().sent, 3);

        // Unchanged sample inside 10_000 ms cooldown suppresses duplicate warnings
        rep.report_evaluation(4000, HealthState::Degraded, 1 << 0, "cpu_high", "c=82%");
        rep.report_evaluation(6000, HealthState::Degraded, 1 << 0, "cpu_high", "c=83%");
        assert_eq!(rep.stats().sent, 3);
        assert_eq!(rep.stats().suppressed_duplicates, 2);

        // Past cooldown emits 1 reminder
        rep.report_evaluation(12_500, HealthState::Degraded, 1 << 0, "cpu_high", "c=83%");
        assert_eq!(rep.stats().sent, 4);

        // Recovery emits state transition + cleared condition
        rep.report_evaluation(15_000, HealthState::Healthy, 0, "none", "c=20%");
        assert_eq!(rep.stats().sent, 6);

        let mut buf = [0u8; 576];
        let (n, _) = rx.recv_authenticated(&mut buf).unwrap().unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("INFO\0down-healthd\0")
        );

        drop(rx);
        fs::remove_file(&sock).unwrap();
    }
}
