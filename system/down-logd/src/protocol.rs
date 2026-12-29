//! Bounded log datagram wire protocol parser and line formatter.
//!
//! Wire format over `AF_UNIX` `SOCK_DGRAM`:
//! ```text
//! <LEVEL>\0<SERVICE>\0<MESSAGE>
//! ```
//! Maximum datagram size: 576 bytes, maximum service name: 32 bytes,
//! maximum message text: 512 bytes. Sender PID, UID, and GID are never parsed
//! from the payload; they come exclusively from kernel `SCM_CREDENTIALS`.

use core::fmt;
use std::io::{self, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use down_runtime::error::{DownError, Result};
use down_runtime::ipc::PeerCredentials;

pub const MAX_DATAGRAM_BYTES: usize = 576;
pub const MAX_SERVICE_LEN: usize = 32;
pub const MAX_MESSAGE_BYTES: usize = 512;
pub const MAX_FORMATTED_LINE_BYTES: usize = 768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Emergency,
    Alert,
    Critical,
    Error,
    Warning,
    Notice,
    Info,
    Debug,
}

impl Severity {
    pub const ALL: [Self; 8] = [
        Self::Emergency,
        Self::Alert,
        Self::Critical,
        Self::Error,
        Self::Warning,
        Self::Notice,
        Self::Info,
        Self::Debug,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Emergency => "EMERGENCY",
            Self::Alert => "ALERT",
            Self::Critical => "CRITICAL",
            Self::Error => "ERROR",
            Self::Warning => "WARNING",
            Self::Notice => "NOTICE",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "EMERGENCY" => Ok(Self::Emergency),
            "ALERT" => Ok(Self::Alert),
            "CRITICAL" => Ok(Self::Critical),
            "ERROR" => Ok(Self::Error),
            "WARNING" => Ok(Self::Warning),
            "NOTICE" => Ok(Self::Notice),
            "INFO" => Ok(Self::Info),
            "DEBUG" => Ok(Self::Debug),
            _ => Err(DownError::InvalidInput("unsupported log severity level")),
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogDatagram<'a> {
    pub severity: Severity,
    pub service: &'a str,
    pub message: &'a str,
}

pub fn parse_log_datagram(raw: &[u8]) -> Result<LogDatagram<'_>> {
    if raw.is_empty() {
        return Err(DownError::InvalidInput("empty log datagram"));
    }
    if raw.len() > MAX_DATAGRAM_BYTES {
        return Err(DownError::LimitExceeded {
            what: "log datagram",
            actual: raw.len(),
            limit: MAX_DATAGRAM_BYTES,
        });
    }

    let text = core::str::from_utf8(raw)
        .map_err(|_| DownError::InvalidInput("log datagram contains invalid UTF-8"))?;

    let (level_str, rest) = text.split_once('\0').ok_or(DownError::InvalidInput(
        "missing service separator in log datagram",
    ))?;
    let (service, message) = rest.split_once('\0').ok_or(DownError::InvalidInput(
        "missing message separator in log datagram",
    ))?;

    if message.contains('\0') {
        return Err(DownError::InvalidInput(
            "unexpected NUL byte inside log message",
        ));
    }

    let severity = Severity::parse(level_str)?;
    validate_service_id(service)?;
    validate_message(message)?;

    Ok(LogDatagram {
        severity,
        service,
        message,
    })
}

fn validate_service_id(service: &str) -> Result<()> {
    if service.is_empty() {
        return Err(DownError::InvalidInput(
            "service identifier cannot be empty",
        ));
    }
    if service.len() > MAX_SERVICE_LEN {
        return Err(DownError::LimitExceeded {
            what: "service identifier",
            actual: service.len(),
            limit: MAX_SERVICE_LEN,
        });
    }
    if !service
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DownError::InvalidInput(
            "service identifier contains disallowed characters",
        ));
    }
    Ok(())
}

fn validate_message(message: &str) -> Result<()> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(DownError::LimitExceeded {
            what: "log message text",
            actual: message.len(),
            limit: MAX_MESSAGE_BYTES,
        });
    }
    if message.trim().is_empty() {
        return Err(DownError::InvalidInput("log message text cannot be empty"));
    }
    Ok(())
}

/// Formats one single-line authenticated log entry directly into caller-provided stack memory
/// without heap allocation. Control characters in message text are replaced with spaces so
/// datagrams cannot inject fake log lines or escape sequences.
pub fn format_log_record<'a>(
    buf: &'a mut [u8; MAX_FORMATTED_LINE_BYTES],
    timestamp: Duration,
    record: &LogDatagram<'_>,
    creds: PeerCredentials,
) -> Result<&'a [u8]> {
    let mut cursor = io::Cursor::new(&mut buf[..]);
    let secs = timestamp.as_secs();
    let millis = timestamp.subsec_millis();

    write!(
        cursor,
        "{secs}.{millis:03} {} [{} pid={} uid={} gid={}] ",
        record.severity.as_str(),
        record.service,
        creds.pid,
        creds.uid,
        creds.gid
    )?;

    for ch in record.message.chars() {
        if ch.is_control() {
            cursor.write_all(b" ")?;
        } else {
            let mut utf8 = [0u8; 4];
            let encoded = ch.encode_utf8(&mut utf8);
            cursor.write_all(encoded.as_bytes())?;
        }
    }
    cursor.write_all(b"\n")?;

    let len = cursor.position() as usize;
    Ok(&buf[..len])
}

pub fn current_timestamp() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_severity_levels_and_formats_authenticated_line() {
        let mut line_buf = [0u8; MAX_FORMATTED_LINE_BYTES];
        let creds = PeerCredentials {
            pid: 4242,
            uid: 1000,
            gid: 1000,
        };

        for sev in Severity::ALL {
            let payload = format!("{}\0down-healthd\0hello {}", sev.as_str(), sev.as_str());
            let parsed = parse_log_datagram(payload.as_bytes()).unwrap();
            assert_eq!(parsed.severity, sev);
            assert_eq!(parsed.service, "down-healthd");

            let formatted =
                format_log_record(&mut line_buf, Duration::from_millis(12_345), &parsed, creds)
                    .unwrap();
            let text = std::str::from_utf8(formatted).unwrap();
            assert_eq!(
                text,
                format!(
                    "12.345 {} [down-healthd pid=4242 uid=1000 gid=1000] hello {}\n",
                    sev.as_str(),
                    sev.as_str()
                )
            );
        }
    }

    #[test]
    fn rejects_invalid_severity_utf8_empty_oversized_and_malformed_fields() {
        assert!(matches!(
            parse_log_datagram(b""),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"WARN\0svc\0typo"),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"info\0svc\0lowercase"),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"INFO\0svc\0\xff\xfe"),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"INFO\0\0empty-service"),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"INFO\0bad space\0msg"),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"INFO\0svc\0"),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"INFO\0svc\0   \n\t "),
            Err(DownError::InvalidInput(_))
        ));
        assert!(matches!(
            parse_log_datagram(b"INFO\0svc\0a\0extra-nul"),
            Err(DownError::InvalidInput(_))
        ));

        let long_service = format!("INFO\0{}\0msg", "s".repeat(MAX_SERVICE_LEN + 1));
        assert!(matches!(
            parse_log_datagram(long_service.as_bytes()),
            Err(DownError::LimitExceeded { .. })
        ));

        let long_msg = format!("INFO\0svc\0{}", "m".repeat(MAX_MESSAGE_BYTES + 1));
        assert!(matches!(
            parse_log_datagram(long_msg.as_bytes()),
            Err(DownError::LimitExceeded { .. })
        ));

        let too_big_dgram = vec![b'a'; MAX_DATAGRAM_BYTES + 1];
        assert!(matches!(
            parse_log_datagram(&too_big_dgram),
            Err(DownError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn sanitizes_control_characters_to_prevent_line_forging() {
        let parsed = parse_log_datagram(b"NOTICE\0app\0line1\nINFO fake-line\r\x1b").unwrap();
        let mut line_buf = [0u8; MAX_FORMATTED_LINE_BYTES];
        let creds = PeerCredentials {
            pid: 77,
            uid: 0,
            gid: 0,
        };
        let formatted =
            format_log_record(&mut line_buf, Duration::from_secs(1), &parsed, creds).unwrap();
        let line = std::str::from_utf8(formatted).unwrap();
        assert_eq!(line.matches('\n').count(), 1);
        assert!(line.ends_with("line1 INFO fake-line  \n"));
    }
}
