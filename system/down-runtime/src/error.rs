//! Lightweight error definitions for DOWN OS userspace services.

use std::error::Error;
use std::fmt;
use std::io;

pub type Result<T> = std::result::Result<T, DownError>;

#[derive(Debug)]
pub enum DownError {
    Io(io::Error),
    Config {
        line: usize,
        message: String,
    },
    LimitExceeded {
        what: &'static str,
        actual: usize,
        limit: usize,
    },
    InvalidInput(&'static str),
    MissingCredential(&'static str),
    Parse {
        source: &'static str,
        detail: String,
    },
}

impl DownError {
    pub(crate) fn last_os_error() -> Self {
        Self::Io(io::Error::last_os_error())
    }
}

impl fmt::Display for DownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Config { line, message } => {
                write!(f, "configuration error at line {line}: {message}")
            }
            Self::LimitExceeded {
                what,
                actual,
                limit,
            } => write!(
                f,
                "{what} exceeds limit: got {actual} bytes, maximum is {limit} bytes"
            ),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::MissingCredential(msg) => write!(f, "missing kernel credential: {msg}"),
            Self::Parse { source, detail } => {
                write!(f, "failed to parse {source}: {detail}")
            }
        }
    }
}

impl Error for DownError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for DownError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_from_io_error_and_preserves_source() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "missing file");
        let down_err = DownError::from(io_err);
        assert!(matches!(down_err, DownError::Io(_)));
        assert!(down_err.source().is_some());
        assert!(down_err.to_string().contains("missing file"));
    }

    #[test]
    fn formats_config_and_limit_errors_clearly() {
        let cfg_err = DownError::Config {
            line: 7,
            message: "duplicate key 'name'".to_string(),
        };
        assert_eq!(
            cfg_err.to_string(),
            "configuration error at line 7: duplicate key 'name'"
        );
        assert!(cfg_err.source().is_none());

        let lim_err = DownError::LimitExceeded {
            what: "configuration file",
            actual: 70_000,
            limit: 65_536,
        };
        assert!(lim_err.to_string().contains("65536 bytes"));
    }
}
