//! Configuration loading and validation for `down-logd`.

use std::env;
use std::io;
use std::path::{Path, PathBuf};

use down_runtime::config::KeyValueConfig;
use down_runtime::error::{DownError, Result};
use down_runtime::ipc::MAX_UNIX_PATH_LEN;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/down/logd.conf";
pub const CONFIG_PATH_ENV: &str = "DOWN_LOGD_CONFIG";
pub const DEFAULT_SOCKET_PATH: &str = "/run/down/log.sock";
pub const DEFAULT_LOG_FILE: &str = "/var/log/down.log";
pub const DEFAULT_LOG_FILE_MODE: u32 = 0o640;
pub const DEFAULT_MAX_FILE_BYTES: usize = 512 * 1024;
pub const MIN_MAX_FILE_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogdConfig {
    pub socket_path: PathBuf,
    pub log_file: PathBuf,
    pub log_file_mode: u32,
    pub max_file_bytes: usize,
}

impl Default for LogdConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            log_file: PathBuf::from(DEFAULT_LOG_FILE),
            log_file_mode: DEFAULT_LOG_FILE_MODE,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

impl LogdConfig {
    /// Loads configuration from an optional explicit path, falling back to `DOWN_LOGD_CONFIG`
    /// or `DEFAULT_CONFIG_PATH`. When no explicit override is supplied and the default file does
    /// not exist, safe built-in defaults are returned.
    pub fn load(explicit_path: Option<&Path>) -> Result<Self> {
        let env_path = env::var_os(CONFIG_PATH_ENV).filter(|v| !v.is_empty());
        let (path, required) = match (explicit_path, env_path.as_deref()) {
            (Some(p), _) => (p.to_path_buf(), true),
            (None, Some(e)) => (PathBuf::from(e), true),
            (None, None) => (PathBuf::from(DEFAULT_CONFIG_PATH), false),
        };

        match KeyValueConfig::parse_file(&path) {
            Ok(kv) => Self::from_key_values(&kv),
            Err(DownError::Io(ref err)) if !required && err.kind() == io::ErrorKind::NotFound => {
                Ok(Self::default())
            }
            Err(err) => Err(err),
        }
    }

    pub fn from_key_values(kv: &KeyValueConfig) -> Result<Self> {
        let mut cfg = Self::default();

        for (key, value) in kv.iter() {
            match key {
                "socket_path" => {
                    validate_socket_path(value)?;
                    cfg.socket_path = PathBuf::from(value);
                }
                "log_file" => {
                    if value.is_empty() {
                        return Err(DownError::Config {
                            line: 1,
                            message: "log_file cannot be empty".to_string(),
                        });
                    }
                    cfg.log_file = PathBuf::from(value);
                }
                "log_file_mode" => {
                    cfg.log_file_mode = parse_restrictive_mode(value)?;
                }
                "max_file_bytes" => {
                    let parsed = value.parse::<usize>().map_err(|_| DownError::Parse {
                        source: "down-logd configuration",
                        detail: format!("invalid max_file_bytes '{value}'"),
                    })?;
                    if parsed < MIN_MAX_FILE_BYTES {
                        return Err(DownError::Parse {
                            source: "down-logd configuration",
                            detail: format!(
                                "max_file_bytes must be at least {MIN_MAX_FILE_BYTES} bytes"
                            ),
                        });
                    }
                    cfg.max_file_bytes = parsed;
                }
                other => {
                    return Err(DownError::Config {
                        line: 1,
                        message: format!("unknown configuration key '{other}'"),
                    });
                }
            }
        }

        Ok(cfg)
    }
}

fn validate_socket_path(raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(DownError::InvalidInput("socket_path cannot be empty"));
    }
    if raw.len() > MAX_UNIX_PATH_LEN {
        return Err(DownError::LimitExceeded {
            what: "Unix socket path",
            actual: raw.len(),
            limit: MAX_UNIX_PATH_LEN,
        });
    }
    Ok(())
}

fn parse_restrictive_mode(raw: &str) -> Result<u32> {
    let trimmed = raw.strip_prefix("0o").unwrap_or(raw);
    let mode = u32::from_str_radix(trimmed, 8).map_err(|_| DownError::Parse {
        source: "down-logd configuration",
        detail: format!("log_file_mode '{raw}' is not a valid octal permission"),
    })?;
    if mode > 0o777 || (mode & 0o117) != 0 {
        return Err(DownError::Parse {
            source: "down-logd configuration",
            detail: format!(
                "log_file_mode '{raw}' must be restrictive (no execute bits or world permissions)"
            ),
        });
    }
    Ok(mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_conf_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-logd-cfg-{label}-{}-{nanos}.conf",
            std::process::id()
        ))
    }

    #[test]
    fn parses_valid_and_default_config_and_rejects_bad_keys_or_modes() {
        let kv = KeyValueConfig::parse_str(
            "\
socket_path=/tmp/test-log.sock
log_file=/tmp/test-down.log
log_file_mode=0600
max_file_bytes=4096
",
        )
        .unwrap();
        let cfg = LogdConfig::from_key_values(&kv).unwrap();
        assert_eq!(cfg.socket_path, Path::new("/tmp/test-log.sock"));
        assert_eq!(cfg.log_file, Path::new("/tmp/test-down.log"));
        assert_eq!(cfg.log_file_mode, 0o600);
        assert_eq!(cfg.max_file_bytes, 4096);

        let unknown = KeyValueConfig::parse_str("bogus=1\n").unwrap();
        assert!(matches!(
            LogdConfig::from_key_values(&unknown),
            Err(DownError::Config { .. })
        ));

        let insecure_mode = KeyValueConfig::parse_str("log_file_mode=0644\n").unwrap();
        assert!(matches!(
            LogdConfig::from_key_values(&insecure_mode),
            Err(DownError::Parse { .. })
        ));

        let path = temp_conf_path("load");
        fs::write(&path, "log_file_mode=0640\n").unwrap();
        let loaded = LogdConfig::load(Some(&path)).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(loaded.socket_path, Path::new(DEFAULT_SOCKET_PATH));
        assert_eq!(loaded.log_file_mode, 0o640);

        let missing = temp_conf_path("missing");
        assert!(matches!(
            LogdConfig::load(Some(&missing)),
            Err(DownError::Io(_))
        ));
    }
}
