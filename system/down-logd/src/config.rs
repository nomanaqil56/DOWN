//! Configuration loading and validation for `down-logd`.

use std::env;
use std::io;
use std::path::{Path, PathBuf};

use down_runtime::config::{ConfigOptions, KeyValueConfig};
use down_runtime::error::{DownError, Result};
use down_runtime::ipc::MAX_UNIX_PATH_LEN;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/down/logd.conf";
pub const CONFIG_PATH_ENV: &str = "DOWN_LOGD_CONFIG";
pub const DEFAULT_SOCKET_PATH: &str = "/run/down/log.sock";
pub const DEFAULT_LOG_FILE: &str = "/var/log/down.log";
pub const DEFAULT_LOG_FILE_MODE: u32 = 0o640;
pub const DEFAULT_MAX_FILE_BYTES: usize = 256 * 1024;
pub const DEFAULT_BACKUP_COUNT: usize = 1;
pub const SUPPORTED_BACKUP_COUNT: usize = 1;
pub const MIN_MAX_FILE_BYTES: usize = 256;
pub const MAX_CONFIG_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogdConfig {
    pub socket_path: PathBuf,
    pub log_file: PathBuf,
    pub log_file_mode: u32,
    pub max_file_bytes: usize,
    pub backup_count: usize,
}

impl Default for LogdConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            log_file: PathBuf::from(DEFAULT_LOG_FILE),
            log_file_mode: DEFAULT_LOG_FILE_MODE,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            backup_count: DEFAULT_BACKUP_COUNT,
        }
    }
}

impl LogdConfig {
    pub fn backup_file(&self) -> PathBuf {
        crate::storage::backup_path_for(&self.log_file)
    }

    pub fn max_combined_bytes(&self) -> usize {
        self.max_file_bytes.saturating_mul(2)
    }

    pub fn validate(&self) -> Result<()> {
        validate_socket_path(
            self.socket_path
                .to_str()
                .ok_or(DownError::InvalidInput("socket_path must be valid UTF-8"))?,
        )?;
        validate_log_file_path(
            self.log_file
                .to_str()
                .ok_or(DownError::InvalidInput("log_file must be valid UTF-8"))?,
        )?;
        validate_restrictive_mode(self.log_file_mode, "configured")?;
        validate_max_file_bytes(self.max_file_bytes)?;
        validate_backup_count(self.backup_count)?;
        Ok(())
    }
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

        let opts = ConfigOptions {
            allow_duplicates: false,
            max_bytes: MAX_CONFIG_BYTES,
        };
        match KeyValueConfig::parse_file_nofollow(&path, opts) {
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
                    validate_log_file_path(value)?;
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
                    validate_max_file_bytes(parsed)?;
                    cfg.max_file_bytes = parsed;
                }
                "backup_count" => {
                    let parsed = value.parse::<usize>().map_err(|_| DownError::Parse {
                        source: "down-logd configuration",
                        detail: format!("invalid backup_count '{value}'"),
                    })?;
                    validate_backup_count(parsed)?;
                    cfg.backup_count = parsed;
                }
                other => {
                    return Err(DownError::Config {
                        line: 1,
                        message: format!("unknown configuration key '{other}'"),
                    });
                }
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

fn validate_log_file_path(raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(DownError::Config {
            line: 1,
            message: "log_file cannot be empty".to_string(),
        });
    }
    if raw.ends_with('/') {
        return Err(DownError::Config {
            line: 1,
            message: "log_file cannot end with '/'".to_string(),
        });
    }
    let path = Path::new(raw);
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(DownError::Config {
            line: 1,
            message: "log_file must include a valid file name".to_string(),
        });
    };
    if matches!(name, "." | "..") {
        return Err(DownError::Config {
            line: 1,
            message: "log_file must name a regular file".to_string(),
        });
    }
    Ok(())
}

fn validate_max_file_bytes(bytes: usize) -> Result<()> {
    if bytes < MIN_MAX_FILE_BYTES {
        return Err(DownError::Parse {
            source: "down-logd configuration",
            detail: format!("max_file_bytes must be at least {MIN_MAX_FILE_BYTES} bytes"),
        });
    }
    if bytes.checked_mul(2).is_none() {
        return Err(DownError::Parse {
            source: "down-logd configuration",
            detail: "max_file_bytes overflows combined two-file storage bound".to_string(),
        });
    }
    Ok(())
}

fn validate_backup_count(count: usize) -> Result<()> {
    if count != SUPPORTED_BACKUP_COUNT {
        return Err(DownError::Parse {
            source: "down-logd configuration",
            detail: format!(
                "unsupported backup_count '{count}'; only backup_count={SUPPORTED_BACKUP_COUNT} is supported"
            ),
        });
    }
    Ok(())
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
    validate_restrictive_mode(mode, raw)?;
    Ok(mode)
}

fn validate_restrictive_mode(mode: u32, raw: &str) -> Result<()> {
    if mode > 0o777 || (mode & 0o117) != 0 || (mode & 0o600) != 0o600 {
        return Err(DownError::Parse {
            source: "down-logd configuration",
            detail: format!(
                "log_file_mode '{raw}' must allow owner rw (0600) with no execute bits or world permissions"
            ),
        });
    }
    Ok(())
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
        let def = LogdConfig::default();
        assert_eq!(def.max_file_bytes, 262_144);
        assert_eq!(def.backup_count, 1);
        assert_eq!(def.max_combined_bytes(), 524_288);
        assert_eq!(def.backup_file(), Path::new("/var/log/down.log.1"));

        let kv = KeyValueConfig::parse_str(
            "\
socket_path=/tmp/test-log.sock
log_file=/tmp/test-down.log
log_file_mode=0600
max_file_bytes=4096
backup_count=1
",
        )
        .unwrap();
        let cfg = LogdConfig::from_key_values(&kv).unwrap();
        assert_eq!(cfg.socket_path, Path::new("/tmp/test-log.sock"));
        assert_eq!(cfg.log_file, Path::new("/tmp/test-down.log"));
        assert_eq!(cfg.log_file_mode, 0o600);
        assert_eq!(cfg.max_file_bytes, 4096);
        assert_eq!(cfg.backup_count, 1);
        assert_eq!(cfg.backup_file(), Path::new("/tmp/test-down.log.1"));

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

        for bad_cfg in [
            "backup_count=0\n",
            "backup_count=2\n",
            "backup_count=many\n",
            "max_file_bytes=255\n",
            "log_file=/var/log/\n",
            "log_file_mode=0400\n",
        ] {
            let parsed = KeyValueConfig::parse_str(bad_cfg).unwrap();
            assert!(
                LogdConfig::from_key_values(&parsed).is_err(),
                "expected config rejection for {bad_cfg:?}"
            );
        }

        let path = temp_conf_path("load");
        fs::write(&path, "log_file_mode=0640\n").unwrap();
        let loaded = LogdConfig::load(Some(&path)).unwrap();
        fs::remove_file(&path).unwrap();
        assert_eq!(loaded.socket_path, Path::new(DEFAULT_SOCKET_PATH));
        assert_eq!(loaded.log_file_mode, 0o640);
        assert_eq!(loaded.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
        assert_eq!(loaded.backup_count, DEFAULT_BACKUP_COUNT);

        let missing = temp_conf_path("missing");
        assert!(matches!(
            LogdConfig::load(Some(&missing)),
            Err(DownError::Io(_))
        ));

        let real = temp_conf_path("real-sym");
        let link = temp_conf_path("link-sym");
        fs::write(&real, "log_file_mode=0600\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            LogdConfig::load(Some(&link)),
            Err(DownError::Io(_))
        ));
        fs::remove_file(&link).unwrap();
        fs::write(&real, "#".repeat(MAX_CONFIG_BYTES + 8)).unwrap();
        assert!(matches!(
            LogdConfig::load(Some(&real)),
            Err(DownError::LimitExceeded { .. })
        ));
        fs::remove_file(&real).unwrap();
    }
}
