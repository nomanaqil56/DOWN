//! Bounded `KEY=VALUE` configuration parsing and validation for `down-healthd`.

use std::env;
use std::io;
use std::path::{Path, PathBuf};

use down_runtime::config::{ConfigOptions, KeyValueConfig};
use down_runtime::error::{DownError, Result};
use down_runtime::ipc::MAX_UNIX_PATH_LEN;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/down/healthd.conf";
pub const CONFIG_PATH_ENV: &str = "DOWN_HEALTHD_CONFIG";
pub const DEFAULT_SOCKET_PATH: &str = "/run/down/healthd.sock";
pub const DEFAULT_SVCMGR_SOCKET: &str = "/run/down/svcmgr.sock";
pub const DEFAULT_LOG_SOCKET: &str = "/run/down/log.sock";
pub const MAX_CONFIG_BYTES: usize = 8 * 1024;
pub const MAX_MONITORED_SERVICES: usize = 16;
pub const MAX_SERVICE_ID_LEN: usize = 32;

pub const DEFAULT_SOCKET_MODE: u32 = 0o600;
pub const DEFAULT_SAMPLE_INTERVAL_MS: u64 = 10_000;
pub const DEFAULT_IPC_TIMEOUT_MS: u64 = 500;
pub const DEFAULT_CPU_WARN_PERCENT: u16 = 80;
pub const DEFAULT_CPU_CRIT_PERCENT: u16 = 95;
pub const DEFAULT_MEM_WARN_PERCENT: u16 = 80;
pub const DEFAULT_MEM_CRIT_PERCENT: u16 = 92;
pub const DEFAULT_SWAP_WARN_PERCENT: u16 = 70;
pub const DEFAULT_SWAP_CRIT_PERCENT: u16 = 90;
pub const DEFAULT_HYSTERESIS_PERCENT: u16 = 3;
pub const DEFAULT_DEGRADED_SAMPLES: u32 = 2;
pub const DEFAULT_CRITICAL_SAMPLES: u32 = 2;
pub const DEFAULT_RECOVERY_SAMPLES: u32 = 2;
pub const DEFAULT_IPC_FAIL_DEGRADED: u32 = 2;
pub const DEFAULT_IPC_FAIL_CRITICAL: u32 = 5;
pub const DEFAULT_LOG_REPEAT_COOLDOWN_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthdConfig {
    pub socket_path: PathBuf,
    pub socket_mode: u32,
    pub svcmgr_socket: PathBuf,
    pub log_socket: PathBuf,
    pub sample_interval_ms: u64,
    pub ipc_timeout_ms: u64,
    pub cpu_warn_percent: u16,
    pub cpu_crit_percent: u16,
    pub mem_warn_percent: u16,
    pub mem_crit_percent: u16,
    pub swap_warn_percent: u16,
    pub swap_crit_percent: u16,
    pub hysteresis_percent: u16,
    pub degraded_samples: u32,
    pub critical_samples: u32,
    pub recovery_samples: u32,
    pub ipc_failure_degraded_samples: u32,
    pub ipc_failure_critical_samples: u32,
    pub svcmgr_required: bool,
    pub logd_required: bool,
    pub log_repeat_cooldown_ms: u64,
    pub monitored_services: Vec<String>,
}

impl Default for HealthdConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            socket_mode: DEFAULT_SOCKET_MODE,
            svcmgr_socket: PathBuf::from(DEFAULT_SVCMGR_SOCKET),
            log_socket: PathBuf::from(DEFAULT_LOG_SOCKET),
            sample_interval_ms: DEFAULT_SAMPLE_INTERVAL_MS,
            ipc_timeout_ms: DEFAULT_IPC_TIMEOUT_MS,
            cpu_warn_percent: DEFAULT_CPU_WARN_PERCENT,
            cpu_crit_percent: DEFAULT_CPU_CRIT_PERCENT,
            mem_warn_percent: DEFAULT_MEM_WARN_PERCENT,
            mem_crit_percent: DEFAULT_MEM_CRIT_PERCENT,
            swap_warn_percent: DEFAULT_SWAP_WARN_PERCENT,
            swap_crit_percent: DEFAULT_SWAP_CRIT_PERCENT,
            hysteresis_percent: DEFAULT_HYSTERESIS_PERCENT,
            degraded_samples: DEFAULT_DEGRADED_SAMPLES,
            critical_samples: DEFAULT_CRITICAL_SAMPLES,
            recovery_samples: DEFAULT_RECOVERY_SAMPLES,
            ipc_failure_degraded_samples: DEFAULT_IPC_FAIL_DEGRADED,
            ipc_failure_critical_samples: DEFAULT_IPC_FAIL_CRITICAL,
            svcmgr_required: true,
            logd_required: true,
            log_repeat_cooldown_ms: DEFAULT_LOG_REPEAT_COOLDOWN_MS,
            monitored_services: vec!["down-logd".to_string()],
        }
    }
}

impl HealthdConfig {
    /// Loads `/etc/down/healthd.conf` (or override) with strict `O_NOFOLLOW` + `8 KiB` bound.
    ///
    /// If no override is supplied and the default file does not exist (`NotFound`), safe built-in
    /// defaults are returned. Explicit `--config` or `DOWN_HEALTHD_CONFIG` overrides require existence.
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
                "socket_path" => cfg.socket_path = validate_socket_path(key, value)?,
                "svcmgr_socket" => cfg.svcmgr_socket = validate_socket_path(key, value)?,
                "log_socket" => cfg.log_socket = validate_socket_path(key, value)?,
                "socket_mode" => cfg.socket_mode = parse_socket_mode(value)?,
                "sample_interval_ms" => {
                    cfg.sample_interval_ms = parse_u64_range(key, value, 100, 3_600_000)?;
                }
                "ipc_timeout_ms" => {
                    cfg.ipc_timeout_ms = parse_u64_range(key, value, 50, 30_000)?;
                }
                "cpu_warn_percent" => cfg.cpu_warn_percent = parse_u16_range(key, value, 1, 99)?,
                "cpu_crit_percent" => cfg.cpu_crit_percent = parse_u16_range(key, value, 2, 100)?,
                "mem_warn_percent" => cfg.mem_warn_percent = parse_u16_range(key, value, 1, 99)?,
                "mem_crit_percent" => cfg.mem_crit_percent = parse_u16_range(key, value, 2, 100)?,
                "swap_warn_percent" => cfg.swap_warn_percent = parse_u16_range(key, value, 1, 99)?,
                "swap_crit_percent" => cfg.swap_crit_percent = parse_u16_range(key, value, 2, 100)?,
                "hysteresis_percent" => {
                    cfg.hysteresis_percent = parse_u16_range(key, value, 0, 20)?;
                }
                "degraded_samples" => cfg.degraded_samples = parse_u32_range(key, value, 1, 100)?,
                "critical_samples" => cfg.critical_samples = parse_u32_range(key, value, 1, 100)?,
                "recovery_samples" => cfg.recovery_samples = parse_u32_range(key, value, 1, 100)?,
                "ipc_failure_degraded_samples" => {
                    cfg.ipc_failure_degraded_samples = parse_u32_range(key, value, 1, 100)?;
                }
                "ipc_failure_critical_samples" => {
                    cfg.ipc_failure_critical_samples = parse_u32_range(key, value, 1, 100)?;
                }
                "svcmgr_required" => cfg.svcmgr_required = parse_bool_key(kv, key)?,
                "logd_required" => cfg.logd_required = parse_bool_key(kv, key)?,
                "log_repeat_cooldown_ms" => {
                    cfg.log_repeat_cooldown_ms = parse_u64_range(key, value, 0, 86_400_000)?;
                }
                "monitored_services" => {
                    cfg.monitored_services = parse_monitored_services(value)?;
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

    pub fn validate(&self) -> Result<()> {
        if self.ipc_timeout_ms >= self.sample_interval_ms {
            return Err(DownError::Parse {
                source: "down-healthd configuration",
                detail: "ipc_timeout_ms must be strictly less than sample_interval_ms".to_string(),
            });
        }
        validate_threshold_pair(
            "cpu",
            self.cpu_warn_percent,
            self.cpu_crit_percent,
            self.hysteresis_percent,
        )?;
        validate_threshold_pair(
            "mem",
            self.mem_warn_percent,
            self.mem_crit_percent,
            self.hysteresis_percent,
        )?;
        validate_threshold_pair(
            "swap",
            self.swap_warn_percent,
            self.swap_crit_percent,
            self.hysteresis_percent,
        )?;
        if self.ipc_failure_degraded_samples > self.ipc_failure_critical_samples {
            return Err(DownError::Parse {
                source: "down-healthd configuration",
                detail: "ipc_failure_degraded_samples must be <= ipc_failure_critical_samples"
                    .to_string(),
            });
        }
        Ok(())
    }
}

fn validate_threshold_pair(name: &str, warn: u16, crit: u16, hysteresis: u16) -> Result<()> {
    if warn >= crit {
        return Err(DownError::Parse {
            source: "down-healthd configuration",
            detail: format!("{name}_warn_percent ({warn}) must be < {name}_crit_percent ({crit})"),
        });
    }
    if hysteresis >= warn {
        return Err(DownError::Parse {
            source: "down-healthd configuration",
            detail: format!(
                "hysteresis_percent ({hysteresis}) must be < {name}_warn_percent ({warn})"
            ),
        });
    }
    Ok(())
}

fn validate_socket_path(key: &str, raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(DownError::Parse {
            source: "down-healthd configuration",
            detail: format!("{key} must be a non-empty absolute path"),
        });
    }
    if raw.len() > MAX_UNIX_PATH_LEN {
        return Err(DownError::LimitExceeded {
            what: "Unix socket path",
            actual: raw.len(),
            limit: MAX_UNIX_PATH_LEN,
        });
    }
    Ok(PathBuf::from(raw))
}

fn parse_socket_mode(raw: &str) -> Result<u32> {
    let trimmed = raw.strip_prefix("0o").unwrap_or(raw);
    let mode = u32::from_str_radix(trimmed, 8).map_err(|_| DownError::Parse {
        source: "down-healthd configuration",
        detail: format!("socket_mode '{raw}' is not valid octal"),
    })?;
    if mode > 0o777 || (mode & 0o113) != 0 || (mode & 0o600) != 0o600 {
        return Err(DownError::Parse {
            source: "down-healthd configuration",
            detail: format!(
                "socket_mode '{raw}' must preserve owner rw (0600) with no execute or world-write bits"
            ),
        });
    }
    Ok(mode)
}

fn parse_u64_range(key: &str, raw: &str, min: u64, max: u64) -> Result<u64> {
    let val = raw.parse::<u64>().map_err(|_| DownError::Parse {
        source: "down-healthd configuration",
        detail: format!("invalid integer for '{key}': '{raw}'"),
    })?;
    if val < min || val > max {
        return Err(DownError::Parse {
            source: "down-healthd configuration",
            detail: format!("'{key}'={val} is outside allowed range {min}..={max}"),
        });
    }
    Ok(val)
}

fn parse_u32_range(key: &str, raw: &str, min: u32, max: u32) -> Result<u32> {
    let val = parse_u64_range(key, raw, u64::from(min), u64::from(max))?;
    Ok(val as u32)
}

fn parse_u16_range(key: &str, raw: &str, min: u16, max: u16) -> Result<u16> {
    let val = parse_u64_range(key, raw, u64::from(min), u64::from(max))?;
    Ok(val as u16)
}

fn parse_bool_key(kv: &KeyValueConfig, key: &str) -> Result<bool> {
    Ok(kv.get_bool(key)?.unwrap_or(false))
}

fn parse_monitored_services(raw: &str) -> Result<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut services = Vec::new();
    for part in trimmed.split(',') {
        let id = part.trim();
        if id.is_empty() || id.len() > MAX_SERVICE_ID_LEN {
            return Err(DownError::Parse {
                source: "down-healthd configuration",
                detail: format!("invalid service identifier '{id}' in monitored_services"),
            });
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(DownError::Parse {
                source: "down-healthd configuration",
                detail: format!("disallowed characters in monitored_services entry '{id}'"),
            });
        }
        if !services.iter().any(|existing: &String| existing == id) {
            services.push(id.to_string());
        }
    }
    if services.len() > MAX_MONITORED_SERVICES {
        return Err(DownError::LimitExceeded {
            what: "monitored_services entries",
            actual: services.len(),
            limit: MAX_MONITORED_SERVICES,
        });
    }
    Ok(services)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_conf(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-healthd-cfg-{label}-{}-{nanos}.conf",
            std::process::id()
        ))
    }

    #[test]
    fn parses_valid_config_defaults_and_rejects_bad_thresholds_or_keys() {
        let kv = KeyValueConfig::parse_str(
            "\
socket_path=/run/down/healthd.sock
socket_mode=0640
svcmgr_socket=/run/down/svcmgr.sock
log_socket=/run/down/log.sock
sample_interval_ms=5000
ipc_timeout_ms=250
cpu_warn_percent=75
cpu_crit_percent=90
mem_warn_percent=70
mem_crit_percent=88
swap_warn_percent=60
swap_crit_percent=85
hysteresis_percent=5
degraded_samples=3
critical_samples=2
recovery_samples=4
ipc_failure_degraded_samples=2
ipc_failure_critical_samples=4
svcmgr_required=true
logd_required=false
log_repeat_cooldown_ms=120000
monitored_services=down-logd, down-netd
",
        )
        .unwrap();
        let cfg = HealthdConfig::from_key_values(&kv).unwrap();
        assert_eq!(cfg.socket_mode, 0o640);
        assert_eq!(cfg.sample_interval_ms, 5000);
        assert_eq!(cfg.cpu_warn_percent, 75);
        assert_eq!(cfg.hysteresis_percent, 5);
        assert!(!cfg.logd_required);
        assert_eq!(cfg.monitored_services, vec!["down-logd", "down-netd"]);

        for invalid in [
            "unknown_key=1\n",
            "cpu_warn_percent=95\ncpu_crit_percent=90\n",
            "mem_warn_percent=10\nhysteresis_percent=10\n",
            "sample_interval_ms=500\nipc_timeout_ms=500\n",
            "socket_mode=0666\n",
            "ipc_failure_degraded_samples=6\nipc_failure_critical_samples=5\n",
            "monitored_services=bad/svc\n",
            "socket_path=relative.sock\n",
        ] {
            let parsed = KeyValueConfig::parse_str(invalid).unwrap();
            assert!(
                HealthdConfig::from_key_values(&parsed).is_err(),
                "invalid config should fail: {invalid}"
            );
        }

        let dup = "cpu_warn_percent=70\ncpu_warn_percent=75\n";
        assert!(matches!(
            KeyValueConfig::parse_str(dup),
            Err(DownError::Config { .. })
        ));
    }

    #[test]
    fn enforces_nofollow_size_bound_and_missing_override_rule() {
        let missing = temp_conf("missing");
        assert!(matches!(
            HealthdConfig::load(Some(&missing)),
            Err(DownError::Io(_))
        ));

        let real = temp_conf("real");
        let link = temp_conf("link");
        fs::write(&real, "sample_interval_ms=2000\n").unwrap();
        symlink(&real, &link).unwrap();
        assert!(matches!(
            HealthdConfig::load(Some(&link)),
            Err(DownError::Io(_))
        ));
        let loaded = HealthdConfig::load(Some(&real)).unwrap();
        assert_eq!(loaded.sample_interval_ms, 2000);

        fs::write(&real, "#".repeat(MAX_CONFIG_BYTES + 10)).unwrap();
        assert!(matches!(
            HealthdConfig::load(Some(&real)),
            Err(DownError::LimitExceeded { .. })
        ));

        fs::remove_file(&link).unwrap();
        fs::remove_file(&real).unwrap();
    }
}
