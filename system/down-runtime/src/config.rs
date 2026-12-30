//! Minimal bounded `KEY=VALUE` configuration parser for DOWN OS services.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::error::{DownError, Result};

pub const DEFAULT_MAX_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigOptions {
    pub allow_duplicates: bool,
    pub max_bytes: usize,
}

impl Default for ConfigOptions {
    fn default() -> Self {
        Self {
            allow_duplicates: false,
            max_bytes: DEFAULT_MAX_CONFIG_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyValueConfig {
    entries: Vec<(String, String)>,
}

impl KeyValueConfig {
    pub fn parse_str(input: &str) -> Result<Self> {
        Self::parse_str_with_options(input, ConfigOptions::default())
    }

    pub fn parse_str_with_options(input: &str, options: ConfigOptions) -> Result<Self> {
        if input.len() > options.max_bytes {
            return Err(DownError::LimitExceeded {
                what: "configuration input",
                actual: input.len(),
                limit: options.max_bytes,
            });
        }
        if input.as_bytes().contains(&0) {
            return Err(DownError::Config {
                line: 1,
                message: "NUL byte is not allowed in configuration".to_string(),
            });
        }

        let mut entries: Vec<(String, String)> = Vec::new();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_num = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                return Err(DownError::Config {
                    line: line_num,
                    message: "expected KEY=VALUE syntax".to_string(),
                });
            };

            let key = raw_key.trim();
            validate_key(key, line_num)?;

            let value = parse_value(raw_val.trim(), line_num)?;

            if let Some((_, existing_val)) = entries.iter_mut().find(|(k, _)| k == key) {
                if !options.allow_duplicates {
                    return Err(DownError::Config {
                        line: line_num,
                        message: format!("duplicate key '{key}'"),
                    });
                }
                *existing_val = value;
            } else {
                entries.push((key.to_string(), value));
            }
        }

        Ok(Self { entries })
    }

    pub fn parse_file(path: &Path) -> Result<Self> {
        Self::parse_file_with_options(path, ConfigOptions::default())
    }

    pub fn parse_file_with_options(path: &Path, options: ConfigOptions) -> Result<Self> {
        let file = File::open(path)?;
        Self::parse_open_file(file, options)
    }

    pub fn parse_file_nofollow(path: &Path, options: ConfigOptions) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(crate::ffi::O_NOFOLLOW | crate::ffi::O_CLOEXEC | crate::ffi::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(DownError::InvalidInput(
                "configuration path is not a regular file",
            ));
        }
        Self::parse_open_file(file, options)
    }

    fn parse_open_file(file: File, options: ConfigOptions) -> Result<Self> {
        let meta = file.metadata()?;
        if meta.len() > options.max_bytes as u64 {
            return Err(DownError::LimitExceeded {
                what: "configuration file",
                actual: meta.len().min(usize::MAX as u64) as usize,
                limit: options.max_bytes,
            });
        }

        let limit_plus_one = (options.max_bytes as u64).saturating_add(1);
        let mut buf = Vec::with_capacity(meta.len().min(options.max_bytes as u64) as usize);
        file.take(limit_plus_one).read_to_end(&mut buf)?;
        if buf.len() > options.max_bytes {
            return Err(DownError::LimitExceeded {
                what: "configuration file",
                actual: buf.len(),
                limit: options.max_bytes,
            });
        }

        let content = String::from_utf8(buf).map_err(|err| DownError::Config {
            line: 1,
            message: format!("invalid UTF-8 in configuration: {err}"),
        })?;

        Self::parse_str_with_options(&content, options)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn get_u64(&self, key: &str) -> Result<Option<u64>> {
        let Some(raw) = self.get(key) else {
            return Ok(None);
        };
        let parsed = raw.parse::<u64>().map_err(|_| DownError::Parse {
            source: "configuration integer",
            detail: format!("key '{key}' value '{raw}' is not an unsigned integer"),
        })?;
        Ok(Some(parsed))
    }

    pub fn get_bool(&self, key: &str) -> Result<Option<bool>> {
        let Some(raw) = self.get(key) else {
            return Ok(None);
        };
        match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(Some(true)),
            "false" | "0" | "no" => Ok(Some(false)),
            _ => Err(DownError::Parse {
                source: "configuration boolean",
                detail: format!("key '{key}' value '{raw}' is not a boolean"),
            }),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

fn validate_key(key: &str, line_num: usize) -> Result<()> {
    if key.is_empty() {
        return Err(DownError::Config {
            line: line_num,
            message: "empty key before '='".to_string(),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(DownError::Config {
            line: line_num,
            message: format!("invalid characters in key '{key}'"),
        });
    }
    Ok(())
}

fn parse_value(raw: &str, line_num: usize) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }

    let first = raw.as_bytes()[0];
    if first == b'"' || first == b'\'' {
        let quote = first as char;
        if raw.len() < 2 || !raw.ends_with(quote) {
            return Err(DownError::Config {
                line: line_num,
                message: "unclosed quoted value".to_string(),
            });
        }
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let Some(esc) = chars.next() else {
                    return Err(DownError::Config {
                        line: line_num,
                        message: "trailing escape backslash inside quotes".to_string(),
                    });
                };
                match esc {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    '\'' => out.push('\''),
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else {
        Ok(raw.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-runtime-cfg-{name}-{}-{nanos}.conf",
            std::process::id()
        ))
    }

    #[test]
    fn parses_valid_config_with_comments_whitespace_and_quotes() {
        let input = "\
# Core service configuration

  name = down-healthd
exec = /usr/bin/down-healthd
args = \"--interval-sec 10\"
restart_delay_ms = 250
enabled = true
empty_val =
";
        let cfg = KeyValueConfig::parse_str(input).expect("valid config should parse");
        assert_eq!(cfg.len(), 6);
        assert_eq!(cfg.get("name"), Some("down-healthd"));
        assert_eq!(cfg.get("exec"), Some("/usr/bin/down-healthd"));
        assert_eq!(cfg.get("args"), Some("--interval-sec 10"));
        assert_eq!(cfg.get_u64("restart_delay_ms").unwrap(), Some(250));
        assert_eq!(cfg.get_bool("enabled").unwrap(), Some(true));
        assert_eq!(cfg.get("empty_val"), Some(""));
    }

    #[test]
    fn rejects_invalid_lines_keys_and_unclosed_quotes() {
        let err = KeyValueConfig::parse_str("missing_equals").unwrap_err();
        assert!(matches!(err, DownError::Config { line: 1, .. }));

        let err = KeyValueConfig::parse_str("=value").unwrap_err();
        assert!(matches!(err, DownError::Config { line: 1, .. }));

        let err = KeyValueConfig::parse_str("bad key=value").unwrap_err();
        assert!(matches!(err, DownError::Config { line: 1, .. }));

        let err = KeyValueConfig::parse_str("msg=\"unclosed").unwrap_err();
        assert!(matches!(err, DownError::Config { line: 1, .. }));
    }

    #[test]
    fn rejects_duplicate_keys_by_default_and_allows_when_enabled() {
        let dup = "a=1\nb=2\na=3\n";
        let err = KeyValueConfig::parse_str(dup).unwrap_err();
        assert!(matches!(err, DownError::Config { line: 3, .. }));
        assert!(err.to_string().contains("duplicate key 'a'"));

        let opts = ConfigOptions {
            allow_duplicates: true,
            ..ConfigOptions::default()
        };
        let cfg = KeyValueConfig::parse_str_with_options(dup, opts).unwrap();
        assert_eq!(cfg.get("a"), Some("3"));
        assert_eq!(cfg.get("b"), Some("2"));
        assert_eq!(cfg.len(), 2);
    }

    #[test]
    fn rejects_oversized_string_and_file() {
        let big = format!("k={}", "x".repeat(128));
        let opts = ConfigOptions {
            allow_duplicates: false,
            max_bytes: 64,
        };
        let err = KeyValueConfig::parse_str_with_options(&big, opts).unwrap_err();
        assert!(matches!(
            err,
            DownError::LimitExceeded {
                limit: 64,
                actual: 130,
                ..
            }
        ));

        let path = temp_path("oversized");
        fs::write(&path, big.as_bytes()).unwrap();
        let file_err = KeyValueConfig::parse_file_with_options(&path, opts).unwrap_err();
        let _ = fs::remove_file(&path);
        assert!(matches!(
            file_err,
            DownError::LimitExceeded { limit: 64, .. }
        ));
    }

    #[test]
    fn nofollow_parses_regular_file_and_rejects_symlink_and_directory() {
        let target = temp_path("nofollow-target");
        let link = temp_path("nofollow-link");
        let dir = temp_path("nofollow-dir");
        fs::write(&target, b"KEY=value\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        fs::create_dir(&dir).unwrap();

        let cfg = KeyValueConfig::parse_file_nofollow(&target, ConfigOptions::default()).unwrap();
        assert_eq!(cfg.get("KEY"), Some("value"));

        let link_err = KeyValueConfig::parse_file_nofollow(&link, ConfigOptions::default());
        assert!(matches!(link_err, Err(DownError::Io(_))));

        let dir_err = KeyValueConfig::parse_file_nofollow(&dir, ConfigOptions::default());
        assert!(matches!(dir_err, Err(DownError::InvalidInput(_))));

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
        let _ = fs::remove_dir(&dir);
    }
}
