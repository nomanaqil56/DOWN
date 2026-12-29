//! Bounded append-only log file output for `down-logd`.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use down_runtime::error::{DownError, Result};

#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100_000;

pub struct LogWriter {
    path: PathBuf,
    file: File,
    bytes_written: usize,
    max_file_bytes: usize,
}

impl LogWriter {
    /// Opens (or creates) `path` for append-only writing with restrictive permissions,
    /// refusing symlinks (`O_NOFOLLOW`) and never truncating existing contents.
    pub fn open(path: &Path, mode: u32, max_file_bytes: usize) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !parent.is_dir() {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o750)
                    .create(parent)?;
            }
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(mode)
            .custom_flags(O_NOFOLLOW)
            .open(path)?;

        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(DownError::InvalidInput("log output is not a regular file"));
        }

        // Tighten pre-existing file bits so world/execute permissions never exceed configured `mode`.
        let current_mode = meta.mode() & 0o777;
        let tightened_mode = current_mode & mode;
        if current_mode != tightened_mode {
            file.set_permissions(Permissions::from_mode(tightened_mode))?;
        }

        Ok(Self {
            path: path.to_path_buf(),
            file,
            bytes_written: usize::try_from(meta.len()).unwrap_or(usize::MAX),
            max_file_bytes,
        })
    }

    pub fn write_record(&mut self, line: &[u8]) -> Result<()> {
        let next_total = self.bytes_written.saturating_add(line.len());
        if next_total > self.max_file_bytes {
            return Err(DownError::LimitExceeded {
                what: "log file",
                actual: next_total,
                limit: self.max_file_bytes,
            });
        }
        self.file.write_all(line)?;
        self.bytes_written = next_total;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.file.flush()?;
        // Best-effort sync (tmpfs mounts ignore or succeed; ignore EINVAL from non-syncable fs).
        let _ = self.file.sync_data();
        Ok(())
    }

    pub fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn ensure_socket_parent_dir(socket_path: &Path) -> Result<()> {
    if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.is_dir() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)?;
        }
    }
    Ok(())
}

/// Inspects restrictive file permission bits on `path` (`mode & 0o777`).
pub fn file_mode_bits(path: &Path) -> Result<u32> {
    let meta = fs::symlink_metadata(path)?;
    Ok(meta.mode() & 0o777)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_log_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "down-logd-store-{label}-{}-{nanos}.log",
            std::process::id()
        ))
    }

    #[test]
    fn creates_appends_preserves_existing_and_enforces_mode_and_bounds() {
        let dir = temp_log_path("nested");
        let log_path = dir.join("down.log");

        let mut writer = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let mode = file_mode_bits(&log_path).unwrap();
        assert_eq!(mode & 0o137, 0, "unexpected permissive mode bits: {mode:o}");
        writer.write_record(b"first\n").unwrap();
        writer.flush().unwrap();
        drop(writer);

        // Reopening must append without truncating pre-existing entries.
        let mut writer2 = LogWriter::open(&log_path, 0o640, 256).unwrap();
        assert_eq!(writer2.bytes_written(), 6);
        writer2.write_record(b"second\n").unwrap();
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "first\nsecond\n");

        // Oversized append hits bounded LimitExceeded without truncating existing file.
        let huge = vec![b'x'; 250];
        assert!(matches!(
            writer2.write_record(&huge),
            Err(DownError::LimitExceeded { limit: 256, .. })
        ));
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "first\nsecond\n");

        fs::remove_file(&log_path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_symlinks_and_handles_write_io_failure_cleanly() {
        let target = temp_log_path("symtarget");
        let link = temp_log_path("symlink");
        symlink(&target, &link).unwrap();
        assert!(LogWriter::open(&link, 0o640, 1024).is_err());
        assert!(!target.exists());
        fs::remove_file(&link).unwrap();

        // Simulate underlying I/O write failure using read-only File handle inside LogWriter.
        let ro_path = temp_log_path("readonly");
        fs::write(&ro_path, b"seed\n").unwrap();
        let ro_file = File::open(&ro_path).unwrap();
        let mut failing_writer = LogWriter {
            path: ro_path.clone(),
            file: ro_file,
            bytes_written: 5,
            max_file_bytes: 1024,
        };
        let err = failing_writer.write_record(b"fail\n").unwrap_err();
        assert!(matches!(err, DownError::Io(_)));
        assert_eq!(fs::read_to_string(&ro_path).unwrap(), "seed\n");
        fs::remove_file(&ro_path).unwrap();
    }
}
