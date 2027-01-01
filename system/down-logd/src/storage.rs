//! Bounded, symlink-safe, single-backup (`active` + `.1`) log storage with crash recovery
//! and directory metadata synchronization for `down-logd`.

use std::ffi::{CStr, CString, OsString};
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use down_runtime::error::{DownError, Result};

use crate::config::{MIN_MAX_FILE_BYTES, SUPPORTED_BACKUP_COUNT};

#[allow(non_camel_case_types)]
type c_int = i32;
#[allow(non_camel_case_types)]
type mode_t = u32;
#[allow(non_camel_case_types)]
type uid_t = u32;

const AT_FDCWD: c_int = -100;
const O_RDONLY: c_int = 0;
const O_WRONLY: c_int = 1;
const O_CREAT: c_int = 0o100;
const O_EXCL: c_int = 0o200;
const O_APPEND: c_int = 0o2000;
const O_NONBLOCK: c_int = 0o4000;
const O_CLOEXEC: c_int = 0o2_000_000;

#[cfg(target_arch = "x86_64")]
const O_DIRECTORY: c_int = 0o200_000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: c_int = 0o40_000;

#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: c_int = 0o400_000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: c_int = 0o100_000;

const ELOOP_ERRNO: i32 = 40;
const EINVAL_ERRNO: i32 = 22;
const EOPNOTSUPP_ERRNO: i32 = 95;

unsafe extern "C" {
    fn openat(dirfd: c_int, pathname: *const u8, flags: c_int, mode: mode_t) -> c_int;
    fn renameat(olddirfd: c_int, oldpath: *const u8, newdirfd: c_int, newpath: *const u8) -> c_int;
    fn geteuid() -> uid_t;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Active,
    Backup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OwnerPolicy {
    effective_uid: uid_t,
    #[cfg(test)]
    dir_uid_override: Option<uid_t>,
    #[cfg(test)]
    active_uid_override: Option<uid_t>,
    #[cfg(test)]
    backup_uid_override: Option<uid_t>,
    #[cfg(test)]
    fail_tighten_kind: Option<ErrorKind>,
}

impl OwnerPolicy {
    fn from_process() -> Self {
        Self {
            effective_uid: unsafe { geteuid() },
            #[cfg(test)]
            dir_uid_override: None,
            #[cfg(test)]
            active_uid_override: None,
            #[cfg(test)]
            backup_uid_override: None,
            #[cfg(test)]
            fail_tighten_kind: None,
        }
    }

    fn trusts_uid(self, uid: uid_t) -> bool {
        if self.effective_uid == 0 {
            uid == 0
        } else {
            uid == 0 || uid == self.effective_uid
        }
    }

    fn dir_uid(self, meta: &fs::Metadata) -> uid_t {
        #[cfg(test)]
        if let Some(uid) = self.dir_uid_override {
            return uid;
        }
        meta.uid()
    }

    fn entry_uid(self, meta: &fs::Metadata, _slot: EntryKind) -> uid_t {
        #[cfg(test)]
        match _slot {
            EntryKind::Active => {
                if let Some(uid) = self.active_uid_override {
                    return uid;
                }
            }
            EntryKind::Backup => {
                if let Some(uid) = self.backup_uid_override {
                    return uid;
                }
            }
        }
        meta.uid()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EntryInfo {
    len: usize,
    dev: u64,
    ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryState {
    Fresh,
    ActiveOnly(EntryInfo),
    BackupOnly,
    ActiveAndBackup(EntryInfo),
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RotationFault {
    /// Fail inside rename step before modifying filesystem (simulates EACCES/EROFS during rename).
    FailRename(ErrorKind),
    /// Execute real flush+close+renameat+sync_dir, then fail before creating the new active file.
    InterruptAfterRenameBeforeCreate(ErrorKind),
    /// Append `partial_len` bytes to the active file, then fail the write (and optionally fail
    /// metadata reconciliation afterward if `fail_metadata_kind` is `Some`).
    PartialWriteThenError {
        partial_len: usize,
        error_kind: ErrorKind,
        fail_metadata_kind: Option<ErrorKind>,
    },
    /// Fail active file metadata reconciliation after a write error.
    FailReconcileMetadata(ErrorKind),
}

/// Computes the single rotated backup path (`<log_file>.1`) without discarding compound extensions.
pub fn backup_path_for(log_path: &Path) -> PathBuf {
    let mut raw = OsString::from(log_path.as_os_str());
    raw.push(".1");
    PathBuf::from(raw)
}

pub struct LogWriter {
    path: PathBuf,
    backup_path: PathBuf,
    dir_file: File,
    active_name: CString,
    backup_name: CString,
    file: Option<File>,
    bytes_written: usize,
    max_file_bytes: usize,
    backup_count: usize,
    mode: u32,
    rotations: u64,
    accounting_verified: bool,
    owner_policy: OwnerPolicy,
    #[cfg(test)]
    fault: Option<RotationFault>,
}

impl LogWriter {
    /// Opens (or recovers) `path` for bounded, append-only logging with single-backup `.1`
    /// rotation, restrictive file permissions, and `O_NOFOLLOW` symlink protection.
    pub fn open(path: &Path, mode: u32, max_file_bytes: usize) -> Result<Self> {
        Self::open_with_config(path, mode, max_file_bytes, SUPPORTED_BACKUP_COUNT)
    }

    pub fn open_with_config(
        path: &Path,
        mode: u32,
        max_file_bytes: usize,
        backup_count: usize,
    ) -> Result<Self> {
        Self::open_internal(
            path,
            mode,
            max_file_bytes,
            backup_count,
            OwnerPolicy::from_process(),
        )
    }

    fn open_internal(
        path: &Path,
        mode: u32,
        max_file_bytes: usize,
        backup_count: usize,
        owner_policy: OwnerPolicy,
    ) -> Result<Self> {
        if backup_count != SUPPORTED_BACKUP_COUNT {
            return Err(DownError::InvalidInput(
                "only backup_count=1 is supported by LogWriter",
            ));
        }
        if max_file_bytes < MIN_MAX_FILE_BYTES || max_file_bytes.checked_mul(2).is_none() {
            return Err(DownError::InvalidInput(
                "invalid max_file_bytes bound for LogWriter",
            ));
        }
        if mode > 0o777 || (mode & 0o117) != 0 || (mode & 0o600) != 0o600 {
            return Err(DownError::InvalidInput(
                "log_file_mode must keep owner rw with no exec or world bits",
            ));
        }

        let (dir_file, active_name, backup_name, backup_path) =
            open_trusted_parent_dir(path, &owner_policy)?;

        let active_info = inspect_regular_entry(
            dir_file.as_raw_fd(),
            &active_name,
            EntryKind::Active,
            &owner_policy,
            mode,
            max_file_bytes,
            "active log file",
        )?;
        let backup_info = inspect_regular_entry(
            dir_file.as_raw_fd(),
            &backup_name,
            EntryKind::Backup,
            &owner_policy,
            mode,
            max_file_bytes,
            "backup log file",
        )?;

        let state = match (active_info, backup_info) {
            (None, None) => RecoveryState::Fresh,
            (Some(a), None) => RecoveryState::ActiveOnly(a),
            // Interrupted rotation between `renameat(active -> backup)` and creating fresh `active`:
            // preserve `.1` untouched and recreate empty active file safely.
            (None, Some(_)) => RecoveryState::BackupOnly,
            (Some(a), Some(_)) => RecoveryState::ActiveAndBackup(a),
        };

        let (file, bytes_written) = match state {
            RecoveryState::Fresh | RecoveryState::BackupOnly => {
                let created = create_fresh_active(&dir_file, &active_name, mode, &owner_policy)?;
                (created, 0)
            }
            RecoveryState::ActiveOnly(info) | RecoveryState::ActiveAndBackup(info) => {
                let existing =
                    open_existing_active(&dir_file, &active_name, mode, info, &owner_policy)?;
                (existing, info.len)
            }
        };

        Ok(Self {
            path: path.to_path_buf(),
            backup_path,
            dir_file,
            active_name,
            backup_name,
            file: Some(file),
            bytes_written,
            max_file_bytes,
            backup_count,
            mode,
            rotations: 0,
            accounting_verified: true,
            owner_policy,
            #[cfg(test)]
            fault: None,
        })
    }

    /// Writes a formatted single log record atomically into one file without splitting records
    /// across rotations. Rejects any single record larger than `max_file_bytes` without rotating,
    /// reconciles `bytes_written` from the active file's metadata after any write error, and fails
    /// closed if metadata reconciliation fails.
    pub fn write_record(&mut self, line: &[u8]) -> Result<()> {
        if !self.accounting_verified {
            return Err(DownError::InvalidInput(
                "active log size unverified after previous failure; refusing writes",
            ));
        }

        if line.len() > self.max_file_bytes {
            return Err(DownError::LimitExceeded {
                what: "log record",
                actual: line.len(),
                limit: self.max_file_bytes,
            });
        }

        if self.file.is_none() {
            self.recover_missing_active_handle()?;
        }

        let next_total = self.bytes_written.saturating_add(line.len());
        if next_total > self.max_file_bytes {
            self.rotate()?;
        }

        if self.file.is_none() {
            return Err(DownError::InvalidInput("active log handle unavailable"));
        }

        match self.write_active_bytes(line) {
            Ok(()) => {
                self.bytes_written = self.bytes_written.saturating_add(line.len());
                Ok(())
            }
            Err(write_err) => {
                self.reconcile_after_write_error();
                Err(DownError::Io(write_err))
            }
        }
    }

    fn write_active_bytes(&mut self, line: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if let Some(RotationFault::PartialWriteThenError {
            partial_len,
            error_kind,
            fail_metadata_kind,
        }) = self.fault.take()
        {
            if let Some(meta_kind) = fail_metadata_kind {
                self.fault = Some(RotationFault::FailReconcileMetadata(meta_kind));
            }
            let file = self
                .file
                .as_mut()
                .ok_or_else(|| io::Error::other("active log handle unavailable"))?;
            let prefix_len = partial_len.min(line.len());
            if prefix_len > 0 {
                file.write_all(&line[..prefix_len])?;
            }
            return Err(io::Error::new(
                error_kind,
                "injected write error after partial append",
            ));
        }

        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("active log handle unavailable"))?;
        file.write_all(line)
    }

    fn reconcile_after_write_error(&mut self) {
        match self.inspect_open_active_len() {
            Ok(actual_len) => {
                self.bytes_written = actual_len;
                if actual_len > self.max_file_bytes {
                    self.accounting_verified = false;
                }
            }
            Err(_) => {
                self.accounting_verified = false;
            }
        }
    }

    fn inspect_open_active_len(&mut self) -> Result<usize> {
        #[cfg(test)]
        if let Some(RotationFault::FailReconcileMetadata(kind)) = self.fault {
            self.fault = None;
            return Err(DownError::Io(io::Error::new(
                kind,
                "injected metadata reconciliation failure",
            )));
        }

        let file = self
            .file
            .as_ref()
            .ok_or(DownError::InvalidInput("active log handle unavailable"))?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(DownError::InvalidInput(
                "active log handle is not a regular file",
            ));
        }
        usize::try_from(meta.len()).map_err(|_| DownError::LimitExceeded {
            what: "active log file",
            actual: usize::MAX,
            limit: self.max_file_bytes,
        })
    }

    pub fn flush(&mut self) -> Result<()> {
        if let Some(ref mut file) = self.file {
            file.flush()?;
            sync_data_best_effort(file)?;
        }
        sync_dir_best_effort(&self.dir_file)?;
        Ok(())
    }

    pub fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    pub fn rotations(&self) -> u64 {
        self.rotations
    }

    pub fn max_file_bytes(&self) -> usize {
        self.max_file_bytes
    }

    pub fn max_combined_bytes(&self) -> usize {
        self.max_file_bytes
            .saturating_mul(self.backup_count.saturating_add(1))
    }

    pub fn total_bytes_retained(&self) -> Result<u64> {
        let active_len = entry_len_if_present(
            self.dir_file.as_raw_fd(),
            &self.active_name,
            EntryKind::Active,
            &self.owner_policy,
        )?;
        let backup_len = entry_len_if_present(
            self.dir_file.as_raw_fd(),
            &self.backup_name,
            EntryKind::Backup,
            &self.owner_policy,
        )?;
        Ok(active_len.saturating_add(backup_len))
    }

    #[cfg(test)]
    pub(crate) fn set_fault(&mut self, fault: Option<RotationFault>) {
        self.fault = fault;
    }

    #[cfg(test)]
    fn set_owner_policy(&mut self, owner_policy: OwnerPolicy) {
        self.owner_policy = owner_policy;
    }

    #[cfg(test)]
    pub(crate) fn accounting_verified(&self) -> bool {
        self.accounting_verified
    }

    fn recover_missing_active_handle(&mut self) -> Result<()> {
        inspect_regular_entry(
            self.dir_file.as_raw_fd(),
            &self.backup_name,
            EntryKind::Backup,
            &self.owner_policy,
            self.mode,
            self.max_file_bytes,
            "backup log file",
        )?;
        match inspect_regular_entry(
            self.dir_file.as_raw_fd(),
            &self.active_name,
            EntryKind::Active,
            &self.owner_policy,
            self.mode,
            self.max_file_bytes,
            "active log file",
        )? {
            Some(info) => {
                let opened = open_existing_active(
                    &self.dir_file,
                    &self.active_name,
                    self.mode,
                    info,
                    &self.owner_policy,
                )?;
                self.file = Some(opened);
                self.bytes_written = info.len;
            }
            None => {
                let created = create_fresh_active(
                    &self.dir_file,
                    &self.active_name,
                    self.mode,
                    &self.owner_policy,
                )?;
                self.file = Some(created);
                self.bytes_written = 0;
            }
        }
        Ok(())
    }

    fn rotate(&mut self) -> Result<()> {
        // Re-validate backup and active entries right before rotating so external symlinks,
        // unexpected file owners, directories, or tampered paths fail closed before modifying either log file.
        inspect_regular_entry(
            self.dir_file.as_raw_fd(),
            &self.backup_name,
            EntryKind::Backup,
            &self.owner_policy,
            self.mode,
            self.max_file_bytes,
            "backup log file",
        )?;
        let active_info = inspect_regular_entry(
            self.dir_file.as_raw_fd(),
            &self.active_name,
            EntryKind::Active,
            &self.owner_policy,
            self.mode,
            self.max_file_bytes,
            "active log file",
        )?
        .ok_or(DownError::InvalidInput(
            "active log file vanished before rotation",
        ))?;

        if let Some(ref mut file) = self.file {
            let handle_meta = file.metadata()?;
            if handle_meta.dev() != active_info.dev || handle_meta.ino() != active_info.ino {
                return Err(DownError::InvalidInput(
                    "active log path was replaced externally before rotation",
                ));
            }
            file.flush()?;
            sync_data_best_effort(file)?;
        }

        // Explicitly close the active descriptor before invoking renameat.
        let closed_active = self.file.take();
        drop(closed_active);

        #[cfg(test)]
        if let Some(RotationFault::FailRename(kind)) = self.fault {
            self.fault = None;
            let _ = self.reopen_active_after_failed_rename(active_info);
            return Err(DownError::Io(io::Error::new(
                kind,
                "injected rename failure during rotation",
            )));
        }

        if let Err(err) = renameat_raw(
            self.dir_file.as_raw_fd(),
            &self.active_name,
            &self.backup_name,
        ) {
            let _ = self.reopen_active_after_failed_rename(active_info);
            return Err(DownError::Io(err));
        }

        sync_dir_best_effort(&self.dir_file)?;

        #[cfg(test)]
        if let Some(RotationFault::InterruptAfterRenameBeforeCreate(kind)) = self.fault {
            self.fault = None;
            self.bytes_written = 0;
            return Err(DownError::Io(io::Error::new(
                kind,
                "injected interruption after renameat before new active creation",
            )));
        }

        match create_fresh_active(
            &self.dir_file,
            &self.active_name,
            self.mode,
            &self.owner_policy,
        ) {
            Ok(new_active) => {
                self.file = Some(new_active);
                self.bytes_written = 0;
                self.rotations = self.rotations.saturating_add(1);
                Ok(())
            }
            Err(err) => {
                self.bytes_written = 0;
                Err(err)
            }
        }
    }

    fn reopen_active_after_failed_rename(&mut self, expected: EntryInfo) -> Result<()> {
        let opened = open_existing_active(
            &self.dir_file,
            &self.active_name,
            self.mode,
            expected,
            &self.owner_policy,
        )?;
        self.file = Some(opened);
        self.bytes_written = expected.len;
        Ok(())
    }
}

fn open_trusted_parent_dir(
    log_path: &Path,
    policy: &OwnerPolicy,
) -> Result<(File, CString, CString, PathBuf)> {
    let raw_bytes = log_path.as_os_str().as_bytes();
    if raw_bytes.is_empty() || raw_bytes.ends_with(b"/") {
        return Err(DownError::InvalidInput("log_file must name a regular file"));
    }

    let file_name = log_path
        .file_name()
        .ok_or(DownError::InvalidInput("log_file missing file name"))?;
    let name_bytes = file_name.as_bytes();
    if name_bytes == b"." || name_bytes == b".." {
        return Err(DownError::InvalidInput("log_file must not end in . or .."));
    }

    let active_name = CString::new(name_bytes)
        .map_err(|_| DownError::InvalidInput("log_file contains interior NUL byte"))?;

    let mut backup_os = OsString::from(file_name);
    backup_os.push(".1");
    let backup_name = CString::new(backup_os.as_bytes())
        .map_err(|_| DownError::InvalidInput("backup log path contains interior NUL byte"))?;

    let backup_path = backup_path_for(log_path);

    let parent = log_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if !parent.is_dir() {
        DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(parent)?;
    }

    let parent_cstr = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| DownError::InvalidInput("parent directory path contains NUL byte"))?;

    // Buildroot target maps `/var/log -> ../tmp`, so parent directory lookup follows
    // `/var/log` once here while all file checks/creates inside use anchored `O_NOFOLLOW`.
    let dir_file = openat_file(
        AT_FDCWD,
        &parent_cstr,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        0,
    )?;
    let dir_meta = dir_file.metadata()?;
    if !dir_meta.file_type().is_dir() {
        return Err(DownError::InvalidInput("log parent is not a directory"));
    }

    let dir_uid = policy.dir_uid(&dir_meta);
    if !policy.trusts_uid(dir_uid) {
        return Err(DownError::InvalidInput(
            "log parent directory is owned by an untrusted user",
        ));
    }
    let dir_mode = dir_meta.mode() & 0o7777;
    if (dir_mode & 0o002) != 0 && (dir_mode & 0o1000) == 0 {
        return Err(DownError::InvalidInput(
            "refusing world-writable non-sticky log parent directory",
        ));
    }
    if (dir_mode & 0o020) != 0 && (dir_mode & 0o1000) == 0 {
        return Err(DownError::InvalidInput(
            "refusing group-writable non-sticky log parent directory",
        ));
    }

    Ok((dir_file, active_name, backup_name, backup_path))
}

fn verify_entry_owner(meta: &fs::Metadata, slot: EntryKind, policy: &OwnerPolicy) -> Result<()> {
    let owner_uid = policy.entry_uid(meta, slot);
    if !policy.trusts_uid(owner_uid) {
        return Err(DownError::InvalidInput(match slot {
            EntryKind::Active => "active log file is owned by an untrusted user",
            EntryKind::Backup => "backup log file is owned by an untrusted user",
        }));
    }
    Ok(())
}

fn inspect_regular_entry(
    dir_fd: RawFd,
    name: &CStr,
    slot: EntryKind,
    policy: &OwnerPolicy,
    configured_mode: u32,
    max_bytes: usize,
    what: &'static str,
) -> Result<Option<EntryInfo>> {
    let file = match openat_file(
        dir_fd,
        name,
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        0,
    ) {
        Ok(f) => f,
        Err(DownError::Io(ref err)) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(DownError::Io(ref err)) if err.raw_os_error() == Some(ELOOP_ERRNO) => {
            return Err(DownError::InvalidInput("refusing symlink at log file path"));
        }
        Err(err) => return Err(err),
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DownError::InvalidInput("log output is not a regular file"));
    }

    // Validate ownership before size accounting or tightening permissions so untrusted
    // attacker-owned files are never mutated in place.
    verify_entry_owner(&meta, slot, policy)?;

    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if len > max_bytes {
        return Err(DownError::LimitExceeded {
            what,
            actual: len,
            limit: max_bytes,
        });
    }

    tighten_permissions(&file, &meta, configured_mode, policy)?;

    Ok(Some(EntryInfo {
        len,
        dev: meta.dev(),
        ino: meta.ino(),
    }))
}

fn create_fresh_active(
    dir_file: &File,
    active_name: &CStr,
    mode: u32,
    policy: &OwnerPolicy,
) -> Result<File> {
    let file = match openat_file(
        dir_file.as_raw_fd(),
        active_name,
        O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
        mode,
    ) {
        Ok(f) => f,
        Err(DownError::Io(ref err)) if err.raw_os_error() == Some(ELOOP_ERRNO) => {
            return Err(DownError::InvalidInput(
                "refusing symlink when creating active log file",
            ));
        }
        Err(err) => return Err(err),
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() != 0 {
        return Err(DownError::InvalidInput(
            "newly created active log file failed invariant check",
        ));
    }
    verify_entry_owner(&meta, EntryKind::Active, policy)?;
    tighten_permissions(&file, &meta, mode, policy)?;
    sync_dir_best_effort(dir_file)?;
    Ok(file)
}

fn open_existing_active(
    dir_file: &File,
    active_name: &CStr,
    mode: u32,
    expected: EntryInfo,
    policy: &OwnerPolicy,
) -> Result<File> {
    let file = match openat_file(
        dir_file.as_raw_fd(),
        active_name,
        O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
        0,
    ) {
        Ok(f) => f,
        Err(DownError::Io(ref err)) if err.raw_os_error() == Some(ELOOP_ERRNO) => {
            return Err(DownError::InvalidInput(
                "refusing symlink at active log path",
            ));
        }
        Err(err) => return Err(err),
    };

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(DownError::InvalidInput("log output is not a regular file"));
    }
    if meta.dev() != expected.dev || meta.ino() != expected.ino {
        return Err(DownError::InvalidInput(
            "active log path changed during startup open",
        ));
    }
    verify_entry_owner(&meta, EntryKind::Active, policy)?;
    tighten_permissions(&file, &meta, mode, policy)?;
    Ok(file)
}

fn tighten_permissions(
    file: &File,
    meta: &fs::Metadata,
    configured_mode: u32,
    _policy: &OwnerPolicy,
) -> Result<()> {
    let current_mode = meta.mode() & 0o777;
    let tightened = current_mode & configured_mode;
    if current_mode != tightened {
        #[cfg(test)]
        if let Some(kind) = _policy.fail_tighten_kind {
            return Err(DownError::Io(io::Error::new(
                kind,
                "injected permission tightening failure",
            )));
        }
        file.set_permissions(Permissions::from_mode(tightened))?;
    }
    Ok(())
}

fn entry_len_if_present(
    dir_fd: RawFd,
    name: &CStr,
    slot: EntryKind,
    policy: &OwnerPolicy,
) -> Result<u64> {
    match openat_file(
        dir_fd,
        name,
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        0,
    ) {
        Ok(f) => {
            let meta = f.metadata()?;
            if !meta.file_type().is_file() {
                return Err(DownError::InvalidInput("log entry is not a regular file"));
            }
            verify_entry_owner(&meta, slot, policy)?;
            Ok(meta.len())
        }
        Err(DownError::Io(ref err)) if err.kind() == ErrorKind::NotFound => Ok(0),
        Err(DownError::Io(ref err)) if err.raw_os_error() == Some(ELOOP_ERRNO) => Err(
            DownError::InvalidInput("refusing symlink while accounting log size"),
        ),
        Err(err) => Err(err),
    }
}

fn openat_file(dirfd: RawFd, name: &CStr, flags: c_int, mode: mode_t) -> Result<File> {
    let fd = unsafe { openat(dirfd, name.to_bytes_with_nul().as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(DownError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively by this caller.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn renameat_raw(dirfd: RawFd, old_name: &CStr, new_name: &CStr) -> io::Result<()> {
    let rc = unsafe {
        renameat(
            dirfd,
            old_name.to_bytes_with_nul().as_ptr(),
            dirfd,
            new_name.to_bytes_with_nul().as_ptr(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn sync_data_best_effort(file: &File) -> Result<()> {
    match file.sync_data() {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.raw_os_error(), Some(EINVAL_ERRNO | EOPNOTSUPP_ERRNO)) => Ok(()),
        Err(err) => Err(DownError::Io(err)),
    }
}

fn sync_dir_best_effort(dir_file: &File) -> Result<()> {
    match dir_file.sync_all() {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.raw_os_error(), Some(EINVAL_ERRNO | EOPNOTSUPP_ERRNO)) => Ok(()),
        Err(err) => Err(DownError::Io(err)),
    }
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
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    unsafe extern "C" {
        fn mkfifo(pathname: *const u8, mode: mode_t) -> c_int;
    }

    static STORE_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = STORE_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "down-logd-store-{label}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o750)).unwrap();
            Self { path }
        }

        fn log(&self) -> PathBuf {
            self.path.join("down.log")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.path, Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn creates_appends_preserves_existing_and_enforces_mode_and_bounds() {
        let dir = TempDir::new("append-mode");
        let nested_dir = dir.path.join("nested");
        let log_path = nested_dir.join("down.log");
        let backup_path = backup_path_for(&log_path);

        let mut writer = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let mode = file_mode_bits(&log_path).unwrap();
        assert_eq!(mode & 0o137, 0, "unexpected permissive mode bits: {mode:o}");
        writer.write_record(b"first\n").unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.rotations(), 0);
        assert!(!backup_path.exists());
        drop(writer);

        // Reopening must append without truncating pre-existing entries.
        let mut writer2 = LogWriter::open(&log_path, 0o640, 256).unwrap();
        assert_eq!(writer2.bytes_written(), 6);
        writer2.write_record(b"second\n").unwrap();
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "first\nsecond\n");

        // Record larger than empty active file must be rejected WITHOUT rotating away logs.
        let huge = vec![b'x'; 257];
        assert!(matches!(
            writer2.write_record(&huge),
            Err(DownError::LimitExceeded { limit: 256, .. })
        ));
        assert_eq!(writer2.rotations(), 0);
        assert!(!backup_path.exists());
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "first\nsecond\n");
    }

    #[test]
    fn refuses_symlinks_and_handles_write_io_failure_cleanly() {
        let dir = TempDir::new("sym-io");
        let target = dir.path.join("symtarget.log");
        let link = dir.log();
        symlink(&target, &link).unwrap();
        assert!(LogWriter::open(&link, 0o640, 1024).is_err());
        assert!(!target.exists());
        // Live symlink target with existing data must also be refused without modification.
        fs::write(&target, b"preserve-me\n").unwrap();
        assert!(LogWriter::open(&link, 0o640, 1024).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "preserve-me\n");
        fs::remove_file(&link).unwrap();

        // Simulate underlying I/O write failure using read-only File handle inside LogWriter.
        let ro_path = dir.path.join("ro.log");
        let backup_path = backup_path_for(&ro_path);
        fs::write(&ro_path, b"seed\n").unwrap();
        let ro_file = File::open(&ro_path).unwrap();
        let owner_policy = OwnerPolicy::from_process();
        let (dir_file, active_name, backup_name, _) =
            open_trusted_parent_dir(&ro_path, &owner_policy).unwrap();
        let mut failing_writer = LogWriter {
            path: ro_path.clone(),
            backup_path,
            dir_file,
            active_name,
            backup_name,
            file: Some(ro_file),
            bytes_written: 5,
            max_file_bytes: 1024,
            backup_count: 1,
            mode: 0o640,
            rotations: 0,
            accounting_verified: true,
            owner_policy,
            fault: None,
        };
        let err = failing_writer.write_record(b"fail\n").unwrap_err();
        assert!(matches!(err, DownError::Io(_)));
        assert_eq!(failing_writer.bytes_written(), 5);
        assert!(failing_writer.accounting_verified());
        assert_eq!(fs::read_to_string(&ro_path).unwrap(), "seed\n");
    }

    #[test]
    fn rotates_exactly_at_limit_replaces_backup_and_preserves_bounds_over_cycles() {
        let dir = TempDir::new("rotate-exact");
        let log_path = dir.log();
        let backup_path = backup_path_for(&log_path);

        let mut writer = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let rec_a = format!("{}\n", "A".repeat(127)); // 128 B
        let rec_b = format!("{}\n", "B".repeat(127)); // 128 B -> exact fit at 256 B
        let rec_c = format!("{}\n", "C".repeat(99)); // 100 B -> triggers rotation #1
        let rec_d = format!("{}\n", "D".repeat(199)); // 200 B -> triggers rotation #2 (replaces .1)

        writer.write_record(rec_a.as_bytes()).unwrap();
        writer.write_record(rec_b.as_bytes()).unwrap();
        assert_eq!(writer.bytes_written(), 256);
        assert_eq!(writer.rotations(), 0);
        assert!(!backup_path.exists());

        // Trigger rotation #1: active exact A+B moves cleanly to .1, new active holds only C.
        writer.write_record(rec_c.as_bytes()).unwrap();
        assert_eq!(writer.rotations(), 1);
        assert_eq!(writer.bytes_written(), 100);
        assert_eq!(fs::read_to_string(&log_path).unwrap(), rec_c);
        assert_eq!(
            fs::read_to_string(&backup_path).unwrap(),
            format!("{rec_a}{rec_b}")
        );
        assert!(fs::metadata(&log_path).unwrap().len() <= 256);
        assert!(fs::metadata(&backup_path).unwrap().len() <= 256);
        assert!(writer.total_bytes_retained().unwrap() <= writer.max_combined_bytes() as u64);
        assert_eq!(file_mode_bits(&log_path).unwrap() & 0o137, 0);
        assert_eq!(file_mode_bits(&backup_path).unwrap() & 0o137, 0);

        // Trigger rotation #2: previous .1 (A+B) is replaced by C; active holds only D.
        writer.write_record(rec_d.as_bytes()).unwrap();
        assert_eq!(writer.rotations(), 2);
        assert_eq!(fs::read_to_string(&backup_path).unwrap(), rec_c);
        assert_eq!(fs::read_to_string(&log_path).unwrap(), rec_d);

        // Repeated rotations over many cycles keep strictly <= 2 files and exact combined cap.
        for idx in 0..24 {
            let line = format!("cycle-{idx:02}-{}\n", "Z".repeat(80));
            writer.write_record(line.as_bytes()).unwrap();
            let a_len = fs::metadata(&log_path).unwrap().len();
            let b_len = fs::metadata(&backup_path).unwrap().len();
            assert!(a_len <= 256);
            assert!(b_len <= 256);
            assert!(a_len + b_len <= 512);
        }
        assert!(writer.rotations() >= 6);
        let names: Vec<String> = fs::read_dir(&dir.path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "unexpected extra rotated files: {names:?}");
        assert!(names.contains(&"down.log".to_string()));
        assert!(names.contains(&"down.log.1".to_string()));
    }

    #[test]
    fn startup_states_handle_at_limit_oversized_backup_only_and_both_files() {
        // 1) Existing active exactly at limit opens cleanly and rotates on next write.
        let dir1 = TempDir::new("startup-exact");
        let log1 = dir1.log();
        let bak1 = backup_path_for(&log1);
        let exact = "E".repeat(256);
        fs::write(&log1, exact.as_bytes()).unwrap();
        let mut w1 = LogWriter::open(&log1, 0o640, 256).unwrap();
        assert_eq!(w1.bytes_written(), 256);
        w1.write_record(b"after-exact\n").unwrap();
        assert_eq!(w1.rotations(), 1);
        assert_eq!(fs::read_to_string(&bak1).unwrap(), exact);
        assert_eq!(fs::read_to_string(&log1).unwrap(), "after-exact\n");

        // 2) Oversized existing active file fails closed without discarding or overwriting data.
        let dir2 = TempDir::new("startup-over-active");
        let log2 = dir2.log();
        let too_big = "O".repeat(260);
        fs::write(&log2, too_big.as_bytes()).unwrap();
        assert!(matches!(
            LogWriter::open(&log2, 0o640, 256),
            Err(DownError::LimitExceeded {
                actual: 260,
                limit: 256,
                ..
            })
        ));
        assert_eq!(fs::read_to_string(&log2).unwrap(), too_big);

        // 3) Oversized existing backup file also fails closed safely without modification.
        let dir3 = TempDir::new("startup-over-bak");
        let log3 = dir3.log();
        let bak3 = backup_path_for(&log3);
        fs::write(&log3, b"ok\n").unwrap();
        fs::write(&bak3, too_big.as_bytes()).unwrap();
        assert!(matches!(
            LogWriter::open(&log3, 0o640, 256),
            Err(DownError::LimitExceeded {
                actual: 260,
                limit: 256,
                ..
            })
        ));
        assert_eq!(fs::read_to_string(&bak3).unwrap(), too_big);

        // 4) Startup with backup only (no active) preserves .1 and recreates restrictive active.
        let dir4 = TempDir::new("startup-bak-only");
        let log4 = dir4.log();
        let bak4 = backup_path_for(&log4);
        fs::write(&bak4, b"preserved-backup\n").unwrap();
        fs::set_permissions(&bak4, Permissions::from_mode(0o644)).unwrap();
        let mut w4 = LogWriter::open(&log4, 0o640, 256).unwrap();
        assert_eq!(w4.bytes_written(), 0);
        assert_eq!(file_mode_bits(&bak4).unwrap() & 0o137, 0);
        assert_eq!(file_mode_bits(&log4).unwrap() & 0o137, 0);
        w4.write_record(b"new-active\n").unwrap();
        assert_eq!(fs::read_to_string(&bak4).unwrap(), "preserved-backup\n");
        assert_eq!(fs::read_to_string(&log4).unwrap(), "new-active\n");

        // 5) Startup with both active and backup preserves both and tightens permissive modes.
        let dir5 = TempDir::new("startup-both");
        let log5 = dir5.log();
        let bak5 = backup_path_for(&log5);
        fs::write(&bak5, b"old-bak\n").unwrap();
        fs::write(&log5, b"old-act\n").unwrap();
        fs::set_permissions(&bak5, Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&log5, Permissions::from_mode(0o644)).unwrap();
        let mut w5 = LogWriter::open(&log5, 0o640, 256).unwrap();
        assert_eq!(w5.bytes_written(), 8);
        assert_eq!(file_mode_bits(&bak5).unwrap() & 0o137, 0);
        assert_eq!(file_mode_bits(&log5).unwrap() & 0o137, 0);
        w5.write_record(b"appended\n").unwrap();
        assert_eq!(fs::read_to_string(&bak5).unwrap(), "old-bak\n");
        assert_eq!(fs::read_to_string(&log5).unwrap(), "old-act\nappended\n");
    }

    #[test]
    fn refuses_symlink_directory_and_fifo_at_active_or_backup_paths() {
        // Symlink at backup (startup + planted mid-run before rotation)
        let dir = TempDir::new("bad-paths");
        let log = dir.log();
        let bak = backup_path_for(&log);
        let decoy = dir.path.join("decoy.txt");
        fs::write(&decoy, b"untouched").unwrap();

        symlink(&decoy, &bak).unwrap();
        assert!(LogWriter::open(&log, 0o640, 256).is_err());
        fs::remove_file(&bak).unwrap();

        let mut writer = LogWriter::open(&log, 0o640, 256).unwrap();
        let pad = format!("{}\n", "P".repeat(200));
        writer.write_record(pad.as_bytes()).unwrap();
        symlink(&decoy, &bak).unwrap();
        assert!(writer.write_record(pad.as_bytes()).is_err());
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched");
        assert_eq!(fs::read_to_string(&log).unwrap(), pad);
        fs::remove_file(&bak).unwrap();

        // Directory at active or backup path
        let dir_act = TempDir::new("dir-active");
        fs::create_dir(dir_act.log()).unwrap();
        assert!(LogWriter::open(&dir_act.log(), 0o640, 256).is_err());

        let dir_bak = TempDir::new("dir-bak");
        fs::create_dir(backup_path_for(&dir_bak.log())).unwrap();
        assert!(LogWriter::open(&dir_bak.log(), 0o640, 256).is_err());

        // Non-regular FIFO at active and backup paths (must not block!)
        let fifo_act = TempDir::new("fifo-act");
        let fifo_act_c = CString::new(fifo_act.log().as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { mkfifo(fifo_act_c.to_bytes_with_nul().as_ptr(), 0o640) },
            0
        );
        assert!(LogWriter::open(&fifo_act.log(), 0o640, 256).is_err());

        let fifo_bak = TempDir::new("fifo-bak");
        let fifo_bak_path = backup_path_for(&fifo_bak.log());
        let fifo_bak_c = CString::new(fifo_bak_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { mkfifo(fifo_bak_c.to_bytes_with_nul().as_ptr(), 0o640) },
            0
        );
        assert!(LogWriter::open(&fifo_bak.log(), 0o640, 256).is_err());
    }

    #[test]
    fn handles_permission_failure_active_create_failure_and_interrupted_rotation_recovery() {
        // 1) Permission failure during rotation preserves both active and previous backup cleanly.
        let dir_perm = TempDir::new("perm-fail");
        let log_perm = dir_perm.log();
        let bak_perm = backup_path_for(&log_perm);
        fs::write(&bak_perm, b"prev-backup\n").unwrap();
        let mut w_perm = LogWriter::open(&log_perm, 0o640, 256).unwrap();
        let fill = format!("{}\n", "K".repeat(200));
        w_perm.write_record(fill.as_bytes()).unwrap();
        w_perm.set_fault(Some(RotationFault::FailRename(ErrorKind::PermissionDenied)));
        let perm_err = w_perm.write_record(fill.as_bytes()).unwrap_err();
        assert!(
            matches!(perm_err, DownError::Io(ref e) if e.kind() == ErrorKind::PermissionDenied)
        );
        assert_eq!(fs::read_to_string(&log_perm).unwrap(), fill);
        assert_eq!(fs::read_to_string(&bak_perm).unwrap(), "prev-backup\n");
        assert_eq!(w_perm.rotations(), 0);
        // After fault clears, writer still holds reopened active FD and rotates normally.
        w_perm.write_record(fill.as_bytes()).unwrap();
        assert_eq!(fs::read_to_string(&bak_perm).unwrap(), fill);
        assert_eq!(fs::read_to_string(&log_perm).unwrap(), fill);

        // Also test real directory chmod 0555 when running as non-root.
        if unsafe { geteuid() } != 0 {
            let dir_ro = TempDir::new("real-chmod");
            let log_ro = dir_ro.log();
            let mut w_ro = LogWriter::open(&log_ro, 0o640, 256).unwrap();
            w_ro.write_record(fill.as_bytes()).unwrap();
            fs::set_permissions(&dir_ro.path, Permissions::from_mode(0o555)).unwrap();
            let err = w_ro.write_record(fill.as_bytes()).unwrap_err();
            assert!(matches!(err, DownError::Io(ref e) if e.kind() == ErrorKind::PermissionDenied));
            assert_eq!(fs::read_to_string(&log_ro).unwrap(), fill);
            fs::set_permissions(&dir_ro.path, Permissions::from_mode(0o750)).unwrap();
        }

        // 2) Active creation failure after rename leaves valid logs in .1, active absent, and
        //    succeeds when fault clears or on daemon restart.
        let dir_create = TempDir::new("create-fail");
        let log_create = dir_create.log();
        let bak_create = backup_path_for(&log_create);
        let mut w_create = LogWriter::open(&log_create, 0o640, 256).unwrap();
        w_create.write_record(fill.as_bytes()).unwrap();
        w_create.set_fault(Some(RotationFault::InterruptAfterRenameBeforeCreate(
            ErrorKind::PermissionDenied,
        )));
        let err_c = w_create.write_record(fill.as_bytes()).unwrap_err();
        assert!(matches!(err_c, DownError::Io(_)));
        assert!(!log_create.exists());
        assert_eq!(fs::read_to_string(&bak_create).unwrap(), fill);
        // Shutdown flush with `file: None` succeeds cleanly without losing .1.
        w_create.flush().unwrap();
        // Next record recovers missing active file cleanly without touching .1.
        w_create.write_record(b"after-recover\n").unwrap();
        assert_eq!(fs::read_to_string(&bak_create).unwrap(), fill);
        assert_eq!(fs::read_to_string(&log_create).unwrap(), "after-recover\n");

        // 3) Simulated process interruption between renameat and active create followed by full restart.
        let dir_int = TempDir::new("interrupted-restart");
        let log_int = dir_int.log();
        let bak_int = backup_path_for(&log_int);
        let mut w_int = LogWriter::open(&log_int, 0o640, 256).unwrap();
        w_int.write_record(fill.as_bytes()).unwrap();
        w_int.set_fault(Some(RotationFault::InterruptAfterRenameBeforeCreate(
            ErrorKind::Other,
        )));
        assert!(w_int.write_record(fill.as_bytes()).is_err());
        drop(w_int);
        assert!(!log_int.exists());
        assert_eq!(fs::read_to_string(&bak_int).unwrap(), fill);

        let mut restarted = LogWriter::open(&log_int, 0o640, 256).unwrap();
        assert_eq!(fs::read_to_string(&bak_int).unwrap(), fill);
        assert!(log_int.exists());
        restarted.write_record(b"post-restart\n").unwrap();
        assert_eq!(fs::read_to_string(&log_int).unwrap(), "post-restart\n");
    }

    #[test]
    fn reconciles_partial_append_on_write_error_and_rotates_at_exact_boundary() {
        let dir = TempDir::new("partial-reconcile");
        let log_path = dir.log();
        let backup_path = backup_path_for(&log_path);

        let mut writer = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let rec_init = format!("init-{}\n", "A".repeat(174)); // 180 B
        assert_eq!(rec_init.len(), 180);
        writer.write_record(rec_init.as_bytes()).unwrap();
        assert_eq!(writer.bytes_written(), 180);

        // Partial append of 40 bytes out of a 70-byte record followed by an I/O error:
        // preflight passed (180 + 70 = 250 <= 256), 40 bytes landed on disk, then write failed.
        let rec_partial = format!("part-{}\n", "B".repeat(64)); // 70 B
        assert_eq!(rec_partial.len(), 70);
        writer.set_fault(Some(RotationFault::PartialWriteThenError {
            partial_len: 40,
            error_kind: ErrorKind::Other,
            fail_metadata_kind: None,
        }));
        let err = writer.write_record(rec_partial.as_bytes()).unwrap_err();
        assert!(matches!(err, DownError::Io(_)));

        // Record was NOT retried/duplicated; bytes_written reconciled against actual disk length (220).
        assert!(writer.accounting_verified());
        assert_eq!(writer.bytes_written(), 220);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 220);
        assert_eq!(writer.rotations(), 0);
        assert!(!backup_path.exists());

        // A 30-byte record fits cleanly (220 + 30 = 250 <= 256) without rotating.
        let rec_fit = format!("fit--{}\n", "C".repeat(24)); // 30 B
        assert_eq!(rec_fit.len(), 30);
        writer.write_record(rec_fit.as_bytes()).unwrap();
        assert_eq!(writer.bytes_written(), 250);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 250);
        assert_eq!(writer.rotations(), 0);

        // A 20-byte record (250 + 20 = 270 > 256) MUST rotate now instead of overflowing 256.
        // With stale accounting (180 + 30 + 20 = 230), this would have skipped rotation and exceeded max_file_bytes!
        let rec_rot = format!("rot--{}\n", "D".repeat(14)); // 20 B
        assert_eq!(rec_rot.len(), 20);
        writer.write_record(rec_rot.as_bytes()).unwrap();
        assert_eq!(writer.rotations(), 1);
        assert_eq!(writer.bytes_written(), 20);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 20);
        assert_eq!(fs::metadata(&backup_path).unwrap().len(), 250);
        assert!(fs::metadata(&log_path).unwrap().len() <= 256);
        assert!(fs::metadata(&backup_path).unwrap().len() <= 256);
        assert_eq!(fs::read_to_string(&log_path).unwrap(), rec_rot);
        let expected_bak = format!("{rec_init}{}{rec_fit}", &rec_partial[..40]);
        assert_eq!(fs::read_to_string(&backup_path).unwrap(), expected_bak);
    }

    #[test]
    fn partial_write_reaching_exact_limit_triggers_rotation_on_next_record() {
        let dir = TempDir::new("partial-exact-limit");
        let log_path = dir.log();
        let backup_path = backup_path_for(&log_path);

        let mut writer = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let rec_base = format!("base-{}\n", "E".repeat(174)); // 180 B
        assert_eq!(rec_base.len(), 180);
        writer.write_record(rec_base.as_bytes()).unwrap();

        // Write 76 partial bytes (e.g. out of a 76-byte record where final write status fails),
        // leaving active at 180 + 76 = 256 == max_file_bytes.
        let rec_edge = format!("edge-{}\n", "F".repeat(70)); // 76 B
        assert_eq!(rec_edge.len(), 76);
        writer.set_fault(Some(RotationFault::PartialWriteThenError {
            partial_len: 76,
            error_kind: ErrorKind::WriteZero,
            fail_metadata_kind: None,
        }));
        let err = writer.write_record(rec_edge.as_bytes()).unwrap_err();
        assert!(matches!(err, DownError::Io(ref e) if e.kind() == ErrorKind::WriteZero));
        assert!(writer.accounting_verified());
        assert_eq!(writer.bytes_written(), 256);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 256);
        assert_eq!(writer.rotations(), 0);
        assert!(!backup_path.exists());

        // Next record (even tiny) triggers rotation immediately and leaves both files <= 256 B.
        writer.write_record(b"next\n").unwrap();
        assert_eq!(writer.rotations(), 1);
        assert_eq!(writer.bytes_written(), 5);
        assert_eq!(fs::metadata(&backup_path).unwrap().len(), 256);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 5);
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "next\n");
        assert_eq!(
            fs::read_to_string(&backup_path).unwrap(),
            format!("{rec_base}{rec_edge}")
        );
    }

    #[test]
    fn metadata_reconciliation_failure_fails_closed_for_subsequent_writes() {
        let dir = TempDir::new("meta-fail-closed");
        let log_path = dir.log();
        let backup_path = backup_path_for(&log_path);

        let mut writer = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let rec_base = format!("seed-{}\n", "G".repeat(174)); // 180 B
        writer.write_record(rec_base.as_bytes()).unwrap();

        // Simulate partial append (40 B) + write error + metadata reconciliation failure.
        let rec_fail = format!("fail-{}\n", "H".repeat(54)); // 60 B
        writer.set_fault(Some(RotationFault::PartialWriteThenError {
            partial_len: 40,
            error_kind: ErrorKind::Other,
            fail_metadata_kind: Some(ErrorKind::PermissionDenied),
        }));
        let first_err = writer.write_record(rec_fail.as_bytes()).unwrap_err();
        assert!(matches!(first_err, DownError::Io(_)));
        assert!(!writer.accounting_verified());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 220);

        // Subsequent small write must fail closed rather than risking exceeding 256 B on stale state.
        let blocked_small = writer.write_record(b"small-ok\n").unwrap_err();
        assert!(matches!(blocked_small, DownError::InvalidInput(_)));
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 220);
        assert_eq!(writer.rotations(), 0);
        assert!(!backup_path.exists());

        // Subsequent write large enough to otherwise rotate must also fail closed without mutating files.
        let blocked_rot = format!("big--{}\n", "J".repeat(94)); // 100 B
        assert!(matches!(
            writer.write_record(blocked_rot.as_bytes()),
            Err(DownError::InvalidInput(_))
        ));
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 220);
        assert_eq!(writer.rotations(), 0);
        assert!(!backup_path.exists());
        assert!(!fs::read_to_string(&log_path).unwrap().contains("small-ok"));

        // Flushing on shutdown stays safe, and reopening on restart reconciles from disk cleanly.
        writer.flush().unwrap();
        drop(writer);

        let mut reopened = LogWriter::open(&log_path, 0o640, 256).unwrap();
        assert_eq!(reopened.bytes_written(), 220);
        reopened.write_record(b"reopened\n").unwrap();
        assert_eq!(reopened.bytes_written(), 229);
        assert!(fs::metadata(&log_path).unwrap().len() <= 256);

        // Also verify standalone metadata reconciliation error (0 partial bytes, e.g. failed fstat after write error).
        let mut writer2 = LogWriter::open(&log_path, 0o640, 256).unwrap();
        writer2.set_fault(Some(RotationFault::PartialWriteThenError {
            partial_len: 0,
            error_kind: ErrorKind::BrokenPipe,
            fail_metadata_kind: Some(ErrorKind::Other),
        }));
        assert!(matches!(
            writer2.write_record(b"x\n"),
            Err(DownError::Io(_))
        ));
        assert!(!writer2.accounting_verified());
        assert!(matches!(
            writer2.write_record(b"blocked\n"),
            Err(DownError::InvalidInput(_))
        ));
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 229);
    }

    #[test]
    fn accepts_root_owned_active_and_backup_logs() {
        // 1) Under root daemon policy (euid == 0), root-owned active & backup logs succeed and tighten permissions.
        let dir = TempDir::new("root-owned");
        let log_path = dir.log();
        let bak_path = backup_path_for(&log_path);
        fs::write(&log_path, b"root-active\n").unwrap();
        fs::write(&bak_path, b"root-backup\n").unwrap();
        fs::set_permissions(&log_path, Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&bak_path, Permissions::from_mode(0o644)).unwrap();

        let root_policy = OwnerPolicy {
            effective_uid: 0,
            dir_uid_override: Some(0),
            active_uid_override: Some(0),
            backup_uid_override: Some(0),
            fail_tighten_kind: None,
        };
        let mut writer = LogWriter::open_internal(&log_path, 0o640, 256, 1, root_policy).unwrap();
        assert_eq!(file_mode_bits(&log_path).unwrap(), 0o640);
        assert_eq!(file_mode_bits(&bak_path).unwrap(), 0o640);
        assert_eq!(writer.bytes_written(), 12);

        let large = format!("{}\n", "R".repeat(250));
        writer.write_record(large.as_bytes()).unwrap();
        assert_eq!(writer.rotations(), 1);
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), "root-active\n");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), large);

        // 2) Under explicitly supported non-root dev policy, compliant (0o640) root-owned active & backup logs are trusted.
        let dev_dir = TempDir::new("dev-sees-root");
        let dev_log = dev_dir.log();
        let dev_bak = backup_path_for(&dev_log);
        fs::write(&dev_log, b"dev-root-active\n").unwrap();
        fs::write(&dev_bak, b"dev-root-backup\n").unwrap();
        fs::set_permissions(&dev_log, Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(&dev_bak, Permissions::from_mode(0o640)).unwrap();

        let dev_policy = OwnerPolicy {
            effective_uid: unsafe { geteuid().max(1000) },
            dir_uid_override: None,
            active_uid_override: Some(0),
            backup_uid_override: Some(0),
            fail_tighten_kind: None,
        };
        let mut dev_writer = LogWriter::open_internal(&dev_log, 0o640, 256, 1, dev_policy).unwrap();
        dev_writer.write_record(b"appended\n").unwrap();
        assert_eq!(
            fs::read_to_string(&dev_log).unwrap(),
            "dev-root-active\nappended\n"
        );
    }

    #[test]
    fn rejects_unexpected_owner_active_and_backup_without_chmod_or_write() {
        // 1) Root daemon (euid == 0) rejects a real non-root file on disk using actual meta.uid() (or non-root override if running as uid 0).
        let dir = TempDir::new("untrusted-active");
        let log_path = dir.log();
        let bak_path = backup_path_for(&log_path);
        fs::write(&log_path, b"attacker-active\n").unwrap();
        fs::set_permissions(&log_path, Permissions::from_mode(0o666)).unwrap();

        let real_uid = unsafe { geteuid() };
        let attacker_uid_for_root_test = if real_uid != 0 { None } else { Some(65534) };
        let root_policy = OwnerPolicy {
            effective_uid: 0,
            dir_uid_override: Some(0),
            active_uid_override: attacker_uid_for_root_test,
            backup_uid_override: Some(0),
            fail_tighten_kind: None,
        };
        let err = LogWriter::open_internal(&log_path, 0o640, 256, 1, root_policy)
            .err()
            .expect("untrusted active owner must be rejected");
        assert!(matches!(err, DownError::InvalidInput(msg) if msg.contains("untrusted user")));
        // Attacker file must not be chmodded, truncated, or modified.
        assert_eq!(file_mode_bits(&log_path).unwrap(), 0o666);
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "attacker-active\n");

        // 2) Unexpected owner on backup file on startup must be rejected before chmod/active creation.
        fs::remove_file(&log_path).unwrap();
        fs::write(&bak_path, b"attacker-backup\n").unwrap();
        fs::set_permissions(&bak_path, Permissions::from_mode(0o666)).unwrap();
        let bad_bak_policy = OwnerPolicy {
            effective_uid: unsafe { geteuid().max(1000) },
            dir_uid_override: None,
            active_uid_override: None,
            backup_uid_override: Some(65534),
            fail_tighten_kind: None,
        };
        let bak_err = LogWriter::open_internal(&log_path, 0o640, 256, 1, bad_bak_policy)
            .err()
            .expect("untrusted backup owner must be rejected");
        assert!(matches!(bak_err, DownError::InvalidInput(msg) if msg.contains("untrusted user")));
        assert_eq!(file_mode_bits(&bak_path).unwrap(), 0o666);
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), "attacker-backup\n");
        assert!(!log_path.exists());

        // 3) Unexpected backup file dropped before rotation fails closed without chmod or overwriting backup.
        fs::remove_file(&bak_path).unwrap();
        let mut live = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let fill = format!("{}\n", "L".repeat(200));
        live.write_record(fill.as_bytes()).unwrap();
        fs::write(&bak_path, b"victim-bak\n").unwrap();
        fs::set_permissions(&bak_path, Permissions::from_mode(0o666)).unwrap();
        live.set_owner_policy(bad_bak_policy);
        let rot_err = live.write_record(fill.as_bytes()).unwrap_err();
        assert!(matches!(rot_err, DownError::InvalidInput(_)));
        assert_eq!(live.rotations(), 0);
        assert_eq!(file_mode_bits(&bak_path).unwrap(), 0o666);
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), "victim-bak\n");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), fill);
    }

    #[test]
    fn enforces_parent_directory_group_world_sticky_and_owner_trust() {
        // 1) World-writable non-sticky directory (0o777) must fail closed without creating files.
        let dir_ww = TempDir::new("parent-ww");
        fs::set_permissions(&dir_ww.path, Permissions::from_mode(0o777)).unwrap();
        let ww_log = dir_ww.log();
        assert!(matches!(
            LogWriter::open(&ww_log, 0o640, 256),
            Err(DownError::InvalidInput(msg)) if msg.contains("world-writable")
        ));
        assert!(!ww_log.exists());

        // 2) World-writable sticky directory (0o1777, matching `/var/log -> ../tmp`) is allowed and rotates cleanly.
        let dir_sticky = TempDir::new("parent-sticky");
        fs::set_permissions(&dir_sticky.path, Permissions::from_mode(0o1777)).unwrap();
        let sticky_log = dir_sticky.log();
        let sticky_bak = backup_path_for(&sticky_log);
        let mut w_sticky = LogWriter::open(&sticky_log, 0o640, 256).unwrap();
        let rec = format!("{}\n", "S".repeat(200));
        w_sticky.write_record(rec.as_bytes()).unwrap();
        w_sticky.write_record(rec.as_bytes()).unwrap();
        assert_eq!(w_sticky.rotations(), 1);
        assert_eq!(fs::read_to_string(&sticky_bak).unwrap(), rec);

        // 3) Group-writable non-sticky directories (0o770 and 0o775) must be rejected without touching files.
        for bad_mode in [0o770, 0o775] {
            let dir_gw = TempDir::new("parent-gw");
            fs::set_permissions(&dir_gw.path, Permissions::from_mode(bad_mode)).unwrap();
            let gw_log = dir_gw.log();
            assert!(matches!(
                LogWriter::open(&gw_log, 0o640, 256),
                Err(DownError::InvalidInput(msg)) if msg.contains("group-writable")
            ));
            assert!(!gw_log.exists());
        }

        // 4) Parent owned by an unexpected user is rejected without creating files.
        let dir_owner = TempDir::new("parent-bad-owner");
        let owner_log = dir_owner.log();
        let bad_dir_policy = OwnerPolicy {
            effective_uid: unsafe { geteuid().max(1000) },
            dir_uid_override: Some(65534),
            active_uid_override: None,
            backup_uid_override: None,
            fail_tighten_kind: None,
        };
        assert!(matches!(
            LogWriter::open_internal(&owner_log, 0o640, 256, 1, bad_dir_policy),
            Err(DownError::InvalidInput(msg)) if msg.contains("untrusted user")
        ));
        assert!(!owner_log.exists());
    }

    #[test]
    fn refuses_symlink_backup_and_permission_tightening_failure_safely() {
        // 1) Symlink at backup path `.1` is refused on startup AND prior to rotation without modifying target.
        let dir_bak = TempDir::new("sym-bak");
        let log_path = dir_bak.log();
        let bak_path = backup_path_for(&log_path);
        let bak_target = dir_bak.path.join("victim-target.txt");
        fs::write(&bak_target, b"keep-victim\n").unwrap();
        symlink(&bak_target, &bak_path).unwrap();

        assert!(matches!(
            LogWriter::open(&log_path, 0o640, 256),
            Err(DownError::InvalidInput(msg)) if msg.contains("symlink")
        ));
        assert!(!log_path.exists());
        assert_eq!(fs::read_to_string(&bak_target).unwrap(), "keep-victim\n");
        fs::remove_file(&bak_path).unwrap();

        // Symlink introduced before rotation must also abort rotation without harming target.
        let mut live = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let fill = format!("{}\n", "T".repeat(200));
        live.write_record(fill.as_bytes()).unwrap();
        symlink(&bak_target, &bak_path).unwrap();
        assert!(matches!(
            live.write_record(fill.as_bytes()),
            Err(DownError::InvalidInput(msg)) if msg.contains("symlink")
        ));
        assert_eq!(live.rotations(), 0);
        assert_eq!(fs::read_to_string(&bak_target).unwrap(), "keep-victim\n");
        assert_eq!(fs::read_to_string(&log_path).unwrap(), fill);

        // 2) Permission-tightening failure on startup active (0o644) or backup (0o644) fails closed cleanly.
        let dir_chmod = TempDir::new("tighten-fail");
        let chmod_log = dir_chmod.log();
        let chmod_bak = backup_path_for(&chmod_log);
        fs::write(&chmod_log, b"existing-active\n").unwrap();
        fs::write(&chmod_bak, b"existing-backup\n").unwrap();
        fs::set_permissions(&chmod_log, Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&chmod_bak, Permissions::from_mode(0o644)).unwrap();

        let fail_tighten_policy = OwnerPolicy {
            effective_uid: unsafe { geteuid() },
            dir_uid_override: None,
            active_uid_override: None,
            backup_uid_override: None,
            fail_tighten_kind: Some(ErrorKind::PermissionDenied),
        };
        let chmod_err = LogWriter::open_internal(&chmod_log, 0o640, 256, 1, fail_tighten_policy)
            .err()
            .expect("chmod failure must fail closed");
        assert!(matches!(
            chmod_err,
            DownError::Io(ref err) if err.kind() == ErrorKind::PermissionDenied
        ));
        assert_eq!(file_mode_bits(&chmod_log).unwrap(), 0o644);
        assert_eq!(file_mode_bits(&chmod_bak).unwrap(), 0o644);
        assert_eq!(fs::read_to_string(&chmod_log).unwrap(), "existing-active\n");
        assert_eq!(fs::read_to_string(&chmod_bak).unwrap(), "existing-backup\n");
    }

    #[test]
    fn post_rotation_partial_write_reconciles_before_next_append() {
        let dir = TempDir::new("post-rot-partial");
        let log_path = dir.log();
        let backup_path = backup_path_for(&log_path);

        let mut writer = LogWriter::open(&log_path, 0o640, 256).unwrap();
        let first = format!("fill-{}\n", "M".repeat(234)); // 240 B
        assert_eq!(first.len(), 240);
        writer.write_record(first.as_bytes()).unwrap();

        // Next 60-byte record triggers rotation #1 cleanly, then fails after appending 30 partial bytes.
        let trigger = format!("trig-{}\n", "N".repeat(54)); // 60 B
        assert_eq!(trigger.len(), 60);
        writer.set_fault(Some(RotationFault::PartialWriteThenError {
            partial_len: 30,
            error_kind: ErrorKind::Other,
            fail_metadata_kind: None,
        }));
        assert!(matches!(
            writer.write_record(trigger.as_bytes()),
            Err(DownError::Io(_))
        ));
        assert_eq!(writer.rotations(), 1);
        assert!(writer.accounting_verified());
        assert_eq!(writer.bytes_written(), 30);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 30);
        assert_eq!(fs::metadata(&backup_path).unwrap().len(), 240);

        // Next 230-byte record sees 30 + 230 = 260 > 256 and rotates cleanly rather than overflowing 256!
        let next_big = format!("next-{}\n", "P".repeat(224)); // 230 B
        assert_eq!(next_big.len(), 230);
        writer.write_record(next_big.as_bytes()).unwrap();
        assert_eq!(writer.rotations(), 2);
        assert_eq!(writer.bytes_written(), 230);
        assert!(fs::metadata(&log_path).unwrap().len() <= 256);
        assert!(fs::metadata(&backup_path).unwrap().len() <= 256);
        assert_eq!(fs::metadata(&backup_path).unwrap().len(), 30);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 230);
    }
}
