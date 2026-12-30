//! Fixed-capacity unit state table, two-phase `/run/down/state/<id>.meta` persistence,
//! fail-closed Phase 1 recovery, and strict 10-state transition model.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use down_runtime::config::{ConfigOptions, KeyValueConfig};
use down_runtime::error::{DownError, Result};
use down_runtime::sysinfo::read_proc_starttime;

use crate::manifest::{MAX_SERVICE_ID_LEN, ServiceManifest, validate_service_id};
use crate::process::LaunchOptions;
use crate::sys::{
    self, ExitDisposition, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK, O_RDONLY,
    O_RDWR, O_TRUNC, O_WRONLY,
};

pub const MAX_FAILURE_RING: usize = 20;
pub const STREAM_LINE_BUF_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    pub run_dir: PathBuf,
    pub state_dir: PathBuf,
    pub lock_path: PathBuf,
    pub svcmgr_sock: PathBuf,
    pub notify_sock: PathBuf,
    pub log_sock: PathBuf,
    pub require_root_owned: bool,
}

impl RuntimePaths {
    pub fn production() -> Self {
        Self {
            run_dir: PathBuf::from("/run/down"),
            state_dir: PathBuf::from("/run/down/state"),
            lock_path: PathBuf::from("/run/down/svcmgr.lock"),
            svcmgr_sock: PathBuf::from("/run/down/svcmgr.sock"),
            notify_sock: PathBuf::from("/run/down/notify.sock"),
            log_sock: PathBuf::from("/run/down/log.sock"),
            require_root_owned: true,
        }
    }

    pub fn in_dir(base: &Path) -> Self {
        Self {
            run_dir: base.to_path_buf(),
            state_dir: base.join("state"),
            lock_path: base.join("svcmgr.lock"),
            svcmgr_sock: base.join("svcmgr.sock"),
            notify_sock: base.join("notify.sock"),
            log_sock: base.join("log.sock"),
            require_root_owned: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Inactive,
    Queued,
    Starting,
    Running,
    Ready,
    Stopping,
    Stopped,
    Failed,
    Restarting,
    Quarantined,
}

impl ServiceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "Inactive",
            Self::Queued => "Queued",
            Self::Starting => "Starting",
            Self::Running => "Running",
            Self::Ready => "Ready",
            Self::Stopping => "Stopping",
            Self::Stopped => "Stopped",
            Self::Failed => "Failed",
            Self::Restarting => "Restarting",
            Self::Quarantined => "Quarantined",
        }
    }

    pub fn is_settled_for_wants(self) -> bool {
        matches!(
            self,
            Self::Inactive | Self::Ready | Self::Stopped | Self::Failed | Self::Quarantined
        )
    }

    pub fn is_active_process_state(self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Running | Self::Ready | Self::Stopping
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaPhase {
    Launching,
    Forked,
    Running,
}

impl MetaPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Launching => "launching",
            Self::Forked => "forked",
            Self::Running => "running",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "launching" => Some(Self::Launching),
            "forked" => Some(Self::Forked),
            "running" => Some(Self::Running),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMetaRecord {
    pub service_id: String,
    pub phase: MetaPhase,
    pub generation: u64,
    pub parent_mgr_pid: i32,
    pub parent_mgr_starttime: u64,
    pub exec_path: String,
    pub managed_sockets: Vec<String>,
    pub started_monotonic_ns: u64,
    pub pid: Option<i32>,
    pub pgid: Option<i32>,
    pub starttime: Option<u64>,
}

impl StateMetaRecord {
    pub fn serialize(&self) -> String {
        let mut out = format!(
            "SERVICE_ID={}\nPHASE={}\nGENERATION={}\nPARENT_MGR_PID={}\nPARENT_MGR_STARTTIME={}\nEXEC_PATH={}\nMANAGED_SOCKET={}\nSTARTED_MONOTONIC_NS={}\n",
            self.service_id,
            self.phase.as_str(),
            self.generation,
            self.parent_mgr_pid,
            self.parent_mgr_starttime,
            self.exec_path,
            self.managed_sockets.join(","),
            self.started_monotonic_ns
        );
        if let (Some(pid), Some(pgid), Some(st)) = (self.pid, self.pgid, self.starttime) {
            out.push_str(&format!("PID={pid}\nPGID={pgid}\nSTARTTIME={st}\n"));
        }
        out
    }

    pub fn parse(raw: &str, expected_service_id: &str) -> Result<Self> {
        let cfg = KeyValueConfig::parse_str_with_options(
            raw,
            ConfigOptions {
                allow_duplicates: false,
                max_bytes: 8 * 1024,
            },
        )?;
        let sid = cfg.get("SERVICE_ID").ok_or(DownError::Config {
            line: 0,
            message: "missing SERVICE_ID in .meta".to_string(),
        })?;
        if sid != expected_service_id {
            return Err(DownError::Config {
                line: 0,
                message: format!(".meta SERVICE_ID '{sid}' mismatches '{expected_service_id}'"),
            });
        }
        let phase_raw = cfg.get("PHASE").ok_or(DownError::Config {
            line: 0,
            message: "missing PHASE in .meta".to_string(),
        })?;
        let phase = MetaPhase::parse(phase_raw).ok_or_else(|| DownError::Config {
            line: 0,
            message: format!("invalid PHASE '{phase_raw}'"),
        })?;
        let generation = cfg.get_u64("GENERATION")?.ok_or(DownError::Config {
            line: 0,
            message: "missing GENERATION".to_string(),
        })?;
        let parent_mgr_pid_u64 = cfg.get_u64("PARENT_MGR_PID")?.ok_or(DownError::Config {
            line: 0,
            message: "missing PARENT_MGR_PID".to_string(),
        })?;
        let parent_mgr_pid = i32::try_from(parent_mgr_pid_u64).map_err(|_| DownError::Config {
            line: 0,
            message: "PARENT_MGR_PID overflow".to_string(),
        })?;
        let parent_mgr_starttime =
            cfg.get_u64("PARENT_MGR_STARTTIME")?
                .ok_or(DownError::Config {
                    line: 0,
                    message: "missing PARENT_MGR_STARTTIME".to_string(),
                })?;
        let exec_path = cfg
            .get("EXEC_PATH")
            .ok_or(DownError::Config {
                line: 0,
                message: "missing EXEC_PATH".to_string(),
            })?
            .to_string();
        let managed_sockets = cfg
            .get("MANAGED_SOCKET")
            .unwrap_or("")
            .split(',')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let started_monotonic_ns =
            cfg.get_u64("STARTED_MONOTONIC_NS")?
                .ok_or(DownError::Config {
                    line: 0,
                    message: "missing STARTED_MONOTONIC_NS".to_string(),
                })?;

        let (pid, pgid, starttime) = match (
            cfg.get_u64("PID")?,
            cfg.get_u64("PGID")?,
            cfg.get_u64("STARTTIME")?,
        ) {
            (Some(p), Some(pg), Some(st)) => {
                let p_i32 = i32::try_from(p).map_err(|_| DownError::Config {
                    line: 0,
                    message: "PID overflow".to_string(),
                })?;
                let pg_i32 = i32::try_from(pg).map_err(|_| DownError::Config {
                    line: 0,
                    message: "PGID overflow".to_string(),
                })?;
                if p_i32 <= 0 || pg_i32 <= 0 || st == 0 {
                    return Err(DownError::Config {
                        line: 0,
                        message: "PID/PGID/STARTTIME must be positive".to_string(),
                    });
                }
                (Some(p_i32), Some(pg_i32), Some(st))
            }
            (None, None, None) => {
                if matches!(phase, MetaPhase::Forked | MetaPhase::Running) {
                    return Err(DownError::Config {
                        line: 0,
                        message: format!(
                            "PHASE={} requires PID, PGID, and STARTTIME",
                            phase.as_str()
                        ),
                    });
                }
                (None, None, None)
            }
            _ => {
                return Err(DownError::Config {
                    line: 0,
                    message: "incomplete PID/PGID/STARTTIME tuple in .meta".to_string(),
                });
            }
        };

        Ok(Self {
            service_id: sid.to_string(),
            phase,
            generation,
            parent_mgr_pid,
            parent_mgr_starttime,
            exec_path,
            managed_sockets,
            started_monotonic_ns,
            pid,
            pgid,
            starttime,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    None,
    PreExecRestartLimit,
    ProcessTreeUnverifiedPhase1,
    AmbiguousExecConfirmation,
    PidRecycledSocketUncertain,
    PidRecycledTreeUnverified,
    StaleSocketOwnershipUncertain,
    UnownedManagedSocket,
    CorruptStateMeta,
    MetaUpdateFailed,
}

impl QuarantineReason {
    pub fn code(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::PreExecRestartLimit => "PRE_EXEC_RESTART_LIMIT",
            Self::ProcessTreeUnverifiedPhase1 => "PROCESS_TREE_UNVERIFIED_PHASE1",
            Self::AmbiguousExecConfirmation => "AMBIGUOUS_EXEC_CONFIRMATION",
            Self::PidRecycledSocketUncertain => "PID_RECYCLED_SOCKET_UNCERTAIN",
            Self::PidRecycledTreeUnverified => "PID_RECYCLED_TREE_UNVERIFIED",
            Self::StaleSocketOwnershipUncertain => "STALE_SOCKET_OWNERSHIP_UNCERTAIN",
            Self::UnownedManagedSocket => "UNOWNED_MANAGED_SOCKET",
            Self::CorruptStateMeta => "CORRUPT_STATE_META",
            Self::MetaUpdateFailed => "META_UPDATE_FAILED",
        }
    }

    pub fn requires_unverified_tree_ack(self) -> bool {
        matches!(
            self,
            Self::ProcessTreeUnverifiedPhase1
                | Self::AmbiguousExecConfirmation
                | Self::PidRecycledSocketUncertain
                | Self::PidRecycledTreeUnverified
                | Self::StaleSocketOwnershipUncertain
                | Self::CorruptStateMeta
                | Self::MetaUpdateFailed
        )
    }
}

#[derive(Debug, Clone)]
pub struct LineBuffer {
    buf: [u8; STREAM_LINE_BUF_BYTES],
    len: usize,
}

impl Default for LineBuffer {
    fn default() -> Self {
        Self {
            buf: [0u8; STREAM_LINE_BUF_BYTES],
            len: 0,
        }
    }
}

impl LineBuffer {
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Appends raw pipe bytes into the fixed `512`-byte buffer and calls `on_line`
    /// for each complete `\n`-delimited or `512`-byte full line.
    pub fn push_bytes(&mut self, data: &[u8], mut on_line: impl FnMut(&str)) {
        for &b in data {
            if b == b'\n' {
                if self.len > 0 {
                    let s = String::from_utf8_lossy(&self.buf[..self.len]);
                    on_line(s.trim_end_matches('\r'));
                    self.len = 0;
                }
                continue;
            }
            if b == 0 {
                continue;
            }
            self.buf[self.len] = b;
            self.len += 1;
            if self.len == STREAM_LINE_BUF_BYTES {
                let s = String::from_utf8_lossy(&self.buf[..self.len]);
                on_line(s.trim_end_matches('\r'));
                self.len = 0;
            }
        }
    }

    pub fn flush(&mut self, mut on_line: impl FnMut(&str)) {
        if self.len > 0 {
            let s = String::from_utf8_lossy(&self.buf[..self.len]);
            on_line(s.trim_end_matches('\r'));
            self.len = 0;
        }
    }
}

#[derive(Debug)]
pub struct UnitSlot {
    pub manifest: ServiceManifest,
    pub state: ServiceState,
    pub pid: Option<i32>,
    pub pgid: Option<i32>,
    pub starttime: Option<u64>,
    pub pidfd: Option<OwnedFd>,
    pub generation: u64,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub failure_ring_ms: VecDeque<u64>,
    pub last_exit: Option<ExitDisposition>,
    pub quarantine_reason: QuarantineReason,
    pub meta_retained: bool,
    pub ready_since_ms: Option<u64>,
    pub health_reset_armed: bool,
    pub execution_may_have_occurred: bool,
    pub exec_eof_observed: bool,
    pub exec_timeout_triggered: bool,
    pub pre_gate_abort_pending: bool,
    pub stop_sigkill_sent: bool,
    pub pending_launch_options: LaunchOptions,
    pub exec_errno_buf: [u8; 4],
    pub exec_errno_len: usize,
    pub exec_rd: Option<OwnedFd>,
    pub stdout_rd: Option<OwnedFd>,
    pub stderr_rd: Option<OwnedFd>,
    pub stdout_buf: LineBuffer,
    pub stderr_buf: LineBuffer,
    pub dropped_log_lines: u64,
    pub dropped_log_bytes: u64,
    pub drop_notice_pending: bool,
}

impl UnitSlot {
    pub fn new(manifest: ServiceManifest) -> Self {
        Self {
            manifest,
            state: ServiceState::Inactive,
            pid: None,
            pgid: None,
            starttime: None,
            pidfd: None,
            generation: 0,
            restarts: 0,
            consecutive_failures: 0,
            failure_ring_ms: VecDeque::with_capacity(MAX_FAILURE_RING),
            last_exit: None,
            quarantine_reason: QuarantineReason::None,
            meta_retained: false,
            ready_since_ms: None,
            health_reset_armed: false,
            execution_may_have_occurred: false,
            exec_eof_observed: false,
            exec_timeout_triggered: false,
            pre_gate_abort_pending: false,
            stop_sigkill_sent: false,
            pending_launch_options: LaunchOptions::default(),
            exec_errno_buf: [0; 4],
            exec_errno_len: 0,
            exec_rd: None,
            stdout_rd: None,
            stderr_rd: None,
            stdout_buf: LineBuffer::default(),
            stderr_buf: LineBuffer::default(),
            dropped_log_lines: 0,
            dropped_log_bytes: 0,
            drop_notice_pending: false,
        }
    }

    pub fn clear_process_handles(&mut self) {
        self.exec_rd = None;
        self.stdout_rd = None;
        self.stderr_rd = None;
        self.pidfd = None;
        self.pid = None;
        self.pgid = None;
        self.starttime = None;
        self.exec_eof_observed = false;
        self.pre_gate_abort_pending = false;
        self.exec_errno_len = 0;
        self.exec_errno_buf = [0; 4];
        self.ready_since_ms = None;
        self.health_reset_armed = false;
    }

    pub fn record_failure_timestamp(&mut self, now_ms: u64) -> bool {
        let window_ms = self.manifest.restart_window_secs.saturating_mul(1000);
        while let Some(&front) = self.failure_ring_ms.front() {
            if now_ms.saturating_sub(front) > window_ms {
                self.failure_ring_ms.pop_front();
            } else {
                break;
            }
        }
        if self.failure_ring_ms.len() >= MAX_FAILURE_RING {
            self.failure_ring_ms.pop_front();
        }
        self.failure_ring_ms.push_back(now_ms);
        (self.failure_ring_ms.len() as u32) > self.manifest.restart_limit
    }

    pub fn next_backoff_ms(&self) -> u64 {
        let shift = self.consecutive_failures.saturating_sub(1).min(10);
        let scaled = self.manifest.restart_delay_ms.saturating_mul(1u64 << shift);
        let cap = self.manifest.restart_delay_ms.max(5_000);
        scaled.min(cap)
    }
}

/// Manages `/run/down/`, `svcmgr.lock`, `state/*.meta`, and `MANAGED_SOCKET` presence checks.
pub struct RuntimeStore {
    pub paths: RuntimePaths,
    run_dirfd: OwnedFd,
    state_dirfd: OwnedFd,
    _lock_fd: OwnedFd,
    pub mgr_pid: i32,
    pub mgr_starttime: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryDirective {
    /// Clean pre-fork/pre-exec slot ready for normal launch (`Inactive`).
    CleanReady,
    /// Verified live process surviving across manager crash; parent must signal & stop before quarantine.
    LiveSurvivorToStopAndQuarantine {
        pid: i32,
        pgid: i32,
        starttime: u64,
        reason: QuarantineReason,
        detail: String,
    },
    /// Unit must immediately enter `Quarantined` without executing or unlinking sockets/meta.
    Quarantine {
        reason: QuarantineReason,
        retain_meta: bool,
        detail: String,
    },
}

impl RuntimeStore {
    pub fn open_and_lock(paths: RuntimePaths) -> Result<Self> {
        ensure_dir_secure(&paths.run_dir, 0o755, paths.require_root_owned)?;
        let run_dirfd = open_dir_nofollow(&paths.run_dir, paths.require_root_owned, 0o022)?;

        let lock_fd = open_lock_nofollow(&run_dirfd, "svcmgr.lock", paths.require_root_owned)?;
        sys::flock_nonblocking(&lock_fd).map_err(|err| {
            DownError::Io(std::io::Error::new(
                err.kind(),
                format!("cannot lock '{}': {err}", paths.lock_path.display()),
            ))
        })?;

        ensure_dir_secure(&paths.state_dir, 0o700, paths.require_root_owned)?;
        let state_dirfd = open_dir_nofollow(&paths.state_dir, paths.require_root_owned, 0o077)?;

        let mgr_pid = std::process::id() as i32;
        let mgr_starttime = read_proc_starttime(mgr_pid)?;

        Ok(Self {
            paths,
            run_dirfd,
            state_dirfd,
            _lock_fd: lock_fd,
            mgr_pid,
            mgr_starttime,
        })
    }

    pub fn unlink_manager_socket(&self, name: &str) {
        if matches!(name, "svcmgr.sock" | "notify.sock") {
            let _ = sys::unlinkat_checked(self.run_dirfd.as_raw_fd(), name);
        }
    }

    pub fn check_managed_sockets_absent(&self, manifest: &ServiceManifest) -> Option<String> {
        for filename in manifest.managed_socket_filenames() {
            match sys::path_exists_nofollow(self.run_dirfd.as_raw_fd(), filename) {
                Ok(false) => {}
                Ok(true) | Err(_) => return Some(format!("/run/down/{filename}")),
            }
        }
        None
    }

    pub fn write_meta_atomic(&self, record: &StateMetaRecord) -> Result<()> {
        validate_service_id(&record.service_id)?;
        let final_name = format!("{}.meta", record.service_id);
        let tmp_name = format!("{}.meta.tmp", record.service_id);
        let content = record.serialize();

        let fd = sys::openat_checked(
            self.state_dirfd.as_raw_fd(),
            &tmp_name,
            O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
            0o600,
        )?;
        sys::write_all_raw(fd.as_raw_fd(), content.as_bytes())?;
        sys::fsync_fd(&fd)?;
        drop(fd);

        sys::renameat_checked(
            self.state_dirfd.as_raw_fd(),
            &tmp_name,
            self.state_dirfd.as_raw_fd(),
            &final_name,
        )?;
        Ok(())
    }

    /// Removes `.meta` ONLY when allowed by the Metadata Deletion Gate:
    /// execution never occurred OR operator explicitly confirmed `RESET` override.
    pub fn remove_meta_if_present(&self, service_id: &str) -> Result<()> {
        validate_service_id(service_id)?;
        let name = format!("{service_id}.meta");
        match sys::unlinkat_checked(self.state_dirfd.as_raw_fd(), &name) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(2 /* ENOENT */) => Ok(()),
            Err(err) => Err(DownError::Io(err)),
        }
    }

    pub fn clean_stale_tmp_files(&self) -> Vec<String> {
        let mut cleaned = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.paths.state_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.ends_with(".meta.tmp")
                    && sys::unlinkat_checked(self.state_dirfd.as_raw_fd(), &name).is_ok()
                {
                    cleaned.push(name);
                }
            }
        }
        cleaned
    }

    pub fn meta_status(&self, service_id: &str) -> MetaStatus {
        let name = format!("{service_id}.meta");
        let fd = match sys::openat_checked(
            self.state_dirfd.as_raw_fd(),
            &name,
            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
            0,
        ) {
            Ok(fd) => fd,
            Err(err) if err.raw_os_error() == Some(2 /* ENOENT */) => return MetaStatus::Absent,
            Err(err) => return MetaStatus::Corrupt(format!("cannot open {name}: {err}")),
        };
        // SAFETY: `fd` is owned and wrapped cleanly in `File`.
        let mut file = unsafe { fs::File::from_raw_fd(fd.as_raw_fd()) };
        let res = (|| -> Result<StateMetaRecord> {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(DownError::InvalidInput("state .meta is not a regular file"));
            }
            if self.paths.require_root_owned && meta.uid() != 0 {
                return Err(DownError::InvalidInput("state .meta not owned by root"));
            }
            if meta.len() > 8192 {
                return Err(DownError::LimitExceeded {
                    what: "state .meta",
                    actual: meta.len() as usize,
                    limit: 8192,
                });
            }
            let mut buf = Vec::with_capacity(meta.len() as usize);
            file.by_ref().take(8193).read_to_end(&mut buf)?;
            let raw = String::from_utf8(buf).map_err(|_| DownError::InvalidInput("bad utf8"))?;
            StateMetaRecord::parse(&raw, service_id)
        })();
        // Prevent `File` from double-closing `fd` by forgetting the temporary handle while `OwnedFd` closes it.
        std::mem::forget(file);
        match res {
            Ok(rec) => MetaStatus::Valid(rec),
            Err(err) => MetaStatus::Corrupt(err.to_string()),
        }
    }

    /// Evaluates startup recovery rules Cases A–H for a manifest slot strictly fail-closed.
    pub fn evaluate_startup_recovery(&self, manifest: &ServiceManifest) -> RecoveryDirective {
        let occupied_sock = self.check_managed_sockets_absent(manifest);
        match self.meta_status(&manifest.service_id) {
            MetaStatus::Absent => {
                // Case H: MANAGED_SOCKET present with no valid .meta.
                if let Some(sock) = occupied_sock {
                    RecoveryDirective::Quarantine {
                        reason: QuarantineReason::UnownedManagedSocket,
                        retain_meta: false,
                        detail: format!(
                            "[UNOWNED_MANAGED_SOCKET] socket '{sock}' exists without state metadata"
                        ),
                    }
                } else {
                    RecoveryDirective::CleanReady
                }
            }
            MetaStatus::Corrupt(err) => {
                // Case F: Corrupt or incomplete .meta -> retain .meta & any socket, Quarantine.
                RecoveryDirective::Quarantine {
                    reason: QuarantineReason::CorruptStateMeta,
                    retain_meta: true,
                    detail: format!("[CORRUPT_STATE_META] {err}"),
                }
            }
            MetaStatus::Valid(rec) => match rec.phase {
                MetaPhase::Launching => {
                    // Case A/B: crashed before 'G' released execve.
                    if let Some(sock) = occupied_sock {
                        RecoveryDirective::Quarantine {
                            reason: QuarantineReason::UnownedManagedSocket,
                            retain_meta: true,
                            detail: format!(
                                "[UNOWNED_MANAGED_SOCKET] PHASE=launching found existing socket '{sock}'"
                            ),
                        }
                    } else {
                        let _ = self.remove_meta_if_present(&manifest.service_id);
                        RecoveryDirective::CleanReady
                    }
                }
                MetaPhase::Forked | MetaPhase::Running => {
                    // Cases C/D/E/G: 'G' may have released execve(). Check recorded PID/STARTTIME.
                    let pid = rec.pid.unwrap_or(0);
                    let pgid = rec.pgid.unwrap_or(pid);
                    let expected_st = rec.starttime.unwrap_or(0);
                    match read_proc_starttime(pid) {
                        Ok(actual_st) if actual_st == expected_st => {
                            let reason = if occupied_sock.is_some() {
                                QuarantineReason::StaleSocketOwnershipUncertain
                            } else {
                                QuarantineReason::ProcessTreeUnverifiedPhase1
                            };
                            RecoveryDirective::LiveSurvivorToStopAndQuarantine {
                                pid,
                                pgid,
                                starttime: expected_st,
                                reason,
                                detail: format!(
                                    "verified surviving {} PID={pid} STARTTIME={expected_st}; stopping survivor and quarantining",
                                    rec.phase.as_str()
                                ),
                            }
                        }
                        Ok(actual_st) => {
                            // Case G: PID recycled! NEVER signal recycled PID, NEVER delete .meta or auto-restart.
                            let (reason, tag) = if occupied_sock.is_some() {
                                (
                                    QuarantineReason::PidRecycledSocketUncertain,
                                    "[PID_RECYCLED_SOCKET_UNCERTAIN]",
                                )
                            } else {
                                (
                                    QuarantineReason::PidRecycledTreeUnverified,
                                    "[PID_RECYCLED_TREE_UNVERIFIED]",
                                )
                            };
                            RecoveryDirective::Quarantine {
                                reason,
                                retain_meta: true,
                                detail: format!(
                                    "{tag} recorded PID={pid} expected_starttime={expected_st} actual={actual_st}"
                                ),
                            }
                        }
                        Err(_) => {
                            // Original main PID no longer present: Phase 1 CANNOT prove descendant exit
                            // even when MANAGED_SOCKET is ENOENT! Retain .meta & Quarantine.
                            let (reason, tag) = if let Some(sock) = occupied_sock {
                                (
                                    QuarantineReason::StaleSocketOwnershipUncertain,
                                    format!("[STALE_SOCKET_OWNERSHIP_UNCERTAIN] socket '{sock}'"),
                                )
                            } else {
                                (
                                    QuarantineReason::ProcessTreeUnverifiedPhase1,
                                    "[PROCESS_TREE_UNVERIFIED_PHASE1]".to_string(),
                                )
                            };
                            RecoveryDirective::Quarantine {
                                reason,
                                retain_meta: true,
                                detail: format!(
                                    "{tag} main PID={pid} vanished across manager restart"
                                ),
                            }
                        }
                    }
                }
            },
        }
    }

    /// Evaluates orphaned `.meta` files in `/run/down/state/` whose manifests were removed.
    pub fn list_meta_service_ids(&self) -> Vec<String> {
        let mut ids = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.paths.state_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if let Some(stem) = name.strip_suffix(".meta")
                    && stem.len() <= MAX_SERVICE_ID_LEN
                    && validate_service_id(stem).is_ok()
                {
                    ids.push(stem.to_string());
                }
            }
        }
        ids.sort();
        ids
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaStatus {
    Absent,
    Valid(StateMetaRecord),
    Corrupt(String),
}

fn ensure_dir_secure(path: &Path, mode: u32, require_root: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(DownError::InvalidInput(
                    "runtime path exists and is not a directory",
                ));
            }
            if require_root && meta.uid() != 0 {
                return Err(DownError::InvalidInput(
                    "runtime directory must be owned by root",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            let meta = fs::symlink_metadata(path)?;
            if require_root && meta.uid() != 0 {
                return Err(DownError::InvalidInput(
                    "created runtime directory not owned by root",
                ));
            }
            Ok(())
        }
        Err(err) => Err(DownError::Io(err)),
    }
}

fn open_dir_nofollow(path: &Path, require_root: bool, forbid_mode_bits: u32) -> Result<OwnedFd> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
        .open(path)?;
    let meta = dir.metadata()?;
    if !meta.is_dir() {
        return Err(DownError::InvalidInput("expected directory"));
    }
    if require_root && meta.uid() != 0 {
        return Err(DownError::InvalidInput("directory not owned by root"));
    }
    if (meta.mode() & forbid_mode_bits) != 0 {
        return Err(DownError::InvalidInput(
            "directory permissions too permissive",
        ));
    }
    Ok(OwnedFd::from(dir))
}

fn open_lock_nofollow(run_dirfd: &OwnedFd, name: &str, require_root: bool) -> Result<OwnedFd> {
    let fd = sys::openat_checked(
        run_dirfd.as_raw_fd(),
        name,
        O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
        0o600,
    )?;
    let file = unsafe { fs::File::from_raw_fd(fd.as_raw_fd()) };
    let res = (|| -> Result<()> {
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(DownError::InvalidInput("lockfile is not regular file"));
        }
        if require_root && meta.uid() != 0 {
            return Err(DownError::InvalidInput("lockfile not owned by root"));
        }
        Ok(())
    })();
    std::mem::forget(file);
    res?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{ReadinessMode, RestartPolicy};
    use std::os::unix::net::UnixDatagram;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempRun {
        root: PathBuf,
        paths: RuntimePaths,
    }

    impl TempRun {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "down-svcmgr-state-{name}-{}-{nanos}",
                std::process::id()
            ));
            let paths = RuntimePaths::in_dir(&root);
            Self { root, paths }
        }
    }

    impl Drop for TempRun {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn test_manifest(id: &str, sockets: &[&str]) -> ServiceManifest {
        ServiceManifest {
            service_id: id.to_string(),
            exec: "/bin/true".to_string(),
            arguments: Vec::new(),
            readiness_mode: ReadinessMode::Notify,
            depends_on: Vec::new(),
            wants: Vec::new(),
            required: false,
            start_timeout_ms: 5000,
            stop_timeout_ms: 2000,
            restart_policy: RestartPolicy::OnFailure,
            restart_limit: 5,
            restart_window_secs: 30,
            restart_delay_ms: 250,
            user: "root".to_string(),
            group: "root".to_string(),
            uid: 0,
            gid: 0,
            supplementary_gids: vec![0],
            managed_sockets: sockets.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn atomic_two_phase_meta_round_trip_and_lock_exclusivity() {
        let tr = TempRun::new("meta-lock");
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();

        // Second manager opening same runtime dir must fail on flock(LOCK_EX|LOCK_NB).
        assert!(RuntimeStore::open_and_lock(tr.paths.clone()).is_err());

        let m = test_manifest("svc-a", &["/run/down/svc-a.sock"]);
        let rec1 = StateMetaRecord {
            service_id: "svc-a".into(),
            phase: MetaPhase::Launching,
            generation: 1,
            parent_mgr_pid: store.mgr_pid,
            parent_mgr_starttime: store.mgr_starttime,
            exec_path: m.exec.clone(),
            managed_sockets: m.managed_sockets.clone(),
            started_monotonic_ns: 100,
            pid: None,
            pgid: None,
            starttime: None,
        };
        store.write_meta_atomic(&rec1).unwrap();
        let rec2 = StateMetaRecord {
            phase: MetaPhase::Running,
            pid: Some(std::process::id() as i32),
            pgid: Some(std::process::id() as i32),
            starttime: Some(read_proc_starttime(std::process::id() as i32).unwrap()),
            ..rec1
        };
        store.write_meta_atomic(&rec2).unwrap();

        match store.meta_status("svc-a") {
            MetaStatus::Valid(loaded) => {
                assert_eq!(loaded.phase, MetaPhase::Running);
                assert_eq!(loaded.pid, Some(std::process::id() as i32));
            }
            other => panic!("unexpected meta status: {other:?}"),
        }
    }

    #[test]
    fn recovery_cases_a_through_h_enforce_fail_closed_phase1_policy() {
        let tr = TempRun::new("cases");
        let store = RuntimeStore::open_and_lock(tr.paths.clone()).unwrap();

        // Case A/B: launching + ENOENT socket cleans .meta -> CleanReady
        let ma = test_manifest("case-a", &["/run/down/case-a.sock"]);
        store
            .write_meta_atomic(&StateMetaRecord {
                service_id: "case-a".into(),
                phase: MetaPhase::Launching,
                generation: 1,
                parent_mgr_pid: store.mgr_pid,
                parent_mgr_starttime: store.mgr_starttime,
                exec_path: "/bin/true".into(),
                managed_sockets: vec!["/run/down/case-a.sock".into()],
                started_monotonic_ns: 1,
                pid: None,
                pgid: None,
                starttime: None,
            })
            .unwrap();
        assert_eq!(
            store.evaluate_startup_recovery(&ma),
            RecoveryDirective::CleanReady
        );
        assert_eq!(store.meta_status("case-a"), MetaStatus::Absent);

        // Case C/D/E with vanished PID & ABSENT socket MUST still retain .meta & Quarantine!
        let mc = test_manifest("case-c", &["/run/down/case-c.sock"]);
        store
            .write_meta_atomic(&StateMetaRecord {
                service_id: "case-c".into(),
                phase: MetaPhase::Forked,
                generation: 1,
                parent_mgr_pid: store.mgr_pid,
                parent_mgr_starttime: store.mgr_starttime,
                exec_path: "/bin/true".into(),
                managed_sockets: vec!["/run/down/case-c.sock".into()],
                started_monotonic_ns: 1,
                pid: Some(999_999_999),
                pgid: Some(999_999_999),
                starttime: Some(123),
            })
            .unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mc),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::ProcessTreeUnverifiedPhase1,
                retain_meta: true,
                ..
            }
        ));
        assert!(matches!(store.meta_status("case-c"), MetaStatus::Valid(_)));

        // Case G: PID exists (our own PID), wrong starttime, ABSENT socket -> PidRecycledTreeUnverified + retain .meta
        let mg = test_manifest("case-g", &["/run/down/case-g.sock"]);
        let self_pid = std::process::id() as i32;
        store
            .write_meta_atomic(&StateMetaRecord {
                service_id: "case-g".into(),
                phase: MetaPhase::Running,
                generation: 1,
                parent_mgr_pid: store.mgr_pid,
                parent_mgr_starttime: store.mgr_starttime,
                exec_path: "/bin/true".into(),
                managed_sockets: vec!["/run/down/case-g.sock".into()],
                started_monotonic_ns: 1,
                pid: Some(self_pid),
                pgid: Some(self_pid),
                starttime: Some(store.mgr_starttime.wrapping_add(99)),
            })
            .unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mg),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::PidRecycledTreeUnverified,
                retain_meta: true,
                ..
            }
        ));
        assert!(matches!(store.meta_status("case-g"), MetaStatus::Valid(_)));

        // Case H: unowned live MANAGED_SOCKET present without .meta -> Quarantine, NEVER unlink!
        let mh = test_manifest("case-h", &["/run/down/case-h.sock"]);
        let sock_path = tr.paths.run_dir.join("case-h.sock");
        let _dgram = UnixDatagram::bind(&sock_path).unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mh),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::UnownedManagedSocket,
                ..
            }
        ));
        assert!(sock_path.exists());

        // Case F: Corrupt .meta retained & Quarantine
        let mf = test_manifest("case-f", &[]);
        fs::write(tr.paths.state_dir.join("case-f.meta"), b"CORRUPT_LINE\n").unwrap();
        assert!(matches!(
            store.evaluate_startup_recovery(&mf),
            RecoveryDirective::Quarantine {
                reason: QuarantineReason::CorruptStateMeta,
                retain_meta: true,
                ..
            }
        ));
        assert!(tr.paths.state_dir.join("case-f.meta").exists());

        // Stale .meta.tmp cleaned cleanly without affecting .meta
        fs::write(tr.paths.state_dir.join("case-f.meta.tmp"), b"PARTIAL").unwrap();
        let cleaned = store.clean_stale_tmp_files();
        assert_eq!(cleaned, vec!["case-f.meta.tmp"]);
        assert!(tr.paths.state_dir.join("case-f.meta").exists());
    }

    #[test]
    fn line_buffer_splits_lines_and_chunks_at_512_bytes() {
        let mut lb = LineBuffer::default();
        let mut lines = Vec::new();
        lb.push_bytes(b"hello\r\nworld", |s| lines.push(s.to_string()));
        assert_eq!(lines, vec!["hello"]);
        let big = vec![b'A'; STREAM_LINE_BUF_BYTES + 10];
        lb.push_bytes(&big, |s| lines.push(s.to_string()));
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1].len(), STREAM_LINE_BUF_BYTES);
        lb.flush(|s| lines.push(s.to_string()));
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2].len(), 15);
    }
}
