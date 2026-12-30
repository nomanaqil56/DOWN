//! Linux cgroup v2 process containment hierarchy, pre-exec placement,
//! `cgroup.kill` subtree termination, `cgroup.events` drain verification,
//! and restart discovery (`docs/architecture/cgroup-v2-containment.md`).

use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use down_runtime::sysinfo::read_proc_starttime;

use crate::manifest::validate_service_id;
use crate::sys::{
    self, CGROUP2_SUPER_MAGIC, EEXIST, ENOENT, O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SYSFS_MAGIC,
};

pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const DOWN_CGROUP_PREFIX: &str = "/down";
pub const CGROUP_DRAIN_TIMEOUT_MS: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainmentMode {
    ActiveV2,
    DisabledFallbackPhase1,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CgroupFaultConfig {
    pub simulate_mount_unavailable: bool,
    pub simulate_mkdir_fail: bool,
    pub simulate_procs_write_fail: bool,
    pub simulate_placement_mismatch: bool,
    pub simulate_rmdir_ebusy: bool,
    pub simulate_cgroup_disappeared: bool,
    pub simulate_populated_stuck: bool,
    pub simulate_bad_hierarchy_perms: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupConfig {
    pub root_path: PathBuf,
    pub require_root_owned: bool,
    pub verify_cgroup2_magic: bool,
    pub mount_if_unmounted: bool,
    pub user_ns_disabled_override: Option<bool>,
    pub faults: CgroupFaultConfig,
}

impl CgroupConfig {
    pub fn production() -> Self {
        Self {
            root_path: PathBuf::from(DEFAULT_CGROUP_ROOT),
            require_root_owned: true,
            verify_cgroup2_magic: true,
            mount_if_unmounted: true,
            user_ns_disabled_override: None,
            faults: CgroupFaultConfig::default(),
        }
    }

    pub fn in_test_dir(root_path: impl Into<PathBuf>) -> Self {
        Self {
            root_path: root_path.into(),
            require_root_owned: false,
            verify_cgroup2_magic: false,
            mount_if_unmounted: false,
            user_ns_disabled_override: Some(true),
            faults: CgroupFaultConfig::default(),
        }
    }
}

#[derive(Debug)]
pub struct ServiceCgroup {
    pub service_id: String,
    pub cgroup_rel_path: String,
    pub dirfd: OwnedFd,
    pub procs_fd: OwnedFd,
    pub kill_fd: OwnedFd,
    pub events_fd: OwnedFd,
    mock_events: bool,
}

impl ServiceCgroup {
    pub fn events_fd(&self) -> BorrowedFd<'_> {
        self.events_fd.as_fd()
    }

    pub fn place_child_pid(&self, pid: i32, faults: &CgroupFaultConfig) -> io::Result<()> {
        if faults.simulate_procs_write_fail {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated cgroup.procs write failure",
            ));
        }
        if pid <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "child pid must be positive",
            ));
        }
        let line = format!("{pid}\n");
        sys::write_all_raw(self.procs_fd.as_raw_fd(), line.as_bytes())?;
        if self.mock_events {
            let ev_wr = sys::openat_checked(
                self.dirfd.as_raw_fd(),
                "cgroup.events",
                O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                0,
            )?;
            sys::write_all_raw(ev_wr.as_raw_fd(), b"populated 1\nfrozen 0\n")?;
        }
        Ok(())
    }

    /// Verifies all 4 pre-`'G'` cgroup placement invariants before committing `PHASE=forked` or `'G'`.
    pub fn verify_placement(
        &self,
        child_pid: i32,
        expected_starttime: u64,
        verify_kernel_cgrp: bool,
        faults: &CgroupFaultConfig,
    ) -> std::result::Result<(), String> {
        if faults.simulate_placement_mismatch {
            return Err("simulated pre-gate cgroup placement mismatch".to_string());
        }

        // 1. Check `cgroup.procs` contains `child_pid`.
        let pids = read_cgroup_procs_fd(&self.procs_fd)
            .map_err(|e| format!("failed reading service cgroup.procs: {e}"))?;
        if !pids.contains(&child_pid) {
            return Err(format!(
                "child PID={child_pid} missing from {}/cgroup.procs readback ({pids:?})",
                self.cgroup_rel_path
            ));
        }

        // 2. Check `/proc/<pid>/cgroup` matches `0::/down/services/<id>` when real cgroup2 is active.
        if verify_kernel_cgrp {
            let proc_cgrp = fs::read_to_string(format!("/proc/{child_pid}/cgroup"))
                .map_err(|e| format!("failed reading /proc/{child_pid}/cgroup: {e}"))?;
            let unified = parse_proc_cgroup_unified(&proc_cgrp).ok_or_else(|| {
                format!(
                    "missing unified v2 entry in /proc/{child_pid}/cgroup: {:?}",
                    proc_cgrp.trim()
                )
            })?;
            if unified != self.cgroup_rel_path {
                return Err(format!(
                    "/proc/{child_pid}/cgroup '{unified}' mismatches expected '{}'",
                    self.cgroup_rel_path
                ));
            }
        }

        // 3. Check `cgroup.events` explicitly shows `populated 1`.
        let populated = read_cgroup_events_populated(&self.events_fd)
            .map_err(|e| format!("failed reading cgroup.events on placement check: {e}"))?;
        if !populated {
            return Err(format!(
                "{}/cgroup.events reported populated 0 after placing PID={child_pid}",
                self.cgroup_rel_path
            ));
        }

        // 4. Confirm child `starttime` unchanged (rules out pre-attach exit race).
        let actual_st = read_proc_starttime(child_pid)
            .map_err(|e| format!("failed re-reading /proc/{child_pid}/stat starttime: {e}"))?;
        if actual_st != expected_starttime {
            return Err(format!(
                "PID={child_pid} starttime changed ({actual_st} != {expected_starttime}) during placement"
            ));
        }

        Ok(())
    }

    pub fn send_cgroup_kill(&self, faults: &CgroupFaultConfig) -> io::Result<()> {
        if faults.simulate_cgroup_disappeared {
            return Err(io::Error::from_raw_os_error(ENOENT));
        }
        sys::write_all_raw(self.kill_fd.as_raw_fd(), b"1")
    }

    pub fn is_populated(&self, faults: &CgroupFaultConfig) -> io::Result<bool> {
        if faults.simulate_cgroup_disappeared {
            return Err(io::Error::from_raw_os_error(ENOENT));
        }
        if faults.simulate_populated_stuck {
            return Ok(true);
        }
        read_cgroup_events_populated(&self.events_fd)
    }

    pub fn read_procs_pids(&self) -> io::Result<Vec<i32>> {
        read_cgroup_procs_fd(&self.procs_fd)
    }
}

pub struct CgroupRoot {
    pub config: CgroupConfig,
    pub mode: ContainmentMode,
    pub init_note: Option<String>,
    pub user_ns_disabled: bool,
    pub cap_last_cap: u32,
    pub available_controllers: Vec<String>,
    pub hierarchy_permissions_verified: bool,
    services_dirfd: Option<OwnedFd>,
    services_path: PathBuf,
}

impl CgroupRoot {
    /// Discovers, validates, optionally mounts `/sys/fs/cgroup`, enforces no-internal-process
    /// isolation by moving `down-svcmgr` into `down/manager/`, and exposes `services_dirfd`.
    /// Falls back fail-closed to `ContainmentMode::DisabledFallbackPhase1` on any prerequisite error.
    pub fn init(config: CgroupConfig, mgr_pid: i32) -> Self {
        let user_ns_disabled = config
            .user_ns_disabled_override
            .unwrap_or_else(sys::query_user_ns_disabled);
        let cap_last_cap = sys::query_cap_last_cap();

        match Self::try_init_v2(&config, mgr_pid, user_ns_disabled, cap_last_cap) {
            Ok(root) => root,
            Err(reason) => Self {
                services_path: config.root_path.join("down").join("services"),
                config,
                mode: ContainmentMode::DisabledFallbackPhase1,
                init_note: Some(reason),
                user_ns_disabled,
                cap_last_cap,
                available_controllers: Vec::new(),
                hierarchy_permissions_verified: false,
                services_dirfd: None,
            },
        }
    }

    fn try_init_v2(
        config: &CgroupConfig,
        mgr_pid: i32,
        user_ns_disabled: bool,
        cap_last_cap: u32,
    ) -> std::result::Result<Self, String> {
        if config.faults.simulate_mount_unavailable {
            return Err("[CGROUP2_UNAVAILABLE] simulated cgroup2 mount failure".to_string());
        }
        if config.faults.simulate_bad_hierarchy_perms {
            return Err(
                "[CGROUP2_UNSAFE_PERMISSIONS] simulated writable cgroup hierarchy permissions"
                    .to_string(),
            );
        }

        let mut root_fd = open_dir_checked(
            sys::AT_FDCWD,
            &config.root_path.to_string_lossy(),
            config.require_root_owned,
        )
        .map_err(|e| {
            format!(
                "[CGROUP2_UNAVAILABLE] open '{}': {e}",
                config.root_path.display()
            )
        })?;

        if config.verify_cgroup2_magic {
            let magic = sys::fstatfs_type(root_fd.as_raw_fd())
                .map_err(|e| format!("[CGROUP2_UNAVAILABLE] fstatfs: {e}"))?;
            if magic == SYSFS_MAGIC && config.mount_if_unmounted {
                let target = config.root_path.to_string_lossy();
                sys::mount_cgroup2(&target).map_err(|e| {
                    format!("[CGROUP2_UNAVAILABLE] mount -t cgroup2 {target} failed: {e}")
                })?;
                root_fd = open_dir_checked(sys::AT_FDCWD, &target, config.require_root_owned)
                    .map_err(|e| format!("[CGROUP2_UNAVAILABLE] reopen after mount: {e}"))?;
            }
            let final_magic = sys::fstatfs_type(root_fd.as_raw_fd())
                .map_err(|e| format!("[CGROUP2_UNAVAILABLE] fstatfs post-mount: {e}"))?;
            if final_magic != CGROUP2_SUPER_MAGIC {
                return Err(format!(
                    "[CGROUP2_UNAVAILABLE] '{}' filesystem magic {final_magic:#x} != cgroup2 ({CGROUP2_SUPER_MAGIC:#x})",
                    config.root_path.display()
                ));
            }
        }

        verify_control_file_perms(
            root_fd.as_raw_fd(),
            "cgroup.procs",
            config.require_root_owned,
        )?;

        let controllers_raw =
            read_small_rel_file(root_fd.as_raw_fd(), "cgroup.controllers").unwrap_or_default();
        let available_controllers: Vec<String> = controllers_raw
            .split_whitespace()
            .map(ToString::to_string)
            .collect();

        // Ensure `/sys/fs/cgroup/down/` (`0755 root:root`, zero direct tasks).
        ensure_subdir_checked(&root_fd, "down", config)?;
        let down_fd = open_dir_checked(root_fd.as_raw_fd(), "down", config.require_root_owned)
            .map_err(|e| format!("[CGROUP2_UNAVAILABLE] open down/: {e}"))?;
        if config.verify_cgroup2_magic {
            let down_magic = sys::fstatfs_type(down_fd.as_raw_fd())
                .map_err(|e| format!("[CGROUP2_UNAVAILABLE] down/ fstatfs: {e}"))?;
            if down_magic != CGROUP2_SUPER_MAGIC {
                return Err("[CGROUP2_UNAVAILABLE] down/ crossed mount boundary".to_string());
            }
        }
        verify_control_file_perms(
            down_fd.as_raw_fd(),
            "cgroup.procs",
            config.require_root_owned,
        )?;

        // Ensure sibling `down/manager/` and move ONLY `down-svcmgr` PID there.
        ensure_subdir_checked(&down_fd, "manager", config)?;
        let manager_fd =
            open_dir_checked(down_fd.as_raw_fd(), "manager", config.require_root_owned)
                .map_err(|e| format!("[CGROUP2_UNAVAILABLE] open down/manager/: {e}"))?;
        verify_control_file_perms(
            manager_fd.as_raw_fd(),
            "cgroup.procs",
            config.require_root_owned,
        )?;
        let mgr_procs = sys::openat_checked(
            manager_fd.as_raw_fd(),
            "cgroup.procs",
            O_RDWR | O_NOFOLLOW | O_CLOEXEC,
            0,
        )
        .map_err(|e| format!("[CGROUP2_UNAVAILABLE] open down/manager/cgroup.procs: {e}"))?;
        sys::write_all_raw(mgr_procs.as_raw_fd(), format!("{mgr_pid}\n").as_bytes())
            .map_err(|e| format!("[CGROUP2_UNAVAILABLE] self-place manager PID={mgr_pid}: {e}"))?;
        let mgr_pids = read_cgroup_procs_fd(&mgr_procs).map_err(|e| {
            format!("[CGROUP2_UNAVAILABLE] readback down/manager/cgroup.procs: {e}")
        })?;
        if !mgr_pids.contains(&mgr_pid) {
            return Err(format!(
                "[CGROUP2_UNAVAILABLE] manager PID={mgr_pid} missing after down/manager self-placement"
            ));
        }
        if config.verify_cgroup2_magic {
            let proc_cgrp = fs::read_to_string(format!("/proc/{mgr_pid}/cgroup"))
                .map_err(|e| format!("[CGROUP2_UNAVAILABLE] read /proc/{mgr_pid}/cgroup: {e}"))?;
            let unified = parse_proc_cgroup_unified(&proc_cgrp).unwrap_or("");
            if unified != "/down/manager" {
                return Err(format!(
                    "[CGROUP2_UNAVAILABLE] manager /proc/{mgr_pid}/cgroup '{unified}' != '/down/manager'"
                ));
            }
        }

        // Ensure sibling `down/services/` (`0755 root:root`, zero direct tasks).
        ensure_subdir_checked(&down_fd, "services", config)?;
        let services_fd =
            open_dir_checked(down_fd.as_raw_fd(), "services", config.require_root_owned)
                .map_err(|e| format!("[CGROUP2_UNAVAILABLE] open down/services/: {e}"))?;
        verify_control_file_perms(
            services_fd.as_raw_fd(),
            "cgroup.procs",
            config.require_root_owned,
        )?;
        let svc_root_procs = sys::openat_checked(
            services_fd.as_raw_fd(),
            "cgroup.procs",
            O_RDONLY | O_NOFOLLOW | O_CLOEXEC,
            0,
        )
        .map_err(|e| format!("[CGROUP2_UNAVAILABLE] open down/services/cgroup.procs: {e}"))?;
        if !read_cgroup_procs_fd(&svc_root_procs)
            .map_err(|e| format!("[CGROUP2_UNAVAILABLE] read down/services/cgroup.procs: {e}"))?
            .is_empty()
        {
            return Err(
                "[CGROUP2_UNAVAILABLE] down/services/cgroup.procs is unexpectedly non-empty"
                    .to_string(),
            );
        }

        Ok(Self {
            services_path: config.root_path.join("down").join("services"),
            config: config.clone(),
            mode: ContainmentMode::ActiveV2,
            init_note: None,
            user_ns_disabled,
            cap_last_cap,
            available_controllers,
            hierarchy_permissions_verified: true,
            services_dirfd: Some(services_fd),
        })
    }

    pub fn is_active(&self) -> bool {
        self.mode == ContainmentMode::ActiveV2 && self.services_dirfd.is_some()
    }

    pub fn mark_degraded_mid_run(&mut self, reason: &str) {
        self.mode = ContainmentMode::DisabledFallbackPhase1;
        self.init_note = Some(reason.to_string());
    }

    /// Re-verifies non-delegated root ownership (`uid=0:gid=0`, `mode & 0o022 == 0`) along the cgroup path.
    pub fn verify_hierarchy_safe_for_confined(&self) -> bool {
        if !self.is_active() || self.config.faults.simulate_bad_hierarchy_perms {
            return false;
        }
        let Some(ref services_fd) = self.services_dirfd else {
            return false;
        };
        if verify_dir_perms_fd(services_fd.as_raw_fd(), self.config.require_root_owned).is_err() {
            return false;
        }
        if verify_control_file_perms(
            services_fd.as_raw_fd(),
            "cgroup.procs",
            self.config.require_root_owned,
        )
        .is_err()
        {
            return false;
        }
        open_dir_checked(
            sys::AT_FDCWD,
            &self.config.root_path.to_string_lossy(),
            self.config.require_root_owned,
        )
        .map_err(|e| e.to_string())
        .and_then(|fd| {
            verify_control_file_perms(
                fd.as_raw_fd(),
                "cgroup.procs",
                self.config.require_root_owned,
            )
        })
        .is_ok()
    }

    /// Checks whether a pre-existing `services/<SERVICE_ID>/` exists at launch or recovery.
    pub fn open_existing_service_cgroup(
        &self,
        service_id: &str,
    ) -> io::Result<Option<ServiceCgroup>> {
        validate_service_id(service_id)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let Some(ref services_dirfd) = self.services_dirfd else {
            return Ok(None);
        };
        match open_service_cgroup_internal(services_dirfd.as_raw_fd(), service_id, &self.config) {
            Ok(cg) => Ok(Some(cg)),
            Err(err) if err.raw_os_error() == Some(ENOENT) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Prepares a clean leaf cgroup `down/services/<SERVICE_ID>/` before `fork()`.
    pub fn prepare_fresh_service_cgroup(
        &self,
        service_id: &str,
    ) -> std::result::Result<ServiceCgroup, PrepareCgroupError> {
        validate_service_id(service_id).map_err(|e| PrepareCgroupError::Failed(e.to_string()))?;
        if self.config.faults.simulate_mkdir_fail {
            return Err(PrepareCgroupError::Failed(
                "simulated mkdirat failure on service cgroup".to_string(),
            ));
        }
        let Some(ref services_dirfd) = self.services_dirfd else {
            return Err(PrepareCgroupError::Failed(
                "cgroup v2 hierarchy unavailable".to_string(),
            ));
        };

        // Never reuse a populated foreign cgroup!
        if let Ok(Some(existing)) = self.open_existing_service_cgroup(service_id) {
            let pop = existing.is_populated(&self.config.faults).unwrap_or(true);
            let procs = existing.read_procs_pids().unwrap_or_else(|_| vec![-1]);
            if pop || !procs.is_empty() {
                return Err(PrepareCgroupError::Occupied(format!(
                    "[CGROUP_OCCUPIED] pre-existing non-empty cgroup /down/services/{service_id} (populated={pop}, pids={procs:?})"
                )));
            }
            drop(existing);
            sys::unlinkat_dir_checked(services_dirfd.as_raw_fd(), service_id).map_err(|e| {
                PrepareCgroupError::Occupied(format!(
                    "[CGROUP_OCCUPIED] cannot clean pre-existing empty cgroup /down/services/{service_id}: {e}"
                ))
            })?;
        }

        if let Err(err) = sys::mkdirat_checked(services_dirfd.as_raw_fd(), service_id, 0o755)
            && err.raw_os_error() != Some(EEXIST)
        {
            return Err(PrepareCgroupError::Failed(format!(
                "mkdirat(/down/services/{service_id}) failed: {err}"
            )));
        }

        // In unit test temp dirs (`verify_cgroup2_magic == false`), seed mock cgroup interface files
        // if kernel cgroupfs did not populate them automatically.
        if !self.config.verify_cgroup2_magic {
            let svc_path = self.services_path.join(service_id);
            let _ = seed_test_cgroup_control_files(&svc_path);
        }

        let cg = open_service_cgroup_internal(services_dirfd.as_raw_fd(), service_id, &self.config)
            .map_err(|e| {
                PrepareCgroupError::Failed(format!(
                    "failed opening service cgroup /down/services/{service_id}: {e}"
                ))
            })?;

        let pop = cg.is_populated(&self.config.faults).unwrap_or(true);
        let procs = cg.read_procs_pids().unwrap_or_else(|_| vec![-1]);
        if pop || !procs.is_empty() {
            return Err(PrepareCgroupError::Occupied(format!(
                "[CGROUP_OCCUPIED] newly opened cgroup /down/services/{service_id} already populated"
            )));
        }
        Ok(cg)
    }

    /// Enforces all 5 atomic termination gates (`TreeTerminatedVerified`):
    /// (1) `unit_pid.is_none()`, (2) `populated 0`, (3) empty `cgroup.procs`,
    /// (4) zero child subdirectories, (5) `unlinkat(..., AT_REMOVEDIR) == 0`.
    pub fn verify_and_remove_empty_service_cgroup(
        &self,
        cg: &ServiceCgroup,
        unit_pid: Option<i32>,
    ) -> std::result::Result<(), String> {
        if self.config.faults.simulate_cgroup_disappeared {
            return Err(
                "[MISSING_CGROUP_FOR_CONTAINED_META] cgroup vanished before verification"
                    .to_string(),
            );
        }
        if unit_pid.is_some() {
            return Err("main unit PID has not yet been reaped".to_string());
        }
        let populated = cg
            .is_populated(&self.config.faults)
            .map_err(|e| format!("failed reading cgroup.events during drain check: {e}"))?;
        if populated {
            return Err("[CGROUP_NOT_EMPTY] cgroup.events still shows populated 1".to_string());
        }
        let procs = cg
            .read_procs_pids()
            .map_err(|e| format!("failed reading cgroup.procs during drain check: {e}"))?;
        if !procs.is_empty() {
            return Err(format!(
                "[CGROUP_NOT_EMPTY] cgroup.procs still lists PIDs {procs:?}"
            ));
        }

        let svc_path = self.services_path.join(&cg.service_id);
        let entries = fs::read_dir(&svc_path).map_err(|e| {
            format!(
                "failed scanning '{}' for sub-cgroups: {e}",
                svc_path.display()
            )
        })?;
        for ent in entries.flatten() {
            if ent.file_type().is_ok_and(|ft| ft.is_dir()) {
                return Err(format!(
                    "[CGROUP_NOT_EMPTY] unexpected sub-cgroup directory '{}'",
                    ent.path().display()
                ));
            }
        }

        if self.config.faults.simulate_rmdir_ebusy {
            return Err("[CGROUP_RMDIR_EBUSY] simulated unlinkat(AT_REMOVEDIR) EBUSY".to_string());
        }
        let Some(ref services_dirfd) = self.services_dirfd else {
            return Err("services_dirfd unavailable for atomic rmdir".to_string());
        };
        if !self.config.verify_cgroup2_magic {
            // Host non-cgroupfs temp dirs do not auto-remove mock control files on rmdir().
            for ctrl in ["cgroup.procs", "cgroup.kill", "cgroup.events"] {
                let _ = sys::unlinkat_checked(cg.dirfd.as_raw_fd(), ctrl);
            }
        }
        sys::unlinkat_dir_checked(services_dirfd.as_raw_fd(), &cg.service_id).map_err(|e| {
            format!(
                "[CGROUP_RMDIR_FAILED] unlinkat(/down/services/{}, AT_REMOVEDIR) failed: {e}",
                cg.service_id
            )
        })
    }

    pub fn remove_empty_cgroup_by_id(&self, service_id: &str) -> io::Result<()> {
        validate_service_id(service_id)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let Some(ref services_dirfd) = self.services_dirfd else {
            return Ok(());
        };
        match sys::unlinkat_dir_checked(services_dirfd.as_raw_fd(), service_id) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(ENOENT) => Ok(()),
            Err(err) => Err(err),
        }
    }

    pub fn list_existing_service_cgroups(&self) -> Vec<String> {
        let mut ids = Vec::new();
        if !self.is_active() {
            return ids;
        }
        if let Ok(entries) = fs::read_dir(&self.services_path) {
            for ent in entries.flatten() {
                if !ent.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().into_owned();
                if validate_service_id(&name).is_ok() {
                    ids.push(name);
                }
            }
        }
        ids.sort();
        ids
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareCgroupError {
    Occupied(String),
    Failed(String),
}

fn open_service_cgroup_internal(
    services_dirfd: RawFd,
    service_id: &str,
    config: &CgroupConfig,
) -> io::Result<ServiceCgroup> {
    let dirfd = open_dir_checked(services_dirfd, service_id, config.require_root_owned)?;
    if config.verify_cgroup2_magic {
        let magic = sys::fstatfs_type(dirfd.as_raw_fd())?;
        if magic != CGROUP2_SUPER_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("service cgroup magic {magic:#x} != cgroup2"),
            ));
        }
    }

    let procs_fd = sys::openat_checked(
        dirfd.as_raw_fd(),
        "cgroup.procs",
        O_RDWR | O_NOFOLLOW | O_CLOEXEC,
        0,
    )?;
    let kill_fd = sys::openat_checked(
        dirfd.as_raw_fd(),
        "cgroup.kill",
        O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
        0,
    )?;
    let events_fd = sys::openat_checked(
        dirfd.as_raw_fd(),
        "cgroup.events",
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        0,
    )?;

    if config.require_root_owned {
        verify_meta_root_nowrite(&procs_fd, "cgroup.procs")?;
        verify_meta_root_nowrite(&kill_fd, "cgroup.kill")?;
        verify_meta_root_nowrite(&events_fd, "cgroup.events")?;
    } else {
        verify_meta_nowrite_only(&procs_fd, "cgroup.procs")?;
        verify_meta_nowrite_only(&kill_fd, "cgroup.kill")?;
    }

    Ok(ServiceCgroup {
        service_id: service_id.to_string(),
        cgroup_rel_path: format!("{DOWN_CGROUP_PREFIX}/services/{service_id}"),
        dirfd,
        procs_fd,
        kill_fd,
        events_fd,
        mock_events: !config.verify_cgroup2_magic,
    })
}

fn ensure_subdir_checked(
    parent_fd: &OwnedFd,
    name: &str,
    config: &CgroupConfig,
) -> std::result::Result<(), String> {
    match sys::mkdirat_checked(parent_fd.as_raw_fd(), name, 0o755) {
        Ok(()) => {}
        Err(err) if err.raw_os_error() == Some(EEXIST) => {}
        Err(err) => {
            return Err(format!(
                "[CGROUP2_UNAVAILABLE] mkdirat('{name}') failed: {err}"
            ));
        }
    }
    if !config.verify_cgroup2_magic {
        let dirfd = open_dir_checked(parent_fd.as_raw_fd(), name, config.require_root_owned)
            .map_err(|e| format!("[CGROUP2_UNAVAILABLE] open '{name}': {e}"))?;
        let _ = sys::openat_checked(
            dirfd.as_raw_fd(),
            "cgroup.procs",
            O_RDWR | crate::sys::O_CREAT | O_NOFOLLOW | O_CLOEXEC,
            0o644,
        );
    }
    Ok(())
}

fn open_dir_checked(dirfd: RawFd, name: &str, require_root_owned: bool) -> io::Result<OwnedFd> {
    let fd = sys::openat_checked(
        dirfd,
        name,
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        0,
    )?;
    verify_dir_perms_fd(fd.as_raw_fd(), require_root_owned)?;
    Ok(fd)
}

fn verify_dir_perms_fd(fd: RawFd, require_root_owned: bool) -> io::Result<()> {
    let meta = sys::metadata_from_raw_fd(fd)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected directory in cgroup hierarchy",
        ));
    }
    if require_root_owned && (meta.uid() != 0 || meta.gid() != 0) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "cgroup dir owned by {}:{} (expected 0:0)",
                meta.uid(),
                meta.gid()
            ),
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "cgroup dir mode {:04o} grants group/world write",
                meta.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

fn verify_control_file_perms(
    dirfd: RawFd,
    filename: &str,
    require_root_owned: bool,
) -> std::result::Result<(), String> {
    let fd = sys::openat_checked(dirfd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0)
        .map_err(|e| format!("[CGROUP2_UNAVAILABLE] open {filename}: {e}"))?;
    let meta = sys::metadata_from_raw_fd(fd.as_raw_fd())
        .map_err(|e| format!("[CGROUP2_UNAVAILABLE] stat {filename}: {e}"))?;
    if require_root_owned && (meta.uid() != 0 || meta.gid() != 0) {
        return Err(format!(
            "[CGROUP2_UNSAFE_PERMISSIONS] {filename} owned by {}:{} (expected 0:0)",
            meta.uid(),
            meta.gid()
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(format!(
            "[CGROUP2_UNSAFE_PERMISSIONS] {filename} mode {:04o} has group/world write bit",
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

fn verify_meta_root_nowrite(fd: &OwnedFd, name: &str) -> io::Result<()> {
    let meta = sys::metadata_from_raw_fd(fd.as_raw_fd())?;
    if meta.uid() != 0 || meta.gid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{name} owned by {}:{} (expected 0:0)",
                meta.uid(),
                meta.gid()
            ),
        ));
    }
    verify_meta_nowrite_only(fd, name)
}

fn verify_meta_nowrite_only(fd: &OwnedFd, name: &str) -> io::Result<()> {
    let meta = sys::metadata_from_raw_fd(fd.as_raw_fd())?;
    if (meta.mode() & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{name} mode {:04o} has group/world write bit",
                meta.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

fn read_small_rel_file(dirfd: RawFd, name: &str) -> io::Result<String> {
    let fd = sys::openat_checked(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0)?;
    read_fd_stack_string(&fd)
}

fn read_fd_stack_string(fd: &OwnedFd) -> io::Result<String> {
    sys::lseek_set_zero(fd.as_raw_fd())?;
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup file exceeded 4096-byte bound",
            ));
        }
        // SAFETY: Valid owned descriptor reading into initialized tail slice of stack array.
        let mut f = unsafe { std::mem::ManuallyDrop::new(fs::File::from_raw_fd(fd.as_raw_fd())) };
        let n = f.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    String::from_utf8(buf[..total].to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf8 in cgroup file"))
}

pub fn read_cgroup_events_populated(events_fd: &OwnedFd) -> io::Result<bool> {
    sys::lseek_set_zero(events_fd.as_raw_fd())?;
    let mut buf = [0u8; 256];
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup.events exceeded 256-byte bound",
            ));
        }
        // SAFETY: Valid owned descriptor reading into initialized stack array without closing it.
        let mut f =
            unsafe { std::mem::ManuallyDrop::new(fs::File::from_raw_fd(events_fd.as_raw_fd())) };
        let n = f.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    parse_cgroup_events_populated(&buf[..total])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid cgroup.events format"))
}

pub fn read_cgroup_procs_fd(procs_fd: &OwnedFd) -> io::Result<Vec<i32>> {
    let raw = read_fd_stack_string(procs_fd)?;
    let mut pids = Vec::new();
    for tok in raw.split_whitespace() {
        let p = tok.parse::<i32>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "non-integer PID in cgroup.procs",
            )
        })?;
        if p <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-positive PID in cgroup.procs",
            ));
        }
        pids.push(p);
    }
    Ok(pids)
}

pub fn parse_cgroup_events_populated(bytes: &[u8]) -> Option<bool> {
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("populated") {
            let val = rest.trim();
            return match val {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            };
        }
    }
    None
}

pub fn parse_proc_cgroup_unified(content: &str) -> Option<&str> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim());
        }
    }
    None
}

fn seed_test_cgroup_control_files(svc_dir: &Path) -> io::Result<()> {
    let procs = svc_dir.join("cgroup.procs");
    if !procs.exists() {
        fs::write(&procs, b"")?;
    }
    let kill = svc_dir.join("cgroup.kill");
    if !kill.exists() {
        fs::write(&kill, b"")?;
    }
    let events = svc_dir.join("cgroup.events");
    if !events.exists() {
        fs::write(&events, b"populated 0\nfrozen 0\n")?;
    }
    Ok(())
}

/// Test-only helper for updating mock `cgroup.events` and `cgroup.procs` in temp-dir simulations.
#[cfg(test)]
pub fn write_mock_cgroup_state_for_tests(
    root_path: &Path,
    service_id: &str,
    populated: bool,
    pids: &[i32],
) -> io::Result<()> {
    let svc_dir = root_path.join("down").join("services").join(service_id);
    fs::create_dir_all(&svc_dir)?;
    let mut procs_str = String::new();
    for p in pids {
        procs_str.push_str(&format!("{p}\n"));
    }
    fs::write(svc_dir.join("cgroup.procs"), procs_str)?;
    fs::write(
        svc_dir.join("cgroup.events"),
        format!("populated {}\nfrozen 0\n", u8::from(populated)),
    )?;
    if !svc_dir.join("cgroup.kill").exists() {
        fs::write(svc_dir.join("cgroup.kill"), b"")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempCg {
        root: PathBuf,
    }

    impl TempCg {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "down-svcmgr-cg-{name}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("cgroup.procs"), b"").unwrap();
            fs::write(root.join("cgroup.controllers"), b"cpuset cpu io memory\n").unwrap();
            Self { root }
        }
    }

    impl Drop for TempCg {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn parses_cgroup_events_and_proc_cgroup() {
        assert_eq!(
            parse_cgroup_events_populated(b"populated 0\nfrozen 0\n"),
            Some(false)
        );
        assert_eq!(
            parse_cgroup_events_populated(b"populated 1\nfrozen 0\n"),
            Some(true)
        );
        assert_eq!(parse_cgroup_events_populated(b"populated 2\n"), None);
        assert_eq!(parse_cgroup_events_populated(b"frozen 0\n"), None);
        assert_eq!(
            parse_proc_cgroup_unified("0::/down/services/down-logd\n"),
            Some("/down/services/down-logd")
        );
        assert_eq!(parse_proc_cgroup_unified("1:name=systemd:/init\n"), None);
    }

    #[test]
    fn initializes_hierarchy_places_manager_and_checks_permissions() {
        let tc = TempCg::new("init");
        let cfg = CgroupConfig::in_test_dir(&tc.root);
        let root = CgroupRoot::init(cfg, 4242);
        assert_eq!(root.mode, ContainmentMode::ActiveV2);
        assert!(root.is_active());
        assert!(root.verify_hierarchy_safe_for_confined());
        assert_eq!(
            root.available_controllers,
            vec!["cpuset", "cpu", "io", "memory"]
        );
        assert_eq!(
            fs::read_to_string(tc.root.join("down/manager/cgroup.procs")).unwrap(),
            "4242\n"
        );
        assert_eq!(
            fs::read_to_string(tc.root.join("down/services/cgroup.procs")).unwrap(),
            ""
        );

        // Group/world-writable permission on cgroup.procs must fail safe!
        fs::set_permissions(
            tc.root.join("down/services/cgroup.procs"),
            fs::Permissions::from_mode(0o664),
        )
        .unwrap();
        assert!(!root.verify_hierarchy_safe_for_confined());
    }

    #[test]
    fn fallback_handles_missing_mount_and_fault_injections() {
        let tc = TempCg::new("faults");
        let mut bad_cfg = CgroupConfig::in_test_dir(&tc.root);
        bad_cfg.faults.simulate_mount_unavailable = true;
        let fallback = CgroupRoot::init(bad_cfg, 100);
        assert_eq!(fallback.mode, ContainmentMode::DisabledFallbackPhase1);
        assert!(!fallback.is_active());

        // Populated pre-existing cgroup must fail closed with Occupied!
        let root = CgroupRoot::init(CgroupConfig::in_test_dir(&tc.root), 100);
        write_mock_cgroup_state_for_tests(&tc.root, "svc-occ", true, &[999]).unwrap();
        assert!(matches!(
            root.prepare_fresh_service_cgroup("svc-occ"),
            Err(PrepareCgroupError::Occupied(_))
        ));

        // Simulate rmdir EBUSY blocks 5-gate removal.
        let cg = root.prepare_fresh_service_cgroup("svc-ok").unwrap();
        write_mock_cgroup_state_for_tests(&tc.root, "svc-ok", false, &[]).unwrap();
        let mut root_ebusy = CgroupRoot::init(CgroupConfig::in_test_dir(&tc.root), 100);
        root_ebusy.config.faults.simulate_rmdir_ebusy = true;
        assert!(
            root_ebusy
                .verify_and_remove_empty_service_cgroup(&cg, None)
                .is_err()
        );

        // Real rmdir succeeds when all 5 gates hold.
        assert!(
            root.verify_and_remove_empty_service_cgroup(&cg, None)
                .is_ok()
        );
        assert!(!tc.root.join("down/services/svc-ok").exists());
    }

    #[test]
    fn handles_controller_absence_and_mkdir_procs_disappeared_faults() {
        let tc = TempCg::new("q-r-faults");
        // Case Q: `pids` absent in cgroup.controllers must not block Stage 1 process containment.
        fs::write(
            tc.root.join("cgroup.controllers"),
            b"cpuset cpu io memory\n",
        )
        .unwrap();
        let root = CgroupRoot::init(CgroupConfig::in_test_dir(&tc.root), 555);
        assert!(root.is_active());
        assert!(!root.available_controllers.iter().any(|c| c == "pids"));

        // Case R: simulate_mkdir_fail -> Failed pre-fork; simulate_procs_write_fail -> place fails.
        let mut mkdir_bad = CgroupRoot::init(CgroupConfig::in_test_dir(&tc.root), 555);
        mkdir_bad.config.faults.simulate_mkdir_fail = true;
        assert!(matches!(
            mkdir_bad.prepare_fresh_service_cgroup("svc-mkdir-fail"),
            Err(PrepareCgroupError::Failed(_))
        ));

        let cg = root.prepare_fresh_service_cgroup("svc-write-fail").unwrap();
        let write_bad_faults = CgroupFaultConfig {
            simulate_procs_write_fail: true,
            ..Default::default()
        };
        assert!(cg.place_child_pid(777, &write_bad_faults).is_err());

        let mut gone_root = CgroupRoot::init(CgroupConfig::in_test_dir(&tc.root), 555);
        gone_root.config.faults.simulate_cgroup_disappeared = true;
        assert!(cg.send_cgroup_kill(&gone_root.config.faults).is_err());
        assert!(cg.is_populated(&gone_root.config.faults).is_err());
        let err = gone_root
            .verify_and_remove_empty_service_cgroup(&cg, None)
            .unwrap_err();
        assert!(
            err.contains("[MISSING_CGROUP_FOR_CONTAINED_META]"),
            "err={err}"
        );

        assert!(
            root.verify_and_remove_empty_service_cgroup(&cg, None)
                .is_ok()
        );
        assert_eq!(root.list_existing_service_cgroups(), Vec::<String>::new());
    }
}
