//! Process creation, `ack_pipe`/`gate_pipe` pre-`'G'` cgroup & capability verification,
//! correlated `exec_pipe` confirmation, and `cgroup.kill` / fallback signaling.

use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use down_runtime::error::DownError;
use down_runtime::sysinfo::read_proc_starttime;

use crate::cgroup::{CgroupRoot, PrepareCgroupError};
use crate::manifest::{ManifestPolicy, ReadinessMode, RestartPolicy, verify_exec_file};
use crate::state::{
    ConfinementClass, MetaPhase, QuarantineReason, RuntimeStore, ServiceState, StateMetaRecord,
    UnitSlot,
};
use crate::sys::{
    self, CapDropFault, ChildCredConfig, EPERM, ExitDisposition, FdSanitizeMode, FileCapStatus,
    O_CLOEXEC, O_RDWR, ProcSecurityStatus, SIGKILL, SIGTERM,
};

pub const PRE_GATE_TIMEOUT_MS: u64 = 2_000;
pub const EXEC_CONFIRM_TIMEOUT_MS: u64 = 2_000;
pub const STOP_KILL_REAP_GRACE_MS: u64 = 1_000;
pub const PIPE_READ_QUANTUM_BYTES: usize = 4 * 1024;
pub const FINAL_DRAIN_CAP_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchOptions {
    pub sanitize_mode: FdSanitizeMode,
    pub simulate_pre_gate_meta_fail: bool,
    pub simulate_gate_write_fail: bool,
    pub skip_sync_reap_probe: bool,
    pub cap_fault: CapDropFault,
    pub simulate_file_cap: Option<FileCapStatus>,
    pub simulate_proc_status: Option<ProcSecurityStatus>,
    pub simulate_setid_exec: bool,
    pub require_verified_confined: bool,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            sanitize_mode: FdSanitizeMode::CloseRangeThenProcFd,
            simulate_pre_gate_meta_fail: false,
            simulate_gate_write_fail: false,
            skip_sync_reap_probe: false,
            cap_fault: CapDropFault::None,
            simulate_file_cap: None,
            simulate_proc_status: None,
            simulate_setid_exec: false,
            require_verified_confined: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchResult {
    /// Child spawned inside cgroup (if active) and running pre-`'G'` privilege/capability prep.
    /// Caller must watch `ack_rd`, `exec_rd`, `pidfd`, and `events_fd` nonblocking in `Epoll`.
    PendingPreGateAck,
    /// Child passed pre-`'G'` verification, `PHASE=forked` committed on disk, and `'G'` sent over `gate_pipe`.
    /// Caller must register `exec_rd`, `stdout_rd`, `stderr_rd` in `Epoll` and arm `EXEC_CONFIRM_TIMEOUT_MS`.
    PendingExecConfirm,
    /// Pre-gate abort initiated asynchronously (gate closed + SIGKILL / cgroup.kill sent);
    /// caller must monitor `pidfd` / `SIGCHLD` + `cgroup.events` + bounded reap timer and retain `.meta` until confirmed exit.
    PendingPreGateAbort { detail: String },
    /// Failed before execution ran (pre-launch validation, pre-fork meta error, or pre-'G' child confirmed reaped).
    PreExecFailure { detail: String },
    /// Failed closed before spawning due to existing unowned `MANAGED_SOCKET`, occupied cgroup, or `.meta` conflict.
    Quarantined {
        reason: QuarantineReason,
        detail: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecPipeRead {
    Pending,
    Errno(i32),
    Truncated,
    CleanEof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecConfirmOutcome {
    StillPending,
    ConfirmedRunning,
    ConfirmedPreExecErrno {
        errno: i32,
    },
    AmbiguousQuarantine {
        reason: QuarantineReason,
        detail: String,
        reaped_exit: Option<ExitDisposition>,
    },
    MetaUpgradeFailedStopping {
        detail: String,
    },
}

pub fn open_dev_null() -> down_runtime::error::Result<OwnedFd> {
    sys::openat_checked(sys::AT_FDCWD, "/dev/null", O_RDWR | O_CLOEXEC, 0).map_err(DownError::Io)
}

/// Launches a service strictly following the two-phase `PHASE=launching -> forked`,
/// cgroup placement, capability/NoNewPrivs verification, and `gate_pipe` protocol synchronously
/// through `'G'` release (for standalone callers/tests without an `Epoll` event loop).
pub fn launch_unit(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    policy: &ManifestPolicy,
    devnull_fd: RawFd,
) -> LaunchResult {
    launch_unit_with_cgroup(
        unit,
        store,
        policy,
        None,
        devnull_fd,
        LaunchOptions::default(),
    )
}

/// Configurable internal launcher supporting deterministic fault-injection testing.
pub fn launch_unit_with_options(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    policy: &ManifestPolicy,
    devnull_fd: RawFd,
    options: LaunchOptions,
) -> LaunchResult {
    launch_unit_with_cgroup(unit, store, policy, None, devnull_fd, options)
}

pub fn launch_unit_with_cgroup(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    policy: &ManifestPolicy,
    cg_root: Option<&CgroupRoot>,
    devnull_fd: RawFd,
    options: LaunchOptions,
) -> LaunchResult {
    match start_pre_gate_launch(unit, store, policy, cg_root, devnull_fd, &options) {
        LaunchResult::PendingPreGateAck => {
            wait_for_ack_and_complete_launch(unit, store, cg_root, &options)
        }
        other => other,
    }
}

fn wait_for_ack_and_complete_launch(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    cg_root: Option<&CgroupRoot>,
    options: &LaunchOptions,
) -> LaunchResult {
    let deadline = sys::monotonic_now_ms().saturating_add(PRE_GATE_TIMEOUT_MS);
    loop {
        match complete_pre_gate_after_ack(unit, store, cg_root, options) {
            LaunchResult::PendingPreGateAck => {
                let now = sys::monotonic_now_ms();
                if now >= deadline {
                    return abort_pre_gate_timeout(
                        unit,
                        store,
                        cg_root,
                        options.skip_sync_reap_probe,
                    );
                }
                let ack_raw = unit.ack_rd.as_ref().map_or(-1, AsRawFd::as_raw_fd);
                let ex_raw = unit.exec_rd.as_ref().map(AsRawFd::as_raw_fd);
                let rem = (deadline - now).min(50) as i32;
                sys::poll_two_readable(ack_raw, ex_raw, rem);
            }
            other => return other,
        }
    }
}

/// Phase A of launch (Steps 1–6): pre-fork binary & file-cap audit, optional cgroup creation,
/// `PHASE=launching` `.meta`, `fork()`, child cgroup placement, returns `PendingPreGateAck`
/// while child drops caps/`PR_SET_NO_NEW_PRIVS` and writes `'R'` to `ack_wr`.
pub fn start_pre_gate_launch(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    policy: &ManifestPolicy,
    cg_root: Option<&CgroupRoot>,
    devnull_fd: RawFd,
    options: &LaunchOptions,
) -> LaunchResult {
    unit.clear_cgroup_and_security_state();
    unit.pending_launch_options = options.clone();

    if let Err(err) = verify_exec_file(&unit.manifest.exec, policy.trusted_exec_uid, true) {
        unit.state = ServiceState::Failed;
        unit.execution_may_have_occurred = false;
        return LaunchResult::PreExecFailure {
            detail: format!(
                "executable check failed for '{}': {err}",
                unit.manifest.service_id
            ),
        };
    }

    let (exec_fd, mut audit) =
        match sys::inspect_exec_binary(&unit.manifest.exec, policy.trusted_exec_uid, true) {
            Ok(res) => res,
            Err(err) => {
                unit.state = ServiceState::Failed;
                unit.execution_may_have_occurred = false;
                return LaunchResult::PreExecFailure {
                    detail: format!(
                        "pre-fork executable open/audit failed for '{}': {err}",
                        unit.manifest.service_id
                    ),
                };
            }
        };
    if let Some(fc) = options.simulate_file_cap {
        audit.file_cap = fc;
    }
    if options.simulate_setid_exec {
        audit.is_setid = true;
    }

    if unit.manifest.uid != 0 && !audit.is_elf && options.require_verified_confined {
        unit.state = ServiceState::Failed;
        unit.execution_may_have_occurred = false;
        return LaunchResult::PreExecFailure {
            detail: format!(
                "[SCRIPT_UNSUPPORTED_FOR_VERIFIED_CONFINED] '{}' executable '{}' is not ELF; script execution is explicitly rejected on VerifiedConfined path",
                unit.manifest.service_id, unit.manifest.exec
            ),
        };
    }

    if let Some(existing_sock) = store.check_managed_sockets_absent(&unit.manifest) {
        unit.state = ServiceState::Quarantined;
        unit.quarantine_reason = QuarantineReason::UnownedManagedSocket;
        return LaunchResult::Quarantined {
            reason: QuarantineReason::UnownedManagedSocket,
            detail: format!(
                "[UNOWNED_MANAGED_SOCKET] cannot launch '{}': '{existing_sock}' already exists",
                unit.manifest.service_id
            ),
        };
    }

    match store.meta_status(&unit.manifest.service_id) {
        crate::state::MetaStatus::Absent => {}
        crate::state::MetaStatus::Corrupt(err) => {
            unit.state = ServiceState::Quarantined;
            unit.quarantine_reason = QuarantineReason::CorruptStateMeta;
            unit.meta_retained = true;
            return LaunchResult::Quarantined {
                reason: QuarantineReason::CorruptStateMeta,
                detail: format!("[CORRUPT_STATE_META] retained on launch: {err}"),
            };
        }
        crate::state::MetaStatus::Valid(rec) => {
            unit.state = ServiceState::Quarantined;
            unit.quarantine_reason = QuarantineReason::ProcessTreeUnverifiedPhase1;
            unit.meta_retained = true;
            return LaunchResult::Quarantined {
                reason: QuarantineReason::ProcessTreeUnverifiedPhase1,
                detail: format!(
                    "[PROCESS_TREE_UNVERIFIED_PHASE1] retained {} .meta blocks duplicate launch",
                    rec.phase.as_str()
                ),
            };
        }
    }

    if unit.manifest.supplementary_gids.is_empty() {
        unit.state = ServiceState::Failed;
        unit.execution_may_have_occurred = false;
        return LaunchResult::PreExecFailure {
            detail: format!(
                "group-resolution missing for '{}': refusing launch without supplementary groups",
                unit.manifest.service_id
            ),
        };
    }

    let cg_active = cg_root.is_some_and(CgroupRoot::is_active);
    let mut service_cg = None;
    if let Some(root) = cg_root.filter(|r| r.is_active()) {
        match root.prepare_fresh_service_cgroup(&unit.manifest.service_id) {
            Ok(cg) => {
                unit.cgroup_rel_path = Some(cg.cgroup_rel_path.clone());
                unit.contained = true;
                service_cg = Some(cg);
            }
            Err(PrepareCgroupError::Occupied(msg)) => {
                unit.state = ServiceState::Quarantined;
                unit.quarantine_reason = QuarantineReason::CgroupOccupied;
                return LaunchResult::Quarantined {
                    reason: QuarantineReason::CgroupOccupied,
                    detail: msg,
                };
            }
            Err(PrepareCgroupError::Failed(msg)) => {
                unit.state = ServiceState::Failed;
                unit.execution_may_have_occurred = false;
                return LaunchResult::PreExecFailure { detail: msg };
            }
        }
    }

    let cur_euid = sys::current_euid();
    let cur_egid = sys::current_egid();
    let has_root_group = unit.manifest.gid == 0 || unit.manifest.supplementary_gids.contains(&0);
    let hierarchy_safe = cg_root.is_some_and(|r| r.verify_hierarchy_safe_for_confined());
    let user_ns_disabled = cg_root.is_some_and(|r| r.user_ns_disabled);
    let exec_fcaps_clean = !audit.is_setid && audit.file_cap.is_clean();

    // Candidate VerifiedConfined eligibility BEFORE runtime child/parent status check.
    // NEVER upgrades purely on `uid != 0`; requires all kernel/FS/executable conditions!
    let candidate_verified = cg_active
        && unit.manifest.uid != 0
        && !has_root_group
        && hierarchy_safe
        && user_ns_disabled
        && audit.is_clean_verified_elf()
        && (cur_euid == 0 || options.simulate_proc_status.is_some());

    if options.require_verified_confined && !candidate_verified {
        unit.cgroup = service_cg;
        return abort_pre_fork(
            unit,
            store,
            cg_root,
            &format!(
                "[VERIFIED_CONFINEMENT_REQUIRED] '{}' failed pre-fork VerifiedConfined prerequisites (cg_active={cg_active}, uid={}, root_grp={has_root_group}, hierarchy_safe={hierarchy_safe}, user_ns_disabled={user_ns_disabled}, elf={}, script={}, setid={}, fcap={})",
                unit.manifest.service_id,
                unit.manifest.uid,
                audit.is_elf,
                audit.is_script,
                audit.is_setid,
                audit.file_cap.label()
            ),
        );
    }

    let initial_class = if !cg_active {
        ConfinementClass::Uncontained
    } else if unit.manifest.uid == 0 || has_root_group {
        ConfinementClass::CooperativeRoot
    } else {
        // Starts conservative even for candidate VerifiedConfined until `'R'` + `/proc/<pid>/status` pass!
        ConfinementClass::UnverifiedNonRoot
    };
    unit.confinement_class = initial_class;
    unit.security_exec_fcaps_absent = exec_fcaps_clean;

    unit.generation = unit.generation.saturating_add(1);
    let (meta_schema_version, socket_bind_mode, socket_owner_uid) =
        StateMetaRecord::socket_meta_for_manifest(&unit.manifest);
    let launching_rec = StateMetaRecord {
        service_id: unit.manifest.service_id.clone(),
        meta_schema_version,
        phase: MetaPhase::Launching,
        generation: unit.generation,
        parent_mgr_pid: store.mgr_pid,
        parent_mgr_starttime: store.mgr_starttime,
        exec_path: unit.manifest.exec.clone(),
        managed_sockets: unit.manifest.managed_sockets.clone(),
        socket_bind_mode,
        socket_owner_uid,
        started_monotonic_ns: sys::monotonic_now_ns(),
        pid: None,
        pgid: None,
        starttime: None,
        cgroup_path: unit.cgroup_rel_path.clone(),
        contained: unit.contained,
        confinement_class: Some(initial_class),
        effective_uid: Some(unit.manifest.uid),
        effective_gid: Some(unit.manifest.gid),
        no_new_privs: Some(false),
        caps_cleared: Some(false),
        exec_fcaps_absent: Some(exec_fcaps_clean),
    };

    if let Err(err) = store.write_meta_atomic(&launching_rec) {
        unit.cgroup = service_cg;
        cleanup_unit_empty_cgroup(unit, cg_root);
        unit.state = ServiceState::Failed;
        unit.execution_may_have_occurred = false;
        return LaunchResult::PreExecFailure {
            detail: format!("failed to persist PHASE=launching .meta: {err}"),
        };
    }
    unit.meta_retained = true;
    unit.cgroup = service_cg;

    let Ok(prepared) = PreparedExecArgs::build(unit, store) else {
        return abort_pre_fork(
            unit,
            store,
            cg_root,
            "invalid NUL byte in EXEC or ARGUMENTS",
        );
    };

    let Ok((stdout_rd, stdout_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, cg_root, "pipe2(stdout) failed");
    };
    let Ok((stderr_rd, stderr_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, cg_root, "pipe2(stderr) failed");
    };
    let Ok((exec_rd, exec_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, cg_root, "pipe2(exec) failed");
    };
    let Ok((gate_rd, gate_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, cg_root, "pipe2(gate) failed");
    };
    let Ok((ack_rd, ack_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, cg_root, "pipe2(ack) failed");
    };

    if sys::set_nonblocking_fd(&stdout_rd).is_err()
        || sys::set_nonblocking_fd(&stderr_rd).is_err()
        || sys::set_nonblocking_fd(&exec_rd).is_err()
        || sys::set_nonblocking_fd(&ack_rd).is_err()
    {
        return abort_pre_fork(
            unit,
            store,
            cg_root,
            "fcntl(O_NONBLOCK) on parent read ends failed",
        );
    }

    let apply_credentials = if cur_euid == 0 {
        true
    } else {
        let Ok(mut cur_sup) = sys::current_supplementary_groups() else {
            return abort_pre_fork(
                unit,
                store,
                cg_root,
                "cannot read caller supplementary groups",
            );
        };
        cur_sup.sort_unstable();
        cur_sup.dedup();
        unit.manifest.uid != cur_euid
            || unit.manifest.gid != cur_egid
            || unit.manifest.supplementary_gids != cur_sup
    };

    let enforce_cap_zero_and_nnp =
        (cur_euid == 0 && unit.manifest.uid != 0) || options.cap_fault != CapDropFault::None;
    let use_execveat = audit.is_elf && !audit.is_script;
    let cap_last_cap = cg_root.map_or_else(sys::query_cap_last_cap, |r| r.cap_last_cap);

    let cred_cfg = ChildCredConfig {
        uid: unit.manifest.uid,
        gid: unit.manifest.gid,
        drop_privs: apply_credentials,
        enforce_cap_zero_and_nnp,
        cap_last_cap,
        use_execveat,
        sanitize_mode: options.sanitize_mode,
        cap_fault: options.cap_fault,
    };
    let sup_groups_ptr = unit.manifest.supplementary_gids.as_ptr();
    let sup_groups_len = unit.manifest.supplementary_gids.len();

    let child_pid = match sys::fork_process() {
        Ok(Some(pid)) => pid,
        Ok(None) => {
            drop(stdout_rd);
            drop(stderr_rd);
            drop(exec_rd);
            drop(gate_wr);
            drop(ack_rd);
            // SAFETY: Single-threaded parent; `prepared`, `exec_fd`, and `supplementary_gids` stay valid until `execveat`/`execve`.
            unsafe {
                sys::child_exec_trampoline(
                    store.mgr_pid,
                    devnull_fd,
                    stdout_wr.as_raw_fd(),
                    stderr_wr.as_raw_fd(),
                    exec_wr.as_raw_fd(),
                    gate_rd.as_raw_fd(),
                    ack_wr.as_raw_fd(),
                    exec_fd.as_raw_fd(),
                    cred_cfg,
                    sup_groups_ptr,
                    sup_groups_len,
                    prepared.exec_cstr.as_ptr().cast::<u8>(),
                    prepared.argv_ptrs.as_ptr(),
                    prepared.envp_ptrs.as_ptr(),
                )
            }
        }
        Err(err) => {
            return abort_pre_fork(unit, store, cg_root, &format!("fork() failed: {err}"));
        }
    };

    drop(stdout_wr);
    drop(stderr_wr);
    drop(exec_wr);
    drop(gate_rd);
    drop(ack_wr);
    drop(exec_fd);
    drop(prepared);

    let _ = sys::try_setpgid(child_pid, child_pid);
    let pidfd = sys::pidfd_open_nonblock(child_pid).ok();

    let Ok(starttime) = read_proc_starttime(child_pid) else {
        return abort_pre_gate_child(
            unit,
            store,
            cg_root,
            child_pid,
            pidfd,
            gate_wr,
            "failed reading child /proc/<pid>/stat starttime prior to cgroup placement",
            options.skip_sync_reap_probe,
        );
    };

    // Place child into its cgroup strictly BEFORE releasing `'G'` (Step 6).
    if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.as_ref())
        && let Err(err) = cg.place_child_pid(child_pid, &root.config.faults)
    {
        return abort_pre_gate_child(
            unit,
            store,
            cg_root,
            child_pid,
            pidfd,
            gate_wr,
            &format!("failed placing PID={child_pid} into cgroup.procs: {err}"),
            options.skip_sync_reap_probe,
        );
    }

    unit.state = ServiceState::Starting;
    unit.pid = Some(child_pid);
    unit.pgid = Some(child_pid);
    unit.starttime = Some(starttime);
    unit.pidfd = pidfd;
    unit.execution_may_have_occurred = false;
    unit.pre_gate_ack_received = false;
    unit.exec_eof_observed = false;
    unit.exec_timeout_triggered = false;
    unit.pre_gate_abort_pending = false;
    unit.stop_sigkill_sent = false;
    unit.exec_errno_len = 0;
    unit.exec_errno_buf = [0; 4];
    unit.exec_rd = Some(exec_rd);
    unit.ack_rd = Some(ack_rd);
    unit.gate_wr = Some(gate_wr);
    unit.stdout_rd = Some(stdout_rd);
    unit.stderr_rd = Some(stderr_rd);
    unit.stdout_buf.clear();
    unit.stderr_buf.clear();
    // Stash whether parent should demand VerifiedConfined proof once `'R'` arrives.
    unit.post_exec_quarantine_reason = if candidate_verified {
        None
    } else if !cg_active {
        Some(QuarantineReason::ProcessTreeUnverifiedPhase1)
    } else if unit.manifest.uid == 0 || has_root_group {
        Some(QuarantineReason::RootContainmentUnsandboxed)
    } else {
        Some(QuarantineReason::UnverifiedNonRootSecurity)
    };

    LaunchResult::PendingPreGateAck
}

/// Phase B of launch (Steps 7–9): awaits `'R'` on `ack_rd`, validates 4-part cgroup placement,
/// verifies `/proc/<pid>/status` (`NoNewPrivs=1`, 5 capability sets == 0), persists durable
/// `PHASE=forked` `.meta` with `CONFINEMENT_CLASS`, and releases `'G'`.
pub fn complete_pre_gate_after_ack(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    cg_root: Option<&CgroupRoot>,
    options: &LaunchOptions,
) -> LaunchResult {
    let Some(ref ack_rd) = unit.ack_rd else {
        return LaunchResult::PendingExecConfirm;
    };
    let mut b = [0u8; 1];
    match sys::read_nonblocking(ack_rd.as_raw_fd(), &mut b) {
        Ok(None) => return LaunchResult::PendingPreGateAck,
        Ok(Some(1)) if b[0] == b'R' => {
            unit.ack_rd = None;
            unit.pre_gate_ack_received = true;
        }
        Ok(Some(_)) | Err(_) => {
            // Child died / failed pre-'R' before gate release! Drain any errno from exec_rd.
            unit.ack_rd = None;
            let pre_errno = match read_exec_pipe_nonblocking(unit) {
                ExecPipeRead::Errno(e) => Some(e),
                _ => None,
            };
            let detail = if let Some(errno) = pre_errno {
                format!(
                    "[CAPABILITY_VERIFICATION_FAILED] child pre-'R' setup failed errno={errno} ({})",
                    std::io::Error::from_raw_os_error(errno)
                )
            } else {
                "[CAPABILITY_VERIFICATION_FAILED] child closed ack_pipe before signaling ready"
                    .to_string()
            };
            let pid = unit.pid.unwrap_or(0);
            let pidfd = unit.pidfd.take();
            let gate_wr = unit.gate_wr.take();
            return abort_pre_gate_optional(
                unit,
                store,
                cg_root,
                pid,
                pidfd,
                gate_wr,
                &detail,
                options.skip_sync_reap_probe,
                pre_errno,
            );
        }
    }

    let pid = unit.pid.unwrap_or(0);
    let starttime = unit.starttime.unwrap_or(0);

    // Step 7a: 4-part cgroup placement readback verification BEFORE `'G'`.
    if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.as_ref())
        && let Err(err) = cg.verify_placement(
            pid,
            starttime,
            root.config.verify_cgroup2_magic,
            &root.config.faults,
        )
    {
        let pidfd = unit.pidfd.take();
        let gate_wr = unit.gate_wr.take();
        return abort_pre_gate_optional(
            unit,
            store,
            cg_root,
            pid,
            pidfd,
            gate_wr,
            &err,
            options.skip_sync_reap_probe,
            None,
        );
    }

    // Step 7b: Parent `/proc/<pid>/status` security verification BEFORE `'G'`.
    let candidate_verified = unit.contained && unit.post_exec_quarantine_reason.is_none();
    let proc_status_res = match &options.simulate_proc_status {
        Some(mock) => Ok(mock.clone()),
        None => sys::read_proc_status_security(pid),
    };

    match proc_status_res {
        Ok(status) => {
            unit.security_no_new_privs = status.no_new_privs == 1;
            unit.security_caps_cleared = status.cap_eff == 0
                && status.cap_prm == 0
                && status.cap_inh == 0
                && status.cap_bnd == 0
                && status.cap_amb == 0;
            if candidate_verified {
                if let Err(err) =
                    status.verify_verified_confined(unit.manifest.uid, unit.manifest.gid)
                {
                    let pidfd = unit.pidfd.take();
                    let gate_wr = unit.gate_wr.take();
                    return abort_pre_gate_optional(
                        unit,
                        store,
                        cg_root,
                        pid,
                        pidfd,
                        gate_wr,
                        &format!(
                            "[CAPABILITY_VERIFICATION_FAILED] parent /proc/{pid}/status check failed: {err}"
                        ),
                        options.skip_sync_reap_probe,
                        Some(EPERM),
                    );
                }
                unit.confinement_class = ConfinementClass::VerifiedConfined;
            }
        }
        Err(err) => {
            if candidate_verified {
                let pidfd = unit.pidfd.take();
                let gate_wr = unit.gate_wr.take();
                return abort_pre_gate_optional(
                    unit,
                    store,
                    cg_root,
                    pid,
                    pidfd,
                    gate_wr,
                    &format!(
                        "[CAPABILITY_VERIFICATION_FAILED] unreadable /proc/{pid}/status: {err}"
                    ),
                    options.skip_sync_reap_probe,
                    None,
                );
            }
        }
    }

    // Step 8: Persist durable `PHASE=forked` `.meta` including exact verified `CONFINEMENT_CLASS`.
    let (meta_schema_version, socket_bind_mode, socket_owner_uid) =
        StateMetaRecord::socket_meta_for_manifest(&unit.manifest);
    let forked_rec = StateMetaRecord {
        service_id: unit.manifest.service_id.clone(),
        meta_schema_version,
        phase: MetaPhase::Forked,
        generation: unit.generation,
        parent_mgr_pid: store.mgr_pid,
        parent_mgr_starttime: store.mgr_starttime,
        exec_path: unit.manifest.exec.clone(),
        managed_sockets: unit.manifest.managed_sockets.clone(),
        socket_bind_mode,
        socket_owner_uid,
        started_monotonic_ns: sys::monotonic_now_ns(),
        pid: Some(pid),
        pgid: Some(pid),
        starttime: Some(starttime),
        cgroup_path: unit.cgroup_rel_path.clone(),
        contained: unit.contained,
        confinement_class: Some(unit.confinement_class),
        effective_uid: Some(unit.manifest.uid),
        effective_gid: Some(unit.manifest.gid),
        no_new_privs: Some(unit.security_no_new_privs),
        caps_cleared: Some(unit.security_caps_cleared),
        exec_fcaps_absent: Some(unit.security_exec_fcaps_absent),
    };
    if let Err(err) = write_forked_res(options.simulate_pre_gate_meta_fail, || {
        store.write_meta_atomic(&forked_rec)
    }) {
        let pidfd = unit.pidfd.take();
        let gate_wr = unit.gate_wr.take();
        return abort_pre_gate_optional(
            unit,
            store,
            cg_root,
            pid,
            pidfd,
            gate_wr,
            &err,
            options.skip_sync_reap_probe,
            None,
        );
    }

    // Step 9: Release 1-byte `'G'` gate to allow `execveat`/`execve`.
    let Some(gate_wr) = unit.gate_wr.take() else {
        let pidfd = unit.pidfd.take();
        return abort_pre_gate_optional(
            unit,
            store,
            cg_root,
            pid,
            pidfd,
            None,
            "missing gate_wr before `'G'` release",
            options.skip_sync_reap_probe,
            None,
        );
    };
    if options.simulate_gate_write_fail {
        let pidfd = unit.pidfd.take();
        return abort_pre_gate_child(
            unit,
            store,
            cg_root,
            pid,
            pidfd,
            gate_wr,
            "simulated gate_pipe release failure before execve",
            options.skip_sync_reap_probe,
        );
    }
    if let Err(err) = sys::write_all_raw(gate_wr.as_raw_fd(), b"G") {
        let pidfd = unit.pidfd.take();
        return abort_pre_gate_child(
            unit,
            store,
            cg_root,
            pid,
            pidfd,
            gate_wr,
            &format!("failed writing gate_pipe release byte: {err}"),
            options.skip_sync_reap_probe,
        );
    }
    drop(gate_wr);

    unit.execution_may_have_occurred = true;
    LaunchResult::PendingExecConfirm
}

pub fn abort_pre_gate_timeout(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    cg_root: Option<&CgroupRoot>,
    skip_sync_reap_probe: bool,
) -> LaunchResult {
    let pid = unit.pid.unwrap_or(0);
    let pidfd = unit.pidfd.take();
    let gate_wr = unit.gate_wr.take();
    abort_pre_gate_optional(
        unit,
        store,
        cg_root,
        pid,
        pidfd,
        gate_wr,
        "pre-gate handshake timed out before `'G'` release",
        skip_sync_reap_probe,
        None,
    )
}

fn cleanup_unit_empty_cgroup(unit: &mut UnitSlot, cg_root: Option<&CgroupRoot>) {
    if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.take()) {
        if root
            .verify_and_remove_empty_service_cgroup(&cg, None)
            .is_ok()
        {
            unit.clear_cgroup_membership();
        } else {
            unit.cgroup = Some(cg);
        }
    }
}

fn abort_pre_fork(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    cg_root: Option<&CgroupRoot>,
    reason: &str,
) -> LaunchResult {
    unit.execution_may_have_occurred = false;
    cleanup_unit_empty_cgroup(unit, cg_root);
    if let Some(sock) = store.check_managed_sockets_absent(&unit.manifest) {
        unit.state = ServiceState::Quarantined;
        unit.quarantine_reason = QuarantineReason::UnownedManagedSocket;
        return LaunchResult::Quarantined {
            reason: QuarantineReason::UnownedManagedSocket,
            detail: format!("[UNOWNED_MANAGED_SOCKET] {reason}; socket '{sock}' exists"),
        };
    }
    let _ = store.remove_meta_if_present(&unit.manifest.service_id);
    unit.meta_retained = false;
    unit.state = ServiceState::Failed;
    LaunchResult::PreExecFailure {
        detail: reason.to_string(),
    }
}

fn write_forked_res(
    simulate_fail: bool,
    write_fn: impl FnOnce() -> down_runtime::error::Result<()>,
) -> Result<(), String> {
    if simulate_fail {
        return Err(
            "simulated PHASE=forked .meta persistence failure before gate release".to_string(),
        );
    }
    write_fn().map_err(|err| format!("failed persisting PHASE=forked before gate release: {err}"))
}

#[allow(clippy::too_many_arguments)]
fn abort_pre_gate_child(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    cg_root: Option<&CgroupRoot>,
    child_pid: i32,
    pidfd: Option<OwnedFd>,
    gate_wr: OwnedFd,
    reason: &str,
    skip_sync_reap_probe: bool,
) -> LaunchResult {
    abort_pre_gate_optional(
        unit,
        store,
        cg_root,
        child_pid,
        pidfd,
        Some(gate_wr),
        reason,
        skip_sync_reap_probe,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn abort_pre_gate_optional(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    cg_root: Option<&CgroupRoot>,
    child_pid: i32,
    pidfd: Option<OwnedFd>,
    gate_wr: Option<OwnedFd>,
    reason: &str,
    skip_sync_reap_probe: bool,
    errno_hint: Option<i32>,
) -> LaunchResult {
    drop(gate_wr);
    if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.as_ref()) {
        let _ = cg.send_cgroup_kill(&root.config.faults);
    }
    if let Some(ref pfd) = pidfd {
        let _ = sys::pidfd_send_signal(pfd, SIGKILL);
    } else if child_pid > 0 {
        let _ = sys::kill_raw(child_pid, SIGKILL);
    }
    unit.execution_may_have_occurred = false;

    if !skip_sync_reap_probe
        && child_pid > 0
        && let Ok(Some((_, disp))) = sys::waitpid_nohang(child_pid)
    {
        unit.last_exit = Some(disp);
        unit.clear_process_handles();
        if errno_hint.is_some() {
            unit.quarantine_reason = QuarantineReason::CapabilityVerificationFailed;
        }
        let cg_ready = match (cg_root, unit.cgroup.take()) {
            (Some(root), Some(cg)) => {
                if root
                    .verify_and_remove_empty_service_cgroup(&cg, None)
                    .is_ok()
                {
                    unit.clear_cgroup_membership();
                    true
                } else {
                    unit.cgroup = Some(cg);
                    false
                }
            }
            _ => true,
        };
        if cg_ready {
            unit.pre_gate_abort_pending = false;
            return abort_pre_fork(unit, store, cg_root, reason);
        }
        // Main child already reaped (`unit.pid == None`); await ONLY cgroup drain asynchronously!
        unit.stop_sigkill_sent = true;
        unit.pre_gate_abort_pending = true;
        unit.awaiting_cgroup_drain = unit.cgroup.is_some();
        unit.state = ServiceState::Stopping;
        return LaunchResult::PendingPreGateAbort {
            detail: reason.to_string(),
        };
    }

    unit.exec_rd = None;
    unit.ack_rd = None;
    unit.stdout_rd = None;
    unit.stderr_rd = None;
    unit.pid = if child_pid > 0 { Some(child_pid) } else { None };
    unit.pgid = if child_pid > 0 { Some(child_pid) } else { None };
    unit.pidfd = pidfd;
    unit.stop_sigkill_sent = true;
    unit.pre_gate_abort_pending = true;
    unit.awaiting_cgroup_drain = unit.cgroup.is_some();
    unit.state = ServiceState::Stopping;
    LaunchResult::PendingPreGateAbort {
        detail: reason.to_string(),
    }
}

/// Drains `exec_rd` nonblocking up to 4 bytes without closing it until EOF/terminal state.
pub fn read_exec_pipe_nonblocking(unit: &mut UnitSlot) -> ExecPipeRead {
    let Some(ref fd) = unit.exec_rd else {
        return if unit.exec_errno_len == 4 {
            ExecPipeRead::Errno(i32::from_ne_bytes(unit.exec_errno_buf))
        } else if unit.exec_eof_observed && unit.exec_errno_len == 0 {
            ExecPipeRead::CleanEof
        } else if unit.exec_errno_len > 0 {
            ExecPipeRead::Truncated
        } else {
            ExecPipeRead::Pending
        };
    };

    let raw = fd.as_raw_fd();
    loop {
        if unit.exec_errno_len == 4 {
            return ExecPipeRead::Errno(i32::from_ne_bytes(unit.exec_errno_buf));
        }
        let mut tmp = [0u8; 4];
        let want = 4 - unit.exec_errno_len;
        match sys::read_nonblocking(raw, &mut tmp[..want]) {
            Ok(None) => return ExecPipeRead::Pending,
            Ok(Some(0)) => {
                unit.exec_eof_observed = true;
                return match unit.exec_errno_len {
                    0 => ExecPipeRead::CleanEof,
                    4 => ExecPipeRead::Errno(i32::from_ne_bytes(unit.exec_errno_buf)),
                    _ => ExecPipeRead::Truncated,
                };
            }
            Ok(Some(n)) => {
                unit.exec_errno_buf[unit.exec_errno_len..unit.exec_errno_len + n]
                    .copy_from_slice(&tmp[..n]);
                unit.exec_errno_len += n;
            }
            Err(_) => {
                return ExecPipeRead::Truncated;
            }
        }
    }
}

/// Evaluates `exec_rd` readiness correlated strictly with live-child `waitpid(pid, WNOHANG) == 0`.
pub fn handle_exec_pipe_ready(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    now_ms: u64,
) -> ExecConfirmOutcome {
    if unit.state != ServiceState::Starting {
        unit.exec_rd = None;
        return ExecConfirmOutcome::StillPending;
    }

    match read_exec_pipe_nonblocking(unit) {
        ExecPipeRead::Pending => ExecConfirmOutcome::StillPending,
        ExecPipeRead::Errno(errno) => {
            unit.exec_rd = None;
            unit.execution_may_have_occurred = false;
            ExecConfirmOutcome::ConfirmedPreExecErrno { errno }
        }
        ExecPipeRead::Truncated => {
            unit.exec_rd = None;
            unit.execution_may_have_occurred = true;
            ExecConfirmOutcome::AmbiguousQuarantine {
                reason: QuarantineReason::AmbiguousExecConfirmation,
                detail: "[AMBIGUOUS_EXEC_CONFIRMATION] truncated bytes on exec_pipe".to_string(),
                reaped_exit: None,
            }
        }
        ExecPipeRead::CleanEof => {
            unit.exec_rd = None;
            if unit.exec_timeout_triggered {
                return ExecConfirmOutcome::AmbiguousQuarantine {
                    reason: QuarantineReason::ProcessTreeUnverifiedPhase1,
                    detail: "[PROCESS_TREE_UNVERIFIED_PHASE1] exec EOF arrived after EXEC_CONFIRM_TIMEOUT".to_string(),
                    reaped_exit: None,
                };
            }
            let Some(pid) = unit.pid else {
                return ExecConfirmOutcome::AmbiguousQuarantine {
                    reason: QuarantineReason::AmbiguousExecConfirmation,
                    detail: "[AMBIGUOUS_EXEC_CONFIRMATION] exec EOF with missing child PID"
                        .to_string(),
                    reaped_exit: None,
                };
            };

            // Mandatory live-child verification: EOF alone NEVER proves execve succeeded!
            match sys::waitpid_nohang(pid) {
                Ok(None) => {
                    // Child is genuinely still alive while CLOEXEC `exec_wr` closed -> Outcome A confirmed!
                    let Ok(st) = read_proc_starttime(pid) else {
                        return ExecConfirmOutcome::AmbiguousQuarantine {
                            reason: QuarantineReason::AmbiguousExecConfirmation,
                            detail: "[AMBIGUOUS_EXEC_CONFIRMATION] /proc/<pid>/stat vanished after live waitpid".to_string(),
                            reaped_exit: None,
                        };
                    };
                    let (meta_schema_version, socket_bind_mode, socket_owner_uid) =
                        StateMetaRecord::socket_meta_for_manifest(&unit.manifest);
                    let rec = StateMetaRecord {
                        service_id: unit.manifest.service_id.clone(),
                        meta_schema_version,
                        phase: MetaPhase::Running,
                        generation: unit.generation,
                        parent_mgr_pid: store.mgr_pid,
                        parent_mgr_starttime: store.mgr_starttime,
                        exec_path: unit.manifest.exec.clone(),
                        managed_sockets: unit.manifest.managed_sockets.clone(),
                        socket_bind_mode,
                        socket_owner_uid,
                        started_monotonic_ns: sys::monotonic_now_ns(),
                        pid: Some(pid),
                        pgid: unit.pgid.or(Some(pid)),
                        starttime: Some(st),
                        cgroup_path: unit.cgroup_rel_path.clone(),
                        contained: unit.contained,
                        confinement_class: Some(unit.confinement_class),
                        effective_uid: Some(unit.manifest.uid),
                        effective_gid: Some(unit.manifest.gid),
                        no_new_privs: Some(unit.security_no_new_privs),
                        caps_cleared: Some(unit.security_caps_cleared),
                        exec_fcaps_absent: Some(unit.security_exec_fcaps_absent),
                    };
                    if let Err(err) = store.write_meta_atomic(&rec) {
                        // Case I: post-execve .meta update failed -> fail closed Stopping -> Quarantined.
                        unit.quarantine_reason = QuarantineReason::MetaUpdateFailed;
                        unit.meta_retained = true;
                        signal_unit_term(unit);
                        unit.state = ServiceState::Stopping;
                        return ExecConfirmOutcome::MetaUpgradeFailedStopping {
                            detail: format!("failed updating PHASE=running .meta: {err}"),
                        };
                    }
                    unit.starttime = Some(st);
                    unit.meta_retained = true;
                    match unit.manifest.readiness_mode {
                        ReadinessMode::Notify => {
                            unit.state = ServiceState::Running;
                        }
                        ReadinessMode::None => {
                            unit.state = ServiceState::Ready;
                            unit.ready_since_ms = Some(now_ms);
                            unit.health_reset_armed = true;
                        }
                    }
                    ExecConfirmOutcome::ConfirmedRunning
                }
                Ok(Some((_, disp))) => {
                    // Dead on EOF! Treat strictly as Outcome C Ambiguous Quarantine and report the already-reaped exit status.
                    unit.last_exit = Some(disp);
                    ExecConfirmOutcome::AmbiguousQuarantine {
                        reason: QuarantineReason::AmbiguousExecConfirmation,
                        detail: format!(
                            "[AMBIGUOUS_EXEC_CONFIRMATION] child exited ({}) before exec confirmation",
                            disp.format_short()
                        ),
                        reaped_exit: Some(disp),
                    }
                }
                Err(err) => ExecConfirmOutcome::AmbiguousQuarantine {
                    reason: QuarantineReason::AmbiguousExecConfirmation,
                    detail: format!(
                        "[AMBIGUOUS_EXEC_CONFIRMATION] waitpid failed on EOF check: {err}"
                    ),
                    reaped_exit: None,
                },
            }
        }
    }
}

/// Sends `SIGTERM` safely via `-pgid` with `pidfd` fallback if needed.
pub fn signal_unit_term(unit: &UnitSlot) {
    send_signal_to_unit(unit, SIGTERM);
}

/// Sends `SIGKILL` safely via `cgroup.kill` (if contained), `-pgid`, and `pidfd_send_signal`.
pub fn signal_unit_kill_with_cgroup(unit: &mut UnitSlot, cg_root: Option<&CgroupRoot>) {
    unit.stop_sigkill_sent = true;
    if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.as_ref()) {
        let _ = cg.send_cgroup_kill(&root.config.faults);
    }
    send_signal_to_unit(unit, SIGKILL);
}

/// Sends `SIGKILL` safely via `-pgid` and `pidfd_send_signal`.
pub fn signal_unit_kill(unit: &mut UnitSlot) {
    signal_unit_kill_with_cgroup(unit, None);
}

fn send_signal_to_unit(unit: &UnitSlot, sig: i32) {
    let mut pg_sent = false;
    if let Some(pgid) = unit.pgid
        && pgid > 0
        && sys::kill_raw(-pgid, sig).is_ok()
    {
        pg_sent = true;
    }
    if !pg_sent && let Some(ref pfd) = unit.pidfd {
        let _ = sys::pidfd_send_signal(pfd, sig);
    } else if sig == SIGKILL
        && let Some(ref pfd) = unit.pidfd
    {
        // On forced SIGKILL escalation, also ensure direct PID is hit if child called setsid/setpgid.
        let _ = sys::pidfd_send_signal(pfd, sig);
    }
}

/// Context inputs for classifying a reaped process exit with optional cgroup v2 drain.
#[derive(Debug, Clone, Copy)]
pub struct ReapExitContext {
    pub disp: ExitDisposition,
    pub shutting_down: bool,
    pub stop_requested_by_operator: bool,
    pub restart_requested_by_operator: bool,
    pub confirmed_pre_exec_errno: Option<i32>,
    pub now_ms: u64,
}

/// Evaluates termination/drain once `unit.pid` is reaped (and optionally `cgroup.events` drained).
/// Returns `(new_state, log_message, needs_async_cgroup_drain)`.
pub fn classify_reaped_exit_with_cgroup(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    cg_root: Option<&CgroupRoot>,
    ctx: ReapExitContext,
) -> (ServiceState, Option<String>, bool) {
    let ReapExitContext {
        disp,
        shutting_down,
        stop_requested_by_operator,
        restart_requested_by_operator,
        confirmed_pre_exec_errno,
        now_ms,
    } = ctx;

    unit.last_exit = Some(disp);
    let was_pre_gate_abort = unit.pre_gate_abort_pending;

    if was_pre_gate_abort {
        unit.execution_may_have_occurred = false;
        unit.clear_process_handles();
        if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.as_ref()) {
            let _ = cg.send_cgroup_kill(&root.config.faults);
            if let Err(err) = root.verify_and_remove_empty_service_cgroup(cg, None) {
                if err.contains("[MISSING_CGROUP_FOR_CONTAINED_META]") {
                    let msg = format!(
                        "[MISSING_CGROUP_FOR_CONTAINED_META] pre-gate cgroup '{}' disappeared during abort",
                        cg.cgroup_rel_path
                    );
                    unit.clear_cgroup_membership();
                    unit.awaiting_cgroup_drain = false;
                    unit.quarantine_reason = QuarantineReason::MissingCgroupForContainedMeta;
                    unit.state = ServiceState::Quarantined;
                    return (ServiceState::Quarantined, Some(msg), false);
                }
                unit.awaiting_cgroup_drain = true;
                unit.state = ServiceState::Stopping;
                unit.pre_gate_abort_pending = true;
                return (ServiceState::Stopping, None, true);
            }
            unit.clear_cgroup_membership();
        }
        unit.awaiting_cgroup_drain = false;
        if let Some(sock) = store.check_managed_sockets_absent(&unit.manifest) {
            unit.state = ServiceState::Quarantined;
            unit.quarantine_reason = QuarantineReason::UnownedManagedSocket;
            return (
                ServiceState::Quarantined,
                Some(format!(
                    "[UNOWNED_MANAGED_SOCKET] pre-gate abort reap found existing socket '{sock}'"
                )),
                false,
            );
        }
        let _ = store.remove_meta_if_present(&unit.manifest.service_id);
        unit.meta_retained = false;
        if shutting_down || stop_requested_by_operator {
            unit.state = ServiceState::Stopped;
            return (
                ServiceState::Stopped,
                Some("pre-gate aborted child reaped cleanly during shutdown/stop".to_string()),
                false,
            );
        }
        let (st, msg) = transition_pre_exec_failure(unit, 125 /* ECANCELED */, now_ms);
        return (st, msg, false);
    }

    // Drain any buffered exec_pipe data BEFORE classifying a `Starting` exit (`SIGCHLD`-first guard).
    let piped = if unit.state == ServiceState::Starting {
        if let Some(errno) = confirmed_pre_exec_errno {
            ExecPipeRead::Errno(errno)
        } else {
            read_exec_pipe_nonblocking(unit)
        }
    } else if let Some(errno) = confirmed_pre_exec_errno {
        ExecPipeRead::Errno(errno)
    } else {
        ExecPipeRead::CleanEof
    };

    let prev_state = unit.state;
    unit.clear_process_handles();

    if let ExecPipeRead::Errno(errno) = piped {
        // Outcome B: confirmed execve/execveat NEVER succeeded!
        unit.execution_may_have_occurred = false;
        if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.as_ref()) {
            let _ = cg.send_cgroup_kill(&root.config.faults);
            if let Err(err) = root.verify_and_remove_empty_service_cgroup(cg, None) {
                if err.contains("[MISSING_CGROUP_FOR_CONTAINED_META]") {
                    let msg = format!(
                        "[MISSING_CGROUP_FOR_CONTAINED_META] cgroup '{}' vanished on pre-exec errno={errno}",
                        cg.cgroup_rel_path
                    );
                    unit.clear_cgroup_membership();
                    unit.awaiting_cgroup_drain = false;
                    unit.quarantine_reason = QuarantineReason::MissingCgroupForContainedMeta;
                    unit.state = ServiceState::Quarantined;
                    return (ServiceState::Quarantined, Some(msg), false);
                }
                unit.exec_errno_buf = errno.to_ne_bytes();
                unit.exec_errno_len = 4;
                unit.pre_gate_abort_pending = true;
                unit.awaiting_cgroup_drain = true;
                unit.state = ServiceState::Stopping;
                return (ServiceState::Stopping, None, true);
            }
            unit.clear_cgroup_membership();
        }
        unit.awaiting_cgroup_drain = false;
        if let Some(sock) = store.check_managed_sockets_absent(&unit.manifest) {
            unit.state = ServiceState::Quarantined;
            unit.quarantine_reason = QuarantineReason::UnownedManagedSocket;
            return (
                ServiceState::Quarantined,
                Some(format!(
                    "[UNOWNED_MANAGED_SOCKET] unexpected socket '{sock}' present after exec errno={errno}"
                )),
                false,
            );
        }
        let _ = store.remove_meta_if_present(&unit.manifest.service_id);
        unit.meta_retained = false;
        let (st, msg) = transition_pre_exec_failure(unit, errno, now_ms);
        return (st, msg, false);
    }

    if unit.exec_timeout_triggered {
        unit.post_exec_quarantine_reason = Some(QuarantineReason::ProcessTreeUnverifiedPhase1);
    } else if prev_state == ServiceState::Starting {
        unit.post_exec_quarantine_reason = Some(QuarantineReason::AmbiguousExecConfirmation);
    }

    // If active cgroup v2 exists: NEVER accept main-PID reap as tree termination!
    if let (Some(root), Some(cg)) = (cg_root, unit.cgroup.as_ref())
        && root.is_active()
    {
        match cg.is_populated(&root.config.faults) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Cgroup disappeared mid-run -> fail closed immediately!
                let msg = format!(
                    "[MISSING_CGROUP_FOR_CONTAINED_META] cgroup '{}' vanished mid-run ({}); retaining .meta & sockets",
                    cg.cgroup_rel_path,
                    disp.format_short()
                );
                unit.clear_cgroup_membership();
                unit.awaiting_cgroup_drain = false;
                unit.quarantine_reason = QuarantineReason::MissingCgroupForContainedMeta;
                unit.state = ServiceState::Quarantined;
                return (ServiceState::Quarantined, Some(msg), false);
            }
            Err(_) | Ok(true) => {
                // Live setsid()/setpgid()/fork() descendants remain -> issue `cgroup.kill` and wait asynchronously!
                let _ = cg.send_cgroup_kill(&root.config.faults);
                unit.awaiting_cgroup_drain = true;
                unit.state = ServiceState::Stopping;
                return (
                    ServiceState::Stopping,
                    Some(format!(
                        "main PID exited ({}) while cgroup '{}' remained populated; awaiting cgroup.kill drain",
                        disp.format_short(),
                        cg.cgroup_rel_path
                    )),
                    true,
                );
            }
            Ok(false) => {}
        }
        if let Err(err) = root.verify_and_remove_empty_service_cgroup(cg, None) {
            if err.contains("[MISSING_CGROUP_FOR_CONTAINED_META]") {
                let msg = format!(
                    "[MISSING_CGROUP_FOR_CONTAINED_META] cgroup '{}' disappeared before removal ({})",
                    cg.cgroup_rel_path,
                    disp.format_short()
                );
                unit.clear_cgroup_membership();
                unit.awaiting_cgroup_drain = false;
                unit.quarantine_reason = QuarantineReason::MissingCgroupForContainedMeta;
                unit.state = ServiceState::Quarantined;
                return (ServiceState::Quarantined, Some(msg), false);
            }
            let _ = cg.send_cgroup_kill(&root.config.faults);
            unit.awaiting_cgroup_drain = true;
            unit.state = ServiceState::Stopping;
            return (ServiceState::Stopping, None, true);
        }
        unit.cgroup = None;
        unit.awaiting_cgroup_drain = false;
        let out = finalize_post_exec_tree_terminated(
            unit,
            store,
            disp,
            shutting_down,
            stop_requested_by_operator,
            restart_requested_by_operator,
            now_ms,
        );
        // Safe to clear all cgroup membership fields strictly AFTER `finalize_post_exec_tree_terminated`
        // evaluates `unit.is_verified_confined()` for socket reclaim and `.meta` cleanup.
        unit.clear_cgroup_membership();
        return out;
    }

    if shutting_down {
        unit.state = ServiceState::Stopped;
        return (ServiceState::Stopped, None, false);
    }

    // Fallback Phase 1 (Uncontained / cgroup missing): retain .meta and sockets strictly -> Quarantine!
    if let Some(q) = unit.post_exec_quarantine_reason {
        unit.quarantine_reason = q;
    } else if unit.quarantine_reason == QuarantineReason::None {
        unit.quarantine_reason = QuarantineReason::ProcessTreeUnverifiedPhase1;
    }
    unit.state = ServiceState::Quarantined;
    (
        ServiceState::Quarantined,
        Some(format!(
            "[{}] '{}' terminated ({}) — retained .meta in Phase 1",
            unit.quarantine_reason.code(),
            unit.manifest.service_id,
            disp.format_short()
        )),
        false,
    )
}

/// Completes teardown strictly AFTER all 5 `TreeTerminatedVerified` gates succeed (`rmdir == 0`).
pub fn finalize_post_exec_tree_terminated(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    disp: ExitDisposition,
    shutting_down: bool,
    stop_requested_by_operator: bool,
    restart_requested_by_operator: bool,
    now_ms: u64,
) -> (ServiceState, Option<String>, bool) {
    if let Some(forced_reason) = unit.post_exec_quarantine_reason {
        unit.quarantine_reason = forced_reason;
        unit.state = ServiceState::Quarantined;
        return (
            ServiceState::Quarantined,
            Some(format!(
                "[{}] '{}' cgroup drained ({}) but failed exec confirmation; retaining .meta & sockets",
                forced_reason.code(),
                unit.manifest.service_id,
                disp.format_short()
            )),
            false,
        );
    }

    if shutting_down {
        // On graceful shutdown, verified confined units reclaim sockets strictly matching launch
        // ownership before removing .meta; failure retains .meta/sockets fail-closed.
        if unit.is_verified_confined() {
            if store.reclaim_managed_sockets(&unit.manifest).is_ok() {
                let _ = store.remove_meta_if_present(&unit.manifest.service_id);
                unit.meta_retained = false;
            } else {
                unit.quarantine_reason = QuarantineReason::StaleSocketOwnershipUncertain;
            }
        }
        unit.state = ServiceState::Stopped;
        return (ServiceState::Stopped, None, false);
    }

    // Security Gate: TreeTerminatedVerified ALONE never authorizes socket reclamation or restart!
    // BOTH `TreeTerminatedVerified` AND `ConfinementClass::VerifiedConfined` (`anti_escape == true`) required.
    if !unit.is_verified_confined() {
        let reason = match unit.confinement_class {
            ConfinementClass::CooperativeRoot => QuarantineReason::RootContainmentUnsandboxed,
            ConfinementClass::UnverifiedNonRoot => QuarantineReason::UnverifiedNonRootSecurity,
            ConfinementClass::Uncontained | ConfinementClass::VerifiedConfined => {
                QuarantineReason::ProcessTreeUnverifiedPhase1
            }
        };
        unit.quarantine_reason = reason;
        unit.state = ServiceState::Quarantined;
        return (
            ServiceState::Quarantined,
            Some(format!(
                "[{}] '{}' tree terminated ({}) under {:?}; retaining .meta & MANAGED_SOCKET and refusing unattended restart",
                reason.code(),
                unit.manifest.service_id,
                disp.format_short(),
                unit.confinement_class
            )),
            false,
        );
    }

    // `VerifiedConfined` + `TreeTerminatedVerified` verified -> safe to reclaim sockets & remove `.meta`!
    if let Err(err) = store.reclaim_managed_sockets(&unit.manifest) {
        unit.quarantine_reason = QuarantineReason::StaleSocketOwnershipUncertain;
        unit.state = ServiceState::Quarantined;
        return (
            ServiceState::Quarantined,
            Some(format!(
                "[STALE_SOCKET_OWNERSHIP_UNCERTAIN] reclaim MANAGED_SOCKET failed for '{}': {err}",
                unit.manifest.service_id
            )),
            false,
        );
    }
    let _ = store.remove_meta_if_present(&unit.manifest.service_id);
    unit.meta_retained = false;
    unit.execution_may_have_occurred = false;

    if stop_requested_by_operator {
        unit.state = ServiceState::Stopped;
        return (
            ServiceState::Stopped,
            Some(format!(
                "'{}' VerifiedConfined stopped cleanly ({}) -> Stopped (sockets reclaimed)",
                unit.manifest.service_id,
                disp.format_short()
            )),
            false,
        );
    }

    if restart_requested_by_operator {
        unit.restarts = unit.restarts.saturating_add(1);
        unit.state = ServiceState::Restarting;
        return (
            ServiceState::Restarting,
            Some(format!(
                "'{}' VerifiedConfined tree terminated ({}) for operator RESTART; reclaimed sockets and scheduled restart in {}ms",
                unit.manifest.service_id,
                disp.format_short(),
                unit.next_backoff_ms()
            )),
            false,
        );
    }

    if unit.manifest.restart_policy == RestartPolicy::Never {
        unit.state = ServiceState::Stopped;
        return (
            ServiceState::Stopped,
            Some(format!(
                "'{}' VerifiedConfined tree terminated cleanly ({}) -> Stopped (sockets reclaimed)",
                unit.manifest.service_id,
                disp.format_short()
            )),
            false,
        );
    }

    // RESTART_POLICY=always restarts on all exits; on-failure restarts on non-zero/signaled exit.
    let clean_exit_zero = matches!(disp, ExitDisposition::Exited(0));
    if unit.manifest.restart_policy == RestartPolicy::OnFailure && clean_exit_zero {
        unit.state = ServiceState::Stopped;
        return (
            ServiceState::Stopped,
            Some(format!(
                "'{}' VerifiedConfined exited cleanly (0) under on-failure -> Stopped (sockets reclaimed)",
                unit.manifest.service_id
            )),
            false,
        );
    }

    let (st, msg) = transition_post_exec_failure(unit, disp, now_ms);
    (st, msg, false)
}

fn transition_post_exec_failure(
    unit: &mut UnitSlot,
    disp: ExitDisposition,
    now_ms: u64,
) -> (ServiceState, Option<String>) {
    if unit.manifest.restart_limit == 0 || unit.record_failure_timestamp(now_ms) {
        unit.state = ServiceState::Quarantined;
        unit.quarantine_reason = QuarantineReason::PreExecRestartLimit;
        (
            ServiceState::Quarantined,
            Some(format!(
                "[PRE_EXEC_RESTART_LIMIT] post-exec exit ({}) exceeded limit {}; Quarantined",
                disp.format_short(),
                unit.manifest.restart_limit
            )),
        )
    } else {
        unit.consecutive_failures = unit.consecutive_failures.saturating_add(1);
        unit.restarts = unit.restarts.saturating_add(1);
        unit.state = ServiceState::Restarting;
        (
            ServiceState::Restarting,
            Some(format!(
                "VerifiedConfined service exited ({}); reclaimed sockets and scheduled restart backoff in {}ms",
                disp.format_short(),
                unit.next_backoff_ms()
            )),
        )
    }
}

/// Phase 1 compatibility wrapper preserved for existing standalone unit tests.
pub fn classify_reaped_exit(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    disp: ExitDisposition,
    shutting_down: bool,
    confirmed_pre_exec_errno: Option<i32>,
    now_ms: u64,
) -> (ServiceState, Option<String>) {
    let (st, msg, _) = classify_reaped_exit_with_cgroup(
        unit,
        store,
        None,
        ReapExitContext {
            disp,
            shutting_down,
            stop_requested_by_operator: false,
            restart_requested_by_operator: false,
            confirmed_pre_exec_errno,
            now_ms,
        },
    );
    (st, msg)
}

fn transition_pre_exec_failure(
    unit: &mut UnitSlot,
    errno: i32,
    now_ms: u64,
) -> (ServiceState, Option<String>) {
    let err_msg = std::io::Error::from_raw_os_error(errno);
    match unit.manifest.restart_policy {
        RestartPolicy::Never => {
            unit.state = ServiceState::Stopped;
            (
                ServiceState::Stopped,
                Some(format!(
                    "execve pre-exec failed errno={errno} ({err_msg}); RESTART_POLICY=never -> Stopped"
                )),
            )
        }
        RestartPolicy::OnFailure | RestartPolicy::Always => {
            if unit.manifest.restart_limit == 0 || unit.record_failure_timestamp(now_ms) {
                unit.state = ServiceState::Quarantined;
                unit.quarantine_reason = QuarantineReason::PreExecRestartLimit;
                (
                    ServiceState::Quarantined,
                    Some(format!(
                        "[PRE_EXEC_RESTART_LIMIT] execve failed errno={errno} ({err_msg}); exceeded limit {}",
                        unit.manifest.restart_limit
                    )),
                )
            } else {
                unit.consecutive_failures = unit.consecutive_failures.saturating_add(1);
                unit.restarts = unit.restarts.saturating_add(1);
                unit.state = ServiceState::Restarting;
                (
                    ServiceState::Restarting,
                    Some(format!(
                        "execve pre-exec failed errno={errno} ({err_msg}); scheduling backoff retry in {}ms",
                        unit.next_backoff_ms()
                    )),
                )
            }
        }
    }
}

struct PreparedExecArgs {
    exec_cstr: CString,
    _argv_cstrs: Vec<CString>,
    _envp_cstrs: Vec<CString>,
    argv_ptrs: Vec<*const u8>,
    envp_ptrs: Vec<*const u8>,
}

impl PreparedExecArgs {
    fn build(unit: &UnitSlot, store: &RuntimeStore) -> Result<Self, ()> {
        let exec_cstr = CString::new(unit.manifest.exec.as_str()).map_err(|_| ())?;
        let mut argv_cstrs = Vec::with_capacity(1 + unit.manifest.arguments.len());
        argv_cstrs.push(exec_cstr.clone());
        for arg in &unit.manifest.arguments {
            argv_cstrs.push(CString::new(arg.as_str()).map_err(|_| ())?);
        }
        let mut argv_ptrs: Vec<*const u8> =
            argv_cstrs.iter().map(|s| s.as_ptr().cast::<u8>()).collect();
        argv_ptrs.push(core::ptr::null());

        let notify_str = store.paths.notify_sock.to_string_lossy();
        let log_str = store.paths.log_sock.to_string_lossy();
        let env_entries = [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            format!("DOWN_SERVICE={}", unit.manifest.service_id),
            format!("NOTIFY_SOCKET={notify_str}"),
            format!("DOWN_LOG_SOCKET={log_str}"),
        ];
        let mut envp_cstrs = Vec::with_capacity(env_entries.len());
        for e in env_entries {
            envp_cstrs.push(CString::new(e).map_err(|_| ())?);
        }
        let mut envp_ptrs: Vec<*const u8> =
            envp_cstrs.iter().map(|s| s.as_ptr().cast::<u8>()).collect();
        envp_ptrs.push(core::ptr::null());

        Ok(Self {
            exec_cstr,
            _argv_cstrs: argv_cstrs,
            _envp_cstrs: envp_cstrs,
            argv_ptrs,
            envp_ptrs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ServiceManifest;
    use crate::state::{MetaStatus, RuntimePaths};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixDatagram;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct SubprocFx {
        root: PathBuf,
        store: RuntimeStore,
        policy: ManifestPolicy,
        devnull: OwnedFd,
    }

    impl SubprocFx {
        fn new(name: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "down-svcmgr-proc-{name}-{}-{nanos}",
                std::process::id()
            ));
            let run_dir = root.join("run");
            let store = RuntimeStore::open_and_lock(RuntimePaths::in_dir(&run_dir)).unwrap();
            let passwd = root.join("passwd");
            let group = root.join("group");
            let uid = sys::current_uid();
            let gid = sys::current_egid();
            fs::write(&passwd, format!("tester:x:{uid}:{gid}:test:/:/bin/sh\n")).unwrap();
            fs::write(&group, format!("tester:x:{gid}:\n")).unwrap();
            let policy = ManifestPolicy::for_tests(&passwd, &group);
            let devnull = open_dev_null().unwrap();
            Self {
                root,
                store,
                policy,
                devnull,
            }
        }

        fn make_exec(&self, name: &str, script_body: &str) -> PathBuf {
            let p = self.root.join(name);
            fs::write(&p, script_body).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        }

        fn manifest(
            &self,
            id: &str,
            exec: &Path,
            args: &[&str],
            sockets: &[&str],
        ) -> ServiceManifest {
            let uid = sys::current_uid();
            let gid = sys::current_egid();
            let mut sup = sys::current_supplementary_groups().unwrap_or_default();
            if !sup.contains(&gid) {
                sup.push(gid);
            }
            sup.sort_unstable();
            sup.dedup();
            ServiceManifest {
                service_id: id.into(),
                exec: exec.to_string_lossy().into_owned(),
                arguments: args.iter().map(|s| s.to_string()).collect(),
                readiness_mode: ReadinessMode::Notify,
                depends_on: Vec::new(),
                wants: Vec::new(),
                required: false,
                start_timeout_ms: 5000,
                stop_timeout_ms: 2000,
                restart_policy: RestartPolicy::OnFailure,
                restart_limit: 2,
                restart_window_secs: 30,
                restart_delay_ms: 100,
                user: "tester".into(),
                group: "tester".into(),
                uid,
                gid,
                supplementary_gids: sup,
                managed_sockets: sockets.iter().map(|s| s.to_string()).collect(),
                managed_socket_specs: sockets
                    .iter()
                    .filter_map(|s| crate::manifest::ManagedSocket::legacy_self_bound(*s).ok())
                    .collect(),
            }
        }
    }

    impl Drop for SubprocFx {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn launches_real_child_confirms_running_and_preserves_blocking_stdout_and_clean_fds() {
        let fx = SubprocFx::new("launch-ok");
        let report_file = fx.root.join("child-env.txt");
        let exec = fx.make_exec(
            "svc.sh",
            &format!(
                "#!/bin/sh\n\
                echo \"OUT_LINE\"\n\
                echo \"ERR_LINE\" >&2\n\
                printf '%s|%s|%s\\n' \"$DOWN_SERVICE\" \"$NOTIFY_SOCKET\" \"$(ls /proc/$$/fd | tr '\\n' ',')\" > '{0}.tmp' && mv '{0}.tmp' '{0}'\n\
                sleep 2\n",
                report_file.display()
            ),
        );
        let mut unit = UnitSlot::new(fx.manifest("svc-ok", &exec, &[], &[]));

        let extra_parent_fd = open_dev_null().unwrap();
        let res = launch_unit(&mut unit, &fx.store, &fx.policy, fx.devnull.as_raw_fd());
        assert_eq!(res, LaunchResult::PendingExecConfirm);
        assert_eq!(unit.state, ServiceState::Starting);

        // Wait briefly for child exec_pipe EOF while child sleeps alive -> Outcome A confirmed!
        let mut confirmed = ExecConfirmOutcome::StillPending;
        for _ in 0..100 {
            confirmed = handle_exec_pipe_ready(&mut unit, &fx.store, 100);
            if confirmed != ExecConfirmOutcome::StillPending {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(confirmed, ExecConfirmOutcome::ConfirmedRunning);
        assert_eq!(unit.state, ServiceState::Running);
        assert!(matches!(
            fx.store.meta_status("svc-ok"),
            MetaStatus::Valid(r) if r.phase == MetaPhase::Running && r.pid == unit.pid
        ));

        // Give child a moment to write stdout/stderr and atomically publish report file.
        for _ in 0..100 {
            if report_file.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let report = fs::read_to_string(&report_file).unwrap();
        let parts: Vec<&str> = report.trim().split('|').collect();
        assert_eq!(parts[0], "svc-ok");
        assert!(parts[1].ends_with("/notify.sock"));
        let child_fds: Vec<&str> = parts[2].split(',').filter(|s| !s.is_empty()).collect();
        assert!(child_fds.contains(&"0"));
        assert!(child_fds.contains(&"1"));
        assert!(child_fds.contains(&"2"));
        let probe_str = extra_parent_fd.as_raw_fd().to_string();
        assert!(
            !child_fds.contains(&probe_str.as_str()),
            "parent FD {probe_str} leaked to child: {child_fds:?}"
        );

        // Drain child stdout and stderr nonblocking.
        let mut buf = [0u8; 256];
        let mut got_out = false;
        let mut got_err = false;
        for _ in 0..50 {
            if let Some(ref fd) = unit.stdout_rd
                && let Ok(Some(n)) = sys::read_nonblocking(fd.as_raw_fd(), &mut buf)
                && n > 0
            {
                assert!(String::from_utf8_lossy(&buf[..n]).contains("OUT_LINE"));
                got_out = true;
            }
            if let Some(ref fd) = unit.stderr_rd
                && let Ok(Some(n)) = sys::read_nonblocking(fd.as_raw_fd(), &mut buf)
                && n > 0
            {
                assert!(String::from_utf8_lossy(&buf[..n]).contains("ERR_LINE"));
                got_err = true;
            }
            if got_out && got_err {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(got_out && got_err);

        signal_unit_kill(&mut unit);
        let pid = unit.pid.unwrap();
        let mut disp = None;
        for _ in 0..100 {
            if let Ok(Some((_, d))) = sys::waitpid_nohang(pid) {
                disp = Some(d);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let (final_state, _) =
            classify_reaped_exit(&mut unit, &fx.store, disp.unwrap(), false, None, 200);
        assert_eq!(final_state, ServiceState::Quarantined);
        assert!(matches!(
            fx.store.meta_status("svc-ok"),
            MetaStatus::Valid(_)
        ));
    }

    #[test]
    fn outcome_b_errno_retries_then_quarantines_and_drains_sigchld_first() {
        let fx = SubprocFx::new("outcome-b");
        // Executable file containing invalid binary format (triggers kernel ENOEXEC inside execve)
        let bad_bin = fx.make_exec("bad-elf", "NOT_AN_ELF_AND_NO_SHEBANG_BYTES\0\x01\x02");
        let mut unit = UnitSlot::new(fx.manifest("svc-enoexec", &bad_bin, &[], &[]));

        // Attempt 1..=2 enter Restarting; attempt 3 hits RESTART_LIMIT -> PreExecRestartLimit Quarantined.
        for expected_state in [
            ServiceState::Restarting,
            ServiceState::Restarting,
            ServiceState::Quarantined,
        ] {
            assert_eq!(
                launch_unit(&mut unit, &fx.store, &fx.policy, fx.devnull.as_raw_fd()),
                LaunchResult::PendingExecConfirm
            );
            let pid = unit.pid.unwrap();
            // Simulate SIGCHLD arriving FIRST (child exits before exec_rd read runs):
            let mut disp = None;
            for _ in 0..100 {
                if let Ok(Some((_, d))) = sys::waitpid_nohang(pid) {
                    disp = Some(d);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let (st, msg) =
                classify_reaped_exit(&mut unit, &fx.store, disp.unwrap(), false, None, 1000);
            assert_eq!(st, expected_state, "msg={msg:?}");
            // Pre-exec failure cleans up .meta when MANAGED_SOCKET == ENOENT.
            assert_eq!(fx.store.meta_status("svc-enoexec"), MetaStatus::Absent);
        }
        assert_eq!(
            unit.quarantine_reason,
            QuarantineReason::PreExecRestartLimit
        );
    }

    #[test]
    fn dead_child_on_exec_eof_becomes_ambiguous_quarantine_never_running() {
        let fx = SubprocFx::new("outcome-c");
        // Exits immediately on exec; parent waits until exited BEFORE calling handle_exec_pipe_ready.
        let fast = fx.make_exec("fast.sh", "#!/bin/sh\nexit 0\n");
        let mut unit = UnitSlot::new(fx.manifest("svc-fast", &fast, &[], &[]));
        unit.manifest.readiness_mode = ReadinessMode::None;

        assert_eq!(
            launch_unit(&mut unit, &fx.store, &fx.policy, fx.devnull.as_raw_fd()),
            LaunchResult::PendingExecConfirm
        );
        // Wait deterministically until the kernel reports the child in zombie state ('Z')
        // without reaping it, avoiding fixed-sleep races under high host load.
        let pid = unit.pid.unwrap();
        let stat_path = format!("/proc/{pid}/stat");
        let mut became_zombie = false;
        for _ in 0..200 {
            if let Ok(raw) = fs::read_to_string(&stat_path)
                && raw
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next())
                    == Some("Z")
            {
                became_zombie = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            became_zombie,
            "child {pid} did not reach zombie state in time"
        );
        let outcome = handle_exec_pipe_ready(&mut unit, &fx.store, 500);
        assert!(
            matches!(
                outcome,
                ExecConfirmOutcome::AmbiguousQuarantine {
                    reason: QuarantineReason::AmbiguousExecConfirmation,
                    ..
                }
            ),
            "dead child on EOF MUST NEVER become Running/Ready, got: {outcome:?}"
        );
    }

    #[test]
    fn refuses_launch_and_preserves_existing_managed_socket() {
        let fx = SubprocFx::new("sock-conflict");
        let sock_path = fx.store.paths.run_dir.join("svc-sock.sock");
        let _existing = UnixDatagram::bind(&sock_path).unwrap();
        let exec = fx.make_exec("noop.sh", "#!/bin/sh\nexit 0\n");
        let mut unit =
            UnitSlot::new(fx.manifest("svc-sock", &exec, &[], &["/run/down/svc-sock.sock"]));

        let res = launch_unit(&mut unit, &fx.store, &fx.policy, fx.devnull.as_raw_fd());
        assert!(matches!(
            res,
            LaunchResult::Quarantined {
                reason: QuarantineReason::UnownedManagedSocket,
                ..
            }
        ));
        assert!(sock_path.exists());
    }

    #[test]
    fn closes_inherited_fds_above_1023_via_close_range_and_proc_fallback_and_fails_on_error() {
        let fx = SubprocFx::new("high-fds");
        // Open real non-CLOEXEC inherited FD >= 1050 in the parent!
        let high_fd = sys::dup_fd_no_cloexec_at(&fx.devnull, 1050).unwrap();
        let high_num = high_fd.as_raw_fd();
        assert!(high_num >= 1050);

        let marker = fx.root.join("should-never-exist");
        let check_script = fx.make_exec(
            "check_high_fd.sh",
            &format!(
                "#!/bin/sh\n\
                if [ -e \"/proc/$$/fd/{high_num}\" ]; then echo LEAKED_FD_{high_num}; else echo CLEAN_FD_{high_num}; fi\n\
                echo ERR_OK >&2\n\
                sleep 1\n"
            ),
        );
        let touch_script = fx.make_exec(
            "touch_fail.sh",
            &format!("#!/bin/sh\necho ran > '{}'\n", marker.display()),
        );

        // 1. Default close_range closes FD >= 1050 and preserves stdout/stderr & exec confirmation.
        for mode in [
            FdSanitizeMode::CloseRangeThenProcFd,
            FdSanitizeMode::ProcFdOnly,
        ] {
            let mut unit = UnitSlot::new(fx.manifest("svc-fd", &check_script, &[], &[]));
            let res = launch_unit_with_options(
                &mut unit,
                &fx.store,
                &fx.policy,
                fx.devnull.as_raw_fd(),
                LaunchOptions {
                    sanitize_mode: mode,
                    ..LaunchOptions::default()
                },
            );
            assert_eq!(res, LaunchResult::PendingExecConfirm);

            let mut confirmed = ExecConfirmOutcome::StillPending;
            for _ in 0..100 {
                confirmed = handle_exec_pipe_ready(&mut unit, &fx.store, 100);
                if confirmed != ExecConfirmOutcome::StillPending {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(confirmed, ExecConfirmOutcome::ConfirmedRunning);

            let mut buf = [0u8; 256];
            let mut out_text = String::new();
            let mut err_text = String::new();
            for _ in 0..50 {
                if let Some(ref fd) = unit.stdout_rd
                    && let Ok(Some(n)) = sys::read_nonblocking(fd.as_raw_fd(), &mut buf)
                    && n > 0
                {
                    out_text.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                if let Some(ref fd) = unit.stderr_rd
                    && let Ok(Some(n)) = sys::read_nonblocking(fd.as_raw_fd(), &mut buf)
                    && n > 0
                {
                    err_text.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                if out_text.contains(&format!("CLEAN_FD_{high_num}")) && err_text.contains("ERR_OK")
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                out_text.contains(&format!("CLEAN_FD_{high_num}")),
                "mode={mode:?} out={out_text:?}"
            );
            assert!(
                err_text.contains("ERR_OK"),
                "mode={mode:?} err={err_text:?}"
            );

            signal_unit_kill(&mut unit);
            let pid = unit.pid.unwrap();
            for _ in 0..100 {
                if let Ok(Some((_, disp))) = sys::waitpid_nohang(pid) {
                    let _ = classify_reaped_exit(&mut unit, &fx.store, disp, false, None, 200);
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            fx.store.remove_meta_if_present("svc-fd").unwrap();
            unit.meta_retained = false;
            unit.quarantine_reason = QuarantineReason::None;
            unit.execution_may_have_occurred = false;
        }

        // 2. Simulated sanitization failure fails closed pre-'R'/'G' with errno=38 (ENOSYS), never executes target!
        let mut fail_unit = UnitSlot::new(fx.manifest("svc-fdfail", &touch_script, &[], &[]));
        let fail_res = launch_unit_with_options(
            &mut fail_unit,
            &fx.store,
            &fx.policy,
            fx.devnull.as_raw_fd(),
            LaunchOptions {
                sanitize_mode: FdSanitizeMode::FailSimulated,
                ..LaunchOptions::default()
            },
        );
        match fail_res {
            LaunchResult::PreExecFailure { ref detail } => {
                assert!(detail.contains("errno=38"), "detail={detail}");
            }
            LaunchResult::PendingExecConfirm => {
                let mut outcome = ExecConfirmOutcome::StillPending;
                for _ in 0..100 {
                    outcome = handle_exec_pipe_ready(&mut fail_unit, &fx.store, 300);
                    if outcome != ExecConfirmOutcome::StillPending {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert_eq!(
                    outcome,
                    ExecConfirmOutcome::ConfirmedPreExecErrno { errno: 38 }
                );
                let pid = fail_unit.pid.unwrap();
                for _ in 0..100 {
                    if let Ok(Some((_, disp))) = sys::waitpid_nohang(pid) {
                        let _ = classify_reaped_exit(
                            &mut fail_unit,
                            &fx.store,
                            disp,
                            false,
                            Some(38),
                            350,
                        );
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            other => panic!("unexpected fail_res: {other:?}"),
        }
        assert!(!marker.exists());
        assert_eq!(fx.store.meta_status("svc-fdfail"), MetaStatus::Absent);
        drop(high_fd);
    }

    #[test]
    fn refuses_empty_or_mismatched_supplementary_groups_preventing_bypass() {
        let fx = SubprocFx::new("groups-guard");
        let marker = fx.root.join("priv-bypass-marker");
        let exec = fx.make_exec(
            "touch.sh",
            &format!("#!/bin/sh\necho ran > '{}'\n", marker.display()),
        );

        // 1. Empty supplementary_gids fails before fork().
        let mut empty_unit = UnitSlot::new(fx.manifest("no-groups", &exec, &[], &[]));
        empty_unit.manifest.supplementary_gids.clear();
        assert!(matches!(
            launch_unit(
                &mut empty_unit,
                &fx.store,
                &fx.policy,
                fx.devnull.as_raw_fd()
            ),
            LaunchResult::PreExecFailure { .. }
        ));
        assert!(!marker.exists());

        // 2. Mismatched supplementary_gids refuses bypass (runs setgroups -> EPERM when non-root).
        if sys::current_euid() != 0 {
            let mut mismatch_unit = UnitSlot::new(fx.manifest("bad-groups", &exec, &[], &[]));
            mismatch_unit.manifest.supplementary_gids.push(999_991);
            let mm_res = launch_unit(
                &mut mismatch_unit,
                &fx.store,
                &fx.policy,
                fx.devnull.as_raw_fd(),
            );
            match mm_res {
                LaunchResult::PreExecFailure { ref detail } => {
                    assert!(detail.contains("errno=1"), "detail={detail}");
                }
                LaunchResult::PendingExecConfirm => {
                    let mut outcome = ExecConfirmOutcome::StillPending;
                    for _ in 0..100 {
                        outcome = handle_exec_pipe_ready(&mut mismatch_unit, &fx.store, 100);
                        if outcome != ExecConfirmOutcome::StillPending {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    assert_eq!(
                        outcome,
                        ExecConfirmOutcome::ConfirmedPreExecErrno {
                            errno: 1 /* EPERM */
                        }
                    );
                    let pid = mismatch_unit.pid.unwrap();
                    for _ in 0..100 {
                        if let Ok(Some((_, disp))) = sys::waitpid_nohang(pid) {
                            let _ = classify_reaped_exit(
                                &mut mismatch_unit,
                                &fx.store,
                                disp,
                                false,
                                Some(1),
                                120,
                            );
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                other => panic!("unexpected mm_res: {other:?}"),
            }
            assert!(!marker.exists());
            assert_eq!(fx.store.meta_status("bad-groups"), MetaStatus::Absent);
        }
    }

    #[test]
    fn pre_gate_abort_returns_without_sleeping_and_retains_meta_until_confirmed_reap() {
        let fx = SubprocFx::new("async-abort");
        let marker = fx.root.join("aborted-exec-marker");
        let exec = fx.make_exec(
            "marker.sh",
            &format!("#!/bin/sh\necho ran > '{}'\n", marker.display()),
        );

        for (name, meta_fail, gate_fail) in
            [("abort-meta", true, false), ("abort-gate", false, true)]
        {
            let mut unit = UnitSlot::new(fx.manifest(name, &exec, &[], &[]));
            let t0 = std::time::Instant::now();
            let res = launch_unit_with_options(
                &mut unit,
                &fx.store,
                &fx.policy,
                fx.devnull.as_raw_fd(),
                LaunchOptions {
                    sanitize_mode: FdSanitizeMode::CloseRangeThenProcFd,
                    simulate_pre_gate_meta_fail: meta_fail,
                    simulate_gate_write_fail: gate_fail,
                    skip_sync_reap_probe: true,
                    ..LaunchOptions::default()
                },
            );
            let elapsed = t0.elapsed();
            assert!(matches!(res, LaunchResult::PendingPreGateAbort { .. }));
            assert_eq!(unit.state, ServiceState::Stopping);
            assert!(unit.pre_gate_abort_pending);
            assert!(!unit.execution_may_have_occurred);
            assert!(
                elapsed < Duration::from_millis(100),
                "pre-gate abort blocked for {elapsed:?}"
            );
            // `.meta` MUST NOT be deleted before confirmed child termination!
            assert!(matches!(fx.store.meta_status(name), MetaStatus::Valid(_)));

            let pid = unit.pid.unwrap();
            let mut disp = None;
            for _ in 0..100 {
                if let Ok(Some((_, d))) = sys::waitpid_nohang(pid) {
                    disp = Some(d);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let (st, _) =
                classify_reaped_exit(&mut unit, &fx.store, disp.unwrap(), false, None, 100);
            assert_eq!(st, ServiceState::Restarting);
            assert!(!unit.pre_gate_abort_pending);
            // `.meta` deleted cleanly AFTER confirmed pre-gate termination!
            assert_eq!(fx.store.meta_status(name), MetaStatus::Absent);
            assert!(!marker.exists(), "aborted child must never execute binary");
        }
    }

    #[test]
    fn cap_drop_faults_and_proc_status_checks_abort_pre_gate_before_exec() {
        let fx = SubprocFx::new("sec-faults");
        let cg_root_dir = fx.root.join("cgfs");
        fs::create_dir_all(&cg_root_dir).unwrap();
        fs::write(cg_root_dir.join("cgroup.procs"), b"").unwrap();
        fs::write(
            cg_root_dir.join("cgroup.controllers"),
            b"cpuset cpu io memory\n",
        )
        .unwrap();
        let cg_root = CgroupRoot::init(
            crate::cgroup::CgroupConfig::in_test_dir(&cg_root_dir),
            std::process::id() as i32,
        );
        assert!(cg_root.is_active());

        // Copy real ELF `/bin/sh` owned by current user (`trusted_exec_uid`).
        let elf_sh = fx.root.join("sh-elf");
        fs::copy("/bin/sh", &elf_sh).unwrap();
        fs::set_permissions(&elf_sh, fs::Permissions::from_mode(0o755)).unwrap();

        // Case Z: CapDropFault::FailAmbientClear / FailBsetDrop / FailCapset / FailNoNewPrivs abort pre-'G'!
        for (name, fault) in [
            ("z-amb", CapDropFault::FailAmbientClear),
            ("z-bset", CapDropFault::FailBsetDrop),
            ("z-capset", CapDropFault::FailCapset),
            ("z-nnp", CapDropFault::FailNoNewPrivs),
        ] {
            let marker = fx.root.join(format!("{name}.ran"));
            let m = fx.manifest(
                name,
                &elf_sh,
                &["-c", &format!("echo ran > '{}'", marker.display())],
                &[],
            );
            let mut unit = UnitSlot::new(m);
            let res = launch_unit_with_cgroup(
                &mut unit,
                &fx.store,
                &fx.policy,
                Some(&cg_root),
                fx.devnull.as_raw_fd(),
                LaunchOptions {
                    cap_fault: fault,
                    skip_sync_reap_probe: true,
                    simulate_proc_status: Some(ProcSecurityStatus {
                        uids: [sys::current_uid(); 4],
                        gids: [sys::current_egid(); 4],
                        groups: vec![sys::current_egid()],
                        no_new_privs: 1,
                        cap_inh: 0,
                        cap_prm: 0,
                        cap_eff: 0,
                        cap_bnd: 0,
                        cap_amb: 0,
                    }),
                    ..LaunchOptions::default()
                },
            );
            crate::cgroup::write_mock_cgroup_state_for_tests(&cg_root_dir, name, false, &[])
                .unwrap();
            if let Some(pid) = unit.pid {
                let mut d = None;
                for _ in 0..100 {
                    match sys::waitpid_nohang(pid) {
                        Ok(Some((_, disp))) => {
                            d = Some(disp);
                            break;
                        }
                        Err(_) => {
                            d = Some(ExitDisposition::Signaled(SIGKILL));
                            break;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
                let disp = d.unwrap();
                let _ = classify_reaped_exit_with_cgroup(
                    &mut unit,
                    &fx.store,
                    Some(&cg_root),
                    ReapExitContext {
                        disp,
                        shutting_down: false,
                        stop_requested_by_operator: false,
                        restart_requested_by_operator: false,
                        confirmed_pre_exec_errno: None,
                        now_ms: 100,
                    },
                );
            } else if let Some(cg) = unit.cgroup.take() {
                cg_root
                    .verify_and_remove_empty_service_cgroup(&cg, None)
                    .unwrap();
                let _ = fx.store.remove_meta_if_present(name);
            }
            assert!(
                !matches!(res, LaunchResult::PendingExecConfirm),
                "fault {fault:?} must fail closed pre-gate: {res:?}"
            );
            assert_ne!(unit.confinement_class, ConfinementClass::VerifiedConfined);
            assert!(
                !marker.exists(),
                "fault {fault:?} must NEVER reach execveat"
            );
            assert_eq!(fx.store.meta_status(name), MetaStatus::Absent);
        }

        // Case X, Y, AA: parent `/proc/<pid>/status` verification aborts BEFORE `'G'` if CapEff/CapAmb != 0 or NoNewPrivs == 0!
        for (name, bad_status) in [
            (
                "x-capeff",
                ProcSecurityStatus {
                    uids: [sys::current_uid(); 4],
                    gids: [sys::current_egid(); 4],
                    groups: vec![sys::current_egid()],
                    no_new_privs: 1,
                    cap_inh: 0,
                    cap_prm: 0,
                    cap_eff: 1,
                    cap_bnd: 0,
                    cap_amb: 0,
                },
            ),
            (
                "y-capamb",
                ProcSecurityStatus {
                    uids: [sys::current_uid(); 4],
                    gids: [sys::current_egid(); 4],
                    groups: vec![sys::current_egid()],
                    no_new_privs: 1,
                    cap_inh: 0,
                    cap_prm: 0,
                    cap_eff: 0,
                    cap_bnd: 0,
                    cap_amb: 1 << 12,
                },
            ),
            (
                "aa-nnp0",
                ProcSecurityStatus {
                    uids: [sys::current_uid(); 4],
                    gids: [sys::current_egid(); 4],
                    groups: vec![sys::current_egid()],
                    no_new_privs: 0,
                    cap_inh: 0,
                    cap_prm: 0,
                    cap_eff: 0,
                    cap_bnd: 0,
                    cap_amb: 0,
                },
            ),
        ] {
            let marker = fx.root.join(format!("{name}.ran"));
            let m = fx.manifest(
                name,
                &elf_sh,
                &["-c", &format!("echo ran > '{}'", marker.display())],
                &[],
            );
            let mut unit = UnitSlot::new(m);
            let res = launch_unit_with_cgroup(
                &mut unit,
                &fx.store,
                &fx.policy,
                Some(&cg_root),
                fx.devnull.as_raw_fd(),
                LaunchOptions {
                    simulate_proc_status: Some(bad_status),
                    skip_sync_reap_probe: true,
                    ..LaunchOptions::default()
                },
            );
            assert!(
                matches!(res, LaunchResult::PendingPreGateAbort { .. }),
                "{name} must abort synchronously pre-'G': {res:?}"
            );
            assert!(!unit.execution_may_have_occurred);
            assert_ne!(unit.confinement_class, ConfinementClass::VerifiedConfined);
            let pid = unit.pid.unwrap();
            let mut disp = None;
            for _ in 0..100 {
                if let Ok(Some((_, d))) = sys::waitpid_nohang(pid) {
                    disp = Some(d);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let d = disp.unwrap();
            crate::cgroup::write_mock_cgroup_state_for_tests(&cg_root_dir, name, false, &[])
                .unwrap();
            let (st, _, _) = classify_reaped_exit_with_cgroup(
                &mut unit,
                &fx.store,
                Some(&cg_root),
                ReapExitContext {
                    disp: d,
                    shutting_down: false,
                    stop_requested_by_operator: false,
                    restart_requested_by_operator: false,
                    confirmed_pre_exec_errno: None,
                    now_ms: 150,
                },
            );
            assert_eq!(st, ServiceState::Restarting);
            assert!(!marker.exists(), "{name} must NEVER execute post-abort");
            assert_eq!(fx.store.meta_status(name), MetaStatus::Absent);
        }

        // Case V + script rejection: FileCap Present, SetUID, and shebang scripts MUST NOT enter VerifiedConfined!
        let script_sh = fx.make_exec("script.sh", "#!/bin/sh\nexit 0\n");
        let mut s_unit = UnitSlot::new(fx.manifest("script-rej", &script_sh, &[], &[]));
        let s_res = launch_unit_with_cgroup(
            &mut s_unit,
            &fx.store,
            &fx.policy,
            Some(&cg_root),
            fx.devnull.as_raw_fd(),
            LaunchOptions {
                require_verified_confined: true,
                simulate_proc_status: Some(ProcSecurityStatus {
                    uids: [sys::current_uid(); 4],
                    gids: [sys::current_egid(); 4],
                    groups: vec![sys::current_egid()],
                    no_new_privs: 1,
                    cap_inh: 0,
                    cap_prm: 0,
                    cap_eff: 0,
                    cap_bnd: 0,
                    cap_amb: 0,
                }),
                ..LaunchOptions::default()
            },
        );
        assert!(
            matches!(s_res, LaunchResult::PreExecFailure { ref detail } if detail.contains("SCRIPT_UNSUPPORTED_FOR_VERIFIED_CONFINED"))
        );

        for (tag, fc, setid) in [
            ("v-fcap", Some(FileCapStatus::Present), false),
            ("v-suid", None, true),
        ] {
            let mut v_unit = UnitSlot::new(fx.manifest(tag, &elf_sh, &["-c", "exit 0"], &[]));
            let v_res = launch_unit_with_cgroup(
                &mut v_unit,
                &fx.store,
                &fx.policy,
                Some(&cg_root),
                fx.devnull.as_raw_fd(),
                LaunchOptions {
                    require_verified_confined: true,
                    simulate_file_cap: fc,
                    simulate_setid_exec: setid,
                    simulate_proc_status: Some(ProcSecurityStatus {
                        uids: [sys::current_uid(); 4],
                        gids: [sys::current_egid(); 4],
                        groups: vec![sys::current_egid()],
                        no_new_privs: 1,
                        cap_inh: 0,
                        cap_prm: 0,
                        cap_eff: 0,
                        cap_bnd: 0,
                        cap_amb: 0,
                    }),
                    ..LaunchOptions::default()
                },
            );
            assert!(
                matches!(v_res, LaunchResult::PreExecFailure { ref detail } if detail.contains("VERIFIED_CONFINEMENT_REQUIRED")),
                "{tag}: {v_res:?}"
            );
            assert!(!cg_root_dir.join("down/services").join(tag).exists());
        }
    }

    #[test]
    fn post_exec_reclaim_requires_both_tree_terminated_and_verified_confined() {
        let fx = SubprocFx::new("reclaim-gate");
        let cg_dir = fx.root.join("cg");
        fs::create_dir_all(&cg_dir).unwrap();
        fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
        fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();
        let cg_root = CgroupRoot::init(
            crate::cgroup::CgroupConfig::in_test_dir(&cg_dir),
            std::process::id() as i32,
        );

        // Case M & U: VerifiedConfined + populated 0 + rmdir == 0 reclaims socket & deletes .meta!
        let mut vc = UnitSlot::new(fx.manifest(
            "vc-exit",
            &fx.root.join("true"),
            &[],
            &["/run/down/vc.sock"],
        ));
        vc.state = ServiceState::Ready;
        vc.contained = true;
        vc.confinement_class = ConfinementClass::VerifiedConfined;
        vc.security_no_new_privs = true;
        vc.security_caps_cleared = true;
        vc.security_exec_fcaps_absent = true;
        vc.cgroup = Some(cg_root.prepare_fresh_service_cgroup("vc-exit").unwrap());
        drop(UnixDatagram::bind(fx.store.paths.run_dir.join("vc.sock")).unwrap());
        crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, "vc-exit", true, &[888]).unwrap();

        // Case K: Main PID exited while populated=1 -> Stopping + socket intact!
        let (st1, _, drain1) = classify_reaped_exit_with_cgroup(
            &mut vc,
            &fx.store,
            Some(&cg_root),
            ReapExitContext {
                disp: ExitDisposition::Exited(1),
                shutting_down: false,
                stop_requested_by_operator: false,
                restart_requested_by_operator: false,
                confirmed_pre_exec_errno: None,
                now_ms: 200,
            },
        );
        assert_eq!(st1, ServiceState::Stopping);
        assert!(drain1);
        assert!(fx.store.paths.run_dir.join("vc.sock").exists());

        // Drain to populated=0 & empty cgroup.procs -> VerifiedConfined reclaims socket & schedules restart!
        crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, "vc-exit", false, &[]).unwrap();
        let cg = vc.cgroup.take().unwrap();
        cg_root
            .verify_and_remove_empty_service_cgroup(&cg, None)
            .unwrap();
        let (st2, _, _) = finalize_post_exec_tree_terminated(
            &mut vc,
            &fx.store,
            ExitDisposition::Exited(1),
            false,
            false,
            false,
            250,
        );
        assert_eq!(st2, ServiceState::Restarting);
        assert!(!fx.store.paths.run_dir.join("vc.sock").exists());
        assert_eq!(fx.store.meta_status("vc-exit"), MetaStatus::Absent);

        // Regular file at MANAGED_SOCKET must NEVER be unlinked even under VerifiedConfined!
        let mut reg = UnitSlot::new(fx.manifest(
            "vc-regfile",
            &fx.root.join("true"),
            &[],
            &["/run/down/vc-reg.sock"],
        ));
        reg.state = ServiceState::Ready;
        reg.contained = true;
        reg.confinement_class = ConfinementClass::VerifiedConfined;
        reg.security_no_new_privs = true;
        reg.security_caps_cleared = true;
        reg.security_exec_fcaps_absent = true;
        let reg_path = fx.store.paths.run_dir.join("vc-reg.sock");
        fs::write(&reg_path, b"not-a-socket").unwrap();
        let (st_reg, _, _) = finalize_post_exec_tree_terminated(
            &mut reg,
            &fx.store,
            ExitDisposition::Exited(0),
            false,
            false,
            false,
            260,
        );
        assert_eq!(st_reg, ServiceState::Quarantined);
        assert_eq!(
            reg.quarantine_reason,
            QuarantineReason::StaleSocketOwnershipUncertain
        );
        assert!(reg_path.exists());

        // Case AD: UnverifiedNonRoot & CooperativeRoot retain MANAGED_SOCKET & .meta even AFTER empty cgroup removal!
        for (id, class, expected_reason) in [
            (
                "ad-unv",
                ConfinementClass::UnverifiedNonRoot,
                QuarantineReason::UnverifiedNonRootSecurity,
            ),
            (
                "ad-root",
                ConfinementClass::CooperativeRoot,
                QuarantineReason::RootContainmentUnsandboxed,
            ),
        ] {
            let sock_name = format!("{id}.sock");
            let sock_decl = format!("/run/down/{sock_name}");
            let mut u = UnitSlot::new(fx.manifest(id, &fx.root.join("true"), &[], &[&sock_decl]));
            u.state = ServiceState::Ready;
            u.contained = true;
            u.confinement_class = class;
            u.cgroup = Some(cg_root.prepare_fresh_service_cgroup(id).unwrap());
            crate::cgroup::write_mock_cgroup_state_for_tests(&cg_dir, id, false, &[]).unwrap();
            let sock_path = fx.store.paths.run_dir.join(&sock_name);
            drop(UnixDatagram::bind(&sock_path).unwrap());
            let meta_rec = StateMetaRecord {
                service_id: id.into(),
                meta_schema_version: crate::state::META_SCHEMA_VERSION,
                phase: MetaPhase::Running,
                generation: 1,
                parent_mgr_pid: fx.store.mgr_pid,
                parent_mgr_starttime: fx.store.mgr_starttime,
                exec_path: "/bin/true".into(),
                managed_sockets: vec![sock_decl],
                socket_bind_mode: Some(crate::state::MetaSocketBindMode::SelfBind),
                socket_owner_uid: Some(sys::current_uid()),
                started_monotonic_ns: 1,
                pid: Some(12345),
                pgid: Some(12345),
                starttime: Some(1),
                cgroup_path: Some(format!("/down/services/{id}")),
                contained: true,
                confinement_class: Some(class),
                effective_uid: Some(sys::current_uid()),
                effective_gid: Some(sys::current_egid()),
                no_new_privs: Some(class == ConfinementClass::UnverifiedNonRoot),
                caps_cleared: Some(class == ConfinementClass::UnverifiedNonRoot),
                exec_fcaps_absent: Some(false),
            };
            fx.store.write_meta_atomic(&meta_rec).unwrap();

            let (st, _, drain) = classify_reaped_exit_with_cgroup(
                &mut u,
                &fx.store,
                Some(&cg_root),
                ReapExitContext {
                    disp: ExitDisposition::Exited(0),
                    shutting_down: false,
                    stop_requested_by_operator: false,
                    restart_requested_by_operator: false,
                    confirmed_pre_exec_errno: None,
                    now_ms: 300,
                },
            );
            assert_eq!(st, ServiceState::Quarantined);
            assert!(!drain);
            assert_eq!(u.quarantine_reason, expected_reason);
            assert!(
                sock_path.exists(),
                "Case AD must retain MANAGED_SOCKET for {id}"
            );
            assert!(matches!(fx.store.meta_status(id), MetaStatus::Valid(_)));
        }

        // Case R (ENOENT mid-run): missing cgroup on reap fast-quarantines cleanly!
        let mut vanished =
            UnitSlot::new(fx.manifest("vanished-cg", &fx.root.join("true"), &[], &[]));
        vanished.state = ServiceState::Ready;
        vanished.contained = true;
        vanished.confinement_class = ConfinementClass::VerifiedConfined;
        vanished.cgroup = Some(cg_root.prepare_fresh_service_cgroup("vanished-cg").unwrap());
        let mut vanished_root = CgroupRoot::init(
            crate::cgroup::CgroupConfig::in_test_dir(&cg_dir),
            std::process::id() as i32,
        );
        vanished_root.config.faults.simulate_cgroup_disappeared = true;
        let (st_v, _, drain_v) = classify_reaped_exit_with_cgroup(
            &mut vanished,
            &fx.store,
            Some(&vanished_root),
            ReapExitContext {
                disp: ExitDisposition::Exited(0),
                shutting_down: false,
                stop_requested_by_operator: false,
                restart_requested_by_operator: false,
                confirmed_pre_exec_errno: None,
                now_ms: 400,
            },
        );
        assert_eq!(st_v, ServiceState::Quarantined);
        assert!(!drain_v);
        assert_eq!(
            vanished.quarantine_reason,
            QuarantineReason::MissingCgroupForContainedMeta
        );
    }
}
