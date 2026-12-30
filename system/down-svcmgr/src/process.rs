//! Process creation, `gate_pipe` barrier, correlated `exec_pipe` confirmation, and signaling.

use std::ffi::CString;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use down_runtime::error::DownError;
use down_runtime::sysinfo::read_proc_starttime;

use crate::manifest::{ManifestPolicy, ReadinessMode, RestartPolicy, verify_exec_file};
use crate::state::{
    MetaPhase, QuarantineReason, RuntimeStore, ServiceState, StateMetaRecord, UnitSlot,
};
use crate::sys::{self, ExitDisposition, FdSanitizeMode, O_CLOEXEC, O_RDWR, SIGKILL, SIGTERM};

pub const EXEC_CONFIRM_TIMEOUT_MS: u64 = 2_000;
pub const STOP_KILL_REAP_GRACE_MS: u64 = 1_000;
pub const PIPE_READ_QUANTUM_BYTES: usize = 4 * 1024;
pub const FINAL_DRAIN_CAP_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchOptions {
    pub sanitize_mode: FdSanitizeMode,
    pub simulate_pre_gate_meta_fail: bool,
    pub simulate_gate_write_fail: bool,
    pub skip_sync_reap_probe: bool,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            sanitize_mode: FdSanitizeMode::CloseRangeThenProcFd,
            simulate_pre_gate_meta_fail: false,
            simulate_gate_write_fail: false,
            skip_sync_reap_probe: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchResult {
    /// Child spawned, `PHASE=forked` committed on disk, and `'G'` sent over `gate_pipe`.
    /// Caller must register `exec_rd`, `stdout_rd`, `stderr_rd` in `Epoll` and arm `EXEC_CONFIRM_TIMEOUT_MS`.
    PendingExecConfirm,
    /// Pre-gate abort initiated asynchronously (gate closed + SIGKILL sent);
    /// caller must monitor `pidfd` / `SIGCHLD` + bounded reap timer and retain `.meta` until confirmed exit.
    PendingPreGateAbort { detail: String },
    /// Failed before `execve()` ran (pre-launch validation, pre-fork meta error, or pre-'G' child confirmed reaped).
    PreExecFailure { detail: String },
    /// Failed closed before spawning due to existing unowned `MANAGED_SOCKET` or `.meta` conflict.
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
    },
    MetaUpgradeFailedStopping {
        detail: String,
    },
}

pub fn open_dev_null() -> down_runtime::error::Result<OwnedFd> {
    sys::openat_checked(sys::AT_FDCWD, "/dev/null", O_RDWR | O_CLOEXEC, 0).map_err(DownError::Io)
}

/// Launches a service strictly following the two-phase `PHASE=launching -> forked` + `gate_pipe` protocol.
pub fn launch_unit(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    policy: &ManifestPolicy,
    devnull_fd: RawFd,
) -> LaunchResult {
    launch_unit_with_options(unit, store, policy, devnull_fd, LaunchOptions::default())
}

/// Configurable internal launcher supporting deterministic fault-injection testing of sanitization and pre-gate abort.
pub fn launch_unit_with_options(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    policy: &ManifestPolicy,
    devnull_fd: RawFd,
    options: LaunchOptions,
) -> LaunchResult {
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

    unit.generation = unit.generation.saturating_add(1);
    let launching_rec = StateMetaRecord {
        service_id: unit.manifest.service_id.clone(),
        phase: MetaPhase::Launching,
        generation: unit.generation,
        parent_mgr_pid: store.mgr_pid,
        parent_mgr_starttime: store.mgr_starttime,
        exec_path: unit.manifest.exec.clone(),
        managed_sockets: unit.manifest.managed_sockets.clone(),
        started_monotonic_ns: sys::monotonic_now_ns(),
        pid: None,
        pgid: None,
        starttime: None,
    };

    if let Err(err) = store.write_meta_atomic(&launching_rec) {
        unit.state = ServiceState::Failed;
        unit.execution_may_have_occurred = false;
        return LaunchResult::PreExecFailure {
            detail: format!("failed to persist PHASE=launching .meta: {err}"),
        };
    }
    unit.meta_retained = true;

    let Ok(prepared) = PreparedExecArgs::build(unit, store) else {
        let _ = store.remove_meta_if_present(&unit.manifest.service_id);
        unit.meta_retained = false;
        unit.state = ServiceState::Failed;
        unit.execution_may_have_occurred = false;
        return LaunchResult::PreExecFailure {
            detail: "invalid NUL byte in EXEC or ARGUMENTS".to_string(),
        };
    };

    let Ok((stdout_rd, stdout_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, "pipe2(stdout) failed");
    };
    let Ok((stderr_rd, stderr_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, "pipe2(stderr) failed");
    };
    let Ok((exec_rd, exec_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, "pipe2(exec) failed");
    };
    let Ok((gate_rd, gate_wr)) = sys::pipe2_cloexec() else {
        return abort_pre_fork(unit, store, "pipe2(gate) failed");
    };

    if sys::set_nonblocking_fd(&stdout_rd).is_err()
        || sys::set_nonblocking_fd(&stderr_rd).is_err()
        || sys::set_nonblocking_fd(&exec_rd).is_err()
    {
        return abort_pre_fork(unit, store, "fcntl(O_NONBLOCK) on parent read ends failed");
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

    let cur_euid = sys::current_euid();
    let cur_egid = sys::current_egid();
    let apply_credentials = if cur_euid == 0 {
        // Privileged root manager MUST always apply setgroups -> setgid -> setuid (even for uid=0)
        // so inherited root groups cannot leak.
        true
    } else {
        let Ok(mut cur_sup) = sys::current_supplementary_groups() else {
            return abort_pre_fork(unit, store, "cannot read caller supplementary groups");
        };
        cur_sup.sort_unstable();
        cur_sup.dedup();
        unit.manifest.uid != cur_euid
            || unit.manifest.gid != cur_egid
            || unit.manifest.supplementary_gids != cur_sup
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
            // SAFETY: Single-threaded parent; `prepared` & `unit.manifest.supplementary_gids` remain valid until `execve`.
            unsafe {
                sys::child_exec_trampoline(
                    store.mgr_pid,
                    devnull_fd,
                    stdout_wr.as_raw_fd(),
                    stderr_wr.as_raw_fd(),
                    exec_wr.as_raw_fd(),
                    gate_rd.as_raw_fd(),
                    unit.manifest.uid,
                    unit.manifest.gid,
                    apply_credentials,
                    sup_groups_ptr,
                    sup_groups_len,
                    options.sanitize_mode,
                    prepared.exec_cstr.as_ptr().cast::<u8>(),
                    prepared.argv_ptrs.as_ptr(),
                    prepared.envp_ptrs.as_ptr(),
                )
            }
        }
        Err(err) => {
            return abort_pre_fork(unit, store, &format!("fork() failed: {err}"));
        }
    };

    // Parent closes child-side FDs immediately while keeping `gate_wr` closed until `PHASE=forked` commits.
    drop(stdout_wr);
    drop(stderr_wr);
    drop(exec_wr);
    drop(gate_rd);
    drop(prepared);

    let _ = sys::try_setpgid(child_pid, child_pid);
    let pidfd = sys::pidfd_open_nonblock(child_pid).ok();

    let Ok(starttime) = read_proc_starttime(child_pid) else {
        return abort_pre_gate_child(
            unit,
            store,
            child_pid,
            pidfd,
            gate_wr,
            "failed reading child /proc/<pid>/stat starttime prior to gate release",
            options.skip_sync_reap_probe,
        );
    };

    let forked_rec = StateMetaRecord {
        phase: MetaPhase::Forked,
        pid: Some(child_pid),
        pgid: Some(child_pid),
        starttime: Some(starttime),
        ..launching_rec
    };
    if let Err(err) = write_forked_res(options.simulate_pre_gate_meta_fail, || {
        store.write_meta_atomic(&forked_rec)
    }) {
        return abort_pre_gate_child(
            unit,
            store,
            child_pid,
            pidfd,
            gate_wr,
            &err,
            options.skip_sync_reap_probe,
        );
    }

    // Release 1-byte `'G'` gate to allow child `execve()`.
    if options.simulate_gate_write_fail {
        return abort_pre_gate_child(
            unit,
            store,
            child_pid,
            pidfd,
            gate_wr,
            "simulated gate_pipe release failure before execve",
            options.skip_sync_reap_probe,
        );
    }
    if let Err(err) = sys::write_all_raw(gate_wr.as_raw_fd(), b"G") {
        return abort_pre_gate_child(
            unit,
            store,
            child_pid,
            pidfd,
            gate_wr,
            &format!("failed writing gate_pipe release byte: {err}"),
            options.skip_sync_reap_probe,
        );
    }
    drop(gate_wr);

    unit.state = ServiceState::Starting;
    unit.pid = Some(child_pid);
    unit.pgid = Some(child_pid);
    unit.starttime = Some(starttime);
    unit.pidfd = pidfd;
    unit.execution_may_have_occurred = true;
    unit.exec_eof_observed = false;
    unit.exec_timeout_triggered = false;
    unit.pre_gate_abort_pending = false;
    unit.stop_sigkill_sent = false;
    unit.exec_errno_len = 0;
    unit.exec_errno_buf = [0; 4];
    unit.exec_rd = Some(exec_rd);
    unit.stdout_rd = Some(stdout_rd);
    unit.stderr_rd = Some(stderr_rd);
    unit.stdout_buf.clear();
    unit.stderr_buf.clear();

    LaunchResult::PendingExecConfirm
}

fn abort_pre_fork(unit: &mut UnitSlot, store: &RuntimeStore, reason: &str) -> LaunchResult {
    unit.execution_may_have_occurred = false;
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

fn abort_pre_gate_child(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    child_pid: i32,
    pidfd: Option<OwnedFd>,
    gate_wr: OwnedFd,
    reason: &str,
    skip_sync_reap_probe: bool,
) -> LaunchResult {
    // Close gate first so trampoline cannot enter execve() even if signaled slightly later.
    drop(gate_wr);
    if let Some(ref pfd) = pidfd {
        let _ = sys::pidfd_send_signal(pfd, SIGKILL);
    } else {
        let _ = sys::kill_raw(child_pid, SIGKILL);
    }
    unit.execution_may_have_occurred = false;

    // Single nonblocking probe unless test requests deterministic async handoff;
    // never sleep or block waiting for child exit.
    if !skip_sync_reap_probe && matches!(sys::waitpid_nohang(child_pid), Ok(Some(_))) {
        unit.pre_gate_abort_pending = false;
        unit.clear_process_handles();
        return abort_pre_fork(unit, store, reason);
    }

    unit.exec_rd = None;
    unit.stdout_rd = None;
    unit.stderr_rd = None;
    unit.pid = Some(child_pid);
    unit.pgid = Some(child_pid);
    unit.pidfd = pidfd;
    unit.stop_sigkill_sent = true;
    unit.pre_gate_abort_pending = true;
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
            }
        }
        ExecPipeRead::CleanEof => {
            unit.exec_rd = None;
            if unit.exec_timeout_triggered {
                return ExecConfirmOutcome::AmbiguousQuarantine {
                    reason: QuarantineReason::ProcessTreeUnverifiedPhase1,
                    detail: "[PROCESS_TREE_UNVERIFIED_PHASE1] exec EOF arrived after EXEC_CONFIRM_TIMEOUT".to_string(),
                };
            }
            let Some(pid) = unit.pid else {
                return ExecConfirmOutcome::AmbiguousQuarantine {
                    reason: QuarantineReason::AmbiguousExecConfirmation,
                    detail: "[AMBIGUOUS_EXEC_CONFIRMATION] exec EOF with missing child PID"
                        .to_string(),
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
                        };
                    };
                    let rec = StateMetaRecord {
                        service_id: unit.manifest.service_id.clone(),
                        phase: MetaPhase::Running,
                        generation: unit.generation,
                        parent_mgr_pid: store.mgr_pid,
                        parent_mgr_starttime: store.mgr_starttime,
                        exec_path: unit.manifest.exec.clone(),
                        managed_sockets: unit.manifest.managed_sockets.clone(),
                        started_monotonic_ns: sys::monotonic_now_ns(),
                        pid: Some(pid),
                        pgid: unit.pgid.or(Some(pid)),
                        starttime: Some(st),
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
                    // Dead on EOF! Treat strictly as Outcome C Ambiguous Quarantine.
                    unit.last_exit = Some(disp);
                    ExecConfirmOutcome::AmbiguousQuarantine {
                        reason: QuarantineReason::AmbiguousExecConfirmation,
                        detail: format!(
                            "[AMBIGUOUS_EXEC_CONFIRMATION] child exited ({}) before exec confirmation",
                            disp.format_short()
                        ),
                    }
                }
                Err(err) => ExecConfirmOutcome::AmbiguousQuarantine {
                    reason: QuarantineReason::AmbiguousExecConfirmation,
                    detail: format!(
                        "[AMBIGUOUS_EXEC_CONFIRMATION] waitpid failed on EOF check: {err}"
                    ),
                },
            }
        }
    }
}

/// Sends `SIGTERM` safely via `-pgid` with `pidfd` fallback if needed.
pub fn signal_unit_term(unit: &UnitSlot) {
    send_signal_to_unit(unit, SIGTERM);
}

/// Sends `SIGKILL` safely via `-pgid` and `pidfd_send_signal`.
pub fn signal_unit_kill(unit: &mut UnitSlot) {
    unit.stop_sigkill_sent = true;
    send_signal_to_unit(unit, SIGKILL);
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

/// Classifies child exit when `SIGCHLD` reaps `unit.pid`, applying Phase 1 fail-closed rules.
pub fn classify_reaped_exit(
    unit: &mut UnitSlot,
    store: &RuntimeStore,
    disp: ExitDisposition,
    shutting_down: bool,
    confirmed_pre_exec_errno: Option<i32>,
    now_ms: u64,
) -> (ServiceState, Option<String>) {
    unit.last_exit = Some(disp);
    let was_pre_gate_abort = unit.pre_gate_abort_pending;

    if was_pre_gate_abort {
        // Confirmed pre-gate termination: execution is known never to have occurred.
        // Check MANAGED_SOCKET == ENOENT before removing `.meta`.
        unit.execution_may_have_occurred = false;
        unit.clear_process_handles();
        if let Some(sock) = store.check_managed_sockets_absent(&unit.manifest) {
            unit.state = ServiceState::Quarantined;
            unit.quarantine_reason = QuarantineReason::UnownedManagedSocket;
            return (
                ServiceState::Quarantined,
                Some(format!(
                    "[UNOWNED_MANAGED_SOCKET] pre-gate abort reap found existing socket '{sock}'"
                )),
            );
        }
        let _ = store.remove_meta_if_present(&unit.manifest.service_id);
        unit.meta_retained = false;
        if shutting_down {
            unit.state = ServiceState::Stopped;
            return (
                ServiceState::Stopped,
                Some("pre-gate aborted child reaped cleanly during shutdown".to_string()),
            );
        }
        return transition_pre_exec_failure(unit, 125 /* ECANCELED */, now_ms);
    }

    if shutting_down {
        // Ordinary SHUTDOWN: retain uncertain post-exec .meta/sockets untouched until tmpfs clears on reboot.
        unit.clear_process_handles();
        unit.state = ServiceState::Stopped;
        return (ServiceState::Stopped, None);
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

    unit.clear_process_handles();

    if let ExecPipeRead::Errno(errno) = piped {
        // Outcome B: confirmed execve() NEVER succeeded!
        unit.execution_may_have_occurred = false;
        if let Some(sock) = store.check_managed_sockets_absent(&unit.manifest) {
            unit.state = ServiceState::Quarantined;
            unit.quarantine_reason = QuarantineReason::UnownedManagedSocket;
            return (
                ServiceState::Quarantined,
                Some(format!(
                    "[UNOWNED_MANAGED_SOCKET] unexpected socket '{sock}' present after exec errno={errno}"
                )),
            );
        }
        let _ = store.remove_meta_if_present(&unit.manifest.service_id);
        unit.meta_retained = false;
        return transition_pre_exec_failure(unit, errno, now_ms);
    }

    if unit.exec_timeout_triggered {
        // Outcome D: retain .meta & sockets -> Quarantined.
        unit.state = ServiceState::Quarantined;
        unit.quarantine_reason = QuarantineReason::ProcessTreeUnverifiedPhase1;
        return (
            ServiceState::Quarantined,
            Some(format!(
                "[PROCESS_TREE_UNVERIFIED_PHASE1] '{}' killed on EXEC_CONFIRM_TIMEOUT ({})",
                unit.manifest.service_id,
                disp.format_short()
            )),
        );
    }

    if unit.state == ServiceState::Starting {
        // Outcome C: post-gate child exited with 0/truncated exec_pipe bytes -> ambiguous!
        unit.state = ServiceState::Quarantined;
        unit.quarantine_reason = QuarantineReason::AmbiguousExecConfirmation;
        return (
            ServiceState::Quarantined,
            Some(format!(
                "[AMBIGUOUS_EXEC_CONFIRMATION] '{}' exited prematurely ({}) while Starting",
                unit.manifest.service_id,
                disp.format_short()
            )),
        );
    }

    // Post-execve() termination in Running / Ready / Stopping during Phase 1 (pre-cgroup v2):
    // Even if MANAGED_SOCKET is ENOENT, retain .meta and Quarantine!
    if unit.quarantine_reason == QuarantineReason::None {
        unit.quarantine_reason = QuarantineReason::ProcessTreeUnverifiedPhase1;
    }
    unit.state = ServiceState::Quarantined;
    (
        ServiceState::Quarantined,
        Some(format!(
            "[PROCESS_TREE_UNVERIFIED_PHASE1] '{}' terminated ({}) — retained .meta in Phase 1",
            unit.manifest.service_id,
            disp.format_short()
        )),
    )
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
                printf '%s|%s|%s\\n' \"$DOWN_SERVICE\" \"$NOTIFY_SOCKET\" \"$(ls /proc/$$/fd | tr '\\n' ',')\" > '{}'\n\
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

        // Give child a moment to write stdout/stderr and report file.
        for _ in 0..50 {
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
        // Wait briefly so child finishes and waitpid sees exited status before handle_exec_pipe_ready runs.
        std::thread::sleep(Duration::from_millis(80));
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

        // 2. Simulated sanitization failure fails closed over exec_pipe (ENOSYS=38), never executes target!
        let mut fail_unit = UnitSlot::new(fx.manifest("svc-fdfail", &touch_script, &[], &[]));
        assert_eq!(
            launch_unit_with_options(
                &mut fail_unit,
                &fx.store,
                &fx.policy,
                fx.devnull.as_raw_fd(),
                LaunchOptions {
                    sanitize_mode: FdSanitizeMode::FailSimulated,
                    ..LaunchOptions::default()
                },
            ),
            LaunchResult::PendingExecConfirm
        );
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
        assert!(!marker.exists());
        let pid = fail_unit.pid.unwrap();
        for _ in 0..100 {
            if let Ok(Some((_, disp))) = sys::waitpid_nohang(pid) {
                let _ = classify_reaped_exit(&mut fail_unit, &fx.store, disp, false, Some(38), 350);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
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
            assert_eq!(
                launch_unit(
                    &mut mismatch_unit,
                    &fx.store,
                    &fx.policy,
                    fx.devnull.as_raw_fd()
                ),
                LaunchResult::PendingExecConfirm
            );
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
            assert!(!marker.exists());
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
                },
            );
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(25),
                "pre-gate abort blocked for {elapsed:?}"
            );
            assert!(matches!(res, LaunchResult::PendingPreGateAbort { .. }));
            assert_eq!(unit.state, ServiceState::Stopping);
            assert!(unit.pre_gate_abort_pending);
            assert!(!unit.execution_may_have_occurred);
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
}
