//! Central single-threaded `Epoll` service orchestration loop (`down-svcmgr`).

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use down_runtime::config::{ConfigOptions, KeyValueConfig};
use down_runtime::error::{DownError, Result};
use down_runtime::event::{
    Epoll, EpollEvent, EventMask, SignalFd, SignalMaskGuard, SignalSet, TimerFd, signals,
};
use down_runtime::notify::{NotifyReceiver, NotifyState};
use down_runtime::sysinfo::read_proc_starttime;

use crate::cgroup::{CGROUP_DRAIN_TIMEOUT_MS, CgroupConfig, CgroupRoot};
use crate::graph::{DependencyGraph, NodeIssue, RejectedUnit};
use crate::ipc::{ClientRead, ControlServer, FLAG_ERROR, FLAG_TRUNCATED, MAX_PAYLOAD_BYTES, RpcOp};
use crate::manifest::{
    DEFAULT_SERVICES_DIR, ManifestPolicy, ServiceManifest, discover_services, validate_service_id,
};
use crate::notify::{LogForwarder, LogLevel, SendLogOutcome, bind_notify_receiver};
use crate::process::{
    self, EXEC_CONFIRM_TIMEOUT_MS, ExecConfirmOutcome, FINAL_DRAIN_CAP_BYTES, LaunchOptions,
    LaunchResult, PIPE_READ_QUANTUM_BYTES, PRE_GATE_TIMEOUT_MS, ReapExitContext,
    STOP_KILL_REAP_GRACE_MS,
};
use crate::state::{
    ConfinementClass, MetaPhase, MetaSocketBindMode, MetaStatus, QuarantineReason,
    RecoveryDirective, RuntimePaths, RuntimeStore, ServiceState, StagedManifest, UnitSlot,
};
use crate::sys::{self};
use crate::timer::{IPC_IDLE_SWEEP_MS, TimerScheduler, TimerTarget};

const TOKEN_SIGNAL: u64 = 1;
const TOKEN_TIMER: u64 = 2;
const TOKEN_NOTIFY: u64 = 3;
const TOKEN_IPC_LISTEN: u64 = 4;
const TOKEN_EXEC_BASE: u64 = 0x100;
const TOKEN_STDOUT_BASE: u64 = 0x200;
const TOKEN_STDERR_BASE: u64 = 0x300;
const TOKEN_RECOVERY_PIDFD_BASE: u64 = 0x400;
const TOKEN_UNIT_PIDFD_BASE: u64 = 0x500;
const TOKEN_ACK_BASE: u64 = 0x600;
const TOKEN_CGROUP_EVENTS_BASE: u64 = 0x700;
const TOKEN_IPC_CLIENT_BASE: u64 = 0x1000;

pub const DEFAULT_SHUTDOWN_WALL_MS: u64 = 15_000;

#[derive(Debug, Clone)]
pub struct ManagerConfig {
    pub services_dir: PathBuf,
    pub runtime_paths: RuntimePaths,
    pub manifest_policy: ManifestPolicy,
    pub cgroup_config: CgroupConfig,
    pub require_ipc_uid: Option<u32>,
    pub auto_start_units: bool,
    pub shutdown_wall_timeout_ms: u64,
}

impl ManagerConfig {
    pub fn production() -> Self {
        Self {
            services_dir: PathBuf::from(DEFAULT_SERVICES_DIR),
            runtime_paths: RuntimePaths::production(),
            manifest_policy: ManifestPolicy::production(),
            cgroup_config: CgroupConfig::production(),
            require_ipc_uid: Some(0),
            auto_start_units: true,
            shutdown_wall_timeout_ms: DEFAULT_SHUTDOWN_WALL_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitStatusView {
    pub service_id: String,
    pub state: ServiceState,
    pub pid: Option<i32>,
    pub restarts: u64,
    pub quarantine_reason: QuarantineReason,
    pub dropped_log_lines: u64,
    pub dropped_log_bytes: u64,
    pub contained: bool,
    pub confinement_class: ConfinementClass,
    pub security_no_new_privs: bool,
    pub security_caps_cleared: bool,
    pub security_exec_fcaps_absent: bool,
    pub cgroup_rel_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitTimerKind {
    PreGateTimeout,
    ExecConfirm,
    StartTimeout,
    StopTermTimeout,
    StopKillReapTimeout,
    CgroupDrainTimeout,
    RestartBackoff,
    HealthWindowReset,
    RecoveryStopTimeout,
    RecoveryKillTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitFdKind {
    Ack,
    Exec,
    Stdout,
    Stderr,
    UnitPidfd,
    RecoveryPidfd,
    CgroupEvents,
}

#[derive(Debug, Clone, Default)]
struct RecoveryCgroupPlan {
    active: bool,
    retain_meta: bool,
    verified_confined_meta: bool,
    can_advance_to_clean_ready: bool,
    confinement_class: ConfinementClass,
    reason: QuarantineReason,
    recorded_managed_sockets: Vec<String>,
    recorded_socket_bind_mode: Option<MetaSocketBindMode>,
    recorded_socket_owner_uid: Option<u32>,
}

pub struct DownSvcmgr {
    config: ManagerConfig,
    _sig_guard: SignalMaskGuard,
    signalfd: SignalFd,
    epoll: Epoll,
    timerfd: TimerFd,
    timers: TimerScheduler,
    store: RuntimeStore,
    cgroup_root: CgroupRoot,
    devnull_fd: OwnedFd,
    notify_rx: NotifyReceiver,
    log_fwd: LogForwarder,
    ipc_srv: ControlServer,
    dag: DependencyGraph,
    units: Vec<UnitSlot>,
    unit_index: HashMap<String, usize>,
    rejected_units: Vec<RejectedUnit>,
    recovery_active: Vec<bool>,
    recovery_cgroup: Vec<RecoveryCgroupPlan>,
    stop_requested: Vec<bool>,
    restart_requested: Vec<bool>,
    registered_fds: HashSet<u64>,
    client_fds: HashMap<u64, i32>,
    fail_epoll_tokens: HashSet<u64>,
    test_clock_ms: Option<Arc<AtomicU64>>,
    shutting_down: bool,
    shutdown_complete: bool,
    started_monotonic_ms: u64,
}

impl DownSvcmgr {
    pub fn start(config: ManagerConfig) -> Result<Self> {
        Self::start_with_clock(config, None)
    }

    pub fn start_with_clock(
        config: ManagerConfig,
        test_clock_ms: Option<Arc<AtomicU64>>,
    ) -> Result<Self> {
        if let Err(err) = sys::set_child_subreaper(true) {
            eprintln!("down-svcmgr [WARNING]: PR_SET_CHILD_SUBREAPER unavailable: {err}");
        }

        let mut sigset = SignalSet::empty()?;
        sigset.add(signals::SIGINT)?;
        sigset.add(signals::SIGTERM)?;
        sigset.add(signals::SIGCHLD)?;
        let sig_guard = sigset.block()?;
        let signalfd = SignalFd::new(&sigset)?;

        let store = RuntimeStore::open_and_lock(config.runtime_paths.clone())?;
        let cleaned_tmp = store.clean_stale_tmp_files();
        store.unlink_manager_socket("svcmgr.sock");
        store.unlink_manager_socket("notify.sock");

        let devnull_fd = process::open_dev_null()?;
        let epoll = Epoll::new()?;
        let timerfd = TimerFd::new()?;
        let timers = TimerScheduler::new();
        let log_fwd = LogForwarder::new(&store.paths.log_sock)?;
        let cgroup_root = CgroupRoot::init(config.cgroup_config.clone(), store.mgr_pid);
        if let Some(ref note) = cgroup_root.init_note {
            eprintln!(
                "down-svcmgr [WARNING]: cgroup v2 disabled ({note}); running Phase 1 quarantine mode"
            );
            log_fwd.log_manager(LogLevel::Error, note, true);
        } else {
            log_fwd.log_manager(
                LogLevel::Notice,
                &format!(
                    "cgroup v2 ActiveV2 initialized (controllers={:?}, user_ns_disabled={}, cap_last_cap={})",
                    cgroup_root.available_controllers,
                    cgroup_root.user_ns_disabled,
                    cgroup_root.cap_last_cap
                ),
                false,
            );
        }

        let notify_rx = bind_notify_receiver(&store.paths.notify_sock)?;
        let ipc_srv = ControlServer::bind(&store.paths.svcmgr_sock, config.require_ipc_uid)?;

        epoll.add(signalfd.as_fd(), TOKEN_SIGNAL, EventMask::IN)?;
        epoll.add(timerfd.as_fd(), TOKEN_TIMER, EventMask::IN)?;
        epoll.add(notify_rx.as_fd(), TOKEN_NOTIFY, EventMask::IN)?;
        epoll.add(ipc_srv.listener_fd(), TOKEN_IPC_LISTEN, EventMask::IN)?;

        if !cleaned_tmp.is_empty() {
            log_fwd.log_manager(
                LogLevel::Notice,
                &format!("cleaned {} stale .meta.tmp file(s)", cleaned_tmp.len()),
                false,
            );
        }

        let report = discover_services(&config.services_dir, &config.manifest_policy)?;
        for inv in &report.invalid {
            log_fwd.log_manager(
                LogLevel::Error,
                &format!(
                    "invalid service manifest '{}': {}",
                    inv.path.display(),
                    inv.error
                ),
                true,
            );
        }

        let dag = DependencyGraph::build(&report.valid, &report.invalid)?;
        for rej in dag.rejected() {
            let msg = match &rej.issue {
                NodeIssue::InvalidManifest(e) => format!("[INVALID_MANIFEST] {}: {e}", rej.unit_id),
                NodeIssue::MissingDependency(d) => {
                    format!("[MISSING_DEP] {} missing HARD dep '{d}'", rej.unit_id)
                }
                NodeIssue::CycleMember => {
                    format!("[CYCLE_MEMBER] {} is part of dependency cycle", rej.unit_id)
                }
                NodeIssue::BlockedByInvalidDependency(d) => {
                    format!(
                        "[BLOCKED_BY_INVALID] {} blocked by invalid/cyclic '{d}'",
                        rej.unit_id
                    )
                }
                NodeIssue::DuplicateManagedSocket(s) => {
                    format!("[DUPLICATE_MANAGED_SOCKET] {}: {s}", rej.unit_id)
                }
            };
            log_fwd.log_manager(LogLevel::Error, &msg, true);
        }
        for skipped in dag.skipped_wants() {
            log_fwd.log_manager(
                LogLevel::Warning,
                &format!(
                    "[WANTS_SKIPPED] '{}' skipping WANTS '{}': {}",
                    skipped.unit_id, skipped.target_id, skipped.reason
                ),
                false,
            );
        }

        let manifest_by_id: HashMap<&str, &ServiceManifest> = report
            .valid
            .iter()
            .map(|m| (m.service_id.as_str(), m))
            .collect();

        let mut units = Vec::with_capacity(dag.launch_order().len());
        let mut unit_index = HashMap::with_capacity(dag.launch_order().len());
        for (idx, id) in dag.launch_order().iter().enumerate() {
            let manifest = manifest_by_id
                .get(id.as_str())
                .ok_or(DownError::InvalidInput("missing manifest in launch_order"))?;
            unit_index.insert(id.clone(), idx);
            units.push(UnitSlot::new((*manifest).clone()));
        }

        let unit_len = units.len();
        let started_monotonic_ms = test_clock_ms
            .as_ref()
            .map(|c| c.load(Ordering::Acquire))
            .unwrap_or_else(sys::monotonic_now_ms);
        let mut mgr = Self {
            config,
            _sig_guard: sig_guard,
            signalfd,
            epoll,
            timerfd,
            timers,
            store,
            cgroup_root,
            devnull_fd,
            notify_rx,
            log_fwd,
            ipc_srv,
            rejected_units: dag.rejected().to_vec(),
            dag,
            units,
            unit_index,
            recovery_active: vec![false; unit_len],
            recovery_cgroup: vec![RecoveryCgroupPlan::default(); unit_len],
            stop_requested: vec![false; unit_len],
            restart_requested: vec![false; unit_len],
            registered_fds: HashSet::new(),
            client_fds: HashMap::new(),
            fail_epoll_tokens: HashSet::new(),
            test_clock_ms,
            shutting_down: false,
            shutdown_complete: false,
            started_monotonic_ms,
        };

        // Warn on any orphaned .meta or orphaned cgroups lacking active manifests.
        for meta_id in mgr.store.list_meta_service_ids() {
            if !mgr.unit_index.contains_key(&meta_id) {
                mgr.log_fwd.log_manager(
                    LogLevel::Warning,
                    &format!("retaining orphaned state metadata for removed unit '{meta_id}'"),
                    true,
                );
            }
        }
        for cg_id in mgr.cgroup_root.list_existing_service_cgroups() {
            if !mgr.unit_index.contains_key(&cg_id)
                && let Ok(Some(cg)) = mgr.cgroup_root.open_existing_service_cgroup(&cg_id)
            {
                let pop = cg
                    .is_populated(&mgr.cgroup_root.config.faults)
                    .unwrap_or(true);
                if pop {
                    let _ = cg.send_cgroup_kill(&mgr.cgroup_root.config.faults);
                    mgr.log_fwd.log_manager(
                        LogLevel::Warning,
                        &format!(
                            "[ORPHANED_CGROUP_WITHOUT_META] killed removed unit cgroup '{cg_id}'"
                        ),
                        true,
                    );
                } else if matches!(mgr.store.meta_status(&cg_id), MetaStatus::Absent) {
                    drop(cg);
                    let _ = mgr.cgroup_root.remove_empty_cgroup_by_id(&cg_id);
                }
            }
        }

        // Apply fail-closed startup recovery (Phase 1 Cases A-H + cgroup Cases 1-7).
        for idx in 0..mgr.units.len() {
            let directive = mgr.store.evaluate_startup_recovery_with_cgroup(
                &mgr.units[idx].manifest,
                Some(&mgr.cgroup_root),
            );
            mgr.apply_recovery_directive(idx, directive, started_monotonic_ms);
        }

        mgr.timers.schedule(
            TimerTarget::IpcIdleCheck,
            started_monotonic_ms + IPC_IDLE_SWEEP_MS,
        );
        mgr.advance_queues(started_monotonic_ms);
        mgr.timers
            .sync_timerfd(&mgr.timerfd, mgr.current_clock_ms())?;
        Ok(mgr)
    }

    pub fn set_test_clock(&mut self, clock: Option<Arc<AtomicU64>>) {
        self.test_clock_ms = clock;
    }

    pub fn current_clock_ms(&self) -> u64 {
        self.test_clock_ms
            .as_ref()
            .map(|c| c.load(Ordering::Acquire))
            .unwrap_or_else(sys::monotonic_now_ms)
    }

    pub fn set_fail_epoll_token(&mut self, token: u64, fail: bool) {
        if fail {
            self.fail_epoll_tokens.insert(token);
        } else {
            self.fail_epoll_tokens.remove(&token);
        }
    }

    pub fn clear_fail_epoll_tokens(&mut self) {
        self.fail_epoll_tokens.clear();
    }

    pub fn expected_unit_token(&self, service_id: &str, kind: UnitFdKind) -> Option<u64> {
        let &idx = self.unit_index.get(service_id)?;
        let pos = idx as u64;
        Some(match kind {
            UnitFdKind::Ack => TOKEN_ACK_BASE + pos,
            UnitFdKind::Exec => TOKEN_EXEC_BASE + pos,
            UnitFdKind::Stdout => TOKEN_STDOUT_BASE + pos,
            UnitFdKind::Stderr => TOKEN_STDERR_BASE + pos,
            UnitFdKind::UnitPidfd => TOKEN_UNIT_PIDFD_BASE + pos,
            UnitFdKind::RecoveryPidfd => TOKEN_RECOVERY_PIDFD_BASE + pos,
            UnitFdKind::CgroupEvents => TOKEN_CGROUP_EVENTS_BASE + pos,
        })
    }

    pub fn is_token_registered(&self, token: u64) -> bool {
        self.registered_fds.contains(&token)
    }

    pub fn registered_fd_count(&self) -> usize {
        self.registered_fds.len()
    }

    pub fn timer_deadline(&self, service_id: &str, kind: UnitTimerKind) -> Option<u64> {
        let &idx = self.unit_index.get(service_id)?;
        let target = match kind {
            UnitTimerKind::PreGateTimeout => TimerTarget::PreGateTimeout(idx),
            UnitTimerKind::ExecConfirm => TimerTarget::ExecConfirm(idx),
            UnitTimerKind::StartTimeout => TimerTarget::StartTimeout(idx),
            UnitTimerKind::StopTermTimeout => TimerTarget::StopTermTimeout(idx),
            UnitTimerKind::StopKillReapTimeout => TimerTarget::StopKillReapTimeout(idx),
            UnitTimerKind::CgroupDrainTimeout => TimerTarget::CgroupDrainTimeout(idx),
            UnitTimerKind::RestartBackoff => TimerTarget::RestartBackoff(idx),
            UnitTimerKind::HealthWindowReset => TimerTarget::HealthWindowReset(idx),
            UnitTimerKind::RecoveryStopTimeout => TimerTarget::RecoveryStopTimeout(idx),
            UnitTimerKind::RecoveryKillTimeout => TimerTarget::RecoveryKillTimeout(idx),
        };
        self.timers.deadline_of(target)
    }

    pub fn shutdown_wall_deadline(&self) -> Option<u64> {
        self.timers.deadline_of(TimerTarget::ShutdownWallTimeout)
    }

    pub fn ipc_idle_deadline(&self) -> Option<u64> {
        self.timers.deadline_of(TimerTarget::IpcIdleCheck)
    }

    pub fn reload_now(&mut self) -> Result<usize> {
        self.reload_manifests()
    }

    pub fn process_expired_timers_now(&mut self) -> Result<usize> {
        let now_ms = self.current_clock_ms();
        let expired = self.timers.take_expired(now_ms);
        let count = expired.len();
        self.dispatch_expired_timers(expired, now_ms);
        self.sweep_pending_retirements();
        if self.shutting_down {
            self.advance_shutdown_tiers(now_ms);
        } else {
            self.advance_queues(now_ms);
        }
        self.sweep_pending_retirements();
        if !self.shutdown_complete {
            self.timers
                .sync_timerfd(&self.timerfd, self.current_clock_ms())?;
        }
        Ok(count)
    }

    pub fn epoll_fd(&self) -> BorrowedFd<'_> {
        self.epoll.as_fd()
    }

    pub fn is_shutdown_complete(&self) -> bool {
        self.shutdown_complete
    }

    pub fn unit_status(&self, service_id: &str) -> Option<UnitStatusView> {
        let &idx = self.unit_index.get(service_id)?;
        let u = &self.units[idx];
        if u.pending_retirement {
            return None;
        }
        Some(UnitStatusView {
            service_id: u.manifest.service_id.clone(),
            state: u.state,
            pid: u.pid,
            restarts: u.restarts,
            quarantine_reason: u.quarantine_reason,
            dropped_log_lines: u.dropped_log_lines,
            dropped_log_bytes: u.dropped_log_bytes,
            contained: u.contained,
            confinement_class: u.confinement_class,
            security_no_new_privs: u.security_no_new_privs,
            security_caps_cleared: u.security_caps_cleared,
            security_exec_fcaps_absent: u.security_exec_fcaps_absent,
            cgroup_rel_path: u.cgroup_rel_path.clone(),
        })
    }

    pub fn cgroup_root(&self) -> &CgroupRoot {
        &self.cgroup_root
    }

    pub fn cgroup_root_mut(&mut self) -> &mut CgroupRoot {
        &mut self.cgroup_root
    }

    pub fn unit_launch_manifest(&self, service_id: &str) -> Option<&ServiceManifest> {
        let &idx = self.unit_index.get(service_id)?;
        let u = &self.units[idx];
        if u.pending_retirement {
            None
        } else {
            Some(&u.manifest)
        }
    }

    pub fn unit_staged_manifest(&self, service_id: &str) -> Option<&StagedManifest> {
        let &idx = self.unit_index.get(service_id)?;
        let u = &self.units[idx];
        if u.pending_retirement {
            None
        } else {
            u.staged_manifest.as_ref()
        }
    }

    /// Queues an `Inactive` or pre-exec `Stopped` unit with explicit `LaunchOptions`
    /// and immediately evaluates dependency queues cleanly inside the event loop.
    pub fn queue_with_launch_options(&mut self, service_id: &str, options: LaunchOptions) -> bool {
        let Some(&idx) = self.unit_index.get(service_id) else {
            return false;
        };
        if self.units[idx].pending_retirement {
            return false;
        }
        if !matches!(
            self.units[idx].state,
            ServiceState::Inactive | ServiceState::Stopped
        ) {
            return false;
        }
        self.apply_staged_manifest_if_eligible(idx);
        if self.units[idx].pending_retirement {
            self.sweep_pending_retirements();
            return false;
        }
        self.units[idx].pending_launch_options = options;
        self.units[idx].state = ServiceState::Queued;
        self.advance_queues(self.current_clock_ms());
        self.sweep_pending_retirements();
        let _ = self
            .timers
            .sync_timerfd(&self.timerfd, self.current_clock_ms());
        true
    }

    pub fn run(&mut self) -> Result<()> {
        let mut events = [EpollEvent::default(); 64];
        while !self.shutdown_complete {
            let n = match self.epoll.wait(&mut events, -1) {
                Ok(n) => n,
                Err(DownError::Io(err)) if err.kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(err) => return Err(err),
            };
            let now_ms = self.current_clock_ms();
            self.dispatch_events(&events[..n], now_ms)?;
        }
        self.cleanup_on_exit();
        Ok(())
    }

    /// Processes a single non-blocking `epoll_wait` turn with bounded timeout (`tests` + `run`).
    pub fn step_once(&mut self, timeout: Option<Duration>) -> Result<usize> {
        let mut events = [EpollEvent::default(); 64];
        let timeout_ms = timeout
            .map(|d| d.as_millis().min(i32::MAX as u128) as i32)
            .unwrap_or(-1);
        let n = match self.epoll.wait(&mut events, timeout_ms) {
            Ok(n) => n,
            Err(DownError::Io(err)) if err.kind() == std::io::ErrorKind::Interrupted => {
                return Ok(0);
            }
            Err(err) => return Err(err),
        };
        let now_ms = self.current_clock_ms();
        self.dispatch_events(&events[..n], now_ms)?;
        Ok(n)
    }

    fn dispatch_events(&mut self, events: &[EpollEvent], now_ms: u64) -> Result<()> {
        for ev in events {
            let tok = ev.token;
            match tok {
                TOKEN_SIGNAL => self.handle_signals(now_ms)?,
                TOKEN_TIMER => self.handle_timer(now_ms)?,
                TOKEN_NOTIFY => self.handle_notify(now_ms),
                TOKEN_IPC_LISTEN => self.handle_ipc_accept(now_ms),
                t if (TOKEN_EXEC_BASE..TOKEN_STDOUT_BASE).contains(&t) => {
                    let idx = (t - TOKEN_EXEC_BASE) as usize;
                    if idx < self.units.len() {
                        self.handle_exec_ready(idx, now_ms);
                    }
                }
                t if (TOKEN_STDOUT_BASE..TOKEN_STDERR_BASE).contains(&t) => {
                    let idx = (t - TOKEN_STDOUT_BASE) as usize;
                    if idx < self.units.len() {
                        self.drain_stream_pipe(idx, true, PIPE_READ_QUANTUM_BYTES);
                    }
                }
                t if (TOKEN_STDERR_BASE..TOKEN_RECOVERY_PIDFD_BASE).contains(&t) => {
                    let idx = (t - TOKEN_STDERR_BASE) as usize;
                    if idx < self.units.len() {
                        self.drain_stream_pipe(idx, false, PIPE_READ_QUANTUM_BYTES);
                    }
                }
                t if (TOKEN_RECOVERY_PIDFD_BASE..TOKEN_UNIT_PIDFD_BASE).contains(&t) => {
                    let idx = (t - TOKEN_RECOVERY_PIDFD_BASE) as usize;
                    if idx < self.units.len() {
                        self.handle_recovery_pidfd_ready(idx);
                    }
                }
                t if (TOKEN_UNIT_PIDFD_BASE..TOKEN_ACK_BASE).contains(&t) => {
                    let idx = (t - TOKEN_UNIT_PIDFD_BASE) as usize;
                    if idx < self.units.len() && self.units[idx].pid.is_some() {
                        self.reap_pending_children(now_ms);
                    }
                }
                t if (TOKEN_ACK_BASE..TOKEN_CGROUP_EVENTS_BASE).contains(&t) => {
                    let idx = (t - TOKEN_ACK_BASE) as usize;
                    if idx < self.units.len() {
                        self.handle_ack_ready(idx, now_ms);
                    }
                }
                t if (TOKEN_CGROUP_EVENTS_BASE..TOKEN_IPC_CLIENT_BASE).contains(&t) => {
                    let idx = (t - TOKEN_CGROUP_EVENTS_BASE) as usize;
                    if idx < self.units.len() {
                        self.handle_cgroup_events_ready(idx, now_ms);
                    }
                }
                t if t >= TOKEN_IPC_CLIENT_BASE => {
                    let client_id = t - TOKEN_IPC_CLIENT_BASE;
                    self.handle_ipc_client_event(client_id, ev.mask, now_ms);
                }
                _ => {}
            }
        }

        self.sweep_pending_retirements();
        if self.shutting_down {
            self.advance_shutdown_tiers(now_ms);
        } else {
            self.advance_queues(now_ms);
        }
        self.sweep_pending_retirements();

        if !self.shutdown_complete {
            self.timers
                .sync_timerfd(&self.timerfd, self.current_clock_ms())?;
        }
        Ok(())
    }

    pub fn cleanup_on_exit(&mut self) {
        self.store.unlink_manager_socket("svcmgr.sock");
        self.store.unlink_manager_socket("notify.sock");
    }

    fn apply_recovery_directive(&mut self, idx: usize, directive: RecoveryDirective, now_ms: u64) {
        match directive {
            RecoveryDirective::CleanReady => {
                self.units[idx].state = if self.config.auto_start_units {
                    ServiceState::Queued
                } else {
                    ServiceState::Inactive
                };
            }
            RecoveryDirective::Quarantine {
                reason,
                confinement_class,
                retain_meta,
                detail,
            } => {
                self.units[idx].state = ServiceState::Quarantined;
                self.units[idx].quarantine_reason = reason;
                self.units[idx].confinement_class = confinement_class;
                self.units[idx].meta_retained = retain_meta;
                let lvl = if self.units[idx].manifest.required {
                    LogLevel::Emergency
                } else {
                    LogLevel::Error
                };
                self.log_fwd.log_manager(lvl, &detail, true);
            }
            RecoveryDirective::LiveSurvivorToStopAndQuarantine {
                pid,
                pgid,
                starttime,
                reason,
                detail,
            } => {
                self.log_fwd.log_manager(LogLevel::Warning, &detail, true);
                self.units[idx].pid = Some(pid);
                self.units[idx].pgid = Some(pgid);
                self.units[idx].starttime = Some(starttime);
                self.units[idx].quarantine_reason = reason;
                self.units[idx].meta_retained = true;
                self.units[idx].state = ServiceState::Stopping;
                let pidfd = sys::pidfd_open_nonblock(pid).ok();
                self.units[idx].pidfd = pidfd;
                process::signal_unit_term(&self.units[idx]);

                if let Some(ref pfd) = self.units[idx].pidfd {
                    let tok = TOKEN_RECOVERY_PIDFD_BASE + idx as u64;
                    let fd = pfd.as_fd();
                    EpollSync {
                        epoll: &self.epoll,
                        registered_fds: &mut self.registered_fds,
                        fail_tokens: &self.fail_epoll_tokens,
                        log_fwd: &self.log_fwd,
                    }
                    .register(
                        fd,
                        tok,
                        EventMask::IN,
                        false,
                        false,
                        "recovery pidfd",
                    );
                    self.recovery_active[idx] = true;
                    self.timers.schedule(
                        TimerTarget::RecoveryStopTimeout(idx),
                        now_ms + self.units[idx].manifest.stop_timeout_ms,
                    );
                } else {
                    // Survivor may already be dead or pidfd unavailable -> check stat cleanly via timer.
                    self.recovery_active[idx] = true;
                    self.timers
                        .schedule(TimerTarget::RecoveryStopTimeout(idx), now_ms + 50);
                }
            }
            RecoveryDirective::CgroupRecovery {
                cgroup,
                retain_meta,
                verified_confined_meta,
                can_advance_to_clean_ready,
                confinement_class,
                reason,
                detail,
                recorded_managed_sockets,
                recorded_socket_bind_mode,
                recorded_socket_owner_uid,
                ..
            } => {
                self.log_fwd.log_manager(
                    if verified_confined_meta || can_advance_to_clean_ready {
                        LogLevel::Notice
                    } else {
                        LogLevel::Warning
                    },
                    &detail,
                    true,
                );
                let _ = cgroup.send_cgroup_kill(&self.cgroup_root.config.faults);
                self.units[idx].cgroup_rel_path = Some(cgroup.cgroup_rel_path.clone());
                self.units[idx].contained = true;
                self.units[idx].confinement_class = confinement_class;
                self.units[idx].quarantine_reason = reason;
                self.units[idx].meta_retained = true;
                self.recovery_cgroup[idx] = RecoveryCgroupPlan {
                    active: true,
                    retain_meta,
                    verified_confined_meta,
                    can_advance_to_clean_ready,
                    confinement_class,
                    reason,
                    recorded_managed_sockets,
                    recorded_socket_bind_mode,
                    recorded_socket_owner_uid,
                };
                if self
                    .cgroup_root
                    .verify_and_remove_empty_service_cgroup(&cgroup, None)
                    .is_ok()
                {
                    self.finish_cgroup_recovery(idx);
                } else {
                    let tok = TOKEN_CGROUP_EVENTS_BASE + idx as u64;
                    let fd = cgroup.events_fd();
                    EpollSync {
                        epoll: &self.epoll,
                        registered_fds: &mut self.registered_fds,
                        fail_tokens: &self.fail_epoll_tokens,
                        log_fwd: &self.log_fwd,
                    }
                    .register(
                        fd,
                        tok,
                        EventMask::PRI | EventMask::ERR,
                        false,
                        true,
                        "recovery cgroup.events",
                    );
                    self.units[idx].cgroup = Some(cgroup);
                    self.units[idx].awaiting_cgroup_drain = true;
                    self.units[idx].state = ServiceState::Stopping;
                    self.timers.schedule(
                        TimerTarget::CgroupDrainTimeout(idx),
                        now_ms + CGROUP_DRAIN_TIMEOUT_MS,
                    );
                }
            }
        }
    }

    fn finish_cgroup_recovery(&mut self, idx: usize) {
        self.unregister_token_only(TOKEN_CGROUP_EVENTS_BASE + idx as u64);
        self.timers.cancel(TimerTarget::CgroupDrainTimeout(idx));
        self.units[idx].clear_cgroup_membership();
        self.units[idx].awaiting_cgroup_drain = false;
        let plan = std::mem::take(&mut self.recovery_cgroup[idx]);

        if plan.can_advance_to_clean_ready {
            if plan.verified_confined_meta {
                if let Err(err) = self.store.reclaim_managed_sockets_with_security(
                    &plan.recorded_managed_sockets,
                    plan.recorded_socket_bind_mode,
                    plan.recorded_socket_owner_uid,
                    plan.confinement_class,
                    true,
                ) {
                    self.units[idx].quarantine_reason =
                        QuarantineReason::StaleSocketOwnershipUncertain;
                    self.units[idx].state = ServiceState::Quarantined;
                    self.log_fwd.log_manager(
                        LogLevel::Error,
                        &format!("[STALE_SOCKET_OWNERSHIP_UNCERTAIN] socket reclaim failed on recovery: {err}"),
                        true,
                    );
                    return;
                }
                let _ = self
                    .store
                    .remove_meta_if_present(&self.units[idx].manifest.service_id);
                self.units[idx].meta_retained = false;
                self.units[idx].quarantine_reason = QuarantineReason::None;
                self.units[idx].state = if self.config.auto_start_units {
                    ServiceState::Queued
                } else {
                    ServiceState::Inactive
                };
                self.apply_staged_manifest_if_eligible(idx);
                return;
            }
            // Pre-'G' PHASE=launching recovery cleanly verified no recorded or declared socket exists:
            if self
                .store
                .check_socket_paths_absent(&plan.recorded_managed_sockets)
                .is_none()
                && self
                    .store
                    .check_managed_sockets_absent(&self.units[idx].manifest)
                    .is_none()
            {
                let _ = self
                    .store
                    .remove_meta_if_present(&self.units[idx].manifest.service_id);
                self.units[idx].meta_retained = false;
                self.units[idx].quarantine_reason = QuarantineReason::None;
                self.units[idx].state = if self.config.auto_start_units {
                    ServiceState::Queued
                } else {
                    ServiceState::Inactive
                };
                self.apply_staged_manifest_if_eligible(idx);
                return;
            }
            self.units[idx].quarantine_reason = QuarantineReason::UnownedManagedSocket;
        } else {
            self.units[idx].quarantine_reason = plan.reason;
        }

        self.units[idx].confinement_class = plan.confinement_class;
        self.units[idx].meta_retained = plan.retain_meta;
        self.units[idx].state = ServiceState::Quarantined;
    }

    fn handle_recovery_pidfd_ready(&mut self, idx: usize) {
        if !self.recovery_active[idx] {
            return;
        }
        let pid = self.units[idx].pid.unwrap_or(0);
        if pid > 0 {
            let _ = sys::waitpid_nohang(pid);
        }
        let tok = TOKEN_RECOVERY_PIDFD_BASE + idx as u64;
        if let Some(ref pfd) = self.units[idx].pidfd
            && self.registered_fds.remove(&tok)
        {
            let _ = self.epoll.delete(pfd.as_fd());
        }
        self.recovery_active[idx] = false;
        self.timers.cancel(TimerTarget::RecoveryStopTimeout(idx));
        self.timers.cancel(TimerTarget::RecoveryKillTimeout(idx));
        self.units[idx].clear_process_handles();
        self.units[idx].state = ServiceState::Quarantined;
        self.log_fwd.log_manager(
            LogLevel::Warning,
            &format!(
                "[{}] recovered survivor for '{}' terminated; retained .meta -> Quarantined",
                self.units[idx].quarantine_reason.code(),
                self.units[idx].manifest.service_id
            ),
            true,
        );
    }

    fn advance_queues(&mut self, now_ms: u64) {
        for idx in 0..self.units.len() {
            if self.units[idx].pending_retirement || self.units[idx].state != ServiceState::Queued {
                continue;
            }
            let (deps_ready, hard_blocked_by, wants_settled) = self.check_dependencies_for(idx);
            if let Some(blocker) = hard_blocked_by {
                self.units[idx].state = ServiceState::Inactive;
                self.log_fwd.log_manager(
                    LogLevel::Warning,
                    &format!(
                        "'{}' returned to Inactive because hard dependency '{}' entered {}",
                        self.units[idx].manifest.service_id, blocker.0, blocker.1
                    ),
                    false,
                );
                continue;
            }
            if deps_ready && wants_settled {
                self.launch_index(idx, now_ms);
            }
        }
    }

    fn check_dependencies_for(&self, idx: usize) -> (bool, Option<(String, &'static str)>, bool) {
        let mut all_ready = true;
        for dep_id in &self.units[idx].manifest.depends_on {
            let Some(&dep_idx) = self.unit_index.get(dep_id.as_str()) else {
                return (false, Some((dep_id.clone(), "missing")), false);
            };
            if self.units[dep_idx].pending_retirement {
                return (false, Some((dep_id.clone(), "removed")), false);
            }
            let st = self.units[dep_idx].state;
            if st != ServiceState::Ready {
                all_ready = false;
                if matches!(st, ServiceState::Quarantined | ServiceState::Stopped)
                    || (st == ServiceState::Failed
                        && !matches!(
                            self.units[dep_idx].manifest.restart_policy,
                            crate::manifest::RestartPolicy::Always
                                | crate::manifest::RestartPolicy::OnFailure
                        ))
                {
                    return (false, Some((dep_id.clone(), st.as_str())), false);
                }
            }
        }
        let mut wants_settled = true;
        for want_id in &self.units[idx].manifest.wants {
            if let Some(&w_idx) = self.unit_index.get(want_id.as_str())
                && !self.units[w_idx].pending_retirement
                && !self.units[w_idx].state.is_settled_for_wants()
            {
                wants_settled = false;
                break;
            }
        }
        (all_ready, None, wants_settled)
    }

    fn is_slot_clean_for_manifest_swap(&self, idx: usize) -> bool {
        idx < self.units.len()
            && self.units[idx].is_clean_for_manifest_swap()
            && !self.recovery_active[idx]
            && !self.recovery_cgroup[idx].active
    }

    fn conflicting_active_socket_owner(
        &self,
        candidate_idx: Option<usize>,
        candidate_id: &str,
        declared_sockets: &[String],
    ) -> Option<(String, String)> {
        let cand_names: Vec<&str> = declared_sockets
            .iter()
            .filter_map(|s| s.strip_prefix("/run/down/"))
            .collect();
        if cand_names.is_empty() {
            return None;
        }
        for (j, other) in self.units.iter().enumerate() {
            if Some(j) == candidate_idx
                || other.pending_retirement
                || other.manifest.service_id == candidate_id
            {
                continue;
            }
            if self.is_slot_clean_for_manifest_swap(j) {
                continue;
            }
            for owned in other.manifest.managed_socket_filenames() {
                if cand_names.contains(&owned) {
                    return Some((
                        other.manifest.service_id.clone(),
                        format!("/run/down/{owned}"),
                    ));
                }
            }
            for owned_raw in &self.recovery_cgroup[j].recorded_managed_sockets {
                if let Some(owned) = owned_raw.strip_prefix("/run/down/")
                    && cand_names.contains(&owned)
                {
                    return Some((
                        other.manifest.service_id.clone(),
                        format!("/run/down/{owned}"),
                    ));
                }
            }
        }
        None
    }

    fn apply_staged_manifest_if_eligible(&mut self, idx: usize) {
        if idx >= self.units.len() || self.units[idx].staged_manifest.is_none() {
            return;
        }
        let queued_or_clean = self.is_slot_clean_for_manifest_swap(idx)
            || (self.units[idx].state == ServiceState::Queued
                && self.units[idx].pid.is_none()
                && !self.units[idx].execution_may_have_occurred
                && !self.units[idx].meta_retained
                && self.units[idx].has_no_cgroup_membership()
                && !self.units[idx].awaiting_cgroup_drain
                && !self.recovery_active[idx]
                && !self.recovery_cgroup[idx].active);
        if !queued_or_clean {
            return;
        }

        let Some(staged) = self.units[idx].staged_manifest.take() else {
            return;
        };
        let service_id = self.units[idx].manifest.service_id.clone();
        match staged {
            StagedManifest::Update(new_manifest) => {
                if let Some((owner_id, sock)) = self.conflicting_active_socket_owner(
                    Some(idx),
                    &service_id,
                    &new_manifest.managed_sockets,
                ) {
                    let issue = NodeIssue::DuplicateManagedSocket(format!(
                        "{sock} (owned by active unit '{owner_id}')"
                    ));
                    self.log_fwd.log_manager(
                        LogLevel::Error,
                        &format!(
                            "[DUPLICATE_MANAGED_SOCKET] deferred update for '{service_id}' rejected cleanly: {sock} owned by '{owner_id}'"
                        ),
                        true,
                    );
                    self.units[idx].state = ServiceState::Stopped;
                    self.units[idx].pending_retirement = true;
                    self.rejected_units.retain(|r| r.unit_id != service_id);
                    self.rejected_units.push(RejectedUnit {
                        unit_id: service_id,
                        issue,
                    });
                } else {
                    self.units[idx].manifest = *new_manifest;
                    self.log_fwd.log_manager(
                        LogLevel::Notice,
                        &format!(
                            "[STAGED_MANIFEST_APPLIED] updated '{service_id}' from staged manifest after clean teardown"
                        ),
                        false,
                    );
                }
            }
            StagedManifest::RemovedOrRejected(issue_opt) => {
                self.units[idx].state = ServiceState::Stopped;
                self.units[idx].pending_retirement = true;
                self.rejected_units.retain(|r| r.unit_id != service_id);
                if let Some(issue) = issue_opt {
                    self.rejected_units.push(RejectedUnit {
                        unit_id: service_id,
                        issue,
                    });
                }
            }
        }
    }

    fn sweep_pending_retirements(&mut self) {
        if !self.units.iter().any(|u| u.pending_retirement) {
            return;
        }
        for old_idx in 0..self.units.len() {
            if self.units[old_idx].pending_retirement {
                self.timers.cancel_all_for_unit(old_idx);
                self.unregister_token_only(TOKEN_ACK_BASE + old_idx as u64);
                self.unregister_token_only(TOKEN_EXEC_BASE + old_idx as u64);
                self.unregister_token_only(TOKEN_STDOUT_BASE + old_idx as u64);
                self.unregister_token_only(TOKEN_STDERR_BASE + old_idx as u64);
                self.unregister_token_only(TOKEN_UNIT_PIDFD_BASE + old_idx as u64);
                self.unregister_token_only(TOKEN_RECOVERY_PIDFD_BASE + old_idx as u64);
                self.unregister_token_only(TOKEN_CGROUP_EVENTS_BASE + old_idx as u64);
            }
        }

        let prev_reg_fds = self.collect_registered_unit_raw_fds();
        let old_units = std::mem::take(&mut self.units);
        let mut old_to_new: Vec<Option<usize>> = vec![None; old_units.len()];
        let mut new_units = Vec::with_capacity(old_units.len());
        let mut new_recovery = Vec::with_capacity(old_units.len());
        let mut new_recovery_cg = Vec::with_capacity(old_units.len());
        let mut new_stop_req = Vec::with_capacity(old_units.len());
        let mut new_restart_req = Vec::with_capacity(old_units.len());
        let mut new_index = HashMap::new();

        for (old_idx, u) in old_units.into_iter().enumerate() {
            let rec = self.recovery_active.get(old_idx).copied().unwrap_or(false);
            let rec_cg = self
                .recovery_cgroup
                .get(old_idx)
                .cloned()
                .unwrap_or_default();
            let stop_req = self.stop_requested.get(old_idx).copied().unwrap_or(false);
            let restart_req = self
                .restart_requested
                .get(old_idx)
                .copied()
                .unwrap_or(false);
            if u.pending_retirement {
                continue;
            }
            let new_idx = new_units.len();
            old_to_new[old_idx] = Some(new_idx);
            new_index.insert(u.manifest.service_id.clone(), new_idx);
            new_units.push(u);
            new_recovery.push(rec);
            new_recovery_cg.push(rec_cg);
            new_stop_req.push(stop_req);
            new_restart_req.push(restart_req);
        }

        self.units = new_units;
        self.unit_index = new_index;
        self.recovery_active = new_recovery;
        self.recovery_cgroup = new_recovery_cg;
        self.stop_requested = new_stop_req;
        self.restart_requested = new_restart_req;
        self.timers
            .remap_unit_indices(&|old_i| old_to_new.get(old_i).copied().flatten());
        self.resync_unit_epoll_tokens(&prev_reg_fds);
    }

    fn collect_registered_unit_raw_fds(&self) -> HashSet<RawFd> {
        let mut fds = HashSet::new();
        for (pos, u) in self.units.iter().enumerate() {
            if let Some(ref fd) = u.ack_rd
                && self.registered_fds.contains(&(TOKEN_ACK_BASE + pos as u64))
            {
                fds.insert(fd.as_raw_fd());
            }
            if let Some(ref cg) = u.cgroup
                && self
                    .registered_fds
                    .contains(&(TOKEN_CGROUP_EVENTS_BASE + pos as u64))
            {
                fds.insert(cg.events_fd().as_raw_fd());
            }
            if let Some(ref fd) = u.exec_rd
                && self
                    .registered_fds
                    .contains(&(TOKEN_EXEC_BASE + pos as u64))
            {
                fds.insert(fd.as_raw_fd());
            }
            if let Some(ref fd) = u.stdout_rd
                && self
                    .registered_fds
                    .contains(&(TOKEN_STDOUT_BASE + pos as u64))
            {
                fds.insert(fd.as_raw_fd());
            }
            if let Some(ref fd) = u.stderr_rd
                && self
                    .registered_fds
                    .contains(&(TOKEN_STDERR_BASE + pos as u64))
            {
                fds.insert(fd.as_raw_fd());
            }
            if let Some(ref pfd) = u.pidfd {
                let tok = if self.recovery_active[pos] {
                    TOKEN_RECOVERY_PIDFD_BASE + pos as u64
                } else {
                    TOKEN_UNIT_PIDFD_BASE + pos as u64
                };
                if self.registered_fds.contains(&tok) {
                    fds.insert(pfd.as_raw_fd());
                }
            }
        }
        fds
    }

    fn resync_unit_epoll_tokens(&mut self, previously_registered_fds: &HashSet<RawFd>) {
        self.registered_fds
            .retain(|t| *t < TOKEN_EXEC_BASE || *t >= TOKEN_IPC_CLIENT_BASE);
        let mut sync = EpollSync {
            epoll: &self.epoll,
            registered_fds: &mut self.registered_fds,
            fail_tokens: &self.fail_epoll_tokens,
            log_fwd: &self.log_fwd,
        };
        for (pos, u) in self.units.iter().enumerate() {
            let service_id = u.manifest.service_id.as_str();
            if let Some(ref fd) = u.ack_rd {
                let tok = TOKEN_ACK_BASE + pos as u64;
                let was_reg = previously_registered_fds.contains(&fd.as_raw_fd());
                sync.register(
                    fd.as_fd(),
                    tok,
                    EventMask::IN | EventMask::HUP | EventMask::ERR,
                    was_reg,
                    false,
                    service_id,
                );
            }
            if u.awaiting_cgroup_drain
                && let Some(ref cg) = u.cgroup
            {
                let tok = TOKEN_CGROUP_EVENTS_BASE + pos as u64;
                let fd = cg.events_fd();
                let was_reg = previously_registered_fds.contains(&fd.as_raw_fd());
                sync.register(
                    fd,
                    tok,
                    EventMask::PRI | EventMask::ERR,
                    was_reg,
                    true,
                    service_id,
                );
            }
            if let Some(ref fd) = u.exec_rd {
                let tok = TOKEN_EXEC_BASE + pos as u64;
                let was_reg = previously_registered_fds.contains(&fd.as_raw_fd());
                sync.register(
                    fd.as_fd(),
                    tok,
                    EventMask::IN | EventMask::HUP | EventMask::ERR,
                    was_reg,
                    false,
                    service_id,
                );
            }
            if let Some(ref fd) = u.stdout_rd {
                let tok = TOKEN_STDOUT_BASE + pos as u64;
                let was_reg = previously_registered_fds.contains(&fd.as_raw_fd());
                sync.register(
                    fd.as_fd(),
                    tok,
                    EventMask::IN | EventMask::HUP | EventMask::ERR,
                    was_reg,
                    false,
                    service_id,
                );
            }
            if let Some(ref fd) = u.stderr_rd {
                let tok = TOKEN_STDERR_BASE + pos as u64;
                let was_reg = previously_registered_fds.contains(&fd.as_raw_fd());
                sync.register(
                    fd.as_fd(),
                    tok,
                    EventMask::IN | EventMask::HUP | EventMask::ERR,
                    was_reg,
                    false,
                    service_id,
                );
            }
            if let Some(ref pfd) = u.pidfd {
                let tok = if self.recovery_active[pos] {
                    TOKEN_RECOVERY_PIDFD_BASE + pos as u64
                } else {
                    TOKEN_UNIT_PIDFD_BASE + pos as u64
                };
                let was_reg = previously_registered_fds.contains(&pfd.as_raw_fd());
                sync.register(pfd.as_fd(), tok, EventMask::IN, was_reg, false, service_id);
            }
        }
    }

    fn launch_index(&mut self, idx: usize, now_ms: u64) {
        self.apply_staged_manifest_if_eligible(idx);
        if self.units[idx].pending_retirement {
            return;
        }
        if let Some((owner_id, sock)) = self.conflicting_active_socket_owner(
            Some(idx),
            &self.units[idx].manifest.service_id,
            &self.units[idx].manifest.managed_sockets,
        ) {
            self.units[idx].state = ServiceState::Quarantined;
            self.units[idx].quarantine_reason = QuarantineReason::UnownedManagedSocket;
            self.log_fwd.log_manager(
                LogLevel::Error,
                &format!(
                    "[UNOWNED_MANAGED_SOCKET] refused launching '{}': '{sock}' still owned by active/retained '{owner_id}'",
                    self.units[idx].manifest.service_id
                ),
                true,
            );
            return;
        }
        self.stop_requested[idx] = false;
        self.restart_requested[idx] = false;
        let opts = std::mem::take(&mut self.units[idx].pending_launch_options);
        let res = process::start_pre_gate_launch(
            &mut self.units[idx],
            &self.store,
            &self.config.manifest_policy,
            Some(&self.cgroup_root),
            self.devnull_fd.as_raw_fd(),
            &opts,
        );
        self.handle_launch_transition(idx, res, now_ms);
    }

    fn handle_launch_transition(&mut self, idx: usize, res: LaunchResult, now_ms: u64) {
        match res {
            LaunchResult::PendingPreGateAck => {
                let service_id = self.units[idx].manifest.service_id.clone();
                let mut sync = EpollSync {
                    epoll: &self.epoll,
                    registered_fds: &mut self.registered_fds,
                    fail_tokens: &self.fail_epoll_tokens,
                    log_fwd: &self.log_fwd,
                };
                if let Some(ref fd) = self.units[idx].ack_rd {
                    sync.register(
                        fd.as_fd(),
                        TOKEN_ACK_BASE + idx as u64,
                        EventMask::IN | EventMask::HUP | EventMask::ERR,
                        false,
                        false,
                        &service_id,
                    );
                }
                if let Some(ref fd) = self.units[idx].exec_rd {
                    sync.register(
                        fd.as_fd(),
                        TOKEN_EXEC_BASE + idx as u64,
                        EventMask::IN | EventMask::HUP | EventMask::ERR,
                        false,
                        false,
                        &service_id,
                    );
                }
                if let Some(ref fd) = self.units[idx].stdout_rd {
                    sync.register(
                        fd.as_fd(),
                        TOKEN_STDOUT_BASE + idx as u64,
                        EventMask::IN | EventMask::HUP | EventMask::ERR,
                        false,
                        false,
                        &service_id,
                    );
                }
                if let Some(ref fd) = self.units[idx].stderr_rd {
                    sync.register(
                        fd.as_fd(),
                        TOKEN_STDERR_BASE + idx as u64,
                        EventMask::IN | EventMask::HUP | EventMask::ERR,
                        false,
                        false,
                        &service_id,
                    );
                }
                if let Some(ref pfd) = self.units[idx].pidfd {
                    sync.register(
                        pfd.as_fd(),
                        TOKEN_UNIT_PIDFD_BASE + idx as u64,
                        EventMask::IN,
                        false,
                        false,
                        &service_id,
                    );
                }
                if let Some(ref cg) = self.units[idx].cgroup {
                    sync.register(
                        cg.events_fd(),
                        TOKEN_CGROUP_EVENTS_BASE + idx as u64,
                        EventMask::PRI | EventMask::ERR,
                        false,
                        true,
                        &service_id,
                    );
                }
                self.timers.schedule(
                    TimerTarget::PreGateTimeout(idx),
                    now_ms + PRE_GATE_TIMEOUT_MS,
                );
            }
            LaunchResult::PendingExecConfirm => {
                self.unregister_token_only(TOKEN_ACK_BASE + idx as u64);
                self.timers.cancel(TimerTarget::PreGateTimeout(idx));
                self.timers.schedule(
                    TimerTarget::ExecConfirm(idx),
                    now_ms + EXEC_CONFIRM_TIMEOUT_MS,
                );
            }
            LaunchResult::PendingPreGateAbort { detail } => {
                self.unregister_token_only(TOKEN_ACK_BASE + idx as u64);
                self.unregister_token_only(TOKEN_EXEC_BASE + idx as u64);
                self.unregister_token_only(TOKEN_STDOUT_BASE + idx as u64);
                self.unregister_token_only(TOKEN_STDERR_BASE + idx as u64);
                self.timers.cancel(TimerTarget::PreGateTimeout(idx));
                self.log_fwd.log_manager(LogLevel::Error, &detail, true);
                self.timers.schedule(
                    TimerTarget::StopKillReapTimeout(idx),
                    now_ms + STOP_KILL_REAP_GRACE_MS,
                );
            }
            LaunchResult::PreExecFailure { detail } => {
                self.unregister_token_only(TOKEN_ACK_BASE + idx as u64);
                self.unregister_unit_pipe_tokens(idx);
                self.timers.cancel(TimerTarget::PreGateTimeout(idx));
                self.log_fwd.log_manager(LogLevel::Error, &detail, true);
                let policy = self.units[idx].manifest.restart_policy;
                let cap_denied = self.units[idx].quarantine_reason
                    == QuarantineReason::CapabilityVerificationFailed
                    || detail.contains("[SCRIPT_UNSUPPORTED_FOR_VERIFIED_CONFINED]")
                    || detail.contains("[VERIFIED_CONFINEMENT_REQUIRED]");
                if cap_denied {
                    self.units[idx].state = ServiceState::Quarantined;
                    if self.units[idx].quarantine_reason == QuarantineReason::None {
                        self.units[idx].quarantine_reason =
                            QuarantineReason::CapabilityVerificationFailed;
                    }
                    self.handle_permanent_unit_loss(idx, now_ms);
                } else if policy != crate::manifest::RestartPolicy::Never {
                    let exceeded = self.units[idx].manifest.restart_limit == 0
                        || self.units[idx].record_failure_timestamp(now_ms);
                    if exceeded {
                        self.units[idx].state = ServiceState::Quarantined;
                        self.units[idx].quarantine_reason = QuarantineReason::PreExecRestartLimit;
                        self.handle_permanent_unit_loss(idx, now_ms);
                    } else {
                        self.units[idx].consecutive_failures += 1;
                        self.units[idx].restarts += 1;
                        self.units[idx].state = ServiceState::Restarting;
                        let delay = self.units[idx].next_backoff_ms();
                        self.timers
                            .schedule(TimerTarget::RestartBackoff(idx), now_ms + delay);
                    }
                } else {
                    self.units[idx].state = ServiceState::Stopped;
                    self.handle_permanent_unit_loss(idx, now_ms);
                }
            }
            LaunchResult::Quarantined { reason: _, detail } => {
                self.unregister_token_only(TOKEN_ACK_BASE + idx as u64);
                self.unregister_unit_pipe_tokens(idx);
                self.timers.cancel(TimerTarget::PreGateTimeout(idx));
                let lvl = if self.units[idx].manifest.required {
                    LogLevel::Emergency
                } else {
                    LogLevel::Error
                };
                self.log_fwd.log_manager(lvl, &detail, true);
                self.handle_permanent_unit_loss(idx, now_ms);
            }
        }
    }

    fn handle_ack_ready(&mut self, idx: usize, now_ms: u64) {
        if self.units[idx].ack_rd.is_none() {
            return;
        }
        let opts = self.units[idx].pending_launch_options.clone();
        let res = process::complete_pre_gate_after_ack(
            &mut self.units[idx],
            &self.store,
            Some(&self.cgroup_root),
            &opts,
        );
        if res != LaunchResult::PendingPreGateAck {
            self.handle_launch_transition(idx, res, now_ms);
        }
    }

    fn handle_cgroup_events_ready(&mut self, idx: usize, now_ms: u64) {
        if !self.units[idx].awaiting_cgroup_drain || self.units[idx].pid.is_some() {
            return;
        }
        self.try_complete_cgroup_drain(idx, now_ms);
    }

    fn try_complete_cgroup_drain(&mut self, idx: usize, now_ms: u64) {
        let Some(ref cg) = self.units[idx].cgroup else {
            self.units[idx].awaiting_cgroup_drain = false;
            return;
        };
        if let Err(_still_busy) = self
            .cgroup_root
            .verify_and_remove_empty_service_cgroup(cg, self.units[idx].pid)
        {
            return;
        }

        if self.recovery_cgroup[idx].active {
            self.finish_cgroup_recovery(idx);
            return;
        }

        self.unregister_token_only(TOKEN_CGROUP_EVENTS_BASE + idx as u64);
        self.timers.cancel(TimerTarget::CgroupDrainTimeout(idx));
        self.units[idx].cgroup = None;
        self.units[idx].awaiting_cgroup_drain = false;

        let disp = self.units[idx]
            .last_exit
            .unwrap_or(sys::ExitDisposition::Exited(0));
        if self.units[idx].pre_gate_abort_pending {
            self.units[idx].pre_gate_abort_pending = false;
            let pre_errno = if self.units[idx].exec_errno_len == 4 {
                Some(i32::from_ne_bytes(self.units[idx].exec_errno_buf))
            } else {
                None
            };
            self.units[idx].exec_errno_len = 0;
            self.units[idx].exec_errno_buf = [0; 4];
            let (st, msg, _) = process::classify_reaped_exit_with_cgroup(
                &mut self.units[idx],
                &self.store,
                None,
                ReapExitContext {
                    disp,
                    shutting_down: self.shutting_down,
                    stop_requested_by_operator: self.stop_requested[idx],
                    restart_requested_by_operator: self.restart_requested[idx],
                    confirmed_pre_exec_errno: pre_errno,
                    now_ms,
                },
            );
            self.units[idx].clear_cgroup_membership();
            if let Some(m) = msg {
                self.log_fwd.log_manager(LogLevel::Warning, &m, true);
            }
            match st {
                ServiceState::Restarting => {
                    let delay = self.units[idx].next_backoff_ms();
                    self.timers
                        .schedule(TimerTarget::RestartBackoff(idx), now_ms + delay);
                }
                ServiceState::Quarantined | ServiceState::Stopped if !self.shutting_down => {
                    self.handle_permanent_unit_loss(idx, now_ms);
                    if st == ServiceState::Stopped {
                        self.apply_staged_manifest_if_eligible(idx);
                    }
                }
                ServiceState::Stopped if self.shutting_down => {
                    self.apply_staged_manifest_if_eligible(idx);
                }
                _ => {}
            }
            return;
        }

        let (new_state, detail, _) = process::finalize_post_exec_tree_terminated(
            &mut self.units[idx],
            &self.store,
            disp,
            self.shutting_down,
            self.stop_requested[idx],
            self.restart_requested[idx],
            now_ms,
        );
        // Clear all three cgroup membership fields only AFTER `finalize_post_exec_tree_terminated`
        // evaluates `is_verified_confined()` for socket reclaim and `.meta` cleanup.
        self.units[idx].clear_cgroup_membership();
        self.apply_post_exit_transition(idx, new_state, detail, now_ms);
    }

    fn handle_exec_ready(&mut self, idx: usize, now_ms: u64) {
        if self.units[idx].ack_rd.is_some() {
            // Drain any pre-'R' capability/setup errno before `'G'` was ever released!
            self.handle_ack_ready(idx, now_ms);
            if self.units[idx].pre_gate_abort_pending || self.units[idx].ack_rd.is_some() {
                return;
            }
        }
        let had_exec = self.units[idx].exec_rd.is_some();
        let outcome = process::handle_exec_pipe_ready(&mut self.units[idx], &self.store, now_ms);
        if outcome != ExecConfirmOutcome::StillPending && had_exec {
            self.unregister_token_only(TOKEN_EXEC_BASE + idx as u64);
            self.timers.cancel(TimerTarget::ExecConfirm(idx));
        }

        match outcome {
            ExecConfirmOutcome::StillPending => {}
            ExecConfirmOutcome::ConfirmedRunning => {
                if self.units[idx].state == ServiceState::Running {
                    self.timers.schedule(
                        TimerTarget::StartTimeout(idx),
                        now_ms + self.units[idx].manifest.start_timeout_ms,
                    );
                } else if self.units[idx].state == ServiceState::Ready {
                    let id = self.units[idx].manifest.service_id.clone();
                    self.log_fwd.log_manager(
                        LogLevel::Info,
                        &format!("service '{id}' is Ready (READINESS_MODE=none)"),
                        false,
                    );
                    self.arm_health_reset(idx, now_ms);
                }
            }
            ExecConfirmOutcome::ConfirmedPreExecErrno { errno } => {
                self.log_fwd.log_manager(
                    LogLevel::Error,
                    &format!(
                        "'{}' execve failed pre-exec errno={errno} ({})",
                        self.units[idx].manifest.service_id,
                        std::io::Error::from_raw_os_error(errno)
                    ),
                    true,
                );
                // Child already called _exit(127); reap immediately if exited, else wait for SIGCHLD.
                if let Some(pid) = self.units[idx].pid
                    && let Ok(Some((_, disp))) = sys::waitpid_nohang(pid)
                {
                    self.finish_reaped_unit(idx, disp, Some(errno), now_ms);
                } else {
                    // Store errno in exec_errno_buf so SIGCHLD sees it!
                    self.units[idx].exec_errno_buf = errno.to_ne_bytes();
                    self.units[idx].exec_errno_len = 4;
                }
            }
            ExecConfirmOutcome::AmbiguousQuarantine {
                reason,
                detail,
                reaped_exit,
            } => {
                self.log_fwd.log_manager(LogLevel::Error, &detail, true);
                if let Some(disp) = reaped_exit {
                    self.finish_reaped_unit(idx, disp, None, now_ms);
                    self.units[idx].quarantine_reason = reason;
                } else if let Some(pid) = self.units[idx].pid {
                    if let Ok(Some((_, disp))) = sys::waitpid_nohang(pid) {
                        self.finish_reaped_unit(idx, disp, None, now_ms);
                        self.units[idx].quarantine_reason = reason;
                    } else {
                        self.units[idx].quarantine_reason = reason;
                        process::signal_unit_kill_with_cgroup(
                            &mut self.units[idx],
                            Some(&self.cgroup_root),
                        );
                        self.units[idx].state = ServiceState::Stopping;
                        self.timers.schedule(
                            TimerTarget::StopKillReapTimeout(idx),
                            now_ms + STOP_KILL_REAP_GRACE_MS,
                        );
                    }
                } else {
                    self.units[idx].state = ServiceState::Quarantined;
                    self.units[idx].quarantine_reason = reason;
                    self.handle_permanent_unit_loss(idx, now_ms);
                }
            }
            ExecConfirmOutcome::MetaUpgradeFailedStopping { detail } => {
                self.log_fwd.log_manager(LogLevel::Critical, &detail, true);
                self.timers.schedule(
                    TimerTarget::StopTermTimeout(idx),
                    now_ms + self.units[idx].manifest.stop_timeout_ms,
                );
            }
        }
    }

    fn arm_health_reset(&mut self, idx: usize, now_ms: u64) {
        let win_ms = self.units[idx]
            .manifest
            .restart_window_secs
            .saturating_mul(1000);
        self.timers
            .schedule(TimerTarget::HealthWindowReset(idx), now_ms + win_ms);
    }

    fn handle_notify(&mut self, now_ms: u64) {
        let mut buf = [0u8; 256];
        loop {
            match self.notify_rx.recv(&mut buf) {
                Ok(None) => break,
                Ok(Some((state_opt, raw_bytes, creds))) => {
                    let Some(idx) = self.units.iter().position(|u| u.pid == Some(creds.pid)) else {
                        self.log_fwd.log_manager(
                            LogLevel::Warning,
                            &format!(
                                "discarded unauthenticated notify ({}) from untracked pid={} uid={}",
                                String::from_utf8_lossy(&raw_bytes).trim(),
                                creds.pid,
                                creds.uid
                            ),
                            false,
                        );
                        continue;
                    };

                    let Some(state) = state_opt else {
                        self.log_fwd.log_manager(
                            LogLevel::Warning,
                            &format!(
                                "discarded unknown notify payload ({}) from '{}' pid={}",
                                String::from_utf8_lossy(&raw_bytes).trim(),
                                self.units[idx].manifest.service_id,
                                creds.pid
                            ),
                            false,
                        );
                        continue;
                    };

                    if state == NotifyState::Ready
                        && self.units[idx].state == ServiceState::Starting
                    {
                        // Resolve any epoll-batch ordering where notify arrived alongside exec_rd EOF.
                        self.handle_exec_ready(idx, now_ms);
                    }

                    let id = self.units[idx].manifest.service_id.clone();
                    match state {
                        NotifyState::Ready => {
                            if self.units[idx].state == ServiceState::Running {
                                self.units[idx].state = ServiceState::Ready;
                                self.units[idx].ready_since_ms = Some(now_ms);
                                self.units[idx].health_reset_armed = true;
                                self.timers.cancel(TimerTarget::StartTimeout(idx));
                                self.arm_health_reset(idx, now_ms);
                                self.log_fwd.log_manager(
                                    LogLevel::Info,
                                    &format!("service '{id}' signaled READY=1 (pid={})", creds.pid),
                                    false,
                                );
                            }
                        }
                        NotifyState::Stopping => {
                            self.log_fwd.log_manager(
                                LogLevel::Notice,
                                &format!("service '{id}' signaled STOPPING=1 (pid={})", creds.pid),
                                false,
                            );
                        }
                        NotifyState::Watchdog => {}
                    }
                }
                Err(_) => break,
            }
        }
    }

    fn handle_signals(&mut self, now_ms: u64) -> Result<()> {
        while let Some(sig) = self.signalfd.read_signal()? {
            match sig.signo as i32 {
                signals::SIGTERM | signals::SIGINT => {
                    self.log_fwd.log_manager(
                        LogLevel::Notice,
                        &format!(
                            "received signal {} — starting graceful reverse shutdown",
                            sig.signo
                        ),
                        true,
                    );
                    self.begin_shutdown(now_ms);
                }
                signals::SIGCHLD => {
                    self.reap_pending_children(now_ms);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn reap_pending_children(&mut self, now_ms: u64) {
        while let Ok(Some((pid, disp))) = sys::waitpid_nohang(-1) {
            if let Some(idx) = self.units.iter().position(|u| u.pid == Some(pid)) {
                let pre_errno =
                    if self.units[idx].exec_errno_len == 4 && self.units[idx].exec_rd.is_none() {
                        Some(i32::from_ne_bytes(self.units[idx].exec_errno_buf))
                    } else {
                        None
                    };
                self.finish_reaped_unit(idx, disp, pre_errno, now_ms);
            }
        }
    }

    fn finish_reaped_unit(
        &mut self,
        idx: usize,
        disp: sys::ExitDisposition,
        pre_errno: Option<i32>,
        now_ms: u64,
    ) {
        // Drain exec_rd FIRST if still open while Starting (before classifying SIGCHLD).
        let drained_errno = if pre_errno.is_some() {
            pre_errno
        } else if self.units[idx].exec_rd.is_some() {
            match process::read_exec_pipe_nonblocking(&mut self.units[idx]) {
                process::ExecPipeRead::Errno(e) => Some(e),
                _ => None,
            }
        } else {
            None
        };

        if self.recovery_active[idx] {
            let tok = TOKEN_RECOVERY_PIDFD_BASE + idx as u64;
            if let Some(ref pfd) = self.units[idx].pidfd
                && self.registered_fds.remove(&tok)
            {
                let _ = self.epoll.delete(pfd.as_fd());
            }
            self.recovery_active[idx] = false;
            self.timers.cancel(TimerTarget::RecoveryStopTimeout(idx));
            self.timers.cancel(TimerTarget::RecoveryKillTimeout(idx));
        }

        self.unregister_unit_pipe_tokens(idx);
        self.drain_stream_pipe(idx, true, FINAL_DRAIN_CAP_BYTES);
        self.drain_stream_pipe(idx, false, FINAL_DRAIN_CAP_BYTES);
        self.flush_line_buffers(idx);
        self.timers.cancel_all_for_unit(idx);

        let (new_state, detail, needs_drain) = process::classify_reaped_exit_with_cgroup(
            &mut self.units[idx],
            &self.store,
            Some(&self.cgroup_root),
            ReapExitContext {
                disp,
                shutting_down: self.shutting_down,
                stop_requested_by_operator: self.stop_requested[idx],
                restart_requested_by_operator: self.restart_requested[idx],
                confirmed_pre_exec_errno: drained_errno,
                now_ms,
            },
        );

        if needs_drain {
            if let Some(m) = detail {
                self.log_fwd.log_manager(LogLevel::Notice, &m, false);
            }
            self.timers.schedule(
                TimerTarget::CgroupDrainTimeout(idx),
                now_ms + CGROUP_DRAIN_TIMEOUT_MS,
            );
            return;
        }

        self.unregister_token_only(TOKEN_CGROUP_EVENTS_BASE + idx as u64);
        self.apply_post_exit_transition(idx, new_state, detail, now_ms);
    }

    fn apply_post_exit_transition(
        &mut self,
        idx: usize,
        new_state: ServiceState,
        detail: Option<String>,
        now_ms: u64,
    ) {
        if let Some(msg) = detail {
            let lvl = if new_state == ServiceState::Quarantined && self.units[idx].manifest.required
            {
                LogLevel::Emergency
            } else if new_state == ServiceState::Quarantined {
                LogLevel::Critical
            } else {
                LogLevel::Warning
            };
            self.log_fwd
                .log_manager(lvl, &msg, new_state == ServiceState::Quarantined);
        }

        match new_state {
            ServiceState::Restarting => {
                let delay = self.units[idx].next_backoff_ms();
                self.timers
                    .schedule(TimerTarget::RestartBackoff(idx), now_ms + delay);
            }
            ServiceState::Quarantined | ServiceState::Stopped if !self.shutting_down => {
                self.handle_permanent_unit_loss(idx, now_ms);
                if new_state == ServiceState::Stopped {
                    self.apply_staged_manifest_if_eligible(idx);
                }
            }
            ServiceState::Stopped if self.shutting_down => {
                self.apply_staged_manifest_if_eligible(idx);
            }
            _ => {}
        }
    }

    fn drain_stream_pipe(&mut self, idx: usize, is_stdout: bool, max_bytes: usize) {
        let mut total = 0usize;
        let mut hit_eof = false;
        let mut emitted: Vec<String> = Vec::new();
        let mut buf = [0u8; 512];

        {
            let fd_opt = if is_stdout {
                &self.units[idx].stdout_rd
            } else {
                &self.units[idx].stderr_rd
            };
            let Some(fd) = fd_opt else {
                return;
            };
            let raw = fd.as_raw_fd();
            while total < max_bytes {
                match sys::read_nonblocking(raw, &mut buf) {
                    Ok(None) => break,
                    Ok(Some(0)) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(Some(n)) => {
                        total += n;
                        let line_buf = if is_stdout {
                            &mut self.units[idx].stdout_buf
                        } else {
                            &mut self.units[idx].stderr_buf
                        };
                        line_buf.push_bytes(&buf[..n], |line| emitted.push(line.to_string()));
                    }
                    Err(_) => {
                        hit_eof = true;
                        break;
                    }
                }
            }
        }

        if hit_eof {
            let tok = if is_stdout {
                TOKEN_STDOUT_BASE + idx as u64
            } else {
                TOKEN_STDERR_BASE + idx as u64
            };
            self.unregister_token_only(tok);
            let line_buf = if is_stdout {
                &mut self.units[idx].stdout_buf
            } else {
                &mut self.units[idx].stderr_buf
            };
            line_buf.flush(|line| emitted.push(line.to_string()));
            if is_stdout {
                self.units[idx].stdout_rd = None;
            } else {
                self.units[idx].stderr_rd = None;
            }
        }

        let level = if is_stdout {
            LogLevel::Info
        } else {
            LogLevel::Warning
        };
        for line in emitted {
            self.forward_unit_log(idx, level, &line);
        }
    }

    fn flush_line_buffers(&mut self, idx: usize) {
        let mut out_rem = Vec::new();
        let mut err_rem = Vec::new();
        self.units[idx]
            .stdout_buf
            .flush(|line| out_rem.push(line.to_string()));
        self.units[idx]
            .stderr_buf
            .flush(|line| err_rem.push(line.to_string()));
        for line in out_rem {
            self.forward_unit_log(idx, LogLevel::Info, &line);
        }
        for line in err_rem {
            self.forward_unit_log(idx, LogLevel::Warning, &line);
        }
    }

    fn forward_unit_log(&mut self, idx: usize, level: LogLevel, line: &str) {
        let service_id = &self.units[idx].manifest.service_id;
        match self.log_fwd.try_send(level, service_id, line) {
            SendLogOutcome::Sent => {
                if self.units[idx].drop_notice_pending {
                    let dl = self.units[idx].dropped_log_lines;
                    let db = self.units[idx].dropped_log_bytes;
                    let notice = format!(
                        "dropped {dl} stdout/stderr line(s) ({db} bytes) while log socket unavailable/saturated"
                    );
                    if self
                        .log_fwd
                        .try_send(LogLevel::Warning, service_id, &notice)
                        == SendLogOutcome::Sent
                    {
                        self.units[idx].drop_notice_pending = false;
                    }
                }
            }
            SendLogOutcome::DroppedSaturated | SendLogOutcome::DroppedUnavailable => {
                self.units[idx].dropped_log_lines =
                    self.units[idx].dropped_log_lines.saturating_add(1);
                self.units[idx].dropped_log_bytes = self.units[idx]
                    .dropped_log_bytes
                    .saturating_add(line.len() as u64);
                self.units[idx].drop_notice_pending = true;
            }
        }
    }

    fn unregister_token_only(&mut self, tok: u64) {
        if !self.registered_fds.remove(&tok) {
            return;
        }
        let unit_idx_and_fd = if (TOKEN_EXEC_BASE..TOKEN_STDOUT_BASE).contains(&tok) {
            let i = (tok - TOKEN_EXEC_BASE) as usize;
            self.units.get(i).and_then(|u| u.exec_rd.as_ref())
        } else if (TOKEN_STDOUT_BASE..TOKEN_STDERR_BASE).contains(&tok) {
            let i = (tok - TOKEN_STDOUT_BASE) as usize;
            self.units.get(i).and_then(|u| u.stdout_rd.as_ref())
        } else if (TOKEN_STDERR_BASE..TOKEN_RECOVERY_PIDFD_BASE).contains(&tok) {
            let i = (tok - TOKEN_STDERR_BASE) as usize;
            self.units.get(i).and_then(|u| u.stderr_rd.as_ref())
        } else if (TOKEN_UNIT_PIDFD_BASE..TOKEN_ACK_BASE).contains(&tok) {
            let i = (tok - TOKEN_UNIT_PIDFD_BASE) as usize;
            self.units.get(i).and_then(|u| u.pidfd.as_ref())
        } else if (TOKEN_ACK_BASE..TOKEN_CGROUP_EVENTS_BASE).contains(&tok) {
            let i = (tok - TOKEN_ACK_BASE) as usize;
            self.units.get(i).and_then(|u| u.ack_rd.as_ref())
        } else if (TOKEN_CGROUP_EVENTS_BASE..TOKEN_IPC_CLIENT_BASE).contains(&tok) {
            let i = (tok - TOKEN_CGROUP_EVENTS_BASE) as usize;
            self.units
                .get(i)
                .and_then(|u| u.cgroup.as_ref().map(|c| &c.events_fd))
        } else {
            None
        };
        if let Some(fd) = unit_idx_and_fd {
            let _ = self.epoll.delete(fd.as_fd());
        }
    }

    fn unregister_unit_pipe_tokens(&mut self, idx: usize) {
        self.unregister_token_only(TOKEN_ACK_BASE + idx as u64);
        self.unregister_token_only(TOKEN_EXEC_BASE + idx as u64);
        self.unregister_token_only(TOKEN_STDOUT_BASE + idx as u64);
        self.unregister_token_only(TOKEN_STDERR_BASE + idx as u64);
        self.unregister_token_only(TOKEN_UNIT_PIDFD_BASE + idx as u64);
    }

    fn handle_timer(&mut self, now_ms: u64) -> Result<()> {
        let _ = self.timerfd.read_expirations()?;
        let expired = self.timers.take_expired(now_ms);
        self.dispatch_expired_timers(expired, now_ms);
        Ok(())
    }

    fn dispatch_expired_timers(&mut self, expired: Vec<TimerTarget>, now_ms: u64) {
        for target in expired {
            match target {
                TimerTarget::PreGateTimeout(idx) => {
                    if idx < self.units.len() && self.units[idx].ack_rd.is_some() {
                        let skip = self.units[idx].pending_launch_options.skip_sync_reap_probe;
                        let res = process::abort_pre_gate_timeout(
                            &mut self.units[idx],
                            &self.store,
                            Some(&self.cgroup_root),
                            skip,
                        );
                        self.handle_launch_transition(idx, res, now_ms);
                    }
                }
                TimerTarget::ExecConfirm(idx) => {
                    if idx < self.units.len() && self.units[idx].state == ServiceState::Starting {
                        self.units[idx].exec_timeout_triggered = true;
                        self.unregister_token_only(TOKEN_EXEC_BASE + idx as u64);
                        self.units[idx].exec_rd = None;
                        self.log_fwd.log_manager(
                            LogLevel::Error,
                            &format!(
                                "[PROCESS_TREE_UNVERIFIED_PHASE1] '{}' exceeded EXEC_CONFIRM_TIMEOUT; killing",
                                self.units[idx].manifest.service_id
                            ),
                            true,
                        );
                        process::signal_unit_kill_with_cgroup(
                            &mut self.units[idx],
                            Some(&self.cgroup_root),
                        );
                        self.units[idx].state = ServiceState::Stopping;
                        self.timers.schedule(
                            TimerTarget::StopKillReapTimeout(idx),
                            now_ms + STOP_KILL_REAP_GRACE_MS,
                        );
                    }
                }
                TimerTarget::StartTimeout(idx) => {
                    if idx < self.units.len() && self.units[idx].state == ServiceState::Running {
                        self.log_fwd.log_manager(
                            LogLevel::Error,
                            &format!(
                                "'{}' exceeded START_TIMEOUT ({}ms) without READY=1; stopping",
                                self.units[idx].manifest.service_id,
                                self.units[idx].manifest.start_timeout_ms
                            ),
                            true,
                        );
                        self.initiate_unit_stop(idx, now_ms);
                    }
                }
                TimerTarget::StopTermTimeout(idx) => {
                    if idx < self.units.len() && self.units[idx].state == ServiceState::Stopping {
                        self.log_fwd.log_manager(
                            LogLevel::Warning,
                            &format!(
                                "'{}' did not exit within STOP_TIMEOUT; escalating to SIGKILL / cgroup.kill",
                                self.units[idx].manifest.service_id
                            ),
                            true,
                        );
                        process::signal_unit_kill_with_cgroup(
                            &mut self.units[idx],
                            Some(&self.cgroup_root),
                        );
                        self.timers.schedule(
                            TimerTarget::StopKillReapTimeout(idx),
                            now_ms + STOP_KILL_REAP_GRACE_MS,
                        );
                    }
                }
                TimerTarget::StopKillReapTimeout(idx) => {
                    if idx < self.units.len() && self.units[idx].state == ServiceState::Stopping {
                        if self.recovery_active[idx] {
                            let tok = TOKEN_RECOVERY_PIDFD_BASE + idx as u64;
                            if let Some(ref pfd) = self.units[idx].pidfd
                                && self.registered_fds.remove(&tok)
                            {
                                let _ = self.epoll.delete(pfd.as_fd());
                            }
                            self.recovery_active[idx] = false;
                            self.timers.cancel(TimerTarget::RecoveryStopTimeout(idx));
                            self.timers.cancel(TimerTarget::RecoveryKillTimeout(idx));
                        }

                        self.unregister_unit_pipe_tokens(idx);
                        self.unregister_token_only(TOKEN_CGROUP_EVENTS_BASE + idx as u64);
                        self.timers.cancel(TimerTarget::CgroupDrainTimeout(idx));
                        let timed_out_pre_gate = self.units[idx].pre_gate_abort_pending;
                        self.units[idx].clear_process_handles();
                        self.units[idx].awaiting_cgroup_drain = false;
                        if self.shutting_down
                            && !timed_out_pre_gate
                            && !self.units[idx].is_verified_confined()
                        {
                            self.units[idx].state = ServiceState::Stopped;
                        } else {
                            // Never delete `.meta` or unlink sockets if child reap was never confirmed!
                            self.units[idx].state = ServiceState::Quarantined;
                            self.units[idx].quarantine_reason =
                                QuarantineReason::ProcessTreeUnverifiedPhase1;
                            self.handle_permanent_unit_loss(idx, now_ms);
                        }
                        self.log_fwd.log_manager(
                            LogLevel::Error,
                            &format!(
                                "'{}' timed out waiting reap after SIGKILL; proceeding safely",
                                self.units[idx].manifest.service_id
                            ),
                            true,
                        );
                    }
                }
                TimerTarget::CgroupDrainTimeout(idx) => {
                    if idx < self.units.len() && self.units[idx].awaiting_cgroup_drain {
                        if let Some(ref cg) = self.units[idx].cgroup {
                            let _ = cg.send_cgroup_kill(&self.cgroup_root.config.faults);
                        }
                        self.try_complete_cgroup_drain(idx, now_ms);
                        if self.units[idx].awaiting_cgroup_drain {
                            self.unregister_token_only(TOKEN_CGROUP_EVENTS_BASE + idx as u64);
                            self.units[idx].awaiting_cgroup_drain = false;
                            self.recovery_cgroup[idx] = RecoveryCgroupPlan::default();
                            // Fail closed: the cgroup failed empty-drain verification, so processes may still
                            // reside inside it. Deliberately retain `cgroup`, `cgroup_rel_path`, `contained`,
                            // `.meta`, and any `MANAGED_SOCKET` until `RpcOp::Reset` confirms safe removal!
                            self.units[idx].state = if self.shutting_down {
                                ServiceState::Stopped
                            } else {
                                ServiceState::Quarantined
                            };
                            self.units[idx].quarantine_reason = QuarantineReason::CgroupNotEmpty;
                            self.log_fwd.log_manager(
                                LogLevel::Critical,
                                &format!(
                                    "[CGROUP_NOT_EMPTY_DSTATE_OR_STUCK] '{}' cgroup failed to drain to populated 0 + rmdir within {}ms; retaining .meta and MANAGED_SOCKET",
                                    self.units[idx].manifest.service_id,
                                    CGROUP_DRAIN_TIMEOUT_MS
                                ),
                                true,
                            );
                            if !self.shutting_down {
                                self.handle_permanent_unit_loss(idx, now_ms);
                            }
                        }
                    }
                }
                TimerTarget::RestartBackoff(idx) => {
                    if idx < self.units.len()
                        && !self.units[idx].pending_retirement
                        && self.units[idx].state == ServiceState::Restarting
                        && !self.shutting_down
                    {
                        self.units[idx].state = ServiceState::Inactive;
                        self.apply_staged_manifest_if_eligible(idx);
                        if !self.units[idx].pending_retirement {
                            self.units[idx].state = ServiceState::Queued;
                        }
                    }
                }
                TimerTarget::HealthWindowReset(idx) => {
                    if idx < self.units.len() && self.units[idx].state == ServiceState::Ready {
                        self.units[idx].consecutive_failures = 0;
                        self.units[idx].failure_ring_ms.clear();
                        self.units[idx].health_reset_armed = false;
                    }
                }
                TimerTarget::RecoveryStopTimeout(idx) => {
                    if idx < self.units.len() && self.recovery_active[idx] {
                        let pid = self.units[idx].pid.unwrap_or(0);
                        let expected_st = self.units[idx].starttime.unwrap_or(0);
                        if matches!(read_proc_starttime(pid), Ok(st) if st == expected_st) {
                            process::signal_unit_kill(&mut self.units[idx]);
                            self.timers.schedule(
                                TimerTarget::RecoveryKillTimeout(idx),
                                now_ms + STOP_KILL_REAP_GRACE_MS,
                            );
                        } else {
                            self.handle_recovery_pidfd_ready(idx);
                        }
                    }
                }
                TimerTarget::RecoveryKillTimeout(idx) => {
                    if idx < self.units.len() && self.recovery_active[idx] {
                        self.log_fwd.log_manager(
                            LogLevel::Error,
                            &format!(
                                "recovered survivor for '{}' did not exit after SIGKILL -> Quarantined",
                                self.units[idx].manifest.service_id
                            ),
                            true,
                        );
                        self.handle_recovery_pidfd_ready(idx);
                    }
                }
                TimerTarget::ShutdownWallTimeout => {
                    if self.shutting_down {
                        self.log_fwd.log_manager(
                            LogLevel::Warning,
                            "shutdown wall timeout reached; forcing clean manager exit",
                            true,
                        );
                        for u in &mut self.units {
                            if u.state.is_active_process_state() {
                                process::signal_unit_kill_with_cgroup(u, Some(&self.cgroup_root));
                                u.state = ServiceState::Stopped;
                            }
                        }
                        self.shutdown_complete = true;
                    }
                }
                TimerTarget::IpcIdleCheck => {
                    let dropped = self.ipc_srv.take_idle_clients(now_ms);
                    for client in dropped {
                        self.remove_client_epoll_only(client.id, client.stream.as_fd().as_raw_fd());
                    }
                    if !self.shutting_down {
                        self.timers
                            .schedule(TimerTarget::IpcIdleCheck, now_ms + IPC_IDLE_SWEEP_MS);
                    }
                }
            }
        }
    }

    fn initiate_unit_stop(&mut self, idx: usize, now_ms: u64) {
        self.timers.cancel(TimerTarget::PreGateTimeout(idx));
        self.timers.cancel(TimerTarget::ExecConfirm(idx));
        self.timers.cancel(TimerTarget::StartTimeout(idx));
        self.timers.cancel(TimerTarget::RestartBackoff(idx));
        self.timers.cancel(TimerTarget::HealthWindowReset(idx));

        match self.units[idx].state {
            ServiceState::Inactive | ServiceState::Stopped | ServiceState::Quarantined => {}
            ServiceState::Queued | ServiceState::Restarting | ServiceState::Failed => {
                if self.units[idx].execution_may_have_occurred {
                    self.units[idx].state = ServiceState::Quarantined;
                } else {
                    self.units[idx].state = ServiceState::Stopped;
                    self.apply_staged_manifest_if_eligible(idx);
                }
            }
            ServiceState::Starting | ServiceState::Running | ServiceState::Ready => {
                if self.units[idx].ack_rd.is_some() {
                    // Stopping BEFORE `'G'` was ever sent: kill child pre-exec without `'G'`!
                    let pid = self.units[idx].pid.unwrap_or(0);
                    let pidfd = self.units[idx].pidfd.take();
                    let gate_wr = self.units[idx].gate_wr.take();
                    drop(gate_wr);
                    if let Some(ref cg) = self.units[idx].cgroup {
                        let _ = cg.send_cgroup_kill(&self.cgroup_root.config.faults);
                    }
                    if let Some(ref pfd) = pidfd {
                        let _ = sys::pidfd_send_signal(pfd, sys::SIGKILL);
                    } else if pid > 0 {
                        let _ = sys::kill_raw(pid, sys::SIGKILL);
                    }
                    self.unregister_token_only(TOKEN_ACK_BASE + idx as u64);
                    self.unregister_token_only(TOKEN_EXEC_BASE + idx as u64);
                    self.units[idx].ack_rd = None;
                    self.units[idx].exec_rd = None;
                    self.units[idx].pidfd = pidfd;
                    self.units[idx].pre_gate_abort_pending = true;
                    self.units[idx].stop_sigkill_sent = true;
                    self.units[idx].state = ServiceState::Stopping;
                    self.timers.schedule(
                        TimerTarget::StopKillReapTimeout(idx),
                        now_ms + STOP_KILL_REAP_GRACE_MS,
                    );
                    return;
                }
                if self.units[idx].state == ServiceState::Starting {
                    self.unregister_token_only(TOKEN_EXEC_BASE + idx as u64);
                    self.units[idx].exec_rd = None;
                }
                process::signal_unit_term(&self.units[idx]);
                self.units[idx].state = ServiceState::Stopping;
                self.timers.schedule(
                    TimerTarget::StopTermTimeout(idx),
                    now_ms + self.units[idx].manifest.stop_timeout_ms,
                );
            }
            ServiceState::Stopping => {}
        }
    }

    fn hard_dependents_from_launch_manifests(&self, provider_id: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .units
            .iter()
            .filter(|u| {
                !u.pending_retirement && u.manifest.depends_on.iter().any(|d| d == provider_id)
            })
            .map(|u| u.manifest.service_id.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    fn handle_permanent_unit_loss(&mut self, root_idx: usize, now_ms: u64) {
        let root_id = self.units[root_idx].manifest.service_id.clone();
        if self.units[root_idx].manifest.required {
            self.log_fwd.log_manager(
                LogLevel::Emergency,
                &format!(
                    "REQUIRED unit '{}' entered {}",
                    root_id,
                    self.units[root_idx].state.as_str()
                ),
                true,
            );
        }

        // Compute transitive hard dependents strictly from active/queued slots' launch-time manifests.
        let mut affected: HashSet<String> = HashSet::new();
        let mut stack = self.hard_dependents_from_launch_manifests(&root_id);
        while let Some(dep_id) = stack.pop() {
            if affected.insert(dep_id.clone()) {
                stack.extend(self.hard_dependents_from_launch_manifests(&dep_id));
            }
        }

        // Stop consumers before their providers using launch-time dependencies.
        let mut remaining: Vec<String> = affected.into_iter().collect();
        remaining.sort();
        while !remaining.is_empty() {
            let mut leaf_positions = Vec::new();
            for (pos, id) in remaining.iter().enumerate() {
                let has_affected_child = self
                    .hard_dependents_from_launch_manifests(id)
                    .iter()
                    .any(|child| remaining.iter().any(|r| r == child));
                if !has_affected_child {
                    leaf_positions.push(pos);
                }
            }
            if leaf_positions.is_empty() {
                // Break any hypothetical anomaly deterministically.
                leaf_positions.push(0);
            }
            for &pos in leaf_positions.iter().rev() {
                let id = remaining.remove(pos);
                if let Some(&d_idx) = self.unit_index.get(&id)
                    && !self.units[d_idx].pending_retirement
                {
                    if self.units[d_idx].state == ServiceState::Queued {
                        self.units[d_idx].state = ServiceState::Inactive;
                    } else if self.units[d_idx].state.is_active_process_state()
                        || self.units[d_idx].state == ServiceState::Restarting
                    {
                        self.initiate_unit_stop(d_idx, now_ms);
                    }
                }
            }
        }
    }

    pub fn begin_shutdown(&mut self, now_ms: u64) {
        if self.shutting_down {
            return;
        }
        self.shutting_down = true;
        self.timers.schedule(
            TimerTarget::ShutdownWallTimeout,
            now_ms + self.config.shutdown_wall_timeout_ms,
        );
        self.advance_shutdown_tiers(now_ms);
    }

    fn advance_shutdown_tiers(&mut self, now_ms: u64) {
        for idx in 0..self.units.len() {
            if matches!(
                self.units[idx].state,
                ServiceState::Queued | ServiceState::Restarting | ServiceState::Failed
            ) {
                self.timers.cancel_all_for_unit(idx);
                self.units[idx].state = ServiceState::Stopped;
            }
        }

        let shutdown_ids = self.dag.shutdown_order().to_vec();
        for id in &shutdown_ids {
            if let Some(&idx) = self.unit_index.get(id) {
                self.maybe_initiate_shutdown_unit(idx, now_ms);
            }
        }
        // Also stop active units preserved across reload whose manifest became invalid/removed.
        for idx in 0..self.units.len() {
            if !shutdown_ids
                .iter()
                .any(|s| s == &self.units[idx].manifest.service_id)
            {
                self.maybe_initiate_shutdown_unit(idx, now_ms);
            }
        }

        if self
            .units
            .iter()
            .all(|u| !u.state.is_active_process_state())
        {
            self.shutdown_complete = true;
        }
    }

    fn maybe_initiate_shutdown_unit(&mut self, idx: usize, now_ms: u64) {
        if !matches!(
            self.units[idx].state,
            ServiceState::Starting | ServiceState::Running | ServiceState::Ready
        ) {
            return;
        }
        let id = &self.units[idx].manifest.service_id;
        if self.has_active_dependent(id) {
            return;
        }
        // Keep `down-logd` alive until every non-logd unit has stopped!
        if id == "down-logd"
            && self
                .units
                .iter()
                .enumerate()
                .any(|(j, u)| j != idx && u.state.is_active_process_state())
        {
            return;
        }
        self.initiate_unit_stop(idx, now_ms);
    }

    fn has_active_dependent(&self, provider_id: &str) -> bool {
        self.units.iter().any(|u| {
            !u.pending_retirement
                && matches!(
                    u.state,
                    ServiceState::Starting | ServiceState::Running | ServiceState::Ready
                )
                && (u.manifest.depends_on.iter().any(|d| d == provider_id)
                    || u.manifest.wants.iter().any(|w| w == provider_id))
        })
    }

    fn handle_ipc_accept(&mut self, now_ms: u64) {
        let added = self.ipc_srv.accept_pending(now_ms);
        for id in added {
            let tok = TOKEN_IPC_CLIENT_BASE + id;
            let raw_fd = if let Some(fd) = self.ipc_srv.client_fd(id) {
                let raw = fd.as_raw_fd();
                if (EpollSync {
                    epoll: &self.epoll,
                    registered_fds: &mut self.registered_fds,
                    fail_tokens: &self.fail_epoll_tokens,
                    log_fwd: &self.log_fwd,
                }
                .register(fd, tok, EventMask::IN, false, false, "ipc-client"))
                {
                    Some(raw)
                } else {
                    None
                }
            } else {
                continue;
            };
            if let Some(raw) = raw_fd {
                self.client_fds.insert(id, raw);
            } else {
                self.ipc_srv.remove_client(id);
            }
        }
    }

    fn remove_client_epoll_only(&mut self, client_id: u64, raw_fd: i32) {
        let tok = TOKEN_IPC_CLIENT_BASE + client_id;
        self.registered_fds.remove(&tok);
        self.client_fds.remove(&client_id);
        // SAFETY: `raw_fd` is still open before caller drops `IpcClient`.
        let borrowed = unsafe { BorrowedFd::borrow_raw(raw_fd) };
        let _ = self.epoll.delete(borrowed);
    }

    fn drop_ipc_client(&mut self, client_id: u64) {
        if let Some(client) = self.ipc_srv.remove_client(client_id) {
            let tok = TOKEN_IPC_CLIENT_BASE + client_id;
            self.registered_fds.remove(&tok);
            self.client_fds.remove(&client_id);
            let _ = self.epoll.delete(client.stream.as_fd());
        }
    }

    fn handle_ipc_client_event(&mut self, client_id: u64, mask: EventMask, now_ms: u64) {
        if mask.contains(EventMask::ERR) && !mask.contains(EventMask::IN) {
            self.drop_ipc_client(client_id);
            return;
        }
        loop {
            match self.ipc_srv.read_client_request(client_id, now_ms) {
                ClientRead::Pending => break,
                ClientRead::ClosedOrInvalid => {
                    self.drop_ipc_client(client_id);
                    break;
                }
                ClientRead::Frame(frame) => {
                    if !self.ipc_srv.check_authorized(client_id, frame.op) {
                        if !self.ipc_srv.send_client_response(
                            client_id,
                            frame.op,
                            FLAG_ERROR,
                            "OK=0\nERROR=unauthorized_uid\n",
                        ) {
                            self.drop_ipc_client(client_id);
                            break;
                        }
                        continue;
                    }
                    let (flags, body, trigger_shutdown) =
                        self.execute_rpc(frame.op, &frame.payload, now_ms);
                    let sent = self
                        .ipc_srv
                        .send_client_response(client_id, frame.op, flags, &body);
                    if !sent {
                        self.drop_ipc_client(client_id);
                        if trigger_shutdown {
                            self.begin_shutdown(now_ms);
                        }
                        break;
                    }
                    if trigger_shutdown {
                        self.begin_shutdown(now_ms);
                        break;
                    }
                }
            }
        }
    }

    fn execute_rpc(&mut self, op: RpcOp, payload: &str, now_ms: u64) -> (u16, String, bool) {
        let kv = KeyValueConfig::parse_str_with_options(
            payload,
            ConfigOptions {
                allow_duplicates: false,
                max_bytes: MAX_PAYLOAD_BYTES,
            },
        );
        let Ok(kv) = kv else {
            return (
                FLAG_ERROR,
                "OK=0\nERROR=invalid_payload\n".to_string(),
                false,
            );
        };

        match op {
            RpcOp::Ping => {
                let up = now_ms.saturating_sub(self.started_monotonic_ms);
                let pid = self.store.mgr_pid;
                (
                    0,
                    format!("OK=1\nMANAGER_PID={pid}\nUPTIME_MS={up}\n"),
                    false,
                )
            }
            RpcOp::List => {
                let mut out = String::from("OK=1\n");
                let mut flags = 0u16;
                for u in self.units.iter().filter(|u| !u.pending_retirement) {
                    let line = format!(
                        "UNIT={} STATE={} PID={} RESTARTS={}\n",
                        u.manifest.service_id,
                        u.state.as_str(),
                        u.pid.unwrap_or(0),
                        u.restarts
                    );
                    if out.len() + line.len() > MAX_PAYLOAD_BYTES {
                        flags |= FLAG_TRUNCATED;
                        break;
                    }
                    out.push_str(&line);
                }
                if flags == 0 {
                    for rej in &self.rejected_units {
                        let line =
                            format!("UNIT={} STATE=Rejected PID=0 RESTARTS=0\n", rej.unit_id);
                        if out.len() + line.len() > MAX_PAYLOAD_BYTES {
                            flags |= FLAG_TRUNCATED;
                            break;
                        }
                        out.push_str(&line);
                    }
                }
                (flags, out, false)
            }
            RpcOp::Status => {
                let Some(id) = kv.get("SERVICE") else {
                    return (FLAG_ERROR, "OK=0\nERROR=missing_service\n".into(), false);
                };
                if let Some(&idx) = self.unit_index.get(id)
                    && !self.units[idx].pending_retirement
                {
                    let u = &self.units[idx];
                    let exit_s = u
                        .last_exit
                        .map(|e| e.format_short())
                        .unwrap_or_else(|| "none".to_string());
                    let body = format!(
                        "OK=1\nSERVICE={}\nSTATE={}\nPID={}\nPGID={}\nRESTARTS={}\nEXIT={exit_s}\nREQUIRED={}\nQUARANTINE_REASON={}\nDROPPED_LOG_LINES={}\nDROPPED_LOG_BYTES={}\n",
                        u.manifest.service_id,
                        u.state.as_str(),
                        u.pid.unwrap_or(0),
                        u.pgid.unwrap_or(0),
                        u.restarts,
                        u.manifest.required,
                        u.quarantine_reason.code(),
                        u.dropped_log_lines,
                        u.dropped_log_bytes
                    );
                    return (0, body, false);
                }
                if let Some(rej) = self.rejected_units.iter().find(|r| r.unit_id == id) {
                    return (
                        0,
                        format!(
                            "OK=1\nSERVICE={}\nSTATE=Rejected\nPID=0\nPGID=0\nRESTARTS=0\nEXIT=none\nREQUIRED=false\nERROR={:?}\n",
                            rej.unit_id, rej.issue
                        ),
                        false,
                    );
                }
                (FLAG_ERROR, "OK=0\nERROR=unknown_service\n".into(), false)
            }
            RpcOp::Start => {
                if self.shutting_down {
                    return (FLAG_ERROR, "OK=0\nERROR=shutting_down\n".into(), false);
                }
                let Some(id) = kv.get("SERVICE") else {
                    return (FLAG_ERROR, "OK=0\nERROR=missing_service\n".into(), false);
                };
                if self.rejected_units.iter().any(|r| r.unit_id == id) {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=rejected_manifest_or_dag\n".into(),
                        false,
                    );
                }
                let Some(&idx) = self.unit_index.get(id) else {
                    return (FLAG_ERROR, "OK=0\nERROR=unknown_service\n".into(), false);
                };
                if self.units[idx].pending_retirement {
                    return (
                        FLAG_ERROR,
                        if self.rejected_units.iter().any(|r| r.unit_id == id) {
                            "OK=0\nERROR=rejected_manifest_or_dag\n"
                        } else {
                            "OK=0\nERROR=unknown_service\n"
                        }
                        .into(),
                        false,
                    );
                }
                match self.units[idx].state {
                    ServiceState::Inactive | ServiceState::Stopped => {
                        if self.units[idx].execution_may_have_occurred
                            || self.units[idx].meta_retained
                        {
                            return (
                                FLAG_ERROR,
                                "OK=0\nERROR=retained_meta_requires_reset\n".into(),
                                false,
                            );
                        }
                        self.apply_staged_manifest_if_eligible(idx);
                        if self.units[idx].pending_retirement {
                            return (
                                FLAG_ERROR,
                                if self.rejected_units.iter().any(|r| r.unit_id == id) {
                                    "OK=0\nERROR=rejected_manifest_or_dag\n"
                                } else {
                                    "OK=0\nERROR=unknown_service\n"
                                }
                                .into(),
                                false,
                            );
                        }
                        if self
                            .conflicting_active_socket_owner(
                                Some(idx),
                                id,
                                &self.units[idx].manifest.managed_sockets,
                            )
                            .is_some()
                            || self
                                .store
                                .check_managed_sockets_absent(&self.units[idx].manifest)
                                .is_some()
                            || self.store.meta_status(id) != MetaStatus::Absent
                        {
                            self.units[idx].state = ServiceState::Quarantined;
                            self.units[idx].quarantine_reason =
                                QuarantineReason::UnownedManagedSocket;
                            return (
                                FLAG_ERROR,
                                "OK=0\nERROR=unowned_socket_or_meta_quarantined\n".into(),
                                false,
                            );
                        }
                        self.units[idx].state = ServiceState::Queued;
                        self.advance_queues(now_ms);
                        (
                            0,
                            format!(
                                "OK=1\nSERVICE={id}\nSTATE={}\n",
                                self.units[idx].state.as_str()
                            ),
                            false,
                        )
                    }
                    ServiceState::Quarantined => (
                        FLAG_ERROR,
                        "OK=0\nERROR=quarantined_reset_required\n".into(),
                        false,
                    ),
                    _ => (FLAG_ERROR, "OK=0\nERROR=already_active\n".into(), false),
                }
            }
            RpcOp::Stop | RpcOp::Restart => {
                if self.shutting_down {
                    return (FLAG_ERROR, "OK=0\nERROR=shutting_down\n".into(), false);
                }
                let Some(id) = kv.get("SERVICE") else {
                    return (FLAG_ERROR, "OK=0\nERROR=missing_service\n".into(), false);
                };
                let Some(&idx) = self.unit_index.get(id) else {
                    return (FLAG_ERROR, "OK=0\nERROR=unknown_service\n".into(), false);
                };
                if op == RpcOp::Restart && self.units[idx].state == ServiceState::Quarantined {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=quarantined_reset_required\n".into(),
                        false,
                    );
                }
                if op == RpcOp::Restart
                    && matches!(
                        self.units[idx].state,
                        ServiceState::Inactive | ServiceState::Stopped
                    )
                    && !self.units[idx].execution_may_have_occurred
                    && !self.units[idx].meta_retained
                {
                    self.apply_staged_manifest_if_eligible(idx);
                    if self.units[idx].pending_retirement {
                        return (
                            FLAG_ERROR,
                            if self.rejected_units.iter().any(|r| r.unit_id == id) {
                                "OK=0\nERROR=rejected_manifest_or_dag\n"
                            } else {
                                "OK=0\nERROR=unknown_service\n"
                            }
                            .into(),
                            false,
                        );
                    }
                    if self
                        .conflicting_active_socket_owner(
                            Some(idx),
                            id,
                            &self.units[idx].manifest.managed_sockets,
                        )
                        .is_some()
                        || self
                            .store
                            .check_managed_sockets_absent(&self.units[idx].manifest)
                            .is_some()
                    {
                        self.units[idx].state = ServiceState::Quarantined;
                        self.units[idx].quarantine_reason = QuarantineReason::UnownedManagedSocket;
                        return (
                            FLAG_ERROR,
                            "OK=0\nERROR=managed_socket_present\n".into(),
                            false,
                        );
                    }
                    self.units[idx].state = ServiceState::Queued;
                    self.advance_queues(now_ms);
                    return (
                        0,
                        format!(
                            "OK=1\nSERVICE={id}\nSTATE={}\n",
                            self.units[idx].state.as_str()
                        ),
                        false,
                    );
                }

                // Stop hard dependents first (using active launch-time manifests), then this service cleanly.
                self.stop_requested[idx] = op == RpcOp::Stop;
                self.restart_requested[idx] = op == RpcOp::Restart;
                let deps = self.hard_dependents_from_launch_manifests(id);
                if !deps.is_empty() {
                    self.handle_permanent_unit_loss(idx, now_ms);
                }
                self.initiate_unit_stop(idx, now_ms);
                // Note: if op == RpcOp::Restart on a VerifiedConfined service, stop cleanly first;
                // once TreeTerminatedVerified + VerifiedConfined finishes in finalize_post_exec_tree_terminated,
                // restart policy re-queues or caller may wait/START cleanly. Wait: when Restart is issued
                // on a VerifiedConfined service with RestartPolicy::Never, auto-requeue only after clean drain!
                // Wait: preserving strict safe Restart behavior — Stop & quarantine on CooperativeRoot/UnverifiedNonRoot,
                // and for VerifiedConfined with `stop_requested = false` (`op == RpcOp::Restart`), non-zero/always policy re-queues!
                (
                    0,
                    format!(
                        "OK=1\nSERVICE={id}\nSTATE={}\n",
                        self.units[idx].state.as_str()
                    ),
                    false,
                )
            }
            RpcOp::Reset => {
                let Some(id) = kv.get("SERVICE") else {
                    return (FLAG_ERROR, "OK=0\nERROR=missing_service\n".into(), false);
                };
                if validate_service_id(id).is_err() {
                    return (FLAG_ERROR, "OK=0\nERROR=invalid_service_id\n".into(), false);
                }
                let Some(&idx) = self.unit_index.get(id) else {
                    return (FLAG_ERROR, "OK=0\nERROR=unknown_service\n".into(), false);
                };
                if !matches!(
                    self.units[idx].state,
                    ServiceState::Quarantined | ServiceState::Failed
                ) {
                    return (FLAG_ERROR, "OK=0\nERROR=invalid_state\n".into(), false);
                }
                if self.recovery_active[idx]
                    || self.units[idx].awaiting_cgroup_drain
                    || self.units[idx].pid.is_some()
                {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=recovery_in_progress\n".into(),
                        false,
                    );
                }
                let disk_cg = match self.cgroup_root.open_existing_service_cgroup(id) {
                    Ok(opt) => opt,
                    Err(err) => {
                        self.log_fwd.log_manager(
                            LogLevel::Error,
                            &format!(
                                "[CGROUP_OPEN_FAILED] cannot inspect cgroup for '{id}' during RESET: {err}"
                            ),
                            true,
                        );
                        return (FLAG_ERROR, "OK=0\nERROR=cgroup_open_failed\n".into(), false);
                    }
                };
                if let Some(ref cg) = disk_cg {
                    if cg
                        .is_populated(&self.cgroup_root.config.faults)
                        .unwrap_or(true)
                        || cg.read_procs_pids().map(|p| !p.is_empty()).unwrap_or(true)
                    {
                        return (
                            FLAG_ERROR,
                            "OK=0\nERROR=cgroup_still_populated\n".into(),
                            false,
                        );
                    }
                } else if let Some(ref mem_cg) = self.units[idx].cgroup
                    && (mem_cg
                        .is_populated(&self.cgroup_root.config.faults)
                        .unwrap_or(false)
                        || mem_cg.read_procs_pids().is_ok_and(|p| !p.is_empty()))
                {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=cgroup_still_populated\n".into(),
                        false,
                    );
                }
                if self
                    .store
                    .check_managed_sockets_absent(&self.units[idx].manifest)
                    .is_some()
                {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=managed_socket_present\n".into(),
                        false,
                    );
                }
                let meta_stat = self.store.meta_status(id);
                if matches!(meta_stat, MetaStatus::Corrupt(_)) {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=corrupt_state_meta_present\n".into(),
                        false,
                    );
                }
                if let MetaStatus::Valid(ref r) = meta_stat
                    && (matches!(
                        r.audit_security_recovery(),
                        crate::state::SecurityMetaAudit::CorruptContradiction(_)
                    ) || r
                        .audit_against_manifest(&self.units[idx].manifest)
                        .is_some())
                {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=corrupt_security_metadata\n".into(),
                        false,
                    );
                }
                let needs_ack = self.units[idx]
                    .quarantine_reason
                    .requires_unverified_tree_ack()
                    || (self.units[idx].execution_may_have_occurred
                        && !self.units[idx].is_verified_confined())
                    || (self.units[idx].cgroup.is_some() && disk_cg.is_none())
                    || matches!(meta_stat, MetaStatus::Valid(ref r) if r.phase != MetaPhase::Launching);
                let ack_given = kv.get("ACK_UNVERIFIED_TREE") == Some("1");
                if needs_ack && !ack_given {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=ack_unverified_tree_required\n".into(),
                        false,
                    );
                }
                if let Some(ref cg) = disk_cg {
                    if let Err(err) = self
                        .cgroup_root
                        .verify_and_remove_empty_service_cgroup(cg, self.units[idx].pid)
                    {
                        self.log_fwd.log_manager(
                            LogLevel::Error,
                            &format!(
                                "[CGROUP_REMOVE_FAILED] cannot remove cgroup for '{id}' during RESET: {err}"
                            ),
                            true,
                        );
                        let msg = if err.contains("[CGROUP_NOT_EMPTY]") {
                            "OK=0\nERROR=cgroup_still_populated\n"
                        } else {
                            "OK=0\nERROR=cgroup_remove_failed\n"
                        };
                        return (FLAG_ERROR, msg.into(), false);
                    }
                    // Directory is now verified empty and removed on disk; never keep a stale
                    // handle/path in memory even if the subsequent `.meta` unlink fails.
                    self.units[idx].clear_cgroup_membership();
                } else if self.units[idx].cgroup.is_some()
                    && !self.cgroup_root.is_active()
                    && self.cgroup_root.config.faults.simulate_rmdir_ebusy
                {
                    return (
                        FLAG_ERROR,
                        "OK=0\nERROR=cgroup_remove_failed\n".into(),
                        false,
                    );
                }

                if needs_ack && ack_given {
                    self.log_fwd.log_manager(
                        LogLevel::Warning,
                        &format!(
                            "[OPERATOR_ACK_UNVERIFIED_TREE] clearing quarantine for '{id}' via manual override (process tree termination unproven)"
                        ),
                        true,
                    );
                }
                if let Err(err) = self.store.remove_meta_if_present(id) {
                    return (
                        FLAG_ERROR,
                        format!("OK=0\nERROR=meta_unlink_failed:{err}\n"),
                        false,
                    );
                }
                let u = &mut self.units[idx];
                u.clear_cgroup_and_security_state();
                u.meta_retained = false;
                u.execution_may_have_occurred = false;
                u.exec_timeout_triggered = false;
                u.stop_sigkill_sent = false;
                u.quarantine_reason = QuarantineReason::None;
                u.consecutive_failures = 0;
                u.failure_ring_ms.clear();
                u.state = ServiceState::Inactive;
                self.apply_staged_manifest_if_eligible(idx);
                (
                    0,
                    format!(
                        "OK=1\nSERVICE={id}\nSTATE={}\n",
                        self.units[idx].state.as_str()
                    ),
                    false,
                )
            }
            RpcOp::Shutdown => (0, "OK=1\nSHUTDOWN=starting\n".into(), true),
            RpcOp::Reload => {
                if self.shutting_down {
                    (FLAG_ERROR, "OK=0\nERROR=shutting_down\n".into(), false)
                } else {
                    match self.reload_manifests() {
                        Ok(count) => (0, format!("OK=1\nLOADED_UNITS={count}\n"), false),
                        Err(err) => (FLAG_ERROR, format!("OK=0\nERROR={err}\n"), false),
                    }
                }
            }
        }
    }

    fn reload_manifests(&mut self) -> Result<usize> {
        let report = discover_services(&self.config.services_dir, &self.config.manifest_policy)?;
        let new_dag = DependencyGraph::build(&report.valid, &report.invalid)?;

        // Never drop or mutate active/restarting/quarantined/meta-retained units' launch manifests.
        // Instead, preserve immutable launch manifests and defer changes via `staged_manifest`.
        let manifest_by_id: HashMap<String, ServiceManifest> = report
            .valid
            .into_iter()
            .map(|m| (m.service_id.clone(), m))
            .collect();

        let rejected_by_id: HashMap<String, NodeIssue> = new_dag
            .rejected()
            .iter()
            .map(|r| (r.unit_id.clone(), r.issue.clone()))
            .collect();

        // Capture sockets currently owned by non-clean units (active processes, recovering units,
        // restarting backoff slots, or quarantined/retained metadata) BEFORE re-indexing.
        let mut active_socket_owners: HashMap<String, String> = HashMap::new();
        for (i, u) in self.units.iter().enumerate() {
            if u.pending_retirement || self.is_slot_clean_for_manifest_swap(i) {
                continue;
            }
            for s in u.manifest.managed_socket_filenames() {
                active_socket_owners
                    .entry(s.to_string())
                    .or_insert_with(|| u.manifest.service_id.clone());
            }
            for raw in &self.recovery_cgroup[i].recorded_managed_sockets {
                if let Some(s) = raw.strip_prefix("/run/down/") {
                    active_socket_owners
                        .entry(s.to_string())
                        .or_insert_with(|| u.manifest.service_id.clone());
                }
            }
        }

        let slot_clean: Vec<bool> = (0..self.units.len())
            .map(|i| self.is_slot_clean_for_manifest_swap(i))
            .collect();

        // Capture previously registered unit raw FDs and unit IDs BEFORE re-indexing so we preserve
        // exact epoll registrations (never faking registered_fds on failure) and exact absolute
        // monotonic timer deadlines across reloads.
        let prev_reg_fds = self.collect_registered_unit_raw_fds();
        let old_id_by_idx: Vec<String> = self
            .units
            .iter()
            .map(|u| u.manifest.service_id.clone())
            .collect();

        // Preserve active/retained units and their recovery flags cleanly across re-indexing.
        let mut old_by_id: HashMap<String, (UnitSlot, bool, RecoveryCgroupPlan, bool, bool, bool)> =
            self.units
                .drain(..)
                .enumerate()
                .filter_map(|(i, u)| {
                    if u.pending_retirement {
                        return None;
                    }
                    let rec = self.recovery_active.get(i).copied().unwrap_or(false);
                    let rec_cg = self.recovery_cgroup.get(i).cloned().unwrap_or_default();
                    let stop_req = self.stop_requested.get(i).copied().unwrap_or(false);
                    let restart_req = self.restart_requested.get(i).copied().unwrap_or(false);
                    Some((
                        u.manifest.service_id.clone(),
                        (u, rec, rec_cg, stop_req, restart_req, slot_clean[i]),
                    ))
                })
                .collect();

        let mut next_units = Vec::new();
        let mut next_recovery = Vec::new();
        let mut next_recovery_cg = Vec::new();
        let mut next_stop_req = Vec::new();
        let mut next_restart_req = Vec::new();
        let mut next_index = HashMap::new();
        let mut extra_rejected: Vec<RejectedUnit> = Vec::new();

        let socket_conflict_for = |unit_id: &str, m: &ServiceManifest| -> Option<NodeIssue> {
            for s in m.managed_socket_filenames() {
                if let Some(owner_id) = active_socket_owners.get(s)
                    && owner_id != unit_id
                {
                    return Some(NodeIssue::DuplicateManagedSocket(format!(
                        "/run/down/{s} (owned by active unit '{owner_id}')"
                    )));
                }
            }
            None
        };

        for id in new_dag.launch_order() {
            if let Some((mut existing, rec, rec_cg, stop_req, restart_req, is_clean)) =
                old_by_id.remove(id)
            {
                if let Some(new_m) = manifest_by_id.get(id) {
                    if let Some(conflict_issue) = socket_conflict_for(id, new_m) {
                        if is_clean {
                            extra_rejected.push(RejectedUnit {
                                unit_id: id.clone(),
                                issue: conflict_issue,
                            });
                            continue;
                        }
                        existing.staged_manifest = Some(StagedManifest::RemovedOrRejected(Some(
                            conflict_issue.clone(),
                        )));
                        extra_rejected.push(RejectedUnit {
                            unit_id: id.clone(),
                            issue: conflict_issue,
                        });
                    } else if is_clean {
                        // Unit is fully idle & clean (no active process/cgroup/retained meta):
                        // safe to update manifest immediately.
                        existing.manifest = new_m.clone();
                        existing.staged_manifest = None;
                    } else if *new_m == existing.manifest {
                        existing.staged_manifest = None;
                    } else {
                        existing.staged_manifest =
                            Some(StagedManifest::Update(Box::new(new_m.clone())));
                    }
                }
                let pos = next_units.len();
                next_index.insert(id.clone(), pos);
                next_units.push(existing);
                next_recovery.push(rec);
                next_recovery_cg.push(rec_cg);
                next_stop_req.push(stop_req);
                next_restart_req.push(restart_req);
            } else if let Some(new_m) = manifest_by_id.get(id) {
                if let Some(conflict_issue) = socket_conflict_for(id, new_m) {
                    extra_rejected.push(RejectedUnit {
                        unit_id: id.clone(),
                        issue: conflict_issue,
                    });
                    continue;
                }
                let pos = next_units.len();
                next_index.insert(id.clone(), pos);
                next_units.push(UnitSlot::new(new_m.clone()));
                next_recovery.push(false);
                next_recovery_cg.push(RecoveryCgroupPlan::default());
                next_stop_req.push(false);
                next_restart_req.push(false);
            }
        }
        // Preserve any active, restarting, quarantined, or meta-retained units whose manifest was
        // removed OR became invalid/cyclic/conflicting on reload.
        for (id, (mut slot, rec, rec_cg, stop_req, restart_req, is_clean)) in old_by_id {
            if !is_clean {
                let issue_opt = rejected_by_id.get(&id).cloned();
                slot.staged_manifest = Some(StagedManifest::RemovedOrRejected(issue_opt));
                let pos = next_units.len();
                next_index.insert(id, pos);
                next_units.push(slot);
                next_recovery.push(rec);
                next_recovery_cg.push(rec_cg);
                next_stop_req.push(stop_req);
                next_restart_req.push(restart_req);
            }
        }

        self.units = next_units;
        self.unit_index = next_index;
        self.dag = new_dag;
        // Never duplicate an already-preserved active/meta-retained unit in `rejected_units` while
        // still keeping launchable-conflict diagnostics intact.
        let mut filtered_rejected = Vec::new();
        for rej in self.dag.rejected() {
            if self.unit_index.contains_key(&rej.unit_id) {
                self.log_fwd.log_manager(
                    LogLevel::Warning,
                    &format!(
                        "[RELOAD_KEPT_ACTIVE_UNIT] '{}' failed reload validation ({:?}); retaining active in-memory launch manifest",
                        rej.unit_id, rej.issue
                    ),
                    true,
                );
            } else {
                filtered_rejected.push(rej.clone());
            }
        }
        for rej in extra_rejected {
            if !self.unit_index.contains_key(&rej.unit_id) {
                self.log_fwd.log_manager(
                    LogLevel::Error,
                    &format!(
                        "[DUPLICATE_MANAGED_SOCKET] '{}' rejected on reload ({:?})",
                        rej.unit_id, rej.issue
                    ),
                    true,
                );
                filtered_rejected.push(rej);
            } else {
                self.log_fwd.log_manager(
                    LogLevel::Warning,
                    &format!(
                        "[DUPLICATE_MANAGED_SOCKET] '{}' staged update conflicts with active socket owner ({:?}); retaining launch manifest",
                        rej.unit_id, rej.issue
                    ),
                    true,
                );
            }
        }
        self.rejected_units = filtered_rejected;
        self.recovery_active = next_recovery;
        self.recovery_cgroup = next_recovery_cg;
        self.stop_requested = next_stop_req;
        self.restart_requested = next_restart_req;

        // Re-sync epoll tokens safely (never faking registered_fds on failure) and preserve ALL
        // active absolute monotonic deadlines across slot index shifts without extending timers!
        self.resync_unit_epoll_tokens(&prev_reg_fds);
        let now_ms = self.current_clock_ms();
        let mut preserved_timers = std::mem::take(&mut self.timers);
        preserved_timers.remap_unit_indices(&|old_i| {
            old_id_by_idx
                .get(old_i)
                .and_then(|id| self.unit_index.get(id))
                .copied()
        });
        if preserved_timers
            .deadline_of(TimerTarget::IpcIdleCheck)
            .is_none()
            && !self.shutting_down
        {
            preserved_timers.schedule(TimerTarget::IpcIdleCheck, now_ms + IPC_IDLE_SWEEP_MS);
        }
        self.timers = preserved_timers;
        self.timers.sync_timerfd(&self.timerfd, now_ms)?;
        Ok(self.units.len())
    }
}

struct EpollSync<'a> {
    epoll: &'a Epoll,
    registered_fds: &'a mut HashSet<u64>,
    fail_tokens: &'a HashSet<u64>,
    log_fwd: &'a LogForwarder,
}

impl EpollSync<'_> {
    fn register(
        &mut self,
        fd: BorrowedFd<'_>,
        tok: u64,
        mask: EventMask,
        previously_registered: bool,
        is_optional_cgroup_events: bool,
        context: &str,
    ) -> bool {
        if self.fail_tokens.contains(&tok) {
            if previously_registered {
                let _ = self.epoll.delete(fd);
            }
            self.registered_fds.remove(&tok);
            self.log_fwd.log_manager(
                LogLevel::Error,
                &format!("[EPOLL_REGISTER_FAILED] {context} tok={tok:#x}: injected epoll failure"),
                true,
            );
            return false;
        }

        if previously_registered {
            match self.epoll.modify(fd, tok, mask) {
                Ok(()) => {
                    self.registered_fds.insert(tok);
                    return true;
                }
                Err(DownError::Io(ref err)) if err.raw_os_error() == Some(sys::ENOENT) => {}
                Err(err) => {
                    let _ = self.epoll.delete(fd);
                    self.registered_fds.remove(&tok);
                    self.log_fwd.log_manager(
                        LogLevel::Error,
                        &format!("[EPOLL_REGISTER_FAILED] {context} modify tok={tok:#x}: {err}"),
                        true,
                    );
                    return false;
                }
            }
        }

        match self.epoll.add(fd, tok, mask) {
            Ok(()) => {
                self.registered_fds.insert(tok);
                true
            }
            Err(err) => {
                self.registered_fds.remove(&tok);
                let expected_mock_eperm = is_optional_cgroup_events
                    && matches!(err, DownError::Io(ref e) if e.raw_os_error() == Some(sys::EPERM));
                if !expected_mock_eperm {
                    self.log_fwd.log_manager(
                        LogLevel::Error,
                        &format!("[EPOLL_REGISTER_FAILED] {context} add tok={tok:#x}: {err}"),
                        true,
                    );
                }
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn reload_preserves_all_ten_unit_timer_deadlines_and_shutdown_ipc_global_deadlines() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("down-svcmgr-timers-{}-{nanos}", std::process::id()));
        let services_dir = root.join("services");
        let run_dir = root.join("run");
        fs::create_dir_all(&services_dir).unwrap();
        let passwd = root.join("passwd");
        let group = root.join("group");
        let uid = sys::current_uid();
        let gid = sys::current_egid();
        fs::write(&passwd, format!("tester:x:{uid}:{gid}:test:/:/bin/sh\n")).unwrap();
        fs::write(&group, format!("tester:x:{gid}:tester\n")).unwrap();

        let bin = root.join("svc-bin");
        fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin, Permissions::from_mode(0o755)).unwrap();

        let make_unit = |id: &str| {
            let p = services_dir.join(format!("{id}.service"));
            fs::write(
                &p,
                format!(
                    "SERVICE_ID={id}\nEXEC={}\nUSER=tester\nGROUP=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\n",
                    bin.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&p, Permissions::from_mode(0o644)).unwrap();
        };
        make_unit("z-active");

        let clk = Arc::new(AtomicU64::new(100_000));
        let cfg = ManagerConfig {
            services_dir: services_dir.clone(),
            runtime_paths: RuntimePaths::in_dir(&run_dir),
            manifest_policy: ManifestPolicy::for_tests(&passwd, &group),
            cgroup_config: CgroupConfig::production(),
            require_ipc_uid: Some(sys::current_euid()),
            auto_start_units: false,
            shutdown_wall_timeout_ms: 15_000,
        };
        let mut mgr = DownSvcmgr::start_with_clock(cfg, Some(clk.clone())).unwrap();
        mgr.units[0].state = ServiceState::Running;
        mgr.units[0].pid = Some(999_999);

        let initial_deadlines = [
            (TimerTarget::PreGateTimeout(0), 100_500),
            (TimerTarget::ExecConfirm(0), 101_000),
            (TimerTarget::StartTimeout(0), 105_000),
            (TimerTarget::StopTermTimeout(0), 102_000),
            (TimerTarget::StopKillReapTimeout(0), 107_000),
            (TimerTarget::CgroupDrainTimeout(0), 103_000),
            (TimerTarget::RestartBackoff(0), 104_000),
            (TimerTarget::HealthWindowReset(0), 130_000),
            (TimerTarget::RecoveryStopTimeout(0), 106_000),
            (TimerTarget::RecoveryKillTimeout(0), 108_000),
            (TimerTarget::ShutdownWallTimeout, 115_000),
        ];
        for &(t, dl) in &initial_deadlines {
            mgr.timers.schedule(t, dl);
        }
        let orig_ipc_idle = mgr.ipc_idle_deadline().unwrap();

        // Prepend two alphabetically earlier services so `z-active` shifts from idx 0 -> idx 2!
        make_unit("a-first");
        make_unit("b-second");
        for step in 1..=5 {
            clk.store(100_000 + step * 80, Ordering::Release);
            let _ = mgr.reload_now().unwrap();
            let z_idx = mgr.unit_index["z-active"];
            assert_eq!(z_idx, 2, "z-active must shift to idx=2 cleanly");
            for (i, &(orig_target, dl)) in initial_deadlines.iter().enumerate() {
                let kind_deadline = match i {
                    0 => mgr.timer_deadline("z-active", UnitTimerKind::PreGateTimeout),
                    1 => mgr.timer_deadline("z-active", UnitTimerKind::ExecConfirm),
                    2 => mgr.timer_deadline("z-active", UnitTimerKind::StartTimeout),
                    3 => mgr.timer_deadline("z-active", UnitTimerKind::StopTermTimeout),
                    4 => mgr.timer_deadline("z-active", UnitTimerKind::StopKillReapTimeout),
                    5 => mgr.timer_deadline("z-active", UnitTimerKind::CgroupDrainTimeout),
                    6 => mgr.timer_deadline("z-active", UnitTimerKind::RestartBackoff),
                    7 => mgr.timer_deadline("z-active", UnitTimerKind::HealthWindowReset),
                    8 => mgr.timer_deadline("z-active", UnitTimerKind::RecoveryStopTimeout),
                    9 => mgr.timer_deadline("z-active", UnitTimerKind::RecoveryKillTimeout),
                    _ => mgr.shutdown_wall_deadline(),
                };
                assert_eq!(
                    kind_deadline,
                    Some(dl),
                    "reload #{step} mutated deadline for {orig_target:?}"
                );
            }
            assert_eq!(mgr.ipc_idle_deadline(), Some(orig_ipc_idle));
        }

        mgr.cleanup_on_exit();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cgroup_drain_timeout_retains_or_clears_cgroup_fields_consistently_and_gates_swap() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "down-svcmgr-m1-drain-{}-{nanos}",
            std::process::id()
        ));
        let services_dir = root.join("services");
        let run_dir = root.join("run");
        let cg_dir = root.join("cgfs");
        fs::create_dir_all(&services_dir).unwrap();
        fs::create_dir_all(&cg_dir).unwrap();
        fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
        fs::write(cg_dir.join("cgroup.controllers"), b"cpuset cpu io memory\n").unwrap();

        let passwd = root.join("passwd");
        let group = root.join("group");
        let uid = sys::current_uid();
        let gid = sys::current_egid();
        fs::write(&passwd, format!("tester:x:{uid}:{gid}:test:/:/bin/sh\n")).unwrap();
        fs::write(&group, format!("tester:x:{gid}:tester\n")).unwrap();

        let bin1 = root.join("svc-bin-1");
        let bin2 = root.join("svc-bin-2");
        fs::write(&bin1, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::write(&bin2, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin1, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin2, Permissions::from_mode(0o755)).unwrap();

        let svc_file = services_dir.join("svc.service");
        let write_unit_file = |exec: &PathBuf| {
            fs::write(
                &svc_file,
                format!(
                    "SERVICE_ID=svc\nEXEC={}\nUSER=tester\nGROUP=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/svc.sock\n",
                    exec.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&svc_file, Permissions::from_mode(0o644)).unwrap();
        };
        write_unit_file(&bin1);

        let clk = Arc::new(AtomicU64::new(100_000));
        let cfg = ManagerConfig {
            services_dir: services_dir.clone(),
            runtime_paths: RuntimePaths::in_dir(&run_dir),
            manifest_policy: ManifestPolicy::for_tests(&passwd, &group),
            cgroup_config: CgroupConfig::in_test_dir(&cg_dir),
            require_ipc_uid: Some(sys::current_euid()),
            auto_start_units: false,
            shutdown_wall_timeout_ms: 15_000,
        };
        let mut mgr = DownSvcmgr::start_with_clock(cfg, Some(clk.clone())).unwrap();
        assert!(mgr.cgroup_root().is_active());

        // 1) Simulate a service entering cgroup drain while still populated, with a staged manifest pending.
        let cg = mgr.cgroup_root.prepare_fresh_service_cgroup("svc").unwrap();
        mgr.cgroup_root_mut().config.faults.simulate_populated_stuck = true;
        let cg_svc_dir = cg_dir.join("down").join("services").join("svc");
        fs::write(cg_svc_dir.join("cgroup.events"), b"populated 1\nfrozen 0\n").unwrap();
        fs::write(cg_svc_dir.join("cgroup.procs"), b"777771\n").unwrap();

        let fake_sock = run_dir.join("svc.sock");
        fs::create_dir_all(&run_dir).unwrap();
        let _fake_sock_dgram = std::os::unix::net::UnixDatagram::bind(&fake_sock).unwrap();

        mgr.units[0].cgroup = Some(cg);
        mgr.units[0].cgroup_rel_path = Some("/down/services/svc".into());
        mgr.units[0].contained = true;
        mgr.units[0].confinement_class = ConfinementClass::VerifiedConfined;
        mgr.units[0].security_no_new_privs = true;
        mgr.units[0].security_caps_cleared = true;
        mgr.units[0].security_exec_fcaps_absent = true;
        mgr.units[0].execution_may_have_occurred = true;
        mgr.units[0].meta_retained = true;
        mgr.units[0].awaiting_cgroup_drain = true;
        mgr.units[0].state = ServiceState::Stopping;
        mgr.stop_requested[0] = true;

        write_unit_file(&bin2);
        assert!(mgr.reload_now().is_ok());
        assert!(matches!(
            mgr.units[0].staged_manifest,
            Some(StagedManifest::Update(ref m)) if m.exec == bin2.to_string_lossy()
        ));

        let drain_dl = 100_000 + CGROUP_DRAIN_TIMEOUT_MS;
        mgr.timers
            .schedule(TimerTarget::CgroupDrainTimeout(0), drain_dl);
        clk.store(drain_dl, Ordering::Release);
        assert!(mgr.process_expired_timers_now().unwrap() >= 1);

        // Drain failed at timeout -> MUST Quarantine(CgroupNotEmpty) and RETAIN all three cgroup fields + socket, blocking swap!
        let u = &mgr.units[0];
        assert_eq!(u.state, ServiceState::Quarantined);
        assert_eq!(u.quarantine_reason, QuarantineReason::CgroupNotEmpty);
        assert!(!u.awaiting_cgroup_drain);
        assert!(u.cgroup.is_some());
        assert_eq!(u.cgroup_rel_path.as_deref(), Some("/down/services/svc"));
        assert!(u.contained);
        assert!(!u.has_no_cgroup_membership());
        assert!(!u.is_clean_for_manifest_swap());
        assert!(u.staged_manifest.is_some());
        assert!(fake_sock.exists());

        // Reload while Quarantined with retained `cgroup` MUST NOT register cgroup.events token because awaiting_cgroup_drain == false.
        assert!(mgr.reload_now().is_ok());
        assert!(!mgr.is_token_registered(TOKEN_CGROUP_EVENTS_BASE));

        // 2) Now simulate CgroupDrainTimeout firing when the cgroup actually HAS drained cleanly on retry.
        mgr.cgroup_root_mut().config.faults.simulate_populated_stuck = false;
        fs::write(cg_svc_dir.join("cgroup.events"), b"populated 0\nfrozen 0\n").unwrap();
        fs::write(cg_svc_dir.join("cgroup.procs"), b"").unwrap();
        mgr.units[0].state = ServiceState::Stopping;
        mgr.units[0].quarantine_reason = QuarantineReason::None;
        mgr.units[0].awaiting_cgroup_drain = true;
        let retry_dl = drain_dl + CGROUP_DRAIN_TIMEOUT_MS;
        mgr.timers
            .schedule(TimerTarget::CgroupDrainTimeout(0), retry_dl);
        clk.store(retry_dl, Ordering::Release);
        assert!(mgr.process_expired_timers_now().unwrap() >= 1);

        let u_done = &mgr.units[0];
        assert_eq!(u_done.state, ServiceState::Stopped);
        assert!(u_done.cgroup.is_none());
        assert!(u_done.cgroup_rel_path.is_none());
        assert!(!u_done.contained);
        assert!(u_done.has_no_cgroup_membership());
        assert!(u_done.is_clean_for_manifest_swap());
        assert!(
            !fake_sock.exists(),
            "VerifiedConfined drain completion must reclaim socket before clearing contained"
        );
        assert!(!cg_svc_dir.exists());
        assert!(u_done.staged_manifest.is_none());
        assert_eq!(u_done.manifest.exec, bin2.to_string_lossy());

        mgr.cleanup_on_exit();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rpc_reset_validates_cgroup_open_failure_and_clears_stale_fields_strictly_after_removal() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "down-svcmgr-m1-reset-{}-{nanos}",
            std::process::id()
        ));
        let services_dir = root.join("services");
        let run_dir = root.join("run");
        let cg_dir = root.join("cgfs");
        fs::create_dir_all(&services_dir).unwrap();
        fs::create_dir_all(&cg_dir).unwrap();
        fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
        fs::write(cg_dir.join("cgroup.controllers"), b"cpuset cpu io memory\n").unwrap();

        let passwd = root.join("passwd");
        let group = root.join("group");
        let uid = sys::current_uid();
        let gid = sys::current_egid();
        fs::write(&passwd, format!("tester:x:{uid}:{gid}:test:/:/bin/sh\n")).unwrap();
        fs::write(&group, format!("tester:x:{gid}:tester\n")).unwrap();

        let bin1 = root.join("svc-bin-1");
        let bin2 = root.join("svc-bin-2");
        fs::write(&bin1, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::write(&bin2, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin1, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin2, Permissions::from_mode(0o755)).unwrap();

        let svc_file = services_dir.join("svc.service");
        let write_unit_file = |exec: &PathBuf| {
            fs::write(
                &svc_file,
                format!(
                    "SERVICE_ID=svc\nEXEC={}\nUSER=tester\nGROUP=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\n",
                    exec.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&svc_file, Permissions::from_mode(0o644)).unwrap();
        };
        write_unit_file(&bin1);

        let clk = Arc::new(AtomicU64::new(200_000));
        let cfg = ManagerConfig {
            services_dir: services_dir.clone(),
            runtime_paths: RuntimePaths::in_dir(&run_dir),
            manifest_policy: ManifestPolicy::for_tests(&passwd, &group),
            cgroup_config: CgroupConfig::in_test_dir(&cg_dir),
            require_ipc_uid: Some(sys::current_euid()),
            auto_start_units: false,
            shutdown_wall_timeout_ms: 15_000,
        };
        let mut mgr = DownSvcmgr::start_with_clock(cfg, Some(clk)).unwrap();

        let cg = mgr.cgroup_root.prepare_fresh_service_cgroup("svc").unwrap();
        let cg_svc_dir = cg_dir.join("down").join("services").join("svc");
        fs::write(cg_svc_dir.join("cgroup.events"), b"populated 0\nfrozen 0\n").unwrap();
        fs::write(cg_svc_dir.join("cgroup.procs"), b"").unwrap();

        mgr.units[0].cgroup = Some(cg);
        mgr.units[0].cgroup_rel_path = Some("down/services/svc".into());
        mgr.units[0].contained = true;
        mgr.units[0].confinement_class = ConfinementClass::VerifiedConfined;
        mgr.units[0].execution_may_have_occurred = true;
        mgr.units[0].meta_retained = true;
        mgr.units[0].state = ServiceState::Quarantined;
        mgr.units[0].quarantine_reason = QuarantineReason::CgroupNotEmpty;

        write_unit_file(&bin2);
        assert!(mgr.reload_now().is_ok());
        assert!(mgr.units[0].staged_manifest.is_some());

        // 1) Non-directory symlink at service cgroup path must cause `Reset` to fail closed with `cgroup_open_failed`.
        let decoy = root.join("decoy");
        fs::create_dir_all(&decoy).unwrap();
        fs::remove_dir_all(&cg_svc_dir).unwrap();
        std::os::unix::fs::symlink(&decoy, &cg_svc_dir).unwrap();
        let (f_open, b_open, _) = mgr.execute_rpc(
            RpcOp::Reset,
            "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
            200_000,
        );
        assert_ne!(f_open, 0);
        assert!(b_open.contains("ERROR=cgroup_open_failed"), "resp={b_open}");
        assert_eq!(mgr.units[0].state, ServiceState::Quarantined);
        assert!(mgr.units[0].cgroup.is_some());
        assert!(mgr.units[0].staged_manifest.is_some());

        // 2) Restore empty directory on disk, verify missing ACK returns `ack_unverified_tree_required` BEFORE removing dir!
        fs::remove_file(&cg_svc_dir).unwrap();
        let fresh_cg = mgr.cgroup_root.prepare_fresh_service_cgroup("svc").unwrap();
        fs::write(cg_svc_dir.join("cgroup.events"), b"populated 0\nfrozen 0\n").unwrap();
        fs::write(cg_svc_dir.join("cgroup.procs"), b"").unwrap();
        mgr.units[0].cgroup = Some(fresh_cg);

        let (f_ack, b_ack, _) = mgr.execute_rpc(RpcOp::Reset, "SERVICE=svc\n", 200_000);
        assert_ne!(f_ack, 0);
        assert!(
            b_ack.contains("ERROR=ack_unverified_tree_required"),
            "resp={b_ack}"
        );
        assert!(
            cg_svc_dir.exists(),
            "ACK failure must not unlink cgroup dir prematurely"
        );

        // 3) Inject EBUSY on rmdir -> fails closed with `cgroup_remove_failed` and retains all fields.
        mgr.cgroup_root_mut().config.faults.simulate_rmdir_ebusy = true;
        let (f_ebusy, b_ebusy, _) = mgr.execute_rpc(
            RpcOp::Reset,
            "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
            200_000,
        );
        assert_ne!(f_ebusy, 0);
        assert!(
            b_ebusy.contains("ERROR=cgroup_remove_failed"),
            "resp={b_ebusy}"
        );
        assert_eq!(mgr.units[0].state, ServiceState::Quarantined);
        assert!(mgr.units[0].cgroup.is_some());
        assert!(mgr.units[0].contained);
        assert!(mgr.units[0].staged_manifest.is_some());
        mgr.cgroup_root_mut().config.faults.simulate_rmdir_ebusy = false;

        // 4) Simulate empty cgroup directory already removed externally while stale `(cgroup, cgroup_rel_path, contained)` remained.
        fs::remove_dir_all(&cg_svc_dir).unwrap();
        let (f_noack2, b_noack2, _) = mgr.execute_rpc(RpcOp::Reset, "SERVICE=svc\n", 200_000);
        assert_ne!(f_noack2, 0);
        assert!(b_noack2.contains("ERROR=ack_unverified_tree_required"));

        let (f_ok, b_ok, _) = mgr.execute_rpc(
            RpcOp::Reset,
            "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
            200_000,
        );
        assert_eq!(f_ok, 0, "resp={b_ok}");
        assert!(b_ok.contains("STATE=Inactive"), "resp={b_ok}");

        let u_clean = &mgr.units[0];
        assert_eq!(u_clean.state, ServiceState::Inactive);
        assert!(u_clean.cgroup.is_none());
        assert!(u_clean.cgroup_rel_path.is_none());
        assert!(!u_clean.contained);
        assert!(u_clean.has_no_cgroup_membership());
        assert!(u_clean.is_clean_for_manifest_swap());
        assert!(u_clean.staged_manifest.is_none());
        assert_eq!(u_clean.manifest.exec, bin2.to_string_lossy());

        mgr.cleanup_on_exit();
        let _ = fs::remove_dir_all(&root);
    }
}
