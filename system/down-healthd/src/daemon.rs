//! Single-threaded `epoll` event loop, health sampling pipeline, and IPC dispatch for `down-healthd`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use down_runtime::error::{DownError, Result};
use down_runtime::event::{
    Epoll, EpollEvent, EventMask, SignalFd, SignalMaskGuard, SignalSet, TimerFd, signals,
};
use down_runtime::notify::{NotifyState, send_notify};
use down_runtime::sysinfo::monotonic_millis;

use crate::config::HealthdConfig;
use crate::eval::{EvalSample, EvaluationOutcome, HealthEvaluator, ServiceEvalInput};
use crate::ipc::{ClientRead, FLAG_TRUNCATED, HealthControlServer, HealthOp, MAX_PAYLOAD_BYTES};
use crate::logger::{LogLevel, LogReporter};
use crate::svcmgr_client::{
    ProbeStart, ProbeStep, SvcmgrProbe, SvcmgrProbeResult, SvcmgrUnitInfo, TOKEN_SVCMGR_PROBE,
};
use crate::telemetry::{
    CpuMetrics, CpuSampleStatus, HealthPaths, MAX_TRACKED_PROCS, MemoryMetrics,
    ProcessHealthSample, TelemetryCollector, UptimeMetrics,
};

const TOKEN_SIGNAL: u64 = 1;
const TOKEN_TIMER: u64 = 2;
const TOKEN_IPC_LISTEN: u64 = 4;
const TOKEN_IPC_CLIENT_BASE: u64 = 0x1000;

struct PendingSample {
    started_now_ms: u64,
    cpu: CpuMetrics,
    mem: MemoryMetrics,
    uptime: UptimeMetrics,
    logd_reachable: bool,
}

#[derive(Debug, Clone)]
pub struct HealthSnapshot {
    pub sample_count: u64,
    pub eval: EvaluationOutcome,
    pub reasons: String,
    pub cpu: CpuMetrics,
    pub mem: MemoryMetrics,
    pub uptime: UptimeMetrics,
    pub logd_available: bool,
    pub svcmgr_available: bool,
    pub svcmgr_reason: Option<String>,
    pub svcmgr_uptime_ms: Option<u64>,
    pub procs: Vec<ProcessHealthSample>,
}

impl HealthSnapshot {
    fn initial(started_ms: u64) -> Self {
        Self {
            sample_count: 0,
            eval: EvaluationOutcome::default(),
            reasons: "uninitialized".to_string(),
            cpu: CpuMetrics::default(),
            mem: MemoryMetrics::default(),
            uptime: UptimeMetrics {
                monitoring_uptime_ms: monotonic_millis().saturating_sub(started_ms),
                ..UptimeMetrics::default()
            },
            logd_available: false,
            svcmgr_available: false,
            svcmgr_reason: None,
            svcmgr_uptime_ms: None,
            procs: Vec::with_capacity(MAX_TRACKED_PROCS),
        }
    }
}

pub struct DownHealthd {
    config: HealthdConfig,
    epoll: Epoll,
    timerfd: TimerFd,
    signalfd: SignalFd,
    _signal_guard: SignalMaskGuard,
    ipc_srv: HealthControlServer,
    notify_socket: Option<PathBuf>,
    collector: TelemetryCollector,
    evaluator: HealthEvaluator,
    logger: LogReporter,
    snapshot: HealthSnapshot,
    pending_sample: Option<PendingSample>,
    active_probe: Option<SvcmgrProbe>,
    client_fds: HashMap<u64, i32>,
    registered_client_tokens: HashSet<u64>,
    next_sample_ms: u64,
    last_armed_ms: Option<u64>,
    started_ms: u64,
    ready_notified: bool,
    stop_signal: Option<u32>,
    reply_buf: String,
}

impl DownHealthd {
    pub fn bind(config: &HealthdConfig, notify_socket: Option<&Path>) -> Result<Self> {
        Self::bind_with_paths(config, notify_socket, &HealthPaths::production())
    }

    pub fn bind_with_paths(
        config: &HealthdConfig,
        notify_socket: Option<&Path>,
        paths: &HealthPaths,
    ) -> Result<Self> {
        ensure_socket_parent_dir(&config.socket_path)?;
        let ipc_srv = HealthControlServer::bind(&config.socket_path, config.socket_mode)?;

        let mut sigset = SignalSet::empty()?;
        sigset.add(signals::SIGTERM)?;
        sigset.add(signals::SIGINT)?;
        let signal_guard = sigset.block()?;
        let signalfd = SignalFd::new(&sigset)?;

        let epoll = Epoll::new()?;
        let timerfd = TimerFd::new()?;
        epoll.add(signalfd.as_fd(), TOKEN_SIGNAL, EventMask::IN)?;
        epoll.add(timerfd.as_fd(), TOKEN_TIMER, EventMask::IN)?;
        epoll.add(ipc_srv.listener_fd(), TOKEN_IPC_LISTEN, EventMask::IN)?;

        let started_ms = monotonic_millis();
        let collector = TelemetryCollector::new(paths.proc_root.clone(), started_ms);
        let logger = LogReporter::new(&config.log_socket, config.log_repeat_cooldown_ms)?;

        let mut daemon = Self {
            config: config.clone(),
            epoll,
            timerfd,
            signalfd,
            _signal_guard: signal_guard,
            ipc_srv,
            notify_socket: notify_socket.map(Path::to_path_buf),
            collector,
            evaluator: HealthEvaluator::new(),
            logger,
            snapshot: HealthSnapshot::initial(started_ms),
            pending_sample: None,
            active_probe: None,
            client_fds: HashMap::new(),
            registered_client_tokens: HashSet::new(),
            next_sample_ms: started_ms.saturating_add(config.sample_interval_ms),
            last_armed_ms: None,
            started_ms,
            ready_notified: false,
            stop_signal: None,
            reply_buf: String::with_capacity(4096),
        };

        daemon.logger.log_lifecycle(
            LogLevel::Info,
            "daemon starting: initialized socket and telemetry collector",
        );

        daemon.trigger_sample_and_drive_initial()?;
        daemon.rearm_timer(monotonic_millis())?;

        Ok(daemon)
    }

    pub fn notify_ready_once(&mut self) -> Result<()> {
        if !self.ready_notified {
            let _ = send_notify(self.notify_socket.as_deref(), NotifyState::Ready);
            self.ready_notified = true;
        }
        Ok(())
    }

    /// Runs the single-threaded `epoll_wait` loop until `SIGTERM` or `SIGINT` stops the daemon.
    pub fn run(mut self) -> Result<Option<u32>> {
        self.notify_ready_once()?;

        let mut events = [EpollEvent::default(); 32];
        while self.stop_signal.is_none() {
            self.step_wait(&mut events, -1)?;
        }

        let sig = self.stop_signal;
        let mut msg_buf = [0u8; 160];
        let stop_msg = {
            use std::io::Write;
            let mut cur = std::io::Cursor::new(&mut msg_buf[..]);
            let _ = write!(
                cur,
                "shutting down cleanly on signal {} after {} samples",
                sig.unwrap_or(0),
                self.snapshot.sample_count
            );
            let len = cur.position() as usize;
            core::str::from_utf8(&msg_buf[..len]).unwrap_or("shutting down")
        };
        self.logger.log_lifecycle(LogLevel::Info, stop_msg);
        let _ = send_notify(self.notify_socket.as_deref(), NotifyState::Stopping);
        Ok(sig)
    }

    /// Executes at most one `epoll_wait` turn with `timeout_ms` (used in unit/harness control).
    pub fn step(&mut self, timeout_ms: i32) -> Result<bool> {
        let mut events = [EpollEvent::default(); 32];
        self.step_wait(&mut events, timeout_ms)?;
        Ok(self.stop_signal.is_none())
    }

    pub fn snapshot(&self) -> &HealthSnapshot {
        &self.snapshot
    }

    pub fn force_sample_now(&mut self) -> Result<()> {
        self.start_sample(monotonic_millis());
        Ok(())
    }

    fn trigger_sample_and_drive_initial(&mut self) -> Result<()> {
        let now = monotonic_millis();
        self.start_sample(now);

        // If `down-svcmgr` is already running, drive initial handshake briefly without blocking indefinitely.
        if self.active_probe.is_some() {
            let mut events = [EpollEvent::default(); 8];
            let cap_ms = self.config.ipc_timeout_ms.min(100);
            let deadline = monotonic_millis().saturating_add(cap_ms);
            while self.active_probe.is_some() && self.stop_signal.is_none() {
                let rem = deadline.saturating_sub(monotonic_millis());
                if rem == 0 {
                    break;
                }
                let count = self.epoll.wait(&mut events, rem.min(50) as i32)?;
                if count == 0 {
                    break;
                }
                for ev in &events[..count] {
                    match ev.token {
                        TOKEN_SIGNAL => {
                            if let Some(sig) = self.signalfd.read_signal()? {
                                self.stop_signal = Some(sig.signo);
                                return Ok(());
                            }
                        }
                        TOKEN_SVCMGR_PROBE => {
                            self.handle_probe_event(ev.mask, monotonic_millis());
                        }
                        _ => {}
                    }
                }
            }
            if let Some(probe) = self.active_probe.take()
                && let Some(pending) = self.pending_sample.take()
            {
                let res = probe.into_timeout_result(&self.epoll);
                self.finalize_sample(pending, res, monotonic_millis());
            }
        }
        Ok(())
    }

    fn step_wait(&mut self, events: &mut [EpollEvent], timeout_ms: i32) -> Result<()> {
        let count = self.epoll.wait(events, timeout_ms)?;
        let now = monotonic_millis();

        for ev in &events[..count] {
            if ev.token == TOKEN_SIGNAL
                && let Some(sig) = self.signalfd.read_signal()?
            {
                self.stop_signal = Some(sig.signo);
                return Ok(());
            }
        }

        for ev in &events[..count] {
            match ev.token {
                TOKEN_SIGNAL => {}
                TOKEN_TIMER => {
                    let _ = self.timerfd.read_expirations();
                }
                TOKEN_SVCMGR_PROBE => {
                    self.handle_probe_event(ev.mask, now);
                }
                TOKEN_IPC_LISTEN => {
                    for cid in self.ipc_srv.accept_pending(now) {
                        if let Some(fd) = self.ipc_srv.client_fd(cid) {
                            let token = TOKEN_IPC_CLIENT_BASE + cid;
                            if self
                                .epoll
                                .add(fd, token, EventMask::IN | EventMask::ERR | EventMask::HUP)
                                .is_ok()
                            {
                                use std::os::fd::AsRawFd;
                                self.client_fds.insert(cid, fd.as_raw_fd());
                                self.registered_client_tokens.insert(token);
                            } else {
                                self.ipc_srv.remove_client(cid);
                            }
                        }
                    }
                }
                token if token >= TOKEN_IPC_CLIENT_BASE => {
                    let cid = token - TOKEN_IPC_CLIENT_BASE;
                    self.handle_ipc_client_event(cid, now);
                }
                _ => {}
            }
        }

        self.process_timers(now)?;
        Ok(())
    }

    fn process_timers(&mut self, now_ms: u64) -> Result<()> {
        if let Some(probe) = self.active_probe.as_ref()
            && now_ms >= probe.deadline_ms()
            && let Some(probe) = self.active_probe.take()
            && let Some(pending) = self.pending_sample.take()
        {
            let res = probe.into_timeout_result(&self.epoll);
            self.finalize_sample(pending, res, now_ms);
        }

        if now_ms >= self.next_sample_ms {
            while self.next_sample_ms <= now_ms {
                self.next_sample_ms = self
                    .next_sample_ms
                    .saturating_add(self.config.sample_interval_ms);
            }
            if self.active_probe.is_none() {
                self.start_sample(now_ms);
            }
        }

        for expired in self.ipc_srv.take_idle_clients(now_ms) {
            let token = TOKEN_IPC_CLIENT_BASE + expired.id;
            let _ = self.epoll.delete(expired.stream.as_fd());
            self.registered_client_tokens.remove(&token);
            self.client_fds.remove(&expired.id);
        }

        self.rearm_timer(now_ms)?;
        Ok(())
    }

    fn rearm_timer(&mut self, now_ms: u64) -> Result<()> {
        let mut wake_at = self.next_sample_ms;
        if let Some(probe) = self.active_probe.as_ref() {
            wake_at = wake_at.min(probe.deadline_ms());
        }
        if let Some(idle_at) = self.ipc_srv.earliest_idle_deadline_ms() {
            wake_at = wake_at.min(idle_at);
        }
        let delay_ms = wake_at.saturating_sub(now_ms).max(1);
        if self.last_armed_ms != Some(wake_at) {
            self.timerfd.arm_one_shot(Duration::from_millis(delay_ms))?;
            self.last_armed_ms = Some(wake_at);
        }
        Ok(())
    }

    fn start_sample(&mut self, now_ms: u64) {
        let cpu = self.collector.sample_cpu(now_ms);
        let mem = self.collector.sample_memory();
        let uptime = self.collector.sample_uptime(now_ms);
        let logd_reachable = self.logger.probe_logd_reachable();

        let pending = PendingSample {
            started_now_ms: now_ms,
            cpu,
            mem,
            uptime,
            logd_reachable,
        };

        match SvcmgrProbe::start(
            &self.config.svcmgr_socket,
            &self.config.monitored_services,
            now_ms,
            self.config.ipc_timeout_ms,
            &self.epoll,
        ) {
            ProbeStart::Completed(res) => {
                self.finalize_sample(pending, res, now_ms);
            }
            ProbeStart::Pending(probe) => {
                self.pending_sample = Some(pending);
                self.active_probe = Some(probe);
            }
        }
    }

    fn handle_probe_event(&mut self, mask: EventMask, now_ms: u64) {
        let Some(mut probe) = self.active_probe.take() else {
            return;
        };
        match probe.on_event(mask, &self.epoll) {
            ProbeStep::Pending => {
                self.active_probe = Some(probe);
            }
            ProbeStep::Completed(res) => {
                if let Some(pending) = self.pending_sample.take() {
                    self.finalize_sample(pending, res, now_ms);
                }
            }
        }
    }

    fn finalize_sample(&mut self, pending: PendingSample, svcmgr: SvcmgrProbeResult, now_ms: u64) {
        let (svcmgr_available, svcmgr_reason, svcmgr_pid, svcmgr_uptime_ms, units) = match svcmgr {
            SvcmgrProbeResult::Available {
                manager_pid,
                uptime_ms,
                units,
            } => (true, None, manager_pid, uptime_ms, units),
            SvcmgrProbeResult::Unavailable { reason } => {
                (false, Some(reason), None, None, Vec::new())
            }
        };

        let logd_unit = units.iter().find(|u| u.service_id == "down-logd");
        let logd_available = pending.logd_reachable
            && logd_unit.is_none_or(|u| !matches!(u.state.as_str(), "Quarantined" | "Failed"));

        self.snapshot.procs.clear();

        let mut self_proc = ProcessHealthSample {
            name: "down-healthd".to_string(),
            service_state: "Running".to_string(),
            pid: Some(std::process::id()),
            exists: None,
            responsive: Some(true),
            vm_rss_kb: None,
            pss_kb: None,
            threads: None,
            cpu_pct_x10: None,
        };
        self.collector.sample_process(&mut self_proc, now_ms);
        self.snapshot.procs.push(self_proc);

        let mut svcmgr_proc = ProcessHealthSample {
            name: "down-svcmgr".to_string(),
            service_state: if svcmgr_available {
                "Available".to_string()
            } else {
                "Unavailable".to_string()
            },
            pid: svcmgr_pid,
            exists: None,
            responsive: Some(svcmgr_available),
            vm_rss_kb: None,
            pss_kb: None,
            threads: None,
            cpu_pct_x10: None,
        };
        self.collector.sample_process(&mut svcmgr_proc, now_ms);
        self.snapshot.procs.push(svcmgr_proc);

        let mut eval_inputs: Vec<ServiceEvalInput<'_>> = Vec::with_capacity(units.len() + 1);

        if !units.iter().any(|u| u.service_id == "down-logd")
            && self
                .config
                .monitored_services
                .iter()
                .any(|s| s == "down-logd")
        {
            self.snapshot.procs.push(ProcessHealthSample {
                name: "down-logd".to_string(),
                service_state: if svcmgr_available {
                    "NotLoaded".to_string()
                } else {
                    "Unknown".to_string()
                },
                pid: None,
                exists: None,
                responsive: Some(pending.logd_reachable),
                vm_rss_kb: None,
                pss_kb: None,
                threads: None,
                cpu_pct_x10: None,
            });
        }

        // Prioritize configured monitored services in snapshot.procs before unmonitored LIST
        // entries so MAX_TRACKED_PROCS never drops a monitored service's /proc existence check.
        for svc in &self.config.monitored_services {
            if self.snapshot.procs.len() >= MAX_TRACKED_PROCS {
                break;
            }
            if let Some(unit) = units.iter().find(|u| &u.service_id == svc) {
                push_tracked_unit(
                    &mut self.snapshot.procs,
                    &mut self.collector,
                    unit,
                    pending.logd_reachable,
                    now_ms,
                );
            }
        }

        for unit in &units {
            if self.snapshot.procs.len() >= MAX_TRACKED_PROCS {
                break;
            }
            push_tracked_unit(
                &mut self.snapshot.procs,
                &mut self.collector,
                unit,
                pending.logd_reachable,
                now_ms,
            );
        }

        for svc in &self.config.monitored_services {
            if let Some(u) = units.iter().find(|u| &u.service_id == svc) {
                let proc_exists = self
                    .snapshot
                    .procs
                    .iter()
                    .find(|p| &p.name == svc)
                    .and_then(|p| p.exists);
                eval_inputs.push(ServiceEvalInput {
                    service_id: &u.service_id,
                    state: &u.state,
                    required: u.required,
                    process_exists: proc_exists,
                });
            }
        }

        let outcome = self.evaluator.evaluate(
            &self.config,
            EvalSample {
                cpu: &pending.cpu,
                mem: &pending.mem,
                uptime: &pending.uptime,
                logd_available,
                svcmgr_available,
                monitored: &eval_inputs,
            },
        );
        outcome.format_reasons_into(&mut self.snapshot.reasons);

        self.snapshot.sample_count = self.snapshot.sample_count.saturating_add(1);
        self.snapshot.eval = outcome;
        self.snapshot.cpu = pending.cpu;
        self.snapshot.mem = pending.mem;
        self.snapshot.uptime = pending.uptime;
        self.snapshot.logd_available = logd_available;
        self.snapshot.svcmgr_available = svcmgr_available;
        self.snapshot.svcmgr_reason = svcmgr_reason;
        self.snapshot.svcmgr_uptime_ms = svcmgr_uptime_ms;

        // Avoid formatting on stack cleanly into fixed buffer when logging state updates
        let mut note_buf = [0u8; 96];
        let note = {
            use std::io::Write;
            let mut cur = std::io::Cursor::new(&mut note_buf[..]);
            match (pending.cpu.total_pct_x10, pending.mem.used_pct_x10) {
                (Some(c), Some(m)) => {
                    let _ = write!(cur, "cpu={}.{}% mem={}.{}%", c / 10, c % 10, m / 10, m % 10);
                }
                (None, Some(m)) => {
                    let _ = write!(cur, "cpu=none mem={}.{}%", m / 10, m % 10);
                }
                _ => {
                    let _ = write!(cur, "cpu=none mem=none");
                }
            }
            let len = cur.position() as usize;
            core::str::from_utf8(&note_buf[..len]).unwrap_or("")
        };
        let _ = pending.started_now_ms;
        self.logger.report_evaluation(
            now_ms,
            outcome.state,
            outcome.condition_mask,
            &self.snapshot.reasons,
            note,
        );

        let _ = units_count_helper(&units);
    }

    fn handle_ipc_client_event(&mut self, client_id: u64, now_ms: u64) {
        let req = match self.ipc_srv.read_client_request(client_id, now_ms) {
            ClientRead::Frame(frame) => frame,
            ClientRead::Pending => return,
            ClientRead::Disconnect => {
                self.drop_ipc_client(client_id);
                return;
            }
        };

        let mut flags = 0u16;
        self.reply_buf.clear();
        match req.op {
            HealthOp::Ping => {
                self.write_ping_reply(now_ms);
            }
            HealthOp::Summary => {
                self.write_summary_reply();
            }
            HealthOp::Metrics => {
                self.write_summary_reply();
                flags |= self.append_proc_lines_capped();
            }
            HealthOp::Procs => {
                self.reply_buf.push_str("OK=1\n");
                flags |= self.append_proc_lines_capped();
            }
        }

        if self.reply_buf.len() > MAX_PAYLOAD_BYTES {
            flags |= FLAG_TRUNCATED;
            truncate_to_line_boundary(&mut self.reply_buf, MAX_PAYLOAD_BYTES);
        }

        if !self
            .ipc_srv
            .send_client_response(client_id, req.op, flags, &self.reply_buf)
        {
            self.drop_ipc_client(client_id);
        }
    }

    fn drop_ipc_client(&mut self, client_id: u64) {
        if let Some(client) = self.ipc_srv.remove_client(client_id) {
            let token = TOKEN_IPC_CLIENT_BASE + client_id;
            let _ = self.epoll.delete(client.stream.as_fd());
            self.registered_client_tokens.remove(&token);
            self.client_fds.remove(&client_id);
        }
    }

    fn write_ping_reply(&mut self, now_ms: u64) {
        let mon_ms = now_ms.saturating_sub(self.started_ms);
        let _ = writeln!(self.reply_buf, "OK=1");
        let _ = writeln!(self.reply_buf, "DAEMON_PID={}", std::process::id());
        let _ = writeln!(
            self.reply_buf,
            "STATE={}",
            self.snapshot.eval.state.as_str()
        );
        let _ = writeln!(
            self.reply_buf,
            "SAMPLE_COUNT={}",
            self.snapshot.sample_count
        );
        let _ = writeln!(self.reply_buf, "MONITORING_UPTIME_MS={mon_ms}");
    }

    fn write_summary_reply(&mut self) {
        let mon_ms = self.snapshot.uptime.monitoring_uptime_ms;
        let snap = &self.snapshot;
        let _ = writeln!(self.reply_buf, "OK=1");
        let _ = writeln!(self.reply_buf, "STATE={}", snap.eval.state.as_str());
        let _ = writeln!(self.reply_buf, "REASONS={}", snap.reasons);
        let _ = writeln!(self.reply_buf, "SAMPLE_COUNT={}", snap.sample_count);
        write_opt_u64(
            &mut self.reply_buf,
            "SYSTEM_UPTIME_MS",
            snap.uptime.system_uptime_ms,
        );
        let _ = writeln!(self.reply_buf, "MONITORING_UPTIME_MS={mon_ms}");
        match (
            snap.uptime.load_1m_x100,
            snap.uptime.load_5m_x100,
            snap.uptime.load_15m_x100,
        ) {
            (Some(a), Some(b), Some(c)) => {
                let _ = writeln!(
                    self.reply_buf,
                    "LOAD_AVG={}.{:02},{}.{:02},{}.{:02}",
                    a / 100,
                    a % 100,
                    b / 100,
                    b % 100,
                    c / 100,
                    c % 100
                );
            }
            _ => {
                let _ = writeln!(self.reply_buf, "LOAD_AVG=none");
            }
        }
        let cpu_status = match snap.cpu.status {
            CpuSampleStatus::PendingBaseline => "PENDING_BASELINE",
            CpuSampleStatus::CounterReset => "COUNTER_RESET",
            CpuSampleStatus::Valid => "VALID",
            CpuSampleStatus::ReadError => "READ_ERROR",
        };
        let _ = writeln!(self.reply_buf, "CPU_STATUS={cpu_status}");
        write_opt_u64(&mut self.reply_buf, "CPU_INTERVAL_MS", snap.cpu.interval_ms);
        write_opt_pct(&mut self.reply_buf, "CPU_TOTAL_PCT", snap.cpu.total_pct_x10);
        write_opt_pct(&mut self.reply_buf, "CPU_USER_PCT", snap.cpu.user_pct_x10);
        write_opt_pct(
            &mut self.reply_buf,
            "CPU_SYSTEM_PCT",
            snap.cpu.system_pct_x10,
        );
        write_opt_pct(&mut self.reply_buf, "CPU_IDLE_PCT", snap.cpu.idle_pct_x10);
        write_opt_u64(
            &mut self.reply_buf,
            "CPU_USER_TICKS",
            snap.cpu.user_ticks_total,
        );
        write_opt_u64(
            &mut self.reply_buf,
            "CPU_SYSTEM_TICKS",
            snap.cpu.system_ticks_total,
        );
        write_opt_u64(
            &mut self.reply_buf,
            "CPU_IDLE_TICKS",
            snap.cpu.idle_ticks_total,
        );

        let _ = writeln!(self.reply_buf, "MEM_VALID={}", snap.mem.valid);
        write_opt_u64(&mut self.reply_buf, "MEM_TOTAL_KB", snap.mem.total_kb);
        write_opt_u64(
            &mut self.reply_buf,
            "MEM_AVAILABLE_KB",
            snap.mem.available_kb,
        );
        write_opt_u64(&mut self.reply_buf, "MEM_USED_KB", snap.mem.used_kb);
        write_opt_pct(&mut self.reply_buf, "MEM_USED_PCT", snap.mem.used_pct_x10);
        let _ = writeln!(self.reply_buf, "SWAP_AVAILABLE={}", snap.mem.swap_present);
        write_opt_u64(&mut self.reply_buf, "SWAP_TOTAL_KB", snap.mem.swap_total_kb);
        write_opt_u64(&mut self.reply_buf, "SWAP_FREE_KB", snap.mem.swap_free_kb);
        write_opt_pct(
            &mut self.reply_buf,
            "SWAP_USED_PCT",
            snap.mem.swap_used_pct_x10,
        );

        let _ = writeln!(
            self.reply_buf,
            "LOGD_STATUS={}",
            if snap.logd_available {
                "AVAILABLE"
            } else {
                "UNAVAILABLE"
            }
        );
        let _ = writeln!(
            self.reply_buf,
            "LOGD_CONSECUTIVE_FAILS={}",
            self.evaluator.logd_tracker().consecutive_failures()
        );
        let _ = writeln!(
            self.reply_buf,
            "LOGD_TOTAL_FAILS={}",
            self.evaluator.logd_tracker().total_failures()
        );
        let _ = writeln!(
            self.reply_buf,
            "SVCMGR_STATUS={}",
            if snap.svcmgr_available {
                "AVAILABLE"
            } else {
                "UNAVAILABLE"
            }
        );
        let _ = writeln!(
            self.reply_buf,
            "SVCMGR_REASON={}",
            snap.svcmgr_reason.as_deref().unwrap_or("none")
        );
        write_opt_u64(
            &mut self.reply_buf,
            "SVCMGR_UPTIME_MS",
            snap.svcmgr_uptime_ms,
        );
        let _ = writeln!(
            self.reply_buf,
            "SVCMGR_CONSECUTIVE_FAILS={}",
            self.evaluator.svcmgr_tracker().consecutive_failures()
        );
        let _ = writeln!(
            self.reply_buf,
            "SVCMGR_TOTAL_FAILS={}",
            self.evaluator.svcmgr_tracker().total_failures()
        );

        let log_stats = self.logger.stats();
        let _ = writeln!(self.reply_buf, "HEALTHD_LOG_SENT={}", log_stats.sent);
        let _ = writeln!(
            self.reply_buf,
            "HEALTHD_LOG_DROPPED_UNAVAIL={}",
            log_stats.dropped_unavailable
        );
        let _ = writeln!(
            self.reply_buf,
            "HEALTHD_LOG_DROPPED_SATURATED={}",
            log_stats.dropped_saturated
        );
        let _ = writeln!(
            self.reply_buf,
            "HEALTHD_LOG_SUPPRESSED={}",
            log_stats.suppressed_duplicates
        );
    }

    fn append_proc_lines_capped(&mut self) -> u16 {
        let mut line = String::with_capacity(192);
        for p in &self.snapshot.procs {
            line.clear();
            let _ = write!(line, "PROC={} STATE={}", p.name, p.service_state);
            match p.pid {
                Some(pid) => {
                    let _ = write!(line, " PID={pid}");
                }
                None => line.push_str(" PID=none"),
            }
            match p.exists {
                Some(b) => {
                    let _ = write!(line, " EXISTS={b}");
                }
                None => line.push_str(" EXISTS=unknown"),
            }
            match p.responsive {
                Some(b) => {
                    let _ = write!(line, " RESPONSIVE={b}");
                }
                None => line.push_str(" RESPONSIVE=none"),
            }
            match p.vm_rss_kb {
                Some(v) => {
                    let _ = write!(line, " RSS_KB={v}");
                }
                None => line.push_str(" RSS_KB=none"),
            }
            match p.pss_kb {
                Some(v) => {
                    let _ = write!(line, " PSS_KB={v}");
                }
                None => line.push_str(" PSS_KB=none"),
            }
            match p.threads {
                Some(t) => {
                    let _ = write!(line, " THREADS={t}");
                }
                None => line.push_str(" THREADS=none"),
            }
            match p.cpu_pct_x10 {
                Some(c) => {
                    let _ = write!(line, " CPU_PCT={}.{}", c / 10, c % 10);
                }
                None => line.push_str(" CPU_PCT=none"),
            }
            line.push('\n');
            if self.reply_buf.len() + line.len() > MAX_PAYLOAD_BYTES {
                return FLAG_TRUNCATED;
            }
            self.reply_buf.push_str(&line);
        }
        0
    }
}

fn units_count_helper(_units: &[SvcmgrUnitInfo]) -> usize {
    _units.len()
}

fn push_tracked_unit(
    procs: &mut Vec<ProcessHealthSample>,
    collector: &mut TelemetryCollector,
    unit: &SvcmgrUnitInfo,
    logd_reachable: bool,
    now_ms: u64,
) {
    if procs.iter().any(|p| p.name == unit.service_id) {
        return;
    }
    let mut p = ProcessHealthSample {
        name: unit.service_id.clone(),
        service_state: unit.state.clone(),
        pid: unit.pid,
        exists: None,
        responsive: if unit.service_id == "down-logd" {
            Some(logd_reachable)
        } else {
            None
        },
        vm_rss_kb: None,
        pss_kb: None,
        threads: None,
        cpu_pct_x10: None,
    };
    collector.sample_process(&mut p, now_ms);
    procs.push(p);
}

fn write_opt_u64(buf: &mut String, key: &str, val: Option<u64>) {
    match val {
        Some(v) => {
            let _ = writeln!(buf, "{key}={v}");
        }
        None => {
            let _ = writeln!(buf, "{key}=none");
        }
    }
}

fn write_opt_pct(buf: &mut String, key: &str, val: Option<u16>) {
    match val {
        Some(v) => {
            let _ = writeln!(buf, "{key}={}.{}", v / 10, v % 10);
        }
        None => {
            let _ = writeln!(buf, "{key}=none");
        }
    }
}

fn truncate_to_line_boundary(buf: &mut String, max_len: usize) {
    if buf.len() <= max_len {
        return;
    }
    let mut end = max_len;
    while !buf.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(nl) = buf[..end].rfind('\n') {
        buf.truncate(nl + 1);
    } else {
        buf.truncate(end);
    }
}

fn ensure_socket_parent_dir(socket_path: &Path) -> Result<()> {
    let Some(parent) = socket_path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    if parent.as_os_str().as_bytes() == b"/run/down"
        && let Some(run_dir) = parent.parent()
        && !run_dir.as_os_str().is_empty()
    {
        match fs::symlink_metadata(run_dir) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                return Err(DownError::InvalidInput(
                    "socket grandparent is not a directory",
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(run_dir)?,
            Err(err) => return Err(DownError::Io(err)),
        }
    }
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(DownError::InvalidInput(
                    "socket parent path is not a directory",
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(parent)?;
        }
        Err(err) => return Err(DownError::Io(err)),
    }
    Ok(())
}
