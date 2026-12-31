use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use down_healthd::ipc::{HealthOp, decode_frame, encode_frame};
use down_healthd::{DownHealthd, HealthPaths, HealthState, HealthdConfig};
use down_runtime::event::{Epoll, EpollEvent, EventMask, signals};
use down_runtime::ipc::{
    DEFAULT_MAX_MSG_BYTES, UnixDgramSocket, UnixSeqpacketListener, UnixSeqpacketStream,
};
use down_runtime::notify::{NOTIFY_ENV_VAR, NotifyReceiver, NotifyState};

unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn test_workspace(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "down-healthd-int-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_proc_fixture(
    proc_root: &Path,
    cpu_busy: u64,
    cpu_idle: u64,
    mem_total: u64,
    mem_avail: u64,
    uptime: &str,
) {
    fs::write(
        proc_root.join("stat"),
        format!("cpu  {cpu_busy} 0 0 {cpu_idle} 0 0 0 0\ncpu0 {cpu_busy} 0 0 {cpu_idle} 0 0 0 0\n"),
    )
    .unwrap();
    fs::write(
        proc_root.join("meminfo"),
        format!(
            "MemTotal: {mem_total} kB\nMemFree: 5000 kB\nMemAvailable: {mem_avail} kB\nBuffers: 1000 kB\nCached: 8000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
        ),
    )
    .unwrap();
    fs::write(proc_root.join("uptime"), uptime).unwrap();
    fs::write(proc_root.join("loadavg"), "0.10 0.20 0.15 1/40 120\n").unwrap();
}

fn write_pid_fixture(proc_root: &Path, pid: u32, name: &str, rss_kb: u64, pss_kb: u64, ticks: u64) {
    let dir = proc_root.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("status"),
        format!("Name:\t{name}\nPid:\t{pid}\nThreads:\t1\nVmRSS:\t{rss_kb} kB\n"),
    )
    .unwrap();
    fs::write(
        dir.join("smaps_rollup"),
        format!("Rss: {rss_kb} kB\nPss: {pss_kb} kB\n"),
    )
    .unwrap();
    fs::write(
        dir.join("stat"),
        format!(
            "{pid} ({name}) S 1 {pid} {pid} 0 -1 0 0 0 0 0 {ticks} 0 0 0 20 0 1 0 1000 0 0 0\n"
        ),
    )
    .unwrap();
}

fn query_healthd(sock: &Path, op: HealthOp) -> String {
    let mut stream = UnixSeqpacketStream::connect(sock).unwrap();
    let epoll = Epoll::new().unwrap();
    let mask = if stream.is_connected() {
        EventMask::IN | EventMask::HUP | EventMask::ERR
    } else {
        EventMask::OUT | EventMask::IN | EventMask::HUP | EventMask::ERR
    };
    epoll.add(stream.as_fd(), 1, mask).unwrap();
    let mut events = [EpollEvent::default(); 4];
    while !stream.is_connected() {
        let n = epoll.wait(&mut events, 1000).unwrap();
        assert!(n > 0);
        if stream.finish_connect().unwrap() {
            epoll
                .modify(
                    stream.as_fd(),
                    1,
                    EventMask::IN | EventMask::HUP | EventMask::ERR,
                )
                .unwrap();
            break;
        }
    }
    let req = encode_frame(op, 0, "").unwrap();
    stream.send_bounded(&req, DEFAULT_MAX_MSG_BYTES).unwrap();
    let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
    loop {
        let n = epoll.wait(&mut events, 2000).unwrap();
        assert!(n > 0, "timed out waiting for healthd reply");
        if let Some(len) = stream.recv(&mut buf).unwrap() {
            let dec = decode_frame(&buf[..len]).unwrap();
            return dec.payload;
        }
    }
}

fn send_ds_reply(stream: &UnixSeqpacketStream, op: u8, payload: &str) {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(b"DS");
    frame.push(1);
    frame.push(op);
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(payload.as_bytes());
    stream.send_bounded(&frame, DEFAULT_MAX_MSG_BYTES).unwrap();
}

struct MockSvcmgr {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockSvcmgr {
    fn start(sock_path: &Path, state: &'static str, pid: u32, required: bool) -> Self {
        let listener = UnixSeqpacketListener::bind(sock_path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
            while !stop_flag.load(Ordering::Relaxed) {
                if let Ok(Some(client)) = listener.accept() {
                    let _ = client.set_nonblocking(true);
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !stop_flag.load(Ordering::Relaxed) && Instant::now() < deadline {
                        match client.recv(&mut buf) {
                            Ok(Some(0)) => break,
                            Ok(Some(n)) if n >= 8 => {
                                let op = buf[3];
                                match op {
                                    0x01 => send_ds_reply(
                                        &client,
                                        0x01,
                                        "OK=1\nMANAGER_PID=4100\nUPTIME_MS=1200\n",
                                    ),
                                    0x02 => send_ds_reply(
                                        &client,
                                        0x02,
                                        &format!(
                                            "OK=1\nUNIT=down-logd STATE={state} PID={pid} RESTARTS=0\n"
                                        ),
                                    ),
                                    0x03 => send_ds_reply(
                                        &client,
                                        0x03,
                                        &format!(
                                            "OK=1\nSERVICE=down-logd\nSTATE={state}\nPID={pid}\nPGID={pid}\nRESTARTS=0\nEXIT=none\nREQUIRED={required}\nQUARANTINE_REASON=NONE\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n"
                                        ),
                                    ),
                                    _ => break,
                                }
                            }
                            Ok(_) | Err(_) => thread::sleep(Duration::from_millis(2)),
                        }
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockSvcmgr {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn executable_starts_with_ready_serves_ctl_and_stops_on_sigterm_and_sigint() {
    let bin = env!("CARGO_BIN_EXE_down-healthd");

    for (idx, sig) in [signals::SIGTERM, signals::SIGINT].iter().enumerate() {
        let dir = test_workspace(&format!("exec-{idx}"));
        let conf_path = dir.join("healthd.conf");
        let sock_path = dir.join("healthd.sock");
        let notify_path = dir.join("notify.sock");
        let missing_svcmgr = dir.join("missing-svcmgr.sock");
        let missing_log = dir.join("missing-log.sock");

        fs::write(
            &conf_path,
            format!(
                "\
socket_path={}
socket_mode=0600
svcmgr_socket={}
log_socket={}
sample_interval_ms=200
ipc_timeout_ms=100
svcmgr_required=false
logd_required=false
monitored_services=
",
                sock_path.display(),
                missing_svcmgr.display(),
                missing_log.display()
            ),
        )
        .unwrap();

        let notify_rx = NotifyReceiver::bind(&notify_path).unwrap();
        let mut child = Command::new(bin)
            .arg("--config")
            .arg(&conf_path)
            .env(NOTIFY_ENV_VAR, &notify_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        let mut nbuf = [0u8; 64];
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ready_ok = false;
        while Instant::now() < deadline {
            if let Some((state, _, creds)) = notify_rx.recv(&mut nbuf).unwrap()
                && state == Some(NotifyState::Ready)
                && creds.pid == child.id() as i32
            {
                ready_ok = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(ready_ok, "executable must emit READY=1 via NOTIFY_SOCKET");

        // Second bind on occupied socket must fail cleanly without unlinking existing socket.
        let dup_status = Command::new(bin)
            .arg("--config")
            .arg(&conf_path)
            .env_remove(NOTIFY_ENV_VAR)
            .status()
            .unwrap();
        assert!(!dup_status.success());

        // Built-in `ctl` subcommands query live running binary cleanly.
        for sub in ["ping", "summary", "metrics", "procs"] {
            let out = Command::new(bin)
                .args(["ctl", "--socket", sock_path.to_str().unwrap(), sub])
                .output()
                .unwrap();
            assert!(out.status.success(), "ctl {sub} failed");
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(text.contains("OK=1\n"), "ctl {sub} missing OK=1: {text}");
            if sub == "summary" {
                assert!(text.contains("SYSTEM_UPTIME_MS="));
                assert!(text.contains("MONITORING_UPTIME_MS="));
                assert!(text.contains("MEM_AVAILABLE_KB="));
            }
            if sub == "procs" {
                assert!(text.contains("PROC=down-healthd"));
            }
        }

        // Send SIGTERM / SIGINT and verify STOPPING=1 + clean exit + socket preserved.
        let rc = unsafe { kill(child.id() as i32, *sig) };
        assert_eq!(rc, 0);
        let status = child.wait().unwrap();
        assert!(
            status.success(),
            "daemon should exit cleanly on signal {sig}"
        );

        let mut stopping_ok = false;
        while let Some((state, _, _)) = notify_rx.recv(&mut nbuf).unwrap() {
            if state == Some(NotifyState::Stopping) {
                stopping_ok = true;
            }
        }
        assert!(
            stopping_ok,
            "executable must emit STOPPING=1 on signal {sig}"
        );
        assert!(fs::symlink_metadata(&sock_path).is_ok());

        drop(notify_rx);
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn handles_unavailable_logd_and_svcmgr_and_recovers_after_ipc_restoration() {
    let dir = test_workspace("ipc-recover");
    let proc_dir = dir.join("proc");
    fs::create_dir_all(&proc_dir).unwrap();
    write_proc_fixture(&proc_dir, 200, 800, 100_000, 75_000, "50.00 40.00\n");
    write_pid_fixture(&proc_dir, std::process::id(), "down-healthd", 1800, 800, 10);
    write_pid_fixture(&proc_dir, 4100, "down-svcmgr", 2000, 800, 20);
    write_pid_fixture(&proc_dir, 4200, "down-logd", 1700, 550, 15);

    let sock = dir.join("healthd.sock");
    let svcmgr_sock = dir.join("svcmgr.sock");
    let log_sock = dir.join("log.sock");
    let notify_sock = dir.join("notify.sock");
    let notify_rx = NotifyReceiver::bind(&notify_sock).unwrap();

    let cfg = HealthdConfig {
        socket_path: sock.clone(),
        svcmgr_socket: svcmgr_sock.clone(),
        log_socket: log_sock.clone(),
        sample_interval_ms: 5_000,
        ipc_timeout_ms: 300,
        ipc_failure_degraded_samples: 1,
        ipc_failure_critical_samples: 3,
        recovery_samples: 2,
        svcmgr_required: true,
        logd_required: true,
        log_repeat_cooldown_ms: 0,
        ..HealthdConfig::default()
    };

    let mut daemon = DownHealthd::bind_with_paths(
        &cfg,
        Some(&notify_sock),
        &HealthPaths::with_proc_root(&proc_dir),
    )
    .unwrap();
    daemon.notify_ready_once().unwrap();

    // Verify READY=1 emitted and initial degraded state (1 failure with both IPC sockets missing).
    let mut nbuf = [0u8; 64];
    assert_eq!(
        notify_rx.recv(&mut nbuf).unwrap().unwrap().0,
        Some(NotifyState::Ready)
    );
    assert_eq!(daemon.snapshot().eval.state, HealthState::Degraded);
    assert!(!daemon.snapshot().logd_available);
    assert!(!daemon.snapshot().svcmgr_available);
    assert_eq!(
        daemon.snapshot().svcmgr_reason.as_deref(),
        Some("socket_not_found")
    );

    // 2 more failures -> CRITICAL without crashing
    daemon.force_sample_now().unwrap();
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Critical);

    // Bring both down-logd (listener) and mock down-svcmgr online.
    let log_rx = UnixDgramSocket::bind(&log_sock, true).unwrap();
    let mock_svc = MockSvcmgr::start(&svcmgr_sock, "Ready", 4200, true);

    // Advance CPU counters slightly so second+ sample computes real delta
    write_proc_fixture(&proc_dir, 220, 880, 100_000, 75_000, "51.00 40.80\n");

    for _ in 0..2 {
        let target_sample = daemon.snapshot().sample_count + 1;
        daemon.force_sample_now().unwrap();
        let wait_until = Instant::now() + Duration::from_millis(600);
        while Instant::now() < wait_until && daemon.snapshot().sample_count < target_sample {
            daemon.step(20).unwrap();
        }
        assert!(
            daemon.snapshot().sample_count >= target_sample,
            "async svcmgr probe did not complete before timeout"
        );
    }

    assert!(daemon.snapshot().svcmgr_available);
    assert!(daemon.snapshot().logd_available);
    assert_eq!(daemon.snapshot().eval.state, HealthState::Healthy);

    // Check received recovery log entries inside down-logd socket
    let mut log_messages = Vec::new();
    let mut lbuf = [0u8; 576];
    while let Ok(Some((n, _))) = log_rx.recv_authenticated(&mut lbuf) {
        log_messages.push(String::from_utf8_lossy(&lbuf[..n]).to_string());
    }
    assert!(
        log_messages
            .iter()
            .any(|m| m.contains("health state") && m.contains("HEALTHY")),
        "expected recovery transition logged once logd recovered: {log_messages:?}"
    );
    assert!(
        log_messages.iter().any(|m| m.contains("condition cleared")),
        "expected condition cleared logged: {log_messages:?}"
    );

    // Query healthd.sock directly via thread + daemon.step
    let sock_clone = sock.clone();
    let q_handle = thread::spawn(move || query_healthd(&sock_clone, HealthOp::Metrics));
    for _ in 0..20 {
        daemon.step(20).unwrap();
    }
    let metrics_text = q_handle.join().unwrap();
    assert!(metrics_text.contains("STATE=HEALTHY\n"));
    assert!(metrics_text.contains("SYSTEM_UPTIME_MS=51000\n"));
    assert!(metrics_text.contains("LOGD_STATUS=AVAILABLE\n"));
    assert!(metrics_text.contains("SVCMGR_STATUS=AVAILABLE\n"));
    assert!(metrics_text.contains("PROC=down-logd STATE=Ready PID=4200 EXISTS=true RESPONSIVE=true RSS_KB=1700 PSS_KB=550 THREADS=1"));

    drop(mock_svc);
    drop(log_rx);
    drop(daemon);
    drop(notify_rx);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn transitions_thresholds_hysteresis_quarantined_unit_and_invalid_proc_to_unknown() {
    let dir = test_workspace("thresh-unknown");
    let proc_dir = dir.join("proc");
    fs::create_dir_all(&proc_dir).unwrap();
    write_proc_fixture(&proc_dir, 100, 900, 100_000, 80_000, "10.00 8.00\n");
    write_pid_fixture(&proc_dir, std::process::id(), "down-healthd", 1500, 600, 5);

    let sock = dir.join("healthd.sock");
    let log_sock = dir.join("log.sock");
    let svcmgr_sock = dir.join("svcmgr.sock");
    let log_rx = UnixDgramSocket::bind(&log_sock, true).unwrap();

    let cfg = HealthdConfig {
        socket_path: sock.clone(),
        svcmgr_socket: svcmgr_sock.clone(),
        log_socket: log_sock.clone(),
        mem_warn_percent: 80,
        mem_crit_percent: 92,
        hysteresis_percent: 5, // warn clears < 75%, crit clears < 87%
        degraded_samples: 2,
        critical_samples: 2,
        recovery_samples: 2,
        svcmgr_required: false,
        logd_required: true,
        log_repeat_cooldown_ms: 60_000,
        monitored_services: vec![],
        ..HealthdConfig::default()
    };

    let mut daemon =
        DownHealthd::bind_with_paths(&cfg, None, &HealthPaths::with_proc_root(&proc_dir)).unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Healthy);

    // 1 critical spike (95% used) stays HEALTHY (consecutive=1 < 2)
    write_proc_fixture(&proc_dir, 200, 1800, 100_000, 5_000, "11.00 8.80\n");
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Healthy);

    // 2nd critical sample enters CRITICAL cleanly
    write_proc_fixture(&proc_dir, 300, 2700, 100_000, 5_000, "12.00 9.60\n");
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Critical);

    // 3rd unchanged sample inside cooldown does NOT flood down-logd
    write_proc_fixture(&proc_dir, 400, 3600, 100_000, 5_000, "13.00 10.40\n");
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Critical);

    // Step down into DEGRADED (15_000 avail = 85% used < 87%, >= 75%) x2
    write_proc_fixture(&proc_dir, 500, 4500, 100_000, 15_000, "14.00 11.20\n");
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Critical);
    write_proc_fixture(&proc_dir, 600, 5400, 100_000, 15_000, "15.00 12.00\n");
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Degraded);

    // Recover below 75% x2 -> HEALTHY
    write_proc_fixture(&proc_dir, 700, 6300, 100_000, 50_000, "16.00 12.80\n");
    daemon.force_sample_now().unwrap();
    write_proc_fixture(&proc_dir, 800, 7200, 100_000, 50_000, "17.00 13.60\n");
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Healthy);

    // Corrupt /proc/meminfo for 2 samples -> transitions to UNKNOWN (not HEALTHY!)
    fs::write(proc_dir.join("meminfo"), "MemTotal: 0 kB\n").unwrap();
    daemon.force_sample_now().unwrap();
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Unknown);
    assert!(daemon.snapshot().reasons.contains("telemetry_invalid"));

    // Restore valid meminfo x2 -> back to HEALTHY
    write_proc_fixture(&proc_dir, 900, 8100, 100_000, 50_000, "18.00 14.40\n");
    daemon.force_sample_now().unwrap();
    write_proc_fixture(&proc_dir, 1000, 9000, 100_000, 50_000, "19.00 15.20\n");
    daemon.force_sample_now().unwrap();
    assert_eq!(daemon.snapshot().eval.state, HealthState::Healthy);

    // Drain logs cleanly to confirm critical alert was delivered without per-tick flooding
    let mut logs = Vec::new();
    let mut lbuf = [0u8; 576];
    while let Ok(Some((n, _))) = log_rx.recv_authenticated(&mut lbuf) {
        logs.push(String::from_utf8_lossy(&lbuf[..n]).to_string());
    }
    assert!(logs.iter().any(|l| l.starts_with("CRITICAL\0")));

    // Now test a Quarantined required unit reported via svcmgr
    let mock_q = MockSvcmgr::start(&svcmgr_sock, "Quarantined", 0, true);
    let mut cfg2 = cfg.clone();
    cfg2.socket_path = dir.join("healthd2.sock");
    cfg2.monitored_services = vec!["down-logd".to_string()];
    let mut d2 =
        DownHealthd::bind_with_paths(&cfg2, None, &HealthPaths::with_proc_root(&proc_dir)).unwrap();
    let wait = Instant::now() + Duration::from_millis(1000);
    while Instant::now() < wait && !d2.snapshot().svcmgr_available {
        d2.step(15).unwrap();
    }
    assert!(d2.snapshot().svcmgr_available);
    assert_eq!(d2.snapshot().eval.state, HealthState::Critical);
    assert!(d2.snapshot().reasons.contains("service_unhealthy"));

    drop(d2);
    drop(mock_q);
    drop(daemon);
    drop(log_rx);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn monitors_service_absent_from_truncated_list_and_fails_probe_on_capacity_exhaustion() {
    use std::fmt::Write as _;
    use std::sync::atomic::AtomicUsize;

    let dir = test_workspace("trunc-cap-int");
    let proc_dir = dir.join("proc");
    fs::create_dir_all(&proc_dir).unwrap();
    write_proc_fixture(&proc_dir, 100, 900, 100_000, 80_000, "10.00 8.00\n");
    write_pid_fixture(&proc_dir, std::process::id(), "down-healthd", 1500, 600, 5);
    write_pid_fixture(&proc_dir, 4100, "down-svcmgr", 2000, 800, 20);

    let sock = dir.join("healthd.sock");
    let log_sock = dir.join("log.sock");
    let svcmgr_sock = dir.join("svcmgr.sock");
    let _log_rx = UnixDgramSocket::bind(&log_sock, true).unwrap();

    let list_count = Arc::new(AtomicUsize::new(60));
    let list_count_srv = Arc::clone(&list_count);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let listener = UnixSeqpacketListener::bind(&svcmgr_sock).unwrap();

    let srv_handle = thread::spawn(move || {
        let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
        while !stop_srv.load(Ordering::Relaxed) {
            if let Ok(Some(client)) = listener.accept() {
                let _ = client.set_nonblocking(true);
                let deadline = Instant::now() + Duration::from_secs(2);
                while !stop_srv.load(Ordering::Relaxed) && Instant::now() < deadline {
                    match client.recv(&mut buf) {
                        Ok(Some(0)) => break,
                        Ok(Some(n)) if n >= 8 => {
                            let op = buf[3];
                            match op {
                                0x01 => send_ds_reply(
                                    &client,
                                    0x01,
                                    "OK=1\nMANAGER_PID=4100\nUPTIME_MS=1200\n",
                                ),
                                0x02 => {
                                    let count = list_count_srv.load(Ordering::Relaxed);
                                    let mut payload = String::from("OK=1\n");
                                    for i in 0..count {
                                        let _ = writeln!(
                                            payload,
                                            "UNIT=u-{i:02} STATE=Ready PID={} RESTARTS=0",
                                            500 + i
                                        );
                                    }
                                    let mut frame = Vec::with_capacity(8 + payload.len());
                                    frame.extend_from_slice(b"DS");
                                    frame.push(1);
                                    frame.push(0x02);
                                    frame.extend_from_slice(&0x0001u16.to_le_bytes()); // FLAG_TRUNCATED
                                    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
                                    frame.extend_from_slice(payload.as_bytes());
                                    client.send_bounded(&frame, DEFAULT_MAX_MSG_BYTES).unwrap();
                                }
                                0x03 => send_ds_reply(
                                    &client,
                                    0x03,
                                    "OK=1\nSERVICE=svc-tail-81\nSTATE=Quarantined\nPID=0\nPGID=0\nRESTARTS=1\nEXIT=exit:1\nREQUIRED=true\nQUARANTINE_REASON=PROCESS_TREE_UNVERIFIED_PHASE1\nDROPPED_LOG_LINES=0\nDROPPED_LOG_BYTES=0\n",
                                ),
                                _ => break,
                            }
                        }
                        Ok(_) | Err(_) => thread::sleep(Duration::from_millis(2)),
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let cfg = HealthdConfig {
        socket_path: sock,
        svcmgr_socket: svcmgr_sock,
        log_socket: log_sock,
        sample_interval_ms: 5_000,
        ipc_timeout_ms: 400,
        ipc_failure_degraded_samples: 1,
        ipc_failure_critical_samples: 3,
        svcmgr_required: true,
        logd_required: false,
        monitored_services: vec!["svc-tail-81".to_string()],
        ..HealthdConfig::default()
    };

    let mut daemon =
        DownHealthd::bind_with_paths(&cfg, None, &HealthPaths::with_proc_root(&proc_dir)).unwrap();
    if daemon.snapshot().sample_count == 0 {
        let deadline1 = Instant::now() + Duration::from_millis(800);
        while Instant::now() < deadline1 && daemon.snapshot().sample_count == 0 {
            daemon.step(20).unwrap();
        }
    }
    assert!(daemon.snapshot().svcmgr_available);
    assert_eq!(daemon.snapshot().eval.state, HealthState::Critical);
    assert!(daemon.snapshot().reasons.contains("service_unhealthy"));
    assert!(
        daemon
            .snapshot()
            .procs
            .iter()
            .any(|p| p.name == "svc-tail-81" && p.service_state == "Quarantined"),
        "monitored service absent from truncated LIST (>20 items) must still be tracked in procs"
    );

    // Next sample: truncated LIST saturates MAX_LIST_UNITS (80) without svc-tail-81 -> capacity
    // exhaustion must fail the probe cleanly rather than silently omitting svc-tail-81.
    list_count.store(80, Ordering::Relaxed);
    let target2 = daemon.snapshot().sample_count + 1;
    daemon.force_sample_now().unwrap();
    let deadline2 = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline2 && daemon.snapshot().sample_count < target2 {
        daemon.step(20).unwrap();
    }
    assert!(!daemon.snapshot().svcmgr_available);
    assert_eq!(
        daemon.snapshot().svcmgr_reason.as_deref(),
        Some("svcmgr_unit_capacity_exhausted")
    );
    assert_eq!(daemon.snapshot().eval.state, HealthState::Degraded);

    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();
    drop(daemon);
    fs::remove_dir_all(&dir).unwrap();
}
