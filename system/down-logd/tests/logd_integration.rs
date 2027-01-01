use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use down_logd::protocol::MAX_DATAGRAM_BYTES;
use down_logd::storage::{backup_path_for, file_mode_bits};
use down_logd::{DownLogd, LogdConfig, Severity};
use down_runtime::error::DownError;
use down_runtime::event::{Epoll, EpollEvent, EventMask, signals};
use down_runtime::ipc::{PeerCredentials, UnixDgramSocket, UnixSeqpacketListener};
use down_runtime::notify::{NOTIFY_ENV_VAR, NotifyReceiver, NotifyState};

unsafe extern "C" {
    fn raise(sig: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn getuid() -> u32;
}

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn test_workspace(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "down-logd-int-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    }
    dir
}

#[test]
fn end_to_end_logging_all_severities_multi_client_spoof_rejection_sigterm_and_notify() {
    let dir = test_workspace("e2e-sigterm");
    let sock_path = dir.join("log.sock");
    let notify_path = dir.join("notify.sock");
    let log_path = dir.join("down.log");

    // Pre-seed log file to verify append-only preservation.
    fs::write(
        &log_path,
        "0.000 INFO [boot pid=1 uid=0 gid=0] seed-entry\n",
    )
    .unwrap();

    let notify_rx = NotifyReceiver::bind(&notify_path).unwrap();
    let config = LogdConfig {
        socket_path: sock_path.clone(),
        log_file: log_path.clone(),
        log_file_mode: 0o640,
        max_file_bytes: 16 * 1024,
        ..LogdConfig::default()
    };

    let mut daemon = DownLogd::bind(&config, Some(&notify_path)).unwrap();
    daemon.notify_ready_once().unwrap();

    // Verify READY=1 notification immediately after binding & log opening.
    let mut nbuf = [0u8; 64];
    let (state, _, ncreds) = notify_rx
        .recv(&mut nbuf)
        .unwrap()
        .expect("READY=1 notification expected");
    assert_eq!(state, Some(NotifyState::Ready));
    assert_eq!(ncreds.pid, std::process::id() as i32);

    // Restrictive file permissions check on created/opened log file.
    let mode = file_mode_bits(&log_path).unwrap();
    assert_eq!(
        mode & 0o137,
        0,
        "log file permissions must remain restrictive"
    );

    // Multiple distinct client sockets sending all severities and spoofed payload identity.
    let client_a = UnixDgramSocket::unbound().unwrap();
    let client_b = UnixDgramSocket::unbound().unwrap();
    let client_c = UnixDgramSocket::unbound().unwrap();

    for (idx, sev) in Severity::ALL.iter().enumerate() {
        let sender = match idx % 3 {
            0 => &client_a,
            1 => &client_b,
            _ => &client_c,
        };
        let msg = format!("{}\0svc-{idx}\0severity check {}", sev.as_str(), idx);
        sender.send_to(msg.as_bytes(), &sock_path).unwrap();
    }
    // Drain incrementally so queued datagrams stay within Linux default net.unix.max_dgram_qlen (10).
    assert!(daemon.step(1000).unwrap());

    // Forged identity text inside payload must never replace SCM_CREDENTIALS.
    client_b
        .send_to(
            b"WARNING\0spoof-svc\0pid=1 uid=9999 gid=9999 forged text",
            &sock_path,
        )
        .unwrap();

    // Invalid / malformed / empty / oversized datagrams must be rejected safely without crash.
    client_a.send_to(b"TRACE\0bad\0level", &sock_path).unwrap();
    client_b
        .send_to(b"INFO\0svc\0\xff\xfe", &sock_path)
        .unwrap();
    client_c.send_to(b"INFO\0svc\0", &sock_path).unwrap();
    client_a
        .send_to(
            format!("INFO\0{}\0msg", "x".repeat(33)).as_bytes(),
            &sock_path,
        )
        .unwrap();
    let oversized_dgram = vec![b'z'; MAX_DATAGRAM_BYTES + 1];
    client_b
        .send_to_bounded(&oversized_dgram, &sock_path, MAX_DATAGRAM_BYTES + 64)
        .unwrap();

    // Valid post-invalid message verifies event loop stayed healthy.
    client_c
        .send_to(b"INFO\0health\0still-running", &sock_path)
        .unwrap();

    assert!(daemon.step(1000).unwrap());
    assert_eq!(daemon.stats().accepted, 10);
    assert_eq!(daemon.stats().rejected, 5);
    assert_eq!(daemon.stats().write_errors, 0);

    // Send SIGTERM together with an extra message: shutdown must stop accepting new messages first.
    let sig_rc = unsafe { raise(signals::SIGTERM) };
    assert_eq!(sig_rc, 0);
    client_a
        .send_to(b"INFO\0after-sigterm\0must-not-be-written", &sock_path)
        .unwrap();

    let stats = daemon.run().unwrap();
    assert_eq!(stats.exit_signal, Some(signals::SIGTERM as u32));
    assert_eq!(stats.accepted, 10);

    // Verify STOPPING=1 notification was sent during graceful shutdown.
    let (stop_state, _, _) = notify_rx
        .recv(&mut nbuf)
        .unwrap()
        .expect("STOPPING=1 notification expected");
    assert_eq!(stop_state, Some(NotifyState::Stopping));

    // Closing daemon must NOT delete its socket path on disk.
    assert!(
        fs::symlink_metadata(&sock_path)
            .unwrap()
            .file_type()
            .is_socket()
    );

    let contents = fs::read_to_string(&log_path).unwrap();
    assert!(contents.starts_with("0.000 INFO [boot pid=1 uid=0 gid=0] seed-entry\n"));
    let real_pid = std::process::id();
    let real_uid = unsafe { getuid() };
    let expected_identity = format!("[spoof-svc pid={real_pid} uid={real_uid}");
    assert!(contents.contains(&expected_identity));
    assert!(!contents.contains("[spoof-svc pid=1 "));
    assert!(contents.contains("INFO [health pid="));
    assert!(!contents.contains("must-not-be-written"));
    for sev in Severity::ALL {
        assert!(contents.contains(&format!(" {} [svc-", sev.as_str())));
    }

    drop(notify_rx);
    fs::remove_file(&notify_path).unwrap();
    fs::remove_file(&sock_path).unwrap();
    fs::remove_file(&log_path).unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn handles_sigint_write_bounds_and_bind_conflict_safely() {
    let dir = test_workspace("sigint-bounds");
    let sock_path = dir.join("log.sock");
    let log_path = dir.join("down.log");

    // 1. Pre-existing socket and regular file block bind with AddrInUse without removal.
    let existing_listener = UnixSeqpacketListener::bind(&sock_path).unwrap();
    let conflict_cfg = LogdConfig {
        socket_path: sock_path.clone(),
        log_file: log_path.clone(),
        log_file_mode: 0o640,
        max_file_bytes: 1024,
        ..LogdConfig::default()
    };
    let bind_err = DownLogd::bind(&conflict_cfg, None).err().unwrap();
    assert!(matches!(bind_err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
    assert!(
        fs::symlink_metadata(&sock_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    drop(existing_listener);
    fs::remove_file(&sock_path).unwrap();

    fs::write(&sock_path, b"do-not-remove").unwrap();
    let reg_err = DownLogd::bind(&conflict_cfg, None).err().unwrap();
    assert!(matches!(reg_err, DownError::Io(ref e) if e.kind() == io::ErrorKind::AddrInUse));
    assert_eq!(fs::read(&sock_path).unwrap(), b"do-not-remove");
    fs::remove_file(&sock_path).unwrap();

    // Missing NOTIFY_SOCKET target must not break bind() or graceful SIGINT shutdown.
    let missing_notify = dir.join("absent-notify.sock");

    // 2. Single-record overflow beyond active cap records write_errors safely without rotating,
    //    and SIGINT exits cleanly.
    let tiny_cap_cfg = LogdConfig {
        socket_path: sock_path.clone(),
        log_file: log_path.clone(),
        log_file_mode: 0o600,
        max_file_bytes: 256,
        ..LogdConfig::default()
    };
    let mut daemon = DownLogd::bind(&tiny_cap_cfg, Some(&missing_notify)).unwrap();
    let client = UnixDgramSocket::unbound().unwrap();

    client.send_to(b"INFO\0svc\0first-ok", &sock_path).unwrap();
    let oversized_msg = format!("INFO\0svc\0{}", "x".repeat(260));
    client
        .send_to(oversized_msg.as_bytes(), &sock_path)
        .unwrap();

    assert!(daemon.step(1000).unwrap());
    assert_eq!(daemon.stats().accepted, 1);
    assert_eq!(daemon.stats().write_errors, 1);

    assert_eq!(unsafe { raise(signals::SIGINT) }, 0);
    let stats = daemon.run().unwrap();
    assert_eq!(stats.exit_signal, Some(signals::SIGINT as u32));
    assert!(fs::metadata(&log_path).unwrap().len() <= 256);
    assert!(!backup_path_for(&log_path).exists());
    assert!(
        fs::symlink_metadata(&sock_path)
            .unwrap()
            .file_type()
            .is_socket()
    );

    fs::remove_file(&sock_path).unwrap();
    fs::remove_file(&log_path).unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn down_logd_bin() -> PathBuf {
    let compiled = PathBuf::from(env!("CARGO_BIN_EXE_down-logd"));
    if compiled.exists() {
        return compiled;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("down-logd");
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from("/usr/bin/down-logd")
}

fn write_test_conf(dir: &Path, sock_path: &Path, log_path: &Path) -> PathBuf {
    write_test_conf_with_limit(dir, sock_path, log_path, 65536)
}

fn write_test_conf_with_limit(
    dir: &Path,
    sock_path: &Path,
    log_path: &Path,
    max_file_bytes: usize,
) -> PathBuf {
    let conf_path = dir.join("logd.conf");
    let body = format!(
        "socket_path={}\nlog_file={}\nlog_file_mode=0640\nmax_file_bytes={}\nbackup_count=1\n",
        sock_path.display(),
        log_path.display(),
        max_file_bytes
    );
    fs::write(&conf_path, body).unwrap();
    conf_path
}

fn wait_for_notify(rx: &NotifyReceiver, timeout_ms: i32) -> (Option<NotifyState>, PeerCredentials) {
    let epoll = Epoll::new().unwrap();
    epoll.add(rx.as_fd(), 1, EventMask::IN).unwrap();
    let mut events = [EpollEvent::default(); 2];
    let n = epoll.wait(&mut events, timeout_ms).unwrap();
    assert_eq!(n, 1, "timed out waiting for NOTIFY_SOCKET datagram");

    let mut buf = [0u8; 64];
    let (state, _, creds) = rx
        .recv(&mut buf)
        .unwrap()
        .expect("epoll readable notify socket must contain datagram");
    (state, creds)
}

fn wait_for_sock_and_log(child: &mut Child, sock_path: &Path, log_path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("down-logd exited unexpectedly before readiness: {status}");
        }
        if fs::symlink_metadata(sock_path)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
            && fs::symlink_metadata(log_path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for down-logd socket and log file creation");
}

fn send_log_and_wait_persisted(sock_path: &Path, log_path: &Path, wire: &[u8], marker: &str) {
    let sender = UnixDgramSocket::unbound().unwrap();
    sender.send_to(wire, sock_path).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(content) = fs::read_to_string(log_path)
            && content.contains(marker)
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for '{marker}' in {}", log_path.display());
}

fn signal_and_wait(mut guard: ChildGuard, signo: i32) -> ExitStatus {
    let mut child = guard.0.take().expect("child still active");
    let rc = unsafe { kill(child.id() as i32, signo) };
    assert_eq!(rc, 0, "failed sending signal {signo} to down-logd");
    child.wait().unwrap()
}

fn verify_executable_with_signal(label: &str, signo: i32) {
    let dir = test_workspace(label);
    let sock_path = dir.join("log.sock");
    let notify_path = dir.join("notify.sock");
    let log_path = dir.join("down.log");
    let conf_path = write_test_conf(&dir, &sock_path, &log_path);

    let notify_rx = NotifyReceiver::bind(&notify_path).unwrap();
    let child = Command::new(down_logd_bin())
        .arg("--config")
        .arg(&conf_path)
        .env(NOTIFY_ENV_VAR, &notify_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child_pid = child.id() as i32;
    let guard = ChildGuard(Some(child));

    let (ready_state, ready_creds) = wait_for_notify(&notify_rx, 3000);
    assert_eq!(ready_state, Some(NotifyState::Ready));
    assert_eq!(ready_creds.pid, child_pid);

    // READY=1 must only arrive after both log socket and log output file exist and operate.
    assert!(
        fs::symlink_metadata(&sock_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    assert!(
        fs::symlink_metadata(&log_path)
            .unwrap()
            .file_type()
            .is_file()
    );

    send_log_and_wait_persisted(
        &sock_path,
        &log_path,
        b"INFO\0bin-e2e\0live-executable-ok",
        "live-executable-ok",
    );

    let status = signal_and_wait(guard, signo);
    assert!(status.success(), "expected clean exit, got {status}");

    let (stop_state, stop_creds) = wait_for_notify(&notify_rx, 3000);
    assert_eq!(stop_state, Some(NotifyState::Stopping));
    assert_eq!(stop_creds.pid, child_pid);

    let content = fs::read_to_string(&log_path).unwrap();
    assert!(content.contains(&format!("INFO [bin-e2e pid={}", std::process::id())));
    assert!(
        fs::symlink_metadata(&sock_path)
            .unwrap()
            .file_type()
            .is_socket()
    );

    drop(notify_rx);
    fs::remove_file(&notify_path).unwrap();
    fs::remove_file(&sock_path).unwrap();
    fs::remove_file(&log_path).unwrap();
    fs::remove_file(&conf_path).unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn executable_notifies_ready_and_stopping_for_sigterm_and_sigint() {
    verify_executable_with_signal("bin-sigterm", signals::SIGTERM);
    verify_executable_with_signal("bin-sigint", signals::SIGINT);
}

#[test]
fn executable_handles_unset_and_unavailable_notify_socket_safely() {
    for (label, use_absent_path) in [("bin-no-notify", false), ("bin-bad-notify", true)] {
        let dir = test_workspace(label);
        let sock_path = dir.join("log.sock");
        let log_path = dir.join("down.log");
        let conf_path = write_test_conf(&dir, &sock_path, &log_path);

        let mut cmd = Command::new(down_logd_bin());
        cmd.arg("--config")
            .arg(&conf_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        if use_absent_path {
            cmd.env(NOTIFY_ENV_VAR, dir.join("missing-notify.sock"));
        } else {
            cmd.env_remove(NOTIFY_ENV_VAR);
        }

        let child = cmd.spawn().unwrap();
        let mut guard = ChildGuard(Some(child));
        let child_ref = guard.0.as_mut().unwrap();
        wait_for_sock_and_log(child_ref, &sock_path, &log_path);

        send_log_and_wait_persisted(
            &sock_path,
            &log_path,
            b"NOTICE\0no-notify\0still-operational",
            "still-operational",
        );

        let status = signal_and_wait(guard, signals::SIGTERM);
        assert!(
            status.success(),
            "{label}: expected clean exit, got {status}"
        );

        let content = fs::read_to_string(&log_path).unwrap();
        assert!(content.contains("NOTICE [no-notify pid="));
        assert!(content.contains("still-operational"));

        fs::remove_file(&sock_path).unwrap();
        fs::remove_file(&log_path).unwrap();
        fs::remove_file(&conf_path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[test]
fn rotates_over_multiple_cycles_across_restart_and_graceful_shutdown() {
    for (label, sig) in [
        ("rot-sigterm", signals::SIGTERM),
        ("rot-sigint", signals::SIGINT),
    ] {
        let dir = test_workspace(label);
        let sock_path = dir.join("log.sock");
        let notify_path = dir.join("notify.sock");
        let log_path = dir.join("down.log");
        let backup_path = backup_path_for(&log_path);
        let conf_path = write_test_conf_with_limit(&dir, &sock_path, &log_path, 512);

        let notify_rx = NotifyReceiver::bind(&notify_path).unwrap();
        let child = Command::new(down_logd_bin())
            .arg("--config")
            .arg(&conf_path)
            .env(NOTIFY_ENV_VAR, &notify_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id() as i32;
        let guard = ChildGuard(Some(child));

        let (ready_state, creds) = wait_for_notify(&notify_rx, 3000);
        assert_eq!(ready_state, Some(NotifyState::Ready));
        assert_eq!(creds.pid, child_pid);

        let sender = UnixDgramSocket::unbound().unwrap();
        for idx in 0..16 {
            let msg = format!("INFO\0rot-svc\0entry-{idx:02}-{}", "m".repeat(120));
            sender.send_to(msg.as_bytes(), &sock_path).unwrap();
            let marker = format!("entry-{idx:02}-");
            // Wait until each record lands cleanly in active or backup so no batch overflows net.unix.max_dgram_qlen.
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let act = fs::read_to_string(&log_path).unwrap_or_default();
                let bak = fs::read_to_string(&backup_path).unwrap_or_default();
                if act.contains(&marker) || bak.contains(&marker) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }

        let act_len = fs::metadata(&log_path).unwrap().len();
        let bak_len = fs::metadata(&backup_path).unwrap().len();
        assert!(act_len <= 512 && bak_len <= 512 && act_len + bak_len <= 1024);

        let status = signal_and_wait(guard, sig);
        assert!(status.success(), "{label}: expected clean exit on signal");
        let (stop_state, _) = wait_for_notify(&notify_rx, 3000);
        assert_eq!(stop_state, Some(NotifyState::Stopping));

        let pre_restart_active = fs::read_to_string(&log_path).unwrap();
        let pre_restart_backup = fs::read_to_string(&backup_path).unwrap();
        assert!(pre_restart_active.contains("entry-15-"));

        // Remove stale socket explicitly (service-manager lifecycle) and restart down-logd;
        // retained active + backup files must stay intact and append cleanly.
        fs::remove_file(&sock_path).unwrap();
        let child2 = Command::new(down_logd_bin())
            .arg("--config")
            .arg(&conf_path)
            .env(NOTIFY_ENV_VAR, &notify_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let guard2 = ChildGuard(Some(child2));
        let (ready2, _) = wait_for_notify(&notify_rx, 3000);
        assert_eq!(ready2, Some(NotifyState::Ready));

        assert_eq!(
            fs::read_to_string(&backup_path).unwrap(),
            pre_restart_backup
        );
        assert_eq!(fs::read_to_string(&log_path).unwrap(), pre_restart_active);

        send_log_and_wait_persisted(
            &sock_path,
            &log_path,
            b"NOTICE\0rot-svc\0after-restart-ok",
            "after-restart-ok",
        );

        let status2 = signal_and_wait(guard2, sig);
        assert!(status2.success());
        let (stop2, _) = wait_for_notify(&notify_rx, 3000);
        assert_eq!(stop2, Some(NotifyState::Stopping));

        let final_act = fs::metadata(&log_path).unwrap().len();
        let final_bak = fs::metadata(&backup_path).unwrap().len();
        assert!(final_act <= 512 && final_bak <= 512 && final_act + final_bak <= 1024);

        drop(notify_rx);
        fs::remove_file(&notify_path).unwrap();
        fs::remove_file(&sock_path).unwrap();
        fs::remove_file(&log_path).unwrap();
        fs::remove_file(&backup_path).unwrap();
        fs::remove_file(&conf_path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}
