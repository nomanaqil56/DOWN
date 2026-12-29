use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use down_logd::protocol::MAX_DATAGRAM_BYTES;
use down_logd::storage::file_mode_bits;
use down_logd::{DownLogd, LogdConfig, Severity};
use down_runtime::error::DownError;
use down_runtime::event::signals;
use down_runtime::ipc::{UnixDgramSocket, UnixSeqpacketListener};
use down_runtime::notify::{NotifyReceiver, NotifyState};

unsafe extern "C" {
    fn raise(sig: i32) -> i32;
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

    // 2. Write cap saturation records write_errors safely and SIGINT exits cleanly.
    let tiny_cap_cfg = LogdConfig {
        socket_path: sock_path.clone(),
        log_file: log_path.clone(),
        log_file_mode: 0o600,
        max_file_bytes: 120,
    };
    let mut daemon = DownLogd::bind(&tiny_cap_cfg, Some(&missing_notify)).unwrap();
    let client = UnixDgramSocket::unbound().unwrap();

    client.send_to(b"INFO\0svc\0first-ok", &sock_path).unwrap();
    client
        .send_to(
            b"INFO\0svc\0second-message-exceeds-120-byte-file-cap-cleanly-without-panic",
            &sock_path,
        )
        .unwrap();

    assert!(daemon.step(1000).unwrap());
    assert_eq!(daemon.stats().accepted, 1);
    assert_eq!(daemon.stats().write_errors, 1);

    assert_eq!(unsafe { raise(signals::SIGINT) }, 0);
    let stats = daemon.run().unwrap();
    assert_eq!(stats.exit_signal, Some(signals::SIGINT as u32));
    assert!(fs::metadata(&log_path).unwrap().len() <= 120);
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
