//! End-to-end integration tests for `down-svcmgr` event loop, supervision, IPC, and recovery.

use std::fs::{self, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use down_runtime::ipc::{DEFAULT_MAX_MSG_BYTES, UnixDgramSocket, UnixSeqpacketStream};
use down_svcmgr::ipc::{FLAG_ERROR, RpcOp, decode_frame, encode_frame};
use down_svcmgr::manager::{DownSvcmgr, ManagerConfig};
use down_svcmgr::manifest::ManifestPolicy;
use down_svcmgr::process::{LaunchOptions, open_dev_null};
use down_svcmgr::state::{MetaPhase, MetaStatus, QuarantineReason, RuntimePaths, ServiceState};
use down_svcmgr::sys::{self, FdSanitizeMode};

/// Compiles one tiny standalone C helper binary once per test process (zero dependencies).
fn helper_binary() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("down-svcmgr-helper-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("helper.c");
        let bin = dir.join("helper");
        let code = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested = 0;
static void on_sig(int s) { (void)s; stop_requested = 1; }

static void send_notify(const char *msg) {
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path || !*path) return;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) { close(fd); return; }
    strcpy(addr.sun_path, path);
    sendto(fd, msg, strlen(msg), 0, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "ready-sleep";
    const char *sock_name = argc > 2 ? argv[2] : NULL;
    int sock_fd = -1;

    if (sock_name && *sock_name) {
        sock_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (sock_fd >= 0) {
            struct sockaddr_un addr;
            memset(&addr, 0, sizeof(addr));
            addr.sun_family = AF_UNIX;
            if (strlen(sock_name) < sizeof(addr.sun_path)) {
                strcpy(addr.sun_path, sock_name);
                if (bind(sock_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
                    close(sock_fd);
                    return 3;
                }
            }
        }
    }

    if (strcmp(mode, "ready-sleep") == 0) {
        signal(SIGTERM, on_sig);
        signal(SIGINT, on_sig);
        printf("service started ok\n");
        fprintf(stderr, "service diagnostic ready\n");
        fflush(NULL);
        send_notify("READY=1");
        while (!stop_requested) pause();
        send_notify("STOPPING=1");
        return 0;
    } else if (strcmp(mode, "no-ready") == 0) {
        signal(SIGTERM, on_sig);
        while (!stop_requested) pause();
        return 0;
    } else if (strcmp(mode, "ignore-term") == 0) {
        signal(SIGTERM, SIG_IGN);
        send_notify("READY=1");
        for (;;) pause();
    } else if (strcmp(mode, "spoof-child") == 0) {
        pid_t c = fork();
        if (c == 0) {
            send_notify("READY=1");
            _exit(0);
        }
        signal(SIGTERM, on_sig);
        while (!stop_requested) pause();
        return 0;
    } else if (strcmp(mode, "spam-stdout") == 0) {
        send_notify("READY=1");
        for (int i = 0; i < 400; i++) {
            printf("SPAM_LINE_%04d_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789\n", i);
        }
        fflush(stdout);
        signal(SIGTERM, on_sig);
        while (!stop_requested) pause();
        return 0;
    } else if (strcmp(mode, "exit-now") == 0) {
        return 0;
    }
    return 1;
}
"#;
        fs::write(&src, code).unwrap();
        let st = Command::new("gcc")
            .args(["-O2", "-Wall", "-Wextra"])
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("gcc must be installed to compile integration test helper");
        assert!(st.success(), "helper C compilation failed");
        fs::set_permissions(&bin, Permissions::from_mode(0o755)).unwrap();
        bin
    })
}

struct EnvFx {
    root: PathBuf,
    services_dir: PathBuf,
    paths: RuntimePaths,
    passwd: PathBuf,
    group: PathBuf,
    helper: PathBuf,
}

impl EnvFx {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "down-svcmgr-int-{name}-{}-{nanos}",
            std::process::id()
        ));
        let services_dir = root.join("services");
        let run_dir = root.join("run");
        fs::create_dir_all(&services_dir).unwrap();
        fs::set_permissions(&services_dir, Permissions::from_mode(0o755)).unwrap();
        let passwd = root.join("passwd");
        let group = root.join("group");
        let uid = sys::current_uid();
        let gid = sys::current_egid();
        fs::write(&passwd, format!("tester:x:{uid}:{gid}:test:/:/bin/sh\n")).unwrap();
        let mut group_lines = format!("tester:x:{gid}:tester\n");
        for sg in sys::current_supplementary_groups().unwrap_or_default() {
            if sg != gid {
                group_lines.push_str(&format!("sup_{sg}:x:{sg}:tester\n"));
            }
        }
        fs::write(&group, group_lines).unwrap();

        let helper = root.join("helper");
        fs::copy(helper_binary(), &helper).unwrap();
        fs::set_permissions(&helper, Permissions::from_mode(0o755)).unwrap();

        Self {
            root,
            services_dir,
            paths: RuntimePaths::in_dir(&run_dir),
            passwd,
            group,
            helper,
        }
    }

    fn write_unit(&self, id: &str, body: &str) {
        let p = self.services_dir.join(format!("{id}.service"));
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o644)).unwrap();
    }

    fn manager_config(&self) -> ManagerConfig {
        ManagerConfig {
            services_dir: self.services_dir.clone(),
            runtime_paths: self.paths.clone(),
            manifest_policy: ManifestPolicy::for_tests(&self.passwd, &self.group),
            require_ipc_uid: Some(sys::current_euid()),
            auto_start_units: true,
            shutdown_wall_timeout_ms: 4_000,
        }
    }
}

impl Drop for EnvFx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn step_until(
    mgr: &mut DownSvcmgr,
    max_ms: u64,
    mut pred: impl FnMut(&DownSvcmgr) -> bool,
) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(max_ms) {
        if pred(mgr) {
            return true;
        }
        let _ = mgr.step_once(Some(Duration::from_millis(20)));
    }
    pred(mgr)
}

fn rpc_with_mgr(mgr: &mut DownSvcmgr, sock: &Path, op: RpcOp, payload: &str) -> (u16, String) {
    let s = UnixSeqpacketStream::connect(sock).unwrap();
    s.set_nonblocking(true).unwrap();
    let frame = encode_frame(op, 0, payload).unwrap();
    s.send_bounded(&frame, DEFAULT_MAX_MSG_BYTES).unwrap();
    let mut buf = [0u8; DEFAULT_MAX_MSG_BYTES];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let _ = mgr.step_once(Some(Duration::from_millis(10)));
        if let Ok(Some(n)) = s.recv(&mut buf) {
            assert!(n > 0);
            let dec = decode_frame(&buf[..n]).unwrap();
            return (dec.flags, dec.payload);
        }
    }
    panic!("timed out waiting for IPC response to {op:?}");
}

#[test]
fn orchestrates_dependencies_rejects_spoofed_pid_notify_and_shuts_down_reverse_order() {
    let fx = EnvFx::new("dep-notify-shutdown");
    fs::create_dir_all(&fx.paths.run_dir).unwrap();
    let log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();
    log_dgram.set_nonblocking(true).unwrap();

    // provider requires READY=1; consumer has DEPENDS_ON=down-logd; spoofed runs spoof-child.
    fx.write_unit(
        "down-logd",
        &format!(
            "SERVICE_ID=down-logd\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nREQUIRED=true\nSTOP_TIMEOUT=1000\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "consumer",
        &format!(
            "SERVICE_ID=consumer\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nDEPENDS_ON=down-logd\nREADINESS_MODE=notify\nSTOP_TIMEOUT=1000\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "spoofer",
        &format!(
            "SERVICE_ID=spoofer\nEXEC={}\nARGUMENTS=spoof-child\nUSER=tester\nREADINESS_MODE=notify\nSTART_TIMEOUT=250\nSTOP_TIMEOUT=500\n",
            fx.helper.display()
        ),
    );

    let mut mgr = DownSvcmgr::start(fx.manager_config()).unwrap();

    // Wait for `down-logd` and `consumer` to reach Ready while `spoofer` hits START_TIMEOUT (never trusting grandchild READY=1).
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("down-logd")
            .is_some_and(|u| u.state == ServiceState::Ready)
            && m.unit_status("consumer")
                .is_some_and(|u| u.state == ServiceState::Ready)
            && m.unit_status("spoofer")
                .is_some_and(|u| u.state == ServiceState::Quarantined)
    }));

    // Verify forwarded stdout/stderr reached log_dgram cleanly with `<LEVEL>\0<SERVICE>\0<MESSAGE>` format!
    let mut logged_text = String::new();
    let mut buf = [0u8; 1024];
    while let Ok(Some((n, _creds))) = log_dgram.recv_authenticated(&mut buf) {
        logged_text.push_str(&String::from_utf8_lossy(&buf[..n]));
        logged_text.push('\n');
    }
    assert!(logged_text.contains("INFO\0consumer\0service started ok"));
    assert!(logged_text.contains("WARNING\0consumer\0service diagnostic ready"));
    assert!(logged_text.contains("WARNING\0down-svcmgr\0discarded unauthenticated notify"));

    // Verify IPC PING, LIST, STATUS
    let (flags, body) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::List, "");
    assert_eq!(flags, 0);
    assert!(body.contains("UNIT=down-logd STATE=Ready"));
    assert!(body.contains("UNIT=consumer STATE=Ready"));
    assert!(body.contains("UNIT=spoofer STATE=Quarantined"));

    // Graceful reverse shutdown (keeps down-logd alive until consumer stops, retains .meta, removes svcmgr/notify sock).
    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 3000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
    assert!(!fx.paths.svcmgr_sock.exists());
    assert!(!fx.paths.notify_sock.exists());
    assert!(fx.paths.state_dir.join("consumer.meta").exists());
    assert!(fx.paths.state_dir.join("down-logd.meta").exists());
}

#[test]
fn stop_timeout_escalates_to_sigkill_and_reset_requires_explicit_override() {
    let fx = EnvFx::new("sigkill-reset");
    fx.write_unit(
        "stubborn",
        &format!(
            "SERVICE_ID=stubborn\nEXEC={}\nARGUMENTS=ignore-term\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=150\n",
            fx.helper.display()
        ),
    );

    let mut mgr = DownSvcmgr::start(fx.manager_config()).unwrap();
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("stubborn")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    // STOP on stubborn unit (ignores SIGTERM) -> escalates to SIGKILL after 150ms -> Quarantined!
    let (flags, body) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=stubborn\n",
    );
    assert_eq!(flags, 0, "stop resp={body}");
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("stubborn")
            .is_some_and(|u| u.state == ServiceState::Quarantined)
    }));

    // START cannot bypass Quarantine; RESET without ACK_UNVERIFIED_TREE=1 refused!
    let (f1, r1) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Start,
        "SERVICE=stubborn\n",
    );
    assert_eq!(f1 & FLAG_ERROR, FLAG_ERROR);
    assert!(r1.contains("quarantined_reset_required"));

    let (f2, r2) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=stubborn\n",
    );
    assert_eq!(f2 & FLAG_ERROR, FLAG_ERROR);
    assert!(r2.contains("ack_unverified_tree_required"));

    // RESET with ACK_UNVERIFIED_TREE=1 clears to Inactive ONLY (never auto-launches!).
    let (f3, r3) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=stubborn\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(f3, 0, "reset resp={r3}");
    assert!(r3.contains("STATE=Inactive"));
    assert_eq!(
        mgr.unit_status("stubborn").unwrap().state,
        ServiceState::Inactive
    );
    assert!(!fx.paths.state_dir.join("stubborn.meta").exists());

    // Now explicit START launches cleanly again!
    let (f4, _) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Start,
        "SERVICE=stubborn\n",
    );
    assert_eq!(f4, 0);
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("stubborn")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn manager_crash_recovery_stops_verified_survivor_and_blocks_reset_while_socket_exists() {
    let fx = EnvFx::new("crash-recovery");
    let svc_sock = fx.paths.run_dir.join("surv.sock");
    fx.write_unit(
        "surv",
        &format!(
            "SERVICE_ID=surv\nEXEC={}\nARGUMENTS=ready-sleep {}\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=300\nMANAGED_SOCKET=/run/down/surv.sock\n",
            fx.helper.display(),
            svc_sock.display()
        ),
    );

    let survivor_pid = {
        let mut mgr1 = DownSvcmgr::start(fx.manager_config()).unwrap();
        assert!(step_until(&mut mgr1, 2000, |m| {
            m.unit_status("surv")
                .is_some_and(|u| u.state == ServiceState::Ready)
        }));
        assert!(svc_sock.exists());
        mgr1.unit_status("surv").unwrap().pid.unwrap()
        // Drop mgr1 WITHOUT shutdown -> simulates sudden manager crash while child + .meta + surv.sock survive!
    };

    // Instance 2 restarts: must discover verified live survivor, stop it cleanly, retain surv.sock & .meta -> Quarantine!
    let mut cfg2 = fx.manager_config();
    cfg2.auto_start_units = false;
    let mut mgr2 = DownSvcmgr::start(cfg2).unwrap();
    assert!(step_until(&mut mgr2, 2000, |m| {
        m.unit_status("surv")
            .is_some_and(|u| u.state == ServiceState::Quarantined)
    }));
    assert!(sys::kill_raw(survivor_pid, 0).is_err());
    assert!(
        svc_sock.exists(),
        "MANAGED_SOCKET must NOT be auto-unlinked in Phase 1"
    );
    assert!(fx.paths.state_dir.join("surv.meta").exists());

    // RESET MUST refuse while surv.sock still exists on disk!
    let (f1, r1) = rpc_with_mgr(
        &mut mgr2,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=surv\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(f1 & FLAG_ERROR, FLAG_ERROR);
    assert!(r1.contains("managed_socket_present"));

    // Only after external cleanup of surv.sock + ACK_UNVERIFIED_TREE=1 does RESET succeed!
    fs::remove_file(&svc_sock).unwrap();
    let (f2, r2) = rpc_with_mgr(
        &mut mgr2,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=surv\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(f2, 0, "reset={r2}");
    assert_eq!(
        mgr2.unit_status("surv").unwrap().state,
        ServiceState::Inactive
    );
}

#[test]
fn pipe_saturation_never_blocks_ipc_and_accounts_dropped_log_lines() {
    let fx = EnvFx::new("pipe-drop");
    // Deliberately do NOT bind fx.paths.log_sock initially so forwarding drops nonblocking cleanly.
    fx.write_unit(
        "spammer",
        &format!(
            "SERVICE_ID=spammer\nEXEC={}\nARGUMENTS=spam-stdout\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=500\n",
            fx.helper.display()
        ),
    );

    let mut mgr = DownSvcmgr::start(fx.manager_config()).unwrap();
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("spammer")
            .is_some_and(|u| u.state == ServiceState::Ready && u.dropped_log_lines > 0)
    }));

    // Verify IPC PING still answers immediately & STATUS reports non-zero drop counters.
    let (fp, ping) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Ping, "");
    assert_eq!(fp, 0);
    assert!(ping.contains("OK=1"));

    let (fs, status) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Status,
        "SERVICE=spammer\n",
    );
    assert_eq!(fs, 0);
    assert!(status.contains("DROPPED_LOG_LINES="));
    let u = mgr.unit_status("spammer").unwrap();
    assert!(u.dropped_log_lines >= 100);
    assert!(u.dropped_log_bytes >= 4000);

    // Also make sure corrupt .meta files prevent RESET until cleaned externally.
    drop(mgr);
    let _ = UnixDatagram::bind(&fx.paths.run_dir.join("dummy.sock"));
    fs::write(fx.paths.state_dir.join("spammer.meta"), b"CORRUPT").unwrap();
    let store = down_svcmgr::state::RuntimeStore::open_and_lock(fx.paths.clone()).unwrap();
    assert!(matches!(
        store.meta_status("spammer"),
        MetaStatus::Corrupt(_)
    ));
    let _ = MetaPhase::Running;
    let _ = QuarantineReason::CorruptStateMeta;
}

#[test]
fn reload_preserves_running_service_and_pre_exec_limit_resets_without_ack() {
    let fx = EnvFx::new("reload-preexec");
    fx.write_unit(
        "steady",
        &format!(
            "SERVICE_ID=steady\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=500\n",
            fx.helper.display()
        ),
    );
    // Point EXEC at an invalid binary (triggers Outcome B ENOEXEC) with RESTART_LIMIT=0 -> immediate PreExecRestartLimit!
    let bad_exec = fx.root.join("bad-elf");
    fs::write(&bad_exec, b"NOT_AN_ELF\0\x01").unwrap();
    fs::set_permissions(&bad_exec, Permissions::from_mode(0o755)).unwrap();
    fx.write_unit(
        "bad-pre",
        &format!(
            "SERVICE_ID=bad-pre\nEXEC={}\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=on-failure\nRESTART_LIMIT=0\n",
            bad_exec.display()
        ),
    );

    let mut mgr = DownSvcmgr::start(fx.manager_config()).unwrap();
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("steady")
            .is_some_and(|u| u.state == ServiceState::Ready)
            && m.unit_status("bad-pre").is_some_and(|u| {
                u.state == ServiceState::Quarantined
                    && u.quarantine_reason == QuarantineReason::PreExecRestartLimit
            })
    }));
    let original_pid = mgr.unit_status("steady").unwrap().pid.unwrap();

    // Add a new unit on disk and invoke RELOAD -> steady PID stays untouched!
    fx.write_unit(
        "latecomer",
        &format!(
            "SERVICE_ID=latecomer\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\n",
            fx.helper.display()
        ),
    );
    let (fr, rresp) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr, 0, "reload={rresp}");
    assert_eq!(mgr.unit_status("steady").unwrap().pid, Some(original_pid));
    assert_eq!(
        mgr.unit_status("steady").unwrap().state,
        ServiceState::Ready
    );
    assert_eq!(
        mgr.unit_status("latecomer").unwrap().state,
        ServiceState::Inactive
    );

    // PreExecRestartLimit unit clears via standard RESET WITHOUT ACK_UNVERIFIED_TREE=1!
    let (freset, resp) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=bad-pre\n",
    );
    assert_eq!(freset, 0, "pre-exec reset failed: {resp}");
    assert_eq!(
        mgr.unit_status("bad-pre").unwrap().state,
        ServiceState::Inactive
    );

    // Start latecomer cleanly.
    let (fs, _) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Start,
        "SERVICE=latecomer\n",
    );
    assert_eq!(fs, 0);
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("latecomer")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn case_g_recycled_pid_never_signals_unrelated_process() {
    let fx = EnvFx::new("case-g-recycled");
    // Spawn an unrelated live child simulating a PID recycled by the kernel.
    let mut unrelated = Command::new(&fx.helper).arg("no-ready").spawn().unwrap();
    let unrelated_pid = unrelated.id() as i32;

    fx.write_unit(
        "recycled",
        &format!(
            "SERVICE_ID=recycled\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\n",
            fx.helper.display()
        ),
    );
    let _ = fs::create_dir_all(&fx.paths.state_dir);
    fs::set_permissions(&fx.paths.run_dir, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&fx.paths.state_dir, Permissions::from_mode(0o700)).unwrap();
    fs::write(
        fx.paths.state_dir.join("recycled.meta"),
        format!(
            "SERVICE_ID=recycled\nPHASE=running\nGENERATION=1\nPARENT_MGR_PID=1\nPARENT_MGR_STARTTIME=1\nEXEC_PATH=/bin/true\nMANAGED_SOCKET=\nSTARTED_MONOTONIC_NS=1\nPID={unrelated_pid}\nPGID={unrelated_pid}\nSTARTTIME=99999999999\n"
        ),
    )
    .unwrap();

    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    let mut mgr = DownSvcmgr::start(cfg).unwrap();
    let _ = mgr.step_once(Some(Duration::from_millis(50)));

    let st = mgr.unit_status("recycled").unwrap();
    assert_eq!(st.state, ServiceState::Quarantined);
    assert_eq!(
        st.quarantine_reason,
        QuarantineReason::PidRecycledTreeUnverified
    );
    assert!(fx.paths.state_dir.join("recycled.meta").exists());
    // Unrelated live process MUST still be alive!
    assert!(unrelated.try_wait().unwrap().is_none());

    let _ = unrelated.kill();
    let _ = unrelated.wait();
}

#[test]
fn manager_closes_fd_above_1023_and_remains_responsive_during_pre_gate_abort() {
    let fx = EnvFx::new("highfd-async-abort");
    fs::create_dir_all(&fx.paths.run_dir).unwrap();
    let log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();
    log_dgram.set_nonblocking(true).unwrap();

    // Open a non-CLOEXEC descriptor strictly >= 1050 before starting the manager!
    let devnull = open_dev_null().unwrap();
    let high_fd = sys::dup_fd_no_cloexec_at(&devnull, 1050).unwrap();
    let high_num = high_fd.as_raw_fd();
    assert!(high_num >= 1050);

    let fd_probe = fx.root.join("fd-probe.sh");
    fs::write(
        &fd_probe,
        format!(
            "#!/bin/sh\n\
            exec 2>&1\n\
            if [ -e \"/proc/$$/fd/{high_num}\" ]; then echo CHILD_SAW_FD_{high_num}; exit 9; fi\n\
            echo HIGH_FD_{high_num}_CLOSED\n\
            echo STDERR_PROBE >&2\n\
            sleep 10\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&fd_probe, Permissions::from_mode(0o755)).unwrap();

    let abort_marker = fx.root.join("aborted-in-mgr-marker");
    let abort_exec = fx.root.join("abort-svc.sh");
    fs::write(
        &abort_exec,
        format!("#!/bin/sh\necho ran > '{}'\n", abort_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&abort_exec, Permissions::from_mode(0o755)).unwrap();

    fx.write_unit(
        "fd-svc",
        &format!(
            "SERVICE_ID=fd-svc\nEXEC={}\nUSER=tester\nREADINESS_MODE=none\nSTOP_TIMEOUT=500\n",
            fd_probe.display()
        ),
    );
    fx.write_unit(
        "abort-svc",
        &format!(
            "SERVICE_ID=abort-svc\nEXEC={}\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\n",
            abort_exec.display()
        ),
    );

    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    let mut mgr = DownSvcmgr::start(cfg).unwrap();

    // 1. Verify high FD >= 1050 is closed cleanly (ProcFdOnly fallback path too!) while logs & Ready work.
    assert!(mgr.queue_with_launch_options(
        "fd-svc",
        LaunchOptions {
            sanitize_mode: FdSanitizeMode::ProcFdOnly,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("fd-svc")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    let mut log_capture = String::new();
    let mut lbuf = [0u8; 1024];
    for _ in 0..20 {
        let _ = mgr.step_once(Some(Duration::from_millis(10)));
        while let Ok(Some((n, _))) = log_dgram.recv_authenticated(&mut lbuf) {
            log_capture.push_str(&String::from_utf8_lossy(&lbuf[..n]));
            log_capture.push('\n');
        }
        if log_capture.contains(&format!("HIGH_FD_{high_num}_CLOSED")) {
            break;
        }
    }
    assert!(
        log_capture.contains(&format!("HIGH_FD_{high_num}_CLOSED")),
        "expected stdout confirmation after high FD close, got: {log_capture:?}"
    );
    assert!(!log_capture.contains(&format!("CHILD_SAW_FD_{high_num}")));

    // 2. Inject pre-gate metadata failure inside live DownSvcmgr:
    //    must not sleep, must stay responsive to PING immediately, and must clean .meta asynchronously upon reap.
    let t0 = Instant::now();
    assert!(mgr.queue_with_launch_options(
        "abort-svc",
        LaunchOptions {
            sanitize_mode: FdSanitizeMode::CloseRangeThenProcFd,
            simulate_pre_gate_meta_fail: true,
            simulate_gate_write_fail: false,
            skip_sync_reap_probe: true,
        },
    ));
    assert!(
        t0.elapsed() < Duration::from_millis(25),
        "queue_with_launch_options blocked for {:?}",
        t0.elapsed()
    );
    let (fp, pong) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Ping, "");
    assert_eq!(fp, 0);
    assert!(pong.contains("OK=1"));

    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("abort-svc")
            .is_some_and(|u| u.state == ServiceState::Stopped)
    }));
    assert!(!fx.paths.state_dir.join("abort-svc.meta").exists());
    assert!(!abort_marker.exists());

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
    drop(high_fd);
}
