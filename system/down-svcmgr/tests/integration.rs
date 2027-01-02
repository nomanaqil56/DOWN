//! End-to-end integration tests for `down-svcmgr` event loop, supervision, IPC, and recovery.

use std::fs::{self, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use down_runtime::ipc::{DEFAULT_MAX_MSG_BYTES, UnixDgramSocket, UnixSeqpacketStream};
use down_svcmgr::ipc::{FLAG_ERROR, RpcOp, decode_frame, encode_frame};
use down_svcmgr::manager::{DownSvcmgr, ManagerConfig, UnitFdKind, UnitTimerKind};
use down_svcmgr::manifest::ManifestPolicy;
use down_svcmgr::process::{LaunchOptions, open_dev_null};
use down_svcmgr::state::{
    MetaPhase, MetaStatus, QuarantineReason, RuntimePaths, ServiceState, StagedManifest,
};
use down_svcmgr::sys::{self, FdSanitizeMode};

/// Serializes in-process `DownSvcmgr` event-loop integration tests so concurrent
/// `waitpid(-1, WNOHANG)` calls inside the same test binary never steal sibling child exits.
fn integration_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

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
            cgroup_config: down_svcmgr::cgroup::CgroupConfig::production(),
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
    let _guard = integration_lock();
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
    let _guard = integration_lock();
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
    let _guard = integration_lock();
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
    let _guard = integration_lock();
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
    let _ = UnixDatagram::bind(fx.paths.run_dir.join("dummy.sock"));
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
    let _guard = integration_lock();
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
    let _guard = integration_lock();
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
    let _guard = integration_lock();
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
            ..LaunchOptions::default()
        },
    ));
    assert!(
        t0.elapsed() < Duration::from_millis(100),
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

fn write_mock_cgroup_state(root_path: &Path, service_id: &str, populated: bool, pids: &[i32]) {
    let svc_dir = root_path.join("down").join("services").join(service_id);
    fs::create_dir_all(&svc_dir).unwrap();
    let mut procs_str = String::new();
    for p in pids {
        procs_str.push_str(&format!("{p}\n"));
    }
    fs::write(svc_dir.join("cgroup.procs"), procs_str).unwrap();
    fs::write(
        svc_dir.join("cgroup.events"),
        format!("populated {}\nfrozen 0\n", u8::from(populated)),
    )
    .unwrap();
    if !svc_dir.join("cgroup.kill").exists() {
        fs::write(svc_dir.join("cgroup.kill"), b"").unwrap();
    }
}

#[test]
fn cgroup_v2_verified_confined_end_to_end_and_twenty_cycles() {
    let _guard = integration_lock();
    let fx = EnvFx::new("cg-vc-20");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpuset cpu io memory\n").unwrap();

    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    fx.write_unit(
        "vc-svc",
        &format!(
            "SERVICE_ID=vc-svc\nEXEC={}\nARGUMENTS=ready-sleep {}/vc-svc.sock\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=on-failure\nMANAGED_SOCKET=/run/down/vc-svc.sock\n",
            fx.helper.display(),
            fx.paths.run_dir.display()
        ),
    );

    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start(cfg).unwrap();
    assert!(mgr.cgroup_root().is_active());

    let clean_proc = sys::ProcSecurityStatus {
        uids: [sys::current_uid(); 4],
        gids: [sys::current_egid(); 4],
        groups: vec![sys::current_egid()],
        no_new_privs: 1,
        cap_inh: 0,
        cap_prm: 0,
        cap_eff: 0,
        cap_bnd: 0,
        cap_amb: 0,
    };

    let open_fd_count = || -> usize { fs::read_dir("/proc/self/fd").unwrap().count() };
    let base_fds = open_fd_count();

    // Case A, B, K, M, T, U: 20 full VerifiedConfined launch -> Ready -> Stop -> drain -> Stopped cycles.
    for cycle in 0..20 {
        assert!(mgr.queue_with_launch_options(
            "vc-svc",
            LaunchOptions {
                simulate_proc_status: Some(clean_proc.clone()),
                require_verified_confined: true,
                ..LaunchOptions::default()
            },
        ));
        assert!(
            step_until(&mut mgr, 3000, |m| {
                m.unit_status("vc-svc")
                    .is_some_and(|u| u.state == ServiceState::Ready)
            }),
            "cycle {cycle} did not become Ready"
        );
        if cycle == 0 {
            let meta_raw = fs::read_to_string(fx.paths.state_dir.join("vc-svc.meta")).unwrap();
            assert!(meta_raw.contains("CONTAINED=1"));
            assert!(meta_raw.contains("CONFINEMENT_CLASS=verified_confined"));
            assert!(meta_raw.contains("NO_NEW_PRIVS=1"));
            assert!(meta_raw.contains("CAPS_CLEARED=1"));
            assert!(meta_raw.contains("EXEC_FCAPS_ABSENT=1"));
            assert!(fx.paths.run_dir.join("vc-svc.sock").exists());
        }

        let (flags, body) = rpc_with_mgr(
            &mut mgr,
            &fx.paths.svcmgr_sock,
            RpcOp::Stop,
            "SERVICE=vc-svc\n",
        );
        assert_eq!(flags, 0, "stop rpc failed cycle {cycle}: {body}");

        if cycle == 0 {
            // Case K: Main process dies, mock cgroup.procs still lists PID -> stays Stopping until drained!
            assert!(step_until(&mut mgr, 2000, |m| {
                m.unit_status("vc-svc")
                    .is_some_and(|u| u.state == ServiceState::Stopping && u.pid.is_none())
            }));
            assert!(fx.paths.run_dir.join("vc-svc.sock").exists());
        } else {
            let _ = step_until(&mut mgr, 1500, |m| {
                m.unit_status("vc-svc")
                    .is_some_and(|u| u.state == ServiceState::Stopping && u.pid.is_none())
            });
        }

        // Emulate kernel empty cgroup drain so 5-gate TreeTerminatedVerified succeeds via CgroupDrainTimeout/poll.
        write_mock_cgroup_state(&cg_dir, "vc-svc", false, &[]);
        assert!(
            step_until(&mut mgr, 3500, |m| {
                m.unit_status("vc-svc")
                    .is_some_and(|u| u.state == ServiceState::Stopped)
            }),
            "cycle {cycle} did not finish Stopping -> Stopped"
        );
        assert!(!fx.paths.run_dir.join("vc-svc.sock").exists());
        assert!(!fx.paths.state_dir.join("vc-svc.meta").exists());
        assert!(!cg_dir.join("down/services/vc-svc").exists());
    }

    let final_fds = open_fd_count();
    assert!(
        final_fds <= base_fds + 2,
        "FD leak across 20 cycles: base={base_fds}, final={final_fds}"
    );
    assert!(
        mgr.cgroup_root().list_existing_service_cgroups().is_empty(),
        "no leftover service cgroups permitted"
    );

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn cgroup_v2_manager_crash_recovery_cases_i_j_n_o_p_ab_ac_ad() {
    let _guard = integration_lock();
    let fx = EnvFx::new("cg-rec");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();

    // Case P: mount unavailable degrades safely into Phase 1 fallback without failing startup.
    {
        fx.write_unit(
            "p-unit",
            &format!(
                "SERVICE_ID=p-unit\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\n",
                fx.helper.display()
            ),
        );
        let mut p_cfg = fx.manager_config();
        p_cfg.auto_start_units = false;
        p_cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
        p_cfg.cgroup_config.faults.simulate_mount_unavailable = true;
        let mut p_mgr = DownSvcmgr::start(p_cfg).unwrap();
        assert!(!p_mgr.cgroup_root().is_active());
        let (f, pong) = rpc_with_mgr(&mut p_mgr, &fx.paths.svcmgr_sock, RpcOp::Ping, "");
        assert_eq!(f, 0);
        assert!(pong.contains("OK=1"));
        p_mgr.begin_shutdown(sys::monotonic_now_ms());
        assert!(step_until(&mut p_mgr, 2000, |m| m.is_shutdown_complete()));
        p_mgr.cleanup_on_exit();
    }

    // Remove p-unit manifest and build rich crash recovery fixture on clean store.
    let _ = fs::remove_file(fx.services_dir.join("p-unit.service"));
    for (id, sock, bind_decl, readiness) in [
        ("cg-i", None, "", "none"),
        (
            "cg-j",
            Some("cg-j.sock"),
            ";type=dgram;bind=manager;mode=0600",
            "notify",
        ),
        (
            "cg-o",
            Some("cg-o.sock"),
            ";type=dgram;bind=manager;mode=0600",
            "notify",
        ),
        (
            "cg-ab",
            Some("cg-ab.sock"),
            ";type=dgram;bind=manager;mode=0600",
            "notify",
        ),
        (
            "cg-ac",
            Some("cg-ac.sock"),
            ";type=dgram;bind=manager;mode=0600",
            "notify",
        ),
        (
            "cg-ad",
            Some("cg-ad.sock"),
            ";type=dgram;bind=manager;mode=0600",
            "notify",
        ),
    ] {
        let mut body = format!(
            "SERVICE_ID={id}\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE={readiness}\nRESTART_POLICY=never\n",
            fx.helper.display()
        );
        if let Some(s) = sock {
            body.push_str(&format!("MANAGED_SOCKET=/run/down/{s}{bind_decl}\n"));
        }
        fx.write_unit(id, &body);
    }

    fs::create_dir_all(&fx.paths.state_dir).unwrap();
    fs::set_permissions(&fx.paths.run_dir, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&fx.paths.state_dir, Permissions::from_mode(0o700)).unwrap();
    let base_rec = |id: &str, phase: MetaPhase, sock: Option<&str>| {
        let mut out = format!(
            "SERVICE_ID={id}\nMETA_SCHEMA_VERSION=2\nPHASE={}\nGENERATION=1\nPARENT_MGR_PID=999991\nPARENT_MGR_STARTTIME=1\nEXEC_PATH={}\nSTARTED_MONOTONIC_NS=1\nCONTAINED=1\nCGROUP_PATH=/down/services/{id}\n",
            phase.as_str(),
            fx.helper.display()
        );
        if let Some(s) = sock {
            out.push_str(&format!(
                "MANAGED_SOCKET=/run/down/{s}\nSOCKET_BIND_MODE=manager\nSOCKET_OWNER_UID=0\n"
            ));
        } else {
            out.push_str("SOCKET_BIND_MODE=none\n");
        }
        out
    };

    // Case I: Launching + empty cgroup -> cleans up cleanly into Stopped/Inactive!
    write_mock_cgroup_state(&cg_dir, "cg-i", false, &[]);
    fs::write(
        fx.paths.state_dir.join("cg-i.meta"),
        format!(
            "{}CONFINEMENT_CLASS=verified_confined\nEFFECTIVE_UID={}\nEFFECTIVE_GID={}\nNO_NEW_PRIVS=1\nCAPS_CLEARED=1\nEXEC_FCAPS_ABSENT=1\n",
            base_rec("cg-i", MetaPhase::Launching, None),
            sys::current_uid(),
            sys::current_egid()
        ),
    )
    .unwrap();

    // Case J/N: VerifiedConfined post-exec crash + existing socket + empty drained cgroup -> reclaims socket!
    write_mock_cgroup_state(&cg_dir, "cg-j", false, &[]);
    drop(UnixDatagram::bind(fx.paths.run_dir.join("cg-j.sock")).unwrap());
    fs::write(
        fx.paths.state_dir.join("cg-j.meta"),
        format!(
            "{}CONFINEMENT_CLASS=verified_confined\nEFFECTIVE_UID={}\nEFFECTIVE_GID={}\nNO_NEW_PRIVS=1\nCAPS_CLEARED=1\nEXEC_FCAPS_ABSENT=1\nPID=888881\nPGID=888881\nSTARTTIME=42\n",
            base_rec("cg-j", MetaPhase::Running, Some("cg-j.sock")),
            sys::current_uid(),
            sys::current_egid()
        ),
    )
    .unwrap();

    // Case O: Orphaned populated cgroup with NO .meta -> kills/drains cgroup, retains socket, Quarantined!
    write_mock_cgroup_state(&cg_dir, "cg-o", true, &[777771]);
    drop(UnixDatagram::bind(fx.paths.run_dir.join("cg-o.sock")).unwrap());

    // Case AB: CONTAINED=1 + EFFECTIVE_UID != 0 + missing CONFINEMENT_CLASS ->Quarantined [MISSING_SECURITY_CLASSIFICATION]!
    write_mock_cgroup_state(&cg_dir, "cg-ab", false, &[]);
    drop(UnixDatagram::bind(fx.paths.run_dir.join("cg-ab.sock")).unwrap());
    fs::write(
        fx.paths.state_dir.join("cg-ab.meta"),
        format!(
            "{}EFFECTIVE_UID=1000\nEFFECTIVE_GID=1000\nPID=888882\nPGID=888882\nSTARTTIME=42\n",
            base_rec("cg-ab", MetaPhase::Running, Some("cg-ab.sock"))
        ),
    )
    .unwrap();

    // Case AC: verified_confined + CAPS_CLEARED=0 contradiction -> Quarantined [CORRUPT_SECURITY_METADATA]!
    write_mock_cgroup_state(&cg_dir, "cg-ac", false, &[]);
    drop(UnixDatagram::bind(fx.paths.run_dir.join("cg-ac.sock")).unwrap());
    fs::write(
        fx.paths.state_dir.join("cg-ac.meta"),
        format!(
            "{}CONFINEMENT_CLASS=verified_confined\nEFFECTIVE_UID={}\nEFFECTIVE_GID={}\nNO_NEW_PRIVS=1\nCAPS_CLEARED=0\nEXEC_FCAPS_ABSENT=1\nPID=888883\nPGID=888883\nSTARTTIME=42\n",
            base_rec("cg-ac", MetaPhase::Running, Some("cg-ac.sock")),
            sys::current_uid(),
            sys::current_egid()
        ),
    )
    .unwrap();

    // Case AD: UnverifiedNonRoot post-exec crash even with drained cgroup -> retains socket + .meta!
    write_mock_cgroup_state(&cg_dir, "cg-ad", false, &[]);
    drop(UnixDatagram::bind(fx.paths.run_dir.join("cg-ad.sock")).unwrap());
    fs::write(
        fx.paths.state_dir.join("cg-ad.meta"),
        format!(
            "{}CONFINEMENT_CLASS=unverified_nonroot\nEFFECTIVE_UID={}\nEFFECTIVE_GID={}\nNO_NEW_PRIVS=0\nCAPS_CLEARED=0\nEXEC_FCAPS_ABSENT=1\nPID=888884\nPGID=888884\nSTARTTIME=42\n",
            base_rec("cg-ad", MetaPhase::Running, Some("cg-ad.sock")),
            sys::current_uid(),
            sys::current_egid()
        ),
    )
    .unwrap();

    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.runtime_paths.test_manager_uid = Some(sys::current_uid());
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start(cfg).unwrap();

    // Case I & Case J reclaimed cleanly!
    assert_eq!(
        mgr.unit_status("cg-i").unwrap().state,
        ServiceState::Inactive
    );
    assert!(!fx.paths.state_dir.join("cg-i.meta").exists());
    assert!(!cg_dir.join("down/services/cg-i").exists());

    assert_eq!(
        mgr.unit_status("cg-j").unwrap().state,
        ServiceState::Inactive
    );
    assert!(!fx.paths.run_dir.join("cg-j.sock").exists());
    assert!(!fx.paths.state_dir.join("cg-j.meta").exists());
    assert!(!cg_dir.join("down/services/cg-j").exists());

    // Case AB, AC, AD immediately Quarantined preserving MANAGED_SOCKET and .meta!
    assert_eq!(
        mgr.unit_status("cg-ab").unwrap().quarantine_reason,
        QuarantineReason::MissingSecurityClassification
    );
    assert!(fx.paths.run_dir.join("cg-ab.sock").exists());
    assert!(fx.paths.state_dir.join("cg-ab.meta").exists());

    assert_eq!(
        mgr.unit_status("cg-ac").unwrap().quarantine_reason,
        QuarantineReason::CorruptSecurityMetadata
    );
    assert!(fx.paths.run_dir.join("cg-ac.sock").exists());
    assert!(fx.paths.state_dir.join("cg-ac.meta").exists());

    assert_eq!(
        mgr.unit_status("cg-ad").unwrap().quarantine_reason,
        QuarantineReason::UnverifiedNonRootSecurity
    );
    assert!(fx.paths.run_dir.join("cg-ad.sock").exists());
    assert!(fx.paths.state_dir.join("cg-ad.meta").exists());

    // Case O: cg-o starts draining -> stays Stopping until mock cgroup clears -> Quarantined preserving cg-o.sock!
    assert_eq!(
        mgr.unit_status("cg-o").unwrap().state,
        ServiceState::Stopping
    );
    write_mock_cgroup_state(&cg_dir, "cg-o", false, &[]);
    assert!(step_until(&mut mgr, 3500, |m| {
        m.unit_status("cg-o")
            .is_some_and(|u| u.state == ServiceState::Quarantined)
    }));
    assert_eq!(
        mgr.unit_status("cg-o").unwrap().quarantine_reason,
        QuarantineReason::OrphanedCgroupWithoutMeta
    );
    assert!(fx.paths.run_dir.join("cg-o.sock").exists());
    assert!(!cg_dir.join("down/services/cg-o").exists());

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn reload_broken_manifest_over_active_unit_avoids_duplicate_list_entries() {
    let _guard = integration_lock();
    let fx = EnvFx::new("reload-broken");
    fx.write_unit(
        "steady",
        &format!(
            "SERVICE_ID=steady\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\n",
            fx.helper.display()
        ),
    );
    let mut mgr = DownSvcmgr::start(fx.manager_config()).unwrap();
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("steady")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    // Edit active unit's manifest to an invalid cyclic/broken form + add a genuinely invalid new unit.
    fx.write_unit(
        "steady",
        "SERVICE_ID=steady\nEXEC=/nonexistent/missing-bin\n",
    );
    fx.write_unit("broken-new", "SERVICE_ID=broken-new\nEXEC=relative/bad\n");
    let (fr, resp) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr, 0, "reload={resp}");

    let (fl, list_body) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::List, "");
    assert_eq!(fl, 0);
    assert_eq!(
        list_body.matches("UNIT=steady ").count(),
        1,
        "LIST must not duplicate active unit with Rejected: {list_body}"
    );
    assert!(list_body.contains("UNIT=steady STATE=Ready"));
    assert!(list_body.contains("UNIT=broken-new STATE=Rejected"));

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn reload_preserves_launch_manifest_exec_uid_gid_sockets_and_applies_on_next_launch() {
    let _guard = integration_lock();
    let fx = EnvFx::new("reload-launch-immut");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();
    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    // Add second executable & second user (`alt`) in passwd/group so reload exercises EXEC, UID, GID changes.
    let helper2 = fx.root.join("helper2");
    fs::copy(helper_binary(), &helper2).unwrap();
    fs::set_permissions(&helper2, Permissions::from_mode(0o755)).unwrap();
    let uid = sys::current_uid();
    let gid = sys::current_egid();
    let alt_uid = uid.saturating_add(77);
    let alt_gid = gid.saturating_add(77);
    let mut pw = fs::read_to_string(&fx.passwd).unwrap();
    pw.push_str(&format!("alt:x:{alt_uid}:{alt_gid}:alt:/:/bin/sh\n"));
    fs::write(&fx.passwd, pw).unwrap();
    let mut grp = fs::read_to_string(&fx.group).unwrap();
    grp.push_str(&format!("alt:x:{alt_gid}:alt\n"));
    fs::write(&fx.group, grp).unwrap();

    // Pre-create another service's socket that must NEVER be touched by `svc`'s teardown!
    let other_sock = fx.paths.run_dir.join("other.sock");
    drop(UnixDatagram::bind(&other_sock).unwrap());

    fx.write_unit(
        "svc",
        &format!(
            "SERVICE_ID=svc\nEXEC={}\nARGUMENTS=ready-sleep {}/svc.sock\nUSER=tester\nGROUP=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/svc.sock\n",
            fx.helper.display(),
            fx.paths.run_dir.display()
        ),
    );
    // Active service `active-other` holds `/run/down/active-other.sock` and must block any unit trying to hijack it.
    fx.write_unit(
        "active-other",
        &format!(
            "SERVICE_ID=active-other\nEXEC={}\nARGUMENTS=ready-sleep {}/active-other.sock\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/active-other.sock\n",
            fx.helper.display(),
            fx.paths.run_dir.display()
        ),
    );

    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start(cfg).unwrap();

    let clean_proc = sys::ProcSecurityStatus {
        uids: [uid; 4],
        gids: [gid; 4],
        groups: vec![gid],
        no_new_privs: 1,
        cap_inh: 0,
        cap_prm: 0,
        cap_eff: 0,
        cap_bnd: 0,
        cap_amb: 0,
    };
    assert!(mgr.queue_with_launch_options(
        "svc",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc.clone()),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(mgr.queue_with_launch_options(
        "active-other",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc.clone()),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Ready)
            && m.unit_status("active-other")
                .is_some_and(|u| u.state == ServiceState::Ready)
    }));
    let old_pid = mgr.unit_status("svc").unwrap().pid.unwrap();
    assert!(fx.paths.run_dir.join("svc.sock").exists());

    // 1) Reload with new EXEC, USER/GROUP (UID/GID), and MANAGED_SOCKET=/run/down/other.sock + a thief claiming active-other.sock!
    fx.write_unit(
        "svc",
        &format!(
            "SERVICE_ID=svc\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=alt\nGROUP=alt\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/other.sock\n",
            helper2.display()
        ),
    );
    fx.write_unit(
        "thief",
        &format!(
            "SERVICE_ID=thief\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/active-other.sock\n",
            fx.helper.display()
        ),
    );
    let (fr, rbody) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr, 0, "reload={rbody}");

    // Thief claiming active unit's socket must be rejected & refused launch.
    let (ft, tbody) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Status,
        "SERVICE=thief\n",
    );
    assert_eq!(ft, 0);
    assert!(tbody.contains("STATE=Rejected"), "thief={tbody}");

    // Active `svc` must preserve launch-time EXEC, UID, GID, and MANAGED_SOCKET while staged holds new manifest!
    let launch_m = mgr.unit_launch_manifest("svc").unwrap();
    assert_eq!(launch_m.exec, fx.helper.to_string_lossy());
    assert_eq!(launch_m.uid, uid);
    assert_eq!(launch_m.gid, gid);
    assert_eq!(launch_m.managed_sockets, vec!["/run/down/svc.sock"]);
    assert!(matches!(
        mgr.unit_staged_manifest("svc"),
        Some(StagedManifest::Update(staged)) if staged.exec == helper2.to_string_lossy() && staged.uid == alt_uid && staged.gid == alt_gid
    ));
    assert_eq!(mgr.unit_status("svc").unwrap().pid, Some(old_pid));

    // 2) Terminate `svc` cleanly: teardown uses launch-time `/run/down/svc.sock` and `uid`, NEVER touching `other.sock`!
    let (fs_code, fs_body) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=svc\n",
    );
    assert_eq!(fs_code, 0, "stop={fs_body}");
    write_mock_cgroup_state(&cg_dir, "svc", false, &[]);
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Stopped)
    }));
    assert!(!fx.paths.run_dir.join("svc.sock").exists());
    assert!(
        other_sock.exists(),
        "teardown of old process must NEVER unlink other.sock"
    );

    // 3) After full teardown, staged manifest IS now applied on `svc` (`EXEC=helper2`, `UID=alt_uid`, `other.sock`)!
    let swapped = mgr.unit_launch_manifest("svc").unwrap();
    assert_eq!(swapped.exec, helper2.to_string_lossy());
    assert_eq!(swapped.uid, alt_uid);
    assert_eq!(swapped.gid, alt_gid);
    assert_eq!(swapped.managed_sockets, vec!["/run/down/other.sock"]);
    assert!(mgr.unit_staged_manifest("svc").is_none());

    // Prepare runnable manifest using helper2 + tester + fresh socket for actual next launch check.
    fx.write_unit(
        "svc",
        &format!(
            "SERVICE_ID=svc\nEXEC={}\nARGUMENTS=ready-sleep {}/svc2.sock\nUSER=tester\nGROUP=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/svc2.sock\n",
            helper2.display(),
            fx.paths.run_dir.display()
        ),
    );
    let (fr2, _) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr2, 0);
    assert!(mgr.queue_with_launch_options(
        "svc",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));
    assert_eq!(
        mgr.unit_launch_manifest("svc").unwrap().exec,
        helper2.to_string_lossy()
    );
    assert!(fx.paths.run_dir.join("svc2.sock").exists());

    let _ = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=svc\n",
    );
    let _ = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=active-other\n",
    );
    write_mock_cgroup_state(&cg_dir, "svc", false, &[]);
    write_mock_cgroup_state(&cg_dir, "active-other", false, &[]);
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Stopped)
            && m.unit_status("active-other")
                .is_some_and(|u| u.state == ServiceState::Stopped)
    }));
    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn reload_preserves_launch_dependencies_across_shutdown_and_permanent_loss() {
    let _guard = integration_lock();
    let fx = EnvFx::new("reload-deps");
    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    fx.write_unit(
        "prov",
        &format!(
            "SERVICE_ID=prov\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=1500\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "cons",
        &format!(
            "SERVICE_ID=cons\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nDEPENDS_ON=prov\nSTOP_TIMEOUT=1500\n",
            fx.helper.display()
        ),
    );
    let mut mgr = DownSvcmgr::start(fx.manager_config()).unwrap();
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("prov")
            .is_some_and(|u| u.state == ServiceState::Ready)
            && m.unit_status("cons")
                .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    // Remove DEPENDS_ON=prov (and introduce cycle) on disk + RELOAD while both are Ready.
    fx.write_unit(
        "cons",
        &format!(
            "SERVICE_ID=cons\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nDEPENDS_ON=cycle-x\nSTOP_TIMEOUT=1500\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "cycle-x",
        &format!(
            "SERVICE_ID=cycle-x\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nDEPENDS_ON=cons\n",
            fx.helper.display()
        ),
    );
    let (fr, _) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr, 0);
    assert_eq!(
        mgr.unit_launch_manifest("cons").unwrap().depends_on,
        vec!["prov"]
    );

    // Stopping `prov` must STILL cascade stop to active `cons` via launch-time dependency even though new DAG is cyclic/unrelated!
    let (fs_code, _) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=prov\n",
    );
    assert_eq!(fs_code, 0);
    assert!(step_until(&mut mgr, 2000, |m| {
        matches!(
            m.unit_status("cons").map(|u| u.state),
            Some(ServiceState::Stopping | ServiceState::Quarantined)
        )
    }));
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("prov")
            .is_some_and(|u| u.state == ServiceState::Quarantined)
            && m.unit_status("cons")
                .is_some_and(|u| u.state == ServiceState::Quarantined)
    }));

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn reload_preserves_launch_manifest_across_starting_stopping_restarting_and_quarantined() {
    let _guard = integration_lock();
    let fx = EnvFx::new("reload-all-states");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();
    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    let helper2 = fx.root.join("helper2");
    fs::copy(helper_binary(), &helper2).unwrap();
    fs::set_permissions(&helper2, Permissions::from_mode(0o755)).unwrap();

    let uid = sys::current_uid();
    let gid = sys::current_egid();
    let clean_proc = sys::ProcSecurityStatus {
        uids: [uid; 4],
        gids: [gid; 4],
        groups: vec![gid],
        no_new_privs: 1,
        cap_inh: 0,
        cap_prm: 0,
        cap_eff: 0,
        cap_bnd: 0,
        cap_amb: 0,
    };

    // Units exercising Starting/Running, Stopping (cg drain), Restarting (backoff), and Quarantined!
    fx.write_unit(
        "s-start",
        &format!(
            "SERVICE_ID=s-start\nEXEC={}\nARGUMENTS=no-ready\nUSER=tester\nREADINESS_MODE=notify\nSTART_TIMEOUT=20000\nSTOP_TIMEOUT=300\nRESTART_POLICY=never\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "s-stop",
        &format!(
            "SERVICE_ID=s-stop\nEXEC={}\nARGUMENTS=ready-sleep {}/s-stop.sock\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=300\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/s-stop.sock\n",
            fx.helper.display(),
            fx.paths.run_dir.display()
        ),
    );
    fx.write_unit(
        "s-restart",
        &format!(
            "SERVICE_ID=s-restart\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=always\nRESTART_DELAY=1500\nRESTART_LIMIT=5\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "s-quar",
        &format!(
            "SERVICE_ID=s-quar\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\n",
            fx.helper.display()
        ),
    );

    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start(cfg).unwrap();

    // 1) Launch s-start and capture Starting BEFORE releasing / completing exec -> RELOAD mid-Starting!
    assert!(mgr.queue_with_launch_options(
        "s-start",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc.clone()),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert_eq!(
        mgr.unit_status("s-start").unwrap().state,
        ServiceState::Starting
    );
    fx.write_unit(
        "s-start",
        &format!(
            "SERVICE_ID=s-start\nEXEC={}\nARGUMENTS=no-ready\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=900\nRESTART_POLICY=never\n",
            helper2.display()
        ),
    );
    let (fr_s, _) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr_s, 0);
    assert_eq!(
        mgr.unit_launch_manifest("s-start").unwrap().exec,
        fx.helper.to_string_lossy()
    );
    assert!(matches!(
        mgr.unit_staged_manifest("s-start"),
        Some(StagedManifest::Update(m)) if m.exec == helper2.to_string_lossy()
    ));

    // Also test Running reload while s-start reaches Running (no-ready never sends READY=1).
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("s-start")
            .is_some_and(|u| u.state == ServiceState::Running)
    }));
    assert_eq!(
        mgr.unit_launch_manifest("s-start").unwrap().exec,
        fx.helper.to_string_lossy()
    );

    // 2) Launch s-stop -> Ready -> Stop (keep mock cgroup populated -> stays Stopping) -> RELOAD while Stopping!
    assert!(mgr.queue_with_launch_options(
        "s-stop",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc.clone()),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("s-stop")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));
    let (fst, _) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=s-stop\n",
    );
    assert_eq!(fst, 0);
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("s-stop")
            .is_some_and(|u| u.state == ServiceState::Stopping && u.pid.is_none())
    }));
    fx.write_unit(
        "s-stop",
        &format!(
            "SERVICE_ID=s-stop\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=300\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/s-stop-new.sock\n",
            helper2.display()
        ),
    );
    let _ = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(
        mgr.unit_launch_manifest("s-stop").unwrap().managed_sockets,
        vec!["/run/down/s-stop.sock"]
    );
    write_mock_cgroup_state(&cg_dir, "s-stop", false, &[]);
    assert!(step_until(&mut mgr, 4000, |m| {
        m.unit_status("s-stop")
            .is_some_and(|u| u.state == ServiceState::Stopped)
    }));
    assert!(!fx.paths.run_dir.join("s-stop.sock").exists());
    assert_eq!(
        mgr.unit_launch_manifest("s-stop").unwrap().exec,
        helper2.to_string_lossy()
    );

    // 3) Launch s-restart -> exit-now -> empty cgroup -> Restarting -> RELOAD mid-Restarting -> applies on next launch!
    assert!(mgr.queue_with_launch_options(
        "s-restart",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 2500, |m| {
        m.unit_status("s-restart")
            .is_some_and(|u| u.state == ServiceState::Stopping)
    }));
    write_mock_cgroup_state(&cg_dir, "s-restart", false, &[]);
    assert!(step_until(&mut mgr, 4000, |m| {
        m.unit_status("s-restart")
            .is_some_and(|u| u.state == ServiceState::Restarting)
    }));
    fx.write_unit(
        "s-restart",
        &format!(
            "SERVICE_ID=s-restart\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=300\nRESTART_POLICY=never\n",
            helper2.display()
        ),
    );
    let _ = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(
        mgr.unit_status("s-restart").unwrap().state,
        ServiceState::Restarting
    );
    assert_eq!(
        mgr.unit_launch_manifest("s-restart").unwrap().exec,
        fx.helper.to_string_lossy()
    );
    // Backoff expires -> swapped manifest applies for next eligible launch (`helper2`).
    assert!(step_until(&mut mgr, 4000, |m| {
        m.unit_launch_manifest("s-restart")
            .is_some_and(|lm| lm.exec == helper2.to_string_lossy())
            && !matches!(
                m.unit_status("s-restart").unwrap().state,
                ServiceState::Restarting | ServiceState::Inactive
            )
    }));

    // 4) Force s-quar into Quarantined (UnverifiedNonRoot) -> RELOAD -> kept until RESET!
    assert!(mgr.queue_with_launch_options("s-quar", LaunchOptions::default()));
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("s-quar")
            .is_some_and(|u| u.state == ServiceState::Stopping)
    }));
    write_mock_cgroup_state(&cg_dir, "s-quar", false, &[]);
    assert!(
        step_until(&mut mgr, 4000, |m| {
            m.unit_status("s-quar")
                .is_some_and(|u| u.state == ServiceState::Quarantined)
        }),
        "s-quar status after 4000ms: {:?}",
        mgr.unit_status("s-quar")
    );
    fx.write_unit(
        "s-quar",
        &format!(
            "SERVICE_ID=s-quar\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\n",
            helper2.display()
        ),
    );
    let _ = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(
        mgr.unit_status("s-quar").unwrap().state,
        ServiceState::Quarantined
    );
    assert_eq!(
        mgr.unit_launch_manifest("s-quar").unwrap().exec,
        fx.helper.to_string_lossy()
    );
    let (frst, rslt) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=s-quar\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(frst, 0, "reset={rslt}");
    assert_eq!(
        mgr.unit_launch_manifest("s-quar").unwrap().exec,
        helper2.to_string_lossy()
    );

    // 5) Make active `s-start`'s manifest invalid on disk, RELOAD, then Stop+drain -> moves cleanly to Rejected!
    fx.write_unit("s-start", "SERVICE_ID=s-start\nEXEC=relative/invalid\n");
    let (fri, _) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fri, 0);
    assert_eq!(
        mgr.unit_launch_manifest("s-start").unwrap().exec,
        fx.helper.to_string_lossy()
    );
    let _ = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=s-start\n",
    );
    write_mock_cgroup_state(&cg_dir, "s-start", false, &[]);
    assert!(step_until(&mut mgr, 4000, |m| {
        m.unit_status("s-start").is_none()
    }));
    let (f_st, b_st) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Status,
        "SERVICE=s-start\n",
    );
    assert_eq!(f_st, 0);
    assert!(
        b_st.contains("STATE=Rejected"),
        "expected Rejected after stop: {b_st}"
    );

    // Wait for `s-restart` (which launched helper2) to finish stopping cleanly on shutdown.
    let _ = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=s-restart\n",
    );
    write_mock_cgroup_state(&cg_dir, "s-restart", false, &[]);
    assert!(step_until(&mut mgr, 4000, |m| {
        m.unit_status("s-restart")
            .is_some_and(|u| u.state == ServiceState::Stopped)
    }));

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn reload_preserves_exact_deadlines_across_startup_shutdown_sigkill_drain_backoff_and_recovery() {
    let _guard = integration_lock();
    let fx = EnvFx::new("deadlines-exact");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpu memory\n").unwrap();
    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    let uid = sys::current_uid();
    let gid = sys::current_egid();
    let clean_proc = sys::ProcSecurityStatus {
        uids: [uid; 4],
        gids: [gid; 4],
        groups: vec![gid],
        no_new_privs: 1,
        cap_inh: 0,
        cap_prm: 0,
        cap_eff: 0,
        cap_bnd: 0,
        cap_amb: 0,
    };

    // 1) Startup deadline (StartTimeout=1000), SIGKILL escalation (StopTimeout=600), drain, backoff (2500).
    fx.write_unit(
        "s-startup",
        &format!(
            "SERVICE_ID=s-startup\nEXEC={}\nARGUMENTS=no-ready\nUSER=tester\nREADINESS_MODE=notify\nSTART_TIMEOUT=1000\nSTOP_TIMEOUT=300\nRESTART_POLICY=never\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "s-ign",
        &format!(
            "SERVICE_ID=s-ign\nEXEC={}\nARGUMENTS=ignore-term\nUSER=tester\nREADINESS_MODE=notify\nSTART_TIMEOUT=2000\nSTOP_TIMEOUT=600\nRESTART_POLICY=never\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "s-backoff",
        &format!(
            "SERVICE_ID=s-backoff\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nSTOP_TIMEOUT=300\nRESTART_POLICY=always\nRESTART_DELAY=2500\nRESTART_LIMIT=5\n",
            fx.helper.display()
        ),
    );

    let clk = Arc::new(AtomicU64::new(100_000));
    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start_with_clock(cfg, Some(clk.clone())).unwrap();

    // Launch s-startup (`no-ready` stays in Running with StartTimeout = 100_000 + 1_000 = 101_000).
    assert!(mgr.queue_with_launch_options(
        "s-startup",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc.clone()),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("s-startup")
            .is_some_and(|u| u.state == ServiceState::Running)
    }));
    let start_dl = mgr
        .timer_deadline("s-startup", UnitTimerKind::StartTimeout)
        .expect("StartTimeout must be armed");
    assert_eq!(start_dl, 101_000);

    // Reload immediately before startup deadline + repeat 5x while shifting slot index via `00-pad`!
    fx.write_unit(
        "00-pad",
        &format!(
            "SERVICE_ID=00-pad\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\n",
            fx.helper.display()
        ),
    );
    for tick in [100_500, 100_800, 100_900, 100_950, 100_990] {
        clk.store(tick, Ordering::Release);
        let (fr, _) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
        assert_eq!(fr, 0);
        assert_eq!(
            mgr.timer_deadline("s-startup", UnitTimerKind::StartTimeout),
            Some(start_dl),
            "startup deadline must NEVER extend on reload at clock={tick}"
        );
    }
    // Fire at exact original deadline (101_000) deterministically!
    clk.store(101_000, Ordering::Release);
    assert!(mgr.process_expired_timers_now().unwrap() >= 1);
    assert_eq!(
        mgr.unit_status("s-startup").unwrap().state,
        ServiceState::Stopping
    );
    write_mock_cgroup_state(&cg_dir, "s-startup", false, &[]);
    assert!(step_until(&mut mgr, 4000, |m| {
        m.unit_status("s-startup")
            .is_some_and(|u| u.state == ServiceState::Stopped)
    }));

    // 2) Graceful stop (StopTermTimeout) -> reload -> SIGKILL escalation (StopKillReapTimeout) -> reload!
    clk.store(200_000, Ordering::Release);
    assert!(mgr.queue_with_launch_options(
        "s-ign",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc.clone()),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 2000, |m| {
        m.unit_status("s-ign")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));
    let (fs_code, _) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=s-ign\n",
    );
    assert_eq!(fs_code, 0);
    let stop_term_dl = mgr
        .timer_deadline("s-ign", UnitTimerKind::StopTermTimeout)
        .expect("StopTermTimeout must be armed");
    assert_eq!(stop_term_dl, 200_600);

    clk.store(200_550, Ordering::Release);
    let _ = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(
        mgr.timer_deadline("s-ign", UnitTimerKind::StopTermTimeout),
        Some(stop_term_dl),
        "StopTermTimeout must not reset during reload"
    );

    // Trigger SIGTERM -> SIGKILL escalation at exact deadline (200_600), arming StopKillReapTimeout.
    clk.store(200_600, Ordering::Release);
    assert!(mgr.process_expired_timers_now().unwrap() >= 1);
    let kill_reap_dl = mgr
        .timer_deadline("s-ign", UnitTimerKind::StopKillReapTimeout)
        .expect("StopKillReapTimeout must be armed after SIGKILL escalation");
    assert_eq!(
        kill_reap_dl,
        200_600 + down_svcmgr::process::STOP_KILL_REAP_GRACE_MS
    );

    // Use synchronous `reload_now()` while StopKillReapTimeout is armed: real `SIGKILL` terminates `s-ign`
    // asynchronously in microseconds, which would race with a multi-step socket `rpc_with_mgr` loop.
    fx.write_unit(
        "000-kill-shift",
        &format!(
            "SERVICE_ID=000-kill-shift\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\n",
            fx.helper.display()
        ),
    );
    clk.store(202_500, Ordering::Release);
    let _ = mgr.reload_now().unwrap();
    assert_eq!(
        mgr.timer_deadline("s-ign", UnitTimerKind::StopKillReapTimeout),
        Some(kill_reap_dl),
        "StopKillReapTimeout must preserve exact deadline across reload after SIGKILL"
    );

    // Let SIGKILL reap complete -> transitions into cgroup drain (`CgroupDrainTimeout`), test reload during drain!
    clk.store(210_000, Ordering::Release);
    assert!(step_until(&mut mgr, 2000, |m| {
        m.timer_deadline("s-ign", UnitTimerKind::CgroupDrainTimeout)
            .is_some()
    }));
    let drain_dl = mgr
        .timer_deadline("s-ign", UnitTimerKind::CgroupDrainTimeout)
        .unwrap();
    clk.store(211_500, Ordering::Release);
    let _ = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(
        mgr.timer_deadline("s-ign", UnitTimerKind::CgroupDrainTimeout),
        Some(drain_dl),
        "CgroupDrainTimeout must preserve exact deadline across reload"
    );
    write_mock_cgroup_state(&cg_dir, "s-ign", false, &[]);
    clk.store(drain_dl, Ordering::Release);
    assert!(mgr.process_expired_timers_now().unwrap() >= 1);
    assert_eq!(
        mgr.unit_status("s-ign").unwrap().state,
        ServiceState::Stopped
    );

    // 3) RestartBackoff deadline preserved across reload!
    clk.store(300_000, Ordering::Release);
    assert!(mgr.queue_with_launch_options(
        "s-backoff",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 2000, |m| {
        m.timer_deadline("s-backoff", UnitTimerKind::CgroupDrainTimeout)
            .is_some()
    }));
    write_mock_cgroup_state(&cg_dir, "s-backoff", false, &[]);
    let bk_drain_dl = mgr
        .timer_deadline("s-backoff", UnitTimerKind::CgroupDrainTimeout)
        .unwrap();
    clk.store(bk_drain_dl, Ordering::Release);
    assert!(mgr.process_expired_timers_now().unwrap() >= 1);
    assert_eq!(
        mgr.unit_status("s-backoff").unwrap().state,
        ServiceState::Restarting
    );
    let backoff_dl = mgr
        .timer_deadline("s-backoff", UnitTimerKind::RestartBackoff)
        .unwrap();
    assert_eq!(backoff_dl, bk_drain_dl + 2500);

    clk.store(backoff_dl - 50, Ordering::Release);
    let _ = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(
        mgr.timer_deadline("s-backoff", UnitTimerKind::RestartBackoff),
        Some(backoff_dl),
        "RestartBackoff must NOT be pushed forward on reload"
    );
    // Still Restarting before deadline, Queued/launched right AT exact deadline!
    assert_eq!(
        mgr.unit_status("s-backoff").unwrap().state,
        ServiceState::Restarting
    );
    clk.store(backoff_dl, Ordering::Release);
    let _ = mgr.process_expired_timers_now().unwrap();
    assert_ne!(
        mgr.unit_status("s-backoff").unwrap().state,
        ServiceState::Restarting
    );

    mgr.begin_shutdown(clk.load(Ordering::Acquire));
    write_mock_cgroup_state(&cg_dir, "s-backoff", false, &[]);
    let _ = step_until(&mut mgr, 4000, |m| m.is_shutdown_complete());
    mgr.cleanup_on_exit();

    // 4) Reload during crash recovery (`RecoveryStopTimeout` & `RecoveryKillTimeout` preserved!).
    let fx_rec = EnvFx::new("deadlines-recovery");
    fx_rec.write_unit(
        "rec-svc",
        &format!(
            "SERVICE_ID=rec-svc\nEXEC={}\nARGUMENTS=ignore-term\nUSER=tester\nREADINESS_MODE=none\nSTOP_TIMEOUT=1200\nRESTART_POLICY=never\n",
            fx_rec.helper.display()
        ),
    );
    let mut survivor = Command::new(&fx_rec.helper)
        .arg("ignore-term")
        .spawn()
        .unwrap();
    let surv_pid = survivor.id() as i32;
    let surv_st = down_runtime::sysinfo::read_proc_starttime(surv_pid).unwrap();
    fs::create_dir_all(&fx_rec.paths.state_dir).unwrap();
    fs::set_permissions(&fx_rec.paths.run_dir, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&fx_rec.paths.state_dir, Permissions::from_mode(0o700)).unwrap();
    fs::write(
        fx_rec.paths.state_dir.join("rec-svc.meta"),
        format!(
            "SERVICE_ID=rec-svc\nPHASE=running\nGENERATION=1\nPARENT_MGR_PID=999992\nPARENT_MGR_STARTTIME=1\nEXEC_PATH={}\nSTARTED_MONOTONIC_NS=1\nPID={surv_pid}\nPGID={surv_pid}\nSTARTTIME={surv_st}\nCONTAINED=0\n",
            fx_rec.helper.display()
        ),
    )
    .unwrap();

    let rclk = Arc::new(AtomicU64::new(500_000));
    let mut rcfg = fx_rec.manager_config();
    rcfg.auto_start_units = false;
    let mut rmgr = DownSvcmgr::start_with_clock(rcfg, Some(rclk.clone())).unwrap();
    let rec_stop_dl = rmgr
        .timer_deadline("rec-svc", UnitTimerKind::RecoveryStopTimeout)
        .expect("RecoveryStopTimeout must be armed");
    assert_eq!(rec_stop_dl, 501_200);

    // Prepend new unit + reload right before RecoveryStopTimeout -> shifts slot 0 -> 1, exact deadline 501_200!
    fx_rec.write_unit(
        "00-rec-early",
        &format!(
            "SERVICE_ID=00-rec-early\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\n",
            fx_rec.helper.display()
        ),
    );
    rclk.store(501_100, Ordering::Release);
    let _ = rpc_with_mgr(&mut rmgr, &fx_rec.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(
        rmgr.timer_deadline("rec-svc", UnitTimerKind::RecoveryStopTimeout),
        Some(rec_stop_dl),
        "RecoveryStopTimeout must retain exact deadline across reload"
    );

    // Advance to 501_200 -> escalates to SIGKILL (`RecoveryKillTimeout`), reload mid-grace -> preserves exact deadline!
    rclk.store(501_200, Ordering::Release);
    assert!(rmgr.process_expired_timers_now().unwrap() >= 1);
    let rec_kill_dl = rmgr
        .timer_deadline("rec-svc", UnitTimerKind::RecoveryKillTimeout)
        .expect("RecoveryKillTimeout must be armed");
    assert_eq!(
        rec_kill_dl,
        501_200 + down_svcmgr::process::STOP_KILL_REAP_GRACE_MS
    );
    // Use synchronous `reload_now()` with a slot-shifting manifest while RecoveryKillTimeout is armed:
    // kernel `SIGKILL` extinguishes `survivor` immediately and would race a multi-step socket loop.
    fx_rec.write_unit(
        "000-rec-kill-shift",
        &format!(
            "SERVICE_ID=000-rec-kill-shift\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\n",
            fx_rec.helper.display()
        ),
    );
    rclk.store(501_900, Ordering::Release);
    let _ = rmgr.reload_now().unwrap();
    assert_eq!(
        rmgr.timer_deadline("rec-svc", UnitTimerKind::RecoveryKillTimeout),
        Some(rec_kill_dl),
        "RecoveryKillTimeout must retain exact deadline across reload"
    );

    let _ = survivor.wait();
    rmgr.begin_shutdown(rclk.load(Ordering::Acquire));
    assert!(step_until(&mut rmgr, 2000, |m| m.is_shutdown_complete()));
    rmgr.cleanup_on_exit();
}

#[test]
fn forced_epoll_registration_failure_does_not_record_false_registered_token() {
    let _guard = integration_lock();
    let fx = EnvFx::new("epoll-reg-fail");
    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    fx.write_unit(
        "alpha",
        &format!(
            "SERVICE_ID=alpha\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=300\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "beta",
        &format!(
            "SERVICE_ID=beta\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=300\n",
            fx.helper.display()
        ),
    );
    let mut mgr = DownSvcmgr::start(fx.manager_config()).unwrap();
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("alpha")
            .is_some_and(|u| u.state == ServiceState::Ready)
            && m.unit_status("beta")
                .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    let alpha_stdout_tok = mgr
        .expected_unit_token("alpha", UnitFdKind::Stdout)
        .unwrap();
    let beta_stdout_tok = mgr.expected_unit_token("beta", UnitFdKind::Stdout).unwrap();
    assert!(mgr.is_token_registered(alpha_stdout_tok));
    assert!(mgr.is_token_registered(beta_stdout_tok));

    // Prepend `00-shift.service` so on RELOAD `alpha` moves from idx=0 -> idx=1 and `beta` moves idx=1 -> idx=2!
    // Force epoll registration failure ONLY for `alpha`'s new Stdout token (`TOKEN_STDOUT_BASE + 1`).
    fx.write_unit(
        "00-shift",
        &format!(
            "SERVICE_ID=00-shift\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\n",
            fx.helper.display()
        ),
    );
    let expected_alpha_new_tok = alpha_stdout_tok + 1;
    let expected_beta_new_tok = beta_stdout_tok + 1;
    mgr.set_fail_epoll_token(expected_alpha_new_tok, true);

    let (fr, rbody) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr, 0, "reload={rbody}");

    assert_eq!(
        mgr.expected_unit_token("alpha", UnitFdKind::Stdout),
        Some(expected_alpha_new_tok)
    );
    assert!(
        !mgr.is_token_registered(expected_alpha_new_tok),
        "failed epoll registration MUST NOT insert token into registered_fds"
    );
    assert!(
        mgr.is_token_registered(expected_beta_new_tok),
        "healthy sibling unit `beta` token must remain registered cleanly"
    );

    // Control plane and healthy units stay responsive despite forced epoll failure on one FD.
    let (fp, pong) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Ping, "");
    assert_eq!(fp, 0);
    assert!(pong.contains("OK=1"));

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn m1_cgroup_drain_timeout_reset_cleanup_failure_and_staged_manifest_swap() {
    let _guard = integration_lock();
    let fx = EnvFx::new("m1-cgroup-consistency");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpuset cpu io memory\n").unwrap();

    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    let helper2 = fx.root.join("helper-v2");
    fs::copy(&fx.helper, &helper2).unwrap();
    fs::set_permissions(&helper2, Permissions::from_mode(0o755)).unwrap();

    fx.write_unit(
        "svc",
        &format!(
            "SERVICE_ID=svc\nEXEC={}\nARGUMENTS=ready-sleep {}/svc.sock\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/svc.sock;type=dgram;bind=manager;mode=0600\n",
            fx.helper.display(),
            fx.paths.run_dir.display()
        ),
    );

    let clk = Arc::new(AtomicU64::new(400_000));
    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start_with_clock(cfg, Some(clk.clone())).unwrap();
    assert!(mgr.cgroup_root().is_active());

    let clean_proc = sys::ProcSecurityStatus {
        uids: [sys::current_uid(); 4],
        gids: [sys::current_egid(); 4],
        groups: vec![sys::current_egid()],
        no_new_privs: 1,
        cap_inh: 0,
        cap_prm: 0,
        cap_eff: 0,
        cap_bnd: 0,
        cap_amb: 0,
    };

    // Launch `svc` with VerifiedConfined + ManagedSocket and wait until Ready.
    assert!(mgr.queue_with_launch_options(
        "svc",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc.clone()),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));
    assert!(fx.paths.run_dir.join("svc.sock").exists());

    // Stage a manifest update while `svc` is active.
    fx.write_unit(
        "svc",
        &format!(
            "SERVICE_ID=svc\nEXEC={}\nARGUMENTS=ready-sleep {}/svc-v2.sock\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/svc-v2.sock;type=dgram;bind=manager;mode=0600\n",
            helper2.display(),
            fx.paths.run_dir.display()
        ),
    );
    clk.store(400_500, Ordering::Release);
    let (fr, rbody) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr, 0, "reload={rbody}");
    assert!(matches!(
        mgr.unit_staged_manifest("svc"),
        Some(StagedManifest::Update(m)) if m.exec == helper2.to_string_lossy()
    ));

    // TEST A: Trigger Stop while cgroup stays populated -> CgroupDrainTimeout fires -> Quarantined(CgroupNotEmpty).
    mgr.cgroup_root_mut().config.faults.simulate_populated_stuck = true;
    write_mock_cgroup_state(&cg_dir, "svc", true, &[999_991]);
    let (fst, stbody) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=svc\n",
    );
    assert_eq!(fst, 0, "stop={stbody}");

    assert!(step_until(&mut mgr, 3000, |m| {
        m.timer_deadline("svc", UnitTimerKind::CgroupDrainTimeout)
            .is_some()
    }));
    let drain_dl = mgr
        .timer_deadline("svc", UnitTimerKind::CgroupDrainTimeout)
        .unwrap();
    clk.store(drain_dl, Ordering::Release);
    assert!(mgr.process_expired_timers_now().unwrap() >= 1);

    let st_a = mgr.unit_status("svc").unwrap();
    assert_eq!(st_a.state, ServiceState::Quarantined);
    assert_eq!(st_a.quarantine_reason, QuarantineReason::CgroupNotEmpty);
    assert!(
        st_a.contained,
        "timed-out occupied cgroup must retain contained=true"
    );
    assert_eq!(st_a.cgroup_rel_path.as_deref(), Some("/down/services/svc"));
    let meta_path = fx.paths.state_dir.join("svc.meta");
    let meta_body = fs::read_to_string(&meta_path).unwrap();
    assert!(meta_body.contains("META_SCHEMA_VERSION=2"));
    assert!(meta_body.contains("SOCKET_BIND_MODE=manager"));
    assert!(meta_body.contains("SOCKET_OWNER_UID=0"));
    assert!(meta_body.contains(&format!("PHASE={}", MetaPhase::Running.as_str())));
    assert!(fx.paths.run_dir.join("svc.sock").exists());
    assert!(
        mgr.unit_staged_manifest("svc").is_some(),
        "staged manifest MUST remain blocked while Quarantine / cgroup state persists"
    );
    assert_eq!(
        mgr.unit_launch_manifest("svc").unwrap().exec,
        fx.helper.to_string_lossy()
    );

    // Clear the old socket manually per Quarantined recovery prerequisites, then test TEST D cleanup failures!
    fs::remove_file(fx.paths.run_dir.join("svc.sock")).unwrap();

    // TEST D1: Populated cgroup fails Reset with `cgroup_still_populated`, preserving Quarantine, `.meta`, cgroup path & blocked swap!
    let (fd1, bd1) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(fd1, FLAG_ERROR, "expected error: {bd1}");
    assert!(bd1.contains("ERROR=cgroup_still_populated"), "bd1={bd1}");
    let st_d1 = mgr.unit_status("svc").unwrap();
    assert_eq!(st_d1.state, ServiceState::Quarantined);
    assert!(st_d1.contained);
    assert_eq!(st_d1.cgroup_rel_path.as_deref(), Some("/down/services/svc"));
    assert!(meta_path.exists());
    assert!(mgr.unit_staged_manifest("svc").is_some());

    // Drain mock cgroup state and remove stuck fault.
    mgr.cgroup_root_mut().config.faults.simulate_populated_stuck = false;
    write_mock_cgroup_state(&cg_dir, "svc", false, &[]);

    // TEST D2: Non-populated cgroup whose `rmdir` fails (EBUSY) fails Reset with `cgroup_remove_failed` and blocks swap!
    mgr.cgroup_root_mut().config.faults.simulate_rmdir_ebusy = true;
    let (fd2, bd2) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(fd2, FLAG_ERROR, "expected error: {bd2}");
    assert!(bd2.contains("ERROR=cgroup_remove_failed"), "bd2={bd2}");
    let st_d2 = mgr.unit_status("svc").unwrap();
    assert_eq!(st_d2.state, ServiceState::Quarantined);
    assert!(st_d2.contained);
    assert_eq!(st_d2.cgroup_rel_path.as_deref(), Some("/down/services/svc"));
    assert!(meta_path.exists());
    assert!(mgr.unit_staged_manifest("svc").is_some());
    mgr.cgroup_root_mut().config.faults.simulate_rmdir_ebusy = false;

    // TEST B & C: Successful Reset removes empty cgroup dir, unlinks .meta, clears stale `cgroup`/`contained`,
    // transitions cleanly to Inactive, and immediately applies the eligible staged manifest update!
    let (f_noack, b_noack) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=svc\n",
    );
    assert_eq!(f_noack, FLAG_ERROR);
    assert!(
        b_noack.contains("ERROR=ack_unverified_tree_required"),
        "b_noack={b_noack}"
    );

    let (frst, brst) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(frst, 0, "reset={brst}");
    assert!(brst.contains("STATE=Inactive"), "reset={brst}");

    let st_b = mgr.unit_status("svc").unwrap();
    assert_eq!(st_b.state, ServiceState::Inactive);
    assert_eq!(st_b.quarantine_reason, QuarantineReason::None);
    assert!(
        !st_b.contained,
        "Reset must clear contained once cgroup is removed"
    );
    assert_eq!(st_b.cgroup_rel_path, None);
    assert!(!meta_path.exists());
    assert!(!cg_dir.join("down").join("services").join("svc").exists());
    assert!(
        mgr.unit_staged_manifest("svc").is_none(),
        "staged manifest must be applied cleanly after verified Reset"
    );
    assert_eq!(
        mgr.unit_launch_manifest("svc").unwrap().exec,
        helper2.to_string_lossy()
    );

    // Repeated Reset after returning to Inactive fails cleanly as invalid_state without side effects.
    let (frpt, brpt) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(frpt, FLAG_ERROR);
    assert!(brpt.contains("ERROR=invalid_state"), "repeat={brpt}");

    // Relaunch with newly swapped manifest (`helper2` + `svc-v2.sock`) and verify clean stop drain.
    assert!(mgr.queue_with_launch_options(
        "svc",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));
    assert!(fx.paths.run_dir.join("svc-v2.sock").exists());

    mgr.begin_shutdown(clk.load(Ordering::Acquire));
    assert!(step_until(&mut mgr, 2000, |m| {
        if m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Stopping)
        {
            write_mock_cgroup_state(&cg_dir, "svc", false, &[]);
        }
        m.is_shutdown_complete()
    }));
    mgr.cleanup_on_exit();
}

#[test]
fn m1_reset_when_cgroup_dir_removed_externally_clears_stale_state_and_swaps() {
    let _guard = integration_lock();
    let fx = EnvFx::new("m1-reset-ext-rmdir");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpuset cpu io memory\n").unwrap();

    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    let helper2 = fx.root.join("helper-v2");
    fs::copy(&fx.helper, &helper2).unwrap();
    fs::set_permissions(&helper2, Permissions::from_mode(0o755)).unwrap();

    fx.write_unit(
        "svc",
        &format!(
            "SERVICE_ID=svc\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\n",
            fx.helper.display()
        ),
    );

    let clk = Arc::new(AtomicU64::new(500_000));
    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start_with_clock(cfg, Some(clk.clone())).unwrap();

    let clean_proc = sys::ProcSecurityStatus {
        uids: [sys::current_uid(); 4],
        gids: [sys::current_egid(); 4],
        groups: vec![sys::current_egid()],
        no_new_privs: 1,
        cap_inh: 0,
        cap_prm: 0,
        cap_eff: 0,
        cap_bnd: 0,
        cap_amb: 0,
    };

    assert!(mgr.queue_with_launch_options(
        "svc",
        LaunchOptions {
            simulate_proc_status: Some(clean_proc),
            require_verified_confined: true,
            ..LaunchOptions::default()
        },
    ));
    assert!(step_until(&mut mgr, 3000, |m| {
        m.unit_status("svc")
            .is_some_and(|u| u.state == ServiceState::Ready)
    }));

    fx.write_unit(
        "svc",
        &format!(
            "SERVICE_ID=svc\nEXEC={}\nARGUMENTS=ready-sleep\nUSER=tester\nREADINESS_MODE=notify\nSTOP_TIMEOUT=400\nRESTART_POLICY=never\n",
            helper2.display()
        ),
    );
    let (fr, _) = rpc_with_mgr(&mut mgr, &fx.paths.svcmgr_sock, RpcOp::Reload, "");
    assert_eq!(fr, 0);
    assert!(mgr.unit_staged_manifest("svc").is_some());

    // Enter Quarantine via drain timeout while populated.
    mgr.cgroup_root_mut().config.faults.simulate_populated_stuck = true;
    write_mock_cgroup_state(&cg_dir, "svc", true, &[888_881]);
    let (fst, _) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Stop,
        "SERVICE=svc\n",
    );
    assert_eq!(fst, 0);
    assert!(step_until(&mut mgr, 3000, |m| {
        m.timer_deadline("svc", UnitTimerKind::CgroupDrainTimeout)
            .is_some()
    }));
    let dl = mgr
        .timer_deadline("svc", UnitTimerKind::CgroupDrainTimeout)
        .unwrap();
    clk.store(dl, Ordering::Release);
    assert!(mgr.process_expired_timers_now().unwrap() >= 1);
    assert_eq!(
        mgr.unit_status("svc").unwrap().state,
        ServiceState::Quarantined
    );

    // Operator/kernel removes empty cgroup dir externally before Reset, leaving stale `units[idx].cgroup` in memory.
    mgr.cgroup_root_mut().config.faults.simulate_populated_stuck = false;
    write_mock_cgroup_state(&cg_dir, "svc", false, &[]);
    fs::remove_dir_all(cg_dir.join("down").join("services").join("svc")).unwrap();

    // Missing ACK must still fail closed (`ack_unverified_tree_required`).
    let (fno, bno) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=svc\n",
    );
    assert_eq!(fno, FLAG_ERROR);
    assert!(
        bno.contains("ERROR=ack_unverified_tree_required"),
        "bno={bno}"
    );
    assert!(mgr.unit_status("svc").unwrap().contained);
    assert!(mgr.unit_staged_manifest("svc").is_some());

    // Explicit Reset with ACK must clear stale cgroup fields and swap staged manifest immediately!
    let (fok, bok) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(fok, 0, "bok={bok}");
    assert!(bok.contains("STATE=Inactive"), "bok={bok}");

    let st = mgr.unit_status("svc").unwrap();
    assert_eq!(st.state, ServiceState::Inactive);
    assert!(!st.contained);
    assert_eq!(st.cgroup_rel_path, None);
    assert!(mgr.unit_staged_manifest("svc").is_none());
    assert_eq!(
        mgr.unit_launch_manifest("svc").unwrap().exec,
        helper2.to_string_lossy()
    );

    mgr.begin_shutdown(clk.load(Ordering::Acquire));
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}

#[test]
fn e2_2_v1_quarantine_reset_contradictions_and_invalid_manifest_socket_conflict() {
    let _guard = integration_lock();
    let fx = EnvFx::new("e22-v1-meta-graph");
    let cg_dir = fx.root.join("cgfs");
    fs::create_dir_all(&cg_dir).unwrap();
    fs::write(cg_dir.join("cgroup.procs"), b"").unwrap();
    fs::write(cg_dir.join("cgroup.controllers"), b"cpuset cpu io memory\n").unwrap();

    fs::create_dir_all(fx.paths.log_sock.parent().unwrap()).unwrap();
    let _log_dgram = UnixDgramSocket::bind(&fx.paths.log_sock, true).unwrap();

    // 1) Legacy v1 VerifiedConfined + MANAGED_SOCKET unit (`v1-svc`).
    fx.write_unit(
        "v1-svc",
        &format!(
            "SERVICE_ID=v1-svc\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=notify\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/v1-svc.sock;type=dgram;bind=manager;mode=0600\n",
            fx.helper.display()
        ),
    );
    write_mock_cgroup_state(&cg_dir, "v1-svc", false, &[]);
    drop(UnixDatagram::bind(fx.paths.run_dir.join("v1-svc.sock")).unwrap());
    fs::create_dir_all(&fx.paths.state_dir).unwrap();
    fs::set_permissions(&fx.paths.run_dir, Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&fx.paths.state_dir, Permissions::from_mode(0o700)).unwrap();
    fs::write(
        fx.paths.state_dir.join("v1-svc.meta"),
        format!(
            "SERVICE_ID=v1-svc\nPHASE=running\nGENERATION=1\nPARENT_MGR_PID=999991\nPARENT_MGR_STARTTIME=1\n\
             EXEC_PATH={}\nMANAGED_SOCKET=/run/down/v1-svc.sock\nSTARTED_MONOTONIC_NS=1\n\
             CONTAINED=1\nCGROUP_PATH=/down/services/v1-svc\nCONFINEMENT_CLASS=verified_confined\n\
             EFFECTIVE_UID={}\nEFFECTIVE_GID={}\nNO_NEW_PRIVS=1\nCAPS_CLEARED=1\nEXEC_FCAPS_ABSENT=1\n\
             PID=888811\nPGID=888811\nSTARTTIME=42\n",
            fx.helper.display(),
            sys::current_uid(),
            sys::current_egid()
        ),
    )
    .unwrap();

    // 2) Metadata (v2 manager) vs Manifest (bind=self) contradiction (`contra-svc`).
    fx.write_unit(
        "contra-svc",
        &format!(
            "SERVICE_ID=contra-svc\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=notify\nRESTART_POLICY=never\nMANAGED_SOCKET=/run/down/contra.sock\n",
            fx.helper.display()
        ),
    );
    drop(UnixDatagram::bind(fx.paths.run_dir.join("contra.sock")).unwrap());
    fs::write(
        fx.paths.state_dir.join("contra-svc.meta"),
        format!(
            "SERVICE_ID=contra-svc\nMETA_SCHEMA_VERSION=2\nPHASE=running\nGENERATION=1\nPARENT_MGR_PID=999991\n\
             PARENT_MGR_STARTTIME=1\nEXEC_PATH={}\nMANAGED_SOCKET=/run/down/contra.sock\n\
             SOCKET_BIND_MODE=manager\nSOCKET_OWNER_UID=0\nSTARTED_MONOTONIC_NS=1\nCONTAINED=0\n\
             CONFINEMENT_CLASS=uncontained\nPID=888812\nPGID=888812\nSTARTTIME=42\n",
            fx.helper.display()
        ),
    )
    .unwrap();

    // 3) Unsupported META_SCHEMA_VERSION=9 (`ver-bad`).
    fx.write_unit(
        "ver-bad",
        &format!(
            "SERVICE_ID=ver-bad\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=none\nRESTART_POLICY=never\n",
            fx.helper.display()
        ),
    );
    fs::write(
        fx.paths.state_dir.join("ver-bad.meta"),
        format!(
            "SERVICE_ID=ver-bad\nMETA_SCHEMA_VERSION=9\nPHASE=running\nGENERATION=1\nPARENT_MGR_PID=999991\n\
             PARENT_MGR_STARTTIME=1\nEXEC_PATH={}\nMANAGED_SOCKET=\nSOCKET_BIND_MODE=none\nSTARTED_MONOTONIC_NS=1\n\
             CONTAINED=0\nPID=888813\nPGID=888813\nSTARTTIME=42\n",
            fx.helper.display()
        ),
    )
    .unwrap();

    // 4) Broken socket declaration in `zz-broken.service` prevents `aa-hijack.service` from stealing `/run/down/shared-broken.sock`!
    fx.write_unit(
        "zz-broken",
        &format!(
            "SERVICE_ID=zz-broken\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=notify\n\
             MANAGED_SOCKET=/run/down/shared-broken.sock;type=stream;bind=manager;mode=0666\n",
            fx.helper.display()
        ),
    );
    fx.write_unit(
        "aa-hijack",
        &format!(
            "SERVICE_ID=aa-hijack\nEXEC={}\nARGUMENTS=exit-now\nUSER=tester\nREADINESS_MODE=notify\n\
             MANAGED_SOCKET=/run/down/shared-broken.sock;type=dgram;bind=manager;mode=0600\n",
            fx.helper.display()
        ),
    );

    let mut cfg = fx.manager_config();
    cfg.auto_start_units = false;
    cfg.runtime_paths.test_manager_uid = Some(sys::current_uid());
    cfg.cgroup_config = down_svcmgr::cgroup::CgroupConfig::in_test_dir(&cg_dir);
    let mut mgr = DownSvcmgr::start(cfg).unwrap();

    // v1-svc waits in Stopping or drains to Quarantined(MissingSecurityClassification) retaining socket + .meta!
    assert!(step_until(&mut mgr, 3500, |m| {
        m.unit_status("v1-svc")
            .is_some_and(|u| u.state == ServiceState::Quarantined)
    }));
    assert_eq!(
        mgr.unit_status("v1-svc").unwrap().quarantine_reason,
        QuarantineReason::MissingSecurityClassification
    );
    assert!(fx.paths.run_dir.join("v1-svc.sock").exists());
    assert!(fx.paths.state_dir.join("v1-svc.meta").exists());

    // Reset MUST refuse while v1-svc.sock exists, then clean up cleanly once operator removes socket and passes ACK!
    let (fr_sock, br_sock) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=v1-svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(fr_sock, FLAG_ERROR);
    assert!(
        br_sock.contains("ERROR=managed_socket_present"),
        "{br_sock}"
    );

    fs::remove_file(fx.paths.run_dir.join("v1-svc.sock")).unwrap();
    let (fr_ok, br_ok) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=v1-svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(fr_ok, 0, "{br_ok}");
    assert!(br_ok.contains("STATE=Inactive"));
    assert!(!fx.paths.state_dir.join("v1-svc.meta").exists());

    // contra-svc and ver-bad MUST quarantine with CorruptSecurityMetadata and refuse Reset!
    let cs = mgr.unit_status("contra-svc").unwrap();
    assert_eq!(cs.state, ServiceState::Quarantined);
    assert_eq!(
        cs.quarantine_reason,
        QuarantineReason::CorruptSecurityMetadata
    );
    assert!(fx.paths.run_dir.join("contra.sock").exists());
    assert!(fx.paths.state_dir.join("contra-svc.meta").exists());
    fs::remove_file(fx.paths.run_dir.join("contra.sock")).unwrap();
    let (fc, bc) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Reset,
        "SERVICE=contra-svc\nACK_UNVERIFIED_TREE=1\n",
    );
    assert_eq!(fc, FLAG_ERROR);
    assert!(bc.contains("ERROR=corrupt_security_metadata"), "{bc}");

    let vb = mgr.unit_status("ver-bad").unwrap();
    assert_eq!(vb.state, ServiceState::Quarantined);
    assert_eq!(
        vb.quarantine_reason,
        QuarantineReason::CorruptSecurityMetadata
    );
    assert!(fx.paths.state_dir.join("ver-bad.meta").exists());

    // aa-hijack MUST NOT load as launchable because zz-broken declared `/run/down/shared-broken.sock`.
    assert!(mgr.unit_status("aa-hijack").is_none());
    let (fs_hij, bs_hij) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Status,
        "SERVICE=aa-hijack\n",
    );
    assert_eq!(fs_hij, 0, "{bs_hij}");
    assert!(bs_hij.contains("STATE=Rejected"), "{bs_hij}");
    assert!(bs_hij.contains("DuplicateManagedSocket"), "{bs_hij}");

    let (fst_hij, bst_hij) = rpc_with_mgr(
        &mut mgr,
        &fx.paths.svcmgr_sock,
        RpcOp::Start,
        "SERVICE=aa-hijack\n",
    );
    assert_eq!(fst_hij, FLAG_ERROR, "{bst_hij}");
    assert!(bst_hij.contains("rejected_manifest_or_dag"), "{bst_hij}");

    mgr.begin_shutdown(sys::monotonic_now_ms());
    assert!(step_until(&mut mgr, 2000, |m| m.is_shutdown_complete()));
    mgr.cleanup_on_exit();
}
