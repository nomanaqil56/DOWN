//! Real single-threaded process end-to-end tests (`harness = false`) for `down_runtime::activation`.

use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use down_runtime::activation::{
    ActivatedSocketType, ActivationOutcome, ExpectedSocket, adopt_inherited_sockets,
    adopt_inherited_sockets_with,
};
use down_runtime::error::DownError;
use down_runtime::ipc::{UnixDgramSocket, UnixSeqpacketListener, UnixSeqpacketStream};

const F_DUPFD: i32 = 0;
const F_DUPFD_CLOEXEC: i32 = 1030;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;
const SYS_CLOSE_RANGE: isize = 436;

unsafe extern "C" {
    fn fork() -> i32;
    fn getpid() -> i32;
    fn _exit(status: i32) -> !;
    fn execve(pathname: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn dup2(oldfd: RawFd, newfd: RawFd) -> RawFd;
    fn fcntl(fd: RawFd, cmd: i32, ...) -> i32;
    fn syscall(num: isize, ...) -> isize;
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "down-rt-e2e-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn fd_is_open(fd: RawFd) -> bool {
    unsafe { fcntl(fd, F_GETFD) >= 0 }
}

fn fd_has_cloexec(fd: RawFd) -> bool {
    let flags = unsafe { fcntl(fd, F_GETFD) };
    flags >= 0 && (flags & FD_CLOEXEC) != 0
}

fn clear_cloexec(fd: RawFd) {
    let flags = unsafe { fcntl(fd, F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(unsafe { fcntl(fd, F_SETFD, flags & !FD_CLOEXEC) }, 0);
}

fn format_listen_pid_into(buf: &mut [u8; 32], pid: i32) {
    // Async-signal-safe decimal formatting into pre-allocated `"LISTEN_PID=\0..."` buffer.
    let prefix = b"LISTEN_PID=";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut digits = [0u8; 16];
    let mut n = pid as u32;
    let mut len = 0usize;
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut pos = prefix.len();
    for i in (0..len).rev() {
        buf[pos] = digits[i];
        pos += 1;
    }
    buf[pos] = 0;
}

struct ChildSpec<'a> {
    case_name: &'a str,
    fds_in_range: &'a [(RawFd, RawFd)], // (target_slot, source_fd)
    extra_stray_fds: &'a [(RawFd, RawFd)], // (target_slot >= 3+K, source_fd)
    listen_pid_override: Option<&'a str>,
    listen_fds: Option<&'a str>,
    listen_fdnames: Option<&'a str>,
    aux_dir: Option<&'a Path>,
}

fn spawn_clean_activated_child(spec: &ChildSpec<'_>) -> i32 {
    let self_exe = std::env::current_exe().unwrap();
    let exe_cstr = CString::new(self_exe.to_string_lossy().as_bytes()).unwrap();
    let devnull = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .unwrap();

    let mut env_cstrs =
        vec![CString::new(format!("DOWN_ACT_E2E_CASE={}", spec.case_name)).unwrap()];
    if let Some(d) = spec.aux_dir {
        env_cstrs.push(CString::new(format!("DOWN_ACT_TMP={}", d.display())).unwrap());
    }
    if let Some(fds) = spec.listen_fds {
        env_cstrs.push(CString::new(format!("LISTEN_FDS={fds}")).unwrap());
    }
    if let Some(names) = spec.listen_fdnames {
        env_cstrs.push(CString::new(format!("LISTEN_FDNAMES={names}")).unwrap());
    }
    let mut pid_slot_buf = [0u8; 32];
    let use_dynamic_pid = match spec.listen_pid_override {
        Some(explicit) => {
            env_cstrs.push(CString::new(format!("LISTEN_PID={explicit}")).unwrap());
            false
        }
        None => spec.listen_fds.is_some(),
    };

    let argv_ptrs: [*const u8; 2] = [exe_cstr.as_ptr().cast::<u8>(), core::ptr::null()];
    let mut env_ptrs: Vec<*const u8> = env_cstrs.iter().map(|s| s.as_ptr().cast::<u8>()).collect();
    if use_dynamic_pid {
        env_ptrs.push(pid_slot_buf.as_ptr());
    }
    env_ptrs.push(core::ptr::null());

    let devnull_raw = devnull.as_raw_fd();
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        if use_dynamic_pid {
            let child_pid = unsafe { getpid() };
            format_listen_pid_into(&mut pid_slot_buf, child_pid);
        }

        // First stage sources >= 2000 so low `[0, sanitize_from)` AND canary strays (e.g. 1050)
        // never collide during `dup2`, and we close `>= 2000` after placing all slots!
        const STAGE_BASE: i32 = 2000;
        let dn_hi = unsafe { fcntl(devnull_raw, F_DUPFD_CLOEXEC, STAGE_BASE) };
        if dn_hi < 0 {
            unsafe { _exit(91) };
        }
        let mut staged_act = [-1i32; 16];
        let mut staged_stray = [-1i32; 8];
        for (i, &(_, src)) in spec.fds_in_range.iter().enumerate() {
            let s = unsafe { fcntl(src, F_DUPFD_CLOEXEC, STAGE_BASE) };
            if s < 0 {
                unsafe { _exit(92) };
            }
            staged_act[i] = s;
        }
        for (i, &(_, src)) in spec.extra_stray_fds.iter().enumerate() {
            let s = unsafe { fcntl(src, F_DUPFD_CLOEXEC, STAGE_BASE) };
            if s < 0 {
                unsafe { _exit(93) };
            }
            staged_stray[i] = s;
        }

        if unsafe { dup2(dn_hi, 0) } < 0 {
            unsafe { _exit(94) };
        }
        // Close [3, STAGE_BASE) first so `[3, 2000)` has NO stray FDs unless explicitly placed!
        if unsafe { syscall(SYS_CLOSE_RANGE, 3, (STAGE_BASE - 1) as isize, 0) } != 0 {
            unsafe { _exit(95) };
        }

        for (i, &(target, _)) in spec.fds_in_range.iter().enumerate() {
            if unsafe { dup2(staged_act[i], target) } < 0 {
                unsafe { _exit(96) };
            }
        }
        for (i, &(target, _)) in spec.extra_stray_fds.iter().enumerate() {
            if unsafe { dup2(staged_stray[i], target) } < 0 {
                unsafe { _exit(97) };
            }
        }

        // Close all staging copies >= STAGE_BASE while preserving lower strays (e.g. 4 or 1050).
        if unsafe { syscall(SYS_CLOSE_RANGE, STAGE_BASE as isize, u32::MAX as isize, 0) } != 0 {
            unsafe { _exit(99) };
        }

        unsafe {
            execve(
                exe_cstr.as_ptr().cast::<u8>(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
            )
        };
        unsafe { _exit(127) };
    }

    let mut status: i32 = 0;
    let rc = unsafe { waitpid(pid, &mut status, 0) };
    assert_eq!(rc, pid);
    if (status & 0x7f) == 0 {
        (status & 0xff00) >> 8
    } else {
        128 + (status & 0x7f)
    }
}

fn child_main(case_name: &str) -> i32 {
    match case_name {
        "ok_multi_sockets" => {
            let tmp = PathBuf::from(std::env::var_os("DOWN_ACT_TMP").unwrap());
            let ActivationOutcome::Activated(mut set) = adopt_inherited_sockets().unwrap() else {
                return 10;
            };
            if set.len() != 3 || set.is_empty() {
                return 11;
            }
            for fd in 3..=5 {
                if !fd_has_cloexec(fd) {
                    return 12;
                }
            }

            let dgram = set.take_by_name("/run/down/dgram.sock").unwrap();
            assert_eq!(dgram.socket_type(), ActivatedSocketType::Dgram);
            assert!(!dgram.is_listening());
            assert!(dgram.passcred_enabled());
            let dgram_sock = dgram.into_dgram().unwrap();

            let tx = UnixDgramSocket::unbound().unwrap();
            tx.send_to(b"ACT_DGRAM", &tmp.join("dgram.sock")).unwrap();
            let mut dbuf = [0u8; 32];
            let (dn, creds) = dgram_sock.recv_authenticated(&mut dbuf).unwrap().unwrap();
            assert_eq!(&dbuf[..dn], b"ACT_DGRAM");
            assert_eq!(creds.pid, std::process::id() as i32);

            let seq = set.take_by_name("/run/down/seq.sock").unwrap();
            assert_eq!(seq.socket_type(), ActivatedSocketType::Seqpacket);
            assert!(seq.is_listening());
            let listener = seq.into_seqpacket_listener().unwrap();
            let client = UnixSeqpacketStream::connect(&tmp.join("seq.sock")).unwrap();
            let srv = listener.accept().unwrap().unwrap();
            client.send(b"ACT_SEQ").unwrap();
            let mut sbuf = [0u8; 32];
            let sn = srv.recv(&mut sbuf).unwrap().unwrap();
            assert_eq!(&sbuf[..sn], b"ACT_SEQ");

            let strm = set.take_by_name("/run/down/strm.sock").unwrap();
            assert_eq!(strm.socket_type(), ActivatedSocketType::Stream);
            assert!(strm.is_listening());
            let unix_l = UnixListener::from(strm.into_owned_fd());
            let _c2 = std::os::unix::net::UnixStream::connect(tmp.join("strm.sock")).unwrap();
            let _s2 = unix_l.accept().unwrap();

            // Verify FD_CLOEXEC closes FDs 3, 4, 5 across subsequent exec().
            let out = Command::new("/bin/sh")
                .arg("-c")
                .arg("if [ -e /proc/$$/fd/3 ] || [ -e /proc/$$/fd/4 ] || [ -e /proc/$$/fd/5 ]; then exit 44; fi")
                .status()
                .unwrap();
            assert_eq!(out.code(), Some(0));
            0
        }
        "ok_with_expectations" => {
            let exps = [
                ExpectedSocket {
                    name: "/run/down/log.sock",
                    socket_type: ActivatedSocketType::Dgram,
                    require_passcred: Some(true),
                },
                ExpectedSocket {
                    name: "/run/down/ctrl.sock",
                    socket_type: ActivatedSocketType::Seqpacket,
                    require_passcred: None,
                },
            ];
            let ActivationOutcome::Activated(set) = adopt_inherited_sockets_with(&exps).unwrap()
            else {
                return 10;
            };
            assert_eq!(set.len(), 2);
            assert!(fd_has_cloexec(3));
            assert!(fd_has_cloexec(4));
            0
        }
        "mismatch_expectations_rollback" => {
            let wrong_exps = [
                ExpectedSocket {
                    name: "/run/down/log.sock",
                    socket_type: ActivatedSocketType::Dgram,
                    require_passcred: Some(true),
                },
                ExpectedSocket {
                    name: "/run/down/wrong.sock",
                    socket_type: ActivatedSocketType::Seqpacket,
                    require_passcred: None,
                },
            ];
            let err = adopt_inherited_sockets_with(&wrong_exps).unwrap_err();
            assert!(matches!(err, DownError::InvalidInput(_)));
            // Both batch FDs `[3, 5)` must have been atomically rolled back!
            assert!(!fd_is_open(3));
            assert!(!fd_is_open(4));
            0
        }
        "unexpected_low_fd" => {
            let err = adopt_inherited_sockets().unwrap_err();
            assert!(matches!(err, DownError::InvalidInput(_)));
            // Batch FD 3 closed atomically; unexpected unrelated FD 4 remains open.
            assert!(!fd_is_open(3));
            assert!(fd_is_open(4));
            0
        }
        "unexpected_high_fd" => {
            let err = adopt_inherited_sockets().unwrap_err();
            assert!(matches!(err, DownError::InvalidInput(_)));
            assert!(!fd_is_open(3));
            assert!(!fd_is_open(4));
            assert!(fd_is_open(1050));
            0
        }
        "gap_in_activation_range" => {
            let err = adopt_inherited_sockets().unwrap_err();
            assert!(matches!(err, DownError::Io(_)));
            // Batch FDs 3 and 5 must both close atomically despite missing gap at 4!
            assert!(!fd_is_open(3));
            assert!(!fd_is_open(4));
            assert!(!fd_is_open(5));
            0
        }
        "missing_passcred_rollback" => {
            let err = adopt_inherited_sockets().unwrap_err();
            assert!(matches!(err, DownError::MissingCredential(_)));
            assert!(!fd_is_open(3));
            assert!(!fd_is_open(4));
            0
        }
        "wrong_pid_preserves_unrelated_fd" => {
            let err = adopt_inherited_sockets().unwrap_err();
            assert!(matches!(err, DownError::InvalidInput(_)));
            // Must NEVER close caller descriptors when LISTEN_PID itself does not match!
            assert!(fd_is_open(3));
            assert!(fd_is_open(4));
            0
        }
        "standalone_preserves_fds" => {
            let outcome = adopt_inherited_sockets().unwrap();
            assert!(matches!(outcome, ActivationOutcome::Standalone));
            assert!(fd_is_open(3));
            assert!(fd_is_open(1050));
            0
        }
        "non_socket_rollback" => {
            let err = adopt_inherited_sockets().unwrap_err();
            assert!(matches!(err, DownError::InvalidInput(_)));
            assert!(!fd_is_open(3));
            assert!(!fd_is_open(4));
            0
        }
        _ => 99,
    }
}

fn new_dgram(path: &Path, passcred: bool) -> OwnedFd {
    let sock = UnixDgramSocket::bind(path, passcred).unwrap();
    let dup = unsafe { fcntl(sock.as_fd().as_raw_fd(), F_DUPFD, 3) };
    assert!(dup >= 0);
    unsafe { OwnedFd::from_raw_fd(dup) }
}

fn new_seqpacket_listener(path: &Path) -> OwnedFd {
    let l = UnixSeqpacketListener::bind(path).unwrap();
    let dup = unsafe { fcntl(l.as_fd().as_raw_fd(), F_DUPFD, 3) };
    assert!(dup >= 0);
    unsafe { OwnedFd::from_raw_fd(dup) }
}

fn new_stream_listener(path: &Path) -> OwnedFd {
    let l = UnixListener::bind(path).unwrap();
    let fd = OwnedFd::from(l);
    clear_cloexec(fd.as_raw_fd());
    fd
}

fn main() {
    if let Some(case_val) = std::env::var_os("DOWN_ACT_E2E_CASE") {
        let code = child_main(&case_val.to_string_lossy());
        std::process::exit(code);
    }

    let dir = temp_dir("suite");
    let dg_path = dir.join("dgram.sock");
    let sq_path = dir.join("seq.sock");
    let st_path = dir.join("strm.sock");
    let np_path = dir.join("nopc.sock");
    let stray_file = dir.join("stray.txt");
    fs::write(&stray_file, b"keep").unwrap();

    let dg_fd = new_dgram(&dg_path, true);
    let sq_fd = new_seqpacket_listener(&sq_path);
    let st_fd = new_stream_listener(&st_path);
    let np_fd = new_dgram(&np_path, false);
    let reg_fd = OwnedFd::from(fs::File::open(&stray_file).unwrap());
    clear_cloexec(reg_fd.as_raw_fd());

    // 1. Valid K=3 (Dgram + Seqpacket + Stream) end-to-end activation + IPC + CLOEXEC.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "ok_multi_sockets",
        fds_in_range: &[
            (3, dg_fd.as_raw_fd()),
            (4, sq_fd.as_raw_fd()),
            (5, st_fd.as_raw_fd()),
        ],
        extra_stray_fds: &[],
        listen_pid_override: None,
        listen_fds: Some("3"),
        listen_fdnames: Some("/run/down/dgram.sock:/run/down/seq.sock:/run/down/strm.sock"),
        aux_dir: Some(&dir),
    });
    assert_eq!(rc, 0, "ok_multi_sockets failed with {rc}");

    // 2. Valid caller expectation verification (`adopt_inherited_sockets_with`).
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "ok_with_expectations",
        fds_in_range: &[(3, dg_fd.as_raw_fd()), (4, sq_fd.as_raw_fd())],
        extra_stray_fds: &[],
        listen_pid_override: None,
        listen_fds: Some("2"),
        listen_fdnames: Some("/run/down/log.sock:/run/down/ctrl.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "ok_with_expectations failed with {rc}");

    // 3. Expectation mismatch atomically rolls back `[3, 5)`.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "mismatch_expectations_rollback",
        fds_in_range: &[(3, dg_fd.as_raw_fd()), (4, sq_fd.as_raw_fd())],
        extra_stray_fds: &[],
        listen_pid_override: None,
        listen_fds: Some("2"),
        listen_fdnames: Some("/run/down/log.sock:/run/down/ctrl.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "mismatch_expectations_rollback failed with {rc}");

    // 4. Unexpected low descriptor (fd = 4 outside `[0, 4)`) fails closed and rolls back FD 3.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "unexpected_low_fd",
        fds_in_range: &[(3, dg_fd.as_raw_fd())],
        extra_stray_fds: &[(4, reg_fd.as_raw_fd())],
        listen_pid_override: None,
        listen_fds: Some("1"),
        listen_fdnames: Some("/run/down/log.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "unexpected_low_fd failed with {rc}");

    // 5. Unexpected high descriptor (fd = 1050) fails closed and rolls back `[3, 5)` without touching 1050.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "unexpected_high_fd",
        fds_in_range: &[(3, dg_fd.as_raw_fd()), (4, sq_fd.as_raw_fd())],
        extra_stray_fds: &[(1050, reg_fd.as_raw_fd())],
        listen_pid_override: None,
        listen_fds: Some("2"),
        listen_fdnames: Some("/run/down/log.sock:/run/down/ctrl.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "unexpected_high_fd failed with {rc}");

    // 6. Gap inside [3, 6): 3 open, 4 closed, 5 open -> fails and closes BOTH 3 and 5 cleanly.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "gap_in_activation_range",
        fds_in_range: &[(3, dg_fd.as_raw_fd()), (5, sq_fd.as_raw_fd())],
        extra_stray_fds: &[],
        listen_pid_override: None,
        listen_fds: Some("3"),
        listen_fdnames: Some("/run/down/a.sock:/run/down/b.sock:/run/down/c.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "gap_in_activation_range failed with {rc}");

    // 7. Missing SO_PASSCRED on slot 4 rolls back slot 3 cleanly.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "missing_passcred_rollback",
        fds_in_range: &[(3, sq_fd.as_raw_fd()), (4, np_fd.as_raw_fd())],
        extra_stray_fds: &[],
        listen_pid_override: None,
        listen_fds: Some("2"),
        listen_fdnames: Some("/run/down/q.sock:/run/down/d.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "missing_passcred_rollback failed with {rc}");

    // 8. Wrong LISTEN_PID fails closed WITHOUT closing caller FDs at 3 and 4.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "wrong_pid_preserves_unrelated_fd",
        fds_in_range: &[(3, reg_fd.as_raw_fd()), (4, dg_fd.as_raw_fd())],
        extra_stray_fds: &[],
        listen_pid_override: Some("999999"),
        listen_fds: Some("2"),
        listen_fdnames: Some("/run/down/a.sock:/run/down/b.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "wrong_pid_preserves_unrelated_fd failed with {rc}");

    // 9. Standalone (all LISTEN_* absent) ignores arbitrary open FDs safely.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "standalone_preserves_fds",
        fds_in_range: &[(3, reg_fd.as_raw_fd())],
        extra_stray_fds: &[(1050, dg_fd.as_raw_fd())],
        listen_pid_override: None,
        listen_fds: None,
        listen_fdnames: None,
        aux_dir: None,
    });
    assert_eq!(rc, 0, "standalone_preserves_fds failed with {rc}");

    // 10. Non-socket descriptor in slot 4 rejects and closes `[3, 5)` atomically.
    let rc = spawn_clean_activated_child(&ChildSpec {
        case_name: "non_socket_rollback",
        fds_in_range: &[(3, dg_fd.as_raw_fd()), (4, reg_fd.as_raw_fd())],
        extra_stray_fds: &[],
        listen_pid_override: None,
        listen_fds: Some("2"),
        listen_fdnames: Some("/run/down/dgram.sock:/run/down/reg.sock"),
        aux_dir: None,
    });
    assert_eq!(rc, 0, "non_socket_rollback failed with {rc}");

    drop((dg_fd, sq_fd, st_fd, np_fd, reg_fd));
    let _ = fs::remove_dir_all(&dir);
    println!("test activation_e2e (10 end-to-end child process cases) ... ok");
}
