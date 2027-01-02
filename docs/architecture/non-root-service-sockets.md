# DOWN OS — M3.3.3E2: Secure Non-Root Service Socket Architecture

- **Milestone:** M3.3.3E2 (Architecture & Security Investigation — **Final Review Corrections Applied; Not Implemented**)
- **Repository Baseline:** `main` @ `558d448b844434bf7e6c52093227a1939f5466a1` (source code, manifests, Buildroot configs, and tests unchanged since M3.3.3E1)
- **Decision Record:** [ADR-0006: Non-Root Service Socket Architecture](../decisions/0006-non-root-service-sockets.md)
- **Status:** Corrected Architecture Specification Pending Final Independent Approval

> **Evidence Epistemology:** Behaviors inspected in repository source files and measured empirically on Linux headers/kernels are marked **Verified Fact**; target-deployment conditions pending E2 implementation/QEMU execution are marked **Assumption / Constraint**; unimplemented future changes are marked **Proposed Design (Unimplemented)**.

---

## 1. Executive Summary

### 1.1 The Core Problem
**Verified Fact:** Under `down-svcmgr`, [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) creates `/run/down` as `0o755` owned by `uid=0`, and [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) strictly enforces flat `/run/down/<filename>` paths for every `MANAGED_SOCKET`. Meanwhile, Stage 1 `VerifiedConfined` isolation drops UID/GID to non-root, zeroes all five capability sets, and enforces `PR_SET_NO_NEW_PRIVS=1` before `execveat()`. Because non-root processes cannot write to `0o755 root:root /run/down` and hold `CAP_DAC_OVERRIDE == 0`, `bind(2)` fails with `EACCES`. Currently this forces `down-logd` into `CooperativeRoot` (`USER=root`) and prevents future non-root services (`down-healthd`, `down-displayd`, `down-netd`, `down-tv-ui`) from hosting managed `/run/down/*.sock` endpoints.

### 1.2 Approved Direction & Final Corrections
**Option C — Manager-Controlled Socket Creation + Pre-Bound FD Inheritance (`LISTEN_FDS`)** is selected over Option A (per-service directories) and Option B (`SCM_RIGHTS` post-exec passing). This revision incorporates all prior review requirements plus final corrections for:
1. **Corrected Pathname Socket Permission Mechanism:** Eliminates the incorrect `fchmod(sock_fd)`-before-`bind()` assumption; specifies single-threaded scoped RAII `umask` around `bind(2)` paired with `run_dirfd`-anchored `fchownat(..., AT_SYMLINK_NOFOLLOW)`, `fchmodat2(..., AT_SYMLINK_NOFOLLOW)` for `0o660` group widening after GID assignment, and independent post-bind `openat(O_PATH | O_NOFOLLOW)` + `fstat` verification.
2. **Strict Unexpected Descriptor Validation:** Checks the complete `[3 + K .. u32::MAX]` descriptor range via `/proc/self/fd` without dev-tooling carveouts, backed by manager-side `sanitize_fds_from` before `setuid`.
3. **Documented Legacy `v1` `.meta` Quarantine Recovery Procedure:** Preserves fail-closed `MissingSecurityClassification` quarantine and all M3.3.3E1 `Reset` gates while giving operators an explicit recovery runbook.

---

## 2. Existing Architecture Findings

All items below are **Verified Facts** inspected directly in source files and runtime/header tests:

1. **Root-only `/run/down` anchor:** [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) ensures `/run/down` (`0o755`, `uid=0`) and holds `run_dirfd` (`O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, refusing `0o022`).
2. **Flat `MANAGED_SOCKET` namespace:** [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) mandates `<= 107` bytes, prefix `"/run/down/"`, `[A-Za-z0-9._-]`, zero `'/'` inside `<filename>`, and excludes `RESERVED_RUN_DOWN_NAMES`.
3. **Why non-root `MANAGED_SOCKET` fails today:** Inside [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1120-L1168), non-root services drop UID/GID and capabilities prior to `execveat()`. Any `bind("/run/down/<name>.sock")` fails `EACCES` (observed directly in ARM64 QEMU during M3.3.3E1).
4. **Why `down-logd` runs as `root`:** [`down-logd.service`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service) sets `USER=root`, `GROUP=root`, `MANAGED_SOCKET=/run/down/log.sock`. [`DownLogd::bind`](../../system/down-logd/src/daemon.rs#L50-L55) binds the socket itself, forcing `down-logd` into `ConfinementClass::CooperativeRoot`.
5. **Existing socket bind mode & `SO_PASSCRED` ordering flaws:**
   - [`bind_unix_socket`](../../system/down-runtime/src/ipc.rs#L582-L625) calls `fchmod(fd, masked)` on the unbound `sockfs` FD before `bind(2)` and falls back to path-based `fs::symlink_metadata` + `fs::set_permissions` afterward if `umask` clipped bits. Empirical Linux kernel tests confirm `bind(2)` intersects `i_mode` with `~current_umask()`: under `umask=0o022`, pre-bind `fchmod(sock_fd, 0o660)` creates `0o640` and `0o666` creates `0o644`; under `umask=0o177`, `0o666` creates `0o600`.
   - [`UnixDgramSocket::bind_internal`](../../system/down-runtime/src/ipc.rs#L401-L413) enables `SO_PASSCRED` *after* `bind()`, opening a transmit race; [`DownLogd::bind`](../../system/down-logd/src/daemon.rs#L50) omits explicit `0o666` mode (`0o755` under `umask 0o022`, blocking non-root senders).
6. **Verify `SYS_fchmodat2` & `AT_SYMLINK_NOFOLLOW`:** Both target ARM64 Buildroot `glibc 2.44` (`asm-generic/unistd.h:817`, `linux/fcntl.h:120`) and host `x86_64` headers define `__NR_fchmodat2 = 452` and `AT_SYMLINK_NOFOLLOW = 0x100`; runtime check on Linux confirms `syscall(452, dfd, name, 0o660, 0x100)` succeeds (`rc=0`) on `AF_UNIX` socket nodes.
7. **Existing `umask(` static guard note:** [`tests/verify-milestone-3.3.3D.sh`](../../tests/verify-milestone-3.3.3D.sh#L99) rejects `umask(` inside `system/down-svcmgr/src/*.rs` and `system/down-runtime/src/*.rs` (originally added when removing library-level global `umask()` mutation).
8. **`recv_authenticated` & credential validation gaps:** [`recv_with_creds`](../../system/down-runtime/src/ipc.rs#L501-L558) rejects `MSG_TRUNC`, `MSG_CTRUNC`, and missing `SCM_CREDENTIALS`, whereas [`extract_scm_credentials`](../../system/down-runtime/src/ipc.rs#L755-L801) and [`format_log_record`](../../system/down-logd/src/protocol.rs#L165-L185) do not reject `pid <= 0` or `u32::MAX` overflow sentinels.
9. **`reclaim_managed_sockets_checked` UID assumption:** [`reclaim_managed_sockets_checked`](../../system/down-svcmgr/src/state.rs#L935-L997) verifies `meta.uid() == expected_uid`, where `process.rs` / `manager.rs` pass `manifest.uid` (`rec.effective_uid`) rather than manager inode owner `0`.
10. **Child FD table & `envp` constraint:** [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1006-L1215) allocates zero heap after `fork()` and closes all FDs `>= min_sanitize` pre-`setuid`; [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663-L1697) constructs `envp` strictly pre-`fork()`.
11. **E1 Cgroup State Consistency:** [`UnitSlot::{clear_cgroup_membership, has_no_cgroup_membership}`](../../system/down-svcmgr/src/state.rs#L757-L767), `CgroupDrainTimeout`, `try_complete_cgroup_drain`, and [`RpcOp::Reset`](../../system/down-svcmgr/src/manager.rs#L2889-L3068) preserve `(cgroup, cgroup_rel_path, contained)` consistency and gate `staged_manifest` swaps.

---

## 3. Exact Source-File and Function References

| Component | Exact Path | Key Symbols / Functions / Lines | Role |
| :--- | :--- | :--- | :--- |
| Manifest parser | `system/down-svcmgr/src/manifest.rs` | `ALLOWED_KEYS` (59–76), `RESERVED_RUN_DOWN_NAMES` (78), `ServiceManifest` (153–183), `validate_managed_socket` (233–264) | Flat `/run/down/<filename>` parser |
| State, `.meta`, reclaim, recovery | `system/down-svcmgr/src/state.rs` | `StateMetaRecord::{serialize,parse,audit_security_recovery}` (202–480), `UnitSlot::{is_clean_for_manifest_swap,has_no_cgroup_membership,clear_cgroup_membership}` (740–767), `RuntimeStore::open_and_lock` (872–891), `check_socket_paths_absent` (910–919), `reclaim_managed_sockets_checked` (935–997), `evaluate_startup_recovery*` (1094–1445), `ensure_dir_secure` / `open_dir_nofollow` (1476–1525) | Root `0o755` dir anchor, `.meta` audit, `S_IFSOCK` reclaim, E1 state invariants, crash recovery |
| Process launch & teardown | `system/down-svcmgr/src/process.rs` | `start_pre_gate_launch` (183–565), `complete_pre_gate_after_ack` (575–745), `classify_reaped_exit_with_cgroup` (1187–1389), `finalize_post_exec_tree_terminated` (1416–1560), `PreparedExecArgs::build` (1663–1697) | Pre-fork check, `'R'`/`'G'` gate, socket/meta reclaim order, pre-fork `envp` |
| Child trampoline & syscalls | `system/down-svcmgr/src/sys.rs` | `openat_checked` / `unlinkat_checked` (424–485), `child_exec_trampoline` (1006–1215), `verify_child_zero_caps_and_nnp` (1219–1256), `sanitize_fds_from` / `close_fds_from_proc_self_fd` (1259–1295) | Zero-heap FD relocation, pre-`setuid` FD scrub, cap/NNP drop, `execveat` |
| Event loop & reset | `system/down-svcmgr/src/manager.rs` | `start_with_clock` (166–259), `finish_cgroup_recovery` (815–880), `conflicting_active_socket_owner` (982–1025), `apply_staged_manifest_if_eligible` (1027–1070), `try_complete_cgroup_drain` (1503–1587), `TimerTarget::CgroupDrainTimeout` (2178–2215), `RpcOp::Reset` (2889–3068) | Single-threaded `epoll`, conflict checks, timeout retention, `Reset` |
| Notify, IPC & DAG | `system/down-svcmgr/src/{notify.rs,ipc.rs,graph.rs}` | `bind_notify_receiver` (`notify.rs:148`), `ControlServer::bind` (`ipc.rs:131`), `DuplicateManagedSocket` (`graph.rs:17,176`) | Manager control/notify sockets & DAG conflict detection |
| Runtime `AF_UNIX` & FFI | `system/down-runtime/src/{ipc.rs,ffi.rs}` | `UnixSeqpacketListener` (48–95), `UnixDgramSocket` (380–580), `bind_unix_socket` (582–625), `ensure_dir_chain` (638–676), `extract_scm_credentials` (755–801), `CmsgUcredSpace` (`ffi.rs:201–205`) | Atomic bind (`EADDRINUSE`), `SO_PEERCRED`, `SO_PASSCRED` |
| Daemons & verification | `system/down-logd/`, `down-healthd/`, `tests/` | `DownLogd::bind` (`daemon.rs:50`), `drain_socket_batch` (`daemon.rs:155`), `format_log_record` (`protocol.rs:165`), `DownHealthd::bind_with_paths` (`daemon.rs:106`), `verify-milestone-3.3.3D.sh:99` | Current daemon binds, batch caps, static `umask(` check |

---

## 4. Current Security Guarantees (Preserved Invariants)

Every E2 design change preserves all existing DOWN OS invariants:
1. `/run/down/` owned `0:0`, mode `0o755`, symlink-free via `O_NOFOLLOW`, locked by `svcmgr.lock` (`LOCK_EX | LOCK_NB`).
2. Stage 1 cgroup v2 containment (`/sys/fs/cgroup/down/services/<id>` `0o755 root:root`, 4-part pre-`'G'` verify, `cgroup.kill` + `EPOLLPRI` `populated=0` + empty `cgroup.procs` + `rmdir==0` -> `TreeTerminatedVerified`).
3. `VerifiedConfined` checks (`uid != 0`, no group `0`, ELF-only `execveat`, zero `security.capability` / SUID / SGID, zero all 5 cap masks, `NoNewPrivs == 1`, `user_ns_disabled`).
4. **Two-Condition Automatic Socket Reclaim Rule:** Automatic reclaim occurs **only** when BOTH `TreeTerminatedVerified` AND `VerifiedConfined` hold. Otherwise `.meta` and sockets stay retained fail-closed in `Quarantined`.
5. Missing/closed sockets never prove process-tree termination; foreign socket entries are never unlinked.
6. Zero implicit `unlink` in `down-runtime` `bind()` or `Drop` destructors.
7. M3.3.3E1 `(cgroup, cgroup_rel_path, contained)` mutual consistency, `CgroupDrainTimeout` retention, and `Reset` gating over `staged_manifest` swaps remain untouched.
8. Zero third-party Rust crates (`std` + libc FFI only).

---

## 5. Identified Vulnerabilities and Risks in Current Codebase

1. **Root `/run/down` Deadlock (`High`):** Non-root `MANAGED_SOCKET` fails `EACCES`, pinning `down-logd` in `CooperativeRoot`.
2. **Broken `fchmod(sock_fd)` Assumption (`High`):** Setting `fchmod(sock_fd, mode)` prior to `bind(2)` mutates only `sockfs` inode metadata; Linux `unix_bind_bsd` masks permissions with `current_umask()`, silently clamping `0o660` -> `0o640` and `0o666` -> `0o644` under `umask=0o022`, and `fchmod(sock_fd)` is not a portable pathname permission guarantee.
3. **`SO_PASSCRED` Race & Missing `0o666` Mode in `down-logd` (`Medium/High`):** `UnixDgramSocket::bind_internal` enables `SO_PASSCRED` *after* `bind()`; `DownLogd::bind` omits mode `0o666`.
4. **Unchecked `ucred` Sentinels (`Low/Medium`):** `extract_scm_credentials` and `format_log_record` accept `pid <= 0` or `u32::MAX` sentinels.
5. **`ensure_dir_chain` Symlink Tolerance (`Low/Medium`):** Permits `depth > 0` symlinks via path-based stats.
6. **`reclaim_managed_sockets_checked` UID Mismatch for Manager Sockets (`Medium`):** Assumes socket owner `uid == manifest.uid`.
7. **`PreparedExecArgs` Pre-`fork()` Allocation Constraint (`Trap`):** `LISTEN_PID` must use a pre-allocated mutable buffer populated post-`fork()`.

---

## 6. Comparison of Architecture Alternatives

- **Option A (Per-Service Directories `/run/down/svc/<id>/`):** Rejected. Shared `USER=nobody` breaks UID isolation across services; writable dir allows socket replacement/`unlink`/`chmod`/symlinks/inode exhaustion, breaks flat `/run/down/<name>.sock`, and creates post-exec bind + cleanup TOCTOU.
- **Option B (`SCM_RIGHTS` FD Passing):** Rejected for socket setup. Adds post-exec IPC bootstrap framing and control sockets without stronger isolation than pre-bound inherited FDs. (`SCM_RIGHTS` stays reserved for graphics/media buffers.)
- **Option C (Manager-Controlled Bind + Pre-Bound FD Inheritance — Approved Direction):** Keeps `/run/down` `0o755 root:root`, enforces `uid=0` socket inodes, isolates shared-UID services, preserves flat paths, eliminates bind/`listen`/`SO_PASSCRED` startup races, and keeps M3.3.3D/E1 containment/recovery intact.

---

## 7. Recommended Architecture (Option C Security Specification)

### 7.1 Investigation & Definitive Resolution of Socket Pathname Permissions (`fchmod` vs `umask` vs `fchmodat2`)

1. **Why `fchmod(sock_fd)` Is Incorrect:**
   - The unbound socket descriptor (`sockfs`) and the filesystem directory inode created by pathname `bind(2)` (`tmpfs`) are separate kernel objects. Calling `fchmod(sock_fd, mode)` does **not** bypass `current_umask()` in `unix_bind_bsd()` (empirical test: `fchmod(0o660)` with `umask=0o022` produces `0o640`; `fchmod(0o666)` produces `0o644`) and relies on non-POSIX internal `sockfs` propagation rather than controlling the directory inode directly. `down-svcmgr` **must NOT rely on `fchmod(sock_fd)`**.
2. **Comparison of Mechanisms for Establishing Requested Permissions:**

   | Mechanism | Security & Atomicity Properties | Side Effects / Limitations | Verdict |
   | :--- | :--- | :--- | :--- |
   | **1. Scoped RAII `umask` around `bind()`** | Kernel creates pathname inode atomically with exact `0o777 & ~umask` bits (`0o600` under `0o177`; `0o666` under `0o111`) — **zero broader exposure window**. | Mutates process-wide `umask`. **Unsafe in multi-threaded processes or library crates (`down-runtime`)**, safe *strictly* inside single-threaded `down-svcmgr` via RAII `Drop` restore. Conflicts with `verify-milestone-3.3.3D.sh:99`'s blanket `umask(` regex unless updated carefully for single-threaded `ScopedUmask`. | **Selected for `bind()` creation** (`0o177` for `0600`/`0660`, `0o111` for `0666`) |
   | **2. `fchmodat2(AT_SYMLINK_NOFOLLOW)` after `bind()`** | Strictly `run_dirfd`-anchored (`SYS_fchmodat2 = 452` on Linux 6.18.7) with kernel-enforced `AT_SYMLINK_NOFOLLOW`. | Alone after unprotected `bind()`, kernel creates `0o755` (`umask=0o022`) or `0o777` (`umask=0o000`) *before* shrinking — **violates zero-broader-exposure guarantee for `0600`/`0660`**. | **Rejected alone; Paired for `0660`** to widen `0600 -> 0660` **strictly after** `fchownat` sets target GID |
   | **3. Other mechanisms (`mknodat`, `O_TMPFILE`, `chdir`, fork-helper)** | `mknodat` + `bind` fails `EADDRINUSE`; `O_TMPFILE` unsupported for `AF_UNIX` `bind`; `chdir` cannot anchor root `bind` against concurrent rename; helper `fork()` avoids parent `umask` cleanly at extra process cost. | Forking a short-lived single-task bind helper every socket launch is unnecessary inside verified single-threaded `down-svcmgr` unless blanket `umask(` prohibition in `down-svcmgr` is kept immutable. | **Rejected** (fallback documented in Section 12 if `ScopedUmask` exemption undesired) |

3. **Thread & Process Side-Effect Proof for Scoped `umask` in `down-svcmgr`:**
   - `down-svcmgr` is strictly single-threaded (`Threads: 1` verified in QEMU; `std::thread::spawn` banned; signals blocked via `SignalMaskGuard` and read synchronously via `signalfd`).
   - `ScopedUmask` enters strictly for the single `bind(2)` syscall block and its `Drop` implementation unconditionally restores `old_umask` on every normal or error `?` exit path **before** returning to `epoll_wait`, calling `fork()`, opening `.meta` files, or logging.
   - `down-runtime` library crates remain **100% free of `umask()` mutation**.

4. **Definitive Socket Creation, Ownership & Independent Verification Sequence:**
   - Precondition: Verify `/run` and `/run/down` (`0o755`, `uid=0`, `0o022`-free) via `open_dir_nofollow`, confirm `path_exists_nofollow(run_dirfd, name) == Ok(false)` (`ENOENT`), create cgroup, commit `PHASE=launching` `.meta`.
   - Create socket `socket(AF_UNIX, sock_type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)`. Do **not** call `fchmod(sock_fd)`.
   - **If `dgram && passcred`**: enable `setsockopt(sock_fd, SOL_SOCKET, SO_PASSCRED, &1)` **before `bind(2)`**.
   - **Create pathname node cleanly by requested mode:**
     - **`0o600` (`0:0`):** Enter `ScopedUmask(0o177)` -> `bind()` (atomically `0o600`; zero window broader than `0o600`) -> `ScopedUmask` restores `old_umask` -> if `uid`/`gid` needs alignment, call `fchownat(run_dirfd, name, 0, 0, AT_SYMLINK_NOFOLLOW)`.
     - **`0o660` (`0:<socket_gid>`, `socket_gid != 0`):** Enter `ScopedUmask(0o177)` -> `bind()` (atomically `0o600` — zero premature group access even if `egid != 0` or `fchownat` fails!) -> `ScopedUmask` restores `old_umask` -> verify via `openat(O_PATH | O_NOFOLLOW)` + `fstat` (`S_IFSOCK`, `uid == 0`, `mode == 0o600`) -> call `fchownat(run_dirfd, name, 0, socket_gid, AT_SYMLINK_NOFOLLOW)` -> call `SYS_fchmodat2(run_dirfd, name, 0o660, AT_SYMLINK_NOFOLLOW)` (`452`).
     - **`0o666` (public `SOCK_DGRAM` sink with `SO_PASSCRED=1` already set):** Enter `ScopedUmask(0o111)` -> `bind()` (atomically `0o666` `0:0` intentionally from creation, never `0o777`, never widened `0o644`) -> `ScopedUmask` restores `old_umask` -> align `0:0` via `fchownat(run_dirfd, name, 0, 0, AT_SYMLINK_NOFOLLOW)` if needed.
   - **Independent Post-Bind Inode Verification:** Open leaf strictly via `openat_checked(run_dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0)` and `fstat`: assert **`S_IFSOCK`**, **`uid == 0`**, **`gid == expected_socket_gid`**, and **`(mode & 0o7777) == requested_mode`**.
   - **Fail-Closed Verification/Creation Error Handling:** On ANY verification mismatch (`uid != 0`, non-socket, unexpected permissions) or `fchownat`/`fchmodat2` error: drop newly opened FDs, unlink **only** sockets previously verified in this batch as `S_IFSOCK && uid == 0` (never deleting foreign entries — if verification failed due to foreign owner/unexpected object, preserve it untouched and transition `Quarantined(UnownedManagedSocket)`!), clean empty cgroup -> `clear_cgroup_membership()`, retain or clean `PHASE=launching` `.meta` per Case rules.
   - Call `listen(sock_fd, backlog)` for `seqpacket`/`stream` **only after** inode verification passes!

### 7.2 Authoritative `SO_PASSCRED` Initialization Sequence (`SOCK_DGRAM`)
1. **Manager (`down-svcmgr`):** MUST call `setsockopt(sock_fd, SOL_SOCKET, SO_PASSCRED, &1)` **before `bind(2)`** for every `passcred=true` `SOCK_DGRAM` socket (`default: true`). Zero uncredentialed window exists on `/run/down/<name>`.
2. **Service (`down_runtime::activation` + `down-logd`):** MUST inspect `getsockopt(fd, SOL_SOCKET, SO_PASSCRED)` upon adoption; if `require_passcred == true` and value `!= 1`, fail closed immediately (do not silently accept queued uncredentialed frames!). Consume strictly via `recv_authenticated()`.
3. **Early Pre-`READY=1` Datagrams:** Queued datagrams sent after `bind()` carry kernel `SCM_CREDENTIALS` and drain cleanly once `epoll_wait` begins; crashes before draining drop the queue safely at final FD close.
4. **Credential Rejection:** Reject `MSG_TRUNC`, `MSG_CTRUNC`, missing `SCM_CREDENTIALS`, undersized `cmsg_len`, and sentinel `ucred` (`pid <= 0`, `uid == u32::MAX`, `gid == u32::MAX`) without logging forged payloads (`stats.rejected += 1`). Also update `down-runtime`'s standalone `UnixDgramSocket::bind_internal` in E2 to enable `SO_PASSCRED` pre-`bind()`.

### 7.3 Descriptor Activation Security Contract (`LISTEN_FDS`)
1. **Pre-`fork()` Zero-Heap Layout:** [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663) builds `LISTEN_FDS=<K>`, `LISTEN_FDNAMES=<p1:...>` and a pre-allocated `[u8; 32]` buffer for `LISTEN_PID=`. Inside `child_exec_trampoline` (zero heap after `fork()`): populate `LISTEN_PID` via `getpid()`, relocate `3 + K + (3|4)` FDs above `max(32, 3+K+8)`, `dup2` sockets to `3..3+K` (`FD_CLOEXEC` cleared) and `exec_wr`/`gate_rd`/`ack_wr`/`exec_fd` above `3+K` (`FD_CLOEXEC` set), execute `sanitize_fds_from(3+K+(3|4))` pre-`setuid`, drop privileges + `NNP=1`, sync `'R'`/`'G'`, invoke `execveat(exec_fd, "", ..., AT_EMPTY_PATH)`. Parent immediately drops its socket FD copies post-`fork()`.
2. **Earliest Single-Threaded Adoption Point:** Service MUST invoke `adopt_inherited_sockets()` at entry of `main()` **before** spawning threads, `fork()`/`Command`, opening clients, starting `epoll`, or emitting `READY=1`, and immediately set `FD_CLOEXEC` on every adopted FD.
3. **`LISTEN_PID` Boundary:** Strictly a child-process correctness check against accidental inheritance; security rests on kernel pre-`setuid` FD sanitization, `VerifiedConfined`, `0o755 root:root /run/down/`, and cgroup containment.
4. **Wrappers & Chained `exec()`:** `#!` scripts are already forbidden on `VerifiedConfined`; chained wrapper binaries are disallowed on activated `VerifiedConfined` services. Spawned helper children receive both `FD_CLOEXEC` FD closure and a different PID.
5. **Malformed Env & Atomic Multi-FD Rollback:** Any partial/invalid `LISTEN_*` tuple fails closed without fallback `bind()`. Validation verifies all `K` FDs (`S_IFSOCK`, `SO_TYPE`, `SO_ACCEPTCONN`, `SO_PASSCRED`); any failure closes all `3..3+K` FDs atomically before exiting non-zero.
6. **Precise Unexpected Descriptor Detection Range (`[3 + K .. u32::MAX]`):**
   - Manager-side pre-`setuid` `sanitize_fds_from` + `FD_CLOEXEC` on control FDs is the primary kernel-enforced boundary guaranteeing **no descriptor outside `{0, 1, 2} U {3..3+K}` survives `execveat()`**.
   - As defense-in-depth at activation, the service MUST scan `/proc/self/fd` (excluding solely the open `/proc/self/fd` directory reader FD itself) for **any open descriptor in `[3 + K .. u32::MAX]`** (plus any closed hole in `3..3+K`), and **fail closed cleanly (refuse startup) if any unexpected descriptor exists or if `/proc/self/fd` is unreadable** — with **zero exemptions or relaxations for dev/coverage/sanitizer tools** inside production activated services.
7. **Un-adopted Services:** `bind=manager` mandates `READINESS_MODE=notify`; failure to adopt before `START_TIMEOUT` drives `SIGTERM` -> `SIGKILL`/`cgroup.kill` -> 5-gate drain -> clean reclaim.

### 7.4 Socket Permissions, DAC vs Auth & Public Sink Policy
- **`0o600`** *(default, `0:0`)*: root-only path access; non-root server receives FD `3..` without directory/path access.
- **`0o660`** *(`0:<socket_gid>`, `socket_gid != 0`)*: kernel restricts path access strictly to root + members of `<socket_gid>`.
- **`0o666`** *(`0:0`, restricted `SOCK_DGRAM` sinks only)*: world-reachable path; `0o666` rejected on `seqpacket`/`stream`, logs `WARNING [PUBLIC_SOCKET_MODE]`, grants zero sender trust by DAC alone — every message requires `SO_PASSCRED=1` pre-bind, `recv_authenticated()`, sentinel validation (`pid > 0`, `uid/gid != u32::MAX`), `576`B frame bounds, stack buffers, `MAX_BATCH_PER_POLL=64` with `signalfd` priority, `MSG_DONTWAIT`/`ENOBUFS` client backpressure, `512 KiB` disk log rotation cap, and silent `stats.rejected` drops without log amplification. Exec/SUID/SGID/sticky bits (`mode & !0o666`) are always rejected.

### 7.5 Manifest Extension Summary
Extend `MANAGED_SOCKET` value grammar cleanly (`<path>[;key=val;...]`): optional `type={dgram,seqpacket,stream}`, `bind={manager,self}`, `mode=<octal>`, `group=<name|gid>`, `backlog=<1..=128>`, `passcred={true,false}` (bare path defaults `bind=self` only when `USER == root`; `USER != root` requires `bind=manager;type=...` and `READINESS_MODE=notify`). Conflict checking strips parameters and keys cleanly on `<path>`.

---

## 8. Startup, Path Resolution, Recovery & Legacy Migration

### 8.1 Startup-to-Readiness Traffic Behavior (`T0 bind` -> `T3 READY=1`)
- **`SOCK_DGRAM` (`SO_PASSCRED=1` pre-`bind`):** Early datagrams queue with valid `SCM_CREDENTIALS` up to `net.unix.max_dgram_qlen` (`10` default on minimal Linux `6.18.7`); overflow returns `EAGAIN`/`ENOBUFS` cleanly to `MSG_DONTWAIT` senders (`LogForwarder` accounts `DroppedSaturated`).
- **`SOCK_SEQPACKET`/`SOCK_STREAM` (`listen` after post-bind `fstat` verify):** Early connects enqueue in kernel `accept` backlog (`<= backlog`, default `16`) and wait for `accept4()`; overflow returns `EAGAIN` (`PendingRetry`).
- **Pre-`READY=1` Crash & Restart Gaps:** Closing final child FDs delivers `EOF`/`ECONNRESET` cleanly; after `VerifiedConfined` drain & reclaim, restarts cause transient `ENOENT`/`ECONNREFUSED` (`50–250ms` backoff) handled via client retry/hysteresis (`down-healthd` / `LogForwarder`).

### 8.2 Startup & Shutdown Sequence

```mermaid
sequenceDiagram
    autonumber
    participant M as "down-svcmgr (uid=0, single-threaded)"
    participant FS as "/run/down (0755 root:root) & state/*.meta"
    participant C as "Child (nobody, NNP=1, caps=0)"

    M->>FS: Verify conflict=None, path_exists_nofollow==ENOENT, .meta==Absent
    M->>M: prepare_fresh_service_cgroup(id)
    M->>FS: write_meta_atomic(v2, PHASE=launching, SOCKET_BIND_MODE=manager, SOCKET_OWNER_UID=0)
    M->>M: socket() + (if dgram: setsockopt SO_PASSCRED=1 pre-bind)
    M->>FS: ScopedUmask(0177 for 0600/0660, 0111 for 0666) -> bind(pathname) -> restore umask
    M->>FS: fchownat(run_dirfd, 0:gid, AT_SYMLINK_NOFOLLOW) + (if 0660: fchmodat2 0660 AT_SYMLINK_NOFOLLOW)
    M->>FS: openat(run_dirfd, O_PATH|O_NOFOLLOW) -> fstat(S_IFSOCK, uid=0, gid, mode==requested)
    Note over M,FS: Mismatch/error: drop FDs, unlink ONLY self-created batch uid=0 S_IFSOCK sockets (never foreign), clean cgroup & launching .meta (or Quarantine on foreign entry)
    M->>M: listen(backlog if seqpacket/stream) strictly after verification
    M->>M: fork(); parent immediately drops its socket FD copies
    C->>C: dup2 0..2, 3..3+K (no CLOEXEC), 3+K.. (CLOEXEC); sanitize_fds_from pre-setuid; set LISTEN_PID
    C->>C: Drop caps/groups/GID/UID, NNP=1, sync 'R'/'G', execveat(exec_fd, "", AT_EMPTY_PATH)
    C->>C: Entry main(): verify LISTEN_PID, FDs 3..3+K (SO_PASSCRED==1), zero open FDs >= 3+K via /proc/self/fd, set FD_CLOEXEC, send READY=1
    Note over M,C: On Stop/exit: cgroup.kill -> EPOLLPRI populated=0 -> procs empty -> rmdir==0 (TreeTerminatedVerified)
    M->>FS: reclaim_managed_sockets_checked(run_dirfd, uid=0), unlink .meta
    M->>M: clear_cgroup_membership() strictly AFTER finalize_post_exec_tree_terminated
```

### 8.3 Explicit Directory & Path Resolution Boundary
- **Pathname operations (NOT `dirfd`-anchored):** `bind(sock_fd, "/run/down/<name>")` (POSIX/Linux provides no `bindat`). Protected strictly because `/run` (`tmpfs`, `nosuid,nodev`) and `/run/down` are verified `uid=0`, `0o755`, `(mode & 0o022) == 0` via `open_dir_nofollow` component-by-component, serialized under `svcmgr.lock`, leaving zero non-root write/symlink capability in `/run` or `/run/down/`.
- **`run_dirfd`-anchored, non-following kernel operations:** `openat(run_dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC)` (pre-bind check & post-bind `fstat`), `fchownat(run_dirfd, name, 0, gid, AT_SYMLINK_NOFOLLOW)`, `SYS_fchmodat2(run_dirfd, name, 0o660, AT_SYMLINK_NOFOLLOW)` (`452` on Linux 6.18.7), and `unlinkat(run_dirfd, name, 0)`.

### 8.4 Versioned `.meta` Compatibility, Contradictions & Crash Recovery
- `StateMetaRecord` adds `META_SCHEMA_VERSION=2`, `SOCKET_BIND_MODE=manager|self|none`, `SOCKET_OWNER_UID=<u32>`.
- **Contradictions (`CorruptSecurityMetadata`):** Any `.meta` mixing `VerifiedConfined` + non-empty `MANAGED_SOCKET` with `bind != manager` or `SOCKET_OWNER_UID != 0`, mismatched empty/non-empty `MANAGED_SOCKET` vs `SOCKET_BIND_MODE=none`, or `bind=self` with `SOCKET_OWNER_UID != EFFECTIVE_UID`.
- **Stage-by-Stage Recovery:**
  - Partial pre-fork batch bind error -> close batch FDs, unlink **only** batch `uid=0` `S_IFSOCK` entries `0..i-1` (never target `#i`), clean empty cgroup -> `clear_cgroup_membership()` (or Quarantine if target `#i` occupied/foreign).
  - Manager crash mid-batch (`PHASE=launching` + partial sockets) -> `Quarantined(UnownedManagedSocket)` retaining sockets, `.meta`, and `(cgroup, cgroup_rel_path, contained)`.
  - Manager crash in `PHASE=forked`/`running` (`VerifiedConfined` `SOCKET_OWNER_UID=0`) -> 5-gate `cgroup.kill` drain -> `finish_cgroup_recovery` reclaims `recorded_managed_sockets` via `Some(0)`, removes `.meta`, calls `clear_cgroup_membership()`, swaps `staged_manifest`.
  - Preserves all E1 `CgroupDrainTimeout` & `RpcOp::Reset` gates (`managed_socket_present` refuses `Reset` for both `manager` and `self` sockets!).

### 8.5 Operator Recovery Procedure for Legacy v1 `.meta` Quarantine (`MissingSecurityClassification`)
When upgrading from `M3.3.3E1` (`v1`) to `E2` (`v2`), any `v1` `.meta` record (`META_SCHEMA_VERSION` absent) declaring `CONFINEMENT_CLASS=verified_confined` alongside a non-empty `MANAGED_SOCKET` lacks `SOCKET_BIND_MODE` and `SOCKET_OWNER_UID`. Recovery **must never** silently infer socket ownership; instead it classifies the record as `MissingSecurityClassification`, terminates/drains any surviving cgroup safely, and places the unit in `Quarantined(MissingSecurityClassification)` retaining `.meta` and `/run/down/<socket>`.

**Operator Recovery Runbook (Preserves All E1 & `Reset` Security Gates):**
1. **Inspect Quarantine State:** Run `down-svcmgr ctl status <SERVICE>` (verify `STATE=Quarantined`, `QUARANTINE_REASON=MISSING_SECURITY_CLASSIFICATION`) and read `/run/down/state/<SERVICE>.meta`.
2. **Verify Process-Tree & Cgroup Drainage:** Check `ls /sys/fs/cgroup/down/services/<SERVICE>/` (if directory exists and `cgroup.procs` is non-empty, resolve hung process or reboot first; `Reset` refuses `cgroup_still_populated`). Inspect `ps` / `/proc` to confirm no detached process holds `/run/down/<socket>`.
3. **Inspect & Remove Verified Stale Socket:** Inspect `ls -l /run/down/<socket>` to confirm it is the obsolete pre-E2 socket inode (`S_IFSOCK`), then remove it (`rm /run/down/<socket>`). Never touch foreign/active unit sockets; `down-svcmgr ctl reset` refuses (`managed_socket_present`) while any declared socket persists.
4. **Execute Explicitly Acknowledged Reset:** Run `down-svcmgr ctl reset <SERVICE> --ack-unverified-tree`. This validates cgroup absence/emptiness, socket absence, valid `.meta`, removes `.meta`, clears `(cgroup, cgroup_rel_path, contained)` + security state cleanly, transitions to `Inactive`, and swaps any pending `staged_manifest`.
5. **Upgrade Manifest & Relaunch:** Update `/etc/down/services/<SERVICE>.service` to explicit `MANAGED_SOCKET=<path>;type=...;bind=manager;mode=...`, run `down-svcmgr ctl reload`, then `down-svcmgr ctl start <SERVICE>` to write a fresh `META_SCHEMA_VERSION=2` record.

---

## 9. Threat Model (All 13 Categories)

1. **Malicious/Compromised Non-Root Service:** `/run/down` `0o755 root:root` + `uid=0` socket inodes deny `unlink`/`chmod`/`bind` (`T-I2`, `T-Q1`).
2. **Cross-Service Socket Access:** Shared `USER=nobody` services cannot tamper with sibling `/run/down/<sock>` dirents (`uid=0`); `0o600` (root) or `0o660 group=<client>` + `SO_PEERCRED` restricts connections (`T-I3`, `T-S6`).
3. **Socket Path Substitution:** Strict path parse pre-`;`, `validate_managed_socket`, key DAG/conflict checks on `<path>` (`T-U1`, `T-U2`).
4. **Symlink Attacks:** Ancestors checked `O_NOFOLLOW`; `path_exists_nofollow`; post-bind `openat(O_PATH | O_NOFOLLOW)` + `fstat`; `fchownat`/`fchmodat2` use `AT_SYMLINK_NOFOLLOW` (`T-I4`).
5. **TOCTOU Races:** `ScopedUmask` around `bind()` prevents broader exposure; `0o755 root:root /run/down` + single-threaded `svcmgr.lock` prevent unprivileged races (`T-U5`, `T-I4`).
6. **Unauthorized Socket Deletion:** Manager records `SOCKET_OWNER_UID=0`, batch rollback deletes only self-verified `uid=0` `S_IFSOCK` entries (never foreign objects), reclaim enforces `TreeTerminatedVerified && VerifiedConfined` (`T-U5`, `T-I2`, `T-I6`).
7. **Stale Sockets After Crashes:** `PHASE=launching` `.meta` persisted before `bind()`, Case H quarantines unowned sockets, `Reset` never auto-deletes sockets (`T-I6`, `T-S8`).
8. **PID Reuse & Stale Metadata:** `Case G` `(PID, STARTTIME)` checks intact; cgroup ID terminates subtrees regardless of PID; `LISTEN_PID == getpid()` + `FD_CLOEXEC` protect against child inheritance (`T-S4`).
9. **Descriptor Leakage:** Manager `sanitize_fds_from` pre-`setuid` + `FD_CLOEXEC` control FDs + parent post-`fork()` FD drop + service `/proc/self/fd` `[3+K..u32::MAX]` scan with zero dev exemptions (`T-U3`, `T-S7`).
10. **Manager Crash During Setup/Cleanup:** `launching` `.meta` pre-`bind()`, batch rollback, E1 `Reset` clean order (`T-S8`, `T-S9`).
11. **Concurrent Startup & Shutdown:** Single-threaded `epoll`, `conflicting_active_socket_owner`, E1 `has_no_cgroup_membership()` swap hold (`T-I8`).
12. **Recovery After Incomplete Cleanup:** E1 `CgroupDrainTimeout` / `rmdir EBUSY` preserves `Quarantined`, `(cgroup, cgroup_rel_path, contained)`, `.meta`, sockets, blocks `staged_manifest` (`T-S9`).
13. **Privilege Escalation via Permissions:** `ScopedUmask` guarantees `0600` never created wider, `0660` widens strictly after `fchownat` via `fchmodat2`, `0666` requires `SOCK_DGRAM` + `SO_PASSCRED`, exec/setid/sticky rejected (`T-U1`, `T-U5`, `T-I2`).

---

## 10. Proposed Test Matrix (`DESIGNED — NOT EXECUTED`)

> **Every test below is DESIGNED — NOT EXECUTED.** Current `142` workspace tests remain untouched at `558d448b844434bf7e6c52093227a1939f5466a1`.

| ID | Tier | Proposed Target | Scenario & Pass Criteria |
| :--- | :--- | :--- | :--- |
| **T-U1** | Unit | `down-svcmgr::manifest` | Parse `;type`, `bind`, `mode`, `group`, `backlog`, `passcred`; reject `USER!=root`+`bind=self`, exec/suid bits, stream `0o666`, `0o660` with `group=root`, `READINESS_MODE=none`+`bind=manager`. |
| **T-U2** | Unit | `down-svcmgr::graph,manager` | Duplicate socket detection strips `;params` across DAG and reload. |
| **T-U3** | Unit | `down-svcmgr::sys,process` | FD table (`3..3+K` no-CLOEXEC, `3+K..` CLOEXEC), high relocation `max(32, 3+K+8)`, zero post-`fork()` alloc, `LISTEN_PID == child_pid`. |
| **T-U4** | Unit | `down-runtime::activation` | Valid adoption (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`, `S_IFSOCK`, `SO_TYPE`, `SO_ACCEPTCONN`, `SO_PASSCRED==1`), sets `FD_CLOEXEC`; rejects invalid `LISTEN_PID`/`LISTEN_FDS`/type or partial env tuple; atomic rollback closes all `3..3+K` FDs on error; scans `/proc/self/fd` failing closed if any FD in `[3+K..u32::MAX]` exists. |
| **T-U5** | Unit | `down-runtime::ipc`, `down-svcmgr::process` | **Socket mode creation & credential checks:** verify `ScopedUmask` produces exact `0o600`/`0o666` cleanly and restores `old_umask` even on error; `0o660` uses `0o600 -> fchownat -> fchmodat2(AT_SYMLINK_NOFOLLOW)`; post-bind `openat(O_PATH|O_NOFOLLOW)`+`fstat` catches foreign file/perms without deleting foreign entries; pre-bind `SO_PASSCRED`; rejects missing creds, `MSG_CTRUNC`, `MSG_TRUNC`, and `pid <= 0`/`uid == u32::MAX`/`gid == u32::MAX`. |
| **T-U6** | Unit | `down-svcmgr::state` | `v2` `.meta` round-trip; `v1` `VerifiedConfined` + non-empty `MANAGED_SOCKET` yields `MissingSecurityClassification`; contradictions trigger `CorruptSecurityMetadata`. |
| **T-S1** | Security / Int | `down-svcmgr`, `down-logd` | **Public `0o666` logging flood & dgram queue exhaustion:** burst `> max_dgram_qlen` returns `EAGAIN`/`ENOBUFS` without hang; bounded `64`-msg `epoll` drain prioritizes `SIGTERM`, `512 KiB` storage cap holds, invalid frames increment `rejected` silently. |
| **T-S2** | Security / Int | `down-svcmgr`, `down-logd` | **Early datagrams pre-`READY=1`:** datagrams sent between `bind()` and `READY=1` carry valid `SCM_CREDENTIALS` and drain intact after activation. |
| **T-S3** | Security / Int | `down-svcmgr` | **Pre-readiness stream/seqpacket & backlog exhaustion:** `connect()` succeeds into `backlog` pre-`READY=1`; `> backlog` returns `PendingRetry`/`EAGAIN` and recovers cleanly after `accept4()`. |
| **T-S4** | Security / Int | `down-svcmgr` | **Pre-adoption crash & child spawn before adoption:** pre-adoption exit drains cgroup + reclaims sockets; child spawned pre- or post-adoption sees no `3..3+K` FDs (`FD_CLOEXEC`) and fails `LISTEN_PID == getpid()`. |
| **T-S5** | Security / Int | `down-svcmgr` | **Executable wrappers:** `#!` script and unsupported wrapper behavior rejected on activated `VerifiedConfined`. |
| **T-S6** | Security / Int | `down-svcmgr` | **Multiple socket adoption & cross-service isolation:** `K=3` FDs (`3..5`); two `USER=nobody` services A & B isolated via `0o600` (`0:0`) and `0o660` (`0:grpA`) blocking B `connect`/`unlink`/`chmod`/`bind`. |
| **T-S7** | Security / Int | `down-svcmgr` | **Symlinks & unexpected inherited FDs:** symlink `/run/down/svc.sock` blocks launch cleanly untouched; canary FD `> 1023` & active sibling unit sockets absent from `/proc/<pid>/fd`. |
| **T-S8** | Security / Int | `down-svcmgr` | **Partial batch creation + manager crash:** `SIGKILL` after `PHASE=launching` + partial batch `1/2` sockets -> recovered manager quarantines `UnownedManagedSocket` retaining sockets & `.meta`; pre-fork failure on `#2` unlinks batch `#1` only without deleting foreign `#2`. |
| **T-S9** | Security / Int | `down-svcmgr` | **Legacy `v1` quarantine recovery & E1 `Reset` regressions:** `v1` `MissingSecurityClassification` stays quarantined until `rm <sock>` + `Reset --ack-unverified-tree`; `CgroupDrainTimeout`/`rmdir EBUSY` keeps socket, `.meta`, `(cgroup, cgroup_rel_path, contained)`, and blocks `staged_manifest` until `Reset` succeeds. |
| **T-I1** | Integration | `down-logd`, `down-healthd` | Non-root `DownLogd` (`0o666`, `SO_PASSCRED`) & `DownHealthd` (`0o600`) adoption + standalone fallback. |
| **T-Q1** | QEMU Runtime | ARM64 `Linux 6.18.7` | Disposable Buildroot/QEMU run: `down-logd` as `USER=nobody` (`VerifiedConfined`, `0o666` `/run/down/log.sock` created cleanly despite `init` umask), `unlink`/`chmod` `EACCES`, crash/restart reclaim, `SYS_fchmodat2` (`0o660`), `142+` tests, clean `poweroff`. |

---

## 11 & 12. Migration, Static Audit Note & Remaining Unresolved Risks

- **Static `umask(` Check Reconciliation (`verify-milestone-3.3.3D.sh:99`):** [`tests/verify-milestone-3.3.3D.sh`](../../tests/verify-milestone-3.3.3D.sh#L99) currently prohibits `umask(` in both `down-runtime/src/` and `down-svcmgr/src/`. Because only `down-runtime` is a library potentially linked by multi-threaded callers whereas `down-svcmgr` is verified single-threaded, E2 will either narrow that script's regex to keep banning `umask(` in `down-runtime` while permitting only the single RAII `ScopedUmask` helper inside `down-svcmgr`, or (if that audit invariant must stay strict across `down-svcmgr/src/*.rs`) switch Step 7.1 to a short-lived pre-`bind` helper child `fork()`.
- **Multi-Service Client `connect()` UID Auth Under Shared `USER=nobody`:** `0o660` group ACLs isolate client groups; distinct per-service UIDs remain a future Buildroot `/etc/passwd` enhancement.
- **Public `0o666` Log Flooding Within `512 KiB` Cap:** Bounded memory/CPU guaranteed cleanly; noisy valid senders can still accelerate rotation unless per-UID rate limiting is added later.
- **Runtime `SYS_fchmodat2` Verification:** Verified in ARM64 sysroot headers (`__NR_fchmodat2 = 452`); runtime ARM64 QEMU `6.18.7` kernel execution waits for E2 (`ENOSYS` fails closed).
- **Rust 2024 `env::remove_var` Contract:** Verify final single-threaded activation ordering cleanly in E2.

---

## 13. Implementation Breakdown for Future E2 Phase
1. **E2.1 (`down-runtime`):** Move `enable_passcred()` pre-`bind` in `UnixDgramSocket::bind_internal`, reject sentinel `ucred` (`pid <= 0`, `u32::MAX`), add `SO_TYPE`/`SO_ACCEPTCONN`/`SYS_fchmodat2`/`fchownat` FFI bindings, implement `down_runtime::activation` (with `/proc/self/fd` `[3+K..u32::MAX]` scan and atomic rollback). Keep `umask()` strictly excluded from `down-runtime`.
2. **E2.2 (`down-svcmgr` manifest/state/graph):** Add extended `MANAGED_SOCKET` params, `META_SCHEMA_VERSION=2`, `SOCKET_BIND_MODE`, `SOCKET_OWNER_UID`, `v1` `MissingSecurityClassification` & contradiction audits, parameterized `reclaim_managed_sockets_checked`.
3. **E2.3 (`down-svcmgr` process/sys/manager):** Pre-`bind` `SO_PASSCRED=1`, `ScopedUmask` around `bind()`, `fchownat` + `fchmodat2(0o660)`, independent `openat(O_PATH|O_NOFOLLOW)`+`fstat` check, safe batch rollback, post-verify `listen()`, `child_exec_trampoline` `3..3+K` + pre-fork `LISTEN_PID` slot, E1-preserving recovery & `Reset`.
4. **E2.4 (`down-logd`, `down-healthd`, Buildroot):** Adoption wiring + standalone fallback `0o666`, migrate `down-logd.service` to `USER=nobody` `VerifiedConfined`, reconcile `verify-milestone-3.3.3D.sh:99`.
5. **E2.5 (Verification):** Run `T-U1..T-U6`, `T-S1..T-S9`, `T-I1`, workspace fmt/clippy/tests, Buildroot rebuild, and `T-Q1` QEMU verification.
