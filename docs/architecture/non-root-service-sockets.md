# DOWN OS — M3.3.3E2: Secure Non-Root Service Socket Architecture

- **Milestone:** M3.3.3E2 (Architecture Approved -> Staged Implementation: E2.1 Complete, **E2.2 Complete**, E2.3–E2.5 Pending)
- **Original Spec Baseline:** `main` @ `558d448b844434bf7e6c52093227a1939f5466a1`
- **Decision Record:** [ADR-0006: Non-Root Service Socket Architecture](../decisions/0006-non-root-service-sockets.md)
- **Status:** Stage E2.1 (`down-runtime` activation & credential hardening) and Stage E2.2 (`down-svcmgr` extended `MANAGED_SOCKET` syntax, DAG conflict reservation, `META_SCHEMA_VERSION=2`, `v1` `MissingSecurityClassification`, and parameterized reclaim gates) implemented. **Manager-created sockets are NOT operational yet** (E2.3 implements manager-side `bind()`, `ScopedUmask`, `fchownat`, `fchmodat2`, and child FD relocation).

> **Evidence Epistemology:** Behaviors inspected in repository source files and measured empirically on Linux headers/kernels are marked **Verified Fact**; target-deployment conditions pending E2 implementation/QEMU execution are marked **Assumption / Constraint**; unimplemented future changes are marked **Proposed Design (Unimplemented)**.

---

## 1. Executive Summary

### 1.1 The Core Problem
**Verified Fact:** Under `down-svcmgr`, [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) creates `/run/down` as `0o755` owned by `uid=0`, and [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) strictly enforces flat `/run/down/<filename>` paths for every `MANAGED_SOCKET`. Meanwhile, Stage 1 `VerifiedConfined` isolation drops UID/GID to non-root, zeroes all five capability sets, and enforces `PR_SET_NO_NEW_PRIVS=1` before `execveat()`. Because non-root processes cannot write to `0o755 root:root /run/down` and hold `CAP_DAC_OVERRIDE == 0`, `bind(2)` fails with `EACCES`. Currently this forces `down-logd` into `CooperativeRoot` (`USER=root`) and prevents future non-root services (`down-healthd`, `down-displayd`, `down-netd`, `down-tv-ui`) from hosting managed `/run/down/*.sock` endpoints.

### 1.2 Approved Direction & Final Corrections
**Option C — Manager-Controlled Socket Creation + Pre-Bound FD Inheritance (`LISTEN_FDS`)** is selected over Option A (per-service directories) and Option B (`SCM_RIGHTS` post-exec passing). This revision incorporates all prior review requirements plus final corrections for:
1. **Corrected Pathname Socket Permission Mechanism:** Eliminates the incorrect `fchmod(sock_fd)`-before-`bind()` assumption; specifies single-threaded scoped RAII `umask` around `bind(2)` paired with `run_dirfd`-anchored `fchownat(..., AT_SYMLINK_NOFOLLOW)`, `fchmodat2(..., AT_SYMLINK_NOFOLLOW)` for `0o660` group widening after GID assignment, and independent post-bind `openat(O_PATH | O_NOFOLLOW)` + `fstat` verification.
2. **Unambiguous Manager-Side Descriptor Sanitization & Defense-in-Depth Activation Scan:** Proves across Stages A–G that dense placement over `[0, N)` (`N = 3 + K + C`, staging floor `S = max(32, N)`) plus pre-`setuid` `sanitize_fds_from(N)` (`SYS_CLOSE_RANGE` + zero-heap `/proc/self/fd` fallback) closes every unintended descriptor across `[0, u32::MAX]` with zero gaps before privilege drop, leaving only `[0, 3 + K)` at `execveat()` entry; service `/proc/self/fd` validation across `[3 + K, u32::MAX]` provides defense-in-depth with zero dev-tooling carveouts.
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
10. **Child FD table, hardcoded relocation floor, & `envp` constraint:** [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1006-L1215) allocates zero heap after `fork()`, stages 6 (or 7) source FDs via `fcntl(..., F_DUPFD_CLOEXEC, 20)` before `dup2` onto `[0, 6)` or `[0, 7)`, hardcodes error-reporting FD literal `3` after `dup2` (`report_errno_and_exit(3, ...)`), and calls `sanitize_fds_from(min_sanitize)` (`SYS_CLOSE_RANGE = 436` in ARM64 Buildroot `asm-generic/unistd.h:781`, fallback zero-heap `close_fds_from_proc_self_fd`) pre-`setuid`; [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663-L1697) constructs `envp` strictly pre-`fork()`, and [`MAX_MANAGED_SOCKETS`](../../system/down-svcmgr/src/manifest.rs#L26) bounds per-unit sockets at `16`. Extending `child_exec_trampoline` to `K > 0` sockets therefore requires scaling the staging floor (`S = max(32, N) >= 23`), keeping destinations contiguously dense over `[0, N)`, and parameterizing control FD slots `[3 + K, N)` + error-reporting `exec_wr` (`3 + K`).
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
7. **`PreparedExecArgs` Pre-`fork()` Allocation & Relocation/Slot Shift Traps (`High`):** `LISTEN_PID` must use a pre-allocated mutable buffer populated post-`fork()`, and extending `child_exec_trampoline` to `K` sockets cannot retain hardcoded `F_DUPFD_CLOEXEC` floor `20` (which collides once `K >= 14`, `N = 21`) or hardcoded error/control FD numbers `3..=6` (which would write 4-byte `errno` into socket FD `3`!).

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

### 7.3 Descriptor Activation Security Contract (`LISTEN_FDS`) & Exact FD Sanitization Proof

All descriptor intervals below use **explicit half-open notation `[lo, hi)`** (containing integer FDs `lo, lo+1, ..., hi-1`, empty when `lo == hi`) and closed suffix **`[lo, u32::MAX]`**:
- **`K`**: Number of manager-bound activated sockets for this unit (`0 <= K <= MAX_MANAGED_SOCKETS = 16`, in manifest order; `K = 0` for non-activated launches).
- **`C`**: Number of internal manager control FDs passed across `fork()`: **`C = 4`** when `use_execveat == true` (`VerifiedConfined` / ELF binaries: `{exec_wr, gate_rd, ack_wr, exec_fd}`), or **`C = 3`** when `use_execveat == false` (`CooperativeRoot`/script fallback: `{exec_wr, gate_rd, ack_wr}`).
- **`N = 3 + K + C`**: Total dense descriptor count and exact sanitization lower bound (`min_sanitize = N`). Ranges from `N = 6` (`K=0, C=3`) through `N = 8` (`K=1, C=4`, `down-logd`) up to `N = 23` (`K=16, C=4`).
- **`S = max(32, N)`**: Collision-free staging floor for `fcntl(..., F_DUPFD_CLOEXEC, S)`. Because `S >= N`, **`[0, N)` and `[S, u32::MAX]` are strictly disjoint** for every valid `K`.

1. **Pre-`fork()` Zero-Heap Layout (`PreparedExecArgs::build` & Parent Stacks):**
   - [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663) pre-allocates `argv_ptrs` and `envp_ptrs` before `fork()`, omitting `LISTEN_*` when `K == 0`, and when `K >= 1` appending `LISTEN_FDS=<K>`, `LISTEN_FDNAMES=<p1:...>`, plus a fixed `[u8; 32]` buffer initialized `"LISTEN_PID=\0..."` whose base pointer sits inside `envp_ptrs`.
   - Parent holds socket descriptors in a fixed stack buffer `[RawFd; MAX_MANAGED_SOCKETS]` (`len = K`), passing `(sock_ptr, K)` to `child_exec_trampoline` so **zero heap allocation occurs between `fork()` and `execveat()`**.

2. **Exact Descriptor Layout Across Stages A–G:**

   | Stage | `[0, 3)` Stdio | `[3, 3 + K)` Activated Sockets | `[3 + K, 3 + K + C)` Control FDs (`C=4` or `C=3`) | `[N, u32::MAX]` (`N = 3 + K + C`) Other FDs | Active Error Pipe & Guarantees |
   | :--- | :--- | :--- | :--- | :--- | :--- |
   | **A. Before `fork()` (Parent `down-svcmgr`)** | Parent `0, 1, 2` | Arbitrary kernel-assigned FDs `>= 3` (`SOCK_CLOEXEC`, `sock_fds[0..K)`) mixed anywhere in `[3, u32::MAX]` | Pre-launch FDs `devnull_fd` (`O_CLOEXEC`), `stdout_wr`/`stderr_wr`/`exec_wr`/`gate_rd`/`ack_wr` (`O_CLOEXEC`), optional `exec_fd` (`O_RDONLY\|O_NOFOLLOW\|O_CLOEXEC`), plus parent read ends (`*_rd`, `gate_wr`) & runtime `CLOEXEC` FDs + any inherited stray FDs across `[3, u32::MAX]` | Unbounded sparse mix including potential non-`CLOEXEC` strays `< N`, in `[N, S)`, `[S, 1024)`, and `>= 1024` | Parent owns lock `svcmgr.lock` (`LOCK_EX\|LOCK_NB`). |
   | **B. Immediately after `fork()` (Parent vs. Child split)** | Child keeps inherited `0, 1, 2` | **Child:** keeps kernel-assigned sparse `sock_fds[0..K)` `>= 3`. *(Parent side separately closes its own `sock_fds[0..K)`, child pipe ends, and parent `exec_fd` copy — keeping `devnull_fd`.)* | **Child:** drops *only* parent-only pipe ends (`stdout_rd`, `stderr_rd`, `exec_rd`, `gate_wr`, `ack_rd`); child **retains** its own `exec_fd` copy when `use_execveat == true` (`C = 4`, for later `execveat`), plus `devnull_fd`, `stdout_wr`, `stderr_wr`, `exec_wr`, `gate_rd`, `ack_wr`. *(When `use_execveat == false`, `C = 3` and any `exec_fd` sits outside retained slots to be closed pre-`setuid`.)* | Child still holds inherited parent `CLOEXEC` FDs, launch FDs, and any unintended strays across `[3, u32::MAX]` | Signal mask/handlers reset, `setpgid(0,0)`, `PR_SET_PDEATHSIG`, `getppid()==mgr_pid`. Write `LISTEN_PID=<pid>` into pre-allocated `[u8; 32]`. Errors write to original `exec_wr`. |
   | **C. After staging (`>= S`) & socket/stdio relocation** | `0: devnull`, `1: stdout_wr`, `2: stderr_wr` (**`FD_CLOEXEC=0`**) | `3 + i <- sock_hi[i]` via `dup2` for all `i in [0, K)` (**`FD_CLOEXEC=0`** guaranteed since `sock_hi[i] >= S >= N > 3+i`) | Staged via `F_DUPFD_CLOEXEC(..., S)` onto `[S, u32::MAX]` (`ex_hi`, `gate_hi`, `ack_hi`, optional `prog_hi`, all `FD_CLOEXEC=1`); slots `[3+K, N)` still hold un-relocated entries until Stage D | Holds all staged `_hi` copies (`>= S`), un-relocated originals `>= N`, parent `CLOEXEC` FDs `>= N`, and any stray FDs `>= N` | Staging `F_DUPFD_CLOEXEC` errors write to `exec_wr`; `dup2` errors in `[0, 3+K)` write to `ex_hi` (`>= S >= N`, untouched!). Existing unintended FDs `< 3+K` overwritten by `dup2`. |
   | **D. After control FD relocation (`[3 + K, N)`)** | Dense `[0, 3)`, **`FD_CLOEXEC=0`** | Dense `[3, 3 + K)`, **`FD_CLOEXEC=0`** | Dense exact packing via `dup2` followed **immediately** by `fcntl(d, F_SETFD, FD_CLOEXEC)` for all `d in [3+K, N)`: **`3+K`**: `exec_wr`, **`3+K+1`**: `gate_rd`, **`3+K+2`**: `ack_wr`, **`3+K+3`** *(if `C=4`)*: `exec_fd` — **all `FD_CLOEXEC=1`** | Holds all staged `_hi` duplicates (`>= S`), old originals `>= N`, parent `CLOEXEC` FDs `>= N`, and any stray FDs `>= N` | **`[0, N)` is now 100% dense (zero gaps!)** — every unintended FD originally in `[0, N)` has been atomically closed by `dup2`. `dup2` errors use `ex_hi`; `fcntl(F_SETFD)` errors use `exec_slot = 3 + K` (never literal `3`!). |
   | **E. After inherited-FD sanitization (`[N, u32::MAX]`, pre-`setuid`)** | Dense `[0, 3)`, **`FD_CLOEXEC=0`** | Dense `[3, 3 + K)`, **`FD_CLOEXEC=0`** | Dense `[3 + K, N)`, **all `FD_CLOEXEC=1`** | **Empty (`∅`)** — `sanitize_fds_from(N)` executed while `uid == 0, dumpable == 1` | `sanitize_fds_from(N)` error reports via `3 + K` and calls `_exit(127)` **before** `setgroups`/`setgid`/`setuid`/`NNP=1`. |
   | **F. Immediately before `execveat()` (post-drop, `'R'` & `'G'`)** | Dense `[0, 3)`, **`FD_CLOEXEC=0`** | Dense `[3, 3 + K)`, **`FD_CLOEXEC=0`** | **`3+K`**: `exec_wr` (`FD_CLOEXEC=1`); **`3+K+1`**: **closed** (`close` after `'G'`); **`3+K+2`**: **closed** (`close` after `'R'`); **`3+K+3`** *(if `C=4`)*: `exec_fd` (`FD_CLOEXEC=1`) | **Empty (`∅`)** | Privilege drop, `NNP=1`, self-verify, `'R'`/`'G'` handshake complete; failures call `_exit(127)`. |
   | **G. Immediately after successful `execveat()` (service entry)** | Dense `[0, 3)`, **`FD_CLOEXEC=0`** | Dense `[3, 3 + K)`, **`FD_CLOEXEC=0`** *(armed `FD_CLOEXEC=1` at entry of `main()`)* | **All Closed** (`begin_new_exec` -> `do_close_on_exec` closes `exec_wr` at `3+K` delivering EOF & `exec_fd` at `3+K+3`; if `execveat()` fails instead, `exec_wr` at `3+K` stays open to deliver 4-byte `errno` before `_exit(127)`) | **Empty (`∅`)** | Strictly `[0, 3 + K)` open (`{0,1,2} U [3, 3+K)`); `[3 + K, u32::MAX]` is empty (`∅`). |

   - **Separate Parent vs. Child `exec_fd` Lifecycle:**
     - *Parent:* Opens `exec_fd` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`) pre-`fork()` in `inspect_exec_binary`, passes its integer FD to `child_exec_trampoline`, and immediately closes **its own** `exec_fd` copy (`drop(exec_fd)` in `process.rs:503`) as soon as `fork()` returns.
     - *Child (`use_execveat == true`, `C = 4`):* Child **retains** its inherited `exec_fd` copy across `fork()`, stages it (`prog_hi`) onto `[S, u32::MAX]`, relocates it to `3 + K + 3` (`FD_CLOEXEC = 1` confirmed in Stage D), and invokes `syscall(SYS_EXECVEAT, 3 + K + 3, "", argv, envp, AT_EMPTY_PATH)` in Stage F. On successful ELF execution, kernel `begin_new_exec()` -> `do_close_on_exec()` atomically closes `exec_fd` (`3 + K + 3`) alongside `exec_wr` (`3 + K`). On **failed** `execveat()`, `exec_wr` (`3 + K`) remains open and preserves existing Outcome B error reporting (`report_errno_and_exit(3 + K, err)` -> `_exit(127)`, which closes `exec_fd` on exit).
     - *Child (`use_execveat == false`, `C = 3`, e.g., script/cooperative fallback):* Child does not retain `exec_fd` into Stage D/F; if the inherited raw `exec_fd` integer lay in `[0, N)`, Stage C/D `dup2` overwrites it, and if `>= N`, Stage E `sanitize_fds_from(N)` closes it pre-`setuid()`.

3. **Corrected Manager-Side Sanitization Algorithm & Error-Channel Rules (`sys.rs` E2 Fix):**
   - **Dynamic staging floor (`S = max(32, N)`):** Replaces hardcoded `20` in `sys.rs:1044-1051` so even `K = 16, C = 4` (`N = 23`) stages strictly above `N - 1`. Stack storage uses fixed `[RawFd; MAX_MANAGED_SOCKETS]`.
   - **Computed control/error slots:** Replaces hardcoded indices `3, 4, 5, 6` and `min_sanitize = if use_execveat { 7 } else { 6 }` with `exec_slot = 3 + K`, `gate_slot = 3 + K + 1`, `ack_slot = 3 + K + 2`, `prog_slot = 3 + K + 3`, and `min_sanitize = N = 3 + K + C`. All post-relocation `report_errno_and_exit` calls target `exec_slot = 3 + K` (never literal `3`).
   - **Full-range descriptor closure (`sanitize_fds_from(N)`):**
     1. *Primary:* `syscall(SYS_CLOSE_RANGE, N as usize, u32::MAX as usize, 0usize)` (`436`, `flags = 0` immediate close rather than deferred `CLOSE_RANGE_CLOEXEC`). Directly sweeps Linux `files_struct` up to kernel `max_fds`, closing every descriptor in `[N, u32::MAX]` regardless of sparse gaps or lowered `RLIMIT_NOFILE`.
     2. *Fallback (only if `SYS_CLOSE_RANGE` returns `< 0`):* Zero-heap `close_fds_from_proc_self_fd(N)` opens `/proc/self/fd` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`), enumerates all entries via `SYS_getdents64` on stack buffers (`2048` B / batch `128`), explicitly excludes `dir_fd` during iteration (`fd != dir_fd`), rejects malformed `linux_dirent64` records or unparseable non-`.`/`..` names with `EIO`, checks **every** per-FD `close(target)` (`!= 0` returns `Err(errno)` immediately without retrying on `EINTR`), loops with `lseek(dir_fd, 0, SEEK_SET)` until a full clean sweep from offset `0` finds zero open descriptors in `[N, u32::MAX] \ {dir_fd}`, and **explicitly checks the final `close(dir_fd)` return value** (`!= 0` returns `Err(errno)`). *(Linux `close(2)` semantics: kernel removes `fd` from `files_struct` prior to `filp_close()`, so retrying `close()` on `EINTR` is invalid; conversely, a non-zero return such as `EBADF` or `EIO` on either `close(target)` or the final `close(dir_fd)` proves unexpected descriptor/VFS state corruption, so sanitization must NEVER ignore `close(dir_fd) < 0` as clean completion.)*
     3. *Fail-closed:* Any failure in `close_range` + `/proc/self/fd` enumeration or final `close(dir_fd)` exits `_exit(127)` after reporting `errno` on `3 + K`, prior to `setgroups`/`setgid`/`setuid`/`PR_SET_NO_NEW_PRIVS`, `'R'`, `'G'`, or `execveat()`.

4. **Security Proof of Final Post-`execveat()` Descriptor State:**
   - **Intended sockets survive:** Staged at `>= S >= N`, duplicated into `[3, 3 + K)` where `oldfd != d` guarantees `FD_CLOEXEC = 0`, outside `[N, u32::MAX]` so untouched by `sanitize_fds_from(N)`.
   - **Control FDs carry `FD_CLOEXEC`:** Immediately armed via `fcntl(3 + K + j, F_SETFD, FD_CLOEXEC)` after `dup2` (fail-closed if any `fcntl < 0`); `ack_wr` and `gate_rd` also closed explicitly in Stage F; `exec_wr` and `exec_fd` closed atomically by kernel `do_close_on_exec()` during `execveat()`.
   - **All other inherited descriptors closed pre-privilege-drop:** Every integer in `[0, u32::MAX]` lies cleanly in `[0, N)` or `[N, u32::MAX]`. Stage C–D `dup2` overwrites every single index in dense `[0, N)`, and Stage E `sanitize_fds_from(N)` closes every FD in `[N, u32::MAX]` **while `uid == 0, dumpable == 1`** (before `setgroups`/`setgid`/`setuid` drops `dumpable` and changes procfs ownership).
   - **Zero descriptor-number gaps:** Matching `N = 3 + K + C` dynamically to `C = 4` (`use_execveat`) vs `C = 3` (`!use_execveat`) eliminates any hole at `3 + K + 3`.
   - **High FDs & sparse gaps handled:** `SYS_CLOSE_RANGE(N, u32::MAX, 0)` operates across kernel `fdtable` independent of `RLIMIT_NOFILE` or sparse gaps; `/proc/self/fd` rewind loop enumerates arbitrarily high FDs without fixed `4..1024` bounds.
   - **Enumeration/sanitization failure fails closed:** Every error branch exits `_exit(127)` with parent notification before `setuid()` or `execveat()`.
   - **No unintended root-privileged descriptor exposed:** Parent runtime handles (`svcmgr.lock`, `epoll_fd`, `signalfd`, `timerfd`, `svcmgr.sock`, `notify.sock`, sibling sockets, cgroup handles) are already closed in Stage E **before `setuid()`** (never lingering open during pre-`execveat` wait). Control pipes (`ack_wr`, `gate_rd`) close before `execveat()`, and `exec_wr` + read-only `0755` `exec_fd` close atomically inside kernel `execveat()` before service code runs.

5. **Service-Side Activation Contract & Defense-in-Depth Unexpected-FD Check (`adopt_inherited_sockets`):**
   - **Earliest Single-Threaded Point:** Service MUST invoke `adopt_inherited_sockets()` at `main()` entry **before** spawning threads, `fork()`/`Command`, opening clients, starting `epoll`, or emitting `READY=1`, and immediately set `FD_CLOEXEC = 1` on every adopted FD in `[3, 3 + K)`.
   - **Wrappers & `LISTEN_PID`:** `#!` scripts and chained executable wrappers are forbidden on activated `VerifiedConfined` units; `LISTEN_PID` stays strictly a correctness guard against accidental inheritance by spawned service grandchildren.
   - **Malformed Env & Atomic Multi-FD Rollback:** Any partial/invalid `LISTEN_*` tuple fails closed without fallback `bind()`. Validation verifies all `K` FDs (`S_IFSOCK`, `SO_TYPE`, `SO_ACCEPTCONN`, `SO_PASSCRED`); any failure closes `[3, 3 + K)` atomically before non-zero exit.
   - **Defense-in-Depth `/proc/self/fd` Scan Across `[3 + K, u32::MAX]`:** Not a substitute for manager Stage C–E sanitization (which already enforced the primary guarantee before `execveat()`), the service additionally scans `/proc/self/fd` (excluding solely the open `/proc/self/fd` reader FD itself) for **any open descriptor in `[3 + K, u32::MAX]`** or closed gap in `[3, 3 + K)`, failing closed if any unexpected descriptor exists or if `/proc/self/fd` is unreadable — with **zero exemptions for dev/coverage/sanitizer tools** inside production activated services.
   - **Un-adopted Services:** `bind=manager` mandates `READINESS_MODE=notify`; `START_TIMEOUT` drives `SIGTERM` -> `SIGKILL`/`cgroup.kill` -> 5-gate drain -> reclaim.

### 7.4 Socket Permissions, DAC vs Auth & Public Sink Policy
- **`0o600`** *(default, `0:0`)*: root-only path access; non-root server receives FD `3 + i in [3, 3 + K)` without directory/path access.
- **`0o660`** *(`0:<socket_gid>`, `socket_gid != 0`)*: kernel restricts path access strictly to root + members of `<socket_gid>`.
- **`0o666`** *(`0:0`, restricted `SOCK_DGRAM` sinks only)*: world-reachable path; `0o666` rejected on `seqpacket`/`stream`, logs `WARNING [PUBLIC_SOCKET_MODE]`, grants zero sender trust by DAC alone — every message requires `SO_PASSCRED=1` pre-bind, `recv_authenticated()`, sentinel validation (`pid > 0`, `uid/gid != u32::MAX`), `576`B frame bounds, stack buffers, `MAX_BATCH_PER_POLL=64` with `signalfd` priority, `MSG_DONTWAIT`/`ENOBUFS` client backpressure, `512 KiB` disk log rotation cap, and silent `stats.rejected` drops without log amplification. Exec/SUID/SGID/sticky bits (`mode & !0o666`) are always rejected.

### 7.5 Manifest Extension Summary (`Implemented in E2.2`)
`MANAGED_SOCKET` value grammar (`<= 2048` B total list length, `<= 16` canonical `/run/down/<filename>` entries `<= 107` B each, ASCII only with zero whitespace/control chars) supports `<path>[;key=val;...]`:
- **`type`**: `dgram`, `seqpacket`, or `stream` (required for `bind=manager`; optional for `bind=self`).
- **`bind`**: `manager` or `self` (bare `/run/down/<name>` defaults to `bind=self`, rejected for `USER != root` under production policy; explicit `;bind=self` or params without `bind=manager` always rejected for `USER != root`; mixing `manager` and `self` in one service rejected; `bind=manager` mandates `READINESS_MODE=notify`).
- **`mode`**: strictly `"0600"`, `"0660"`, or `"0666"` (`0600` default; manager-only params `mode`/`group`/`backlog`/`passcred` rejected on `bind=self`).
- **`group`**: required and valid **only** with `mode=0660`, resolved through `/etc/group` requiring non-root `gid != 0`.
- **`backlog`**: valid **only** for `seqpacket`/`stream`, strict integer in `1..=128` (`16` default for `bind=manager`; rejected for `dgram`).
- **`passcred`**: `"true"` or `"false"`, valid **only** for `dgram` (`true` default for `bind=manager;type=dgram`; `mode=0666` mandates `type=dgram` and `passcred=true`).
- Graph conflict checking ([`graph.rs`](../../system/down-svcmgr/src/graph.rs)) keys strictly on canonical `<path>` leaf filenames independent of parameters/order and preserves socket claims from `InvalidManifest` and pre-existing graph error units so broken declarations cannot silently yield socket ownership to another service.

> **E2.2 Boundary Note:** E2.2 parses, validates, persists (`META_SCHEMA_VERSION=2`, `SOCKET_BIND_MODE`, `SOCKET_OWNER_UID`), classifies legacy `v1` (`MissingSecurityClassification`), and parameterizes reclamation gates only. Manager-side socket creation and FD inheritance are **not yet active** until **E2.3**.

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
    M->>M: fork(); parent immediately drops its own sock_fds[0..K), exec_fd, and child pipe ends (child retains exec_fd for use_execveat=true)
    C->>C: Stage >= S=max(32,N): dup2 [0,3), [3,3+K) CLOEXEC=0; [3+K,N) ctrl CLOEXEC=1; sanitize [N,u32::MAX] pre-setuid; set LISTEN_PID
    C->>C: Drop caps/groups/GID/UID, NNP=1, sync 'R' (close ack_wr) / 'G' (close gate_rd), execveat(3+K+3, "", AT_EMPTY_PATH)
    C->>C: Entry main(): verify LISTEN_PID, FDs [3,3+K) (SO_PASSCRED==1), zero FDs in [3+K,u32::MAX] via /proc/self/fd, set FD_CLOEXEC, send READY=1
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
9. **Descriptor Leakage:** Dense manager `[0, N)` `dup2` + pre-`setuid` `sanitize_fds_from(N)` (`[N, u32::MAX]`) + `FD_CLOEXEC` control FDs + Stage F closes + kernel `do_close_on_exec` + service defense-in-depth `/proc/self/fd` `[3 + K, u32::MAX]` scan with zero dev exemptions (`T-U3`, `T-S7`, `T-S10`).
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
| **T-U3** | Unit | `down-svcmgr::sys,process` | **Dense FD table, staging floor & error slot:** verify `[0, 3)` stdio & `[3, 3+K)` sockets have `FD_CLOEXEC=0`, control `[3+K, N)` (`exec_wr`, `gate_rd`, `ack_wr`, optional `exec_fd`) have `FD_CLOEXEC=1`, dynamic floor `S=max(32,N)` handles `K=1..=16` (`K=16, C=4 -> N=23 > 20`), both `C=3` and `C=4` leave zero `[0, N)` gaps, zero post-`fork()` alloc, `LISTEN_PID == child_pid`, and post-`dup2` errors write `errno` to `3+K` (never socket `3`). |
| **T-U4** | Unit | `down-runtime::activation` | **Activation & defense-in-depth scan:** valid adoption (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`, `S_IFSOCK`, `SO_TYPE`, `SO_ACCEPTCONN`, `SO_PASSCRED==1`), sets `FD_CLOEXEC=1` on `[3, 3+K)`; rejects invalid `LISTEN_*` or type; atomic rollback closes `[3, 3+K)` on error; `/proc/self/fd` check fails closed on any open FD in `[3+K, u32::MAX]` or gap in `[3, 3+K)` with zero dev exemptions. |
| **T-U5** | Unit | `down-runtime::ipc`, `down-svcmgr::process` | **Socket mode creation & credential checks:** verify `ScopedUmask` produces exact `0o600`/`0o666` cleanly and restores `old_umask` even on error; `0o660` uses `0o600 -> fchownat -> fchmodat2(AT_SYMLINK_NOFOLLOW)`; post-bind `openat(O_PATH|O_NOFOLLOW)`+`fstat` catches foreign file/perms without deleting foreign entries; pre-bind `SO_PASSCRED`; rejects missing creds, `MSG_CTRUNC`, `MSG_TRUNC`, and `pid <= 0`/`uid == u32::MAX`/`gid == u32::MAX`. |
| **T-U6** | Unit | `down-svcmgr::state` | `v2` `.meta` round-trip; `v1` `VerifiedConfined` + non-empty `MANAGED_SOCKET` yields `MissingSecurityClassification`; contradictions trigger `CorruptSecurityMetadata`. |
| **T-S1** | Security / Int | `down-svcmgr`, `down-logd` | **Public `0o666` logging flood & dgram queue exhaustion:** burst `> max_dgram_qlen` returns `EAGAIN`/`ENOBUFS` without hang; bounded `64`-msg `epoll` drain prioritizes `SIGTERM`, `512 KiB` storage cap holds, invalid frames increment `rejected` silently. |
| **T-S2** | Security / Int | `down-svcmgr`, `down-logd` | **Early datagrams pre-`READY=1`:** datagrams sent between `bind()` and `READY=1` carry valid `SCM_CREDENTIALS` and drain intact after activation. |
| **T-S3** | Security / Int | `down-svcmgr` | **Pre-readiness stream/seqpacket & backlog exhaustion:** `connect()` succeeds into `backlog` pre-`READY=1`; `> backlog` returns `PendingRetry`/`EAGAIN` and recovers cleanly after `accept4()`. |
| **T-S4** | Security / Int | `down-svcmgr` | **Pre-adoption crash & child spawn before adoption:** pre-adoption exit drains cgroup + reclaims sockets; child spawned pre- or post-adoption sees no `[3, 3 + K)` FDs (`FD_CLOEXEC`) and fails `LISTEN_PID == getpid()`. |
| **T-S5** | Security / Int | `down-svcmgr` | **Executable wrappers:** `#!` script and unsupported wrapper behavior rejected on activated `VerifiedConfined`. |
| **T-S6** | Security / Int | `down-svcmgr` | **Multiple socket adoption & cross-service isolation:** `K=3` FDs (`[3, 6)`); two `USER=nobody` services A & B isolated via `0o600` (`0:0`) and `0o660` (`0:grpA`) blocking B `connect`/`unlink`/`chmod`/`bind`. |
| **T-S7** | Security / Int | `down-svcmgr` | **Symlinks & unexpected FDs (gaps, `< N`, `>= 1024`):** symlink `/run/down/svc.sock` blocks launch cleanly untouched; with parent holding sparse non-`CLOEXEC` strays simultaneously below threshold (`fd = 4 < N`), in `[N, S)` (`fd = 15`), in `[S, 1024)` (`fd = 35`), and high-numbered (`fd >= 1050` / above lowered `RLIMIT_NOFILE`) for both `C=3` & `C=4` (`CloseRangeThenProcFd` & `ProcFdOnly`) and multiple sockets (`K = 3, K = 16`), activated child `/proc/<pid>/fd` has strictly `{0, 1, 2} U [3, 3+K)` open (zero strays, zero manager FDs, zero control FDs `[3+K, N)` closed cleanly by Stage F/`do_close_on_exec`). |
| **T-S8** | Security / Int | `down-svcmgr` | **Partial batch creation + manager crash:** `SIGKILL` after `PHASE=launching` + partial batch `1/2` sockets -> recovered manager quarantines `UnownedManagedSocket` retaining sockets & `.meta`; pre-fork failure on `#2` unlinks batch `#1` only without deleting foreign `#2`. |
| **T-S9** | Security / Int | `down-svcmgr` | **Legacy `v1` quarantine recovery & E1 `Reset` regressions:** `v1` `MissingSecurityClassification` stays quarantined until `rm <sock>` + `Reset --ack-unverified-tree`; `CgroupDrainTimeout`/`rmdir EBUSY` keeps socket, `.meta`, `(cgroup, cgroup_rel_path, contained)`, and blocks `staged_manifest` until `Reset` succeeds. |
| **T-S10** | Security / Int | `down-svcmgr` | **Descriptor enumeration/sanitization & `close(dir_fd)` failure fail-closed:** simulated `SYS_CLOSE_RANGE` + `/proc/self/fd` failure (`FailSimulated`, unreadable or malformed `/proc/self/fd`, unexpected `close(target)` error, unexpected final `close(dir_fd)` error, or `fcntl(F_SETFD)` error) aborts child `_exit(127)` pre-`setuid`, reports `errno` to parent on `3+K` without touching socket `3`, and never executes target binary; also verify failed `execveat()` with `C=4` (`exec_fd` at `3+K+3`) preserves 4-byte `errno` reporting on `3+K`. |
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

## 13. Staged Implementation Status Across E2.1–E2.5
1. **E2.1 (`down-runtime` — Implemented):** Moved `enable_passcred()` pre-`bind` in `UnixDgramSocket::bind_internal`, rejected sentinel `ucred` (`pid <= 0`, `u32::MAX`), added `SO_TYPE`/`SO_ACCEPTCONN`/`SYS_fchmodat2`/`fchownat` FFI bindings, and implemented `down_runtime::activation` (with `/proc/self/fd` `[3 + K, u32::MAX]` scan and atomic rollback). Kept `umask()` strictly excluded from `down-runtime`.
2. **E2.2 (`down-svcmgr` manifest/state/graph — Implemented):** Implemented extended `MANAGED_SOCKET` types and validation in `manifest.rs`, canonical conflict & invalid-manifest reservation in `graph.rs`, `META_SCHEMA_VERSION=2` / `SOCKET_BIND_MODE` / `SOCKET_OWNER_UID` / legacy `v1` `MissingSecurityClassification` / manifest-contradiction checks in `state.rs` + `process.rs` + `manager.rs`, and parameterized `reclaim_managed_sockets_with_security`. **Manager-side socket creation and child FD inheritance are deferred to E2.3.**
3. **E2.3 (`down-svcmgr` process/sys/manager — Deferred):** Pre-`bind` `SO_PASSCRED=1`, `ScopedUmask` around `bind()`, `fchownat` + `fchmodat2(0o660)`, independent `openat(O_PATH|O_NOFOLLOW)`+`fstat` check, safe batch rollback, post-verify `listen()`, Stage C–F `child_exec_trampoline` (`S = max(32, N)`, `[3, 3+K)` + `[3+K, N)` control/error slots + pre-`setuid` `sanitize_fds_from(N)` + hardened `/proc/self/fd` fallback with checked `close(target)` & final `close(dir_fd)` + pre-fork `LISTEN_PID` slot), and E2.3 runtime integration tests (`T-U3`, `T-S1..T-S8`).
4. **E2.4 (`down-logd`, `down-healthd`, Buildroot — Deferred):** Adoption wiring + standalone fallback `0o666`, migrating `down-logd.service` to `USER=nobody` `VerifiedConfined`, reconciling `verify-milestone-3.3.3D.sh:99`.
5. **E2.5 (QEMU Verification — Deferred):** Full Buildroot ARM64 rebuild and `T-Q1` live QEMU runtime verification (`Linux 6.18.7`).
