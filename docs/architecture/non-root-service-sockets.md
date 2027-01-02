# DOWN OS — M3.3.3E2: Secure Non-Root Service Socket Architecture

- **Milestone:** M3.3.3E2 (Architecture & Security Investigation — **Revisions Applied / Pending Final Approval; Not Implemented**)
- **Repository Baseline:** `main` @ `558d448b844434bf7e6c52093227a1939f5466a1` (source code invariant baseline from M3.3.3E1)
- **Decision Record:** [ADR-0006: Non-Root Service Socket Architecture](../decisions/0006-non-root-service-sockets.md)
- **Status:** Revised Architecture Specification Under Independent Review (no Rust source code, Buildroot configuration, manifests, or tests modified)

> **Evidence Epistemology:** Throughout this specification, behaviors inspected directly in repository source files and runtime logs are marked **Verified Fact**; kernel/platform assumptions or deferred operational parameters are marked **Assumption / Constraint**; unimplemented design rules for future E2 are marked **Proposed Design (Unimplemented)**.

---

## 1. Executive Summary

### 1.1 The Core Problem
**Verified Fact:** Under `down-svcmgr` today, [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) enforces `/run/down` as `0o755` owned by `uid=0`, and [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) strictly limits every `MANAGED_SOCKET` to a direct child path under `/run/down/<filename>`. Simultaneously, Stage 1 `VerifiedConfined` isolation drops UID/GID to non-root, zeroes all five capability sets, and enforces `PR_SET_NO_NEW_PRIVS=1` prior to `execveat()`. Because non-root processes lack write permission on `0o755 root:root /run/down` and lack `CAP_DAC_OVERRIDE`, they fail `bind(2)` with `EACCES`. Currently this forces `down-logd` to run as `USER=root` (`CooperativeRoot`) and blocks future `VerifiedConfined` daemons (`down-healthd`, `down-displayd`, `down-netd`, `down-tv-ui`) from hosting managed sockets under `/run/down/`.

### 1.2 Approved Architectural Direction & Review Hardenings
**Option C — Manager-Controlled Socket Creation + Pre-Bound FD Inheritance (`LISTEN_FDS`)** is selected over Option A (per-service directories) and Option B (`SCM_RIGHTS` post-exec passing). Following independent architecture review, this revision tightens six critical security and lifecycle contracts prior to E2 authorization:
1. **Definitive `SO_PASSCRED` initialization:** Manager enables `SO_PASSCRED` **before** `bind(2)` on credential-authenticated `SOCK_DGRAM` sockets; services verify `SO_PASSCRED == 1` on adoption and reject missing/truncated/invalid `SCM_CREDENTIALS` payloads fail-closed.
2. **Strict descriptor activation contract:** Mandatory pre-thread/pre-fork adoption at daemon entry, immediate `FD_CLOEXEC`, atomic multi-FD rollback on error, exclusion of wrappers/chained `exec()` for activated `VerifiedConfined` binaries, and explicit clarification that `LISTEN_PID` is a correctness check rather than a security boundary.
3. **Complete mode & public sink policy:** Explicit `0o600` (default root-only), `0o660` (non-root group-restricted), and `0o666` (restricted public `SOCK_DGRAM` sinks only) rules separating kernel DAC from kernel peer credential authentication (`SO_PEERCRED` / `SCM_CREDENTIALS`), plus bounded queue/storage DoS controls.
4. **Startup-to-readiness traffic contract:** Early `SOCK_DGRAM` buffering with `SO_PASSCRED=1`, early `listen(backlog)` queuing for `SOCK_SEQPACKET`/`SOCK_STREAM`, queue/backlog saturation semantics, init failures, and restart gaps.
5. **Versioned `.meta` compatibility & fail-closed recovery:** `META_SCHEMA_VERSION=2` with `SOCKET_BIND_MODE` and `SOCKET_OWNER_UID`, strict handling of legacy `v1` records and contradictions, transactional pre-fork socket batch rollback, mid-setup manager crash quarantine, and full preservation of M3.3.3E1 invariants.
6. **Honest pathname vs `dirfd`-anchored boundary:** Explicitly distinguishing pathname-resolved `bind(2)` (protected solely by verified `0o755 root:root` ancestors and single-manager `svcmgr.lock`) from `run_dirfd`-anchored `openat`/`fchownat`/`unlinkat`.

---

## 2. Existing Architecture Findings

All findings below are **Verified Facts** inspected directly in source code:

1. **Root-only `/run/down` trust anchor:** [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) ensures `/run/down` (`0o755`, `uid=0`) and holds `run_dirfd` (`open_dir_nofollow` using `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, forbidding `0o022`).
2. **Flat `MANAGED_SOCKET` rules:** [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) mandates `<= 107` bytes, prefix `"/run/down/"`, ASCII `[A-Za-z0-9._-]`, zero `'/'` inside `<filename>`, and excludes `RESERVED_RUN_DOWN_NAMES` (`["svcmgr.sock", "notify.sock", "svcmgr.lock", "state"]`).
3. **Why non-root `MANAGED_SOCKET` fails today:** Inside [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1120-L1168), non-root services drop groups/GID/UID and all capabilities before `execveat()`. Calling `bind("/run/down/<name>.sock")` fails with `EACCES` (observed in ARM64 QEMU during M3.3.3E1 when `nobody` helper exited `3` on `/run/down/m1-root-v2.sock`).
4. **Why `down-logd` runs as `root`:** [`down-logd.service`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service) specifies `USER=root`, `GROUP=root`, and `MANAGED_SOCKET=/run/down/log.sock`. [`DownLogd::bind`](../../system/down-logd/src/daemon.rs#L50-L55) binds `/run/down/log.sock` itself, keeping `down-logd` in `ConfinementClass::CooperativeRoot` (blocking automatic restart/socket reclamation).
5. **`notify.sock` vs `log.sock` mode divergence:** `down-svcmgr` binds `/run/down/notify.sock` via [`bind_notify_receiver`](../../system/down-svcmgr/src/notify.rs#L148) -> `NotifyReceiver::bind_with_mode(path, 0o666)`. By contrast, `DownLogd::bind` invokes `UnixDgramSocket::bind(&config.socket_path, true)` without mode override (`0o777 & ~umask`), leaving `/run/down/log.sock` `0o755` under standard `umask 0o022` and blocking unprivileged writers. Furthermore, [`UnixDgramSocket::bind_internal`](../../system/down-runtime/src/ipc.rs#L401-L413) calls `bind_unix_socket(...)` *before* `bound.enable_passcred()?`!
6. **`down-healthd` binding:** [`DownHealthd::bind_with_paths`](../../system/down-healthd/src/daemon.rs#L106-L120) calls [`HealthControlServer::bind`](../../system/down-healthd/src/ipc.rs#L124-L132) (`bind_with_mode` at `0o600` on `/run/down/healthd.sock`) while running standalone as `root` via SysV [`S20down-healthd`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd).
7. **`recv_authenticated` & credential validation gaps:** [`recv_with_creds`](../../system/down-runtime/src/ipc.rs#L501-L558) rejects `MSG_TRUNC != 0`, `MSG_CTRUNC != 0`, and missing `SCM_CREDENTIALS` (`DownError::MissingCredential`). However, [`extract_scm_credentials`](../../system/down-runtime/src/ipc.rs#L755-L801) accepts raw `uc.pid`/`uc.uid`/`uc.gid` without guarding `pid <= 0` or overflow sentinels (`u32::MAX`), and [`format_log_record`](../../system/down-logd/src/protocol.rs#L165-L185) prints those fields directly.
8. **`reclaim_managed_sockets_checked` UID assumption:** [`reclaim_managed_sockets_checked`](../../system/down-svcmgr/src/state.rs#L935-L997) verifies `S_IFSOCK` via `O_PATH | O_NOFOLLOW` and checks `meta.uid() == expected_uid`, where [`finalize_post_exec_tree_terminated`](../../system/down-svcmgr/src/process.rs#L1481) and [`finish_cgroup_recovery`](../../system/down-svcmgr/src/manager.rs#L824) currently supply `manifest.uid` / `rec.effective_uid`.
9. **Child FD layout & `envp` constraint:** [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1006-L1215) uses FDs `0..=6` (relocated above `20` pre-`dup2`, keeping `FD_CLOEXEC` on `3..=6`) and closes every FD `>= min_sanitize` before `setuid` (`dumpable == 1`) with zero heap allocation after `fork()`. [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663-L1697) constructs `envp` before `fork()` (`PATH`, `DOWN_SERVICE`, `NOTIFY_SOCKET`, `DOWN_LOG_SOCKET`).
10. **E1 Cgroup State Consistency:** [`UnitSlot::clear_cgroup_membership`](../../system/down-svcmgr/src/state.rs#L763-L767) and [`UnitSlot::has_no_cgroup_membership`](../../system/down-svcmgr/src/state.rs#L757-L759) synchronize `(cgroup, cgroup_rel_path, contained)` transitions; `CgroupDrainTimeout` retains all three fail-closed; [`RpcOp::Reset`](../../system/down-svcmgr/src/manager.rs#L2889-L3068) validates cleanup preconditions before removal and swaps `staged_manifest` only upon clean `Inactive`.

---

## 3. Exact Source-File and Function References

| Component | Exact Path | Key Symbols / Functions / Lines | Verified Role |
| :--- | :--- | :--- | :--- |
| Manifest parser | `system/down-svcmgr/src/manifest.rs` | `ALLOWED_KEYS` (59–76), `RESERVED_RUN_DOWN_NAMES` (78), `ServiceManifest` (153–183), `validate_managed_socket` (233–264) | Flat `/run/down/<filename>` parser & validation |
| State, `.meta`, socket reclaim, recovery | `system/down-svcmgr/src/state.rs` | `StateMetaRecord::serialize`/`parse`/`audit_security_recovery` (202–480), `UnitSlot::{is_clean_for_manifest_swap, has_no_cgroup_membership, clear_cgroup_membership}` (740–767), `RuntimeStore::open_and_lock` (872–891), `check_socket_paths_absent` (910–919), `reclaim_managed_sockets_checked` (935–997), `evaluate_startup_recovery` / `evaluate_startup_recovery_with_cgroup` (1094–1445), `ensure_dir_secure` / `open_dir_nofollow` (1476–1525) | Root `0o755` dir anchor, `.meta` security audit, `S_IFSOCK` reclaim, Cases A–AD & 1–7 recovery |
| Process launch & teardown | `system/down-svcmgr/src/process.rs` | `start_pre_gate_launch` (183–565), `complete_pre_gate_after_ack` (575–745), `classify_reaped_exit_with_cgroup` (1187–1389), `finalize_post_exec_tree_terminated` (1416–1560), `PreparedExecArgs::build` (1663–1697) | Pre-fork check, `'R'`/`'G'` barrier, `VerifiedConfined` reclaim order, fixed pre-fork `envp` |
| Child trampoline & syscalls | `system/down-svcmgr/src/sys.rs` | `openat_checked` / `unlinkat_checked` (424–485), `child_exec_trampoline` (1006–1215), `verify_child_zero_caps_and_nnp` (1219–1256), `sanitize_fds_from` / `close_fds_from_proc_self_fd` (1259–1295) | Zero-heap FD relocation, pre-`setuid` FD scrub, cap/NNP drop, pinned `execveat` |
| Event loop & reset | `system/down-svcmgr/src/manager.rs` | `start_with_clock` (166–259), `finish_cgroup_recovery` (815–880), `conflicting_active_socket_owner` (982–1025), `apply_staged_manifest_if_eligible` (1027–1070), `try_complete_cgroup_drain` (1503–1587), `TimerTarget::CgroupDrainTimeout` (2178–2215), `RpcOp::Reset` (2889–3068) | Single-threaded `epoll`, socket conflict checks, `CgroupDrainTimeout`, `Reset` gates |
| Manager notify & IPC | `system/down-svcmgr/src/{notify.rs,ipc.rs,graph.rs}` | `bind_notify_receiver` (`notify.rs:148`), `ControlServer::bind` (`ipc.rs:131`), `RpcOp::requires_root` (`ipc.rs:51`), `DuplicateManagedSocket` (`graph.rs:17,176`) | `/run/down/notify.sock` (`0o666`), `/run/down/svcmgr.sock` (`0o600`), DAG conflicts |
| Runtime `AF_UNIX` & FFI | `system/down-runtime/src/{ipc.rs,ffi.rs,notify.rs}` | `UnixSeqpacketListener` (48–95), `UnixDgramSocket` (380–580), `bind_unix_socket` (582–625), `ensure_socket_parent_dir` / `ensure_dir_chain` (628–676), `extract_scm_credentials` (755–801), `CmsgUcredSpace` (`ffi.rs:201–205`) | Atomic non-unlinking bind, `SO_PEERCRED`, `SO_PASSCRED`, `SCM_CREDENTIALS` extraction |
| Daemons & manifests | `system/down-logd/`, `down-healthd/`, `buildroot/` | `DownLogd::bind` (`daemon.rs:50`), `drain_socket_batch` (`daemon.rs:155`), `parse_log_datagram` / `format_log_record` (`protocol.rs:90,165`), `DownHealthd::bind_with_paths` (`daemon.rs:106`), `down-logd.service`, `logd.conf`, `healthd.conf` | Current daemon binds (`MAX_BATCH_PER_POLL=64`, `576`B frame, `2x256 KiB` log cap) |

---

## 4. Current Security Guarantees (Preserved Invariants)

Every E2 change **must preserve**:
1. `/run/down/` owned `0:0`, mode `0o755`, symlink-free via `O_NOFOLLOW`, locked by `svcmgr.lock` (`LOCK_EX | LOCK_NB`).
2. Kernel Stage 1 cgroup containment (`/sys/fs/cgroup/down/services/<id>` `0o755 root:root`, 4-part pre-`'G'` placement check, `cgroup.kill` + `EPOLLPRI` `populated=0` + empty `cgroup.procs` + `rmdir==0` -> `TreeTerminatedVerified`).
3. Strict `VerifiedConfined` enforcement (`uid != 0`, no group `0`, ELF-only `execveat`, zero `security.capability` / SUID / SGID, zero all 5 caps, `NoNewPrivs == 1`, `user_ns_disabled`).
4. **Two-Condition Automatic Socket Reclaim Rule:** `MANAGED_SOCKET`s are reclaimed automatically **strictly after** BOTH `TreeTerminatedVerified` AND `VerifiedConfined` (`anti_escape == true`) are proven. Any exception remains `Quarantined` fail-closed.
5. **No Socket-as-Process Proof:** Absence of socket (`ENOENT`), `connect()` refusal, or clean socket close **never** serves as proof of process-tree termination.
6. Zero implicit `unlink` before `bind()` or inside `Drop` destructors in `down-runtime`.
7. Complete M3.3.3E1 `(cgroup, cgroup_rel_path, contained)` consistency, `CgroupDrainTimeout` fail-closed retention, and `Reset` gating over `staged_manifest` swaps.
8. Zero third-party Rust dependencies (`std` + libc FFI) and bounded stack/buffer footprint.

---

## 5. Identified Vulnerabilities and Risks in Current Codebase

1. **Non-Root `MANAGED_SOCKET` Deadlock (`High`):** Non-root services receive `EACCES` under `0o755 root:root /run/down/`, blocking `down-logd` migration from `CooperativeRoot` (`USER=root`) to `VerifiedConfined`.
2. **Pre-`bind()` `SO_PASSCRED` Gap in `down-runtime` & Missing Mode in `DownLogd::bind` (`Medium/High`):**
   [`UnixDgramSocket::bind_internal`](../../system/down-runtime/src/ipc.rs#L401-L413) calls `bind_unix_socket(...)` *before* `enable_passcred()`, creating a transmit race between `bind()` and `setsockopt(SO_PASSCRED)` where early datagrams lack kernel `SCM_CREDENTIALS`; [`DownLogd::bind`](../../system/down-logd/src/daemon.rs#L50) calls `UnixDgramSocket::bind` without explicit `0o666` mode.
3. **Unauthenticated Sentinel Credentials Not Explicitly Rejected (`Low/Medium`):**
   [`extract_scm_credentials`](../../system/down-runtime/src/ipc.rs#L789) and [`format_log_record`](../../system/down-logd/src/protocol.rs#L165) do not reject `pid <= 0` or `u32::MAX` overflow UID/GID sentinels if received across edge/namespace boundaries.
4. **Symlinked Intermediate Dirs in `ensure_dir_chain` (`Low/Medium`):**
   [`ensure_dir_chain`](../../system/down-runtime/src/ipc.rs#L652-L658) permits intermediate symlinks (`depth > 0`) via path-based stats, unsuitable for manager trust boundaries.
5. **Post-`bind` Mode Widening via Path (`Low` in root dir):**
   [`bind_unix_socket`](../../system/down-runtime/src/ipc.rs#L610-L621) uses path-based `fs::symlink_metadata` + `fs::set_permissions` when `umask` strips wider modes (`0o644 -> 0o666`).
6. **`reclaim_managed_sockets_checked` Couples Socket UID to `manifest.uid` (`Medium` E2 Blocker):**
   Passing `manifest.uid` (`65534`) breaks reclaim for manager-owned (`uid=0`) sockets unless `.meta` explicitly tracks `SOCKET_BIND_MODE` and `SOCKET_OWNER_UID`.
7. **`PreparedExecArgs` Pre-`fork()` Allocation Constraint (`Implementation Trap`):**
   `child_exec_trampoline` forbids post-`fork()` heap allocations, so `LISTEN_PID=<child_pid>` cannot be allocated cleanly post-`fork()` without pre-allocating a fixed mutable `envp` buffer pre-`fork()`.

---

## 6. Comparison of Architecture Alternatives

- **Option A (Per-Service Directories `/run/down/svc/<id>/`):** Rejected. Granting write access to service UID breaks multi-service isolation whenever services share `USER=nobody` (`65534`), permits compromised services to unlink/replace/`chmod`/symlink sockets or exhaust `tmpfs` inodes, introduces directory cleanup TOCTOU, breaks `/run/down/<name>.sock` paths, and retains post-exec `bind()` races.
- **Option B (`SCM_RIGHTS` FD Passing):** Rejected for initial socket creation. Adds post-exec IPC bootstrap channels, `CMSG_SPACE`/`MSG_CTRUNC` parsing, and bootstrap timing races without stronger security than pre-bound FDs across `execveat()`. (`SCM_RIGHTS` stays reserved for graphics/media buffer handoff.)
- **Option C (Manager-Controlled Bind + Pre-Bound FD Inheritance — Selected):** Keeps `/run/down` `0o755 root:root`, isolates shared-UID services, preserves flat `/run/down/<name>.sock`, eliminates `bind()`/`listen()` startup races and directory TOCTOU, and preserves M3.3.3D/E1 containment and `.meta` guarantees cleanly with minimal dependency-free code.

| Criterion | Option A: Per-Svc Dirs | Option B: `SCM_RIGHTS` | Option C: Manager Bind + Pre-Bound FDs (**Approved Direction**) |
| :--- | :--- | :--- | :--- |
| **Shared `USER=nobody` Isolation** | Fails cleanly (same UID DAC bypass) | Strong (`0o755 root:root`) | **Strong (`0o755 root:root`, zero svc dir write)** |
| **Socket Tampering / `chmod` Bypass** | Service can `unlink` / `chmod 0666` / symlink | Strong (B1) | **Strong (`uid=0` socket inodes; service cannot `chmod`/`unlink`)** |
| **Canonical `/run/down/<name>.sock`** | Breaks unless symlinked | Preserved | **100% Preserved** |
| **Complexity & Startup Latency** | Medium / async bind race | High / extra IPC handshake | **Lowest / zero `ECONNREFUSED` listen race** |

---

## 7. Recommended Architecture (Option C Security Specification)

### 7.1 Authoritative `SO_PASSCRED` Initialization Sequence (`SOCK_DGRAM`)
To eliminate the Linux race where an early datagram sent between `bind(2)` and delayed `setsockopt(SO_PASSCRED)` arrives without `SCM_CREDENTIALS`:

1. **Manager Responsibilities (Mandatory, Before `bind(2)`):**
   - For every `type=dgram` socket with credential authentication enabled (`passcred=true`, **default `true`** for `bind=manager` dgram sockets unless explicitly `passcred=false` on non-auth channels), `down-svcmgr` creates the `AF_UNIX` `SOCK_DGRAM` FD (`SOCK_NONBLOCK | SOCK_CLOEXEC`) and **MUST call `setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &1)` BEFORE calling `bind(2)`**!
   - *Rationale:* Because `bind(2)` executes **after** `SO_PASSCRED` is active on the kernel `struct sock`, the socket path is never visible on `/run/down/` in an uncredentialed state; every datagram ever queued after `bind(2)` carries kernel `SCM_CREDENTIALS`.
   - `down-runtime::ipc::UnixDgramSocket::bind_internal` should also be corrected in E2 to enable `SO_PASSCRED` pre-`bind(2)` for standalone invocations!
2. **Service Responsibilities (Mandatory, Immediately Upon FD Adoption):**
   - Services expecting authenticated datagrams (`down-logd`) call `down_runtime::activation::adopt_dgram(path, require_passcred = true)`.
   - The adoption layer calls **`getsockopt(fd, SOL_SOCKET, SO_PASSCRED)`** to **verify** `val == 1`. If `require_passcred == true` and `SO_PASSCRED != 1`, adoption **MUST fail closed cleanly (`Err`)** and refuse startup (never silently enabling `SO_PASSCRED` too late and accepting pre-adoption uncredentialed queued packets!). (Verification proves manager honored pre-bind ordering; service may additionally re-confirm `SO_PASSCRED=1` idempotently.)
   - Services **MUST NOT** call `recv_with_creds()` and ignore `None`; they **MUST exclusively use `recv_authenticated()`**.
3. **Datagrams Arriving Before `READY=1`:**
   - Because `SO_PASSCRED == 1` pre-`bind()`, datagrams received between `bind()` (`T0`) and `READY=1` (`T3`) sit in the kernel skb queue **with valid `SCM_CREDENTIALS` attached**. Once `down-logd` finishes adoption and enters `epoll_wait`, it drains and attributes them strictly via those kernel credentials.
4. **Credential Validation, Missing, Malformed & Truncated `SCM_CREDENTIALS`:**
   - `recv_authenticated()` (`down-runtime/src/ipc.rs`) rejects: (a) `MSG_TRUNC != 0` (`LimitExceeded`), (b) `MSG_CTRUNC != 0` (`InvalidInput("ancillary credential data truncated")`, fixed `CmsgUcredSpace` 32B ancillary buffer), (c) missing or undersized `cmsg_len < cmsg_len(size_of::<UCred>())` (`MissingCredential`), and (d) under E2 hardening: invalid kernel sentinel identities **`ucred.pid <= 0`**, **`ucred.uid == u32::MAX`**, or **`ucred.gid == u32::MAX`** (`InvalidCredential`). No payload PID/UID/GID is ever trusted or parsed. Any rejected frame increments `rejected` telemetry cleanly without allocating heap memory or logging payload contents.

### 7.2 Descriptor Activation Security Contract (`LISTEN_FDS` / `SD_LISTEN_FDS_START = 3`)

1. **Parent -> Pre-`execveat()` Fixed FD Table & Zero-Heap `LISTEN_PID`:**
   - Pre-`fork()`, [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663) builds `PATH`, `DOWN_SERVICE`, `NOTIFY_SOCKET`, `DOWN_LOG_SOCKET`, plus (when `K > 0`) `LISTEN_FDS=<K>`, `LISTEN_FDNAMES=<path1:...>`, and a **pre-allocated mutable `[u8; 32]` buffer** initialized to `b"LISTEN_PID=0\0..."` referenced by `envp_ptrs`.
   - Inside [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1006) (**strictly zero heap allocation after `fork()`!**):
     - Write `getpid()` decimal ASCII digits + NUL into the pre-allocated `LISTEN_PID` buffer.
     - Relocate all `3 + K + (3|4)` FDs via `fcntl(fd, F_DUPFD_CLOEXEC, max(32, 3 + K + 8))` so subsequent `dup2()` calls never clobber live sources.
     - `dup2` into exact slots: `0` `/dev/null`, `1` `stdout_wr`, `2` `stderr_wr`, `3..3+K` bound sockets (`FD_CLOEXEC` **cleared** so `execveat` passes them), `3+K..3+K+(3|4)` `exec_wr`, `gate_rd`, `ack_wr`, `exec_fd` (`FD_CLOEXEC` **set**).
     - Execute `sanitize_fds_from(3 + K + (3|4), sanitize_mode)` **while UID == 0 (`dumpable == 1`)**, closing every unrelated FD (pipes, `run_dirfd`, `state_dirfd`, `epoll`, sibling sockets) or aborting cleanly via `exec_wr`.
     - Drop caps/groups/GID/UID, set `PR_SET_NO_NEW_PRIVS=1`, pass `'R'`/`'G'`, invoke `execveat(exec_fd, "", argv, envp, AT_EMPTY_PATH)` (kernel atomically closes `exec_wr`, `gate_rd`, `ack_wr`, `exec_fd`).
   - Immediately after `fork()` returns, parent `down-svcmgr` closes its parent copies (`OwnedFd` drop) of all `K` socket FDs so only the service cgroup holds references.
2. **Earliest Mandatory Adoption Point in Service Startup:**
   - Services using `bind=manager` **MUST call `down_runtime::activation::adopt_inherited_sockets()` as the first initialization step of `main()`**, **strictly BEFORE:** spawning any thread (`std::thread::spawn` — guarantees single-threaded startup state), calling `fork()`/`Command` (spawning children), opening client connections, starting `epoll`, or sending `READY=1`.
3. **`LISTEN_PID` Security Clarification:**
   - **`LISTEN_PID` is strictly a process-identity correctness guard** (preventing a child spawned *after* adoption from erroneously treating inherited `env` vars as addressed to its own PID), **NOT a cryptographic or privilege security boundary**. Kernel isolation relies on `down-svcmgr` pre-`setuid` FD sanitization (ensuring the service *only* receives its own FDs at `execveat()`), `VerifiedConfined` capability clearing + `NoNewPrivs=1`, `/run/down` `0o755 root:root` DAC, and cgroup containment.
4. **Executable Wrappers, Extra `exec()` Calls & Child Processes:**
   - `VerifiedConfined` explicitly **forbids `#!` scripts** (`audit.is_elf && !audit.is_script`, [`process.rs:226`](../../system/down-svcmgr/src/process.rs#L226)) and pins the ELF inode via `execveat(AT_EMPTY_PATH)`.
   - Multi-stage chain-exec wrapper binaries are **unsupported** for activated `VerifiedConfined` services (E2 policy): the ELF binary declared in `EXEC=` must itself invoke `adopt_inherited_sockets()`.
   - Immediately upon adoption, `down_runtime::activation` **sets `FD_CLOEXEC` (`fcntl(fd, F_SETFD, FD_CLOEXEC)`)** on every adopted FD `3..3+K` and clears `LISTEN_*` env vars cleanly while still single-threaded (or under explicit E2 single-threaded safety contract given Rust 2024 `std::env::remove_var` `unsafe` semantics). Any child process spawned later receives both `FD_CLOEXEC` closure *and* a distinct PID (`LISTEN_PID != getpid()`).
5. **Malformed Env Vars, Unexpected Inherited FDs & Atomic Multi-FD Rollback:**
   - **Presence consistency:** If **any** of `LISTEN_PID`, `LISTEN_FDS`, or `LISTEN_FDNAMES` exists, **all three** MUST exist and parse strictly (`LISTEN_PID == getpid()`, `1 <= LISTEN_FDS <= 16`, `LISTEN_FDNAMES` has exact `LISTEN_FDS` entries, `expected_paths.len() == LISTEN_FDS`). Partial or malformed tuples return `Err` immediately **without falling back to `bind()`**. (Fallback to standalone `bind()` is allowed **only** when NONE of `LISTEN_*` are set.)
   - **FD validation & rollback:** For each index `i in 0..K` (`fd = 3 + i`), validate via `fstat(fd)` (`S_IFSOCK`), `getsockopt(SO_TYPE)`, `getsockopt(SO_ACCEPTCONN)` (`1` for `seqpacket`/`stream`, `0` for `dgram`), and `getsockopt(SO_PASSCRED)` (`1` when `require_passcred == true`). Track opened descriptors in `Vec<OwnedFd>`; if socket `i` fails validation (or an unexpected FD exists cleanly probed at `3 + K` — note probe `fcntl(fd, F_GETFD) >= 0` for `3 + K`!), close ALL descriptors `3 .. 3 + K` (plus any validated extra FD) cleanly via `OwnedFd` rollback and exit non-zero! (Never continue with partially adopted sockets.)
   - **Unexpected extra FDs:** If `fcntl(3 + K, F_GETFD)` succeeds (`>= 0`) for an unsolicited descriptor beyond `LISTEN_FDS` (Wait: note `down-svcmgr` closed `exec_fd`/`exec_wr`/`gate_rd`/`ack_wr` cleanly at `execveat`! Caution: only scan `3 + K .. 3 + MAX_MANAGED_SOCKETS` or verify exact count `K` cleanly without accidentally touching e.g. coverage/sanitizer runtime FDs in dev builds — production builds should fail closed if unexpected FDs exist in `3..3+16` outside `expected_count`!).
6. **Service Never Adopts Descriptors (Hung / Broken Service):**
   - **Manifest Safety Rule:** In E2, any manifest declaring `bind=manager` **MUST use `READINESS_MODE=notify`** (or if `READINESS_MODE=none` is rejected at manifest load for `bind=manager`, documented explicitly!). Thus a broken binary that fails to adopt FDs `3..3+K` never sends `READY=1`, hits `START_TIMEOUT`, triggers `SIGTERM` -> `SIGKILL`/`cgroup.kill` -> 5-gate `TreeTerminatedVerified` drain -> `down-svcmgr` reclaims the un-adopted `/run/down/<name>.sock` cleanly!

### 7.3 Complete Socket Permission, DAC & Public Sink Policy

| Mode | Inode `uid:gid` | Who Passes Kernel Path DAC | Mandatory Service Auth | Permitted Socket Types & Uses |
| :--- | :--- | :--- | :--- | :--- |
| **`0o600`** *(Default, Fail-Closed)* | `0 : 0` (`root:root`) | `uid=0` processes only (non-root service receives pre-bound FD so it serves traffic without needing path DAC to connect) | `SO_PEERCRED` (`uid/pid/gid`) or `SO_PASSCRED` | Default for all control/admin sockets (`/run/down/healthd.sock`, internal management). |
| **`0o660`** *(Group-Restricted)* | `0 : <socket_gid>` *(Note: `socket_gid == 0` rejected for `0o660`; use `0o600`!)* | `uid=0` + processes whose effective or supplementary GID includes `<socket_gid>` | `SO_PEERCRED` / `SCM_CREDENTIALS` enforced in daemon handler | Tier-2 subsystem IPC (e.g., `group=video` clients accessing `/run/down/display.sock`). |
| **`0o666`** *(Intentionally Public)* | `0 : 0` | **All local UIDs/GIDs** (DAC provides ZERO caller restriction!) | **Mandatory** `SO_PASSCRED` (pre-`bind`) + `SCM_CREDENTIALS` | Restricted policy: **only** intentionally public `SOCK_DGRAM` telemetry/logging sinks (`/run/down/log.sock`). Manifest load logs `WARNING [PUBLIC_SOCKET_MODE]` and **rejects `0o666` on `SOCK_SEQPACKET`/`SOCK_STREAM`**! |

**DAC vs Application-Level Authentication (Strict Boundary):**
- Filesystem permissions (`0o600` / `0o660` / `0o666`) are a coarse kernel **reachability gate** (controlling which processes may initiate `connect()`/`sendto()`). They never identify individual senders, never isolate distinct peers sharing a GID or UID (`nobody`), and **`0o666` provides NO authentication whatsoever**.
- Application/daemon **authentication** happens exclusively inside the daemon via kernel peer metadata (`SO_PEERCRED` on connected `SOCK_SEQPACKET`/`SOCK_STREAM`; `SO_PASSCRED` + `SCM_CREDENTIALS` on `SOCK_DGRAM`), **never** via payload strings.

**Security Policy for `0o666` Public Datagram Sinks (Applied to `/run/down/log.sock` in `down-logd`):**
1. **Sender Credentials & Validation:** `SO_PASSCRED == 1` set pre-`bind`; every datagram read via `recv_authenticated()` requiring `Some(PeerCredentials)` with zero `MSG_CTRUNC`, `pid > 0`, `uid != u32::MAX`, `gid != u32::MAX`.
2. **Allowed Senders & Attribution:** Local processes log arbitrary severity (`EMERGENCY..DEBUG`) attributed by kernel `(pid, uid, gid)`; sanitized `<SERVICE>` tag (`<= 32` ASCII `[A-Za-z0-9._-]`) is strictly informational metadata and grants zero control authority. Control characters in message body are replaced with `' '` ([`format_log_record`](../../system/down-logd/src/protocol.rs#L183)) preventing log forging/escape injection.
3. **Datagram Size & Allocation Bounds:** Fixed `MAX_DATAGRAM_BYTES = 576` (`<= 512`B message), `[u8; 576]` rx + `[u8; 768]` format stack buffers, zero heap allocations per frame, `MSG_TRUNC` dropped immediately.
4. **Queue & Batch Bounds:** Nonblocking `epoll` intake capped at `MAX_BATCH_PER_POLL = 64` frames per poll cycle with **`signalfd` (`SIGTERM`/`SIGINT`) checked before socket intake** ([`step_with_timeout`](../../system/down-logd/src/daemon.rs#L130-L152)). Clients use `MSG_DONTWAIT | MSG_NOSIGNAL` (`LogForwarder`) so kernel `net.unix.max_dgram_qlen` (`10` default) / `SO_RCVBUF` saturation never stalls `down-svcmgr` or senders.
5. **Flooding & Storage Protection:** Active + backup files bounded strictly at `2 x 256 KiB = 512 KiB` (`LogWriter`). Malformed/rejected frames increment `stats.rejected` silently without writing log entries (no log-amplification DoS). *Unresolved Operational Trade-off:* Under the `512 KiB` global log ring, an unprivileged noisy `0o666` sender flooding valid `576`B log records can accelerate log rotation churn; future hardening (per-UID rate limiting or kernel `sysctl net.unix.max_dgram_qlen` tuning) is documented cleanly in Section 12.

### 7.4 Manifest Syntax & Backward Compatibility
Extend `MANAGED_SOCKET` value grammar cleanly (`<path>[;key=value;...]`):
- `<path>` validated strictly via [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233).
- Allowed params (no duplicates, unknown key rejected):
  - `type=dgram | seqpacket | stream` (mandatory for `bind=manager` / `USER != root`).
  - `bind=manager | self` (`default`: `self` only if `USER == root` and bare path given; **reject** `USER != root` with `bind=self` at manifest parse/reload!).
  - `mode=<octal>` (`default`: `0o600`; rejects exec/setid/sticky bits; `0o666` allowed only on `type=dgram`; `0o660` requires non-zero `group=`).
  - `group=<group_name|gid>` (`default`: `root` (`0`), resolved from `/etc/group` pre-fork).
  - `backlog=<1..=128>` (`default`: `16`; `seqpacket`/`stream` only).
  - `passcred=true | false` (`default`: `true` for `type=dgram`; rejected for `seqpacket`/`stream`).
- Conflict detection (`DuplicateManagedSocket`, `conflicting_active_socket_owner`) keys strictly by `<path>`.

---

## 8. Startup, Readiness, Path Resolution & Recovery Design

### 8.1 Startup-to-Readiness Behavior Matrix (`T0 bind/listen` -> `T3 READY=1`)

| Phase / Condition | `SOCK_DGRAM` (e.g., `log.sock`, `SO_PASSCRED=1` pre-bind) | `SOCK_SEQPACKET` / `SOCK_STREAM` (`listen(backlog)` at `T0`) |
| :--- | :--- | :--- |
| **Early traffic (`T0..T3` before `READY=1`)** | Early `sendto()` succeeds immediately into kernel `SOCK_DGRAM` queue **with valid `SCM_CREDENTIALS` attached**; drained automatically once daemon reaches `epoll_wait`. | Kernel completes `connect()` handshake immediately into `accept` backlog (`<= backlog`, default `16`) avoiding `ECONNREFUSED`; sent frames wait unread in kernel socket buffer until daemon calls `accept4()`. |
| **Queue / Backlog Exhaustion** | Once queue fills (`net.unix.max_dgram_qlen` / `SO_RCVBUF`), `MSG_DONTWAIT` senders receive **`EAGAIN`/`ENOBUFS`** (`LogForwarder` accounts `DroppedSaturated`, zero blocking). | Once `backlog` fills, nonblocking `connect()` returns **`EAGAIN`** (`ConnectionState::PendingRetry` in `ipc.rs:692`); blocking clients wait until `accept4()` drains or client IPC timeout expires. |
| **Init Failure / Pre-Adoption Crash** | Parent dropped its FDs at `fork()`, so cgroup termination closes final FD -> queued un-drained datagrams freed by kernel -> manager drains & reclaims socket cleanly (or quarantines on unverified tree). | Any queued backlog connections receive **`EOF`/`ECONNRESET`** cleanly on child death -> manager drains cgroup & reclaims socket. Subsequent clients receive `ENOENT` (post-reclaim) or `ECONNREFUSED`. |
| **Clean Restart Gap (`RESTART_POLICY=always`/`on-failure`)** | Socket reclaimed after verified `TreeTerminatedVerified` drain and recreated fresh on next `T0` (`>= 50–250ms` restart delay). Senders observe transient `ENOENT`/`ECONNREFUSED` during gap (`healthd` applies `ipc_failure_*` hysteresis). | Same: client reconnects cleanly after unit transitions back to `Ready` via `NOTIFY_SOCKET`. |

### 8.2 Startup, Shutdown & Fail-Closed Quarantine Sequence

```mermaid
sequenceDiagram
    autonumber
    participant M as "down-svcmgr (uid=0)"
    participant FS as "/run/down (0755 root:root) & state/*.meta"
    participant C as "Child (nobody, NNP=1, caps=0)"

    M->>FS: Check conflict=None, path_exists_nofollow==ENOENT, .meta==Absent
    M->>M: prepare_fresh_service_cgroup(id)
    M->>FS: write_meta_atomic(v2, PHASE=launching, SOCKET_BIND_MODE=manager, SOCKET_OWNER_UID=0)
    M->>FS: socket() -> setsockopt(SO_PASSCRED=1 if dgram) -> fchmod(mode&0666) -> bind(pathname)
    M->>FS: openat(run_dirfd, name, O_PATH|O_NOFOLLOW) -> fstat(S_IFSOCK, uid=0) -> fchownat(0:gid, AT_SYMLINK_NOFOLLOW)
    M->>FS: Safe mode tighten/widen if umask-masked (verified run_dirfd), listen(backlog if seqpacket/stream)
    Note over M,FS: Bind error #i: drop created_batch FDs, unlinkat(run_dirfd) ONLY batch 0..i-1, clean cgroup & launching .meta
    M->>M: fork() with K sockets + pipes; parent drops its socket FDs immediately
    C->>C: dup2 0..2, 3..3+K (clear CLOEXEC), 3+K.. (set CLOEXEC); sanitize_fds_from BEFORE setuid; populate LISTEN_PID
    C->>C: Drop caps/groups/GID/UID, NNP=1, sync 'R'/'G', execveat(exec_fd, "", AT_EMPTY_PATH)
    C->>C: First thing in main(): adopt FDs 3..3+K, check LISTEN_PID & SO_PASSCRED==1, set FD_CLOEXEC, send READY=1
    Note over M,C: On Stop / crash: cgroup.kill -> EPOLLPRI populated=0 -> procs empty -> rmdir==0 (TreeTerminatedVerified)
    M->>FS: reclaim_managed_sockets_checked(run_dirfd, uid=0), unlink .meta
    M->>M: clear_cgroup_membership() strictly AFTER finalize_post_exec_tree_terminated
```

### 8.3 Explicit Directory & Path Resolution Boundary

To avoid overstating POSIX/Linux guarantees, implementation & docs distinguish strictly:
- **NOT `dirfd`-anchored (`pathname` operations):**
  - **`bind(2)`:** Linux/POSIX provides no `bindat(dirfd, ...)` syscall; `bind(sock_fd, "/run/down/<name>")` resolves the absolute pathname through VFS root/ancestors.
  - **`fchmodat` mode widening (if daemon `umask != 0` clips `0o666` -> `0o644`):** Standard POSIX `fchmodat(run_dirfd, name, mode, 0)` operates on a directory entry and does not guarantee atomic `AT_SYMLINK_NOFOLLOW` across older glibc wrappers (note: verify `fchmodat2` / `SYS_fchmodat2` on `Linux 6.18.7` + `glibc 2.44` vs pre-`bind` `fchmod(sock_fd)`!). In all cases, `bind()` applies restrictive `fchmod(sock_fd, mode)` *first* so initial creation is never *wider* than intended (`0o600` is exact in one call).
- **Strictly `run_dirfd`-anchored & non-following (`O_NOFOLLOW` / `AT_SYMLINK_NOFOLLOW`):**
  - Startup ancestor validation: `/run` and `/run/down` opened component-by-component with `open_dir_nofollow` (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, `uid == 0`, `(mode & 0o022) == 0`).
  - Pre-bind absence check: `openat_checked(run_dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0)` -> `ENOENT`.
  - Post-bind verification: `openat_checked(run_dirfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0)` + `fstat` -> confirms `S_IFSOCK` and `uid == 0`.
  - Ownership update: `fchownat(run_dirfd, name, 0, socket_gid, AT_SYMLINK_NOFOLLOW)` (`run_dirfd`-anchored + explicit non-symlink flag).
  - Reclamation unlink: `openat(run_dirfd, name, O_PATH | O_NOFOLLOW)` -> `fstat` (`S_IFSOCK`, `uid == expected_uid`) -> `unlinkat(run_dirfd, name, 0)`.
- **Security Assumptions Protecting Pathname Operations:** Because `/run` and `/run/down` are verified `uid=0`, `0o755`, symlink-free directories, and `svcmgr.lock` (`LOCK_EX | LOCK_NB`) serializes `down-svcmgr` cleanly on a single thread, no non-root service (`VerifiedConfined` or `nobody`) can insert symlinks, rename entries, or race pathname lookups inside `/run/down/`. *(Root-level host tamper inside `/run` stays outside unprivileged-service TCB.)*

### 8.4 Versioned `.meta` Schema, Contradictions & Crash Recovery Matrix

- **New Schema Fields in `StateMetaRecord` (`state.rs`):**
  - `META_SCHEMA_VERSION=2` (missing => legacy `1`; any value outside `1 | 2` => `CorruptStateMeta`).
  - `SOCKET_BIND_MODE=manager | self | none` (`none` if `MANAGED_SOCKET` is empty).
  - `SOCKET_OWNER_UID=<u32>` (`0` when `manager`, `EFFECTIVE_UID` when `self`, omitted when `none`).
- **Legacy Migration (`v1`, pre-E2) vs Audit Contradictions:**
  1. Legacy `v1` `VerifiedConfined` with **empty** `MANAGED_SOCKET`: valid, preserves existing recovery cleanly.
  2. Legacy `v1` `VerifiedConfined` with **non-empty** `MANAGED_SOCKET` and absent `SOCKET_BIND_MODE`: fail closed as **`MissingClassification` -> `Quarantined(MissingSecurityClassification)`**, preserving `.meta` & sockets without inferring UID ownership.
  3. **`CorruptContradiction` -> `Quarantined(CorruptSecurityMetadata)`** (preserving `.meta`, killing live cgroup if active, retaining sockets fail-closed) whenever:
     - `VerifiedConfined` + non-empty `MANAGED_SOCKET` + (`SOCKET_BIND_MODE != manager` OR `SOCKET_OWNER_UID != 0`);
     - `SOCKET_BIND_MODE == none` + non-empty `MANAGED_SOCKET` (or vice versa);
     - `SOCKET_BIND_MODE == manager` + `SOCKET_OWNER_UID != Some(0)`;
     - `SOCKET_BIND_MODE == self` + `SOCKET_OWNER_UID != EFFECTIVE_UID`.
- **Stage-by-Stage Manager Crash & Partial Setup Matrix:**
  - *Partial batch failure during pre-fork socket loop (`bind #i` fails):* Drop bound FDs, `unlinkat(run_dirfd)` **strictly** for `0..i-1` created in this attempt, clean empty cgroup -> `clear_cgroup_membership()`, unlink `launching` `.meta` unless target `#i` was occupied/symlink -> `Quarantined(UnownedManagedSocket)` keeping target `#i` untouched.
  - *Manager crash (`SIGKILL`) mid-socket-creation (after `PHASE=launching` `.meta` committed, before `fork()`):* `PHASE=launching` sees `combined_occupied.is_some()` -> **`Quarantined(UnownedManagedSocket)`**, retaining sockets, `.meta`, and `(cgroup, cgroup_rel_path, contained)` until `Reset`.
  - *Manager crash after `PHASE=forked` or `PHASE=running`:* Audited `VerifiedConfined` (`SOCKET_OWNER_UID=0`) recovers via `cgroup.kill` + async `EPOLLPRI` + 5-gate `TreeTerminatedVerified` drain -> `finish_cgroup_recovery` reclaims `recorded_managed_sockets` via `Some(0)`, removes `.meta`, calls `clear_cgroup_membership()`, transitions `Queued`/`Inactive`, applies eligible `staged_manifest`. Non-confined / contradiction / missing-cgroup directives remain `Quarantined` fail-closed.
  - *`RpcOp::Reset` & E1 State Consistency:* Preserves E1 exact gate order (`cgroup_open_failed` -> `recovery_in_progress` -> `cgroup_still_populated` [disk & `mem_cg`] -> `managed_socket_present` [both `bind=manager` and `bind=self`!] -> corrupt `.meta` -> `ack_unverified_tree_required` -> `cgroup_remove_failed` -> `clear_cgroup_membership()` -> `.meta` unlink -> `clear_cgroup_and_security_state()` -> `Inactive` -> `apply_staged_manifest_if_eligible`). `CgroupDrainTimeout` failures retain `(cgroup, cgroup_rel_path, contained)`, `.meta`, and sockets untouched.

---

## 9. Threat Model (All 13 Categories)

Every threat below documents **(1) Attack**, **(2) Existing protection**, **(3) Remaining weakness**, **(4) Proposed mitigation**, and **(5) Verification test**.

1. **Malicious or Compromised Non-Root Service:** (1) Attacker (`uid=65534`) tries `unlink`, `rename`, `chmod 0777`, or rogue `bind` in `/run/down/`. (2) `0o755 root:root /run/down/`, `Cap*=0`, `NNP=1`. (3) Today `down-logd` runs `USER=root` because non-root `MANAGED_SOCKET` fails `EACCES`. (4) Option C (`uid=0` sockets in `0o755 root:root /run/down/`) + migrate `down-logd` to `VerifiedConfined`. (5) `T-I2`, `T-Q1`.
2. **Cross-Service Socket Access:** (1) Sibling `USER=nobody` or other unprivileged service connects to or replaces Service A's socket. (2) `DuplicateManagedSocket`, `SO_PEERCRED`. (3) Option A would let shared-UID services tamper in A's dir; today non-root cannot bind at all. (4) `0o755 root:root` dir blocks dir tamper; `0o600` (root-only) or `0o660 group=<client_gid>` + `SO_PEERCRED` isolates clients (recommending distinct system UIDs if per-service UID DAC is needed). (5) `T-I3`.
3. **Socket Path Substitution:** (1) Manifest passes `..`, `/sub/`, `svcmgr.sock`, duplicate `;params`. (2) `validate_managed_socket` rejects non-flat/reserved paths. (3) Suffix parser could confuse conflict keys if improperly stripped. (4) Parse `<path>` strictly before `;`, validate via `validate_managed_socket`, key DAG/conflict checks strictly by `<path>`, reject unknown/duplicate params. (5) `T-U1`, `T-U2`.
4. **Symlink Attacks:** (1) Pre-planted symlink `/run/down/svc.sock -> /etc/passwd` or symlinked ancestor. (2) `O_NOFOLLOW` in `RuntimeStore`, `check_managed_sockets_absent`, `reclaim_managed_sockets_checked`. (3) `ensure_dir_chain` permits `depth > 0` symlinks; `bind_unix_socket` uses path `set_permissions`. (4) Manager bypasses `ensure_socket_parent_dir`, verifies `/run` & `/run/down` with `O_NOFOLLOW`, uses `path_exists_nofollow` + post-bind `openat(O_PATH|O_NOFOLLOW)` `S_IFSOCK` + `fchownat(..., AT_SYMLINK_NOFOLLOW)`. (5) `T-I4`.
5. **TOCTOU Races:** (1) Race between absent-check -> `bind()` -> `chown`/`chmod` -> `unlink`. (2) Atomic `bind(2)` `EADDRINUSE`; `0o755 root:root /run/down/`. (3) Widening mode post-bind via path; probe dropped before `unlinkat`. (4) Single-threaded `svcmgr.lock` + root-only `/run/down/`; pre-bind `fchmod`; `run_dirfd`-anchored `fchownat` & `unlinkat`. (5) `T-U5`, `T-I4`.
6. **Unauthorized Socket Deletion:** (1) Compromised child or stale manager unlinks foreign/owned socket prematurely. (2) Non-root cannot write `/run/down/`; reclaim demands `TreeTerminatedVerified && VerifiedConfined`. (3) Hardcoded `manifest.uid` reclaim check rejects `uid=0` sockets. (4) Persist `SOCKET_OWNER_UID=0` for `bind=manager`, enforce `meta.uid() == expected_uid` & `S_IFSOCK` strictly after 5-gate drain. (5) `T-I2`, `T-I6`.
7. **Stale Sockets After Crashes:** (1) Service/cgroup crash (`CgroupNotEmpty`), stale path without `.meta` (Case H), or crash mid-init. (2) Fail-closed quarantine + E1 `CgroupDrainTimeout` / `Reset` gating. (3) Mid-bind crash could orphan socket if `.meta` written after `bind`. (4) Write `PHASE=launching` `.meta` *before* `bind`; crash on `launching` / Case H quarantines fail-closed; `VerifiedConfined` recovery drains via `cgroup.kill` then reclaims `uid=0` sockets. (5) `T-I6`, `T-I7`, `T-S8`.
8. **PID Reuse & Stale Metadata:** (1) Service PID recycled -> stale `.meta` or child copies `LISTEN_PID`. (2) `(PID, STARTTIME)` check (`Case G`), cgroup ID kills tree regardless of PID. (3) Forked child could inherit non-`CLOEXEC` socket or matching env if `PID` wrapped cleanly. (4) Trampoline sets `LISTEN_PID=getpid()`, service validates `LISTEN_PID == getpid()`, sets `FD_CLOEXEC` immediately upon adoption, clears env while single-threaded; `Case G` unchanged. (5) `T-S4`, `T-S5`, `T-I5`.
9. **Descriptor Leakage Across `execveat` / Restart:** (1) Manager FDs (`epoll`, `run_dirfd`, sibling sockets) leak into child, or sockets leak to child helpers. (2) Pre-`setuid` `sanitize_fds_from` closing all `>= min_fd`. (3) Fixed `20` relocation unsafe if `K` grows cleanly; parent could hold FDs across subsequent `fork()`s. (4) Relocate above `max(32, 3+K+8)`, shift control FDs with `FD_CLOEXEC` above `3+K`, sanitize `>= 3+K+(3|4)` pre-`setuid`, parent drops FDs cleanly post-`fork()`, service marks `FD_CLOEXEC` on adopt. (5) `T-U3`, `T-I5`.
10. **Manager Crashes During Setup or Cleanup:** (1) `SIGKILL` during multi-socket `bind`, mid-`fork()`, or mid-`Reset`/reclaim. (2) Atomic `.meta.tmp` `renameat`, two-phase recovery, E1 `Reset` order. (3) Mid-batch `bind` crash leaves partial sockets. (4) `PHASE=launching` `.meta` written pre-`bind` triggers `launching` Quarantine if manager crashes mid-batch; `Reset` preserves `check_managed_sockets_absent` before `rmdir` before `.meta` unlink. (5) `T-S8`, `T-I6`, `T-I7`.
11. **Concurrent Startup & Shutdown:** (1) Unit B starts/reloads claiming `sock` while Unit A is in `CgroupDrainTimeout`. (2) Single-threaded event loop; `conflicting_active_socket_owner` + E1 `has_no_cgroup_membership()` swap gate. (3) Concurrent rapid `START`/`STOP` if `staged_manifest` bypassed drain. (4) Keep setup synchronous inside single-threaded manager, keep conflict/E1 gates intact across `Stopping`/`Quarantined`/recovery. (5) `T-I8`.
12. **Recovery After Incomplete Cleanup:** (1) `CgroupDrainTimeout` (`CgroupNotEmpty`), `rmdir EBUSY`, `.meta` unlink error. (2) E1 preserves `(cgroup, cgroup_rel_path, contained)`, `.meta`, sockets, blocks `staged_manifest`. (3) Allowing `Reset` to silently delete `MANAGED_SOCKET` would bypass unverified tree safety. (4) Keep `Reset` denying `managed_socket_present` identically on `bind=manager`; only `VerifiedConfined` `TreeTerminatedVerified` auto-reclaims sockets. (5) `T-I7`, `T-S9`.
13. **Privilege Escalation Through Socket Permissions:** (1) Manifest requests `0o777`, `0o4660`, or `0o660` with `group=root`, or omits `SO_PEERCRED`. (2) `0o600` control server defaults; non-global `umask`. (3) Adding `mode=`/`group=` creates manifest misconfig surface. (4) Reject exec/suid/sticky (`mode & !0o666`), fail closed `0o600`, reject `0o666` on `seqpacket`/`stream`, forbid `group=root` on `0o660`, always enforce daemon-level `SO_PEERCRED` / `SCM_CREDENTIALS`. (5) `T-U1`, `T-I2`.

---

## 10. Proposed Test Matrix (`DESIGNED — NOT EXECUTED`)

> **Every test below is DESIGNED — NOT EXECUTED.** Existing `142` workspace tests remain untouched and green at commit `558d448b844434bf7e6c52093227a1939f5466a1`.

| ID | Tier | Proposed Location | Scenario & Pass Criteria |
| :--- | :--- | :--- | :--- |
| **T-U1** | Unit | `down-svcmgr::manifest` | Valid/invalid `;type`, `bind`, `mode`, `group`, `backlog`, `passcred`; `USER!=root`+`bind=self` rejected; `0o755`/`0o4600`/stream `0o666`/`0o660 group=root` rejected; `READINESS_MODE=none`+`bind=manager` rejected. |
| **T-U2** | Unit | `down-svcmgr::graph,manager` | Duplicate socket detection strips `;params` consistently across DAG & active/staged reload. |
| **T-U3** | Unit | `down-svcmgr::sys,process` | FD table for `K=0..=16` (`3..3+K` no-CLOEXEC, `3+K..` CLOEXEC), high relocation `max(32, 3+K+8)`, zero post-`fork()` alloc, `LISTEN_PID == child_pid`. |
| **T-U4** | Unit | `down-runtime::activation` | Valid adoption (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`, `S_IFSOCK`, `SO_TYPE`, `SO_ACCEPTCONN`), sets `FD_CLOEXEC`; rejects incorrect `LISTEN_PID`, incorrect `LISTEN_FDS`, partial env tuple, wrong type, unsolicited extra FDs, and partial multi-FD failure rolls back/closes all `K` FDs atomically; returns `Ok(None)` cleanly without `LISTEN_*`. |
| **T-U5** | Unit | `down-runtime::ipc` | `SO_PASSCRED` enabled pre-`bind`; rejects missing `SCM_CREDENTIALS`, `MSG_CTRUNC` truncated ancillary data, malformed `cmsg_len`, and invalid sender sentinels (`pid <= 0`, `uid == u32::MAX`, `gid == u32::MAX`). |
| **T-U6** | Unit | `down-svcmgr::state,process` | `v2` `.meta` round-trip (`SOCKET_BIND_MODE`, `SOCKET_OWNER_UID`); `v1` legacy `VerifiedConfined`+socket triggers `MissingSecurityClassification`; contradictions trigger `CorruptSecurityMetadata`; batch socket #2 fail rolls back socket #1 only. |
| **T-S1** | Security / Int | `down-svcmgr` / `down-logd` | **Public `0o666` logging flood & queue exhaustion:** burst exceeding `net.unix.max_dgram_qlen` returns `EAGAIN`/`ENOBUFS` without caller hang; `down-logd` drains bounded `64` batches while prioritizing `SIGTERM`, caps disk `<= 512 KiB`, silently counts rejected frames. |
| **T-S2** | Security / Int | `down-svcmgr` | **Early datagrams before `READY=1`:** client sends to `0o666` `dgram` socket immediately after `bind()` before daemon `READY=1`; daemon adopts FD (`getsockopt(SO_PASSCRED) == 1`) and receives queued datagrams with intact `SCM_CREDENTIALS`. |
| **T-S3** | Security / Int | `down-svcmgr` | **Pre-readiness stream/seqpacket & backlog exhaustion:** clients connect cleanly (`backlog=16`) before `READY=1` without `ECONNREFUSED`; `> backlog` yields `PendingRetry`/`EAGAIN` cleanly; requests drain after `accept4()`. |
| **T-S4** | Security / Int | `down-svcmgr` | **Service crash pre-adoption & child spawn before adoption:** (a) service crashes prior to adopting FDs -> `START_TIMEOUT`/reap drains cgroup and reclaims sockets; (b) child spawned *before* or *after* adoption fails `LISTEN_PID == getpid()` and sees no open socket FD (`FD_CLOEXEC`). |
| **T-S5** | Security / Int | `down-svcmgr` | **Executable wrappers:** `#!` wrapper rejected on `VerifiedConfined`; chain-exec wrapper behavior tested fail-closed / disallowed per policy. |
| **T-S6** | Security / Int | `down-svcmgr` | **Multi-socket adoption & cross-service isolation:** `K=3` socket adoption in order `3..5`; shared `USER=nobody` services A & B isolated via `0o600` (`root:root`) and `0o660` (`root:team_a`), denying B `connect`/`unlink`/`chmod`/`bind`. |
| **T-S7** | Security / Int | `down-svcmgr` | **Symlinks & unexpected inherited FDs:** pre-planted symlink in `/run/down/svc.sock` blocks launch safely; canary FD `> 1023` & active sibling unit sockets absent from `/proc/<child_pid>/fd`. |
| **T-S8** | Security / Int | `down-svcmgr` | **Partial socket batch creation + manager crash recovery:** inject `SIGKILL`/crash mid-batch after `PHASE=launching` `.meta` + 1 of 2 sockets bound -> recovered manager enters `Quarantined(UnownedManagedSocket)` preserving sockets & `.meta` until `Reset`. |
| **T-S9** | Security / Int | `down-svcmgr` | **E1 quarantine & `Reset` regression with `bind=manager`:** `CgroupDrainTimeout` (`simulate_populated_stuck` / `simulate_rmdir_ebusy`) keeps socket, `.meta`, and `(cgroup, cgroup_rel_path, contained)`, blocking `staged_manifest`; `Reset` enforces preconditions and cleans strictly on `Inactive`. |
| **T-I1** | Integration | `down-logd`, `down-healthd` | End-to-end `DownLogd` and `DownHealthd` with adopted FDs (`SOCK_DGRAM` + `SO_PASSCRED`, `SOCK_SEQPACKET` `0o600`) plus standalone CLI fallback. |
| **T-Q1** | QEMU Runtime | ARM64 `Linux 6.18.7` | Disposable Buildroot/QEMU boot running non-root `VerifiedConfined` `down-logd` (`0o666` `/run/down/log.sock`), unprivileged client `dgram`+`seqpacket` services, `unlink`/`chmod` `EACCES`, crash/restart reclaim, `142+` regression tests, and clean `poweroff`. |

---

## 11. Migration & Compatibility Considerations

- **`down-logd`:** Migrates in E2 from `USER=root` to `USER=nobody`, `MANAGED_SOCKET=/run/down/log.sock;type=dgram;bind=manager;mode=0o666;passcred=true`, preserving `/etc/down/logd.conf` paths cleanly; standalone fallback fixes `DownLogd::bind` to use explicit `bind_with_mode(..., 0o666)` pre-bind `SO_PASSCRED`.
- **`down-healthd` & future Tier-2 services:** Standalone SysV `S20down-healthd` fallback continues working unchanged without `LISTEN_FDS`; future migration uses `bind=manager;type=seqpacket;mode=0o600`.
- **Zero Buildroot `/run/down` permission changes** and **zero external crates** required.

---

## 12. Open Questions and Unresolved Risks

1. **Multi-Service `connect()` UID Distinction Under Shared `USER=nobody`:** Option C isolates socket dirent manipulation completely (`root:root`), but two services both configured as `USER=nobody` share UID `65534` on `SO_PEERCRED` when connecting as clients. Per-service group ACLs (`0o660 group=<svc>`) or dedicated `/etc/passwd` system UIDs (`_down_logd`, `_down_healthd`, `_down_displayd`) should be evaluated before adding mutually untrusted non-root services.
2. **Global `512 KiB` Log Ring Rotation DoS (`0o666` Public Sink):** While `down-logd` resists memory/CPU/FD exhaustion cleanly via bounded frames, stack buffers, `MAX_BATCH_PER_POLL=64`, and silent error drops, a high-volume local sender on `0o666` can still rotate legitimate older logs rapidly. Future per-UID rate limiting in `down-logd` remains an optional Phase 2 hardening item.
3. **Post-`bind` Mode Widening (`fchmodat` vs `umask`):** Target `Linux 6.18.7` / `glibc 2.44` support for non-following mode adjustment (`fchmodat2(AT_SYMLINK_NOFOLLOW)` vs relying solely on `0o755 root:root` `run_dirfd` serialization after pre-bind `fchmod`) must be verified cleanly during E2 implementation.
4. **Rust Edition 2024 `std::env::remove_var` Contract:** Clearing `LISTEN_*` variables inside `down_runtime::activation` must be verified against Rust 2024's `unsafe` signature (single-threaded pre-spawn invariant or relying safely on `LISTEN_PID == getpid()` + `FD_CLOEXEC` without unsafe env mutation).
5. **Pre-`EXEC` Restart Gap:** Transient `ENOENT`/`ECONNREFUSED` during service crash-restart (~200–250ms) stays by design unless a future supervisor FD-store is explicitly added.

---

## 13. Implementation Breakdown for Future E2 Phase

1. **E2.1 (`down-runtime`):** Fix pre-`bind` `SO_PASSCRED` order and sentinel UID/GID/PID validation in `ipc.rs`; add `SO_TYPE`/`SO_ACCEPTCONN`/`fchownat` FFI bindings; add `down_runtime::activation` (`adopt_inherited_sockets`, `FD_CLOEXEC`, `SO_PASSCRED` check, atomic rollback).
2. **E2.2 (`down-svcmgr` manifest/state/graph):** Add extended `;key=val` `MANAGED_SOCKET` parser & conflict key normalization; add `META_SCHEMA_VERSION=2`, `SOCKET_BIND_MODE`, `SOCKET_OWNER_UID` with legacy `v1` & contradiction audits; parameterize `reclaim_managed_sockets_checked` UID.
3. **E2.3 (`down-svcmgr` process/sys/manager):** Pre-`bind` `SO_PASSCRED=1`, `run_dirfd`-verified `bind`/`fchownat`/`listen`, batch rollback; shift `child_exec_trampoline` FDs cleanly (`3..3+K` sockets + shifted `FD_CLOEXEC` control FDs + `LISTEN_PID` pre-fork buffer + pre-`setuid` `sanitize_fds_from`); preserve E1 `Reset` & `CgroupDrainTimeout` invariants.
4. **E2.4 (`down-logd`, `down-healthd`, Buildroot):** Wire daemon activation + standalone `0o666` fix, migrate `down-logd.service` to `USER=nobody` `VerifiedConfined` after verification.
5. **E2.5 (Verification):** Implement and run `T-U1..T-U6`, `T-S1..T-S9`, `T-I1`, full workspace checks, Buildroot rebuild, and `T-Q1` live ARM64 QEMU validation.
