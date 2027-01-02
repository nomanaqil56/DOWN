# DOWN OS — M3.3.3E2: Secure Non-Root Service Socket Architecture

- **Milestone:** M3.3.3E2 (Architecture & Security Investigation Only — **Not Implemented**)
- **Repository Baseline:** `main` @ `558d448b844434bf7e6c52093227a1939f5466a1` (post-M3.3.3E1 Cgroup State Consistency Remediation)
- **Decision Record:** [ADR-0006: Non-Root Service Socket Architecture](../decisions/0006-non-root-service-sockets.md)
- **Status:** Draft Architecture Specification Awaiting Independent Review (no Rust source, Buildroot config, kernel config, or existing tests modified)

> **Evidence Epistemology:** Throughout this document, claims observed directly in repository files and execution outputs are marked **Verified Fact**; platform behavior or deployment constraints not yet tested on hardware are marked **Assumption / Constraint**; proposed E2 changes are marked **Recommendation (Unimplemented)**.

---

## 1. Executive Summary

### 1.1 The Core Problem
**Verified Fact:** Under the current `down-svcmgr` implementation, `/run/down` is created and opened by [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) as root-owned (`uid=0`) with mode `0o755`, and [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) strictly requires every `MANAGED_SOCKET` to be a single direct child path under `/run/down/<filename>`. Simultaneously, Stage 1 cgroup v2 confinement (`VerifiedConfined`) requires services to run as non-root users (`USER != root`), drop all Linux capabilities, and set `PR_SET_NO_NEW_PRIVS=1` prior to `execveat`.

Because non-root processes lack write permission on a `0o755 root:root` directory and subdirectories under `/run/down/` are rejected by manifest validation, **non-root services cannot `bind(2)` any declared `MANAGED_SOCKET`**. This forces `down-logd` to run as `USER=root` (`CooperativeRoot`, losing `VerifiedConfined` isolation and automatic post-exit socket reclamation) and blocks future `VerifiedConfined` services (`down-healthd`, `down-displayd`, `down-netd`, `down-tv-ui`) from binding `/run/down/*.sock`.

### 1.2 Recommended Solution
Evaluate three main architectures:
- **Option A:** Service-specific writable subdirectories under `/run/down/`.
- **Option B:** Runtime `SCM_RIGHTS` file descriptor passing over an IPC bootstrap socket.
- **Option C (Recommended):** **Manager-controlled socket creation inside `0o755 root:root /run/down/` paired with validated pre-bound descriptor inheritance (`LISTEN_FDS` / `SD_LISTEN_FDS_START = 3` style) across `execveat()`.**

Option C preserves strict `0o755 root:root` ownership of `/run/down/`, keeps all canonical `/run/down/<name>.sock` paths compatible, prevents compromised services (including multiple unrelated services sharing `USER=nobody`) from modifying/deleting/replacing/squatting sockets, eliminates post-`execveat()` bind races, avoids adding `SCM_RIGHTS` bootstrap IPC complexity for initial socket setup, and preserves all M3.3.3D/E1 cgroup containment, `.meta` quarantine, and `RpcOp::Reset` guarantees cleanly.

---

## 2. Existing Architecture Findings

Tracing actual execution paths across `down-svcmgr`, `down-runtime`, `down-logd`, `down-healthd`, and `buildroot/down-external` establishes the following **Verified Facts**:

1. **Root-only `/run/down` directory & `run_dirfd` trust anchor:**
   [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) creates `/run/down` (`0o755`) and opens `run_dirfd` via `open_dir_nofollow` (`O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, `forbid_mode_bits = 0o022`), rejecting non-root ownership when `paths.require_root_owned == true`.
2. **Flat `MANAGED_SOCKET` constraint:**
   [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) enforces `<= 107` bytes (`MAX_UNIX_PATH_LEN`), prefix `"/run/down/"`, ASCII `[A-Za-z0-9._-]`, **no `'/'` in `<filename>`**, and rejection of `RESERVED_RUN_DOWN_NAMES` (`["svcmgr.sock", "notify.sock", "svcmgr.lock", "state"]`).
3. **Why non-root `MANAGED_SOCKET` fails today:**
   Non-root services receive UID/GID drops and zero capabilities (including `CAP_DAC_OVERRIDE == 0`) inside [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1120-L1168) before `execveat`. Calling `bind("/run/down/<name>.sock")` fails with `EACCES` (observed directly during M3.3.3E1 ARM64 QEMU runtime verification when `nobody`-owned helper exited `3` trying to bind `/run/down/m1-root-v2.sock`).
4. **Why `down-logd` currently runs as `root`:**
   [`down-logd.service`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service) declares `USER=root`, `GROUP=root`, and `MANAGED_SOCKET=/run/down/log.sock`. [`DownLogd::bind`](../../system/down-logd/src/daemon.rs#L50-L55) calls `ensure_socket_parent_dir` + `UnixDgramSocket::bind(&config.socket_path, true)` itself after startup. Consequently, `down-logd` is classified as `ConfinementClass::CooperativeRoot` rather than `VerifiedConfined`, forcing `Quarantined(RootContainmentUnsandboxed)` on stop and blocking unattended restart/socket reclamation.
5. **Contrast with `notify.sock` vs `log.sock`:**
   `down-svcmgr` binds `/run/down/notify.sock` directly as `root` via [`bind_notify_receiver`](../../system/down-svcmgr/src/notify.rs#L148) -> `NotifyReceiver::bind_with_mode(path, 0o666)`, allowing unprivileged services to send `READY=1`/`STOPPING=1` while authenticating sender identity strictly via `SO_PASSCRED` + `SCM_CREDENTIALS` (`down-runtime/src/ipc.rs:415-558`). By contrast, `DownLogd::bind` uses `UnixDgramSocket::bind()` without explicit `0o666` mode, making `/run/down/log.sock` permissions depend on process `umask` (typically `0o755`, denying non-root writers `EACCES`).
6. **`down-healthd` standalone vs supervised socket binding:**
   [`DownHealthd::bind_with_paths`](../../system/down-healthd/src/daemon.rs#L106-L120) binds `DEFAULT_SOCKET_PATH = "/run/down/healthd.sock"` at `socket_mode = 0o600` via [`HealthControlServer::bind`](../../system/down-healthd/src/ipc.rs#L124-L132) (`UnixSeqpacketListener::bind_with_mode`). Today `down-healthd` starts as `root` under SysV [`S20down-healthd`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd). Moving it under `down-svcmgr` as `USER != root` currently hits the exact same `/run/down` `EACCES` deadlock.
7. **Pre-launch conflict & reclamation assumptions:**
   [`start_pre_gate_launch`](../../system/down-svcmgr/src/process.rs#L183-L390) checks `check_managed_sockets_absent(&unit.manifest)` before fork (refusing duplicate/stale paths with `Quarantined(UnownedManagedSocket)`). [`reclaim_managed_sockets_checked`](../../system/down-svcmgr/src/state.rs#L935-L997) reclaims `/run/down/<filename>` **only** after `TreeTerminatedVerified` AND `VerifiedConfined` (`anti_escape == true`), requiring `S_IFSOCK` and `meta.uid() == expected_uid` where callers today pass `manifest.uid` or `rec.effective_uid` (process UID, assuming service-bound inode ownership).
8. **Current child FD layout & clean `envp`:**
   [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1006-L1215) duplicates `devnull`, `stdout_wr`, `stderr_wr`, `exec_wr`, `gate_rd`, `ack_wr`, and `exec_fd` (`use_execveat`) above FD `20` via `F_DUPFD_CLOEXEC`, `dup2`s them into `0..=6` (keeping `FD_CLOEXEC` on `3..=6`), and calls `sanitize_fds_from(min_sanitize)` (`SYS_CLOSE_RANGE` with `/proc/self/fd` `getdents64` fail-closed fallback) **before** dropping UID (`dumpable == 1`). [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663-L1697) constructs `envp` in the parent pre-fork with strictly 4 variables: `PATH`, `DOWN_SERVICE`, `NOTIFY_SOCKET`, `DOWN_LOG_SOCKET`.
9. **E1 Cgroup Membership Consistency:**
   [`UnitSlot::clear_cgroup_membership`](../../system/down-svcmgr/src/state.rs#L763-L767) and [`UnitSlot::has_no_cgroup_membership`](../../system/down-svcmgr/src/state.rs#L757-L759) guarantee `(cgroup, cgroup_rel_path, contained)` transition atomically together only after drain/removal confirmation, strictly ordered after `finalize_post_exec_tree_terminated` evaluates `is_verified_confined()` for socket reclaim, while [`RpcOp::Reset`](../../system/down-svcmgr/src/manager.rs#L2889-L3068) checks open/population/socket/`.meta`/ACK gates prior to destructive removal and swaps eligible `staged_manifest`s only upon verified transition to `Inactive`.

---

## 3. Exact Source-File and Function References

| Component | Exact Path | Key Symbols / Functions / Lines | Role Verified |
| :--- | :--- | :--- | :--- |
| Manifest parser & validation | `system/down-svcmgr/src/manifest.rs` | `ALLOWED_KEYS` (59–76), `RESERVED_RUN_DOWN_NAMES` (78), `ServiceManifest` (153–183), `validate_managed_socket` (233–264) | Enforces `/run/down/<filename>`, rejects subdirs & collisions |
| Runtime paths, `.meta`, socket reclaim, recovery | `system/down-svcmgr/src/state.rs` | `RuntimeStore::open_and_lock` (872–891), `check_socket_paths_absent` (910–919), `reclaim_managed_sockets_checked` (935–997), `UnitSlot::is_clean_for_manifest_swap` (740–753), `has_no_cgroup_membership` / `clear_cgroup_membership` (757–767), `evaluate_startup_recovery` / `evaluate_startup_recovery_with_cgroup` (1094–1445), `ensure_dir_secure` / `open_dir_nofollow` (1476–1525) | Root `0o755` dir anchor, `O_PATH \| O_NOFOLLOW` + `fstat` `S_IFSOCK` + UID reclaim, Cases A–AD crash recovery |
| Process launch & post-exit classification | `system/down-svcmgr/src/process.rs` | `start_pre_gate_launch` (183–565), `complete_pre_gate_after_ack` (575–745), `classify_reaped_exit_with_cgroup` (1187–1389), `finalize_post_exec_tree_terminated` (1416–1560), `PreparedExecArgs::build` (1663–1697) | Pre-fork socket absence check, `'R'`/`'G'` barrier, `eval(VerifiedConfined)` socket/meta cleanup ordering, sanitized `envp` |
| Child trampoline & FD sanitization | `system/down-svcmgr/src/sys.rs` | `child_exec_trampoline` (1006–1215), `verify_child_zero_caps_and_nnp` (1219–1256), `sanitize_fds_from` / `close_fds_from_proc_self_fd` (1259–1295), `openat_checked` / `unlinkat_checked` (424–485) | No-heap `0..=6` relocation, full FD closing pre-`setuid`, ambient/bounding cap drop, `execveat(AT_EMPTY_PATH)` |
| Event loop, conflicts, reset, recovery | `system/down-svcmgr/src/manager.rs` | `DownSvcmgr::start_with_clock` (166–259), `finish_cgroup_recovery` (815–880), `conflicting_active_socket_owner` (982–1025), `apply_staged_manifest_if_eligible` (1027–1070), `try_complete_cgroup_drain` (1503–1587), `TimerTarget::CgroupDrainTimeout` (2178–2215), `RpcOp::Reset` (2889–3068) | Single-threaded `epoll` loop, active/quarantined socket conflict rejection, `CgroupDrainTimeout`, `Reset` gates |
| Notification & log forwarder | `system/down-svcmgr/src/notify.rs` | `bind_notify_receiver` (148) | Binds `/run/down/notify.sock` at `0o666` via `SO_PASSCRED` |
| Control IPC & DAG conflicts | `system/down-svcmgr/src/ipc.rs`, `graph.rs` | `ControlServer::bind` (131–139), `NodeIssue::DuplicateManagedSocket` (`graph.rs:17,176`) | `/run/down/svcmgr.sock` (`0o600`), DAG duplicate-socket rejection |
| Runtime `AF_UNIX` & FFI primitives | `system/down-runtime/src/ipc.rs`, `notify.rs`, `ffi.rs` | `UnixSeqpacketListener` (48–95), `UnixDgramSocket` (380–425), `bind_unix_socket` (582–625), `ensure_socket_parent_dir` / `ensure_dir_chain` (628–676) | Non-unlinking bind (`EADDRINUSE`), pre-bind `fchmod`, `SO_PEERCRED`, `SO_PASSCRED` |
| Service binaries & configs | `system/down-logd/`, `down-healthd/`, `buildroot/down-external/` | `DownLogd::bind` (`daemon.rs:50`), `DownHealthd::bind_with_paths` (`daemon.rs:106`), `down-logd.service`, `logd.conf`, `healthd.conf` | Current daemon bind callers and production manifests |

---

## 4. Current Security Guarantees (Non-Negotiable Invariants)

Any non-root socket architecture **must preserve** all of the following existing invariants:
1. **Trusted `/run/down/` Integrity:** `/run/down` remains root-owned (`0o755`), free of untrusted writers, symlink-verified via `O_NOFOLLOW`, and serialized by `svcmgr.lock` (`LOCK_EX | LOCK_NB`).
2. **Kernel Cgroup Containment (`Stage 1`):** Every managed service enters `/sys/fs/cgroup/down/services/<id>` (`0o755 root:root`) and passes 4-part readback verification before `'G'`; termination uses `cgroup.kill` + `EPOLLPRI` (`populated 0`) + empty `cgroup.procs` + `rmdir == 0` (`TreeTerminatedVerified`).
3. **Strict `VerifiedConfined` Verification (`anti_escape == true`):** Requires `uid != 0`, no root group/supplementary group `0`, ELF-only `execveat(AT_EMPTY_PATH)` (`#!` forbidden), clean `fstat` SUID/SGID + `fgetxattr("security.capability")`, safe ancestor/cgroup permissions, `CONFIG_USER_NS=n` (verified or conservatively accounted), child/parent check of `NoNewPrivs == 1`, and all 5 `/proc/<pid>/status` cap masks (`CapEff=CapPrm=CapInh=CapAmb=CapBnd=0`).
4. **Two-Condition Socket & Metadata Reclamation Rule:** `MANAGED_SOCKET`s are automatically reclaimed and `.meta` removed **only** when BOTH `TreeTerminatedVerified` AND `VerifiedConfined` hold. Otherwise recovery and shutdown fail closed into `Quarantined`.
5. **Conservative Socket Proof Boundary:** Successful socket bind, absent socket (`ENOENT`), or socket close is **never** treated as proof that a service process tree has terminated.
6. **Zero Implicit Unlink or Destructor Deletion (`down-runtime`):** `bind()` fails atomically with `EADDRINUSE` on any existing dirent (`socket`, regular file, dir, symlink), and `Drop` closes only the FD.
7. **E1 Cgroup State Consistency:** `(cgroup, cgroup_rel_path, contained)` never transitions partially (`clear_cgroup_membership` / `has_no_cgroup_membership`); `CgroupDrainTimeout` failure retains all three fields + `.meta` + sockets; `Reset` checks preconditions cleanly before removal and gates `staged_manifest` application behind verified `Inactive`.
8. **Zero Third-Party Dependencies & Minimal Memory Footprint:** Pure Rust std + direct libc FFI (`O(1)` stack buffers, single-threaded `epoll`/`signalfd`/`timerfd`, no async runtime).

---

## 5. Identified Vulnerabilities and Risks in Current Code

Inspecting the codebase uncovered these **Verified Facts** directly relevant to socket security:

1. **Structural Deadlock for Non-Root `MANAGED_SOCKET`s (`High` operational & confinement impact):**
   Any `USER != root` unit declaring `MANAGED_SOCKET=/run/down/<name>.sock` fails `bind()` with `EACCES` under `/run/down` (`0o755 root:root`). This blocks migrating `down-logd` out of `CooperativeRoot` (`USER=root`) into `VerifiedConfined`.
2. **`DownLogd::bind` Missing Socket Mode Enforcement (`Medium`):**
   [`DownLogd::bind`](../../system/down-logd/src/daemon.rs#L50-L55) calls `UnixDgramSocket::bind(&config.socket_path, true)` rather than `bind_with_mode(..., 0o666)` (compare [`bind_notify_receiver`](../../system/down-svcmgr/src/notify.rs#L148)). Socket access defaults to `0o777 & ~umask` (typically `0o755`), preventing non-root services from writing logs via `DOWN_LOG_SOCKET=/run/down/log.sock` unless permissions are explicitly configured.
3. **`ensure_socket_parent_dir` Allows Symlinked Intermediate Directories (`Low/Medium`):**
   [`ensure_dir_chain`](../../system/down-runtime/src/ipc.rs#L652-L658) permits `depth > 0 && meta.file_type().is_symlink()` and performs path-based `symlink_metadata` + `DirBuilder::create` without `O_NOFOLLOW` parent `dirfd` pinning. Safe only when all ancestor dirs are root-only `0o755`, unsafe for untrusted/service-writable trees.
4. **Post-`bind` `set_permissions` Path Race When Widening `mode` (`Low` under root dir, `High` if non-root dir):**
   [`bind_unix_socket`](../../system/down-runtime/src/ipc.rs#L610-L621) calls `fchmod(fd, masked)` before `bind()`, then falls back to path-based `fs::symlink_metadata(path)` + `fs::set_permissions(path, ...)` if `umask` stripped bits (e.g., `0o666` -> `0o644`). In a directory writable by another UID, an attacker could race `path` between `bind()` and `set_permissions()`. Keeping `/run/down` `0o755 root:root` eliminates this attacker surface; for manager-created sockets, pinning `O_PATH` verification and using `run_dirfd`-anchored `fchownat(..., AT_SYMLINK_NOFOLLOW)` further hardens setup.
5. **Reclaim Check Coupled to Process `manifest.uid` & `probe -> unlinkat` Window (`Medium` design constraint):**
   [`reclaim_managed_sockets_checked`](../../system/down-svcmgr/src/state.rs#L973-L997) verifies `meta.uid() == expected_uid` where `process.rs` and `manager.rs` pass `manifest.uid` (`rec.effective_uid`). If `down-svcmgr` (`uid=0`) creates manager-owned sockets on behalf of `USER=nobody` (`uid=65534`), leaving reclaim coupled to `manifest.uid` would spuriously fail with `StaleSocketOwnershipUncertain` (`uid=0 != 65534`). Furthermore, dropping `O_PATH` probe before `unlinkat` is only race-free while `/run/down` itself denies writes to non-root services.
6. **`PreparedExecArgs` Cannot Format `LISTEN_PID` Pre-`fork()` (`Implementation Trap`):**
   [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663-L1697) constructs all `envp` strings *before* `fork()` because [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1006) forbids heap allocation after `fork()`. Any inherited-FD activation design specifying `LISTEN_PID` must reserve a fixed mutable pre-fork slot in `PreparedExecArgs` and populate `getpid()` ASCII digits async-signal-safely inside the child.

---

## 6. Comparison of Architecture Alternatives

### Candidate Descriptions
- **Option A — Per-Service Socket Directories (`/run/down/svc/<SERVICE_ID>/`):**
  Root `down-svcmgr` creates a service-owned subdirectory (`/run/down/svc/<id>/`, `0o750 <uid>:<gid>`). The service still binds its own sockets inside that subdirectory after `execveat()`.
- **Option B — Post-`execveat` `SCM_RIGHTS` FD Passing:**
  Manager creates and binds sockets (B1) or exposes a bind RPC (B2), keeps a bootstrap `AF_UNIX` channel across `execveat()`, and passes bound FDs via `sendmsg(SCM_RIGHTS)` after the service starts.
- **Option C — Manager-Controlled Socket Creation + Pre-Bound FD Inheritance (`LISTEN_FDS`):**
  Root `down-svcmgr` creates, binds, sets mode/group, and `listen()`s all manifest-declared `MANAGED_SOCKET`s directly in `0o755 root:root /run/down/`, maps them to FDs `3..3+K` across `execveat()` with async-signal-safe `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`, sanitizes all other FDs, closes parent copies immediately on `fork()`, and owns sole cleanup/reclaim authority.
- *(Evaluated Hybrid Note: Option A directory for ephemeral private sockets + Option C for `MANAGED_SOCKET`s introduces unnecessary directory surface for `MANAGED_SOCKET`s; no existing or planned Tier 0–2 DOWN daemon needs a writable `/run/down` subdirectory to host public IPC sockets.)*

### Quantitative & Qualitative Trade-Off Matrix

| Evaluation Criterion | Option A: Per-Service Directories | Option B: `SCM_RIGHTS` Passing | Option C: Manager Bind + Pre-Bound FD Inheritance (**Recommended**) |
| :--- | :--- | :--- | :--- |
| **Shared `USER=nobody` Cross-Service Isolation** | **POOR (Critical Flaw):** Any two services sharing `USER=nobody` (`65534`, e.g., `down-netd`, `down-tv-ui`) share identical DAC UID and can enter/delete/squat inside each other's `nobody`-owned directories unless unique per-service UIDs are enforced in `/etc/passwd`. | **STRONG:** `/run/down/` stays `0o755 root:root`. | **STRONG:** `/run/down/` stays `0o755 root:root`; services hold zero directory write access regardless of UID sharing. |
| **Tampering With Own Socket / Symlinks / Inode DoS** | **WEAK:** Compromised service with dir write access can unlink/rebind its socket, `chmod 0666` to bypass ACLs, drop symlinks/FIFOs, or exhaust `tmpfs` inodes in `/run`. | **STRONG** (B1); **WEAK** (B2 dynamic RPC breaks static manifest/DAG model). | **STRONG:** Service cannot unlink, replace, rename, or `chmod` `/run/down/<sock>` inode (`root`-owned inside `0o755 root:root`). |
| **TOCTOU Races on Bind & Reclaim** | **PRESENT:** Post-exec async bind race (`check_absent` -> child `bind`); root `openat(O_PATH)` -> `fstat` -> `unlinkat` cleanup still races directory-writer swaps. | **MINIMAL** (for B1, manager binds atomically in root dir). | **ELIMINATED (DAC-isolated):** Root `down-svcmgr` alone holds write access to `/run/down/` and owns both `bind` and `unlinkat`. |
| **Compatibility With Canonical `/run/down/<name>.sock`** | **BREAKING:** Moves paths to `/run/down/svc/<id>/<name>.sock` or reintroduces symlinks. | **PRESERVED:** Flat `/run/down/<name>.sock` intact. | **100% PRESERVED:** `/run/down/log.sock`, `/run/down/healthd.sock`, etc. remain flat & unchanged. |
| **Startup Connection Latency & `ECONNREFUSED` Window** | **SLOWER / RACE-PRONE:** Clients may race `bind()` / `listen()` if connecting before service finishes init. | **SLOWEST:** Adds extra IPC round-trip + `recvmsg` ancillary control parsing after `execveat()`. | **FASTEST (Zero Race):** Socket bound and `listen()` active before child `execveat()`, queued atomically in kernel backlog. |
| **Implementation Complexity & Dependencies** | Moderate (subdir creation/GC, unique UID requirements, manifest path changes). | High (needs new `CMSG_SPACE`/`SCM_RIGHTS` ABI in `down-runtime::ffi`, bootstrap channel lifecycle, framing, error recovery). | **LOWEST:** ~200 lines reusing `down-svcmgr` `child_exec_trampoline` FD table + tiny `down_runtime::activation` parser (`zero` deps). |
| **Integration With E1 Quarantine & `.meta` Reset** | Requires per-service dir cleanup in `Reset` + `reclaim_managed_sockets`. | Requires tracking bootstrap FD + manager-bound sockets. | **CLEANEST FIT:** Single owner (`down-svcmgr`) enforces `bind=manager` + cgroup containment symmetrically. |

**Recommendation Justification:** Option C uniquely achieves **strict least privilege** (non-root services never write `/run/down/`), **full multi-service isolation even when `USER=nobody` is reused**, **zero directory TOCTOU**, **path compatibility**, and **minimal Rust code footprint**.

---

## 7. Recommended Architecture (Option C Design Specification)

### 7.1 Roles & Ownership Contract
- **Socket Creator & Unlinker:** Exclusively `down-svcmgr` (via root-owned `run_dirfd` on `/run/down/`) for all `bind=manager` sockets (`bind=self` remains permitted **strictly** for legacy/explicit `USER=root` cooperative services).
- **Socket Inode Owner (`uid:gid`):** `0 : resolved_socket_gid` (`root:<socket_gid>`, defaulting to `0:0`). Because `uid == 0` owns the socket dirent inside `0o755 root:root /run/down/`, even a compromised non-root service holding the accepted/bound FD **cannot** `chmod`, `chown`, `unlink`, or replace `/run/down/<name>.sock`.
- **Parent Directory Permissions:** `/run/down/` **must remain `0o755`, owned by `0:0`**, and verified through every ancestor component without following symlinks (`open_dir_nofollow` / `fstat`).
- **Socket Access Control Modes:**
  - Default fail-closed socket mode: **`0o600`** (`root:root` unless `group=` specifies client access group with `mode=0o660`, or explicit `mode=0o666` for public datagram sinks like `log.sock`).
  - Clients connecting via `connect()` or `sendto()` authenticate via existing kernel mechanisms (`SO_PEERCRED` on `SOCK_SEQPACKET`/`SOCK_STREAM`; `SO_PASSCRED` + `SCM_CREDENTIALS` on `SOCK_DGRAM`), never via path trust or payload claims.

### 7.2 Manifest Specification Extension (Backward-Compatible)
Extend [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233) cleanly within existing `KEY=VALUE` (`MAX_VALUE_LEN = 512`) bounds:

- **Grammar per comma-separated `MANAGED_SOCKET` item:**
  `<path>[;key=value;...]`
  where `<path>` remains strictly `/run/down/<filename>` (not in `RESERVED_RUN_DOWN_NAMES`), and optional parameters are:
  - `type=dgram | seqpacket | stream` (required whenever `bind=manager` or `USER != root`; validated exhaustively).
  - `bind=manager | self` (`default`: `self` only when `USER == root` and no `bind=manager`/`type=` params are given, preserving `down-logd.service` compatibility; **mandatory rejection at manifest parse/reload** if `USER != root` and `bind=self` or `bind=manager` lacks `type=`).
  - `mode=<octal>` (`0o600`, `0o660`, `0o666`, `0o640`, `0o644` — restricted strictly to safe non-executable socket bitmasks `0o777 & !0o111`, **must not include `S_ISUID|S_ISGID|S_ISVTX` or exec bits**; defaults to **`0o600`** fail-closed).
  - `group=<group_name|gid>` (resolved via `/etc/group` in parent at manifest load alongside `GROUP`; defaults to `root` (`0`); rejected if `mode=0o660` attempts `group=root` cleanly or allows explicit admin intent, logged explicitly).
  - `backlog=<1..=128>` (valid strictly for `seqpacket`/`stream`; defaults to `16`; rejected if supplied on `dgram`).
- **Conflict Prevention (`DuplicateManagedSocket`):** Conflict detection in `graph.rs` and [`conflicting_active_socket_owner`](../../system/down-svcmgr/src/manager.rs#L982) strips parameters and compares canonical `/run/down/<filename>` keys cleanly across `Active`, `Restarting`, `Stopping`, `Quarantined`, recovery `.meta`, and staged manifests.
- **Example Non-Root Manifests:**
  ```ini
  # Non-root VerifiedConfined down-logd
  MANAGED_SOCKET=/run/down/log.sock;type=dgram;bind=manager;mode=0o666

  # Non-root VerifiedConfined down-healthd (admin-only control socket)
  MANAGED_SOCKET=/run/down/healthd.sock;type=seqpacket;bind=manager;mode=0o600;backlog=16

  # Non-root VerifiedConfined future compositor shared strictly with video group
  MANAGED_SOCKET=/run/down/display.sock;type=seqpacket;bind=manager;mode=0o660;group=video;backlog=16
  ```

### 7.3 Symlink-Resistant Manager Bind & Permission Enforcement
Inside `down-svcmgr` (`RuntimeStore` + `sys.rs`), never call [`ensure_socket_parent_dir`](../../system/down-runtime/src/ipc.rs#L628):
1. Verify `/run` and `/run/down` component-by-component at startup via `open_dir_nofollow` (root-owned `0o022` clean), holding persistent `run_dirfd`. Re-verify `fstat(run_dirfd)` (`uid == 0`, `(mode & 0o022) == 0`, directory type) if needed.
2. Check socket path absent via `path_exists_nofollow(run_dirfd, filename)` (`ENOENT` required; `ELOOP` or existing dirent -> `Quarantined(UnownedManagedSocket)`).
3. Create unbound socket FD: `socket(AF_UNIX, sock_type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)`.
4. Pre-bind mode hardening: call `fchmod(sock_fd, mode & 0o666)` **before** `bind(2)`. Wait: note that if daemon `umask` masks group/world bits (e.g. `0o666 & ~0022 -> 0o644`), the socket inode is created atomically *more restrictive* than requested, never *more permissive* than requested (`0o600` is created exact on the first syscall!).
5. Call `bind(sock_fd, "/run/down/<filename>")`. Because `/run` and `/run/down` are root-only `0o755` non-symlinks, kernel `bind(2)` fails atomically with `EADDRINUSE` if any entry appeared.
6. Verify created dirent via `openat_checked(run_dirfd, filename, O_PATH | O_NOFOLLOW | O_CLOEXEC, 0)` + `fstat`: assert `S_IFSOCK` and `uid == 0`.
7. If `socket_gid != 0`, apply **`fchownat(run_dirfd, filename, 0, socket_gid, AT_SYMLINK_NOFOLLOW)`** (`uid=0`, target `gid`, no symlink following). If `(meta.mode() & 0o777) != mode` (only possible when widening `0o644 -> 0o666` or `0o640 -> 0o660` after `umask`), re-verify `run_dirfd` + `O_PATH | O_NOFOLLOW` + `fstat` and set mode cleanly (`fchmodat` when supported on Linux 6.18.7/glibc 2.44 or path-checked permission inside `0o755 root:root` `run_dirfd`).
8. If `type` is `seqpacket` or `stream`, call `listen(sock_fd, backlog)` cleanly in the manager *before* `fork()`. Note: do **not** drop `SO_PASSCRED` into manager responsibility permanently — let the receiving daemon (`down-logd`) call `setsockopt(SOL_SOCKET, SO_PASSCRED, 1)` on the adopted FD before polling `epoll`, guaranteeing the service owns and verifies `SO_PASSCRED` activation itself (manager may also optionally enable `SO_PASSCRED` for `dgram` pre-fork so zero early datagrams arrive uncredentialed!).
   **Critical Note on Early Datagrams:** Enabling `setsockopt(sock_fd, SOL_SOCKET, SO_PASSCRED, 1)` in `down-svcmgr` **for `SOCK_DGRAM` sockets right before `bind()`** guarantees that even datagrams queued by clients between `bind()`/`fork()` and `down-logd`'s first `recvmsg()` include kernel `SCM_CREDENTIALS`!

### 7.4 Descriptor Passing, FD Layout & `envp` Safety
To reuse [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1006) safely with **zero heap allocation after `fork()`**:

- **Fixed FD Table After Pre-`execveat()` Relocation (for `K` manager-bound sockets, `0 <= K <= 16`):**
  - `FD 0`: `/dev/null` (`CLOEXEC` cleared)
  - `FD 1`: `stdout_wr` (`CLOEXEC` cleared)
  - `FD 2`: `stderr_wr` (`CLOEXEC` cleared)
  - `FD 3 .. 3 + K`: Bound managed sockets `0 .. K - 1` in manifest declaration order (`FD_CLOEXEC` **cleared** so they survive `execveat()`).
  - `FD 3 + K`: `exec_wr` (**`FD_CLOEXEC` set**)
  - `FD 3 + K + 1`: `gate_rd` (**`FD_CLOEXEC` set**)
  - `FD 3 + K + 2`: `ack_wr` (**`FD_CLOEXEC` set**)
  - `FD 3 + K + 3`: `exec_fd` (**`FD_CLOEXEC` set**, present when `use_execveat == true`)
- **Pre-`dup2` High Relocation:** Relocate ALL FDs (`0..=2`, `K` sockets, plus `3..4` control FDs) via `fcntl(fd, F_DUPFD_CLOEXEC, min_high)` where `min_high = max(32, 3 + K + 8)` so `dup2()` to `0 .. 3+K+3` **never** clobbers an uncopied source descriptor. Check every `fcntl`/`dup2`/`F_SETFD` return value (`< 0` reports errno via `exec_wr`).
- **Pre-`setuid` Sanitization Gate:** Call `sanitize_fds_from(min_sanitize, cred_cfg.sanitize_mode)` where `min_sanitize = 3 + K + (if use_execveat { 4 } else { 3 })` **while child still holds `dumpable == 1`**. This closes every unrelated FD (`run_dirfd`, `state_dirfd`, `epoll`, `signalfd`, `timerfd`, other services' sockets, `cgroup.events`) or fails launch via `exec_wr` if sanitization cannot complete.
- **Exec Cleanup:** On `execveat(exec_fd, "", ..., AT_EMPTY_PATH)`, the kernel atomically closes `exec_wr`, `gate_rd`, `ack_wr`, and `exec_fd` (`FD_CLOEXEC`), leaving the service with **strictly** `{0, 1, 2}` plus `{3 .. 3+K}`.
- **Parent Cleanup Rule:** Immediately after `fork()` returns (`Ok(Some(child_pid))` or `Err`), `down-svcmgr` **drops its parent-side `Vec<OwnedFd>` of managed socket FDs** (`FD_CLOEXEC` ensures no cross-unit leaks across sibling `fork()`s even before drop, and closing parent copies immediately ensures the service process tree is the sole live FD holder).
- **Async-Signal-Safe `LISTEN_PID` Formatting:**
  Inside [`PreparedExecArgs::build`](../../system/down-svcmgr/src/process.rs#L1663) (only when `K > 0`):
  - Pre-allocate a mutable fixed `[u8; 32]` buffer inside `PreparedExecArgs` initialized to `b"LISTEN_PID=0\0..."` and point `envp_ptrs` at it.
  - Emit `LISTEN_FDS=<K>` and `LISTEN_FDNAMES=<path1>:<path2>...` cleanly pre-fork.
  - Inside `child_exec_trampoline` (after `getppid()` check, before `'R'` / `execveat`), call `getpid()` and write decimal digits + `NUL` directly into that pre-allocated `[u8; 32]` buffer in place — **zero heap allocation after `fork()`**.

### 7.5 Service-Side Adoption API (`down_runtime::activation`, Future E2)
Add a lightweight, zero-dependency module in `system/down-runtime/` for daemons (`down-logd`, `down-healthd`, future services):
1. Read `LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES` via `std::env::var_os`.
2. **If `LISTEN_FDS` is absent:** return `Ok(None)` cleanly so standalone daemon invocations (`down-logd --config ...`, integration tests) fall back to their own `bind()` unchanged.
3. **Strict Validation when present:**
   - Parse `LISTEN_PID` strictly as `u32`/`i32` and require `listen_pid == std::process::id()`! (Prevents any child subprocess spawned by the service from falsely adopting `LISTEN_FDS` even if env wasn't scrubbed.)
   - Parse `LISTEN_FDS` (`1..=16`), verify `LISTEN_FDNAMES` entry count matches `LISTEN_FDS` and includes the configured `socket_path`, and validate `fstat(fd)` (`S_IFSOCK`), `getsockopt(SOL_SOCKET, SO_TYPE)` (`SOCK_DGRAM` vs `SOCK_SEQPACKET` vs `SOCK_STREAM`), and `getsockopt(SOL_SOCKET, SO_ACCEPTCONN)` (`== 1` for listener, `== 0` for `dgram`).
   - Immediately call `fcntl(fd, F_SETFD, FD_CLOEXEC)` on every adopted FD so the service itself never leaks them across child `exec()`s!
   - Enable `SO_PASSCRED` (`1`) on adopted `SOCK_DGRAM` sockets requiring `SCM_CREDENTIALS` (`down-logd`) and `O_NONBLOCK` (`set_nonblocking(true)`) on all adopted sockets.
   - Adopt via explicit ownership handle (`UnixDgramSocket::from_adopted_fd` / `UnixSeqpacketListener::from_adopted_fd`). Close any unused extra inherited activation FDs if a service requested a strict subset (or fail closed if count mismatches).
   - **Rust Edition 2024 Safety Note:** In Rust 2024, `std::env::remove_var` is `unsafe` because environment mutation races with concurrent threads. Core DOWN daemons are single-threaded (`Threads: 1`), so `LISTEN_PID` checking provides safe multi-process defense even *without* unsafe `remove_var`, while `down_runtime` may document calling activation before spawning any threads (or optionally using a tiny documented single-threaded `unsetenv` wrapper if policy allows).

### 7.6 Persistable Metadata & Reclamation Updates (`StateMetaRecord`)
Extend `StateMetaRecord` (`state.rs`) for E2 with strictly audited fields:
- `SOCKET_BIND_MODE=manager | self | none` (or `SOCKET_OWNER_UID=<uid>`, checked in `audit_security_recovery()`).
- **Security Audit Contract:**
  - `CONFINEMENT_CLASS=verified_confined` + `MANAGED_SOCKET` non-empty -> **must** have `SOCKET_BIND_MODE=manager` (`SOCKET_OWNER_UID=0`). Any `.meta` claiming `VerifiedConfined` with non-empty `MANAGED_SOCKET` and `bind=self` (or missing mode) triggers `SecurityMetaAudit::CorruptContradiction` -> `Quarantined(CorruptSecurityMetadata)`.
- **`reclaim_managed_sockets_checked` Verification:**
  - For `SOCKET_BIND_MODE=manager`, pass `Some(0)` (`uid=0`) as `expected_uid` alongside `S_IFSOCK` and `O_PATH | O_NOFOLLOW` under `run_dirfd` — proving `/run/down/<filename>` is a root-owned Unix socket rather than a symlink, file, or tampered object.
  - Strictly preserves the M3.3.3D/E1 gate: reclamation runs **only** after `TreeTerminatedVerified` AND `VerifiedConfined` both hold (or explicit pre-`execveat()`/zero-child failure where child never opened sockets).

---

## 8. Detailed Lifecycle, Crash & Recovery Design

### 8.1 Normal Non-Root Service Startup & Clean Shutdown Sequence

```mermaid
sequenceDiagram
    autonumber
    participant M as "down-svcmgr (uid=0)"
    participant FS as "/run/down (0755 root:root) & state/*.meta"
    participant C as "Child (drop uid -> nobody, NNP=1, caps=0)"

    M->>FS: Verify MANIFEST valid, conflicting_active_socket_owner == None
    M->>FS: Verify MANAGED_SOCKET absent (O_PATH | O_NOFOLLOW == ENOENT) & .meta == Absent
    M->>M: prepare_fresh_service_cgroup(id) [down/services/id]
    M->>FS: write_meta_atomic(PHASE=launching, MANAGED_SOCKET, SOCKET_BIND_MODE=manager, SOCKET_OWNER_UID=0)
    M->>FS: socket() + fchmod(mode) + bind("/run/down/name.sock") + fstat(S_IFSOCK) + fchownat(0:gid) + listen()
    Note over M,FS: If bind/chmod/listen fails: close bound FDs, unlink only self-created pre-fork sockets via run_dirfd, rmdir empty cgroup, remove .meta, mark Failed
    M->>M: fork() with K bound FDs + pipes; parent IMMEDIATELY drops its copy of socket FDs
    C->>C: dup2 stdio -> 0..2, K sockets -> 3..3+K (clear FD_CLOEXEC), control FDs -> 3+K.. (CLOEXEC)
    C->>C: sanitize_fds_from(min_sanitize) pre-UID drop; setgroups/setgid/setuid; cap=0; NNP=1
    C->>C: Write child getpid() into pre-allocated LISTEN_PID env slot; write 'R' to ack_wr
    M->>C: Verify 4-part cgroup placement + /proc/pid/status (NoNewPrivs=1, all 5 Cap=0)
    M->>FS: write_meta_atomic(PHASE=forked, CONFINEMENT_CLASS=VerifiedConfined)
    M->>C: Send 'G' on gate_pipe
    C->>C: execveat(exec_fd, "", argv, envp, AT_EMPTY_PATH) [closes control FDs & exec_fd atomically]
    C->>C: Runtime activation: verify LISTEN_PID==getpid(), FDs 3..3+K (S_IFSOCK, SO_TYPE), set FD_CLOEXEC, enable SO_PASSCRED if DGRAM
    C->>M: Send READY=1 via /run/down/notify.sock (SCM_CREDENTIALS pid==unit.pid)
    Note over M,C: On STOP / exit: cgroup.kill + EPOLLPRI populated=0 + cgroup.procs empty + rmdir==0 (TreeTerminatedVerified)
    M->>FS: Reclaim MANAGED_SOCKET via run_dirfd (O_PATH|O_NOFOLLOW, S_IFSOCK, uid==0), remove .meta
    M->>M: clear_cgroup_membership() strictly AFTER finalize_post_exec_tree_terminated
```

### 8.2 Crash Windows & Stale Socket Recovery Rules

| Failure Point | On-Disk State Observed | Recovery / Cleanup Behavior | Why Safe |
| :--- | :--- | :--- | :--- |
| **F1: `bind()` #2 fails pre-fork (e.g., `EADDRINUSE`)** | `.meta` = `launching`, socket #1 exists (never passed to any child), socket #2 pre-existed, empty cgroup, `fork()` never ran. | Unlink **only** sockets opened in this failed pre-fork batch (`Vec` of sockets bound in step 3, checked `O_PATH \| O_NOFOLLOW` + `S_IFSOCK` + `uid == 0`), leave socket #2 untouched, remove empty cgroup + `launching` `.meta`, fail pre-exec cleanly (or quarantine if unowned socket exists). | Never touches pre-existing foreign socket #2; zero external processes ever held socket #1 FDs. |
| **F2: Manager crashes (`SIGKILL`) after `PHASE=launching` & `bind()`, before `fork()`** | `.meta` = `PHASE=launching`, `SOCKET_BIND_MODE=manager`, empty `cgroup` (`populated=0`), socket exists on disk. | Conservative Phase 1/E2 rule: `evaluate_startup_recovery_with_cgroup` (`MetaPhase::Launching`) sees `combined_occupied.is_some()` and transitions to **`Quarantined(UnownedManagedSocket)`** preserving `.meta` and socket until operator `Reset`. Because the manager cannot distinguish a pre-fork crash from an externally planted socket without inode-generation tracking, failing closed prevents accidental unlinks of live sockets. | Fail-closed; operator confirms socket dead & runs `Reset`. |
| **F3: Child dies pre-`'R'` or pre-`'G'` (`abort_pre_gate_child` / `PendingPreGateAbort`)** | Child already `fork()`ed (could theoretically touch inherited FD before trampoline exits), `PHASE=launching` `.meta` retained. | `abort_pre_gate_child` sends `cgroup.kill` + `SIGKILL`, waits for confirm reap AND empty cgroup (`PendingPreGateAbort`), **never** unlinks sockets or removes `.meta` until reap + empty cgroup are verified (`classify_reaped_exit_with_cgroup`), and retains `(cgroup, cgroup_rel_path, contained)` until drain completes! *(Note: even when pre-`'G'` abort drains cleanly, retaining fail-closed `Quarantined` if `bind=manager` socket unexpectedly had readers vs unlinking verified `S_IFSOCK uid==0` strictly after empty-cgroup proof — **strict rule: unlink only after child reap + empty cgroup verified AND only if pre-exec errno/pre-gate confirmed child never reached `execveat`**; if ambiguous -> `Quarantined(AmbiguousPostGateExec)`!)* | Matches existing M3.3.3D `PendingPreGateAbort` invariant identically. |
| **F4: Child exits / crashes after `'G'` (`VerifiedConfined`) & cgroup drains cleanly** | `TreeTerminatedVerified` passes (4 gates + `rmdir == 0`). Zero surviving descendants can hold FDs `3..3+K`. | `finalize_post_exec_tree_terminated` calls `reclaim_managed_sockets_checked(..., Some(0))`, unlinks `.meta`, clears `clear_cgroup_membership()`, updates `Quarantined` vs `Stopped`/`Restarting`, and allows `apply_staged_manifest_if_eligible` if eligible. | Kernel proves every descendant holding FD `3..3+K` has terminated before unlink. |
| **F5: Cgroup fails to drain (`D`-state / `CgroupDrainTimeout`)** | Processes remain in `cgroup.procs`; sockets still held in kernel FD tables. | Retains `(cgroup, cgroup_rel_path, contained)`, `.meta`, and `/run/down/<sock>` under `Quarantined(CgroupNotEmpty)`. Blocks staged manifest swap until operator `Reset` verifies drain & removal (M3.3.3E1 invariant). | Socket path cannot be reused while D-state child holds FD `3..3+K`. |
| **F6: Manager crashes mid-run; restarted manager recovers `VerifiedConfined` `.meta`** | `PHASE=forked` or `running`, `CONTAINED=1`, `CONFINEMENT_CLASS=verified_confined`, `SOCKET_BIND_MODE=manager`, `SOCKET_OWNER_UID=0`. | Recovery audits all security fields (no UID inference), `cgroup.kill` + async `EPOLLPRI` drain + `rmdir == 0` -> `finish_cgroup_recovery` validates `reclaim_managed_sockets_checked(..., Some(0))`, clears `.meta` + `clear_cgroup_membership()`, transitions `Queued`/`Inactive`, applies eligible staged manifest. | Zero orphaned FDs survive cgroup `rmdir`; restarted service gets fresh sockets cleanly. |
| **F7: Stale socket on startup with `MetaStatus::Absent` (Case H)** | `/run/down/<sock>` exists without `.meta`. | `start_pre_gate_launch` / `evaluate_startup_recovery_with_cgroup` sees `check_managed_sockets_absent != None` -> **refuses launch**, transitions to `Quarantined(UnownedManagedSocket)`, never unlinks. | Prevents blindly removing a socket belonging to a standalone process or untracked instance. |

---

## 9. Threat Model (All 13 Categories)

### Threat 1: Malicious or Compromised Non-Root Service
- **1. Attack scenario:** A `VerifiedConfined` (`uid=65534`) service is exploited (RCE/memory corruption) and attempts to hijack `/run/down/svcmgr.sock`, delete `/run/down/log.sock`, widen its own `0o600` socket to `0o666`, or plant rogue sockets in `/run/down/`.
- **2. Existing protection:** `/run/down` is `0o755 root:root`; `VerifiedConfined` drops all caps (`Cap*=0`, `NoNewPrivs=1`).
- **3. Remaining weakness:** None inside Option C (`down-svcmgr` owns directory & socket inodes `uid=0`), whereas Option A (`<svc_uid>`-owned dir) would let the attacker overwrite/delete sockets and `chmod` them, and `DownLogd` today runs as `USER=root`.
- **4. Proposed mitigation:** Use Option C (`0o755 root:root /run/down/`, socket dirents `0:socket_gid`), migrating `down-logd` cleanly to `USER=nobody`, `VerifiedConfined`.
- **5. How to test:** Integration & QEMU tests launching compromised helper running as `nobody` verifying `EACCES`/`EPERM` on `unlink("/run/down/svc.sock")`, `chmod("/run/down/svc.sock", 0o777)`, and `bind("/run/down/evil.sock")`.

### Threat 2: Cross-Service Socket Access & Spoofing
- **1. Attack scenario:** Service B (also running as `USER=nobody`, UID `65534`, or a different user) connects to Service A's admin/private socket, sends fake requests, or replaces/binds Service A's socket name before Service A starts.
- **2. Existing protection:** Static `DuplicateManagedSocket` rejection across manifests; `CONFLICTING_ACTIVE_SOCKET_OWNER`; `SO_PEERCRED` on `SOCK_SEQPACKET`.
- **3. Remaining weakness:** Under Option A with shared `USER=nobody`, DAC allows Service B full write/delete/ptrace-free interference inside Service A's `nobody`-owned directory! Under current flat paths, unprivileged services can't host sockets at all.
- **4. Proposed mitigation:** Under Option C, Service B cannot touch `/run/down/a.sock` dirent (`root` owned). Default socket mode is `0o600` (`root` only), with `0o660 group=<client_grp>` restricting clients by GID + service-level `SO_PEERCRED` UID/PID/GID policy checks (recommending distinct UIDs when DAC UID discrimination on `connect()`/`SO_PEERCRED` is required!). *(Note: if two services share `USER=nobody`, `0o600 nobody` would still let B connect to A unless `uid=0` owns `/run/down/a.sock` at `0o600` or `0o660 root:<specific_group>`, where only members of `<specific_group>` can `connect()`!)*
- **5. How to test:** Security test spawning two non-root services with identical `USER=nobody` (different `GROUP`), checking Service B gets `EACCES` connecting to `0o660 root:team_a` socket and cannot unlink/rebind Service A's path.

### Threat 3: Socket Path Substitution
- **1. Attack scenario:** A manifest attempts `MANAGED_SOCKET=/run/down/../etc/shadow` or `/run/down/sub/sock` or overwrites `svcmgr.sock`, `notify.sock`, `svcmgr.lock`, `state`, or an arbitrary service path.
- **2. Existing protection:** `validate_managed_socket` forbids `'/'`, `.`, `..`, disallowed chars, and `RESERVED_RUN_DOWN_NAMES`. `bind()` fails atomically with `EADDRINUSE` on any existing dirent.
- **3. Remaining weakness:** Future addition of `;params` to `MANAGED_SOCKET` could bypass reserved checks or allow path confusion if parser strips parameters incorrectly. Also `"log.sock"` must stay protected once declared by `down-logd`.
- **4. Proposed mitigation:** Parse path strictly BEFORE `;`, run exact `validate_managed_socket(path)` unchanged, normalize duplicate detection strictly on path component, reject unknown parameters or duplicate keys fail-closed (`DownError::Config`).
- **5. How to test:** Unit tests feeding `MANAGED_SOCKET=/run/down/svcmgr.sock;type=seqpacket`, path traversal, empty filename, duplicate `;mode=`, unknown param `;foo=bar`, ensuring manifest rejection.

### Threat 4: Symlink Attacks
- **1. Attack scenario:** Pre-existing symlink at `/run/down/svc.sock -> /etc/passwd` (or `/run/down -> /tmp/attacker`), attempting to trick manager `bind()`, `chmod()`, `chown()`, or `unlink()` into acting on an unintended target.
- **2. Existing protection:** `RuntimeStore` opens `/run/down` with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`; `check_managed_sockets_absent` uses `O_PATH | O_NOFOLLOW`; `reclaim_managed_sockets_checked` checks `O_PATH | O_NOFOLLOW` + `fstat` `is_socket()`.
- **3. Remaining weakness:** Today `down-runtime::ensure_dir_chain` permits intermediate symlinks (`depth > 0`), and `bind_unix_socket` uses path-based `fs::symlink_metadata` + `fs::set_permissions`. Also `bind(2)` itself resolves a filesystem string path without `bindat(dirfd)`.
- **4. Proposed mitigation:** Manager bind **must NOT use `ensure_socket_parent_dir`**. Verify every ancestor of `/run/down` (`/run`, `/run/down`) at `RuntimeStore::open_and_lock` with `O_NOFOLLOW | O_DIRECTORY` + `uid == 0` + `(mode & 0o022) == 0`; require `path_exists_nofollow(run_dirfd, name) == Ok(false)` (rejecting symlinks `ELOOP` as `Quarantined`); verify created dirent via `openat(run_dirfd, name, O_PATH | O_NOFOLLOW)` + `fstat(S_IFSOCK)`; use `fchownat(run_dirfd, name, ..., AT_SYMLINK_NOFOLLOW)`.
- **5. How to test:** Unit & integration tests planting symlinks at `/run/down/svc.sock` and parent component, proving fail-closed `UnownedManagedSocket` / error without touching symlink targets.

### Threat 5: TOCTOU Races (Bind, Mode, Ownership, Reclaim)
- **1. Attack scenario:** Attacker replaces `/run/down/svc.sock` between `path_exists_nofollow` and `bind()`, between `bind()` and `fchownat()`, or between `openat(O_PATH)`/`fstat` and `unlinkat()`.
- **2. Existing protection:** `bind(2)` fails atomically with `EADDRINUSE`; `/run/down` is `0o755 root:root`, blocking unprivileged writers.
- **3. Remaining weakness:** Post-bind `set_permissions` when `umask` widens `0o644 -> 0o666` has a path window; reclaim drops `O_PATH` probe before `unlinkat`.
- **4. Proposed mitigation:** Keep `/run/down` strictly non-writable to non-root (`0o755 root:root`) and single-threaded manager-serialized (`svcmgr.lock` `LOCK_EX`); set `fchmod(sock_fd, mode & 0o666)` **pre-`bind`** so restrictive `0o600` applies at inode creation; verify `openat(run_dirfd, name, O_PATH|O_NOFOLLOW)` before `fchownat(..., AT_SYMLINK_NOFOLLOW)`.
- **5. How to test:** Unit tests simulating pre-existing files/sockets racing `bind()` (`EADDRINUSE` fails cleanly cleanly without unlink) and verifying `0o600`/`0o660`/`0o666` exact inode ownership & permissions.

### Threat 6: Unauthorized Socket Deletion
- **1. Attack scenario:** Compromised service A unlinks Service B's socket (or its own socket to provoke bogus recovery/quarantine bypass), or `down-svcmgr` unlinks a socket while an escaped process or foreign service still owns it.
- **2. Existing protection:** Non-root services cannot unlink inside `0o755 root:root /run/down`; manager only unlinks in `reclaim_managed_sockets_checked` under `TreeTerminatedVerified && VerifiedConfined` + `S_IFSOCK` + `uid == expected_uid`.
- **3. Remaining weakness:** Calling `reclaim_managed_sockets(&unit.manifest)` using `manifest.uid` rejects manager-created (`uid=0`) sockets; conversely blind `unlinkat` without checking `.meta`'s `SOCKET_OWNER_UID` would violate safety.
- **4. Proposed mitigation:** Record `SOCKET_BIND_MODE=manager` (`SOCKET_OWNER_UID=0`) in `.meta`, check `meta.uid() == 0` on manager-created reclaim, preserve strict `TreeTerminatedVerified && VerifiedConfined` gate.
- **5. How to test:** Unit & integration tests showing regular file/foreign-UID socket in `/run/down/svc.sock` blocks reclaim (`StaleSocketOwnershipUncertain`) and transitions to `Quarantined` untouched; `nobody` service fails `unlink()` (`EACCES`).

### Threat 7: Stale Sockets After Crashes
- **1. Attack scenario:** Service crashes, cgroup fails to drain (`CgroupNotEmpty`), manager crashes mid-startup, or external stale socket sits in `/run/down/`.
- **2. Existing protection:** Case H quarantines socket without `.meta`; Case A–AD recover cgroups; E1 prevents stale cgroup state across `CgroupDrainTimeout` & `Reset`.
- **3. Remaining weakness:** Under `bind=manager`, if manager crashes *between* `bind()` and `write_meta(PHASE=launching)`, Case H treats the orphaned socket as `UnownedManagedSocket`. And `Reset` must handle sockets cleanly after cleanup.
- **4. Proposed mitigation:** Commit `PHASE=launching` `.meta` *before* creating & binding sockets; keep fail-closed `Quarantined(UnownedManagedSocket)` on `launching` / Case H crashes when socket exists; on `VerifiedConfined` `PHASE=forked`/`running` crash recovery, run full 5-gate cgroup kill + drain before `reclaim_managed_sockets_checked(..., Some(0))`.
- **5. How to test:** Crash-recovery integration tests covering Case A/B (`PHASE=launching` + manager-bound socket present), Case I/J (`VerifiedConfined` + manager-bound socket auto-reclaim after `cgroup.kill`), and Case H (no `.meta`, stale socket preserved).

### Threat 8: PID Reuse and Stale Process Metadata
- **1. Attack scenario:** Original service PID exits and Linux recycles that PID to an unrelated process; stale `LISTEN_PID` or stale `.meta` (`PID`/`STARTTIME`) could cause mis-signaling or wrong service adopting FDs.
- **2. Existing protection:** `(PID, STARTTIME)` verification (`read_proc_starttime`) never signals a recycled PID (Case G); `cgroup.kill` targets kernel cgroup ID rather than PID; `DOWN` `service-supervision.md` / E1 invariants block auto-reclaim unless `VerifiedConfined && TreeTerminatedVerified`.
- **3. Remaining weakness:** If a service spawned a child while preserving env (`LISTEN_PID`) and PID wrapped (highly unlikely immediately, but classic PID-namespace/long-uptime edge), or if `LISTEN_PID` was copied across `fork()`.
- **4. Proposed mitigation:** Populate `LISTEN_PID` atomically with `getpid()` in child trampoline right before `execveat`; in `down_runtime::activation`, validate `LISTEN_PID == current_pid`, immediately set `FD_CLOEXEC` on all adopted FDs `3..3+K` so child processes never inherit the socket FDs even if env remains; keep all `.meta` PID+starttime + cgroup verification rules untouched.
- **5. How to test:** Integration tests proving: (a) Case G recycled PID continues never signaling unrelated PID and retains manager socket fail-closed; (b) child process forked *by* a running service cannot adopt `LISTEN_FDS` (`LISTEN_PID != getpid()` and `FD_CLOEXEC` set).

### Threat 9: Descriptor Leakage Across `execveat` / Restart
- **1. Attack scenario:** Privileged manager FDs (`run_dirfd`, `state_dirfd`, `svcmgr.sock`, `epoll` fd, sibling services' bound sockets `S_B`, or `exec_fd`) leak into service A, or service A's FDs `3..3+K` survive into unrelated subprocesses or across restart cycles.
- **2. Existing protection:** [`child_exec_trampoline`](../../system/down-svcmgr/src/sys.rs#L1053-L1093) opens pipes/FDs with `CLOEXEC`, relocates `0..=6` above 20, sets `FD_CLOEXEC` on `3..=6`, and executes strict `sanitize_fds_from(min_sanitize)` (`SYS_CLOSE_RANGE` + `/proc/self/fd` fallback, failing launch on error).
- **3. Remaining weakness:** Expanding `0..=6` to `0 .. 3+K+3` risks overwriting source FDs during `dup2` if `min_high` (`20`) becomes smaller than `3+K+3`, or forgetting `FD_CLOEXEC` on control FDs `>= 3+K` or leaving parent socket copies open across sibling `fork()`s.
- **4. Proposed mitigation:** Open all sockets with `SOCK_CLOEXEC` in parent; relocate all child FDs cleanly above `max(32, 3 + K + 8)` via `F_DUPFD_CLOEXEC`; clear `FD_CLOEXEC` ONLY on `0..=2` and exact unit sockets `3..3+K`; keep `FD_CLOEXEC` on control FDs `3+K..3+K+(3|4)`; enforce `sanitize_fds_from(min_sanitize)`; parent immediately drops its socket `Vec<OwnedFd>` after `fork()`; service runtime re-applies `FD_CLOEXEC` on adopted FDs immediately.
- **5. How to test:** Integration & unit tests opening a canary FD `> 1023` AND having Sibling Service B active with socket FDs, inspecting `/proc/<child_pid>/fd` of Service A to verify ONLY `0, 1, 2` and Service A's exact socket FDs exist.

### Threat 10: Manager Crashes During Socket Setup or Cleanup
- **1. Attack scenario:** `down-svcmgr` receives `SIGKILL` immediately after `bind()` before `fork()`, immediately after `fork()` before `'G'`, or during `RpcOp::Reset` / `try_complete_cgroup_drain` between socket unlink and `.meta` unlink.
- **2. Existing protection:** Atomic `.meta.tmp` + `renameat`; `svcmgr.lock` exclusivity; two-phase `PHASE=launching`/`forked`/`running` recovery; E1 `Reset` ordering (`clear_cgroup_membership()` right after disk `rmdir`, before `.meta` unlink).
- **3. Remaining weakness:** Under `bind=manager`, crashing between `bind()` and writing `.meta` would leave an untracked socket; crashing between socket reclaim (`rmdir -> unlink(sock)`) and `.meta` unlink in `finalize_post_exec_tree_terminated` leaves `.meta` (`PHASE=running`) with absent cgroup & absent socket (`MissingCgroupForContainedMeta`).
- **4. Proposed mitigation:** Write `PHASE=launching` `.meta` *before* binding sockets; keep fail-closed quarantine when unexpected sockets exist on `launching` or missing-cgroup recovery; retain E1 `Reset` order (checks -> socket reclaim if any -> cgroup `rmdir` -> `clear_cgroup_membership()` -> `.meta` unlink -> `Inactive` -> staged swap).
- **5. How to test:** Unit & integration fault-injection tests simulating manager crash recovery after pre-fork `bind()`, pre-`'G'`, and mid-reclaim `.meta` persistence failures.

### Threat 11: Concurrent Service Startup and Shutdown
- **1. Attack scenario:** Unit A (`STOP`) is draining cgroup/closing sockets concurrently while Unit B (`START`/`RELOAD`) tries to claim the same `/run/down/shared.sock`, or rapid `STOP -> START -> RELOAD -> RESET` commands arrive concurrently via `svcmgr.sock`.
- **2. Existing protection:** Single-threaded `epoll` loop processes one RPC / event sequentially (zero mutex data races); [`conflicting_active_socket_owner`](../../system/down-svcmgr/src/manager.rs#L982) + [`apply_staged_manifest_if_eligible`](../../system/down-svcmgr/src/manager.rs#L1027) (tightened by E1 `has_no_cgroup_membership()`) block concurrent socket reuse until full teardown completes; `Queued` services wait for dependencies (`DEPENDS_ON`) & clean slot state.
- **3. Remaining weakness:** None if socket setup stays synchronous inside `start_pre_gate_launch` (or bounded pre-fork) within the single-threaded manager, provided `apply_staged_manifest_if_eligible` continues blocking manifest swaps until sockets + cgroup + `.meta` are fully reclaimed.
- **4. Proposed mitigation:** Keep socket creation/bind inside `start_pre_gate_launch` (only `<= 16` non-blocking local `AF_UNIX` syscalls on `tmpfs`, `< 1ms`); reject any `Start`/`Reload`/`StagedManifest` attempting to claim a socket held by an active, stopping, draining, recovering, or quarantined unit (`DuplicateManagedSocket` / `StaleSocketOwnershipUncertain`).
- **5. How to test:** Integration tests racing `STOP` (with `CgroupDrainTimeout` still pending) + `RELOAD`/`START` claiming same `MANAGED_SOCKET`, confirming Unit B stays blocked until Unit A completes drain/Reset reclaim.

### Threat 12: Recovery After Incomplete Cleanup
- **1. Attack scenario:** `CgroupDrainTimeout` expires with populated cgroup (`Quarantined(CgroupNotEmpty)`), or `rmdir` fails (`EBUSY`), or external `.meta` unlink fails; operator issues `Reset` or reloads manifests prematurely.
- **2. Existing protection:** E1 keeps `(cgroup, cgroup_rel_path, contained)` intact, checks all gates before destructive action in `RpcOp::Reset`, checks stale `mem_cg`, and leaves `staged_manifest` unapplied until verified `Inactive`.
- **3. Remaining weakness:** In `Reset`, if `disk_cg` removal succeeds, socket was **already absent** (`check_managed_sockets_absent` passed earlier in `Reset`), and then `.meta` unlink fails, the unit remains `Quarantined` with `.meta` retained cleanly so repeated `Reset` retries `.meta` unlink idempotently. Note also: `Reset` must **never auto-unlink** retained `MANAGED_SOCKET`s silently (keeps enforcing `check_managed_sockets_absent` -> operator removes stale unverified socket after confirming process tree dead!).
- **4. Proposed mitigation:** Preserve `Reset` exact precondition order (`check_managed_sockets_absent` before cgroup `rmdir` before `.meta` unlink) identically for both `bind=self` and `bind=manager` sockets; only automatic `VerifiedConfined` `TreeTerminatedVerified` drains auto-reclaim `MANAGED_SOCKET`s.
- **5. How to test:** Re-run E1 Tests A/B/C/D extended with `bind=manager` `VerifiedConfined` sockets (`simulate_populated_stuck`, `simulate_rmdir_ebusy`, `managed_socket_present` blocking `Reset`, external cgroup removal clearing cleanly with `ACK_UNVERIFIED_TREE=1`).

### Threat 13: Privilege Escalation Through Socket Permissions
- **1. Attack scenario:** `root`-owned `down-svcmgr` creates a socket with `0o777` (executable bits or world-writable control socket), passes an `SO_PEERCRED`-bypassed root socket to a lower-privileged client, or inherits overly permissive umask / `suid` bits / `socket_gid=0` with `0o660` exposing a root-only service control channel.
- **2. Existing protection:** `ControlServer::bind` uses `0o600` + `require_uid`; `bind_with_mode` masks `0o777` without mutating global `umask`; `down-healthd` defaults `0o600`.
- **3. Remaining weakness:** Adding `mode=` and `group=` to manifests allows misconfiguration (e.g., `mode=0o777` or `0o4755` or exposing an admin socket at `0o666`).
- **4. Proposed mitigation:** Strictly reject special/exec bits (`mode & !0o666 != 0` rejected at manifest load); default `mode=0o600` fail-closed; log `WARNING` when `mode=0o666` is declared (or require explicit policy); enforce `0o755 root:root /run/down/`; pair filesystem DAC with explicit server-side `SO_PEERCRED` / `SCM_CREDENTIALS` UID/GID checks in every service!
- **5. How to test:** Unit tests verifying `mode=0o777`, `0o755`, `0o4600`, `0o607` rejected by manifest parser, `mode` omitted defaults to `0o600 root:root`, and `mode=0o660;group=video` permits only `root`/group-`video` connections on Linux kernel.

---

## 10. Proposed Test Matrix (DESIGNED — NOT EXECUTED)

> **All E2 tests listed below are PROPOSED / DESIGNED — NOT EXECUTED.** Existing `142` workspace tests remain untouched and green at baseline `558d448b844434bf7e6c52093227a1939f5466a1`.

| ID | Category | Test Tier | Target Crate / File (Proposed) | Scenario & Assertions Verified |
| :--- | :--- | :--- | :--- | :--- |
| **T-U1** | Manifest Parsing & Validation | Unit | `down-svcmgr::manifest` | Parse `;type=dgram/seqpacket/stream`, `bind=manager/self`, `mode`, `group`, `backlog`; default `0o600`; reject `USER!=root` + `bind=self`, reject exec/suid bits (`0o755`, `0o4600`), unknown params, reserved filenames, `backlog` on `dgram`. |
| **T-U2** | Duplicate Socket Normalization | Unit | `down-svcmgr::graph` & `manager` | Two services declaring `/run/down/dup.sock` with different `;mode=`/`:group=` params trigger `DuplicateManagedSocket` and `conflicting_active_socket_owner`. |
| **T-U3** | Child FD Layout & `LISTEN_PID` | Unit | `down-svcmgr::sys` & `process` | Verify `K=0..=16` sockets map to FDs `3..3+K` (`FD_CLOEXEC=0`), internal control FDs map cleanly `>= 3+K` (`FD_CLOEXEC=1`), zero heap allocation after `fork()`, `LISTEN_PID` equals child PID in `envp`. |
| **T-U4** | Runtime Activation Adoption | Unit | `down-runtime::activation` | Valid `LISTEN_FDS` adoption verifies `LISTEN_PID == getpid()`, `S_IFSOCK`, `SO_TYPE`, `SO_ACCEPTCONN`, enables `FD_CLOEXEC`, sets `SO_PASSCRED` when requested, rejects mismatched `LISTEN_PID`/`LISTEN_FDS`/type, returns `Ok(None)` cleanly without `LISTEN_FDS`. |
| **T-U5** | Manager Pre-Fork Bind Failures | Unit | `down-svcmgr::process` & `state` | Socket #2 `EADDRINUSE` / symlink at target cleans up socket #1 (batch-owned only), leaves foreign socket #2 untouched, sets `CorruptContradiction` if `.meta` mixes `VerifiedConfined` + `bind=self`. |
| **T-I1** | Non-Root Startup & Shutdown | Integration | `down-svcmgr/tests/integration.rs` | Launch `USER=tester` (`uid != 0`) `VerifiedConfined` service with `bind=manager` (`dgram` & `seqpacket`) in `0o755` dir; client sends RPC/dgram; clean `Stop` reclaims `uid=0` socket via `TreeTerminatedVerified` and clears `clear_cgroup_membership()`. |
| **T-I2** | Unauthorized Socket Access & `unlink` Denial | Integration / Security | `down-svcmgr/tests/integration.rs` & `down-logd` | Malicious `VerifiedConfined` service (`tester`) fails `unlink`, `chmod`, `bind` in `0o755` parent (`EACCES`); `0o600` socket denies unprivileged peer `connect()` (`EACCES`); `0o660` shared group allows only authorized GID. |
| **T-I3** | Cross-Service Shared `USER=nobody` Isolation | Integration / Security | `down-svcmgr/tests/integration.rs` | Services A and B both run as `uid_nonroot`, A owns `/run/down/a.sock;mode=0660;group=grpA`; B cannot access, unlink, replace, or hijack A's socket; B fails launching claiming A's path. |
| **T-I4** | Symlink & Substitution Attacks | Integration / Security | `down-svcmgr/tests/integration.rs` | Plant symlink at `/run/down/svc.sock -> decoy`; manager bind/pre-check fails closed (`UnownedManagedSocket`) leaving `decoy` untouched. |
| **T-I5** | Descriptor Leakage Verification | Integration / Security | `down-svcmgr/tests/integration.rs` | Open canary FD `> 1023` in manager + launch Service B concurrently; Service A `/proc/<pid>/fd` (and exec check) proves Service A sees strictly `0, 1, 2` + A's exact socket FDs; Service A child subprocess cannot adopt `LISTEN_FDS`. |
| **T-I6** | Crash Setup, Recovery & Stale Sockets | Integration | `down-svcmgr/tests/integration.rs` | Simulate: (a) service crash mid-init before `READY=1` -> cgroup drain + socket reclaim; (b) `kill -9` manager with `PHASE=launching` + bound socket -> quarantined `UnownedManagedSocket`; (c) `kill -9` manager with `VerifiedConfined` -> `cgroup.kill` drain + `uid=0` socket reclaim; (d) stale pre-existing socket without `.meta` -> blocked launch. |
| **T-I7** | E1 Cleanup Failure + Staged Swap Hold | Integration | `down-svcmgr/tests/integration.rs` | Non-root `VerifiedConfined` unit with `bind=manager` socket hits `CgroupDrainTimeout` (`simulate_populated_stuck` / `simulate_rmdir_ebusy`) -> preserves `Quarantined`, socket, `.meta`, blocks staged manifest; recovers strictly via `Reset` -> `Inactive` -> swap. |
| **T-I8** | Concurrent Stop/Drain vs Reload/Start | Integration | `down-svcmgr/tests/integration.rs` | While Service A drains cgroup holding `/run/down/shared.sock`, Service B reload/start claiming `shared.sock` is held/rejected cleanly until A completes teardown & reclaim. |
| **T-I9** | Full Non-Root `down-logd` & `down-healthd` Loops | Integration | `down-logd`, `down-healthd` | Exercise `DownLogd::bind_adopted` (`SO_PASSCRED`) and `DownHealthd` socket adoption + standalone fallback cleanly. |
| **T-Q1** | ARM64 QEMU End-to-End Runtime | QEMU (`Linux 6.18.7`) | Disposable QEMU image | Migrate `down-logd.service` to `USER=nobody`, `bind=manager;type=dgram;mode=0666`; verify `CONFINEMENT_CLASS=verified_confined`, `/proc/pid/cgroup` (`0::/down/services/down-logd`), `/run/down/log.sock` (`0666 root:root`), unprivileged `nobody` service logging & binding `/run/down/app.sock`, `unlink` denial from non-root, clean crash restart & socket reclaim, and clean `poweroff` + E1 regression checks (`142+` existing tests). |

---

## 11. Migration and Compatibility Considerations

1. **Existing `down-logd` Service ([`down-logd.service`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service)):**
   - Today (`M3.3.3E1`): `USER=root`, `MANAGED_SOCKET=/run/down/log.sock` -> continues working unchanged under `bind=self` compatibility default until updated.
   - E2 Migration Target: Set `USER=nobody`, `GROUP=nobody`, `MANAGED_SOCKET=/run/down/log.sock;type=dgram;bind=manager;mode=0o666`, keeping `logd.conf` (`socket_path=/run/down/log.sock`) intact so `down-logd` validates adopted FD path seamlessly and logs from both root and non-root services work cleanly. Note: also fix `DownLogd::bind`'s standalone fallback mode (`bind_with_mode(..., 0o666)`) when invoked without `LISTEN_FDS` under custom configs!
2. **Existing `down-healthd` Service:**
   - Continues running cleanly under SysV [`S20down-healthd`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd) standalone mode when `LISTEN_FDS` is absent.
   - When transitioned to `down-svcmgr` supervision (or future `down-init`), can adopt `MANAGED_SOCKET=/run/down/healthd.sock;type=seqpacket;bind=manager;mode=0o600` as `USER=nobody`, keeping [`healthd.conf`](../../buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/healthd.conf) unchanged (`socket_path=/run/down/healthd.sock`).
3. **Future Tier 2 Services (`down-displayd`, `down-netd`, `down-tv-ui`):**
   - Already outlined in `service-manifest.md` as `USER=nobody`, `GROUP=video`/`netdev`; seamlessly transition to `bind=manager` with zero custom socket-directory code.
4. **Buildroot & SysV Compatibility:** Zero `/run/down` ownership changes required in `post-build.sh` or `S15down-svcmgr`. Zero external Rust crates introduced (`std` + libc FFI only).

---

## 12. Open Questions and Unresolved Risks

1. **Multi-Client Service Access Matrix on `USER=nobody`:**
   Because `DOWN` base rootfs (`/etc/passwd`) currently has only one general unprivileged system account (`nobody:65534`), two unrelated non-root services both running as `nobody` share UID `65534`. Option C protects their socket *dirents* from deletion/tampering via `root` ownership, **but** if Service A sets `mode=0o600` with `uid=0`, neither A nor B can spoof `root` via `connect()`; however if Service A wants Service B (`group=video`) to connect while Service C (`group=audio`) cannot, `root:<group>` `0o660` works cleanly, whereas true per-service `connect()` authentication when multiple services need distinct identities will eventually benefit from dedicated `/etc/passwd` system UIDs (e.g., `_down_logd`, `_down_healthd`, `_down_displayd`) in Buildroot overlay (`Assumptions / Future Buildroot Item`).
2. **Socket Persistence Across Clean Service Restarts (`RESTART_POLICY=always` / `on-failure`):**
   Under Option C's Phase 1/E2 model (parent closes its bound socket FD immediately after `fork()`), a crashing & auto-restarting service tears down its cgroup + reclaims its socket + recreates a fresh socket on relaunch (~200–250ms restart gap). Keeping a socket permanently held open by `down-svcmgr` across service restarts ("FD store") is intentionally **deferred** because it risks un-drained client connections during quarantine/hangs and diverges from M3.3.3D's clean `TreeTerminatedVerified` reclaim contract.
3. **Rust 2024 `env::remove_var` Unsafety:**
   In Rust edition `2024`, clearing `LISTEN_*` variables via `std::env::remove_var` requires `unsafe`. Wait: checking `LISTEN_PID == std::process::id()` already rejects forked children cleanly, so avoiding `unsafe remove_var` (or calling it strictly before thread creation under documented single-threaded invariant) should be finalized cleanly during E2 implementation.
4. **Post-`bind` Mode Widening (`umask` vs `0o666` / `0o660`):**
   Verify on target Linux `6.18.7` + glibc `2.44` whether `fchmodat(run_dirfd, name, mode, 0)` (on a verified non-symlink `O_PATH | O_NOFOLLOW` + `0o755 root:root` `run_dirfd`) or `fchmodat2(AT_SYMLINK_NOFOLLOW)` is cleanest for widening `0o644 -> 0o666` if `down-svcmgr` inherits a `0o022` umask from BusyBox `/etc/init.d/rcS`.

---

## 13. Implementation Breakdown for Future E2 Phase

1. **Step E2.1 — `down-runtime` Socket Activation & Security Primitives:**
   - Add `SO_TYPE`, `SO_ACCEPTCONN`, `fchownat` / `AT_SYMLINK_NOFOLLOW` FFI declarations in `system/down-runtime/src/ffi.rs` (checked across `x86_64` and `aarch64`).
   - Add `down_runtime::activation` (`AdoptedSocket`, `adopt_inherited_sockets()`, `from_adopted_fd` constructors on `UnixDgramSocket`, `UnixSeqpacketListener`, ensuring `FD_CLOEXEC`, `O_NONBLOCK`, `SO_PASSCRED` opt-in).
   - Remove unsafe intermediate-symlink allowance in `ensure_dir_chain` or mark legacy non-supervisor helper explicitly; fix `DownLogd::bind` standalone mode (`bind_with_mode(..., 0o666)`).
2. **Step E2.2 — `down-svcmgr` Manifest & Metadata Extensions (`manifest.rs`, `state.rs`, `graph.rs`):**
   - Extend `MANAGED_SOCKET` parser for `;type=...;bind=...;mode=...;group=...;backlog=...` with strict validation and `DuplicateManagedSocket` canonical path normalization.
   - Persist `SOCKET_BIND_MODE` / `SOCKET_OWNER_UID` in `StateMetaRecord`, audit contradictions in `audit_security_recovery()`, and parameterize `reclaim_managed_sockets_checked` owner UID (`Some(0)` vs `Some(manifest.uid)`).
3. **Step E2.3 — `down-svcmgr` Bind, FD Table & Recovery (`sys.rs`, `process.rs`, `manager.rs`):**
   - Implement ancestor verification + `run_dirfd`-anchored socket bind/`fchownat`/`listen()` right after `PHASE=launching` `.meta` persistence, with transactional pre-fork batch rollback on bind error.
   - Extend `PreparedExecArgs` (`LISTEN_PID` fixed slot, `LISTEN_FDS`, `LISTEN_FDNAMES`) and `child_exec_trampoline` (`3..3+K` socket placement, shifted control FDs, updated `sanitize_fds_from`), dropping parent socket FDs right after `fork()`.
   - Update recovery and conflict handlers cleanly (`finish_cgroup_recovery`, `finalize_post_exec_tree_terminated`, `RpcOp::Reset`).
4. **Step E2.4 — `down-logd` & `down-healthd` Adoption Wiring & Buildroot Service Migration:**
   - Adopt inherited FDs cleanly in `DownLogd::bind` and `DownHealthd::bind_with_paths` with transparent standalone fallback.
   - Update `down-logd.service` (`USER=nobody`, `GROUP=nobody`, `MANAGED_SOCKET=/run/down/log.sock;type=dgram;bind=manager;mode=0o666`) after E2 host + ARM64 QEMU verification passes.
5. **Step E2.5 — Full Verification Gate:**
   - Execute `T-U1..T-U5`, `T-I1..T-I9`, full `cargo fmt` / `clippy` / `cargo test --workspace`, ARM64 Buildroot rebuild, `tests/verify-milestone-3.3.3D.sh` + new E2 verification script, and `T-Q1` live ARM64 QEMU tests.
