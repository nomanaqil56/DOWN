# ADR-0004: Cgroup v2 Process Containment Architecture (`down-svcmgr`)

- **Status**: Accepted (Design Specification — **Not yet implemented**)
- **Date**: 2026-12-30
- **Milestone**: 3.3.3C — Cgroup v2 Process Containment Architecture & Engineering Specification
- **Detailed Specification**: [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md)

## Context

Phase 1 [`down-svcmgr`](file:///D:/DOWN/PROJECT/system/down-svcmgr/README.md) (Milestones 3.3.2A / 3.3.2B) intentionally operates conservatively because POSIX process groups (`setpgid`), direct-child `PR_SET_PDEATHSIG`, and `PR_SET_CHILD_SUBREAPER` cannot prevent or detect child escapes through `setsid()` / `setpgid()` or manager restarts. As a result, Phase 1 quarantines all post-`execve()` stops, crashes, and recovery cases and prohibits automatic `MANAGED_SOCKET` reclamation.

An empirical audit of Linux `6.18.7` (`board/qemu/aarch64-virt/linux.config` and live QEMU `cortex-a53`) confirmed:
- Kernel `6.18.7` compiles `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_SCHED=y` (`CONFIG_FAIR_GROUP_SCHED=y`), `cgroup.kill`, `cgroup.events` (`EPOLLPRI`/`EPOLLERR` notifications), and `cgroup.freeze`, while `# CONFIG_CGROUP_PIDS is not set`, `# CONFIG_CFS_BANDWIDTH is not set` (no `cpu.max`), `# CONFIG_CGROUP_BPF is not set`, and `# CONFIG_USER_NS is not set`.
- `/sys/fs/cgroup` is not yet mounted at runtime (`/etc/fstab` omits `cgroup2`; Buildroot `# BR2_PACKAGE_CGROUPFS_V2_MOUNT is not set`).

Milestone 3.3.3C defines the cgroup v2 process-containment architecture prior to implementation in Milestone 3.3.3D.

## Decisions

### 1. Dedicated Root-Owned Hierarchy Respecting Linux Cgroup v2 No-Internal-Process Constraint
Adopt `/sys/fs/cgroup/down/{manager,services/<SERVICE_ID>}`:
- `down-svcmgr` moves its own PID into sibling leaf `/sys/fs/cgroup/down/manager/` on startup.
- Managed services occupy strict non-threaded leaf domain cgroups under `/sys/fs/cgroup/down/services/<SERVICE_ID>/`.
- Intermediate organizational cgroups (`down/`, `down/services/`) contain **zero** direct tasks in `cgroup.procs`, avoiding `EBUSY` conflicts when enabling domain controllers (`+memory`, `+cpu`) in `cgroup.subtree_control`, while shielding `down-svcmgr` from service `cgroup.kill` or resource limits.
- **Zero controller/directory delegation**: all hierarchy paths remain `0755 root:root` (`0644 root:root` for `cgroup.procs`, `0200 root:root` for `cgroup.kill`).

**Alternatives Rejected**:
- *Putting `down-svcmgr` in `/` or directly in `down/`*: Putting processes in `down/` violates Linux's no-internal-process rule as soon as `down/cgroup.subtree_control` enables domain controllers; keeping `down-svcmgr` in `/` clutters root and loses isolated supervisor observability.
- *Delegating `<SERVICE_ID>/` ownership to service UIDs (`chown`)*: Allowing a service to write its own directory or `cgroup.procs` expands tamper surface if sub-cgroups are created or limits weakened; DOWN OS services stay unprivileged leaves without delegation.

### 2. Pre-Gate Parent Placement & Four-Part Verification Before Releasing `gate_pipe`
Integrate cgroup attachment strictly before releasing `'G'` on `gate_pipe`:
1. Parent creates/validates empty root-owned `down/services/<SERVICE_ID>/` (`CGROUP2_SUPER_MAGIC = 0x63677270`).
2. Parent writes `PHASE=launching` `.meta`, forks, keeps child blocked on `gate_pipe` `read()`.
3. Parent writes `child_pid` into `services/<SERVICE_ID>/cgroup.procs` and verifies **before** writing `PHASE=forked` or `'G'`: `cgroup.procs` contains `child_pid`, `/proc/<pid>/cgroup` matches `0::/down/services/<SERVICE_ID>`, `cgroup.events` shows `populated 1`, and `starttime` is unchanged.
4. Any failure runs nonblocking sleep-free `PendingPreGateAbort` (`drop(gate_wr)` + `SIGKILL` + `cgroup.kill`).

**Alternatives Rejected**:
- *Attaching post-`execve()`*: Races with rapid early `fork()` / `setsid()` calls made immediately after dynamic linking begins, leaving descendants outside the service cgroup.
- *Child self-migration in trampoline before `execve()`*: Requires opening `/sys/fs/cgroup/.../cgroup.procs` across privilege boundaries or keeping extra root paths open in child; parent-side write on a `gate_pipe`-blocked child keeps `O_CLOEXEC` + `close_range(4, UINT_MAX, 0)` intact and fails closed before `PHASE=forked` commits.

### 3. Five-Gate Termination Proof & Anti-Escape Boundary for Socket Reclamation
Authorize post-`execve()` `.meta` deletion, automated restarts, and `MANAGED_SOCKET` reclamation **only** when:
1. Unit started pre-`'G'` under verified cgroup v2 (`CONTAINED=1`).
2. Unit ran under anti-escape confinement (`uid != 0` with `# CONFIG_USER_NS is not set`, or explicit future capability/mount isolation removing `CAP_SYS_ADMIN` and `CAP_DAC_OVERRIDE` — explicitly acknowledging that un-sandboxed `uid == 0` processes can write ancestor `cgroup.procs`).
3. Termination checks satisfy **all five** termination gates: main PID reaped, `cgroup.events` reports `populated 0` (`EPOLLPRI` / `EPOLLERR` in `Epoll`), `cgroup.procs` reads empty, zero sub-cgroups remain, and atomic `unlinkat(..., AT_REMOVEDIR)` succeeds (`0`).
- Any `D`-state drain timeout, `rmdir` `-EBUSY`, missing cgroup, missing `.meta` with active cgroup, or cgroupfs outage falls back fail-closed to **`Quarantined`** preserving Phase 1 `.meta` / socket protections.

**Alternatives Rejected**:
- *Unlinking `MANAGED_SOCKET` after main-PID exit or `SIGCHLD` alone*: Unsafe while `setsid()` descendants can continue serving the socket.
- *Claiming cgroup v2 prevents a full-capability `uid == 0` root binary from escaping*: Technically false under Linux DAC/capability semantics; instead require unprivileged UIDs (and future `down-logd` non-root migration / cap-drop) for automated socket reclamation.

### 4. Staged Controller Rollout (Containment First; Accounting & Limits Later)
Separate **containment** (`cgroup.procs`, `cgroup.kill`, `cgroup.events`, needing zero `subtree_control` controllers) from **accounting** (`+memory`, `+cpu`) and **enforcement** (`memory.high`/`memory.max`). Stage 1 enables **containment only** with zero memory/CPU caps; Stage 2 enables read-only `+memory`/`+cpu` telemetry; Stage 3 adds opt-in manifest limits (`memory.high`/`memory.max`) only after measuring QEMU workloads. Enablement of `pids.max` and `cpu.max` stays blocked until future kernel work adds `CONFIG_CGROUP_PIDS=y` and `CONFIG_CFS_BANDWIDTH=y`.

### 5. Isolated `system/down-svcmgr/src/cgroup.rs` & BusyBox PID 1 Preservation
Encapsulate cgroup v2 logic inside a new `system/down-svcmgr/src/cgroup.rs` module (plus `EventMask::PRI` in `down-runtime` and bounded syscall wrappers in `sys.rs`), with **zero** third-party crates or background threads. Preserve BusyBox `/sbin/init` as PID 1 and fail gracefully to Phase 1 quarantine mode if `/sys/fs/cgroup` fails to mount at boot, keeping root `getty` recovery bootable.

## Consequences & Uncertainties

- **Benefits**: Closes the Phase 1 `setsid()`/`setpgid()` orphan gap cleanly for unprivileged services, enables deterministic subtree kill across manager restarts without recycled-PID hazards, and establishes a safe prerequisite before `down-init` PID 1 migration.
- **Current Gaps Remaining for Future Milestones**:
  - `down-logd.service` currently runs `USER=root` and must migrate to a non-root user (or cap-dropped sandbox) before qualifying for strict anti-escape socket reclamation.
  - Hard `cpu.max` throttling and `pids.max` fork limits cannot be enforced until `CONFIG_CFS_BANDWIDTH=y` and `CONFIG_CGROUP_PIDS=y` are enabled in the kernel config in a future milestone.
  - `down-healthd` cgroup memory readings (`memory.current`/`memory.high`/`memory.max`) remain unimplemented and all resource limit targets remain **PROPOSED (NOT MEASURED)**.
