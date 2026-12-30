# DOWN OS Cgroup v2 Process Containment — Architecture and Engineering Specification

- **Milestone**: 3.3.3C — Cgroup v2 Process Containment Architecture & Engineering Specification
- **Status**: **Approved Design Specification (DEFERRED IMPLEMENTATION — Not yet implemented in Rust, Buildroot, `/etc/fstab`, or kernel config)**
- **Approved Code Baseline**: `2acb085db7ead6993a1ea277af3e1fc28454b2e3` (`main`, Milestone 3.3.3B + post-error storage accounting fix)
- **Target Platform**: Linux `6.18.7` (`aarch64` QEMU `virt`), Buildroot `2026.11`, glibc `2.44`, Rust `1.101.0` (`edition = "2024"`), BusyBox `/sbin/init` PID 1
- **Decision Record**: [ADR-0004](file:///D:/DOWN/PROJECT/docs/decisions/0004-cgroup-v2-containment.md)

> **Implementation Boundary Notice**: Everything in Sections 2 through 10 below defines the target architecture for a future implementation milestone (Milestone 3.3.3D). **Currently implemented production behavior** remains strictly Phase 1 supervision (`fork`+`execve`, `gate_pipe`, `setpgid`, direct-child `PR_SET_PDEATHSIG`, `PR_SET_CHILD_SUBREAPER`, `pidfd`, `/run/down/state/*.meta`, and fail-closed post-`execve()` quarantine in [`system/down-svcmgr/`](file:///D:/DOWN/PROJECT/system/down-svcmgr/README.md)), with `/sys/fs/cgroup` unmounted and BusyBox `/sbin/init` preserved as PID 1.

---

## 1. Existing Kernel & System Audit (Empirical Baseline)

Before specifying userspace behavior, the actual Buildroot configuration, compiled Linux `6.18.7` configuration, Linux kernel source (`kernel/cgroup/cgroup.c`, `fs/kernfs/file.c`), target rootfs files, and a live disposable QEMU `cortex-a53` runtime session were audited directly.

### 1.1 Exact Files & Runtime Artifacts Audited

- Kernel configuration source: `buildroot/source/board/qemu/aarch64-virt/linux.config` and generated `/home/down/DOWN-BUILDS/qemu-aarch64/build/linux-6.18.7/.config`
- Kernel `6.18.7` cgroup v2 source: `/home/down/DOWN-BUILDS/qemu-aarch64/build/linux-6.18.7/kernel/cgroup/cgroup.c` and `fs/kernfs/file.c`
- Buildroot configuration: [`buildroot/down-external/configs/down_qemu_aarch64_defconfig`](file:///D:/DOWN/PROJECT/buildroot/down-external/configs/down_qemu_aarch64_defconfig) and `/home/down/DOWN-BUILDS/qemu-aarch64/.config`
- Rootfs boot configuration: target `/etc/fstab`, `/etc/inittab`, `/etc/init.d/rcS`, `/etc/init.d/rcK`, [`S15down-svcmgr`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/init.d/S15down-svcmgr), [`S20down-healthd`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd), `/etc/passwd`, `/etc/group`, and [`down-logd.service`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service)

### 1.2 Kernel Configuration & Source Findings (`Linux 6.18.7`)

| Kernel Option / Symbol | Current Status in `.config` | Observed Consequence / Source Evidence |
| :--- | :--- | :--- |
| **`CONFIG_CGROUPS`** | **`=y`** | Unified `cgroup2` (`nodev cgroup2` in `/proc/filesystems`) and `/sys/fs/cgroup` sysfs directory exist in kernel; core process tracking works without controllers. |
| **`CONFIG_MEMCG` / `CONFIG_PAGE_COUNTER`** | **`=y`** (`# CONFIG_MEMCG_V1 is not set`) | Exposes `memory.current`, `memory.high`, `memory.max`, `memory.min`, `memory.low`, `memory.peak`, `memory.oom.group`, `memory.events`, `memory.stat`, and `memory.swap.*` once `+memory` is enabled in `cgroup.subtree_control`. |
| **`CONFIG_CGROUP_SCHED` / `CONFIG_FAIR_GROUP_SCHED` / `CONFIG_CGROUP_CPUACCT`** | **`=y`** | Exposes `cpu.weight`, `cpu.weight.nice`, `cpu.idle`, `cpu.stat`, and `cpu.stat.local` when `+cpu` is enabled. |
| **`CONFIG_CFS_BANDWIDTH` / `CONFIG_RT_GROUP_SCHED`** | **`is not set`** | **`cpu.max` (bandwidth/quota throttling) does NOT exist in the current kernel.** Tested live in QEMU after `echo "+cpu" > cgroup.subtree_control`: `cpu.weight` appears, `cpu.max` is absent. |
| **`CONFIG_CGROUP_PIDS`** | **`is not set`** | **The `pids` controller (`pids.max`, `pids.current`, `pids.events`) is NOT compiled in.** Tested live in QEMU: `cat cgroup.controllers` lists only `cpuset cpu io memory`, and writing `+pids` to `cgroup.subtree_control` fails. |
| **`CONFIG_CPUSETS` / `CONFIG_BLK_CGROUP` / `CONFIG_CGROUP_WRITEBACK` / `CONFIG_CGROUP_DEVICE`** | **`=y`** | `cpuset` and `io` controllers exist in `cgroup2`; `# CONFIG_CPUSETS_V1 is not set`. |
| **`CONFIG_CGROUP_BPF` / `CONFIG_BPF_SYSCALL`** | **`is not set`** | `CONFIG_BPF=y` is set, but BPF syscall and cgroup eBPF attach hooks are disabled. |
| **`CONFIG_USER_NS`** | **`is not set`** | Unprivileged services cannot create user namespaces (`CLONE_NEWUSER`) to gain synthetic `CAP_SYS_ADMIN` or self-mount `cgroup2`. |
| **`CONFIG_NAMESPACES` / `CONFIG_PID_NS` / `CONFIG_SECCOMP` / `CONFIG_SECCOMP_FILTER`** | **`=y`** | Available for future sandboxing milestones; currently unused by `down-svcmgr`. |
| **`CONFIG_PROC_CHILDREN`** | **`is not set`** | `/proc/<pid>/task/*/children` is disabled (must not be relied upon). |
| **`cgroup.kill`** (`kernel/cgroup/cgroup.c:4181-4249, 5493-5496`) | **Compiled in unconditionally with `CONFIG_CGROUPS=y`** | `CFTYPE_NOT_ON_ROOT` (`0200 root:root`). Writing `"1"` calls `cgroup_kill()`, bumping `kill_seq` and sending `SIGKILL` to every non-`PF_KTHREAD` process/thread across descendant cgroups (fails `-EOPNOTSUPP` on threaded cgroups). `cgroup_post_fork()` (`line 6944`) detects `kargs->kill_seq != cgrp_kill_seq` and kills racing `fork()` children before returning to userspace. |
| **`cgroup.events`** (`kernel/cgroup/cgroup.c:868, 3818-3826, 5462-5466`) | **Compiled in unconditionally (`CFTYPE_NOT_ON_ROOT`)** | `0444 root:root`. Reports `populated <0|1>` and `frozen <0|1>`. State changes invoke `cgroup_file_notify(&cgrp->events_file)`, waking `epoll_wait()` via `kernfs_generic_poll` (`DEFAULT_POLLMASK \| EPOLLERR \| EPOLLPRI`). |
| **`cgroup.freeze`** (`kernel/cgroup/cgroup.c:5487-5491`) | **Compiled in unconditionally (`CFTYPE_NOT_ON_ROOT`)** | Unified v2 freezer exists (`0644 root:root`) despite legacy `# CONFIG_CGROUP_FREEZER is not set`. *(Not required for Stage 1 kill-containment.)* |

### 1.3 Five-Condition Verification Status (Current System)

| Condition | Current Status | Direct Evidence |
| :--- | :--- | :--- |
| **A. Kernel compiled support** | **Partial (`Containment + Memory + CPU-weight = YES`; `pids` + `cpu.max` + `CGROUP_BPF` = `NO`)** | `/proc/filesystems` exposes `nodev cgroup2`; `cgroup.kill` & `cgroup.events` compiled in; `# CONFIG_CGROUP_PIDS is not set`; `# CONFIG_CFS_BANDWIDTH is not set`. |
| **B. Cgroup v2 filesystem mounted** | **NO (Not Mounted)** | Buildroot `.config` has `# BR2_PACKAGE_CGROUPFS_MOUNT is not set` and `# BR2_PACKAGE_CGROUPFS_V2_MOUNT is not set`; `/etc/fstab` mounts only `/`, `proc`, `devpts`, `/dev/shm`, `/tmp`, `/run`, `sysfs`; live QEMU `mount` confirms `/sys/fs/cgroup` is an unmounted `sysfs` directory (`dr-xr-xr-x root:root`). |
| **C. Controllers available (once mounted)** | **YES for `cpuset cpu io memory`; NO for `pids` / `cpu.max`** | Verified live in disposable QEMU via temporary `mount -t cgroup2 none /tmp/cg_audit`: `cat cgroup.controllers` -> `cpuset cpu io memory`. |
| **D. Controllers enabled in hierarchy** | **NO** | No cgroup2 hierarchy or `cgroup.subtree_control` configuration exists at boot today. |
| **E. Permissions & ownership for `down-svcmgr`** | **Not active today** | Once mounted by root, `cgroup2` defaults to `0755 root:root` dirs, `0644 root:root` `cgroup.procs`/`cgroup.subtree_control`, `0200 root:root` `cgroup.kill`. `down-svcmgr` runs as `uid=0`, which satisfies root ownership, while non-root services receive `-EACCES`. *(Services running as `USER=root` without cap-drop retain DAC/capability override and remain explicitly bounded in Section 4.)* |

---

## 2. Final Cgroup v2 Hierarchy Design

### 2.1 Hierarchy Topology

```text
/sys/fs/cgroup/                         [cgroup2 root: PID 1 BusyBox, getty, S20down-healthd; mixable exemption]
  └── down/                             [0755 root:root | NO tasks in down/cgroup.procs]
        ├── manager/                    [0755 root:root | holds ONLY down-svcmgr PID; NEVER targeted by cgroup.kill or unit limits]
        └── services/                   [0755 root:root | NO tasks in services/cgroup.procs | owns future controller subtree_control]
              ├── down-logd/            [0755 root:root | leaf cgroup for down-logd process tree]
              ├── down-healthd/         [0755 root:root | reserved if healthd moves under supervision]
              └── <SERVICE_ID>/         [0755 root:root | strict root-owned leaf domain cgroup per managed unit]
```

### 2.2 Constraint & Isolation Justification

1. **Satisfying Linux Cgroup v2's No-Internal-Process Constraint**:
   - In Linux cgroup v2 (`kernel/cgroup/cgroup.c`), any non-root domain cgroup with tasks directly in its `cgroup.procs` **cannot** enable domain controllers (`+memory`, `+cpu`) in its `cgroup.subtree_control` (`EBUSY`), and a non-root cgroup with child controllers enabled cannot host processes directly. Only the root `/` cgroup is exempt (`cgroup_is_mixable`).
   - Placing `down-svcmgr` inside `/sys/fs/cgroup/down/manager/` rather than `/sys/fs/cgroup/down/` ensures `down/cgroup.procs` and `down/services/cgroup.procs` always remain **empty** (`0` tasks). When future Stage 2/3 controller activation writes `+memory` / `+cpu` into `/sys/fs/cgroup/cgroup.subtree_control`, `down/cgroup.subtree_control`, and `down/services/cgroup.subtree_control`, every non-root intermediate node (`down/`, `down/services/`) contains zero processes and strictly satisfies the kernel invariant.
2. **Isolating the Manager from Self-Harm & Resource Exhaustion**:
   - Because `down/manager/` is a sibling branch to `down/services/`, writing `"1"` to `/down/services/<id>/cgroup.kill`, applying future `memory.max` OOM limits on `down/services/<id>/`, or scanning `down/services/` can **never** hit `down-svcmgr`.
   - `down/manager/` does **not** activate throttling controllers (`memory.max`, `cpu.weight` throttling) so supervised media/app spikes cannot starve supervisor scheduling or memory allocation.
3. **Zero Subtree Delegation to Managed Services**:
   - Every directory under `/sys/fs/cgroup/down/` is `0755 root:root`, `cgroup.procs` is `0644 root:root`, `cgroup.kill` is `0200 root:root`, and `cgroup.subtree_control` is `0644 root:root`.
   - Managed units (`<SERVICE_ID>/`) operate strictly as non-threaded leaf domain cgroups with **zero** delegation (`chown`) to service UIDs.
4. **Cleanup & Manager Restart Continuity**:
   - Each service cgroup is created freshly at launch (`mkdirat` under `down/services/`) and deleted (`unlinkat(..., AT_REMOVEDIR)`) **only** after complete termination is verified (`populated 0`, empty `cgroup.procs`, main PID reaped).
   - If `down-svcmgr` crashes and restarts within the same boot, kernel cgroups persist in `/sys/fs/cgroup/down/services/<SERVICE_ID>/` with every surviving process (including `setsid()` / `setpgid()` descendants) still pinned inside `cgroup.procs`. On startup, the restarted manager moves **only its own new PID** into `down/manager/cgroup.procs`, scans both `/run/down/state/*.meta` and `/sys/fs/cgroup/down/services/*`, and terminates surviving unit cgroups cleanly without guessing PIDs.

---

## 3. Exact Pre-Exec Process Placement (`fork` + `execve` + `gate_pipe`)

Cgroup attachment integrates directly into the existing two-phase launch protocol in [`system/down-svcmgr/src/process.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/process.rs) without allowing any service executable to execute before confirmed cgroup containment and `.meta` durability, and without blocking the manager's `epoll_wait()` loop.

### 3.1 Mandatory 10-Step Launch Ordering

1. **Parent Prepares Service Cgroup (`down/services/<SERVICE_ID>/`)**:
   - Confirm `CgroupRoot` is initialized (`ContainmentMode::ActiveV2`, verified `CGROUP2_SUPER_MAGIC = 0x63677270`, root-owned `down/services/`).
   - If `services/<SERVICE_ID>/` already exists unexpectedly on launch: read `cgroup.events` and `cgroup.procs`; if `populated != 0` or non-empty or state is inconsistent, **fail closed into `Quarantined`** (never reuse an active foreign cgroup). If empty (`populated 0`), validate or recreate cleanly.
   - `mkdirat(services_dirfd, service_id, 0o755)` -> open `svc_dirfd` (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), verify `uid == 0`, `fstatfs == CGROUP2_SUPER_MAGIC`, and `populated 0`. Open `procs_fd` (`O_RDWR | O_CLOEXEC`), `kill_fd` (`O_WRONLY | O_CLOEXEC`), and `events_fd` (`O_RDONLY | O_NONBLOCK | O_CLOEXEC`).
2. **Parent Validates Executable, Socket Gate, Pipes & `PHASE=launching`**:
   - Pre-resolve `EXEC`, `ARGV`, `ENVP`, UID/GID/supplementary groups (`setgroups` data).
   - Verify `.meta` conflict rules and `MANAGED_SOCKET` absence (`ENOENT`, unless authorized reclaimed cleanly during previous teardown — see Section 6).
   - Create `stdout`, `stderr`, `exec_pipe`, and `gate_pipe` via `pipe2(..., O_CLOEXEC)`, marking **only** parent read ends `O_NONBLOCK`.
   - Persist atomic `PHASE=launching` `.meta` (including `CGROUP_PATH=/sys/fs/cgroup/down/services/<SERVICE_ID>` and `CONTAINED=1`). Fail closed before `fork()` on error (removing only the newly created empty cgroup).
3. **Parent Calls `fork()`**:
   - Kernel forks child initially inheriting parent's `/down/manager` `css_set`.
4. **Child Blocks on `gate_pipe` Before Any Child Action**:
   - Child runs strict async-signal-safe setup: clears signal mask, `setpgid(0, 0)`, `prctl(PR_SET_PDEATHSIG, SIGTERM)` + `getppid() != mgr_pid` race check, then blocks in **`read(gate_rd, &b, 1)`**. No `execve()`, socket binding, or child `fork()` occurs behind the gate.
5. **Parent Records `(PID, PGID, STARTTIME)`**:
   - Close child pipe ends in parent, call `try_setpgid(child_pid, child_pid)`, open nonblocking `pidfd`, read `/proc/<child_pid>/stat` field 22 (`starttime`).
6. **Parent Places Child into Service Cgroup (`cgroup.procs`)**:
   - Write ASCII decimal `"{child_pid}\n"` into `procs_fd` (`/sys/fs/cgroup/down/services/<SERVICE_ID>/cgroup.procs`).
   - Because the child is blocked in `read(gate_rd)` and single-threaded, moving `child_pid` before `'G'` guarantees 100% inheritance for every future thread, `fork()`, `setsid()`, or `setpgid()`.
7. **Parent Verifies Placement Readback**:
   - Before unlocking the gate, read back and verify **all four invariants**:
     1. `procs_fd` (`lseek(0)` + read) contains `child_pid`.
     2. `/proc/<child_pid>/cgroup` matches `0::/down/services/<SERVICE_ID>\n`.
     3. `events_fd` reports `populated 1`.
     4. `read_proc_starttime(child_pid)` still equals recorded `starttime` (excluding pre-attach exit race).
8. **Parent Persists Durable `PHASE=forked` Metadata**:
   - Atomically update `/run/down/state/<SERVICE_ID>.meta` -> `PHASE=forked` with `PID`, `PGID`, `STARTTIME`, `CGROUP_PATH`, `CONTAINED=1` (via `.meta.tmp` + `renameat`).
9. **Parent Releases Execution Gate (`'G'`)**:
   - Write `1` byte `'G'` into `gate_wr` and close `gate_wr`.
   - Register `exec_rd`, `stdout_rd`, `stderr_rd`, `pidfd`, and `events_fd` (`EPOLLPRI | EPOLLERR`) in `Epoll`, arm `EXEC_CONFIRM_TIMEOUT_MS` (`2000 ms`), and return immediately to `epoll_wait()`.
10. **Child Unblocks, Sanitizes FDs, Drops Privileges, and Executes `execve()`**:
    - Child receives `'G'`, closes `gate_rd` (`O_CLOEXEC`), duplicates stdio, places `exec_wr` on FD `3`, closes all inherited FDs `>= 4` (`close_range(4, UINT_MAX, 0)` + `/proc/self/fd` fallback; fails closed via `exec_wr` errno if incomplete), applies `setgroups` -> `setgid` -> `setuid`, and calls `execve()` **already inside `/down/services/<SERVICE_ID>/`**.

### 3.2 Failure Window Analysis (All 9 Required Windows)

Every pre-gate error follows the existing sleep-free fail-closed abort path (`PendingPreGateAbort` monitored asynchronously via `Epoll` + `TimerFd`):

| Failure Window | Can `execve()` Have Run? | Required Fail-Closed Action |
| :--- | :--- | :--- |
| **1. Cgroup creation failure** (`mkdirat`, `fstatfs`, `populated != 0`) | **No** (`fork()` not called) | If existing populated foreign cgroup found -> `Quarantined` (`[CGROUP_OCCUPIED]`); otherwise log error, drop `.meta` unused, transition `Starting -> Failed`. |
| **2. `fork()` failure** | **No** | `unlinkat(services_dirfd, service_id, AT_REMOVEDIR)`, confirm `MANAGED_SOCKET == ENOENT`, remove `PHASE=launching` `.meta`, transition `Failed` (pre-exec backoff eligible). |
| **3. PID / `starttime` read failure** | **No** (`'G'` never sent) | Trigger nonblocking `PendingPreGateAbort`: `drop(gate_wr)`, send `SIGKILL` (`pidfd`/PID) + write `"1"` to `kill_fd`, await `SIGCHLD`/`pidfd` reap + `populated 0`, remove empty cgroup and `.meta`. |
| **4. `cgroup.procs` write failure** | **No** (`'G'` never sent) | Trigger `PendingPreGateAbort`: `drop(gate_wr)`, `SIGKILL(pid)` + `cgroup.kill`, await async reap + `populated 0`, remove empty cgroup and `.meta`. Never release `'G'`. |
| **5. Placement verification failure** (`/proc/<pid>/cgroup` or `populated` mismatch) | **No** (`'G'` never sent) | Trigger `PendingPreGateAbort`: never release `'G'`, `drop(gate_wr)`, `SIGKILL(pid)` + `cgroup.kill`, await reap + `populated 0` -> remove empty cgroup and `.meta`, log `ERROR` (`Failed` or `Quarantined` if verification anomalies persist). |
| **6. `PHASE=forked` `.meta` persistence failure** | **No** (`'G'` never sent) | Trigger `PendingPreGateAbort`: `drop(gate_wr)`, `cgroup.kill` + `SIGKILL`, await reap + `populated 0` -> remove empty cgroup and `.meta`, log `ERROR`. |
| **7. Gate release (`write('G')`) failure** | **No** (the child trampoline only proceeds past `read(gate_rd)` when `'G'` is read; `EPIPE` or error returns `0` / aborts child) | `write(gate_wr, b"G")` is a `1`-byte pipe write that either atomically delivers `'G'` or fails before delivering it (`EPIPE` when the child died early). On error, trigger `PendingPreGateAbort`: `drop(gate_wr)`, `cgroup.kill` + `SIGKILL`, monitor child exit + `populated 0`; remove cgroup/`.meta` only once confirmed pre-exec dead and `MANAGED_SOCKET == ENOENT` (or `Quarantined` on timeout). |
| **8. Manager crash BEFORE `'G'` release** | **No** | Child stays blocked on `read(gate_rd)` until kernel closes `gate_wr` on manager exit -> `EOF` -> child exits `_exit(127)` without `execve()`. Child resides cleanly in `down/manager/` (`PHASE=launching`) or `down/services/<id>/` (`PHASE=forked`); BusyBox PID 1 reaps it. Restarted manager sees `PHASE=launching` or runs `cgroup.kill` + checks `populated 0` + removes empty cgroup and handles `.meta` per Section 6. |
| **9. Manager crash AFTER `'G'` release (even before `PHASE=running` write)** | **Yes / Possibly** | Because Step 6 pinned `child_pid` into `services/<id>/` **and** Step 8 committed `PHASE=forked` (`PID`, `STARTTIME`, `CGROUP_PATH`, `CONTAINED=1`) **before** Step 9 wrote `'G'`, **zero untracked post-`'G'` window exists**. Restarted manager finds `services/<id>/` + `.meta`, kills entire cgroup via `cgroup.kill`, confirms `populated 0`, and executes Section 6 recovery! |

---

## 4. Anti-Escape Confinement & Privilege Security Model

### 4.1 Why Unprivileged Services (`USER != root`, `uid != 0`) Cannot Escape

1. **DAC Ownership & Non-Delegation**: `/sys/fs/cgroup/`, `down/`, `down/services/`, and `down/services/<SERVICE_ID>/` are owned strictly `0755 root:root`, with `cgroup.procs` / `cgroup.subtree_control` at `0644 root:root` and `cgroup.kill` at `0200 root:root`.
2. **Kernel Common-Ancestor Migration Check (`cgroup_procs_write_permission` in Linux `6.18.7`)**:
   - Moving PID `P` from `src_cgrp` (`/down/services/<id>`) to any `dst_cgrp` (ancestor, sibling, or root `/`) checks write permission on `cgroup.procs` of their common ancestor `com_cgrp` (`cgroup.c:5318-5325`). Because every ancestor (`services/`, `down/`, root `/`) has `0644 root:root` on `cgroup.procs`, any `open(..., O_WRONLY)` or `write()` by `uid != 0` fails atomically in the kernel with **`-EACCES`**.
   - Even writing to its own `down/services/<id>/cgroup.procs` or creating a sub-cgroup (`mkdir`) fails with `-EACCES`.
3. **No User Namespaces (`# CONFIG_USER_NS is not set`)**: Unprivileged processes cannot create a user namespace to gain synthetic `CAP_SYS_ADMIN` or mount a nested `cgroup2` view.
4. **No Inherited Cgroup FDs Across `execve()`**: All cgroup descriptors opened by `down-svcmgr` carry `O_CLOEXEC`, and the child trampoline executes `close_range(4, UINT_MAX, 0)` (plus `/proc/self/fd` fallback failing closed if incomplete) so zero manager FDs above FD `2` survive into the executed service image.
5. **`setsid()`, `setpgid()`, `fork()`, `clone()` Inheritance**: Kernel `cgroup_fork()` copies `css_set` across every `fork()`/`clone()`, while `setsid()` and `setpgid()` affect only session/process-group IDs and cannot alter cgroup membership.

### 4.2 Honest Analysis of Privileged (`USER=root` / `uid == 0`) Services

> **Security Limitation Stated Honestly**: Currently, [`down-logd.service`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service) executes with `USER=root`, `GROUP=root`. A service running as **`uid == 0`** with retained `CAP_DAC_OVERRIDE` and `CAP_SYS_ADMIN` **CAN** open `/sys/fs/cgroup/cgroup.procs` (or ancestor `cgroup.procs`) and migrate itself or another process, write to `cgroup.kill`, or manipulate cgroupfs mounts. **Kernel cgroup v2 alone does NOT provide anti-escape security against a malicious full-capability `uid == 0` root service.**

**Proposed Staged Privilege Model**:
1. **Default Unprivileged Execution**: All application and non-root platform services (`down-netd`, `down-inputd`, `down-displayd`, `down-audiod`, `down-mediad`, `down-tv-ui`) MUST specify non-root `USER` / `GROUP` in their manifests (`USER != root`, with dedicated Buildroot package `USERS` accounts in future milestones).
2. **Core Daemon Unprivileged Migration**: Future work should migrate `down-logd` onto a dedicated `_down-logd` account (granting write access only to `/var/log/down/` and binding `/run/down/log.sock` via clean socket directory permissions or FD inheritance) rather than retaining `USER=root`.
3. **Containment Classification Rule**:
   - **Verified Anti-Escape Confined (`anti_escape = true`)**: Services running with **`uid != 0`** (since `# CONFIG_USER_NS is not set` and all cgroup paths are `0755/0644 root:root` without delegation), OR future units where `down-svcmgr` applies `PR_SET_NO_NEW_PRIVS` + capability bounding-set drops removing `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, and `CAP_KILL` before `execve()`.
   - **Cooperative Root Containment (`anti_escape = false`)**: Legacy `USER=root` units retaining full Linux capabilities. Cgroup v2 still catches accidental/library `setsid()` orphans for cooperative root binaries, **but** automated `MANAGED_SOCKET` reclamation and post-exec recovery must distinguish whether anti-escape confinement held (Section 6.1).

---

## 5. Complete Service Termination Protocol

### 5.1 Event-Driven Termination State Flow (`Stopping`)

1. **Graceful Initiation (`SIGTERM`)**:
   - On `STOP`, `RESTART`, `SHUTDOWN`, `START_TIMEOUT`, or hard dependency loss, `down-svcmgr` logs teardown and sends **`SIGTERM`** to `-pgid` + `pidfd_send_signal` (preserving clean application flush semantics such as `down-logd` emitting `STOPPING=1` and flushing logs).
   - Arm `STOP_TIMEOUT` (`stop_timeout_ms`, default `2000 ms`) on the multiplexed `TimerFd` and monitor `events_fd` (`EPOLLPRI | EPOLLERR`) in `Epoll`.
2. **Main PID Exit While `Stopping` or Unexpected Crash (`SIGCHLD`)**:
   - `down-svcmgr` reaps `unit.pid` via `waitpid(-1, WNOHANG)`. **`waitpid()` returning is NOT complete termination!**
   - Immediately check the cgroup (`read_events_and_check_empty`):
     - If `populated 0` **AND** `cgroup.procs` is empty (`0` bytes) -> proceed immediately to **Section 5.2 Complete Termination & Atomic Removal** (`rmdir`).
     - If `populated 1` (escaped `setsid()` / `setpgid()` / double-forked descendant remains alive after main PID exited!): **do NOT complete termination** — proceed immediately to Step 3 (`cgroup.kill`)!
3. **Forced Subtree Termination (`cgroup.kill`)**:
   - Triggered when `STOP_TIMEOUT` expires, **or** when main PID crashes/exits while `populated == 1`, **or** on `EXEC_CONFIRM_TIMEOUT`.
   - Write `"1"` to pre-opened `kill_fd` (`/sys/fs/cgroup/down/services/<SERVICE_ID>/cgroup.kill`).
   - Kernel `6.18.7` (`cgroup_kill_write`) signals `SIGKILL` to every live process/thread across the service cgroup and snaps `kill_seq` so concurrent `fork()`/`clone()` calls in flight during `cgroup.kill` receive immediate fatal `SIGKILL` in `cgroup_post_fork()` before returning to userspace.
   - Arm bounded drain deadline **`CGROUP_DRAIN_TIMEOUT_MS = 1000`** (`STOP_KILL_REAP_GRACE_MS` equivalent) on `TimerFd`.
4. **Repeated Verification & Nonblocking Wakeups (`EPOLLPRI`)**:
   - `down-svcmgr` never busy-waits or sleeps. It relies on `Epoll` `EPOLLPRI | EPOLLERR` wakeups on `events_fd` plus `SignalFd(SIGCHLD)` / `pidfd` until bounded timer expiration.
   - On any `events_fd` wake (or post-reap check), `down-svcmgr` seeks `events_fd` to `0`, reads `cgroup.events`, verifies `populated 0`, seeks `procs_fd` to `0`, verifies `cgroup.procs` reads **`0` bytes** (empty), and confirms `unit.pid == None` (main PID reaped).
   - If `CGROUP_DRAIN_TIMEOUT_MS` expires while `populated == 1` (e.g., process blocked indefinitely in kernel uninterruptible `D`-state on broken I/O): do not extend wall-clock shutdown endlessly — issue a final defensive `cgroup.kill`, re-read `cgroup.events` + `cgroup.procs` nonblocking, and if still populated, log `CRITICAL "[CGROUP_NOT_EMPTY_DSTATE_OR_STUCK]"`, leave the cgroup, `.meta`, and any `MANAGED_SOCKET` untouched, transition the unit to **`Quarantined`**, and allow bounded system shutdown to proceed.

### 5.2 Exact Complete Termination Condition (Atomic Proof Gate)

A service unit is declared **Completely Terminated (`TreeTerminatedVerified`)** if and **ONLY** if ALL FIVE conditions hold concurrently:

1. Main process reaped (`unit.pid == None` via `waitpid`, or verified dead on manager crash recovery).
2. `cgroup.events` explicitly parses **`populated 0`**.
3. `cgroup.procs` read from offset `0` returns **`0` bytes** (no active PIDs in subtree).
4. Zero residual child subdirectories exist inside `/down/services/<SERVICE_ID>/` (non-delegation invariant).
5. Atomic kernel removal **`unlinkat(services_dirfd, service_id, AT_REMOVEDIR)` succeeds (`0`)** *(kernel enforces `-EBUSY` atomically if any task or sub-cgroup exists)*.

*(Note honestly: If an unkillable `D`-state task lingers, step 2/3/5 fail closed so `down-svcmgr` never claims termination or unlinks sockets under active processes.)*

---

## 6. Service Restart, Recovery & `MANAGED_SOCKET` Reclamation Protocol

### 6.1 When `MANAGED_SOCKET` Reclamation & Automated Restarts Are Authorized

Moving from Phase 1 fail-closed quarantine to automated post-`execve()` restarts and `MANAGED_SOCKET` reclamation requires proving BOTH **termination** and **anti-escape confinement**:

| Outcome After Child Termination / Recovery | `.meta` Deletion Authorized? | `MANAGED_SOCKET` `unlinkat()` Authorized? | Automated `Restarting` / `Stopped` Authorized? | Fallback State If Condition Fails |
| :--- | :--- | :--- | :--- | :--- |
| **Execution NEVER occurred** (`PHASE=launching`, Case A/B pre-`'G'`, Outcome B 4-byte `errno`, cgroup empty + removed) | **Yes**, ONLY if `MANAGED_SOCKET == ENOENT` | **No** (if socket unexpectedly exists, foreign owner suspected!) | **Yes** (if `MANAGED_SOCKET == ENOENT` -> `Failed` / backoff `Restarting`) | `Quarantined` `[UNOWNED_MANAGED_SOCKET]` |
| **Post-`execve()` `CONTAINED=1` + `anti_escape=true` (`uid != 0` / cap-dropped) + `TreeTerminatedVerified`** (all 5 checks + `rmdir == 0`) | **Yes** | **Yes** (`unlinkat(run_dirfd, name, 0)` safe after empty cgroup removal!) | **Yes** (`Stopped` on `STOP`/`never`; `Failed` -> `Restarting` per `RESTART_POLICY` & `RESTART_LIMIT`) | If `D`-state / `rmdir` fails -> retain `.meta` + socket -> `Quarantined` |
| **Post-`execve()` `CONTAINED=1` + `anti_escape=false` (`USER=root` w/o cap-drop) + `TreeTerminatedVerified`** | **Conservative Policy Choice**: Retain unless root cap-drop / operator ACK, *OR* explicitly warn that root-escaped sockets remain possible *(Recommended: enforce `anti_escape=true` for unattended socket unlink; cooperative root daemons either migrate off `uid=0` before M3.3.3D enables auto-reclaim or drop `CAP_SYS_ADMIN`/`CAP_DAC_OVERRIDE`)* | **No unless cap-dropped/non-root** (or explicit future `UNSAFE_ROOT_RECLAIM=1` avoided) | Quarantine until `down-logd` runs non-root / cap-dropped, preventing false claim of confinement against `uid=0` | `Quarantined` (`[ROOT_CONTAINMENT_UNSANDBOXED]` / Phase 1 override) |
| **Cgroup v2 Unavailable / DisabledFallback / Degraded Mid-Run / Missing Cgroup / Corrupt `.meta`** | **NO** (Retained; sole override: `RESET` + `ACK_UNVERIFIED_TREE=1` when `MANAGED_SOCKET == ENOENT` & non-corrupt) | **NO** (`MANAGED_SOCKET` NEVER auto-unlinked) | **NO** (`Quarantined`) | `Quarantined` (`[PROCESS_TREE_UNVERIFIED_PHASE1]`) |

### 6.2 Recovery Edge-Case Decision Table (Manager Crash / Restart / Anomaly)

| Recovery Case | Observation on Manager Restart or Runtime | Exact Required Action |
| :--- | :--- | :--- |
| **1. Manager crashed during active `Stopping` / termination** | `.meta` exists (`forked`/`running`, `CONTAINED=1`) **AND** `down/services/<id>/` exists (`populated 1` or `0`). | Move manager to `down/manager/`. Write `"1"` to `<id>/cgroup.kill` immediately, monitor `<id>/cgroup.events` asynchronously in `Epoll` (`EPOLLPRI`) + `CGROUP_DRAIN_TIMEOUT_MS`. Once `TreeTerminatedVerified` (`rmdir == 0`) AND `anti_escape == true`: reclaim declared `MANAGED_SOCKET` safely, remove `.meta`, and advance unit (`Inactive`/`Queued` per `auto_start`, or respect prior stop if tracked). If `D`-state timeout -> `Quarantined` (`[CGROUP_NOT_EMPTY]`). |
| **2. Cgroup exists WITHOUT `.meta` (`down/services/<id>/` present, `.meta == Absent`)** | Could be crash right before `.meta` creation or external tampering. | If `populated 1`: write `"1"` to `<id>/cgroup.kill`, wait asynchronously for `populated 0` + empty `cgroup.procs` + `rmdir`. Because `.meta` was absent, ownership of any `MANAGED_SOCKET` cannot be verified -> **retain any `MANAGED_SOCKET`** and transition to **`Quarantined`** (`[ORPHANED_CGROUP_WITHOUT_META]`). If `populated 0` and `MANAGED_SOCKET == ENOENT` -> `rmdir` cleanup cleanly (`CleanReady`); if `MANAGED_SOCKET` present -> **Case H** `Quarantined` (`[UNOWNED_MANAGED_SOCKET]`). |
| **3. `.meta` exists WITHOUT matching cgroup (`CONTAINED=1`, `down/services/<id>/` missing)** | Cgroup was deleted externally or `cgroup2` hierarchy lost/remounted. | Containment history is broken! Fall back fail-closed to Phase 1: check `(pid, starttime)` in `/proc/<pid>/stat` (stop ONLY if `starttime` matches; **never** signal recycled PIDs), retain `.meta` + any `MANAGED_SOCKET`, transition to **`Quarantined`** (`[MISSING_CGROUP_FOR_CONTAINED_META]`). |
| **4. PID reuse + stale `.meta`** | `rec.pid` exists in `/proc` with `actual_st != rec.starttime`. | Never signal `rec.pid` via `kill(pid)` or `pidfd`. If `CONTAINED=1` and `services/<id>/` exists: `cgroup.kill` hits **only** processes in `/down/services/<id>/` (cannot touch recycled PID outside `<id>`!). Verify `TreeTerminatedVerified` before cleaning `.meta` (if `anti_escape=true`). Without intact cgroup -> Case G `Quarantined`. |
| **5. Corrupt `.meta` (`Case F`)** | Unparseable `.meta`, bad `SERVICE_ID`, truncation. | Even if `services/<id>/` exists (`cgroup.kill` if `populated 1` and `rmdir` if empty so orphaned processes don't leak), **retain corrupt `.meta` and any `MANAGED_SOCKET`** and transition to **`Quarantined`** (`[CORRUPT_STATE_META]`). Require manual inspection before `RESET`. |
| **6. `/sys/fs/cgroup` unavailable at boot or fails mid-run** | Mount fails at boot (`ContainmentMode::DisabledFallbackPhase1`), or `EIO`/`ENOENT`/`EROFS` mid-run. | **Boot**: log `ERROR "[CGROUP2_UNAVAILABLE]"`, keep BusyBox + `down-svcmgr` operational in strict Phase 1 quarantine mode (no auto post-exec restarts, no socket unlink). **Mid-run**: mark affected units uncontained (`CONTAINED=0`), never unlink sockets, fail closed to `Quarantined` on exit. |

---

## 7. Resource Controllers: Evaluation & Staged Rollout

Process **containment**, resource **accounting**, and resource **limiting** are separate architectural layers:

| Controller / Metric | Availability on Kernel `6.18.7` Baseline | Stage 1 (M3.3.3D Containment) | Stage 2 (Accounting) | Stage 3 (Enforcement) | Policy & Failure Risk Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`cgroup.procs` / `cgroup.kill` / `cgroup.events` / `cgroup.freeze`** | **Built-in (`CONFIG_CGROUPS=y`)**; active once `cgroup2` mounted | **ENABLED (Required)** | Active | Active | Needs **0 controllers** in `cgroup.subtree_control`. Zero risk of OOM/CPU starvation. |
| **`memory.current` / `memory.peak` / `memory.events`** | **Available (`CONFIG_MEMCG=y`)** after `+memory` in `subtree_control` | Off (or deferred until Stage 2) | **ENABLED (Read-only)** | Active | Measures actual per-service anonymous + tmpfs page-cache consumption before setting bounds (`NOT MEASURED` today). |
| **`memory.high` / `memory.max` / `memory.oom.group`** | **Available (`CONFIG_MEMCG=y`)** | Off | Off | **ENABLED (Per-manifest opt-in)** | Setting `memory.max` too low kills `down-logd` or triggers crash loops (`down-logd` writes to `/var/log -> tmpfs`, which charges writer/daemon memcg); `memory.oom.group=1` avoids leaving broken partial worker pipelines on heavy media/apps (`down-mediad`, `down-appd`). Core daemons stay uncapped or soft `memory.high` (`PROPOSED 4 MiB` — **NOT MEASURED**). |
| **`cpu.stat` / `cpu.weight`** | **Available (`CONFIG_FAIR_GROUP_SCHED=y`)** after `+cpu` | Off | **ENABLED (Read-only)** | Opt-in weights (`cpu.weight`) | Relative CPU share only under contention; zero starvation on idle system. |
| **`cpu.max`** | **NOT COMPILED IN (`# CONFIG_CFS_BANDWIDTH is not set`)** | Unavailable | Unavailable | **Blocked until `CONFIG_CFS_BANDWIDTH=y`** | Cannot enforce hard microsecond CPU bandwidth caps without kernel config update. |
| **`pids.max` / `pids.current` / `pids.events`** | **NOT COMPILED IN (`# CONFIG_CGROUP_PIDS is not set`)** | Unavailable | Unavailable | **Blocked until `CONFIG_CGROUP_PIDS=y`** | Fork-bomb thread/process count limit requires enabling `CONFIG_CGROUP_PIDS=y` in future kernel config milestone. |

- **Initial Rollout Policy**: Stage 1 implements **process containment only** (`subtree_control` empty / zero throttling limits) so core daemons (`down-logd`, `down-healthd`, future TV services) cannot experience unexpected OOM kills or scheduler regressions while pre-exec containment and `cgroup.kill` recovery are validated in QEMU. All concrete limits (`memory.high`/`memory.max`) remain **PROPOSED (NOT MEASURED)** until Stage 2 telemetry benchmarks them on the `112.0 MiB` QEMU RAM baseline.

---

## 8. Rust Implementation Architecture (`system/down-svcmgr/`)

### 8.1 Module Organization

Add dedicated **`system/down-svcmgr/src/cgroup.rs`** (plus minimal syscall wrappers in `system/down-svcmgr/src/sys.rs` and `EventMask::PRI` in `system/down-runtime/src/event.rs` + `ffi.rs`), preserving zero external crate dependencies, zero Tokio/async-std, single-threaded execution, and bounded stack buffers:

| Component | Responsibility |
| :--- | :--- |
| **`down_runtime::event::EventMask::PRI`** | Expose `EPOLLPRI = 0x002` in `down-runtime/src/ffi.rs` & `event.rs` so `cgroup.events` state transitions wake `Epoll::wait()`. |
| **`down_svcmgr::sys`** | Isolated `unsafe` POSIX FFI for `fstatfs` (checking `CGROUP2_SUPER_MAGIC = 0x6367_7270` verified via `x86_64`/`aarch64` compile-time `_Static_assert`s), `mkdirat`, `unlinkat(..., AT_REMOVEDIR)`, `lseek(..., SEEK_SET)`, `mount` (`MS_NOSUID \| MS_NODEV \| MS_NOEXEC`, if needed). |
| **`down_svcmgr::cgroup`** | Cgroup hierarchy discovery, mount verification, `down/manager` self-placement, `available_controllers` parsing, root-owned `services/<id>` lifecycle (`O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC`), pre-exec `cgroup.procs` write + 4-part readback verification, `cgroup.kill` dispatch, `cgroup.events` (`[u8; 256]` stack read) + `cgroup.procs` (`[u8; 4096]` stack read) drain validation, atomic `rmdir`, manager restart subtree enumeration, `ContainmentMode` Phase 1 fallback, and deterministic `#[cfg(test)]` fault-injection hooks (`CgroupFaultConfig`, custom test root dir). |
| **`down_svcmgr::state` & `process` & `manager`** | Integrate `CgroupRoot` into `RuntimeStore`/startup, attach `ServiceCgroup` inside `UnitSlot`, enforce Step 1–10 pre-`'G'` order, wire `TOKEN_CGROUP_EVENTS_BASE` into `DownSvcmgr` `Epoll` dispatch alongside `SignalFd` + `TimerFd`, and enforce the 5-gate termination + `anti_escape` socket-reclamation gate before deleting `.meta` / unlinking `MANAGED_SOCKET`. |

---

## 9. Complete Test & Failure-Injection Matrix (Cases A–T)

Every test distinguishes **host unit tests** (deterministic filesystem/fault-injection verification in temp dirs; proves parser, state machine, pre-`'G'` gate abort invariants, and fail-closed logic) from **QEMU ARM64 Linux `6.18.7` integration tests** (required to prove genuine kernel cgroup2 semantics: `cset` inheritance, `setsid()`/`setpgid()` confinement, unprivileged `-EACCES`, `cgroup.kill`, `kill_seq`, `EPOLLPRI`, and `rmdir` `-EBUSY`).

| ID | Scenario Tested | Verification Tier | Expected Invariant / Kernel Verification |
| :--- | :--- | :--- | :--- |
| **A** | Normal service launch & cgroup placement | Host + **QEMU** | Unit enters `down/services/<id>/`, `cgroup.events` = `populated 1`, `PHASE=running` `.meta` records `CONTAINED=1`. |
| **B** | Forked child remains gated until placement succeeds | Host + **QEMU** | Holding parent pre-`'G'` confirms `/proc/<pid>/cgroup` updated *before* target binary runs `execve()`. |
| **C** | Descendant inherits cgroup membership | **QEMU** | Subprocess spawned by service appears in same `down/services/<id>/cgroup.procs` cleanly. |
| **D** | Descendant calls `setsid()` | **QEMU** | PGID/SID changes, yet descendant stays inside `down/services/<id>/cgroup.procs` and dies on `cgroup.kill`. |
| **E** | Descendant calls `setpgid()` | **QEMU** | Independent PGID remains confined in `down/services/<id>/` and dies on `cgroup.kill`. |
| **F** | Multi-level forked descendants (grandchild / orphan reparented to PID 1 or subreaper) | **QEMU** | Intermediate parent exits (`kill -9`), orphan continues inside `down/services/<id>/` until `cgroup.kill`. |
| **G** | Unprivileged service (`uid != 0`) attempts to write ancestor `cgroup.procs` | **QEMU** | Writing to `/sys/fs/cgroup/cgroup.procs` or `down/services/cgroup.procs` returns `-EACCES`; service remains confined. *(Also document `USER=root` expectation honestly.)* |
| **H** | Unprivileged service attempts self-migration (`clone(CLONE_NEWUSER)` or sibling `cgroup.procs` write) | **QEMU** | Both `-EACCES` and userns `EINVAL`/`EPERM` fail safely; inherited FD `>= 4` check proves no cgroup FDs leaked. |
| **I** | Manager crash (`SIGKILL`) before `'G'` gate release | Host (mock) + **QEMU** | Child dies on `gate_pipe` `EOF` before `execve()`; restarted manager kills any residual child, checks `populated 0`, cleans empty cgroup and `.meta`. |
| **J** | Manager crash (`SIGKILL`) immediately after `'G'` release | Host + **QEMU** | Process already pinned in `down/services/<id>/` with `PHASE=forked`; restarted manager finds cgroup, runs `cgroup.kill`, drains to `populated 0`, recovers without duplicates. |
| **K** | Main PID exits while `setsid()` descendants remain | Host (fault) + **QEMU** | `waitpid` reaps main PID, `cgroup.events` stays `populated 1` -> unit does **not** enter `Stopped` or unlink sockets until `cgroup.kill` drains tree to `populated 0`. |
| **L** | `cgroup.kill` terminates entire service tree | **QEMU** | Single write `"1"` kills parent, threads, and escaped grandchildren across sessions/process groups. |
| **M** | Empty `cgroup.procs` + `populated 0` + `rmdir` gate | Host + **QEMU** | Verified `cgroup.events` `populated 0` **AND** empty `cgroup.procs` **AND** `rmdir == 0` authorizes post-exec `.meta` cleanup and `MANAGED_SOCKET` unlink (when `anti_escape=true`). |
| **N** | Manager restart & live cgroup recovery | Host + **QEMU** | Manager moves to `down/manager/`, kills residual `services/<id>/` trees, preserves manager immunity, restarts units cleanly. |
| **O** | Corrupt `.meta` or missing `.meta` with populated cgroup | Host + **QEMU** | Corrupt `.meta`: retains `.meta` & sockets -> `Quarantined`. Missing `.meta` + populated cgroup: `cgroup.kill` + retains any socket -> `Quarantined`. |
| **P** | Cgroup filesystem unavailable (`/sys/fs/cgroup` unmounted / `EIO`) | Host + **QEMU** | Falls back cleanly to Phase 1 `Quarantined` without boot failure (`BusyBox` console stays up) and never unlinks sockets. |
| **Q** | Requested controller unavailable (`pids` / `cfs_bandwidth`) | Host + **QEMU** | Gracefully skips/rejects unavailable optional controllers without crashing containment; explicit error on required limit misconfiguration. |
| **R** | Cgroup creation, `cgroup.procs` write, and `rmdir` `EBUSY` failures | Host (fault injection) | `mkdir` fail -> pre-fork abort; `procs` write fail -> `PendingPreGateAbort`; `rmdir EBUSY` -> blocks socket/meta cleanup -> `Quarantined`. |
| **S** | Concurrent `fork()`/`clone()` storm during `cgroup.kill` | **QEMU** | Spawning rapid fork loop while manager calls `cgroup.kill` + `EPOLLPRI` + `rmdir` confirms kernel `kill_seq` catches forks cleanly with zero leak past `populated 0`. |
| **T** | Repeated launch -> stop -> crash -> restart cycles (`>= 20` cycles) | Host + **QEMU** | Verifies zero leaked FDs, zero lingering empty cgroups under `down/services/`, zero stale `.meta` or leaked memory (`Pss`). |

### 9.1 Proposed QEMU Test Harness Design

Run inside an isolated disposable copy of `rootfs.ext4` (matching existing M3.3.2B/M3.3.3A/M3.3.3B QEMU verification runners):
1. Mount `cgroup2` in test session (or via M3.3.3D `/etc/fstab` once implemented) and verify BusyBox `init` remains PID 1.
2. Deploy temporary test service manifests under `/etc/down/services/` running as unprivileged `USER=nobody` (e.g., helper C/Rust binary capable of modes: `normal`, `setsid-orphan`, `fork-tree-escape`, `escape-attempt`, `fork-storm`) with declared `MANAGED_SOCKET=/run/down/cg-test.sock`.
3. Drive live cycles over `down-svcmgr ctl`, inject `kill -9 $(pidof down-svcmgr)` before `'G'` and post-`execve()`, inspect `/sys/fs/cgroup/down/{manager,services}`, verify zero `setsid()` survivors (`ps`), verify clean socket reclamation under unprivileged confinement, and verify clean `poweroff` (`0`).

---

## 10. BusyBox PID 1 Coexistence & Safe Boot Fallback

BusyBox `/sbin/init` remains PID 1 throughout Milestone 3.3.3C and the upcoming Milestone 3.3.3D cgroup v2 implementation (`down-init` remains strictly deferred until cgroup containment is proven under BusyBox):

1. **Future Boot Mount & Startup Order**:
   - BusyBox `inittab` runs `::sysinit:/bin/mount -a` (mounting `sysfs` at `/sys` and `/sys/fs/cgroup` via future `/etc/fstab` entry `cgroup2 /sys/fs/cgroup cgroup2 nosuid,nodev,noexec 0 0`) **before** `/etc/init.d/rcS`.
   - `/etc/init.d/S15down-svcmgr` starts `/usr/bin/down-svcmgr`, which discovers `/sys/fs/cgroup`, creates `/down/{manager,services}`, moves itself to `/down/manager/`, and supervises `/down/services/down-logd/`.
   - `/etc/init.d/S20down-healthd` starts cleanly after `S15down-svcmgr` (unaffected by `down/services/`, or optionally placed cleanly).
2. **Fail-Safe Recovery Guarantee**:
   - If `/sys/fs/cgroup` mount fails or `cgroup2` validation fails, BusyBox `mount -a` logs error cleanly without halting `rcS`, `console::respawn:/sbin/getty -L console 0 vt100` remains reachable for root shell recovery, and `down-svcmgr` degrades safely into strict Phase 1 quarantine mode.
3. **Graceful Shutdown Order (`rcK`)**:
   - BusyBox `rcK` invokes `S15down-svcmgr stop` (`SIGTERM`).
   - `down-svcmgr` tears down `/down/services/<id>` in reverse topological order (`SIGTERM` -> `STOP_TIMEOUT` -> `cgroup.kill` -> `populated 0` + `rmdir`, stopping `down-logd` strictly last), cleans up its own `svcmgr.sock` / `notify.sock`, and exits `0` before BusyBox executes `::shutdown:/bin/umount -a -r`.
