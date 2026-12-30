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
| **E. Permissions & ownership for `down-svcmgr`** | **Not active today** | Once mounted by root, `cgroup2` defaults to `0755 root:root` dirs, `0644 root:root` `cgroup.procs`/`cgroup.subtree_control`, `0200 root:root` `cgroup.kill`. `down-svcmgr` runs as `uid=0`, which satisfies root ownership, whereas an unprivileged process with **zero retained/file capabilities, `PR_SET_NO_NEW_PRIVS=1`, and no root/cgroup-writing group membership** receives `-EACCES`. *(Neither `USER=root` nor an unverified `uid != 0` service satisfies anti-escape confinement on UID alone; see Section 4.)* |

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
2. **Parent Validates Executable, File Capabilities, Socket Gate, Pipes & `PHASE=launching`**:
   - Pre-resolve `EXEC`, `ARGV`, `ENVP`, UID, primary GID, and supplementary groups (`setgroups` data), verifying for candidate `VerifiedConfined` units that `uid != 0`, `gid != 0`, `0` (`root` group) is absent from supplementary groups, and `/sys/fs/cgroup/` (`down/`, `services/`, `<id>/`, `cgroup.procs`, `cgroup.kill`) are owned `uid=0:gid=0` with zero group/world write bits (`mode & 0o022 == 0`).
   - Open `EXEC` once via `openat(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` (`exec_fd`), verify `fstat(exec_fd)` shows a regular file (`S_ISREG`) with `(st_mode & (S_ISUID | S_ISGID)) == 0`, and call `fgetxattr(exec_fd, "security.capability", ...)` (Section 4.3).
   - Determine pre-fork tentative security expectation (`VerifiedConfined` eligible ONLY if `uid != 0` and pre-fork FS/executable/group checks all pass cleanly; **`CooperativeRoot`** for `USER=root`; **`UnverifiedNonRoot`** if SUID/SGID/`security.capability` is detected or any non-root check fails verification — or abort pre-fork if strict confinement policy rejects file-cap executables).
   - Verify `.meta` conflict rules and `MANAGED_SOCKET` absence (`ENOENT`, unless authorized reclaimed cleanly during previous teardown — see Section 6).
   - Create `stdout`, `stderr`, `exec_pipe`, `ack_pipe`, and `gate_pipe` via `pipe2(..., O_CLOEXEC)`, marking **only** parent read ends `O_NONBLOCK`. Keep `exec_fd` pinned (`O_CLOEXEC`) for child `execveat(exec_fd, "", ..., AT_EMPTY_PATH)` so a post-check binary swap cannot bypass inspection.
   - Persist atomic `PHASE=launching` `.meta` (including `CGROUP_PATH=/sys/fs/cgroup/down/services/<SERVICE_ID>`, `CONTAINED=1`, and initial `CONFINEMENT_CLASS=unverified_nonroot|cooperative_root|uncontained` — **never** marking `CONFINEMENT_CLASS=verified_confined` before child privilege drop and parent `/proc/<pid>/status` verification succeed!). Fail closed before `fork()` on error (removing only the newly created empty cgroup).
3. **Parent Calls `fork()`**:
   - Kernel forks child initially inheriting parent's `/down/manager` `css_set`.
4. **Child Sanitizes FDs, Enforces Privilege/Capability Drop & Signals Readiness Behind `gate_pipe`**:
   - Child runs strict async-signal-safe, zero-heap-allocation setup: clears signal mask, calls `setpgid(0, 0)`, calls `prctl(PR_SET_PDEATHSIG, SIGTERM)` + `getppid() != mgr_pid` race check.
   - Place reserved descriptors at fixed low FDs (`0,1,2` stdio, `3 = exec_wr` `O_CLOEXEC`, `4 = gate_rd` `O_CLOEXEC`, `5 = exec_fd` `O_CLOEXEC`, `6 = ack_wr` `O_CLOEXEC`) and close every descriptor `>= 7` via `close_range(7, UINT_MAX, 0)` + `/proc/self/fd` fallback **while still `uid == 0`** (before `setuid()` sets `!dumpable` and changes `/proc/self/fd` ownership to `root:root`; abort via `exec_wr` on incomplete cleanup).
   - For non-root targets (`uid != 0`), execute the exact Section 4.3 privilege/capability drop sequence: clear ambient capabilities (`PR_CAP_AMBIENT_CLEAR_ALL`) -> drop all bounding-set bits `0..=cap_last_cap` (`PR_CAPBSET_DROP`, while child still holds `CAP_SETPCAP`) -> apply `setgroups` -> `setgid` -> `setuid` -> clear `CapEff`/`CapPrm`/`CapInh` via `SYS_capset(_LINUX_CAPABILITY_VERSION_3)` (zeroing `CapInh`, which `setuid()` preserves) -> call **`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`**.
   - Execute child-side self-verification (`capget`, `PR_CAPBSET_READ` loop, `PR_CAP_AMBIENT_IS_SET` loop, `PR_GET_NO_NEW_PRIVS == 1`, `getuid/geteuid/getgid/getegid`). On any drop or self-check failure, write 4-byte `errno` (or `EPROTO`) to `exec_wr` and `_exit(127)` immediately without signaling `'R'` or reaching `execveat()`.
   - Write `1`-byte `'R'` to `ack_wr`, close `ack_wr`, and block in **`read(gate_rd, &b, 1)`**. No `execveat()`, socket binding, or child `fork()` occurs behind the gate.
5. **Parent Records `(PID, PGID, STARTTIME)` & Awaits Nonblocking `'R'`**:
   - Close child pipe/FD copies (`exec_fd`, `gate_rd`, `ack_wr`, `exec_wr`, child stdio) in parent, call `try_setpgid(child_pid, child_pid)`, open nonblocking `pidfd`, read `/proc/<child_pid>/stat` field 22 (`starttime`), and register `ack_rd`, `exec_rd`, `pidfd` in `Epoll` bounded by `PRE_GATE_TIMEOUT_MS` (aborting via `PendingPreGateAbort` on `'R'` timeout or early exit without blocking `epoll_wait()`).
6. **Parent Places Child into Service Cgroup (`cgroup.procs`)**:
   - Write ASCII decimal `"{child_pid}\n"` into `procs_fd` (`/sys/fs/cgroup/down/services/<SERVICE_ID>/cgroup.procs`).
   - Because the child is blocked in `read(gate_rd)` and single-threaded, moving `child_pid` before `'G'` guarantees 100% inheritance for every future thread, `fork()`, `setsid()`, or `setpgid()`.
7. **Parent Verifies Placement Readback AND `/proc/<child_pid>/status` Security State**:
   - Once `'R'` arrives on `ack_rd` and before unlocking `'G'`, read back and verify **both** containment **and** security invariants:
     1. `procs_fd` (`lseek(0)` + read) contains `child_pid`.
     2. `/proc/<child_pid>/cgroup` matches `0::/down/services/<SERVICE_ID>\n`.
     3. `events_fd` reports `populated 1`.
     4. `read_proc_starttime(child_pid)` still equals recorded `starttime` (excluding pre-attach exit race).
     5. For candidate `VerifiedConfined` units, parse `/proc/<child_pid>/status` and verify: `Uid` (`real=eff=saved=fs == target_uid != 0`), `Gid` (`== target_gid != 0`), `Groups` contains no `0` (`root`), `NoNewPrivs == 1`, and **`CapInh == CapPrm == CapEff == CapBnd == CapAmb == 0`**. Any mismatch aborts via `PendingPreGateAbort` (never releases `'G'`, never silently launches as `VerifiedConfined`).
8. **Parent Persists Durable `PHASE=forked` + Security Classification Metadata**:
   - Atomically update `/run/down/state/<SERVICE_ID>.meta` -> `PHASE=forked` with `PID`, `PGID`, `STARTTIME`, `CGROUP_PATH`, `CONTAINED=1`, **`CONFINEMENT_CLASS`**, `EFFECTIVE_UID`, `EFFECTIVE_GID`, `NO_NEW_PRIVS`, `CAPS_CLEARED`, and `EXEC_FCAPS_ABSENT` (via `.meta.tmp` + `renameat`).
9. **Parent Releases Execution Gate (`'G'`)**:
   - Write `1` byte `'G'` into `gate_wr` and close `gate_wr`.
   - Register `exec_rd`, `stdout_rd`, `stderr_rd`, `pidfd`, and `events_fd` (`EPOLLPRI | EPOLLERR`) in `Epoll`, arm `EXEC_CONFIRM_TIMEOUT_MS` (`2000 ms`), and return immediately to `epoll_wait()`.
10. **Child Unblocks and Executes Pinned Image (`execveat`)**:
    - Child receives `'G'`, closes `gate_rd` (`FD 4`), and invokes **`execveat(exec_fd, "", argv, envp, AT_EMPTY_PATH)`** (`__NR_execveat = 281` on `aarch64`) **already inside `/down/services/<SERVICE_ID>/`** with `exec_wr` (`FD 3`) and `exec_fd` (`FD 5`) closed atomically by kernel `O_CLOEXEC` (so zero manager, pipe, or cgroup descriptors survive `execveat()`).

### 3.2 Failure Window Analysis (All Required Launch Windows)

Every pre-gate error follows the existing sleep-free fail-closed abort path (`PendingPreGateAbort` monitored asynchronously via `Epoll` + `TimerFd`):

| Failure Window | Can `execveat()` Have Run? | Required Fail-Closed Action |
| :--- | :--- | :--- |
| **1. Cgroup creation failure** (`mkdirat`, `fstatfs`, `populated != 0`) | **No** (`fork()` not called) | If existing populated foreign cgroup found -> `Quarantined` (`[CGROUP_OCCUPIED]`); otherwise log error, drop `.meta` unused, transition `Starting -> Failed`. |
| **2. Pre-fork executable / `fgetxattr` / `fork()` failure** | **No** | If `fstat` (`S_ISUID\|S_ISGID`), `fgetxattr("security.capability")` (`>= 0` or unexpected error), or `/sys/fs/cgroup` permission check violates `VerifiedConfined`: never mark `VerifiedConfined` (downgrade to `UnverifiedNonRoot` / refuse verified launch); on `fork()`/`open` error `unlinkat(..., AT_REMOVEDIR)`, confirm `MANAGED_SOCKET == ENOENT`, remove `.meta`, transition `Failed`. |
| **3. Child pre-`'R'` capability drop / `PR_SET_NO_NEW_PRIVS` / FD sanitization / `PRE_GATE_TIMEOUT_MS` failure** | **No** (`'G'` never sent) | Child reports `errno` on `exec_wr` and exits without signaling `'R'`, or parent times out on `ack_rd`. Trigger `PendingPreGateAbort`: `drop(gate_wr)`, `SIGKILL` (`pidfd`/PID) + `cgroup.kill`, await reap + `populated 0`, remove empty cgroup and `.meta`, deny `VerifiedConfined` -> `Failed`/`Quarantined` (`[CAPABILITY_DROP_OR_NO_NEW_PRIVS_FAILED]`). |
| **4. PID / `starttime` read failure** | **No** (`'G'` never sent) | Trigger nonblocking `PendingPreGateAbort`: `drop(gate_wr)`, send `SIGKILL` (`pidfd`/PID) + write `"1"` to `kill_fd`, await `SIGCHLD`/`pidfd` reap + `populated 0`, remove empty cgroup and `.meta`. |
| **5. `cgroup.procs` write failure** | **No** (`'G'` never sent) | Trigger `PendingPreGateAbort`: `drop(gate_wr)`, `SIGKILL(pid)` + `cgroup.kill`, await async reap + `populated 0`, remove empty cgroup and `.meta`. Never release `'G'`. |
| **6. Placement or `/proc/<pid>/status` verification failure** (`/proc/<pid>/cgroup`, `populated`, `NoNewPrivs != 1`, non-zero `Cap*`, or unexpected `Groups` / `Uid`) | **No** (`'G'` never sent) | Trigger `PendingPreGateAbort`: never release `'G'`, `drop(gate_wr)`, `SIGKILL(pid)` + `cgroup.kill`, await reap + `populated 0` -> remove empty cgroup and `.meta`, log `ERROR` (`[SECURITY_VERIFICATION_FAILED]`, `Failed` or `Quarantined`). |
| **7. `PHASE=forked` `.meta` persistence failure** | **No** (`'G'` never sent) | Trigger `PendingPreGateAbort`: `drop(gate_wr)`, `cgroup.kill` + `SIGKILL`, await reap + `populated 0` -> remove empty cgroup and `.meta`, log `ERROR`. |
| **8. Gate release (`write('G')`) failure** | **No** (the child trampoline only proceeds past `read(gate_rd)` when `'G'` is read; `EPIPE` or error returns `0` / aborts child) | `write(gate_wr, b"G")` is a `1`-byte pipe write that either atomically delivers `'G'` or fails before delivering it (`EPIPE` when the child died early). On error, trigger `PendingPreGateAbort`: `drop(gate_wr)`, `cgroup.kill` + `SIGKILL`, monitor child exit + `populated 0`; remove cgroup/`.meta` only once confirmed pre-exec dead and `MANAGED_SOCKET == ENOENT` (or `Quarantined` on timeout). |
| **9. Manager crash BEFORE `'G'` release** | **No** | Child stays blocked on `read(gate_rd)` until kernel closes `gate_wr` on manager exit -> `EOF` -> child exits `_exit(127)` without `execveat()`. Child resides cleanly in `down/manager/` (`PHASE=launching`) or `down/services/<id>/` (`PHASE=forked`); BusyBox PID 1 reaps it. Restarted manager sees `PHASE=launching` or runs `cgroup.kill` + checks `populated 0` + removes empty cgroup and handles `.meta` per Section 6. |
| **10. Manager crash AFTER `'G'` release (even before `PHASE=running` write)** | **Yes / Possibly** | Because Step 6 pinned `child_pid` into `services/<id>/` **and** Step 8 committed `PHASE=forked` (`PID`, `STARTTIME`, `CGROUP_PATH`, `CONTAINED=1`, `CONFINEMENT_CLASS`, `NO_NEW_PRIVS`, `CAPS_CLEARED`, `EXEC_FCAPS_ABSENT`) **before** Step 9 wrote `'G'`, **zero untracked post-`'G'` window exists**. Restarted manager finds `services/<id>/` + `.meta`, kills entire cgroup via `cgroup.kill`, confirms `populated 0`, and executes Section 6 recovery strictly according to persisted `CONFINEMENT_CLASS`! |

---

## 4. Capability-Security Contract & Fail-Closed Classification

### 4.1 Why `USER != root` (`uid != 0`) Alone Does NOT Prove Anti-Escape Confinement

> **Security Correction Stated Explicitly**: A nonzero UID (`uid != 0`) with `# CONFIG_USER_NS is not set` is **necessary, NOT sufficient** for anti-escape cgroup confinement (`VerifiedConfined`). Under Linux kernel `6.18.7` (`security/commoncap.c` and `fs/exec.c`), an unprivileged `uid != 0` service can still bypass `/sys/fs/cgroup` permissions, escape its cgroup, tamper with supervisor state, or regain root privileges unless **capabilities, file capabilities, `PR_SET_NO_NEW_PRIVS`, groups, descriptors, and hierarchy ownership** are explicitly enforced and verified:
>
> 1. **`setuid()` Preserves `CapInh` and `CapBnd`**: In Linux `6.18.7` (`cap_emulate_setxuid`), transitioning `uid 0 -> nonzero` without `SECURE_KEEP_CAPS` clears `cap_effective`, `cap_permitted`, and `cap_ambient`, **but leaves `cap_inheritable` and `cap_bset` (capability bounding set) intact**.
> 2. **File Capabilities (`security.capability`) & Set-ID Binaries**: Even as `uid != 0`, `execve()` onto a binary carrying file capability xattrs (`security.capability`, supported on `tmpfs` via `CONFIG_TMPFS_XATTR=y` today and on `ext4` whenever `CONFIG_EXT4_FS_SECURITY=y` is enabled) or `S_ISUID`/`S_ISGID` mode bits can elevate `cap_permitted`, `cap_effective`, or `euid=0` unless prevented by both pre-exec inspection and `PR_SET_NO_NEW_PRIVS=1`.
> 3. **Ambient & Inherited Capabilities**: Non-zero `CapAmb` preserves capabilities across plain unprivileged `execve()`, and `CapEff`/`CapPrm` grants direct kernel privilege overrides without `uid == 0`.

### 4.2 Explicit Threat Analysis: Capabilities That Undermine Cgroup Containment

| Capability | Bit (`6.18.7`) | How It Breaks DOWN OS Cgroup Containment Even at `uid != 0` |
| :--- | :--- | :--- |
| **`CAP_SYS_ADMIN`** | `21` | Can mount/remount/move/unmount `cgroup2`, bind-mount over `/sys/fs/cgroup`, manipulate cgroupfs views, or bypass mount/namespace checks (`# CONFIG_USER_NS` does not disarm `CAP_SYS_ADMIN`). |
| **`CAP_DAC_OVERRIDE`** | `1` | Bypasses file R/W/X DAC checks (`inode_permission`); lets a non-root process open `0644 root:root` `/sys/fs/cgroup/cgroup.procs` `O_WRONLY` (`cgroup_procs_write_permission` uses `MAY_WRITE`), migrate itself out of `/down/services/<id>/`, or modify `/run/down/state/*.meta`. |
| **`CAP_DAC_READ_SEARCH`** | `2` | Bypasses directory traverse (`MAY_EXEC`) and read DAC checks; penetrates `0700 root:root` `/run/down/state/`, inspects supervisor metadata, or reads restricted descriptors/credentials. |
| **`CAP_SYS_PTRACE`** | `19` | Allows non-root processes to trace or write memory (`ptrace`, `process_vm_writev`) into `uid=0` processes (`down-svcmgr` inside `down/manager/` or `root` daemons), injecting arbitrary `execve()`/writes outside the service's cgroup. |
| **`CAP_KILL`** | `5` | Bypasses UID checks on signal delivery; allows a non-root service to send `SIGKILL`/`SIGTERM` to `down-svcmgr` or sibling daemons, defeating service isolation and crashing supervision during shutdown/recovery. |
| **`CAP_SETUID` / `CAP_SETGID`** | `7` / `6` | Re-acquires `uid=0`/`gid=0` or root supplementary groups, immediately defeating all `root:root` ownership on `/sys/fs/cgroup` and `/run/down/`. |
| **`CAP_SETPCAP`** | `8` | Modifies capability sets / `securebits` within permitted bounds. |
| **`CAP_SETFCAP`** | `31` | Stamps `security.capability` xattrs onto files on xattr-capable mounts (`tmpfs` `/run`/`/tmp` today) for post-exec privilege acquisition by descendants. |
| **`CAP_CHOWN` / `CAP_FOWNER`** | `0` / `3` | Alters file ownership/mode ACLs on shared runtime paths or sockets accessible to the service, breaking socket/ownership guarantees. |
| **`CAP_SYS_CHROOT` / `CAP_BPF` / `CAP_SYS_RAWIO` / `CAP_SYS_MODULE` / `CAP_NET_ADMIN` / `CAP_MAC_OVERRIDE` / `CAP_MAC_ADMIN`** | `18`, `39`, `17`, `16`, `12`, `32`, `33` | Enables rootfs filesystem view escapes, kernel/module tampering (`CAP_SYS_MODULE`, `CAP_SYS_RAWIO`), BPF attachment, or MAC bypass. |

**Contract Rule**: Rather than relying on brittle capability subsets, `VerifiedConfined` **drops and verifies ALL Linux capabilities (`0..=cap_last_cap`) across ALL FIVE sets** (`CapEff = CapPrm = CapInh = CapAmb = CapBnd = 0`).

### 4.3 Mandatory Capability, File-Capability & Privilege Contract (`VerifiedConfined`)

A service qualifies as **`VerifiedConfined`** (the **sole** classification enabling `anti_escape = true`) if and **ONLY** if ALL of the following invariants are **enforced AND actively verified** (never assumed):

1. **Non-Root UID/GID & Safe Supplementary Groups**:
   - Resolved manifest `uid != 0`, primary `gid != 0`, and **root group `0` is absent** from `supp_gids[]`.
   - Parent verifies live `/sys/fs/cgroup`, `down/`, `down/services/`, `<id>/`, `cgroup.procs` (`0644`), and `cgroup.kill` (`0200`) have `st_uid == 0`, `st_gid == 0`, and `(st_mode & 0o022) == 0` so no supplementary group can write cgroup control files or create sub-cgroups.
2. **Executable File-Capability & SUID/SGID Inspection + Pinned Execution**:
   - Parent opens `EXEC` once via `openat(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` (`exec_fd`) before `fork()`.
   - Verifies `fstat(exec_fd)`: `S_ISREG(mode)` and `(mode & (S_ISUID | S_ISGID)) == 0`.
   - Calls `fgetxattr(exec_fd, "security.capability", buf, size)` (`SYS_fgetxattr = 10` on `aarch64`):
     - `-ENODATA` confirms no file-capability xattr exists on the executable.
     - `-EOPNOTSUPP` (e.g., current `ext4` under `# CONFIG_EXT4_FS_SECURITY is not set`, where `fs/ext4/xattr.c` compiles out `ext4_xattr_security_handler` and `security/commoncap.c` `get_vfs_caps_from_disk` treats `-EOPNOTSUPP` identically to no xattrs) confirms the filesystem cannot supply `security.capability` xattrs.
     - **Any `n >= 0` return (`security.capability` present, e.g., on `CONFIG_TMPFS_XATTR=y` mounts or a future `CONFIG_EXT4_FS_SECURITY=y` kernel) or any unexpected `fgetxattr` error (`EACCES`, `EIO`, `ERANGE`, `EOVERFLOW`)**: NEVER grants `VerifiedConfined` — marks unit **`UnverifiedNonRoot`** (or aborts pre-exec with `[UNVERIFIED_NONROOT_FILE_CAPS]` if strict verified confinement is configured).
   - Child executes **`execveat(exec_fd, "", argv, envp, AT_EMPTY_PATH)`** (`__NR_execveat = 281` on `aarch64`) using the exact verified `exec_fd`, closing the pathname-swap TOCTOU window between `fgetxattr()` and `execve()`! *(If a unit binary is non-regular or lacks read-openability for `exec_fd` audit, `VerifiedConfined` is refused -> `UnverifiedNonRoot` / pre-exec fail.)*
3. **All Five Capability Sets Dropped & Verified Zero**:
   - `Effective (CapEff) == 0`
   - `Permitted (CapPrm) == 0`
   - `Inheritable (CapInh) == 0`
   - `Ambient (CapAmb) == 0`
   - `Bounding (CapBnd) == 0` across every bit `0..=cap_last_cap` (read dynamically by parent from `/proc/sys/kernel/cap_last_cap`, falling back to `PR_CAPBSET_READ` probing until `-EINVAL`; currently `CAP_LAST_CAP = 40` on kernel `6.18.7`).
4. **Irreversible `PR_SET_NO_NEW_PRIVS = 1`**:
   - Child invokes `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` (`errno` fail-closed on non-zero return). Kernel `fs/exec.c` sets `LSM_UNSAFE_NO_NEW_PRIVS` irreversibly across the process and all future `fork()`/`clone()`/`execve()` descendants, neutralizing any post-exec SUID/SGID or `security.capability` binary on disk (`commoncap.c` clamps `cap_permitted` against `old->cap_permitted == 0` and resets `euid = uid`, `egid = gid`).
5. **Exact Async-Signal-Safe Privilege-Transition Ordering (Child Pre-`'R'` -> Parent Pre-`'G'`)**:
   - All FD sanitization (`close_range(7, UINT_MAX, 0)` + `/proc/self/fd` fallback) executes **before `setuid()`** while `uid == 0` (preventing `!dumpable` `root`-owned `/proc/self/fd` `-EACCES`).
   - Exact capability/credential drop order:
     1. `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)` *(clears `CapAmb` while `Prm`/`Inh` preserve kernel invariants)*.
     2. `for cap in 0..=cap_last_cap { prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) }` *(MUST execute while child retains `CAP_SETPCAP` before `setuid()`; fails closed if any bit fails to drop)*.
     3. `setgroups(supp_gids)` -> `setgid(gid)` -> `setuid(uid)` *(drops supplemental groups while privileged, primary GID before `CAP_SETGID` loss, and real/effective/saved UID; clears `Permitted`, `Effective`, `Ambient` without `SECURE_KEEP_CAPS`)*.
     4. `SYS_capset(_LINUX_CAPABILITY_VERSION_3, { effective: 0, permitted: 0, inheritable: 0 })` *(explicitly zeroes `CapInh`, which `setuid()` does NOT clear)*.
     5. `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
     6. Child self-verification (`SYS_capget`, `PR_CAPBSET_READ` loop, `PR_CAP_AMBIENT_IS_SET` loop, `PR_GET_NO_NEW_PRIVS == 1`, `getuid/geteuid/getgid/getegid`) -> sends `'R'` on `ack_wr` -> blocks on `gate_rd`.
   - Parent verification **before releasing `'G'`**: parses `/proc/<child_pid>/status` and independently confirms `Uid`, `Gid`, `Groups` (`0` absent), `NoNewPrivs == 1`, `CapInh == 0`, `CapPrm == 0`, `CapEff == 0`, `CapBnd == 0`, `CapAmb == 0`.
6. **Mount & FD Hygiene + Non-Delegation**:
   - `# CONFIG_USER_NS is not set` verified so the service cannot create user namespaces or nested cgroup mounts.
   - All cgroup/runtime/meta descriptors carry `O_CLOEXEC`, `FD >= 7` closed before `'R'`, `gate_rd` closed before `execveat()`, and `exec_wr`/`exec_fd` closed atomically by kernel `O_CLOEXEC` at `execveat()`, leaving **zero** cgroup or manager FDs in the running service.
   - Every hierarchy directory remains non-delegated `0755 root:root` (`0644 root:root` `cgroup.procs`, `0200 root:root` `cgroup.kill`); non-root child writes to any `cgroup.procs`, `cgroup.kill`, or `mount()` fail atomically with `-EACCES`/`-EPERM`.

### 4.4 Explicit Four-Class Fail-Closed Security Classification

| Security Class | `.meta` Token (`CONFINEMENT_CLASS`) | `anti_escape` | Exact Verification Requirements | Post-`execve()` Socket Reclamation & Auto-Restart Eligible (Once `TreeTerminatedVerified`)? |
| :--- | :--- | :--- | :--- | :--- |
| **A. `VerifiedConfined`** | `verified_confined` | **`true`** | **ALL** Section 4.3 invariants verified (`CONTAINED=1`, `# CONFIG_USER_NS is not set`, `uid != 0`, `gid != 0`, no group `0`, `/sys/fs/cgroup` `root:root` `(mode & 0o022)==0`, pinned `exec_fd` regular + no `SUID`/`SGID`/`security.capability`, `PR_SET_NO_NEW_PRIVS=1`, `CapEff=Prm=Inh=Amb=Bnd=0` verified by both child and parent `/proc/<pid>/status` pre-`'G'`, clean FD sanitize, `CONFINEMENT_CLASS=verified_confined` intact in `.meta`). | **Yes** *(strictly after M3.3.3D passes all 5 `TreeTerminatedVerified` gates + QEMU acceptance)* |
| **B. `CooperativeRoot`** | `cooperative_root` | **`false`** | `USER=root` (`uid == 0`, `gid == 0`, or root group) placed in `/down/services/<id>/` without verified full capability/mount isolation (e.g., [`down-logd.service`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service)). Catches accidental `setsid()` orphans for cooperative code, **but** retained `CAP_DAC_OVERRIDE`/`CAP_SYS_ADMIN` can escape ancestor `cgroup.procs`. | **NO** — fail closed to `Quarantined` (`[ROOT_CONTAINMENT_UNSANDBOXED]`), retaining `.meta` and any `MANAGED_SOCKET` |
| **C. `UnverifiedNonRoot`** | `unverified_nonroot` | **`false`** | `uid != 0` service where **ANY** Section 4.3 property failed verification or is unverified: `security.capability` or `S_ISUID`/`S_ISGID` on `EXEC`, unverified/non-zero capability bit in `Eff`/`Prm`/`Inh`/`Amb`/`Bnd`, `NO_NEW_PRIVS != 1`, group `0` or writable cgroup dir, missing/corrupt persisted security metadata after restart, or non-confining manifest opt-out. Never silently upgraded from UID alone! | **NO** — identical conservative policy to `CooperativeRoot`: retain `.meta` & sockets, transition to `Quarantined` (`[UNVERIFIED_NONROOT_SECURITY]`) |
| **D. `Uncontained`** | `uncontained` | **`false`** | Cgroup v2 unmounted (`DisabledFallbackPhase1`), pre-`'G'` placement or readback verification failed, cgroup lost mid-run (`MISSING_CGROUP`), `D`-state/timeout/`rmdir` `-EBUSY`, or corrupt `.meta`. | **NO** — strict Phase 1 `Quarantined` (`[PROCESS_TREE_UNVERIFIED_PHASE1]`) preserving `.meta` & sockets |

> **Current Daemons Honest Boundary**: [`down-logd.service`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service) currently runs as `USER=root` (`CooperativeRoot`) and therefore **does not** qualify for unattended `MANAGED_SOCKET` reclamation until migrated off `uid=0` (e.g. a dedicated `_down-logd` account passing all Section 4.3 checks into `VerifiedConfined`). All future unprivileged daemons (`down-netd`, `down-inputd`, `down-displayd`, `down-audiod`, `down-mediad`, `down-tv-ui`) MUST satisfy every Section 4.3 check to earn `VerifiedConfined`.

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

Moving from Phase 1 fail-closed quarantine to automated post-`execve()` restarts and `MANAGED_SOCKET` reclamation requires proving BOTH **`TreeTerminatedVerified`** AND **`ConfinementClass::VerifiedConfined`** (`anti_escape = true` only after every Section 4.3 security contract check is verified and persisted):

- **`TreeTerminatedVerified` alone does NOT authorize socket reclamation**: Even when `cgroup.kill` + `populated 0` + empty `cgroup.procs` + `rmdir == 0` succeed, an escaped ancestor migration by a `CooperativeRoot` **or** `UnverifiedNonRoot` process cannot be ruled out.
- **`UnverifiedNonRoot` === `CooperativeRoot` Fail-Closed Equivalence**: Unverified non-root services follow the **exact same conservative socket-reclamation and restart policy** as unsandboxed root services — retain `.meta` and any `MANAGED_SOCKET`, refuse automatic restarts, and enter `Quarantined`.

| Outcome After Child Termination / Recovery | `.meta` Deletion Authorized? | `MANAGED_SOCKET` `unlinkat()` Authorized? | Automated `Restarting` / `Stopped` Authorized? | Fallback State If Condition Fails |
| :--- | :--- | :--- | :--- | :--- |
| **Execution NEVER occurred** (`PHASE=launching`, Case A/B pre-`'G'`, pre-gate cap/NoNewPrivs abort, Outcome B 4-byte `errno`, cgroup empty + removed) | **Yes**, ONLY if `MANAGED_SOCKET == ENOENT` | **No** (if socket unexpectedly exists, foreign owner suspected!) | **Yes** (if `MANAGED_SOCKET == ENOENT` and fail was not permanent policy denial -> `Failed` / backoff `Restarting`) | `Quarantined` `[UNOWNED_MANAGED_SOCKET]` |
| **Post-`execve()` `CONTAINED=1` + `CONFINEMENT_CLASS=verified_confined` (`anti_escape=true`) + `TreeTerminatedVerified`** (all 5 checks + `rmdir == 0`) | **Yes** | **Yes** (`unlinkat(run_dirfd, name, 0)` safe after empty cgroup removal!) | **Yes** (`Stopped` on `STOP`/`never`; `Failed` -> `Restarting` per `RESTART_POLICY` & `RESTART_LIMIT`) | If `D`-state / `rmdir` fails or runtime class downgraded -> retain `.meta` + socket -> `Quarantined` |
| **Post-`execve()` `CONTAINED=1` + `CONFINEMENT_CLASS=cooperative_root` (`anti_escape=false`) + `TreeTerminatedVerified`** | **NO** (Retained; sole override: authenticated `RESET` + `ACK_UNVERIFIED_TREE=1` when `MANAGED_SOCKET == ENOENT`) | **NO** (`MANAGED_SOCKET` NEVER auto-unlinked) | **NO** (`Quarantined` — root units cannot claim anti-escape isolation) | `Quarantined` (`[ROOT_CONTAINMENT_UNSANDBOXED]`) |
| **Post-`execve()` `CONTAINED=1` + `CONFINEMENT_CLASS=unverified_nonroot` (`anti_escape=false`) + `TreeTerminatedVerified`** | **NO** (Retained; sole override: authenticated `RESET` + `ACK_UNVERIFIED_TREE=1` when `MANAGED_SOCKET == ENOENT`) | **NO** (`MANAGED_SOCKET` NEVER auto-unlinked) | **NO** (`Quarantined` — treats `UnverifiedNonRoot` identically to `CooperativeRoot`) | `Quarantined` (`[UNVERIFIED_NONROOT_SECURITY]`) |
| **Cgroup v2 Unavailable / `Uncontained` / Degraded Mid-Run / Missing Cgroup / Missing or Corrupt Security Metadata / Corrupt `.meta`** | **NO** (Retained; corrupt `.meta` requires manual cleanup; valid uncontained `.meta` requires `RESET` + `ACK_UNVERIFIED_TREE=1` when `MANAGED_SOCKET == ENOENT`) | **NO** (`MANAGED_SOCKET` NEVER auto-unlinked) | **NO** (`Quarantined`) | `Quarantined` (`[PROCESS_TREE_UNVERIFIED_PHASE1]` / `[CORRUPT_SECURITY_METADATA]`) |

### 6.2 Persisted Security Metadata & Manager Restart Recovery Contract

A restarted `down-svcmgr` **MUST NEVER infer `VerifiedConfined` (`anti_escape = true`) from `UID != 0` or manifest `USER != root` alone** (the child process may already have exited, or its manifest/binary on disk may have changed since launch).

- **Required Security Fields Persisted Atomically in `/run/down/state/<SERVICE_ID>.meta`** (at `PHASE=forked`, preserved into `PHASE=running` under `0700 root:root` `state_dirfd`):
  - `CONTAINED=0|1`
  - `CONFINEMENT_CLASS=verified_confined|cooperative_root|unverified_nonroot|uncontained`
  - `EFFECTIVE_UID=<u32>`
  - `EFFECTIVE_GID=<u32>`
  - `NO_NEW_PRIVS=0|1` *(parent-verified `/proc/<pid>/status` `NoNewPrivs == 1` pre-`'G'`)*
  - `CAPS_CLEARED=0|1` *(parent-verified `/proc/<pid>/status` `CapEff=CapPrm=CapInh=CapAmb=CapBnd=0` pre-`'G'`)*
  - `EXEC_FCAPS_ABSENT=0|1` *(pre-fork `fstat` SUID/SGID `0` & `fgetxattr("security.capability")` `-ENODATA`/`-EOPNOTSUPP` + pinned `execveat`)*
- **Restart Validation Invariant**: `VerifiedConfined` recovers ONLY when **ALL** fields are present, parse cleanly, AND agree (`CONTAINED=1`, `CONFINEMENT_CLASS=verified_confined`, `EFFECTIVE_UID != 0`, `EFFECTIVE_GID != 0`, `NO_NEW_PRIVS=1`, `CAPS_CLEARED=1`, `EXEC_FCAPS_ABSENT=1` — AND if a live survivor PID matches `(pid, starttime)` in `/proc/<pid>/status` before `cgroup.kill`, live `/proc/<pid>/status` also confirms `NoNewPrivs == 1` and all 5 `Cap* == 0`!). **Any missing field, unrecognized token, or internal contradiction fails closed immediately** (`[MISSING_SECURITY_CLASSIFICATION]` / `[CORRUPT_SECURITY_METADATA]`).

### 6.3 Recovery Edge-Case Decision Table (Manager Crash / Restart / Security Anomaly)

| Recovery Case | Observation on Manager Restart or Runtime | Exact Required Action |
| :--- | :--- | :--- |
| **1. Manager crashed during active service run / `Stopping`** | `.meta` exists (`forked`/`running`, `CONTAINED=1`) **AND** `down/services/<id>/` exists (`populated 1` or `0`). | Move manager to `down/manager/`. Write `"1"` to `<id>/cgroup.kill` immediately, monitor `<id>/cgroup.events` asynchronously in `Epoll` (`EPOLLPRI`) + `CGROUP_DRAIN_TIMEOUT_MS`. Wait for `TreeTerminatedVerified` (`rmdir == 0`). If `D`-state timeout -> `Quarantined` (`[CGROUP_NOT_EMPTY]`). Once `TreeTerminatedVerified`: **reclaim `MANAGED_SOCKET` & delete `.meta` & advance ONLY if persisted `.meta` satisfies the complete `VerifiedConfined` invariant (`CONFINEMENT_CLASS=verified_confined` + all security flags `1` + non-zero UID/GID)**. For `CooperativeRoot` or `UnverifiedNonRoot` -> retain `.meta` & any socket -> **`Quarantined`**. |
| **2. Cgroup exists WITHOUT `.meta` (`down/services/<id>/` present, `.meta == Absent`)** | Could be crash right before `.meta` creation or external tampering. | If `populated 1`: write `"1"` to `<id>/cgroup.kill`, wait asynchronously for `populated 0` + empty `cgroup.procs` + `rmdir`. Because `.meta` was absent, security classification and `MANAGED_SOCKET` ownership cannot be verified -> **retain any `MANAGED_SOCKET`** and transition to **`Quarantined`** (`[ORPHANED_CGROUP_WITHOUT_META]`). If `populated 0` and `MANAGED_SOCKET == ENOENT` -> `rmdir` cleanup cleanly; if `MANAGED_SOCKET` present -> **Case H** `Quarantined` (`[UNOWNED_MANAGED_SOCKET]`). |
| **3. `.meta` exists WITHOUT matching cgroup (`CONTAINED=1`, `down/services/<id>/` missing)** | Cgroup was deleted externally or `cgroup2` hierarchy lost/remounted. | Containment history is broken! Fall back fail-closed to Phase 1: check `(pid, starttime)` in `/proc/<pid>/stat` (stop ONLY if `starttime` matches; **never** signal recycled PIDs), retain `.meta` + any `MANAGED_SOCKET`, transition to **`Quarantined`** (`[MISSING_CGROUP_FOR_CONTAINED_META]`). |
| **4. PID reuse + stale `.meta`** | `rec.pid` exists in `/proc` with `actual_st != rec.starttime`. | Never signal `rec.pid` via `kill(pid)` or `pidfd`. If `CONTAINED=1` and `services/<id>/` exists: `cgroup.kill` hits **only** processes in `/down/services/<id>/` (cannot touch recycled PID outside `<id>`!). Verify `TreeTerminatedVerified` first; **only clean `.meta` / reclaim socket if persisted security contract in `.meta` proves `VerifiedConfined`** (if `CooperativeRoot`/`UnverifiedNonRoot`/incomplete -> retain `.meta` + socket -> `Quarantined`). Without intact cgroup -> Case G `Quarantined`. |
| **5. Corrupt `.meta` or Corrupt Security Classification (`Case F`)** | Unparseable `.meta`, bad `SERVICE_ID`, unknown/contradictory `CONFINEMENT_CLASS` (e.g., `verified_confined` with `CAPS_CLEARED=0` or `EFFECTIVE_UID=0`). | Run `cgroup.kill` if `services/<id>/` has `populated 1` + `rmdir` when empty so no orphaned process leaks, **ALWAYS retain corrupt `.meta` and any `MANAGED_SOCKET`**, and transition to **`Quarantined`** (`[CORRUPT_STATE_META]` / `[CORRUPT_SECURITY_METADATA]`). Require manual inspection before `RESET`. |
| **6. Missing Security Classification in `.meta`** | Valid-looking legacy or partial `.meta` with `CONTAINED=1`, `EFFECTIVE_UID != 0` (or omitted), **missing** `CONFINEMENT_CLASS` or `NO_NEW_PRIVS`/`CAPS_CLEARED`/`EXEC_FCAPS_ABSENT`. | **Never infer `VerifiedConfined` from `EFFECTIVE_UID != 0`!** Kill surviving cgroup (`cgroup.kill` + `populated 0` + `rmdir`) if present, downgrade classification strictly to **`UnverifiedNonRoot`**, **retain `.meta` and any `MANAGED_SOCKET`**, emit `ERROR "[MISSING_SECURITY_CLASSIFICATION]"`, and transition to **`Quarantined`**. |
| **7. `/sys/fs/cgroup` unavailable at boot or fails mid-run (`Uncontained`)** | Mount fails at boot (`ContainmentMode::DisabledFallbackPhase1`), or `EIO`/`ENOENT`/`EROFS` mid-run. | **Boot**: log `ERROR "[CGROUP2_UNAVAILABLE]"`, keep BusyBox + `down-svcmgr` operational in strict Phase 1 quarantine mode (no auto post-exec restarts, no socket unlink). **Mid-run**: mark affected units `Uncontained` (`CONTAINED=0`), never unlink sockets, fail closed to `Quarantined` on exit. |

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
| **`down_svcmgr::sys`** | Isolated `unsafe` zero-dependency POSIX/Linux FFI for: `fstatfs` (`CGROUP2_SUPER_MAGIC = 0x6367_7270` verified via compile-time `_Static_assert`), `mkdirat`, `unlinkat(..., AT_REMOVEDIR)`, `lseek`, `mount`; capability preparation/verification (`SYS_capget`/`SYS_capset` `_LINUX_CAPABILITY_VERSION_3`, `prctl` `PR_CAPBSET_READ`/`PR_CAPBSET_DROP`/`PR_SET_NO_NEW_PRIVS`/`PR_GET_NO_NEW_PRIVS`/`PR_CAP_AMBIENT`, `/proc/sys/kernel/cap_last_cap`); file-capability inspection (`SYS_fgetxattr` `"security.capability"` + `fstat` SUID/SGID check); and pinned `SYS_execveat(..., AT_EMPTY_PATH)`. |
| **`down_svcmgr::cgroup`** | Cgroup hierarchy discovery, mount & ownership verification (`uid=0:gid=0`, `(mode & 0o022)==0`), `down/manager` self-placement, `available_controllers` parsing, root-owned `services/<id>` lifecycle (`O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC`), pre-`'G'` `cgroup.procs` write + 4-part readback verification, `cgroup.kill` dispatch, `cgroup.events` (`[u8; 256]` stack read) + `cgroup.procs` (`[u8; 4096]` stack read) drain validation, atomic `rmdir`, manager restart subtree enumeration, `ContainmentMode` Phase 1 fallback, and deterministic `#[cfg(test)]` fault-injection hooks (`CgroupFaultConfig`, custom test root dir). |
| **`down_svcmgr::process`** | Enforce Steps 1–10 pre-`'G'` launch sequence: pre-fork `exec_fd` opening + `fstat`/`fgetxattr("security.capability")` check, async-signal-safe child privilege/capability drop (`FD >= 7` sanitize while `uid==0` -> `PR_CAP_AMBIENT_CLEAR_ALL` -> `PR_CAPBSET_DROP` -> `setgroups`/`setgid`/`setuid` -> `SYS_capset` zeroes -> `PR_SET_NO_NEW_PRIVS=1` -> child self-check -> `'R'` `ack_pipe`), nonblocking parent `/proc/<pid>/status` verification (`Uid`, `Gid`, `Groups`, `NoNewPrivs == 1`, zero `CapEff`/`CapPrm`/`CapInh`/`CapAmb`/`CapBnd`) before `'G'`, `execveat(exec_fd)` launch, and deterministic `#[cfg(test)]` fault-injection hooks for failed cap-drop, failed `NO_NEW_PRIVS`, file-cap detection, and unexpected capabilities. |
| **`down_svcmgr::state` & `manager`** | Introduce `ConfinementClass` (`VerifiedConfined`, `CooperativeRoot`, `UnverifiedNonRoot`, `Uncontained`), extend `StateMetaRecord` serialization & strict validation (`CONFINEMENT_CLASS`, `EFFECTIVE_UID`, `EFFECTIVE_GID`, `NO_NEW_PRIVS`, `CAPS_CLEARED`, `EXEC_FCAPS_ABSENT`) failing closed on missing/corrupt security classification without inferring from UID, attach `ServiceCgroup` inside `UnitSlot`, wire `TOKEN_CGROUP_EVENTS_BASE` + `ack_rd` into `DownSvcmgr` `Epoll` dispatch, and authorize post-`execve()` `.meta` deletion / `MANAGED_SOCKET` unlink / restarts **only** when BOTH `TreeTerminatedVerified` AND `ConfinementClass::VerifiedConfined` hold. Required M3.3.3D test suites cover privileged/file-cap non-root executables, unexpected capability acquisition, failed drop/no-new-privs injection, missing/corrupt persisted security metadata, and refusal of unattended socket reclamation for unverified units. |

---

## 9. Complete Test & Failure-Injection Matrix (Cases A–AD)

Every test distinguishes **host unit tests** (deterministic filesystem/proc/xattr/fault-injection verification in temp dirs; proves parser, state machine, `.meta` security serialization/recovery, cap-drop/no-new-privs abort invariants, and fail-closed logic) from **QEMU ARM64 Linux `6.18.7` integration tests** (required to prove genuine kernel semantics: `cset` inheritance, `setsid()`/`setpgid()` confinement, real `PR_CAPBSET_DROP`/`SYS_capset`/`PR_SET_NO_NEW_PRIVS=1` enforcement, `tmpfs` `security.capability` detection/suppression, unprivileged `-EACCES`, `cgroup.kill`, `kill_seq`, `EPOLLPRI`, and `rmdir` `-EBUSY`).

| ID | Scenario Tested | Verification Tier | Expected Invariant / Kernel Verification |
| :--- | :--- | :--- | :--- |
| **A** | Normal service launch & cgroup placement | Host + **QEMU** | Unit enters `down/services/<id>/`, `cgroup.events` = `populated 1`, `PHASE=running` `.meta` records `CONTAINED=1` + exact verified `CONFINEMENT_CLASS`. |
| **B** | Forked child remains gated until placement & security checks succeed | Host + **QEMU** | Holding parent pre-`'G'` confirms `/proc/<pid>/cgroup`, `/proc/<pid>/status` (`NoNewPrivs=1`, `Cap*=0`), and `PHASE=forked` `.meta` all commit *before* `execveat()`. |
| **C** | Descendant inherits cgroup membership (and `NoNewPrivs=1` / zero caps) | **QEMU** | Subprocess spawned by `VerifiedConfined` service stays in `down/services/<id>/cgroup.procs` and inherits `NoNewPrivs: 1` + zero capability sets. |
| **D** | Descendant calls `setsid()` | **QEMU** | PGID/SID changes, yet descendant stays inside `down/services/<id>/cgroup.procs` and dies on `cgroup.kill`. |
| **E** | Descendant calls `setpgid()` | **QEMU** | Independent PGID remains confined in `down/services/<id>/` and dies on `cgroup.kill`. |
| **F** | Multi-level forked descendants (grandchild / orphan reparented to PID 1 or subreaper) | **QEMU** | Intermediate parent exits (`kill -9`), orphan continues inside `down/services/<id>/` until `cgroup.kill`. |
| **G** | Verified-confined non-root service (`VerifiedConfined`) attempts to write ancestor `cgroup.procs` | **QEMU** | With `uid != 0`, zero caps across all 5 sets, `NO_NEW_PRIVS=1`, and `0644 root:root`, writing `/sys/fs/cgroup/cgroup.procs` or `down/services/cgroup.procs` returns `-EACCES`; service remains confined. *(Unverified `USER=root` remains documented as `CooperativeRoot`.)* |
| **H** | Verified-confined non-root service attempts self-migration (`clone(CLONE_NEWUSER)`, `capset` raise, `mount`, or sibling write) | **QEMU** | All fail (`EINVAL`/`EPERM`/`EACCES`); `FD >= 3` check inside running child proves zero inherited cgroup/manager FDs leaked across `execveat()`. |
| **I** | Manager crash (`SIGKILL`) before `'G'` gate release | Host (mock) + **QEMU** | Child dies on `gate_pipe` `EOF` before `execveat()`; restarted manager kills any residual child, checks `populated 0`, cleans empty cgroup and `.meta`. |
| **J** | Manager crash (`SIGKILL`) immediately after `'G'` release | Host + **QEMU** | Process already pinned in `down/services/<id>/` with `PHASE=forked` & persisted security classification; restarted manager runs `cgroup.kill`, drains `populated 0`, recovers without duplicates. |
| **K** | Main PID exits while `setsid()` descendants remain | Host (fault) + **QEMU** | `waitpid` reaps main PID, `cgroup.events` stays `populated 1` -> unit does **not** enter `Stopped` or unlink sockets until `cgroup.kill` drains tree to `populated 0`. |
| **L** | `cgroup.kill` terminates entire service tree | **QEMU** | Single write `"1"` kills parent, threads, and escaped grandchildren across sessions/process groups. |
| **M** | Empty `cgroup.procs` + `populated 0` + `rmdir` gate (`VerifiedConfined` only) | Host + **QEMU** | Verified `cgroup.events` `populated 0` **AND** empty `cgroup.procs` **AND** `rmdir == 0` authorizes post-exec `.meta` cleanup and `MANAGED_SOCKET` unlink **only** when `CONFINEMENT_CLASS == verified_confined` (`anti_escape=true`). |
| **N** | Manager restart & live cgroup recovery | Host + **QEMU** | Manager moves to `down/manager/`, kills residual `services/<id>/` trees, preserves manager immunity, and enforces persisted `CONFINEMENT_CLASS` cleanly. |
| **O** | Corrupt `.meta` or missing `.meta` with populated cgroup | Host + **QEMU** | Corrupt `.meta`: retains `.meta` & sockets -> `Quarantined`. Missing `.meta` + populated cgroup: `cgroup.kill` + retains any socket -> `Quarantined`. |
| **P** | Cgroup filesystem unavailable (`/sys/fs/cgroup` unmounted / `EIO`) | Host + **QEMU** | Falls back cleanly to Phase 1 `Uncontained` `Quarantined` without boot failure (`BusyBox` console stays up) and never unlinks sockets. |
| **Q** | Requested controller unavailable (`pids` / `cfs_bandwidth`) | Host + **QEMU** | Gracefully skips/rejects unavailable optional controllers without crashing containment; explicit error on required limit misconfiguration. |
| **R** | Cgroup creation, `cgroup.procs` write, and `rmdir` `EBUSY` failures | Host (fault injection) | `mkdir` fail -> pre-fork abort; `procs` write fail -> `PendingPreGateAbort`; `rmdir EBUSY` -> blocks socket/meta cleanup -> `Quarantined`. |
| **S** | Concurrent `fork()`/`clone()` storm during `cgroup.kill` | **QEMU** | Spawning rapid fork loop while manager calls `cgroup.kill` + `EPOLLPRI` + `rmdir` confirms kernel `kill_seq` catches forks cleanly with zero leak past `populated 0`. |
| **T** | Repeated launch -> stop -> crash -> restart cycles (`>= 20` cycles) | Host + **QEMU** | Verifies zero leaked FDs, zero lingering empty cgroups under `down/services/`, zero stale `.meta` or leaked memory (`Pss`). |
| **U** | Non-root service with zero capabilities (`VerifiedConfined`) end-to-end | Host + **QEMU** | Inspecting `/proc/<pid>/status` confirms `Uid != 0`, `Gid != 0`, `NoNewPrivs: 1`, `CapInh/CapPrm/CapEff/CapBnd/CapAmb == 0000000000000000`, `CONFINEMENT_CLASS=verified_confined`, and safe post-`TreeTerminatedVerified` `MANAGED_SOCKET` unlink. |
| **V** | Non-root executable carrying file capabilities (`security.capability` on `tmpfs` / mock FS or `S_ISUID`/`S_ISGID`) | Host (mock xattr/`fstat`) + **QEMU** (`tmpfs` `CONFIG_TMPFS_XATTR=y`) | Pre-fork `fgetxattr("security.capability")` / `fstat` detects elevated binary before `fork()`: NEVER receives `VerifiedConfined` (downgraded to `UnverifiedNonRoot` / pre-exec refused), pinned `execveat(exec_fd)` stops mid-launch disk swap, and `NO_NEW_PRIVS=1` prevents any elevation. |
| **W** | `VerifiedConfined` non-root service attempts cgroup ancestor migration and elevated sub-exec | **QEMU** | Direct write to `/sys/fs/cgroup/cgroup.procs` or `/sys/fs/cgroup/down/services/cgroup.procs` fails `-EACCES`, and executing a helper on `tmpfs` carrying `security.capability` under `PR_SET_NO_NEW_PRIVS=1` acquires zero capabilities (`CapEff=0`). |
| **X** | Non-root service with unexpected `CapEff` (or `CapPrm`/`CapInh`/`CapBnd`) during pre-`'G'` check | Host (fault/proc mock) + **QEMU** | Parent `/proc/<pid>/status` parser (or child self-check) detects non-zero `CapEff` before `'G'` release -> `PendingPreGateAbort` kills child before `execveat()`, cleans empty cgroup, denies `VerifiedConfined`. |
| **Y** | Non-root service with unexpected `CapAmb` (`PR_CAP_AMBIENT`) pre-`'G'` | Host (fault/proc mock) + **QEMU** | Child pre-`'R'` self-check or parent `/proc/<pid>/status` parser detects `CapAmb != 0` -> aborts strictly before `'G'`, never runs `execveat()`, denies `VerifiedConfined`. |
| **Z** | Failed capability-drop operation (`PR_CAPBSET_DROP`, `PR_CAP_AMBIENT_CLEAR_ALL`, or `SYS_capset` failure) | Host (fault injection) | Simulated/injected failure returns errno via `exec_wr` and aborts pre-`'G'` (`Failed` / `Quarantined` `[CAPABILITY_DROP_FAILED]`); child never advances to `'R'` or `execveat()`, and unit never degrades silently into `VerifiedConfined`. |
| **AA** | Failed `PR_SET_NO_NEW_PRIVS` operation (`prctl` error or `NoNewPrivs: 0` in `/proc/<pid>/status`) | Host (fault injection) | Pre-`'G'` check fails closed, kills child via `PendingPreGateAbort` without `execveat()`, cleans empty cgroup & `.meta`, refuses `VerifiedConfined`. |
| **AB** | Manager restart with missing security metadata (`CONTAINED=1`, `EFFECTIVE_UID != 0`, omitted `CONFINEMENT_CLASS` / security booleans) | Host + **QEMU** | Restarted manager refuses to infer `VerifiedConfined` from `UID != 0`; treats as `UnverifiedNonRoot`, kills active cgroup if present, retains `.meta` and any `MANAGED_SOCKET` -> `Quarantined` (`[MISSING_SECURITY_CLASSIFICATION]`). |
| **AC** | Corrupt persisted security classification (unknown `CONFINEMENT_CLASS` or contradiction e.g. `verified_confined` + `CAPS_CLEARED=0` / `EFFECTIVE_UID=0`) | Host | Fails closed into `Quarantined` (`[CORRUPT_SECURITY_METADATA]`), kills live cgroup if present, retains corrupt `.meta` and any `MANAGED_SOCKET`, blocks automatic restart. |
| **AD** | Socket reclamation & post-exec restart attempt on an `UnverifiedNonRoot` (and `CooperativeRoot`) unit after `TreeTerminatedVerified` | Host + **QEMU** | Even after `cgroup.kill` + `populated 0` + empty `cgroup.procs` + `rmdir == 0`, manager retains `MANAGED_SOCKET` and `.meta`, refuses unattended unlink & restart, and enters `Quarantined` (`[UNVERIFIED_NONROOT_SECURITY]` / `[ROOT_CONTAINMENT_UNSANDBOXED]`). |

### 9.1 Proposed QEMU Test Harness Design

Run inside an isolated disposable copy of `rootfs.ext4` (matching existing M3.3.2B/M3.3.3A/M3.3.3B QEMU verification runners):
1. Mount `cgroup2` in test session (or via M3.3.3D `/etc/fstab` once implemented) and verify BusyBox `init` remains PID 1 and `# CONFIG_USER_NS is not set` holds.
2. Deploy temporary test service manifests under `/etc/down/services/` running as unprivileged `USER=nobody` (e.g., helper C/Rust binary capable of inspecting `/proc/self/status`, `/proc/self/fd`, modes: `normal`, `setsid-orphan`, `fork-tree-escape`, `escape-attempt`, `fork-storm`, `subexec-fcap-probe`) with declared `MANAGED_SOCKET=/run/down/cg-test.sock`, plus an executable placed on `tmpfs` (`CONFIG_TMPFS_XATTR=y`) stamped with `security.capability` (`CapEff`/`CapPrm` test **V**/**W**).
3. Drive live cycles over `down-svcmgr ctl`, verify `/proc/<pid>/status` (`NoNewPrivs: 1`, `Cap*=0000000000000000`) and `.meta` `CONFINEMENT_CLASS`, inject `kill -9 $(pidof down-svcmgr)` before `'G'` and post-`execveat()` (including cases **AB**/**AD** preserving sockets on `UnverifiedNonRoot` and `CooperativeRoot`), verify zero `setsid()` survivors (`ps`), verify clean socket reclamation under `VerifiedConfined`, and verify clean `poweroff` (`0`).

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
