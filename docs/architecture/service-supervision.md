# DOWN Service Supervision, Process Ownership & Crash Recovery Specification

- **Milestone**: 3.3.2A — Service Manager Architecture and Engineering Specification
- **Status**: Design Specification (**not yet implemented**)
- **Target Mechanisms**: Linux `6.18.7` (`aarch64`), `fork`+`execve`, `signalfd(SIGCHLD)`, `waitpid`, `pidfd_open`/`pidfd_send_signal`, `setpgid`, multiplexed `timerfd`

---

## 1. Process Creation Strategy (`fork` + `execve` vs. `posix_spawn`)

| Criterion | Single-Threaded `fork()` + Clean Child + `execve()` | `posix_spawn()` | Selected Approach |
| :--- | :--- | :--- | :--- |
| **UID/GID & `setgroups` privilege drop** | Supported cleanly pre-`execve` via `setgroups`/`setgid`/`setuid`. | Not supported by standard POSIX `posix_spawn`. | **`fork` + `execve`** |
| **Process group isolation (`setpgid(0, 0)`)** | Explicit in child before `execve` (plus parent call to prevent races). | Supported (`POSIX_SPAWN_SETPGROUP`). | Both capable |
| **Parent-death guard (`PR_SET_PDEATHSIG`)** | Explicit in child (`SIGTERM`), preventing silent orphans if manager dies abruptly. | Not available in `posix_spawnattr_t`. | **`fork` + `execve`** |
| **FD sanitization & `stdout`/`stderr` pipes** | Explicitly `dup2` pipes to FD `1`/`2`, redirect FD `0` to `/dev/null`, and rely on `FD_CLOEXEC` for manager FDs (plus bounded FD sweep or `close_range` verify). | Supports `dup2`, but lacks privilege drop & `PDEATHSIG`. | **`fork` + `execve`** |
| **Memory & safety constraints** | Allocates zero Rust heap objects in child between `fork` and `execve` (all `CString` paths/args/envs built before `fork`); `O_CLOEXEC` error pipe reports exact `execve` `errno` atomically. | Slightly lower peak VM reservation without `COW` page table duplicate (`vfork`). | **`fork` + `execve`** (safe because `down-svcmgr` is strictly single-threaded!) |

### 1.1 Exact Launch Sequence (`Queued -> Starting -> Running`)

1. **Parent Pre-Launch Preparation (Zero post-fork allocations)**:
   - Resolve `EXEC` canonical path, `ARGV` array of nul-terminated pointers, and sanitized minimal `ENVP` array (`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `DOWN_SERVICE=<id>`, `NOTIFY_SOCKET=/run/down/notify.sock`, `DOWN_LOG_SOCKET=/run/down/log.sock`).
   - Verify no residual child process group exists, and explicitly clean declared `MANAGED_SOCKET` paths under `/run/down/` (see [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md)).
   - Open non-blocking `stdout` and `stderr` pipes (`pipe2(..., O_NONBLOCK | O_CLOEXEC)`), `/dev/null` for `stdin`, and one status/error `exec_pipe` (`pipe2(..., O_CLOEXEC)`).
2. **`fork()`**:
   - **In Child (`pid == 0`, strict async-signal-safe syscalls only)**:
     - Reset signal mask (`pthread_sigmask(SIG_SETMASK, &empty, NULL)`) and default dispositions so manager-blocked `SIGTERM`/`SIGINT`/`SIGCHLD` never propagate blocked to services!
     - Isolate process group: `setpgid(0, 0)`.
     - Set parent-death safeguard: `prctl(PR_SET_PDEATHSIG, SIGTERM)` (guarded with `getppid() != mgr_pid` check immediately after to close the pre-`prctl` parent-exit race!).
     - Duplicate stdin (`/dev/null` -> `0`), stdout pipe write end (`1`), stderr pipe write end (`2`), clearing `FD_CLOEXEC` only on `0/1/2` (closing pipe read ends cleanly; closing extra FDs > `2` except `exec_pipe`).
     - Drop supplementary groups + `gid` + `uid` **before** `execve` (`setgroups` -> `setgid` -> `setuid` when non-root; abort cleanly writing errno to `exec_pipe` on failure).
     - Execute `execve(exec_ptr, argv_ptr, envp_ptr)`. If `execve` returns, write `errno` (`4` bytes) to `exec_pipe` and call `_exit(127)`.
   - **In Parent (`pid > 0`)**:
     - Close child-side pipe ends and `exec_pipe` write end immediately.
     - Read `exec_pipe` cleanly (blocking briefly until child either `execve`s -> `EOF` `0` bytes, OR writes `4`-byte `errno`):
       - **Exec failed (`4` bytes read)**: Reap `waitpid(pid, ...)` immediately -> transition **`Starting -> Failed`**.
       - **Exec succeeded (`EOF`)**: Call `setpgid(pid, pid)` (ignoring `EACCES`/`ESRCH` if child already setpgid/execed), open optional `pidfd = pidfd_open(pid, 0)` (verified `SYS_pidfd_open = 434` on ARM64 Linux `6.18.7`), register `stdout`/`stderr` read ends in `Epoll` (`EventMask::IN | EventMask::ERR | EventMask::HUP`), transition **`Starting -> Running`** (or straight through `Running -> Ready` when `READINESS_MODE=none`), and arm `START_TIMEOUT` in the multiplexed timer heap when `READINESS_MODE=notify`.

---

## 2. `SIGCHLD` Reaping, PID Reuse Prevention & Process Groups

- **Asynchronous Event-Driven Reaping**:
  - `down-svcmgr` blocks `SIGCHLD` alongside `SIGTERM`/`SIGINT` via `SignalSet::block()` and registers `SignalFd` inside `Epoll`. Zero periodic `waitpid` polling occurs.
  - On `SignalFd` `SIGCHLD` wakeup, `down-svcmgr` drains **every** pending zombie in one non-blocking loop:
    ```text
    while (pid = waitpid(-1, &status, WNOHANG)) > 0:
        lookup active service by pid (ignore untracked grandchildren reaped via subreaper)
        drain remaining bytes from service stdout/stderr pipes into down-logd
        close pipes and pidfd immediately AFTER waitpid reaps pid
        handle_child_exit(unit, status)
    ```
- **PID Reuse Protection**:
  - In Linux, a child's PID **cannot** be reused by the kernel until `down-svcmgr` itself calls `waitpid()` to reap that zombie.
  - Furthermore, storing `pidfd` (`SYS_pidfd_open = 434`, `PIDFD_NONBLOCK`) when launching the child and sending termination signals via `pidfd_send_signal` (with `-pgid` `killpg` fallback for descendants) guarantees `down-svcmgr` never signals an unrelated future process even across race conditions, and `unit.pid` / `unit.pidfd` are cleared immediately inside the single-threaded `waitpid` handler.
- **Process Groups & Subreaper Behavior**:
  - Calling `setpgid(0, 0)` puts every managed service and all forked sub-processes in a unique `pgid == child.pid`. `Stopping` sends `SIGTERM` to **`-pgid`** cleanly, then `SIGKILL` to **`-pgid`** if `STOP_TIMEOUT` expires, preventing detached helper workers from surviving stop/restart cycles and holding `/run/down/*.sock` open.
  - `down-svcmgr` enables **`prctl(PR_SET_CHILD_SUBREAPER, 1)`** (`36`, verified in sysroot) during startup initialization: any double-forked descendant spawned by a managed service re-parents directly to `down-svcmgr` (rather than BusyBox PID 1), letting `down-svcmgr`'s `waitpid(-1, WNOHANG)` loop reap orphans cleanly without leaking `<defunct>` zombies. Unknown `pid` values from grandchildren are logged (`DEBUG`/`INFO` reap notice) and ignored without mutating parent unit state.
- **No Premature Cgroup v2 Assumptions**:
  - Kernel `6.18.7` compiles `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y`, **but** cgroup v2 is neither mounted at `/sys/fs/cgroup` nor controller-delegated in BusyBox boot scripts today.
  - Consequently, `down-svcmgr` **Phase 1 relies on process groups (`-pgid`) + `PR_SET_CHILD_SUBREAPER` + `waitpid`**, not cgroup `cgroup.kill` or `memory.max` enforcement. Per [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md), cgroup v2 mounting, `+memory` activation in `cgroup.subtree_control`, permissions, and `memory.max` runtime verification remain future prerequisites.

---

## 3. Restart Policy, Exponential Backoff & Burst Quarantine

### 3.1 Policy Semantics

| `RESTART_POLICY` | Unexpected `exit(0)` | Non-zero Exit / Signal / `START_TIMEOUT` / Watchdog | Intentional `STOP` or System Shutdown |
| :--- | :--- | :--- | :--- |
| **`never`** | -> `Stopped` | -> `Failed` -> `Stopped` (no retry) | -> `Stopped` |
| **`on-failure`** | -> `Stopped` | -> `Failed` -> `Restarting` *(unless burst exceeded)* | -> `Stopped` |
| **`always`** | -> `Failed` -> `Restarting` *(unless burst exceeded)* | -> `Failed` -> `Restarting` *(unless burst exceeded)* | -> `Stopped` |

### 3.2 Bounded Exponential Backoff & Single Multiplexed `TimerFd`

To avoid allocating one kernel timer FD per unit or polling with `100ms` ticks, `down-svcmgr` keeps **one** kernel `down_runtime::event::TimerFd` armed to the earliest pending deadline across all units (`START_TIMEOUT`, `STOP_TIMEOUT`, `RESTART_DELAY`, and watchdog checks):

```text
function schedule_restart(unit, now):
    // Prune timestamps older than (now - unit.restart_window)
    unit.failure_ring.retain(|t| now.saturating_sub(t) <= unit.restart_window)
    unit.failure_ring.push(now)   // Fixed ring buffer sized MAX_RESTART_LIMIT (20) -> 0 heap growth

    if len(unit.failure_ring) > unit.restart_limit:
        unit.state = Quarantined
        log_alert(CRITICAL / EMERGENCY if unit.required, unit.id, "crash-loop quarantined")
        cascade_stop_hard_dependents(unit.id)
        return

    unit.consecutive_failures += 1
    shift = min(unit.consecutive_failures - 1, 10)
    backoff_ms = min(unit.restart_delay_ms.saturating_shl(shift), max(unit.restart_delay_ms, 5000))
    unit.state = Restarting
    unit.deadline = now + backoff_ms
    rearm_multiplexed_timerfd()
```

- **Continuous Healthy Reset**: Whenever a service remains in `Ready` uninterrupted for `>= RESTART_WINDOW`, `down-svcmgr` resets `consecutive_failures = 0` and clears `failure_ring` so normal long-uptime services never accumulate stale historical crashes.
- **Preventing CPU/RAM Exhaustion**: A crash-looping binary can execute at most `RESTART_LIMIT` (`5` default) times inside `RESTART_WINDOW` (`30s` default) with geometrically expanding delays, after which **`Quarantined`** consumes `0%` CPU and `0` child RAM until an administrator runs `RESET` / `START`.

### 3.3 Dependency Failure Propagation

- **Transient restart (`Restarting`)**: If dependency `D` briefly restarts within limits, dependents already in `Ready` log a `WARNING` or remain untouched unless `D` enters `Quarantined` or `Stopped` (preserving service continuity over transient glitches; `down-logd` clients already use non-blocking `MSG_DONTWAIT`!).
- **Permanent loss (`Quarantined` / `Stopped` / `never` failure)**: Every unit whose `DEPENDS_ON` includes `D` is transitioned cleanly to `Stopping` in reverse topological order (`SIGTERM -pgid` -> `STOP_TIMEOUT` -> `SIGKILL -pgid`) -> `Stopped` (and any `Queued` unit depending on `D` returns to `Inactive`). Units referencing `D` only via `WANTS` continue unaffected.

---

## 4. Graceful Shutdown Sequence (`Stopping` -> `Stopped`)

1. Manager receives `SIGTERM`/`SIGINT` (from BusyBox `rcK` / future `down-init`) or authenticated `SHUTDOWN` RPC (`uid == 0`) over `/run/down/svcmgr.sock`.
2. Close listening sockets or refuse new `START`/`RESTART` requests (`SHUTTING_DOWN=true`), emitting a manager log line to `down-logd`.
3. Cancel all pending `Restarting` timers immediately (`Restarting -> Stopped`).
4. Walk active services in **reverse topological dependency order** tier by tier (`Ready`/`Running`/`Starting` units whose dependents have all reached `Stopped`/`Failed`/`Quarantined`):
   - Signal `SIGTERM` to `-pgid` (`pidfd_send_signal` fallback) and arm `STOP_TIMEOUT` (`2000ms` default) on the multiplexed `TimerFd`.
   - Any unit still alive after `STOP_TIMEOUT` receives `SIGKILL` to `-pgid` cleanly (logging `ERROR` timeout kill) and is reaped via `waitpid`.
   - After reaping a unit, explicitly clean up its declared `MANAGED_SOCKET` under `/run/down/`.
5. Stop **`down-logd` strictly last** so final crash, pipe-drain, and teardown diagnostics flush to `/var/log/down.log` cleanly.
6. Close `/run/down/svcmgr.sock` and `/run/down/notify.sock` descriptors cleanly (removing managed `/run/down/` sockets under explicit manager shutdown procedure), flush remaining handles, and exit `0`.
