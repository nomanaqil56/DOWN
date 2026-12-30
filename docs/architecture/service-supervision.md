# DOWN Service Supervision, Process Ownership & Crash Recovery Specification

- **Milestone**: 3.3.2A — Service Manager Architecture and Engineering Specification
- **Status**: Design Specification (**not yet implemented**)
- **Target Mechanisms**: Linux `6.18.7` (`aarch64`), `fork`+`execve`, `signalfd(SIGCHLD)`, `waitpid`, `pidfd_open`/`pidfd_send_signal`, `setpgid`, multiplexed `timerfd`

---

## 1. Process Creation Strategy (`fork` + `execve` vs. `posix_spawn`)

| Criterion | Single-Threaded `fork()` + Clean Child + `execve()` | `posix_spawn()` | Selected Approach |
| :--- | :--- | :--- | :--- |
| **UID/GID & `setgroups` privilege drop** | Pre-resolved UID/GID applied cleanly pre-`execve` via `setgroups`/`setgid`/`setuid` (no NSS calls post-fork). | Not supported by standard POSIX `posix_spawn`. | **`fork` + `execve`** |
| **Process group isolation (`setpgid(0, 0)`)** | Explicit in child before `execve` (plus parent call to prevent races). *(Does not confine `setsid()` escapes; see Section 2.)* | Supported (`POSIX_SPAWN_SETPGROUP`). | Both capable |
| **Direct-child parent-death signal (`PR_SET_PDEATHSIG`)** | Best-effort `SIGTERM` for the **direct** child process when manager exits; **does not propagate across `fork()` to descendants**. | Not available in `posix_spawnattr_t`. | **`fork` + `execve`** |
| **FD sanitization & `stdout`/`stderr` pipes** | Created with `pipe2(..., O_CLOEXEC)`; parent marks **read ends only** `O_NONBLOCK` so child `stdout`/`stderr` stay normal blocking FDs after `dup2` (read ends remain `CLOEXEC`). | Supports `dup2`, but lacks privilege drop & `PDEATHSIG`. | **`fork` + `execve`** |
| **Memory & safety constraints** | Zero heap allocations in child between `fork()` and `execve()` (paths/args/envs/UIDs pre-resolved in parent); `O_CLOEXEC` exec error pipe monitored asynchronously in `Epoll`. | Slightly lower peak VM reservation without `COW` page table duplicate (`vfork`). | **`fork` + `execve`** (safe because `down-svcmgr` is strictly single-threaded) |

### 1.1 Exact Launch Sequence (`Queued -> Starting -> Running`, Nonblocking & Bounded)

`down-svcmgr` **never blocks** its main event loop waiting for a child's `exec_pipe`.

1. **Parent Pre-Launch Preparation (Zero post-fork allocations or NSS lookups)**:
   - Pre-resolved UID/GID (`USER`/`GROUP` looked up at manifest load), `EXEC` canonical path, `ARGV` array, and sanitized minimal `ENVP` array (`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `DOWN_SERVICE=<id>`, `NOTIFY_SOCKET=/run/down/notify.sock`, `DOWN_LOG_SOCKET=/run/down/log.sock`).
   - Verify no tracked surviving `(pid, starttime)` instance exists and clean declared `MANAGED_SOCKET` paths under `/run/down/` (see Section 2.1 and [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md)).
   - Create `stdout`, `stderr`, and `exec_pipe` using **`pipe2(&mut fds, O_CLOEXEC)`** (default blocking mode). Apply `fcntl(fd, F_SETFL, flags | O_NONBLOCK)` **strictly to the parent's read ends** (`stdout_rd`, `stderr_rd`, `exec_rd`), leaving all child write ends **blocking**. Open `/dev/null` for `stdin`.
2. **`fork()`**:
   - **In Child (`pid == 0`, strict async-signal-safe syscalls only)**:
     - Reset signal mask (`pthread_sigmask(SIG_SETMASK, &empty, NULL)`) and default dispositions so manager-blocked `SIGTERM`/`SIGINT`/`SIGCHLD` never propagate blocked to services.
     - Isolate process group: `setpgid(0, 0)`.
     - Set best-effort direct-child parent-death signal: `prctl(PR_SET_PDEATHSIG, SIGTERM)` followed immediately by `if getppid() != mgr_pid { _exit(127); }` to close the pre-`prctl` parent-exit race (this applies only to this direct child, not its future descendants).
     - Duplicate `/dev/null` -> `0`, blocking `stdout_wr` -> `1`, blocking `stderr_wr` -> `2` (clearing `FD_CLOEXEC` only on FDs `0`/`1`/`2`); close parent pipe ends and any extra FDs > `2` except `exec_wr` (`FD_CLOEXEC`).
     - Apply pre-resolved supplementary groups + `gid` + `uid` **before** `execve` (`setgroups` -> `setgid` -> `setuid` when non-root; write `errno` to `exec_wr` and `_exit(127)` on failure).
     - Execute `execve(exec_ptr, argv_ptr, envp_ptr)`. On failure return, write 4-byte `errno` to `exec_wr` and `_exit(127)`.
   - **In Parent (`pid > 0`, purely asynchronous completion)**:
     - Close child-side write ends (`stdout_wr`, `stderr_wr`, `exec_wr`) immediately in parent.
     - Call `setpgid(pid, pid)` (ignoring `EACCES`/`ESRCH` if child already `setpgid`/`execve`d) and optional `pidfd = pidfd_open(pid, PIDFD_NONBLOCK)` (`SYS_pidfd_open = 434` on ARM64 Linux `6.18.7`).
     - Register `exec_rd`, `stdout_rd`, and `stderr_rd` in `Epoll` (`EventMask::IN | EventMask::HUP | EventMask::ERR`), arm a bounded launch-confirmation deadline (`EXEC_CONFIRM_TIMEOUT_MS = 2000` default) on the single multiplexed `TimerFd`, and **return immediately to `epoll_wait()`** so all other services, timers, signals, and IPC clients remain responsive.
3. **Four Asynchronous Exec-Confirmation Outcomes**:
   - **Outcome A (`exec_rd` reaches `EOF`, `0` bytes read)**: Kernel closed `exec_wr` via `FD_CLOEXEC` on successful `execve()`. Unregister/close `exec_rd`, clear `exec_deadline`, record `/run/down/state/<SERVICE_ID>.meta` (`pid`, `/proc/<pid>/stat` field 22 `starttime`), and transition **`Starting -> Running`** (or straight to **`Ready`** when `READINESS_MODE=none`), arming `START_TIMEOUT` for `notify` units.
   - **Outcome B (`exec_rd` returns 4-byte `errno`)**: Pre-exec setup or `execve()` failed. Log `errno`, unregister/close `exec_rd`, attempt nonblocking `waitpid(pid, &st, WNOHANG)` (if reaped, close `stdout_rd`/`stderr_rd` and clear `pidfd`/`pid`; otherwise wait for `SIGCHLD`), and transition **`Starting -> Failed`**.
   - **Outcome C (Premature `SIGCHLD` arrives while `Starting` before `exec_rd` settles)**: `waitpid` reaps `pid`; parent unregisters/closes `exec_rd`, drains and closes `stdout_rd`/`stderr_rd`, closes `pidfd`, cancels `exec_deadline`, clears `unit.pid`, and moves **`Starting -> Failed`**.
   - **Outcome D (`EXEC_CONFIRM_TIMEOUT_MS` expires while still `Starting`)**: Child stalled between `fork()` and `execve()`. Parent cancels `exec_deadline`, closes `exec_rd` after unregistering from `Epoll`, sends `SIGKILL` (`pidfd_send_signal` and `-pgid` fallback), and transitions **`Starting -> Stopping`** (retaining `unit.pid`, `pidfd`, and `stdout_rd`/`stderr_rd` until `SignalFd(SIGCHLD)` + `waitpid(-1, WNOHANG)` completes reaping -> **`Failed`**). No descriptor is leaked, and no replacement child can spawn before `unit.pid` is reaped.

### 1.2 Child `stdout`/`stderr` Forwarding, Saturation & Drop Accounting

Because child write ends remain **blocking** while parent `stdout_rd`/`stderr_rd` use `O_NONBLOCK`, `down-svcmgr` protects its single-threaded event loop from both log stalls and spamming children without unbounded memory queues:

- **Fixed Per-Stream Buffering**: Each active service slot owns two fixed line buffers (`512` bytes each for `stdout` and `stderr`, matching `down-logd`'s `MAX_MESSAGE_BYTES`) — `1 KiB` fixed storage per unit, **zero dynamic queue growth**. Lines emit cleanly on `\n` (stripped), buffer full (`512` bytes split across records), or `HUP`/EOF after process exit.
- **Bounded Per-Turn Read Quantum**: On `EventMask::IN` for `stdout_rd`/`stderr_rd`, `down-svcmgr` reads at most **`4,096` bytes (`8 x 512` B chunks)** per `epoll_wait()` dispatch before yielding so a noisy service cannot monopolize the loop or starve `SIGCHLD`, `notify.sock`, `svcmgr.sock`, or timers.
- **Nonblocking Forwarding & Overflow Policy**: Completed lines are sent strictly nonblocking (`MSG_DONTWAIT`) over `UnixDgramSocket` to `/run/down/log.sock` (`<INFO|WARNING>\0<SERVICE_ID>\0<line>`). When `/run/down/log.sock` is absent (`ENOENT`), not listening (`ECONNREFUSED`), or queue-full (`EAGAIN`/`WouldBlock`/`ENOBUFS`), `down-svcmgr` **never blocks** and never allocates fallback queues: it drains pipe reads within the per-turn quantum, **drops** overflowing lines cleanly, and increments per-unit `dropped_log_lines` and `dropped_log_bytes` counters (exposed in `STATUS` RPC). Once forwarding succeeds again after drops, `down-svcmgr` injects one rate-limited synthetic notice reporting the dropped count/bytes.
- *(Note on child backpressure)*: If a child fills the kernel pipe (`64 KiB` default) faster than `4 KiB` per `epoll` iteration while other events keep waking `down-svcmgr`, its blocking `write()` naturally throttles that child briefly rather than returning unexpected `EAGAIN` stdout errors to standard CLI/daemon programs.

---

## 2. `SIGCHLD` Reaping, Containment Boundaries & Descendant Recovery

- **Asynchronous Event-Driven Reaping**:
  - `down-svcmgr` blocks `SIGCHLD` alongside `SIGTERM`/`SIGINT` via `SignalSet::block()` and registers `SignalFd` inside `Epoll`. Zero periodic `waitpid` polling occurs.
  - On `SignalFd` `SIGCHLD` wakeup, `down-svcmgr` drains **every** pending zombie in one non-blocking loop:
    ```text
    while (pid = waitpid(-1, &status, WNOHANG)) > 0:
        lookup active service by pid (ignore untracked grandchildren reaped via subreaper)
        drain remaining bytes from stdout_rd/stderr_rd (up to bounded final cap) into down-logd
        unregister/close stdout_rd/stderr_rd/exec_rd and pidfd immediately AFTER waitpid reaps pid
        clear /run/down/state/<SERVICE_ID>.meta if active PID matches
        handle_child_exit(unit, status)
    ```
- **PID Reuse Protection**:
  - Linux cannot reuse a child's `pid` until `down-svcmgr` reaps that zombie via `waitpid()`. Storing `pidfd` (`SYS_pidfd_open = 434`, `PIDFD_NONBLOCK`) at launch and signaling via `pidfd_send_signal` (plus verifying `/proc/<pid>/stat` `starttime` on restart recovery) prevents accidental signaling of recycled PIDs.
- **Process Groups & Explicit Containment Limitations (No Full-Tree Guarantee)**:
  - Calling `setpgid(0, 0)` places the direct child (and cooperative fork descendants) into `pgid == unit.pid`. However, **POSIX process groups and `PR_SET_PDEATHSIG` are NOT a security sandbox or complete process-tree containment boundary**:
    1. **`PR_SET_PDEATHSIG` does not propagate to descendants**: Linux clears `pdeath_signal` across `fork()`. Only the **direct child** of `down-svcmgr` receives `SIGTERM` on manager exit (and only if the child did not clear it, block/ignore `SIGTERM`, or swap parent before `prctl`). Grandchildren receive **no** `PDEATHSIG`.
    2. **`setsid()` / `setpgid()` escapes**: Any managed binary or descendant can call `setsid()` or `setpgid()` to move into a new session or process group. Escaped descendants do **not** receive `kill(-pgid, SIGTERM/SIGKILL)` during `Stopping` or shutdown timeouts.
    3. **Subreaper scope (`PR_SET_CHILD_SUBREAPER`)**: Calling `prctl(PR_SET_CHILD_SUBREAPER, 1)` (`36`, verified in sysroot) instructs the kernel to reparent orphaned descendants of managed services to **`down-svcmgr`** *only while `down-svcmgr` remains alive*, letting its `waitpid(-1, WNOHANG)` loop reap zombies cleanly. If **`down-svcmgr` itself crashes or exits**, the subreaper disappears and all orphaned descendants reparent to **BusyBox PID 1**.
    4. **Bounded shutdown timeout with escaped descendants**: On `Stopping` escalation, `down-svcmgr` sends `SIGTERM` (`-pgid` + `pidfd_send_signal`), waits `STOP_TIMEOUT`, escalates to `SIGKILL` (`-pgid` + `pidfd_send_signal`), and allows a bounded post-`SIGKILL` reap grace (`1000 ms`) for the main PID. Once the direct `unit.pid` is reaped (or if uninterruptible D-state / `setsid()` escape leaves untracked grandchildren alive), `down-svcmgr` refuses to hang system shutdown forever: it logs `WARNING`/`ERROR` noting possible escaped descendants, closes tracked pipes/`pidfd`, and proceeds (`MANAGED_SOCKET` pre-clean policy still protects existing live listeners via bind refusal if an escaped process holds another unmanaged path).
  - **Conservative Phase 1 Policy & Cgroup v2 Deferral**:
    - Phase 1 relies purely on cooperative non-daemonizing services (`setpgid(0, 0)` + `PR_SET_CHILD_SUBREAPER` + `pidfd`), accepting explicitly that uncooperative daemons calling `setsid()` cannot be reliably contained or killed as a tree in Phase 1.
    - Reliable process-tree containment (`cgroup.procs`, atomic `cgroup.kill`, subtree accounting, and `memory.high`/`memory.max`) **requires cgroup v2**, which remains **explicitly deferred** until `/sys/fs/cgroup` cgroup2 mounting, controller activation (`+memory` in `cgroup.subtree_control`), manager delegation permissions, and QEMU runtime verification are completed (see [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md)).

### 2.1 Manager Crash Recovery, BusyBox PID 1 Role & Surviving Process Detection

- **What BusyBox PID 1 Recovers After `down-svcmgr` Crashes**:
  - Because `down-svcmgr` runs under BusyBox `/sbin/init` (not as PID 1), a `down-svcmgr` crash never panics the kernel.
  - BusyBox PID 1 immediately adopts orphaned descendants (preventing `<defunct>` zombies), preserves interactive root recovery via `getty` on `console`, and performs final system `SIGTERM`/`SIGKILL` across remaining userspace during `rcK`/reboot. BusyBox does **not**, however, interpret `/etc/down/services/` manifests or restart crashed services individually.
- **How a Restarted `down-svcmgr` Detects Surviving Processes & Recovers Ownership**:
  1. **Exclusive Lock**: Acquires `flock(LOCK_EX | LOCK_NB)` on `/run/down/svcmgr.lock` inside `root:root` `0755` `/run/down/`. Immediately unlinks stale manager sockets (`svcmgr.sock`, `notify.sock`) via `unlinkat` under `/run/down/` dirfd before binding fresh manager endpoints.
  2. **PID + Starttime State Reconciliation (Preventing PID-Reuse Kill Hazards)**: During normal launch (`Starting -> Running`), `down-svcmgr` writes a small root-only (`0600`) metadata file `/run/down/state/<SERVICE_ID>.meta` recording `PID=<pid>\nSTARTTIME=<ticks>\nPGID=<pgid>\n`. Upon manager restart (before queueing units or unlinking any `MANAGED_SOCKET`):
     - Reads each `/run/down/state/*.meta` file cleanly (`O_NOFOLLOW`, root-owned).
     - Inspects live `/proc/<pid>/stat`: parses field 22 (`starttime`). Only if `/proc/<pid>/stat` exists **and** its `starttime` equals the recorded `STARTTIME` is that PID proven to be the **exact surviving process instance** (not a recycled PID!).
     - Under conservative Phase 1 clean-recovery policy (since broken `stdout`/`stderr` pipes from the crashed manager cannot be re-attached cleanly without losing output/reap visibility), restarted `down-svcmgr` terminates that verified surviving instance (`SIGTERM` to `pid`/verified `-pgid` -> bounded `STOP_TIMEOUT` wait -> `SIGKILL` to verified `pid`), removes `<SERVICE_ID>.meta` once exited, and only **then** pre-cleans `MANAGED_SOCKET` via `unlinkat` before launching the clean DAG.
     - If a surviving process changed session (`setsid()`) or spawned escaped grandchildren holding `MANAGED_SOCKET` *or* an untracked process already occupies a socket not matching any `.meta` file: if the path is not cleanable/safe or a subsequent bind triggers `AddrInUse` from an untracked live process, `down-svcmgr` reports `ERROR` and enters `Failed` rather than silently killing unverified PIDs.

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
   - Any unit still alive after `STOP_TIMEOUT` receives `SIGKILL` (`pidfd_send_signal` + `-pgid`) cleanly (logging `ERROR` timeout kill) and waits up to a bounded final reap window (`1000 ms`) for `waitpid`. Once `unit.pid` is reaped (or bounded reap timeout hits on D-state / `setsid()`-escaped descendants, logging explicit Phase 1 limitation), proceed without deadlocking shutdown.
   - Remove `/run/down/state/<SERVICE_ID>.meta` cleanly and unlink declared `MANAGED_SOCKET` under `/run/down/`.
5. Stop **`down-logd` strictly last** so final crash, pipe-drain, drop-summary, and teardown diagnostics flush to `/var/log/down.log` cleanly.
6. Close `/run/down/svcmgr.sock` and `/run/down/notify.sock` descriptors cleanly (removing managed `/run/down/` sockets under explicit manager shutdown procedure), flush remaining handles, and exit `0`.
