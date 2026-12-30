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
| **Memory & safety constraints** | Zero heap allocations in child between `fork()` and `execve()` (paths/args/envs/UIDs pre-resolved in parent); provisional `/run/down/state/<SERVICE_ID>.meta` + `gate_pipe` prevents `execve()` without tracked PID/starttime; `O_CLOEXEC` exec error pipe monitored asynchronously in `Epoll`. | Slightly lower peak VM reservation without `COW` page table duplicate (`vfork`). | **`fork` + `execve`** (safe because `down-svcmgr` is strictly single-threaded) |

### 1.1 Exact Launch Sequence (`Queued -> Starting -> Running`, Two-Phase Registration)

`down-svcmgr` **never blocks** its main event loop waiting for a child's `exec_pipe`, and never lets a managed binary call `execve()` before `(PID, PGID, STARTTIME)` is persisted under `/run/down/state/`. *(Note honestly: `fork()`, `execve()`, and `renameat()` across `/run/down/state/` cannot be made a single kernel transaction under POSIX; the `gate_pipe` handshake minimizes the untracked-child crash window rather than claiming multi-syscall atomicity.)*

1. **Parent Pre-Launch Preparation (Zero post-fork allocations or NSS lookups)**:
   - Pre-resolve UID/GID (`USER`/`GROUP` loaded in parent), canonical `EXEC`, `ARGV`, and minimal `ENVP` (`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `DOWN_SERVICE=<id>`, `NOTIFY_SOCKET=/run/down/notify.sock`, `DOWN_LOG_SOCKET=/run/down/log.sock`).
   - Run pre-launch state & socket gate (see Section 2.1): confirm no stale `.meta` conflict exists and verify **every declared `MANAGED_SOCKET` is absent (`ENOENT`)** via `fstatat(..., AT_SYMLINK_NOFOLLOW)` (in Phase 1 pre-cgroup, `down-svcmgr` never automatically unlinks an existing post-`execve()` `MANAGED_SOCKET`; if any `MANAGED_SOCKET` exists on disk, fail closed into `Quarantined` immediately).
   - Persist provisional state **`PHASE=launching`** atomically to `/run/down/state/<SERVICE_ID>.meta` via `.tmp` + `renameat` (see Section 2.1). **Fail-closed**: if creating/renaming `PHASE=launching` fails, abort launch **before** `fork()`, transition `Starting -> Failed`, and spawn zero child processes.
   - Create `stdout`, `stderr`, `exec_pipe`, and `gate_pipe` using **`pipe2(&mut fds, O_CLOEXEC)`** (default blocking mode). Apply `fcntl(fd, F_SETFL, flags | O_NONBLOCK)` **strictly to the parent's read ends** (`stdout_rd`, `stderr_rd`, `exec_rd`), leaving all child write ends and `gate_pipe` blocking. Open `/dev/null` for `stdin`.
2. **`fork()` & `gate_pipe` Barrier**:
   - **In Child (`pid == 0`, strict async-signal-safe syscalls only)**:
     - Reset signal mask (`pthread_sigmask(SIG_SETMASK, &empty, NULL)`) and default dispositions so manager-blocked `SIGTERM`/`SIGINT`/`SIGCHLD` never propagate blocked to services.
     - Isolate process group: `setpgid(0, 0)`.
     - Set best-effort direct-child parent-death signal: `prctl(PR_SET_PDEATHSIG, SIGTERM)` followed immediately by `if getppid() != mgr_pid { _exit(127); }` to close the pre-`prctl` parent-exit race (this applies only to this direct child, not its future descendants).
     - Wait on the `1`-byte launch gate: `read(gate_rd, &byte, 1)` **before** calling `execve()`. If `down-svcmgr` died before writing `'G'`, `gate_rd` returns `0` (`EOF`) or error -> child immediately calls `_exit(127)` **without executing the service binary or binding sockets**.
     - Close `gate_rd` (`O_CLOEXEC`), duplicate `/dev/null` -> `0`, blocking `stdout_wr` -> `1`, blocking `stderr_wr` -> `2` (clearing `FD_CLOEXEC` only on FDs `0`/`1`/`2`); close parent pipe ends and any extra FDs > `2` except `exec_wr` (`FD_CLOEXEC`).
     - Apply pre-resolved supplementary groups + `gid` + `uid` **before** `execve` (`setgroups` -> `setgid` -> `setuid` when non-root; write `errno` to `exec_wr` and `_exit(127)` on failure).
     - Execute `execve(exec_ptr, argv_ptr, envp_ptr)`. On failure return, write 4-byte `errno` to `exec_wr` and `_exit(127)`.
   - **In Parent (`pid > 0`, synchronous micro-registration + asynchronous exec wait)**:
     - Close child-side write ends (`stdout_wr`, `stderr_wr`, `exec_wr`, and `gate_rd`) immediately in parent.
     - Call `setpgid(pid, pid)` (ignoring `EACCES`/`ESRCH` if child already `setpgid`/`execve`d) and optional `pidfd = pidfd_open(pid, PIDFD_NONBLOCK)` (`SYS_pidfd_open = 434` on ARM64 Linux `6.18.7`).
     - Read `/proc/<pid>/stat` field 22 (`starttime` — assigned by Linux at `fork()` and **preserved unchanged across `execve()`**) and atomically upgrade `/run/down/state/<SERVICE_ID>.meta` -> **`PHASE=forked`** with `PID=<pid>`, `PGID=<pid>`, `STARTTIME=<starttime>`.
     - **Fail-closed on `PHASE=forked` failure**: If reading `starttime` or renaming `.meta` fails, **do NOT send `'G'`** — close `gate_wr`, `SIGKILL pid`, wait/reap `pid`, clean `.meta`, and transition **`Starting -> Failed`**.
     - Only after `PHASE=forked` succeeds on disk: write `1` byte `'G'` into `gate_wr` and close `gate_wr` (releases child toward `execve()`).
     - Register `exec_rd`, `stdout_rd`, and `stderr_rd` in `Epoll` (`EventMask::IN | EventMask::HUP | EventMask::ERR`), arm a bounded launch-confirmation deadline (`EXEC_CONFIRM_TIMEOUT_MS = 2000` default) on the single multiplexed `TimerFd`, and **return immediately to `epoll_wait()`** so all other services, timers, signals, and IPC clients remain responsive.
3. **Four Asynchronous Exec-Confirmation Outcomes**:
   - **Outcome A (`exec_rd` reaches `EOF`, `0` bytes read)**: Kernel closed `exec_wr` via `FD_CLOEXEC` on successful `execve()`. Unregister/close `exec_rd`, clear `exec_deadline`, and atomically upgrade `/run/down/state/<SERVICE_ID>.meta` -> **`PHASE=running`** (`GENERATION`, `PID`, `PGID`, `STARTTIME`). *(Fail-closed: if updating `PHASE=running` fails, stop `unit.pid` cleanly `Starting -> Stopping -> Failed` rather than running with broken state persistence.)* Otherwise transition **`Starting -> Running`** (or straight to **`Ready`** when `READINESS_MODE=none`), arming `START_TIMEOUT` for `notify` units.
   - **Outcome B (`exec_rd` returns 4-byte `errno`)**: Pre-exec setup or `execve()` failed (`execve()` never executed the target binary). Log `errno`, unregister/close `exec_rd`, attempt nonblocking `waitpid(pid, &st, WNOHANG)` (or await `SIGCHLD`). Verify `MANAGED_SOCKET` is absent (`ENOENT`): remove `.meta` and transition `Starting -> Failed` (if `MANAGED_SOCKET` unexpectedly exists, retain & quarantine `[UNOWNED_MANAGED_SOCKET]`).
   - **Outcome C (Premature `SIGCHLD` arrives while `Starting` before `exec_rd` settles)**: `waitpid` reaps `pid`; unregister/close `exec_rd`, drain/close `stdout_rd`/`stderr_rd`, close `pidfd`, cancel `exec_deadline`, clear `unit.pid`. Because the child may have crossed `gate_pipe` into `execve()` before crashing, inspect `MANAGED_SOCKET` without blind unlinks: delete `.meta` -> `Failed` **only** if `MANAGED_SOCKET` is `ENOENT`; otherwise retain socket & `.meta` -> **`Quarantined`** (`[SOCKET_TREE_UNVERIFIED_PHASE1]`).
   - **Outcome D (`EXEC_CONFIRM_TIMEOUT_MS` expires while still `Starting`)**: Child stalled between `fork()` and `execve()`. Unregister/close `exec_rd`, send `SIGKILL` (`pidfd_send_signal` + `-pgid`), transition **`Starting -> Stopping`** (retaining `.meta`, `unit.pid`, `pidfd`, `stdout_rd`/`stderr_rd` until `SignalFd(SIGCHLD)` + `waitpid` reaps child -> remove `.meta` -> `Failed` **only** if `MANAGED_SOCKET` is `ENOENT`; retain socket & `.meta` -> **`Quarantined`** if present).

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
        if system shutting down: leave service MANAGED_SOCKET untouched (tmpfs clears on reboot); keep/mark shutdown complete
        else if MANAGED_SOCKET is absent (ENOENT): remove /run/down/state/<SERVICE_ID>.meta -> handle_child_exit(unit, status)
        else (MANAGED_SOCKET exists post-execve in Phase 1): retain socket & .meta -> quarantine unit ("[SOCKET_TREE_UNVERIFIED_PHASE1]")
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

### 2.1 Termination Concepts, `MANAGED_SOCKET` Policy, Crash Recovery (Cases A–I) & `RESET`

Because `/run` is RAM-backed `tmpfs` (`nosuid,nodev`), runtime state under `/run/down/state/` is **volatile by design and does not survive system reboot**; the recovery protocol protects against `down-svcmgr` crashes/restarts **within the same kernel boot**.

#### Four Strictly Distinct Termination & Ownership Concepts

`down-svcmgr` **never** conflates these four independent concepts:

| Concept | What Phase 1 Actually Establishes | What It Does **NOT** Prove |
| :--- | :--- | :--- |
| **1. Main PID Termination** | Confirmed death/reap of the single recorded primary process `(PID, STARTTIME)` (`waitpid` for direct children; `pidfd_open`/proc for live orphaned survivors). | Proves nothing about sub-processes forked before exit or whether any Unix socket FD remains open. |
| **2. Process-Group Termination (`-pgid`)** | `SIGTERM`/`SIGKILL` delivered to members currently residing in `pgid == unit.pid`. | Does **not** terminate processes that moved via `setsid()` or `setpgid()`, nor prove no external holder owns a socket. |
| **3. Complete Service Process-Tree Termination** | Main PID **and every descendant ever spawned by it** have exited. | **Cannot be proven in Phase 1.** Requires verified cgroup v2 (`cgroup.procs` == empty after `cgroup.kill`). |
| **4. Socket Ownership Termination** | No live process anywhere holds an open FD referencing `MANAGED_SOCKET` and no competing service exists. | **Cannot be proven from main-PID exit, `waitpid` reap, `-pgid` signaling, or ordinary shutdown in Phase 1.** |

#### Phase 1 `MANAGED_SOCKET` Authorization Rule (Conservative Pre-Cgroup Policy)

- **Manager-owned endpoints (`svcmgr.sock`, `notify.sock`)**: Bound strictly inside `down-svcmgr` with `FD_CLOEXEC` enforced (managed children never inherit listening FDs across `execve()`) and protected by `flock(svcmgr.lock)`. Unlinking these two endpoints during manager start/restart/shutdown is explicitly authorized.
- **Service-owned `MANAGED_SOCKET` paths (`/run/down/<svc>.sock`)**: Once a service executes `execve()`, it may fork descendants calling `setsid()`/`setpgid()` that keep the bound socket FD open even after the main PID exits and `-pgid` is signaled. Therefore, in Phase 1 (before cgroup v2 is implemented and runtime-verified):
  - `down-svcmgr` **NEVER deletes an existing post-`execve()` `MANAGED_SOCKET`** merely because the main PID exited, was reaped (`waitpid`), received `-pgid` `SIGTERM`/`SIGKILL`, disappeared/recycled before recovery, or because `down-svcmgr` completed ordinary `rcK` shutdown!
  - **Normal child exit / `STOP` / `RESTART` / crash backoff**: If `MANAGED_SOCKET` is **absent (`ENOENT`)**, remove `.meta` and proceed (`Stopped` or `Restarting`). If `MANAGED_SOCKET` **exists**, retain both socket and `.meta`, log `ERROR "[SOCKET_TREE_UNVERIFIED_PHASE1]"`, and transition directly to **`Quarantined`** (unlocking unattended crash-restart + socket reclamation of socket-binding daemons requires Milestone 3.3.3 cgroup v2 `cgroup.kill` + verified empty `cgroup.procs`).
  - **Ordinary system shutdown (`rcK` / `SHUTDOWN`)**: Send `SIGTERM -pgid` -> `STOP_TIMEOUT` -> `SIGKILL -pgid`, observe main-PID reaps (`down-logd` last), leave service `MANAGED_SOCKET` entries untouched (`/run` `tmpfs` clears cleanly on reboot), remove manager-only `svcmgr.sock`/`notify.sock`, and exit `0`.

#### Metadata Store & Atomic Update Rules
- **Directory**: `/run/down/state/` owned by `root:root`, mode `0700`, opened via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` after acquiring `flock(LOCK_EX | LOCK_NB)` on `/run/down/svcmgr.lock`.
- **Files**: `/run/down/state/<SERVICE_ID>.meta`, regular file (`mode 0600`), always opened with `O_NOFOLLOW`.
- **Updates**: Written into `<SERVICE_ID>.meta.tmp` (`O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC`, mode `0600`) and swapped atomically onto `<SERVICE_ID>.meta` via `renameat(state_dirfd, tmp, state_dirfd, meta)`.
- **Three Valid Phases**:
  - `PHASE=launching`: Written **before** `fork()`. Fields: `SERVICE_ID`, `PHASE`, `GENERATION` (`u64`), `PARENT_MGR_PID`, `PARENT_MGR_STARTTIME`, `EXEC_PATH`, `MANAGED_SOCKET`, `STARTED_MONOTONIC_NS`. (Fail-closed before `fork()` on error.)
  - `PHASE=forked`: Upgraded in parent immediately after `fork()` and **before writing `'G'` to `gate_pipe`**. Adds `PID=<pid>`, `PGID=<pgid>`, `STARTTIME=<proc_starttime>`.
  - `PHASE=running`: Upgraded after `exec_pipe` `EOF`. Confirms live `execve()` tracking.
- **Metadata Deletion Gate**: `.meta` may be deleted on teardown or recovery **only when** no service-tree uncertainty remains cleanly on disk (i.e., `MANAGED_SOCKET` is verified absent `ENOENT` or pre-`execve()` `PHASE=launching` never ran `execve()`). Otherwise retain `.meta` alongside the contested socket for diagnostics until operator `RESET`.

#### Five Distinct Identity & Socket-Ownership States (Phase 1 Proof Boundaries)

Before taking any destructive recovery action (`SIGTERM`, `SIGKILL`, `unlinkat`) or spawning a service, restarted `down-svcmgr` explicitly distinguishes these five states and what Phase 1 mechanisms can and cannot prove:

| State / Observation | What Is Proven in Phase 1 | What Is **NOT** Proven in Phase 1 |
| :--- | :--- | :--- |
| **1. Verified tracked owner alive (`PID` in `/proc/<pid>/stat` & `starttime == STARTTIME`)** | Exact recorded main process instance is still running. *(Restarted manager cannot call `waitpid` because BusyBox PID 1 adopted it, so it signals verified `pidfd`/`-pgid` and observes main-PID exit via `pidfd_open(old_pid)` + `Epoll` / `/proc/<pid>/stat`.)* | Even after killing `-pgid` and confirming main-PID exit, **Phase 1 cannot guarantee zero `setsid()`/`setpgid()` descendants escaped**; if the tracked process fails to exit before kill timeout, fail closed (`Quarantined`). |
| **2. Original main process no longer present (`/proc/<pid>/stat` missing `ENOENT` or zombie)** | Only that the recorded main PID vanished before restart recovery. | Does **NOT** prove all descendants terminated or that `MANAGED_SOCKET` has no surviving listener FD (`setsid()` grandchild could still hold the socket). |
| **3. PID recycled (`/proc/<pid>/stat` present, `starttime != STARTTIME`)** | Original main process vanished and kernel assigned that integer `PID` to a different process. | **Never** signal that recycled `PID`. Equally, does **NOT** prove original descendants exited or `MANAGED_SOCKET` is unowned. |
| **4. Socket path absent (`fstatat(rundown_dirfd, name, AT_SYMLINK_NOFOLLOW)` -> `ENOENT`)** | Declared `MANAGED_SOCKET` is absent from `/run/down/`, so no socket collision remains on disk. | Does not rule out socketless `setsid()` orphans when main PID disappeared (an honest Phase 1 non-cgroup limit). |
| **5. Socket path present, ownership unknown (`!= ENOENT` when `.meta` is absent, corrupt, or main PID is gone/recycled)** | A filesystem entry exists at `MANAGED_SOCKET` while no verified live `(PID, STARTTIME)` owner proves safety. | **No race-free, protocol-agnostic, zero-side-effect Phase 1 verification exists** (`connect()` perturbs listeners and yields no server `SO_PEERCRED` PID on `SOCK_DGRAM` sockets like `/run/down/log.sock`, while `/proc/*/fd` scans race and cannot bind ownership reliably; executable/cmdline matching is forbidden). Therefore treated strictly as **ownership unknown** (`Quarantined`). |

> **Why cgroup v2 remains deferred**: Proving an entire service tree (including `setsid()`/`setpgid()` descendants) has terminated or killing it reliably requires `cgroup.procs` == empty and `cgroup.kill`. Neither `-pgid` nor `PR_SET_CHILD_SUBREAPER` in a restarted manager guarantees descendant containment after manager failure. Cgroup v2 enforcement remains deferred until `/sys/fs/cgroup` mounting, `+memory`/controller delegation, and QEMU runtime verification are completed.

#### What BusyBox PID 1 Recovers vs. Restart Recovery Rules (Cases A–I)
- BusyBox PID 1 adopts orphaned processes after `down-svcmgr` crashes, reaps zombies, preserves `getty` root console recovery, and handles full-system teardown during `rcK`, but does **not** manage unit DAGs or `/run/down/` sockets (nor do survivors reparent to a *newly started* `down-svcmgr`).
- A restarted `down-svcmgr` acquires `flock(svcmgr.lock)`, cleans its own `svcmgr.sock` and `notify.sock`, and scans `/run/down/state/` + `/run/down/` applying **fail-closed recovery rules** (never signaling mismatched `PID`s, never guessing processes via executable names or `/proc/<pid>/cmdline`, and never launching duplicates while socket ownership is uncertain):

| Case | Condition Observed on Restart or Runtime | Required Fail-Closed Recovery / Behavior |
| :--- | :--- | :--- |
| **A. Manager crashed before `fork()`** | `.meta` is `PHASE=launching` (no `PID`); `fork()` never ran. | Check `MANAGED_SOCKET`: if **absent (`ENOENT`)**, remove `PHASE=launching` `.meta` and start cleanly; if **present**, retain socket and `.meta`, log `ERROR "[UNOWNED_MANAGED_SOCKET]"`, quarantine unit (**Case H**). |
| **B. Manager crashed immediately after `fork()` (before `PHASE=forked`)** | `.meta` is still `PHASE=launching` (no `PID`). `gate_pipe` closed on manager death -> child sees `EOF` (plus best-effort direct-child `PR_SET_PDEATHSIG`) and exits `_exit(127)` **before `execve()`**, binding zero service sockets. | Check `MANAGED_SOCKET`: if **absent (`ENOENT`)**, drop `PHASE=launching` `.meta` and launch cleanly; if **present**, retain path & `.meta`, log `ERROR "[UNOWNED_MANAGED_SOCKET]"`, quarantine unit (**Case H**). *(Sub-millisecond pre-`execve()` exit latency noted honestly; child opens no sockets before `gate_pipe`.)* |
| **C. Manager crashed during pre-exec setup (after `PHASE=forked` + `'G'`, before `execve()`)** | `.meta` is `PHASE=forked` with exact `(PID, PGID, STARTTIME)`. | Branch strictly on `/proc/<PID>/stat` (field 22) + `MANAGED_SOCKET`: **(1) `starttime == STARTTIME` (verified live):** signal verified `pidfd`/`-pgid` (`SIGTERM` -> `SIGKILL`), wait for `pidfd`/proc exit; even after main PID exits, **never auto-unlink existing `MANAGED_SOCKET`** — clean `.meta` and launch **only if `MANAGED_SOCKET` is absent (`ENOENT`)**; if `MANAGED_SOCKET` exists (or kill timed out), retain socket + `.meta`, log `[SOCKET_TREE_UNVERIFIED_PHASE1]`, and **`Quarantined`**. **(2) Original PID absent:** if `MANAGED_SOCKET` `ENOENT`, clean `.meta` and start cleanly; if present, **fail closed** (retain path + `.meta`, `ERROR "[STALE_SOCKET_OWNERSHIP_UNCERTAIN]"`, **`Quarantined`**). **(3) `starttime != STARTTIME`:** apply **Case G**. |
| **D. Manager crashed after `execve()` before `PHASE=running` update** | `.meta` already contains **`PHASE=forked`** with `(PID, PGID, STARTTIME)` (`starttime` assigned at `fork()` stays identical across `execve()`). | Apply identical rules to **Case C**: terminate only if `starttime == STARTTIME` and wait for confirmed main-PID exit. Clean `.meta` & launch **only if `MANAGED_SOCKET` is `ENOENT`**; whenever `MANAGED_SOCKET` exists on disk (alive, stopped, vanished PID, or **Case G** recycled), retain socket + `.meta`, emit explicit error, **`Quarantined`**, refuse duplicate start. |
| **E. Manager crashed after `PHASE=running` confirmation** | `.meta` contains `PHASE=running` + `(PID, PGID, STARTTIME)`. | Apply identical rules to **Case C/D**: terminate only when `starttime == STARTTIME`; retain socket + `.meta` and transition to **`Quarantined`** whenever `MANAGED_SOCKET` exists on disk after `execve()`, refusing duplicate launches without cgroup v2 proof. |
| **F. Metadata is corrupt or incomplete** | Parse failure, truncation, bad `PHASE`, or missing `PID`/`STARTTIME` on `forked`/`running`. | **Fail closed**: log `ERROR "[CORRUPT_STATE_META]"`, transition unit to **`Quarantined`**, **never** guess PIDs via `comm`/`cmdline` or unlink `MANAGED_SOCKET`, and retain corrupt `.meta` (only stray unused `.meta.tmp` under `O_NOFOLLOW` may be removed) until operator reset. |
| **G. `PID` exists in `/proc/<pid>/stat`, `starttime` does NOT match (PID Recycled)** | Recorded `PID` now identifies an unrelated process (`starttime != STARTTIME`). Proves original main PID died, but **does NOT prove `setsid()`/`setpgid()` descendants exited or `MANAGED_SOCKET` is unowned**. | **1. Never signal that recycled `PID`. 2. Branch strictly on `MANAGED_SOCKET` (`fstatat` `AT_SYMLINK_NOFOLLOW`)**: if **socket path is absent (`ENOENT`)**, log `NOTICE` (`original PID recycled; no socket path on disk`), delete stale `.meta`, and start cleanly *(explicitly noting socketless descendant containment requires cgroup v2)*. If **socket path exists**, **retain both `MANAGED_SOCKET` and `.meta`**, log `ERROR "[PID_RECYCLED_SOCKET_UNCERTAIN]"`, transition unit to **`Quarantined`**, and **refuse replacement launch** until operator inspection/cleanup & `RESET`. |
| **H. Surviving process exists without valid `.meta` record** | `.meta` absent, **or** `MANAGED_SOCKET` already exists externally without `.meta` (manual run, tampered `/run/down/state/`, or `setsid()`-escaped grandchild). | **Never scan `/proc` to kill by executable name or `cmdline`, and never silently launch a duplicate!** If `MANAGED_SOCKET` exists with no valid `.meta`, retain path, log `ERROR "[UNOWNED_MANAGED_SOCKET]"`, transition unit to **`Quarantined`**. *(Socketless untracked processes without `.meta` remain an honest Phase 1 non-cgroup limitation.)* |
| **I. Metadata creation or update fails (`ENOSPC`/`EROFS`/`EACCES`/symlink)** | Syscall fails during launch (`launching`, `forked`, or `running`). | **Fail closed**: before `fork()` -> abort (`Starting -> Failed`); after `fork()` before `'G'` -> close `gate_pipe`, `SIGKILL pid`, `waitpid` reap, clean, `Failed`; after `execve()` updating `running` -> stop `pid` cleanly (`Starting -> Stopping -> Failed`; if cleanup fails, quarantine rather than discarding tracking). |

#### Operator `RESET` Preconditions (`Quarantined -> Inactive`, No Silent Bypass)
- Authenticated `uid == 0` `RESET` over `/run/down/svcmgr.sock` (note `START` alone rejects `Quarantined`) transitions `Quarantined -> Inactive` **ONLY** when all preconditions verify cleanly:
  1. **No conflicting socket**: Every declared `MANAGED_SOCKET` is absent (`fstatat(..., AT_SYMLINK_NOFOLLOW)` == `ENOENT`).
  2. **Clean metadata**: `/run/down/state/<SERVICE_ID>.meta` is absent (or verified non-corrupt without active survivor); any lingering corrupt `.meta` or retained socket blocks `RESET`.
  3. **Empty process group / future cgroup**: Once cgroup v2 is added (Milestone 3.3.3), `cgroup.procs` must be empty.
- If a `MANAGED_SOCKET` still exists on disk or `.meta` is corrupt, `RESET` **never unlinks sockets, never kills guessed PIDs, never erases `.meta`, and returns `OK=0`** — the operator must verify live processes on console, terminate any escaped survivor manually, remove the contested stale socket/corrupt `.meta` intentionally, and only then run `RESET` + `START`.

#### Honest Scope of Remaining Unavoidable Crash Windows
- POSIX offers **no** single-transaction guarantee spanning `fork()`, child `execve()`, and `renameat()`.
- `gate_pipe` + `PHASE=forked` ensures a newly spawned child never runs `execve()` without `(PID, STARTTIME)` recorded, leaving only the sub-millisecond pre-`execve()` trampoline exit window (Case B, holding zero service sockets) plus unverified external/socketless escapes (Case H).
- Complete process-tree termination guarantees and safe unattended post-`execve()` `MANAGED_SOCKET` reclamation explicitly **require cgroup v2 implementation and runtime verification** (deferred to Milestone 3.3.3).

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
   - Check `MANAGED_SOCKET`: if absent (`ENOENT`), remove `/run/down/state/<SERVICE_ID>.meta`; if present, retain both socket and `.meta` untouched during ordinary Phase 1 shutdown (`/run` `tmpfs` clears cleanly on reboot/poweroff).
5. Stop **`down-logd` strictly last** so final crash, pipe-drain, drop-summary, and teardown diagnostics flush to `/var/log/down.log` cleanly.
6. Close and remove only manager-owned `FD_CLOEXEC` `/run/down/svcmgr.sock` and `/run/down/notify.sock` descriptors under `flock(svcmgr.lock)`, flush remaining handles, and exit `0`.
