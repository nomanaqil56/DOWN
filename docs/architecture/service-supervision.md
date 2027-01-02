# DOWN Service Supervision, Process Ownership & Crash Recovery Specification

- **Milestone**: 3.3.2A (Specification) / 3.3.2B (Phase 1 Implemented) / 3.3.3D (Stage 1 Cgroup v2 Containment) / 3.3.3E2.2 (`META_SCHEMA_VERSION=2` & Socket Ownership Metadata in [`system/down-svcmgr/src/state.rs`](../../system/down-svcmgr/src/state.rs))
- **Status**: Stage 1 `cgroup v2` containment (`VerifiedConfined` capability/`PR_SET_NO_NEW_PRIVS`/xattr verification + 5-gate `TreeTerminatedVerified` reclaim) and `META_SCHEMA_VERSION=2` socket ownership classification (`SOCKET_BIND_MODE`, `SOCKET_OWNER_UID`, legacy `v1` `MissingSecurityClassification`) are implemented, while Phase 1 fail-closed quarantine rules remain active for `DisabledFallbackPhase1` and non-`VerifiedConfined` (`CooperativeRoot` / `UnverifiedNonRoot`) services; E2.3 manager-side socket creation (`bind()` + `LISTEN_FDS`) and Stage 2/3 resource controller limits remain deferred.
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
     - Close `gate_rd` (`O_CLOEXEC`), duplicate `/dev/null` -> `0`, blocking `stdout_wr` -> `1`, blocking `stderr_wr` -> `2` (clearing `FD_CLOEXEC` only on FDs `0`/`1`/`2`), place `exec_wr` on FD `3` (`FD_CLOEXEC`), and **close every inherited descriptor `>= 4`** via `close_range(4, UINT_MAX, 0)` with an allocation-free `/proc/self/fd` (`SYS_getdents64` + `lseek`) fallback; if neither mechanism can guarantee full cleanup, **fail closed** by writing `errno` to `exec_wr` (`3`) and exiting `_exit(127)` without calling `execve()`. (`exec_wr` is NEVER closed manually before `execve()` so only kernel `FD_CLOEXEC` or `exit_files()` closes it.)
     - Apply pre-resolved supplementary groups + `gid` + `uid` **before** `execve` (`setgroups` -> `setgid` -> `setuid`; always enforced when `uid == 0` or any credential differs from caller so unintended root groups cannot leak; write non-zero 4-byte `errno` to `exec_wr` and `_exit(127)` on failure).
     - Execute `execve(exec_ptr, argv_ptr, envp_ptr)`. On failure return, write non-zero 4-byte `errno` to `exec_wr` and `_exit(127)`.
   - **In Parent (`pid > 0`, synchronous micro-registration + asynchronous exec wait)**:
     - Close child-side write ends (`stdout_wr`, `stderr_wr`, `exec_wr`, and `gate_rd`) immediately in parent.
     - Call `setpgid(pid, pid)` (ignoring `EACCES`/`ESRCH` if child already `setpgid`/`execve`d) and optional `pidfd = pidfd_open(pid, PIDFD_NONBLOCK)` (`SYS_pidfd_open = 434` on ARM64 Linux `6.18.7`).
     - Read `/proc/<pid>/stat` field 22 (`starttime` — assigned by Linux at `fork()` and **preserved unchanged across `execve()`**) and atomically upgrade `/run/down/state/<SERVICE_ID>.meta` -> **`PHASE=forked`** with `PID=<pid>`, `PGID=<pid>`, `STARTTIME=<starttime>`.
     - **Fail-closed on `PHASE=forked` or gate failure**: If reading `starttime`, renaming `.meta`, or writing `'G'` fails, **do NOT allow execution** — close `gate_wr`, send `SIGKILL` (`pidfd_send_signal` fallback `kill`), probe nonblocking `waitpid(pid, WNOHANG)` once with zero `sleep()`, and if still exiting transition asynchronously (`Stopping` + `pre_gate_abort_pending`) via `SignalFd(SIGCHLD)`/`pidfd` in `Epoll` (**retaining `.meta` until confirmed termination** before cleaning up as pre-exec failure).
     - Only after `PHASE=forked` succeeds on disk: write `1` byte `'G'` into `gate_wr` and close `gate_wr` (releases child toward `execve()`).
     - Register `exec_rd`, `stdout_rd`, and `stderr_rd` in `Epoll` (`EventMask::IN | EventMask::HUP | EventMask::ERR`), arm a bounded launch-confirmation deadline (`EXEC_CONFIRM_TIMEOUT_MS = 2000` default) on the single multiplexed `TimerFd`, and **return immediately to `epoll_wait()`** so all other services, timers, signals, and IPC clients remain responsive.
3. **Safe Event Ordering & Four Asynchronous Exec-Confirmation Distinctions**:
   Because kernel `FD_CLOEXEC` (`execve()` success) and kernel `exit_files()` (`SIGKILL` / early death before `execve()`) **both close `exec_wr`**, `exec_rd` `EOF` alone NEVER establishes that `execve()` succeeded. Moreover, `epoll_wait()` can deliver `exec_rd` readiness and `SignalFd(SIGCHLD)` in **either order**:
   - *Invariant A (`exec_rd` event arrives first)*: Read `exec_rd` nonblocking into a bounded `[u8; 4]` accumulator (`1..=3` partial bytes + `WouldBlock` keeps `Starting` pending remainder/`EOF`). Upon `0`-byte `EOF` with no errno bytes, **do not assume the absence of a previously processed `SIGCHLD` means the child is alive**: immediately execute a nonblocking `waitpid(pid, &st, WNOHANG)` check and correlate with unit exit state before classifying!
   - *Invariant B (`SignalFd(SIGCHLD)` arrives first and reaps a `Starting` child)*: **Drain `exec_rd` nonblocking (`<= 4` B) inside the `SIGCHLD` handler before classifying the child exit**, then unregister/close `exec_rd` and cancel `exec_deadline`, preventing a buffered 4-byte `errno` failure from being misclassified.

   The correlated protocol cleanly distinguishes all four states:
   - **1. Confirmed Successful `execve()` (`Outcome A`)**: `exec_rd` reaches `0`-byte `EOF` (with `0` prior errno bytes) **AND** nonblocking child-state check (`waitpid(pid, &st, WNOHANG) == 0`, with unit not already reaped by `SIGCHLD` and not timed out) confirms the child process **is still alive** while `exec_wr` (`FD_CLOEXEC`) closed. Unregister/close `exec_rd`, clear `exec_deadline`, and atomically upgrade `/run/down/state/<SERVICE_ID>.meta` -> **`PHASE=running`** (`GENERATION`, `PID`, `PGID`, `STARTTIME`). *(Fail-closed: because `execve()` succeeded, if updating `PHASE=running` fails, stop `unit.pid` cleanly `Starting -> Stopping -> Quarantined`, retaining `PHASE=forked` `.meta` and any socket.)* Otherwise transition **`Starting -> Running`** (or straight to **`Ready`** when `READINESS_MODE=none`), arming `START_TIMEOUT` for `notify` units.
   - **2. Confirmed Failed `execve()` (`Outcome B` — non-execution)**: Nonblocking read on `exec_rd` (either on `exec_rd` event or drained inside `SIGCHLD`) returns a complete **non-zero 4-byte `errno`** (`execve()` failed to start any new image; **execution is known never to have occurred**). Log `errno`, unregister/close `exec_rd`, reap via `waitpid(pid, &st, WNOHANG)` (or await `SIGCHLD`), and after verifying `MANAGED_SOCKET == ENOENT`, remove `.meta` and transition `Starting -> Failed` *(only confirmed non-execution failures like Outcome B may enter backoff `Restarting` in Phase 1; if `MANAGED_SOCKET` unexpectedly exists -> retain & `Quarantined` `[UNOWNED_MANAGED_SOCKET]`)*.
   - **3. Child termination BEFORE `execve()` (pre-gate vs. post-gate)**:
     - **Before `'G'` release (`PHASE=launching` or `PHASE=forked` abort prior to `'G'`)**: Execution never started; handled by Case B / Case I pre-gate fail-closed cleanup (`Failed` when `MANAGED_SOCKET == ENOENT`).
     - **After `'G'` release (`SIGKILL` / early death without 4-byte `errno`)**: Once `'G'` was written, killing the child before `execve()` causes `exit_files()` to close `exec_wr` with `0` errno bytes, making pre-`execve()` death indistinguishable from ultra-fast `execve()`-then-exit (`EOF`). Treated strictly under case 4 below—**never** transitions to `Running` or `Ready`.
   - **4. Ambiguous Post-Gate Termination (`Outcome C` & `Outcome D` — successful `execve()` NOT established)**:
     - **Outcome C**: Either (i) `exec_rd` reaches `EOF` (`0` bytes) AND nonblocking `waitpid(pid, &st, WNOHANG)` shows child already exited (or `SIGCHLD` already reaped it), OR (ii) `SignalFd(SIGCHLD)` reaps `pid` while `Starting` and draining `exec_rd` yields `0` bytes (`EOF`) or `< 4` truncated bytes. Successful execution is unproven, and post-gate execution **may have occurred** -> **never transition `Running`/`Ready` and never delete `.meta`**. Close descriptors cleanly, retain `.meta` (and any `MANAGED_SOCKET`), log `ERROR "[AMBIGUOUS_EXEC_CONFIRMATION]"`, and transition strictly to **`Quarantined`**!
     - **Outcome D (`EXEC_CONFIRM_TIMEOUT_MS` expires while still `Starting` after `'G'` release)**: Child stalled between `'G'` and confirmation (`Outcome A` becomes permanently forbidden once timeout triggers). Unregister/close `exec_rd`, send `SIGKILL` (`pidfd_send_signal` + `-pgid`), transition **`Starting -> Stopping`**, await `SignalFd(SIGCHLD)` + `waitpid` reap, and **retain `.meta` + any `MANAGED_SOCKET`** -> **`Quarantined`** (`[PROCESS_TREE_UNVERIFIED_PHASE1]`).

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
        if unit.state == Starting and unit.exec_rd is open:
            drain unit.exec_rd nonblocking (<= 4 B into errno accumulator) BEFORE classifying!
        drain remaining bytes from stdout_rd/stderr_rd (up to bounded final cap) into down-logd
        unregister/close stdout_rd/stderr_rd/exec_rd and pidfd immediately AFTER waitpid reaps pid
        if system shutting down: leave service .meta & MANAGED_SOCKET untouched (tmpfs clears on reboot); mark shutdown done
        else if execution is known never to have occurred (Outcome B complete 4-byte non-zero exec_pipe errno) and MANAGED_SOCKET is ENOENT:
            remove /run/down/state/<SERVICE_ID>.meta -> handle_child_exit(unit, status)
        else (Outcome C ambiguous pre/post-exec exit with 0/truncated pipe bytes, Outcome D timeout, or post-execve() exit):
            retain /run/down/state/<SERVICE_ID>.meta and any MANAGED_SOCKET -> transition unit to Quarantined ("[AMBIGUOUS_EXEC_CONFIRMATION]" / "[PROCESS_TREE_UNVERIFIED_PHASE1]")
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
    - Reliable process-tree containment (`cgroup.procs`, atomic `cgroup.kill`, `cgroup.events` `populated 0` verification, and future Stage 2/3 controller telemetry) **requires cgroup v2**, specified in [`cgroup-v2-containment.md`](cgroup-v2-containment.md) and **explicitly deferred until Milestone 3.3.3D** (`/sys/fs/cgroup` `cgroup2` mounting, root-owned hierarchy setup, pre-`'G'` placement, `VerifiedConfined` capability/`NO_NEW_PRIVS`/file-capability security classification, and QEMU A–AD runtime verification; see also [`resource-budget.md`](resource-budget.md)).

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

#### Phase 1 Process-Tree, `MANAGED_SOCKET` & Restart Authorization Rule (Pre-Cgroup Policy)

- **Socket Absence (`ENOENT`) vs. Process-Tree Termination**: An absent `MANAGED_SOCKET` proves **ONLY** that the filesystem pathname does not currently exist on `/run/down/`. It does **NOT** prove that the original service process tree terminated, that no `setsid()`/`setpgid()` descendant or socketless worker remains alive, or that starting a replacement instance is safe.
- **Manager-owned endpoints (`svcmgr.sock`, `notify.sock`)**: Bound strictly inside `down-svcmgr` with `FD_CLOEXEC` enforced (managed children never inherit listening FDs across `execve()`) and protected by `flock(svcmgr.lock)`. Unlinking these two endpoints during manager start/restart/shutdown is explicitly authorized.
- **Strict Non-Execution vs. Post-`execve()` Split in Phase 1 (Before Verified Cgroup v2)**:
  - **Execution known NEVER to have occurred** (`PHASE=launching` before `fork()`, Case B before `'G'` where `gate_pipe` `EOF` aborts child pre-`execve()`, or explicit Outcome B `exec_pipe` `errno` before replacing process image): cleanup of `.meta` and retry (`Restarting`) may proceed **only if** `MANAGED_SOCKET` is also verified absent (`ENOENT`). (Pre-existing `MANAGED_SOCKET` always forces `Quarantined` `[UNOWNED_MANAGED_SOCKET]`.)
  - **Execution occurred or MAY have occurred** (`'G'` released child -> Outcome C, Outcome D, `Running`/`Ready` normal exit, `STOP`, `RESTART`, crash recovery Cases C/D/E/G): because Phase 1 (`-pgid` + `PR_SET_CHILD_SUBREAPER` + `waitpid`/`pidfd`/`/proc`) **cannot prove complete process-tree termination**, neither socket presence nor **`MANAGED_SOCKET` absence (`ENOENT`)** authorizes automatic restart or deletion of `.meta`! Every post-`execve()` termination outside system shutdown transitions the unit to **`Quarantined`** (`[PROCESS_TREE_UNVERIFIED_PHASE1]`), retaining `.meta` and any `MANAGED_SOCKET`.
  - **Ordinary system shutdown (`rcK` / `SHUTDOWN`)**: Signal `-pgid` (`SIGTERM` -> `STOP_TIMEOUT` -> `SIGKILL`), wait bounded grace for main PIDs (`down-logd` last), leave service `.meta` and `MANAGED_SOCKET` entries untouched (`/run` `tmpfs` clears cleanly on reboot; never trigger replacement launches or claim complete tree termination), remove manager-owned `svcmgr.sock`/`notify.sock`, and exit `0`.
  - **Mandatory Cgroup v2 Prerequisites Before Automated Replacement**: Automated post-`execve()` restart (`Restarting`), automatic `MANAGED_SOCKET` reclamation, and unattended crash-recovery replacement remain **blocked and deferred until Milestone 3.3.3D implements and verifies** the [`cgroup-v2-containment.md`](cgroup-v2-containment.md) design gates (compile-time kernel flags `CONFIG_CGROUPS=y` / `CONFIG_MEMCG=y` alone do **not** satisfy any gate):
    1. Verified per-service cgroup placement **before** child execution (`cgroup.procs` populated & verified in parent `/sys/fs/cgroup/down/services/<id>/` prior to releasing `'G'` on `gate_pipe`).
    2. Verified `VerifiedConfined` security classification (`CONFINEMENT_CLASS=verified_confined`: **NOT** inferred from `uid != 0` alone — requires verified non-root `uid != 0`/`gid != 0`/no group `0`, `# CONFIG_USER_NS is not set`, non-delegated `0755 root:root` hierarchy ownership, pinned `exec_fd` with absent `S_ISUID`/`S_ISGID` and absent `security.capability` via `fgetxattr`, zeroed `CapEff`/`CapPrm`/`CapInh`/`CapAmb`/`CapBnd`, `PR_SET_NO_NEW_PRIVS=1` verified via child + parent `/proc/<pid>/status` pre-`'G'`, clean FDs, and persisted `.meta` security fields; both `CooperativeRoot` and `UnverifiedNonRoot` block unattended socket reclamation and post-exec restarts).
    3. Verified `cgroup.kill` behavior in kernel `6.18.7`.
    4. Verified empty `cgroup.events` (`populated 0`), empty `cgroup.procs`, and atomic `rmdir` after main-PID reap before deleting `.meta` / reclaiming sockets or restarting.
    5. QEMU runtime tests covering forked descendants, `setsid()`/`setpgid()` escapes, concurrent forks during kill, and manager crash recovery.

#### Metadata Store & Atomic Update Rules
- **Directory**: `/run/down/state/` owned by `root:root`, mode `0700`, opened via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` after acquiring `flock(LOCK_EX | LOCK_NB)` on `/run/down/svcmgr.lock`.
- **Files**: `/run/down/state/<SERVICE_ID>.meta`, regular file (`mode 0600`), always opened with `O_NOFOLLOW`.
- **Updates**: Written into `<SERVICE_ID>.meta.tmp` (`O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC`, mode `0600`) and swapped atomically onto `<SERVICE_ID>.meta` via `renameat(state_dirfd, tmp, state_dirfd, meta)`.
- **Schema Version & Socket Ownership Classification (`M3.3.3E2.2`, `META_SCHEMA_VERSION=2`)**:
  - Current records emit `META_SCHEMA_VERSION=2`, `SOCKET_BIND_MODE=none|manager|self`, and `SOCKET_OWNER_UID=<uid>` (`0` for `manager`, `EFFECTIVE_UID` for `self`, omitted for `none`), alongside `CONTAINED`, `CGROUP_PATH`, `CONFINEMENT_CLASS`, `EFFECTIVE_UID`, `EFFECTIVE_GID`, `NO_NEW_PRIVS`, `CAPS_CLEARED`, and `EXEC_FCAPS_ABSENT`.
  - Unsupported schema versions (`!= 1 && != 2`), missing/duplicate security fields, internal contradictions (`manager` with non-zero owner or empty sockets, `VerifiedConfined` + sockets with `self`, `none` with sockets/owner), or metadata-vs-manifest bind-mode mismatches fail closed as `CorruptSecurityMetadata` (`Quarantined`).
  - Legacy `v1` records (`META_SCHEMA_VERSION` absent or `1`) parse cleanly for backwards visibility, never silently upgrade into manager-owned records, and when `CONFINEMENT_CLASS=verified_confined` appears with non-empty `MANAGED_SOCKET` classify strictly as **`MissingSecurityClassification`** (retaining `.meta` and sockets until operator recovery and acknowledged `RESET`).
- **Three Valid Phases**:
  - `PHASE=launching`: Written **before** `fork()`. Fields: `SERVICE_ID`, `META_SCHEMA_VERSION=2`, `PHASE`, `GENERATION` (`u64`), `PARENT_MGR_PID`, `PARENT_MGR_STARTTIME`, `EXEC_PATH`, `MANAGED_SOCKET`, `SOCKET_BIND_MODE`, optional `SOCKET_OWNER_UID`, `STARTED_MONOTONIC_NS`. (Fail-closed before `fork()` on error.)
  - `PHASE=forked`: Upgraded in parent immediately after `fork()` and **before writing `'G'` to `gate_pipe`**. Adds `PID=<pid>`, `PGID=<pgid>`, `STARTTIME=<proc_starttime>`.
  - `PHASE=running`: Upgraded after `exec_pipe` `EOF`. Confirms live `execve()` tracking.
- **Metadata Deletion Gate**:
  - **Execution known NEVER to have occurred** (`PHASE=launching` pre-`fork()`, Case B before `gate_pipe` `'G'`, or explicit Outcome B `exec_pipe` `errno`): `.meta` may be removed **after** verifying that no unexpected `MANAGED_SOCKET` exists (`ENOENT`). (If an unexpected socket exists -> retain both socket and `.meta` -> `Quarantined` `[UNOWNED_MANAGED_SOCKET]`.)
  - **Execution occurred or MAY have occurred** (`'G'` released -> Outcomes C/D, `PHASE=forked`/`running`, normal child exit, `STOP`, `RESTART`, or recovery Cases C–H): `.meta` **must be retained** during Phase 1 regardless of whether `MANAGED_SOCKET` exists or is absent (`ENOENT`). An absent socket (`ENOENT`) never authorizes `.meta` deletion.
  - **Sole Phase 1 override exception**: Explicit, authenticated (`uid == 0`) operator `RESET` with `ACK_UNVERIFIED_TREE=1` following the documented operator recovery procedure (when `MANAGED_SOCKET == ENOENT` and `.meta` is non-corrupt). This override is explicitly an **acknowledged manual risk override**, **NOT** proof of complete process-tree termination (nor is manual `/proc` inspection a complete mathematical proof).
  - **System shutdown (`SHUTDOWN` / `rcK`)**: Uncertain post-`execve()` service `.meta` (and any service `MANAGED_SOCKET`) **must be retained** untouched until volatile `/run` (`tmpfs`) is cleared by reboot/poweroff.

#### Five Distinct Identity & Socket-Ownership States (Phase 1 Proof Boundaries)

Before taking any destructive recovery action (`SIGTERM`, `SIGKILL`, `unlinkat`) or spawning a service, restarted `down-svcmgr` explicitly distinguishes these five states and what Phase 1 mechanisms can and cannot prove:

| State / Observation | What Is Proven in Phase 1 | What Is **NOT** Proven in Phase 1 |
| :--- | :--- | :--- |
| **1. Verified tracked owner alive (`PID` in `/proc/<pid>/stat` & `starttime == STARTTIME`)** | Exact recorded main process instance is still running. *(Restarted manager cannot call `waitpid` because BusyBox PID 1 adopted it, so it signals verified `pidfd`/`-pgid` and observes main-PID exit via `pidfd_open(old_pid)` + `Epoll` / `/proc/<pid>/stat`.)* | Even after killing `-pgid` and confirming main-PID exit, **Phase 1 cannot guarantee zero `setsid()`/`setpgid()` descendants escaped**; if the tracked process fails to exit before kill timeout, fail closed (`Quarantined`). |
| **2. Original main process no longer present (`/proc/<pid>/stat` missing `ENOENT` or zombie)** | Only that the recorded main PID vanished before restart recovery. | Does **NOT** prove all descendants terminated or that `MANAGED_SOCKET` has no surviving listener FD (`setsid()` grandchild could still hold the socket). |
| **3. PID recycled (`/proc/<pid>/stat` present, `starttime != STARTTIME`)** | Original main process vanished and kernel assigned that integer `PID` to a different process. | **Never** signal that recycled `PID`. Equally, does **NOT** prove original descendants exited or `MANAGED_SOCKET` is unowned. |
| **4. Socket path absent (`fstatat(rundown_dirfd, name, AT_SYMLINK_NOFOLLOW)` -> `ENOENT`)** | **ONLY** that the declared socket pathname does not exist in `/run/down/` (or unit uses no socket). | Does **NOT** prove the service process tree terminated, zero `setsid()`/socketless workers survive, or starting a replacement instance is safe! Never authorizes automatic post-`execve()` restart in Phase 1. |
| **5. Socket path present, ownership unknown (`!= ENOENT` when `.meta` is absent, corrupt, or main PID is gone/recycled)** | A filesystem entry exists at `MANAGED_SOCKET` while no verified live `(PID, STARTTIME)` owner proves safety. | **No race-free, protocol-agnostic, zero-side-effect Phase 1 verification exists** (`connect()` perturbs listeners and yields no server `SO_PEERCRED` PID on `SOCK_DGRAM` sockets like `/run/down/log.sock`, while `/proc/*/fd` scans race and cannot bind ownership reliably; executable/cmdline matching is forbidden). Therefore treated strictly as **ownership unknown** (`Quarantined`). |

> **Phase 1 fallback vs. Implemented Stage 1 cgroup v2 (`Milestone 3.3.3D`)**: Proving an entire service tree (including `setsid()`/`setpgid()` descendants) has terminated or killing it reliably requires `cgroup.procs` == empty, `cgroup.events` `populated 0`, `rmdir`, and `cgroup.kill`. Neither `-pgid` nor `PR_SET_CHILD_SUBREAPER` in a restarted manager guarantees descendant containment after manager failure. Stage 1 cgroup v2 containment specified in [`cgroup-v2-containment.md`](cgroup-v2-containment.md) is now implemented in Milestone 3.3.3D for `VerifiedConfined` units, while the Phase 1 rules in this section remain active as the fail-closed fallback whenever `cgroup2` is unavailable (`DisabledFallbackPhase1`) or a service runs under `CooperativeRoot` (`down-logd`) or `UnverifiedNonRoot`.

#### What BusyBox PID 1 Recovers vs. Restart Recovery Rules (Cases A–I)
- BusyBox PID 1 adopts orphaned processes after `down-svcmgr` crashes, reaps zombies, preserves `getty` root console recovery, and handles full-system teardown during `rcK`, but does **not** manage unit DAGs or `/run/down/` sockets (nor do survivors reparent to a *newly started* `down-svcmgr`).
- A restarted `down-svcmgr` acquires `flock(svcmgr.lock)`, cleans its own `svcmgr.sock` and `notify.sock`, and scans `/run/down/state/` + `/run/down/` applying **fail-closed recovery rules** (never signaling mismatched `PID`s, never guessing processes via executable names or `/proc/<pid>/cmdline`, and never launching duplicates while socket ownership is uncertain):

| Case | Condition Observed on Restart or Runtime | Required Fail-Closed Recovery / Behavior |
| :--- | :--- | :--- |
| **A. Manager crashed before `fork()`** | `.meta` is `PHASE=launching` (no `PID`); `fork()` never ran. | Check `MANAGED_SOCKET`: if **absent (`ENOENT`)**, remove `PHASE=launching` `.meta` and start cleanly; if **present**, retain socket and `.meta`, log `ERROR "[UNOWNED_MANAGED_SOCKET]"`, quarantine unit (**Case H**). |
| **B. Manager crashed immediately after `fork()` (before `PHASE=forked`)** | `.meta` is still `PHASE=launching` (no `PID`). `gate_pipe` closed on manager death -> child sees `EOF` (plus best-effort direct-child `PR_SET_PDEATHSIG`) and exits `_exit(127)` **before `execve()`**, binding zero service sockets. | Check `MANAGED_SOCKET`: if **absent (`ENOENT`)**, drop `PHASE=launching` `.meta` and launch cleanly; if **present**, retain path & `.meta`, log `ERROR "[UNOWNED_MANAGED_SOCKET]"`, quarantine unit (**Case H**). *(Sub-millisecond pre-`execve()` exit latency noted honestly; child opens no sockets before `gate_pipe`.)* |
| **C. Manager crashed during pre-exec setup (after `PHASE=forked` + `'G'`, before `execve()` confirmed)** | `.meta` is `PHASE=forked` with exact `(PID, PGID, STARTTIME)`, and `'G'` was released (child execution **may have occurred**). | Check `/proc/<PID>/stat` (field 22): **(1) `starttime == STARTTIME` (verified live):** signal verified `pidfd`/`-pgid` (`SIGTERM` -> `SIGKILL`), wait for `pidfd`/proc main-PID exit (if unkillable, retain & quarantine). **(2) Even after live stop OR original PID absent:** Phase 1 **cannot prove complete process-tree termination** regardless of whether `MANAGED_SOCKET` exists or is `ENOENT`. Therefore **retain `.meta` and any `MANAGED_SOCKET`**, log `[PROCESS_TREE_UNVERIFIED_PHASE1]` / `[STALE_SOCKET_OWNERSHIP_UNCERTAIN]`, and transition to **`Quarantined`** (never auto-restart). **(3) `starttime != STARTTIME`:** apply **Case G**. |
| **D. Manager crashed after `execve()` before `PHASE=running` update** | `.meta` already contains **`PHASE=forked`** with `(PID, PGID, STARTTIME)` (`starttime` assigned at `fork()` stays identical across `execve()`). | Apply identical fail-closed rules to **Case C**: stop verified live survivor if `starttime == STARTTIME` (never signal mismatched/absent PIDs), **never authorize automatic replacement even if `MANAGED_SOCKET` is `ENOENT`**, retain `.meta` + any `MANAGED_SOCKET`, emit explicit error, and transition to **`Quarantined`**. |
| **E. Manager crashed after `PHASE=running` confirmation** | `.meta` contains `PHASE=running` + `(PID, PGID, STARTTIME)`. | Apply identical fail-closed rules to **Case C/D**: stop verified live survivor if `starttime == STARTTIME`; retain `.meta` and any `MANAGED_SOCKET` and transition to **`Quarantined`** regardless of socket absence, refusing automatic restarts until Milestone 3.3.3D cgroup v2 verifies empty process trees. |
| **F. Metadata is corrupt or incomplete** | Parse failure, truncation, bad `PHASE`, or missing `PID`/`STARTTIME` on `forked`/`running`. | **Fail closed**: log `ERROR "[CORRUPT_STATE_META]"`, transition unit to **`Quarantined`**, **never** guess PIDs via `comm`/`cmdline` or unlink `MANAGED_SOCKET`, and retain corrupt `.meta` (only stray unused `.meta.tmp` under `O_NOFOLLOW` may be removed) until operator inspection & cleanup. |
| **G. `PID` exists in `/proc/<pid>/stat`, `starttime` does NOT match (PID Recycled)** | Recorded `PID` now identifies an unrelated process (`starttime != STARTTIME`). Proves original main PID died, but **does NOT prove `setsid()`/`setpgid()` or socketless descendants exited**. | **1. Never signal that recycled `PID`. 2. Never delete `.meta` or authorize automatic restart even if `MANAGED_SOCKET` is absent (`ENOENT`)!** Whether `MANAGED_SOCKET` is **present** (`ERROR "[PID_RECYCLED_SOCKET_UNCERTAIN]"`) or **absent** (`ERROR "[PID_RECYCLED_TREE_UNVERIFIED]"`), retain `.meta` and any existing `MANAGED_SOCKET`, transition unit to **`Quarantined`**, and **refuse replacement launch** until explicit operator verification & acknowledged `RESET`. |
| **H. Surviving process exists without valid `.meta` record** | `.meta` absent, **or** `MANAGED_SOCKET` already exists externally without `.meta` (manual run, tampered `/run/down/state/`, or `setsid()`-escaped grandchild). | **Never scan `/proc` to kill by executable name or `cmdline`, and never silently launch a duplicate!** If `MANAGED_SOCKET` exists with no valid `.meta`, retain path, log `ERROR "[UNOWNED_MANAGED_SOCKET]"`, transition unit to **`Quarantined`**. *(Socketless untracked processes without `.meta` remain an honest Phase 1 non-cgroup limitation.)* |
| **I. Metadata creation or update fails (`ENOSPC`/`EROFS`/`EACCES`/symlink)** | Syscall fails during launch (`launching`, `forked`, or `running`). | **Fail closed**: before `fork()` -> abort (`Starting -> Failed`); after `fork()` before `'G'` -> close `gate_pipe`, `SIGKILL pid`, `waitpid` reap, delete `.meta` only if `MANAGED_SOCKET == ENOENT` -> `Failed` (or retain & `Quarantined` if unexpected socket present); after `execve()` updating `running` -> stop `pid` cleanly `Starting -> Stopping -> Quarantined` (retaining `PHASE=forked` `.meta` + any socket, never discarding tracking in Phase 1). |

#### Operator `RESET` Preconditions (`Quarantined -> Inactive`, Manual Override — Never Proof)
- Authenticated `uid == 0` `RESET` over `/run/down/svcmgr.sock` **never launches or restarts a service** (`Quarantined -> Inactive` only; separate explicit `START` required, while `START` alone rejects `Quarantined`) and **never claims `MANAGED_SOCKET == ENOENT` or manual `/proc` inspection proves old processes terminated**.
- In Phase 1 (before verified cgroup v2), `RESET` enforces strict fail-closed gating:
  1. **Zero conflicting sockets / corrupt `.meta`**: Any existing `MANAGED_SOCKET` or corrupt `.meta` causes unconditional refusal (`OK=0\nERROR=...`); `down-svcmgr` never unlinks sockets or deletes corrupt `.meta`.
  2. **Explicit manual risk override when process-tree exit was unverified (`[PROCESS_TREE_UNVERIFIED_PHASE1]`, `[PID_RECYCLED_TREE_UNVERIFIED]`, `[STALE_PROCESS_TREE_UNVERIFIED]`)**: Default `RESET SERVICE=<id>` **refuses** (`OK=0\nERROR=phase1_tree_unverified`). Clearing the quarantine requires the operator to:
     - Manually inspect running processes (`/proc` / `ps`) and terminate any observed escaping `setsid()`/`setpgid()` or socketless descendants *(recognizing that manual inspection is heuristic, not a complete mathematical proof of tree exit)*;
     - Confirm/clean any stale socket or corrupt `.meta` externally if one existed;
     - Submit `RESET` with explicit override (`SERVICE=<id>\nACK_UNVERIFIED_TREE=1\n`)—or wait until Milestone 3.3.3D implements verified [`cgroup-v2-containment.md`](cgroup-v2-containment.md) empty-tree containment. Upon receiving `ACK_UNVERIFIED_TREE=1` (with `MANAGED_SOCKET == ENOENT` and non-corrupt `.meta`), `down-svcmgr` logs an audit `WARNING "[OPERATOR_ACK_UNVERIFIED_TREE]"` documenting the **acknowledged manual risk override** (explicitly stating tree termination remains unproven), deletes non-corrupt retained `.meta`, resets burst counters, and moves `Quarantined -> Inactive`.
- **Phase 1 Policy Scope Note**: Only failures where execution is known never to have started (`Outcome B` `exec_pipe` `errno` before process image replacement) clear burst-quarantine via standard `RESET` without `ACK_UNVERIFIED_TREE=1` (after verifying `MANAGED_SOCKET == ENOENT`).

#### Honest Scope of Remaining Unavoidable Crash Windows & Phase 1 Limitations
- POSIX offers **no** single-transaction guarantee spanning `fork()`, child `execve()`, and `renameat()`.
- `gate_pipe` + `PHASE=forked` ensures a newly spawned child never runs `execve()` without `(PID, STARTTIME)` recorded, leaving only the sub-millisecond pre-`execve()` trampoline exit window (Case B, holding zero service sockets) plus external/socketless escapes (Case H).
- Because neither process groups nor `PR_SET_CHILD_SUBREAPER` proves complete descendant termination once `execve()` runs, **Phase 1 conservatively refuses unattended post-`execve()` restarts** until all cgroup v2 verification gates in [`cgroup-v2-containment.md`](cgroup-v2-containment.md) are implemented and runtime-tested in QEMU (Milestone 3.3.3D).

---

## 3. Restart Policy, Exponential Backoff & Burst Quarantine

### 3.1 Policy Semantics

| `RESTART_POLICY` | Unexpected `exit(0)` | Non-zero Exit / Signal / `START_TIMEOUT` / Watchdog *(Phase 1 vs. Cgroup v2)* | Intentional `STOP` or System Shutdown |
| :--- | :--- | :--- | :--- |
| **`never`** | -> `Quarantined` (Phase 1) / `Stopped` *(only pre-exec or post-M3.3.3D cgroup v2)* | -> `Quarantined` (Phase 1 post-exec) / `Failed` -> `Stopped` *(pre-exec or post-M3.3.3D cgroup v2)* | -> `Quarantined` (`STOP` post-exec in Phase 1) / `Stopped` (`SHUTDOWN` or post-M3.3.3D cgroup v2) |
| **`on-failure`** | -> `Quarantined` (Phase 1) / `Stopped` *(post-M3.3.3D cgroup v2)* | `Restarting` applies in Phase 1 **only** when execution never occurred (`Outcome B` `exec_pipe` `errno`); any post-`execve()` exit -> **`Quarantined`** until Milestone 3.3.3D cgroup v2 verifies complete tree termination! | -> `Quarantined` (`STOP` post-exec in Phase 1) / `Stopped` (`SHUTDOWN` or post-M3.3.3D cgroup v2) |
| **`always`** | Post-`execve()` in Phase 1 -> **`Quarantined`** (unattended post-`execve()` restart awaits cgroup v2 proof); pre-exec failure -> `Restarting` | Pre-exec `Outcome B` failure -> `Restarting` *(unless burst exceeded)*; post-`execve()` failure -> **`Quarantined`** in Phase 1 | -> `Quarantined` (`STOP` post-exec in Phase 1) / `Stopped` (`SHUTDOWN` or post-M3.3.3D cgroup v2) |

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
   - Any unit still alive after `STOP_TIMEOUT` receives `SIGKILL` (`pidfd_send_signal` + `-pgid`) cleanly (logging `ERROR` timeout kill) and waits up to a bounded final reap window (`1000 ms`) for `waitpid` (proceeding cleanly without deadlocking shutdown if D-state or `setsid()`-escaped descendants linger).
   - **Retain post-`execve()` service `.meta` and `MANAGED_SOCKET` paths untouched** during Phase 1 ordinary `SHUTDOWN` (`/run` `tmpfs` clears cleanly on reboot/poweroff; shutdown does not delete uncertain metadata or claim descendant tree termination).
5. Stop **`down-logd` strictly last** so final crash, pipe-drain, drop-summary, and teardown diagnostics flush to `/var/log/down.log` cleanly.
6. Close and remove only manager-owned `FD_CLOEXEC` `/run/down/svcmgr.sock` and `/run/down/notify.sock` descriptors under `flock(svcmgr.lock)`, flush remaining handles, and exit `0`.
