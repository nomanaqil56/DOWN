# ADR-0003: DOWN Service Manager (`down-svcmgr`) Design Decisions

- **Status**: Accepted (Phase 1 Implemented in Milestone 3.3.2B; Stage 1 Cgroup v2 Process Containment Implemented in Milestone 3.3.3D; Stage 2/3 Resource Controller Limits Deferred)
- **Date**: 2026-12-30
- **Milestone**: 3.3.2A — Service Manager Architecture and Engineering Specification

## Context

Milestones 3.3.1A and 3.3.1B implemented [`down-runtime`](../../system/down-runtime/README.md) (`epoll`, `timerfd`, `signalfd`, `AF_UNIX` IPC with `SO_PEERCRED` and `SO_PASSCRED`/`SCM_CREDENTIALS`, non-blocking `UnixSeqpacketStream` completion, `KEY=VALUE` parser, `/proc` readers, and `NOTIFY_SOCKET` helpers) and the centralized logging daemon [`down-logd`](../../system/down-logd/README.md).

`down-logd` intentionally refuses to auto-unlink pre-existing `/run/down/log.sock` paths on bind or destructor teardown (avoiding TOCTOU unlink hazards), leaving managed runtime socket lifecycle ownership and service supervision to `down-svcmgr`. Meanwhile, BusyBox `/sbin/init` remains PID 1 with no dependency DAG, service readiness tracking, crash-loop burst limits, or non-blocking child supervision.

Milestone 3.3.2A establishes the complete architectural decisions for `down-svcmgr` before implementation begins in Milestone 3.3.2B.

## Decisions

### 1. Explicit Distinction Between Process Alive (`Running`) and Service Operational (`Ready`)
- Adopt a 10-state unit machine (`Inactive`, `Queued`, `Starting`, `Running`, `Ready`, `Stopping`, `Stopped`, `Failed`, `Restarting`, `Quarantined`).
- A process whose `execve()` succeeds enters **`Running`**, **not** `Ready`. Dependents in `DEPENDS_ON` remain `Queued` until the dependency emits kernel-authenticated `READY=1` via `NOTIFY_SOCKET` (matched by `SCM_CREDENTIALS.pid == unit.pid`) or declares explicit `READINESS_MODE=none`.

**Alternatives Rejected**:
- *Treating `fork`/`exec` return `0` as operational readiness (`6`-state collapsed model)*: Race conditions occur immediately when dependents try connecting to `/run/down/*.sock` before the dependency has finished binding sockets and opening files (`down-logd` binds `log.sock` and opens `/var/log/down.log` *before* emitting `READY=1`).

### 2. Single-Threaded `fork()` + Clean Child + `execve()` with Correlated Nonblocking Confirmation
- Pre-resolve paths, args, env, and UID/GIDs in the parent before `fork()`. Create `stdout`, `stderr`, and `exec_pipe` with `pipe2(O_CLOEXEC)`, setting `O_NONBLOCK` **only** on parent read ends so child `stdout`/`stderr` remain standard blocking descriptors (and child trampoline preserves `exec_wr` `FD_CLOEXEC` untouched). Monitor `exec_pipe` asynchronously in `Epoll` under `EXEC_CONFIRM_TIMEOUT`, always correlating `exec_rd` with child lifecycle state rather than treating `EOF` alone as `execve()` proof (since `SIGKILL`/early exit before `execve()` also closes `O_CLOEXEC` FDs and `epoll_wait()` may deliver `exec_rd` and `SignalFd(SIGCHLD)` in either order): confirm live `waitpid(pid, WNOHANG) == 0` on `EOF` (`Outcome A`), drain `exec_rd` inside `SIGCHLD` to recover buffered 4-byte `errno` failures (`Outcome B`), and quarantine any ambiguous dead-on-`EOF`/post-gate termination (`Outcome C`/`D`) without transitioning to `Running`/`Ready`.
- Use fixed `512 B` per-stream pipe buffers, `<= 4 KiB` per-turn read quanta, and nonblocking `MSG_DONTWAIT` log forwarding with dropped-line/byte counters when `log.sock` saturates.

**Alternatives Rejected**:
- *`posix_spawn()`*: Standard POSIX `posix_spawn` does not provide `setgroups`/`setgid`/`setuid` privilege dropping or `prctl(PR_SET_PDEATHSIG, SIGTERM)` without complex non-portable workarounds, whereas a single-threaded manager performs `fork()` safely without multi-threaded `malloc` lock hazards.
- *Blocking parent reads on `exec_pipe` or setting `O_NONBLOCK` on child `stdout`/`stderr`*: Blocking `exec_pipe` reads risk hanging the whole event loop on a wedged child, while `O_NONBLOCK` on child write ends breaks normal blocking `stdout`/`stderr` assumptions in services.
- *Launching commands through `/bin/sh -c`*: Adds unnecessary shell startup RAM/latency and command-injection surface; `EXEC` + `ARGUMENTS` executes binaries directly.

### 3. Single Multiplexed `TimerFd` Instead of Per-Unit Timer FDs
- Track `START_TIMEOUT`, `STOP_TIMEOUT`, `RESTART_DELAY`, and watchdog deadlines inside a bounded fixed-size unit array driven by **one** `down_runtime::event::TimerFd` armed to the earliest pending deadline.

**Alternatives Rejected**:
- *Dedicated `TimerFd` per unit (`4` timers x `N` services)*: Consumes dozens of unnecessary kernel file descriptors and `epoll` slots on minimal `RLIMIT_NOFILE = 1024` embedded systems.
- *Fixed `100ms` polling tick*: Violates DOWN OS's `0%` idle polling rule; a single dynamic `TimerFd` consumes zero wakeups when all services are healthy in steady state.

### 4. Process Groups (`-pgid`) + Subreaper + Fail-Closed Phase 1 Socket Policy
- Isolate each cooperative child into its own process group (`setpgid(0, 0)`), set direct-child `PR_SET_PDEATHSIG`, enable `PR_SET_CHILD_SUBREAPER` while alive, track `pidfd` (`SYS_pidfd_open`) + atomic two-phase `/run/down/state/<SERVICE_ID>.meta` (`PHASE=launching` pre-`fork()`, `PHASE=forked` with `(pid, pgid, starttime)` written **before** `gate_pipe` allows `execve()`, `PHASE=running` only after correlated `exec_pipe` `EOF` + `waitpid == 0` live-child confirmation), and signal `-pgid` during `Stopping` escalation (`SIGTERM` -> `SIGKILL`).
- Explicitly separate *main PID termination*, *process-group termination*, *complete process-tree termination*, and *socket-ownership termination*: under Phase 1 Linux mechanisms without cgroup v2, verified main-PID exit/reap, `-pgid` signals, PID absence, `starttime` mismatch, or ordinary shutdown prove at most single-PID/PGID death and **never** prove descendants exited or released `MANAGED_SOCKET` FDs.
- Preserve `down-runtime`'s strict non-auto-unlinking socket design: `down-svcmgr` holds `/run/down/svcmgr.lock` (`flock`) and may unlink only its own `FD_CLOEXEC` sockets (`svcmgr.sock`, `notify.sock`). In Phase 1, `down-svcmgr` **never treats an absent `MANAGED_SOCKET` (`ENOENT`) as proof that surviving `setsid()` or socketless descendants terminated** and **never deletes `.meta` solely because `MANAGED_SOCKET` is absent (`ENOENT`)** once execution occurred or may have occurred. `.meta` may be removed automatically only when execution is known never to have occurred (after verifying no unexpected socket exists), or retained untouched during `SHUTDOWN` until reboot clears `/run`. Any unit whose `execve()` ran or may have run retains `.meta` (and any `MANAGED_SOCKET`) across non-shutdown stop/crash/timeout/Cases C–H and enters `Quarantined` (`[PROCESS_TREE_UNVERIFIED_PHASE1]`). Automatic restarts in Phase 1 apply only when execution never occurred (`Outcome B` `exec_pipe` `errno`); operator `RESET` clears retained `.meta` and transitions `Quarantined -> Inactive` (never auto-restarting) only when sockets/corrupt state are absent and explicit `ACK_UNVERIFIED_TREE=1` is passed as an **acknowledged manual risk override** (not proof of process-tree exit, even after manual `/proc` inspection). Full post-`execve()` process-tree reclamation and automatic restarts require Milestone 3.3.3 cgroup v2 to satisfy pre-exec placement, anti-escape confinement, `cgroup.kill`, empty `cgroup.procs`, and QEMU descendant-escape tests.

**Alternatives Rejected**:
- *Re-introducing `Drop` check-then-unlink inside `down-runtime`*: Already rejected due to unavoidable userspace `lstat`/`unlink` TOCTOU races.
- *Assuming active `cgroup v2` containment in Phase 1*: `CONFIG_MEMCG=y` is compiled in kernel `6.18.7`, but `/sys/fs/cgroup` is unmounted and undelegated today; cgroup enforcement belongs strictly to a dedicated future milestone with runtime QEMU verification.

### 5. Flat `UPPER_SNAKE_CASE` Manifests Reusing `KeyValueConfig` (`8 KiB` Cap, Static `ARGS` First)
- Reuse `down_runtime::config::KeyValueConfig` with `allow_duplicates = false`, `max_bytes = 8192`, strict unknown-key rejection, and fail-closed `O_NOFOLLOW` regular-file verification under `/etc/down/services/<id>.service`.
- Defer `WORKING_DIRECTORY` and arbitrary `ENVIRONMENT` (or apply strict `LD_*` blocklist) in initial Phase 1 since `down-logd` cleanly accepts `--config <path>`.

### 6. BusyBox `init` Coexistence via `/etc/init.d/S15down-svcmgr` First (No PID 1 Change)
- Keep BusyBox `/sbin/init` as PID 1 and start/stop `down-svcmgr` via BusyBox's existing `rcS`/`rcK` lifecycle while preserving `console` `getty` and `S01syslogd` recovery paths cleanly until `down-init` passes Stage 2 kernel-override testing (`init=/usr/bin/down-init`).

## Trade-offs & Uncertainties

- **BusyBox `rcS`/`rcK` vs. `inittab` `respawn`**: Running via `S15down-svcmgr` preserves clean ordered teardown in `rcK`, whereas `inittab` `respawn` automatically recovers a crashed manager; Milestone 3.3.2B must benchmark and test crash/shutdown edge cases in QEMU to confirm the safest default.
- **`net.unix.max_dgram_qlen = 10` Default**: Under parallel Tier 1/2 startup bursts, multiple services emitting datagrams to `/run/down/log.sock` or `/run/down/notify.sock` may hit `WouldBlock` (`EAGAIN`) unless `/etc/sysctl.d/` bumps `max_dgram_qlen` cleanly or senders back off.
- **Unprivileged Service User Accounts**: Target `/etc/passwd` currently has generic system accounts, lacking service-specific UIDs (`_down-logd`, etc.); moving services off `root` cleanly requires Buildroot package `USERS` definitions.
- **Phase 1 Post-`execve()` Automatic Restarts & Socket Reclamation Require Verified Cgroup v2 (`tmpfs` Scope)**: Two-phase `/run/down/state/*.meta` + `gate_pipe` closes the post-`execve()` untracked-child crash window within a single kernel boot (`tmpfs` clears `/run/down/state/` and sockets on reboot), and Phase 1 quarantine eliminates duplicate launches alongside escaped `setsid()` or socketless survivors. However, unattended post-`execve()` crash-restarts (`down-logd`, etc.) and `MANAGED_SOCKET` reclamation strictly await Milestone 3.3.3 cgroup v2 runtime verification across all 5 gates (`cgroup.procs` pre-exec placement, escape confinement, `cgroup.kill`, empty `cgroup.procs`, and QEMU escape tests); compile-time `CONFIG_CGROUPS=y`/`CONFIG_MEMCG=y` alone never establish containment.
- **Budgets Remain Unmeasured**: `<= 500 KiB` binary / `<= 1.5 MiB` `Pss` targets for `down-svcmgr` are **proposed estimates (not measured)** until implemented and measured via `/proc/<pid>/smaps_rollup` in QEMU.
