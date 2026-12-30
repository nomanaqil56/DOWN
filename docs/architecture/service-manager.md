# DOWN Service Manager Architecture (`down-svcmgr`)

- **Milestone**: 3.3.2A — Service Manager Architecture and Engineering Specification
- **Status**: Approved Design Blueprint (Design-only; **not yet implemented or runtime-tested**)
- **Target Platform**: Linux `6.18.7` (`aarch64` QEMU `virt` and embedded/TV SoCs), glibc `2.44`, Rust `1.101.0` (`edition = "2024"`), Buildroot `2026.11`

> Detailed specifications for manifests, supervision/recovery, IPC/ownership, and ADR rationale live in [`service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), and [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md).

---

## 1. Architectural Foundations & Constraints

`down-svcmgr` is the central userspace process supervisor and dependency orchestrator for DOWN OS. It builds exclusively atop [`down-runtime`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) with zero external third-party crates, single-threaded event-driven execution (`epoll`, `signalfd`, `timerfd`), and bounded stack/static allocations:

- **Compatibility with `down-runtime`**: Uses `down_runtime::error::DownError`, `down_runtime::config::KeyValueConfig`, `down_runtime::event::{Epoll, SignalFd, TimerFd}`, `down_runtime::ipc::{UnixSeqpacketListener, UnixSeqpacketStream, UnixDgramSocket}`, and `down_runtime::notify::NotifyReceiver`.
- **Compatibility with `down-logd`**: Launches [`down-logd`](file:///D:/DOWN/PROJECT/system/down-logd/README.md) first (Tier 0), captures managed service `stdout`/`stderr` pipes, and forwards lines as valid `<LEVEL>\0<SERVICE>\0<MESSAGE>` datagrams (`<= 576` B) over `/run/down/log.sock`.
- **Non-disruptive BusyBox Coexistence**: BusyBox `/sbin/init` remains PID 1 during initial development and benchmarking (`Milestone 3.3.2B`). `down-init` remains a separate deferred milestone.
- **No Unverified Cgroup Assumptions**: Kernel `6.18.7` compiles `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y`, but `cgroup2` is not mounted and `+memory` delegation is not configured yet. Cgroup memory limits remain a deferred post-verification extension.

---

## 2. Responsibility Boundaries Across System Components

| Component | Exclusive Responsibilities | Explicitly Out of Scope |
| :--- | :--- | :--- |
| **`down-svcmgr`** | Service manifest discovery & validation; static DAG resolution & cycle detection; `stdout`/`stderr` capture forwarding; non-PID-1 child process launch & supervision; readiness tracking; restart backoff & burst quarantine; reverse-order shutdown; `/run/down/` directory and `MANAGED_SOCKET` lifecycle cleanup; `svcmgr.sock` control & status reporting. | Direct log storage/formatting (`down-logd`); `/proc`/`/sys` telemetry sampling (`down-healthd`); PID 1 early mounts/system `reboot()` (BusyBox `init` / future `down-init`); GUI/media rendering. |
| **`down-logd`** | Binding `/run/down/log.sock` (`SO_PASSCRED`), validating `<LEVEL>\0<SERVICE>\0<MESSAGE>`, authenticating sender credentials via `SCM_CREDENTIALS`, writing bounded `/var/log/down.log`, and signaling `READY=1`/`STOPPING=1` via `NOTIFY_SOCKET`. | Starting/stopping processes; managing `/run/down/` cleanup or other services' sockets. |
| **`down-healthd`** *(future)* | Periodic `/proc` & `/sys` system metrics collection (via `down_runtime::sysinfo`), threshold evaluation, and read-only status queries against `/run/down/svcmgr.sock`. | Forking, signaling, or restarting supervised daemons. |
| **`down-init`** *(future)* | Minimal PID 1 early filesystem mounts, global PID 1 zombie reaping, launching/supervising `down-svcmgr`, and calling kernel `reboot()` after `down-svcmgr` drains. | Parsing service unit DAGs, socket control RPC, or log forwarding. |
| **Linux Kernel (`6.18.7`)** | Preemptive scheduling, virtual memory, `AF_UNIX` transport, kernel `SO_PEERCRED`/`SCM_CREDENTIALS` enforcement, signal delivery (`SIGCHLD`, `SIGTERM`, `SIGKILL`), process groups, subreaper adoption (`PR_SET_CHILD_SUBREAPER`), `epoll`/`signalfd`/`timerfd`. | Policy, dependency DAG ordering, restart limits, or application readiness semantics. |

---

## 3. Proposed Internal Crate Structure (`system/down-svcmgr/`)

| Module | Single Responsibility |
| :--- | :--- |
| `main.rs` | CLI (`--config`, `--services-dir`, `--help`, `--version`), privilege/directory check, startup & exit status. |
| `manifest.rs` | Directory scan (`/etc/down/services/*.service`) and strict [`KeyValueConfig`](file:///D:/DOWN/PROJECT/system/down-runtime/src/config.rs) parsing/validation. |
| `graph.rs` | Dependency DAG builder, Kahn's topological sort, cycle tracing, startup/shutdown ordering, cascade queries. |
| `state.rs` | Fixed-capacity unit table and strict 10-state transition machine (separating `Running` from `Ready`). |
| `process.rs` | Child `fork`/`execve`, `setpgid(0, 0)`, UID/GID drop, sanitized env, `stdout`/`stderr` non-blocking pipes, `waitpid`/`pidfd`. |
| `timer.rs` | Single multiplexed `TimerFd` scheduler managing `START_TIMEOUT`, `STOP_TIMEOUT`, `RESTART_DELAY`, and watchdog deadlines. |
| `ipc.rs` | `/run/down/svcmgr.sock` (`SOCK_SEQPACKET` + `SO_PEERCRED`) server and client table (`<= 16` clients). |
| `notify.rs` | `/run/down/notify.sock` (`NotifyReceiver`) validation (`SCM_CREDENTIALS.pid == unit.pid`) and `down-logd` forwarding client. |
| `manager.rs` | Central single-threaded `Epoll` event loop integrating signal, pipe, IPC, notification, and timer callbacks. |

---

## 4. Service Lifecycle State Machine

`down-svcmgr` strictly distinguishes between a **live OS process** (`Running`) and an **operational service ready to accept dependents** (`Ready`). Succeeding `fork`/`execve` alone never unblocks dependent services unless `READINESS_MODE=none` is explicitly selected.

### 4.1 State Definitions

| State | Meaning | Dependents Unblocked? | Process Alive? |
| :--- | :--- | :--- | :--- |
| **`Inactive`** | Valid manifest loaded; unit disabled or idle before activation. | No | No |
| **`Queued`** | Start requested; waiting for all `DEPENDS_ON` targets to reach `Ready` and optional `WANTS` to settle. | No | No |
| **`Starting`** | `down-svcmgr` is executing pre-launch socket cleanup, pipe creation, `fork()`, and child `execve()` verification. | No | Forking |
| **`Running`** | `execve()` succeeded and child PID is tracked; waiting for `READY=1` (when `READINESS_MODE=notify`) within `START_TIMEOUT`. *(For `READINESS_MODE=none`, advances immediately to `Ready` once `execve()` succeeds.)* | **No** | Yes |
| **`Ready`** | Operational readiness confirmed (`READY=1` authenticated by `SCM_CREDENTIALS`, or `READINESS_MODE=none`). Watchdog tracking (if any) active. | **Yes** | Yes |
| **`Stopping`** | Teardown requested (`STOP`, system shutdown, `START_TIMEOUT`, `WATCHDOG`, or hard dependency loss). `SIGTERM` sent to `-pgid`; `STOP_TIMEOUT` armed before `SIGKILL`. | **No** | Terminating |
| **`Stopped`** | Clean terminal inactive state after requested stop (`Stopping`) or clean exit (`exit(0)`) under `never` / `on-failure`. No automatic timer running. | No | No |
| **`Failed`** | Abnormal termination (spawn/`exec` error, non-zero exit, signal kill, startup timeout, watchdog miss, or unexpected `exit(0)` under `always` policy). Transient evaluation state before `Restarting`, `Quarantined`, or `Stopped`. | No | No |
| **`Restarting`** | Eligible failure waiting for bounded exponential backoff (`RESTART_DELAY`) before returning to `Queued`. Cancelled immediately on `STOP` or shutdown. | No | No |
| **`Quarantined`** | Burst limit exceeded (`> RESTART_LIMIT` failures inside `RESTART_WINDOW`). Automatic restarts halted (`0%` CPU). Requires explicit `RESET` / `START` RPC to clear. | No | No |

### 4.2 State-Transition Diagram

```text
  [Load Manifest] --> Inactive
                         | (boot / START)
                         v
                       Queued <------------------------------+
                         | (all DEPENDS_ON == Ready          | (backoff timer
                         |  & WANTS settled)                 |  expires)
                         v                                   |
                      Starting -----(fork/exec error)----> Failed
                         |                                   ^  |
       (exec ok)         |         (unexpected exit / crash) |  | (burst <= limit &
         +---------------+--------------------+              |  |  policy allows)
         v                                    |              |  v
      Running --(READY=1 or mode=none)--> Ready              | Restarting
       |   ^                               |                 |   |
       |   +-------(WATCHDOG=1)------------+                 |   | (STOP /
       |                                                     |   |  shutdown)
       +---(START_TIMEOUT / crash)---+     (STOP / shutdown /|   |
                                     |      dep lost /       |   |
                                     v      WATCHDOG expiry) |   |
                                  Stopping <-----------------+   |
                                     |                           |
                    (reaped after    | (timeout -> SIGKILL)      |
                     requested stop) +-----> Stopped <-----------+
                                               ^
      Failed ---(RESTART_LIMIT exceeded)---> Quarantined
        |                                       |
        +---(policy=never)-----> Stopped        +--(manual RESET / START)--> Inactive / Queued
```

### 4.3 Permitted Transitions, Triggers & Invalid Transitions

| From | Event / Trigger | To | Responsible Action | Invalid Transition Handling |
| :--- | :--- | :--- | :--- | :--- |
| `Inactive` | Boot auto-start / `START` RPC | `Queued` | Enqueue for dependency check | Ignore `STOP`/`RESET` (return idempotent `OK` or `InvalidState`) |
| `Queued` | All `DEPENDS_ON` == `Ready`, `WANTS` settled | `Starting` | Prepare owned paths, pipes, `fork` | Reject `READY=1` (no PID exists yet) |
| `Queued` | `STOP` / shutdown / hard dep `Quarantined` | `Stopped` / `Inactive` | Cancel queued launch cleanly | — |
| `Starting` | `execve` confirmed via `CLOEXEC` pipe | `Running` | Track PID/pgid; arm `START_TIMEOUT` (or enter `Ready` if `mode=none`) | `Queued`/`Inactive` cannot transition straight to `Ready` |
| `Starting` | `fork`/`exec` or pre-exec failure | `Failed` | Log error; enter restart evaluation | — |
| `Running` | Authenticated `READY=1` (`SCM_CREDENTIALS.pid == pid`) | `Ready` | Cancel `START_TIMEOUT`; notify dependents to advance from `Queued` | Untrusted PID `READY=1` ignored and logged |
| `Running` | `START_TIMEOUT` expired or `STOP` | `Stopping` | `SIGTERM -pgid`; arm `STOP_TIMEOUT` | Cannot stay in `Running` past `START_TIMEOUT` |
| `Running` | Unexpected exit (`SIGCHLD`) | `Failed` | `waitpid`, drain pipes, update burst window | — |
| `Ready` | Authenticated `WATCHDOG=1` | `Ready` | Refresh watchdog deadline (when configured) | Watchdog timeout -> `Stopping` (`stop_reason=Failure`) -> `Failed` |
| `Ready` | `STOP` / shutdown / hard dep lost | `Stopping` | `SIGTERM -pgid`; arm `STOP_TIMEOUT`; stop dependents first | Cannot `fork` duplicate PID while `Ready` |
| `Ready` | Unexpected `SIGCHLD` exit | `Stopped` / `Failed` | `exit(0)` cleanly stops (`never`/`on-failure`); error or `always` -> `Failed` | — |
| `Stopping` | `STOP_TIMEOUT` expires before reap | `Stopping` | Escalate to `SIGKILL -pgid` (keep bounded kill-wait timer) | Never return to `Ready` during active `Stopping` |
| `Stopping` | `SIGCHLD` reaped (`waitpid`) | `Stopped` (if admin/shutdown) or `Failed` (if timeout kill during health/start failure) | Explicitly unlink unit's `MANAGED_SOCKET` under `/run/down/` | Duplicate `STOPPING=1` logged once cleanly |
| `Failed` | Policy allows restart & burst within limit | `Restarting` | Compute exponential delay; arm multiplexed backoff `TimerFd` | Never spawn directly inside `SIGCHLD` handler without backoff check |
| `Failed` | Failures in `RESTART_WINDOW` exceed `RESTART_LIMIT` | `Quarantined` | Emit `CRITICAL` log; stop hard dependents | Cannot auto-restart from `Quarantined` |
| `Failed` | `RESTART_POLICY=never` | `Stopped` | Stop hard dependents; remain inactive | — |
| `Restarting` | Backoff timer fires (`DEPENDS_ON` still `Ready`) | `Queued` | Enqueue for launch retry | `STOP` cancels timer and moves `Restarting -> Stopped` |
| `Quarantined` | Explicit operator `RESET` or `START` via `svcmgr.sock` | `Inactive` / `Queued` | Zero burst counter; re-validate dependencies | Reject unprivileged callers (`uid != 0`) |

---

## 5. Dependency Resolution Strategy (DAG)

`down-svcmgr` models units as a static Directed Acyclic Graph resolved at manifest load/reload before spawning any service:

- **Hard Dependencies (`DEPENDS_ON`)**: Imply startup ordering (`dep` must reach **`Ready`** before `unit` transitions `Queued -> Starting`), runtime liveness binding (if `dep` transitions to `Quarantined`, `Stopped`, or unrecoverable `Failed`, `down-svcmgr` stops `unit` in reverse order), and validation failure if `dep` does not exist in `/etc/down/services/`.
- **Optional Dependencies (`WANTS`)**: Imply startup ordering *only if present* and never stall boot permanently or tear down dependents if the wanted service fails or enters `Quarantined`. Unblocked once `wanted` reaches a settled state (`Ready`, `Failed`, `Stopped`, `Quarantined`, or missing).
- **Multiple Independent Services**: Any subset of `Queued` units whose dependencies are satisfied in the same scheduling pass transitions to `Starting` sequentially without blocking on one another's `START_TIMEOUT` (concurrent readiness convergence in `epoll`).
- **Shutdown Ordering**: Computed via reverse topological order of the DAG so high-level consumers (`down-tv-ui`, `down-mediad`, `down-healthd`) receive `SIGTERM` cleanly before mid-tier services, and `down-logd` shuts down **last**.

### 5.1 Cycle Detection & Scheduling Pseudocode (Kahn's Algorithm)

```text
function resolve_dag(units):
    for each unit in units:
        for each dep in unit.depends_on:
            if dep not in units:
                mark_invalid_manifest(unit, "missing hard dependency: " + dep)
        for each opt in unit.wants:
            if opt not in units:
                log_warning("missing optional dependency " + opt + " for " + unit.id)

    // Compute in-degrees over valid dependency edges (edge: dep -> dependent)
    in_degree = map(unit -> 0)
    adj = map(unit -> [])
    for each unit in valid_units:
        for each edge in (unit.depends_on union existing(unit.wants)):
            adj[edge].push(unit)
            in_degree[unit] += 1

    queue = FIFO of units where in_degree[unit] == 0 (sorted by SERVICE_ID for determinism)
    topo_order = []
    while queue not empty:
        u = queue.pop_front()
        topo_order.push(u)
        for each v in adj[u]:
            in_degree[v] -= 1
            if in_degree[v] == 0:
                queue.push_back(v)

    // Any node with remaining in_degree > 0 belongs to or depends on a cycle
    if len(topo_order) < len(valid_units):
        for each u in valid_units where in_degree[u] > 0:
            mark_cycle_rejected(u)    // Never launched; log ERROR to down-logd

    return topo_order, reverse(topo_order)
```

---

## 6. Resource Budget Strategy & Measurements vs. Proposed Targets

Per Section 5 of the DOWN OS Engineering Constitution and [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md), measured baselines remain strictly separated from unmeasured targets:

- **Measured Precedents**:
  - Stripped ARM64 [`down-info`](file:///D:/DOWN/PROJECT/down-system/README.md): `320,136` bytes ELF.
  - Stripped ARM64 [`down-logd`](file:///D:/DOWN/PROJECT/system/down-logd/README.md): `299,656` bytes ELF; live QEMU idle footprint **`588 KiB` `Pss`**, **`1,604 KiB` `VmRSS`**, **`104 KiB` `Private_Dirty`**, **`Threads: 1`**.
- **Proposed `down-svcmgr` Resource Targets (`NOT MEASURED`)**:
  - Fixed-capacity unit array (e.g. `MAX_UNITS = 64` static/pre-sized slots) instead of dynamic hash maps resizing during runtime.
  - One `Epoll` FD, one `SignalFd` (`SIGCHLD`, `SIGTERM`, `SIGINT`), one **single multiplexed `TimerFd`** (for all `START_TIMEOUT`/`STOP_TIMEOUT`/`RESTART_DELAY`/watchdog deadlines), two socket FDs (`svcmgr.sock`, `notify.sock`), and at most `2` capture pipes per active child.
  - Zero worker threads; zero heap growth during steady-state `epoll_wait()` using reusable stack `[u8; 4096]` (`svcmgr.sock`) and `[u8; 576]` (`notify.sock`) buffers.
  - Proposed budgets (**not measured**): binary `<= 500 KiB`, idle `Pss <= 1.5 MiB`, idle CPU `< 0.1%`, core startup overhead `< 100 ms`.

---

## 7. Unresolved Engineering Questions (To Settle Prior to / During Milestone 3.3.2B)

1. **BusyBox Launch Mode (`/etc/init.d/S15down-svcmgr` vs. `/etc/inittab` `respawn`)**: [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md) recommends `/etc/init.d/S15down-svcmgr` for deterministic `rcS`/`rcK` start/stop ordering, whereas `inittab` `respawn` provides BusyBox-managed restart of `down-svcmgr` itself; this must be benchmarked and tested on QEMU shutdown in Milestone 3.3.2B.
2. **Sysctl Tuning for Kernel `net.unix.max_dgram_qlen`**: Minimal Linux `6.18.7` defaults `net.unix.max_dgram_qlen` to `10` (observed directly during Milestone 3.3.1B QEMU tests). With multiple services booting concurrently in Tier 1/2, burst logging into `/run/down/log.sock` or `/run/down/notify.sock` could hit `EAGAIN` unless senders handle backoff cleanly or `/etc/sysctl.d` raises `max_dgram_qlen` explicitly (e.g. `64`).
3. **Unprivileged Service UID/GID Allocation in Buildroot**: Target `/etc/passwd` currently has generic system accounts (`daemon`, `www-data`, `nobody`) and `/etc/group` has `video`/`audio`/`netdev`, without `_down-logd` or `_down-netd`. Adding minimal dedicated non-root system accounts cleanly via Buildroot package `USERS` tables needs coordination before moving core daemons off `uid=0`.
4. **Cgroup v2 Activation Sequencing**: Kernel `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y` are built in, but `/etc/fstab` / init does not mount `cgroup2` at `/sys/fs/cgroup` yet. Delegating memory ceilings requires future fstab/init mount and QEMU enforcement validation.
5. **Client Helper Extraction into `down-runtime`**: Should `LogClient` (`<LEVEL>\0<SERVICE>\0<MESSAGE>` sender) move into `down-runtime` so `down-svcmgr` stdout/stderr forwarding and future daemons share one formatter, or stay in a lightweight helper? Settling this cleanly avoids duplicating wire-format encoding across daemons.
