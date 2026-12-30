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
| **`down-svcmgr`** | Service manifest discovery & validation; static DAG resolution with cycle/blocked classification; two-phase provisional-to-confirmed launch registration (`PHASE=launching|forked|running` + `gate_pipe`), nonblocking `execve()` confirmation & read-end `O_NONBLOCK` `stdout`/`stderr` capture forwarding; non-PID-1 child supervision & fail-closed `(pid, starttime)` crash recovery; readiness tracking; restart backoff & burst quarantine; reverse-order shutdown; `/run/down/` directory, state metadata, manager-owned `svcmgr.sock`/`notify.sock`, and conservative Phase 1 `MANAGED_SOCKET` protection; `svcmgr.sock` control & status reporting. | Direct log storage/formatting (`down-logd`); `/proc`/`/sys` telemetry sampling (`down-healthd`); PID 1 early mounts/global fallback reaping/system `reboot()` (BusyBox `init` / future `down-init`); cgroup v2 process-tree containment & post-`execve` automated socket reclamation (deferred until mounted/delegated/tested); GUI/media rendering. |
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
| `graph.rs` | Dependency DAG builder, Kahn's topological sort, `u64` transitive cycle vs. blocked-downstream classification, startup/shutdown ordering, cascade queries. |
| `state.rs` | Fixed-capacity unit table, two-phase `/run/down/state/<id>.meta` atomic serialization (`launching`/`forked`/`running` + `starttime`), per-stream pipe line buffers & drop counters, and strict 10-state transition machine (separating `Running` from `Ready`). |
| `process.rs` | Child `fork`/`execve` (pre-resolved UID/GID), `gate_pipe` barrier, `pipe2(O_CLOEXEC)` + read-end `O_NONBLOCK`, nonblocking `exec_pipe` state, `setpgid(0, 0)`, direct-child `PR_SET_PDEATHSIG`, sanitized env, `waitpid`/`pidfd`. |
| `timer.rs` | Single multiplexed `TimerFd` scheduler managing `EXEC_CONFIRM_TIMEOUT`, `START_TIMEOUT`, `STOP_TIMEOUT`, `RESTART_DELAY`, and watchdog deadlines. |
| `ipc.rs` | `/run/down/svcmgr.sock` (`SOCK_SEQPACKET` + `SO_PEERCRED`) server and client table (`<= 16` clients). |
| `notify.rs` | `/run/down/notify.sock` (`NotifyReceiver`) validation (`SCM_CREDENTIALS.pid == unit.pid`) and bounded nonblocking `down-logd` forwarding client. |
| `manager.rs` | Central single-threaded `Epoll` event loop integrating signal, nonblocking `exec_pipe`, `stdout`/`stderr` read quantum, IPC, notification, and timer callbacks. |

---

## 4. Service Lifecycle State Machine

`down-svcmgr` strictly distinguishes between a **live OS process** (`Running`) and an **operational service ready to accept dependents** (`Ready`). Succeeding `fork`/`execve` alone never unblocks dependent services unless `READINESS_MODE=none` is explicitly selected.

### 4.1 State Definitions

| State | Meaning | Dependents Unblocked? | Process Alive? |
| :--- | :--- | :--- | :--- |
| **`Inactive`** | Valid manifest loaded; unit disabled or idle before activation. | No | No |
| **`Queued`** | Start requested; waiting for all `DEPENDS_ON` targets to reach `Ready` and optional `WANTS` to settle. | No | No |
| **`Starting`** | `down-svcmgr` prepared sockets/pipes (`O_CLOEXEC`, read-end `O_NONBLOCK`), called `fork()`, and is waiting **asynchronously** in `Epoll` for `exec_pipe` `EOF`/`errno` within `EXEC_CONFIRM_TIMEOUT`. | No | Forking |
| **`Running`** | `execve()` succeeded and child PID is tracked; waiting for `READY=1` (when `READINESS_MODE=notify`) within `START_TIMEOUT`. *(For `READINESS_MODE=none`, advances immediately to `Ready` once `execve()` succeeds.)* | **No** | Yes |
| **`Ready`** | Operational readiness confirmed (`READY=1` authenticated by `SCM_CREDENTIALS`, or `READINESS_MODE=none`). Watchdog tracking (if any) active. | **Yes** | Yes |
| **`Stopping`** | Teardown requested (`STOP`, system shutdown, `START_TIMEOUT`, `WATCHDOG`, or hard dependency loss). `SIGTERM` sent to `-pgid`; `STOP_TIMEOUT` armed before `SIGKILL`. | **No** | Terminating |
| **`Stopped`** | Clean terminal inactive state after requested stop (`Stopping`) or clean exit (`exit(0)`) under `never` / `on-failure`. No automatic timer running. | No | No |
| **`Failed`** | Abnormal termination (spawn/`exec` error, non-zero exit, signal kill, startup timeout, watchdog miss, or unexpected `exit(0)` under `always` policy). Transient evaluation state before `Restarting`, `Quarantined`, or `Stopped`. | No | No |
| **`Restarting`** | Eligible failure waiting for bounded exponential backoff (`RESTART_DELAY`) before returning to `Queued`. Cancelled immediately on `STOP` or shutdown. | No | No |
| **`Quarantined`** | Halted cleanly (`0%` CPU): triggered by burst failure limit (`> RESTART_LIMIT` inside `RESTART_WINDOW`), **uncertain socket/descendant ownership** after any post-`execve()` exit/stop/recovery when `MANAGED_SOCKET` remains on disk (`[SOCKET_TREE_UNVERIFIED_PHASE1]`, `[PID_RECYCLED_SOCKET_UNCERTAIN]`, `[STALE_SOCKET_OWNERSHIP_UNCERTAIN]`, `[UNOWNED_MANAGED_SOCKET]`), or corrupt state (`[CORRUPT_STATE_META]`). Requires operator verification & explicit `RESET` (`MANAGED_SOCKET` absent & `.meta` clean) before clearing. | No | No |

### 4.2 State-Transition Diagram

```text
  [Load Manifest] --> Inactive
                         | (boot / START)
                         v
                       Queued <------------------------------+
                         | (all DEPENDS_ON == Ready          | (backoff timer
                         |  & WANTS settled)                 |  expires)
                         v                                   |
                      Starting -----(exec errno / exit)---> Failed
                       |   |                                 ^  |
       (exec EOF ok)   |   +--(exec timeout / STOP)---+      |  | (burst <= limit &
         +-------------+                              |      |  |  policy allows)
         v                                            |      |  v
      Running --(READY=1 or mode=none)--> Ready ------+------+  Restarting
       |   ^                               |   |      |             |
       |   +-------(WATCHDOG=1)------------+   |      | (STOP /     | (STOP /
       |                                       |      |  shutdown / |  shutdown)
       +---(crash)---> Failed <---(crash)------+      |  dep lost / |
       |                                              |  WATCHDOG)  |
       +---(START_TIMEOUT / STOP)-------------------->+             |
                                                      v             |
                                                   Stopping <-------+
                                                      |    |
                                     +----------------+    +--(Phase 1: post-exec stop/crash
                                     | (socket absent:       |  while MANAGED_SOCKET exists)
                                     v  ENOENT)              v
                                  Failed / Stopped       Quarantined <--(RESET refused if
                                     |                       ^           socket/.meta remain)
        +---(RESTART_LIMIT)----------+                       |
        | (policy=never / clean stop)                        |
        v                                                    |
     Stopped                                                 +--(RESET when MANAGED_SOCKET absent)--> Inactive
```

### 4.3 Permitted Transitions, Triggers & Invalid Transitions

| From | Event / Trigger | To | Responsible Action | Invalid Transition Handling |
| :--- | :--- | :--- | :--- | :--- |
| `Inactive` | Boot auto-start / `START` RPC | `Queued` | Enqueue for dependency check | Ignore `STOP`/`RESET` (return idempotent `OK` or `InvalidState`) |
| `Queued` | All `DEPENDS_ON` == `Ready`, `WANTS` settled | `Starting` | Confirm `MANAGED_SOCKET` absent (`ENOENT`) & clean state (never delete uncertain sockets; move to `Quarantined` if present), persist `PHASE=launching`, `fork` + write `PHASE=forked` before `gate_pipe` release | Reject `READY=1` (no PID confirmed yet); abort fail-closed if `.meta` fails |
| `Queued` | `STOP` / shutdown / hard dep `Quarantined` | `Stopped` / `Inactive` | Cancel queued launch cleanly | — |
| `Starting` | `exec_pipe` `EOF` confirmed via `Epoll` | `Running` | Close `exec_rd`, atomically upgrade `.meta` to `PHASE=running` (fail closed `Stopping -> Failed` on `.meta` error), arm `START_TIMEOUT` (or enter `Ready` if `mode=none`) | `Queued`/`Inactive` cannot transition straight to `Ready` |
| `Starting` | `exec_pipe` `errno` (`execve()` never ran) or premature `SIGCHLD` reap | `Failed` / `Quarantined` | Close `exec_rd`/pipes cleanly; delete `.meta` only if `MANAGED_SOCKET` is absent (`ENOENT`), otherwise retain socket & `.meta` -> `Quarantined` | Never unlink existing socket or leak FDs |
| `Starting` | `EXEC_CONFIRM_TIMEOUT` expires before `EOF`/reap | `Stopping` | Close `exec_rd`, send `SIGKILL` (`pidfd`/`-pgid`), mark exec-timeout failure, await `SIGCHLD` reap -> `Failed` | Never spawn replacement child before stalled PID is reaped |
| `Running` | Authenticated `READY=1` (`SCM_CREDENTIALS.pid == pid`) | `Ready` | Cancel `START_TIMEOUT`; notify dependents to advance from `Queued` | Untrusted PID `READY=1` ignored and logged |
| `Running` | `START_TIMEOUT` expired or `STOP` | `Stopping` | `SIGTERM -pgid`; arm `STOP_TIMEOUT` | Cannot stay in `Running` past `START_TIMEOUT` |
| `Running` | Unexpected exit (`SIGCHLD`) | `Failed` / `Quarantined` | `waitpid`, drain pipes; clean `.meta` only if `MANAGED_SOCKET` absent (`ENOENT`), otherwise retain socket & `.meta` -> `Quarantined` (`[SOCKET_TREE_UNVERIFIED_PHASE1]`) | Never unlink existing socket |
| `Ready` | Authenticated `WATCHDOG=1` | `Ready` | Refresh watchdog deadline (when configured) | Watchdog timeout -> `Stopping` (`stop_reason=Failure`) -> `Failed` |
| `Ready` | `STOP` / shutdown / hard dep lost | `Stopping` | `SIGTERM -pgid`; arm `STOP_TIMEOUT`; stop dependents first | Cannot `fork` duplicate PID while `Ready` |
| `Ready` | Unexpected `SIGCHLD` exit | `Stopped` / `Failed` / `Quarantined` | If `MANAGED_SOCKET` exists in Phase 1 -> retain socket & `.meta` -> `Quarantined`; else clean `.meta` and move `exit(0)` (`never`/`on-failure`) -> `Stopped` or error/`always` -> `Failed` | Never blindly unlink existing socket |
| `Stopping` | `STOP_TIMEOUT` expires before reap | `Stopping` | Escalate to `SIGKILL -pgid` (keep bounded kill-wait timer) | Never return to `Ready` during active `Stopping` |
| `Stopping` | `SIGCHLD` reaped (`waitpid`) | `Stopped` / `Failed` / `Quarantined` | During non-shutdown Phase 1 teardown (`STOP`, crash, timeout): delete `.meta` **only if `MANAGED_SOCKET` is absent (`ENOENT`)**; if `MANAGED_SOCKET` exists on disk (cgroup tree unverified), retain socket & `.meta` and transition to `Quarantined` (`[SOCKET_TREE_UNVERIFIED_PHASE1]`). During system `SHUTDOWN`: mark stopped (`MANAGED_SOCKET` untouched; `/run` clears on reboot). | Main PID reap or `-pgid` kill alone **never** authorizes unlinking `MANAGED_SOCKET` |
| `Failed` | Policy allows restart & burst within limit *(and `MANAGED_SOCKET` absent)* | `Restarting` | Compute exponential delay; arm multiplexed backoff `TimerFd` | Refuse `Restarting` if `MANAGED_SOCKET` exists on disk without cgroup v2 proof |
| `Failed` | Failures in `RESTART_WINDOW` exceed `RESTART_LIMIT` | `Quarantined` | Emit `CRITICAL` log; stop hard dependents | Cannot auto-restart from `Quarantined` |
| `Failed` | `RESTART_POLICY=never` | `Stopped` / `Quarantined` | Stop hard dependents (`Quarantined` if `MANAGED_SOCKET` still exists without cgroup proof) | — |
| `Restarting` | Backoff timer fires (`DEPENDS_ON` still `Ready`) | `Queued` | Enqueue for launch retry | `STOP` cancels timer and moves `Restarting -> Stopped` |
| `Quarantined` | Explicit operator `RESET` via `svcmgr.sock` | `Inactive` *(only if preconditions hold)* | Verifies `MANAGED_SOCKET` is absent (`ENOENT`), `.meta` is clean/absent (and future `cgroup.procs` empty); resets burst counters | Reject unprivileged callers (`uid != 0`) AND **reject `RESET` (`OK=0`) while `MANAGED_SOCKET` exists or `.meta` is corrupt** (`START` never clears `Quarantined`) |

---

## 5. Dependency Resolution Strategy (DAG)

`down-svcmgr` models manifests as a static Directed Acyclic Graph resolved deterministically at load/reload **before** launching any process:

- **Hard Dependencies (`DEPENDS_ON`)**: Enforce strict startup ordering (`dep` must reach **`Ready`** before `unit` leaves `Queued`), runtime liveness binding (`Quarantined`/`Stopped`/unrecoverable `Failed` triggers reverse-order teardown of dependents), and forward invalidity propagation (a valid unit with a direct or transitive `DEPENDS_ON` path to an invalid, missing-dependency, or cyclic unit is marked **`BlockedByInvalidDependency`** and stays `Inactive`).
- **Optional Dependencies (`WANTS`)**: Enforce startup ordering only when valid and present; invalidity, cycle rejection, missing manifest, or permanent failure of a `WANTS` target emits a `WARNING` and resolves immediately as settled-unavailable without blocking or tearing down the dependent unit. *(Ordering cycles involving `DEPENDS_ON union WANTS` are still detected deterministically before boot so `Queued` units cannot deadlock waiting on one another.)*
- **Independent Subgraphs**: Any subgraph of units whose transitive `DEPENDS_ON` closure has zero invalid or cyclic nodes completes topological sorting and **starts normally** regardless of unrelated broken or cyclic units elsewhere in `/etc/down/services/`.
- **Shutdown Ordering**: Reverse topological order ensures consumers (`down-tv-ui`, `down-mediad`, `down-healthd`) stop cleanly before providers, with `down-logd` strictly last.

### 5.1 Deterministic Cycle, Missing-Dep & Downstream Classification

Using fixed `MAX_UNITS = 64` unit indices sorted lexicographically by `SERVICE_ID`, `down-svcmgr` runs Kahn's topological sort combined with a non-recursive `u64` transitive reachability pass (`O(V^2)` bit operations, zero recursion or heap allocation) to distinguish four exact classes:

```text
function resolve_dag(units_sorted_by_id):
    // Step 1: Identify missing hard dependencies directly (deterministic sorted check)
    for each u in units_sorted_by_id:
        for each dep in u.depends_on (sorted):
            if dep not in units_sorted_by_id:
                classify(u, InvalidMissingDep(dep))   // ERROR "[MISSING_DEP] ..."

    // Step 2: Build adjacency & transitive closure over present ordering edges (DEPENDS_ON union WANTS)
    // Edge direction: u -> dep ("u waits for dep")
    reach: [u64; 64] = [0; 64]   // Bit k in reach[u] means u depends transitively on k
    in_degree = map(v -> 0)      // Upstream prerequisites count (dep -> dependent)
    for each u in present_valid_manifests:
        for each dep in (u.depends_on union existing_wants(u)):
            if dep is present:
                reach[u] |= (1 << idx(dep))
                adj[dep].push(u)
                in_degree[u] += 1

    // Bit-parallel Floyd/Warshall closure over <= 64 slots
    for k in 0..N:
        for i in 0..N:
            if (reach[i] & (1 << k)) != 0:
                reach[i] |= reach[k]

    // Step 3: Kahn topological pass over nodes whose ordering edges stay acyclic
    queue = FIFO of nodes where in_degree[v] == 0 (sorted by SERVICE_ID)
    topo_order = []
    while queue not empty:
        d = queue.pop_front()
        topo_order.push(d)
        for each u in adj[d] (sorted):
            in_degree[u] -= 1
            if in_degree[u] == 0:
                queue.push_back(u)

    // Step 4: Classify nodes that did not complete Kahn pass 1 (in_degree > 0)
    // A node with self-reachability is an actual CycleMember; otherwise check if blocked via DEPENDS_ON vs WANTS.
    for each u in units_sorted_by_id where in_degree[u] > 0:
        if (reach[u] & (1 << idx(u))) != 0:
            classify(u, InvalidCycleMember)              // ERROR "[CYCLE_MEMBER] ..."

    // Propagate InvalidMissingDep and InvalidCycleMember transitively forward across DEPENDS_ON edges
    changed = true
    while changed:
        changed = false
        for each u in units_sorted_by_id where u not already invalid/cycle:
            for each dep in u.depends_on (sorted):
                if dep is InvalidMissingDep or InvalidCycleMember or BlockedByInvalidDependency:
                    classify(u, BlockedByInvalidDependency) // ERROR "[BLOCKED_BY_INVALID] ..."
                    changed = true
                    break

    // Step 5: Re-run Kahn cleanly on the valid independent subgraph (detaching WANTS to rejected/missing units)
    valid_units = [u for u in units_sorted_by_id if u not classified invalid/cycle/blocked]
    log WARNING "[WANTS_SKIPPED]" for any u in valid_units whose WANTS target was rejected or missing
    valid_launch_topo = kahn_topo_sort_sorted_by_id(valid_units, edges = DEPENDS_ON union valid_WANTS)

    return valid_launch_topo, reverse(valid_launch_topo)
```

---

## 6. Resource Budget Strategy & Measurements vs. Proposed Targets

Per Section 5 of the DOWN OS Engineering Constitution and [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md), measured baselines remain strictly separated from unmeasured targets:

- **Measured Precedents**:
  - Stripped ARM64 [`down-info`](file:///D:/DOWN/PROJECT/down-system/README.md): `320,136` bytes ELF.
  - Stripped ARM64 [`down-logd`](file:///D:/DOWN/PROJECT/system/down-logd/README.md): `299,656` bytes ELF; live QEMU idle footprint **`588 KiB` `Pss`**, **`1,604 KiB` `VmRSS`**, **`104 KiB` `Private_Dirty`**, **`Threads: 1`**.
- **Proposed `down-svcmgr` Resource Targets (`NOT MEASURED`)**:
  - Fixed-capacity unit array (`MAX_UNITS = 64` static slots) plus fixed `2 x 512 B` per-unit `stdout`/`stderr` line buffers (`1 KiB`/unit) and nonblocking `log.sock` drop accounting.
  - One `Epoll` FD, one `SignalFd` (`SIGCHLD`, `SIGTERM`, `SIGINT`), one **single multiplexed `TimerFd`** (for `EXEC_CONFIRM_TIMEOUT`, `START_TIMEOUT`, `STOP_TIMEOUT`, `RESTART_DELAY`, watchdog deadlines, and IPC idle drops), two socket FDs (`svcmgr.sock`, `notify.sock`), transient nonblocking `exec_rd` FDs during `Starting`, and `2` capture pipe read ends per active child.
  - Zero worker threads; zero heap growth during steady-state `epoll_wait()` using reusable stack `[u8; 4096]` (`svcmgr.sock`) and `[u8; 576]` (`notify.sock`) buffers.
  - Proposed budgets (**not measured**): binary `<= 500 KiB`, idle `Pss <= 1.5 MiB`, idle CPU `< 0.1%`, core startup overhead `< 100 ms`.

---

## 7. Unresolved Engineering Questions (To Settle Prior to / During Milestone 3.3.2B)

1. **BusyBox Launch Mode (`/etc/init.d/S15down-svcmgr` vs. `/etc/inittab` `respawn`)**: [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md) recommends `/etc/init.d/S15down-svcmgr` for deterministic `rcS`/`rcK` start/stop ordering, whereas `inittab` `respawn` provides BusyBox-managed restart of `down-svcmgr` itself; this must be benchmarked and tested on QEMU shutdown in Milestone 3.3.2B.
2. **Sysctl Tuning for Kernel `net.unix.max_dgram_qlen`**: Minimal Linux `6.18.7` defaults `net.unix.max_dgram_qlen` to `10` (observed directly during Milestone 3.3.1B QEMU tests). With multiple services booting concurrently in Tier 1/2, burst logging into `/run/down/log.sock` or `/run/down/notify.sock` could hit `EAGAIN` unless senders handle backoff cleanly or `/etc/sysctl.d` raises `max_dgram_qlen` explicitly (e.g. `64`).
3. **Unprivileged Service UID/GID Allocation in Buildroot**: Target `/etc/passwd` currently has generic system accounts (`daemon`, `www-data`, `nobody`) and `/etc/group` has `video`/`audio`/`netdev`, without `_down-logd` or `_down-netd`. Adding minimal dedicated non-root system accounts cleanly via Buildroot package `USERS` tables needs coordination before moving core daemons off `uid=0`.
4. **Cgroup v2 Activation Sequencing**: Kernel `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y` are built in, but `/etc/fstab` / init does not mount `cgroup2` at `/sys/fs/cgroup` yet. Delegating memory ceilings, proving complete process-tree termination (`cgroup.procs` == empty after `cgroup.kill`), and safely automating post-`execve()` `MANAGED_SOCKET` reclamation all require future fstab/init mount and QEMU enforcement validation.
5. **Client Helper Extraction into `down-runtime`**: Should `LogClient` (`<LEVEL>\0<SERVICE>\0<MESSAGE>` sender) move into `down-runtime` so `down-svcmgr` stdout/stderr forwarding and future daemons share one formatter, or stay in a lightweight helper? Settling this cleanly avoids duplicating wire-format encoding across daemons.
