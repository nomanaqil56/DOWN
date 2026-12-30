# DOWN Service Manager Architecture (`down-svcmgr`)

- **Milestone**: 3.3.2A (Design Specification) / 3.3.2B (`down-svcmgr` Core Implementation Completed)
- **Status**: Implemented in [`system/down-svcmgr/`](file:///D:/DOWN/PROJECT/system/down-svcmgr/README.md) (`BR2_PACKAGE_DOWN_SVCMGR=y`, QEMU ARM64 verified). `down-logd` bounded rotation (Milestone 3.3.3B) and `down-healthd` (Milestone 3.3.3A) are implemented separately. Cgroup v2 process containment is **specified** in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) & [ADR-0004](file:///D:/DOWN/PROJECT/docs/decisions/0004-cgroup-v2-containment.md) (Milestone 3.3.3C), with implementation **deferred to Milestone 3.3.3D**; `down-init` remains deferred to a subsequent stage.
- **Target Platform**: Linux `6.18.7` (`aarch64` QEMU `virt` and embedded/TV SoCs), glibc `2.44`, Rust `1.101.0` (`edition = "2024"`), Buildroot `2026.11`

> Detailed specifications for manifests, supervision/recovery, IPC/ownership, and ADR rationale live in [`service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), and [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md).

---

## 1. Architectural Foundations & Constraints

`down-svcmgr` is the central userspace process supervisor and dependency orchestrator for DOWN OS. It builds exclusively atop [`down-runtime`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) with zero external third-party crates, single-threaded event-driven execution (`epoll`, `signalfd`, `timerfd`), and bounded stack/static allocations:

- **Compatibility with `down-runtime`**: Uses `down_runtime::error::DownError`, `down_runtime::config::KeyValueConfig`, `down_runtime::event::{Epoll, SignalFd, TimerFd}`, `down_runtime::ipc::{UnixSeqpacketListener, UnixSeqpacketStream, UnixDgramSocket}`, and `down_runtime::notify::NotifyReceiver`.
- **Compatibility with `down-logd`**: Launches [`down-logd`](file:///D:/DOWN/PROJECT/system/down-logd/README.md) first (Tier 0), captures managed service `stdout`/`stderr` pipes, and forwards lines as valid `<LEVEL>\0<SERVICE>\0<MESSAGE>` datagrams (`<= 576` B) over `/run/down/log.sock`.
- **Non-disruptive BusyBox Coexistence**: BusyBox `/sbin/init` remains PID 1 during initial development and benchmarking (`Milestone 3.3.2B`). `down-init` remains a separate deferred milestone.
- **Cgroup v2 Deferral & Kernel Audit Reality**: Linux `6.18.7` compiles `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, and `CONFIG_FAIR_GROUP_SCHED=y` (CPU weight without `CONFIG_CFS_BANDWIDTH`), while `# CONFIG_CGROUP_PIDS is not set` (`pids` unavailable) and `/sys/fs/cgroup` is currently unmounted. Cgroup v2 containment is specified only in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md); implementation remains deferred to Milestone 3.3.3D.

---

## 2. Responsibility Boundaries Across System Components

| Component | Exclusive Responsibilities | Explicitly Out of Scope |
| :--- | :--- | :--- |
| **`down-svcmgr`** | Service manifest discovery & validation; static DAG resolution with cycle/blocked classification; two-phase provisional-to-confirmed launch registration (`PHASE=launching|forked|running` + `gate_pipe`), nonblocking `execve()` confirmation & read-end `O_NONBLOCK` `stdout`/`stderr` capture forwarding; non-PID-1 child supervision & fail-closed Phase 1 recovery (`Quarantined` on post-`execve()` exits/recoveries regardless of socket absence until Milestone 3.3.3D cgroup v2 containment proves tree exit); readiness tracking; pre-exec backoff & quarantine; reverse-order shutdown; `/run/down/` directory, state metadata, manager-owned `svcmgr.sock`/`notify.sock`; `svcmgr.sock` control & status reporting. | Direct log storage/formatting (`down-logd`); `/proc`/`/sys` telemetry sampling (`down-healthd`); PID 1 early mounts/global fallback reaping/system `reboot()` (BusyBox `init` / future `down-init`); cgroup v2 containment & controller enforcement (specified in Milestone 3.3.3C; **not yet implemented**, deferred to Milestone 3.3.3D); GUI/media rendering. |
| **`down-logd`** | Binding `/run/down/log.sock` (`SO_PASSCRED`), validating `<LEVEL>\0<SERVICE>\0<MESSAGE>`, authenticating sender credentials via `SCM_CREDENTIALS`, writing bounded `/var/log/down.log`, and signaling `READY=1`/`STOPPING=1` via `NOTIFY_SOCKET`. | Starting/stopping processes; managing `/run/down/` cleanup or other services' sockets. |
| **`down-healthd`** | Periodic `/proc` & `/run/down/*` health telemetry collector (implemented in [`system/down-healthd/`](file:///D:/DOWN/PROJECT/system/down-healthd/README.md)), threshold evaluation, and read-only status queries against `/run/down/svcmgr.sock`. | Forking, signaling, or restarting supervised daemons. |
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
| `cgroup.rs` *(Deferred — Milestone 3.3.3D)* | Designed in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md): `/sys/fs/cgroup/down/{manager,services/<id>}` lifecycle, pre-`'G'` `cgroup.procs` placement + verification, pre-exec `fgetxattr("security.capability")` + capability/bounding/`PR_SET_NO_NEW_PRIVS` drop + `/proc/<pid>/status` verification, 4-class fail-closed `.meta` `ConfinementClass` persistence/recovery, `cgroup.kill`, `cgroup.events` `EPOLLPRI` drain checks, atomic `rmdir`, and Phase 1 fallback (**not yet implemented**). |

---

## 4. Service Lifecycle State Machine

`down-svcmgr` strictly distinguishes between a **live OS process** (`Running`) and an **operational service ready to accept dependents** (`Ready`). Succeeding `fork`/`execve` alone never unblocks dependent services unless `READINESS_MODE=none` is explicitly selected.

### 4.1 State Definitions

| State | Meaning | Dependents Unblocked? | Process Alive? |
| :--- | :--- | :--- | :--- |
| **`Inactive`** | Valid manifest loaded; unit disabled or idle before activation. | No | No |
| **`Queued`** | Start requested; waiting for all `DEPENDS_ON` targets to reach `Ready` and optional `WANTS` to settle. | No | No |
| **`Starting`** | `down-svcmgr` prepared sockets/pipes (`O_CLOEXEC`, read-end `O_NONBLOCK`), wrote `PHASE=launching`, `fork()`ed, persisted `PHASE=forked`, released `gate_pipe` `'G'`, and waits asynchronously in `Epoll` for `exec_pipe` + live-child correlation within `EXEC_CONFIRM_TIMEOUT`. | No | Forking |
| **`Running`** | `execve()` succeeded and child PID is tracked; waiting for `READY=1` (when `READINESS_MODE=notify`) within `START_TIMEOUT`. *(For `READINESS_MODE=none`, advances immediately to `Ready` once `execve()` succeeds.)* | **No** | Yes |
| **`Ready`** | Operational readiness confirmed (`READY=1` authenticated by `SCM_CREDENTIALS`, or `READINESS_MODE=none`). Watchdog tracking (if any) active. | **Yes** | Yes |
| **`Stopping`** | Teardown requested (`STOP`, system shutdown, `START_TIMEOUT`, `WATCHDOG`, or hard dependency loss). `SIGTERM` sent to `-pgid`; `STOP_TIMEOUT` armed before `SIGKILL`. | **No** | Terminating |
| **`Stopped`** | Clean terminal inactive state: reached before execution on `Queued` cancel, on pre-exec `Outcome B` abort under `never`, on `SHUTDOWN` completion (`tmpfs` clears on reboot), or *(after Milestone 3.3.3D cgroup v2 verification)* after proven complete tree termination. No automatic timer running. | No | No |
| **`Failed`** | Pre-execution spawn/`execve()` error (`Outcome B` / `.meta` write failure before `'G'`), or *(once Milestone 3.3.3D cgroup v2 verifies complete tree termination)* post-`execve()` abnormal exit evaluating backoff `Restarting`. | No | No |
| **`Restarting`** | Eligible **pre-exec** failure (`Outcome B` in Phase 1; or post-`execve()` failure *only after* Milestone 3.3.3D cgroup v2 verifies empty process tree) waiting for bounded backoff (`RESTART_DELAY`) before `Queued`. Cancelled immediately on `STOP` or shutdown. | No | No |
| **`Quarantined`** | Halted cleanly (`0%` CPU): triggered by burst failure limit (`> RESTART_LIMIT`), corrupt/unowned state, or **any Phase 1 termination/recovery where `execve()` ran or may have run** (`[PROCESS_TREE_UNVERIFIED_PHASE1]`, `[PID_RECYCLED_SOCKET_UNCERTAIN]`, `[PID_RECYCLED_TREE_UNVERIFIED]`, `[STALE_SOCKET_OWNERSHIP_UNCERTAIN]`, `[UNOWNED_MANAGED_SOCKET]`, `[CORRUPT_STATE_META]`), even if `MANAGED_SOCKET` is `ENOENT`. Requires manual process inspection, absence of sockets/corrupt state, and acknowledged `RESET` (`Quarantined -> Inactive`, never auto-restart). | No | No |

### 4.2 State-Transition Diagram

```text
  [Load Manifest] --> Inactive
                         | (boot / START)
                         v
                       Queued <------------------------------+
                         | (all DEPENDS_ON == Ready          | (backoff timer
                         |  & WANTS settled)                 |  expires)
                         v                                   |
                      Starting -----(exec errno [pre-exec])---> Failed
                       |   |                                     ^  |
  (exec EOF + live     |   +--(timeout/ambiguous SIGCHLD/EOF-dead|  | (pre-exec burst <= limit;
   waitpid==0 check)   |       post-'G' -> Quarantined)          |  |  policy allows)
         +-------------+   |                                     |  v
         v                 v                                     | Restarting
       |   ^                       |              |              |   |
       |   +----(WATCHDOG=1)-------+              | (STOP /      |   | (STOP /
       |                                          |  dep lost /  |   |  shutdown)
       +--(timeout/crash/STOP)---+                |  crash /     |   |
                                 v                |  WATCHDOG)   |   |
                              Stopping <----------+--------------+   |
                                 |                                   |
          +----------------------+-----------------------+           |
          | (SHUTDOWN complete)  | (Phase 1 post-exec    | (Future   |
          v                      |  non-shutdown: tree   |  cgroup v2|
       Stopped <-----------------+  unverified, even if  |  empty    |
          ^                         MANAGED_SOCKET ENOENT)| proven)  |
          |                                              |           |
          |                                              v           |
          +---(policy=never / pre-exec)----+          Failed         |
                                           |                         |
        +---(RESTART_LIMIT / Phase 1)------+                         |
        v                                                            v
   Quarantined <--(RESET w/o operator tree ACK or socket present)-- Stopped
        |
        +--(RESET + ACK_UNVERIFIED_TREE=1 & MANAGED_SOCKET absent & no corrupt .meta)--> Inactive
```

### 4.3 Permitted Transitions, Triggers & Invalid Transitions

| From | Event / Trigger | To | Responsible Action | Invalid Transition Handling |
| :--- | :--- | :--- | :--- | :--- |
| `Inactive` | Boot auto-start / `START` RPC | `Queued` | Enqueue for dependency check | Ignore `STOP`/`RESET` (return idempotent `OK` or `InvalidState`) |
| `Queued` | All `DEPENDS_ON` == `Ready`, `WANTS` settled | `Starting` | Confirm `MANAGED_SOCKET` absent (`ENOENT`) & no retained `.meta` exists (fail closed -> `Quarantined` if present), persist `PHASE=launching`, `fork` + write `PHASE=forked` before `gate_pipe` release | Reject `READY=1` (no PID confirmed yet); abort fail-closed if `.meta` fails |
| `Queued` | `STOP` / shutdown / hard dep `Quarantined` | `Stopped` / `Inactive` | Cancel queued launch cleanly | — |
| `Starting` | `exec_pipe` `EOF` **AND** nonblocking `waitpid(pid, WNOHANG)==0` confirms live child *(never `EOF` alone!)* | `Running` | Close `exec_rd`, atomically upgrade `.meta` to `PHASE=running` (fail closed `Stopping -> Quarantined` keeping `PHASE=forked` `.meta` on error), arm `START_TIMEOUT` (or enter `Ready` if `mode=none`) | `Queued`/`Inactive` cannot transition straight to `Ready`; dead-on-`EOF` never enters `Running`/`Ready` |
| `Starting` | Complete 4-byte non-zero `exec_pipe` `errno` (via `exec_rd` or drained inside `SIGCHLD`) | `Failed` / `Quarantined` | Close `exec_rd`/pipes; reap PID; delete `.meta` only after confirming `MANAGED_SOCKET == ENOENT` -> `Failed` (pre-exec backoff `Restarting` permitted); if unexpected socket present, retain socket & `.meta` -> `Quarantined` | Never classify dead `Starting` child before draining `exec_rd` |
| `Starting` | Ambiguous `EOF` (`waitpid != 0` / prior `SIGCHLD` death), premature `SIGCHLD` with 0/truncated pipe bytes, or `EXEC_CONFIRM_TIMEOUT` | `Stopping` -> `Quarantined` | On timeout send `SIGKILL` (`pidfd`/`-pgid`) and await `waitpid` reap; retain `.meta` + any `MANAGED_SOCKET` -> **`Quarantined`** (`[AMBIGUOUS_EXEC_CONFIRMATION]` / `[PROCESS_TREE_UNVERIFIED_PHASE1]`) | Never advance dead/ambiguous child to `Running`/`Ready` or `Restarting` |
| `Running` | Authenticated `READY=1` (`SCM_CREDENTIALS.pid == pid`) | `Ready` | Cancel `START_TIMEOUT`; notify dependents to advance from `Queued` | Untrusted PID `READY=1` ignored and logged |
| `Running` | `START_TIMEOUT` expired or `STOP` | `Stopping` | `SIGTERM -pgid`; arm `STOP_TIMEOUT` | Cannot stay in `Running` past `START_TIMEOUT` |
| `Running` | Unexpected exit (`SIGCHLD`) | `Quarantined` *(Phase 1)* / `Failed` *(cgroup v2)* | `waitpid`, drain pipes; in Phase 1 retain `.meta` + any `MANAGED_SOCKET` -> `Quarantined` (`[PROCESS_TREE_UNVERIFIED_PHASE1]`); post-cgroup-v2 empty proof -> `Failed` | Absent socket does **not** prove tree exit |
| `Ready` | Authenticated `WATCHDOG=1` | `Ready` | Refresh watchdog deadline (when configured) | Watchdog timeout -> `Stopping` -> `Quarantined` (Phase 1) |
| `Ready` | `STOP` / shutdown / hard dep lost | `Stopping` | `SIGTERM -pgid`; arm `STOP_TIMEOUT`; stop dependents first | Cannot `fork` duplicate PID while `Ready` |
| `Ready` | Unexpected `SIGCHLD` exit | `Quarantined` *(Phase 1)* / `Stopped`/`Failed` *(cgroup v2)* | In Phase 1, `execve()` ran and tree exit cannot be proven even if `MANAGED_SOCKET == ENOENT` -> retain `.meta` + any socket -> **`Quarantined`**; post-cgroup-v2 empty check -> `Stopped`/`Failed` | Absent socket never authorizes Phase 1 auto-restart |
| `Stopping` | `STOP_TIMEOUT` expires before reap | `Stopping` | Escalate to `SIGKILL -pgid` (keep bounded kill-wait timer) | Never return to `Ready` during active `Stopping` |
| `Stopping` | `SIGCHLD` reaped (`waitpid`) | `Quarantined` *(Phase 1 non-shutdown)* / `Stopped` (`SHUTDOWN`) / *(`Failed`/`Stopped` post-cgroup-v2)* | During Phase 1 non-shutdown (`STOP`, timeout, crash): retain `.meta` & any `MANAGED_SOCKET` -> **`Quarantined`** (`[PROCESS_TREE_UNVERIFIED_PHASE1]`). During `SHUTDOWN`: mark stopped (leave `.meta`/sockets untouched; `/run` clears on reboot). | Main PID reap, `-pgid` kill, or `ENOENT` socket never authorizes Phase 1 unlink or auto-restart |
| `Failed` | Policy allows restart & burst within limit | `Restarting` *(only pre-exec in Phase 1, or post-cgroup-v2 empty)* | Compute exponential delay; arm multiplexed backoff `TimerFd` | Never auto-restart post-`execve()` units in Phase 1 |
| `Failed` | Failures in `RESTART_WINDOW` exceed `RESTART_LIMIT` | `Quarantined` | Emit `CRITICAL` log; stop hard dependents | Cannot auto-restart from `Quarantined` |
| `Failed` | `RESTART_POLICY=never` | `Stopped` *(pre-exec or post-cgroup-v2)* / `Quarantined` *(Phase 1 post-exec)* | Stop hard dependents | — |
| `Restarting` | Backoff timer fires (`DEPENDS_ON` still `Ready`) | `Queued` | Enqueue for pre-exec retry | `STOP` cancels timer and moves `Restarting -> Stopped` |
| `Quarantined` | Explicit operator `RESET` via `svcmgr.sock` | `Inactive` *(never auto-restarts!)* | Requires `MANAGED_SOCKET == ENOENT`, non-corrupt state, AND for Phase 1 post-exec quarantine explicit **`ACK_UNVERIFIED_TREE=1`**—an **acknowledged manual risk override** (logged `WARNING "[OPERATOR_ACK_UNVERIFIED_TREE]"`), **NOT** proof of tree exit (nor does manual `/proc` inspection prove no escaped child remains)—or Milestone 3.3.3D verified cgroup v2 empty-tree containment (`cgroup.events` `populated 0` + empty `cgroup.procs` + `rmdir == 0` + persisted **`VerifiedConfined`** security classification per Section 4 of [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md); `uid != 0` alone never satisfies confinement). Clears retained `.meta` only upon override and enters `Inactive`; separate `START` required. | Reject unprivileged callers, reject existing socket/corrupt `.meta`, reject missing `ACK_UNVERIFIED_TREE=1`, and never auto-launch |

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
4. **Cgroup v2 Activation Sequencing (Specified M3.3.3C / Deferred M3.3.3D)**: Kernel `6.18.7` compiles `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, and `CONFIG_FAIR_GROUP_SCHED=y` (CPU weight without `CONFIG_CFS_BANDWIDTH`), while `# CONFIG_CGROUP_PIDS is not set` and `/sys/fs/cgroup` is unmounted today. The containment hierarchy, pre-`'G'` `cgroup.procs` placement, 4-class capability/`PR_SET_NO_NEW_PRIVS`/`security.capability` security classification (`VerifiedConfined` vs. `CooperativeRoot`/`UnverifiedNonRoot`/`Uncontained`), `cgroup.kill` + `populated 0` + `rmdir` gates, and staged controller rollout are designed in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) and must pass QEMU verification in Milestone 3.3.3D before enabling unattended post-`execve()` restarts or `MANAGED_SOCKET` reclamation.
5. **Client Helper Extraction into `down-runtime`**: Should `LogClient` (`<LEVEL>\0<SERVICE>\0<MESSAGE>` sender) move into `down-runtime` so `down-svcmgr` stdout/stderr forwarding and future daemons share one formatter, or stay in a lightweight helper? Settling this cleanly avoids duplicating wire-format encoding across daemons.
