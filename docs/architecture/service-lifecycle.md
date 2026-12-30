# DOWN Service Lifecycle Specification

- **Milestone**: 3.3.0 / 3.3.2A — DOWN Core Services Architecture & Service Manager Blueprint
- **Scope**: State machine, dependency orchestration, crash handling, and shutdown semantics for `down-svcmgr`, `down-runtime`, and future `down-init`.
- **Detailed Blueprints & Implementation**: See [`service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), and [`health-monitoring.md`](file:///D:/DOWN/PROJECT/docs/architecture/health-monitoring.md) (`down-svcmgr` is implemented in [`system/down-svcmgr/`](file:///D:/DOWN/PROJECT/system/down-svcmgr/README.md) and `down-healthd` in [`system/down-healthd/`](file:///D:/DOWN/PROJECT/system/down-healthd/README.md); `down-init`, log rotation, and cgroup v2 enforcement remain **not yet implemented**).

## 1. Service Configuration & Dependency Representation

Services are declared in flat, human-auditable `UPPER_SNAKE_CASE` `KEY=VALUE` unit files under `/etc/down/services/<service_id>.service` (bounded to `8 KiB`, rejecting duplicates and unknown keys; full validation rules in [`service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md)):

```ini
SERVICE_ID=down-healthd
EXEC=/usr/bin/down-healthd
ARGUMENTS=--interval-sec 10
USER=root
GROUP=root
READINESS_MODE=notify
DEPENDS_ON=down-logd
START_TIMEOUT=5000
STOP_TIMEOUT=2000
RESTART_POLICY=on-failure
RESTART_LIMIT=5
RESTART_WINDOW=30
RESTART_DELAY=250
REQUIRED=false
MANAGED_SOCKET=/run/down/healthd.sock
```

### Dependency Semantics
- **`DEPENDS_ON` (Hard dependency & ordering edge)**: Listed units must exist and reach **`Ready`** (`READY=1` authenticated via `SCM_CREDENTIALS`, or `READINESS_MODE=none` after `execve` succeeds) before this service leaves `Queued`. If a hard dependency enters `Quarantined` or `Stopped`, `down-svcmgr` stops dependent services cleanly in reverse topological order.
- **`WANTS` (Soft ordering edge)**: If listed target exists, start waits only until target settles (`Ready`, `Failed`, `Stopped`, `Quarantined`, or missing), and target failure does not tear down the dependent unit (e.g., `down-tv-ui` sets `WANTS=down-netd`).
- **Cycle Validation & Classification**: `down-svcmgr` runs Kahn's topological sort + bounded bitmask reachability deterministically at manifest load/reload. It distinguishes missing `DEPENDS_ON` targets, actual cycle participants (`CYCLE_MEMBER`), and downstream hard dependents (`BLOCKED_BY_INVALID`), detaches rejected `WANTS` with a `WARNING`, and allows valid independent subgraphs to start normally.

## 2. Lifecycle State Machine

`down-svcmgr` uses a strict 10-state machine that distinguishes a **live process** (`Running`) from an **operational service** (`Ready`):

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
       |   ^                               |   |      |             |
       |   +-------(WATCHDOG=1)------------+   |      | (STOP /     | (STOP /
       |                                       |      |  shutdown / |  shutdown)
       +---(crash)---> Failed <---(crash)------+      |  dep lost / |
       |                                              |  WATCHDOG)  |
       +---(START_TIMEOUT / STOP)-------------------->+             |
                                                      v             |
                                                   Stopping <-------+
                                                      |    |
                                     +----------------+    +--(Phase 1 post-exec stop/crash/
                                     | (SHUTDOWN / cgroup  |  Case C-H: tree exit unverified
                                     v  v2 empty / pre-exec) v  even if MANAGED_SOCKET ENOENT)
                                  Failed / Stopped       Quarantined <--(RESET refused w/o
                                     |                       ^           ACK_UNVERIFIED_TREE=1 &
        +---(RESTART_LIMIT)----------+                       |           socket/corrupt state clean)
        | (policy=never / pre-exec)                          |
        v                                                    |
     Stopped                                                 +--(RESET + ACK_UNVERIFIED_TREE=1)--> Inactive
```

## 3. Lifecycle Phases

### 3.1 Startup & Boot Parallelism (Avoiding Boot Slowdowns)
1. **Runtime Directory Ownership & Pre-Start Socket Gate (Zero-Blind-Unlink Phase 1 Policy)**: `down-svcmgr` (future Milestone 3.3.2+) owns `root`-only `/run/down/` under `flock(svcmgr.lock)` and unlinks its own `FD_CLOEXEC` sockets (`svcmgr.sock`, `notify.sock`). For service-owned `MANAGED_SOCKET` paths, Phase 1 distinguishes four concepts: *main PID termination*, *process-group termination*, *complete process-tree termination*, and *socket-ownership termination*. Because `setsid()`/`setpgid()` descendants can outlive main-PID death or `-pgid` signals, Phase 1 **never** auto-unlinks an existing post-`execve()` `MANAGED_SOCKET` merely on PID reap, `-pgid` signaling, or ordinary shutdown; automatic reclamation requires future verified cgroup v2 process-tree containment (`cgroup.kill` + empty `cgroup.procs`). (`down-logd` preserves its own socket on `SIGTERM`/`Drop`.)
2. **Parallel Tier Execution**: Once a dependency node enters `Ready` (or `READINESS_MODE=none` confirms `execve()`), `down-svcmgr` immediately queues **all** unblocked dependents concurrently rather than executing serial `rcS` shell scripts (`S01...`, `S40network`, `S50crond`).
3. **Decoupling Critical Path from Slow I/O**: Long-running network setup (`udhcpc` / `down-netd`) uses `READINESS_MODE=none` or signals `READY=1` once interface monitoring starts rather than blocking `down-tv-ui` waiting for an upstream DHCP lease.

### 3.2 Initialization (`Starting` -> `Running`)
1. `down-svcmgr` persists provisional `/run/down/state/<SERVICE_ID>.meta` (`PHASE=launching`) **before** `fork()`, fails closed if `MANAGED_SOCKET` exists unowned or `.meta` write fails, creates `stdout`, `stderr`, `exec_pipe`, and `gate_pipe` via `pipe2(..., O_CLOEXEC)` with `O_NONBLOCK` **only** on manager read ends, calls single-threaded `fork()` with pre-resolved UID/GIDs, atomically records `PHASE=forked` (`PID`, `PGID`, `STARTTIME`) **before** releasing `gate_pipe` (`'G'`) for `execve()`, monitors `exec_pipe` alongside `SignalFd(SIGCHLD)`/`waitpid(pid, WNOHANG)` (`epoll` may deliver `exec_rd` and `signalfd` in either order), and upgrades `.meta` -> `PHASE=running` **only** when `exec_pipe` `EOF` correlates with a live child (`waitpid == 0`; dead-on-`EOF` enters `Quarantined`, never `Running`/`Ready`; see [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md)).
2. Environment passed to child stays minimal: `PATH`, `DOWN_SERVICE=<name>`, `NOTIFY_SOCKET=/run/down/notify.sock`, `DOWN_LOG_SOCKET=/run/down/log.sock`.
3. **Readiness Handshake**:
   - `READINESS_MODE=notify`: Child opens config, binds its own `/run/down/<svc>.sock`, installs `signalfd`, and sends `READY=1` via `NOTIFY_SOCKET` (`/run/down/notify.sock`, `AF_UNIX` `SOCK_DGRAM`). `down-svcmgr` enables `SO_PASSCRED` on `/run/down/notify.sock`, receives datagrams with `recvmsg()`, and verifies that the kernel-supplied `SCM_CREDENTIALS` ancillary `pid` matches the tracked child PID (never trusting PID/UID/GID strings in the datagram payload).
   - Startup timeout (`START_TIMEOUT`, default `5000ms` on the multiplexed `TimerFd`) prevents a wedged service from stalling dependents forever.
   - `READINESS_MODE=none`: Transitions straight through `Running` to `Ready` **only** once correlated `exec_pipe` `EOF` + nonblocking `waitpid == 0` live-child verification confirms `execve()` succeeded (never solely on `EOF`).

### 3.3 Ready & Running
- Child spends idle time blocked in `epoll_wait()`, handling requests over `/run/down/<svc>.sock` or periodic `timerfd` events.
- `down-svcmgr` monitors child liveness passively through `signalfd(SIGCHLD)` and forwards child `stdout`/`stderr` read ends (`O_NONBLOCK`, bounded `<= 4 KiB` read quantum per wake, fixed `512 B` stream buffers, nonblocking `MSG_DONTWAIT` to `/run/down/log.sock` with drop counters on saturation) — **zero polling**.

### 3.4 Failure & Crash Handling
- **Immediate Reaping & Attribution**: On `SIGCHLD`, `down-svcmgr` calls `waitpid(-1, WNOHANG)` in a loop (for `Starting` units, immediately draining `exec_rd` nonblocking before classifying `Outcome B` errno vs ambiguous `Outcome C` quarantine), recording exit code or terminating signal (`WIFEXITED` / `WIFSIGNALED`), and draining remaining `stdout`/`stderr` pipe bytes (with dropped-output counters exposed in `STATUS`) so Rust panic messages reach `down-logd`. Direct-child `PR_SET_PDEATHSIG` and `-pgid` containment apply only to cooperative non-`setsid()` children in Phase 1; grandchildren escaping via `setsid()`/`setpgid()` require future cgroup v2 containment.
- **Fail-Closed Stale Recovery & Process-Tree Proof Boundaries**: Neither verified main-PID exit, `waitpid` reap, `-pgid` kill, PID absence, `starttime` mismatch, nor **`MANAGED_SOCKET` absence (`ENOENT`)** proves complete process-tree termination or that socketless/`setsid()` descendants disappeared. In Phase 1 (before all 5 cgroup v2 verification gates in [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md) are met), once execution occurred or may have occurred, any non-shutdown exit, `STOP`, `RESTART`, or recovery Case C–H **retains `.meta`** and any `MANAGED_SOCKET`, moves directly to **`Quarantined`**, never kills by `/proc` cmdline, and refuses replacement launches. The sole Phase 1 path to clear non-corrupt `.meta` after uncertain exit is an authenticated operator `RESET` with `ACK_UNVERIFIED_TREE=1` (with `MANAGED_SOCKET == ENOENT`), which is an **acknowledged manual risk override** (never claiming manual `/proc` inspection proves complete tree exit) moving only `Quarantined -> Inactive`.
- **Event Emission**: Logs `SERVICE_FAILED name=<svc> pid=<pid> exit=<code|sig>` to `down-logd` and notifies `down-healthd` status queries.

### 3.5 Restart Policies & Crash-Loop Protection
- **`never`**: Moves to `Quarantined` on post-`execve()` exit in Phase 1 (`[PROCESS_TREE_UNVERIFIED_PHASE1]`), or `Stopped` cleanly on pre-exec abort / after Milestone 3.3.3 cgroup v2 proves empty `cgroup.procs`.
- **`on-failure`**: In Phase 1 prior to verified cgroup v2, automatic backoff (`Restarting`) applies **only** when execution is known never to have started (`Outcome B` `exec_pipe` `errno`); any post-`execve()` exit enters **`Quarantined`** until Milestone 3.3.3 cgroup v2 proves complete tree termination (unlocking full `on-failure` backoff restarts).
- **`always`**: Post-`execve()` exits move to **`Quarantined`** in Phase 1 rather than risking duplicate instances alongside socketless `setsid()` workers; unattended `always` restart activates only after Milestone 3.3.3 cgroup v2 passes all 5 verification gates.
- **Backoff & Burst Guard**:
  - Backoff doubles each consecutive failure starting at `RESTART_DELAY` (e.g., `250ms -> 500ms -> 1s -> 2s -> 4s`, capped at `5s`).
  - If failures exceed `RESTART_LIMIT` (default `5`) within `RESTART_WINDOW` (default `30s`), `down-svcmgr` halts automatic restarts, moves the unit to `Quarantined`, logs a `CRITICAL`/`ERROR` alert, and frees CPU from fork-bomb loops.
  - A successful continuous run past `RESTART_WINDOW` resets the failure counter.

### 3.6 Graceful Shutdown
1. On `SIGTERM` / `SIGINT` (from BusyBox `rcK`, `down-init`, or `downctl shutdown`), `down-svcmgr` enters shutdown.
2. Services are signaled (`SIGTERM` to `-pgid`) in **reverse topological dependency order** (`down-tv-ui` / `down-mediad` before `down-displayd` / `down-healthd`; `down-logd` stopped last).
3. Each stopping service gets `STOP_TIMEOUT` (default `2000ms`, tracked via multiplexed `TimerFd`).
4. Services failing to exit within `STOP_TIMEOUT` receive `SIGKILL` (`pidfd_send_signal` + `-pgid`) with a bounded reap window so uninterruptible or `setsid()`-escaped descendants cannot hang system shutdown forever. Service `.meta` and `MANAGED_SOCKET` entries remain untouched during Phase 1 ordinary shutdown until reboot clears `/run` `tmpfs` (ordinary shutdown does not delete uncertain metadata or prove descendant termination).
5. `down-logd` receives `SIGTERM` last so final shutdown diagnostics (including dropped-log summaries) flush cleanly before `umount` / `poweroff`, and `down-svcmgr` cleans only its own `FD_CLOEXEC` sockets (`svcmgr.sock`, `notify.sock`).

### 3.7 Future `down-init` PID 1 Failure Handling, Acceptance Gate & Rollback
BusyBox `/sbin/init` remains the default PID 1 until `down-init` satisfies all lifecycle and failure-recovery tests via a separate QEMU boot profile or `init=/usr/bin/down-init` kernel override:
- **Early mount failure**: If mounting `/proc`, `/sys`, `/dev/pts`, `/dev/shm`, `/run`, or `/tmp` fails, `down-init` logs the error to `/dev/kmsg` / `/dev/console` and opens an emergency rescue shell (`/bin/sh` on `/dev/console`) rather than exiting PID 1 and triggering a kernel panic.
- **Child process crash & zombie reaping**: `down-init` drains `waitpid(-1, &status, WNOHANG)` continuously on `SIGCHLD` so direct children and adopted double-forked orphans never remain `<defunct>` zombies.
- **Service-manager (`down-svcmgr`) failure**: `down-init` treats `down-svcmgr` as a supervised primary child with bounded restarts; persistent failure opens an emergency serial rescue shell (`/bin/sh`) instead of crashing PID 1.
- **Shutdown failure**: If services ignore `SIGTERM` or filesystems fail to unmount cleanly, `down-init` enforces bounded `SIGKILL` escalation, runs `sync()`, attempts read-only remount (`MS_RDONLY`), and logs any busy mount error to `/dev/console` before invoking `reboot()`.
- **Recovery verification & rollback**: After testing `init=/usr/bin/down-init`, always verify recovery by rebooting the same rootfs with the preserved BusyBox `/sbin/init` (dropping the `init=` override). If any future default switch encounters failures, roll back via `init=/bin/busybox init` at boot or rebuild with the preserved `BR2_INIT_BUSYBOX=y` defconfig.
