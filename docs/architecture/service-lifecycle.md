# DOWN Service Lifecycle Specification

- **Milestone**: 3.3.0 / 3.3.2A — DOWN Core Services Architecture & Service Manager Blueprint
- **Scope**: State machine, dependency orchestration, crash handling, and shutdown semantics for `down-svcmgr`, `down-runtime`, and future `down-init`.
- **Detailed Blueprints**: See [`service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), and [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md) (design specifications; `down-svcmgr` and `down-init` are **not yet implemented**).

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
- **Cycle Validation**: `down-svcmgr` runs Kahn's topological sort at manifest load/reload. Missing hard dependencies and cycles reject the affected units immediately (`ERROR` to `down-logd`) without hanging boot.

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

## 3. Lifecycle Phases

### 3.1 Startup & Boot Parallelism (Avoiding Boot Slowdowns)
1. **Socket Pre-Creation & Lifecycle Ownership (Zero-Wait IPC)**: `down-svcmgr` (future Milestone 3.3.2+) will own the `root`-only `/run/down/` directory, pre-clean or reset stale entries under controlled supervisor lifecycle states (because `down-runtime` and `down-logd` never auto-unlink paths on bind or `Drop`), and pre-bind critical early sockets (such as `/run/down/log.sock` if configured, or spawn `down-logd` first in Tier 0) so services can open log/control channels without retry sleep loops. (`down-logd` itself creates missing parent directories when permitted and emits `READY=1` after bind + log open, and `STOPPING=1` after flushing/closing logs on `SIGTERM`/`SIGINT`.)
2. **Parallel Tier Execution**: Once a dependency node enters `Running`, `down-svcmgr` immediately spawns **all** unblocked dependents in parallel rather than executing serial `rcS` shell scripts (`S01...`, `S40network`, `S50crond`).
3. **Decoupling Critical Path from Slow I/O**: Long-running network setup (`udhcpc` / `down-netd`) uses `type=simple` or signals `READY=1` once interface monitoring starts rather than blocking `down-tv-ui` waiting for an upstream DHCP lease.

### 3.2 Initialization (`Starting` -> `Running`)
1. `down-svcmgr` prepares non-blocking `stdout`/`stderr` capture pipes (`O_NONBLOCK`, `FD_CLOEXEC`) and spawns the child (`fork`/`exec` or `posix_spawn` in future implementation), clearing inherited unnecessary FDs.
2. Environment passed to child stays minimal: `PATH`, `DOWN_SERVICE=<name>`, `NOTIFY_SOCKET=/run/down/notify.sock`, `DOWN_LOG_SOCKET=/run/down/log.sock`.
3. **Readiness Handshake**:
   - `type=notify`: Child opens config, binds its own `/run/down/<svc>.sock`, installs `signalfd`, and sends `READY=1` via `NOTIFY_SOCKET` (`/run/down/notify.sock`, `AF_UNIX` `SOCK_DGRAM`). `down-svcmgr` enables `SO_PASSCRED` on `/run/down/notify.sock`, receives datagrams with `recvmsg()`, and verifies that the kernel-supplied `SCM_CREDENTIALS` ancillary `pid` matches the tracked child PID (never trusting PID/UID/GID strings in the datagram payload).
   - Startup timeout (`startup_timeout_ms`, e.g., `5000ms` via `timerfd`) prevents a wedged service from stalling dependents forever.
   - `type=simple`: Enters `Running` as soon as child spawn succeeds (used for one-shot helpers or services without socket readiness).

### 3.3 Running
- Child spends idle time blocked in `epoll_wait()`, handling requests over `/run/down/<svc>.sock` or periodic `timerfd` events.
- `down-svcmgr` monitors child liveness passively through `signalfd(SIGCHLD)` — **zero polling**.
- Optional watchdog heartbeat: if `watchdog_ms > 0` is configured on a critical service, the service sends `WATCHDOG=1` at half-period via `NOTIFY_SOCKET`; missed deadlines trigger controlled restart.

### 3.4 Failure & Crash Handling
- **Immediate Reaping & Attribution**: On `SIGCHLD`, `down-svcmgr` calls `waitpid(-1, WNOHANG)` in a loop, recording exit code or terminating signal (`WIFEXITED` / `WIFSIGNALED`), draining remaining `stdout`/`stderr` pipe bytes so Rust panic messages reach `down-logd`.
- **Event Emission**: Logs `SERVICE_FAILED name=<svc> pid=<pid> exit=<code|sig>` to `down-logd` and notifies `down-healthd` status queries.

### 3.5 Restart Policies & Crash-Loop Protection
- **`never`**: Remains in `Stopped`/`Failed` (appropriate for one-shot setup tasks).
- **`on-failure`**: Restarts on non-zero exit code, signal termination, startup timeout, or watchdog expiry; does not restart on clean `exit(0)`.
- **`always`**: Restarts on any exit except explicit administrator `stop`.
- **Backoff & Burst Guard**:
  - Backoff doubles each consecutive failure starting at `restart_delay_ms` (e.g., `250ms -> 500ms -> 1s -> 2s -> 4s`, capped at `5s`).
  - If failures exceed `burst_limit` (default `5`) within `burst_window_s` (default `30s`), `down-svcmgr` halts automatic restarts, moves the unit to `Quarantined`, logs a `CRITICAL`/`ERROR` alert, and frees CPU from fork-bomb loops.
  - A successful continuous run past `burst_window_s` resets the failure counter.

### 3.6 Graceful Shutdown
1. On `SIGTERM` / `SIGINT` (from BusyBox `rcK`, `down-init`, or `downctl shutdown`), `down-svcmgr` transitions to `StoppingSystem`.
2. Services are signaled (`SIGTERM`) in **reverse topological dependency order** (`down-tv-ui` / `down-mediad` before `down-displayd` / `down-healthd`; `down-logd` stopped last).
3. Each stopping service gets `stop_timeout_ms` (default `2000ms`, tracked via `timerfd`).
4. Services failing to exit within `stop_timeout_ms` receive `SIGKILL` and are reaped immediately.
5. `down-logd` receives `SIGTERM` last so final shutdown diagnostics are rotated/flushed before `umount` / `poweroff`.

### 3.7 Future `down-init` PID 1 Failure Handling, Acceptance Gate & Rollback
BusyBox `/sbin/init` remains the default PID 1 until `down-init` satisfies all lifecycle and failure-recovery tests via a separate QEMU boot profile or `init=/usr/bin/down-init` kernel override:
- **Early mount failure**: If mounting `/proc`, `/sys`, `/dev/pts`, `/dev/shm`, `/run`, or `/tmp` fails, `down-init` logs the error to `/dev/kmsg` / `/dev/console` and opens an emergency rescue shell (`/bin/sh` on `/dev/console`) rather than exiting PID 1 and triggering a kernel panic.
- **Child process crash & zombie reaping**: `down-init` drains `waitpid(-1, &status, WNOHANG)` continuously on `SIGCHLD` so direct children and adopted double-forked orphans never remain `<defunct>` zombies.
- **Service-manager (`down-svcmgr`) failure**: `down-init` treats `down-svcmgr` as a supervised primary child with bounded restarts; persistent failure opens an emergency serial rescue shell (`/bin/sh`) instead of crashing PID 1.
- **Shutdown failure**: If services ignore `SIGTERM` or filesystems fail to unmount cleanly, `down-init` enforces bounded `SIGKILL` escalation, runs `sync()`, attempts read-only remount (`MS_RDONLY`), and logs any busy mount error to `/dev/console` before invoking `reboot()`.
- **Recovery verification & rollback**: After testing `init=/usr/bin/down-init`, always verify recovery by rebooting the same rootfs with the preserved BusyBox `/sbin/init` (dropping the `init=` override). If any future default switch encounters failures, roll back via `init=/bin/busybox init` at boot or rebuild with the preserved `BR2_INIT_BUSYBOX=y` defconfig.
