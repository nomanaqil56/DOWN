# DOWN Service Lifecycle Specification

- **Milestone**: 3.3.0 — DOWN Core Services Architecture Design
- **Scope**: State machine, dependency orchestration, crash handling, and shutdown semantics for `down-svcmgr`, `down-runtime`, and `down-init`.

## 1. Service Configuration & Dependency Representation

Services are declared in flat, human-auditable `KEY=VALUE` unit files under `/etc/down/services/<name>.service`:

```ini
name=down-healthd
exec=/usr/bin/down-healthd
args=--interval-sec 10
type=notify
after=down-logd
requires=down-logd
restart=on-failure
restart_delay_ms=250
burst_limit=5
burst_window_s=30
stop_timeout_ms=2000
mem_limit_kb=4096
```

### Dependency Semantics
- **`after=` (Ordering edge)**: Target must transition to `Running` (for `type=notify`, after `READY=1`; for `type=simple`, immediately after `exec` succeeds) before this service is spawned.
- **`requires=` (Hard dependency)**: Implies `after=`; if a required dependency fails permanently (`Quarantined` or `Stopped`), `down-svcmgr` stops dependent services cleanly in reverse order.
- **`wants=` (Soft dependency)**: Implies `after=` if enabled, but failure of the wanted service does not tear down the dependent service (e.g., `down-tv-ui` `wants=down-netd`).
- **Cycle Validation**: `down-svcmgr` runs Kahn's topological sort at manifest load. Cycles reject the invalid unit immediately and log an `ERROR` to `down-logd` without hanging boot.

## 2. Lifecycle State Machine

```text
                start requested (deps satisfied)
  +---------+ -------------------------------------> +----------+
  | Stopped |                                        | Starting |
  +---------+ <------------------------------------- +----+-----+
       ^        stop completes / start aborted            |
       |                                                  | READY=1 (notify)
       |                                                  | or exec ok (simple)
       |                                                  v
  +----+-----+   stop requested / hard dep lost     +-----+-----+
  | Stopping | <------------------------------------+  Running  |
  +----------+                                      +-----+-----+
       ^                                                  |
       |          unexpected exit / readiness timeout     |
       |          (SIGCHLD reaped via waitpid)            v
       |                                            +-----+-----+
       |    burst_limit exceeded / restart=never    |  Failed   |
       +--------------------------------------------+-----+-----+
       |    (-> Quarantined; manual reset needed)         |
       |                                                  | restart policy allows
       |                                                  v
       |          timerfd backoff expires           +-----+---------+
       +--------------------------------------------+ RestartBackoff|
                  (if stop requested while waiting) +---------------+
```

## 3. Lifecycle Phases

### 3.1 Startup & Boot Parallelism (Avoiding Boot Slowdowns)
1. **Socket Pre-Creation (Zero-Wait IPC)**: `down-svcmgr` pre-binds critical early sockets (such as `/run/down/log.sock` if configured, or spawns `down-logd` first in Tier 0) so services can open log/control channels without retry sleep loops.
2. **Parallel Tier Execution**: Once a dependency node enters `Running`, `down-svcmgr` immediately spawns **all** unblocked dependents in parallel rather than executing serial `rcS` shell scripts (`S01...`, `S40network`, `S50crond`).
3. **Decoupling Critical Path from Slow I/O**: Long-running network setup (`udhcpc` / `down-netd`) uses `type=simple` or signals `READY=1` once interface monitoring starts rather than blocking `down-tv-ui` waiting for an upstream DHCP lease.

### 3.2 Initialization (`Starting` -> `Running`)
1. `down-svcmgr` prepares non-blocking `stdout`/`stderr` capture pipes (`O_NONBLOCK`, `FD_CLOEXEC`) and spawns the child (`fork`/`exec` or `posix_spawn` in future implementation), clearing inherited unnecessary FDs.
2. Environment passed to child stays minimal: `PATH`, `DOWN_SERVICE=<name>`, `NOTIFY_SOCKET=/run/down/notify.sock`, `DOWN_LOG_SOCKET=/run/down/log.sock`.
3. **Readiness Handshake**:
   - `type=notify`: Child opens config, binds its own `/run/down/<svc>.sock`, installs `signalfd`, and sends `READY=1` via `NOTIFY_SOCKET`. `down-svcmgr` verifies sender PID via `SO_PEERCRED` matches the tracked child PID.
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
