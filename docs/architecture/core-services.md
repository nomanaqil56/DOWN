# DOWN Core Services Architecture

- **Milestone**: 3.3.0 / 3.3.1A / 3.3.1B / 3.3.2B / 3.3.3A / 3.3.3B — DOWN Core Services Architecture, `down-runtime`, `down-logd` (with bounded `.1` rotation), `down-svcmgr`, and `down-healthd`
- **Status**: `down-runtime`, `down-logd` (single-backup bounded rotation implemented in Milestone 3.3.3B), `down-svcmgr` (Phase 1 supervisor), and `down-healthd` are implemented; cgroup v2 process containment is **specified** in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) & [ADR-0004](file:///D:/DOWN/PROJECT/docs/decisions/0004-cgroup-v2-containment.md) (Milestone 3.3.3C), while cgroup implementation (`Milestone 3.3.3D`), `down-init`, and `down-logd` in-memory tail ring buffer (`downctl logs`) remain deferred and are NOT yet implemented
- **Target Platform**: Linux `6.18.7` (`aarch64`, QEMU `virt` baseline and future embedded/TV SoCs), glibc `2.44`, Rust `1.101.0`

## 1. Design Goals & Baseline Constraints

DOWN OS targets resource-constrained television and embedded ARM64 hardware while currently booting a `4.9 MiB` root filesystem (`112.0 MiB` usable RAM in the QEMU baseline, with `~15.9 MiB` consumed after kernel + BusyBox boot). The core services layer must guarantee:

1. **Minimal RAM consumption**: Single-threaded event-driven daemons, bounded buffers, shared dynamic `libc.so.6`/`libgcc_s.so.1`, and zero heavy async runtime worker pools.
2. **Minimal CPU overhead**: Kernel `epoll_wait()` blocking (`0%` idle polling), coarse health timers, and zero background spin loops.
3. **Fast boot and service startup**: Dependency-driven concurrent launch tiers and pre-bound IPC sockets so slow subsystems (e.g., DHCP networking) never stall UI or critical services.
4. **Modularity and fault isolation**: Separate OS processes per trust/failure domain sharing a small internal Rust library crate (`down-runtime`).
5. **Compatibility with embedded ARM64 and TV workloads**: Ready for `down-inputd`, `down-displayd`, `down-audiod`, `down-mediad`, `down-netd`, `down-devd`, `down-settingsd`, `down-appd`, and `down-tv-ui`.

## 2. System Topology

```text
+-------------------------------------------------------------------------+
|  Phase 1 (Transition): BusyBox /sbin/init (PID 1) -> spawns down-svcmgr |
|  Phase 2+ (Future):    down-init (PID 1, minimal early mounts & reaper) |
+------------------------------------+------------------------------------+
                                     | supervises & restarts
          +--------------------------+--------------------------+
          v                          v                          v
+-------------------+     +---------------------+    +--------------------+
|    down-logd      |     |    down-svcmgr      |    |    down-healthd    |
|  (/run/down/      |     |  (/run/down/        |    |  (/proc & /sys     |
|   log.sock DGRAM) |<----+   svcmgr.sock       |<---+   metrics + cgroup |
|  ring + rotated   |     |   SEQPACKET)        |    |   + service health)|
+---------^---------+     +----------+----------+    +--------------------+
          |                          | supervises
          | logs (DGRAM)             +---> down-info (CLI diagnostic)
          |                          +---> Future TV/Platform Daemons:
          +-------------------------------   down-devd, down-netd,
                                             down-inputd, down-displayd,
                                             down-audiod, down-mediad,
                                             down-settingsd, down-appd,
                                             down-tv-ui
```

## 3. Libraries vs. Independent Executables

| Component | Artifact Type | Rationale |
| :--- | :--- | :--- |
| **`down-runtime`** | Internal Rust library crate (`rlib`) | Compiled statically into each DOWN Rust binary (avoiding unstable Rust `.so` ABI issues while sharing system `libc.so.6`). Holds common lifecycle, config, error, logging client, `/proc` readers, and `epoll`/Unix-socket wrappers. |
| **`down-init`** | Independent executable (future PID 1) | Isolated minimal PID 1 (early mounts, zombie reaping, spawning `down-svcmgr`, clean `poweroff`/`reboot`). Kept tiny so PID 1 never panics due to IPC or config parser bugs. |
| **`down-svcmgr`** | Independent executable | Service supervisor, dependency DAG scheduler, crash/restart manager, and control socket server. |
| **`down-logd`** | Independent executable | Single-writer centralized log collector, in-memory ring buffer, and bounded file rotator. Isolates log storage from supervisor and service crashes. |
| **`down-healthd`** | Independent executable | Periodic `/proc`, `/sys`, storage, and service-health collector. Separated from `down-svcmgr` so metric collection/threshold evaluation cannot block supervisor `SIGCHLD` handling. |
| **`down-info` / `downctl`** | Independent CLI utility | Existing system inspection tool (`down-info`), extended or paired with a small control client (`downctl`) over `/run/down/svcmgr.sock` and `/run/down/log.sock`. |
| **Future TV Daemons** | Independent executables | Each major subsystem (`down-displayd`, `down-audiod`, `down-mediad`, `down-inputd`, `down-netd`, `down-devd`, `down-settingsd`, `down-appd`, `down-tv-ui`) runs as its own process so a media decoder or UI crash never brings down system supervision or other hardware services. |

### Why Separate Processes Instead of a Single Monolith?
- **Fault isolation**: Media decoding (`down-mediad`), third-party apps (`down-appd`), network DHCP/HTTP (`down-netd`), and input drivers (`down-inputd`) parse untrusted external bytes. Process boundaries prevent memory/panic propagation across services.
- **Independent restarts & memory reclamation**: Restarting a crashed or leaky service immediately returns all of its heap/DMA mappings to the Linux kernel.
- **Cgroup containment (future capability)**: Kernel `6.18.7` compiles in `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y`, which is a prerequisite for per-service cgroup v2 memory limits once process boundaries exist. However, those kernel options alone do not enable usable cgroup v2 enforcement yet; cgroup mounting, controller activation, supervisor permissions, and runtime verification remain future implementation tasks (see Section 4.3 and [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md)).
- **Shared library pages mitigate RAM cost**: Dynamic linking against `libc.so.6` (`1.6 MiB`) and `libgcc_s.so.1` (`123 KiB`) shares read-only code pages across all Rust binaries.

## 4. Component Designs

### 4.1 `down-runtime` (Shared Library — Implemented in Milestone 3.3.1A)
Implemented in [`system/down-runtime/`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) with zero external crates (`edition = "2024"`), providing minimal deterministic building blocks without `tokio`, `serde`, or heavy dependency trees:
- **Direct glibc FFI (`ffi` internal module)**: Verified `extern "C"` bindings against glibc `2.44` (`aarch64` and `x86_64` ABI compile-time assertions) for `epoll`, `timerfd`, `signalfd`, `AF_UNIX` sockets, and `SO_PEERCRED`/`SO_PASSCRED`/`SCM_CREDENTIALS`.
- **Execution Engine (`event`)**: Synchronous, single-threaded `epoll` event loop wrapping Linux `epoll_create1`, `epoll_ctl`, `epoll_wait`, `timerfd_create`, and `signalfd` with RAII file-descriptor ownership and `O_NONBLOCK`/`FD_CLOEXEC` defaults. Eliminates worker thread pools, per-thread virtual stack reservations/TLS overhead, and async runtime state machines (see [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md)).
- **Unix Domain Socket IPC (`ipc`)**: Bounded, non-blocking `AF_UNIX` `SOCK_SEQPACKET` (`SO_PEERCRED` peer auth, explicit `ConnectionState` tracking, and `finish_connect()` completion checking `SO_ERROR` + `getpeername()`) and `SOCK_DGRAM` (`SO_PASSCRED` + `SCM_CREDENTIALS` via `recvmsg()`) wrappers. Binds fail atomically with `AddrInUse` if a path already exists without auto-unlinking, and `Drop` closes only the socket FD without deleting filesystem paths (socket path lifecycle under `/run/down/` is explicitly managed by `down-svcmgr`).
- **Lifecycle Hooks (`notify`)**: `notify_ready()` / `notify_stopping()` / `notify_watchdog()` over `NOTIFY_SOCKET` (`AF_UNIX` `SOCK_DGRAM`) plus `NotifyReceiver` with kernel `SCM_CREDENTIALS` verification.
- **Configuration Handling (`config`)**: Bounded (`64 KiB` default cap), strict `KEY=VALUE` parser (`KeyValueConfig`) rejecting malformed lines, duplicate keys (unless allowed), and oversized files.
- **Error Handling (`error`)**: Lightweight `enum DownError` implementing `Display`, `std::error::Error`, and `From<io::Error>` without panic-driven control flow.
- **Resource & System Helpers (`sysinfo`)**: Reusable `/proc/meminfo`, `/proc/stat`, `/proc/uptime`, `/proc/loadavg`, `/proc/<pid>/status`, `/proc/cpuinfo`, `/sys`, device-tree, and `/etc/os-release` parsers now shared directly by `down-info` (`down-system/`) and future `down-healthd`.
- **Logging Interface (Future Client Helper)**: Non-blocking `AF_UNIX` `SOCK_DGRAM` client wrapper in `down-runtime` targeting `/run/down/log.sock` (`<LEVEL>\0<SERVICE>\0<MESSAGE>`) can be layered later cleanly atop `UnixDgramSocket` (services or `down-svcmgr` log forwarders can already use `UnixDgramSocket::send_to` directly).

### 4.2 `down-logd` (Centralized Logging — Initial in Milestone 3.3.1B; Bounded Rotation in Milestone 3.3.3B)
Implemented in [`system/down-logd/`](file:///D:/DOWN/PROJECT/system/down-logd/README.md) using `down-runtime` (`epoll`, `signalfd`, `UnixDgramSocket`, `notify`, `KeyValueConfig`) with zero external crates and single-threaded execution (`Threads: 1`):
- **Transport**: Listens on non-blocking `AF_UNIX` `SOCK_DGRAM` `/run/down/log.sock` (configurable via `KEY=VALUE` `/etc/down/logd.conf` or `--config <PATH>`). Never unlinks pre-existing paths on bind or `Drop`; `down-svcmgr` owns `/run/down/` cleanup across restarts.
- **Wire Protocol & Security**: Fixed `576`-byte datagram cap (`<LEVEL>\0<SERVICE>\0<MESSAGE>`), `<= 32`-byte service tag (`[A-Za-z0-9._-]`), `<= 512`-byte message text (control bytes replaced with spaces), all `8` severity levels (`EMERGENCY`, `ALERT`, `CRITICAL`, `ERROR`, `WARNING`, `NOTICE`, `INFO`, `DEBUG`), and kernel-authenticated `pid`/`uid`/`gid` obtained solely via `SO_PASSCRED` + `SCM_CREDENTIALS`.
- **Bounded Output & Single-Backup Rotation (`active` + `.1`)**: Writes regular files at `/var/log/down.log` (`256 KiB` default `max_file_bytes`) and single backup `/var/log/down.log.1` (`backup_count=1`, `<= 512 KiB` combined cap on `tmpfs` `/var/log -> ../tmp`) with anchored `dir_fd` `O_NOFOLLOW`, `O_EXCL` fresh active creation, `renameat` replacement after closing the active handle, directory `fsync` synchronization, explicit `BackupOnly` interrupted-rotation startup recovery, and fail-closed symlink/non-regular/oversized-file rejection without crashes (`write_errors` accounting, no recursive self-logging). Formatted into a `768`-byte stack buffer with daemon `UNIX_EPOCH` timestamps (`<secs>.<millis:03>`) without heap allocation on the hot path.
- **Deferred Enhancements**: In-memory tail ring buffer (`64–128 KiB` for `downctl logs`) and monotonic `CLOCK_MONOTONIC` timestamp export in `down-runtime`.

### 4.3 `down-svcmgr` (Service Manager) *(Implemented Phase 1 — Milestone 3.3.2B; Cgroup v2 Spec — Milestone 3.3.3C / Deferred Implementation — Milestone 3.3.3D)*
A focused, single-threaded `down-runtime` supervisor rather than a complex systemd clone (full blueprint in [`service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md), [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md), and [ADR-0004](file:///D:/DOWN/PROJECT/docs/decisions/0004-cgroup-v2-containment.md)):
- **Service Registration**: Static declarative `UPPER_SNAKE_CASE` `KEY=VALUE` unit files under `/etc/down/services/<service_id>.service` (`<= 8 KiB`, `O_NOFOLLOW`, `root:root`, parsed via `KeyValueConfig` with duplicate and unknown keys rejected).
- **Dependency Ordering**: Static Directed Acyclic Graph (DAG) expressed via `DEPENDS_ON` (hard ordering & runtime liveness) and `WANTS` (soft startup ordering), validated deterministically with Kahn's topological sort + bitmask transitive closure at load time to separate missing deps, actual cycle members, and downstream blocked units while allowing valid independent subgraphs to start.
- **Startup, Readiness & Supervision**:
  - Uses a strict 10-state lifecycle (`Inactive`, `Queued`, `Starting`, `Running`, `Ready`, `Stopping`, `Stopped`, `Failed`, `Restarting`, `Quarantined`), explicitly distinguishing a live process (`Running`) from operational readiness (`Ready` via kernel-authenticated `READY=1` or `READINESS_MODE=none`).
  - Launches children via pre-resolved UID/GIDs + single-threaded `fork()` + `execve()`, correlating `exec_pipe` (`pipe2(O_CLOEXEC)` + read-end-only `O_NONBLOCK`) with nonblocking `waitpid == 0` live-child checks and `SIGCHLD` draining asynchronously in `Epoll` under `EXEC_CONFIRM_TIMEOUT` (quarantining ambiguous dead-on-`EOF` terminations rather than trusting `EOF` alone). Preserves child blocking `stdout`/`stderr` write ends, reads parent ends in bounded `<= 4 KiB` quanta into `512 B` per-stream buffers, forwards nonblocking (`MSG_DONTWAIT`) to `down-logd`, and accounts dropped overflow lines/bytes without blocking the event loop.
  - Uses `setpgid(0, 0)`, direct-child best-effort `PR_SET_PDEATHSIG`, `PR_SET_CHILD_SUBREAPER` while alive, `signalfd(SIGCHLD)` + `waitpid(-1, WNOHANG)`, and `pidfd`. Explicitly acknowledges Phase 1 limits: `PR_SET_PDEATHSIG` does not propagate to grandchildren, and descendants calling `setsid()`/`setpgid()` can escape `-pgid` kills; complete process-tree containment remains deferred until cgroup v2 (`cgroup.procs`/`cgroup.kill`) is mounted, delegated, and tested.
- **Restart & Failure Policies**:
  - Per-unit `RESTART_POLICY=never|on-failure|always`, bounded exponential backoff scheduled on **one multiplexed `TimerFd`**, and burst-window quarantine (`RESTART_LIMIT` within `RESTART_WINDOW` -> `Quarantined`) to eliminate crash-loop CPU/RAM exhaustion.
- **Graceful Shutdown, Resource Ownership & IPC**:
  - Owns `/run/down/` (`0755`, `root:root`) under exclusive `svcmgr.lock` (`flock`) and tracks `/run/down/state/<SERVICE_ID>.meta` (`PHASE=launching|forked|running`, `(pid, starttime)`). Unlinks only its own `FD_CLOEXEC` sockets (`svcmgr.sock`, `notify.sock`). Because neither main-PID exit, `-pgid` kills, ordinary shutdown, PID mismatch, nor `MANAGED_SOCKET` absence proves `setsid()`/socketless descendants exited, Phase 1 **never** auto-unlinks post-`execve()` `MANAGED_SOCKET` entries and **never** auto-restarts post-`execve()` services once stopped/exited (`Quarantined`, retaining `.meta` and any socket). Automated post-`execve()` replacement and socket reclamation require Milestone 3.3.3D implementation and QEMU verification of [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) (pre-`'G'` cgroup placement, verified `VerifiedConfined` capability/`PR_SET_NO_NEW_PRIVS`/file-capability security classification — never `uid != 0` alone — `cgroup.kill`, `cgroup.events` `populated 0` + empty `cgroup.procs` + `rmdir`, and A–AD verification tests).
  - Stops services in reverse topological order (`SIGTERM -pgid` -> `STOP_TIMEOUT` -> `SIGKILL -pgid`), keeping `down-logd` last (`/run` `tmpfs` clears on reboot).
  - Exposes bounded `SOCK_SEQPACKET` RPC over `/run/down/svcmgr.sock` (`SO_PEERCRED` authenticated; `RESET` moves at most `Quarantined -> Inactive`, never restarts automatically, rejects existing sockets/corrupt `.meta`, and for Phase 1 uncertain exits permits clearing retained non-corrupt `.meta` only via `ACK_UNVERIFIED_TREE=1` as an explicit **manual risk override**, never treating manual `/proc` inspection or socket absence as proof of tree exit) and readiness correlation on `/run/down/notify.sock` (`SCM_CREDENTIALS.pid == unit.pid`), starting initially alongside BusyBox PID 1 via `/etc/init.d/S15down-svcmgr`.
- **Cgroup v2 Containment & Staged Controller Prerequisites (Specified M3.3.3C / Deferred M3.3.3D)**:
  - `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y` alone do not make cgroup v2 limits usable (and in current Linux `6.18.7`, `# CONFIG_CFS_BANDWIDTH is not set` so `cpu.max` is unavailable, `# CONFIG_CGROUP_PIDS is not set` so `pids` is unavailable, and `/sys/fs/cgroup` is unmounted). Per [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md), Stage 1 containment implementation (Milestone 3.3.3D) mounts `cgroup2` cleanly under `/sys/fs/cgroup/down/{manager,services/<id>}` without domain limits first; Stage 2/3 accounting (`memory.current`, `cpu.stat`) and opt-in limits (`memory.high`/`memory.max`) activate `+memory`/`+cpu` in `cgroup.subtree_control` only after Stage 1 containment and QEMU benchmarks are verified.

### 4.4 `down-healthd` (Health Monitor — Implemented in Milestone 3.3.3A)
Implemented in [`system/down-healthd/`](file:///D:/DOWN/PROJECT/system/down-healthd/README.md) (detailed specification in [`health-monitoring.md`](file:///D:/DOWN/PROJECT/docs/architecture/health-monitoring.md)), running single-threaded in `epoll_wait()` using one `TimerFd` (`10s` default interval, `0` idle CPU ticks between ticks):
- **Direct `/proc` Metrics (Verified on QEMU ARM64 Linux `6.18.7`)**:
  - **CPU usage**: Interval delta of `/proc/stat` aggregate jiffies (`user+nice`, `system+irq+softirq+steal`, `idle+iowait`), measurement interval (`ms`), and safe counter-reset handling (`PendingBaseline`/`CounterReset` reported as `none` rather than fabricating `0%`).
  - **RAM usage**: `/proc/meminfo` (`MemTotal`, strictly kernel `MemAvailable`, `MemFree`, `Buffers`, `Cached`, `Slab`, plus optional swap via `SwapTotal`/`SwapFree` when present) and per-process `VmRSS`/`Pss`/`Threads`/CPU% from `/proc/<pid>/status`, `/proc/<pid>/smaps_rollup`, and `(pid, starttime)`-verified `/proc/<pid>/stat` (in a future milestone after cgroup v2 mounting and `+memory` controller activation are verified, `memory.current` / `memory.high` / `memory.max` can be added).
  - **Uptime & load**: Separated `/proc/uptime` `SYSTEM_UPTIME_MS` and monotonic `MONITORING_UPTIME_MS`, alongside `/proc/loadavg`.
  - **Hardware sensors (QEMU `virt` honest exclusion)**: `/sys/class/thermal` and `/sys/class/hwmon` are empty on QEMU `virt`, so synthetic hardware sensor readings are not fabricated; optional future platform thermal reading remains deferred.
- **Core Daemon Availability & Rate-Limited Alerts**: Asynchronously probes `/run/down/svcmgr.sock` (`PING`, `LIST`, `STATUS`) via nonblocking `UnixSeqpacketStream` and checks `/run/down/log.sock` via zero-datagram `probe_connect()`, evaluating `HEALTHY`/`DEGRADED`/`CRITICAL`/`UNKNOWN` with consecutive-sample hysteresis and rate-limited `down-logd` reporting. Exposes `/run/down/healthd.sock` (`DH` v1 `SOCK_SEQPACKET` + `SO_PEERCRED`), starting cleanly via BusyBox `/etc/init.d/S20down-healthd` after `S15down-svcmgr`.

### 4.5 `down-init` (Future Init System, Safe Migration & Rollback)
> **Detailed Design (Milestone M3.3.4A — Specification ONLY, NOT yet implemented)**: See [`docs/architecture/down-init.md`](file:///D:/DOWN/PROJECT/docs/architecture/down-init.md) and [ADR-0005](file:///D:/DOWN/PROJECT/docs/decisions/0005-down-init-architecture.md) for the complete PID 1 boot orchestration, `SIGNAL_UNKILLABLE` + `SignalFd` reaping model, `-C panic=abort` + non-canceling panic boundary, targeted/cgroup-only shutdown without global `kill(-1)`, deterministic `EBUSY` / cgroup-unavailable degraded shutdown, resolved single-image `down-healthd` coexistence contract, `/etc/down/init.conf` schema, and `H1–H9` / `Q1–Q11` acceptance test matrix.

BusyBox `/sbin/init`, `/etc/inittab`, and `/etc/init.d/*` remain completely untouched and preserved as the active init system throughout Milestones 3.2, 3.3.0, and early implementation. `down-init` will be introduced across four reversible stages and must never replace default `/sbin/init` before passing every acceptance test:

1. **Stage 0 (Current)**: BusyBox `init` (`PID 1`) + `/etc/inittab` + `/etc/init.d/rcS`.
2. **Stage 1 (Supervised Coexistence under BusyBox)**:
   - Develop and benchmark `down-logd`, `down-svcmgr`, and `down-healthd` running **under** BusyBox `init` (started via `inittab` or `/etc/init.d/`).
   - Existing `getty`, `syslogd`, `network`, and BusyBox recovery remain intact.
3. **Stage 2 (Isolated QEMU Testing via Separate Boot Config / Kernel Override + Recovery Check)**:
   - Install `/usr/bin/down-init` alongside the unmodified BusyBox `/sbin/init`.
   - Test `down-init` in QEMU using a separate boot configuration or kernel command-line override (`-append "... init=/usr/bin/down-init"`), never altering the default `/sbin/init` symlink.
   - Verify all PID 1 acceptance scenarios and failure cases:
     - **Early mount failure** (`/proc`, `/sys`, `/dev/pts`, `/dev/shm`, `/run`, `/tmp` mount error or rootfs remount failure): write diagnostics to `/dev/kmsg` / `/dev/console` and drop to an interactive rescue shell (`/bin/sh` on `/dev/console`) rather than causing an unrecoverable silent panic.
     - **Child process crash & orphan zombie reaping**: handle `SIGCHLD` via `waitpid(-1, WNOHANG)` loop to reap all direct children and adopted grandchildren cleanly without leaving `<defunct>` zombies.
     - **Service-manager (`down-svcmgr`) failure**: detect exit, log status, and restart `down-svcmgr` with bounded burst limits; if `down-svcmgr` crash-loops persistently, fall back to an emergency `/bin/sh` console shell rather than exiting PID 1.
     - **Shutdown failure**: enforce bounded `SIGTERM` -> `SIGKILL` timeouts, flush buffers (`sync()`), attempt `umount` and read-only remount (`MS_RDONLY`), and report unmount failures on `/dev/console` before invoking `reboot(LINUX_REBOOT_CMD_POWER_OFF / RESTART)`.
   - **Explicit Recovery Verification**: Before proceeding past Stage 2, reboot the exact same rootfs image **without** `init=/usr/bin/down-init` (returning to the known-working BusyBox `/sbin/init`) and verify clean boot, root login, and service startup.
4. **Stage 3 (Gated Opt-In Switch with Fallback)**:
   - Only after Stage 2 passes all acceptance and recovery checks may a dedicated configuration switch `/sbin/init` to `down-init`, keeping the BusyBox init defconfig and fallback path preserved.

#### Rollback Procedure
- **During Stage 2 (QEMU override testing)**: Remove `init=/usr/bin/down-init` from the QEMU kernel command line (or select the default BusyBox boot entry) and reboot directly into BusyBox `/sbin/init`.
- **If a future Stage 3 image fails to boot**: Override the boot command line with `init=/bin/busybox init` (while BusyBox remains installed) or rebuild using the preserved BusyBox-init defconfig (`BR2_INIT_BUSYBOX=y` with `/etc/inittab` and `/etc/init.d/*` preserved in version control).

## 5. Accommodating Future TV & Platform Components

| Future Component | Placement in Architecture | Key Kernel / IPC Interfaces |
| :--- | :--- | :--- |
| **`down-devd`** | Early platform daemon (`Tier 1`) | Kernel `uevent` netlink socket + `/sys` device discovery; notifies `down-svcmgr` / `down-displayd` / `down-netd`. |
| **`down-netd`** | Background daemon (`Tier 1`, non-blocking) | Netlink + interface config; starts concurrently without blocking TV UI boot. |
| **`down-inputd`** | Input daemon (`Tier 1`/`2`) | Reads `/dev/input/event*` (`CONFIG_INPUT_EVDEV=y`), HDMI-CEC / IR remotes; streams events via `AF_UNIX` `SOCK_SEQPACKET` to `down-tv-ui`. |
| **`down-displayd`** | Graphics compositor / DRM owner (`Tier 2`) | Owns `/dev/dri/card*` (`CONFIG_DRM=y`), allocates/presents buffers, accepts DMA-BUF/DRM Prime FDs via `SCM_RIGHTS`. |
| **`down-audiod`** | Audio service (`Tier 2`) | ALSA / audio kernel device owner (`CONFIG_SND*` to be enabled later); receives audio buffers via shared `memfd` + `SCM_RIGHTS`. |
| **`down-mediad`** | Video/media decode & playback (`Tier 2`) | Isolated process with strict cgroup `memory.max`; passes decoded video frames via `SCM_RIGHTS` FD passing to `down-displayd` and audio to `down-audiod`. |
| **`down-settingsd`** | Persistent settings store (`Tier 1`/`2`) | `AF_UNIX` `SOCK_SEQPACKET` request/response + atomic temp-file + `fsync` writes. |
| **`down-appd`** | Application lifecycle launcher (`Tier 2`) | Launches sandboxed apps (`CONFIG_NAMESPACES=y`, `CONFIG_SECCOMP=y`, `CONFIG_MEMCG=y`) via `down-svcmgr` or sub-cgroups. |
| **`down-tv-ui`** | Primary TV user interface (`Tier 2`) | Starts as soon as `down-displayd` and `down-inputd` signal `READY=1`; independent of slow network DHCP. |
