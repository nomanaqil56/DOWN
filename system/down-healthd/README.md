# down-healthd

Lightweight, single-threaded, `epoll`-driven system health monitoring daemon (`down-healthd v0.1.0`, Rust `edition = "2024"`) for **DOWN OS**, built atop [`down-runtime`](../down-runtime/README.md) with zero external crates.

## Architecture & Module Boundaries (`system/down-healthd/src/`)

- [`main.rs`](src/main.rs): CLI entry point (`--config`, `--help`, `--version`), `NOTIFY_SOCKET` startup wiring (`READY=1`/`STOPPING=1`), and built-in synchronous query client (`down-healthd ctl [--socket <PATH>] <ping|summary|metrics|procs>`).
- [`config.rs`](src/config.rs): Bounded (`8 KiB`), symlink-safe (`O_NOFOLLOW`) `KEY=VALUE` loader for `/etc/down/healthd.conf` rejecting duplicates, unknown keys, and invalid thresholds or octal socket modes.
- [`telemetry.rs`](src/telemetry.rs): Reusable-buffer zero-hot-allocation readers computing CPU utilization & counter-reset handling (`/proc/stat`), kernel `MemAvailable`-based memory & swap usage (`/proc/meminfo`), system vs. monotonic monitoring uptime (`/proc/uptime`, `/proc/loadavg`), and per-process existence, `VmRSS`, `Pss`, threads, and `(pid, starttime)`-verified CPU usage (`/proc/<pid>/*`).
- [`eval.rs`](src/eval.rs): Consecutive-sample debounce + hysteresis state machine (`HEALTHY`, `DEGRADED`, `CRITICAL`, `UNKNOWN`), IPC failure escalation trackers, and service health classification.
- [`svcmgr_client.rs`](src/svcmgr_client.rs): Nonblocking asynchronous `down-svcmgr` `DS` v1 client (`PING`, `LIST`, `STATUS`) driven via `Epoll` (`ConnectionState` + `ipc_timeout_ms` deadline) without blocking monitoring or IPC queries.
- [`logger.rs`](src/logger.rs): Rate-limited nonblocking `AF_UNIX` `SOCK_DGRAM` client targeting `/run/down/log.sock` (`<LEVEL>\0<SERVICE>\0<MESSAGE>` stack framing, `log_repeat_cooldown_ms`) plus non-transmitting `probe_connect()` availability check.
- [`ipc.rs`](src/ipc.rs): `AF_UNIX` `SOCK_SEQPACKET` (`DH` v1, `<= 4,096 B`, `SO_PEERCRED`) health report server at `/run/down/healthd.sock` supporting `PING`, `SUMMARY`, `METRICS`, and `PROCS` with `16`-client cap and `5s` idle sweep.
- [`daemon.rs`](src/daemon.rs): Single-threaded `Epoll` + `TimerFd` + `SignalFd` loop (`0` extra threads, `0` background spin). Socket creation uses [`down-runtime`](../down-runtime/README.md) `bind_with_mode` (`pre-bind fchmod`) without mutating process-wide `umask`.

## Configuration & IPC Protocol

See [`docs/architecture/health-monitoring.md`](../../docs/architecture/health-monitoring.md) for the complete `/etc/down/healthd.conf` reference, `HEALTHY`/`DEGRADED`/`CRITICAL`/`UNKNOWN` evaluation rules, and `/run/down/healthd.sock` (`DH` v1) wire framing specification.

## Boot & Supervision Scope

- Integrated as Buildroot external package `BR2_PACKAGE_DOWN_HEALTHD` installing `/usr/bin/down-healthd`, `/etc/down/healthd.conf`, and BusyBox `/etc/init.d/S20down-healthd` (running after `S15down-svcmgr` and waiting cleanly for `/run/down/svcmgr.sock` + `down-logd` `Ready`).
- Read-only observer: never invokes `START`, `STOP`, `RESTART`, `RESET`, or signals managed services.
- Cgroup v2 memory controller metrics (`memory.current`/`memory.high`/`memory.max`), automatic restarts as non-root `VerifiedConfined`, and `down-init` remain deferred (`down-logd` `.1` rotation and Stage 1 `down-svcmgr` cgroup v2 process containment were implemented in Milestones 3.3.3B and 3.3.3D).

## Measured ARM64 QEMU Footprint

- **Stripped ARM64 PIE ELF (`aarch64-linux-size`)**: `397,976` bytes total (`text=380674`, `data=11656`, `bss=256`, `dec=392586`), dynamically linking `libgcc_s.so.1` and `libc.so.6`.
- **Live QEMU `cortex-a53` (`Linux 6.18.7`, `-m 256M`)**: `Threads: 1`, `Pss: 655 kB`, `VmRSS: 1,756 kB`, `Private_Dirty: 168 kB`, `VmSize: 3,180 kB`, `VmStk: 132 kB` (with `S20down-healthd` restart and stale-PID start recovery verified under BusyBox PID 1).
