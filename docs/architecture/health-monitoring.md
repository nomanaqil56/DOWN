# DOWN Health Monitoring Daemon Architecture (`down-healthd`)

- **Milestone**: 3.3.3A — System Health Monitoring Daemon (`down-healthd`)
- **Status**: Implemented & QEMU ARM64 Verified (`BR2_PACKAGE_DOWN_HEALTHD=y`, `/etc/down/healthd.conf`, `/etc/init.d/S20down-healthd`, `/run/down/healthd.sock`, and `down-healthd ctl`)
- **Approved Baseline**: `2c01b5c4c0613dadc71e567c68b648280e5e1ae8` (Milestone 3.3.2B approved)
- **Target Platform**: Linux `6.18.7` (`aarch64` QEMU `virt`), glibc `2.44`, Rust `1.101.0` (`edition = "2024"`), Buildroot `2026.11`
- **Explicitly Deferred Scope (M3.3.3A Target Scope & Remaining Deferred Features)**: When M3.3.3A landed, log rotation (`down-logd`), cgroup v2 containment, and `down-init` were deferred (`down-logd` `.1` rotation and Stage 1 `down-svcmgr` cgroup v2 containment were subsequently implemented in M3.3.3B and M3.3.3D); `down-healthd` cgroup memory-controller reporting (`memory.current`/`memory.high`/`memory.max`), automatic `down-healthd` restarts as `VerifiedConfined`, and `down-init` remain **NOT** implemented here.

---

## 1. Empirical Telemetry Audit (QEMU ARM64 Linux `6.18.7`)

Before designing metrics, the running QEMU `virt` (`cortex-a53`, `Linux 6.18.7`) target was inspected directly:

| Kernel / Runtime Interface | Verified Availability on Target | Health Metrics Extracted | Notes & Honest Exclusions |
| :--- | :--- | :--- | :--- |
| **`/proc/stat`** | Present (`cpu user nice system idle iowait irq softirq steal ...`) | Interval CPU utilization %, user CPU time, system CPU time, idle time, measurement interval (`ms`) | Single CPU (`cpu0`, `-smp 1`). Counter resets or zero-tick deltas mark utilization `Unavailable` (`none`) rather than fabricating `0%`. |
| **`/proc/meminfo`** | Present (`MemTotal`, `MemFree`, `MemAvailable`, `Buffers`, `Cached`, `Slab`, `SwapTotal: 0 kB`, `SwapFree: 0 kB`) | Total memory (`kB`), available memory (`kB`, via `MemAvailable`), used memory (`MemTotal - MemAvailable`), memory utilization %, swap availability & usage | Never equates `MemFree` to available RAM. Swap evaluates `NotPresent` (`none`) when `SwapTotal == 0`. |
| **`/proc/uptime`** | Present (`<uptime_secs> <idle_secs>`) | System uptime (`ms`), paired separately with daemon monitoring uptime from `CLOCK_MONOTONIC` | Explicitly separated: `SYSTEM_UPTIME_MS` vs. `MONITORING_UPTIME_MS`. |
| **`/proc/loadavg`** | Present (`0.00 0.00 0.00 1/45 <pid>`) | 1m / 5m / 15m load averages and runnable/total scheduling entities | Reported alongside core metrics (`Unavailable` if missing/corrupt). |
| **`/proc/<pid>/status`, `/stat`, `/smaps_rollup`** | Present (`Name`, `State`, `Threads`, `VmSize`, `VmRSS`, `utime`, `stime`, `starttime`, `Pss`) | Per-process existence, `VmRSS`, `Pss` (where readable), thread count, interval process CPU % | Identity validated by `(pid, starttime)` so PID reuse never produces bogus deltas; unreadable `smaps_rollup` reports `none`, distinct from `0 kB`. |
| **`/sys/class/thermal`, `/sys/class/hwmon`** | Present as empty directories (`total 0`) on QEMU `virt` | **None on QEMU `virt`** | No synthetic thermal/fan/voltage values may be fabricated; hardware sensors remain omitted/`Unavailable`. |
| **`/run/down/svcmgr.sock`** | Active (`SOCK_SEQPACKET`, `0600` `root:root`, `DS` v1) | `down-svcmgr` responsiveness (`PING`), manager PID/uptime, unit states/PIDs/restarts (`LIST`, `STATUS`) | Queried strictly read-only (`PING`/`LIST`/`STATUS`); recovers monitored services past `FLAG_TRUNCATED` via `STATUS`, fails probe cleanly on capacity exhaustion (`> 80` units) or omission instead of silently discarding records, and marks `Unavailable` without assuming PID termination. |
| **`/run/down/log.sock`** | Active (`SOCK_DGRAM`, `0666`, `SO_PASSCRED`) | `down-logd` datagram listener presence (`connect()` probe without emitting log spam) + supervisor status when `down-svcmgr` is up | Zero-datagram `SOCK_DGRAM` `connect()` distinguishes bound listener (`Ok`) vs. `ENOENT`/`ECONNREFUSED` without polluting `/var/log/down.log`. |

---

## 2. Responsibility Boundaries & Architecture Decisions

1. **Strict Separation from Supervision (`down-svcmgr`)**:
   - `down-healthd` is a read-only telemetry observer, threshold evaluator, and health publisher.
   - It never invokes mutating supervisor RPCs (`START`, `STOP`, `RESTART`, `RESET`, `SHUTDOWN`, `RELOAD`), never forks/signals managed services, and never unlinks other daemons' sockets.
2. **Single-Threaded `epoll` Loop (`zero` extra threads, `zero` external crates)**:
   - Reuses [`down_runtime::event`](../../system/down-runtime/src/event.rs) (`Epoll`, `TimerFd`, `SignalFd`, `SignalMaskGuard`) and [`down_runtime::ipc`](../../system/down-runtime/src/ipc.rs) (`UnixSeqpacketListener`, `UnixSeqpacketStream` with explicit `ConnectionState` + `finish_connect()`, `UnixDgramSocket`).
   - One periodic `TimerFd` drives sampling at `sample_interval_ms` (`10,000 ms` default), delivering `0` CPU wakeups while idle between samples.
   - Nonblocking IPC polling against `/run/down/svcmgr.sock` uses `UnixSeqpacketStream`'s state machine (`InProgress` / `PendingRetry` / `Connected`) inside the same `Epoll` loop with bounded per-probe deadlines (`ipc_timeout_ms`), preventing a stalled supervisor from blocking signal handling, health sampling, or `/run/down/healthd.sock` queries.
3. **Reusable Extensions in `down-runtime`**:
   - Extend [`down_runtime::sysinfo`](../../system/down-runtime/src/sysinfo.rs) cleanly with:
     - `swap_total_kb` / `swap_free_kb` fields on `MemInfo` (`parse_meminfo`)
     - `ProcStatTimes { utime_ticks, stime_ticks, starttime_ticks }` (`parse_proc_stat_times`, `read_proc_stat_times`)
     - `read_proc_pss_kb` / `parse_smaps_rollup_pss_kb` (returning `Option<u64>`)
     - `cpu_ticks_per_second()` (`sysconf(_SC_CLK_TCK)`) and `monotonic_millis()` (`clock_gettime(CLOCK_MONOTONIC)`) via verified [`down_runtime::ffi`](../../system/down-runtime/src/ffi.rs) bindings.
4. **BusyBox Coexistence & Startup Ordering**:
   - BusyBox `/sbin/init` remains PID 1 untouched; existing `/etc/down/services/down-logd.service` supervision under `down-svcmgr` remains completely unchanged.
   - Built as Buildroot package `BR2_PACKAGE_DOWN_HEALTHD` installing `/usr/bin/down-healthd`, `/etc/down/healthd.conf`, and BusyBox `/etc/init.d/S20down-healthd` (running after `S15down-svcmgr`, waiting boundedly for `/run/down/svcmgr.sock` and `/run/down/log.sock` at boot before backgrounding `/usr/bin/down-healthd`).
   - Production startup honors `NOTIFY_SOCKET` (`READY=1` after socket bind, initial baseline sample, and event registration; `STOPPING=1` on `SIGTERM`/`SIGINT` shutdown) without crashing if `NOTIFY_SOCKET` is absent or unreachable.
   - Follows `down-runtime` socket rules: `down-healthd` never auto-unlinks an existing `/run/down/healthd.sock` before `bind()` (`AddrInUse` protects active instances) and never deletes paths in `Drop`.

---

## 3. Configuration Reference (`/etc/down/healthd.conf`)

Parsed via `KeyValueConfig::parse_file_nofollow()` bounded to **`8,192` bytes**, rejecting symlinks, directories, NUL bytes, malformed syntax, duplicate keys, unknown keys, and out-of-range thresholds. Explicit `--config <PATH>` or `DOWN_HEALTHD_CONFIG` requires the file to exist; missing default `/etc/down/healthd.conf` falls back safely to defaults.

| Key | Default | Valid Range / Constraint | Description |
| :--- | :--- | :--- | :--- |
| `socket_path` | `/run/down/healthd.sock` | Non-empty, `<= 107` bytes, NUL-free | Unix `SOCK_SEQPACKET` server socket path. |
| `socket_mode` | `0600` | Octal, no `+x` (`0o111`), no world-write (`0o002`) | Bind permissions enforced via `bind_with_mode` (pre-bind `fchmod`, without mutating process `umask`). |
| `svcmgr_socket` | `/run/down/svcmgr.sock` | Non-empty, `<= 107` bytes | Supervisor RPC endpoint probed for health. |
| `log_socket` | `/run/down/log.sock` | Non-empty, `<= 107` bytes | `down-logd` datagram socket path. |
| `sample_interval_ms` | `10000` | `100 ..= 3600000` | Periodic sampling timer interval (`ms`). |
| `ipc_timeout_ms` | `500` | `50 ..= 30000`, `< sample_interval_ms` | Max wait for a single `down-svcmgr` query cycle. |
| `cpu_warn_percent` | `80` | `1 ..= 99`, `< cpu_crit_percent` | Warning utilization threshold (`%`). |
| `cpu_crit_percent` | `95` | `2 ..= 100`, `> cpu_warn_percent` | Critical utilization threshold (`%`). |
| `mem_warn_percent` | `80` | `1 ..= 99`, `< mem_crit_percent` | Warning memory utilization (`(Total - Available) / Total`). |
| `mem_crit_percent` | `92` | `2 ..= 100`, `> mem_warn_percent` | Critical memory utilization threshold (`%`). |
| `swap_warn_percent` | `70` | `1 ..= 99`, `< swap_crit_percent` | Warning swap threshold (only when `SwapTotal > 0`). |
| `swap_crit_percent` | `90` | `2 ..= 100`, `> swap_warn_percent` | Critical swap threshold (only when `SwapTotal > 0`). |
| `hysteresis_percent` | `3` | `0 ..= 20`, `< cpu_warn_percent`, `< mem_warn_percent`, `< swap_warn_percent` | Deadband below warn/crit threshold required to step down. |
| `degraded_samples` | `2` | `1 ..= 100` | Consecutive `>= warn` samples before entering `DEGRADED`. |
| `critical_samples` | `2` | `1 ..= 100` | Consecutive `>= crit` samples before entering `CRITICAL`. |
| `recovery_samples` | `2` | `1 ..= 100` | Consecutive samples below `threshold - hysteresis` to step down. |
| `ipc_failure_degraded_samples` | `2` | `1 ..= 100`, `<= ipc_failure_critical_samples` | Consecutive IPC/daemon probe failures before `DEGRADED`. |
| `ipc_failure_critical_samples` | `5` | `1 ..= 100`, `>= ipc_failure_degraded_samples` | Consecutive required-daemon failures before `CRITICAL`. |
| `svcmgr_required` | `true` | `true\|false` | Whether unreachable `down-svcmgr` escalates overall health. |
| `logd_required` | `true` | `true\|false` | Whether unreachable `down-logd` escalates overall health. |
| `log_repeat_cooldown_ms` | `300000` | `0 ..= 86400000` | Cooldown before re-logging an unchanged active issue (`0` = state changes only). |
| `monitored_services` | `down-logd` | Comma-separated valid IDs (`<= 16` units) or empty | Managed service IDs queried via `down-svcmgr` `STATUS` (prioritized inside `<= 20` tracked `procs` and recovered even when `LIST` sets `FLAG_TRUNCATED`; optional missing units `ERROR=unknown_service` remain non-fatal). |

---

## 4. Health Evaluation Engine & Anti-Oscillation Rules

### 4.1 Health States

| State | Semantics |
| :--- | :--- |
| **`HEALTHY`** | Core kernel telemetry is readable, evaluated metrics sit cleanly below warning thresholds (with hysteresis), and required core daemons are responsive. |
| **`DEGRADED`** | One or more non-fatal threshold breaches persisted for `degraded_samples` (`CPU`, `MEM`, `SWAP`), required daemon availability failed for `ipc_failure_degraded_samples`, or an optional monitored service entered `Quarantined`/`Failed`. |
| **`CRITICAL`** | Severe sustained resource saturation (`>= critical_samples`), required daemon failure sustained for `ipc_failure_critical_samples`, or a `REQUIRED=true` service reported `Quarantined`/`Failed`. |
| **`UNKNOWN`** | Essential kernel telemetry (`/proc/meminfo` or `/proc/stat` or `/proc/uptime`) is unreadable/corrupt (and no higher-priority confirmed `CRITICAL` emergency is active), preventing trustworthy health assessment. |

### 4.2 Consecutive-Sample & Hysteresis Rules
- **Threshold Debouncing**: Single-sample spikes increment the raw breach streak (`0 -> 1`) without toggling state when `degraded_samples > 1` or `critical_samples > 1`. A healthy sample resets the escalation streak to `0`.
- **Hysteresis Band**: Once a numeric subsystem enters `CRITICAL`, a sample only clears critical severity when `value_pct_x10 < (crit_pct - hysteresis) * 10`. Once `DEGRADED`, recovery only counts when `value_pct_x10 < (warn_pct - hysteresis) * 10` for `recovery_samples` consecutive ticks.
- **No Unfounded Termination Inference**: When `/run/down/svcmgr.sock` or `/run/down/log.sock` cannot be reached, daemon availability transitions to `Unavailable` (`errno`/timeout recorded) without inferring that the target PID died or auto-triggering restarts.
- **Truncated `LIST`, Bounded Unit Capacity & Zero Silent Omission**: `down-svcmgr` supports at most `64` valid DAG units (`graph::MAX_UNITS`, while `manifest.rs` `discover_services` leaves invalid rejected manifests uncapped) and caps `LIST` payloads at `4,088` bytes using `FLAG_TRUNCATED = 0x0001`. `down-healthd` parses valid complete entries from truncated `LIST` replies and queries every configured `monitored_services` target directly via `OP_STATUS` (`<= 80` probe unit records = `64` valid + `16` monitored/rejected headroom, prioritizing monitored entries inside `MAX_TRACKED_PROCS = 20`). Exceeding probe unit capacity (`too_many_list_units`, `svcmgr_unit_capacity_exhausted`), failing `OP_STATUS` recovery (other than explicit `OK=0\nERROR=unknown_service\n`), or failing the `Available` completeness check (`omitted_monitored_service`) marks the probe `Unavailable` rather than silently discarding records.
- **Unavailable vs. Zero Distinction**: Initial pre-delta CPU utilization, counter-reset intervals, missing `SwapTotal`, permission-denied `smaps_rollup` `Pss`, or un-attributed PIDs emit `none` (`Unavailable`), never `0`.

---

## 5. IPC Wire Protocol (`/run/down/healthd.sock`)

Connected `AF_UNIX` `SOCK_SEQPACKET` authenticated by `SO_PEERCRED` (`uid`, `gid`, `pid`), strictly bounded to `4,096` bytes total (`8`-byte little-endian header + `<= 4,088` bytes UTF-8 `KEY=VALUE\n`):

```text
+--------+--------+---------+----+-------+-------------+------------------------------+
| magic0 | magic1 | version | op | flags | payload_len | UTF-8 KEY=VALUE\n payload    |
|  'D'   |  'H'   |   0x01  | u8 |  u16  |     u16     | (0 ..= 4088 bytes)           |
+--------+--------+---------+----+-------+-------------+------------------------------+
```

- `0x01` `PING`: Health check returning `OK=1`, `DAEMON_PID`, `STATE`, `SAMPLE_COUNT`, `MONITORING_UPTIME_MS`.
- `0x02` `SUMMARY`: Current overall `STATE`, `REASONS`, CPU/memory/swap/uptime metrics (with tenths-of-percent integer precision `*10` / formatted `X.Y%`), daemon availability (`LOGD_STATUS`, `SVCMGR_STATUS`, `HEALTHD_STATUS`), and self metrics.
- `0x03` `METRICS`: Full structured key-value health snapshot combining system metrics + tracked process entries (`PROC=<id>,...`) within `4,088` B (setting `FLAG_TRUNCATED = 0x0001` if capped).
- `0x04` `PROCS`: Per-process health list (`PROC=<id> STATE=<...> PID=<u32|none> EXISTS=<bool|unknown> RESPONSIVE=<bool|none> RSS_KB=<u64|none> PSS_KB=<u64|none> THREADS=<u32|none> CPU_PCT_X10=<u16|none>`).
- Malformed frames, unsupported versions, oversized messages, idle clients (`> 5,000 ms`), or blocked writes (`EAGAIN`) drop the misbehaving client without impacting monitoring.

---

## 6. Logging Integration (`down-logd`)

Uses bounded `[u8; 576]` `<LEVEL>\0<SERVICE>\0<MESSAGE>` datagrams (`MSG_DONTWAIT`) sent directly via `UnixDgramSocket::send_to_bounded` with zero heap allocation on the periodic sampling path:
- Logs daemon startup, baseline initialization, state transitions (`HEALTHY`/`DEGRADED`/`CRITICAL`/`UNKNOWN`), critical breaches, sensor/IPC failures, and issue recovery.
- Ongoing unchanged active issues respect `log_repeat_cooldown_ms` so repeating ticks do not flood `/var/log/down.log`.
- Tracks `log_sent`, `log_dropped_unavailable`, and `log_dropped_saturated` safely without crashing when `down-logd` is stopped or slow.

---

## 7. Measured ARM64 QEMU Resource Footprint (Milestone 3.3.3A)

- **Stripped ARM64 PIE ELF (`aarch64-linux-size`)**: `389,784` bytes (`text=372971`, `data=11472`, `bss=256`, `dec=384699`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
- **Live QEMU `cortex-a53` (`Linux 6.18.7`)**: `Threads: 1`, `Pss: 706 kB`, `Rss / VmRSS: 1,932 kB`, `Private_Dirty: 168 kB`, `Private_Clean: 356 kB`, `Shared_Clean: 1,408 kB`, `VmSize: 4,168 kB`, `VmStk: 132 kB`.
- **CPU Overhead**: `0` CPU ticks across a `5s` idle window (`utime=2, stime=0` unchanged) and `< 1` kernel tick across the `10s` periodic sampling wake + `down-healthd ctl metrics` query (`CPU_PCT=0.1` reported over `10,000 ms`).
