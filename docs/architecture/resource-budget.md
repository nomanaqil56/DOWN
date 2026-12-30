# DOWN Resource Budget & Measurement Strategy

- **Milestone**: 3.3.0 / 3.3.1A / 3.3.1B / 3.3.2B / 3.3.3A / 3.3.3B / 3.3.3C — Core Services Resource Baseline & Measurement Strategy
- **Important**: Baseline figures below include directly measured target ARM64/QEMU data for `down-info`, `down-logd`, `down-svcmgr`, and `down-healthd`. Unimplemented components (`down-init`, `down-logd` in-memory ring buffer, cgroup v2 process containment and memory/CPU controllers specified in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md)) and unmeasured future totals remain **PROPOSED TARGETS (NOT MEASURED)** until implemented and benchmarked in QEMU. See [`health-monitoring.md`](file:///D:/DOWN/PROJECT/docs/architecture/health-monitoring.md), [`service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md) Section 6, and [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md) for bounded allocations across core daemons.

## 1. Measured Current Baseline (Milestones 3.1 – 3.3.3B)

| Metric | Observed Baseline | Source / Condition |
| :--- | :--- | :--- |
| **QEMU Total Usable RAM (`MemTotal`)** | `114,684 kB` (`112.0 MiB`) | `/proc/meminfo` in QEMU ARM64 `virt` (`1` CPU `cortex-a53`) |
| **`Available RAM After Boot (MemAvailable)`** | `97,824 kB` (`95.5 MiB`) | `/proc/meminfo` after boot in QEMU with BusyBox init + `S15down-svcmgr` + `down-logd` + `S20down-healthd` active (`98,208 kB` prior to `down-healthd`) |
| **Base OS Footprint in RAM (`MemTotal - MemAvailable`)** | `~16,860 kB` (`~16.5 MiB`) | Includes kernel image/slabs/buffers, BusyBox userspace, `down-svcmgr`, `down-logd`, and `down-healthd` |
| **Uncompressed Target RootFS Size** | `6.0 MiB` (`4.9 MiB` in M3.2) | `du -sh /home/down/DOWN-BUILDS/qemu-aarch64/target` (includes all 4 native Rust binaries + shared glibc libraries) |
| **Shared Runtime Libraries (`libc.so.6` + `libgcc_s.so.1`)** | `1.6 MiB` + `123 KiB` | Target `/lib/` (glibc `2.44` + GCC `15.3.0`) |
| **`down-info` Stripped ARM64 Binary** | `320,136` bytes (`313 KiB`) | `aarch64-linux-size`: `text=305305, data=10328, bss=200`; `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"` |
| **`libdown_runtime.rlib` (Workspace ARM64 Release)** | `528,524` bytes (`516 KiB`) | Static Rust library crate (`0` external crates); unused symbols eliminated via LTO in final binaries |
| **`down-logd` Stripped ARM64 Binary (Milestone 3.3.3B)** | `307,848` bytes (`300.6 KiB`) | `aarch64-linux-size`: `text=293395, data=9952, bss=232, dec=303579`; `NEEDED`: `libgcc_s.so.1`, `libc.so.6` (`299,656 B` prior to `.1` rotation) |
| **`down-logd` Supervised QEMU Memory (`smaps_rollup` / `status`)** | `541 kB` `Pss` (`1,736 kB` `VmRSS`, `108 kB` `Private_Dirty`) | Measured live in QEMU (`Linux 6.18.7`, `Threads: 1`, `VmSize: 2,992 kB`, `VmStk: 132 kB`) running under `down-svcmgr` (`549–558 kB Pss` in M3.3.2B; `588 kB Pss` standalone in M3.3.1B) |
| **`down-svcmgr` Stripped ARM64 Binary (Milestone 3.3.2B)** | `504,472` bytes (`492.6 KiB`) | `aarch64-linux-size`: `text=483057, data=17808, bss=256`; `NEEDED`: `libgcc_s.so.1`, `libc.so.6` |
| **`down-svcmgr` Idle QEMU Memory & CPU (`smaps_rollup` / `/proc/<pid>/stat`)** | `753–800 kB` `Pss` (`1,980–2,000 kB` `VmRSS`, `160 kB` `Private_Dirty`), `0` CPU ticks (`2s` idle) | Measured live in QEMU (`Linux 6.18.7`, `Threads: 1`, `VmStk: 132 kB`) |
| **`down-healthd` Stripped ARM64 Binary (Milestone 3.3.3A)** | `389,784` bytes (`380.6 KiB`) | `aarch64-linux-size`: `text=372971, data=11472, bss=256`, `dec=384699`; `NEEDED`: `libgcc_s.so.1`, `libc.so.6` |
| **`down-healthd` QEMU Memory & CPU (`smaps_rollup` / `/proc/<pid>/stat`)** | `706 kB` `Pss` (`1,932 kB` `VmRSS`, `168 kB` `Private_Dirty`), `0` idle ticks (`5s`), `< 1` tick on sample+query | Measured live in QEMU (`Linux 6.18.7`, `Threads: 1`, `VmSize: 4,168 kB`, `VmStk: 132 kB`, `10s` periodic interval) |

## 2. Proposed Resource Budgets vs. Measured Progress

All aggregate/future daemon budgets below remain **design budgets (proposed, not measured)** where marked, while measured Milestone 3.3.1B/3.3.2B deliverables list exact QEMU observations. On our `112.0 MiB` QEMU baseline, the entire core userspace control plane targets under `~6%` of total usable RAM while leaving `> 90 MiB` free for graphics, media, and applications.

| Component | Proposed Binary Size | Proposed RSS (`VmRSS` / `Pss`) | Proposed Idle CPU | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`down-init`** (future PID 1) | `<= 400 KiB` | `<= 1.0 MiB` (`Pss`) | `0.0%` (blocked in `wait`/`epoll_wait`) | **Proposed (Not Measured)** |
| **`down-svcmgr`** | `<= 500 KiB` | `<= 1.5 MiB` (`Pss`) | `< 0.1%` (event-driven via `signalfd`/`epoll`) | **Measured within target**: `504,472 B` binary (`492.6 KiB`), `800 kB Pss` (`2,000 kB VmRSS`), `0` CPU ticks in 2s QEMU idle check |
| **`down-logd`** (incl. future `128 KiB` ring) | `<= 450 KiB` | `<= 1.5 MiB` (`Pss`) | `< 0.1%` (quiet system) | **Measured within target (Milestone 3.3.3B)**: `307,848 B` binary (`300.6 KiB`), `541 kB Pss` (`1,736 kB VmRSS`) in QEMU under `down-svcmgr`; future ring buffer & long-window CPU **Not Measured** |
| **`down-healthd`** (`10s` tick) | `<= 450 KiB` | `<= 1.2 MiB` (`Pss`) | `< 0.2%` averaged over 60s | **Measured within target**: `389,784 B` binary (`380.6 KiB`), `706 kB Pss` (`1,932 kB VmRSS`), `0` CPU ticks in 5s idle and `< 1` tick on sample+query (60s long-window CPU not yet measured) |
| **Log Storage (`tmpfs` `/var/log`)** | N/A | `<= 512 KiB` hard cap (`2 x 256 KiB`) | N/A | **Measured in live QEMU**: `163,994 B` active + `261,703 B` `.1` = `425,697 B` across `1,400`-record burst (`0640` `root:root`, zero `.log.2`, `<= 524,288 B` cap), preserved across restart & append (`164,170 B` + `261,703 B`) |
| **Total Core Services Overhead** | `<= 1.8 MiB` flash | **`<= 6.0 MiB` total RAM (`Pss` + `tmpfs` logs)** | **`< 0.5%` aggregate idle CPU** | **Proposed (Not Measured)** |

### Proposed Boot Timing Budget (Not Measured)
- **Additional Core Services Startup Overhead**: **Proposed `< 100 ms`** from `down-svcmgr` start until `down-logd` + `down-healthd` report `READY=1` in QEMU (`cortex-a53`).
- **Critical Path Rule**: Slow I/O services (`down-netd`/DHCP) must NOT sit on the critical startup path of `down-tv-ui`.

## 3. Strategies to Prevent Background CPU & RAM Bloat

1. **No Async Runtime Thread Pools**: Using single-threaded `epoll` instead of `tokio`/`async-std` or thread-per-client pools avoids unnecessary virtual stack reservations, per-thread TLS/allocator/scheduler overhead, context switches, and heavy transitive crate dependencies.
   - **Virtual vs. Resident vs. Proportional Memory**: On Linux `aarch64`, default thread stack limits (`2 MiB` Rust thread default / `8 MiB` typical glibc `ulimit -s`) represent **virtual address space reservation (`VmSize`)**, not physical RAM. Linux faults stack pages lazily on first touch, so idle worker threads typically hold only small **resident stack memory** (`Private_Dirty`, often tens of KiB) rather than `2–8 MiB` of physical RAM. Actual memory impact must always be evaluated via **Proportional Set Size (`Pss`)** and `Private_Dirty` rather than virtual stack sizes. Still, eliminating worker pools removes per-thread virtual reservations, kernel thread structs, TLS allocations, and async scheduler wakeups cleanly.
2. **Zero Polling Loops**:
   - Child exits use `signalfd(SIGCHLD)`.
   - Service readiness uses `NOTIFY_SOCKET` datagrams.
   - `down-healthd` wakes via a single `timerfd` (`10s` default) rather than busy loops or 100ms timers.
3. **Hard `tmpfs` Caps**: Because `/run` and `/tmp` are RAM-backed `tmpfs` mounts (`/etc/fstab`), `down-logd` MUST enforce strict size-based log rotation (`<= 512 KiB`) so log storms cannot consume system RAM.
4. **Shared `libc.so.6` + Size-Optimized Rust Compilation**: Keeping dynamic linking with `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`) avoids duplicating `1.6 MiB` of static libc inside every binary and maximizes shared read-only page mappings in RAM.
5. **Cgroup v2 Containment & Staged Controllers (Specified M3.3.3C — Deferred Implementation)**:
   - Empirical Linux `6.18.7` kernel inspection (`board/qemu/aarch64-virt/linux.config`) shows `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_SCHED=y`, and `CONFIG_FAIR_GROUP_SCHED=y` (`cpu.weight` only), while **`# CONFIG_CFS_BANDWIDTH is not set`** (`cpu.max` unavailable) and **`# CONFIG_CGROUP_PIDS is not set`** (`pids.max` / `pids.current` unavailable). Currently `/sys/fs/cgroup` is unmounted (`# BR2_PACKAGE_CGROUPFS_V2_MOUNT is not set`).
   - Per [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) and [ADR-0004](file:///D:/DOWN/PROJECT/docs/decisions/0004-cgroup-v2-containment.md), rollout separates **process containment** (Stage 1: `/sys/fs/cgroup/down/{manager,services/<id>}`, `cgroup.procs`, `cgroup.kill`, `cgroup.events`, needing zero `subtree_control` controllers), **resource accounting** (Stage 2: read-only `+memory`/`+cpu` observation), and **enforcement** (Stage 3: **PROPOSED / NOT MEASURED** limits such as `memory.high` = `4 MiB` for core non-root daemons and hard `memory.max` + `memory.oom.group=1` for `down-mediad`/`down-appd` after QEMU benchmarking). Future `cpu.max` or `pids.max` caps require enabling `CONFIG_CFS_BANDWIDTH=y` and `CONFIG_CGROUP_PIDS=y` in a future kernel configuration update.
6. **Zero Unnecessary Dependencies**: Core crates restrict dependencies to Rust `std` and direct glibc `extern "C"` FFI (`down-runtime/src/ffi.rs`, zero third-party Cargo dependencies, verified offline in Milestone 3.3.1A).

## 4. Measurement Methodology (Mandatory Before Optimization Claims)

Per Section 5 of the DOWN OS Engineering Constitution, no efficiency claim may be reported without executing these measurements inside the target QEMU ARM64 VM:

1. **Flash / RootFS Binary Footprint**:
   - `ls -lh /usr/bin/down-*` and `aarch64-linux-size` (`.text`, `.data`, `.bss`).
2. **Actual Per-Process RAM (`PSS` & `RSS`)**:
   - Read `/proc/<pid>/smaps_rollup` (`Pss`, `Private_Dirty`, `Private_Clean`, `Shared_Clean`) and `/proc/<pid>/status` (`VmRSS`, `VmHWM`, `VmStk`, `Threads`) after startup and after 5 minutes of operation.
   - Use **`Pss` (Proportional Set Size)** alongside `VmRSS` so shared glibc pages are accounted accurately without double-counting.
3. **Whole-System RAM Delta**:
   - Compare `/proc/meminfo` `MemAvailable` before launching core services vs. with `down-svcmgr` + `down-logd` + `down-healthd` running at idle and under a synthetic `1,000`-message log burst.
4. **Idle CPU Overhead**:
   - Measure `/proc/<pid>/stat` fields `utime + stime` (ticks) and `/proc/stat` total ticks over a `60s` completely idle window in QEMU.
5. **Startup Latency**:
   - Log `/proc/uptime` monotonic timestamps at `down-svcmgr` entry and when each daemon registers `READY=1`.
