# DOWN Resource Budget & Measurement Strategy

- **Milestone**: 3.3.0 / 3.3.1A / 3.3.1B / 3.3.2B / 3.3.3A / 3.3.3B / 3.3.3C / 3.3.3D — Core Services Resource Baseline & Measurement Strategy
- **Important**: Baseline figures below include directly measured target ARM64/QEMU data for `down-info`, `down-logd`, `down-svcmgr`, and `down-healthd`. Stage 1 cgroup v2 process containment (specified in [`cgroup-v2-containment.md`](cgroup-v2-containment.md)) is implemented in `down-svcmgr` (Milestone 3.3.3D); unimplemented components (`down-init`, `down-logd` in-memory ring buffer, and Stage 2/3 cgroup v2 memory/CPU limits) and unmeasured future totals remain **PROPOSED TARGETS (NOT MEASURED)** until implemented and benchmarked in QEMU. See [`health-monitoring.md`](health-monitoring.md), [`service-manager.md`](service-manager.md) Section 6, and [`service-supervision.md`](service-supervision.md) for bounded allocations across core daemons.

## 1. Measured Current Baseline (Milestones 3.1 – 3.3.3D + Audit Remediation)

| Metric | Observed Baseline | Source / Condition |
| :--- | :--- | :--- |
| **QEMU Total Usable RAM (`MemTotal`)** | `243,260 kB` (`237.6 MiB` at `-m 256M`; `114,684 kB` / `112.0 MiB` at M3.3.3D default) | `/proc/meminfo` in QEMU ARM64 `virt` (`1` CPU `cortex-a53`) |
| **`Available RAM After Boot (MemAvailable)`** | `225,788 kB` initial sample at `-m 256M` (`99,804 kB` in M3.3.3D baseline) | `/proc/meminfo` & `down-healthd ctl metrics` in QEMU with BusyBox init + `S15down-svcmgr` + `down-logd` + `S20down-healthd` active |
| **Base OS Footprint in RAM (`MemTotal - MemAvailable`)** | `~17,472 kB` (`~17.1 MiB`) at first health sample (`~14,880 kB` / `~14.5 MiB` in M3.3.3D baseline) | Includes kernel image/slabs/buffers, BusyBox userspace, `down-svcmgr`, `down-logd`, and `down-healthd` |
| **Uncompressed Target RootFS Size** | `6.2 MiB` (`4.9 MiB` in M3.2) | `du -sh` of Buildroot `target/` (includes all 4 native Rust binaries + shared glibc libraries) |
| **Shared Runtime Libraries (`libc.so.6` + `libgcc_s.so.1`)** | `1.6 MiB` (`1,626,128 B`) + `122.4 KiB` (`125,344 B`) | Target `/lib/` (glibc `2.44` + GCC `15.3.0`) |
| **`down-info` Stripped ARM64 Binary** | `320,136` bytes (`312.6 KiB`) | `aarch64-linux-size`: `text=305297, data=10328, bss=200`; `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"` |
| **`libdown_runtime.rlib` (Workspace ARM64 Release)** | `579,548` bytes (`566 KiB`) | Static Rust library crate (`0` external crates); unused symbols eliminated via LTO in final binaries |
| **`down-logd` Stripped ARM64 Binary** | `311,944` bytes (`304.6 KiB`) | `aarch64-linux-size`: `text=296533, data=9960, bss=232, dec=306725`; `NEEDED`: `libgcc_s.so.1`, `libc.so.6` |
| **`down-logd` Supervised QEMU Memory (`smaps_rollup` / `status`)** | `571 kB` `Pss` (`1,764 kB` `VmRSS`, `104 kB` `Private_Dirty`) | Measured live in QEMU (`Linux 6.18.7`, `-m 256M`, `Threads: 1`, `VmSize: 3,236 kB`, `VmStk: 132 kB`) running under `down-svcmgr` |
| **`down-svcmgr` Stripped ARM64 Binary (Stage 1 Cgroup v2)** | `610,968` bytes (`596.6 KiB`) | `aarch64-linux-size`: `text=583936, data=21496, bss=256, dec=605688`; `NEEDED`: `libgcc_s.so.1`, `libc.so.6` |
| **`down-svcmgr` QEMU Memory (`smaps_rollup` / `status`)** | `893 kB` `Pss` (`2,148 kB` `VmRSS`, `164 kB` `Private_Dirty`) | Measured live in QEMU (`Linux 6.18.7`, `-m 256M`, `Threads: 1`, `VmSize: 4,908 kB`, `VmStk: 132 kB`, in `/down/manager`) |
| **`down-healthd` Stripped ARM64 Binary** | `397,976` bytes (`388.6 KiB`) | `aarch64-linux-size`: `text=380674, data=11656, bss=256`, `dec=392586`; `NEEDED`: `libgcc_s.so.1`, `libc.so.6` |
| **`down-healthd` QEMU Memory (`smaps_rollup` / `status`)** | `655 kB` `Pss` (`1,756 kB` `VmRSS`, `168 kB` `Private_Dirty`) | Measured live in QEMU (`Linux 6.18.7`, `-m 256M`, `Threads: 1`, `VmSize: 3,180 kB`, `VmStk: 132 kB`) |

## 2. Proposed Resource Budgets vs. Measured Progress

All aggregate/future daemon budgets below remain **design budgets (proposed, not measured)** where marked, while measured Milestone 3.3.1B/3.3.2B deliverables list exact QEMU observations. On our `112.0 MiB` QEMU baseline, the entire core userspace control plane targets under `~6%` of total usable RAM while leaving `> 90 MiB` free for graphics, media, and applications.

| Component | Proposed Binary Size | Proposed RSS (`VmRSS` / `Pss`) | Proposed Idle CPU | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`down-init`** (future PID 1) | `<= 400 KiB` | `<= 1.0 MiB` (`Pss`) | `0.0%` (blocked in `wait`/`epoll_wait`) | **Proposed (Not Measured)** |
| **`down-svcmgr`** | `<= 650 KiB` (expanded for M3.3.3D cgroup + capability enforcement + post-audit hardening; originally `500 KiB` Phase 1) | `<= 1.5 MiB` (`Pss`) | `< 0.1%` (event-driven via `signalfd`/`epoll`) | **Measured**: `610,968 B` binary (`596.6 KiB`), `893 kB Pss` (`2,148 kB VmRSS`) in live QEMU under Stage 1 cgroup v2 containment |
| **`down-logd`** (incl. future `128 KiB` ring) | `<= 450 KiB` | `<= 1.5 MiB` (`Pss`) | `< 0.1%` (quiet system) | **Measured within target**: `311,944 B` binary (`304.6 KiB`), `571 kB Pss` (`1,764 kB VmRSS`) in QEMU under `down-svcmgr`; future ring buffer & long-window CPU **Not Measured** |
| **`down-healthd`** (`10s` tick) | `<= 450 KiB` | `<= 1.2 MiB` (`Pss`) | `< 0.2%` averaged over 60s | **Measured within target**: `397,976 B` binary (`388.6 KiB`), `655 kB Pss` (`1,756 kB VmRSS`), `0` idle ticks measured earlier in 5s M3.3.3A idle check (60s long-window CPU not yet measured) |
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
5. **Cgroup v2 Containment (Stage 1 Implemented M3.3.3D) & Staged Controllers (Deferred Stage 2/3)**:
   - Empirical Linux `6.18.7` kernel inspection (`board/qemu/aarch64-virt/linux.config`) shows `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_SCHED=y`, and `CONFIG_FAIR_GROUP_SCHED=y` (`cpu.weight` only), while **`# CONFIG_CFS_BANDWIDTH is not set`** (`cpu.max` unavailable) and **`# CONFIG_CGROUP_PIDS is not set`** (`pids.max` / `pids.current` unavailable). Stage 1 cgroup v2 process containment (`/sys/fs/cgroup/down/{manager,services/<id>}`, `cgroup.procs`, `cgroup.kill`, `cgroup.events` `EPOLLPRI`, zero `subtree_control` controllers) is now mounted via `/etc/fstab` (`post-build.sh`) and implemented in `down-svcmgr` (Milestone 3.3.3D).
   - Per [`cgroup-v2-containment.md`](cgroup-v2-containment.md) and [ADR-0004](../decisions/0004-cgroup-v2-containment.md), remaining rollout phases separate **resource accounting** (Stage 2: read-only `+memory`/`+cpu` observation) and **enforcement** (Stage 3: **PROPOSED / NOT MEASURED** limits such as `memory.high` = `4 MiB` for core non-root daemons and hard `memory.max` + `memory.oom.group=1` for `down-mediad`/`down-appd` after QEMU benchmarking). Future `cpu.max` or `pids.max` caps require enabling `CONFIG_CFS_BANDWIDTH=y` and `CONFIG_CGROUP_PIDS=y` in a future kernel configuration update.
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
