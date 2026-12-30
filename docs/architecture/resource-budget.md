# DOWN Resource Budget & Measurement Strategy

- **Milestone**: 3.3.0 / 3.3.1A / 3.3.1B / 3.3.2A — Core Services Resource Baseline & Measurement Strategy
- **Important**: Baseline figures below are directly measured on target ARM64/QEMU artifacts (including Milestone 3.3.1B `down-logd`); unimplemented components (`down-init`, `down-svcmgr`, `down-healthd`) and aggregate system idle deltas remain **PROPOSED TARGETS (NOT MEASURED)** until implemented and benchmarked together in QEMU. See [`service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md) Section 6 and [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md) for `down-svcmgr`'s bounded `MAX_UNITS = 64` fixed-slot array, fixed `2 x 512 B` per-unit `stdout`/`stderr` line buffers (`<= 4 KiB` epoll read quantum + drop counters under `log.sock` saturation), single multiplexed `TimerFd` (including bounded nonblocking `exec_pipe` deadlines), and stack IPC buffers.

## 1. Measured Current Baseline (Milestones 3.1 – 3.3.1B)

| Metric | Observed Baseline | Source / Condition |
| :--- | :--- | :--- |
| **QEMU Total Usable RAM (`MemTotal`)** | `114,684 kB` (`112.0 MiB`) | `/proc/meminfo` in QEMU ARM64 `virt` (`1` CPU `cortex-a53`) |
| **Available RAM After Boot (`MemAvailable`)** | `98,424–98,440 kB` (`96.1 MiB`) | `/proc/meminfo` at `1.02s–1.05s` uptime (Linux `6.18.7` + BusyBox init + `syslogd`/`klogd`/`udhcpc`/`crond`/`getty`) |
| **Base OS Footprint in RAM (`MemTotal - MemAvailable`)** | `~16,244–16,260 kB` (`~15.9 MiB`) | Includes kernel image/slabs/buffers + BusyBox userspace |
| **Uncompressed Target RootFS Size** | `4.9 MiB` | `du -sh /home/down/DOWN-BUILDS/qemu-aarch64/target` (Milestone 3.2) |
| **Shared Runtime Libraries (`libc.so.6` + `libgcc_s.so.1`)** | `1.6 MiB` + `123 KiB` | Target `/lib/` (glibc `2.44` + GCC `15.3.0`) |
| **`down-info` Stripped ARM64 Binary** | `320,136` bytes (`313 KiB`) | Compiled with `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"` (unchanged at `320,136` bytes when linking `down-runtime` in Milestone 3.3.1A/B) |
| **`libdown_runtime.rlib` (Workspace ARM64 Release)** | `528,524` bytes (`516 KiB`) | Static Rust library crate (`0` external crates); unused symbols eliminated via LTO in final binaries |
| **`down-logd` Stripped ARM64 Binary (Milestone 3.3.1B)** | `299,656` bytes (`293 KiB`) | `aarch64-linux-size`: `text=284077, data=9896, bss=232`; `NEEDED`: `libgcc_s.so.1`, `libc.so.6` |
| **`down-logd` Idle QEMU Memory (`smaps_rollup` / `status`)** | `588 KiB` `Pss` (`1,604 KiB` `VmRSS`, `104 KiB` `Private_Dirty`) | Measured live in QEMU (`Linux 6.18.7`, `Threads: 1`, `VmSize: 4,056 kB`, `VmStk: 132 kB`); note `down-logd` CPU usage and ring/rotation footprint are not measured yet |

## 2. Proposed Resource Budgets (Not Measured)

All aggregate/future daemon budgets below are **design budgets (proposed, not measured)** to guide Milestone 3.3.1+ implementation (except `down-logd`'s idle single-process binary size and `Pss`/`VmRSS` baseline measured in Section 1; idle CPU and under-load burst overhead remain **Not Measured**). On our `112.0 MiB` QEMU baseline, the entire core userspace control plane must consume under `~6%` of total usable RAM while leaving `> 90 MiB` free for graphics, media, and applications.

| Component | Proposed Binary Size | Proposed RSS (`VmRSS` / `Pss`) | Proposed Idle CPU | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`down-init`** (future PID 1) | `<= 400 KiB` | `<= 1.0 MiB` (`Pss`) | `0.0%` (blocked in `wait`/`epoll_wait`) | **Proposed (Not Measured)** |
| **`down-svcmgr`** | `<= 500 KiB` | `<= 1.5 MiB` (`Pss`) | `< 0.1%` (event-driven via `signalfd`/`epoll`) | **Proposed (Not Measured)** |
| **`down-logd`** (incl. future `128 KiB` ring) | `<= 450 KiB` | `<= 1.5 MiB` (`Pss`) | `< 0.1%` (quiet system) | Binary `299,656 B` & idle `588 KiB Pss` measured; future ring/CPU **Not Measured** |
| **`down-healthd`** (`10s` tick) | `<= 450 KiB` | `<= 1.2 MiB` (`Pss`) | `< 0.2%` averaged over 60s | **Proposed (Not Measured)** |
| **Log Storage (`tmpfs` `/run/log`)** | N/A | `<= 512 KiB` hard cap (`2 x 256 KiB`) | N/A | **Proposed (Not Measured)** |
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
5. **Cgroup v2 Memory Ceilings (Future Enforcement — Not Yet Active)**:
   - While kernel `6.18.7` compiles in `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y`, kernel build flags alone do **not** provide usable cgroup v2 memory limits (currently `/sys/fs/cgroup` is not mounted in `/etc/fstab` or `/etc/inittab`).
   - Enforcing per-service limits is a **future implementation task** requiring all of the following prerequisites:
     1. Kernel cgroup v2 and memory controller support (`CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`).
     2. Mounting the unified cgroup v2 filesystem (`mount -t cgroup2 none /sys/fs/cgroup`).
     3. Confirming `+memory` availability in `/sys/fs/cgroup/cgroup.controllers` and activating `+memory` in `cgroup.subtree_control` along the parent hierarchy.
     4. Granting `down-svcmgr` appropriate privileges (`root` or delegated subtree ownership) to create service cgroups, assign PIDs via `cgroup.procs`, and configure limits.
     5. Runtime verification in QEMU that `memory.current`, `memory.high`, and `memory.max` are readable and actively enforce throttling/OOM containment.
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
