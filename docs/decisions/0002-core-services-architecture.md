# ADR-0002: DOWN Core Services Architecture

- **Status**: Accepted
- **Date**: 2026-12-29
- **Milestone**: 3.3.0 — DOWN Core Services Architecture Design

## Context

DOWN OS currently boots Linux `6.18.7` (`aarch64`) using Buildroot `2026.11` and BusyBox `/sbin/init`, with `down-info` (`313 KiB` dynamically linked Rust `1.101.0` ELF) as the first native userspace utility and `112.0 MiB` usable RAM in the QEMU baseline (`~15.9 MiB` used after boot).

BusyBox `init` + `/etc/init.d/rcS` runs startup scripts serially and does not supervise crashed background daemons, enforce dependency ordering on restarts, collect structured per-service logs with peer authentication, or prepare for isolated TV subsystems (`down-inputd`, `down-displayd`, `down-audiod`, `down-mediad`, `down-netd`, `down-devd`, `down-settingsd`, `down-appd`, `down-tv-ui`).

Milestone 3.3.0 defines the architecture for `down-runtime`, `down-logd`, `down-svcmgr`, `down-healthd`, and the future `down-init` migration path before writing daemon code.

## Decisions

### 1. Multi-Process Fault Isolation with Shared `down-runtime` Library
- Run each core service (`down-logd`, `down-svcmgr`, `down-healthd`, future `down-init`) and each future TV subsystem as an **independent OS process**, dynamically linked against shared `libc.so.6` and `libgcc_s.so.1`.
- Share lifecycle, config parsing, error handling, `/proc`/`/sys` readers, `epoll` loop helpers, and IPC framing through a single internal Rust library crate (`down-runtime`), statically linked (`rlib`) into each binary.

**Alternatives Rejected**:
- *Single monolithic daemon containing init, logging, supervision, and health*: A panic or memory corruption in log parsing or a future TV subsystem would crash PID 1 / supervision and trigger a kernel panic or full UI outage; prevents per-service cgroup v2 `memory.max` limits (`CONFIG_MEMCG=y`).
- *Micro-processes for every tiny helper or `.so` Rust plugins*: Rust has no stable ABI across `.so` boundaries, and spawning excessive tiny processes increases page-table and dynamic-linker overhead on `112 MiB` RAM.

### 2. Synchronous Single-Threaded `epoll` Event Loops (No Async Runtime)
- Core daemons (`down-logd`, `down-svcmgr`, `down-healthd`) will use synchronous, single-threaded Linux `epoll_create1` / `epoll_wait` event loops paired with `signalfd`, `timerfd`, and `O_NONBLOCK` sockets (all verified `=y` in kernel `6.18.7`).

**Alternatives Rejected**:
- *`tokio` / `async-std` multi-threaded async runtimes*: Core daemons handle ~5–20 local services, not high-concurrency network servers. An async runtime adds dozens of transitive crates, larger binaries, slower offline Buildroot vendoring, and worker thread stacks (`2–8 MiB` per thread) with no measurable benefit.
- *Thread-per-client blocking I/O or sleep-polling loops*: Thread stacks waste RAM, and polling loops wake the CPU unnecessarily while idle.

### 3. `AF_UNIX` IPC (`SOCK_SEQPACKET` + `SOCK_DGRAM`) with `SO_PEERCRED` and Future `SCM_RIGHTS`
- Control/status RPC (`/run/down/svcmgr.sock`, `/run/down/healthd.sock`) uses `AF_UNIX` `SOCK_SEQPACKET` with compact fixed headers (`4 KiB` max message size) and kernel `SO_PEERCRED` authentication.
- Log ingestion (`/run/down/log.sock`) and readiness notifications (`/run/down/notify.sock`) use non-blocking `AF_UNIX` `SOCK_DGRAM`.
- Future bulk media/graphics frames (`down-mediad`, `down-displayd`, `down-audiod`, `down-tv-ui`) will pass `memfd` / DMA-BUF file descriptors via `SCM_RIGHTS` over `AF_UNIX` rather than copying frames through sockets.

**Alternatives Rejected**:
- *D-Bus*: Requires a separate message broker, XML schemas, and heavy dependencies for simple single-device IPC.
- *Loopback HTTP / gRPC*: Unnecessary TCP/HTTP framing, protobuf codegen, and allocation overhead.
- *Anonymous pipes alone*: Cannot reconnect across daemon restarts or serve independent CLI/UI clients (`downctl`, `down-healthd`).
- *Raw shared memory for control RPC*: Lacks built-in framing, notification, and `SO_PEERCRED` security.

### 4. Declarative Static DAG Supervisor Over Simple `KEY=VALUE` Manifests
- `down-svcmgr` loads static `KEY=VALUE` unit manifests from `/etc/down/services/*.service`, validates dependencies (`after`, `requires`, `wants`) as an acyclic graph, launches independent tiers concurrently, monitors exits via `signalfd(SIGCHLD)` + `waitpid`, applies exponential backoff with burst quarantine, and runs reverse-order graceful shutdown.

**Alternatives Rejected**:
- *Complex general-purpose init/systemd feature set*: Dynamic generators, D-Bus activation, and socket-unit scripting add complexity unnecessary for deterministic embedded/TV boots.
- *Keeping shell scripts (`rcS` + `start-stop-daemon`) permanently*: Serial execution slows boot, lacks automatic crash recovery with burst limits, and loses panic output when stderr is uncaptured.

### 5. Four-Stage Non-Disruptive Migration from BusyBox `init` to `down-init`
- BusyBox `/sbin/init` remains PID 1 throughout Milestone 3.3.0 and early service implementation.
- Core daemons will first be validated running under BusyBox `init` (`Stage 1`), then tested as PID 1 via QEMU kernel cmdline override `init=/usr/bin/down-init` (`Stage 2`) before any default `BR2_INIT` switch (`Stage 3`).

**Alternatives Rejected**:
- *Replacing BusyBox `/sbin/init` immediately*: High risk of unbootable rootfs images before `down-runtime`, `down-logd`, and `down-svcmgr` are verified under QEMU.

## Trade-offs & Uncertainties

- **Linux syscall bindings**: Rust `std` does not expose `epoll`, `signalfd`, `timerfd`, or `SO_PEERCRED` directly. Milestone 3.3.1 must choose between direct `extern "C"` bindings against glibc `2.44` (zero Cargo dependencies, slightly higher maintenance care for `aarch64` C struct layouts) vs. adding the single dependency-free `libc` crate (requiring offline vendoring or `--offline` cache).
- **Exact RAM & Boot Deltas**: The `<= 6.0 MiB` total core-services `Pss` budget and `< 100 ms` startup overhead in [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md) are **proposed targets (not measured)** and must be measured in QEMU via `/proc/<pid>/smaps_rollup` and `/proc/uptime` once implemented.
- **Audio Kernel Drivers**: Kernel `.config` inspection showed `CONFIG_DRM=y`, `CONFIG_INPUT_EVDEV=y`, and `CONFIG_MEMCG=y` are already enabled, while `CONFIG_SND` is not yet enabled; future `down-audiod` work will require explicit kernel audio configuration review.
