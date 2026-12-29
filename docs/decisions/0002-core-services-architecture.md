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
- *Single monolithic daemon containing init, logging, supervision, and health*: A panic or memory corruption in log parsing or a future TV subsystem would crash PID 1 / supervision and trigger a kernel panic or full UI outage; prevents future per-service cgroup v2 `memory.max` containment (note: `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y` are compile-time prerequisites only — cgroup v2 mounting, `+memory` activation in `cgroup.subtree_control`, supervisor permissions, and runtime verification remain future implementation tasks).
- *Micro-processes for every tiny helper or `.so` Rust plugins*: Rust has no stable ABI across `.so` boundaries, and spawning excessive tiny processes increases page-table and dynamic-linker overhead on `112 MiB` RAM.

### 2. Synchronous Single-Threaded `epoll` Event Loops (No Async Runtime)
- Core daemons (`down-logd`, `down-svcmgr`, `down-healthd`) will use synchronous, single-threaded Linux `epoll_create1` / `epoll_wait` event loops paired with `signalfd`, `timerfd`, and `O_NONBLOCK` sockets (all verified `=y` in kernel `6.18.7`).

**Alternatives Rejected**:
- *`tokio` / `async-std` multi-threaded async runtimes*: Core daemons handle ~5–20 local services, not high-concurrency network servers. An async runtime adds dozens of transitive crates, larger binaries, and slower offline Buildroot vendoring without measurable benefit. Note that while Linux default thread stacks (`2–8 MiB`) represent **virtual stack reservation (`VmSize`)** rather than immediate physical RAM (`Private_Dirty` / `Pss`, typically tens of KiB when idle), single-threaded `epoll` cleanly avoids per-thread virtual reservations, TLS/allocator/scheduler overhead, and extra context switches.
- *Thread-per-client blocking I/O or sleep-polling loops*: Per-thread virtual reservations, TLS/stack dirtying, and polling loops add unnecessary overhead compared to one `epoll` loop.

### 3. `AF_UNIX` IPC (`SOCK_SEQPACKET` + `SOCK_DGRAM`) with Kernel Peer Authentication and Future `SCM_RIGHTS`
- Control/status RPC (`/run/down/svcmgr.sock`, `/run/down/healthd.sock`) uses connected `AF_UNIX` `SOCK_SEQPACKET` with compact fixed headers (`4 KiB` max message size) and `getsockopt(SO_PEERCRED)` connection-time authentication.
- Log ingestion (`/run/down/log.sock`) and readiness notifications (`/run/down/notify.sock`) use non-blocking `AF_UNIX` `SOCK_DGRAM` where the receiver enables `SO_PASSCRED` and inspects per-datagram `SCM_CREDENTIALS` ancillary messages via `recvmsg()`, never trusting PID/UID/GID strings in ordinary payload bytes.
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
- Existing BusyBox `/sbin/init`, `/etc/inittab`, and `/etc/init.d/*` remain completely preserved throughout Milestone 3.3.0 and initial daemon rollout.
- Core daemons will first be validated running under BusyBox `init` (`Stage 1`), then tested as PID 1 in QEMU using a separate boot configuration or kernel command-line override (`init=/usr/bin/down-init`) without replacing `/sbin/init` (`Stage 2`), including explicit verification of early mount failure handling, child crash + orphan zombie reaping, `down-svcmgr` restart/rescue fallback, shutdown unmount recovery, and an explicit recovery reboot back to BusyBox `/sbin/init`.
- Default `/sbin/init` replacement (`Stage 3`) is strictly gated on passing all acceptance and BusyBox-recovery checks, retaining `init=/bin/busybox init` and the `BR2_INIT_BUSYBOX=y` defconfig as documented rollback paths.

**Alternatives Rejected**:
- *Replacing BusyBox `/sbin/init` immediately*: High risk of unbootable rootfs images before `down-runtime`, `down-logd`, and `down-svcmgr` are verified under QEMU.

## Trade-offs & Uncertainties

- **Linux syscall bindings (Resolved in Milestone 3.3.1A)**: Rust `std` does not expose `epoll`, `signalfd`, `timerfd`, `SO_PEERCRED`, or `SO_PASSCRED`/`SCM_CREDENTIALS` directly. Because the offline Buildroot environment has no cached Cargo registry (`~/.cargo/registry/cache` is absent) and requires reproducible `--offline --locked` builds, Milestone 3.3.1A implemented **direct `extern "C"` glibc `2.44` FFI** inside `system/down-runtime/src/ffi.rs` with zero external crate dependencies and compile-time `size_of`/`align_of`/`offset_of` checks verified via C `_Static_assert` against Buildroot's ARM64 sysroot (`EpollEvent` uses `#[repr(C)]` 16-byte layout on `aarch64` vs. `#[repr(C, packed)]` 12-byte layout on `x86_64`). Future Rust workspace binaries link `down-runtime` through the repository root `Cargo.toml` workspace and Buildroot's shared `DOWN_RUST_WORKSPACE_SITE` rsync filter (`buildroot/down-external/external.mk`).
- **Cgroup v2 activation & verification**: Kernel `6.18.7` compiles `CONFIG_CGROUPS=y` and `CONFIG_MEMCG=y`, but `/sys/fs/cgroup` is not yet mounted and `+memory` controller activation, supervisor permissions, and `memory.current`/`memory.high`/`memory.max` enforcement remain unverified until implemented in a future milestone.
- **Exact RAM & Boot Deltas**: The `<= 6.0 MiB` total core-services `Pss` budget and `< 100 ms` startup overhead in [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md) are **proposed targets (not measured)** and must be measured in QEMU via `/proc/<pid>/smaps_rollup` and `/proc/uptime` once core daemons (`down-logd`, `down-svcmgr`, `down-healthd`) are implemented.
- **Audio Kernel Drivers**: Kernel `.config` inspection showed `CONFIG_DRM=y`, `CONFIG_INPUT_EVDEV=y`, and `CONFIG_MEMCG=y` are already enabled, while `CONFIG_SND` is not yet enabled; future `down-audiod` work will require explicit kernel audio configuration review.
