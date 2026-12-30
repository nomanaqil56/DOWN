# DOWN OS Roadmap

## Completed

### Foundation (Milestones 1–2)
- Buildroot `2026.11` + Linux `6.18.7` ARM64 (`qemu_aarch64_virt_defconfig`) environment bootstrapped in WSL (`/home/down/DOWN-BUILDS/qemu-aarch64`).
- First bootable ARM64 QEMU `virt` system (`down-os`, busybox + glibc 2.44).
- Rust `1.101.0` (`aarch64-unknown-linux-gnu`) toolchain and initial project skeleton established.

### Milestone 3.1: Rust Userspace Integration (Completed 2026-12-29)
- Implemented native Rust `down-info` utility using real Linux `/proc`, `/sys`, device-tree, and `/etc/os-release` interfaces.
- Configured Cargo ARM64 cross-compilation against Buildroot's GCC `15.3.0` linker and glibc sysroot.
- Integrated `down-info` into `/usr/bin/down-info` via Buildroot rootfs overlay (`down-system/overlay`) and reproducible build script (`down-system/scripts/build-down.sh`).
- Verified inside live QEMU ARM64 `virt` (`start-qemu.sh`).

### Milestone 3.2: `BR2_EXTERNAL` Integration and OS Release Identity (Completed 2026-12-29)
- Created version-controlled `BR2_EXTERNAL` tree (`buildroot/down-external/`, name `DOWN`) keeping upstream `buildroot/source/` unmodified.
- Replaced the precompiled overlay binary dependency with native Buildroot package `down-system` (`package/down-system/`) compiling `down-system/src/main.rs` from source.
- Established DOWN OS `/usr/lib/os-release` (symlinked at `/etc/os-release`) metadata (`NAME="DOWN OS"`, `ID=down`, `VERSION="0.1.0"`, `ID_LIKE=buildroot`) and updated `down-info` to read `OS Identity` and `OS Release` dynamically from `/etc/os-release`.
- Added reproducible `down_qemu_aarch64_defconfig`, packaging ADR ([ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md)), updated `build-down.sh`, and automated verification script [`tests/verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh).

### Milestone 3.3.0: DOWN Core Services Architecture Design (Completed 2026-12-29)
- Designed the modular userspace architecture for `down-runtime`, `down-logd`, `down-svcmgr`, `down-healthd`, and the staged migration path to `down-init` (preserving BusyBox `init` intact with explicit recovery verification and rollback).
- Documented system topology, lifecycle state machine, `AF_UNIX` (`SOCK_SEQPACKET` + `SO_PEERCRED`, `SOCK_DGRAM` + `SO_PASSCRED`/`SCM_CREDENTIALS`, and future `SCM_RIGHTS`) IPC design, cgroup v2 prerequisites, proposed (`NOT MEASURED`) resource budgets, measurement methodology, and [ADR-0002](file:///D:/DOWN/PROJECT/docs/decisions/0002-core-services-architecture.md) under `docs/architecture/` and `docs/decisions/`.

### Milestone 3.3.1A: Shared Rust Runtime Foundation (`down-runtime`) (Completed 2026-12-29)
- Implemented zero-dependency internal crate [`system/down-runtime/`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) with `error`, `config` (`KEY=VALUE`), `event` (`epoll`, `timerfd`, `signalfd`), `ipc` (`AF_UNIX` `SOCK_SEQPACKET`/`SO_PEERCRED` and `SOCK_DGRAM`/`SO_PASSCRED`/`SCM_CREDENTIALS`), `notify` (`READY=1`/`STOPPING=1`/`WATCHDOG=1`), and `sysinfo` (`/proc`, `/sys`, `/etc/os-release`) backed by verified direct glibc `2.44` FFI.
- Established root Cargo workspace (`Cargo.toml`, `Cargo.lock`, `.cargo/config.toml`), refactored `down-info` (`down-system/`) to use `down_runtime::sysinfo`, and integrated workspace builds cleanly into Buildroot `BR2_EXTERNAL` (`buildroot/down-external/external.mk`).
- Verified offline release cross-compilation (`libdown_runtime.rlib` `528,524` bytes; stripped `/usr/bin/down-info` `320,136` bytes), `26/26` host unit tests, `5/5` Milestone 3.2 regression checks, and `24/24` `down-runtime` tests + live `down-info` inside QEMU ARM64 Linux `6.18.7`.

### Milestone 3.3.1B: Centralized Logging Daemon (`down-logd`) (Completed 2026-12-29)
- Implemented zero-dependency centralized logging daemon [`system/down-logd/`](file:///D:/DOWN/PROJECT/system/down-logd/README.md) on `down-runtime` (`epoll` + `signalfd` + `AF_UNIX` `SOCK_DGRAM` `SO_PASSCRED`/`SCM_CREDENTIALS`), configurable via bounded `KEY=VALUE` `/etc/down/logd.conf` (`--config`), writing append-only `O_NOFOLLOW` logs to `/var/log/down.log` (`0640`, `512 KiB` default cap), and emitting `READY=1`/`STOPPING=1` lifecycle notifications.
- Packaged `down-logd` in Buildroot `BR2_EXTERNAL` (`package/down-logd/`, `BR2_PACKAGE_DOWN_LOGD=y` in `down_qemu_aarch64_defconfig`, installed to `/usr/bin/down-logd`), sharing `DOWN_BUILD_RUST_PACKAGE` in `external.mk` and `build-down.sh` rootfs verification.
- Verified `38/38` host tests, Buildroot stripped ARM64 binary (`299,656` bytes), `38/38` ARM64 tests inside QEMU Linux `6.18.7` (`24` `down-runtime` + `2` `down-info` + `7` `down-logd` lib + `1` `down-logd` bin + `4` `logd_integration`), and live `/usr/bin/down-logd` execution (`Threads: 1`, `Pss: 588 KiB`, `VmRSS: 1,604 KiB`, clean `SIGTERM` exit, and non-destructive `/run/down/log.sock` preservation).

### Milestone 3.3.2A: Service Manager Architecture & Engineering Specification (Completed 2026-12-30)
- Designed and hardened the complete engineering blueprint for `down-svcmgr` without modifying Rust runtime code, Buildroot packaging, kernel config, or BusyBox PID 1:
  - [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md) (component boundaries, crate layout, 10-state machine separating `Running` vs. `Ready` and handling `exec_pipe` timeouts cleanly, Kahn + bitmask DAG classification distinguishing missing deps, cycle members, blocked dependents, and independent valid subgraphs, resource budgets marked `NOT MEASURED`).
  - [`docs/architecture/service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md) (`UPPER_SNAKE_CASE` `KEY=VALUE` unit format via `KeyValueConfig`, `8 KiB` cap, pre-fork UID/GID resolution, Phase 1 vs. deferred fields, and 3 reference manifests).
  - [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md) (single-threaded `fork`+`execve`, two-phase `PHASE=launching|forked|running` atomic `.meta` registration with `gate_pipe` pre-`execve` gating, strict metadata deletion gate prohibiting post-`execve()` `.meta` deletion in Phase 1 regardless of `MANAGED_SOCKET` absence and retaining uncertain metadata across `SHUTDOWN` until reboot, explicit separation of main-PID/PGID/process-tree/socket-ownership termination, fail-closed recovery rules A–I quarantining post-`execve()` exits/recoveries, explicit `RESET` + `ACK_UNVERIFIED_TREE=1` manual risk override, `pipe2(O_CLOEXEC)` with read-end-only `O_NONBLOCK` preserving child blocking `stdout`/`stderr`, bounded log forwarding/drop accounting, correlated nonblocking `exec_pipe` confirmation requiring `EOF` + live `waitpid == 0` check and `SIGCHLD`-first `exec_rd` draining to quarantine ambiguous dead-on-`EOF` terminations rather than advancing to `Running`/`Ready`, `signalfd(SIGCHLD)` + `waitpid` + `pidfd`, pre-exec backoff `TimerFd`, burst quarantine, and reverse-order shutdown).
  - [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md) (`/run/down/svcmgr.sock` `DS` v1 `SOCK_SEQPACKET` + `SO_PEERCRED` with `START`/`RESET` + `ACK_UNVERIFIED_TREE=1` manual-override preconditions, `/run/down/notify.sock` PID correlation, explicit `/run/down/` + `/run/down/state/*.meta` + Phase 1 post-`execve()` retention under `flock`, and BusyBox `S15down-svcmgr` coexistence/recovery).
  - [`docs/decisions/0003-service-manager-design.md`](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md) (ADR-0003).

### Milestone 3.3.2B: `down-svcmgr` Implementation (Completed 2026-12-30)
- Extended [`system/down-runtime/`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) with symlink-safe `KeyValueConfig::parse_file_nofollow()` and `/proc/<pid>/stat` `starttime` parsing (`parse_proc_stat_starttime`, `read_proc_starttime`).
- Implemented zero-dependency single-threaded service manager and supervisor [`system/down-svcmgr/`](file:///D:/DOWN/PROJECT/system/down-svcmgr/README.md) (`manifest`, `graph`, `state`, `process`, `timer`, `notify`, `ipc`, `manager`, `sys`, `main`) with built-in `ctl` client (`ping`, `list`, `status`, `start`, `stop`, `restart`, `reset --ack-unverified-tree`, `shutdown`, `reload`):
  - Bounded `UPPER_SNAKE_CASE` manifests (`<= 8 KiB`, `O_NOFOLLOW`, `<= 0644`, parent-side `/etc/passwd` + `/etc/group` UID/GID resolution), Kahn + `u64` DAG classification, and reverse-order teardown keeping `down-logd` strictly last.
  - Two-phase atomic `/run/down/state/<SERVICE_ID>.meta` (`launching|forked|running`) + `gate_pipe` barrier, nonblocking `exec_pipe` correlation requiring `0`-byte `EOF` + `waitpid == 0` live check + `SIGCHLD`-first draining, read-end `O_NONBLOCK` `stdout`/`stderr` capture (`<= 4 KiB` quantum, `512 B` fixed buffers, drop counters), multiplexed `TimerFd`, `SCM_CREDENTIALS` notify attribution, `SO_PEERCRED` `svcmgr.sock` (`0600`), and fail-closed Phase 1 post-`execve()` quarantine + explicit `RESET --ack-unverified-tree`.
- Integrated Buildroot external package `down-svcmgr` (`BR2_PACKAGE_DOWN_SVCMGR=y`), `/etc/down/logd.conf`, `/etc/down/services/down-logd.service`, and BusyBox `/etc/init.d/S15down-svcmgr` while preserving `/sbin/init` as PID 1.
- Verified `72/72` host unit + integration tests (`RUSTFLAGS="-D warnings"`, `0` external crates, including FD `>= 1050` close + fallback, supplementary group resolution & anti-bypass, and nonblocking async pre-gate abort tests), `5/5` Milestone 3.2 checks, `5/5` Milestone 3.3.2B rootfs & source-audit checks ([`tests/verify-milestone-3.3.2B.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.2B.sh)), and real ARM64 QEMU boot (`504,472 B` stripped ELF, `800 kB` `Pss`, `2,000 kB` `VmRSS`, `160 kB` `Private_Dirty`, `Threads: 1`, `0` CPU ticks over 2s idle window, supervised `down-logd` `557 kB` `Pss`, dynamic multi-group `nobody2`/`netdev` + `nobody`/`netdev` launch/stop/quarantine/reset, and clean `poweroff`).

---

### Milestone 3.3.3A: `down-healthd` System Health Monitoring Daemon (Completed 2026-12-30)
- Extended [`system/down-runtime/`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) with swap fields in `MemInfo` (`SwapTotal`/`SwapFree`), `ProcStatTimes` (`utime`/`stime`/`starttime`), `parse_smaps_rollup_pss_kb`/`read_proc_pss_kb`, monotonic millisecond clock & `_SC_CLK_TCK` helpers, and zero-datagram `UnixDgramSocket::probe_connect()`.
- Implemented single-threaded zero-dependency health daemon [`system/down-healthd/`](file:///D:/DOWN/PROJECT/system/down-healthd/README.md) (`config`, `telemetry`, `eval`, `svcmgr_client`, `logger`, `ipc`, `daemon`, `sys`, `main`) with built-in `down-healthd ctl <ping|summary|metrics|procs>` client, `/etc/down/healthd.conf` (`<= 8 KiB` `O_NOFOLLOW`), consecutive-sample hysteresis (`HEALTHY`/`DEGRADED`/`CRITICAL`/`UNKNOWN`), rate-limited `down-logd` alerts, asynchronous `down-svcmgr` `PING`/`LIST`/`STATUS` probes, `NOTIFY_SOCKET` (`READY=1`/`STOPPING=1`), and documented architecture specification [`docs/architecture/health-monitoring.md`](file:///D:/DOWN/PROJECT/docs/architecture/health-monitoring.md).
- Packaged `down-healthd` in Buildroot `BR2_EXTERNAL` (`BR2_PACKAGE_DOWN_HEALTHD=y`) with BusyBox `/etc/init.d/S20down-healthd` ordering after `S15down-svcmgr` while preserving `/sbin/init` as PID 1 and keeping `down-svcmgr` supervision unchanged.
- Verified `88/88` host unit/integration tests (`RUSTFLAGS="-D warnings"`, `0` external crates), `5/5` Milestone 3.2, `5/5` Milestone 3.3.2B, and `5/5` Milestone 3.3.3A checks ([`tests/verify-milestone-3.3.3A.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.3A.sh)), plus live ARM64 QEMU execution (`389,784 B` stripped ELF, `706 kB Pss`, `1,932 kB VmRSS`, `168 kB Private_Dirty`, `Threads: 1`, `0` idle CPU ticks over 5s, `< 1` tick across sample+query, `QEMU_EXIT_CODE=0`).

---

### Milestone 3.3.3B: `down-logd` Bounded Log Rotation (Completed 2026-12-30)
- Extended [`system/down-logd/`](file:///D:/DOWN/PROJECT/system/down-logd/README.md) (`config`, `storage`, `daemon`) with bounded single-backup rotation (`262,144 B` active `log_file` + single `262,144 B` `<log_file>.1` = `524,288 B` / `512 KiB` combined cap, explicit `backup_count=1` validation rejecting unsupported values, and `0600` restrictive mode validation), updating Buildroot [`logd.conf`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/down/logd.conf) without altering `down-runtime`, `down-svcmgr`, `down-healthd`, BusyBox PID 1, or the log wire protocol.
- Anchored startup inspection and rotation inside a validated parent `dir_fd` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`, owner `root`/euid, sticky check on `0o002`): refuses symlinks (`O_NOFOLLOW`/`ELOOP`) and non-regular files (FIFOs, directories, sockets) at active and `.1` paths, fails closed on pre-existing oversized files, rejects single oversized records (`> max_file_bytes`) before rotating, flushes + `sync_data()` + closes active FD before atomic `renameat` + directory `fsync` + `O_CREAT | O_EXCL | O_NOFOLLOW` active creation, and cleanly recovers interrupted `BackupOnly` rotations while preserving `.1`.
- Verified `108/108` host workspace tests (`18/18` in `down-logd` under `RUSTFLAGS="-D warnings"`, zero external crates, `clippy -p down-logd -- -D warnings`), all four milestone scripts (`3.2`, `3.3.2B`, `3.3.3A`, [`verify-milestone-3.3.3B.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.3B.sh)), clean `down-logd-dirclean` + `build-down.sh` ARM64 build (`307,848 B` stripped ELF), and live ARM64 QEMU execution (`541 kB` `Pss`, `1,736 kB` `VmRSS`, `1,400`-record multi-rotation burst `163,994 B` + `261,703 B` `0640` `root:root`, restart retention + append `164,170 B`, clean shutdown & `poweroff`).

---

### Milestone 3.3.3C: Cgroup v2 Process Containment — Architecture & Engineering Specification (Design Submitted 2026-12-30; Implementation Deferred to 3.3.3D)
- Audited actual Linux `6.18.7` kernel configuration (`board/qemu/aarch64-virt/linux.config`, `kernel/cgroup/cgroup.c`, `fs/kernfs/file.c`), Buildroot `.config` / `/etc/fstab` / `/etc/inittab`, and live QEMU runtime interfaces: confirmed compiled cgroup v2 support (`CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_SCHED=y`/`CONFIG_FAIR_GROUP_SCHED=y` weight-only, `cgroup.kill`, `cgroup.events` `EPOLLPRI`/`EPOLLERR`), while confirming `/sys/fs/cgroup` is unmounted (`# BR2_PACKAGE_CGROUPFS_V2_MOUNT is not set`), `# CONFIG_CFS_BANDWIDTH is not set` (no `cpu.max`), `# CONFIG_CGROUP_PIDS is not set` (no `pids.max`), and `# CONFIG_USER_NS is not set`.
- Authored [`docs/architecture/cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) and [ADR-0004](file:///D:/DOWN/PROJECT/docs/decisions/0004-cgroup-v2-containment.md), plus updated supervision/manager/budget specifications across [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), and [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md):
  - Root-owned no-internal-process hierarchy `/sys/fs/cgroup/down/{manager,services/<SERVICE_ID>}` isolating `down-svcmgr`, pre-`'G'` `cgroup.procs` placement + 4-part readback verification, non-root anti-escape analysis (honestly bounding `USER=root`), `cgroup.kill` + `cgroup.events` `EPOLLPRI` + empty `cgroup.procs` + atomic `rmdir` termination gates, staged controller rollout (containment before limits), `down-svcmgr/src/cgroup.rs` module architecture, 20-case A–T host/QEMU test matrix, and BusyBox PID 1 fallback coexistence.
- **Specification-only milestone**: No Rust code, Buildroot package, `/etc/fstab`, BusyBox init script, or kernel configuration was modified; existing Phase 1 quarantine safeguards remain untouched pending review and Milestone 3.3.3D implementation.

---

## Next Up

### Milestone 3.3.3D: Cgroup v2 Process Containment Implementation & QEMU Verification *(Pending M3.3.3C Approval)*
- Implement [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) (`system/down-svcmgr/src/cgroup.rs`, `EventMask::PRI` in `down-runtime`, `/sys/fs/cgroup` mount integration, Stage 1 containment-only hierarchy, 20-case A–T host fault-injection & live QEMU descendant-escape verification) before migrating non-root daemons and unlocking automated post-`execve()` restarts & `MANAGED_SOCKET` reclamation under BusyBox PID 1.

### Milestone 3.3.4: `down-init` PID 1 Coexistence & Staged Acceptance
- Implement `down-init` and validate gated `init=/usr/bin/down-init` QEMU acceptance and BusyBox `/sbin/init` recovery tests before switching `/sbin/init`.

### Milestone 4: Graphics & UI Framework Evaluation (QEMU)
- Evaluate lightweight Rust UI / framebuffer / DRM-KMS rendering options through measured frame-time and memory benchmarks inside QEMU before selecting the TV/embedded UI stack.

### Milestone 5: Hardware Abstraction & Physical Target Porting
- Isolate HAL interfaces (`hal/`) and defer physical hardware bring-up until core OS services and UI benchmarks stabilize in QEMU.
