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

---

## Next Up

### Milestone 3.3.1: `down-runtime` & `down-logd` Implementation
- Implement the shared `down-runtime` crate (`epoll`/`signalfd`/`timerfd` loop, `KEY=VALUE` parser, `AF_UNIX` IPC, `/proc` readers) and centralized `down-logd` daemon running alongside BusyBox `init`, with measured RAM (`Pss`) and CPU benchmarks in QEMU.

### Milestone 3.3.2: `down-svcmgr`, `down-healthd`, & `down-init` Coexistence
- Implement service supervision, DAG dependency scheduling, health monitoring, future cgroup v2 setup/verification, and gated `init=/usr/bin/down-init` QEMU acceptance + BusyBox recovery tests before replacing `/sbin/init`.

### Milestone 4: Graphics & UI Framework Evaluation (QEMU)
- Evaluate lightweight Rust UI / framebuffer / DRM-KMS rendering options through measured frame-time and memory benchmarks inside QEMU before selecting the TV/embedded UI stack.

### Milestone 5: Hardware Abstraction & Physical Target Porting
- Isolate HAL interfaces (`hal/`) and defer physical hardware bring-up until core OS services and UI benchmarks stabilize in QEMU.
