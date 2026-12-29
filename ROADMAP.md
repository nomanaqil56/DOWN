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

---

## Next Up

### Milestone 3.3: Core Rust Userspace Services & Init Integration
- Design modular userspace daemon/service architecture (`services/`, `system/`) packaged inside `buildroot/down-external/`, with measured memory and startup overhead in QEMU.

### Milestone 4: Graphics & UI Framework Evaluation (QEMU)
- Evaluate lightweight Rust UI / framebuffer / DRM-KMS rendering options through measured frame-time and memory benchmarks inside QEMU before selecting the TV/embedded UI stack.

### Milestone 5: Hardware Abstraction & Physical Target Porting
- Isolate HAL interfaces (`hal/`) and defer physical hardware bring-up until core OS services and UI benchmarks stabilize in QEMU.
