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

---

## Next Up

### Milestone 3.2: Buildroot `BR2_EXTERNAL` Packaging & OS Metadata
- Package `down-system` via a clean `BR2_EXTERNAL` Buildroot recipe so source builds directly from Buildroot without relying on prebuilt binary files in Git.
- Track a reproducible Buildroot defconfig fragment under `configs/qemu/` inside version control.
- Define custom DOWN OS `/etc/os-release` metadata while preserving Buildroot cleanliness.

### Milestone 3.3: Core Rust Userspace Services & Init Integration
- Design modular userspace daemon/service architecture (`services/`, `system/`) with measured memory and startup overhead in QEMU.

### Milestone 4: Graphics & UI Framework Evaluation (QEMU)
- Evaluate lightweight Rust UI / framebuffer / DRM-KMS rendering options through measured frame-time and memory benchmarks inside QEMU before selecting the TV/embedded UI stack.

### Milestone 5: Hardware Abstraction & Physical Target Porting
- Isolate HAL interfaces (`hal/`) and defer physical hardware bring-up until core OS services and UI benchmarks stabilize in QEMU.
