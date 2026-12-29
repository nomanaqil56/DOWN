# Changelog

All notable changes to DOWN OS are documented in this file.

## [Milestone 3.3.0] - 2026-12-29

### Added
- Completed core userspace services architecture design (documentation-only milestone; no runtime services implemented or Buildroot/kernel configs changed):
  - `docs/architecture/core-services.md` — process model, `down-runtime` library vs. daemon executables, `down-logd`, `down-svcmgr`, `down-healthd`, staged `down-init` migration with failure handling and BusyBox rollback, future cgroup v2 prerequisites, and future TV subsystem accommodation.
  - `docs/architecture/service-lifecycle.md` — declarative `KEY=VALUE` unit manifests, DAG dependencies, `NOTIFY_SOCKET` (`SO_PASSCRED` + `SCM_CREDENTIALS`) readiness, `signalfd(SIGCHLD)` reaping, exponential backoff with burst quarantine, reverse-order graceful shutdown, and PID 1 failure/rollback handling.
  - `docs/architecture/service-communication.md` — evaluation and selection of `AF_UNIX` (`SOCK_SEQPACKET` + `SO_PEERCRED`, `SOCK_DGRAM` + `SO_PASSCRED`/`SCM_CREDENTIALS`), zero-trust payload rules, bounded wire framing, and future `SCM_RIGHTS` FD passing for zero-copy media/graphics.
  - `docs/architecture/resource-budget.md` — measured Milestone 3.1/3.2 RAM/rootfs baseline, proposed (unmeasured) Milestone 3.3+ budgets, accurate virtual vs. resident vs. `Pss` thread-stack accounting, explicit cgroup v2 prerequisites, and QEMU measurement methodology.
  - `docs/decisions/0002-core-services-architecture.md` — Architecture Decision Record capturing alternatives, rationale, trade-offs, and open implementation questions.
- Updated `ROADMAP.md` and `CHANGELOG.md`.

## [Milestone 3.2] - 2026-12-29

### Added
- Created `BR2_EXTERNAL` tree at `buildroot/down-external/` (`name: DOWN`):
  - `external.desc`, `Config.in`, `external.mk`
  - `package/down-system/Config.in` and `package/down-system/down-system.mk` (`generic-package` compiling `down-system/` from source with host Rust `1.101.0`, Buildroot GCC `15.3.0`, and glibc sysroot, preserving `[profile.release]`)
  - `board/qemu-aarch64/rootfs-overlay/usr/lib/os-release` defining DOWN OS identity (`NAME="DOWN OS"`, `ID=down`, `PRETTY_NAME="DOWN OS"`, `VERSION_ID="0.1.0"`, `VERSION="0.1.0"`, `ID_LIKE=buildroot`)
  - `board/qemu-aarch64/post-build.sh` enforcing `0644` on `/usr/lib/os-release`, `../usr/lib/os-release` symlink at `/etc/os-release`, and `0755` on `/usr/bin/down-info`
  - `configs/down_qemu_aarch64_defconfig` preserving ARM64 `virt`, Linux `6.18.7`, glibc, EXT4, BusyBox init, `down-os` hostname/issue, and QEMU `start-qemu.sh` generation
- Added packaging ADR at `docs/decisions/0001-down-system-buildroot-packaging.md`.
- Added automated verification suite `tests/verify-milestone-3.2.sh`.

### Changed
- Updated `down-system/src/main.rs` to read `OS Identity` (`NAME`) and `OS Release` (`PRETTY_NAME`, `ID`, `VERSION_ID`, `ID_LIKE`) dynamically from `/etc/os-release` (`/usr/lib/os-release` fallback) with zero hardcoded release strings, and added unit tests for DOWN OS release metadata and missing-file fallback.
- Updated `down-system/scripts/build-down.sh` to validate Rust/Buildroot/`BR2_EXTERNAL`, run unit tests, compile and install `down-system` natively through Buildroot (`down-system-rebuild` / `down-system`), verify ARM64 ELF and dynamic dependencies, rebuild `rootfs.ext4`, and verify `/usr/bin/down-info` and `os-release` inside `rootfs.ext4` via `debugfs`.
- Updated `/home/down/DOWN-BUILDS/qemu-aarch64/.config` to register `BR2_EXTERNAL` `DOWN`, enable `BR2_PACKAGE_DOWN_SYSTEM=y`, and switch `BR2_ROOTFS_OVERLAY` and `BR2_ROOTFS_POST_BUILD_SCRIPT` to `$(BR2_EXTERNAL_DOWN_PATH)/board/qemu-aarch64/...`.
- Updated `README.md`, `ROADMAP.md`, `CHANGELOG.md`, and `down-system/README.md`.

### Removed
- Removed precompiled `down-system/overlay/usr/bin/down-info` binary and Milestone 3.1 `down-system/scripts/post-build.sh` from the build process.

### Verified
- `cargo test --target x86_64-unknown-linux-gnu`: 8/8 unit tests passed.
- `build-down.sh`: clean build and incremental `down-system-rebuild` both succeeded (exit `0`).
- `tests/verify-milestone-3.2.sh`: all 5 automated verification checks passed (unit tests, `BR2_EXTERNAL`/spec validation, ARM64 ELF + glibc compatibility, `debugfs` byte-for-byte `rootfs.ext4` verification, and `down_qemu_aarch64_defconfig` reproducibility).

## [Milestone 3.1] - 2026-12-29

### Added
- Enhanced `down-system` (`down-info v0.1.0`) in Rust (`std`-only, zero external dependencies) to report real runtime system information from `/proc`, `/sys`, device-tree, and `/etc/os-release`.
- Configured `down-system/.cargo/config.toml` and `Cargo.toml` release profile (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`).
- Added initial `build-down.sh`, `.gitattributes`, and `.gitignore` updates (`artifacts/buildroot-qemu-aarch64/`).
- Verified live QEMU boot via `start-qemu.sh` and `down-info` execution as `root`.
