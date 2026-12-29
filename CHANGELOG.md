# Changelog

All notable changes to DOWN OS are documented in this file.

## [Milestone 3.1] - 2026-12-29

### Added
- Enhanced `down-system` (`down-info v0.1.0`) in Rust (`std`-only, zero external dependencies) to report real runtime system information from `/proc`, `/sys`, device-tree, and `/etc/os-release`:
  - DOWN OS identity, hostname, kernel version, architecture, ARM64/generic CPU model and core count, machine model, total/available memory, system uptime, and OS release details.
  - Added 6 unit tests covering `/proc/cpuinfo` (ARM64 + device-tree and x86), `/proc/meminfo`, `/proc/uptime`, `/etc/os-release`, and graceful fallback handling.
- Configured `down-system/.cargo/config.toml` with default `aarch64-unknown-linux-gnu` target, Buildroot `aarch64-linux-gcc` linker, and explicit Buildroot sysroot link argument.
- Added lightweight release optimization flags (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`) in `down-system/Cargo.toml`.
- Added Buildroot rootfs overlay binary at `down-system/overlay/usr/bin/down-info`.
- Added reproducible build script `down-system/scripts/build-down.sh` (clean Linux PATH, `-j6`, ELF validation) and `down-system/scripts/post-build.sh` (`0755` permission enforcement for DrvFs overlay copies).
- Added `.gitattributes` to enforce LF line endings on `.sh`, `.rs`, `.toml`, and `.md` files across Windows/WSL.
- Updated `.gitignore` to ignore `artifacts/buildroot-qemu-aarch64/`.
- Added documentation in `README.md`, `down-system/README.md`, `CHANGELOG.md`, and `ROADMAP.md`.

### Changed
- Updated `/home/down/DOWN-BUILDS/qemu-aarch64/.config` to set `BR2_ROOTFS_OVERLAY="/mnt/d/DOWN/PROJECT/down-system/overlay"` and `BR2_ROOTFS_POST_BUILD_SCRIPT="/mnt/d/DOWN/PROJECT/down-system/scripts/post-build.sh"` while preserving existing kernel, toolchain, and QEMU settings.

### Verified
- `cargo test --target x86_64-unknown-linux-gnu`: 6/6 passed.
- `build-down.sh` completed full ARM64 release build, ELF validation, overlay copy, and Buildroot image generation (`Image`, `rootfs.ext4`).
- `debugfs` confirmed `/usr/bin/down-info` (`0755`, `0:0`, `320288` bytes) inside `rootfs.ext4`.
- Booted DOWN OS via `start-qemu.sh`, logged in as `root`, executed `down-info` (exit code `0`), and verified displayed metrics against live `/proc` and `/etc/os-release`.
