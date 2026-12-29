# Changelog

All notable changes to DOWN OS are documented in this file.

## [Milestone 3.3.1A] - 2026-12-29

### Added
- Implemented the shared internal Rust runtime foundation crate `down-runtime` (`system/down-runtime/`, zero external dependencies, `edition = "2024"`):
  - `src/ffi.rs` — direct glibc `2.44` `extern "C"` FFI bindings with compile-time layout/offset assertions for `aarch64` (`struct epoll_event` `16` B aligned) and `x86_64` (`12` B packed).
  - `src/error.rs` — `DownError`, `Result<T>`, `Display`, `std::error::Error`, `From<io::Error>`.
  - `src/config.rs` — bounded strict `KEY=VALUE` configuration parser (`KeyValueConfig`, `ConfigOptions`, `64 KiB` default cap, comment/quote handling, duplicate-key rejection).
  - `src/event.rs` — RAII wrappers for Linux `epoll_create1`/`epoll_ctl`/`epoll_wait`, `timerfd_create`/`timerfd_settime`, and `signalfd` (`SignalSet`, `SignalMaskGuard`, `SignalFd`).
  - `src/ipc.rs` — bounded non-blocking `AF_UNIX` `SOCK_SEQPACKET` (`SO_PEERCRED`) and `SOCK_DGRAM` (`SO_PASSCRED` + `SCM_CREDENTIALS` via `recvmsg()`) sockets with automatic path cleanup on `Drop`.
  - `src/notify.rs` — `NOTIFY_SOCKET` datagram helpers for `READY=1`, `STOPPING=1`, `WATCHDOG=1`, plus `NotifyReceiver` with kernel credential verification.
  - `src/sysinfo.rs` — reusable parsers for `/proc/meminfo`, `/proc/stat`, `/proc/uptime`, `/proc/loadavg`, `/proc/<pid>/status`, `/proc/cpuinfo`, `/sys`, device-tree, and `/etc/os-release`.
  - `system/down-runtime/README.md` — crate documentation, public API overview, error model, and build/test commands.
- Established root Cargo workspace (`Cargo.toml`, `Cargo.lock`, `.cargo/config.toml`) sharing `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`) and ARM64 cross-linker/sysroot configuration.

### Changed
- Refactored `down-system` (`down-info`) to consume `down_runtime::sysinfo` instead of duplicating `/proc`, `/sys`, device-tree, and `os-release` parsers (moved crate lockfile to workspace root `Cargo.lock`).
- Updated `buildroot/down-external/external.mk` and `buildroot/down-external/package/down-system/down-system.mk` to share `DOWN_RUST_WORKSPACE_SITE` and `DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS` across future Buildroot Rust packages.
- Updated `down-system/scripts/build-down.sh` to validate workspace manifests and run `cargo test --workspace --offline --locked`.
- Updated `docs/decisions/0002-core-services-architecture.md`, `docs/architecture/core-services.md`, `README.md`, `ROADMAP.md`, `down-system/README.md`, and `CHANGELOG.md`. (Core daemons `down-logd`, `down-svcmgr`, `down-healthd`, and `down-init` remain unimplemented pending Milestone 3.3.1B+.)

### Verified
- Host unit tests (`RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked`): `22/22` passed (`20` `down-runtime` + `2` `down-info`), zero warnings.
- Offline dependency audit (`cargo tree --workspace --offline`): `down-info v0.1.0 -> down-runtime v0.1.0` (`0` external crates).
- ARM64 release cross-build (`libdown_runtime.rlib` `504,802` B; Buildroot stripped `/usr/bin/down-info` `320,136` B, `text=305265, data=10328, bss=200`, linking `libgcc_s.so.1` and `libc.so.6`).
- Full `build-down.sh` and `tests/verify-milestone-3.2.sh`: all `5/5` Milestone 3.2 regression checks passed.
- Live QEMU ARM64 (`Linux 6.18.7`, glibc `2.44`): `down-info` executed cleanly as `root` with DOWN OS identity, and cross-compiled `down-runtime` unit tests passed `20/20` (`--test-threads=1`).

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
