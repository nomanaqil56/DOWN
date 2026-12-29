# DOWN OS

DOWN OS is an independent, lightweight, Linux-based operating system designed primarily for television and embedded devices, with Rust as its primary userspace language and Buildroot for root filesystem assembly.

## Current Baseline (Milestone 3.3.1A)

- **Target Architecture**: ARM64 / AArch64 (`qemu-aarch64` `virt`, `cortex-a53`)
- **Kernel**: Linux `6.18.7`
- **OS Build System**: Buildroot `2026.11` (`BR2_EXTERNAL` tree `DOWN` + `down_qemu_aarch64_defconfig`, glibc `2.44`)
- **Rust Toolchain**: `rustc` / `cargo` `1.101.0` (`aarch64-unknown-linux-gnu`)
- **Shared Core Runtime**: [`down-runtime`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) (`system/down-runtime/`, zero external dependencies, direct glibc `2.44` FFI)
- **Native Userspace Utility**: [`down-info`](file:///D:/DOWN/PROJECT/down-system/src/main.rs) linking `down-runtime`, built natively by Buildroot package `down-system` and installed to `/usr/bin/down-info`
- **OS Release Identity**: `/usr/lib/os-release` (symlinked at `/etc/os-release`) reporting `DOWN OS` (`ID=down`, `VERSION_ID="0.1.0"`, `ID_LIKE=buildroot`)
- **Core Daemons Status**: Architecture defined under `docs/architecture/`; `down-logd`, `down-svcmgr`, `down-healthd`, and `down-init` are **not** yet implemented (next milestone: `Milestone 3.3.1B`)

## Repository Layout

- `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml` — Root Cargo workspace (`system/down-runtime`, `down-system`), size-optimized `[profile.release]`, and ARM64 cross-linker/sysroot configuration
- `system/down-runtime/` — Shared Rust runtime crate (`error`, `config`, `event`, `ipc`, `notify`, `sysinfo`, private verified `ffi`)
- `buildroot/down-external/` — Version-controlled Buildroot `BR2_EXTERNAL` tree (`DOWN`):
  - `external.desc`, `Config.in`, `external.mk` — external tree registration, Kconfig, and shared `DOWN_RUST_WORKSPACE_SITE` Make filter
  - `configs/down_qemu_aarch64_defconfig` — reproducible QEMU ARM64 `virt` defconfig
  - `package/down-system/` — native Buildroot package (`Config.in`, `down-system.mk`) compiling `down-info` + `down-runtime` from workspace source
  - `board/qemu-aarch64/` — `rootfs-overlay/usr/lib/os-release` and `post-build.sh`
- `buildroot/source/` — upstream Buildroot `2026.11` checkout (excluded from Git via `.gitignore`, kept unmodified)
- `down-system/` — Rust `down-info` crate (`Cargo.toml`, `.cargo/config.toml`, `src/main.rs`) and reproducible build script (`scripts/build-down.sh`)
- `docs/architecture/` & `docs/decisions/` — Core services specifications, [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md), [ADR-0002](file:///D:/DOWN/PROJECT/docs/decisions/0002-core-services-architecture.md)
- `tests/` — Automated non-interactive verification suite ([`verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh))
- `configs/`, `kernel/`, `hal/`, `services/`, `shell/`, `graphics/`, `applications/` — Modular DOWN OS architecture directories

## `BR2_EXTERNAL`, Cargo Workspace & Native Package Architecture

- **Package Selection**: `BR2_PACKAGE_DOWN_SYSTEM=y` under `External options -> DOWN OS packages -> down-system (down-info)`.
- **Packaging Mechanism**: `generic-package` in [`down-system.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-system/down-system.mk) using `DOWN_SYSTEM_SITE = $(DOWN_RUST_WORKSPACE_SITE)` and `DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS` from [`external.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/external.mk). Buildroot compiles `-p down-info` (linking `down-runtime`) via host Rust `1.101.0` against Buildroot's `$(TARGET_CC)` (`aarch64-buildroot-linux-gnu-gcc` `15.3.0`) and `$(STAGING_DIR)` sysroot, preserving workspace `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`). See [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md) and [ADR-0002](file:///D:/DOWN/PROJECT/docs/decisions/0002-core-services-architecture.md).
- **OS Release Identity**: `buildroot/down-external/board/qemu-aarch64/rootfs-overlay/usr/lib/os-release` replaces Buildroot's default `/usr/lib/os-release` while keeping `/etc/os-release -> ../usr/lib/os-release`. `board/qemu-aarch64/post-build.sh` normalizes `0644` permissions on `os-release` and `0755` permissions on `/usr/bin/down-info` (for WSL DrvFs compatibility).
- **Dynamic Linking & Measured Sizes**: `/usr/bin/down-info` (`320,136` bytes stripped ARM64 PIE ELF; `text=305265, data=10328, bss=200`) dynamically links `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`. Workspace `libdown_runtime.rlib` measures `528,524` bytes (`0` external crates in `cargo tree --workspace --offline`).

## Build Instructions

### Standard Incremental Build (Existing WSL Output)

From Ubuntu WSL (`Ubuntu-24.04`), run:

```bash
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
```

### Host & Cross-Compilation Workspace Commands

From `/mnt/d/DOWN/PROJECT` in WSL:

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --offline --locked --target aarch64-unknown-linux-gnu --workspace
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
/mnt/d/DOWN/PROJECT/tests/verify-milestone-3.2.sh
```

`build-down.sh`:
1. Validates the environment, clean Linux `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`), Rust `1.101.0` (`aarch64-unknown-linux-gnu`), workspace Cargo manifests, Buildroot ARM64 GCC `15.3.0` + sysroot, and `buildroot/down-external`.
2. Runs host Rust workspace tests (`cargo test --workspace --offline --locked`).
3. Builds/rebuilds `down-system` (and linked `down-runtime`) natively through Buildroot (`down-system-rebuild` or `down-system`, `-j6`).
4. Validates `/usr/bin/down-info` ELF architecture and dynamic dependencies (`file`, `readelf -d`).
5. Builds the complete Buildroot rootfs and images (`Image`, `rootfs.ext4`, `start-qemu.sh`).
6. Verifies `/usr/bin/down-info` (`0755`) and `/usr/lib/os-release` + `/etc/os-release` inside `rootfs.ext4` via `debugfs`.

### Reproducing From Defconfig on a Clean Output Directory

```bash
mkdir -p /home/down/DOWN-BUILDS/qemu-aarch64-clean
make -C /mnt/d/DOWN/PROJECT/buildroot/source \
     O=/home/down/DOWN-BUILDS/qemu-aarch64-clean \
     BR2_EXTERNAL=/mnt/d/DOWN/PROJECT/buildroot/down-external \
     down_qemu_aarch64_defconfig
make -C /home/down/DOWN-BUILDS/qemu-aarch64-clean -j6 BR2_JLEVEL=6
```

## Verification Status

### Automated & Workspace Verification (Milestone 3.3.1A)

- **Formatting & Workspace Unit Tests (Host)**: `cargo fmt --all -- --check` passed; `26/26` tests passed (`24` in `down-runtime` covering config parsing, limits, errors, `epoll`/`timerfd`/`signalfd`, FD cleanup, `AF_UNIX` bind safety without auto-unlink or destructor unlink, `SOCK_SEQPACKET` `ConnectionState`/`finish_connect`/`SO_ERROR` & `SO_PEERCRED`, `SOCK_DGRAM`/`SO_PASSCRED`/`SCM_CREDENTIALS`, `NOTIFY_SOCKET`, and `/proc` readers; `2` in `down-info`), with `RUSTFLAGS="-D warnings"`.
- **QEMU ARM64 Runtime Verification (`Linux 6.18.7`, glibc `2.44`)**:
  - Booted rebuilt rootfs in QEMU (`start-qemu.sh -- -snapshot`), logged in as `root`, and executed `down-info` (`OS Identity: DOWN OS`, `Hostname: down-os`, `Kernel: Linux 6.18.7`, `Architecture: aarch64`, `Total Memory: 112.0 MiB`).
  - Executed cross-compiled ARM64 `down-runtime` test binary inside QEMU (`--test-threads=1`): `24/24` passed (`0.11s`).
- **Buildroot & RootFS Verification ([`tests/verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh))**: All `5/5` non-interactive checks pass (`workspace unit tests`, `BR2_EXTERNAL` metadata, `file`/`readelf -d` + `GLIBC_*` symbol compatibility on `320,136`-byte `down-info`, byte-for-byte `debugfs` verification inside `rootfs.ext4`, and clean `down_qemu_aarch64_defconfig` reproducibility).

## Known Limitations

- Host Rust `1.101.0` (`rustc`/`cargo` with `aarch64-unknown-linux-gnu`) must be installed on the build machine (`$HOME/.cargo/bin`); Buildroot's `cargo-package` (`host-rust-bin 1.99.1`) was intentionally avoided (see [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md)).
- Buildroot build artifacts reside in WSL ext4 (`/home/down/DOWN-BUILDS/qemu-aarch64`) outside the Windows NTFS workspace for build performance and Linux symlink fidelity.
- `down-runtime` syscall bindings currently target `aarch64` and `x86_64` Linux ABIs explicitly (`system/down-runtime/src/ffi.rs`); adding another target architecture later requires adding and asserting its `EpollEvent` / struct layout.
- Core daemons (`down-logd`, `down-svcmgr`, `down-healthd`, `down-init`) and `/run/down/log.sock` client helpers are not implemented yet.

## Next Development Milestone

- **Milestone 3.3.1B**: Centralized Logging Daemon (`down-logd`) built on `down-runtime`, running under BusyBox `init` with measured RAM (`Pss`) and CPU benchmarks in QEMU.
