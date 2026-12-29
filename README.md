# DOWN OS

DOWN OS is an independent, lightweight, Linux-based operating system designed primarily for television and embedded devices, with Rust as its primary userspace language and Buildroot for root filesystem assembly.

## Current Baseline (Milestone 3.2)

- **Target Architecture**: ARM64 / AArch64 (`qemu-aarch64` `virt`, `cortex-a53`)
- **Kernel**: Linux `6.18.7`
- **OS Build System**: Buildroot `2026.11` (`BR2_EXTERNAL` tree `DOWN` + `down_qemu_aarch64_defconfig`, glibc `2.44`)
- **Rust Toolchain**: `rustc` / `cargo` `1.101.0` (`aarch64-unknown-linux-gnu`)
- **Native Userspace Utility**: [`down-info`](file:///D:/DOWN/PROJECT/down-system/src/main.rs) built natively by Buildroot package `down-system` and installed to `/usr/bin/down-info`
- **OS Release Identity**: `/usr/lib/os-release` (symlinked at `/etc/os-release`) reporting `DOWN OS` (`ID=down`, `VERSION_ID="0.1.0"`, `ID_LIKE=buildroot`)

## Repository Layout

- `buildroot/down-external/` — Version-controlled Buildroot `BR2_EXTERNAL` tree (`DOWN`):
  - `external.desc`, `Config.in`, `external.mk` — external tree registration and Kconfig/Make hooks
  - `configs/down_qemu_aarch64_defconfig` — reproducible QEMU ARM64 `virt` defconfig
  - `package/down-system/` — native Buildroot package (`Config.in`, `down-system.mk`) compiling `down-system/` from source
  - `board/qemu-aarch64/` — `rootfs-overlay/usr/lib/os-release` and `post-build.sh`
- `buildroot/source/` — upstream Buildroot `2026.11` checkout (excluded from Git via `.gitignore`, kept unmodified)
- `down-system/` — Rust `down-info` crate (`Cargo.toml`, `Cargo.lock`, `.cargo/config.toml`, `src/main.rs`) and reproducible build script (`scripts/build-down.sh`)
- `docs/decisions/` — Architecture Decision Records ([ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md))
- `tests/` — Automated non-interactive verification suite ([`verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh))
- `configs/`, `kernel/`, `hal/`, `services/`, `shell/`, `system/`, `graphics/`, `applications/` — Modular DOWN OS architecture directories

## `BR2_EXTERNAL` & Native Package Architecture

- **Package Selection**: `BR2_PACKAGE_DOWN_SYSTEM=y` under `External options -> DOWN OS packages -> down-system (down-info)`.
- **Packaging Mechanism**: `generic-package` with `DOWN_SYSTEM_SITE_METHOD = local` pointing to `down-system/`, excluding `target/` and `overlay/`. Buildroot compiles `down-system/src/main.rs` via host Rust `1.101.0` linked against Buildroot's `$(TARGET_CC)` (`aarch64-buildroot-linux-gnu-gcc` `15.3.0`) and `$(STAGING_DIR)` sysroot, preserving `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`). See [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md).
- **OS Release Identity**: `buildroot/down-external/board/qemu-aarch64/rootfs-overlay/usr/lib/os-release` replaces Buildroot's default `/usr/lib/os-release` while keeping `/etc/os-release -> ../usr/lib/os-release`. `board/qemu-aarch64/post-build.sh` normalizes `0644` permissions on `os-release` and `0755` permissions on `/usr/bin/down-info` (for WSL DrvFs compatibility).
- **Dynamic Linking**: `/usr/bin/down-info` (`320,136` bytes stripped ARM64 PIE ELF) dynamically links `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.

## Build Instructions

### Standard Incremental Build (Existing WSL Output)

From Ubuntu WSL (`Ubuntu-24.04`), run:

```bash
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
```

`build-down.sh`:
1. Validates the environment, clean Linux `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`), Rust `1.101.0` (`aarch64-unknown-linux-gnu`), Buildroot ARM64 GCC `15.3.0` + sysroot, and `buildroot/down-external`.
2. Runs host Rust unit tests (`cargo test`).
3. Builds/rebuilds `down-system` natively through Buildroot (`down-system-rebuild` or `down-system`, `-j6`).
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

### Automated Non-Interactive Verification ([`tests/verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh))

- **Rust Unit Tests**: `8/8` passed (`down-system/src/main.rs`), covering DOWN OS `os-release` metadata (`NAME`, `ID`, `PRETTY_NAME`, `VERSION_ID`, `VERSION`, `ID_LIKE`), `Buildroot` fallback parsing, missing `os-release` handling, `/proc/cpuinfo`, `/proc/meminfo`, and `/proc/uptime`.
- **ARM64 ELF & Glibc Compatibility**: Verified `/home/down/DOWN-BUILDS/qemu-aarch64/target/usr/bin/down-info` is `ELF 64-bit LSB pie executable, ARM aarch64`, dynamically linked with `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`, with all required `GLIBC_*` symbols provided by target `libc.so.6`.
- **RootFS Image Inspection (`debugfs`)**: Verified `rootfs.ext4` contains `/usr/bin/down-info` (`0755`, `0:0`, byte-for-byte match with `target/usr/bin/down-info`), `/usr/lib/os-release` (`0644`, byte-for-byte match with overlay), and `/etc/os-release -> ../usr/lib/os-release`.
- **Defconfig Reproducibility**: Verified `make BR2_EXTERNAL=... down_qemu_aarch64_defconfig` reproduces the full `.config` cleanly on a fresh output directory.

### Manual QEMU Runtime Verification (Checkpoint)

Milestone 3.2 rootfs images are ready for manual QEMU runtime validation in WSL:

```bash
/home/down/DOWN-BUILDS/qemu-aarch64/images/start-qemu.sh
```

Log in as `root` and run:

```sh
cat /etc/os-release
uname -a
down-info
```

## Known Limitations

- Host Rust `1.101.0` (`rustc`/`cargo` with `aarch64-unknown-linux-gnu`) must be installed on the build machine (`$HOME/.cargo/bin`); Buildroot's `cargo-package` (`host-rust-bin 1.99.1`) was intentionally avoided (see [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md)).
- Buildroot build artifacts reside in WSL ext4 (`/home/down/DOWN-BUILDS/qemu-aarch64`) outside the Windows NTFS workspace for build performance and Linux symlink fidelity.
- QEMU runtime verification for Milestone 3.2 (`down-info` reading the updated `/etc/os-release` inside the booted VM) is documented as a manual user checkpoint and has not been claimed as executed until run in QEMU.

## Next Development Milestone

- **Milestone 3.3**: Core Rust Userspace Services & Init Integration (`services/`, `system/`) with measured memory and startup latency benchmarks in QEMU.
