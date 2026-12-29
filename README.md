# DOWN OS

DOWN OS is an independent, lightweight, Linux-based operating system designed primarily for television and embedded devices, with Rust as its primary userspace language and Buildroot for root filesystem assembly.

## Current Baseline (Milestone 3.1)

- **Target Architecture**: ARM64 / AArch64 (`qemu-aarch64` `virt`, `cortex-a53`)
- **Kernel**: Linux `6.18.7`
- **OS Build System**: Buildroot `2026.11` (`qemu_aarch64_virt_defconfig`, glibc)
- **Rust Toolchain**: `rustc` / `cargo` `1.101.0` (`aarch64-unknown-linux-gnu`)
- **First Native Rust Utility**: [`down-info`](file:///D:/DOWN/PROJECT/down-system/src/main.rs) integrated at `/usr/bin/down-info`

## Repository Layout

- `down-system/` — Native Rust userspace system package (`down-info`), Cargo ARM64 cross-compile configuration, Buildroot rootfs overlay (`overlay/usr/bin/down-info`), and reproducible build scripts (`scripts/build-down.sh`, `scripts/post-build.sh`).
- `buildroot/` — Buildroot checkout (`buildroot/source/`, ignored by Git) plus `configs/` and `patches/` placeholders.
- `configs/`, `docs/`, `kernel/`, `hal/`, `services/`, `shell/`, `system/`, `graphics/`, `applications/`, `tests/` — Modular DOWN OS architecture directories.
- `down_test/` — Initial Rust toolchain sanity-check crate.

## Rust Cross-Compilation & Overlay Integration

- **Cargo Config**: [`down-system/.cargo/config.toml`](file:///D:/DOWN/PROJECT/down-system/.cargo/config.toml) sets target `aarch64-unknown-linux-gnu`, linker `/home/down/DOWN-BUILDS/qemu-aarch64/host/bin/aarch64-linux-gcc`, and Buildroot sysroot `/home/down/DOWN-BUILDS/qemu-aarch64/host/aarch64-buildroot-linux-gnu/sysroot`.
- **Dynamic Linking**: `down-info` is dynamically linked against `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6` (`320,288` bytes stripped ARM64 PIE ELF).
- **Buildroot `.config`** (`/home/down/DOWN-BUILDS/qemu-aarch64/.config`):
  - `BR2_ROOTFS_OVERLAY="/mnt/d/DOWN/PROJECT/down-system/overlay"`
  - `BR2_ROOTFS_POST_BUILD_SCRIPT="/mnt/d/DOWN/PROJECT/down-system/scripts/post-build.sh"`

## Build Instructions

From Ubuntu WSL (`Ubuntu-24.04`), run:

```bash
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
```

The build script:
1. Exports the clean Linux `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`).
2. Runs host unit tests (`cargo test`).
3. Cross-compiles `down-info` in release mode for `aarch64-unknown-linux-gnu`.
4. Verifies the ARM64 ELF header (`file`) and dynamic libraries (`readelf -d`).
5. Installs `down-info` into `down-system/overlay/usr/bin/down-info`.
6. Rebuilds the Buildroot root filesystem (`make -C /home/down/DOWN-BUILDS/qemu-aarch64 -j6 BR2_JLEVEL=6`).

## Running in QEMU & Verification

Launch the QEMU ARM64 `virt` machine in WSL:

```bash
/home/down/DOWN-BUILDS/qemu-aarch64/images/start-qemu.sh
```

Log in as `root` (no password) at `down-os login:` and run:

```sh
down-info
```

### Verified QEMU Test Results (2026-12-29)

- `debugfs` confirmed `/usr/bin/down-info` inside `rootfs.ext4` (`Inode: 271`, mode `0755`, `uid:0 gid:0`, `320288` bytes).
- Booted Linux `6.18.7` via `start-qemu.sh`, logged in as `root`, and executed `/usr/bin/down-info` (exit code `0`):
  - `OS Identity      : DOWN OS`
  - `Hostname         : down-os`
  - `Kernel           : Linux 6.18.7`
  - `Architecture     : aarch64`
  - `CPU Model        : arm,cortex-a53 (impl 0x41, arch 8, part 0xd03) [1 core(s)]`
  - `Machine Model    : linux,dummy-virt`
  - `Total Memory     : 112.0 MiB (114684 kB)`
  - `Available Memory : 96.1 MiB (98440 kB)`
  - `Uptime           : 00:00:01 (1.02 s)`
  - `OS Release       : Buildroot 2026.11 (id=buildroot, version=2026.11)`
- Cross-checked against live `hostname`, `uname -a`, `/proc/meminfo`, `/proc/uptime`, and `/etc/os-release` in the same VM session.

## Known Limitations

- The Buildroot output tree and `.config` reside in WSL ext4 (`/home/down/DOWN-BUILDS/qemu-aarch64`) outside the Git repository; builds expect that WSL path.
- Because `/mnt/d` uses WSL DrvFs without `metadata`, `down-system/scripts/post-build.sh` explicitly enforces `0755` permissions on `/usr/bin/down-info` during Buildroot target finalization.
- `/etc/os-release` still reports the upstream Buildroot `2026.11` identity rather than a custom DOWN OS release file.
- Execution is currently verified in QEMU ARM64 `virt` (headless `-nographic` serial console); physical hardware and graphical display support are deferred.

## Next Development Milestone

- **Milestone 3.2**: Native Buildroot package integration (`BR2_EXTERNAL` / out-of-tree package recipe for `down-system` instead of committing prebuilt binary artifacts to the overlay) and DOWN OS release metadata (`/etc/os-release`).
