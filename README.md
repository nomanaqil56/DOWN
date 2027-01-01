# DOWN OS

DOWN OS is an independent, lightweight, Linux-based operating system designed primarily for television and embedded devices, with Rust as its primary userspace language and Buildroot for root filesystem assembly.

## Current Baseline (Milestone 3.3.3D Implemented / M3.3.4A `down-init` Design Drafted)

- **Target Architecture**: ARM64 / AArch64 (`qemu-aarch64` `virt`, `cortex-a53`; physical TV/embedded SoC hardware compatibility is **not** yet established or tested)
- **Kernel**: Linux `6.18.7`
- **OS Build System**: Buildroot `2026.11` (`BR2_EXTERNAL` tree `DOWN` + `down_qemu_aarch64_defconfig`, glibc `2.44`)
- **Rust Toolchain**: `rustc` / `cargo` `1.101.0` (`aarch64-unknown-linux-gnu`)
- **Shared Core Runtime**: [`down-runtime`](system/down-runtime/README.md) (`system/down-runtime/`, zero external dependencies, direct glibc `2.44` FFI)
- **Central Logging Daemon**: [`down-logd`](system/down-logd/README.md) (`system/down-logd/`, supervised via `/etc/down/services/down-logd.service` + `/etc/down/logd.conf`, listening on `/run/down/log.sock`, appending to `/var/log/down.log`)
- **Service Manager & Supervisor**: [`down-svcmgr`](system/down-svcmgr/README.md) (`system/down-svcmgr/`, started by BusyBox `/etc/init.d/S15down-svcmgr`, exposing `/run/down/svcmgr.sock` and `/run/down/notify.sock`, built-in `down-svcmgr ctl` client; BusyBox `/sbin/init` preserved as PID 1)
- **System Health Monitor**: [`down-healthd`](system/down-healthd/README.md) (`system/down-healthd/`, started by BusyBox `/etc/init.d/S20down-healthd` + `/etc/down/healthd.conf`, exposing `/run/down/healthd.sock`, built-in `down-healthd ctl` client, rate-limited `down-logd` alerts)
- **Native Userspace Utility**: [`down-info`](down-system/src/main.rs) linking `down-runtime`, built natively by Buildroot package `down-system` and installed to `/usr/bin/down-info`
- **OS Release Identity**: `/usr/lib/os-release` (symlinked at `/etc/os-release`) reporting `DOWN OS` (`ID=down`, `VERSION_ID="0.1.0"`, `ID_LIKE=buildroot`)
- **Deferred Work Status**: `down-init` (`M3.3.4A` design drafted in [`down-init.md`](docs/architecture/down-init.md) & [ADR-0005](docs/decisions/0005-down-init-architecture.md) — **awaiting independent approval**; `M3.3.4B` **not started**, `H1–H9`/`Q1–Q11` **designed only, not executed**; BusyBox `/sbin/init` remains PID 1), cgroup v2 controller limits (`cpu.max` / `pids.max` / `memory.max` Stage 2/3), non-root `down-logd` migration, and automatic unverified service restarts are deferred and **not** yet implemented

## Repository Layout

- `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml`, `scripts/` — Root Cargo workspace (`system/down-runtime`, `system/down-logd`, `system/down-svcmgr`, `system/down-healthd`, `down-system`), size-optimized `[profile.release]`, and parameterized ARM64 cross-linker wrapper ([`scripts/down-aarch64-cc.sh`](scripts/down-aarch64-cc.sh) + [`scripts/setup-cross-env.sh`](scripts/setup-cross-env.sh))
- `system/down-runtime/` — Shared Rust runtime crate (`error`, `config` incl. `O_NOFOLLOW`, `event`, `ipc` incl. `probe_connect`, `notify`, `sysinfo` incl. `ProcStatTimes`, `smaps_rollup` `Pss`, swap fields, monotonic clock & `CLK_TCK`, private verified `ffi`)
- `system/down-logd/` — Centralized single-threaded logging daemon (`config`, `protocol`, `storage`, `daemon`, integration tests)
- `system/down-svcmgr/` — Single-threaded service manager and process supervisor (`manifest`, `graph`, `cgroup`, `state`, `process`, `timer`, `notify`, `ipc`, `manager`, `sys`, `main`, unit & integration tests)
- `system/down-healthd/` — Single-threaded health monitoring daemon (`config`, `telemetry`, `eval`, `svcmgr_client`, `logger`, `ipc`, `daemon`, `main`, unit & integration tests)
- `buildroot/down-external/` — Version-controlled Buildroot `BR2_EXTERNAL` tree (`DOWN`):
  - `external.desc`, `Config.in`, `external.mk` — external tree registration, Kconfig, and shared `DOWN_RUST_WORKSPACE_SITE` + `DOWN_BUILD_RUST_PACKAGE` helper
  - `configs/down_qemu_aarch64_defconfig` — reproducible QEMU ARM64 `virt` defconfig (`BR2_PACKAGE_DOWN_SYSTEM=y`, `BR2_PACKAGE_DOWN_LOGD=y`, `BR2_PACKAGE_DOWN_SVCMGR=y`, `BR2_PACKAGE_DOWN_HEALTHD=y`)
  - `package/down-system/`, `package/down-logd/`, `package/down-svcmgr/`, `package/down-healthd/` — native Buildroot packages compiling workspace binaries from source
  - `board/qemu-aarch64/` — `rootfs-overlay/` (`/usr/lib/os-release`, `/etc/down/logd.conf`, `/etc/down/healthd.conf`, `/etc/down/services/down-logd.service`, `/etc/init.d/S15down-svcmgr`, `/etc/init.d/S20down-healthd`) and `post-build.sh`
- `buildroot/source/` — upstream Buildroot `2026.11` checkout (excluded from Git via `.gitignore`, kept unmodified)
- `down-system/` — Rust `down-info` crate (`Cargo.toml`, `.cargo/config.toml`, `src/main.rs`) and reproducible build script (`scripts/build-down.sh`)
- `docs/architecture/` & `docs/decisions/` — Core services specifications (including [`health-monitoring.md`](docs/architecture/health-monitoring.md), [`cgroup-v2-containment.md`](docs/architecture/cgroup-v2-containment.md), [`down-init.md`](docs/architecture/down-init.md)), [ADR-0001](docs/decisions/0001-down-system-buildroot-packaging.md), [ADR-0002](docs/decisions/0002-core-services-architecture.md), [ADR-0003](docs/decisions/0003-service-manager-design.md), [ADR-0004](docs/decisions/0004-cgroup-v2-containment.md), and [ADR-0005](docs/decisions/0005-down-init-architecture.md)
- `tests/` — Automated verification suites ([`verify-milestone-3.2.sh`](tests/verify-milestone-3.2.sh), [`verify-milestone-3.3.2B.sh`](tests/verify-milestone-3.3.2B.sh), [`verify-milestone-3.3.3A.sh`](tests/verify-milestone-3.3.3A.sh), [`verify-milestone-3.3.3B.sh`](tests/verify-milestone-3.3.3B.sh), [`verify-milestone-3.3.3D.sh`](tests/verify-milestone-3.3.3D.sh), [`test-init-scripts.sh`](tests/test-init-scripts.sh))
- `configs/`, `kernel/`, `hal/`, `services/`, `shell/`, `graphics/`, `applications/` — Modular DOWN OS architecture directories

## `BR2_EXTERNAL`, Cargo Workspace & Native Package Architecture

- **Package Selection**: `BR2_PACKAGE_DOWN_SYSTEM=y` (`down-info`), `BR2_PACKAGE_DOWN_LOGD=y` (`down-logd`), `BR2_PACKAGE_DOWN_SVCMGR=y` (`down-svcmgr`), and `BR2_PACKAGE_DOWN_HEALTHD=y` (`down-healthd`) under `External options -> DOWN OS packages`.
- **Packaging Mechanism**: `generic-package` in [`down-system.mk`](buildroot/down-external/package/down-system/down-system.mk), [`down-logd.mk`](buildroot/down-external/package/down-logd/down-logd.mk), [`down-svcmgr.mk`](buildroot/down-external/package/down-svcmgr/down-svcmgr.mk), and [`down-healthd.mk`](buildroot/down-external/package/down-healthd/down-healthd.mk) using shared `DOWN_RUST_WORKSPACE_SITE`, `DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS`, and `DOWN_BUILD_RUST_PACKAGE` from [`external.mk`](buildroot/down-external/external.mk). Buildroot compiles offline via host Rust `1.101.0` linked against `$(TARGET_CC)` (`aarch64-buildroot-linux-gnu-gcc` `15.3.0`) and `$(STAGING_DIR)` sysroot, preserving workspace `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`). See [ADR-0001](docs/decisions/0001-down-system-buildroot-packaging.md), [ADR-0002](docs/decisions/0002-core-services-architecture.md), and [ADR-0003](docs/decisions/0003-service-manager-design.md).
- **OS Release Identity & Boot Integration**: `rootfs-overlay/usr/lib/os-release` replaces Buildroot's default `/usr/lib/os-release` (`/etc/os-release -> ../usr/lib/os-release`), while [`post-build.sh`](buildroot/down-external/board/qemu-aarch64/post-build.sh) mounts unified `cgroup2` at `/sys/fs/cgroup` (`nosuid,nodev,noexec`) in `/etc/fstab` before `/etc/init.d/rcS`, normalizes target permissions, and keeps BusyBox `/sbin/init` as PID 1 running `/etc/init.d/S15down-svcmgr` and `/etc/init.d/S20down-healthd`.
- **Dynamic Linking & Measured Sizes**:
  - `/usr/bin/down-info`: `320,136` bytes stripped ARM64 PIE ELF (`text=305297, data=10328, bss=200`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
  - `/usr/bin/down-logd`: `311,944` bytes stripped ARM64 PIE ELF (`text=296533, data=9960, bss=232`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
  - `/usr/bin/down-svcmgr`: `610,968` bytes stripped ARM64 PIE ELF (`text=583936, data=21496, bss=256`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
  - `/usr/bin/down-healthd`: `397,976` bytes stripped ARM64 PIE ELF (`text=380674, data=11656, bss=256`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
  - Workspace `0` external crates in `cargo tree --workspace --offline`.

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
2. Runs `cargo fmt --all -- --check`, workspace Clippy (`-D warnings`), and host Rust workspace tests (both serial `--test-threads=1` and parallel).
3. Builds/rebuilds `down-system`, `down-logd`, `down-svcmgr`, and `down-healthd` (and linked `down-runtime`) natively through Buildroot (`-rebuild` or fresh package target).
4. Validates `/usr/bin/down-info`, `/usr/bin/down-logd`, `/usr/bin/down-svcmgr`, and `/usr/bin/down-healthd` ELF architecture and dynamic dependencies (`file`, `readelf -d`).
5. Builds the complete Buildroot rootfs and images (`Image`, `rootfs.ext4`, `start-qemu.sh`).
6. Verifies all binaries (`0755`), init scripts (`0755`), `/etc/down/*` configs (`0644`), `/etc/fstab` `cgroup2` entry, and `/usr/lib/os-release` + `/etc/os-release` inside `rootfs.ext4` via `debugfs`.

### Reproducing From Defconfig on a Clean Output Directory

```bash
export CLEAN_OUT="${DOWN_BUILDROOT_OUT:-${BUILDROOT_OUT:-${HOME}/DOWN-BUILDS/qemu-aarch64}}-clean"
mkdir -p "${CLEAN_OUT}"
make -C /mnt/d/DOWN/PROJECT/buildroot/source \
     O="${CLEAN_OUT}" \
     BR2_EXTERNAL=/mnt/d/DOWN/PROJECT/buildroot/down-external \
     down_qemu_aarch64_defconfig
make -C "${CLEAN_OUT}" BR2_EXTERNAL=/mnt/d/DOWN/PROJECT/buildroot/down-external
```

Override toolchain paths for standalone workspace builds via `DOWN_BUILDROOT_OUT` or `BUILDROOT_OUT` (default `${HOME}/DOWN-BUILDS/qemu-aarch64`), or validate/export variables with [`scripts/setup-cross-env.sh`](scripts/setup-cross-env.sh).

## Verification Status

### Automated & Workspace Verification (Post-Remediation Baseline)

- **Formatting, Clippy & Workspace Unit/Integration Tests (Host)**: `cargo fmt --all -- --check` passed; `cargo clippy --workspace --offline --locked --all-targets -- -D warnings` passed across all crates; `138/138` workspace tests passed both serially (`--test-threads=1`) and in parallel (`30` in `down-runtime`, `20` lib + `1` bin + `5` integration in `down-logd`, `2` in `down-info`, `37` lib + `15` integration in `down-svcmgr`, `23` lib + `1` bin + `4` integration in `down-healthd`), with `RUSTFLAGS="-D warnings"` and zero external crates in `cargo tree --workspace --offline`.
- **Clean & Incremental Buildroot ARM64 Builds**: Reproducible clean build from `down_qemu_aarch64_defconfig` (`O=/tmp/down-br2-clean`, exit `0`) and incremental [`build-down.sh`](down-system/scripts/build-down.sh) build (exit `0`) both produce matching `rootfs.ext4` images and ARM64 PIE executables.
- **QEMU ARM64 Runtime Verification (`Linux 6.18.7`, glibc `2.44`)**:
  - Verified disposable live boot (`-m 256M`, `MemTotal 243,260 kB`) under BusyBox PID 1 (`/proc/1/comm` == `init`, `/sbin/init -> ../bin/busybox`), `/sys/fs/cgroup` mounted `cgroup2` (`nosuid,nodev,noexec`), `down-svcmgr` isolated in `/sys/fs/cgroup/down/manager` (`893 kB` `Pss`, `2,148 kB` `VmRSS`, `Threads: 1`), `down-logd` supervised in `/sys/fs/cgroup/down/services/down-logd` (`CooperativeRoot`, `571 kB` `Pss`, `1,764 kB` `VmRSS`), `down-healthd` reporting `STATE=HEALTHY` (`655 kB` `Pss`, `1,756 kB` `VmRSS`), `S20down-healthd` restart + stale PID start recovery, live `ctl reload` preserving `down-logd` PID and isolating rejected manifests, live `VerifiedConfined` (`USER=nobody`, `NoNewPrivs=1`, zero capabilities) `cgroup.kill` destroying `setsid()`-escaped descendants cleanly to `Stopped` with zero lingering cgroup/processes, `down-logd` bounded `.log`/`.log.1` rotation + unexpected non-root file owner fail-closed refusal without `chmod`/write, fail-closed `CooperativeRoot` `Quarantined` behavior (`MISSING_CGROUP_FOR_CONTAINED_META`) when restarting `S15down-svcmgr` mid-boot, and clean `poweroff` (`0`).
  - Prior Milestone 3.3.3D verification also covered the extended `A–AD` QEMU containment & capability security matrix (`setpgid`/orphan subtree `cgroup.kill` + `rmdir` + socket reclaim, ancestor write/unshare/capset/mount rejections, fork storm, 20 cycles, `tmpfs` Cases V/W, live `SIGKILL down-svcmgr` recovery Cases AB/AD, and `DisabledFallbackPhase1` Case P).
- **Buildroot & Init/RootFS Verification ([`tests/test-init-scripts.sh`](tests/test-init-scripts.sh) & `verify-milestone-*.sh`)**: [`test-init-scripts.sh`](tests/test-init-scripts.sh) (`9/9`) and all five milestone scripts ([`3.2`](tests/verify-milestone-3.2.sh), [`3.3.2B`](tests/verify-milestone-3.3.2B.sh), [`3.3.3A`](tests/verify-milestone-3.3.3A.sh), [`3.3.3B`](tests/verify-milestone-3.3.3B.sh), [`3.3.3D`](tests/verify-milestone-3.3.3D.sh)) pass cleanly.

## Known Limitations

- Host Rust `1.101.0` (`rustc`/`cargo` with `aarch64-unknown-linux-gnu`) must be installed on the build machine (`$HOME/.cargo/bin`); Buildroot's `cargo-package` (`host-rust-bin 1.99.1`) was intentionally avoided (see [ADR-0001](docs/decisions/0001-down-system-buildroot-packaging.md)).
- Buildroot build artifacts default to `${DOWN_BUILDROOT_OUT:-${BUILDROOT_OUT:-${HOME}/DOWN-BUILDS/qemu-aarch64}}` in WSL ext4 outside the Windows NTFS workspace for build performance and Linux symlink fidelity.
- `down-runtime` syscall bindings currently target `aarch64` and `x86_64` Linux ABIs explicitly (`system/down-runtime/src/ffi.rs`); adding another target architecture later requires adding and asserting its `EpollEvent` / struct layout.
- `down-svcmgr` currently runs Stage 1 cgroup v2 process containment (`cgroup.procs`/`cgroup.kill`/`cgroup.events`) with zero controller limits active; `cpu.max` (`CONFIG_CFS_BANDWIDTH`) and `pids.max` (`CONFIG_CGROUP_PIDS`) require future kernel config additions, and `down-logd` currently runs under `USER=root` (`CooperativeRoot`) so mid-boot `S15down-svcmgr restart` leaves `down-logd` fail-closed `Quarantined` until non-root migration or explicit `RESET`; non-root migration and cgroup resource limits remain separate follow-on work.
- Physical target / embedded SoC / TV hardware (including Xiaomi TV devices) has **not** been tested; all runtime claims apply strictly to QEMU ARM64 `virt` (`cortex-a53`).
- `down-logd` provides bounded single-backup rotation (`/var/log/down.log` + `.1`, `256 KiB` each / `512 KiB` total); minimal Linux `6.18.7` defaults `net.unix.max_dgram_qlen` to `10`.
- `down-healthd` monitors genuine kernel/proc/IPC telemetry (`/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/proc/loadavg`, `/proc/<pid>/*`, `svcmgr.sock`, `log.sock`) and does not fabricate unavailable hardware sensors (`/sys/class/thermal` and `/sys/class/hwmon` are empty on QEMU `virt`). Cgroup v2 memory telemetry (`memory.current`/`memory.high`/`memory.max`) and `down-init` remain unimplemented.

## Next Development Milestone

- **Milestone 3.3.4B (Pending M3.3.4A Approval — Not Started)**: Implement `down-init` per [`down-init.md`](docs/architecture/down-init.md) & [ADR-0005](docs/decisions/0005-down-init-architecture.md), validate gated `init=/usr/bin/down-init` QEMU coexistence (`Q1–Q11`) with BusyBox rollback verification, followed by cgroup Stage 2/3 accounting/limits and non-root daemon migration.
