# DOWN OS

DOWN OS is an independent, lightweight, Linux-based operating system designed primarily for television and embedded devices, with Rust as its primary userspace language and Buildroot for root filesystem assembly.

## Current Baseline (Milestone 3.3.3A)

- **Target Architecture**: ARM64 / AArch64 (`qemu-aarch64` `virt`, `cortex-a53`)
- **Kernel**: Linux `6.18.7`
- **OS Build System**: Buildroot `2026.11` (`BR2_EXTERNAL` tree `DOWN` + `down_qemu_aarch64_defconfig`, glibc `2.44`)
- **Rust Toolchain**: `rustc` / `cargo` `1.101.0` (`aarch64-unknown-linux-gnu`)
- **Shared Core Runtime**: [`down-runtime`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) (`system/down-runtime/`, zero external dependencies, direct glibc `2.44` FFI)
- **Central Logging Daemon**: [`down-logd`](file:///D:/DOWN/PROJECT/system/down-logd/README.md) (`system/down-logd/`, supervised via `/etc/down/services/down-logd.service` + `/etc/down/logd.conf`, listening on `/run/down/log.sock`, appending to `/var/log/down.log`)
- **Service Manager & Supervisor**: [`down-svcmgr`](file:///D:/DOWN/PROJECT/system/down-svcmgr/README.md) (`system/down-svcmgr/`, started by BusyBox `/etc/init.d/S15down-svcmgr`, exposing `/run/down/svcmgr.sock` and `/run/down/notify.sock`, built-in `down-svcmgr ctl` client; BusyBox `/sbin/init` preserved as PID 1)
- **System Health Monitor**: [`down-healthd`](file:///D:/DOWN/PROJECT/system/down-healthd/README.md) (`system/down-healthd/`, started by BusyBox `/etc/init.d/S20down-healthd` + `/etc/down/healthd.conf`, exposing `/run/down/healthd.sock`, built-in `down-healthd ctl` client, rate-limited `down-logd` alerts)
- **Native Userspace Utility**: [`down-info`](file:///D:/DOWN/PROJECT/down-system/src/main.rs) linking `down-runtime`, built natively by Buildroot package `down-system` and installed to `/usr/bin/down-info`
- **OS Release Identity**: `/usr/lib/os-release` (symlinked at `/etc/os-release`) reporting `DOWN OS` (`ID=down`, `VERSION_ID="0.1.0"`, `ID_LIKE=buildroot`)
- **Deferred Work Status**: `down-logd` log rotation, cgroup v2 process-tree containment, automatic post-`execve()` service restarts, and `down-init` remain deferred to subsequent Milestone 3.3.3 stages and are **not** yet implemented

## Repository Layout

- `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml` — Root Cargo workspace (`system/down-runtime`, `system/down-logd`, `system/down-svcmgr`, `system/down-healthd`, `down-system`), size-optimized `[profile.release]`, and ARM64 cross-linker/sysroot configuration
- `system/down-runtime/` — Shared Rust runtime crate (`error`, `config` incl. `O_NOFOLLOW`, `event`, `ipc` incl. `probe_connect`, `notify`, `sysinfo` incl. `ProcStatTimes`, `smaps_rollup` `Pss`, swap fields, monotonic clock & `CLK_TCK`, private verified `ffi`)
- `system/down-logd/` — Centralized single-threaded logging daemon (`config`, `protocol`, `storage`, `daemon`, integration tests)
- `system/down-svcmgr/` — Single-threaded service manager and process supervisor (`manifest`, `graph`, `state`, `process`, `timer`, `notify`, `ipc`, `manager`, `sys`, `main`, unit & integration tests)
- `system/down-healthd/` — Single-threaded health monitoring daemon (`config`, `telemetry`, `eval`, `svcmgr_client`, `logger`, `ipc`, `daemon`, `sys`, `main`, unit & integration tests)
- `buildroot/down-external/` — Version-controlled Buildroot `BR2_EXTERNAL` tree (`DOWN`):
  - `external.desc`, `Config.in`, `external.mk` — external tree registration, Kconfig, and shared `DOWN_RUST_WORKSPACE_SITE` + `DOWN_BUILD_RUST_PACKAGE` helper
  - `configs/down_qemu_aarch64_defconfig` — reproducible QEMU ARM64 `virt` defconfig (`BR2_PACKAGE_DOWN_SYSTEM=y`, `BR2_PACKAGE_DOWN_LOGD=y`, `BR2_PACKAGE_DOWN_SVCMGR=y`, `BR2_PACKAGE_DOWN_HEALTHD=y`)
  - `package/down-system/`, `package/down-logd/`, `package/down-svcmgr/`, `package/down-healthd/` — native Buildroot packages compiling workspace binaries from source
  - `board/qemu-aarch64/` — `rootfs-overlay/` (`/usr/lib/os-release`, `/etc/down/logd.conf`, `/etc/down/healthd.conf`, `/etc/down/services/down-logd.service`, `/etc/init.d/S15down-svcmgr`, `/etc/init.d/S20down-healthd`) and `post-build.sh`
- `buildroot/source/` — upstream Buildroot `2026.11` checkout (excluded from Git via `.gitignore`, kept unmodified)
- `down-system/` — Rust `down-info` crate (`Cargo.toml`, `.cargo/config.toml`, `src/main.rs`) and reproducible build script (`scripts/build-down.sh`)
- `docs/architecture/` & `docs/decisions/` — Core services specifications (including [`health-monitoring.md`](file:///D:/DOWN/PROJECT/docs/architecture/health-monitoring.md)), [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md), [ADR-0002](file:///D:/DOWN/PROJECT/docs/decisions/0002-core-services-architecture.md), [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md)
- `tests/` — Automated verification suites ([`verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh), [`verify-milestone-3.3.2B.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.2B.sh), [`verify-milestone-3.3.3A.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.3A.sh))
- `configs/`, `kernel/`, `hal/`, `services/`, `shell/`, `graphics/`, `applications/` — Modular DOWN OS architecture directories

## `BR2_EXTERNAL`, Cargo Workspace & Native Package Architecture

- **Package Selection**: `BR2_PACKAGE_DOWN_SYSTEM=y` (`down-info`), `BR2_PACKAGE_DOWN_LOGD=y` (`down-logd`), `BR2_PACKAGE_DOWN_SVCMGR=y` (`down-svcmgr`), and `BR2_PACKAGE_DOWN_HEALTHD=y` (`down-healthd`) under `External options -> DOWN OS packages`.
- **Packaging Mechanism**: `generic-package` in [`down-system.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-system/down-system.mk), [`down-logd.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-logd/down-logd.mk), [`down-svcmgr.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-svcmgr/down-svcmgr.mk), and [`down-healthd.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-healthd/down-healthd.mk) using shared `DOWN_RUST_WORKSPACE_SITE`, `DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS`, and `DOWN_BUILD_RUST_PACKAGE` from [`external.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/external.mk). Buildroot compiles offline via host Rust `1.101.0` linked against `$(TARGET_CC)` (`aarch64-buildroot-linux-gnu-gcc` `15.3.0`) and `$(STAGING_DIR)` sysroot, preserving workspace `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`). See [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md), [ADR-0002](file:///D:/DOWN/PROJECT/docs/decisions/0002-core-services-architecture.md), and [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md).
- **OS Release Identity & Boot Integration**: `rootfs-overlay/usr/lib/os-release` replaces Buildroot's default `/usr/lib/os-release` (`/etc/os-release -> ../usr/lib/os-release`), while `/etc/init.d/S15down-svcmgr` and `/etc/init.d/S20down-healthd` start `down-svcmgr` (`down-logd`) and `down-healthd` in order under BusyBox `/sbin/init` PID 1 and `post-build.sh` normalizes target file/directory permissions.
- **Dynamic Linking & Measured Sizes**:
  - `/usr/bin/down-info`: `320,136` bytes stripped ARM64 PIE ELF (`text=305305, data=10328, bss=200`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
  - `/usr/bin/down-logd`: `299,656` bytes stripped ARM64 PIE ELF (`text=284077, data=9896, bss=232`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
  - `/usr/bin/down-svcmgr`: `504,472` bytes stripped ARM64 PIE ELF (`text=483057, data=17808, bss=256`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
  - `/usr/bin/down-healthd`: `389,784` bytes stripped ARM64 PIE ELF (`text=372971, data=11472, bss=256`), dynamically linking `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`.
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

### Automated & Workspace Verification (Milestone 3.3.3A)

- **Formatting & Workspace Unit/Integration Tests (Host)**: `cargo fmt --all -- --check` passed; `88/88` tests passed (`28` in `down-runtime`, `7` lib + `1` bin + `4` integration in `down-logd`, `2` in `down-info`, `25` unit + `7` integration in `down-svcmgr`, `10` unit + `1` bin + `3` subprocess integration in `down-healthd`), with `RUSTFLAGS="-D warnings"` and `cargo tree --workspace --offline` confirming zero external crates.
- **QEMU ARM64 Runtime Verification (`Linux 6.18.7`, glibc `2.44`)**:
  - Booted rebuilt rootfs on temporary image copy, verified `/proc/1/comm` == `init` (BusyBox PID 1 preserved), verified `S15down-svcmgr` -> `S20down-healthd` startup ordering (`MemAvailable: 97,824 kB`), `down-healthd ctl ping|summary|metrics|procs` across boot (`SAMPLE_COUNT=1`) and `10s` sampling interval (`SAMPLE_COUNT=2`, `CPU_STATUS=VALID`, `CPU_TOTAL_PCT=3.5`, `MEM_USED_PCT=14.7`, `SWAP_AVAILABLE=false`, `LOGD_STATUS=AVAILABLE`, `SVCMGR_STATUS=AVAILABLE`, per-process `down-healthd` `706 kB Pss` / `1,932 kB VmRSS`, `down-svcmgr` `753 kB Pss`, `down-logd` `549 kB Pss`, `0` idle CPU ticks across 5s and `< 1` tick on sampling+query).
  - Verified `/etc/init.d/S20down-healthd` stop/start lifecycle logging cleanly to `/var/log/down.log`, degraded/critical escalation (`SVCMGR_STATUS=UNAVAILABLE`, `SVCMGR_REASON=socket_not_found`, rate-limited log suppression) on an isolated instance, and clean `poweroff` (`Stopping down-healthd: OK`, `Stopping down-svcmgr: OK`, `QEMU_EXIT_CODE=0`).
- **Buildroot & RootFS Verification ([`tests/verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh), [`tests/verify-milestone-3.3.2B.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.2B.sh), [`tests/verify-milestone-3.3.3A.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.3A.sh))**: All `5/5` Milestone 3.2, `5/5` Milestone 3.3.2B, and `5/5` Milestone 3.3.3A automated checks pass alongside `build-down.sh` rootfs verification.

## Known Limitations

- Host Rust `1.101.0` (`rustc`/`cargo` with `aarch64-unknown-linux-gnu`) must be installed on the build machine (`$HOME/.cargo/bin`); Buildroot's `cargo-package` (`host-rust-bin 1.99.1`) was intentionally avoided (see [ADR-0001](file:///D:/DOWN/PROJECT/docs/decisions/0001-down-system-buildroot-packaging.md)).
- Buildroot build artifacts reside in WSL ext4 (`/home/down/DOWN-BUILDS/qemu-aarch64`) outside the Windows NTFS workspace for build performance and Linux symlink fidelity.
- `down-runtime` syscall bindings currently target `aarch64` and `x86_64` Linux ABIs explicitly (`system/down-runtime/src/ffi.rs`); adding another target architecture later requires adding and asserting its `EpollEvent` / struct layout.
- `down-svcmgr` currently enforces conservative Phase 1 post-`execve()` quarantine (`[PROCESS_TREE_UNVERIFIED_PHASE1]`, retaining `.meta` and any `MANAGED_SOCKET`) because `-pgid` and `PR_SET_CHILD_SUBREAPER` cannot prove `setsid()`/`setpgid()` descendant termination; unattended post-`execve()` restarts and socket reclamation await verified cgroup v2 containment in Milestone 3.3.3.
- `down-logd` currently provides bounded append-only file output (`/var/log/down.log`, `max_file_bytes = 512 KiB`) without ring-buffer tail RPC or multi-file rotation; minimal Linux `6.18.7` defaults `net.unix.max_dgram_qlen` to `10`.
- `down-healthd` monitors genuine kernel/proc/IPC telemetry (`/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/proc/loadavg`, `/proc/<pid>/*`, `svcmgr.sock`, `log.sock`) and does not fabricate unavailable hardware sensors (`/sys/class/thermal` and `/sys/class/hwmon` are empty on QEMU `virt`). Cgroup v2 memory telemetry (`memory.current`/`memory.high`/`memory.max`), log rotation, and `down-init` remain unimplemented.

## Next Development Milestone

- **Milestone 3.3.3B+**: Log rotation, cgroup v2 process-tree containment, & gated `down-init` Coexistence testing (`init=/usr/bin/down-init`) with BusyBox rollback verification.
