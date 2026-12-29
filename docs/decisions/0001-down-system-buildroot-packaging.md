# ADR-0001: Native Buildroot Packaging Architecture for `down-system`

- **Status**: Accepted
- **Date**: 2026-12-29
- **Milestone**: 3.2 — `BR2_EXTERNAL` Integration and OS Release Identity

## Context

In Milestone 3.1, `down-info` (`down-system/`) was cross-compiled outside Buildroot and copied into the root filesystem as a prebuilt executable via `BR2_ROOTFS_OVERLAY`. Milestone 3.2 replaces that prebuilt binary dependency with a native Buildroot external tree (`buildroot/down-external/`, `BR2_EXTERNAL` name `DOWN`) so Buildroot controls configuration, compilation from `down-system/src/main.rs`, and installation into `/usr/bin/down-info`.

The existing environment has:
- Buildroot `2026.11` with an already-built ARM64 glibc `2.44` cross-toolchain (`aarch64-buildroot-linux-gnu-gcc` `15.3.0`) and sysroot at `/home/down/DOWN-BUILDS/qemu-aarch64`.
- Preinstalled Rust `1.101.0` (`rustc` and `cargo`) with the `aarch64-unknown-linux-gnu` target on the WSL build host.
- `down-system/Cargo.toml` targeting Rust `edition = "2024"`, zero third-party crate dependencies, and a size-optimized release profile (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`).

## Options Evaluated

### Option 1: Buildroot `cargo-package` (`package/pkg-cargo.mk`)

Using `$(eval $(cargo-package))` with `select BR2_PACKAGE_HOST_RUSTC`:
- **Pros**: Built-in Cargo macro and automatic crate vendoring during tarball downloads (`support/download/cargo-post-process`).
- **Cons observed in Buildroot `2026.11`**:
  1. `pkg-cargo.mk` unconditionally depends on `host-rustc`. `package/rust-bin/rust-bin.mk` pins `RUST_BIN_VERSION = 1.99.1` (older than the host's `1.101.0`) and is not cached in `dl/`, which would download hundreds of megabytes of duplicate toolchain archives (or build LLVM + `rustc` from source if `host-rust` were chosen).
  2. `PKG_CARGO_ENV` overrides `[profile.release]` in `Cargo.toml` (`CARGO_PROFILE_RELEASE_OPT_LEVEL="2"`, `CARGO_PROFILE_RELEASE_LTO="false"`, `CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16"` derived from global `.config` settings), discarding `opt-level = "z"`, `lto = true`, and `codegen-units = 1`, while passing `__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS="nightly"` and `-Z target-applies-to-host`.
  3. Buildroot's Cargo vendoring post-process hooks target downloaded release tarballs rather than a local source workspace (`SITE_METHOD = local`), and `down-system` currently uses only the Rust standard library.

### Option 2: Buildroot `generic-package` (`package/pkg-generic.mk`) in `BR2_EXTERNAL`

Using `$(eval $(generic-package))` in `buildroot/down-external/package/down-system/down-system.mk`:
- Uses `DOWN_SYSTEM_SITE_METHOD = local` with `DOWN_SYSTEM_OVERRIDE_SRCDIR_RSYNC_EXCLUSIONS = --exclude target --exclude overlay`, so Buildroot syncs directly from `down-system/` into its own build directory without duplicating source files.
- Uses Buildroot's `$(TARGET_CC)` and `$(STAGING_DIR)` sysroot via Cargo target environment overrides (`CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER`, `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS`), invoking the host's preinstalled Rust `1.101.0` (`--release --offline --locked`) without rebuilding or downloading a second Rust toolchain.
- Preserves `[profile.release]` from `down-system/Cargo.toml` and lets Buildroot manage Kconfig selection (`BR2_PACKAGE_DOWN_SYSTEM`), incremental rebuilds (`down-system-rebuild`), target installation (`$(INSTALL) -D -m 0755`), and rootfs permissions (`DOWN_SYSTEM_PERMISSIONS`).

## Decision

Select **Option 2 (`generic-package` inside `BR2_EXTERNAL` `DOWN`)** for `down-system`.

## Consequences

- **Benefits**:
  - Zero duplicate source files and zero prebuilt executable in the repository.
  - Zero unnecessary toolchain downloads or rebuilds; reuses both Buildroot GCC `15.3.0` + glibc sysroot and host Rust `1.101.0`.
  - Preserves `[profile.release]` size optimizations (`320,136`-byte stripped ARM64 PIE binary).
  - Supports native Buildroot workflows (`make down-system`, `make down-system-rebuild`, `make down_qemu_aarch64_defconfig`).
- **Requirements / Trade-offs**:
  - The build environment must provide host `rustc` and `cargo` (`>= 1.85` for `edition = "2024"`) with the `aarch64-unknown-linux-gnu` target installed; `down-system/scripts/build-down.sh` and `down-system.mk` validate this explicitly.
  - Revisit `cargo-package` (or offline vendoring) if `down-system` later introduces external crates.io dependencies or when Buildroot's `host-rust-bin` version supersedes the host toolchain and is cached in `dl/`.
