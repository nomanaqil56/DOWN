# down-system (`down-info`)

Native Rust userspace system information utility for **DOWN OS** (`aarch64`), packaged in Buildroot via [`buildroot/down-external/package/down-system/`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-system/down-system.mk).

## Layout

```text
down-system/
├── Cargo.toml
├── Cargo.lock
├── .cargo/
│   └── config.toml
├── src/
│   └── main.rs
├── scripts/
│   └── build-down.sh
└── README.md
```

## Implemented Functionality

`down-info` uses only the Rust standard library (`edition = "2024"`) with zero external crate dependencies and reads live kernel and OS interfaces:

- **OS Identity & Release**: `NAME`, `PRETTY_NAME`, `ID`, `VERSION_ID`, `VERSION`, and `ID_LIKE` from `/etc/os-release` (fallback `/usr/lib/os-release`)
- **Hostname**: `/proc/sys/kernel/hostname` (fallback `/etc/hostname`)
- **Kernel Version**: `/proc/sys/kernel/ostype` and `/proc/sys/kernel/osrelease`
- **CPU Architecture**: `std::env::consts::ARCH` (`aarch64`)
- **CPU Model & Cores**: `/proc/cpuinfo` (`model name`, `Hardware`, `CPU implementer`, `CPU architecture`, `CPU part`, core count), `/proc/device-tree/cpus/cpu@0/compatible` (fallback `/sys/firmware/devicetree/base/...`), and `/sys/devices/system/cpu/online`
- **Machine Model**: `/proc/device-tree/model` (when present)
- **Memory**: `MemTotal` and `MemAvailable` from `/proc/meminfo`
- **Uptime**: `/proc/uptime`

Missing or malformed fields fall back cleanly to `Unavailable`.

## Buildroot Package & Cross-Compilation

Buildroot integrates `down-system` natively via `BR2_EXTERNAL` (`buildroot/down-external`, `BR2_PACKAGE_DOWN_SYSTEM=y`):

- **Source Integration**: `DOWN_SYSTEM_SITE_METHOD = local` syncs `down-system/` (excluding `target/` and `overlay/`) directly into Buildroot's build directory.
- **Compiler & Sysroot**: Invokes host Rust `1.101.0` (`--release --offline --locked --target aarch64-unknown-linux-gnu`) with Buildroot's `$(TARGET_CC)` (`aarch64-buildroot-linux-gnu-gcc` `15.3.0`) and `--sysroot=$(STAGING_DIR)`.
- **Release Profile**: Preserves `Cargo.toml` settings (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`), producing a `320,136`-byte dynamically linked ARM64 PIE executable (`/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, `libc.so.6`).
- **Standalone Local Builds**: `.cargo/config.toml` remains configured for direct `cargo build` testing inside `down-system/`.

## Build & Verification

Run from Ubuntu WSL:

```bash
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
/mnt/d/DOWN/PROJECT/tests/verify-milestone-3.2.sh
```

`build-down.sh` validates the environment, Rust `1.101.0`, ARM64 cross-toolchain, and `BR2_EXTERNAL`, runs unit tests (`8` tests in `src/main.rs`), compiles and installs `down-system` through Buildroot (`down-system-rebuild` / `down-system`, `-j6`), builds `rootfs.ext4`, and verifies `/usr/bin/down-info` and `/etc/os-release` inside `rootfs.ext4` via `debugfs`.
