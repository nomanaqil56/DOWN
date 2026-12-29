# down-system (`down-info`)

Native Rust userspace system information utility for **DOWN OS** (`aarch64`).

## Layout

```text
down-system/
├── Cargo.toml
├── Cargo.lock
├── .cargo/
│   └── config.toml
├── src/
│   └── main.rs
├── overlay/
│   └── usr/
│       └── bin/
│           └── down-info
├── scripts/
│   ├── build-down.sh
│   └── post-build.sh
└── README.md
```

## Implemented Functionality

`down-info` uses only the Rust standard library (`edition = "2024"`) with zero external crate dependencies and reads live kernel/system interfaces:

- **OS Identity**: `DOWN OS` (`down-info v0.1.0`)
- **Hostname**: `/proc/sys/kernel/hostname` (fallback `/etc/hostname`)
- **Kernel Version**: `/proc/sys/kernel/ostype` and `/proc/sys/kernel/osrelease`
- **CPU Architecture**: `std::env::consts::ARCH` (`aarch64`)
- **CPU Model & Cores**: `/proc/cpuinfo` (`model name`, `Hardware`, `CPU implementer`, `CPU architecture`, `CPU part`, core count), `/proc/device-tree/cpus/cpu@0/compatible` (fallback `/sys/firmware/devicetree/base/...`), and `/sys/devices/system/cpu/online`
- **Machine Model**: `/proc/device-tree/model` (when present)
- **Memory**: `MemTotal` and `MemAvailable` from `/proc/meminfo`
- **Uptime**: `/proc/uptime`
- **OS Release**: `PRETTY_NAME`, `ID`, and `VERSION_ID` from `/etc/os-release` (fallback `/usr/lib/os-release`)

Missing or malformed fields fall back cleanly to `Unavailable`.

## Cross-Compilation Configuration

`.cargo/config.toml` configures Cargo for the Buildroot ARM64 glibc toolchain:

- **Target**: `aarch64-unknown-linux-gnu`
- **Linker**: `/home/down/DOWN-BUILDS/qemu-aarch64/host/bin/aarch64-linux-gcc` (Buildroot GCC 15.3.0)
- **Sysroot**: `--sysroot=/home/down/DOWN-BUILDS/qemu-aarch64/host/aarch64-buildroot-linux-gnu/sysroot`
- **Release Profile**: `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"` (dynamically linked against `/lib/ld-linux-aarch64.so.1`, `libgcc_s.so.1`, and `libc.so.6`, producing a `320288`-byte stripped ARM64 ELF executable)

## Build & Test

Run from Ubuntu WSL:

```bash
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
```

`build-down.sh` sets the clean Linux `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, adding `~/.cargo/bin` only for Cargo), runs host unit tests (`6` tests in `src/main.rs`), builds the ARM64 release binary, verifies `file` and `readelf -d`, installs `overlay/usr/bin/down-info`, and runs `make -C /home/down/DOWN-BUILDS/qemu-aarch64 -j6 BR2_JLEVEL=6`.

`scripts/post-build.sh` runs via `BR2_ROOTFS_POST_BUILD_SCRIPT` to ensure `/usr/bin/down-info` has `0755` permissions inside `rootfs.ext4` when the overlay resides on WSL DrvFs (`/mnt/d`).
