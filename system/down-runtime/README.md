# down-runtime

Shared core Rust runtime foundation crate (`down-runtime v0.1.0`, `edition = "2024"`) for **DOWN OS** userspace utilities and future core services.

## Design Goals

- **Zero external crates**: Empty `[dependencies]` in `Cargo.toml`; offline-reproducible with `cargo ... --offline --locked`.
- **Direct glibc FFI (`src/ffi.rs`)**: Calls Linux kernel interfaces (`epoll`, `timerfd`, `signalfd`, `AF_UNIX`, `SO_PEERCRED`, `SO_PASSCRED`/`SCM_CREDENTIALS`, `fcntl`) directly through `extern "C"` bindings against target glibc (`2.44`), verified by compile-time layout/offset assertions for both `aarch64` and `x86_64`.
- **Single-threaded event-driven model**: No Tokio, async runtime, or background worker thread pools.
- **Explicit error handling**: Uses `DownError` and `Result<T>` without panic-driven control flow.

## Module Responsibilities & Public API

| Module | Responsibilities | Key Public Types & Functions |
| :--- | :--- | :--- |
| `error` | Common error type and `io::Error` conversion | `DownError`, `Result<T>` (`Display`, `std::error::Error`, `From<io::Error>`) |
| `config` | Bounded strict `KEY=VALUE` configuration parsing | `DEFAULT_MAX_CONFIG_BYTES` (`65536`), `ConfigOptions`, `KeyValueConfig` (`parse_str`, `parse_file`, `get`, `get_u64`, `get_bool`, `len`, `iter`) |
| `event` | Non-blocking `epoll`, `timerfd`, and `signalfd` event primitives | `EventMask`, `EpollEvent`, `Epoll`, `TimerFd`, `SignalSet`, `SignalMaskGuard`, `SignalFd`, `SignalInfo`, `signals` |
| `ipc` | Bounded `AF_UNIX` `SOCK_SEQPACKET` & `SOCK_DGRAM` sockets + kernel credentials | `MAX_UNIX_PATH_LEN` (`107`), `DEFAULT_MAX_MSG_BYTES` (`4096`), `PeerCredentials`, `UnixSeqpacketListener`, `UnixSeqpacketStream` (`SO_PEERCRED`), `UnixDgramSocket` (`SO_PASSCRED` / `SCM_CREDENTIALS`), clean `Drop` unlink |
| `notify` | Lifecycle readiness/watchdog datagram notifications (`NOTIFY_SOCKET`) | `NOTIFY_ENV_VAR`, `DEFAULT_NOTIFY_SOCKET`, `NotifyState` (`Ready`, `Stopping`, `Watchdog`), `send_notify`, `notify_ready`, `notify_stopping`, `notify_watchdog`, `NotifyReceiver` |
| `sysinfo` | Reusable `/proc`, `/sys`, device-tree, and `/etc/os-release` parsers | `MemInfo`, `CpuStat`, `UptimeInfo`, `LoadAvg`, `ProcStatus`, `OsReleaseInfo`, `read_meminfo`, `read_cpu_stat`, `read_uptime`, `read_loadavg`, `read_proc_status`, `read_self_status`, `read_os_release`, `read_hostname`, `read_kernel_version`, `read_machine_model`, `read_cpu_summary` |
| `ffi` (private) | Verified glibc `2.44` ABI types and syscalls | Compile-time `size_of` / `align_of` / `offset_of` checks covering `EpollEvent` (`aarch64` `#[repr(C)]` 16 B vs. `x86_64` `#[repr(C, packed)]` 12 B), `TimeSpec`, `ITimerSpec`, `SignalfdSiginfo`, `SockAddrUn`, `UCred`, `MsgHdr`, `CMsgHdr` |

## Error Handling

All fallible APIs return `down_runtime::Result<T>` (`std::result::Result<T, DownError>`):

- `DownError::Io(io::Error)` — OS/syscall/file errors (`From<io::Error>` preserves raw errno context).
- `DownError::Config { line, message }` — malformed syntax, missing delimiter, unclosed quotes, duplicate keys (when disallowed).
- `DownError::LimitExceeded { what, actual, limit }` — oversized configs, socket paths (`> 107` bytes), or IPC messages.
- `DownError::InvalidInput(&'static str)` — invalid arguments (for example zero durations passed incorrectly or truncated/empty messages).
- `DownError::MissingCredential(&'static str)` — missing kernel-supplied `SCM_CREDENTIALS` ancillary control message.
- `DownError::Parse { source, detail }` — malformed kernel `/proc` entries.

## Security Model for Unix Credentials

- Connected streams (`UnixSeqpacketStream::peer_credentials`) query `SO_PEERCRED` (`getsockopt`) directly from the kernel.
- Datagram receivers (`UnixDgramSocket::enable_passcred` + `recv_authenticated`) enable `SO_PASSCRED` and parse `SCM_CREDENTIALS` ancillary messages via `recvmsg()`. Payloads containing PID/UID/GID strings are never trusted for authentication.

## Build & Testing

Run from workspace root (`/mnt/d/DOWN/PROJECT` in WSL):

```bash
# Host unit tests (20 tests in down-runtime + 2 in down-info)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked

# Cross-compile workspace for DOWN OS ARM64 target
RUSTFLAGS="-D warnings" cargo build --release --offline --locked --target aarch64-unknown-linux-gnu --workspace

# Inspect dependency graph (only internal crates, 0 external deps)
cargo tree --workspace --offline

# Build complete DOWN OS ARM64 rootfs via Buildroot BR2_EXTERNAL
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
```

Cross-compilation uses workspace [`.cargo/config.toml`](file:///D:/DOWN/PROJECT/.cargo/config.toml) (and inside Buildroot, explicit `$(TARGET_CC)` + `--sysroot=$(STAGING_DIR)` env vars set by `down-system.mk`) so `aarch64-linux-gcc` links binaries against Buildroot's ARM64 glibc `2.44` sysroot.

## Measured Artifacts (Milestone 3.3.1A)

- `cargo tree --workspace --offline`: `down-info v0.1.0 -> down-runtime v0.1.0` (0 external dependencies).
- Workspace ARM64 release library (`target/aarch64-unknown-linux-gnu/release/libdown_runtime.rlib`): `504,802` bytes.
- Buildroot target executable (`/usr/bin/down-info`, stripped ARM64 PIE ELF linking `down-runtime`): `320,136` bytes (`text=305265, data=10328, bss=200`), dynamic `NEEDED`: `libgcc_s.so.1`, `libc.so.6`.
- QEMU ARM64 (`Linux 6.18.7`, glibc `2.44`) runtime test execution: `20/20` `down-runtime` tests passed (`--test-threads=1`), plus `down-info` live execution passed.
