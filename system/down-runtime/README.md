# down-runtime

Shared core Rust runtime foundation crate (`down-runtime v0.1.0`, `edition = "2024"`) for **DOWN OS** userspace utilities and future core services.

## Design Goals

- **Zero external crates**: Empty `[dependencies]` in `Cargo.toml`; offline-reproducible with `cargo ... --offline --locked`.
- **Direct glibc FFI (`src/ffi.rs`)**: Calls Linux kernel interfaces (`epoll`, `timerfd`, `signalfd`, `poll`, `AF_UNIX`, `SO_PEERCRED`, `SO_ERROR`, `SO_PASSCRED`/`SCM_CREDENTIALS`, `SO_TYPE`, `SO_DOMAIN`, `SO_ACCEPTCONN`, `getpeername`, `fcntl`, `openat`/`close`/`SYS_getdents64`) directly through `extern "C"` bindings against target glibc (`2.44`), verified by compile-time layout/offset assertions for both `aarch64` and `x86_64`.
- **Single-threaded event-driven model**: No Tokio, async runtime, or background worker thread pools.
- **Explicit error handling**: Uses `DownError` and `Result<T>` without panic-driven control flow.

## Module Responsibilities & Public API

| Module | Responsibilities | Key Public Types & Functions |
| :--- | :--- | :--- |
| `activation` | Pre-bound Unix socket activation (`LISTEN_*`) & `/proc/self/fd` validation | `MAX_MANAGED_SOCKETS` (`16`), `FIRST_ACTIVATED_FD` (`3`), `ActivatedSocketType`, `ExpectedSocket`, `ActivationOutcome`, `AdoptedSocket`, `ActivatedSockets`, `adopt_inherited_sockets`, `adopt_inherited_sockets_with` |
| `error` | Common error type and `io::Error` conversion | `DownError`, `Result<T>` (`Display`, `std::error::Error`, `From<io::Error>`) |
| `config` | Bounded strict `KEY=VALUE` configuration parsing (`O_NOFOLLOW`) | `DEFAULT_MAX_CONFIG_BYTES` (`65536`), `ConfigOptions`, `KeyValueConfig` (`parse_str`, `parse_file`, `parse_file_nofollow`, `get`, `get_u64`, `get_bool`, `len`, `iter`) |
| `event` | Non-blocking `epoll`, `timerfd`, and `signalfd` event primitives | `EventMask`, `EpollEvent`, `Epoll`, `TimerFd`, `SignalSet`, `SignalMaskGuard`, `SignalFd`, `SignalInfo`, `signals` |
| `ipc` | Bounded `AF_UNIX` `SOCK_SEQPACKET` & `SOCK_DGRAM` sockets + connection state | `MAX_UNIX_PATH_LEN` (`107`), `DEFAULT_MAX_MSG_BYTES` (`4096`), `PeerCredentials` (`validate`), `ConnectionState`, `ensure_socket_parent_dir`, `UnixSeqpacketListener` (`bind`, `bind_with_backlog`, `bind_with_mode`), `UnixSeqpacketStream` (`connect`, `connection_state`, `is_connected`, `finish_connect`, `peer_credentials`), `UnixDgramSocket` (`bind`, `bind_with_mode`, pre-bind `SO_PASSCRED` / `SCM_CREDENTIALS` sentinel checks) |
| `notify` | Lifecycle readiness/watchdog datagram notifications (`NOTIFY_SOCKET`) | `NOTIFY_ENV_VAR`, `DEFAULT_NOTIFY_SOCKET`, `NotifyState` (`Ready`, `Stopping`, `Watchdog`), `ReceivedNotify`, `send_notify`, `notify_ready`, `notify_stopping`, `notify_watchdog`, `NotifyReceiver` (`bind`, `bind_with_mode`) |
| `sysinfo` | Reusable `/proc`, `/sys`, device-tree, and `/etc/os-release` parsers | `MemInfo`, `CpuStat`, `UptimeInfo`, `LoadAvg`, `ProcStatus`, `OsReleaseInfo`, `read_meminfo`, `read_cpu_stat`, `read_uptime`, `read_loadavg`, `read_proc_status`, `read_self_status`, `read_os_release`, `read_hostname`, `read_kernel_version`, `read_machine_model`, `read_cpu_summary` |
| `ffi` (private) | Verified glibc `2.44` ABI types and syscalls | Compile-time `size_of` / `align_of` / `offset_of` checks covering `EpollEvent` (`aarch64` `#[repr(C)]` 16 B vs. `x86_64` `#[repr(C, packed)]` 12 B), `TimeSpec`, `ITimerSpec`, `SignalfdSiginfo`, `SockAddrUn`, `UCred`, `Iovec`, `MsgHdr`, `CMsgHdr`, `PollFd` |

## Socket Ownership & Cleanup Rules

- `UnixSeqpacketListener::bind` / `bind_with_backlog` / `bind_with_mode` and `UnixDgramSocket::bind` / `bind_with_mode` **never** unlink pre-existing filesystem entries before binding and never mutate process-wide `umask`. Mode enforcement uses pre-bind `fchmod(fd, mode)` (plus post-bind `symlink_metadata().is_socket()` + `set_permissions` when `mode` exposes group/other bits masked by `umask`). Existing sockets (active or stale), regular files, directories, and symlinks cause `bind(2)` to fail atomically with `AddrInUse` (`EADDRINUSE`), leaving existing entries untouched.
- **No automatic destructor unlinking**: Dropping or closing `UnixSeqpacketListener` or `UnixDgramSocket` closes **only** its kernel `OwnedFd` and intentionally leaves the bound socket path on disk. POSIX provides no race-free atomic "stat-and-unlink-if-inode-matches" syscall in userspace, so performing `symlink_metadata()` followed by `remove_file()` on `Drop` would introduce a TOCTOU race against path replacement.
- **Controlled service-manager lifecycle**: Filesystem socket paths under `/run/down` are managed explicitly by the controlling supervisor (`down-svcmgr`, under dedicated `root`-owned `/run/down` lifecycle setup/teardown) rather than implicit per-object destructors.

## Nonblocking `SOCK_SEQPACKET` Connection Lifecycle

`UnixSeqpacketStream::connect(path)` distinguishes four explicit states via `ConnectionState`:

- `ConnectionState::Connected`: `connect(2)` succeeded immediately (or via `EISCONN`); `is_connected()` is `true` and `send`/`send_bounded`/`recv`/`peer_credentials` are enabled.
- `ConnectionState::InProgress`: nonblocking `connect(2)` returned `EINPROGRESS`, `EALREADY`, or `EINTR`. Register `stream.as_fd()` in `Epoll` for `EventMask::OUT | EventMask::ERR | EventMask::HUP` and call `stream.finish_connect()`, which checks nonblocking readiness (`poll`), queries `getsockopt(SOL_SOCKET, SO_ERROR)`, rejects `POLLERR`, and verifies peer linkage via `getpeername(2)`.
- `ConnectionState::PendingRetry`: Linux `AF_UNIX` nonblocking `connect(2)` returned `EAGAIN` (typically a saturated listener backlog). Call `stream.finish_connect()` to retry `connect(2)` cleanly once backlog space drains.
- `ConnectionState::Failed`: connection completion failed; all further `finish_connect()` and I/O calls reject cleanly.

Calling `send`, `send_bounded`, `recv`, or `peer_credentials` while not `Connected` returns `Err(DownError::Io(...))` with `ErrorKind::NotConnected`.

```rust
use down_runtime::event::{Epoll, EpollEvent, EventMask};
use down_runtime::ipc::{ConnectionState, UnixSeqpacketStream};

let mut stream = UnixSeqpacketStream::connect(path)?;
match stream.connection_state() {
    ConnectionState::Connected => {}
    ConnectionState::InProgress => {
        let epoll = Epoll::new()?;
        epoll.add(
            stream.as_fd(),
            1,
            EventMask::OUT | EventMask::ERR | EventMask::HUP,
        )?;
        let mut events = [EpollEvent::default(); 4];
        while !stream.finish_connect()? {
            epoll.wait(&mut events, -1)?;
        }
    }
    ConnectionState::PendingRetry => {
        while !stream.finish_connect()? {
            // Backoff or wait on an Epoll TimerFd before retrying.
        }
    }
    ConnectionState::Failed => unreachable!(),
}
```

## Error Handling

All fallible APIs return `down_runtime::Result<T>` (`std::result::Result<T, DownError>`):

- `DownError::Io(io::Error)` — OS/syscall/file errors (`From<io::Error>` preserves raw errno context).
- `DownError::Config { line, message }` — malformed syntax, missing delimiter, unclosed quotes, duplicate keys (when disallowed).
- `DownError::LimitExceeded { what, actual, limit }` — oversized configs, socket paths (`> 107` bytes), or IPC messages.
- `DownError::InvalidInput(&'static str)` — invalid arguments (for example zero durations passed incorrectly or truncated/empty messages).
- `DownError::MissingCredential(&'static str)` — missing kernel-supplied `SCM_CREDENTIALS` ancillary control message.
- `DownError::Parse { source, detail }` — malformed kernel `/proc` entries.

## Security Model for Unix Credentials

- Connected streams (`UnixSeqpacketStream::peer_credentials`) query `SO_PEERCRED` (`getsockopt`) directly from the kernel once `Connected` and reject invalid sentinel values (`pid <= 0`, `uid == u32::MAX`, `gid == u32::MAX`).
- Datagram receivers (`UnixDgramSocket::bind(..., true)` / `enable_passcred` + `recv_authenticated`) enable `SO_PASSCRED` **before** `bind(2)` and parse `SCM_CREDENTIALS` ancillary messages via `recvmsg()`, rejecting `MSG_TRUNC`, `MSG_CTRUNC`, malformed/undersized control headers, and sentinel `ucred` values (`pid <= 0`, `uid == u32::MAX`, `gid == u32::MAX`). Payloads containing PID/UID/GID strings are never trusted for authentication.
- Activated services calling `down_runtime::activation::adopt_inherited_sockets()` validate `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`, verify kernel socket domain/type/`SO_ACCEPTCONN`/`SO_PASSCRED` across `[3, 3 + K)`, arm `FD_CLOEXEC=1` immediately, check `/proc/self/fd` across `[3 + K, u32::MAX]` with checked `close(dir_fd)`, and roll back `[3, 3 + K)` atomically on any failure.

## Build & Testing

Run from workspace root (`/mnt/d/DOWN/PROJECT` in WSL):

```bash
# Formatting check
cargo fmt --all -- --check

# Host unit & integration tests (all workspace crates)
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked

# Cross-compile workspace for DOWN OS ARM64 target
RUSTFLAGS="-D warnings" cargo build --release --offline --locked --target aarch64-unknown-linux-gnu --workspace

# Inspect dependency graph (only internal crates, 0 external deps)
cargo tree --workspace --offline

# Build complete DOWN OS ARM64 rootfs via Buildroot BR2_EXTERNAL
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
```

Cross-compilation uses workspace [`.cargo/config.toml`](../../.cargo/config.toml) (invoking [`scripts/down-aarch64-cc.sh`](../../scripts/down-aarch64-cc.sh), parameterizable via `DOWN_BUILDROOT_OUT` / `BUILDROOT_OUT`) and, inside Buildroot, explicit `$(TARGET_CC)` + `--sysroot=$(STAGING_DIR)` env vars set by `DOWN_BUILD_RUST_PACKAGE` in [`external.mk`](../../buildroot/down-external/external.mk).

## Measured Artifacts (Historical M3.3.1A Baseline & Current Size)

- `cargo tree --workspace --offline`: `down-info v0.1.0 -> down-runtime v0.1.0` (0 external dependencies).
- Workspace ARM64 release library (`target/aarch64-unknown-linux-gnu/release/libdown_runtime.rlib`): `579,548` bytes (`528,524` bytes in M3.3.1A).
- Buildroot target executable (`/usr/bin/down-info`, stripped ARM64 PIE ELF linking `down-runtime`): `320,136` bytes (`text=305297, data=10328, bss=200`), dynamic `NEEDED`: `libgcc_s.so.1`, `libc.so.6`.
- Current `down-runtime` host test suite: `30/30` passed (M3.3.1A historical QEMU test execution: `24/24` `down-runtime` tests + `down-info` live execution).
