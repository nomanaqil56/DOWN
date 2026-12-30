# DOWN Inter-Service Communication Design

- **Milestone**: 3.3.0 — DOWN Core Services Architecture Design
- **Kernel Support Verified (`6.18.7`)**: `CONFIG_UNIX=y`, `CONFIG_EPOLL=y`, `CONFIG_SHMEM=y`, `CONFIG_TMPFS=y`

## 1. Communication Requirements

DOWN OS userspace communication serves three distinct traffic patterns:
1. **Control & Status RPC** (low-volume, request/response): `downctl` -> `down-svcmgr`, `down-healthd` -> `down-svcmgr`, future `down-tv-ui` -> `down-settingsd` / `down-netd`.
2. **Fire-and-Forget Telemetry / Events** (high-frequency, non-blocking): Services -> `down-logd`, readiness `NOTIFY_SOCKET`, future `down-inputd` -> `down-tv-ui`.
3. **Bulk Media / Graphics Data** (future TV workloads): Decoded video/audio frames between `down-mediad`, `down-displayd`, `down-audiod`, and `down-tv-ui`.

## 2. Mechanisms Evaluated

| Mechanism | Strengths | Weaknesses for DOWN OS | Verdict |
| :--- | :--- | :--- | :--- |
| **Unix Domain Sockets (`AF_UNIX`)** (`SOCK_SEQPACKET` / `SOCK_STREAM` / `SOCK_DGRAM`) | Kernel built-in (`CONFIG_UNIX=y`), zero network stack overhead, works across unrelated/restarted processes, integrates natively with `epoll`, supports kernel peer identity (`SO_PEERCRED` on connected sockets; `SO_PASSCRED` + `SCM_CREDENTIALS` on datagram sockets) and FD passing (`SCM_RIGHTS`). | Requires `/run/down` `tmpfs` mount and simple wire framing. | **Selected** (Primary IPC) |
| **D-Bus** | Standard Linux desktop service bus, introspection, activation. | Requires broker daemon (`dbus-daemon`/`dbus-broker`), XML/marshaling complexity, significant RAM overhead and Rust crate dependencies. | **Rejected** |
| **HTTP / gRPC over Loopback TCP** | Language-agnostic, familiar tooling. | TCP/IP loopback + HTTP/2 + protobuf runtime adds unnecessary latency, allocations, binary size, and attack surface for local single-host IPC. | **Rejected** |
| **Anonymous Pipes (`pipe2`)** | Extremely simple, zero filesystem path. | Only usable between parent and child; cannot survive daemon restart or serve arbitrary clients. | **Used only** for `down-svcmgr` capturing child `stdout`/`stderr` |
| **POSIX Message Queues (`mqueue`)** | Priority-ordered kernel messages (`CONFIG_POSIX_MQUEUE=y`). | Lacks `SCM_RIGHTS` FD passing and `SO_PEERCRED`; awkward dynamic multi-client request/reply routing. | **Rejected** |
| **Raw Shared Memory (`shm` / `memfd`)** | Zero-copy bulk data transfer. | Poor fit for request/response RPC; lacks kernel peer authentication and built-in framing without complex lock-free ring synchronization. | **Reserved strictly** for bulk media/frame buffers passed via `SCM_RIGHTS` |

## 3. Selected Communication Model

### 3.1 Socket Directory & Naming
All runtime sockets reside on `/run/down/` (RAM-backed `tmpfs`, already mounted by `/etc/fstab` at `/run` with `nosuid,nodev`):
- `/run/down/log.sock` — `AF_UNIX` `SOCK_DGRAM` (centralized log ingestion)
- `/run/down/notify.sock` — `AF_UNIX` `SOCK_DGRAM` (service `READY=1` / `WATCHDOG=1` to `down-svcmgr`)
- `/run/down/svcmgr.sock` — `AF_UNIX` `SOCK_SEQPACKET` (control and status queries)
- `/run/down/healthd.sock` — `AF_UNIX` `SOCK_SEQPACKET` (system and service health snapshots)

### 3.2 Transport Semantics
- **Control & Status (`SOCK_SEQPACKET`)**: Preserves message boundaries natively in the Linux kernel without manual stream-rebuffering bugs, supports ordered reliable delivery per connected client, and cleanly signals `EOF` on client crash.
- **Logging & Readiness (`SOCK_DGRAM`)**: Connectionless datagrams avoid `accept()` state tracking per client; clients send with `MSG_DONTWAIT` so a stalled logger never blocks service execution.

### 3.3 Compact Wire Framing
Avoid heavyweight serialization dependencies (`serde_json`, `protobuf`, XML) in core daemons:
- **Requests / Responses (`SOCK_SEQPACKET`)**: Fixed `8`-byte little-endian binary header (`magic: [u8; 2]`, `version: u8`, `op: u8`, `flags: u16`, `payload_len: u16`) followed by compact UTF-8 `KEY=VALUE\n` lines or fixed binary records, capped at **`4,096` bytes** (`4 KiB`) per message.
  - Readable with tiny pure-Rust parsing in `down-runtime` (`zero external crates`, `zero heap-explosion vectors`).
  - Full `down-svcmgr` wire spec (`magic = "DS"`, `version = 1`, opcodes `0x01..0x09` `PING`–`RELOAD`, `SO_PEERCRED` authorization, `/run/down/notify.sock` PID correlation, and `/run/down/` + `MANAGED_SOCKET` ownership) is defined in [`service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md) *(Milestone 3.3.2A design specification; not yet implemented)*.
- **Log Datagrams (`SOCK_DGRAM`)**: Wire format `<LEVEL>\0<SERVICE>\0<MESSAGE>` implemented by `down-logd` (`Milestone 3.3.1B`) capped at **`576` bytes** (`<= 32`-byte ASCII `[A-Za-z0-9._-]` service ID, `<= 512`-byte UTF-8 message, `8` severity levels `EMERGENCY..DEBUG`), received via `recv_authenticated` into a `[u8; 576]` stack buffer and formatted in a `[u8; 768]` stack buffer with **zero heap allocation** on the log hot path. (Note: minimal Linux `6.18.7` defaults `net.unix.max_dgram_qlen` to `10`, so `MSG_DONTWAIT` senders rely on `down-logd`'s continuous `epoll` draining or future sysctl tuning if large startup bursts occur.)

### 3.4 Zero-Copy Media / Graphics Path (Future TV Services)
When `down-displayd`, `down-mediad`, `down-audiod`, and `down-tv-ui` are introduced:
- Control messages (`AllocateBuffer`, `PresentFrame`, `PlayStream`) travel over `AF_UNIX` `SOCK_SEQPACKET`.
- Backing buffers (`memfd_create` / DRM Prime DMA-BUF handles) are transferred once via **`SCM_RIGHTS`** ancillary file descriptor passing, avoiding copying 1080p/4K pixel buffers across sockets.

## 4. Security & Performance Considerations

- **Kernel Peer Authentication (`SO_PEERCRED` vs. `SO_PASSCRED` / `SCM_CREDENTIALS`)**:
  - **Connected `AF_UNIX` `SOCK_SEQPACKET` sockets (`/run/down/svcmgr.sock`, `/run/down/healthd.sock`)**: Use `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...)` to query the peer's kernel-authenticated `struct ucred` (`pid`, `uid`, `gid`) bound when the connection was established.
  - **Unconnected `AF_UNIX` `SOCK_DGRAM` sockets (`/run/down/log.sock` in `down-logd`, `/run/down/notify.sock` in `down-svcmgr`)**: `SO_PEERCRED` applies to connected sockets and does not provide per-datagram sender credentials on an unconnected datagram server socket. Instead, the receiving daemon enables `setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &1, ...)` on the socket and reads datagrams via `recvmsg()`, inspecting the kernel-attached `SCM_CREDENTIALS` ancillary control message for each datagram.
  - **Mechanism distinction**: `SO_PEERCRED` retrieves connection-scoped credentials for an accepted client FD, whereas `SO_PASSCRED` + `SCM_CREDENTIALS` attaches per-datagram kernel credentials to connectionless messages from arbitrary clients.
  - **Zero trust in payload identity**: Services must never trust PID, UID, or GID values supplied inside an ordinary application payload. Attribution in `down-logd` and sender verification in `down-svcmgr` (`NOTIFY_SOCKET`) must rely solely on kernel-verified `SCM_CREDENTIALS` / `ucred` metadata.
- **Filesystem Permissions**:
  - `/run/down/` owned by `root:root`, mode `0755` (discoverable).
  - `/run/down/svcmgr.sock` mode `0600` (`root`-only control for start/stop/shutdown; future read-only status socket or UID checks via `SO_PEERCRED` can separate unprivileged UI status queries from privileged mutations).
  - `/run/down/log.sock` mode `0666` (or `0660` with service group) so non-root sandboxed future services can emit logs while `down-logd` verifies their real PID/UID/GID via `SO_PASSCRED` + `SCM_CREDENTIALS`.
- **Denial-of-Service & Bounded Queues**:
  - Strict `4 KiB` max control message size and max simultaneous client connection cap (e.g., `16` concurrent `svcmgr.sock` connections in `epoll`).
  - Non-blocking sockets (`O_NONBLOCK`) with immediate read timeout/drop on stalled slow clients so a buggy UI client never freezes `down-svcmgr`.
- **Socket Ownership & Cleanup Rules (`down_runtime::ipc`)**:
  - `UnixSeqpacketListener::bind` and `UnixDgramSocket::bind` never auto-unlink an existing filesystem path; existing active sockets, stale sockets, regular files, directories, and symlinks cause `bind(2)` to fail atomically with `AddrInUse` (`EADDRINUSE`) untouched.
  - Dropping or closing a bound `UnixSeqpacketListener` or `UnixDgramSocket` closes **only** its kernel file descriptor and never performs filesystem path deletion. Because `stat`/`symlink_metadata` followed by `unlink`/`remove_file` is not atomic in POSIX and would remain vulnerable to a TOCTOU path-replacement race, `down-runtime` avoids implicit destructor check-then-unlink logic.
  - **Explicit service-manager lifecycle ownership**: Management of `/run/down/` (`root`-owned `0755` directory, `flock(svcmgr.lock)`, `FD_CLOEXEC` manager sockets `svcmgr.sock`/`notify.sock`, and conservative Phase 1 retention/quarantine of post-`execve()` service state and `MANAGED_SOCKET` paths regardless of socket absence until all 5 cgroup v2 tree-containment gates are verified) is governed explicitly by `down-svcmgr` per [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), never by implicit `Drop` destructors or pre-bind unlinks.
- **Nonblocking `SOCK_SEQPACKET` Connection Lifecycle (`UnixSeqpacketStream`)**:
  - `UnixSeqpacketStream::connect(path)` exposes explicit `ConnectionState` (`Connected`, `InProgress`, `PendingRetry`, `Failed`) instead of assuming readiness:
    - Immediate completion returns `Connected`.
    - Nonblocking `EINPROGRESS`, `EALREADY`, or `EINTR` transitions to `InProgress`; register `as_fd()` in `Epoll` for `EventMask::OUT | EventMask::ERR | EventMask::HUP` and call `finish_connect()`, which checks nonblocking readiness (`poll`), `getsockopt(SOL_SOCKET, SO_ERROR)`, and `getpeername(2)`.
    - Nonblocking `AF_UNIX` `EAGAIN` (saturated listener backlog) transitions to `PendingRetry`; call `finish_connect()` to retry `connect(2)` cleanly.
  - `send()`, `send_bounded()`, `recv()`, and `peer_credentials()` reject calls with `ErrorKind::NotConnected` unless `is_connected()` is `true`.
- **Single-Allocation / Stack Buffers**: Fixed stack scratch buffers in `down-logd` and `down-svcmgr` prevent heap fragmentation over multi-month TV uptime.
