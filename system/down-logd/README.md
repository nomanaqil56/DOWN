# down-logd

Centralized, single-threaded, `epoll`-driven logging daemon (`down-logd v0.1.0`, `edition = "2024"`) for **DOWN OS** userspace services.

## Wire Protocol Format

Clients emit bounded datagrams over `AF_UNIX` `SOCK_DGRAM` (default `/run/down/log.sock`):

```text
<LEVEL>\0<SERVICE>\0<MESSAGE>
```

### Limits & Validation

- **Maximum datagram size**: `576` bytes (`MAX_DATAGRAM_BYTES`, matching `UnixDgramSocket::recv_authenticated` buffer; larger datagrams set `MSG_TRUNC` and are rejected safely).
- **Maximum service identifier**: `32` bytes (`MAX_SERVICE_LEN`), non-empty, restricted to ASCII `[A-Za-z0-9._-]`.
- **Maximum message text**: `512` bytes (`MAX_MESSAGE_BYTES`), non-empty after whitespace trimming, valid UTF-8, zero embedded `NUL` (`\0`).
- **Supported `LEVEL` tokens** (exact uppercase):
  `EMERGENCY`, `ALERT`, `CRITICAL`, `ERROR`, `WARNING`, `NOTICE`, `INFO`, `DEBUG`.

### Output Line Format

Each accepted datagram is formatted in a fixed stack buffer (`768` bytes, zero heap allocation per log message):

```text
<secs>.<millis:03> <LEVEL> [<service> pid=<pid> uid=<uid> gid=<gid>] <sanitized_message>\n
```

Control characters inside `<MESSAGE>` (`\n`, `\r`, `\t`, ANSI escapes) are replaced with ASCII spaces so datagrams cannot forge synthetic log records.

### Example Wire Datagrams

```text
"INFO\0down-healthd\0health monitor started"
"WARNING\0down-netd\0link eth0 carrier lost"
"EMERGENCY\0down-svcmgr\0critical service quarantined"
```

Example formatted line in `/var/log/down.log`:

```text
1767023192.418 INFO [down-healthd pid=142 uid=0 gid=0] health monitor started
```

## Authentication & Security Model

- `down-logd` binds its `SOCK_DGRAM` socket with `SO_PASSCRED` enabled and reads every datagram through `down_runtime::ipc::UnixDgramSocket::recv_authenticated()`.
- Recorded `pid`, `uid`, and `gid` come **exclusively** from kernel-supplied `SCM_CREDENTIALS` ancillary control messages; any PID/UID fields appearing inside the text payload are never used for attribution.
- Malformed datagrams, invalid UTF-8, oversized datagrams, or missing credentials increment `rejected` metrics and are skipped without blocking the `epoll` loop or crashing.

## Configuration

Reads optional `KEY=VALUE` configuration via `--config <PATH>`, `DOWN_LOGD_CONFIG`, or `/etc/down/logd.conf` (defaults apply automatically if `/etc/down/logd.conf` does not exist):

| Key | Default | Description |
| :--- | :--- | :--- |
| `socket_path` | `/run/down/log.sock` | Bound `AF_UNIX` `SOCK_DGRAM` socket path (`<= 107` bytes) |
| `log_file` | `/var/log/down.log` | Append-only log file output path |
| `log_file_mode` | `0640` | Restrictive octal file mode (execute bits and world bits rejected) |
| `max_file_bytes` | `524288` (`512 KiB`) | Upper append bound to protect `tmpfs` RAM (`>= 256` bytes) |

Unknown configuration keys and insecure permissions (such as `0644` or `0755`) are rejected.

## Socket & File Lifecycle, Shutdown Behavior

- **Non-destructive bind**: Binding never unlinks an existing path; an active/stale socket, regular file, directory, or symlink fails atomically with `AddrInUse` (`EADDRINUSE`).
- **No automatic destructor unlinking**: Dropping `UnixDgramSocket` closes only its kernel FD and leaves `/run/down/log.sock` intact on disk. When `down-svcmgr` is introduced in Milestone 3.3.2, `down-svcmgr` owns `/run/down/` creation and pre-startup/post-shutdown socket cleanup cleanly.
- **Storage**: `LogWriter::open()` creates parent directories when permitted (`0750`), opens the output file with `O_NOFOLLOW` + `.append(true)` (never truncating existing logs), and tightens permissive pre-existing file mode bits (`current_mode & configured_mode`). File size overflow (`max_file_bytes`) and I/O write errors increment `write_errors` without crashing. Note that on minimal Linux `6.18.7`, kernel `net.unix.max_dgram_qlen` defaults to `10`, so senders remain non-blocking while `down-logd` drains batches continuously in `epoll`.
- **Event loop & graceful shutdown**: Single-threaded `Epoll` + `SignalFd` (`SIGTERM`, `SIGINT`), no worker threads. Sends `READY=1` via `NOTIFY_SOCKET` once the socket and log file are ready; on `SIGTERM`/`SIGINT`, halts further datagram ingestion immediately, flushes/syncs storage, closes descriptors, and emits `STOPPING=1`.

## Measured Artifacts & Resource Limits (Milestone 3.3.1B)

- **Workspace dependency graph (`cargo tree --workspace --offline`)**: `down-logd v0.1.0 -> down-runtime v0.1.0` (`0` external dependencies, `0` worker threads).
- **Buildroot ARM64 stripped ELF (`/usr/bin/down-logd`)**: `299,656` bytes (`text=284077, data=9896, bss=232`), dynamic `NEEDED`: `libgcc_s.so.1`, `libc.so.6`.
- **Measured QEMU ARM64 idle runtime footprint (`/proc/<pid>/status` & `smaps_rollup`)**:
  - `Threads`: `1`
  - `VmSize`: `4,056 kB` (`VmStk`: `132 kB`)
  - `VmRSS` / `VmHWM`: `1,604 kB`
  - `Pss`: **`588 kB`** (`Private_Dirty`: `104 kB`, `Private_Clean`: `316 kB`, `Shared_Clean`: `1,184 kB`)

## Build & Testing Commands

From workspace root (`/mnt/d/DOWN/PROJECT` in WSL):

```bash
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked
RUSTFLAGS="-D warnings" cargo build --release --offline --locked --target aarch64-unknown-linux-gnu --workspace
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
/mnt/d/DOWN/PROJECT/tests/verify-milestone-3.2.sh
```
