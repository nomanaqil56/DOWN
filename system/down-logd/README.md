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

- Reads optional `KEY=VALUE` configuration via `--config <PATH>`, `DOWN_LOGD_CONFIG`, or `/etc/down/logd.conf` (`O_NOFOLLOW` symlink-safe, `8 KiB` cap; defaults apply automatically if `/etc/down/logd.conf` does not exist):

| Key | Default | Description |
| :--- | :--- | :--- |
| `socket_path` | `/run/down/log.sock` | Bound `AF_UNIX` `SOCK_DGRAM` socket path (`<= 107` bytes) |
| `log_file` | `/var/log/down.log` | Active append-only log file output path (backup uses `<log_file>.1`, e.g. `/var/log/down.log.1`) |
| `log_file_mode` | `0640` | Restrictive octal file mode (`0600` owner rw required; execute bits and world bits rejected) |
| `max_file_bytes` | `262144` (`256 KiB`) | Per-file size cap (`>= 256` bytes), updated in Milestone 3.3.3B from the prior single-file `512 KiB` default so `active` + `.1` remain `<= 512 KiB` combined |
| `backup_count` | `1` | Fixed single-backup rotation depth (`backup_count=1` only; `0`, `>= 2`, and invalid values are rejected cleanly) |

Unknown configuration keys, invalid `log_file` names, insecure permissions (such as `0644`, `0400`, or `0755`), and unsupported `backup_count` values are rejected.

## Storage Policy, Rotation Design & Crash-Recovery Semantics

- **Non-destructive bind & explicit socket lifecycle**: Binding never unlinks an existing path; an active/stale socket, regular file, directory, or symlink fails atomically with `AddrInUse` (`EADDRINUSE`). Dropping `UnixDgramSocket` closes only its kernel FD and leaves `/run/down/log.sock` intact on disk (`down-svcmgr` owns `/run/down/` cleanup across service restarts).
- **Single-backup rotation (`256 KiB` active + `256 KiB` `.1` = `512 KiB` max)**:
  1. Before writing a formatted record, `LogWriter` verifies `line.len() <= max_file_bytes` first; records exceeding an empty active file are rejected immediately (`LimitExceeded`, incrementing `write_errors`) without rotating existing logs away.
  2. When `bytes_written + line.len() <= max_file_bytes`, the record is appended directly without splitting across files.
  3. When appending would exceed `max_file_bytes`, `LogWriter`:
     - Re-inspects active and `.1` backup entries anchored at the parent `dir_fd` using `O_NOFOLLOW` + regular-file verification (and matching active `(dev, ino)`).
     - Flushes and data-syncs (`sync_data`) the active file, then **closes the active handle** before renaming.
     - Atomically renames `active -> <log_file>.1` via `renameat(dir_fd, ...)`, avoiding any window where old `.1` is unlinked before `active` replaces it.
     - Syncs parent directory metadata (`fsync(dir_fd)` on ext4; tolerated when `EINVAL`/`EOPNOTSUPP`).
     - Creates the new empty active file atomically via `openat(dir_fd, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW | O_CLOEXEC, mode)`, tightens permissions, syncs the directory again, and writes the pending record.
- **Startup recovery state machine & fail-closed bounds**:
  - `(absent, absent)` / `(active <= limit, absent)` / `(active <= limit, backup <= limit)`: preserves valid existing active and backup files without truncating, tightens overly permissive modes via `fchmod`, and appends from existing size.
  - `(absent, backup <= limit)` *(interrupted rotation after `renameat` before creating new active file, or active creation failure)*: preserves `.1` intact, creates a fresh restrictive active file, syncs the directory, and resumes logging safely.
  - Any symlink (active or `.1`), non-regular file (directory, FIFO, socket), or pre-existing oversized `active` / `.1` (`> max_file_bytes`) fails closed on startup and before rotation without silently truncating or deleting logs.
- **Parent-directory & file-ownership trust boundary**:
  - In Buildroot target rootfs, `/var/log -> ../tmp` resolves to `tmpfs` (`1777`, sticky `root:root`). `down-logd` resolves the parent directory once (`O_RDONLY | O_DIRECTORY`), validates it is owned by `root` (`uid=0`) or effective UID without world-writable non-sticky bits, validates file ownership of active and `.1` backup entries (`uid == 0` as root, or `uid == 0 || uid == effective_uid` otherwise) **before** `fchmod` permission tightening or writes, and anchors every active/backup inspection, rename, and `O_NOFOLLOW` open directly to that directory descriptor so unprivileged processes cannot unlink/replace `root`-owned log entries or trick path lookups through symlinks.
- **Event loop & graceful shutdown**: Single-threaded `Epoll` + `SignalFd` (`SIGTERM`, `SIGINT`), no worker threads or async runtimes, and no recursive logging through `down-logd` itself. Emits `READY=1` via `NOTIFY_SOCKET` after socket and log storage initialize; on `SIGTERM`/`SIGINT`, halts further datagram ingestion immediately, flushes/syncs active data + directory metadata, and emits `STOPPING=1`. Note that on minimal Linux `6.18.7`, kernel `net.unix.max_dgram_qlen` defaults to `10`.

## Measured Artifacts & Resource Limits (Post-Remediation Baseline)

- **Workspace dependency graph (`cargo tree --workspace --offline`)**: `down-logd v0.1.0 -> down-runtime v0.1.0` (`0` external dependencies, `0` worker threads).
- **Buildroot ARM64 stripped ELF (`/usr/bin/down-logd`)**: `311,944` bytes (`text=296533, data=9960, bss=232, dec=306725`), dynamic `NEEDED`: `libgcc_s.so.1`, `libc.so.6`.
- **Measured QEMU ARM64 idle runtime footprint (`/proc/<pid>/status` & `smaps_rollup` under `down-svcmgr`, `-m 256M`)**:
  - `Threads`: `1`
  - `VmSize`: `3,236 kB` (`VmStk`: `132 kB`)
  - `VmRSS`: `1,764 kB`
  - `Pss`: **`571 kB`** (`Private_Dirty`: `104 kB`)
- **Historical QEMU ARM64 rotation burst (Milestone 3.3.3B, `1,400` records, `262,144 B` active + `262,144 B` `.1`)**:
  - Active `/var/log/down.log`: `163,994 B` (`0640`, `0:0`), rotated `/var/log/down.log.1`: `261,703 B` (`0640`, `0:0`), combined: `425,697 B <= 524,288 B` (`512 KiB`), zero `.log.2`, preserved across `down-svcmgr` restart and subsequent append (`164,170 B`). Post-remediation disposable QEMU test (`max_file_bytes=512`, `backup_count=1`) also verified `428 B` active + `428 B` `.1` (`0640` `0:0`) and non-root owner refusal without `chmod`/write.

## Build & Testing Commands

From workspace root (`/mnt/d/DOWN/PROJECT` in WSL):

```bash
cargo fmt --all -- --check
cargo clippy -p down-logd --offline --locked --no-deps --all-targets -- -D warnings
RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked -- --test-threads=1
RUSTFLAGS="-D warnings" cargo build --release --offline --locked --target aarch64-unknown-linux-gnu --workspace
/mnt/d/DOWN/PROJECT/down-system/scripts/build-down.sh
/mnt/d/DOWN/PROJECT/tests/verify-milestone-3.2.sh
/mnt/d/DOWN/PROJECT/tests/verify-milestone-3.3.3B.sh
```
