# DOWN Service Manager IPC, Resource Ownership, Security & Boot Coexistence

- **Milestone**: 3.3.2A (Specification) / 3.3.2B (Implemented in [`system/down-svcmgr/src/ipc.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/ipc.rs), [`notify.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/notify.rs), & [`main.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/main.rs))
- **Status**: Implemented & QEMU Verified (`/run/down/svcmgr.sock`, `/run/down/notify.sock`, `down-svcmgr ctl`, and `/etc/init.d/S15down-svcmgr`). Cgroup v2 containment extensions remain **specified in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) and deferred to Milestone 3.3.3D**.
- **Compatibility**: Uses [`down_runtime::ipc`](file:///D:/DOWN/PROJECT/system/down-runtime/src/ipc.rs), [`down_runtime::notify`](file:///D:/DOWN/PROJECT/system/down-runtime/src/notify.rs), and [`down_runtime::config`](file:///D:/DOWN/PROJECT/system/down-runtime/src/config.rs)

---

## 1. Socket Endpoints & Wire Protocol

`down-svcmgr` manages two primary IPC endpoints under `/run/down/` plus child `stdout`/`stderr` pipes:

| Endpoint / Mechanism | Socket Type | Auth Mechanism | Purpose |
| :--- | :--- | :--- | :--- |
| **`/run/down/svcmgr.sock`** | `AF_UNIX` `SOCK_SEQPACKET` (`UnixSeqpacketListener`) | Connected **`SO_PEERCRED`** (`peer_credentials()`) | Bounded control & status RPC (`downctl`, future `down-healthd`). |
| **`/run/down/notify.sock`** | `AF_UNIX` `SOCK_DGRAM` (`NotifyReceiver`) | Per-datagram **`SO_PASSCRED` + `SCM_CREDENTIALS`** | Service lifecycle readiness/stopping/watchdog datagrams (`READY=1`, `STOPPING=1`, `WATCHDOG=1`). |
| **Child `stdout` / `stderr` Pipes** | `pipe2(O_CLOEXEC)` with `O_NONBLOCK` on parent read end only (child write end stays blocking) | Trusted parent pipe ownership per PID | Forwarded nonblocking (`MSG_DONTWAIT`) into `/run/down/log.sock` with bounded `512 B` line buffers and drop counters. |

### 1.1 `svcmgr.sock` Compact Wire Framing (`<= 4,096` Bytes)

Aligned strictly with [`service-communication.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-communication.md) Section 3.3 and `down_runtime::ipc::DEFAULT_MAX_MSG_BYTES` (`4,096` bytes):

```text
+--------+--------+---------+----+-------+-------------+------------------------------+
| magic0 | magic1 | version | op | flags | payload_len | UTF-8 KEY=VALUE\n payload    |
|  'D'   |  'S'   |   0x01  | u8 |  u16  |     u16     | (0 ..= 4088 bytes)           |
+--------+--------+---------+----+-------+-------------+------------------------------+
  byte 0   byte 1   byte 2    b3   b4..5     b6..7         bytes 8..(8 + payload_len)
```

*Header integers (`flags`, `payload_len`) are **little-endian (`u16::to_le_bytes`)** matching ARM64/x86_64 native order without serialization overhead.*

- **Maximum total message length**: `4,096` bytes (`8`-byte header + `4,088`-byte max payload). Excess frames or header mismatches (`magic != *b"DS"`, `version != 1`, `8 + payload_len != recv_len`) return an explicit error response or drop malformed clients immediately without affecting other connections.
- **Supported Commands (`op`)**:
  - `0x01` `PING`: Health ping (`payload` empty) -> responds `OK=1\nMANAGER_PID=<pid>\nUPTIME_MS=<ms>\n`.
  - `0x02` `LIST`: Returns compact per-unit summary lines (`OK=1\nUNIT=<id> STATE=<state> PID=<pid|0> RESTARTS=<n>\n...`, bounded to `<= 4088` bytes or cursor/truncated flag bit `FLAG_TRUNCATED = 0x0001`).
  - `0x03` `STATUS`: Payload `SERVICE=<id>\n` -> returns full state fields (`OK=1\nSERVICE=<id>\nSTATE=<state>\nPID=<pid|0>\nPGID=<pgid|0>\nRESTARTS=<n>\nEXIT=<status|none>\nREQUIRED=<bool>\nDROPPED_LOG_LINES=<n>\nDROPPED_LOG_BYTES=<n>\n`).
  - `0x04` `START`: Payload `SERVICE=<id>\n` -> queues unit strictly from `Inactive` or pre-exec `Stopped` (only when `MANAGED_SOCKET` is absent `ENOENT` and no retained `.meta` blocks safety). **Rejects `Quarantined` (`OK=0`)** so `START` cannot bypass `RESET`. Root (`uid == 0`) only.
  - `0x05` `STOP`: Payload `SERVICE=<id>\n` -> stops unit and hard dependents safely (`Stopping`). In current Phase 1, once `execve()` ran, `Stopping` terminates tracked `-pgid` and transitions to `Quarantined` rather than auto-restarting (`RESTART` therefore hits `Quarantined` too until Milestone 3.3.3D cgroup v2 containment verifies complete tree termination). Root (`uid == 0`) only.
  - `0x06` `RESTART`: Payload `SERVICE=<id>\n` -> clean stop then re-queue *(only permits automated re-launch once complete process-tree termination is proven via Milestone 3.3.3D [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md); in Phase 1 transitions post-`execve()` service to `Quarantined` rather than spawning a possible duplicate alongside socketless `setsid()` survivors)*. Root (`uid == 0`) only.
  - `0x07` `RESET`: Payload `SERVICE=<id>\n[ACK_UNVERIFIED_TREE=1\n]` -> **never starts or auto-restarts a service** (transitions `Quarantined`/`Failed` -> `Inactive` only; separate `START` required). Requires: (1) `MANAGED_SOCKET == ENOENT`, (2) no corrupt `.meta`, and (3) for post-`execve()` Phase 1 quarantines, explicit `ACK_UNVERIFIED_TREE=1`—an **acknowledged manual risk override** (after operator `/proc` inspection; manual inspection is **not** proof of complete process-tree termination)—or Milestone 3.3.3D verified cgroup v2 empty-tree removal + persisted `VerifiedConfined` security classification (requiring full zero-capability, `PR_SET_NO_NEW_PRIVS=1`, and `fgetxattr("security.capability")` verification per [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md), never inferred from `uid != 0` alone). This override is the sole Phase 1 path permitting deletion of non-corrupt retained run `.meta`; it never unlinks sockets, never cleans corrupt `.meta`, never guesses `/proc` cmdlines, and rejects `OK=0` if `ACK_UNVERIFIED_TREE=1` is omitted. Root (`uid == 0`) only.
  - `0x08` `SHUTDOWN`: Initiates graceful reverse-order shutdown of all services. Root (`uid == 0`) only.
  - `0x09` `RELOAD`: Re-reads `/etc/down/services/*.service`, validates DAG without disrupting unaffected running units. Root (`uid == 0`) only.
- **Responses**: Use the same `8`-byte header with `op` echoed, `flags` (`FLAG_ERROR = 0x0002` on error), and `OK=1\n...` or `OK=0\nERROR=<reason>\n`.
- **Limits & Timeouts**: Max **`16`** concurrent connected `SOCK_SEQPACKET` clients in `Epoll`. Each connected client tracks an idle timeout (`5,000 ms` on the multiplexed `TimerFd`); stalled, unauthenticated, or `EOF` clients are dropped and removed from `Epoll` immediately (`0` blocking writes — if client `send_bounded()` returns `EAGAIN`, drop stalled client rather than stalling the supervisor!).

### 1.2 Readiness & Watchdog Protocol (`/run/down/notify.sock`)

Reuses `down_runtime::notify::NotifyReceiver` (`SO_PASSCRED` + `SCM_CREDENTIALS`):
- Supported payloads: `READY=1`, `STOPPING=1`, `WATCHDOG=1` (`NotifyState`).
- **Authentication & Attribution Rule**:
  1. `down-svcmgr` extracts kernel `creds: PeerCredentials` from `SCM_CREDENTIALS` via `NotifyReceiver::recv()`. Payload text claiming any `PID`/`UID` is never trusted.
  2. Look up `creds.pid` in the manager's active service table (`pid == unit.pid`).
  3. If `creds.pid` does **not** match any tracked child's main `pid` (e.g., an unrecognized sender or an unprivileged forked grandchild attempting to spoof readiness), discard the message and log a `WARNING` to `down-logd`.
  4. On `NotifyState::Ready` when `unit.state == Starting | Running`: record `Ready`, disarm `START_TIMEOUT`, advance `Queued` dependents.
  5. On `NotifyState::Stopping` when `unit.state == Ready | Running | Stopping`: record graceful stop acknowledgment (does not unblock dependents).

---

## 2. Explicit Resource Ownership Model (Zero Destructor TOCTOU)

Per Milestone 3.3.1A hardening rules in [`system/down-runtime/src/ipc.rs`](file:///D:/DOWN/PROJECT/system/down-runtime/src/ipc.rs) and [`system/down-runtime/README.md`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md), `down-runtime` sockets **never** delete paths on bind collision (`AddrInUse`) or silently unlink paths in `Drop`. Attempting check-then-unlink (`lstat` + `remove_file`) in per-object destructors cannot be made race-free across arbitrary directory replacements.

Therefore, **`down-svcmgr` owns explicit runtime directory lifecycle cleanly**:

| Resource | Owner | Creation / Pre-Clean / Shutdown Policy |
| :--- | :--- | :--- |
| **`/run/down/` directory** | `down-svcmgr` (`root:root`, mode `0755`) | Created on manager startup via `O_NOFOLLOW`/dir verify (`DirBuilder::mode(0o755)`). Owned exclusively by `uid=0` on RAM-backed `tmpfs` (`nosuid,nodev`). |
| **`/run/down/svcmgr.lock`** | `down-svcmgr` (`root`-only lockfile) | Opened `O_CREAT | O_CLOEXEC` and locked exclusively via `flock(LOCK_EX | LOCK_NB)`. Prevents two manager instances from racing each other in `/run/down/`. |
| **`/run/down/svcmgr.sock` & `notify.sock`** | `down-svcmgr` | Owned solely by `down-svcmgr` with `FD_CLOEXEC` enforced (children never inherit listening FDs across `execve()`). Only **after** acquiring `flock(svcmgr.lock)`, `down-svcmgr` explicitly unlinks stale manager sockets via `unlinkat(dirfd, name, 0)` before binding and during clean shutdown. |
| **`/run/down/state/` & `<SERVICE_ID>.meta`** | `down-svcmgr` (`0700` `root:root` dir + `0600` files, `O_NOFOLLOW`) | Two-phase volatile crash-recovery state on `tmpfs` (does not survive reboot). Updated atomically via `.meta.tmp` + `renameat`: `PHASE=launching` pre-`fork()`, `PHASE=forked` (`PID`, `PGID`, `STARTTIME` from `/proc/<pid>/stat` field 22) **before** `gate_pipe` releases `execve()`, and `PHASE=running` only after confirmed `execve()` (`exec_pipe` `EOF` **plus** nonblocking `waitpid == 0` live-child check). Fails closed on write failure or corrupt `.meta`. Deleted automatically **only** when execution is known never to have occurred (`PHASE=launching` / Case B pre-`execve` / Outcome B complete 4-byte `errno`) after verifying `MANAGED_SOCKET == ENOENT`, or after Milestone 3.3.3D verified cgroup v2 termination (`CONTAINED=1`, `populated 0`, empty `cgroup.procs`, `rmdir == 0`); otherwise **always retained** during Phase 1 (including across `SHUTDOWN` until reboot clears `/run`), except on explicit authenticated operator `RESET` with `ACK_UNVERIFIED_TREE=1` manual risk override. |
| **Service `MANAGED_SOCKET` (`/run/down/<name>.sock`)** | Managed service process *(Phase 1 cannot verify socket-FD release or tree termination)* | Validation ensures `MANAGED_SOCKET` is a single direct child filename under `/run/down/` (no traversal/nested subdirs). **Phase 1 rule**: absence (`ENOENT`) proves only pathname absence, NOT process-tree termination; presence proves occupancy risk. `down-svcmgr` **never auto-unlinks** an existing post-`execve()` socket and **never auto-restarts** any post-`execve()` service in Phase 1 regardless of socket presence or absence. During `SHUTDOWN` (`rcK`), leaves entries untouched (`tmpfs` clears on reboot). |
| **Child PIDs / PGs & Pipes** | `down-svcmgr` | Cleaned immediately upon `waitpid(-1, WNOHANG)` reap + closing pipe FDs. |
| **Log Output (`/var/log/down.log`)** | `down-logd` | Manager never writes directly to `/var/log/down.log` or truncates it; logs travel strictly through `/run/down/log.sock` (with stderr fallback on manager console only if `down-logd` is down or unavailable). |

---

## 3. Security Boundaries

### Phase 1 Enforced Boundaries (Initial Milestone 3.3.2B Implementation)
- **Privileged Manager (`uid=0`), Least-Privilege Services**: `down-svcmgr` runs as `root` (required for process creation, `setuid`/`setgid`/`setgroups`, signaling `-pgid`, and managing `/run/down/`). Units configured with non-root `USER`/`GROUP` drop supplementary groups (`setgroups`), `setgid`, and `setuid` before `execve`.
- **Root-Only Control Socket & Strict `SO_PEERCRED`**: `/run/down/svcmgr.sock` is created `0600` (`root`-only) initially — or `0660` with `SO_PEERCRED` check strictly rejecting `uid != 0` on mutating ops (`START`, `STOP`, `RESTART`, `RESET`, `SHUTDOWN`, `RELOAD`) while optionally allowing read-only `LIST`/`STATUS`/`PING` later.
- **Socket Directory & Manifest Protection**: `/etc/down/services/*.service` must be owned by `root:root`, non-world-writable (`mode & 0o022 == 0`), and opened with `O_NOFOLLOW`. `EXEC` binaries must be absolute paths to regular files non-writable by non-root users.
- **Sanitized Environment**: Only allowlisted manager vars (`PATH`, `DOWN_SERVICE`, `NOTIFY_SOCKET`, `DOWN_LOG_SOCKET`) pass to children, blocking `LD_PRELOAD` / `LD_LIBRARY_PATH` hijacking.
- **Untrusted Message Isolation**: All incoming `svcmgr.sock`, `notify.sock`, and child `stdout`/`stderr` streams are length-bounded, non-blocking, UTF-8 validated, and never trusted for PID/UID identity outside `SO_PEERCRED`/`SCM_CREDENTIALS`.

### Deferred Security Extensions (Future Kernel / Rootfs Work)
- **Dedicated Buildroot Service Accounts**: Moving `down-logd` / `down-netd` / `down-tv-ui` off `root`/`nobody` onto dedicated unprivileged `_down-*` accounts via Buildroot `USERS` tables (plus matching directory permissions on `/var/log/` or `tmpfs` subdirs).
- **Cgroup v2 Containment & Isolation (`memory.high`/`memory.max`)**: Architecture specified in [`cgroup-v2-containment.md`](file:///D:/DOWN/PROJECT/docs/architecture/cgroup-v2-containment.md) (Milestone 3.3.3C); Stage 1 containment implementation and Stage 2/3 controller activation remain **deferred to Milestone 3.3.3D+** until `/sys/fs/cgroup` is mounted and tested in QEMU. (`USER=root` services such as current `down-logd.service` remain privileged until migrated off `uid=0` / cap-dropped.)
- **Seccomp-BPF / Namespaces**: `CONFIG_SECCOMP_FILTER=y`, `CONFIG_PID_NS=y`, `CONFIG_NET_NS=y` are enabled in kernel `6.18.7` (`CONFIG_USER_NS` is currently disabled) and reserved for future untrusted media/application isolation (`down-mediad`, `down-appd`).

---

## 4. BusyBox `init` Coexistence, Startup & Shutdown Integration

BusyBox `/sbin/init` remains PID 1 throughout Milestone 3.3.2B without modifying `/etc/inittab` defaults prematurely:

```text
BusyBox /sbin/init (PID 1)
   ├── /etc/inittab ::sysinit:/etc/init.d/rcS
   │      ├── S01seedrng .. S11modules .. S40network ..
   │      └── S15down-svcmgr start
   │             └── spawns/supervises /usr/bin/down-svcmgr
   │                    ├── Tier 0: /usr/bin/down-logd -> READY=1
   │                    └── Tier 1+: managed services (when manifests exist)
   ├── console::respawn:/sbin/getty -L console 0 vt100  (always preserved!)
   └── /etc/inittab ::shutdown:/etc/init.d/rcK
          └── S15down-svcmgr stop  (SIGTERM -> waits clean reverse shutdown -> exits before umount)
```

### Startup, Failure Reporting, Shutdown & Crash Recovery Details
- **Boot Startup**: `/etc/init.d/S15down-svcmgr` launches `/usr/bin/down-svcmgr` (matching existing `/etc/init.d/S01syslogd` BusyBox `start-stop-daemon` pattern: `--background --make-pidfile --pidfile /run/down-svcmgr.pid --exec /usr/bin/down-svcmgr` or direct readiness sync). Note `/run/down-svcmgr.pid` lives cleanly outside `/run/down/` so manager lock/cleanup in `/run/down/` stays separate from BusyBox `start-stop-daemon`.
- **Early Failure Reporting**: If `down-svcmgr` fails config validation or `svcmgr.sock` bind before `down-logd` is `Ready`, it logs diagnostics directly to `stderr` (`/dev/console` / serial output) so failures are visible immediately in QEMU and `rcS` finishes cleanly leaving root login (`getty`) reachable! Once `down-logd` is `Ready`, `down-svcmgr` sends lifecycle events to `/run/down/log.sock`.
- **Graceful Shutdown Propagation**: On `poweroff`/`reboot`, BusyBox `init` executes `/etc/init.d/rcK`, calling `S15down-svcmgr stop`, which sends `SIGTERM` to `down-svcmgr` and waits (bounded by total service teardown timeouts + safety margin) until `down-svcmgr` signals `-pgid` across managed services in reverse dependency order (`down-logd` last), unlinks only its own `FD_CLOEXEC` manager sockets (`svcmgr.sock`, `notify.sock`), and exits cleanly before `umount -a -r` (leaving service `.meta` and `MANAGED_SOCKET` paths untouched in Phase 1 until reboot clears `/run` `tmpfs`, because ordinary shutdown cannot prove descendant tree exit).
- **If `down-svcmgr` Crashes Mid-Uptime**:
  - BusyBox `PID 1` keeps serial `getty` alive and retains ultimate fallback zombie reaping (`waitpid`) and reboot recovery responsibility (the kernel will **never** panic because `down-svcmgr` is not PID 1).
  - Direct children inherit `prctl(PR_SET_PDEATHSIG, SIGTERM)` as a best-effort exit signal only — Linux clears `PDEATHSIG` across `fork()`, so grandchildren and `setsid()`/`setpgid()`-escaped descendants will **not** receive `PDEATHSIG` and survive into BusyBox PID 1 adoption.
  - Because Phase 1 relies on process groups rather than cgroup v2, a restarted `down-svcmgr` uses `flock(svcmgr.lock)` and two-phase `/run/down/state/*.meta` (`PHASE=launching|forked|running`, `(pid, starttime)` persisted **before** `gate_pipe` releases `execve()`, verified against `/proc/<pid>/stat`) to stop verified live survivors without PID-reuse hazards. Because neither main-PID exit, `starttime` mismatch, nor **`MANAGED_SOCKET` absence (`ENOENT`)** proves `setsid()`/socketless descendants exited, Phase 1 retains `.meta` and any `MANAGED_SOCKET` and quarantines all post-`execve()` recovery cases (`Cases C–H`), requiring `MANAGED_SOCKET == ENOENT`, non-corrupt state, and explicit `ACK_UNVERIFIED_TREE=1` (an **acknowledged manual risk override** after heuristic `/proc` inspection, not proof of tree termination) for `RESET -> Inactive`, while refusing automatic restarts until verified cgroup v2 containment exists (see [`service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md) Section 2.1).
