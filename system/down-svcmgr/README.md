# down-svcmgr

Centralized, single-threaded, `epoll`-driven service manager and process supervisor (`down-svcmgr v0.1.0`, Rust `edition = "2024"`) for **DOWN OS**, built atop [`down-runtime`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md) with zero external crates.

## Architecture & Module Boundaries (`system/down-svcmgr/src/`)

- [`main.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/main.rs): CLI entry point (`--services-dir`, `--help`, `--version`) and built-in synchronous `ctl` client (`ping`, `list`, `status`, `start`, `stop`, `restart`, `reset [--ack-unverified-tree]`, `shutdown`, `reload`) using `Epoll` wait over `/run/down/svcmgr.sock`.
- [`manifest.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/manifest.rs): Strict `/etc/down/services/<service_id>.service` discovery and validation via `O_NOFOLLOW` + `O_DIRECTORY`, `<= 8 KiB`, `mode <= 0644`, `root:root` ownership, `SERVICE_ID` == filename stem, executable `stat` verification, non-shell `ARGUMENTS` parsing, parent-side `/etc/passwd` + `/etc/group` UID/GID/supplementary-group resolution (`MAX_SUPPLEMENTARY_GROUPS = 64`), and `/run/down/<name>` `MANAGED_SOCKET` rules.
- [`graph.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/graph.rs): Deterministic Kahn topological sorting (`MAX_UNITS = 64`) + `u64` transitive reachability separating `InvalidManifest`, `MissingDependency`, `CycleMember`, and `BlockedByInvalidDependency`, detaching rejected `WANTS` targets with `[WANTS_SKIPPED]`, and computing reverse shutdown ordering.
- [`state.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/state.rs): Strict 10-state machine (`Inactive`, `Queued`, `Starting`, `Running`, `Ready`, `Stopping`, `Stopped`, `Failed`, `Restarting`, `Quarantined`), exclusive `flock(LOCK_EX | LOCK_NB)` on `/run/down/svcmgr.lock`, atomic `.tmp` + `renameat` updates for `/run/down/state/<SERVICE_ID>.meta` (`PHASE=launching|forked|running`), fixed `512 B` stream `LineBuffer`, and fail-closed Phase 1 recovery Cases A–H.
- [`process.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/process.rs): Single-threaded `fork()` + clean `execve()` with pre-resolved UID/GID/supplementary groups, `pipe2(O_CLOEXEC)` (with `O_NONBLOCK` strictly on manager read ends), `gate_pipe` pre-`execve()` barrier, nonblocking sleep-free `PendingPreGateAbort` (`SIGKILL` + async `SIGCHLD`/pidfd reap before `.meta` deletion), bidirectional `exec_pipe` `EOF` + `waitpid(pid, WNOHANG) == 0` liveness correlation, `SIGCHLD`-first `exec_rd` draining, `setpgid(0, 0)`, direct-child `PR_SET_PDEATHSIG`, `pidfd_open`/`pidfd_send_signal`, pre-exec backoff, and Phase 1 post-`execve()` fail-closed quarantine.
- [`timer.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/timer.rs): Single multiplexed `TimerFd` scheduler for `EXEC_CONFIRM_TIMEOUT`, `START_TIMEOUT`, `STOP_TIMEOUT`, `STOP_KILL_REAP_GRACE`, `RESTART_DELAY`, `HealthWindowReset`, recovery timeouts, shutdown wall limit, and `IPC_IDLE_SWEEP`.
- [`notify.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/notify.rs): `0666` `/run/down/notify.sock` (`NotifyReceiver` authenticating `SCM_CREDENTIALS.pid == unit.pid`) and bounded nonblocking (`MSG_DONTWAIT`) `LogForwarder` speaking `<LEVEL>\0<SERVICE>\0<MESSAGE>` to `/run/down/log.sock`.
- [`ipc.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/ipc.rs): `0600` `/run/down/svcmgr.sock` (`SOCK_SEQPACKET` + `SO_PEERCRED`), `DS` v1 little-endian `<= 4096` B framing, `16`-client cap, and `5s` idle drop.
- [`manager.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/manager.rs): Single-threaded `Epoll` orchestration loop (`SignalFd` + `pidfd` + `TimerFd` + `NotifyReceiver` + `ControlServer` + bounded `4 KiB` stdout/stderr pipe read quantum + drop accounting + reverse-order shutdown keeping `down-logd` last).
- [`sys.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/sys.rs): Verified Linux `x86_64`/`aarch64` syscall wrappers and zero-heap post-`fork` child trampoline (fail-closed `close_range(4, UINT_MAX, 0)` + stack-only `/proc/self/fd` `SYS_getdents64` sweep preserving FDs `0..=3`, plus pre-resolved `setgroups` -> `setgid` -> `setuid`).

## Boot Integration & Phase 1 Safety Scope

- BusyBox `/sbin/init` remains PID 1; `/etc/init.d/S15down-svcmgr` launches `/usr/bin/down-svcmgr` (with `/var/run/down-svcmgr.pid`) and supervises `/etc/down/services/down-logd.service` cleanly (`READY=1` via `/run/down/notify.sock`).
- Phase 1 deliberately refuses unattended post-`execve()` restarts and never auto-unlinks post-`execve()` `MANAGED_SOCKET` paths or `.meta` files regardless of socket absence (`ENOENT`), until verified cgroup v2 containment arrives in Milestone 3.3.3. Clearing post-`execve()` quarantine requires external cleanup plus explicit `down-svcmgr ctl reset <SERVICE> --ack-unverified-tree` (`Quarantined -> Inactive` only).

## Measured ARM64 QEMU Footprint

- Stripped ARM64 PIE ELF (`aarch64-linux-size`): `504,472` bytes total (`text=482361`, `data=17808`, `bss=256`).
- Live QEMU `cortex-a53` (`Linux 6.18.7`): `Threads: 1`, `Pss: 800 kB`, `VmRSS: 2,000 kB`, `Private_Dirty: 160 kB`, `VmSize: 3,792 kB`, `VmStk: 132 kB`, `0` CPU ticks over a 2-second idle window (`0.00%`).
