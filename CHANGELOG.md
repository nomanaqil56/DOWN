# Changelog

All notable changes to DOWN OS are documented in this file.

## [Milestone 3.3.2B Review Corrections] - 2026-12-30

### Fixed
- **Complete Child FD Sanitization Above 1023 ([`system/down-svcmgr/src/sys.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/sys.rs))**: Replaced the bounded `4..1024` fallback loop inside `child_exec_trampoline()` with a zero-heap `/proc/self/fd` (`SYS_getdents64` + `lseek`) sweep when `SYS_close_range(4, UINT_MAX, 0)` fails, failing closed via `exec_pipe` (`FD 3`) rather than executing with leaked descriptors if cleanup cannot be guaranteed.
- **Pre-Resolved Supplementary Group Handling ([`manifest.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/manifest.rs), [`process.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/process.rs), [`sys.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/sys.rs))**: Replaced `setgroups(0, NULL)` with parent-side `/etc/passwd` + `/etc/group` supplementary group resolution (including selected primary GID, strict validation failing closed on corrupt group entries or `> 64` groups), always normalized pre-`execve` via `setgroups -> setgid -> setuid` when running as root (`uid=0`) or whenever any credential differs from caller.
- **Asynchronous Non-Blocking Pre-Gate Child Abort ([`process.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/process.rs), [`state.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/state.rs), [`manager.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/src/manager.rs))**: Removed the `50 x 1ms` `std::thread::sleep` loop from `abort_pre_gate_child()`, handing un-reaped pre-gate kills off cleanly as `LaunchResult::PendingPreGateAbort` (`Stopping` + `pre_gate_abort_pending`) monitored via `pidfd`/`SIGCHLD` + bounded kill-reap timeout while retaining `.meta` until confirmed exit.

### Verified
- **Host Workspace**: `72/72` tests passing (`RUSTFLAGS="-D warnings"`, `26` `down-runtime`, `12` `down-logd`, `2` `down-info`, `25` `down-svcmgr` lib + `7` [`integration.rs`](file:///D:/DOWN/PROJECT/system/down-svcmgr/tests/integration.rs)), plus [`tests/verify-milestone-3.2.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.2.sh) (`5/5`) and [`tests/verify-milestone-3.3.2B.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.2B.sh) (`5/5`).
- **QEMU ARM64 (`Linux 6.18.7`)**: Rebuilt `rootfs.ext4` (`504,472` B stripped `down-svcmgr`), verified `down-svcmgr` (`Threads: 1`, `Pss: 800 kB`, `VmRSS: 2,000 kB`, `Private_Dirty: 160 kB`, `0` CPU ticks across 2s idle), supervised `down-logd` (`Pss: 557 kB`, `VmRSS: 1,744 kB`, `Groups: 0 10`), `nobody`/`netdev` (`Groups: 82`), `nobody2`/`netdev` multi-group (`id -G` == `82 28 29`, zero root group leak), quarantine/reset rules, and clean `poweroff`.

## [Milestone 3.3.2B] - 2026-12-30

### Added
- **Shared Runtime Safety & Procfs Helpers ([`system/down-runtime/`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md))**: Added `KeyValueConfig::parse_file_nofollow()` (`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + regular-file verification) and `/proc/<pid>/stat` field 22 `starttime` parsers (`parse_proc_stat_starttime`, `read_proc_starttime`) with unit tests.
- **DOWN Core Service Manager ([`system/down-svcmgr/`](file:///D:/DOWN/PROJECT/system/down-svcmgr/README.md))**: Implemented zero-dependency, single-threaded `epoll`/`signalfd`/`pidfd`/`timerfd` service supervisor (`manifest`, `graph`, `state`, `process`, `timer`, `notify`, `ipc`, `manager`, `sys`, `main`) and built-in synchronous `ctl` client (`ping`, `list`, `status`, `start`, `stop`, `restart`, `reset --ack-unverified-tree`, `shutdown`, `reload`):
  - Enforces strict `UPPER_SNAKE_CASE` unit parsing (`<= 8 KiB`, `O_NOFOLLOW`, `<= 0644`, `root:root`, parent-side `/etc/passwd` & `/etc/group` resolution, non-shell `ARGUMENTS`) and Kahn + `u64` DAG classification (`MissingDependency`, `CycleMember`, `BlockedByInvalidDependency`, `[WANTS_SKIPPED]`, reverse shutdown with `down-logd` last).
  - Implements two-phase atomic `/run/down/state/<SERVICE_ID>.meta` (`PHASE=launching|forked|running`) + `gate_pipe` pre-`execve()` barrier, bidirectional `exec_pipe` + `waitpid(WNOHANG) == 0` liveness check + `SIGCHLD`-first draining, read-end-only `O_NONBLOCK` `stdout`/`stderr` pipes (`<= 4 KiB` quantum, `512 B` line buffers, nonblocking `/run/down/log.sock` forwarder with drop accounting), authenticated `/run/down/notify.sock` (`0666`, `SCM_CREDENTIALS.pid == unit.pid`), `/run/down/svcmgr.sock` (`0600`, `DS` v1 `SOCK_SEQPACKET` + `SO_PEERCRED`), and fail-closed Phase 1 quarantine & crash recovery (retaining post-`execve()` `.meta` and sockets regardless of `ENOENT` until Milestone 3.3.3 cgroup v2 verification).
- **Buildroot & BusyBox Boot Integration (`buildroot/down-external/`)**: Added [`package/down-svcmgr/`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-svcmgr/down-svcmgr.mk), registered in [`Config.in`](file:///D:/DOWN/PROJECT/buildroot/down-external/Config.in), [`external.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/external.mk), and [`down_qemu_aarch64_defconfig`](file:///D:/DOWN/PROJECT/buildroot/down-external/configs/down_qemu_aarch64_defconfig) (`BR2_PACKAGE_DOWN_SVCMGR=y`); added `/etc/down/logd.conf`, `/etc/down/services/down-logd.service`, `/etc/init.d/S15down-svcmgr`, normalized modes in [`post-build.sh`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/post-build.sh), updated [`build-down.sh`](file:///D:/DOWN/PROJECT/down-system/scripts/build-down.sh), and created [`tests/verify-milestone-3.3.2B.sh`](file:///D:/DOWN/PROJECT/tests/verify-milestone-3.3.2B.sh).

### Verified
- **Host Workspace**: `cargo fmt --all -- --check`, `RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked -- --test-threads=1` (`66/66` tests: `26` `down-runtime`, `12` `down-logd`, `2` `down-info`, `26` `down-svcmgr` unit + subprocess integration), and `cargo tree --workspace --offline` (`0` external crates).
- **ARM64 Build & Image**: `build-down.sh`, `verify-milestone-3.2.sh` (`5/5`), and `verify-milestone-3.3.2B.sh` (`5/5`) passed (`496,280 B` stripped ARM64 ELF for `down-svcmgr`).
- **Live QEMU ARM64 `cortex-a53` (`Linux 6.18.7`)**: Preserved BusyBox `/sbin/init` PID 1; measured `down-svcmgr` (`Threads: 1`, `Pss: 788 kB`, `VmRSS: 1,956 kB`, `Private_Dirty: 156 kB`, `0` CPU ticks across 2s idle window) supervising `down-logd` (`Pss: 562 kB`, `VmRSS: 1,624 kB`, `STATE=Ready`); verified `ctl` reload/start/privilege-drop/stop/quarantine/override-reset and clean `poweroff` (`QEMU_EXIT_CODE=0`).

## [Milestone 3.3.2A Exec Confirmation Correlation] - 2026-12-30

### Changed (Documentation-Only Protocol Fix — `down-svcmgr` Not Yet Implemented)
- **Correlated `exec_pipe` `EOF` with Nonblocking Child Liveness (`docs/architecture/service-supervision.md`)**: Eliminated treating `exec_pipe` `EOF` alone as proof of `execve()` success across [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md), and [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md). Because `SIGKILL`/early death before `execve()` also closes the `O_CLOEXEC` write descriptor via `exit_files()`, successful `execve()` (`Outcome A`) now requires `0`-byte `EOF` **plus** nonblocking `waitpid(pid, WNOHANG) == 0` confirming the child stayed alive (with child trampoline forbidden from closing `exec_wr` manually).
- **Bidirectional `epoll` Event Ordering & Ambiguous Termination Quarantine**: Defined symmetric handling regardless of whether `exec_rd` or `SignalFd(SIGCHLD)` becomes observable first (`SIGCHLD` drains `exec_rd` nonblocking to capture buffered 4-byte `errno` `Outcome B` failures; dead-on-`EOF` or truncated/0-byte post-gate child deaths without live confirmation classify as ambiguous `Outcome C`/`D` (`[AMBIGUOUS_EXEC_CONFIRMATION]`), retaining `.meta` + any socket and transitioning directly to `Quarantined` without advancing to `Running` or `Ready`).

## [Milestone 3.3.2A Metadata Gate Consistency] - 2026-12-30

### Changed (Documentation-Only Consistency Fix — `down-svcmgr` Not Yet Implemented)
- **Unambiguous `Metadata Deletion Gate` ([`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md))**: Replaced ambiguous wording so `.meta` may be removed automatically **only** when execution is known never to have occurred (after verifying no unexpected `MANAGED_SOCKET` exists); any state where execution occurred or may have occurred retains `.meta` during Phase 1 regardless of `MANAGED_SOCKET` presence or absence (`ENOENT`), and ordinary `SHUTDOWN` retains uncertain metadata until reboot clears `/run`.
- **Manual Risk Override Framing & Full Cross-Document Alignment**: Clarified across [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`docs/architecture/core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md), and [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md) that `RESET` + `ACK_UNVERIFIED_TREE=1` is the sole Phase 1 path to clear non-corrupt retained run metadata (moving only `Quarantined -> Inactive`, never `Queued`), acting explicitly as an **acknowledged manual risk override** rather than proof of process-tree termination (nor is manual `/proc` inspection complete proof); also aligned Outcome A/D and Case I fail-closed transitions to `Quarantined` when post-`execve()` `.meta` fails.

## [Milestone 3.3.2A Process-Tree Proof Boundaries] - 2026-12-30

### Changed (Documentation-Only Fail-Closed Restart & `RESET` Fix — `down-svcmgr` Not Yet Implemented)
- **Separated Socket Path Absence from Process-Tree Termination**: Updated [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`docs/architecture/service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`docs/architecture/core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), [`docs/architecture/service-communication.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-communication.md), [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md), and [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md) so `MANAGED_SOCKET` absence (`ENOENT`) never counts as proof of complete process-tree termination or absence of `setsid()`/socketless descendants.
- **Conservative Phase 1 Post-`execve()` Quarantine Policy**: Removed automatic post-`execve()` restarts and `.meta` deletion across exec Outcomes C/D, normal child exit, `STOP`, `RESTART`, backoff `Restarting`, and recovery Cases C/D/E/G regardless of `MANAGED_SOCKET` presence or absence. Phase 1 retries apply strictly to confirmed non-execution failures (`PHASE=launching`/Case B pre-`execve()` or Outcome B `exec_pipe` `errno` with absent socket); post-`execve()` terminations outside system `SHUTDOWN` retain `.meta` + any socket and enter `Quarantined`.
- **Hardened `RESET` & Cgroup v2 Five-Gate Authorization**: `RESET` moves at most `Quarantined -> Inactive` (never auto-restarting), rejects existing sockets or corrupt `.meta`, and refuses to clear Phase 1 post-`execve()` quarantines without explicit operator acknowledgement (`ACK_UNVERIFIED_TREE=1` confirming manual `/proc` inspection). Automated post-`execve()` replacement requires Milestone 3.3.3 to pass pre-exec cgroup placement, anti-escape confinement, `cgroup.kill`, empty `cgroup.procs`, and QEMU descendant-escape tests.

## [Milestone 3.3.2A Socket-Ownership Boundaries] - 2026-12-30

### Changed (Documentation-Only Fail-Closed Socket Ownership Fix — `down-svcmgr` Not Yet Implemented)
- **Strict Separation of Termination vs. Socket Ownership**: Explicitly separated *main PID termination*, *process-group termination (`-pgid`)*, *complete service process-tree termination*, and *socket ownership termination* across [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`docs/architecture/service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`docs/architecture/core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), [`docs/architecture/service-communication.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-communication.md), [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md), and [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md).
- **Removed Contradictory Phase 1 `MANAGED_SOCKET` Unlinks**: Removed all Phase 1 authorizations to unlink a post-`execve()` `MANAGED_SOCKET` merely on main-PID death/reap, `-pgid` signaling, ordinary shutdown (`tmpfs` clears on reboot), or verified `(PID, STARTTIME)` termination in Cases C/D/E. Any existing post-`execve()` `MANAGED_SOCKET` across exit/stop/restart/recovery retains both socket and `.meta` and transitions the unit to `Quarantined`; only manager-owned `FD_CLOEXEC` sockets (`svcmgr.sock`, `notify.sock`) under `flock(svcmgr.lock)` may be unlinked directly by `down-svcmgr`.
- **Fail-Closed `START` / `RESET` Preconditions & Deferred Cgroup v2 Gate**: Updated `START` (rejects `Quarantined`) and `RESET` (`Quarantined -> Inactive` permitted **only** after verifying `MANAGED_SOCKET` is absent `ENOENT` and `.meta` is clean/absent; refuses while uncertain sockets remain). Kept complete process-tree termination and unattended post-`execve()` socket reclamation deferred to Milestone 3.3.3 verified cgroup v2 support (`cgroup.kill` + empty `cgroup.procs`).

## [Milestone 3.3.2A Stale-Recovery Hardening] - 2026-12-30

### Changed (Documentation-Only Fail-Closed Recovery Fix — `down-svcmgr` Not Yet Implemented)
- **Fail-Closed Case G & Absent-PID Recovery**: Redesigned Case G (recycled PID / `starttime` mismatch) and absent-PID branches in Cases C/D/E across [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`docs/decisions/0003-service-manager-design.md`](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md), and [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md) so PID absence or `starttime` mismatch proves **only** that the original main PID is no longer present, never that `setsid()`/`setpgid()` descendants exited or `MANAGED_SOCKET` is unowned.
- **Socket Retention & Quarantine on Uncertain Ownership**: When `MANAGED_SOCKET` exists on disk without a verified live `(PID, STARTTIME)` owner (absent PID, recycled PID, missing `.meta`, or corrupt `.meta`), `down-svcmgr` never signals mismatched PIDs, never guesses processes via `comm`/`cmdline`, retains both the socket path and `.meta`, reports an explicit error (`[PID_RECYCLED_SOCKET_UNCERTAIN]`, `[STALE_SOCKET_OWNERSHIP_UNCERTAIN]`, `[CORRUPT_STATE_META]`, or `[UNOWNED_MANAGED_SOCKET]`), transitions the unit to `Quarantined`, and refuses replacement launch.
- **Explicit Phase 1 Proof Boundaries**: Distinguished all five recovery conditions (verified live PID, main PID absent, PID recycled, socket absent, socket present with unknown ownership), explained why live orphaned survivors reparented to PID 1 must be observed via `pidfd_open`/`/proc` rather than `waitpid`, and kept cgroup v2 process-tree containment deferred.

## [Milestone 3.3.2A Final Hardening] - 2026-12-30

### Changed (Documentation-Only Launch-Recovery Hardening — `down-svcmgr` Not Yet Implemented)
- **Two-Phase Provisional-to-Confirmed Launch Registration**: Updated [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`docs/decisions/0003-service-manager-design.md`](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md), and [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md) to persist `/run/down/state/<SERVICE_ID>.meta` (`O_NOFOLLOW`, `0600` in `0700` `root:root` dir via atomic `.tmp` + `renameat`) in three explicit stages: `PHASE=launching` pre-`fork()`, `PHASE=forked` (`PID`, `PGID`, `STARTTIME` from `/proc/<pid>/stat` field 22) **before** releasing the child via `gate_pipe`, and `PHASE=running` upon `exec_pipe` `EOF`, with `MANAGED_SOCKET` always unlinked **before** deleting `.meta`.
- **Exhaustive Fail-Closed Crash Recovery (Cases A–I) & Honest POSIX Scope**: Defined exact intra-boot (`tmpfs`) recovery rules covering crashes before/after `fork()`, during pre-exec setup, post-`execve()`, post-`running`, corrupt/incomplete `.meta` (`[CORRUPT_STATE_META]`), recycled PID mismatch (`starttime` guard), unowned survivors/sockets without valid `.meta` (`[UNOWNED_MANAGED_SOCKET]`, refusing `/proc` cmdline guesses and duplicate launches), and fail-closed `.meta` write failures, while explicitly stating non-atomicity across `fork()`/`execve()`/`renameat()`.

## [Milestone 3.3.2A Corrections] - 2026-12-30

### Changed (Documentation-Only Engineering Hardening — `down-svcmgr` Not Yet Implemented)
- **Pipe Semantics & Log Saturation**: Updated [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`docs/architecture/core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), and [`docs/architecture/resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md) to create pipes with `pipe2(O_CLOEXEC)`, apply `O_NONBLOCK` only to manager read ends (preserving child blocking `stdout`/`stderr` writes), bound per-turn pipe reads (`<= 4 KiB`) into fixed `512 B` stream buffers, forward nonblocking (`MSG_DONTWAIT`) to `/run/down/log.sock`, and account dropped overflow lines/bytes (`DROPPED_LOG_LINES`/`DROPPED_LOG_BYTES`).
- **Nonblocking Bounded Exec Confirmation**: Replaced blocking parent `exec_pipe` reads across [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), and [`docs/decisions/0003-service-manager-design.md`](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md) with epoll-monitored nonblocking `exec_rd` + `EXEC_CONFIRM_TIMEOUT` deadline on the multiplexed `TimerFd`, covering `EOF`, explicit `errno`, premature `SIGCHLD`, and timeout cleanup (`Starting -> Stopping -> Failed` once reaped) with zero leaked FDs or zombies.
- **Process-Group & `PR_SET_PDEATHSIG` Limitations + Manager Crash Recovery**: Clarified across [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md), [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md), [`docs/architecture/service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md), [`docs/architecture/core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), and [ADR-0003](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md) that `PR_SET_PDEATHSIG` applies only to cooperative direct children, descendants calling `setsid()`/`setpgid()` escape `-pgid` signals, `PR_SET_CHILD_SUBREAPER` ends if `down-svcmgr` exits (BusyBox PID 1 takes over zombie reaping), restarted `down-svcmgr` detects surviving tracked instances via `/run/down/state/<SERVICE_ID>.meta` (`(pid, starttime)` verified against `/proc/<pid>/stat`), and complete process-tree containment remains deferred to verified cgroup v2 support.
- **Dependency Cycle vs. Blocked Classification**: Refined Kahn's DAG algorithm in [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md) (and [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md) / [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md)) with deterministic `u64` transitive closure + 2-pass Kahn sorting separating `[MISSING_DEP]`, `[CYCLE_MEMBER]`, and `[BLOCKED_BY_INVALID]` (`DEPENDS_ON` failure propagation) from valid independent subgraphs (`WANTS` detaches invalid targets with `[WANTS_SKIPPED]`).

## [Milestone 3.3.2A] - 2026-12-30

### Added (Design Blueprint Only — `down-svcmgr` Not Yet Implemented)
- [`docs/architecture/service-manager.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager.md): Defined `down-svcmgr` component responsibilities, 9-module internal structure (`system/down-svcmgr/`), 10-state lifecycle machine (`Inactive`, `Queued`, `Starting`, `Running`, `Ready`, `Stopping`, `Stopped`, `Failed`, `Restarting`, `Quarantined`), Kahn DAG resolution pseudocode, unmeasured resource budgets, and open engineering questions.
- [`docs/architecture/service-manifest.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manifest.md): Specified `/etc/down/services/<service_id>.service` `UPPER_SNAKE_CASE` `KEY=VALUE` format reusing `down_runtime::config::KeyValueConfig` (`8 KiB` cap, `O_NOFOLLOW`, Phase 1 vs. deferred field classification) and three complete manifests (`down-logd`, `down-netd`, `down-tv-ui`).
- [`docs/architecture/service-supervision.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-supervision.md): Specified single-threaded `fork()` + `execve()`, `signalfd(SIGCHLD)` + `waitpid` + `pidfd`, `-pgid` process groups, `PR_SET_CHILD_SUBREAPER`, single multiplexed `TimerFd` exponential backoff, burst quarantine, dependency failure propagation, and reverse-order shutdown.
- [`docs/architecture/service-manager-ipc.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-manager-ipc.md): Specified `/run/down/svcmgr.sock` (`DS` v1 `SOCK_SEQPACKET` + `SO_PEERCRED`), `/run/down/notify.sock` (`SCM_CREDENTIALS.pid == unit.pid`), explicit `/run/down/` + `MANAGED_SOCKET` ownership under `flock(svcmgr.lock)`, Phase 1 vs. deferred security boundaries, and BusyBox `S15down-svcmgr` coexistence.
- [`docs/decisions/0003-service-manager-design.md`](file:///D:/DOWN/PROJECT/docs/decisions/0003-service-manager-design.md): Documented ADR-0003 design decisions, rejected alternatives, trade-offs, and uncertainties.

### Changed
- [`docs/architecture/core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), [`docs/architecture/service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`docs/architecture/service-communication.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-communication.md), and [`docs/architecture/resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md): Aligned service manifests, 10-state transitions, wire-framing cross-references, and unmeasured budget baselines with Milestone 3.3.2A specifications (zero Rust, Buildroot, or kernel source files modified).
- [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md): Added Milestone 3.3.2A under Completed and defined Milestone 3.3.2B (`down-svcmgr` Implementation) and Milestone 3.3.3 under Next Up.

## [Milestone 3.3.1B Correction] - 2026-12-29

### Fixed
- **Wired `NOTIFY_SOCKET` in `down-logd` production startup ([`system/down-logd/src/main.rs`](file:///D:/DOWN/PROJECT/system/down-logd/src/main.rs))**:
  - Added `resolve_notify_socket()` reading `down_runtime::notify::NOTIFY_ENV_VAR` at executable startup and passing the resolved `Option<&Path>` explicitly into `DownLogd::bind(&config, notify_socket.as_deref())`, keeping behavior safe when `NOTIFY_SOCKET` is unset, empty, or unreachable while reusing `down_runtime::notify`.
  - Added isolated production-executable subprocess tests in [`system/down-logd/tests/logd_integration.rs`](file:///D:/DOWN/PROJECT/system/down-logd/tests/logd_integration.rs) verifying `READY=1` after socket/log initialization and `STOPPING=1` on both `SIGTERM` and `SIGINT`, unset `NOTIFY_SOCKET`, and unavailable notification socket paths without mutating parent environment variables.
  - Added unit test `tests::resolves_notify_socket_from_env_safely` in `main.rs`.

### Verified
- `cargo fmt --all -- --check`: passed; `RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked`: `38/38` host tests passed (`24` `down-runtime`, `7` `down-logd` lib, `1` `down-logd` bin, `4` `logd_integration` including subprocess tests, `2` `down-info`).
- Buildroot ARM64 stripped `/usr/bin/down-logd`: `299,656` bytes (`text=284077, data=9896, bss=232`); `build-down.sh` & `tests/verify-milestone-3.2.sh` (`5/5`) passed.
- QEMU ARM64 (`Linux 6.18.7`, glibc `2.44`): all `38/38` cross-compiled ARM64 tests passed natively inside QEMU (`24` `down-runtime`, `2` `down-info`, `7` `down-logd` lib, `1` `down-logd` bin, `4` `logd_integration` executing `/usr/bin/down-logd`).

## [Milestone 3.3.1B] - 2026-12-29

### Added
- Implemented the first DOWN OS core daemon [`system/down-logd/`](file:///D:/DOWN/PROJECT/system/down-logd/README.md) (`down-logd v0.1.0`, `edition = "2024"`, zero external dependencies, built on `down-runtime`):
  - `src/protocol.rs` — bounded `<LEVEL>\0<SERVICE>\0<MESSAGE>` parser (`576` B datagram cap, `32` B `[A-Za-z0-9._-]` service ID, `512` B message cap, all 8 severity levels `EMERGENCY..DEBUG`, UTF-8/empty/trailing-NUL rejection) and zero-heap-allocation `768` B stack formatter with control-character sanitization and kernel `SCM_CREDENTIALS` (`pid`/`uid`/`gid`) attribution.
  - `src/config.rs` — `KEY=VALUE` configuration loader (`--config`, `DOWN_LOGD_CONFIG`, `/etc/down/logd.conf`) supporting `socket_path`, `log_file`, `log_file_mode`, and `max_file_bytes` while rejecting unknown keys or permissive file modes (`> 0o660` / exec bits / world bits).
  - `src/storage.rs` — append-only `O_NOFOLLOW` regular-file writer creating parent directories safely, tightening pre-existing file permission bits, enforcing `max_file_bytes` (`512 KiB` default) without truncating existing logs, and handling write I/O failures safely.
  - `src/daemon.rs` & `src/main.rs` — single-threaded `Epoll` + `SignalFd` (`SIGTERM`/`SIGINT`) loop on `UnixDgramSocket::bind(..., true)` (`SO_PASSCRED`) with signal-priority shutdown stopping new message intake, flushing/syncing storage, and emitting `READY=1`/`STOPPING=1` notifications.
  - `tests/logd_integration.rs` & `system/down-logd/README.md` — unit and end-to-end daemon tests covering all 8 severities, invalid inputs/oversized datagrams/missing credentials, forged payload rejection, multi-client writes, append preservation, restrictive modes, file-cap/write errors, `SIGTERM`/`SIGINT` graceful shutdown, `READY=1`/`STOPPING=1` notifications, bind conflict `AddrInUse`, and post-drop socket-path preservation.
- Packaged `down-logd` natively in `BR2_EXTERNAL`: added [`package/down-logd/`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-logd/down-logd.mk), enabled `BR2_PACKAGE_DOWN_LOGD=y` in `down_qemu_aarch64_defconfig`, installed `/usr/bin/down-logd` (`0755`), and refactored [`external.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/external.mk) + [`down-system.mk`](file:///D:/DOWN/PROJECT/buildroot/down-external/package/down-system/down-system.mk) to share `DOWN_BUILD_RUST_PACKAGE`.

### Changed
- Updated Root [`Cargo.toml`](file:///D:/DOWN/PROJECT/Cargo.toml) & [`Cargo.lock`](file:///D:/DOWN/PROJECT/Cargo.lock) to include workspace member `system/down-logd`.
- Updated [`down-system/scripts/build-down.sh`](file:///D:/DOWN/PROJECT/down-system/scripts/build-down.sh) and [`buildroot/down-external/board/qemu-aarch64/post-build.sh`](file:///D:/DOWN/PROJECT/buildroot/down-external/board/qemu-aarch64/post-build.sh) to validate, build, permission-normalize, and verify `/usr/bin/down-logd` inside `rootfs.ext4` via `debugfs`.
- Updated [`README.md`](file:///D:/DOWN/PROJECT/README.md), [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md), [`core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), [`service-communication.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-communication.md), [`service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), and [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md). (`down-svcmgr`, `down-healthd`, and `down-init` remain unimplemented.)

### Verified
- `cargo fmt --all -- --check`: passed; `cargo tree --workspace --offline`: zero external crates.
- Host workspace tests (`RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked`): `35/35` passed (`24` `down-runtime`, `7` `down-logd` lib, `2` `logd_integration`, `2` `down-info`).
- Buildroot ARM64 stripped `/usr/bin/down-logd`: `299,656` bytes (`text=283885, data=9896, bss=232`), linking `libgcc_s.so.1` and `libc.so.6`; `build-down.sh` & `tests/verify-milestone-3.2.sh` (`5/5` checks) passed.
- QEMU ARM64 (`Linux 6.18.7`, glibc `2.44`): `/usr/bin/down-logd` live run (`Threads: 1`, `Pss: 588 KiB`, `VmRSS: 1,604 KiB`, `Private_Dirty: 104 KiB`, `0640` log file, clean `SIGTERM` shutdown, duplicate bind `AddrInUse`), plus `33/33` ARM64 tests passed (`24` `down-runtime`, `7` `down-logd` lib, `2` `logd_integration`).

## [Milestone 3.3.1A — Socket Cleanup Hardening] - 2026-12-29

### Fixed
- **Removed racy destructor path unlinking (`system/down-runtime/src/ipc.rs`)**:
  - Removed `OwnedSocketPath` and automatic filesystem `remove_file()` from `Drop` on `UnixSeqpacketListener` and `UnixDgramSocket` (eliminating the non-atomic `symlink_metadata()`-then-`remove_file()` TOCTOU window).
  - Dropping or closing a bound socket now closes only its kernel `OwnedFd` while leaving its filesystem path untouched; `/run/down` socket path creation/cleanup is explicitly assigned to `down-svcmgr` lifecycle control under dedicated directory permissions.
  - Preserved non-unlinking `bind()` safety (`AddrInUse` / `EADDRINUSE` on any existing active socket, stale socket, regular file, directory, or symlink).

### Documentation & Verification
- Updated `ipc.rs` docstrings, [`system/down-runtime/README.md`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md), [`service-communication.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-communication.md), [`core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), [`service-lifecycle.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-lifecycle.md), [`resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md), [`README.md`](file:///D:/DOWN/PROJECT/README.md), [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md), and `CHANGELOG.md`.
- Updated `ipc.rs` and `notify.rs` tests to assert socket paths remain on disk after `Drop` (and reject subsequent `connect`/`send_to` with `ConnectionRefused`), replacement paths stay untouched, and active `UnixSeqpacketListener`/`UnixDgramSocket` binds never remove existing entries.
- Verified `cargo fmt --all -- --check`, `26/26` host tests (`24` `down-runtime` + `2` `down-info`), ARM64 release cross-build (`libdown_runtime.rlib` `528,524` B; `down-info` `320,136` B), `build-down.sh`, `5/5` `tests/verify-milestone-3.2.sh` checks, `24/24` ARM64 QEMU `down-runtime` tests (`0.11s`), and live QEMU `down-info` execution. (`down-logd` remains unimplemented.)

## [Milestone 3.3.1A Corrections] - 2026-12-29

### Fixed
- **Unix socket lifecycle & ownership safety (`system/down-runtime/src/ipc.rs`)**:
  - Removed pre-bind `remove_stale_socket_if_present()` auto-unlinking from `UnixSeqpacketListener::bind` / `bind_with_backlog` and `UnixDgramSocket::bind`; existing sockets (active or stale), regular files, directories, and symlinks now fail `bind(2)` with `ErrorKind::AddrInUse` without modification.
  - Added `(dev, ino)` ownership tracking (`OwnedSocketPath`, dropped before `OwnedFd` while the kernel still pins the filesystem inode) so `Drop` only unlinks paths still matching the original bound socket inode and never removes replacement sockets, regular files, or symlinks.
- **Nonblocking `SOCK_SEQPACKET` connection lifecycle (`system/down-runtime/src/ipc.rs`, `src/ffi.rs`)**:
  - Added explicit `ConnectionState` (`Connected`, `InProgress`, `PendingRetry`, `Failed`), `connection_state()`, `is_connected()`, and `finish_connect(&mut self) -> Result<bool>`.
  - Handled `EINPROGRESS`, `EALREADY`, `EINTR`, `EAGAIN`, and `EISCONN` explicitly on `connect(2)`, verified async completion via nonblocking `poll()`, `getsockopt(SOL_SOCKET, SO_ERROR)`, `POLLERR`, and `getpeername(2)`, and gated `send()`, `send_bounded()`, `recv()`, and `peer_credentials()` on `ConnectionState::Connected` (`ErrorKind::NotConnected` otherwise).
  - Updated `src/ffi.rs` with `SOL_SOCKET`/`SO_ERROR`, `POLLOUT`/`POLLERR`/`POLLHUP`, `EISCONN`/`ENOTCONN`/`EALREADY`/`EINPROGRESS`, `PollFd` (compile-time asserted on both `x86_64` and `aarch64`), `poll()`, and `getpeername()`.

### Documentation & Testing
- Updated [`system/down-runtime/README.md`](file:///D:/DOWN/PROJECT/system/down-runtime/README.md), [`docs/architecture/service-communication.md`](file:///D:/DOWN/PROJECT/docs/architecture/service-communication.md), [`docs/architecture/core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md), [`docs/architecture/resource-budget.md`](file:///D:/DOWN/PROJECT/docs/architecture/resource-budget.md), [`README.md`](file:///D:/DOWN/PROJECT/README.md), [`ROADMAP.md`](file:///D:/DOWN/PROJECT/ROADMAP.md), and [`down-system/README.md`](file:///D:/DOWN/PROJECT/down-system/README.md).
- Added unit tests for active/stale socket `AddrInUse` non-removal, regular file/directory/symlink protection, replacement socket/file/symlink `Drop` ownership checks, missing/`ECONNREFUSED` sockets, saturated-backlog `PendingRetry` + recovery + listener-close failure, `NotConnected` I/O guards, `InProgress` `Epoll` + `SO_ERROR` + `getpeername` completion, and real kernel `SO_ERROR != 0` failure (`ECONNRESET`).
- Verified `cargo fmt --all -- --check`, `26/26` host tests (`24` `down-runtime` + `2` `down-info`), ARM64 release cross-build (`libdown_runtime.rlib` `539,762` B; `down-info` `320,136` B), `build-down.sh`, `5/5` `tests/verify-milestone-3.2.sh` checks, `24/24` ARM64 `down-runtime` tests in QEMU (`0.11s`), and live QEMU `down-info` execution. (`down-logd` remains unimplemented pending engineering review.)

## [Milestone 3.3.1A] - 2026-12-29

### Added
- Implemented the shared internal Rust runtime foundation crate `down-runtime` (`system/down-runtime/`, zero external dependencies, `edition = "2024"`):
  - `src/ffi.rs` — direct glibc `2.44` `extern "C"` FFI bindings with compile-time layout/offset assertions for `aarch64` (`struct epoll_event` `16` B aligned) and `x86_64` (`12` B packed).
  - `src/error.rs` — `DownError`, `Result<T>`, `Display`, `std::error::Error`, `From<io::Error>`.
  - `src/config.rs` — bounded strict `KEY=VALUE` configuration parser (`KeyValueConfig`, `ConfigOptions`, `64 KiB` default cap, comment/quote handling, duplicate-key rejection).
  - `src/event.rs` — RAII wrappers for Linux `epoll_create1`/`epoll_ctl`/`epoll_wait`, `timerfd_create`/`timerfd_settime`, and `signalfd` (`SignalSet`, `SignalMaskGuard`, `SignalFd`).
  - `src/ipc.rs` — bounded non-blocking `AF_UNIX` `SOCK_SEQPACKET` (`SO_PEERCRED`) and `SOCK_DGRAM` (`SO_PASSCRED` + `SCM_CREDENTIALS` via `recvmsg()`) sockets with automatic path cleanup on `Drop`.
  - `src/notify.rs` — `NOTIFY_SOCKET` datagram helpers for `READY=1`, `STOPPING=1`, `WATCHDOG=1`, plus `NotifyReceiver` with kernel credential verification.
  - `src/sysinfo.rs` — reusable parsers for `/proc/meminfo`, `/proc/stat`, `/proc/uptime`, `/proc/loadavg`, `/proc/<pid>/status`, `/proc/cpuinfo`, `/sys`, device-tree, and `/etc/os-release`.
  - `system/down-runtime/README.md` — crate documentation, public API overview, error model, and build/test commands.
- Established root Cargo workspace (`Cargo.toml`, `Cargo.lock`, `.cargo/config.toml`) sharing `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`) and ARM64 cross-linker/sysroot configuration.

### Changed
- Refactored `down-system` (`down-info`) to consume `down_runtime::sysinfo` instead of duplicating `/proc`, `/sys`, device-tree, and `os-release` parsers (moved crate lockfile to workspace root `Cargo.lock`).
- Updated `buildroot/down-external/external.mk` and `buildroot/down-external/package/down-system/down-system.mk` to share `DOWN_RUST_WORKSPACE_SITE` and `DOWN_RUST_WORKSPACE_RSYNC_EXCLUSIONS` across future Buildroot Rust packages.
- Updated `down-system/scripts/build-down.sh` to validate workspace manifests and run `cargo test --workspace --offline --locked`.
- Updated `docs/decisions/0002-core-services-architecture.md`, `docs/architecture/core-services.md`, `README.md`, `ROADMAP.md`, `down-system/README.md`, and `CHANGELOG.md`. (Core daemons `down-logd`, `down-svcmgr`, `down-healthd`, and `down-init` remain unimplemented pending Milestone 3.3.1B+.)

### Verified
- Host unit tests (`RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked`): `22/22` passed (`20` `down-runtime` + `2` `down-info`), zero warnings.
- Offline dependency audit (`cargo tree --workspace --offline`): `down-info v0.1.0 -> down-runtime v0.1.0` (`0` external crates).
- ARM64 release cross-build (`libdown_runtime.rlib` `504,802` B; Buildroot stripped `/usr/bin/down-info` `320,136` B, `text=305265, data=10328, bss=200`, linking `libgcc_s.so.1` and `libc.so.6`).
- Full `build-down.sh` and `tests/verify-milestone-3.2.sh`: all `5/5` Milestone 3.2 regression checks passed.
- Live QEMU ARM64 (`Linux 6.18.7`, glibc `2.44`): `down-info` executed cleanly as `root` with DOWN OS identity, and cross-compiled `down-runtime` unit tests passed `20/20` (`--test-threads=1`).

## [Milestone 3.3.0] - 2026-12-29

### Added
- Completed core userspace services architecture design (documentation-only milestone; no runtime services implemented or Buildroot/kernel configs changed):
  - `docs/architecture/core-services.md` — process model, `down-runtime` library vs. daemon executables, `down-logd`, `down-svcmgr`, `down-healthd`, staged `down-init` migration with failure handling and BusyBox rollback, future cgroup v2 prerequisites, and future TV subsystem accommodation.
  - `docs/architecture/service-lifecycle.md` — declarative `KEY=VALUE` unit manifests, DAG dependencies, `NOTIFY_SOCKET` (`SO_PASSCRED` + `SCM_CREDENTIALS`) readiness, `signalfd(SIGCHLD)` reaping, exponential backoff with burst quarantine, reverse-order graceful shutdown, and PID 1 failure/rollback handling.
  - `docs/architecture/service-communication.md` — evaluation and selection of `AF_UNIX` (`SOCK_SEQPACKET` + `SO_PEERCRED`, `SOCK_DGRAM` + `SO_PASSCRED`/`SCM_CREDENTIALS`), zero-trust payload rules, bounded wire framing, and future `SCM_RIGHTS` FD passing for zero-copy media/graphics.
  - `docs/architecture/resource-budget.md` — measured Milestone 3.1/3.2 RAM/rootfs baseline, proposed (unmeasured) Milestone 3.3+ budgets, accurate virtual vs. resident vs. `Pss` thread-stack accounting, explicit cgroup v2 prerequisites, and QEMU measurement methodology.
  - `docs/decisions/0002-core-services-architecture.md` — Architecture Decision Record capturing alternatives, rationale, trade-offs, and open implementation questions.
- Updated `ROADMAP.md` and `CHANGELOG.md`.

## [Milestone 3.2] - 2026-12-29

### Added
- Created `BR2_EXTERNAL` tree at `buildroot/down-external/` (`name: DOWN`):
  - `external.desc`, `Config.in`, `external.mk`
  - `package/down-system/Config.in` and `package/down-system/down-system.mk` (`generic-package` compiling `down-system/` from source with host Rust `1.101.0`, Buildroot GCC `15.3.0`, and glibc sysroot, preserving `[profile.release]`)
  - `board/qemu-aarch64/rootfs-overlay/usr/lib/os-release` defining DOWN OS identity (`NAME="DOWN OS"`, `ID=down`, `PRETTY_NAME="DOWN OS"`, `VERSION_ID="0.1.0"`, `VERSION="0.1.0"`, `ID_LIKE=buildroot`)
  - `board/qemu-aarch64/post-build.sh` enforcing `0644` on `/usr/lib/os-release`, `../usr/lib/os-release` symlink at `/etc/os-release`, and `0755` on `/usr/bin/down-info`
  - `configs/down_qemu_aarch64_defconfig` preserving ARM64 `virt`, Linux `6.18.7`, glibc, EXT4, BusyBox init, `down-os` hostname/issue, and QEMU `start-qemu.sh` generation
- Added packaging ADR at `docs/decisions/0001-down-system-buildroot-packaging.md`.
- Added automated verification suite `tests/verify-milestone-3.2.sh`.

### Changed
- Updated `down-system/src/main.rs` to read `OS Identity` (`NAME`) and `OS Release` (`PRETTY_NAME`, `ID`, `VERSION_ID`, `ID_LIKE`) dynamically from `/etc/os-release` (`/usr/lib/os-release` fallback) with zero hardcoded release strings, and added unit tests for DOWN OS release metadata and missing-file fallback.
- Updated `down-system/scripts/build-down.sh` to validate Rust/Buildroot/`BR2_EXTERNAL`, run unit tests, compile and install `down-system` natively through Buildroot (`down-system-rebuild` / `down-system`), verify ARM64 ELF and dynamic dependencies, rebuild `rootfs.ext4`, and verify `/usr/bin/down-info` and `os-release` inside `rootfs.ext4` via `debugfs`.
- Updated `/home/down/DOWN-BUILDS/qemu-aarch64/.config` to register `BR2_EXTERNAL` `DOWN`, enable `BR2_PACKAGE_DOWN_SYSTEM=y`, and switch `BR2_ROOTFS_OVERLAY` and `BR2_ROOTFS_POST_BUILD_SCRIPT` to `$(BR2_EXTERNAL_DOWN_PATH)/board/qemu-aarch64/...`.
- Updated `README.md`, `ROADMAP.md`, `CHANGELOG.md`, and `down-system/README.md`.

### Removed
- Removed precompiled `down-system/overlay/usr/bin/down-info` binary and Milestone 3.1 `down-system/scripts/post-build.sh` from the build process.

### Verified
- `cargo test --target x86_64-unknown-linux-gnu`: 8/8 unit tests passed.
- `build-down.sh`: clean build and incremental `down-system-rebuild` both succeeded (exit `0`).
- `tests/verify-milestone-3.2.sh`: all 5 automated verification checks passed (unit tests, `BR2_EXTERNAL`/spec validation, ARM64 ELF + glibc compatibility, `debugfs` byte-for-byte `rootfs.ext4` verification, and `down_qemu_aarch64_defconfig` reproducibility).

## [Milestone 3.1] - 2026-12-29

### Added
- Enhanced `down-system` (`down-info v0.1.0`) in Rust (`std`-only, zero external dependencies) to report real runtime system information from `/proc`, `/sys`, device-tree, and `/etc/os-release`.
- Configured `down-system/.cargo/config.toml` and `Cargo.toml` release profile (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`).
- Added initial `build-down.sh`, `.gitattributes`, and `.gitignore` updates (`artifacts/buildroot-qemu-aarch64/`).
- Verified live QEMU boot via `start-qemu.sh` and `down-info` execution as `root`.
