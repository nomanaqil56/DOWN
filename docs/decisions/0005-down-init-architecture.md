# ADR-0005: `down-init` Minimal PID 1 Architecture & Coexistence Strategy

- **Date**: 2026-12-31
- **Status**: Design Drafted — Awaiting Independent Approval (Milestone M3.3.4A; implementation M3.3.4B **NOT** started, `H1–H9`/`Q1–Q11` **designed only — not executed**, and BusyBox `/sbin/init` remains unchanged and active)
- **Milestone**: M3.3.4A
- **Related Specification**: [`docs/architecture/down-init.md`](../architecture/down-init.md)
- **Supersedes / Extends**: Extends Section 4.5 of [`core-services.md`](../architecture/core-services.md) and preserves [ADR-0002](0002-core-services-architecture.md), [ADR-0003](0003-service-manager-design.md), and [ADR-0004](0004-cgroup-v2-containment.md)

---

## 1. Context

DOWN OS currently boots Buildroot `2026.11` / Linux `6.18.7` (`aarch64` QEMU `virt`) with BusyBox `/sbin/init` (`BR2_INIT_BUSYBOX=y`) running `/etc/inittab` and `/etc/init.d/rcS` (`S15down-svcmgr`, `S20down-healthd`). Native Rust core daemons (`down-runtime`, `down-logd`, `down-svcmgr`, `down-healthd`) and Stage 1 cgroup v2 process containment are implemented and verified under BusyBox PID 1.

Transitioning PID 1 to a native Rust binary (`down-init`) enables structured embedded/TV boot sequencing without shell startup scripts while preserving strict crash containment and rollback guarantees. Milestone M3.3.4A establishes the engineering design and constraints prior to coding in Milestone M3.3.4B.

---

## 2. Decisions

### Decision 1: Keep `down-init` Strictly Minimal and Delegate Supervision to `down-svcmgr`
`down-init` (PID 1) will handle only:
1. Essential virtual mounts (`/proc`, `/sys`, `/dev` fallback, `/dev/pts`, `/dev/shm`, `/tmp`, `/run`, `/run/down/{,state}`, `/sys/fs/cgroup`), `/` read-write remount, and hostname setup.
2. Linux PID 1 signal dispatching and unbounded `waitpid(-1, WNOHANG)` zombie reaping for both direct children and adopted orphans.
3. Launching and supervising solely `/usr/bin/down-svcmgr` (with sliding-window restart bounds and interactive rescue shell fallback on persistent manager crash).
4. Early boot `/dev/kmsg` logging with bounded `16 KiB` nonblocking forwarding once `/run/down/log.sock` becomes active.
5. Clean system shutdown (`RpcOp::Shutdown` / targeted `SIGTERM`/`SIGKILL` strictly for `down-svcmgr` & tracked direct children + emergency `/sys/fs/cgroup/down/{manager,services/*}` `cgroup.kill` verified via `populated=0` and empty `cgroup.procs` -> read-only `/proc` audit `DegradedAudit` if `cgroup2` unavailable -> `sync()` + bounded userspace `umount2()` / `MS_RDONLY` retries + lazy non-root `MNT_DETACH` + explicit `EBUSY` mount diagnostics acknowledging kernel VFS I/O may block -> `reboot(2)`, with **global `kill(-1)` prohibited**).

All service manifest parsing, DAG topological ordering, capability dropping, pinned `execveat`, `ConfinementClass` classification, `DS` v1 RPC handling, and `.meta` quarantine recovery remain exclusively in `down-svcmgr`.

### Decision 2: Use `SignalMaskGuard` + `SignalFd` Safely & Adopt `-C panic=abort` Without Panic-Hook Recovery Illusions
Auditing Linux `6.18.7` `kernel/signal.c` confirms that signals blocked via `pthread_sigmask(SIG_BLOCK)` are **not** dropped by `sig_ignored()` (`kernel/signal.c:113`) even on `SIGNAL_UNKILLABLE` PID 1 with `SIG_DFL`. `down-init` will permanently keep `SIGCHLD`, `SIGTERM`, `SIGINT`, `SIGUSR1`, `SIGUSR2`, and `SIGHUP`/`SIGQUIT` (extended in M3.3.4B) blocked inside PID 1's lifetime `Epoll` + `SignalFd` loop, reset the signal mask and `SIGPIPE=SIG_DFL` in forked children prior to `execve()`, and treat recoverable errors strictly via `Result` state transitions (`RescueShell` / `FaultParked`, never returning from `main()`).

Because Rust's `std::panic::set_hook` cannot cancel a panic and unwinding/aborting kills PID 1 (`Attempted to kill init!`), `down-init` will be compiled with **`-C panic=abort`** (without modifying workspace-wide `Cargo.toml` test semantics), eliminate panics statically (`#![deny(clippy::unwrap_used)]`, `expect_used`, `indexing_slicing`, checked arithmetic), and restrict any panic hook strictly to non-allocating `write(2)` forensics to `/dev/kmsg` & `/dev/console` before aborting. True internal Rust invariant panics or synchronous memory faults remain honestly unrecoverable inside PID 1.

### Decision 3: Preserve BusyBox Power-Control Signals Alongside Optional UID-0 `/run/down/init.sock`
Verified BusyBox `1.38.0` (`init/halt.c` / `init/init.c`) dispatches `SIGUSR1` (halt), `SIGUSR2` (poweroff), `SIGTERM` (reboot), and CAD `SIGINT`. `down-init` will implement this exact signal contract and call `reboot(LINUX_REBOOT_CMD_CAD_OFF)` so existing `/sbin/poweroff`, `/sbin/reboot`, and `/sbin/halt` continue working unmodified during Stage 2/3 coexistence. An optional mode `0600` `/run/down/init.sock` (`SOCK_SEQPACKET` + `SO_PEERCRED` `uid == 0`) permits decoupled CLI control (`down-init ctl`) in future applet-minimal builds.

### Decision 4: Enforce Single-Image `down-healthd` Coexistence Under Canonical `down-svcmgr` Ownership
During Stage 2 (`init=/usr/bin/down-init` QEMU testing), the Buildroot image retains `BR2_INIT_BUSYBOX=y` and unmodified `/sbin/init -> ../bin/busybox`. Rather than splitting duplicate service directories, a single `/etc/down/services/down-healthd.service` (`DEPENDS_ON=down-logd`, `USER=root` / `CooperativeRoot`, `MANAGED_SOCKET=/run/down/healthd.sock`) places `down-healthd` cleanly under `down-svcmgr` in both boot modes, while `/etc/init.d/S20down-healthd` queries `down-svcmgr ctl status down-healthd` and delegates lifecycle whenever `down-healthd.service` is registered (preventing `start-stop-daemon` duplicates alongside atomic non-unlinking `HealthControlServer::bind`, preserving M3.3.3D `CooperativeRoot` quarantine if a stale socket remains). Normal interactive serial `getty` stays decoupled from PID 1 (`console-getty.service` dev profile vs `/etc/inittab`), whereas `down-init` owns only `/dev/console` emergency rescue (`RESCUE_SHELL=/bin/sh` dev default, `disabled` / `FaultParked` option for hardened TV hardware and shell-failure anti-spin).

### Decision 5: Preserve M3.3.3C/D Security & Containment Guarantees Without Exception
`down-init` sits in root cgroup `/`, creates `/run/down` (`0755`) and `/run/down/state` (`0700`) safely with `O_NOFOLLOW` verification, never wipes `.meta` files across `down-svcmgr` restarts, never treats missing `MANAGED_SOCKET` paths as process-tree termination proof, and invokes `cgroup.kill` sweep over `/sys/fs/cgroup/down/services/*` strictly during explicit OS shutdown escalation after manager timeout/failure.

### Decision 6: Keep PID 1 Only Syscalls Out of Unrelated Daemons Until M3.3.4B
POSIX/Linux syscalls absent from `down-runtime::ffi` (`mount`, `umount2`, `sync`, `reboot`, `waitpid`, `fork`, `execve`, `kill`, `sethostname`, `setsid`, `tcsetpgrp`, `umask`) will remain cleanly scoped to `down-init/src/sys.rs` (or an isolated platform helper module) during Milestone M3.3.4B, keeping `down-logd` and `down-healthd` attack surfaces unchanged (runtime socket permissions already use pre-bind `fchmod` via `down-runtime` without touching process-wide `umask`).

---

## 3. Alternatives Considered & Rejected

| Alternative | Reason Rejected |
| :--- | :--- |
| **Monolithic PID 1 merging `down-svcmgr` into `down-init`** | Duplicates tested supervision logic and turns any manifest/IPC/cgroup parser bug into an unrecoverable kernel panic (`Attempted to kill init!`). Also violates Linux cgroup v2 no-internal-process hierarchy isolation. |
| **Direct custom IPC `poweroff` replacement only (dropping `SIGUSR1`/`SIGUSR2`/`SIGTERM`)** | Breaks standard BusyBox `/sbin/poweroff`, `/sbin/reboot`, `/sbin/halt` tools used in rescue shells and automated QEMU verification. |
| **Immediate `/sbin/init` switch in Milestone M3.3.4B** | Violates staged migration rules; risks bricking developer images before live QEMU PID 1 tests and BusyBox recovery checks are verified. |
| **Hardcoded `/bin/sh` emergency shell unconditionally even on production TVs** | Exposes unauthenticated root shell on physical UART hardware lines; configurable `RESCUE_SHELL=disabled` keeps development QEMU debuggable while allowing production lockdown. |
| **Clearing `/run/down/state/*.meta` on `down-svcmgr` crash** | Destroys M3.3.3D crash-recovery state, forgets `ConfinementClass`, and risks spawning duplicate daemons alongside surviving service processes. |

---

## 4. Consequences

- **Positive**:
  - Preserves 100% of verified BusyBox boot and `down-runtime`/`down-logd`/`down-svcmgr`/`down-healthd` stability during architecture design and early Stage 2 testing.
  - Keeps future `down-init` binary compact (zero third-party crates, minimal `epoll` state machine, decoupled from service manifest complexity).
  - Guarantees reversible recovery (`init=/bin/busybox init` or dropping `init=/usr/bin/down-init`) at every migration checkpoint.
- **Costs & Constraints**:
  - Requires careful Stage 2 coexistence handling for services started by `/etc/init.d/rcS` today (`down-healthd`, optional serial `getty`, future `down-netd`/`seedrng`).
  - Adds one process hop (`PID 1` supervising `down-svcmgr`) over a monolithic PID 1, trading negligible `~837 kB` manager RSS for crash isolation and supervisor recoverability.

---

## 5. Implementation Boundary

This ADR authorizes **design and documentation only**. Writing `system/down-init/`, adding `mount`/`reboot`/`sync` FFI wrappers, touching Buildroot packages/rootfs scripts, or testing `init=/usr/bin/down-init` in QEMU starts only under **Milestone M3.3.4B** after independent approval of Milestone M3.3.4A.
