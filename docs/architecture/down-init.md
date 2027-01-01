# DOWN Init Architecture (`down-init`)

- **Milestone**: M3.3.4A — `down-init` (Future PID 1) Architecture and Engineering Design
- **Status**: **Design Drafted — Awaiting Independent Approval (`M3.3.4B` NOT Started; `H1–H9` & `Q1–Q11` Designed Only — NOT Executed)**; BusyBox `/sbin/init` remains the active PID 1 across `BR2_INIT_BUSYBOX=y` until Milestone M3.3.4B implementation and Stage 2 acceptance + recovery gates pass
- **Primary Component**: Future `system/down-init/` (`/usr/bin/down-init`)
- **Decision Record**: [ADR-0005](../decisions/0005-down-init-architecture.md)
- **Baseline Platform**: Linux `6.18.7` (`aarch64`, QEMU `virt` `cortex-a53`), glibc `2.44`, Rust `1.101.0` (edition `2024`), Buildroot `2026.11` (`buildroot/down-external/`)

---

## 1. Purpose, Design Principles & Boundary Separation

`down-init` is the future native Rust PID 1 process for DOWN OS. Its sole mandate is minimal, deterministic operating-system bootstrap, global orphan/child reaping, supervision of the top-level service manager (`down-svcmgr`), emergency fallback recovery, and clean filesystem teardown + power control (`poweroff`, `reboot`, `halt`).

Using Rust does **not** by itself make PID 1 fast, small, or bug-free. Speed, memory efficiency, and fault tolerance must come from strict structural restraint: single-threaded `epoll`/`signalfd`/`timerfd` operation, zero third-party crates, bounded fixed-size buffers, dynamic `libc.so.6`/`libgcc_s.so.1` linking, zero blocking calls in the supervision loop, and keeping complex runtime state outside PID 1.

### 1.1 Strict Responsibility Boundaries

| Component | Owned Responsibilities | Explicitly Excluded Responsibilities |
| :--- | :--- | :--- |
| **Linux Kernel (`6.18.7`)** | Mount initial rootfs (`root=/dev/vda`), automount `devtmpfs` on `/dev` (`CONFIG_DEVTMPFS=y`, `CONFIG_DEVTMPFS_MOUNT=y`), enforce `SIGNAL_UNKILLABLE` on global PID 1, route CAD (`SIGINT` after `LINUX_REBOOT_CMD_CAD_OFF`), enforce `cgroup2` process trees, reparent orphans to PID 1 (unless absorbed by an active subreaper), execute `reboot(2)` | Userspace mount policy (`/proc`, `/sys`, `/run`, `/sys/fs/cgroup`), log collection, service restarts, filesystem unmount order |
| **`down-init` (`PID 1`, future)** | Parse bounded `/etc/down/init.conf`, mount/validate early virtual filesystems, remount `/` read-write, create `/run/down/` runtime directories, handle PID 1 signals + reap all direct children & adopted orphans, launch & supervise **only** `/usr/bin/down-svcmgr`, bridge early `/dev/kmsg` -> `down-logd` notices, provide emergency `/dev/console` rescue fallback on fatal boot failure, orchestrate shutdown + `sync()` + reverse `umount2()` + `MS_RDONLY` + `reboot(2)` | Parsing `.service` manifests, dependency DAG resolution, service restarts/backoffs, capability dropping, cgroup leaf creation, `SO_PEERCRED` service RPC, hardware/sensor telemetry, normal application log persistence |
| **`down-svcmgr`** | Discover `/etc/down/services/*.service`, resolve DAG, manage `/sys/fs/cgroup/down/{manager,services/<id>}`, `fork` + pre-exec capability/FD/cgroup confinement + pinned `execveat`, supervise units (`NOTIFY_SOCKET`, `pidfd`, `EPOLLPRI`), run `DS` v1 (`/run/down/svcmgr.sock`), reverse-ordered unit shutdown (`down-logd` strictly last) | PID 1 orphan reaping after manager exit, early `/proc`/`/sys`/`/run` mounting, rootfs read-only remount, rescue shell supervision, `reboot(2)` syscall |
| **`down-logd`** | Bind `/run/down/log.sock` (`SO_PASSCRED`), authenticate via kernel `SCM_CREDENTIALS`, persist `/var/log/down.log` + `.1` rotation (`2 x 256 KiB`), emit `READY=1`/`STOPPING=1` | Boot orchestration, reading `/dev/kmsg` or owning kernel console |
| **`down-healthd`** | Collect `/proc/*` CPU/memory/uptime/process telemetry, probe `/run/down/svcmgr.sock` & `/run/down/log.sock`, evaluate thresholds, serve `DH` v1 on `/run/down/healthd.sock` | Process supervision, shutdown execution, killing misbehaving services |
| **Future `down-devd` / `down-netd` / `getty`** | Hotplug uevents, DHCP/network setup, optional development TTY login | Managed by `down-svcmgr` as normal services (`Tier 1`/`Tier 2`), **not** inside `down-init` |

### 1.2 Why `down-init` Must Not Absorb `down-svcmgr`

1. **Crash containment**: A defect in manifest parsing, IPC decoding, or cgroup bookkeeping can crash `down-svcmgr` and trigger controlled restart by PID 1. If that logic lived in PID 1, any abort would trigger an unrecoverable Linux kernel panic (`Attempted to kill init!`).
2. **Privilege & cgroup separation**: Keeping `down-init` in the root cgroup (`/`) while `down-svcmgr` isolates itself into `/sys/fs/cgroup/down/manager` preserves Linux cgroup v2 internal-process constraints cleanly and lets PID 1 sweep `/sys/fs/cgroup/down/services/*` if `down-svcmgr` fails during shutdown.
3. **Zero duplication**: All `DS` v1 IPC, DAG sorting, `ConfinementClass` verification, and `.meta` quarantine logic already implemented and tested in `system/down-svcmgr/` stay in one place.

### 1.3 High-Level Architecture Diagram

```mermaid
flowchart TB
    Kernel["Linux 6.18.7 Kernel (devtmpfs /dev, cgroup2, epoll, signalfd, reboot(2))"]
    Init["down-init (PID 1, root cgroup /, early mounts, reaper, supervises down-svcmgr, poweroff/reboot)"]
    Svcmgr["down-svcmgr (cgroup /down/manager, DAG, /down/services/*, DS v1, NOTIFY_SOCKET)"]
    Logd["down-logd (/down/services/down-logd, /run/down/log.sock SCM_CREDENTIALS, /var/log/down.log)"]
    Healthd["down-healthd (/down/services/down-healthd, /run/down/healthd.sock DH v1, /proc telemetry)"]
    Platform["Future Tier 1/2 Services (down-devd, down-netd, down-displayd, down-tv-ui)"]
    Kmsg["/dev/kmsg & /dev/console (Pre-logd boot diagnostics & Rescue Fallback)"]

    Kernel -->|spawns PID 1| Init
    Init -->|mounts /proc /sys /dev/pts /tmp /run /sys/fs/cgroup| Kernel
    Init -->|spawns & supervises| Svcmgr
    Init -.->|early boot + emergency errors| Kmsg
    Init -.->|best-effort NOTICE once connectable| Logd
    Init -.->|RpcOp::Shutdown / SIGTERM; fallback cgroup.kill| Svcmgr
    Svcmgr -->|Tier 1 first, stops last| Logd
    Svcmgr -->|Tier 1+2| Healthd
    Svcmgr -->|Future| Platform
```

---

## 2. Boot Sequence & System Lifecycle

### 2.1 Verified Kernel & Rootfs Preconditions

Audited against the current Buildroot `2026.11` target (`down_qemu_aarch64_defconfig` + Linux `6.18.7` `.config` + rootfs layout):

- **Direct rootfs boot**: `# CONFIG_BLK_DEV_INITRD is not set`; kernel mounts `root=/dev/vda` (`ext2`/`ext4` via `CONFIG_EXT4_USE_FOR_EXT2=y`), mounts `devtmpfs` on `/dev` (`CONFIG_DEVTMPFS=y`, `CONFIG_DEVTMPFS_MOUNT=y`), and executes the configured init binary with `/dev/console` on QEMU `ttyAMA0` (`CONFIG_SERIAL_AMBA_PL011=y`).
- **Rootfs symlinks**: `/var/log -> ../tmp`, `/var/run -> ../run`, `/var/lock -> ../run/lock`, `/var/cache -> ../tmp`, `/var/spool -> ../tmp`, `/var/tmp -> ../tmp`, `/sbin/init -> ../bin/busybox`, `/sbin/{poweroff,reboot,halt} -> ../bin/busybox`.
- **Virtual FS config**: Kernel compiles `CONFIG_PROC_FS=y`, `CONFIG_SYSFS=y`, `CONFIG_TMPFS=y`, `CONFIG_TMPFS_POSIX_ACL=y`, `CONFIG_TMPFS_XATTR=y`, `CONFIG_CGROUPS=y`, `CONFIG_MEMCG=y`, `CONFIG_CGROUP_SCHED=y`.

Because BusyBox `/etc/inittab` and `/etc/init.d/rcS` do **not** execute when booting directly with `init=/usr/bin/down-init`, `down-init` must handle the minimal kernel/OS bootstrap steps directly rather than assuming `/etc/inittab` ran.

### 2.2 Ordered Boot Phases

```mermaid
flowchart LR
    P0["Phase 0: PID 1 Check, Umask & Signal Setup"] --> P1["Phase 1: Essential Mounts & /dev Links"]
    P1 --> P2["Phase 2: Rootfs RW & init.conf"]
    P2 --> P3["Phase 3: /run, /tmp, cgroup2 & Hostname"]
    P3 --> P4["Phase 4: Launch & Supervise down-svcmgr"]
    P4 --> P5["Phase 5: System Readiness & Event Loop"]
    P1 -.->|Critical mount error| R["Emergency Rescue Shell (/dev/console)"]
    P2 -.->|Root RW failure| R
    P4 -.->|Persistent svcmgr crash-loop| R
```

1. **Phase 0 — Entry Verification, Signal Hygiene & Early FD Sanity**
   - Verify `getpid() == 1` before executing mount, signal-mask, or reboot side effects; dispatch CLI help/version/client commands before PID 1 initialization, while host unit tests exercise core boot/shutdown logic via an injected `SystemOps` boundary (Section 10). Never accidentally invoke reboot/mount side effects when executed unprivileged by a normal user.
   - Set `umask(0o022)` explicitly (kernel default may vary).
   - Ensure FDs `0`, `1`, `2` exist and point to `/dev/console` (re-opening `/dev/console` `O_RDWR | O_NOCTTY` if detached).
   - Disable immediate kernel Ctrl-Alt-Del hardware reset via `reboot(LINUX_REBOOT_CMD_CAD_OFF)` (`0x00000000`, subject to `CTRL_ALT_DEL_ACTION != immediate`), so CAD sends `SIGINT` to PID 1.
   - Install `SignalMaskGuard` blocking `SIGCHLD`, `SIGTERM`, `SIGINT`, `SIGUSR1`, `SIGUSR2` (via `down_runtime::event::signals`) plus `SIGHUP` / `SIGQUIT` (to be exposed in M3.3.4B) prior to spawning any child, and create `SignalFd`, `Epoll`, and `TimerFd`. (In children after `fork()`, restore the original/empty signal mask before `execve()` so `down-svcmgr` does not inherit suppressed signals; reset `SIGPIPE = SIG_DFL` in child trampolines.)

2. **Phase 1 — Early Filesystem Mounting & Device Sanity**
   Mounted idempotently (treating `EBUSY` only after verifying via `/proc/mounts` / `statfs` magic that the target already holds the expected filesystem type; symlink-safe checks with `O_NOFOLLOW` on leaf dirs):
   - **`/proc`** (`proc`, `MS_NOSUID | MS_NODEV | MS_NOEXEC`): Required immediately for `/proc/mounts`, `/proc/sys/...`, and `down-healthd` / `down-svcmgr`. Failure is **fatal** -> diagnostic write + emergency rescue shell.
   - **`/sys`** (`sysfs`, `MS_NOSUID | MS_NODEV | MS_NOEXEC`): Required for `cgroup2` mountpoint and kernel hardware topology. Failure is **fatal** -> emergency rescue shell.
   - **`/dev` (`devtmpfs`)**: Verify `/dev/null`, `/dev/console`, `/dev/zero`, `/dev/urandom` already exist from kernel `CONFIG_DEVTMPFS_MOUNT=y`. If `/dev` is not `devtmpfs`, attempt `mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755")`. Failure to verify `/dev/null` and `/dev/console` -> emergency wait/panic prevention loop.
   - **Device nodes & symlinks**: Ensure `/dev/pts` (`mkdir 0755`, mount `devpts` `gid=5,mode=620,ptmxmode=0666`), `/dev/shm` (`mkdir 1777`, mount `tmpfs` `MS_NOSUID | MS_NODEV, mode=1777`), and symlinks `/dev/fd -> /proc/self/fd`, `/dev/stdin -> /proc/self/fd/0`, `/dev/stdout -> /proc/self/fd/1`, `/dev/stderr -> /proc/self/fd/2` (creating only if absent via `symlink`, ignoring `EEXIST` without replacing genuine existing entries blindly).

3. **Phase 2 — Rootfs Write Access & `/etc/down/init.conf` Parsing**
   - When `REMOUNT_ROOT_RW=true` (matching existing `/etc/inittab`), execute `mount(NULL, "/", NULL, MS_REMOUNT, NULL)` to ensure `/` is writable even when kernel command line omits `rw` (or boots `ro`). Note: because root `/var/log -> ../tmp`, `/var/run -> ../run`, mutable runtime logs/sockets live in `tmpfs`, so read-only `/` can still be analyzed cleanly vs actual failure: if `REMOUNT_ROOT_RW=true` fails (`EROFS` on damaged disk/missing `rw` block media), log error to `/dev/kmsg` & `/dev/console` and enter emergency rescue shell rather than silently continuing with broken assumptions.
   - Parse `/etc/down/init.conf` using `down_runtime::config::KeyValueConfig::parse_file_nofollow` (bounded `<= 8 KiB`, rejecting unknown keys and duplicates cleanly via explicit validator). If `/etc/down/init.conf` is absent or syntactically corrupt, **never exit or crash PID 1**: log an explicit error to `/dev/kmsg` + `/dev/console`, apply built-in safe defaults, and continue boot cleanly.
   - Set hostname from `HOSTNAME_FILE` (`/etc/hostname`, bounded read `<= 255` bytes, stripped newline, fallback `"down-os"`) via `sethostname(2)`.

4. **Phase 3 — Writable Runtime Mounts, Directories & Cgroup v2 Root**
   - **`/tmp`**: Mount `tmpfs` (`MS_NOSUID | MS_NODEV`, `"mode=1777"`), enabling `/var/log -> ../tmp` (`down-logd` target directory `/var/log/down.log`) and `/var/tmp`. Ensure `/var/log` resolves safely to writable directory before `down-svcmgr` starts `down-logd`.
   - **`/run`**: Mount `tmpfs` (`MS_NOSUID | MS_NODEV`, `"mode=0755"`). Immediately create strictly verified runtime directories (owned by `0:0`, validating non-symlink via `O_NOFOLLOW` / `fstat`):
     - `/run/down` (`0755`, `root:root`)
     - `/run/down/state` (`0700`, `root:root`)
     - `/run/lock` (`0755`, `root:root`) and `/run/lock/subsys` (`0755`, `root:root`)
   - **`/sys/fs/cgroup` (`cgroup2`)**: When `MOUNT_CGROUP2=true`, create `/sys/fs/cgroup` if needed and mount `cgroup2` with `MS_NOSUID | MS_NODEV | MS_NOEXEC` (matching `/etc/fstab` and M3.3.3C/D). Verify `fstatfs` `CGROUP2_SUPER_MAGIC` (`0x63677270`). If cgroup2 mount fails: log critical warning to `/dev/kmsg`; leave degradation to `down-svcmgr`'s tested `DisabledFallbackPhase1` unless `REQUIRE_CGROUP2=true` forces rescue mode.
   - **Pre-`svcmgr` kernel readiness checks**: Verify kernel interfaces expected by `down-svcmgr` & `down-healthd` (`/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/run/down` writable, `CONFIG_UNIX` socket creation).
   - **Scope of BusyBox sysinit utilities (`seedrng`, `sysctl`, `modules`, `network`, `crond`)**:
     - `down-init` must **not** reimplement shell rc scripts inside PID 1.
     - Static kernel sysctls (if configured later) or network/seedrng setup are clean modular tasks best executed either via tiny dedicated oneshot/service units under `down-svcmgr` (`down-netd` in future milestones, optional helper units during migration) or documented explicitly in the Stage 2 migration delta so `init=/usr/bin/down-init` QEMU verification knows exactly which daemons/interfaces run in Stage 2 vs BusyBox `rcS`.

5. **Phase 4 — Launching & Supervising `down-svcmgr`**
   - Fork and exec `/usr/bin/down-svcmgr` (passing `--services-dir <SERVICES_DIR>` if configured non-default) with:
     - Restored empty child signal mask (except default `SIGPIPE=SIG_DFL`).
     - Sanitized FD table (stdin `/dev/null` `O_RDONLY`, stdout/stderr connected to a nonblocking pipe to `down-init` or `/dev/console` capped cleanly so a verbose early stderr burst never blocks PID 1, all FDs `>= 3` closed via `O_CLOEXEC` / range close).
     - Clean minimal environment (`PATH=/sbin:/usr/sbin:/bin:/usr/bin`, `HOME=/root`).
     - Root cgroup `/` stays owned by PID 1; `down-svcmgr` places itself into `/sys/fs/cgroup/down/manager` at startup as already implemented in M3.3.3D.
   - **Honest interface note on `down-svcmgr` readiness**: Currently `down-svcmgr` binds `/run/down/svcmgr.sock`, acquires `/run/down/svcmgr.lock`, starts `down-logd` + DAG services, and runs its `epoll` loop, but does **not** emit `NOTIFY_SOCKET` `READY=1` as a client. Therefore in Stage 2 (`M3.3.4B`), `down-init` must either:
     - **(Preferred M3.3.4B extension)**: Add optional `NOTIFY_SOCKET` client notification to `down-svcmgr` after its listener socket, cgroup root, and initial Tier 1 startup complete, **plus** bounded fallback polling/timer check on `SVCMGR_SOCKET` (`PING` probe via nonblocking `UnixSeqpacketStream`) so an unmodified or older `down-svcmgr` still passes readiness cleanly.
     - Until M3.3.4B adds `NOTIFY_SOCKET` to `down-svcmgr`, `down-init` verifies manager readiness by observing `svcmgr` child liveness + nonblocking `DS` v1 `PING` + critical service status checks without busy spinning (`TimerFd` interval within `SVCMGR_READY_TIMEOUT_MS`).

6. **Phase 5 — Service Orchestration & System Readiness Definition**
   - `down-svcmgr` orchestrates all core and platform daemons cleanly in topological order:
     - **Tier 1a**: `down-logd` (`REQUIRED=true`, binds `/run/down/log.sock`, emits `READY=1`).
     - **Tier 1b**: `down-healthd` (`DEPENDS_ON=down-logd`, `READINESS_MODE=notify`, binds `/run/down/healthd.sock`, emits `READY=1`) — see Section 4.2 for the exact single-image coexistence contract with `/etc/init.d/S20down-healthd`.
     - **Tier 1c (Optional Dev/QEMU Console Unit)**: In Stage 2 QEMU testing images, interactive serial login (`/sbin/getty -L console 0 vt100`) may run as a dedicated `down-svcmgr` manifest (or `down-init` dev-profile console toggle when explicitly configured), decoupled from production TV images.
     - **Tier 2 (Future)**: `down-devd`, `down-netd`, `down-displayd`, `down-audiod`, `down-tv-ui`.
   - **System Readiness Definition (`SYSTEM_READY`)**:
     `down-init` declares boot readiness reached **only when all three hold**:
     1. Essential mounts (`/proc`, `/sys`, `/tmp`, `/run`, `/run/down`) succeeded without rescue drop.
     2. `down-svcmgr` is alive, responding to `DS` v1 `PING`, and **no** unit with `REQUIRED=true` in `LIST` is in `Inactive`, `Queued`, `Starting`, `Failed`, `Restarting`, or `Quarantined` (all required services are `Ready`).
     3. Optional: if `HEALTH_GATE` is enabled in future milestones, `down-healthd` reports `READY=1`. (Boot readiness must NOT wait for non-required services such as slow DHCP networking.)
   - Once reached, `down-init` flushes queued early-boot diagnostics (if `down-logd` `/run/down/log.sock` accepts writes) and transitions into quiescent idle `epoll_wait(..., -1)` consuming `0%` CPU.

---

## 3. Linux PID 1 Signal & Child-Reaping Model

### 3.1 Verified Kernel `6.18.7` Signal Semantics & Rust Panic Strategy for PID 1

Audited directly from Linux `6.18.7` `kernel/signal.c` (`sig_task_ignored()`, `sig_ignored()`, `force_sig_info_to_task()`) and workspace [`Cargo.toml`](../../Cargo.toml):

- **Kernel `SIGNAL_UNKILLABLE` & `SignalFd` queuing (`kernel/signal.c:113`)**: Global PID 1 drops unhandled signals whose disposition is `SIG_DFL`, **except** that signals blocked via `pthread_sigmask(SIG_BLOCK)` (`down_runtime::event::SignalMaskGuard`) remain queued cleanly into `SignalFd::new(&sigset)` even with `sa_handler == SIG_DFL`.
- **Signal mask lifetime invariant**: PID 1 must **never** drop its `SignalMaskGuard` while blocked power/child signals can arrive (unblocking with `SIG_DFL` falls back to `SIGNAL_UNKILLABLE` silently dropping `SIGTERM`/`SIGUSR1`/`SIGUSR2`). Caught asynchronous signals remain blocked and drained exclusively through `signalfd` inside PID 1's `epoll` loop, while forked children restore an empty signal mask and `SIGPIPE=SIG_DFL` prior to `execve()`.
- **Non-exit invariant**: Linux kernel `exit_notify()` triggers `panic("Attempted to kill init!")` if PID 1 ever returns from `main()`, calls `_exit()`, or dies from a synchronous hardware fault (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGSYS`), where `force_sig_info_to_task()` (`kernel/signal.c:1317-1320`) clears `SIGNAL_UNKILLABLE` when `handler == SIG_DFL`. No operational error path may ever exit `main()`; non-fatal/recoverable boot failures transition into retry loops, `RescueShell`, or `FaultParked`.
- **Honest Rust Panic Model & Cargo Strategy**:
  1. **Recoverable operational errors vs. internal invariant violations**: Operational failures (corrupt config, failed mounts, missing `down-svcmgr`, child crashes, `EAGAIN` IPC, `EBUSY` unmounts) MUST be represented solely as explicit `Result` errors and never invoke `panic!()`. Internal invariant violations (memory/bounds/logic bugs reaching Rust's panic machinery) are an entirely separate class.
  2. **Why `std::panic::set_hook` cannot preserve PID 1**: A Rust panic hook runs only for side-effect reporting and **cannot cancel a panic**. Returning from the hook resumes either stack unwinding out of `main()` (terminating PID 1 with non-zero exit) or process abort — both of which cause kernel panic (`Attempted to kill init!`). Wrapping an entire corrupt runtime in `catch_unwind` is also unsound because partially mutated FDs/state machines during unwind cannot be relied upon safely, and `panic = "abort"` bypasses unwinding altogether.
  3. **Exact Cargo panic strategy (`down-init`)**: Workspace [`Cargo.toml`](../../Cargo.toml) defines `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = "symbols"`) without global `panic = "abort"` so workspace unit tests remain compatible. In M3.3.4B, the PID 1 target binary (`/usr/bin/down-init`) builds with **`-C panic=abort`** (via Buildroot `down-init.mk` `RUSTFLAGS` / dedicated release configuration), eliminating unwind tables and guaranteeing deterministic abort behavior rather than undefined partial unwinds.
  4. **Primary prevention + bounded forensic hook**: Prevent panics statically and structurally — zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or unchecked slice indexing (`#![deny(clippy::unwrap_used)]`, `#![deny(clippy::expect_used)]`, `#![deny(clippy::indexing_slicing)]` in `system/down-init/`, plus checked/saturating arithmetic and bounded pre-allocated buffers). Install a minimal non-allocating `std::panic::set_hook` **strictly as best-effort forensics** to flush a stack-formatted diagnostic line directly to `/dev/kmsg` and `/dev/console` via raw `write(2)` before aborting.
  5. **Honest unrecoverability boundary**: If a genuine internal Rust invariant panic or unrecoverable synchronous memory fault (`SIGSEGV`/`SIGBUS`) still occurs in PID 1 despite static guards, an interactive rescue shell **cannot** safely recover PID 1; PID 1 terminates after flushing diagnostics and triggers a kernel panic / external reset.

### 3.2 Complete PID 1 Signal Dispatch Table

Verified against BusyBox `1.38.0` (`init/halt.c` & `init/init.c`) and ARM64 sysroot `<linux/reboot.h>`:

| Signal | Source | Kernel/BusyBox Convention | `down-init` PID 1 Behavior |
| :--- | :--- | :--- | :--- |
| **`SIGCHLD`** | Kernel (`17`) | Child exit, stop, or reparented orphan exit | Drain `waitpid(-1, WNOHANG)` in a tight loop until `0` or `ECHILD`. Ignore `WIFSTOPPED`/`WIFCONTINUED` for termination tracking (logging an explicit warning if `svcmgr_pid` unexpectedly stops without treating it as exited), match PID against `svcmgr_pid` (triggering immediate manager recovery if active, or completion check if shutting down); silently discard & record metrics for all other adopted orphans/grandchildren. |
| **`SIGUSR1`** | BusyBox `halt` (`halt.c:172`) (`10`) | Halt system (`RB_HALT_SYSTEM = 0xCDEF0123`) | Enter clean shutdown state (`ShutdownTarget::Halt`) if not already shutting down. Preserves `/sbin/halt` compatibility. |
| **`SIGUSR2`** | BusyBox `poweroff` (`halt.c:172`) (`12`) | Power off (`RB_POWER_OFF = 0x4321FEDC`) | Enter clean shutdown state (`ShutdownTarget::PowerOff`). Preserves `/sbin/poweroff` compatibility. |
| **`SIGTERM`** | BusyBox `reboot` (`halt.c:172`) (`15`) | Reboot (`RB_AUTOBOOT = 0x01234567`) | Enter clean shutdown state (`ShutdownTarget::Reboot`). Preserves `/sbin/reboot` compatibility. |
| **`SIGINT`** | Kernel Ctrl-Alt-Del (`2`) | Triggered on CAD after `RB_DISABLE_CAD` (`0`) | Dispatch per `CTRL_ALT_DEL_ACTION` (`reboot` default, `poweroff`, `halt`, or ignore). |
| **`SIGHUP`** | Operator / Stray hangup (`1`) | Hangup / harmless check | Log safely and ignore without restarting `down-svcmgr` (explicit service reload uses `down-svcmgr ctl reload`, never PID 1 `SIGHUP`). |
| **`SIGQUIT`** | Operator (`3`) | Legacy SysV re-exec | Log diagnostic warning and ignore cleanly in Phase 1/2 (do not re-exec unverified binaries). |
| **`SIGPIPE`** | Broken pipe/socket (`13`) | Writing to closed log pipe/IPC | Set `SIG_IGN` (Rust standard runtime default in PID 1); handle `EPIPE` via normal `Result` error returns, reset to `SIG_DFL` in forked children. |
| **`SIGTSTP` / `SIGSTOP` / `SIGCONT`** | Terminal / Job control | Kernel stops vs init pause | Do not invoke terminal job-control stop in PID 1 (`dev/console` `O_NOCTTY` on PID 1 daemon I/O so terminal signals from child shells don't bind PID 1 as session leader). |

### 3.3 Orphan & Grandchild Reaping Semantics (Coexistence with `PR_SET_CHILD_SUBREAPER`)

- Under normal operation, `down-svcmgr` sets `PR_SET_CHILD_SUBREAPER`, so orphaned grandchildren created by managed services reparent to `down-svcmgr` first (and are contained in `/sys/fs/cgroup/down/services/<id>`).
- However, **orphans still reparent to PID 1 (`down-init`)** in two scenarios:
  1. Processes created outside `down-svcmgr` (e.g., temporary bootstrap tools, emergency `/bin/sh` child processes, `/sbin/poweroff` descendants).
  2. When `down-svcmgr` itself exits or crashes (`SIGKILL` / fault): Linux reparents all living subreaper adoptees and direct children of `down-svcmgr` upward to **PID 1**.
- Therefore, `down-init`'s `SIGCHLD` handler MUST execute an unbounded drain loop:
  ```text
  loop {
      match sys::waitpid_nohang_any() { // waitpid(-1, &status, WNOHANG)
          Ok(Some((pid, raw_status))) => {
              if pid == self.svcmgr_pid { handle_svcmgr_exit(raw_status); }
              else if pid == self.rescue_pid { handle_rescue_exit(raw_status); }
              else { self.adopted_reaped_count += 1; }
          }
          Ok(None) | Err(ECHILD) => break,
          Err(EINTR) => continue,
          Err(e) => { log_kmsg_err(e); break; }
      }
  }
  ```
- **Edge race safeguard**: What if a signal arrives on `signalfd` and multiple children exit before `waitpid` runs? Linux coalesces `SIGCHLD`, so looping `waitpid(-1, WNOHANG)` until `0` / `ECHILD` guarantees **zero `<defunct>` zombie accumulation**, verified via `/proc/*/stat` `Z` state audits in QEMU tests.

---

## 4. Integration with Existing `down-*` Services

### 4.1 Reused Interfaces (Actual Repository Contract)

1. **`down-runtime` (`system/down-runtime/`)**:
   - Reused unchanged: `DownError`, `KeyValueConfig` & `ConfigOptions`, `Epoll`, `EpollEvent`, `EventMask`, `SignalFd`, `SignalMaskGuard`, `SignalSet` (already includes `SIGINT`, `SIGTERM`, `SIGCHLD`, `SIGUSR1`, `SIGUSR2`), `TimerFd`, `UnixSeqpacketStream`, `UnixDgramSocket::send_to` & `probe_connect()`, `NotifyReceiver` / `send_notify`, `monotonic_millis()`.
   - **Explicit M3.3.4B FFI/Sys Gap (NOT yet in `down-runtime`)**: `down-runtime::ffi` does currently **not** expose `mount`, `umount2`, `sync`, `reboot`, `waitpid`, `fork`, `execve`, `kill`, `sethostname`, `setsid`, `sigaction`, `tcsetpgrp`, `umask`, `SIGHUP`, `SIGQUIT`, `SIGKILL`. In M3.3.4B, these will be added cleanly either to `system/down-init/src/sys.rs` (for PID 1-only calls like `reboot`, `mount`, `umount2`, `sethostname`) or shared selectively in `down-runtime` without bloating unrelated daemons.

2. **`down-svcmgr` (`system/down-svcmgr/`)**:
   - Production CLI: `/usr/bin/down-svcmgr [--services-dir <DIR>]`.
   - Single-instance lock: `/run/down/svcmgr.lock`.
   - IPC endpoint: `/run/down/svcmgr.sock` (`0600`, `DS` v1 `SOCK_SEQPACKET` + `SO_PEERCRED` UID 0 check for `Start`/`Stop`/`Restart`/`Reset`/`Shutdown`/`Reload`).
   - Shutdown wall timer: `DEFAULT_SHUTDOWN_WALL_MS = 15_000 ms`, stops dependents cleanly before dependencies, keeps `down-logd` running strictly until all other active units reach `Stopped`, then runs `cleanup_on_exit()` removing `svcmgr.sock` & `notify.sock`.
   - **Integration nuance**: `down-svcmgr` today **starts** `down-logd` first via `/etc/down/services/down-logd.service`, does **not** emit `NOTIFY_SOCKET` `READY=1` itself, and does **not** manage `/run/down/` creation if `/run` is freshly mounted. Therefore `down-init` creates `/run/down` (`0755`) and `/run/down/state` (`0700`) **before** starting `down-svcmgr`, and probes manager readiness via `svcmgr` child liveness + nonblocking `DS` v1 `PING` / `LIST` (with optional `NOTIFY_SOCKET` support cleanly addable in M3.3.4B).

3. **`down-logd` (`system/down-logd/`)**:
   - Launched by `down-svcmgr` (never directly by `down-init`).
   - Pre-logd boot events emitted by `down-init` go into an in-memory bounded ring buffer (e.g., max `64` lines x `256` bytes = `16 KiB`) **and** immediately to `/dev/kmsg` (so kernel `dmesg`/serial preserves boot trace even if `down-logd` fails).
   - Once `/run/down/log.sock` becomes probeable (`UnixDgramSocket::probe_connect()`), `down-init` flushes buffered boot messages nonblockingly using exact protocol format `<LEVEL>\0down-init\0<MESSAGE>`, dropping/truncating oldest entries cleanly if the datagram socket returns `EAGAIN`/`EWOULDBLOCK` so PID 1 **never** stalls on `down-logd` backpressure. Kernel attaches `SCM_CREDENTIALS` (`pid=1, uid=0, gid=0`).

4. **`down-healthd` (`system/down-healthd/`)**:
   - Already supports `NOTIFY_SOCKET` (`READY=1`/`STOPPING=1`) via `DownHealthd::notify_ready_once()` / `run()`, serves `DH` v1 on `/run/down/healthd.sock`, and binds `/run/down/healthd.sock` via `HealthControlServer::bind` (`UnixSeqpacketListener::bind` without unlinking existing socket paths).
   - Supervised cleanly under `down-svcmgr` using `/etc/down/services/down-healthd.service` (`DEPENDS_ON=down-logd`) per the unified coexistence contract in Section 4.2.

### 4.2 Resolved `down-healthd` Single-Image Coexistence Contract (`BusyBox` vs `down-init`)

A single build artifact (`/etc/down/services/down-healthd.service` + guarded `/etc/init.d/S20down-healthd`) will be used cleanly in both boot modes, rejecting dual-directory `/etc/down/services-init/` divergence:

1. **Manifest Contract (`/etc/down/services/down-healthd.service`)**:
   - `SERVICE_ID=down-healthd`, `EXEC=/usr/bin/down-healthd`, `ARGUMENTS=--config /etc/down/healthd.conf`
   - `DEPENDS_ON=down-logd`, `READINESS_MODE=notify`, `REQUIRED=false`
   - `USER=root`, `GROUP=root`, `MANAGED_SOCKET=/run/down/healthd.sock` (running as `root` today because `down-svcmgr`'s `/run/down/svcmgr.sock` uses mode `0600` `root:root` and `down-healthd` reads root-owned `/proc/<pid>/smaps_rollup`; classified `CooperativeRoot` under M3.3.3D).
2. **How `down-init` starts `down-healthd`**:
   - `down-init` launches only `/usr/bin/down-svcmgr` (`/etc/down/services`); `/etc/inittab` and `/etc/init.d/S20down-healthd` never run.
   - `down-svcmgr` satisfies `DEPENDS_ON=down-logd` (`Ready`), places `down-healthd` inside `/sys/fs/cgroup/down/services/down-healthd`, passes `NOTIFY_SOCKET=/run/down/notify.sock`, and tracks `READY=1`.
3. **How BusyBox starts `down-healthd`**:
   - In the **current Stage 0** BusyBox image, `/etc/down/services/down-healthd.service` is not yet deployed and `/etc/init.d/S20down-healthd` starts `down-healthd` standalone via `start-stop-daemon`.
   - Once **Stage 1 (Milestone M3.3.4B)** deploys `/etc/down/services/down-healthd.service` alongside the updated `S20down-healthd` delegation guard, `/etc/init.d/S15down-svcmgr` launches `/usr/bin/down-svcmgr`, which discovers `down-healthd.service` and launches `down-healthd`.
   - `/etc/init.d/S20down-healthd` remains at `0755 root:root` (preserving `verify-milestone-3.3.3A.sh` script structure), but in Stage 1+ **delegates** lifecycle cleanly to `down-svcmgr` whenever `/etc/down/services/down-healthd.service` is registered (`down-svcmgr ctl status down-healthd` returns `OK=1`) instead of invoking `start-stop-daemon` directly. Standalone `start-stop-daemon` launch runs **only** when `down-svcmgr` explicitly reports `ERROR=unknown_service` or `down-svcmgr` itself is absent.
4. **Duplicate Startup Prevention**:
   - **Primary guard**: Single-instance `/run/down/svcmgr.lock` + single `SERVICE_ID=down-healthd` unit inside `down-svcmgr`.
   - **Script guard (`S20down-healthd start`)**: Queries `/usr/bin/down-svcmgr ctl status down-healthd` (waiting briefly up to a bounded 3s window if `down-svcmgr.sock` is still initializing right after `S15down-svcmgr`). If `down-healthd` exists in **any** `down-svcmgr` state (`Queued`, `Starting`, `Running`, `Ready`, `Stopped`, `Failed`, `Restarting`, `Quarantined`, `Inactive`, `Rejected`), `S20down-healthd` **never** invokes `start-stop-daemon --start` and does not create `/var/run/down-healthd.pid`.
   - **Kernel socket gate**: `HealthControlServer::bind` binds `/run/down/healthd.sock` directly without `unlink`; any accidental second process fails closed with `EADDRINUSE`.
5. **Process & Socket Ownership Verification**:
   - `down-svcmgr` tracks `/run/down/state/down-healthd.meta` (`PID`, `STARTTIME`, `CONFINEMENT_CLASS=cooperative_root`, `MANAGED_SOCKET=/run/down/healthd.sock`), `/proc/<pid>` identity + `pidfd`, and `/sys/fs/cgroup/down/services/down-healthd/cgroup.procs`.
   - Client queries (`down-healthd ctl`) authenticate peer UID via `SO_PEERCRED` on `/run/down/healthd.sock`.
   - In delegated mode, `S20down-healthd` validates live service availability via `down-svcmgr ctl status down-healthd` (`PID > 0`) and `down-healthd ctl ping` rather than a shell pidfile, and `S20down-healthd stop` forwards `down-svcmgr ctl stop down-healthd` without ever executing `rm -f /run/down/healthd.sock` over a manager-owned socket (`rm -f` stays strictly restricted to legacy standalone `start-stop-daemon` mode after verified process exit).
6. **Handling Failed or Stale Instances (Preserving M3.3.3D Quarantine)**:
   - Because `down-healthd` currently runs as `USER=root` (`CooperativeRoot`) and binds `/run/down/healthd.sock` without `Drop`-time unlinking, M3.3.3D (`state.rs:1177`, `manager.rs:2190`) intentionally **refuses automatic `MANAGED_SOCKET` reclamation** on crash recovery or manual runtime `stop`: `down-svcmgr` drains `/sys/fs/cgroup/down/services/down-healthd` (`cgroup.kill` -> `TreeTerminatedVerified`), leaves `.meta` and `/run/down/healthd.sock` intact, and enters `Quarantined` (`[ROOT_CONTAINMENT_UNSANDBOXED]` / `StaleSocketOwnershipUncertain`).
   - `S20down-healthd` and `down-init` must **never** bypass this quarantine by unlinking `/run/down/healthd.sock` automatically. At runtime, operator intervention uses `down-svcmgr ctl status down-healthd` -> `down-svcmgr ctl reset down-healthd --ack-unverified-tree` + verified cleanup; across normal reboot/poweroff, `/run` `tmpfs` clears cleanly so fresh boots start with no stale socket. Enabling unattended runtime restart of `down-healthd` requires a dedicated future hardening task converting it to non-root `VerifiedConfined`.
7. **Same RootFS Image Dual-Boot Guarantee**:
   - Under `init=/usr/bin/down-init`: `down-init` -> `down-svcmgr` -> `down-logd` -> `down-healthd` (single instance in `/down/services/down-healthd`).
   - Removing `init=/usr/bin/down-init` on the identical image -> BusyBox `/sbin/init` -> `S15down-svcmgr` -> `down-logd` -> `down-healthd` (same cgroup), followed by `S20down-healthd` observing `down-svcmgr` ownership and exiting cleanly (`0` duplicate processes, `0` socket errors, existing `/etc/inittab` preserved). Optional QEMU serial login (`/sbin/getty`) remains outside `down-init` as an opt-in dev service manifest under `down-svcmgr` (`RESCUE_SHELL` remains emergency-only).

---

## 5. Shutdown, Reboot & Poweroff Design

### 5.1 Control Paths

1. **Standard BusyBox / POSIX PID 1 signals**: `/sbin/poweroff` -> `SIGUSR2`, `/sbin/reboot` -> `SIGTERM`, `/sbin/halt` -> `SIGUSR1`, Ctrl-Alt-Del -> `SIGINT`. Requires zero wrapper breakage for existing BusyBox/shell admin tools.
2. **Optional authenticated IPC socket (`/run/down/init.sock`)**: Small `SOCK_SEQPACKET` listener (`0600` `root:root`, `SO_PEERCRED` requiring `cred.uid == 0`), accepting minimal bounded request (`POWEROFF`, `REBOOT`, `HALT`, `STATUS`) for a future `down-init ctl <cmd>` CLI so Stage 3 images don't rely strictly on BusyBox `halt` applets. Socket creation failure is non-fatal (signals remain authoritative).

### 5.2 Shutdown State Machine (Bounded Userspace Timers & Honest Kernel I/O Limits)

```mermaid
stateDiagram-v2
    [*] --> Booting
    Booting --> Running : system_ready or degraded_continue
    Booting --> RescueShell : fatal_early_mount_or_svcmgr_quarantine
    Booting --> FaultParked : critical_fault_and_rescue_disabled
    RescueShell --> FaultParked : repeated_shell_exec_failure
    Running --> DrainingSvcmgr : SIGUSR1 / SIGUSR2 / SIGTERM / CAD_SIGINT / IPC_Shutdown
    RescueShell --> DrainingSvcmgr : shutdown_signal_or_ipc
    FaultParked --> DrainingSvcmgr : shutdown_signal_or_ipc
    DrainingSvcmgr --> EmergencyCgroupSweep : svcmgr exited non-zero OR SHUTDOWN_RPC_TIMEOUT_MS elapsed
    DrainingSvcmgr --> DegradedAudit : cgroup2 unavailable (DisabledFallbackPhase1)
    DrainingSvcmgr --> SyncAndUmount : svcmgr exited cleanly AND cgroup2 verified empty
    EmergencyCgroupSweep --> DegradedAudit : cgroup.procs still non-empty OR cgroup2 unavailable
    EmergencyCgroupSweep --> SyncAndUmount : cgroup2 populated=0 AND cgroup.procs empty
    DegradedAudit --> SyncAndUmount : remaining /proc PIDs logged (no global kill)
    SyncAndUmount --> KernelReboot : sync() + bounded umount2/MS_RDONLY retry budget (+ EBUSY report; kernel I/O may block)
    KernelReboot --> IdleHalt : reboot(2) executed or fallback pause loop
```

Exact sequence executed during shutdown:

1. **Latch shutdown target**: Record `ShutdownTarget::{PowerOff, Reboot, Halt}`; ignore subsequent conflicting shutdown triggers while shutting down. Flush final best-effort notice to `/dev/kmsg` and `down-logd` (`/run/down/log.sock`).
2. **Targeted shutdown of owned processes (`DrainingSvcmgr`)**:
   - **Strict ownership rule**: `down-init` signals **only** processes whose ownership it directly establishes:
     - `svcmgr_pid` (direct child `/usr/bin/down-svcmgr`): connect nonblockingly to `/run/down/svcmgr.sock` (`DS` v1 `RpcOp::Shutdown`) and deliver `SIGTERM` if `svcmgr.sock` is unreachable/broken (`ENOENT`/`ECONNREFUSED`). `down-svcmgr` enforces `DEFAULT_SHUTDOWN_WALL_MS` (`15_000 ms`), stopping dependents first, killing stubborn cgroups via `cgroup.kill`, and terminating `down-logd` strictly last.
     - `rescue_pid` and any other explicitly tracked direct children of `down-init`: deliver targeted `SIGTERM` -> bounded wait -> targeted `SIGKILL` strictly to each tracked child PID.
   - PID 1 stays inside its `epoll` loop with deadline `SHUTDOWN_RPC_TIMEOUT_MS` (`18_000 ms` > `DEFAULT_SHUTDOWN_WALL_MS`), continuously draining `SIGCHLD` via `waitpid(-1, WNOHANG)` so exited children and adopted orphans are reaped without zombies.
   - Escalate to targeted `kill(svcmgr_pid, SIGKILL)` only if `svcmgr_pid` remains alive past `SHUTDOWN_RPC_TIMEOUT_MS`, and reap it.
   - **Global `kill(-1)` is strictly prohibited** across all shutdown paths.
3. **Verified DOWN cgroup v2 cleanup (`EmergencyCgroupSweep`)**:
   - Whenever `cgroup2` is active and either `down-svcmgr` exited abnormally/timed out OR any managed cgroup remains present:
     - Operate **exclusively** within verified root-owned DOWN cgroup directories (`/sys/fs/cgroup/down/services/*` and `/sys/fs/cgroup/down/manager`, opened via `O_DIRECTORY | O_NOFOLLOW` after confirming `CGROUP2_SUPER_MAGIC` and `uid == 0`).
     - Write `"1"` to each live sub-cgroup's `cgroup.kill` file, verify **both** `cgroup.events` `populated=0` and empty `cgroup.procs` within `SHUTDOWN_CGROUP_DRAIN_TIMEOUT_MS`, and `rmdir` empty service leaf cgroups cleanly. Log any non-empty `cgroup.procs` PIDs to `/dev/console`.
     - Preserve all M3.3.3C/D security and quarantine invariants: retain `CONFINEMENT_CLASS` semantics and **never** infer process-tree termination from `MANAGED_SOCKET` absence (`ENOENT`).
4. **Shutdown policy when cgroup v2 is unavailable (`DegradedAudit`)**:
   - When `cgroup2` is unavailable (`DisabledFallbackPhase1`) or DOWN cgroup drain cannot confirm empty `cgroup.procs`:
     - Complete graceful `down-svcmgr` shutdown (plus targeted `SIGTERM` -> `SIGKILL` on `svcmgr_pid` if timed out), terminate all explicitly tracked direct children (`rescue_pid`), and run `waitpid(-1, WNOHANG)` to reap every exited child/adopted orphan.
     - Perform a **read-only `/proc` audit** (enumerating non-kernel `pid > 1` userland processes without kernel threads): report remaining unowned/external PIDs and incomplete cleanup status explicitly (`[SHUTDOWN_CGROUP_UNAVAILABLE_PROCESSES_REMAIN]`) to `/dev/kmsg` and `/dev/console`.
     - **Never send `kill(-1)` or signal unowned external processes**, and **never claim complete process-tree termination** when cgroup containment could not prove it.
     - Proceed under this bounded userspace degraded-shutdown policy directly to `SyncAndUmount` and `KernelReboot` without signaling unowned external processes.
5. **Filesystem flush, bounded `EBUSY` retry handling & unmount (`SyncAndUmount`)**:
   - **Honest kernel blocking scope**: Userspace wait/escalation timers (`SHUTDOWN_RPC_TIMEOUT_MS`, `SHUTDOWN_CGROUP_DRAIN_TIMEOUT_MS`, `SHUTDOWN_MOUNT_RETRY_COUNT` sleeps) are bounded, whereas Linux kernel VFS and block I/O calls (`sync()`, `umount2()`, and `mount(..., MS_REMOUNT | MS_RDONLY, ...)`) execute synchronously inside the kernel and can block indefinitely on stalled storage devices. `down-init` therefore bounds userspace retry budgets rather than promising wall-clock guarantees across kernel I/O stalls.
   - Snapshot `/proc/mounts` into bounded memory while keeping `/proc` mounted throughout non-root unmount and `EBUSY` diagnostic inspection (unmounting `/proc` strictly last before `/` read-only remount, or leaving `/proc` unmounted only once `/proc/<pid>` diagnostics are no longer needed).
   - Flush dirty filesystem caches via `sync()`.
   - Walk non-root mountpoints in strict reverse mount order (e.g., `/dev/pts`, `/dev/shm`, `/tmp`, `/run`, `/sys/fs/cgroup`, `/sys`, skipping `/`, `/dev`, and deferring `/proc` to the final virtual unmount) and call `umount2(target, 0)`.
   - Unmount `/proc` last (`umount2("/proc", 0)` — or keep `/proc` available during retry cycles below if needed, then unmount once retries settle), then attempt `mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY, NULL)`. Note that `mount(MS_REMOUNT | MS_RDONLY)` invokes kernel `sync_filesystem()` and returns `EBUSY` whenever open writable files or unlinked-open descriptors remain (and can block on underlying I/O).
   - **Bounded `EBUSY` recovery (zero unrelated termination)**:
     1. Log the exact blocked mountpoint (`target` or `/`) and `EBUSY` to `/dev/console` and `/dev/kmsg`.
     2. Collect available read-only diagnostics from `/proc/mounts` and `/proc/<pid>` (while `/proc` remains mounted) strictly for reporting — **never** infer that all userland processes are responsible for the `EBUSY` mount and **never** signal unrelated processes.
     3. Retry within explicit userspace bounds (`SHUTDOWN_MOUNT_RETRY_COUNT`, default `2`, spaced by `250 ms` via `TimerFd`): reap any exited zombies, retry `umount2(target, 0)` (or `MS_REMOUNT | MS_RDONLY`), and then unmount `/proc` if still mounted.
     4. If a **non-root** mountpoint remains `EBUSY` after bounded retries, invoke `umount2(target, MNT_DETACH)` once and log `[UMOUNT_EBUSY_DETACHED]` explicitly on `/dev/console`. (`MNT_DETACH` performs a **lazy** detach removing the mountpoint from namespace visibility while kernel teardown/buffer release finishes asynchronously only after open descriptors close — it does not force instant physical flush or terminate holders.)
     5. If **`/` read-only remount** remains `EBUSY` after bounded retries, execute one final blocking `sync()`, log `[ROOTFS_REMOUNT_RO_EBUSY_DEGRADED]` naming `/` and diagnostic mount/process context on `/dev/console`, and continue cleanly to `KernelReboot` without terminating unowned processes.
6. **System call `reboot(2)` (`KernelReboot` -> `IdleHalt`)**:
   - Map target using exact verified `<linux/reboot.h>` magics (`LINUX_REBOOT_CMD_POWER_OFF = 0x4321FEDC`, `LINUX_REBOOT_CMD_RESTART = 0x01234567`, `LINUX_REBOOT_CMD_HALT = 0xCDEF0123`).
   - If `reboot(2)` ever returns (e.g., container without `CAP_SYS_BOOT`), report the error to `/dev/console` and stay inside an idle `epoll_wait(-1)` / `pause()` loop (`IdleHalt`) — **never return from PID 1**.

---

## 6. PID 1 Fatal-Error State Model, M3.3.3C/D Invariants & Emergency Recovery

### 6.1 Preserving M3.3.3C/D Containment & Security Guarantees

1. **Zero relaxation of M3.3.3D safety rules**:
   - `down-init` never cleans `/run/down/state/*.meta` or unlinks `MANAGED_SOCKET` paths on crash recovery — `down-svcmgr` retains full ownership of `.meta` recovery (`PHASE=launching|forked|running`, `CONFINEMENT_CLASS`, `TreeTerminatedVerified`, `Quarantined`) and never treats `MANAGED_SOCKET` `ENOENT` as proof of process-tree termination.
   - When `down-svcmgr` crashes and `down-init` restarts it:
     - Previously running services in `/sys/fs/cgroup/down/services/<id>` remain tracked by the restarted `down-svcmgr` via `.meta` + `pidfd` + `cgroup.procs` + `cgroup.events`, **not** orphaned outside containment and **not** masked by PID 1 blindly clearing `/run/down/`.
     - Only **after** `down-init` enters explicit reboot/poweroff escalation (`EmergencyCgroupSweep`) does PID 1 invoke `cgroup.kill` on surviving service cgroups.
2. **Never use global `kill(-1)` or kill arbitrary processes by executable name / `/proc/<pid>/cmdline`**: All PID 1 termination signals target exclusively verified directly owned child PIDs (`svcmgr_pid`, `rescue_pid`, or other tracked direct children) and verified DOWN-managed cgroups (`/sys/fs/cgroup/down/{manager,services/*}` via `cgroup.kill`).

### 6.2 Exhaustive Recoverable vs. Unrecoverable Error Handling Matrix

Every failure path preserves PID 1 execution (**never returns from `main()`**), separating recoverable errors (handled cleanly via `Result` and state transitions) from truly unrecoverable internal faults:

| Failure / Anomaly Category | Classification | Detection Mechanism | PID 1 State Transition & Action | Exit / Recovery Honest Boundary |
| :--- | :--- | :--- | :--- | :--- |
| **Recoverable syscall errors** (`EINTR`, `EAGAIN`, `ECHILD`, expected `mount` `EBUSY`) | **Recoverable** | Returned `Err(io::Error)` / `DownError` | Retry immediately on `EINTR`; return cleanly to `epoll_wait` on `EAGAIN`; break drain loop on `ECHILD`; verify `fstatfs` target type on `mount` `EBUSY`. | Handled inline; zero state loss. |
| **Invalid or missing `/etc/down/init.conf` / `/etc/hostname`** | **Recoverable (degraded)** | `KeyValueConfig::parse_file_nofollow` / `<= 8 KiB` / bounds / symlink failure | Log exact cause to `/dev/kmsg` & `/dev/console`; load safe compiled defaults (`hostname = "down-os"`); continue normal boot. | Safe — zero service disruption. |
| **Non-fatal virtual mount (`/sys/fs/cgroup` fails)** | **Recoverable if `REQUIRE_CGROUP2=false`; Boot-blocking if `true`** | `mount(2)` / `CGROUP2_SUPER_MAGIC` check | Log `[RESOURCE_CONTAINMENT_DEGRADED]`; if `REQUIRE_CGROUP2=false`, let `down-svcmgr` fall back to `DisabledFallbackPhase1`; if `true`, enter `RescueShell` (or `FaultParked`). | Safe & fail-closed per policy. |
| **Critical early mount (`/proc`, `/sys`, `/run`, `/tmp`, `/` RW) fails** | **Boot-blocking (Degraded)** | `mount(2)` / `/dev` node checks fail | Log path & errno to `/dev/kmsg` + `/dev/console`; transition immediately to `RescueShell` (or `FaultParked` if `RESCUE_SHELL=disabled`). | PID 1 remains alive awaiting repair or `poweroff`. |
| **Missing essential executable (`SVCMGR_BIN` `ENOENT`/`EACCES`/`ENOEXEC`)** | **Boot-blocking (Non-transient)** | Exec-status pipe report or immediate exec exit `127`/`126` | Bypass retry burst; log `[SVCMGR_EXEC_MISSING]` to `/dev/kmsg` + `/dev/console`; transition immediately to `RescueShell` (or `FaultParked` if `disabled`). | Zero busy-loop respawn; PID 1 remains alive. |
| **`down-svcmgr` startup failure / readiness timeout** | **Recoverable** | Non-zero exit prior to ready, lock/socket failure, or `SVCMGR_READY_TIMEOUT_MS` elapsed without `PING` | If timed out, `SIGTERM` -> `SIGKILL` stalled child & reap; retain `/run/down/state/*.meta` and `/sys/fs/cgroup/down/`; record failure timestamp in sliding window and arm `TimerFd` backoff (`SVCMGR_RESTART_BACKOFF_MS`). | Bounded retry; preserves M3.3.3D recovery state. |
| **Repeated `down-svcmgr` crashes (`> SVCMGR_MAX_RESTARTS` in window)** | **Quarantined Supervisor (Boot-blocking)** | Sliding-window counter hits `SVCMGR_MAX_RESTARTS` inside `SVCMGR_RESTART_WINDOW_MS` | Enter `ManagerQuarantined` -> cease automatic manager respawn; flush `[SVCMGR_CRASH_LOOP]` to `/dev/kmsg` + `/dev/console`; preserve `.meta` & service cgroups untouched; enter `RescueShell` (or `FaultParked` if `disabled`). | Safe — continues reaping adopted orphans and handling power signals. |
| **Rescue-shell failure (`/bin/sh` missing/crashes or `RESCUE_SHELL=disabled`)** | **Terminal Degraded Hold** | `exec` failure, immediate exit, or `RESCUE_SHELL=disabled` | If `disabled`, enter `FaultParked` immediately. If shell fails exec or exits `< 1000 ms` consecutively (`>= 2` times), **do not tight-loop respawn**: transition cleanly to `FaultParked` (`epoll_wait(-1)` with `0%` CPU, continuing `SIGCHLD` orphan reaping and shutdown signal dispatch). Never return from `main()`. | Safe — prevents CPU storm and kernel panic. |
| **Unexpected signal / child-process states** (`WIFSTOPPED`, unknown orphan PID, stray `SIGHUP`/`SIGQUIT`, duplicate shutdown signal) | **Recoverable** | `signalfd` dispatch & `waitpid(-1, WNOHANG)` status decode | Log warning if `svcmgr_pid` unexpectedly receives `WIFSTOPPED` without treating stop as exit; reap unknown/adopted child exits cleanly (`adopted_reaped_count += 1`); ignore duplicate shutdown signals once `DrainingSvcmgr` active; ignore stray `SIGHUP`/`SIGQUIT`. | Zero `<defunct>` zombies; zero spurious reboots. |
| **`down-logd` down / saturated, or `down-healthd` failed** | **Recoverable (Degraded)** | `probe_connect()`, `EAGAIN`, or `DS` v1 `LIST` check | Drop/drop-oldest from PID 1 `16 KiB` pre-logd ring on overflow and keep writing `/dev/kmsg`; leave `down-logd` / `down-healthd` restarts strictly to `down-svcmgr`. | PID 1 never blocks. |
| **`down-svcmgr` hangs on shutdown, `cgroup2` unavailable, or `umount2`/`MS_RDONLY` `EBUSY`** | **Degraded Shutdown Step** | `TimerFd` `SHUTDOWN_RPC_TIMEOUT_MS` / `DisabledFallbackPhase1` / `EBUSY` | Targeted `kill(svcmgr_pid, SIGKILL)` + tracked direct children (`rescue_pid`) + DOWN `/sys/fs/cgroup/down/*` `cgroup.kill` (`populated=0`, empty `cgroup.procs`); if `cgroup2` unavailable, read-only `/proc` audit logs remaining external PIDs without signaling them; for `EBUSY`, log mountpoint + `/proc` diagnostics while `/proc` is mounted without blaming/killing unrelated processes, retry `umount2`/`MS_REMOUNT` within `SHUTDOWN_MOUNT_RETRY_COUNT`, call `MNT_DETACH` only for lazy non-root detach, execute final `sync()`, and proceed to `reboot(2)`. | Bounded userspace escalation (kernel `sync()`/`umount2()`/`MS_REMOUNT` I/O may block); zero global `kill(-1)`. |
| **Internal invariant violation / Rust `panic!()` / `SIGSEGV`/`SIGBUS`/`SIGILL`** | **UNRECOVERABLE** | Rust `panic_hook` (`-C panic=abort`) or kernel `force_sig_info_to_task` | Best-effort raw `write(2)` forensic trace to `/dev/kmsg` and `/dev/console` inside non-allocating hook, immediately followed by process abort -> kernel `Attempted to kill init!`. | **Unrecoverable limitation**: panic hook cannot cancel panic or launch rescue shell reliably after state corruption; prevented statically before compile. |

### 6.3 Rescue Shell & `FaultParked` Lifecycle

When `RESCUE_SHELL != disabled`:
- Fork `/bin/sh` (`-i`), create new session (`setsid()`), attach `/dev/console` (`ioctl(TIOCSCTTY)`), restore default signal mask & `SIGPIPE=SIG_DFL`.
- While `rescue_pid` runs, PID 1 stays in its `epoll` event loop (reaping orphans and handling `/sbin/poweroff`, `/sbin/reboot`, `/sbin/halt`, or CAD signals cleanly).
- If `rescue_pid` exits cleanly (`status == 0`) after surviving `>= 1000 ms`, `down-init` may either re-offer the prompt after a bounded `1s` wait or obey shutdown commands; if it crashes/fails immediately (`>= 2` consecutive immediate failures or `ENOENT`/`EACCES`), `down-init` transitions permanently to `FaultParked` (`epoll_wait(-1)`, `0%` CPU, zero tight-loop fork storm) while remaining responsive to `SIGUSR1`/`SIGUSR2`/`SIGTERM`/CAD power signals.
- Setting `RESCUE_SHELL=disabled` bypasses interactive serial shell spawn altogether and parks directly in `FaultParked` with diagnostics logged to `/dev/kmsg` and `/dev/console`.

---

## 7. Minimal Configuration Specification (`/etc/down/init.conf`)

Parsed via `down_runtime::config::KeyValueConfig::parse_file_nofollow` (`max_bytes = 8192`, `allow_duplicates = false`). Unknown keys, duplicate keys, malformed lines, or out-of-range numbers produce structured errors logged to `/dev/kmsg`, cleanly triggering safe compiled defaults rather than aborting PID 1.

| Key | Type & Bounds | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `SVCMGR_BIN` | Absolute path | `/usr/bin/down-svcmgr` | Service manager binary path |
| `SERVICES_DIR` | Absolute path | `/etc/down/services` | Optional `--services-dir` passed to `down-svcmgr` |
| `SVCMGR_SOCKET` | Absolute path | `/run/down/svcmgr.sock` | Manager `DS` v1 socket for readiness `PING` and `RpcOp::Shutdown` |
| `LOG_SOCKET` | Absolute path | `/run/down/log.sock` | Optional `down-logd` connect probe path |
| `SVCMGR_READY_TIMEOUT_MS` | `u64` (`1000..=60000`) | `10000` | Startup readiness probe deadline |
| `SVCMGR_MAX_RESTARTS` | `u32` (`0..=10`) | `3` | Max unexpected manager restarts inside window |
| `SVCMGR_RESTART_WINDOW_MS` | `u64` (`10000..=300000`) | `60000` | Sliding crash-loop detection window |
| `SVCMGR_RESTART_BACKOFF_MS` | `u64` (`100..=10000`) | `1000` | Delay before respawning crashed `down-svcmgr` |
| `SHUTDOWN_RPC_TIMEOUT_MS` | `u64` (`5000..=60000`) | `18000` | Wait for `down-svcmgr` reverse teardown (`> DEFAULT_SHUTDOWN_WALL_MS` `15000`) |
| `SHUTDOWN_CGROUP_DRAIN_TIMEOUT_MS` | `u64` (`500..=15000`) | `3000` | Wait for DOWN `cgroup.kill` (`populated=0`, empty `cgroup.procs`) and tracked direct children |
| `SHUTDOWN_MOUNT_RETRY_COUNT` | `u32` (`0..=5`) | `2` | Bounded `sync()` + `umount2`/`MS_RDONLY` retries on `EBUSY` (zero global signaling) |
| `REMOUNT_ROOT_RW` | `bool` | `true` | Remount `/` read-write during boot |
| `MOUNT_CGROUP2` | `bool` | `true` | Mount `cgroup2` on `/sys/fs/cgroup` (`nosuid,nodev,noexec`) |
| `REQUIRE_CGROUP2` | `bool` | `false` | If `true`, enter rescue rather than `DisabledFallbackPhase1` on cgroup failure |
| `CTRL_ALT_DEL_ACTION` | `reboot\|poweroff\|halt\|ignore` | `reboot` | Disposition for kernel `SIGINT` (CAD) |
| `HOSTNAME_FILE` | Absolute path | `/etc/hostname` | Bounded `<= 255` B hostname source (fallback `down-os`) |
| `RESCUE_SHELL` | Path or `disabled` | `/bin/sh` | Emergency `/dev/console` fallback on fatal failure |
| `INIT_CONTROL_SOCK` | Path or `disabled` | `/run/down/init.sock` | Optional UID-0 `SO_PEERCRED` power-control socket (`0600`) |
| `EARLY_CONSOLE_LOG` | `bool` | `true` | Emit concise milestone diagnostics to `/dev/kmsg` / `/dev/console` |

---

## 8. Security & Threat Model

1. **Privilege & Attack Surface**: PID 1 runs as `uid=0`/`gid=0` with full kernel capability set so it can mount/unmount filesystems, write `/sys/fs/cgroup/down/services/*` on emergency shutdown, and call `reboot(2)`. Attack surface is minimized by:
   - Never binding network sockets or unauthenticated public IPC.
   - Restricting optional `/run/down/init.sock` to mode `0600` (`root:root`), verifying `SO_PEERCRED` (`cred.uid == 0`), `O_NOFOLLOW`, bounded message sizes (`<= 256` bytes), and rejecting unknown opcodes.
   - Validating `/etc/down/init.conf`, `HOSTNAME_FILE`, and `/run/down` parent directories with `O_NOFOLLOW` and `0:0` root-ownership checks (blocking symlink-planting / TOCTOU traps).
2. **Environment & Descriptor Containment**: Forked `down-svcmgr` and rescue shells inherit **only** FDs `0, 1, 2` (any `epoll`, `signalfd`, `timerfd`, `init.sock`, `/etc/down/init.conf`, and log FDs carry `FD_CLOEXEC`, supplemented by explicit FD closing `>= 3` before `execve()`), sanitized environment (`PATH=/sbin:/usr/sbin:/bin:/usr/bin`), and clean unmasked signal state.
3. **Preserving M3.3.3C/D Sandboxing**: `down-init` never weakens `VerifiedConfined` (`PR_SET_NO_NEW_PRIVS=1`, 5 zero capability sets, `fgetxattr("security.capability")`, pinned `execveat`), never grants services root capability inheritance, and never mounts user-writable cgroup trees.
4. **Console Rescue Lockdown Path**: Development builds enable `RESCUE_SHELL=/bin/sh` for QEMU diagnostics; production embedded TV images set `RESCUE_SHELL=disabled` so an unauthenticated physical UART/serial line cannot drop directly to an unauthenticated root shell on boot fault.

---

## 9. Resource & Performance Strategy

### 9.1 Verified Baselines vs `down-init` Projections

Measured stripped ARM64 binaries and QEMU RSS/PSS from prior approved milestones:
- `down-svcmgr`: `586,392 B` ELF, `837 kB` `Pss`, `2,040 kB` `VmRSS`, `1` thread
- `down-healthd`: `393,880 B` ELF, `706 kB` `Pss`, `1` thread
- `down-logd`: `307,848 B` ELF, `541 kB` `Pss`, `1,736 kB` `VmRSS`, `1` thread
- Baseline QEMU kernel + BusyBox boot: `~15.9 MiB` RAM used out of `114,684 kB` (`~112.0 MiB` usable).

`down-init` itself is **NOT YET IMPLEMENTED OR MEASURED**. Design budgets below are target envelopes to be verified via M3.3.4B measurements (`readelf`, `/proc/1/smaps_rollup`, boot timestamps):
- **Target stripped ARM64 ELF size**: `<= 400 KiB` (dynamic glibc `2.44`, LTO + `opt-level = "z"` matching workspace `[profile.release]`, sharing `libc.so.6` / `libgcc_s.so.1` code pages with `down-svcmgr`, `down-logd`, `down-healthd`). *(Target — NOT MEASURED)*
- **Target steady-state private RSS / PSS**: `<= 800 KiB` `Pss` (single thread, zero worker thread pools, fixed-capacity `16 KiB` pre-logd ring buffer, stack-allocated syscall buffers, no heap growth per `SIGCHLD`). *(Target — NOT MEASURED)*
- **Target idle CPU**: `0.00%` (`epoll_wait(-1)` blocked infinitely with zero timers running once boot reaches `SYSTEM_READY` and no restart backoff/shutdown is active). *(Target — NOT MEASURED)*
- **Fast boot strategy**: Zero shell interpreter forks (`sh`/`rcS`/`grep`/`awk` eliminations during Stage 3 migration); parallel boot happens inside `down-svcmgr`'s dependency graph while `down-init` hands control to `down-svcmgr` immediately after `/proc`, `/sys`, `/tmp`, `/run`, and `/sys/fs/cgroup` mounts complete.

---

## 10. Comprehensive Testing & Acceptance Matrix

**Verification State Notice**: All test cases below are **DESIGNED ONLY — NOT YET EXECUTED**, because `down-init` code implementation begins only after M3.3.4A approval in M3.3.4B.

### 10.1 Tier 1 — Host Unit & Mocked Integration Tests (Unprivileged Host Linux / Rust `cargo test`)

Tests execute cleanly without root privileges by injecting a clean `SystemOps` trait / test double around filesystem/mount/reboot calls alongside real socket/signal primitives:

| ID | Test Scenario | Pass Criteria | Current Status |
| :--- | :--- | :--- | :--- |
| **H1** | `init.conf` valid / defaults / boundary rejection | All valid overrides accepted; `> 8192 B`, duplicate keys, unknown keys, out-of-range timeouts rejected with error -> clean fallback to defaults without panic | DESIGNED — NOT EXECUTED |
| **H2** | Shutdown signal/CAD mapping & state-machine transitions | `SIGUSR1`->Halt, `SIGUSR2`->PowerOff, `SIGTERM`->Reboot, `SIGINT`->CAD policy; conflicting secondary triggers ignored once `DrainingSvcmgr` active | DESIGNED — NOT EXECUTED |
| **H3** | Early-boot log ring buffer bound & `down-logd` handoff | Overflow above 64 messages discards oldest cleanly; `EAGAIN` on `log.sock` never blocks event loop | DESIGNED — NOT EXECUTED |
| **H4** | Global `waitpid` drain, stop/continue handling & burst crash-loop window | Mocked adopted orphans counted cleanly; `WIFSTOPPED` does not falsely trigger restart; `> SVCMGR_MAX_RESTARTS` triggers `RescueShell` / `FaultParked` instead of exit | DESIGNED — NOT EXECUTED |
| **H5** | Targeted shutdown & DOWN cgroup emergency cleanup (zero `kill(-1)`) | Proves `kill(-1)` is **never** invoked in any shutdown branch; verifies targeted `RpcOp::Shutdown`/signal only to `svcmgr_pid` & `rescue_pid`, plus `cgroup.kill` strictly inside `/sys/fs/cgroup/down/{manager,services/*}` verified via `populated=0` & empty `cgroup.procs` | DESIGNED — NOT EXECUTED |
| **H6** | Optional `/run/down/init.sock` `SO_PEERCRED` auth | Non-root `uid != 0` caller rejected (`unauthorized_uid`); oversized/malformed payload rejected without exit | DESIGNED — NOT EXECUTED |
| **H7** | Rescue-shell failure & `FaultParked` anti-spin | Missing or immediate-crashing `/bin/sh` (`>= 2` instant exits) transitions cleanly to `FaultParked` (`0%` busy spin) rather than exiting PID 1 or tight-looping | DESIGNED — NOT EXECUTED |
| **H8** | Shutdown when `cgroup2` unavailable (`DisabledFallbackPhase1`) | With mocked external userland processes running outside DOWN tracking: targeted shutdown signals only `svcmgr_pid` + tracked children, reaps orphans, audits/logs remaining `/proc` PIDs + incomplete cleanup cleanly, issues **zero `kill(-1)`**, never claims complete tree termination, and reaches `sync()`/`reboot(2)` | DESIGNED — NOT EXECUTED |
| **H9** | Shutdown `EBUSY` handling without killing unrelated processes | Simulated `EBUSY` on named mountpoint & `/` with unrelated `/proc` processes running: logs exact mountpoint and `/proc` diagnostics without blaming or signaling unrelated processes, performs bounded `sync()` + retries (`MNT_DETACH` on non-root only), logs degraded root warning if still busy, and reaches `reboot(2)` | DESIGNED — NOT EXECUTED |

### 10.2 Tier 2 — ARM64 QEMU Virtual Hardware Acceptance Tests (`init=/usr/bin/down-init`)

Executed inside `qemu-system-aarch64` (`Linux 6.18.7`, `cortex-a53`) on disposable copies of the built rootfs image:

| ID | Scenario | Exact Verification & Proof | Current Status |
| :--- | :--- | :--- | :--- |
| **Q1** | Clean boot under `init=/usr/bin/down-init` | `/proc/1/comm` == `down-init`; `/proc/mounts` shows `proc`, `sysfs`, `devtmpfs`, `devpts`, `/dev/shm`, `tmpfs` on `/tmp` & `/run`, `cgroup2` on `/sys/fs/cgroup`, `/` mounted `rw` | DESIGNED — NOT EXECUTED |
| **Q2** | Full core stack launch & cgroup placement | `down-svcmgr` in `/down/manager`; `down-logd` & `down-healthd` `Ready`; `/run/down/{,state}` perms `0755`/`0700`; `down-healthd ctl summary` `HEALTHY` | DESIGNED — NOT EXECUTED |
| **Q3** | Adopted grandchild / orphan zombie reaping | Spawn double-forked orphan outside `down-svcmgr` (and reparented across `kill -9` of `down-svcmgr`), verify `ps`/`/proc/*/stat` shows **0** persistent `Z` (`<defunct>`) zombies | DESIGNED — NOT EXECUTED |
| **Q4** | `down-svcmgr` live crash & M3.3.3D state continuity | `kill -9 $(pidof down-svcmgr)`: `down-init` logs crash, respawns `down-svcmgr` cleanly; restarted `down-svcmgr` recovers/quarantines `.meta` state without dropping M3.3.3D invariants; **forced `3x` crash triggers rescue shell rather than PID 1 kernel panic** | DESIGNED — NOT EXECUTED |
| **Q5** | BusyBox `poweroff`, `reboot`, `halt` signal compat without global `kill(-1)` | Run `/sbin/poweroff` and `/sbin/reboot` without `-f`: triggers `down-svcmgr` clean teardown (`down-logd` stops strictly last), confirms `/sys/fs/cgroup/down/` `populated=0` & empty `cgroup.procs` with **zero global `kill(-1)`**, runs `sync()`, reverse umount, clean QEMU exit `0` | DESIGNED — NOT EXECUTED |
| **Q6** | Hanging `down-svcmgr` on shutdown (`SIGSTOP`) | Pause `down-svcmgr` with `SIGSTOP`, issue `poweroff`: `down-init` hits `SHUTDOWN_RPC_TIMEOUT_MS`, sends targeted `SIGKILL` to `svcmgr_pid`, sweeps `/sys/fs/cgroup/down/services/*` via `cgroup.kill` (`populated=0` & empty `cgroup.procs`), unmounts cleanly & powers off | DESIGNED — NOT EXECUTED |
| **Q7** | Early-boot & rescue-shell failure fallback | Verify corrupt `/etc/down/init.conf` still boots with defaults; missing `SVCMGR_BIN` drops cleanly to `/bin/sh` on `/dev/console`; `RESCUE_SHELL=disabled` or missing `/bin/sh` enters `FaultParked` cleanly without `Attempted to kill init!` kernel panic | DESIGNED — NOT EXECUTED |
| **Q8** | **Mandatory BusyBox Dual-Boot Coexistence & Recovery Check** | Reboot **the exact same image** removing `init=/usr/bin/down-init`: BusyBox `/sbin/init` boots as PID 1, `S15down-svcmgr` supervises `down-logd` + `down-healthd`, `S20down-healthd` delegates cleanly with **zero duplicate processes** and **zero socket errors**, and existing milestone verification checks pass | DESIGNED — NOT EXECUTED |
| **Q9** | Resource & idle CPU measurement | Capture `down-init` stripped binary size, `/proc/1/smaps_rollup` `Pss`/`VmRSS`, idle `Threads: 1`, and boot time delta vs Stage 0 BusyBox | DESIGNED — NOT EXECUTED |
| **Q10** | `cgroup2`-unavailable shutdown (`DisabledFallbackPhase1`) with unrelated userland process | Boot with `MOUNT_CGROUP2=false` and run an external background process outside `down-svcmgr`; run `/sbin/poweroff`: verifies targeted `svcmgr`/child shutdown, `/proc` audit logging surviving external PID (leaving it unsignaled by `kill(-1)`), explicit incomplete-tree log, `sync()`, and bounded poweroff | DESIGNED — NOT EXECUTED |
| **Q11** | `EBUSY` mountpoint shutdown without signaling unrelated processes | Hold an open file on an auxiliary mountpoint alongside an unrelated userland process during `poweroff`: verifies `down-init` logs exact blocked mountpoint, performs bounded `sync()` + retries (+ `MNT_DETACH` on non-root mount), leaves unrelated process unsignaled by `kill(-1)`, and reaches clean poweroff | DESIGNED — NOT EXECUTED |

### 10.3 Tier 3 — Future Physical Target Validation (Blocked Until Milestone 5)

- Physical SoC hardware boot (`eMMC`/`NVMe`/SD `ro` -> `rw` rootfs), hardware watchdog (`WDIOC_KEEPALIVE`) coordination if present, real UART/DRM failure fallback, thermal/power PMIC `PSCI` `SYSTEM_OFF` verification, and real block storage `umount2` latency benchmarks. **(Deferred — NOT EXECUTED)**

---

## 11. Staged Migration Plan (Preserving BusyBox PID 1)

This refines the four-stage safety strategy established in [`core-services.md`](core-services.md#L107-L130):

1. **Stage 0 — Baseline Approved (Current State)**: BusyBox `/sbin/init` (`BR2_INIT_BUSYBOX=y`), `/etc/inittab`, `/etc/init.d/rcS` (`S15down-svcmgr`, `S20down-healthd`, etc.) remain completely untouched and default.
2. **Stage 1 — `down-init` Buildroot Package Coexistence (M3.3.4B)**:
   - Implement `system/down-init/` and add Buildroot `down-init` package installing `/usr/bin/down-init` and `/etc/down/init.conf`.
   - `/sbin/init` **remains** `../bin/busybox` (`BR2_INIT_BUSYBOX=y` untouched).
   - Deploy `/etc/down/services/down-healthd.service` (`DEPENDS_ON=down-logd`, `CooperativeRoot` while `/run/down/svcmgr.sock` stays `0600 root:root`) alongside the updated `S20down-healthd` ownership-verified delegation guard so both BusyBox boot and `down-init` boot run zero duplicate `down-healthd` instances on the same image.
3. **Stage 2 — Isolated QEMU Boot Override & Dual-Boot Recovery Gate (M3.3.4B)**:
   - Run all Tier 2 QEMU tests (`Q1`–`Q11`) using explicit QEMU kernel command-line override (`-append "... init=/usr/bin/down-init"`).
   - **Mandatory exit gate**: Immediately re-boot the **identical** rootfs image **without** `init=/usr/bin/down-init` and verify clean BusyBox PID 1 startup, root console, zero duplicate services, and clean shutdown.
4. **Stage 3 — Dedicated Opt-In `/sbin/init` Switch (Future Post-Gate Decision)**:
   - Only after independent review approves Stage 2 evidence may an explicit Buildroot configuration/post-build toggle symlink `/sbin/init -> ../usr/bin/down-init`, while retaining BusyBox `/bin/busybox` and `/etc/inittab` rollback capability in the repo.

---

## 12. Explicit Rollback Procedures

1. **Stage 2 Override Rollback (Zero image rebuild)**: Remove `init=/usr/bin/down-init` from the QEMU launch script / bootloader kernel command line; the system immediately boots BusyBox `/sbin/init`.
2. **Stage 3 Image Boot Recovery (Without rebuild)**: Pass kernel command-line override `init=/bin/busybox init` via QEMU `-append` or bootloader (`U-Boot` `bootargs` / `GRUB`), returning immediately to BusyBox PID 1 because `/bin/busybox`, `/etc/inittab`, and `/etc/init.d/*` remain intact in the image.
3. **Permanent Buildroot Configuration Rollback**: Ensure `BR2_INIT_BUSYBOX=y` (disabling any Stage 3 `BR2_PACKAGE_DOWN_INIT_AS_PID1` toggle) and run `down-system/scripts/build-down.sh` to restore default `/sbin/init -> ../bin/busybox`.
