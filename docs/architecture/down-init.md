# DOWN Init Architecture (`down-init`)

- **Milestone**: M3.3.4A — `down-init` (Future PID 1) Architecture and Engineering Design
- **Status**: **Specification ONLY (NOT yet implemented)**; BusyBox `/sbin/init` remains the active PID 1 across `BR2_INIT_BUSYBOX=y` until Milestone M3.3.4B implementation and Stage 2 acceptance + recovery gates pass
- **Primary Component**: Future `system/down-init/` (`/usr/bin/down-init`)
- **Decision Record**: [ADR-0005](file:///D:/DOWN/PROJECT/docs/decisions/0005-down-init-architecture.md)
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
| **`down-svcmgr`** | Discover `/etc/down/services/*.service`, resolve DAG, manage `/sys/fs/cgroup/down/{manager,services/<id>}`, `fork` + pre-exec capability/FD/cgroup confinement + pinned `execveat`, supervise units (`NOTIFY_SOCKET`, `pidfd`, `EPOLLPRI`), run `DS` v1 (`/run/down/svcmgr.sock`), reverse-ordered unit shutdown (`down-logd` strictly last) | PID 1 orphan reaping after manager exit, early `/proc`/`/sys`/`/run` mounting, rootfs read-only remount, non-managed process `kill(-1)`, `reboot(2)` syscall |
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
   - Install `SignalMaskGuard` blocking `SIGCHLD`, `SIGTERM`, `SIGINT`, `SIGUSR1`, `SIGUSR2`, `SIGHUP` prior to spawning any child, and create `SignalFd`, `Epoll`, and `TimerFd`. (In children after `fork()`, restore the original/empty signal mask before `execve()` so `down-svcmgr` does not inherit suppressed signals; remember Rust runtime keeps `SIGPIPE = SIG_IGN`, so reset `SIGPIPE = SIG_DFL` in child trampolines.)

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
     - **(Option A — Minimal M3.3.4B extension, preferred)**: Add optional `NOTIFY_SOCKET` client notification to `down-svcmgr` after its listener socket, cgroup root, and initial Tier 1 startup complete, **plus** bounded fallback polling/timer check on `SVCMGR_SOCKET` (`PING` probe via nonblocking `UnixSeqpacketStream`) so an unmodified or older `down-svcmgr` still passes readiness cleanly.
     - Until M3.3.4B adds `NOTIFY_SOCKET` to `down-svcmgr`, `down-init` verifies manager readiness by observing `svcmgr` child liveness + nonblocking `DS` v1 `PING` + critical service status checks without busy spinning (`TimerFd` interval within `SVCMGR_READY_TIMEOUT_MS`).

6. **Phase 5 — Service Orchestration & System Readiness Definition**
   - `down-svcmgr` orchestrates all core and platform daemons cleanly in topological order:
     - **Tier 1a**: `down-logd` (`REQUIRED=true`, binds `/run/down/log.sock`, emits `READY=1`).
     - **Tier 1b**: `down-healthd` (`AFTER=down-logd`, `WANTS=down-logd`, binds `/run/down/healthd.sock`, emits `READY=1`) — see Section 4.2 for Stage 2 coexistence with `/etc/init.d/S20down-healthd`!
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

### 3.1 Verified Kernel `6.18.7` Signal Semantics for PID 1

Audited directly from Linux `6.18.7` `kernel/signal.c` (`sig_task_ignored()`, `sig_ignored()`, `force_sig_info_to_task()`):

- Global PID 1 carries `SIGNAL_UNKILLABLE`. Unhandled signals with disposition `SIG_DFL` are dropped by the kernel unless caught or blocked.
- **Crucial kernel property (`kernel/signal.c:113`)**:
  > *"Blocked signals are never ignored, since the signal handler may change by the time it is unblocked."*
  Therefore, blocking a signal in PID 1 via `pthread_sigmask(SIG_BLOCK)` (via `down_runtime::event::SignalMaskGuard`) allows synchronous kernel queuing into `SignalFd::new(&sigset)` **even when `sa_handler == SIG_DFL`**.
- **Critical safety trap**: PID 1 must **never** drop its `SignalMaskGuard` while blocked power/child signals remain pending (since unblocking with `SIG_DFL` falls back to `SIGNAL_UNKILLABLE` drop for `SIGTERM`/`USR1`/`USR2`, or default action). All caught asynchronous signals stay permanently blocked and drained solely through `signalfd` in PID 1's `epoll` loop, while children reset their signal mask right after `fork()` and before `execve()`.
- **Mandatory non-exit invariant**: Linux kernel `exit_notify()` triggers `panic("Attempted to kill init!")` if PID 1 ever returns from `main()`, calls `_exit()`, or dies from an unblocked synchronous fault (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE`, `SIGSYS`) cleared of `SIGNAL_UNKILLABLE` by `force_sig_info_to_task()`.
  - Every error path in `down-init` returns `Result` cleanly and escalates to bounded retry or `enter_rescue_shell()` — **never** `.unwrap()` / `.expect()` / `panic!()` in steady-state runtime paths, plus installing a custom `std::panic::set_hook` that writes panic details to `/dev/kmsg` & `/dev/console` and enters an interactive rescue loop instead of unwinding out of PID 1!

### 3.2 Complete PID 1 Signal Dispatch Table

Verified against BusyBox `1.38.0` (`init/halt.c` & `init/init.c`) and ARM64 sysroot `<linux/reboot.h>`:

| Signal | Source | Kernel/BusyBox Convention | `down-init` PID 1 Behavior |
| :--- | :--- | :--- | :--- |
| **`SIGCHLD`** | Kernel (`17`) | Child exit, stop, or reparented orphan exit | Drain `waitpid(-1, WNOHANG)` in a tight loop until `0` or `ECHILD`. Ignore `WIFSTOPPED`/`WIFCONTINUED` for termination tracking, match PID against supervised `svcmgr_pid` (triggering immediate manager recovery if active, or completion check if shutting down); silently discard & record metrics for all other adopted orphans/grandchildren. |
| **`SIGUSR1`** | BusyBox `halt` (`halt.c:172`) (`10`) | Halt system (`RB_HALT_SYSTEM = 0xCDEF0123`) | Enter clean shutdown state (`ShutdownTarget::Halt`) if not already shutting down. Preserves `/sbin/halt` compatibility. |
| **`SIGUSR2`** | BusyBox `poweroff` (`halt.c:172`) (`12`) | Power off (`RB_POWER_OFF = 0x4321FEDC`) | Enter clean shutdown state (`ShutdownTarget::PowerOff`). Preserves `/sbin/poweroff` compatibility. |
| **`SIGTERM`** | BusyBox `reboot` (`halt.c:172`) (`15`) | Reboot (`RB_AUTOBOOT = 0x01234567`) | Enter clean shutdown state (`ShutdownTarget::Reboot`). Preserves `/sbin/reboot` compatibility. |
| **`SIGINT`** | Kernel Ctrl-Alt-Del (`2`) | Triggered on CAD after `RB_DISABLE_CAD` (`0`) | Dispatch per `CTRL_ALT_DEL_ACTION` (`reboot` default, `poweroff`, `halt`, or ignore). |
| **`SIGHUP`** | Operator / Future reload (`1`) | Configuration re-check | Safe no-op or reload harmless log/timeout knobs in `/etc/down/init.conf` without restarting `down-svcmgr`; optionally trigger `down-svcmgr ctl reload` only if explicitly invoked via control IPC, never destructively on stray `SIGHUP`. |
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
   - Already supports `NOTIFY_SOCKET` (`READY=1`/`STOPPING=1`) and serves `DH` v1 on `/run/down/healthd.sock`.
   - In Stage 2 (`init=/usr/bin/down-init`), `down-healthd` runs supervised by `down-svcmgr` (`AFTER=down-logd`, `WANTS=down-logd`) instead of BusyBox `/etc/init.d/S20down-healthd`.

### 4.2 Stage 2 Single-Image Coexistence (`BusyBox` vs `down-init`)

Because the exact same QEMU rootfs image MUST pass both `init=/usr/bin/down-init` acceptance tests AND a clean BusyBox `/sbin/init` rollback check (Section 11), `down-healthd` and auxiliary BusyBox `rcS` units must **never** double-spawn or break BusyBox boot:

| Boot Path | `down-svcmgr` Started By | `down-logd` Started By | `down-healthd` Started By | Serial `getty` Started By |
| :--- | :--- | :--- | :--- | :--- |
| **BusyBox `/sbin/init` (Stage 0/1/Recovery)** | `/etc/init.d/S15down-svcmgr` | `down-svcmgr` (`/etc/down/services/down-logd.service`) | **Option A (zero change)**: `/etc/init.d/S20down-healthd`, while `down-init` uses `SERVICES_DIR=/etc/down/services-init` OR **Option B**: unified `/etc/down/services/down-healthd.service` + `S20down-healthd` idempotently skips spawning if `down-svcmgr ctl status down-healthd` reports it registered/running | `/etc/inittab` (`console::respawn:/sbin/getty -L console 0 vt100`) |
| **`down-init` (`init=/usr/bin/down-init`, Stage 2)** | `down-init` (PID 1 directly) | `down-svcmgr` (`down-logd.service`) | `down-svcmgr` (`down-healthd.service`) | Dev-only declarative `down-svcmgr` service (disabled in production TV images); rescue shell owned by `down-init` on fatal failure |

**Recommended Stage 2 choice**: **Option B** with explicit coexistence guard in `S20down-healthd` (`down-svcmgr ctl status down-healthd` or PID 1 check) so there is a **single canonical directory** (`/etc/down/services/`) containing `down-logd.service` and `down-healthd.service`, while Stage 2 QEMU testing can also opt-in to `serial-getty.service` gated by kernel/config or boot target cleanly without putting shell/getty management inside PID 1. **Stage 2 regression requirement**: in M3.3.4B verification, reverting to BusyBox `/sbin/init` on the same rootfs image must pass `verify-milestone-3.3.3A.sh` and `verify-milestone-3.3.3D.sh` with zero duplicate `down-healthd` instances.

---

## 5. Shutdown, Reboot & Poweroff Design

### 5.1 Control Paths

1. **Standard BusyBox / POSIX PID 1 signals**: `/sbin/poweroff` -> `SIGUSR2`, `/sbin/reboot` -> `SIGTERM`, `/sbin/halt` -> `SIGUSR1`, Ctrl-Alt-Del -> `SIGINT`. Requires zero wrapper breakage for existing BusyBox/shell admin tools.
2. **Optional authenticated IPC socket (`/run/down/init.sock`)**: Small `SOCK_SEQPACKET` listener (`0600` `root:root`, `SO_PEERCRED` requiring `cred.uid == 0`), accepting minimal bounded request (`POWEROFF`, `REBOOT`, `HALT`, `STATUS`) for a future `down-init ctl <cmd>` CLI so Stage 3 images don't rely strictly on BusyBox `halt` applets. Socket creation failure is non-fatal (signals remain authoritative).

### 5.2 Deterministic Shutdown State Machine

```mermaid
stateDiagram-v2
    [*] --> Booting
    Booting --> Running : system_ready or degraded_continue
    Booting --> RescueShell : fatal_early_mount_or_svcmgr_quarantine
    Running --> DrainingSvcmgr : SIGUSR1 / SIGUSR2 / SIGTERM / CAD_SIGINT / IPC_Shutdown
    RescueShell --> DrainingSvcmgr : Signal or user exits rescue shell safely
    DrainingSvcmgr --> EmergencyCgroupSweep : svcmgr exited abnormally OR SHUTDOWN_RPC_TIMEOUT_MS elapsed
    DrainingSvcmgr --> StragglerSweep : svcmgr exited cleanly (exit 0)
    EmergencyCgroupSweep --> StragglerSweep : cgroup.kill + populated=0 check done
    StragglerSweep --> SyncAndUmount : all orphans drained or SHUTDOWN_FINAL_KILL_TIMEOUT_MS elapsed
    SyncAndUmount --> KernelReboot : sync() + MS_RDONLY + reverse umount2()
    KernelReboot --> IdleHalt : reboot(2) executed / halted safely
```

Exact sequence executed during shutdown:

1. **Latch shutdown target**: Record `ShutdownTarget::{PowerOff, Reboot, Halt}`; ignore subsequent conflicting shutdown requests while shutting down. Flush final best-effort notice to `/dev/kmsg` and `down-logd` (`/run/down/log.sock`).
2. **Delegate graceful shutdown to `down-svcmgr` (`DrainingSvcmgr`)**:
   - If `svcmgr_pid` is alive: connect nonblockingly to `/run/down/svcmgr.sock` (`DS` v1 `RpcOp::Shutdown`) AND deliver `SIGTERM` if `svcmgr.sock` is unreachable/broken (`ENOENT`/`ECONNREFUSED`). `down-svcmgr` enforces `DEFAULT_SHUTDOWN_WALL_MS` (`15_000 ms`), stopping dependents first, killing stubborn cgroups via `cgroup.kill`, and terminating `down-logd` last.
   - PID 1 stays inside its `epoll` loop with a deadline `SHUTDOWN_RPC_TIMEOUT_MS` (`18_000 ms` — strictly `> 15_000 ms` so `down-svcmgr`'s own wall timer completes first), continuing to reap all `SIGCHLD` exits cleanly.
3. **Fail-closed escalation (`EmergencyCgroupSweep`)**:
   - If `down-svcmgr` exceeds `SHUTDOWN_RPC_TIMEOUT_MS` or exits unexpectedly/non-zero during shutdown:
     - Send `SIGKILL` to `svcmgr_pid` (if still running) and reap it.
     - **Never assume absent sockets prove processes exited.** Iterate `/sys/fs/cgroup/down/services/*` directly via `O_DIRECTORY | O_NOFOLLOW`, write `"1"` to each service's `cgroup.kill`, await `populated 0` within bounded short timeout, and `rmdir` empty service cgroups + `/sys/fs/cgroup/down/manager` cleanly. Log any non-empty cgroups to `/dev/console`.
4. **Non-managed straggler termination (`StragglerSweep`)**:
   - Kernel `kill(-1, SIGTERM)` (Linux skips PID 1 `tgid == 1` and kernel threads `PF_KTHREAD`), wait inside `epoll` + `signalfd(SIGCHLD)` + `TimerFd` draining `waitpid(-1, WNOHANG)` up to `SHUTDOWN_FINAL_KILL_TIMEOUT_MS / 2`, then `kill(-1, SIGKILL)` and drain remaining zombies up to `SHUTDOWN_FINAL_KILL_TIMEOUT_MS`.
5. **Filesystem flush, unmount & read-only root (`SyncAndUmount`)**:
   - Call `sync()` to flush dirty buffers.
   - Snapshot `/proc/mounts` into bounded memory **before** unmounting virtual filesystems.
   - Unmount non-root mountpoints in strict reverse mount order (e.g., `/dev/pts`, `/dev/shm`, `/tmp`, `/run`, `/sys/fs/cgroup`, `/sys`, skipping `/` and keeping `/dev` devtmpfs last or safe, unmounting `/proc` only after snapshot parsing completes).
   - Call `umount2(target, 0)` first. Never silently swallow failures: log every `EBUSY` / `Err` to `/dev/console`, retry once with `umount2(target, MNT_DETACH)` only as logged last-resort fallback so remaining I/O drains.
   - Execute `mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY, NULL)` + second `sync()`. If `/` remount-RO returns `EBUSY`, print an explicit `WARNING` to `/dev/console` before power transition.
6. **System call `reboot(2)`**:
   - Map target using exact verified `<linux/reboot.h>` magics (`LINUX_REBOOT_CMD_POWER_OFF = 0x4321FEDC`, `LINUX_REBOOT_CMD_RESTART = 0x01234567`, `LINUX_REBOOT_CMD_HALT = 0xCDEF0123`).
   - If `reboot(2)` ever returns (e.g., unsupported container capability), report error to `/dev/console` and enter an unprivileged-safe idle pause loop — **never return from PID 1**.

---

## 6. Failure Handling, M3.3.3C/D Invariants & Emergency Recovery

### 6.1 Preserving M3.3.3C/D Containment & Security Guarantees

1. **Zero relaxation of M3.3.3D safety rules**:
   - `down-init` never cleans `/run/down/state/*.meta` or unlinks `MANAGED_SOCKET` paths on crash recovery — `down-svcmgr` retains full ownership of `.meta` recovery (`PHASE=launching|forked|running`, `CONFINEMENT_CLASS`, `TreeTerminatedVerified`, `Quarantined`) and never treats `MANAGED_SOCKET` `ENOENT` as proof of process-tree termination.
   - When `down-svcmgr` crashes and `down-init` restarts it:
     - Previously running services in `/sys/fs/cgroup/down/services/<id>` remain tracked by the restarted `down-svcmgr` via `.meta` + `pidfd` + `cgroup.procs` + `cgroup.events`, **not** orphaned outside containment and **not** masked by PID 1 blindly clearing `/run/down/`.
     - Only **after** `down-init` launches an explicit reboot/poweroff sweep (`EmergencyCgroupSweep`) does PID 1 invoke `cgroup.kill` on surviving service cgroups.
2. **Never kill arbitrary processes by executable name or `/proc/<pid>/cmdline`**: All PID 1 supervision targets exact child `svcmgr_pid` or whole-system final shutdown `kill(-1, ...)`.

### 6.2 Failure Modes & Deterministic Recovery Matrix

| Failure Condition | Detection Mechanism | PID 1 Recovery Action | Exit / Panic Risk |
| :--- | :--- | :--- | :--- |
| **`/etc/down/init.conf` missing, > 8 KiB, or corrupt** | `KeyValueConfig::parse_file_nofollow` error | Log exact error to `/dev/kmsg` & `/dev/console`; load safe compiled defaults and continue boot | Safe — zero PID 1 exit |
| **Critical early mount (`/proc`, `/sys`, `/run`, `/tmp`) or root RW fails** | `mount(2)` errno / verify check | Write explicit path & errno to `/dev/kmsg` + `/dev/console`; spawn interactive `RESCUE_SHELL` (`/bin/sh` on `/dev/console`, or sleep-park if disabled) | Safe — interactive rescue or controlled park |
| **`/sys/fs/cgroup` unavailable (`cgroup2` mount fails)** | `mount(2)` / `CGROUP2_SUPER_MAGIC` check | Log critical warning (`RESOURCE_CONTAINMENT_DEGRADED`); continue boot if `REQUIRE_CGROUP2=false` so `down-svcmgr` activates `DisabledFallbackPhase1`; enter `RESCUE_SHELL` if `REQUIRE_CGROUP2=true` | Safe & fail-closed |
| **`/usr/bin/down-svcmgr` missing / `execve` fails** | Child exit status from exec pipe / `waitpid` | Retry cleanly or classify non-retriable `ENOENT`/`EACCES`; drop immediately to `RESCUE_SHELL` with diagnostic banner | Safe — PID 1 stays alive |
| **`down-svcmgr` crashes at runtime** | `SIGCHLD` + `waitpid` matches `svcmgr_pid` | Log exit signal/code to `/dev/kmsg` + `/dev/console`; schedule nonblocking `TimerFd` backoff (`SVCMGR_RESTART_BACKOFF_MS`) up to `SVCMGR_MAX_RESTARTS` inside `SVCMGR_RESTART_WINDOW_MS`; do **not** wipe `/run/down/state/*.meta` or `/sys/fs/cgroup/down/` | Safe — surviving services recovered by restarted `down-svcmgr` |
| **`down-svcmgr` exceeds burst crash limit (`SVCMGR_MAX_RESTARTS`)** | Sliding-window counter hits limit | Quarantine manager auto-restart; write `EMERGENCY` banner to `/dev/kmsg` & `/dev/console`; open interactive `RESCUE_SHELL` (operator/serial debug) while PID 1 continues reaping orphans | Safe — PID 1 never exits |
| **`down-logd` down or `/run/down/log.sock` full** | `probe_connect()` / `EAGAIN` / `ENOENT` | Drop or drop-oldest from PID 1's `16 KiB` pre-logd ring; continue logging to `/dev/kmsg` & `/dev/console`; `down-svcmgr` handles restarting `down-logd` | Safe — PID 1 never blocks |
| **`down-healthd` fails or hangs** | Observed via `down-svcmgr` (`REQUIRED=false` or non-fatal degradation) | Log warning; system remains operational (`down-init` never loops rebooting on healthd alone) | Safe |
| **Required service (`REQUIRED=true`) quarantined by `down-svcmgr`** | Detected via `DS` v1 `LIST` inspection | Log `[REQUIRED_SERVICE_QUARANTINED]` to `/dev/kmsg` & `/dev/console`; keep `down-svcmgr` running for operator diagnostics (`down-svcmgr ctl status|reset`); enter `RESCUE_SHELL` if interactive debug rescue is enabled | Safe — fail-closed |
| **`down-svcmgr` hangs on shutdown or `umount2` returns `EBUSY`** | `TimerFd` `SHUTDOWN_RPC_TIMEOUT_MS` / `umount2` error | `SIGKILL` `svcmgr_pid` + sweep `/sys/fs/cgroup/down/services/*` `cgroup.kill`; `kill(-1)` stragglers; report failed unmount explicitly on `/dev/console` before `reboot(2)` | Safe — bounded poweroff |

### 6.3 Emergency Rescue Shell Safety

When `RESCUE_SHELL != disabled`:
- Fork `/bin/sh` (`-i`), create new session (`setsid()`), attach controlling terminal (`/dev/console` via `ioctl(TIOCSCTTY)`), restore default signal mask & `SIGPIPE=SIG_DFL`.
- While `rescue_pid` is active, PID 1 continues running its `epoll` event loop cleanly (reaping orphans, responding to `poweroff`/`reboot`/`halt` signals if the operator fixes rootfs and runs `reboot`). If the operator exits the shell, prompt or respawn cleanly on `/dev/console` unless system shutdown was triggered.
- For hardened future production TV units (Stage 3+ release builds), setting `RESCUE_SHELL=disabled` suppresses unauthenticated serial root shells and substitutes an error-code + recovery wait/reboot policy cleanly.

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
| `SHUTDOWN_FINAL_KILL_TIMEOUT_MS` | `u64` (`500..=15000`) | `3000` | Wait after emergency `cgroup.kill` & `kill(-1)` |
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
| **H4** | Global `waitpid` drain & manager burst crash-loop window | Mocked adopted orphans counted cleanly; `> SVCMGR_MAX_RESTARTS` inside window triggers `RescueShell` quarantine instead of exit | DESIGNED — NOT EXECUTED |
| **H5** | Shutdown timeout -> emergency `cgroup.kill` & unmount order | Simulated unresponsive `down-svcmgr` triggers `SIGKILL` + reverse `/sys/fs/cgroup/down/services/*` cleanup + reverse `/proc/mounts` order + error logging on `EBUSY` | DESIGNED — NOT EXECUTED |
| **H6** | Optional `/run/down/init.sock` `SO_PEERCRED` auth | Non-root `uid != 0` caller rejected (`unauthorized_uid`); oversized/malformed payload rejected without exit | DESIGNED — NOT EXECUTED |

### 10.2 Tier 2 — ARM64 QEMU Virtual Hardware Acceptance Tests (`init=/usr/bin/down-init`)

Executed inside `qemu-system-aarch64` (`Linux 6.18.7`, `cortex-a53`) on disposable copies of the built rootfs image:

| ID | Scenario | Exact Verification & Proof | Current Status |
| :--- | :--- | :--- | :--- |
| **Q1** | Clean boot under `init=/usr/bin/down-init` | `/proc/1/comm` == `down-init`; `/proc/mounts` shows `proc`, `sysfs`, `devtmpfs`, `devpts`, `/dev/shm`, `tmpfs` on `/tmp` & `/run`, `cgroup2` on `/sys/fs/cgroup`, `/` mounted `rw` | DESIGNED — NOT EXECUTED |
| **Q2** | Full core stack launch & cgroup placement | `down-svcmgr` in `/down/manager`; `down-logd` & `down-healthd` `Ready`; `/run/down/{,state}` perms `0755`/`0700`; `down-healthd ctl summary` `HEALTHY` | DESIGNED — NOT EXECUTED |
| **Q3** | Adopted grandchild / orphan zombie reaping | Spawn double-forked orphan outside `down-svcmgr` (and reparented across `kill -9` of `down-svcmgr`), verify `ps`/`/proc/*/stat` shows **0** persistent `Z` (`<defunct>`) zombies | DESIGNED — NOT EXECUTED |
| **Q4** | `down-svcmgr` live crash & M3.3.3D state continuity | `kill -9 $(pidof down-svcmgr)`: `down-init` logs crash, respawns `down-svcmgr` cleanly; restarted `down-svcmgr` recovers/quarantines `.meta` state without dropping M3.3.3D invariants; **forced `3x` crash triggers rescue shell rather than PID 1 kernel panic** | DESIGNED — NOT EXECUTED |
| **Q5** | BusyBox `poweroff`, `reboot`, `halt` signal compat | Run `/sbin/poweroff` and `/sbin/reboot` without `-f`: triggers `down-svcmgr` clean teardown (`down-logd` stops strictly last), `sync()`, reverse umount, clean QEMU exit `0` | DESIGNED — NOT EXECUTED |
| **Q6** | Hanging `down-svcmgr` on shutdown (`SIGSTOP`) | Pause `down-svcmgr` with `SIGSTOP`, issue `poweroff`: `down-init` hits `SHUTDOWN_RPC_TIMEOUT_MS`, `SIGKILL`s `down-svcmgr`, sweeps `/sys/fs/cgroup/down/services/*` via `cgroup.kill`, unmounts cleanly & powers off | DESIGNED — NOT EXECUTED |
| **Q7** | Early-boot failure fallback (missing/corrupt `/etc/down/init.conf`, unavailable `/etc/down/services`, forced mount fault) | Verify corrupt `/etc/down/init.conf` still boots with defaults; missing `SVCMGR_BIN` drops cleanly to interactive `/bin/sh` on `/dev/console` without `Attempted to kill init!` panic | DESIGNED — NOT EXECUTED |
| **Q8** | **Mandatory BusyBox Recovery Check** | Reboot **the exact same image** removing `init=/usr/bin/down-init`: BusyBox `/sbin/init` boots as PID 1, `down-svcmgr`, `down-logd`, `down-healthd` start with **zero duplicates**, all existing regression suites pass | DESIGNED — NOT EXECUTED |
| **Q9** | Resource & idle CPU measurement | Capture `down-init` stripped binary size, `/proc/1/smaps_rollup` `Pss`/`VmRSS`, idle `Threads: 1`, and boot time delta vs Stage 0 BusyBox | DESIGNED — NOT EXECUTED |

### 10.3 Tier 3 — Future Physical Target Validation (Blocked Until Milestone 5)

- Physical SoC hardware boot (`eMMC`/`NVMe`/SD `ro` -> `rw` rootfs), hardware watchdog (`WDIOC_KEEPALIVE`) coordination if present, real UART/DRM failure fallback, thermal/power PMIC `PSCI` `SYSTEM_OFF` verification, and real block storage `umount2` latency benchmarks. **(Deferred — NOT EXECUTED)**

---

## 11. Staged Migration Plan (Preserving BusyBox PID 1)

This refines the four-stage safety strategy established in [`core-services.md`](file:///D:/DOWN/PROJECT/docs/architecture/core-services.md#L107-L130):

1. **Stage 0 — Baseline Approved (Current State)**: BusyBox `/sbin/init` (`BR2_INIT_BUSYBOX=y`), `/etc/inittab`, `/etc/init.d/rcS` (`S15down-svcmgr`, `S20down-healthd`, etc.) remain completely untouched and default.
2. **Stage 1 — `down-init` Buildroot Package Coexistence (M3.3.4B)**:
   - Implement `system/down-init/` and add Buildroot `down-init` package installing `/usr/bin/down-init` and `/etc/down/init.conf`.
   - `/sbin/init` **remains** `../bin/busybox` (`BR2_INIT_BUSYBOX=y` untouched).
   - Ensure `/etc/down/services/down-healthd.service` + `S20down-healthd` idempotency guard allow both BusyBox boot and `down-init` boot on the same image without duplicate daemons.
3. **Stage 2 — Isolated QEMU Boot Override & Dual-Boot Recovery Gate (M3.3.4B)**:
   - Run all Tier 2 QEMU tests (`Q1`–`Q9`) using explicit QEMU kernel command-line override (`-append "... init=/usr/bin/down-init"`).
   - **Mandatory exit gate**: Immediately re-boot the **identical** rootfs image **without** `init=/usr/bin/down-init` and verify clean BusyBox PID 1 startup, root console, zero duplicate services, and clean shutdown.
4. **Stage 3 — Dedicated Opt-In `/sbin/init` Switch (Future Post-Gate Decision)**:
   - Only after independent review approves Stage 2 evidence may an explicit Buildroot configuration/post-build toggle symlink `/sbin/init -> ../usr/bin/down-init`, while retaining BusyBox `/bin/busybox` and `/etc/inittab` rollback capability in the repo.

---

## 12. Explicit Rollback Procedures

1. **Stage 2 Override Rollback (Zero image rebuild)**: Remove `init=/usr/bin/down-init` from the QEMU launch script / bootloader kernel command line; the system immediately boots BusyBox `/sbin/init`.
2. **Stage 3 Image Boot Recovery (Without rebuild)**: Pass kernel command-line override `init=/bin/busybox init` via QEMU `-append` or bootloader (`U-Boot` `bootargs` / `GRUB`), returning immediately to BusyBox PID 1 because `/bin/busybox`, `/etc/inittab`, and `/etc/init.d/*` remain intact in the image.
3. **Permanent Buildroot Configuration Rollback**: Ensure `BR2_INIT_BUSYBOX=y` (disabling any Stage 3 `BR2_PACKAGE_DOWN_INIT_AS_PID1` toggle) and run `down-system/scripts/build-down.sh` to restore default `/sbin/init -> ../bin/busybox`.
