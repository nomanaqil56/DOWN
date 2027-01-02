# ADR-0006: Non-Root Service Socket Architecture (`M3.3.3E2`)

- **Date:** 2027-01-02
- **Status:** Accepted Architecture — Staged Implementation In Progress (E2.1 Complete, **E2.2 Complete**, E2.3–E2.5 Pending)
- **Milestone:** M3.3.3E2 — Secure Non-Root Service Socket Architecture
- **Related Specification:** [`docs/architecture/non-root-service-sockets.md`](../architecture/non-root-service-sockets.md)
- **Design Baseline:** `558d448b844434bf7e6c52093227a1939f5466a1` (`E2.1` completed at `b2d020cc95ca85ef531e1880aa749e8e3f96e501`; `E2.2` covers `manifest.rs`/`graph.rs`/`state.rs`/`process.rs`/`manager.rs`)

---

## Context

Under DOWN OS (`Milestone 3.3.3D` / `M3.3.3E1`), [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) enforces `/run/down/` as `0o755 root:root`, [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) limits `MANAGED_SOCKET` to flat paths `/run/down/<filename>`, and `VerifiedConfined` zeroed-capability execution drops UID/GID prior to `execveat()`. Consequently non-root processes receive `EACCES` on `bind(2)` inside `/run/down/`, blocking `down-logd` migration from `CooperativeRoot` (`USER=root`) and blocking future non-root `VerifiedConfined` services.

---

## Options Considered

1. **Option A — Per-Service Socket Directories (`/run/down/svc/<SERVICE_ID>/`):** Rejected as primary mechanism. Writable service subdirectories break isolation whenever services share `USER=nobody` (`65534`), enable compromised services to delete/replace/`chmod`/symlink sockets or exhaust `tmpfs` inodes, break canonical flat `/run/down/<name>.sock` paths, and keep async `bind()` + cleanup TOCTOU races.
2. **Option B — Post-`execveat` `SCM_RIGHTS` FD Passing:** Rejected for socket initialization. Adds complex bootstrap IPC channels and ancillary control framing without surpassing pre-bound inherited FDs. (`SCM_RIGHTS` remains reserved for graphics/media buffer handoff.)
3. **Option C — Manager-Controlled Socket Creation + Pre-Bound FD Inheritance (`LISTEN_FDS`):** Approved direction. `down-svcmgr` creates and manages socket endpoints in `0o755 root:root /run/down/`, passes dense FDs `[3, 3 + K)` cleanly across `execveat()`, immediately closes parent copies post-`fork()`, and owns reclamation and quarantine strictly.

---

## Decision

Adopt **Option C** with the following corrected creation, validation, and recovery rules defined in [`non-root-service-sockets.md`](../architecture/non-root-service-sockets.md):

1. **Corrected Pathname Socket Mode Enforcement (Replacing Invalid `fchmod(sock_fd)`):**
   - `fchmod(sock_fd)` does not bypass `umask` or deterministically define pathname inode permissions on `bind(2)`.
   - Inside strictly single-threaded `down-svcmgr` (`Threads: 1`), `down-svcmgr` wraps `bind(2)` in an RAII `ScopedUmask` guard (`0o177` for `0o600`/`0o660`; `0o111` for `0o666` after pre-bind `SO_PASSCRED=1`), restoring `old_umask` immediately on scope exit/drop. For `0o660`, `down-svcmgr` creates `0o600` first, assigns `0:<socket_gid>` via `fchownat(..., AT_SYMLINK_NOFOLLOW)`, and widens to `0o660` strictly via `SYS_fchmodat2(..., AT_SYMLINK_NOFOLLOW)` (`452`). Every node is then independently verified via `openat(O_PATH | O_NOFOLLOW)` + `fstat` (`S_IFSOCK`, `uid == 0`, `gid == expected`, `mode & 0o7777 == requested`) before `listen()`. Failed verification/setup never unlinks foreign entries and cleans only self-created batch `uid=0` `S_IFSOCK` nodes before fail-closed quarantine/error. `down-runtime` remains strictly `umask()`-free.
2. **Pre-Bind `SO_PASSCRED` & Credential Validation:** Manager sets `SO_PASSCRED=1` pre-`bind(2)` for `passcred=true` `SOCK_DGRAM` sockets; services verify `SO_PASSCRED==1` upon adoption and reject missing/`MSG_CTRUNC`/`MSG_TRUNC`/invalid sentinel (`pid <= 0`, `u32::MAX`) credentials fail-closed.
3. **Strict Dense Descriptor Sanitization, Contiguous Relocation & Activation Scan:** Let `N = 3 + K + C` (`C = 4` for `use_execveat`, `C = 3` otherwise) and staging floor `S = max(32, N)`. After `fork()`, parent drops its own `exec_fd`/`sock_fds[0..K)`/child pipe copies while child retains `exec_fd` when `use_execveat == true` (`C = 4`). Inside zero-heap `child_exec_trampoline`, `down-svcmgr` stages all `N` required FDs via `F_DUPFD_CLOEXEC(..., S)` onto `[S, u32::MAX]`, installs dense stdio `[0, 3)` + sockets `[3, 3 + K)` (`FD_CLOEXEC=0`) and contiguous control FDs `[3 + K, N)` (`exec_wr`, `gate_rd`, `ack_wr`, optional `exec_fd` at `3 + K + 3`, all immediately marked `FD_CLOEXEC=1`), overwrites every unintended slot in `[0, N)` atomically via `dup2`, and closes every descriptor across `[N, u32::MAX]` pre-`setuid` via `sanitize_fds_from(N)` (`SYS_CLOSE_RANGE` = `436`, fallback hardened zero-heap `/proc/self/fd` failing closed on malformed entries, non-zero per-FD `close()` without `EINTR` retry, or non-zero final `close(dir_fd)`), exiting `_exit(127)` (`3 + K` error reporting) on any failure. `ack_wr`/`gate_rd` close prior to `execveat()`, kernel `do_close_on_exec()` closes `exec_wr`/`exec_fd` upon successful ELF execution (while failed `execveat()` preserves `exec_wr` at `3 + K` for `errno` reporting), leaving strictly `[0, 3 + K)` open at service entry and `[3 + K, u32::MAX]` empty (`∅`). Services adopt `[3, 3 + K)` single-threaded at `main()` entry before spawning threads/children, enforce `FD_CLOEXEC=1`, forbid chained wrappers, roll back `[3, 3 + K)` atomically on validation error, and perform a defense-in-depth `/proc/self/fd` check across `[3 + K, u32::MAX]` with zero dev-tool exemptions. `LISTEN_PID` stays strictly an identity correctness check.
4. **Honest Pathname Boundary & E1-Safe Versioned Recovery:** Distinguishes pathname-resolved `bind(2)` (protected by `0o755 root:root` symlink-free ancestors + `svcmgr.lock`) from `run_dirfd`-anchored `openat`/`fchownat`/`fchmodat2`/`unlinkat`. Introduces `META_SCHEMA_VERSION=2`, `SOCKET_BIND_MODE`, and `SOCKET_OWNER_UID=0`, keeps legacy `v1` `VerifiedConfined` + socket records in `Quarantined(MissingSecurityClassification)` with an explicit operator recovery runbook (`ctl reset <svc> --ack-unverified-tree`), and preserves all M3.3.3E1 invariants and `TreeTerminatedVerified && VerifiedConfined` reclaim gates.

---

## Consequences & Remaining Risks

- **Positive:** Guarantees `0600`/`0660` sockets are never briefly `0755`/`0777`, `0666` log sockets are intentionally credential-authenticated from birth, shared `USER=nobody` services remain isolated from each other's socket paths, and all legacy/E1 recovery safety holds.
- **Unresolved Trade-offs / E2 Verification Items:**
  - `tests/verify-milestone-3.3.3D.sh:99` currently forbids `umask(` across `system/down-svcmgr/src/*.rs` and `down-runtime/src/*.rs`; E2 must explicitly narrow that static check to allow only single-threaded `down-svcmgr`'s RAII `ScopedUmask` (or switch to a short-lived pre-`bind` helper fork).
  - Runtime ARM64 QEMU check of `SYS_fchmodat2` (`452` verified in `glibc 2.44` ARM64 headers), Rust 2024 `env` mutation safety, shared-`nobody` client UID distinction, and `0o666` global log churn remain E2 work items.
- **Implementation Status (`M3.3.3E2.2`):**
  - **Implemented (`E2.1`):** `down-runtime` socket activation (`LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`, `/proc/self/fd` defense-in-depth scan, atomic rollback), pre-bind `SO_PASSCRED`, sentinel rejection, and `SYS_fchmodat2`/`fchownat` bindings.
  - **Implemented (`E2.2`):** Structured `MANAGED_SOCKET` manifest parsing and cross-field validation (`manifest.rs`), canonical path DAG conflict detection including invalid-manifest claim reservation (`graph.rs`), `META_SCHEMA_VERSION=2` with `SOCKET_BIND_MODE` / `SOCKET_OWNER_UID` / legacy `v1` `MissingSecurityClassification` / manifest-contradiction checks (`state.rs`/`process.rs`/`manager.rs`), and parameterized `reclaim_managed_sockets_with_security`.
  - **Deferred (`E2.3`–`E2.5`):** Manager-created sockets remain **not operational yet**; `E2.3` adds manager-side `bind()`, `ScopedUmask`, `fchownat`, `fchmodat2`, `listen()`, and `child_exec_trampoline` `[3, 3 + K)` relocation + `LISTEN_PID`; `E2.4` migrates `down-logd`/`down-healthd`/Buildroot; `E2.5` runs full QEMU runtime verification.
