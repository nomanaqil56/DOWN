# ADR-0006: Non-Root Service Socket Architecture (`M3.3.3E2`)

- **Date:** 2027-01-02
- **Status:** Proposed (Revised Design — Awaiting Independent Security Review Approval; Not Implementation-Ready Until Approved)
- **Milestone:** M3.3.3E2 — Secure Non-Root Service Socket Architecture
- **Related Specification:** [`docs/architecture/non-root-service-sockets.md`](../architecture/non-root-service-sockets.md)
- **Source Code Baseline:** `558d448b844434bf7e6c52093227a1939f5466a1` (`main`, untouched by M3.3.3E2)

---

## Context

Under DOWN OS (`Milestone 3.3.3D` / `M3.3.3E1`), [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) enforces `/run/down/` as `0o755 root:root`, [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) limits `MANAGED_SOCKET` to flat child paths under `/run/down/<filename>`, and `VerifiedConfined` execution zeroes all five capability sets, sets `PR_SET_NO_NEW_PRIVS=1`, and drops UID/GID prior to `execveat()`. Because non-root processes lack directory write permission in `/run/down/` and `CAP_DAC_OVERRIDE`, they receive `EACCES` on `bind(2)`. This traps `down-logd` in `CooperativeRoot` (`USER=root`) and prevents future non-root `VerifiedConfined` services from hosting managed `/run/down/*.sock` endpoints.

---

## Options Considered

1. **Option A — Per-Service Socket Directories (`/run/down/svc/<SERVICE_ID>/`):** Rejected as primary mechanism. Writable service subdirectories allow compromised processes to replace/unlink/`chmod`/symlink sockets or exhaust `tmpfs` inodes, collapse cross-service isolation when multiple services share `USER=nobody` (`65534`), break flat `/run/down/<name>.sock` compatibility, and reintroduce async bind and directory-cleanup TOCTOU windows.
2. **Option B — Post-`execveat` `SCM_RIGHTS` FD Passing:** Rejected for socket initialization. Adds bespoke bootstrap IPC handshakes and `CMSG_SPACE`/`MSG_CTRUNC` runtime state without offering stronger confinement than pre-bound descriptors passed across `execveat()`. (`SCM_RIGHTS` stays reserved for runtime graphics/media buffers per [`service-communication.md`](../architecture/service-communication.md).)
3. **Option C — Manager-Controlled Socket Creation + Pre-Bound FD Inheritance (`LISTEN_FDS`):** Selected. `down-svcmgr` alone creates, configures, binds, `fchownat`s, and `listen()`s all declared `MANAGED_SOCKET`s inside `0o755 root:root /run/down/`, passes FDs `3..3+K` across `execveat()`, immediately closes parent FD copies post-`fork()`, and exclusively manages reclamation and quarantine.

---

## Decision

Adopt **Option C** subject to the following tightened security and recovery invariants defined in [`non-root-service-sockets.md`](../architecture/non-root-service-sockets.md):

1. **Definitive Pre-Bind `SO_PASSCRED` Rule:** For credential-authenticated `SOCK_DGRAM` sockets (`passcred=true`, default `true`), `down-svcmgr` **must** enable `SO_PASSCRED=1` **before** calling `bind(2)` so zero early datagrams can arrive without kernel `SCM_CREDENTIALS`; services **must** verify `SO_PASSCRED==1` upon adoption and reject missing/truncated/`MSG_CTRUNC`/invalid (`pid <= 0`, `u32::MAX`) credentials fail-closed.
2. **Strict Activation Security Contract:** Services adopt `3..3+K` at the earliest single-threaded point in `main()` before spawning threads or children, apply `FD_CLOEXEC` immediately, validate exact `SO_TYPE`/`SO_ACCEPTCONN`/`LISTEN_FDNAMES` counts with atomic rollback, and forbid chained wrapper `exec()` on `VerifiedConfined` activated binaries (`#!` scripts already rejected). `LISTEN_PID` is explicitly treated as a process-identity correctness check rather than an independent security boundary. Pre-`fork()` allocation preserves zero heap allocations inside `child_exec_trampoline`.
3. **Bounded Modes & Public Sink Policy:** Default mode is fail-closed `0o600` (`0:0`); `0o660` requires a non-root `group=<name|gid>`; `0o666` is permitted solely for intentionally public `SOCK_DGRAM` telemetry sinks (`log.sock`) paired with mandatory `SCM_CREDENTIALS` verification, `576` B datagram bounds, `64`-msg `epoll` drain batches, `signalfd` priority, and `512 KiB` total log storage caps.
4. **Honest Pathname Boundary:** Acknowledge explicitly that `bind(2)` operates on `/run/down/<name>` pathnames (not `dirfd`-anchored), protected solely by verified `0o755 root:root` symlink-free ancestors and single-manager `svcmgr.lock`, whereas `openat(O_NOFOLLOW)`, `fchownat(..., AT_SYMLINK_NOFOLLOW)`, and `unlinkat` are anchored strictly to `run_dirfd`.
5. **Versioned `.meta` & E1 State Preservation:** Introduce `META_SCHEMA_VERSION=2`, `SOCKET_BIND_MODE`, and `SOCKET_OWNER_UID` (`0` for `bind=manager`), fail closed (`MissingSecurityClassification` / `CorruptSecurityMetadata`) on incompatible legacy `v1` records or metadata contradictions, roll back partial socket batch errors without touching foreign sockets, and preserve E1 `(cgroup, cgroup_rel_path, contained)` consistency, `TreeTerminatedVerified && VerifiedConfined` automatic reclaim, and `RpcOp::Reset` fail-closed gates.

---

## Consequences & Assumptions

### Positive
- Enables `VerifiedConfined` (`USER != root`) services (`down-logd`, `down-healthd`, future Tier-2 services) with zero directory write privileges in `/run/down/`.
- Preserves cross-service isolation even when `USER=nobody` is shared, eliminates post-`execveat()` `bind()`/`listen()`/`SO_PASSCRED` races, and keeps flat `/run/down/<name>.sock` paths compatible.

### Trade-Offs, Assumptions & Unresolved Risks
- Services must adopt FDs cleanly via `down_runtime::activation` under `READINESS_MODE=notify` (`bind=manager` refuses `READINESS_MODE=none`), retaining standalone `bind()` fallback only when `LISTEN_*` variables are absent.
- Restarting crashed services tears down and re-creates sockets cleanly (~200–250ms transient `ENOENT`/`ECONNREFUSED` gap), intentionally avoiding persistent manager FD stores that conflict with M3.3.3D/E1 containment reclamation.
- Under shared `USER=nobody`, `0o600` (`uid=0`) blocks non-root client access altogether and `0o660` (`root:<group>`) relies on group segregation; true per-client UID distinction on `SO_PEERCRED` awaits dedicated system UIDs in Buildroot `/etc/passwd` when untrusted services coexist.
- Public `0o666` log sink churn under adversarial flooding remains limited by global `512 KiB` disk rotation (`per-UID` rate limiting deferred cleanly unless required).
- `fchmodat2(AT_SYMLINK_NOFOLLOW)` vs `fchmodat` availability on target `Linux 6.18.7` / `glibc 2.44` for non-zero `umask` widening (`0o644 -> 0o666`) and Rust edition 2024 `env` mutation safety must be confirmed during future E2 implementation.
- **No implementation code, tests, or Buildroot changes exist yet; E2 begins only after independent approval of this revised specification.**
