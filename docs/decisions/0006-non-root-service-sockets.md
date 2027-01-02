# ADR-0006: Non-Root Service Socket Architecture (`M3.3.3E2`)

- **Date:** 2027-01-02
- **Status:** Proposed (Design Only — Awaiting Independent Review)
- **Milestone:** M3.3.3E2 — Secure Non-Root Service Socket Architecture
- **Related Specification:** [`docs/architecture/non-root-service-sockets.md`](../architecture/non-root-service-sockets.md)
- **Baseline:** `558d448b844434bf7e6c52093227a1939f5466a1` (`main`)

---

## Context

In DOWN OS (`Milestone 3.3.3D` / `M3.3.3E1`), [`RuntimeStore::open_and_lock`](../../system/down-svcmgr/src/state.rs#L872-L891) enforces `/run/down/` as a `0o755`, `uid=0`-owned runtime directory, and [`validate_managed_socket`](../../system/down-svcmgr/src/manifest.rs#L233-L264) restricts `MANAGED_SOCKET` to direct child filenames under `/run/down/`. Meanwhile, `VerifiedConfined` execution drops all Linux capabilities, applies `PR_SET_NO_NEW_PRIVS=1`, and executes services as non-root UIDs via `execveat`.

Because non-root services have neither directory write permission in `/run/down/` nor `CAP_DAC_OVERRIDE`, they fail `bind(2)` with `EACCES`. Currently this forces `down-logd` to run as `USER=root` (`CooperativeRoot`), sacrificing `VerifiedConfined` containment and unattended post-exit socket reclamation, and prevents future services (`down-healthd`, `down-displayd`, `down-netd`, `down-tv-ui`) from hosting `/run/down/*.sock` sockets under non-root identities.

---

## Options Considered

1. **Option A — Per-Service Socket Directories (`/run/down/svc/<SERVICE_ID>/`):**
   - Rejected as primary mechanism: granting a non-root service write access to its directory allows compromised services to delete/replace/rebind/widen permissions on sockets, introduce symlinks/FIFOs, or exhaust `tmpfs` inodes; breaks isolation completely when multiple services share `USER=nobody` (`65534`); breaks canonical `/run/down/<name>.sock` paths; and retains post-`execveat()` bind races and cleanup TOCTOU windows.
2. **Option B — Post-`execveat` `SCM_RIGHTS` FD Passing:**
   - Rejected for initial socket setup: adds bespoke runtime bootstrap IPC handshake complexity, `CMSG_SPACE`/`MSG_CTRUNC` parsing, and startup race management without delivering greater security than inheriting pre-bound descriptors at `execveat`. (`SCM_RIGHTS` remains reserved for runtime graphics/media buffer handoff per [`service-communication.md`](../architecture/service-communication.md).)
3. **Option C — Manager-Controlled Socket Creation + Pre-Bound FD Inheritance (`LISTEN_FDS`):**
   - Selected: `down-svcmgr` creates, binds, sets `0:<socket_gid>` ownership and mode, calls `listen()` where applicable inside `0o755 root:root /run/down/`, passes FDs `3..3+K` cleanly through `child_exec_trampoline` with async-signal-safe `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES` and strict pre-`setuid` FD sanitization, immediately drops its parent copies post-`fork()`, and remains sole owner of socket creation and `TreeTerminatedVerified` reclamation.

---

## Decision

Adopt **Option C (Manager-Controlled Socket Creation & Pre-Bound Descriptor Inheritance)** as the standard DOWN OS mechanism for non-root `MANAGED_SOCKET`s in future Milestone E2.

Key design rules:
- Preserve `/run/down/` as strictly `0o755 root:root` verified via `open_dir_nofollow` / `run_dirfd` without symlinks.
- Keep default manifest socket mode fail-closed (`0o600`, inode owned by `0:<socket_gid>`), allowing controlled client access via `mode=0o660;group=<name>` or explicit `mode=0o666` (e.g. `log.sock`).
- Maintain backward compatibility for existing `USER=root` manifests (`bind=self` default when unspecified) while rejecting `USER != root` with `bind=self` at manifest validation time.
- Extend `StateMetaRecord` with `SOCKET_BIND_MODE` / `SOCKET_OWNER_UID` (`0` when `bind=manager`) so `reclaim_managed_sockets_checked` continues verifying `O_PATH | O_NOFOLLOW` + `fstat` `S_IFSOCK` + `uid == expected_uid` strictly after `TreeTerminatedVerified && VerifiedConfined` (or explicit `Reset`).
- Keep standalone `bind()` fallback in `down_runtime::activation` when `LISTEN_FDS` is not set.

---

## Consequences

### Positive
- Enables `down-logd` and future services to run as `VerifiedConfined` (`USER != root`) without weakening `/run/down/` DAC permissions.
- Preserves cross-service isolation even when unrelated services share `USER=nobody`.
- Eliminates post-`execveat()` bind/listen races and symlink/`set_permissions` directory races.
- Zero external crates; ~200 lines of runtime + manager support; 100% compatible with existing canonical `/run/down/<name>.sock` client paths.

### Negative / Trade-offs
- Requires service daemons (`down-logd`, `down-healthd`, future services) to call `down_runtime::activation` rather than assuming `bind(path)` always succeeds under supervision.
- Restarting a crashed service recreates its socket across teardown/relaunch (~200–250ms window) rather than persisting a manager-held FD across restarts (an intentional fail-closed simplification aligned with M3.3.3D/E1).
- DAC client isolation *between* two services sharing `USER=nobody` still relies on dedicated `group=<svc_client_group>` + `mode=0o660` unless distinct `/etc/passwd` system UIDs are provisioned later.

---

## Rollback / Compatibility

- Documentation-only in M3.3.3E2; zero code changes made yet.
- Once implemented in E2, `bind=self` remains valid for `USER=root` cooperative services and standalone CLI tests cleanly invoke fallback `bind()` when `LISTEN_FDS` is unset.
