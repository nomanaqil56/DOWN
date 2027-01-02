# DOWN Service Manifest Specification

- **Milestone**: 3.3.2A (Specification) / 3.3.2B (Phase 1 Implemented) / 3.3.3E2.2 (Extended `MANAGED_SOCKET` Grammar Implemented in [`system/down-svcmgr/src/manifest.rs`](../../system/down-svcmgr/src/manifest.rs))
- **Status**: Core manifest parser implemented (`down-logd.service` + `/etc/down/logd.conf` QEMU verified); E2.2 adds structured `;type=`, `;bind=`, `;mode=`, `;group=`, `;backlog=`, and `;passcred=` socket parsing/validation (manager-side socket creation and FD inheritance remain deferred to **E2.3**).
- **Directory**: `/etc/down/services/<service_id>.service`

---

## 1. Format & Parsing Foundation

Every managed unit is declared in a single flat `KEY=VALUE` file parsed directly through `down_runtime::config::KeyValueConfig::parse_file_with_options()`, reusing DOWN OS's bounded, zero-dependency parser rather than introducing YAML, TOML, or JSON crates:

- **Maximum manifest size**: **`8,192` bytes (`8 KiB`)** via `ConfigOptions { allow_duplicates: false, max_bytes: 8192 }` (tighter than the generic `65,536`-byte runtime default).
- **Maximum key length**: **`32` bytes** (`[A-Za-z0-9_]` ASCII characters; canonical `UPPER_SNAKE_CASE` keys).
- **Maximum value length**: **`512` bytes** for standard keys (`2,048` bytes for comma-separated `MANAGED_SOCKET` lists, with each path bounded at `107` bytes; single-line normalized ASCII values, NUL/control bytes disallowed).
- **Comments & whitespace**: Blank lines and lines starting with `#` are skipped; leading/trailing whitespace around keys and unquoted values is trimmed cleanly; `'...'` and `"..."` quotes support escape rules in `KeyValueConfig`.
- **Duplicate keys**: **Rejected** (`DownError::Config` at the offending line) because `allow_duplicates` is `false`.
- **Unknown keys**: **Rejected** (`DownError::Config`); `down-svcmgr` fails closed rather than silently ignoring misspelled security or timeout settings.
- **Invalid values**: Any field failing validation (empty required keys, bad integer bounds, invalid paths, unknown policy strings) rejects the entire manifest with an explicit error logged to `down-logd` (`ERROR`) while keeping unrelated valid manifests intact (any valid unit with a hard `DEPENDS_ON` chain reaching the broken unit becomes `BlockedByInvalidDependency`, whereas `WANTS` settles with a `WARNING`).
- **File ownership & symlink security**: Manifest directory `/etc/down/services/` (`0755`, `root:root`) and files (`<= 0644`, regular file owned by `uid=0`, `gid=0`, opened with `O_NOFOLLOW` so symlinks are refused atomically).

---

## 2. Field Evaluation: Phase 1 Required/Supported vs. Deferred

To keep the initial Milestone 3.3.2B implementation small, fast, and auditable, fields are divided explicitly into **Phase 1 Supported** and **Deferred**:

| Field | Phase | Requirement / Default | Strict Validation Rules |
| :--- | :--- | :--- | :--- |
| **`SERVICE_ID`** | Phase 1 | Required | `1..=32` bytes ASCII `[A-Za-z0-9._-]`. Must match the manifest filename stem (`<SERVICE_ID>.service`) and match `down-logd`'s `MAX_SERVICE_LEN = 32`. |
| **`EXEC`** | Phase 1 | Required | Absolute path (`1..=256` bytes), no whitespace or `..` path components. Verified via `stat` before launch: must exist, be a regular file, executable, and not group/world-writable (`mode & 0o022 == 0`). |
| **`ARGUMENTS`** | Phase 1 | Optional (default: empty) | Whitespace-delimited static tokens (`<= 16` args, `<= 512` B total; double/single quoted tokens optional or strict token splitting). Passed directly to `execve` — **never** interpreted through `/bin/sh`. |
| **`READINESS_MODE`** | Phase 1 | Optional (default: `notify`) | Exact enum: `notify` (`NOTIFY_SOCKET` `READY=1` required) or `none` (ready immediately after verified `execve` success). |
| **`DEPENDS_ON`** | Phase 1 | Optional (default: empty) | Comma-separated `SERVICE_ID` list (`<= 16` entries). Hard dependency & strict startup ordering: every listed unit must exist and be `Ready` before starting, and permanent failure (`Quarantined`/`Stopped`) tears down dependents. |
| **`WANTS`** *(complement to `DEPENDS_ON`)* | Phase 1 | Optional (default: empty) | Comma-separated optional ordering dependencies (`<= 16` entries). If listed target exists, start waits only until target settles (`Ready`, `Failed`, `Stopped`, `Quarantined`); target failure does not tear down this unit. |
| **`REQUIRED`** | Phase 1 | Optional (default: `false`) | Boolean (`true` \| `false`). Marks the service system-critical: if a `REQUIRED=true` unit enters `Quarantined`, `down-svcmgr` emits an `EMERGENCY` alert to `down-logd` and flags degraded boot health (`STATUS` / future `down-init` rescue trigger). |
| **`START_TIMEOUT`** | Phase 1 | Optional (default: `5000`) | Unsigned integer milliseconds in `[100, 60000]`. Timeout from child launch (`Running`) until `READY=1` when `READINESS_MODE=notify`. |
| **`STOP_TIMEOUT`** | Phase 1 | Optional (default: `2000`) | Unsigned integer milliseconds in `[100, 30000]`. Grace interval after `SIGTERM` before `SIGKILL` escalation to `-pgid`. |
| **`RESTART_POLICY`** | Phase 1 | Optional (default: `on-failure`) | Exact enum: `never`, `on-failure`, or `always`. Note: in Phase 1 (pre-cgroup), backoff retries apply **only** when execution never started (`Outcome B` `exec_pipe` `errno`); post-`execve()` exits move fail-closed to `Quarantined` until Milestone 3.3.3D cgroup v2 passes all tree-containment gates in [`cgroup-v2-containment.md`](cgroup-v2-containment.md). |
| **`RESTART_LIMIT`** | Phase 1 | Optional (default: `5`) | Unsigned integer failures permitted per window in `[0, 20]`; `0` disables retries cleanly (`Quarantined` on first failure under restartable policy). |
| **`RESTART_WINDOW`** | Phase 1 | Optional (default: `30`) | Unsigned integer seconds in `[1, 3600]`. Must exceed `RESTART_DELAY` scaling cleanly. |
| **`RESTART_DELAY`** | Phase 1 | Optional (default: `250`) | Unsigned integer initial exponential-backoff milliseconds in `[50, 10000]`. Doubled per attempt up to `5000 ms` cap (`max(RESTART_DELAY, 5000)`). |
| **`USER`** | Phase 1 | Optional (default: `root`) | Username resolved from `/etc/passwd` (ASCII `[A-Za-z0-9._-]`) or numeric UID **in the parent process at manifest load** (never post-`fork` inside the child); explicit rejection if user does not exist (never defaults silently on typo). |
| **`GROUP`** | Phase 1 | Optional (default: user's primary GID) | Group name resolved from `/etc/group` or numeric GID in parent at manifest load; explicit rejection if missing or if `/etc/group` has malformed lines or exceeds `64` supplementary groups. Parent also pre-resolves all `/etc/group` memberships for `USER` unioned with selected primary GID (`setgroups` applied before `setgid`/`setuid`, preventing root group retention). |
| **`MANAGED_SOCKET`** | Phase 1 / **E2.2** | Optional (default: empty) | Comma-separated specs (`<= 16` items, `<= 2,048` B total, zero whitespace/control chars) of `<path>[;key=value;...]` where `<path>` is `/run/down/<filename>` (`<= 107` B, no `..`, non-reserved). **E2.2 adds structured parameters:** `type={dgram,seqpacket,stream}`, `bind={manager,self}`, `mode={0600,0660,0666}`, `group=<name\|gid>`, `backlog=<1..=128>`, `passcred={true,false}`. Rules: `bind=manager` requires explicit `type` and `READINESS_MODE=notify`, cannot mix with `bind=self`, defaults `mode=0600`/`backlog=16`/`passcred=true` (on `dgram`), `mode=0660` requires non-root `group` (`gid != 0`), `mode=0666` requires `type=dgram` with `passcred=true`, `backlog` is invalid for `dgram`, and `passcred` is invalid for listening types. Production policy forbids non-root `bind=self` (`E2.3` implements actual manager-side socket creation and `LISTEN_FDS` delivery). Post-`execve()` reclamation still enforces `TreeTerminatedVerified && VerifiedConfined` and socket owner verification. |
| **`ENVIRONMENT`** | Phase 1 (restricted) or Deferred | Optional (default: empty) | **Evaluated**: Initial Phase 1 daemons (`down-logd`) configure cleanly via `ARGUMENTS=--config ...` plus fixed supervisor vars (`PATH`, `DOWN_SERVICE`, `NOTIFY_SOCKET`, `DOWN_LOG_SOCKET`), so arbitrary `ENVIRONMENT` remains **deferred** unless explicitly required. When added, entries must block dynamic-linker hijacking keys (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `IFS`) and reserved manager keys (`NOTIFY_SOCKET`, `DOWN_SERVICE`). |
| **`WORKING_DIRECTORY`** | **Deferred** | `/` default in Phase 1 | Phase 1 daemons always `chdir("/")` (or default root) and use absolute config/socket/log paths, eliminating symlink/permission validation surface in `/etc/down` early boot. Deferred cleanly until application launchers (`down-appd`) need app bundles. |

---

## 3. Realistic Example Manifests

All three manifests below strictly conform to the grammar, limits, and `down-logd`/`down-runtime` behavior already implemented in the repository.

### 3.1 Real Core Service: `/etc/down/services/down-logd.service`

```ini
# DOWN OS centralized logging daemon (implemented in Milestone 3.3.1B)
SERVICE_ID=down-logd
EXEC=/usr/bin/down-logd
ARGUMENTS=--config /etc/down/logd.conf
USER=root
GROUP=root
READINESS_MODE=notify
START_TIMEOUT=3000
STOP_TIMEOUT=2000
RESTART_POLICY=always
RESTART_LIMIT=5
RESTART_WINDOW=30
RESTART_DELAY=200
REQUIRED=true
MANAGED_SOCKET=/run/down/log.sock
```

*Notes*: `down-logd` has no `DEPENDS_ON` (Tier 0 root). Its `main.rs` already reads `NOTIFY_SOCKET`, sends `READY=1` only after `/run/down/log.sock` and `/var/log/down.log` are bound/opened, and flushes/syncs `/var/log/down.log` before emitting `STOPPING=1` on `SIGTERM`.

### 3.2 Hypothetical Platform Service: `/etc/down/services/down-netd.service`

```ini
# Hypothetical network link & interface daemon (Tier 1 background service)
SERVICE_ID=down-netd
EXEC=/usr/bin/down-netd
ARGUMENTS=--interface eth0
USER=nobody
GROUP=netdev
DEPENDS_ON=down-logd
READINESS_MODE=notify
START_TIMEOUT=5000
STOP_TIMEOUT=2000
RESTART_POLICY=on-failure
RESTART_LIMIT=5
RESTART_WINDOW=60
RESTART_DELAY=500
REQUIRED=false
MANAGED_SOCKET=/run/down/netd.sock
```

*Notes*: Executes unprivileged (`USER=nobody`, `GROUP=netdev` — matching existing target `/etc/passwd` & `/etc/group` entries!), blocks start until `down-logd` is **`Ready`**, signals `READY=1` as soon as its netlink monitor socket and control socket are open (not delaying boot for an upstream DHCP lease), and has `REQUIRED=false` so network absence never stalls critical TV services.

### 3.3 Hypothetical UI Service: `/etc/down/services/down-tv-ui.service`

```ini
# Hypothetical primary TV interface compositor client (Tier 2 foreground UI)
SERVICE_ID=down-tv-ui
EXEC=/usr/bin/down-tv-ui
USER=nobody
GROUP=video
DEPENDS_ON=down-logd,down-displayd,down-inputd
WANTS=down-netd
READINESS_MODE=notify
START_TIMEOUT=8000
STOP_TIMEOUT=3000
RESTART_POLICY=on-failure
RESTART_LIMIT=3
RESTART_WINDOW=30
RESTART_DELAY=250
REQUIRED=true
MANAGED_SOCKET=/run/down/tv-ui.sock
```

*Notes*: Runs with unprivileged `GROUP=video` (`gid=28` in `/etc/group`), enforces hard `DEPENDS_ON` readiness on logging, display, and input services, and uses `WANTS=down-netd` so a missing or slow Ethernet link never blocks UI rendering.
