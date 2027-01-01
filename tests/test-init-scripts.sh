#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INIT_DIR="${PROJECT_ROOT}/buildroot/down-external/board/qemu-aarch64/rootfs-overlay/etc/init.d"
S15="${INIT_DIR}/S15down-svcmgr"
S20="${INIT_DIR}/S20down-healthd"

PASS_COUNT=0
FAIL_COUNT=0

WORK="$(mktemp -d /tmp/down-init-test.XXXXXX)"
cleanup() {
    if [ -d "${WORK}/pids_to_kill" ]; then
        for pf in "${WORK}/pids_to_kill/"*; do
            [ -f "$pf" ] || continue
            p="$(cat "$pf" 2>/dev/null || true)"
            [ -n "$p" ] && kill -KILL "$p" 2>/dev/null || true
        done
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT

mkdir -p "${WORK}/bin" "${WORK}/run" "${WORK}/etc/services" "${WORK}/pids_to_kill" "${WORK}/state"
REAL_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH="${WORK}/bin:${REAL_PATH}"

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    echo "PASS [$PASS_COUNT]: $1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    echo "FAIL: $1" >&2
    exit 1
}

make_unix_socket() {
    local sock_path="$1"
    python3 -c '
import os, socket, sys
p = sys.argv[1]
os.makedirs(os.path.dirname(p), exist_ok=True)
if os.path.exists(p):
    os.unlink(p)
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.bind(p)
s.close()
' "$sock_path"
}

# Controllable mock daemon executable (behaves as real background process honoring SIGTERM/SIGKILL unless DAEMON_IGNORE_TERM=1)
cat >"${WORK}/bin/fake-daemon" <<'EOF'
#!/bin/sh
if [ -n "${DAEMON_SOCK_ON_START:-}" ]; then
    python3 -c '
import os, socket, sys
p = sys.argv[1]
os.makedirs(os.path.dirname(p), exist_ok=True)
if os.path.exists(p):
    os.unlink(p)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(p)
s.close()
' "$DAEMON_SOCK_ON_START" 2>/dev/null || true
fi
if [ "${DAEMON_IGNORE_TERM:-0}" = "1" ]; then
    trap '' TERM
else
    trap 'exit 0' TERM INT
fi
while :; do
    sleep 1
done
EOF
chmod +x "${WORK}/bin/fake-daemon"

# BusyBox-semantics-accurate `start-stop-daemon` test harness with deterministic fault injection via env vars.
cat >"${WORK}/bin/start-stop-daemon" <<'EOF'
#!/bin/sh
MODE=""
PIDFILE=""
EXEC=""
SIGNAL="TERM"
TEST_ONLY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --start) MODE="start" ;;
        --stop) MODE="stop" ;;
        --background|--make-pidfile|--quiet) ;;
        --test) TEST_ONLY=1 ;;
        --pidfile) shift; PIDFILE="$1" ;;
        --exec) shift; EXEC="$1" ;;
        --signal) shift; SIGNAL="$1" ;;
        --) shift; break ;;
    esac
    shift
done

is_live_match() {
    [ -x "$EXEC" ] || return 1
    [ -f "$PIDFILE" ] || return 1
    pid=$(cat "$PIDFILE" 2>/dev/null || true)
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    [ "${MOCK_EXEC_MISMATCH:-0}" = "1" ] && return 1
    if [ -r "/proc/$pid/cmdline" ]; then
        tr '\0' ' ' < "/proc/$pid/cmdline" | grep -qF "$(basename "$EXEC")" || return 1
    fi
    return 0
}

if [ "$MODE" = "stop" ] && [ "$TEST_ONLY" = "1" ]; then
    is_live_match
    exit $?
fi

if [ "$MODE" = "start" ]; then
    if is_live_match; then
        exit 1
    fi
    if [ -n "${MOCK_START_COUNT_FILE:-}" ]; then
        prev=$(cat "$MOCK_START_COUNT_FILE" 2>/dev/null || echo 0)
        echo $((prev + 1)) > "$MOCK_START_COUNT_FILE"
    fi
    "$EXEC" "$@" </dev/null >/dev/null 2>&1 &
    new_pid=$!
    echo "$new_pid" > "$PIDFILE"
    if [ -n "${MOCK_KILL_TRACK_DIR:-}" ]; then
        echo "$new_pid" > "${MOCK_KILL_TRACK_DIR}/${new_pid}"
    fi
    exit 0
fi

if [ "$MODE" = "stop" ]; then
    if ! is_live_match; then
        exit 1
    fi
    pid=$(cat "$PIDFILE")
    if [ "$SIGNAL" = "TERM" ] && [ -n "${MOCK_STOP_FAIL_RC:-}" ]; then
        exit "$MOCK_STOP_FAIL_RC"
    fi
    if [ "$SIGNAL" = "KILL" ] && [ "${MOCK_SURVIVE_SIGKILL:-0}" = "1" ]; then
        # Simulate unkillable/D-state process surviving SIGKILL
        exit 1
    fi
    kill "-${SIGNAL}" "$pid" 2>/dev/null || exit 1
    exit 0
fi

exit 2
EOF
chmod +x "${WORK}/bin/start-stop-daemon"

# Mock `down-svcmgr` ctl binary driven cleanly by `$MOCK_CTL_STATE_FILE` and `$MOCK_CTL_LOG`
cat >"${WORK}/bin/mock-svcmgr-ctl" <<'EOF'
#!/bin/sh
# Usage: down-svcmgr ctl --socket PATH <subcommand> [SERVICE]
[ "$1" = "ctl" ] || exit 2
shift
SOCK=""
if [ "$1" = "--socket" ]; then
    shift
    SOCK="$1"
    shift
fi
CMD="$1"
SVC="${2:-}"
[ -n "${MOCK_CTL_LOG:-}" ] && echo "$CMD $SVC" >> "$MOCK_CTL_LOG"

state_val() {
    cat "$MOCK_CTL_STATE_FILE" 2>/dev/null || echo "Stopped"
}

case "$CMD" in
    status)
        if [ "$SVC" = "down-logd" ]; then
            printf 'OK=1\nSERVICE=down-logd\nSTATE=Ready\nPID=100\n'
            exit 0
        fi
        st=$(state_val)
        if [ "$st" = "unknown_service" ]; then
            printf 'OK=0\nERROR=unknown_service\n'
            exit 1
        fi
        printf 'OK=1\nSERVICE=%s\nSTATE=%s\nPID=%s\n' "$SVC" "$st" "$( [ "$st" = "Ready" ] && echo 200 || echo 0 )"
        exit 0
        ;;
    start)
        if [ -n "${MOCK_CTL_START_RC:-}" ] && [ "${MOCK_CTL_START_RC}" -ne 0 ]; then
            exit "${MOCK_CTL_START_RC}"
        fi
        st=$(state_val)
        if [ "$st" = "Quarantined" ]; then
            printf 'OK=0\nERROR=quarantined_reset_required\n'
            exit 1
        fi
        echo "Ready" > "$MOCK_CTL_STATE_FILE"
        printf 'OK=1\nSERVICE=%s\nSTATE=Queued\n' "$SVC"
        exit 0
        ;;
    stop)
        if [ -n "${MOCK_CTL_STOP_RC:-}" ] && [ "${MOCK_CTL_STOP_RC}" -ne 0 ]; then
            exit "${MOCK_CTL_STOP_RC}"
        fi
        if [ "${MOCK_CTL_STOP_QUARANTINES:-0}" = "1" ]; then
            echo "Quarantined" > "$MOCK_CTL_STATE_FILE"
            printf 'OK=1\nSERVICE=%s\nSTATE=Stopping\n' "$SVC"
            exit 0
        fi
        echo "Stopped" > "$MOCK_CTL_STATE_FILE"
        printf 'OK=1\nSERVICE=%s\nSTATE=Stopped\n' "$SVC"
        exit 0
        ;;
    reset)
        echo "UNEXPECTED RESET" >> "${MOCK_CTL_LOG:-/dev/null}"
        exit 1
        ;;
esac
exit 1
EOF
chmod +x "${WORK}/bin/mock-svcmgr-ctl"

reset_env_vars() {
    export DOWN_INIT_POLL_SLEEP="0.02"
    export DOWN_INIT_START_WAIT_ITERS="5"
    export DOWN_INIT_STOP_WAIT_ITERS="5"
    export DOWN_INIT_KILL_WAIT_ITERS="5"
    export DOWN_HEALTHD_DEP_WAIT_ITERS="1"
    export DOWN_SVCMGR_BIN="${WORK}/bin/fake-daemon"
    export DOWN_HEALTHD_BIN="${WORK}/bin/fake-daemon"
    export DOWN_SVCMGR_PIDFILE="${WORK}/run/svcmgr.pid"
    export DOWN_HEALTHD_PIDFILE="${WORK}/run/healthd.pid"
    export DOWN_SVCMGR_SOCK="${WORK}/run/svcmgr.sock"
    export DOWN_LOG_SOCK="${WORK}/run/log.sock"
    export DOWN_HEALTHD_SOCK="${WORK}/run/healthd.sock"
    export DOWN_SERVICES_DIR="${WORK}/etc/services"
    export DOWN_SVCMGR_CTL="${WORK}/bin/mock-svcmgr-ctl"
    export DOWN_HEALTHD_CONF="${WORK}/etc/healthd.conf"
    export DOWN_HEALTHD_MODE="auto"
    export MOCK_KILL_TRACK_DIR="${WORK}/pids_to_kill"
    export MOCK_START_COUNT_FILE="${WORK}/state/start_count"
    unset MOCK_STOP_FAIL_RC MOCK_SURVIVE_SIGKILL MOCK_EXEC_MISMATCH DAEMON_IGNORE_TERM DAEMON_SOCK_ON_START || true
    unset MOCK_CTL_STATE_FILE MOCK_CTL_LOG MOCK_CTL_START_RC MOCK_CTL_STOP_RC MOCK_CTL_STOP_QUARANTINES || true
    rm -f "${DOWN_SVCMGR_PIDFILE}" "${DOWN_HEALTHD_PIDFILE}" "${DOWN_SVCMGR_SOCK}" "${DOWN_LOG_SOCK}" "${DOWN_HEALTHD_SOCK}" "${DOWN_SERVICES_DIR}/down-healthd.service"
    echo 0 > "${MOCK_START_COUNT_FILE}"
}

echo "=== 1. Normal restart (S15down-svcmgr & S20down-healthd standalone) ==="
reset_env_vars
make_unix_socket "$DOWN_SVCMGR_SOCK"
sh "$S15" start >/dev/null
p1=$(cat "$DOWN_SVCMGR_PIDFILE")
kill -0 "$p1" 2>/dev/null || fail "S15 start did not run"
sh "$S15" restart >/dev/null
p2=$(cat "$DOWN_SVCMGR_PIDFILE")
[ "$p1" != "$p2" ] || fail "S15 restart reused dead PID"
! kill -0 "$p1" 2>/dev/null || fail "S15 restart left old PID alive"
kill -0 "$p2" 2>/dev/null || fail "S15 restart did not spawn new PID"
sh "$S15" stop >/dev/null
[ ! -f "$DOWN_SVCMGR_PIDFILE" ] || fail "S15 stop left pidfile behind"
rm -f "$DOWN_SVCMGR_SOCK"

export DAEMON_SOCK_ON_START="$DOWN_HEALTHD_SOCK"
sh "$S20" start >/dev/null
hp1=$(cat "$DOWN_HEALTHD_PIDFILE")
sh "$S20" restart >/dev/null
hp2=$(cat "$DOWN_HEALTHD_PIDFILE")
[ "$hp1" != "$hp2" ] || fail "S20 restart did not replace PID"
sh "$S20" stop >/dev/null
[ ! -f "$DOWN_HEALTHD_PIDFILE" ] || fail "S20 stop left healthd pidfile"
[ ! -e "$DOWN_HEALTHD_SOCK" ] || fail "S20 standalone clean stop left socket"
pass "Normal restart works cleanly for both S15down-svcmgr and S20down-healthd"

echo "=== 2. Stop failure prevents start & preserves exact exit code + PIDFILE + HEALTHD_SOCK ==="
reset_env_vars
make_unix_socket "$DOWN_SVCMGR_SOCK"
sh "$S15" start >/dev/null
orig_s15=$(cat "$DOWN_SVCMGR_PIDFILE")
echo 1 > "$MOCK_START_COUNT_FILE"
set +e
MOCK_STOP_FAIL_RC=42 sh "$S15" restart >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 42 ] || fail "S15 restart expected stop exit 42, got $rc"
[ "$(cat "$MOCK_START_COUNT_FILE")" = "1" ] || fail "S15 restart launched duplicate on stop failure"
[ "$(cat "$DOWN_SVCMGR_PIDFILE")" = "$orig_s15" ] || fail "S15 wiped PIDFILE on stop failure"
kill -0 "$orig_s15" 2>/dev/null || fail "S15 original daemon died unexpectedly"
kill -KILL "$orig_s15" 2>/dev/null || true
rm -f "$DOWN_SVCMGR_SOCK"

make_unix_socket "$DOWN_HEALTHD_SOCK"
export DAEMON_SOCK_ON_START="$DOWN_HEALTHD_SOCK"
sh "$S20" start >/dev/null
orig_s20=$(cat "$DOWN_HEALTHD_PIDFILE")
echo 1 > "$MOCK_START_COUNT_FILE"
set +e
MOCK_STOP_FAIL_RC=37 sh "$S20" restart >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 37 ] || fail "S20 restart expected stop exit 37, got $rc"
[ "$(cat "$MOCK_START_COUNT_FILE")" = "1" ] || fail "S20 restart launched duplicate on stop failure"
[ "$(cat "$DOWN_HEALTHD_PIDFILE")" = "$orig_s20" ] || fail "S20 wiped PIDFILE on stop failure"
[ -S "$DOWN_HEALTHD_SOCK" ] || fail "S20 removed HEALTHD_SOCK when stop failed"
kill -KILL "$orig_s20" 2>/dev/null || true
pass "Stop failure aborts restart, preserves failure status, PIDFILE, and HEALTHD_SOCK"

echo "=== 3. Process surviving SIGTERM escalates to SIGKILL cleanly ==="
reset_env_vars
make_unix_socket "$DOWN_SVCMGR_SOCK"
DAEMON_IGNORE_TERM=1 sh "$S15" start >/dev/null
p_ign=$(cat "$DOWN_SVCMGR_PIDFILE")
sh "$S15" restart >/dev/null
p_new=$(cat "$DOWN_SVCMGR_PIDFILE")
[ "$p_ign" != "$p_new" ] || fail "S15 SIGTERM-ignoring process not replaced"
! kill -0 "$p_ign" 2>/dev/null || fail "S15 SIGTERM-ignoring process still alive after SIGKILL"
sh "$S15" stop >/dev/null
pass "Process surviving SIGTERM is terminated via SIGKILL escalation during restart"

echo "=== 4. Process surviving SIGKILL fails closed, preserves PIDFILE & HEALTHD_SOCK, prevents duplicate ==="
reset_env_vars
make_unix_socket "$DOWN_SVCMGR_SOCK"
DAEMON_IGNORE_TERM=1 sh "$S15" start >/dev/null
stuck_s15=$(cat "$DOWN_SVCMGR_PIDFILE")
echo 1 > "$MOCK_START_COUNT_FILE"
set +e
MOCK_SURVIVE_SIGKILL=1 sh "$S15" restart >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "S15 restart unexpectedly succeeded when SIGKILL failed"
[ "$(cat "$MOCK_START_COUNT_FILE")" = "1" ] || fail "S15 launched duplicate when process survived SIGKILL"
[ "$(cat "$DOWN_SVCMGR_PIDFILE")" = "$stuck_s15" ] || fail "S15 deleted PIDFILE despite process surviving SIGKILL"
kill -KILL "$stuck_s15" 2>/dev/null || true
rm -f "$DOWN_SVCMGR_SOCK"

DAEMON_IGNORE_TERM=1 DAEMON_SOCK_ON_START="$DOWN_HEALTHD_SOCK" sh "$S20" start >/dev/null
stuck_s20=$(cat "$DOWN_HEALTHD_PIDFILE")
echo 1 > "$MOCK_START_COUNT_FILE"
set +e
MOCK_SURVIVE_SIGKILL=1 sh "$S20" restart >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "S20 restart unexpectedly succeeded when SIGKILL failed"
[ "$(cat "$MOCK_START_COUNT_FILE")" = "1" ] || fail "S20 launched duplicate when process survived SIGKILL"
[ "$(cat "$DOWN_HEALTHD_PIDFILE")" = "$stuck_s20" ] || fail "S20 deleted PIDFILE despite process surviving SIGKILL"
[ -S "$DOWN_HEALTHD_SOCK" ] || fail "S20 deleted HEALTHD_SOCK despite process surviving SIGKILL"
kill -KILL "$stuck_s20" 2>/dev/null || true
pass "Process surviving SIGKILL preserves PIDFILE, HEALTHD_SOCK, and blocks duplicate launch"

echo "=== 5. Stale PID file cleanup across stop and restart ==="
reset_env_vars
make_unix_socket "$DOWN_SVCMGR_SOCK"
echo "999999" > "$DOWN_SVCMGR_PIDFILE"
sh "$S15" stop >/dev/null || fail "S15 stop failed on stale dead PIDFILE"
[ ! -f "$DOWN_SVCMGR_PIDFILE" ] || fail "S15 stop left stale dead PIDFILE"
rm -f "$DOWN_SVCMGR_SOCK"

# Also simulate recycled PID owned by an unrelated command
sleep 30 >/dev/null 2>&1 &
rec_pid=$!
echo "$rec_pid" > "${WORK}/pids_to_kill/${rec_pid}"
echo "$rec_pid" > "$DOWN_HEALTHD_PIDFILE"
DAEMON_SOCK_ON_START="$DOWN_HEALTHD_SOCK" sh "$S20" restart >/dev/null || fail "S20 restart failed on recycled stale PIDFILE"
new_hp=$(cat "$DOWN_HEALTHD_PIDFILE")
[ "$new_hp" != "$rec_pid" ] || fail "S20 did not replace stale PIDFILE"
kill -0 "$rec_pid" 2>/dev/null || fail "S20 signaled unrelated recycled PID!"
kill -KILL "$rec_pid" 2>/dev/null || true
sh "$S20" stop >/dev/null
pass "Stale dead and unrelated-recycled PID files handled safely without harming unrelated processes"

echo "=== 6. Missing daemon binary fails safely without starting or deleting PIDFILE ==="
reset_env_vars
echo "424242" > "$DOWN_SVCMGR_PIDFILE"
echo 0 > "$MOCK_START_COUNT_FILE"
set +e
DOWN_SVCMGR_BIN="${WORK}/nonexistent-svcmgr" sh "$S15" restart >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "S15 restart succeeded with missing daemon binary"
[ "$(cat "$MOCK_START_COUNT_FILE")" = "0" ] || fail "S15 attempted start with missing binary"
[ -f "$DOWN_SVCMGR_PIDFILE" ] || fail "S15 removed PIDFILE when binary missing and liveness unverifiable"

echo "434343" > "$DOWN_HEALTHD_PIDFILE"
make_unix_socket "$DOWN_HEALTHD_SOCK"
set +e
DOWN_HEALTHD_BIN="${WORK}/nonexistent-healthd" sh "$S20" stop >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ] || fail "S20 stop succeeded with missing binary"
[ -f "$DOWN_HEALTHD_PIDFILE" ] || fail "S20 removed PIDFILE when binary missing"
[ -S "$DOWN_HEALTHD_SOCK" ] || fail "S20 removed HEALTHD_SOCK when binary missing"
pass "Missing daemon fails safely without launching or wiping unverified PID/socket files"

echo "=== 7. Manager unavailable: standalone proceeds vs. delegated refuses bypass ==="
reset_env_vars
# 7a) Standalone (`down-healthd.service` absent) works even when manager socket absent
DAEMON_SOCK_ON_START="$DOWN_HEALTHD_SOCK" sh "$S20" start >/dev/null || fail "Standalone S20 failed when manager unavailable"
sh "$S20" restart >/dev/null || fail "Standalone S20 restart failed when manager unavailable"
sh "$S20" stop >/dev/null || fail "Standalone S20 stop failed when manager unavailable"

# 7b) Delegated configured (`down-healthd.service` present) + manager unavailable -> MUST fail closed
touch "${DOWN_SERVICES_DIR}/down-healthd.service"
make_unix_socket "$DOWN_HEALTHD_SOCK"
echo 0 > "$MOCK_START_COUNT_FILE"
for action in start stop restart; do
    set +e
    sh "$S20" "$action" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || fail "Delegated S20 $action succeeded despite unavailable manager"
done
[ "$(cat "$MOCK_START_COUNT_FILE")" = "0" ] || fail "Delegated S20 fell back to standalone when manager unavailable"
[ -S "$DOWN_HEALTHD_SOCK" ] || fail "Delegated S20 unlinked HEALTHD_SOCK when manager unavailable"
pass "Manager unavailable permits un-delegated standalone healthd and blocks delegated bypass"

echo "=== 8. Delegated healthd mode respects down-svcmgr lifecycle, quarantine, and socket ownership ==="
reset_env_vars
make_unix_socket "$DOWN_SVCMGR_SOCK"
make_unix_socket "$DOWN_HEALTHD_SOCK"
export MOCK_CTL_STATE_FILE="${WORK}/state/ctl_state"
export MOCK_CTL_LOG="${WORK}/state/ctl_log"
echo "Stopped" > "$MOCK_CTL_STATE_FILE"
: > "$MOCK_CTL_LOG"

sh "$S20" start >/dev/null
[ "$(cat "$MOCK_CTL_STATE_FILE")" = "Ready" ] || fail "Delegated start did not transition healthd to Ready"
[ "$(cat "$MOCK_START_COUNT_FILE")" = "0" ] || fail "Delegated mode invoked standalone start-stop-daemon"
[ ! -f "$DOWN_HEALTHD_PIDFILE" ] || fail "Delegated mode created stray PIDFILE"

# Stop preserves HEALTHD_SOCK (owned exclusively by down-svcmgr)
sh "$S20" stop >/dev/null
[ "$(cat "$MOCK_CTL_STATE_FILE")" = "Stopped" ] || fail "Delegated stop did not transition to Stopped"
[ -S "$DOWN_HEALTHD_SOCK" ] || fail "Delegated stop unlinked manager-owned HEALTHD_SOCK"

# Restart works in delegated mode
echo "Ready" > "$MOCK_CTL_STATE_FILE"
sh "$S20" restart >/dev/null
[ "$(cat "$MOCK_CTL_STATE_FILE")" = "Ready" ] || fail "Delegated restart did not reach Ready"
[ -S "$DOWN_HEALTHD_SOCK" ] || fail "Delegated restart deleted HEALTHD_SOCK"

# Delegated stop failure (status=9) must abort restart cleanly
: > "$MOCK_CTL_LOG"
set +e
MOCK_CTL_STOP_RC=9 sh "$S20" restart >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 9 ] || fail "Delegated restart expected stop exit 9, got $rc"
! grep -q '^start ' "$MOCK_CTL_LOG" || fail "Delegated restart invoked ctl start after stop failure"

# Quarantined service MUST fail start & restart without calling start or reset or unlinking socket
echo "Quarantined" > "$MOCK_CTL_STATE_FILE"
: > "$MOCK_CTL_LOG"
for action in start stop restart; do
    set +e
    sh "$S20" "$action" >/dev/null 2>&1
    rc=$?
    set -e
    [ "$rc" -ne 0 ] || fail "Delegated $action succeeded on Quarantined healthd"
done
! grep -qE '^(start|reset) ' "$MOCK_CTL_LOG" || fail "Delegated mode bypassed Quarantined guard!"
[ -S "$DOWN_HEALTHD_SOCK" ] || fail "Delegated mode deleted HEALTHD_SOCK on Quarantined unit"
pass "Delegated mode uses down-svcmgr ctl exclusively and preserves quarantine & socket invariants"

echo "=== 9. Standalone healthd mode when down-svcmgr reports unknown_service ==="
reset_env_vars
make_unix_socket "$DOWN_SVCMGR_SOCK"
export MOCK_CTL_STATE_FILE="${WORK}/state/ctl_state"
echo "unknown_service" > "$MOCK_CTL_STATE_FILE"
DAEMON_SOCK_ON_START="$DOWN_HEALTHD_SOCK" sh "$S20" start >/dev/null
sp1=$(cat "$DOWN_HEALTHD_PIDFILE")
kill -0 "$sp1" 2>/dev/null || fail "Standalone S20 with active svcmgr did not start"
sh "$S20" restart >/dev/null
sp2=$(cat "$DOWN_HEALTHD_PIDFILE")
[ "$sp1" != "$sp2" ] || fail "Standalone S20 restart did not replace PID"
sh "$S20" stop >/dev/null
[ ! -f "$DOWN_HEALTHD_PIDFILE" ] || fail "Standalone S20 stop left PIDFILE"
pass "Standalone healthd mode works properly alongside active down-svcmgr"

echo "ALL ${PASS_COUNT} INIT SCRIPT TESTS PASSED"
