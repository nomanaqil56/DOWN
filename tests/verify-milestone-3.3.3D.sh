#!/usr/bin/env bash
set -euo pipefail

CLEAN_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH="${CLEAN_PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BR2_SOURCE_DIR="${PROJECT_ROOT}/buildroot/source"
BR2_EXTERNAL_DIR="${PROJECT_ROOT}/buildroot/down-external"
BUILDROOT_OUT="${DOWN_BUILDROOT_OUT:-${BUILDROOT_OUT:-${HOME}/DOWN-BUILDS/qemu-aarch64}}"
CARGO_BIN_DIR="${CARGO_HOME:-${HOME}/.cargo}/bin"

PASS_COUNT=0
pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    echo "PASS: $1"
}

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

echo "=== 1. Workspace fmt, full workspace Clippy, serial & parallel tests, containment invariants, and zero-dep check ==="
(
    cd "${PROJECT_ROOT}"
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo fmt --all -- --check
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo clippy --workspace --offline --locked --all-targets -- -D warnings

    TEST_LOG="$(mktemp)"
    TEST_ERR="$(mktemp)"
    if ! PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked -- --test-threads=1 >"${TEST_LOG}" 2>"${TEST_ERR}"; then
        cat "${TEST_LOG}"
        cat "${TEST_ERR}" >&2
        rm -f "${TEST_LOG}" "${TEST_ERR}"
        fail "serial cargo test --workspace failed"
    fi
    cat "${TEST_ERR}" >&2
    TEST_OUT="$(cat "${TEST_LOG}")"
    rm -f "${TEST_LOG}" "${TEST_ERR}"
    echo "${TEST_OUT}"
    TOTAL_PASSED="$(awk '/test result: ok\./ {sum += $4} END {print sum+0}' <<<"${TEST_OUT}")"
    [ "${TOTAL_PASSED}" -ge 124 ] || fail "Expected at least 124 passing tests, got ${TOTAL_PASSED}"

    PAR_LOG="$(mktemp)"
    PAR_ERR="$(mktemp)"
    if ! PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked >"${PAR_LOG}" 2>"${PAR_ERR}"; then
        cat "${PAR_LOG}"
        cat "${PAR_ERR}" >&2
        rm -f "${PAR_LOG}" "${PAR_ERR}"
        fail "parallel cargo test --workspace failed"
    fi
    rm -f "${PAR_LOG}" "${PAR_ERR}"

    for req_test in \
        event_mask_pri_matches_linux_epollpri \
        bind_with_mode_and_parent_dir_validation_avoid_symlinks_and_set_modes \
        parses_cgroup_events_and_proc_cgroup \
        initializes_hierarchy_places_manager_and_checks_permissions \
        fallback_handles_missing_mount_and_fault_injections \
        handles_controller_absence_and_mkdir_procs_disappeared_faults \
        parses_proc_status_security_and_enforces_all_five_cap_sets_and_no_new_privs \
        inspects_real_elf_vs_shebang_script_and_file_cap_audit \
        persisted_security_recovery_cases_ab_ac_ad_and_o_fail_closed \
        cap_drop_faults_and_proc_status_checks_abort_pre_gate_before_exec \
        post_exec_reclaim_requires_both_tree_terminated_and_verified_confined \
        cgroup_v2_verified_confined_end_to_end_and_twenty_cycles \
        cgroup_v2_manager_crash_recovery_cases_i_j_n_o_p_ab_ac_ad \
        reload_broken_manifest_over_active_unit_avoids_duplicate_list_entries \
        reclaim_managed_sockets_enforces_owner_uid_and_recovery_uses_recorded_meta \
        reload_preserves_all_ten_unit_timer_deadlines_and_shutdown_ipc_global_deadlines \
        reload_preserves_launch_manifest_exec_uid_gid_sockets_and_applies_on_next_launch \
        reload_preserves_launch_dependencies_across_shutdown_and_permanent_loss \
        reload_preserves_launch_manifest_across_starting_stopping_restarting_and_quarantined \
        reload_preserves_exact_deadlines_across_startup_shutdown_sigkill_drain_backoff_and_recovery \
        forced_epoll_registration_failure_does_not_record_false_registered_token; do
        grep -q "test .*${req_test} \.\.\. ok" <<<"${TEST_OUT}" || fail "Missing or failed test: ${req_test}"
    done

    SYS_PROD="$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "${PROJECT_ROOT}/system/down-svcmgr/src/sys.rs")"
    grep -q "CGROUP2_SUPER_MAGIC" <<<"${SYS_PROD}" || fail "sys.rs missing CGROUP2_SUPER_MAGIC"
    grep -q "PR_SET_NO_NEW_PRIVS" <<<"${SYS_PROD}" || fail "sys.rs missing PR_SET_NO_NEW_PRIVS"
    grep -q "PR_CAPBSET_DROP" <<<"${SYS_PROD}" || fail "sys.rs missing PR_CAPBSET_DROP"
    grep -q "PR_CAP_AMBIENT_CLEAR_ALL" <<<"${SYS_PROD}" || fail "sys.rs missing PR_CAP_AMBIENT_CLEAR_ALL"
    grep -q "SYS_EXECVEAT" <<<"${SYS_PROD}" || fail "sys.rs missing SYS_EXECVEAT"
    grep -q "SYS_FGETXATTR" <<<"${SYS_PROD}" || fail "sys.rs missing SYS_FGETXATTR"

    CGROUP_PROD="$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "${PROJECT_ROOT}/system/down-svcmgr/src/cgroup.rs")"
    grep -q "cgroup.kill" <<<"${CGROUP_PROD}" || fail "cgroup.rs missing cgroup.kill"
    grep -q "cgroup.events" <<<"${CGROUP_PROD}" || fail "cgroup.rs missing cgroup.events"
    grep -q "O_NOFOLLOW" <<<"${CGROUP_PROD}" || fail "cgroup.rs missing O_NOFOLLOW"

    MANAGER_PROD="$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "${PROJECT_ROOT}/system/down-svcmgr/src/manager.rs")"
    grep -q "EventMask::PRI" <<<"${MANAGER_PROD}" || fail "manager.rs missing EventMask::PRI"

    for src_rs in "${PROJECT_ROOT}/system/down-svcmgr/src/"*.rs "${PROJECT_ROOT}/system/down-runtime/src/"*.rs; do
        PROD_CODE="$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "${src_rs}")"
        ! grep -qE 'thread::sleep|tokio|std::thread::spawn|4\.\.1024|setgroups\(0,|umask\(' <<<"${PROD_CODE}" || fail "Disallowed pattern in production code of ${src_rs}"
    done

    echo "TOTAL_PASSED=${TOTAL_PASSED}"
    TREE_OUT="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo tree --workspace --offline)"
    echo "${TREE_OUT}"
    ! echo "${TREE_OUT}" | grep -E ' v[0-9]' | grep -qvE 'down-(healthd|info|logd|runtime|svcmgr) ' || fail "Unexpected external crate found in cargo tree"
)
pass "Workspace fmt, workspace Clippy, serial + parallel tests (-D warnings), containment invariants, and zero external deps verified"

echo "=== 2. BR2_EXTERNAL cgroup2 fstab, packaging, and init-script checks ==="
for f in \
    "${BR2_EXTERNAL_DIR}/external.desc" \
    "${BR2_EXTERNAL_DIR}/Config.in" \
    "${BR2_EXTERNAL_DIR}/external.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-svcmgr/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-svcmgr/down-svcmgr.mk" \
    "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/post-build.sh" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S15down-svcmgr" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd"; do
    [ -f "${f}" ] || fail "Missing expected file ${f}"
    ! grep -q $'\r' "${f}" || fail "CRLF line endings found in ${f}"
done
grep -q "cgroup2" "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/post-build.sh" || fail "post-build.sh missing cgroup2 fstab wiring"
grep -qE '^[[:space:]]*select BR2_PACKAGE_DOWN_LOGD$' "${BR2_EXTERNAL_DIR}/package/down-svcmgr/Config.in" || fail "down-svcmgr/Config.in missing select BR2_PACKAGE_DOWN_LOGD"
grep -q '\-\-stop --test' "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S15down-svcmgr" || fail "S15down-svcmgr missing liveness/exit verification"
grep -q '\-\-stop --test' "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd" || fail "S20down-healthd missing liveness/exit verification"
pass "BR2_EXTERNAL packaging, Config.in deps, init script failure checks, and post-build.sh cgroup2 mount integration verified (LF clean)"

echo "=== 3. ARM64 ELF & glibc symbol compatibility for down-svcmgr ==="
TARGET_BIN="${BUILDROOT_OUT}/target/usr/bin/down-svcmgr"
TARGET_LIBC="${BUILDROOT_OUT}/target/lib/libc.so.6"
[ -f "${TARGET_BIN}" ] || fail "Missing ${TARGET_BIN}"
[ -e "${TARGET_LIBC}" ] || fail "Missing ${TARGET_LIBC}"

FILE_OUT="$(file "${TARGET_BIN}")"
echo "  ${FILE_OUT}"
echo "${FILE_OUT}" | grep -q "ELF 64-bit LSB pie executable, ARM aarch64" || fail "Not ARM64 PIE ELF"
echo "${FILE_OUT}" | grep -q "dynamically linked" || fail "Not dynamically linked"
echo "${FILE_OUT}" | grep -q "/lib/ld-linux-aarch64.so.1" || fail "Wrong dynamic interpreter"

READELF_D="$(readelf -d "${TARGET_BIN}")"
echo "${READELF_D}" | grep -q '\[libc\.so\.6\]' || fail "Missing libc.so.6 dependency"
echo "${READELF_D}" | grep -q '\[libgcc_s\.so\.1\]' || fail "Missing libgcc_s.so.1 dependency"
! echo "${READELF_D}" | grep -qE 'RPATH|RUNPATH' || fail "Unexpected RPATH/RUNPATH in target binary"

NEEDED_GLIBC="$(readelf -V "${TARGET_BIN}" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -u)"
PROVIDED_GLIBC="$(readelf -V "${TARGET_LIBC}" | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -u)"
for sym in ${NEEDED_GLIBC}; do
    echo "${PROVIDED_GLIBC}" | grep -qx "${sym}" || fail "Target libc.so.6 missing required ${sym}"
done
pass "ARM64 down-svcmgr ELF, dynamic linker, and glibc version compatibility verified"

echo "=== 4. Root filesystem verification via debugfs ==="
ROOTFS_IMG="${BUILDROOT_OUT}/images/rootfs.ext4"
[ -e "${ROOTFS_IMG}" ] || fail "Missing ${ROOTFS_IMG}"

DEBUGFS_BIN="$(command -v debugfs || true)"
[ -n "${DEBUGFS_BIN}" ] || DEBUGFS_BIN="/sbin/debugfs"
[ -x "${DEBUGFS_BIN}" ] || fail "debugfs unavailable"

TMP_VERIFY="$(mktemp -d)"
trap 'rm -rf "${TMP_VERIFY}"' EXIT

"${DEBUGFS_BIN}" -R "dump /usr/bin/down-svcmgr ${TMP_VERIFY}/down-svcmgr.img" "${ROOTFS_IMG}" >/dev/null 2>&1
cmp -s "${TARGET_BIN}" "${TMP_VERIFY}/down-svcmgr.img" || fail "rootfs /usr/bin/down-svcmgr differs from target binary"

bin_stat="$("${DEBUGFS_BIN}" -R "stat /usr/bin/down-svcmgr" "${ROOTFS_IMG}" 2>&1)"
echo "${bin_stat}" | grep -q "Mode:  0755" || fail "/usr/bin/down-svcmgr mode != 0755"
echo "${bin_stat}" | grep -q "User:     0   Group:     0" || fail "/usr/bin/down-svcmgr owner != 0:0"

FSTAB_IMG="$("${DEBUGFS_BIN}" -R "cat /etc/fstab" "${ROOTFS_IMG}" 2>/dev/null)"
echo "${FSTAB_IMG}" | grep -qE '^cgroup2[[:space:]]+/sys/fs/cgroup[[:space:]]+cgroup2[[:space:]]+nosuid,nodev,noexec' || fail "rootfs /etc/fstab missing cgroup2 entry"

INIT_STAT="$("${DEBUGFS_BIN}" -R "stat /sbin/init" "${ROOTFS_IMG}" 2>&1)"
echo "${INIT_STAT}" | grep -q "busybox" || fail "/sbin/init does not point to ../bin/busybox"
! grep -q "down-init" "${BUILDROOT_OUT}/target/etc/inittab" || fail "/etc/inittab modified unexpectedly"
pass "rootfs.ext4 /usr/bin/down-svcmgr, /etc/fstab cgroup2 entry, and BusyBox /sbin/init verified"

echo "=== 5. Defconfig reproducibility check ==="
REPRO_OUT="${TMP_VERIFY}/repro-out"
mkdir -p "${REPRO_OUT}"
make -C "${BR2_SOURCE_DIR}" O="${REPRO_OUT}" BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" down_qemu_aarch64_defconfig >/dev/null
grep -qxF 'BR2_PACKAGE_DOWN_SVCMGR=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_PACKAGE_DOWN_SVCMGR=y"
grep -qxF 'BR2_INIT_BUSYBOX=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_INIT_BUSYBOX=y"
pass "down_qemu_aarch64_defconfig reproduces BR2_PACKAGE_DOWN_SVCMGR=y with BusyBox init"

echo "=== 6. Init script verification ==="
"${SCRIPT_DIR}/test-init-scripts.sh" || fail "test-init-scripts.sh failed"
pass "S15down-svcmgr and S20down-healthd init script test suite passed"

echo "=== ALL ${PASS_COUNT} MILESTONE 3.3.3D AUTOMATED CHECKS PASSED ==="
