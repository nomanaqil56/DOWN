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

echo "=== 1. Workspace fmt, Clippy (-p down-logd --no-deps), tests, invariants, and zero-dep check ==="
(
    cd "${PROJECT_ROOT}"
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo fmt --all -- --check
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo clippy -p down-logd --offline --locked --no-deps --all-targets -- -D warnings
    TEST_LOG="$(mktemp)"
    TEST_ERR="$(mktemp)"
    if ! PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked -- --test-threads=1 >"${TEST_LOG}" 2>"${TEST_ERR}"; then
        cat "${TEST_LOG}"
        cat "${TEST_ERR}" >&2
        rm -f "${TEST_LOG}" "${TEST_ERR}"
        fail "cargo test --workspace failed"
    fi
    cat "${TEST_ERR}" >&2
    TEST_OUT="$(cat "${TEST_LOG}")"
    rm -f "${TEST_LOG}" "${TEST_ERR}"
    echo "${TEST_OUT}"
    for req_test in \
        parses_valid_and_default_config_and_rejects_bad_keys_or_modes \
        missing_kernel_credentials_datagram_is_rejected_without_writing_log \
        rotates_via_daemon_accounts_errors_and_survives_failed_rotation \
        parses_all_severity_levels_and_formats_authenticated_line \
        rejects_invalid_severity_utf8_empty_oversized_and_malformed_fields \
        sanitizes_control_characters_to_prevent_line_forging \
        creates_appends_preserves_existing_and_enforces_mode_and_bounds \
        refuses_symlinks_and_handles_write_io_failure_cleanly \
        rotates_exactly_at_limit_replaces_backup_and_preserves_bounds_over_cycles \
        startup_states_handle_at_limit_oversized_backup_only_and_both_files \
        refuses_symlink_directory_and_fifo_at_active_or_backup_paths \
        handles_permission_failure_active_create_failure_and_interrupted_rotation_recovery \
        reconciles_partial_append_on_write_error_and_rotates_at_exact_boundary \
        partial_write_reaching_exact_limit_triggers_rotation_on_next_record \
        metadata_reconciliation_failure_fails_closed_for_subsequent_writes \
        post_rotation_partial_write_reconciles_before_next_append \
        resolves_notify_socket_from_env_safely \
        end_to_end_logging_all_severities_multi_client_spoof_rejection_sigterm_and_notify \
        handles_sigint_write_bounds_and_bind_conflict_safely \
        executable_notifies_ready_and_stopping_for_sigterm_and_sigint \
        executable_handles_unset_and_unavailable_notify_socket_safely \
        accepts_root_owned_active_and_backup_logs \
        rejects_unexpected_owner_active_and_backup_without_chmod_or_write \
        enforces_parent_directory_group_world_sticky_and_owner_trust \
        refuses_symlink_backup_and_permission_tightening_failure_safely \
        rotates_over_multiple_cycles_across_restart_and_graceful_shutdown; do
        echo "${TEST_OUT}" | grep -q "test .*${req_test} \.\.\. ok" || fail "Missing or failed test: ${req_test}"
    done

    # Rotation source invariants across down-logd production code (excluding #[cfg(test)])
    STORAGE_PROD="$(awk '/^mod tests \{/{exit} {print}' "${PROJECT_ROOT}/system/down-logd/src/storage.rs")"
    echo "${STORAGE_PROD}" | grep -q "O_NOFOLLOW" || fail "storage.rs missing O_NOFOLLOW"
    echo "${STORAGE_PROD}" | grep -q "O_EXCL" || fail "storage.rs missing O_EXCL for fresh active creation"
    echo "${STORAGE_PROD}" | grep -q "renameat" || fail "storage.rs missing renameat rotation"
    echo "${STORAGE_PROD}" | grep -q "sync_dir_best_effort" || fail "storage.rs missing directory fsync helper"
    echo "${STORAGE_PROD}" | grep -q "reconcile_after_write_error" || fail "storage.rs missing post-error size reconciliation"
    echo "${STORAGE_PROD}" | grep -q "accounting_verified" || fail "storage.rs missing fail-closed size verification gate"
    ! echo "${STORAGE_PROD}" | grep -qE 'tokio|async_std|std::thread::spawn' || fail "Unexpected async runtime or thread spawn in storage.rs"

    CONFIG_PROD="$(awk '/^mod tests \{/{exit} {print}' "${PROJECT_ROOT}/system/down-logd/src/config.rs")"
    echo "${CONFIG_PROD}" | grep -q "256 \* 1024" || fail "config.rs missing 256 KiB default max_file_bytes"
    echo "${CONFIG_PROD}" | grep -q "SUPPORTED_BACKUP_COUNT: usize = 1" || fail "config.rs missing backup_count=1 enforcement"

    for src_rs in "${PROJECT_ROOT}/system/down-logd/src/"*.rs; do
        PROD_CODE="$(awk '/^mod tests \{/{exit} {print}' "${src_rs}")"
        ! echo "${PROD_CODE}" | grep -qE 'std::thread::spawn|tokio' || fail "Unexpected thread/async usage in ${src_rs}"
    done

    TREE_OUT="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo tree --workspace --offline)"
    echo "${TREE_OUT}"
    ! echo "${TREE_OUT}" | grep -E ' v[0-9]' | grep -qvE 'down-(healthd|info|logd|runtime|svcmgr) ' || fail "Unexpected external crate found in cargo tree"
)
pass "Workspace fmt, down-logd Clippy, tests (-D warnings), rotation invariants, and zero external deps verified"

echo "=== 2. BR2_EXTERNAL down-logd packaging and overlay checks ==="
for f in \
    "${BR2_EXTERNAL_DIR}/external.desc" \
    "${BR2_EXTERNAL_DIR}/Config.in" \
    "${BR2_EXTERNAL_DIR}/external.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-logd/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-logd/down-logd.mk" \
    "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/post-build.sh" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/logd.conf" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service"; do
    [ -f "${f}" ] || fail "Missing expected file ${f}"
    ! grep -q $'\r' "${f}" || fail "CRLF line endings found in ${f}"
done
grep -qxF 'BR2_PACKAGE_DOWN_LOGD=y' "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" || fail "defconfig missing BR2_PACKAGE_DOWN_LOGD=y"
grep -qxF 'max_file_bytes=262144' "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/logd.conf" || fail "logd.conf missing max_file_bytes=262144"
grep -qxF 'backup_count=1' "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/logd.conf" || fail "logd.conf missing backup_count=1"
grep -qxF 'log_file_mode=0640' "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/logd.conf" || fail "logd.conf missing restrictive log_file_mode=0640"
pass "BR2_EXTERNAL down-logd packaging and rotation config checks passed (LF clean)"

echo "=== 3. ARM64 ELF & glibc symbol compatibility for down-logd ==="
TARGET_BIN="${BUILDROOT_OUT}/target/usr/bin/down-logd"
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
pass "ARM64 down-logd ELF, dynamic linker, and glibc version compatibility verified"

echo "=== 4. Root filesystem verification via debugfs ==="
ROOTFS_IMG="${BUILDROOT_OUT}/images/rootfs.ext4"
[ -e "${ROOTFS_IMG}" ] || fail "Missing ${ROOTFS_IMG}"

DEBUGFS_BIN="$(command -v debugfs || true)"
[ -n "${DEBUGFS_BIN}" ] || DEBUGFS_BIN="/sbin/debugfs"
[ -x "${DEBUGFS_BIN}" ] || fail "debugfs unavailable"

TMP_VERIFY="$(mktemp -d)"
trap 'rm -rf "${TMP_VERIFY}"' EXIT

"${DEBUGFS_BIN}" -R "dump /usr/bin/down-logd ${TMP_VERIFY}/down-logd.img" "${ROOTFS_IMG}" >/dev/null 2>&1
cmp -s "${TARGET_BIN}" "${TMP_VERIFY}/down-logd.img" || fail "rootfs /usr/bin/down-logd differs from target binary"

bin_stat="$("${DEBUGFS_BIN}" -R "stat /usr/bin/down-logd" "${ROOTFS_IMG}" 2>&1)"
echo "${bin_stat}" | grep -q "Mode:  0755" || fail "/usr/bin/down-logd mode != 0755"
echo "${bin_stat}" | grep -q "User:     0   Group:     0" || fail "/usr/bin/down-logd owner != 0:0"

for cfg_path in "/etc/down/logd.conf" "/etc/down/services/down-logd.service"; do
    st="$("${DEBUGFS_BIN}" -R "stat ${cfg_path}" "${ROOTFS_IMG}" 2>&1)"
    echo "${st}" | grep -q "Mode:  0644" || fail "${cfg_path} mode != 0644"
    echo "${st}" | grep -q "User:     0   Group:     0" || fail "${cfg_path} owner != 0:0"
done

LOGD_CONF_IMG="$("${DEBUGFS_BIN}" -R "cat /etc/down/logd.conf" "${ROOTFS_IMG}" 2>/dev/null)"
echo "${LOGD_CONF_IMG}" | grep -qxF 'max_file_bytes=262144' || fail "rootfs logd.conf missing max_file_bytes=262144"
echo "${LOGD_CONF_IMG}" | grep -qxF 'backup_count=1' || fail "rootfs logd.conf missing backup_count=1"

INIT_STAT="$("${DEBUGFS_BIN}" -R "stat /sbin/init" "${ROOTFS_IMG}" 2>&1)"
echo "${INIT_STAT}" | grep -q "busybox" || echo "${INIT_STAT}" | grep -qE "Type: (regular|symlink)" || fail "/sbin/init missing"
pass "rootfs.ext4 /usr/bin/down-logd, /etc/down/logd.conf, service manifest, and BusyBox init verified"

echo "=== 5. Defconfig reproducibility check ==="
REPRO_OUT="${TMP_VERIFY}/repro-out"
mkdir -p "${REPRO_OUT}"
make -C "${BR2_SOURCE_DIR}" O="${REPRO_OUT}" BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" down_qemu_aarch64_defconfig >/dev/null
grep -qxF 'BR2_PACKAGE_DOWN_LOGD=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_PACKAGE_DOWN_LOGD=y"
grep -qxF 'BR2_INIT_BUSYBOX=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_INIT_BUSYBOX=y"
pass "down_qemu_aarch64_defconfig reproduces BR2_PACKAGE_DOWN_LOGD=y with BusyBox init"

echo "=== ALL ${PASS_COUNT} MILESTONE 3.3.3B AUTOMATED CHECKS PASSED ==="
