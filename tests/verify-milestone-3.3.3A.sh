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

echo "=== 1. Workspace fmt, Clippy (-p down-healthd --no-deps), warnings-as-errors tests, and zero-external-dep check ==="
(
    cd "${PROJECT_ROOT}"
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo fmt --all -- --check
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo clippy -p down-healthd --offline --locked --no-deps --all-targets -- -D warnings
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
        dgram_probe_connect_checks_listener_without_transmitting_data \
        parses_smaps_rollup_pss_and_clock_helpers \
        parses_valid_config_defaults_and_rejects_bad_thresholds_or_keys \
        enforces_nofollow_size_bound_and_missing_override_rule \
        calculates_cpu_utilization_and_handles_counter_reset_or_invalid_stat \
        parses_memavailable_not_memfree_and_detects_swap_and_uptime \
        tracks_process_memory_threads_cpu_and_pid_reuse_guard \
        enforces_consecutive_samples_and_hysteresis_without_oscillation \
        handles_ipc_failures_quarantined_units_and_invalid_proc_unknown_state \
        rate_limits_repeated_conditions_and_handles_missing_logd_safely \
        validates_valid_list_responses_including_all_states_and_empty_list \
        validates_valid_loaded_and_rejected_status_responses \
        rejects_missing_required_fields_across_ping_list_and_status \
        rejects_invalid_numeric_fields_and_out_of_range_values \
        rejects_duplicate_required_fields \
        rejects_invalid_service_state_and_malformed_service_identifiers \
        rejects_unexpected_response_opcode \
        incomplete_status_after_list_cannot_preserve_list_or_previous_healthy_state \
        preserves_missing_optional_service_while_clearing_stale_list_and_rejecting_other_errors \
        handles_truncated_list_and_recovers_missing_monitored_service_via_status \
        fails_closed_when_monitored_service_absent_from_truncated_list_cannot_be_recovered \
        rejects_capacity_exhaustion_without_silently_omitting_services \
        no_false_available_when_monitored_service_is_omitted \
        nonblocking_probe_queries_ping_list_status_and_handles_missing_socket \
        encodes_decodes_dh_frames_and_enforces_mode_and_client_cap \
        executable_starts_with_ready_serves_ctl_and_stops_on_sigterm_and_sigint \
        handles_unavailable_logd_and_svcmgr_and_recovers_after_ipc_restoration \
        transitions_thresholds_hysteresis_quarantined_unit_and_invalid_proc_to_unknown \
        monitors_service_absent_from_truncated_list_and_fails_probe_on_capacity_exhaustion; do
        echo "${TEST_OUT}" | grep -q "test .*${req_test} \.\.\. ok" || fail "Missing or failed test: ${req_test}"
    done
    TREE_OUT="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo tree --workspace --offline)"
    echo "${TREE_OUT}"
    ! echo "${TREE_OUT}" | grep -E ' v[0-9]' | grep -qvE 'down-(healthd|info|logd|runtime|svcmgr) ' || fail "Unexpected external crate found in cargo tree"
)
pass "Workspace fmt, down-healthd Clippy, warnings-as-errors tests, and zero external dependencies verified"

echo "=== 2. BR2_EXTERNAL down-healthd packaging and overlay checks ==="
for f in \
    "${BR2_EXTERNAL_DIR}/external.desc" \
    "${BR2_EXTERNAL_DIR}/Config.in" \
    "${BR2_EXTERNAL_DIR}/external.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-healthd/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-healthd/down-healthd.mk" \
    "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/post-build.sh" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/healthd.conf" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd"; do
    [ -f "${f}" ] || fail "Missing expected file ${f}"
    ! grep -q $'\r' "${f}" || fail "CRLF line endings found in ${f}"
done
grep -qxF 'BR2_PACKAGE_DOWN_HEALTHD=y' "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" || fail "defconfig missing BR2_PACKAGE_DOWN_HEALTHD=y"
pass "BR2_EXTERNAL down-healthd package, config, and init script valid (LF clean)"

echo "=== 3. ARM64 ELF & glibc symbol compatibility for down-healthd ==="
TARGET_BIN="${BUILDROOT_OUT}/target/usr/bin/down-healthd"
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
pass "ARM64 down-healthd ELF, dynamic linker, and glibc version compatibility verified"

echo "=== 4. Root filesystem verification via debugfs ==="
ROOTFS_IMG="${BUILDROOT_OUT}/images/rootfs.ext4"
[ -e "${ROOTFS_IMG}" ] || fail "Missing ${ROOTFS_IMG}"

DEBUGFS_BIN="$(command -v debugfs || true)"
[ -n "${DEBUGFS_BIN}" ] || DEBUGFS_BIN="/sbin/debugfs"
[ -x "${DEBUGFS_BIN}" ] || fail "debugfs unavailable"

TMP_VERIFY="$(mktemp -d)"
trap 'rm -rf "${TMP_VERIFY}"' EXIT

"${DEBUGFS_BIN}" -R "dump /usr/bin/down-healthd ${TMP_VERIFY}/down-healthd.img" "${ROOTFS_IMG}" >/dev/null 2>&1
cmp -s "${TARGET_BIN}" "${TMP_VERIFY}/down-healthd.img" || fail "rootfs /usr/bin/down-healthd differs from target binary"

for exec_path in "/usr/bin/down-healthd" "/etc/init.d/S20down-healthd"; do
    st="$("${DEBUGFS_BIN}" -R "stat ${exec_path}" "${ROOTFS_IMG}" 2>&1)"
    echo "${st}" | grep -q "Mode:  0755" || fail "${exec_path} mode != 0755"
    echo "${st}" | grep -q "User:     0   Group:     0" || fail "${exec_path} owner != 0:0"
done

cfg_stat="$("${DEBUGFS_BIN}" -R "stat /etc/down/healthd.conf" "${ROOTFS_IMG}" 2>&1)"
echo "${cfg_stat}" | grep -q "Mode:  0644" || fail "/etc/down/healthd.conf mode != 0644"
echo "${cfg_stat}" | grep -q "User:     0   Group:     0" || fail "/etc/down/healthd.conf owner != 0:0"

# Ensure BusyBox /sbin/init and existing down-logd supervision remain untouched
INIT_STAT="$("${DEBUGFS_BIN}" -R "stat /sbin/init" "${ROOTFS_IMG}" 2>&1)"
echo "${INIT_STAT}" | grep -q "busybox" || echo "${INIT_STAT}" | grep -qE "Type: (regular|symlink)" || fail "/sbin/init missing"
! grep -q "down-healthd" "${BUILDROOT_OUT}/target/etc/inittab" || fail "/etc/inittab was unexpectedly altered"
[ -f "${BUILDROOT_OUT}/target/etc/down/services/down-logd.service" ] || fail "down-logd.service missing"
pass "rootfs.ext4 /usr/bin/down-healthd, /etc/down/healthd.conf, /etc/init.d/S20down-healthd, and BusyBox init verified"

echo "=== 5. Defconfig reproducibility check ==="
REPRO_OUT="${TMP_VERIFY}/repro-out"
mkdir -p "${REPRO_OUT}"
make -C "${BR2_SOURCE_DIR}" O="${REPRO_OUT}" BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" down_qemu_aarch64_defconfig >/dev/null
grep -qxF 'BR2_PACKAGE_DOWN_HEALTHD=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_PACKAGE_DOWN_HEALTHD=y"
grep -qxF 'BR2_INIT_BUSYBOX=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_INIT_BUSYBOX=y"
pass "down_qemu_aarch64_defconfig reproduces BR2_PACKAGE_DOWN_HEALTHD=y with BusyBox init"

echo "=== ALL ${PASS_COUNT} MILESTONE 3.3.3A AUTOMATED CHECKS PASSED ==="
