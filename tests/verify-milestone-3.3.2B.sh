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

echo "=== 1. Workspace fmt, warnings-as-errors tests, and zero-external-dep check ==="
(
    cd "${PROJECT_ROOT}"
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo fmt --all -- --check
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
        closes_inherited_fds_above_1023_via_close_range_and_proc_fallback_and_fails_on_error \
        resolves_supplementary_groups_without_root_leak_and_rejects_bad_group_db \
        refuses_empty_or_mismatched_supplementary_groups_preventing_bypass \
        pre_gate_abort_returns_without_sleeping_and_retains_meta_until_confirmed_reap \
        manager_closes_fd_above_1023_and_remains_responsive_during_pre_gate_abort; do
        echo "${TEST_OUT}" | grep -q "test .*${req_test} \.\.\. ok" || fail "Missing or failed regression test: ${req_test}"
    done
    for src_rs in "${PROJECT_ROOT}/system/down-svcmgr/src/"*.rs; do
        PROD_CODE="$(awk '/^#\[cfg\(test\)\]/{exit} {print}' "${src_rs}")"
        ! echo "${PROD_CODE}" | grep -qE 'thread::sleep|4\.\.1024|setgroups\(0,' || fail "Disallowed pattern found in production source ${src_rs}"
    done
    TREE_OUT="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo tree --workspace --offline)"
    echo "${TREE_OUT}"
    ! echo "${TREE_OUT}" | grep -E ' v[0-9]' | grep -qvE 'down-(healthd|info|logd|runtime|svcmgr) ' || fail "Unexpected external crate found in cargo tree"
)
pass "Workspace fmt, tests (-D warnings), review regression assertions, and zero external dependencies verified"

echo "=== 2. BR2_EXTERNAL down-svcmgr packaging and overlay checks ==="
for f in \
    "${BR2_EXTERNAL_DIR}/external.desc" \
    "${BR2_EXTERNAL_DIR}/Config.in" \
    "${BR2_EXTERNAL_DIR}/external.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-svcmgr/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-svcmgr/down-svcmgr.mk" \
    "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/post-build.sh" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/logd.conf" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S15down-svcmgr"; do
    [ -f "${f}" ] || fail "Missing expected file ${f}"
    ! grep -q $'\r' "${f}" || fail "CRLF line endings found in ${f}"
done
grep -qxF 'BR2_PACKAGE_DOWN_SVCMGR=y' "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" || fail "defconfig missing BR2_PACKAGE_DOWN_SVCMGR=y"
pass "BR2_EXTERNAL down-svcmgr package, unit file, and init script valid (LF clean)"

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

for exec_path in "/usr/bin/down-svcmgr" "/etc/init.d/S15down-svcmgr"; do
    st="$("${DEBUGFS_BIN}" -R "stat ${exec_path}" "${ROOTFS_IMG}" 2>&1)"
    echo "${st}" | grep -q "Mode:  0755" || fail "${exec_path} mode != 0755"
    echo "${st}" | grep -q "User:     0   Group:     0" || fail "${exec_path} owner != 0:0"
done

for cfg_path in "/etc/down/logd.conf" "/etc/down/services/down-logd.service"; do
    st="$("${DEBUGFS_BIN}" -R "stat ${cfg_path}" "${ROOTFS_IMG}" 2>&1)"
    echo "${st}" | grep -q "Mode:  0644" || fail "${cfg_path} mode != 0644"
    echo "${st}" | grep -q "User:     0   Group:     0" || fail "${cfg_path} owner != 0:0"
done

for dir_path in "/etc/down" "/etc/down/services"; do
    st="$("${DEBUGFS_BIN}" -R "stat ${dir_path}" "${ROOTFS_IMG}" 2>&1)"
    echo "${st}" | grep -q "Type: directory" || fail "${dir_path} is not a directory"
    echo "${st}" | grep -q "Mode:  0755" || fail "${dir_path} mode != 0755"
    echo "${st}" | grep -q "User:     0   Group:     0" || fail "${dir_path} owner != 0:0"
done

# Ensure BusyBox /sbin/init remains intact as PID 1 (M3.3.2B preserves BusyBox init)
INIT_STAT="$("${DEBUGFS_BIN}" -R "stat /sbin/init" "${ROOTFS_IMG}" 2>&1)"
echo "${INIT_STAT}" | grep -q "busybox" || echo "${INIT_STAT}" | grep -qE "Type: (regular|symlink)" || fail "/sbin/init missing"
! grep -q "down-svcmgr" "${BUILDROOT_OUT}/target/etc/inittab" || fail "/etc/inittab was unexpectedly altered"
pass "rootfs.ext4 /usr/bin/down-svcmgr, /etc/down/, /etc/init.d/S15down-svcmgr, and BusyBox init verified"

echo "=== 5. Defconfig reproducibility check ==="
REPRO_OUT="${TMP_VERIFY}/repro-out"
mkdir -p "${REPRO_OUT}"
make -C "${BR2_SOURCE_DIR}" O="${REPRO_OUT}" BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" down_qemu_aarch64_defconfig >/dev/null
grep -qxF 'BR2_PACKAGE_DOWN_SVCMGR=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_PACKAGE_DOWN_SVCMGR=y"
grep -qxF 'BR2_INIT_BUSYBOX=y' "${REPRO_OUT}/.config" || fail "Reproduced .config missing BR2_INIT_BUSYBOX=y"
pass "down_qemu_aarch64_defconfig reproduces BR2_PACKAGE_DOWN_SVCMGR=y with BusyBox init"

echo "=== ALL ${PASS_COUNT} MILESTONE 3.3.2B AUTOMATED CHECKS PASSED ==="
