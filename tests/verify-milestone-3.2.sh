#!/usr/bin/env bash
set -euo pipefail

CLEAN_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH="${CLEAN_PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BR2_SOURCE_DIR="${PROJECT_ROOT}/buildroot/source"
BR2_EXTERNAL_DIR="${PROJECT_ROOT}/buildroot/down-external"
DOWN_SYSTEM_DIR="${PROJECT_ROOT}/down-system"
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

echo "=== 1. Rust unit tests (system parsing & DOWN OS release detection) ==="
HOST_TARGET="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" rustc -vV | awk '/^host:/ {print $2}')"
(
    cd "${DOWN_SYSTEM_DIR}"
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" RUSTFLAGS="-D warnings" cargo test --offline --locked --target "${HOST_TARGET}"
)
pass "Rust unit tests passed"

echo "=== 2. BR2_EXTERNAL layout and os-release spec checks ==="
OSREL_SRC="${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/usr/lib/os-release"
for f in \
    "${BR2_EXTERNAL_DIR}/external.desc" \
    "${BR2_EXTERNAL_DIR}/Config.in" \
    "${BR2_EXTERNAL_DIR}/external.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-system/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-system/down-system.mk" \
    "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/post-build.sh" \
    "${OSREL_SRC}"; do
    [ -f "${f}" ] || fail "Missing expected file ${f}"
    ! grep -q $'\r' "${f}" || fail "CRLF line endings found in ${f}"
done
grep -qx 'name: DOWN' "${BR2_EXTERNAL_DIR}/external.desc" || fail "external.desc missing name: DOWN"
for line in 'NAME="DOWN OS"' 'ID=down' 'PRETTY_NAME="DOWN OS"' 'VERSION_ID="0.1.0"' 'VERSION="0.1.0"' 'ID_LIKE=buildroot'; do
    grep -qxF "${line}" "${OSREL_SRC}" || fail "os-release missing ${line}"
done
pass "BR2_EXTERNAL layout and os-release specification valid"

echo "=== 3. ARM64 ELF & glibc symbol compatibility checks ==="
TARGET_BIN="${BUILDROOT_OUT}/target/usr/bin/down-info"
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
pass "ARM64 binary ELF, dynamic linker, and glibc version compatibility verified"

echo "=== 4. Root filesystem image verification via debugfs ==="
ROOTFS_IMG="${BUILDROOT_OUT}/images/rootfs.ext4"
[ -e "${ROOTFS_IMG}" ] || fail "Missing ${ROOTFS_IMG}"
[ -f "${BUILDROOT_OUT}/images/Image" ] || fail "Missing Image"
[ -x "${BUILDROOT_OUT}/images/start-qemu.sh" ] || fail "Missing executable start-qemu.sh"

DEBUGFS_BIN="$(command -v debugfs || true)"
[ -n "${DEBUGFS_BIN}" ] || DEBUGFS_BIN="/sbin/debugfs"
[ -x "${DEBUGFS_BIN}" ] || fail "debugfs unavailable"

TMP_VERIFY="$(mktemp -d)"
trap 'rm -rf "${TMP_VERIFY}"' EXIT

"${DEBUGFS_BIN}" -R "dump /usr/bin/down-info ${TMP_VERIFY}/down-info.img" "${ROOTFS_IMG}" >/dev/null 2>&1
"${DEBUGFS_BIN}" -R "dump /usr/lib/os-release ${TMP_VERIFY}/os-release.img" "${ROOTFS_IMG}" >/dev/null 2>&1

cmp -s "${TARGET_BIN}" "${TMP_VERIFY}/down-info.img" || fail "rootfs /usr/bin/down-info differs from target/usr/bin/down-info"
cmp -s "${OSREL_SRC}" "${TMP_VERIFY}/os-release.img" || fail "rootfs /usr/lib/os-release differs from external overlay"

BIN_STAT="$("${DEBUGFS_BIN}" -R "stat /usr/bin/down-info" "${ROOTFS_IMG}" 2>&1)"
echo "${BIN_STAT}" | grep -q "Mode:  0755" || fail "rootfs /usr/bin/down-info mode != 0755"
echo "${BIN_STAT}" | grep -q "User:     0   Group:     0" || fail "rootfs /usr/bin/down-info owner != 0:0"

OSREL_STAT="$("${DEBUGFS_BIN}" -R "stat /usr/lib/os-release" "${ROOTFS_IMG}" 2>&1)"
echo "${OSREL_STAT}" | grep -q "Mode:  0644" || fail "rootfs /usr/lib/os-release mode != 0644"

ETC_OSREL_STAT="$("${DEBUGFS_BIN}" -R "stat /etc/os-release" "${ROOTFS_IMG}" 2>&1)"
echo "${ETC_OSREL_STAT}" | grep -q "Type: symlink" || fail "/etc/os-release not a symlink"
echo "${ETC_OSREL_STAT}" | grep -q "../usr/lib/os-release" || fail "/etc/os-release symlink target mismatch"
pass "rootfs.ext4 /usr/bin/down-info and /etc/os-release verified byte-for-byte via debugfs"

echo "=== 5. Build configuration reproducibility test ==="
REPRO_OUT="${TMP_VERIFY}/repro-out"
mkdir -p "${REPRO_OUT}"
make -C "${BR2_SOURCE_DIR}" O="${REPRO_OUT}" BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" down_qemu_aarch64_defconfig >/dev/null

for cfg_line in \
    'BR2_aarch64=y' \
    'BR2_TOOLCHAIN_USES_GLIBC=y' \
    'BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.18.7"' \
    'BR2_TARGET_ROOTFS_EXT2_4=y' \
    'BR2_INIT_BUSYBOX=y' \
    'BR2_TARGET_GENERIC_HOSTNAME="down-os"' \
    'BR2_TARGET_GENERIC_ISSUE="Welcome to DOWN OS"' \
    'BR2_ROOTFS_OVERLAY="$(BR2_EXTERNAL_DOWN_PATH)/board/qemu-aarch64/rootfs-overlay"' \
    'BR2_ROOTFS_POST_BUILD_SCRIPT="$(BR2_EXTERNAL_DOWN_PATH)/board/qemu-aarch64/post-build.sh"' \
    'BR2_ROOTFS_POST_SCRIPT_ARGS="qemu_aarch64_virt_defconfig"' \
    'BR2_PACKAGE_HOST_QEMU_SYSTEM_MODE=y' \
    'BR2_PACKAGE_DOWN_SYSTEM=y'; do
    grep -qxF "${cfg_line}" "${REPRO_OUT}/.config" || fail "Reproduced .config missing ${cfg_line}"
done
pass "down_qemu_aarch64_defconfig reproduced full .config accurately"

echo "=== ALL ${PASS_COUNT} MILESTONE 3.2 AUTOMATED CHECKS PASSED ==="
