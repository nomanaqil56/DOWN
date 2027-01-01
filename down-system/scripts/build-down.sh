#!/usr/bin/env bash
set -euo pipefail

CLEAN_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH="${CLEAN_PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOWN_SYSTEM_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROJECT_ROOT="$(cd "${DOWN_SYSTEM_DIR}/.." && pwd)"
BR2_SOURCE_DIR="${PROJECT_ROOT}/buildroot/source"
BR2_EXTERNAL_DIR="${PROJECT_ROOT}/buildroot/down-external"
BUILDROOT_OUT="${DOWN_BUILDROOT_OUT:-${BUILDROOT_OUT:-${HOME}/DOWN-BUILDS/qemu-aarch64}}"
RUST_TARGET="aarch64-unknown-linux-gnu"
JOBS=6

echo "[1/9] Validating environment and paths..."
for req_dir in "${PROJECT_ROOT}" "${DOWN_SYSTEM_DIR}" "${BR2_SOURCE_DIR}" "${BR2_EXTERNAL_DIR}" "${BUILDROOT_OUT}"; do
    if [ ! -d "${req_dir}" ]; then
        echo "ERROR: Required directory missing: ${req_dir}" >&2
        exit 1
    fi
done

if [ ! -f "${BUILDROOT_OUT}/.config" ]; then
    echo "ERROR: Buildroot .config missing at ${BUILDROOT_OUT}/.config" >&2
    exit 1
fi

echo "[2/9] Validating Rust toolchain (${RUST_TARGET})..."
CARGO_BIN_DIR="${CARGO_HOME:-${HOME}/.cargo}/bin"
if [ ! -x "${CARGO_BIN_DIR}/cargo" ] || [ ! -x "${CARGO_BIN_DIR}/rustc" ]; then
    echo "ERROR: Rust toolchain not found under ${CARGO_BIN_DIR}" >&2
    exit 1
fi
RUST_SYSROOT="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" rustc --print sysroot)"
if [ ! -d "${RUST_SYSROOT}/lib/rustlib/${RUST_TARGET}" ]; then
    echo "ERROR: Rust target '${RUST_TARGET}' is not installed under ${RUST_SYSROOT}" >&2
    exit 1
fi
HOST_TARGET="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" rustc -vV | awk '/^host:/ {print $2}')"
echo "  rustc: $(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" rustc --version)"
echo "  cargo: $(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo --version)"

echo "[3/9] Validating Buildroot ARM64 cross-toolchain..."
if [ ! -x "${BUILDROOT_OUT}/host/bin/aarch64-linux-gcc" ] || [ ! -x "${BUILDROOT_OUT}/host/bin/aarch64-buildroot-linux-gnu-gcc" ]; then
    echo "ERROR: ARM64 cross-compiler not found under ${BUILDROOT_OUT}/host/bin" >&2
    exit 1
fi
SYSROOT_DIR="${BUILDROOT_OUT}/host/aarch64-buildroot-linux-gnu/sysroot"
if [ ! -e "${SYSROOT_DIR}/lib/libc.so.6" ]; then
    echo "ERROR: ARM64 glibc sysroot missing at ${SYSROOT_DIR}" >&2
    exit 1
fi

echo "[4/9] Validating BR2_EXTERNAL tree (${BR2_EXTERNAL_DIR})..."
for ext_file in \
    "${PROJECT_ROOT}/Cargo.toml" \
    "${PROJECT_ROOT}/Cargo.lock" \
    "${PROJECT_ROOT}/system/down-runtime/Cargo.toml" \
    "${PROJECT_ROOT}/system/down-logd/Cargo.toml" \
    "${PROJECT_ROOT}/system/down-svcmgr/Cargo.toml" \
    "${PROJECT_ROOT}/system/down-healthd/Cargo.toml" \
    "${BR2_EXTERNAL_DIR}/external.desc" \
    "${BR2_EXTERNAL_DIR}/Config.in" \
    "${BR2_EXTERNAL_DIR}/external.mk" \
    "${BR2_EXTERNAL_DIR}/configs/down_qemu_aarch64_defconfig" \
    "${BR2_EXTERNAL_DIR}/package/down-system/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-system/down-system.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-logd/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-logd/down-logd.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-svcmgr/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-svcmgr/down-svcmgr.mk" \
    "${BR2_EXTERNAL_DIR}/package/down-healthd/Config.in" \
    "${BR2_EXTERNAL_DIR}/package/down-healthd/down-healthd.mk" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/post-build.sh" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/usr/lib/os-release" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/logd.conf" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/healthd.conf" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/down/services/down-logd.service" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S15down-svcmgr" \
    "${BR2_EXTERNAL_DIR}/board/qemu-aarch64/rootfs-overlay/etc/init.d/S20down-healthd"; do
    if [ ! -f "${ext_file}" ]; then
        echo "ERROR: Missing BR2_EXTERNAL file: ${ext_file}" >&2
        exit 1
    fi
done

for req_pkg in BR2_PACKAGE_DOWN_SYSTEM BR2_PACKAGE_DOWN_LOGD BR2_PACKAGE_DOWN_SVCMGR BR2_PACKAGE_DOWN_HEALTHD; do
    if ! grep -q "^${req_pkg}=y$" "${BUILDROOT_OUT}/.config"; then
        echo "ERROR: ${req_pkg}=y is not enabled in ${BUILDROOT_OUT}/.config" >&2
        exit 1
    fi
done

echo "[5/9] Running fmt, Clippy, and Rust workspace unit tests (${HOST_TARGET})..."
(
    cd "${PROJECT_ROOT}"
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo fmt --all -- --check
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo clippy --workspace --offline --locked --all-targets -- -D warnings
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked --target "${HOST_TARGET}" -- --test-threads=1
    PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" RUSTFLAGS="-D warnings" cargo test --workspace --offline --locked --target "${HOST_TARGET}"
)

build_or_rebuild_br_pkg() {
    local pkg="$1"
    if compgen -G "${BUILDROOT_OUT}/build/${pkg}-*/.stamp_target_installed" > /dev/null; then
        make -C "${BUILDROOT_OUT}" \
            BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" \
            -j"${JOBS}" BR2_JLEVEL="${JOBS}" \
            "${pkg}-rebuild"
    else
        make -C "${BUILDROOT_OUT}" \
            BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" \
            -j"${JOBS}" BR2_JLEVEL="${JOBS}" \
            "${pkg}"
    fi
}

validate_arm64_elf() {
    local bin_path="$1"
    echo "  Validating ${bin_path}..."
    if [ ! -f "${bin_path}" ]; then
        echo "ERROR: Installed executable missing at ${bin_path}" >&2
        exit 1
    fi

    local file_desc
    file_desc="$(file "${bin_path}")"
    echo "  file: ${file_desc}"
    case "${file_desc}" in
        *"ELF 64-bit"*"ARM aarch64"*"dynamically linked"*"/lib/ld-linux-aarch64.so.1"*)
            ;;
        *)
            echo "ERROR: Executable failed ARM64 dynamic ELF validation: ${file_desc}" >&2
            exit 1
            ;;
    esac

    local dynamic_info
    dynamic_info="$(readelf -d "${bin_path}")"
    echo "${dynamic_info}" | grep -E "NEEDED|FLAGS" || true
    if ! echo "${dynamic_info}" | grep -q '\[libc\.so\.6\]'; then
        echo "ERROR: Executable is missing libc.so.6 dynamic dependency" >&2
        exit 1
    fi
    if ! echo "${dynamic_info}" | grep -q '\[libgcc_s\.so\.1\]'; then
        echo "ERROR: Executable is missing libgcc_s.so.1 dynamic dependency" >&2
        exit 1
    fi
}

echo "[6/9] Building down-system, down-logd, down-svcmgr, and down-healthd packages through Buildroot (-j${JOBS})..."
build_or_rebuild_br_pkg "down-system"
build_or_rebuild_br_pkg "down-logd"
build_or_rebuild_br_pkg "down-svcmgr"
build_or_rebuild_br_pkg "down-healthd"

echo "[7/9] Validating installed ARM64 ELF executables..."
validate_arm64_elf "${BUILDROOT_OUT}/target/usr/bin/down-info"
validate_arm64_elf "${BUILDROOT_OUT}/target/usr/bin/down-logd"
validate_arm64_elf "${BUILDROOT_OUT}/target/usr/bin/down-svcmgr"
validate_arm64_elf "${BUILDROOT_OUT}/target/usr/bin/down-healthd"

echo "[8/9] Building complete Buildroot root filesystem and images (-j${JOBS})..."
make -C "${BUILDROOT_OUT}" \
    BR2_EXTERNAL="${BR2_EXTERNAL_DIR}" \
    -j"${JOBS}" BR2_JLEVEL="${JOBS}"

KERNEL_IMG="${BUILDROOT_OUT}/images/Image"
ROOTFS_IMG="${BUILDROOT_OUT}/images/rootfs.ext4"
QEMU_SCRIPT="${BUILDROOT_OUT}/images/start-qemu.sh"

for img_artifact in "${KERNEL_IMG}" "${ROOTFS_IMG}" "${QEMU_SCRIPT}"; do
    if [ ! -e "${img_artifact}" ]; then
        echo "ERROR: Expected Buildroot output missing: ${img_artifact}" >&2
        exit 1
    fi
done

echo "[9/9] Verifying DOWN OS release metadata and down-info in ${ROOTFS_IMG}..."
DEBUGFS_BIN="$(command -v debugfs || true)"
if [ -z "${DEBUGFS_BIN}" ] && [ -x /sbin/debugfs ]; then
    DEBUGFS_BIN="/sbin/debugfs"
fi
if [ -z "${DEBUGFS_BIN}" ]; then
    echo "ERROR: debugfs not found in PATH or /sbin/debugfs" >&2
    exit 1
fi

verify_rootfs_executable() {
    local guest_path="$1"
    local bin_stat
    bin_stat="$("${DEBUGFS_BIN}" -R "stat ${guest_path}" "${ROOTFS_IMG}" 2>&1)"
    echo "  ${guest_path}:"
    echo "${bin_stat}" | grep -E "Type: regular|Mode:  0755|User:     0   Group:     0|Size:"
    echo "${bin_stat}" | grep -q "Type: regular" || { echo "ERROR: ${guest_path} is not a regular file in rootfs" >&2; exit 1; }
    echo "${bin_stat}" | grep -q "Mode:  0755" || { echo "ERROR: ${guest_path} does not have 0755 mode in rootfs" >&2; exit 1; }
}

verify_rootfs_executable "/usr/bin/down-info"
verify_rootfs_executable "/usr/bin/down-logd"
verify_rootfs_executable "/usr/bin/down-svcmgr"
verify_rootfs_executable "/usr/bin/down-healthd"
verify_rootfs_executable "/etc/init.d/S15down-svcmgr"
verify_rootfs_executable "/etc/init.d/S20down-healthd"

for cfg_file in "/etc/down/logd.conf" "/etc/down/healthd.conf" "/etc/down/services/down-logd.service"; do
    cfg_stat="$("${DEBUGFS_BIN}" -R "stat ${cfg_file}" "${ROOTFS_IMG}" 2>&1)"
    echo "  ${cfg_file}:"
    echo "${cfg_stat}" | grep -E "Type: regular|Mode:  0644|User:     0   Group:     0|Size:"
    echo "${cfg_stat}" | grep -q "Type: regular" || { echo "ERROR: ${cfg_file} is not a regular file in rootfs" >&2; exit 1; }
    echo "${cfg_stat}" | grep -q "Mode:  0644" || { echo "ERROR: ${cfg_file} mode != 0644 in rootfs" >&2; exit 1; }
    echo "${cfg_stat}" | grep -q "User:     0   Group:     0" || { echo "ERROR: ${cfg_file} owner != 0:0 in rootfs" >&2; exit 1; }
done

OSREL_STAT="$("${DEBUGFS_BIN}" -R "stat /usr/lib/os-release" "${ROOTFS_IMG}" 2>&1)"
echo "${OSREL_STAT}" | grep -q "Type: regular" || { echo "ERROR: /usr/lib/os-release is not a regular file in rootfs" >&2; exit 1; }
echo "${OSREL_STAT}" | grep -q "Mode:  0644" || { echo "ERROR: /usr/lib/os-release does not have 0644 mode in rootfs" >&2; exit 1; }

ETC_OSREL_STAT="$("${DEBUGFS_BIN}" -R "stat /etc/os-release" "${ROOTFS_IMG}" 2>&1)"
echo "${ETC_OSREL_STAT}" | grep -q "Type: symlink" || { echo "ERROR: /etc/os-release is not a symlink in rootfs" >&2; exit 1; }
echo "${ETC_OSREL_STAT}" | grep -q "../usr/lib/os-release" || { echo "ERROR: /etc/os-release does not point to ../usr/lib/os-release" >&2; exit 1; }

OSREL_CONTENT="$("${DEBUGFS_BIN}" -R "cat /usr/lib/os-release" "${ROOTFS_IMG}" 2>/dev/null)"
for expected in 'NAME="DOWN OS"' 'ID=down' 'PRETTY_NAME="DOWN OS"' 'VERSION_ID="0.1.0"' 'VERSION="0.1.0"' 'ID_LIKE=buildroot'; do
    if ! echo "${OSREL_CONTENT}" | grep -qxF "${expected}"; then
        echo "ERROR: /usr/lib/os-release missing expected line: ${expected}" >&2
        exit 1
    fi
done

FSTAB_CONTENT="$("${DEBUGFS_BIN}" -R "cat /etc/fstab" "${ROOTFS_IMG}" 2>/dev/null)"
if ! echo "${FSTAB_CONTENT}" | grep -qE '^cgroup2[[:space:]]+/sys/fs/cgroup[[:space:]]+cgroup2[[:space:]]+nosuid,nodev,noexec'; then
    echo "ERROR: /etc/fstab missing cgroup2 mount entry in ${ROOTFS_IMG}" >&2
    exit 1
fi

LOGD_CONF_CONTENT="$("${DEBUGFS_BIN}" -R "cat /etc/down/logd.conf" "${ROOTFS_IMG}" 2>/dev/null)"
for expected_logd in 'max_file_bytes=262144' 'backup_count=1' 'log_file_mode=0640'; do
    if ! echo "${LOGD_CONF_CONTENT}" | grep -qxF "${expected_logd}"; then
        echo "ERROR: /etc/down/logd.conf missing expected line: ${expected_logd}" >&2
        exit 1
    fi
done

echo "SUCCESS: DOWN OS build and rootfs verification completed (Milestone 3.2 + 3.3.2B + 3.3.3A + 3.3.3B + 3.3.3D)."
echo "  Kernel : ${KERNEL_IMG}"
echo "  RootFS : ${ROOTFS_IMG}"
echo "  QEMU   : ${QEMU_SCRIPT}"
