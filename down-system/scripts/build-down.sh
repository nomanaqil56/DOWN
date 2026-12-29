#!/usr/bin/env bash
set -euo pipefail

CLEAN_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH="${CLEAN_PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOWN_SYSTEM_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OVERLAY_DIR="${DOWN_SYSTEM_DIR}/overlay"
OVERLAY_BIN="${OVERLAY_DIR}/usr/bin/down-info"
BUILDROOT_OUT="/home/down/DOWN-BUILDS/qemu-aarch64"
RUST_TARGET="aarch64-unknown-linux-gnu"
JOBS=6

CARGO_BIN_DIR="${CARGO_HOME:-${HOME}/.cargo}/bin"
if [ ! -x "${CARGO_BIN_DIR}/cargo" ] || [ ! -x "${CARGO_BIN_DIR}/rustc" ]; then
    echo "ERROR: Rust toolchain not found under ${CARGO_BIN_DIR}" >&2
    exit 1
fi

if [ ! -x "${BUILDROOT_OUT}/host/bin/aarch64-linux-gcc" ]; then
    echo "ERROR: ARM64 cross-compiler not found at ${BUILDROOT_OUT}/host/bin/aarch64-linux-gcc" >&2
    exit 1
fi

if [ ! -d "${BUILDROOT_OUT}/host/aarch64-buildroot-linux-gnu/sysroot" ]; then
    echo "ERROR: ARM64 sysroot not found at ${BUILDROOT_OUT}/host/aarch64-buildroot-linux-gnu/sysroot" >&2
    exit 1
fi

if [ ! -f "${BUILDROOT_OUT}/.config" ]; then
    echo "ERROR: Buildroot .config not found at ${BUILDROOT_OUT}/.config" >&2
    exit 1
fi

HOST_TARGET="$(PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" rustc -vV | awk '/^host:/ {print $2}')"

cd "${DOWN_SYSTEM_DIR}"

echo "[1/5] Running Rust unit tests (${HOST_TARGET})..."
PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo test \
    --target "${HOST_TARGET}"

echo "[2/5] Cross-compiling down-info (${RUST_TARGET}, release)..."
PATH="${CARGO_BIN_DIR}:${CLEAN_PATH}" cargo build \
    --release \
    --target "${RUST_TARGET}"

BUILT_BIN="${DOWN_SYSTEM_DIR}/target/${RUST_TARGET}/release/down-info"
if [ ! -f "${BUILT_BIN}" ]; then
    echo "ERROR: Built executable missing at ${BUILT_BIN}" >&2
    exit 1
fi

echo "[3/5] Validating ARM64 ELF executable and dynamic dependencies..."
FILE_DESC="$(file "${BUILT_BIN}")"
echo "  file: ${FILE_DESC}"
case "${FILE_DESC}" in
    *"ELF 64-bit"*"ARM aarch64"*"dynamically linked"*"/lib/ld-linux-aarch64.so.1"*)
        ;;
    *)
        echo "ERROR: Executable failed ARM64 dynamic ELF validation: ${FILE_DESC}" >&2
        exit 1
        ;;
esac
readelf -d "${BUILT_BIN}" | grep -E "NEEDED|FLAGS" || true

echo "[4/5] Installing down-info into Buildroot overlay (${OVERLAY_BIN})..."
install -d "${OVERLAY_DIR}/usr/bin"
install -m 0755 "${BUILT_BIN}" "${OVERLAY_BIN}"

echo "[5/5] Building Buildroot system (-j${JOBS})..."
make -C "${BUILDROOT_OUT}" -j"${JOBS}" BR2_JLEVEL="${JOBS}"

echo "SUCCESS: DOWN OS build completed."
echo "  Kernel : ${BUILDROOT_OUT}/images/Image"
echo "  RootFS : ${BUILDROOT_OUT}/images/rootfs.ext4"
echo "  Overlay: ${OVERLAY_BIN}"
