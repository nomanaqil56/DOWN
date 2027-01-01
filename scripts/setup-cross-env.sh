#!/usr/bin/env bash
# Validates or exports the ARM64 Buildroot cross-compilation environment for DOWN OS.
# Source with `eval "$(./scripts/setup-cross-env.sh)"` or run directly to check readiness.
set -euo pipefail

OUT_DIR="${DOWN_BUILDROOT_OUT:-${BUILDROOT_OUT:-${HOME}/DOWN-BUILDS/qemu-aarch64}}"
CC="${OUT_DIR}/host/bin/aarch64-linux-gcc"
SYSROOT="${OUT_DIR}/host/aarch64-buildroot-linux-gnu/sysroot"

if [ ! -x "${CC}" ] || [ ! -e "${SYSROOT}/lib/libc.so.6" ]; then
    echo "ERROR: Valid ARM64 Buildroot toolchain/sysroot not found under '${OUT_DIR}'" >&2
    echo "HINT: Export BUILDROOT_OUT=/path/to/buildroot-output (or DOWN_BUILDROOT_OUT) before cross-compiling." >&2
    exit 1
fi

cat <<EOF
export BUILDROOT_OUT='${OUT_DIR}'
export DOWN_BUILDROOT_OUT='${OUT_DIR}'
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER='${CC}'
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C link-arg=--sysroot=${SYSROOT}'
EOF
