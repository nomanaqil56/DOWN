#!/usr/bin/env bash
set -euo pipefail

# Parameterized ARM64 GCC + sysroot wrapper invoked by Cargo `.cargo/config.toml`.
# Override toolchain location via DOWN_BUILDROOT_OUT or BUILDROOT_OUT.
OUT_DIR="${DOWN_BUILDROOT_OUT:-${BUILDROOT_OUT:-${HOME}/DOWN-BUILDS/qemu-aarch64}}"
CC="${OUT_DIR}/host/bin/aarch64-linux-gcc"
SYSROOT="${OUT_DIR}/host/aarch64-buildroot-linux-gnu/sysroot"

if [ ! -d "${OUT_DIR}" ]; then
    echo "ERROR: Buildroot output directory not found: '${OUT_DIR}'" >&2
    echo "HINT: Set DOWN_BUILDROOT_OUT or BUILDROOT_OUT (e.g. export BUILDROOT_OUT=/path/to/qemu-aarch64)." >&2
    exit 1
fi

if [ ! -x "${CC}" ]; then
    echo "ERROR: ARM64 cross-compiler not found or not executable: '${CC}'" >&2
    echo "HINT: Verify Buildroot host toolchain under '${OUT_DIR}/host/bin' or set BUILDROOT_OUT." >&2
    exit 1
fi

if [ ! -d "${SYSROOT}" ] || [ ! -e "${SYSROOT}/lib/libc.so.6" ]; then
    echo "ERROR: ARM64 glibc sysroot missing or incomplete: '${SYSROOT}'" >&2
    echo "HINT: Complete Buildroot toolchain build under '${OUT_DIR}' or set BUILDROOT_OUT." >&2
    exit 1
fi

exec "${CC}" "--sysroot=${SYSROOT}" "$@"
