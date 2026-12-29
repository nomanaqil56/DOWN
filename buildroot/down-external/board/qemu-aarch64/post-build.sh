#!/bin/sh
set -eu

TARGET_DIR="$1"

# Normalize permissions when rootfs overlay or build files originate on WSL DrvFs
if [ -f "${TARGET_DIR}/usr/lib/os-release" ]; then
	chmod 0644 "${TARGET_DIR}/usr/lib/os-release"
	ln -snf ../usr/lib/os-release "${TARGET_DIR}/etc/os-release"
fi

if [ -f "${TARGET_DIR}/usr/bin/down-info" ]; then
	chmod 0755 "${TARGET_DIR}/usr/bin/down-info"
fi

if [ -f "${TARGET_DIR}/usr/bin/down-logd" ]; then
	chmod 0755 "${TARGET_DIR}/usr/bin/down-logd"
fi
