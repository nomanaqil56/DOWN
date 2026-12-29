#!/bin/sh
set -eu

TARGET_DIR="$1"
if [ -f "${TARGET_DIR}/usr/bin/down-info" ]; then
    chmod 0755 "${TARGET_DIR}/usr/bin/down-info"
fi
