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

if [ -f "${TARGET_DIR}/usr/bin/down-svcmgr" ]; then
	chmod 0755 "${TARGET_DIR}/usr/bin/down-svcmgr"
fi

if [ -f "${TARGET_DIR}/usr/bin/down-healthd" ]; then
	chmod 0755 "${TARGET_DIR}/usr/bin/down-healthd"
fi

if [ -f "${TARGET_DIR}/etc/init.d/S15down-svcmgr" ]; then
	chmod 0755 "${TARGET_DIR}/etc/init.d/S15down-svcmgr"
fi

if [ -f "${TARGET_DIR}/etc/init.d/S20down-healthd" ]; then
	chmod 0755 "${TARGET_DIR}/etc/init.d/S20down-healthd"
fi

if [ -d "${TARGET_DIR}/etc/down" ]; then
	chmod 0755 "${TARGET_DIR}/etc/down"
fi

if [ -f "${TARGET_DIR}/etc/down/logd.conf" ]; then
	chmod 0644 "${TARGET_DIR}/etc/down/logd.conf"
fi

if [ -f "${TARGET_DIR}/etc/down/healthd.conf" ]; then
	chmod 0644 "${TARGET_DIR}/etc/down/healthd.conf"
fi

if [ -d "${TARGET_DIR}/etc/down/services" ]; then
	chmod 0755 "${TARGET_DIR}/etc/down/services"
	for unit in "${TARGET_DIR}/etc/down/services/"*.service; do
		if [ -f "${unit}" ]; then
			chmod 0644 "${unit}"
		fi
	done
fi

# Mount unified cgroup v2 at /sys/fs/cgroup during BusyBox sysinit (`mount -a`) before rcS.
if [ -f "${TARGET_DIR}/etc/fstab" ]; then
	chmod 0644 "${TARGET_DIR}/etc/fstab"
	if ! grep -q '^cgroup2[[:space:]]' "${TARGET_DIR}/etc/fstab"; then
		printf 'cgroup2\t\t/sys/fs/cgroup\tcgroup2\tnosuid,nodev,noexec\t0\t0\n' >> "${TARGET_DIR}/etc/fstab"
	fi
fi
