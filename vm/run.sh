#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# Runs as root inside an aarch64 qemu VM (Alpine linux-virt): builds t2-fp and the mock
# kernel modules, loads the fake TEE and the fake sensor device, and drives the real
# FocalTech HAL of the user's own firmware through bionic_translation.
#   SHARE=/host/fp sh $SHARE/vm/run.sh [t2-fp args]
# SHARE (a directory shared into the VM) holds:
#   $SHARE                 this repository
#   $SHARE/vendor-runtime  tools/titan2-vendor-runtime of titan2-tools
#   $SHARE/vm/tkcore       drivers/tee/tkcore of titan2-linux, branch fingerprint
#   $SHARE/vendor-root     a vendor root made by t2-vendor-setup from your own partitions
# BENCH=1: a kernel built from titan2-linux for the VM, with the modules built on the
# host in $SHARE/bench/mods; otherwise the modules are built in the VM against linux-virt.
set -eu
SHARE=${SHARE:-/host/fp}
W=/root/fp
rm -rf $W && cp -r $SHARE $W
echo "## modules"
if [ "${BENCH:-}" = 1 ]; then
	MODS=$SHARE/bench/mods
else
	MODS=$W/vm
	make -C $W/vm KDIR=/lib/modules/$(uname -r)/build 2>&1 | grep -E 'error|warning|LD \[M\]' || true
fi
for m in focaltech_fp_mock tkcore_mock_tz tkcore; do
	lsmod | grep -q "^$m " && { rmmod $m || echo "rmmod $m failed (keeping the loaded copy)"; }
done
for m in tkcore tkcore_mock_tz focaltech_fp_mock; do
	lsmod | grep -q "^$m " || insmod $MODS/$m.ko
done
lsmod | grep -E '^(tkcore|focaltech)'
ls -la /dev/tkcore* /dev/focaltech_fp
echo "## t2-fp"
make -C $W clean >/dev/null
make -C $W VENDOR_RUNTIME=$W/vendor-runtime t2-fp t2-fpd 2>&1 | grep -E 'error|warning' || true
ls -la $W/t2-fp
mkdir -p /etc/bionic_translation/cfg.d && cp $W/vendor-runtime/titan2-vendor.cfg /etc/bionic_translation/cfg.d/
export T2_VENDOR_ROOT=$SHARE/vendor-root
export BIONIC_LOG_LEVEL=${BIONIC_LOG_LEVEL:-2}
dmesg -C 2>/dev/null || true
set +e
# -B: the stand-alone bring-up mode (the HAL in this process, no t2-fpd)
timeout ${T2_FP_TIMEOUT:-120} $W/t2-fp -B "$@"
echo "## t2-fp exit $?"
echo "## dmesg"
dmesg | grep -E 'tkcore|focaltech|t2-fp' | tail -60
