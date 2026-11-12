# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# Out-of-tree build for an aarch64 qemu VM (Alpine linux-virt):
#   tkcore.ko           the real tkcore core (copy of drivers/tee/tkcore of titan2-linux,
#                       branch fingerprint, in ./tkcore)
#   tkcore_mock_tz.ko   fake secure world behind it
#   focaltech_fp_mock.ko /dev/focaltech_fp without hardware
#   make KDIR=/lib/modules/$(uname -r)/build
KDIR ?= /lib/modules/$(shell uname -r)/build

ifneq ($(KERNELRELEASE),)
obj-m := tkcore.o tkcore_mock_tz.o focaltech_fp_mock.o
tkcore-y := tkcore/core/tee_core.o tkcore/core/tee_context.o tkcore/core/tee_session.o \
	tkcore/core/tee_shm.o tkcore/core/tee_supp_com.o tkcore/core/tee_sysfs.o \
	tkcore/core/tee_kernel_api.o tkcore/core/tee_wait_queue.o tkcore/core/tee_procfs.o \
	tkcore/core/plat.o tkcore/core/peridev.o
ccflags-y := -I$(src)/tkcore/include/linux -I$(src)/tkcore/include -I$(src)/tkcore \
	-I$(src)/tkcore/core -I$(src) \
	-DCONFIG_TRUSTKERNEL_TEE_SUPPORT_MODULE=1 -DCONFIG_TRUSTKERNEL_TEE_FP_SUPPORT=1
else
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
endif
