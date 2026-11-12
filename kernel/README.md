<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com> -->
# Kernel part

The kernel side of the fingerprint reader is in
[titan2-linux](https://github.com/Serlk/titan2-linux), branch `fingerprint` (a series on top
of the mainline port in branch `titan2`):

- `drivers/tee/tkcore`: the TrustKernel TEE client (GPL-2.0 port of the driver in MediaTek's
  public kernel sources), FF-A transport to the TEE that the preloader starts;
- `drivers/input/misc/focaltech_fp.[ch]`: the FocalTech sensor control device
  (`/dev/focaltech_fp`: reset, power, IRQ; sysfs `status`, `screen`, `line_poll`);
- a small quirk in `drivers/firmware/arm_ffa` that the TEE needs;
- device-tree nodes: the sensor, SPI1 left to the TEE, the TEE reserved memory, pins.

`titan2-fingerprint.config` in this directory is the kernel config fragment for these
options (on top of titan2-tools' `configs/mainline-titan2.config`).
