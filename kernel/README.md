<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com> -->
# Kernel part of the Titan 2 fingerprint support

The kernel side of the fingerprint reader is a patch series (`patches/`) against the mainline port of
[titan2-linux](https://github.com/Serlk/titan2-linux), branch `titan2`:

- `drivers/tee/tkcore`: the TrustKernel TEE client (GPL-2.0 port of the driver in MediaTek's
  public kernel sources), FF-A transport to the TEE that the preloader starts;
- `drivers/input/misc/focaltech_fp.[ch]`: the FocalTech sensor control device
  (`/dev/focaltech_fp`: reset, power, IRQ; sysfs `status`, `screen`, `line_poll`);
- a small quirk in `drivers/firmware/arm_ffa` that the TEE needs;
- device-tree nodes: the sensor, SPI1 left to the TEE, the TEE reserved memory, pins.

This directory:

- `patches/`: the series as `git format-patch` files (7 patches):
  - `0001-tee-Add-the-TrustKernel-tkcore-driver.patch`
  - `0002-tee-tkcore-Add-SPDX-license-identifiers.patch`
  - `0003-firmware-arm_ffa-Optionally-declare-the-negotiated-v.patch`
  - `0004-Input-Add-a-FocalTech-fingerprint-sensor-control-dri.patch`
  - `0005-arm64-dts-mediatek-mt6878-titan2-Add-the-fingerprint.patch`
  - `0006-Input-focaltech_fp-Session-wakeup-and-power-down-fix.patch`
  - `0007-arm64-dts-mediatek-mt6878-titan2-Fingerprint-INT-pin.patch`
- `titan2-fingerprint.config`: the kernel config fragment with these options.

## Building

The kernel code of this part lives only here, as a patch series; titan2-linux itself carries
only the base port. The commands assume `titan2-tools` and this repository are cloned side by
side and run in the root of `titan2-tools`, whose `scripts/build-mainline.sh` builds the kernel
(titan2-docs: `docs/BUILD-LINUX.md`).

**The patches** of this directory go on top of the branch `titan2` of
https://github.com/Serlk/titan2-linux:

    git clone -b titan2 https://github.com/Serlk/titan2-linux linux
    cd linux
    git checkout -b titan2-local 8c61a1b594a6f01c75efd5f8c4318f8ec416ae62
    # git am records a committer: if git has no identity on this PC yet, set one for this tree
    git config user.email >/dev/null || git config user.email builder@localhost
    git config user.name >/dev/null || git config user.name "titan2 builder"
    git am ../../titan2-fingerprint/kernel/patches/*.patch
    cd ..

The series was made with `git format-patch` on `titan2` commit `8c61a1b594a6f01c75efd5f8c4318f8ec416ae62` (the `git checkout` line
above). A newer `titan2` usually takes it as well (`git checkout -b titan2-local titan2`); if
`git am` stops, use the base commit. The series of titan2-camera, titan2-fingerprint and
titan2-gnss touch different hunks and can be applied one after another on the same tree (tested
in the order camera, fingerprint, gnss).

**The config fragment** `titan2-fingerprint.config` is merged after the base config
(`configs/mainline-titan2.config` of titan2-tools) by `scripts/build-mainline.sh`:

    SRC=linux FRAGMENTS=../titan2-fingerprint/kernel/titan2-fingerprint.config scripts/build-mainline.sh

`FRAGMENTS` takes several files separated by spaces (a later value of a symbol wins, as in the
kernel's `scripts/kconfig/merge_config.sh`), e.g. all three optional parts:

    FRAGMENTS="../titan2-camera/kernel/titan2-camera.config ../titan2-fingerprint/kernel/titan2-fingerprint.config ../titan2-gnss/kernel/titan2-gnss.config" \
        SRC=linux scripts/build-mainline.sh

Without the matching patches the symbols of the fragment have no Kconfig entry and the kernel
build drops them silently.
