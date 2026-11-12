<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com> -->
# titan2-fingerprint: the Titan 2 fingerprint reader on mainline Linux

The FocalTech fingerprint sensor of the **Unihertz Titan 2** (MediaTek MT6878) on mainline
Linux with an Alpine/musl user space. The sensor is driven by the TrustKernel TEE, so the
closed parts stay closed and come from **your own phone**: the FocalTech HAL module and the
TrustKernel gatekeeper HAL are loaded in-process through
[bionic_translation](https://gitlab.com/android_translation_layer/bionic_translation), and the
TEE supplicant `teed` runs natively in a bionic chroot. On top sits an fprintd-compatible
D-Bus service, so `fprintd-*` tools and `pam_fprintd` work.

> **Status: work in progress, for developers.** On the phone the TEE client, the supplicant,
> both HALs and the start of an enrollment work, and the sensor answers its initialisation
> interrupts; a finger touch raises the interrupt and the HAL fetches the event, but the HAL
> does not start a capture yet, so enrollment and matching are not working yet
> (`t2-fp-touchtest` below collects what is needed).
>
> The setup below has been run on our phone step by step, but not yet end to end on a freshly
> installed phone; please report what differs. The D-Bus service, PAM
> path and screen-lock hook are tested on a PC against a simulated HAL.

## What is not here

No trusted applications, keys, HAL `.so` files, gatekeeper or keymaster data, firmware or
calibration data: nothing of the factory firmware is in this repository or in the package.
`files/vendor-files.txt` only **names** the files; `t2-vendor-setup` (titan2-vendor-runtime)
copies them from your own phone's partitions into `/var/lib/titan2-vendor` when you run it on
your device. Secrets the TEE keeps (secure storage, password handles) stay on your phone.

## Requirements

- **titan2-vendor-runtime** from [titan2-tools](https://github.com/Serlk/titan2-tools)
  (branch `main`, `tools/titan2-vendor-runtime`, Alpine package from
  `tools/aports/titan2-vendor-runtime`) and **bionic_translation** with the patches in
  `tools/titan2-vendor-runtime/patches/bionic_translation` of that repository.
- Kernel: [titan2-linux](https://github.com/Serlk/titan2-linux) branch `titan2` with the
  patches in `kernel/patches/` (`git am`; see [kernel/README.md](kernel/README.md)); config fragment
  `kernel/titan2-fingerprint.config`.
- The factory firmware V01.00.14 on the phone (its `system_a`, `system_ext_a`, `vendor_a`
  partitions are the source of the vendor root).

```
 t2-fp / t2-fpd (musl) ──bionic_translation──▶ fingerprint.focaltech.default.so (bionic)
      │            └────────────────────▶ gatekeeper.trustkernel.so (PIN → password handle → hw_auth_token_t)
      │                                   │ libteec            │ ioctl
      │                              /dev/tkcore_client   /dev/focaltech_fp
      │                                   │ tkcore             │ focaltech_fp (reset, IRQ)
      │                              tkcore ── FF-A ──▶ TrustKernel TEE (started by the preloader)
 t2-teed (OpenRC) ── chroot /var/lib/titan2-vendor ── teed ──▶ /dev/tkcore_admin (TA files, secure FS)
 t2-fprintd ── D-Bus net.reactivated.Fprint ──▶ fprintd tools, pam_fprintd, screen lockers
```

## Pieces

| file | role |
|---|---|
| `src/t2-fp.c` | CLI that loads the fingerprint and gatekeeper HALs in-process (`probe`, `pin set/verify/clear`, `enroll`, `auth`, `list`, `remove`) |
| `src/t2-fpd.c`, `openrc/t2-fpd` | the persistent HAL daemon (one HAL instance, a local socket for clients) |
| `src/t2-fprintd.c`, `src/t2-fpctl.c`, `dbus/`, `files/t2-fpd.conf`, `openrc/t2-fprintd` | fprintd-compatible D-Bus front end of t2-fpd and its client |
| `src/t2-fphal.[ch]` | HAL helpers shared by t2-fp and t2-fpd (on top of `t2-hal` of titan2-vendor-runtime) |
| `src/fake_hal.[ch]`, `src/bionic_stub.c` | simulated HAL (`t2-fpd -F`) for PC tests |
| `openrc/t2-teed` | the TrustKernel supplicant `teed` of the factory firmware in the bionic chroot |
| `files/vendor-files.txt`, `files/fingerprint.props` | drop-ins for t2-vendor-setup: the file names and properties the stack needs |
| `files/ff_config.json` | HAL configuration overrides for Linux (SPI1, poll events, no vndbinder); installed to `/usr/share/titan2-fingerprint/` — copy it into the HAL's data directory of the vendor root |
| `udev/90-titan2-fp.rules` | device permissions |
| `pam/README.pam` | how to use `pam_fprintd` with t2-fprintd |
| `hooks/screen-lock/` | optional fingerprint unlock for any screen locker with a GLib main loop ([README](hooks/screen-lock/README.md)) |
| `files/t2-fp-touchtest` | one-shot touch-interrupt test on the phone with a verdict (`vm/touchtest-dry.sh` is its PC dry run) |
| `vm/` | qemu harness: the real tkcore core with a fake secure world, a fake sensor device, the t2-fpd/t2-fprintd/PAM bench |
| `include/hardware/` | AOSP HAL headers (Apache-2.0) |
| `aports/titan2-fingerprint` | Alpine package |

## Build

```
git clone https://github.com/Serlk/titan2-tools ../titan2-tools   # VENDOR_RUNTIME default
make                    # needs bionic_translation-dev, dbus-dev
make FAKE_ONLY=1        # t2-fpd without libdl_bio (simulated HAL): PC tests
make dist               # tarball for aports/titan2-fingerprint, then abuild checksum
```

`VENDOR_RUNTIME=` points at another copy of titan2-vendor-runtime (the package build uses
the installed `/usr/share/titan2-vendor-runtime/src`). For an image built by titan2-tools'
`scripts/netroot-serve.sh`, `netroot/packages` lists what to install from the local apk
repository.

## On the phone

1. Kernel, modules and DTB from titan2-linux branch `titan2` with `kernel/patches/` and
   `kernel/titan2-fingerprint.config` (kernel/README.md).
2. `apk add titan2-fingerprint` (pulls titan2-vendor-runtime and bionic_translation).
3. Vendor root from your own partitions, e.g. mounted read-only under `/mnt/factory`:
   `t2-vendor-setup /mnt/factory` (uses every list in
   `/usr/share/titan2-vendor-runtime/files.d`).
4. `rc-service t2-teed start`; check `dmesg | grep -E 'ff-a|tkcore'`, `/dev/tkcore_*`,
   `/var/log/t2-teed.log`.
5. `t2-fp probe` (both HALs), `t2-fp pin set 1234` once (gatekeeper password handle in
   `/data/system/gatekeeper/0.key` of the vendor root), then `t2-fp enroll` (asks the PIN,
   verifies it against the pre-enroll challenge, enrolls with the signed token) and
   `t2-fp auth`. `-p PIN` / `T2_PIN` avoid the prompt; `-U` tries an unsigned token without
   gatekeeper; `-D` lists missing linker symbols instead of failing.
6. Daemons: `rc-service t2-fpd start; rc-service t2-fprintd start`, then `fprintd-list`,
   `fprintd-enroll`, `fprintd-verify` as usual.

Trusted enrollment works as on Android: the PIN itself is stored nowhere. The handle file
holds the secure user id, salt and HMAC; without it no new finger can be enrolled until
`pin set` creates a new handle (new SID). Authentication never involves gatekeeper.

### Touch test

`T2_PIN=PIN t2-fp-touchtest` (root, on the phone) runs an enrollment with a 10 s no-touch
baseline and a 40 s "TOUCH THE SENSOR NOW" window, collects dmesg, the HAL log, status
samples, pins and clocks into `/root/fp-touchtest-*` and prints a verdict (A: touch works …
F: enrollment did not start). Driver knobs used by it: `trace_ioctl=1` logs every ioctl,
`irq_trigger=` (0 device tree, 1 rising = default, 2 falling, 3 both),
`/sys/class/misc/focaltech_fp/status` shows the IRQ count and the live INT/RST levels, and
`echo 5 > /sys/class/misc/focaltech_fp/line_poll` samples the INT line every 5 ms.

## PC tests (no phone)

- `sh vm/fpd-test.sh` (root in an Alpine container or VM): t2-fpd with the simulated HAL,
  t2-fprintd, the real fprintd clients, pam_fprintd through `vm/pam-try.c`, daemon restarts.
- `dbus-run-session -- python3 hooks/screen-lock/test_t2_fp_unlock.py`: the unlock hook
  against a mock fprintd.
- `vm/run.sh` in an aarch64 qemu VM: the real tkcore core (`drivers/tee/tkcore` of the
  kernel branch) behind a fake secure world and a fake sensor device, driving the real HAL
  from a vendor root you built from your own partitions.

## How this project is made / affiliation

- This project is developed with the help of AI coding assistants (Anthropic Claude). Commits
  carry a `Co-Authored-By: Claude` trailer; every change is reviewed and tested on the device
  by the human maintainer (serlk), who is responsible for it.
- The driver ABI of `focaltech_fp` follows FocalTech's GPL driver family; the HAL, the
  trusted application and the TEE were not disassembled: the behaviour was learned from
  logs and runtime traces on the device.
- This project is not affiliated with Unihertz, MediaTek, FocalTech or TrustKernel.

## License

Copyright (c) 2026 serlk. GPL-2.0-or-later, see [LICENSE](LICENSE). Every file names its
license in an `SPDX-License-Identifier` line (or in `REUSE.toml`); the AOSP headers in
`include/hardware/` are Apache-2.0 ([LICENSES/](LICENSES/)).

## Related repositories

- [titan2-linux](https://github.com/Serlk/titan2-linux): the kernel, branch `titan2` (the mainline port). The optional camera, fingerprint and GNSS kernel parts are not in it: each lives as a patch series in `kernel/patches/` of its own repository below, applied with `git am` on `titan2`.
- [titan2-boot](https://github.com/Serlk/titan2-boot): the boot menu in `boot_a` (Android and Linux side by side).
- [titan2-tools](https://github.com/Serlk/titan2-tools): image builders, initramfs, network and disk root, modem, power and sensor services, and the shared `titan2-vendor-runtime`.
- [titan2-docs](https://github.com/Serlk/titan2-docs): documentation and hardware notes.
- [titan2-camera](https://github.com/Serlk/titan2-camera): cameras (libcamera patches, configuration, tests).
- [titan2-fingerprint](https://github.com/Serlk/titan2-fingerprint): the fingerprint reader (FocalTech sensor through the TEE).
- [titan2-gnss](https://github.com/Serlk/titan2-gnss): GNSS (navigation daemon, GPS HAL bridge, EPO assistance data).
- [titan2-android](https://github.com/Serlk/titan2-android): Android builds for the Titan 2.

Licensing: [LICENSE](LICENSE) (GPL-2.0), per-file details in [LICENSING.md](LICENSING.md).
