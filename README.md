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

> **Status: work in progress, for developers.** On the phone the TEE client, the supplicant
> and both HALs work, and with bionic_translation 0007 (a bionic library's `sem_getvalue`)
> a touch reaches the HAL: enrollment completes and enrolled fingers match. Two problems
> seen on the phone with one HAL session per command (some sessions failed to bring the
> sensor up, and the match rate was low) led to the current design: `t2-fpd` keeps one HAL
> session per boot, one authentication runs across all touches, and the sensor's lockout is
> handled as the HAL keeps it. `t2-fpd` runs on the phone with bionic_translation 0008. On
> 26.11.2026 a desktop's lock screen on the PAM services of `titan2-fingerprint-pam` unlocked
> the phone with the PIN and with the finger, with the panel on and **with the panel off** (the
> phone asleep, a touch wakes and unlocks it; [Screen-off unlock](#screen-off-unlock)). Still
> to be done on the phone: the counted acceptance runs (`t2-fp-screenofftest`,
> `t2-fp-sessiontest`, `t2-fp-matchtest -A`) and the remaining checks in
> [docs/lock-screen.md](docs/lock-screen.md); the battery cost of the screen-off unlock is not
> measured.
>
> The setup below has been run on our phone step by step, but not yet end to end on a freshly
> installed phone; please report what differs.

## What is not here

No trusted applications, keys, HAL `.so` files, gatekeeper or keymaster data, firmware or
calibration data: nothing of the factory firmware is in this repository or in the package.
`files/vendor-files.txt` only **names** the files; `t2-vendor-setup` (titan2-vendor-runtime)
copies them from your own phone's partitions into `/var/lib/titan2-vendor` when you run it on
your device. Secrets the TEE keeps (secure storage, password handles) stay on your phone.

## Requirements

- **titan2-vendor-runtime** from [titan2-tools](https://github.com/Serlk/titan2-tools)
  (branch `main`, `tools/titan2-vendor-runtime`, Alpine package from
  `tools/aports/titan2-vendor-runtime`) and **bionic_translation** with the patches
  0001-0008 in `tools/titan2-vendor-runtime/patches/bionic_translation` of that repository,
  built as `bionic_translation-0_git20260317-r108` (the package pins exactly this release).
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
| `src/t2-fpd.c`, `openrc/t2-fpd` | the HAL daemon: one HAL session per boot, requests on a local socket, the authentication session and the lockout (below) |
| `src/t2-fp.c` | CLI client of t2-fpd (`probe`, `pin set/verify/clear`, `enroll`, `auth`, `list`, `remove`, `status`, `cancel`, `screen 0\|1`); `t2-fp -B` is the stand-alone bring-up mode with the HALs in its own process |
| `src/t2-fprintd.c`, `src/t2-fpctl.c`, `dbus/`, `files/t2-fpd.conf`, `openrc/t2-fprintd` | fprintd-compatible D-Bus front end of t2-fpd and its client |
| `src/t2-haptic.c` | `t2-haptic ON[,OFF,ON...]` (ms): the vibration motor through FF_RUMBLE on the `regulator-haptic` input device, for tests and scripts |
| `src/t2-fphal.[ch]` | HAL helpers shared by t2-fp and t2-fpd (on top of `t2-hal` of titan2-vendor-runtime) |
| `src/fake_hal.[ch]`, `src/bionic_stub.c` | simulated HAL (`t2-fpd -F`) for PC tests |
| `openrc/t2-teed` | the TrustKernel supplicant `teed` of the factory firmware in the bionic chroot |
| `files/vendor-files.txt`, `files/fingerprint.props` | drop-ins for t2-vendor-setup: the file names and properties the stack needs |
| `files/ff_config.json`, `files/t2-fp-debuglog` | HAL configuration override with diagnostic log levels only (sensor-data and image dumps off); `t2-fp-debuglog on\|off\|status` installs it at `/data/vendor/focaltech/ff_config.json`, where the HAL reads it at its start, or removes it, and restarts t2-fpd |
| `udev/90-titan2-fp.rules` | device permissions |
| `pam/` | `pam_t2fp.so` + `t2-fp-pam-helper` and the lock screen stacks `t2-lockscreen`, `t2-lockscreen-fingerprint`, `passwd` (subpackage `titan2-fingerprint-pam`); [README.pam](pam/README.pam): the stacks, the migration and `pam_fprintd` with t2-fprintd for other services |
| `docs/lock-screen.md` | how a screen locker uses the PIN and fingerprint services (the GNOME/KDE model) |
| `hooks/screen-lock/` | optional fingerprint unlock for any screen locker with a GLib main loop ([README](hooks/screen-lock/README.md)) |
| `files/t2-fp-touchtest` | touch chain test on the phone: each interrupt of the touch window followed from the IRQ to the HAL's result, with a verdict (`vm/touchtest-dry.sh` is its PC dry run) |
| `src/t2-fp-semtest.c`, `src/semtest-module.c` | loader check without sensor or TEE: which object provides each `sem_*` import of a bionic library, and whether the counts agree |
| `files/t2-fp-sessiontest`, `files/t2-fp-matchtest` | phone acceptance of the one-session daemon, and match measurements / the acceptance of the open session (`-A`); `vm/sessiontest-dry.sh`, `vm/matchtest-dry.sh` are their PC dry runs |
| `files/t2-fp-screenofftest` | phone acceptance of the screen-off unlock (`vm/screenofftest-dry.sh` is its PC dry run) |
| `vm/` | qemu harness: the real tkcore core with a fake secure world, a fake sensor device, the t2-fpd/t2-fprintd/PAM bench |
| `include/hardware/` | AOSP HAL headers (Apache-2.0) |
| `aports/titan2-fingerprint` | Alpine package |

## Build

```
git clone https://github.com/Serlk/titan2-tools ../titan2-tools   # VENDOR_RUNTIME default
make                    # needs bionic_translation-dev, dbus-dev, linux-pam-dev, linux-headers
make FAKE_ONLY=1        # t2-fpd and t2-fp without libdl_bio (simulated HAL): PC tests
make dist               # tarball for aports/titan2-fingerprint, then abuild checksum
```

`VENDOR_RUNTIME=` points at another copy of titan2-vendor-runtime (the package build uses
the installed `/usr/share/titan2-vendor-runtime/src`). For an image built by titan2-tools'
`scripts/netroot-serve.sh`, `netroot/packages` lists what to install from the local apk
repository.

## On the phone

1. Kernel, modules and DTB from titan2-linux branch `titan2` with `kernel/patches/` and
   `kernel/titan2-fingerprint.config` (kernel/README.md).
2. `apk add titan2-fingerprint` (pulls titan2-vendor-runtime and bionic_translation);
   `titan2-fingerprint-pam` for the lock screen stacks (it replaces `/etc/pam.d/passwd`,
   see pam/README.pam).
3. Vendor root from your own partitions, e.g. mounted read-only under `/mnt/factory`:
   `t2-vendor-setup /mnt/factory` (uses every list in
   `/usr/share/titan2-vendor-runtime/files.d`).
4. `rc-service t2-teed start`; check `dmesg | grep -E 'ff-a|tkcore'`, `/dev/tkcore_*`,
   `/var/log/t2-teed.log`.
5. `t2-fp-semtest` (any user): all seven `provider: sem_...` lines must name
   `libpthread_bio.so.0`, last line `PASSED`. Keep its output before and after a package
   upgrade.
6. `rc-service t2-fpd start` (it opens the HAL once and keeps it), then `t2-fp probe`,
   `t2-fp pin set 1234` once (gatekeeper password handle in `/data/system/gatekeeper/0.key`
   of the vendor root), `t2-fp enroll` (asks the PIN, verifies it against the pre-enroll
   challenge, enrolls with the signed token) and `t2-fp auth`. `-p PIN` / `T2_PIN` avoid the
   prompt; `-T` time-stamps every line; `t2-fp status` shows the daemon's state. Exit codes
   of `auth`: 0 match, 3 no touch, 4 touches without a match, 6 no daemon, 7 the daemon keeps
   the HAL closed until the next boot, 8 timed lockout, 9 PIN required.
7. `rc-service t2-fprintd start`, then `fprintd-list`, `fprintd-enroll`, `fprintd-verify` as
   usual.

Trusted enrollment works as on Android: the PIN itself is stored nowhere. The handle file
holds the secure user id, salt and HMAC; without it no new finger can be enrolled until
`pin set` creates a new handle (new SID). Authentication never involves gatekeeper.

### One HAL session per boot

`t2-fpd` opens the HAL once after boot (driver init, power-up, trusted application, active
group) and keeps it open. Enroll, authenticate, remove, enumerate and the PIN commands are
requests on its socket (`/run/t2-fpd/hal.sock`) and end with a cancel inside that session;
the sensor is not powered down between them, nor on panel off/on (only the driver's
`screen` attribute is written) or suspend. The HAL is closed only when the daemon stops
(`closed-manual` in `/run/t2-fpd/state`). A daemon starting again waits until the driver
reports the supply off for 1 s (`-w`); after a crash or a lost HAL 30 s (`-W`), at most 3
times per boot (`-M`), then the HAL stays closed until the reboot (`rm /run/t2-fpd/state`
forgets the count). An operation the HAL cancels by itself is logged and counted
(`unasked_cancel`), and the session is kept.

### Authentication session

One `auth` request is one `authenticate()` for all touches. The HAL rescans within a touch
by itself and reports each touch once; after a touch without a match the session stays open.
Per touch `t2-fp auth` prints `touch N: MATCH fid F`, `no match, try again`, `no match
(insufficient), try again` or `no verdict (too fast), try again: not a failed attempt`, then
`auth over: ...`. `-t SEC` is the session's time limit (default 30, 0 = none), `-N N` ends it
after N touches without a match. A session's time limit runs on CLOCK_BOOTTIME (time asleep
counts). When the panel goes off during a session, the default (`-X hold`) changes nothing:
the HAL keeps seeing the panel on while the authentication is armed (next section). With
`-X report` t2-fpd cancels, hands the panel state to the driver, waits until the HAL has taken
that event and starts the authentication again `-o` ms later (20; `-O 0` turns the restart
off). The fprintd front end keeps the same session across fprintd's
`VerifyStop`/`VerifyStart` and also across `Release` and a claimer that leaves the bus (a
`VerifyStart` for the same user and finger within 3 s takes the running authentication
over), so pam_fprintd's `max-tries` and a locker's back-to-back conversations run in one
sensor session.

### Screen-off unlock

With the panel off the phone sleeps while the lock screen's fingerprint conversation stays
armed; a touch wakes the phone (the sensor interrupt is a wake-up source, t2-powerd keeps the
system up for 10 s after a `focaltech_fp-irq` wake-up), a match unlocks, and the panel comes
on; a failed touch leaves it dark.

- **Hold mode** (`-X hold`, the default since package 0.5): t2-fpd tells the HAL "panel on"
  for as long as an authentication is armed and the real state when it ends (`screen-mode
  report|hold` on the socket, `screen_mode=` and `hal_screen=` in `t2-fp status`). It is
  required on this phone: with `-X report` (the panel state at once) no touch reached the HAL
  with the panel off. Verified on the phone on 26.11.2026: `touch 3: match fid ... panel off`,
  then `panel on requested from t2-powerd (match with the panel off)`, then `authentication
  over: match ... after 3 touch(es)` in `/var/log/t2-fpd.log`.
- **The panel**: on a match with the panel off t2-fpd sends `wake-screen fingerprint` to
  t2-powerd (titan2-tools `tools/powerd`) at once; t2-powerd runs its screen-on hook and
  reports the panel on. The lock screen only unlocks.
- **Haptics** are left to the desktop; `t2-haptic 30` (match) and `t2-haptic 40,60,40` (no
  match) are there for tests.
- **Log**: every line of t2-fpd ends with `[m MONOTONIC b BOOTTIME]`; t2-powerd's `suspend`,
  `wake CLASS SOURCES` and `maintenance` events are logged with the running operation and the
  driver's `irq_count hold_irq hold_hal`, and so are the session start, every touch (with the
  panel state) and its end.
- Kernel: no change (the IRQ is wake-enabled; the driver holds a 2 s `focaltech_fp-irq`
  wake-up per interrupt and the HAL's `focaltech_fp-hal`).

How a lock screen uses it: [docs/lock-screen.md](docs/lock-screen.md) section 3.5. Not done
yet: the 20-attempt `t2-fp-screenofftest` run, and the battery cost of hold mode is not
measured.

### Lockout

The HAL's failure count lives in the HAL process only: it counts failed touches, a match
resets it, and at every 5th failure it announces a lockout. `t2-fpd` mirrors the count and:

- **timed** (5 and 10 failures): cancels the authentication, refuses new ones with
  `err lockout SEC` until the HAL reports the lockout cleared (30 s); `t2-fp` exits 8;
- **PIN required** at 15 failures since the last match (`-Q`): `t2-fp` exits 9, the D-Bus
  front end signals `io.github.Serlk.Titan2.Fprint.Lockout(s kind, u seconds)` with kind
  `pin`;
- **the PIN** (`t2-fp pin verify`, or `ResetLockout(s pin)` on the D-Bus device object,
  which the lock screen PAM stack calls after a right PIN) ends it: gatekeeper verifies the
  PIN, and the daemon closes the HAL and starts itself again, so the new HAL counts from 0;
- a lockout or the PIN requirement survives a crash or an operator restart of the daemon
  (`/run/t2-fpd/lockout`).

The test scripts never count a lockout as an attempt: they wait timed lockouts out and use
`T2_PIN` only for the PIN requirement.

### Tests on the phone

- `T2_PIN=PIN t2-fp-touchtest` (root) runs an enrollment in the stand-alone mode with a
  10 s no-touch baseline and a 40 s "TOUCH THE SENSOR NOW" window, collects dmesg, the HAL
  log, status samples, pins and clocks into `/root/fp-touchtest-*`, follows each interrupt of
  the touch window through its stages (`chain.txt`: IRQ, event mask read by the HAL, worker
  woke, finger touched, image ready, result) and prints a verdict (A touch handled; B1 bit
  read but the worker never woke, B1s with a failed semaphore check; B2 interrupt not
  fetched; B3 worker woke, no answer from the sensor side; C line moves without IRQ; D/E
  line never moves; F enrollment did not start). Driver knobs used by it: `trace_ioctl=1`,
  `irq_trigger=` (0 device tree, 1 rising = default, 2 falling, 3 both),
  `/sys/class/misc/focaltech_fp/status` (IRQ counts, live INT/RST levels, `irq_fetched`,
  supply-off times), `irq_log`, and `echo 5 > /sys/class/misc/focaltech_fp/line_poll`.
- `T2_PIN=PIN t2-fp-sessiontest` (root): 20 authentications with a panel off/on after the
  5th and a suspend after the 10th, 5 enroll-then-cancel cycles and 5 daemon restarts;
  PASS/FAIL per criterion (no failed sensor set-up in the kernel log, one driver init per
  boot).
- `[T2_PIN=PIN] t2-fp-matchtest` (root): 10 authentications with the diagnostic levels on;
  per touch quality, area and score against the HAL's thresholds, template and calibration
  saves. `-A`: 20 unlock attempts with up to 3 touches each; PASS when at least 65 % of the
  touches match within the touch, 18 of 20 attempts unlock, no failed sensor set-up and at
  least one template save.
- `[T2_PIN=PIN] nohup t2-fp-screenofftest -y >/root/so.out 2>&1 &` (root, started detached:
  close SSH and unplug USB, both keep the phone awake): 20 attempts of panel off, sleep, one
  or two touches, guided by vibration only (three short buzzes: touch now; one: unlocked; two:
  touch again). Per attempt: suspended or not, the screen-event order, the touch of the match,
  the interrupt-to-HAL delay (`irq_log`), touch to verdict and to panel on; PASS when 17 of 20
  unlock within 2 touches and 15 of 20 suspended, every attempt in order with the device event
  within 200 ms, and the panel within 1 s of a first-image match. Results in
  `/root/fp-screenofftest-*/summary.txt`.

## PC tests (no phone)

- `sh vm/fpd-test.sh` (root in an Alpine container or VM): t2-fpd with the simulated HAL,
  t2-fprintd, the real fprintd clients, pam_fprintd through `vm/pam-try.c`, daemon restarts.
- `dbus-run-session -- python3 hooks/screen-lock/test_t2_fp_unlock.py`: the unlock hook
  against a mock fprintd.
- `sh vm/auth-session-dry.sh`: t2-fpd (simulated HAL with the lockout) and t2-fp: one
  authentication across touches, time and touch limits, the lockouts, the PIN restart, the
  panel-off restart.
- `dbus-run-session -- sh vm/fprintd-session-dry.sh`: the lock screen path (hook, t2-fprintd,
  t2-fpd): one authentication for three touches, the lockout signal, ResetLockout, a killed
  claimer (its authentication parked for the next client, cancelled after 3 s), two
  conversations in one authentication.
- `sh vm/screenoff-dry.sh`: t2-fpd against a fake t2-powerd: the time stamps, suspend and
  wake logging, an armed session with the panel off and no limit, `wake-screen` on a match
  with the panel off, report and hold modes.
- `sh vm/screenofftest-dry.sh [pass]`: `t2-fp-screenofftest` against fakes (the exact counts
  of four mixed attempts, or a passing run).
- `dbus-run-session -- sh vm/pam-stack-dry.sh`: the shipped PAM stacks with `pam_t2fp.so`
  (faillock steps with scaled times, the sensor reset after a right PIN, the PIN sync of
  `passwd`, the root part in `unshare -r`).
- `sh vm/sessiontest-dry.sh ok|crc|reinit`, `sh vm/matchtest-dry.sh [accept|accept-pass|accept-pin]`,
  `sh vm/touchtest-dry.sh A|B1|B1s|B2|B3|C|D|E|F|S`: the phone test scripts against fakes.

The dry runs build from this checkout (`VENDOR_RUNTIME` as for `make`) and need a short
`TMPDIR` (unix socket paths), e.g. `TMPDIR=/tmp`.
- `vm/run.sh` in an aarch64 qemu VM: the real tkcore core (`drivers/tee/tkcore` of the
  kernel branch) behind a fake secure world and a fake sensor device, driving the real HAL
  from a vendor root you built from your own partitions.

## How this project is made / affiliation

- This project is developed with the help of AI coding assistants (Anthropic Claude). Commits
  carry a `Co-Authored-By: Claude` trailer; every change is reviewed and tested on the device
  by the human maintainer (serlk), who is responsible for it.
- The driver ABI of `focaltech_fp` follows FocalTech's GPL driver family. The rest was
  written from logs and runtime traces on the device and from clean-room behavioural
  descriptions of the HAL (its session, lockout and configuration behaviour); no code of the
  HAL, the trusted application or the TEE is reproduced or included.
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
