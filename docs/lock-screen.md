<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com> -->
# PIN and fingerprint on a lock screen

How a screen locker on the Titan 2 uses the PIN and the fingerprint sensor through the PAM
services of `titan2-fingerprint-pam`. Nothing here depends on a particular desktop: it is the
same model GNOME, KDE and the phone shells use, and the locker side is plain PAM plus, if
wanted, one D-Bus signal. The system side is described in [pam/README.pam](../pam/README.pam).

## 1. The model

| environment | password / PIN | fingerprint |
|---|---|---|
| GNOME Shell (GDM) | PAM service `gdm-password` | separate PAM service `gdm-fingerprint` (pam_fprintd), in parallel |
| KDE kscreenlocker | PAM service `kde` | separate PAM service `kde-fingerprint`, in parallel |
| Phosh, Plasma Mobile | PIN = the account password (digits), through PAM | Plasma Mobile: as KDE |

Rules that follow from it:

1. **One secret: the account password.** The "PIN" is an account password made of digits.
   Only PAM checks it (`pam_authenticate`); the locker keeps no PIN store of its own.
2. **The fingerprint is a separate PAM conversation, in parallel with the PIN entry**, through
   `pam_fprintd` (the standard fprintd D-Bus API under it is served by `t2-fprintd`).
3. **Attempt limits and pauses are PAM's** (`pam_faillock`), not the locker's. The locker only
   shows PAM's messages.
4. **A PIN change goes through PAM** (the `passwd` service), never by writing a hash.
5. What is specific to this phone (the sensor's own lockout after failed touches, ending it
   with the PIN) is done by the system side in the PAM stacks. The locker may listen to one
   D-Bus signal to show a precise text (section 3.4).

## 2. PIN: the `t2-lockscreen` service

- Service `/etc/pam.d/t2-lockscreen`; the user is the session owner.
- Run the conversation **in a separate helper process** (as kcheckpass or unix_chkpwd do): the
  UI does not block, the helper can be killed, and its crash does not take the locker down.
  The helper gets the PIN on a pipe (stdin), never in argv or the environment, and wipes it
  after the call.
- The conversation function answers `PAM_PROMPT_ECHO_OFF` with the entered string and shows
  `PAM_TEXT_INFO` / `PAM_ERROR_MSG` below the field as they are (they come from the modules,
  e.g. pam_faillock's pause messages).
- Result: `PAM_SUCCESS` → unlock; `PAM_AUTH_ERR` → "wrong PIN"; `PAM_MAXTRIES` or a faillock
  message → show PAM's text and keep the field inactive (PAM itself refuses early input, the
  locker does not count time); other codes → "verification error", logged.
- After `PAM_SUCCESS` also call `pam_acct_mgmt` (expired account etc.), as other lockers do.
- faillock's pause texts are in whole minutes: "The account is locked due to N failed
  logins." and "(M minutes left to unlock)"; a 30 s pause reads "1 minute". Steps: 5 wrong →
  30 s, 10 → 1 min, 15 → 2 min, 20 → 4 min, 25 → 8 min, 30 and more → 15 min; failures count
  for a day, a right PIN resets them, a pause survives a reboot. During a pause PAM refuses
  **before** asking for the PIN (`preauth requisite`): the locker gets `PAM_AUTH_ERR` and the
  faillock message without a `PAM_PROMPT_ECHO_OFF`.
- An empty PIN never unlocks (no `nullok` in the stack).

## 3. Fingerprint: the `t2-lockscreen-fingerprint` service

### 3.1 When it runs

- Start it while the lock surface is shown **and the panel is on**; stop it when the panel
  goes off, on a PIN unlock and when the lock ends. (A touch with the panel off is not tested
  on this stack yet; until it is, keep the "panel on" condition.)
- One conversation is one sensor session for all touches: after a failed touch the next one
  is taken in the same session, nothing needs restarting (pam_fprintd retries up to
  `max-tries`, t2-fprintd keeps one sensor session across those retries).
- Also in a separate helper process (as KDE's `kde-fingerprint`). Stop = end the helper
  (SIGTERM). t2-fprintd releases the device when the fprintd client that claimed it leaves the
  bus, so a killed helper never leaves the sensor busy.
- When it ends (failure, timeout), start it again while "shown and panel on" holds, at most
  once every 2 s, and not during a sensor lockout (3.4).

### 3.2 What to show

pam_fprintd talks through `PAM_TEXT_INFO` / `PAM_ERROR_MSG` with fprintd's texts ("Place your
finger on the fingerprint reader", "Failed to match fingerprint", "Swipe too short, try
again", "Center your finger…", "Remove your finger, and try again", …). Translate the known
strings (as kscreenlocker does; otherwise show them as they are) in a fingerprint status line
that does not get in the way of the PIN field.

### 3.3 Result

- `PAM_SUCCESS` → unlock **exactly** as after a right PIN.
- `PAM_MAXTRIES` (tries used up) → "Not recognized. Enter the PIN or try again"; restart as in
  3.1.
- `PAM_AUTHINFO_UNAVAIL` (no sensor, no fingers enrolled) → hide the fingerprint icon until the
  next lock.
- anything else → hide the icon, log it.

### 3.4 The sensor's lockout (optional, for a precise text)

The sensor locks itself after failed touches: **for 30 s after every 5 failed touches**, and
**after 15 until the PIN is entered**. Through pam_fprintd this is only a failure without a
reason. For a clear text the locker may subscribe on the system bus to the signal
`io.github.Serlk.Titan2.Fprint.Lockout(s kind, u seconds)` of the `net.reactivated.Fprint`
device object (path from `net.reactivated.Fprint.Manager.GetDefaultDevice`):

- `kind = "timed"`, `seconds = N` → "Too many attempts. Fingerprint again in N s"; do not
  restart the fingerprint conversation for N s;
- `kind = "pin"` → "Enter the PIN to use the fingerprint again"; do not restart it until a
  successful PIN entry.

The locker does **not** end the sensor lockout after the PIN: the `t2-lockscreen` stack does
that when the PIN is right (pam_t2fp, in the background, without delaying the unlock). If
the sensor was locked, t2-fpd restarts its HAL for it (about 1-2 s), during which the
fingerprint conversation may answer "unavailable"; restart it as in 3.1. Without the signal
(another device, say) everything works, only the texts are generic.

## 4. Settings

- **Set / change the PIN** = change the account password through PAM, service `passwd` (old
  PIN, new PIN twice; "digits only, 4-12" is the UI's rule). Run the setuid `/usr/bin/passwd`
  on a pseudo terminal, as GNOME Settings does: an unprivileged `pam_chauthtok` cannot write
  `/etc/shadow`. Show the module's final message ("Fingerprint PIN changed with the
  password." or why not). Do not use AccountsService `SetPassword`: it writes the hash past
  PAM, and the fingerprint PIN would not follow.
- **Turn the PIN off** ("no protection"): only after entering the current PIN (service
  `t2-lockscreen`); leave the account password as it is, the locker just stops asking.
- **Fingers**: the standard fprintd D-Bus API (`Claim`, `ListEnrolledFingers`, `EnrollStart`,
  `EnrollStop`, `DeleteEnrolledFinger`, signal `EnrollStatus`), as GNOME Settings and KDE use
  it. Specific to this phone: before `EnrollStart` the enrollment has to be opened with the
  PIN, `io.github.Serlk.Titan2.Fprint.EnrollUnlock(s pin, u ttl) -> u` on the same device
  object (TTL in seconds; `EnrollLock()` afterwards). State: `GetEnrollState() -> (b pin_set,
  u unlocked_seconds, s mode)`. Ask for the PIN with the same field as the lock screen.

## 5. What the system side provides

1. `/etc/pam.d/t2-lockscreen`: `pam_faillock` (preauth/authfail/authsucc in six steps), then
   pam_unix.
2. In the same stack after a successful check: `pam_t2fp.so` ends the fingerprint lockout with
   the same PIN (`ResetLockout`). The locker does nothing for it.
3. PIN sync with the sensor's gatekeeper: in the `passwd` stack after a password change the
   new password becomes the gatekeeper PIN (`SetUserPin`), so that enrolling and ending a
   lockout take the same PIN. Hence PIN changes only through PAM (section 4).
4. `t2-fprintd` releases the device when the client that claimed it leaves the bus.
5. `/etc/pam.d/t2-lockscreen-fingerprint`: `auth required pam_fprintd.so max-tries=3
   timeout=30` (the finger only).

## 6. Checks on the phone

1. No protection: swipe/Enter opens; no fingerprint conversation starts.
2. PIN: the right PIN opens; a wrong one says "wrong PIN"; 5 wrong in a row give PAM's pause
   text and input is refused until it ends; then the right PIN opens.
3. Fingerprint with the panel on: an enrolled finger opens; another finger says "not
   recognized" and the next touch is taken without any action.
4. 5 failed touches: "fingerprint again in 30 s" (with the signal of 3.4) or a generic
   refusal (without), the PIN still works; after 15 failed touches the finger only after the
   PIN; after the PIN the finger opens again.
5. Panel off during a scan: the sensor is released (`t2-fp status`: `op=none`); panel on: the
   scan runs again.
6. PIN change in the settings: the new PIN opens, the old one does not; enrolling a new finger
   takes the new PIN.
7. Kill the fingerprint helper (`kill -9`): the locker lives on, the scan runs again within
   2 s.

These checks have not been run on the phone yet; the PC tests in `vm/` (`pam-stack-dry.sh`,
`fprintd-session-dry.sh`, `hooks/screen-lock/test_t2_fp_unlock.py`) cover the system side.
