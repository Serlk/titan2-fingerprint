<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com> -->
# Fingerprint unlock for a screen locker (optional)

`t2_fp_unlock.py` (installed as `/usr/share/titan2-fingerprint/python/t2_fp_unlock.py`) is a GLib/Gio client
of the standard fprintd D-Bus API (`net.reactivated.Fprint`, system bus). On the Titan 2 that API is
served by `t2-fprintd` on top of `t2-fpd` (FocalTech HAL); it runs as the locked user — fprintd's
rule "every user may verify their own fingers" applies, no root needed.

This hook is optional and does not depend on any particular desktop or locker: any program
with a GLib main loop can use it, and a locker in Python (for example one written with GTK4)
needs four lines:

```python
import sys; sys.path.insert(0, "/usr/share/titan2-fingerprint/python")
from t2_fp_unlock import FingerprintUnlock

self.fp = FingerprintUnlock(on_match=self.unlock, on_status=self.on_fp_status)
self.fp.start()   # lock surface shown, and again on every panel-on
self.fp.stop()    # unlocked by PIN, lock surface gone, or panel-off
```

- `on_match()` — called once per `start()` on a match; the locker unlocks exactly as after a
  correct PIN (end the ext-session-lock, etc.).
- `on_status(code, text)` — `scanning`, `hint` (retry-scan, too short, not centered, lift),
  `no-match` ("not recognized, try again": scanning goes on), `lockout` (the sensor's timed
  lockout after every 5 failed touches since the last match: show "try again in N s",
  scanning starts again by itself when the time is up), `lockout-pin` (15 failed touches since
  the last match: show "enter the PIN"; scanning stops until the next `start()`), `too-many`
  (only with `max_tries` > 0; the default 0 leaves the limit to the sensor's lockout), `no-fingers` (nothing enrolled for this user: hide the fingerprint icon),
  `unavailable` (daemon down / HAL lost: retried every 3 s while started), `match`.
- After the user unlocked with the PIN, call `self.fp.reset_lockout(pin)` (optional callback
  `done(ok, restarted, error)`): gatekeeper verifies the PIN in t2-fpd, which then restarts its
  HAL to clear the sensor's failure count (it lives in the HAL process only). Without it the
  finger stays refused after a `lockout-pin`, and failed touches keep counting toward it.
- One `start()` is one authentication session of the sensor: after a failed touch the next touch is tried in the same HAL authentication (t2-fprintd keeps it
  running across the VerifyStop/VerifyStart this module sends after a no-match).
- Panel: t2-fpd does not refuse a verify with the panel off. When the panel goes off during a
  verify, t2-fpd cancels and starts the HAL's authentication again. Whether a touch with the panel off is
  recognized on our stack is not tested yet: until it is, tie `start()`/`stop()` to the
  locker's panel-on/off (or idle) handling. `start()` and `stop()` are idempotent, and a
  restarted daemon is picked up automatically.
- Shell-level hook without code changes: `python3 /usr/share/titan2-fingerprint/python/t2_fp_unlock.py
  --timeout 30` exits 0 on a match (1 too many / locked out, 2 unavailable/no fingers, 3
  timeout).

PC test (mock fprintd on a private bus): `dbus-run-session -- python3 test_t2_fp_unlock.py`
(9 cases: match, hint+match, no-match+match, too many, no limit of our own, timed lockout,
locked out at the start, no fingers, timeout; checks that the device is always released).
With the real t2-fprintd and t2-fpd (simulated HAL): `dbus-run-session -- sh
../../vm/fprintd-session-dry.sh`.
