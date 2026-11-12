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
  `no-match`, `too-many` (after `max_tries`, default 5: show "use the PIN", scanning stops until
  the next `start()`), `no-fingers` (nothing enrolled for this user: hide the fingerprint icon),
  `unavailable` (daemon down / HAL lost: retried every 3 s while started), `match`.
- The sensor works only with the panel on (t2-fpd rejects a verify while `screen=0`), so tie
  `start()`/`stop()` to the locker's panel-on/off (or idle) handling; `start()` and `stop()` are
  idempotent, and a restarted daemon is picked up automatically.
- Shell-level hook without code changes: `python3 /usr/share/titan2-fingerprint/python/t2_fp_unlock.py
  --timeout 30` exits 0 on a match (1 no match/too many, 2 unavailable/no fingers, 3 timeout).

PC test (mock fprintd on a private bus): `dbus-run-session -- python3 test_t2_fp_unlock.py`
(6 cases: match, hint+match, no-match+match, too many, no fingers, timeout; checks that the
device is always released).
