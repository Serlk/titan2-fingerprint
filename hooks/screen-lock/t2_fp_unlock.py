# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
"""Fingerprint unlock for a screen locker (and any GLib program).

Talks the standard fprintd D-Bus API (net.reactivated.Fprint, system bus),
which t2-fprintd implements on the Titan 2 on top of the FocalTech HAL
(t2-fpd); a desktop with the real fprintd works the same way.

Use from the locker (GLib main loop already running):

    from t2_fp_unlock import FingerprintUnlock

    fp = FingerprintUnlock(on_match=self.unlock, on_status=self.show_fp_hint)
    fp.start()      # when the lock surface is shown / the panel turns on
    fp.stop()       # when unlocked by PIN, or the panel turns off

on_match() is called once per start() on "verify-match"; on_status(code, text)
reports what the locker may show (finger hints, "no fingers enrolled",
"too many attempts", "fingerprint unavailable"). start()/stop() are idempotent.
The sensor needs the panel on (t2-fpd rejects a verify while the screen is
off), so a locker stops on panel off and starts on panel on.

Command line (tests, shell hooks): python3 t2_fp_unlock.py [--tries N]
[--timeout SEC] [--user NAME] -> exit 0 on match, 1 no match / too many
tries, 2 unavailable or no fingers, 3 timeout.
T2_FP_BUS=session uses the session bus (PC tests with a mock daemon).
"""
import os
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

BUS_NAME = "net.reactivated.Fprint"
MGR_PATH = "/net/reactivated/Fprint/Manager"
MGR_IFACE = "net.reactivated.Fprint.Manager"
DEV_IFACE = "net.reactivated.Fprint.Device"

# VerifyStatus results of the fprintd API, done=False: keep scanning
HINTS = {
    "verify-retry-scan": "Try again",
    "verify-swipe-too-short": "Too short, try again",
    "verify-finger-not-centered": "Finger not centered",
    "verify-remove-and-retry": "Lift the finger and try again",
}

DEBUG = bool(os.environ.get("T2_FP_DEBUG"))


def _log(*a):
    if DEBUG:
        print("t2_fp_unlock:", *a, file=sys.stderr, flush=True)


class FingerprintUnlock:
    """Verify any enrolled finger of `user` ("" = the caller) until a match."""

    RETRY_UNAVAILABLE_MS = 3000

    def __init__(self, on_match, on_status=None, user="", max_tries=5):
        self.on_match = on_match
        self.on_status = on_status or (lambda code, text: None)
        self.user = user
        self.max_tries = max_tries
        bus_type = Gio.BusType.SESSION if os.environ.get("T2_FP_BUS") == "session" else Gio.BusType.SYSTEM
        self.bus = Gio.bus_get_sync(bus_type, None)
        self.dev_path = None
        self.sig = None
        self.active = False      # start() called and not stopped
        self.claimed = False
        self.verifying = False
        self.tries = 0
        self.retry_id = 0
        self.cancel = None
        self.lost = False        # the daemon vanished while we were active
        self.watch = Gio.bus_watch_name_on_connection(
            self.bus, BUS_NAME, Gio.BusNameWatcherFlags.NONE, self._appeared, self._vanished)

    # -- public ---------------------------------------------------------------
    def start(self):
        if self.active:
            return
        self.active = True
        self.tries = 0
        self._begin()

    def stop(self):
        self.active = False
        self._clear_retry()
        if self.cancel:
            self.cancel.cancel()
            self.cancel = None
        self._teardown()

    def close(self):
        self.stop()
        if self.watch:
            Gio.bus_unwatch_name(self.watch)
            self.watch = 0

    # -- internals ------------------------------------------------------------
    def _status(self, code, text):
        _log("status", code, text)
        try:
            self.on_status(code, text)
        except Exception as e:  # a locker bug must not stop the scanner
            print("t2_fp_unlock: on_status:", e, file=sys.stderr)

    def _call(self, path, iface, method, args, cb, rtype=None):
        self.bus.call(BUS_NAME, path, iface, method, args, rtype,
                      Gio.DBusCallFlags.NONE, 10000, self.cancel, cb, None)

    def _finish(self, src, res):
        """call_finish -> (value or None, error text or None)"""
        try:
            return src.call_finish(res), None
        except GLib.Error as e:
            if e.matches(Gio.io_error_quark(), Gio.IOErrorEnum.CANCELLED):
                return None, "cancelled"
            return None, Gio.DBusError.get_remote_error(e) or e.message

    def _begin(self):
        self._clear_retry()
        if not self.active:
            return
        self.cancel = Gio.Cancellable()
        self._call(MGR_PATH, MGR_IFACE, "GetDefaultDevice", None, self._got_device,
                   GLib.VariantType.new("(o)"))

    def _got_device(self, src, res, *_):
        v, err = self._finish(src, res)
        if err == "cancelled" or not self.active:
            return
        if err:
            return self._unavailable(err)
        self.dev_path = v.unpack()[0]
        self._call(self.dev_path, DEV_IFACE, "ListEnrolledFingers",
                   GLib.Variant("(s)", (self.user,)), self._got_fingers,
                   GLib.VariantType.new("(as)"))

    def _got_fingers(self, src, res, *_):
        v, err = self._finish(src, res)
        if err == "cancelled" or not self.active:
            return
        if err and "NoEnrolledPrints" not in err:
            return self._unavailable(err)
        if err or not v.unpack()[0]:
            self.active = False
            return self._status("no-fingers", "No fingerprint enrolled")
        self._call(self.dev_path, DEV_IFACE, "Claim", GLib.Variant("(s)", (self.user,)),
                   self._claimed)

    def _claimed(self, src, res, *_):
        _, err = self._finish(src, res)
        if err == "cancelled" or not self.active:
            return
        if err and "AlreadyInUse" not in err:
            return self._unavailable(err)
        self.claimed = True
        self.sig = self.bus.signal_subscribe(
            BUS_NAME, DEV_IFACE, "VerifyStatus", self.dev_path, None,
            Gio.DBusSignalFlags.NONE, self._verify_status, None)
        self._verify_start()

    def _verify_start(self):
        self._call(self.dev_path, DEV_IFACE, "VerifyStart", GLib.Variant("(s)", ("any",)),
                   self._verify_started)

    def _verify_started(self, src, res, *_):
        _, err = self._finish(src, res)
        if err == "cancelled" or not self.active:
            return
        if err:
            return self._unavailable(err)
        self.verifying = True
        self._status("scanning", "Touch the fingerprint sensor")

    def _verify_status(self, conn, sender, path, iface, signal, params, data):
        result, done = params.unpack()
        _log("VerifyStatus", result, done)
        if not self.active:
            return
        if not done:
            if result in HINTS:
                self._status("hint", HINTS[result])
            return
        # fprintd wants VerifyStop after a finished verify (teardown sends it)
        if result == "verify-match":
            self.active = False
            self._teardown()
            self._status("match", "Unlocked")
            self.on_match()
        elif result == "verify-no-match":
            self.tries += 1
            if self.tries >= self.max_tries:
                self.active = False
                self._teardown()
                self._status("too-many", "Too many attempts, use the PIN")
            else:
                self._status("no-match", "Not recognized, try again")
                self._verify_stop_then_start()
        elif result in HINTS:
            # done=True retry results: scan again
            self._status("hint", HINTS[result])
            self._verify_stop_then_start()
        else:  # verify-disconnected, verify-unknown-error
            self._unavailable(result)

    def _verify_stop_then_start(self):
        self.verifying = False

        def stopped(src, res, *_):
            self._finish(src, res)
            if self.active:
                self._verify_start()
        self._call(self.dev_path, DEV_IFACE, "VerifyStop", None, stopped)

    def _unavailable(self, why):
        _log("unavailable:", why)
        self._teardown()
        if self.active:
            self._status("unavailable", "Fingerprint unavailable")
            self.retry_id = GLib.timeout_add(self.RETRY_UNAVAILABLE_MS, self._retry)

    def _retry(self):
        self.retry_id = 0
        self._begin()
        return GLib.SOURCE_REMOVE

    def _clear_retry(self):
        if self.retry_id:
            GLib.source_remove(self.retry_id)
            self.retry_id = 0

    def _teardown(self):
        """VerifyStop + Release, fire and forget (no cancellable: must reach the daemon)."""
        if self.sig:
            self.bus.signal_unsubscribe(self.sig)
            self.sig = None
        path = self.dev_path
        if path and self.verifying:
            self.bus.call(BUS_NAME, path, DEV_IFACE, "VerifyStop", None, None,
                          Gio.DBusCallFlags.NONE, 5000, None, None, None)
        if path and self.claimed:
            self.bus.call(BUS_NAME, path, DEV_IFACE, "Release", None, None,
                          Gio.DBusCallFlags.NONE, 5000, None, None, None)
        self.verifying = False
        self.claimed = False

    def _appeared(self, conn, name, owner):
        _log("daemon up:", owner)
        if self.lost and self.active:
            self.lost = False
            self._begin()

    def _vanished(self, conn, name):
        _log("daemon gone")
        self.lost = True
        self.claimed = False
        self.verifying = False
        if self.sig:
            self.bus.signal_unsubscribe(self.sig)
            self.sig = None


def main(argv):
    import argparse

    ap = argparse.ArgumentParser(description="Verify a fingerprint over fprintd D-Bus")
    ap.add_argument("--tries", type=int, default=5)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--user", default="")
    a = ap.parse_args(argv)
    loop = GLib.MainLoop()
    rc = {"v": 3, "last": None}

    def match():
        rc["v"] = 0
        loop.quit()

    def status(code, text):
        print(f"{code}: {text}", flush=True)
        rc["last"] = code
        if code == "too-many":
            rc["v"] = 1
            loop.quit()
        elif code == "no-fingers":
            rc["v"] = 2
            loop.quit()

    fp = FingerprintUnlock(match, status, a.user, a.tries)
    fp.start()
    GLib.timeout_add_seconds(a.timeout, lambda: (loop.quit(), False)[1])
    loop.run()
    if rc["v"] == 3 and rc["last"] == "unavailable":
        rc["v"] = 2
    fp.close()
    # let the fire-and-forget VerifyStop/Release reach the daemon
    fp.bus.flush_sync(None)
    return rc["v"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
