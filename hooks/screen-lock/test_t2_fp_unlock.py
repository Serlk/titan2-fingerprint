# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
"""PC test of t2_fp_unlock against a mock fprintd on a private session bus.

    dbus-run-session -- python3 test_t2_fp_unlock.py
"""
import os
import subprocess
import sys
import threading

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
XML = """<node>
 <interface name="net.reactivated.Fprint.Manager">
  <method name="GetDefaultDevice"><arg type="o" direction="out"/></method>
 </interface>
 <interface name="net.reactivated.Fprint.Device">
  <method name="ListEnrolledFingers"><arg type="s" direction="in"/><arg type="as" direction="out"/></method>
  <method name="Claim"><arg type="s" direction="in"/></method>
  <method name="Release"/>
  <method name="VerifyStart"><arg type="s" direction="in"/></method>
  <method name="VerifyStop"/>
  <signal name="VerifyStatus"><arg type="s"/><arg type="b"/></signal>
 </interface>
 <interface name="io.github.Serlk.Titan2.Fprint">
  <signal name="Lockout"><arg type="s"/><arg type="u"/></signal>
 </interface>
</node>"""
DEV = "/net/reactivated/Fprint/Device/0"


class Mock:
    """script: list of VerifyStatus results, one consumed per VerifyStart; "hint" adds a
    done=False hint first, "lockout" is the Lockout signal + verify-unknown-error, "lockedout"
    makes VerifyStart fail with the LockedOut error"""

    def __init__(self, conn, fingers, script):
        self.conn, self.fingers, self.script = conn, fingers, list(script)
        self.calls = []
        self.claimed = False
        node = Gio.DBusNodeInfo.new_for_xml(XML)
        conn.register_object("/net/reactivated/Fprint/Manager", node.interfaces[0], self.call)
        conn.register_object(DEV, node.interfaces[1], self.call)
        conn.register_object(DEV, node.interfaces[2], self.call)

    def emit(self, res, done):
        self.conn.emit_signal(None, DEV, "net.reactivated.Fprint.Device", "VerifyStatus",
                              GLib.Variant("(sb)", (res, done)))
        return False

    def emit_lockout(self, kind, sec):
        self.conn.emit_signal(None, DEV, "io.github.Serlk.Titan2.Fprint", "Lockout",
                              GLib.Variant("(su)", (kind, sec)))
        return False

    def call(self, conn, sender, path, iface, method, params, inv):
        self.calls.append(method)
        if method == "GetDefaultDevice":
            return inv.return_value(GLib.Variant("(o)", (DEV,)))
        if method == "ListEnrolledFingers":
            if not self.fingers:
                return inv.return_dbus_error("net.reactivated.Fprint.Error.NoEnrolledPrints", "none")
            return inv.return_value(GLib.Variant("(as)", (self.fingers,)))
        if method == "Claim":
            self.claimed = True
        if method == "Release":
            self.claimed = False
        if method == "VerifyStart" and self.script:
            r = self.script.pop(0)
            if r == "lockedout":
                return inv.return_dbus_error("io.github.Serlk.Titan2.Fprint.Error.LockedOut", "pin")
            if r == "lockout":
                GLib.timeout_add(50, self.emit_lockout, "timed", 30)
                r = "verify-unknown-error"
            if r == "hint":
                GLib.timeout_add(50, self.emit, "verify-retry-scan", False)
                r = self.script.pop(0)
            GLib.timeout_add(100, self.emit, r, True)
        inv.return_value(None)


def run_case(name, fingers, script, args, want_rc, want_calls_end):
    conn = Gio.DBusConnection.new_for_address_sync(
        os.environ["DBUS_SESSION_BUS_ADDRESS"],
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
        None, None)
    m = Mock(conn, fingers, script)
    own = Gio.bus_own_name_on_connection(conn, "net.reactivated.Fprint",
                                         Gio.BusNameOwnerFlags.NONE, None, None)
    loop = GLib.MainLoop()
    out = {}

    def child():
        env = dict(os.environ, T2_FP_BUS="session")
        p = subprocess.run([sys.executable, os.path.join(HERE, "t2_fp_unlock.py")] + args,
                           env=env, capture_output=True, text=True, timeout=30)
        out["rc"], out["text"] = p.returncode, p.stdout + p.stderr
        GLib.idle_add(loop.quit)

    threading.Thread(target=child, daemon=True).start()
    GLib.timeout_add_seconds(35, loop.quit)
    loop.run()
    # drain the last fire-and-forget calls
    ctx = GLib.MainContext.default()
    for _ in range(50):
        ctx.iteration(False)
    Gio.bus_unown_name(own)
    conn.close_sync(None)
    ok = out.get("rc") == want_rc and m.calls[-len(want_calls_end):] == want_calls_end and not m.claimed
    print(("PASS" if ok else "FAIL"), name, "rc", out.get("rc"), "calls", m.calls)
    if not ok:
        print(out.get("text"))
    return ok


def main():
    cases = [
        ("match first try", ["right-index-finger"], ["verify-match"], [], 0, ["VerifyStop", "Release"]),
        ("hint then match", ["right-index-finger"], ["hint", "verify-match"], [], 0, ["VerifyStop", "Release"]),
        ("no match then match", ["right-index-finger"], ["verify-no-match", "verify-match"], [], 0,
         ["VerifyStart", "VerifyStop", "Release"]),
        ("too many", ["right-index-finger"], ["verify-no-match"] * 2, ["--tries", "2"], 1, ["VerifyStop", "Release"]),
        ("no limit of our own", ["right-index-finger"], ["verify-no-match"] * 6 + ["verify-match"], [], 0,
         ["VerifyStart", "VerifyStop", "Release"]),
        ("timed lockout", ["right-index-finger"], ["verify-no-match", "lockout"], [], 1, ["VerifyStop", "Release"]),
        ("locked out at the start", ["right-index-finger"], ["lockedout"], [], 1, ["VerifyStart", "Release"]),
        ("no fingers", [], [], [], 2, ["ListEnrolledFingers"]),
        ("timeout", ["right-index-finger"], [], ["--timeout", "2"], 3, ["VerifyStop", "Release"]),
    ]
    ok = all([run_case(*c) for c in cases])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
