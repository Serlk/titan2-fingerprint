#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC test of the lock-screen path: t2_fp_unlock.py (hooks/screen-lock) -> t2-fprintd (fprintd D-Bus,
# on a private session bus) -> t2-fpd with the simulated HAL (-F, its own lockout counting).
# Checks that failed touches stay in one HAL authenticate() (fprintd's VerifyStop/VerifyStart
# after a no-match takes the running one over), that a lockout reaches the locker as such,
# that the PIN requirement at 15 failures ends with ResetLockout (t2-fpd restarts its HAL), and
# that a claiming client killed with SIGKILL releases the device (NameOwnerChanged).
#   dbus-run-session -- sh fprintd-session-dry.sh      expected last line: PASS fprintd session
#   KEEP=1 keeps the work directory
# Needs a short TMPDIR (unix socket paths), python3-gi, dbus-dev.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] || { echo "run it under dbus-run-session"; exit 2; }
W=$(mktemp -d)
[ -n "${KEEP:-}" ] && echo "work directory $W" ||
	trap 'kill $(cat "$W/pids" 2>/dev/null) 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/src" "$W/gk" "$W/data"
VR=$(cd "${VENDOR_RUNTIME:-$HERE/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || { echo "set VENDOR_RUNTIME (titan2-vendor-runtime of titan2-tools)"; exit 1; }
cp -r "$HERE/src" "$HERE/include" "$HERE/Makefile" "$W/src/"
make -s -C "$W/src" VENDOR_RUNTIME="$VR" FAKE_ONLY=1 t2-fpd t2-fprintd t2-fp >/dev/null 2>&1 || { echo "t2-fpd/t2-fprintd/t2-fp do not build"; exit 1; }
K=$W/hal.sock
raw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode()); s.recv(400)' "$K" "$1"; }
T2_FAKE_STAGES=2 T2_FAKE_TOUCH_MS=300 T2_FAKE_AUTO=0 T2_FAKE_LOCKOUT=1 T2_FAKE_LOCKOUT_MS=1000 "$W/src/t2-fpd" -F -d "$W/data/%u/fpdata" \
	-k "$W/gk" -P '' -S "$W/screen" -s "$K" -A "$(id -u)" >"$W/fpd.log" 2>&1 &
echo $! >>"$W/pids"
for i in $(seq 50); do [ -S "$K" ] && break; sleep 0.1; done
"$W/src/t2-fp" -s "$K" pin set 1234 >/dev/null
raw "fake-auto 1"; T2_PIN=1234 "$W/src/t2-fp" -s "$K" -t 20 enroll >/dev/null; raw "fake-auto 0"
# the template is adopted as the caller's right index finger
printf 'user %s 0\n' "$(id -un)" >"$W/fingers"
printf 'map = %s\nhal_socket = %s\n' "$W/fingers" "$K" >"$W/conf"
"$W/src/t2-fprintd" -c "$W/conf" --session >"$W/fprintd.log" 2>&1 &
echo $! >>"$W/pids"
sleep 1
lock() { T2_FP_BUS=session timeout 25 python3 "$HERE/hooks/screen-lock/t2_fp_unlock.py" --timeout 15 >"$1" 2>&1; }
auths() { grep -c 'authenticate(gid' "$W/fpd.log"; }
pass=0 fail=0
res() { if [ "$1" = 1 ]; then pass=$((pass + 1)); echo "PASS $2"; else fail=$((fail + 1)); echo "FAIL $2"; [ -n "${3:-}" ] && sed 's/^/   | /' "$3"; fi; }

a0=$(auths)
raw "fake-touch bad"; raw "fake-touch bad"; raw "fake-touch good"
lock "$W/l1.txt"; rc=$?
[ $rc = 0 ] && [ "$(grep -c '^no-match' "$W/l1.txt")" = 2 ] && grep -q '^match' "$W/l1.txt"
res $((! $?)) "two failed touches, then a match: exit $rc" "$W/l1.txt"
sleep 0.3
res $([ $(( $(auths) - a0 )) = 1 ] && echo 1 || echo 0) "one authenticate() for the three touches ($(( $(auths) - a0 )))"
res $([ "$(grep -c 'takes over the running authentication' "$W/fprintd.log")" = 2 ] && echo 1 || echo 0) \
	"both VerifyStarts after a no-match took the running authentication over" "$W/fprintd.log"

for i in 1 2 3 4 5; do raw "fake-touch bad"; done
lock "$W/l2.txt"; rc=$?
[ $rc = 1 ] && grep -q '^lockout: Too many attempts, try again in 1 s' "$W/l2.txt"
res $((! $?)) "five failed touches: the timed lockout reaches the locker (exit $rc)" "$W/l2.txt"
lock "$W/l3.txt"; rc=$?
[ $rc = 1 ] && grep -q '^lockout:' "$W/l3.txt" && ! grep -q '^unavailable' "$W/l3.txt"
res $((! $?)) "a start during the lockout says lockout, not unavailable (exit $rc)" "$W/l3.txt"
grep -q 'Lockout timed' "$W/fprintd.log"
res $((! $?)) "t2-fprintd sent the Lockout signal" "$W/fprintd.log"

# 10 and 15 failures: the second timed lockout, then the PIN requirement
sleep 1.5
for i in 1 2 3 4 5; do raw "fake-touch bad"; done
lock "$W/l4.txt"; sleep 1.5
for i in 1 2 3 4 5; do raw "fake-touch bad"; done
lock "$W/l5.txt"; rc=$?
[ $rc = 1 ] && grep -q '^lockout-pin: Too many attempts: enter the PIN' "$W/l5.txt"
res $((! $?)) "15 failures: the locker is told to ask for the PIN (exit $rc)" "$W/l5.txt"
T2_FP_BUS=session timeout 30 python3 - "$HERE/hooks/screen-lock" >"$W/reset.txt" 2>&1 <<'EOP'
import sys
sys.path.insert(0, sys.argv[1])
from gi.repository import GLib
from t2_fp_unlock import FingerprintUnlock
loop = GLib.MainLoop()
fp = FingerprintUnlock(lambda: None)
def done(ok, restarted, err):
    print("reset", ok, restarted, err)
    loop.quit()
fp.reset_lockout("1234", done)
GLib.timeout_add_seconds(25, loop.quit)
loop.run()
EOP
grep -q '^reset True True None' "$W/reset.txt"
res $((! $?)) "ResetLockout with the PIN restarts the HAL" "$W/reset.txt"
for i in $(seq 40); do "$W/src/t2-fp" -s "$K" status 2>/dev/null | grep -q 'lockout_kind=none .*fails_since_match=0' && break; sleep 0.25; done
sleep 2.5	# t2-fprintd reconnects every 2 s
raw "fake-touch good"
lock "$W/l6.txt"; rc=$?
[ $rc = 0 ] && grep -q '^match' "$W/l6.txt"
res $((! $?)) "after the reset the finger unlocks again (exit $rc)" "$W/l6.txt"

# a claiming client killed during a verify (the lock screen's PAM helper on SIGKILL): the
# device is released and the HAL's authentication cancelled
T2_FP_BUS=session python3 - >"$W/claim.txt" 2>&1 <<'EOP' &
import time
from gi.repository import Gio, GLib
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
dev = bus.call_sync("net.reactivated.Fprint", "/net/reactivated/Fprint/Manager",
                    "net.reactivated.Fprint.Manager", "GetDefaultDevice", None,
                    GLib.VariantType.new("(o)"), 0, 5000, None).unpack()[0]
for m, a in (("Claim", GLib.Variant("(s)", ("",))), ("VerifyStart", GLib.Variant("(s)", ("any",)))):
    bus.call_sync("net.reactivated.Fprint", dev, "net.reactivated.Fprint.Device", m, a, None, 0, 5000, None)
print("verifying", flush=True)
time.sleep(60)
EOP
cpid=$!
for i in $(seq 40); do grep -q verifying "$W/claim.txt" && break; sleep 0.25; done
"$W/src/t2-fp" -s "$K" status 2>/dev/null | grep -q 'op=auth'
res $((! $?)) "a client claimed the device and verifies (op=auth)" "$W/claim.txt"
kill -9 $cpid; wait $cpid 2>/dev/null
sleep 1
"$W/src/t2-fp" -s "$K" status 2>/dev/null | grep -q 'op=auth' && grep -q 'claimer left the bus' "$W/fprintd.log" &&
	grep -q 'verify parked for the next client' "$W/fprintd.log"
res $((! $?)) "the client killed with SIGKILL: claim released, the authentication parked for the next client" "$W/fprintd.log"
for i in $(seq 50); do "$W/src/t2-fp" -s "$K" status 2>/dev/null | grep -q 'op=none' && break; sleep 0.1; done
"$W/src/t2-fp" -s "$K" status 2>/dev/null | grep -q 'op=none' && grep -q 'no VerifyStart within 3 s' "$W/fprintd.log"
res $((! $?)) "...and cancelled when no client takes it over within 3 s (op=none)" "$W/fprintd.log"
lock "$W/l7.txt" & lpid=$!
sleep 1; raw "fake-touch good"; wait $lpid; rc=$?
res $([ $rc = 0 ] && echo 1 || echo 0) "the next client claims and unlocks (exit $rc)" "$W/l7.txt"

# one PAM conversation after the other (the lock screen's loop): the second takes the first's
# authentication over, no authenticate() between them
a0=$(auths)
raw "fake-touch bad"
T2_FP_BUS=session timeout 25 python3 "$HERE/hooks/screen-lock/t2_fp_unlock.py" --timeout 15 --tries 1 >"$W/l8.txt" 2>&1
lock "$W/l9.txt" & lpid=$!
sleep 1; raw "fake-touch good"; wait $lpid; rc=$?
sleep 0.3
[ $rc = 0 ] && [ $(( $(auths) - a0 )) = 1 ] && grep -q 'too-many' "$W/l8.txt"
res $((! $?)) "two conversations (no match, then match) in one authenticate() ($(( $(auths) - a0 )))" "$W/l9.txt"

echo "$pass passed, $fail failed"
if [ $fail = 0 ]; then echo "PASS fprintd session"; else echo "FAIL fprintd session"; tail -30 "$W/fpd.log"; fi
