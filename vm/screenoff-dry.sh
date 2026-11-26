#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC test of t2-fpd's screen-off path: a fake t2-powerd (its "subscribe" stream: screen on/off,
# suspend, wake) drives the real t2-fpd with the simulated HAL (-F), the real t2-fp client
# authenticates. Checks: our lines carry MONOTONIC and BOOTTIME stamps; t2-powerd's suspend and
# wake are logged with the running operation; an authentication armed with the panel off has
# no time limit when asked for none and takes a match, and a match with the panel off asks
# t2-powerd to light it ("wake-screen"); "report" mode cancels and restarts on screen off;
# "hold" mode (the default) keeps the HAL's screen "on" while armed and gives the
# real state back after the end.
#   sh screenoff-dry.sh        expected last line: PASS screen-off
#   KEEP=1 keeps the work directory. Needs a short TMPDIR.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
[ -n "${KEEP:-}" ] && echo "work directory $W" ||
	trap 'kill $(cat "$W/pids" 2>/dev/null) 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/src" "$W/gk" "$W/data"
: >"$W/pids"
VR=$(cd "${VENDOR_RUNTIME:-$HERE/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || { echo "set VENDOR_RUNTIME (titan2-vendor-runtime of titan2-tools)"; exit 1; }
cp -r "$HERE/src" "$HERE/include" "$HERE/Makefile" "$W/src/"
make -s -C "$W/src" VENDOR_RUNTIME="$VR" FAKE_ONLY=1 t2-fpd t2-fp >/dev/null 2>&1 || { echo "t2-fpd/t2-fp do not build"; exit 1; }
K=$W/hal.sock P=$W/powerd.sock C=$W/ctl.sock
# the fake t2-powerd: the subscriber gets "event screen on", then whatever arrives on ctl.sock
python3 - "$P" "$C" >"$W/powerd.log" 2>&1 <<'EOP' &
import os, socket, sys, threading
p, c = sys.argv[1], sys.argv[2]
for f in (p, c):
    if os.path.exists(f): os.unlink(f)
ps = socket.socket(socket.AF_UNIX); ps.bind(p); ps.listen(4)
cs = socket.socket(socket.AF_UNIX); cs.bind(c); cs.listen(4)
subs = []
def serve():
    while True:
        s, _ = ps.accept()
        line = s.recv(100)
        if line.startswith(b"wake-screen"):
            print("wake-screen", line.decode().strip(), flush=True)
            s.close()
            for x in subs:
                try: x.sendall(b"event screen on\n")
                except OSError: pass
            continue
        s.sendall(b"ok\nevent screen on\n")
        subs.append(s)
threading.Thread(target=serve, daemon=True).start()
while True:
    s, _ = cs.accept()
    line = s.recv(200)
    for x in subs:
        try: x.sendall(line)
        except OSError: pass
    s.close()
EOP
echo $! >>"$W/pids"
for i in $(seq 50); do [ -S "$C" ] && break; sleep 0.1; done
T2_FAKE_STAGES=2 T2_FAKE_TOUCH_MS=300 T2_FAKE_AUTO=0 "$W/src/t2-fpd" -F -u '' -d "$W/data/%u/fpdata" \
	-k "$W/gk" -P "$P" -S "$W/screen" -s "$K" -A "$(id -u)" >"$W/fpd.log" 2>&1 &
echo $! >>"$W/pids"
for i in $(seq 80); do [ -S "$K" ] && break; sleep 0.1; done
pw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode())' "$C" "$1"; sleep 0.3; }
raw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode()); s.recv(400)' "$K" "$1"; }
fp() { "$W/src/t2-fp" -s "$K" "$@"; }
off() { wc -c <"$W/fpd.log"; }
since() { tail -c +$(($1 + 1)) "$W/fpd.log"; }
pass=0 fail=0
res() { if [ "$1" = 0 ]; then pass=$((pass + 1)); echo "PASS $2"; else fail=$((fail + 1)); echo "FAIL $2"; [ -n "${3:-}" ] && sed 's/^/   | /' "$3"; fi; }
sleep 1.5	# t2-powerd connects within a poll round
fp pin set 1234 >/dev/null 2>&1; raw "fake-auto 1"
T2_PIN=1234 fp -t 20 enroll >/dev/null 2>&1; raw "fake-auto 0"

grep -E '^t2-fpd: .* \[m [0-9]+\.[0-9]{3} b [0-9]+\.[0-9]{3}\]$' "$W/fpd.log" | grep -q 'ready on'
res $? "our lines end with MONOTONIC and BOOTTIME stamps" "$W/fpd.log"

fp status | grep -q 'screen_mode=hold'
res $? "the default screen-off mode is hold"

# --- report mode: the panel goes off, an armed authentication takes a touch ----------------
raw "screen-mode report"
o=$(off)
pw "event screen off"
[ "$(cat "$W/screen")" = 0 ] && since "$o" | grep -q 'panel off'
res $? "t2-powerd's screen off reaches the driver attribute" "$W/fpd.log"
fp -t 0 auth >"$W/a1.txt" 2>&1 & apid=$!
sleep 3
pw "event suspend"; pw "event wake user focaltech_fp-irq"
fp status | grep -q 'op=auth' && since "$o" | grep -q 't2-powerd: suspend; op auth' &&
	since "$o" | grep -q 't2-powerd: wake user focaltech_fp-irq; op auth'
res $? "no time limit: still armed after 3 s; suspend and wake logged with the operation" "$W/fpd.log"
raw "fake-touch bad"; sleep 0.5; raw "fake-touch good"
wait $apid; rc=$?
[ $rc = 0 ] && grep -q 'touch 1: no match' "$W/a1.txt" && since "$o" | grep -q 'touch 2: match fid .*panel off'
res $? "panel off: a failed touch keeps it armed, the next one matches (exit $rc)" "$W/a1.txt"
sleep 0.5
since "$o" | grep -A3 'touch 2: match fid' | grep -q 'panel on requested from t2-powerd' &&
	grep -q 'wake-screen fingerprint' "$W/powerd.log" && since "$o" | grep -q 'panel on \[' &&
	[ "$(cat "$W/screen")" = 1 ]
res $? "the match with the panel off asks t2-powerd to light the panel at once; SCREEN_ON follows" "$W/fpd.log"
pw "event screen off"
o=$(off)
fp -t 0 auth >"$W/a2.txt" 2>&1 & apid=$!
sleep 0.5; pw "event screen on"; sleep 0.3; pw "event screen off"; sleep 0.3
since "$o" | grep -q 'no sign that the HAL took the screen-off event (no driver figure'
res $? "screen-off restart: waits for the HAL's fetch where the driver tells (here: no driver)" "$W/fpd.log"
raw "fake-touch good"; wait $apid
since "$o" | grep -q 'again after the screen-off = 0'
res $? "report mode: screen off during the authentication cancels and starts it again" "$W/fpd.log"

# --- hold mode: the HAL sees "on" while an authentication is armed ---------------------------
pw "event screen off"	# the last match lit the panel (wake-screen)
raw "screen-mode hold"
[ "$(cat "$W/screen")" = 0 ]
res $? "hold mode, nothing armed: the driver still says off"
o=$(off)
fp -t 0 auth >"$W/b1.txt" 2>&1 & apid=$!
sleep 0.5
[ "$(cat "$W/screen")" = 1 ] && since "$o" | grep -n 'held on for the running authentication\|authenticate(gid' | head -1 | grep -q 'held on'
res $? "hold mode: \"on\" goes to the driver before authenticate()" "$W/fpd.log"
fp status | grep -q 'screen_mode=hold hal_screen=1'
res $? "status: screen_mode=hold hal_screen=1"
pw "event screen on"; pw "event screen off"
! since "$o" | grep -q 'again after the screen-off' && [ "$(cat "$W/screen")" = 1 ]
res $? "hold mode: screen off during the authentication changes nothing (no restart)" "$W/fpd.log"
fp cancel >/dev/null 2>&1; wait $apid; sleep 1.2
[ "$(cat "$W/screen")" = 0 ]
res $? "hold mode: when the session ends without a match the driver gets the real state (off) again"
pw "event screen on"

echo "$pass passed, $fail failed"
if [ $fail = 0 ]; then echo "PASS screen-off"; else echo "FAIL screen-off"; tail -40 "$W/fpd.log"; fi
