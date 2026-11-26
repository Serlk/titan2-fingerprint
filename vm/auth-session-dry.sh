#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC test of the authentication session contract: the real t2-fpd with the simulated HAL
# (-F, its lockout as t2-fpd.c describes the HAL's: count in the
# process, type-7 message with the kind at +8), the real t2-fp client. One "auth" request is
# one authenticate() for all touches; the session stays open after a touch without a match
# and ends on a match, the time limit, the touch limit, a cancel or a lockout. Lockout: timed
# at 5 and 10 (held until the HAL clears it, results ignored meanwhile), the PIN required at
# 15, kept over a crash of the daemon, ended by a PIN verify that restarts the HAL process.
#   sh auth-session-dry.sh       expected: PASS for every case, last line "PASS auth session"
#   KEEP=1 keeps the work directory
# Needs a short TMPDIR (unix socket paths).
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
[ -n "${KEEP:-}" ] && echo "work directory $W" || trap 'kill "$(cat "$W/pid" 2>/dev/null)" 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/src" "$W/gk" "$W/data"
VR=$(cd "${VENDOR_RUNTIME:-$HERE/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || { echo "set VENDOR_RUNTIME (titan2-vendor-runtime of titan2-tools)"; exit 1; }
cp -r "$HERE/src" "$HERE/include" "$HERE/Makefile" "$W/src/"
make -s -C "$W/src" VENDOR_RUNTIME="$VR" FAKE_ONLY=1 CFLAGS="-O2 -g -Wall -Wextra -Wno-unused-parameter" t2-fpd t2-fp ||
	{ echo "t2-fpd/t2-fp do not build"; exit 1; }
K=$W/hal.sock
start_fpd() {
	rm -f "$K"	# a killed daemon leaves its socket file behind
	T2_FAKE_STAGES=2 T2_FAKE_TOUCH_MS=300 T2_FAKE_HAL_LOG=1 T2_FAKE_LOCKOUT=1 T2_FAKE_LOCKOUT_MS=1000 T2_FAKE_AUTO=0 \
		"$W/src/t2-fpd" -F -d "$W/data/%u/fpdata" -k "$W/gk" -P '' -S "$W/screen" -s "$K" \
		-A "$(id -u)" -L 60 -w 1 -W 1 >>"$W/fpd.log" 2>&1 &
	echo $! >"$W/pid"
	for i in $(seq 80); do [ -S "$K" ] && break; sleep 0.1; done
}
start_fpd
raw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode()); s.recv(400)' "$K" "$1"; }
fp() { "$W/src/t2-fp" -s "$K" "$@"; }
touches() { for t in "$@"; do raw "fake-touch $t"; done; }
pass=0 fail=0
check() {	# check NAME WANT-EXIT GOT-EXIT FILE PATTERN...
	name=$1 want=$2 got=$3 f=$4
	shift 4
	ok=1
	[ "$want" = "$got" ] || ok=0
	for p in "$@"; do grep -q -E -- "$p" "$f" || { ok=0; echo "   missing: $p"; }; done
	if [ $ok = 1 ]; then pass=$((pass + 1)); echo "PASS $name"; else fail=$((fail + 1)); echo "FAIL $name (exit $got, want $want)"; sed 's/^/   | /' "$f"; fi
}
# authenticate() calls of the daemon since byte offset $1 of its log
auths_since() { tail -c +$(($1 + 1)) "$W/fpd.log" | grep -c 'authenticate(gid'; }
cancels_since() { tail -c +$(($1 + 1)) "$W/fpd.log" | grep -c -E '^t2-fpd: cancel '; }
off() { wc -c <"$W/fpd.log"; }
sf() { "$W/src/t2-fp" -s "$K" status 2>/dev/null | tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
want() {	# want NAME VALUE FIELD...: the daemon's status fields
	name=$1 v=$2; shift 2
	got=; for f in "$@"; do got="$got$f=$(sf "$f") "; done
	if [ "$got" = "$v " ]; then pass=$((pass + 1)); echo "PASS $name ($got)"; else fail=$((fail + 1)); echo "FAIL $name: $got, want $v"; fi
}
logs() { if grep -q -E -- "$2" "$W/fpd.log"; then pass=$((pass + 1)); echo "PASS $1"; else fail=$((fail + 1)); echo "FAIL $1 (no '$2' in the daemon log)"; fi; }

fp pin set 1234 >/dev/null 2>&1
raw "fake-auto 1"
T2_PIN=1234 fp -t 20 enroll >"$W/enroll.txt" 2>&1 || { echo "setup enrollment failed"; cat "$W/enroll.txt"; exit 1; }
raw "fake-auto 0"

# 1. one session across a failed touch, a poor one, one without a verdict, then a match
o=$(off); touches bad lowq toofast rgood
fp auth >"$W/c1.txt" 2>&1; rc=$?
check "session across touches, match at touch 4" 0 $rc "$W/c1.txt" \
	'touch 1: no match, try again' 'touch 2: no match \(insufficient\), try again' \
	'touch 3: no verdict \(too fast\), try again: not a failed attempt' 'touch 4: MATCH fid' \
	'auth over: match fid [0-9]+ at touch 4 \(2 failed, 1 without'
[ "$(auths_since "$o")" = 1 ] && [ "$(cancels_since "$o")" = 0 ] && { pass=$((pass + 1)); echo "PASS one authenticate(), no cancel between touches"; } ||
	{ fail=$((fail + 1)); echo "FAIL authenticate() calls $(auths_since "$o"), cancels $(cancels_since "$o") (want 1, 0)"; }

# 2. the client's touch limit: cancelled after 2 failed touches
o=$(off); touches bad rbad
fp -N 2 auth >"$W/c2.txt" 2>&1; rc=$?
check "touch limit -N 2" 4 $rc "$W/c2.txt" 'touch 2: no match, try again' 'auth over: touch-limit after 2 touch'
[ "$(auths_since "$o")" = 1 ] && [ "$(cancels_since "$o")" = 1 ] && { pass=$((pass + 1)); echo "PASS one authenticate(), one cancel at the end"; } ||
	{ fail=$((fail + 1)); echo "FAIL authenticate() calls $(auths_since "$o"), cancels $(cancels_since "$o") (want 1, 1)"; }
grep -q 'authentication over: cancel 0 after 2 touch' "$W/fpd.log" && { pass=$((pass + 1)); echo "PASS daemon: auth-end cancel"; } ||
	{ fail=$((fail + 1)); echo "FAIL daemon log has no auth-end cancel"; }
raw "fake-touch good"; fp auth >/dev/null 2>&1	# reset the simulated lockout count

# 3. no touch: the daemon's time limit
fp -t 2 auth >"$W/c3.txt" 2>&1; rc=$?
check "time limit, no touch" 3 $rc "$W/c3.txt" 'auth over: timeout after 0 touch'

# 4. five failed touches in one session: the HAL's timed lockout ends it; held until cleared
touches bad bad bad bad bad
fp auth >"$W/c4.txt" 2>&1; rc=$?
check "timed lockout ends the session" 8 $rc "$W/c4.txt" 'touch 5: no match' \
	'lockout: too many failed attempts, no authentication for 1 s' 'auth over: lockout \(timed\) after 5 touch'
fp auth >"$W/c4b.txt" 2>&1; rc=$?
check "auth refused while locked out" 8 $rc "$W/c4b.txt" 'locked out: too many failed attempts, [0-9]+ s left'
want "timed lockout, the count mirrors the HAL's" "lockout_kind=timed fails_since_match=5" lockout_kind fails_since_match
logs "the type-7 layout decoded (kind 0, duration)" 'HAL lockout message #1: kind 0 .*duration 1000 ms'
sleep 1.5
logs "the HAL's 'cleared' message ends it" 'the HAL cleared its timed lockout'
want "after the lockout: allowed, the count kept" "lockout_kind=none fails_since_match=5" lockout_kind fails_since_match

# 4b. the lockout message before its verdict: the count is moved to 10, the verdict ignored
raw "fake-lockout-first 1"
touches bad bad bad bad bad
fp auth >"$W/c4c.txt" 2>&1; rc=$?
raw "fake-lockout-first 0"
check "lockout message first: the session ends at the 4th reported touch" 8 $rc "$W/c4c.txt" 'auth over: lockout \(timed\) after 4 touch'
want "count moved to the HAL's 10" "lockout_kind=timed fails_since_match=10" lockout_kind fails_since_match
logs "a verdict during the lockout is ignored" 'HAL result during the lockout ignored: authenticated 0'
sleep 1.5

# 5. at 15 failures since the last match: the PIN is required, the HAL never reaches 20
touches bad bad bad bad bad
fp auth >"$W/c5.txt" 2>&1; rc=$?
check "15 failures: PIN required" 9 $rc "$W/c5.txt" 'PIN required: too many failed touches' 'auth over: lockout-pin after 5 touch'
sleep 1.5	# the HAL's own timer clears its flag: the PIN stays required
fp auth >"$W/c5b.txt" 2>&1; rc=$?
check "auth refused, not a matter of time" 9 $rc "$W/c5b.txt" 'PIN required'
want "status: PIN required" "lockout_kind=pin lockout=-1 fails_since_match=15" lockout_kind lockout fails_since_match

# 5b. a crash does not end it: the new process has a fresh HAL but keeps the PIN requirement
kill -9 "$(cat "$W/pid")"; sleep 0.3
start_fpd
want "after a crash: still PIN required, the HAL's count at 0" "lockout_kind=pin fails_since_match=0" lockout_kind fails_since_match
fp auth >"$W/c5c.txt" 2>&1; rc=$?
check "after a crash: auth refused" 9 $rc "$W/c5c.txt" 'PIN required'

# 5c. the PIN: the daemon restarts its HAL process, everything starts at 0
pid0=$(cat "$W/pid"); o=$(off)
T2_PIN=1234 fp pin verify >"$W/c5d.txt" 2>&1; rc=$?
check "PIN verify restarts the HAL and waits for it" 0 $rc "$W/c5d.txt" 'restarts its HAL to clear the failure count' \
	'daemon back after' 'stage hal-restarted'
want "after the PIN: no lockout, count 0" "lockout_kind=none fails_since_match=0" lockout_kind fails_since_match
tail -c +$((o + 1)) "$W/fpd.log" | grep -q "previous session ended with 'closed-manual'" && kill -0 "$pid0" 2>/dev/null &&
	[ ! -e "$W/lockout" ] && { pass=$((pass + 1)); echo "PASS same pid, a clean close and a new HAL session, lock file gone"; } ||
	{ fail=$((fail + 1)); echo "FAIL restart in place"; }
touches bad bad bad bad good
fp auth >"$W/c5e.txt" 2>&1; rc=$?
check "the fresh HAL counts from 0: four failures and a match, no lockout" 0 $rc "$W/c5e.txt" 'touch 5: MATCH'

# 5d. the HAL's permanent message (if it ever comes): PIN, then restart
raw "fake-lockout 1"
want "permanent message: PIN required" "lockout_kind=pin hal_permanent=1" lockout_kind hal_permanent
fp auth >"$W/c5f.txt" 2>&1; rc=$?
check "permanent: auth refused" 9 $rc "$W/c5f.txt" 'PIN required'
T2_PIN=1234 fp pin verify >"$W/c5g.txt" 2>&1; rc=$?
check "permanent: the PIN restarts the HAL" 0 $rc "$W/c5g.txt" 'daemon back after'
want "permanent: over" "lockout_kind=none hal_permanent=0" lockout_kind hal_permanent

# 5e. a PIN verify with nothing to reset keeps the HAL
o=$(off)
T2_PIN=1234 fp pin verify >"$W/c5h.txt" 2>&1; rc=$?
[ $rc = 0 ] && ! grep -q 'restarts its HAL' "$W/c5h.txt" && tail -c +$((o + 1)) "$W/fpd.log" | grep -q 'the HAL is kept' &&
	{ pass=$((pass + 1)); echo "PASS PIN verify without failures: no restart"; } || { fail=$((fail + 1)); echo "FAIL PIN verify without failures"; cat "$W/c5h.txt"; }

# 6. report mode, screen off during the session: cancel, authenticate() again, the session goes on
raw "screen-mode report"
o=$(off)
( sleep 0.7; raw "fake-touch bad"; sleep 0.5; raw "screen 0"; sleep 0.5; raw "fake-touch good" ) &
bg=$!
fp auth >"$W/c6.txt" 2>&1; rc=$?
wait $bg
raw "screen 1"
raw "screen-mode hold"
check "screen-off restart keeps the session" 0 $rc "$W/c6.txt" 'touch 1: no match' \
	'screen off: the daemon started the authentication again' 'touch 2: MATCH'
[ "$(auths_since "$o")" = 2 ] && tail -c +$((o + 1)) "$W/fpd.log" | grep -q 'again after the screen-off = 0' &&
	{ pass=$((pass + 1)); echo "PASS two authenticate() calls, the second after the screen-off"; } ||
	{ fail=$((fail + 1)); echo "FAIL authenticate() calls $(auths_since "$o") (want 2)"; }
grep -q 'screen off reported to the driver' "$W/fpd.log" && [ "$(cat "$W/screen")" = 1 ] &&
	{ pass=$((pass + 1)); echo "PASS screen state reached the driver attribute"; } ||
	{ fail=$((fail + 1)); echo "FAIL screen attribute"; }

# 7. status carries the counters
raw "status" >/dev/null
fp status >"$W/c7.txt" 2>&1; rc=$?
check "status counters" 0 $rc "$W/c7.txt" 'lockout_kind=none' 'fails_since_match=0' 'touches=[1-9][0-9]*' 'screen_restarts=1'

echo "$pass passed, $fail failed"
if [ $fail = 0 ]; then echo "PASS auth session"; else echo "FAIL auth session"; [ -n "${KEEP:-}" ] || tail -60 "$W/fpd.log"; fi
