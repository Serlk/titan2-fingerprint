#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC test of the PAM stacks of titan2-fingerprint-pam (pam/t2-lockscreen, pam/passwd) with pam_t2fp.so and
# t2-fp-pam-helper against the real t2-fprintd and t2-fpd (simulated HAL) on a private session
# bus. The shipped service files are used as they are, with three test substitutions: the
# faillock directories go to the work directory, unlock times are scaled to 3..24 s (faillock
# counts whole seconds), base-account is pam_permit, and
# pam_unix is pam_t2test.so with a password file. Driven by vm/pam-try (pam_start_confdir).
#   dbus-run-session -- sh pam-stack-dry.sh      expected last line: PASS pam stacks
#   (the root-only part, a forced PIN replacement, runs again inside "unshare -r")
#   KEEP=1 keeps the work directory. Needs a short TMPDIR, libpam/pam_faillock, dbus-dev.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] || { echo "run it under dbus-run-session"; exit 2; }
W=${T2_PS_WORK:-$(mktemp -d)}
PART=${T2_PS_PART:-user}
if [ -z "${T2_PS_WORK:-}" ]; then
	[ -n "${KEEP:-}" ] && echo "work directory $W" ||
		trap 'kill $(cat "$W/pids" 2>/dev/null) 2>/dev/null; rm -rf "$W"' EXIT
fi
mkdir -p "$W/src" "$W/gk" "$W/data" "$W/conf"
: >"$W/pids"
if [ ! -x "$W/src/t2-fpd" ]; then
	VR=$(cd "${VENDOR_RUNTIME:-$HERE/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || { echo "set VENDOR_RUNTIME (titan2-vendor-runtime of titan2-tools)"; exit 1; }
	cp -r "$HERE/src" "$HERE/include" "$HERE/Makefile" "$HERE/pam" "$HERE/vm" "$W/src/"
	(cd "$W/src" &&
	 make -s VENDOR_RUNTIME="$VR" FAKE_ONLY=1 t2-fpd t2-fprintd t2-fp pam_t2fp.so t2-fp-pam-helper >/dev/null 2>&1 &&
	 ${CC:-cc} -O2 -Wall -o pam-try vm/pam-try.c -lpam &&
	 ${CC:-cc} -O2 -Wall -fPIC -shared -o pam_t2test.so vm/pam_t2test.c -lpam) ||
		{ echo "the test pieces do not build"; exit 1; }
fi
S=$W/src
K=$W/hal.sock
ME=${T2_PS_USER:-$(id -un)}
raw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode()); s.recv(400)' "$K" "$1"; }
fp() { "$S/t2-fp" -s "$K" "$@"; }
sf() { fp status 2>/dev/null | tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
pass=0 fail=0
res() { if [ "$1" = 1 ]; then pass=$((pass + 1)); echo "PASS $2"; else fail=$((fail + 1)); echo "FAIL $2"; [ -n "${3:-}" ] && sed 's/^/   | /' "$3"; fi; }
ok() { [ $? = 0 ] && echo 1 || echo 0; }
try() { T2_PAM_ANSWERS=$2 "$S/pam-try" -c "$W/conf" $3 "$1" "$ME" >"$4" 2>&1; }

# --- the stacks: the shipped files with the test substitutions ------------------------------
for n in 1 2 3 4 5 6; do mkdir -p "$W/fl/$n"; chmod 1733 "$W/fl/$n"; done
printf 'auth required %s/pam_t2test.so pwfile=%s/pw\n' "$S" "$W" >"$W/conf/base-auth"
printf 'account required pam_permit.so\n' >"$W/conf/base-account"
printf 'password required %s/pam_t2test.so pwfile=%s/pw\n' "$S" "$W" >"$W/conf/base-password"
for f in t2-lockscreen passwd; do
	sed -e "s#/var/lib/t2-lockscreen/faillock#$W/fl#g" \
	    -e 's/unlock_time=30 /unlock_time=3 /; s/unlock_time=60 /unlock_time=8 /; s/unlock_time=120 /unlock_time=12 /' \
	    -e 's/unlock_time=240 /unlock_time=16 /; s/unlock_time=480 /unlock_time=20 /; s/unlock_time=900 /unlock_time=24 /' \
	    -e "s#pam_unix.so.*#$S/pam_t2test.so pwfile=$W/pw#" \
	    -e "s#pam_t2fp.so#$S/pam_t2fp.so helper=$S/t2-fp-pam-helper session_bus#" "$S/pam/$f" >"$W/conf/$f"
done

# --- daemons ----------------------------------------------------------------------------------
rm -f "$K"
T2_FAKE_STAGES=2 T2_FAKE_TOUCH_MS=300 T2_FAKE_AUTO=0 T2_FAKE_LOCKOUT=1 T2_FAKE_LOCKOUT_MS=1000 \
	"$S/t2-fpd" -F -u '' -d "$W/data/%u/fpdata" -k "$W/gk" -P '' -S "$W/screen" -s "$K" \
	-A "$(id -u)" -w 1 >>"$W/fpd.log" 2>&1 &
echo $! >>"$W/pids"
for i in $(seq 80); do [ -S "$K" ] && break; sleep 0.1; done
printf 'user %s 0\n' "$ME" >"$W/fingers"
printf 'map = %s\nhal_socket = %s\nowner_group = %s\n' "$W/fingers" "$K" "$(id -gn)" >"$W/conf.fpd"
"$S/t2-fprintd" -c "$W/conf.fpd" --session >>"$W/fprintd.log" 2>&1 &
echo $! >>"$W/pids"
sleep 1
back() {	# wait until t2-fpd answers with no lockout and no failed touch counted
	for i in $(seq 60); do
		[ "$(sf lockout_kind)" = none ] && [ "$(sf fails_since_match)" = 0 ] && return 0
		sleep 0.25
	done
	return 1
}

if [ "$PART" = root ]; then
	# --- as "root" (user namespace): passwd replaces a gatekeeper PIN that does not match ---
	echo 2580 >"$W/pw"
	fp pin set 9999 >/dev/null 2>&1
	try passwd 1357:1357 -p "$W/r1.txt"
	rc=$?
	[ $rc = 0 ] && grep -q 'Fingerprint PIN replaced by the new password' "$W/r1.txt" &&
		T2_PIN=1357 fp pin verify >/dev/null 2>&1
	res $(ok) "root's passwd: the gatekeeper PIN (9999) is replaced by the new password" "$W/r1.txt"
	T2_PIN=1357 fp pin set 2468 >/dev/null 2>&1	# the migration: the gatekeeper PIN by hand first
	try passwd 2468:2468 -p "$W/r2.txt"
	rc=$?
	[ $rc = 0 ] && grep -q 'is the new password already' "$W/r2.txt" && T2_PIN=2468 fp pin verify >/dev/null 2>&1
	res $(ok) "root's passwd to the PIN gatekeeper has already: nothing replaced" "$W/r2.txt"
	kill $(cat "$W/pids") 2>/dev/null
	echo "$pass passed, $fail failed (root part)"
	[ $fail = 0 ]
	exit
fi

# --- 1. t2-lockscreen: the PIN and faillock ------------------------------------------------------
echo 2580 >"$W/pw"
try t2-lockscreen 2580 "" "$W/a1.txt"
res $(ok) "the right PIN unlocks" "$W/a1.txt"
for i in 1 2 3 4; do try t2-lockscreen 1111 "" "$W/a2.txt"; done
try t2-lockscreen 2580 "" "$W/a3.txt"
res $(ok) "four wrong PINs: no pause, the right one works (and resets the count)" "$W/a3.txt"
for i in 1 2 3 4 5; do try t2-lockscreen 1111 "" "$W/a4.txt"; done
try t2-lockscreen 2580 "" "$W/a5.txt"; rc=$?
[ $rc = 1 ] && grep -q -E 'account is locked|left to unlock' "$W/a5.txt" && ! grep -q 'Password:' "$W/a5.txt"
res $(ok) "after 5 wrong PINs the right one is refused with faillock's message, not even asked" "$W/a5.txt"
sleep 4
try t2-lockscreen 2580 "" "$W/a6.txt"
res $(ok) "after the pause (scaled: 3 s) the right PIN unlocks" "$W/a6.txt"
for i in 1 2 3 4 5; do try t2-lockscreen 1111 "" "$W/a7.txt"; done
for i in 1 2 3 4 5; do sleep 4; try t2-lockscreen 1111 "" "$W/a7.txt"; done
sleep 4
try t2-lockscreen 2580 "" "$W/a8.txt"; rc=$?
[ $rc = 1 ] && grep -q -E 'locked due to 10 failed|left to unlock' "$W/a8.txt"
res $(ok) "10 wrong PINs: the second step holds longer than the first (scaled: 8 s vs 3 s)" "$W/a8.txt"
sleep 5
try t2-lockscreen 2580 "" "$W/a9.txt"
res $(ok) "after the longer pause the right PIN unlocks" "$W/a9.txt"
ls "$W/fl/1" "$W/fl/6" >"$W/fl.txt" 2>&1
grep -q "$ME" "$W/fl.txt"
res $(ok) "tally files in the service's own directories" "$W/fl.txt"

# --- 2. t2-lockscreen: the fingerprint lockout ends with the same PIN ---------------------------
fp pin set 2580 >/dev/null 2>&1
o=$(wc -c <"$W/fpd.log")
try t2-lockscreen 2580 "" "$W/b1.txt"
sleep 1
! tail -c +$((o + 1)) "$W/fpd.log" | grep -q 'unlock\|PIN verified'
res $(ok) "nothing locked, nothing counted: the PIN is not handed to gatekeeper" "$W/fpd.log"
raw "fake-lockout 1"
[ "$(sf lockout_kind)" = pin ]
res $(ok) "the sensor requires the PIN (permanent message)"
try t2-lockscreen 1111 "" "$W/b2.txt"
sleep 1
[ "$(sf lockout_kind)" = pin ]
res $(ok) "a wrong PIN does not touch the sensor's lockout"
try t2-lockscreen 2580 "" "$W/b3.txt"; rc=$?
[ $rc = 0 ]
res $(ok) "the right PIN unlocks at once" "$W/b3.txt"
back
res $(ok) "...and in the background the sensor's lockout ends (t2-fpd restarted its HAL)" "$W/fpd.log"
grep -q 'PIN verified: .*restarting the HAL process' "$W/fpd.log"
res $(ok) "t2-fpd log: PIN verified, HAL restart"
for i in 1 2; do raw "fake-touch bad"; done
fp -N 2 auth >/dev/null 2>&1
[ "$(sf fails_since_match)" = 2 ]
res $(ok) "two failed touches counted"
try t2-lockscreen 2580 "" "$W/b4.txt"
back
res $(ok) "a PIN unlock clears counted failed touches too"
T2_PIN=2580 fp pin set 7777 >/dev/null 2>&1
raw "fake-lockout 1"
try t2-lockscreen 2580 "" "$W/b5.txt"; rc=$?
sleep 1.5
[ $rc = 0 ] && [ "$(sf lockout_kind)" = pin ]
res $(ok) "account password != gatekeeper PIN: the unlock works, the sensor stays locked" "$W/b5.txt"
T2_PIN=7777 fp pin verify >/dev/null 2>&1; back

# --- 3. passwd: the new password becomes the gatekeeper PIN ----------------------------------
fp pin clear >/dev/null 2>&1
echo 2580 >"$W/pw"
try passwd 2580:1470:1470 -p "$W/c1.txt"; rc=$?
[ $rc = 0 ] && grep -q 'Fingerprint PIN set to the new password' "$W/c1.txt" && [ "$(cat "$W/pw")" = 1470 ] &&
	T2_PIN=1470 fp pin verify >/dev/null 2>&1
res $(ok) "no gatekeeper PIN yet: passwd sets it to the new password" "$W/c1.txt"
try passwd 1470:3690:3690 -p "$W/c2.txt"; rc=$?
[ $rc = 0 ] && grep -q 'Fingerprint PIN changed with the password' "$W/c2.txt" && T2_PIN=3690 fp pin verify >/dev/null 2>&1
res $(ok) "gatekeeper PIN = old password: changed together" "$W/c2.txt"
try passwd 0000:4444:4444 -p "$W/c3.txt"; rc=$?
[ $rc = 1 ] && ! grep -q 'Fingerprint' "$W/c3.txt" && [ "$(cat "$W/pw")" = 3690 ] && T2_PIN=3690 fp pin verify >/dev/null 2>&1
res $(ok) "a failed password change does not reach the gatekeeper" "$W/c3.txt"
T2_PIN=3690 fp pin set 9999 >/dev/null 2>&1
try passwd 3690:5555:5555 -p "$W/c4.txt"; rc=$?
[ $rc = 0 ] && grep -q 'not the old password. As root: passwd' "$W/c4.txt" && T2_PIN=9999 fp pin verify >/dev/null 2>&1
res $(ok) "gatekeeper PIN differs (as the user): the password changes, the gatekeeper PIN stays, a hint" "$W/c4.txt"
T2_PIN=9999 fp pin set 5555 >/dev/null 2>&1
try passwd 5555:abcd:abcd -p "$W/c5.txt"; rc=$?
[ $rc = 0 ] && grep -q 'Fingerprint PIN changed with the password' "$W/c5.txt" && T2_PIN=abcd fp pin verify >/dev/null 2>&1
res $(ok) "a non-numeric password is synced like any other" "$W/c5.txt"
try passwd abcd:12:12 -p "$W/c6.txt"; rc=$?
[ $rc = 0 ] && grep -q 'needs at least 4 characters' "$W/c6.txt" && T2_PIN=abcd fp pin verify >/dev/null 2>&1
res $(ok) "a password shorter than 4: changed, the fingerprint PIN is not" "$W/c6.txt"
kill "$(sed -n 2p "$W/pids")"; sleep 0.3
try passwd 12:2468:2468 -p "$W/c7.txt"; rc=$?
[ $rc = 0 ] && grep -q 'fingerprint service is not running' "$W/c7.txt"
res $(ok) "t2-fprintd down: the password changes, the message says so" "$W/c7.txt"
"$S/t2-fprintd" -c "$W/conf.fpd" --session >>"$W/fprintd.log" 2>&1 &
echo $! >>"$W/pids"
sleep 1

# --- 4. the root part, in a user namespace ----------------------------------------------------
kill $(cat "$W/pids") 2>/dev/null; sleep 0.5
rm -rf "$W/gk" "$W/data" "$W/fl" "$W/state" "$W/lockout"; mkdir -p "$W/gk" "$W/data"
if unshare -r true 2>/dev/null; then
	T2_PS_WORK=$W T2_PS_PART=root T2_PS_USER=$ME unshare -r dbus-run-session -- sh "$0" >"$W/root.txt" 2>&1
	rc=$?
	grep -E '^(PASS|FAIL)' "$W/root.txt"
	[ $rc = 0 ] && pass=$((pass + 1)) || { fail=$((fail + 1)); tail -20 "$W/root.txt"; }
else
	echo "SKIP root part: no user namespaces here"
fi

echo "$pass passed, $fail failed"
if [ $fail = 0 ]; then echo "PASS pam stacks"; else echo "FAIL pam stacks"; tail -30 "$W/fpd.log"; fi
