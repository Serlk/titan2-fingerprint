#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# End-to-end bench for t2-fpd (simulated HAL, -F) + t2-fprintd: the real
# fprintd clients (fprintd-list/enroll/verify/delete), pam_fprintd through
# pam-try, the PIN/unlock extension, authorization, HAL daemon restarts.
# Runs as root in an Alpine system (x86_64 docker container or a qemu VM):
#   sh vm/fpd-test.sh /path/to/titan2-fingerprint    (FAKE_ONLY=1 for a build without libdl_bio)
# VENDOR_RUNTIME: titan2-vendor-runtime sources (default: ../titan2-tools/tools/titan2-vendor-runtime
# next to the checkout; git clone https://github.com/Serlk/titan2-tools).
# Needs: build-base dbus dbus-dev linux-pam-dev fprintd fprintd-pam glib (gdbus).
set -u
SRC=$(cd "${1:-$(dirname "$0")/..}" && pwd)
VENDOR_RUNTIME=$(cd "${VENDOR_RUNTIME:-$SRC/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || exit 1
export VENDOR_RUNTIME
W=/tmp/fpd-bench
pass=0 fail=0
rm -rf $W && mkdir -p $W && cp -r "$SRC" $W/src
cd $W/src || exit 1
echo "## build (FAKE_ONLY=${FAKE_ONLY:-0})"
make clean >/dev/null
if [ "${FAKE_ONLY:-0}" = 1 ]; then
	make FAKE_ONLY=1 CFLAGS="-O2 -g -Wall -Wextra -Wno-unused-parameter" 2>&1 | grep -E 'warning|error'
else
	make t2-fpd t2-fprintd t2-fpctl CFLAGS="-O2 -g -Wall -Wextra -Wno-unused-parameter" 2>&1 | grep -E 'warning|error'
fi
cc -O2 -Wall -o $W/pam-try vm/pam-try.c -lpam || exit 1
for b in t2-fpd t2-fprintd t2-fpctl; do [ -x $b ] || { echo "no $b"; exit 1; }; done
B=$W/src

ok() { pass=$((pass + 1)); echo "PASS: $*"; }
ko() { fail=$((fail + 1)); echo "FAIL: $*"; }
# expect RC PATTERN DESCRIPTION -- command...
expect() {
	want=$1 pat=$2 what=$3
	shift 4
	out=$("$@" 2>&1)
	rc=$?
	echo "$out" | sed 's/^/    | /'
	if [ "$rc" = "$want" ] && { [ -z "$pat" ] || echo "$out" | grep -qE "$pat"; }; then
		ok "$what"
	else
		ko "$what (rc $rc, want $want, pattern '$pat')"
	fi
}
as() { u=$1; shift; su -s /bin/sh "$u" -c "$*"; }

echo "## users and bus"
id fpsys >/dev/null 2>&1 || adduser -D -u 1000 fpsys 2>/dev/null || adduser -D fpsys
id alice >/dev/null 2>&1 || adduser -D alice
id bob >/dev/null 2>&1 || adduser -D bob
addgroup alice wheel 2>/dev/null
# t2-fprintd owns the name; the libfprint daemon must never be activated instead
rm -f /usr/share/dbus-1/system-services/net.reactivated.Fprint.service
install -Dm644 dbus/t2-fprintd.conf /usr/share/dbus-1/system.d/t2-fprintd.conf
pkill -f t2-fprintd; pkill -f t2-fpd; pkill dbus-daemon; sleep 0.3
mkdir -p /run/dbus && rm -f /run/dbus/dbus.pid /run/dbus/system_bus_socket
dbus-uuidgen --ensure
dbus-daemon --system --fork || exit 1

echo "## daemons"
D=$W/state
mkdir -p $D/data $D/gk /run/t2-fpd $D/lib
rm -f /run/t2-fpd/state	# a fresh "boot": no re-open gap from an earlier run
chown -R 1000:1000 $D/data $D/gk /run/t2-fpd
: >$D/screen && chown 1000 $D/screen
cat >$W/t2-fpd.conf <<EOF
owner_group = wheel
enroll_token = gatekeeper
unlock_ttl = 120
map = $D/lib/fingers
hal_socket = /run/t2-fpd/hal.sock
EOF
start_fpd() {
	T2_FAKE_STAGES=5 T2_FAKE_TOUCH_MS=200 $B/t2-fpd -F -d $D/data/%u/fpdata -k $D/gk \
		-P '' -S $D/screen -u 1000 -g 1000 -x '' >>$W/t2-fpd.log 2>&1 &
	FPD=$!
	for i in $(seq 50); do [ -S /run/t2-fpd/hal.sock ] && break; sleep 0.1; done
}
start_fpd
$B/t2-fprintd -c $W/t2-fpd.conf >>$W/t2-fprintd.log 2>&1 &
FPR=$!
sleep 1.5

echo "## checks"
expect 0 'uid 1000 .*comm android.hardwar' "t2-fpd dropped to uid 1000, comm set" -- cat $W/t2-fpd.log
expect 0 'android.hardwar' "t2-fpd process comm" -- cat /proc/$FPD/comm
expect 0 '^1$' "screen on reported to the driver attribute" -- cat $D/screen
expect 0 'net.reactivated.Fprint.Device' "introspection of the device" -- \
	gdbus introspect --system -d net.reactivated.Fprint -o /net/reactivated/Fprint/Device/0
expect 0 "Device/0" "GetDefaultDevice" -- \
	gdbus call --system -d net.reactivated.Fprint -o /net/reactivated/Fprint/Manager \
	-m net.reactivated.Fprint.Manager.GetDefaultDevice
expect 0 "'scan-type': <'press'>" "properties" -- \
	gdbus call --system -d net.reactivated.Fprint -o /net/reactivated/Fprint/Device/0 \
	-m org.freedesktop.DBus.Properties.GetAll net.reactivated.Fprint.Device
expect 0 'no fingers enrolled|has no fingers enrolled' "fprintd-list: nothing yet" -- fprintd-list alice
expect 1 'Enrollment is locked' "enroll without unlock is refused (gatekeeper mode)" -- \
	as alice "$B/t2-fpctl enroll"
expect 0 'PIN set' "alice sets her PIN" -- as alice "T2_PIN=1234 $B/t2-fpctl pin set"
expect 1 'T2_PIN_CURRENT' "changing the PIN needs the current one" -- \
	as alice "T2_PIN=5555 $B/t2-fpctl pin set </dev/null"
expect 1 'Wrong PIN' "unlock with a wrong PIN" -- as alice "T2_PIN=9999 $B/t2-fpctl unlock"
expect 0 'unlocked for 60 s' "unlock with the PIN" -- as alice "T2_PIN=1234 $B/t2-fpctl unlock 60"
expect 0 'unlocked' "state shows the unlock" -- as alice "$B/t2-fpctl state"
expect 0 'enroll-completed' "fprintd-enroll (real client) right-index-finger" -- \
	as alice "fprintd-enroll"
expect 0 'enroll-completed' "second finger with the same unlock (t2-fpctl)" -- \
	as alice "$B/t2-fpctl enroll left-thumb"
expect 0 'right-index-finger' "fprintd-list shows the prints" -- fprintd-list alice
expect 0 'finger alice right-index-finger' "finger map written" -- cat $D/lib/fingers
expect 0 'verify-match' "fprintd-verify: match" -- as alice "fprintd-verify"
$B/t2-fpctl hal 'fake-touch bad' >/dev/null
expect 1 'verify-no-match' "fprintd-verify: no match" -- as alice "fprintd-verify"
expect 0 'verify-match' "verify a named finger" -- as alice "$B/t2-fpctl verify left-thumb"
expect 1 'NoEnrolledPrints|No such print' "verify a finger that is not enrolled" -- \
	as alice "$B/t2-fpctl verify right-thumb"

echo "## PAM"
cat >/etc/pam.d/t2fptest <<EOF
auth required pam_fprintd.so max-tries=3 timeout=10
account required pam_permit.so
EOF
expect 0 'Success' "pam_fprintd as root (sudo/login case)" -- $W/pam-try t2fptest alice
$B/t2-fpctl hal 'fake-touch bad' >/dev/null
expect 0 'Success' "pam_fprintd: one no-match, then match (retry)" -- $W/pam-try t2fptest alice
expect 0 'Success' "pam_fprintd as the user (screen-locker case)" -- as alice "$W/pam-try t2fptest alice"
for i in 1 2 3; do $B/t2-fpctl hal 'fake-touch bad' >/dev/null; done
expect 1 'exhausted maximum number of retries' "pam_fprintd: three no-matches fail (PAM_MAXTRIES)" -- $W/pam-try t2fptest alice
$B/t2-fpctl hal 'fake-auto 0' >/dev/null
$B/t2-fpctl hal 'cancel' >/dev/null
expect 1 '' "pam_fprintd: no finger within the timeout fails" -- \
	sh -c "sed -i 's/timeout=10/timeout=3/' /etc/pam.d/t2fptest; $W/pam-try t2fptest alice"
$B/t2-fpctl hal 'fake-auto 1' >/dev/null
sed -i 's/timeout=3/timeout=10/' /etc/pam.d/t2fptest
expect 1 '' "pam_fprintd: bob has no prints -> not authenticated" -- $W/pam-try t2fptest bob

echo "## authorization"
expect 1 'setusername' "bob cannot list alice's prints" -- as bob "fprintd-list alice"
expect 1 'setusername' "bob cannot verify as alice" -- as bob "$B/t2-fpctl -u alice verify"
expect 1 'enroll' "bob (not in wheel) cannot enroll" -- as bob "$B/t2-fpctl enroll"
expect 1 'enroll' "bob cannot set a PIN" -- as bob "T2_PIN=4321 $B/t2-fpctl pin set"
expect 1 'not claimed|ClaimDevice' "VerifyStart without Claim" -- \
	as bob "gdbus call --system -d net.reactivated.Fprint -o /net/reactivated/Fprint/Device/0 -m net.reactivated.Fprint.Device.VerifyStart any"

echo "## HAL daemon restart"
kill $FPD; wait $FPD 2>/dev/null
start_fpd
sleep 3
expect 0 'connected to t2-fpd' "t2-fprintd reconnected" -- tail -5 $W/t2-fprintd.log
expect 0 'verify-match' "verify after the HAL daemon restart" -- as alice "fprintd-verify"
expect 1 'Enrollment is locked' "the unlock died with the HAL daemon (memory only)" -- \
	as alice "$B/t2-fpctl enroll right-thumb"
$B/t2-fpctl hal 'fake-auto 0' >/dev/null
( sleep 1.5; kill $FPD ) &
expect 1 'verify-disconnected' "HAL daemon dies during verify -> verify-disconnected" -- \
	as alice "$B/t2-fpctl verify"
wait $FPD 2>/dev/null
start_fpd
sleep 3

echo "## unsigned / auto token modes"
sed -i 's/^enroll_token = .*/enroll_token = unsigned/' $W/t2-fpd.conf
kill $FPR; wait $FPR 2>/dev/null
$B/t2-fprintd -c $W/t2-fpd.conf >>$W/t2-fprintd.log 2>&1 &
FPR=$!
sleep 1.5
expect 1 'enroll-failed' "unsigned token refused by a TA that wants signed ones" -- \
	as alice "$B/t2-fpctl enroll right-thumb"
kill $FPD; wait $FPD 2>/dev/null
T2_FAKE_ACCEPT_UNSIGNED=1 T2_FAKE_STAGES=5 T2_FAKE_TOUCH_MS=200 $B/t2-fpd -F -d $D/data/%u/fpdata \
	-k $D/gk -P '' -S $D/screen -u 1000 -g 1000 -x '' >>$W/t2-fpd.log 2>&1 &
FPD=$!
sleep 3
expect 0 'enroll-completed' "unsigned token accepted by a TA that allows it" -- \
	as alice "$B/t2-fpctl enroll right-thumb"

echo "## delete"
expect 0 'right-thumb' "three prints before delete" -- fprintd-list alice
expect 0 '' "fprintd-delete alice" -- fprintd-delete alice
expect 0 'no fingers enrolled|has no fingers enrolled' "nothing left" -- fprintd-list alice
expect 0 'complete$' "nothing left in the HAL group" -- $B/t2-fpctl hal 'enumerate 0'

echo "## logs"
tail -40 $W/t2-fprintd.log | sed 's/^/    fprintd | /'
tail -25 $W/t2-fpd.log | sed 's/^/    fpd | /'
kill $FPR $FPD 2>/dev/null
echo "## result: $pass passed, $fail failed"
[ $fail = 0 ]
