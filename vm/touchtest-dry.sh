#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC dry run of files/t2-fp-touchtest: fake focaltech_fp sysfs (status, irq_log), stub
# rc-service/su/modprobe/dmesg/id/apk and a fake HAL whose interrupts go through a chosen
# part of the chain.
#   sh touchtest-dry.sh [A|B1|B1s|B2|B3|C|D|E|F|S]   expected verdict tag (default A)
#     A   interrupt fetched, worker woke, finger/image/result lines
#     B1  fetched, nothing after it (semaphore route check passed)
#     B1s the same with a failing semaphore route check
#     B2  interrupt never fetched (pending)
#     B3  fetched, worker woke, nothing else
#     C   INT line moves, no interrupt       D  nothing, calibration overflow
#     E   nothing at all                     F  enrollment does not start (exit 7)
#     S   only SCREEN_ON masks are read in the touch window: must not count as a touch (-> B2)
#   SHOW=1 prints the script's output, KEEP=1 keeps the work directory
set -u
CASE=${1:-A}
EXPECT=$CASE
[ "$CASE" = S ] && EXPECT=B2
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
[ -n "${KEEP:-}" ] && echo "work directory $W" || trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/sys" "$W/par" "$W/hal" "$W/out"
for p in trace_ioctl line_poll_ms irq_trigger; do echo 1 >"$W/par/$p"; done
: >"$W/sys/line_poll"; : >"$W/sys/irq_log"; mkdir -p "$W/gk"; : >"$W/gk/0.key"; : >"$W/dmesg"
mknod "$W/dev" c 1 3 2>/dev/null || cp -a /dev/null "$W/dev" 2>/dev/null
[ -c "$W/dev" ] || ln -sf /dev/null "$W/dev"
# status generator: counters grow during the "touch" phase per CASE
cat >"$W/bin/mkstatus" <<EOS
#!/bin/sh
i=\$(cat "$W/irq" 2>/dev/null || echo 3); r=\$(cat "$W/rise" 2>/dev/null || echo 0); f=\$(cat "$W/fetched" 2>/dev/null || echo 3)
printf 'inited 1 power 1 irq 33 enabled 1 wake 1 trigger 0x1\nirq_count %s last_ms 0 line_at_irq 1\nint_line 0 rst_line 1 rst_set 1\nevent_type 3 events 0x0\nioctls 9 last_nr 0x13 last_ret 0\nline_poll_ms 5 line_rises %s line_falls %s line_high 0/100\npoll_calls 9 poll_ready 3 level 0 lvl_masked 0\nhold_irq 0 hold_hal 0\nsession 1 irq_fetched %s irq_dropped 0\n' \$i \$r \$r \$f >"$W/sys/status"
EOS
for c in rc-service modprobe; do printf '#!/bin/sh\nexit 0\n' >"$W/bin/$c"; done
printf '#!/bin/sh\necho "bionic_translation-0_git20260317-r107 aarch64 {bionic_translation} (Apache-2.0) [installed]"\n' >"$W/bin/apk"
printf '#!/bin/sh\n[ "$1" = -u ] && echo 0 || command -p id "$@"\n' >"$W/bin/id"
printf '#!/bin/sh\ncat "%s/dmesg"\n' "$W" >"$W/bin/dmesg"
# su -s /bin/sh USER -c CMD  -> run CMD here
printf '#!/bin/sh\nshift 3; exec sh -c "$2"\n' >"$W/bin/su"
# the semaphore route check
if [ "$CASE" = B1s ]; then
	printf '#!/bin/sh\necho "provider: sem_getvalue  -> sem_getvalue in /lib/ld-musl-aarch64.so.1"\necho "t2-fp-semtest: FAILED"\nexit 1\n' >"$W/semtest"
else
	printf '#!/bin/sh\necho "provider: sem_getvalue  -> bionic_sem_getvalue in /usr/lib/libpthread_bio.so.0"\necho "t2-fp-semtest: PASSED"\n' >"$W/semtest"
fi
# fake HAL (installed as the service-name copy by the script): one clock for all three domains
cat >"$W/t2-fp" <<EOS
#!/bin/sh
now() { cut -d' ' -f1 /proc/uptime; }
[ "\$1" = now ] && { t=\$(now); echo "mono \$t boot \$t wall \$t"; exit 0; }
out() { echo "[\$(now)] \$*"; }
km() { echo "[ \$(now)] focaltech_fp fingerprint: \$*" >>"$W/dmesg"; }
out "t2-fp: session pid \$\$ uid 1000 command enroll"
out "t2-fp: stage profile"
out "t2-fp: root /var/lib/titan2-vendor"
out "t2-fp: stage gatekeeper-open"
[ "$CASE" = F ] && { out "t2-fp: enroll = -203; touch the sensor repeatedly"; exit 7; }
[ "$CASE" = D ] && echo "[ 1.0] tkcore: W focaltech:ft93xx:img: usTempDAC: 197, image dac over flow" >>"$W/dmesg"
out "t2-fp: stage enroll-started"
out "t2-fp: enroll = 0; touch the sensor repeatedly"
t=\$(echo "\$*" | sed 's/.*-t \([0-9]*\).*/\1/'); n=0
while [ \$n -lt \$t ]; do
	sleep 1; n=\$((n + 1))
	if [ \$n -gt 4 ] && [ \$n -lt 7 ]; then
		i=\$((\$(cat "$W/irq" 2>/dev/null || echo 3) + 1))
		case $CASE in
		A|B1|B1s|B3)
			echo \$i >"$W/irq"; echo \$((\$(cat "$W/fetched" 2>/dev/null || echo 3) + 1)) >"$W/fetched"
			echo "#\$i \$(now) line 1 events 0x1 fetched +150 us" >>"$W/sys/irq_log"
			km "ioctl GET_EVENT_INFO -> 0 events 0x1 (irq_count \$i)" ;;
		B2)
			echo \$i >"$W/irq"
			echo "#\$i \$(now) line 1 events 0x1 pending" >>"$W/sys/irq_log" ;;
		S)
			echo \$i >"$W/irq"
			echo "#\$i \$(now) line 1 events 0x1 pending" >>"$W/sys/irq_log"
			km "ioctl GET_EVENT_INFO -> 0 events 0x2 (irq_count \$i)" ;;
		C) echo \$((\$(cat "$W/rise" 2>/dev/null || echo 0) + 1)) >"$W/rise" ;;
		esac
		sleep 0.1
		case $CASE in
		A) out "D/focaltech: got the device event."; out "D/focaltech: got finger touched event."
		   out "D/focaltech: got image ready event."; out "[hal] acquired: 0 (good)" ;;
		B3) out "D/focaltech: got the device event." ;;
		esac
	fi
	"$W/bin/mkstatus"
done
out "[hal] error: 3 (timeout)"
out "t2-fp: post_enroll = 0, fid 0"
EOS
chmod +x "$W/bin/"* "$W/t2-fp" "$W/semtest"
"$W/bin/mkstatus"
# the "touch" counters only move after the baseline: the fake HAL acts at 4 s < n < 7 s, the
# baseline lasts 2 s (plus the start-up second), so it must be quiet
T2_PIN=1234 PATH="$W/bin:$PATH" T2_TT_SYS="$W/sys" T2_TT_PAR="$W/par" T2_TT_DEV="$W/dev" \
	T2_TT_GKKEY="$W/gk/0.key" T2_TT_DATA="$W" T2_TT_T2FP="$W/t2-fp" T2_TT_HALDIR="$W/hal" \
	T2_TT_SEMTEST="$W/semtest" \
	sh "$HERE/files/t2-fp-touchtest" -y -q 2 -w 6 -o "$W/out" </dev/null >"$W/log" 2>&1
v=$(sed -n 's/^verdict: \([A-Za-z0-9]*\):.*/\1/p' "$W/out/summary.txt" 2>/dev/null)
[ -n "${SHOW:-}" ] && cat "$W/log"
if [ "$v" = "$EXPECT" ]; then echo "PASS case $CASE"; else echo "FAIL case $CASE (expected $EXPECT, got '$v')"; tail -40 "$W/log"; fi
