#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC dry run of files/t2-fp-touchtest: fake focaltech_fp sysfs, stub
# rc-service/su/modprobe/dmesg/id and a fake HAL that "sees" touches.
#   sh touchtest-dry.sh [A|B|C|D|E|F]   expected verdict letter (default A)
set -u
CASE=${1:-A}
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/sys" "$W/par" "$W/hal" "$W/out"
for p in trace_ioctl line_poll_ms irq_trigger; do echo 1 >"$W/par/$p"; done
: >"$W/sys/line_poll"; : >"$W/dev"; mkdir -p "$W/gk"; : >"$W/gk/0.key"; : >"$W/dmesg"
mkfifo "$W/devfifo" 2>/dev/null; rm -f "$W/dev"; mknod "$W/dev" c 1 3 2>/dev/null || cp -a /dev/null "$W/dev" 2>/dev/null
[ -c "$W/dev" ] || ln -sf /dev/null "$W/dev"
# status generator: counters grow during the "touch" phase per CASE
cat >"$W/bin/mkstatus" <<EOS
#!/bin/sh
i=\$(cat "$W/irq" 2>/dev/null || echo 3); r=\$(cat "$W/rise" 2>/dev/null || echo 0)
printf 'inited 1 power 1 irq 33 enabled 1 wake 1 trigger 0x1\nirq_count %s last_ms 0 line_at_irq 1\nint_line 0 rst_line 1 rst_set 1\nevent_type 3 events 0x0\nioctls 9 last_nr 0x13 last_ret 0\nline_poll_ms 5 line_rises %s line_falls %s line_high 0/100\n' \$i \$r \$r >"$W/sys/status"
EOS
for c in rc-service modprobe; do printf '#!/bin/sh\nexit 0\n' >"$W/bin/$c"; done
printf '#!/bin/sh\n[ "$1" = -u ] && echo 0 || command -p id "$@"\n' >"$W/bin/id"
printf '#!/bin/sh\ncat "%s/dmesg"\n' "$W" >"$W/bin/dmesg"
# su -s /bin/sh USER -c CMD  -> run CMD here
printf '#!/bin/sh\nshift 3; exec sh -c "$2"\n' >"$W/bin/su"
# fake HAL (installed as the service-name copy by the script)
cat >"$W/t2-fp" <<EOS
#!/bin/sh
echo "t2-fp: root /var/lib/titan2-vendor"
[ "$CASE" = F ] && { echo "t2-fp: enroll = -203; touch the sensor repeatedly"; exit 1; }
[ "$CASE" = D ] && echo "[ 1.0] tkcore: W focaltech:ft93xx:img: usTempDAC: 197, image dac over flow" >>"$W/dmesg"
echo "t2-fp: enroll = 0; touch the sensor repeatedly"
t=\$(echo "\$*" | sed 's/.*-t \([0-9]*\).*/\1/'); n=0
while [ \$n -lt \$t ]; do
	sleep 1; n=\$((n + 1)); "$W/bin/mkstatus"
	if [ \$n -gt 3 ]; then
		case $CASE in
		A) echo \$((\$(cat "$W/irq" 2>/dev/null || echo 3) + 1)) >"$W/irq"; echo "[hal] acquired: 0 (good)" ;;
		B) echo \$((\$(cat "$W/irq" 2>/dev/null || echo 3) + 1)) >"$W/irq" ;;
		C) echo \$((\$(cat "$W/rise" 2>/dev/null || echo 0) + 1)) >"$W/rise" ;;
		esac
	fi
done
echo "[hal] error: 3 (timeout)"
echo "t2-fp: post_enroll = 0, fid 0"
EOS
chmod +x "$W/bin/"* "$W/t2-fp"
"$W/bin/mkstatus"
# the "touch" counters only move after the baseline: the fake HAL starts
# counting at n > 3, the baseline lasts 2 s, so it must be quiet
T2_PIN=1234 PATH="$W/bin:$PATH" T2_TT_SYS="$W/sys" T2_TT_PAR="$W/par" T2_TT_DEV="$W/dev" \
	T2_TT_GKKEY="$W/gk/0.key" T2_TT_DATA="$W" T2_TT_T2FP="$W/t2-fp" T2_TT_HALDIR="$W/hal" \
	sh "$HERE/files/t2-fp-touchtest" -y -q 2 -w 4 -o "$W/out" </dev/null >"$W/log" 2>&1
v=$(sed -n 's/^verdict: \(.\).*/\1/p' "$W/out/summary.txt" 2>/dev/null)
[ -n "${SHOW:-}" ] && cat "$W/log"
if [ "$v" = "$CASE" ]; then echo "PASS case $CASE"; else echo "FAIL case $CASE (got '$v')"; tail -30 "$W/log"; fi
