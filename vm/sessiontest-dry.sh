#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC dry run of files/t2-fp-sessiontest: the real t2-fpd with the simulated HAL (-F), the
# real t2-fp client (linked with the loader stub), a fake driver status and kernel log, and
# a fake rc-service that starts and stops the daemon and writes the ioctl lines the driver
# would trace.
#   sh sessiontest-dry.sh [ok|crc|reinit|lockout]
#       expected: PASS | FAIL (error lines) | FAIL (a second INIT_DRIVER in the main part) |
#       PASS with one lockout met and not counted as an attempt
#   SHOW=1 prints the script's output, KEEP=1 keeps the work directory
set -u
CASE=${1:-ok}
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
[ -n "${KEEP:-}" ] && echo "work directory $W" || trap 'kill "$(cat "$W/pid" 2>/dev/null)" 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/sys" "$W/par" "$W/run" "$W/gk" "$W/data" "$W/out" "$W/src"
VR=$(cd "${VENDOR_RUNTIME:-$HERE/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || { echo "set VENDOR_RUNTIME (titan2-vendor-runtime of titan2-tools)"; exit 1; }
cp -r "$HERE/src" "$HERE/include" "$HERE/Makefile" "$W/src/"
make -s -C "$W/src" VENDOR_RUNTIME="$VR" FAKE_ONLY=1 t2-fpd t2-fp >/dev/null 2>&1 || { echo "t2-fpd/t2-fp do not build"; exit 1; }
cp "$W/src/t2-fpd" "$W/t2-fpd"
: >"$W/kmsg"; : >"$W/fpd.log"; echo 0 >"$W/par/trace_ioctl"; echo 0 >"$W/off"
printf 'inited 1 power 1\nsession 1 irq_fetched 0 irq_dropped 0\nvdd_off_ms -1 off_before_on_ms 1100 min_off_ms 100\n' >"$W/sys/status"
K=$W/run/hal.sock
# t2-fp with the socket of this run
printf '#!/bin/sh\nexec "%s/src/t2-fp" -s "%s" "$@"\n' "$W" "$K" >"$W/bin/t2-fp"
cat >"$W/bin/svc" <<EOS
#!/bin/sh
# svc t2-fpd start|stop|restart|status
start() {
	T2_FAKE_STAGES=4 T2_FAKE_TOUCH_MS=150 "$W/t2-fpd" -F -d "$W/data/%u/fpdata" -k "$W/gk" -P '' \\
		-S "$W/screen" -s "$K" -A \$(command -p id -u) -w 1 -L 2 >>"$W/fpd.log" 2>&1 &
	echo \$! >"$W/pid"
	echo "focaltech_fp fingerprint: ioctl INIT_DRIVER (0x00006600) arg 0x0 -> 0" >>"$W/kmsg"
	echo "focaltech_fp fingerprint: VDD on after 1100 ms off (session 2)" >>"$W/kmsg"
}
stop() {
	kill "\$(cat "$W/pid" 2>/dev/null)" 2>/dev/null
	while kill -0 "\$(cat "$W/pid" 2>/dev/null)" 2>/dev/null; do sleep 0.1; done
	echo "focaltech_fp fingerprint: ioctl FREE_DRIVER (0x00006601) arg 0x0 -> 0" >>"$W/kmsg"
}
case \$2 in
start) start ;;
stop) stop ;;
restart) [ -f "$W/pid" ] && kill -0 "\$(cat "$W/pid")" 2>/dev/null && { kill "\$(cat "$W/pid")"; sleep 0.3; }; start ;;
status) kill -0 "\$(cat "$W/pid" 2>/dev/null)" 2>/dev/null ;;
esac
EOS
printf '#!/bin/sh\n[ "$1" = -u ] && echo 0 || command -p id "$@"\n' >"$W/bin/id"
printf '#!/bin/sh\ncat "%s/pid"\n' "$W" >"$W/bin/pidcmd"
chmod +x "$W/bin/"*
# a daemon with one enrolled finger and a PIN, as the phone has before the test
"$W/bin/svc" t2-fpd start
for i in $(seq 50); do [ -S "$K" ] && break; sleep 0.1; done
"$W/bin/t2-fp" pin set 1234 >/dev/null 2>&1
T2_PIN=1234 "$W/bin/t2-fp" -t 20 enroll >"$W/enroll0.txt" 2>&1 || { echo "setup enrollment failed"; cat "$W/enroll0.txt"; exit 1; }
: >"$W/kmsg"
case $CASE in
crc) ( sleep 6; echo "tkcore: E focaltech:ft93xx: crc mismatch at addr: 0x1a82" >>"$W/kmsg" ) & ;;
reinit) ( sleep 6; echo "focaltech_fp fingerprint: ioctl INIT_DRIVER (0x00006600) arg 0x0 -> 0" >>"$W/kmsg" ) & ;;
lockout) ( sleep 6; python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"fake-lockout\n"); s.recv(200)' "$K" ) & ;;
esac
T2_PIN=1234 PATH="$W/bin:$PATH" T2_ST_SYS="$W/sys" T2_ST_PAR="$W/par" T2_ST_T2FP="$W/bin/t2-fp" \
	T2_ST_FPDLOG="$W/fpd.log" T2_ST_TEELOG="$W/tee.log" T2_ST_KMSG="$W/kmsg" T2_ST_SVC="$W/bin/svc" \
	T2_ST_PIDCMD="$W/bin/pidcmd" T2_ST_LIFT=0.2 \
	sh "$HERE/files/t2-fp-sessiontest" -y -a -u 0 -n 6 -e 2 -r 2 -o "$W/out" </dev/null >"$W/log" 2>&1
rc=$?
[ -n "${SHOW:-}" ] && cat "$W/log"
v=$(sed -n 's/^verdict: \([A-Z]*\).*/\1/p' "$W/out/summary.txt" 2>/dev/null)
case $CASE in ok | lockout) want=PASS ;; *) want=FAIL ;; esac
[ "$CASE" = lockout ] && ! grep -q 'lockouts met .*: 1, announced' "$W/out/summary.txt" && v="$v-without-the-lockout"
if [ "$v" = "$want" ]; then echo "PASS case $CASE (verdict $v, exit $rc)"; else echo "FAIL case $CASE (wanted $want, got '$v')"; tail -40 "$W/log"; fi
