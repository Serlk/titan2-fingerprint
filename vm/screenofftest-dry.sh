#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC dry run of files/t2-fp-screenofftest: the real t2-fpd (simulated HAL with its per-touch
# lines), the real t2-fp, a fake t2-powerd (screen off, suspend, wake, wake-screen), a fake
# t2-haptic that a simulated user watches (three short buzzes: touch; a double buzz: touch
# again), and a fake driver irq_log the user's touches write to.
#   sh screenofftest-dry.sh        4 attempts: good | bad good | bad bad | rgood
#                                  -> the exact counts, verdict FAIL (3 of 4 unlocked)
#   sh screenofftest-dry.sh pass   3 attempts that pass every criterion -> verdict PASS
#   SHOW=1 prints the script's output, KEEP=1 keeps the work directory. Needs a short TMPDIR.
set -u
MODE=${1:-mixed}
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
[ -n "${KEEP:-}" ] && echo "work directory $W" ||
	trap 'kill $(cat "$W/pids" 2>/dev/null) 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/src" "$W/gk" "$W/data" "$W/bin" "$W/out"
: >"$W/pids"; : >"$W/haptic"; : >"$W/irq_log"; : >"$W/n"
VR=$(cd "${VENDOR_RUNTIME:-$HERE/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || { echo "set VENDOR_RUNTIME (titan2-vendor-runtime of titan2-tools)"; exit 1; }
cp -r "$HERE/src" "$HERE/include" "$HERE/Makefile" "$W/src/"
make -s -C "$W/src" VENDOR_RUNTIME="$VR" FAKE_ONLY=1 t2-fpd t2-fp >/dev/null 2>&1 || { echo "t2-fpd/t2-fp do not build"; exit 1; }
K=$W/hal.sock P=$W/powerd.sock C=$W/ctl.sock
python3 - "$P" "$C" >"$W/powerd.log" 2>&1 <<'EOP' &
import os, socket, sys, threading
p, c = sys.argv[1], sys.argv[2]
ps = socket.socket(socket.AF_UNIX); ps.bind(p); ps.listen(8)
cs = socket.socket(socket.AF_UNIX); cs.bind(c); cs.listen(8)
subs = []
def send(b):
    for x in subs:
        try: x.sendall(b)
        except OSError: pass
def serve():
    while True:
        s, _ = ps.accept()
        line = s.recv(100)
        if line.startswith(b"wake-screen"):
            print("wake-screen", line.decode().strip(), flush=True)
            s.close(); send(b"event screen on\n"); continue
        s.sendall(b"ok\nevent screen on\n"); subs.append(s)
threading.Thread(target=serve, daemon=True).start()
while True:
    s, _ = cs.accept(); send(s.recv(200)); s.close()
EOP
echo $! >>"$W/pids"
for i in $(seq 50); do [ -S "$C" ] && break; sleep 0.1; done
T2_FAKE_STAGES=2 T2_FAKE_TOUCH_MS=300 T2_FAKE_AUTO=0 T2_FAKE_HAL_LOG=1 "$W/src/t2-fpd" -F -u '' \
	-d "$W/data/%u/fpdata" -k "$W/gk" -P "$P" -S "$W/screen" -s "$K" -A "$(id -u)" >"$W/fpd.log" 2>&1 &
echo $! >>"$W/pids"
for i in $(seq 80); do [ -S "$K" ] && break; sleep 0.1; done
sleep 1.5
pwsend='import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode())'
raw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode()); s.recv(400)' "$K" "$1"; }
printf '#!/bin/sh\nexec "%s/src/t2-fp" -s "%s" "$@"\n' "$W" "$K" >"$W/bin/t2-fp"
printf '#!/bin/sh\necho "$1" >>"%s/haptic"\n' "$W" >"$W/bin/t2-haptic"
printf '#!/bin/sh\n[ "$1" = wake-screen ] && python3 -c %s "%s" "event screen on"\nexit 0\n' "'$pwsend'" "$C" >"$W/bin/t2-powerctl"
# the panel goes off; t2-powerd suspends 0.5 s later and the touch wakes it
cat >"$W/bin/panel-off" <<EOS
#!/bin/sh
python3 -c '$pwsend' "$C" "event screen off"
( sleep 0.5; python3 -c '$pwsend' "$C" "event suspend" ) &
EOS
chmod +x "$W/bin/"*
"$W/bin/t2-fp" pin set 1234 >/dev/null 2>&1; raw "fake-auto 1"
T2_PIN=1234 "$W/bin/t2-fp" -t 20 enroll >/dev/null 2>&1 || { echo "setup enrollment failed"; exit 1; }
raw "fake-auto 0"
case $MODE in
pass) printf '%s\n' good "bad good" good >"$W/plan"; NATT=3 ;;
*) printf '%s\n' good "bad good" "bad bad" rgood >"$W/plan"; NATT=4 ;;
esac
# the simulated user: a cue -> the next plan line, one touch per cue or double buzz
touch_one() {	# touch_one KIND: the interrupt in the driver's log, the wake-up, the touch
	n=$(($(wc -l <"$W/n") + 1)); echo x >>"$W/n"
	python3 -c 'import time,sys; t=time.clock_gettime(time.CLOCK_BOOTTIME); print("#%s %d.%06d line 1 events 0x1 fetched +4000 us" % (sys.argv[1], int(t), int((t % 1) * 1e6)))' "$n" >>"$W/irq_log"
	python3 -c "$pwsend" "$C" "event wake user focaltech_fp-irq"
	raw "fake-touch $1"
}
(
	cues=0 fails=0
	while :; do
		c=$(grep -c '^20,120,20,120,20$' "$W/haptic"); f=$(grep -c '^40,60,40$' "$W/haptic")
		if [ "$c" -gt "$cues" ]; then
			cues=$c; fails=$f
			set -- $(sed -n "${cues}p" "$W/plan")
			sleep 0.5; touch_one "$1"; shift; echo "$*" >"$W/rest"
		elif [ "$f" -gt "$fails" ]; then
			fails=$f
			set -- $(cat "$W/rest")
			[ $# -gt 0 ] && { sleep 0.4; touch_one "$1"; shift; echo "$*" >"$W/rest"; }
		fi
		[ "$(grep -c '^400,300,400,300,400$' "$W/haptic")" -gt 0 ] && exit 0
		sleep 0.1
	done
) & echo $! >>"$W/pids"
PATH="$W/bin:$PATH" T2_SO_T2FP="$W/bin/t2-fp" T2_SO_HAPTIC="$W/bin/t2-haptic" T2_SO_POWERCTL="$W/bin/t2-powerctl" \
	T2_SO_FPDLOG="$W/fpd.log" T2_SO_IRQLOG="$W/irq_log" T2_SO_PANEL_OFF="$W/bin/panel-off" T2_SO_GAP=1 \
	sh "$HERE/files/t2-fp-screenofftest" -y -n "$NATT" -w 1 -o "$W/out" </dev/null >"$W/log" 2>&1
[ -n "${SHOW:-}" ] && cat "$W/log"
S=$W/out/summary.txt
ok=1
if [ "$MODE" = pass ]; then
	pats='^attempts: 3   unlocked within 2 touches: 3 .*suspended while armed: 3
^verdict: PASS$'
else
	pats='^attempts: 4   unlocked within 2 touches: 3 \(75 %\)   suspended while armed: 4
^01 unlocked order=ok\(hold\) suspended=1 touches=1 first_image=yes irq_to_hal_ms=4
^02 unlocked .*touches=2 first_image=yes
^03 not-unlocked .*touches=-
^04 unlocked .*touches=1 first_image=no
^1 .*FAIL
^2 .*PASS
^3 .*PASS
^4 .*PASS
^verdict: FAIL$'
fi
echo "$pats" | while IFS= read -r p; do grep -q -E "$p" "$S" || echo "missing: $p"; done >"$W/missing"
[ -s "$W/missing" ] && { ok=0; cat "$W/missing"; cat "$S"; }
grep -q 'to_panel_ms=[0-9]' "$S" || { ok=0; echo "no to_panel figure"; }
if [ $ok = 1 ]; then echo "PASS screenofftest dry run ($MODE)"; else echo "FAIL screenofftest dry run ($MODE)"; tail -30 "$W/log"; fi
