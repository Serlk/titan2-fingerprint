#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
#
# PC dry run of files/t2-fp-matchtest: the real t2-fpd with the simulated HAL (-F), the real
# t2-fp client, a fake t2-fp-debuglog, and algorithm lines written to the daemon log after
# each authentication (the simulated HAL prints none). Touch 3 runs into a lockout first.
#   sh matchtest-dry.sh          expected: 4 touches, MATCH 4 of 4, 1 lockout not counted,
#                                a quality/score row per touch, ff_calibration-1.dat "after"
#   sh matchtest-dry.sh accept   the acceptance mode (-A): 6 attempts with scripted touches
#                                (rescans, failed touches, one without a verdict, a lockout
#                                after 5 failures in a row) -> the exact counts, verdict FAIL
#   sh matchtest-dry.sh accept-pass   4 attempts that pass every criterion -> verdict PASS
#   sh matchtest-dry.sh accept-pin    only failed touches: two timed lockouts waited out, the
#                                stop at 15 (PIN required), then the PIN restarts the HAL
#   SHOW=1 prints the script's output, KEEP=1 keeps the work directory
# Needs a short TMPDIR (unix socket paths).
set -u
MODE=${1:-plain}
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
[ -n "${KEEP:-}" ] && echo "work directory $W" || trap 'kill "$(cat "$W/pid" 2>/dev/null)" 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/run" "$W/gk" "$W/data" "$W/out" "$W/src" "$W/store" "$W/fpdata"
VR=$(cd "${VENDOR_RUNTIME:-$HERE/../titan2-tools/tools/titan2-vendor-runtime}" && pwd) || { echo "set VENDOR_RUNTIME (titan2-vendor-runtime of titan2-tools)"; exit 1; }
cp -r "$HERE/src" "$HERE/include" "$HERE/Makefile" "$W/src/"
make -s -C "$W/src" VENDOR_RUNTIME="$VR" FAKE_ONLY=1 t2-fpd t2-fp >/dev/null 2>&1 || { echo "t2-fpd/t2-fp do not build"; exit 1; }
: >"$W/kmsg"; : >"$W/fpd.log"; : >"$W/n"
# ff_template_0_0.bin, hex-encoded as the TEE store names its files
: >"$W/store/66665F74656D706C6174655F305F302E62696E"
K=$W/run/hal.sock
raw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode()); s.recv(200)' "$K" "$1"; }
if [ "$MODE" = plain ]; then FAKE="T2_FAKE_TOUCH_MS=150"; else
	FAKE="T2_FAKE_TOUCH_MS=300 T2_FAKE_AUTO=0 T2_FAKE_HAL_LOG=1 T2_FAKE_LOCKOUT=1 T2_FAKE_LOCKOUT_MS=1000"; fi
env T2_FAKE_STAGES=4 $FAKE "$W/src/t2-fpd" -F -d "$W/data/%u/fpdata" -k "$W/gk" -P '' \
	-S "$W/screen" -s "$K" -A "$(id -u)" -L 2 >>"$W/fpd.log" 2>&1 &
echo $! >"$W/pid"
for i in $(seq 50); do [ -S "$K" ] && break; sleep 0.1; done
# the touches of each acceptance attempt, one line per authentication (fake HAL kinds)
case $MODE in
accept) printf '%s\n' good rgood "bad good" "toofast lowq rgood" "bad bad bad" "bad bad" good >"$W/plan" ;;
accept-pass) printf '%s\n' good rgood "bad good" good >"$W/plan" ;;
accept-pin) printf '%s\n' "bad bad bad" "bad bad" "bad bad bad" "bad bad" "bad bad bad" "bad bad" >"$W/plan" ;;
esac
# t2-fp of this run; after an authentication the lines the TA's algorithm would log
cat >"$W/bin/t2-fp" <<EOS
#!/bin/sh
case " \$* " in *" auth "*)
	if [ -s "$W/plan" ]; then
		for t in \$(head -1 "$W/plan"); do
			python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(("fake-touch "+sys.argv[2]+"\n").encode()); s.recv(200)' "$K" "\$t"
		done
		sed -i 1d "$W/plan"
	fi ;;
esac
"$W/src/t2-fp" -s "$K" "\$@"; rc=\$?
case " \$* " in *" auth "*)
	if [ \$rc = 0 ]; then
		n=\$(wc -l <"$W/n"); echo x >>"$W/n"
		{
			echo "D/focaltech: image quality = \$((50 + n)) (thr = 40), area = \$((80 + n)) (thr = 70), cond = 3"
			echo "D/focaltech: enter, farLevel = 3, machScoreThr = 480"
			echo "D/focaltech: unclassified auth result: -2"
			echo "D/focaltech: image quality = \$((60 + n)) (thr = 40), area = 90 (thr = 70), cond = 4"
			echo "D/focaltech: match score = \$((500 + n)), thr = 480"
			echo "D/focaltech: auth success score:0x000001f\$n"
			echo "D/focaltech: __save_template_data"
			[ \$n = 3 ] && { echo "D/focaltech: updating the calibration data..."; : >"$W/store/66665F63616C6962726174696F6E2D312E646174"; }
		} >>"$W/fpd.log"
		# two authentications done: the next one meets a lockout
		[ "$MODE" = plain ] && [ \$n = 1 ] && python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"fake-lockout\n"); s.recv(200)' "$K"
	fi ;;
esac
exit \$rc
EOS
printf '#!/bin/sh\ncase $1 in status) echo "no override: absent" ;; on) echo "installed"; echo "HAL: no failed open of ff_config.json in this start"; echo "HAL: diagnosis.algorithm_log_level : debug" ;; off) echo removed ;; esac\n' >"$W/bin/t2-fp-debuglog"
printf '#!/bin/sh\n[ "$1" = -u ] && echo 0 || command -p id "$@"\n' >"$W/bin/id"
chmod +x "$W/bin/"*
"$W/bin/t2-fp" pin set 1234 >/dev/null 2>&1
raw() { python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+"\n").encode()); s.recv(200)' "$K" "$1"; }
[ "$MODE" = plain ] || raw "fake-auto 1"
T2_PIN=1234 "$W/src/t2-fp" -s "$K" -t 20 enroll >"$W/enroll0.txt" 2>&1 || { echo "setup enrollment failed"; cat "$W/enroll0.txt"; exit 1; }
[ "$MODE" = plain ] || raw "fake-auto 0"
case $MODE in
plain) ARGS="-n 4" ;;
accept) ARGS="-A -n 6 -t 10 -w 1" ;;
accept-pass) ARGS="-A -n 4 -t 10 -w 1" ;;
accept-pin) ARGS="-A -n 6 -t 10 -w 1" ;;
esac
T2_PIN=1234 PATH="$W/bin:$PATH" T2_MT_T2FP="$W/bin/t2-fp" T2_MT_DEBUGLOG="$W/bin/t2-fp-debuglog" \
	T2_MT_FPDLOG="$W/fpd.log" T2_MT_TEELOG="$W/tee.log" T2_MT_KMSG="$W/kmsg" T2_MT_TASTORE="$W/store" \
	T2_MT_HALDIRS="$W/fpdata" T2_MT_LIFT=0.3 \
	sh "$HERE/files/t2-fp-matchtest" -y $ARGS -o "$W/out" </dev/null >"$W/log" 2>&1
[ -n "${SHOW:-}" ] && cat "$W/log"
S=$W/out/summary.txt
ok=1
if [ "$MODE" = accept ]; then
	A=$W/out/acceptance.txt
	for p in '^touches: 13   matched within the touch: 5 \(38 %\)   first-image match: 3 \(23 %\)' \
		'^failed touches: 8   \(AUTHENTICATED fid 0: 7, ended with an ACQUIRED alone: 1\)' \
		'^attempts: 6   unlocked at touch 1: 3   at touch 2: 1   at touch 3: 1   not unlocked: 1' \
		'^lockouts \(not attempts, waited out\): 1 ' '^crc mismatch lines: 0   set chip vio lines: 0' \
		'^__save_template_data: [1-9]' '^1 .*FAIL' '^2 .*FAIL \(5 of 6' '^3 .*PASS' '^4 .*PASS' '^verdict: FAIL'; do
		grep -q -E "$p" "$A" || { echo "missing: $p"; ok=0; }
	done
	grep -q '^06-r1 lockout' "$W/out/attempts.txt" || { echo "missing: the lockout run of attempt 06"; ok=0; }
	[ $ok = 1 ] || cat "$A"
	if [ $ok = 1 ]; then echo "PASS matchtest dry run (accept)"; else echo "FAIL matchtest dry run (accept)"; tail -40 "$W/log"; fi
	exit
fi
if [ "$MODE" = accept-pin ]; then
	A=$W/out/acceptance.txt
	for p in '^STOPPED after 3 of 6 attempts: the daemon required the PIN after 15 failed touches' \
		'^lockouts \(not attempts, waited out\): 2 ' '^verdict: FAIL \(stopped: PIN required\)'; do
		grep -q -E "$p" "$A" || { echo "missing: $p"; ok=0; }
	done
	grep -q 'after the stop: PIN verified, the daemon restarted its HAL' "$W/log" || { echo "missing: the PIN verify after the stop"; ok=0; }
	st=$("$W/src/t2-fp" -s "$K" status 2>&1)
	echo "$st" | grep -q 'lockout_kind=none .*fails_since_match=0' || { echo "daemon after the stop: $st"; ok=0; }
	[ $ok = 1 ] || cat "$A"
	if [ $ok = 1 ]; then echo "PASS matchtest dry run (accept-pin)"; else echo "FAIL matchtest dry run (accept-pin)"; tail -40 "$W/log"; fi
	exit
fi
if [ "$MODE" = accept-pass ]; then
	grep -q '^verdict: PASS' "$W/out/acceptance.txt" && grep -q '^touches: 5   matched within the touch: 4 (80 %)' "$W/out/acceptance.txt" || ok=0
	[ $ok = 1 ] || cat "$W/out/acceptance.txt"
	if [ $ok = 1 ]; then echo "PASS matchtest dry run (accept-pass)"; else echo "FAIL matchtest dry run (accept-pass)"; tail -40 "$W/log"; fi
	exit
fi
grep -q '^MATCH 4 of 4 .*lockouts met and not counted: 1' "$S" || ok=0
grep -q '^03 .*quality 52..62/thr 40 .*score 502/thr 480 .*no-match(-2) 1  template save 1' "$S" || ok=0
grep -q 'ff_calibration files before 0, after 1' "$S" || ok=0
grep -q 'ff_template_0_0.bin' "$S" || ok=0
if [ $ok = 1 ]; then echo "PASS matchtest dry run"; else echo "FAIL matchtest dry run"; tail -40 "$W/log"; fi
