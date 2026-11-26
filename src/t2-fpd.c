// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fpd: the persistent fingerprint HAL daemon of the Titan 2.
 *
 * Keeps the FocalTech fingerprint HAL and the TrustKernel gatekeeper HAL open
 * (loaded in-process through bionic_translation like t2-fp), serializes every
 * HAL operation and forwards the HAL's notify callbacks to its client — the
 * fprintd-compatible D-Bus front end t2-fprintd — over a root-only unix socket.
 *
 * Why a separate process from the D-Bus front end: the TEE identifies its
 * client by uid and comm (TRUSTKERNEL_TEE_GP_CA_AUTH), so the HALs must run as
 * uid 1000 with comm "android.hardwar"; they are 20+ closed bionic libraries
 * that may crash or wedge, and they can never be dlclose()d — the only clean
 * "re-open" is a fresh process. t2-fpd therefore exits (code 75) when the HAL
 * reports HW_UNAVAILABLE or keeps failing, and supervise-daemon restarts it,
 * while the front end keeps the bus name and reconnects.
 *
 * One HAL session per boot is the rule. The HAL is opened once (INIT_DRIVER,
 * power-up, TA, set_active_group) and stays open: every enroll, authenticate,
 * remove and enumerate runs inside that session and ends with cancel, never
 * with a close. Screen and suspend events change nothing about the power; the
 * panel state only goes to the driver's "screen" attribute.
 *
 * The HAL is closed (FREE_DRIVER: the sensor loses power) in one case only:
 * the daemon stops. SIGTERM/SIGINT cancel the operation, close both HALs and
 * leave "closed-manual" in the state file; an exit for a lost HAL closes too
 * and leaves "closed-lost". A daemon that starts again does not open the HAL
 * at once:
 *   - after a stop by the operator it waits until the sensor supply has been
 *     off for -w seconds (default 1);
 *   - after anything else (lost HAL, crash, kill) it waits -W seconds (default
 *     30), and it does so at most -M times per boot (default 3). Past that, or
 *     with -M 0, it does not open the HAL again: it serves the socket and
 *     answers "err unavailable" until the next boot. A session left open by a
 *     dead process is ended first with FREE_DRIVER on the control device.
 * The off time is the driver's own figure (vdd_off_ms in its "status").
 * An operation the HAL ends by itself with error 5 (canceled) is what a
 * session with a failed sensor set-up looks like ("crc mismatch", "set chip
 * vio ... fail" in the kernel log): it is logged once, counted, and the
 * session is kept. The daemon never closes and re-opens the HAL in response.
 *
 * Lockout. The HAL's failure counter and
 * lockout flag live in this process only: a new process starts at 0, nothing is
 * kept in the TA. The HAL counts AUTHENTICATED fid 0 while it is not locked, a
 * match while not locked sets the count to 0, authenticate()/cancel() change
 * nothing. At every 5th failure it sends message type 7 (int at +8: 0 timed,
 * u64 duration in ms at +0x10; 1 permanent, at 20; 2 cleared, when its 30 s
 * timer runs out; the count stays). It never refuses authenticate() and keeps
 * reporting while locked: holding the lock is the caller's job. The daemon:
 *   - counts the same way (fails_since_match), and moves its count up to the
 *     HAL's multiple of 5 when a lockout message comes;
 *   - timed lockout: cancels the authentication ("ev lockout SEC", "ev error
 *     7", "ev auth-end lockout SEC N"), ignores every HAL result until the
 *     "cleared" message (or the duration plus 2 s; -L when none is given) and
 *     refuses authentication meanwhile ("err lockout SEC"). It never restarts
 *     the HAL to shorten it;
 *   - at -Q (default 15) failures since the last match, or on a permanent
 *     message, it stops authenticating and requires the PIN ("ev lockout-pin",
 *     "err lockout-pin", status lockout_kind=pin), so that the HAL never
 *     reaches 20;
 *   - a PIN verified for this purpose ("unlock ... reset", i.e. t2-fp pin
 *     verify, t2-fprintd ResetLockout) with failures counted or a lockout on:
 *     the daemon answers "ok TTL restart", closes the HAL and executes itself
 *     again. The fresh process has a fresh HAL with the count at 0 (the
 *     operator re-open gap -w applies). -K (the HAL's reset_lockout with the
 *     gatekeeper token) stays off: its token check is not served by our stack.
 * A timed lockout or the PIN requirement is kept in "lockout" next to the
 * state file, so that a daemon restarted for any other reason (crash,
 * operator) keeps it although its new HAL starts at 0.
 *
 * Authentication session. One "auth" request is one
 * authenticate() call. The HAL runs its own rescans within a touch and reports
 * each touch once: ACQUIRED, then AUTHENTICATED (fid 0 = no match), or ACQUIRED
 * alone (moved too fast, not a finger: not a failed attempt). The session stays
 * open after a touch without a match; the daemon never calls authenticate()
 * again and never cancels between touches. Every touch is reported to the
 * owner as "ev touch N RESULT ACQ FID" (RESULT match | fail | retry), and the
 * session ends, once, with "ev auth-end REASON VALUE TOUCHES" on:
 *   match FID | timeout 0 (the request's own limit, -a) | cancel 0 |
 *   lockout SEC | lockout-pin 0 | error CODE.
 * A touch whose ACQUIRED has no AUTHENTICATED within 300 ms is the "retry" kind.
 * Screen off while a session runs: the daemon cancels, reports the panel state
 * to the driver, waits until the HAL has taken that event from the driver (its event bits
 * are read; at most 300 ms) and -o ms more (default 20), then calls authenticate() again
 * ("ev auth-restart screen-off"); -O 0 turns that off. This is the "-X report" mode; in the
 * default "-X hold" mode the HAL keeps seeing the panel on while an authentication is armed.
 * The session's touch count, owner and time limit carry over.
 *
 *   t2-fpd [-F] [-r root] [-l fp-hal] [-G gk-hal] [-d datadir-fmt] [-k keydir]
 *          [-s socket] [-P powerd-socket|''] [-S screen-sysfs|''] [-n comm]
 *          [-u uid] [-g gid] [-x groups] [-A uid] [-T token-ttl-max] [-D]
 *          [-w sec] [-W sec] [-M count] [-Y driver-status|''] [-f control-device]
 *          [-R state-file] [-L sec] [-K slot] [-Q fails] [-a sec] [-O 0|1] [-o ms]
 *   -F   simulated HAL (fake_hal.c) for D-Bus/PAM tests without the TEE
 *   -d   template store per group, printf format with the gid
 *        (default /data/vendor_de/%u/fpdata, as Android's /data/vendor_de/<user>/fpdata)
 *   -P   t2-powerd socket to take the panel state from ("subscribe" stream,
 *        "event screen on|off"); '' = none (screen assumed on, or "screen 0|1"
 *        on our socket)
 *   -u/-g/-x  drop to this uid/gid/supplementary groups (names or numbers)
 *        when started as root (defaults 1000/1000/input)
 *   -A   also accept clients with this uid (default: root only)
 *   -w/-W/-M  the re-open rules above; -Y the driver's status file ('' = none:
 *        the gaps are then counted from the daemon's start), -f the control
 *        device for the FREE_DRIVER of a stale session, -R the state file
 *        (default: "state" next to the socket; in /run, so per boot)
 *   -L   length of a timed lockout when the HAL's message gives none (30)
 *   -K   index 0..3 of the HAL device's reserved[] entry to call as
 *        int reset_lockout(dev, const hw_auth_token_t *) after a verified PIN,
 *        before the restart. Leave it off: the HAL's TA wants a token our stack
 *        cannot sign. The non-NULL entries are logged at start.
 *   -Q   failed touches since the last match at which the PIN is required
 *        (default 15, at most 19: the HAL's permanent lockout comes at 20)
 *   -a   time limit of an authentication session when the request names none
 *        (default 30 s; 0 = until cancelled)
 *   -O/-o  restart a running authentication on screen off (default 1), ms after the HAL
 *        took the screen-off event (20)
 *   -X   what the HAL is told about the panel while an authentication runs: "hold"
 *        (default: "on" for as long as an authentication is armed, the real state again
 *        when it ends; required for the screen-off unlock on the Titan 2, verified on the
 *        phone on 26.11.2026) or "report" (the panel state at once: with it no touch
 *        reached the HAL with the panel off on this phone);
 *        "screen-mode report|hold" on the socket too
 *
 * Socket protocol (lines; replies "ok ..." / "err CODE text", events "ev ..."
 * go to the client that started the running operation):
 *   status                       ok mode=real|fake|unavailable group=G screen=0|1
 *                                op=none|enroll|auth session=N since=SEC reopens=N
 *                                unasked_cancel=N lockout=SEC lockouts=N fails=N
 *                                matches=N lockout_kind=none|timed|pin
 *                                fails_since_match=N pin_at=N hal_permanent=0|1
 *                                screen_mode=report|hold hal_screen=-1|0|1
 *                                touches=N touch_matches=N touch_fails=N touch_retries=N
 *                                screen_restarts=N [reason=...]
 *                                (lockout: seconds left, 0 = none, -1 = PIN required)
 *   enumerate GID                ok complete|timeout FID...
 *   remove GID FID               ok | err (FID 0 = the whole group)
 *   enroll GID TIMEOUT token|unsigned|auto   ok, then ev acquired/enrolling/error
 *   auth GID [FID [TIMEOUT]]     ok, then per touch ev acquired/authenticated and ev touch,
 *                                at the end ev auth-end (FID: -F hint; TIMEOUT seconds,
 *                                0 = until cancelled, default -a); err lockout SEC |
 *                                err lockout-pin while locked out
 *   cancel                       ok
 *   pin-set GID HEXCUR|- HEXNEW  pin-clear GID   pin-state GID (ok pin=0|1 unlocked=SEC)
 *   unlock GID HEXPIN TTL [reset]  gatekeeper verify against a fresh pre_enroll challenge,
 *                                token kept in memory only, TTL seconds: err wrong-pin |
 *                                throttled MS | no-pin. "reset": the PIN ends the lockout
 *                                state; "ok TTL restart" = the HAL process starts again
 *   lock GID                     drop the token (post_enroll)
 *   screen 0|1                   panel state from another source
 *   screen-mode report|hold      the -X setting at run time
 *   fake-touch good|bad|partial|FID   fake-auto 0|1   (-F only)
 *   fake-lockout [KIND [MS]]     a type-7 message as the HAL sends it (-F only)
 *   fake-lockout-first 0|1       the simulated HAL sends it before the verdict (-F only)
 * Events: ev lockout SEC | ev lockout-pin (the running authentication was
 *         stopped; ev error 7 and ev auth-end follow) |
 *         ev acquired INFO | ev enrolling GID FID REMAINING | ev authenticated GID FID |
 *         ev touch N match|fail|retry ACQ FID | ev auth-end REASON VALUE TOUCHES |
 *         ev auth-restart screen-off | ev error CODE | ev removed GID FID REMAINING
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include "t2-fphal.h"
#include "fake_hal.h"

#define MAX_CLIENTS 8
#define QLEN 128
#define EXIT_HAL_LOST 75

static struct {
	const char *root, *lib, *gklib, *datadir, *hdir, *sock, *powerd, *screen, *comm;
	const char *uid, *gid, *groups;
	int fake, diag, allow_uid, ttl_max;
	const char *drv_status, *ctl_dev, *state;
	int gap_manual, gap_auto, auto_max;
	int lockout_sec, reset_slot, pin_at, auth_timeout, screen_restart, restart_ms;
	bool screen_hold;	/* -X hold: the HAL sees the panel on while an authentication runs */
} cfg = {
	.lockout_sec = 30, .reset_slot = -1, .pin_at = 15, .auth_timeout = 30,
	.screen_restart = 1, .restart_ms = 20, .screen_hold = true,
	.drv_status = "/sys/class/misc/focaltech_fp/status", .ctl_dev = "/dev/focaltech_fp",
	.gap_manual = 1, .gap_auto = 30, .auto_max = 3,
	.root = T2_DEFAULT_ROOT, .lib = T2_DEFAULT_FP_HAL, .gklib = T2_DEFAULT_GK_HAL,
	.datadir = "/data/vendor_de/%u/fpdata", .hdir = T2_DEFAULT_KEYDIR,
	.sock = "/run/t2-fpd/hal.sock", .powerd = "/run/t2-powerd.sock",
	.screen = T2_SCREEN_SYSFS, .comm = T2_HAL_COMM,
	.uid = "1000", .gid = "1000", .groups = "input",
	.allow_uid = -1, .ttl_max = 600,
};

static fingerprint_device_t *dev;
static gatekeeper_device_t *gk;

/* ---- HAL callbacks -> queue (HAL threads) -> main loop ---- */

static pthread_mutex_t qmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t qcv = PTHREAD_COND_INITIALIZER;
static fingerprint_msg_t queue[QLEN];
static int qh, qt, wake_pipe[2] = { -1, -1 };

static void notify(const fingerprint_msg_t *msg)
{
	char c = 1;

	pthread_mutex_lock(&qmu);
	if ((qt + 1) % QLEN != qh) {
		queue[qt] = *msg;
		qt = (qt + 1) % QLEN;
	}
	pthread_cond_broadcast(&qcv);
	pthread_mutex_unlock(&qmu);
	if (write(wake_pipe[1], &c, 1) < 0) {
		/* pipe full: the main loop drains the queue anyway */
	}
}

/* pop one message, waiting up to ms; 0 = got one */
static int next_msg(int ms, fingerprint_msg_t *m)
{
	struct timespec ts;
	int rc = 0;

	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += ms / 1000;
	ts.tv_nsec += (long)(ms % 1000) * 1000000;
	if (ts.tv_nsec >= 1000000000) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000;
	}
	pthread_mutex_lock(&qmu);
	while (qh == qt && rc == 0)
		rc = pthread_cond_timedwait(&qcv, &qmu, &ts);
	if (qh != qt) {
		*m = queue[qh];
		qh = (qh + 1) % QLEN;
		rc = 0;
	} else {
		rc = -1;
	}
	pthread_mutex_unlock(&qmu);
	return rc;
}

/* ---- state ---- */

enum op { OP_NONE, OP_ENROLL, OP_AUTH };
static const char *op_names[] = { "none", "enroll", "auth" };

static struct client {
	int fd;
	char buf[1024];
	size_t len;
} clients[MAX_CLIENTS];

static struct {
	enum op op;
	int owner;		/* client index, -1 none */
	bool unsigned_pending;	/* post_enroll when the enrollment ends */
	int cancel_pending;	/* CANCELED errors we caused, swallowed */
	long cur_gid;		/* active group, -1 none yet */
	bool screen_on, screen_known_fail;
	int powerd_fd;
	time_t powerd_retry;
	int failures;		/* consecutive failing HAL calls */
	bool hal_lost;
	int unasked_cancel;	/* error 5 from the HAL without a cancel of ours */
	enum { LK_NONE, LK_TIMED, LK_PIN } lock;
	uint64_t lock_until_ms;	/* LK_TIMED: the announced end (our own end 2 s later) */
	int lockouts;		/* lockout messages of the HAL in this process */
	int fails, matches;	/* authentication results of this process */
	int fails_since_match;	/* the HAL's counter, mirrored */
	bool hal_permanent;	/* the HAL sent its permanent lockout */
	int ignored;		/* HAL results ignored during a lockout */
	bool restart_pending;	/* a PIN reset: close the HAL and execute ourselves again */
	struct {		/* the running authentication session */
		unsigned gid;
		int touches;
		int pend_acq;	/* ACQUIRED of a touch still without a verdict, -1 none */
		uint64_t pend_ms;
		uint64_t deadline_ms;	/* CLOCK_BOOTTIME, 0 = none */
	} au;
	int t_touches, t_match, t_fail, t_retry;	/* touches since the daemon started */
	int screen_restarts;
	int reopens;		/* automatic re-opens this boot, this start included */
	uint64_t opened_ms;	/* when this session was opened */
	const char *unavailable;	/* why the HAL is not opened in this process */
	struct {
		bool valid;
		unsigned gid;
		hw_auth_token_t hat;
		uint64_t expires_ms;
	} tok;
} st = { .owner = -1, .cur_gid = -1, .screen_on = true, .powerd_fd = -1, .au.pend_acq = -1 };

/*
 * Every line of ours ends with the time on CLOCK_MONOTONIC (stands still in suspend) and on
 * CLOCK_BOOTTIME (runs on): "[m 123.456 b 130.789]", for laying the log next to the kernel's
 * (dmesg is on MONOTONIC) and t2-powerd's suspend/resume. The HAL's own lines have no stamp.
 */
static void log_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void log_line(const char *fmt, ...)
{
	struct timespec m, b;
	va_list ap;

	clock_gettime(CLOCK_MONOTONIC, &m);
	clock_gettime(CLOCK_BOOTTIME, &b);
	fputs("t2-fpd: ", stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf(" [m %lld.%03ld b %lld.%03ld]\n", (long long)m.tv_sec, m.tv_nsec / 1000000,
	       (long long)b.tv_sec, b.tv_nsec / 1000000);
}
#define LOG(...) log_line(__VA_ARGS__)

/* ---- the one session per boot: state file, driver status, re-open gap ---- */

static volatile sig_atomic_t term_requested;
static char state_path[256];

/* FF_IOC_FREE_DRIVER of our control driver (drivers/input/misc/focaltech_fp.h) */
#define T2_FF_IOC_FREE_DRIVER _IO('f', 0x01)

static void on_term(int sig)
{
	char c = 2;

	(void)sig;
	term_requested = 1;
	if (wake_pipe[1] >= 0 && write(wake_pipe[1], &c, 1) < 0) {
		/* the poll timeout notices the flag */
	}
}

/* state file: "open N" | "closed-manual N" | "closed-lost N", N = automatic re-opens so far */
static void state_write(const char *what)
{
	FILE *f = fopen(state_path, "w");

	if (!f) {
		LOG("cannot write %s: %s", state_path, strerror(errno));
		return;
	}
	fprintf(f, "%s %d\n", what, st.reopens);
	fclose(f);
}

static int state_read(char *what, size_t len, int *reopens)
{
	FILE *f = fopen(state_path, "r");
	char fmt[32];
	int n;

	*reopens = 0;
	if (!f)
		return -1;
	snprintf(fmt, sizeof(fmt), "%%%zus %%d", len - 1);
	n = fscanf(f, fmt, what, reopens);
	fclose(f);
	return n >= 1 ? 0 : -1;
}

/* one field of the driver's status ("key value" pairs); 0 = found */
static int drv_field(const char *key, long long *val)
{
	char buf[2048], *tok, *save = NULL;
	FILE *f;
	size_t n;

	if (!cfg.drv_status[0] || !(f = fopen(cfg.drv_status, "r")))
		return -1;
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = 0;
	for (tok = strtok_r(buf, " \n", &save); tok; tok = strtok_r(NULL, " \n", &save))
		if (!strcmp(tok, key)) {
			tok = strtok_r(NULL, " \n", &save);
			if (!tok)
				return -1;
			*val = strtoll(tok, NULL, 0);
			return 0;
		}
	return -1;
}

/* a session a dead process left open: end it, so that the off time starts now */
static void free_stale_session(void)
{
	int fd = open(cfg.ctl_dev, O_RDWR | O_CLOEXEC);
	int rc;

	if (fd < 0) {
		LOG("stale session: cannot open %s: %s", cfg.ctl_dev, strerror(errno));
		return;
	}
	rc = ioctl(fd, T2_FF_IOC_FREE_DRIVER);
	LOG("stale session of a dead process ended: FREE_DRIVER = %d%s%s", rc, rc ? " " : "",
	    rc ? strerror(errno) : "");
	close(fd);
}

/*
 * Decide whether, and when, this process may open the HAL. Returns 0 to go on
 * (after waiting out the gap), 1 when the HAL stays closed until the next boot
 * (st.unavailable says why), -1 when a stop request arrived while waiting.
 */
static int reopen_gate(void)
{
	char prev[32] = "";
	long long inited = 0, off_ms = -1;
	uint64_t t0 = t2_now_ms();
	bool first, manual;
	int gap, said = 0;

	long long power = 0;
	bool have_drv;

	first = state_read(prev, sizeof(prev), &st.reopens) < 0;
	have_drv = drv_field("inited", &inited) == 0;
	if (have_drv && inited) {
		free_stale_session();
		first = false;
		prev[0] = 0;
	} else if (have_drv && !first && drv_field("power", &power) == 0 && !power &&
		   drv_field("vdd_off_ms", &off_ms) == 0 && off_ms < 0) {
		/*
		 * No session in the driver, the supply off and never switched off
		 * by it: the sensor has not been powered since the driver loaded.
		 * Whatever ended the previous process (state '%s'), it did so
		 * before the HAL opened the device. There is nothing to let
		 * discharge and nothing was re-opened.
		 */
		LOG("previous process left '%s', but the sensor was never powered: opening without a gap, not counted as a re-open",
		    prev);
		state_write("open");
		return 0;
	}
	if (first) {
		LOG("first HAL session of this boot");
		state_write("open");
		return 0;
	}
	manual = !strcmp(prev, "closed-manual");
	if (!manual) {
		st.reopens++;
		if (st.reopens > cfg.auto_max) {
			st.unavailable = cfg.auto_max ? "too many automatic re-opens in this boot" :
					 "automatic re-open is disabled";
			LOG("previous session ended with '%s': %s (%d allowed): the HAL stays closed until the next boot",
			    prev[0] ? prev : "no clean close", st.unavailable, cfg.auto_max);
			state_write("closed-lost");
			return 1;
		}
	}
	gap = manual ? cfg.gap_manual : cfg.gap_auto;
	LOG("previous session ended with '%s': %s re-open, the sensor stays off for %d s first (automatic re-open %d of %d)",
	    prev[0] ? prev : "no clean close", manual ? "operator" : "automatic", gap,
	    st.reopens, cfg.auto_max);
	for (;;) {
		long long have;

		if (term_requested)
			return -1;
		if (drv_field("vdd_off_ms", &off_ms) == 0 && off_ms >= 0)
			have = off_ms;		/* the driver's own figure */
		else
			have = t2_now_ms() - t0;	/* no figure: count from our start */
		if (have >= gap * 1000LL)
			break;
		if (!said++)
			LOG("waiting: off for %lld ms of %d s", have, gap);
		usleep(200 * 1000);
	}
	LOG("gap done (sensor off for %lld ms by the driver, -1 = no figure)", off_ms);
	state_write("open");
	return 0;
}

/* close both HALs (FREE_DRIVER); a HAL that hangs in close is left to the next start */
static void hal_close_all(const char *state)
{
	int rc;

	if (st.op != OP_NONE) {
		rc = dev->cancel(dev);
		LOG("cancel %s before the close = %d", op_names[st.op], rc);
		if (st.unsigned_pending)
			dev->post_enroll(dev);
		st.op = OP_NONE;
	}
	if (st.tok.valid) {
		dev->post_enroll(dev);
		explicit_bzero(&st.tok.hat, sizeof(st.tok.hat));
		st.tok.valid = false;
	}
	alarm(15);		/* default action: the process dies, the state file still says "open" */
	rc = dev->common.close(&dev->common);
	LOG("fingerprint HAL closed = %d (session ends: FREE_DRIVER, sensor off)", rc);
	if (gk) {
		rc = gk->common.close(&gk->common);
		LOG("gatekeeper HAL closed = %d", rc);
	}
	alarm(0);
	state_write(state);
}

static void csend(int ci, const char *fmt, ...)
{
	char line[600];
	va_list ap;
	int n;

	if (ci < 0 || clients[ci].fd < 0)
		return;
	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof(line) - 2)
		n = sizeof(line) - 2;
	line[n++] = '\n';
	if (send(clients[ci].fd, line, n, MSG_NOSIGNAL) != n)
		LOG("client %d: short write", ci);
}

static void hal_result(int rc)
{
	if (rc < 0) {
		if (++st.failures >= 3) {
			LOG("HAL failed %d times in a row: exiting for a fresh process", st.failures);
			st.hal_lost = true;
		}
	} else {
		st.failures = 0;
	}
}

/*
 * What the HAL is told about the panel (the driver's "screen" attribute -> FF_DRI_EVT_SCREEN_*):
 * the panel state, except in hold mode (-X hold, the default), where an armed authentication
 * keeps it "on". With the panel state reported at once ("report": cancel, SCREEN_OFF,
 * authenticate) no touch reached the HAL while the panel was off on this phone; with hold the
 * screen-off unlock works (phone, 26.11.2026). The HAL then never sends the chip to sleep while
 * armed.
 */
static int hal_screen = -1;	/* what the driver was told last, -1 nothing yet */

static bool screen_wanted(bool auth)
{
	return st.screen_on || (cfg.screen_hold && auth);
}

static void screen_write(bool on, bool force)
{
	int rc;

	bool same = hal_screen == on;

	if (st.cur_gid < 0 || !cfg.screen[0] || (!force && same))
		return;
	rc = t2_screen_write(cfg.screen, on);
	hal_screen = on;
	if (rc) {
		if (!st.screen_known_fail)
			LOG("screen %d -> %s: %s", on, cfg.screen, strerror(-rc));
		st.screen_known_fail = true;
	} else {
		st.screen_known_fail = false;
		LOG("screen %s reported to the driver%s%s", on ? "on" : "off",
		    on && !st.screen_on ? " (panel off; held on for the running authentication, -X hold)" : "",
		    same ? " (the same state again: the HAL ignores a repeated state)" : "");
	}
}

static void screen_report(void)
{
	screen_write(screen_wanted(st.op == OP_AUTH), true);
}

/*
 * Wait until the HAL has read the driver's pending screen event (its event thread fetches the
 * bits with GET_EVENT_INFO and handles them right after). Returns the ms waited, -1 when the
 * driver gives no figure (no status file: simulated HAL) or the HAL did not read it within
 * 300 ms.
 */
#define T2_EVT_SCREEN_BITS 0x6	/* FF_POLLEVT_SCREEN_ON | FF_POLLEVT_SCREEN_OFF */
static int wait_hal_fetch(void)
{
	uint64_t t0 = t2_now_ms();
	long long ev;

	if (drv_field("events", &ev))
		return -1;
	while (ev & T2_EVT_SCREEN_BITS) {
		if (t2_now_ms() - t0 >= 300)
			return -1;
		usleep(5 * 1000);
		if (drv_field("events", &ev))
			return -1;
	}
	return (int)(t2_now_ms() - t0);
}

/* after every turn of the main loop: an authentication that ended lets a held state go */
static void screen_sync(void)
{
	screen_write(screen_wanted(st.op == OP_AUTH), false);
}

/* the driver's counters, for laying our lines next to the interrupts */
static const char *drv_irqs(void)
{
	static char b[96];
	long long n = -1, hi = -1, hh = -1;

	if (drv_field("irq_count", &n)) {
		b[0] = 0;
		return b;
	}
	drv_field("hold_irq", &hi);
	drv_field("hold_hal", &hh);
	snprintf(b, sizeof(b), " (driver: irq_count %lld hold_irq %lld hold_hal %lld)", n, hi, hh);
	return b;
}

static void drop_token(const char *why)
{
	if (!st.tok.valid)
		return;
	dev->post_enroll(dev);
	explicit_bzero(&st.tok.hat, sizeof(st.tok.hat));
	st.tok.valid = false;
	LOG("enrollment token of group %u dropped (%s)", st.tok.gid, why);
}

static int use_group(unsigned gid)
{
	char path[512];
	bool first = st.cur_gid < 0;
	int rc;

	if (st.cur_gid == (long)gid)
		return 0;
	if (st.tok.valid && st.tok.gid != gid)
		drop_token("group switch");
	snprintf(path, sizeof(path), cfg.datadir, gid);
	t2_mkdirs(path, 0700);
	rc = dev->set_active_group(dev, gid, path);
	LOG("set_active_group(%u, %s) = %d", gid, path, rc);
	hal_result(rc);
	if (rc)
		return rc;
	st.cur_gid = gid;
	if (first)
		screen_report();	/* the HAL wants it once its TA session is up */
	return 0;
}

/*
 * A match with the panel off: t2-powerd lights the panel now (its hooks/screen-on), right
 * after the verdict. One line on a fresh connection, no wait for the answer.
 */
static void powerd_wake_screen(void)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	static const char req[] = "wake-screen fingerprint\n";
	int fd;

	if (!cfg.powerd[0])
		return;
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", cfg.powerd);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) ||
	    write(fd, req, sizeof(req) - 1) != sizeof(req) - 1)
		LOG("panel on not requested: %s: %s", cfg.powerd, strerror(errno));
	else
		LOG("panel on requested from t2-powerd (match with the panel off)");
	close(fd);
}

/* the HAL's lockout message: not in hardware/fingerprint.h, the type number alone is known */
#define T2_FP_MSG_LOCKOUT 7
/* an ACQUIRED without an AUTHENTICATED this long after it ended its touch without a verdict */
#define TOUCH_SETTLE_MS 300

static char lock_path[300];
/* a timed lockout ends with the HAL's "cleared"; without one, this long after its time */
#define LOCK_GRACE_MS 2000

static uint64_t boot_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_BOOTTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* the lock state outlives this process (crash, operator restart): "pin" | "timed UNTIL" */
static void lock_save(void)
{
	FILE *f;

	if (st.lock == LK_NONE) {
		unlink(lock_path);
		return;
	}
	f = fopen(lock_path, "w");
	if (!f) {
		LOG("cannot write %s: %s", lock_path, strerror(errno));
		return;
	}
	if (st.lock == LK_PIN) {
		fprintf(f, "pin\n");
	} else {
		uint64_t now = t2_now_ms(), left = st.lock_until_ms > now ? st.lock_until_ms - now : 0;

		fprintf(f, "timed %llu\n", (unsigned long long)(boot_ms() + left + LOCK_GRACE_MS));
	}
	fclose(f);
}

static void lock_load(void)
{
	char what[16] = "";
	unsigned long long until = 0;
	FILE *f = fopen(lock_path, "r");

	if (!f)
		return;
	if (fscanf(f, "%15s %llu", what, &until) >= 1 && !strcmp(what, "pin")) {
		st.lock = LK_PIN;
		LOG("the PIN is still required (%s): a restart does not end it", lock_path);
	} else if (!strcmp(what, "timed") && until > boot_ms()) {
		uint64_t rem = until - boot_ms();

		st.lock = LK_TIMED;
		st.lock_until_ms = t2_now_ms() + (rem > LOCK_GRACE_MS ? rem - LOCK_GRACE_MS : 0);
		LOG("a timed lockout of an earlier process goes on for %llu ms", until - boot_ms());
	}
	fclose(f);
	if (st.lock == LK_NONE)
		unlink(lock_path);
}

static int lockout_left(void)
{
	uint64_t now = t2_now_ms();

	if (st.lock == LK_PIN)
		return -1;
	if (st.lock != LK_TIMED)
		return 0;
	if (now >= st.lock_until_ms + LOCK_GRACE_MS) {
		LOG("timed lockout over by our own time (no \"cleared\" from the HAL)");
		st.lock = LK_NONE;
		lock_save();
		return 0;
	}
	/* the announced time; at least 1 while the HAL's "cleared" is still to come */
	return now >= st.lock_until_ms ? 1 : (st.lock_until_ms - now + 999) / 1000;
}

/* ---- the authentication session: one authenticate(), any number of touches ---- */

static void auth_begin(int ci, unsigned gid, int timeout)
{
	st.op = OP_AUTH;
	st.owner = ci;
	st.au.gid = gid;
	st.au.touches = 0;
	st.au.pend_acq = -1;
	/* the limit is wall time (BOOTTIME): a suspended phone uses it up too */
	st.au.deadline_ms = timeout > 0 ? boot_ms() + (uint64_t)timeout * 1000 : 0;
}

/* a touch that ended with an ACQUIRED alone: no verdict, not a failed attempt */
static void touch_retry(int ci)
{
	int acq = st.au.pend_acq;

	if (acq < 0)
		return;
	st.au.pend_acq = -1;
	st.au.touches++;
	st.t_touches++;
	st.t_retry++;
	LOG("touch %d: no verdict, acquired %d (%s) only: try again, not a failed attempt",
	    st.au.touches, acq, t2_acq_name(acq));
	csend(ci, "ev touch %d retry %d 0", st.au.touches, acq);
}

/* the touch's AUTHENTICATED: fid 0 is a failed attempt, the session stays open */
static void touch_verdict(int ci, unsigned fid)
{
	int acq = st.au.pend_acq;

	st.au.pend_acq = -1;
	st.au.touches++;
	st.t_touches++;
	if (fid) {
		st.t_match++;
		LOG("touch %d: match fid %u (acquired %d), panel %s%s", st.au.touches, fid, acq,
		    st.screen_on ? "on" : "off", drv_irqs());
		csend(ci, "ev touch %d match %d %u", st.au.touches, acq, fid);
	} else {
		st.t_fail++;
		LOG("touch %d: no match (acquired %d), %d failed since the last match: the session stays open, try again; panel %s%s",
		    st.au.touches, acq, st.fails_since_match, st.screen_on ? "on" : "off", drv_irqs());
		csend(ci, "ev touch %d fail %d 0", st.au.touches, acq);
	}
}

/* the end of the session, once; the caller has stopped the HAL operation already */
static void auth_end(int ci, const char *reason, long value)
{
	touch_retry(ci);
	LOG("authentication over: %s %ld after %d touch(es)%s", reason, value, st.au.touches,
	    drv_irqs());
	csend(ci, "ev auth-end %s %ld %d", reason, value, st.au.touches);
	st.au.deadline_ms = 0;
}

/* a lockout stops the running authentication */
static void lock_stop_auth(const char *ev, const char *reason, long val)
{
	int ci = st.owner, rc;

	if (st.op != OP_AUTH)
		return;
	rc = dev->cancel(dev);
	LOG("cancel auth for the lockout = %d", rc);
	st.cancel_pending++;
	st.op = OP_NONE;
	st.owner = -1;
	csend(ci, "%s", ev);
	csend(ci, "ev error %d", FINGERPRINT_ERROR_LOCKOUT);
	auth_end(ci, reason, val);
}

/* no authentication until a PIN is verified: the HAL must never reach its 20 */
static void lock_pin(const char *why)
{
	if (st.lock == LK_PIN)
		return;
	st.lock = LK_PIN;
	lock_save();
	LOG("PIN REQUIRED (%s): %d failed touches since the last match; no authentication until a PIN is verified (t2-fp pin verify), which restarts the HAL",
	    why, st.fails_since_match);
	lock_stop_auth("ev lockout-pin", "lockout-pin", 0);
}

/* the HAL's timed lockout: hold it, never shorten it */
static void lock_timed(unsigned long long dur_ms, const char *how)
{
	int sec = cfg.lockout_sec;
	char ev[32];

	if (dur_ms >= 1000 && dur_ms <= 600000)
		sec = (dur_ms + 999) / 1000;
	if (st.fails_since_match >= cfg.pin_at) {
		lock_pin(how);
		return;
	}
	if (st.lock == LK_PIN) {
		LOG("timed lockout (%s) while the PIN is required: the PIN stays required", how);
		return;
	}
	st.lock = LK_TIMED;
	/* the HAL's "cleared" message ends it; our own time only if that never comes */
	st.lock_until_ms = t2_now_ms() + (uint64_t)sec * 1000;
	lock_save();
	LOG("timed lockout (%s): %d s, %d failed touches since the last match; HAL results are ignored until the HAL clears it",
	    how, sec, st.fails_since_match);
	snprintf(ev, sizeof(ev), "ev lockout %d", sec);
	lock_stop_auth(ev, "lockout", sec);
}

/* message type 7, decoded as the HAL lays it out: int kind at +8, u64 ms at +0x10 */
static void hal_lockout_msg(const fingerprint_msg_t *m)
{
	int32_t kind;
	uint64_t dur;

	memcpy(&kind, (const char *)m + 8, sizeof(kind));
	memcpy(&dur, (const char *)m + 0x10, sizeof(dur));
	st.lockouts++;
	LOG("HAL lockout message #%d: kind %d (0 timed, 1 permanent, 2 cleared), duration %llu ms; our count %d",
	    st.lockouts, kind, (unsigned long long)dur, st.fails_since_match);
	switch (kind) {
	case 0:
		/* the HAL locks at a multiple of 5 of its count, the touch that did it included */
		if (st.fails_since_match % 5)
			st.fails_since_match += 5 - st.fails_since_match % 5;
		lock_timed(dur, "the HAL's timed lockout");
		break;
	case 1:
		st.hal_permanent = true;
		if (st.fails_since_match < 20)
			st.fails_since_match = 20;
		lock_pin("the HAL's permanent lockout");
		break;
	case 2:
		if (st.lock == LK_TIMED) {
			st.lock = LK_NONE;
			lock_save();
			LOG("the HAL cleared its timed lockout: authentication allowed again (%d failed touches since the last match, %d results ignored)",
			    st.fails_since_match, st.ignored);
		} else {
			LOG("the HAL cleared its lockout flag; %s", st.lock == LK_PIN ? "the PIN stays required" : "we were not locked");
		}
		break;
	default:
		LOG("unknown lockout kind %d: handled as timed", kind);
		lock_timed(0, "an unknown lockout kind");
	}
}

/* a PIN verified with "reset": the lockout state ends with a fresh HAL process */
static bool lockout_reset(const hw_auth_token_t *hat)
{
	if (st.lock == LK_NONE && !st.fails_since_match) {
		LOG("PIN verified: no failed touch counted and no lockout, the HAL is kept");
		return false;
	}
	LOG("PIN verified: %d failed touches since the last match, lockout %s: restarting the HAL process clears the HAL's count",
	    st.fails_since_match, st.lock == LK_PIN ? "pin" : st.lock == LK_TIMED ? "timed" : "none");
	if (cfg.reset_slot >= 0 && !cfg.fake) {
		int (*fn)(struct fingerprint_device *, const hw_auth_token_t *) = dev->reserved[cfg.reset_slot];

		if (!fn) {
			LOG("reset_lockout: reserved[%d] of the HAL device is empty", cfg.reset_slot);
		} else {
			int rc = fn(dev, hat);

			LOG("reset_lockout through reserved[%d] = %d (the restart follows anyway)", cfg.reset_slot, rc);
		}
	}
	st.restart_pending = true;
	return true;
}

/* an asynchronous HAL message: update the operation, forward to its owner */
static void dispatch(const fingerprint_msg_t *m)
{
	int ci = st.owner;

	if ((int)m->type == T2_FP_MSG_LOCKOUT) {
		hal_lockout_msg(m);
		return;
	}
	/* while locked the HAL keeps reporting; none of it counts, none of it reaches a client */
	if (st.lock != LK_NONE &&
	    (m->type == FINGERPRINT_AUTHENTICATED || m->type == FINGERPRINT_ACQUIRED) &&
	    st.op != OP_ENROLL) {
		st.ignored++;
		LOG("HAL result during the lockout ignored: %s %u", t2_msg_name(m->type),
		    m->type == FINGERPRINT_AUTHENTICATED ? m->data.authenticated.finger.fid :
		    (unsigned)m->data.acquired.acquired_info);
		return;
	}
	switch (m->type) {
	case FINGERPRINT_ERROR:
		if (m->data.error == FINGERPRINT_ERROR_LOCKOUT) {
			lock_timed(0, "error 7");
			if (st.op == OP_NONE)
				return;		/* the owner has been told */
		}
		if (m->data.error == FINGERPRINT_ERROR_CANCELED && st.cancel_pending > 0) {
			st.cancel_pending--;
			return;
		}
		if (m->data.error == FINGERPRINT_ERROR_CANCELED && !st.unasked_cancel++)
			LOG("the HAL ended %s with error 5 (canceled) nobody asked for. If the kernel log shows 'crc mismatch' / 'set chip vio ... fail', the sensor did not come up in this session. The session is kept and not re-opened; further cases are only counted (status: unasked_cancel)",
			    op_names[st.op]);
		LOG("hal error %d (%s) during %s", m->data.error, t2_err_name(m->data.error),
		    op_names[st.op]);
		csend(ci, "ev error %d", m->data.error);
		if (st.op == OP_ENROLL && st.unsigned_pending) {
			dev->post_enroll(dev);
			st.unsigned_pending = false;
		}
		if (st.op == OP_AUTH)
			auth_end(ci, "error", m->data.error);
		st.op = OP_NONE;
		st.owner = -1;
		if (m->data.error == FINGERPRINT_ERROR_HW_UNAVAILABLE)
			st.hal_lost = true;
		break;
	case FINGERPRINT_ACQUIRED:
		if (st.op == OP_AUTH && m->data.acquired.acquired_info >= FINGERPRINT_ACQUIRED_GOOD &&
		    m->data.acquired.acquired_info <= FINGERPRINT_ACQUIRED_TOO_FAST) {
			touch_retry(ci);	/* the previous touch had no verdict */
			st.au.pend_acq = m->data.acquired.acquired_info;
			st.au.pend_ms = t2_now_ms();
		}
		csend(ci, "ev acquired %d", m->data.acquired.acquired_info);
		break;
	case FINGERPRINT_TEMPLATE_ENROLLING:
		LOG("enrolling gid %u fid %u, %u remaining", m->data.enroll.finger.gid,
		    m->data.enroll.finger.fid, m->data.enroll.samples_remaining);
		csend(ci, "ev enrolling %u %u %u", m->data.enroll.finger.gid,
		      m->data.enroll.finger.fid, m->data.enroll.samples_remaining);
		if (m->data.enroll.samples_remaining == 0) {
			if (st.unsigned_pending) {
				dev->post_enroll(dev);
				st.unsigned_pending = false;
			}
			st.op = OP_NONE;
			st.owner = -1;
		}
		break;
	case FINGERPRINT_AUTHENTICATED:
		LOG("authenticated gid %u fid %u", m->data.authenticated.finger.gid,
		    m->data.authenticated.finger.fid);
		csend(ci, "ev authenticated %u %u", m->data.authenticated.finger.gid,
		      m->data.authenticated.finger.fid);
		/* the HAL's count, mirrored: a match while not locked resets it */
		if (m->data.authenticated.finger.fid) {
			st.fails_since_match = 0;
			st.matches++;
		} else {
			st.fails_since_match++;
			st.fails++;
		}
		if (st.op == OP_AUTH)
			touch_verdict(ci, m->data.authenticated.finger.fid);
		if (m->data.authenticated.finger.fid) {
			if (st.op == OP_AUTH && !st.screen_on)
				powerd_wake_screen();	/* first: the panel comes on at once */
			if (st.op == OP_AUTH)
				auth_end(ci, "match", m->data.authenticated.finger.fid);
			st.op = OP_NONE;	/* a match ends authenticate() */
			st.owner = -1;
		} else if (st.fails_since_match >= cfg.pin_at) {
			lock_pin("the failed-touch limit -Q");
		}
		break;
	case FINGERPRINT_TEMPLATE_REMOVED:
		csend(ci, "ev removed %u %u %u", m->data.removed.finger.gid,
		      m->data.removed.finger.fid, m->data.removed.remaining_templates);
		break;
	case FINGERPRINT_TEMPLATE_ENUMERATING:
		break;		/* only meaningful inside enumerate */
	default:
		LOG("hal message type %d ignored", m->type);
	}
}

/* timers of the running session: a touch without a verdict, the session's time limit */
static void auth_tick(void)
{
	uint64_t now = t2_now_ms();

	if (st.op != OP_AUTH)
		return;
	if (st.au.pend_acq >= 0 && now - st.au.pend_ms >= TOUCH_SETTLE_MS)
		touch_retry(st.owner);
	if (st.au.deadline_ms && boot_ms() >= st.au.deadline_ms) {
		int ci = st.owner, rc = dev->cancel(dev);

		LOG("authentication time limit reached: cancel = %d", rc);
		st.cancel_pending++;
		st.op = OP_NONE;
		st.owner = -1;
		auth_end(ci, "timeout", 0);
	}
}

/* poll timeout of the main loop: no later than the next session timer */
static int auth_poll_ms(void)
{
	uint64_t now = t2_now_ms();
	int64_t ms = 1000;

	if (st.op != OP_AUTH)
		return ms;
	if (st.au.pend_acq >= 0)
		ms = (int64_t)(st.au.pend_ms + TOUCH_SETTLE_MS) - (int64_t)now;
	if (st.au.deadline_ms && (int64_t)(st.au.deadline_ms - boot_ms()) < ms)
		ms = (int64_t)(st.au.deadline_ms - boot_ms());
	return ms < 1 ? 1 : ms > 1000 ? 1000 : ms;
}

static void drain(void)
{
	fingerprint_msg_t m;
	char buf[64];

	while (read(wake_pipe[0], buf, sizeof(buf)) > 0)
		;
	while (next_msg(0, &m) == 0)
		dispatch(&m);
}

/* ---- commands ---- */

static int unhex(const char *s, uint8_t *out, size_t max)
{
	size_t n = strlen(s), i;

	if (n % 2 || n / 2 > max)
		return -1;
	for (i = 0; i < n / 2; i++) {
		unsigned v;

		if (!isxdigit((unsigned char)s[2 * i]) || !isxdigit((unsigned char)s[2 * i + 1]) ||
		    sscanf(s + 2 * i, "%2x", &v) != 1)
			return -1;
		out[i] = v;
	}
	return n / 2;
}

static void cmd_enumerate(int ci, unsigned gid)
{
	char line[512], fids[480] = "";
	fingerprint_msg_t m;
	size_t off;
	bool complete = false;
	int rc, seen = 0;

	drain();
	if (use_group(gid)) {
		csend(ci, "err hal set_active_group failed");
		return;
	}
	rc = dev->enumerate(dev);
	hal_result(rc);
	if (rc) {
		csend(ci, "err hal enumerate %d", rc);
		return;
	}
	off = 0;
	while (next_msg(seen ? 1500 : 3000, &m) == 0) {
		if (m.type != FINGERPRINT_TEMPLATE_ENUMERATING) {
			dispatch(&m);
			continue;
		}
		seen++;
		if (m.data.enumerated.finger.fid && off < sizeof(fids) - 12)
			off += snprintf(fids + off, sizeof(fids) - off, " %u",
					m.data.enumerated.finger.fid);
		if (m.data.enumerated.remaining_templates == 0) {
			complete = true;
			break;
		}
	}
	snprintf(line, sizeof(line), "ok %s%s", complete ? "complete" : "timeout", fids);
	csend(ci, "%s", line);
}

static void cmd_remove(int ci, unsigned gid, unsigned fid)
{
	fingerprint_msg_t m;
	int rc;

	drain();
	if (use_group(gid)) {
		csend(ci, "err hal set_active_group failed");
		return;
	}
	rc = dev->remove(dev, gid, fid);
	LOG("remove(%u, %u) = %d", gid, fid, rc);
	hal_result(rc);
	if (rc) {
		csend(ci, "err hal remove %d", rc);
		return;
	}
	while (next_msg(5000, &m) == 0) {
		if (m.type == FINGERPRINT_ERROR) {
			csend(ci, "err remove error %d (%s)", m.data.error, t2_err_name(m.data.error));
			return;
		}
		if (m.type != FINGERPRINT_TEMPLATE_REMOVED) {
			dispatch(&m);
			continue;
		}
		LOG("removed gid %u fid %u, %u remaining", m.data.removed.finger.gid,
		    m.data.removed.finger.fid, m.data.removed.remaining_templates);
		if ((fid && m.data.removed.finger.fid == fid) || m.data.removed.remaining_templates == 0) {
			csend(ci, "ok");
			return;
		}
	}
	csend(ci, "err timeout waiting for the removal");
}

static void cmd_enroll(int ci, unsigned gid, unsigned timeout, const char *mode)
{
	hw_auth_token_t hat;
	int rc;

	if (st.op != OP_NONE) {
		csend(ci, "err busy %s", op_names[st.op]);
		return;
	}
	if (use_group(gid)) {
		csend(ci, "err hal set_active_group failed");
		return;
	}
	if (st.tok.valid && st.tok.gid == gid && t2_now_ms() < st.tok.expires_ms) {
		hat = st.tok.hat;
		st.unsigned_pending = false;
		LOG("enroll gid %u with the gatekeeper token", gid);
	} else if (!strcmp(mode, "token")) {
		csend(ci, "err no-token enrollment is locked: unlock it with the PIN first");
		return;
	} else {
		uint64_t ch = dev->pre_enroll(dev);

		t2_unsigned_hat(&hat, ch, gid);
		st.unsigned_pending = true;
		LOG("enroll gid %u with an unsigned token (challenge %#llx)", gid, (unsigned long long)ch);
	}
	rc = dev->enroll(dev, &hat, gid, timeout);
	explicit_bzero(&hat, sizeof(hat));
	LOG("enroll = %d", rc);
	hal_result(rc);
	if (rc) {
		if (st.unsigned_pending)
			dev->post_enroll(dev);
		st.unsigned_pending = false;
		csend(ci, "err hal enroll %d", rc);
		return;
	}
	st.op = OP_ENROLL;
	st.owner = ci;
	csend(ci, "ok");
}

static void cmd_auth(int ci, unsigned gid, int timeout)
{
	int rc;

	if (st.op != OP_NONE) {
		csend(ci, "err busy %s", op_names[st.op]);
		return;
	}
	if (st.lock == LK_PIN || st.fails_since_match >= cfg.pin_at) {
		csend(ci, "err lockout-pin %d failed touches since the last match: verify the PIN",
		      st.fails_since_match);
		return;
	}
	if (lockout_left()) {
		csend(ci, "err lockout %d too many failed attempts: wait, or verify the PIN", lockout_left());
		return;
	}
	if (use_group(gid)) {
		csend(ci, "err hal set_active_group failed");
		return;
	}
	if (hal_screen != screen_wanted(true)) {
		/* -X hold: "on" before authenticate(), taken by the HAL first */
		screen_write(screen_wanted(true), false);
		wait_hal_fetch();
	}
	rc = dev->authenticate(dev, 0, gid);
	LOG("authenticate(gid %u) = %d: one session for all touches until a match, cancel, %s or lockout; panel %s%s",
	    gid, rc, timeout > 0 ? "its time limit" : "(no time limit)", st.screen_on ? "on" : "off",
	    drv_irqs());
	hal_result(rc);
	if (rc) {
		csend(ci, "err hal authenticate %d", rc);
		return;
	}
	auth_begin(ci, gid, timeout);
	if (timeout > 0)
		LOG("authentication time limit %d s", timeout);
	csend(ci, "ok");
}

static void cmd_cancel(int ci)
{
	if (st.op != OP_NONE) {
		int rc = dev->cancel(dev), owner = st.owner;
		enum op was = st.op;

		LOG("cancel %s = %d", op_names[st.op], rc);
		st.cancel_pending++;
		if (st.op == OP_ENROLL && st.unsigned_pending) {
			dev->post_enroll(dev);
			st.unsigned_pending = false;
		}
		st.op = OP_NONE;
		st.owner = -1;
		if (was == OP_AUTH)
			auth_end(owner, "cancel", 0);
	}
	csend(ci, "ok");
}

/*
 * The panel state changed. With an authentication running and the panel going off: cancel,
 * let the driver see the screen-off, and call authenticate() again a few tens of ms later. The session (owner, touches, time
 * limit) goes on.
 */
static void screen_set(bool on, bool force)
{
	int rc, ci = st.owner;
	bool changed = on != st.screen_on;

	if (!changed && !force)
		return;
	st.screen_on = on;
	LOG("panel %s%s", on ? "on" : "off", st.op == OP_AUTH ? " (an authentication is running)" : "");
	if (on || !changed || st.op != OP_AUTH || !cfg.screen_restart || cfg.screen_hold) {
		screen_write(screen_wanted(st.op == OP_AUTH), force);
		return;
	}
	rc = dev->cancel(dev);
	st.cancel_pending++;
	touch_retry(ci);
	LOG("screen off during the authentication: cancel = %d", rc);
	screen_write(false, true);
	rc = wait_hal_fetch();
	if (rc >= 0)
		LOG("the HAL took the screen-off event after %d ms", rc);
	else
		LOG("no sign that the HAL took the screen-off event (no driver figure, or not within 300 ms)");
	usleep(cfg.restart_ms * 1000);
	rc = dev->authenticate(dev, 0, st.au.gid);
	LOG("authenticate(gid %u) again after the screen-off = %d", st.au.gid, rc);
	hal_result(rc);
	if (rc) {
		st.op = OP_NONE;
		st.owner = -1;
		auth_end(ci, "error", rc);
		return;
	}
	st.screen_restarts++;
	csend(ci, "ev auth-restart screen-off");
}

static void cmd_unlock(int ci, unsigned gid, const char *hex, unsigned ttl, bool reset)
{
	uint8_t pin[128];
	uint64_t ch;
	int n, rc, retry = 0;

	if (st.op != OP_NONE) {
		csend(ci, "err busy %s", op_names[st.op]);
		return;
	}
	n = unhex(hex, pin, sizeof(pin));
	if (n <= 0) {
		csend(ci, "err bad PIN encoding");
		return;
	}
	if (use_group(gid)) {
		explicit_bzero(pin, sizeof(pin));
		csend(ci, "err hal set_active_group failed");
		return;
	}
	drop_token("new unlock");
	if (!ttl || (int)ttl > cfg.ttl_max)
		ttl = cfg.ttl_max;
	ch = dev->pre_enroll(dev);
	rc = t2_gk_verify(gk, gid, ch, cfg.hdir, pin, n, &st.tok.hat, &retry);
	explicit_bzero(pin, sizeof(pin));
	if (rc) {
		dev->post_enroll(dev);
		explicit_bzero(&st.tok.hat, sizeof(st.tok.hat));
		if (rc == -ENOENT)
			csend(ci, "err no-pin no PIN set for group %u", gid);
		else if (rc == -EAGAIN)
			csend(ci, "err throttled %d", retry);
		else if (rc == -EACCES)
			csend(ci, "err wrong-pin");
		else
			csend(ci, "err gatekeeper %d", rc);
		return;
	}
	st.tok.valid = true;
	st.tok.gid = gid;
	st.tok.expires_ms = t2_now_ms() + (uint64_t)ttl * 1000;
	LOG("enrollment unlocked for group %u, %u s", gid, ttl);
	if (reset && lockout_reset(&st.tok.hat))
		csend(ci, "ok %u restart", ttl);
	else
		csend(ci, "ok %u", ttl);
}

static void cmd_pin_set(int ci, unsigned gid, const char *hcur, const char *hnew)
{
	uint8_t cur[128], pin[128];
	int nc = 0, nn, rc;

	if (strcmp(hcur, "-") && (nc = unhex(hcur, cur, sizeof(cur))) <= 0) {
		csend(ci, "err bad PIN encoding");
		return;
	}
	nn = unhex(hnew, pin, sizeof(pin));
	if (nn < 4) {
		explicit_bzero(cur, sizeof(cur));
		csend(ci, "err the PIN needs at least 4 characters");
		return;
	}
	rc = t2_gk_set_pin(gk, gid, cfg.hdir, nc ? cur : NULL, nc, pin, nn);
	explicit_bzero(cur, sizeof(cur));
	explicit_bzero(pin, sizeof(pin));
	if (st.tok.valid && st.tok.gid == gid)
		drop_token("PIN changed");
	if (rc == -EPERM)
		csend(ci, "err need-current a PIN is set: the current PIN is needed");
	else if (rc == -EACCES)
		csend(ci, "err wrong-pin");
	else if (rc == -EAGAIN)
		csend(ci, "err throttled 0");
	else if (rc)
		csend(ci, "err gatekeeper %d", rc);
	else
		csend(ci, "ok");
}

static void cmd_pin_clear(int ci, unsigned gid)
{
	int rc = gk->delete_user ? gk->delete_user(gk, gid) : -ENOSYS;

	LOG("gatekeeper delete_user(%u) = %d", gid, rc);
	t2_remove_handle(cfg.hdir, gid);
	if (st.tok.valid && st.tok.gid == gid)
		drop_token("PIN cleared");
	csend(ci, "ok");
}

static void cmd_pin_state(int ci, unsigned gid)
{
	uint8_t h[8];
	unsigned left = 0;
	uint64_t now = t2_now_ms();

	if (st.tok.valid && st.tok.gid == gid && now < st.tok.expires_ms)
		left = (st.tok.expires_ms - now + 999) / 1000;
	csend(ci, "ok pin=%d unlocked=%u", t2_read_handle(cfg.hdir, gid, h, sizeof(h)) > 0, left);
}

static void handle_line(int ci, char *line)
{
	char *argv[6], *save = NULL, *t;
	int argc = 0;

	for (t = strtok_r(line, " \t\r", &save); t && argc < 6; t = strtok_r(NULL, " \t\r", &save))
		argv[argc++] = t;
	if (!argc)
		return;
#define A(i) strtoul(argv[i], NULL, 0)
	if (!strcmp(argv[0], "status")) {
		int left = lockout_left();

		csend(ci, "ok mode=%s group=%ld screen=%d op=%s session=1 since=%llu reopens=%d unasked_cancel=%d lockout=%d lockouts=%d fails=%d matches=%d lockout_kind=%s fails_since_match=%d pin_at=%d hal_permanent=%d screen_mode=%s hal_screen=%d touches=%d touch_matches=%d touch_fails=%d touch_retries=%d screen_restarts=%d",
		      cfg.fake ? "fake" : "real", st.cur_gid, st.screen_on, op_names[st.op],
		      (unsigned long long)(st.opened_ms / 1000), st.reopens, st.unasked_cancel,
		      left, st.lockouts, st.fails, st.matches,
		      left < 0 ? "pin" : left ? "timed" : "none", st.fails_since_match, cfg.pin_at,
		      st.hal_permanent, cfg.screen_hold ? "hold" : "report", hal_screen,
		      st.t_touches, st.t_match, st.t_fail, st.t_retry,
		      st.screen_restarts);
	} else if (!strcmp(argv[0], "enumerate") && argc == 2) {
		cmd_enumerate(ci, A(1));
	} else if (!strcmp(argv[0], "remove") && argc == 3) {
		if (st.op != OP_NONE)
			csend(ci, "err busy %s", op_names[st.op]);
		else
			cmd_remove(ci, A(1), A(2));
	} else if (!strcmp(argv[0], "enroll") && argc == 4) {
		cmd_enroll(ci, A(1), A(2), argv[3]);
	} else if (!strcmp(argv[0], "auth") && argc >= 2 && argc <= 4) {
		/* the optional FID (the finger the user is asked for) only steers the fake HAL */
		if (cfg.fake)
			fake_hal_expect(argc >= 3 ? A(2) : 0);
		cmd_auth(ci, A(1), argc == 4 ? atoi(argv[3]) : cfg.auth_timeout);
	} else if (!strcmp(argv[0], "cancel")) {
		cmd_cancel(ci);
	} else if (!strcmp(argv[0], "unlock") && (argc == 4 || argc == 5)) {
		cmd_unlock(ci, A(1), argv[2], A(3), argc == 5 && !strcmp(argv[4], "reset"));
		explicit_bzero(argv[2], strlen(argv[2]));
	} else if (!strcmp(argv[0], "lock") && argc == 2) {
		if (st.tok.valid && st.tok.gid == A(1))
			drop_token("locked");
		csend(ci, "ok");
	} else if (!strcmp(argv[0], "pin-set") && argc == 4) {
		cmd_pin_set(ci, A(1), argv[2], argv[3]);
		explicit_bzero(argv[2], strlen(argv[2]));
		explicit_bzero(argv[3], strlen(argv[3]));
	} else if (!strcmp(argv[0], "pin-clear") && argc == 2) {
		cmd_pin_clear(ci, A(1));
	} else if (!strcmp(argv[0], "pin-state") && argc == 2) {
		cmd_pin_state(ci, A(1));
	} else if (!strcmp(argv[0], "screen") && argc == 2) {
		screen_set(A(1) != 0, true);
		csend(ci, "ok");
	} else if (!strcmp(argv[0], "screen-mode") && argc == 2 &&
		   (!strcmp(argv[1], "report") || !strcmp(argv[1], "hold"))) {
		cfg.screen_hold = !strcmp(argv[1], "hold");
		LOG("screen-off mode %s", argv[1]);
		screen_sync();
		csend(ci, "ok");
	} else if (cfg.fake && !strcmp(argv[0], "fake-touch") && argc == 2) {
		fake_hal_touch(argv[1]);
		csend(ci, "ok");
	} else if (cfg.fake && !strcmp(argv[0], "fake-lockout")) {
		fingerprint_msg_t m = { .type = (fingerprint_msg_type_t)T2_FP_MSG_LOCKOUT };
		int32_t kind = argc >= 2 ? atoi(argv[1]) : 0;
		uint64_t dur = argc >= 3 ? strtoull(argv[2], NULL, 0) : 0;

		memcpy((char *)&m + 8, &kind, sizeof(kind));
		memcpy((char *)&m + 0x10, &dur, sizeof(dur));
		dispatch(&m);
		csend(ci, "ok");
	} else if (cfg.fake && !strcmp(argv[0], "fake-lockout-first") && argc == 2) {
		fake_hal_lockout_first(A(1) != 0);
		csend(ci, "ok");
	} else if (cfg.fake && !strcmp(argv[0], "fake-auto") && argc == 2) {
		fake_hal_auto(A(1) != 0);
		csend(ci, "ok");
	} else {
		csend(ci, "err unknown command");
	}
#undef A
}

/* ---- sockets ---- */

static int listen_sock(void)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -errno;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", cfg.sock);
	unlink(cfg.sock);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) || chmod(cfg.sock, 0600) || listen(fd, 4)) {
		int e = errno;

		close(fd);
		return -e;
	}
	return fd;
}

static void client_accept(int lfd)
{
	struct ucred cr;
	socklen_t len = sizeof(cr);
	int fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC), i;

	if (fd < 0)
		return;
	if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &len) ||
	    (cr.uid != 0 && (int)cr.uid != cfg.allow_uid)) {
		LOG("client uid %d refused", (int)cr.uid);
		close(fd);
		return;
	}
	for (i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].fd < 0) {
			clients[i].fd = fd;
			clients[i].len = 0;
			LOG("client %d connected (pid %d uid %d)", i, cr.pid, cr.uid);
			return;
		}
	close(fd);
}

static void client_close(int ci)
{
	LOG("client %d gone", ci);
	close(clients[ci].fd);
	clients[ci].fd = -1;
	if (st.owner == ci) {
		char ok[] = "cancel";

		handle_line(-1, ok);	/* nobody to tell: just stop the HAL */
	}
	explicit_bzero(clients[ci].buf, sizeof(clients[ci].buf));
}

static void client_read(int ci)
{
	struct client *c = &clients[ci];
	ssize_t n = read(c->fd, c->buf + c->len, sizeof(c->buf) - 1 - c->len);
	char *nl;

	if (n <= 0) {
		client_close(ci);
		return;
	}
	c->len += n;
	while (c->fd >= 0 && (nl = memchr(c->buf, '\n', c->len))) {
		size_t l = nl - c->buf + 1;

		*nl = 0;
		handle_line(ci, c->buf);
		if (c->fd < 0)
			return;
		memmove(c->buf, c->buf + l, c->len - l);
		explicit_bzero(c->buf + c->len - l, l);
		c->len -= l;
	}
	if (c->len >= sizeof(c->buf) - 1) {
		LOG("client %d: line too long", ci);
		client_close(ci);
	}
}

static void powerd_connect(void)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	static const char sub[] = "subscribe\n";
	int fd;

	if (!cfg.powerd[0] || st.powerd_fd >= 0 || time(NULL) < st.powerd_retry)
		return;
	st.powerd_retry = time(NULL) + 10;
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", cfg.powerd);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) ||
	    write(fd, sub, sizeof(sub) - 1) != sizeof(sub) - 1) {
		close(fd);
		return;
	}
	LOG("panel state from %s", cfg.powerd);
	st.powerd_fd = fd;
}

static void powerd_read(void)
{
	static char buf[1024];
	static size_t len;
	ssize_t n = read(st.powerd_fd, buf + len, sizeof(buf) - 1 - len);
	char *nl;

	if (n <= 0) {
		LOG("t2-powerd connection lost");
		close(st.powerd_fd);
		st.powerd_fd = -1;
		len = 0;
		return;
	}
	len += n;
	while ((nl = memchr(buf, '\n', len))) {
		*nl = 0;
		if (!strcmp(buf, "event screen on") || !strcmp(buf, "event screen off"))
			screen_set(!strcmp(buf, "event screen on"), false);
		else if (!strcmp(buf, "event suspend") || !strncmp(buf, "event wake ", 11) ||
			 !strcmp(buf, "event maintenance"))
			LOG("t2-powerd: %s; op %s%s", buf + 6, op_names[st.op], drv_irqs());
		len -= nl - buf + 1;
		memmove(buf, nl + 1, len);
	}
	if (len >= sizeof(buf) - 1)
		len = 0;
}

/*
 * The HAL stays closed until the next boot: keep the socket, so that clients
 * get an answer instead of a dead end, and do not exit (the supervisor would
 * only start us again).
 */
static int serve_unavailable(int lfd)
{
	int i;

	LOG("serving %s without a HAL: %s", cfg.sock, st.unavailable);
	while (!term_requested) {
		struct pollfd pf[MAX_CLIENTS + 1];
		int map[MAX_CLIENTS + 1], n = 0;

		pf[n].fd = lfd; pf[n].events = POLLIN; map[n++] = -1;
		for (i = 0; i < MAX_CLIENTS; i++)
			if (clients[i].fd >= 0) {
				pf[n].fd = clients[i].fd; pf[n].events = POLLIN; map[n++] = i;
			}
		if (poll(pf, n, 1000) < 0 && errno != EINTR)
			break;
		for (i = 0; i < n; i++) {
			struct client *c;
			ssize_t r;

			if (!pf[i].revents)
				continue;
			if (map[i] == -1) {
				client_accept(lfd);
				continue;
			}
			c = &clients[map[i]];
			r = read(c->fd, c->buf, sizeof(c->buf) - 1);
			if (r <= 0) {
				close(c->fd);
				c->fd = -1;
				continue;
			}
			c->buf[r] = 0;
			if (!strncmp(c->buf, "status", 6))
				csend(map[i], "ok mode=unavailable group=-1 screen=%d op=none session=0 since=0 reopens=%d unasked_cancel=0 reason=%s",
				      st.screen_on, st.reopens, "until-next-boot");
			else
				csend(map[i], "err unavailable the fingerprint HAL stays closed until the next boot: %s",
				      st.unavailable);
			explicit_bzero(c->buf, sizeof(c->buf));
		}
	}
	return 0;
}

/* ---- startup ---- */

static gid_t group_id(const char *s)
{
	struct group *g;
	char *e;
	unsigned long v = strtoul(s, &e, 10);

	if (*s && !*e)
		return v;
	g = getgrnam(s);
	if (!g) {
		fprintf(stderr, "t2-fpd: unknown group %s\n", s);
		exit(1);
	}
	return g->gr_gid;
}

static void drop_privileges(void)
{
	gid_t groups[16];
	int ng = 0;
	char *list = strdup(cfg.groups), *t, *save = NULL;
	uid_t uid;
	struct passwd *pw;
	char *e;

	if (getuid() != 0 || !cfg.uid[0])
		return;
	uid = strtoul(cfg.uid, &e, 10);
	if (*e) {
		pw = getpwnam(cfg.uid);
		if (!pw) {
			fprintf(stderr, "t2-fpd: unknown user %s\n", cfg.uid);
			exit(1);
		}
		uid = pw->pw_uid;
	}
	groups[ng++] = group_id(cfg.gid);
	for (t = strtok_r(list, ",", &save); t && ng < 16; t = strtok_r(NULL, ",", &save))
		groups[ng++] = group_id(t);
	free(list);
	if (setgroups(ng, groups) || setresgid(groups[0], groups[0], groups[0]) ||
	    setresuid(uid, uid, uid)) {
		perror("t2-fpd: dropping privileges");
		exit(1);
	}
}

static void usage(void)
{
	fprintf(stderr,
		"usage: t2-fpd [-F] [-r root] [-l fp-hal] [-G gk-hal] [-d datadir-fmt] [-k keydir]\n"
		"              [-s socket] [-P powerd-socket] [-S screen-sysfs] [-n comm]\n"
		"              [-u uid] [-g gid] [-x groups] [-A uid] [-T ttl-max] [-D]\n"
		"              [-w sec] [-W sec] [-M count] [-Y driver-status] [-f control-device]\n"
		"              [-R state-file] [-L lockout-sec] [-K reset-slot] [-Q fails]\n"
		"              [-a auth-timeout] [-O 0|1] [-o restart-ms] [-X report|hold]\n");
	exit(2);
}

/*
 * The PIN reset: the HAL's failure count lives in this process only, so the HAL is closed
 * and this program executed again (same pid for the supervisor). The re-open gap of an
 * operator's restart applies (-w).
 */
static char **saved_argv;

static int restart_self(void)
{
	LOG("restarting the HAL process after the PIN: the fresh HAL starts with its failure count at 0");
	st.lock = LK_NONE;
	lock_save();
	hal_close_all("closed-manual");
	unlink(cfg.sock);
	fflush(stdout);
	fflush(stderr);
	execv("/proc/self/exe", saved_argv);
	LOG("exec of ourselves failed: %s; exiting for the supervisor", strerror(errno));
	return EXIT_HAL_LOST;
}

int main(int argc, char **argv)
{
	struct hw_device_t *hw = NULL;
	int opt, lfd, i, rc;

	/* getopt reorders argv: keep the original order for the restart */
	saved_argv = calloc(argc + 1, sizeof(*saved_argv));
	if (!saved_argv)
		return 1;
	for (i = 0; i < argc; i++)
		saved_argv[i] = argv[i];

	t2_prog = "t2-fpd";
	if (getenv("T2_VENDOR_ROOT"))
		cfg.root = getenv("T2_VENDOR_ROOT");
	while ((opt = getopt(argc, argv, "Fr:l:G:d:k:s:P:S:n:u:g:x:A:T:Dw:W:M:Y:f:R:L:K:Q:a:O:o:X:h")) != -1) {
		switch (opt) {
		case 'F': cfg.fake = 1; break;
		case 'r': cfg.root = optarg; break;
		case 'l': cfg.lib = optarg; break;
		case 'G': cfg.gklib = optarg; break;
		case 'd': cfg.datadir = optarg; break;
		case 'k': cfg.hdir = optarg; break;
		case 's': cfg.sock = optarg; break;
		case 'P': cfg.powerd = optarg; break;
		case 'S': cfg.screen = optarg; break;
		case 'n': cfg.comm = optarg; break;
		case 'u': cfg.uid = optarg; break;
		case 'g': cfg.gid = optarg; break;
		case 'x': cfg.groups = optarg; break;
		case 'A': cfg.allow_uid = atoi(optarg); break;
		case 'T': cfg.ttl_max = atoi(optarg); break;
		case 'D': cfg.diag = 1; break;
		case 'w': cfg.gap_manual = atoi(optarg); break;
		case 'W': cfg.gap_auto = atoi(optarg); break;
		case 'M': cfg.auto_max = atoi(optarg); break;
		case 'Y': cfg.drv_status = optarg; break;
		case 'f': cfg.ctl_dev = optarg; break;
		case 'R': cfg.state = optarg; break;
		case 'L': cfg.lockout_sec = atoi(optarg); break;
		case 'K': cfg.reset_slot = atoi(optarg); break;
		case 'Q': cfg.pin_at = atoi(optarg); break;
		case 'a': cfg.auth_timeout = atoi(optarg); break;
		case 'O': cfg.screen_restart = atoi(optarg) != 0; break;
		case 'o': cfg.restart_ms = atoi(optarg); break;
		case 'X':
			if (strcmp(optarg, "report") && strcmp(optarg, "hold"))
				usage();
			cfg.screen_hold = !strcmp(optarg, "hold");
			break;
		default: usage();
		}
	}
	if (!strstr(cfg.datadir, "%u")) {
		fprintf(stderr, "t2-fpd: -d needs a %%u for the group id\n");
		return 2;
	}
	if (cfg.ttl_max < 10)
		cfg.ttl_max = 10;
	if (cfg.restart_ms < 0 || cfg.restart_ms > 1000)
		cfg.restart_ms = 20;
	if (cfg.pin_at < 1 || cfg.pin_at > 19) {
		fprintf(stderr, "t2-fpd: -Q takes 1..19 (the HAL locks for good at 20)\n");
		return 2;
	}
	if (cfg.reset_slot > 3) {
		fprintf(stderr, "t2-fpd: -K takes 0..3\n");
		return 2;
	}
	/* the simulated HAL has no driver behind it unless a status file is named */
	if (cfg.fake && !strcmp(cfg.drv_status, "/sys/class/misc/focaltech_fp/status"))
		cfg.drv_status = "";
	if (cfg.state) {
		snprintf(state_path, sizeof(state_path), "%s", cfg.state);
	} else {
		const char *slash = strrchr(cfg.sock, '/');

		snprintf(state_path, sizeof(state_path), "%.*s/state",
			 slash ? (int)(slash - cfg.sock) : 1, slash ? cfg.sock : ".");
	}
	{
		const char *slash = strrchr(state_path, '/');

		snprintf(lock_path, sizeof(lock_path), "%.*s/lockout",
			 slash ? (int)(slash - state_path) : 1, slash ? state_path : ".");
	}
	drop_privileges();
	if (!cfg.fake && t2_vendor_reexec(cfg.root, cfg.diag, argv))
		return 1;
	/* after the last exec: the TEE takes uid + comm as the client identity,
	 * HAL threads created from now on inherit the name */
	if (cfg.comm[0] && prctl(PR_SET_NAME, cfg.comm, 0, 0, 0))
		perror("t2-fpd: PR_SET_NAME");
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	for (i = 0; i < MAX_CLIENTS; i++)
		clients[i].fd = -1;
	if (pipe2(wake_pipe, O_CLOEXEC | O_NONBLOCK)) {
		perror("t2-fpd: pipe");
		return 1;
	}
	LOG("uid %d gid %d comm %s, %s HAL, root %s", (int)getuid(), (int)getgid(), cfg.comm,
	    cfg.fake ? "simulated" : "real", cfg.root);
	t2_mkdirs("/data/vendor/focaltech/dump", 0700);
	{
		struct sigaction sa = { .sa_handler = on_term };

		sigaction(SIGTERM, &sa, NULL);
		sigaction(SIGINT, &sa, NULL);
	}
	rc = reopen_gate();
	if (rc < 0) {
		LOG("stopped while waiting to re-open");
		return 0;
	}
	if (rc > 0) {
		lfd = listen_sock();
		if (lfd < 0) {
			LOG("cannot listen on %s: %s", cfg.sock, strerror(-lfd));
			return 1;
		}
		return serve_unavailable(lfd);
	}

	if (cfg.fake) {
		rc = fake_hal_open(&dev, &gk);
		if (rc)
			return 1;
	} else {
		/* gatekeeper first: on Android it is up long before any fingerprint enrollment */
		if (!t2_open_hal(cfg.gklib, GATEKEEPER_HARDWARE_MODULE_ID, &hw))
			return 1;
		gk = (gatekeeper_device_t *)hw;
		if (!gk->enroll || !gk->verify) {
			LOG("gatekeeper device without enroll/verify");
			return 1;
		}
		if (!t2_open_hal(cfg.lib, FINGERPRINT_HARDWARE_MODULE_ID, &hw))
			return 1;
		dev = (fingerprint_device_t *)hw;
		if (dev->common.version < FINGERPRINT_MODULE_API_VERSION_2_0) {
			LOG("HAL API %#x too old", dev->common.version);
			return 1;
		}
	}
	if (!cfg.fake)
		LOG("HAL device entries past authenticate (reserved[0..3]): %s %s %s %s; reset_lockout: %s",
		    dev->reserved[0] ? "set" : "null", dev->reserved[1] ? "set" : "null",
		    dev->reserved[2] ? "set" : "null", dev->reserved[3] ? "set" : "null",
		    cfg.reset_slot < 0 ? "not configured (-K)" : "configured");
	rc = dev->set_notify(dev, notify);
	if (rc)
		LOG("set_notify: %d", rc);
	st.opened_ms = t2_now_ms();
	if (use_group(0)) {
		hal_close_all("closed-lost");
		return EXIT_HAL_LOST;
	}
	LOG("authenticator id %#llx", (unsigned long long)dev->get_authenticator_id(dev));

	lfd = listen_sock();
	if (lfd < 0) {
		LOG("cannot listen on %s: %s", cfg.sock, strerror(-lfd));
		return 1;
	}
	lock_load();
	LOG("ready on %s (PIN required at %d failed touches since the last match)", cfg.sock, cfg.pin_at);

	for (;;) {
		struct pollfd pf[MAX_CLIENTS + 3];
		int map[MAX_CLIENTS + 3], n = 0;

		powerd_connect();
		pf[n].fd = lfd; pf[n].events = POLLIN; map[n++] = -1;
		pf[n].fd = wake_pipe[0]; pf[n].events = POLLIN; map[n++] = -2;
		if (st.powerd_fd >= 0) {
			pf[n].fd = st.powerd_fd; pf[n].events = POLLIN; map[n++] = -3;
		}
		for (i = 0; i < MAX_CLIENTS; i++)
			if (clients[i].fd >= 0) {
				pf[n].fd = clients[i].fd; pf[n].events = POLLIN; map[n++] = i;
			}
		if (poll(pf, n, auth_poll_ms()) < 0 && errno != EINTR)
			break;
		for (i = 0; i < n; i++) {
			if (!pf[i].revents)
				continue;
			if (map[i] == -1)
				client_accept(lfd);
			else if (map[i] == -2)
				drain();
			else if (map[i] == -3)
				powerd_read();
			else if (clients[map[i]].fd >= 0)
				client_read(map[i]);
		}
		drain();
		auth_tick();
		screen_sync();
		if (st.tok.valid && t2_now_ms() >= st.tok.expires_ms && st.op != OP_ENROLL)
			drop_token("expired");
		if (st.restart_pending && !term_requested)
			return restart_self();
		if (term_requested) {
			LOG("stop requested: closing the session");
			hal_close_all("closed-manual");
			unlink(cfg.sock);
			return 0;
		}
		if (st.hal_lost) {
			LOG("HAL lost: closing the session and exiting (%d)", EXIT_HAL_LOST);
			hal_close_all("closed-lost");
			return EXIT_HAL_LOST;
		}
	}
	return 1;
}
