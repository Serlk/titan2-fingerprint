// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fp: drive the FocalTech fingerprint HAL of the Unihertz Titan 2 from Linux.
 *
 * Two modes:
 *   - client (the default): the HAL lives in t2-fpd, which opens it once per boot and keeps
 *     it open. Every command here is a request on the daemon's socket
 *     (/run/t2-fpd/hal.sock, root only), and an operation ends with a cancel in that one
 *     session. The sensor is not powered down between commands.
 *   - stand-alone bring-up (-B): this process loads the HALs itself, runs one command and
 *     closes them again (INIT_DRIVER ... FREE_DRIVER, a power cycle of the sensor per run).
 *     Only for bring-up and for t2-fp-touchtest, and only while t2-fpd is stopped: -B
 *     refuses to start next to a running daemon.
 * Without -B and without a daemon t2-fp does nothing and exits 6.
 * The rest of this text describes what happens inside the process that holds the HAL.
 *
 * The HAL (/vendor/lib64/hw/fingerprint.focaltech.default.so, bionic, closed)
 * is loaded in this process by bionic_translation's vendor profile
 * (BIONIC_VENDOR_ROOT, patches/bionic_translation) and spoken to through the
 * legacy fingerprint_device_t API (hardware/fingerprint.h, API 2.x), the same
 * way the vendor AIDL service wraps it. The HAL talks to the sensor through
 * libteec -> /dev/tkcore_client -> TrustKernel TEE (TA 466f6361-6c54-6563-
 * 6800000000003545) and to the kernel control device /dev/focaltech_fp.
 *
 * Enrollment is "trusted" as on Android: the gatekeeper HAL
 * (/vendor/lib64/hw/gatekeeper.trustkernel.so, legacy gatekeeper_device_t,
 * loaded the same way) enrolls a PIN into a password handle, and at
 * fingerprint-enroll time verifies the PIN against the pre_enroll challenge,
 * which yields a hw_auth_token_t signed by the gatekeeper TA with the HMAC key
 * it shares with the fingerprint TA inside the TEE. That token is what the
 * fingerprint HAL's enroll() wants (LockSettings -> gatekeeperd ->
 * FingerprintService on Android).
 *
 *   t2-fp [options] probe              load both HALs, open, enumerate, close
 *   t2-fp [options] pin set NEWPIN     enroll a PIN in gatekeeper (-p = current PIN)
 *   t2-fp [options] pin verify         verify the PIN, print the token
 *   t2-fp [options] pin clear          delete the gatekeeper user and the handle
 *   t2-fp [options] enroll             enroll a finger (PIN asked; touch ~20 times)
 *   t2-fp [options] auth               authenticate: one session for several touches (below)
 *   t2-fp [options] list               enumerate the templates
 *   t2-fp [options] remove FID         delete template FID (0 = all)
 *   t2-fp now                          print CLOCK_MONOTONIC, BOOTTIME and REALTIME together
 *   t2-fp status | cancel | screen 0|1 client mode only: the daemon's state, stop the running
 *                                      operation, report the panel state by hand
 *   -B       stand-alone bring-up mode (see above); -r -l -G -d -k -S -D apply only there
 *   -s PATH  the daemon's socket (default /run/t2-fpd/hal.sock)
 *   -E N     enroll: cancel after N accepted touches (progress steps) instead of finishing
 *   -r DIR   vendor root (default /var/lib/titan2-vendor, env T2_VENDOR_ROOT)
 *   -l PATH  fingerprint HAL (default /vendor/lib64/hw/fingerprint.focaltech.default.so)
 *   -G PATH  gatekeeper HAL (default /vendor/lib64/hw/gatekeeper.trustkernel.so)
 *   -d DIR   template store (default /data/vendor_de/0/fpdata)
 *   -k DIR   password handle store (default /data/system/gatekeeper, file <gid>.key)
 *   -g GID   group id = Android user id (default 0)
 *   -p PIN   the PIN (default env T2_PIN, else asked on the terminal)
 *   -U       untrusted enrollment: zero-HMAC token, no gatekeeper
 *   -t SEC   wait timeout (default 60; auth: the session's time limit, default 30, 0 = none)
 *   -N N     auth: end the session after N touches without a match (default 0: no limit)
 *   -C SEC   enroll/auth: cancel the operation after SEC seconds and start it again at once
 *   -T       prefix every output line, the HAL's log included, with [CLOCK_MONOTONIC]
 *   -D       linker diagnostics (missing symbols listed instead of dying)
 *
 * auth (client mode) is one authentication session, as a lock screen runs it: one
 * authenticate() in t2-fpd for all touches. The HAL rescans within a touch
 * by itself and reports each touch once; after a touch without a match the session stays
 * open and this prints "try again". It ends on a match, on its time limit (-t, enforced by
 * the daemon), after -N touches without a match (then cancelled), on a cancel or on a
 * lockout. Per touch one line:
 *   t2-fp: touch N: MATCH fid F
 *   t2-fp: touch N: no match, try again            (a failed attempt: counts for the lockout)
 *   t2-fp: touch N: no match (insufficient), try again
 *   t2-fp: touch N: no verdict (too fast), try again: not a failed attempt
 * and at the end "t2-fp: auth over: REASON after N touch(es) ...". With -B the session ends
 * at the first verdict, as before.
 *
 * "t2-fp: stage NAME" lines mark each step that completed; the last one tells how far a run
 * that died got. Exit status: 0 done (auth: a match), 1 a HAL did not load, 2 usage, 3 no
 * result within the time limit (auth: no touch at all), 4 auth: touches, but no match (time
 * limit, -N or a cancel), 5 the HAL or gatekeeper reported an error (the HAL's own timeout
 * comes this way: "[hal] error: 3 (timeout)"), 6 no daemon to talk to (or, with -B, a daemon
 * in the way), 7 the daemon is up but keeps the HAL closed until the next boot, 8 locked out
 * for a time after too many failed attempts (not an attempt: wait the seconds given, or end
 * the lockout with "t2-fp pin verify"), 9 the PIN is required: -Q failed touches since the
 * last match (only "t2-fp pin verify" ends it). "pin verify" also clears the sensor's failure
 * count when one is kept: the daemon restarts its HAL process (the count lives there), and
 * t2-fp waits up to -t seconds (default 60) for it to answer again ("stage hal-restarted").
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <sys/prctl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <poll.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <endian.h>

#include "t2-fphal.h"

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int done, last_error, auth_fid, enrolled_fid, listed;

/* a step that completed: the last stage line of a log is how far the run got */
static void stage(const char *name)
{
	printf("t2-fp: stage %s\n", name);
	fflush(stdout);
}

/*
 * -T: everything this process prints (our lines and the HAL's log on stderr) goes through a
 * child that puts the CLOCK_MONOTONIC time in front of each line, so the log can be laid next
 * to the kernel's and cut into time windows. The time is taken when the line is read from the
 * pipe. Started before any HAL is loaded: the child holds no device and runs no HAL code.
 */
static pid_t stamp_pid;

static void stamp_stop(void)
{
	fflush(stdout);
	fflush(stderr);
	close(1);
	close(2);
	if (stamp_pid > 0)
		waitpid(stamp_pid, NULL, 0);
}

static void stamp_start(void)
{
	struct timespec ts;
	char *line = NULL;
	size_t cap = 0;
	ssize_t n;
	FILE *in;
	int p[2];

	if (pipe(p)) {
		perror("t2-fp: pipe");
		return;
	}
	fflush(stdout);
	stamp_pid = fork();
	if (stamp_pid < 0) {
		perror("t2-fp: fork");
		close(p[0]);
		close(p[1]);
		return;
	}
	if (stamp_pid > 0) {
		close(p[0]);
		dup2(p[1], 1);
		dup2(p[1], 2);
		close(p[1]);
		atexit(stamp_stop);
		return;
	}
	/* the child: lives until the writers are gone, whatever is sent to the process group */
	prctl(PR_SET_NAME, "t2-fp-stamp", 0, 0, 0);
	signal(SIGINT, SIG_IGN);
	signal(SIGTERM, SIG_IGN);
	signal(SIGHUP, SIG_IGN);
	close(p[1]);
	in = fdopen(p[0], "r");
	while (in && (n = getline(&line, &cap, in)) > 0) {
		clock_gettime(CLOCK_MONOTONIC, &ts);
		printf("[%6lld.%06ld] %s%s", (long long)ts.tv_sec, ts.tv_nsec / 1000, line,
		       line[n - 1] == '\n' ? "" : "\n");
		fflush(stdout);
	}
	_exit(0);
}

static int cmd_now(void)
{
	struct timespec m, b, w;

	clock_gettime(CLOCK_MONOTONIC, &m);
	clock_gettime(CLOCK_BOOTTIME, &b);
	clock_gettime(CLOCK_REALTIME, &w);
	printf("mono %lld.%06ld boot %lld.%06ld wall %lld.%06ld\n",
	       (long long)m.tv_sec, m.tv_nsec / 1000, (long long)b.tv_sec, b.tv_nsec / 1000,
	       (long long)w.tv_sec, w.tv_nsec / 1000);
	return 0;
}

static void finish(void)
{
	pthread_mutex_lock(&mu);
	done = 1;
	pthread_cond_broadcast(&cv);
	pthread_mutex_unlock(&mu);
}

static void notify(const fingerprint_msg_t *msg)
{
	printf("[hal] %s", t2_msg_name(msg->type));
	switch (msg->type) {
	case FINGERPRINT_ERROR:
		printf(": %d (%s)\n", msg->data.error, t2_err_name(msg->data.error));
		last_error = msg->data.error;
		finish();
		break;
	case FINGERPRINT_ACQUIRED:
		printf(": %d (%s)\n", msg->data.acquired.acquired_info,
		       t2_acq_name(msg->data.acquired.acquired_info));
		break;
	case FINGERPRINT_TEMPLATE_ENROLLING:
		printf(": gid %u fid %u, %u samples remaining\n",
		       msg->data.enroll.finger.gid, msg->data.enroll.finger.fid,
		       msg->data.enroll.samples_remaining);
		if (msg->data.enroll.samples_remaining == 0) {
			enrolled_fid = msg->data.enroll.finger.fid;
			finish();
		}
		break;
	case FINGERPRINT_TEMPLATE_REMOVED:
		printf(": gid %u fid %u, %u remaining\n", msg->data.removed.finger.gid,
		       msg->data.removed.finger.fid, msg->data.removed.remaining_templates);
		if (msg->data.removed.remaining_templates == 0)
			finish();
		break;
	case FINGERPRINT_AUTHENTICATED:
		printf(": gid %u fid %u%s\n", msg->data.authenticated.finger.gid,
		       msg->data.authenticated.finger.fid,
		       msg->data.authenticated.finger.fid ? " MATCH" : " no match");
		if (msg->data.authenticated.finger.fid)
			t2_print_hat("[hal] authenticated", &msg->data.authenticated.hat);
		auth_fid = msg->data.authenticated.finger.fid;
		finish();
		break;
	case FINGERPRINT_TEMPLATE_ENUMERATING:
		printf(": gid %u fid %u, %u remaining\n", msg->data.enumerated.finger.gid,
		       msg->data.enumerated.finger.fid, msg->data.enumerated.remaining_templates);
		listed++;
		if (msg->data.enumerated.remaining_templates == 0)
			finish();
		break;
	default:
		/* 7: the HAL's own lockout message, not in hardware/fingerprint.h: int kind at +8
		 * (0 timed, 1 permanent, 2 cleared), u64 duration in ms at +0x10 */
		if ((int)msg->type == 7) {
			int32_t kind;
			uint64_t ms;

			memcpy(&kind, (const char *)msg + 8, sizeof(kind));
			memcpy(&ms, (const char *)msg + 0x10, sizeof(ms));
			printf(" lockout: kind %d (%s), %llu ms\n", kind,
			       kind == 0 ? "timed" : kind == 1 ? "permanent" : kind == 2 ? "cleared" : "?",
			       (unsigned long long)ms);
		} else {
			printf(" (%d)\n", msg->type);
		}
	}
	fflush(stdout);
}

/* returns 0 when the operation signalled completion, -1 on timeout */
static int wait_done(int sec)
{
	struct timespec ts;
	int rc = 0;

	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += sec;
	pthread_mutex_lock(&mu);
	while (!done && rc == 0)
		rc = pthread_cond_timedwait(&cv, &mu, &ts);
	done = 0;
	pthread_mutex_unlock(&mu);
	return rc ? -1 : 0;
}

/* ---- gatekeeper: the PIN and its password handle ---- */

static const char *the_pin;

static const char *get_pin(const char *prompt)
{
	char *p;

	if (the_pin)
		return the_pin;
	if (getenv("T2_PIN"))
		return the_pin = getenv("T2_PIN");
	if (!isatty(0)) {
		fprintf(stderr, "t2-fp: no PIN (-p PIN or T2_PIN)\n");
		return NULL;
	}
	p = getpass(prompt);
	if (!p || !*p)
		return NULL;
	return the_pin = strdup(p);
}

/*
 * gatekeeper verify() with the challenge of the pending fingerprint enrollment:
 * the token comes back signed by the gatekeeper TA. Returns 0 and fills *hat.
 */
static int gk_verify(gatekeeper_device_t *gk, unsigned gid, uint64_t challenge,
		     const char *hdir, hw_auth_token_t *hat)
{
	uint8_t handle[8];
	const char *pin;
	int rc, retry;

	if (t2_read_handle(hdir, gid, handle, sizeof(handle)) <= 0) {
		fprintf(stderr, "t2-fp: no password handle for user %u in %s: run 't2-fp pin set PIN' first\n",
			gid, hdir);
		return -ENOENT;
	}
	pin = get_pin("PIN: ");
	if (!pin)
		return -EINVAL;
	rc = t2_gk_verify(gk, gid, challenge, hdir, (const uint8_t *)pin, strlen(pin), hat, &retry);
	if (rc == -EAGAIN)
		fprintf(stderr, "t2-fp: gatekeeper throttled: retry in %d ms\n", retry);
	return rc;
}

static int cmd_pin(gatekeeper_device_t *gk, unsigned gid, const char *hdir, int argc, char **argv)
{
	uint8_t cur[8];
	const char *sub = argc > 0 ? argv[0] : "";
	int rc;

	if (!strcmp(sub, "set")) {
		const char *newpin = argc > 1 ? argv[1] : NULL, *curpin = NULL;

		if (!newpin) {
			fprintf(stderr, "t2-fp: pin set NEWPIN\n");
			return 2;
		}
		if (t2_read_handle(hdir, gid, cur, sizeof(cur)) > 0) {
			curpin = get_pin("current PIN: ");
			if (!curpin)
				return 2;
		}
		rc = t2_gk_set_pin(gk, gid, hdir, (const uint8_t *)curpin, curpin ? strlen(curpin) : 0,
				   (const uint8_t *)newpin, strlen(newpin));
		return rc ? 5 : 0;
	}
	if (!strcmp(sub, "verify")) {
		hw_auth_token_t hat;

		rc = gk_verify(gk, gid, 0, hdir, &hat);
		return rc ? 5 : 0;
	}
	if (!strcmp(sub, "clear")) {
		rc = gk->delete_user ? gk->delete_user(gk, gid) : -ENOSYS;
		printf("t2-fp: gatekeeper delete_user(%u) = %d\n", gid, rc);
		if (t2_remove_handle(hdir, gid) == 0)
			printf("t2-fp: %s/%u.key removed\n", hdir, gid);
		return 0;
	}
	fprintf(stderr, "t2-fp: pin set NEWPIN | pin verify | pin clear\n");
	return 2;
}

/*
 * -C: cancel the running operation and wait for the HAL to confirm it with its "canceled"
 * error callback. That callback is the expected outcome here, not a failure of the run.
 */
static void cancel_op(fingerprint_device_t *dev, int after)
{
	int rc;

	printf("t2-fp: cancelling after %d s\n", after);
	rc = dev->cancel(dev);
	printf("t2-fp: cancel = %d\n", rc);
	if (wait_done(5))
		printf("t2-fp: no callback within 5 s of the cancel\n");
	else if (last_error == FINGERPRINT_ERROR_CANCELED)
		stage("cancel-confirmed");
	else
		printf("t2-fp: the callback after the cancel was not \"canceled\" (error %d)\n", last_error);
	if (last_error == FINGERPRINT_ERROR_CANCELED)
		last_error = 0;
}

/* pre_enroll, the token, enroll(). 0 = the HAL accepted the enrollment and waits for touches */
static int start_enroll(fingerprint_device_t *dev, gatekeeper_device_t *gk, unsigned gid,
			const char *hdir, int untrusted, int timeout)
{
	hw_auth_token_t hat;
	uint64_t challenge = dev->pre_enroll(dev);
	int rc;

	printf("t2-fp: pre_enroll challenge %#llx\n", (unsigned long long)challenge);
	stage("pre-enroll");
	if (untrusted) {
		/*
		 * Only the shape of a token; the TA decides whether it accepts
		 * an unsigned ("untrusted") enrollment.
		 */
		t2_unsigned_hat(&hat, challenge, gid);
	} else if (gk_verify(gk, gid, challenge, hdir, &hat)) {
		return 5;
	} else {
		stage("token");
	}
	rc = dev->enroll(dev, &hat, gid, timeout);
	printf("t2-fp: enroll = %d; touch the sensor repeatedly\n", rc);
	if (rc)
		return 5;
	stage("enroll-started");
	return 0;
}

/*
 * The FocalTech HAL arms finger detection only while it believes the panel is
 * on: on Android the driver's framebuffer notifier reports FF_SCREEN_ON. Our
 * driver takes that state from sysfs; without a desktop daemon writing it, tell
 * it here, once the HAL's TA session is up (earlier events are dropped).
 */
static void screen_on(void)
{
	int rc = t2_screen_write(T2_SCREEN_SYSFS, 1);

	if (rc)
		fprintf(stderr, "t2-fp: write %s: %s\n", T2_SCREEN_SYSFS, strerror(-rc));
	else
		printf("t2-fp: screen on reported to the driver\n");
}

/* ---- client mode: the HAL is in t2-fpd ---- */

static int cl_fd = -1;
static char cl_buf[4096];
static size_t cl_len;
static int cl_progress;		/* "ev enrolling" events seen */
static int cl_lockout = -1;	/* seconds of a lockout the daemon announced, -1 none */
static int cl_lockout_pin;	/* the daemon requires the PIN */
/* the authentication session: touches so far and how it ended */
static int cl_touches, cl_tfail, cl_tretry, cl_ended, cl_tmatch;
static char cl_end[32];
static long cl_end_val;

static int cl_connect(const char *path)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
		close(fd);
		return -1;
	}
	cl_fd = fd;
	return 0;
}

/* an event line of the daemon, printed the way the stand-alone mode prints HAL callbacks */
static void cl_event(const char *line)
{
	unsigned a = 0, b = 0, c = 0;

	if (sscanf(line, "ev acquired %u", &a) == 1) {
		printf("[hal] acquired: %u (%s)\n", a, t2_acq_name(a));
	} else if (sscanf(line, "ev enrolling %u %u %u", &a, &b, &c) == 3) {
		printf("[hal] enrolling: gid %u fid %u, %u samples remaining\n", a, b, c);
		cl_progress++;
		if (c == 0) {
			enrolled_fid = b;
			done = 1;
		}
	} else if (sscanf(line, "ev authenticated %u %u", &a, &b) == 2) {
		/* a verdict of one touch: the session goes on until "ev auth-end" */
		printf("[hal] authenticated: gid %u fid %u%s\n", a, b, b ? " MATCH" : " no match");
		auth_fid = b;
	} else if (!strncmp(line, "ev touch ", 9)) {
		char res[16];
		int n, acq;

		if (sscanf(line, "ev touch %d %15s %d %u", &n, res, &acq, &b) != 4) {
			printf("[fpd] %s\n", line);
		} else if (!strcmp(res, "match")) {
			printf("t2-fp: touch %d: MATCH fid %u\n", n, b);
			cl_tmatch = 1;	/* "ev auth-end match" follows */
		} else if (!strcmp(res, "fail")) {
			cl_tfail++;
			if (acq > 0)
				printf("t2-fp: touch %d: no match (%s), try again\n", n, t2_acq_name(acq));
			else
				printf("t2-fp: touch %d: no match, try again\n", n);
		} else {
			cl_tretry++;
			printf("t2-fp: touch %d: no verdict (%s), try again: not a failed attempt\n", n,
			       acq >= 0 ? t2_acq_name(acq) : "none");
		}
		cl_touches = n;
	} else if (!strncmp(line, "ev auth-end ", 12)) {
		int n = 0;

		if (sscanf(line, "ev auth-end %31s %ld %d", cl_end, &cl_end_val, &n) < 1)
			snprintf(cl_end, sizeof(cl_end), "unknown");
		if (n > cl_touches)
			cl_touches = n;
		cl_ended = 1;
	} else if (!strcmp(line, "ev auth-restart screen-off")) {
		printf("t2-fp: screen off: the daemon started the authentication again (same session)\n");
	} else if (!strcmp(line, "ev lockout-pin")) {
		printf("[fpd] PIN required: too many failed touches since the last match (t2-fp pin verify ends it)\n");
		cl_lockout_pin = 1;
	} else if (sscanf(line, "ev lockout %u", &a) == 1) {
		printf("[hal] lockout: too many failed attempts, no authentication for %u s (or until a PIN verify)\n", a);
		cl_lockout = a;
	} else if (sscanf(line, "ev error %u", &a) == 1) {
		printf("[hal] error: %u (%s)\n", a, t2_err_name(a));
		last_error = a;
		done = 1;
	} else {
		printf("[fpd] %s\n", line);
	}
	fflush(stdout);
}

/*
 * Next line from the daemon within ms (-1 = no limit). Returns 1 with a reply ("ok ..." /
 * "err ...") in out, 0 after an event (already handled), -1 on timeout, -2 when the daemon
 * went away.
 */
static int cl_line(int ms, char *out, size_t max)
{
	for (;;) {
		char *nl = memchr(cl_buf, '\n', cl_len);
		struct pollfd pf = { .fd = cl_fd, .events = POLLIN };
		ssize_t n;

		if (nl) {
			size_t l = nl - cl_buf;
			char line[1024];

			snprintf(line, sizeof(line), "%.*s", (int)l, cl_buf);
			cl_len -= l + 1;
			memmove(cl_buf, nl + 1, cl_len);
			if (!strncmp(line, "ev ", 3)) {
				cl_event(line);
				return 0;
			}
			snprintf(out, max, "%s", line);
			return 1;
		}
		n = poll(&pf, 1, ms);
		if (n == 0)
			return -1;
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -2;
		}
		n = read(cl_fd, cl_buf + cl_len, sizeof(cl_buf) - cl_len - 1);
		if (n <= 0)
			return -2;
		cl_len += n;
	}
}

/* send a request, wait for its reply (events in between are handled). 0 = "ok ..." */
static int cl_call(char *reply, size_t max, const char *fmt, ...)
{
	char line[512];
	va_list ap;
	int n, rc;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
	va_end(ap);
	line[n++] = '\n';
	if (send(cl_fd, line, n, MSG_NOSIGNAL) != n) {
		snprintf(reply, max, "err the daemon went away");
		return -1;
	}
	explicit_bzero(line, sizeof(line));
	do {
		rc = cl_line(30000, reply, max);
	} while (rc == 0);
	if (rc < 0) {
		snprintf(reply, max, rc == -1 ? "err no reply from the daemon within 30 s" :
			 "err the daemon went away");
		return -1;
	}
	return strncmp(reply, "ok", 2) ? -1 : 0;
}

/* wait for the running operation to finish: 0 done, -1 timeout, -2 daemon gone */
static int cl_wait(int sec)
{
	uint64_t end = t2_now_ms() + (uint64_t)sec * 1000;
	char line[1024];

	while (!done) {
		int64_t left = end - t2_now_ms();
		int rc;

		if (left <= 0)
			return -1;
		rc = cl_line(left, line, sizeof(line));
		if (rc == -2)
			return -2;
		if (rc == 1)
			printf("[fpd] %s\n", line);
	}
	done = 0;
	return 0;
}

static void cl_hex(const char *pin, char *out, size_t max)
{
	size_t i;

	out[0] = 0;
	for (i = 0; pin[i] && 2 * i + 3 <= max; i++)
		sprintf(out + 2 * i, "%02x", (unsigned char)pin[i]);
}

/* what "err CODE text" means for our exit status */
static int cl_fail(const char *what, const char *reply)
{
	unsigned sec;

	if (!strncmp(reply, "err lockout-pin", 15)) {
		printf("t2-fp: PIN required: too many failed touches since the last match (t2-fp pin verify ends it)\n");
		return 9;
	}
	if (sscanf(reply, "err lockout %u", &sec) == 1) {
		printf("t2-fp: locked out: too many failed attempts, %u s left (t2-fp pin verify ends it)\n", sec);
		return 8;
	}
	fprintf(stderr, "t2-fp: %s: %s\n", what, reply);
	return strstr(reply, "err unavailable") ? 7 : 5;
}

static int cl_cancel(int after)
{
	char reply[1024];

	if (after)
		printf("t2-fp: cancelling after %d s\n", after);
	if (cl_call(reply, sizeof(reply), "cancel"))
		return cl_fail("cancel", reply);
	printf("t2-fp: cancel = 0\n");
	stage("cancel-confirmed");
	done = 0;
	return 0;
}

static int cl_enroll_start(unsigned gid, int untrusted, int timeout)
{
	char reply[1024], hex[260];

	if (!untrusted) {
		const char *pin = get_pin("PIN: ");

		if (!pin)
			return 5;
		cl_hex(pin, hex, sizeof(hex));
		if (cl_call(reply, sizeof(reply), "unlock %u %s %d", gid, hex, timeout + 30)) {
			explicit_bzero(hex, sizeof(hex));
			return cl_fail("unlock with the PIN", reply);
		}
		explicit_bzero(hex, sizeof(hex));
		stage("token");
	}
	if (cl_call(reply, sizeof(reply), "enroll %u %d %s", gid, timeout, untrusted ? "unsigned" : "token"))
		return cl_fail("enroll", reply);
	printf("t2-fp: enroll = 0; touch the sensor repeatedly\n");
	stage("enroll-started");
	return 0;
}

static int cl_auth_start(unsigned gid, int timeout, int max_touches)
{
	char reply[1024];

	cl_touches = cl_tfail = cl_tretry = cl_ended = cl_tmatch = 0;
	cl_end[0] = 0;
	if (cl_call(reply, sizeof(reply), "auth %u 0 %d", gid, timeout))
		return cl_fail("authenticate", reply);
	printf("t2-fp: authenticate = 0; touch the sensor\n");
	if (timeout > 0)
		printf("t2-fp: one session for all touches until a match; time limit %d s", timeout);
	else
		printf("t2-fp: one session for all touches until a match; no time limit");
	if (max_touches)
		printf(", at most %d touch(es)", max_touches);
	printf("\n");
	stage("auth-started");
	return 0;
}

/*
 * Wait for the session to end: 0 ended (cl_end says how), 1 the -N touches are used up, -1
 * our own guard (the daemon's limit plus 5 s, or ms) ran out, -2 the daemon went away.
 */
static int cl_auth_wait(int64_t ms, int max_touches)
{
	uint64_t end = ms >= 0 ? t2_now_ms() + ms : 0;
	char line[1024];

	while (!cl_ended) {
		int64_t left = ms >= 0 ? (int64_t)(end - t2_now_ms()) : 1000;
		int rc;

		if (max_touches && cl_touches >= max_touches && !cl_tmatch)
			return 1;
		if (left <= 0)
			return -1;
		rc = cl_line(left > 1000 ? 1000 : left, line, sizeof(line));
		if (rc == -2)
			return -2;
		if (rc == 1)
			printf("[fpd] %s\n", line);
	}
	return 0;
}

static int cl_auth(unsigned gid, int timeout, int cancel_after, int max_touches)
{
	int64_t guard = timeout > 0 ? (timeout + 5) * 1000LL : -1;
	int rc, ret;

	ret = cl_auth_start(gid, timeout, max_touches);
	if (ret)
		return ret;
	if (cancel_after) {
		rc = cl_auth_wait(cancel_after * 1000LL, max_touches);
		if (rc == -1) {
			ret = cl_cancel(cancel_after);
			if (ret)
				return ret;
			ret = cl_auth_start(gid, timeout, max_touches);
			if (ret)
				return ret;
			printf("t2-fp: (after the cancel)\n");
			rc = cl_auth_wait(guard, max_touches);
		}
	} else {
		rc = cl_auth_wait(guard, max_touches);
	}
	if (rc == -2) {
		printf("t2-fp: the daemon went away\n");
		return 6;
	}
	if (rc == 1 || rc == -1) {
		/* our limit, not the daemon's: end the session here */
		printf("t2-fp: %s: cancelling the session\n",
		       rc == 1 ? "touch limit reached without a match" : "no end of the session from the daemon");
		cl_cancel(0);
		snprintf(cl_end, sizeof(cl_end), "%s", rc == 1 ? "touch-limit" : "timeout");
	}
	if (!strcmp(cl_end, "match")) {
		printf("t2-fp: auth over: match fid %ld at touch %d (%d failed, %d without a verdict before it)\n",
		       cl_end_val, cl_touches, cl_tfail, cl_tretry);
		last_error = 0;
		return 0;
	}
	printf("t2-fp: auth over: %s%s after %d touch(es) (%d failed, %d without a verdict), no match\n",
	       cl_end, !strcmp(cl_end, "lockout") ? " (timed)" : "", cl_touches, cl_tfail, cl_tretry);
	if (!strcmp(cl_end, "lockout-pin") || cl_lockout_pin) {
		last_error = 0;
		return 9;	/* the daemon stopped the session: not an attempt */
	}
	if (!strcmp(cl_end, "lockout") || cl_lockout >= 0) {
		last_error = 0;
		return 8;
	}
	if (!strcmp(cl_end, "error")) {
		if (!last_error)
			last_error = cl_end_val ? (int)cl_end_val : -1;
		return 5;
	}
	last_error = 0;
	return cl_touches ? 4 : 3;
}

/*
 * After "unlock ... reset" the daemon closes its HAL and starts again (the failure count lives
 * in the HAL process): wait until the new one answers. 0 back, 6 not within the limit.
 */
static int cl_wait_restart(const char *sock, int limit)
{
	uint64_t t0 = t2_now_ms(), end = t0 + (uint64_t)(limit > 0 ? limit : 60) * 1000;
	char reply[1024];

	printf("t2-fp: the daemon restarts its HAL to clear the failure count; waiting for it\n");
	close(cl_fd);
	cl_fd = -1;
	cl_len = 0;
	usleep(300 * 1000);	/* the old daemon closes its HAL first */
	while (t2_now_ms() < end) {
		if (!cl_connect(sock)) {
			if (!cl_call(reply, sizeof(reply), "status")) {
				printf("t2-fp: daemon back after %.1f s: %s\n", (t2_now_ms() - t0) / 1000.0, reply + 3);
				stage("hal-restarted");
				return 0;
			}
			close(cl_fd);
			cl_fd = -1;
			cl_len = 0;
		}
		usleep(250 * 1000);
	}
	printf("t2-fp: the daemon did not come back within %d s\n", limit > 0 ? limit : 60);
	return 6;
}

static int client_main(const char *cmd, int argc, char **argv, unsigned gid, int timeout,
		       int cancel_after, int untrusted, int enroll_stop, int max_touches,
		       const char *sock)
{
	char reply[1024];
	int ret = 0, rc;

	if (cl_call(reply, sizeof(reply), "status")) {
		fprintf(stderr, "t2-fp: t2-fpd refused us: %s\n", reply);
		return 6;
	}
	printf("t2-fp: daemon %s\n", reply + 3);
	stage("daemon");
	if (!strcmp(cmd, "status"))
		return strstr(reply, "mode=unavailable") ? 7 : 0;
	if (strstr(reply, "mode=unavailable")) {
		fprintf(stderr, "t2-fp: the daemon keeps the HAL closed until the next boot (see /var/log/t2-fpd.log)\n");
		return 7;
	}

	if (!strcmp(cmd, "probe") || !strcmp(cmd, "list")) {
		if (!strcmp(cmd, "probe") && !cl_call(reply, sizeof(reply), "pin-state %u", gid))
			printf("t2-fp: gatekeeper %s\n", reply + 3);
		if (cl_call(reply, sizeof(reply), "enumerate %u", gid))
			return cl_fail("enumerate", reply);
		printf("t2-fp: templates of group %u: %s\n", gid, reply + 3);
	} else if (!strcmp(cmd, "remove")) {
		unsigned fid = argc > 0 ? strtoul(argv[0], NULL, 0) : 0;

		if (cl_call(reply, sizeof(reply), "remove %u %u", gid, fid))
			return cl_fail("remove", reply);
		printf("t2-fp: remove(%u, %u) = 0\n", gid, fid);
	} else if (!strcmp(cmd, "cancel")) {
		return cl_cancel(0);
	} else if (!strcmp(cmd, "screen")) {
		if (argc < 1 || cl_call(reply, sizeof(reply), "screen %d", atoi(argv[0])))
			return argc < 1 ? 2 : cl_fail("screen", reply);
		printf("t2-fp: screen %d reported\n", atoi(argv[0]));
	} else if (!strcmp(cmd, "pin")) {
		const char *sub = argc > 0 ? argv[0] : "";
		char hex[260], cur[260] = "-";

		if (!strcmp(sub, "set") && argc > 1) {
			if (!cl_call(reply, sizeof(reply), "pin-state %u", gid) && strstr(reply, "pin=1")) {
				const char *pin = get_pin("current PIN: ");

				if (!pin)
					return 2;
				cl_hex(pin, cur, sizeof(cur));
			}
			cl_hex(argv[1], hex, sizeof(hex));
			rc = cl_call(reply, sizeof(reply), "pin-set %u %s %s", gid, cur, hex);
			explicit_bzero(hex, sizeof(hex));
			explicit_bzero(cur, sizeof(cur));
			if (rc)
				return cl_fail("pin set", reply);
			printf("t2-fp: PIN set for group %u\n", gid);
		} else if (!strcmp(sub, "verify")) {
			const char *pin = get_pin("PIN: ");

			if (!pin)
				return 2;
			cl_hex(pin, hex, sizeof(hex));
			rc = cl_call(reply, sizeof(reply), "unlock %u %s 10 reset", gid, hex);
			explicit_bzero(hex, sizeof(hex));
			if (rc)
				return cl_fail("pin verify", reply);
			printf("t2-fp: PIN verified (token kept by the daemon only)\n");
			if (strstr(reply, "restart"))
				return cl_wait_restart(sock, timeout);
			cl_call(reply, sizeof(reply), "lock %u", gid);
		} else if (!strcmp(sub, "clear")) {
			if (cl_call(reply, sizeof(reply), "pin-clear %u", gid))
				return cl_fail("pin clear", reply);
			printf("t2-fp: PIN of group %u cleared\n", gid);
		} else {
			fprintf(stderr, "t2-fp: pin set NEWPIN | pin verify | pin clear\n");
			return 2;
		}
	} else if (!strcmp(cmd, "enroll")) {
		int waiting;

		ret = cl_enroll_start(gid, untrusted, timeout);
		waiting = !ret;
		if (waiting && cancel_after) {
			rc = cl_wait(cancel_after);
			if (rc == -1) {
				ret = cl_cancel(cancel_after);
				if (!ret)
					ret = cl_enroll_start(gid, untrusted, timeout);
				waiting = !ret;
			} else {
				printf("t2-fp: finished before the cancel\n");
				waiting = 0;
			}
		}
		if (waiting && enroll_stop) {
			uint64_t end = t2_now_ms() + (uint64_t)timeout * 1000;

			/* accepted touches so far; stop the enrollment after enroll_stop of them */
			while (!done && cl_progress < enroll_stop && t2_now_ms() < end) {
				rc = cl_line(1000, reply, sizeof(reply));
				if (rc == -2)
					break;
			}
			if (!done && cl_progress >= enroll_stop) {
				printf("t2-fp: %d accepted touch(es): cancelling the enrollment\n", cl_progress);
				ret = cl_cancel(0);
				if (!ret)
					stage("enroll-cancelled");
			} else if (!done) {
				printf("t2-fp: only %d accepted touch(es) within %d s\n", cl_progress, timeout);
				cl_cancel(0);
				ret = 3;
			}
			waiting = 0;
		}
		if (waiting) {
			rc = cl_wait(timeout + 5);
			if (rc == -1) {
				ret = 3;
				cl_cancel(0);
			} else if (rc == -2) {
				ret = 6;
			}
		}
		if (!untrusted)
			cl_call(reply, sizeof(reply), "lock %u", gid);
		printf("t2-fp: enrollment over, fid %u\n", (unsigned)enrolled_fid);
		if (!ret && enrolled_fid)
			stage("enrolled");
	} else if (!strcmp(cmd, "auth")) {
		ret = cl_auth(gid, timeout, cancel_after, max_touches);
	} else {
		return -1;
	}
	if (last_error && !ret)
		ret = 5;
	return ret;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: t2-fp [-g gid] [-p PIN] [-U] [-t sec] [-C sec] [-E touches] [-N touches] [-T] [-s socket]\n"
		"             probe | pin set NEWPIN | pin verify | pin clear | enroll | auth | list |\n"
		"             remove FID | status | cancel | screen 0|1 | now\n"
		"       requests to t2-fpd, which holds the HAL (one session per boot)\n"
		"       t2-fp -B [-r root] [-l fp-hal] [-G gk-hal] [-d datadir] [-k keydir] [-S] [-D] ...\n"
		"       stand-alone bring-up: load the HAL here, one command, close (t2-fpd stopped)\n");
	exit(2);
}

int main(int argc, char **argv)
{
	const char *root = getenv("T2_VENDOR_ROOT") ?: "/var/lib/titan2-vendor";
	const char *lib = "/vendor/lib64/hw/fingerprint.focaltech.default.so";
	const char *gklib = "/vendor/lib64/hw/gatekeeper.trustkernel.so";
	const char *datadir = "/data/vendor_de/0/fpdata";
	const char *hdir = "/data/system/gatekeeper";
	const char *cmd;
	unsigned gid = 0;
	int timeout = 60, diag = 0, untrusted = 0, no_screen = 0, opt, rc, ret = 0;
	int cancel_after = 0, stamp = 0, standalone = 0, enroll_stop = 0, max_touches = 0;
	int timeout_set = 0;
	const char *sock = "/run/t2-fpd/hal.sock";
	void *h, *gh;
	struct hw_device_t *hwdev = NULL;
	fingerprint_device_t *dev = NULL;
	gatekeeper_device_t *gk = NULL;
	int need_gk, need_fp;

	while ((opt = getopt(argc, argv, "r:l:G:d:k:g:p:USt:C:TDBs:E:N:h")) != -1) {
		switch (opt) {
		case 'r': root = optarg; break;
		case 'l': lib = optarg; break;
		case 'G': gklib = optarg; break;
		case 'd': datadir = optarg; break;
		case 'k': hdir = optarg; break;
		case 'g': gid = strtoul(optarg, NULL, 0); break;
		case 'p': the_pin = optarg; break;
		case 'U': untrusted = 1; break;
		case 'S': no_screen = 1; break;
		case 't': timeout = atoi(optarg); timeout_set = 1; break;
		case 'N': max_touches = atoi(optarg); break;
		case 'C': cancel_after = atoi(optarg); break;
		case 'T': stamp = 1; break;
		case 'B': standalone = 1; break;
		case 's': sock = optarg; break;
		case 'E': enroll_stop = atoi(optarg); break;
		case 'D': diag = 1; break;
		default: usage();
		}
	}
	if (optind >= argc)
		usage();
	cmd = argv[optind];
	if (!strcmp(cmd, "now"))
		return cmd_now();
	if (!standalone) {
		if (cl_connect(sock)) {
			fprintf(stderr,
				"t2-fp: no t2-fpd on %s (%s). The daemon holds the HAL: rc-service t2-fpd start.\n"
				"       For bring-up without the daemon: t2-fp -B ... (loads the HAL in this process).\n",
				sock, strerror(errno));
			return 6;
		}
		if (stamp)
			stamp_start();
		setvbuf(stdout, NULL, _IOLBF, 0);
		printf("t2-fp: client pid %d uid %d command %s\n", getpid(), getuid(), cmd);
		/* auth: the session's time limit; 30 s unless -t says otherwise (0 = none) */
		if (!strcmp(cmd, "auth") && !timeout_set)
			timeout = 30;
		ret = client_main(cmd, argc - optind - 1, argv + optind + 1, gid, timeout,
				  cancel_after, untrusted, enroll_stop, max_touches, sock);
		if (ret < 0)
			usage();
		fflush(stdout);
		return ret;
	}
	if (!cl_connect(sock)) {
		fprintf(stderr, "t2-fp: -B, but t2-fpd is running on %s and holds the HAL: stop it first (rc-service t2-fpd stop)\n",
			sock);
		return 6;
	}
	if (!strcmp(cmd, "status") || !strcmp(cmd, "cancel") || !strcmp(cmd, "screen"))
		usage();
	need_gk = !strcmp(cmd, "probe") || !strcmp(cmd, "pin") || (!strcmp(cmd, "enroll") && !untrusted);
	need_fp = strcmp(cmd, "pin") != 0;

	/*
	 * libdl_bio reads its environment in a constructor, i.e. before main():
	 * put the profile into the environment and start over.
	 */
	t2_prog = "t2-fp";
	if (t2_vendor_reexec(root, diag, argv))
		return 1;
	/*
	 * The re-exec through /proc/self/exe names the process "exe"; give it (and
	 * every HAL thread created from now on) the comm of the vendor service, as
	 * t2-fpd does: part of the TEE client identity, and what the HAL runs as on Android.
	 */
	if (prctl(PR_SET_NAME, getenv("T2_HAL_COMM") ?: T2_HAL_COMM, 0, 0, 0))
		perror("t2-fp: PR_SET_NAME");
	if (stamp)
		stamp_start();
	setvbuf(stdout, NULL, _IOLBF, 0);	/* keep our lines ordered with the HAL's stderr */
	printf("t2-fp: session pid %d uid %d command %s\n", getpid(), getuid(), cmd);
	stage("profile");
	t2_mkdirs(datadir, 0700);
	t2_mkdirs("/data/vendor/focaltech/dump", 0700);
	printf("t2-fp: root %s\n", root);

	/* gatekeeper first: on Android it is up long before any fingerprint enrollment */
	if (need_gk) {
		gh = t2_open_hal(gklib, GATEKEEPER_HARDWARE_MODULE_ID, &hwdev);
		if (!gh)
			return 1;
		gk = (gatekeeper_device_t *)hwdev;
		if (!gk->enroll || !gk->verify) {
			fprintf(stderr, "t2-fp: gatekeeper device without enroll/verify\n");
			return 1;
		}
		stage("gatekeeper-open");
	}
	if (need_fp) {
		h = t2_open_hal(lib, FINGERPRINT_HARDWARE_MODULE_ID, &hwdev);
		if (!h)
			return 1;
		dev = (fingerprint_device_t *)hwdev;
		if (dev->common.version < FINGERPRINT_MODULE_API_VERSION_2_0) {
			fprintf(stderr, "t2-fp: HAL API %#x too old\n", dev->common.version);
			return 1;
		}
		stage("fingerprint-open");
		rc = dev->set_notify(dev, notify);
		if (rc)
			fprintf(stderr, "t2-fp: set_notify: %d\n", rc);
		rc = dev->set_active_group(dev, gid, datadir);
		printf("t2-fp: set_active_group(%u, %s) = %d\n", gid, datadir, rc);
		stage("active-group");
		if (!no_screen)
			screen_on();
	}

	if (!strcmp(cmd, "probe")) {
		uint8_t handle[256];
		int hlen = t2_read_handle(hdir, gid, handle, sizeof(handle));

		printf("t2-fp: gatekeeper: enroll %s verify %s delete_user %s; password handle for user %u: %s\n",
		       gk->enroll ? "yes" : "no", gk->verify ? "yes" : "no",
		       gk->delete_user ? "yes" : "no", gid,
		       hlen > 0 ? "present" : "none (t2-fp pin set PIN)");
		printf("t2-fp: authenticator id %#llx\n",
		       (unsigned long long)dev->get_authenticator_id(dev));
		rc = dev->enumerate(dev);
		printf("t2-fp: enumerate = %d\n", rc);
		if (!rc && wait_done(10))
			printf("t2-fp: no enumeration result within 10 s\n");
	} else if (!strcmp(cmd, "pin")) {
		ret = cmd_pin(gk, gid, hdir, argc - optind - 1, argv + optind + 1);
	} else if (!strcmp(cmd, "list")) {
		rc = dev->enumerate(dev);
		printf("t2-fp: enumerate = %d\n", rc);
		if (!rc && wait_done(timeout))
			ret = 3;
		printf("t2-fp: %d template(s) listed\n", listed);
	} else if (!strcmp(cmd, "enroll")) {
		int waiting;

		ret = start_enroll(dev, gk, gid, hdir, untrusted, timeout);
		waiting = !ret;
		if (waiting && cancel_after) {
			if (wait_done(cancel_after)) {
				/* still running: cancel, close the attempt, start over */
				cancel_op(dev, cancel_after);
				rc = dev->post_enroll(dev);
				printf("t2-fp: post_enroll = %d (cancelled attempt)\n", rc);
				ret = start_enroll(dev, gk, gid, hdir, untrusted, timeout);
				waiting = !ret;
			} else {
				printf("t2-fp: finished before the cancel\n");
				waiting = 0;
			}
		}
		if (waiting && wait_done(timeout + 5))
			ret = 3;
		rc = dev->post_enroll(dev);
		printf("t2-fp: post_enroll = %d, fid %d\n", rc, enrolled_fid);
		if (!ret && enrolled_fid)
			stage("enrolled");
	} else if (!strcmp(cmd, "auth")) {
		rc = dev->authenticate(dev, 1, gid);
		printf("t2-fp: authenticate = %d; touch the sensor\n", rc);
		int waiting = 1;

		if (!rc)
			stage("auth-started");
		if (!rc && cancel_after) {
			if (wait_done(cancel_after)) {
				cancel_op(dev, cancel_after);
				rc = dev->authenticate(dev, 1, gid);
				printf("t2-fp: authenticate = %d (after the cancel); touch the sensor\n", rc);
				if (!rc)
					stage("auth-started");
			} else {
				printf("t2-fp: finished before the cancel\n");
				waiting = 0;
			}
		}
		if (rc) {
			ret = 5;
		} else if (waiting && wait_done(timeout)) {
			ret = 3;
			dev->cancel(dev);
		} else if (!auth_fid) {
			ret = 4;
		}
	} else if (!strcmp(cmd, "remove")) {
		unsigned fid = optind + 1 < argc ? strtoul(argv[optind + 1], NULL, 0) : 0;

		rc = dev->remove(dev, gid, fid);
		printf("t2-fp: remove(%u, %u) = %d\n", gid, fid, rc);
		if (!rc && wait_done(timeout))
			ret = 3;
	} else {
		usage();
	}
	if (last_error && !ret)
		ret = 5;
	/*
	 * The HAL libraries stay mapped until exit: like the Android HAL services
	 * we never dlclose them (worker threads of libteec/the HAL may still be
	 * winding down, and libc++'s exit handlers must find their code).
	 */
	if (dev) {
		rc = dev->common.close(&dev->common);
		printf("t2-fp: fingerprint close = %d\n", rc);
	}
	if (gk) {
		rc = gk->common.close(&gk->common);
		printf("t2-fp: gatekeeper close = %d\n", rc);
	}
	fflush(stdout);
	return ret;
}
