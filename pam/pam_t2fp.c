// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pam_t2fp: the fingerprint side of the Titan 2 lock screen PIN (the account password).
 *
 *   auth      optional  pam_t2fp.so      after a successful password check: if the fingerprint
 *                                         sensor is locked out, or failed touches are counted,
 *                                         end that with the same PIN (t2-fprintd ResetLockout:
 *                                         gatekeeper verifies it, t2-fpd restarts its HAL). Runs
 *                                         in the background: never delays or fails the unlock.
 *   password  optional  pam_t2fp.so      after a successful password change: the new password
 *                                         becomes the gatekeeper PIN as well (t2-fprintd
 *                                         SetUserPin), so enrollment and the lockout reset accept
 *                                         the same PIN. The result is shown as a PAM message.
 *
 * Every entry returns PAM_IGNORE: this module never decides an authentication or a password
 * change. The secrets go to the helper (/usr/libexec/titan2-fingerprint/t2-fp-pam-helper)
 * through a pipe on its stdin; its argv holds the mode and the user name only, its environment PATH only. The
 * helper speaks D-Bus; this module links nothing but libpam.
 *
 * Options: helper=PATH, timeout=SEC (password change: how long to wait, default 25),
 * session_bus (tests only: the helper uses DBUS_SESSION_BUS_ADDRESS of this process), debug.
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/wait.h>

#define PAM_SM_AUTH
#define PAM_SM_PASSWORD
#include <security/pam_modules.h>
#include <security/pam_ext.h>

#define T2_HELPER "/usr/libexec/titan2-fingerprint/t2-fp-pam-helper"
#define T2_MIN_PIN 4

struct opts {
	const char *helper;
	int timeout, session_bus, debug;
};

static void parse(int argc, const char **argv, struct opts *o)
{
	int i;

	o->helper = T2_HELPER;
	o->timeout = 25;
	o->session_bus = o->debug = 0;
	for (i = 0; i < argc; i++) {
		if (!strncmp(argv[i], "helper=", 7))
			o->helper = argv[i] + 7;
		else if (!strncmp(argv[i], "timeout=", 8))
			o->timeout = atoi(argv[i] + 8);
		else if (!strcmp(argv[i], "session_bus"))
			o->session_bus = 1;
		else if (!strcmp(argv[i], "debug"))
			o->debug = 1;
	}
	if (o->timeout < 1 || o->timeout > 120)
		o->timeout = 25;
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* write everything to the helper; a helper that went away early must not kill the caller */
static int write_all(int fd, const char *p, size_t n)
{
	sigset_t pipe_set, old;
	int rc = 0;

	sigemptyset(&pipe_set);
	sigaddset(&pipe_set, SIGPIPE);
	pthread_sigmask(SIG_BLOCK, &pipe_set, &old);
	while (n) {
		ssize_t w = write(fd, p, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			rc = -1;
			break;
		}
		p += w;
		n -= w;
	}
	if (rc) {
		struct timespec zero = { 0, 0 };

		sigtimedwait(&pipe_set, NULL, &zero);	/* drop the SIGPIPE we caused */
	}
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	return rc;
}

/*
 * Run the helper with IN on its stdin; its first output line goes to OUT. Returns its exit
 * code, -1 when it could not run or did not finish within the timeout (then it is killed).
 */
static int run_helper(pam_handle_t *pamh, const struct opts *o, const char *mode, const char *user,
		      const char *in, size_t inlen, char *out, size_t outmax)
{
	char *argv[] = { (char *)o->helper, (char *)mode, (char *)user, NULL };
	char *envp[4], busenv[512];
	int pin[2], pout[2], st = 0, n = 0;
	uint64_t end;
	size_t got = 0;
	pid_t pid;

	out[0] = 0;
	envp[n++] = "PATH=/usr/sbin:/usr/bin:/sbin:/bin";
	if (o->session_bus && getenv("DBUS_SESSION_BUS_ADDRESS")) {
		snprintf(busenv, sizeof(busenv), "DBUS_SESSION_BUS_ADDRESS=%s",
			 getenv("DBUS_SESSION_BUS_ADDRESS"));
		envp[n++] = busenv;
		envp[n++] = "T2_FP_BUS=session";
	}
	envp[n] = NULL;
	if (pipe2(pin, O_CLOEXEC))
		return -1;
	if (pipe2(pout, O_CLOEXEC)) {
		close(pin[0]);
		close(pin[1]);
		return -1;
	}
	pid = fork();
	if (pid < 0) {
		close(pin[0]); close(pin[1]); close(pout[0]); close(pout[1]);
		return -1;
	}
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);

		/* only async-signal-safe calls between fork and exec */
		dup2(pin[0], 0);
		dup2(pout[1], 1);
		if (fd >= 0)
			dup2(fd, 2);
		execve(o->helper, argv, envp);
		_exit(127);
	}
	close(pin[0]);
	close(pout[1]);
	write_all(pin[1], in, inlen);
	close(pin[1]);
	end = now_ms() + (uint64_t)o->timeout * 1000;
	for (;;) {
		struct pollfd pf = { .fd = pout[0], .events = POLLIN };
		int64_t left = (int64_t)(end - now_ms());
		ssize_t r;

		if (left <= 0)
			break;
		if (poll(&pf, 1, left) <= 0)
			continue;
		if (got + 1 >= outmax) {
			char sink[256];

			r = read(pout[0], sink, sizeof(sink));
		} else {
			r = read(pout[0], out + got, outmax - 1 - got);
			if (r > 0)
				got += r;
		}
		if (r <= 0 && !(r < 0 && errno == EINTR))
			break;
	}
	out[got] = 0;
	out[strcspn(out, "\n")] = 0;
	close(pout[0]);
	for (;;) {
		pid_t w = waitpid(pid, &st, WNOHANG);

		if (w == pid)
			break;
		if (w < 0 && errno != EINTR)
			return -1;
		if (now_ms() >= end) {
			kill(pid, SIGKILL);
			waitpid(pid, &st, 0);
			pam_syslog(pamh, LOG_WARNING, "%s %s: no answer within %d s", o->helper, mode,
				   o->timeout);
			return -1;
		}
		usleep(20 * 1000);
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const void *tok = NULL, *user = NULL;
	char out[256];
	struct opts o;
	int rc;

	(void)flags;
	parse(argc, argv, &o);
	if (pam_get_item(pamh, PAM_USER, &user) != PAM_SUCCESS || !user || !*(const char *)user ||
	    pam_get_item(pamh, PAM_AUTHTOK, &tok) != PAM_SUCCESS || !tok || !*(const char *)tok)
		return PAM_IGNORE;	/* nothing checked by a password module: nothing to do */
	/* the helper reads the PIN, goes to the background and exits at once */
	rc = run_helper(pamh, &o, "reset", user, tok, strlen(tok), out, sizeof(out));
	if (o.debug)
		pam_syslog(pamh, LOG_DEBUG, "fingerprint lockout reset for %s handed over: %d",
			   (const char *)user, rc);
	explicit_bzero(out, sizeof(out));
	return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_IGNORE;
}

PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const void *newtok = NULL, *oldtok = NULL, *user = NULL;
	size_t ol, nl, len;
	char out[256], *buf;
	struct opts o;
	int rc;

	if (!(flags & PAM_UPDATE_AUTHTOK))
		return PAM_IGNORE;	/* the preliminary pass */
	parse(argc, argv, &o);
	if (pam_get_item(pamh, PAM_USER, &user) != PAM_SUCCESS || !user || !*(const char *)user ||
	    pam_get_item(pamh, PAM_AUTHTOK, &newtok) != PAM_SUCCESS || !newtok)
		return PAM_IGNORE;
	pam_get_item(pamh, PAM_OLDAUTHTOK, &oldtok);
	nl = strlen(newtok);
	if (nl < T2_MIN_PIN) {
		if (!(flags & PAM_SILENT))
			pam_info(pamh, "The fingerprint PIN was not changed: it needs at least %d characters.",
				 T2_MIN_PIN);
		return PAM_IGNORE;
	}
	/* 'o' + old + NUL, or 'n' (no current password known), then new + NUL */
	ol = oldtok ? strlen(oldtok) : 0;
	len = 1 + ol + 1 + nl + 1;
	buf = calloc(1, len);
	if (!buf)
		return PAM_IGNORE;
	buf[0] = oldtok ? 'o' : 'n';
	if (ol)
		memcpy(buf + 1, oldtok, ol);
	memcpy(buf + 1 + ol + 1, newtok, nl);
	rc = run_helper(pamh, &o, "pinsync", user, buf, len, out, sizeof(out));
	explicit_bzero(buf, len);
	free(buf);
	if (!(flags & PAM_SILENT)) {
		if (rc == 0 && out[0])
			pam_info(pamh, "%s", out);
		else if (rc != 0)
			pam_error(pamh, "%s", out[0] ? out :
				  "The fingerprint PIN was not changed (no answer from the fingerprint service).");
	}
	pam_syslog(pamh, rc ? LOG_WARNING : LOG_INFO, "fingerprint PIN of %s: %s (%d)",
		   (const char *)user, out[0] ? out : "no answer", rc);
	return PAM_IGNORE;
}
