// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fp-pam-helper: the D-Bus half of pam_t2fp.so. Started by the module only; the secrets
 * come on stdin, never in argv or the environment, and are wiped after use.
 *
 *   t2-fp-pam-helper reset USER     stdin: the PIN that PAM has just accepted. Goes to the
 *                                   background at once (the unlock does not wait). Asks
 *                                   t2-fprintd GetLockout(); when the sensor is locked or has
 *                                   failed touches counted, ResetLockout(PIN). Otherwise
 *                                   nothing. Result to syslog (authpriv). Exit 0.
 *   t2-fp-pam-helper pinsync USER   stdin: 'o' OLD NUL NEW NUL, or 'n' NUL NEW NUL (no current
 *                                   password known, e.g. root's passwd USER). SetUserPin(USER,
 *                                   OLD, NEW, force): force when we run as root, i.e. under the
 *                                   setuid passwd: a gatekeeper PIN that does not match the old
 *                                   password is replaced (the account password is the one
 *                                   secret). One line on stdout for the user. Exit 0 updated,
 *                                   2 fingerprint service not running, 3 refused.
 *
 * Under the setuid passwd the helper starts with real uid = the user and effective uid 0; it
 * becomes root fully (real and saved too) before it speaks D-Bus, so that it is an ordinary
 * root client of the system bus. T2_FP_BUS=session (tests) uses the session bus.
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/mman.h>

#include <dbus/dbus.h>

#define BUS_NAME  "net.reactivated.Fprint"
#define MGR_PATH  "/net/reactivated/Fprint/Manager"
#define MGR_IFACE "net.reactivated.Fprint.Manager"
#define EXT_IFACE "io.github.Serlk.Titan2.Fprint"
#define MAXIN 1024

static DBusConnection *bus;
static char in[MAXIN + 2];
static size_t inlen;

static void wipe(void)
{
	explicit_bzero(in, sizeof(in));
}

static int read_stdin(void)
{
	ssize_t r;

	while (inlen < MAXIN && (r = read(0, in + inlen, MAXIN - inlen)) != 0) {
		if (r < 0)
			return -1;
		inlen += r;
	}
	in[inlen] = 0;
	return 0;
}

/*
 * A call with a reply; NULL and *err set on failure. While t2-fprintd has no connection to
 * t2-fpd (it restarts after a PIN reset: about 2 s) the call is repeated for up to 15 s.
 */
static DBusMessage *call(const char *path, const char *iface, const char *member, int ms,
			 DBusError *err, int first, ...)
{
	DBusMessage *m = dbus_message_new_method_call(BUS_NAME, path, iface, member), *r;
	va_list ap;
	int i;

	va_start(ap, first);
	if (first != DBUS_TYPE_INVALID)
		dbus_message_append_args_valist(m, first, ap);
	va_end(ap);
	for (i = 0;; i++) {
		r = dbus_connection_send_with_reply_and_block(bus, m, ms, err);
		if (r || i >= 30 || !dbus_error_is_set(err) ||
		    (!strstr(err->message, "t2-fpd not connected") && !strstr(err->message, "t2-fpd not responding")))
			break;
		dbus_error_free(err);
		usleep(500 * 1000);
	}
	dbus_message_unref(m);
	return r;
}

static bool device(char *path, size_t max, DBusError *err)
{
	DBusMessage *r = call(MGR_PATH, MGR_IFACE, "GetDefaultDevice", 10000, err, DBUS_TYPE_INVALID);
	const char *p;

	if (!r)
		return false;
	if (!dbus_message_get_args(r, err, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID)) {
		dbus_message_unref(r);
		return false;
	}
	snprintf(path, max, "%s", p);
	dbus_message_unref(r);
	return true;
}

static bool connect_bus(DBusError *err)
{
	const char *b = getenv("T2_FP_BUS");

	bus = dbus_bus_get(b && !strcmp(b, "session") ? DBUS_BUS_SESSION : DBUS_BUS_SYSTEM, err);
	return bus != NULL;
}

static bool not_running(const DBusError *err)
{
	return dbus_error_has_name(err, DBUS_ERROR_SERVICE_UNKNOWN) ||
	       dbus_error_has_name(err, DBUS_ERROR_NAME_HAS_NO_OWNER) ||
	       dbus_error_has_name(err, DBUS_ERROR_NO_SERVER) ||
	       dbus_error_has_name(err, DBUS_ERROR_FILE_NOT_FOUND);
}

static int do_reset(const char *user)
{
	char path[256];
	const char *kind = "";
	dbus_uint32_t sec = 0, fails = 0;
	dbus_bool_t restarted = false;
	DBusMessage *r;
	DBusError err;
	pid_t pid;
	int fd;

	/* the unlock must not wait for the sensor: the parent returns to PAM now */
	pid = fork();
	if (pid < 0) {
		wipe();
		return 0;
	}
	if (pid > 0)
		_exit(0);
	setsid();
	fd = open("/dev/null", O_RDWR);
	if (fd >= 0) {
		dup2(fd, 0);
		dup2(fd, 1);
		dup2(fd, 2);
		if (fd > 2)
			close(fd);
	}
	alarm(60);
	dbus_error_init(&err);
	if (!connect_bus(&err) || !device(path, sizeof(path), &err))
		goto out;
	r = call(path, EXT_IFACE, "GetLockout", 10000, &err, DBUS_TYPE_INVALID);
	if (!r || !dbus_message_get_args(r, &err, DBUS_TYPE_STRING, &kind, DBUS_TYPE_UINT32, &sec,
					 DBUS_TYPE_UINT32, &fails, DBUS_TYPE_INVALID)) {
		if (r)
			dbus_message_unref(r);
		goto out;
	}
	if (!strcmp(kind, "none") && !fails) {
		dbus_message_unref(r);
		wipe();
		return 0;	/* nothing locked, nothing counted: the PIN is not used */
	}
	syslog(LOG_AUTHPRIV | LOG_INFO, "fingerprint of %s: lockout %s (%u s), %u failed touches: resetting with the PIN",
	       user, kind, (unsigned)sec, (unsigned)fails);
	dbus_message_unref(r);
	{
		const char *pin = in;

		r = call(path, EXT_IFACE, "ResetLockout", 30000, &err, DBUS_TYPE_STRING, &pin,
			 DBUS_TYPE_INVALID);
	}
	wipe();
	if (r && dbus_message_get_args(r, &err, DBUS_TYPE_BOOLEAN, &restarted, DBUS_TYPE_INVALID)) {
		syslog(LOG_AUTHPRIV | LOG_INFO, "fingerprint of %s: lockout reset%s", user,
		       restarted ? " (the HAL restarts)" : "");
		dbus_message_unref(r);
		return 0;
	}
	if (r)
		dbus_message_unref(r);
out:
	wipe();
	if (dbus_error_is_set(&err)) {
		syslog(LOG_AUTHPRIV | LOG_NOTICE, "fingerprint of %s: lockout not reset: %s", user,
		       err.message);
		dbus_error_free(&err);
	}
	return 0;
}

static int do_pinsync(const char *user)
{
	const char *old, *new, *how = "";
	char path[256];
	dbus_bool_t force = geteuid() == 0;
	DBusMessage *r;
	DBusError err;
	size_t ol;
	int rc;

	if (inlen < 4 || (in[0] != 'o' && in[0] != 'n')) {
		wipe();
		printf("The fingerprint PIN was not changed (internal error).\n");
		return 3;
	}
	old = in + 1;
	ol = strnlen(old, inlen - 1);
	if (1 + ol + 1 >= inlen) {
		wipe();
		printf("The fingerprint PIN was not changed (internal error).\n");
		return 3;
	}
	new = old + ol + 1;
	dbus_error_init(&err);
	if (!connect_bus(&err) || !device(path, sizeof(path), &err)) {
		wipe();
		if (not_running(&err))
			printf("The fingerprint PIN was not changed: the fingerprint service is not running. Change the password again once it runs (or: t2-fp pin set).\n");
		else
			printf("The fingerprint PIN was not changed: %s\n", err.message);
		dbus_error_free(&err);
		return 2;
	}
	r = call(path, EXT_IFACE, "SetUserPin", 30000, &err, DBUS_TYPE_STRING, &user,
		 DBUS_TYPE_STRING, &old, DBUS_TYPE_STRING, &new, DBUS_TYPE_BOOLEAN, &force,
		 DBUS_TYPE_INVALID);
	wipe();
	if (!r || !dbus_message_get_args(r, &err, DBUS_TYPE_STRING, &how, DBUS_TYPE_INVALID)) {
		if (r)
			dbus_message_unref(r);
		if (dbus_error_has_name(&err, EXT_IFACE ".Error.WrongPin"))
			printf("The fingerprint PIN was not changed: it is not the old password. As root: passwd %s (sets both).\n",
			       user);
		else
			printf("The fingerprint PIN was not changed: %s\n", err.message);
		rc = not_running(&err) ? 2 : 3;
		dbus_error_free(&err);
		return rc;
	}
	if (!strcmp(how, "set"))
		printf("Fingerprint PIN set to the new password.\n");
	else if (!strcmp(how, "unchanged"))
		printf("The fingerprint PIN is the new password already.\n");
	else if (!strcmp(how, "replaced"))
		printf("Fingerprint PIN replaced by the new password (the old one did not match).\n");
	else
		printf("Fingerprint PIN changed with the password.\n");
	dbus_message_unref(r);
	return 0;
}

int main(int argc, char **argv)
{
	int rc;

	if (argc != 3 || (strcmp(argv[1], "reset") && strcmp(argv[1], "pinsync"))) {
		fprintf(stderr, "t2-fp-pam-helper: started by pam_t2fp.so only\n");
		return 2;
	}
	mlock(in, sizeof(in));
	signal(SIGPIPE, SIG_IGN);
	openlog("t2-fp-pam-helper", LOG_PID, LOG_AUTHPRIV);
	/* under a setuid program: become an ordinary root process before D-Bus */
	if (geteuid() == 0 && (getuid() != 0 || getgid() != 0)) {
		if (setresgid(0, 0, 0) || setresuid(0, 0, 0)) {
			printf("The fingerprint PIN was not changed (cannot take root's identity).\n");
			return 3;
		}
	}
	if (read_stdin()) {
		wipe();
		return 3;
	}
	close(0);
	rc = !strcmp(argv[1], "reset") ? do_reset(argv[2]) : do_pinsync(argv[2]);
	fflush(stdout);
	return rc;
}
