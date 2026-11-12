// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fpctl: command-line client of t2-fprintd (fprintd D-Bus API plus the
 * Titan 2 extension for the gatekeeper PIN), so no fprintd package is needed.
 *
 *   t2-fpctl [-u USER] list
 *   t2-fpctl [-u USER] enroll [FINGER]        (default right-index-finger)
 *   t2-fpctl [-u USER] verify [FINGER|any]
 *   t2-fpctl [-u USER] delete [FINGER|all]
 *   t2-fpctl [-u USER] pin set | pin clear     PIN asked on the terminal (or T2_PIN,
 *                                              T2_PIN_CURRENT)
 *   t2-fpctl [-u USER] unlock [SECONDS]        gatekeeper PIN -> enrollment token in t2-fpd
 *   t2-fpctl [-u USER] lock | state
 *   t2-fpctl screen on|off                     (root) panel state to the HAL
 *   t2-fpctl hal 'LINE'                        (root) raw t2-fpd socket command
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <dbus/dbus.h>

#define BUS_NAME  "net.reactivated.Fprint"
#define MGR_PATH  "/net/reactivated/Fprint/Manager"
#define MGR_IFACE "net.reactivated.Fprint.Manager"
#define DEV_IFACE "net.reactivated.Fprint.Device"
#define EXT_IFACE "io.github.Serlk.Titan2.Fprint"

static DBusConnection *bus;
static char devpath[256];
static const char *user = "";

static DBusMessage *call(const char *path, const char *iface, const char *member, int first, ...)
{
	DBusMessage *m = dbus_message_new_method_call(BUS_NAME, path, iface, member), *r;
	DBusError err;
	va_list ap;

	va_start(ap, first);
	if (first != DBUS_TYPE_INVALID)
		dbus_message_append_args_valist(m, first, ap);
	va_end(ap);
	dbus_error_init(&err);
	r = dbus_connection_send_with_reply_and_block(bus, m, 30000, &err);
	dbus_message_unref(m);
	if (!r) {
		fprintf(stderr, "t2-fpctl: %s: %s\n", member, err.message);
		dbus_error_free(&err);
	}
	return r;
}

static bool ok(DBusMessage *r)
{
	if (!r)
		return false;
	dbus_message_unref(r);
	return true;
}

static bool claim(void)
{
	DBusMessage *r = call(MGR_PATH, MGR_IFACE, "GetDefaultDevice", DBUS_TYPE_INVALID);
	const char *p;

	if (!r || !dbus_message_get_args(r, NULL, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID))
		return false;
	snprintf(devpath, sizeof(devpath), "%s", p);
	dbus_message_unref(r);
	return ok(call(devpath, DEV_IFACE, "Claim", DBUS_TYPE_STRING, &user, DBUS_TYPE_INVALID));
}

static void release(void)
{
	ok(call(devpath, DEV_IFACE, "Release", DBUS_TYPE_INVALID));
}

static char *read_pin(const char *env, const char *prompt)
{
	char *p;

	if (getenv(env))
		return strdup(getenv(env));
	if (!isatty(0)) {
		fprintf(stderr, "t2-fpctl: no terminal for the PIN (set %s)\n", env);
		return NULL;
	}
	p = getpass(prompt);
	return p && *p ? strdup(p) : NULL;
}

static void wipe(char *s)
{
	if (s) {
		explicit_bzero(s, strlen(s));
		free(s);
	}
}

/* wait for VerifyStatus/EnrollStatus with done = true; 0 = the wanted result */
static int wait_status(const char *member, const char *want)
{
	char rule[300];
	int rc = -1;

	snprintf(rule, sizeof(rule), "type='signal',sender='%s',path='%s',interface='%s'", BUS_NAME,
		 devpath, DEV_IFACE);
	dbus_bus_add_match(bus, rule, NULL);
	dbus_connection_flush(bus);
	while (dbus_connection_read_write(bus, 1000)) {
		DBusMessage *m;

		while ((m = dbus_connection_pop_message(bus))) {
			const char *res;
			dbus_bool_t done;

			if (dbus_message_is_signal(m, DEV_IFACE, member) &&
			    dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &res, DBUS_TYPE_BOOLEAN,
						  &done, DBUS_TYPE_INVALID)) {
				printf("%s result: %s%s\n", member, res, done ? " (done)" : "");
				fflush(stdout);
				if (done) {
					rc = strcmp(res, want) ? 1 : 0;
					dbus_message_unref(m);
					return rc;
				}
			} else if (dbus_message_is_signal(m, DEV_IFACE, "VerifyFingerSelected") &&
				   dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &res, DBUS_TYPE_INVALID)) {
				printf("Verifying: %s\n", res);
			}
			dbus_message_unref(m);
		}
	}
	return rc;
}

static int cmd_list(void)
{
	DBusMessage *r;
	char **arr;
	int n, i;

	if (!claim())
		return 1;
	r = call(devpath, DEV_IFACE, "ListEnrolledFingers", DBUS_TYPE_STRING, &user, DBUS_TYPE_INVALID);
	release();
	if (!r)
		return 1;
	if (dbus_message_get_args(r, NULL, DBUS_TYPE_ARRAY, DBUS_TYPE_STRING, &arr, &n, DBUS_TYPE_INVALID)) {
		for (i = 0; i < n; i++)
			printf(" - #%d: %s\n", i, arr[i]);
		dbus_free_string_array(arr);
	}
	dbus_message_unref(r);
	return 0;
}

static int cmd_enroll(const char *finger)
{
	int rc;

	if (!claim())
		return 1;
	printf("Enrolling %s: touch the sensor repeatedly\n", finger);
	if (!ok(call(devpath, DEV_IFACE, "EnrollStart", DBUS_TYPE_STRING, &finger, DBUS_TYPE_INVALID))) {
		release();
		return 1;
	}
	rc = wait_status("EnrollStatus", "enroll-completed");
	ok(call(devpath, DEV_IFACE, "EnrollStop", DBUS_TYPE_INVALID));
	release();
	return rc ? 1 : 0;
}

static int cmd_verify(const char *finger)
{
	int rc;

	if (!claim())
		return 1;
	if (!ok(call(devpath, DEV_IFACE, "VerifyStart", DBUS_TYPE_STRING, &finger, DBUS_TYPE_INVALID))) {
		release();
		return 1;
	}
	rc = wait_status("VerifyStatus", "verify-match");
	ok(call(devpath, DEV_IFACE, "VerifyStop", DBUS_TYPE_INVALID));
	release();
	return rc ? 1 : 0;
}

static int cmd_delete(const char *finger)
{
	bool r;

	if (!claim())
		return 1;
	if (!strcmp(finger, "all"))
		r = ok(call(devpath, DEV_IFACE, "DeleteEnrolledFingers2", DBUS_TYPE_INVALID));
	else
		r = ok(call(devpath, DEV_IFACE, "DeleteEnrolledFinger", DBUS_TYPE_STRING, &finger,
			    DBUS_TYPE_INVALID));
	release();
	return r ? 0 : 1;
}

static int cmd_state(void)
{
	DBusMessage *r;
	dbus_bool_t pin;
	dbus_uint32_t left;
	const char *mode;

	if (!claim())
		return 1;
	r = call(devpath, EXT_IFACE, "GetEnrollState", DBUS_TYPE_INVALID);
	release();
	if (!r)
		return 1;
	if (dbus_message_get_args(r, NULL, DBUS_TYPE_BOOLEAN, &pin, DBUS_TYPE_UINT32, &left,
				  DBUS_TYPE_STRING, &mode, DBUS_TYPE_INVALID))
		printf("PIN %s, enrollment %s, token mode %s\n", pin ? "set" : "not set",
		       left ? "unlocked" : "locked", mode);
	if (left)
		printf("unlocked for %u more seconds\n", left);
	dbus_message_unref(r);
	return 0;
}

static int cmd_pin(const char *sub)
{
	DBusMessage *r;
	dbus_bool_t has;
	dbus_uint32_t left;
	const char *mode;
	bool res;

	if (!claim())
		return 1;
	if (!strcmp(sub, "clear")) {
		res = ok(call(devpath, EXT_IFACE, "PinClear", DBUS_TYPE_INVALID));
	} else if (!strcmp(sub, "set")) {
		char *cur = NULL, *pin = NULL, *again = NULL;
		const char *c = "";

		r = call(devpath, EXT_IFACE, "GetEnrollState", DBUS_TYPE_INVALID);
		has = false;
		if (r) {
			dbus_message_get_args(r, NULL, DBUS_TYPE_BOOLEAN, &has, DBUS_TYPE_UINT32, &left,
					      DBUS_TYPE_STRING, &mode, DBUS_TYPE_INVALID);
			dbus_message_unref(r);
		}
		res = false;
		if (has && !(cur = read_pin("T2_PIN_CURRENT", "current PIN: ")))
			goto out;
		if (!(pin = read_pin("T2_PIN", "new PIN: ")))
			goto out;
		if (!getenv("T2_PIN")) {
			again = read_pin("T2_PIN", "new PIN again: ");
			if (!again || strcmp(pin, again)) {
				fprintf(stderr, "t2-fpctl: the PINs differ\n");
				goto out;
			}
		}
		if (cur)
			c = cur;
		res = ok(call(devpath, EXT_IFACE, "PinSet", DBUS_TYPE_STRING, &c, DBUS_TYPE_STRING, &pin,
			      DBUS_TYPE_INVALID));
		if (res)
			printf("PIN set\n");
out:
		wipe(cur);
		wipe(pin);
		wipe(again);
	} else {
		release();
		fprintf(stderr, "t2-fpctl: pin set | pin clear\n");
		return 2;
	}
	release();
	return res ? 0 : 1;
}

static int cmd_unlock(unsigned ttl)
{
	DBusMessage *r;
	dbus_uint32_t t = ttl, got;
	char *pin;

	pin = read_pin("T2_PIN", "PIN: ");
	if (!pin)
		return 1;
	if (!claim()) {
		wipe(pin);
		return 1;
	}
	r = call(devpath, EXT_IFACE, "EnrollUnlock", DBUS_TYPE_STRING, &pin, DBUS_TYPE_UINT32, &t,
		 DBUS_TYPE_INVALID);
	wipe(pin);
	release();
	if (!r)
		return 1;
	if (dbus_message_get_args(r, NULL, DBUS_TYPE_UINT32, &got, DBUS_TYPE_INVALID))
		printf("enrollment unlocked for %u s\n", got);
	dbus_message_unref(r);
	return 0;
}

static int cmd_hal(const char *line, const char *sock)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	char buf[1024];
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	ssize_t n;

	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
		perror(sock);
		return 1;
	}
	snprintf(buf, sizeof(buf), "%s\n", line);
	if (write(fd, buf, strlen(buf)) < 0)
		return 1;
	while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
		buf[n] = 0;
		fputs(buf, stdout);
		if (!strncmp(buf, "ok", 2) || !strncmp(buf, "err", 3) || strstr(buf, "\nok") ||
		    strstr(buf, "\nerr"))
			break;
	}
	close(fd);
	return 0;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: t2-fpctl [-u USER] list | enroll [FINGER] | verify [FINGER] | delete [FINGER|all]\n"
		"                | pin set | pin clear | unlock [SECONDS] | lock | state\n"
		"       t2-fpctl screen on|off | hal 'LINE'   (root)\n");
	exit(2);
}

int main(int argc, char **argv)
{
	DBusError err;
	const char *cmd;
	int opt;

	while ((opt = getopt(argc, argv, "u:h")) != -1) {
		if (opt == 'u')
			user = optarg;
		else
			usage();
	}
	if (optind >= argc)
		usage();
	cmd = argv[optind];
	if (!strcmp(cmd, "hal") && optind + 1 < argc)
		return cmd_hal(argv[optind + 1], getenv("T2_FPD_SOCKET") ?: "/run/t2-fpd/hal.sock");
	dbus_error_init(&err);
	bus = dbus_bus_get(getenv("T2_FPCTL_SESSION") ? DBUS_BUS_SESSION : DBUS_BUS_SYSTEM, &err);
	if (!bus) {
		fprintf(stderr, "t2-fpctl: D-Bus: %s\n", err.message);
		return 1;
	}
	if (!strcmp(cmd, "list"))
		return cmd_list();
	if (!strcmp(cmd, "enroll"))
		return cmd_enroll(optind + 1 < argc ? argv[optind + 1] : "right-index-finger");
	if (!strcmp(cmd, "verify"))
		return cmd_verify(optind + 1 < argc ? argv[optind + 1] : "any");
	if (!strcmp(cmd, "delete"))
		return cmd_delete(optind + 1 < argc ? argv[optind + 1] : "all");
	if (!strcmp(cmd, "pin") && optind + 1 < argc)
		return cmd_pin(argv[optind + 1]);
	if (!strcmp(cmd, "unlock"))
		return cmd_unlock(optind + 1 < argc ? strtoul(argv[optind + 1], NULL, 0) : 0);
	if (!strcmp(cmd, "lock")) {
		bool r;

		if (!claim())
			return 1;
		r = ok(call(devpath, EXT_IFACE, "EnrollLock", DBUS_TYPE_INVALID));
		release();
		return r ? 0 : 1;
	}
	if (!strcmp(cmd, "state"))
		return cmd_state();
	if (!strcmp(cmd, "screen") && optind + 1 < argc) {
		dbus_bool_t on = !strcmp(argv[optind + 1], "on");

		snprintf(devpath, sizeof(devpath), "/net/reactivated/Fprint/Device/0");
		return ok(call(devpath, EXT_IFACE, "SetScreen", DBUS_TYPE_BOOLEAN, &on,
			       DBUS_TYPE_INVALID)) ? 0 : 1;
	}
	usage();
	return 2;
}
