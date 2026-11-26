// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fprintd: fprintd-compatible D-Bus front end for the Titan 2 fingerprint
 * HAL daemon t2-fpd. Owns net.reactivated.Fprint on the system bus and
 * implements net.reactivated.Fprint.Manager (/net/reactivated/Fprint/Manager)
 * and net.reactivated.Fprint.Device (/net/reactivated/Fprint/Device/0) with
 * fprintd 1.94's method, signal, property, error and status names, so
 * pam_fprintd, fprintd-{list,enroll,verify,delete} and settings UIs work.
 *
 * Extension interface io.github.Serlk.Titan2.Fprint on the device object
 * (trusted enrollment needs a gatekeeper token; fprintd's EnrollStart has no
 * PIN):  PinSet(s current, s new), PinClear(), EnrollUnlock(s pin, u ttl) -> u,
 * EnrollLock(), GetEnrollState() -> (b pin_set, u unlocked_seconds, s mode),
 * SetScreen(b on) (root). All but SetScreen and ResetLockout act on the claimed
 * user. Signal Lockout(s kind, u seconds): the sensor's lockout after too many
 * failed touches, kind "timed" (seconds left, it ends by itself) or "pin" (15
 * failed touches since the last match: only the PIN ends it); while it lasts
 * VerifyStart fails with io.github.Serlk.Titan2.Fprint.Error.LockedOut ("timed N"
 * / "pin"). ResetLockout(s pin) -> (b restarted): the caller's own PIN, verified
 * by gatekeeper, ends the lockout and the failure count; t2-fpd restarts its HAL
 * for that (restarted = true; the connection comes back by itself). No claim is
 * needed: every user may do it for their own prints. GetLockout() -> (s kind,
 * u seconds, u fails_since_match): kind none | timed | pin, for everyone.
 * SetUserPin(s user, s current, s new, b force) -> (s how): the PIN sync of the
 * PAM password change (pam_t2fp.so). user "" = the caller; another user, and
 * force, root only. how = set (there was none) | changed | unchanged (force:
 * the gatekeeper PIN is the new one already) | replaced (force: the gatekeeper
 * PIN matched neither, so it was cleared and set anew, with a new gatekeeper user
 * id; the account password is the one secret). Wrong current without force:
 * io.github.Serlk.Titan2.Fprint.Error.WrongPin. No claim needed.
 *
 * Verification is one authentication session: one HAL
 * authenticate() for all touches. A touch without a match is reported as
 * fprintd does ("verify-no-match", done), but the HAL keeps authenticating:
 * VerifyStop parks the running authentication for up to 3 s, and a VerifyStart
 * for the same user and finger within that time takes it over instead of a new
 * authenticate() (pam_fprintd and the lock screen restart at once). A touch
 * result that arrives while parked is delivered by that VerifyStart. Release
 * (or the claimer leaving the bus) parks it the same way, so that the lock
 * screen's next PAM conversation (a new claim) takes it over too. Another
 * operation, another user or finger, or the 3 s (CLOCK_MONOTONIC: time asleep
 * does not count) end the parked authentication with a cancel. Touches without a verdict (too fast, poor image) are hints
 * with done = false; a lockout ends the verify with "verify-unknown-error"
 * after the Lockout signal.
 *
 * Runs as root (it owns the bus name, reads callers' credentials and keeps the
 * root-owned finger map); never loads vendor code. Authorization without
 * polkit (OpenRC):
 *   - verify / list own prints: every local user (screen lockers run as the user);
 *   - another user's prints (fprintd's "setusername"): root only;
 *   - enroll / delete / PIN of own prints: root, or a member of owner_group
 *     (default wheel); enrolling additionally needs the gatekeeper PIN unless
 *     enroll_token = unsigned|auto.
 *
 * Finger map (not secret, root 0644): map file, lines
 *   user NAME GID              Linux user -> HAL group (Android "user id")
 *   finger NAME FINGER FID     fprintd finger name -> HAL template id
 *
 * Config /etc/t2-fpd.conf (key = value): owner_group, enroll_token
 * (gatekeeper|unsigned|auto), enroll_timeout, enroll_stages, unlock_ttl, map,
 * hal_socket, device_name.
 *
 *   t2-fprintd [-c conf] [-s hal-socket] [-m map] [--session]
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <dbus/dbus.h>

#define BUS_NAME     "net.reactivated.Fprint"
#define MGR_PATH     "/net/reactivated/Fprint/Manager"
#define DEV_PATH     "/net/reactivated/Fprint/Device/0"
#define MGR_IFACE    "net.reactivated.Fprint.Manager"
#define DEV_IFACE    "net.reactivated.Fprint.Device"
#define EXT_IFACE    "io.github.Serlk.Titan2.Fprint"
#define ERR          "net.reactivated.Fprint.Error."

/* fingerprint HAL codes (hardware/fingerprint.h) */
#define E_HW_UNAVAILABLE 1
#define E_UNABLE_TO_PROCESS 2
#define E_TIMEOUT 3
#define E_NO_SPACE 4
#define E_CANCELED 5
#define E_LOCKOUT 7

static const char *const finger_names[] = {
	"left-thumb", "left-index-finger", "left-middle-finger", "left-ring-finger",
	"left-little-finger", "right-thumb", "right-index-finger", "right-middle-finger",
	"right-ring-finger", "right-little-finger",
};
#define NFINGERS 10

static struct {
	char conf[256], owner_group[64], enroll_token[16], map[256], hal_socket[256], name[128];
	int enroll_timeout, enroll_stages, unlock_ttl;
} cfg = {
	.conf = "/etc/t2-fpd.conf", .owner_group = "wheel", .enroll_token = "gatekeeper",
	.map = "/var/lib/t2-fpd/fingers", .hal_socket = "/run/t2-fpd/hal.sock",
	.name = "FocalTech fingerprint sensor (Titan 2)",
	.enroll_timeout = 60, .enroll_stages = 20, .unlock_ttl = 120,
};

#define LOG(...) do { printf("t2-fprintd: " __VA_ARGS__); putchar('\n'); } while (0)

/* ---- finger map ---- */

#define MAX_USERS 32
#define MAX_FINGERS 64

static struct muser { char name[64]; unsigned gid; } users[MAX_USERS];
static struct mfinger { char user[64]; int finger; uint32_t fid; } fingers[MAX_FINGERS];
static int nusers, nfingers;

static int finger_index(const char *n)
{
	int i;

	for (i = 0; i < NFINGERS; i++)
		if (!strcmp(n, finger_names[i]))
			return i;
	return -1;
}

static void map_load(void)
{
	FILE *f = fopen(cfg.map, "r");
	char line[256], a[64], b[64], c[64];
	unsigned long v;

	nusers = nfingers = 0;
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "user %63s %lu", a, &v) == 2 && nusers < MAX_USERS) {
			snprintf(users[nusers].name, sizeof(users[0].name), "%s", a);
			users[nusers++].gid = v;
		} else if (sscanf(line, "finger %63s %63s %lu", b, c, &v) == 3 &&
			   nfingers < MAX_FINGERS && finger_index(c) >= 0) {
			snprintf(fingers[nfingers].user, sizeof(fingers[0].user), "%s", b);
			fingers[nfingers].finger = finger_index(c);
			fingers[nfingers++].fid = v;
		}
	}
	fclose(f);
}

static void map_save(void)
{
	char tmp[300], dir[256], *s;
	FILE *f;
	int i;

	snprintf(dir, sizeof(dir), "%s", cfg.map);
	s = strrchr(dir, '/');
	if (s && s != dir) {
		*s = 0;
		mkdir(dir, 0755);
	}
	snprintf(tmp, sizeof(tmp), "%s.new", cfg.map);
	f = fopen(tmp, "w");
	if (!f) {
		LOG("cannot write %s: %s", tmp, strerror(errno));
		return;
	}
	fprintf(f, "# t2-fprintd finger map (no secrets): user NAME GID / finger NAME FINGER FID\n");
	for (i = 0; i < nusers; i++)
		fprintf(f, "user %s %u\n", users[i].name, users[i].gid);
	for (i = 0; i < nfingers; i++)
		fprintf(f, "finger %s %s %u\n", fingers[i].user, finger_names[fingers[i].finger],
			fingers[i].fid);
	fchmod(fileno(f), 0644);
	if (fflush(f) || fsync(fileno(f)))
		LOG("write %s: %s", tmp, strerror(errno));
	fclose(f);
	if (rename(tmp, cfg.map))
		LOG("rename %s: %s", cfg.map, strerror(errno));
}

/* HAL group of a user; -1 when none and !create */
static long user_gid(const char *user, bool create)
{
	unsigned g;
	int i;

	for (i = 0; i < nusers; i++)
		if (!strcmp(users[i].name, user))
			return users[i].gid;
	if (!create || nusers >= MAX_USERS)
		return -1;
	for (g = 0;; g++) {
		for (i = 0; i < nusers && users[i].gid != g; i++)
			;
		if (i == nusers)
			break;
	}
	snprintf(users[nusers].name, sizeof(users[0].name), "%s", user);
	users[nusers++].gid = g;
	map_save();
	LOG("user %s -> HAL group %u", user, g);
	return g;
}

static struct mfinger *find_finger(const char *user, int finger)
{
	int i;

	for (i = 0; i < nfingers; i++)
		if (!strcmp(fingers[i].user, user) && fingers[i].finger == finger)
			return &fingers[i];
	return NULL;
}

static struct mfinger *find_fid(const char *user, uint32_t fid)
{
	int i;

	for (i = 0; i < nfingers; i++)
		if (!strcmp(fingers[i].user, user) && fingers[i].fid == fid)
			return &fingers[i];
	return NULL;
}

static void del_finger(struct mfinger *f)
{
	int i = f - fingers;

	memmove(&fingers[i], &fingers[i + 1], (nfingers - i - 1) * sizeof(*f));
	nfingers--;
}

static void del_user_fingers(const char *user)
{
	int i, j;

	for (i = j = 0; i < nfingers; i++)
		if (strcmp(fingers[i].user, user))
			fingers[j++] = fingers[i];
	nfingers = j;
}

static int count_fingers(const char *user)
{
	int i, n = 0;

	for (i = 0; i < nfingers; i++)
		n += !strcmp(fingers[i].user, user);
	return n;
}

/* ---- HAL daemon connection ---- */

static int hal_fd = -1;
static char hbuf[4096];
static size_t hlen;
static char *evq[64];
static int nev;
static time_t hal_retry;

static void hal_lost(void);
static void hal_connect(void);

/* one line from the HAL socket into out; 1 = got one, 0 = timeout, -1 = closed */
static int hal_line(char *out, size_t max, int ms)
{
	for (;;) {
		char *nl = memchr(hbuf, '\n', hlen);
		struct pollfd pf = { .fd = hal_fd, .events = POLLIN };
		ssize_t n;

		if (nl) {
			size_t l = nl - hbuf;

			*nl = 0;
			snprintf(out, max, "%s", hbuf);
			memmove(hbuf, nl + 1, hlen - l - 1);
			hlen -= l + 1;
			return 1;
		}
		if (hal_fd < 0)
			return -1;
		if (poll(&pf, 1, ms) <= 0)
			return 0;
		n = read(hal_fd, hbuf + hlen, sizeof(hbuf) - 1 - hlen);
		if (n <= 0)
			return -1;
		hlen += n;
	}
}

static void queue_event(const char *l)
{
	if (nev < (int)(sizeof(evq) / sizeof(evq[0])))
		evq[nev++] = strdup(l);
}

/* request/reply; 0 = ok (rest in reply), 1 = err (text in reply), -1 = no HAL */
static int hal_call(char *reply, size_t max, int ms, const char *fmt, ...)
{
	char line[600];
	va_list ap;
	int n, rc;

	if (reply && max)
		reply[0] = 0;
	if (hal_fd < 0) {
		/* t2-fpd may have restarted (a PIN reset does that): try at once, not in 2 s */
		hal_retry = 0;
		hal_connect();
	}
	if (hal_fd < 0) {
		if (reply)
			snprintf(reply, max, "fingerprint HAL daemon t2-fpd not connected");
		return -1;
	}
	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
	va_end(ap);
	line[n++] = '\n';
	rc = send(hal_fd, line, n, MSG_NOSIGNAL) == n ? 0 : -1;
	explicit_bzero(line, sizeof(line));
	if (rc) {
		hal_lost();
		return -1;
	}
	for (;;) {
		rc = hal_line(line, sizeof(line), ms);
		if (rc <= 0) {
			LOG("t2-fpd: %s", rc ? "connection closed" : "no reply");
			hal_lost();
			if (reply)
				snprintf(reply, max, "fingerprint HAL daemon t2-fpd not responding");
			return -1;
		}
		if (!strncmp(line, "ev ", 3)) {
			queue_event(line);
			continue;
		}
		if (!strncmp(line, "ok", 2)) {
			if (reply)
				snprintf(reply, max, "%s", line[2] ? line + 3 : "");
			return 0;
		}
		if (reply)
			snprintf(reply, max, "%s", !strncmp(line, "err ", 4) ? line + 4 : line);
		return 1;
	}
}

/* ---- device state ---- */

enum action { A_NONE, A_VERIFY, A_ENROLL };

static DBusConnection *bus;
static struct {
	char owner[128];	/* unique bus name of the claimer, "" = unclaimed */
	char user[64];		/* user the device is claimed for */
	bool may_enroll;	/* claimer may enroll/delete for that user */
	bool caller_root;
	enum action action;
	bool hal_running;
	int finger;		/* enroll: finger index; verify: -1 = any */
	uint32_t verify_fid;
	bool stages_seen;
	int stages;
	bool finger_needed;
	bool verify_done;	/* VerifyStatus with done sent, VerifyStop not yet called */
	bool parked;		/* VerifyStop came, the HAL keeps authenticating */
	uint64_t park_ms;
	long park_gid;
	uint32_t park_fid;
	char held[32];		/* a result that came while parked or done ("" none) */
	uint64_t held_ms;
} dev;

#define PARK_MS 3000

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void emit_status(const char *member, const char *result, bool done)
{
	DBusMessage *s = dbus_message_new_signal(DEV_PATH, DEV_IFACE, member);
	dbus_bool_t d = done;

	LOG("%s %s%s", member, result, done ? " (done)" : "");
	dbus_message_append_args(s, DBUS_TYPE_STRING, &result, DBUS_TYPE_BOOLEAN, &d,
				 DBUS_TYPE_INVALID);
	dbus_connection_send(bus, s, NULL);
	dbus_message_unref(s);
}

static void append_variant(DBusMessageIter *it, int type, const void *val)
{
	DBusMessageIter v;
	char sig[2] = { (char)type, 0 };

	dbus_message_iter_open_container(it, DBUS_TYPE_VARIANT, sig, &v);
	dbus_message_iter_append_basic(&v, type, val);
	dbus_message_iter_close_container(it, &v);
}

static void append_prop(DBusMessageIter *dict, const char *name, int type, const void *val)
{
	DBusMessageIter e;

	dbus_message_iter_open_container(dict, DBUS_TYPE_DICT_ENTRY, NULL, &e);
	dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &name);
	append_variant(&e, type, val);
	dbus_message_iter_close_container(dict, &e);
}

static void props_changed(const char *name, int type, const void *val)
{
	DBusMessage *s = dbus_message_new_signal(DEV_PATH, DBUS_INTERFACE_PROPERTIES,
						 "PropertiesChanged");
	DBusMessageIter it, dict, arr;
	const char *iface = DEV_IFACE;

	dbus_message_iter_init_append(s, &it);
	dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &iface);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
	append_prop(&dict, name, type, val);
	dbus_message_iter_close_container(&it, &dict);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &arr);
	dbus_message_iter_close_container(&it, &arr);
	dbus_connection_send(bus, s, NULL);
	dbus_message_unref(s);
}

static void set_finger_needed(bool on)
{
	dbus_bool_t b = on;

	if (dev.finger_needed == on)
		return;
	dev.finger_needed = on;
	props_changed("finger-needed", DBUS_TYPE_BOOLEAN, &b);
}

static void stop_action(void)
{
	if (dev.hal_running)
		hal_call(NULL, 0, 5000, "cancel");
	dev.hal_running = false;
	dev.action = A_NONE;
	dev.parked = false;
	dev.verify_done = false;
	dev.held[0] = 0;
	set_finger_needed(false);
}

/* end a parked authentication (cancel in the HAL) before anything else uses the sensor */
static void unpark(const char *why)
{
	if (!dev.parked)
		return;
	LOG("parked authentication ended (%s)", why);
	if (dev.hal_running)
		hal_call(NULL, 0, 5000, "cancel");
	dev.hal_running = false;
	dev.parked = false;
	dev.held[0] = 0;
}

static void emit_lockout(const char *kind, unsigned sec)
{
	DBusMessage *s = dbus_message_new_signal(DEV_PATH, EXT_IFACE, "Lockout");
	dbus_uint32_t u = sec;

	LOG("Lockout %s %u", kind, sec);
	dbus_message_append_args(s, DBUS_TYPE_STRING, &kind, DBUS_TYPE_UINT32, &u, DBUS_TYPE_INVALID);
	dbus_connection_send(bus, s, NULL);
	dbus_message_unref(s);
}

static void release_claim(const char *why)
{
	if (!dev.owner[0])
		return;
	LOG("device released by %s (%s)", dev.owner, why);
	if (dev.hal_running && (dev.action == A_VERIFY || dev.parked)) {
		/*
		 * The lock screen runs one PAM conversation after the other (pam_fprintd's
		 * max-tries, its timeout, a killed helper): the next one takes the HAL's
		 * authentication over within PARK_MS, so the sensor stays armed in between,
		 * also while the panel is off and the phone sleeps.
		 */
		dev.action = A_NONE;
		dev.verify_done = false;
		dev.parked = true;
		dev.park_ms = now_ms();
		set_finger_needed(false);
		LOG("verify parked for the next client (%d ms)", PARK_MS);
	} else {
		stop_action();
	}
	dev.owner[0] = 0;
	dev.user[0] = 0;
}

/* the HAL connection went away: end the running operation like a disconnected reader */
static void hal_lost(void)
{
	if (hal_fd >= 0) {
		close(hal_fd);
		hal_fd = -1;
		hlen = 0;
		LOG("lost t2-fpd");
	}
	hal_retry = time(NULL) + 1;
	dev.parked = false;
	dev.held[0] = 0;
	if (dev.hal_running) {
		dev.hal_running = false;
		set_finger_needed(false);
		if (dev.action == A_VERIFY && !dev.verify_done)
			emit_status("VerifyStatus", "verify-disconnected", true);
		else if (dev.action == A_ENROLL)
			emit_status("EnrollStatus", "enroll-disconnected", true);
	}
}

/*
 * Match the HAL's templates with the map: entries whose template is gone are
 * dropped; templates nobody knows (enrolled with t2-fp) are adopted under the
 * group's user as the first free finger name.
 */
static void reconcile(void)
{
	char reply[600];
	bool changed = false;
	int u;

	for (u = 0; u < nusers; u++) {
		uint32_t present[64];
		int np = 0, i;
		char *s, *save = NULL;

		if (hal_call(reply, sizeof(reply), 10000, "enumerate %u", users[u].gid))
			return;
		s = strtok_r(reply, " ", &save);
		if (!s)
			continue;
		bool complete = !strcmp(s, "complete");

		while ((s = strtok_r(NULL, " ", &save)) && np < 64)
			present[np++] = strtoul(s, NULL, 0);
		if (!complete && !np)
			continue;	/* the HAL said nothing: keep the map as it is */
		for (i = 0; i < nfingers;) {
			int k;

			if (strcmp(fingers[i].user, users[u].name)) {
				i++;
				continue;
			}
			for (k = 0; k < np && present[k] != fingers[i].fid; k++)
				;
			if (k == np && complete) {
				LOG("%s: %s (fid %u) is gone from the sensor", users[u].name,
				    finger_names[fingers[i].finger], fingers[i].fid);
				del_finger(&fingers[i]);
				changed = true;
				continue;
			}
			i++;
		}
		for (i = 0; i < np; i++) {
			int f;

			if (find_fid(users[u].name, present[i]))
				continue;
			for (f = NFINGERS - 1; f >= 0; f--) {
				/* right index first, as fprintd-enroll's default */
				int idx = (f + 7) % NFINGERS;

				if (!find_finger(users[u].name, idx)) {
					f = idx;
					break;
				}
			}
			if (f < 0 || nfingers >= MAX_FINGERS)
				break;
			snprintf(fingers[nfingers].user, sizeof(fingers[0].user), "%s", users[u].name);
			fingers[nfingers].finger = f;
			fingers[nfingers++].fid = present[i];
			LOG("%s: adopted template %u as %s", users[u].name, present[i], finger_names[f]);
			changed = true;
		}
	}
	if (changed)
		map_save();
}

static void hal_connect(void)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	char reply[256];
	int fd;

	if (hal_fd >= 0 || time(NULL) < hal_retry)
		return;
	hal_retry = time(NULL) + 2;
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", cfg.hal_socket);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
		close(fd);
		return;
	}
	hal_fd = fd;
	if (hal_call(reply, sizeof(reply), 5000, "status")) {
		LOG("t2-fpd refused us: %s", reply);
		return;
	}
	LOG("connected to t2-fpd (%s)", reply);
	reconcile();
}

/* ---- callers and policy ---- */

struct caller {
	uid_t uid;
	char name[64];
	bool owner;	/* root or member of owner_group */
};

static bool in_group(const char *user, gid_t pgid, const char *group)
{
	struct group *g = getgrnam(group);
	gid_t list[64];
	int n = 64, i;

	if (!g)
		return false;
	if (getgrouplist(user, pgid, list, &n) < 0)
		return false;
	for (i = 0; i < n; i++)
		if (list[i] == g->gr_gid)
			return true;
	return false;
}

static bool get_caller(DBusMessage *m, struct caller *c)
{
	DBusError err;
	struct passwd *pw;
	unsigned long uid;

	dbus_error_init(&err);
	uid = dbus_bus_get_unix_user(bus, dbus_message_get_sender(m), &err);
	if (dbus_error_is_set(&err)) {
		dbus_error_free(&err);
		return false;
	}
	pw = getpwuid(uid);
	if (!pw)
		return false;
	c->uid = uid;
	snprintf(c->name, sizeof(c->name), "%s", pw->pw_name);
	c->owner = uid == 0 || in_group(pw->pw_name, pw->pw_gid, cfg.owner_group);
	return true;
}

static void reply_error(DBusMessage *m, const char *name, const char *fmt, ...)
{
	char text[300];
	va_list ap;
	DBusMessage *r;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	r = dbus_message_new_error(m, name, text);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

static void reply_empty(DBusMessage *m)
{
	DBusMessage *r = dbus_message_new_method_return(m);

	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

/* the user a call acts on: "" = the caller; someone else = root only */
static bool target_user(DBusMessage *m, const struct caller *c, const char *req, char *out, size_t n)
{
	if (!req || !*req) {
		snprintf(out, n, "%s", c->name);
		return true;
	}
	if (strcmp(req, c->name) && c->uid != 0) {
		reply_error(m, ERR "PermissionDenied",
			    "Not Authorized: net.reactivated.fprint.device.setusername");
		return false;
	}
	if (!getpwnam(req)) {
		reply_error(m, ERR "Internal", "Unknown user %s", req);
		return false;
	}
	snprintf(out, n, "%s", req);
	return true;
}

static bool check_claimed(DBusMessage *m)
{
	if (!dev.owner[0] || strcmp(dev.owner, dbus_message_get_sender(m))) {
		reply_error(m, ERR "ClaimDevice", "Device was not claimed before use");
		return false;
	}
	return true;
}

static bool check_enroll_perm(DBusMessage *m)
{
	if (!dev.may_enroll) {
		reply_error(m, ERR "PermissionDenied",
			    "Not Authorized: net.reactivated.fprint.device.enroll (root or group %s)",
			    cfg.owner_group);
		return false;
	}
	return true;
}

static bool get_str(DBusMessage *m, const char **s)
{
	DBusError err;

	dbus_error_init(&err);
	if (!dbus_message_get_args(m, &err, DBUS_TYPE_STRING, s, DBUS_TYPE_INVALID)) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "%s", err.message);
		dbus_error_free(&err);
		return false;
	}
	return true;
}

/* ---- net.reactivated.Fprint.Device ---- */

static void m_list(DBusMessage *m)
{
	struct caller c;
	char user[64];
	const char *req;
	DBusMessage *r;
	DBusMessageIter it, arr;
	int i, n = 0;

	if (!get_str(m, &req))
		return;
	if (!get_caller(m, &c)) {
		reply_error(m, ERR "Internal", "Cannot identify the caller");
		return;
	}
	if (!target_user(m, &c, req, user, sizeof(user)))
		return;
	for (i = 0; i < nfingers; i++)
		n += !strcmp(fingers[i].user, user);
	if (!n) {
		reply_error(m, ERR "NoEnrolledPrints", "Failed to discover prints");
		return;
	}
	r = dbus_message_new_method_return(m);
	dbus_message_iter_init_append(r, &it);
	dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &arr);
	for (i = 0; i < NFINGERS; i++) {
		const char *s = finger_names[i];

		if (find_finger(user, i))
			dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &s);
	}
	dbus_message_iter_close_container(&it, &arr);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

/* remove every template of a user's group, then the map entries */
static int delete_all(const char *user, char *why, size_t n)
{
	long gid = user_gid(user, false);
	int rc = 0;

	unpark("delete");
	if (gid >= 0 && count_fingers(user))
		rc = hal_call(why, n, 15000, "remove %ld 0", gid);
	del_user_fingers(user);
	map_save();
	LOG("%s: all prints deleted%s", user, rc ? " (not from the sensor)" : "");
	return rc;
}

static void m_delete_user(DBusMessage *m)
{
	struct caller c;
	char user[64], why[256];
	const char *req;

	if (!get_str(m, &req))
		return;
	if (!get_caller(m, &c)) {
		reply_error(m, ERR "Internal", "Cannot identify the caller");
		return;
	}
	if (!target_user(m, &c, req, user, sizeof(user)))
		return;
	if (!c.owner) {
		reply_error(m, ERR "PermissionDenied", "Not Authorized: net.reactivated.fprint.device.enroll");
		return;
	}
	if (dev.owner[0] && strcmp(dev.owner, dbus_message_get_sender(m))) {
		reply_error(m, ERR "AlreadyInUse", "Device was already claimed");
		return;
	}
	if (dev.action != A_NONE) {
		reply_error(m, ERR "AlreadyInUse", "Another operation is already in progress");
		return;
	}
	if (delete_all(user, why, sizeof(why)))
		reply_error(m, ERR "PrintsNotDeletedFromDevice", "%s", why);
	else
		reply_empty(m);
}

static void m_delete2(DBusMessage *m)
{
	char why[256];

	if (!check_claimed(m) || !check_enroll_perm(m))
		return;
	if (dev.action != A_NONE) {
		reply_error(m, ERR "AlreadyInUse", "Another operation is already in progress");
		return;
	}
	if (delete_all(dev.user, why, sizeof(why)))
		reply_error(m, ERR "PrintsNotDeletedFromDevice", "%s", why);
	else
		reply_empty(m);
}

static void m_delete_finger(DBusMessage *m)
{
	const char *name;
	struct mfinger *f;
	char why[256];
	long gid;
	int idx, rc;

	if (!get_str(m, &name) || !check_claimed(m) || !check_enroll_perm(m))
		return;
	idx = finger_index(name);
	if (idx < 0) {
		reply_error(m, ERR "InvalidFingername", "Invalid finger name");
		return;
	}
	if (dev.action != A_NONE) {
		reply_error(m, ERR "AlreadyInUse", "Another operation is already in progress");
		return;
	}
	f = find_finger(dev.user, idx);
	gid = user_gid(dev.user, false);
	if (!f || gid < 0) {
		reply_error(m, ERR "NoEnrolledPrints", "Fingerprint for finger %s is not enrolled", name);
		return;
	}
	unpark("delete");
	rc = hal_call(why, sizeof(why), 15000, "remove %ld %u", gid, f->fid);
	del_finger(f);
	map_save();
	LOG("%s: %s deleted%s", dev.user, name, rc ? " (not from the sensor)" : "");
	if (rc)
		reply_error(m, ERR "PrintsNotDeletedFromDevice", "%s", why);
	else
		reply_empty(m);
}

static void m_claim(DBusMessage *m)
{
	struct caller c;
	char user[64];
	const char *req;

	if (!get_str(m, &req))
		return;
	if (!get_caller(m, &c)) {
		reply_error(m, ERR "Internal", "Cannot identify the caller");
		return;
	}
	if (dev.owner[0]) {
		reply_error(m, ERR "AlreadyInUse", "Device was already claimed");
		return;
	}
	if (!target_user(m, &c, req, user, sizeof(user)))
		return;
	snprintf(dev.owner, sizeof(dev.owner), "%s", dbus_message_get_sender(m));
	snprintf(dev.user, sizeof(dev.user), "%s", user);
	dev.may_enroll = c.owner;
	dev.caller_root = c.uid == 0;
	dev.action = A_NONE;
	LOG("claimed by %s (uid %u) for %s%s", dev.owner, (unsigned)c.uid, user,
	    c.owner ? ", may enroll" : "");
	reply_empty(m);
}

static void m_release(DBusMessage *m)
{
	if (!check_claimed(m))
		return;
	release_claim("Release");
	reply_empty(m);
}

static void m_verify_start(DBusMessage *m)
{
	const char *name, *sel;
	char why[256];
	long gid;
	int rc;

	if (!get_str(m, &name) || !check_claimed(m))
		return;
	if (dev.action != A_NONE) {
		reply_error(m, ERR "AlreadyInUse", "Verification is already in progress");
		return;
	}
	dev.verify_done = false;
	gid = user_gid(dev.user, false);
	if (gid < 0 || !count_fingers(dev.user)) {
		reply_error(m, ERR "NoEnrolledPrints", "No fingerprints enrolled");
		return;
	}
	dev.finger = -1;
	dev.verify_fid = 0;
	if (*name && strcmp(name, "any")) {
		struct mfinger *f;

		dev.finger = finger_index(name);
		if (dev.finger < 0) {
			reply_error(m, ERR "InvalidFingername", "Invalid finger name");
			return;
		}
		f = find_finger(dev.user, dev.finger);
		if (!f) {
			reply_error(m, ERR "NoEnrolledPrints", "No such print %s", name);
			return;
		}
		dev.verify_fid = f->fid;
	}
	if (dev.held[0] && now_ms() - dev.held_ms > PARK_MS)
		dev.held[0] = 0;	/* too old to belong to this attempt */
	if (dev.parked && dev.hal_running && dev.park_gid == gid && dev.park_fid == dev.verify_fid) {
		/* the same authentication goes on: no new authenticate() in the HAL */
		dev.parked = false;
		LOG("verify takes over the running authentication (parked %llu ms)",
		    (unsigned long long)(now_ms() - dev.park_ms));
	} else {
		unsigned sec;

		unpark("another verify");
		/* a match while parked ended the HAL's authentication: it is held, not lost */
		if (!(dev.held[0] && !strcmp(dev.held, "verify-match") && dev.park_gid == gid &&
		      dev.park_fid == dev.verify_fid)) {
			dev.held[0] = 0;
			rc = hal_call(why, sizeof(why), 10000, "auth %ld %u 0", gid, dev.verify_fid);
			if (rc == 1 && !strncmp(why, "lockout-pin", 11)) {
				reply_error(m, EXT_IFACE ".Error.LockedOut", "pin");
				return;
			}
			if (rc == 1 && sscanf(why, "lockout %u", &sec) == 1) {
				reply_error(m, EXT_IFACE ".Error.LockedOut", "timed %u", sec);
				return;
			}
			if (rc) {
				reply_error(m, ERR "Internal", "%s", why);
				return;
			}
			dev.hal_running = true;
		}
	}
	dev.park_gid = gid;
	dev.park_fid = dev.verify_fid;
	dev.action = A_VERIFY;
	reply_empty(m);
	set_finger_needed(true);
	sel = dev.finger < 0 ? "any" : finger_names[dev.finger];
	{
		DBusMessage *s = dbus_message_new_signal(DEV_PATH, DEV_IFACE, "VerifyFingerSelected");

		dbus_message_append_args(s, DBUS_TYPE_STRING, &sel, DBUS_TYPE_INVALID);
		dbus_connection_send(bus, s, NULL);
		dbus_message_unref(s);
	}
	LOG("verify %s for %s", sel, dev.user);
	if (dev.held[0]) {
		/* the result of a touch made between VerifyStop and this VerifyStart */
		bool match = !strcmp(dev.held, "verify-match");

		LOG("delivering the result held from the gap: %s", dev.held);
		dev.verify_done = true;
		if (match || !dev.hal_running)
			set_finger_needed(false);
		emit_status("VerifyStatus", dev.held, true);
		dev.held[0] = 0;
	}
}

static void m_stop(DBusMessage *m, enum action a)
{
	if (!check_claimed(m))
		return;
	if (dev.action != a) {
		reply_error(m, ERR "NoActionInProgress", "No %s in progress",
			    a == A_VERIFY ? "verification" : "enrollment");
		return;
	}
	if (a == A_VERIFY && dev.hal_running) {
		/* keep the HAL's authentication: a VerifyStart may follow at once */
		dev.action = A_NONE;
		dev.verify_done = false;
		dev.parked = true;
		dev.park_ms = now_ms();
		set_finger_needed(false);
		reply_empty(m);
		return;
	}
	stop_action();
	reply_empty(m);
}

static const char *token_mode(void)
{
	if (!strcmp(cfg.enroll_token, "unsigned"))
		return "unsigned";
	if (!strcmp(cfg.enroll_token, "auto"))
		return "auto";
	return "token";
}

static void m_enroll_start(DBusMessage *m)
{
	const char *name;
	char why[256];
	long gid;
	int idx, rc;

	if (!get_str(m, &name) || !check_claimed(m) || !check_enroll_perm(m))
		return;
	idx = finger_index(name);
	if (idx < 0) {
		reply_error(m, ERR "InvalidFingername", "Invalid finger name");
		return;
	}
	if (dev.action != A_NONE) {
		reply_error(m, ERR "AlreadyInUse", "Another operation is already in progress");
		return;
	}
	unpark("enroll");
	gid = user_gid(dev.user, true);
	if (gid < 0) {
		reply_error(m, ERR "Internal", "Too many users");
		return;
	}
	rc = hal_call(why, sizeof(why), 10000, "enroll %ld %d %s", gid, cfg.enroll_timeout, token_mode());
	if (rc) {
		if (!strncmp(why, "no-token", 8))
			reply_error(m, ERR "PermissionDenied",
				    "Enrollment is locked: unlock it with the gatekeeper PIN first "
				    "(t2-fpctl unlock)");
		else
			reply_error(m, ERR "Internal", "%s", why);
		return;
	}
	dev.action = A_ENROLL;
	dev.hal_running = true;
	dev.finger = idx;
	dev.stages_seen = false;
	reply_empty(m);
	set_finger_needed(true);
	LOG("enroll %s for %s (group %ld)", name, dev.user, gid);
}

static void m_get_property(DBusMessage *m, bool all)
{
	const char *iface = NULL, *prop = NULL;
	DBusError err;
	DBusMessage *r;
	DBusMessageIter it, dict;
	const char *scan = "press", *name = cfg.name;
	dbus_int32_t stages = dev.stages;
	dbus_bool_t present = false, needed = dev.finger_needed;

	dbus_error_init(&err);
	if (all ? !dbus_message_get_args(m, &err, DBUS_TYPE_STRING, &iface, DBUS_TYPE_INVALID)
		: !dbus_message_get_args(m, &err, DBUS_TYPE_STRING, &iface, DBUS_TYPE_STRING, &prop,
					 DBUS_TYPE_INVALID)) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "%s", err.message);
		dbus_error_free(&err);
		return;
	}
	r = dbus_message_new_method_return(m);
	dbus_message_iter_init_append(r, &it);
	if (all) {
		dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &dict);
		if (!strcmp(iface, DEV_IFACE)) {
			append_prop(&dict, "name", DBUS_TYPE_STRING, &name);
			append_prop(&dict, "num-enroll-stages", DBUS_TYPE_INT32, &stages);
			append_prop(&dict, "scan-type", DBUS_TYPE_STRING, &scan);
			append_prop(&dict, "finger-present", DBUS_TYPE_BOOLEAN, &present);
			append_prop(&dict, "finger-needed", DBUS_TYPE_BOOLEAN, &needed);
		}
		dbus_message_iter_close_container(&it, &dict);
	} else if (!strcmp(iface, DEV_IFACE) && !strcmp(prop, "name")) {
		append_variant(&it, DBUS_TYPE_STRING, &name);
	} else if (!strcmp(iface, DEV_IFACE) && !strcmp(prop, "num-enroll-stages")) {
		append_variant(&it, DBUS_TYPE_INT32, &stages);
	} else if (!strcmp(iface, DEV_IFACE) && !strcmp(prop, "scan-type")) {
		append_variant(&it, DBUS_TYPE_STRING, &scan);
	} else if (!strcmp(iface, DEV_IFACE) && !strcmp(prop, "finger-present")) {
		append_variant(&it, DBUS_TYPE_BOOLEAN, &present);
	} else if (!strcmp(iface, DEV_IFACE) && !strcmp(prop, "finger-needed")) {
		append_variant(&it, DBUS_TYPE_BOOLEAN, &needed);
	} else {
		dbus_message_unref(r);
		reply_error(m, DBUS_ERROR_UNKNOWN_PROPERTY, "No such property %s", prop);
		return;
	}
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

/* ---- io.github.Serlk.Titan2.Fprint ---- */

static void hex(const char *s, char *out, size_t n)
{
	size_t i;

	for (i = 0; s[i] && 2 * i + 2 < n; i++)
		snprintf(out + 2 * i, 3, "%02x", (unsigned char)s[i]);
	out[2 * i] = 0;
}

static void m_pin_set(DBusMessage *m)
{
	const char *cur, *pin;
	char hc[260], hn[260], why[256];
	DBusError err;
	long gid;
	int rc;

	dbus_error_init(&err);
	if (!dbus_message_get_args(m, &err, DBUS_TYPE_STRING, &cur, DBUS_TYPE_STRING, &pin,
				   DBUS_TYPE_INVALID)) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "%s", err.message);
		dbus_error_free(&err);
		return;
	}
	if (!check_claimed(m) || !check_enroll_perm(m))
		return;
	if (strlen(cur) > 120 || strlen(pin) > 120) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "PIN too long");
		return;
	}
	gid = user_gid(dev.user, true);
	if (*cur)
		hex(cur, hc, sizeof(hc));
	else
		strcpy(hc, "-");
	hex(pin, hn, sizeof(hn));
	rc = hal_call(why, sizeof(why), 20000, "pin-set %ld %s %s", gid, hc, hn);
	explicit_bzero(hc, sizeof(hc));
	explicit_bzero(hn, sizeof(hn));
	if (rc)
		reply_error(m, ERR "PermissionDenied", "%s", why);
	else
		reply_empty(m);
	LOG("%s: PIN %s", dev.user, rc ? "not set" : "set");
}

static void m_pin_clear(DBusMessage *m)
{
	char why[256];
	long gid;

	if (!check_claimed(m) || !check_enroll_perm(m))
		return;
	gid = user_gid(dev.user, false);
	if (gid >= 0 && hal_call(why, sizeof(why), 10000, "pin-clear %ld", gid)) {
		reply_error(m, ERR "Internal", "%s", why);
		return;
	}
	reply_empty(m);
}

/* one field "key=value" of t2-fpd's status line */
static bool status_field(const char *st, const char *key, char *out, size_t max)
{
	size_t kl = strlen(key);
	const char *p = st;

	while ((p = strstr(p, key))) {
		if ((p == st || p[-1] == ' ') && p[kl] == '=') {
			size_t n = strcspn(p + kl + 1, " ");

			snprintf(out, max, "%.*s", (int)n, p + kl + 1);
			return true;
		}
		p += kl;
	}
	return false;
}

static void m_get_lockout(DBusMessage *m)
{
	char st[600], kind[16] = "none", v[16];
	dbus_uint32_t sec = 0, fails = 0;
	const char *k = kind;
	DBusMessage *r;
	long left;

	if (hal_call(st, sizeof(st), 5000, "status")) {
		reply_error(m, ERR "Internal", "%s", st);
		return;
	}
	status_field(st, "lockout_kind", kind, sizeof(kind));
	if (status_field(st, "lockout", v, sizeof(v)) && (left = strtol(v, NULL, 10)) > 0)
		sec = left;
	if (status_field(st, "fails_since_match", v, sizeof(v)))
		fails = strtoul(v, NULL, 10);
	r = dbus_message_new_method_return(m);
	dbus_message_append_args(r, DBUS_TYPE_STRING, &k, DBUS_TYPE_UINT32, &sec, DBUS_TYPE_UINT32,
				 &fails, DBUS_TYPE_INVALID);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

/* the gatekeeper PIN follows the account password (pam_t2fp.so password) */
static void m_set_user_pin(DBusMessage *m)
{
	const char *req, *cur, *pin, *how;
	char hc[260], hn[260], why[256] = "", user[64];
	dbus_bool_t force;
	struct caller c;
	DBusError err;
	DBusMessage *r;
	bool had;
	long gid;
	int rc;

	dbus_error_init(&err);
	if (!dbus_message_get_args(m, &err, DBUS_TYPE_STRING, &req, DBUS_TYPE_STRING, &cur,
				   DBUS_TYPE_STRING, &pin, DBUS_TYPE_BOOLEAN, &force, DBUS_TYPE_INVALID)) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "%s", err.message);
		dbus_error_free(&err);
		return;
	}
	if (!get_caller(m, &c)) {
		reply_error(m, ERR "Internal", "Cannot identify the caller");
		return;
	}
	snprintf(user, sizeof(user), "%s", *req ? req : c.name);
	if (c.uid != 0 && (strcmp(user, c.name) || force)) {
		reply_error(m, ERR "PermissionDenied", "another user's PIN, or force: root only");
		return;
	}
	if (strlen(cur) > 120 || strlen(pin) > 120 || strlen(pin) < 4) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "the PIN needs 4 to 120 characters");
		return;
	}
	if (!getpwnam(user)) {
		reply_error(m, ERR "Internal", "Unknown user %s", user);
		return;
	}
	gid = user_gid(user, true);
	if (gid < 0) {
		reply_error(m, ERR "Internal", "Too many users");
		return;
	}
	had = !hal_call(why, sizeof(why), 5000, "pin-state %ld", gid) && strstr(why, "pin=1");
	if (*cur)
		hex(cur, hc, sizeof(hc));
	else
		strcpy(hc, "-");
	hex(pin, hn, sizeof(hn));
	how = had ? "changed" : "set";
	rc = (!had || *cur || !force) ? hal_call(why, sizeof(why), 20000, "pin-set %ld %s %s", gid,
						 had ? hc : "-", hn) : 1;
	if (rc == 1 && force && had && strncmp(why, "throttled", 9)) {
		/* already the new one (set by hand before)? then nothing is replaced: same user id */
		if (!hal_call(why, sizeof(why), 20000, "unlock %ld %s 10", gid, hn)) {
			hal_call(NULL, 0, 5000, "lock %ld", gid);
			how = "unchanged";
			rc = 0;
		} else {
			/* the gatekeeper PIN is not the old password: the account password wins */
			LOG("%s: gatekeeper PIN does not match the old password (%s): replacing it", user,
			    *cur ? "it was refused" : "no current password given");
			rc = hal_call(why, sizeof(why), 10000, "pin-clear %ld", gid);
			if (!rc)
				rc = hal_call(why, sizeof(why), 20000, "pin-set %ld - %s", gid, hn);
			how = "replaced";
		}
	}
	explicit_bzero(hc, sizeof(hc));
	explicit_bzero(hn, sizeof(hn));
	LOG("%s: gatekeeper PIN %s", user, rc ? "not changed" : how);
	if (rc) {
		if (!strncmp(why, "wrong-pin", 9) || !strncmp(why, "need-current", 12))
			reply_error(m, EXT_IFACE ".Error.WrongPin", "the current PIN does not match");
		else if (!strncmp(why, "throttled", 9))
			reply_error(m, ERR "PermissionDenied", "Too many attempts: retry later");
		else
			reply_error(m, ERR "Internal", "%s", why);
		return;
	}
	r = dbus_message_new_method_return(m);
	dbus_message_append_args(r, DBUS_TYPE_STRING, &how, DBUS_TYPE_INVALID);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

/* the PIN ends a lockout: t2-fpd restarts its HAL, the failure count lives there */
static void m_reset_lockout(DBusMessage *m)
{
	const char *pin;
	char hp[260], why[256];
	struct caller c;
	DBusError err;
	DBusMessage *r;
	dbus_bool_t restarted;
	long gid;
	int rc;

	dbus_error_init(&err);
	if (!dbus_message_get_args(m, &err, DBUS_TYPE_STRING, &pin, DBUS_TYPE_INVALID)) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "%s", err.message);
		dbus_error_free(&err);
		return;
	}
	if (!get_caller(m, &c)) {
		reply_error(m, ERR "Internal", "Cannot identify the caller");
		return;
	}
	if (strlen(pin) > 120 || !*pin) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "bad PIN");
		return;
	}
	if (dev.action != A_NONE) {
		reply_error(m, ERR "AlreadyInUse", "Another operation is already in progress");
		return;
	}
	gid = user_gid(c.name, false);
	if (gid < 0) {
		reply_error(m, ERR "NoEnrolledPrints", "No fingerprints enrolled");
		return;
	}
	unpark("lockout reset");
	hex(pin, hp, sizeof(hp));
	rc = hal_call(why, sizeof(why), 20000, "unlock %ld %s 10 reset", gid, hp);
	explicit_bzero(hp, sizeof(hp));
	if (rc) {
		LOG("%s: lockout reset refused: %s", c.name, why);
		if (!strncmp(why, "wrong-pin", 9))
			reply_error(m, ERR "PermissionDenied", "Wrong PIN");
		else if (!strncmp(why, "throttled", 9))
			reply_error(m, ERR "PermissionDenied", "Too many attempts: retry in %d ms",
				    atoi(why + 10));
		else if (!strncmp(why, "no-pin", 6))
			reply_error(m, ERR "PermissionDenied", "No PIN set (t2-fpctl pin set)");
		else
			reply_error(m, ERR "Internal", "%s", why);
		return;
	}
	restarted = strstr(why, "restart") != NULL;
	LOG("%s: PIN verified for the lockout reset%s", c.name,
	    restarted ? ": t2-fpd restarts its HAL" : " (nothing to reset)");
	if (!restarted)
		hal_call(NULL, 0, 5000, "lock %ld", gid);
	r = dbus_message_new_method_return(m);
	dbus_message_append_args(r, DBUS_TYPE_BOOLEAN, &restarted, DBUS_TYPE_INVALID);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

static void m_unlock(DBusMessage *m)
{
	const char *pin;
	dbus_uint32_t ttl, got;
	char hp[260], why[256];
	DBusError err;
	DBusMessage *r;
	long gid;
	int rc;

	dbus_error_init(&err);
	if (!dbus_message_get_args(m, &err, DBUS_TYPE_STRING, &pin, DBUS_TYPE_UINT32, &ttl,
				   DBUS_TYPE_INVALID)) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "%s", err.message);
		dbus_error_free(&err);
		return;
	}
	if (!check_claimed(m) || !check_enroll_perm(m))
		return;
	if (dev.action != A_NONE) {
		reply_error(m, ERR "AlreadyInUse", "Another operation is already in progress");
		return;
	}
	if (strlen(pin) > 120 || !*pin) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "bad PIN");
		return;
	}
	gid = user_gid(dev.user, true);
	hex(pin, hp, sizeof(hp));
	rc = hal_call(why, sizeof(why), 20000, "unlock %ld %s %u", gid, hp, ttl ? ttl : (unsigned)cfg.unlock_ttl);
	explicit_bzero(hp, sizeof(hp));
	if (rc) {
		LOG("%s: enroll unlock refused: %s", dev.user, why);
		if (!strncmp(why, "wrong-pin", 9))
			reply_error(m, ERR "PermissionDenied", "Wrong PIN");
		else if (!strncmp(why, "throttled", 9))
			reply_error(m, ERR "PermissionDenied", "Too many attempts: retry in %d ms",
				    atoi(why + 10));
		else if (!strncmp(why, "no-pin", 6))
			reply_error(m, ERR "PermissionDenied", "No PIN set (t2-fpctl pin set)");
		else
			reply_error(m, ERR "Internal", "%s", why);
		return;
	}
	got = strtoul(why, NULL, 10);
	LOG("%s: enrollment unlocked for %u s", dev.user, (unsigned)got);
	r = dbus_message_new_method_return(m);
	dbus_message_append_args(r, DBUS_TYPE_UINT32, &got, DBUS_TYPE_INVALID);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

static void m_lock(DBusMessage *m)
{
	long gid;

	if (!check_claimed(m))
		return;
	gid = user_gid(dev.user, false);
	if (gid >= 0)
		hal_call(NULL, 0, 5000, "lock %ld", gid);
	reply_empty(m);
}

static void m_state(DBusMessage *m)
{
	char reply[128];
	dbus_bool_t pin = false;
	dbus_uint32_t left = 0;
	const char *mode = token_mode();
	DBusMessage *r;
	long gid;

	if (!check_claimed(m))
		return;
	gid = user_gid(dev.user, false);
	if (gid >= 0 && !hal_call(reply, sizeof(reply), 5000, "pin-state %ld", gid)) {
		int p = 0;
		unsigned u = 0;

		sscanf(reply, "pin=%d unlocked=%u", &p, &u);
		pin = p;
		left = u;
	}
	r = dbus_message_new_method_return(m);
	dbus_message_append_args(r, DBUS_TYPE_BOOLEAN, &pin, DBUS_TYPE_UINT32, &left,
				 DBUS_TYPE_STRING, &mode, DBUS_TYPE_INVALID);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

static void m_set_screen(DBusMessage *m)
{
	struct caller c;
	dbus_bool_t on;
	DBusError err;

	dbus_error_init(&err);
	if (!dbus_message_get_args(m, &err, DBUS_TYPE_BOOLEAN, &on, DBUS_TYPE_INVALID)) {
		reply_error(m, DBUS_ERROR_INVALID_ARGS, "%s", err.message);
		dbus_error_free(&err);
		return;
	}
	if (!get_caller(m, &c) || c.uid != 0) {
		reply_error(m, ERR "PermissionDenied", "root only");
		return;
	}
	hal_call(NULL, 0, 5000, "screen %d", on ? 1 : 0);
	reply_empty(m);
}

/* ---- HAL events -> fprintd statuses ---- */

static const char *acquired_status(int info, bool enroll)
{
	switch (info) {
	case 1: return enroll ? "enroll-finger-not-centered" : "verify-finger-not-centered";
	case 2: return enroll ? "enroll-retry-scan" : "verify-retry-scan";
	case 3: return enroll ? "enroll-remove-and-retry" : "verify-remove-and-retry";
	case 4: case 5: return enroll ? "enroll-swipe-too-short" : "verify-swipe-too-short";
	default: return NULL;	/* good, detected, vendor codes: no message */
	}
}

static void enroll_done(uint32_t gid, uint32_t fid)
{
	struct mfinger *old = find_finger(dev.user, dev.finger), *dup = find_fid(dev.user, fid);
	uint32_t oldfid = old ? old->fid : 0;

	(void)gid;
	if (dup && dup != old) {
		emit_status("EnrollStatus", "enroll-duplicate", true);
		return;
	}
	if (old)
		old->fid = fid;
	else if (nfingers < MAX_FINGERS) {
		snprintf(fingers[nfingers].user, sizeof(fingers[0].user), "%s", dev.user);
		fingers[nfingers].finger = dev.finger;
		fingers[nfingers++].fid = fid;
	}
	map_save();
	LOG("%s: %s = template %u", dev.user, finger_names[dev.finger], fid);
	emit_status("EnrollStatus", "enroll-completed", true);
	if (oldfid && oldfid != fid)
		hal_call(NULL, 0, 15000, "remove %ld %u", user_gid(dev.user, false), oldfid);
}

static void process_event(char *l)
{
	unsigned a, b, c;
	int v;

	bool verifying = dev.action == A_VERIFY || dev.parked;
	bool live = dev.action == A_VERIFY && !dev.verify_done;	/* a client waits for a result */
	char res[32];
	int n, acq;

	if (!dev.hal_running)
		return;
	if (verifying && sscanf(l, "ev touch %d %31s %d %u", &n, res, &acq, &b) == 4) {
		const char *st = NULL;

		if (!strcmp(res, "match")) {
			/* the HAL's authentication is over; a wrong finger is a no-match, done */
			bool match = dev.verify_fid ? b == dev.verify_fid
				   : (find_fid(dev.user, b) != NULL || dev.park_gid == user_gid(dev.user, false));

			dev.hal_running = false;
			set_finger_needed(false);
			st = match ? "verify-match" : "verify-no-match";
		} else if (!strcmp(res, "fail")) {
			st = "verify-no-match";	/* the HAL keeps authenticating */
		} else if (live) {
			/* no verdict: a hint, the verify goes on */
			const char *h = acquired_status(acq, false);

			emit_status("VerifyStatus", h ? h : "verify-retry-scan", false);
			return;
		} else {
			return;
		}
		LOG("touch %d: %s (acquired %d)%s", n, st, acq, live ? "" : ", held: no verify waiting");
		if (live) {
			dev.verify_done = true;
			emit_status("VerifyStatus", st, true);
		} else {
			snprintf(dev.held, sizeof(dev.held), "%s", st);
			dev.held_ms = now_ms();
		}
		if (!dev.hal_running)
			dev.parked = false;
	} else if (verifying && sscanf(l, "ev auth-end %31s %d", res, &v) == 2) {
		bool perm = !strcmp(res, "lockout-pin");

		if (perm || !strcmp(res, "lockout")) {
			dev.hal_running = false;
			dev.parked = false;
			dev.held[0] = 0;
			set_finger_needed(false);
			emit_lockout(perm ? "pin" : "timed", perm ? 0 : v);
			if (live) {
				dev.verify_done = true;
				emit_status("VerifyStatus", "verify-unknown-error", true);
			}
		}
		/* match: handled with its touch; error: by "ev error"; cancel: ours */
	} else if (dev.action == A_ENROLL && sscanf(l, "ev acquired %d", &v) == 1) {
		const char *s = acquired_status(v, true);

		if (s)
			emit_status("EnrollStatus", s, false);
	} else if (dev.action == A_ENROLL && sscanf(l, "ev enrolling %u %u %u", &a, &b, &c) == 3) {
		if (!dev.stages_seen) {
			dbus_int32_t s = c + 1;

			dev.stages_seen = true;
			if (s != dev.stages) {
				dev.stages = s;
				props_changed("num-enroll-stages", DBUS_TYPE_INT32, &s);
			}
		}
		if (c) {
			emit_status("EnrollStatus", "enroll-stage-passed", false);
		} else {
			dev.hal_running = false;
			set_finger_needed(false);
			emit_status("EnrollStatus", "enroll-stage-passed", false);
			enroll_done(a, b);
		}
	} else if (sscanf(l, "ev error %d", &v) == 1) {
		const char *s;

		if (v == E_CANCELED && !dev.hal_running)
			return;
		if (v == E_LOCKOUT && (dev.action == A_VERIFY || dev.parked))
			return;		/* "ev auth-end lockout" follows and reports it */
		dev.hal_running = false;
		dev.parked = false;
		set_finger_needed(false);
		if (dev.action == A_VERIFY && dev.verify_done) {
			return;		/* reported already; VerifyStop will find the HAL idle */
		} else if (dev.action == A_VERIFY) {
			dev.verify_done = true;
			s = v == E_HW_UNAVAILABLE ? "verify-disconnected" : "verify-unknown-error";
			if (v == E_LOCKOUT)
				LOG("sensor locked out after too many failures");
			emit_status("VerifyStatus", s, true);
		} else if (dev.action == A_ENROLL) {
			s = v == E_NO_SPACE ? "enroll-data-full"
			  : v == E_HW_UNAVAILABLE ? "enroll-disconnected"
			  : v == E_TIMEOUT || v == E_UNABLE_TO_PROCESS ? "enroll-failed"
			  : "enroll-unknown-error";
			emit_status("EnrollStatus", s, true);
		}
	}
}

static void process_events(void)
{
	char line[600];
	int i;

	/* events that arrived without a pending call */
	while (hal_fd >= 0) {
		if (!memchr(hbuf, '\n', hlen)) {
			struct pollfd pf = { .fd = hal_fd, .events = POLLIN };
			ssize_t n;

			if (poll(&pf, 1, 0) <= 0)
				break;
			n = read(hal_fd, hbuf + hlen, sizeof(hbuf) - 1 - hlen);
			if (n <= 0) {
				hal_lost();
				break;
			}
			hlen += n;
			continue;
		}
		if (hal_line(line, sizeof(line), 0) == 1 && !strncmp(line, "ev ", 3))
			queue_event(line);
	}
	for (i = 0; i < nev; i++) {
		char *l = evq[i];

		evq[i] = NULL;
		process_event(l);
		free(l);
	}
	nev = 0;
}

/* ---- introspection ---- */

static const char x_head[] =
	"<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n"
	" \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n<node>\n"
	" <interface name=\"org.freedesktop.DBus.Introspectable\">\n"
	"  <method name=\"Introspect\"><arg type=\"s\" direction=\"out\"/></method>\n </interface>\n"
	" <interface name=\"org.freedesktop.DBus.Peer\">\n"
	"  <method name=\"Ping\"/><method name=\"GetMachineId\"><arg type=\"s\" direction=\"out\"/></method>\n"
	" </interface>\n";
static const char x_props[] =
	" <interface name=\"org.freedesktop.DBus.Properties\">\n"
	"  <method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"out\"/></method>\n"
	"  <method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"out\"/></method>\n"
	"  <method name=\"Set\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"in\"/></method>\n"
	"  <signal name=\"PropertiesChanged\"><arg type=\"s\"/><arg type=\"a{sv}\"/><arg type=\"as\"/></signal>\n"
	" </interface>\n";
static const char x_mgr[] =
	" <interface name=\"" MGR_IFACE "\">\n"
	"  <method name=\"GetDevices\"><arg type=\"ao\" name=\"devices\" direction=\"out\"/></method>\n"
	"  <method name=\"GetDefaultDevice\"><arg type=\"o\" name=\"device\" direction=\"out\"/></method>\n"
	" </interface>\n";
static const char x_dev[] =
	" <interface name=\"" DEV_IFACE "\">\n"
	"  <method name=\"ListEnrolledFingers\"><arg type=\"s\" name=\"username\" direction=\"in\"/><arg type=\"as\" name=\"enrolled_fingers\" direction=\"out\"/></method>\n"
	"  <method name=\"DeleteEnrolledFingers\"><arg type=\"s\" name=\"username\" direction=\"in\"/></method>\n"
	"  <method name=\"DeleteEnrolledFingers2\"/>\n"
	"  <method name=\"DeleteEnrolledFinger\"><arg type=\"s\" name=\"finger_name\" direction=\"in\"/></method>\n"
	"  <method name=\"Claim\"><arg type=\"s\" name=\"username\" direction=\"in\"/></method>\n"
	"  <method name=\"Release\"/>\n"
	"  <method name=\"VerifyStart\"><arg type=\"s\" name=\"finger_name\" direction=\"in\"/></method>\n"
	"  <method name=\"VerifyStop\"/>\n"
	"  <signal name=\"VerifyFingerSelected\"><arg type=\"s\" name=\"finger_name\"/></signal>\n"
	"  <signal name=\"VerifyStatus\"><arg type=\"s\" name=\"result\"/><arg type=\"b\" name=\"done\"/></signal>\n"
	"  <method name=\"EnrollStart\"><arg type=\"s\" name=\"finger_name\" direction=\"in\"/></method>\n"
	"  <method name=\"EnrollStop\"/>\n"
	"  <signal name=\"EnrollStatus\"><arg type=\"s\" name=\"result\"/><arg type=\"b\" name=\"done\"/></signal>\n"
	"  <property name=\"name\" type=\"s\" access=\"read\"/>\n"
	"  <property name=\"num-enroll-stages\" type=\"i\" access=\"read\"/>\n"
	"  <property name=\"scan-type\" type=\"s\" access=\"read\"/>\n"
	"  <property name=\"finger-present\" type=\"b\" access=\"read\"/>\n"
	"  <property name=\"finger-needed\" type=\"b\" access=\"read\"/>\n"
	" </interface>\n"
	" <interface name=\"" EXT_IFACE "\">\n"
	"  <method name=\"PinSet\"><arg type=\"s\" name=\"current_pin\" direction=\"in\"/><arg type=\"s\" name=\"new_pin\" direction=\"in\"/></method>\n"
	"  <method name=\"PinClear\"/>\n"
	"  <method name=\"EnrollUnlock\"><arg type=\"s\" name=\"pin\" direction=\"in\"/><arg type=\"u\" name=\"ttl\" direction=\"in\"/><arg type=\"u\" name=\"seconds\" direction=\"out\"/></method>\n"
	"  <method name=\"EnrollLock\"/>\n"
	"  <signal name=\"Lockout\"><arg type=\"s\" name=\"kind\"/><arg type=\"u\" name=\"seconds\"/></signal>\n"
	"  <method name=\"ResetLockout\"><arg type=\"s\" name=\"pin\" direction=\"in\"/><arg type=\"b\" name=\"restarted\" direction=\"out\"/></method>\n"
	"  <method name=\"GetLockout\"><arg type=\"s\" name=\"kind\" direction=\"out\"/><arg type=\"u\" name=\"seconds\" direction=\"out\"/><arg type=\"u\" name=\"fails_since_match\" direction=\"out\"/></method>\n"
	"  <method name=\"SetUserPin\"><arg type=\"s\" name=\"user\" direction=\"in\"/><arg type=\"s\" name=\"current\" direction=\"in\"/><arg type=\"s\" name=\"new\" direction=\"in\"/><arg type=\"b\" name=\"force\" direction=\"in\"/><arg type=\"s\" name=\"how\" direction=\"out\"/></method>\n"
	"  <method name=\"GetEnrollState\"><arg type=\"b\" name=\"pin_set\" direction=\"out\"/><arg type=\"u\" name=\"unlocked_seconds\" direction=\"out\"/><arg type=\"s\" name=\"token_mode\" direction=\"out\"/></method>\n"
	"  <method name=\"SetScreen\"><arg type=\"b\" name=\"on\" direction=\"in\"/></method>\n"
	" </interface>\n";

static void m_introspect(DBusMessage *m, const char *path)
{
	char xml[8192];
	const char *child = NULL, *x = xml;
	DBusMessage *r;
	size_t o;

	o = snprintf(xml, sizeof(xml), "%s", x_head);
	if (!strcmp(path, MGR_PATH))
		o += snprintf(xml + o, sizeof(xml) - o, "%s%s", x_props, x_mgr);
	else if (!strcmp(path, DEV_PATH))
		o += snprintf(xml + o, sizeof(xml) - o, "%s%s", x_props, x_dev);
	else if (!strcmp(path, "/"))
		child = "net";
	else if (!strcmp(path, "/net"))
		child = "reactivated";
	else if (!strcmp(path, "/net/reactivated"))
		child = "Fprint";
	else if (!strcmp(path, "/net/reactivated/Fprint"))
		o += snprintf(xml + o, sizeof(xml) - o, " <node name=\"Manager\"/>\n <node name=\"Device\"/>\n");
	else if (!strcmp(path, "/net/reactivated/Fprint/Device"))
		child = "0";
	if (child)
		o += snprintf(xml + o, sizeof(xml) - o, " <node name=\"%s\"/>\n", child);
	snprintf(xml + o, sizeof(xml) - o, "</node>\n");
	r = dbus_message_new_method_return(m);
	dbus_message_append_args(r, DBUS_TYPE_STRING, &x, DBUS_TYPE_INVALID);
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

static void m_devices(DBusMessage *m, bool one)
{
	DBusMessage *r = dbus_message_new_method_return(m);
	const char *p = DEV_PATH;

	if (one) {
		dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID);
	} else {
		const char **arr = &p;

		dbus_message_append_args(r, DBUS_TYPE_ARRAY, DBUS_TYPE_OBJECT_PATH, &arr, 1,
					 DBUS_TYPE_INVALID);
	}
	dbus_connection_send(bus, r, NULL);
	dbus_message_unref(r);
}

static DBusHandlerResult filter(DBusConnection *c, DBusMessage *m, void *u)
{
	const char *path = dbus_message_get_path(m), *iface = dbus_message_get_interface(m);
	const char *mem = dbus_message_get_member(m);

	(void)c;
	(void)u;
	if (dbus_message_is_signal(m, DBUS_INTERFACE_DBUS, "NameOwnerChanged")) {
		const char *name, *old, *new;

		if (dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_STRING, &old,
					  DBUS_TYPE_STRING, &new, DBUS_TYPE_INVALID) &&
		    !*new && dev.owner[0] && !strcmp(name, dev.owner))
			release_claim("claimer left the bus");
		return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
	}
	if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL || !path || !mem)
		return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
#define IS(i, n) ((!iface || !strcmp(iface, i)) && !strcmp(mem, n))
	if (IS(DBUS_INTERFACE_INTROSPECTABLE, "Introspect")) {
		m_introspect(m, path);
		return DBUS_HANDLER_RESULT_HANDLED;
	}
	if (IS("org.freedesktop.DBus.Peer", "Ping")) {
		reply_empty(m);
		return DBUS_HANDLER_RESULT_HANDLED;
	}
	if (!strcmp(path, MGR_PATH)) {
		if (IS(MGR_IFACE, "GetDevices"))
			m_devices(m, false);
		else if (IS(MGR_IFACE, "GetDefaultDevice"))
			m_devices(m, true);
		else if (IS(DBUS_INTERFACE_PROPERTIES, "GetAll")) {
			DBusMessage *r = dbus_message_new_method_return(m);
			DBusMessageIter it, d;

			dbus_message_iter_init_append(r, &it);
			dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
			dbus_message_iter_close_container(&it, &d);
			dbus_connection_send(bus, r, NULL);
			dbus_message_unref(r);
		} else
			reply_error(m, DBUS_ERROR_UNKNOWN_METHOD, "Unknown method %s", mem);
		return DBUS_HANDLER_RESULT_HANDLED;
	}
	if (strcmp(path, DEV_PATH)) {
		reply_error(m, DBUS_ERROR_UNKNOWN_OBJECT, "No such object %s", path);
		return DBUS_HANDLER_RESULT_HANDLED;
	}
	if (IS(DEV_IFACE, "ListEnrolledFingers")) m_list(m);
	else if (IS(DEV_IFACE, "DeleteEnrolledFingers")) m_delete_user(m);
	else if (IS(DEV_IFACE, "DeleteEnrolledFingers2")) m_delete2(m);
	else if (IS(DEV_IFACE, "DeleteEnrolledFinger")) m_delete_finger(m);
	else if (IS(DEV_IFACE, "Claim")) m_claim(m);
	else if (IS(DEV_IFACE, "Release")) m_release(m);
	else if (IS(DEV_IFACE, "VerifyStart")) m_verify_start(m);
	else if (IS(DEV_IFACE, "VerifyStop")) m_stop(m, A_VERIFY);
	else if (IS(DEV_IFACE, "EnrollStart")) m_enroll_start(m);
	else if (IS(DEV_IFACE, "EnrollStop")) m_stop(m, A_ENROLL);
	else if (IS(DBUS_INTERFACE_PROPERTIES, "Get")) m_get_property(m, false);
	else if (IS(DBUS_INTERFACE_PROPERTIES, "GetAll")) m_get_property(m, true);
	else if (IS(DBUS_INTERFACE_PROPERTIES, "Set"))
		reply_error(m, DBUS_ERROR_PROPERTY_READ_ONLY, "Properties are read-only");
	else if (IS(EXT_IFACE, "PinSet")) m_pin_set(m);
	else if (IS(EXT_IFACE, "PinClear")) m_pin_clear(m);
	else if (IS(EXT_IFACE, "EnrollUnlock")) m_unlock(m);
	else if (IS(EXT_IFACE, "ResetLockout")) m_reset_lockout(m);
	else if (IS(EXT_IFACE, "GetLockout")) m_get_lockout(m);
	else if (IS(EXT_IFACE, "SetUserPin")) m_set_user_pin(m);
	else if (IS(EXT_IFACE, "EnrollLock")) m_lock(m);
	else if (IS(EXT_IFACE, "GetEnrollState")) m_state(m);
	else if (IS(EXT_IFACE, "SetScreen")) m_set_screen(m);
	else
		reply_error(m, DBUS_ERROR_UNKNOWN_METHOD, "Unknown method %s", mem);
#undef IS
	return DBUS_HANDLER_RESULT_HANDLED;
}

/* ---- config, main ---- */

static void load_config(void)
{
	FILE *f = fopen(cfg.conf, "r");
	char line[512], k[64], v[256];

	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		char *h = strchr(line, '#');

		if (h)
			*h = 0;
		if (sscanf(line, " %63[^= ] = %255[^\n]", k, v) != 2)
			continue;
		for (h = v + strlen(v); h > v && (h[-1] == ' ' || h[-1] == '\t'); h--)
			h[-1] = 0;
#define S(key, field) else if (!strcmp(k, key)) snprintf(cfg.field, sizeof(cfg.field), "%s", v)
#define I(key, field) else if (!strcmp(k, key)) cfg.field = atoi(v)
		if (0) ;
		S("owner_group", owner_group);
		S("enroll_token", enroll_token);
		S("map", map);
		S("hal_socket", hal_socket);
		S("device_name", name);
		I("enroll_timeout", enroll_timeout);
		I("enroll_stages", enroll_stages);
		I("unlock_ttl", unlock_ttl);
#undef S
#undef I
	}
	fclose(f);
}

int main(int argc, char **argv)
{
	DBusError err;
	bool session = false;
	int i, rc;

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-c") && i + 1 < argc)
			snprintf(cfg.conf, sizeof(cfg.conf), "%s", argv[++i]);
		else if (!strcmp(argv[i], "--session"))
			session = true;
	}
	load_config();
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-s") && i + 1 < argc)
			snprintf(cfg.hal_socket, sizeof(cfg.hal_socket), "%s", argv[++i]);
		else if (!strcmp(argv[i], "-m") && i + 1 < argc)
			snprintf(cfg.map, sizeof(cfg.map), "%s", argv[++i]);
	}
	dev.stages = cfg.enroll_stages;
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	map_load();

	dbus_error_init(&err);
	bus = dbus_bus_get(session ? DBUS_BUS_SESSION : DBUS_BUS_SYSTEM, &err);
	if (!bus) {
		LOG("D-Bus: %s", err.message);
		return 1;
	}
	dbus_connection_set_exit_on_disconnect(bus, TRUE);
	rc = dbus_bus_request_name(bus, BUS_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE, &err);
	if (rc != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
		LOG("cannot own %s: %s", BUS_NAME, dbus_error_is_set(&err) ? err.message : "taken");
		return 1;
	}
	dbus_bus_add_match(bus, "type='signal',sender='org.freedesktop.DBus',"
			   "interface='org.freedesktop.DBus',member='NameOwnerChanged'", NULL);
	dbus_connection_add_filter(bus, filter, NULL, NULL);
	LOG("%s on the %s bus, %d users / %d prints in %s, enroll token: %s, owner group %s",
	    BUS_NAME, session ? "session" : "system", nusers, nfingers, cfg.map, cfg.enroll_token,
	    cfg.owner_group);

	for (;;) {
		struct pollfd pf[2];
		int n = 0, fd;

		hal_connect();
		while (dbus_connection_dispatch(bus) == DBUS_DISPATCH_DATA_REMAINS)
			;
		process_events();
		if (dev.parked && now_ms() - dev.park_ms > PARK_MS)
			unpark("no VerifyStart within 3 s");
		dbus_connection_flush(bus);
		if (!dbus_connection_get_unix_fd(bus, &fd))
			return 1;
		pf[n].fd = fd;
		pf[n++].events = POLLIN;
		if (hal_fd >= 0) {
			pf[n].fd = hal_fd;
			pf[n++].events = POLLIN;
		}
		if (poll(pf, n, 1000) < 0 && errno != EINTR)
			return 1;
		if (pf[0].revents)
			dbus_connection_read_write(bus, 0);
		if (!dbus_connection_get_is_connected(bus))
			return 1;
	}
}
