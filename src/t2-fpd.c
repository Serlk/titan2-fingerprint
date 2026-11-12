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
 *   t2-fpd [-F] [-r root] [-l fp-hal] [-G gk-hal] [-d datadir-fmt] [-k keydir]
 *          [-s socket] [-P powerd-socket|''] [-S screen-sysfs|''] [-n comm]
 *          [-u uid] [-g gid] [-x groups] [-A uid] [-T token-ttl-max] [-D]
 *   -F   simulated HAL (fake_hal.c) for D-Bus/PAM tests without the TEE
 *   -d   template store per group, printf format with the gid
 *        (default /data/vendor_de/%u/fpdata, as Android's /data/vendor_de/<user>/fpdata)
 *   -P   t2-powerd socket to take the panel state from ("subscribe" stream,
 *        "event screen on|off"); '' = none (screen assumed on, or "screen 0|1"
 *        on our socket)
 *   -u/-g/-x  drop to this uid/gid/supplementary groups (names or numbers)
 *        when started as root (defaults 1000/1000/input)
 *   -A   also accept clients with this uid (default: root only)
 *
 * Socket protocol (lines; replies "ok ..." / "err CODE text", events "ev ..."
 * go to the client that started the running operation):
 *   status                       ok mode=real|fake group=G screen=0|1 op=none|enroll|auth
 *   enumerate GID                ok complete|timeout FID...
 *   remove GID FID               ok | err (FID 0 = the whole group)
 *   enroll GID TIMEOUT token|unsigned|auto   ok, then ev acquired/enrolling/error
 *   auth GID [FID]               ok, then ev acquired/authenticated/error (FID: -F hint)
 *   cancel                       ok
 *   pin-set GID HEXCUR|- HEXNEW  pin-clear GID   pin-state GID (ok pin=0|1 unlocked=SEC)
 *   unlock GID HEXPIN TTL        gatekeeper verify against a fresh pre_enroll challenge,
 *                                token kept in memory only, TTL seconds: err wrong-pin |
 *                                throttled MS | no-pin
 *   lock GID                     drop the token (post_enroll)
 *   screen 0|1                   panel state from another source
 *   fake-touch good|bad|partial|FID   fake-auto 0|1   (-F only)
 * Events: ev acquired INFO | ev enrolling GID FID REMAINING | ev authenticated GID FID |
 *         ev error CODE | ev removed GID FID REMAINING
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
} cfg = {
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
	struct {
		bool valid;
		unsigned gid;
		hw_auth_token_t hat;
		uint64_t expires_ms;
	} tok;
} st = { .owner = -1, .cur_gid = -1, .screen_on = true, .powerd_fd = -1 };

#define LOG(...) do { printf("t2-fpd: " __VA_ARGS__); putchar('\n'); } while (0)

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

static void screen_report(void)
{
	int rc;

	if (st.cur_gid < 0 || !cfg.screen[0])
		return;
	rc = t2_screen_write(cfg.screen, st.screen_on);
	if (rc) {
		if (!st.screen_known_fail)
			LOG("screen %d -> %s: %s", st.screen_on, cfg.screen, strerror(-rc));
		st.screen_known_fail = true;
	} else {
		st.screen_known_fail = false;
		LOG("screen %s reported to the driver", st.screen_on ? "on" : "off");
	}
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

/* an asynchronous HAL message: update the operation, forward to its owner */
static void dispatch(const fingerprint_msg_t *m)
{
	int ci = st.owner;

	switch (m->type) {
	case FINGERPRINT_ERROR:
		if (m->data.error == FINGERPRINT_ERROR_CANCELED && st.cancel_pending > 0) {
			st.cancel_pending--;
			return;
		}
		LOG("hal error %d (%s) during %s", m->data.error, t2_err_name(m->data.error),
		    op_names[st.op]);
		csend(ci, "ev error %d", m->data.error);
		if (st.op == OP_ENROLL && st.unsigned_pending) {
			dev->post_enroll(dev);
			st.unsigned_pending = false;
		}
		st.op = OP_NONE;
		st.owner = -1;
		if (m->data.error == FINGERPRINT_ERROR_HW_UNAVAILABLE)
			st.hal_lost = true;
		break;
	case FINGERPRINT_ACQUIRED:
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
		if (m->data.authenticated.finger.fid) {
			st.op = OP_NONE;	/* a match ends authenticate() */
			st.owner = -1;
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

static void cmd_auth(int ci, unsigned gid)
{
	int rc;

	if (st.op != OP_NONE) {
		csend(ci, "err busy %s", op_names[st.op]);
		return;
	}
	if (use_group(gid)) {
		csend(ci, "err hal set_active_group failed");
		return;
	}
	rc = dev->authenticate(dev, 0, gid);
	LOG("authenticate(gid %u) = %d", gid, rc);
	hal_result(rc);
	if (rc) {
		csend(ci, "err hal authenticate %d", rc);
		return;
	}
	st.op = OP_AUTH;
	st.owner = ci;
	csend(ci, "ok");
}

static void cmd_cancel(int ci)
{
	if (st.op != OP_NONE) {
		int rc = dev->cancel(dev);

		LOG("cancel %s = %d", op_names[st.op], rc);
		st.cancel_pending++;
		if (st.op == OP_ENROLL && st.unsigned_pending) {
			dev->post_enroll(dev);
			st.unsigned_pending = false;
		}
		st.op = OP_NONE;
		st.owner = -1;
	}
	csend(ci, "ok");
}

static void cmd_unlock(int ci, unsigned gid, const char *hex, unsigned ttl)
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
		csend(ci, "ok mode=%s group=%ld screen=%d op=%s", cfg.fake ? "fake" : "real",
		      st.cur_gid, st.screen_on, op_names[st.op]);
	} else if (!strcmp(argv[0], "enumerate") && argc == 2) {
		cmd_enumerate(ci, A(1));
	} else if (!strcmp(argv[0], "remove") && argc == 3) {
		if (st.op != OP_NONE)
			csend(ci, "err busy %s", op_names[st.op]);
		else
			cmd_remove(ci, A(1), A(2));
	} else if (!strcmp(argv[0], "enroll") && argc == 4) {
		cmd_enroll(ci, A(1), A(2), argv[3]);
	} else if (!strcmp(argv[0], "auth") && (argc == 2 || argc == 3)) {
		/* the optional FID (the finger the user is asked for) only steers the fake HAL */
		if (cfg.fake)
			fake_hal_expect(argc == 3 ? A(2) : 0);
		cmd_auth(ci, A(1));
	} else if (!strcmp(argv[0], "cancel")) {
		cmd_cancel(ci);
	} else if (!strcmp(argv[0], "unlock") && argc == 4) {
		cmd_unlock(ci, A(1), argv[2], A(3));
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
		st.screen_on = A(1) != 0;
		screen_report();
		csend(ci, "ok");
	} else if (cfg.fake && !strcmp(argv[0], "fake-touch") && argc == 2) {
		fake_hal_touch(argv[1]);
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
		if (!strcmp(buf, "event screen on") || !strcmp(buf, "event screen off")) {
			bool on = !strcmp(buf, "event screen on");

			if (on != st.screen_on) {
				st.screen_on = on;
				screen_report();
			}
		}
		len -= nl - buf + 1;
		memmove(buf, nl + 1, len);
	}
	if (len >= sizeof(buf) - 1)
		len = 0;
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
		"              [-u uid] [-g gid] [-x groups] [-A uid] [-T ttl-max] [-D]\n");
	exit(2);
}

int main(int argc, char **argv)
{
	struct hw_device_t *hw = NULL;
	int opt, lfd, i, rc;

	t2_prog = "t2-fpd";
	if (getenv("T2_VENDOR_ROOT"))
		cfg.root = getenv("T2_VENDOR_ROOT");
	while ((opt = getopt(argc, argv, "Fr:l:G:d:k:s:P:S:n:u:g:x:A:T:Dh")) != -1) {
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
		default: usage();
		}
	}
	if (!strstr(cfg.datadir, "%u")) {
		fprintf(stderr, "t2-fpd: -d needs a %%u for the group id\n");
		return 2;
	}
	if (cfg.ttl_max < 10)
		cfg.ttl_max = 10;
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
	rc = dev->set_notify(dev, notify);
	if (rc)
		LOG("set_notify: %d", rc);
	if (use_group(0))
		return EXIT_HAL_LOST;
	LOG("authenticator id %#llx", (unsigned long long)dev->get_authenticator_id(dev));

	lfd = listen_sock();
	if (lfd < 0) {
		LOG("cannot listen on %s: %s", cfg.sock, strerror(-lfd));
		return 1;
	}
	LOG("ready on %s", cfg.sock);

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
		if (poll(pf, n, 1000) < 0 && errno != EINTR)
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
		if (st.tok.valid && t2_now_ms() >= st.tok.expires_ms && st.op != OP_ENROLL)
			drop_token("expired");
		if (st.hal_lost) {
			LOG("HAL lost: exiting (%d) for a restart", EXIT_HAL_LOST);
			return EXIT_HAL_LOST;
		}
	}
	return 1;
}
