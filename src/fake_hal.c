// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * fake_hal: a simulated fingerprint_device_t + gatekeeper_device_t for
 * `t2-fpd --fake-hal` — the D-Bus / PAM path can be tested on the PC and in
 * the qemu bench, where the fake TEE cannot answer the real TA.
 *
 * Behaviour (legacy HAL 2.x semantics as the AOSP service expects them):
 *  - notify() is called from a worker thread for touches, synchronously for
 *    enumerate/remove;
 *  - enroll() checks the token: challenge must be the pending pre_enroll one
 *    and the HMAC non-zero (gatekeeper-signed), unless T2_FAKE_ACCEPT_UNSIGNED=1
 *    — a rejected token gives ERROR UNABLE_TO_PROCESS like a TA refusing it;
 *  - T2_FAKE_STAGES (default 6) touches per enrollment;
 *  - touches: queued by fake_hal_touch("good"|"bad"|"partial"|"<fid>"); with
 *    auto mode on (default, T2_FAKE_AUTO=0 to disable) a "good" touch happens
 *    every T2_FAKE_TOUCH_MS (default 400) while an operation waits;
 *  - authenticate: good -> AUTHENTICATED with the group's first template (or
 *    the one t2-fpd names with "auth GID FID", i.e. the finger the user was asked for),
 *    bad -> AUTHENTICATED fid 0 and keeps listening (as the real HAL does). One touch is
 *    one ACQUIRED and one AUTHENTICATED, as the HAL reports a touch after its own rescans:
 *    rgood = 2 rescans then a match, rbad = 5 rescans then fid 0, lowq = INSUFFICIENT then
 *    fid 0, toofast = TOO_FAST alone, notfinger = GOOD alone (no verdict). With
 *    T2_FAKE_HAL_LOG=1 each touch prints the HAL's per-touch lines (device event, rescans)
 *    to stderr, in the HAL's tag, for the PC dry runs of the test scripts;
 *  - T2_FAKE_LOCKOUT=1: the HAL's lockout as t2-fpd.c describes it.
 *    A count of AUTHENTICATED fid 0 while not locked (in this process only), reset by a match
 *    while not locked; at every 5th the flag and a type-7 message (int at +8: 0 timed with
 *    the u64 duration T2_FAKE_LOCKOUT_MS, default 30000, at +0x10; 1 permanent at 20); a
 *    timed lock ends after the duration with kind 2 (cleared), the count stays. Results go
 *    on while locked and are not counted. T2_FAKE_LOCKOUT_FIRST=1 (or fake_hal_lockout_first)
 *    sends the lockout message before the verdict that caused it;
 *  - templates persist in <store_path>/fake-templates;
 *  - gatekeeper: the "handle" is a tagged FNV hash of the PIN (fake only).
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <endian.h>
#include <sys/random.h>

#include "t2-fphal.h"
#include "fake_hal.h"

#define MAX_TPL 16
#define MAX_Q 32

enum op { OP_NONE, OP_ENROLL, OP_AUTH };

static struct {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	fingerprint_notify_t notify;
	uint32_t gid;
	char store[512];
	uint32_t tpl[MAX_TPL];
	int ntpl;
	uint64_t challenge;
	enum op op;
	int remaining;
	uint32_t enroll_fid;
	char queue[MAX_Q][16];
	int qh, qt;
	bool autotouch;
	int touch_ms, stages;
	bool accept_unsigned;
	uint32_t expect;	/* fid a "good" touch matches (verify of a named finger) */
	bool hal_log, lockout_sim, lockout_first;
	int fails;		/* the HAL's failure count (lockout simulation) */
	bool locked;
	int lock_gen;
	unsigned lockout_ms;
} F = { .mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER };

static fingerprint_device_t fdev;
static gatekeeper_device_t gdev;

static uint64_t rnd64(void)
{
	uint64_t v = 0;

	if (getrandom(&v, sizeof(v), 0) != sizeof(v))
		v = (uint64_t)time(NULL) * 2654435761u ^ (uint64_t)getpid();
	return v;
}

static void tpl_load(void)
{
	char path[600];
	FILE *f;
	unsigned v;

	F.ntpl = 0;
	snprintf(path, sizeof(path), "%s/fake-templates", F.store);
	f = fopen(path, "r");
	if (!f)
		return;
	while (F.ntpl < MAX_TPL && fscanf(f, "%u", &v) == 1)
		F.tpl[F.ntpl++] = v;
	fclose(f);
}

static void tpl_save(void)
{
	char path[600];
	FILE *f;
	int i;

	snprintf(path, sizeof(path), "%s/fake-templates", F.store);
	f = fopen(path, "w");
	if (!f)
		return;
	for (i = 0; i < F.ntpl; i++)
		fprintf(f, "%u\n", F.tpl[i]);
	fclose(f);
}

static void send_msg(const fingerprint_msg_t *m)
{
	fingerprint_notify_t n = F.notify;

	if (n)
		n(m);
}

static void send_error(int e)
{
	fingerprint_msg_t m = { .type = FINGERPRINT_ERROR };

	m.data.error = e;
	send_msg(&m);
}

static void send_acquired(int info)
{
	fingerprint_msg_t m = { .type = FINGERPRINT_ACQUIRED };

	m.data.acquired.acquired_info = info;
	send_msg(&m);
}

static void send_lockout(int32_t kind, uint64_t ms)
{
	fingerprint_msg_t l;

	memset(&l, 0, sizeof(l));
	l.type = (fingerprint_msg_type_t)7;
	memcpy((char *)&l + 8, &kind, sizeof(kind));
	memcpy((char *)&l + 0x10, &ms, sizeof(ms));
	send_msg(&l);
}

/* the 30 s timer of a timed lockout: clears the flag, keeps the count */
static void *lock_timer(void *arg)
{
	int gen = (int)(intptr_t)arg;
	bool clear;

	usleep(F.lockout_ms * 1000);
	pthread_mutex_lock(&F.mu);
	clear = F.locked && F.lock_gen == gen && F.fails < 20;
	if (clear)
		F.locked = false;
	pthread_mutex_unlock(&F.mu);
	if (clear) {
		if (F.hal_log)
			fprintf(stderr, "I focaltech:hal:core: lockout timeouted. lockout status = 1\n");
		send_lockout(2, 0);
	}
	return NULL;
}

static void hal_line(const char *msg)
{
	if (F.hal_log)
		fprintf(stderr, "I focaltech:hal:core: %s\n", msg);
}

/* one touch while an operation runs; called with F.mu held, drops it around notify */
static void touch(const char *kind)
{
	fingerprint_msg_t m;
	uint32_t gid = F.gid;
	int acq = FINGERPRINT_ACQUIRED_GOOD, rescans = 0, i;
	int lockout = -1;	/* kind of the lockout message this touch causes */

	memset(&m, 0, sizeof(m));
	hal_line("got the device event.");
	if (F.op == OP_AUTH && (!strcmp(kind, "toofast") || !strcmp(kind, "notfinger"))) {
		pthread_mutex_unlock(&F.mu);
		send_acquired(strcmp(kind, "toofast") ? FINGERPRINT_ACQUIRED_GOOD :
			      FINGERPRINT_ACQUIRED_TOO_FAST);
		pthread_mutex_lock(&F.mu);
		return;
	}
	if (!strcmp(kind, "partial")) {
		pthread_mutex_unlock(&F.mu);
		send_acquired(FINGERPRINT_ACQUIRED_PARTIAL);
		pthread_mutex_lock(&F.mu);
		return;
	}
	if (F.op == OP_ENROLL) {
		if (strcmp(kind, "good")) {
			pthread_mutex_unlock(&F.mu);
			send_acquired(FINGERPRINT_ACQUIRED_INSUFFICIENT);
			pthread_mutex_lock(&F.mu);
			return;
		}
		F.remaining--;
		m.type = FINGERPRINT_TEMPLATE_ENROLLING;
		m.data.enroll.finger.gid = gid;
		m.data.enroll.finger.fid = F.enroll_fid;
		m.data.enroll.samples_remaining = F.remaining;
		if (F.remaining == 0) {
			if (F.ntpl < MAX_TPL)
				F.tpl[F.ntpl++] = F.enroll_fid;
			tpl_save();
			F.op = OP_NONE;
		}
		pthread_mutex_unlock(&F.mu);
		send_acquired(FINGERPRINT_ACQUIRED_GOOD);
		send_msg(&m);
		pthread_mutex_lock(&F.mu);
		return;
	}
	/* OP_AUTH */
	m.type = FINGERPRINT_AUTHENTICATED;
	m.data.authenticated.finger.gid = gid;
	if (!strcmp(kind, "rgood") || !strcmp(kind, "rbad")) {
		rescans = strcmp(kind, "rgood") ? 5 : 2;
		kind = strcmp(kind, "rgood") ? "bad" : "good";
	} else if (!strcmp(kind, "lowq")) {
		acq = FINGERPRINT_ACQUIRED_INSUFFICIENT;
		kind = "bad";
	}
	for (i = 1; i <= rescans; i++) {
		char l[80];

		snprintf(l, sizeof(l), "authentication is failed, rescan and try again (%d/5)", i);
		hal_line(l);
	}
	if (rescans && F.hal_log)	/* a TA buffer line as the HAL prints them: not a HAL line */
		fprintf(stderr, "I focaltech:ta:core: authentication is failed, rescan and try again (%d/5)\n", rescans);
	if (!strcmp(kind, "good")) {
		int i;

		m.data.authenticated.finger.fid = F.ntpl ? F.tpl[0] : 0;
		for (i = 0; F.expect && i < F.ntpl; i++)
			if (F.tpl[i] == F.expect)
				m.data.authenticated.finger.fid = F.expect;
	} else if (strcmp(kind, "bad")) {
		uint32_t fid = strtoul(kind, NULL, 0);
		int i;

		for (i = 0; i < F.ntpl; i++)
			if (F.tpl[i] == fid)
				m.data.authenticated.finger.fid = fid;
	}
	if (m.data.authenticated.finger.fid) {
		hw_auth_token_t *h = &m.data.authenticated.hat;

		h->version = HW_AUTH_TOKEN_VERSION;
		h->user_id = gid;
		h->authenticator_id = 0xfa4e;
		h->authenticator_type = htonl(HW_AUTH_FINGERPRINT);
		h->timestamp = htobe64(t2_now_ms());
		memset(h->hmac, 0x5a, sizeof(h->hmac));
		F.op = OP_NONE;		/* a match ends authenticate() */
		if (!F.locked)
			F.fails = 0;
	} else if (F.lockout_sim && !F.locked && ++F.fails % 5 == 0) {
		F.locked = true;
		F.lock_gen++;
		lockout = F.fails >= 20 ? 1 : 0;
	}
	pthread_mutex_unlock(&F.mu);
	if (lockout >= 0 && F.lockout_first)
		send_lockout(lockout, lockout ? 0 : F.lockout_ms);
	send_acquired(acq);
	send_msg(&m);
	if (lockout >= 0 && !F.lockout_first)
		send_lockout(lockout, lockout ? 0 : F.lockout_ms);
	if (lockout == 0) {
		pthread_t t;

		if (!pthread_create(&t, NULL, lock_timer, (void *)(intptr_t)F.lock_gen))
			pthread_detach(t);
	}
	pthread_mutex_lock(&F.mu);
}

static void *worker(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&F.mu);
	for (;;) {
		struct timespec ts;

		while (F.op == OP_NONE)
			pthread_cond_wait(&F.cv, &F.mu);
		if (F.qh != F.qt) {
			char kind[16];

			memcpy(kind, F.queue[F.qh], sizeof(kind));
			F.qh = (F.qh + 1) % MAX_Q;
			/* a short pause so the caller's reply goes out before the result */
			pthread_mutex_unlock(&F.mu);
			usleep(50000);
			pthread_mutex_lock(&F.mu);
			if (F.op != OP_NONE)
				touch(kind);
			continue;
		}
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_sec += F.touch_ms / 1000;
		ts.tv_nsec += (long)(F.touch_ms % 1000) * 1000000;
		if (ts.tv_nsec >= 1000000000) {
			ts.tv_sec++;
			ts.tv_nsec -= 1000000000;
		}
		if (pthread_cond_timedwait(&F.cv, &F.mu, &ts) == ETIMEDOUT &&
		    F.op != OP_NONE && F.autotouch && F.qh == F.qt)
			touch("good");
	}
	return NULL;
}

void fake_hal_touch(const char *kind)
{
	pthread_mutex_lock(&F.mu);
	if ((F.qt + 1) % MAX_Q != F.qh) {
		snprintf(F.queue[F.qt], sizeof(F.queue[0]), "%s", kind);
		F.qt = (F.qt + 1) % MAX_Q;
	}
	pthread_cond_broadcast(&F.cv);
	pthread_mutex_unlock(&F.mu);
}

void fake_hal_lockout_first(int on)
{
	F.lockout_first = on;
}

void fake_hal_expect(uint32_t fid)
{
	pthread_mutex_lock(&F.mu);
	F.expect = fid;
	pthread_mutex_unlock(&F.mu);
}

void fake_hal_auto(int on)
{
	pthread_mutex_lock(&F.mu);
	F.autotouch = on;
	pthread_cond_broadcast(&F.cv);
	pthread_mutex_unlock(&F.mu);
}

/* ---- fingerprint_device_t ---- */

static int f_close(struct hw_device_t *d) { (void)d; return 0; }

static int f_set_notify(struct fingerprint_device *d, fingerprint_notify_t n)
{
	d->notify = n;
	F.notify = n;
	return 0;
}

static uint64_t f_pre_enroll(struct fingerprint_device *d)
{
	(void)d;
	pthread_mutex_lock(&F.mu);
	F.challenge = rnd64() | 1;
	pthread_mutex_unlock(&F.mu);
	return F.challenge;
}

static int f_post_enroll(struct fingerprint_device *d)
{
	(void)d;
	pthread_mutex_lock(&F.mu);
	F.challenge = 0;
	pthread_mutex_unlock(&F.mu);
	return 0;
}

static int f_enroll(struct fingerprint_device *d, const hw_auth_token_t *hat, uint32_t gid,
		    uint32_t timeout)
{
	static const uint8_t zero[32];
	bool ok;

	(void)d;
	(void)timeout;
	pthread_mutex_lock(&F.mu);
	if (gid != F.gid || F.op != OP_NONE) {
		pthread_mutex_unlock(&F.mu);
		return -EINVAL;
	}
	ok = hat && F.challenge && hat->challenge == F.challenge &&
	     (F.accept_unsigned || memcmp(hat->hmac, zero, sizeof(zero)));
	if (!ok) {
		pthread_mutex_unlock(&F.mu);
		fprintf(stderr, "fake_hal: enroll token rejected (challenge %s, hmac %s)\n",
			hat && F.challenge && hat->challenge == F.challenge ? "ok" : "wrong",
			hat && memcmp(hat->hmac, zero, sizeof(zero)) ? "signed" : "zero");
		send_error(FINGERPRINT_ERROR_UNABLE_TO_PROCESS);
		return 0;
	}
	if (F.ntpl >= MAX_TPL) {
		pthread_mutex_unlock(&F.mu);
		send_error(FINGERPRINT_ERROR_NO_SPACE);
		return 0;
	}
	F.op = OP_ENROLL;
	F.remaining = F.stages;
	F.enroll_fid = (uint32_t)rnd64() | 0x100;
	pthread_cond_broadcast(&F.cv);
	pthread_mutex_unlock(&F.mu);
	return 0;
}

static uint64_t f_get_authenticator_id(struct fingerprint_device *d)
{
	(void)d;
	return 0xfa4e;
}

static int f_cancel(struct fingerprint_device *d)
{
	bool was;

	(void)d;
	pthread_mutex_lock(&F.mu);
	was = F.op != OP_NONE;
	F.op = OP_NONE;
	pthread_mutex_unlock(&F.mu);
	if (was)
		send_error(FINGERPRINT_ERROR_CANCELED);
	return 0;
}

static int f_enumerate(struct fingerprint_device *d)
{
	fingerprint_msg_t m = { .type = FINGERPRINT_TEMPLATE_ENUMERATING };
	uint32_t tpl[MAX_TPL];
	int n, i;

	(void)d;
	pthread_mutex_lock(&F.mu);
	n = F.ntpl;
	memcpy(tpl, F.tpl, sizeof(tpl));
	m.data.enumerated.finger.gid = F.gid;
	pthread_mutex_unlock(&F.mu);
	if (!n) {
		send_msg(&m);	/* fid 0, 0 remaining: empty group */
		return 0;
	}
	for (i = 0; i < n; i++) {
		m.data.enumerated.finger.fid = tpl[i];
		m.data.enumerated.remaining_templates = n - i - 1;
		send_msg(&m);
	}
	return 0;
}

static int f_remove(struct fingerprint_device *d, uint32_t gid, uint32_t fid)
{
	fingerprint_msg_t m = { .type = FINGERPRINT_TEMPLATE_REMOVED };
	uint32_t gone[MAX_TPL];
	int ngone = 0, i, j;

	(void)d;
	pthread_mutex_lock(&F.mu);
	if (gid != F.gid) {
		pthread_mutex_unlock(&F.mu);
		return -EINVAL;
	}
	for (i = j = 0; i < F.ntpl; i++) {
		if (!fid || F.tpl[i] == fid)
			gone[ngone++] = F.tpl[i];
		else
			F.tpl[j++] = F.tpl[i];
	}
	F.ntpl = j;
	tpl_save();
	pthread_mutex_unlock(&F.mu);
	if (fid && !ngone) {
		send_error(FINGERPRINT_ERROR_UNABLE_TO_REMOVE);
		return 0;
	}
	m.data.removed.finger.gid = gid;
	if (!ngone) {
		send_msg(&m);
		return 0;
	}
	for (i = 0; i < ngone; i++) {
		m.data.removed.finger.fid = gone[i];
		m.data.removed.remaining_templates = fid ? (uint32_t)j : (uint32_t)(ngone - i - 1);
		send_msg(&m);
	}
	return 0;
}

static int f_set_active_group(struct fingerprint_device *d, uint32_t gid, const char *path)
{
	(void)d;
	pthread_mutex_lock(&F.mu);
	F.gid = gid;
	snprintf(F.store, sizeof(F.store), "%s", path);
	t2_mkdirs(path, 0700);
	tpl_load();
	pthread_mutex_unlock(&F.mu);
	return 0;
}

static int f_authenticate(struct fingerprint_device *d, uint64_t opid, uint32_t gid)
{
	(void)d;
	(void)opid;
	pthread_mutex_lock(&F.mu);
	if (gid != F.gid || F.op != OP_NONE) {
		pthread_mutex_unlock(&F.mu);
		return -EINVAL;
	}
	F.op = OP_AUTH;
	pthread_cond_broadcast(&F.cv);
	pthread_mutex_unlock(&F.mu);
	return 0;
}

/* ---- gatekeeper_device_t ---- */

#define GK_TAG "T2FAKEGK"

static void gk_hash(const uint8_t *p, uint32_t n, uint8_t out[24])
{
	uint64_t h = 1469598103934665603ull;
	uint32_t i;

	for (i = 0; i < n; i++) {
		h ^= p[i];
		h *= 1099511628211ull;
	}
	memcpy(out, GK_TAG, 8);
	memcpy(out + 8, &h, 8);
	h = rnd64();	/* "sid" */
	memcpy(out + 16, &h, 8);
}

static int g_enroll(const struct gatekeeper_device *d, uint32_t uid, const uint8_t *cur_handle,
		    uint32_t cur_handle_len, const uint8_t *cur, uint32_t curlen,
		    const uint8_t *pw, uint32_t pwlen, uint8_t **out, uint32_t *outlen)
{
	uint8_t tmp[24];

	(void)d;
	(void)uid;
	if (cur_handle && cur_handle_len == 24) {
		gk_hash(cur, curlen, tmp);
		if (memcmp(tmp + 8, cur_handle + 8, 8))
			return -1;
	}
	*out = malloc(24);
	gk_hash(pw, pwlen, *out);
	*outlen = 24;
	return 0;
}

static int g_verify(const struct gatekeeper_device *d, uint32_t uid, uint64_t challenge,
		    const uint8_t *handle, uint32_t hlen, const uint8_t *pw, uint32_t pwlen,
		    uint8_t **tok, uint32_t *toklen, bool *reenroll)
{
	static int failures;
	uint8_t tmp[24];
	hw_auth_token_t *h;

	(void)d;
	*reenroll = false;
	if (hlen != 24 || memcmp(handle, GK_TAG, 8))
		return -1;
	if (failures >= 5) {
		failures = 4;
		return 2000;	/* throttled, like the real TA after repeated failures */
	}
	gk_hash(pw, pwlen, tmp);
	if (memcmp(tmp + 8, handle + 8, 8)) {
		failures++;
		return -1;
	}
	failures = 0;
	h = calloc(1, sizeof(*h));
	h->version = HW_AUTH_TOKEN_VERSION;
	h->challenge = challenge;
	memcpy(&h->user_id, handle + 16, 8);
	h->authenticator_type = htonl(HW_AUTH_PASSWORD);
	h->timestamp = htobe64(t2_now_ms());
	memset(h->hmac, 0xa5, sizeof(h->hmac));
	(void)uid;
	*tok = (uint8_t *)h;
	*toklen = sizeof(*h);
	return 0;
}

static int g_delete_user(const struct gatekeeper_device *d, uint32_t uid)
{
	(void)d;
	(void)uid;
	return 0;
}

int fake_hal_open(fingerprint_device_t **fp, gatekeeper_device_t **gk)
{
	static pthread_t th;
	const char *e;

	F.stages = (e = getenv("T2_FAKE_STAGES")) ? atoi(e) : 6;
	if (F.stages < 1)
		F.stages = 1;
	F.touch_ms = (e = getenv("T2_FAKE_TOUCH_MS")) ? atoi(e) : 400;
	if (F.touch_ms < 10)
		F.touch_ms = 10;
	F.autotouch = !((e = getenv("T2_FAKE_AUTO")) && !strcmp(e, "0"));
	F.accept_unsigned = (e = getenv("T2_FAKE_ACCEPT_UNSIGNED")) && !strcmp(e, "1");
	F.hal_log = (e = getenv("T2_FAKE_HAL_LOG")) && !strcmp(e, "1");
	F.lockout_sim = (e = getenv("T2_FAKE_LOCKOUT")) && !strcmp(e, "1");
	F.lockout_ms = (e = getenv("T2_FAKE_LOCKOUT_MS")) ? strtoul(e, NULL, 0) : 30000;
	F.lockout_first = (e = getenv("T2_FAKE_LOCKOUT_FIRST")) && !strcmp(e, "1");

	fdev.common.tag = HARDWARE_DEVICE_TAG;
	fdev.common.version = FINGERPRINT_MODULE_API_VERSION_2_1;
	fdev.common.close = f_close;
	fdev.set_notify = f_set_notify;
	fdev.pre_enroll = f_pre_enroll;
	fdev.enroll = f_enroll;
	fdev.post_enroll = f_post_enroll;
	fdev.get_authenticator_id = f_get_authenticator_id;
	fdev.cancel = f_cancel;
	fdev.enumerate = f_enumerate;
	fdev.remove = f_remove;
	fdev.set_active_group = f_set_active_group;
	fdev.authenticate = f_authenticate;

	gdev.common.tag = HARDWARE_DEVICE_TAG;
	gdev.common.version = HARDWARE_DEVICE_API_VERSION(0, 1);
	gdev.common.close = f_close;
	gdev.enroll = g_enroll;
	gdev.verify = g_verify;
	gdev.delete_user = g_delete_user;

	if (pthread_create(&th, NULL, worker, NULL))
		return -errno;
	pthread_detach(th);
	*fp = &fdev;
	*gk = &gdev;
	printf("fake_hal: simulated FocalTech + gatekeeper HAL (%d stages, auto touch %s every %d ms)\n",
	       F.stages, F.autotouch ? "on" : "off", F.touch_ms);
	return 0;
}
