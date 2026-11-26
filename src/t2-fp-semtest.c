// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fp-semtest: does a bionic library's semaphore work through bionic_translation?
 *
 * No sensor, no TEE: loads libt2semtest.so (semtest-module.c) with the same loader, packages
 * and profile t2-fp and t2-fpd use (BIONIC_VENDOR_ROOT re-exec, bionic_dlopen), and
 *
 *   1. prints which object provides each semaphore import of the library (dladdr on the
 *      address the loader bound it to). All seven must come from one object: a call bound
 *      elsewhere works on another representation of sem_t;
 *   2. on a semaphore created with 0: two reads give 0, after one post two reads give 1,
 *      a successful wait brings it back to 0;
 *   3. two semaphores keep separate counts;
 *   4. failed trywait/timedwait leave the count at 0;
 *   5. "post only while the count is below one": three notifications leave one pending post,
 *      and after the waiter took it the next notification posts again;
 *   6. a thread already waiting: one notification wakes exactly one of two waiters, the next
 *      one the other;
 *   7. repeats 2..6 on fresh objects (-n rounds, default 20), int-aligned ones included.
 *
 *   t2-fp-semtest [-r root] [-m module] [-n rounds] [-v]
 *     -r DIR   profile root (default /var/lib/titan2-vendor, env T2_VENDOR_ROOT); the test
 *              uses nothing below it, an empty directory will do
 *     -m PATH  the test library (default /usr/lib/titan2-fingerprint/libt2semtest.so)
 *     -v       print every step with a CLOCK_MONOTONIC time stamp
 * Exit: 0 all passed, 1 a check failed, 2 the library did not load.
 * The "provider" lines are the record to keep before and after a package change:
 *   apk info -v bionic_translation; t2-fp-semtest | tee semtest-$(date +%s).txt
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <getopt.h>
#include <libgen.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "t2-hal.h"

/* bionic_translation (libdl_bio); it installs no header */
void *bionic_dlopen(const char *filename, int flag);
void *bionic_dlsym(void *handle, const char *symbol);
const char *bionic_dlerror(void);

#define T2_SEMTEST_NIMPORTS 7
static const char *const import_names[T2_SEMTEST_NIMPORTS] = {
	"sem_init", "sem_destroy", "sem_post", "sem_wait", "sem_trywait", "sem_timedwait",
	"sem_getvalue",
};

/* the library's view of sem_t: 16 bytes, int-aligned */
struct a_sem {
	unsigned int count;
	int reserved[3];
};

static int (*m_init)(struct a_sem *, unsigned int);
static int (*m_destroy)(struct a_sem *);
static int (*m_post)(struct a_sem *);
static int (*m_wait)(struct a_sem *);
static int (*m_trywait)(struct a_sem *);
static int (*m_timedwait)(struct a_sem *, long, long);
static int (*m_getvalue)(struct a_sem *, int *);
static int (*m_notify)(struct a_sem *, int *);
static void (*m_imports)(void **);

static int failures, verbose, round_no;

static double now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void step(const char *fmt, ...)
{
	va_list ap;

	if (!verbose)
		return;
	printf("[%12.6f] r%d ", now(), round_no);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('\n');
}

#define CHECK(cond, ...) do { \
		if (!(cond)) { \
			failures++; \
			printf("FAIL round %d line %d: ", round_no, __LINE__); \
			printf(__VA_ARGS__); \
			putchar('\n'); \
		} \
	} while (0)

static int val(struct a_sem *s)
{
	int v = -12345, rc = m_getvalue(s, &v);

	CHECK(rc == 0, "sem_getvalue returned %d", rc);
	step("sem_getvalue(%p) = %d, value %d", (void *)s, rc, v);
	return v;
}

/*
 * Take one post, but never block for good: when the route is broken the post that should be
 * there is not (the test would hang instead of failing). 0 = taken, -1 = none within @ms.
 */
static int take(struct a_sem *s, int ms)
{
	struct timespec ts;
	int rc;

	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += ms / 1000;
	ts.tv_nsec += (ms % 1000) * 1000000L;
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000L;
	}
	rc = m_timedwait(s, ts.tv_sec, ts.tv_nsec);
	step("sem_timedwait(%p, +%d ms) = %d", (void *)s, ms, rc);
	return rc;
}

static int notify(struct a_sem *s)
{
	int posted = 0, seen = m_notify(s, &posted);

	step("notify(%p): count read %d, %s", (void *)s, seen, posted ? "posted" : "not posted");
	return posted;
}

struct waiter {
	struct a_sem *sem;
	int id;
};
static int woken;

static void *waiter_fn(void *arg)
{
	struct waiter *w = arg;
	int rc;

	step("waiter %d: waiting on %p", w->id, (void *)w->sem);
	rc = take(w->sem, 5000);
	if (rc == 0)
		__atomic_add_fetch(&woken, 1, __ATOMIC_SEQ_CST);
	step("waiter %d: %s", w->id, rc ? "gave up after 5 s" : "woken");
	return NULL;
}

static int woken_now(void)
{
	return __atomic_load_n(&woken, __ATOMIC_SEQ_CST);
}

static void settle(int ms)
{
	struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static void one_round(struct a_sem *a, struct a_sem *b)
{
	struct waiter w1 = { a, 1 }, w2 = { a, 2 };
	struct timespec ts;
	pthread_t t1, t2;
	int v1, v2, i, rc;

	/* 2 */
	CHECK(m_init(a, 0) == 0, "sem_init failed");
	v1 = val(a); v2 = val(a);
	CHECK(v1 == 0 && v2 == 0, "new semaphore reads %d, %d (expected 0, 0)", v1, v2);
	CHECK(m_post(a) == 0, "sem_post failed");
	v1 = val(a); v2 = val(a);
	CHECK(v1 == 1 && v2 == 1, "after one post reads %d, %d (expected 1, 1)", v1, v2);
	CHECK(m_wait(a) == 0, "sem_wait failed");
	step("sem_wait(%p) = 0", (void *)a);
	v1 = val(a);
	CHECK(v1 == 0, "after the wait reads %d (expected 0)", v1);

	/* 3 */
	CHECK(m_init(b, 3) == 0, "sem_init failed");
	v1 = val(a); v2 = val(b);
	CHECK(v1 == 0 && v2 == 3, "two semaphores read %d and %d (expected 0 and 3)", v1, v2);
	m_post(a);
	take(b, 1000);
	v1 = val(a); v2 = val(b);
	CHECK(v1 == 1 && v2 == 2, "two semaphores read %d and %d (expected 1 and 2)", v1, v2);
	take(a, 1000);

	/* 4 */
	rc = m_trywait(a);
	CHECK(rc == -1, "trywait on an empty semaphore returned %d", rc);
	clock_gettime(CLOCK_REALTIME, &ts);
	rc = m_timedwait(a, ts.tv_sec, ts.tv_nsec);
	CHECK(rc == -1, "timedwait on an empty semaphore returned %d", rc);
	v1 = val(a);
	CHECK(v1 == 0, "failed waits left %d (expected 0)", v1);

	/* 5 */
	i = notify(a) + notify(a) + notify(a);
	v1 = val(a);
	CHECK(i == 1 && v1 == 1, "three notifications: %d post(s), count %d (expected 1, 1)", i, v1);
	CHECK(take(a, 1000) == 0, "no post to take after three notifications");
	i = notify(a);
	v1 = val(a);
	CHECK(i == 1 && v1 == 1, "notification after the wait: %d post(s), count %d (expected 1, 1)", i, v1);
	CHECK(take(a, 1000) == 0, "no post to take after the next notification");

	/* 6 */
	__atomic_store_n(&woken, 0, __ATOMIC_SEQ_CST);
	pthread_create(&t1, NULL, waiter_fn, &w1);
	pthread_create(&t2, NULL, waiter_fn, &w2);
	settle(50);
	v1 = val(a);
	CHECK(woken_now() == 0 && v1 == 0, "before any post: %d woken, count %d", woken_now(), v1);
	i = notify(a);
	for (rc = 0; rc < 200 && woken_now() < 1; rc++)
		settle(10);
	settle(50);
	v1 = val(a);
	CHECK(i == 1 && woken_now() == 1 && v1 == 0,
	      "one notification with two waiters: %d post(s), %d woken, count %d (expected 1, 1, 0)",
	      i, woken_now(), v1);
	i = notify(a);
	for (rc = 0; rc < 200 && woken_now() < 2; rc++)
		settle(10);
	v1 = val(a);
	CHECK(i == 1 && woken_now() == 2 && v1 == 0,
	      "second notification: %d post(s), %d woken, count %d (expected 1, 2, 0)",
	      i, woken_now(), v1);
	if (woken_now() < 2) {
		/* the wakeups were lost: let the waiters go instead of sitting out their 5 s */
		m_post(a);
		m_post(a);
	}
	pthread_join(t1, NULL);
	pthread_join(t2, NULL);

	m_destroy(a);
	m_destroy(b);
}

static void *need(void *h, const char *name)
{
	void *p = bionic_dlsym(h, name);

	if (!p) {
		fprintf(stderr, "t2-fp-semtest: no %s in the test library: %s\n", name,
			bionic_dlerror() ?: "?");
		exit(2);
	}
	return p;
}

int main(int argc, char **argv)
{
	const char *root = getenv("T2_VENDOR_ROOT") ?: "/var/lib/titan2-vendor";
	const char *module = "/usr/lib/titan2-fingerprint/libt2semtest.so";
	void *imports[T2_SEMTEST_NIMPORTS] = { 0 };
	const char *first = NULL;
	int rounds = 20, opt, i, split = 0;
	char *dir, *copy;
	void *h;

	while ((opt = getopt(argc, argv, "r:m:n:vh")) != -1) {
		switch (opt) {
		case 'r': root = optarg; break;
		case 'm': module = optarg; break;
		case 'n': rounds = atoi(optarg); break;
		case 'v': verbose = 1; break;
		default:
			fprintf(stderr, "usage: t2-fp-semtest [-r root] [-m module] [-n rounds] [-v]\n");
			return 2;
		}
	}
	module = realpath(module, NULL) ?: module;
	/* the loader opens absolute paths only inside its library directories: add the module's */
	copy = strdup(module);
	dir = dirname(copy);
	if (!getenv("BIONIC_LD_LIBRARY_PATH") || strcmp(getenv("BIONIC_LD_LIBRARY_PATH"), dir)) {
		setenv("BIONIC_LD_LIBRARY_PATH", dir, 1);
		unsetenv("BIONIC_VENDOR_ROOT");	/* the loader read its environment already */
	}
	t2_prog = "t2-fp-semtest";
	if (t2_vendor_reexec(root, 0, argv))
		return 2;
	setvbuf(stdout, NULL, _IOLBF, 0);

	printf("t2-fp-semtest: root %s, library %s\n", root, module);
	h = bionic_dlopen(module, RTLD_NOW);
	if (!h) {
		fprintf(stderr, "t2-fp-semtest: dlopen %s: %s\n", module, bionic_dlerror() ?: "?");
		return 2;
	}
	m_init = need(h, "t2_semtest_init");
	m_destroy = need(h, "t2_semtest_destroy");
	m_post = need(h, "t2_semtest_post");
	m_wait = need(h, "t2_semtest_wait");
	m_trywait = need(h, "t2_semtest_trywait");
	m_timedwait = need(h, "t2_semtest_timedwait");
	m_getvalue = need(h, "t2_semtest_getvalue");
	m_notify = need(h, "t2_semtest_notify");
	m_imports = need(h, "t2_semtest_imports");

	/* 1 */
	m_imports(imports);
	for (i = 0; i < T2_SEMTEST_NIMPORTS; i++) {
		Dl_info info = { 0 };

		if (!imports[i] || !dladdr(imports[i], &info) || !info.dli_fname) {
			printf("provider: %-13s -> %p (no host object: not bound)\n",
			       import_names[i], imports[i]);
			split = 1;
			continue;
		}
		printf("provider: %-13s -> %s in %s\n", import_names[i],
		       info.dli_sname ?: "?", info.dli_fname);
		if (!first)
			first = strdup(info.dli_fname);
		else if (strcmp(first, info.dli_fname))
			split = 1;
	}
	if (split) {
		failures++;
		printf("FAIL: the semaphore imports are not all provided by one object\n");
	} else {
		printf("provider: all %d semaphore imports come from %s\n", T2_SEMTEST_NIMPORTS, first);
	}

	for (round_no = 1; round_no <= rounds; round_no++) {
		/* fresh storage every round; odd rounds only int-aligned */
		char *area = aligned_alloc(16, 64);
		struct a_sem *s = (struct a_sem *)(area + ((round_no & 1) ? 4 : 0));
		int before = failures;

		memset(area, 0, 64);
		one_round(&s[0], &s[1]);
		free(area);
		if (failures != before && !verbose) {
			printf("t2-fp-semtest: stopping after the first failing round (%d); -v shows the steps\n",
			       round_no);
			break;
		}
	}
	printf("t2-fp-semtest: %s (%d round(s), %d failure(s))\n", failures ? "FAILED" : "PASSED",
	       round_no > rounds ? rounds : round_no, failures);
	return failures ? 1 : 0;
}
