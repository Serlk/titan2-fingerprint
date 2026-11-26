// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * libt2semtest.so: a freestanding shared object with the Android ABI view of sem_t, loaded by
 * t2-fp-semtest through bionic_translation's loader. It has no code of its own to speak of:
 * every function forwards to its own import of a semaphore call, so each call takes the route
 * the loader gave that import, exactly as for any other bionic library in the profile.
 * t2_semtest_imports() hands out the addresses the imports were bound to.
 *
 * Built without libc headers or startup files (see the Makefile); DT_NEEDED libc.so comes from
 * an empty stand-in so that the loader pulls in its libc replacement as for a real library.
 *
 * Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */

/* bionic's LP64 sem_t (bionic/libc/include/semaphore.h, BSD-2-Clause): 16 bytes, int-aligned */
struct a_sem {
	unsigned int count;
	int reserved[3];
};

struct a_timespec {
	long tv_sec;
	long tv_nsec;
};

int sem_init(struct a_sem *sem, int pshared, unsigned int value);
int sem_destroy(struct a_sem *sem);
int sem_post(struct a_sem *sem);
int sem_wait(struct a_sem *sem);
int sem_trywait(struct a_sem *sem);
int sem_timedwait(struct a_sem *sem, const struct a_timespec *abs_timeout);
int sem_getvalue(struct a_sem *sem, int *value);

#define EXPORT __attribute__((visibility("default")))

EXPORT int t2_semtest_init(struct a_sem *sem, unsigned int value)
{
	return sem_init(sem, 0, value);
}

EXPORT int t2_semtest_destroy(struct a_sem *sem)
{
	return sem_destroy(sem);
}

EXPORT int t2_semtest_post(struct a_sem *sem)
{
	return sem_post(sem);
}

EXPORT int t2_semtest_wait(struct a_sem *sem)
{
	return sem_wait(sem);
}

EXPORT int t2_semtest_trywait(struct a_sem *sem)
{
	return sem_trywait(sem);
}

EXPORT int t2_semtest_timedwait(struct a_sem *sem, long sec, long nsec)
{
	struct a_timespec ts = { sec, nsec };

	return sem_timedwait(sem, &ts);
}

EXPORT int t2_semtest_getvalue(struct a_sem *sem, int *value)
{
	return sem_getvalue(sem, value);
}

/*
 * The notification pattern under test: post only while nothing is pending.
 * Returns the count read (negative: the read failed); *posted says whether a post was made.
 */
EXPORT int t2_semtest_notify(struct a_sem *sem, int *posted)
{
	int value = 0;

	*posted = 0;
	if (sem_getvalue(sem, &value))
		return -1;
	if (value < 1) {
		sem_post(sem);
		*posted = 1;
	}
	return value;
}

/* order: init, destroy, post, wait, trywait, timedwait, getvalue (T2_SEMTEST_NIMPORTS) */
EXPORT void t2_semtest_imports(void **out)
{
	out[0] = (void *)sem_init;
	out[1] = (void *)sem_destroy;
	out[2] = (void *)sem_post;
	out[3] = (void *)sem_wait;
	out[4] = (void *)sem_trywait;
	out[5] = (void *)sem_timedwait;
	out[6] = (void *)sem_getvalue;
}
