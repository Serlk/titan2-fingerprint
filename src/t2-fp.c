// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fp: drive the FocalTech fingerprint HAL of the Unihertz Titan 2 from Linux.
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
 *   t2-fp [options] auth               authenticate once
 *   t2-fp [options] list               enumerate the templates
 *   t2-fp [options] remove FID         delete template FID (0 = all)
 *   -r DIR   vendor root (default /var/lib/titan2-vendor, env T2_VENDOR_ROOT)
 *   -l PATH  fingerprint HAL (default /vendor/lib64/hw/fingerprint.focaltech.default.so)
 *   -G PATH  gatekeeper HAL (default /vendor/lib64/hw/gatekeeper.trustkernel.so)
 *   -d DIR   template store (default /data/vendor_de/0/fpdata)
 *   -k DIR   password handle store (default /data/system/gatekeeper, file <gid>.key)
 *   -g GID   group id = Android user id (default 0)
 *   -p PIN   the PIN (default env T2_PIN, else asked on the terminal)
 *   -U       untrusted enrollment: zero-HMAC token, no gatekeeper
 *   -t SEC   wait timeout (default 60)
 *   -D       linker diagnostics (missing symbols listed instead of dying)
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
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <endian.h>

#include "t2-fphal.h"

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int done, last_error, auth_fid, enrolled_fid, listed;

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
		printf(" (%d)\n", msg->type);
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

static void usage(void)
{
	fprintf(stderr,
		"usage: t2-fp [-r root] [-l fp-hal] [-G gk-hal] [-d datadir] [-k keydir] [-g gid]\n"
		"             [-p PIN] [-U] [-S] [-t sec] [-D]\n"
		"             probe | pin set NEWPIN | pin verify | pin clear | enroll | auth | list | remove FID\n");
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
	void *h, *gh;
	struct hw_device_t *hwdev = NULL;
	fingerprint_device_t *dev = NULL;
	gatekeeper_device_t *gk = NULL;
	int need_gk, need_fp;

	while ((opt = getopt(argc, argv, "r:l:G:d:k:g:p:USt:Dh")) != -1) {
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
		case 't': timeout = atoi(optarg); break;
		case 'D': diag = 1; break;
		default: usage();
		}
	}
	if (optind >= argc)
		usage();
	cmd = argv[optind];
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
	setvbuf(stdout, NULL, _IOLBF, 0);	/* keep our lines ordered with the HAL's stderr */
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
		rc = dev->set_notify(dev, notify);
		if (rc)
			fprintf(stderr, "t2-fp: set_notify: %d\n", rc);
		rc = dev->set_active_group(dev, gid, datadir);
		printf("t2-fp: set_active_group(%u, %s) = %d\n", gid, datadir, rc);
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
		hw_auth_token_t hat;
		uint64_t challenge = dev->pre_enroll(dev);

		printf("t2-fp: pre_enroll challenge %#llx\n", (unsigned long long)challenge);
		if (untrusted) {
			/*
			 * Only the shape of a token; the TA decides whether it accepts
			 * an unsigned ("untrusted") enrollment.
			 */
			t2_unsigned_hat(&hat, challenge, gid);
		} else if (gk_verify(gk, gid, challenge, hdir, &hat)) {
			dev->post_enroll(dev);
			ret = 5;
			goto out;
		}
		rc = dev->enroll(dev, &hat, gid, timeout);
		printf("t2-fp: enroll = %d; touch the sensor repeatedly\n", rc);
		if (!rc && wait_done(timeout + 5))
			ret = 3;
		rc = dev->post_enroll(dev);
		printf("t2-fp: post_enroll = %d, fid %d\n", rc, enrolled_fid);
	} else if (!strcmp(cmd, "auth")) {
		rc = dev->authenticate(dev, 1, gid);
		printf("t2-fp: authenticate = %d; touch the sensor\n", rc);
		if (!rc && wait_done(timeout)) {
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
out:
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
