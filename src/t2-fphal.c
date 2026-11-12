// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-fphal: what t2-fp (CLI) and t2-fpd (daemon) share on top of t2-hal of
 * titan2-vendor-runtime (see t2-fphal.h).
 *
 * Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <endian.h>

#include "t2-fphal.h"

const char *t2_msg_name(int t)
{
	switch (t) {
	case FINGERPRINT_ERROR: return "error";
	case FINGERPRINT_ACQUIRED: return "acquired";
	case FINGERPRINT_TEMPLATE_ENROLLING: return "enrolling";
	case FINGERPRINT_TEMPLATE_REMOVED: return "removed";
	case FINGERPRINT_AUTHENTICATED: return "authenticated";
	case FINGERPRINT_TEMPLATE_ENUMERATING: return "enumerating";
	default: return "?";
	}
}

const char *t2_acq_name(int a)
{
	switch (a) {
	case FINGERPRINT_ACQUIRED_GOOD: return "good";
	case FINGERPRINT_ACQUIRED_PARTIAL: return "partial";
	case FINGERPRINT_ACQUIRED_INSUFFICIENT: return "insufficient";
	case FINGERPRINT_ACQUIRED_IMAGER_DIRTY: return "dirty";
	case FINGERPRINT_ACQUIRED_TOO_SLOW: return "too slow";
	case FINGERPRINT_ACQUIRED_TOO_FAST: return "too fast";
	case FINGERPRINT_ACQUIRED_DETECTED: return "detected";
	default: return "vendor";
	}
}

const char *t2_err_name(int e)
{
	switch (e) {
	case FINGERPRINT_ERROR_HW_UNAVAILABLE: return "hw unavailable";
	case FINGERPRINT_ERROR_UNABLE_TO_PROCESS: return "unable to process";
	case FINGERPRINT_ERROR_TIMEOUT: return "timeout";
	case FINGERPRINT_ERROR_NO_SPACE: return "no space";
	case FINGERPRINT_ERROR_CANCELED: return "canceled";
	case FINGERPRINT_ERROR_UNABLE_TO_REMOVE: return "unable to remove";
	case FINGERPRINT_ERROR_LOCKOUT: return "lockout";
	default: return "vendor";
	}
}

/* hw_auth_token_t: everything after user_id/authenticator_id is network order */
void t2_print_hat(const char *who, const hw_auth_token_t *hat)
{
	printf("%s: token v%u challenge %#llx user %#llx authenticator %#llx type %#x ts %llu ms hmac %02x%02x%02x%02x..\n",
	       who, hat->version, (unsigned long long)hat->challenge,
	       (unsigned long long)hat->user_id, (unsigned long long)hat->authenticator_id,
	       ntohl(hat->authenticator_type), (unsigned long long)be64toh(hat->timestamp),
	       hat->hmac[0], hat->hmac[1], hat->hmac[2], hat->hmac[3]);
}

static void handle_path(char *buf, size_t len, const char *dir, unsigned gid)
{
	snprintf(buf, len, "%s/%u.key", dir, gid);
}

int t2_read_handle(const char *dir, unsigned gid, uint8_t *buf, size_t len)
{
	char path[512];
	FILE *f;
	int n;

	handle_path(path, sizeof(path), dir, gid);
	f = fopen(path, "rb");
	if (!f)
		return -errno;
	n = fread(buf, 1, len, f);
	fclose(f);
	return n;
}

int t2_write_handle(const char *dir, unsigned gid, const uint8_t *buf, size_t len)
{
	char path[512], tmp[520];
	FILE *f;

	t2_mkdirs(dir, 0700);
	handle_path(path, sizeof(path), dir, gid);
	snprintf(tmp, sizeof(tmp), "%s.new", path);
	f = fopen(tmp, "wb");
	if (!f)
		return -errno;
	if (fwrite(buf, 1, len, f) != len || fflush(f) || fsync(fileno(f))) {
		fclose(f);
		unlink(tmp);
		return -EIO;
	}
	fclose(f);
	chmod(tmp, 0600);
	if (rename(tmp, path))
		return -errno;
	/*
	 * The HAL clients run as uid 1000 (the TEE identity); a handle written by
	 * root ("t2-fp pin set" from a root shell) must stay readable for them,
	 * and so must the directories on the way (/data/system is root 0700 when
	 * created by root).
	 */
	if (geteuid() == 0) {
		char d[512], *p;

		if (chown(path, T2_HAL_UID, T2_HAL_GID))
			fprintf(stderr, "%s: chown %s: %s\n", t2_prog, path, strerror(errno));
		/* only the Android-style tree under /data, never e.g. /root */
		snprintf(d, sizeof(d), "%s", strncmp(dir, "/data/", 6) ? "" : dir);
		while (d[0] && strcmp(d, "/data") && (p = strrchr(d, '/')) && p != d) {
			if (chown(d, T2_HAL_UID, T2_HAL_GID))
				fprintf(stderr, "%s: chown %s: %s\n", t2_prog, d, strerror(errno));
			*p = 0;
		}
	}
	return 0;
}

int t2_remove_handle(const char *dir, unsigned gid)
{
	char path[512];

	handle_path(path, sizeof(path), dir, gid);
	return unlink(path) ? -errno : 0;
}

const char *t2_gk_strerror(int rc)
{
	if (rc > 0)
		return "retry later (throttled, value = ms)";
	if (rc == 0)
		return "ok";
	return "failed";
}

int t2_gk_verify(gatekeeper_device_t *gk, unsigned gid, uint64_t challenge, const char *hdir,
		 const uint8_t *pin, size_t pinlen, hw_auth_token_t *hat, int *retry_ms)
{
	uint8_t handle[256];
	uint8_t *tok = NULL;
	uint32_t toklen = 0;
	bool reenroll = false;
	int hlen, rc;

	if (retry_ms)
		*retry_ms = 0;
	hlen = t2_read_handle(hdir, gid, handle, sizeof(handle));
	if (hlen <= 0) {
		fprintf(stderr, "%s: no password handle for user %u in %s (%s)\n", t2_prog,
			gid, hdir, strerror(hlen ? -hlen : ENOENT));
		return -ENOENT;
	}
	rc = gk->verify(gk, gid, challenge, handle, hlen, pin, pinlen, &tok, &toklen, &reenroll);
	printf("%s: gatekeeper verify(user %u, challenge %#llx, handle %d B) = %d (%s), token %u B%s\n",
	       t2_prog, gid, (unsigned long long)challenge, hlen, rc, t2_gk_strerror(rc), toklen,
	       reenroll ? ", re-enroll requested" : "");
	if (rc > 0) {
		if (retry_ms)
			*retry_ms = rc;
		return -EAGAIN;
	}
	if (rc)
		return -EACCES;
	if (!tok || toklen != sizeof(*hat)) {
		fprintf(stderr, "%s: token size %u, expected %zu\n", t2_prog, toklen, sizeof(*hat));
		return -EPROTO;
	}
	memcpy(hat, tok, sizeof(*hat));
	/* tok was new[]ed by the HAL (bionic heap): no matching delete here, wipe and leak */
	memset(tok, 0, toklen);
	t2_print_hat(t2_prog, hat);
	if (hat->challenge != challenge)
		fprintf(stderr, "%s: warning: token challenge differs from pre_enroll\n", t2_prog);
	return 0;
}

int t2_gk_set_pin(gatekeeper_device_t *gk, unsigned gid, const char *hdir,
		  const uint8_t *cur, size_t curlen, const uint8_t *pin, size_t pinlen)
{
	uint8_t handle[256], *out = NULL;
	uint32_t outlen = 0;
	int hlen, rc;

	hlen = t2_read_handle(hdir, gid, handle, sizeof(handle));
	if (hlen < 0)
		hlen = 0;
	if (hlen && !cur) {
		fprintf(stderr, "%s: user %u has a PIN: the current one is needed\n", t2_prog, gid);
		return -EPERM;
	}
	rc = gk->enroll(gk, gid, hlen ? handle : NULL, hlen, hlen ? cur : NULL, hlen ? curlen : 0,
			pin, pinlen, &out, &outlen);
	printf("%s: gatekeeper enroll(user %u, %s) = %d (%s), handle %u B\n", t2_prog, gid,
	       hlen ? "replacing the current PIN" : "first PIN", rc, t2_gk_strerror(rc), outlen);
	if (rc > 0)
		return -EAGAIN;
	if (rc || !out || !outlen)
		return hlen ? -EACCES : -EIO;
	rc = t2_write_handle(hdir, gid, out, outlen);
	if (rc) {
		fprintf(stderr, "%s: cannot store the handle in %s: %s\n", t2_prog, hdir, strerror(-rc));
		return rc;
	}
	printf("%s: handle stored, %u B, version %u, hw-backed %u\n", t2_prog, outlen, out[0],
	       outlen >= 58 ? out[57] : 0);
	return 0;
}

void t2_unsigned_hat(hw_auth_token_t *hat, uint64_t challenge, unsigned gid)
{
	/* only the shape of a token; the TA decides whether it accepts it */
	memset(hat, 0, sizeof(*hat));
	hat->version = HW_AUTH_TOKEN_VERSION;
	hat->challenge = challenge;
	hat->user_id = gid;
	hat->authenticator_type = htonl(HW_AUTH_PASSWORD);
	hat->timestamp = htobe64(t2_now_ms());
}

int t2_screen_write(const char *path, int on)
{
	FILE *f = fopen(path, "w");

	if (!f)
		return -errno;
	if (fputs(on ? "1" : "0", f) < 0) {
		int e = errno;

		fclose(f);
		return -e;
	}
	return fclose(f) ? -errno : 0;
}
