/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * t2-fphal: what t2-fp (CLI) and t2-fpd (daemon) share on top of t2-hal
 * (titan2-vendor-runtime): message names, the gatekeeper password-handle
 * files, hw_auth_token_t helpers and the driver's sysfs "screen" attribute.
 *
 * Copyright (C) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#ifndef T2_FPHAL_H
#define T2_FPHAL_H

#include <stddef.h>
#include <stdint.h>
#include <hardware/hardware.h>
#include <hardware/fingerprint.h>
#include <hardware/gatekeeper.h>
#include "t2-hal.h"

#define T2_DEFAULT_FP_HAL "/vendor/lib64/hw/fingerprint.focaltech.default.so"
#define T2_DEFAULT_GK_HAL "/vendor/lib64/hw/gatekeeper.trustkernel.so"
#define T2_DEFAULT_KEYDIR "/data/system/gatekeeper"
#define T2_SCREEN_SYSFS   "/sys/class/misc/focaltech_fp/screen"
/* comm of the vendor AIDL service (android.hardware.focaltech.fingerprint-service.example,
 * cut to TASK_COMM_LEN - 1): part of the TEE client identity (GP_CA_AUTH) */
#define T2_HAL_COMM       "android.hardwar"
/* uid/gid the HAL clients run as (Android "system"): owner of what they read */
#define T2_HAL_UID        1000
#define T2_HAL_GID        1000

const char *t2_msg_name(int type);
const char *t2_acq_name(int info);
const char *t2_err_name(int err);
void t2_print_hat(const char *who, const hw_auth_token_t *hat);

/* gatekeeper password handles: <dir>/<gid>.key (SID, salt, HMAC; no PIN) */
int t2_read_handle(const char *dir, unsigned gid, uint8_t *buf, size_t len);
int t2_write_handle(const char *dir, unsigned gid, const uint8_t *buf, size_t len);
int t2_remove_handle(const char *dir, unsigned gid);
const char *t2_gk_strerror(int rc);

/*
 * gatekeeper verify(gid, challenge, handle, pin) -> *hat. 0 on success,
 * -ENOENT no handle, -EAGAIN throttled (*retry_ms set), -EACCES wrong PIN,
 * other -errno.
 */
int t2_gk_verify(gatekeeper_device_t *gk, unsigned gid, uint64_t challenge, const char *hdir,
		 const uint8_t *pin, size_t pinlen, hw_auth_token_t *hat, int *retry_ms);
/* gatekeeper enroll: new PIN (current one when a handle exists); stores the handle */
int t2_gk_set_pin(gatekeeper_device_t *gk, unsigned gid, const char *hdir,
		  const uint8_t *cur, size_t curlen, const uint8_t *pin, size_t pinlen);

/* the shape of a password token without gatekeeper ("untrusted" enrollment) */
void t2_unsigned_hat(hw_auth_token_t *hat, uint64_t challenge, unsigned gid);

/* report the panel state to focaltech_fp (sysfs "screen"); 0 or -errno */
int t2_screen_write(const char *path, int on);

#endif
