/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com> */
#ifndef T2_FAKE_HAL_H
#define T2_FAKE_HAL_H

#include <stdint.h>
#include <hardware/fingerprint.h>
#include <hardware/gatekeeper.h>

int fake_hal_open(fingerprint_device_t **fp, gatekeeper_device_t **gk);
/* queue a touch: "good", "bad", "partial" or a template id */
void fake_hal_touch(const char *kind);
void fake_hal_auto(int on);
/* the template a "good" touch matches during authenticate (0 = the first) */
void fake_hal_expect(uint32_t fid);
/* T2_FAKE_LOCKOUT: send the lockout message before the verdict that caused it */
void fake_hal_lockout_first(int on);

#endif
