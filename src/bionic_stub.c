// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bionic_stub: stand-ins for libdl_bio's entry points, for a FAKE_ONLY=1 build
 * of t2-fpd (simulated HAL, -F) on a machine without bionic_translation, e.g.
 * an x86_64 PC container that tests the D-Bus/PAM side.
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#include <stddef.h>

void *bionic_dlopen(const char *filename, int flag)
{
	(void)filename;
	(void)flag;
	return NULL;
}

void *bionic_dlsym(void *handle, const char *symbol)
{
	(void)handle;
	(void)symbol;
	return NULL;
}

const char *bionic_dlerror(void)
{
	return "built with FAKE_ONLY=1: no bionic_translation (use -F)";
}
