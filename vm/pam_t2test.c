// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pam_t2test: a stand-in for pam_unix in the PC tests of the Titan 2 PAM stacks
 * (vm/pam-stack-dry.sh). The "account password" is the first line of pwfile=PATH.
 *   auth      the token (asked with "Password: ") must equal it: PAM_SUCCESS / PAM_AUTH_ERR
 *   password  preliminary pass: the current password is asked ("Current password: ") and
 *             checked unless the caller is uid 0 (as pam_unix lets root change any password);
 *             update pass: "New password: ", written to pwfile; PAM_AUTHTOK_ERR when the
 *             current one was wrong.
 * Test code only, never installed.
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define PAM_SM_AUTH
#define PAM_SM_PASSWORD
#include <security/pam_modules.h>
#include <security/pam_ext.h>

static const char *pwfile(int argc, const char **argv)
{
	int i;

	for (i = 0; i < argc; i++)
		if (!strncmp(argv[i], "pwfile=", 7))
			return argv[i] + 7;
	return "/nonexistent";
}

static int stored(const char *path, char *pw, size_t n)
{
	FILE *f = fopen(path, "r");

	pw[0] = 0;
	if (!f)
		return -1;
	if (!fgets(pw, n, f))
		pw[0] = 0;
	fclose(f);
	pw[strcspn(pw, "\n")] = 0;
	return 0;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const char *tok = NULL;
	char pw[256];

	(void)flags;
	if (pam_get_authtok(pamh, PAM_AUTHTOK, &tok, "Password: ") != PAM_SUCCESS || !tok)
		return PAM_AUTH_ERR;
	stored(pwfile(argc, argv), pw, sizeof(pw));
	return pw[0] && !strcmp(tok, pw) ? PAM_SUCCESS : PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const char *tok = NULL;
	char pw[256];
	FILE *f;

	stored(pwfile(argc, argv), pw, sizeof(pw));
	if (flags & PAM_PRELIM_CHECK) {
		if (getuid() == 0)
			return PAM_SUCCESS;
		if (pam_get_authtok(pamh, PAM_OLDAUTHTOK, &tok, "Current password: ") != PAM_SUCCESS ||
		    !tok || strcmp(tok, pw))
			return PAM_AUTHTOK_ERR;
		return PAM_SUCCESS;
	}
	if (getuid() != 0) {
		if (pam_get_item(pamh, PAM_OLDAUTHTOK, (const void **)&tok) != PAM_SUCCESS || !tok ||
		    strcmp(tok, pw))
			return PAM_AUTHTOK_ERR;
	}
	tok = NULL;
	if (pam_get_authtok(pamh, PAM_AUTHTOK, &tok, "New password: ") != PAM_SUCCESS || !tok)
		return PAM_AUTHTOK_ERR;
	f = fopen(pwfile(argc, argv), "w");
	if (!f)
		return PAM_AUTHTOK_ERR;
	fprintf(f, "%s\n", tok);
	fclose(f);
	return PAM_SUCCESS;
}
