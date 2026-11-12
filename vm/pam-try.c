// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pam-try: minimal PAM authentication driver for the t2-fprintd bench
 * (Alpine has no pamtester): pam-try SERVICE USER -> exit 0 on PAM_SUCCESS.
 * Prompts are answered with an empty string; messages are printed.
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <security/pam_appl.h>

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
	struct pam_response *r = calloc(n, sizeof(*r));
	int i;

	(void)data;
	for (i = 0; i < n; i++) {
		printf("pam-try: [%d] %s\n", msg[i]->msg_style, msg[i]->msg ? msg[i]->msg : "");
		if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON)
			r[i].resp = strdup("");
	}
	fflush(stdout);
	*resp = r;
	return PAM_SUCCESS;
}

int main(int argc, char **argv)
{
	struct pam_conv c = { conv, NULL };
	pam_handle_t *h;
	int rc;

	if (argc != 3) {
		fprintf(stderr, "usage: pam-try SERVICE USER\n");
		return 2;
	}
	rc = pam_start(argv[1], argv[2], &c, &h);
	if (rc == PAM_SUCCESS)
		rc = pam_authenticate(h, 0);
	printf("pam-try: %s %s: %s\n", argv[1], argv[2], pam_strerror(h, rc));
	pam_end(h, rc);
	return rc == PAM_SUCCESS ? 0 : 1;
}
