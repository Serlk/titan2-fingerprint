// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * pam-try: minimal PAM driver for the t2-fprintd bench and the PAM stack tests (Alpine has no
 * pamtester):
 *   pam-try SERVICE USER                 pam_authenticate; prompts answered with ""
 *   pam-try [-c CONFDIR] [-p] SERVICE USER
 *       -c  read the service from CONFDIR (pam_start_confdir) instead of /etc/pam.d
 *       -p  pam_chauthtok instead of pam_authenticate
 *       prompts are answered in order from T2_PAM_ANSWERS ("a:b:c"), then with ""
 * Messages are printed ("pam-try: [STYLE] TEXT"); exit 0 on PAM_SUCCESS, else 1.
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <security/pam_appl.h>

static char *answers;

static int conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data)
{
	struct pam_response *r = calloc(n, sizeof(*r));
	int i;

	(void)data;
	for (i = 0; i < n; i++) {
		printf("pam-try: [%d] %s\n", msg[i]->msg_style, msg[i]->msg ? msg[i]->msg : "");
		if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
			char *a = answers ? strsep(&answers, ":") : NULL;

			r[i].resp = strdup(a ? a : "");
		}
	}
	fflush(stdout);
	*resp = r;
	return PAM_SUCCESS;
}

int main(int argc, char **argv)
{
	struct pam_conv c = { conv, NULL };
	const char *confdir = NULL;
	pam_handle_t *h;
	int rc, opt, chauthtok = 0;

	while ((opt = getopt(argc, argv, "c:p")) != -1) {
		if (opt == 'c')
			confdir = optarg;
		else if (opt == 'p')
			chauthtok = 1;
		else
			return 2;
	}
	if (argc - optind != 2) {
		fprintf(stderr, "usage: pam-try [-c confdir] [-p] SERVICE USER\n");
		return 2;
	}
	answers = getenv("T2_PAM_ANSWERS") ? strdup(getenv("T2_PAM_ANSWERS")) : NULL;
	if (confdir)
		rc = pam_start_confdir(argv[optind], argv[optind + 1], &c, confdir, &h);
	else
		rc = pam_start(argv[optind], argv[optind + 1], &c, &h);
	if (rc == PAM_SUCCESS)
		rc = chauthtok ? pam_chauthtok(h, 0) : pam_authenticate(h, 0);
	printf("pam-try: %s %s: %s\n", argv[optind], argv[optind + 1], pam_strerror(h, rc));
	pam_end(h, rc);
	return rc == PAM_SUCCESS ? 0 : 1;
}
