// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * t2-haptic: play a vibration pattern on the Titan 2's motor through the kernel's
 * force-feedback interface (the regulator-haptic driver: DT node "vibrator", MT6369 VIBR LDO,
 * input device "regulator-haptic", FF_RUMBLE only). For tests and scripts; a desktop does the
 * same through the same input device.
 *
 *   t2-haptic [-d /dev/input/eventN] [-m MAGNITUDE] PATTERN
 *     PATTERN   ON[,OFF,ON,...] in ms, e.g. 30 (fingerprint match) or 40,60,40 (no match)
 *     -d        the device (default: the first event device named "regulator-haptic")
 *     -m        0..65535 (default 65535; our DT has min = max = 2.8 V, so any non-zero
 *               magnitude runs the motor at 2.8 V)
 * Needs read-write access to the event device (group input). Exit 0, 1 no device, 2 usage.
 *
 * Copyright (c) 2026 serlk <22211586+Serlk@users.noreply.github.com>
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/input.h>
#include <sys/ioctl.h>

#define NAME "regulator-haptic"

static int find_device(char *path, size_t max)
{
	DIR *d = opendir("/sys/class/input");
	struct dirent *e;
	int found = -1;

	if (!d)
		return -1;
	while ((e = readdir(d))) {
		char p[300], name[128] = "";
		FILE *f;

		if (strncmp(e->d_name, "event", 5))
			continue;
		snprintf(p, sizeof(p), "/sys/class/input/%s/device/name", e->d_name);
		f = fopen(p, "r");
		if (!f)
			continue;
		if (fgets(name, sizeof(name), f))
			name[strcspn(name, "\n")] = 0;
		fclose(f);
		if (!strcmp(name, NAME)) {
			snprintf(path, max, "/dev/input/%s", e->d_name);
			found = 0;
			break;
		}
	}
	closedir(d);
	return found;
}

static int play(int fd, int ms, unsigned mag)
{
	struct ff_effect fx = { .type = FF_RUMBLE, .id = -1 };
	struct input_event ev = { .type = EV_FF };

	fx.u.rumble.strong_magnitude = mag;
	fx.u.rumble.weak_magnitude = mag;
	fx.replay.length = ms;
	if (ioctl(fd, EVIOCSFF, &fx) < 0)
		return -errno;
	ev.code = fx.id;
	ev.value = 1;		/* play once */
	if (write(fd, &ev, sizeof(ev)) != sizeof(ev))
		return -errno;
	usleep(ms * 1000);
	ioctl(fd, EVIOCRMFF, fx.id);
	return 0;
}

int main(int argc, char **argv)
{
	char dev[300] = "", *pat, *tok, *save = NULL;
	unsigned mag = 65535;
	int opt, fd, on = 1, rc;

	while ((opt = getopt(argc, argv, "d:m:h")) != -1) {
		if (opt == 'd')
			snprintf(dev, sizeof(dev), "%s", optarg);
		else if (opt == 'm')
			mag = strtoul(optarg, NULL, 0) & 0xffff;
		else
			goto usage;
	}
	if (optind != argc - 1)
		goto usage;
	if (!dev[0] && find_device(dev, sizeof(dev))) {
		fprintf(stderr, "t2-haptic: no input device named %s\n", NAME);
		return 1;
	}
	fd = open(dev, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "t2-haptic: %s: %s\n", dev, strerror(errno));
		return 1;
	}
	pat = strdup(argv[optind]);
	for (tok = strtok_r(pat, ",", &save); tok; tok = strtok_r(NULL, ",", &save), on = !on) {
		int ms = atoi(tok);

		if (ms <= 0 || ms > 5000)
			continue;
		if (!on) {
			usleep(ms * 1000);
			continue;
		}
		rc = play(fd, ms, mag);
		if (rc) {
			fprintf(stderr, "t2-haptic: %s: %s\n", dev, strerror(-rc));
			return 1;
		}
	}
	close(fd);
	return 0;
usage:
	fprintf(stderr, "usage: t2-haptic [-d /dev/input/eventN] [-m 0..65535] ON[,OFF,ON,...]  (ms)\n");
	return 2;
}
