/* SPDX-License-Identifier: MIT */
/*
 * Mixed-version guest binary compiled twice (-DMIXED_NODE_VER=1 and =2) into
 * two distinct .erofs rootfs images for heterogeneous cluster testing.
 *
 * Each version emits version-specific probes, a shared probe name, a
 * version-specific BUGGIFY site, a version-specific SanCov branch, and reads
 * /etc/node-version from its own rootfs to prove per-node RestartTemplate and
 * rootfs isolation across fast restarts and exploration rewinds.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "falsim.h"

#ifndef MIXED_NODE_VER
#define MIXED_NODE_VER 1
#endif

static void pause_ms(long ms)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = ms * 1000000L };

	nanosleep(&ts, NULL);
}

static void read_version_file(char *buf, size_t cap)
{
	FILE *f = fopen("/etc/node-version", "r");

	if (!f) {
		snprintf(buf, cap, "missing");
		return;
	}
	if (!fgets(buf, (int)cap, f)) {
		snprintf(buf, cap, "empty");
	}
	fclose(f);
	size_t n = strlen(buf);
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
		buf[--n] = '\0';
	}
}

#if MIXED_NODE_VER == 1
static int version_work(int step)
{
	FALSIM_PROBE("mixed.shared");
	FALSIM_PROBE("mixed.v1_only");
	FALSIM_PROBE_MAX("mixed.v1_max", (unsigned long)(step + 1));
	if (FALSIM_BUGGIFY("mixed.v1_bug")) {
		FALSIM_PROBE("mixed.v1_bug_fired");
		return 11;
	}
	return 10;
}
#else
__attribute__((noinline))
static int v2_extra_branch(int step)
{
	if (step == 0)
		return 1;
	if (step == 1)
		return 2;
	if ((step & 1) == 0)
		return 3;
	return 4;
}

static int version_work(int step)
{
	int extra = v2_extra_branch(step);

	FALSIM_PROBE("mixed.shared");
	FALSIM_PROBE("mixed.v2_only");
	FALSIM_PROBE_MAX("mixed.v2_max", (unsigned long)(step + 2));
	if (FALSIM_BUGGIFY("mixed.v2_bug")) {
		FALSIM_PROBE("mixed.v2_bug_fired");
		return 22 + extra;
	}
	return 20 + extra;
}
#endif

int main(int argc, char **argv)
{
	char root_ver[64];
	int loops = argc > 1 ? atoi(argv[1]) : 4;

	read_version_file(root_ver, sizeof root_ver);
	printf("MIXED_BOOT bin=v%d rootfs=%s inc=%u\n",
	       MIXED_NODE_VER, root_ver, falsim_node_incarnation());
	fflush(stdout);

	for (int i = 0; i < loops; i++) {
		int rc = version_work(i);

		printf("MIXED_TICK bin=v%d step=%d rc=%d\n", MIXED_NODE_VER, i, rc);
		fflush(stdout);
		if (i + 1 < loops)
			pause_ms(40);
	}
	return 0;
}
