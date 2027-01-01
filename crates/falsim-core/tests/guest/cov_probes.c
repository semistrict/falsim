/* SPDX-License-Identifier: MIT */
/*
 * A guest program for tests/coverage.rs, built static on the host and run as
 * a cluster node's root. Its modes:
 *
 *	cov_probes probe N	N hits of probe "loop", every 7th also "seven"
 *	cov_probes plain N	the same loop with plain stores instead of probes
 *	cov_probes phases	probe "phase-a", sleep, "phase-b", sleep, "phase-c"
 *	cov_probes buggify N	N calls of BUGGIFY "site-0" .. "site-15", round robin
 *
 * Every mode writes one line of the same length and exits 0, so two modes
 * that make the same exits make the same steps.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "falsim.h"

static volatile unsigned long sink;

static void say(const char *what, unsigned long n)
{
	char line[64];
	int len = snprintf(line, sizeof line, "%-8s %20lu\n", what, n);

	(void)!write(1, line, (size_t)len);
}

static void pause_ms(long ms)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = ms * 1000000L };

	nanosleep(&ts, NULL);
}

/* The reader incorrectly assumes a writer on another node has published
 * by its local deadline. Require eventual delivery to rule out packet loss. */
static int publish_race(int writer)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(5500),
		.sin_addr.s_addr = inet_addr("10.0.0.2"),
	};
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 2;
	if (writer) {
		pause_ms(200);
		FALSIM_PROBE("publish");
		if (sendto(fd, "a", 1, 0, (struct sockaddr *)&addr, sizeof addr) != 1)
			return 3;
		pause_ms(300);
	} else {
		if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0)
			return 4;
		pause_ms(215);
		FALSIM_PROBE("read");
		char byte;
		int ready = recv(fd, &byte, 1, MSG_DONTWAIT) == 1;
		if (!ready && recv(fd, &byte, 1, 0) != 1)
			return 5;
		FALSIM_ALWAYS(ready, "read-before-publish", "reader assumed publication");
	}
	return 0;
}

/* Source A hands off to B; B emits a named probe on acceptance and replies.
 * Used to verify explicit event-triggered `after_probe` faults. */
static int handoff_race(int sender)
{
	struct sockaddr_in b_addr = {
		.sin_family = AF_INET,
		.sin_port = htons(5501),
		.sin_addr.s_addr = inet_addr("10.0.0.2"),
	};
	struct sockaddr_in a_addr = {
		.sin_family = AF_INET,
		.sin_port = htons(5502),
		.sin_addr.s_addr = inet_addr("10.0.0.1"),
	};
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return 2;
	if (sender) {
		if (bind(fd, (struct sockaddr *)&a_addr, sizeof a_addr) < 0)
			return 3;
		struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		pause_ms(60);
		if (sendto(fd, "h", 1, 0, (struct sockaddr *)&b_addr, sizeof b_addr) != 1)
			return 4;
		char byte;
		int got_ack = recv(fd, &byte, 1, 0) == 1;
		FALSIM_ALWAYS(got_ack, "handoff-ack-lost", "handoff reply from B was lost");
	} else {
		if (bind(fd, (struct sockaddr *)&b_addr, sizeof b_addr) < 0)
			return 5;
		char byte;
		if (recv(fd, &byte, 1, 0) != 1)
			return 6;
		FALSIM_PROBE("handoff_accepted");
		if (sendto(fd, "k", 1, 0, (struct sockaddr *)&a_addr, sizeof a_addr) != 1)
			return 7;
		pause_ms(200);
	}
	return 0;
}

static int check_site0(void)
{
	return FALSIM_BUGGIFY("site-0");
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "";
	unsigned long n = argc > 2 ? strtoul(argv[2], NULL, 10) : 0;

	if (strcmp(mode, "publish-race") == 0)
		return publish_race(n);
	if (strcmp(mode, "handoff-race") == 0)
		return handoff_race(n);
	if (strcmp(mode, "probe") == 0) {
		for (unsigned long i = 0; i < n; i++) {
			FALSIM_PROBE("loop");
			if (i % 7 == 0)
				FALSIM_PROBE("seven");
		}
		say("probe", n);
	} else if (strcmp(mode, "plain") == 0) {
		for (unsigned long i = 0; i < n; i++) {
			sink++;
			if (i % 7 == 0)
				sink++;
		}
		say("plain", n);
	} else if (strcmp(mode, "phases") == 0) {
		FALSIM_PROBE("phase-a");
		pause_ms(100);
		FALSIM_PROBE("phase-b");
		pause_ms(100);
		FALSIM_PROBE("phase-c");
		say("phases", 3);
	} else if (strcmp(mode, "paced") == 0) {
		long gap_ms = argc > 3 ? strtol(argv[3], NULL, 10) : 40;

		for (unsigned long i = 0; i < n; i++) {
			FALSIM_PROBE("loop");
			if (i + 1 < n)
				pause_ms(gap_ms);
		}
		say("paced", n);
	} else if (strcmp(mode, "warmup-fail") == 0) {
		FALSIM_ALWAYS(0, "warmup-invariant", "before-root");
		pause_ms(120);
		say("warmup", 1);
	} else if (strcmp(mode, "post-warm-buggify") == 0) {
		pause_ms(60);
		for (int i = 0; i < 64; i++) {
			if (check_site0()) {
				FALSIM_ALWAYS(0, "post-warm-buggify-fail", "fired");
				return 1;
			}
		}
		say("pwbug", 0);
	} else if (strcmp(mode, "sibling-branch") == 0) {
		pause_ms(20);
		unsigned char *cov = falsim_cov();
		int enabled = cov && __atomic_load_n(
					     falsim_cov_u32(cov, FALSIM_COV_BUGGIFY_ENABLED),
					     __ATOMIC_ACQUIRE);

		if (enabled) {
			FALSIM_ALWAYS(0, "branch-a-invariant", "from-a");
			say("branchA", 1);
			pause_ms(40);
			return 1;
		}
		FALSIM_ALWAYS(0, "branch-b-invariant", "from-b");
		FALSIM_ALWAYS(0, "branch-b-extra", "from-b-2");
		say("branchB", 2);
		pause_ms(40);
	} else if (strcmp(mode, "buggify") == 0) {
		unsigned long fired = 0;

		/* FALSIM_BUGGIFY takes a literal: sixteen call sites. */
		for (unsigned long i = 0; i < n; i++) {
			int f = 0;

			switch (i % 16) {
			case 0: f = check_site0(); break;
			case 1: f = FALSIM_BUGGIFY("site-1"); break;
			case 2: f = FALSIM_BUGGIFY("site-2"); break;
			case 3: f = FALSIM_BUGGIFY("site-3"); break;
			case 4: f = FALSIM_BUGGIFY("site-4"); break;
			case 5: f = FALSIM_BUGGIFY("site-5"); break;
			case 6: f = FALSIM_BUGGIFY("site-6"); break;
			case 7: f = FALSIM_BUGGIFY("site-7"); break;
			case 8: f = FALSIM_BUGGIFY("site-8"); break;
			case 9: f = FALSIM_BUGGIFY("site-9"); break;
			case 10: f = FALSIM_BUGGIFY("site-10"); break;
			case 11: f = FALSIM_BUGGIFY("site-11"); break;
			case 12: f = FALSIM_BUGGIFY("site-12"); break;
			case 13: f = FALSIM_BUGGIFY("site-13"); break;
			case 14: f = FALSIM_BUGGIFY("site-14"); break;
			default: f = FALSIM_BUGGIFY("site-15"); break;
			}
			fired += (unsigned long)f;
		}
		say("buggify", fired);
	} else if (strcmp(mode, "max") == 0) {
		for (unsigned long i = 0; i < n; i++) {
			FALSIM_PROBE_MAX("loop", i);
		}
		FALSIM_PROBE("loop");
		say("max", n);
	} else if (strcmp(mode, "state-tags") == 0) {
		/*
		 * Zero-exit semantic state tags + per-branch probe_max: node argument
		 * `n` selects distinct phase values on slot 0 so two nodes overlap
		 * on (Draining x Fencing) across multiple sample intervals.
		 */
		uint64_t phase_a = (uint64_t)(n + 1);
		uint64_t phase_b = (uint64_t)(n + 10);

		FALSIM_STATE_TAG(0, phase_a);
		FALSIM_PROBE_MAX("ops_done", (uint64_t)(n + 5));
		pause_ms(40);
		FALSIM_STATE_TAG(0, phase_b);
		FALSIM_PROBE_MAX("ops_done", (uint64_t)(n + 12));
		pause_ms(40);
		FALSIM_STATE_CLEAR(0);
		say("states", n);
	} else {
		say("usage", 0);
		return 2;
	}
	return 0;
}
