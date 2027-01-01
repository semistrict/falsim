/*
 * Guest races for named-probe ordering exploration and explicit `after_probe`
 * fault control. Kept separate from `cov_probes.c` so `the_binary_names_its_sites`
 * keeps its pinned site table.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "falsim.h"

static void pause_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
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

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "";
	int role = argc > 2 ? (int)strtol(argv[2], NULL, 10) : 0;

	if (strcmp(mode, "publish-race") == 0)
		return publish_race(role);
	if (strcmp(mode, "handoff-race") == 0)
		return handoff_race(role);
	fprintf(stderr, "unknown mode %s\n", mode);
	return 2;
}
