/* SPDX-License-Identifier: MIT */
/*
 * Guest binary for probe-triggered fault/fork exploration tests.
 *
 * Boot 1 creates and fsyncs /data/started, sleeps past the warm root, emits
 * FALSIM_PROBE("critical_commit"), pauses briefly (3ms) to represent a narrow
 * uncommitted crash window, then creates and fsyncs /data/committed.
 *
 * Boot 2 (after a crash + restart) observes /data/started: if /data/committed
 * is missing, the crash landed inside the narrow window right after the probe
 * and triggers FALSIM_ALWAYS(0, "lost-commit-window", ...).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "falsim.h"

static void pause_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static int file_exists(const char *path)
{
	struct stat st;

	return stat(path, &st) == 0;
}

static void create_and_sync(const char *path, const char *body)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror(path);
		_exit(20);
	}
	size_t len = strlen(body);
	if (write(fd, body, len) != (ssize_t)len) {
		perror("write");
		_exit(21);
	}
	if (fsync(fd) != 0) {
		perror("fsync");
		_exit(22);
	}
	close(fd);
	int dfd = open("/data", O_RDONLY | O_DIRECTORY);
	if (dfd >= 0) {
		(void)fsync(dfd);
		close(dfd);
	}
}

int main(void)
{
	if (file_exists("/data/started")) {
		if (!file_exists("/data/committed")) {
			FALSIM_ALWAYS(0, "lost-commit-window", "crashed-before-fsync");
			return 1;
		}
		printf("RECOVERED_OK\n");
		fflush(stdout);
		return 0;
	}

	/* Warm-up phase (before warm root at 20ms). */
	pause_ms(45);

	/* Persist pre-commit marker so a reboot knows we entered the critical step. */
	create_and_sync("/data/started", "boot1\n");

	/* Narrow ~4ms window right after emitting the watched probe. */
	FALSIM_PROBE("critical_commit");
	pause_ms(4);
	create_and_sync("/data/committed", "done\n");

	/* Stay alive briefly so restarted boots or delayed faults can settle. */
	pause_ms(120);
	printf("BOOT1_DONE\n");
	fflush(stdout);
	return 0;
}
