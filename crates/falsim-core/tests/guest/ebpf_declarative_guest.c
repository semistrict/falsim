/* SPDX-License-Identifier: MIT */
/*
 * Zero-loader guest workload for testing Falsim's built-in declarative eBPF
 * compiler and falsim-init auto-attachment (fentry, fexit retval() with
 * automatic BTF nargs resolution, raw_tp, track proc across execve + worker
 * threads + restarts, counters, state_set/clear, fail with bpf_snprintf,
 * explore snapshot rewind, and CompareMachine::Every replay determinism).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "falsim.h"

struct write_req {
	const char *path;
	size_t len;
};

static void *tokio_worker_fn(void *arg)
{
	struct write_req *req = (struct write_req *)arg;

	/* Rename thread comm so only TGID tracking (not comm == "cladefsd") matches. */
	if (prctl(PR_SET_NAME, "tokio-runtime-w", 0, 0, 0) != 0) {
		perror("prctl(PR_SET_NAME)");
		return (void *)1;
	}

	int fd = open(req->path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	if (fd < 0) {
		perror("open worker file");
		return (void *)2;
	}
	char *buf = malloc(req->len);
	if (!buf) {
		close(fd);
		return (void *)3;
	}
	memset(buf, 'A', req->len);

	ssize_t n = write(fd, buf, req->len);
	if (n != (ssize_t)req->len) {
		fprintf(stderr, "worker write failed: %zd (%s)\n", n, strerror(errno));
		free(buf);
		close(fd);
		return (void *)4;
	}
	fsync(fd);
	free(buf);
	close(fd);
	return NULL;
}

static int run_worker_write(const char *path, size_t len)
{
	pthread_t th;
	struct write_req req = { .path = path, .len = len };
	void *ret = NULL;

	if (pthread_create(&th, NULL, tokio_worker_fn, &req) != 0) {
		perror("pthread_create");
		return 1;
	}
	if (pthread_join(th, &ret) != 0 || ret != NULL) {
		fprintf(stderr, "worker thread failed: %p\n", ret);
		return 2;
	}
	return 0;
}

static int run_unrelated_proc(void)
{
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		execl("/bin/sh", "sh", "-c",
		      "echo unrelated > /data/unrelated.bin; /falsim/tools/bin/sync",
		      (char *)NULL);
		_exit(127);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "unrelated child failed: status=%d\n", status);
		return 2;
	}
	return 0;
}

static int spawn_self(const char *self_path, const char *mode)
{
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		execl(self_path, "cladefsd", mode, (char *)NULL);
		_exit(127);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "child %s failed: status=%d\n", mode, status);
		return 2;
	}
	return 0;
}

static void emit_setup_complete(void)
{
	int fd = open("/dev/falsim", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd >= 0) {
		const char *msg =
			"{\"antithesis_setup\":{\"status\":\"complete\"}}\n";
		(void)!write(fd, msg, strlen(msg));
		close(fd);
	}
}

static volatile int uprobe_sink;

__attribute__((noinline))
int uprobe_stage_one(int x)
{
	int v = x + 1;
	asm volatile("" : "+r"(v));
	uprobe_sink += v;
	return v;
}

__attribute__((noinline))
int uprobe_stage_two(int x)
{
	int v = x * 3;
	asm volatile("" : "+r"(v));
	uprobe_sink += v;
	return v;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "basic";

	if (strcmp(mode, "basic") == 0) {
		/* Unrelated process must NOT trigger proc == "cladefsd" hooks. */
		if (run_unrelated_proc() != 0)
			return 10;

		/* Multi-threaded worker with renamed comm ("tokio-runtime-w") MUST match. */
		if (run_worker_write("/data/w1.bin", 128) != 0)
			return 11;
		if (run_worker_write("/data/w2.bin", 256) != 0)
			return 12;

		/* Main thread syncs twice. */
		sync();
		sync();

		FALSIM_PROBE("decl_guest_basic_done");
		return 0;
	}

	if (strcmp(mode, "restart_parent") == 0) {
		/* Run two sequential execve instances of cladefsd to test TGID update across restarts. */
		if (spawn_self("/cladefsd", "restart_child") != 0)
			return 20;
		if (spawn_self("/cladefsd", "restart_child") != 0)
			return 21;
		FALSIM_PROBE("decl_guest_restart_done");
		return 0;
	}

	if (strcmp(mode, "restart_child") == 0) {
		if (run_worker_write("/data/restart.bin", 64) != 0)
			return 22;
		return 0;
	}

	if (strcmp(mode, "fail") == 0) {
		if (run_worker_write("/data/small.bin", 128) != 0)
			return 30;
		/* 1024 >= 512 triggers declarative fail("ebpf_cladefsd_buffered_write", ...). */
		if (run_worker_write("/data/big.bin", 1024) != 0)
			return 31;
		return 0;
	}

	if (strcmp(mode, "explore") == 0) {
		/* eBPF was already attached by falsim-init BEFORE setup_complete. */
		emit_setup_complete();
		usleep(10000);
		if (run_worker_write("/data/exp.bin", 192) != 0)
			return 40;
		sync();
		FALSIM_PROBE("decl_guest_explore_done");
		return 0;
	}

	if (strcmp(mode, "raw_obj") == 0) {
		sync();
		sync();
		FALSIM_PROBE("decl_guest_raw_obj_done");
		return 0;
	}

	if (strcmp(mode, "uprobe") == 0) {
		int sum = 0;
		for (int i = 0; i < 4; i++)
			sum += uprobe_stage_one(i);
		(void)uprobe_stage_two(sum);
		FALSIM_PROBE("decl_guest_uprobe_done");
		return 0;
	}

	if (strcmp(mode, "uprobe_disarm") == 0) {
		int sum = 0;
		for (int i = 0; i < 4; i++)
			sum += uprobe_stage_one(i);
		usleep(20000);
		for (int i = 0; i < 4; i++)
			sum += uprobe_stage_one(i + 10);
		(void)uprobe_stage_two(sum);
		FALSIM_PROBE("decl_guest_uprobe_disarm_done");
		return 0;
	}

	fprintf(stderr, "unknown mode: %s\n", mode);
	return 2;
}
