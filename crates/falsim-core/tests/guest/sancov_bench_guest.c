/* SPDX-License-Identifier: MIT */
/*
 * Benchmark guest binary with a 2 MiB SanCov edge-counter section mapped onto
 * /dev/falsim-cov via sdk/c/falsim-cov.c and sdk/c/falsim-cov.ld.
 *
 * Models a large instrumented service (such as cladefsd) that registers ~2 MiB
 * of SanCov counters at startup, warms up, and then increments counters spread
 * across hundreds of counter pages on every exploration branch.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "falsim.h"

#define SYNTH_PAGES 512u
#define SYNTH_BYTES (SYNTH_PAGES * 4096u)

static uint8_t synth_edges[SYNTH_BYTES]
	__attribute__((section("__sancov_cntrs"), aligned(4096), used));

static void sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = ms * 1000000L };

	nanosleep(&ts, NULL);
}

static uint64_t read_seed(void)
{
	uint64_t v = 0;
	int fd = open("/dev/urandom", O_RDONLY);

	if (fd >= 0) {
		(void)!read(fd, &v, sizeof v);
		close(fd);
	}
	return v;
}

static void touch_pages(uint32_t first_page, uint32_t count, uint64_t seed)
{
	uint64_t x = seed ^ 0x9e3779b97f4a7c15ULL;

	for (uint32_t i = 0; i < count; i++) {
		uint32_t page = (first_page + i) % SYNTH_PAGES;
		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		uint32_t off = (uint32_t)(x & 4095u);
		uint8_t *slot = &synth_edges[page * 4096u + off];
		uint8_t c = __atomic_load_n(slot, __ATOMIC_RELAXED);

		if (c < 255u)
			__atomic_store_n(slot, (uint8_t)(c + 1u), __ATOMIC_RELAXED);
	}
}

int main(int argc, char **argv)
{
	uint32_t branch_pages = argc > 1 ? (uint32_t)strtoul(argv[1], NULL, 10) : 400u;

	if (branch_pages > SYNTH_PAGES)
		branch_pages = SYNTH_PAGES;

	/* Warm-up: touch 64 counter pages, emit ready probe, pause past warm root. */
	touch_pages(0u, 64u, 1ULL);
	FALSIM_PROBE("sancov_bench_warm");
	sleep_ms(60);

	/* Post-warm branch work: diverge via /dev/urandom and touch SanCov pages. */
	uint64_t seed = read_seed();

	for (int round = 0; round < 3; round++) {
		touch_pages((uint32_t)((seed + (uint64_t)round * 17u) % SYNTH_PAGES),
			    branch_pages, seed + (uint64_t)round);
		sleep_ms(5);
	}
	FALSIM_PROBE("sancov_bench_done");
	printf("done %016llx\n", (unsigned long long)seed);
	return 0;
}
