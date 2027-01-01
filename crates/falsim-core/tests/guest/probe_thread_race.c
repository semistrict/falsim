/*
 * Single-node two-thread race instrumented ONLY with FALSIM_PROBE() (no
 * falsim_point() calls). In an ordinary run, worker A executes atomically from
 * `started = 1` through `published = 1` because FALSIM_PROBE("worker_a") makes
 * no VM exit, so worker B always observes `published == 1` (`worker_a -> worker_b`).
 * When guided exploration dynamically arms SetProbePoints for these probes,
 * FALSIM_PROBE("worker_a") takes a synchronous schedule point at entry, letting
 * runnable worker B preempt, log `worker_b` first, and observe `published == 0`.
 */
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>

#include "falsim.h"

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int ready = 0;
static int go = 0;
static _Atomic int started = 0;
static _Atomic int published = 0;

static void pause_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
	nanosleep(&ts, NULL);
}

static void *worker_b(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&mu);
	ready = 1;
	pthread_cond_signal(&cv);
	while (!go)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);

	while (!atomic_load_explicit(&started, memory_order_acquire))
		sched_yield();

	FALSIM_PROBE("worker_b");
	int seen = atomic_load_explicit(&published, memory_order_acquire);
	FALSIM_ALWAYS(seen == 1, "worker-b-before-a", "worker B read before worker A published");
	return NULL;
}

int main(void)
{
	/* Warm the coverage mapping during boot before spawning threads. */
	FALSIM_PROBE("init");

	pthread_t tid;
	if (pthread_create(&tid, NULL, worker_b, NULL) != 0)
		return 2;

	pthread_mutex_lock(&mu);
	while (!ready)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);

	pause_ms(40);

	pthread_mutex_lock(&mu);
	go = 1;
	pthread_cond_signal(&cv);
	pthread_mutex_unlock(&mu);

	atomic_store_explicit(&started, 1, memory_order_release);
	FALSIM_PROBE("worker_a");
	atomic_store_explicit(&published, 1, memory_order_release);

	pthread_join(tid, NULL);
	return 0;
}
