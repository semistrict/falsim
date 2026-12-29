/*
 * Multi-threaded guest binary exercising subtle 1-vCPU concurrency races that
 * stay hidden at sched_fuzz_ppm == 0 and are deterministically surfaced when
 * guest kernel schedule/wakeup-order perturbation is enabled.
 *
 * Modes (argv[1]):
 *   futex-postwake  - waker writes phase=1, calls futex_wake(1), then sets
 *                     phase=2; waiter fails if it runs while phase==1.
 *   futex-order     - two waiters park in strict FIFO order (0 then 1) on the
 *                     same futex; fails if futex_wake(1) wakes waiter 1 first.
 *   epoll-order     - four ready pipes in one epoll set; fails if epoll_wait
 *                     returns any order other than [0, 1, 2, 3].
 *   uffd-race       - two threads fault page 0 then page 1 while the UFFD
 *                     handler is paused, plus a post-UFFDIO_COPY wake window;
 *                     fails if faults arrive out of FIFO order or if a
 *                     faulting thread resumes before handler_done==1.
 *   all             - runs all four checks in sequence (default).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/userfaultfd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static long futex_wait(atomic_uint *addr, uint32_t expected)
{
	return syscall(SYS_futex, addr, FUTEX_WAIT_PRIVATE, expected, NULL, NULL, 0);
}

static long futex_wake(atomic_uint *addr, int nr)
{
	return syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, nr, NULL, NULL, 0);
}

static void sleep_us(long us)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = us * 1000L };

	nanosleep(&ts, NULL);
}

/* ---- 1. futex_wake post-wake scheduling window ---- */
struct postwake_state {
	atomic_uint fut;
	atomic_uint parked;
	atomic_uint phase;
	atomic_uint caught;
	atomic_uint stop;
};

static void *postwake_worker(void *arg)
{
	struct postwake_state *st = arg;

	for (;;) {
		/*
		 * Do a few yields so this worker's vruntime stays ahead of
		 * the sleeping main thread, matching a busy worker waiting on
		 * an idle/sleeping coordinator under Linux EEVDF.
		 */
		for (int i = 0; i < 8; i++)
			sched_yield();
		atomic_store_explicit(&st->parked, 1, memory_order_release);
		while (atomic_load_explicit(&st->fut, memory_order_acquire) == 0)
			futex_wait(&st->fut, 0);
		if (atomic_load_explicit(&st->stop, memory_order_acquire))
			break;
		if (atomic_load_explicit(&st->phase, memory_order_acquire) == 1)
			atomic_store_explicit(&st->caught, 1, memory_order_release);
		atomic_store_explicit(&st->fut, 0, memory_order_release);
	}
	return NULL;
}

static int run_futex_postwake(void)
{
	struct postwake_state st = { 0 };
	pthread_t thr;

	if (pthread_create(&thr, NULL, postwake_worker, &st) != 0) {
		perror("pthread_create postwake");
		return 2;
	}
	for (int round = 0; round < 16; round++) {
		while (!atomic_load_explicit(&st.parked, memory_order_acquire))
			sleep_us(200);
		/* Sleep briefly so main has positive EEVDF lag and worker enters futex_wait. */
		sleep_us(500);
		atomic_store_explicit(&st.parked, 0, memory_order_release);
		atomic_store_explicit(&st.phase, 1, memory_order_release);
		atomic_store_explicit(&st.fut, 1, memory_order_release);
		futex_wake(&st.fut, 1);
		/*
		 * Race window: on 1 vCPU without post-wake perturbation, main
		 * keeps the CPU and sets phase=2 before the woken worker runs.
		 */
		atomic_store_explicit(&st.phase, 2, memory_order_release);

		while (atomic_load_explicit(&st.fut, memory_order_acquire) != 0)
			sleep_us(200);
		if (atomic_load_explicit(&st.caught, memory_order_acquire))
			break;
	}
	atomic_store_explicit(&st.stop, 1, memory_order_release);
	atomic_store_explicit(&st.fut, 1, memory_order_release);
	futex_wake(&st.fut, 1);
	pthread_join(thr, NULL);

	if (atomic_load_explicit(&st.caught, memory_order_acquire)) {
		fprintf(stderr, "RACE_CAUGHT: futex-postwake\n");
		return 1;
	}
	return 0;
}

/* ---- 2. Non-FIFO futex waiter selection ---- */
struct order_state {
	atomic_uint fut;
	atomic_uint parked[2];
	atomic_uint woke_first;
	atomic_uint done[2];
};

struct order_arg {
	struct order_state *st;
	int id;
};

static void *order_waiter(void *raw)
{
	struct order_arg *arg = raw;
	struct order_state *st = arg->st;
	int id = arg->id;

	atomic_store_explicit(&st->parked[id], 1, memory_order_release);
	while (atomic_load_explicit(&st->fut, memory_order_acquire) == 0) {
		futex_wait(&st->fut, 0);
		break;
	}
	uint32_t expected = 0;
	atomic_compare_exchange_strong(&st->woke_first, &expected, (uint32_t)(id + 1));
	atomic_store_explicit(&st->done[id], 1, memory_order_release);
	return NULL;
}

static int run_futex_order(void)
{
	for (int round = 0; round < 16; round++) {
		struct order_state st = { 0 };
		struct order_arg a0 = { &st, 0 };
		struct order_arg a1 = { &st, 1 };
		pthread_t t0, t1;

		if (pthread_create(&t0, NULL, order_waiter, &a0) != 0)
			return 2;
		while (!atomic_load_explicit(&st.parked[0], memory_order_acquire))
			sleep_us(200);
		sleep_us(500);

		if (pthread_create(&t1, NULL, order_waiter, &a1) != 0)
			return 2;
		while (!atomic_load_explicit(&st.parked[1], memory_order_acquire))
			sleep_us(200);
		sleep_us(500);

		/* Wake only 1 waiter; FIFO always picks waiter 0. */
		futex_wake(&st.fut, 1);
		while (atomic_load_explicit(&st.woke_first, memory_order_acquire) == 0)
			sleep_us(200);

		uint32_t first = atomic_load_explicit(&st.woke_first, memory_order_acquire);
		atomic_store_explicit(&st.fut, 1, memory_order_release);
		futex_wake(&st.fut, 2);
		pthread_join(t0, NULL);
		pthread_join(t1, NULL);

		if (first == 2) {
			fprintf(stderr, "RACE_CAUGHT: futex-order\n");
			return 1;
		}
	}
	return 0;
}

/* ---- 3. epoll_wait ready-event ordering ---- */
static int run_epoll_order(void)
{
	int pipes[4][2];
	int epfd = epoll_create1(EPOLL_CLOEXEC);

	if (epfd < 0) {
		perror("epoll_create1");
		return 2;
	}
	for (int i = 0; i < 4; i++) {
		if (pipe2(pipes[i], O_NONBLOCK | O_CLOEXEC) != 0) {
			perror("pipe2");
			return 2;
		}
		struct epoll_event ev = {
			.events = EPOLLIN,
			.data.u32 = (uint32_t)i,
		};
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, pipes[i][0], &ev) != 0) {
			perror("epoll_ctl");
			return 2;
		}
	}

	int caught = 0;
	for (int round = 0; round < 16 && !caught; round++) {
		char b = (char)round;
		for (int i = 0; i < 4; i++) {
			if (write(pipes[i][1], &b, 1) != 1) {
				perror("write pipe");
				return 2;
			}
		}
		struct epoll_event out[4];
		int n = epoll_wait(epfd, out, 4, 0);
		if (n != 4) {
			fprintf(stderr, "epoll_wait returned %d (expected 4)\n", n);
			return 2;
		}
		for (int i = 0; i < 4; i++) {
			if (out[i].data.u32 != (uint32_t)i)
				caught = 1;
			char tmp;
			ssize_t r = read(pipes[i][0], &tmp, 1);
			(void)r;
		}
	}

	for (int i = 0; i < 4; i++) {
		close(pipes[i][0]);
		close(pipes[i][1]);
	}
	close(epfd);

	if (caught) {
		fprintf(stderr, "RACE_CAUGHT: epoll-order\n");
		return 1;
	}
	return 0;
}

/* ---- 4. userfaultfd fault-delivery ordering & post-wake race ---- */
struct uffd_faulter_arg {
	unsigned char *page;
	atomic_uint *started;
	atomic_uint *handler_done;
	atomic_uint *postwake_caught;
};

static void *uffd_faulter(void *raw)
{
	struct uffd_faulter_arg *arg = raw;

	/* Burn a little vruntime before faulting so handler has earlier deadline. */
	for (int i = 0; i < 8; i++)
		sched_yield();
	atomic_store_explicit(arg->started, 1, memory_order_release);
	volatile unsigned char val = *arg->page;
	if (val != 0x5a)
		return (void *)(uintptr_t)1;
	if (atomic_load_explicit(arg->handler_done, memory_order_acquire) == 0)
		atomic_store_explicit(arg->postwake_caught, 1, memory_order_release);
	return NULL;
}

static int run_uffd_race(void)
{
	size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
	int uffd = (int)syscall(SYS_userfaultfd, O_CLOEXEC);

	if (uffd < 0) {
		perror("userfaultfd");
		return 2;
	}
	struct uffdio_api api = { .api = UFFD_API, .features = 0 };
	if (ioctl(uffd, UFFDIO_API, &api) != 0) {
		perror("UFFDIO_API");
		close(uffd);
		return 2;
	}
	unsigned char *region = mmap(NULL, page_size * 2, PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (region == MAP_FAILED) {
		perror("mmap");
		close(uffd);
		return 2;
	}
	struct uffdio_register reg = {
		.range = { .start = (uint64_t)(uintptr_t)region, .len = page_size * 2 },
		.mode = UFFDIO_REGISTER_MODE_MISSING,
	};
	if (ioctl(uffd, UFFDIO_REGISTER, &reg) != 0) {
		perror("UFFDIO_REGISTER");
		munmap(region, page_size * 2);
		close(uffd);
		return 2;
	}
	void *src = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (src == MAP_FAILED) {
		perror("mmap src");
		munmap(region, page_size * 2);
		close(uffd);
		return 2;
	}
	memset(src, 0x5a, page_size);

	int caught = 0;
	for (int round = 0; round < 12 && !caught; round++) {
		if (madvise(region, page_size * 2, MADV_DONTNEED) != 0) {
			perror("madvise");
			return 2;
		}
		atomic_uint started0 = 0, started1 = 0;
		atomic_uint done0 = 0, done1 = 0;
		atomic_uint postwake_caught = 0;
		struct uffd_faulter_arg a0 = { region, &started0, &done0, &postwake_caught };
		struct uffd_faulter_arg a1 = { region + page_size, &started1, &done1, &postwake_caught };
		pthread_t t0, t1;

		if (pthread_create(&t0, NULL, uffd_faulter, &a0) != 0)
			return 2;
		while (!atomic_load_explicit(&started0, memory_order_acquire))
			sleep_us(200);
		sleep_us(500);

		if (pthread_create(&t1, NULL, uffd_faulter, &a1) != 0)
			return 2;
		while (!atomic_load_explicit(&started1, memory_order_acquire))
			sleep_us(200);
		sleep_us(500);

		/* Both page 0 and page 1 faults are now pending in FIFO order (0 then 1). */
		for (int k = 0; k < 2; k++) {
			struct uffd_msg msg;
			ssize_t n = read(uffd, &msg, sizeof(msg));
			if (n != (ssize_t)sizeof(msg) || msg.event != UFFD_EVENT_PAGEFAULT) {
				fprintf(stderr, "unexpected uffd read %zd event=%u\n", n, msg.event);
				return 2;
			}
			uint64_t addr = msg.arg.pagefault.address & ~(page_size - 1);
			int page_idx = (addr == (uint64_t)(uintptr_t)(region + page_size)) ? 1 : 0;
			if (k == 0 && page_idx == 1)
				caught = 1;

			struct uffdio_copy copy = {
				.dst = addr,
				.src = (uint64_t)(uintptr_t)src,
				.len = page_size,
				.mode = 0,
			};
			if (ioctl(uffd, UFFDIO_COPY, &copy) != 0) {
				perror("UFFDIO_COPY");
				return 2;
			}
			atomic_store_explicit(page_idx == 0 ? &done0 : &done1, 1, memory_order_release);
		}
		void *r0 = NULL, *r1 = NULL;
		pthread_join(t0, &r0);
		pthread_join(t1, &r1);
		if (r0 != NULL || r1 != NULL)
			return 2;
		if (atomic_load_explicit(&postwake_caught, memory_order_acquire))
			caught = 1;
	}

	munmap(src, page_size);
	munmap(region, page_size * 2);
	close(uffd);

	if (caught) {
		fprintf(stderr, "RACE_CAUGHT: uffd-race\n");
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode = argc > 1 ? argv[1] : "all";

	if (strcmp(mode, "futex-postwake") == 0)
		return run_futex_postwake();
	if (strcmp(mode, "futex-order") == 0)
		return run_futex_order();
	if (strcmp(mode, "epoll-order") == 0)
		return run_epoll_order();
	if (strcmp(mode, "uffd-race") == 0)
		return run_uffd_race();
	if (strcmp(mode, "all") == 0) {
		int rc;
		if ((rc = run_futex_postwake()) != 0)
			return rc;
		if ((rc = run_futex_order()) != 0)
			return rc;
		if ((rc = run_epoll_order()) != 0)
			return rc;
		if ((rc = run_uffd_race()) != 0)
			return rc;
		printf("ALL_CHECKS_PASSED\n");
		return 0;
	}
	fprintf(stderr, "unknown mode: %s\n", mode);
	return 2;
}
