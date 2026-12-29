/* Guest probe for ARM64 software branch counting (falsim-swcount).
 *
 * Modes:
 *   --clock   Measure CLOCK_MONOTONIC across a pure-CPU loop (0 syscalls).
 *   --preempt Spawn a thread that spins in pure user space with 0 syscalls
 *             while a sleeper thread wakes after 5ms and stops it.
 *   --spin    Pure-CPU infinite loop (tests cluster slice horizon yielding).
 */

#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(2);
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t pure_compute_branches(uint64_t iters) {
    uint64_t acc = 0x123456789abcdef0ULL;
    for (uint64_t i = 0; i < iters; i++) {
        if ((acc ^ i) & 1ULL) {
            acc = (acc >> 1) ^ 0xb4bcd35cULL;
        } else {
            acc = (acc << 1) + i + 3;
        }
        __asm__ volatile("" : "+r"(acc));
    }
    return acc;
}

static atomic_int g_stop = 0;
static atomic_uint_fast64_t g_spin_iters = 0;
static atomic_int g_spinner_ready = 0;

static void *spinner_thread(void *arg) {
    (void)arg;
    uint64_t acc = 0xdeadbeefULL;
    uint64_t iters = 0;
    atomic_store_explicit(&g_spinner_ready, 1, memory_order_release);
    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        if ((acc ^ iters) & 1ULL) {
            acc = (acc >> 1) ^ 0x9e3779b9ULL;
        } else {
            acc = (acc << 1) + iters + 1;
        }
        __asm__ volatile("" : "+r"(acc));
        iters++;
    }
    atomic_store_explicit(&g_spin_iters, iters, memory_order_release);
    return (void *)(uintptr_t)acc;
}

static int run_clock_mode(void) {
    uint64_t t0 = now_ns();
    uint64_t acc = pure_compute_branches(2000000ULL);
    uint64_t t1 = now_ns();
    printf("CLOCK_T0=%llu\n", (unsigned long long)t0);
    printf("CLOCK_T1=%llu\n", (unsigned long long)t1);
    printf("DELTA_NS=%llu\n", (unsigned long long)(t1 - t0));
    printf("ACC=%016llx\n", (unsigned long long)acc);
    fflush(stdout);
    return 0;
}

static int run_preempt_mode(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, spinner_thread, NULL) != 0) {
        perror("pthread_create");
        return 2;
    }
    while (!atomic_load_explicit(&g_spinner_ready, memory_order_acquire)) {
        struct timespec tiny = {0, 100000};
        nanosleep(&tiny, NULL);
    }
    uint64_t t0 = now_ns();
    struct timespec nap = {0, 5000000}; /* 5 ms */
    nanosleep(&nap, NULL);
    uint64_t t1 = now_ns();
    atomic_store_explicit(&g_stop, 1, memory_order_release);
    void *ret = NULL;
    pthread_join(th, &ret);
    uint64_t iters = atomic_load_explicit(&g_spin_iters, memory_order_acquire);
    printf("PREEMPT_OK=1\n");
    printf("NAP_NS=%llu\n", (unsigned long long)(t1 - t0));
    printf("SPIN_ITERS=%llu\n", (unsigned long long)iters);
    printf("SPIN_ACC=%016llx\n", (unsigned long long)(uintptr_t)ret);
    fflush(stdout);
    return (iters > 0) ? 0 : 1;
}

static int run_spin_mode(void) {
    printf("SPIN_START=1\n");
    fflush(stdout);
    uint64_t acc = 1;
    uint64_t i = 0;
    while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
        if ((acc ^ i) & 1ULL) {
            acc = (acc >> 1) ^ 0x517cc1b7ULL;
        } else {
            acc = (acc << 1) + i + 7;
        }
        __asm__ volatile("" : "+r"(acc));
        i++;
    }
    return (int)acc;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s --clock|--preempt|--spin\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--clock") == 0) {
        return run_clock_mode();
    }
    if (strcmp(argv[1], "--preempt") == 0) {
        return run_preempt_mode();
    }
    if (strcmp(argv[1], "--spin") == 0) {
        return run_spin_mode();
    }
    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
