/* Multi-threaded adversarial stress test for falsim-swcount:
 * - Virtualized x18 and x28 GPRs (arithmetic, STP/LDP, CBZ/CBNZ, TBZ/TBNZ, BLR)
 * - LL/SC exclusive monitors (LDXR/STXR) under branch counting + preemption
 * - 128-bit NEON register preservation across chain/indirect/preempt traps
 * - Synchronous SIGSEGV recovery with ucontext PC + x18/x28 register inspection
 * - 8 concurrent pthreads exercising shared code cache and per-thread caches
 */

#define _GNU_SOURCE
#include <arm_neon.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>

static volatile uint64_t g_llsc_counter = 0;
static volatile int g_sigsegv_count = 0;

static uint64_t __attribute__((noinline)) helper_add(uint64_t a, uint64_t b) {
    return a + b + 3;
}

static uint64_t __attribute__((noinline)) test_x18_x28_ops(uint64_t seed) {
    uint64_t out = 0;
    uint64_t (*fn)(uint64_t, uint64_t) = helper_add;
    __asm__ volatile(
        "mov x18, %[seed]\n\t"
        "eor x15, %[seed], #0x3333333333333333\n\t"
        "eor x28, %[seed], #0x5555555555555555\n\t"
        "stp x18, x15, [sp, #-16]!\n\t"
        "mov x18, #0\n\t"
        "mov x15, #0\n\t"
        "ldp x18, x15, [sp], #16\n\t"
        "cbz x18, 1f\n\t"
        "add x18, x18, #7\n\t"
        "1:\n\t"
        "tbnz x15, #0, 2f\n\t"
        "add x15, x15, #11\n\t"
        "2:\n\t"
        "add %[out], x18, x15\n\t"
        "eor %[out], %[out], x28\n\t"
        : [out] "=&r"(out)
        : [seed] "r"(seed)
        : "x15", "x18", "x28", "memory"
    );
    out ^= fn(seed, out);
    return out;
}

static void __attribute__((noinline)) llsc_inc(volatile uint64_t *ptr, int iters) {
    for (int i = 0; i < iters; i++) {
        uint64_t tmp;
        uint32_t status;
        __asm__ volatile(
            "1:\n\t"
            "ldaxr %[tmp], [%[ptr]]\n\t"
            "add   %[tmp], %[tmp], #1\n\t"
            "stlxr %w[st], %[tmp], [%[ptr]]\n\t"
            "cbnz  %w[st], 1b\n\t"
            : [tmp] "=&r"(tmp), [st] "=&r"(status)
            : [ptr] "r"(ptr)
            : "memory"
        );
    }
}

static uint64_t __attribute__((noinline)) test_neon_preserve(uint64_t tid) {
    uint64x2_t a = {0x1111222233334444ULL + tid, 0x5555666677778888ULL ^ tid};
    uint64x2_t b = {0x9999AAAABBBBCCCCULL + tid, 0xDDDDEEEEFFFF0001ULL ^ tid};
    uint64x2_t acc = a;
    for (int i = 0; i < 4000; i++) {
        uint64_t v = test_x18_x28_ops(tid * 10000ULL + (uint64_t)i);
        uint64x2_t inc = {v, v ^ 0xA5A5A5A5A5A5A5A5ULL};
        acc = veorq_u64(vaddq_u64(acc, b), inc);
    }
    return vgetq_lane_u64(acc, 0) ^ vgetq_lane_u64(acc, 1);
}

static void segv_handler(int sig, siginfo_t *si, void *uctx) {
    (void)sig;
    (void)si;
    ucontext_t *uc = (ucontext_t *)uctx;
    g_sigsegv_count++;
    /* Skip the faulting 4-byte LDR instruction and bump x18 as a marker. */
    uc->uc_mcontext.pc += 4;
    uc->uc_mcontext.regs[18] += 0x100;
}

static uint64_t __attribute__((noinline)) test_sigsegv_recovery(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSEGV, &sa, NULL) != 0) {
        perror("sigaction");
        exit(2);
    }
    volatile uint64_t *bad = NULL;
    uint64_t after_x18 = 0;
    __asm__ volatile(
        "mov x18, #0x42\n\t"
        "ldr x0, [%[bad]]\n\t"
        "mov %[out], x18\n\t"
        : [out] "=r"(after_x18)
        : [bad] "r"(bad)
        : "x0", "x18", "memory"
    );
    return after_x18;
}

static void *worker(void *arg) {
    uint64_t tid = (uint64_t)(uintptr_t)arg;
    llsc_inc(&g_llsc_counter, 5000);
    uint64_t h = test_neon_preserve(tid);
    return (void *)(uintptr_t)h;
}

int main(int argc, char **argv) {
    uint64_t segv_res = test_sigsegv_recovery();
    if (g_sigsegv_count != 1 || segv_res != 0x142) {
        fprintf(stderr, "FAIL sigsegv: count=%d res=0x%llx\n",
                g_sigsegv_count, (unsigned long long)segv_res);
        return 1;
    }

    if (argc > 1 && strcmp(argv[1], "--det") == 0) {
        /* Avoid LL/SC in --det: host timer IRQs can spuriously retry stlxr. */
        uint64_t h = test_neon_preserve(1);
        printf("OK det sigsegv=%d hash=%016llx\n",
               g_sigsegv_count,
               (unsigned long long)h);
        return 0;
    }

    pthread_t threads[8];
    for (int i = 0; i < 8; i++) {
        if (pthread_create(&threads[i], NULL, worker, (void *)(uintptr_t)(i + 1)) != 0) {
            perror("pthread_create");
            return 2;
        }
    }
    uint64_t total_hash = 0;
    for (int i = 0; i < 8; i++) {
        void *res = NULL;
        pthread_join(threads[i], &res);
        total_hash ^= (uint64_t)(uintptr_t)res;
    }

    if (g_llsc_counter != 8ULL * 5000ULL) {
        fprintf(stderr, "FAIL llsc: got=%llu want=%llu\n",
                (unsigned long long)g_llsc_counter, 8ULL * 5000ULL);
        return 3;
    }

    printf("OK llsc=%llu sigsegv=%d hash=%016llx\n",
           (unsigned long long)g_llsc_counter,
           g_sigsegv_count,
           (unsigned long long)total_hash);
    return 0;
}
