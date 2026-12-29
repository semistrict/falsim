#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* Regression test for ARM64 LL/SC spurious host-preemption retry determinism.
 *
 * When `retries > 0`, a plain `str` to the exclusive address inside the
 * `ldaxr..stlxr` window clears the CPU's local exclusive monitor so `stlxr`
 * fails (`w15 = 1`) and `cbnz w15, 1b` retries `retries` times per iteration.
 * `falsim-swcount` must report the exact same conditional branch count AND
 * translated block count for `--retries 0` and `--retries 5`.
 */
static uint64_t run_llsc_w15(volatile uint64_t *slot, uint32_t iters, uint32_t retries) {
    for (uint32_t i = 0; i < iters; i++) {
        uint64_t val = 0;
        uint32_t rem = retries;
        __asm__ volatile(
            "1:\n"
            "ldaxr %[val], [%[ptr]]\n"
            "cbz   %w[rem], 2f\n"
            "sub   %w[rem], %w[rem], #1\n"
            "str   %[val], [%[ptr]]\n"
            "2:\n"
            "add   %[val], %[val], #1\n"
            "stlxr w15, %[val], [%[ptr]]\n"
            "cbnz  w15, 1b\n"
            : [val] "=&r"(val), [rem] "+&r"(rem)
            : [ptr] "r"(slot)
            : "x15", "memory");
    }
    return *slot;
}

static uint64_t run_llsc_w17(volatile uint64_t *slot, uint32_t iters, uint32_t retries) {
    for (uint32_t i = 0; i < iters; i++) {
        uint64_t val = 0;
        uint32_t rem = retries;
        __asm__ volatile(
            "1:\n"
            "ldaxr %[val], [%[ptr]]\n"
            "cbz   %w[rem], 2f\n"
            "sub   %w[rem], %w[rem], #1\n"
            "str   %[val], [%[ptr]]\n"
            "2:\n"
            "add   %[val], %[val], #1\n"
            "stlxr w17, %[val], [%[ptr]]\n"
            "cbnz  w17, 1b\n"
            : [val] "=&r"(val), [rem] "+&r"(rem)
            : [ptr] "r"(slot)
            : "x17", "memory");
    }
    return *slot;
}

int main(int argc, char **argv) {
    /* Parse single digit branchlessly so argv parsing itself does not vary branch count. */
    uint32_t retries = (argc > 1) ? (uint32_t)(unsigned char)(argv[1][0] - '0') : 0;
    volatile uint64_t a = 0;
    volatile uint64_t b = 0;
    uint64_t ra = run_llsc_w15(&a, 2000, retries);
    uint64_t rb = run_llsc_w17(&b, 2000, retries);
    if (ra != 2000 || rb != 2000) {
        fprintf(stderr, "FAIL: unexpected sums ra=%llu rb=%llu\n",
                (unsigned long long)ra, (unsigned long long)rb);
        return 1;
    }
    printf("LLSC_DET_OK %llu %llu\n", (unsigned long long)ra, (unsigned long long)rb);
    return 0;
}
