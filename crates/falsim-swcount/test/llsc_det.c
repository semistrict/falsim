#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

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

/* Page-crossing `ldaxr..stlxr` pair spanning two adjacent 4 KiB pages. */
static uint64_t run_page_crossing_llsc(volatile uint64_t *slot, uint32_t iters) {
    uint8_t *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) {
        fprintf(stderr, "FAIL: mmap page-crossing llsc\n");
        exit(1);
    }
    /* Place `ldaxr` + `add` at end of page 0, `stlxr` + `cbnz` + `ret` at start of page 1:
     *   offset 4088: ldaxr x1, [x0]         (0xC85FFC01)
     *   offset 4092: add   x1, x1, #1       (0x91000421)
     *   offset 4096: stlxr w2, x1, [x0]     (0xC802FC01)
     *   offset 4100: cbnz  w2, -12          (0x35FFFFA2)
     *   offset 4104: ret                    (0xD65F03C0)
     */
    uint32_t *p = (uint32_t *)(pages + 4088);
    p[0] = 0xC85FFC01u;
    p[1] = 0x91000421u;
    p[2] = 0xC802FC01u;
    p[3] = 0x35FFFFA2u;
    p[4] = 0xD65F03C0u;
    __builtin___clear_cache((char *)p, (char *)(p + 5));
    void (*fn)(volatile uint64_t *) = (void (*)(volatile uint64_t *))p;
    for (uint32_t i = 0; i < iters; i++) {
        fn(slot);
    }
    munmap(pages, 8192);
    return *slot;
}

/* Genuine wait-loop backward branch BEFORE `stlxr`: MUST be counted & preemptible. */
static uint64_t run_spin_before_stxr(volatile uint64_t *slot, uint32_t spins) {
    uint64_t val = 0;
    uint32_t rem = spins;
    __asm__ volatile(
        "1:\n"
        "ldaxr %[val], [%[ptr]]\n"
        "cbz   %w[rem], 2f\n"
        "sub   %w[rem], %w[rem], #1\n"
        "cbnz  %w[rem], 1b\n"
        "2:\n"
        "add   %[val], %[val], #1\n"
        "stlxr w17, %[val], [%[ptr]]\n"
        "cbnz  w17, 1b\n"
        : [val] "=&r"(val), [rem] "+&r"(rem)
        : [ptr] "r"(slot)
        : "x17", "memory");
    return *slot;
}

int main(int argc, char **argv) {
    /* Parse single digit branchlessly so argv parsing itself does not vary branch count. */
    uint32_t retries = (argc > 1) ? (uint32_t)(unsigned char)(argv[1][0] - '0') : 0;
    uint32_t spins = (argc > 2) ? (uint32_t)atoi(argv[2]) : 0;
    volatile uint64_t a = 0;
    volatile uint64_t b = 0;
    volatile uint64_t c = 0;
    volatile uint64_t d = 0;
    uint64_t ra = run_llsc_w15(&a, 2000, retries);
    uint64_t rb = run_llsc_w17(&b, 2000, retries);
    uint64_t rc = run_page_crossing_llsc(&c, 200);
    uint64_t rd = run_spin_before_stxr(&d, spins);
    if (ra != 2000 || rb != 2000 || rc != 200 || rd != 1) {
        fprintf(stderr, "FAIL: unexpected sums ra=%llu rb=%llu rc=%llu rd=%llu\n",
                (unsigned long long)ra, (unsigned long long)rb,
                (unsigned long long)rc, (unsigned long long)rd);
        return 1;
    }
    printf("LLSC_DET_OK %llu %llu %llu %llu\n",
           (unsigned long long)ra, (unsigned long long)rb,
           (unsigned long long)rc, (unsigned long long)rd);
    return 0;
}
