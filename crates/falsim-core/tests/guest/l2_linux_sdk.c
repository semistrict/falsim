/*
 * A program of an inner Linux, written as one of the node itself is: it knows
 * /dev/falsim and /dev/falsim-cov, and nothing of the VM it is in.
 */
#include <falsim.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    long hits = argc > 1 ? atol(argv[1]) : 1;

    if (!falsim_cov()) {
        fprintf(stderr, "no coverage region\n");
        return 1;
    }
    for (long i = 0; i < hits; i++)
        FALSIM_PROBE("l2_linux_probe");
    FALSIM_SOMETIMES(hits > 1, "l2_linux_c_mark");
    return 0;
}
