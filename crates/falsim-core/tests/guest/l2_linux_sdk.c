/*
 * A program of an inner Linux, written as one of the node itself is: it uses
 * the library, and knows nothing of the VM it is in. Only with `full` does it:
 * then it makes the log one that has room for two marks more, and makes them.
 */
#include <errno.h>
#include <falsim.h>
#include <linux/fs.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#define LOG "/falsim/mark"

static void check(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "%s: %s\n", what, strerror(errno));
        exit(1);
    }
}

/* The log's blocks are all there from the start, which says how long it gets. */
static void fill_log(void) {
    static const char last[] = FALSIM_PREFIX "sometimes hit l2_linux_log_end\n";
    const size_t len = sizeof last - 1;
    int fd = open(LOG, O_RDONLY);
    int flags, writable;
    struct stat log;

    check(fd >= 0 && fstat(fd, &log) == 0, "open " LOG);
    check(ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0 && (flags & FS_APPEND_FL), "its flags");
    writable = flags & ~FS_APPEND_FL;
    check(ioctl(fd, FS_IOC_SETFLAGS, &writable) == 0, "making it one to truncate");
    check(truncate(LOG, (off_t)log.st_blocks * 512 - (off_t)(2 * len)) == 0, "truncate");
    check(ioctl(fd, FS_IOC_SETFLAGS, &flags) == 0, "making it append-only again");
    close(fd);

    fd = open(LOG, O_WRONLY | O_APPEND);
    check(fd >= 0, "open to append");
    for (int i = 0; i < 2; i++)
        check(write(fd, last, len) == (ssize_t)len, "a mark at the log's end");
    check(write(fd, last, len) < 0 && errno == ENOSPC, "a mark past the log's end");
    close(fd);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "full") == 0) {
        /* Drain the shell's success line before the last marks. The SysRq
         * crash that follows can otherwise print over its final newline. */
        check(tcdrain(STDOUT_FILENO) == 0, "draining the serial console");
        fill_log();
        return 0;
    }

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
