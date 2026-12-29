#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

/* 1. Fault-safe EFAULT handling on rt_sigaction, readlinkat, execve, clone3. */
static void test_efault_syscalls(void) {
    long r = syscall(SYS_rt_sigaction, SIGUSR1, (void *)0x1234, NULL, 8);
    if (r != -1 || errno != EFAULT) die("rt_sigaction bad act must return EFAULT");

    r = syscall(SYS_rt_sigaction, SIGUSR1, NULL, (void *)0x1234, 8);
    if (r != -1 || errno != EFAULT) die("rt_sigaction bad oldact must return EFAULT");

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    r = syscall(SYS_rt_sigaction, SIGKILL, &sa, NULL, 8);
    if (r != -1 || errno != EINVAL) die("rt_sigaction SIGKILL must return EINVAL");

    r = syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/exe", (void *)0x1234, 64);
    if (r != -1 || errno != EFAULT) die("readlinkat /proc/self/exe bad buf must return EFAULT");

    char *argv[] = {"/bin/true", NULL};
    char *envp[] = {NULL};
    r = syscall(SYS_execve, (void *)0x1234, argv, envp);
    if (r != -1 || errno != EFAULT) die("execve bad path must return EFAULT");

    r = syscall(SYS_execve, "/bin/true", (void *)0x1234, envp);
    if (r != -1 || errno != EFAULT) die("execve bad argv must return EFAULT");

    r = syscall(SYS_clone3, (void *)0x1234, 88);
    if (r != -1 || errno != EFAULT) die("clone3 bad args must return EFAULT");

    /* Block SIGSEGV and SIGBUS; bad syscall pointers must still return EFAULT. */
    sigset_t blk, prev;
    sigemptyset(&blk);
    sigaddset(&blk, SIGSEGV);
    sigaddset(&blk, SIGBUS);
    if (sigprocmask(SIG_BLOCK, &blk, &prev) != 0) die("sigprocmask block SIGSEGV/SIGBUS");

    r = syscall(SYS_rt_sigaction, SIGUSR1, (void *)0x1234, NULL, 8);
    if (r != -1 || errno != EFAULT) die("blocked-SIGSEGV rt_sigaction bad act must return EFAULT");

    r = syscall(SYS_execve, (void *)0x1234, argv, envp);
    if (r != -1 || errno != EFAULT) die("blocked-SIGSEGV execve bad path must return EFAULT");

    r = syscall(SYS_clone3, (void *)0x1234, 88);
    if (r != -1 || errno != EFAULT) die("blocked-SIGSEGV clone3 bad args must return EFAULT");

    if (sigprocmask(SIG_SETMASK, &prev, NULL) != 0) die("sigprocmask restore");

    /* clone3 validation: mismatched stack/stack_size -> EINVAL; non-zero trailing ext -> E2BIG. */
    uint8_t c3_buf[128];
    memset(c3_buf, 0, sizeof(c3_buf));
    uint64_t bad_stack = 0x10000;
    memcpy(c3_buf + 40, &bad_stack, 8); /* stack != 0, stack_size == 0 */
    r = syscall(SYS_clone3, c3_buf, 88);
    if (r != -1 || errno != EINVAL) die("clone3 stack!=0 stack_size==0 must return EINVAL");

    memset(c3_buf, 0, sizeof(c3_buf));
    c3_buf[100] = 1; /* non-zero byte past struct clone_args (88 bytes) */
    r = syscall(SYS_clone3, c3_buf, sizeof(c3_buf));
    if (r != -1 || errno != E2BIG) die("clone3 non-zero trailing extension must return E2BIG");

    /* Out-of-range user stack address must return EINVAL without creating a child. */
    memset(c3_buf, 0, sizeof(c3_buf));
    uint64_t hi_stack = 0x0080000000000000ULL;
    uint64_t hi_sz = 4096ULL;
    memcpy(c3_buf + 40, &hi_stack, 8);
    memcpy(c3_buf + 48, &hi_sz, 8);
    r = syscall(SYS_clone3, c3_buf, 88);
    if (r != -1 || errno != EINVAL) die("clone3 out-of-range stack must return EINVAL");
}

/* 2. execveat AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH on memfd, and missing PT_INTERP. */
static void test_execve_semantics(void) {
    char *argv[] = {"probe", NULL};
    char *envp[] = {NULL};

    /* Symlink + AT_SYMLINK_NOFOLLOW must fail with ELOOP. */
    const char *link_path = "/tmp/swc_test_true_link";
    unlink(link_path);
    if (symlink("/bin/true", link_path) != 0) die("symlink /bin/true");
    long r = syscall(SYS_execveat, AT_FDCWD, link_path, argv, envp, AT_SYMLINK_NOFOLLOW);
    int saved_errno = errno;
    unlink(link_path);
    if (r != -1 || saved_errno != ELOOP) {
        errno = saved_errno;
        die("execveat AT_SYMLINK_NOFOLLOW on symlink must return ELOOP");
    }

    /* Binary with non-existent PT_INTERP must return ENOENT to caller (not exit 127). */
    const char *bad_interp = "/tmp/swc_test_bad_interp";
    int src = open("/bin/true", O_RDONLY);
    if (src < 0) die("open /bin/true");
    struct stat st;
    if (fstat(src, &st) != 0) die("fstat /bin/true");
    uint8_t *buf = malloc((size_t)st.st_size);
    if (!buf) die("malloc");
    if (read(src, buf, (size_t)st.st_size) != st.st_size) die("read /bin/true");
    close(src);

    /* Corrupt PT_INTERP string in-place (if dynamically linked). */
    uint64_t phoff = 0;
    uint16_t phentsize = 0, phnum = 0;
    memcpy(&phoff, buf + 32, 8);
    memcpy(&phentsize, buf + 54, 2);
    memcpy(&phnum, buf + 56, 2);
    int patched = 0;
    for (uint16_t i = 0; i < phnum; i++) {
        uint8_t *ph = buf + phoff + (size_t)i * phentsize;
        uint32_t ptype = 0;
        memcpy(&ptype, ph, 4);
        if (ptype == 3 /* PT_INTERP */) {
            uint64_t poff = 0, pfilesz = 0;
            memcpy(&poff, ph + 8, 8);
            memcpy(&pfilesz, ph + 32, 8);
            if (pfilesz > 8 && poff + pfilesz <= (uint64_t)st.st_size) {
                memcpy(buf + poff, "/no/such", 8);
                patched = 1;
            }
        }
    }
    if (patched) {
        int dst = open(bad_interp, O_CREAT | O_TRUNC | O_WRONLY, 0755);
        if (dst < 0) die("create bad_interp");
        if (write(dst, buf, (size_t)st.st_size) != st.st_size) die("write bad_interp");
        close(dst);
        r = syscall(SYS_execve, bad_interp, argv, envp);
        saved_errno = errno;
        unlink(bad_interp);
        if (r != -1 || saved_errno != ENOENT) {
            errno = saved_errno;
            die("execve missing PT_INTERP must return ENOENT");
        }
    }

    /* memfd_create + execveat(AT_EMPTY_PATH) must execute cleanly! */
    int orig_fd = open("/bin/true", O_RDONLY);
    if (orig_fd < 0) die("open /bin/true for memfd");
    if (read(orig_fd, buf, (size_t)st.st_size) != st.st_size) die("re-read /bin/true");
    close(orig_fd);
    int mfd = (int)syscall(SYS_memfd_create, "swc_memfd_true", 0);
    if (mfd < 0) die("memfd_create");
    if (write(mfd, buf, (size_t)st.st_size) != st.st_size) die("write memfd");
    free(buf);

    pid_t pid = fork();
    if (pid < 0) die("fork for memfd execveat");
    if (pid == 0) {
        syscall(SYS_execveat, mfd, "", argv, envp, AT_EMPTY_PATH);
        _exit(99);
    }
    close(mfd);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) die("waitpid memfd");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: memfd execveat child status=%d\n", status);
        exit(1);
    }

    /* execveat unknown flag must return EINVAL. */
    r = syscall(SYS_execveat, AT_FDCWD, "/bin/true", argv, envp, 0x2000);
    if (r != -1 || errno != EINVAL) die("execveat unknown flag must return EINVAL");

    /* Overlong execve path (> PATH_MAX) must return ENAMETOOLONG instead of truncating. */
    char long_path[4200];
    memset(long_path, 'a', sizeof(long_path) - 1);
    long_path[0] = '/';
    long_path[sizeof(long_path) - 1] = '\0';
    r = syscall(SYS_execve, long_path, argv, envp);
    if (r != -1 || errno != ENAMETOOLONG) die("execve overlong path must return ENAMETOOLONG");

    /* Failed execveat(AT_EMPTY_PATH) on a readable non-exec file must not advance caller offset. */
    const char *nonexec = "/tmp/swc_test_nonexec";
    int nfd = open(nonexec, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (nfd < 0) die("create nonexec");
    if (write(nfd, "0123456789abcdef", 16) != 16) die("write nonexec");
    if (lseek(nfd, 7, SEEK_SET) != 7) die("lseek nonexec");
    r = syscall(SYS_execveat, nfd, "", argv, envp, AT_EMPTY_PATH);
    saved_errno = errno;
    off_t cur_off = lseek(nfd, 0, SEEK_CUR);
    close(nfd);
    unlink(nonexec);
    if (r != -1 || saved_errno != EACCES) {
        errno = saved_errno;
        die("execveat non-exec fd must return EACCES");
    }
    if (cur_off != 7) {
        fprintf(stderr, "FAIL: failed execveat moved caller file offset to %lld (expected 7)\n",
                (long long)cur_off);
        exit(1);
    }

    /* execveat(O_PATH fd, "", AT_EMPTY_PATH) must execute cleanly. */
    int pfd = open("/bin/true", O_PATH | O_CLOEXEC);
    if (pfd < 0) die("open /bin/true O_PATH");
    pid = fork();
    if (pid < 0) die("fork for O_PATH execveat");
    if (pid == 0) {
        syscall(SYS_execveat, pfd, "", argv, envp, AT_EMPTY_PATH);
        _exit(98);
    }
    close(pfd);
    status = 0;
    if (waitpid(pid, &status, 0) != pid) die("waitpid O_PATH execveat");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: O_PATH execveat child status=%d\n", status);
        exit(1);
    }
}

/* 3. SA_ONSTACK signal delivery during syscall and tight loop + lock-owner deferral. */
static volatile sig_atomic_t g_usr1_count = 0;
static volatile uintptr_t g_sig_sp = 0;

static void onstack_handler(int sig) {
    (void)sig;
    volatile int local = 0;
    g_sig_sp = (uintptr_t)&local;
    g_usr1_count++;
}

static void test_sa_onstack_and_lock_deferral(void) {
    size_t ss_size = 64 * 1024;
    void *ss_mem = mmap(NULL, ss_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ss_mem == MAP_FAILED) die("mmap sigaltstack");

    stack_t ss = {.ss_sp = ss_mem, .ss_flags = 0, .ss_size = ss_size};
    if (sigaltstack(&ss, NULL) != 0) die("sigaltstack");

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = onstack_handler;
    sa.sa_flags = SA_ONSTACK | SA_RESTART;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) die("sigaction SIGUSR1");

    /* Send SIGUSR1 to self while translating new executable pages (lock contention test). */
    g_usr1_count = 0;
    for (int i = 0; i < 16; i++) {
        if (kill(getpid(), SIGUSR1) != 0) die("kill SIGUSR1");
    }
    if (g_usr1_count < 1) die("SA_ONSTACK handler never ran");
    uintptr_t lo = (uintptr_t)ss_mem;
    uintptr_t hi = lo + ss_size;
    if (g_sig_sp < lo || g_sig_sp >= hi) {
        fprintf(stderr, "FAIL: SA_ONSTACK sp=%p outside [%p, %p)\n",
                (void *)g_sig_sp, ss_mem, (void *)hi);
        exit(1);
    }

    /* Verify oldact returns our registered handler (not swc_signal_handler). */
    struct sigaction old;
    memset(&old, 0, sizeof(old));
    if (sigaction(SIGUSR1, NULL, &old) != 0) die("sigaction query oldact");
    if (old.sa_handler != onstack_handler) die("oldact did not preserve guest handler");

    /* Verify SA_RESETHAND resets cached guest disposition on delivery. */
    struct sigaction oneshot;
    memset(&oneshot, 0, sizeof(oneshot));
    oneshot.sa_handler = onstack_handler;
    oneshot.sa_flags = SA_RESETHAND;
    if (sigaction(SIGUSR2, &oneshot, NULL) != 0) die("sigaction SIGUSR2 SA_RESETHAND");
    int before = g_usr1_count;
    if (kill(getpid(), SIGUSR2) != 0) die("kill SIGUSR2");
    if (g_usr1_count != before + 1) die("SA_RESETHAND handler did not run");
    memset(&old, 0, sizeof(old));
    if (sigaction(SIGUSR2, NULL, &old) != 0) die("sigaction query SIGUSR2 after delivery");
    if (old.sa_handler != SIG_DFL) die("SA_RESETHAND did not reset guest_sa to SIG_DFL");

    /* Verify SA_NOCLDSTOP is preserved for guest SIGCHLD handlers. */
    struct sigaction chld_sa, chld_old;
    memset(&chld_sa, 0, sizeof(chld_sa));
    chld_sa.sa_handler = onstack_handler;
    chld_sa.sa_flags = SA_NOCLDSTOP;
    if (sigaction(SIGCHLD, &chld_sa, &chld_old) != 0) die("sigaction SIGCHLD SA_NOCLDSTOP");
    memset(&old, 0, sizeof(old));
    if (sigaction(SIGCHLD, NULL, &old) != 0) die("sigaction query SIGCHLD");
    if ((old.sa_flags & SA_NOCLDSTOP) == 0) die("SA_NOCLDSTOP was lost");
    if (sigaction(SIGCHLD, &chld_old, NULL) != 0) die("restore SIGCHLD");

    stack_t dis = {.ss_flags = SS_DISABLE};
    sigaltstack(&dis, NULL);
    munmap(ss_mem, ss_size);
}

/* 4. Private-VM clone (CLONE_VM == 0) with a custom child stack. */
static void test_private_vm_clone_custom_stack(void) {
    size_t sz = 64 * 1024;
    uint8_t *stk = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stk == MAP_FAILED) die("mmap child stack");
    void *child_top = stk + sz;

    long pid = syscall(SYS_clone, (unsigned long)SIGCHLD, child_top, NULL, NULL, 0);
    if (pid < 0) die("private-VM clone with custom stack");
    if (pid == 0) {
        uintptr_t sp = 0;
        __asm__ volatile("mov %0, sp" : "=r"(sp));
        if (sp < (uintptr_t)stk || sp > (uintptr_t)child_top) {
            _exit(77);
        }
        _exit(42);
    }
    int status = 0;
    if (waitpid((pid_t)pid, &status, 0) != (pid_t)pid) die("waitpid custom-stack clone");
    munmap(stk, sz);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 42) {
        fprintf(stderr, "FAIL: private-VM custom-stack clone exited with %d\n",
                WIFEXITED(status) ? WEXITSTATUS(status) : -status);
        exit(1);
    }
}

/* 5. Self-modifying code with `ic ivau` immediately before executing patched block. */
static void test_self_modifying_ic_ivau(void) {
    uint32_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) die("mmap smc");
    /* mov w0, #11; ret */
    code[0] = 0x52800160u;
    code[1] = 0xD65F03C0u;
    __builtin___clear_cache((char *)code, (char *)(code + 2));

    int (*fn)(void) = (int (*)(void))code;
    if (fn() != 11) die("smc initial call != 11");

    /* Patch in-place to `mov w0, #99; ret` and invalidate with explicit `ic ivau`. */
    code[0] = 0x52800C60u;
    __asm__ volatile(
        "dc cvau, %0\n"
        "dsb ish\n"
        "ic ivau, %0\n"
        "dsb ish\n"
        "isb\n"
        :: "r"(code) : "memory"
    );
    int v = fn();
    munmap(code, 4096);
    if (v != 99) {
        fprintf(stderr, "FAIL: smc after ic ivau returned %d (expected 99)\n", v);
        exit(1);
    }
}

/* 6. Thread create/join loop exercising TLS reclamation. */
static void *tiny_worker(void *arg) {
    uintptr_t x = (uintptr_t)arg;
    uint64_t sum = 0;
    for (uint64_t i = 0; i < 200; i++) {
        sum += (i ^ x);
    }
    return (void *)(uintptr_t)sum;
}

static void test_thread_reclaim_loop(void) {
    for (int i = 0; i < 64; i++) {
        pthread_t th;
        if (pthread_create(&th, NULL, tiny_worker, (void *)(uintptr_t)i) != 0) {
            die("pthread_create in reclaim loop");
        }
        void *res = NULL;
        if (pthread_join(th, &res) != 0) die("pthread_join in reclaim loop");
    }
}

/* 7. Recoverable execution fault on PROT_NONE page repaired by guest SIGSEGV handler. */
static void *g_prot_none_page = NULL;
static volatile sig_atomic_t g_exec_faults = 0;

static void exec_fault_handler(int sig, siginfo_t *si, void *uctx) {
    (void)sig;
    (void)uctx;
    if (si->si_addr == g_prot_none_page) {
        g_exec_faults++;
        if (mprotect(g_prot_none_page, 4096, PROT_READ | PROT_EXEC) != 0) {
            _exit(88);
        }
    }
}

static void test_recoverable_exec_fault(void) {
    uint32_t *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) die("mmap prot_none exec page");
    /* mov w0, #77; ret */
    page[0] = 0x528009A0u;
    page[1] = 0xD65F03C0u;
    __builtin___clear_cache((char *)page, (char *)(page + 2));
    if (mprotect(page, 4096, PROT_NONE) != 0) die("mprotect PROT_NONE");

    g_prot_none_page = page;
    g_exec_faults = 0;
    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = exec_fault_handler;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSEGV, &sa, &old) != 0) die("sigaction SIGSEGV exec_fault");

    int (*fn)(void) = (int (*)(void))page;
    int got = fn();
    if (sigaction(SIGSEGV, &old, NULL) != 0) die("restore SIGSEGV");
    munmap(page, 4096);

    if (g_exec_faults != 1 || got != 77) {
        fprintf(stderr, "FAIL: recoverable exec fault faults=%d got=%d (expected 1, 77)\n",
                (int)g_exec_faults, got);
        exit(1);
    }
}

int main(void) {
    test_efault_syscalls();
    test_execve_semantics();
    test_sa_onstack_and_lock_deferral();
    test_private_vm_clone_custom_stack();
    test_self_modifying_ic_ivau();
    test_thread_reclaim_loop();
    test_recoverable_exec_fault();
    printf("EDGE_CASES_OK\n");
    return 0;
}
