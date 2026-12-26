/*
 * An L2 guest that uses the SDK of the node it runs in through
 * /dev/falsim-sdk, which this program gives it as memory, as a VMM's
 * virtio-pmem device does. The guest does what Linux does with the files in
 * that image: it counts a probe in `cov`, and copies lines to the end of
 * `mark`. Nothing is asked of the VMM once the guest runs.
 *
 * nested_kvm_x86_stock_linux_uses_the_nodes_sdk has a real Linux mount the
 * image. This has what a Linux does rarely: a line across two pages, one left
 * unfinished, marks that go on at an offset the node does not expect, and far
 * more of the image used than the node is to have memory for.
 */
#define _GNU_SOURCE
#include <falsim.h>
#include <sys/sysinfo.h>

#include "l2_x86_vm.h"

#define L2_HITS      1000U
#define HUGE_PAGE    (2ULL << 20)
#define SDK_SIZE     (512ULL << 20)
#define SDK_COV      (2ULL << 20)
#define SDK_MARK     (6ULL << 20)
#define SDK_PAGE     4096ULL
/* A log of this many pages, of which the node keeps less than KEPT bytes. */
#define LOG_PAGES    1024ULL
#define KEPT         (1ULL << 20)
/* ext4's superblock is at 1024, and its count of mounts at 0x34 in there. */
#define SDK_MOUNTS   (1024 + 0x34)
/* Where the guest has the image, and the table for it. */
#define GPA_SDK      (1ULL << 30)
#define GPA_PD_SDK   0x008000ULL

/* Adds one to the counter at RDI, RCX times, then exits. */
extern const uint8_t l2_count[], l2_count_end[];
/* Copies RCX bytes from RSI to RDI, then exits. */
extern const uint8_t l2_copy[], l2_copy_end[];
/* Reads a byte of each of the RCX pages from RSI on, then exits. */
extern const uint8_t l2_read[], l2_read_end[];

__asm__(
    ".pushsection .rodata\n"
    "l2_count:\n"
    "1:  lock incq (%rdi)\n"
    "    decq %rcx\n"
    "    jnz 1b\n"
    "    outb %al, $0xf4\n"
    "l2_count_end:\n"
    "l2_copy:\n"
    "    rep movsb\n"
    "    outb %al, $0xf4\n"
    "l2_copy_end:\n"
    "l2_read:\n"
    "1:  movb (%rsi), %al\n"
    "    addq $4096, %rsi\n"
    "    decq %rcx\n"
    "    jnz 1b\n"
    "    outb %al, $0xf4\n"
    "l2_read_end:\n"
    ".popsection\n");

_Static_assert(PORT_EXIT == 0xf4, "the L2 programs spell it out");
_Static_assert(SDK_MARK - SDK_COV == FALSIM_COV_SIZE, "`cov` is the whole region");

/* Runs `code` in the guest with the registers of `regs`. */
static void run_code(struct l2_vm *vm, struct l2_vcpu *vcpu, const uint8_t *code,
                     const uint8_t *end, struct kvm_regs regs) {
    memcpy(vm->ram + GPA_CODE, code, (size_t)(end - code));
    regs.rflags = 0x2;
    regs.rip = GPA_CODE;
    regs.rsp = GPA_STACK;
    if (ioctl(vcpu->fd, KVM_SET_REGS, &regs) < 0)
        die("KVM_SET_REGS");
    l2_run_to_exit(vcpu);
}

/* The guest writes `text` at `offset` in `mark`. */
static void write_mark(struct l2_vm *vm, struct l2_vcpu *vcpu, uint64_t offset, const char *text) {
    size_t len = strlen(text);

    memcpy(vm->ram + GPA_DATA, text, len);
    run_code(vm, vcpu, l2_copy, l2_copy_end, (struct kvm_regs){
        .rsi = GPA_DATA, .rdi = GPA_SDK + SDK_MARK + offset, .rcx = len,
    });
}

static uint64_t free_memory(void) {
    struct sysinfo info;

    if (sysinfo(&info) < 0)
        die("sysinfo");
    return (uint64_t)info.freeram * info.mem_unit;
}

/* Fails if the node has much less memory than the `before` it had. */
static void check_memory(uint64_t before, const char *after) {
    uint64_t now = free_memory();

    if (now + KEPT < before) {
        fprintf(stderr, "%s took %llu KiB of the node's memory\n", after,
                (unsigned long long)(before - now) >> 10);
        exit(1);
    }
}

/* Opens and maps an image as a VMM does. */
static uint8_t *open_image(void) {
    int fd = open("/dev/falsim-sdk", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        die("open /dev/falsim-sdk");
    if (lseek(fd, 0, SEEK_END) != (off_t)SDK_SIZE)
        die("the image has another size");
    uint8_t *image = mmap(NULL, SDK_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (image == MAP_FAILED)
        die("mmap /dev/falsim-sdk");
    /* A guest's flush. */
    if (msync(image, SDK_SIZE, MS_SYNC) < 0)
        die("msync /dev/falsim-sdk");
    if (mmap(NULL, SDK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0) != MAP_FAILED)
        die("a private mapping, which would hold no marks, was allowed");
    close(fd);
    return image;
}

int main(void) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    l2_create_vm(&vm);
    struct l2_vcpu vcpu = l2_create_vcpu(&vm, 0, GPA_CODE);

    uint8_t *image = open_image();
    struct kvm_userspace_memory_region region = {
        .slot = 1,
        .guest_phys_addr = GPA_SDK,
        .memory_size = SDK_SIZE,
        .userspace_addr = (uint64_t)(uintptr_t)image,
    };
    if (ioctl(vm.fd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
        die("KVM_SET_USER_MEMORY_REGION of the image");
    ((uint64_t *)(vm.ram + GPA_PDPT))[1] = GPA_PD_SDK | 0x03ULL;
    for (uint64_t at = 0; at < SDK_SIZE; at += HUGE_PAGE)
        ((uint64_t *)(vm.ram + GPA_PD_SDK))[at / HUGE_PAGE] = (GPA_SDK + at) | 0x83ULL;

    /* The site is the node's, hit once here, and then by the guest. */
    FALSIM_PROBE("l2_sdk_probe");
    unsigned char *cov = falsim_cov();
    if (!cov)
        die("this node has no coverage region");
    unsigned char *site =
        falsim_site(cov, falsim_hash("l2_sdk_probe"), "l2_sdk_probe", FALSIM_KIND_PROBE);
    uint64_t *hits = (uint64_t *)(site + FALSIM_SITE_HITS);
    run_code(&vm, &vcpu, l2_count, l2_count_end, (struct kvm_regs){
        .rcx = L2_HITS,
        .rdi = GPA_SDK + SDK_COV + (uint64_t)((unsigned char *)hits - cov),
    });
    if (__atomic_load_n(hits, __ATOMIC_ACQUIRE) != 1 + L2_HITS)
        die("the guest's hits did not reach the node's coverage region");

    /* Two marks of one write, then one in two writes. */
    uint64_t end = 0;
    const char *lines[] = { "l2 first\nl2 second\n", "l2 in ", "halves\n" };
    for (size_t i = 0; i < sizeof lines / sizeof *lines; i++) {
        write_mark(&vm, &vcpu, end, lines[i]);
        end += strlen(lines[i]);
    }

    /* A line of nearly a page, and one across the end of that page. */
    char line[4096];
    memset(line, 'x', sizeof line);
    memcpy(line, "l2 long ", 8);
    size_t len = 4096 - 10 - end;
    line[len - 1] = '\n';
    line[len] = '\0';
    write_mark(&vm, &vcpu, end, line);
    end += len;
    write_mark(&vm, &vcpu, end, "l2 across two pages\n");

    /* A guest restored onto this image would go on where it was. */
    write_mark(&vm, &vcpu, 5 * 4096 + 123, "l2 restored\n");
    /* One that mounts it again goes on from the size it last wrote back. */
    image[SDK_MOUNTS]++;
    write_mark(&vm, &vcpu, 40, "l2 mounted again\n");

    /* Another image is as new, and holds none of that. */
    uint8_t *second = open_image();
    if (second[SDK_MOUNTS] != 0 || second[SDK_MARK + 40] != 0)
        die("a second image holds what was written to the first");
    if (memcmp(second + SDK_COV, cov, 64) != 0)
        die("a second image has another coverage region");

    /* A guest that reads the log finds nothing there, and leaves nothing. */
    uint64_t before = free_memory();
    run_code(&vm, &vcpu, l2_read, l2_read_end, (struct kvm_regs){
        .rcx = LOG_PAGES, .rsi = GPA_SDK + SDK_MARK + 16 * SDK_PAGE,
    });
    check_memory(before, "a guest that read its log");

    /* Nor do marks once they are read. The last ends where the image does. */
    char filler[SDK_PAGE + 1];
    memset(filler, 'x', sizeof filler);
    memcpy(filler, "l2 page ", 8);
    filler[SDK_PAGE - 1] = '\n';
    filler[SDK_PAGE] = '\0';
    for (uint64_t at = LOG_PAGES; at > 0; at--)
        write_mark(&vm, &vcpu, SDK_SIZE - SDK_MARK - at * SDK_PAGE, filler);
    check_memory(before, "a log that was read");

    /* A page that was read and taken back is there again for who needs it. */
    write_mark(&vm, &vcpu, SDK_SIZE - SDK_MARK - 2 * SDK_PAGE + 7, "l2 once more\n");

    /* The guest is gone in the middle of a line, right after a whole one. */
    write_mark(&vm, &vcpu, SDK_SIZE - SDK_MARK - 2 * SDK_PAGE + 7 + strlen("l2 once more\n"),
               "l2 last words\nl2 torn");

    puts("L2_X86_SDK_OK");
    return 0;
}
