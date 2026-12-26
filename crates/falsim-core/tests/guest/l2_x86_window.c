/*
 * An L2 guest whose interrupts wait for it, run inside an L1 Falsim with
 * `nested_kvm=true`. After an STI or a load of SS the CPU takes no interrupt
 * until it has run one instruction more. The host's own interrupts stop the
 * guest anywhere, and must neither end that interrupt shadow nor cast one.
 *
 * The guest sends itself an interrupt while it takes none, then runs an STI
 * and an instruction that touches a page for the first time. So KVM enters it
 * again in its shadow, as it does wherever an interrupt of the host's comes
 * there, and the interrupt must wait until that instruction has run. One more
 * finds it in a loop of a single jump. Then it reads a device, whose exits show
 * whether KVM has it in a shadow.
 */
#define _GNU_SOURCE
#include "l2_x86_vm.h"

#define VECTOR  0x30
#define WINDOWS 512U
#define READS   512U
/* A page for each interrupt and each of as many reads. */
#define GPA_PAGES    (1ULL << 30)
#define GPA_PD_PAGES 0x008000ULL
#define PAGES_SIZE   ((WINDOWS + READS) * 4096ULL)
#define HUGE_PAGE    (2ULL << 20)
/* Where a device is read outside of a shadow, and right after an STI, a load of
 * SS from a register and one from memory. */
#define GPA_PLAIN    0xfee10000ULL
#define GPA_SHADOWED 0xfee11000ULL
#define SHADOWED     300U

/*
 * EBX counts the interrupts, and EBP those that found the guest elsewhere than
 * at RSI, the last of them at R12. They return to R13, if it is set.
 */
extern const uint8_t l2_windows[], l2_windows_isr[], l2_windows_end[];

__asm__(
    ".pushsection .rodata\n"
    "l2_windows:\n"
    "    movl $0xfee000f0, %edi\n" /* The local APIC's spurious vector: on. */
    "    movl $0x1ff, (%rdi)\n"
    "    movl $0xfee00300, %edi\n" /* Its command register. */
    "    leaq 3f(%rip), %rsi\n"
    "    xorl %ebx, %ebx\n"
    "    xorl %ebp, %ebp\n"
    "    xorl %r12d, %r12d\n"
    "    xorl %r13d, %r13d\n"
    "    movl $0x40000000, %edx\n" /* GPA_PAGES */

    "    movl $512, %ecx\n"
    "1:  cli\n"
    "    movl $0x40030, (%rdi)\n" /* VECTOR, to itself. */
    "    sti\n"
    "    incl (%rdx)\n"
    "3:  addq $4096, %rdx\n"
    "    decl %ecx\n"
    "    jnz 1b\n"

    "    cli\n"
    "    leaq 4f(%rip), %rsi\n"
    "    leaq 5f(%rip), %r13\n"
    "    movl $0x40030, (%rdi)\n"
    "    sti\n"
    "4:  jmp 4b\n"

    "5:  movl $0xfee10000, %r8d\n" /* GPA_PLAIN */
    "    movl $512, %ecx\n"
    "6:  cli\n"
    "    sti\n"
    "    incl (%rdx)\n"
    "    movl (%r8), %eax\n"
    "    addq $4096, %rdx\n"
    "    decl %ecx\n"
    "    jnz 6b\n"

    "    movl $0xfee11000, %r8d\n" /* GPA_SHADOWED */
    "    movl $100, %ecx\n"
    "    movw %ss, 0x20000\n" /* GPA_DATA */
    "7:  movl 0x20000, %eax\n"
    "    movl %eax, %ss\n"
    "    movl (%r8), %eax\n"
    "    movw 0x20000, %ss\n"
    "    movl (%r8), %eax\n"
    "    cli\n"
    "    sti\n"
    "    movl (%r8), %eax\n"
    "    decl %ecx\n"
    "    jnz 7b\n"
    "    outb %al, $0xf4\n"
    "    hlt\n"

    "l2_windows_isr:\n"
    "    incl %ebx\n"
    "    cmpq %rsi, (%rsp)\n"
    "    je 8f\n"
    "    incl %ebp\n"
    "    movq (%rsp), %r12\n"
    "8:  testq %r13, %r13\n"
    "    jz 9f\n"
    "    movq %r13, (%rsp)\n"
    "9:  movl $0, -0x250(%rdi)\n" /* The end of the interrupt, at 0xfee000b0. */
    "    iretq\n"
    "l2_windows_end:\n"
    ".popsection\n");

_Static_assert(VECTOR == 0x30 && WINDOWS == 512 && READS == 512 && SHADOWED == 300 &&
                   GPA_PAGES == 0x40000000 && GPA_PLAIN == 0xfee10000 &&
                   GPA_SHADOWED == 0xfee11000 && GPA_DATA == 0x20000 && PORT_EXIT == 0xf4,
               "the L2 program spells these out");

/* Maps the pages, none of which has memory yet. */
static void add_pages(struct l2_vm *vm) {
    void *pages = mmap(NULL, PAGES_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED)
        die("mmap the pages");
    /* EINVAL: the node's kernel has no huge pages to keep away. */
    if (madvise(pages, PAGES_SIZE, MADV_NOHUGEPAGE) < 0 && errno != EINVAL)
        die("madvise the pages");
    struct kvm_userspace_memory_region region = {
        .slot = 1,
        .guest_phys_addr = GPA_PAGES,
        .memory_size = PAGES_SIZE,
        .userspace_addr = (uint64_t)(uintptr_t)pages,
    };
    if (ioctl(vm->fd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
        die("KVM_SET_USER_MEMORY_REGION of the pages");

    uint64_t *directory = (uint64_t *)(vm->ram + GPA_PD_PAGES);
    ((uint64_t *)(vm->ram + GPA_PDPT))[1] = GPA_PD_PAGES | 0x03ULL;
    for (uint64_t at = 0; at < PAGES_SIZE; at += HUGE_PAGE)
        directory[at / HUGE_PAGE] = (GPA_PAGES + at) | 0x83ULL;
}

int main(void) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    l2_create_vm(&vm);
    add_pages(&vm);
    memcpy(vm.ram + GPA_CODE, l2_windows, (size_t)(l2_windows_end - l2_windows));
    l2_write_idt_gate(vm.ram, VECTOR, GPA_CODE + (uint64_t)(l2_windows_isr - l2_windows));
    struct l2_vcpu vcpu = l2_create_vcpu(&vm, 0, GPA_CODE);

    unsigned plain = 0, cast = 0, shadowed = 0, lost = 0;
    for (;;) {
        if (ioctl(vcpu.fd, KVM_RUN, 0) < 0) {
            if (errno == EINTR)
                continue;
            die("KVM_RUN");
        }
        if (vcpu.run->exit_reason == KVM_EXIT_IO && vcpu.run->io.port == PORT_EXIT)
            break;
        if (vcpu.run->exit_reason != KVM_EXIT_MMIO || vcpu.run->mmio.is_write)
            die("an unexpected exit");

        struct kvm_vcpu_events events;
        if (ioctl(vcpu.fd, KVM_GET_VCPU_EVENTS, &events) < 0)
            die("KVM_GET_VCPU_EVENTS");
        if (vcpu.run->mmio.phys_addr == GPA_PLAIN) {
            plain++;
            cast += events.interrupt.shadow != 0;
        } else {
            shadowed++;
            lost += events.interrupt.shadow == 0;
        }
        memset(vcpu.run->mmio.data, 0, sizeof(vcpu.run->mmio.data));
    }

    struct kvm_regs regs;
    if (ioctl(vcpu.fd, KVM_GET_REGS, &regs) < 0)
        die("KVM_GET_REGS");
    printf("L2_WINDOWS=%llu L2_ELSEWHERE=%llu L2_LAST=%#llx\n", (unsigned long long)regs.rbx,
           (unsigned long long)regs.rbp, (unsigned long long)regs.r12);
    printf("L2_PLAIN=%u L2_CAST=%u L2_SHADOWED=%u L2_LOST=%u\n", plain, cast, shadowed, lost);
    if (regs.rbx != WINDOWS + 1)
        die("interrupts were lost");
    if (regs.rbp != 0)
        die("interrupts came before the instruction after an STI had run");
    if (plain != READS || shadowed != SHADOWED)
        die("the device was not read as often as the guest does");
    if (cast != 0)
        die("the guest was in a shadow where nothing casts one");
    if (lost != 0)
        die("the guest was out of a shadow it was in");

    printf("L2_X86_WINDOW_OK\n");
    fflush(stdout);
    return 0;
}
