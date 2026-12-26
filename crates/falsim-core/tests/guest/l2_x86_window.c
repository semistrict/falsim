/*
 * An L2 guest whose interrupts wait for it, run inside an L1 Falsim with
 * `nested_kvm=true`. The guest sends itself an interrupt while it takes none,
 * and then allows them. The CPU takes the interrupt after the instruction that
 * follows the STI, so that is where each has to find the guest. That one
 * instruction touches a page for the first time, so every hypervisor below
 * the guest has work there, and an interrupt of the host's can come meanwhile.
 */
#define _GNU_SOURCE
#include "l2_x86_vm.h"

#define VECTOR  0x30
#define WINDOWS 8000U
/* The pages, one for each interrupt, and the table that maps them. */
#define GPA_PAGES    (1ULL << 30)
#define GPA_PD_PAGES 0x008000ULL
#define PAGES_SIZE   (WINDOWS * 4096ULL)
#define HUGE_PAGE    (2ULL << 20)

/*
 * EBX counts the interrupts, and EBP those that found the guest elsewhere, the
 * last of them at R12.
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
    "    movl $8000, %ecx\n"
    "    movl $0x40000000, %edx\n" /* GPA_PAGES */
    "1:  cli\n"
    "    movl $0x40030, (%rdi)\n" /* VECTOR, to itself. */
    "    sti\n"
    "    incl (%rdx)\n"
    "3:  nop\n"
    "    addq $4096, %rdx\n"
    "    decl %ecx\n"
    "    jnz 1b\n"
    "    outb %al, $0xf4\n"
    "    hlt\n"
    "l2_windows_isr:\n"
    "    incl %ebx\n"
    "    cmpq %rsi, (%rsp)\n"
    "    je 2f\n"
    "    incl %ebp\n"
    "    movq (%rsp), %r12\n"
    "2:  movl $0, -0x250(%rdi)\n" /* The end of the interrupt, at 0xfee000b0. */
    "    iretq\n"
    "l2_windows_end:\n"
    ".popsection\n");

_Static_assert(VECTOR == 0x30 && WINDOWS == 8000 && GPA_PAGES == 0x40000000 && PORT_EXIT == 0xf4,
               "the L2 program spells these out");

int main(void) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    l2_create_vm(&vm);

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
    if (ioctl(vm.fd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
        die("KVM_SET_USER_MEMORY_REGION of the pages");
    ((uint64_t *)(vm.ram + GPA_PDPT))[1] = GPA_PD_PAGES | 0x03ULL;
    for (uint64_t at = 0; at < PAGES_SIZE; at += HUGE_PAGE)
        ((uint64_t *)(vm.ram + GPA_PD_PAGES))[at / HUGE_PAGE] = (GPA_PAGES + at) | 0x83ULL;

    memcpy(vm.ram + GPA_CODE, l2_windows, (size_t)(l2_windows_end - l2_windows));
    l2_write_idt_gate(vm.ram, VECTOR, GPA_CODE + (uint64_t)(l2_windows_isr - l2_windows));
    struct l2_vcpu vcpu = l2_create_vcpu(&vm, 0, GPA_CODE);
    l2_run_to_exit(&vcpu);

    struct kvm_regs regs;
    if (ioctl(vcpu.fd, KVM_GET_REGS, &regs) < 0)
        die("KVM_GET_REGS");
    printf("L2_WINDOWS=%llu L2_ELSEWHERE=%llu L2_LAST=%#llx\n", (unsigned long long)regs.rbx,
           (unsigned long long)regs.rbp, (unsigned long long)regs.r12);
    if (regs.rbx != WINDOWS)
        die("interrupts were lost");
    if (regs.rbp != 0)
        die("interrupts came before the instruction after an STI had run");

    printf("L2_X86_WINDOW_OK\n");
    fflush(stdout);
    return 0;
}
