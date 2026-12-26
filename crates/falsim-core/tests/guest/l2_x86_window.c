/*
 * An L2 guest whose interrupts wait for it, run inside an L1 Falsim with
 * `nested_kvm=true`. The guest sends itself an interrupt while it takes none,
 * computes for a while, so that interrupts of the host's come too, and then
 * allows them. The CPU takes the interrupt after the instruction that follows
 * the STI, so that is where each has to find the guest, whatever else the host
 * does then.
 */
#define _GNU_SOURCE
#include "l2_x86_vm.h"

#define VECTOR  0x30
#define WINDOWS 4000U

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
    "    movl $4000, %ecx\n"
    "1:  cli\n"
    "    movl $0x40030, (%rdi)\n" /* VECTOR, to itself. */
    "    movl $50000, %edx\n"
    "2:  decl %edx\n"
    "    jnz 2b\n"
    "    sti\n"
    "    nop\n"
    "3:  nop\n"
    "    decl %ecx\n"
    "    jnz 1b\n"
    "    outb %al, $0xf4\n"
    "    hlt\n"
    "l2_windows_isr:\n"
    "    incl %ebx\n"
    "    cmpq %rsi, (%rsp)\n"
    "    je 4f\n"
    "    incl %ebp\n"
    "    movq (%rsp), %r12\n"
    "4:  movl $0, -0x250(%rdi)\n" /* The end of the interrupt, at 0xfee000b0. */
    "    iretq\n"
    "l2_windows_end:\n"
    ".popsection\n");

_Static_assert(VECTOR == 0x30 && WINDOWS == 4000 && PORT_EXIT == 0xf4,
               "the L2 program spells these out");

int main(void) {
    struct l2_vm vm;
    l2_open_kvm(&vm);
    l2_create_vm(&vm);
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
