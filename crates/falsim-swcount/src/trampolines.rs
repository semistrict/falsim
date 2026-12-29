//! Minimal AArch64 assembly trampolines for `falsim-swcount`.
//!
//! Register invariant inside translated shadow code:
//! - `x15` = per-thread `*mut SwcTls` (rarest GPR across GCC, CPython, V8, and HotSpot C2)
//! - `x18` = per-thread `i64` remaining branch budget (`< 0` triggers exact boundary check)
//! - Guest `SP` is never touched by any slow path; slow paths switch to
//!   `[x15 + OFF_DBI_STACK_TOP]`.

use core::arch::global_asm;

use crate::linux_sys::CloneArgs;
use crate::runtime::{SwcRegs, SwcTls};

// Softfloat builds (`aarch64-unknown-none-softfloat`) omit FP/SIMD registers
// from the caller-saved trampoline (192 B frame). Standard hard-float targets
// (`aarch64-unknown-linux-musl` in Nix) save/restore q0-q31 (704 B frame) so
// LLVM auto-vectorization cannot clobber guest NEON state.
#[cfg(not(target_feature = "neon"))]
global_asm!(
    r#"
.equ CALLER_FRAME, 192
.macro SAVE_CALLER_SIMD
.endm
.macro RESTORE_CALLER_SIMD
.endm
"#
);

#[cfg(target_feature = "neon")]
global_asm!(
    r#"
.arch_extension fp
.equ CALLER_FRAME, 704
.macro SAVE_CALLER_SIMD
    stp  q0,  q1,  [sp, #192]
    stp  q2,  q3,  [sp, #224]
    stp  q4,  q5,  [sp, #256]
    stp  q6,  q7,  [sp, #288]
    stp  q8,  q9,  [sp, #320]
    stp  q10, q11, [sp, #352]
    stp  q12, q13, [sp, #384]
    stp  q14, q15, [sp, #416]
    stp  q16, q17, [sp, #448]
    stp  q18, q19, [sp, #480]
    stp  q20, q21, [sp, #512]
    stp  q22, q23, [sp, #544]
    stp  q24, q25, [sp, #576]
    stp  q26, q27, [sp, #608]
    stp  q28, q29, [sp, #640]
    stp  q30, q31, [sp, #672]
.endm
.macro RESTORE_CALLER_SIMD
    ldp  q0,  q1,  [sp, #192]
    ldp  q2,  q3,  [sp, #224]
    ldp  q4,  q5,  [sp, #256]
    ldp  q6,  q7,  [sp, #288]
    ldp  q8,  q9,  [sp, #320]
    ldp  q10, q11, [sp, #352]
    ldp  q12, q13, [sp, #384]
    ldp  q14, q15, [sp, #416]
    ldp  q16, q17, [sp, #448]
    ldp  q18, q19, [sp, #480]
    ldp  q20, q21, [sp, #512]
    ldp  q22, q23, [sp, #544]
    ldp  q24, q25, [sp, #576]
    ldp  q26, q27, [sp, #608]
    ldp  q28, q29, [sp, #640]
    ldp  q30, q31, [sp, #672]
.endm
"#
);

global_asm!(
    r#"
.arch_extension fp
.equ OFF_BUDGET,        0
.equ OFF_SCRATCH_X16,   32
.equ OFF_SCRATCH_X17,   40
.equ OFF_SCRATCH_X14,   48
.equ OFF_GUEST_X18,     64
.equ OFF_GUEST_X15,     72
.equ OFF_DBI_STACK_TOP, 80
.equ OFF_GUEST_SP_SAVE, 88
.equ OFF_SIG_HOST_SP,   168
.equ OFF_SIG_CALLEE,    176
.equ OFF_INIT_REGS,     288
.equ REGS_FRAME,        800

/* Caller-saved frame for non-SVC slow paths: Rust preserves x19..x28 per
 * AAPCS64, and SAVE_CALLER_SIMD saves q0..q31 on hard-float builds.
 * `x15` (SwcTls) is saved at [sp, #120]. */
.macro SAVE_CALLER_TO_DBI_STACK
    mov  x14, sp
    str  x14, [x15, #OFF_GUEST_SP_SAVE]
    ldr  x14, [x15, #OFF_DBI_STACK_TOP]
    sub  sp,  x14, #CALLER_FRAME

    stp  x0,  x1,  [sp, #0]
    stp  x2,  x3,  [sp, #16]
    stp  x4,  x5,  [sp, #32]
    stp  x6,  x7,  [sp, #48]
    stp  x8,  x9,  [sp, #64]
    stp  x10, x11, [sp, #80]
    stp  x12, x13, [sp, #96]
    ldr  x9,  [x15, #OFF_SCRATCH_X14]
    stp  x9,  x15, [sp, #112]
    ldp  x9,  x10, [x15, #OFF_SCRATCH_X16]
    stp  x9,  x10, [sp, #128]
    stp  x29, x30, [sp, #144]
    ldr  x9,  [x15, #OFF_GUEST_SP_SAVE]
    mrs  x10, nzcv
    stp  x9,  x10, [sp, #160]
    str  x18, [x15, #OFF_BUDGET]
    SAVE_CALLER_SIMD
.endm

.macro RESTORE_CALLER_AND_BR_X17
    RESTORE_CALLER_SIMD
    ldr  x15, [sp, #120]
    ldr  x18, [x15, #OFF_BUDGET]
    ldr  x9,  [sp, #136]
    str  x9,  [x15, #OFF_SCRATCH_X17]
    ldr  x9,  [sp, #168]
    msr  nzcv, x9

    ldp  x0,  x1,  [sp, #0]
    ldp  x2,  x3,  [sp, #16]
    ldp  x4,  x5,  [sp, #32]
    ldp  x6,  x7,  [sp, #48]
    ldp  x8,  x9,  [sp, #64]
    ldp  x10, x11, [sp, #80]
    ldp  x12, x13, [sp, #96]
    ldr  x14,      [sp, #112]
    ldr  x16,      [sp, #128]
    ldp  x29, x30, [sp, #144]

    ldr  x17, [sp, #176]
    str  x16, [x15, #OFF_SCRATCH_X16]
    ldr  x16, [sp, #160]
    mov  sp,  x16
    ldr  x16, [x15, #OFF_SCRATCH_X16]
    br   x17
.endm

.macro SAVE_ALL_TO_DBI_STACK
    mov  x14, sp
    str  x14, [x15, #OFF_GUEST_SP_SAVE]
    ldr  x14, [x15, #OFF_DBI_STACK_TOP]
    sub  sp,  x14, #REGS_FRAME

    stp  x0,  x1,  [sp, #0]
    stp  x2,  x3,  [sp, #16]
    stp  x4,  x5,  [sp, #32]
    stp  x6,  x7,  [sp, #48]
    stp  x8,  x9,  [sp, #64]
    stp  x10, x11, [sp, #80]
    stp  x12, x13, [sp, #96]
    ldr  x9,  [x15, #OFF_SCRATCH_X14]
    ldr  x10, [x15, #OFF_GUEST_X15]
    stp  x9,  x10, [sp, #112]
    ldp  x9,  x10, [x15, #OFF_SCRATCH_X16]
    stp  x9,  x10, [sp, #128]
    /* Save live hardware budget (`x18`) into tls->budget first. */
    str  x18, [x15, #OFF_BUDGET]
    /* Save guest x18 (from [x15+64]) and hardware x19 at regs[18..19]. */
    ldr  x9,  [x15, #OFF_GUEST_X18]
    stp  x9,  x19, [sp, #144]
    stp  x20, x21, [sp, #160]
    stp  x22, x23, [sp, #176]
    stp  x24, x25, [sp, #192]
    stp  x26, x27, [sp, #208]
    stp  x28, x29, [sp, #224]
    str  x30,      [sp, #240]

    ldr  x9,  [x15, #OFF_GUEST_SP_SAVE]
    str  x9,  [sp, #248]
    mrs  x9,  nzcv
    str  x9,  [sp, #264]
    /* Save SwcTls pointer (`x15`) at SwcRegs._pad (+280). */
    str  x15, [sp, #280]

    stp  q0,  q1,  [sp, #288]
    stp  q2,  q3,  [sp, #320]
    stp  q4,  q5,  [sp, #352]
    stp  q6,  q7,  [sp, #384]
    stp  q8,  q9,  [sp, #416]
    stp  q10, q11, [sp, #448]
    stp  q12, q13, [sp, #480]
    stp  q14, q15, [sp, #512]
    stp  q16, q17, [sp, #544]
    stp  q18, q19, [sp, #576]
    stp  q20, q21, [sp, #608]
    stp  q22, q23, [sp, #640]
    stp  q24, q25, [sp, #672]
    stp  q26, q27, [sp, #704]
    stp  q28, q29, [sp, #736]
    stp  q30, q31, [sp, #768]
.endm

.macro RESTORE_ALL_AND_BR_X17
    /* Reload SwcTls pointer (`x15`) from SwcRegs._pad (+280). */
    ldr  x15, [sp, #280]
    /* Sync updated virtualized guest_x18 and guest_x15 back into tls. */
    ldr  x9,  [sp, #144]
    str  x9,  [x15, #OFF_GUEST_X18]
    ldr  x9,  [sp, #120]
    str  x9,  [x15, #OFF_GUEST_X15]

    /* Reload live budget into hardware x18. */
    ldr  x18, [x15, #OFF_BUDGET]

    ldr  x9,  [sp, #136]
    str  x9,  [x15, #OFF_SCRATCH_X17]

    ldp  q0,  q1,  [sp, #288]
    ldp  q2,  q3,  [sp, #320]
    ldp  q4,  q5,  [sp, #352]
    ldp  q6,  q7,  [sp, #384]
    ldp  q8,  q9,  [sp, #416]
    ldp  q10, q11, [sp, #448]
    ldp  q12, q13, [sp, #480]
    ldp  q14, q15, [sp, #512]
    ldp  q16, q17, [sp, #544]
    ldp  q18, q19, [sp, #576]
    ldp  q20, q21, [sp, #608]
    ldp  q22, q23, [sp, #640]
    ldp  q24, q25, [sp, #672]
    ldp  q26, q27, [sp, #704]
    ldp  q28, q29, [sp, #736]
    ldp  q30, q31, [sp, #768]

    ldr  x9,  [sp, #264]
    msr  nzcv, x9

    ldp  x0,  x1,  [sp, #0]
    ldp  x2,  x3,  [sp, #16]
    ldp  x4,  x5,  [sp, #32]
    ldp  x6,  x7,  [sp, #48]
    ldp  x8,  x9,  [sp, #64]
    ldp  x10, x11, [sp, #80]
    ldp  x12, x13, [sp, #96]
    ldr  x14,      [sp, #112]
    ldr  x16,      [sp, #128]
    ldr  x19,      [sp, #152]
    ldp  x20, x21, [sp, #160]
    ldp  x22, x23, [sp, #176]
    ldp  x24, x25, [sp, #192]
    ldp  x26, x27, [sp, #208]
    ldp  x28, x29, [sp, #224]
    ldr  x30,      [sp, #240]

    ldr  x17, [sp, #256]
    str  x16, [x15, #OFF_SCRATCH_X16]
    ldr  x16, [sp, #248]
    mov  sp,  x16
    ldr  x16, [x15, #OFF_SCRATCH_X16]
    br   x17
.endm

.text
.align 4

.globl swc_asm_start_guest
swc_asm_start_guest:
    mov  x15, x0
    ldr  x18, [x15, #OFF_BUDGET]
    mov  sp,  x2
    mov  x17, x1
    mov  x0,  #0
    mov  x1,  #0
    mov  x2,  #0
    mov  x3,  #0
    mov  x4,  #0
    mov  x5,  #0
    mov  x6,  #0
    mov  x7,  #0
    mov  x8,  #0
    mov  x9,  #0
    mov  x10, #0
    mov  x11, #0
    mov  x12, #0
    mov  x13, #0
    mov  x14, #0
    mov  x16, #0
    mov  x19, #0
    mov  x20, #0
    mov  x21, #0
    mov  x22, #0
    mov  x23, #0
    mov  x24, #0
    mov  x25, #0
    mov  x26, #0
    mov  x27, #0
    mov  x28, #0
    mov  x29, #0
    mov  x30, #0
    br   x17

.globl swc_asm_chain_miss
swc_asm_chain_miss:
    SAVE_CALLER_TO_DBI_STACK
    mov  x0,  x15
    mov  x1,  x16
    mov  x2,  x17
    bl   swc_slow_chain_miss
    str  x0,  [sp, #176]
    RESTORE_CALLER_AND_BR_X17

.globl swc_asm_indirect_miss
swc_asm_indirect_miss:
    SAVE_CALLER_TO_DBI_STACK
    mov  x0,  x15
    mov  x1,  x16
    bl   swc_slow_indirect_miss
    str  x0,  [sp, #176]
    RESTORE_CALLER_AND_BR_X17

.globl swc_asm_ic_fill
swc_asm_ic_fill:
    SAVE_CALLER_TO_DBI_STACK
    mov  x0,  x15
    mov  x1,  x16
    mov  x2,  x17
    bl   swc_slow_ic_fill
    str  x0,  [sp, #176]
    RESTORE_CALLER_AND_BR_X17

.globl swc_asm_exact_step
swc_asm_exact_step:
    SAVE_CALLER_TO_DBI_STACK
    mov  x0,  x15
    mov  x1,  x16
    bl   swc_slow_exact_step
    str  x0,  [sp, #176]
    RESTORE_CALLER_AND_BR_X17

.globl swc_asm_preempt
swc_asm_preempt:
    SAVE_CALLER_TO_DBI_STACK
    str  x17, [sp, #176]
    mov  x0,  x15
    mov  x1,  x16
    bl   swc_slow_preempt
    RESTORE_CALLER_AND_BR_X17

.globl swc_asm_svc
swc_asm_svc:
    SAVE_ALL_TO_DBI_STACK
    str  x16, [sp, #272]
    str  x17, [sp, #256]
    mov  x0,  x15
    mov  x1,  sp
    bl   swc_slow_svc
    str  x0,  [sp, #256]
    RESTORE_ALL_AND_BR_X17

.globl swc_asm_ic_ivau
swc_asm_ic_ivau:
    SAVE_CALLER_TO_DBI_STACK
    mov  x0,  x15
    mov  x1,  x16
    mov  x2,  x17
    bl   swc_slow_ic_ivau
    str  x0,  [sp, #176]
    RESTORE_CALLER_AND_BR_X17

.globl swc_asm_do_clone
swc_asm_do_clone:
    stp  x19, x20, [sp, #-64]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x29, x30, [sp, #48]

    mov  x19, x5
    mov  x20, x1
    mov  x21, x6
    mov  x22, x7

    ldr  x1,  [x19, #OFF_DBI_STACK_TOP]
    mov  x8,  #220
    svc  #0

    cbnz x0, .L_clone_parent

    mov  x0,  x19
    mov  x1,  x22
    bl   swc_slow_clone_child_init

    mov  x15, x19
    add  sp,  x15, #OFF_INIT_REGS
    str  x15, [sp, #280]
    str  xzr, [sp, #0]
    cbz  x20, 1f
    str  x20, [sp, #248]
1:
    str  x21, [sp, #256]
    RESTORE_ALL_AND_BR_X17

.L_clone_parent:
    ldp  x29, x30, [sp, #48]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp], #64
    ret

.globl swc_asm_do_clone3
swc_asm_do_clone3:
    stp  x19, x20, [sp, #-64]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x29, x30, [sp, #48]

    mov  x19, x3
    mov  x20, x2
    mov  x21, x4
    mov  x22, x5

    mov  x8,  #435
    svc  #0

    cbnz x0, .L_clone3_parent

    mov  x0,  x19
    mov  x1,  x22
    bl   swc_slow_clone_child_init

    mov  x15, x19
    add  sp,  x15, #OFF_INIT_REGS
    str  x15, [sp, #280]
    str  xzr, [sp, #0]
    cbz  x20, 1f
    str  x20, [sp, #248]
1:
    str  x21, [sp, #256]
    RESTORE_ALL_AND_BR_X17

.L_clone3_parent:
    ldp  x29, x30, [sp, #48]
    ldp  x23, x24, [sp, #32]
    ldp  x21, x22, [sp, #16]
    ldp  x19, x20, [sp], #64
    ret

/* Fault-aware byte copy `swc_asm_safe_copy(dst, src, len) -> 0 | -EFAULT`.
 * If SIGSEGV/SIGBUS fires on load or store, `swc_signal_handler` redirects
 * PC to `swc_safe_copy_fault` which returns -14 (`EFAULT`). */
.globl swc_asm_safe_copy
.globl swc_safe_copy_start
.globl swc_safe_copy_end
.globl swc_safe_copy_fault
swc_asm_safe_copy:
    cbz  x2, .L_safe_copy_ok
swc_safe_copy_start:
    ldrb w3, [x1], #1
    strb w3, [x0], #1
swc_safe_copy_end:
    subs x2, x2, #1
    b.ne swc_safe_copy_start
.L_safe_copy_ok:
    mov  w0, #0
    ret
swc_safe_copy_fault:
    mov  w0, #-14
    ret

.globl swc_asm_enter_sig_handler
swc_asm_enter_sig_handler:
    mov  x9,  sp
    str  x9,  [x0, #OFF_SIG_HOST_SP]
    stp  x19, x20, [x0, #(OFF_SIG_CALLEE + 0)]
    stp  x21, x22, [x0, #(OFF_SIG_CALLEE + 16)]
    stp  x23, x24, [x0, #(OFF_SIG_CALLEE + 32)]
    stp  x25, x26, [x0, #(OFF_SIG_CALLEE + 48)]
    stp  x27, x28, [x0, #(OFF_SIG_CALLEE + 64)]
    stp  x29, x30, [x0, #(OFF_SIG_CALLEE + 80)]

    mov  x15, x0
    ldr  x18, [x15, #OFF_BUDGET]
    mov  x17, x1
    mov  x0,  x2
    mov  x1,  x3
    mov  x2,  x4
    mov  sp,  x5

    movz x30, #0xDEAD, lsl #48
    movk x30, #0x1000
    br   x17

.globl swc_asm_sig_return_tramp
swc_asm_sig_return_tramp:
    str  x18, [x15, #OFF_BUDGET]
    mov  x9,  x15
    ldp  x19, x20, [x9, #(OFF_SIG_CALLEE + 0)]
    ldp  x21, x22, [x9, #(OFF_SIG_CALLEE + 16)]
    ldp  x23, x24, [x9, #(OFF_SIG_CALLEE + 32)]
    ldp  x25, x26, [x9, #(OFF_SIG_CALLEE + 48)]
    ldp  x27, x28, [x9, #(OFF_SIG_CALLEE + 64)]
    ldp  x29, x30, [x9, #(OFF_SIG_CALLEE + 80)]
    ldr  x10, [x9, #OFF_SIG_HOST_SP]
    mov  sp,  x10
    ret

.globl swc_asm_sa_restorer
swc_asm_sa_restorer:
    mov  x8,  #139
    svc  #0
"#
);

unsafe extern "C" {
    pub(crate) fn swc_asm_start_guest(tls: *mut SwcTls, shadow_direct_pc: u64, guest_sp: u64) -> !;
    pub(crate) fn swc_asm_chain_miss();
    pub(crate) fn swc_asm_indirect_miss();
    pub(crate) fn swc_asm_ic_fill();
    pub(crate) fn swc_asm_exact_step();
    pub(crate) fn swc_asm_preempt();
    pub(crate) fn swc_asm_svc();
    pub(crate) fn swc_asm_ic_ivau();
    pub(crate) fn swc_asm_sig_return_tramp();
    pub(crate) fn swc_asm_enter_sig_handler(
        tls: *mut SwcTls,
        shadow_direct_pc: u64,
        sig: u64,
        info: u64,
        uctx: u64,
        guest_sp: u64,
    );
    pub(crate) fn swc_asm_sa_restorer();
    pub(crate) fn swc_asm_do_clone(
        flags: u64,
        guest_child_sp: u64,
        ptid: u64,
        tls_reg: u64,
        ctid: u64,
        child_tls: *mut SwcTls,
        shadow_resume_pc: u64,
        is_private_vm: u64,
    ) -> i64;
    pub(crate) fn swc_asm_do_clone3(
        cl_args: *const CloneArgs,
        size: usize,
        guest_child_sp: u64,
        child_tls: *mut SwcTls,
        shadow_resume_pc: u64,
        is_private_vm: u64,
    ) -> i64;
    pub(crate) fn swc_asm_safe_copy(dst: *mut u8, src: *const u8, len: usize) -> i32;
    pub(crate) static swc_safe_copy_start: u8;
    pub(crate) static swc_safe_copy_end: u8;
    pub(crate) static swc_safe_copy_fault: u8;
    // Reference SwcRegs so clippy sees it used across the FFI boundary.
    #[allow(dead_code, reason = "exported from runtime.rs and called by swc_asm_svc")]
    pub(crate) fn swc_slow_svc(tls: *mut SwcTls, regs: *mut SwcRegs) -> u64;
}
