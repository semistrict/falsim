//! Core freestanding Linux AArch64 shadow code-cache binary rewriter runtime.

use core::arch::asm;
use core::mem::{MaybeUninit, offset_of};
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::aarch64_gpr::{
    GprInfo, GprMode, ReservedUsage, classify_gpr, may_touch_15_or_18, reserved_usage,
};
use crate::encode::{
    self, SWC_IND_SIZE, SWC_IND_STRIDE_LSL, SWC_IND_WAYS, SWC_RAS_BITS, SWC_RAS_BYTES,
    block_hash_pc, branch_insn_offset, ind_hash_pc, patch_branch_insn, sext,
};
use crate::linux_sys::{
    self, AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, CLOCK_MONOTONIC, CLONE_VM, CloneArgs,
    E2BIG, EACCES, EFAULT, EINVAL, EISDIR, ENAMETOOLONG, ENOEXEC, ESRCH, F_SETFD, IoVec,
    KernelSigaction, MAP_ANONYMOUS, MAP_NORESERVE, MAP_PRIVATE, MAP_SHARED, MS_SYNC, O_CLOEXEC,
    O_NOFOLLOW, O_RDONLY, O_RDWR, PATH_MAX, PROT_EXEC, PROT_READ, PROT_WRITE, S_IFDIR, S_IFMT,
    S_IFREG, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART,
    SA_RESTORER, SA_SIGINFO, SIG_BLOCK, SIG_DFL, SIG_IGN, SIG_SETMASK, SYS_CLONE, SYS_CLONE3,
    SYS_EXECVE, SYS_EXECVEAT, SYS_EXIT, SYS_EXIT_GROUP, SYS_MMAP, SYS_MPROTECT, SYS_MREMAP,
    SYS_MUNMAP, SYS_READLINKAT, SYS_RT_SIGACTION, Stat, Timespec, UContext, X_OK,
};
use crate::trampolines;

const SWC_CODE_CACHE_SIZE: usize = 96 * 1024 * 1024;
const SWC_HOT_HALF: usize = 16 * 1024;
const SWC_COLD_HALF: usize = 16 * 1024;
const SWC_CHUNK_SIZE: usize = SWC_HOT_HALF + SWC_COLD_HALF;
const SWC_MAX_CHUNKS: usize = SWC_CODE_CACHE_SIZE / SWC_CHUNK_SIZE;

const SWC_BLOCK_MAP_SIZE: usize = 262_144;
const SWC_BLOCK_MAP_MASK: usize = SWC_BLOCK_MAP_SIZE - 1;

const SWC_PAGE_MAP_SIZE: usize = 65_536;
const SWC_PAGE_MAP_MASK: usize = SWC_PAGE_MAP_SIZE - 1;
const SWC_PAGE_BITMAP_SIZE: usize = 65_536;
const SWC_PAGE_BITMAP_MASK: usize = SWC_PAGE_BITMAP_SIZE - 1;

const SWC_EDGE_POOL_SIZE: usize = 524_288;
const SWC_PNODE_POOL_SIZE: usize = 524_288;

const SWC_DBI_STACK_SIZE: usize = 128 * 1024;

const SWC_TOMBSTONE: u64 = 1;
const SWC_SIG_RETURN_SENTINEL: u64 = 0xDEAD_0000_0000_1000;
const SWC_UNLIMITED_BUDGET: i64 = 1i64 << 60;
const SWC_MAX_BLOCK_INSNS: usize = 128;
const SWC_MAX_LEAF_INSNS: usize = 24;
const SWC_MAX_COUNTED_PER_BLOCK: usize = 16;
const SWC_BUDGET_BIAS: i64 = (SWC_MAX_COUNTED_PER_BLOCK as i64) + 1;
const SWC_EXACT_BUF_SIZE: usize = 8192;
const SWC_EXACT_HOT_HALF: usize = 4096;
/// Poll interval for checking `SwcSharedPage::target_branches` when no near
/// preemption deadline is armed (~0.01% overhead, zero syscalls).
const SWC_SHARED_POLL_SLICE: u64 = 1_000_000;
/// Bit 0 in `SwcSharedPage::flags`: monitor activated software branch counting.
const SWC_SHARED_FLAG_ACTIVE: u64 = 1;
/// Maximum number of retired RWX code-cache arenas kept mapped for active threads/signals.
const SWC_MAX_OLD_ARENAS: usize = 16;
/// Signal mask blocking all maskable asynchronous signals while holding the translator lock.
/// Synchronous fault signals (SIGILL=4, SIGTRAP=5, SIGBUS=7, SIGFPE=8, SIGSEGV=11) and
/// unmaskable signals (SIGKILL=9, SIGSTOP=19) remain unblocked.
const ALL_ASYNC_SIGNALS: u64 = !((1u64 << 3)
    | (1u64 << 4)
    | (1u64 << 6)
    | (1u64 << 7)
    | (1u64 << 8)
    | (1u64 << 10)
    | (1u64 << 18));

/// Single-page memory shared between EL0 `falsim-swcount` and the Falsim VMM
/// (mapped via `/dev/falsim-swcount`, matching `struct falsim_swcount_page`).
#[derive(Debug)]
#[repr(C)]
pub struct SwcSharedPage {
    pub retired_branches: AtomicU64,
    pub target_branches: AtomicU64,
    pub last_preempt_pc: AtomicU64,
    pub flags: AtomicU64,
}

/// Hardware registers reserved inside translated shadow code:
/// `x15` holds `*mut SwcTls`, `x18` holds remaining branch budget (`- SWC_BUDGET_BIAS`).
const TLS_REG: u32 = 15;
const BUDGET_REG: u32 = 18;
const SCR2: u32 = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    DbiOnly = 0,
    Backedge = 1,
    EveryCond = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RasMode {
    Off = 0,
    Sw = 1,
    Hw = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IcMode {
    Off = 0,
    CallBr = 1,
    All = 2,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct IcDesc {
    cached_orig_pc: u64,
    b_site: u64,
    cold_relink: u64,
    next_on_miss: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct IndEntry {
    pub orig_pc: u64,
    pub shadow_pc: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C, align(32))]
struct BlockEntry {
    orig_pc: u64,
    shadow_indirect_pc: u64,
    orig_len: u32,
    shadow_len: u32,
    incoming_head: u32,
    inline_mask: u32,
}

impl BlockEntry {
    #[inline]
    const fn shadow_direct_pc(&self) -> u64 {
        self.shadow_indirect_pc.wrapping_add(4)
    }
}

const _: () = {
    assert!(size_of::<BlockEntry>() == 32);
};

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Edge {
    patch_site: u64,
    unchained_insn: u32,
    src_block_idx: u32,
    next: u32,
    _pad: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct PageSlot {
    page_key: u64,
    head: u32,
    _pad: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct PageNode {
    block_idx: u32,
    next: u32,
}

#[derive(Clone, Copy, Debug)]
#[repr(C, align(16))]
pub struct SwcRegs {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub nzcv: u64,
    pub orig_pc: u64,
    pub _pad: u64,
    pub q: [u128; 32],
}

/// Per-thread state pointed to by hardware `x15`; hardware `x18` holds `budget`.
#[derive(Debug)]
#[repr(C, align(64))]
pub struct SwcTls {
    pub budget: i64,                 // +0
    pub total_retired: u64,          // +8
    pub slice_budget: u64,           // +16
    pub indirect_table: u64,         // +24
    pub scratch: [u64; 4],           // +32..+63 ([0]=x16,[1]=x17,[2]=x14,[3]=x13)
    pub guest_x18: u64,              // +64
    pub guest_x15: u64,              // +72
    pub dbi_stack_top: u64,          // +80
    pub guest_sp_save: u64,          // +88
    pub chain_miss_fn: u64,          // +96
    pub ind_miss_fn: u64,            // +104
    pub preempt_fn: u64,             // +112
    pub svc_fn: u64,                 // +120
    pub ic_ivau_fn: u64,             // +128
    pub scratch_x12: u64,            // +136
    pub ras_ptr: u64,                // +144 (pointer into 4 KiB aligned ring of IndEntry)
    pub global: *mut SwcGlobal,      // +152
    pub page_bitmap: u64,            // +160 (64 KiB lock-free page-present byte filter)
    pub sig_ret_host_sp: u64,        // +168
    pub sig_ret_callee: [u64; 12],   // +176..+271
    pub dbi_stack_base: *mut u8,     // +272
    pub next_tls: *mut SwcTls,       // +280
    pub init_regs: SwcRegs,          // +288..+1087
    pub ind_entries: *mut IndEntry,  // +1088
    pub ras_buf: *mut IndEntry,      // +1096
    pub ic_fill_fn: u64,             // +1104
    pub exact_step_fn: u64,          // +1112
    pub exact_buf: *mut u8,          // +1120
    pub exact_orig_pc: u64,          // +1128
    pub exact_len: u32,              // +1136
    pub in_exact: u32,               // +1140
    pub scratch_x11: u64,            // +1144 (CASP base-reg spill)
    pub scratch_extra: [u64; 4],     // +1152 (x10, x9, x8, x7 CASP spill slots)
    pub tid: AtomicI32,              // +1184 (kernel thread ID for signal/reclaim)
    pub exited: AtomicU32,           // +1188 (1 = SYS_EXIT/EXIT_GROUP, 2 = CLONE_VM execve)
    pub tgid: AtomicI32,             // +1192 (kernel thread-group ID for CLONE_VM lifetime)
    pub retired_next: *mut SwcTls,   // +1200 (quiescent retired-TLS free list link)
    pub fork_saved_mask: u64,        // +1208 (pre-fork guest sigmask restored in private child)
}

// Compile-time verification of offsets shared with trampolines.rs and emitted code.
const _: () = {
    assert!(offset_of!(SwcTls, budget) == 0);
    assert!(offset_of!(SwcTls, indirect_table) == 24);
    assert!(offset_of!(SwcTls, scratch) == 32);
    assert!(offset_of!(SwcTls, guest_x18) == 64);
    assert!(offset_of!(SwcTls, guest_x15) == 72);
    assert!(offset_of!(SwcTls, dbi_stack_top) == 80);
    assert!(offset_of!(SwcTls, guest_sp_save) == 88);
    assert!(offset_of!(SwcTls, chain_miss_fn) == 96);
    assert!(offset_of!(SwcTls, ind_miss_fn) == 104);
    assert!(offset_of!(SwcTls, preempt_fn) == 112);
    assert!(offset_of!(SwcTls, svc_fn) == 120);
    assert!(offset_of!(SwcTls, ic_ivau_fn) == 128);
    assert!(offset_of!(SwcTls, scratch_x12) == 136);
    assert!(offset_of!(SwcTls, ras_ptr) == 144);
    assert!(offset_of!(SwcTls, page_bitmap) == 160);
    assert!(offset_of!(SwcTls, sig_ret_host_sp) == 168);
    assert!(offset_of!(SwcTls, sig_ret_callee) == 176);
    assert!(offset_of!(SwcTls, init_regs) == 288);
    assert!(offset_of!(SwcTls, ic_fill_fn) == 1104);
    assert!(offset_of!(SwcTls, exact_step_fn) == 1112);
    assert!(offset_of!(SwcTls, scratch_x11) == 1144);
    assert!(offset_of!(SwcRegs, sp) == 248);
    assert!(offset_of!(SwcRegs, pc) == 256);
    assert!(offset_of!(SwcRegs, nzcv) == 264);
    assert!(offset_of!(SwcRegs, orig_pc) == 272);
    assert!(offset_of!(SwcRegs, q) == 288);
    assert!(size_of::<SwcRegs>() == 800);
};

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct OldArena {
    base: u64,
    cap: usize,
}

#[derive(Debug)]
#[repr(C)]
pub struct SwcGlobal {
    /// Single-token translator lock owner: `0` when unlocked, owning kernel TID when held.
    lock_owner: AtomicI32,
    /// Active signal-handler frames currently traversing `tls_head` or running a guest handler.
    sig_readers: AtomicU32,
    mode: Mode,
    ras_mode: RasMode,
    ic_mode: IcMode,
    preempt_every: u64,
    print_stats: bool,
    stats_detail: bool,
    require_vmm: bool,
    main_tgid: i32,
    user_va_limit: u64,

    code_base: *mut u8,
    code_cap: usize,
    chunk_idx: usize,
    hot_pos: usize,
    cold_pos: usize,
    shared_stubs_end: usize,
    shared_ways123_pc: u64,
    shared_exact_pc: u64,
    shared_chain_pc: u64,
    flush_gen: u64,
    old_arenas: [OldArena; SWC_MAX_OLD_ARENAS],
    old_arena_count: AtomicU32,
    inv_seq: AtomicU64,
    inv_depth: u32,
    icache_line_size: u64,

    block_map: *mut BlockEntry,
    block_count: usize,

    page_map: *mut PageSlot,
    page_count: usize,
    page_bitmap: *mut AtomicU8,

    edge_pool: *mut Edge,
    edge_used: u32,

    pnode_pool: *mut PageNode,
    pnode_used: u32,

    guest_sa: [KernelSigaction; 65],
    guest_sa_init: [u8; 65],
    exec_path: [u8; PATH_MAX],
    exec_path_len: usize,
    self_path: [u8; PATH_MAX],
    self_path_len: usize,
    shared_page: *mut SwcSharedPage,
    rewrap_exec: bool,

    tls_head: *mut SwcTls,
    retired_tls_head: *mut SwcTls,
    fault_entries: [BlockEntry; 16],
    fault_entry_cursor: usize,
    live_threads: AtomicU64,
    reclaimed_retired: AtomicU64,

    blocks_compiled: u64,
    insns_translated: u64,
    x18_15_rewrites: u64,
    chain_misses: u64,
    indirect_misses: AtomicU64,
    preemptions: AtomicU64,
    syscalls: AtomicU64,
    ic_ivau_calls: AtomicU64,
    invalidations: u64,
    signals_delivered: AtomicU64,
    threads_created: u64,
    leaves_inlined: u64,
    eager_leaves: u64,
    oor_chains: u64,
    slow_chain_ticks: AtomicU64,
    slow_ind_ticks: AtomicU64,
    slow_ic_ticks: AtomicU64,
    start_ts: Timespec,
}

#[inline]
fn read_cntvct() -> u64 {
    let v: u64;
    // SAFETY: `mrs cntvct_el0` is an unprivileged EL0 virtual counter read.
    unsafe {
        asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack));
    }
    v
}

#[inline]
fn read_cntfrq() -> u64 {
    let f: u64;
    // SAFETY: `mrs cntfrq_el0` is an unprivileged EL0 counter frequency read.
    unsafe {
        asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack));
    }
    f
}

static GLOBAL_PTR: AtomicU64 = AtomicU64::new(0);
static CACHED_CTR_EL0: AtomicU64 = AtomicU64::new(0);

#[inline]
fn read_ctr_el0() -> u64 {
    let c = CACHED_CTR_EL0.load(Ordering::Relaxed);
    if c != 0 {
        return c;
    }
    let ctr: u64;
    // SAFETY: `mrs ctr_el0` is an unprivileged EL0 read of architectural cache properties.
    unsafe {
        asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack));
    }
    CACHED_CTR_EL0.store(ctr, Ordering::Relaxed);
    ctr
}

/// Acquire the translator lock with all maskable asynchronous signals blocked
/// so signals stay pending in the kernel (preserving full `siginfo_t` and RT
/// queuing) and can never re-enter the lock. Returns the saved signal mask.
#[inline]
fn global_lock_masked(g_ptr: *mut SwcGlobal, tid: i32) -> u64 {
    let block_mask = ALL_ASYNC_SIGNALS;
    let mut saved_mask = 0u64;
    // SAFETY: `block_mask` and `saved_mask` are valid 8-byte sigsets.
    unsafe {
        let _ = linux_sys::rt_sigprocmask(SIG_BLOCK, &raw const block_mask, &raw mut saved_mask);
    }
    let owner = if tid > 0 {
        tid
    } else {
        linux_sys::gettid().max(1)
    };
    let mut spins = 0u32;
    // SAFETY: `lock_owner` is an `AtomicI32` inside process-lifetime `SwcGlobal`.
    let lock_owner = unsafe { &(*g_ptr).lock_owner };
    while lock_owner
        .compare_exchange_weak(0, owner, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        if spins < 64 {
            spins += 1;
            // SAFETY: `yield` is an unprivileged spin-wait hint on AArch64.
            unsafe {
                asm!("yield", options(nomem, nostack));
            }
        } else {
            spins = 0;
            linux_sys::sched_yield();
        }
    }
    saved_mask
}

#[inline]
fn global_unlock_masked(g_ptr: *mut SwcGlobal, saved_mask: u64) {
    // SAFETY: `lock_owner` is an `AtomicI32` inside process-lifetime `SwcGlobal`.
    unsafe {
        (*g_ptr).lock_owner.store(0, Ordering::Release);
        let _ = linux_sys::rt_sigprocmask(SIG_SETMASK, &raw const saved_mask, ptr::null_mut());
    }
}

/// RAII guard that tracks active signal-handler traversals of `tls_head` and
/// active guest signal continuations, preventing premature TLS reclamation or
/// in-place code-cache reuse while any signal frame is live.
struct SigReaderGuard {
    g_ptr: *mut SwcGlobal,
}

impl SigReaderGuard {
    #[inline]
    fn enter(g_ptr: *mut SwcGlobal) -> Self {
        // SAFETY: `sig_readers` is an `AtomicU32` inside process-lifetime `SwcGlobal`;
        // `SeqCst` pairs with the writer's `fence(SeqCst)` after unlinking a TLS node.
        unsafe {
            (*g_ptr).sig_readers.fetch_add(1, Ordering::SeqCst);
        }
        Self { g_ptr }
    }
}

impl Drop for SigReaderGuard {
    #[inline]
    fn drop(&mut self) {
        // SAFETY: `sig_readers` is an `AtomicU32` inside process-lifetime `SwcGlobal`.
        unsafe {
            (*self.g_ptr).sig_readers.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[inline]
fn load_tls_head_atomic(g_ptr: *const SwcGlobal) -> *mut SwcTls {
    // SAFETY: `tls_head` is an 8-byte aligned pointer field inside `SwcGlobal`.
    unsafe { (&*(&raw const (*g_ptr).tls_head).cast::<AtomicU64>()).load(Ordering::Acquire) as *mut SwcTls }
}

#[inline]
fn store_tls_head_atomic(g: &mut SwcGlobal, head: *mut SwcTls) {
    // SAFETY: `tls_head` is an 8-byte aligned pointer field inside `SwcGlobal`.
    unsafe {
        (&*(&raw const g.tls_head).cast::<AtomicU64>()).store(head as u64, Ordering::Release);
    }
}

#[inline]
fn load_next_tls_atomic(t: *const SwcTls) -> *mut SwcTls {
    // SAFETY: `next_tls` is an 8-byte aligned pointer field inside `SwcTls`.
    unsafe { (&*(&raw const (*t).next_tls).cast::<AtomicU64>()).load(Ordering::Acquire) as *mut SwcTls }
}

#[inline]
fn store_next_tls_atomic(t: *mut SwcTls, next: *mut SwcTls) {
    // SAFETY: `next_tls` is an 8-byte aligned pointer field inside `SwcTls`.
    unsafe {
        (&*(&raw const (*t).next_tls).cast::<AtomicU64>()).store(next as u64, Ordering::Release);
    }
}


fn flush_icache_ranges(r1_start: u64, r1_len: usize, r2_start: u64, r2_len: usize) {
    let ctr = read_ctr_el0();
    let dline = 4u64 << ((ctr >> 16) & 0xF);
    let iline = 4u64 << (ctr & 0xF);

    if ((ctr >> 28) & 1) == 0 {
        for (start, len) in [(r1_start, r1_len), (r2_start, r2_len)] {
            if len == 0 {
                continue;
            }
            let hi = start.wrapping_add(len as u64);
            let mut p = start & !(dline - 1);
            while p < hi {
                // SAFETY: `dc cvau` cleans data cache line for freshly written code.
                unsafe {
                    asm!("dc cvau, {}", in(reg) p, options(nostack));
                }
                p = p.wrapping_add(dline);
            }
        }
        // SAFETY: Barrier ensures `dc cvau` completes before `ic ivau`.
        unsafe {
            asm!("dsb ish", options(nostack));
        }
    }
    if ((ctr >> 29) & 1) == 0 {
        for (start, len) in [(r1_start, r1_len), (r2_start, r2_len)] {
            if len == 0 {
                continue;
            }
            let hi = start.wrapping_add(len as u64);
            let mut p = start & !(iline - 1);
            while p < hi {
                // SAFETY: `ic ivau` invalidates instruction cache line for freshly written code.
                unsafe {
                    asm!("ic ivau, {}", in(reg) p, options(nostack));
                }
                p = p.wrapping_add(iline);
            }
        }
        // SAFETY: Barrier ensures `ic ivau` completes across all cores.
        unsafe {
            asm!("dsb ish", options(nostack));
        }
    }
    // SAFETY: Synchronizes instruction fetch pipeline.
    unsafe {
        asm!("isb", options(nostack));
    }
}

#[inline]
fn flush_icache(start: u64, len: usize) {
    flush_icache_ranges(start, len, 0, 0);
}

struct Emitter {
    base: *mut u8,
    cap: usize,
    pos: usize,
    dry_run: bool,
    target_shadow_pc: u64,
    found_orig_pc: u64,
    cur_orig_pc: u64,
}

impl Emitter {
    #[inline]
    fn pc(&self) -> u64 {
        (self.base as u64).wrapping_add(self.pos as u64)
    }

    #[inline]
    fn emit32(&mut self, insn: u32) {
        if self.dry_run {
            if self.pc() == self.target_shadow_pc {
                self.found_orig_pc = self.cur_orig_pc;
            }
            self.pos += 4;
            return;
        }
        if self.pos + 4 > self.cap {
            linux_sys::write_stderr(b"falsim-swcount: chunk buffer overflow\n");
            linux_sys::exit_group(125);
        }
        // SAFETY: `pos + 4 <= cap` within RWX code cache owned under `global_lock`.
        unsafe {
            ptr::write_unaligned(self.base.add(self.pos).cast::<u32>(), insn);
        }
        self.pos += 4;
    }

    #[inline]
    fn patch32(&self, addr: u64, insn: u32) {
        if self.dry_run {
            return;
        }
        // SAFETY: `addr` is an aligned 4-byte slot emitted inside the current RWX chunk.
        unsafe {
            ptr::write_unaligned(addr as *mut u32, insn);
        }
    }

    fn mov_imm64(&mut self, rd: u32, val: u64) {
        if rd == 31 {
            return;
        }
        let mut started = false;
        for hw in 0u32..4 {
            let chunk = ((val >> (hw * 16)) & 0xFFFF) as u16;
            if !started {
                if chunk != 0 || hw == 3 {
                    self.emit32(encode::movz(rd, chunk, hw));
                    started = true;
                }
            } else if chunk != 0 {
                self.emit32(encode::movk(rd, chunk, hw));
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct DeferredPreempt {
    cbz_site: u64,
    resume_pc: u64,
    orig_pc: u64,
}

#[derive(Clone, Copy, Default)]
struct DeferredChain {
    patch_site: u64,
    target_orig_pc: u64,
}

#[derive(Clone, Copy, Default)]
struct DeferredCallLaunch {
    bl_site: u64,
    orig_ret_pc: u64,
    target_orig_pc: u64,
    is_blr: bool,
    blr_rn: u32,
}

struct BlockDefer {
    preempts: [MaybeUninit<DeferredPreempt>; SWC_MAX_BLOCK_INSNS],
    n_preempts: usize,
    chains: [MaybeUninit<DeferredChain>; SWC_MAX_BLOCK_INSNS],
    n_chains: usize,
    calls: [MaybeUninit<DeferredCallLaunch>; 16],
    n_calls: usize,
}

impl BlockDefer {
    #[inline]
    const fn new() -> Self {
        Self {
            preempts: [const { MaybeUninit::uninit() }; SWC_MAX_BLOCK_INSNS],
            n_preempts: 0,
            chains: [const { MaybeUninit::uninit() }; SWC_MAX_BLOCK_INSNS],
            n_chains: 0,
            calls: [const { MaybeUninit::uninit() }; 16],
            n_calls: 0,
        }
    }

    #[inline]
    fn push_preempt(&mut self, p: DeferredPreempt) {
        let idx = self.n_preempts;
        self.preempts[idx].write(p);
        self.n_preempts = idx + 1;
    }

    #[inline]
    fn push_chain(&mut self, c: DeferredChain) {
        let idx = self.n_chains;
        self.chains[idx].write(c);
        self.n_chains = idx + 1;
    }

    #[inline]
    fn push_call(&mut self, c: DeferredCallLaunch) {
        let idx = self.n_calls;
        self.calls[idx].write(c);
        self.n_calls = idx + 1;
    }
}

/* ---------- Block map, page map, edge pool ---------- */

fn inv_seq_begin(g: &mut SwcGlobal) {
    if g.inv_depth == 0 {
        g.inv_seq.fetch_add(1, Ordering::Release);
    }
    g.inv_depth += 1;
}

fn inv_seq_end(g: &mut SwcGlobal) {
    g.inv_depth -= 1;
    if g.inv_depth == 0 {
        g.inv_seq.fetch_add(1, Ordering::Release);
    }
}

fn block_map_find_lockfree(g: &SwcGlobal, orig_pc: u64) -> Option<u64> {
    let idx = block_hash_pc(orig_pc) & SWC_BLOCK_MAP_MASK;
    for probe in 0..SWC_BLOCK_MAP_SIZE {
        let cur = (idx + probe) & SWC_BLOCK_MAP_MASK;
        // SAFETY: `cur < SWC_BLOCK_MAP_SIZE` and `block_map` is mmap'd for process lifetime.
        let ent = unsafe { g.block_map.add(cur) };
        // SAFETY: `orig_pc` is 8-byte aligned inside `BlockEntry`.
        let key =
            unsafe { (&*(&raw const (*ent).orig_pc).cast::<AtomicU64>()).load(Ordering::Acquire) };
        if key == 0 {
            return None;
        }
        if key == orig_pc {
            // SAFETY: `shadow_indirect_pc` is published with Release ONLY after `flush_icache_ranges`.
            let sp = unsafe {
                (&*(&raw const (*ent).shadow_indirect_pc).cast::<AtomicU64>())
                    .load(Ordering::Acquire)
            };
            return if sp != 0 { Some(sp) } else { None };
        }
    }
    None
}

fn block_map_find(g: &SwcGlobal, orig_pc: u64) -> Option<(*mut BlockEntry, usize)> {
    let idx = block_hash_pc(orig_pc) & SWC_BLOCK_MAP_MASK;
    for probe in 0..SWC_BLOCK_MAP_SIZE {
        let cur = (idx + probe) & SWC_BLOCK_MAP_MASK;
        // SAFETY: `cur < SWC_BLOCK_MAP_SIZE` and `block_map` is mmap'd for `SWC_BLOCK_MAP_SIZE`.
        let ent = unsafe { g.block_map.add(cur) };
        // SAFETY: `ent` is valid under `global_lock`.
        let key = unsafe { (*ent).orig_pc };
        if key == 0 {
            return None;
        }
        if key == orig_pc {
            return Some((ent, cur));
        }
    }
    None
}

fn page_map_find(g: &SwcGlobal, page_addr: u64) -> Option<*mut PageSlot> {
    let key = (page_addr & !0xFFF) | 1;
    let idx = (((key >> 12) ^ (key >> 26)) as usize) & SWC_PAGE_MAP_MASK;
    for probe in 0..SWC_PAGE_MAP_SIZE {
        let cur = (idx + probe) & SWC_PAGE_MAP_MASK;
        // SAFETY: `cur < SWC_PAGE_MAP_SIZE` and `page_key` is 8-byte aligned.
        let slot = unsafe { g.page_map.add(cur) };
        // SAFETY: `slot` is valid for process lifetime and `page_key` is 8-byte aligned.
        let k = unsafe {
            (&*(&raw const (*slot).page_key).cast::<AtomicU64>()).load(Ordering::Acquire)
        };
        if k == 0 {
            return None;
        }
        if k == key {
            return Some(slot);
        }
    }
    None
}

fn page_map_add_block(g: &mut SwcGlobal, page_addr: u64, block_idx: u32) {
    if (g.pnode_used as usize) + 1 >= SWC_PNODE_POOL_SIZE {
        return;
    }
    let bm_idx = (((page_addr ^ (page_addr >> 16)) >> 12) as usize) & SWC_PAGE_BITMAP_MASK;
    // SAFETY: `bm_idx < SWC_PAGE_BITMAP_SIZE` within `g.page_bitmap`.
    unsafe {
        (*g.page_bitmap.add(bm_idx)).store(1, Ordering::Release);
    }
    let key = (page_addr & !0xFFF) | 1;
    let idx = (((key >> 12) ^ (key >> 26)) as usize) & SWC_PAGE_MAP_MASK;
    for probe in 0..SWC_PAGE_MAP_SIZE {
        let cur = (idx + probe) & SWC_PAGE_MAP_MASK;
        // SAFETY: `cur < SWC_PAGE_MAP_SIZE`, exclusively owned under `global_lock`.
        let slot = unsafe { g.page_map.add(cur) };
        // SAFETY: Atomic accesses match lock-free readers in `page_set_contains`.
        let (key_atom, head_atom) = unsafe {
            (
                &*(&raw const (*slot).page_key).cast::<AtomicU64>(),
                &*(&raw const (*slot).head).cast::<AtomicU32>(),
            )
        };
        let mut cur_key = key_atom.load(Ordering::Relaxed);
        if cur_key == 0 {
            head_atom.store(0, Ordering::Relaxed);
            key_atom.store(key, Ordering::Release);
            g.page_count += 1;
            cur_key = key;
        }
        if cur_key == key {
            g.pnode_used += 1;
            let ni = g.pnode_used as usize;
            let prev_head = head_atom.load(Ordering::Relaxed);
            // SAFETY: `ni < SWC_PNODE_POOL_SIZE`, exclusively owned under `global_lock`.
            unsafe {
                *g.pnode_pool.add(ni) = PageNode {
                    block_idx,
                    next: prev_head,
                };
            }
            head_atom.store(g.pnode_used, Ordering::Release);
            return;
        }
    }
}

fn page_set_contains(g: &SwcGlobal, page_addr: u64) -> bool {
    let Some(slot) = page_map_find(g, page_addr) else {
        return false;
    };
    // SAFETY: `slot` is valid and `head` is 4-byte aligned.
    unsafe { (&*(&raw const (*slot).head).cast::<AtomicU32>()).load(Ordering::Acquire) != 0 }
}

/// Returns true if `page_addr` currently has at least one live (non-invalidated)
/// translated block, proving the guest page is still mapped and executable.
fn page_has_live_block(g: &SwcGlobal, page_addr: u64) -> bool {
    let Some(slot) = page_map_find(g, page_addr) else {
        return false;
    };
    // SAFETY: `slot`, `pnode_pool`, and `block_map` are valid under `global_lock`.
    unsafe {
        let mut ni = (*slot).head;
        while ni != 0 {
            let node = *g.pnode_pool.add(ni as usize);
            let ent = &*g.block_map.add(node.block_idx as usize);
            if ent.orig_pc > SWC_TOMBSTONE && ent.orig_pc != SWC_SIG_RETURN_SENTINEL {
                return true;
            }
            ni = node.next;
        }
    }
    false
}

fn edge_record(
    g: &mut SwcGlobal,
    target_ent: *mut BlockEntry,
    patch_site: u64,
    unchained_insn: u32,
    src_block_idx: u32,
) {
    if (g.edge_used as usize) + 1 >= SWC_EDGE_POOL_SIZE {
        return;
    }
    g.edge_used += 1;
    let ei = g.edge_used as usize;
    // SAFETY: `ei < SWC_EDGE_POOL_SIZE` and `target_ent` is valid under `global_lock`.
    unsafe {
        *g.edge_pool.add(ei) = Edge {
            patch_site,
            unchained_insn,
            src_block_idx,
            next: (*target_ent).incoming_head,
            _pad: 0,
        };
        (*target_ent).incoming_head = g.edge_used;
    }
}

#[inline]
fn ind_slot_read_pair(slot: *const IndEntry) -> (u64, u64) {
    let op: u64;
    let sp: u64;
    // SAFETY: `slot` is a 16-byte aligned `IndEntry`; single-instruction `ldp`
    // cannot be split by a nested signal delivered to this thread.
    unsafe {
        asm!(
            "ldp {}, {}, [{}]",
            out(reg) op,
            out(reg) sp,
            in(reg) slot,
            options(readonly, nostack),
        );
    }
    (op, sp)
}

#[inline]
fn ind_slot_write_pair(slot: *mut IndEntry, op: u64, sp: u64) {
    // SAFETY: `slot` is a 16-byte aligned `IndEntry`; single-instruction `stp`
    // cannot be split by a nested signal delivered to this thread.
    unsafe {
        asm!(
            "stp {}, {}, [{}]",
            in(reg) op,
            in(reg) sp,
            in(reg) slot,
            options(nostack),
        );
    }
}

fn ind_cache_clear_bucket(tls: &mut SwcTls, orig_pc: u64) {
    let base = ind_hash_pc(orig_pc) * SWC_IND_WAYS;
    // SAFETY: `base + SWC_IND_WAYS <= SWC_IND_SIZE`.
    unsafe {
        for w in 0..SWC_IND_WAYS {
            let slot = tls.ind_entries.add(base + w);
            (&*(&raw const (*slot).orig_pc).cast::<AtomicU64>()).store(0, Ordering::Release);
        }
    }
}

fn ind_cache_put(tls: &mut SwcTls, orig_pc: u64, shadow_indirect_pc: u64) {
    let base = ind_hash_pc(orig_pc) * SWC_IND_WAYS;
    // SAFETY: `base + SWC_IND_WAYS <= SWC_IND_SIZE`; single-instruction `ldp`/`stp`
    // keeps `(orig_pc, shadow_pc)` paired across nested signals on this thread.
    unsafe {
        let mut hit = SWC_IND_WAYS - 1;
        for w in 0..SWC_IND_WAYS {
            let slot = tls.ind_entries.add(base + w);
            let op = (&*(&raw const (*slot).orig_pc).cast::<AtomicU64>()).load(Ordering::Acquire);
            if op == orig_pc {
                hit = w;
                break;
            }
        }
        for w in (1..=hit).rev() {
            let prev = tls.ind_entries.add(base + w - 1);
            let dst = tls.ind_entries.add(base + w);
            let (op, sp) = ind_slot_read_pair(prev);
            ind_slot_write_pair(dst, op, sp);
        }
        let first = tls.ind_entries.add(base);
        ind_slot_write_pair(first, orig_pc, shadow_indirect_pc);
    }
}

fn clear_all_ras_matching(g: &SwcGlobal, clear_all: bool, lo_orig: u64, hi_orig: u64, lo_sh: u64, hi_sh: u64) {
    let ras_entries = SWC_RAS_BYTES / size_of::<IndEntry>();
    let mut t = g.tls_head;
    while !t.is_null() {
        // SAFETY: `tls_head` list is maintained under `global_lock`.
        let ras = unsafe { (*t).ras_buf };
        for i in 0..ras_entries {
            // SAFETY: `i < ras_entries`; atomic store on `orig_pc` is tear-free.
            unsafe {
                let slot = ras.add(i);
                let op = (&*(&raw const (*slot).orig_pc).cast::<AtomicU64>()).load(Ordering::Relaxed);
                if op == 0 {
                    continue;
                }
                let sp = (*slot).shadow_pc;
                if clear_all
                    || (op >= lo_orig && op < hi_orig)
                    || (sp >= lo_sh && sp < hi_sh)
                {
                    (&*(&raw const (*slot).orig_pc).cast::<AtomicU64>()).store(0, Ordering::Release);
                }
            }
        }
        // SAFETY: `t` is valid.
        t = unsafe { (*t).next_tls };
    }
}

fn flush_cache_locked(g: &mut SwcGlobal) {
    inv_seq_begin(g);
    g.flush_gen = g.flush_gen.wrapping_add(1);
    // When another thread or an active signal continuation may still resume in
    // the current arena, rotate to a fresh RWX arena and retain the old range
    // metadata rather than overwriting live code. Fail closed if rotation cannot
    // be completed safely.
    let must_rotate =
        g.live_threads.load(Ordering::Acquire) > 1 || g.sig_readers.load(Ordering::Acquire) > 0;
    if must_rotate {
        let old_idx = g.old_arena_count.load(Ordering::Relaxed) as usize;
        if old_idx >= SWC_MAX_OLD_ARENAS {
            linux_sys::write_stderr(b"falsim-swcount: code cache arena limit exceeded\n");
            linux_sys::exit_group(120);
        }
        // SAFETY: Anonymous RWX allocation for a new shadow code-cache generation.
        let fresh = unsafe {
            linux_sys::mmap(
                0,
                SWC_CODE_CACHE_SIZE,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                -1,
                0,
            )
        };
        if linux_sys::is_err(fresh) {
            linux_sys::write_stderr(b"falsim-swcount: mmap rotated code cache failed\n");
            linux_sys::exit_group(120);
        }
        g.old_arenas[old_idx] = OldArena {
            base: g.code_base as u64,
            cap: g.code_cap,
        };
        g.old_arena_count.store((old_idx + 1) as u32, Ordering::Release);
        g.code_base = fresh as *mut u8;
        g.code_cap = SWC_CODE_CACHE_SIZE;
        g.chunk_idx = 0;
        g.hot_pos = 0;
        g.cold_pos = 0;
        emit_shared_indirect_stubs(g);
    } else {
        g.chunk_idx = 0;
        g.hot_pos = g.shared_stubs_end;
        g.cold_pos = 0;
    }
    g.block_count = 0;
    g.page_count = 0;
    g.edge_used = 0;
    g.pnode_used = 0;
    g.fault_entries = [BlockEntry::default(); 16];
    g.fault_entry_cursor = 0;

    // Atomically clear `block_map`, `page_map`, and `page_bitmap` so lock-free
    // readers never race with non-atomic zeroing.
    // SAFETY: `block_map`, `page_map`, and `page_bitmap` are valid for their capacities.
    unsafe {
        for i in 0..SWC_BLOCK_MAP_SIZE {
            let ent = g.block_map.add(i);
            (&*(&raw const (*ent).shadow_indirect_pc).cast::<AtomicU64>())
                .store(0, Ordering::Relaxed);
            (&*(&raw const (*ent).orig_pc).cast::<AtomicU64>()).store(0, Ordering::Relaxed);
            (*ent).orig_len = 0;
            (*ent).shadow_len = 0;
            (*ent).incoming_head = 0;
            (*ent).inline_mask = 0;
        }
        for i in 0..SWC_PAGE_MAP_SIZE {
            let slot = g.page_map.add(i);
            (&*(&raw const (*slot).head).cast::<AtomicU32>()).store(0, Ordering::Relaxed);
            (&*(&raw const (*slot).page_key).cast::<AtomicU64>()).store(0, Ordering::Relaxed);
        }
        for i in 0..SWC_PAGE_BITMAP_SIZE {
            (*g.page_bitmap.add(i)).store(0, Ordering::Relaxed);
        }
    }

    let sig_ret = trampolines::swc_asm_sig_return_tramp as *const () as usize as u64;
    let idx = block_hash_pc(SWC_SIG_RETURN_SENTINEL) & SWC_BLOCK_MAP_MASK;
    // SAFETY: `idx < SWC_BLOCK_MAP_SIZE`.
    unsafe {
        let ent = g.block_map.add(idx);
        (&*(&raw const (*ent).orig_pc).cast::<AtomicU64>())
            .store(SWC_SIG_RETURN_SENTINEL, Ordering::Relaxed);
        (&*(&raw const (*ent).shadow_indirect_pc).cast::<AtomicU64>())
            .store(sig_ret, Ordering::Release);
    }
    g.block_count = 1;

    let mut t = g.tls_head;
    while !t.is_null() {
        // SAFETY: `t` is valid; atomic 0 on `orig_pc` prevents tearing for concurrent readers.
        unsafe {
            for i in 0..SWC_IND_SIZE {
                let slot = (*t).ind_entries.add(i);
                (&*(&raw const (*slot).orig_pc).cast::<AtomicU64>()).store(0, Ordering::Relaxed);
            }
            t = (*t).next_tls;
        }
    }
    clear_all_ras_matching(g, true, 0, 0, 0, 0);
    inv_seq_end(g);
}

fn block_map_insert(g: &mut SwcGlobal, orig_pc: u64) -> (*mut BlockEntry, u32) {
    let idx = block_hash_pc(orig_pc) & SWC_BLOCK_MAP_MASK;
    let mut first_tomb: Option<(*mut BlockEntry, usize)> = None;
    for probe in 0..SWC_BLOCK_MAP_SIZE {
        let cur = (idx + probe) & SWC_BLOCK_MAP_MASK;
        // SAFETY: `cur < SWC_BLOCK_MAP_SIZE`.
        let ent = unsafe { g.block_map.add(cur) };
        // SAFETY: `ent` is valid under `global_lock`.
        let key = unsafe { (&*(&raw const (*ent).orig_pc).cast::<AtomicU64>()).load(Ordering::Relaxed) };
        if key == SWC_TOMBSTONE {
            if first_tomb.is_none() {
                first_tomb = Some((ent, cur));
            }
            continue;
        }
        if key == 0 || key == orig_pc {
            let (slot, slot_idx) = if key == 0 {
                if let Some((t_ent, t_idx)) = first_tomb {
                    (t_ent, t_idx)
                } else {
                    g.block_count += 1;
                    (ent, cur)
                }
            } else {
                (ent, cur)
            };
            // SAFETY: `slot` is valid; atomic stores avoid data races with lock-free readers.
            unsafe {
                (&*(&raw const (*slot).shadow_indirect_pc).cast::<AtomicU64>())
                    .store(0, Ordering::Relaxed);
                (&*(&raw const (*slot).orig_pc).cast::<AtomicU64>())
                    .store(orig_pc, Ordering::Relaxed);
                (*slot).orig_len = 0;
                (*slot).shadow_len = 0;
                (*slot).incoming_head = 0;
                (*slot).inline_mask = 0;
            }
            return (slot, slot_idx as u32);
        }
    }
    linux_sys::exit_group(124);
}

/* ---------- Emitters: counting, edges, x18/x28 virtualization, RAS ---------- */

/// Returns `true` for ARM64 pointer-authentication indirect branch/return
/// instructions (`BRAA[Z]`, `BRAB[Z]`, `BLRAA[Z]`, `BLRAB[Z]`, `RETAA`, `RETAB`).
#[inline]
const fn is_pauth_branch(insn: u32) -> bool {
    (insn & 0xFE9F_F800) == 0xD61F_0800
}

/// Returns `true` for ARM64 exclusive-load instructions (`LD[A]XR[B|H]`, `LD[A]XP`).
#[inline]
const fn is_exclusive_load(insn: u32) -> bool {
    (insn & 0x3FFF_7C00) == 0x085F_7C00 || (insn & 0xBFFF_0000) == 0x887F_0000
}

/// Returns `Some(Ws)` (`0..30`) for ARM64 exclusive-store instructions
/// (`ST[L]XR[B|H]`, `ST[L]XP`), where `Ws` receives the 0/1 store-status result.
#[inline]
const fn exclusive_store_status_reg(insn: u32) -> Option<u32> {
    if (insn & 0x3FE0_7C00) == 0x0800_7C00 || (insn & 0xBFE0_0000) == 0x8820_0000 {
        let ws = (insn >> 16) & 31;
        if ws < 31 {
            return Some(ws);
        }
    }
    None
}

/// Safely read a single guest instruction at `pc`, using a direct read on
/// `known_page` and `process_vm_readv` across page boundaries.
#[inline]
fn read_guest_insn(pc: u64, known_page: u64) -> Option<u32> {
    if (pc & 3) != 0 {
        return None;
    }
    if (pc & !0xFFF) == known_page {
        // SAFETY: `known_page` was verified readable before entering translation.
        return Some(unsafe { ptr::read_unaligned(pc as *const u32) });
    }
    let mut buf = [0u8; 4];
    safe_copy_from_guest(&mut buf, pc as *const u8).ok()?;
    Some(u32::from_le_bytes(buf))
}

/// Scan up to 16 instructions ahead of an exclusive load (`LD[A]XR`/`LD[A]XP`)
/// to find its paired exclusive store (`ST[L]XR`/`ST[L]XP`). Returns `Some(stxr_pc)`
/// only when a matching exclusive store exists without an intervening unconditional
/// branch, call, indirect branch, syscall, or `CLREX`.
fn find_matching_stxr(load_pc: u64, known_page: u64) -> Option<u64> {
    for k in 1u64..=16 {
        let tpc = load_pc.wrapping_add(k * 4);
        let insn = read_guest_insn(tpc, known_page)?;
        if exclusive_store_status_reg(insn).is_some() {
            return Some(tpc);
        }
        if is_exclusive_load(insn)
            || (insn & 0x7C00_0000) == 0x1400_0000
            || (insn & 0xFFFF_FC1F) == 0xD61F_0000
            || (insn & 0xFFFF_FC1F) == 0xD63F_0000
            || (insn & 0xFFFF_FC1F) == 0xD65F_0000
            || is_pauth_branch(insn)
            || (insn & 0xFFE0_001F) == 0xD400_0001
            || (insn & 0xFFFF_F0FF) == 0xD503_305F
        {
            return None;
        }
    }
    None
}

#[derive(Clone, Copy, Default)]
struct LlscFwdPatch {
    patch_site: u64,
    insn: u32,
    target_orig_pc: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LlscBranchKind {
    /// Normal conditional branch (counted normally).
    Normal,
    /// Backward wait/spin branch before `ST[L]XR` (`target <= cur_pc`, e.g.
    /// `1: ldaxr w0, [x1]; cbnz w0, 1b`). Counted and preemptible ONLY on the
    /// taken spin path so the fallthrough into `ST[L]XR` stays callback-free
    /// and never livelocks a free lock at exact branch boundaries.
    SpinBeforeStxr,
    /// Forward internal branch staying inside `LD[A]XR..ST[L]XR` (`cur_pc < target <= stxr_pc`).
    /// Skipped for counting and patched inline when `target` is reached in the same block.
    InternalForward,
    /// Forward branch abandoning the `LD[A]XR..ST[L]XR` attempt (`target > stxr_pc`).
    /// Not counted on fallthrough (invariant to spurious retries), counted on the taken exit path.
    AbandonForward,
    /// Direct store-failure test (`cbnz Ws`, `tbnz Ws, #0`, or `b.ne` after `cmp/tst`):
    /// taken path (store failed) is uncounted (and jumps straight to `Some(load_shadow)`
    /// in-block when targeting the opening `LD[A]XR`); fallthrough (store succeeded)
    /// counts 1 branch in `EveryCond`.
    StoreFailTaken(Option<u64>),
    /// Inverted store-success test (`cbz Ws`, `tbz Ws, #0`, or `b.eq` after `cmp/tst`):
    /// fallthrough (store failed, e.g. `cbz Ws, done; b load`) is uncounted; taken path
    /// (store succeeded) counts 1 branch via `cold_taken`.
    StoreSuccessTaken,
}

/// Tracks ARM64 Load-Link / Store-Conditional (`LD[A]XR`..`ST[L]XR`) exclusive
/// monitor windows inside a basic block so:
/// - spurious host-preemption retries never drift conditional branch counts,
/// - internal forward branches stay in-block without breaking the exclusive monitor,
/// - genuine spinlock backward branches before `ST[L]XR` remain counted & preemptible,
/// - abandoning forward exits are counted on the taken path.
#[derive(Clone, Copy, Default)]
struct LlscTracker {
    /// Verified address of the paired `ST[L]XR` ahead of the active `LD[A]XR`.
    stxr_pc: Option<u64>,
    /// `(orig_pc, shadow_pc)` of the opening `LD[A]XR`/`LD[A]XP` in this block.
    load_target: Option<(u64, u64)>,
    status_reg: Option<(u32, u8)>,
    status_flags_ttl: u8,
    fwd_patches: [LlscFwdPatch; 4],
    n_fwd_patches: usize,
}

impl LlscTracker {
    #[inline]
    fn is_active(&self) -> bool {
        self.stxr_pc.is_some() || self.status_reg.is_some() || self.status_flags_ttl > 0
    }

    #[inline]
    fn clear(&mut self, df: Option<&mut BlockDefer>) {
        if let Some(df) = df {
            self.flush_unresolved_fwd(df);
        }
        self.stxr_pc = None;
        self.load_target = None;
        self.status_reg = None;
        self.status_flags_ttl = 0;
        self.n_fwd_patches = 0;
    }

    #[inline]
    fn push_fwd_patch(&mut self, patch_site: u64, insn: u32, target_orig_pc: u64) -> bool {
        if self.n_fwd_patches >= self.fwd_patches.len() {
            return false;
        }
        self.fwd_patches[self.n_fwd_patches] = LlscFwdPatch {
            patch_site,
            insn,
            target_orig_pc,
        };
        self.n_fwd_patches += 1;
        true
    }

    #[inline]
    fn resolve_fwd_patches_at(&mut self, e: &mut Emitter, orig_pc: u64) {
        let mut i = 0usize;
        while i < self.n_fwd_patches {
            let fp = self.fwd_patches[i];
            if fp.target_orig_pc == orig_pc {
                let dst = e.pc();
                if let Some(patched) =
                    patch_branch_insn(fp.insn, dst.wrapping_sub(fp.patch_site) as i64)
                {
                    e.patch32(fp.patch_site, patched);
                }
                self.n_fwd_patches -= 1;
                self.fwd_patches[i] = self.fwd_patches[self.n_fwd_patches];
            } else {
                i += 1;
            }
        }
    }

    #[inline]
    fn flush_unresolved_fwd(&mut self, df: &mut BlockDefer) {
        for &fp in self.fwd_patches.iter().take(self.n_fwd_patches) {
            df.push_chain(DeferredChain {
                patch_site: fp.patch_site,
                target_orig_pc: fp.target_orig_pc,
            });
        }
        self.n_fwd_patches = 0;
    }

    #[inline]
    fn check_cond_branch(
        &mut self,
        insn: u32,
        cur_pc: u64,
        is_bcond: bool,
        is_cbz: bool,
        is_tbz: bool,
        target: u64,
    ) -> LlscBranchKind {
        if let Some(s_pc) = self.stxr_pc
            && cur_pc < s_pc
        {
            // Backward branch before `ST[L]XR` (e.g. `1: ldaxr w0, [x1]; cbnz w0, 1b`)
            // is a genuine wait/spin loop: count ONLY on the taken spin path so
            // fallthrough into `ST[L]XR` never runs a preemption callback that clears
            // the exclusive monitor.
            if target <= cur_pc {
                return LlscBranchKind::SpinBeforeStxr;
            }
            // Forward branch inside `LD[A]XR..ST[L]XR` targeting an instruction before
            // or at `ST[L]XR` stays inside the exclusive window.
            if target <= s_pc {
                return LlscBranchKind::InternalForward;
            }
            // Forward branch jumping past `ST[L]XR` abandons the exclusive attempt.
            return LlscBranchKind::AbandonForward;
        }
        // Direct test of a live `ST[L]XR` status register `Ws` (`CBZ`/`CBNZ Ws`,
        // `TBZ`/`TBNZ Ws, #0`, or `B.EQ`/`B.NE` immediately after `CMP Ws, #0` /
        // `TST Ws, Ws`): never count the store-failure edge (invariant to spurious
        // host-preemption retries regardless of target or polarity), and always
        // count the store-success edge (so loops of successful stores stay metered).
        let is_cb_ws = is_cbz && self.status_reg.is_some_and(|(ws, _)| (insn & 31) == ws);
        let is_tb0_ws = is_tbz
            && ((insn >> 31) & 1) == 0
            && ((insn >> 19) & 0x1F) == 0
            && self.status_reg.is_some_and(|(ws, _)| (insn & 31) == ws);
        let is_fail_polarity = ((is_cb_ws || is_tb0_ws) && ((insn >> 24) & 1) == 1)
            || (is_bcond && (insn & 0xF) == 1 && self.status_flags_ttl > 0);
        let is_succ_polarity = ((is_cb_ws || is_tb0_ws) && ((insn >> 24) & 1) == 0)
            || (is_bcond && (insn & 0xF) == 0 && self.status_flags_ttl > 0);
        if is_fail_polarity {
            let inline_shadow = self
                .load_target
                .and_then(|(orig, shadow)| (orig == target && shadow != 0).then_some(shadow));
            self.status_reg = None;
            self.status_flags_ttl = 0;
            self.load_target = None;
            return LlscBranchKind::StoreFailTaken(inline_shadow);
        }
        if is_succ_polarity {
            self.status_reg = None;
            self.status_flags_ttl = 0;
            self.load_target = None;
            return LlscBranchKind::StoreSuccessTaken;
        }
        LlscBranchKind::Normal
    }

    #[inline]
    fn observe_non_branch(
        &mut self,
        insn: u32,
        orig_pc: u64,
        shadow_pc: u64,
        known_page: u64,
        df: Option<&mut BlockDefer>,
    ) {
        if is_exclusive_load(insn) {
            if let Some(s_pc) = find_matching_stxr(orig_pc, known_page) {
                self.stxr_pc = Some(s_pc);
                self.load_target = Some((orig_pc, shadow_pc));
                self.status_reg = None;
                self.status_flags_ttl = 0;
            } else {
                self.clear(df);
            }
            return;
        }
        if let Some(ws) = exclusive_store_status_reg(insn) {
            self.stxr_pc = None;
            self.status_reg = Some((ws, 3));
            self.status_flags_ttl = 0;
            return;
        }
        // CLREX
        if (insn & 0xFFFF_F0FF) == 0xD503_305F {
            self.clear(df);
            return;
        }
        if let Some(s_pc) = self.stxr_pc
            && orig_pc >= s_pc
        {
            self.stxr_pc = None;
            self.load_target = None;
        }
        if let Some((ws, ttl)) = self.status_reg {
            // CMP Ws, #0 (`SUBS WZR, Ws, #0`), CMP Xs, #0 (`SUBS XZR, Xs, #0`),
            // or TST Ws, Ws (`ANDS WZR, Ws, Ws`).
            let cmp_w = 0x7100_001F | (ws << 5);
            let cmp_x = 0xF100_001F | (ws << 5);
            let tst_w = 0x6A00_001F | (ws << 16) | (ws << 5);
            if insn == cmp_w || insn == cmp_x || insn == tst_w {
                self.status_flags_ttl = 1;
            } else {
                // Any other instruction between `CMP`/`TST` and `B.NE` invalidates
                // the tracked status-flag window, and any write to `ws` invalidates
                // `status_reg` immediately so a clobbered status register can never
                // form an unmetered loop.
                self.status_flags_ttl = 0;
                let gi = classify_gpr(insn);
                let writes_ws = [(0u32, gi.rd), (5, gi.rn), (10, gi.ra), (16, gi.rm)]
                    .into_iter()
                    .any(|(shift, m)| {
                        if !m.is_write() {
                            return false;
                        }
                        let r = (insn >> shift) & 31;
                        r == ws || (m.is_pair() && r + 1 == ws)
                    });
                if writes_ws {
                    self.status_reg = None;
                    self.load_target = None;
                    return;
                }
            }
            if ttl <= 1 {
                self.status_reg = None;
                if self.status_flags_ttl == 0 {
                    self.load_target = None;
                }
            } else {
                self.status_reg = Some((ws, ttl - 1));
            }
        } else if self.status_flags_ttl > 0 {
            self.status_flags_ttl = 0;
            self.load_target = None;
        }
    }
}

fn block_has_counted_branch(mode: Mode, ras_mode: RasMode, orig_pc: u64) -> bool {
    if mode == Mode::DbiOnly {
        return false;
    }
    let start_page = orig_pc & !0xFFF;
    let mut pc = orig_pc;
    let mut llsc = LlscTracker::default();
    for i in 0..SWC_MAX_BLOCK_INSNS {
        if i > 0 && (pc & !0xFFF) != start_page && !llsc.is_active() {
            break;
        }
        let Some(insn) = read_guest_insn(pc, start_page) else {
            break;
        };
        if i > 0 && i + 24 >= SWC_MAX_BLOCK_INSNS && is_exclusive_load(insn) {
            break;
        }
        if (insn & 0x7C00_0000) == 0x1400_0000 {
            let is_bl = (insn & 0x8000_0000) != 0;
            llsc.clear(None);
            if !is_bl {
                if mode == Mode::Backedge {
                    let off = sext((insn & 0x03FF_FFFF) as u64, 26) << 2;
                    if pc.wrapping_add(off as u64) <= pc {
                        return true;
                    }
                }
                break;
            }
            if ras_mode == RasMode::Off {
                break;
            }
            pc = pc.wrapping_add(4);
            continue;
        }
        let is_bcond = (insn & 0xFF00_0000) == 0x5400_0000;
        let is_cbz = (insn & 0x7E00_0000) == 0x3400_0000;
        let is_tbz = (insn & 0x7E00_0000) == 0x3600_0000;
        if is_bcond || is_cbz || is_tbz {
            let off = if is_tbz {
                sext(((insn >> 5) & 0x3FFF) as u64, 14) << 2
            } else {
                sext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2
            };
            let target = pc.wrapping_add(off as u64);
            match llsc.check_cond_branch(insn, pc, is_bcond, is_cbz, is_tbz, target) {
                LlscBranchKind::Normal | LlscBranchKind::StoreSuccessTaken => {
                    if mode == Mode::EveryCond || target <= pc {
                        return true;
                    }
                }
                LlscBranchKind::SpinBeforeStxr => {
                    return true;
                }
                LlscBranchKind::AbandonForward | LlscBranchKind::StoreFailTaken(_) => {
                    if mode == Mode::EveryCond {
                        return true;
                    }
                }
                LlscBranchKind::InternalForward => {}
            }
            pc = pc.wrapping_add(4);
            continue;
        }
        let masked_br = insn & 0xFFFF_FC1F;
        if masked_br == 0xD61F_0000
            || masked_br == 0xD63F_0000
            || masked_br == 0xD65F_0000
            || is_pauth_branch(insn)
        {
            if masked_br == 0xD65F_0000 && mode == Mode::Backedge {
                return true;
            }
            break;
        }
        if (insn & 0xFFE0_001F) == 0xD400_0001 {
            break;
        }
        // Pass a non-zero dummy shadow PC so `check_cond_branch` recognizes proven
        // store-retry branches identically to `translate_body`.
        llsc.observe_non_branch(insn, pc, 1, start_page, None);
        pc = pc.wrapping_add(4);
    }
    false
}

fn emit_count_branch(e: &mut Emitter, df: &mut BlockDefer, orig_pc: u64, exact_mode: bool) {
    e.emit32(encode::sub_imm(18, 18, 1));
    if exact_mode {
        let cbz_site = e.pc();
        e.emit32(encode::cbz(18, 0));
        let resume_pc = e.pc();
        df.push_preempt(DeferredPreempt {
            cbz_site,
            resume_pc,
            orig_pc,
        });
    }
}

fn emit_direct_edge(
    g: &mut SwcGlobal,
    e: &mut Emitter,
    df: &mut BlockDefer,
    target_orig_pc: u64,
    opts: TranslateOpts,
) {
    if !opts.exact_mode
        && !e.dry_run
        && let Some((existing, _)) = block_map_find(g, target_orig_pc)
    {
        // SAFETY: `existing` is valid under `global_lock`.
        let ind = unsafe { (*existing).shadow_indirect_pc };
        let direct = if ind != 0 {
            ind.wrapping_add(4)
        } else if target_orig_pc == opts.orig_pc {
            opts.self_direct_pc
        } else {
            0
        };
        if direct != 0 {
            let here = e.pc();
            e.emit32(encode::b(direct.wrapping_sub(here) as i64));
            edge_record(g, existing, here, 0, opts.src_block_idx);
            return;
        }
    }
    df.push_chain(DeferredChain {
        patch_site: e.pc(),
        target_orig_pc,
    });
    e.emit32(encode::b(0));
}

fn emit_cond_edge(
    g: &mut SwcGlobal,
    e: &mut Emitter,
    df: &mut BlockDefer,
    cond_insn: u32,
    target_orig_pc: u64,
    opts: TranslateOpts,
) {
    let here = e.pc();
    if !opts.exact_mode
        && !e.dry_run
        && let Some((existing, _)) = block_map_find(g, target_orig_pc)
    {
        // SAFETY: `existing` is valid under `global_lock`.
        let ind = unsafe { (*existing).shadow_indirect_pc };
        let direct = if ind != 0 {
            ind.wrapping_add(4)
        } else if target_orig_pc == opts.orig_pc {
            opts.self_direct_pc
        } else {
            0
        };
        if direct != 0
            && let Some(patched) = patch_branch_insn(cond_insn, direct.wrapping_sub(here) as i64)
        {
            e.emit32(patched);
            edge_record(g, existing, here, 0, opts.src_block_idx);
            return;
        }
    }
    df.push_chain(DeferredChain {
        patch_site: here,
        target_orig_pc,
    });
    e.emit32(cond_insn);
}

const fn scratch_offset_for_reg(reg: u32) -> usize {
    match reg {
        16 => offset_of!(SwcTls, scratch),
        17 => offset_of!(SwcTls, scratch) + 8,
        14 => offset_of!(SwcTls, scratch) + 16,
        13 => offset_of!(SwcTls, scratch) + 24,
        12 => offset_of!(SwcTls, scratch_x12),
        11 => offset_of!(SwcTls, scratch_x11),
        10 => offset_of!(SwcTls, scratch_extra),
        9 => offset_of!(SwcTls, scratch_extra) + 8,
        8 => offset_of!(SwcTls, scratch_extra) + 16,
        7 => offset_of!(SwcTls, scratch_extra) + 24,
        _ => 32,
    }
}

fn pick_scratch_reg(forbidden: u32) -> u32 {
    for r in [16u32, 17, 14, 13, 12] {
        if (forbidden & (1u32 << r)) == 0 {
            return r;
        }
    }
    linux_sys::exit_group(122);
}

const fn rewrite_field(insn: u32, shift: u32, mode: GprMode, s18: u32, s15: u32) -> u32 {
    if matches!(mode, GprMode::None) {
        return insn;
    }
    let reg = (insn >> shift) & 31;
    if reg == BUDGET_REG {
        (insn & !(31u32 << shift)) | (s18 << shift)
    } else if reg == TLS_REG {
        (insn & !(31u32 << shift)) | (s15 << shift)
    } else {
        insn
    }
}

/// Emit a non-branch instruction touching virtualized guest `x18` and/or `x15`.
fn emit_virtualized_insn(
    g: &mut SwcGlobal,
    e: &mut Emitter,
    insn: u32,
    info: &GprInfo,
    usage: &ReservedUsage,
) {
    let (r18, w18, r15, w15, used_mask) = (
        usage.reads_18,
        usage.writes_18,
        usage.reads_15,
        usage.writes_15,
        usage.used_mask,
    );
    if !e.dry_run {
        g.x18_15_rewrites += 1;
    }
    let need18 = r18 || w18;
    let need15 = r15 || w15;

    // Special case: CASP touching even register pair (14,15) or (18,19).
    if info.rm.is_pair() || info.rd.is_pair() {
        let rs = (insn >> 16) & 31;
        let rt = insn & 31;
        let rn = (insn >> 5) & 31;
        let rn_res = rn == BUDGET_REG || rn == TLS_REG;
        let rs_res = rs == 14 || rs == BUDGET_REG;
        let rt_res = rt == 14 || rt == BUDGET_REG;

        // Track every live register read or written by CASP (plus reserved
        // x15/x18) so scratch registers never collide with live operands.
        let mut busy = used_mask
            | (1u32 << TLS_REG)
            | (1u32 << BUDGET_REG)
            | (3u32 << rs)
            | (3u32 << rt);
        if rn < 31 {
            busy |= 1u32 << rn;
        }
        let mut s_rn = rn;
        if rn_res {
            s_rn = [11u32, 10, 9, 8, 7, 12, 13, 14, 16, 17]
                .into_iter()
                .find(|&r| (busy & (1u32 << r)) == 0)
                .unwrap_or(11);
            busy |= 1u32 << s_rn;
            e.emit32(encode::str_uoff(s_rn, TLS_REG, scratch_offset_for_reg(s_rn)));
            e.emit32(encode::ldr_uoff(
                s_rn,
                TLS_REG,
                if rn == BUDGET_REG {
                    offset_of!(SwcTls, guest_x18)
                } else {
                    offset_of!(SwcTls, guest_x15)
                },
            ));
        }
        let p1 = [12u32, 16, 10, 8]
            .into_iter()
            .find(|&p| (busy & (3u32 << p)) == 0)
            .unwrap_or(8);
        if rs_res {
            busy |= 3u32 << p1;
        }
        let p2 = [16u32, 12, 10, 8]
            .into_iter()
            .find(|&p| (busy & (3u32 << p)) == 0)
            .unwrap_or(10);
        let mut new_rs = rs;
        let mut new_rt = rt;

        if rs_res {
            new_rs = p1;
            e.emit32(encode::str_uoff(p1, TLS_REG, scratch_offset_for_reg(p1)));
            e.emit32(encode::str_uoff(p1 + 1, TLS_REG, scratch_offset_for_reg(p1 + 1)));
            if rs == 14 {
                e.emit32(encode::mov_reg(p1, 14));
                e.emit32(encode::ldr_uoff(p1 + 1, TLS_REG, offset_of!(SwcTls, guest_x15)));
            } else {
                e.emit32(encode::ldr_uoff(p1, TLS_REG, offset_of!(SwcTls, guest_x18)));
                e.emit32(encode::mov_reg(p1 + 1, 19));
            }
        }
        if rt_res {
            new_rt = if rt == rs && rs_res { new_rs } else { p2 };
            if new_rt != new_rs {
                e.emit32(encode::str_uoff(p2, TLS_REG, scratch_offset_for_reg(p2)));
                e.emit32(encode::str_uoff(p2 + 1, TLS_REG, scratch_offset_for_reg(p2 + 1)));
                if rt == 14 {
                    e.emit32(encode::mov_reg(p2, 14));
                    e.emit32(encode::ldr_uoff(p2 + 1, TLS_REG, offset_of!(SwcTls, guest_x15)));
                } else {
                    e.emit32(encode::ldr_uoff(p2, TLS_REG, offset_of!(SwcTls, guest_x18)));
                    e.emit32(encode::mov_reg(p2 + 1, 19));
                }
            }
        }

        let mut rew = insn;
        rew = (rew & !(31 << 5)) | (s_rn << 5);
        rew = (rew & !(31 << 16)) | (new_rs << 16);
        rew = (rew & !31) | new_rt;
        e.emit32(rew);

        if rs_res {
            if rs == 14 {
                e.emit32(encode::mov_reg(14, p1));
                e.emit32(encode::str_uoff(p1 + 1, TLS_REG, offset_of!(SwcTls, guest_x15)));
            } else {
                e.emit32(encode::str_uoff(p1, TLS_REG, offset_of!(SwcTls, guest_x18)));
                e.emit32(encode::mov_reg(19, p1 + 1));
            }
            e.emit32(encode::ldr_uoff(p1, TLS_REG, scratch_offset_for_reg(p1)));
            e.emit32(encode::ldr_uoff(p1 + 1, TLS_REG, scratch_offset_for_reg(p1 + 1)));
        }
        if rt_res && new_rt != new_rs {
            e.emit32(encode::ldr_uoff(p2, TLS_REG, scratch_offset_for_reg(p2)));
            e.emit32(encode::ldr_uoff(p2 + 1, TLS_REG, scratch_offset_for_reg(p2 + 1)));
        }
        if rn_res {
            e.emit32(encode::ldr_uoff(s_rn, TLS_REG, scratch_offset_for_reg(s_rn)));
        }
        return;
    }

    // Fast pair path when both x18 and x15 are touched and x16/x17 are free.
    if need18 && need15 && (used_mask & ((1u32 << 16) | (1u32 << 17))) == 0 {
        e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        if r18 && r15 {
            e.emit32(encode::ldp_off(16, 17, TLS_REG, offset_of!(SwcTls, guest_x18) as i32));
        } else if r18 {
            e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x18)));
        } else if r15 {
            e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, guest_x15)));
        }
        let mut rew = insn;
        rew = rewrite_field(rew, 0, info.rd, 16, 17);
        rew = rewrite_field(rew, 5, info.rn, 16, 17);
        rew = rewrite_field(rew, 10, info.ra, 16, 17);
        rew = rewrite_field(rew, 16, info.rm, 16, 17);
        e.emit32(rew);
        if w18 && w15 {
            e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, guest_x18) as i32));
        } else if w18 {
            e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x18)));
        } else if w15 {
            e.emit32(encode::str_uoff(17, TLS_REG, offset_of!(SwcTls, guest_x15)));
        }
        e.emit32(encode::ldp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        return;
    }

    let mut s18 = BUDGET_REG;
    let mut s15 = TLS_REG;
    let mut forbidden = used_mask;

    if need18 {
        s18 = pick_scratch_reg(forbidden);
        forbidden |= 1u32 << s18;
        e.emit32(encode::str_uoff(s18, TLS_REG, scratch_offset_for_reg(s18)));
        if r18 {
            e.emit32(encode::ldr_uoff(s18, TLS_REG, offset_of!(SwcTls, guest_x18)));
        }
    }
    if need15 {
        s15 = pick_scratch_reg(forbidden);
        e.emit32(encode::str_uoff(s15, TLS_REG, scratch_offset_for_reg(s15)));
        if r15 {
            e.emit32(encode::ldr_uoff(s15, TLS_REG, offset_of!(SwcTls, guest_x15)));
        }
    }

    let mut rew = insn;
    rew = rewrite_field(rew, 0, info.rd, s18, s15);
    rew = rewrite_field(rew, 5, info.rn, s18, s15);
    rew = rewrite_field(rew, 10, info.ra, s18, s15);
    rew = rewrite_field(rew, 16, info.rm, s18, s15);
    e.emit32(rew);

    if need15 {
        if w15 {
            e.emit32(encode::str_uoff(s15, TLS_REG, offset_of!(SwcTls, guest_x15)));
        }
        e.emit32(encode::ldr_uoff(s15, TLS_REG, scratch_offset_for_reg(s15)));
    }
    if need18 {
        if w18 {
            e.emit32(encode::str_uoff(s18, TLS_REG, offset_of!(SwcTls, guest_x18)));
        }
        e.emit32(encode::ldr_uoff(s18, TLS_REG, scratch_offset_for_reg(s18)));
    }
}

/// Emit ONE process-wide shared Ways 1..3 + miss handler at `code_base + 0`
/// (always within ±128 MiB `B` range of every block in the 96 MiB cache).
/// Hot Way-0 lookups stay per-site so every guest indirect branch keeps its own
/// unique `BR x17` PC in the CPU's indirect branch predictor (ITTAGE).
fn emit_shared_indirect_stubs(g: &mut SwcGlobal) {
    let mut e = Emitter {
        base: g.code_base,
        cap: 1024,
        pos: 0,
        dry_run: false,
        target_shadow_pc: 0,
        found_orig_pc: 0,
        cur_orig_pc: 0,
    };

    let ways123_pc = e.pc();
    // Save `x13` once on entry so each way probe loads `(orig_pc, shadow_pc)` in a
    // single `ldp x14, x13, [x17, #way_off]` instruction, making hit dispatch immune
    // to nested signal handlers mutating the same indirect bucket.
    e.emit32(encode::str_uoff(13, TLS_REG, offset_of!(SwcTls, scratch) + 24));
    e.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
    e.emit32(encode::eor_lsr(SCR2, 16, 16, 16));
    e.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
    e.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));

    let mut hit_sites = [0u64; 3];
    let n_extra = SWC_IND_WAYS - 1;
    for (idx, site) in hit_sites.iter_mut().enumerate().take(n_extra) {
        let off = (idx + 1) * 16;
        e.emit32(encode::ldp_off(SCR2, 13, 17, off as i32));
        e.emit32(encode::eor_lsr(SCR2, SCR2, 16, 0));
        *site = e.pc();
        e.emit32(encode::cbz(SCR2, 0));
    }

    e.emit32(encode::ldr_uoff(13, TLS_REG, offset_of!(SwcTls, scratch) + 24));
    e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, ind_miss_fn)));
    e.emit32(encode::br(17));

    for (idx, &site) in hit_sites.iter().enumerate().take(n_extra) {
        let way_off = (idx + 1) * 16;
        let target_pc = e.pc();
        e.patch32(site, encode::cbz(SCR2, target_pc.wrapping_sub(site) as i64));
        // `x13` already holds the matched `shadow_pc` from the atomic `ldp` above.
        // Promote way 0 <-> way `idx + 1` using single-instruction `ldp`/`stp`.
        e.emit32(encode::str_uoff(12, TLS_REG, offset_of!(SwcTls, scratch_x12)));
        e.emit32(encode::ldp_off(SCR2, 12, 17, 0));
        e.emit32(encode::stp_off(SCR2, 12, 17, way_off as i32));
        e.emit32(encode::stp_off(16, 13, 17, 0));
        e.emit32(encode::ldr_uoff(12, TLS_REG, offset_of!(SwcTls, scratch_x12)));
        e.emit32(encode::mov_reg(17, 13));
        e.emit32(encode::ldr_uoff(13, TLS_REG, offset_of!(SwcTls, scratch) + 24));
        e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        e.emit32(encode::br(17));
    }

    let end_ways = e.pos;
    // Shared exact-step trampoline: caller already saved x16/x17 and loaded x16 = orig_pc.
    let exact_pc = e.pc();
    e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
    e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, exact_step_fn)));
    e.emit32(encode::br(SCR2));

    // Shared chain-miss trampoline: caller already saved x16/x17 and set x16 = patch_site, x17 = target.
    let chain_pc = e.pc();
    e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
    e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, chain_miss_fn)));
    e.emit32(encode::br(SCR2));

    let _ = end_ways;
    let end = (e.pos + 63) & !63;
    g.shared_ways123_pc = ways123_pc;
    g.shared_exact_pc = exact_pc;
    g.shared_chain_pc = chain_pc;
    g.shared_stubs_end = end;
    g.hot_pos = end;
    flush_icache(ways123_pc, e.pos);
}

/// Jump to the shared Ways 1..3 + miss handler (1 instruction = 4 bytes!).
fn emit_cold_ways123_and_miss(g: &SwcGlobal, ec: &mut Emitter) {
    let here = ec.pc();
    ec.emit32(encode::b(g.shared_ways123_pc.wrapping_sub(here) as i64));
}

/// Emit per-site cold Way-0 lookup with its own `BR x17` (preserving CPU ITTAGE
/// indirect branch prediction per call site!), branching to shared Ways 1..3 on miss.
fn emit_cold_way0_per_site(g: &SwcGlobal, ec: &mut Emitter, sr: u32, rn: u32) {
    if sr == SCR2 {
        ec.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        ec.emit32(encode::mov_reg(16, 17));
        ec.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
        ec.emit32(encode::eor_lsr(SCR2, 16, 16, 16));
        ec.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
        ec.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));
        ec.emit32(encode::ldp_off(SCR2, 17, 17, 0));
        ec.emit32(encode::eor_lsr(SCR2, SCR2, 16, 0));
        let miss_w0 = ec.pc();
        ec.emit32(encode::cbnz(SCR2, 0));
        ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        ec.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        ec.emit32(encode::br(17));
        let miss_pc = ec.pc();
        ec.patch32(miss_w0, encode::cbnz(SCR2, miss_pc.wrapping_sub(miss_w0) as i64));
        emit_cold_ways123_and_miss(g, ec);
    } else if rn == SCR2 {
        ec.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        ec.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        ec.emit32(encode::mov_reg(16, SCR2));
        ec.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
        ec.emit32(encode::eor_lsr(SCR2, 16, 16, 16));
        ec.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
        ec.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));
        ec.emit32(encode::ldp_off(SCR2, 17, 17, 0));
        ec.emit32(encode::eor_lsr(SCR2, SCR2, 16, 0));
        let miss_w0 = ec.pc();
        ec.emit32(encode::cbnz(SCR2, 0));
        ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        ec.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        ec.emit32(encode::br(17));
        let miss_pc = ec.pc();
        ec.patch32(miss_w0, encode::cbnz(SCR2, miss_pc.wrapping_sub(miss_w0) as i64));
        emit_cold_ways123_and_miss(g, ec);
    } else {
        ec.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        ec.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
        ec.emit32(encode::eor_lsr(SCR2, rn, rn, 16));
        ec.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
        ec.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));
        ec.emit32(encode::ldp_off(SCR2, 17, 17, 0));
        ec.emit32(encode::eor_lsr(SCR2, SCR2, rn, 0));
        let miss_w0 = ec.pc();
        ec.emit32(encode::cbnz(SCR2, 0));
        ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        ec.emit32(encode::br(17));
        let miss_pc = ec.pc();
        ec.patch32(miss_w0, encode::cbnz(SCR2, miss_pc.wrapping_sub(miss_w0) as i64));
        ec.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        if rn != 16 {
            ec.emit32(encode::mov_reg(16, rn));
        }
        emit_cold_ways123_and_miss(g, ec);
    }
}

/// Emit the 4-way cache-line-aligned indirect lookup (Way 0 hot; 4-byte branch to shared Ways 1..3).
fn emit_indirect_table_lookup(g: &SwcGlobal, e: &mut Emitter, ec: &mut Emitter) {
    e.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
    e.emit32(encode::eor_lsr(SCR2, 16, 16, 16));
    e.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
    e.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));
    e.emit32(encode::ldp_off(SCR2, 17, 17, 0));
    e.emit32(encode::eor_lsr(SCR2, SCR2, 16, 0));

    let miss_pc = ec.pc();
    emit_cold_ways123_and_miss(g, ec);

    let here = e.pc();
    e.emit32(encode::cbnz(SCR2, miss_pc.wrapping_sub(here) as i64));
    e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
    e.emit32(encode::br(17));
}

/// Load a 64-bit constant into `rd` in 1 hot instruction (4B vs 12B) from an
/// 8-byte aligned literal in the cold half.
fn emit_load_lit64(e: &mut Emitter, ec: &mut Emitter, rd: u32, val: u64) {
    if (ec.pos & 7) != 0 {
        ec.emit32(encode::nop());
    }
    let lit_addr = ec.pc();
    ec.emit32(val as u32);
    ec.emit32((val >> 32) as u32);
    let ldr_pc = e.pc();
    e.emit32(encode::ldr_lit64(rd, lit_addr.wrapping_sub(ldr_pc) as i64));
}

/// Load a 64-bit link-register return address (`x30`) in 1 hot instruction (4B vs 12B)
/// from an 8-byte aligned literal in the cold half.
fn emit_load_lr(e: &mut Emitter, ec: &mut Emitter, ret_pc: u64) {
    emit_load_lit64(e, ec, 30, ret_pc);
}

/// Emit a 1-entry monomorphic direct-`B` inline cache in hot code (6 insns -> direct `B`)
/// with a per-site cold Way-0 fallback (preserving per-site ITTAGE `BR x17` prediction)
/// and a 4-byte branch to shared Ways 1..3.
fn emit_monomorphic_ic(
    g: &SwcGlobal,
    e: &mut Emitter,
    ec: &mut Emitter,
    rn: u32,
    is_blr: bool,
    return_pc: u64,
) {
    if is_blr {
        emit_load_lr(e, ec, return_pc);
    }

    if (ec.pos & 7) != 0 {
        ec.emit32(encode::nop());
    }
    let lit0_addr = ec.pc();
    for _ in 0..8 {
        ec.emit32(0);
    }

    let sr = if rn == 17 { SCR2 } else { 17u32 };
    let sr_off = if sr == SCR2 {
        offset_of!(SwcTls, scratch) + 16
    } else {
        offset_of!(SwcTls, scratch) + 8
    };

    // Cold Slot-0 first-fill stub.
    let cold_miss0 = ec.pc();
    let c0_ldr_pc = ec.pc();
    ec.emit32(encode::ldr_lit64(sr, lit0_addr.wrapping_sub(c0_ldr_pc) as i64));
    let c0_cbnz_pc = ec.pc();
    ec.emit32(encode::cbnz(sr, 0));
    if sr == SCR2 {
        ec.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        ec.emit32(encode::mov_reg(16, 17));
    } else {
        ec.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        ec.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        if rn != 16 {
            ec.emit32(encode::mov_reg(16, rn));
        }
    }
    let adr0_pc = ec.pc();
    ec.emit32(encode::adr(17, lit0_addr.wrapping_sub(adr0_pc) as i64));
    ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, ic_fill_fn)));
    ec.emit32(encode::br(SCR2));

    // Hot path (6 instructions): Slot 0 check -> direct `B shadow_direct`!
    e.emit32(encode::str_uoff(sr, TLS_REG, sr_off));
    let ldr0_hot_pc = e.pc();
    e.emit32(encode::ldr_lit64(sr, lit0_addr.wrapping_sub(ldr0_hot_pc) as i64));
    e.emit32(encode::eor_lsr(sr, sr, rn, 0));
    let cbnz0_hot_pc = e.pc();
    e.emit32(encode::cbnz(sr, cold_miss0.wrapping_sub(cbnz0_hot_pc) as i64));
    e.emit32(encode::ldr_uoff(sr, TLS_REG, sr_off));
    let b_site0 = e.pc();
    e.emit32(encode::b(0));

    let cold_relink = ec.pc();
    ec.emit32(encode::str_uoff(sr, TLS_REG, sr_off));

    let cold_poly = ec.pc();
    ec.patch32(c0_cbnz_pc, encode::cbnz(sr, cold_poly.wrapping_sub(c0_cbnz_pc) as i64));
    e.patch32(b_site0, encode::b(cold_relink.wrapping_sub(b_site0) as i64));

    if !ec.dry_run {
        // SAFETY: `lit0_addr` is an 8-byte aligned 32-byte `IcDesc` slot in `ec`.
        unsafe {
            ptr::write(
                lit0_addr as *mut IcDesc,
                IcDesc {
                    cached_orig_pc: 0,
                    b_site: b_site0,
                    cold_relink,
                    next_on_miss: cold_poly,
                },
            );
        }
    }

    emit_cold_way0_per_site(g, ec, sr, rn);
}

/// Emit ultra-compact indirect branch dispatch for `BR` / `BLR` / `RET`.
fn emit_indirect_dispatch(
    g: &SwcGlobal,
    e: &mut Emitter,
    ec: &mut Emitter,
    rn: u32,
    is_blr: bool,
    is_ret: bool,
    return_pc: u64,
) {
    let use_ic = match g.ic_mode {
        IcMode::Off => false,
        IcMode::CallBr => is_blr || (!is_ret && (rn == 16 || rn == 17)),
        IcMode::All => is_blr || is_ret || rn == 16 || rn == 17,
    };
    if use_ic
        && rn != BUDGET_REG
        && rn != TLS_REG
        && !(is_blr && rn == 30)
        && !(is_ret && g.ras_mode != RasMode::Off)
    {
        emit_monomorphic_ic(g, e, ec, rn, is_blr, return_pc);
        return;
    }

    if is_ret && rn == 30 && g.ras_mode != RasMode::Off {
        e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, ras_ptr)));
        e.emit32(encode::ldp_off(SCR2, 17, 16, 0));
        e.emit32(encode::eor_lsr(SCR2, SCR2, 30, 0));

        let fallback_pc = ec.pc();
        ec.emit32(encode::mov_reg(16, 30));
        ec.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
        ec.emit32(encode::eor_lsr(SCR2, 16, 16, 16));
        ec.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
        ec.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));
        ec.emit32(encode::ldp_off(SCR2, 17, 17, 0));
        ec.emit32(encode::eor_lsr(SCR2, SCR2, 16, 0));
        let cbnz_miss = ec.pc();
        ec.emit32(encode::cbnz(SCR2, 0));
        ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        ec.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        ec.emit32(encode::br(17));
        let miss_pc = ec.pc();
        ec.patch32(cbnz_miss, encode::cbnz(SCR2, miss_pc.wrapping_sub(cbnz_miss) as i64));
        emit_cold_ways123_and_miss(g, ec);

        let here = e.pc();
        e.emit32(encode::cbnz(SCR2, fallback_pc.wrapping_sub(here) as i64));
        e.emit32(encode::sub_imm(SCR2, 16, 16));
        e.emit32(encode::bfxil_low(16, SCR2, SWC_RAS_BITS));
        e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, ras_ptr)));
        e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        if g.ras_mode == RasMode::Hw {
            e.emit32(encode::ret_reg(17));
        } else {
            e.emit32(encode::br(17));
        }
        return;
    }

    // Fast 10-instruction Way-0 path: when `rn` is not {14, 15, 17, 18} (and not `BLR x30`),
    // hash `rn` directly without touching `x16` on the hot path!
    if rn != SCR2 && rn != 17 && rn != BUDGET_REG && rn != TLS_REG && !(is_blr && rn == 30) {
        if is_blr {
            emit_load_lr(e, ec, return_pc);
        }
        e.emit32(encode::stp_off(17, SCR2, TLS_REG, (offset_of!(SwcTls, scratch) + 8) as i32));
        e.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
        e.emit32(encode::eor_lsr(SCR2, rn, rn, 16));
        e.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
        e.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));
        e.emit32(encode::ldp_off(SCR2, 17, 17, 0));
        e.emit32(encode::eor_lsr(SCR2, SCR2, rn, 0));

        let miss_pc = ec.pc();
        ec.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        if rn != 16 {
            ec.emit32(encode::mov_reg(16, rn));
        }
        emit_cold_ways123_and_miss(g, ec);

        let here = e.pc();
        e.emit32(encode::cbnz(SCR2, miss_pc.wrapping_sub(here) as i64));
        e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        e.emit32(encode::br(17));
        return;
    }

    e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
    e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));

    if rn == BUDGET_REG {
        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x18)));
    } else if rn == TLS_REG {
        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x15)));
    } else if rn != 16 {
        e.emit32(encode::mov_reg(16, rn));
    }

    if is_blr {
        e.mov_imm64(30, return_pc);
    }

    emit_indirect_table_lookup(g, e, ec);
}

fn emit_ldr_literal(e: &mut Emitter, ec: &mut Emitter, insn: u32, pc: u64, exact_mode: bool) {
    let rt = insn & 31;
    let v = (insn >> 26) & 1;
    let opc = (insn >> 30) & 3;
    let off = sext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2;
    let target = pc.wrapping_add(off as u64);

    if v == 0 && opc == 3 {
        e.emit32(encode::nop());
        return;
    }

    if v == 0 {
        if rt == 31 {
            return;
        }
        let load_base = match opc {
            0 => 0xB940_0000u32,
            1 => 0xF940_0000u32,
            _ => 0xB980_0000u32,
        };
        if rt == BUDGET_REG || rt == TLS_REG {
            e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
            if !exact_mode {
                emit_load_lit64(e, ec, 16, target);
            } else {
                e.mov_imm64(16, target);
            }
            e.emit32(load_base | (16 << 5) | 16);
            e.emit32(encode::str_uoff(
                16,
                TLS_REG,
                if rt == BUDGET_REG {
                    offset_of!(SwcTls, guest_x18)
                } else {
                    offset_of!(SwcTls, guest_x15)
                },
            ));
            e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        } else {
            if !exact_mode {
                emit_load_lit64(e, ec, rt, target);
            } else {
                e.mov_imm64(rt, target);
            }
            e.emit32(load_base | (rt << 5) | rt);
        }
    } else {
        e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        if !exact_mode {
            emit_load_lit64(e, ec, 16, target);
        } else {
            e.mov_imm64(16, target);
        }
        let load_base = match opc {
            0 => 0xBD40_0000u32,
            1 => 0xFD40_0000u32,
            _ => 0x3DC0_0000u32,
        };
        e.emit32(load_base | (16 << 5) | rt);
        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
    }
}

fn emit_deferred_call_launches(
    g: &mut SwcGlobal,
    e: &mut Emitter,
    ec: &mut Emitter,
    df: &mut BlockDefer,
    opts: TranslateOpts,
) {
    for i in 0..df.n_calls {
        // SAFETY: `i < df.n_calls` was initialized by `push_call`.
        let cl = unsafe { df.calls[i].assume_init() };
        let launch_pc = e.pc();
        e.patch32(cl.bl_site, encode::bl(launch_pc.wrapping_sub(cl.bl_site) as i64));

        // On entry: hardware x30 = shadow_ret_entry (pushed onto CPU hardware RAS by BL!).
        e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, ras_ptr)));
        e.emit32(encode::add_imm(17, 16, 16));
        e.emit32(encode::bfxil_low(16, 17, SWC_RAS_BITS));
        e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, ras_ptr)));
        e.mov_imm64(17, cl.orig_ret_pc);
        e.emit32(encode::stp_off(17, 30, 16, 0));

        if !cl.is_blr {
            e.emit32(encode::mov_reg(30, 17));
            e.emit32(encode::ldp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
            emit_direct_edge(g, e, df, cl.target_orig_pc, opts);
        } else {
            // BLR: load target from cl.blr_rn (noting guest x16/x17 are saved in scratch[0..1]!).
            e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
            if cl.blr_rn == BUDGET_REG {
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x18)));
            } else if cl.blr_rn == TLS_REG {
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x15)));
            } else if cl.blr_rn == 16 {
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
            } else if cl.blr_rn == 17 {
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch) + 8));
            } else if cl.blr_rn == 30 {
                e.emit32(encode::mov_reg(16, 17));
            } else {
                e.emit32(encode::mov_reg(16, cl.blr_rn));
            }
            e.emit32(encode::mov_reg(30, 17));
            emit_indirect_table_lookup(g, e, ec);
        }
    }
}

fn emit_deferred_stubs(g: &SwcGlobal, ec: &mut Emitter, df: &BlockDefer, exact_mode: bool) {
    for slot in df.preempts.iter().take(df.n_preempts) {
        // SAFETY: First `df.n_preempts` slots were initialized by `push_preempt`.
        let dp = unsafe { slot.assume_init() };
        let stub_pc = ec.pc();
        ec.patch32(dp.cbz_site, encode::cbz(BUDGET_REG, stub_pc.wrapping_sub(dp.cbz_site) as i64));

        ec.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        ec.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        ec.mov_imm64(16, dp.orig_pc);
        let adr_resume = ec.pc();
        ec.emit32(encode::adr(17, 0));
        ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, preempt_fn)));
        ec.emit32(encode::br(SCR2));

        let resume_tramp = ec.pc();
        ec.patch32(adr_resume, encode::adr(17, resume_tramp.wrapping_sub(adr_resume) as i64));
        ec.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
        let here = ec.pc();
        ec.emit32(encode::b(dp.resume_pc.wrapping_sub(here) as i64));
    }

    for slot in df.chains.iter().take(df.n_chains) {
        // SAFETY: First `df.n_chains` slots were initialized by `push_chain`.
        let dc = unsafe { slot.assume_init() };
        let stub_pc = ec.pc();
        if !ec.dry_run {
            // SAFETY: `dc.patch_site` was emitted in the current RWX chunk.
            let orig_br = unsafe { ptr::read_unaligned(dc.patch_site as *const u32) };
            if let Some(patched) = patch_branch_insn(orig_br, stub_pc.wrapping_sub(dc.patch_site) as i64)
            {
                ec.patch32(dc.patch_site, patched);
            }
        }
        ec.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
        if exact_mode {
            ec.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
            ec.mov_imm64(16, dc.target_orig_pc);
            ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, exact_step_fn)));
            ec.emit32(encode::br(SCR2));
        } else {
            let adr_pc = ec.pc();
            ec.emit32(encode::adr(16, dc.patch_site.wrapping_sub(adr_pc) as i64));
            ec.mov_imm64(17, dc.target_orig_pc);
            let b_pc = ec.pc();
            ec.emit32(encode::b(g.shared_chain_pc.wrapping_sub(b_pc) as i64));
        }
    }
}

/* ---------- Dynamic leaf-call inliner & core basic-block / trace translator ---------- */

/// Inspect whether `target` is a short, pure leaf function (`<= SWC_MAX_LEAF_INSNS`
/// instructions on one 4 KiB page ending in `RET x30`, without modifying `x30` or
/// containing calls/indirect branches/syscalls/loops). Allows internal forward `B`
/// that jump directly to the leaf's `RET x30`.
/// Returns `(total_insns_incl_ret, cond_branch_count)`.
fn inspect_inlineable_leaf(mode: Mode, target: u64, max_conds: usize) -> Option<(usize, usize)> {
    let page = target & !0xFFF;
    let mut conds = 0usize;
    let mut b_targets = [0u64; SWC_MAX_LEAF_INSNS];
    let mut n_b_targets = 0usize;
    for k in 0..SWC_MAX_LEAF_INSNS {
        let tpc = target.wrapping_add((k as u64) * 4);
        if (tpc & !0xFFF) != page {
            return None;
        }
        // SAFETY: Caller only invokes this on a `target` whose page is proven mapped & live.
        let insn = unsafe { ptr::read_unaligned(tpc as *const u32) };
        if insn == 0xD65F_03C0 {
            // `RET x30`: verify all internal unconditional `B` jumped right here.
            for &bt in b_targets.iter().take(n_b_targets) {
                if bt != tpc {
                    return None;
                }
            }
            return Some((k + 1, conds));
        }
        // Reject BL; allow forward unconditional B only if it targets `RET x30`.
        if (insn & 0x7C00_0000) == 0x1400_0000 {
            if (insn & 0x8000_0000) != 0 {
                return None;
            }
            let off = sext((insn & 0x03FF_FFFF) as u64, 26) << 2;
            let bt = tpc.wrapping_add(off as u64);
            if bt <= tpc || (bt & !0xFFF) != page {
                return None;
            }
            b_targets[n_b_targets] = bt;
            n_b_targets += 1;
            continue;
        }
        // Reject any other BR / BLR / RET / authenticated branch.
        let masked_br = insn & 0xFFFF_FC1F;
        if masked_br == 0xD61F_0000
            || masked_br == 0xD63F_0000
            || masked_br == 0xD65F_0000
            || is_pauth_branch(insn)
        {
            return None;
        }
        // Reject SVC #0, IC IVAU, MRS CTR_EL0, and LL/SC exclusive instructions
        // (LL/SC loops must run through `translate_body`'s `LlscTracker`).
        if (insn & 0xFFE0_001F) == 0xD400_0001
            || (insn & 0xFFFF_FFE0) == 0xD50B_7520
            || (insn & 0xFFFF_FFE0) == 0xD53B_0020
            || is_exclusive_load(insn)
            || exclusive_store_status_reg(insn).is_some()
        {
            return None;
        }
        // Conditional branches allowed if forward-only (in Backedge mode) and not virtualized rt.
        let is_bcond = (insn & 0xFF00_0000) == 0x5400_0000;
        let is_cbz = (insn & 0x7E00_0000) == 0x3400_0000;
        let is_tbz = (insn & 0x7E00_0000) == 0x3600_0000;
        if is_bcond || is_cbz || is_tbz {
            let rt = insn & 31;
            if (is_cbz || is_tbz) && (rt == BUDGET_REG || rt == TLS_REG) {
                return None;
            }
            let off = if is_tbz {
                sext(((insn >> 5) & 0x3FFF) as u64, 14) << 2
            } else {
                sext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2
            };
            if mode == Mode::Backedge && tpc.wrapping_add(off as u64) <= tpc {
                return None;
            }
            conds += 1;
            if conds > max_conds {
                return None;
            }
            continue;
        }
        // Reject instructions that write `x30` (preserving `x30 == ret_pc` across the leaf).
        let gi = classify_gpr(insn);
        for (shift, m) in [(0u32, gi.rd), (5, gi.rn), (10, gi.ra), (16, gi.rm)] {
            if m.is_write() {
                let r = (insn >> shift) & 31;
                if r == 30 || (m.is_pair() && r + 1 == 30) {
                    return None;
                }
            }
        }
    }
    None
}

/// Emit a single deferred-check `tbnz x18, #63, cold_exact(resume_orig_pc)` guard.
fn emit_guard_tbnz(g: &SwcGlobal, e: &mut Emitter, ec: &mut Emitter, resume_orig_pc: u64) {
    let cold_exact = ec.pc();
    ec.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
    ec.mov_imm64(16, resume_orig_pc);
    let b_pc = ec.pc();
    ec.emit32(encode::b(g.shared_exact_pc.wrapping_sub(b_pc) as i64));

    let tbnz_pc = e.pc();
    e.emit32(encode::tbnz(BUDGET_REG, 63, cold_exact.wrapping_sub(tbnz_pc) as i64));
}

/// Emit a single non-control-flow instruction (ADR/ADRP, LDR literal, or general GPR insn).
fn emit_non_branch_insn(g: &mut SwcGlobal, e: &mut Emitter, ec: &mut Emitter, insn: u32, pc: u64) {
    if (insn & 0x1F00_0000) == 0x1000_0000 {
        let is_adrp = (insn & 0x8000_0000) != 0;
        let rd = insn & 31;
        let imm21 = ((((insn >> 5) & 0x7_FFFF) as u64) << 2) | (((insn >> 29) & 3) as u64);
        let simm = sext(imm21, 21);
        let target = if is_adrp {
            (pc & !0xFFF).wrapping_add((simm << 12) as u64)
        } else {
            pc.wrapping_add(simm as u64)
        };
        if rd == BUDGET_REG || rd == TLS_REG {
            e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
            emit_load_lit64(e, ec, 16, target);
            e.emit32(encode::str_uoff(
                16,
                TLS_REG,
                if rd == BUDGET_REG {
                    offset_of!(SwcTls, guest_x18)
                } else {
                    offset_of!(SwcTls, guest_x15)
                },
            ));
            e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        } else if rd != 31 {
            emit_load_lit64(e, ec, rd, target);
        }
        return;
    }
    if (insn & 0x3B00_0000) == 0x1800_0000 {
        emit_ldr_literal(e, ec, insn, pc, false);
        return;
    }
    if may_touch_15_or_18(insn) {
        let ginfo = classify_gpr(insn);
        let usage = reserved_usage(insn, &ginfo);
        if usage.touches_any() {
            emit_virtualized_insn(g, e, insn, &ginfo, &usage);
            return;
        }
    }
    e.emit32(insn);
}

struct PendingLeaves {
    pcs: [u64; 32],
    len: usize,
}

impl PendingLeaves {
    fn new() -> Self {
        Self {
            pcs: [0; 32],
            len: 0,
        }
    }
    fn push(&mut self, pc: u64) {
        for &existing in self.pcs.iter().take(self.len) {
            if existing == pc {
                return;
            }
        }
        if self.len < self.pcs.len() {
            self.pcs[self.len] = pc;
            self.len += 1;
        }
    }
}

#[derive(Clone, Copy)]
struct TranslateOpts {
    orig_pc: u64,
    self_direct_pc: u64,
    src_block_idx: u32,
    exact_mode: bool,
    dry_inline_mask: u32,
}

/// Emit a recoverable instruction-fetch fault stub inside the shadow cache for
/// a misaligned or unreadable `orig_pc`, preserving all guest registers.
///
/// - Misaligned PC (`(orig_pc & 3) != 0`): executes `ldxr w16, [x16]` which
///   always triggers an alignment fault (`SIGBUS`) on AArch64.
/// - Unreadable aligned PC: executes `ldr w16, [x16]` which triggers `SIGSEGV`
///   with `si_addr == orig_pc` and `uc_mcontext.pc` mapped back to `orig_pc`.
/// - If a guest signal handler repairs the mapping (e.g. `mprotect`) and returns
///   with `pc == orig_pc`, the continuation saves `x17`/`SCR2`, reloads `orig_pc`
///   into `x16`, and dispatches through `ind_miss_fn` (or `exact_step_fn`) to
///   re-translate the newly readable code without ever falling off the stub.
fn emit_unreadable_pc_stub(e: &mut Emitter, orig_pc: u64, exact_mode: bool) {
    e.cur_orig_pc = orig_pc;
    e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
    e.mov_imm64(16, orig_pc);
    if (orig_pc & 3) != 0 {
        // `ldxr w16, [x16]` -> guaranteed alignment fault (`SIGBUS`) on non-4-byte PC.
        e.emit32(0x885F_7E10);
    } else {
        // `ldr w16, [x16]` -> `SIGSEGV` at `orig_pc` outside the translator lock.
        e.emit32(0xB940_0210);
    }
    e.emit32(encode::str_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
    e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
    e.mov_imm64(16, orig_pc);
    let fn_off = if exact_mode {
        offset_of!(SwcTls, exact_step_fn)
    } else {
        offset_of!(SwcTls, ind_miss_fn)
    };
    e.emit32(encode::ldr_uoff(SCR2, TLS_REG, fn_off));
    e.emit32(encode::br(SCR2));
}

#[inline]
fn is_fault_entry(g: &SwcGlobal, ent: *const BlockEntry) -> bool {
    let base = g.fault_entries.as_ptr() as usize;
    let end = base + size_of_val(&g.fault_entries);
    let addr = ent as usize;
    addr >= base && addr < end
}

fn translate_body(
    g: &mut SwcGlobal,
    e: &mut Emitter,
    ec: &mut Emitter,
    opts: TranslateOpts,
    pending_leaves: &mut PendingLeaves,
) -> (u32, u64, u32) {
    let orig_pc = opts.orig_pc;
    let src_block_idx = opts.src_block_idx;
    let exact_mode = opts.exact_mode;
    let dry_inline_mask = opts.dry_inline_mask;
    let mut df = BlockDefer::new();
    let mut pc = orig_pc;
    let mut terminated = false;
    let mut count = 0usize;
    let mut counted_in_block = 0usize;
    let mut has_entry_tbnz = false;
    let mut bl_ordinal = 0u32;
    let mut inline_mask = 0u32;
    let mut llsc = LlscTracker::default();

    // Probe whether `orig_pc` is readable without taking a synchronous fault
    // inside the translator lock (e.g. guest jumped to an unmapped/PROT_NONE
    // address with a custom SIGSEGV handler).
    let start_page = orig_pc & !0xFFF;
    let first_insn_ok = if !e.dry_run
        && (orig_pc & 3) == 0
        && page_has_live_block(g, start_page)
    {
        true
    } else {
        let mut probe = [0u8; 4];
        (orig_pc & 3) == 0 && safe_copy_from_guest(&mut probe, orig_pc as *const u8).is_ok()
    };
    if !first_insn_ok {
        emit_unreadable_pc_stub(e, orig_pc, exact_mode);
        return (4, 1, 0);
    }

    // Deferred-check exact zero-skid counting: emit ONE `tbnz x18, #63` per block
    // with >= 1 counted branch instead of a `cbz x18` on every single branch!
    if !exact_mode && block_has_counted_branch(g.mode, g.ras_mode, orig_pc) {
        emit_guard_tbnz(g, e, ec, orig_pc);
        has_entry_tbnz = true;
    }

    while !terminated && (count < SWC_MAX_BLOCK_INSNS || llsc.is_active()) {
        if count >= SWC_MAX_BLOCK_INSNS + 24 {
            break;
        }
        llsc.resolve_fwd_patches_at(e, pc);
        // Stop before crossing into the next 4 KiB page unless finishing an active
        // LL/SC window so we never speculatively fault on a guard page while still
        // keeping page-crossing `LD[A]XR..ST[L]XR` pairs intact in one block.
        if count > 0 && (pc & !0xFFF) != start_page && !llsc.is_active() {
            emit_direct_edge(g, e, &mut df, pc, opts);
            terminated = true;
            break;
        }
        let Some(insn) = read_guest_insn(pc, start_page) else {
            llsc.flush_unresolved_fwd(&mut df);
            emit_direct_edge(g, e, &mut df, pc, opts);
            terminated = true;
            break;
        };
        // Avoid splitting an `LD[A]XR..ST[L]XR` sequence across `SWC_MAX_BLOCK_INSNS`.
        if count > 0 && count + 24 >= SWC_MAX_BLOCK_INSNS && !llsc.is_active() && is_exclusive_load(insn) {
            emit_direct_edge(g, e, &mut df, pc, opts);
            terminated = true;
            break;
        }
        e.cur_orig_pc = pc;
        count += 1;

        // 1. Unconditional B / BL.
        if (insn & 0x7C00_0000) == 0x1400_0000 {
            llsc.clear(Some(&mut df));
            let is_bl = (insn & 0x8000_0000) != 0;
            let off = sext((insn & 0x03FF_FFFF) as u64, 26) << 2;
            let target = pc.wrapping_add(off as u64);

            if !is_bl {
                if g.mode == Mode::Backedge && target <= pc {
                    if !exact_mode && !has_entry_tbnz {
                        emit_guard_tbnz(g, e, ec, pc);
                        has_entry_tbnz = true;
                    }
                    emit_count_branch(e, &mut df, pc, exact_mode);
                }
                emit_direct_edge(g, e, &mut df, target, opts);
                pc = pc.wrapping_add(4);
                terminated = true;
                continue;
            }

            // BL: push onto shadow RAS (+ hardware RAS in Hw mode) if enabled.
            let ret_pc = pc.wrapping_add(4);
            let same_page = (ret_pc & !0xFFF) == (pc & !0xFFF);
            let can_inline_ret =
                !exact_mode && same_page && count + 4 < SWC_MAX_BLOCK_INSNS && df.n_calls < 16;

            match if exact_mode { RasMode::Off } else { g.ras_mode } {
                RasMode::Hw if df.n_calls < 16 => {
                    df.push_call(DeferredCallLaunch {
                        bl_site: e.pc(),
                        orig_ret_pc: ret_pc,
                        target_orig_pc: target,
                        is_blr: false,
                        blr_rn: 0,
                    });
                    e.emit32(encode::bl(0)); // patched to call_launch in hot chunk
                    // Return lands right here (`shadow_ret_entry`, matches hardware RAS!).
                    e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
                    pc = ret_pc;
                    if !can_inline_ret || (!e.dry_run && block_map_find(g, pc).is_some()) {
                        emit_direct_edge(g, e, &mut df, pc, opts);
                        terminated = true;
                    }
                    continue;
                }
                RasMode::Sw => {
                    e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, ras_ptr)));
                    e.emit32(encode::add_imm(17, 16, 16));
                    e.emit32(encode::bfxil_low(16, 17, SWC_RAS_BITS));
                    e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, ras_ptr)));
                    let adr_ret = e.pc();
                    e.emit32(encode::adr(17, 0));
                    e.mov_imm64(30, ret_pc);
                    e.emit32(encode::stp_off(30, 17, 16, 0));
                    e.emit32(encode::ldp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
                    emit_direct_edge(g, e, &mut df, target, opts);
                    let ret_entry = e.pc();
                    e.patch32(adr_ret, encode::adr(17, ret_entry.wrapping_sub(adr_ret) as i64));
                    e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
                    pc = ret_pc;
                    if !can_inline_ret || (!e.dry_run && block_map_find(g, pc).is_some()) {
                        emit_direct_edge(g, e, &mut df, pc, opts);
                        terminated = true;
                    }
                    continue;
                }
                _ => {
                    let my_bl = bl_ordinal;
                    bl_ordinal += 1;
                    let rem_conds = SWC_MAX_COUNTED_PER_BLOCK.saturating_sub(counted_in_block);
                    let try_inline = !exact_mode
                        && my_bl < 32
                        && count + SWC_MAX_LEAF_INSNS + 4 < SWC_MAX_BLOCK_INSNS
                        && (if e.dry_run {
                            (dry_inline_mask & (1u32 << my_bl)) != 0
                        } else {
                            true
                        });

                    if try_inline {
                        let existing_ent = if e.dry_run {
                            None
                        } else {
                            block_map_find(g, target).map(|(ent, _)| ent)
                        };
                        let target_safe = e.dry_run
                            || existing_ent.is_some()
                            || (target & !0xFFF) == (pc & !0xFFF)
                            || page_has_live_block(g, target & !0xFFF);
                        if target_safe
                            && let Some((leaf_len, leaf_conds)) =
                                inspect_inlineable_leaf(g.mode, target, rem_conds)
                            && (g.mode != Mode::Backedge || rem_conds >= 1)
                        {
                            inline_mask |= 1u32 << my_bl;
                            if !e.dry_run {
                                g.leaves_inlined += 1;
                                if let Some(target_ent) = existing_ent {
                                    edge_record(g, target_ent, 0, 0, src_block_idx);
                                } else {
                                    g.eager_leaves += 1;
                                    pending_leaves.push(target);
                                }
                            }
                            emit_load_lr(e, ec, ret_pc);

                            // Only guard right before the leaf if the leaf actually counts
                            // a branch and this block wasn't already guarded at entry.
                            let leaf_will_count = (g.mode == Mode::EveryCond && leaf_conds > 0)
                                || g.mode == Mode::Backedge;
                            if !has_entry_tbnz && leaf_will_count {
                                emit_guard_tbnz(g, e, ec, target);
                                has_entry_tbnz = true;
                            }

                            let leaf_ret_pc = target.wrapping_add(((leaf_len - 1) as u64) * 4);
                            let mut early_ret_sites = [(0u64, 0u32); SWC_MAX_LEAF_INSNS];
                            let mut n_early = 0usize;

                            for k in 0..(leaf_len - 1) {
                                let tpc = target.wrapping_add((k as u64) * 4);
                                e.cur_orig_pc = tpc;
                                // SAFETY: `inspect_inlineable_leaf` verified `tpc` is readable.
                                let l_insn = unsafe { ptr::read_unaligned(tpc as *const u32) };
                                if (l_insn & 0xFC00_0000) == 0x1400_0000 {
                                    // Unconditional forward `B leaf_ret_pc`.
                                    if g.mode == Mode::Backedge {
                                        emit_count_branch(e, &mut df, leaf_ret_pc, false);
                                    }
                                    early_ret_sites[n_early] = (e.pc(), encode::b(0));
                                    n_early += 1;
                                    e.emit32(encode::b(0));
                                    continue;
                                }
                                let l_bcond = (l_insn & 0xFF00_0000) == 0x5400_0000;
                                let l_cbz = (l_insn & 0x7E00_0000) == 0x3400_0000;
                                let l_tbz = (l_insn & 0x7E00_0000) == 0x3600_0000;
                                if l_bcond || l_cbz || l_tbz {
                                    let l_off = if l_tbz {
                                        sext(((l_insn >> 5) & 0x3FFF) as u64, 14) << 2
                                    } else {
                                        sext(((l_insn >> 5) & 0x7_FFFF) as u64, 19) << 2
                                    };
                                    let b_tgt = tpc.wrapping_add(l_off as u64);
                                    if g.mode == Mode::EveryCond {
                                        emit_count_branch(e, &mut df, tpc, false);
                                        counted_in_block += 1;
                                    }
                                    if b_tgt == leaf_ret_pc && g.mode != Mode::Backedge {
                                        early_ret_sites[n_early] = (e.pc(), l_insn);
                                        n_early += 1;
                                        e.emit32(l_insn);
                                    } else {
                                        emit_cond_edge(g, e, &mut df, l_insn, b_tgt, opts);
                                    }
                                } else {
                                    emit_non_branch_insn(g, e, ec, l_insn, tpc);
                                }
                            }

                            if g.mode == Mode::Backedge {
                                e.cur_orig_pc = leaf_ret_pc;
                                emit_count_branch(e, &mut df, leaf_ret_pc, false);
                                counted_in_block += 1;
                            }

                            let post_leaf_pc = e.pc();
                            for &(site, br_insn) in early_ret_sites.iter().take(n_early) {
                                if let Some(patched) =
                                    patch_branch_insn(br_insn, post_leaf_pc.wrapping_sub(site) as i64)
                                {
                                    e.patch32(site, patched);
                                }
                            }
                            count += leaf_len;
                            pc = ret_pc;
                            if !same_page
                                || count + 4 >= SWC_MAX_BLOCK_INSNS
                                || counted_in_block >= SWC_MAX_COUNTED_PER_BLOCK
                            {
                                emit_direct_edge(g, e, &mut df, pc, opts);
                                terminated = true;
                            }
                            continue;
                        }
                    }

                    if exact_mode {
                        e.mov_imm64(30, ret_pc);
                    } else {
                        emit_load_lr(e, ec, ret_pc);
                    }
                    emit_direct_edge(g, e, &mut df, target, opts);
                    pc = ret_pc;
                    terminated = true;
                    continue;
                }
            }
        }

        // 2. Conditional B.cond / BC.cond / CBZ / CBNZ / TBZ / TBNZ.
        let is_bcond = (insn & 0xFF00_0000) == 0x5400_0000;
        let is_cbz = (insn & 0x7E00_0000) == 0x3400_0000;
        let is_tbz = (insn & 0x7E00_0000) == 0x3600_0000;
        if is_bcond || is_cbz || is_tbz {
            let off = if is_tbz {
                sext(((insn >> 5) & 0x3FFF) as u64, 14) << 2
            } else {
                sext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2
            };
            let target = pc.wrapping_add(off as u64);
            let fallthrough = pc.wrapping_add(4);
            let llsc_kind =
                llsc.check_cond_branch(insn, pc, is_bcond, is_cbz, is_tbz, target);
            let rt = insn & 31;
            let virt_rt = (is_cbz || is_tbz) && (rt == BUDGET_REG || rt == TLS_REG);

            // Fast in-block LL/SC internal forward branch (`cur_pc < target <= stxr_pc`):
            // patch directly when `pc` reaches `target` in this block so the exclusive
            // monitor is never broken by a slow-path exact-step or chain-miss call.
            if llsc_kind == LlscBranchKind::InternalForward {
                let pushed = if virt_rt {
                    e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    e.emit32(encode::ldr_uoff(
                        16,
                        TLS_REG,
                        if rt == BUDGET_REG {
                            offset_of!(SwcTls, guest_x18)
                        } else {
                            offset_of!(SwcTls, guest_x15)
                        },
                    ));
                    let test_insn = (insn & !31) | 16;
                    if let Some(rew) = patch_branch_insn(test_insn, 12) {
                        e.emit32(rew);
                    }
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    e.emit32(encode::b(12));
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    let site = e.pc();
                    e.emit32(encode::b(0));
                    llsc.push_fwd_patch(site, encode::b(0), target)
                } else {
                    let site = e.pc();
                    e.emit32(insn);
                    llsc.push_fwd_patch(site, insn, target)
                };
                if !pushed {
                    // Fallback if internal forward buffer full: emit standard deferred edge.
                    df.push_chain(DeferredChain {
                        patch_site: e.pc().wrapping_sub(4),
                        target_orig_pc: target,
                    });
                }
                pc = fallthrough;
                continue;
            }

            // Store-failure branch (`cbnz Ws`, `tbnz Ws,#0`, `b.ne`): taken path
            // (store failed) is NEVER counted (and jumps directly to `load_shadow`
            // in-block when targeting the opening `LD[A]XR`); fallthrough (store
            // succeeded) counts 1 branch in `EveryCond`.
            if let LlscBranchKind::StoreFailTaken(inline_shadow) = llsc_kind {
                if g.mode == Mode::EveryCond && !exact_mode && !has_entry_tbnz {
                    emit_guard_tbnz(g, e, ec, pc);
                    has_entry_tbnz = true;
                }
                if let Some(loop_shadow) = inline_shadow {
                    if virt_rt {
                        e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                        e.emit32(encode::ldr_uoff(
                            16,
                            TLS_REG,
                            if rt == BUDGET_REG {
                                offset_of!(SwcTls, guest_x18)
                            } else {
                                offset_of!(SwcTls, guest_x15)
                            },
                        ));
                        let test_insn = (insn & !31) | 16;
                        if let Some(rew) = patch_branch_insn(test_insn, 12) {
                            e.emit32(rew);
                        }
                        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                        e.emit32(encode::b(12));
                        e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                        let b_pc = e.pc();
                        e.emit32(encode::b(loop_shadow.wrapping_sub(b_pc) as i64));
                    } else {
                        let br_pc = e.pc();
                        if let Some(patched) =
                            patch_branch_insn(insn, loop_shadow.wrapping_sub(br_pc) as i64)
                        {
                            e.emit32(patched);
                        }
                    }
                } else if virt_rt {
                    e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    e.emit32(encode::ldr_uoff(
                        16,
                        TLS_REG,
                        if rt == BUDGET_REG {
                            offset_of!(SwcTls, guest_x18)
                        } else {
                            offset_of!(SwcTls, guest_x15)
                        },
                    ));
                    let test_insn = (insn & !31) | 16;
                    if let Some(rew) = patch_branch_insn(test_insn, 12) {
                        e.emit32(rew);
                    }
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    e.emit32(encode::b(12));
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    emit_direct_edge(g, e, &mut df, target, opts);
                } else {
                    emit_cond_edge(g, e, &mut df, insn, target, opts);
                }
                // Fallthrough = store succeeded: count 1 branch in `EveryCond`.
                if g.mode == Mode::EveryCond {
                    emit_count_branch(e, &mut df, pc, exact_mode);
                    counted_in_block += 1;
                }
                pc = fallthrough;
                if exact_mode
                    || counted_in_block >= SWC_MAX_COUNTED_PER_BLOCK
                    || (!e.dry_run && block_map_find(g, pc).is_some())
                {
                    emit_direct_edge(g, e, &mut df, pc, opts);
                    terminated = true;
                }
                continue;
            }

            // Taken-only counted branch inside `LD[A]XR..ST[L]XR` or inverted store test:
            // - `SpinBeforeStxr` (backward wait-loop before `ST[L]XR`, e.g. spinlock):
            //   count ONLY when taken (backedge spin) so the fallthrough into `ST[L]XR`
            //   for a free lock stays callback-free and never livelocks at interval=1.
            // - `AbandonForward` (forward exit past `ST[L]XR`, e.g. CAS mismatch):
            //   count ONLY when taken in `EveryCond` so fallthrough retries never double-count
            //   while abandoned attempts remain accounted and preemptible.
            // - `StoreSuccessTaken` (`cbz Ws, done` / `tbz Ws,#0, done` / `b.eq done`):
            //   count ONLY when taken (store succeeded) so fallthrough failure retries
            //   never drift branch counts while successful-store loops remain metered.
            let count_taken_only = (llsc_kind == LlscBranchKind::SpinBeforeStxr
                && g.mode != Mode::DbiOnly)
                || (llsc_kind == LlscBranchKind::AbandonForward && g.mode == Mode::EveryCond)
                || (llsc_kind == LlscBranchKind::StoreSuccessTaken
                    && (g.mode == Mode::EveryCond || (g.mode == Mode::Backedge && target <= pc)));
            if count_taken_only {
                if !exact_mode && !has_entry_tbnz {
                    emit_guard_tbnz(g, e, ec, pc);
                    has_entry_tbnz = true;
                }
                let cold_taken = ec.pc();
                ec.cur_orig_pc = pc;
                emit_count_branch(ec, &mut df, pc, exact_mode);
                emit_direct_edge(g, ec, &mut df, target, opts);
                if virt_rt {
                    e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    e.emit32(encode::ldr_uoff(
                        16,
                        TLS_REG,
                        if rt == BUDGET_REG {
                            offset_of!(SwcTls, guest_x18)
                        } else {
                            offset_of!(SwcTls, guest_x15)
                        },
                    ));
                    let test_insn = (insn & !31) | 16;
                    if let Some(rew) = patch_branch_insn(test_insn, 12) {
                        e.emit32(rew);
                    }
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    e.emit32(encode::b(12));
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                    let b_pc = e.pc();
                    e.emit32(encode::b(cold_taken.wrapping_sub(b_pc) as i64));
                } else {
                    let br_pc = e.pc();
                    if let Some(patched) =
                        patch_branch_insn(insn, cold_taken.wrapping_sub(br_pc) as i64)
                    {
                        e.emit32(patched);
                    }
                }
                pc = fallthrough;
                continue;
            }

            let skip_llsc = matches!(
                llsc_kind,
                LlscBranchKind::StoreFailTaken(_)
                    | LlscBranchKind::StoreSuccessTaken
                    | LlscBranchKind::AbandonForward
                    | LlscBranchKind::SpinBeforeStxr
            );
            let count_every = g.mode == Mode::EveryCond && !skip_llsc;
            let count_back = g.mode == Mode::Backedge && target <= pc && !skip_llsc;

            if (count_every || count_back) && !exact_mode && !has_entry_tbnz {
                emit_guard_tbnz(g, e, ec, pc);
                has_entry_tbnz = true;
            }

            if count_every {
                emit_count_branch(e, &mut df, pc, exact_mode);
                counted_in_block += 1;
            }

            if virt_rt {
                e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                e.emit32(encode::ldr_uoff(
                    16,
                    TLS_REG,
                    if rt == BUDGET_REG {
                        offset_of!(SwcTls, guest_x18)
                    } else {
                        offset_of!(SwcTls, guest_x15)
                    },
                ));
                let test_insn = (insn & !31) | 16;
                if let Some(rew) = patch_branch_insn(test_insn, 12) {
                    e.emit32(rew);
                }
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                emit_direct_edge(g, e, &mut df, fallthrough, opts);
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                if count_back {
                    emit_count_branch(e, &mut df, pc, exact_mode);
                }
                emit_direct_edge(g, e, &mut df, target, opts);
                pc = fallthrough;
                terminated = true;
                continue;
            }

            if count_back && (!is_bcond || (insn & 0xF) < 14) {
                let inv_insn = if is_bcond { insn ^ 1 } else { insn ^ (1 << 24) };
                emit_cond_edge(g, e, &mut df, inv_insn, fallthrough, opts);
                emit_count_branch(e, &mut df, pc, exact_mode);
                emit_direct_edge(g, e, &mut df, target, opts);
                pc = fallthrough;
                terminated = true;
                continue;
            }

            if count_back {
                let rewritten = (insn & 0xFF00_001F) | (2 << 5);
                e.emit32(rewritten);
                emit_direct_edge(g, e, &mut df, fallthrough, opts);
                emit_count_branch(e, &mut df, pc, exact_mode);
                emit_direct_edge(g, e, &mut df, target, opts);
                pc = fallthrough;
                terminated = true;
                continue;
            }

            emit_cond_edge(g, e, &mut df, insn, target, opts);
            pc = fallthrough;
            if (!llsc.is_active())
                && (exact_mode
                    || counted_in_block >= SWC_MAX_COUNTED_PER_BLOCK
                    || (!e.dry_run && block_map_find(g, pc).is_some()))
            {
                emit_direct_edge(g, e, &mut df, pc, opts);
                terminated = true;
            }
            continue;
        }

        // 3. BR / BLR / RET and pointer-authentication indirect branches.
        if is_pauth_branch(insn) {
            // Pointer-authentication branches (`BRAA*`, `BLRAA*`, `RETAA`, `RETAB`)
            // must never execute raw (which would escape the shadow cache with
            // x15/x18 reserved). Emit `UDF #0` so execution fails closed with
            // `SIGILL`, matching hardware without FEAT_PAuth.
            llsc.clear(Some(&mut df));
            e.emit32(0x0000_0000);
            pc = pc.wrapping_add(4);
            terminated = true;
            continue;
        }
        let masked_br = insn & 0xFFFF_FC1F;
        if masked_br == 0xD61F_0000 || masked_br == 0xD63F_0000 || masked_br == 0xD65F_0000 {
            llsc.clear(Some(&mut df));
            let rn = (insn >> 5) & 31;
            let is_blr = masked_br == 0xD63F_0000;
            let is_ret = masked_br == 0xD65F_0000;
            if is_ret && g.mode == Mode::Backedge {
                if !exact_mode && !has_entry_tbnz {
                    emit_guard_tbnz(g, e, ec, pc);
                    has_entry_tbnz = true;
                }
                emit_count_branch(e, &mut df, pc, exact_mode);
            }
            let ret_pc = pc.wrapping_add(4);
            if exact_mode {
                e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
                e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
                if rn == BUDGET_REG {
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x18)));
                } else if rn == TLS_REG {
                    e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x15)));
                } else if rn != 16 {
                    e.emit32(encode::mov_reg(16, rn));
                }
                if is_blr {
                    e.mov_imm64(30, ret_pc);
                }
                e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, exact_step_fn)));
                e.emit32(encode::br(SCR2));
                pc = ret_pc;
                terminated = true;
                continue;
            }
            let same_page = (ret_pc & !0xFFF) == (pc & !0xFFF);
            if is_blr && rn != 30 && g.ras_mode == RasMode::Hw && df.n_calls < 16 {
                df.push_call(DeferredCallLaunch {
                    bl_site: e.pc(),
                    orig_ret_pc: ret_pc,
                    target_orig_pc: 0,
                    is_blr: true,
                    blr_rn: rn,
                });
                e.emit32(encode::bl(0));
                e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
                pc = ret_pc;
                let can_inline = same_page && count + 4 < SWC_MAX_BLOCK_INSNS;
                if !can_inline || (!e.dry_run && block_map_find(g, pc).is_some()) {
                    emit_direct_edge(g, e, &mut df, pc, opts);
                    terminated = true;
                }
                continue;
            }
            emit_indirect_dispatch(g, e, ec, rn, is_blr, is_ret, ret_pc);
            pc = ret_pc;
            terminated = true;
            continue;
        }

        // 4. SVC #0.
        if (insn & 0xFFE0_001F) == 0xD400_0001 {
            e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
            e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
            e.mov_imm64(16, pc);
            e.mov_imm64(17, pc.wrapping_add(4));
            e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, svc_fn)));
            e.emit32(encode::br(SCR2));
            pc = pc.wrapping_add(4);
            terminated = true;
            continue;
        }

        // 5. IC IVAU, Xt: execute inline + 64 KiB byte-map filter; on a potential
        // hit, trap to `swc_slow_ic_ivau` and redispatch fresh code at `pc + 4`
        // so self-modifying code later in the same block never runs stale insns.
        if (insn & 0xFFFF_FFE0) == 0xD50B_7520 {
            llsc.observe_non_branch(insn, pc, e.pc(), start_page, Some(&mut df));
            let rt = insn & 31;
            let next_pc = pc.wrapping_add(4);
            if rt != SCR2 && rt != 17 && rt != BUDGET_REG && rt != TLS_REG && rt != 31 {
                e.emit32(insn);
                e.emit32(encode::stp_off(17, SCR2, TLS_REG, (offset_of!(SwcTls, scratch) + 8) as i32));
                e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, page_bitmap)));
                e.emit32(encode::eor_lsr(SCR2, rt, rt, 16));
                e.emit32(encode::ubfx(SCR2, SCR2, 12, 16));
                e.emit32(encode::ldrb_reg(SCR2, 17, SCR2));

                let cold_trap = ec.pc();
                ec.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                if rt != 16 {
                    ec.emit32(encode::mov_reg(16, rt));
                }
                ec.mov_imm64(17, next_pc);
                ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, ic_ivau_fn)));
                ec.emit32(encode::br(SCR2));

                let cbnz_pc = e.pc();
                e.emit32(encode::cbnz_w(SCR2, cold_trap.wrapping_sub(cbnz_pc) as i64));
                e.emit32(encode::ldp_off(17, SCR2, TLS_REG, (offset_of!(SwcTls, scratch) + 8) as i32));
                pc = next_pc;
                continue;
            }
            e.emit32(encode::stp_off(16, 17, TLS_REG, offset_of!(SwcTls, scratch) as i32));
            e.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
            if rt == BUDGET_REG {
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x18)));
            } else if rt == TLS_REG {
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, guest_x15)));
            } else if rt != 16 {
                e.emit32(encode::mov_reg(16, rt));
            }
            e.mov_imm64(17, next_pc);
            e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, ic_ivau_fn)));
            e.emit32(encode::br(SCR2));
            pc = next_pc;
            terminated = true;
            continue;
        }

        // 6. MRS Xt, CTR_EL0: clear DIC[29] and IDC[28] so JITs emit IC IVAU.
        if (insn & 0xFFFF_FFE0) == 0xD53B_0020 {
            llsc.observe_non_branch(insn, pc, e.pc(), start_page, Some(&mut df));
            let rt = insn & 31;
            if rt == BUDGET_REG || rt == TLS_REG {
                e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                e.emit32((insn & !31) | 16);
                e.emit32(encode::and_clear_dic_idc(16, 16));
                e.emit32(encode::str_uoff(
                    16,
                    TLS_REG,
                    if rt == BUDGET_REG {
                        offset_of!(SwcTls, guest_x18)
                    } else {
                        offset_of!(SwcTls, guest_x15)
                    },
                ));
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
            } else if rt != 31 {
                e.emit32(insn);
                e.emit32(encode::and_clear_dic_idc(rt, rt));
            }
            pc = pc.wrapping_add(4);
            continue;
        }

        // 7. ADR / ADRP (with ADRP + ADD Xd, Xd, #imm12 fusion).
        if (insn & 0x1F00_0000) == 0x1000_0000 {
            llsc.observe_non_branch(insn, pc, e.pc(), start_page, Some(&mut df));
            let is_adrp = (insn & 0x8000_0000) != 0;
            let rd = insn & 31;
            let imm21 = ((((insn >> 5) & 0x7_FFFF) as u64) << 2) | (((insn >> 29) & 3) as u64);
            let simm = sext(imm21, 21);
            let mut target = if is_adrp {
                (pc & !0xFFF).wrapping_add((simm << 12) as u64)
            } else {
                pc.wrapping_add(simm as u64)
            };
            if is_adrp
                && rd != BUDGET_REG
                && rd != TLS_REG
                && rd != 31
                && count < SWC_MAX_BLOCK_INSNS
                && ((pc.wrapping_add(4)) & !0xFFF) == (pc & !0xFFF)
            {
                // SAFETY: `pc + 4` is on the same executable page as `pc`.
                let next = unsafe { ptr::read_unaligned(pc.wrapping_add(4) as *const u32) };
                // 64-bit ADD (immediate): sf=1, op=0, S=0, 100010, sh[22] in {0,1}
                if (next & 0xFF80_0000) == 0x9100_0000
                    && (next & 31) == rd
                    && ((next >> 5) & 31) == rd
                {
                    let imm12 = ((next >> 10) & 0xFFF) as u64;
                    let sh = (next >> 22) & 1;
                    target = target.wrapping_add(if sh != 0 { imm12 << 12 } else { imm12 });
                    if !exact_mode {
                        emit_load_lit64(e, ec, rd, target);
                    } else {
                        e.mov_imm64(rd, target);
                    }
                    pc = pc.wrapping_add(8);
                    count += 1;
                    continue;
                }
            }
            if rd == BUDGET_REG || rd == TLS_REG {
                e.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
                if !exact_mode {
                    emit_load_lit64(e, ec, 16, target);
                } else {
                    e.mov_imm64(16, target);
                }
                e.emit32(encode::str_uoff(
                    16,
                    TLS_REG,
                    if rd == BUDGET_REG {
                        offset_of!(SwcTls, guest_x18)
                    } else {
                        offset_of!(SwcTls, guest_x15)
                    },
                ));
                e.emit32(encode::ldr_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
            } else if !exact_mode && rd != 31 {
                emit_load_lit64(e, ec, rd, target);
            } else {
                e.mov_imm64(rd, target);
            }
            pc = pc.wrapping_add(4);
            continue;
        }

        // 8. LDR / LDRSW / PRFM (PC-relative literal).
        if (insn & 0x3B00_0000) == 0x1800_0000 {
            llsc.observe_non_branch(insn, pc, e.pc(), start_page, Some(&mut df));
            emit_ldr_literal(e, ec, insn, pc, exact_mode);
            pc = pc.wrapping_add(4);
            continue;
        }

        // 9. General instructions: fast pre-filter skips `classify_gpr` on ~95% of insns.
        llsc.observe_non_branch(insn, pc, e.pc(), start_page, Some(&mut df));
        if may_touch_15_or_18(insn) {
            let ginfo = classify_gpr(insn);
            let usage = reserved_usage(insn, &ginfo);
            if usage.touches_any() {
                emit_virtualized_insn(g, e, insn, &ginfo, &usage);
            } else {
                e.emit32(insn);
            }
        } else {
            e.emit32(insn);
        }
        pc = pc.wrapping_add(4);
    }

    llsc.flush_unresolved_fwd(&mut df);
    if !terminated {
        emit_direct_edge(g, e, &mut df, pc, opts);
    }

    if !exact_mode {
        emit_deferred_call_launches(g, e, ec, &mut df, opts);
    }
    emit_deferred_stubs(g, ec, &df, exact_mode);

    ((pc.wrapping_sub(orig_pc)) as u32, count as u64, inline_mask)
}

fn translate_block_locked(g: &mut SwcGlobal, orig_pc: u64) -> *mut BlockEntry {
    loop {
        if let Some((existing, _)) = block_map_find(g, orig_pc) {
            return existing;
        }

        // Reserve all table and code-cache capacity BEFORE choosing emission
        // addresses so `block_map_insert` and `page_map_add_block` can never
        // saturate or flush into a new arena mid-translation.
        let need_next_chunk =
            g.hot_pos + 2560 > SWC_HOT_HALF || g.cold_pos + 2560 > SWC_COLD_HALF;
        if g.block_count * 2 >= SWC_BLOCK_MAP_SIZE
            || (g.page_count + 4) * 2 >= SWC_PAGE_MAP_SIZE
            || (g.edge_used as usize) + 64 >= SWC_EDGE_POOL_SIZE
            || (g.pnode_used as usize) + 32 >= SWC_PNODE_POOL_SIZE
            || (need_next_chunk && g.chunk_idx + 1 >= SWC_MAX_CHUNKS)
        {
            flush_cache_locked(g);
        } else if need_next_chunk {
            g.chunk_idx += 1;
            g.hot_pos = 0;
            g.cold_pos = 0;
        }

        let start_gen = g.flush_gen;
        // SAFETY: `chunk_idx < SWC_MAX_CHUNKS`, so `chunk_base..chunk_base + SWC_CHUNK_SIZE` is valid.
        let chunk_base = unsafe { g.code_base.add(g.chunk_idx * SWC_CHUNK_SIZE) };
        let mut e = Emitter {
            base: chunk_base,
            cap: SWC_HOT_HALF,
            pos: (g.hot_pos + 3) & !3,
            dry_run: false,
            target_shadow_pc: 0,
            found_orig_pc: 0,
            cur_orig_pc: orig_pc,
        };
        let mut ec = Emitter {
            // SAFETY: `SWC_HOT_HALF` is the start of the cold region in this 32 KiB chunk.
            base: unsafe { chunk_base.add(SWC_HOT_HALF) },
            cap: SWC_COLD_HALF,
            pos: (g.cold_pos + 3) & !3,
            dry_run: false,
            target_shadow_pc: 0,
            found_orig_pc: 0,
            cur_orig_pc: orig_pc,
        };

        // Check readability BEFORE registering in `block_map` / `page_map` so an
        // unreadable or misaligned PC never poisons `page_has_live_block` or gets
        // cached permanently; emit a recoverable fault stub into `g.fault_entries`.
        let start_page = orig_pc & !0xFFF;
        let readable = if (orig_pc & 3) == 0 && page_has_live_block(g, start_page) {
            true
        } else {
            let mut probe = [0u8; 4];
            (orig_pc & 3) == 0 && safe_copy_from_guest(&mut probe, orig_pc as *const u8).is_ok()
        };
        if !readable {
            let block_start = e.pc();
            e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
            emit_unreadable_pc_stub(&mut e, orig_pc, false);
            let shadow_len = (e.pc().wrapping_sub(block_start)) as usize;
            g.hot_pos = e.pos;
            flush_icache(block_start, shadow_len);
            let slot = g.fault_entry_cursor % g.fault_entries.len();
            g.fault_entry_cursor = g.fault_entry_cursor.wrapping_add(1);
            g.fault_entries[slot] = BlockEntry {
                orig_pc,
                shadow_indirect_pc: block_start,
                orig_len: 4,
                shadow_len: shadow_len as u32,
                incoming_head: 0,
                inline_mask: 0,
            };
            return &raw mut g.fault_entries[slot];
        }

        let block_start = e.pc();
        let cold_start = ec.pc();
        let shadow_indirect_pc = block_start;
        e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
        let shadow_direct_pc = e.pc();

        let (ent, block_idx) = block_map_insert(g, orig_pc);
        let mut pending_leaves = PendingLeaves::new();
        let (orig_len, insns, inline_mask) = translate_body(
            g,
            &mut e,
            &mut ec,
            TranslateOpts {
                orig_pc,
                self_direct_pc: shadow_direct_pc,
                src_block_idx: block_idx,
                exact_mode: false,
                dry_inline_mask: 0,
            },
            &mut pending_leaves,
        );

        let shadow_len = (e.pc().wrapping_sub(block_start)) as usize;
        let cold_len = (ec.pc().wrapping_sub(cold_start)) as usize;
        // SAFETY: `ent` is valid under `global_lock`.
        unsafe {
            (*ent).orig_len = orig_len;
            (*ent).shadow_len = shadow_len as u32;
            (*ent).inline_mask = inline_mask;
        }
        g.hot_pos = e.pos;
        g.cold_pos = ec.pos;

        let first_pg = orig_pc & !0xFFF;
        let last_pg = orig_pc.wrapping_add(orig_len.saturating_sub(1) as u64) & !0xFFF;
        let mut pg = first_pg;
        while pg <= last_pg {
            page_map_add_block(g, pg, block_idx);
            pg = pg.wrapping_add(4096);
        }

        g.blocks_compiled += 1;
        g.insns_translated += insns;

        flush_icache_ranges(block_start, shadow_len, cold_start, cold_len);

        // Publish `shadow_indirect_pc` with Release ONLY after icache flush completes so
        // lock-free readers in `block_map_find_lockfree` never observe half-emitted code.
        // SAFETY: `ent` is valid under `global_lock` and `shadow_indirect_pc` is 8-byte aligned.
        unsafe {
            (&*(&raw const (*ent).shadow_indirect_pc).cast::<AtomicU64>())
                .store(shadow_indirect_pc, Ordering::Release);
        }

        // Ensure every eagerly-inlined leaf is registered in `block_map` with a back-edge
        // so any future invalidation of that leaf cascades to this caller block.
        // If a nested leaf translation triggered a cache flush, restart and re-translate
        // `orig_pc` in the fresh generation instead of returning a wiped entry.
        for &leaf_pc in pending_leaves.pcs.iter().take(pending_leaves.len) {
            let leaf_ent = translate_block_locked(g, leaf_pc);
            if g.flush_gen != start_gen {
                break;
            }
            edge_record(g, leaf_ent, 0, 0, block_idx);
        }
        if g.flush_gen != start_gen {
            continue;
        }
        return ent;
    }
}

fn invalidate_range_locked(g: &mut SwcGlobal, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = start.wrapping_add(len);
    let first_pg = start & !0xFFF;
    let last_pg = end.wrapping_sub(1) & !0xFFF;

    if last_pg.wrapping_sub(first_pg) > 256 * 4096
        || (g.edge_used as usize) + 64 >= SWC_EDGE_POOL_SIZE
        || (g.pnode_used as usize) + 64 >= SWC_PNODE_POOL_SIZE
    {
        let mut overlap = false;
        for i in 0..SWC_BLOCK_MAP_SIZE {
            // SAFETY: `i < SWC_BLOCK_MAP_SIZE`.
            let ent = unsafe { &*g.block_map.add(i) };
            if ent.orig_pc <= SWC_TOMBSTONE || ent.orig_pc == SWC_SIG_RETURN_SENTINEL {
                continue;
            }
            if ent.orig_pc < end && start < ent.orig_pc.wrapping_add(ent.orig_len as u64) {
                overlap = true;
                break;
            }
        }
        if overlap {
            g.invalidations += 1;
            flush_cache_locked(g);
        }
        return;
    }

    let mut wl = [0u32; 1024];
    let mut wl_len = 0usize;

    let mut pg = first_pg;
    while pg <= last_pg {
        if let Some(slot) = page_map_find(g, pg) {
            // SAFETY: `slot` is valid under `global_lock`.
            let mut ni = unsafe { (*slot).head };
            while ni != 0 {
                // SAFETY: `ni < SWC_PNODE_POOL_SIZE`.
                let node = unsafe { *g.pnode_pool.add(ni as usize) };
                // SAFETY: `node.block_idx < SWC_BLOCK_MAP_SIZE`.
                let ent = unsafe { &*g.block_map.add(node.block_idx as usize) };
                if ent.orig_pc > SWC_TOMBSTONE
                    && ent.orig_pc != SWC_SIG_RETURN_SENTINEL
                    && ent.orig_pc < end
                    && start < ent.orig_pc.wrapping_add(ent.orig_len as u64)
                {
                    if wl_len >= wl.len() {
                        g.invalidations += 1;
                        flush_cache_locked(g);
                        return;
                    }
                    wl[wl_len] = node.block_idx;
                    wl_len += 1;
                }
                ni = node.next;
            }
        }
        pg = pg.wrapping_add(4096);
    }

    if wl_len == 0 {
        return;
    }
    g.invalidations += 1;
    inv_seq_begin(g);

    let mut i = 0usize;
    while i < wl_len {
        let bidx = wl[i];
        i += 1;
        // SAFETY: `bidx < SWC_BLOCK_MAP_SIZE`.
        let ent = unsafe { &mut *g.block_map.add(bidx as usize) };
        if ent.orig_pc <= SWC_TOMBSTONE || ent.orig_pc == SWC_SIG_RETURN_SENTINEL {
            continue;
        }
        let old_pc = ent.orig_pc;
        let old_len = ent.orig_len as u64;
        let old_sh_lo = ent.shadow_indirect_pc;
        let old_sh_hi = old_sh_lo.wrapping_add(ent.shadow_len as u64);
        let mut ei = ent.incoming_head;
        // SAFETY: Atomic Release stores prevent tearing for concurrent lock-free readers.
        unsafe {
            (&*(&raw const ent.shadow_indirect_pc).cast::<AtomicU64>()).store(0, Ordering::Release);
            (&*(&raw const ent.orig_pc).cast::<AtomicU64>()).store(SWC_TOMBSTONE, Ordering::Release);
        }
        ent.incoming_head = 0;

        // Patch `old_sh_lo` (`shadow_indirect_pc`, which is `ldr x17, [x15, #40]`) to branch
        // to an on-demand retranslation stub so any concurrent per-thread Way-0 promotion
        // referencing `old_sh_lo` can never execute stale code.
        if g.cold_pos + 64 > SWC_COLD_HALF {
            g.chunk_idx += 1;
            g.hot_pos = 0;
            g.cold_pos = 0;
            if g.chunk_idx >= SWC_MAX_CHUNKS {
                flush_cache_locked(g);
                inv_seq_end(g);
                return;
            }
        }
        // SAFETY: `g.chunk_idx < SWC_MAX_CHUNKS` and `SWC_HOT_HALF` is the cold region.
        let stub_chunk = unsafe { g.code_base.add(g.chunk_idx * SWC_CHUNK_SIZE + SWC_HOT_HALF) };
        let mut se = Emitter {
            base: stub_chunk,
            cap: SWC_COLD_HALF,
            pos: (g.cold_pos + 3) & !3,
            dry_run: false,
            target_shadow_pc: 0,
            found_orig_pc: 0,
            cur_orig_pc: old_pc,
        };
        let inv_stub_pc = se.pc();
        se.emit32(encode::str_uoff(16, TLS_REG, offset_of!(SwcTls, scratch)));
        se.emit32(encode::str_uoff(SCR2, TLS_REG, offset_of!(SwcTls, scratch) + 16));
        se.mov_imm64(16, old_pc);
        se.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, ind_miss_fn)));
        se.emit32(encode::br(SCR2));
        let inv_stub_len = (se.pc().wrapping_sub(inv_stub_pc)) as usize;
        g.cold_pos = se.pos;
        flush_icache(inv_stub_pc, inv_stub_len);
        if let Some(b_inv) =
            patch_branch_insn(encode::b(0), inv_stub_pc.wrapping_sub(old_sh_lo) as i64)
        {
            // SAFETY: `old_sh_lo` is an aligned 4-byte instruction inside the RWX code cache.
            unsafe {
                (&*(old_sh_lo as *const AtomicU32)).store(b_inv, Ordering::Release);
            }
            flush_icache(old_sh_lo, 4);
        }

        while ei != 0 {
            // SAFETY: `ei < SWC_EDGE_POOL_SIZE`.
            let ed = unsafe { *g.edge_pool.add(ei as usize) };
            if ed.unchained_insn != 0 {
                // SAFETY: `ed.patch_site` is an aligned 4-byte instruction inside the RWX cache.
                unsafe {
                    (&*(ed.patch_site as *const AtomicU32))
                        .store(ed.unchained_insn, Ordering::Release);
                }
                flush_icache(ed.patch_site, 4);
            } else if ed.src_block_idx != bidx {
                if wl_len >= wl.len() {
                    flush_cache_locked(g);
                    inv_seq_end(g);
                    return;
                }
                wl[wl_len] = ed.src_block_idx;
                wl_len += 1;
            }
            ei = ed.next;
        }

        let bucket_base = ind_hash_pc(old_pc) * SWC_IND_WAYS;
        let mut t = g.tls_head;
        while !t.is_null() {
            // SAFETY: `t` is valid; atomic 0 on `orig_pc` prevents tearing across all 4 ways.
            unsafe {
                for w in 0..SWC_IND_WAYS {
                    let slot = (*t).ind_entries.add(bucket_base + w);
                    let ap = &*(&raw const (*slot).orig_pc).cast::<AtomicU64>();
                    if ap.load(Ordering::Relaxed) == old_pc {
                        ap.store(0, Ordering::Release);
                    }
                }
                t = (*t).next_tls;
            }
        }
        clear_all_ras_matching(
            g,
            false,
            old_pc,
            old_pc.wrapping_add(old_len),
            old_sh_lo,
            old_sh_hi,
        );
    }
    inv_seq_end(g);
}

fn map_shadow_to_orig_pc(g: &mut SwcGlobal, shadow_pc: u64) -> u64 {
    for fe in &g.fault_entries {
        if fe.shadow_indirect_pc != 0
            && shadow_pc >= fe.shadow_indirect_pc
            && shadow_pc < fe.shadow_indirect_pc.wrapping_add(fe.shadow_len as u64)
        {
            return fe.orig_pc;
        }
    }
    for i in 0..SWC_BLOCK_MAP_SIZE {
        // SAFETY: `i < SWC_BLOCK_MAP_SIZE`.
        let ent = unsafe { *g.block_map.add(i) };
        if ent.orig_pc <= SWC_TOMBSTONE || ent.orig_pc == SWC_SIG_RETURN_SENTINEL {
            continue;
        }
        if shadow_pc >= ent.shadow_indirect_pc
            && shadow_pc < ent.shadow_indirect_pc.wrapping_add(ent.shadow_len as u64)
        {
            let mut e = Emitter {
                base: g.code_base,
                cap: g.code_cap,
                pos: (ent.shadow_indirect_pc.wrapping_sub(g.code_base as u64)) as usize,
                dry_run: true,
                target_shadow_pc: shadow_pc,
                found_orig_pc: ent.orig_pc,
                cur_orig_pc: ent.orig_pc,
            };
            let mut ec = Emitter {
                base: g.code_base,
                cap: g.code_cap,
                pos: 0,
                dry_run: true,
                target_shadow_pc: 0,
                found_orig_pc: 0,
                cur_orig_pc: ent.orig_pc,
            };
            e.emit32(encode::nop()); // indirect prologue
            let mut no_leaves = PendingLeaves::new();
            let _ = translate_body(
                g,
                &mut e,
                &mut ec,
                TranslateOpts {
                    orig_pc: ent.orig_pc,
                    self_direct_pc: ent.shadow_direct_pc(),
                    src_block_idx: 0,
                    exact_mode: false,
                    dry_inline_mask: ent.inline_mask,
                },
                &mut no_leaves,
            );
            return e.found_orig_pc;
        }
    }
    let mut t = g.tls_head;
    while !t.is_null() {
        // SAFETY: `tls_head` list is valid under `global_lock`.
        let eb = unsafe { (*t).exact_buf };
        if !eb.is_null() {
            let eb_lo = eb as u64;
            let eb_hi = eb_lo.wrapping_add(SWC_EXACT_BUF_SIZE as u64);
            if shadow_pc >= eb_lo && shadow_pc < eb_hi {
                // SAFETY: `t` is valid.
                let orig = unsafe { (*t).exact_orig_pc };
                let mut e = Emitter {
                    base: eb,
                    cap: SWC_EXACT_HOT_HALF,
                    pos: 0,
                    dry_run: true,
                    target_shadow_pc: shadow_pc,
                    found_orig_pc: orig,
                    cur_orig_pc: orig,
                };
                let mut ec = Emitter {
                    // SAFETY: `SWC_EXACT_HOT_HALF` is within `exact_buf`.
                    base: unsafe { eb.add(SWC_EXACT_HOT_HALF) },
                    cap: SWC_EXACT_HOT_HALF,
                    pos: 0,
                    dry_run: true,
                    target_shadow_pc: 0,
                    found_orig_pc: 0,
                    cur_orig_pc: orig,
                };
                e.emit32(encode::nop());
                let mut no_leaves = PendingLeaves::new();
                let _ = translate_body(
                    g,
                    &mut e,
                    &mut ec,
                    TranslateOpts {
                        orig_pc: orig,
                        self_direct_pc: 0,
                        src_block_idx: 0,
                        exact_mode: true,
                        dry_inline_mask: 0,
                    },
                    &mut no_leaves,
                );
                return e.found_orig_pc;
            }
        }
        // SAFETY: `t` is valid.
        t = unsafe { (*t).next_tls };
    }
    shadow_pc
}

/* ---------- TLS allocation & stats ---------- */

fn alloc_anon_rw(len: usize) -> *mut u8 {
    // SAFETY: Anonymous private mapping cannot overwrite active runtime memory.
    let r = unsafe {
        linux_sys::mmap(
            0,
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        )
    };
    if linux_sys::is_err(r) {
        linux_sys::write_stderr(b"falsim-swcount: mmap failed\n");
        linux_sys::exit_group(121);
    }
    r as *mut u8
}

fn free_tls_allocs(tls_ptr: *mut SwcTls) {
    if tls_ptr.is_null() {
        return;
    }
    // SAFETY: `tls_ptr` was allocated by `alloc_tls` and is no longer referenced by any live thread.
    unsafe {
        if !(*tls_ptr).exact_buf.is_null() {
            let _ = linux_sys::munmap((*tls_ptr).exact_buf as u64, SWC_EXACT_BUF_SIZE);
        }
        if !(*tls_ptr).ras_buf.is_null() {
            let _ = linux_sys::munmap((*tls_ptr).ras_buf as u64, SWC_RAS_BYTES);
        }
        if !(*tls_ptr).dbi_stack_base.is_null() {
            let _ = linux_sys::munmap((*tls_ptr).dbi_stack_base as u64, SWC_DBI_STACK_SIZE);
        }
        let ind_bytes = SWC_IND_SIZE * size_of::<IndEntry>();
        let _ = linux_sys::munmap(tls_ptr as u64, 4096 + ind_bytes);
    }
}

/// Drain `g.retired_tls_head` once no signal handler is traversing `tls_head`.
/// Because every node on `retired_tls_head` was unlinked from `tls_head` BEFORE
/// `fence(SeqCst)`, observing `sig_readers == 0` proves no reader can reach any
/// node in the retired list.
fn drain_retired_tls_locked(g: &mut SwcGlobal) {
    if g.retired_tls_head.is_null() {
        return;
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    if g.sig_readers.load(Ordering::SeqCst) != 0 {
        return;
    }
    let mut cur = g.retired_tls_head;
    g.retired_tls_head = ptr::null_mut();
    while !cur.is_null() {
        // SAFETY: `cur` is unreachable by all signal readers and owned exclusively here.
        let next = unsafe { (*cur).retired_next };
        free_tls_allocs(cur);
        cur = next;
    }
}

/// Reclaim any exited threads whose kernel TID has disappeared (`ESRCH`),
/// keeping the `tls_head` list bounded under repeated thread create/join.
/// Unlinks dead nodes first into `retired_tls_head` (leaving `next_tls` intact
/// for in-flight signal readers), then frees them only after a SeqCst quiescent
/// check (`sig_readers == 0`).
fn reclaim_dead_tls_locked(g: &mut SwcGlobal) {
    let mut prev: *mut SwcTls = ptr::null_mut();
    let mut cur = load_tls_head_atomic(g);
    while !cur.is_null() {
        let next = load_next_tls_atomic(cur);
        // SAFETY: `cur` is in `g.tls_head` under `global_lock`.
        let is_exited = unsafe { (*cur).exited.load(Ordering::Acquire) } != 0;
        if is_exited {
            // SAFETY: `cur` is valid.
            let (tid, tgid) = unsafe {
                (
                    (*cur).tid.load(Ordering::Acquire),
                    (*cur).tgid.load(Ordering::Acquire),
                )
            };
            let gone = tid <= 0 || tgid <= 0 || linux_sys::tgkill(tgid, tid, 0) == ESRCH;
            if gone {
                if prev.is_null() {
                    store_tls_head_atomic(g, next);
                } else {
                    store_next_tls_atomic(prev, next);
                }
                if g.mode != Mode::DbiOnly {
                    // SAFETY: `cur` is dead and unlinked; preserve its retired subtotal for stats.
                    let subtotal = unsafe {
                        let b = (*cur).budget;
                        let ret = (*cur).total_retired;
                        let sb = (*cur).slice_budget;
                        let in_ex = (*cur).in_exact;
                        let rem = if in_ex != 0 { b } else { b + SWC_BUDGET_BIAS };
                        ret.wrapping_add((sb as i64 - rem).max(0) as u64)
                    };
                    g.reclaimed_retired.fetch_add(subtotal, Ordering::Relaxed);
                }
                // Push onto `retired_tls_head` using `retired_next` without touching
                // `(*cur).next_tls`, so any concurrent signal reader already on `cur`
                // can still traverse safely.
                // SAFETY: `cur` is owned by `global_lock` and not yet on `retired_tls_head`.
                unsafe {
                    (*cur).retired_next = g.retired_tls_head;
                }
                g.retired_tls_head = cur;
                cur = next;
                continue;
            }
        }
        prev = cur;
        cur = next;
    }
    drain_retired_tls_locked(g);
}

fn unlink_and_free_tls(g_ptr: *mut SwcGlobal, caller_tls: *mut SwcTls, target: *mut SwcTls) {
    let caller_tid = if caller_tls.is_null() {
        0
    } else {
        // SAFETY: `caller_tls` is valid.
        unsafe { (*caller_tls).tid.load(Ordering::Acquire) }
    };
    let saved_mask = global_lock_masked(g_ptr, caller_tid);
    {
        // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
        let g = unsafe { &mut *g_ptr };
        let mut prev: *mut SwcTls = ptr::null_mut();
        let mut cur = load_tls_head_atomic(g);
        while !cur.is_null() {
            let next = load_next_tls_atomic(cur);
            if cur == target {
                if prev.is_null() {
                    store_tls_head_atomic(g, next);
                } else {
                    store_next_tls_atomic(prev, next);
                }
                // SAFETY: `target` is unlinked from `tls_head`; defer unmap until quiescent.
                unsafe {
                    (*target).retired_next = g.retired_tls_head;
                }
                g.retired_tls_head = target;
                break;
            }
            prev = cur;
            cur = next;
        }
        drain_retired_tls_locked(g);
    }
    global_unlock_masked(g_ptr, saved_mask);
    if !caller_tls.is_null() {
        // SAFETY: `g_ptr` and `caller_tls` are valid; lock is not held.
        unsafe { sync_shared_branches(&*g_ptr, &mut *caller_tls, None, BudgetTarget::FastCache) };
    }
}

fn alloc_tls(g_ptr: *mut SwcGlobal, caller_tls: *mut SwcTls, link_now: bool) -> *mut SwcTls {
    // SAFETY: `g_ptr` is valid for process lifetime; read immutable/atomic setup fields
    // before acquiring the mutable lock scope.
    let (shared_page, preempt_every, mode, page_bitmap) = unsafe {
        let g_ref = &*g_ptr;
        (g_ref.shared_page, g_ref.preempt_every, g_ref.mode, g_ref.page_bitmap)
    };
    // Allocate SwcTls (4096B) + per-thread ind_entries contiguously so `ind_entries`
    // is ALWAYS at `x15 + 4096`.
    let ind_bytes = SWC_IND_SIZE * size_of::<IndEntry>();
    let block = alloc_anon_rw(4096 + ind_bytes);
    let tls_ptr = block.cast::<SwcTls>();
    // SAFETY: `block` was allocated with `4096 + ind_bytes` bytes.
    let ind = unsafe { block.add(4096) }.cast::<IndEntry>();
    let stk = alloc_anon_rw(SWC_DBI_STACK_SIZE);
    let ras = alloc_anon_rw(SWC_RAS_BYTES).cast::<IndEntry>();

    let initial = if !shared_page.is_null() {
        // SAFETY: `shared_page` is valid for process lifetime when non-null.
        let (ret, tgt) = unsafe {
            (
                (*shared_page).retired_branches.load(Ordering::Acquire),
                (*shared_page).target_branches.load(Ordering::Acquire),
            )
        };
        tgt.saturating_sub(ret).clamp(1, SWC_SHARED_POLL_SLICE)
    } else if preempt_every > 0 {
        preempt_every
    } else {
        SWC_UNLIMITED_BUDGET as u64
    };
    let init_hw_budget = if mode == Mode::DbiOnly {
        initial as i64
    } else {
        (initial as i64) - SWC_BUDGET_BIAS
    };

    // SAFETY: `tls_ptr` is a freshly mmap'd 4096-byte page (> size_of::<SwcTls>()).
    unsafe {
        ptr::write_bytes(tls_ptr, 0, 1);
        (*tls_ptr).budget = init_hw_budget;
        (*tls_ptr).slice_budget = initial;
        (*tls_ptr).indirect_table = ind as u64;
        (*tls_ptr).dbi_stack_base = stk;
        (*tls_ptr).dbi_stack_top = ((stk as u64).wrapping_add(SWC_DBI_STACK_SIZE as u64)) & !15;
        (*tls_ptr).chain_miss_fn = trampolines::swc_asm_chain_miss as *const () as usize as u64;
        (*tls_ptr).ind_miss_fn = trampolines::swc_asm_indirect_miss as *const () as usize as u64;
        (*tls_ptr).preempt_fn = trampolines::swc_asm_preempt as *const () as usize as u64;
        (*tls_ptr).svc_fn = trampolines::swc_asm_svc as *const () as usize as u64;
        (*tls_ptr).ic_ivau_fn = trampolines::swc_asm_ic_ivau as *const () as usize as u64;
        (*tls_ptr).ras_ptr = ras as u64;
        (*tls_ptr).global = g_ptr;
        (*tls_ptr).page_bitmap = page_bitmap as u64;
        (*tls_ptr).ind_entries = ind;
        (*tls_ptr).ras_buf = ras;
        (*tls_ptr).ic_fill_fn = trampolines::swc_asm_ic_fill as *const () as usize as u64;
        (*tls_ptr).exact_step_fn = trampolines::swc_asm_exact_step as *const () as usize as u64;
    }

    if link_now {
        let caller_tid = if caller_tls.is_null() {
            0
        } else {
            // SAFETY: `caller_tls` is valid.
            unsafe { (*caller_tls).tid.load(Ordering::Acquire) }
        };
        let saved_mask = global_lock_masked(g_ptr, caller_tid);
        {
            // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
            let g = unsafe { &mut *g_ptr };
            reclaim_dead_tls_locked(g);
            let old_head = load_tls_head_atomic(g);
            store_next_tls_atomic(tls_ptr, old_head);
            store_tls_head_atomic(g, tls_ptr);
        }
        global_unlock_masked(g_ptr, saved_mask);
        if !caller_tls.is_null() {
            // SAFETY: `g_ptr` and `caller_tls` are valid; lock is not held.
            unsafe {
                sync_shared_branches(&*g_ptr, &mut *caller_tls, None, BudgetTarget::FastCache);
            }
        }
    }
    tls_ptr
}

fn print_stats_summary(g: &SwcGlobal) {
    if !g.print_stats {
        return;
    }
    let end_ts = linux_sys::clock_gettime(CLOCK_MONOTONIC);
    let mut elapsed_us = (end_ts.tv_sec - g.start_ts.tv_sec) * 1_000_000
        + (end_ts.tv_nsec - g.start_ts.tv_nsec) / 1_000;
    if elapsed_us < 0 {
        elapsed_us = 0;
    }

    let mut total_branches = g.reclaimed_retired.load(Ordering::Relaxed);
    if g.mode != Mode::DbiOnly {
        let mut t = load_tls_head_atomic(g);
        while !t.is_null() {
            // SAFETY: `t` is valid for process lifetime; relaxed reads aggregate counts at exit.
            unsafe {
                let b = (&*(&raw const (*t).budget).cast::<AtomicI64>()).load(Ordering::Relaxed);
                let ret =
                    (&*(&raw const (*t).total_retired).cast::<AtomicU64>()).load(Ordering::Relaxed);
                let sb =
                    (&*(&raw const (*t).slice_budget).cast::<AtomicU64>()).load(Ordering::Relaxed);
                let in_ex =
                    (&*(&raw const (*t).in_exact).cast::<AtomicU32>()).load(Ordering::Relaxed);
                let rem = if in_ex != 0 { b } else { b + SWC_BUDGET_BIAS };
                total_branches =
                    total_branches.wrapping_add(ret.wrapping_add((sb as i64 - rem).max(0) as u64));
                t = load_next_tls_atomic(t);
            }
        }
    }

    linux_sys::write_stderr(b"[swc] mode=");
    match g.mode {
        Mode::DbiOnly => linux_sys::write_stderr(b"dbi_only"),
        Mode::Backedge => linux_sys::write_stderr(b"backedge"),
        Mode::EveryCond => linux_sys::write_stderr(b"cond"),
    }
    linux_sys::write_stderr(b" elapsed_ms=");
    linux_sys::write_stderr_u64((elapsed_us / 1000) as u64);
    linux_sys::write_stderr(b" branches=");
    linux_sys::write_stderr_u64(total_branches);
    linux_sys::write_stderr(b" blocks=");
    linux_sys::write_stderr_u64(g.blocks_compiled);
    linux_sys::write_stderr(b" ind_miss=");
    linux_sys::write_stderr_u64(g.indirect_misses.load(Ordering::Relaxed));
    linux_sys::write_stderr(b" ch_miss=");
    linux_sys::write_stderr_u64(g.chain_misses);
    linux_sys::write_stderr(b" x18_15=");
    linux_sys::write_stderr_u64(g.x18_15_rewrites);
    linux_sys::write_stderr(b" syscalls=");
    linux_sys::write_stderr_u64(g.syscalls.load(Ordering::Relaxed));
    linux_sys::write_stderr(b" threads=");
    linux_sys::write_stderr_u64(g.threads_created);
    linux_sys::write_stderr(b" ic_ivau=");
    linux_sys::write_stderr_u64(g.ic_ivau_calls.load(Ordering::Relaxed));
    linux_sys::write_stderr(b" inv=");
    linux_sys::write_stderr_u64(g.invalidations);
    linux_sys::write_stderr(b" sigs=");
    linux_sys::write_stderr_u64(g.signals_delivered.load(Ordering::Relaxed));
    linux_sys::write_stderr(b" preempts=");
    linux_sys::write_stderr_u64(g.preemptions.load(Ordering::Relaxed));
    if g.stats_detail {
        let frq = read_cntfrq().max(1);
        let to_us = |ticks: u64| ticks.saturating_mul(1_000_000) / frq;
        linux_sys::write_stderr(b" chunks=");
        linux_sys::write_stderr_u64((g.chunk_idx + 1) as u64);
        linux_sys::write_stderr(b" leaves=");
        linux_sys::write_stderr_u64(g.leaves_inlined);
        linux_sys::write_stderr(b"/");
        linux_sys::write_stderr_u64(g.eager_leaves);
        linux_sys::write_stderr(b" oor=");
        linux_sys::write_stderr_u64(g.oor_chains);
        linux_sys::write_stderr(b" ch_us=");
        linux_sys::write_stderr_u64(to_us(g.slow_chain_ticks.load(Ordering::Relaxed)));
        linux_sys::write_stderr(b" ind_us=");
        linux_sys::write_stderr_u64(to_us(g.slow_ind_ticks.load(Ordering::Relaxed)));
        linux_sys::write_stderr(b" ic_us=");
        linux_sys::write_stderr_u64(to_us(g.slow_ic_ticks.load(Ordering::Relaxed)));
    }
    linux_sys::write_stderr(b"\n");
}

/* ---------- Signal handler trampoline ---------- */

fn pc_in_shadow_arenas(gp: *const SwcGlobal, pc: u64) -> bool {
    // SAFETY: `code_base`/`code_cap` and `old_arenas[..n]` are read atomically or
    // monotonically published before `old_arena_count`.
    unsafe {
        let code_lo = (&*(&raw const (*gp).code_base).cast::<AtomicU64>()).load(Ordering::Acquire);
        let code_cap = (&*(&raw const (*gp).code_cap).cast::<AtomicU64>()).load(Ordering::Acquire);
        if pc >= code_lo && pc < code_lo.wrapping_add(code_cap) {
            return true;
        }
        let n_old = (*gp).old_arena_count.load(Ordering::Acquire) as usize;
        for i in 0..n_old.min(SWC_MAX_OLD_ARENAS) {
            let arena = (*gp).old_arenas[i];
            if pc >= arena.base && pc < arena.base.wrapping_add(arena.cap as u64) {
                return true;
            }
        }
    }
    false
}

extern "C" fn swc_signal_handler(sig: i32, info: *mut u8, uctx_raw: *mut u8) {
    let gp = GLOBAL_PTR.load(Ordering::Acquire) as *mut SwcGlobal;
    if gp.is_null() || sig <= 0 || sig > 64 {
        return;
    }
    // Pin `sig_readers > 0` across TLS traversal and the guest handler frame so
    // neither `reclaim_dead_tls_locked` nor `flush_cache_locked` can free live
    // TLS nodes or overwrite active code-cache arenas while this signal is active.
    let _sig_guard = SigReaderGuard::enter(gp);

    // SAFETY: Linux kernel provides a valid `UContext` for `SA_SIGINFO` handlers.
    let uc = unsafe { &mut *uctx_raw.cast::<UContext>() };
    let pc = uc.uc_mcontext.pc;

    let mut in_exact_buf = false;
    let mut in_shadow = pc_in_shadow_arenas(gp, pc);
    if !in_shadow {
        let mut t = load_tls_head_atomic(gp);
        while !t.is_null() {
            // SAFETY: `t` stays live while `_sig_guard` holds `sig_readers > 0`.
            let eb = unsafe {
                (&*(&raw const (*t).exact_buf).cast::<AtomicU64>()).load(Ordering::Acquire)
            };
            if eb != 0 && pc >= eb && pc < eb.wrapping_add(SWC_EXACT_BUF_SIZE as u64) {
                in_exact_buf = true;
                in_shadow = true;
                break;
            }
            t = load_next_tls_atomic(t);
        }
    }

    let sig_sp: u64;
    // SAFETY: Reading current stack pointer is always safe.
    unsafe {
        asm!("mov {}, sp", out(reg) sig_sp, options(nomem, nostack));
    }

    let cur_tid = if in_shadow {
        let tp = uc.uc_mcontext.regs[15] as *mut SwcTls;
        // SAFETY: `x15` holds this thread's valid `*mut SwcTls` inside shadow code.
        unsafe { (*tp).tid.load(Ordering::Acquire) }
    } else {
        linux_sys::gettid()
    };

    // If a synchronous fault occurred while this thread already holds the
    // translator lock (which masks async signals), fail closed to `SIG_DFL`
    // rather than self-deadlocking on `lock_owner`.
    // SAFETY: `lock_owner` is an `AtomicI32` inside process-lifetime `SwcGlobal`.
    let owner = unsafe { (*gp).lock_owner.load(Ordering::Acquire) };
    if cur_tid > 0 && owner == cur_tid {
        let dfl = KernelSigaction {
            sa_handler: SIG_DFL,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        };
        // SAFETY: Restoring kernel default disposition on fatal internal fault.
        unsafe {
            let _ = linux_sys::rt_sigaction(sig, &raw const dfl, ptr::null_mut(), 8);
        }
        return;
    }

    let tls_ptr = if in_shadow {
        let tp = uc.uc_mcontext.regs[15] as *mut SwcTls;
        // SAFETY: `x15` holds this thread's valid `*mut SwcTls` inside shadow code.
        unsafe {
            (*tp).budget = uc.uc_mcontext.regs[18] as i64;
            if in_exact_buf && (*tp).in_exact != 0 {
                (*tp).budget -= SWC_BUDGET_BIAS;
                (*tp).in_exact = 0;
            }
        }
        tp
    } else {
        // Identify the interrupted thread by kernel TID (works even on SA_ONSTACK),
        // falling back to DBI stack range match and then `tls_head`.
        let mut found = ptr::null_mut();
        let mut t = load_tls_head_atomic(gp);
        while !t.is_null() {
            // SAFETY: `t` stays live while `_sig_guard` holds `sig_readers > 0`.
            if unsafe { (*t).tid.load(Ordering::Acquire) } == cur_tid {
                found = t;
                break;
            }
            t = load_next_tls_atomic(t);
        }
        if found.is_null() {
            let mut t2 = load_tls_head_atomic(gp);
            while !t2.is_null() {
                // SAFETY: `t2` stays live while `_sig_guard` holds `sig_readers > 0`.
                let lo = unsafe { (*t2).dbi_stack_base as u64 };
                let hi = lo.wrapping_add(SWC_DBI_STACK_SIZE as u64);
                let uc_sp = uc.uc_mcontext.sp;
                if (sig_sp >= lo && sig_sp <= hi) || (uc_sp >= lo && uc_sp <= hi) {
                    found = t2;
                    break;
                }
                t2 = load_next_tls_atomic(t2);
            }
        }
        if found.is_null() {
            load_tls_head_atomic(gp)
        } else {
            found
        }
    };

    let (guest_sa, orig_pc, handler_direct) = {
        let saved_mask = global_lock_masked(gp, cur_tid);
        let result = {
            // SAFETY: Holding `global_lock` grants exclusive access to `gp`.
            let g = unsafe { &mut *gp };
            let sa = g.guest_sa[sig as usize];
            if sa.sa_handler == SIG_DFL || sa.sa_handler == SIG_IGN {
                (sa, pc, 0u64)
            } else {
                // Mirror Linux `SA_RESETHAND` one-shot semantics in `guest_sa`.
                if (sa.sa_flags & SA_RESETHAND) != 0 {
                    g.guest_sa[sig as usize].sa_handler = SIG_DFL;
                    g.guest_sa[sig as usize].sa_flags &= !SA_RESETHAND;
                }
                let mapped_orig = if in_shadow {
                    map_shadow_to_orig_pc(g, pc)
                } else {
                    pc
                };
                let handler_ent = translate_block_locked(g, sa.sa_handler);
                // SAFETY: `handler_ent` is valid under `global_lock`.
                let h_direct = unsafe { (*handler_ent).shadow_direct_pc() };
                (sa, mapped_orig, h_direct)
            }
        };
        global_unlock_masked(gp, saved_mask);
        result
    };

    if guest_sa.sa_handler == SIG_DFL || guest_sa.sa_handler == SIG_IGN {
        return;
    }

    // SAFETY: `signals_delivered` is an `AtomicU64` inside process-lifetime `SwcGlobal`.
    unsafe {
        (*gp).signals_delivered.fetch_add(1, Ordering::Relaxed);
    }

    let saved_hw_x18 = uc.uc_mcontext.regs[18];
    let saved_hw_x15 = uc.uc_mcontext.regs[15];
    if in_shadow {
        uc.uc_mcontext.pc = orig_pc;
        // SAFETY: `tls_ptr` is valid for this thread.
        unsafe {
            uc.uc_mcontext.regs[18] = (*tls_ptr).guest_x18;
            uc.uc_mcontext.regs[15] = (*tls_ptr).guest_x15;
            sync_shared_branches(&*gp, &mut *tls_ptr, None, BudgetTarget::FastCache);
        }
    }

    // Preserve `dbi_stack_top`, signal-trampoline slots, per-thread scratch slots,
    // `guest_x15`/`guest_x18` (for non-shadow interrupts), `exact_buf` (isolated per
    // signal nesting frame!), and branch accounting so a signal arriving anywhere in
    // runtime code never corrupts guest registers, double-charges, or restores a
    // spent budget.
    // SAFETY: `tls_ptr` is valid for this thread's lifetime.
    let (
        saved_dbi_top,
        saved_sig_host_sp,
        saved_sig_callee,
        saved_scratch,
        saved_scratch_x12,
        saved_scratch_x11,
        saved_scratch_extra,
        saved_guest_sp,
        saved_guest_x18,
        saved_guest_x15,
        saved_in_exact,
        saved_exact_buf,
        saved_exact_orig_pc,
        saved_exact_len,
        saved_slice_budget,
        has_shared_page,
        guest_sig_sp,
    ) = unsafe {
        let dbi_lo = (*tls_ptr).dbi_stack_base as u64;
        let dbi_top = (*tls_ptr).dbi_stack_top;
        let uc_sp = uc.uc_mcontext.sp;
        let sig_on_dbi = sig_sp >= dbi_lo && sig_sp <= dbi_top;
        let uc_on_dbi = !in_shadow && uc_sp >= dbi_lo && uc_sp <= dbi_top;
        if sig_on_dbi || uc_on_dbi {
            let lowest = if sig_on_dbi && uc_on_dbi {
                sig_sp.min(uc_sp)
            } else if sig_on_dbi {
                sig_sp
            } else {
                uc_sp
            };
            (*tls_ptr).dbi_stack_top = lowest.wrapping_sub(256) & !15;
        }
        let gsp = if sig_on_dbi {
            if (*tls_ptr).guest_sp_save != 0 {
                (*tls_ptr).guest_sp_save.wrapping_sub(256) & !15
            } else {
                (*tls_ptr).dbi_stack_top.wrapping_sub(256) & !15
            }
        } else {
            sig_sp.wrapping_sub(256) & !15
        };
        let shared_active = !(*gp).shared_page.is_null();
        let state = (
            dbi_top,
            (*tls_ptr).sig_ret_host_sp,
            (*tls_ptr).sig_ret_callee,
            (*tls_ptr).scratch,
            (*tls_ptr).scratch_x12,
            (*tls_ptr).scratch_x11,
            (*tls_ptr).scratch_extra,
            (*tls_ptr).guest_sp_save,
            (*tls_ptr).guest_x18,
            (*tls_ptr).guest_x15,
            (*tls_ptr).in_exact,
            (*tls_ptr).exact_buf,
            (*tls_ptr).exact_orig_pc,
            (*tls_ptr).exact_len,
            (*tls_ptr).slice_budget,
            shared_active,
            gsp,
        );
        // Isolate `exact_buf` across nested signal handlers: give the handler
        // its own fresh `exact_buf` on demand so the suspended frame's bytes
        // stay untouched and resume at the exact interrupted instruction offset.
        (&*(&raw const (*tls_ptr).exact_buf).cast::<AtomicU64>()).store(0, Ordering::Release);
        (*tls_ptr).exact_orig_pc = 0;
        (*tls_ptr).exact_len = 0;
        if !in_shadow {
            if shared_active {
                // Publish all outer uncharged branches BEFORE running the handler so
                // the handler's slice reflects the true remaining shared allowance.
                let _ = retire_local_delta(&*gp, &mut *tls_ptr);
                arm_fresh_slice(&*gp, &mut *tls_ptr, BudgetTarget::FastCache);
            } else if (*tls_ptr).in_exact != 0 {
                (*tls_ptr).in_exact = 0;
                (*tls_ptr).budget -= SWC_BUDGET_BIAS;
            }
        }
        state
    };

    // SAFETY: `handler_direct` is translated code and `tls_ptr` is valid.
    unsafe {
        trampolines::swc_asm_enter_sig_handler(
            tls_ptr,
            handler_direct,
            sig as u64,
            info as u64,
            uctx_raw as u64,
            guest_sig_sp,
        );
        let nested_eb = (*tls_ptr).exact_buf;
        (&*(&raw const (*tls_ptr).exact_buf).cast::<AtomicU64>())
            .store(saved_exact_buf as u64, Ordering::Release);
        (*tls_ptr).exact_orig_pc = saved_exact_orig_pc;
        (*tls_ptr).exact_len = saved_exact_len;
        if !nested_eb.is_null() {
            let _ = linux_sys::munmap(nested_eb as u64, SWC_EXACT_BUF_SIZE);
        }
        (*tls_ptr).dbi_stack_top = saved_dbi_top;
        (*tls_ptr).sig_ret_host_sp = saved_sig_host_sp;
        (*tls_ptr).sig_ret_callee = saved_sig_callee;
        (*tls_ptr).scratch = saved_scratch;
        (*tls_ptr).scratch_x12 = saved_scratch_x12;
        (*tls_ptr).scratch_x11 = saved_scratch_x11;
        (*tls_ptr).scratch_extra = saved_scratch_extra;
        (*tls_ptr).guest_sp_save = saved_guest_sp;
    }

    if in_shadow {
        // SAFETY: `tls_ptr` is valid.
        unsafe {
            (*tls_ptr).guest_x18 = uc.uc_mcontext.regs[18];
            (*tls_ptr).guest_x15 = uc.uc_mcontext.regs[15];
        }
        if uc.uc_mcontext.pc != orig_pc {
            let saved_mask = global_lock_masked(gp, cur_tid);
            let redir_direct = {
                // SAFETY: Holding `global_lock` grants exclusive access to `gp`.
                let g = unsafe { &mut *gp };
                let redir = translate_block_locked(g, uc.uc_mcontext.pc);
                // SAFETY: `redir` is valid under `global_lock`.
                unsafe { (*redir).shadow_direct_pc() }
            };
            global_unlock_masked(gp, saved_mask);
            // SAFETY: Lock is not held.
            unsafe {
                sync_shared_branches(&*gp, &mut *tls_ptr, None, BudgetTarget::FastCache);
            }
            uc.uc_mcontext.pc = redir_direct;
        } else if in_exact_buf {
            // `saved_exact_buf` was isolated and preserved untouched across the
            // nested handler, so resume at the exact interrupted instruction PC.
            uc.uc_mcontext.pc = pc;
            // SAFETY: `tls_ptr` is valid; restore unbiased exact budget when resuming `exact_buf`.
            unsafe {
                if has_shared_page {
                    sync_shared_branches(&*gp, &mut *tls_ptr, None, BudgetTarget::ExactBuf);
                } else {
                    (*tls_ptr).in_exact = saved_in_exact.max(1);
                    (*tls_ptr).budget += SWC_BUDGET_BIAS;
                }
            }
        } else {
            uc.uc_mcontext.pc = pc;
            if has_shared_page {
                // SAFETY: Refresh remaining slice after signal handler ran.
                unsafe {
                    sync_shared_branches(&*gp, &mut *tls_ptr, None, BudgetTarget::FastCache);
                }
            }
        }
        // SAFETY: `tls_ptr` is valid.
        uc.uc_mcontext.regs[18] = unsafe { (*tls_ptr).budget as u64 };
        uc.uc_mcontext.regs[15] = saved_hw_x15;
    } else {
        // Restore virtualized guest x15/x18 for the interrupted non-shadow runtime
        // frame, and reconcile branch accounting with the handler's retired work.
        // SAFETY: `tls_ptr` is valid.
        unsafe {
            (*tls_ptr).guest_x18 = saved_guest_x18;
            (*tls_ptr).guest_x15 = saved_guest_x15;
            if has_shared_page {
                let _ = retire_local_delta(&*gp, &mut *tls_ptr);
                if saved_slice_budget > 0 {
                    let kind = if saved_in_exact != 0 {
                        BudgetTarget::ExactBuf
                    } else {
                        BudgetTarget::FastCache
                    };
                    arm_fresh_slice(&*gp, &mut *tls_ptr, kind);
                }
            } else if saved_in_exact != 0 && (*tls_ptr).in_exact == 0 {
                (*tls_ptr).in_exact = 1;
                (*tls_ptr).budget += SWC_BUDGET_BIAS;
            }
        }
        uc.uc_mcontext.regs[18] = saved_hw_x18;
        uc.uc_mcontext.regs[15] = saved_hw_x15;
    }
}

/* ---------- Slow-path callbacks invoked from trampolines.rs ---------- */

/// # Safety
/// Called exclusively from `swc_asm_chain_miss` with valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_chain_miss(
    tls: *mut SwcTls,
    patch_site: u64,
    target_orig_pc: u64,
) -> u64 {
    // SAFETY: `tls` and `(*tls).global` are valid for the process lifetime.
    let tls_ref = unsafe { &mut *tls };
    let g_ptr = tls_ref.global;
    let tid = tls_ref.tid.load(Ordering::Acquire);
    // SAFETY: `stats_detail` is immutable after startup.
    let t0 = if unsafe { (*g_ptr).stats_detail } {
        read_cntvct()
    } else {
        0
    };
    let saved_mask = global_lock_masked(g_ptr, tid);
    let shadow_indirect = {
        // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
        let g = unsafe { &mut *g_ptr };
        g.chain_misses += 1;
        let pre_gen = g.flush_gen;
        let ent = translate_block_locked(g, target_orig_pc);
        let is_fault = is_fault_entry(g, ent);
        // SAFETY: `ent` is valid under `global_lock`.
        let (shadow_direct, shadow_indirect) =
            unsafe { ((*ent).shadow_direct_pc(), (*ent).shadow_indirect_pc) };

        // Discard obsolete patch requests if `translate_block_locked` flushed
        // the cache (even in-place!) or if `ent` is an uncached fault stub.
        let code_lo = g.code_base as u64;
        let code_hi = code_lo.wrapping_add(g.code_cap as u64);
        if !is_fault
            && g.flush_gen == pre_gen
            && patch_site >= code_lo
            && patch_site.wrapping_add(4) <= code_hi
        {
            // SAFETY: `patch_site` is an aligned 4-byte instruction inside the active RWX cache.
            let orig_br = unsafe { ptr::read_unaligned(patch_site as *const u32) };
            let (write_addr, patched) = if let Some(p) =
                patch_branch_insn(orig_br, shadow_direct.wrapping_sub(patch_site) as i64)
            {
                (patch_site, p)
            } else {
                g.oor_chains += 1;
                let stub_pc = patch_site.wrapping_add(branch_insn_offset(orig_br) as u64);
                (stub_pc, encode::b(shadow_direct.wrapping_sub(stub_pc) as i64))
            };

            if write_addr >= code_lo && write_addr.wrapping_add(4) <= code_hi {
                // SAFETY: `write_addr` is an aligned 4-byte instruction inside the active RWX cache.
                let orig_word = unsafe { ptr::read_unaligned(write_addr as *const u32) };
                edge_record(g, ent, write_addr, orig_word, 0);

                // SAFETY: Atomic 32-bit release store is safe for concurrent instruction fetch on AArch64.
                unsafe {
                    (&*(write_addr as *const AtomicU32)).store(patched, Ordering::Release);
                }
                flush_icache(write_addr, 4);
            }
        }
        shadow_indirect
    };
    global_unlock_masked(g_ptr, saved_mask);
    // Refresh shared branch budget unconditionally after releasing the lock because
    // internal syscalls (e.g. `rt_sigprocmask`) can trigger the guest's 1024-syscall yield.
    // SAFETY: Lock is not held.
    unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
    if t0 != 0 {
        // SAFETY: `slow_chain_ticks` is atomic.
        unsafe {
            (*g_ptr)
                .slow_chain_ticks
                .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
        }
    }
    shadow_indirect
}

/// # Safety
/// Called exclusively from `swc_asm_indirect_miss` with valid `tls`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_indirect_miss(tls: *mut SwcTls, target_orig_pc: u64) -> u64 {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let tls_ref = unsafe { &mut *tls };
    let g_ptr = tls_ref.global;
    // SAFETY: `stats_detail` is immutable and `indirect_misses` is atomic.
    let t0 = unsafe {
        (*g_ptr).indirect_misses.fetch_add(1, Ordering::Relaxed);
        if (*g_ptr).stats_detail {
            read_cntvct()
        } else {
            0
        }
    };

    // Fast path: 100% lock-free seqlock lookup in `block_map` (zero atomic writes,
    // zero cache-line bouncing across threads!).
    {
        // SAFETY: Shared read scope ends before any mutable lock acquisition.
        let g_ref = unsafe { &*g_ptr };
        let seq1 = g_ref.inv_seq.load(Ordering::Acquire);
        if (seq1 & 1) == 0
            && let Some(ret) = block_map_find_lockfree(g_ref, target_orig_pc)
        {
            core::sync::atomic::fence(Ordering::Acquire);
            if g_ref.inv_seq.load(Ordering::Relaxed) == seq1 {
                ind_cache_put(tls_ref, target_orig_pc, ret);
                if g_ref.inv_seq.load(Ordering::Acquire) == seq1 {
                    if t0 != 0 {
                        g_ref
                            .slow_ind_ticks
                            .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
                    }
                    return ret;
                }
                // Invalidation raced with our lock-free cache insert: clear the
                // bucket before falling through to the locked translation path.
                ind_cache_clear_bucket(tls_ref, target_orig_pc);
            }
        }
    }

    let tid = tls_ref.tid.load(Ordering::Acquire);
    let saved_mask = global_lock_masked(g_ptr, tid);
    let ret = {
        // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
        let g = unsafe { &mut *g_ptr };
        let ent = translate_block_locked(g, target_orig_pc);
        let is_fault = is_fault_entry(g, ent);
        // SAFETY: `ent` is valid under `global_lock`.
        let ret = unsafe { (*ent).shadow_indirect_pc };
        if !is_fault {
            ind_cache_put(tls_ref, target_orig_pc, ret);
        }
        ret
    };
    global_unlock_masked(g_ptr, saved_mask);
    // SAFETY: Lock is not held.
    unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
    if t0 != 0 {
        // SAFETY: `slow_ind_ticks` is atomic.
        unsafe {
            (*g_ptr)
                .slow_ind_ticks
                .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
        }
    }
    ret
}

/// # Safety
/// Called exclusively from `swc_asm_ic_fill` with valid `tls` and `desc_ptr`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_ic_fill(
    tls: *mut SwcTls,
    target_orig_pc: u64,
    desc_ptr: *mut u8,
) -> u64 {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let tls_ref = unsafe { &mut *tls };
    let g_ptr = tls_ref.global;
    let tid = tls_ref.tid.load(Ordering::Acquire);
    // SAFETY: `stats_detail` is immutable after startup.
    let t0 = if unsafe { (*g_ptr).stats_detail } {
        read_cntvct()
    } else {
        0
    };
    let saved_mask = global_lock_masked(g_ptr, tid);
    let shadow_indirect = {
        // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
        let g = unsafe { &mut *g_ptr };
        g.indirect_misses.fetch_add(1, Ordering::Relaxed);
        let pre_gen = g.flush_gen;
        let ent = translate_block_locked(g, target_orig_pc);
        let is_fault = is_fault_entry(g, ent);
        // SAFETY: `ent` is valid under `global_lock`.
        let (shadow_direct, shadow_indirect) =
            unsafe { ((*ent).shadow_direct_pc(), (*ent).shadow_indirect_pc) };

        // Discard obsolete IC-fill requests if `translate_block_locked` flushed
        // the cache (even in-place!) or if `ent` is an uncached fault stub.
        let code_lo = g.code_base as u64;
        let code_hi = code_lo.wrapping_add(g.code_cap as u64);
        let desc_addr = desc_ptr as u64;
        if !is_fault
            && g.flush_gen == pre_gen
            && desc_addr >= code_lo
            && desc_addr.wrapping_add(size_of::<IcDesc>() as u64) <= code_hi
        {
            // SAFETY: `desc_ptr` points to an 8-byte aligned `IcDesc` in the active RWX cache.
            let desc = unsafe { &*desc_ptr.cast::<IcDesc>() };
            let cached_atom =
                // SAFETY: `cached_orig_pc` is 8-byte aligned within `IcDesc`.
                unsafe { &*(&raw const desc.cached_orig_pc).cast::<AtomicU64>() };
            if cached_atom.load(Ordering::Relaxed) == 0
                && desc.b_site >= code_lo
                && desc.b_site.wrapping_add(4) <= code_hi
                && let Some(patched) =
                    patch_branch_insn(encode::b(0), shadow_direct.wrapping_sub(desc.b_site) as i64)
            {
                let unchain = encode::b(desc.cold_relink.wrapping_sub(desc.b_site) as i64);
                edge_record(g, ent, desc.b_site, unchain, 0);
                // SAFETY: Atomic 32-bit release store patches `b_site` before publishing `cached_orig_pc`.
                unsafe {
                    (&*(desc.b_site as *const AtomicU32)).store(patched, Ordering::Release);
                }
                // Redirect `cbnz sr, cold_miss` (at `b_site - 8`) straight to `desc.next_on_miss`
                // (`cold_slot1` for Slot 0, `cold_poly` for Slot 1), eliminating the first-fill check.
                let cbnz_site = desc.b_site.wrapping_sub(8);
                // SAFETY: `cbnz_site` is an aligned 4-byte `cbnz` emitted 8 bytes before `b_site`.
                let orig_cbnz = unsafe { ptr::read_unaligned(cbnz_site as *const u32) };
                if let Some(patched_cbnz) =
                    patch_branch_insn(orig_cbnz, desc.next_on_miss.wrapping_sub(cbnz_site) as i64)
                {
                    // SAFETY: Atomic 32-bit release store on aligned instruction word.
                    unsafe {
                        (&*(cbnz_site as *const AtomicU32)).store(patched_cbnz, Ordering::Release);
                    }
                    flush_icache(cbnz_site, 12);
                } else {
                    flush_icache(desc.b_site, 4);
                }
                cached_atom.store(target_orig_pc, Ordering::Release);
            }
        }
        if !is_fault {
            ind_cache_put(tls_ref, target_orig_pc, shadow_indirect);
        }
        shadow_indirect
    };
    global_unlock_masked(g_ptr, saved_mask);
    // SAFETY: Lock is not held.
    unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
    if t0 != 0 {
        // SAFETY: `slow_ic_ticks` is atomic.
        unsafe {
            (*g_ptr)
                .slow_ic_ticks
                .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
        }
    }
    shadow_indirect
}

/// # Safety
/// Called exclusively from `swc_asm_exact_step` with valid `tls`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_exact_step(tls: *mut SwcTls, orig_pc: u64) -> u64 {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let tls_ref = unsafe { &mut *tls };

    // Handle signal-return sentinel before decoding in every dispatch mode so
    // exact-mode RET never tries to read instructions from 0xDEAD_0000_0000_1000.
    if orig_pc == SWC_SIG_RETURN_SENTINEL {
        exit_exact_for_fast(tls_ref);
        return trampolines::swc_asm_sig_return_tramp as *const () as usize as u64;
    }

    let g_ptr = tls_ref.global;
    let tid = tls_ref.tid.load(Ordering::Acquire);

    if tls_ref.in_exact == 0 {
        // SAFETY: `shared_page` is immutable after startup.
        let has_shared = !unsafe { (*g_ptr).shared_page }.is_null();
        if tls_ref.budget < 0 && has_shared {
            // Bank the completed poll slice against `shared_page` before deciding
            // whether we actually need exact-mode stepping (only when within
            // `SWC_MAX_COUNTED_PER_BLOCK` of `target_branches`).
            // SAFETY: Lock is not held.
            unsafe {
                let g_ref = &*g_ptr;
                let was_full_poll = tls_ref.slice_budget >= SWC_SHARED_POLL_SLICE;
                sync_shared_branches(g_ref, tls_ref, None, BudgetTarget::Auto);
                if tls_ref.in_exact == 0
                    && was_full_poll
                    && g_ref.live_threads.load(Ordering::Acquire) > 1
                {
                    linux_sys::sched_yield();
                    sync_shared_branches(g_ref, tls_ref, None, BudgetTarget::Auto);
                }
            }
        }
        if tls_ref.in_exact == 0 && tls_ref.budget >= 0 {
            let saved_mask = global_lock_masked(g_ptr, tid);
            let ret = {
                // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                let g = unsafe { &mut *g_ptr };
                let ent = translate_block_locked(g, orig_pc);
                // SAFETY: `ent` is valid under `global_lock`.
                unsafe { (*ent).shadow_indirect_pc }
            };
            global_unlock_masked(g_ptr, saved_mask);
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
            return ret;
        }
        if tls_ref.in_exact == 0 {
            tls_ref.in_exact = 1;
            tls_ref.budget += SWC_BUDGET_BIAS;
        }
    }

    if tls_ref.exact_buf.is_null() {
        // SAFETY: Anonymous private RWX 8 KiB mapping for per-thread exact-boundary stepping.
        let r = unsafe {
            linux_sys::mmap(
                0,
                SWC_EXACT_BUF_SIZE,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                -1,
                0,
            )
        };
        if linux_sys::is_err(r) {
            linux_sys::write_stderr(b"falsim-swcount: mmap exact_buf failed\n");
            linux_sys::exit_group(121);
        }
        // SAFETY: Publish `exact_buf` with Release for signal-handler lock-free range scan.
        unsafe {
            (&*(&raw const tls_ref.exact_buf).cast::<AtomicU64>()).store(r as u64, Ordering::Release);
        }
    }

    let eb = tls_ref.exact_buf;
    let mut e = Emitter {
        base: eb,
        cap: SWC_EXACT_HOT_HALF,
        pos: 0,
        dry_run: false,
        target_shadow_pc: 0,
        found_orig_pc: 0,
        cur_orig_pc: orig_pc,
    };
    let mut ec = Emitter {
        // SAFETY: `SWC_EXACT_HOT_HALF` is the second half of `exact_buf`.
        base: unsafe { eb.add(SWC_EXACT_HOT_HALF) },
        cap: SWC_EXACT_HOT_HALF,
        pos: 0,
        dry_run: false,
        target_shadow_pc: 0,
        found_orig_pc: 0,
        cur_orig_pc: orig_pc,
    };

    e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
    let mut no_leaves = PendingLeaves::new();
    let saved_mask = global_lock_masked(g_ptr, tid);
    {
        // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
        let g = unsafe { &mut *g_ptr };
        let _ = translate_body(
            g,
            &mut e,
            &mut ec,
            TranslateOpts {
                orig_pc,
                self_direct_pc: 0,
                src_block_idx: 0,
                exact_mode: true,
                dry_inline_mask: 0,
            },
            &mut no_leaves,
        );
    }
    global_unlock_masked(g_ptr, saved_mask);
    // SAFETY: Lock is not held; if `target_branches` moved far ahead during lock
    // wait, leave exact mode and resume in the fast cache instead of burning
    // exact-mode steps on a large budget.
    unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::Auto) };
    if tls_ref.in_exact == 0 {
        return lookup_or_translate_next(g_ptr, tls, orig_pc);
    }
    tls_ref.exact_orig_pc = orig_pc;
    tls_ref.exact_len = e.pos as u32;

    flush_icache_ranges(
        eb as u64,
        e.pos,
        (eb as u64).wrapping_add(SWC_EXACT_HOT_HALF as u64),
        ec.pos,
    );
    eb as u64
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BudgetTarget {
    /// Returning into normal fast-cache code (`in_exact = 0`, biased budget).
    FastCache,
    /// Returning into `exact_buf` (`in_exact = 1`, unbiased budget).
    ExactBuf,
    /// Choose based on whether `next <= SWC_MAX_COUNTED_PER_BLOCK`.
    Auto,
}

/// Bank this thread's uncharged retired conditional branches into `tls.total_retired`
/// and (when mapped) `g.shared_page.retired_branches`, then zero local uncharged
/// accounting so any signal delivered during a subsequent syscall cannot double-charge.
fn retire_local_delta(g: &SwcGlobal, tls: &mut SwcTls) -> u64 {
    if g.mode == Mode::DbiOnly {
        return 0;
    }
    let rem = if tls.in_exact != 0 {
        tls.budget
    } else {
        tls.budget + SWC_BUDGET_BIAS
    };
    let delta = (tls.slice_budget as i64 - rem).max(0) as u64;
    // Clear local uncharged accounting BEFORE publishing `delta` so a signal
    // arriving in the middle of this function sees `slice_budget == 0` and
    // never double-charges `delta`.
    tls.slice_budget = 0;
    tls.in_exact = 0;
    tls.budget = -SWC_BUDGET_BIAS;
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    if delta > 0 {
        tls.total_retired = tls.total_retired.wrapping_add(delta);
        if !g.shared_page.is_null() {
            // SAFETY: `g.shared_page` is a valid 4 KiB MAP_SHARED mapping for process lifetime.
            unsafe {
                (*g.shared_page)
                    .retired_branches
                    .fetch_add(delta, Ordering::AcqRel);
            }
        }
    }
    delta
}

fn arm_slice_budget(tls: &mut SwcTls, next: u64, target_kind: BudgetTarget) {
    tls.slice_budget = next;
    match target_kind {
        BudgetTarget::FastCache => {
            tls.in_exact = 0;
            tls.budget = (next as i64) - SWC_BUDGET_BIAS;
        }
        BudgetTarget::ExactBuf => {
            tls.in_exact = 1;
            tls.budget = next as i64;
        }
        BudgetTarget::Auto => {
            if next > SWC_MAX_COUNTED_PER_BLOCK as u64 {
                tls.in_exact = 0;
                tls.budget = (next as i64) - SWC_BUDGET_BIAS;
            } else {
                tls.in_exact = 1;
                tls.budget = next as i64;
            }
        }
    }
}

fn arm_fresh_slice(g: &SwcGlobal, tls: &mut SwcTls, target_kind: BudgetTarget) {
    if g.mode == Mode::DbiOnly {
        return;
    }
    let next = if !g.shared_page.is_null() {
        // SAFETY: `g.shared_page` is valid for process lifetime.
        let sp = unsafe { &*g.shared_page };
        let retired = sp.retired_branches.load(Ordering::Acquire);
        let target = sp.target_branches.load(Ordering::Acquire);
        target.saturating_sub(retired).clamp(1, SWC_SHARED_POLL_SLICE)
    } else if g.preempt_every > 0 {
        g.preempt_every
    } else {
        SWC_UNLIMITED_BUDGET as u64
    };
    arm_slice_budget(tls, next, target_kind);
}

/// Flush this thread's retired conditional branches to `SwcSharedPage` (if mapped)
/// and re-arm `tls.slice_budget` / `tls.budget` against `target_branches`.
/// When `preempt_pc` is `Some(pc)` and `retired >= target`, notifies the VMM via
/// `msync(shared_page, 4096, MS_SYNC)` (zero open fds in guest file tables) and
/// reloads BOTH `retired` and `target` afterwards.
fn sync_shared_branches(
    g: &SwcGlobal,
    tls: &mut SwcTls,
    preempt_pc: Option<u64>,
    target_kind: BudgetTarget,
) {
    if g.shared_page.is_null() || g.mode == Mode::DbiOnly {
        return;
    }
    let _ = retire_local_delta(g, tls);
    // SAFETY: `g.shared_page` is a valid 4 KiB MAP_SHARED mapping for process lifetime.
    let sp = unsafe { &*g.shared_page };
    let mut retired = sp.retired_branches.load(Ordering::Acquire);
    let mut target = sp.target_branches.load(Ordering::Acquire);

    if let Some(orig_pc) = preempt_pc {
        if retired >= target {
            sp.last_preempt_pc.store(orig_pc, Ordering::Release);
            // SAFETY: `g.shared_page` is a valid 4 KiB MAP_SHARED `/dev/falsim-swcount` mapping;
            // `MS_SYNC` invokes `falsim_swcount_fsync` -> `MMIO_SWC_PREEMPT` without keeping any fd open.
            let rc = unsafe { linux_sys::msync(g.shared_page as u64, 4096, MS_SYNC) };
            if g.require_vmm && linux_sys::is_err(rc) {
                linux_sys::write_stderr(b"falsim-swcount: preemption notify msync failed\n");
                linux_sys::exit_group(126);
            }
            // Reload BOTH retired and target after the scheduling point so another
            // task retiring branches during our preemption never leaves a stale budget.
            retired = sp.retired_branches.load(Ordering::Acquire);
            target = sp.target_branches.load(Ordering::Acquire);
        } else if g.live_threads.load(Ordering::Acquire) > 1 {
            // Deterministic scheduler yield for multi-threaded pure-CPU spin loops
            // (e.g. Go runtime bgsweep/goschedIfBusy on 1 vCPU without --preempt)
            // when a thread burns a full poll slice without syscalls.
            linux_sys::sched_yield();
            retired = sp.retired_branches.load(Ordering::Acquire);
            target = sp.target_branches.load(Ordering::Acquire);
        }
    }

    let next = target.saturating_sub(retired).clamp(1, SWC_SHARED_POLL_SLICE);
    arm_slice_budget(tls, next, target_kind);
}

/// # Safety
/// Called exclusively from `swc_asm_do_clone` / `swc_asm_do_clone3` on the child's
/// own DBI stack immediately after `clone` returns 0 in the child.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_clone_child_init(tls: *mut SwcTls, is_private_vm: u64) {
    // SAFETY: `tls` and `(*tls).global` are valid in the newly created child.
    let tls_ref = unsafe { &mut *tls };
    let g_ptr = tls_ref.global;
    let pid = linux_sys::getpid();
    tls_ref.tid.store(linux_sys::gettid(), Ordering::Release);
    tls_ref.tgid.store(pid, Ordering::Release);
    tls_ref.exited.store(0, Ordering::Release);
    if is_private_vm != 0 {
        let saved_mask = tls_ref.fork_saved_mask;
        // SAFETY: Private-VM child owns an exclusive quiescent CoW copy of `SwcGlobal`
        // (parent held `global_lock_masked` across fork/clone). Reset per-process task
        // list to this single surviving thread and restore pre-fork guest sigmask.
        unsafe {
            let g = &mut *g_ptr;
            g.sig_readers.store(0, Ordering::Release);
            g.live_threads.store(1, Ordering::Release);
            g.main_tgid = pid;
            g.retired_tls_head = ptr::null_mut();
            store_next_tls_atomic(tls, ptr::null_mut());
            store_tls_head_atomic(g, tls);
        }
        global_unlock_masked(g_ptr, saved_mask);
    }
    // Re-arm child's branch budget from fresh `(retired, target)` after clone.
    // SAFETY: `g_ptr` is valid for process lifetime.
    let g_ref = unsafe { &*g_ptr };
    if !g_ref.shared_page.is_null() && g_ref.mode != Mode::DbiOnly {
        arm_fresh_slice(g_ref, tls_ref, BudgetTarget::FastCache);
    }
}

/// # Safety
/// Called exclusively from `swc_asm_preempt` with valid `tls`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_preempt(tls: *mut SwcTls, orig_pc: u64) {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let tls_ref = unsafe { &mut *tls };
    // SAFETY: `global` is valid for process lifetime.
    let g = unsafe { &*tls_ref.global };
    g.preemptions.fetch_add(1, Ordering::Relaxed);
    if !g.shared_page.is_null() {
        sync_shared_branches(g, tls_ref, Some(orig_pc), BudgetTarget::Auto);
        return;
    }
    let _ = retire_local_delta(g, tls_ref);
    arm_fresh_slice(g, tls_ref, BudgetTarget::Auto);
}

/// # Safety
/// Called exclusively from `swc_asm_ic_ivau` with valid `tls`.
/// Invalidates the architectural I-cache line containing `addr` and returns
/// the freshly translated shadow block for `next_orig_pc`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_ic_ivau(
    tls: *mut SwcTls,
    addr: u64,
    next_orig_pc: u64,
) -> u64 {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let tls_ref = unsafe { &mut *tls };
    let g_ptr = tls_ref.global;
    // SAFETY: Atomic/immutable reads before locking.
    let (line, needs_inv) = unsafe {
        let g_ref = &*g_ptr;
        g_ref.ic_ivau_calls.fetch_add(1, Ordering::Relaxed);
        (g_ref.icache_line_size.max(16), page_set_contains(g_ref, addr))
    };
    // SAFETY: Executing guest's requested `ic ivau` for hardware I-cache coherence.
    unsafe {
        asm!("ic ivau, {}", in(reg) addr, options(nostack));
    }
    // `swc_slow_ic_ivau` always returns a fast-cache shadow block, so convert any
    // active `exact_buf` unbiased budget back to biased fast-cache representation.
    exit_exact_for_fast(tls_ref);
    let tid = tls_ref.tid.load(Ordering::Acquire);
    if needs_inv {
        let saved_mask = global_lock_masked(g_ptr, tid);
        let next_shadow = {
            // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
            let g = unsafe { &mut *g_ptr };
            invalidate_range_locked(g, addr & !(line - 1), line);
            let next_ent = translate_block_locked(g, next_orig_pc);
            // SAFETY: `next_ent` is valid under `global_lock`.
            unsafe { (*next_ent).shadow_indirect_pc }
        };
        global_unlock_masked(g_ptr, saved_mask);
        // SAFETY: Lock is not held.
        unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
        return next_shadow;
    }
    lookup_or_translate_next(g_ptr, tls, next_orig_pc)
}

/// Parse a Linux `#!` shebang header from `hdr` (up to 256 bytes, matching `fs/binfmt_script.c`).
/// Returns `Some((interp_slice, optional_arg_slice))` when `hdr` begins with `#!`.
pub fn parse_shebang(hdr: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if hdr.len() < 2 || hdr[0] != b'#' || hdr[1] != b'!' {
        return None;
    }
    let line_end = hdr
        .iter()
        .position(|&b| b == b'\n' || b == 0)
        .unwrap_or(hdr.len());
    let mut line = &hdr[2..line_end];
    while let Some(&b) = line.last() {
        if b == b' ' || b == b'\t' || b == b'\r' {
            line = &line[..line.len() - 1];
        } else {
            break;
        }
    }
    while let Some(&b) = line.first() {
        if b == b' ' || b == b'\t' {
            line = &line[1..];
        } else {
            break;
        }
    }
    if line.is_empty() {
        return None;
    }
    let split = line
        .iter()
        .position(|&b| b == b' ' || b == b'\t')
        .unwrap_or(line.len());
    let interp = &line[..split];
    let mut rest = &line[split..];
    while let Some(&b) = rest.first() {
        if b == b' ' || b == b'\t' {
            rest = &rest[1..];
        } else {
            break;
        }
    }
    let opt_arg = if rest.is_empty() { None } else { Some(rest) };
    Some((interp, opt_arg))
}

fn format_proc_fd_path(fd: i32, out: &mut [u8; 32]) -> usize {
    let prefix = b"/proc/self/fd/";
    out[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut v = fd as u32;
    let mut digits = [0u8; 12];
    let mut n = 0usize;
    if v == 0 {
        digits[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            digits[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    for i in (0..n).rev() {
        out[pos] = digits[i];
        pos += 1;
    }
    out[pos] = 0;
    pos
}

fn pick_launcher_path(g: &SwcGlobal) -> Option<*const u8> {
    const DEV_SWC: &[u8] = b"/dev/.falsim-swcount\0";
    const TOOLS_SWC: &[u8] = b"/falsim/tools/falsim-swcount\0";
    // SAFETY: Constant NUL-terminated paths.
    if unsafe { linux_sys::faccessat(AT_FDCWD, DEV_SWC.as_ptr(), X_OK) } == 0 {
        return Some(DEV_SWC.as_ptr());
    }
    // SAFETY: Constant NUL-terminated path.
    if unsafe { linux_sys::faccessat(AT_FDCWD, TOOLS_SWC.as_ptr(), X_OK) } == 0 {
        return Some(TOOLS_SWC.as_ptr());
    }
    if g.self_path_len > 0 {
        // SAFETY: `g.self_path` is NUL-terminated.
        if unsafe { linux_sys::faccessat(AT_FDCWD, g.self_path.as_ptr(), X_OK) } == 0 {
            return Some(g.self_path.as_ptr());
        }
    }
    None
}

fn safe_copy_from_guest(dst: &mut [u8], src: *const u8) -> Result<(), i64> {
    if dst.is_empty() {
        return Ok(());
    }
    if src.is_null() {
        return Err(EFAULT);
    }
    let local = IoVec {
        iov_base: dst.as_mut_ptr() as u64,
        iov_len: dst.len(),
    };
    let remote = IoVec {
        iov_base: src as u64,
        iov_len: dst.len(),
    };
    // SAFETY: `process_vm_readv` validates `remote` in the kernel and returns
    // `-EFAULT` on unmapped/unreadable pages even with fault signals blocked.
    let rc = unsafe { linux_sys::process_vm_readv(linux_sys::getpid(), &raw const local, &raw const remote) };
    if rc == dst.len() as i64 {
        Ok(())
    } else {
        Err(EFAULT)
    }
}

fn safe_copy_to_guest(dst: *mut u8, src: &[u8]) -> Result<(), i64> {
    if src.is_empty() {
        return Ok(());
    }
    if dst.is_null() {
        return Err(EFAULT);
    }
    let local = IoVec {
        iov_base: src.as_ptr() as u64,
        iov_len: src.len(),
    };
    let remote = IoVec {
        iov_base: dst as u64,
        iov_len: src.len(),
    };
    // SAFETY: `process_vm_writev` validates `remote` in the kernel and returns
    // `-EFAULT` on unwritable pages even with fault signals blocked.
    let rc = unsafe { linux_sys::process_vm_writev(linux_sys::getpid(), &raw const local, &raw const remote) };
    if rc == src.len() as i64 {
        Ok(())
    } else {
        Err(EFAULT)
    }
}

/// Fault-safe copy of a NUL-terminated C string from guest memory into `dst`,
/// returning `Err(ENAMETOOLONG)` if no NUL terminator is found within `dst.len()`
/// bytes (never silently truncating).
fn safe_copy_cstr(dst: &mut [u8], src: *const u8) -> Result<usize, i64> {
    if src.is_null() || dst.is_empty() {
        return Err(EFAULT);
    }
    let max_len = dst.len() - 1;
    let mut n = 0usize;
    let mut tmp = [0u8; 256];
    while n <= max_len {
        let addr = (src as usize).wrapping_add(n);
        let page_rem = 4096 - (addr & 4095);
        let want = (max_len + 1 - n).min(page_rem).min(tmp.len());
        // SAFETY: `src.add(n)` is read fault-safely by `process_vm_readv`.
        safe_copy_from_guest(&mut tmp[..want], unsafe { src.add(n) })?;
        for &b in &tmp[..want] {
            if b == 0 {
                dst[n] = 0;
                return Ok(n);
            }
            if n == max_len {
                return Err(ENAMETOOLONG);
            }
            dst[n] = b;
            n += 1;
        }
    }
    Err(ENAMETOOLONG)
}

fn format_u32_decimal(mut v: u32, out: &mut [u8; 16]) -> usize {
    let mut digits = [0u8; 12];
    let mut n = 0usize;
    if v == 0 {
        digits[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            digits[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    for i in 0..n {
        out[i] = digits[n - 1 - i];
    }
    out[n] = 0;
    n
}

fn read_exact_fd(fd: i32, off: i64, buf: &mut [u8]) -> bool {
    let mut got = 0usize;
    while got < buf.len() {
        // SAFETY: `buf[got..]` is writable for `buf.len() - got` bytes; `pread64`
        // never advances the descriptor's file offset.
        let r = unsafe {
            linux_sys::pread64(
                fd,
                buf.as_mut_ptr().add(got),
                buf.len() - got,
                off.wrapping_add(got as i64),
            )
        };
        if r <= 0 {
            return false;
        }
        got += r as usize;
    }
    true
}

/// Pre-validate an ELF64 AArch64 binary (and its `PT_INTERP` dynamic linker, if
/// any) BEFORE calling kernel `execve`, so missing/corrupt/overlapping targets
/// return exact Linux errnos to the calling process instead of replacing it.
fn validate_elf_fd_for_exec(fd: i32, check_interp: bool) -> Result<(), i64> {
    const PT_LOAD: u32 = 1;
    const PT_INTERP: u32 = 3;
    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    const EM_AARCH64: u16 = 183;
    const SELF_IMAGE_LO: u64 = 0x6000_0000;
    const SELF_IMAGE_HI: u64 = 0x6020_0000;

    let mut eh = [0u8; 64];
    if !read_exact_fd(fd, 0, &mut eh) {
        return Err(ENOEXEC);
    }
    if &eh[0..4] != b"\x7fELF" || eh[4] != 2 || eh[5] != 1 {
        return Err(ENOEXEC);
    }
    let e_type = u16::from_le_bytes([eh[16], eh[17]]);
    let e_machine = u16::from_le_bytes([eh[18], eh[19]]);
    let e_phoff = u64::from_le_bytes([
        eh[32], eh[33], eh[34], eh[35], eh[36], eh[37], eh[38], eh[39],
    ]);
    let e_phentsize = u16::from_le_bytes([eh[54], eh[55]]);
    let e_phnum = u16::from_le_bytes([eh[56], eh[57]]);
    if (e_type != ET_EXEC && e_type != ET_DYN)
        || e_machine != EM_AARCH64
        || e_phentsize != 56
        || e_phnum == 0
        || e_phnum > 32
    {
        return Err(ENOEXEC);
    }

    let mut ph_buf = [0u8; 32 * 56];
    let ph_len = usize::from(e_phnum) * 56;
    if !read_exact_fd(fd, e_phoff as i64, &mut ph_buf[..ph_len]) {
        return Err(ENOEXEC);
    }

    let mut has_load = false;
    let mut interp_path = [0u8; 256];
    let mut has_interp = false;

    for i in 0..usize::from(e_phnum) {
        let ph = &ph_buf[i * 56..(i + 1) * 56];
        let p_type = u32::from_le_bytes([ph[0], ph[1], ph[2], ph[3]]);
        let p_offset = u64::from_le_bytes([
            ph[8], ph[9], ph[10], ph[11], ph[12], ph[13], ph[14], ph[15],
        ]);
        let p_vaddr = u64::from_le_bytes([
            ph[16], ph[17], ph[18], ph[19], ph[20], ph[21], ph[22], ph[23],
        ]);
        let p_filesz = u64::from_le_bytes([
            ph[32], ph[33], ph[34], ph[35], ph[36], ph[37], ph[38], ph[39],
        ]);
        let p_memsz = u64::from_le_bytes([
            ph[40], ph[41], ph[42], ph[43], ph[44], ph[45], ph[46], ph[47],
        ]);

        if p_type == PT_LOAD {
            if p_filesz > p_memsz {
                return Err(ENOEXEC);
            }
            let Some(end_raw) = p_vaddr.checked_add(p_memsz) else {
                return Err(ENOEXEC);
            };
            let Some(hi_raw) = end_raw.checked_add(0xFFF) else {
                return Err(ENOEXEC);
            };
            let hi = hi_raw & !0xFFF;
            let lo = p_vaddr & !0xFFF;
            if hi < lo || p_offset.checked_add(p_filesz).is_none() {
                return Err(ENOEXEC);
            }
            if e_type == ET_EXEC && lo < SELF_IMAGE_HI && hi > SELF_IMAGE_LO {
                return Err(ENOEXEC);
            }
            has_load = true;
        } else if p_type == PT_INTERP && check_interp {
            if p_filesz == 0 || (p_filesz as usize) >= interp_path.len() {
                return Err(ENOEXEC);
            }
            let n = p_filesz as usize;
            if !read_exact_fd(fd, p_offset as i64, &mut interp_path[..n]) {
                return Err(ENOEXEC);
            }
            interp_path[n] = 0;
            has_interp = true;
        }
    }

    if !has_load {
        return Err(ENOEXEC);
    }

    if has_interp {
        // SAFETY: `interp_path` is NUL-terminated.
        let ifd = unsafe {
            linux_sys::openat(AT_FDCWD, interp_path.as_ptr(), O_RDONLY | O_CLOEXEC, 0)
        };
        if linux_sys::is_err(ifd) {
            return Err(ifd);
        }
        let ifd = ifd as i32;
        let mut st = Stat::default();
        // SAFETY: `&mut st` is writable.
        if linux_sys::is_err(unsafe { linux_sys::fstat(ifd, &raw mut st) })
            || (st.st_mode & S_IFMT) != S_IFREG
        {
            linux_sys::close(ifd);
            return Err(EACCES);
        }
        // SAFETY: `interp_path` is NUL-terminated.
        let acc = unsafe { linux_sys::faccessat(AT_FDCWD, interp_path.as_ptr(), X_OK) };
        if linux_sys::is_err(acc) {
            linux_sys::close(ifd);
            return Err(acc);
        }
        let res = validate_elf_fd_for_exec(ifd, false);
        linux_sys::close(ifd);
        res?;
    }

    Ok(())
}

/// Intercept guest `execve` / `execveat` to re-launch the target ELF (after resolving
/// up to 4 levels of `#!` shebangs) under `falsim-swcount --exec-fd`, preserving
/// `argv[0]`, `AT_SYMLINK_NOFOLLOW`, `AT_EMPTY_PATH` (`O_PATH`/`memfd`/unlinked files),
/// caller file offsets, and native Linux kernel `execve` error semantics.
fn handle_execve(
    g: &SwcGlobal,
    tls: &SwcTls,
    dirfd: i32,
    path_ptr: *const u8,
    argv_ptr: *const *const u8,
    envp_ptr: *const *const u8,
    flags: i32,
) -> i64 {
    if (flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) != 0 {
        return EINVAL;
    }
    let Some(launcher) = pick_launcher_path(g) else {
        return ENOEXEC;
    };
    let mut cur_path = [0u8; PATH_MAX];
    let mut cur_dirfd = dirfd;
    let mut path_len: usize;
    let mut use_direct_dirfd = false;

    let mut first_byte = 0u8;
    let empty_path = if path_ptr.is_null() {
        true
    } else {
        match safe_copy_from_guest(core::slice::from_mut(&mut first_byte), path_ptr) {
            Ok(()) => first_byte == 0,
            Err(e) => return e,
        }
    };

    if (flags & AT_EMPTY_PATH) != 0 && empty_path {
        use_direct_dirfd = true;
        // Best-effort path label for `/proc/self/exe` and `AT_EXECFN`.
        let mut proc_fd = [0u8; 32];
        format_proc_fd_path(dirfd, &mut proc_fd);
        // SAFETY: `proc_fd` is NUL-terminated; `cur_path` is writable.
        let n = unsafe {
            linux_sys::readlinkat(AT_FDCWD, proc_fd.as_ptr(), cur_path.as_mut_ptr(), cur_path.len() - 1)
        };
        if !linux_sys::is_err(n) && n > 0 {
            path_len = n as usize;
            cur_path[path_len] = 0;
        } else {
            let fallback = b"/proc/self/fd\0";
            cur_path[..fallback.len()].copy_from_slice(fallback);
            path_len = fallback.len() - 1;
        }
        cur_dirfd = AT_FDCWD;
    } else {
        if path_ptr.is_null() {
            return EFAULT;
        }
        let n = match safe_copy_cstr(&mut cur_path, path_ptr) {
            Ok(n) => n,
            Err(e) => return e,
        };
        if &cur_path[..n] == b"/proc/self/exe" && g.exec_path_len > 0 {
            let en = g.exec_path_len.min(cur_path.len() - 1);
            cur_path[..en].copy_from_slice(&g.exec_path[..en]);
            cur_path[en] = 0;
            path_len = en;
            cur_dirfd = AT_FDCWD;
        } else {
            path_len = n;
        }
    }

    // Track up to 4 levels of `#!` shebang prefixes (most-recent interpreter first).
    let mut shebang_bufs = [[0u8; 256]; 8];
    let mut shebang_ptrs = [ptr::null::<u8>(); 12];
    let mut n_shebang = 0usize;
    let mut buf_used = 0usize;
    let mut orig_script_path = [0u8; PATH_MAX];
    let mut has_script_path = false;
    let mut exec_fd: i32 = -1;

    for depth in 0..5 {
        let fd = if depth == 0 && use_direct_dirfd {
            // Validate `dirfd` directly first so invalid fds return exact `-EBADF`.
            let mut dir_st = Stat::default();
            // SAFETY: `&mut dir_st` is writable.
            let fst = unsafe { linux_sys::fstat(dirfd, &raw mut dir_st) };
            if linux_sys::is_err(fst) {
                return fst;
            }
            // Re-open `/proc/self/fd/<dirfd>` with `O_RDONLY | O_CLOEXEC`:
            // this converts `O_PATH` executable descriptors into readable fds
            // and creates an independent open file description so caller offsets
            // are never disturbed. Fall back to `F_DUPFD_CLOEXEC` only when
            // `/proc` is unavailable.
            let mut proc_fd = [0u8; 32];
            format_proc_fd_path(dirfd, &mut proc_fd);
            // SAFETY: `proc_fd` is NUL-terminated.
            let reopened =
                unsafe { linux_sys::openat(AT_FDCWD, proc_fd.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
            if !linux_sys::is_err(reopened) {
                reopened as i32
            } else {
                let dup = linux_sys::fcntl(dirfd, linux_sys::F_DUPFD_CLOEXEC, 3);
                if linux_sys::is_err(dup) {
                    return dup;
                }
                dup as i32
            }
        } else {
            let mut open_flags = O_RDONLY | O_CLOEXEC;
            if depth == 0 && (flags & AT_SYMLINK_NOFOLLOW) != 0 {
                open_flags |= O_NOFOLLOW;
            }
            // SAFETY: `cur_path` is NUL-terminated.
            let opened = unsafe { linux_sys::openat(cur_dirfd, cur_path.as_ptr(), open_flags, 0) };
            if linux_sys::is_err(opened) {
                return opened;
            }
            opened as i32
        };

        let mut st = Stat::default();
        // SAFETY: `&mut st` is writable.
        if linux_sys::is_err(unsafe { linux_sys::fstat(fd, &raw mut st) }) {
            linux_sys::close(fd);
            return EACCES;
        }
        if (st.st_mode & S_IFMT) == S_IFDIR {
            linux_sys::close(fd);
            return EISDIR;
        }
        if (st.st_mode & S_IFMT) != S_IFREG {
            linux_sys::close(fd);
            return EACCES;
        }
        if depth == 0 && use_direct_dirfd {
            if (st.st_mode & 0o111) == 0 {
                linux_sys::close(fd);
                return EACCES;
            }
        } else {
            // Resolve relative `dirfd` paths into absolute paths via `/proc/self/fd/<fd>`.
            if cur_dirfd != AT_FDCWD && cur_path[0] != b'/' {
                let mut proc_fd = [0u8; 32];
                format_proc_fd_path(fd, &mut proc_fd);
                let mut resolved = [0u8; PATH_MAX];
                // SAFETY: `proc_fd` is NUL-terminated; `resolved` is writable.
                let n = unsafe {
                    linux_sys::readlinkat(
                        AT_FDCWD,
                        proc_fd.as_ptr(),
                        resolved.as_mut_ptr(),
                        resolved.len() - 1,
                    )
                };
                if !linux_sys::is_err(n) && n > 0 {
                    let n = n as usize;
                    cur_path[..n].copy_from_slice(&resolved[..n]);
                    cur_path[n] = 0;
                    path_len = n;
                    cur_dirfd = AT_FDCWD;
                }
            }
            // SAFETY: `cur_path` is NUL-terminated.
            let acc = unsafe { linux_sys::faccessat(cur_dirfd, cur_path.as_ptr(), X_OK) };
            if linux_sys::is_err(acc) {
                linux_sys::close(fd);
                return acc;
            }
        }

        let mut hdr = [0u8; 256];
        // SAFETY: `hdr` is writable for 256 bytes; `pread64` preserves caller file offset.
        let nr = unsafe { linux_sys::pread64(fd, hdr.as_mut_ptr(), hdr.len(), 0) };
        if nr <= 0 {
            linux_sys::close(fd);
            return ENOEXEC;
        }
        let hdr_slice = &hdr[..nr as usize];

        if hdr_slice.len() >= 4 && &hdr_slice[0..4] == b"\x7fELF" {
            if let Err(err) = validate_elf_fd_for_exec(fd, true) {
                linux_sys::close(fd);
                return err;
            }
            exec_fd = fd;
            break;
        }

        linux_sys::close(fd);
        let Some((interp, opt_arg)) = parse_shebang(hdr_slice) else {
            return ENOEXEC;
        };
        if !has_script_path {
            orig_script_path[..=path_len].copy_from_slice(&cur_path[..=path_len]);
            has_script_path = true;
        }
        if buf_used + 2 > shebang_bufs.len() || n_shebang + 2 > shebang_ptrs.len() {
            return ENOEXEC;
        }
        let mut level_ptrs = [ptr::null::<u8>(); 2];
        let mut level_n = 0usize;
        let in_len = interp.len().min(255);
        shebang_bufs[buf_used][..in_len].copy_from_slice(&interp[..in_len]);
        shebang_bufs[buf_used][in_len] = 0;
        level_ptrs[level_n] = shebang_bufs[buf_used].as_ptr();
        level_n += 1;
        buf_used += 1;
        if let Some(arg) = opt_arg {
            let an = arg.len().min(255);
            shebang_bufs[buf_used][..an].copy_from_slice(&arg[..an]);
            shebang_bufs[buf_used][an] = 0;
            level_ptrs[level_n] = shebang_bufs[buf_used].as_ptr();
            level_n += 1;
            buf_used += 1;
        }
        for i in (0..n_shebang).rev() {
            shebang_ptrs[i + level_n] = shebang_ptrs[i];
        }
        shebang_ptrs[..level_n].copy_from_slice(&level_ptrs[..level_n]);
        n_shebang += level_n;

        cur_path[..in_len].copy_from_slice(&interp[..in_len]);
        cur_path[in_len] = 0;
        path_len = in_len;
        cur_dirfd = AT_FDCWD;
    }

    if exec_fd < 0 {
        return ENOEXEC;
    }

    // Count guest `argv` entries fault-safely.
    let mut orig_argc = 0usize;
    if !argv_ptr.is_null() {
        loop {
            let mut ptr_bytes = [0u8; size_of::<*const u8>()];
            // SAFETY: Reading pointer-sized slot from guest `argv` array via fault-safe copy.
            let slot_ptr = unsafe { argv_ptr.add(orig_argc) }.cast::<u8>();
            if let Err(e) = safe_copy_from_guest(&mut ptr_bytes, slot_ptr) {
                linux_sys::close(exec_fd);
                return e;
            }
            let p = usize::from_ne_bytes(ptr_bytes) as *const u8;
            if p.is_null() {
                break;
            }
            orig_argc += 1;
        }
    }

    let mut fd_str = [0u8; 16];
    format_u32_decimal(exec_fd as u32, &mut fd_str);

    let vmm_extra = usize::from(g.require_vmm);
    let extra_prefix = 4 + vmm_extra + n_shebang + usize::from(has_script_path);
    let tail_start = if has_script_path && orig_argc > 0 { 1 } else { 0 };
    let tail_argc = orig_argc.saturating_sub(tail_start);
    let total_ptrs = extra_prefix + tail_argc + 1 + usize::from(!has_script_path && orig_argc == 0);

    let mut stack_argv = [ptr::null::<u8>(); 512];
    let mut heap_alloc: (*mut *const u8, usize) = (ptr::null_mut(), 0);
    let out_argv: *mut *const u8 = if total_ptrs <= stack_argv.len() {
        stack_argv.as_mut_ptr()
    } else {
        let bytes = (total_ptrs * size_of::<*const u8>()).next_multiple_of(4096);
        // SAFETY: Temporary anonymous mapping for large `argv` array.
        let m = unsafe {
            linux_sys::mmap(0, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)
        };
        if linux_sys::is_err(m) {
            linux_sys::close(exec_fd);
            return m;
        }
        heap_alloc = (m as *mut *const u8, bytes);
        m as *mut *const u8
    };

    const VMM_FLAG: &[u8] = b"--vmm\0";
    const EXEC_FD_FLAG: &[u8] = b"--exec-fd\0";
    let mut idx = 0usize;
    // SAFETY: `out_argv` has capacity `>= total_ptrs`.
    unsafe {
        *out_argv.add(idx) = launcher;
        idx += 1;
        if g.require_vmm {
            *out_argv.add(idx) = VMM_FLAG.as_ptr();
            idx += 1;
        }
        *out_argv.add(idx) = EXEC_FD_FLAG.as_ptr();
        idx += 1;
        *out_argv.add(idx) = fd_str.as_ptr();
        idx += 1;
        *out_argv.add(idx) = cur_path.as_ptr();
        idx += 1;
        for &sp in shebang_ptrs.iter().take(n_shebang) {
            *out_argv.add(idx) = sp;
            idx += 1;
        }
        if has_script_path {
            *out_argv.add(idx) = orig_script_path.as_ptr();
            idx += 1;
        } else if orig_argc == 0 {
            *out_argv.add(idx) = cur_path.as_ptr();
            idx += 1;
        }
        for i in tail_start..orig_argc {
            let mut ptr_bytes = [0u8; size_of::<*const u8>()];
            let slot_ptr = argv_ptr.add(i).cast::<u8>();
            if let Err(e) = safe_copy_from_guest(&mut ptr_bytes, slot_ptr) {
                linux_sys::close(exec_fd);
                if !heap_alloc.0.is_null() {
                    let _ = linux_sys::munmap(heap_alloc.0 as u64, heap_alloc.1);
                }
                return e;
            }
            *out_argv.add(idx) = usize::from_ne_bytes(ptr_bytes) as *const u8;
            idx += 1;
        }
        *out_argv.add(idx) = ptr::null();
    }

    // Keep `exec_fd` open across `execve` so the new `falsim-swcount` image loads
    // the exact already-validated file descriptor (`--exec-fd`).
    let _ = linux_sys::fcntl(exec_fd, F_SETFD, 0);

    // If this is a separate-tgid `CLONE_VM` child (e.g. `vfork`/`posix_spawn`),
    // a successful `execve` detaches it from the shared address space without
    // returning to `SYS_EXIT`. Account for that before entering the kernel and
    // roll back if `execve` fails.
    let separate_tgid = tls.tgid.load(Ordering::Acquire) != g.main_tgid;
    if separate_tgid {
        g.live_threads.fetch_sub(1, Ordering::AcqRel);
        tls.exited.store(2, Ordering::Release);
    }

    // SAFETY: `launcher`, `out_argv`, and `envp_ptr` satisfy `execve(2)`.
    let rc = unsafe { linux_sys::execve(launcher, out_argv, envp_ptr) };
    if separate_tgid {
        tls.exited.store(0, Ordering::Release);
        g.live_threads.fetch_add(1, Ordering::AcqRel);
    }
    linux_sys::close(exec_fd);
    if !heap_alloc.0.is_null() {
        // SAFETY: Freeing temporary mapping on failed `execve`.
        let _ = unsafe { linux_sys::munmap(heap_alloc.0 as u64, heap_alloc.1) };
    }
    rc
}

#[inline]
fn exit_exact_for_fast(tls: &mut SwcTls) {
    if tls.in_exact != 0 {
        tls.in_exact = 0;
        tls.budget -= SWC_BUDGET_BIAS;
    }
}

/// # Safety
/// Called exclusively from `swc_asm_svc` with valid `tls` and `regs`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_svc(tls: *mut SwcTls, regs: *mut SwcRegs) -> u64 {
    // SAFETY: `tls`, `regs`, and `global` are valid for this syscall trap.
    let tls_ref = unsafe { &mut *tls };
    let g_ptr = tls_ref.global;
    // SAFETY: `regs` points to the active DBI stack frame.
    let r = unsafe { &mut *regs };
    let num = r.x[8] as i64;
    let tid = tls_ref.tid.load(Ordering::Acquire);
    // SAFETY: `syscalls` is atomic; `sync_shared_branches` borrows `g_ptr` only for this call.
    unsafe {
        (*g_ptr).syscalls.fetch_add(1, Ordering::Relaxed);
        sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache);
    }

    if num == SYS_EXIT_GROUP {
        // SAFETY: Reading immutable `main_tgid` and retiring local delta before exit.
        unsafe {
            let g_ref = &*g_ptr;
            let _ = retire_local_delta(g_ref, tls_ref);
            if tls_ref.tgid.load(Ordering::Acquire) != g_ref.main_tgid {
                // Separate-tgid `CLONE_VM` child exiting: parent keeps running in
                // the shared address space, so mark this TLS reclaimable without
                // printing the parent's process-wide stats summary.
                g_ref.live_threads.fetch_sub(1, Ordering::AcqRel);
                tls_ref.exited.store(1, Ordering::Release);
            } else {
                print_stats_summary(g_ref);
            }
        }
        linux_sys::exit_group(r.x[0] as i32);
    }

    if num == SYS_EXIT {
        // SAFETY: Bank local delta (including standalone stats mode) before exiting.
        unsafe {
            let g_ref = &*g_ptr;
            let _ = retire_local_delta(g_ref, tls_ref);
            g_ref.live_threads.fetch_sub(1, Ordering::AcqRel);
        }
        tls_ref.exited.store(1, Ordering::Release);
        // SAFETY: Terminating the current thread after flushing its branch count.
        unsafe {
            let _ = linux_sys::syscall6(SYS_EXIT, r.x[0], 0, 0, 0, 0, 0);
            core::hint::unreachable_unchecked()
        }
    }

    // Any syscall returns to a fast-cache shadow block, so convert `in_exact` back to biased budget.
    exit_exact_for_fast(tls_ref);

    // SAFETY: `rewrap_exec` is immutable after startup.
    if unsafe { (*g_ptr).rewrap_exec } && (num == SYS_EXECVE || num == SYS_EXECVEAT) {
        // SAFETY: `handle_execve` only reads immutable/atomic fields of `SwcGlobal`.
        let rc = unsafe {
            let g_ref = &*g_ptr;
            if num == SYS_EXECVE {
                handle_execve(
                    g_ref,
                    tls_ref,
                    AT_FDCWD,
                    r.x[0] as *const u8,
                    r.x[1] as *const *const u8,
                    r.x[2] as *const *const u8,
                    0,
                )
            } else {
                handle_execve(
                    g_ref,
                    tls_ref,
                    r.x[0] as i32,
                    r.x[1] as *const u8,
                    r.x[2] as *const *const u8,
                    r.x[3] as *const *const u8,
                    r.x[4] as i32,
                )
            }
        };
        r.x[0] = rc as u64;
        // SAFETY: Lock is not held.
        unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
        return lookup_or_translate_next(g_ptr, tls, r.pc);
    }

    if num == SYS_CLONE {
        let flags = r.x[0];
        let guest_child_sp = r.x[1];
        if (flags & CLONE_VM) != 0 {
            let child_tls = alloc_tls(g_ptr, tls, true);
            // SAFETY: `child_tls` was freshly allocated by `alloc_tls`.
            unsafe {
                (*child_tls).init_regs = *r;
                (*child_tls).guest_x18 = r.x[18];
                (*child_tls).guest_x15 = r.x[15];
                (*g_ptr).live_threads.fetch_add(1, Ordering::AcqRel);
            }
            let saved_mask = global_lock_masked(g_ptr, tid);
            let next_shadow = {
                // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                let g = unsafe { &mut *g_ptr };
                g.threads_created += 1;
                let next_ent = translate_block_locked(g, r.pc);
                // SAFETY: `next_ent` is valid under `global_lock`.
                unsafe { (*next_ent).shadow_indirect_pc }
            };
            global_unlock_masked(g_ptr, saved_mask);

            // SAFETY: Passes valid `child_tls` and `next_shadow` to `swc_asm_do_clone`.
            let ret = unsafe {
                trampolines::swc_asm_do_clone(
                    flags,
                    guest_child_sp,
                    r.x[2],
                    r.x[3],
                    r.x[4],
                    child_tls,
                    next_shadow,
                    0,
                )
            };
            if ret < 0 {
                // SAFETY: Roll back failed clone task count.
                unsafe { (*g_ptr).live_threads.fetch_sub(1, Ordering::AcqRel) };
                unlink_and_free_tls(g_ptr, tls, child_tls);
            }
            r.x[0] = ret as u64;
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
            return next_shadow;
        }
        if guest_child_sp != 0 {
            // Private-VM `clone` with a custom child stack: hold `global_lock_masked`
            // across the clone so the child inherits a 100% consistent code cache.
            tls_ref.init_regs = *r;
            tls_ref.guest_x18 = r.x[18];
            tls_ref.guest_x15 = r.x[15];
            let saved_mask = global_lock_masked(g_ptr, tid);
            let next_shadow = {
                // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                let g = unsafe { &mut *g_ptr };
                let next_ent = translate_block_locked(g, r.pc);
                // SAFETY: `next_ent` is valid under `global_lock`.
                unsafe { (*next_ent).shadow_indirect_pc }
            };
            tls_ref.fork_saved_mask = saved_mask;
            // SAFETY: Private-VM clone gives the child its own address space copy;
            // child calls `swc_slow_clone_child_init(tls, 1)` to release the lock and restore sigmask.
            let ret = unsafe {
                trampolines::swc_asm_do_clone(
                    flags,
                    guest_child_sp,
                    r.x[2],
                    r.x[3],
                    r.x[4],
                    tls,
                    next_shadow,
                    1,
                )
            };
            global_unlock_masked(g_ptr, saved_mask);
            r.x[0] = ret as u64;
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
            return next_shadow;
        }
        // Private-VM `fork()` (same stack): serialize with translator lock so the
        // child never inherits an in-progress translation from a sibling thread.
        let saved_mask = global_lock_masked(g_ptr, tid);
        tls_ref.fork_saved_mask = saved_mask;
        // SAFETY: Forwarding guest `fork()` syscall (same stack, private VM).
        let res = unsafe {
            linux_sys::syscall6(num, r.x[0], r.x[1], r.x[2], r.x[3], r.x[4], r.x[5])
        };
        if res == 0 {
            // SAFETY: Child unlocks its private copy, restores sigmask, and re-arms budget.
            unsafe { swc_slow_clone_child_init(tls, 1) };
        } else {
            global_unlock_masked(g_ptr, saved_mask);
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
        }
        r.x[0] = res as u64;
        return lookup_or_translate_next(g_ptr, tls, r.pc);
    }

    if num == SYS_CLONE3 {
        let orig_args = r.x[0] as *const CloneArgs;
        let sz = r.x[1] as usize;
        if orig_args.is_null() || sz < 64 {
            // Let Linux return the exact `-EFAULT` / `-EINVAL` for malformed calls.
            // SAFETY: Forwarding invalid `clone3` arguments to kernel.
            let res = unsafe {
                linux_sys::syscall6(num, r.x[0], r.x[1], r.x[2], r.x[3], r.x[4], r.x[5])
            };
            r.x[0] = res as u64;
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
            return lookup_or_translate_next(g_ptr, tls, r.pc);
        }
        if sz > 4096 {
            r.x[0] = E2BIG as u64;
            return lookup_or_translate_next(g_ptr, tls, r.pc);
        }
        let mut copy = CloneArgs::default();
        let copy_sz = sz.min(size_of::<CloneArgs>());
        // SAFETY: Fault-safe read of guest `clone_args` into `copy`.
        let dst_slice = unsafe {
            core::slice::from_raw_parts_mut((&raw mut copy).cast::<u8>(), copy_sz)
        };
        if let Err(e) = safe_copy_from_guest(dst_slice, orig_args.cast::<u8>()) {
            r.x[0] = e as u64;
            return lookup_or_translate_next(g_ptr, tls, r.pc);
        }
        // Enforce Linux `copy_struct_from_user` semantics for trailing extension bytes.
        if sz > size_of::<CloneArgs>() {
            let mut off = size_of::<CloneArgs>();
            let mut ext_buf = [0u8; 64];
            while off < sz {
                let chunk = (sz - off).min(ext_buf.len());
                // SAFETY: Reading trailing extension bytes fault-safely.
                let src = unsafe { orig_args.cast::<u8>().add(off) };
                if let Err(e) = safe_copy_from_guest(&mut ext_buf[..chunk], src) {
                    r.x[0] = e as u64;
                    return lookup_or_translate_next(g_ptr, tls, r.pc);
                }
                if ext_buf[..chunk].iter().any(|&b| b != 0) {
                    r.x[0] = E2BIG as u64;
                    return lookup_or_translate_next(g_ptr, tls, r.pc);
                }
                off += chunk;
            }
        }
        // Mirror Linux `clone3_stack_valid` (`access_ok` user VA range + pairing + overflow).
        // SAFETY: `user_va_limit` is immutable after startup.
        let user_va_limit = unsafe { (*g_ptr).user_va_limit };
        let Some(stack_end) = copy.stack.checked_add(copy.stack_size) else {
            r.x[0] = EINVAL as u64;
            return lookup_or_translate_next(g_ptr, tls, r.pc);
        };
        if (copy.stack == 0) != (copy.stack_size == 0) || stack_end > user_va_limit {
            r.x[0] = EINVAL as u64;
            return lookup_or_translate_next(g_ptr, tls, r.pc);
        }

        let flags = copy.flags;
        if (flags & CLONE_VM) != 0 {
            let child_tls = alloc_tls(g_ptr, tls, true);
            // SAFETY: `child_tls` was freshly allocated.
            unsafe {
                (*child_tls).init_regs = *r;
                (*child_tls).guest_x18 = r.x[18];
                (*child_tls).guest_x15 = r.x[15];
                (*g_ptr).live_threads.fetch_add(1, Ordering::AcqRel);
            }
            let guest_child_sp = stack_end;
            // SAFETY: `child_tls` is valid.
            copy.stack = unsafe { (*child_tls).dbi_stack_base as u64 };
            copy.stack_size = SWC_DBI_STACK_SIZE as u64;

            let saved_mask = global_lock_masked(g_ptr, tid);
            let next_shadow = {
                // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                let g = unsafe { &mut *g_ptr };
                g.threads_created += 1;
                let next_ent = translate_block_locked(g, r.pc);
                // SAFETY: `next_ent` is valid under `global_lock`.
                unsafe { (*next_ent).shadow_indirect_pc }
            };
            global_unlock_masked(g_ptr, saved_mask);

            // SAFETY: Passes valid staged `copy`, `child_tls`, and `next_shadow`.
            let ret = unsafe {
                trampolines::swc_asm_do_clone3(
                    &raw const copy,
                    copy_sz,
                    guest_child_sp,
                    child_tls,
                    next_shadow,
                    0,
                )
            };
            if ret < 0 {
                // SAFETY: Roll back failed clone task count.
                unsafe { (*g_ptr).live_threads.fetch_sub(1, Ordering::AcqRel) };
                unlink_and_free_tls(g_ptr, tls, child_tls);
            }
            r.x[0] = ret as u64;
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
            return next_shadow;
        }
        if copy.stack != 0 {
            // Private-VM `clone3` with a custom child stack: hold `global_lock_masked`
            // across clone3 so the child inherits a consistent code cache.
            let guest_child_sp = stack_end;
            tls_ref.init_regs = *r;
            tls_ref.guest_x18 = r.x[18];
            tls_ref.guest_x15 = r.x[15];
            copy.stack = tls_ref.dbi_stack_base as u64;
            copy.stack_size = SWC_DBI_STACK_SIZE as u64;
            let saved_mask = global_lock_masked(g_ptr, tid);
            let next_shadow = {
                // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                let g = unsafe { &mut *g_ptr };
                let next_ent = translate_block_locked(g, r.pc);
                // SAFETY: `next_ent` is valid under `global_lock`.
                unsafe { (*next_ent).shadow_indirect_pc }
            };
            tls_ref.fork_saved_mask = saved_mask;
            // SAFETY: Private-VM clone3 gives the child its own address space copy.
            let ret = unsafe {
                trampolines::swc_asm_do_clone3(
                    &raw const copy,
                    copy_sz,
                    guest_child_sp,
                    tls,
                    next_shadow,
                    1,
                )
            };
            global_unlock_masked(g_ptr, saved_mask);
            r.x[0] = ret as u64;
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
            return next_shadow;
        }
        // Private-VM `clone3` without custom stack (`fork`-like): serialize with
        // translator lock and execute with the validated staged `copy`.
        let saved_mask = global_lock_masked(g_ptr, tid);
        tls_ref.fork_saved_mask = saved_mask;
        // SAFETY: `&copy` is a valid staged `CloneArgs` of size `copy_sz`.
        let res = unsafe {
            linux_sys::syscall6(SYS_CLONE3, (&raw const copy) as u64, copy_sz as u64, 0, 0, 0, 0)
        };
        if res == 0 {
            // SAFETY: Child unlocks its private copy, restores sigmask, and re-arms budget.
            unsafe { swc_slow_clone_child_init(tls, 1) };
        } else {
            global_unlock_masked(g_ptr, saved_mask);
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
        }
        r.x[0] = res as u64;
        return lookup_or_translate_next(g_ptr, tls, r.pc);
    }

    if num == SYS_RT_SIGACTION {
        let sig = r.x[0] as i32;
        let act = r.x[1] as *const KernelSigaction;
        let oldact = r.x[2] as *mut KernelSigaction;
        let sigsetsize = r.x[3] as usize;
        if (1..=64).contains(&sig) {
            let mut guest_act = KernelSigaction::default();
            let mut kernel_act = KernelSigaction::default();
            let mut has_act = false;
            if !act.is_null() {
                // SAFETY: Fault-safe read of guest `KernelSigaction`.
                let act_slice = unsafe {
                    core::slice::from_raw_parts_mut(
                        (&raw mut guest_act).cast::<u8>(),
                        size_of::<KernelSigaction>(),
                    )
                };
                if let Err(e) = safe_copy_from_guest(act_slice, act.cast::<u8>()) {
                    r.x[0] = e as u64;
                    return lookup_or_translate_next(g_ptr, tls, r.pc);
                }
                has_act = true;
                kernel_act = guest_act;
                if guest_act.sa_handler != SIG_DFL && guest_act.sa_handler != SIG_IGN {
                    kernel_act.sa_handler = swc_signal_handler as *const () as usize as u64;
                    let base_flags = guest_act.sa_flags
                        & (SA_NOCLDSTOP
                            | SA_NOCLDWAIT
                            | SA_ONSTACK
                            | SA_RESTART
                            | SA_NODEFER
                            | SA_RESETHAND);
                    kernel_act.sa_flags = base_flags | SA_SIGINFO | SA_RESTORER;
                    kernel_act.sa_restorer =
                        trampolines::swc_asm_sa_restorer as *const () as usize as u64;
                }
            }

            // Serialize kernel `rt_sigaction` AND `guest_sa` publication under
            // `global_lock_masked` so no signal delivery (including `SA_RESETHAND`)
            // can observe a mismatch between kernel disposition and `guest_sa`.
            let saved_mask = global_lock_masked(g_ptr, tid);
            let outcome = {
                let mut kernel_old = KernelSigaction::default();
                let k_act_ptr = if has_act {
                    &raw const kernel_act
                } else {
                    ptr::null()
                };
                // SAFETY: Valid kernel pointers for `rt_sigaction(2)`.
                let res = unsafe {
                    linux_sys::rt_sigaction(sig, k_act_ptr, &raw mut kernel_old, sigsetsize)
                };
                if linux_sys::is_err(res) {
                    Err(res)
                } else {
                    // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                    let g = unsafe { &mut *g_ptr };
                    let prev = if g.guest_sa_init[sig as usize] != 0 {
                        g.guest_sa[sig as usize]
                    } else {
                        kernel_old
                    };
                    let mut write_err = None;
                    if !oldact.is_null() {
                        // SAFETY: `prev` is POD `KernelSigaction`.
                        let prev_bytes = unsafe {
                            core::slice::from_raw_parts(
                                (&raw const prev).cast::<u8>(),
                                size_of::<KernelSigaction>(),
                            )
                        };
                        if let Err(e) = safe_copy_to_guest(oldact.cast::<u8>(), prev_bytes) {
                            write_err = Some(e);
                        }
                    }
                    if let Some(e) = write_err {
                        if has_act {
                            // SAFETY: Rolling back kernel disposition on EFAULT under lock.
                            let _ = unsafe {
                                linux_sys::rt_sigaction(
                                    sig,
                                    &raw const kernel_old,
                                    ptr::null_mut(),
                                    sigsetsize,
                                )
                            };
                        }
                        Err(e)
                    } else {
                        if has_act {
                            g.guest_sa[sig as usize] = guest_act;
                            g.guest_sa_init[sig as usize] = 1;
                        }
                        let next_ent = translate_block_locked(g, r.pc);
                        // SAFETY: `next_ent` is valid under `global_lock`.
                        Ok(unsafe { (*next_ent).shadow_indirect_pc })
                    }
                }
            };
            global_unlock_masked(g_ptr, saved_mask);
            // SAFETY: Lock is not held.
            unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
            match outcome {
                Ok(next_shadow) => {
                    r.x[0] = 0;
                    return next_shadow;
                }
                Err(e) => {
                    r.x[0] = e as u64;
                    return lookup_or_translate_next(g_ptr, tls, r.pc);
                }
            }
        }
    }

    // SAFETY: `exec_path_len` and `exec_path` are immutable after startup.
    let exec_path_len = unsafe { (*g_ptr).exec_path_len };
    if num == SYS_READLINKAT && exec_path_len > 0 {
        let path_ptr = r.x[1] as *const u8;
        if !path_ptr.is_null() {
            let mut pbuf = [0u8; 64];
            if let Ok(plen) = safe_copy_cstr(&mut pbuf, path_ptr)
                && &pbuf[..plen] == b"/proc/self/exe"
            {
                let buf = r.x[2] as *mut u8;
                let bufsiz = r.x[3] as usize;
                let n = exec_path_len.min(bufsiz);
                // SAFETY: `exec_path[..n]` is immutable after startup.
                let slice = unsafe { &(&(*g_ptr).exec_path)[..n] };
                match safe_copy_to_guest(buf, slice) {
                    Ok(()) => r.x[0] = n as u64,
                    Err(e) => r.x[0] = e as u64,
                }
                return lookup_or_translate_next(g_ptr, tls, r.pc);
            }
        }
    }

    let a0 = r.x[0];
    let a1 = r.x[1];
    let a2 = r.x[2];
    // SAFETY: Forwarding guest's own syscall arguments directly to Linux.
    let res = unsafe { linux_sys::syscall6(num, a0, a1, a2, r.x[3], r.x[4], r.x[5]) };
    r.x[0] = res as u64;

    if !linux_sys::is_err(res) {
        let page_align_range = |addr: u64, len: u64| -> (u64, u64) {
            let start = addr & !0xFFF;
            let end = addr.saturating_add(len).saturating_add(0xFFF) & !0xFFF;
            (start, end.saturating_sub(start))
        };
        if num == SYS_MUNMAP || num == SYS_MPROTECT {
            let (start, len) = page_align_range(a0, a1);
            let saved_mask = global_lock_masked(g_ptr, tid);
            {
                // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                let g = unsafe { &mut *g_ptr };
                invalidate_range_locked(g, start, len);
            }
            global_unlock_masked(g_ptr, saved_mask);
        } else if num == SYS_MMAP {
            if (a2 & (PROT_EXEC as u64)) != 0 || a0 != 0 {
                let (start, len) = page_align_range(res as u64, a1);
                let saved_mask = global_lock_masked(g_ptr, tid);
                {
                    // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                    let g = unsafe { &mut *g_ptr };
                    invalidate_range_locked(g, start, len);
                }
                global_unlock_masked(g_ptr, saved_mask);
            }
        } else if num == SYS_MREMAP {
            let (old_s, old_l) = page_align_range(a0, a1);
            let (new_s, new_l) = page_align_range(res as u64, a2);
            let saved_mask = global_lock_masked(g_ptr, tid);
            {
                // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
                let g = unsafe { &mut *g_ptr };
                invalidate_range_locked(g, old_s, old_l);
                invalidate_range_locked(g, new_s, new_l);
            }
            global_unlock_masked(g_ptr, saved_mask);
        }
    }

    // Refresh target slice after guest syscall in case the VMM updated `target_branches`
    // (e.g. guest armed a timer or VMM set a new cluster slice horizon).
    // SAFETY: Lock is not held.
    unsafe { sync_shared_branches(&*g_ptr, tls_ref, None, BudgetTarget::FastCache) };
    lookup_or_translate_next(g_ptr, tls, r.pc)
}

fn lookup_or_translate_next(g_ptr: *mut SwcGlobal, tls: *mut SwcTls, pc: u64) -> u64 {
    {
        // SAFETY: Shared read scope ends before any mutable lock acquisition.
        let g_ref = unsafe { &*g_ptr };
        let seq1 = g_ref.inv_seq.load(Ordering::Acquire);
        if (seq1 & 1) == 0
            && let Some(next_shadow) = block_map_find_lockfree(g_ref, pc)
        {
            core::sync::atomic::fence(Ordering::Acquire);
            if g_ref.inv_seq.load(Ordering::Relaxed) == seq1 {
                return next_shadow;
            }
        }
    }

    let tid = if tls.is_null() {
        0
    } else {
        // SAFETY: `tls` is valid for the calling thread.
        unsafe { (*tls).tid.load(Ordering::Acquire) }
    };
    let saved_mask = global_lock_masked(g_ptr, tid);
    let next_shadow = {
        // SAFETY: Holding `global_lock` grants exclusive access to `g_ptr`.
        let g = unsafe { &mut *g_ptr };
        let next_ent = translate_block_locked(g, pc);
        // SAFETY: `next_ent` is valid under `global_lock`.
        unsafe { (*next_ent).shadow_indirect_pc }
    };
    global_unlock_masked(g_ptr, saved_mask);
    if !tls.is_null() {
        // SAFETY: Lock is not held.
        unsafe { sync_shared_branches(&*g_ptr, &mut *tls, None, BudgetTarget::FastCache) };
    }
    next_shadow
}

/* ---------- Runtime initialization and guest entry ---------- */

/// # Safety
/// `envp` must be a NULL-terminated array of NUL-terminated C strings.
unsafe fn find_env<'a>(envp: *const *const u8, key: &[u8]) -> Option<&'a [u8]> {
    if envp.is_null() {
        return None;
    }
    let mut i = 0usize;
    loop {
        // SAFETY: `envp` is NULL-terminated.
        let p = unsafe { *envp.add(i) };
        if p.is_null() {
            return None;
        }
        // SAFETY: Each entry is a NUL-terminated C string.
        let s = unsafe { linux_sys::cstr_bytes(p) };
        if s.len() > key.len() && &s[..key.len()] == key && s[key.len()] == b'=' {
            return Some(&s[key.len() + 1..]);
        }
        i += 1;
    }
}

/// Initialize the freestanding DBI runtime and enter guest execution at `orig_entry_pc`.
///
/// # Safety
/// `orig_entry_pc` and `guest_sp` must be a valid Linux ELF entry point and initial stack;
/// `envp` and `exec_path` must be valid NUL-terminated C pointers (or null).
pub unsafe fn start(
    orig_entry_pc: u64,
    guest_sp: u64,
    envp: *const *const u8,
    exec_path: *const u8,
    require_vmm: bool,
) -> ! {
    let g_ptr = alloc_anon_rw(size_of::<SwcGlobal>()).cast::<SwcGlobal>();
    // SAFETY: `g_ptr` is freshly mmap'd zeroed memory sized for `SwcGlobal`.
    let g = unsafe { &mut *g_ptr };
    GLOBAL_PTR.store(g_ptr as u64, Ordering::Release);

    g.mode = Mode::EveryCond;
    g.ras_mode = RasMode::Off;
    g.ic_mode = IcMode::All;
    g.require_vmm = require_vmm;
    g.main_tgid = linux_sys::getpid();
    g.user_va_limit = if guest_sp < (1u64 << 48) {
        1u64 << 48
    } else if guest_sp < (1u64 << 52) {
        1u64 << 52
    } else {
        1u64 << 56
    };
    g.live_threads = AtomicU64::new(1);
    g.icache_line_size = (4u64 << (read_ctr_el0() & 0xF)).max(16);

    // Record our own executable path (`/proc/self/exe`) so `execve` re-wrapping
    // can locate `falsim-swcount` even outside Falsim VMs (`SWC_REWRAP_EXEC=1`).
    const PROC_SELF_EXE: &[u8] = b"/proc/self/exe\0";
    // SAFETY: Constant NUL-terminated path and writable `g.self_path`.
    let sn = unsafe {
        linux_sys::readlinkat(
            AT_FDCWD,
            PROC_SELF_EXE.as_ptr(),
            g.self_path.as_mut_ptr(),
            g.self_path.len() - 1,
        )
    };
    if !linux_sys::is_err(sn) && sn > 0 {
        g.self_path_len = sn as usize;
        g.self_path[g.self_path_len] = 0;
    }

    // Attach to the Falsim guest kernel `/dev/falsim-swcount` shared page when active,
    // then immediately close the fd so zero internal descriptors exist in any guest
    // file table (preemption notifications use `msync(shared_page, 4096, MS_SYNC)`).
    const SWC_DEV_PATH: &[u8] = b"/dev/falsim-swcount\0";
    // SAFETY: Constant NUL-terminated device path.
    let raw_fd = unsafe { linux_sys::openat(AT_FDCWD, SWC_DEV_PATH.as_ptr(), O_RDWR | O_CLOEXEC, 0) };
    if !linux_sys::is_err(raw_fd) {
        let fd = raw_fd as i32;
        // SAFETY: Mapping the 1-page `/dev/falsim-swcount` shared page.
        let m = unsafe {
            linux_sys::mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
        };
        linux_sys::close(fd);
        if !linux_sys::is_err(m) {
            let sp = m as *mut SwcSharedPage;
            // SAFETY: `sp` is a valid 4 KiB mapping returned by `mmap`.
            let flags = unsafe { (*sp).flags.load(Ordering::Acquire) };
            if (flags & SWC_SHARED_FLAG_ACTIVE) != 0 {
                g.shared_page = sp;
                g.rewrap_exec = true;
            } else {
                // SAFETY: Unmapping inactive shared page.
                let _ = unsafe { linux_sys::munmap(m as u64, 4096) };
            }
        }
    }

    if require_vmm && g.shared_page.is_null() {
        linux_sys::write_stderr(
            b"falsim-swcount: --vmm requires active /dev/falsim-swcount shared page\n",
        );
        linux_sys::exit_group(126);
    }

    // Only honor standalone/benchmark env overrides outside VMM-managed execution
    // so guest environment variables cannot disable or spoof VMM branch counting.
    if !require_vmm && g.shared_page.is_null() {
        // SAFETY: `envp` is valid per caller contract.
        if let Some(v) = unsafe { find_env(envp, b"SWC_REWRAP_EXEC") }
            && v.first() == Some(&b'1')
        {
            g.rewrap_exec = true;
        }
        // SAFETY: `envp` is valid per caller contract.
        if let Some(m) = unsafe { find_env(envp, b"SWC_MODE") } {
            if m == b"dbi_only" {
                g.mode = Mode::DbiOnly;
            } else if m == b"backedge" {
                g.mode = Mode::Backedge;
            } else if m == b"cond" {
                g.mode = Mode::EveryCond;
            }
        }
        // SAFETY: `envp` is valid per caller contract.
        if let Some(ic) = unsafe { find_env(envp, b"SWC_IC") } {
            if ic == b"0" || ic == b"off" {
                g.ic_mode = IcMode::Off;
            } else if ic == b"1" || ic == b"callbr" {
                g.ic_mode = IcMode::CallBr;
            } else if ic == b"2" || ic == b"all" {
                g.ic_mode = IcMode::All;
            }
        }
        // SAFETY: `envp` is valid per caller contract.
        if let Some(r) = unsafe { find_env(envp, b"SWC_RAS") } {
            if r == b"off" {
                g.ras_mode = RasMode::Off;
            } else if r == b"sw" {
                g.ras_mode = RasMode::Sw;
            } else if r == b"hw" {
                g.ras_mode = RasMode::Hw;
            }
        }
        // SAFETY: `envp` is valid per caller contract.
        if let Some(p) = unsafe { find_env(envp, b"SWC_PREEMPT_EVERY") } {
            g.preempt_every = linux_sys::parse_u64(p);
        }
        // SAFETY: `envp` is valid per caller contract.
        if let Some(s) = unsafe { find_env(envp, b"SWC_STATS") } {
            if s.first() == Some(&b'1') {
                g.print_stats = true;
            } else if s.first() == Some(&b'2') {
                g.print_stats = true;
                g.stats_detail = true;
            }
        }
    }

    if !exec_path.is_null() {
        // SAFETY: `exec_path` is a NUL-terminated C string per caller contract.
        let bytes = unsafe { linux_sys::cstr_bytes(exec_path) };
        if bytes.len() >= g.exec_path.len() {
            linux_sys::write_stderr(b"falsim-swcount: executable path exceeds PATH_MAX\n");
            linux_sys::exit_group(126);
        }
        g.exec_path[..bytes.len()].copy_from_slice(bytes);
        g.exec_path[bytes.len()] = 0;
        g.exec_path_len = bytes.len();
    }

    // SAFETY: Anonymous RWX allocation for the shadow code cache.
    let code = unsafe {
        linux_sys::mmap(
            0,
            SWC_CODE_CACHE_SIZE,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        )
    };
    if linux_sys::is_err(code) {
        linux_sys::write_stderr(b"falsim-swcount: mmap code cache failed\n");
        linux_sys::exit_group(120);
    }
    g.code_base = code as *mut u8;
    g.code_cap = SWC_CODE_CACHE_SIZE;
    emit_shared_indirect_stubs(g);
    g.block_map = alloc_anon_rw(SWC_BLOCK_MAP_SIZE * size_of::<BlockEntry>()).cast::<BlockEntry>();
    g.page_map = alloc_anon_rw(SWC_PAGE_MAP_SIZE * size_of::<PageSlot>()).cast::<PageSlot>();
    g.page_bitmap = alloc_anon_rw(SWC_PAGE_BITMAP_SIZE).cast::<AtomicU8>();
    g.edge_pool = alloc_anon_rw(SWC_EDGE_POOL_SIZE * size_of::<Edge>()).cast::<Edge>();
    g.pnode_pool = alloc_anon_rw(SWC_PNODE_POOL_SIZE * size_of::<PageNode>()).cast::<PageNode>();

    // Fresh MAP_ANONYMOUS pages are already zero-filled lazily; only install the
    // signal-return sentinel without faulting in all 12 MiB of maps up front.
    let sig_ret = trampolines::swc_asm_sig_return_tramp as *const () as usize as u64;
    let sig_idx = block_hash_pc(SWC_SIG_RETURN_SENTINEL) & SWC_BLOCK_MAP_MASK;
    // SAFETY: `sig_idx < SWC_BLOCK_MAP_SIZE`.
    unsafe {
        let ent = g.block_map.add(sig_idx);
        AtomicU64::from_ptr(&raw mut (*ent).shadow_indirect_pc).store(sig_ret, Ordering::Relaxed);
        AtomicU64::from_ptr(&raw mut (*ent).orig_pc)
            .store(SWC_SIG_RETURN_SENTINEL, Ordering::Release);
    }
    g.block_count = 1;
    g.start_ts = linux_sys::clock_gettime(CLOCK_MONOTONIC);

    let main_tls = alloc_tls(g_ptr, ptr::null_mut(), true);
    // SAFETY: `main_tls` was freshly allocated by `alloc_tls`.
    unsafe {
        (*main_tls).tid.store(linux_sys::gettid(), Ordering::Release);
        (*main_tls).tgid.store(g.main_tgid, Ordering::Release);
    }
    let entry = translate_block_locked(g, orig_entry_pc);
    // SAFETY: `entry` is freshly translated; enters guest `_start` and never returns.
    let direct = unsafe { (*entry).shadow_direct_pc() };
    // SAFETY: `main_tls`, `direct`, and `guest_sp` are valid.
    unsafe { trampolines::swc_asm_start_guest(main_tls, direct, guest_sp) }
}
