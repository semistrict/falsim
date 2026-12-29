//! Core freestanding Linux AArch64 shadow code-cache binary rewriter runtime.

use core::arch::asm;
use core::mem::{MaybeUninit, offset_of};
use core::ptr;
use core::sync::atomic::{AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::aarch64_gpr::{
    GprInfo, GprMode, ReservedUsage, classify_gpr, may_touch_15_or_18, reserved_usage,
};
use crate::encode::{
    self, SWC_IND_SIZE, SWC_IND_STRIDE_LSL, SWC_IND_WAYS, SWC_RAS_BITS, SWC_RAS_BYTES,
    block_hash_pc, branch_insn_offset, ind_hash_pc, patch_branch_insn, sext,
};
use crate::linux_sys::{
    self, AT_EMPTY_PATH, AT_FDCWD, CLOCK_MONOTONIC, CLONE_VM, CloneArgs, EACCES, EISDIR, ENOEXEC,
    F_DUPFD_CLOEXEC, KernelSigaction, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, O_CLOEXEC, O_RDONLY,
    O_RDWR, PROT_EXEC, PROT_READ, PROT_WRITE, S_IFDIR, S_IFMT, S_IFREG, SA_NODEFER, SA_ONSTACK,
    SA_RESETHAND, SA_RESTART, SA_RESTORER, SA_SIGINFO, SIG_DFL, SIG_IGN, SYS_CLONE, SYS_CLONE3,
    SYS_CLOSE, SYS_CLOSE_RANGE, SYS_DUP3, SYS_EXECVE, SYS_EXECVEAT, SYS_EXIT, SYS_EXIT_GROUP,
    SYS_MMAP, SYS_MPROTECT, SYS_MREMAP, SYS_MUNMAP, SYS_READLINKAT, SYS_RT_SIGACTION, Stat,
    Timespec, UContext, X_OK,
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
/// High fd floor for keeping `/dev/falsim-swcount` out of guest fd ranges.
const SWC_RESERVED_FD_MIN: u64 = 1020;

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

#[derive(Debug)]
#[repr(C)]
pub struct SwcGlobal {
    lock: AtomicU32,
    mode: Mode,
    ras_mode: RasMode,
    ic_mode: IcMode,
    preempt_every: u64,
    print_stats: bool,
    stats_detail: bool,

    code_base: *mut u8,
    code_cap: usize,
    chunk_idx: usize,
    hot_pos: usize,
    cold_pos: usize,
    shared_stubs_end: usize,
    shared_ways123_pc: u64,
    shared_exact_pc: u64,
    shared_chain_pc: u64,
    inv_seq: AtomicU64,
    inv_depth: u32,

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
    exec_path: [u8; 512],
    exec_path_len: usize,
    self_path: [u8; 512],
    self_path_len: usize,
    shared_page: *mut SwcSharedPage,
    swc_fd: i32,
    rewrap_exec: bool,

    tls_head: *mut SwcTls,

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

#[inline]
fn global_lock(g: &SwcGlobal) {
    let mut spins = 0u32;
    while g
        .lock
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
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
}

#[inline]
fn global_unlock(g: &SwcGlobal) {
    g.lock.store(0, Ordering::Release);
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
        // SAFETY: `cur < SWC_PAGE_MAP_SIZE`.
        let slot = unsafe { g.page_map.add(cur) };
        // SAFETY: `slot` is valid for the lifetime of `SwcGlobal`.
        let k = unsafe { (*slot).page_key };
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
        let slot = unsafe { &mut *g.page_map.add(cur) };
        if slot.page_key == 0 {
            slot.page_key = key;
            slot.head = 0;
            g.page_count += 1;
        }
        if slot.page_key == key {
            g.pnode_used += 1;
            let ni = g.pnode_used as usize;
            // SAFETY: `ni < SWC_PNODE_POOL_SIZE`, exclusively owned under `global_lock`.
            unsafe {
                *g.pnode_pool.add(ni) = PageNode {
                    block_idx,
                    next: slot.head,
                };
            }
            slot.head = g.pnode_used;
            return;
        }
    }
}

fn page_set_contains(g: &SwcGlobal, page_addr: u64) -> bool {
    let Some(slot) = page_map_find(g, page_addr) else {
        return false;
    };
    // SAFETY: `slot` is valid and `head` is a plain u32 field.
    unsafe { (*slot).head != 0 }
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

fn ind_cache_put(tls: &mut SwcTls, orig_pc: u64, shadow_indirect_pc: u64) {
    let base = ind_hash_pc(orig_pc) * SWC_IND_WAYS;
    // SAFETY: `base + SWC_IND_WAYS <= SWC_IND_SIZE` and `ind_entries` belongs exclusively to `tls`.
    unsafe {
        let mut hit = SWC_IND_WAYS - 1;
        for w in 0..SWC_IND_WAYS {
            if (*tls.ind_entries.add(base + w)).orig_pc == orig_pc {
                hit = w;
                break;
            }
        }
        for w in (1..=hit).rev() {
            let prev = *tls.ind_entries.add(base + w - 1);
            *tls.ind_entries.add(base + w) = prev;
        }
        *tls.ind_entries.add(base) = IndEntry {
            orig_pc,
            shadow_pc: shadow_indirect_pc,
        };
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
    g.chunk_idx = 0;
    g.hot_pos = g.shared_stubs_end;
    g.cold_pos = 0;
    g.block_count = 0;
    g.page_count = 0;
    g.edge_used = 0;
    g.pnode_used = 0;

    // SAFETY: `block_map`, `page_map`, and `page_bitmap` are mmap'd to their respective sizes.
    unsafe {
        ptr::write_bytes(g.block_map, 0, SWC_BLOCK_MAP_SIZE);
        ptr::write_bytes(g.page_map, 0, SWC_PAGE_MAP_SIZE);
        ptr::write_bytes(g.page_bitmap.cast::<u8>(), 0, SWC_PAGE_BITMAP_SIZE);
    }

    let sig_ret = trampolines::swc_asm_sig_return_tramp as *const () as usize as u64;
    let idx = block_hash_pc(SWC_SIG_RETURN_SENTINEL) & SWC_BLOCK_MAP_MASK;
    // SAFETY: `idx < SWC_BLOCK_MAP_SIZE`.
    unsafe {
        let ent = g.block_map.add(idx);
        (*ent).orig_pc = SWC_SIG_RETURN_SENTINEL;
        (*ent).shadow_indirect_pc = sig_ret;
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
    if g.block_count * 2 >= SWC_BLOCK_MAP_SIZE {
        flush_cache_locked(g);
    }
    let idx = block_hash_pc(orig_pc) & SWC_BLOCK_MAP_MASK;
    let mut first_tomb: Option<(*mut BlockEntry, usize)> = None;
    for probe in 0..SWC_BLOCK_MAP_SIZE {
        let cur = (idx + probe) & SWC_BLOCK_MAP_MASK;
        // SAFETY: `cur < SWC_BLOCK_MAP_SIZE`.
        let ent = unsafe { g.block_map.add(cur) };
        // SAFETY: `ent` is valid under `global_lock`.
        let key = unsafe { (*ent).orig_pc };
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
            // SAFETY: `slot` is valid and uniquely held under `global_lock`.
            unsafe {
                *slot = BlockEntry {
                    orig_pc,
                    shadow_indirect_pc: 0,
                    orig_len: 0,
                    shadow_len: 0,
                    incoming_head: 0,
                    inline_mask: 0,
                };
            }
            return (slot, slot_idx as u32);
        }
    }
    linux_sys::exit_group(124);
}

/* ---------- Emitters: counting, edges, x18/x28 virtualization, RAS ---------- */

fn block_has_counted_branch(mode: Mode, ras_mode: RasMode, orig_pc: u64) -> bool {
    if mode == Mode::DbiOnly {
        return false;
    }
    let mut pc = orig_pc;
    for _ in 0..SWC_MAX_BLOCK_INSNS {
        // SAFETY: `pc` is an executable guest instruction address.
        let insn = unsafe { ptr::read_unaligned(pc as *const u32) };
        if (insn & 0x7C00_0000) == 0x1400_0000 {
            let is_bl = (insn & 0x8000_0000) != 0;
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
            if mode == Mode::EveryCond {
                return true;
            }
            let off = if is_tbz {
                sext(((insn >> 5) & 0x3FFF) as u64, 14) << 2
            } else {
                sext(((insn >> 5) & 0x7_FFFF) as u64, 19) << 2
            };
            if pc.wrapping_add(off as u64) <= pc {
                return true;
            }
        }
        let masked_br = insn & 0xFFFF_FC1F;
        if masked_br == 0xD61F_0000 || masked_br == 0xD63F_0000 || masked_br == 0xD65F_0000 {
            if masked_br == 0xD65F_0000 && mode == Mode::Backedge {
                return true;
            }
            break;
        }
        if (insn & 0xFFE0_001F) == 0xD400_0001 {
            break;
        }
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

        let mut s_rn = rn;
        if rn_res {
            s_rn = 11;
            e.emit32(encode::str_uoff(11, TLS_REG, scratch_offset_for_reg(11)));
            e.emit32(encode::ldr_uoff(
                11,
                TLS_REG,
                if rn == BUDGET_REG {
                    offset_of!(SwcTls, guest_x18)
                } else {
                    offset_of!(SwcTls, guest_x15)
                },
            ));
        }
        let p1 = if (used_mask & (3u32 << 12)) == 0 { 12 } else { 16 };
        let p2 = if p1 == 12 { 16 } else { 12 };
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
            e.emit32(encode::ldr_uoff(11, TLS_REG, scratch_offset_for_reg(11)));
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
    e.emit32(encode::add_imm_lsl12(17, TLS_REG, 1));
    e.emit32(encode::eor_lsr(SCR2, 16, 16, 16));
    e.emit32(encode::and_ind_mask_shl2(SCR2, SCR2));
    e.emit32(encode::add_lsl(17, 17, SCR2, SWC_IND_STRIDE_LSL));

    let mut hit_sites = [0u64; 3];
    let n_extra = SWC_IND_WAYS - 1;
    for (idx, site) in hit_sites.iter_mut().enumerate().take(n_extra) {
        let off = (idx + 1) * 16;
        e.emit32(encode::ldr_uoff(SCR2, 17, off));
        e.emit32(encode::eor_lsr(SCR2, SCR2, 16, 0));
        *site = e.pc();
        e.emit32(encode::cbz(SCR2, 0));
    }

    e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, ind_miss_fn)));
    e.emit32(encode::br(17));

    for (idx, &site) in hit_sites.iter().enumerate().take(n_extra) {
        let way_off = (idx + 1) * 16;
        let off = way_off + 8;
        let target_pc = e.pc();
        e.patch32(site, encode::cbz(SCR2, target_pc.wrapping_sub(site) as i64));
        e.emit32(encode::ldr_uoff(SCR2, 17, off));
        e.emit32(encode::str_uoff(13, TLS_REG, offset_of!(SwcTls, scratch) + 24));
        e.emit32(encode::str_uoff(12, TLS_REG, offset_of!(SwcTls, scratch_x12)));
        e.emit32(encode::ldp_off(13, 12, 17, 0));
        e.emit32(encode::stp_off(13, 12, 17, way_off as i32));
        e.emit32(encode::stp_off(16, SCR2, 17, 0));
        e.emit32(encode::ldr_uoff(12, TLS_REG, offset_of!(SwcTls, scratch_x12)));
        e.emit32(encode::ldr_uoff(13, TLS_REG, offset_of!(SwcTls, scratch) + 24));
        e.emit32(encode::mov_reg(17, SCR2));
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
        // Reject any other BR / BLR / RET.
        let masked_br = insn & 0xFFFF_FC1F;
        if masked_br == 0xD61F_0000 || masked_br == 0xD63F_0000 || masked_br == 0xD65F_0000 {
            return None;
        }
        // Reject SVC #0, IC IVAU, MRS CTR_EL0.
        if (insn & 0xFFE0_001F) == 0xD400_0001
            || (insn & 0xFFFF_FFE0) == 0xD50B_7520
            || (insn & 0xFFFF_FFE0) == 0xD53B_0020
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

    // Deferred-check exact zero-skid counting: emit ONE `tbnz x18, #63` per block
    // with >= 1 counted branch instead of a `cbz x18` on every single branch!
    if !exact_mode && block_has_counted_branch(g.mode, g.ras_mode, orig_pc) {
        emit_guard_tbnz(g, e, ec, orig_pc);
        has_entry_tbnz = true;
    }

    while !terminated && count < SWC_MAX_BLOCK_INSNS {
        // SAFETY: `pc` is an executable guest instruction address.
        let insn = unsafe { ptr::read_unaligned(pc as *const u32) };
        e.cur_orig_pc = pc;
        count += 1;

        // 1. Unconditional B / BL.
        if (insn & 0x7C00_0000) == 0x1400_0000 {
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
            let count_every = g.mode == Mode::EveryCond;
            let count_back = g.mode == Mode::Backedge && target <= pc;

            let rt = insn & 31;
            let virt_rt = (is_cbz || is_tbz) && (rt == BUDGET_REG || rt == TLS_REG);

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
            if exact_mode
                || counted_in_block >= SWC_MAX_COUNTED_PER_BLOCK
                || (!e.dry_run && block_map_find(g, pc).is_some())
            {
                emit_direct_edge(g, e, &mut df, pc, opts);
                terminated = true;
            }
            continue;
        }

        // 3. BR / BLR / RET.
        let masked_br = insn & 0xFFFF_FC1F;
        if masked_br == 0xD61F_0000 || masked_br == 0xD63F_0000 || masked_br == 0xD65F_0000 {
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

        // 5. IC IVAU, Xt: execute inline + 64 KiB byte-map filter; only trap if page was translated.
        if (insn & 0xFFFF_FFE0) == 0xD50B_7520 {
            let rt = insn & 31;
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
                let adr_res = ec.pc();
                ec.emit32(encode::adr(17, 0));
                ec.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, ic_ivau_fn)));
                ec.emit32(encode::br(SCR2));
                let cold_res = ec.pc();
                ec.patch32(adr_res, encode::adr(17, cold_res.wrapping_sub(adr_res) as i64));
                ec.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
                let cold_b = ec.pc();
                ec.emit32(encode::b(0));

                let cbnz_pc = e.pc();
                e.emit32(encode::cbnz_w(SCR2, cold_trap.wrapping_sub(cbnz_pc) as i64));
                e.emit32(encode::ldp_off(17, SCR2, TLS_REG, (offset_of!(SwcTls, scratch) + 8) as i32));
                let resume_hot = e.pc();
                ec.patch32(cold_b, encode::b(resume_hot.wrapping_sub(cold_b) as i64));
                pc = pc.wrapping_add(4);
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
            let adr_res = e.pc();
            e.emit32(encode::adr(17, 0));
            e.emit32(encode::ldr_uoff(SCR2, TLS_REG, offset_of!(SwcTls, ic_ivau_fn)));
            e.emit32(encode::br(SCR2));
            let res_pc = e.pc();
            e.patch32(adr_res, encode::adr(17, res_pc.wrapping_sub(adr_res) as i64));
            e.emit32(encode::ldr_uoff(17, TLS_REG, offset_of!(SwcTls, scratch) + 8));
            pc = pc.wrapping_add(4);
            continue;
        }

        // 6. MRS Xt, CTR_EL0: clear DIC[29] and IDC[28] so JITs emit IC IVAU.
        if (insn & 0xFFFF_FFE0) == 0xD53B_0020 {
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
            emit_ldr_literal(e, ec, insn, pc, exact_mode);
            pc = pc.wrapping_add(4);
            continue;
        }

        // 9. General instructions: fast pre-filter skips `classify_gpr` on ~95% of insns.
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
    if let Some((existing, _)) = block_map_find(g, orig_pc) {
        return existing;
    }

    if g.hot_pos + 2560 > SWC_HOT_HALF || g.cold_pos + 2560 > SWC_COLD_HALF {
        g.chunk_idx += 1;
        g.hot_pos = 0;
        g.cold_pos = 0;
        if g.chunk_idx >= SWC_MAX_CHUNKS {
            flush_cache_locked(g);
        }
    }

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
    for &leaf_pc in pending_leaves.pcs.iter().take(pending_leaves.len) {
        let leaf_ent = translate_block_locked(g, leaf_pc);
        // SAFETY: `ent` is valid; check it wasn't cleared by a full cache flush.
        if unsafe { (*ent).orig_pc } == orig_pc {
            edge_record(g, leaf_ent, 0, 0, block_idx);
        }
    }
    ent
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
            let saved_chunk = g.chunk_idx + 1;
            flush_cache_locked(g);
            if g.threads_created > 0 && saved_chunk + 64 < SWC_MAX_CHUNKS {
                g.chunk_idx = saved_chunk;
            }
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
                        let saved_chunk = g.chunk_idx + 1;
                        flush_cache_locked(g);
                        if g.threads_created > 0 && saved_chunk + 64 < SWC_MAX_CHUNKS {
                            g.chunk_idx = saved_chunk;
                        }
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
                    let saved_chunk = g.chunk_idx + 1;
                    flush_cache_locked(g);
                    if g.threads_created > 0 && saved_chunk + 64 < SWC_MAX_CHUNKS {
                        g.chunk_idx = saved_chunk;
                    }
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
            MAP_PRIVATE | MAP_ANONYMOUS,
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

fn alloc_tls(g: &mut SwcGlobal) -> *mut SwcTls {
    // Allocate SwcTls (4096B) + per-thread ind_entries contiguously so `ind_entries`
    // is ALWAYS at `x28 + 4096` (accessible in 1 cycle via `add x17, x28, #4096`).
    let ind_bytes = SWC_IND_SIZE * size_of::<IndEntry>();
    let block = alloc_anon_rw(4096 + ind_bytes);
    let tls_ptr = block.cast::<SwcTls>();
    // SAFETY: `block` was allocated with `4096 + ind_bytes` bytes.
    let ind = unsafe { block.add(4096) }.cast::<IndEntry>();
    let stk = alloc_anon_rw(SWC_DBI_STACK_SIZE);
    let ras = alloc_anon_rw(SWC_RAS_BYTES).cast::<IndEntry>();

    let initial = if !g.shared_page.is_null() {
        // SAFETY: `shared_page` is valid for process lifetime when non-null.
        let (ret, tgt) = unsafe {
            (
                (*g.shared_page).retired_branches.load(Ordering::Acquire),
                (*g.shared_page).target_branches.load(Ordering::Acquire),
            )
        };
        tgt.saturating_sub(ret).clamp(1, SWC_SHARED_POLL_SLICE)
    } else if g.preempt_every > 0 {
        g.preempt_every
    } else {
        SWC_UNLIMITED_BUDGET as u64
    };
    let init_hw_budget = if g.mode == Mode::DbiOnly {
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
        (*tls_ptr).global = g as *mut SwcGlobal;
        (*tls_ptr).page_bitmap = g.page_bitmap as u64;
        (*tls_ptr).ind_entries = ind;
        (*tls_ptr).ras_buf = ras;
        (*tls_ptr).ic_fill_fn = trampolines::swc_asm_ic_fill as *const () as usize as u64;
        (*tls_ptr).exact_step_fn = trampolines::swc_asm_exact_step as *const () as usize as u64;
    }

    global_lock(g);
    // SAFETY: `tls_ptr` is valid; linking under `global_lock`.
    unsafe {
        (*tls_ptr).next_tls = g.tls_head;
    }
    g.tls_head = tls_ptr;
    global_unlock(g);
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

    let mut total_branches = 0u64;
    if g.mode != Mode::DbiOnly {
        let mut t = g.tls_head;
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
                    total_branches.wrapping_add(ret.wrapping_add((sb as i64 - rem) as u64));
                t = (*t).next_tls;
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

extern "C" fn swc_signal_handler(sig: i32, info: *mut u8, uctx_raw: *mut u8) {
    let gp = GLOBAL_PTR.load(Ordering::Acquire) as *mut SwcGlobal;
    if gp.is_null() || sig <= 0 || sig > 64 {
        return;
    }
    // SAFETY: `gp` is the process-lifetime `SwcGlobal`; `uctx_raw` is kernel-provided `UContext`.
    let g = unsafe { &mut *gp };
    // SAFETY: Linux kernel provides a valid `UContext` for `SA_SIGINFO` handlers.
    let uc = unsafe { &mut *uctx_raw.cast::<UContext>() };

    let pc = uc.uc_mcontext.pc;
    let code_lo = g.code_base as u64;
    let code_hi = code_lo.wrapping_add(g.code_cap as u64);
    let mut in_exact_buf = false;
    let mut in_shadow = pc >= code_lo && pc < code_hi;
    if !in_shadow {
        let mut t = g.tls_head;
        while !t.is_null() {
            // SAFETY: `t` is valid for process lifetime.
            let eb = unsafe { (*t).exact_buf };
            if !eb.is_null() {
                let lo = eb as u64;
                if pc >= lo && pc < lo.wrapping_add(SWC_EXACT_BUF_SIZE as u64) {
                    in_exact_buf = true;
                    in_shadow = true;
                    break;
                }
            }
            // SAFETY: `t` is valid.
            t = unsafe { (*t).next_tls };
        }
    }

    let sig_sp: u64;
    // SAFETY: Reading current stack pointer is always safe.
    unsafe {
        asm!("mov {}, sp", out(reg) sig_sp, options(nomem, nostack));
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
        // Identify the interrupted thread by matching `sig_sp` against each
        // thread's `dbi_stack`, falling back to `g.tls_head`.
        let mut found = g.tls_head;
        let mut t = g.tls_head;
        while !t.is_null() {
            // SAFETY: `t` is valid for process lifetime.
            let lo = unsafe { (*t).dbi_stack_base as u64 };
            let hi = lo.wrapping_add(SWC_DBI_STACK_SIZE as u64);
            if sig_sp >= lo && sig_sp <= hi {
                found = t;
                break;
            }
            // SAFETY: `t` is valid.
            t = unsafe { (*t).next_tls };
        }
        found
    };

    let guest_sa = g.guest_sa[sig as usize];
    if guest_sa.sa_handler == SIG_DFL || guest_sa.sa_handler == SIG_IGN {
        return;
    }

    g.signals_delivered.fetch_add(1, Ordering::Relaxed);

    let mut orig_pc = pc;
    let saved_hw_x18 = uc.uc_mcontext.regs[18];
    let saved_hw_x15 = uc.uc_mcontext.regs[15];
    if in_shadow {
        global_lock(g);
        orig_pc = map_shadow_to_orig_pc(g, pc);
        global_unlock(g);
        uc.uc_mcontext.pc = orig_pc;
        // SAFETY: `tls_ptr` is valid for this thread.
        unsafe {
            uc.uc_mcontext.regs[18] = (*tls_ptr).guest_x18;
            uc.uc_mcontext.regs[15] = (*tls_ptr).guest_x15;
        }
    }

    global_lock(g);
    let handler_ent = translate_block_locked(g, guest_sa.sa_handler);
    // SAFETY: `handler_ent` is valid under `global_lock`.
    let handler_direct = unsafe { (*handler_ent).shadow_direct_pc() };
    global_unlock(g);

    // Preserve `dbi_stack_top` and signal-trampoline save slots so signals
    // arriving while blocked in a syscall (`!in_shadow`, running on the DBI
    // stack) or nested signals never overwrite the suspended `swc_slow_svc`
    // `SwcRegs` frame at the top of `dbi_stack`.
    // SAFETY: `tls_ptr` is valid for this thread's lifetime.
    let (saved_dbi_top, saved_sig_host_sp, saved_sig_callee, guest_sig_sp) = unsafe {
        let dbi_lo = (*tls_ptr).dbi_stack_base as u64;
        let dbi_top = (*tls_ptr).dbi_stack_top;
        let on_dbi_stack = sig_sp >= dbi_lo && sig_sp <= dbi_top;
        let gsp = if on_dbi_stack {
            // Run the guest signal handler on the guest's own stack when the
            // signal interrupted a blocking syscall on `dbi_stack`, and move
            // `dbi_stack_top` below our current signal frame for any slow-path
            // translations or syscalls invoked inside the handler.
            (*tls_ptr).dbi_stack_top = sig_sp.wrapping_sub(256) & !15;
            if (*tls_ptr).guest_sp_save != 0 {
                (*tls_ptr).guest_sp_save.wrapping_sub(256) & !15
            } else {
                (*tls_ptr).dbi_stack_top.wrapping_sub(256) & !15
            }
        } else {
            sig_sp.wrapping_sub(256) & !15
        };
        (
            dbi_top,
            (*tls_ptr).sig_ret_host_sp,
            (*tls_ptr).sig_ret_callee,
            gsp,
        )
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
        (*tls_ptr).dbi_stack_top = saved_dbi_top;
        (*tls_ptr).sig_ret_host_sp = saved_sig_host_sp;
        (*tls_ptr).sig_ret_callee = saved_sig_callee;
    }

    if in_shadow {
        // SAFETY: `tls_ptr` is valid.
        unsafe {
            (*tls_ptr).guest_x18 = uc.uc_mcontext.regs[18];
            (*tls_ptr).guest_x15 = uc.uc_mcontext.regs[15];
        }
        if uc.uc_mcontext.pc != orig_pc {
            global_lock(g);
            let redir = translate_block_locked(g, uc.uc_mcontext.pc);
            // SAFETY: `redir` is valid under `global_lock`.
            let redir_direct = unsafe { (*redir).shadow_direct_pc() };
            global_unlock(g);
            uc.uc_mcontext.pc = redir_direct;
        } else {
            uc.uc_mcontext.pc = pc;
            if in_exact_buf {
                // SAFETY: `tls_ptr` is valid; restore unbiased exact budget when resuming `exact_buf`.
                unsafe {
                    (*tls_ptr).budget += SWC_BUDGET_BIAS;
                    (*tls_ptr).in_exact = 1;
                }
            }
        }
        // SAFETY: `tls_ptr` is valid.
        uc.uc_mcontext.regs[18] = unsafe { (*tls_ptr).budget as u64 };
        uc.uc_mcontext.regs[15] = saved_hw_x15;
    } else {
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
    let g = unsafe { &mut *(*tls).global };
    let t0 = if g.stats_detail { read_cntvct() } else { 0 };
    global_lock(g);
    g.chain_misses += 1;
    let ent = translate_block_locked(g, target_orig_pc);
    // SAFETY: `ent` is valid under `global_lock`.
    let (shadow_direct, shadow_indirect) =
        unsafe { ((*ent).shadow_direct_pc(), (*ent).shadow_indirect_pc) };

    // SAFETY: `patch_site` is an aligned 4-byte instruction inside the RWX cache.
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

    // SAFETY: `write_addr` is an aligned 4-byte instruction inside the RWX cache.
    let orig_word = unsafe { ptr::read_unaligned(write_addr as *const u32) };
    edge_record(g, ent, write_addr, orig_word, 0);

    // SAFETY: Atomic 32-bit release store is safe for concurrent instruction fetch on AArch64.
    unsafe {
        (&*(write_addr as *const AtomicU32)).store(patched, Ordering::Release);
    }
    flush_icache(write_addr, 4);
    global_unlock(g);
    if t0 != 0 {
        g.slow_chain_ticks
            .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
    }
    shadow_indirect
}

/// # Safety
/// Called exclusively from `swc_asm_indirect_miss` with valid `tls`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_indirect_miss(tls: *mut SwcTls, target_orig_pc: u64) -> u64 {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let tls_ref = unsafe { &mut *tls };
    // SAFETY: `global` is valid for process lifetime.
    let g = unsafe { &mut *tls_ref.global };
    let t0 = if g.stats_detail { read_cntvct() } else { 0 };
    g.indirect_misses.fetch_add(1, Ordering::Relaxed);

    // Fast path: 100% lock-free seqlock lookup in `block_map` (zero atomic writes,
    // zero cache-line bouncing across threads!).
    let seq1 = g.inv_seq.load(Ordering::Acquire);
    if (seq1 & 1) == 0
        && let Some(ret) = block_map_find_lockfree(g, target_orig_pc)
    {
        core::sync::atomic::fence(Ordering::Acquire);
        if g.inv_seq.load(Ordering::Relaxed) == seq1 {
            ind_cache_put(tls_ref, target_orig_pc, ret);
            if g.inv_seq.load(Ordering::Acquire) == seq1 {
                if t0 != 0 {
                    g.slow_ind_ticks
                        .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
                }
                return ret;
            }
        }
    }

    global_lock(g);
    let ent = translate_block_locked(g, target_orig_pc);
    // SAFETY: `ent` is valid under `global_lock`.
    let ret = unsafe { (*ent).shadow_indirect_pc };
    ind_cache_put(tls_ref, target_orig_pc, ret);
    global_unlock(g);
    if t0 != 0 {
        g.slow_ind_ticks
            .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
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
    // SAFETY: `global` is valid for process lifetime.
    let g = unsafe { &mut *tls_ref.global };
    let t0 = if g.stats_detail { read_cntvct() } else { 0 };
    global_lock(g);
    g.indirect_misses.fetch_add(1, Ordering::Relaxed);
    let ent = translate_block_locked(g, target_orig_pc);
    // SAFETY: `ent` is valid under `global_lock`.
    let (shadow_direct, shadow_indirect) =
        unsafe { ((*ent).shadow_direct_pc(), (*ent).shadow_indirect_pc) };

    // SAFETY: `desc_ptr` points to an 8-byte aligned `IcDesc` in the RWX code cache.
    let desc = unsafe { &*desc_ptr.cast::<IcDesc>() };
    let cached_atom =
        // SAFETY: `cached_orig_pc` is 8-byte aligned within `IcDesc`.
        unsafe { &*(&raw const desc.cached_orig_pc).cast::<AtomicU64>() };
    if cached_atom.load(Ordering::Relaxed) == 0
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
    ind_cache_put(tls_ref, target_orig_pc, shadow_indirect);
    global_unlock(g);
    if t0 != 0 {
        g.slow_ic_ticks
            .fetch_add(read_cntvct().wrapping_sub(t0), Ordering::Relaxed);
    }
    shadow_indirect
}

/// # Safety
/// Called exclusively from `swc_asm_exact_step` with valid `tls`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_exact_step(tls: *mut SwcTls, orig_pc: u64) -> u64 {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let tls_ref = unsafe { &mut *tls };
    // SAFETY: `global` is valid for process lifetime.
    let g = unsafe { &mut *tls_ref.global };

    if tls_ref.in_exact == 0 {
        if tls_ref.budget >= 0 {
            global_lock(g);
            let ent = translate_block_locked(g, orig_pc);
            // SAFETY: `ent` is valid under `global_lock`.
            let ret = unsafe { (*ent).shadow_indirect_pc };
            global_unlock(g);
            return ret;
        }
        tls_ref.in_exact = 1;
        tls_ref.budget += SWC_BUDGET_BIAS;
    }

    if tls_ref.exact_buf.is_null() {
        // SAFETY: Anonymous private RWX 4 KiB page for per-thread exact-boundary stepping.
        let r = unsafe {
            linux_sys::mmap(
                0,
                SWC_EXACT_BUF_SIZE,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if linux_sys::is_err(r) {
            linux_sys::write_stderr(b"falsim-swcount: mmap exact_buf failed\n");
            linux_sys::exit_group(121);
        }
        tls_ref.exact_buf = r as *mut u8;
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

/// Flush this thread's retired conditional branches to `SwcSharedPage` (if mapped)
/// and re-arm `tls.slice_budget` / `tls.budget` against `target_branches`.
/// When `preempt_pc` is `Some(pc)` and `retired >= target`, notifies the VMM via
/// `write(g.swc_fd, &pc, 8)` before refreshing the next slice.
fn sync_shared_branches(
    g: &SwcGlobal,
    tls: &mut SwcTls,
    preempt_pc: Option<u64>,
    for_fast_cache: bool,
) {
    if g.shared_page.is_null() || g.mode == Mode::DbiOnly {
        return;
    }
    let rem = if tls.in_exact != 0 {
        tls.budget
    } else {
        tls.budget + SWC_BUDGET_BIAS
    };
    let delta = (tls.slice_budget as i64 - rem).max(0) as u64;
    // SAFETY: `g.shared_page` is a valid 4 KiB MAP_SHARED mapping for process lifetime.
    let sp = unsafe { &*g.shared_page };
    let retired = if delta > 0 {
        tls.total_retired = tls.total_retired.wrapping_add(delta);
        sp.retired_branches
            .fetch_add(delta, Ordering::AcqRel)
            .wrapping_add(delta)
    } else {
        sp.retired_branches.load(Ordering::Acquire)
    };

    let mut target = sp.target_branches.load(Ordering::Acquire);
    if let Some(orig_pc) = preempt_pc
        && retired >= target
        && g.swc_fd >= 0
    {
        sp.last_preempt_pc.store(orig_pc, Ordering::Release);
        // SAFETY: `&orig_pc` is 8 readable bytes; triggers `MMIO_SWC_PREEMPT` in guest kernel.
        let _ = unsafe { linux_sys::write(g.swc_fd, (&raw const orig_pc).cast::<u8>(), 8) };
        target = sp.target_branches.load(Ordering::Acquire);
    }

    let next = target.saturating_sub(retired).clamp(1, SWC_SHARED_POLL_SLICE);
    tls.slice_budget = next;
    if for_fast_cache || next > SWC_MAX_COUNTED_PER_BLOCK as u64 {
        tls.in_exact = 0;
        tls.budget = (next as i64) - SWC_BUDGET_BIAS;
    } else {
        tls.in_exact = 1;
        tls.budget = next as i64;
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
        sync_shared_branches(g, tls_ref, Some(orig_pc), false);
        return;
    }
    let rem = if tls_ref.in_exact != 0 {
        tls_ref.budget
    } else {
        tls_ref.budget + SWC_BUDGET_BIAS
    };
    tls_ref.total_retired = tls_ref
        .total_retired
        .wrapping_add((tls_ref.slice_budget as i64 - rem) as u64);
    let next = if g.preempt_every > 0 {
        g.preempt_every
    } else {
        SWC_UNLIMITED_BUDGET as u64
    };
    tls_ref.slice_budget = next;
    if next > SWC_MAX_COUNTED_PER_BLOCK as u64 {
        tls_ref.in_exact = 0;
        tls_ref.budget = (next as i64) - SWC_BUDGET_BIAS;
    } else {
        tls_ref.in_exact = 1;
        tls_ref.budget = next as i64;
    }
}

/// # Safety
/// Called exclusively from `swc_asm_ic_ivau` with valid `tls`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn swc_slow_ic_ivau(tls: *mut SwcTls, addr: u64) {
    // SAFETY: `tls` and `(*tls).global` are valid.
    let g = unsafe { &mut *(*tls).global };
    g.ic_ivau_calls.fetch_add(1, Ordering::Relaxed);
    // SAFETY: Executing guest's requested `ic ivau` for hardware I-cache coherence.
    unsafe {
        asm!("ic ivau, {}", in(reg) addr, options(nostack));
    }
    if !page_set_contains(g, addr) {
        return;
    }
    global_lock(g);
    invalidate_range_locked(g, addr & !63, 64);
    global_unlock(g);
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

/// Intercept guest `execve` / `execveat` to re-launch the target ELF (after resolving
/// up to 4 levels of `#!` shebangs) under `falsim-swcount --exec`, preserving `argv[0]`
/// and native Linux kernel `execve` semantics (`vfork`, `O_CLOEXEC`, signal resets).
fn handle_execve(
    g: &SwcGlobal,
    dirfd: i32,
    path_ptr: *const u8,
    argv_ptr: *const *const u8,
    envp_ptr: *const *const u8,
    flags: i32,
) -> i64 {
    let Some(launcher) = pick_launcher_path(g) else {
        return ENOEXEC;
    };
    let mut cur_path = [0u8; 512];
    let mut cur_dirfd = dirfd;
    let mut path_len: usize;

    // SAFETY: Non-null `path_ptr` is a NUL-terminated C string from guest `execveat(2)`.
    let empty_path = path_ptr.is_null() || unsafe { *path_ptr } == 0;
    if (flags & AT_EMPTY_PATH) != 0 && empty_path {
        let mut proc_fd = [0u8; 32];
        format_proc_fd_path(dirfd, &mut proc_fd);
        // SAFETY: `proc_fd` is NUL-terminated; `cur_path` is writable.
        let n = unsafe {
            linux_sys::readlinkat(AT_FDCWD, proc_fd.as_ptr(), cur_path.as_mut_ptr(), cur_path.len() - 1)
        };
        if linux_sys::is_err(n) {
            return n;
        }
        path_len = n as usize;
        cur_path[path_len] = 0;
        cur_dirfd = AT_FDCWD;
    } else {
        if path_ptr.is_null() {
            return -14; // EFAULT
        }
        // SAFETY: Guest passed NUL-terminated path to `execve`/`execveat`.
        let pbytes = unsafe { linux_sys::cstr_bytes(path_ptr) };
        if pbytes == b"/proc/self/exe" && g.exec_path_len > 0 {
            let n = g.exec_path_len.min(cur_path.len() - 1);
            cur_path[..n].copy_from_slice(&g.exec_path[..n]);
            cur_path[n] = 0;
            path_len = n;
            cur_dirfd = AT_FDCWD;
        } else {
            let n = pbytes.len().min(cur_path.len() - 1);
            cur_path[..n].copy_from_slice(&pbytes[..n]);
            cur_path[n] = 0;
            path_len = n;
        }
    }

    // Track up to 4 levels of `#!` shebang prefixes (most-recent interpreter first).
    let mut shebang_bufs = [[0u8; 256]; 8];
    let mut shebang_ptrs = [ptr::null::<u8>(); 12];
    let mut n_shebang = 0usize;
    let mut buf_used = 0usize;
    let mut orig_script_path = [0u8; 512];
    let mut has_script_path = false;

    for _depth in 0..5 {
        // SAFETY: `cur_path` is NUL-terminated.
        let fd = unsafe {
            linux_sys::openat(cur_dirfd, cur_path.as_ptr(), O_RDONLY | O_CLOEXEC, 0)
        };
        if linux_sys::is_err(fd) {
            return fd;
        }
        let fd = fd as i32;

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
        // Resolve relative `dirfd` paths into absolute paths via `/proc/self/fd/<fd>`.
        if cur_dirfd != AT_FDCWD && cur_path[0] != b'/' {
            let mut proc_fd = [0u8; 32];
            format_proc_fd_path(fd, &mut proc_fd);
            let mut resolved = [0u8; 512];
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

        let mut hdr = [0u8; 256];
        // SAFETY: `hdr` is writable for 256 bytes.
        let nr = unsafe { linux_sys::read(fd, hdr.as_mut_ptr(), hdr.len()) };
        linux_sys::close(fd);
        if nr <= 0 {
            return ENOEXEC;
        }
        let hdr = &hdr[..nr as usize];

        if hdr.len() >= 20 && &hdr[0..4] == b"\x7fELF" {
            let e_machine = u16::from_le_bytes([hdr[18], hdr[19]]);
            if e_machine != 183 {
                return ENOEXEC;
            }
            break;
        }

        let Some((interp, opt_arg)) = parse_shebang(hdr) else {
            return ENOEXEC;
        };
        if !has_script_path {
            orig_script_path[..=path_len].copy_from_slice(&cur_path[..=path_len]);
            has_script_path = true;
        }
        if buf_used + 2 > shebang_bufs.len() || n_shebang + 2 > shebang_ptrs.len() {
            return ENOEXEC;
        }
        // Push [interp, opt_arg?] for this level; subsequent levels prepend in front.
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
        // Prepend `level_ptrs[..level_n]` in front of existing `shebang_ptrs[..n_shebang]`.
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

    // Count guest `argv` entries.
    let mut orig_argc = 0usize;
    if !argv_ptr.is_null() {
        // SAFETY: `argv_ptr` is NULL-terminated per `execve(2)`.
        while !unsafe { *argv_ptr.add(orig_argc) }.is_null() {
            orig_argc += 1;
        }
    }

    let extra_prefix = 3 + n_shebang + usize::from(has_script_path);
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
            linux_sys::mmap(0, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
        };
        if linux_sys::is_err(m) {
            return m;
        }
        heap_alloc = (m as *mut *const u8, bytes);
        m as *mut *const u8
    };

    const EXEC_FLAG: &[u8] = b"--exec\0";
    let mut idx = 0usize;
    // SAFETY: `out_argv` has capacity `>= total_ptrs`.
    unsafe {
        *out_argv.add(idx) = launcher;
        idx += 1;
        *out_argv.add(idx) = EXEC_FLAG.as_ptr();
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
            *out_argv.add(idx) = *argv_ptr.add(i);
            idx += 1;
        }
        *out_argv.add(idx) = ptr::null();
    }

    // SAFETY: `launcher`, `out_argv`, and `envp_ptr` satisfy `execve(2)`.
    let rc = unsafe { linux_sys::execve(launcher, out_argv, envp_ptr) };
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
    // SAFETY: `global` is valid for process lifetime.
    let g = unsafe { &mut *tls_ref.global };
    // SAFETY: `regs` points to the active DBI stack frame.
    let r = unsafe { &mut *regs };
    let num = r.x[8] as i64;
    g.syscalls.fetch_add(1, Ordering::Relaxed);

    // Flush this thread's retired conditional branches to the VMM shared page
    // before every guest syscall so clock_gettime / trace events / exit see exact counts.
    sync_shared_branches(g, tls_ref, None, true);

    if num == SYS_EXIT_GROUP {
        print_stats_summary(g);
        linux_sys::exit_group(r.x[0] as i32);
    }

    if num == SYS_EXIT {
        // SAFETY: Terminating the current thread after flushing its branch count.
        unsafe {
            let _ = linux_sys::syscall6(SYS_EXIT, r.x[0], 0, 0, 0, 0, 0);
            core::hint::unreachable_unchecked()
        }
    }

    // Any syscall returns to a fast-cache shadow block, so convert `in_exact` back to biased budget.
    exit_exact_for_fast(tls_ref);

    // Protect `g.swc_fd` from guest fd-closing loops (`close`, `close_range`, `dup3`).
    if g.swc_fd >= 0 {
        if num == SYS_CLOSE && (r.x[0] as i32) == g.swc_fd {
            r.x[0] = 0;
            return lookup_or_translate_next(g, r.pc);
        }
        if num == SYS_CLOSE_RANGE {
            let first = r.x[0] as u32;
            let last = r.x[1] as u32;
            let swc = g.swc_fd as u32;
            if first <= swc && swc <= last {
                if first < swc {
                    // SAFETY: Forwarding range below `g.swc_fd`.
                    let _ = unsafe {
                        linux_sys::syscall6(
                            SYS_CLOSE_RANGE,
                            u64::from(first),
                            u64::from(swc - 1),
                            r.x[2],
                            0,
                            0,
                            0,
                        )
                    };
                }
                if swc < last {
                    // SAFETY: Forwarding range above `g.swc_fd`.
                    let _ = unsafe {
                        linux_sys::syscall6(
                            SYS_CLOSE_RANGE,
                            u64::from(swc + 1),
                            u64::from(last),
                            r.x[2],
                            0,
                            0,
                            0,
                        )
                    };
                }
                r.x[0] = 0;
                return lookup_or_translate_next(g, r.pc);
            }
        }
        if num == SYS_DUP3 && (r.x[1] as i32) == g.swc_fd {
            let moved = linux_sys::fcntl(g.swc_fd, F_DUPFD_CLOEXEC, (g.swc_fd as u64) + 1);
            if !linux_sys::is_err(moved) {
                linux_sys::close(g.swc_fd);
                g.swc_fd = moved as i32;
            }
        }
    }

    if g.rewrap_exec && (num == SYS_EXECVE || num == SYS_EXECVEAT) {
        let rc = if num == SYS_EXECVE {
            handle_execve(
                g,
                AT_FDCWD,
                r.x[0] as *const u8,
                r.x[1] as *const *const u8,
                r.x[2] as *const *const u8,
                0,
            )
        } else {
            handle_execve(
                g,
                r.x[0] as i32,
                r.x[1] as *const u8,
                r.x[2] as *const *const u8,
                r.x[3] as *const *const u8,
                r.x[4] as i32,
            )
        };
        r.x[0] = rc as u64;
        return lookup_or_translate_next(g, r.pc);
    }

    if num == SYS_CLONE {
        let flags = r.x[0];
        let guest_child_sp = r.x[1];
        if (flags & CLONE_VM) != 0 {
            let child_tls = alloc_tls(g);
            // SAFETY: `child_tls` was freshly allocated by `alloc_tls`.
            unsafe {
                (*child_tls).init_regs = *r;
                (*child_tls).guest_x18 = r.x[18];
                (*child_tls).guest_x15 = r.x[15];
            }
            global_lock(g);
            g.threads_created += 1;
            let next_ent = translate_block_locked(g, r.pc);
            // SAFETY: `next_ent` is valid under `global_lock`.
            let next_shadow = unsafe { (*next_ent).shadow_indirect_pc };
            global_unlock(g);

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
                )
            };
            r.x[0] = ret as u64;
            return next_shadow;
        }
        // SAFETY: Forwarding guest `fork()` syscall.
        let res = unsafe {
            linux_sys::syscall6(num, r.x[0], r.x[1], r.x[2], r.x[3], r.x[4], r.x[5])
        };
        if res == 0 {
            g.lock.store(0, Ordering::Relaxed);
        }
        r.x[0] = res as u64;
        global_lock(g);
        let next_ent = translate_block_locked(g, r.pc);
        // SAFETY: `next_ent` is valid under `global_lock`.
        let next_shadow = unsafe { (*next_ent).shadow_indirect_pc };
        global_unlock(g);
        return next_shadow;
    }

    if num == SYS_CLONE3 {
        let orig_args = r.x[0] as *const CloneArgs;
        let sz = r.x[1] as usize;
        if !orig_args.is_null() && sz >= 64 {
            // SAFETY: Guest passed `orig_args` to `clone3(2)` with length `sz`.
            let flags = unsafe { (*orig_args).flags };
            if (flags & CLONE_VM) != 0 {
                let child_tls = alloc_tls(g);
                // SAFETY: `child_tls` was freshly allocated.
                unsafe {
                    (*child_tls).init_regs = *r;
                    (*child_tls).guest_x18 = r.x[18];
                    (*child_tls).guest_x15 = r.x[15];
                }
                let mut copy = CloneArgs::default();
                let copy_sz = sz.min(size_of::<CloneArgs>());
                // SAFETY: `copy_sz <= size_of::<CloneArgs>()` and `orig_args` is readable.
                unsafe {
                    ptr::copy_nonoverlapping(
                        orig_args.cast::<u8>(),
                        (&raw mut copy).cast::<u8>(),
                        copy_sz,
                    );
                }
                let guest_child_sp = copy.stack.wrapping_add(copy.stack_size);
                // SAFETY: `child_tls` is valid.
                copy.stack = unsafe { (*child_tls).dbi_stack_base as u64 };
                copy.stack_size = SWC_DBI_STACK_SIZE as u64;

                global_lock(g);
                g.threads_created += 1;
                let next_ent = translate_block_locked(g, r.pc);
                // SAFETY: `next_ent` is valid under `global_lock`.
                let next_shadow = unsafe { (*next_ent).shadow_indirect_pc };
                global_unlock(g);

                // SAFETY: Passes valid `copy`, `child_tls`, and `next_shadow` to `swc_asm_do_clone3`.
                let ret = unsafe {
                    trampolines::swc_asm_do_clone3(
                        &raw const copy,
                        copy_sz,
                        guest_child_sp,
                        child_tls,
                        next_shadow,
                    )
                };
                r.x[0] = ret as u64;
                return next_shadow;
            }
        }
    }

    if num == SYS_RT_SIGACTION {
        let sig = r.x[0] as i32;
        let act = r.x[1] as *const KernelSigaction;
        let oldact = r.x[2] as *mut KernelSigaction;
        let sigsetsize = r.x[3] as usize;
        if (1..=64).contains(&sig) {
            if !oldact.is_null() {
                // SAFETY: Guest provided writable `oldact` for `rt_sigaction(2)`.
                unsafe {
                    *oldact = g.guest_sa[sig as usize];
                }
            }
            if !act.is_null() {
                // SAFETY: Guest provided readable `act` for `rt_sigaction(2)`.
                let guest_act = unsafe { *act };
                g.guest_sa[sig as usize] = guest_act;
                let mut kernel_act = guest_act;
                if guest_act.sa_handler != SIG_DFL && guest_act.sa_handler != SIG_IGN {
                    kernel_act.sa_handler = swc_signal_handler as *const () as usize as u64;
                    kernel_act.sa_flags = (guest_act.sa_flags
                        & (SA_ONSTACK | SA_RESTART | SA_NODEFER | SA_RESETHAND))
                        | SA_SIGINFO
                        | SA_RESTORER;
                    kernel_act.sa_restorer =
                        trampolines::swc_asm_sa_restorer as *const () as usize as u64;
                }
                // SAFETY: Valid `kernel_act` pointer for `rt_sigaction(2)`.
                let res = unsafe {
                    linux_sys::rt_sigaction(sig, &raw const kernel_act, ptr::null_mut(), sigsetsize)
                };
                r.x[0] = res as u64;
            } else {
                r.x[0] = 0;
            }
            global_lock(g);
            let next_ent = translate_block_locked(g, r.pc);
            // SAFETY: `next_ent` is valid under `global_lock`.
            let next_shadow = unsafe { (*next_ent).shadow_indirect_pc };
            global_unlock(g);
            return next_shadow;
        }
    }

    if num == SYS_READLINKAT && g.exec_path_len > 0 {
        let path_ptr = r.x[1] as *const u8;
        if !path_ptr.is_null() {
            // SAFETY: Guest passed NUL-terminated path to `readlinkat(2)`.
            let path = unsafe { linux_sys::cstr_bytes(path_ptr) };
            if path == b"/proc/self/exe" {
                let buf = r.x[2] as *mut u8;
                let bufsiz = r.x[3] as usize;
                let n = g.exec_path_len.min(bufsiz);
                // SAFETY: Guest provided writable buffer of `bufsiz` bytes.
                unsafe {
                    ptr::copy_nonoverlapping(g.exec_path.as_ptr(), buf, n);
                }
                r.x[0] = n as u64;
                global_lock(g);
                let next_ent = translate_block_locked(g, r.pc);
                // SAFETY: `next_ent` is valid under `global_lock`.
                let next_shadow = unsafe { (*next_ent).shadow_indirect_pc };
                global_unlock(g);
                return next_shadow;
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
        if num == SYS_MUNMAP || num == SYS_MPROTECT {
            global_lock(g);
            invalidate_range_locked(g, a0, a1);
            global_unlock(g);
        } else if num == SYS_MMAP {
            if (a2 & (PROT_EXEC as u64)) != 0 || a0 != 0 {
                global_lock(g);
                invalidate_range_locked(g, res as u64, a1);
                global_unlock(g);
            }
        } else if num == SYS_MREMAP {
            global_lock(g);
            invalidate_range_locked(g, a0, a1);
            invalidate_range_locked(g, res as u64, a2);
            global_unlock(g);
        }
    }

    // Refresh target slice after guest syscall in case the VMM updated `target_branches`
    // (e.g. guest armed a timer or VMM set a new cluster slice horizon).
    sync_shared_branches(g, tls_ref, None, true);
    lookup_or_translate_next(g, r.pc)
}

fn lookup_or_translate_next(g: &mut SwcGlobal, pc: u64) -> u64 {
    let seq1 = g.inv_seq.load(Ordering::Acquire);
    if (seq1 & 1) == 0
        && let Some(next_shadow) = block_map_find_lockfree(g, pc)
    {
        core::sync::atomic::fence(Ordering::Acquire);
        if g.inv_seq.load(Ordering::Relaxed) == seq1 {
            return next_shadow;
        }
    }

    global_lock(g);
    let next_ent = translate_block_locked(g, pc);
    // SAFETY: `next_ent` is valid under `global_lock`.
    let next_shadow = unsafe { (*next_ent).shadow_indirect_pc };
    global_unlock(g);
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
) -> ! {
    let g_ptr = alloc_anon_rw(size_of::<SwcGlobal>()).cast::<SwcGlobal>();
    // SAFETY: `g_ptr` is freshly mmap'd zeroed memory sized for `SwcGlobal`.
    let g = unsafe { &mut *g_ptr };
    GLOBAL_PTR.store(g_ptr as u64, Ordering::Release);

    g.mode = Mode::EveryCond;
    g.ras_mode = RasMode::Off;
    g.ic_mode = IcMode::All;
    g.swc_fd = -1;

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

    // Attach to the Falsim guest kernel `/dev/falsim-swcount` shared page when active.
    const SWC_DEV_PATH: &[u8] = b"/dev/falsim-swcount\0";
    // SAFETY: Constant NUL-terminated device path.
    let raw_fd = unsafe { linux_sys::openat(AT_FDCWD, SWC_DEV_PATH.as_ptr(), O_RDWR | O_CLOEXEC, 0) };
    if !linux_sys::is_err(raw_fd) {
        let mut fd = raw_fd as i32;
        let high = linux_sys::fcntl(fd, F_DUPFD_CLOEXEC, SWC_RESERVED_FD_MIN);
        if !linux_sys::is_err(high) {
            linux_sys::close(fd);
            fd = high as i32;
        }
        // SAFETY: Mapping the 1-page `/dev/falsim-swcount` shared page.
        let m = unsafe {
            linux_sys::mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
        };
        if !linux_sys::is_err(m) {
            let sp = m as *mut SwcSharedPage;
            // SAFETY: `sp` is a valid 4 KiB mapping returned by `mmap`.
            let flags = unsafe { (*sp).flags.load(Ordering::Acquire) };
            if (flags & SWC_SHARED_FLAG_ACTIVE) != 0 {
                g.shared_page = sp;
                g.swc_fd = fd;
                g.rewrap_exec = true;
            } else {
                // SAFETY: Unmapping inactive shared page.
                let _ = unsafe { linux_sys::munmap(m as u64, 4096) };
                linux_sys::close(fd);
            }
        } else {
            linux_sys::close(fd);
        }
    }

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

    if !exec_path.is_null() {
        // SAFETY: `exec_path` is a NUL-terminated C string per caller contract.
        let bytes = unsafe { linux_sys::cstr_bytes(exec_path) };
        let n = bytes.len().min(g.exec_path.len() - 1);
        g.exec_path[..n].copy_from_slice(&bytes[..n]);
        g.exec_path[n] = 0;
        g.exec_path_len = n;
    }

    // SAFETY: Anonymous RWX allocation for the shadow code cache.
    let code = unsafe {
        linux_sys::mmap(
            0,
            SWC_CODE_CACHE_SIZE,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS,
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
        (*ent).orig_pc = SWC_SIG_RETURN_SENTINEL;
        (*ent).shadow_indirect_pc = sig_ret;
    }
    g.block_count = 1;
    g.start_ts = linux_sys::clock_gettime(CLOCK_MONOTONIC);

    let main_tls = alloc_tls(g);
    let entry = translate_block_locked(g, orig_entry_pc);
    // SAFETY: `entry` is freshly translated; enters guest `_start` and never returns.
    let direct = unsafe { (*entry).shadow_direct_pc() };
    // SAFETY: `main_tls`, `direct`, and `guest_sp` are valid.
    unsafe { trampolines::swc_asm_start_guest(main_tls, direct, guest_sp) }
}
