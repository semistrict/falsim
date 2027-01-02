//! The coverage region: guest RAM that probes, BUGGIFY sites and sanitizer
//! coverage counters write with plain stores, and the monitor reads in place.
//!
//! The monitor carves [`REGION_SIZE`] bytes out of the top of the guest's
//! RAM, below the framebuffer when there is one, and keeps them out of the
//! kernel's memory map: an e820 reserved range on x86-64, a gap in the
//! device tree's `/memory` node on arm64. It names the region in the shared
//! page (`cov_addr`, `cov_size`), and the guest kernel exposes it as
//! `/dev/falsim-cov`, which every process maps shared. A store into it makes
//! no exit, so it moves neither a step nor a schedule's perturbations, and
//! costs what a store costs. The region is RAM, so a keyframe, an in-memory
//! checkpoint, a rewind and a fork carry it like any other page, and two
//! runs of the same inputs leave the same bytes in it.
//!
//! # Layout
//!
//! All integers are little-endian. The layout is the guest SDKs' ABI
//! (`sdk/c/falsim.h`, `sdk/rust`, `sdk/ts/guest`); a change
//! bumps [`VERSION`].
//!
//! | Offset    | Size       | What                                                  |
//! | --------- | ---------- | ----------------------------------------------------- |
//! | `0x0000`  | 2 KiB      | Header (`HDR_*`)                                      |
//! | `0x0800`  | 2 KiB      | Module table: [`MODULES`] of [`MODULE_SIZE`]          |
//! | `0x1000`  | 32 KiB     | Symbol site table: [`SYM_SITES`] of [`SITE_SIZE`]     |
//! | `0x9000`  | 32 KiB     | Hash site table: [`SITES`] of [`SITE_SIZE`]           |
//! | `0x11000` | 28 KiB     | Name heap: site names, appended on first use          |
//! | `0x18000` | 96 KiB     | Event log: [`EVENTS`] of [`EVENT_SIZE`]               |
//! | `0x30000` | to the end | Counter space: modules' edge counters                 |
//!
//! The first [`CONTROL_LEN`] bytes are what probes and BUGGIFY use; the
//! counter space after them is the sanitizer's.
//!
//! A site is a probe or a BUGGIFY call site, named by a string. Its entry
//! holds the 64-bit [`name_hash`] (0 for an empty entry), where its name is
//! in the heap, what kind of site it is, its BUGGIFY activation, how many
//! times BUGGIFY was asked there and how many times the probe was hit. The
//! table is open-addressed by the hash, probing linearly. A guest claims an
//! entry by a compare-and-swap of the hash from 0, then fills in the rest.
//! A probe's hit count is exact (64 bits) and its own: no two probes, and
//! no probe and edge, share a counter.
//!
//! When a probe's count enters a new hit-count [`bucket`] (its first hit,
//! its second, its fourth, its eighth...), the SDK appends an event to the
//! log: the probe, the bucket, and the time in [`HDR_NOW_NS`], which the
//! monitor sets to the node's virtual clock before every slice it runs the
//! node for (and the cluster turns into cluster time as it reads them). That is at most eight events per probe, so the log costs the
//! hot path one comparison, and it tells the host when each probe feature
//! was first reached to within a slice, with no sampling. A guest claims a
//! slot by advancing [`HDR_EVENTS_USED`], writes the time and the bucket,
//! and writes the hash last, so a slot whose hash is 0 is not filled yet.
//! The log fills up rather than wrapping: what a full log could not take,
//! the count past [`EVENTS`] says.
//!
//! A module is one instrumented binary or library's sanitizer counter
//! section, the compiler's byte per edge. The guest names it by a key of its
//! own making (the C and Rust SDKs hash the program's path, the section's
//! length and which of the process's sections it is), claims the module's
//! entry by a compare-and-swap of the key from 0, takes a page-aligned run
//! of the counter space by advancing [`HDR_COUNTERS_USED`], and maps that
//! run over the section's pages, so the compiler's increments land in it.
//! Another process of the same program finds the entry and maps the same
//! run. Each edge thus has a counter of its own, and its index in the run is
//! its index in the binary's counter section (and pc-table): nothing
//! aliases, whatever the binary's size, until the counter space runs out,
//! which [`HDR_MODULES_FULL`] counts.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use falsim_trace::{SymbolId, SymbolTable};
use serde::{Deserialize, Serialize};

use crate::syscall_names::{errno_name, syscall_name};

/// Bytes the coverage region takes at the top of guest RAM: 192 KiB of
/// control and the rest counters, room for nearly four million edges.
/// Pages no guest writes stay zero, cost nothing to checkpoint, and the
/// monitor reads only the counter space modules have claimed.
pub const REGION_SIZE: u64 = 4 << 20;

/// "FCOV", little-endian, at [`HDR_MAGIC`].
pub const MAGIC: u32 = u32::from_le_bytes(*b"FCOV");
/// The layout's version, at [`HDR_VERSION`].
pub const VERSION: u32 = 4;

pub const HDR_MAGIC: usize = 0;
pub const HDR_VERSION: usize = 4;
/// BUGGIFY's switch, `u32`, which the monitor writes: 0 off, 1 on.
pub const HDR_BUGGIFY_ENABLED: usize = 8;
/// The chance, in parts per million, that a site activates, `u32`.
pub const HDR_BUGGIFY_ACTIVATE_PPM: usize = 12;
/// The chance, in parts per million, that an active site fires on a call
/// that names no chance of its own, `u32`.
pub const HDR_BUGGIFY_FIRE_PPM: usize = 16;
/// The seed of BUGGIFY's draws, `u64`.
pub const HDR_BUGGIFY_SEED: usize = 24;
/// Bytes of the name heap in use, `u32`, which guests advance atomically.
pub const HDR_NAMES_USED: usize = 32;
/// Sites a full table had no entry for, `u32`.
pub const HDR_SITES_FULL: usize = 36;
/// Names the full heap had no room for, `u32`.
pub const HDR_NAMES_FULL: usize = 40;
/// Instrumented modules whose sanitizer counters were mapped onto the
/// counter space, `u32`: once per process that maps one.
pub const HDR_SANCOV_MODULES: usize = 44;
/// Of those, the modules whose counter section was not page aligned, so
/// the counters on its first and last partial pages stayed private, `u32`.
pub const HDR_SANCOV_PARTIAL: usize = 48;
/// Counters left private by partial pages, `u64`.
pub const HDR_SANCOV_LOST: usize = 56;
/// Bytes of the counter space modules have claimed, `u32`, which guests
/// advance atomically by whole pages.
pub const HDR_COUNTERS_USED: usize = 64;
/// Modules the module table or the counter space had no room for, `u32`.
pub const HDR_MODULES_FULL: usize = 68;
/// The node's virtual clock in nanoseconds as of the slice it runs, `u64`,
/// which the monitor writes: what an event says it happened at.
pub const HDR_NOW_NS: usize = 72;
/// Event log slots claimed, `u32`, which guests advance atomically; past
/// [`EVENTS`], the events a full log dropped.
pub const HDR_EVENTS_USED: usize = 80;
/// Antithesis v2 coverage lease revocation generation, `u64`.
///
/// Guests negotiating v2 leases via `coverage_lease_generation_addr()`
/// transition this word from `0` to `1` on first use; the monitor increments it
/// whenever active edge counters are cleared or a branch resets from a warm
/// root so cached per-edge leases expire immediately without syscalls.
pub const HDR_LEASE_GENERATION: usize = 88;
/// Deterministic `libvoidstar.so` edge-pause probability in parts per million
/// (`0..=1_000_000`), `u32`. `0` disables host-forced edge pausing.
pub const HDR_EDGE_PAUSE_PPM: usize = 96;
/// Cumulative deterministic `sched_yield` edge pauses injected by
/// `libvoidstar.so` inside this guest, `u64`.
pub const HDR_EDGE_PAUSES: usize = 104;
/// Deterministic `libvoidstar.so` edge-pause mode, `u32`: `0` = uniform
/// probability on every edge hit, `1` = adaptive rare-edge decay (full rate
/// on cold edges `count <= 4`, decaying on warm/hot loops and skipping
/// saturated edges `count == 255`).
pub const HDR_EDGE_PAUSE_MODE: usize = 112;
/// Permanent node replacement incarnation counter, `u32` (`0` on initial boot
/// and ordinary crash-restarts; incremented by 1 on each `FaultKind::ReplaceNode`).
/// Only written by the monitor when non-zero so legacy recordings keep
/// identical zero bytes at this offset.
pub const HDR_NODE_INCARNATION: usize = 116;
/// Number of up-front canonical symbols registered by the host (`0..=SYM_SITES`),
/// `u32`. Guests addressing `SymbolId(id)` with `id < HDR_STATIC_SYMBOLS` skip
/// writing names into `NAMES` because the host already knows their names.
pub const HDR_STATIC_SYMBOLS: usize = 120;
/// Number of zero-exit semantic state slots in the coverage region header.
/// Guests tag distributed protocol phases (for example Draining, Fencing,
/// Leader, Recovering) via `falsim_sdk::state_tag(slot, value)` with a plain
/// shared-memory store (zero VM exits), and guided exploration hashes both
/// per-node state values and simultaneous cross-node state pairs into
/// high-signal coverage features.
pub const STATE_SLOTS: usize = 32;
/// Per-slot active flags (`STATE_SLOTS` independent bytes at offset 128..160,
/// `0` = inactive, `1` = active). Using one byte per slot lets multiple guest
/// processes across C, Rust, and Python update distinct slots without sharing
/// a mask word, and lets `state_clear` deactivate a slot with a single atomic
/// byte store without zeroing the payload (preventing a concurrent `state_tag`
/// from ever publishing an invented zero state).
pub const HDR_STATE_ACTIVE: usize = 128;
/// Base byte offset of the [`STATE_SLOTS`] little-endian `u64` semantic state
/// values (`HDR_STATE_SLOTS + slot * 8`, 8-byte aligned at 160..416).
pub const HDR_STATE_SLOTS: usize = 160;
/// Maximum number of probe name hashes dynamically armed for synchronous
/// schedule-point exits (`point()`) on a targeted branch.
pub const MAX_POINT_PROBES: usize = 16;
/// Number of active probe hashes in [`HDR_POINT_PROBES`], `u32` (`0` = off,
/// zero VM exit overhead in ordinary runs).
pub const HDR_POINT_PROBES_COUNT: usize = 416;
/// Table of up to [`MAX_POINT_PROBES`] little-endian `u64` probe name hashes
/// (8-byte aligned at `424..552`) for which guest `probe!()` calls take a
/// synchronous `point()` VM exit on targeted branches.
pub const HDR_POINT_PROBES: usize = 424;
/// 1024-bit bitmap (`16 * u64`, 8-byte aligned at `552..680`) for O(1)
/// synchronous `point()` arming of direct-indexed `SymbolId` probes in
/// `SYM_SITES[0..SYM_SITES]`.
pub const HDR_POINT_SYM_BITMAP: usize = 552;
pub const POINT_SYM_BITMAP_WORDS: usize = SYM_SITES / 64;
pub const POINT_SYM_BITMAP_LEN: usize = POINT_SYM_BITMAP_WORDS * 8;
/// Byte length of the contiguous `[count, pad, hashes..., sym_bitmap...]`
/// header block starting at [`HDR_POINT_PROBES_COUNT`].
pub const POINT_PROBES_BLOCK_LEN: usize =
    (HDR_POINT_SYM_BITMAP - HDR_POINT_PROBES_COUNT) + POINT_SYM_BITMAP_LEN;

pub const MODULES_OFFSET: usize = 0x800;
pub const MODULE_SIZE: usize = 32;
pub const MODULES: usize = 64;
/// Offsets within a module entry: its key (`u64`, 0 for an empty entry),
/// its run's offset in the counter space and its length in bytes (`u32`
/// each), and its state (`u32`).
pub const MOD_KEY: usize = 0;
pub const MOD_OFFSET: usize = 8;
pub const MOD_LEN: usize = 12;
pub const MOD_STATE: usize = 16;
/// A module's state: claimed but not ready, its run mapped, no room.
pub const MODULE_CLAIMING: u32 = 0;
pub const MODULE_READY: u32 = 1;
pub const MODULE_NO_ROOM: u32 = 2;

/// Direct-indexed `SymbolId` site table (`SYM_SITES` entries of [`SITE_SIZE`]).
/// Slot `id` (`0..SYM_SITES`) belongs to `SymbolId(id)` with zero hashing,
/// zero linear probing, and zero runtime name-heap copies for up-front symbols.
pub const SYM_SITES_OFFSET: usize = 0x1000;
pub const SYM_SITES: usize = 1024;
pub const SITES_OFFSET: usize = 0x9000;
pub const SITE_SIZE: usize = 32;
pub const SITES: usize = 1024;
pub const NAMES_OFFSET: usize = 0x11000;
pub const NAMES_LEN: usize = 0x7000;
pub const EVENTS_OFFSET: usize = 0x18000;
pub const EVENT_SIZE: usize = 24;
pub const EVENTS: usize = 4096;
/// Offsets within an event: the probe's key (`u64`, written last: string hash
/// when `EV_FLAGS == 0`, or `symbol_id + 1` when `EV_FLAGS & EV_FLAG_SYMBOL_ID != 0`),
/// the time (`u64`), the bucket's bit (`u8`), and the flags byte (`u8`).
pub const EV_HASH: usize = 0;
pub const EV_TIME: usize = 8;
pub const EV_BUCKET: usize = 16;
pub const EV_FLAGS: usize = 17;
/// Event flag bit indicating `EV_HASH` stores `symbol_id as u64 + 1`.
pub const EV_FLAG_SYMBOL_ID: u8 = 1 << 0;
/// Domain-separation salt mixed into a `SymbolId` BUGGIFY draw key.
pub const SYMBOL_DRAW_SALT: u64 = 0x5359_4d42_4f4c_4944;
/// The header, the tables, the heap and the event log: what probes and
/// BUGGIFY map.
pub const CONTROL_LEN: usize = 0x30000;
pub const COUNTERS_OFFSET: usize = CONTROL_LEN;
pub const COUNTERS_LEN: usize = REGION_SIZE as usize - COUNTERS_OFFSET;

/// Offsets within a site entry.
pub const SITE_HASH: usize = 0;
pub const SITE_NAME_OFF: usize = 8;
pub const SITE_NAME_LEN: usize = 12;
pub const SITE_KIND: usize = 14;
pub const SITE_STATE: usize = 15;
pub const SITE_CALLS: usize = 16;
pub const SITE_HITS: usize = 24;

/// Bits of a site's kind byte.
pub const KIND_PROBE: u8 = 1 << 0;
pub const KIND_BUGGIFY: u8 = 1 << 1;
/// A continuous progress probe (`probe_max` / `probe_min`): `SITE_HITS` holds
/// the highest `u64` value observed, `SITE_CALLS` the virtual timestamp when
/// that peak was reached, and `SITE_STATE` is 1 once any value is recorded.
pub const KIND_MAX: u8 = 1 << 2;

/// Domain-separation salt XORed onto [`name_hash`] for [`KIND_MAX`] sites so
/// a max-probe and a regular probe sharing a name never alias a table entry.
pub const MAX_HASH_SALT: u64 = 0x4d41_585f_5052_4f42;

/// A site's BUGGIFY activation: not yet drawn, drawn inactive, drawn
/// active. The monitor may write the last two itself to force a site.
pub const STATE_UNDRAWN: u8 = 0;
pub const STATE_INACTIVE: u8 = 1;
pub const STATE_ACTIVE: u8 = 2;

/// A name heap offset meaning "no name stored".
pub const NO_NAME: u32 = u32::MAX;

/// FDB's defaults: a quarter of sites activate, and an active site fires
/// on a quarter of its calls.
pub const DEFAULT_ACTIVATE_PPM: u32 = 250_000;
pub const DEFAULT_FIRE_PPM: u32 = 250_000;
const PPM: u64 = 1_000_000;

const _: () = assert!(HDR_EVENTS_USED + 4 <= MODULES_OFFSET);
const _: () = assert!(HDR_STATIC_SYMBOLS + 4 <= HDR_STATE_ACTIVE);
const _: () = assert!(HDR_STATE_ACTIVE + STATE_SLOTS <= HDR_STATE_SLOTS);
const _: () = assert!(HDR_STATE_SLOTS.is_multiple_of(8));
const _: () = assert!(HDR_STATE_SLOTS + STATE_SLOTS * 8 <= HDR_POINT_PROBES_COUNT);
const _: () = assert!(HDR_POINT_PROBES_COUNT.is_multiple_of(4));
const _: () = assert!(HDR_POINT_PROBES.is_multiple_of(8));
const _: () = assert!(HDR_POINT_PROBES_COUNT + 4 <= HDR_POINT_PROBES);
const _: () = assert!(HDR_POINT_PROBES + MAX_POINT_PROBES * 8 == HDR_POINT_SYM_BITMAP);
const _: () = assert!(HDR_POINT_SYM_BITMAP.is_multiple_of(8));
const _: () = assert!(HDR_POINT_SYM_BITMAP + POINT_SYM_BITMAP_LEN <= MODULES_OFFSET);
const _: () = assert!(MODULES_OFFSET + MODULES * MODULE_SIZE == SYM_SITES_OFFSET);
const _: () = assert!(SYM_SITES_OFFSET + SYM_SITES * SITE_SIZE == SITES_OFFSET);
const _: () = assert!(SITES_OFFSET + SITES * SITE_SIZE == NAMES_OFFSET);
const _: () = assert!(NAMES_OFFSET + NAMES_LEN == EVENTS_OFFSET);
const _: () = assert!(EVENTS_OFFSET + EVENTS * EVENT_SIZE == CONTROL_LEN);
const _: () = assert!(CONTROL_LEN.is_multiple_of(65536));
const _: () = assert!(MOD_STATE + 4 <= MODULE_SIZE);

/// Checks whether any byte in a 64-byte slice has `counters[i] & !seen[i] != 0`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn chunk64_has_new_presence_avx2(c_ptr: *const u8, s_ptr: *const u8) -> bool {
    use std::arch::x86_64::{
        _mm256_andnot_si256, _mm256_loadu_si256, _mm256_or_si256, _mm256_testz_si256,
    };
    // SAFETY: Caller guarantees `c_ptr` and `s_ptr` are valid for 64 readable bytes
    // and AVX2 is supported on this CPU.
    unsafe {
        let c0 = _mm256_loadu_si256(c_ptr.cast());
        let s0 = _mm256_loadu_si256(s_ptr.cast());
        let d0 = _mm256_andnot_si256(s0, c0);
        let c1 = _mm256_loadu_si256(c_ptr.add(32).cast());
        let s1 = _mm256_loadu_si256(s_ptr.add(32).cast());
        let d1 = _mm256_andnot_si256(s1, c1);
        let any = _mm256_or_si256(d0, d1);
        _mm256_testz_si256(any, any) == 0
    }
}

/// Checks whether any byte in a 64-byte slice differs between `counters` and `last`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn chunk64_has_afl_delta_avx2(c_ptr: *const u8, l_ptr: *const u8) -> bool {
    use std::arch::x86_64::{
        _mm256_loadu_si256, _mm256_or_si256, _mm256_testz_si256, _mm256_xor_si256,
    };
    // SAFETY: Caller guarantees `c_ptr` and `l_ptr` are valid for 64 readable bytes
    // and AVX2 is supported on this CPU.
    unsafe {
        let c0 = _mm256_loadu_si256(c_ptr.cast());
        let l0 = _mm256_loadu_si256(l_ptr.cast());
        let d0 = _mm256_xor_si256(c0, l0);
        let c1 = _mm256_loadu_si256(c_ptr.add(32).cast());
        let l1 = _mm256_loadu_si256(l_ptr.add(32).cast());
        let d1 = _mm256_xor_si256(c1, l1);
        let any = _mm256_or_si256(d0, d1);
        _mm256_testz_si256(any, any) == 0
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn chunk64_has_new_presence_neon(c: &[u8; 64], s: &[u8; 64]) -> bool {
    use std::arch::aarch64::{vbicq_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let c_ptr = c.as_ptr();
    let s_ptr = s.as_ptr();
    // SAFETY: `c` and `s` are 64-byte arrays, so all 4 16-byte loads are in bounds;
    // NEON is mandatory on aarch64.
    unsafe {
        let d0 = vbicq_u8(vld1q_u8(c_ptr), vld1q_u8(s_ptr));
        let d1 = vbicq_u8(vld1q_u8(c_ptr.add(16)), vld1q_u8(s_ptr.add(16)));
        let d2 = vbicq_u8(vld1q_u8(c_ptr.add(32)), vld1q_u8(s_ptr.add(32)));
        let d3 = vbicq_u8(vld1q_u8(c_ptr.add(48)), vld1q_u8(s_ptr.add(48)));
        let any = vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3));
        vmaxvq_u8(any) != 0
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn chunk64_has_afl_delta_neon(c: &[u8; 64], l: &[u8; 64]) -> bool {
    use std::arch::aarch64::{veorq_u8, vld1q_u8, vmaxvq_u8, vorrq_u8};
    let c_ptr = c.as_ptr();
    let l_ptr = l.as_ptr();
    // SAFETY: `c` and `l` are 64-byte arrays, so all 4 16-byte loads are in bounds;
    // NEON is mandatory on aarch64.
    unsafe {
        let d0 = veorq_u8(vld1q_u8(c_ptr), vld1q_u8(l_ptr));
        let d1 = veorq_u8(vld1q_u8(c_ptr.add(16)), vld1q_u8(l_ptr.add(16)));
        let d2 = veorq_u8(vld1q_u8(c_ptr.add(32)), vld1q_u8(l_ptr.add(32)));
        let d3 = veorq_u8(vld1q_u8(c_ptr.add(48)), vld1q_u8(l_ptr.add(48)));
        let any = vorrq_u8(vorrq_u8(d0, d1), vorrq_u8(d2, d3));
        vmaxvq_u8(any) != 0
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn chunk64_has_new_presence_scalar(c: &[u8; 64], s: &[u8; 64]) -> bool {
    let mut any = 0u64;
    for k in 0..8 {
        let off = k * 8;
        let cw = u64::from_le_bytes(c[off..off + 8].try_into().expect("8 bytes"));
        let sw = u64::from_le_bytes(s[off..off + 8].try_into().expect("8 bytes"));
        any |= cw & !sw;
    }
    any != 0
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn chunk64_has_afl_delta_scalar(c: &[u8; 64], l: &[u8; 64]) -> bool {
    let mut any = 0u64;
    for k in 0..8 {
        let off = k * 8;
        let cw = u64::from_le_bytes(c[off..off + 8].try_into().expect("8 bytes"));
        let lw = u64::from_le_bytes(l[off..off + 8].try_into().expect("8 bytes"));
        any |= cw ^ lw;
    }
    any != 0
}

/// Fast SIMD / 64-byte cacheline check returning `true` iff any byte in `c`
/// satisfies `(c[i] & !s[i]) != 0` (used by `EdgeBuckets::Presence` scanning).
#[inline]
pub fn chunk64_has_new_presence(c: &[u8; 64], s: &[u8; 64]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support;
            // `c` and `s` are 64-byte arrays.
            return unsafe { chunk64_has_new_presence_avx2(c.as_ptr(), s.as_ptr()) };
        }
        chunk64_has_new_presence_scalar(c, s)
    }
    #[cfg(target_arch = "aarch64")]
    {
        chunk64_has_new_presence_neon(c, s)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        chunk64_has_new_presence_scalar(c, s)
    }
}

/// Fast SIMD / 64-byte cacheline check returning `true` iff any byte in `c`
/// differs from `l` (`c[i] != l[i]`, used by `EdgeBuckets::Afl` scanning).
#[inline]
pub fn chunk64_has_afl_delta(c: &[u8; 64], l: &[u8; 64]) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: `is_x86_feature_detected!("avx2")` verified AVX2 support;
            // `c` and `l` are 64-byte arrays.
            return unsafe { chunk64_has_afl_delta_avx2(c.as_ptr(), l.as_ptr()) };
        }
        chunk64_has_afl_delta_scalar(c, l)
    }
    #[cfg(target_arch = "aarch64")]
    {
        chunk64_has_afl_delta_neon(c, l)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        chunk64_has_afl_delta_scalar(c, l)
    }
}

/// A site's name hash: 64-bit FNV-1a of its bytes, with 0 (an empty table
/// entry) moved to 1.
pub const fn name_hash(name: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < name.len() {
        h ^= name[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    if h == 0 { 1 } else { h }
}

/// A [`KIND_MAX`] site's table hash: [`name_hash`] XORed with
/// [`MAX_HASH_SALT`], with 0 moved to 1.
pub const fn max_hash(name: &[u8]) -> u64 {
    let h = name_hash(name) ^ MAX_HASH_SALT;
    if h == 0 { 1 } else { h }
}

/// Deterministic BUGGIFY draw key for a direct-indexed `SymbolId(id)` site.
pub const fn symbol_draw_key(id: u32) -> u64 {
    (id as u64).wrapping_add(1) ^ SYMBOL_DRAW_SALT
}

/// Fallback canonical hash for a direct-indexed `SymbolId(id)` site whose name
/// was not declared up-front and not written to the name heap.
pub fn fallback_symbol_hash(id: u32, is_max: bool) -> u64 {
    let label = format!("sym#{id}");
    if is_max {
        max_hash(label.as_bytes())
    } else {
        name_hash(label.as_bytes())
    }
}

/// Precomputed up-front symbol lookup tables used on the host hot path to map
/// direct-indexed guest `SYM_SITES[id]` slots to canonical names and site hashes
/// with zero per-slice allocations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpfrontCovSymbols {
    table: SymbolTable,
    probe_hashes: Vec<u64>,
    max_hashes: Vec<u64>,
    hash_to_id: HashMap<u64, u32>,
}

impl UpfrontCovSymbols {
    /// Builds an empty up-front symbol table.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds lookup tables from an up-front [`SymbolTable`].
    pub fn from_table(table: SymbolTable) -> Self {
        let cap = table.len().min(SYM_SITES);
        let mut probe_hashes = Vec::with_capacity(cap);
        let mut max_hashes = Vec::with_capacity(cap);
        let mut hash_to_id = HashMap::with_capacity(cap * 2);
        for (i, name) in table.as_slice().iter().take(cap).enumerate() {
            let ph = name_hash(name.as_bytes());
            let mh = max_hash(name.as_bytes());
            probe_hashes.push(ph);
            max_hashes.push(mh);
            let id = i as u32;
            hash_to_id.entry(ph).or_insert(id);
            hash_to_id.entry(mh).or_insert(id);
        }
        Self {
            table,
            probe_hashes,
            max_hashes,
            hash_to_id,
        }
    }

    /// Underlying canonical [`SymbolTable`].
    #[inline]
    pub fn table(&self) -> &SymbolTable {
        &self.table
    }

    /// Number of up-front static symbols visible in `SYM_SITES` (`0..=SYM_SITES`).
    #[inline]
    pub fn static_count(&self) -> u32 {
        self.probe_hashes.len() as u32
    }

    /// Resolves a direct-indexed `SymbolId(id)` to its up-front name, if any.
    #[inline]
    pub fn name_for(&self, id: u32) -> Option<&str> {
        self.table.resolve(SymbolId::from_u32(id))
    }

    /// Returns the canonical probe/buggify site hash for `SYM_SITES[id]`.
    #[inline]
    pub fn probe_hash_for(&self, id: u32) -> u64 {
        self.probe_hashes
            .get(id as usize)
            .copied()
            .unwrap_or_else(|| fallback_symbol_hash(id, false))
    }

    /// Returns the canonical `KIND_MAX` site hash for `SYM_SITES[id]`.
    #[inline]
    pub fn max_hash_for(&self, id: u32) -> u64 {
        self.max_hashes
            .get(id as usize)
            .copied()
            .unwrap_or_else(|| fallback_symbol_hash(id, true))
    }

    /// Maps a canonical site hash back to its direct-indexed `SYM_SITES` slot.
    #[inline]
    pub fn id_for_hash(&self, hash: u64) -> Option<u32> {
        self.hash_to_id.get(&hash).copied()
    }
}

/// AFL's buckets of a hit count, one bit each: 1, 2, 3, 4-7, 8-15, 16-31,
/// 32-127 and 128 or more. A count of 0 sets none. The SDKs compute the
/// same to know when a probe's count enters a new one.
pub const fn bucket(count: u64) -> u8 {
    match count {
        0 => 0,
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4..=7 => 1 << 3,
        8..=15 => 1 << 4,
        16..=31 => 1 << 5,
        32..=127 => 1 << 6,
        _ => 1 << 7,
    }
}

/// The minimum hit count that enters a given single-bit AFL bucket.
const fn bucket_min_hits(bucket_bit: u8) -> u64 {
    match bucket_bit {
        1 => 1,
        2 => 2,
        4 => 3,
        8 => 4,
        16 => 8,
        32 => 16,
        64 => 32,
        128 => 128,
        _ => 0,
    }
}

/// Bitmask of every AFL bucket bit reachable with `count` hits.
const fn buckets_up_to(count: u64) -> u8 {
    let b = bucket(count);
    if b == 0 { 0 } else { b | (b - 1) }
}

/// The site table entry a hash's probing starts from.
pub const fn first_site(hash: u64) -> usize {
    (hash as usize) % SITES
}

/// A BUGGIFY draw, uniform over `u64`: the activation of the site of hash
/// `hash` under `seed` at `call` 0, its `call`th fire after.
pub const fn buggify_draw(seed: u64, hash: u64, call: u64) -> u64 {
    let mut z = seed ^ hash ^ call.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Whether a draw falls under a chance of `ppm` parts per million.
pub const fn draw_hits(draw: u64, ppm: u32) -> bool {
    draw % PPM < ppm as u64
}

/// Where a machine's coverage region is in guest physical memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageInfo {
    pub addr: u64,
    pub size: u32,
}

impl CoverageInfo {
    /// Guest physical byte range `[start, end)` of the write-only SanCov edge
    /// counter arena (`COUNTERS_OFFSET..size`), or `None` when the region has
    /// no counter tail.
    pub const fn counter_gpa_range(self) -> Option<std::ops::Range<u64>> {
        let size = self.size as u64;
        if size <= COUNTERS_OFFSET as u64 {
            return None;
        }
        Some(self.addr + COUNTERS_OFFSET as u64..self.addr + size)
    }

    /// Byte range `[start, end)` of the SanCov edge counter arena relative to
    /// `ram_base`.
    pub const fn counter_ram_byte_range(self, ram_base: u64) -> Option<std::ops::Range<usize>> {
        let Some(gpa) = self.counter_gpa_range() else {
            return None;
        };
        if gpa.start < ram_base {
            return None;
        }
        Some((gpa.start - ram_base) as usize..(gpa.end - ram_base) as usize)
    }

    /// 4 KiB guest page index range `[first_page, end_page)` (relative to
    /// `ram_base`) covering the write-only SanCov edge counter arena.
    pub const fn counter_page_range(self, ram_base: u64) -> Option<std::ops::Range<usize>> {
        let Some(bytes) = self.counter_ram_byte_range(ram_base) else {
            return None;
        };
        Some(bytes.start / crate::layout::PAGE_SIZE..bytes.end / crate::layout::PAGE_SIZE)
    }
}

/// The header bytes the monitor writes into a fresh region at boot: the
/// magic, the version, BUGGIFY off with FDB's default chances, and the number
/// of up-front static symbols registered by the host (`HDR_STATIC_SYMBOLS`).
pub fn boot_header_with_symbols(static_symbols: u32) -> [u8; HDR_STATIC_SYMBOLS + 4] {
    let mut h = [0u8; HDR_STATIC_SYMBOLS + 4];
    h[HDR_MAGIC..HDR_MAGIC + 4].copy_from_slice(&MAGIC.to_le_bytes());
    h[HDR_VERSION..HDR_VERSION + 4].copy_from_slice(&VERSION.to_le_bytes());
    h[HDR_BUGGIFY_ACTIVATE_PPM..HDR_BUGGIFY_ACTIVATE_PPM + 4]
        .copy_from_slice(&DEFAULT_ACTIVATE_PPM.to_le_bytes());
    h[HDR_BUGGIFY_FIRE_PPM..HDR_BUGGIFY_FIRE_PPM + 4]
        .copy_from_slice(&DEFAULT_FIRE_PPM.to_le_bytes());
    h[HDR_STATIC_SYMBOLS..HDR_STATIC_SYMBOLS + 4]
        .copy_from_slice(&static_symbols.min(SYM_SITES as u32).to_le_bytes());
    h
}

/// The header bytes the monitor writes into a fresh region at boot when no
/// up-front static symbols are pre-registered.
pub fn boot_header() -> [u8; HDR_STATIC_SYMBOLS + 4] {
    boot_header_with_symbols(0)
}

/// BUGGIFY's settings in a region's header, which the monitor writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuggifyConfig {
    pub enabled: bool,
    pub seed: u64,
    pub activate_ppm: u32,
    pub fire_ppm: u32,
}

impl Default for BuggifyConfig {
    fn default() -> BuggifyConfig {
        BuggifyConfig {
            enabled: false,
            seed: 0,
            activate_ppm: DEFAULT_ACTIVATE_PPM,
            fire_ppm: DEFAULT_FIRE_PPM,
        }
    }
}

impl BuggifyConfig {
    /// The header bytes from [`HDR_BUGGIFY_ENABLED`] through the seed.
    pub fn encode(&self) -> [u8; HDR_BUGGIFY_SEED + 8 - HDR_BUGGIFY_ENABLED] {
        let mut b = [0u8; HDR_BUGGIFY_SEED + 8 - HDR_BUGGIFY_ENABLED];
        let at = |off: usize| off - HDR_BUGGIFY_ENABLED;
        b[at(HDR_BUGGIFY_ENABLED)..at(HDR_BUGGIFY_ENABLED) + 4]
            .copy_from_slice(&u32::from(self.enabled).to_le_bytes());
        b[at(HDR_BUGGIFY_ACTIVATE_PPM)..at(HDR_BUGGIFY_ACTIVATE_PPM) + 4]
            .copy_from_slice(&self.activate_ppm.to_le_bytes());
        b[at(HDR_BUGGIFY_FIRE_PPM)..at(HDR_BUGGIFY_FIRE_PPM) + 4]
            .copy_from_slice(&self.fire_ppm.to_le_bytes());
        b[at(HDR_BUGGIFY_SEED)..at(HDR_BUGGIFY_SEED) + 8].copy_from_slice(&self.seed.to_le_bytes());
        b
    }
}

/// One site as a region's table holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub hash: u64,
    /// Interned site name in [`Coverage::symbols`], when known.
    pub name: Option<SymbolId>,
    /// Direct-indexed `SYM_SITES` slot (`0..SYM_SITES`) when recorded through
    /// the numeric `SymbolId` ABI, or `None` for hash-table sites. Always
    /// written (never skipped) because `Site` crosses positional bincode
    /// keyframes and worker IPC.
    #[serde(default)]
    pub symbol_id: Option<SymbolId>,
    pub kind: u8,
    pub state: u8,
    /// Times BUGGIFY was asked here while the site was active.
    pub calls: u64,
    /// Times the probe was hit.
    pub hits: u64,
}

/// What the guest's SDKs counted that did not fit, and how its sanitizer
/// counters were mapped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionStats {
    pub sites_full: u32,
    pub names_full: u32,
    pub sancov_modules: u32,
    pub sancov_partial: u32,
    pub sancov_lost: u64,
    pub modules_full: u32,
    /// Events a full log dropped.
    pub events_dropped: u64,
}

impl RegionStats {
    /// Adds another region's stats in.
    pub fn add(&mut self, other: &RegionStats) {
        self.sites_full = self.sites_full.saturating_add(other.sites_full);
        self.names_full = self.names_full.saturating_add(other.names_full);
        self.sancov_modules = self.sancov_modules.saturating_add(other.sancov_modules);
        self.sancov_partial = self.sancov_partial.saturating_add(other.sancov_partial);
        self.sancov_lost = self.sancov_lost.saturating_add(other.sancov_lost);
        self.modules_full = self.modules_full.saturating_add(other.modules_full);
        self.events_dropped = self.events_dropped.saturating_add(other.events_dropped);
    }
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().expect("four bytes"))
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().expect("eight bytes"))
}

/// A probe's count entering a bucket, as the event log holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Event {
    pub hash: u64,
    /// Direct-indexed `SYM_SITES` slot when the event was logged with
    /// [`EV_FLAG_SYMBOL_ID`], or `None` for hash-addressed events. Always
    /// written (never skipped) because `Event` crosses positional bincode
    /// keyframes and worker IPC.
    #[serde(default)]
    pub symbol_id: Option<SymbolId>,
    /// The bucket's bit (see [`bucket`]).
    pub bucket: u8,
    /// When it happened, to within a slice: the node's virtual clock as
    /// the region holds it, cluster time once the cluster has read it.
    pub time_ns: u64,
}

/// A probe published in a slice, paired with its ring slot when it was claimed
/// in an earlier slice (`HDR_EVENTS_USED` advanced before `EV_HASH` was stored).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceProbe {
    pub event: Event,
    pub from_pending_slot: Option<usize>,
}

/// Probe publications observed during a slice plus any event-ring slots claimed
/// whose `EV_HASH` is still zero at slice end.
///
/// Each entry in `pending_slots` is `(slot, from_prior)` where `from_prior` is
/// `true` when the slot came from `prev_pending` and `false` when it was newly
/// claimed in the current slice.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceProbes {
    pub published: Vec<SliceProbe>,
    pub pending_slots: Vec<(usize, bool)>,
}

/// "FSCV", little-endian, at offset 0 of `struct falsim_syscall_cov`.
pub const SYSCALL_COV_MAGIC: u32 = u32::from_le_bytes(*b"FSCV");
/// Layout version of `struct falsim_syscall_cov`.
pub const SYSCALL_COV_VERSION: u32 = 1;
/// Architecture tags matching `guest/linux/falsim_common.h`.
pub const SYSCALL_ARCH_X86_64: u32 = 1;
pub const SYSCALL_ARCH_ARM64: u32 = 2;

/// Byte length of `struct falsim_syscall_cov_hdr`.
pub const SYSCALL_COV_HDR_LEN: usize = 64;
/// Byte offset where mutable counters and hash tables start (`l1_dropped` onward),
/// preserved across monitor-side resets while keeping `magic`/`version`/`arch`/`l1_cap`/`l2_cap`.
pub const SYSCALL_COV_CLEAR_OFFSET: usize = 20;
/// Upper bound on guest-advertised `syscall_cov_size` (256 KiB).
pub const SYSCALL_COV_MAX_SIZE: usize = 256 * 1024;

/// Packed `SyscallEntry` kind tags (0 == empty slot).
pub const SC_KIND_BASE: u8 = 1;
pub const SC_KIND_ENUM0: u8 = 2;
pub const SC_KIND_ENUM1: u8 = 3;
pub const SC_KIND_PAIR: u8 = 4;
pub const SC_KIND_BIT0: u8 = 5;
pub const SC_KIND_BIT1: u8 = 6;

const SYSCALL_HDR_MAGIC: usize = 0;
const SYSCALL_HDR_VERSION: usize = 4;
const SYSCALL_HDR_ARCH: usize = 8;
const SYSCALL_HDR_L1_CAP: usize = 12;
const SYSCALL_HDR_L2_CAP: usize = 16;
const SYSCALL_HDR_L1_DROPPED: usize = 20;
const SYSCALL_HDR_L2_DROPPED: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValidatedSyscallCovHeader {
    arch: u32,
    l1_cap: usize,
    l2_cap: usize,
    l1_bytes: usize,
    expected_len: usize,
}

/// Single authoritative validator for `struct falsim_syscall_cov_hdr`, shared
/// by [`SyscallCoverage::parse`], [`crate::Machine::read_syscall_coverage_raw`],
/// and [`crate::Machine::clear_syscall_coverage`].
fn validate_syscall_cov_header(
    hdr: &[u8],
    advertised_size: usize,
) -> Option<ValidatedSyscallCovHeader> {
    if hdr.len() < SYSCALL_COV_HDR_LEN
        || !(SYSCALL_COV_HDR_LEN..=SYSCALL_COV_MAX_SIZE).contains(&advertised_size)
    {
        return None;
    }
    if u32_at(hdr, SYSCALL_HDR_MAGIC) != SYSCALL_COV_MAGIC
        || u32_at(hdr, SYSCALL_HDR_VERSION) != SYSCALL_COV_VERSION
    {
        return None;
    }
    let arch = u32_at(hdr, SYSCALL_HDR_ARCH);
    let l1_cap = u32_at(hdr, SYSCALL_HDR_L1_CAP) as usize;
    let l2_cap = u32_at(hdr, SYSCALL_HDR_L2_CAP) as usize;
    if !l1_cap.is_power_of_two() || !l2_cap.is_power_of_two() {
        return None;
    }
    let l1_bytes = l1_cap.checked_mul(8)?;
    let l2_bytes = l2_cap.checked_mul(8)?;
    let expected_len = SYSCALL_COV_HDR_LEN
        .checked_add(l1_bytes)?
        .checked_add(l2_bytes)?;
    if advertised_size != expected_len {
        return None;
    }
    Some(ValidatedSyscallCovHeader {
        arch,
        l1_cap,
        l2_cap,
        l1_bytes,
        expected_len,
    })
}

/// Returns `true` when `bytes` holds a valid `struct falsim_syscall_cov` header
/// whose capacity-derived byte length matches `bytes.len()`.
pub(crate) fn validate_syscall_cov_bytes(bytes: &[u8]) -> bool {
    validate_syscall_cov_header(bytes, bytes.len()).is_some()
}

/// One presence-only syscall coverage target decoded from the guest kernel's
/// `falsim_syscall_cov` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SyscallEntry {
    /// Guest syscall number (`0..=4094`, or `4095` for out-of-range numbers).
    pub nr: u16,
    /// Outcome class: `0` = succeeded (`ok`), `1..=4095` = `-errno`.
    pub outcome: u16,
    /// Entry kind (`SC_KIND_BASE` for Level 1; `SC_KIND_ENUM0/1`,
    /// `SC_KIND_PAIR`, `SC_KIND_BIT0/1` for Level 2).
    pub kind: u8,
    /// Level 2 argument value (enum value, packed `(a << 16) | b` pair,
    /// or bit index `0..63`); `0` for `SC_KIND_BASE`.
    pub val: u32,
}

impl SyscallEntry {
    /// Packs into the guest kernel's 64-bit hash-table key representation.
    pub const fn pack(self) -> u64 {
        (((self.nr & 0x0fff) as u64) << 52)
            | (((self.outcome & 0x0fff) as u64) << 40)
            | ((self.kind as u64) << 32)
            | (self.val as u64)
    }

    /// Unpacks a non-empty 64-bit hash-table slot, rejecting empty (`0`) or
    /// unknown kind tags.
    pub const fn unpack(raw: u64) -> Option<Self> {
        let kind = ((raw >> 32) & 0xff) as u8;
        if kind < SC_KIND_BASE || kind > SC_KIND_BIT1 {
            return None;
        }
        let nr = ((raw >> 52) & 0x0fff) as u16;
        let outcome = ((raw >> 40) & 0x0fff) as u16;
        let val = raw as u32;
        if kind == SC_KIND_BASE && val != 0 {
            return None;
        }
        if (kind == SC_KIND_BIT0 || kind == SC_KIND_BIT1) && val >= 64 {
            return None;
        }
        Some(Self {
            nr,
            outcome,
            kind,
            val,
        })
    }

    /// Formats this entry concisely for CLI/gRPC reports using `arch`'s
    /// syscall table when known.
    pub fn format(self, arch: u32) -> String {
        let sc = match syscall_name(arch, self.nr) {
            Some(name) => name.to_string(),
            None if self.nr == 4095 => "sys#oob".to_string(),
            None => format!("sys#{}", self.nr),
        };
        let out = if self.outcome == 0 {
            "ok".to_string()
        } else if let Some(ename) = errno_name(self.outcome) {
            format!("-{ename}")
        } else {
            format!("-{}", self.outcome)
        };
        match self.kind {
            SC_KIND_BASE => format!("{sc}:{out}"),
            SC_KIND_ENUM0 => format!("{sc}({:#x}):{out}", self.val),
            SC_KIND_ENUM1 => format!("{sc}(arg1={:#x}):{out}", self.val),
            SC_KIND_PAIR => {
                let a = self.val >> 16;
                let b = self.val & 0xffff;
                format!("{sc}({a},{b}):{out}")
            }
            SC_KIND_BIT0 => format!("{sc}(bit={}):{out}", self.val),
            SC_KIND_BIT1 => format!("{sc}(bit1={}):{out}", self.val),
            _ => format!("{sc}(k{}={:#x}):{out}", self.kind, self.val),
        }
    }
}

/// Per-node presence-only syscall coverage read from the guest kernel's
/// `falsim_syscall_cov` shared-memory buffer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallCoverage {
    /// Guest architecture tag (`1 = x86_64`, `2 = aarch64`, `0 = unknown`).
    #[serde(default)]
    pub arch: u32,
    /// Distinct Level 1 and Level 2 presence entries recorded on this node.
    #[serde(default)]
    pub entries: BTreeSet<SyscallEntry>,
    /// Level 1 insertions dropped when the L1 table reached its load cap.
    #[serde(default)]
    pub l1_dropped: u32,
    /// Level 2 insertions dropped when the L2 table reached its load cap.
    #[serde(default)]
    pub l2_dropped: u32,
}

impl SyscallCoverage {
    /// Parses a guest `struct falsim_syscall_cov` buffer, returning `None` on
    /// missing/bad header, unsupported version, non-power-of-two capacity, or
    /// truncated/trailing-mismatch buffer length.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let hdr = validate_syscall_cov_header(bytes, bytes.len())?;
        let mut entries = BTreeSet::new();
        let l1_off = SYSCALL_COV_HDR_LEN;
        for i in 0..hdr.l1_cap {
            let raw = u64_at(bytes, l1_off + i * 8);
            if raw != 0 {
                entries.insert(SyscallEntry::unpack(raw)?);
            }
        }
        let l2_off = l1_off + hdr.l1_bytes;
        for i in 0..hdr.l2_cap {
            let raw = u64_at(bytes, l2_off + i * 8);
            if raw != 0 {
                entries.insert(SyscallEntry::unpack(raw)?);
            }
        }
        Some(Self {
            arch: hdr.arch,
            entries,
            l1_dropped: u32_at(bytes, SYSCALL_HDR_L1_DROPPED),
            l2_dropped: u32_at(bytes, SYSCALL_HDR_L2_DROPPED),
        })
    }

    /// Unions `other` (an earlier boot's syscall coverage on this node) into
    /// `self` without duplicating entries.
    pub fn absorb(&mut self, other: &Self) {
        if self.arch == 0 {
            self.arch = other.arch;
        }
        self.entries.extend(other.entries.iter().copied());
        self.l1_dropped = self.l1_dropped.saturating_add(other.l1_dropped);
        self.l2_dropped = self.l2_dropped.saturating_add(other.l2_dropped);
    }

    /// Human-readable formatted labels for every recorded entry, sorted.
    pub fn formatted(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .entries
            .iter()
            .map(|e| e.format(self.arch))
            .collect();
        out.sort();
        out
    }

    /// Total dropped insertions across L1 and L2 tables.
    pub fn total_dropped(&self) -> u64 {
        u64::from(self.l1_dropped) + u64::from(self.l2_dropped)
    }
}

/// One node's coverage as of a moment: the modules' edge counters, the
/// sites, the guest kernel syscall table, and the stats, read from its region
/// (and from the regions of the node's earlier boots, which a crash would
/// otherwise wipe; see [`Coverage::absorb`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// Canonical table of site names referenced by [`Site::name`].
    #[serde(default)]
    pub symbols: SymbolTable,
    /// Each module's counters, by its key: one byte per edge, in the order
    /// of the binary's counter section.
    pub edges: BTreeMap<u64, Vec<u8>>,
    /// Sites by hash.
    pub sites: BTreeMap<u64, Site>,
    pub stats: RegionStats,
    /// BUGGIFY's settings as the region's header held them.
    pub buggify: BuggifyConfig,
    /// The probes' bucket crossings, in the order they were logged.
    pub events: Vec<Event>,
    /// Presence-only guest kernel syscall coverage (Level 1 + Level 2).
    #[serde(default)]
    pub syscalls: SyscallCoverage,
}

impl Coverage {
    /// Resolves `site`'s interned name from [`Self::symbols`].
    #[inline]
    pub fn site_name(&self, site: &Site) -> Option<&str> {
        site.name.and_then(|id| self.symbols.resolve(id))
    }

    /// Returns `site`'s name, or its hash in hex when no name was stored.
    pub fn site_label(&self, site: &Site) -> String {
        self.site_name(site)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("#{:016x}", site.hash))
    }

    /// Inserts or replaces a site with an optional string name, interning the
    /// name into [`Self::symbols`].
    pub fn insert_named_site(
        &mut self,
        hash: u64,
        name: Option<&str>,
        kind: u8,
        state: u8,
        calls: u64,
        hits: u64,
    ) {
        let name = name.map(|n| self.symbols.intern(n));
        self.sites.insert(
            hash,
            Site {
                hash,
                name,
                symbol_id: None,
                kind,
                state,
                calls,
                hits,
            },
        );
    }
    /// Zero-allocation scan over both direct-indexed `SYM_SITES` and hash
    /// `SITES` tables of a raw guest coverage region, invoking `on_probe(hash, hits)`
    /// for every hit probe site and `on_buggify(hash, active)` for every BUGGIFY
    /// site. Returns `true` when the region header is valid.
    pub fn scan_raw_sites_with_symbols(
        region: &[u8],
        upfront: &UpfrontCovSymbols,
        mut on_probe: impl FnMut(u64, u64),
        mut on_buggify: impl FnMut(u64, bool),
    ) -> bool {
        if region.len() < CONTROL_LEN
            || u32_at(region, HDR_MAGIC) != MAGIC
            || u32_at(region, HDR_VERSION) != VERSION
        {
            return false;
        }
        let names = &region[NAMES_OFFSET..NAMES_OFFSET + NAMES_LEN];
        for i in 0..SYM_SITES {
            let e = &region
                [SYM_SITES_OFFSET + i * SITE_SIZE..SYM_SITES_OFFSET + (i + 1) * SITE_SIZE];
            let kind = e[SITE_KIND];
            if kind == 0 {
                continue;
            }
            let hash = sym_site_hash(i as u32, e, names, upfront, false);
            if kind & KIND_PROBE != 0 {
                let hits = u64_at(e, SITE_HITS);
                if hits > 0 {
                    on_probe(hash, hits);
                }
            }
            if kind & KIND_BUGGIFY != 0 {
                on_buggify(hash, e[SITE_STATE] == STATE_ACTIVE);
            }
        }
        for i in 0..SITES {
            let e = &region[SITES_OFFSET + i * SITE_SIZE..SITES_OFFSET + (i + 1) * SITE_SIZE];
            let hash = u64_at(e, SITE_HASH);
            if hash == 0 {
                continue;
            }
            let kind = e[SITE_KIND];
            if kind & KIND_PROBE != 0 {
                let hits = u64_at(e, SITE_HITS);
                if hits > 0 {
                    on_probe(hash, hits);
                }
            }
            if kind & KIND_BUGGIFY != 0 {
                on_buggify(hash, e[SITE_STATE] == STATE_ACTIVE);
            }
        }
        true
    }

    /// Zero-allocation scan over a raw guest coverage region when no up-front
    /// host symbol table is supplied.
    pub fn scan_raw_sites(
        region: &[u8],
        on_probe: impl FnMut(u64, u64),
        on_buggify: impl FnMut(u64, bool),
    ) -> bool {
        Self::scan_raw_sites_with_symbols(region, &UpfrontCovSymbols::empty(), on_probe, on_buggify)
    }

    /// Zero-allocation scan over the ready SanCov modules of a validated guest
    /// coverage region, invoking `on_module(mod_key, counters)` for each.
    pub fn scan_raw_modules(region: &[u8], mut on_module: impl FnMut(u64, &[u8])) {
        if region.len() < CONTROL_LEN
            || u32_at(region, HDR_MAGIC) != MAGIC
            || u32_at(region, HDR_VERSION) != VERSION
        {
            return;
        }
        let counters_cap = region.len().saturating_sub(COUNTERS_OFFSET);
        for i in 0..MODULES {
            let e =
                &region[MODULES_OFFSET + i * MODULE_SIZE..MODULES_OFFSET + (i + 1) * MODULE_SIZE];
            let key = u64_at(e, MOD_KEY);
            if key == 0 || u32_at(e, MOD_STATE) != MODULE_READY {
                continue;
            }
            let off = u32_at(e, MOD_OFFSET) as usize;
            let len = u32_at(e, MOD_LEN) as usize;
            if let Some(run) = off
                .checked_add(len)
                .filter(|end| *end <= counters_cap)
                .and_then(|end| region.get(COUNTERS_OFFSET + off..COUNTERS_OFFSET + end))
            {
                on_module(key, run);
            }
        }
    }

    /// Returns the guest syscall architecture tag (`SYSCALL_ARCH_*`) from a
    /// validated raw `falsim_syscall_cov` buffer, or `0` if the header is
    /// invalid.
    pub fn raw_syscall_arch(bytes: &[u8]) -> u32 {
        validate_syscall_cov_header(bytes, bytes.len()).map_or(0, |hdr| hdr.arch)
    }

    /// Zero-allocation scan over a raw guest `falsim_syscall_cov` buffer,
    /// invoking `on_slot(slot_idx, entry)` for every non-empty L1/L2 slot.
    /// Returns `true` when the header is valid.
    pub fn scan_raw_syscalls(
        bytes: &[u8],
        mut on_slot: impl FnMut(usize, SyscallEntry),
    ) -> bool {
        let Some(hdr) = validate_syscall_cov_header(bytes, bytes.len()) else {
            return false;
        };
        let l1_off = SYSCALL_COV_HDR_LEN;
        for i in 0..hdr.l1_cap {
            let raw = u64_at(bytes, l1_off + i * 8);
            if raw != 0
                && let Some(entry) = SyscallEntry::unpack(raw)
            {
                on_slot(i, entry);
            }
        }
        let l2_off = l1_off + hdr.l1_bytes;
        for i in 0..hdr.l2_cap {
            let raw = u64_at(bytes, l2_off + i * 8);
            if raw != 0
                && let Some(entry) = SyscallEntry::unpack(raw)
            {
                on_slot(hdr.l1_cap + i, entry);
            }
        }
        true
    }

    /// Reads the active semantic state bitmask (`0..STATE_SLOTS`) and slot
    /// values directly from a validated raw coverage region without
    /// allocating. Returns `None` when the region header is invalid or no
    /// semantic state slots are active.
    pub fn read_raw_state_slots(region: &[u8]) -> Option<(u64, [u64; STATE_SLOTS])> {
        if region.len() < CONTROL_LEN
            || u32_at(region, HDR_MAGIC) != MAGIC
            || u32_at(region, HDR_VERSION) != VERSION
        {
            return None;
        }
        // Fast 32-byte word check skips all slot reads when no guest uses state tags.
        let active_bytes = &region[HDR_STATE_ACTIVE..HDR_STATE_ACTIVE + STATE_SLOTS];
        let any = u64_at(active_bytes, 0)
            | u64_at(active_bytes, 8)
            | u64_at(active_bytes, 16)
            | u64_at(active_bytes, 24);
        if any == 0 {
            return None;
        }
        let mut mask = 0u64;
        let mut values = [0u64; STATE_SLOTS];
        for (slot, &flag) in active_bytes.iter().enumerate() {
            if flag != 0 {
                mask |= 1u64 << slot;
                values[slot] = u64_at(region, HDR_STATE_SLOTS + slot * 8);
            }
        }
        (mask != 0).then_some((mask, values))
    }

    /// Parses only the control header, site tables, event log, stats, and
    /// BUGGIFY config from `region` (skipping the SanCov edge counter arena),
    /// resolving direct-indexed `SYM_SITES` names from `upfront`.
    pub fn parse_control_with_symbols(
        region: &[u8],
        upfront: &UpfrontCovSymbols,
    ) -> Option<Coverage> {
        Self::parse_inner(region, false, upfront)
    }

    /// Parses only the control header, site tables, event log, stats, and
    /// BUGGIFY config from `region` without an up-front symbol table.
    pub fn parse_control(region: &[u8]) -> Option<Coverage> {
        Self::parse_inner(region, false, &UpfrontCovSymbols::empty())
    }

    /// Parses a region's bytes resolving direct-indexed `SYM_SITES` names from
    /// `upfront`.
    pub fn parse_with_symbols(region: &[u8], upfront: &UpfrontCovSymbols) -> Option<Coverage> {
        Self::parse_inner(region, true, upfront)
    }

    /// Parses a region's bytes, or None when the region holds no valid
    /// header (a guest that never got to boot it). The bytes need only run
    /// through the claimed counter space ([`used_len`]).
    pub fn parse(region: &[u8]) -> Option<Coverage> {
        Self::parse_inner(region, true, &UpfrontCovSymbols::empty())
    }

    fn parse_inner(
        region: &[u8],
        include_edges: bool,
        upfront: &UpfrontCovSymbols,
    ) -> Option<Coverage> {
        if region.len() < CONTROL_LEN
            || u32_at(region, HDR_MAGIC) != MAGIC
            || u32_at(region, HDR_VERSION) != VERSION
        {
            return None;
        }
        let names = &region[NAMES_OFFSET..NAMES_OFFSET + NAMES_LEN];
        let mut symbols = SymbolTable::new();
        let mut sites = BTreeMap::new();
        for i in 0..SYM_SITES {
            let e = &region
                [SYM_SITES_OFFSET + i * SITE_SIZE..SYM_SITES_OFFSET + (i + 1) * SITE_SIZE];
            let kind = e[SITE_KIND];
            let state = e[SITE_STATE];
            let calls = u64_at(e, SITE_CALLS);
            let hits = u64_at(e, SITE_HITS);
            if kind == 0 && state == STATE_UNDRAWN && calls == 0 && hits == 0 {
                continue;
            }
            let id = i as u32;
            let is_max = kind & KIND_MAX != 0;
            let resolved_name = sym_site_name(id, e, names, upfront);
            let hash = match &resolved_name {
                Some(n) => {
                    if is_max {
                        max_hash(n.as_bytes())
                    } else {
                        name_hash(n.as_bytes())
                    }
                }
                None => {
                    if is_max {
                        upfront.max_hash_for(id)
                    } else {
                        upfront.probe_hash_for(id)
                    }
                }
            };
            let name = resolved_name
                .map(|n| symbols.intern_owned(n))
                .or_else(|| Some(symbols.intern_owned(format!("sym#{id}"))));
            sites.insert(
                hash,
                Site {
                    hash,
                    name,
                    symbol_id: Some(SymbolId::from_u32(id)),
                    kind,
                    state,
                    calls,
                    hits,
                },
            );
        }
        for i in 0..SITES {
            let e = &region[SITES_OFFSET + i * SITE_SIZE..SITES_OFFSET + (i + 1) * SITE_SIZE];
            let hash = u64_at(e, SITE_HASH);
            if hash == 0 {
                continue;
            }
            let name_off = u32_at(e, SITE_NAME_OFF);
            let name_len = u16::from_le_bytes([e[SITE_NAME_LEN], e[SITE_NAME_LEN + 1]]) as usize;
            // A site claimed but not named yet reads as nameless, as one
            // the heap had no room for does.
            let name = (name_off != NO_NAME && name_len > 0)
                .then(|| names.get(name_off as usize..name_off as usize + name_len))
                .flatten()
                .map(|b| match std::str::from_utf8(b) {
                    Ok(s) => symbols.intern(s),
                    Err(_) => symbols.intern_owned(String::from_utf8_lossy(b).into_owned()),
                });
            let entry = sites.entry(hash).or_insert(Site {
                hash,
                name,
                symbol_id: None,
                kind: 0,
                state: STATE_UNDRAWN,
                calls: 0,
                hits: 0,
            });
            if entry.name.is_none() {
                entry.name = name;
            }
            let kind = e[SITE_KIND];
            let state = e[SITE_STATE];
            let calls = u64_at(e, SITE_CALLS);
            let hits = u64_at(e, SITE_HITS);
            entry.kind |= kind;
            if entry.kind & KIND_MAX != 0 {
                if state != 0 && (entry.state == 0 || hits > entry.hits) {
                    entry.hits = hits;
                    entry.calls = calls;
                    entry.state = 1;
                }
            } else {
                entry.calls = entry.calls.saturating_add(calls);
                entry.hits = entry.hits.saturating_add(hits);
                if entry.state == STATE_UNDRAWN {
                    entry.state = state;
                }
            }
        }
        let mut edges = BTreeMap::new();
        if include_edges {
            let counters_cap = region.len().saturating_sub(COUNTERS_OFFSET);
            for i in 0..MODULES {
                let e = &region
                    [MODULES_OFFSET + i * MODULE_SIZE..MODULES_OFFSET + (i + 1) * MODULE_SIZE];
                let key = u64_at(e, MOD_KEY);
                if key == 0 || u32_at(e, MOD_STATE) != MODULE_READY {
                    continue;
                }
                let off = u32_at(e, MOD_OFFSET) as usize;
                let len = u32_at(e, MOD_LEN) as usize;
                let run = off
                    .checked_add(len)
                    .filter(|end| *end <= counters_cap)
                    .and_then(|end| region.get(COUNTERS_OFFSET + off..COUNTERS_OFFSET + end));
                if let Some(run) = run {
                    edges.insert(key, run.to_vec());
                }
            }
        }
        let claimed = u32_at(region, HDR_EVENTS_USED) as usize;
        let events = logged_events(region, 0..claimed.min(EVENTS), upfront).collect();
        Some(Coverage {
            symbols,
            edges,
            sites,
            events,
            stats: RegionStats {
                sites_full: u32_at(region, HDR_SITES_FULL),
                names_full: u32_at(region, HDR_NAMES_FULL),
                sancov_modules: u32_at(region, HDR_SANCOV_MODULES),
                sancov_partial: u32_at(region, HDR_SANCOV_PARTIAL),
                sancov_lost: u64_at(region, HDR_SANCOV_LOST),
                modules_full: u32_at(region, HDR_MODULES_FULL),
                events_dropped: claimed.saturating_sub(EVENTS) as u64,
            },
            buggify: BuggifyConfig {
                enabled: u32_at(region, HDR_BUGGIFY_ENABLED) != 0,
                seed: u64_at(region, HDR_BUGGIFY_SEED),
                activate_ppm: u32_at(region, HDR_BUGGIFY_ACTIVATE_PPM),
                fire_ppm: u32_at(region, HDR_BUGGIFY_FIRE_PPM),
            },
            syscalls: SyscallCoverage::default(),
        })
    }

    /// Parses only control metadata (sites, events, stats, BUGGIFY) and
    /// optional guest kernel syscall coverage, resolving direct-indexed
    /// `SYM_SITES` names from `upfront`.
    pub fn parse_control_with_syscalls_and_symbols(
        region: Option<&[u8]>,
        syscall_bytes: Option<&[u8]>,
        upfront: &UpfrontCovSymbols,
    ) -> Option<Coverage> {
        let mut cov = region.and_then(|r| Coverage::parse_control_with_symbols(r, upfront));
        let syscalls = syscall_bytes.and_then(SyscallCoverage::parse);
        match (cov.as_mut(), syscalls) {
            (Some(c), Some(sc)) => {
                c.syscalls = sc;
                cov
            }
            (Some(_), None) => cov,
            (None, Some(sc)) => Some(Coverage {
                syscalls: sc,
                ..Coverage::default()
            }),
            (None, None) => None,
        }
    }

    /// Parses only control metadata (sites, events, stats, BUGGIFY) and
    /// optional guest kernel syscall coverage, skipping SanCov edge arrays.
    pub fn parse_control_with_syscalls(
        region: Option<&[u8]>,
        syscall_bytes: Option<&[u8]>,
    ) -> Option<Coverage> {
        Self::parse_control_with_syscalls_and_symbols(
            region,
            syscall_bytes,
            &UpfrontCovSymbols::empty(),
        )
    }

    /// Parses a coverage region and optional guest kernel syscall-coverage
    /// buffer into a single per-node [`Coverage`] snapshot, resolving
    /// direct-indexed `SYM_SITES` names from `upfront`.
    pub fn parse_with_syscalls_and_symbols(
        region: Option<&[u8]>,
        syscall_bytes: Option<&[u8]>,
        upfront: &UpfrontCovSymbols,
    ) -> Option<Coverage> {
        let mut cov = region.and_then(|r| Coverage::parse_with_symbols(r, upfront));
        let syscalls = syscall_bytes.and_then(SyscallCoverage::parse);
        match (cov.as_mut(), syscalls) {
            (Some(c), Some(sc)) => {
                c.syscalls = sc;
                cov
            }
            (Some(_), None) => cov,
            (None, Some(sc)) => Some(Coverage {
                syscalls: sc,
                ..Coverage::default()
            }),
            (None, None) => None,
        }
    }

    /// Parses a coverage region and optional guest kernel syscall-coverage
    /// buffer into a single per-node [`Coverage`] snapshot.
    pub fn parse_with_syscalls(
        region: Option<&[u8]>,
        syscall_bytes: Option<&[u8]>,
    ) -> Option<Coverage> {
        Self::parse_with_syscalls_and_symbols(region, syscall_bytes, &UpfrontCovSymbols::empty())
    }

    /// Adds `other`, an earlier boot's coverage, into this one: a module's
    /// counters saturate, hits and calls add, and a site keeps the latest
    /// boot's activation where it has one.
    pub fn absorb(&mut self, other: &Coverage) {
        for (key, counters) in &other.edges {
            let mine = self.edges.entry(*key).or_default();
            if mine.len() < counters.len() {
                mine.resize(counters.len(), 0);
            }
            for (a, b) in mine.iter_mut().zip(counters) {
                *a = a.saturating_add(*b);
            }
        }
        self.absorb_control(other);
    }

    /// Adds `other`'s non-edge coverage (sites, stats, events, syscalls) into
    /// `self` without copying or saturating SanCov edge counter arrays.
    pub fn absorb_control(&mut self, other: &Coverage) {
        for (hash, site) in &other.sites {
            let other_name = other.site_name(site).map(|n| self.symbols.intern(n));
            let entry = self.sites.entry(*hash).or_insert_with(|| Site {
                hash: site.hash,
                name: other_name,
                symbol_id: site.symbol_id,
                kind: site.kind,
                state: STATE_UNDRAWN,
                calls: 0,
                hits: 0,
            });
            if entry.name.is_none() {
                entry.name = other_name;
            }
            if entry.symbol_id.is_none() {
                entry.symbol_id = site.symbol_id;
            }
            entry.kind |= site.kind;
            if entry.kind & KIND_MAX != 0 {
                if site.state != 0 {
                    if entry.state == 0 || site.hits > entry.hits {
                        entry.hits = site.hits;
                        entry.calls = site.calls;
                        entry.state = 1;
                    } else if site.hits == entry.hits {
                        entry.calls = entry.calls.min(site.calls);
                    }
                }
            } else {
                entry.calls = entry.calls.saturating_add(site.calls);
                entry.hits = entry.hits.saturating_add(site.hits);
                if entry.state == STATE_UNDRAWN {
                    entry.state = site.state;
                }
            }
        }
        self.stats.add(&other.stats);
        let mut reached: BTreeMap<u64, u8> = other
            .sites
            .iter()
            .filter(|(_, s)| s.hits > 0)
            .map(|(&h, s)| (h, buckets_up_to(s.hits)))
            .collect();
        let mut events = other.events.clone();
        for e in std::mem::take(&mut self.events) {
            let earlier_hits = other.sites.get(&e.hash).map_or(0, |s| s.hits);
            if earlier_hits == 0 {
                *reached.entry(e.hash).or_insert(0) |= e.bucket;
                events.push(e);
                continue;
            }
            let delta = bucket_min_hits(e.bucket);
            if delta == 0 {
                continue;
            }
            let cum = earlier_hits.saturating_add(delta);
            let done = reached.entry(e.hash).or_insert(0);
            let new_bits = buckets_up_to(cum) & !*done;
            for bit in 0..8u8 {
                let b = 1u8 << bit;
                if new_bits & b != 0 {
                    events.push(Event {
                        hash: e.hash,
                        symbol_id: e.symbol_id,
                        bucket: b,
                        time_ns: e.time_ns,
                    });
                }
            }
            *done |= new_bits;
        }
        self.events = events;
        self.syscalls.absorb(&other.syscalls);
    }

    /// When each probe first entered each bucket, by (hash, bucket bit).
    pub fn first_crossings(&self) -> BTreeMap<(u64, u8), u64> {
        let mut out: BTreeMap<(u64, u8), u64> = BTreeMap::new();
        for e in &self.events {
            let t = out.entry((e.hash, e.bucket)).or_insert(e.time_ns);
            *t = (*t).min(e.time_ns);
        }
        out
    }

    /// Edges taken at least once, over every module.
    pub fn edges_reached(&self) -> usize {
        self.edges.values().flatten().filter(|c| **c != 0).count()
    }

    /// Distinct presence-only syscall coverage entries reached on this node.
    pub fn syscalls_reached(&self) -> usize {
        self.syscalls.entries.len()
    }

    /// The probes hit, by name, with their hit counts.
    pub fn probes(&self) -> BTreeMap<String, u64> {
        self.sites
            .values()
            .filter(|s| s.kind & KIND_PROBE != 0 && s.hits > 0)
            .map(|s| (self.site_label(s), s.hits))
            .collect()
    }

    /// Hit count for the probe site with [`name_hash`] `hash`, or `0` if not hit.
    pub fn probe_hits_by_hash(&self, hash: u64) -> u64 {
        self.sites
            .get(&hash)
            .filter(|s| s.kind & KIND_PROBE != 0)
            .map_or(0, |s| s.hits)
    }

    /// The continuous max-probes recorded, by name, with their peak values.
    pub fn max_probes(&self) -> BTreeMap<String, u64> {
        self.sites
            .values()
            .filter(|s| s.kind & KIND_MAX != 0 && s.state != 0)
            .map(|s| (self.site_label(s), s.hits))
            .collect()
    }

    /// The BUGGIFY sites drawn, by name, with whether each is active.
    pub fn buggify_sites(&self) -> BTreeMap<String, bool> {
        self.sites
            .values()
            .filter(|s| s.kind & KIND_BUGGIFY != 0 && s.state != STATE_UNDRAWN)
            .map(|s| (self.site_label(s), s.state == STATE_ACTIVE))
            .collect()
    }
}

/// Normalizes a list of probe hashes for dynamic synchronous scheduling:
/// drops zero hashes, sorts and deduplicates, and caps at [`MAX_POINT_PROBES`].
pub fn normalize_point_probes(hashes: &[u64]) -> Vec<u64> {
    let mut out: Vec<u64> = hashes.iter().copied().filter(|&h| h != 0).collect();
    out.sort_unstable();
    out.dedup();
    out.truncate(MAX_POINT_PROBES);
    out
}

/// Encodes `[count: u32, pad: u32, hashes: [u64; MAX_POINT_PROBES], sym_bitmap: [u64; 16]]`
/// for writing into [`HDR_POINT_PROBES_COUNT`], arming hash-addressed probes
/// plus explicit direct-indexed `SymbolId`s.
pub fn encode_point_probes_with_ids(hashes: &[u64], sym_ids: &[u32]) -> [u8; POINT_PROBES_BLOCK_LEN] {
    let norm = normalize_point_probes(hashes);
    let mut buf = [0u8; POINT_PROBES_BLOCK_LEN];
    buf[0..4].copy_from_slice(&(norm.len() as u32).to_le_bytes());
    let base = HDR_POINT_PROBES - HDR_POINT_PROBES_COUNT;
    for (i, &h) in norm.iter().enumerate() {
        let off = base + i * 8;
        buf[off..off + 8].copy_from_slice(&h.to_le_bytes());
    }
    let bitmap_base = HDR_POINT_SYM_BITMAP - HDR_POINT_PROBES_COUNT;
    let mut words = [0u64; POINT_SYM_BITMAP_WORDS];
    for &id in sym_ids {
        if (id as usize) < SYM_SITES {
            words[(id as usize) >> 6] |= 1u64 << (id & 63);
        }
    }
    for (w, word) in words.iter().enumerate() {
        let off = bitmap_base + w * 8;
        buf[off..off + 8].copy_from_slice(&word.to_le_bytes());
    }
    buf
}

/// Encodes `[count: u32, pad: u32, hashes: [u64; MAX_POINT_PROBES], sym_bitmap: [u64; 16]]`
/// for writing into [`HDR_POINT_PROBES_COUNT`], arming both hash-addressed and
/// direct-indexed `SymbolId` probes in one contiguous write.
pub fn encode_point_probes_with_symbols(
    hashes: &[u64],
    upfront: &UpfrontCovSymbols,
) -> [u8; POINT_PROBES_BLOCK_LEN] {
    let sym_ids: Vec<u32> = hashes
        .iter()
        .filter(|&&h| h != 0)
        .filter_map(|&h| upfront.id_for_hash(h))
        .collect();
    encode_point_probes_with_ids(hashes, &sym_ids)
}

/// Encodes `[count, pad, hashes..., zero sym_bitmap]` when no up-front symbol
/// table is present.
pub fn encode_point_probes(hashes: &[u64]) -> [u8; POINT_PROBES_BLOCK_LEN] {
    encode_point_probes_with_symbols(hashes, &UpfrontCovSymbols::empty())
}

/// Reads the active dynamic synchronous probe hashes from a coverage region.
pub fn point_probes_in(region: &[u8]) -> Vec<u64> {
    if region.len() < HDR_POINT_PROBES + MAX_POINT_PROBES * 8 {
        return Vec::new();
    }
    let count = (u32_at(region, HDR_POINT_PROBES_COUNT) as usize).min(MAX_POINT_PROBES);
    (0..count)
        .map(|i| u64_at(region, HDR_POINT_PROBES + i * 8))
        .filter(|&h| h != 0)
        .collect()
}

/// Returns whether direct-indexed `SymbolId(id)` is armed for synchronous
/// schedule points in `region`'s `HDR_POINT_SYM_BITMAP`.
pub fn point_symbol_armed_in(region: &[u8], id: u32) -> bool {
    if (id as usize) >= SYM_SITES || region.len() < HDR_POINT_SYM_BITMAP + POINT_SYM_BITMAP_LEN {
        return false;
    }
    let word = u64_at(region, HDR_POINT_SYM_BITMAP + ((id as usize) >> 6) * 8);
    (word & (1u64 << (id & 63))) != 0
}

fn sym_site_name(
    id: u32,
    entry: &[u8],
    names: &[u8],
    upfront: &UpfrontCovSymbols,
) -> Option<String> {
    if let Some(name) = upfront.name_for(id) {
        return Some(name.to_owned());
    }
    let name_off = u32_at(entry, SITE_NAME_OFF);
    let name_len = u16::from_le_bytes([entry[SITE_NAME_LEN], entry[SITE_NAME_LEN + 1]]) as usize;
    (name_off != NO_NAME && name_len > 0)
        .then(|| names.get(name_off as usize..name_off as usize + name_len))
        .flatten()
        .map(|b| String::from_utf8_lossy(b).into_owned())
}

fn sym_site_hash(
    id: u32,
    entry: &[u8],
    names: &[u8],
    upfront: &UpfrontCovSymbols,
    is_max: bool,
) -> u64 {
    if (id as usize) < upfront.static_count() as usize {
        return if is_max {
            upfront.max_hash_for(id)
        } else {
            upfront.probe_hash_for(id)
        };
    }
    let name_off = u32_at(entry, SITE_NAME_OFF);
    let name_len = u16::from_le_bytes([entry[SITE_NAME_LEN], entry[SITE_NAME_LEN + 1]]) as usize;
    if name_off != NO_NAME
        && name_len > 0
        && let Some(raw) = names.get(name_off as usize..name_off as usize + name_len)
    {
        return if is_max { max_hash(raw) } else { name_hash(raw) };
    }
    fallback_symbol_hash(id, is_max)
}

fn event_at(region: &[u8], slot: usize, upfront: &UpfrontCovSymbols) -> Option<Event> {
    if slot >= EVENTS {
        return None;
    }
    let e = &region[EVENTS_OFFSET + slot * EVENT_SIZE..EVENTS_OFFSET + (slot + 1) * EVENT_SIZE];
    let raw_key = u64_at(e, EV_HASH);
    if raw_key == 0 {
        return None;
    }
    let flags = e[EV_FLAGS];
    let (hash, symbol_id) = if flags & EV_FLAG_SYMBOL_ID != 0 {
        let id = raw_key.saturating_sub(1);
        if id >= SYM_SITES as u64 {
            return None;
        }
        let id = id as u32;
        let sym_entry = &region
            [SYM_SITES_OFFSET + id as usize * SITE_SIZE..SYM_SITES_OFFSET + (id as usize + 1) * SITE_SIZE];
        let names = &region[NAMES_OFFSET..NAMES_OFFSET + NAMES_LEN];
        (
            sym_site_hash(id, sym_entry, names, upfront, false),
            Some(SymbolId::from_u32(id)),
        )
    } else {
        (raw_key, None)
    };
    Some(Event {
        hash,
        symbol_id,
        bucket: e[EV_BUCKET],
        time_ns: u64_at(e, EV_TIME),
    })
}

fn logged_events<'a>(
    region: &'a [u8],
    slots: std::ops::Range<usize>,
    upfront: &'a UpfrontCovSymbols,
) -> impl Iterator<Item = Event> + 'a {
    slots.filter_map(move |i| event_at(region, i, upfront))
}

fn scan_slice_probes_in(
    region: &[u8],
    start: usize,
    prev_pending: &[usize],
    upfront: &UpfrontCovSymbols,
) -> SliceProbes {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return SliceProbes::default();
    }
    let end = (u32_at(region, HDR_EVENTS_USED) as usize).min(EVENTS);
    let mut published = Vec::new();
    let mut pending_slots = Vec::new();
    for &slot in prev_pending {
        if slot >= end {
            continue;
        }
        match event_at(region, slot, upfront) {
            Some(ev) => {
                let hit = match ev.symbol_id {
                    Some(sym_id) => sym_site_offset(sym_id.as_u32()).is_some_and(|off| {
                        region[off + SITE_KIND] & KIND_PROBE != 0
                            && u64_at(region, off + SITE_HITS) > 0
                    }),
                    None => probe_hits_in_region_by_hash_with_symbols(region, ev.hash, upfront) > 0,
                };
                if ev.bucket.is_power_of_two() && hit {
                    published.push(SliceProbe {
                        event: ev,
                        from_pending_slot: Some(slot),
                    });
                }
            }
            None => pending_slots.push((slot, true)),
        }
    }
    for slot in start..end {
        match event_at(region, slot, upfront) {
            Some(ev) => {
                let hit = match ev.symbol_id {
                    Some(sym_id) => sym_site_offset(sym_id.as_u32()).is_some_and(|off| {
                        region[off + SITE_KIND] & KIND_PROBE != 0
                            && u64_at(region, off + SITE_HITS) > 0
                    }),
                    None => probe_hits_in_region_by_hash_with_symbols(region, ev.hash, upfront) > 0,
                };
                if ev.bucket.is_power_of_two() && hit {
                    published.push(SliceProbe {
                        event: ev,
                        from_pending_slot: None,
                    });
                }
            }
            None => pending_slots.push((slot, false)),
        }
    }
    SliceProbes {
        published,
        pending_slots,
    }
}

fn unfinished_probe_slots_in(region: &[u8], end: usize) -> Vec<usize> {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return Vec::new();
    }
    let limit = end.min(EVENTS);
    (0..limit)
        .filter(|&slot| {
            let e = &region
                [EVENTS_OFFSET + slot * EVENT_SIZE..EVENTS_OFFSET + (slot + 1) * EVENT_SIZE];
            u64_at(e, EV_HASH) == 0
        })
        .collect()
}

/// How many of a region's leading bytes hold anything to read, from its
/// first [`CONTROL_LEN`]: the control and the counter space modules claimed,
/// capped by `region_size`.
pub fn used_len_in(control: &[u8], region_size: usize) -> usize {
    let cap = region_size.saturating_sub(COUNTERS_OFFSET);
    CONTROL_LEN + (u32_at(control, HDR_COUNTERS_USED) as usize).min(cap)
}

/// How many of a region's leading bytes hold anything to read, from its
/// first [`CONTROL_LEN`]: the control and the counter space modules claimed.
pub fn used_len(control: &[u8]) -> usize {
    used_len_in(control, REGION_SIZE as usize)
}

/// The offset in a region of the table entry holding `hash`, if the
/// region's table has one: what the monitor writes a site's state at to
/// force it on or off.
pub fn site_offset(region: &[u8], hash: u64) -> Option<usize> {
    let start = first_site(hash);
    for i in 0..SITES {
        let off = SITES_OFFSET + ((start + i) % SITES) * SITE_SIZE;
        match u64_at(region, off + SITE_HASH) {
            0 => return None,
            h if h == hash => return Some(off),
            _ => {}
        }
    }
    None
}

/// Byte offset in a coverage region of direct-indexed `SYM_SITES[id]`.
#[inline]
pub const fn sym_site_offset(id: u32) -> Option<usize> {
    if (id as usize) < SYM_SITES {
        Some(SYM_SITES_OFFSET + (id as usize) * SITE_SIZE)
    } else {
        None
    }
}

/// Hit count for the probe site with [`name_hash`] `hash` in raw coverage
/// `region` (checking both direct-indexed `SYM_SITES` via `upfront` and hash
/// `SITES`), or `0` when the region is uninitialized or the probe has not been
/// hit.
pub fn probe_hits_in_region_by_hash_with_symbols(
    region: &[u8],
    hash: u64,
    upfront: &UpfrontCovSymbols,
) -> u64 {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return 0;
    }
    let mut total = 0u64;
    if let Some(id) = upfront.id_for_hash(hash)
        && let Some(off) = sym_site_offset(id)
        && region[off + SITE_KIND] & KIND_PROBE != 0
    {
        total = total.saturating_add(u64_at(region, off + SITE_HITS));
    } else {
        let names = &region[NAMES_OFFSET..NAMES_OFFSET + NAMES_LEN];
        for i in 0..SYM_SITES {
            let off = SYM_SITES_OFFSET + i * SITE_SIZE;
            if region[off + SITE_KIND] & KIND_PROBE == 0 {
                continue;
            }
            let e = &region[off..off + SITE_SIZE];
            if sym_site_hash(i as u32, e, names, upfront, false) == hash {
                total = total.saturating_add(u64_at(e, SITE_HITS));
                break;
            }
        }
    }
    if let Some(off) = site_offset(region, hash)
        && region[off + SITE_KIND] & KIND_PROBE != 0
    {
        total = total.saturating_add(u64_at(region, off + SITE_HITS));
    }
    total
}

/// Hit count for the probe site with [`name_hash`] `hash` in raw coverage
/// `region`, or `0` when the region is uninitialized or the probe has not been
/// hit.
pub fn probe_hits_in_region_by_hash(region: &[u8], hash: u64) -> u64 {
    probe_hits_in_region_by_hash_with_symbols(region, hash, &UpfrontCovSymbols::empty())
}

/// Offsets of the `SITE_STATE` bytes in `region` for every BUGGIFY site (across
/// both direct-indexed `SYM_SITES` and hash `SITES`) that has already drawn its
/// active/inactive state, so branching in place can reset them to
/// [`STATE_UNDRAWN`] for the new branch's seed.
pub fn drawn_buggify_state_offsets(region: &[u8]) -> Vec<usize> {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..SYM_SITES {
        let off = SYM_SITES_OFFSET + i * SITE_SIZE;
        if region[off + SITE_KIND] & KIND_BUGGIFY != 0
            && region[off + SITE_STATE] != STATE_UNDRAWN
        {
            out.push(off + SITE_STATE);
        }
    }
    for i in 0..SITES {
        let off = SITES_OFFSET + i * SITE_SIZE;
        if u64_at(region, off + SITE_HASH) != 0
            && region[off + SITE_KIND] & KIND_BUGGIFY != 0
            && region[off + SITE_STATE] != STATE_UNDRAWN
        {
            out.push(off + SITE_STATE);
        }
    }
    out
}

/// Number of active sanitizer edge counter bytes currently mapped in `region`
/// (`0` when `region` is uninitialized or has no counters), capped by
/// `region_size - COUNTERS_OFFSET`.
pub fn active_counters_len_in(region: &[u8], region_size: usize) -> usize {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return 0;
    }
    let cap = region_size.saturating_sub(COUNTERS_OFFSET);
    (u32_at(region, HDR_COUNTERS_USED) as usize).min(cap)
}

/// Number of active sanitizer edge counter bytes currently mapped in `region`
/// (`0` when `region` is uninitialized or has no counters).
pub fn active_counters_len(region: &[u8]) -> usize {
    active_counters_len_in(region, region.len().max(REGION_SIZE as usize))
}

/// Reads the Antithesis v2 coverage lease generation from an initialized
/// coverage `region`, or `None` if the region header is uninitialized.
pub fn lease_generation(region: &[u8]) -> Option<u64> {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return None;
    }
    Some(u64_at(region, HDR_LEASE_GENERATION))
}

/// Returns the next non-zero lease generation epoch after `current`, wrapping
/// cleanly past `u64::MAX` without landing on `0` (which marks an inactive
/// non-v2 guest).
pub fn next_lease_generation(current: u64) -> u64 {
    let next = current.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

/// Returns the next lease generation for `region` only when a guest has
/// already negotiated Antithesis v2 leases (`HDR_LEASE_GENERATION > 0`),
/// leaving non-v2 guests untouched (`None`).
pub fn active_next_lease_generation(region: &[u8]) -> Option<u64> {
    lease_generation(region)
        .filter(|&cur| cur > 0)
        .map(next_lease_generation)
}

/// Reads the cumulative count of deterministic edge pauses injected by
/// `libvoidstar.so` from an initialized coverage `region`.
pub fn edge_pauses(region: &[u8]) -> u64 {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return 0;
    }
    u64_at(region, HDR_EDGE_PAUSES)
}

/// Reads `HDR_EDGE_PAUSE_MODE` from an initialized coverage `region` (`0` =
/// uniform, `1` = adaptive rare-edge decay).
pub fn edge_pause_mode(region: &[u8]) -> u32 {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return 0;
    }
    u32_at(region, HDR_EDGE_PAUSE_MODE)
}

/// Reads `HDR_NODE_INCARNATION` from an initialized coverage `region` (`0` on
/// initial boot and ordinary crash-restarts; bumped on `FaultKind::ReplaceNode`).
pub fn node_incarnation(region: &[u8]) -> u32 {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return 0;
    }
    u32_at(region, HDR_NODE_INCARNATION)
}

/// Returns `true` when guest code reads counter bytes for control-flow
/// decisions (`libvoidstar.so` v2 coverage leases or adaptive edge pausing),
/// requiring in-memory checkpoints to preserve the claimed counter bytes across
/// rewinds. Standard C/Rust/Go SanCov binaries never read counter values, so
/// this returns `false` and rewinds simply zero the claimed counter range.
pub fn needs_counter_snapshot(control: &[u8]) -> bool {
    lease_generation(control).is_some_and(|g| g > 0) || edge_pause_mode(control) > 0
}

/// Seeds carried probe sites from `carry` into a freshly booted coverage
/// `region` so subsequent guest increments cross cumulative AFL hit-count
/// buckets at their exact slice timestamps.
///
/// For each site with `KIND_PROBE` and `hits > 0` that fits in `region`'s site
/// table, writes the entry with `SITE_KIND = KIND_PROBE`,
/// `SITE_STATE = STATE_UNDRAWN`, `SITE_CALLS = 0`, and `SITE_HITS = site.hits`,
/// then sets `site.hits = 0` in `carry` so a later [`Coverage::absorb`] does
/// not double-count those hits while still keeping `carry`'s events, edges,
/// BUGGIFY sites, and any overflow probe sites that did not fit.
///
/// Returns `true` if at least one site was seeded into `region`.
pub fn seed_probe_sites(region: &mut [u8], carry: &mut Coverage) -> bool {
    if region.len() < CONTROL_LEN
        || u32_at(region, HDR_MAGIC) != MAGIC
        || u32_at(region, HDR_VERSION) != VERSION
    {
        return false;
    }
    let mut seeded = false;
    let symbols = &carry.symbols;
    for site in carry.sites.values_mut() {
        if site.kind & KIND_PROBE == 0 || site.hits == 0 || site.hash == 0 {
            continue;
        }
        if let Some(sym_id) = site.symbol_id
            && let Some(off) = sym_site_offset(sym_id.as_u32())
        {
            let prev = u64_at(region, off + SITE_HITS);
            region[off + SITE_KIND] |= KIND_PROBE;
            region[off + SITE_HITS..off + SITE_HITS + 8]
                .copy_from_slice(&prev.saturating_add(site.hits).to_le_bytes());
            site.hits = 0;
            seeded = true;
            continue;
        }
        let start = first_site(site.hash);
        let mut target = None;
        for i in 0..SITES {
            let off = SITES_OFFSET + ((start + i) % SITES) * SITE_SIZE;
            let have = u64_at(region, off + SITE_HASH);
            if have == 0 || have == site.hash {
                target = Some((off, have == 0));
                break;
            }
        }
        let Some((off, is_new)) = target else {
            // Table full: keep `site.hits` in `carry` so `absorb` still counts it.
            continue;
        };
        if is_new {
            region[off + SITE_HASH..off + SITE_HASH + 8]
                .copy_from_slice(&site.hash.to_le_bytes());
            let (name_off, name_len) = match site.name.and_then(|id| symbols.resolve(id)) {
                Some(name) if !name.is_empty() => {
                    let raw = name.as_bytes();
                    let len = raw.len().min(0xffff);
                    let used = u32_at(region, HDR_NAMES_USED) as usize;
                    if used <= NAMES_LEN && len <= NAMES_LEN - used {
                        region[NAMES_OFFSET + used..NAMES_OFFSET + used + len]
                            .copy_from_slice(&raw[..len]);
                        region[HDR_NAMES_USED..HDR_NAMES_USED + 4]
                            .copy_from_slice(&((used + len) as u32).to_le_bytes());
                        (used as u32, len as u16)
                    } else {
                        (NO_NAME, len as u16)
                    }
                }
                _ => (NO_NAME, 0u16),
            };
            region[off + SITE_NAME_OFF..off + SITE_NAME_OFF + 4]
                .copy_from_slice(&name_off.to_le_bytes());
            region[off + SITE_NAME_LEN..off + SITE_NAME_LEN + 2]
                .copy_from_slice(&name_len.to_le_bytes());
            region[off + SITE_KIND] = KIND_PROBE;
            region[off + SITE_STATE] = STATE_UNDRAWN;
            region[off + SITE_CALLS..off + SITE_CALLS + 8].copy_from_slice(&0u64.to_le_bytes());
            region[off + SITE_HITS..off + SITE_HITS + 8]
                .copy_from_slice(&site.hits.to_le_bytes());
        } else {
            region[off + SITE_KIND] |= KIND_PROBE;
            let prev = u64_at(region, off + SITE_HITS);
            region[off + SITE_HITS..off + SITE_HITS + 8]
                .copy_from_slice(&prev.saturating_add(site.hits).to_le_bytes());
        }
        site.hits = 0;
        seeded = true;
    }
    seeded
}

/// Every backend's machine keeps its devices in `dev`, so one impl serves
/// them all.
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64"),
))]
impl crate::Machine {
    /// Where the machine's coverage region is, if it reserves one.
    pub fn coverage_region(&self) -> Option<CoverageInfo> {
        self.dev.cov_region
    }

    /// The coverage region's bytes that hold anything ([`used_len`]), read
    /// straight from guest RAM: no exit, nothing asked of the guest. None on
    /// a machine without one.
    pub fn read_coverage_region(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let Some(info) = self.dev.cov_region else {
            return Ok(None);
        };
        let mut bytes = vec![0u8; CONTROL_LEN.min(info.size as usize)];
        self.dev.ram_read(info.addr, &mut bytes)?;
        if bytes.len() == CONTROL_LEN {
            let used = used_len_in(&bytes, info.size as usize);
            bytes.resize(used, 0);
            self.dev.ram_read(
                info.addr + CONTROL_LEN as u64,
                &mut bytes[CONTROL_LEN..],
            )?;
        }
        Ok(Some(bytes))
    }

    /// Validates the guest-advertised `falsim_syscall_cov` descriptor and
    /// header, returning `Ok(Some((addr, expected_len)))` only when `magic`,
    /// `version`, power-of-two `l1_cap`/`l2_cap`, advertised `size`, and guest
    /// RAM bounds all match.
    fn validated_syscall_cov_range(&self) -> anyhow::Result<Option<(u64, usize)>> {
        let Some(shared) = self.dev.shared else {
            return Ok(None);
        };
        let mut addr_b = [0u8; 8];
        let mut size_b = [0u8; 4];
        self.dev
            .ram_read(shared + crate::pv::SHARED_SYSCALL_COV_ADDR, &mut addr_b)?;
        self.dev
            .ram_read(shared + crate::pv::SHARED_SYSCALL_COV_SIZE, &mut size_b)?;
        let addr = u64::from_le_bytes(addr_b);
        let size = u32::from_le_bytes(size_b) as usize;
        if addr == 0 || !(SYSCALL_COV_HDR_LEN..=SYSCALL_COV_MAX_SIZE).contains(&size) {
            return Ok(None);
        }
        let Some(end) = addr.checked_add(size as u64) else {
            return Ok(None);
        };
        let mut hdr = [0u8; SYSCALL_COV_HDR_LEN];
        self.dev.ram_read(addr, &mut hdr)?;
        let Some(validated) = validate_syscall_cov_header(&hdr, size) else {
            return Ok(None);
        };
        let mut tail = [0u8; 1];
        self.dev.ram_read(end - 1, &mut tail)?;
        Ok(Some((addr, validated.expected_len)))
    }

    /// Reads the raw `struct falsim_syscall_cov` bytes from guest RAM when the
    /// guest kernel published a valid address, size, and header in
    /// `falsim_shared`. Returns `Ok(None)` before `PORT_SETUP`, on older
    /// kernels, or on a malformed header/size descriptor.
    pub fn read_syscall_coverage_raw(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let Some((addr, len)) = self.validated_syscall_cov_range()? else {
            return Ok(None);
        };
        let mut bytes = vec![0u8; len];
        self.dev.ram_read(addr, &mut bytes)?;
        Ok(Some(bytes))
    }

    /// Reads and parses the guest kernel's presence-only syscall coverage
    /// table. Returns `Ok(None)` before setup or on older kernels.
    pub fn read_syscall_coverage(&self) -> anyhow::Result<Option<SyscallCoverage>> {
        Ok(self
            .read_syscall_coverage_raw()?
            .and_then(|bytes| SyscallCoverage::parse(&bytes)))
    }

    /// Resets the mutable counters and L1/L2 hash tables of `falsim_syscall_cov`
    /// in guest RAM while preserving its immutable header (`magic`, `version`,
    /// `arch`, `l1_cap`, `l2_cap`). Uses the shared capacity-derived length
    /// validator so a corrupted size descriptor can never zero adjacent guest
    /// RAM. No-op before setup or on older kernels.
    pub fn clear_syscall_coverage(&mut self) -> anyhow::Result<()> {
        let Some((addr, expected_len)) = self.validated_syscall_cov_range()? else {
            return Ok(());
        };
        let clear_len = expected_len.saturating_sub(SYSCALL_COV_CLEAR_OFFSET);
        if clear_len > 0 {
            let zeros = vec![0u8; clear_len];
            self.dev
                .ram_write(addr + SYSCALL_COV_CLEAR_OFFSET as u64, &zeros)?;
        }
        Ok(())
    }

    /// Borrows the live coverage region and validated syscall coverage buffer
    /// directly from guest RAM with zero allocation or copying.
    pub fn with_coverage_slices<R>(
        &self,
        f: impl FnOnce(Option<&[u8]>, Option<&[u8]>) -> R,
    ) -> anyhow::Result<R> {
        let ram = self.dev.ram.as_slice();
        let region = self.dev.cov_region.and_then(|info| {
            let off = info.addr.checked_sub(crate::RAM_BASE)? as usize;
            let max_len = info.size as usize;
            let slice = ram.get(off..off.checked_add(max_len)?)?;
            if slice.len() >= CONTROL_LEN {
                let used = used_len_in(slice, max_len);
                Some(&slice[..used])
            } else {
                Some(slice)
            }
        });
        let syscalls = self.validated_syscall_cov_range()?.and_then(|(addr, len)| {
            let off = addr.checked_sub(crate::RAM_BASE)? as usize;
            ram.get(off..off.checked_add(len)?)
        });
        Ok(f(region, syscalls))
    }

    fn coverage_control_slice(&self) -> Option<&[u8]> {
        let info = self.dev.cov_region?;
        let offset = info.addr.checked_sub(crate::RAM_BASE)? as usize;
        let len = (info.size as usize).min(CONTROL_LEN);
        self.dev.ram.as_slice().get(offset..offset.checked_add(len)?)
    }

    pub(crate) fn probe_cursor(&self) -> usize {
        self.coverage_control_slice()
            .filter(|r| r.len() == CONTROL_LEN)
            .map_or(0, |r| (u32_at(r, HDR_EVENTS_USED) as usize).min(EVENTS))
    }

    /// Scans `0..end` for event-ring slots claimed before the current slice
    /// whose `EV_HASH` is still zero (used once after restore or when probe
    /// watching starts mid-run).
    pub(crate) fn unfinished_probe_slots(&self, end: usize) -> Vec<usize> {
        let Some(region) = self.coverage_control_slice() else {
            return Vec::new();
        };
        unfinished_probe_slots_in(region, end)
    }

    /// Reads probe events published during this slice, including previously
    /// claimed `prev_pending` slots that received a non-zero `EV_HASH` during
    /// this slice, and returns any still-unfinished claims for the next slice.
    pub(crate) fn slice_probes_with_symbols(
        &self,
        start: usize,
        prev_pending: &[usize],
        upfront: &UpfrontCovSymbols,
    ) -> SliceProbes {
        let Some(region) = self.coverage_control_slice() else {
            return SliceProbes::default();
        };
        scan_slice_probes_in(region, start, prev_pending, upfront)
    }

    pub(crate) fn slice_probes(&self, start: usize, prev_pending: &[usize]) -> SliceProbes {
        self.slice_probes_with_symbols(start, prev_pending, &UpfrontCovSymbols::empty())
    }

    /// Reads hit counts for probes identified by [`name_hash`] straight from
    /// guest RAM without copying the coverage region or reading syscall tables.
    pub fn probe_hits_by_hash_with_symbols(
        &self,
        hashes: &[u64],
        upfront: &UpfrontCovSymbols,
    ) -> Vec<u64> {
        if hashes.is_empty() {
            return Vec::new();
        }
        let Some(region) = self.coverage_control_slice() else {
            return vec![0; hashes.len()];
        };
        hashes
            .iter()
            .map(|&h| probe_hits_in_region_by_hash_with_symbols(region, h, upfront))
            .collect()
    }

    /// Reads hit counts for probes identified by [`name_hash`] straight from
    /// guest RAM without copying the coverage region or reading syscall tables.
    pub fn probe_hits_by_hash(&self, hashes: &[u64]) -> Vec<u64> {
        self.probe_hits_by_hash_with_symbols(hashes, &UpfrontCovSymbols::empty())
    }

    /// The machine's coverage, parsed from its coverage region and guest
    /// kernel syscall-coverage table. None when neither holds a valid header.
    pub fn coverage(&self) -> anyhow::Result<Option<Coverage>> {
        let region = self.read_coverage_region()?;
        let syscalls = self.read_syscall_coverage_raw()?;
        Ok(Coverage::parse_with_syscalls(
            region.as_deref(),
            syscalls.as_deref(),
        ))
    }

    /// Writes `bytes` `offset` bytes into the coverage region. Writes into the
    /// snapshotted control header (`0..COUNTERS_OFFSET`) mark dirty pages for
    /// keyframes and checkpoints; writes into the non-dirty-logged SanCov
    /// counter arena (`COUNTERS_OFFSET..`) update backing memory directly
    /// without polluting dirty bitmaps.
    pub fn write_coverage_region(&mut self, offset: usize, bytes: &[u8]) -> anyhow::Result<()> {
        let Some(info) = self.dev.cov_region else {
            anyhow::bail!("this machine has no coverage region");
        };
        let Some(end) = offset.checked_add(bytes.len()) else {
            anyhow::bail!("coverage region write offset overflow");
        };
        if end > info.size as usize {
            anyhow::bail!(
                "{} bytes at {offset} run past the {}-byte coverage region",
                bytes.len(),
                info.size
            );
        }
        if offset < COUNTERS_OFFSET {
            let ctrl_end = end.min(COUNTERS_OFFSET);
            let ctrl_len = ctrl_end - offset;
            self.dev
                .ram_write(info.addr + offset as u64, &bytes[..ctrl_len])?;
            if end > COUNTERS_OFFSET {
                let Some(ram_off) = info.addr.checked_sub(crate::RAM_BASE) else {
                    anyhow::bail!("coverage region address {:#x} is below RAM_BASE", info.addr);
                };
                let dst_start = ram_off as usize + COUNTERS_OFFSET;
                let tail = &bytes[ctrl_len..];
                self.dev.ram.as_mut_slice()[dst_start..dst_start + tail.len()]
                    .copy_from_slice(tail);
            }
        } else {
            let Some(ram_off) = info.addr.checked_sub(crate::RAM_BASE) else {
                anyhow::bail!("coverage region address {:#x} is below RAM_BASE", info.addr);
            };
            let dst_start = ram_off as usize + offset;
            self.dev.ram.as_mut_slice()[dst_start..dst_start + bytes.len()]
                .copy_from_slice(bytes);
        }
        Ok(())
    }

    /// Number of SanCov counter bytes currently claimed by guest modules in
    /// the live coverage region (`0` if absent or uninitialized).
    pub(crate) fn active_coverage_counters_len(&self) -> usize {
        let Some(info) = self.dev.cov_region else {
            return 0;
        };
        let Some(off) = info.addr.checked_sub(crate::RAM_BASE) else {
            return 0;
        };
        let off = off as usize;
        let Some(ctrl) = self.dev.ram.as_slice().get(off..off + CONTROL_LEN) else {
            return 0;
        };
        active_counters_len_in(ctrl, info.size as usize)
    }

    /// Continuations need the parent's edge counts even when the guest
    /// only writes them. Normal warm roots still skip write-only counters.
    pub(crate) fn snapshot_coverage_counters(&self, continuation: bool) -> Option<Vec<u8>> {
        let info = self.dev.cov_region?;
        let off = info.addr.checked_sub(crate::RAM_BASE)? as usize;
        let ram = self.dev.ram.as_slice();
        let ctrl = ram.get(off..off + CONTROL_LEN)?;
        if !continuation && !needs_counter_snapshot(ctrl) {
            return None;
        }
        let len = active_counters_len_in(ctrl, info.size as usize);
        let range = info.counter_ram_byte_range(crate::RAM_BASE)?;
        let end = range.start.checked_add(len)?.min(range.end);
        Some(ram.get(range.start..end)?.to_vec())
    }

    /// Resets the non-dirty-logged SanCov counter arena after an in-place
    /// rewind or restore: restores `saved` bytes when present (for guests with
    /// active v2 leases or adaptive edge pausing) and zeroes the claimed range
    /// up to `max(prev_used, current_used)` without marking dirty pages.
    pub(crate) fn reset_coverage_counters(&mut self, prev_used: usize, saved: Option<&[u8]>) {
        let Some(info) = self.dev.cov_region else {
            return;
        };
        let target_used = self.active_coverage_counters_len();
        let Some(range) = info.counter_ram_byte_range(crate::RAM_BASE) else {
            return;
        };
        let cap = range.len();
        let ram = self.dev.ram.as_mut_slice();
        let Some(counters) = ram.get_mut(range) else {
            return;
        };
        let clear_end = prev_used.max(target_used).min(cap);
        match saved {
            Some(bytes) => {
                let copy_len = bytes.len().min(cap);
                counters[..copy_len].copy_from_slice(&bytes[..copy_len]);
                if clear_end > copy_len {
                    counters[copy_len..clear_end].fill(0);
                }
            }
            None => {
                if clear_end > 0 {
                    counters[..clear_end].fill(0);
                }
            }
        }
    }

    /// Writes the node's virtual clock into the region's header, which the
    /// SDKs stamp the events they log with. A no-op on a machine without a
    /// region.
    pub fn set_coverage_now(&mut self, now_ns: u64) -> anyhow::Result<()> {
        if let Some(fs) = &mut self.virtio_fs {
            fs.slice_ns = now_ns;
        }
        if self.dev.cov_region.is_none() {
            return Ok(());
        }
        self.write_coverage_region(HDR_NOW_NS, &now_ns.to_le_bytes())
    }

    /// Writes BUGGIFY's settings into the region's header, which the guest
    /// SDKs read on every BUGGIFY call. A no-op on a machine without one.
    pub fn set_buggify(&mut self, cfg: &BuggifyConfig) -> anyhow::Result<()> {
        if self.dev.cov_region.is_none() {
            return Ok(());
        }
        self.write_coverage_region(HDR_BUGGIFY_ENABLED, &cfg.encode())
    }

    /// Forces the BUGGIFY site of name hash `hash` on or off, where the
    /// guest has already made its table entry. Returns whether it had.
    pub fn force_buggify_site(&mut self, hash: u64, active: bool) -> anyhow::Result<bool> {
        let Some(region) = self.read_coverage_region()? else {
            return Ok(false);
        };
        let Some(off) = site_offset(&region, hash) else {
            return Ok(false);
        };
        let state = if active { STATE_ACTIVE } else { STATE_INACTIVE };
        self.write_coverage_region(off + SITE_STATE, &[state])?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest SDK's view of the region, written the way the C, Rust and
    /// TypeScript SDKs write it, so the parser is tested against the layout
    /// they share.
    struct Guest(Vec<u8>);

    impl Guest {
        fn booted() -> Guest {
            let mut r = vec![0u8; REGION_SIZE as usize];
            let hdr = boot_header();
            r[..hdr.len()].copy_from_slice(&hdr);
            Guest(r)
        }

        fn site_with_hash(&mut self, hash: u64, name: &str, kind: u8) -> usize {
            let start = first_site(hash);
            for i in 0..SITES {
                let off = SITES_OFFSET + ((start + i) % SITES) * SITE_SIZE;
                let h = u64_at(&self.0, off);
                if h == hash {
                    self.0[off + SITE_KIND] |= kind;
                    return off;
                }
                if h == 0 {
                    self.0[off..off + 8].copy_from_slice(&hash.to_le_bytes());
                    let used = u32_at(&self.0, HDR_NAMES_USED) as usize;
                    let dst = NAMES_OFFSET + used;
                    self.0[dst..dst + name.len()].copy_from_slice(name.as_bytes());
                    self.0[HDR_NAMES_USED..HDR_NAMES_USED + 4]
                        .copy_from_slice(&((used + name.len()) as u32).to_le_bytes());
                    self.0[off + SITE_NAME_OFF..off + SITE_NAME_OFF + 4]
                        .copy_from_slice(&(used as u32).to_le_bytes());
                    self.0[off + SITE_NAME_LEN..off + SITE_NAME_LEN + 2]
                        .copy_from_slice(&(name.len() as u16).to_le_bytes());
                    self.0[off + SITE_KIND] = kind;
                    return off;
                }
            }
            panic!("table full");
        }

        fn site(&mut self, name: &str, kind: u8) -> usize {
            self.site_with_hash(name_hash(name.as_bytes()), name, kind)
        }

        fn probe_max(&mut self, name: &str, val: u64, now_ns: u64) {
            let off = self.site_with_hash(max_hash(name.as_bytes()), name, KIND_MAX);
            let cur = u64_at(&self.0, off + SITE_HITS);
            let set = self.0[off + SITE_STATE] != 0;
            if !set || val > cur {
                self.0[off + SITE_HITS..off + SITE_HITS + 8].copy_from_slice(&val.to_le_bytes());
                self.0[off + SITE_CALLS..off + SITE_CALLS + 8]
                    .copy_from_slice(&now_ns.to_le_bytes());
                self.0[off + SITE_STATE] = 1;
            }
        }

        fn probe(&mut self, name: &str) {
            let off = self.site(name, KIND_PROBE);
            let hits = u64_at(&self.0, off + SITE_HITS) + 1;
            self.0[off + SITE_HITS..off + SITE_HITS + 8].copy_from_slice(&hits.to_le_bytes());
        }

        fn probe_at(&mut self, name: &str, time_ns: u64) {
            let off = self.site(name, KIND_PROBE);
            let was = u64_at(&self.0, off + SITE_HITS);
            let hits = was + 1;
            self.0[off + SITE_HITS..off + SITE_HITS + 8].copy_from_slice(&hits.to_le_bytes());
            let b = bucket(hits);
            if b != bucket(was) {
                self.event(name_hash(name.as_bytes()), b, time_ns);
            }
        }

        fn set_u32(&mut self, off: usize, v: u32) {
            self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }

        /// Logs probe `hash` entering `bucket` at `time_ns`, as the SDKs do.
        fn event(&mut self, hash: u64, bucket: u8, time_ns: u64) {
            let i = u32_at(&self.0, HDR_EVENTS_USED) as usize;
            self.set_u32(HDR_EVENTS_USED, i as u32 + 1);
            if i < EVENTS {
                let e = EVENTS_OFFSET + i * EVENT_SIZE;
                self.0[e + EV_TIME..e + EV_TIME + 8].copy_from_slice(&time_ns.to_le_bytes());
                self.0[e + EV_BUCKET] = bucket;
                self.0[e + EV_HASH..e + EV_HASH + 8].copy_from_slice(&hash.to_le_bytes());
            }
        }

        /// Claims module `key`'s entry and a run of `len` counters, as the
        /// sanitizer shims do, and returns the run's offset in the region.
        fn module(&mut self, key: u64, len: usize) -> usize {
            let i = (0..MODULES)
                .find(|i| u64_at(&self.0, MODULES_OFFSET + i * MODULE_SIZE) == 0)
                .expect("a free module entry");
            let e = MODULES_OFFSET + i * MODULE_SIZE;
            let used = u32_at(&self.0, HDR_COUNTERS_USED);
            self.set_u32(HDR_COUNTERS_USED, used + len as u32);
            self.0[e..e + 8].copy_from_slice(&key.to_le_bytes());
            self.set_u32(e + MOD_OFFSET, used);
            self.set_u32(e + MOD_LEN, len as u32);
            self.set_u32(e + MOD_STATE, MODULE_READY);
            COUNTERS_OFFSET + used as usize
        }
    }

    #[test]
    fn parses_probes_and_sites_the_sdks_write() {
        let mut g = Guest::booted();
        for _ in 0..3 {
            g.probe("recovery-complete");
        }
        g.probe("leader-elected");
        let cov = Coverage::parse(&g.0).expect("valid region");
        assert_eq!(
            cov.probes(),
            BTreeMap::from([
                ("leader-elected".to_string(), 1),
                ("recovery-complete".to_string(), 3)
            ])
        );
        assert_eq!(cov.edges, BTreeMap::new());
    }

    /// Each module's counters come back under its key, as many as it
    /// claimed, from bytes that end where the claimed counter space does.
    #[test]
    fn parses_each_modules_counters_from_the_used_bytes() {
        let mut g = Guest::booted();
        let a = g.module(0xa, 4096);
        let b = g.module(0xb, 8192);
        g.0[a] = 1;
        g.0[a + 4095] = 255;
        g.0[b + 10] = 7;
        assert_eq!(used_len(&g.0[..CONTROL_LEN]), CONTROL_LEN + 4096 + 8192);
        let cov = Coverage::parse(&g.0[..used_len(&g.0)]).expect("valid region");
        assert_eq!(cov.edges.keys().copied().collect::<Vec<_>>(), [0xa, 0xb]);
        assert_eq!(cov.edges[&0xa].len(), 4096);
        assert_eq!((cov.edges[&0xa][0], cov.edges[&0xa][4095]), (1, 255));
        assert_eq!(cov.edges[&0xb][10], 7);
        assert_eq!(cov.edges_reached(), 3);
    }

    /// A module still being claimed, or that found no room, has no counters
    /// to read.
    #[test]
    fn a_module_not_ready_has_no_counters() {
        let mut g = Guest::booted();
        g.module(0xa, 4096);
        g.set_u32(MODULES_OFFSET + MOD_STATE, MODULE_CLAIMING);
        g.module(0xb, 4096);
        g.set_u32(MODULES_OFFSET + MODULE_SIZE + MOD_STATE, MODULE_NO_ROOM);
        let cov = Coverage::parse(&g.0).expect("valid region");
        assert_eq!(cov.edges, BTreeMap::new());
    }

    /// The log reads back in order; a slot claimed but not yet written is
    /// skipped; a full log counts what it dropped; each probe's first time
    /// in each bucket is the earliest logged.
    #[test]
    fn parses_the_event_log() {
        let mut g = Guest::booted();
        g.event(7, 1, 100);
        g.event(7, 2, 250);
        g.event(9, 1, 260);
        // Claimed, not written.
        g.set_u32(HDR_EVENTS_USED, 4);
        let cov = Coverage::parse(&g.0).expect("valid region");
        assert_eq!(
            cov.events,
            [
                Event { hash: 7, symbol_id: None, bucket: 1, time_ns: 100 },
                Event { hash: 7, symbol_id: None, bucket: 2, time_ns: 250 },
                Event { hash: 9, symbol_id: None, bucket: 1, time_ns: 260 },
            ]
        );
        assert_eq!(cov.stats.events_dropped, 0);
        assert_eq!(
            cov.first_crossings(),
            BTreeMap::from([((7, 1), 100), ((7, 2), 250), ((9, 1), 260)])
        );
        g.set_u32(HDR_EVENTS_USED, EVENTS as u32 + 5);
        assert_eq!(Coverage::parse(&g.0).expect("valid region").stats.events_dropped, 5);
    }

    /// An earlier boot's events come first, and a crossing logged in both
    /// boots counts from the earlier.
    #[test]
    fn absorbing_keeps_the_earlier_boots_events() {
        let mut before = Guest::booted();
        before.event(7, 1, 100);
        let mut after = Guest::booted();
        after.event(7, 1, 900);
        after.event(8, 1, 950);
        let mut cov = Coverage::parse(&after.0).expect("valid region");
        cov.absorb(&Coverage::parse(&before.0).expect("valid region"));
        assert_eq!(cov.events[0].time_ns, 100);
        assert_eq!(cov.first_crossings()[&(7, 1)], 100);
        assert_eq!(cov.first_crossings()[&(8, 1)], 950);
    }

    #[test]
    fn buckets_are_afls() {
        let got: Vec<u8> = [0u64, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 127, 128, 255, 1 << 40]
            .iter()
            .map(|&c| bucket(c))
            .collect();
        assert_eq!(got, [0, 1, 2, 4, 8, 8, 16, 16, 32, 32, 64, 64, 128, 128, 128]);
    }

    #[test]
    fn rejects_a_region_without_the_header() {
        assert_eq!(Coverage::parse(&vec![0u8; REGION_SIZE as usize]), None);
    }

    #[test]
    fn absorbing_an_earlier_boot_adds_and_saturates() {
        let mut before = Guest::booted();
        for _ in 0..200 {
            before.probe("p");
        }
        let mut after = Guest::booted();
        for _ in 0..100 {
            after.probe("p");
        }
        let x = before.module(0xa, 4096);
        before.0[x] = 200;
        before.0[x + 1] = 3;
        let y = after.module(0xa, 4096);
        after.0[y] = 100;
        let z = after.module(0xb, 4096);
        after.0[z] = 9;
        let mut cov = Coverage::parse(&after.0).expect("valid region");
        cov.absorb(&Coverage::parse(&before.0).expect("valid region"));
        assert_eq!(cov.probes(), BTreeMap::from([("p".to_string(), 300)]));
        assert_eq!(&cov.edges[&0xa][..2], [255, 3]);
        assert_eq!(cov.edges[&0xb][0], 9);
    }

    #[test]
    fn site_offset_finds_the_entry_to_force() {
        let mut g = Guest::booted();
        let off = g.site("slow-commit", KIND_BUGGIFY);
        assert_eq!(site_offset(&g.0, name_hash(b"slow-commit")), Some(off));
        assert_eq!(site_offset(&g.0, name_hash(b"never-seen")), None);
    }

    #[test]
    fn drawn_buggify_state_offsets_lists_only_drawn_buggify_sites() {
        let mut g = Guest::booted();
        let p = g.site("probe-only", KIND_PROBE);
        g.0[p + SITE_STATE] = STATE_ACTIVE;
        let undrawn = g.site("buggify-undrawn", KIND_BUGGIFY);
        g.0[undrawn + SITE_STATE] = STATE_UNDRAWN;
        let active = g.site("buggify-active", KIND_BUGGIFY);
        g.0[active + SITE_STATE] = STATE_ACTIVE;
        let inactive = g.site("buggify-inactive", KIND_BUGGIFY);
        g.0[inactive + SITE_STATE] = STATE_INACTIVE;
        let mut offs = drawn_buggify_state_offsets(&g.0);
        offs.sort_unstable();
        let mut expect = vec![active + SITE_STATE, inactive + SITE_STATE];
        expect.sort_unstable();
        assert_eq!(offs, expect);
    }

    #[test]
    fn buggify_header_encodes_at_its_offsets() {
        let mut r = vec![0u8; REGION_SIZE as usize];
        let hdr = boot_header();
        r[..hdr.len()].copy_from_slice(&hdr);
        let cfg = BuggifyConfig {
            enabled: true,
            seed: 0x0102_0304_0506_0708,
            activate_ppm: 1,
            fire_ppm: 2,
        };
        r[HDR_BUGGIFY_ENABLED..HDR_BUGGIFY_SEED + 8].copy_from_slice(&cfg.encode());
        assert_eq!(u32_at(&r, HDR_MAGIC), MAGIC);
        assert_eq!(u32_at(&r, HDR_BUGGIFY_ENABLED), 1);
        assert_eq!(u32_at(&r, HDR_BUGGIFY_ACTIVATE_PPM), 1);
        assert_eq!(u32_at(&r, HDR_BUGGIFY_FIRE_PPM), 2);
        assert_eq!(u64_at(&r, HDR_BUGGIFY_SEED), 0x0102_0304_0506_0708);
    }

    /// The draws the SDKs make: about a quarter of sites activate at the
    /// default chance, and the same seed draws the same sites.
    #[test]
    fn buggify_activation_is_a_quarter_and_repeats() {
        let active = |seed| {
            (0..4000u32)
                .filter(|i| {
                    let h = name_hash(format!("site-{i}").as_bytes());
                    draw_hits(buggify_draw(seed, h, 0), DEFAULT_ACTIVATE_PPM)
                })
                .count()
        };
        // The TypeScript guest SDK's draw gives the same counts (sdk/ts/guest/src/cov.ts).
        assert_eq!(active(7), 1006);
        assert_eq!(active(8), 1002);
    }

    /// The hash the SDKs compute at compile time, pinned so a change to any
    /// of them shows up here.
    #[test]
    fn name_hash_is_fnv1a() {
        assert_eq!(name_hash(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(name_hash(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(max_hash(b"a"), 0xaf63_dc4c_8601_ec8c ^ MAX_HASH_SALT);
    }

    #[test]
    fn max_probes_parse_separate_from_probes_and_absorb_takes_peak() {
        let mut before = Guest::booted();
        before.probe("lag");
        before.probe_max("lag", 0, 100);
        before.probe_max("lag", 12, 200);
        before.probe_max("lag", 5, 300);
        before.probe_max("zero-only", 0, 150);

        let mut after = Guest::booted();
        after.probe_max("lag", 12, 900);
        after.probe_max("other", 40, 950);

        let mut cov = Coverage::parse(&after.0).expect("valid region");
        cov.absorb(&Coverage::parse(&before.0).expect("valid region"));
        assert_eq!(cov.probes(), BTreeMap::from([("lag".to_string(), 1)]));
        assert_eq!(
            cov.max_probes(),
            BTreeMap::from([
                ("lag".to_string(), 12),
                ("other".to_string(), 40),
                ("zero-only".to_string(), 0),
            ])
        );
        // Tie keeps the earlier timestamp (200 vs 900).
        let lag_site = &cov.sites[&max_hash(b"lag")];
        assert_eq!((lag_site.hits, lag_site.calls), (12, 200));
    }

    #[test]
    fn absorb_synthesizes_cumulative_bucket_crossings_across_reboots() {
        let h = name_hash(b"p");
        let mut boot1 = Guest::booted();
        boot1.probe("p");
        boot1.event(h, bucket(1), 100);
        boot1.probe("p");
        boot1.event(h, bucket(2), 200);

        let mut boot2 = Guest::booted();
        boot2.probe("p");
        boot2.event(h, bucket(1), 500);
        boot2.probe("p");
        boot2.event(h, bucket(2), 700);

        let cov1 = Coverage::parse(&boot1.0).expect("valid boot1");
        let mut cov2 = Coverage::parse(&boot2.0).expect("valid boot2");
        cov2.absorb(&cov1);

        assert_eq!(cov2.probes(), BTreeMap::from([("p".to_string(), 4)]));
        let crossings = cov2.first_crossings();
        assert_eq!(crossings.get(&(h, bucket(1))), Some(&100));
        assert_eq!(crossings.get(&(h, bucket(2))), Some(&200));
        assert_eq!(crossings.get(&(h, bucket(3))), Some(&500));
        assert_eq!(crossings.get(&(h, bucket(4))), Some(&700));
    }

    /// Finding #1358: seeding boot 1's probe sites into boot 2's coverage
    /// region makes boot 2's guest increments cross interior cumulative
    /// buckets (3 hits in boot 1 + 5 hits in boot 2 = 8 hits) at their exact
    /// slice timestamps without double-counting hits or leaking BUGGIFY state.
    #[test]
    fn seed_probe_sites_preserves_exact_interior_bucket_timestamps_across_reboot() {
        let h = name_hash(b"p");
        let mut boot1 = Guest::booted();
        boot1.probe_at("p", 100);
        boot1.probe_at("p", 200);
        boot1.probe_at("p", 300);
        // Also draw a BUGGIFY site on boot 1 and record an edge counter.
        let b_off = boot1.site("b-site", KIND_BUGGIFY);
        boot1.0[b_off + SITE_STATE] = STATE_ACTIVE;
        let m_off = boot1.module(0x77, 4096);
        boot1.0[m_off] = 5;

        let mut carry = Coverage::parse(&boot1.0).expect("valid boot1");
        let mut boot2 = Guest::booted();
        assert!(seed_probe_sites(&mut boot2.0, &mut carry));

        // Carry's seeded probe hits are zeroed so absorb never double-counts,
        // while its events, edges, and BUGGIFY site remain intact.
        assert_eq!(carry.sites[&h].hits, 0);
        assert_eq!(carry.events.len(), 3);
        assert_eq!(carry.edges[&0x77][0], 5);
        assert_eq!(carry.buggify_sites().get("b-site"), Some(&true));

        // Boot 2's live region has only the seeded probe, not boot 1's BUGGIFY site.
        let live_before = Coverage::parse(&boot2.0).expect("valid boot2");
        assert_eq!(live_before.probes(), BTreeMap::from([("p".to_string(), 3)]));
        assert_eq!(live_before.buggify_sites(), BTreeMap::new());

        // Boot 2 supplies 5 more hits at distinct timestamps: hit 1 enters
        // bucket 4..=7 (bit 8) at 1000, hit 5 enters bucket 8..=15 (bit 16) at 1400.
        for (idx, ts) in [1000u64, 1100, 1200, 1300, 1400].into_iter().enumerate() {
            boot2.probe_at("p", ts);
            let live_now = Coverage::parse(&boot2.0).expect("valid boot2");
            assert_eq!(live_now.probes()["p"], 3 + idx as u64 + 1);
        }

        let mut total = Coverage::parse(&boot2.0).expect("valid boot2");
        total.absorb(&carry);
        assert_eq!(total.probes(), BTreeMap::from([("p".to_string(), 8)]));
        assert_eq!(total.edges[&0x77][0], 5);
        let crossings = total.first_crossings();
        assert_eq!(crossings.get(&(h, bucket(1))), Some(&100));
        assert_eq!(crossings.get(&(h, bucket(2))), Some(&200));
        assert_eq!(crossings.get(&(h, bucket(3))), Some(&300));
        assert_eq!(crossings.get(&(h, bucket(4))), Some(&1000));
        assert_eq!(crossings.get(&(h, bucket(8))), Some(&1400));
    }

    #[test]
    fn seed_probe_sites_keeps_overflow_hits_in_carry_when_table_full() {
        let mut boot2 = Guest::booted();
        for i in 0..SITES {
            boot2.site(&format!("pre-{i}"), KIND_PROBE);
        }
        let h = name_hash(b"overflow-probe");
        let mut carry = Coverage::default();
        carry.insert_named_site(h, Some("overflow-probe"), KIND_PROBE, STATE_UNDRAWN, 0, 7);
        assert!(!seed_probe_sites(&mut boot2.0, &mut carry));
        assert_eq!(
            carry.sites[&h].hits, 7,
            "unseeded overflow probe hits must stay in carry for absorb"
        );
        let mut merged = Coverage::parse(&boot2.0).expect("valid boot2");
        merged.absorb(&carry);
        assert_eq!(merged.probes().get("overflow-probe"), Some(&7));
    }

    fn build_syscall_cov_buf(
        arch: u32,
        l1_cap: u32,
        l2_cap: u32,
        l1_entries: &[SyscallEntry],
        l2_entries: &[SyscallEntry],
        l1_dropped: u32,
        l2_dropped: u32,
    ) -> Vec<u8> {
        let l1_bytes = (l1_cap as usize) * 8;
        let l2_bytes = (l2_cap as usize) * 8;
        let mut buf = vec![0u8; SYSCALL_COV_HDR_LEN + l1_bytes + l2_bytes];
        buf[SYSCALL_HDR_MAGIC..SYSCALL_HDR_MAGIC + 4]
            .copy_from_slice(&SYSCALL_COV_MAGIC.to_le_bytes());
        buf[SYSCALL_HDR_VERSION..SYSCALL_HDR_VERSION + 4]
            .copy_from_slice(&SYSCALL_COV_VERSION.to_le_bytes());
        buf[SYSCALL_HDR_ARCH..SYSCALL_HDR_ARCH + 4].copy_from_slice(&arch.to_le_bytes());
        buf[SYSCALL_HDR_L1_CAP..SYSCALL_HDR_L1_CAP + 4].copy_from_slice(&l1_cap.to_le_bytes());
        buf[SYSCALL_HDR_L2_CAP..SYSCALL_HDR_L2_CAP + 4].copy_from_slice(&l2_cap.to_le_bytes());
        buf[SYSCALL_HDR_L1_DROPPED..SYSCALL_HDR_L1_DROPPED + 4]
            .copy_from_slice(&l1_dropped.to_le_bytes());
        buf[SYSCALL_HDR_L2_DROPPED..SYSCALL_HDR_L2_DROPPED + 4]
            .copy_from_slice(&l2_dropped.to_le_bytes());
        for (i, e) in l1_entries.iter().enumerate() {
            let off = SYSCALL_COV_HDR_LEN + i * 8;
            buf[off..off + 8].copy_from_slice(&e.pack().to_le_bytes());
        }
        let l2_off = SYSCALL_COV_HDR_LEN + l1_bytes;
        for (i, e) in l2_entries.iter().enumerate() {
            let off = l2_off + i * 8;
            buf[off..off + 8].copy_from_slice(&e.pack().to_le_bytes());
        }
        buf
    }

    #[test]
    fn syscall_coverage_parses_l1_l2_absorbs_across_reboots_and_rejects_malformed() {
        let openat_ok = SyscallEntry {
            nr: 257,
            outcome: 0,
            kind: SC_KIND_BASE,
            val: 0,
        };
        let openat_enoent = SyscallEntry {
            nr: 257,
            outcome: 2,
            kind: SC_KIND_BASE,
            val: 0,
        };
        let ioctl_tcgets = SyscallEntry {
            nr: 16,
            outcome: 25,
            kind: SC_KIND_ENUM0,
            val: 0x5401,
        };
        let sock_pair = SyscallEntry {
            nr: 41,
            outcome: 0,
            kind: SC_KIND_PAIR,
            val: (2 << 16) | 1,
        };
        let openat_creat_bit = SyscallEntry {
            nr: 257,
            outcome: 0,
            kind: SC_KIND_BIT1,
            val: 6,
        };
        for entry in [
            openat_ok,
            openat_enoent,
            ioctl_tcgets,
            sock_pair,
            openat_creat_bit,
        ] {
            assert_eq!(SyscallEntry::unpack(entry.pack()), Some(entry));
        }
        assert_eq!(openat_ok.format(SYSCALL_ARCH_X86_64), "openat:ok");
        assert_eq!(openat_enoent.format(SYSCALL_ARCH_X86_64), "openat:-ENOENT");
        assert_eq!(
            ioctl_tcgets.format(SYSCALL_ARCH_X86_64),
            "ioctl(0x5401):-ENOTTY"
        );
        assert_eq!(sock_pair.format(SYSCALL_ARCH_X86_64), "socket(2,1):ok");
        assert_eq!(
            openat_creat_bit.format(SYSCALL_ARCH_X86_64),
            "openat(bit1=6):ok"
        );

        let buf1 = build_syscall_cov_buf(
            SYSCALL_ARCH_X86_64,
            16,
            32,
            &[openat_ok, openat_enoent],
            &[ioctl_tcgets, sock_pair],
            1,
            3,
        );
        let buf2 = build_syscall_cov_buf(
            SYSCALL_ARCH_X86_64,
            16,
            32,
            &[openat_ok],
            &[openat_creat_bit],
            2,
            4,
        );

        // Works even without a /dev/falsim-cov region.
        let mut cov2 = Coverage::parse_with_syscalls(None, Some(&buf2)).expect("syscall-only cov");
        let cov1 = Coverage::parse_with_syscalls(None, Some(&buf1)).expect("boot1 cov");
        cov2.absorb(&cov1);
        assert_eq!(cov2.syscalls_reached(), 5);
        assert_eq!(cov2.syscalls.l1_dropped, 3);
        assert_eq!(cov2.syscalls.l2_dropped, 7);

        // Fail-closed rejection on malformed buffers.
        assert_eq!(SyscallCoverage::parse(&buf1[..buf1.len() - 1]), None);
        let mut trailing = buf1.clone();
        trailing.push(0);
        assert_eq!(SyscallCoverage::parse(&trailing), None);
        let mut bad_magic = buf1.clone();
        bad_magic[0] ^= 0xff;
        assert_eq!(SyscallCoverage::parse(&bad_magic), None);
        let mut bad_ver = buf1.clone();
        bad_ver[SYSCALL_HDR_VERSION..SYSCALL_HDR_VERSION + 4]
            .copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(SyscallCoverage::parse(&bad_ver), None);
        let mut bad_cap = buf1.clone();
        bad_cap[SYSCALL_HDR_L1_CAP..SYSCALL_HDR_L1_CAP + 4].copy_from_slice(&15u32.to_le_bytes());
        assert_eq!(SyscallCoverage::parse(&bad_cap), None);
        assert_eq!(validate_syscall_cov_header(&bad_cap, bad_cap.len()), None);
        // Oversized or undersized advertised length is rejected by the shared header validator.
        assert_eq!(validate_syscall_cov_header(&buf1, buf1.len() + 8), None);
        assert_eq!(
            validate_syscall_cov_header(&buf1, SYSCALL_COV_MAX_SIZE),
            None
        );
        assert_eq!(validate_syscall_cov_header(&buf1, buf1.len() - 8), None);
        assert!(validate_syscall_cov_header(&buf1, buf1.len()).is_some());
        let mut bad_base_val = buf1.clone();
        let corrupt = (openat_ok.pack()) | 1;
        bad_base_val[SYSCALL_COV_HDR_LEN..SYSCALL_COV_HDR_LEN + 8]
            .copy_from_slice(&corrupt.to_le_bytes());
        assert_eq!(SyscallCoverage::parse(&bad_base_val), None);
        assert_eq!(SyscallEntry::unpack(0), None);
        assert_eq!(
            SyscallEntry::unpack(
                SyscallEntry {
                    nr: 1,
                    outcome: 0,
                    kind: SC_KIND_BIT0,
                    val: 64,
                }
                .pack()
            ),
            None
        );
    }

    #[test]
    fn probe_hits_in_region_by_hash_reads_exact_probe_hits() {
        let mut region = vec![0u8; CONTROL_LEN];
        let hash = name_hash(b"wal.before_fsync");
        assert_eq!(probe_hits_in_region_by_hash(&region, hash), 0);

        // Initialize valid header.
        region[HDR_MAGIC..HDR_MAGIC + 4].copy_from_slice(&MAGIC.to_le_bytes());
        region[HDR_VERSION..HDR_VERSION + 4].copy_from_slice(&VERSION.to_le_bytes());
        assert_eq!(probe_hits_in_region_by_hash(&region, hash), 0);

        // Insert a BUGGIFY-only site (without KIND_PROBE) and verify it returns 0.
        let bug_hash = name_hash(b"buggify.only");
        let bug_off = SITES_OFFSET + first_site(bug_hash) * SITE_SIZE;
        region[bug_off + SITE_HASH..bug_off + SITE_HASH + 8]
            .copy_from_slice(&bug_hash.to_le_bytes());
        region[bug_off + SITE_KIND] = KIND_BUGGIFY;
        region[bug_off + SITE_HITS..bug_off + SITE_HITS + 8].copy_from_slice(&9u64.to_le_bytes());
        assert_eq!(probe_hits_in_region_by_hash(&region, bug_hash), 0);

        // Insert a probe site with 7 hits.
        let off = SITES_OFFSET + first_site(hash) * SITE_SIZE;
        region[off + SITE_HASH..off + SITE_HASH + 8].copy_from_slice(&hash.to_le_bytes());
        region[off + SITE_KIND] = KIND_PROBE;
        region[off + SITE_HITS..off + SITE_HITS + 8].copy_from_slice(&7u64.to_le_bytes());
        assert_eq!(probe_hits_in_region_by_hash(&region, hash), 7);

        let parsed = Coverage::parse(&region).expect("valid region");
        assert_eq!(parsed.probe_hits_by_hash(hash), 7);
        assert_eq!(parsed.probe_hits_by_hash(bug_hash), 0);
        assert_eq!(probe_hits_in_region_by_hash(&region[..64], hash), 0);
    }

    #[test]
    fn lease_generation_and_edge_pauses_read_header_fields() {
        let mut region = vec![0u8; CONTROL_LEN];
        assert_eq!(lease_generation(&region), None);
        assert_eq!(edge_pauses(&region), 0);

        region[HDR_MAGIC..HDR_MAGIC + 4].copy_from_slice(&MAGIC.to_le_bytes());
        region[HDR_VERSION..HDR_VERSION + 4].copy_from_slice(&VERSION.to_le_bytes());
        assert_eq!(lease_generation(&region), Some(0));
        assert_eq!(active_next_lease_generation(&region), None);
        assert_eq!(edge_pauses(&region), 0);

        region[HDR_LEASE_GENERATION..HDR_LEASE_GENERATION + 8]
            .copy_from_slice(&42u64.to_le_bytes());
        region[HDR_EDGE_PAUSES..HDR_EDGE_PAUSES + 8].copy_from_slice(&17u64.to_le_bytes());
        assert_eq!(lease_generation(&region), Some(42));
        assert_eq!(active_next_lease_generation(&region), Some(43));
        assert_eq!(edge_pauses(&region), 17);

        assert_eq!(next_lease_generation(0), 1);
        assert_eq!(next_lease_generation(42), 43);
        assert_eq!(next_lease_generation(u64::MAX), 1);
    }

    #[test]
    fn counter_ranges_snapshot_predicate_and_large_region_parsing() {
        let x86_info = CoverageInfo {
            addr: 0x0fc0_0000,
            size: REGION_SIZE as u32,
        };
        assert_eq!(
            x86_info.counter_gpa_range(),
            Some(0x0fc0_0000 + COUNTERS_OFFSET as u64..0x1000_0000)
        );
        assert_eq!(
            x86_info.counter_page_range(0),
            Some((0x0fc0_0000 + COUNTERS_OFFSET) / 4096..0x1000_0000 / 4096)
        );
        let arm_base = 0x4000_0000u64;
        let arm_info = CoverageInfo {
            addr: arm_base + 0x0fc0_0000,
            size: REGION_SIZE as u32,
        };
        assert_eq!(
            arm_info.counter_page_range(arm_base),
            x86_info.counter_page_range(0)
        );
        assert_eq!(
            CoverageInfo {
                addr: 0x1000_0000,
                size: CONTROL_LEN as u32,
            }
            .counter_gpa_range(),
            None
        );

        let mut ctrl = vec![0u8; CONTROL_LEN];
        assert!(!needs_counter_snapshot(&ctrl));
        let hdr = boot_header();
        ctrl[..hdr.len()].copy_from_slice(&hdr);
        assert!(!needs_counter_snapshot(&ctrl));
        ctrl[HDR_LEASE_GENERATION..HDR_LEASE_GENERATION + 8].copy_from_slice(&1u64.to_le_bytes());
        assert!(needs_counter_snapshot(&ctrl));
        ctrl[HDR_LEASE_GENERATION..HDR_LEASE_GENERATION + 8].copy_from_slice(&0u64.to_le_bytes());
        assert!(!needs_counter_snapshot(&ctrl));
        ctrl[HDR_EDGE_PAUSE_MODE..HDR_EDGE_PAUSE_MODE + 4].copy_from_slice(&1u32.to_le_bytes());
        assert!(needs_counter_snapshot(&ctrl));

        // Regions larger than 4 MiB parse counter modules past the 4 MiB mark.
        let large_size = 8usize << 20;
        let mut large = vec![0u8; large_size];
        large[..hdr.len()].copy_from_slice(&hdr);
        let mod_off = 5usize << 20;
        let mod_len = 8192usize;
        let used = (mod_off + mod_len) as u32;
        large[HDR_COUNTERS_USED..HDR_COUNTERS_USED + 4].copy_from_slice(&used.to_le_bytes());
        large[MODULES_OFFSET + MOD_KEY..MODULES_OFFSET + MOD_KEY + 8]
            .copy_from_slice(&0xdead_beefu64.to_le_bytes());
        large[MODULES_OFFSET + MOD_OFFSET..MODULES_OFFSET + MOD_OFFSET + 4]
            .copy_from_slice(&(mod_off as u32).to_le_bytes());
        large[MODULES_OFFSET + MOD_LEN..MODULES_OFFSET + MOD_LEN + 4]
            .copy_from_slice(&(mod_len as u32).to_le_bytes());
        large[MODULES_OFFSET + MOD_STATE..MODULES_OFFSET + MOD_STATE + 4]
            .copy_from_slice(&MODULE_READY.to_le_bytes());
        large[COUNTERS_OFFSET + mod_off + 123] = 9;
        assert_eq!(used_len_in(&large[..CONTROL_LEN], large_size), CONTROL_LEN + mod_off + mod_len);
        assert_eq!(active_counters_len_in(&large, large_size), mod_off + mod_len);
        let parsed = Coverage::parse(&large).expect("large region parses");
        assert_eq!(parsed.edges[&0xdead_beef][123], 9);
    }

    #[test]
    fn raw_state_slots_and_parse_control_behave_accurately() {
        let mut region = vec![0u8; CONTROL_LEN + 4096];
        // Uninitialized header returns None.
        assert_eq!(Coverage::read_raw_state_slots(&region), None);
        assert_eq!(Coverage::parse_control(&region), None);

        let hdr = boot_header();
        region[..hdr.len()].copy_from_slice(&hdr);
        // Zero mask returns None even with valid header.
        assert_eq!(Coverage::read_raw_state_slots(&region), None);

        // Slot 0 = explicit 0 (distinguishable from unset via active byte 0),
        // slot 3 = 0xdeadbeef, slot 31 = u64::MAX.
        region[HDR_STATE_ACTIVE] = 1;
        region[HDR_STATE_ACTIVE + 3] = 1;
        region[HDR_STATE_ACTIVE + 31] = 1;
        region[HDR_STATE_SLOTS..HDR_STATE_SLOTS + 8].copy_from_slice(&0u64.to_le_bytes());
        region[HDR_STATE_SLOTS + 3 * 8..HDR_STATE_SLOTS + 4 * 8]
            .copy_from_slice(&0xdead_beefu64.to_le_bytes());
        region[HDR_STATE_SLOTS + 31 * 8..HDR_STATE_SLOTS + 32 * 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());

        let (got_mask, got_vals) = Coverage::read_raw_state_slots(&region).expect("state slots");
        assert_eq!(got_mask, (1u64 << 0) | (1u64 << 3) | (1u64 << 31));
        assert_eq!(got_vals[0], 0);
        assert_eq!(got_vals[3], 0xdead_beef);
        assert_eq!(got_vals[31], u64::MAX);

        // Clearing slot 3's active byte hides it without needing to zero its payload.
        region[HDR_STATE_ACTIVE + 3] = 0;
        let (got_mask2, _) = Coverage::read_raw_state_slots(&region).expect("remaining slots");
        assert_eq!(got_mask2, (1u64 << 0) | (1u64 << 31));

        // Add a ready module and a probe site; parse_control skips edge arrays
        // while matching sites and stats identically.
        let hash = name_hash(b"ctrl-probe");
        let off = SITES_OFFSET + first_site(hash) * SITE_SIZE;
        region[off + SITE_HASH..off + SITE_HASH + 8].copy_from_slice(&hash.to_le_bytes());
        region[off + SITE_KIND] = KIND_PROBE;
        region[off + SITE_HITS..off + SITE_HITS + 8].copy_from_slice(&5u64.to_le_bytes());
        region[HDR_COUNTERS_USED..HDR_COUNTERS_USED + 4].copy_from_slice(&4096u32.to_le_bytes());
        region[MODULES_OFFSET + MOD_KEY..MODULES_OFFSET + MOD_KEY + 8]
            .copy_from_slice(&0x1234u64.to_le_bytes());
        region[MODULES_OFFSET + MOD_OFFSET..MODULES_OFFSET + MOD_OFFSET + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        region[MODULES_OFFSET + MOD_LEN..MODULES_OFFSET + MOD_LEN + 4]
            .copy_from_slice(&4096u32.to_le_bytes());
        region[MODULES_OFFSET + MOD_STATE..MODULES_OFFSET + MOD_STATE + 4]
            .copy_from_slice(&MODULE_READY.to_le_bytes());
        region[COUNTERS_OFFSET + 17] = 3;

        let full = Coverage::parse(&region).expect("full parse");
        let ctrl = Coverage::parse_control(&region).expect("control parse");
        assert_eq!(full.edges[&0x1234][17], 3);
        assert!(ctrl.edges.is_empty());
        assert_eq!(ctrl.sites, full.sites);
        assert_eq!(ctrl.stats, full.stats);
        assert_eq!(ctrl.events, full.events);
    }

    #[test]
    fn chunk64_simd_predicates_match_scalar_at_every_byte_position() {
        let zero = [0u8; 64];
        assert!(!chunk64_has_new_presence(&zero, &zero));
        assert!(!chunk64_has_afl_delta(&zero, &zero));

        for pos in 0..64 {
            for val in [1u8, 0x80, 0xff] {
                let mut c = [0u8; 64];
                let mut s = [0u8; 64];
                c[pos] = val;
                assert!(chunk64_has_new_presence(&c, &s));
                assert!(chunk64_has_afl_delta(&c, &s));
                s[pos] = 0xff;
                assert!(!chunk64_has_new_presence(&c, &s));
                let mut l = [0u8; 64];
                l[pos] = val;
                assert!(!chunk64_has_afl_delta(&c, &l));
            }
        }
    }

    #[test]
    fn point_probes_normalize_encode_and_read_roundtrip() {
        let mut raw = vec![0u64, 99, 42, 99];
        for i in 1..=30u64 {
            raw.push(i);
        }
        let norm = normalize_point_probes(&raw);
        assert_eq!(norm.len(), MAX_POINT_PROBES);
        assert!(!norm.contains(&0));
        assert!(norm.windows(2).all(|w| w[0] < w[1]));

        let mut region = vec![0u8; CONTROL_LEN];
        let block = encode_point_probes(&[0, 77, 11, 77]);
        region[HDR_POINT_PROBES_COUNT..HDR_POINT_PROBES_COUNT + block.len()]
            .copy_from_slice(&block);
        assert_eq!(point_probes_in(&region), vec![11, 77]);

        // Clearing writes count = 0 and reads empty.
        let cleared = encode_point_probes(&[]);
        region[HDR_POINT_PROBES_COUNT..HDR_POINT_PROBES_COUNT + cleared.len()]
            .copy_from_slice(&cleared);
        assert!(point_probes_in(&region).is_empty());

        // Short regions fail closed as empty.
        assert!(point_probes_in(&[0u8; 64]).is_empty());
    }

    #[test]
    fn scan_slice_probes_tracks_unfinished_claims_across_slices_and_restore() {
        let mut region = vec![0u8; CONTROL_LEN];
        region[HDR_MAGIC..HDR_MAGIC + 4].copy_from_slice(&MAGIC.to_le_bytes());
        region[HDR_VERSION..HDR_VERSION + 4].copy_from_slice(&VERSION.to_le_bytes());

        // Register two probe sites (0xAA and 0xBB) at their open-addressed
        // site-table slots with nonzero hit counts.
        for hash in [0xAAu64, 0xBBu64] {
            let idx = (hash as usize) & (SITES - 1);
            let off = SITES_OFFSET + idx * SITE_SIZE;
            region[off + SITE_HASH..off + SITE_HASH + 8].copy_from_slice(&hash.to_le_bytes());
            region[off + SITE_KIND] = KIND_PROBE;
            region[off + SITE_HITS..off + SITE_HITS + 8].copy_from_slice(&1u64.to_le_bytes());
        }

        // Slice 1: guest advances HDR_EVENTS_USED to 1 before storing EV_HASH.
        region[HDR_EVENTS_USED..HDR_EVENTS_USED + 4].copy_from_slice(&1u32.to_le_bytes());
        let empty_syms = UpfrontCovSymbols::empty();
        let s1 = scan_slice_probes_in(&region, 0, &[], &empty_syms);
        assert!(s1.published.is_empty());
        assert_eq!(s1.pending_slots, vec![(0, false)]);

        // A restore/mid-run resync finds the unfinished claim in 0..cursor.
        assert_eq!(unfinished_probe_slots_in(&region, 1), vec![0]);

        // Slice 2: slot 0 finishes storing EV_HASH=0xAA, and slot 1 is claimed
        // and published in the same slice (EV_HASH=0xBB).
        let e0 = EVENTS_OFFSET;
        region[e0 + EV_HASH..e0 + EV_HASH + 8].copy_from_slice(&0xAAu64.to_le_bytes());
        region[e0 + EV_BUCKET] = 1;
        region[e0 + EV_TIME..e0 + EV_TIME + 8].copy_from_slice(&1_000_000u64.to_le_bytes());

        region[HDR_EVENTS_USED..HDR_EVENTS_USED + 4].copy_from_slice(&2u32.to_le_bytes());
        let e1 = EVENTS_OFFSET + EVENT_SIZE;
        region[e1 + EV_HASH..e1 + EV_HASH + 8].copy_from_slice(&0xBBu64.to_le_bytes());
        region[e1 + EV_BUCKET] = 1;
        region[e1 + EV_TIME..e1 + EV_TIME + 8].copy_from_slice(&2_000_000u64.to_le_bytes());

        let s2 = scan_slice_probes_in(&region, 1, &[0], &empty_syms);
        assert!(s2.pending_slots.is_empty());
        assert_eq!(s2.published.len(), 2);
        assert_eq!(s2.published[0].event.hash, 0xAA);
        assert_eq!(s2.published[0].from_pending_slot, Some(0));
        assert_eq!(s2.published[1].event.hash, 0xBB);
        assert_eq!(s2.published[1].from_pending_slot, None);
    }

    #[test]
    fn direct_symbol_id_sites_events_point_bitmap_and_seed_roundtrip() {
        let upfront = UpfrontCovSymbols::from_table(SymbolTable::from_known([
            "boot-ok",
            "lag-max",
            "fault-site",
        ]));
        let mut region = vec![0u8; CONTROL_LEN];
        let hdr = boot_header_with_symbols(upfront.static_count());
        region[..hdr.len()].copy_from_slice(&hdr);
        assert_eq!(u32_at(&region, HDR_STATIC_SYMBOLS), 3);

        // Direct probe on SymbolId(0) = "boot-ok" without touching NAMES heap.
        let s0 = SYM_SITES_OFFSET;
        region[s0 + SITE_KIND] = KIND_PROBE;
        region[s0 + SITE_HITS..s0 + SITE_HITS + 8].copy_from_slice(&4u64.to_le_bytes());

        // Direct max-probe on SymbolId(1) = "lag-max".
        let s1 = SYM_SITES_OFFSET + SITE_SIZE;
        region[s1 + SITE_KIND] = KIND_MAX;
        region[s1 + SITE_STATE] = 1;
        region[s1 + SITE_CALLS..s1 + SITE_CALLS + 8].copy_from_slice(&500u64.to_le_bytes());
        region[s1 + SITE_HITS..s1 + SITE_HITS + 8].copy_from_slice(&99u64.to_le_bytes());

        // Direct BUGGIFY on SymbolId(2) = "fault-site".
        let s2 = SYM_SITES_OFFSET + 2 * SITE_SIZE;
        region[s2 + SITE_KIND] = KIND_BUGGIFY;
        region[s2 + SITE_STATE] = STATE_ACTIVE;
        region[s2 + SITE_CALLS..s2 + SITE_CALLS + 8].copy_from_slice(&7u64.to_le_bytes());

        // SymbolId event in EVENTS ring (EV_FLAG_SYMBOL_ID, key = id + 1).
        region[HDR_EVENTS_USED..HDR_EVENTS_USED + 4].copy_from_slice(&1u32.to_le_bytes());
        let ev0 = EVENTS_OFFSET;
        region[ev0 + EV_TIME..ev0 + EV_TIME + 8].copy_from_slice(&1234u64.to_le_bytes());
        region[ev0 + EV_BUCKET] = bucket(4);
        region[ev0 + EV_FLAGS] = EV_FLAG_SYMBOL_ID;
        region[ev0 + EV_HASH..ev0 + EV_HASH + 8].copy_from_slice(&1u64.to_le_bytes());

        assert_eq!(u32_at(&region, HDR_NAMES_USED), 0);

        let cov = Coverage::parse_with_symbols(&region, &upfront).expect("valid v4 region");
        assert_eq!(cov.probes(), BTreeMap::from([("boot-ok".to_string(), 4)]));
        assert_eq!(cov.max_probes(), BTreeMap::from([("lag-max".to_string(), 99)]));
        assert_eq!(
            cov.buggify_sites(),
            BTreeMap::from([("fault-site".to_string(), true)])
        );
        let boot_hash = name_hash(b"boot-ok");
        assert_eq!(cov.sites[&boot_hash].symbol_id, Some(SymbolId::from_u32(0)));
        assert_eq!(cov.first_crossings().get(&(boot_hash, bucket(4))), Some(&1234));
        assert_eq!(
            probe_hits_in_region_by_hash_with_symbols(&region, boot_hash, &upfront),
            4
        );
        assert_eq!(drawn_buggify_state_offsets(&region), vec![s2 + SITE_STATE]);

        let sp = scan_slice_probes_in(&region, 0, &[], &upfront);
        assert_eq!(sp.published.len(), 1);
        assert_eq!(sp.published[0].event.hash, boot_hash);

        // Point-probe bitmap arms SymbolId(0) directly.
        let block = encode_point_probes_with_symbols(&[boot_hash], &upfront);
        region[HDR_POINT_PROBES_COUNT..HDR_POINT_PROBES_COUNT + block.len()]
            .copy_from_slice(&block);
        assert!(point_symbol_armed_in(&region, 0));
        assert!(!point_symbol_armed_in(&region, 1));

        // Seed into a fresh reboot region restores SYM_SITES[0] directly.
        let mut carry = cov;
        let mut reboot = vec![0u8; CONTROL_LEN];
        reboot[..hdr.len()].copy_from_slice(&hdr);
        assert!(seed_probe_sites(&mut reboot, &mut carry));
        assert_eq!(carry.sites[&boot_hash].hits, 0);
        let reboot_cov = Coverage::parse_with_symbols(&reboot, &upfront).expect("reboot region");
        assert_eq!(reboot_cov.probes(), BTreeMap::from([("boot-ok".to_string(), 4)]));

        // Positional bincode roundtrip must work for both `symbol_id: None`
        // and `symbol_id: Some(...)` because `Site` and `Event` cross
        // `ClusterKeyframe` and worker IPC.
        let mut mixed = reboot_cov;
        mixed.sites.insert(
            9999,
            Site {
                hash: 9999,
                name: None,
                symbol_id: None,
                kind: KIND_PROBE,
                state: 0,
                calls: 0,
                hits: 2,
            },
        );
        mixed.events.push(Event {
            hash: 9999,
            symbol_id: None,
            bucket: 2,
            time_ns: 456,
        });
        let encoded = bincode::serialize(&mixed).expect("bincode serialize Coverage");
        let decoded: Coverage = bincode::deserialize(&encoded).expect("bincode deserialize Coverage");
        assert_eq!(decoded, mixed);
    }
}
