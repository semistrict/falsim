//! Coverage as an exploration signal: AFL's hit-count buckets over the
//! nodes' probes and edges (see [`falsim_vmm::coverage`]), and a virgin map
//! of the (node, point, bucket) features no run has reached yet.
//!
//! A point is a probe, by its name's hash, with its exact hit count, or a
//! module's edge, by the module's key and the edge's index, with its
//! counter: nothing shares a count with anything else. A run's counts are
//! cumulative from boot, so a branch's features include its parent's
//! prefix; what tells two runs apart is which buckets each sets, and a run
//! is novel when it sets one the whole exploration has not seen, on any
//! worker.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, Hasher};
use std::str::FromStr;

use falsim_vmm::coverage::{
    Coverage, KIND_PROBE, SyscallEntry, chunk64_has_afl_delta, chunk64_has_new_presence,
};
use serde::{Deserialize, Serialize};

pub use falsim_vmm::coverage::bucket;

/// Fast non-cryptographic hasher for internal exploration coverage tables
/// (avoids SipHash overhead when tracking hundreds of thousands of SanCov
/// edges per branch).
#[derive(Clone, Copy, Debug, Default)]
pub struct FxHasher {
    hash: u64,
}

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;

    #[inline]
    fn add_word(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let (head, tail) = bytes.split_at(8);
            self.add_word(u64::from_ne_bytes(head.try_into().expect("8 bytes")));
            bytes = tail;
        }
        if bytes.len() >= 4 {
            let (head, tail) = bytes.split_at(4);
            self.add_word(u64::from(u32::from_ne_bytes(
                head.try_into().expect("4 bytes"),
            )));
            bytes = tail;
        }
        if bytes.len() >= 2 {
            let (head, tail) = bytes.split_at(2);
            self.add_word(u64::from(u16::from_ne_bytes(
                head.try_into().expect("2 bytes"),
            )));
            bytes = tail;
        }
        if let Some(&b) = bytes.first() {
            self.add_word(u64::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_word(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_word(i as u64);
    }
}

/// [`std::hash::BuildHasher`] producing [`FxHasher`] instances.
pub type FxBuildHasher = BuildHasherDefault<FxHasher>;

/// Fast [`HashMap`] keyed by internal coverage identifiers.
pub type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

/// Read-only fast check returning `true` iff `counters` has any nonzero byte
/// at an index where `seen_mask` is `0` (or past `seen_mask.len()`). Lets
/// copy-on-write fork samplers skip `Arc::make_mut` when a sample sees no new
/// edges.
pub fn has_new_presence(counters: &[u8], seen_mask: &[u8]) -> bool {
    let common = counters.len().min(seen_mask.len());
    let (c_chunks, c_rem) = counters[..common].as_chunks::<64>();
    let (s_chunks, s_rem) = seen_mask[..common].as_chunks::<64>();

    for (cc, sc) in c_chunks.iter().zip(s_chunks.iter()) {
        if chunk64_has_new_presence(cc, sc) {
            return true;
        }
    }
    if c_rem.iter().zip(s_rem.iter()).any(|(&c, &s)| (c & !s) != 0) {
        return true;
    }
    counters[common..].iter().any(|&c| c != 0)
}

/// Read-only fast check returning `true` iff `counters` differs from
/// `last_counters` at any index (or has nonzero bytes past
/// `last_counters.len()`).
pub fn has_afl_delta(counters: &[u8], last_counters: &[u8]) -> bool {
    let common = counters.len().min(last_counters.len());
    let (c_chunks, c_rem) = counters[..common].as_chunks::<64>();
    let (l_chunks, l_rem) = last_counters[..common].as_chunks::<64>();

    for (cc, lc) in c_chunks.iter().zip(l_chunks.iter()) {
        if chunk64_has_afl_delta(cc, lc) {
            return true;
        }
    }
    if c_rem.iter().zip(l_rem.iter()).any(|(&c, &l)| c != l) {
        return true;
    }
    counters[common..].iter().any(|&c| c != 0)
}

/// Fast SIMD / 64-byte cacheline-skipping scan for `EdgeBuckets::Presence`.
///
/// `seen_mask` must be at least `counters.len()` bytes long, holding `0x00`
/// for unseen indices and `0xff` for already-seen indices. Sets
/// `seen_mask[idx] = 0xff` and invokes `on_new(idx)` in ascending index order
/// for every `idx` where `counters[idx] != 0 && seen_mask[idx] == 0`.
pub fn scan_presence_delta(
    counters: &[u8],
    seen_mask: &mut [u8],
    mut on_new: impl FnMut(usize),
) {
    let len = counters.len();
    debug_assert!(seen_mask.len() >= len);
    let seen_slice = &mut seen_mask[..len];
    let (c_chunks, c_rem) = counters.as_chunks::<64>();
    let (s_chunks, s_rem) = seen_slice.as_chunks_mut::<64>();

    for (ci, (cc, sc)) in c_chunks.iter().zip(s_chunks.iter_mut()).enumerate() {
        if !chunk64_has_new_presence(cc, sc) {
            continue;
        }
        let chunk_base = ci * 64;
        for w in 0..8 {
            let off = w * 8;
            let cw = u64::from_le_bytes(cc[off..off + 8].try_into().expect("8 bytes"));
            let sw = u64::from_le_bytes(sc[off..off + 8].try_into().expect("8 bytes"));
            let mut diff = cw & !sw;
            if diff == 0 {
                continue;
            }
            let word_base = chunk_base + off;
            while diff != 0 {
                let b = (diff.trailing_zeros() as usize) >> 3;
                sc[off + b] = 0xff;
                on_new(word_base + b);
                diff &= !(0xffu64 << (b * 8));
            }
        }
    }

    let rem_base = c_chunks.len() * 64;
    let (c_words, c_tail) = c_rem.as_chunks::<8>();
    let (s_words, s_tail) = s_rem.as_chunks_mut::<8>();
    for (wi, (cw_b, sw_b)) in c_words.iter().zip(s_words.iter_mut()).enumerate() {
        let cw = u64::from_le_bytes(*cw_b);
        let sw = u64::from_le_bytes(*sw_b);
        let mut diff = cw & !sw;
        if diff == 0 {
            continue;
        }
        let word_base = rem_base + wi * 8;
        while diff != 0 {
            let b = (diff.trailing_zeros() as usize) >> 3;
            sw_b[b] = 0xff;
            on_new(word_base + b);
            diff &= !(0xffu64 << (b * 8));
        }
    }
    let tail_base = rem_base + c_words.len() * 8;
    for (j, (&c, s)) in c_tail.iter().zip(s_tail.iter_mut()).enumerate() {
        if c != 0 && *s == 0 {
            *s = 0xff;
            on_new(tail_base + j);
        }
    }
}

/// Fast SIMD / 64-byte cacheline-skipping delta scan for `EdgeBuckets::Afl`.
///
/// `last_counters` must be at least `counters.len()` bytes long and holds the
/// counter values from the previous sample (reset to all zeros on node reboot).
/// Skips entire 64-byte cachelines where `counters == last_counters`, updates
/// `last_counters[idx] = counters[idx]` on changed bytes, and invokes
/// `on_changed(idx, counters[idx])` in ascending index order whenever the new
/// counter value is nonzero.
pub fn scan_afl_delta(
    counters: &[u8],
    last_counters: &mut [u8],
    mut on_changed: impl FnMut(usize, u8),
) {
    let len = counters.len();
    debug_assert!(last_counters.len() >= len);
    let last_slice = &mut last_counters[..len];
    let (c_chunks, c_rem) = counters.as_chunks::<64>();
    let (l_chunks, l_rem) = last_slice.as_chunks_mut::<64>();

    for (ci, (cc, lc)) in c_chunks.iter().zip(l_chunks.iter_mut()).enumerate() {
        if !chunk64_has_afl_delta(cc, lc) {
            continue;
        }
        let chunk_base = ci * 64;
        for w in 0..8 {
            let off = w * 8;
            let cw = u64::from_le_bytes(cc[off..off + 8].try_into().expect("8 bytes"));
            let lw = u64::from_le_bytes(lc[off..off + 8].try_into().expect("8 bytes"));
            let mut diff = cw ^ lw;
            if diff == 0 {
                continue;
            }
            let word_base = chunk_base + off;
            while diff != 0 {
                let b = (diff.trailing_zeros() as usize) >> 3;
                let c = cc[off + b];
                lc[off + b] = c;
                if c != 0 {
                    on_changed(word_base + b, c);
                }
                diff &= !(0xffu64 << (b * 8));
            }
        }
    }

    let rem_base = c_chunks.len() * 64;
    let (c_words, c_tail) = c_rem.as_chunks::<8>();
    let (l_words, l_tail) = l_rem.as_chunks_mut::<8>();
    for (wi, (cw_b, lw_b)) in c_words.iter().zip(l_words.iter_mut()).enumerate() {
        let cw = u64::from_le_bytes(*cw_b);
        let lw = u64::from_le_bytes(*lw_b);
        let mut diff = cw ^ lw;
        if diff == 0 {
            continue;
        }
        let word_base = rem_base + wi * 8;
        while diff != 0 {
            let b = (diff.trailing_zeros() as usize) >> 3;
            let c = cw_b[b];
            lw_b[b] = c;
            if c != 0 {
                on_changed(word_base + b, c);
            }
            diff &= !(0xffu64 << (b * 8));
        }
    }
    let tail_base = rem_base + c_words.len() * 8;
    for (j, (&c, l)) in c_tail.iter().zip(l_tail.iter_mut()).enumerate() {
        if c != *l {
            *l = c;
            if c != 0 {
                on_changed(tail_base + j, c);
            }
        }
    }
}

/// How sanitizer-coverage (`Point::Edge`) hit counts are bucketed into
/// exploration features. Explicit `probe!` sites always use full 8-bit AFL
/// hit-count buckets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeBuckets {
    /// Presence-only 1-bit edge discovery (`0` vs `>= 1`), preventing
    /// hit-count jitter in runtime/allocator loops from bloating the corpus
    /// while preserving full 8-bit AFL hit-count buckets for explicit `probe!`
    /// sites.
    #[default]
    Presence,
    /// Full 8-bit AFL hit-count buckets (`1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+`).
    Afl,
}

impl EdgeBuckets {
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeBuckets::Presence => "presence",
            EdgeBuckets::Afl => "afl",
        }
    }
}

impl FromStr for EdgeBuckets {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "presence" => Ok(EdgeBuckets::Presence),
            "afl" => Ok(EdgeBuckets::Afl),
            other => {
                anyhow::bail!("unknown edge_buckets mode {other:?} (expected `presence` or `afl`)")
            }
        }
    }
}

/// Something a run can reach on a node: a probe by its name's hash, an edge of
/// a module by its key and counter index, or a presence-only guest kernel
/// syscall target (Level 1 base syscall + outcome, or Level 2 enum/pair/bitmask
/// argument + outcome).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Point {
    Probe(u64),
    Edge {
        module: u64,
        index: u32,
    },
    /// Presence-only guest syscall target (`bucket` is always `1`).
    ///
    /// Level 1 (`kind == SC_KIND_BASE`) tracks `(nr, outcome)` where `outcome`
    /// is `0` for success or `1..=4095` for `-errno`. Level 2 adds structured
    /// argument selectors: exact masked enum values (`SC_KIND_ENUM0/1`),
    /// packed 16-bit pairs (`SC_KIND_PAIR`), and per-bit flag decompositions
    /// (`SC_KIND_BIT0/1`, avoiding `2^N` flag-combination churn).
    Syscall {
        nr: u16,
        outcome: u16,
        kind: u8,
        val: u32,
    },
    /// Presence-only per-node semantic state value written via zero-exit
    /// `falsim_sdk::state_tag(slot, value)` (`bucket` is always `1`).
    State {
        slot: u8,
        value: u64,
    },
    /// Presence-only simultaneous cross-node semantic state pair observed on
    /// `slot` across `(Feature.node, peer_node)` with `Feature.node < peer_node`
    /// (`bucket` is always `1`).
    CrossNodeState {
        peer_node: u16,
        slot: u8,
        value: u64,
        peer_value: u64,
    },
    /// Presence-only newly opened temporal LTL obligation (`Eventually`, `Until`,
    /// or active `Implies` antecedent) so guided exploration prioritizes active
    /// recovery windows (`bucket` is always `1`).
    LtlObligation {
        property_hash: u64,
        obligation_hash: u64,
    },
}

impl Point {
    /// Extracts the decoded [`SyscallEntry`] when `self` is [`Point::Syscall`].
    pub const fn syscall_entry(self) -> Option<SyscallEntry> {
        match self {
            Point::Syscall {
                nr,
                outcome,
                kind,
                val,
            } => Some(SyscallEntry {
                nr,
                outcome,
                kind,
                val,
            }),
            Point::Probe(_)
            | Point::Edge { .. }
            | Point::State { .. }
            | Point::CrossNodeState { .. }
            | Point::LtlObligation { .. } => None,
        }
    }
}

/// One feature: a node's point reached in one bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Feature {
    pub node: u16,
    pub point: Point,
    /// The bucket's bit (see [`bucket`]).
    pub bucket: u8,
}

/// The features a node's coverage sets under `edge_buckets` (and optional
/// SanCov edge inclusion): explicit `probe!` sites always use full 8-bit AFL
/// hit-count buckets, SanCov edges use either 1-bit presence or full AFL
/// buckets (or are omitted when `include_edges` is `false`), and guest kernel
/// syscall targets always use 1-bit presence (`bucket = 1`).
pub fn features_with(
    node: usize,
    cov: &Coverage,
    edge_buckets: EdgeBuckets,
    include_edges: bool,
) -> Vec<Feature> {
    let node = node as u16;
    let mut out: Vec<Feature> = cov
        .sites
        .values()
        .filter(|s| s.kind & KIND_PROBE != 0 && s.hits > 0)
        .map(|s| Feature {
            node,
            point: Point::Probe(s.hash),
            bucket: bucket(s.hits),
        })
        .collect();
    if include_edges {
        out.extend(cov.edges.iter().flat_map(|(module, counters)| {
            counters
                .iter()
                .enumerate()
                .filter(|(_, c)| **c != 0)
                .map(move |(index, &c)| Feature {
                    node,
                    point: Point::Edge {
                        module: *module,
                        index: index as u32,
                    },
                    bucket: match edge_buckets {
                        EdgeBuckets::Presence => 1,
                        EdgeBuckets::Afl => bucket(u64::from(c)),
                    },
                })
        }));
    }
    out.extend(cov.syscalls.entries.iter().map(|entry| Feature {
        node,
        point: Point::Syscall {
            nr: entry.nr,
            outcome: entry.outcome,
            kind: entry.kind,
            val: entry.val,
        },
        bucket: 1,
    }));
    out
}

/// The features a node's coverage sets: its probes', in hash order, then
/// its edges', in module and index order (using full 8-bit AFL buckets).
pub fn features(node: usize, cov: &Coverage) -> Vec<Feature> {
    features_with(node, cov, EdgeBuckets::Afl, true)
}

/// The features every node's coverage sets under `edge_buckets` and optional
/// per-node SanCov edge filter (`edge_nodes[node] == true` includes that
/// node's SanCov edges; `None` includes all nodes).
pub fn cluster_features_with(
    coverage: &[Option<Coverage>],
    edge_buckets: EdgeBuckets,
    edge_nodes: Option<&[bool]>,
) -> Vec<Feature> {
    coverage
        .iter()
        .enumerate()
        .filter_map(|(node, c)| {
            let include_edges = edge_nodes.is_none_or(|mask| mask.get(node).copied().unwrap_or(true));
            c.as_ref()
                .map(|c| features_with(node, c, edge_buckets, include_edges))
        })
        .flatten()
        .collect()
}

/// The features every node's coverage sets (using full 8-bit AFL buckets on
/// all nodes).
pub fn cluster_features(coverage: &[Option<Coverage>]) -> Vec<Feature> {
    cluster_features_with(coverage, EdgeBuckets::Afl, None)
}

/// What a run reached first: features no run had set, and among them the
/// (node, point) pairs no run had reached in any bucket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Novelty {
    pub features: Vec<Feature>,
    pub points: Vec<(u16, Point)>,
}

impl Novelty {
    pub fn is_empty(&self) -> bool {
        self.features.is_empty()
    }
}

/// The (node, point, bucket) features some run has reached, over a whole
/// exploration: AFL's virgin map, kept the other way around.
///
/// Stores `Point::Edge` buckets in flat per-`(node, module)` byte tables so
/// scoring hundreds of thousands of SanCov edges per branch avoids per-edge
/// hash lookups, while probes, syscalls, and semantic states live in an
/// `FxHashMap`.
#[derive(Clone, Debug, Default)]
pub struct Virgin {
    /// Flat bucket bitmasks per `(node, module)` indexed by edge `index`.
    seen_edges: BTreeMap<(u16, u64), Vec<u8>>,
    /// The bucket bits seen at each non-edge `(node, point)`.
    seen_other: FxHashMap<(u16, Point), u8>,
    edge_points: usize,
    features: usize,
}

impl Virgin {
    /// Notes `features` as seen and returns the ones that were not: what
    /// makes the run that set them novel.
    pub fn add(&mut self, features: &[Feature]) -> Novelty {
        let mut novelty = Novelty::default();
        for f in features {
            match f.point {
                Point::Edge { module, index } => {
                    let idx = index as usize;
                    let table = self.seen_edges.entry((f.node, module)).or_default();
                    if idx >= table.len() {
                        table.resize(idx + 1, 0);
                    }
                    let cell = &mut table[idx];
                    if *cell & f.bucket == 0 {
                        if *cell == 0 {
                            self.edge_points += 1;
                            novelty.points.push((f.node, f.point));
                        }
                        *cell |= f.bucket;
                        self.features += 1;
                        novelty.features.push(*f);
                    }
                }
                _ => {
                    let cell = self.seen_other.entry((f.node, f.point)).or_insert(0);
                    if *cell & f.bucket == 0 {
                        if *cell == 0 {
                            novelty.points.push((f.node, f.point));
                        }
                        *cell |= f.bucket;
                        self.features += 1;
                        novelty.features.push(*f);
                    }
                }
            }
        }
        novelty
    }

    /// Iterates every reached `(node, point)` and its 8-bit AFL bucket mask.
    pub fn iter(&self) -> impl Iterator<Item = ((u16, Point), u8)> + '_ {
        let other = self.seen_other.iter().map(|(&k, &v)| (k, v));
        let edges = self.seen_edges.iter().flat_map(|(&(node, module), table)| {
            table.iter().enumerate().filter_map(move |(idx, &mask)| {
                (mask != 0).then_some((
                    (
                        node,
                        Point::Edge {
                            module,
                            index: idx as u32,
                        },
                    ),
                    mask,
                ))
            })
        });
        other.chain(edges)
    }

    /// Whether any of `features` is unseen, without noting them.
    pub fn has_new(&self, features: &[Feature]) -> bool {
        features.iter().any(|f| match f.point {
            Point::Edge { module, index } => self
                .seen_edges
                .get(&(f.node, module))
                .and_then(|table| table.get(index as usize))
                .is_none_or(|bits| bits & f.bucket == 0),
            _ => self
                .seen_other
                .get(&(f.node, f.point))
                .is_none_or(|bits| bits & f.bucket == 0),
        })
    }

    /// (node, point, bucket) features seen.
    pub fn features(&self) -> usize {
        self.features
    }

    /// (node, point) pairs seen in any bucket.
    pub fn points(&self) -> usize {
        self.edge_points + self.seen_other.len()
    }

    /// Distinct `(node, Point::Edge { .. })` points seen in any bucket.
    pub fn edge_points(&self) -> usize {
        self.edge_points
    }

    /// Reserves a flat edge bucket table for `(node, module)` of at least
    /// `min_len` bytes and invokes `f` with direct mutable access so bulk
    /// per-module edge ingestion avoids per-edge `BTreeMap` lookups and
    /// intermediate `Vec<Feature>` allocations.
    pub fn with_module_edges<R>(
        &mut self,
        node: u16,
        module: u64,
        min_len: usize,
        f: impl FnOnce(&mut Vec<u8>, &mut usize, &mut usize) -> R,
    ) -> R {
        let table = self.seen_edges.entry((node, module)).or_default();
        if table.len() < min_len {
            table.resize(min_len, 0);
        }
        f(table, &mut self.edge_points, &mut self.features)
    }
}

/// The sites a program's C and Rust SDK calls name, read offline from its
/// ELF's `falsim_sites` section: each record a kind byte
/// ([`falsim_vmm::coverage::KIND_PROBE`] or `KIND_BUGGIFY`), the name, and a
/// NUL. Every site the program has is there, the ones no run reached
/// included; a program without SDK sites has none.
pub fn sites_in_elf(elf: &[u8]) -> anyhow::Result<Vec<(u8, String)>> {
    use anyhow::{Context, bail};
    // The bytes at `off` for `len`, or an error where the file says to look
    // past its end (or past the address space, in a corrupt file).
    let span = |off: usize, len: usize| -> anyhow::Result<&[u8]> {
        off.checked_add(len)
            .and_then(|end| elf.get(off..end))
            .context("the ELF names bytes past its end")
    };
    if elf.get(..5) != Some(&[0x7f, b'E', b'L', b'F', 2][..]) {
        bail!("not a 64-bit ELF");
    }
    let big_endian = match elf.get(5) {
        Some(1) => false,
        Some(2) => true,
        _ => bail!("not a 64-bit ELF"),
    };
    let u16_at = |off: usize| -> anyhow::Result<u16> {
        let b: [u8; 2] = span(off, 2)?.try_into()?;
        Ok(if big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    let u32_at = |off: usize| -> anyhow::Result<u32> {
        let b: [u8; 4] = span(off, 4)?.try_into()?;
        Ok(if big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let u64_at = |off: usize| -> anyhow::Result<u64> {
        let b: [u8; 8] = span(off, 8)?.try_into()?;
        Ok(if big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    };
    let shoff = usize::try_from(u64_at(0x28)?).context("the ELF's section header offset overflows")?;
    let shentsize = u16_at(0x3a)? as usize;
    let shnum = u16_at(0x3c)? as usize;
    let shstrndx = u16_at(0x3e)? as usize;
    if shentsize < 0x28 {
        bail!("the ELF's section header entry size ({shentsize}) is smaller than 40 bytes");
    }
    if shstrndx >= shnum {
        bail!("the ELF's shstrndx ({shstrndx}) is out of range for shnum ({shnum})");
    }
    let section = |i: usize| -> anyhow::Result<(u32, usize, usize)> {
        let at = i
            .checked_mul(shentsize)
            .and_then(|o| o.checked_add(shoff))
            .context("the ELF's section headers overflow")?;
        Ok((
            u32_at(at)?,
            usize::try_from(u64_at(at + 0x18)?).context("the ELF section offset overflows")?,
            usize::try_from(u64_at(at + 0x20)?).context("the ELF section size overflows")?,
        ))
    };
    let (_, strtab, strtab_len) = section(shstrndx)?;
    let names = span(strtab, strtab_len)?;
    let mut sites = Vec::new();
    for i in 0..shnum {
        let (name_off, off, len) = section(i)?;
        let name = names
            .get(name_off as usize..)
            .and_then(|n| n.split(|b| *b == 0).next())
            .unwrap_or_default();
        if name != b"falsim_sites" {
            continue;
        }
        let data = span(off, len)?;
        for record in data.split(|b| *b == 0).filter(|r| r.len() > 1) {
            sites.push((
                record[0],
                String::from_utf8_lossy(&record[1..]).into_owned(),
            ));
        }
    }
    sites.sort();
    sites.dedup();
    Ok(sites)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;

    use falsim_vmm::coverage::{KIND_BUGGIFY, Site};

    fn f(node: u16, point: Point, count: u64) -> Feature {
        Feature {
            node,
            point,
            bucket: bucket(count),
        }
    }

    const A: Point = Point::Probe(5);
    const B: Point = Point::Edge {
        module: 1,
        index: 9,
    };

    /// A run is novel for a point it reaches first, and for a bucket of a
    /// point it reaches more or less often than any run before; the same
    /// point on another node is another feature.
    #[test]
    fn novelty_is_a_new_point_or_bucket() {
        let mut v = Virgin::default();
        let first = v.add(&[f(0, A, 1), f(0, B, 3)]);
        assert_eq!(first.features, [f(0, A, 1), f(0, B, 3)]);
        assert_eq!(first.points, [(0, A), (0, B)]);
        assert!(!v.has_new(&[f(0, A, 1)]));
        assert!(v.add(&[f(0, A, 1), f(0, B, 3)]).is_empty());
        let more = v.add(&[f(0, A, 6)]);
        assert_eq!(more.features, [f(0, A, 6)]);
        assert_eq!(more.points, []);
        assert!(v.add(&[f(0, A, 5)]).is_empty());
        assert!(v.has_new(&[f(1, A, 1)]));
        assert_eq!(v.add(&[f(1, A, 1)]).points, [(1, A)]);
        assert_eq!((v.features(), v.points()), (4, 3));
    }

    /// A node's features are its probes hit, bucketed by their exact hit
    /// counts, and its modules' edges taken; BUGGIFY sites and edges not
    /// taken set none.
    #[test]
    fn features_are_probes_hit_and_edges_taken() {
        let site = |hash, kind, hits| Site {
            hash,
            name: None,
            symbol_id: None,
            kind,
            state: 0,
            calls: 0,
            hits,
        };
        let cov = Coverage {
            edges: BTreeMap::from([(7, vec![0, 200, 0, 2])]),
            sites: BTreeMap::from([
                (3, site(3, KIND_PROBE, 1000)),
                (4, site(4, KIND_PROBE, 0)),
                (6, site(6, KIND_BUGGIFY, 0)),
            ]),
            ..Coverage::default()
        };
        assert_eq!(
            features(1, &cov),
            [
                f(1, Point::Probe(3), 1000),
                f(1, Point::Edge { module: 7, index: 1 }, 200),
                f(1, Point::Edge { module: 7, index: 3 }, 2),
            ]
        );
    }

    #[test]
    fn edge_buckets_presence_collapses_edges_and_filters_nodes_without_dropping_probes() {
        let site = |hash, hits| Site {
            hash,
            name: None,
            symbol_id: None,
            kind: KIND_PROBE,
            state: 0,
            calls: 0,
            hits,
        };
        let cov_service = Coverage {
            edges: BTreeMap::from([(7, vec![0, 1, 5, 200])]),
            sites: BTreeMap::from([(10, site(10, 200))]),
            ..Coverage::default()
        };
        let cov_driver = Coverage {
            edges: BTreeMap::from([(9, vec![12])]),
            sites: BTreeMap::from([(20, site(20, 6))]),
            ..Coverage::default()
        };

        // Presence mode collapses all non-zero edge hit counts to bucket 1
        // while keeping full AFL buckets for explicit probes.
        let presence_all = cluster_features_with(
            &[Some(cov_service.clone()), Some(cov_driver.clone())],
            EdgeBuckets::Presence,
            None,
        );
        assert_eq!(
            presence_all,
            vec![
                Feature {
                    node: 0,
                    point: Point::Probe(10),
                    bucket: bucket(200),
                },
                Feature {
                    node: 0,
                    point: Point::Edge { module: 7, index: 1 },
                    bucket: 1,
                },
                Feature {
                    node: 0,
                    point: Point::Edge { module: 7, index: 2 },
                    bucket: 1,
                },
                Feature {
                    node: 0,
                    point: Point::Edge { module: 7, index: 3 },
                    bucket: 1,
                },
                Feature {
                    node: 1,
                    point: Point::Probe(20),
                    bucket: bucket(6),
                },
                Feature {
                    node: 1,
                    point: Point::Edge { module: 9, index: 0 },
                    bucket: 1,
                },
            ]
        );

        // Node mask `[true, false]` excludes driver SanCov edges while keeping
        // driver probes and service SanCov edges intact.
        let service_only = cluster_features_with(
            &[Some(cov_service), Some(cov_driver)],
            EdgeBuckets::Presence,
            Some(&[true, false]),
        );
        assert!(service_only.iter().any(|feat| feat.node == 0 && matches!(feat.point, Point::Edge { .. })));
        assert!(!service_only.iter().any(|feat| feat.node == 1 && matches!(feat.point, Point::Edge { .. })));
        assert!(service_only.contains(&Feature {
            node: 1,
            point: Point::Probe(20),
            bucket: bucket(6),
        }));
    }

    /// An ELF with a `falsim_sites` section, as a linker lays one out: the
    /// section names' table and the section, after the ELF header.
    fn elf_with_sites(records: &[u8]) -> Vec<u8> {
        let shstr = b"\0.shstrtab\0falsim_sites\0";
        let data_off = 64usize;
        let str_off = data_off + records.len();
        let sh_off = (str_off + shstr.len()).next_multiple_of(8);
        let mut elf = vec![0u8; sh_off + 3 * 64];
        elf[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
        elf[0x28..0x30].copy_from_slice(&(sh_off as u64).to_le_bytes());
        elf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        elf[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        elf[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes());
        elf[data_off..str_off].copy_from_slice(records);
        elf[str_off..str_off + shstr.len()].copy_from_slice(shstr);
        let mut header = |i: usize, name: u32, off: usize, len: usize| {
            let at = sh_off + i * 64;
            elf[at..at + 4].copy_from_slice(&name.to_le_bytes());
            elf[at + 0x18..at + 0x20].copy_from_slice(&(off as u64).to_le_bytes());
            elf[at + 0x20..at + 0x28].copy_from_slice(&(len as u64).to_le_bytes());
        };
        header(1, 1, str_off, shstr.len());
        header(2, 11, data_off, records.len());
        elf
    }

    #[test]
    fn sites_come_from_the_falsim_sites_section() {
        let elf = elf_with_sites(b"\x01loop\0\x02slow-commit\0\x01loop\0");
        assert_eq!(
            sites_in_elf(&elf).expect("an ELF"),
            [(1, "loop".to_string()), (2, "slow-commit".to_string())]
        );
        assert!(sites_in_elf(b"#!/bin/sh").is_err());
        // A section header pointing past the address space is an error, not
        // a panic.
        let mut bad = elf.clone();
        bad[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(sites_in_elf(&bad).is_err());

        // Big-endian 64-bit ELF (ELFDATA2MSB) is also supported.
        let records = b"\x01be-probe\0\x04be-max\0";
        let shstr = b"\0.shstrtab\0falsim_sites\0";
        let data_off = 64usize;
        let str_off = data_off + records.len();
        let sh_off = (str_off + shstr.len()).next_multiple_of(8);
        let mut be = vec![0u8; sh_off + 3 * 64];
        be[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 2]);
        be[0x28..0x30].copy_from_slice(&(sh_off as u64).to_be_bytes());
        be[0x3a..0x3c].copy_from_slice(&64u16.to_be_bytes());
        be[0x3c..0x3e].copy_from_slice(&3u16.to_be_bytes());
        be[0x3e..0x40].copy_from_slice(&1u16.to_be_bytes());
        be[data_off..str_off].copy_from_slice(records);
        be[str_off..str_off + shstr.len()].copy_from_slice(shstr);
        let mut be_hdr = |i: usize, name: u32, off: usize, len: usize| {
            let at = sh_off + i * 64;
            be[at..at + 4].copy_from_slice(&name.to_be_bytes());
            be[at + 0x18..at + 0x20].copy_from_slice(&(off as u64).to_be_bytes());
            be[at + 0x20..at + 0x28].copy_from_slice(&(len as u64).to_be_bytes());
        };
        be_hdr(1, 1, str_off, shstr.len());
        be_hdr(2, 11, data_off, records.len());
        assert_eq!(
            sites_in_elf(&be).expect("a big-endian 64-bit ELF"),
            [(1, "be-probe".to_string()), (4, "be-max".to_string())]
        );
    }

    #[test]
    fn syscall_features_are_presence_only_node_scoped_and_survive_edge_filtering() {
        use std::collections::BTreeSet;
        use falsim_vmm::coverage::{SC_KIND_BASE, SC_KIND_ENUM0, SYSCALL_ARCH_X86_64, SyscallCoverage};

        let sc_base = SyscallEntry {
            nr: 257,
            outcome: 2,
            kind: SC_KIND_BASE,
            val: 0,
        };
        let sc_enum = SyscallEntry {
            nr: 16,
            outcome: 0,
            kind: SC_KIND_ENUM0,
            val: 0x5401,
        };
        let cov0 = Coverage {
            edges: BTreeMap::from([(7, vec![5])]),
            syscalls: SyscallCoverage {
                arch: SYSCALL_ARCH_X86_64,
                entries: BTreeSet::from([sc_base, sc_enum]),
                l1_dropped: 0,
                l2_dropped: 0,
            },
            ..Coverage::default()
        };
        let cov1 = Coverage {
            syscalls: SyscallCoverage {
                arch: SYSCALL_ARCH_X86_64,
                entries: BTreeSet::from([sc_base]),
                l1_dropped: 0,
                l2_dropped: 0,
            },
            ..Coverage::default()
        };

        // Even with SanCov edges masked off and AFL edge bucketing enabled,
        // syscall features stay present, node-scoped, and bucket == 1.
        let feats = cluster_features_with(
            &[Some(cov0), Some(cov1)],
            EdgeBuckets::Afl,
            Some(&[false, false]),
        );
        assert_eq!(feats.len(), 3);
        assert!(feats.iter().all(|f| f.bucket == 1));
        let mut virgin = Virgin::default();
        let nov = virgin.add(&feats);
        assert_eq!(nov.points.len(), 3);
        assert_eq!(virgin.points(), 3);
    }

    #[test]
    fn simd_presence_and_afl_delta_scanners_match_naive_byte_scan_across_all_lengths() {
        // Test edge lengths covering 0, sub-word, word boundaries, 64-byte
        // cacheline boundaries, and multi-page SanCov buffers.
        let lengths = [0usize, 1, 7, 8, 9, 63, 64, 65, 127, 128, 129, 4096, 4097, 8199];
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for &len in &lengths {
            let mut counters = vec![0u8; len];
            let mut seen_fast = vec![0u8; len];
            let mut seen_naive = vec![0u8; len];
            let mut last_fast = vec![0u8; len];
            let mut last_naive = vec![0u8; len];

            // Run 4 successive samples with sparse hits, high-bit bytes (0x80),
            // increments, saturation (255), and 8-bit wraparound back to 0.
            for round in 0..4u8 {
                for (i, slot) in counters.iter_mut().enumerate() {
                    let r = next_u64();
                    if r % 19 == 0 {
                        *slot = match (r >> 8) % 5 {
                            0 => 1,
                            1 => 0x80,
                            2 => 0xff,
                            3 => slot.wrapping_add(1),
                            _ => 0,
                        };
                    } else if round == 2 && i % 64 == 63 {
                        *slot = slot.wrapping_add(3);
                    }
                }

                // Presence equivalence (including read-only `has_new_presence`).
                let mut naive_new = Vec::new();
                for i in 0..len {
                    if counters[i] != 0 && seen_naive[i] == 0 {
                        seen_naive[i] = 0xff;
                        naive_new.push(i);
                    }
                }
                assert_eq!(
                    has_new_presence(&counters, &seen_fast),
                    !naive_new.is_empty(),
                    "has_new_presence mismatch len={len} round={round}"
                );
                let mut fast_new = Vec::new();
                scan_presence_delta(&counters, &mut seen_fast, |idx| fast_new.push(idx));
                assert_eq!(
                    fast_new, naive_new,
                    "scan_presence_delta mismatch len={len} round={round}"
                );
                assert_eq!(seen_fast, seen_naive);

                // AFL delta equivalence (including read-only `has_afl_delta`).
                let mut naive_changed = Vec::new();
                let mut any_diff = false;
                for i in 0..len {
                    if counters[i] != last_naive[i] {
                        any_diff = true;
                        last_naive[i] = counters[i];
                        if counters[i] != 0 {
                            naive_changed.push((i, counters[i]));
                        }
                    }
                }
                assert_eq!(
                    has_afl_delta(&counters, &last_fast),
                    any_diff,
                    "has_afl_delta mismatch len={len} round={round}"
                );
                let mut fast_changed = Vec::new();
                scan_afl_delta(&counters, &mut last_fast, |idx, c| {
                    fast_changed.push((idx, c));
                });
                assert_eq!(
                    fast_changed, naive_changed,
                    "scan_afl_delta mismatch len={len} round={round}"
                );
                assert_eq!(last_fast, last_naive);
            }
        }
    }

    #[test]
    fn virgin_flat_edge_tables_and_semantic_state_points_track_exact_novelty() {
        let mut v = Virgin::default();
        let e0 = Feature {
            node: 0,
            point: Point::Edge {
                module: 7,
                index: 100_000,
            },
            bucket: bucket(1),
        };
        let e0_b2 = Feature {
            node: 0,
            point: Point::Edge {
                module: 7,
                index: 100_000,
            },
            bucket: bucket(4),
        };
        let st = Feature {
            node: 0,
            point: Point::State { slot: 0, value: 2 },
            bucket: 1,
        };
        let pair = Feature {
            node: 0,
            point: Point::CrossNodeState {
                peer_node: 1,
                slot: 0,
                value: 2,
                peer_value: 3,
            },
            bucket: 1,
        };

        let n1 = v.add(&[e0, st, pair]);
        assert_eq!(n1.features.len(), 3);
        assert_eq!(n1.points.len(), 3);
        assert!(!v.has_new(&[e0, st, pair]));
        assert!(v.has_new(&[e0_b2]));
        let n2 = v.add(&[e0_b2]);
        assert_eq!(n2.features, vec![e0_b2]);
        assert!(n2.points.is_empty());
        assert_eq!((v.features(), v.points()), (4, 3));

        let iterated: BTreeMap<(u16, Point), u8> = v.iter().collect();
        assert_eq!(iterated.len(), 3);
        assert_eq!(
            iterated[&(0, Point::Edge { module: 7, index: 100_000 })],
            bucket(1) | bucket(4)
        );
        assert_eq!(iterated[&(0, st.point)], 1);
        assert_eq!(iterated[&(0, pair.point)], 1);
    }
}
