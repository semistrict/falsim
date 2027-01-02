//! Comparing a replay's whole machine with the recording at the run's
//! keyframes, rather than only the events the two make.
//!
//! An event can only differ at an exit, so a replay that makes the
//! recording's events can still be another machine: a value in memory or
//! a register that nothing has printed yet, or ever will. Keyframes hold
//! the rest. At each step the run has a keyframe at, the replay captures
//! its machine the way recording does, hashing the pages written since the
//! last capture without storing them, and compares page hashes, registers
//! and devices with the keyframe's. The first keyframe that differs, and
//! the last one before it that matched, bracket where the machine changed.
//!
//! The pages that differ are named where the replayed machine maps them:
//! the processes whose memory holds them, at which address, or the
//! kernel's image and the symbol there.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Result, bail};
use falsim_store::Store;
use falsim_vmm::Machine;
use falsim_vmm::snapshot::{Keyframe, Pages, ZERO_PAGE};
use falsim_vmm::state::StateDifference;
use serde::Serialize;

use crate::keyframes::{Layers, Memory, ReadPages};

/// A page store that only hashes: a replay compares its pages' hashes with
/// the recording's, and keeps none of them.
#[derive(Debug)]
pub struct HashPages;

impl Pages for HashPages {
    fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
        Ok(Store::hash_all(pages))
    }
    fn get(&self, _hash: &[u8; 32], _out: &mut [u8]) -> Result<()> {
        bail!("a replay's captured pages are hashes only")
    }
    fn hash_only(&self) -> bool {
        true
    }
}

/// A page store that hashes, and keeps the contents of the pages whose hashes
/// it was asked for: what a second capture of a machine that differs reads its
/// differing pages with, wherever that machine runs.
#[derive(Debug, Default)]
pub struct CollectPages {
    wanted: HashSet<[u8; 32]>,
    found: HashMap<[u8; 32], Vec<u8>>,
}

impl CollectPages {
    pub fn wanting(hashes: impl IntoIterator<Item = [u8; 32]>) -> CollectPages {
        CollectPages {
            wanted: hashes.into_iter().collect(),
            found: HashMap::new(),
        }
    }
}

impl Pages for CollectPages {
    fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<[u8; 32]>> {
        let hashes = Store::hash_all(pages);
        for (hash, page) in hashes.iter().zip(pages) {
            if self.wanted.contains(hash) && !self.found.contains_key(hash) {
                self.found.insert(*hash, page.to_vec());
            }
        }
        Ok(hashes)
    }
    fn get(&self, hash: &[u8; 32], out: &mut [u8]) -> Result<()> {
        match self.found.get(hash) {
            Some(page) if page.len() == out.len() => out.copy_from_slice(page),
            Some(page) => bail!("a page of {} bytes was read as {}", page.len(), out.len()),
            None => bail!("the page was not captured"),
        }
        Ok(())
    }
}

const PAGE_SIZE: usize = 4096;

/// How many differing pages are named and shown; the rest are counted.
pub const MAX_SHOWN_PAGES: usize = 16;

/// How many runs of differing bytes a page shows.
const MAX_BYTE_RUNS: usize = 4;

/// The most bytes a run of differing bytes shows.
const MAX_RUN_BYTES: usize = 16;

/// Differing bytes this close together are shown as one run.
const RUN_GAP: usize = 8;

/// Where the kernel's image is in its virtual memory: physical address
/// plus this, as x86-64 Linux maps it.
const START_KERNEL_MAP: u64 = 0xffff_ffff_8000_0000;

/// Where a page of guest memory is, in the replayed machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Place {
    /// In a process's memory, at this virtual address.
    Process {
        pid: u32,
        name: String,
        address: u64,
    },
    /// In the kernel's image, at this virtual address, and the symbol
    /// there when the kernel's symbol table has one.
    KernelImage {
        address: u64,
        symbol: Option<String>,
    },
    /// Elsewhere in the kernel's memory: page cache, slab, page tables.
    Kernel,
}

/// A stretch of bytes that differ within a page: where it starts, and the
/// bytes on each side. The recording's are absent when the page store no
/// longer holds its page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Bytes {
    pub offset: usize,
    pub recorded: Option<Vec<u8>>,
    pub replayed: Vec<u8>,
}

/// On one line: where the bytes are in the page, and both sides of them.
impl std::fmt::Display for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "at {:#x} recorded ", self.offset)?;
        match &self.recorded {
            Some(bytes) => write_hex(f, bytes)?,
            None => write!(f, "(not in the page store)")?,
        }
        write!(f, " replayed ")?;
        write_hex(f, &self.replayed)
    }
}

fn write_hex(f: &mut std::fmt::Formatter<'_>, bytes: &[u8]) -> std::fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

/// A page whose contents differ at a keyframe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PageDifference {
    /// The guest page number: its physical address over the page size.
    pub page: u32,
    pub places: Vec<Place>,
    pub bytes: Vec<Bytes>,
}

/// Where a replay's machine first differs from the recording's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MachineDifference {
    /// The step of the first keyframe that differs.
    pub step: u64,
    /// The step of the last keyframe before it that matched, or None when
    /// the replay started at boot and no keyframe had matched yet.
    pub matched: Option<u64>,
    /// Up to [`MAX_SHOWN_PAGES`] differing pages, and how many differ.
    pub pages: Vec<PageDifference>,
    pub pages_differing: usize,
    /// Registers and other named state that differ, recorded on the left.
    pub state: Vec<StateDifference>,
}

/// What comparing a replay's machine at the run's keyframes found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Compared {
    /// The steps of the keyframes compared, in order.
    pub compared: Vec<u64>,
    /// The first that differed, if one did.
    pub first: Option<MachineDifference>,
}

/// Watches a replay's machine at each keyframe of the run it replays.
#[derive(Debug)]
pub struct Watch<'a> {
    layers: &'a Layers,
    store: Option<&'a Store>,
    /// The System.map of the run's kernel, which names kernel addresses.
    system_map: Option<String>,
    /// The keyframe the replay last captured, as recording names a
    /// keyframe's parent, and memory as the replay's captures leave it.
    parent: Option<u64>,
    replayed: Memory,
    /// The recording's memory at `recorded_at`, built from the keyframes
    /// read so far, each read once.
    recorded: Memory,
    recorded_at: Option<u64>,
    /// The pages either memory has written since the two were last
    /// compared and found alike, the only ones that can differ now.
    written: Written,
    /// Pages excluded from whole-machine RAM comparison (write-only SanCov
    /// counter arena), keeping legacy recordings with stored counter pages
    /// compatible with new replays that omit them.
    excluded_pages: Option<std::ops::Range<usize>>,
    loaded: HashMap<u64, Keyframe>,
    compared: Compared,
}

/// Which pages two memories compared at a keyframe can differ on.
#[derive(Debug)]
enum Written {
    /// Any page: the two have not been compared yet, or one was rebuilt
    /// from a full keyframe since.
    Any,
    /// Only these, the pages either wrote since they were last alike.
    Pages(Vec<u32>),
}

impl Written {
    /// Notes that a memory wrote `pages`.
    fn add(&mut self, pages: &[(u32, [u8; 32])]) {
        if let Written::Pages(written) = self {
            written.extend(pages.iter().map(|(page, _)| *page));
        }
    }
}

impl<'a> Watch<'a> {
    /// A watch over a replay started from the keyframe at `start`, or from
    /// boot. Pages the recording no longer has in `store` show without
    /// their recorded bytes.
    pub fn new(
        layers: &'a Layers,
        store: Option<&'a Store>,
        system_map: Option<String>,
        start: Option<u64>,
        ram_pages: usize,
        excluded_pages: Option<std::ops::Range<usize>>,
    ) -> Result<Watch<'a>> {
        let mut watch = Watch {
            layers,
            store,
            system_map,
            parent: start,
            replayed: Memory::new(ram_pages),
            recorded: Memory::new(ram_pages),
            recorded_at: None,
            written: Written::Any,
            excluded_pages,
            loaded: HashMap::new(),
            compared: Compared::default(),
        };

        // A replay restored at a keyframe starts with that keyframe's
        // memory, which is the recording's there.
        if let Some(step) = start {
            watch.recorded_memory(step)?;
            for kf in watch.chain(step)? {
                let kf = &watch.loaded[&kf];
                watch.replayed.apply(kf.parent, &kf.pages)?;
                if let Some(ref range) = watch.excluded_pages {
                    watch.replayed.clear_range(range.clone());
                }
            }
        }
        Ok(watch)
    }

    /// Captures `machine` at the keyframe step it has reached, as recording
    /// would, and compares it with the recorded keyframe there, unless an
    /// earlier keyframe differed already. The capture changes nothing the
    /// guest can see, so the replay goes on as it would have.
    pub fn at_keyframe(&mut self, machine: &mut Machine) -> Result<()> {
        let step = machine.step();
        let mut captured = machine.keyframe(&mut HashPages, self.parent)?;
        self.replayed.apply(captured.parent, &captured.pages)?;
        if let Some(ref range) = self.excluded_pages {
            self.replayed.clear_range(range.clone());
        }
        self.parent = Some(step);
        if self.compared.first.is_some() {
            return Ok(());
        }
        self.written.add(&captured.pages);
        captured.pages.clear();

        // The recording's memory and keyframe at the same step, compared
        // where either memory wrote since the two were last alike.
        self.recorded_memory(step)?;
        let recorded = &self.loaded[&step];
        let state = recorded.state_differences(&captured)?;
        let pages = match std::mem::replace(&mut self.written, Written::Pages(Vec::new())) {
            Written::Any => self.recorded.differing(&self.replayed),
            Written::Pages(written) => self.recorded.differing_among(&self.replayed, &written),
        };
        let matched = self.compared.compared.last().copied();
        self.compared.compared.push(step);
        if pages.is_empty() && state.is_empty() {
            return Ok(());
        }

        let shown: Vec<(u32, [u8; 32])> = pages
            .iter()
            .take(MAX_SHOWN_PAGES)
            .map(|(page, recorded, _)| (*page, *recorded))
            .collect();
        let pages_differing = pages.len();
        let pages = self.describe(machine, &shown)?;
        self.compared.first = Some(MachineDifference {
            step,
            matched,
            pages,
            pages_differing,
            state,
        });
        Ok(())
    }

    /// What the watch found.
    pub fn finish(self) -> Compared {
        self.compared
    }

    /// Each page of `pages`, with the hash the recording gives it, named
    /// where the replayed machine has it, with the bytes that differ.
    fn describe(
        &self,
        machine: &Machine,
        pages: &[(u32, [u8; 32])],
    ) -> Result<Vec<PageDifference>> {
        let frames: BTreeSet<u64> = pages
            .iter()
            .map(|(page, _)| falsim_vmm::layout::RAM_BASE + *page as u64 * PAGE_SIZE as u64)
            .collect();
        let mut places: HashMap<u64, Vec<Place>> = HashMap::new();
        for (frame, place) in process_places(machine, &frames) {
            places.entry(frame).or_default().push(place);
        }

        let mut described = Vec::new();
        for (page, recorded_hash) in pages {
            let frame = falsim_vmm::layout::RAM_BASE + *page as u64 * PAGE_SIZE as u64;
            let mut replayed = vec![0u8; PAGE_SIZE];
            machine.read_physical(frame, &mut replayed)?;
            let recorded = recorded_contents(self.store, recorded_hash);
            let here = places
                .remove(&frame)
                .unwrap_or_else(|| vec![kernel_place(self.system_map.as_deref(), frame)]);
            described.push(PageDifference {
                page: *page,
                places: here,
                bytes: byte_runs(recorded.as_deref(), &replayed),
            });
        }
        Ok(described)
    }

    /// Brings `recorded` to the recording's memory at the keyframe at
    /// `step`: from the memory it holds when that is the keyframe's
    /// parent, else from the chain's full keyframe.
    fn recorded_memory(&mut self, step: u64) -> Result<()> {
        let chain = self.chain(step)?;
        let parent = self.loaded[&step].parent;
        let from = match (parent, self.recorded_at) {
            (Some(p), Some(at)) if p == at => chain.len() - 1,
            _ => {
                self.written = Written::Any;
                0
            }
        };
        for kf in &chain[from..] {
            let kf = &self.loaded[kf];
            self.recorded.apply(kf.parent, &kf.pages)?;
            if let Some(ref range) = self.excluded_pages {
                self.recorded.clear_range(range.clone());
            }
            self.written.add(&kf.pages);
        }
        self.recorded_at = Some(step);
        Ok(())
    }

    /// The steps of the chain of keyframes that rebuilds the one at
    /// `step`, full one first, each loaded once.
    fn chain(&mut self, step: u64) -> Result<Vec<u64>> {
        let mut steps = vec![step];
        let mut at = step;
        loop {
            if !self.loaded.contains_key(&at) {
                let kf = self.layers.load(at)?;
                self.loaded.insert(at, kf);
            }
            let Some(parent) = self.loaded[&at].parent else {
                break;
            };
            if parent >= at {
                bail!("the keyframe at step {at} names step {parent} as its parent");
            }
            steps.push(parent);
            at = parent;
        }
        steps.reverse();
        Ok(steps)
    }
}

/// The processes that map each of `frames`, physical page addresses, in
/// `machine`, and where: every process the kernel lists, by its page
/// table. None before the kernel has said where its tasks are.
fn process_places(machine: &Machine, frames: &BTreeSet<u64>) -> Vec<(u64, Place)> {
    let Ok(Some(layout)) = machine.task_layout() else {
        return Vec::new();
    };
    let tasks = crate::threads::Tasks::new(machine, layout);
    let Ok(processes) = tasks.processes() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for task in processes {
        let Ok(Some(page_table)) = tasks.process_page_table(task) else {
            continue;
        };
        let (Ok(pid), Ok(name)) = (tasks.tgid(task), tasks.name(task)) else {
            continue;
        };
        let Ok(mapped) = machine.mappings_in(page_table, frames) else {
            continue;
        };
        for (frame, address) in mapped {
            found.push((
                frame,
                Place::Process {
                    pid,
                    name: name.clone(),
                    address,
                },
            ));
        }
    }
    found
}

/// Where a frame no process maps is in the kernel: in its image, at the
/// symbol `system_map` has there, or elsewhere.
fn kernel_place(system_map: Option<&str>, frame: u64) -> Place {
    // A frame past the 2 GiB the kernel maps its image in is not of the image.
    let (Some(map), Some(address)) = (system_map, frame.checked_add(START_KERNEL_MAP)) else {
        return Place::Kernel;
    };
    let bound = |name: &str| crate::run::kernel_symbol_address(map, name);
    match (bound("_text"), bound("_end")) {
        (Some(start), Some(end)) if (start..end).contains(&address) => Place::KernelImage {
            address,
            symbol: crate::run::kernel_symbol(map, address),
        },
        _ => Place::Kernel,
    }
}

/// The page with this hash, when `pages` has it.
fn page_contents(pages: &dyn Pages, hash: &[u8; 32]) -> Option<Vec<u8>> {
    let mut page = vec![0u8; PAGE_SIZE];
    if *hash != ZERO_PAGE {
        pages.get(hash, &mut page).ok()?;
    }
    Some(page)
}

/// The recorded page with this hash, when the recording's store is there and
/// still has it. The zero page needs no store.
fn recorded_contents(store: Option<&Store>, hash: &[u8; 32]) -> Option<Vec<u8>> {
    match store {
        Some(store) => page_contents(&ReadPages(store), hash),
        None => (*hash == ZERO_PAGE).then(|| vec![0u8; PAGE_SIZE]),
    }
}

/// The bytes that differ between the recorded page with one hash and the
/// replayed page with another, or None when `replayed` lacks its page.
pub fn differing_bytes(
    recorded: Option<&Store>,
    recorded_hash: &[u8; 32],
    replayed: &CollectPages,
    replayed_hash: &[u8; 32],
) -> Option<Vec<Bytes>> {
    let recorded = recorded_contents(recorded, recorded_hash);
    let replayed = page_contents(replayed, replayed_hash)?;
    Some(byte_runs(recorded.as_deref(), &replayed))
}

/// The stretches of bytes that differ between a page as recorded, when
/// known, and as replayed: up to [`MAX_BYTE_RUNS`], each up to
/// [`MAX_RUN_BYTES`] long, differing bytes within [`RUN_GAP`] of each
/// other joined. Without the recorded page, the page's first bytes.
fn byte_runs(recorded: Option<&[u8]>, replayed: &[u8]) -> Vec<Bytes> {
    let Some(recorded) = recorded else {
        return vec![Bytes {
            offset: 0,
            recorded: None,
            replayed: replayed[..MAX_RUN_BYTES].to_vec(),
        }];
    };
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for i in (0..replayed.len()).filter(|&i| recorded[i] != replayed[i]) {
        match runs.last_mut() {
            Some((_, end)) if i <= *end + RUN_GAP => *end = i,
            _ => runs.push((i, i)),
        }
    }
    runs.into_iter()
        .take(MAX_BYTE_RUNS)
        .map(|(start, end)| {
            let end = (end + 1).min(start + MAX_RUN_BYTES);
            Bytes {
                offset: start,
                recorded: Some(recorded[start..end].to_vec()),
                replayed: replayed[start..end].to_vec(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    // The pieces of a machine comparison that need no VM: which pages two
    // memories disagree on, and which bytes of a page differ.
    use super::*;

    #[test]
    fn a_recorded_keyframe_cannot_allocate_past_guest_ram() {
        // Read a malformed keyframe through the replay watch, with a page
        // number that formerly requested a 128 GiB table.
        const RAM_PAGES: usize = 64;
        const STEP: u64 = 1;
        let dir =
            std::env::temp_dir().join(format!("falsim-state-page-bound-{}", std::process::id()));
        let mut keyframe = Keyframe::default();
        keyframe.step = STEP;
        keyframe.pages = vec![(u32::MAX, ZERO_PAGE)];
        crate::keyframes::save(&dir, &keyframe).unwrap();
        let layers = Layers::open(&dir, None).unwrap();
        let result = Watch::new(&layers, None, None, Some(STEP), RAM_PAGES, None);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("outside the VM's memory")
        );
    }

    #[test]
    fn memories_differ_where_a_page_hash_differs_or_one_side_has_none() {
        // Page 1 has other contents on each side, page 2 only on the left,
        // and page 3 is the same on both: pages 1 and 2 differ, page 2
        // with the zero page's hash on the right.
        const RAM_PAGES: usize = 4;
        let mut left = Memory::new(RAM_PAGES);
        left.apply(None, &[(1, [1; 32]), (2, [2; 32]), (3, [3; 32])])
            .unwrap();
        let mut right = Memory::new(RAM_PAGES);
        right.apply(None, &[(1, [9; 32]), (3, [3; 32])]).unwrap();
        assert_eq!(
            left.differing(&right),
            vec![(1, [1; 32], [9; 32]), (2, [2; 32], ZERO_PAGE)]
        );
        assert!(left.differing(&left).is_empty());
    }

    #[test]
    fn memories_that_matched_differ_only_among_the_pages_written_since() {
        // Two memories alike, then the left writes pages 5 and 7 and the
        // right pages 6 and 7, both 7 with the same contents. Among the
        // pages written, 5 and 6 differ, which is what comparing every page
        // finds; among a list without them, none do; and the list may name
        // a page twice and out of order.
        const RAM_PAGES: usize = 8;
        let mut left = Memory::new(RAM_PAGES);
        left.apply(None, &[(1, [1; 32]), (2, [2; 32])]).unwrap();
        let mut right = Memory::new(RAM_PAGES);
        right.apply(None, &[(1, [1; 32]), (2, [2; 32])]).unwrap();
        left.apply(Some(1), &[(5, [5; 32]), (7, [7; 32])]).unwrap();
        right.apply(Some(1), &[(6, [6; 32]), (7, [7; 32])]).unwrap();
        let differing = vec![(5, [5; 32], ZERO_PAGE), (6, ZERO_PAGE, [6; 32])];
        assert_eq!(left.differing_among(&right, &[7, 6, 5, 7]), differing);
        assert_eq!(left.differing(&right), differing);
        assert!(left.differing_among(&right, &[1, 2, 7]).is_empty());
    }

    #[test]
    fn a_frame_past_the_kernels_image_is_kernel_memory() {
        // The image's mapping ends 2 GiB up, so the address of a frame there
        // does not fit in 64 bits.
        let map = "ffffffff81000000 T _text\nffffffff82000000 B _end\n";
        let place = |frame| kernel_place(Some(map), frame);
        assert!(matches!(
            place(0x100_0000),
            Place::KernelImage {
                address: 0xffff_ffff_8100_0000,
                ..
            }
        ));
        assert_eq!(place(0x200_0000), Place::Kernel);
        assert_eq!(place(0x8000_0000), Place::Kernel);
    }

    #[test]
    fn a_second_capture_shows_the_bytes_that_differ() {
        // Of three captured pages only the one asked for is kept, and its
        // bytes show beside the zero page the recording has there.
        let mut differs = vec![0u8; PAGE_SIZE];
        differs[0x492] = 0x89;
        let other = vec![7u8; PAGE_SIZE];
        let hash = Store::hash_all(&[&differs])[0];
        let mut captured = CollectPages::wanting([hash]);
        let zero = vec![0u8; PAGE_SIZE];
        captured.put_all(&[&other, &differs, &zero]).unwrap();
        assert_eq!(captured.found.len(), 1);

        let store_dir =
            std::env::temp_dir().join(format!("falsim-state-differing-{}", std::process::id()));
        let store = Store::open(&store_dir).unwrap();
        let runs = differing_bytes(Some(&store), &ZERO_PAGE, &captured, &hash).unwrap();
        let lines: Vec<String> = runs.iter().map(Bytes::to_string).collect();
        assert_eq!(lines, ["at 0x492 recorded 00 replayed 89"]);
        // The zero page is known without a store.
        assert_eq!(
            differing_bytes(None, &ZERO_PAGE, &captured, &hash).unwrap(),
            runs
        );
        // A recorded page the store lost, and a replayed one never captured.
        let lost = differing_bytes(Some(&store), &[1; 32], &captured, &hash).unwrap();
        assert_eq!(lost[0].recorded, None);
        assert_eq!(
            differing_bytes(Some(&store), &ZERO_PAGE, &captured, &[1; 32]),
            None
        );
        std::fs::remove_dir_all(store_dir).unwrap();
    }

    #[test]
    fn differing_bytes_are_shown_in_runs() {
        // Bytes 0x170 to 0x177 differ, and byte 0x300: two runs, the
        // first eight bytes long. Without the recorded page, the page's
        // first bytes show as replayed.
        let recorded = vec![0u8; PAGE_SIZE];
        let mut replayed = recorded.clone();
        for b in &mut replayed[0x170..0x178] {
            *b = 0xaa;
        }
        replayed[0x300] = 1;
        let runs = byte_runs(Some(&recorded), &replayed);
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].offset, 0x170);
        assert_eq!(runs[0].replayed, vec![0xaa; 8]);
        assert_eq!(runs[0].recorded, Some(vec![0; 8]));
        assert_eq!(runs[1].offset, 0x300);
        let unknown = byte_runs(None, &replayed);
        assert_eq!(unknown[0].recorded, None);
        assert_eq!(unknown[0].replayed.len(), MAX_RUN_BYTES);
    }
}
