//! Content-addressed VM pages. SQLite owns the pack lengths and chunk
//! locations. A pack contains only concatenated zstd frames. Each writer
//! compresses before taking SQLite's write lock, then appends and syncs
//! before committing locations. A reader never follows an uncommitted tail.
#![deny(unsafe_code)]

mod catalog;
mod collect;
mod pack;
#[cfg(test)]
mod tests;

use catalog::Index;
pub use catalog::{MIGRATIONS, connect as connect_sqlite};
pub use collect::{Act, Collected, Collector};
use pack::{Layout, PackWriter};

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, bail};

pub const STORE_VERSION: u32 = 2;
pub const DATABASE: &str = "falsim.sqlite";
pub const CHUNKS: &str = "chunks";
pub type Hash = [u8; 32];

/// The name the all-zero page goes by; it is never written.
pub const ZERO_PAGE: Hash = [0; 32];

/// Whether this process makes what it writes durable.
static DURABLE: AtomicBool = AtomicBool::new(true);

/// Stops this process from syncing what it writes to the disk. Use it
/// only when no one needs the files the process writes after a crash, as
/// with the scratch home of `falsim build`, which Nix usually throws away:
/// the order in which its files reach the disk then has no effect, and
/// each sync waits on the disk. If the files stay, a power loss can leave
/// them damaged.
pub fn skip_syncs() {
    DURABLE.store(false, Ordering::Relaxed);
}

/// Whether this process syncs what it writes to the disk; see
/// [`skip_syncs`].
pub fn durable() -> bool {
    DURABLE.load(Ordering::Relaxed)
}
/// What each thread reading pages keeps between them: the compressed
/// bytes' buffer and a decompression context. A context made for each
/// page, as `zstd::bulk::decompress_to_buffer` makes one, was a good part
/// of restoring 721,100 pages.
#[derive(Default)]
struct Reading {
    compressed: Vec<u8>,
    decompressor: Option<zstd::bulk::Decompressor<'static>>,
}

/// What each thread compressing a store's new pages keeps between batches:
/// a compression context, and its share of a batch compressed, page after
/// page, with each page's length. In the static musl build on a Zen 3
/// host, a context made for each page, as `zstd::bulk::compress` makes
/// one, took 80 µs a page and most of a keyframe's 200 ms; one context
/// kept takes 18 µs.
struct Writing {
    compressor: zstd::bulk::Compressor<'static>,
    compressed: Vec<u8>,
    lens: Vec<u32>,
}

impl Writing {
    fn new() -> Result<Writing> {
        Ok(Writing {
            compressor: zstd::bulk::Compressor::new(COMPRESSION_LEVEL)?,
            compressed: Vec::new(),
            lens: Vec::new(),
        })
    }

    /// Compresses `pages`, in place of the pages it held before.
    fn compress(&mut self, pages: &[(&[u8], Hash)]) -> Result<()> {
        self.compressed.clear();
        self.lens.clear();
        for (page, _) in pages {
            // The buffer holds the worst case past the pages before,
            // which compressing needs.
            let at = self.compressed.len();
            let bound = zstd::zstd_safe::compress_bound(page.len());
            self.compressed.resize(at + bound, 0);
            let len = self
                .compressor
                .compress_to_buffer(page, &mut self.compressed[at..])?;
            self.compressed.truncate(at + len);
            self.lens.push(u32::try_from(len)?);
        }
        Ok(())
    }
}

/// The most threads that hash or compress a store's pages at once, and
/// the fewest pages worth a thread of their own, a few times what starting
/// a thread costs. In GNU hello's nixpkgs build on a Zen 3 host, a
/// keyframe compresses about 2,400 new pages, 46 ms on one thread, 12 ms
/// on four and 7 ms on eight; sixteen saved about 2 ms more, and each
/// thread is a core taken from the other machines a check runs at once.
#[cfg(not(test))]
const PAGES_PER_WRITER: usize = 64;
#[cfg(test)]
const PAGES_PER_WRITER: usize = 2;
const MAX_PAGE_WRITERS: usize = 8;

/// How many new pages are compressed before any is written. A batch's
/// compressed pages are held in memory at once, each in room for the
/// worst case, a little over 4 KiB, so a full keyframe into a store that
/// has none of a machine's pages holds 4 MiB of them at a time and not
/// the machine's memory. Batches of 4096 pages, 16 MiB, took a first run
/// of echo to 93 MiB at its peak, against 85 MiB with one page at a time;
/// 1024 still give each of MAX_PAGE_WRITERS threads 128 pages a batch.
#[cfg(not(test))]
const COMPRESS_BATCH: usize = 1024;
#[cfg(test)]
const COMPRESS_BATCH: usize = 8;

/// How many threads share `pages` pages: as many as this process may run
/// at once, up to MAX_PAGE_WRITERS, and one for each PAGES_PER_WRITER.
/// The host's count is read once, since reading it reads the process's
/// CPU set and cgroup quota from /proc.
fn writers(pages: usize) -> usize {
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let cores = *CORES.get_or_init(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    cores
        .min(MAX_PAGE_WRITERS)
        .min(pages.div_ceil(PAGES_PER_WRITER))
        .max(1)
}

/// Runs `work` on each of `parts` at once, the first on the calling
/// thread and each other on a thread of its own, and returns the error of
/// the first part, in the parts' order, that failed.
fn at_once<P: Send>(
    parts: impl IntoIterator<Item = P>,
    work: impl Fn(P) -> Result<()> + Sync,
) -> Result<()> {
    let mut parts = parts.into_iter();
    let Some(first) = parts.next() else {
        return Ok(());
    };
    let work = &work;
    std::thread::scope(|scope| {
        let others: Vec<_> = parts.map(|part| scope.spawn(move || work(part))).collect();
        let mut result = work(first);
        for other in others {
            let done = other.join().expect("a page writer panicked");
            if result.is_ok() {
                result = done;
            }
        }
        result
    })
}

thread_local! {
    static READING: std::cell::RefCell<Reading> = std::cell::RefCell::default();
}

/// Pack files roll over past this size.
#[cfg(not(test))]
const PACK_MAX: u64 = 1 << 30;
#[cfg(test)]
const PACK_MAX: u64 = 1 << 16;

/// zstd's fastest level: a keyframe is written while the guest waits.
const COMPRESSION_LEVEL: i32 = 1;

/// The bytes [`is_zero`] reads at a time: an OR over a block compiles to
/// a few vector instructions and one branch.
const ZERO_BLOCK: usize = 64;

/// Whether `data` is all zeros. A byte at a time, a 4 KiB page took
/// 0.86 µs on a Zen 4 host, 64 bytes at a time 0.08 µs. A full keyframe
/// tests every page of guest memory, 262,144 of them in 1 GiB, and
/// every keyframe each page written since the last.
pub fn is_zero(data: &[u8]) -> bool {
    let (blocks, rest) = data.as_chunks::<ZERO_BLOCK>();
    let block_is_zero = |block: &[u8; ZERO_BLOCK]| block.iter().fold(0, |or, b| or | b) == 0;
    blocks.iter().all(block_is_zero) && rest.iter().all(|b| *b == 0)
}
/// Hashes a page's key for the index's map by taking its first eight
/// bytes. The keys are BLAKE3 output, already uniform, and a store holds
/// millions of them: hashing each again with the standard hasher made
/// opening a large store take seconds.
#[derive(Default, Debug)]
pub struct PageHasher(u64);

impl Hasher for PageHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut first = [0u8; 8];
        let n = bytes.len().min(first.len());
        first[..n].copy_from_slice(&bytes[..n]);
        self.0 = u64::from_le_bytes(first);
    }

    // The length an array writes before its bytes says nothing.
    fn write_usize(&mut self, _: usize) {}

    fn finish(&self) -> u64 {
        self.0
    }
}

pub type PageHashes = BuildHasherDefault<PageHasher>;

/// A set of pages by hash, such as the ones a collection keeps.
pub type PageSet = HashSet<Hash, PageHashes>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Location {
    pack: u32,
    offset: u64,
    len: u32,
    raw: usize,
}

type Locations = HashMap<Hash, Location, PageHashes>;

pub struct Store {
    layout: Layout,
    index: Mutex<Index>,
    readers: Mutex<HashMap<u32, Arc<File>>>,
    writing: Vec<Writing>,
    _lock: LockFile,
}
/// The store's directory: its index holds every page it has, too many to
/// print.
impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("dir", &self.layout.dir)
            .finish_non_exhaustive()
    }
}

/// How much a store holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub pages: usize,
    pub stored_bytes: u64,
}

impl Store {
    /// Rebase a session's cached readers after an atomic directory rename.
    /// File descriptors and the directory lease still refer to the same inodes.
    pub fn relocate_cluster(&mut self, dir: &Path) {
        self.layout.dir = dir.join(CHUNKS);
        self.layout.packs = self.layout.dir.clone();
        self.layout.db = dir.join(DATABASE);
    }

    pub fn path(&self) -> &Path {
        &self.layout.dir
    }

    fn index(&self) -> MutexGuard<'_, Index> {
        self.index.lock().expect("chunk cache poisoned")
    }

    pub fn open(dir: &Path) -> Result<Store> {
        let layout = Layout::new(dir)?;
        let lock = layout.lock()?;
        lock.lock_shared()?;
        let index = catalog::open(&layout, true)?;
        Ok(Self::from_index(layout, lock, index))
    }

    /// Scan committed pages without applying migrations or recovering tails.
    /// Validation and dry-run GC must leave an exported snapshot untouched.
    pub fn inspect(dir: &Path) -> Result<Store> {
        if !dir.is_dir() {
            bail!("missing chunks directory {}", dir.display());
        }
        let layout = Layout::new(dir)?;
        let lock = layout.lock()?;
        lock.lock_shared()?;
        let mut conn = catalog::connect(&layout.db, "ro")?;
        let index = catalog::load(&mut conn, &layout, false)?;
        Ok(Self::from_index(layout, lock, index))
    }

    fn from_index(layout: Layout, lock: LockFile, index: Index) -> Self {
        Self {
            layout,
            index: Mutex::new(index),
            readers: Mutex::default(),
            writing: Vec::new(),
            _lock: lock,
        }
    }

    /// Refresh once before a scan that expects many misses (e.g. resolving
    /// a mix of local and ancestor pages). No per-page database round trips.
    pub fn refresh(&self) -> Result<()> {
        self.index()
            .refresh(&mut catalog::connect(&self.layout.db, "ro")?)
    }

    /// Check the current cache without a database lookup. Use after a bulk refresh.
    pub fn cached(&self, hash: &Hash) -> bool {
        *hash == ZERO_PAGE || self.index().pages.contains_key(hash)
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        *hash == ZERO_PAGE || self.location(hash).ok().flatten().is_some()
    }

    fn location(&self, hash: &Hash) -> Result<Option<Location>> {
        let mut index = self.index();
        if !index.pages.contains_key(hash) {
            index.refresh(&mut catalog::connect(&self.layout.db, "ro")?)?;
        }
        Ok(index.pages.get(hash).copied())
    }

    fn reader(&self, pack: u32) -> Result<Arc<File>> {
        let mut readers = self.readers.lock().expect("pack readers poisoned");
        let reader = match readers.entry(pack) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(Arc::new(File::open(self.layout.pack(pack))?))
            }
        };
        Ok(Arc::clone(reader))
    }

    pub fn hash(data: &[u8]) -> Hash {
        if is_zero(data) {
            return ZERO_PAGE;
        }
        *blake3::hash(data).as_bytes()
    }

    /// The hash of each of `pages`, as [`Store::hash`] names it, in order,
    /// on up to MAX_PAGE_WRITERS threads: a full keyframe hashes every
    /// page of the machine's memory.
    pub fn hash_all(pages: &[&[u8]]) -> Vec<Hash> {
        let mut hashes = vec![ZERO_PAGE; pages.len()];
        let share = pages.len().div_ceil(writers(pages.len())).max(1);
        let parts = pages.chunks(share).zip(hashes.chunks_mut(share));
        at_once(parts, |(part, out)| {
            for (page, hash) in part.iter().zip(out) {
                *hash = Self::hash(page);
            }
            Ok(())
        })
        .expect("hashing a page cannot fail");
        hashes
    }

    pub fn put(&mut self, data: &[u8]) -> Result<Hash> {
        Ok(self.put_all(&[data])?[0])
    }

    pub fn put_all(&mut self, pages: &[&[u8]]) -> Result<Vec<Hash>> {
        let hashes = Self::hash_all(pages);
        let mut fresh = Vec::new();
        {
            let index = self.index();
            let mut queued = PageSet::default();
            for (page, hash) in pages.iter().zip(&hashes) {
                if *hash != ZERO_PAGE && !index.pages.contains_key(hash) && queued.insert(*hash) {
                    fresh.push((*page, *hash));
                }
            }
        }
        let mut writing = std::mem::take(&mut self.writing);
        for batch in fresh.chunks(COMPRESS_BATCH) {
            self.put_batch(batch, &mut writing)?;
        }
        self.writing = writing;
        Ok(hashes)
    }

    /// Compresses `batch`, new pages and their hashes, on threads, one
    /// context of `writing` each, then appends the pages to the pack in
    /// order and their entries to the index.
    fn put_batch(&mut self, batch: &[(&[u8], Hash)], writing: &mut Vec<Writing>) -> Result<()> {
        let share = batch.len().div_ceil(writers(batch.len())).max(1);
        let parts = batch.len().div_ceil(share);
        while writing.len() < parts {
            writing.push(Writing::new()?);
        }
        at_once(batch.chunks(share).zip(writing.iter_mut()), |(part, w)| {
            w.compress(part)
        })?;
        self.publish(|writer, index| {
            for (part, w) in batch.chunks(share).zip(writing) {
                let mut start = 0;
                for ((page, hash), len) in part.iter().zip(&w.lens) {
                    let end = start + *len as usize;
                    if !index.contains_key(hash) {
                        writer.append(*hash, &w.compressed[start..end], page.len())?;
                    }
                    start = end;
                }
            }
            Ok(())
        })?;
        Ok(())
    }

    /// SQLite serializes concurrent appenders. Refresh under the same lock
    /// to catch pages written while we were compressing. GC takes the
    /// directory exclusively, so a cached location cannot move under us.
    fn publish(
        &self,
        append: impl FnOnce(&mut PackWriter<'_>, &Locations) -> Result<()>,
    ) -> Result<usize> {
        let mut conn = catalog::connect(&self.layout.db, "rw")?;
        let mut index = self.index();
        let entries = conn.immediate_transaction::<_, anyhow::Error, _>(|conn| {
            index.refresh(conn)?;
            let mut writer = PackWriter::resume(&self.layout, conn)?;
            append(&mut writer, &index.pages)?;
            writer.finish()
        })?;
        let count = entries.len();
        index.extend(entries);
        Ok(count)
    }

    /// Transfer compressed frames directly, in source pack order.
    pub fn copy_raw_from(&mut self, src: &Store, hashes: &[Hash]) -> Result<usize> {
        src.refresh()?;
        let mut pages = Vec::new();
        {
            let source = src.index();
            let mut seen = PageSet::default();
            for &hash in hashes {
                if hash != ZERO_PAGE && seen.insert(hash) {
                    let loc = source
                        .pages
                        .get(&hash)
                        .with_context(|| format!("missing source page {}", hex(&hash)))?;
                    pages.push((hash, *loc));
                }
            }
        }
        pages.sort_unstable_by_key(|(_, loc)| (loc.pack, loc.offset));
        let mut copied = 0;
        let mut bytes = Vec::new();
        for batch in pages.chunks(16384) {
            copied += self.publish(|writer, index| {
                for &(hash, loc) in batch {
                    if !index.contains_key(&hash) {
                        bytes.resize(loc.len as usize, 0);
                        src.reader(loc.pack)?
                            .read_exact_at(&mut bytes, loc.offset)?;
                        writer.append(hash, &bytes, loc.raw)?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(copied)
    }
    /// Reads a page back into `out`, which must be the page's size.
    pub fn get(&self, hash: &Hash, out: &mut [u8]) -> Result<()> {
        if *hash == ZERO_PAGE {
            out.fill(0);
            return Ok(());
        }
        let loc = self
            .location(hash)?
            .with_context(|| format!("page {} is not in the store", hex(hash)))?;
        if loc.raw != out.len() {
            bail!(
                "page {} is {} bytes, expected {}",
                hex(hash),
                loc.raw,
                out.len()
            );
        }
        let reader = self.reader(loc.pack)?;
        let n = READING.with_borrow_mut(|reading| -> Result<usize> {
            reading.compressed.resize(loc.len as usize, 0);
            reader.read_exact_at(&mut reading.compressed, loc.offset)?;
            let decompressor = match &mut reading.decompressor {
                Some(decompressor) => decompressor,
                None => reading
                    .decompressor
                    .insert(zstd::bulk::Decompressor::new()?),
            };
            decompressor
                .decompress_to_buffer(&reading.compressed, out)
                .with_context(|| {
                    format!(
                        "page {} in the store is damaged: compressed frame could not be decoded",
                        hex(hash)
                    )
                })
        })?;
        if n != out.len() {
            bail!("page {} is {n} bytes, expected {}", hex(hash), out.len());
        }

        // A page is named by its hash, so one whose bytes hash to anything
        // else, from a damaged pack or index, is refused rather than
        // restored into a machine as if it were the page.
        if Self::hash(out) != *hash {
            bail!(
                "page {} in the store is damaged: its bytes are another page's",
                hex(hash)
            );
        }
        Ok(())
    }

    /// Every published batch is durable already. Synchronize the directory
    /// for callers that will publish the store under a new name.
    pub fn sync(&self) -> Result<()> {
        if durable() {
            File::open(&self.layout.packs)?.sync_all()?;
        }
        Ok(())
    }

    pub fn stats(&self) -> Stats {
        let _ = self.refresh();
        let index = self.index();
        Stats {
            pages: index.pages.len(),
            stored_bytes: index.pages.values().map(|loc| u64::from(loc.len)).sum(),
        }
    }
}
/// A file opened to lock it. Dropping it gives up the lock for every copy
/// of the open file: a child that another thread spawns has one until it
/// starts its program, and closing this one alone would leave the lock held.
#[derive(Debug)]
pub struct LockFile(File);

impl From<File> for LockFile {
    fn from(file: File) -> LockFile {
        LockFile(file)
    }
}

impl std::ops::Deref for LockFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Opens the lock file at `path`, creating it if there is none, for
/// reading and writing. Linux's NFS client emulates flock(2) with POSIX
/// byte-range locks, which take a shared lock only on a file open for
/// reading and an exclusive one only on a file open for writing: a lock
/// file opened write-only, as `File::create` opens it, refuses a shared
/// lock there with EBADF.
pub fn open_lock(path: &Path) -> std::io::Result<LockFile> {
    open_inherited_lock(path).map(LockFile)
}

/// Like [`open_lock`], for a lock a child is to go on holding: it lasts
/// until every process that has a copy of the open file has closed it.
pub fn open_inherited_lock(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}
pub fn hex(hash: &Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
