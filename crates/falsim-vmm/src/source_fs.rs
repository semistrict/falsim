//! Immutable VirtioFS trees. An inode number indexes a bucket of 64 inodes.
//! A checkpoint names one root, regardless of the number of files or forks.
//! A write publishes its content, affected buckets and root in one transaction.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, ensure};
use bincode::Options;
use falsim_store::{Hash, source::Objects};
use rustix::fs::{self as at, OFlags};
use serde::{Deserialize, Serialize};

const BUCKET: u64 = 64;
const BLOCK: usize = 64 << 10;
const EXTENT_PAGE: usize = 4 * BLOCK;
const MAX_FILE: usize = i64::MAX as usize;
const MAX_INODES: u64 = 1_000_000;
const ROOT: u64 = 1;
const DIR: u32 = 0o040000;
const REG: u32 = 0o100000;
const LINK: u32 = 0o120000;

// A device owns its SQLite statement cache. Snapshots and worker configs
// carry hashes only. Cloning a config never shares a connection with a fork.
#[derive(Debug, Default)]
struct RequestStore(Mutex<Option<Device>>);

#[derive(Debug)]
struct Device {
    store: Objects,
    bucket: BucketCache,
}

impl Clone for RequestStore {
    fn clone(&self) -> Self {
        Self::default()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceConfig {
    pub(crate) database: PathBuf,
    pub root: Hash,
    // Replay can only use the immutable input root. A live session gets a
    // private pointer to its copy so first reads survive guest restarts.
    inputs: Hash,
    pub branch: Option<i64>,
    #[serde(skip)]
    owner: Option<Arc<Branch>>,
    #[serde(skip)]
    requests: RequestStore,
}

#[derive(Debug)]
struct Branch {
    database: PathBuf,
    id: i64,
    pid: u32,
}

impl Drop for Branch {
    fn drop(&mut self) {
        if self.pid == std::process::id()
            && let Ok(mut store) = Objects::open(&self.database, true)
        {
            let _ = store.release(self.id);
        }
    }
}

fn stamp(meta: &fs::Metadata) -> Hash {
    let mut key = blake3::Hasher::new_derive_key("falsim source stat cache v1");
    for value in [
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime() as u64,
        meta.mtime_nsec() as u64,
        meta.ctime() as u64,
        meta.ctime_nsec() as u64,
    ] {
        key.update(&value.to_le_bytes());
    }
    *key.finalize().as_bytes()
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct Root {
    bindings: Hash,
    next: u64,
    buckets: BTreeMap<u64, Hash>,
}

type Bucket = BTreeMap<u64, Inode>;

// Keep one decoded bucket for the current device. A hash mismatch after
// rewind or a sibling edit always reloads from the selected tree.
#[derive(Debug, Default)]
struct BucketCache(Option<(Hash, Bucket)>);

impl BucketCache {
    fn inode(&mut self, root: &Root, store: &mut Objects, id: u64) -> Result<Inode> {
        let key = root
            .buckets
            .get(&(id / BUCKET))
            .context("missing inode bucket")?;
        if let Some((cached, bucket)) = &self.0
            && key == cached
        {
            return bucket.get(&id).cloned().context("missing inode");
        }
        let bytes = store.get(key)?.context("missing inode bucket")?;
        let mut bucket: Bucket = decode(&bytes)?;
        if bytes.len() > 2 << 20 {
            return bucket.remove(&id).context("missing inode");
        }
        let inode = bucket.get(&id).cloned().context("missing inode")?;
        self.0 = Some((*key, bucket));
        Ok(inode)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Inode {
    origin: Option<Origin>,
    mount: u64,
    read_only: bool,
    mode: u32,
    uid: u32,
    gid: u32,
    data: Data,
}

// Input numbers are independent of guest allocations. A guest can rename
// a directory or create files before discovering another host inode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Origin {
    input: u64,
    relative: String,
    // Only the input tree holds the stat fingerprint of a captured file.
    captured: Option<Hash>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Directory {
    entries: BTreeMap<String, u64>,
    // Negative lookups in the input tree, guest removals in the live tree.
    missing: BTreeSet<String>,
    // READDIR observes names and types, never the contents of child directories.
    listing: Listing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Data {
    Directory(Directory),
    File(FileData),
    Link(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Extent {
    hash: Hash,
    // A split can keep either side of an old object without copying it.
    size: usize,
    skip: usize,
    len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
struct FileData {
    len: usize,
    // Unwritten bytes below this boundary come from the original input.
    // Shrinking it is irreversible, even if the guest later extends the file.
    base: usize,
    observed: bool,
    // Sparse index of immutable extent pages. A request only decodes the
    // pages it overlaps, even when the file has a multi-terabyte tail.
    pages: BTreeMap<usize, Hash>,
    #[serde(skip)]
    extents: BTreeMap<usize, Extent>,
}

impl FileData {
    fn fetch(&mut self, store: &mut Objects, start: usize, end: usize) -> Result<()> {
        self.extents.clear();
        for (&page, hash) in self
            .pages
            .range(start / EXTENT_PAGE..end.div_ceil(EXTENT_PAGE))
        {
            let entries: BTreeMap<usize, Extent> = load(store, hash)?;
            ensure!(
                !entries.is_empty()
                    && entries.iter().all(|(&at, e)| {
                        at / EXTENT_PAGE == page && e.len <= EXTENT_PAGE - at % EXTENT_PAGE
                    }),
                "invalid VirtioFS extent page"
            );
            self.extents.extend(entries);
        }
        self.validate()
    }

    fn stage(&mut self, batch: &mut Vec<(Hash, Vec<u8>)>) -> Result<()> {
        while let Some((&at, _)) = self.extents.first_key_value() {
            let page = at / EXTENT_PAGE;
            let suffix = self.extents.split_off(&((page + 1) * EXTENT_PAGE));
            self.pages.insert(page, object(&self.extents, batch)?);
            self.extents = suffix;
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.base <= self.len && self.len <= MAX_FILE,
            "invalid VirtioFS length"
        );
        let mut end = 0;
        for (&start, e) in &self.extents {
            ensure!(
                start >= end
                    && start <= self.len
                    && e.len != 0
                    && e.len <= self.len - start
                    && e.size <= BLOCK
                    && e.skip <= e.size
                    && e.len <= e.size - e.skip,
                "invalid VirtioFS extent"
            );
            end = start + e.len;
        }
        Ok(())
    }

    fn split(&mut self, pos: usize) {
        if let Some((&start, left)) = self.extents.range_mut(..pos).next_back()
            && start + left.len > pos
        {
            let mut right = left.clone();
            left.len = pos - start;
            right.skip += left.len;
            right.len -= left.len;
            self.extents.insert(pos, right);
        }
    }

    fn truncate(&mut self, len: usize) {
        self.split(len);
        self.extents.split_off(&len);
        self.pages.split_off(&(len / EXTENT_PAGE));
        self.base = self.base.min(len);
        self.len = len;
        self.observed = true;
    }

    fn write(&mut self, start: usize, data: &[u8], batch: &mut Vec<(Hash, Vec<u8>)>) {
        let end = start + data.len();
        self.split(start);
        self.split(end);
        let mut suffix = self.extents.split_off(&end);
        self.extents.split_off(&start);
        self.extents.append(&mut suffix);
        let mut at = start;
        while at < end {
            let n = (end - at).min(BLOCK).min(EXTENT_PAGE - at % EXTENT_PAGE);
            let bytes = &data[at - start..at - start + n];
            let hash = *blake3::hash(bytes).as_bytes();
            self.extents.insert(
                at,
                Extent {
                    hash,
                    size: bytes.len(),
                    skip: 0,
                    len: bytes.len(),
                },
            );
            batch.push((hash, bytes.to_vec()));
            at += n;
        }
        self.len = self.len.max(end);
        self.observed = true;
    }

    // Fill bytes already present in this tree and report exactly the
    // remaining spans that need an underlying input. Sparse tails stay zero.
    fn fill(
        &self,
        store: &mut Objects,
        start: usize,
        out: &mut [u8],
    ) -> Result<Vec<std::ops::Range<usize>>> {
        self.validate()?;
        let end = start + out.len();
        ensure!(end <= self.len, "read past VirtioFS file");
        let mut gaps = Vec::new();
        let mut pos = start;
        let first = self
            .extents
            .range(..=start)
            .next_back()
            .map_or(start, |(&k, _)| k);
        for (&at, extent) in self.extents.range(first..end) {
            let a = start.max(at);
            let b = end.min(at + extent.len);
            if a >= b {
                continue;
            }
            if pos < a.min(self.base) {
                gaps.push(pos..a.min(self.base));
            }
            let bytes = bytes(store, extent.hash, extent.size as u64)?;
            let skip = extent.skip + (a - at);
            out[a - start..b - start].copy_from_slice(&bytes[skip..skip + b - a]);
            pos = b;
        }
        if pos < end.min(self.base) {
            gaps.push(pos..end.min(self.base));
        }
        Ok(gaps)
    }
}

fn object<T: Serialize>(value: &T, batch: &mut Vec<(Hash, Vec<u8>)>) -> Result<Hash> {
    let bytes = bincode::serialize(value)?;
    ensure!(bytes.len() <= 64 << 20, "oversized VirtioFS metadata");
    let hash = *blake3::hash(&bytes).as_bytes();
    batch.push((hash, bytes));
    Ok(hash)
}

fn load<T: serde::de::DeserializeOwned>(store: &mut Objects, key: &Hash) -> Result<T> {
    let bytes = store.get(key)?.context("missing VirtioFS metadata")?;
    decode(&bytes)
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(bytes.len() as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)?)
}

fn bytes(store: &mut Objects, hash: Hash, len: u64) -> Result<Vec<u8>> {
    let data = store
        .get(&hash)?
        .context("missing recorded VirtioFS content")?;
    ensure!(data.len() as u64 == len, "incorrect source block length");
    Ok(data)
}

// Walk from / with one descriptor per step. A host rename must never
// redirect a deferred read through a new symlink, including in a parent.
fn open_file(path: &Path) -> Result<fs::File> {
    ensure!(path.is_absolute(), "invalid source path");
    let mut file = fs::File::open("/")?;
    let mut parts = path.components().skip(1).peekable();
    while let Some(part) = parts.next() {
        let std::path::Component::Normal(name) = part else {
            anyhow::bail!("invalid source component");
        };
        let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        if parts.peek().is_some() {
            flags |= OFlags::DIRECTORY;
        }
        file = at::openat(&file, name, flags, at::Mode::empty())?.into();
    }
    Ok(file)
}

// mode_t is 16 bits on macOS and 32 bits on Linux.
fn host_mode(mode: impl Into<u32>) -> u32 {
    mode.into()
}

fn child_stat(parent: &fs::File, name: &str) -> Result<Option<at::Stat>> {
    match at::statat(parent, name, at::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

type Names = BTreeMap<String, u32>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Listing {
    pages: Vec<NamePage>,
    eof: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NamePage {
    last: String,
    end: usize,
    hash: Hash,
}

impl Listing {
    fn last(&self) -> &str {
        self.pages.last().map_or("", |p| &p.last)
    }

    fn count(&self) -> usize {
        self.pages.last().map_or(0, |p| p.end)
    }

    fn kind(&self, store: &mut Objects, name: &str) -> Result<Option<u32>> {
        let index = self.pages.partition_point(|p| p.last.as_str() < name);
        let Some(page) = self.pages.get(index) else {
            return Ok(None);
        };
        let entries: Names = load(store, &page.hash)?;
        Ok(entries.get(name).copied())
    }

    fn matches(&self, store: &mut Objects, path: &Path) -> Result<bool> {
        let mut after = "";
        for page in &self.pages {
            let expected: Names = load(store, &page.hash)?;
            let actual = host_page(path, after, expected.len(), &BTreeSet::new())?;
            if actual != expected {
                return Ok(false);
            }
            after = &page.last;
        }
        Ok(!self.eof || host_page(path, after, 1, &BTreeSet::new())?.is_empty())
    }
}

// Retain just the lexically first candidates that can fit this reply. A
// directory scan never opens child files or builds an unbounded sort buffer.
fn host_page(path: &Path, after: &str, limit: usize, missing: &BTreeSet<String>) -> Result<Names> {
    let file = open_file(path)?;
    let mut entries = BTreeMap::new();
    for item in at::Dir::read_from(&file)? {
        let item = item?;
        let name = item.file_name().to_str().context("non-UTF-8 source name")?;
        if matches!(name, "." | ".." | ".falsim") {
            continue;
        }
        ensure!(
            valid_name(name) && entries.len() < MAX_INODES as usize,
            "invalid source directory"
        );
        if name <= after
            || missing.contains(name)
            || (entries.len() == limit
                && entries
                    .last_key_value()
                    .is_some_and(|(last, _): (&String, &u32)| name > last.as_str()))
        {
            continue;
        }
        let kind = match item.file_type() {
            at::FileType::Directory => DIR,
            at::FileType::RegularFile => REG,
            at::FileType::Symlink => LINK,
            _ => {
                let Some(meta) = child_stat(&file, name)? else {
                    continue;
                };
                host_mode(meta.st_mode) & 0o170000
            }
        };
        entries.insert(name.to_owned(), kind >> 12);
        if entries.len() > limit {
            entries.pop_last();
        }
    }
    Ok(entries)
}

fn input_data(len: u64, observed: bool) -> Result<Data> {
    ensure!(
        len <= MAX_FILE as u64,
        "source file exceeds maximum signed offset"
    );
    Ok(Data::File(FileData {
        len: len as usize,
        base: len as usize,
        observed,
        ..FileData::default()
    }))
}

impl SourceConfig {
    pub fn prepare(
        database: PathBuf,
        mounts: &[(PathBuf, bool)],
        uid: u32,
        gid: u32,
    ) -> Result<Self> {
        let mut objects = Objects::open(&database, true)?;
        let mut tree = Bucket::new();
        let mut paths = Vec::new();
        let mut entries = BTreeMap::new();
        let mut bindings = blake3::Hasher::new();
        for (index, (path, ro)) in mounts.iter().enumerate() {
            let meta =
                fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
            ensure!(
                meta.is_dir() || meta.is_file(),
                "source mount must be a file or directory"
            );
            let path = path.canonicalize()?;
            let id = index as u64 + 3;
            ensure!(id < MAX_INODES, "too many source mounts");
            bindings.update(blake3::hash(path.as_os_str().as_bytes()).as_bytes());
            paths.push((id, path.as_os_str().as_bytes().to_vec()));
            entries.insert(format!("src{index}"), id);
            tree.insert(
                id,
                Inode {
                    origin: Some(Origin {
                        input: id,
                        relative: String::new(),
                        captured: None,
                    }),
                    mount: index as u64 + 1,
                    read_only: *ro,
                    mode: meta.mode() & if *ro { 0o170555 } else { 0o170777 },
                    uid,
                    gid,
                    data: if meta.is_dir() {
                        Data::Directory(Directory::default())
                    } else {
                        input_data(meta.len(), false)?
                    },
                },
            );
        }
        let mut root = Root {
            bindings: *bindings.finalize().as_bytes(),
            next: tree.len() as u64 + 3,
            ..Root::default()
        };
        tree.insert(
            ROOT,
            Inode {
                origin: None,
                mount: 0,
                read_only: true,
                mode: DIR | 0o755,
                uid: 0,
                gid: 0,
                data: Data::Directory(Directory {
                    entries,
                    ..Directory::default()
                }),
            },
        );
        let mut batch = Vec::new();
        let root = root.stage(&mut objects, tree, &mut batch)?;
        objects.put(&batch)?;
        objects.register(&root, &paths)?;
        let mut config = Self::recorded(database, root);
        config.start_branch()?;
        Ok(config)
    }

    pub fn recorded(database: PathBuf, root: Hash) -> Self {
        Self {
            database,
            root,
            inputs: root,
            branch: None,
            owner: None,
            requests: RequestStore::default(),
        }
    }

    pub fn with_inputs(mut self, inputs: Hash) -> Self {
        self.inputs = inputs;
        self
    }

    pub fn start_branch(&mut self) -> Result<()> {
        let id = Objects::open(&self.database, true)?.branch(&self.inputs)?;
        self.owner = Some(Arc::new(Branch {
            database: self.database.clone(),
            id,
            pid: std::process::id(),
        }));
        self.branch = Some(id);
        Ok(())
    }

    pub fn inputs(&self) -> Result<Hash> {
        match self.branch {
            Some(id) => Objects::open(&self.database, false)?.head(id),
            None => Ok(self.inputs),
        }
    }

    /// Only cached setup selection checks host freshness. Explicit restore
    /// and replay use the saved observations even if the checkout is gone.
    pub fn matches_snapshot(&self, boot: Hash, inputs: Hash) -> Result<bool> {
        let mut store = Objects::open(&self.database, false)?;
        let new: Root = load(&mut store, &self.root)?;
        let saved: Root = load(&mut store, &inputs)?;
        let old: Root = load(&mut store, &boot)?;
        if new.bindings != old.bindings || old.next != new.next {
            return Ok(false);
        }
        for key in saved.buckets.values() {
            let nodes: Bucket = load(&mut store, key)?;
            for (id, node) in nodes {
                if id == ROOT {
                    continue;
                }
                let origin = node.origin.as_ref().context("missing input origin")?;
                let path = self.input_path(&mut store, &node)?;
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    return Ok(false);
                };
                let mode = meta.mode() & if node.read_only { 0o170555 } else { 0o170777 };
                if mode != node.mode {
                    return Ok(false);
                }
                match node.data {
                    Data::Directory(dir) => {
                        if !dir.listing.matches(&mut store, &path)? {
                            return Ok(false);
                        }
                        if !dir.missing.is_empty() {
                            let parent = open_file(&path)?;
                            for name in dir.missing {
                                if child_stat(&parent, &name)?.is_some() {
                                    return Ok(false);
                                }
                            }
                        }
                    }
                    Data::File(file)
                        if (file.observed && file.len as u64 != meta.len())
                            || origin.captured.is_some_and(|old| old != stamp(&meta)) =>
                    {
                        return Ok(false);
                    }
                    Data::Link(link) if fs::read_link(path)?.as_os_str().as_bytes() != link => {
                        return Ok(false);
                    }
                    _ => {}
                }
            }
        }
        Ok(true)
    }

    fn input_path(&self, store: &mut Objects, node: &Inode) -> Result<PathBuf> {
        let origin = node.origin.as_ref().context("missing input origin")?;
        ensure!(
            valid_relative(&origin.relative),
            "invalid VirtioFS source path"
        );
        let path = store
            .path(&self.root, node.mount + 2)?
            .context("uncaptured VirtioFS input requires the original local entry store")?;
        let mut path = PathBuf::from(std::ffi::OsString::from_vec(path));
        if !origin.relative.is_empty() {
            path.push(&origin.relative);
        }
        Ok(path)
    }

    fn input_root(&self, store: &mut Objects) -> Result<(Hash, Root)> {
        let key = match self.branch {
            Some(branch) => store.head(branch)?,
            None => self.inputs,
        };
        Ok((key, load(store, &key)?))
    }

    // A lookup only observes this name. In particular, an ENOENT for one
    // child never freezes the rest of the directory.
    fn discover(
        &self,
        store: &mut Objects,
        current: &mut Hash,
        parent: u64,
        name: &str,
    ) -> Result<()> {
        if name == ".falsim" {
            return Ok(());
        }
        let mut live: Root = load(store, current)?;
        if parent >= live.next {
            return Ok(());
        }
        let mut dir = live.inode(store, parent)?;
        let (Some(origin), Data::Directory(local)) = (&dir.origin, &mut dir.data) else {
            return Ok(());
        };
        if local.entries.contains_key(name) || local.missing.contains(name) {
            return Ok(());
        }
        let (key, mut inputs) = self.input_root(store)?;
        let mut source = inputs.inode(store, origin.input)?;
        let Data::Directory(saved) = &source.data else {
            anyhow::bail!("invalid source directory")
        };
        let mut batch = Vec::new();
        let mut advance = None;
        let mut node = if let Some(id) = saved.entries.get(name) {
            inputs.inode(store, *id)?
        } else {
            let listed = saved.listing.kind(store, name)?;
            if saved.missing.contains(name)
                || (listed.is_none() && (saved.listing.eof || name <= saved.listing.last()))
            {
                return Ok(());
            }
            let branch = self
                .branch
                .context("uncaptured VirtioFS input during replay")?;
            let path = self.input_path(store, &source)?;
            let fd = open_file(&path)
                .with_context(|| format!("opening source directory {}", path.display()))?;
            let Data::Directory(saved) = &mut source.data else {
                unreachable!()
            };
            let Some(meta) = child_stat(&fd, name)? else {
                ensure!(
                    listed.is_none(),
                    "previously listed source disappeared: {name}"
                );
                saved.missing.insert(name.to_owned());
                let next =
                    inputs.stage(store, BTreeMap::from([(origin.input, source)]), &mut batch)?;
                store.publish(&batch, Some((branch, key, next)))?;
                return Ok(());
            };
            let relative = if origin.relative.is_empty() {
                name.to_owned()
            } else {
                format!("{}/{name}", origin.relative)
            };
            ensure!(
                valid_relative(&relative) && inputs.next < MAX_INODES,
                "source tree exceeds VirtioFS limits"
            );
            let mode = host_mode(meta.st_mode) & if source.read_only { 0o170555 } else { 0o170777 };
            ensure!(
                listed.is_none_or(|kind| kind == mode >> 12),
                "previously listed source changed type: {name}"
            );
            let data = match mode & 0o170000 {
                DIR => Data::Directory(Directory::default()),
                REG => input_data(meta.st_size as u64, true)?,
                LINK => {
                    let link = at::readlinkat(&fd, name, Vec::new())?.into_bytes();
                    ensure!(link.len() <= 4095, "source symlink too long");
                    Data::Link(link)
                }
                _ => anyhow::bail!(
                    "unsupported source file type at {}",
                    path.join(name).display()
                ),
            };
            let id = inputs.next;
            inputs.next += 1;
            let child = Inode {
                origin: Some(Origin {
                    input: id,
                    relative,
                    captured: None,
                }),
                mode,
                data,
                mount: source.mount,
                read_only: source.read_only,
                uid: source.uid,
                gid: source.gid,
            };
            saved.entries.insert(name.to_owned(), id);
            let next = inputs.stage(
                store,
                BTreeMap::from([(origin.input, source), (id, child.clone())]),
                &mut batch,
            )?;
            advance = Some((branch, key, next));
            child
        };
        // Replay may already know future reads. Reveal only the metadata
        // returned by this lookup, so intermediate machine roots match.
        match &node.data {
            Data::File(file) => {
                node.data = input_data(file.len as u64, true)?;
                node.origin
                    .as_mut()
                    .context("missing input origin")?
                    .captured = None;
            }
            Data::Directory(_) => node.data = Data::Directory(Directory::default()),
            _ => {}
        }
        ensure!(
            live.next < MAX_INODES,
            "source tree exceeds VirtioFS limits"
        );
        let id = live.next;
        live.next += 1;
        local.entries.insert(name.to_owned(), id);
        let next = live.stage(
            store,
            BTreeMap::from([(parent, dir), (id, node)]),
            &mut batch,
        )?;
        store.publish(&batch, advance)?;
        *current = next;
        Ok(())
    }

    // Offsets count recorded slots, including unlinked names. Guest-created
    // entries use the inode as a cookie so removing a preceding entry never
    // shifts a later name behind the cursor.
    fn listing(
        &self,
        store: &mut Objects,
        root: &Root,
        inode: &Inode,
        offset: usize,
        size: usize,
    ) -> Result<Vec<u8>> {
        const LOCAL: usize = 1 << 62;
        let Data::Directory(local) = &inode.data else {
            anyhow::bail!("expected directory")
        };
        let mut reply = Vec::new();
        if size < 32 {
            return Ok(reply);
        }
        let mut listing = Listing::default();
        if let Some(origin) = &inode.origin {
            let (key, mut inputs) = self.input_root(store)?;
            let mut source = inputs.inode(store, origin.input)?;
            let Data::Directory(saved) = &source.data else {
                anyhow::bail!("invalid source directory")
            };
            listing = saved.listing.clone();
            let first = listing.pages.partition_point(|page| page.end <= offset);
            let mut pos = if first == 0 {
                0
            } else {
                listing.pages[first - 1].end
            };
            for page in &listing.pages[first..] {
                let entries: Names = load(store, &page.hash)?;
                for (name, kind) in entries {
                    pos += 1;
                    if pos <= offset || local.missing.contains(&name) {
                        continue;
                    }
                    if !append_entry(&mut reply, size, pos, &name, (local, root), store, kind)? {
                        return Ok(reply);
                    }
                }
            }
            if !listing.eof && offset <= listing.count() && size - reply.len() >= 32 {
                let branch = self
                    .branch
                    .context("uncaptured VirtioFS listing during replay")?;
                let limit = (size - reply.len()) / 32 + 1;
                let mut candidates = host_page(
                    &self.input_path(store, &source)?,
                    listing.last(),
                    limit,
                    &saved.missing,
                )?;
                for (name, id) in saved.entries.range::<str, _>((
                    std::ops::Bound::Excluded(listing.last()),
                    std::ops::Bound::Unbounded,
                )) {
                    if candidates.len() >= limit
                        && candidates
                            .last_key_value()
                            .is_some_and(|(last, _)| name > last)
                    {
                        break;
                    }
                    candidates.insert(name.clone(), inputs.inode(store, *id)?.mode >> 12);
                    if candidates.len() > limit {
                        candidates.pop_last();
                    }
                }
                let mut batch = Vec::new();
                let mut page = Names::new();
                let mut eof = candidates.len() < limit;
                for (name, kind) in candidates {
                    if !local.missing.contains(&name)
                        && !append_entry(
                            &mut reply,
                            size,
                            pos + 1,
                            &name,
                            (local, root),
                            store,
                            kind,
                        )?
                    {
                        eof = false;
                        break;
                    }
                    pos += 1;
                    page.insert(name, kind);
                }
                ensure!(pos <= MAX_INODES as usize, "source directory too large");
                if let Some((last, _)) = page.last_key_value() {
                    listing.pages.push(NamePage {
                        last: last.clone(),
                        end: pos,
                        hash: object(&page, &mut batch)?,
                    });
                }
                listing.eof = eof;
                let Data::Directory(saved) = &mut source.data else {
                    unreachable!()
                };
                saved.listing = listing.clone();
                let next =
                    inputs.stage(store, BTreeMap::from([(origin.input, source)]), &mut batch)?;
                store.publish(&batch, Some((branch, key, next)))?;
            }
            if !listing.eof {
                return Ok(reply);
            }
        }
        let mut added = BTreeMap::new();
        for (name, id) in &local.entries {
            let cookie = LOCAL + *id as usize;
            if cookie > offset && listing.kind(store, name)?.is_none() {
                added.insert(cookie, name);
            }
        }
        for (cookie, name) in added {
            if !append_entry(&mut reply, size, cookie, name, (local, root), store, 0)? {
                break;
            }
        }
        Ok(reply)
    }

    // Linux uses the size reported by LOOKUP to bound cached reads. Remember
    // the first size we actually report, even if the guest only calls stat.
    // Replay must answer the same query without consulting the host.
    fn observe(&self, store: &mut Objects, inode: &mut Inode) -> Result<()> {
        let (Some(origin), Data::File(file)) = (&inode.origin, &mut inode.data) else {
            return Ok(());
        };
        if file.observed {
            return Ok(());
        }
        let (key, mut root) = self.input_root(store)?;
        let mut input = root.inode(store, origin.input)?;
        let Data::File(saved) = &input.data else {
            anyhow::bail!("invalid source input")
        };
        let len = if saved.observed {
            saved.len
        } else {
            let branch = self
                .branch
                .context("uncaptured VirtioFS metadata during replay")?;
            let path = self.input_path(store, &input)?;
            let meta = fs::symlink_metadata(&path)?;
            ensure!(
                meta.is_file(),
                "expected regular file at {}",
                path.display()
            );
            input.data = input_data(meta.len(), true)?;
            let mut batch = Vec::new();
            let next = root.stage(store, BTreeMap::from([(origin.input, input)]), &mut batch)?;
            store.publish(&batch, Some((branch, key, next)))?;
            meta.len() as usize
        };
        file.len = len;
        file.base = len;
        file.observed = true;
        Ok(())
    }

    fn read(
        &self,
        store: &mut Objects,
        node: &Inode,
        offset: usize,
        size: usize,
    ) -> Result<Vec<u8>> {
        let Data::File(live) = &node.data else {
            anyhow::bail!("expected regular file")
        };
        if offset >= live.len || size == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0; size.min(live.len - offset)];
        let mut live = live.clone();
        live.fetch(store, offset, offset + out.len())?;
        let original = live.fill(store, offset, &mut out)?;
        if original.is_empty() {
            return Ok(out);
        }
        let id = node.origin.as_ref().context("missing input origin")?.input;
        let (key, mut root) = self.input_root(store)?;
        let mut input = root.inode(store, id)?;
        let Data::File(saved) = &mut input.data else {
            anyhow::bail!("invalid source input")
        };
        saved.fetch(store, offset, offset + out.len())?;
        let mut gaps = Vec::new();
        for span in original {
            gaps.extend(saved.fill(
                store,
                span.start,
                &mut out[span.start - offset..span.end - offset],
            )?);
        }
        if gaps.is_empty() {
            return Ok(out);
        }

        let branch = self
            .branch
            .context("uncaptured VirtioFS input during replay")?;
        let path = self.input_path(store, &input)?;
        let host = open_file(&path)
            .with_context(|| format!("opening mounted source {}", path.display()))?;
        let meta = host.metadata()?;
        ensure!(
            meta.is_file(),
            "expected regular source file at {}",
            path.display()
        );
        let Data::File(saved) = &mut input.data else {
            unreachable!()
        };
        let mut batch = Vec::new();
        for span in gaps {
            let bytes = &mut out[span.start - offset..span.end - offset];
            host.read_exact_at(bytes, span.start as u64)
                .with_context(|| {
                    format!(
                        "reading mounted source {} at {}",
                        path.display(),
                        span.start
                    )
                })?;
            saved.write(span.start, bytes, &mut batch);
        }
        let fingerprint = stamp(&meta);
        ensure!(
            stamp(&host.metadata()?) == fingerprint,
            "source changed during read: {}",
            path.display()
        );
        let origin = input.origin.as_mut().context("missing input origin")?;
        // A snapshot that spans multiple host revisions is valid for replay,
        // but cannot be reused as a fresh setup for one checkout revision.
        if let Some(old) = origin.captured
            && old != fingerprint
        {
            origin.captured = Some([0; 32]);
        } else {
            origin.captured = Some(fingerprint);
        }
        let next = root.stage(store, BTreeMap::from([(id, input)]), &mut batch)?;
        store.publish(&batch, Some((branch, key, next)))?;
        Ok(out)
    }

    /// Validate object names and the inode graph before restore or collection.
    /// Exports copy the reachable objects into the snapshot's own database.
    pub fn visit(
        &self,
        roots: &BTreeSet<Hash>,
        read_only: &[bool],
        mut emit: impl FnMut(Hash, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let mut src = Objects::open(&self.database, false)?;
        let mut seen = BTreeSet::new();
        let mut lengths = BTreeMap::new();
        ensure!(!read_only.is_empty(), "missing VirtioFS mount targets");
        let mut all = roots.clone();
        all.insert(self.inputs);
        all.remove(&self.root);
        for key in std::iter::once(&self.root).chain(&all) {
            let root: Root = load(&mut src, key)?;
            ensure!(
                (4..=MAX_INODES).contains(&root.next),
                "invalid VirtioFS inode count"
            );
            let mut keys = vec![*key];
            let mut count = 0;
            let mut parents = vec![0; root.next as usize];
            let mut mounts = vec![0; root.next as usize];
            for (&num, bucket_key) in &root.buckets {
                let bucket: Bucket = load(&mut src, bucket_key)?;
                ensure!(!bucket.is_empty(), "empty VirtioFS inode bucket");
                keys.push(*bucket_key);
                for (id, node) in bucket {
                    ensure!(
                        id / BUCKET == num && id != 0 && id != 2 && id < root.next,
                        "invalid VirtioFS inode"
                    );
                    count += 1;
                    if id == ROOT {
                        ensure!(
                            node.mount == 0
                                && node.read_only
                                && matches!(node.data, Data::Directory(_)),
                            "invalid VirtioFS root"
                        );
                    } else {
                        ensure!(
                            node.mount > 0
                                && read_only.get(node.mount as usize - 1) == Some(&node.read_only),
                            "invalid VirtioFS mount permissions"
                        );
                        if parents[id as usize] == ROOT {
                            ensure!(
                                mounts[id as usize] == node.mount,
                                "VirtioFS mount index mismatch"
                            );
                        }
                        mounts[id as usize] = node.mount;
                    }
                    if let Some(origin) = &node.origin {
                        ensure!(
                            valid_relative(&origin.relative)
                                && (3..MAX_INODES).contains(&origin.input),
                            "invalid VirtioFS input reference"
                        );
                        if key == &self.inputs || key == &self.root {
                            ensure!(
                                origin.input == id
                                    && origin.captured.is_some()
                                        == matches!(&node.data, Data::File(file) if !file.pages.is_empty()),
                                "invalid captured input"
                            );
                        }
                    } else {
                        ensure!(
                            id == ROOT || (key != &self.root && key != &self.inputs),
                            "missing VirtioFS input"
                        );
                    }
                    let kind = node.mode & 0o170000;
                    match node.data {
                        Data::Directory(dir) => {
                            ensure!(kind == DIR, "invalid VirtioFS directory mode");
                            ensure!(
                                dir.missing
                                    .iter()
                                    .all(|s| valid_name(s) && !dir.entries.contains_key(s)),
                                "invalid missing source name"
                            );
                            let mut end = 0;
                            let mut last = "";
                            for page in &dir.listing.pages {
                                let list: Names = load(&mut src, &page.hash)?;
                                ensure!(
                                    page.end == end + list.len()
                                        && page.end <= MAX_INODES as usize
                                        && list
                                            .last_key_value()
                                            .is_some_and(|(name, _)| name == &page.last)
                                        && list.iter().all(|(name, kind)| valid_name(name)
                                            && name.as_str() > last
                                            && *kind <= 15),
                                    "invalid source listing"
                                );
                                end = page.end;
                                last = &page.last;
                                if seen.insert(page.hash) {
                                    emit(
                                        page.hash,
                                        src.get(&page.hash)?.context("missing directory page")?,
                                    )?;
                                }
                            }
                            let entries = dir.entries;
                            if id == ROOT {
                                ensure!(
                                    entries.len() == read_only.len(),
                                    "VirtioFS mount count mismatch"
                                );
                            }
                            for (name, child) in entries {
                                ensure!(
                                    valid_name(&name) && (3..root.next).contains(&child),
                                    "invalid VirtioFS directory entry"
                                );
                                let parent = &mut parents[child as usize];
                                ensure!(*parent == 0, "duplicate VirtioFS child");
                                *parent = id;
                                if id == ROOT {
                                    let index = name
                                        .strip_prefix("src")
                                        .context("invalid source name")?
                                        .parse::<usize>()?;
                                    ensure!(
                                        index < read_only.len() && name == format!("src{index}"),
                                        "invalid VirtioFS mount name"
                                    );
                                    mounts[child as usize] = index as u64 + 1;
                                }
                            }
                        }
                        Data::File(mut file) => {
                            ensure!(kind == REG, "invalid VirtioFS file mode");
                            file.validate()?;
                            if key == &self.inputs || key == &self.root {
                                ensure!(
                                    file.base == file.len
                                        && (file.observed || file.pages.is_empty()),
                                    "invalid captured file"
                                );
                            }
                            for (page, hash) in file.pages.clone() {
                                ensure!(
                                    page < file.len.div_ceil(EXTENT_PAGE),
                                    "extent page past end of file"
                                );
                                file.fetch(&mut src, page * EXTENT_PAGE, (page + 1) * EXTENT_PAGE)?;
                                if seen.insert(hash) {
                                    emit(hash, src.get(&hash)?.context("missing extent page")?)?;
                                }
                                for extent in file.extents.values() {
                                    let hash = extent.hash;
                                    let len = extent.size;
                                    if let Some(old) = lengths.insert(hash, len) {
                                        ensure!(old == len, "inconsistent VirtioFS block length");
                                    } else {
                                        let bytes =
                                            src.get(&hash)?.context("missing source file block")?;
                                        ensure!(
                                            bytes.len() == len,
                                            "invalid VirtioFS block length"
                                        );
                                        if seen.insert(hash) {
                                            emit(hash, bytes)?;
                                        }
                                    }
                                }
                            }
                        }
                        Data::Link(link) => ensure!(
                            kind == LINK
                                && !link.is_empty()
                                && link.len() <= 4095
                                && !link.contains(&0)
                                && parents[id as usize] != ROOT,
                            "invalid VirtioFS symlink"
                        ),
                    }
                }
            }
            ensure!(count == root.next - 2, "VirtioFS inode count mismatch");
            // A detached inode can still have an open guest descriptor
            // after unlink. It cannot own children or appear at boot.
            let mut checked = vec![false; parents.len()];
            let mut path = Vec::new();
            for id in 3..parents.len() {
                if parents[id] == 0 {
                    ensure!(
                        key != &self.root
                            && key != &self.inputs
                            && !read_only[mounts[id] as usize - 1],
                        "detached VirtioFS input"
                    );
                    continue;
                }
                let mut pos = id;
                while pos > 1 && !checked[pos] {
                    path.push(pos);
                    let parent = parents[pos] as usize;
                    ensure!(
                        parent == 1 || (parent > 1 && mounts[pos] == mounts[parent]),
                        "invalid VirtioFS parent"
                    );
                    parents[pos] = 0;
                    pos = parent;
                }
                for ancestor in path.drain(..) {
                    checked[ancestor] = true;
                    parents[ancestor] = ROOT;
                }
            }
            for h in keys {
                if seen.insert(h) {
                    emit(h, src.get(&h)?.context("missing source metadata")?)?;
                }
            }
        }
        Ok(())
    }
}

fn valid_relative(path: &str) -> bool {
    path.is_empty()
        || (path.split('/').count() <= 128
            && path.split('/').all(|s| s != ".falsim" && valid_name(s)))
}

fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && name.len() <= 255 && !name.contains(['/', '\0'])
}

use crate::virtio_fs::{fuse_error, fuse_ok, le_u32, le_u64};

impl Inode {
    fn attr(&self, id: u64) -> [u8; 88] {
        let mut a = [0; 88];
        let len = match &self.data {
            Data::File(file) => file.len as u64,
            Data::Directory(_) => 4096,
            Data::Link(link) => link.len() as u64,
        };
        a[..8].copy_from_slice(&id.to_le_bytes());
        a[8..16].copy_from_slice(&len.to_le_bytes());
        a[16..24].copy_from_slice(&len.div_ceil(512).to_le_bytes());
        a[60..64].copy_from_slice(&self.mode.to_le_bytes());
        a[64] = if matches!(self.data, Data::Directory(_)) {
            2
        } else {
            1
        };
        a[68..72].copy_from_slice(&self.uid.to_le_bytes());
        a[72..76].copy_from_slice(&self.gid.to_le_bytes());
        a[80..84].copy_from_slice(&4096u32.to_le_bytes());
        a
    }

    fn entry(&self, id: u64) -> Vec<u8> {
        let mut out = vec![0; 40];
        out[..8].copy_from_slice(&id.to_le_bytes());
        out[8] = 1;
        out.extend(self.attr(id));
        out
    }
}

impl Root {
    fn inode(&self, store: &mut Objects, id: u64) -> Result<Inode> {
        let key = self
            .buckets
            .get(&(id / BUCKET))
            .context("missing inode bucket")?;
        let mut bucket: Bucket = load(store, key)?;
        bucket.remove(&id).context("missing inode")
    }

    fn stage(
        &mut self,
        store: &mut Objects,
        changes: Bucket,
        batch: &mut Vec<(Hash, Vec<u8>)>,
    ) -> Result<Hash> {
        self.stage_cached(store, changes, batch, &mut BucketCache::default())
    }

    fn stage_cached(
        &mut self,
        store: &mut Objects,
        changes: Bucket,
        batch: &mut Vec<(Hash, Vec<u8>)>,
        cache: &mut BucketCache,
    ) -> Result<Hash> {
        let mut dirty = BTreeMap::new();
        for (id, mut inode) in changes {
            if let Data::File(file) = &mut inode.data {
                file.stage(batch)?;
            }
            let num = id / BUCKET;
            let bucket = match dirty.entry(num) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let old = match self.buckets.get(&num) {
                        None => Bucket::new(),
                        Some(key) => match cache.0.take_if(|(cached, _)| cached == key) {
                            Some((_, bucket)) => bucket,
                            None => load(store, key)?,
                        },
                    };
                    entry.insert(old)
                }
            };
            bucket.insert(id, inode);
        }
        for (num, bucket) in dirty {
            let key = object(&bucket, batch)?;
            self.buckets.insert(num, key);
            if batch
                .last()
                .is_some_and(|(_, bytes)| bytes.len() <= 2 << 20)
            {
                cache.0 = Some((key, bucket));
            }
        }
        object(self, batch)
    }
}

fn append_entry(
    reply: &mut Vec<u8>,
    size: usize,
    cookie: usize,
    name: &str,
    directory: (&Directory, &Root),
    store: &mut Objects,
    kind: u32,
) -> Result<bool> {
    if reply.len() + (24 + name.len()).next_multiple_of(8) > size {
        return Ok(false);
    }
    let (local, root) = directory;
    let (child, kind) = match local.entries.get(name) {
        Some(id) => (*id, root.inode(store, *id)?.mode >> 12),
        None => (0xffff_ffff, kind),
    };
    reply.extend(child.to_le_bytes());
    reply.extend((cookie as u64).to_le_bytes());
    reply.extend((name.len() as u32).to_le_bytes());
    reply.extend(kind.to_le_bytes());
    reply.extend(name.as_bytes());
    reply.resize(reply.len().next_multiple_of(8), 0);
    Ok(true)
}

fn name(bytes: &[u8]) -> Option<&str> {
    let n = std::str::from_utf8(bytes.strip_suffix(&[0])?).ok()?;
    valid_name(n).then_some(n)
}

fn opened(id: u64) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&id.to_le_bytes());
    out
}

// A device has one unpublished root. Discard superseded versions in its
// buffer before writing to SQLite. Published subtrees already have all
// their children in SQLite, so this walk never needs a database read.
fn compact(store: &mut Objects, current: &Hash) -> Result<()> {
    let mut keep = falsim_store::PageSet::default();
    if store.is_pending(current) {
        keep.insert(*current);
        let root: Root = load(store, current)?;
        for key in root.buckets.values() {
            if !store.is_pending(key) {
                continue;
            }
            keep.insert(*key);
            let bucket: Bucket = load(store, key)?;
            for node in bucket.into_values() {
                match node.data {
                    Data::Directory(dir) => {
                        for page in dir.listing.pages {
                            if store.is_pending(&page.hash) {
                                keep.insert(page.hash);
                            }
                        }
                    }
                    Data::File(file) => {
                        for page in file.pages.values() {
                            if !store.is_pending(page) {
                                continue;
                            }
                            keep.insert(*page);
                            let entries: BTreeMap<usize, Extent> = load(store, page)?;
                            for extent in entries.into_values() {
                                if store.is_pending(&extent.hash) {
                                    keep.insert(extent.hash);
                                }
                            }
                        }
                    }
                    Data::Link(_) => {}
                }
            }
        }
    }
    store.retain_pending(&keep);
    Ok(())
}

impl SourceConfig {
    pub(crate) fn flush(&self, current: &Hash) -> Result<()> {
        if let Some(Device { store, .. }) = self
            .requests
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("VirtioFS connection poisoned"))?
            .as_mut()
        {
            compact(store, current)?;
            store.flush()?;
        }
        Ok(())
    }

    /// Returns None for requests handled by the coverage transport.
    pub(crate) fn request(&self, current: &mut Hash, req: &[u8]) -> Result<Option<Vec<u8>>> {
        if req.len() < 40 {
            return Ok(None);
        }
        let op = le_u32(&req[4..8]);
        let unique = le_u64(&req[8..16]);
        let id = le_u64(&req[16..24]);
        let body = &req[40..];
        if id == 2
            || matches!(op, 2 | 17 | 26 | 48 | 49)
            || (id == ROOT && (op == 3 || (op == 1 && body == b"cov\0")))
        {
            return Ok(None);
        }
        if op == 42 {
            return Ok(Some(Vec::new()));
        }
        let err = |errno: i32| Ok(Some(fuse_error(unique, -errno)));
        let ok = |bytes: &[u8]| Ok(Some(fuse_ok(unique, bytes)));
        if id == 0 {
            return err(38);
        }
        // Writes are ordered and immediately visible in this device. FSYNC
        // and FSYNCDIR do not force the host disk for a private guest tree.
        // Snapshot capture flushes before sharing the root with another VM.
        if matches!(op, 18 | 20 | 25 | 29 | 30) {
            return ok(&[]);
        }
        let mut connection = self
            .requests
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("VirtioFS connection poisoned"))?;
        let Device { store, bucket } = match connection.as_mut() {
            Some(device) => device,
            None => connection.insert(Device {
                store: if self.branch.is_some() {
                    Objects::device(&self.database)?
                } else {
                    Objects::replay(&self.database)?
                },
                bucket: BucketCache::default(),
            }),
        };
        if op == 1
            && let Some(key) = name(body)
        {
            self.discover(store, current, id, key)?;
        }
        let mut root: Root = load(store, current)?;
        if id >= root.next {
            return err(2);
        }
        let mut inode = bucket.inode(&root, store, id)?;
        let mut changes = Bucket::new();
        let mut batch = Vec::new();
        let mut reply = Vec::new();
        if inode.read_only && matches!(op, 4 | 6 | 8..=13 | 16 | 35 | 45) {
            return err(30);
        }
        // Linux FUSE UAPI opcodes and errno values are the same on both guest architectures.
        match op {
            1 => {
                // LOOKUP
                let Data::Directory(entries) = &inode.data else {
                    return err(20);
                };
                let Some(key) = name(body) else {
                    return err(22);
                };
                let Some(child) = entries.entries.get(key) else {
                    return err(2);
                };
                let mut target = bucket.inode(&root, store, *child)?;
                self.observe(store, &mut target)?;
                return ok(&target.entry(*child));
            }
            3 | 4 => {
                // GETATTR, SETATTR
                if op == 4 {
                    if body.len() < 88 {
                        return err(22);
                    }
                    let valid = le_u32(body);
                    if valid & 1 != 0 {
                        inode.mode = (inode.mode & 0o170000) | (le_u32(&body[68..]) & 0o777);
                    }
                    if valid & 2 != 0 {
                        inode.uid = le_u32(&body[76..]);
                    }
                    if valid & 4 != 0 {
                        inode.gid = le_u32(&body[80..]);
                    }
                    if valid & 8 != 0 {
                        let size = le_u64(&body[16..]);
                        if size > MAX_FILE as u64 {
                            return err(27);
                        }
                        self.observe(store, &mut inode)?;
                        let Data::File(file) = &mut inode.data else {
                            return err(21);
                        };
                        let len = size as usize;
                        file.fetch(store, len, len)?;
                        file.truncate(len);
                    }
                }
                self.observe(store, &mut inode)?;
                reply.resize(16, 0);
                reply.extend(inode.attr(id));
                if op == 3 {
                    return ok(&reply);
                }
            }
            5 => {
                // READLINK
                let Data::Link(link) = &inode.data else {
                    return err(22);
                };
                return ok(link);
            }
            6 | 8 | 9 | 35 => {
                // SYMLINK, MKNOD, MKDIR, CREATE
                let Data::Directory(entries) = &mut inode.data else {
                    return err(20);
                };
                let (key, mode, data) = match op {
                    6 => {
                        let Some(end) = body.iter().position(|&b| b == 0) else {
                            return err(22);
                        };
                        let Some(link) = body[end + 1..].strip_suffix(&[0]) else {
                            return err(22);
                        };
                        if link.is_empty() || link.len() > 4095 || link.contains(&0) {
                            return err(22);
                        }
                        (name(&body[..=end]), LINK | 0o777, Data::Link(link.to_vec()))
                    }
                    9 if body.len() >= 8 => (
                        name(&body[8..]),
                        DIR | (le_u32(body) & 0o777),
                        Data::Directory(Directory::default()),
                    ),
                    8 | 35 if body.len() >= 16 => {
                        let mode = if op == 8 {
                            le_u32(body)
                        } else {
                            le_u32(&body[4..])
                        };
                        if op == 8 && mode & 0o170000 != REG {
                            return err(1);
                        }
                        (
                            name(&body[16..]),
                            REG | (mode & 0o777),
                            Data::File(FileData::default()),
                        )
                    }
                    _ => return err(22),
                };
                let Some(key) = key else { return err(22) };
                if entries.entries.contains_key(key) {
                    return err(17);
                }
                let child = root.next;
                if child >= MAX_INODES {
                    return err(28);
                }
                root.next += 1;
                let node = Inode {
                    origin: None,
                    mode,
                    data,
                    mount: inode.mount,
                    read_only: false,
                    uid: le_u32(&req[24..]),
                    gid: le_u32(&req[28..]),
                };
                entries.missing.remove(key);
                entries.entries.insert(key.to_string(), child);
                reply = node.entry(child);
                if op == 35 {
                    reply.extend(opened(child));
                }
                changes.insert(child, node);
            }
            10 | 11 => {
                // UNLINK, RMDIR
                let Data::Directory(entries) = &mut inode.data else {
                    return err(20);
                };
                let Some(key) = name(body) else {
                    return err(22);
                };
                let Some(child) = entries.entries.remove(key) else {
                    return err(2);
                };
                entries.missing.insert(key.to_string());
                let removed = root.inode(store, child)?;
                match &removed.data {
                    Data::Directory(_) if op == 10 => return err(21),
                    Data::Directory(_)
                        if !self.listing(store, &root, &removed, 0, 280)?.is_empty() =>
                    {
                        return err(39);
                    }
                    Data::Directory(_) => {}
                    _ if op == 11 => return err(20),
                    _ => {}
                }
                // Keep the inode alive for descriptors opened before unlink.
            }
            12 | 45 => {
                // RENAME, RENAME2
                let base = if op == 12 { 8 } else { 16 };
                if body.len() < base {
                    return err(22);
                }
                let new_id = le_u64(body);
                let flags = if op == 45 { le_u32(&body[8..]) } else { 0 };
                if flags > 1 {
                    return err(22);
                }
                let Some(split) = body[base..].iter().position(|&b| b == 0) else {
                    return err(22);
                };
                let (Some(old), Some(new)) = (
                    name(&body[base..=base + split]),
                    name(&body[base + split + 1..]),
                ) else {
                    return err(22);
                };
                let Data::Directory(entries) = &mut inode.data else {
                    return err(20);
                };
                let Some(child) = entries.entries.remove(old) else {
                    return err(2);
                };
                entries.missing.insert(old.to_owned());
                if new_id < 3 || new_id >= root.next {
                    return err(18);
                }
                let mut target = if new_id == id {
                    None
                } else {
                    Some(root.inode(store, new_id)?)
                };
                let dest = if let Some(other) = &mut target {
                    if other.mount != inode.mount || other.read_only {
                        return err(18);
                    }
                    let Data::Directory(d) = &mut other.data else {
                        return err(20);
                    };
                    d
                } else {
                    entries
                };
                if let Some(existing) = dest.entries.get(new) {
                    if flags == 1 {
                        return err(17);
                    }
                    let is_dir = matches!(root.inode(store, child)?.data, Data::Directory(_));
                    let replaced = root.inode(store, *existing)?;
                    match &replaced.data {
                        Data::Directory(_) if !is_dir => return err(21),
                        Data::Directory(_)
                            if !self.listing(store, &root, &replaced, 0, 280)?.is_empty() =>
                        {
                            return err(39);
                        }
                        Data::Directory(_) => {}
                        _ if is_dir => return err(20),
                        _ => {}
                    }
                }
                dest.missing.remove(new);
                dest.entries.insert(new.to_owned(), child);
                if let Some(other) = target {
                    changes.insert(new_id, other);
                }
            }
            14 | 27 => {
                // OPEN, OPENDIR
                if op == 14 && inode.read_only && body.len() >= 4 && le_u32(body) & 3 != 0 {
                    return err(30);
                }
                return ok(&opened(id));
            }
            15 | 16 | 28 => {
                // READ, WRITE, READDIR
                if body.len() < 40 {
                    return err(22);
                }
                let offset = le_u64(&body[8..]) as usize;
                let size = le_u32(&body[16..]) as usize;
                if size > 1024 * 1024 {
                    return err(22);
                }
                if op == 28 {
                    if !matches!(inode.data, Data::Directory(_)) {
                        return err(20);
                    }
                    reply = self.listing(store, &root, &inode, offset, size)?;
                    return ok(&reply);
                }
                if !matches!(inode.data, Data::File(_)) {
                    return err(21);
                }
                if op == 15 {
                    if size == 0 {
                        return ok(&[]);
                    }
                    self.observe(store, &mut inode)?;
                    return ok(&self.read(store, &inode, offset, size)?);
                }
                if offset.checked_add(size).is_none_or(|end| end > MAX_FILE) {
                    return err(27);
                }
                if body.len() != 40 + size {
                    return err(22);
                }
                if size != 0 {
                    self.observe(store, &mut inode)?;
                    let Data::File(file) = &mut inode.data else {
                        unreachable!()
                    };
                    file.fetch(store, offset, offset + size)?;
                    file.write(offset, &body[40..], &mut batch);
                }
                reply.extend((size as u64).to_le_bytes());
            }
            _ => return err(38),
        }
        changes.insert(id, inode);
        let next = root.stage_cached(store, changes, &mut batch, bucket)?;
        store.stage(batch, |s| compact(s, current))?;
        *current = next;
        ok(&reply)
    }
}

#[cfg(test)]
mod bench;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_open_rejects_replaced_path_components() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("falsim-source-open-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real")).unwrap();
        fs::write(dir.join("real/input"), "hello").unwrap();
        symlink("real", dir.join("parent")).unwrap();
        symlink("real/input", dir.join("file")).unwrap();
        assert!(open_file(&dir.join("parent/input")).is_err());
        assert!(open_file(&dir.join("file")).is_err());
        assert!(open_file(&dir.join("real/input")).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    fn io(
        config: &SourceConfig,
        root: &mut Hash,
        offset: u64,
        size: u32,
        write: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let mut request = vec![0; 80];
        request[4] = if write.is_some() { 16 } else { 15 };
        request[16] = 3;
        request[48..56].copy_from_slice(&offset.to_le_bytes());
        request[56..60].copy_from_slice(&size.to_le_bytes());
        if let Some(data) = write {
            request.extend(data);
        }
        let response = config.request(root, &request)?.unwrap();
        assert_eq!(&response[4..8], &[0; 4]);
        Ok(response[16..].to_vec())
    }

    #[test]
    fn only_requested_gaps_are_read_and_replay_uses_only_saved_bytes() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("falsim-source-range-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let db = dir.join(falsim_store::DATABASE);
        use diesel::connection::SimpleConnection;
        falsim_store::connect_sqlite(&db, "rwc")?.batch_execute(include_str!(
            "../../falsim-core/migrations/0005_source_objects/up.sql"
        ))?;
        let input = dir.join("input");
        fs::write(&input, b"0123456789")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&input)?
            .set_len(1 << 30)?;
        let config = SourceConfig::prepare(db.clone(), &[(input.clone(), false)], 0, 0)?;
        let mut live = config.root;
        assert_eq!(io(&config, &mut live, 4, 1, None)?, b"4");
        let snapshot = config.inputs()?;
        let mut store = Objects::open(&db, false)?;
        let root: Root = load(&mut store, &snapshot)?;
        let Data::File(mut saved) = root.inode(&mut store, 3)?.data else {
            unreachable!()
        };
        saved.fetch(&mut store, 0, 10)?;
        assert_eq!(saved.extents.len(), 1);
        let one = &saved.extents[&4];
        assert_eq!(store.get(&one.hash)?.unwrap(), b"4");
        assert!(store.get(blake3::hash(b"0123456789").as_bytes())?.is_none());

        fs::write(&input, b"abcdefghij")?;
        io(&config, &mut live, 6, 2, Some(b"XY"))?;
        assert_eq!(io(&config, &mut live, 3, 6, None)?, b"d4fXYi");
        let after = config.inputs()?;
        let root: Root = load(&mut store, &after)?;
        let Data::File(mut saved) = root.inode(&mut store, 3)?.data else {
            unreachable!()
        };
        saved.fetch(&mut store, 0, 10)?;
        assert_eq!(
            saved.extents.keys().copied().collect::<Vec<_>>(),
            [3, 4, 5, 8]
        );
        let replay = SourceConfig::recorded(db.clone(), config.root).with_inputs(snapshot);
        let mut replay_root = replay.root;
        assert_eq!(io(&replay, &mut replay_root, 4, 1, None)?, b"4");
        assert!(io(&replay, &mut replay_root, 3, 1, None).is_err());
        fs::remove_file(input)?;
        assert!(io(&config, &mut live, 2, 7, None).is_err());
        assert_eq!(config.inputs()?, after);
        assert_eq!(io(&config, &mut live, 3, 6, None)?, b"d4fXYi");
        io(&config, &mut live, 0, 2, Some(b"AA"))?;
        assert_eq!(io(&config, &mut live, 0, 2, None)?, b"AA");
        drop((config, store));
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn branch_writes_share_untouched_extents_and_truncation_clears_the_tail() {
        let mut parent = FileData::default();
        let mut batch = Vec::new();
        parent.write(0, &vec![7; 3 * BLOCK], &mut batch);
        let mut child = parent.clone();
        batch.clear();
        child.write(BLOCK - 1, b"ab", &mut batch);
        assert_eq!(batch.len(), 1);
        assert_eq!(child.extents[&0].hash, parent.extents[&0].hash);
        assert_eq!(
            child.extents[&(BLOCK + 1)].hash,
            parent.extents[&BLOCK].hash
        );
        assert_eq!(child.extents[&(BLOCK + 1)].skip, 1);
        child.truncate(BLOCK);
        child.truncate(3 * BLOCK);
        child.validate().unwrap();
        assert_eq!(child.extents.len(), 2);
        assert_eq!(child.extents[&(BLOCK - 1)].len, 1);
        assert_eq!(parent.extents.len(), 3);
    }
}
