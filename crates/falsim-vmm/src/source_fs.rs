//! VirtioFS source mounts. Guest edits and observed inputs have independent
//! lifetimes. Restart keeps observations and drops guest edits.
mod sql;
use falsim_store::source::{EXTENT_PAGE, Head, Layer};
use sql::{inode as read_inode, save};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, ensure};

use falsim_store::{Hash, source::Objects};
use rustix::fs::{self as at, OFlags};
use serde::{Deserialize, Serialize};

const BLOCK: usize = EXTENT_PAGE;
const MAX_FILE: usize = i64::MAX as usize;
// Bit 62 separates guest directory cookies from host listing offsets.
// Linux directory offsets and SQLite row IDs are signed 64-bit values.
const LOCAL_COOKIE: u64 = 1 << 62;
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
    guest: Option<Layer>,
    observations: Observations,
}

#[derive(Debug)]
struct Observations {
    catalog: Objects,
    input: Option<(Head, Layer)>,
    // During a finished recording fork the parent supplies host responses
    // only for the prefix. The new head accumulates exactly those requests.
    parent: Option<Layer>,
    cursors: std::collections::VecDeque<HostCursor>,
}

impl Observations {
    fn inputs(&mut self, config: &SourceConfig) -> Result<&mut Layer> {
        let head = match config.branch {
            Some(id) => self.catalog.cursor(id)?,
            None => Head {
                root: config.inputs,
                epoch: 0,
            },
        };
        if self.input.as_ref().is_none_or(|(old, _)| *old != head) {
            let db = match config.branch {
                Some(id) => Layer::inputs(&config.database, id, head)?,
                None => Layer::child(&config.database, head.root, true)?,
            };
            self.cursors.clear();
            self.input = Some((head, db));
        }
        Ok(&mut self.input.as_mut().context("missing source inputs")?.1)
    }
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
    prefix: Option<(u64, Hash)>,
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
            && let Ok(store) = Objects::open(&self.database, true)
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

type Changes = BTreeMap<u64, Inode>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Timestamp {
    seconds: i64,
    nanos: u32,
}

impl Timestamp {
    pub(crate) fn guest(epoch: u64, now_ns: u64) -> Self {
        Self {
            seconds: epoch.saturating_add(now_ns / 1_000_000_000) as i64,
            nanos: (now_ns % 1_000_000_000) as u32,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Times {
    access: Timestamp,
    modified: Timestamp,
    changed: Timestamp,
}

impl Times {
    fn host(meta: &fs::Metadata) -> Self {
        Self {
            access: Timestamp {
                seconds: meta.atime(),
                nanos: meta.atime_nsec() as u32,
            },
            modified: Timestamp {
                seconds: meta.mtime(),
                nanos: meta.mtime_nsec() as u32,
            },
            changed: Timestamp {
                seconds: meta.ctime(),
                nanos: meta.ctime_nsec() as u32,
            },
        }
    }

    fn child(meta: &at::Stat) -> Self {
        Self {
            access: Timestamp {
                seconds: meta.st_atime,
                nanos: meta.st_atime_nsec as u32,
            },
            modified: Timestamp {
                seconds: meta.st_mtime,
                nanos: meta.st_mtime_nsec as u32,
            },
            changed: Timestamp {
                seconds: meta.st_ctime,
                nanos: meta.st_ctime_nsec as u32,
            },
        }
    }

    fn touch(&mut self, now: Timestamp) {
        self.modified = now;
        self.changed = now;
    }

    // Linux fuse_setattr_in. UTIME_OMIT clears the corresponding valid bit.
    fn setattr(&mut self, body: &[u8], now: Timestamp) -> bool {
        const ATIME: u32 = 1 << 4;
        const MTIME: u32 = 1 << 5;
        const ATIME_NOW: u32 = 1 << 7;
        const MTIME_NOW: u32 = 1 << 8;
        let valid = le_u32(body);
        for (i, field, flag, current) in [
            (0, &mut self.access, ATIME, ATIME_NOW),
            (1, &mut self.modified, MTIME, MTIME_NOW),
        ] {
            if valid & current != 0 {
                *field = now;
            } else if valid & flag != 0 {
                let nanos = le_u32(&body[56 + 4 * i..]);
                if nanos >= 1_000_000_000 {
                    return false;
                }
                *field = Timestamp {
                    seconds: le_u64(&body[32 + 8 * i..]) as i64,
                    nanos,
                };
            }
        }
        self.changed = now;
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Inode {
    times: Times,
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
    id: u64,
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
    blob: u64,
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
    id: u64,
    cut: Option<usize>,
    #[serde(skip)]
    local: BTreeMap<usize, Extent>,
    // Only logical writes affect replay identity. Inherited rows copied
    // for a first write depend on the physical snapshot schedule.
    writes: Vec<(usize, Hash)>,
    #[serde(skip)]
    extents: BTreeMap<usize, Extent>,
}

impl FileData {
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
        self.cut = Some(len / EXTENT_PAGE * EXTENT_PAGE);
        self.base = self.base.min(len);
        self.len = len;
        self.observed = true;
    }

    fn write(
        &mut self,
        start: usize,
        data: &[u8],
        first_blob: u64,
        batch: &mut Vec<(Hash, Vec<u8>)>,
    ) {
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
                    blob: first_blob + batch.len() as u64,
                    size: bytes.len(),
                    skip: 0,
                    len: bytes.len(),
                },
            );
            self.writes.push((at, hash));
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
        store: &Layer,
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
            let bytes = bytes(store, extent.blob, extent.size as u64)?;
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

fn bytes(store: &Layer, blob: u64, len: u64) -> Result<Vec<u8>> {
    let data = store
        .get(blob)?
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
        let is_intermediate = parts.peek().is_some();
        let flags = if is_intermediate {
            #[cfg(target_os = "linux")]
            {
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW
            }
            #[cfg(not(target_os = "linux"))]
            {
                OFlags::RDONLY
                    | OFlags::DIRECTORY
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
            }
        } else {
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK
        };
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Listing {
    id: u64,
    count: usize,
    eof: bool,
    added: Vec<(String, u32)>,
}

// Host offsets belong to a single open directory. Only guest cookies and
// the observed sequence cross snapshots. On a cache miss, walk from the
// beginning once and skip previously returned names by indexed lookup.
#[derive(Debug)]
struct HostCursor {
    id: u64,
    stamp: Hash,
    file: fs::File,
    stream: at::Dir,
    sorted: Option<std::vec::IntoIter<(String, u32)>>,
    pending: Option<(String, u32)>,
    after: String,
}

#[cfg(test)]
thread_local! {
    static CURSOR_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl HostCursor {
    fn open(id: u64, file: fs::File, pinned: bool) -> Result<Self> {
        #[cfg(test)]
        CURSOR_OPENS.set(CURSOR_OPENS.get() + 1);
        let mut cursor = Self {
            id,
            stamp: stamp(&file.metadata()?),
            stream: at::Dir::read_from(&file)?,
            file,
            sorted: None,
            pending: None,
            after: String::new(),
        };
        if pinned {
            let mut entries = Vec::new();
            while let Some(entry) = cursor.next_host_raw()? {
                entries.push(entry);
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            cursor.sorted = Some(entries.into_iter());
        }
        Ok(cursor)
    }

    fn next_host_raw(&mut self) -> Result<Option<(String, u32)>> {
        for item in &mut self.stream {
            let item = item?;
            let name = item.file_name().to_str().context("non-UTF-8 source name")?;
            if matches!(name, "." | ".." | ".falsim") {
                continue;
            }
            ensure!(valid_name(name), "invalid source directory");
            let mode = match item.file_type() {
                at::FileType::Directory => DIR,
                at::FileType::RegularFile => REG,
                at::FileType::Symlink => LINK,
                _ => {
                    let Some(meta) = child_stat(&self.file, name)? else {
                        continue;
                    };
                    host_mode(meta.st_mode) & 0o170000
                }
            };
            return Ok(Some((name.to_owned(), mode >> 12)));
        }
        Ok(None)
    }

    fn next_host(&mut self) -> Result<Option<(String, u32)>> {
        if let Some(entries) = &mut self.sorted {
            return Ok(entries.next());
        }
        self.next_host_raw()
    }

    fn next_name(&mut self, db: &Layer, dir: &Directory) -> Result<Option<(String, u32)>> {
        if let Some(entry) = self.pending.take() {
            return Ok(Some(entry));
        }
        while let Some((name, kind)) = self.next_host()? {
            if dir.listing.kind(db, &name)?.is_some() {
                continue;
            }
            let mut known = Directory {
                id: self.id,
                ..Default::default()
            };
            known.lookup(db, &name)?;
            if known.missing.contains(&name) {
                continue;
            }
            let kind = match known.entries.get(&name) {
                Some(id) => read_inode(db, *id)?.mode >> 12,
                None => kind,
            };
            return Ok(Some((name, kind)));
        }
        // A positive lookup survives a later host deletion. Append any
        // such names that were absent from the native enumeration.
        while let Some((name, child)) = dir.next_entry(db, &self.after)? {
            self.after.clone_from(&name);
            if let Some(id) = child
                && dir.listing.kind(db, &name)?.is_none()
            {
                return Ok(Some((name, read_inode(db, id)?.mode >> 12)));
            }
        }
        Ok(None)
    }
}

fn parse_source_digests(text: &str) -> Result<BTreeMap<Vec<u8>, String>> {
    let parsed: BTreeMap<String, String> =
        serde_json::from_str(text).context("parsing FALSIM_SOURCE_DIGESTS JSON object")?;
    let mut out = BTreeMap::new();
    for (raw_path, digest) in parsed {
        ensure!(
            Path::new(&raw_path).is_absolute(),
            "FALSIM_SOURCE_DIGESTS path must be absolute: {raw_path:?}"
        );
        let (hex, sub) = match digest.split_once('/') {
            Some((hex, sub)) => (hex, Some(sub)),
            None => (digest.as_str(), None),
        };
        ensure!(
            hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "FALSIM_SOURCE_DIGESTS entry for {raw_path:?} must start with 64 lowercase hex chars"
        );
        if let Some(sub) = sub {
            ensure!(
                !sub.is_empty() && valid_relative(sub),
                "FALSIM_SOURCE_DIGESTS entry for {raw_path:?} has invalid subpath {sub:?}"
            );
        }
        if let Ok(canon) = fs::canonicalize(&raw_path) {
            out.insert(canon.as_os_str().as_bytes().to_vec(), digest.clone());
        }
        out.insert(raw_path.into_bytes(), digest);
    }
    Ok(out)
}

fn pinned_source_digests() -> Result<BTreeMap<Vec<u8>, String>> {
    let Some(raw) = std::env::var_os("FALSIM_SOURCE_DIGESTS") else {
        return Ok(BTreeMap::new());
    };
    if raw.is_empty() {
        return Ok(BTreeMap::new());
    }
    let text = raw
        .into_string()
        .map_err(|_| anyhow::anyhow!("FALSIM_SOURCE_DIGESTS must be valid UTF-8"))?;
    parse_source_digests(&text)
}

fn pinned_mount_digest(store: &Objects, root: &Hash, mount: u64) -> Result<Option<String>> {
    let digests = pinned_source_digests()?;
    if digests.is_empty() {
        return Ok(None);
    }
    Ok(store
        .path(root, mount + 2)?
        .and_then(|path| digests.get(&path).cloned()))
}

fn mount_root_mode(meta: &fs::Metadata, ro: bool, pinned: Option<&str>) -> u32 {
    let raw = if meta.is_dir() && pinned.is_some_and(|d| !d.contains('/')) {
        DIR | 0o755
    } else {
        meta.mode()
    };
    raw & if ro { 0o170555 } else { 0o170777 }
}

fn host_child(
    path: &Path,
    name: &str,
    origin: &Origin,
    source: &Inode,
    id: u64,
    listed: Option<u32>,
    pinned: bool,
) -> Result<Option<Inode>> {
    let fd =
        open_file(path).with_context(|| format!("opening source directory {}", path.display()))?;
    let Some(meta) = child_stat(&fd, name)? else {
        ensure!(
            listed.is_none(),
            "previously listed source disappeared: {name}"
        );
        return Ok(None);
    };
    let relative = if origin.relative.is_empty() {
        name.to_owned()
    } else {
        format!("{}/{name}", origin.relative)
    };
    ensure!(
        valid_relative(&relative) && id < LOCAL_COOKIE,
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
    let child = Inode {
        times: if pinned {
            Times::default()
        } else {
            Times::child(&meta)
        },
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
    Ok(Some(child))
}

impl Inode {
    // Recorded nodes may contain file ranges and listings seen much later.
    // A lookup exposes just the metadata, including the symlink target.
    fn metadata_only(&mut self) -> Result<()> {
        match &self.data {
            Data::File(file) => {
                self.data = input_data(file.len as u64, true)?;
                self.origin
                    .as_mut()
                    .context("missing input origin")?
                    .captured = None;
            }
            Data::Directory(_) => self.data = Data::Directory(Directory::default()),
            _ => {}
        }
        Ok(())
    }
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
        let mut tree = Changes::new();
        let mut paths = Vec::new();
        let mut entries = BTreeMap::new();
        let mut bindings = blake3::Hasher::new();
        let digests = pinned_source_digests()?;
        for (index, (path, ro)) in mounts.iter().enumerate() {
            let meta =
                fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
            ensure!(
                meta.is_dir() || meta.is_file(),
                "source mount must be a file or directory"
            );
            let path = path.canonicalize()?;
            let id = index as u64 + 3;
            ensure!(id < LOCAL_COOKIE, "too many source mounts");
            let pinned = digests
                .get(path.as_os_str().as_bytes())
                .map(String::as_str);
            if let Some(digest) = pinned {
                bindings.update(b"falsim-pinned-source-v1\0");
                bindings.update(blake3::hash(digest.as_bytes()).as_bytes());
            } else {
                bindings.update(blake3::hash(path.as_os_str().as_bytes()).as_bytes());
            }
            paths.push((id, path.as_os_str().as_bytes().to_vec()));
            entries.insert(format!("src{index}"), id);
            tree.insert(
                id,
                Inode {
                    times: if meta.is_dir() && pinned.is_none() {
                        Times::host(&meta)
                    } else {
                        Times::default()
                    },
                    origin: Some(Origin {
                        input: id,
                        relative: String::new(),
                        captured: None,
                    }),
                    mount: index as u64 + 1,
                    read_only: *ro,
                    mode: mount_root_mode(&meta, *ro, pinned),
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
        let mut db = Layer::boot(
            &database,
            *bindings.finalize().as_bytes(),
            tree.len() as u64 + 3,
        )?;
        tree.insert(
            ROOT,
            Inode {
                times: Times::default(),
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
        let next = db.state.next;
        save(&mut db, next, tree, &[])?;
        let root = db.seal(None)?;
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
            prefix: None,
            branch: None,
            owner: None,
            requests: RequestStore::default(),
        }
    }

    pub fn with_inputs(mut self, inputs: Hash) -> Self {
        self.inputs = inputs;
        self
    }

    pub fn fork_at(&mut self, at_ns: u64) {
        self.prefix = Some((at_ns, self.inputs));
        self.inputs = self.root;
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
            Some(id) => Objects::open(&self.database, true)?.head(id),
            None => Ok(self.inputs),
        }
    }

    /// Only cached setup selection checks host freshness. Explicit restore
    /// and replay use the saved observations even if the checkout is gone.
    pub fn matches_snapshot(&self, boot: Hash, inputs: Hash) -> Result<bool> {
        let new = Layer::child(&self.database, self.root, true)?;
        let old = Layer::child(&self.database, boot, true)?;
        if new.state.bindings != old.state.bindings || new.state.next != old.state.next {
            return Ok(false);
        }
        self.matches_inputs(&Objects::open(&self.database, false)?, inputs)
    }

    /// Probe the registered paths directly. Looking up a cached result must
    /// not write a new boot layer or allocate a live branch for every leaf.
    pub fn matches_mounts(&self, mounts: &[(PathBuf, bool)]) -> Result<bool> {
        let catalog = Objects::open(&self.database, false)?;
        let boot = Layer::child(&self.database, self.root, true)?;
        if boot.state.next != mounts.len() as u64 + 3 {
            return Ok(false);
        }
        let digests = pinned_source_digests()?;
        for (index, (path, read_only)) in mounts.iter().enumerate() {
            let id = index as u64 + 3;
            let canon = path.canonicalize()?;
            let canon_bytes = canon.as_os_str().as_bytes();
            let registered = catalog.path(&self.root, id)?;
            let same_path = registered.as_deref() == Some(canon_bytes);
            let same_digest = digests
                .get(canon_bytes)
                .is_some_and(|d| registered.as_deref().and_then(|p| digests.get(p)) == Some(d));
            if (!same_path && !same_digest) || read_inode(&boot, id)?.read_only != *read_only {
                return Ok(false);
            }
        }
        self.matches_inputs(&catalog, self.inputs)
    }

    fn matches_inputs(&self, catalog: &Objects, inputs: Hash) -> Result<bool> {
        let store = Layer::child(&self.database, inputs, true)?;
        let digests = pinned_source_digests()?;
        for id in 1..store.state.next {
            if id == 2 {
                continue;
            }
            let node = read_inode(&store, id)?;
            if id == ROOT {
                continue;
            }
            let origin = node.origin.as_ref().context("missing input origin")?;
            let path = self.input_path(catalog, &node)?;
            let Ok(meta) = fs::symlink_metadata(&path) else {
                return Ok(false);
            };
            let pinned = if digests.is_empty() {
                None
            } else {
                catalog
                    .path(&self.root, node.mount + 2)?
                    .and_then(|p| digests.get(&p).map(String::as_str))
            };
            let mode = if origin.relative.is_empty() {
                mount_root_mode(&meta, node.read_only, pinned)
            } else {
                meta.mode() & if node.read_only { 0o170555 } else { 0o170777 }
            };
            let times = if pinned.is_some() {
                Times::default()
            } else {
                Times::host(&meta)
            };
            let known = !matches!(&node.data, Data::File(file) if !file.observed);
            if mode != node.mode
                || (known
                    && (node.times.modified != times.modified
                        || node.times.changed != times.changed))
            {
                return Ok(false);
            }
            match node.data {
                Data::Directory(dir) => {
                    if !dir.listing.matches(&store, &path, pinned.is_some())? {
                        return Ok(false);
                    }
                    let mut after = String::new();
                    let parent = open_file(&path)?;
                    while let Some((name, child)) = dir.next_entry(&store, &after)? {
                        if child.is_none() && child_stat(&parent, &name)?.is_some() {
                            return Ok(false);
                        }
                        after = name;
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
        Ok(true)
    }

    fn input_path(&self, store: &Objects, node: &Inode) -> Result<PathBuf> {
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

    // A lookup only observes this name. In particular, an ENOENT for one
    // child never freezes the rest of the directory.
    fn discover(
        &self,
        device: &mut Observations,
        live: &mut Layer,
        current: &mut Hash,
        parent: u64,
        name: &str,
    ) -> Result<()> {
        if name == ".falsim" {
            return Ok(());
        }

        if parent >= live.state.next {
            return Ok(());
        }
        let mut dir = read_inode(live, parent)?;
        let (Some(origin), Data::Directory(local)) = (&dir.origin, &mut dir.data) else {
            return Ok(());
        };
        local.lookup(live, name)?;
        if local.entries.contains_key(name) || local.missing.contains(name) {
            return Ok(());
        }
        let inputs = device.inputs(self)?;
        let mut source = read_inode(inputs, origin.input)?;
        let Data::Directory(saved) = &mut source.data else {
            anyhow::bail!("invalid source directory")
        };
        saved.lookup(inputs, name)?;
        let mut node = if let Some(id) = saved.entries.get(name) {
            read_inode(inputs, *id)?
        } else {
            let listed = saved.listing.kind(inputs, name)?;
            if saved.missing.contains(name) || (listed.is_none() && saved.listing.eof) {
                return Ok(());
            }
            self.branch
                .context("uncaptured VirtioFS input during replay")?;
            let id = inputs.state.next;
            let child = if let Some(parent) = &device.parent {
                let Data::Directory(mut original) = read_inode(parent, origin.input)?.data else {
                    anyhow::bail!("invalid recorded directory")
                };
                original.lookup(parent, name)?;
                if let Some(&recorded) = original.entries.get(name) {
                    ensure!(recorded == id, "VirtioFS prefix lookup order changed");
                    let mut child = read_inode(parent, recorded)?;
                    child.metadata_only()?;
                    Some(child)
                } else {
                    ensure!(
                        original.missing.contains(name),
                        "uncaptured VirtioFS prefix lookup"
                    );
                    None
                }
            } else {
                let path = self.input_path(&device.catalog, &source)?;
                let pinned = pinned_mount_digest(&device.catalog, &self.root, source.mount)?.is_some();
                host_child(&path, name, origin, &source, id, listed, pinned)?
            };
            let inputs = device.inputs(self)?;
            let Data::Directory(saved) = &mut source.data else {
                unreachable!()
            };
            let Some(child) = child else {
                saved.missing.insert(name.to_owned());
                save(inputs, id, Changes::from([(origin.input, source)]), &[])?;
                return Ok(());
            };
            saved.entries.insert(name.to_owned(), id);
            save(
                inputs,
                id + 1,
                Changes::from([(origin.input, source), (id, child.clone())]),
                &[],
            )?;
            child
        };
        node.metadata_only()?;
        ensure!(
            live.state.next < LOCAL_COOKIE,
            "source tree exceeds VirtioFS limits"
        );
        let id = live.state.next;

        local.entries.insert(name.to_owned(), id);
        *current = save(
            live,
            id + 1,
            Changes::from([(parent, dir), (id, node)]),
            &[],
        )?;
        Ok(())
    }

    // Offsets count recorded slots, including unlinked names. Guest-created
    // entries use the inode as a cookie so removing a preceding entry never
    // shifts a later name behind the cursor.
    fn listing(
        &self,
        device: &mut Observations,
        live: &Layer,
        inode: &Inode,
        offset: usize,
        size: usize,
    ) -> Result<Vec<u8>> {
        const LOCAL: usize = LOCAL_COOKIE as usize;
        let Data::Directory(local) = &inode.data else {
            anyhow::bail!("expected directory")
        };
        let mut reply = Vec::new();
        if size < 32 {
            return Ok(reply);
        }
        let mut listing = Listing::default();
        if let Some(origin) = &inode.origin {
            let inputs = device.inputs(self)?;
            let mut source = read_inode(inputs, origin.input)?;
            let Data::Directory(saved) = &source.data else {
                anyhow::bail!("invalid source directory")
            };
            listing = saved.listing.clone();
            let mut pos = offset;
            while pos < listing.count {
                pos += 1;
                let (name, kind, boundary) = listing.entry(inputs, pos)?;
                if !append_entry(&mut reply, size, pos, &name, local, live, kind)? {
                    return Ok(reply);
                }
                if boundary && !reply.is_empty() {
                    return Ok(reply);
                }
            }
            if !listing.eof && offset <= listing.count && size - reply.len() >= 32 {
                self.branch
                    .context("uncaptured VirtioFS listing during replay")?;
                let mut cursor = None;
                if let Some(parent) = &device.parent {
                    let Data::Directory(original) = read_inode(parent, origin.input)?.data else {
                        anyhow::bail!("invalid recorded listing")
                    };
                    loop {
                        if pos == original.listing.count {
                            ensure!(original.listing.eof, "uncaptured VirtioFS prefix listing");
                            listing.eof = true;
                            break;
                        }
                        let (name, kind, boundary) = original.listing.entry(parent, pos + 1)?;
                        ensure!(
                            append_entry(&mut reply, size, pos + 1, &name, local, live, kind)?,
                            "VirtioFS prefix listing changed"
                        );
                        pos += 1;
                        listing.added.push((name, kind));
                        if boundary {
                            break;
                        }
                    }
                } else {
                    let path = self.input_path(&device.catalog, &source)?;
                    let file = open_file(&path)?;
                    let fingerprint = stamp(&file.metadata()?);
                    let cached = device
                        .cursors
                        .iter()
                        .position(|c| c.id == origin.input)
                        .and_then(|index| device.cursors.remove(index))
                        .filter(|c| c.stamp == fingerprint);
                    let pinned =
                        pinned_mount_digest(&device.catalog, &self.root, source.mount)?.is_some();
                    let mut active = match cached {
                        Some(c) => c,
                        None => HostCursor::open(origin.input, file, pinned)?,
                    };
                    let inputs = device.inputs(self)?;
                    let mut page = BTreeSet::new();
                    while size - reply.len() >= 32 {
                        let Some((name, kind)) = active.next_name(inputs, saved)? else {
                            listing.eof = true;
                            break;
                        };
                        if page.contains(&name) {
                            continue;
                        }
                        let before = reply.len();
                        if !append_entry(&mut reply, size, pos + 1, &name, local, live, kind)? {
                            active.pending = Some((name, kind));
                            break;
                        }
                        if reply.len() != before {
                            pos += 1;
                            page.insert(name.clone());
                            listing.added.push((name, kind));
                        }
                    }
                    if !listing.eof {
                        cursor = Some(active);
                    }
                }
                ensure!(pos < LOCAL_COOKIE as usize, "source directory too large");
                listing.count = pos;
                let Data::Directory(saved) = &mut source.data else {
                    unreachable!()
                };
                saved.listing = listing.clone();
                let inputs = device.inputs(self)?;
                save(
                    inputs,
                    inputs.state.next,
                    Changes::from([(origin.input, source)]),
                    &[],
                )?;
                // A failed request drops its advanced cursor. The previously
                // committed prefix is sufficient to resume on retry.
                if let Some(cursor) = cursor {
                    const CACHED_DIRECTORIES: usize = 16;
                    if device.cursors.len() == CACHED_DIRECTORIES {
                        device.cursors.pop_front();
                    }
                    device.cursors.push_back(cursor);
                }
            }
            if !listing.eof {
                return Ok(reply);
            }
        }
        let mut after = offset.saturating_sub(LOCAL) as u64;
        while after < LOCAL_COOKIE {
            let Some((name, id)) = local.next_child(live, after)? else {
                break;
            };
            after = id;
            if inode.origin.is_some() && listing.kind(device.inputs(self)?, &name)?.is_some() {
                continue;
            }
            if !append_entry(&mut reply, size, LOCAL + id as usize, &name, local, live, 0)? {
                break;
            }
        }
        Ok(reply)
    }

    // Linux uses the size reported by LOOKUP to bound cached reads. Remember
    // the first size we actually report, even if the guest only calls stat.
    // Replay must answer the same query without consulting the host.
    fn observe(&self, device: &mut Observations, inode: &mut Inode) -> Result<()> {
        let (Some(origin), Data::File(file)) = (&inode.origin, &mut inode.data) else {
            return Ok(());
        };
        if file.observed {
            return Ok(());
        }
        let root = device.inputs(self)?;
        let mut input = read_inode(root, origin.input)?;
        let Data::File(saved) = &input.data else {
            anyhow::bail!("invalid source input")
        };
        let len = if saved.observed {
            inode.times = input.times;
            saved.len
        } else {
            self.branch
                .context("uncaptured VirtioFS metadata during replay")?;
            let (times, len) = if let Some(parent) = &device.parent {
                let original = read_inode(parent, origin.input)?;
                let Data::File(file) = original.data else {
                    anyhow::bail!("invalid recorded file")
                };
                ensure!(file.observed, "uncaptured VirtioFS prefix metadata");
                (original.times, file.len as u64)
            } else {
                let path = self.input_path(&device.catalog, &input)?;
                let meta = fs::symlink_metadata(&path)?;
                ensure!(
                    meta.is_file(),
                    "expected regular file at {}",
                    path.display()
                );
                let pinned =
                    pinned_mount_digest(&device.catalog, &self.root, input.mount)?.is_some();
                let times = if pinned {
                    Times::default()
                } else {
                    Times::host(&meta)
                };
                (times, meta.len())
            };
            input.times = times;
            inode.times = times;
            input.data = input_data(len, true)?;
            let root = device.inputs(self)?;
            save(
                root,
                root.state.next,
                Changes::from([(origin.input, input)]),
                &[],
            )?;
            len as usize
        };
        file.len = len;
        file.base = len;
        file.observed = true;
        Ok(())
    }

    fn read(
        &self,
        device: &mut Observations,
        store: &Layer,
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
        live.fetch_range(store, offset, offset + out.len(), false)?;
        let original = live.fill(store, offset, &mut out)?;
        if original.is_empty() {
            return Ok(out);
        }
        let id = node.origin.as_ref().context("missing input origin")?.input;
        let root = device.inputs(self)?;
        let mut input = read_inode(root, id)?;
        let Data::File(saved) = &mut input.data else {
            anyhow::bail!("invalid source input")
        };
        saved.fetch(root, offset, offset + out.len())?;
        let mut gaps = Vec::new();
        for span in original {
            gaps.extend(saved.fill(
                root,
                span.start,
                &mut out[span.start - offset..span.end - offset],
            )?);
        }
        if gaps.is_empty() {
            return Ok(out);
        }

        self.branch
            .context("uncaptured VirtioFS input during replay")?;
        let fingerprint = if let Some(parent) = &device.parent {
            let original = read_inode(parent, id)?;
            let Data::File(mut file) = original.data else {
                anyhow::bail!("invalid recorded file")
            };
            file.fetch_range(parent, offset, offset + out.len(), false)?;
            for span in &gaps {
                let bytes = &mut out[span.start - offset..span.end - offset];
                ensure!(
                    file.fill(parent, span.start, bytes)?.is_empty(),
                    "uncaptured VirtioFS prefix bytes"
                );
            }
            original
                .origin
                .and_then(|o| o.captured)
                .context("missing recorded stat")?
        } else {
            let path = self.input_path(&device.catalog, &input)?;
            let host = open_file(&path)
                .with_context(|| format!("opening mounted source {}", path.display()))?;
            let meta = host.metadata()?;
            ensure!(
                meta.is_file(),
                "expected regular source file at {}",
                path.display()
            );
            for span in &gaps {
                let bytes = &mut out[span.start - offset..span.end - offset];
                host.read_exact_at(bytes, span.start as u64)
                    .with_context(|| {
                        format!(
                            "reading mounted source {} at {}",
                            path.display(),
                            span.start
                        )
                    })?;
            }
            let fingerprint = stamp(&meta);
            ensure!(
                stamp(&host.metadata()?) == fingerprint,
                "source changed during read: {}",
                path.display()
            );
            fingerprint
        };
        let root = device.inputs(self)?;
        let Data::File(saved) = &mut input.data else {
            unreachable!()
        };
        let mut batch = Vec::new();
        for span in gaps {
            let bytes = &out[span.start - offset..span.end - offset];
            saved.write(span.start, bytes, root.next_blob, &mut batch);
        }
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
        save(root, root.state.next, Changes::from([(id, input)]), &batch)?;
        Ok(out)
    }
}

mod validate;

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
        for (i, t) in [self.times.access, self.times.modified, self.times.changed]
            .into_iter()
            .enumerate()
        {
            a[24 + 8 * i..32 + 8 * i].copy_from_slice(&t.seconds.to_le_bytes());
            a[48 + 4 * i..52 + 4 * i].copy_from_slice(&t.nanos.to_le_bytes());
        }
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

fn append_entry(
    reply: &mut Vec<u8>,
    size: usize,
    cookie: usize,
    name: &str,
    directory: &Directory,
    store: &Layer,
    kind: u32,
) -> Result<bool> {
    let mut local = Directory {
        id: directory.id,
        ..Default::default()
    };
    local.lookup(store, name)?;
    if local.missing.contains(name) {
        return Ok(true);
    }
    if reply.len() + (24 + name.len()).next_multiple_of(8) > size {
        return Ok(false);
    }
    let (child, kind) = match local.entries.get(name) {
        Some(id) => (*id, read_inode(store, *id)?.mode >> 12),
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

impl SourceConfig {
    pub(crate) fn reset(&self) {
        if let Ok(mut guard) = self.requests.0.lock() {
            *guard = None;
        }
    }

    pub(crate) fn flush(&self, current: &Hash) -> Result<()> {
        if self.branch.is_none() {
            return Ok(());
        }
        let mut guard = self
            .requests
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("VirtioFS connection poisoned"))?;
        if let Some(device) = guard.as_mut()
            && let Some(db) = &device.guest
        {
            if db.key == *current && db.state.parent == Some(*current) {
                return Ok(());
            }
            if db.key == *current {
                if !db.sql.is_autocommit() {
                    db.sql.execute_batch("COMMIT")?;
                }
                db.seal(Some(*current))?;
            }
            device.guest = None;
        }
        Ok(())
    }

    #[cfg(test)]
    fn request(&self, current: &mut Hash, req: &[u8], now: Timestamp) -> Result<Option<Vec<u8>>> {
        self.request_at(current, req, now, 0)
    }

    /// Returns None for requests handled by the coverage transport.
    pub(crate) fn request_at(
        &self,
        current: &mut Hash,
        req: &[u8],
        now: Timestamp,
        slice_ns: u64,
    ) -> Result<Option<Vec<u8>>> {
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
        let device = match connection.as_mut() {
            Some(d) => d,
            None => connection.insert(Device {
                guest: None,
                observations: Observations {
                    catalog: Objects::open(&self.database, false)?,
                    input: None,
                    parent: None,
                    cursors: Default::default(),
                },
            }),
        };
        if device.guest.as_ref().is_none_or(|g| g.key != *current) {
            let layer = Layer::child(&self.database, *current, self.branch.is_none())?;
            layer.sql.execute_batch("BEGIN")?;
            device.guest = Some(layer);
        }
        let store = device.guest.as_mut().context("missing source device")?;
        let device = &mut device.observations;
        if let Some((cut, parent)) = self.prefix {
            if slice_ns > cut || cut == 0 {
                device.parent = None;
            } else if device.parent.is_none() {
                device.parent = Some(Layer::child(&self.database, parent, true)?);
            }
        }
        if op == 1
            && let Some(key) = name(body)
        {
            self.discover(device, store, current, id, key)?;
        }
        let mut next = store.state.next;
        if id >= next {
            return err(2);
        }
        let mut inode = read_inode(store, id)?;
        let mut changes = Changes::new();
        let mut batch = Vec::new();
        let mut reply = Vec::new();
        if inode.read_only && matches!(op, 4 | 6 | 8..=13 | 16 | 35 | 45) {
            return err(30);
        }
        // Linux FUSE UAPI opcodes and errno values are the same on both guest architectures.
        match op {
            1 => {
                // LOOKUP
                let Data::Directory(entries) = &mut inode.data else {
                    return err(20);
                };
                let Some(key) = name(body) else {
                    return err(22);
                };
                entries.lookup(store, key)?;
                let Some(child) = entries.entries.get(key) else {
                    return err(2);
                };
                let mut target = read_inode(store, *child)?;
                self.observe(device, &mut target)?;
                return ok(&target.entry(*child));
            }
            3 | 4 => {
                // GETATTR, SETATTR
                if op == 4 {
                    if body.len() < 88 {
                        return err(22);
                    }
                    self.observe(device, &mut inode)?;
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
                        let Data::File(file) = &mut inode.data else {
                            return err(21);
                        };
                        let len = size as usize;
                        file.fetch(store, len, len)?;
                        file.truncate(len);
                        inode.times.touch(now);
                    }
                    if !inode.times.setattr(body, now) {
                        return err(22);
                    }
                } else {
                    self.observe(device, &mut inode)?;
                }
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
                entries.lookup(store, key)?;
                if entries.entries.contains_key(key) {
                    return err(17);
                }
                let child = next;
                if child >= LOCAL_COOKIE {
                    return err(28);
                }
                next += 1;
                let node = Inode {
                    times: Times {
                        access: now,
                        modified: now,
                        changed: now,
                    },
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
                entries.lookup(store, key)?;
                let Some(child) = entries.entries.remove(key) else {
                    return err(2);
                };
                entries.missing.insert(key.to_string());
                let removed = read_inode(store, child)?;
                match &removed.data {
                    Data::Directory(_) if op == 10 => return err(21),
                    Data::Directory(_)
                        if !self.listing(device, store, &removed, 0, 280)?.is_empty() =>
                    {
                        return err(39);
                    }
                    Data::Directory(_) => {}
                    _ if op == 11 => return err(20),
                    _ => {}
                }
                // Keep the inode alive for descriptors opened before unlink.
                let mut removed = removed;
                removed.times.changed = now;
                changes.insert(child, removed);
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
                entries.lookup(store, old)?;
                let Some(child) = entries.entries.remove(old) else {
                    return err(2);
                };
                entries.missing.insert(old.to_owned());
                if new_id < 3 || new_id >= next {
                    return err(18);
                }
                let mut target = if new_id == id {
                    None
                } else {
                    Some(read_inode(store, new_id)?)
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
                if id == new_id && old == new {
                    return ok(&[]);
                }
                let mut moved = read_inode(store, child)?;
                moved.times.changed = now;
                dest.lookup(store, new)?;
                if let Some(existing) = dest.entries.get(new) {
                    if flags == 1 {
                        return err(17);
                    }
                    let is_dir = matches!(moved.data, Data::Directory(_));
                    let mut replaced = read_inode(store, *existing)?;
                    match &replaced.data {
                        Data::Directory(_) if !is_dir => return err(21),
                        Data::Directory(_)
                            if !self.listing(device, store, &replaced, 0, 280)?.is_empty() =>
                        {
                            return err(39);
                        }
                        Data::Directory(_) => {}
                        _ if is_dir => return err(20),
                        _ => {}
                    }
                    replaced.times.changed = now;
                    changes.insert(*existing, replaced);
                }
                changes.insert(child, moved);
                dest.missing.remove(new);
                dest.entries.insert(new.to_owned(), child);
                if let Some(mut other) = target {
                    other.times.touch(now);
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
                    reply = self.listing(device, store, &inode, offset, size)?;
                    return ok(&reply);
                }
                if !matches!(inode.data, Data::File(_)) {
                    return err(21);
                }
                if op == 15 {
                    if size == 0 {
                        return ok(&[]);
                    }
                    self.observe(device, &mut inode)?;
                    return ok(&self.read(device, store, &inode, offset, size)?);
                }
                if offset.checked_add(size).is_none_or(|end| end > MAX_FILE) {
                    return err(27);
                }
                if body.len() != 40 + size {
                    return err(22);
                }
                if size != 0 {
                    self.observe(device, &mut inode)?;
                    inode.times.touch(now);
                    let Data::File(file) = &mut inode.data else {
                        unreachable!()
                    };
                    file.fetch(store, offset, offset + size)?;
                    file.write(offset, &body[40..], store.next_blob, &mut batch);
                }
                reply.extend((size as u64).to_le_bytes());
            }
            _ => return err(38),
        }
        if matches!(op, 6 | 8..=12 | 35 | 45) {
            inode.times.touch(now);
        }
        changes.insert(id, inode);
        *current = save(store, next, changes, &batch)?;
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
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let traverse = dir.join("traverse-only");
            fs::create_dir_all(traverse.join("child")).unwrap();
            fs::write(traverse.join("child/data"), "ok").unwrap();
            fs::set_permissions(&traverse, fs::Permissions::from_mode(0o111)).unwrap();
            let opened = open_file(&traverse.join("child/data"));
            fs::set_permissions(&traverse, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(opened.is_ok(), "O_PATH must traverse execute-only parent dirs");
        }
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
        let response = config
            .request(root, &request, Timestamp::default())?
            .unwrap();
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
        let store = Layer::child(&db, snapshot, true)?;
        let Data::File(mut saved) = read_inode(&store, 3)?.data else {
            unreachable!()
        };
        saved.fetch(&store, 0, 10)?;
        assert_eq!(saved.extents.len(), 1);
        let one = &saved.extents[&4];
        assert_eq!(store.get(one.blob)?.unwrap(), b"4");
        assert!(store.get(2)?.is_none());

        fs::write(&input, b"abcdefghij")?;
        io(&config, &mut live, 6, 2, Some(b"XY"))?;
        assert_eq!(io(&config, &mut live, 3, 6, None)?, b"d4fXYi");
        let after = config.inputs()?;
        let store = Layer::child(&db, after, true)?;
        let Data::File(mut saved) = read_inode(&store, 3)?.data else {
            unreachable!()
        };
        saved.fetch(&store, 0, 10)?;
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
        parent.write(0, &vec![7; 3 * BLOCK], 1, &mut batch);
        let mut child = parent.clone();
        batch.clear();
        child.write(BLOCK - 1, b"ab", 4, &mut batch);
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].1, b"a");
        assert_eq!(batch[1].1, b"b");
        assert_eq!(child.extents[&0].blob, parent.extents[&0].blob);
        assert_eq!(
            child.extents[&(BLOCK + 1)].blob,
            parent.extents[&BLOCK].blob
        );
        assert_eq!(child.extents[&(BLOCK + 1)].skip, 1);
        child.truncate(BLOCK);
        child.truncate(3 * BLOCK);
        child.validate().unwrap();
        assert_eq!(child.extents.len(), 2);
        assert_eq!(child.extents[&(BLOCK - 1)].len, 1);
        assert_eq!(parent.extents.len(), 3);
    }

    fn lookup(config: &SourceConfig, root: &mut Hash, parent: u64, name: &str) -> Result<u64> {
        let mut req = vec![0; 40];
        req[4..8].copy_from_slice(&1u32.to_le_bytes());
        req[16..24].copy_from_slice(&parent.to_le_bytes());
        req.extend_from_slice(name.as_bytes());
        req.push(0);
        let resp = config.request(root, &req, Timestamp::default())?.unwrap();
        assert_eq!(&resp[4..8], &[0; 4], "lookup {name} failed");
        Ok(le_u64(&resp[16..24]))
    }

    fn read_inode_bytes(
        config: &SourceConfig,
        root: &mut Hash,
        inode: u64,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>> {
        let mut req = vec![0; 80];
        req[4..8].copy_from_slice(&15u32.to_le_bytes());
        req[16..24].copy_from_slice(&inode.to_le_bytes());
        req[48..56].copy_from_slice(&offset.to_le_bytes());
        req[56..60].copy_from_slice(&size.to_le_bytes());
        let resp = config.request(root, &req, Timestamp::default())?.unwrap();
        assert_eq!(&resp[4..8], &[0; 4], "read inode {inode} failed");
        Ok(resp[16..].to_vec())
    }

    #[test]
    fn fast_restart_reset_avoids_stale_input_inode_reuse() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("falsim-source-restart-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mount = dir.join("app");
        fs::create_dir_all(&mount)?;
        fs::write(mount.join("alpha"), b"ALPHA_BYTES_0001")?;
        fs::write(mount.join("beta"), b"BETA_BYTES_0002")?;
        fs::write(mount.join("common"), b"COMMON")?;
        let db = dir.join(falsim_store::DATABASE);
        use diesel::connection::SimpleConnection;
        falsim_store::connect_sqlite(&db, "rwc")?.batch_execute(include_str!(
            "../../falsim-core/migrations/0005_source_objects/up.sql"
        ))?;

        let boot1 = SourceConfig::prepare(db.clone(), &[(mount.clone(), true)], 0, 0)?;
        let boot2 = boot1.clone();
        let mut root1 = boot1.root;
        let mut root2 = boot2.root;

        // Pre-warm boot2's cached Observations.input connection (simulating a parked
        // fast-restart template VM before boot1 allocates further input inodes).
        let common2 = lookup(&boot2, &mut root2, 3, "common")?;
        assert_eq!(read_inode_bytes(&boot2, &mut root2, common2, 0, 6)?, b"COMMON");

        // Boot1 discovers and reads `alpha`, advancing shared next_inode on disk.
        let alpha1 = lookup(&boot1, &mut root1, 3, "alpha")?;
        assert_eq!(
            read_inode_bytes(&boot1, &mut root1, alpha1, 0, 16)?,
            b"ALPHA_BYTES_0001"
        );

        // Fast-restart rewinds boot2 (which resets cached SQLite input layers).
        boot2.reset();
        root2 = boot2.root;

        // Boot2 discovers `beta` and MUST allocate a distinct input inode, never
        // colliding with `alpha`'s inode or reading `alpha`'s recorded bytes.
        let beta2 = lookup(&boot2, &mut root2, 3, "beta")?;
        assert_eq!(
            read_inode_bytes(&boot2, &mut root2, beta2, 0, 15)?,
            b"BETA_BYTES_0002"
        );
        let alpha2 = lookup(&boot2, &mut root2, 3, "alpha")?;
        assert_ne!(alpha2, beta2);
        assert_eq!(
            read_inode_bytes(&boot2, &mut root2, alpha2, 0, 16)?,
            b"ALPHA_BYTES_0001"
        );

        drop((boot1, boot2));
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn pinned_source_digests_normalize_root_identity_and_reject_invalid() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        assert!(parse_source_digests("not-json").is_err());
        assert!(parse_source_digests(r#"{"relative/path":"0000000000000000000000000000000000000000000000000000000000000000"}"#).is_err());
        assert!(parse_source_digests(r#"{"/abs/path":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#).is_err());
        assert!(parse_source_digests(r#"{"/abs/path":"0000000000000000000000000000000000000000000000000000000000000000/../escape"}"#).is_err());

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();

        struct EnvGuard;
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                // SAFETY: serialized by ENV_LOCK in this unit test.
                unsafe { std::env::remove_var("FALSIM_SOURCE_DIGESTS") };
            }
        }
        let _env = EnvGuard;

        let base = std::env::temp_dir().join(format!("falsim-source-pinned-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir_a = base.join("worker-a/mounts/app");
        let dir_b = base.join("worker-b/different/place");
        fs::create_dir_all(&dir_a)?;
        fs::create_dir_all(&dir_b)?;
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&dir_b, fs::Permissions::from_mode(0o755))?;
        fs::write(dir_a.join("z_file"), b"hello")?;
        fs::write(dir_a.join("a_file"), b"world")?;
        fs::write(dir_b.join("a_file"), b"world")?;
        fs::write(dir_b.join("z_file"), b"hello")?;

        let canon_a = dir_a.canonicalize()?;
        let canon_b = dir_b.canonicalize()?;
        let digest = "a".repeat(64);
        let map = serde_json::json!({
            canon_a.to_str().unwrap(): digest,
            canon_b.to_str().unwrap(): digest,
        });
        // SAFETY: serialized by ENV_LOCK in this unit test.
        unsafe { std::env::set_var("FALSIM_SOURCE_DIGESTS", map.to_string()) };

        let db_a = base.join("a").join(falsim_store::DATABASE);
        let db_b = base.join("b").join(falsim_store::DATABASE);
        fs::create_dir_all(db_a.parent().unwrap())?;
        fs::create_dir_all(db_b.parent().unwrap())?;
        use diesel::connection::SimpleConnection;
        for db in [&db_a, &db_b] {
            falsim_store::connect_sqlite(db, "rwc")?.batch_execute(include_str!(
                "../../falsim-core/migrations/0005_source_objects/up.sql"
            ))?;
        }

        let cfg_a = SourceConfig::prepare(db_a.clone(), &[(dir_a.clone(), true)], 0, 0)?;
        let cfg_b = SourceConfig::prepare(db_b.clone(), &[(dir_b.clone(), true)], 0, 0)?;
        assert_eq!(cfg_a.root, cfg_b.root, "pinned root hash must match across worker paths and root modes");

        let mut root_a = cfg_a.root;
        let mut root_b = cfg_b.root;
        let id_a = lookup(&cfg_a, &mut root_a, 3, "a_file")?;
        let id_b = lookup(&cfg_b, &mut root_b, 3, "a_file")?;
        assert_eq!(id_a, id_b);
        assert_eq!(cfg_a.inputs()?, cfg_b.inputs()?, "pinned child lookup inputs must match across workers");
        assert!(cfg_a.matches_mounts(&[(dir_a.clone(), true)])?);

        drop((cfg_a, cfg_b));
        fs::remove_dir_all(base)?;
        Ok(())
    }
}
