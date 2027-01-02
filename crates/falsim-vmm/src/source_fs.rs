//! VirtioFS source mounts. Guest edits and observed inputs have independent
//! lifetimes. Restart keeps observations and drops guest edits.
mod sql;
use falsim_store::source::{BlockCache, EXTENT_PAGE, Layer};
use sql::{inode as read_inode, save};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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

const CACHED_OPEN_FILES: usize = 32;
const PINNED_HOST_BLOCK_CACHE_BYTES: usize = 128 * 1024 * 1024;

type CachedHostBlock = (Hash, Arc<[u8]>);

#[derive(Debug, Default)]
struct PinnedHostBlockCacheInner {
    map: std::collections::HashMap<(u64, usize), CachedHostBlock>,
    order: VecDeque<(u64, usize)>,
    bytes: usize,
}

/// Bounded in-memory cache of host blocks read from pinned read-only regular
/// file mounts (`PinnedMountFile`). Callers re-verify `content_stamp` on the
/// pinned FD before serving a hit so in-place host edits still fail closed.
#[derive(Debug, Default)]
struct PinnedHostBlockCache {
    inner: Mutex<PinnedHostBlockCacheInner>,
}

impl PinnedHostBlockCache {
    fn new() -> Self {
        Self::default()
    }

    fn get(&self, id: u64, block_start: usize) -> Option<(Hash, Arc<[u8]>)> {
        self.inner
            .lock()
            .ok()?
            .map
            .get(&(id, block_start))
            .cloned()
    }

    fn insert(&self, id: u64, block_start: usize, hash: Hash, bytes: Arc<[u8]>) {
        if bytes.len() > PINNED_HOST_BLOCK_CACHE_BYTES {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let key = (id, block_start);
        let len = bytes.len();
        if let Some((_, prev)) = guard.map.insert(key, (hash, bytes)) {
            guard.bytes = guard.bytes.saturating_sub(prev.len());
            guard.bytes += len;
            return;
        }
        guard.order.push_back(key);
        guard.bytes += len;
        while guard.bytes > PINNED_HOST_BLOCK_CACHE_BYTES {
            let Some(evict) = guard.order.pop_front() else {
                break;
            };
            if let Some((_, removed)) = guard.map.remove(&evict) {
                guard.bytes = guard.bytes.saturating_sub(removed.len());
            }
        }
    }
}

#[derive(Debug)]
struct CachedHostFile {
    path: PathBuf,
    file: fs::File,
    fingerprint: Hash,
    pinned: bool,
}

#[derive(Debug)]
struct PinnedMountFile {
    binding_path: PathBuf,
    actual_path: PathBuf,
    file: fs::File,
    fingerprint: Hash,
    /// `(dev, ino, len, mtime, mtime_nsec)` without `ctime`, because `unlink` /
    /// `rename` of a rebuilt binary bumps `ctime` (link count change) without
    /// modifying any file bytes, while in-place writes bump `mtime` or `len`.
    content_fingerprint: Hash,
    len: u64,
    mode: u32,
    times: Times,
}

/// Host source mount binding passed to [`SourceConfig::prepare_with_bindings`].
#[derive(Clone, Debug)]
pub struct SourceBinding {
    pub actual_path: PathBuf,
    /// Optional logical canonical path hashed into the boot root identity when
    /// replaying from a content-addressed frozen copy after the original host
    /// file was rebuilt or removed.
    pub binding_path: Option<PathBuf>,
    pub read_only: bool,
    /// When true, symlinks whose targets escape the mount root are materialized
    /// as regular files or directories (falling back to raw symlinks on cycles
    /// or dangling targets).
    pub follow_external_symlinks: bool,
    /// Optional preserved `[mtime_s, mtime_ns, ctime_s, ctime_ns]` for a
    /// frozen regular-file mount so guest `stat()` stays identical across
    /// reproducer fallbacks.
    pub times_override: Option<[i64; 4]>,
}

/// Content-addressed copy of a mounted regular file frozen on reproducer
/// export so `replay-repro` reproduces even after rebuild or deletion of the
/// original binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenSourceFile {
    pub mount_index: usize,
    pub canonical_source: PathBuf,
    pub blake3_hash: String,
    pub pinned_path: PathBuf,
    pub times: [i64; 4],
}

/// Self-contained host-input check exported into `repro.json` so
/// `replay-repro` fails closed when a directory mount changes or disappears
/// without relying on the original explore session's `clusters.db`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedInput {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_path: Option<String>,
    pub kind: ObservedInputKind,
}

/// Expected host state for an [`ObservedInput`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ObservedInputKind {
    File {
        blake3: String,
    },
    StatFile {
        len: u64,
    },
    Dir {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entries: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        missing: Vec<String>,
    },
    Link {
        target: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        follow_external: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mount_root: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relative: Option<String>,
    },
}

impl ObservedInput {
    /// Verifies this recorded host input against the current host filesystem.
    pub fn verify(&self) -> Result<()> {
        let path = Path::new(&self.path);
        if let Some(lp) = &self.link_path {
            let resolved = fs::canonicalize(lp).with_context(|| {
                format!("reproducer external symlink {lp:?} missing or broken since export")
            })?;
            ensure!(
                resolved == path,
                "reproducer external symlink {lp:?} changed target since export (expected {:?}, got {:?})",
                self.path,
                resolved
            );
        }
        match &self.kind {
            ObservedInputKind::File { blake3: expected } => {
                let actual = blake3_file_hex(path).with_context(|| {
                    format!(
                        "reproducer source file {:?} missing or unreadable since export",
                        self.path
                    )
                })?;
                ensure!(
                    actual == *expected,
                    "reproducer source file {:?} changed since export (expected blake3 {expected}, got {actual})",
                    self.path
                );
            }
            ObservedInputKind::StatFile { len } => {
                let meta = fs::symlink_metadata(path).with_context(|| {
                    format!("reproducer source file {:?} missing since export", self.path)
                })?;
                ensure!(
                    meta.is_file() && meta.len() == *len,
                    "reproducer source file {:?} changed since export",
                    self.path
                );
            }
            ObservedInputKind::Dir { entries, missing } => {
                let meta = fs::metadata(path).with_context(|| {
                    format!(
                        "reproducer source directory {:?} missing since export",
                        self.path
                    )
                })?;
                ensure!(
                    meta.is_dir(),
                    "reproducer source directory {:?} is no longer a directory",
                    self.path
                );
                for name in missing {
                    let child = path.join(name);
                    ensure!(
                        fs::symlink_metadata(&child).is_err(),
                        "reproducer source directory {:?} gained previously absent entry {:?}",
                        self.path,
                        name
                    );
                }
                if let Some(expected) = entries {
                    let actual = sorted_dir_names(path)?;
                    ensure!(
                        actual == *expected,
                        "reproducer source directory {:?} listing changed since export",
                        self.path
                    );
                }
            }
            ObservedInputKind::Link {
                target,
                follow_external,
                mount_root,
                relative,
            } => {
                let actual = fs::read_link(path).with_context(|| {
                    format!("reproducer symlink {:?} missing since export", self.path)
                })?;
                ensure!(
                    actual.to_string_lossy() == *target,
                    "reproducer symlink {:?} changed target since export",
                    self.path
                );
                if *follow_external
                    && let (Some(parent), Some(name), Some(rel)) = (
                        path.parent(),
                        path.file_name().and_then(|n| n.to_str()),
                        relative.as_deref(),
                    )
                    && !is_internal_link(Path::new(target), Path::new(rel))
                    && let Ok((_, target_meta)) = resolve_external_symlink(
                        parent,
                        mount_root.as_deref().map(Path::new),
                        name,
                    )
                    && matches!(target_meta.mode() & 0o170000, DIR | REG)
                {
                    anyhow::bail!(
                        "reproducer dangling symlink {:?} now resolves to an external file or directory",
                        self.path
                    );
                }
            }
        }
        Ok(())
    }
}

fn sorted_dir_names(path: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path)
        .with_context(|| format!("reading source directory {}", path.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if matches!(name.as_ref(), "." | ".." | ".falsim") {
            continue;
        }
        names.push(name.into_owned());
    }
    names.sort();
    Ok(names)
}

static NEXT_FREEZE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct SharedInput {
    layer: Layer,
    branch_head: Option<(i64, i64)>,
    dirty: bool,
    cursors: VecDeque<HostCursor>,
    // Cached resolved `(host_path, is_pinned)` per input inode id; cleared
    // whenever the input head changes or the device resets.
    input_paths: BTreeMap<u64, (PathBuf, bool)>,
    // Bounded LRU of already-opened host file descriptors for gap reads.
    // Unpinned mounts re-verify `symlink_metadata` + `fstat` stamp before reuse.
    open_files: VecDeque<(u64, CachedHostFile)>,
}

impl SharedInput {
    fn new(layer: Layer, branch_head: Option<(i64, i64)>) -> Self {
        Self {
            layer,
            branch_head,
            dirty: false,
            cursors: VecDeque::new(),
            input_paths: BTreeMap::new(),
            open_files: VecDeque::new(),
        }
    }

    fn take_cached_file(&mut self, id: u64) -> Option<CachedHostFile> {
        let pos = self.open_files.iter().position(|(k, _)| *k == id)?;
        self.open_files.remove(pos).map(|(_, v)| v)
    }

    fn put_cached_file(&mut self, id: u64, entry: CachedHostFile) {
        if let Some(pos) = self.open_files.iter().position(|(k, _)| *k == id) {
            self.open_files.remove(pos);
        }
        if self.open_files.len() >= CACHED_OPEN_FILES {
            self.open_files.pop_front();
        }
        self.open_files.push_back((id, entry));
    }
}

#[derive(Debug)]
struct Device {
    guest: Option<Layer>,
    observed_files: BTreeMap<u64, (usize, Times)>,
    observations: Observations,
}

#[derive(Debug)]
struct Observations {
    catalog: Objects,
    // Used when `config.owner` is `None` (replay / unowned branch). When
    // `config.owner` is `Some`, the live `SharedInput` lives on `Arc<Branch>`
    // so same-process clones share one exclusive SQLite connection.
    local_input: Option<SharedInput>,
    // During a finished recording fork the parent supplies host responses
    // only for the prefix. The new head accumulates exactly those requests.
    parent: Option<Layer>,
}

impl Observations {
    fn with_input<R>(
        &mut self,
        config: &SourceConfig,
        f: impl FnOnce(&Objects, Option<&Layer>, &mut SharedInput) -> Result<R>,
    ) -> Result<R> {
        let parent = self.parent.as_ref();
        if let Some(owner) = &config.owner {
            let mut guard = owner
                .input
                .lock()
                .map_err(|_| anyhow::anyhow!("VirtioFS input lock poisoned"))?;
            if guard.is_none() {
                let id = config.branch.context("missing VirtioFS branch id")?;
                let head = self.catalog.cursor(id)?;
                let db = if config.ephemeral_inputs {
                    Layer::inputs_writer_in_memory(&config.database, id, head)?
                } else {
                    Layer::inputs_writer(&config.database, id, head)?
                };
                *guard = Some(SharedInput::new(db, Some((id, head.epoch))));
            }
            let shared = guard.as_mut().context("missing source inputs")?;
            f(&self.catalog, parent, shared)
        } else {
            if self.local_input.is_none() {
                let (db, branch_head) = match config.branch {
                    Some(id) => {
                        let head = self.catalog.cursor(id)?;
                        (
                            Layer::inputs_writer(&config.database, id, head)?,
                            Some((id, head.epoch)),
                        )
                    }
                    None => (Layer::child(&config.database, config.inputs, true)?, None),
                };
                self.local_input = Some(SharedInput::new(db, branch_head));
            }
            let shared = self.local_input.as_mut().context("missing source inputs")?;
            f(&self.catalog, parent, shared)
        }
    }

    fn flush_local_input(&mut self) -> Result<()> {
        if let Some(shared) = self.local_input.take() {
            shared.layer.commit()?;
            drop(shared);
        }
        Ok(())
    }

    fn commit_local_input(&mut self) -> Result<()> {
        if let Some(shared) = self.local_input.as_mut()
            && shared.dirty
        {
            shared.layer.commit_and_begin()?;
            shared.dirty = false;
        }
        Ok(())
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
    #[serde(skip)]
    block_cache: Arc<BlockCache>,
    #[serde(skip)]
    pinned_block_cache: Arc<PinnedHostBlockCache>,
    #[serde(skip)]
    pinned_files: Arc<BTreeMap<u64, PinnedMountFile>>,
    /// Serialized `(dev, ino, len, mtime, mtime_nsec)` content fingerprints for
    /// read-only regular-file mounts so deserialized workers (macOS HVF /
    /// multi-worker explore) and rebound startup configs fail closed if the
    /// host binary is swapped or overwritten mid-campaign.
    #[serde(default)]
    pinned_file_stamps: BTreeMap<u64, Hash>,
    /// Full `(dev, ino, len, mtime, mtime_nsec, ctime, ctime_nsec)` fingerprints
    /// for pinned read-only regular-file mounts so reopened and descriptor-less
    /// workers also fail closed on timestamp-preserving in-place edits.
    #[serde(default)]
    pinned_file_full_stamps: BTreeMap<u64, Hash>,
    /// Preserved `[mtime_s, mtime_ns, ctime_s, ctime_ns]` for pinned read-only
    /// regular-file mounts so out-of-process workers can re-open pinned FDs
    /// with identical guest-visible timestamps.
    #[serde(default)]
    pinned_file_times: BTreeMap<u64, [i64; 4]>,
    /// Initial `content_stamp` for writable regular-file mounts, checked only
    /// on reproducer export (`freeze_regular_mounts`) so pre-export host edits
    /// are caught without breaking lazy first-observation reads.
    #[serde(default)]
    rw_file_stamps: BTreeMap<u64, Hash>,
    /// When true (exploration branches), keep same-process observed input
    /// layers in memory until `flush()` / `inputs()` materializes and seals
    /// them, avoiding per-branch working-file writes and WAL checkpoints on
    /// passing rewinds. Interactive `ClusterSession`s keep this `false` so
    /// `commit_inputs()` writes observed bytes to `sqlite.sources/input-*`
    /// immediately.
    #[serde(default)]
    ephemeral_inputs: bool,
}

#[derive(Debug)]
struct Branch {
    database: PathBuf,
    id: i64,
    pid: u32,
    input: Mutex<Option<SharedInput>>,
}

impl Drop for Branch {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.input.lock() {
            *guard = None;
        }
        if self.pid == std::process::id()
            && let Ok(store) = Objects::open(&self.database, true)
        {
            let _ = store.release(self.id);
        }
    }
}

fn content_stamp(meta: &fs::Metadata) -> Hash {
    let mut key = blake3::Hasher::new_derive_key("falsim source content stat v1");
    for value in [
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime() as u64,
        meta.mtime_nsec() as u64,
    ] {
        key.update(&value.to_le_bytes());
    }
    *key.finalize().as_bytes()
}

/// Verifies an open [`PinnedMountFile`] before serving a guest read or
/// first metadata observation.
///
/// Returns `Ok(true)` when the full stat fingerprint (including `ctime`) still
/// matches (allowing fast cached block hits). Returns `Ok(false)` ONLY when
/// `ctime` changed because the unmodified inode was confirmed unlinked
/// (`nlink == 0`), missing at `actual_path` (`NotFound`), or replaced by a
/// different `(dev, ino)` at `actual_path`. Any lookup error other than
/// `NotFound` (such as `EACCES` or `EIO`), any `(dev, ino, len, mtime)` change,
/// or any `ctime` change while `actual_path` still points to the same linked
/// `(dev, ino)` fails closed.
fn verify_pinned_file_for_read(pinned: &PinnedMountFile) -> Result<bool> {
    let fd_meta = pinned.file.metadata()?;
    ensure!(
        content_stamp(&fd_meta) == pinned.content_fingerprint,
        "mounted source file changed during run: {}",
        pinned.binding_path.display()
    );
    if stamp(&fd_meta) == pinned.fingerprint {
        return Ok(true);
    }
    if fd_meta.nlink() > 0 {
        match fs::symlink_metadata(&pinned.actual_path) {
            Ok(path_meta)
                if path_meta.dev() == fd_meta.dev() && path_meta.ino() == fd_meta.ino() =>
            {
                anyhow::bail!(
                    "mounted source file changed during run: {}",
                    pinned.binding_path.display()
                );
            }
            Ok(_) => {
                // Confirmed replacement at `actual_path` (different dev/ino).
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Confirmed unlink or rename away from `actual_path`.
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "verifying pinned source path {}",
                        pinned.actual_path.display()
                    )
                });
            }
        }
    }
    Ok(false)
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
    modified: Timestamp,
    changed: Timestamp,
}

impl Times {
    fn host(meta: &fs::Metadata) -> Self {
        Self {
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

    fn to_raw(self) -> [i64; 4] {
        [
            self.modified.seconds,
            i64::from(self.modified.nanos),
            self.changed.seconds,
            i64::from(self.changed.nanos),
        ]
    }

    fn from_raw(raw: [i64; 4]) -> Self {
        Self {
            modified: Timestamp {
                seconds: raw[0],
                nanos: raw[1] as u32,
            },
            changed: Timestamp {
                seconds: raw[2],
                nanos: raw[3] as u32,
            },
        }
    }

    fn child(meta: &at::Stat) -> Self {
        Self {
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
    // Separate access times are not stored; FUSE fakes atime = mtime on read.
    fn setattr(&mut self, body: &[u8], now: Timestamp) -> bool {
        const ATIME: u32 = 1 << 4;
        const MTIME: u32 = 1 << 5;
        const MTIME_NOW: u32 = 1 << 8;
        let valid = le_u32(body);
        if valid & ATIME != 0 && le_u32(&body[56..]) >= 1_000_000_000 {
            return false;
        }
        if valid & MTIME_NOW != 0 {
            self.modified = now;
        } else if valid & MTIME != 0 {
            let nanos = le_u32(&body[60..]);
            if nanos >= 1_000_000_000 {
                return false;
            }
            self.modified = Timestamp {
                seconds: le_u64(&body[40..]) as i64,
                nanos,
            };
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
    // Stored per-branch in `source_inodes.target` (unused for REG/DIR):
    // - on a mount root (`input == mount + 2`): `Some(b"follow")` when external
    //   symlink materialization is enabled on that mount;
    // - on a discovered child (`input != mount + 2`): `Some(canonical_host_path)`
    //   when materialized via an external symlink.
    external_target: Option<Vec<u8>>,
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
        batch: &mut Vec<(Hash, Arc<[u8]>)>,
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
            batch.push((hash, Arc::from(bytes)));
            at += n;
        }
        self.len = self.len.max(end);
        self.observed = true;
    }

    fn write_precomputed_chunk(
        &mut self,
        start: usize,
        hash: Hash,
        data: Arc<[u8]>,
        first_blob: u64,
        batch: &mut Vec<(Hash, Arc<[u8]>)>,
    ) {
        debug_assert!(data.len() <= BLOCK && data.len() <= EXTENT_PAGE - start % EXTENT_PAGE);
        let end = start + data.len();
        self.split(start);
        self.split(end);
        let mut suffix = self.extents.split_off(&end);
        self.extents.split_off(&start);
        self.extents.append(&mut suffix);
        self.extents.insert(
            start,
            Extent {
                blob: first_blob + batch.len() as u64,
                size: data.len(),
                skip: 0,
                len: data.len(),
            },
        );
        self.writes.push((start, hash));
        batch.push((hash, data));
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
        cache: Option<&BlockCache>,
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
            let bytes = bytes(store, extent.blob, extent.size as u64, cache)?;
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

fn bytes(
    store: &Layer,
    blob: u64,
    len: u64,
    cache: Option<&BlockCache>,
) -> Result<Arc<[u8]>> {
    let data = store
        .get_shared(blob, cache)?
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

// True when `link` is a relative symlink that never escapes the root above
// `relative` (depth is the number of parent directory components of `relative`).
fn is_internal_link(link: &Path, relative: &Path) -> bool {
    if link.is_absolute() {
        return false;
    }
    let Some(mut depth) = relative.components().count().checked_sub(1) else {
        return false;
    };
    for part in link.components() {
        match part {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir if depth > 0 => depth -= 1,
            _ => return false,
        }
    }
    true
}

fn resolve_external_symlink(
    dir_path: &Path,
    mount_root: Option<&Path>,
    name: &str,
) -> Result<(PathBuf, fs::Metadata)> {
    let link_path = dir_path.join(name);
    let resolved = fs::canonicalize(&link_path)
        .with_context(|| format!("resolving external symlink {}", link_path.display()))?;
    let target_meta = fs::metadata(&resolved)
        .with_context(|| format!("reading external symlink target {}", resolved.display()))?;
    if target_meta.is_dir() {
        ensure!(
            !dir_path.starts_with(&resolved)
                && !mount_root.is_some_and(|root| root.starts_with(&resolved)),
            "directory symlink cycle at {}",
            link_path.display()
        );
    }
    Ok((resolved, target_meta))
}

// Host offsets belong to a single open directory. Only guest cookies and
// the observed sequence cross snapshots. On a cache miss, walk from the
// beginning once and skip previously returned names by indexed lookup.
#[derive(Debug)]
struct HostCursor {
    id: u64,
    stamp: Hash,
    file: fs::File,
    dir_path: PathBuf,
    mount_root: Option<PathBuf>,
    dir_relative: String,
    parent_external: bool,
    follow_external: bool,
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
    #[allow(
        clippy::too_many_arguments,
        reason = "HostCursor needs mount policy and external-symlink context to classify d_type consistently"
    )]
    fn open(
        id: u64,
        file: fs::File,
        dir_path: PathBuf,
        mount_root: Option<PathBuf>,
        dir_relative: String,
        parent_external: bool,
        follow_external: bool,
        pinned: bool,
    ) -> Result<Self> {
        #[cfg(test)]
        CURSOR_OPENS.set(CURSOR_OPENS.get() + 1);
        let mut cursor = Self {
            id,
            stamp: stamp(&file.metadata()?),
            stream: at::Dir::read_from(&file)?,
            file,
            dir_path,
            mount_root,
            dir_relative,
            parent_external,
            follow_external,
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
            let mut mode = match item.file_type() {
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
            if mode == LINK && self.follow_external {
                let link_bytes = at::readlinkat(&self.file, name, Vec::new())?.into_bytes();
                let link_os = std::ffi::OsStr::from_bytes(&link_bytes);
                let check_rel = if self.parent_external || self.dir_relative.is_empty() {
                    PathBuf::from(name)
                } else {
                    PathBuf::from(format!("{}/{name}", self.dir_relative))
                };
                if !is_internal_link(Path::new(link_os), &check_rel)
                    && let Ok((_, target_meta)) =
                        resolve_external_symlink(&self.dir_path, self.mount_root.as_deref(), name)
                {
                    let target_kind = target_meta.mode() & 0o170000;
                    if matches!(target_kind, DIR | REG) {
                        mode = target_kind;
                    }
                }
            }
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

const FOLLOW_EXTERNAL_MARKER: &[u8] = b"follow";

fn is_external_node(node: &Inode) -> bool {
    node.origin
        .as_ref()
        .is_some_and(|o| o.input != node.mount + 2 && o.external_target.is_some())
}

fn mount_follows_external(db: &Layer, mount: u64) -> Result<bool> {
    let root = read_inode(db, mount + 2)?;
    Ok(root
        .origin
        .as_ref()
        .and_then(|o| o.external_target.as_deref())
        == Some(FOLLOW_EXTERNAL_MARKER))
}

#[allow(
    clippy::too_many_arguments,
    reason = "host_child takes mount context, parent path, and listing metadata to materialize external symlinks uniformly"
)]
fn host_child(
    path: &Path,
    mount_root: Option<&Path>,
    parent_external: bool,
    follow_external: bool,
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
    let raw_kind = host_mode(meta.st_mode) & 0o170000;
    let mask = if source.read_only { 0o170555 } else { 0o170777 };
    let (mode, times, data, external_path) = if raw_kind == LINK {
        let link = at::readlinkat(&fd, name, Vec::new())?.into_bytes();
        ensure!(link.len() <= 4095, "source symlink too long");
        let link_os = std::ffi::OsStr::from_bytes(&link);
        let check_rel = if parent_external {
            Path::new(name)
        } else {
            Path::new(&relative)
        };
        let resolved_external = if follow_external && !is_internal_link(Path::new(link_os), check_rel)
        {
            resolve_external_symlink(path, mount_root, name)
                .ok()
                .filter(|(_, m)| matches!(m.mode() & 0o170000, DIR | REG))
        } else {
            None
        };
        if let Some((resolved, target_meta)) = resolved_external {
            let mode = target_meta.mode() & mask;
            ensure!(
                listed.is_none_or(|kind| kind == mode >> 12),
                "previously listed source changed type: {name}"
            );
            let data = match mode & 0o170000 {
                DIR => Data::Directory(Directory::default()),
                REG => input_data(target_meta.len(), true)?,
                _ => unreachable!(),
            };
            let times = if pinned {
                Times::default()
            } else {
                Times::host(&target_meta)
            };
            (mode, times, data, Some(resolved))
        } else {
            let mode = host_mode(meta.st_mode) & mask;
            ensure!(
                listed.is_none_or(|kind| kind == mode >> 12),
                "previously listed source changed type: {name}"
            );
            let times = if pinned {
                Times::default()
            } else {
                Times::child(&meta)
            };
            (mode, times, Data::Link(link), None)
        }
    } else {
        let mode = host_mode(meta.st_mode) & mask;
        ensure!(
            listed.is_none_or(|kind| kind == mode >> 12),
            "previously listed source changed type: {name}"
        );
        let data = match mode & 0o170000 {
            DIR => Data::Directory(Directory::default()),
            REG => input_data(meta.st_size as u64, true)?,
            _ => anyhow::bail!(
                "unsupported source file type at {}",
                path.join(name).display()
            ),
        };
        let times = if pinned {
            Times::default()
        } else {
            Times::child(&meta)
        };
        let ext = parent_external.then(|| path.join(name));
        (mode, times, data, ext)
    };
    let child = Inode {
        times,
        origin: Some(Origin {
            input: id,
            relative,
            captured: None,
            external_target: external_path.map(|p| p.into_os_string().into_vec()),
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
        let bindings: Vec<SourceBinding> = mounts
            .iter()
            .map(|(path, ro)| SourceBinding {
                actual_path: path.clone(),
                binding_path: None,
                read_only: *ro,
                follow_external_symlinks: false,
                times_override: None,
            })
            .collect();
        Self::prepare_with_bindings(database, &bindings, uid, gid)
    }

    pub fn prepare_with_bindings(
        database: PathBuf,
        mounts: &[SourceBinding],
        uid: u32,
        gid: u32,
    ) -> Result<Self> {
        let mut objects = Objects::open(&database, true)?;
        let mut tree = Changes::new();
        let mut paths = Vec::new();
        let mut entries = BTreeMap::new();
        let mut bindings = blake3::Hasher::new();
        let mut pinned_files = BTreeMap::new();
        let mut pinned_file_stamps = BTreeMap::new();
        let mut pinned_file_full_stamps = BTreeMap::new();
        let mut pinned_file_times = BTreeMap::new();
        let mut rw_file_stamps = BTreeMap::new();
        let digests = pinned_source_digests()?;
        for (index, mount) in mounts.iter().enumerate() {
            let path = &mount.actual_path;
            let ro = mount.read_only;
            let meta =
                fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
            ensure!(
                meta.is_dir() || meta.is_file(),
                "source mount must be a file or directory"
            );
            let actual_canon = path.canonicalize()?;
            let binding_canon = mount
                .binding_path
                .as_ref()
                .unwrap_or(&actual_canon)
                .clone();
            let id = index as u64 + 3;
            ensure!(id < LOCAL_COOKIE, "too many source mounts");
            let pinned = digests
                .get(binding_canon.as_os_str().as_bytes())
                .map(String::as_str);
            if let Some(digest) = pinned {
                bindings.update(b"falsim-pinned-source-v1\0");
                bindings.update(blake3::hash(digest.as_bytes()).as_bytes());
            } else {
                bindings.update(blake3::hash(binding_canon.as_os_str().as_bytes()).as_bytes());
            }
            if mount.follow_external_symlinks && meta.is_dir() {
                bindings.update(b"falsim-follow-external-symlinks-v1\0");
            }
            paths.push((id, actual_canon.as_os_str().as_bytes().to_vec()));
            entries.insert(format!("src{index}"), id);
            let effective_meta = if ro && meta.is_file() {
                // Pin read-only regular-file mounts by opening an FD once so
                // concurrent rebuilds or `cargo clean` during a campaign never
                // mix two binaries across workers or branches.
                let file = open_file(&actual_canon)
                    .with_context(|| format!("opening mounted source {}", actual_canon.display()))?;
                let fd_meta = file.metadata()?;
                ensure!(
                    fd_meta.is_file(),
                    "expected regular source file at {}",
                    actual_canon.display()
                );
                let times = mount.times_override.map(Times::from_raw).unwrap_or_else(|| {
                    if pinned.is_some() {
                        Times::default()
                    } else {
                        Times::host(&fd_meta)
                    }
                });
                let fingerprint = stamp(&fd_meta);
                let content_fingerprint = content_stamp(&fd_meta);
                let len = fd_meta.len();
                let mode = fd_meta.mode();
                pinned_file_stamps.insert(id, content_fingerprint);
                pinned_file_full_stamps.insert(id, fingerprint);
                pinned_file_times.insert(id, times.to_raw());
                pinned_files.insert(
                    id,
                    PinnedMountFile {
                        binding_path: binding_canon,
                        actual_path: actual_canon,
                        file,
                        fingerprint,
                        content_fingerprint,
                        len,
                        mode,
                        times,
                    },
                );
                fd_meta
            } else {
                if meta.is_file() {
                    rw_file_stamps.insert(id, content_stamp(&meta));
                }
                meta
            };
            tree.insert(
                id,
                Inode {
                    times: if effective_meta.is_dir() && pinned.is_none() {
                        Times::host(&effective_meta)
                    } else {
                        Times::default()
                    },
                    origin: Some(Origin {
                        input: id,
                        relative: String::new(),
                        captured: None,
                        external_target: (mount.follow_external_symlinks && effective_meta.is_dir())
                            .then(|| FOLLOW_EXTERNAL_MARKER.to_vec()),
                    }),
                    mount: index as u64 + 1,
                    read_only: ro,
                    mode: mount_root_mode(&effective_meta, ro, pinned),
                    uid,
                    gid,
                    data: if effective_meta.is_dir() {
                        Data::Directory(Directory::default())
                    } else {
                        input_data(effective_meta.len(), false)?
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
        config.pinned_files = Arc::new(pinned_files);
        config.pinned_file_stamps = pinned_file_stamps;
        config.pinned_file_full_stamps = pinned_file_full_stamps;
        config.pinned_file_times = pinned_file_times;
        config.rw_file_stamps = rw_file_stamps;
        config.start_branch()?;
        Ok(config)
    }

    /// Freezes every mounted regular file (`ro` from its pinned open FD, `rw`
    /// from its registered mount path) into content-addressed copies under
    /// `dest_dir`. Fails closed if a pinned inode was mutated in place.
    pub fn freeze_regular_mounts(&self, dest_dir: &Path) -> Result<Vec<FrozenSourceFile>> {
        let boot = Layer::child(&self.database, self.root, true)?;
        let catalog = Objects::open(&self.database, false)?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 256 * 1024];
        for id in 3..boot.state.next {
            let owned_rw;
            let (binding_path, file_ref, expected_content_stamp, len, mode, times): (
                PathBuf,
                &fs::File,
                Option<Hash>,
                u64,
                u32,
                Times,
            ) = if let Some(pinned) = self.pinned_files.get(&id) {
                (
                    pinned.binding_path.clone(),
                    &pinned.file,
                    Some(pinned.content_fingerprint),
                    pinned.len,
                    pinned.mode,
                    pinned.times,
                )
            } else {
                let inode = read_inode(&boot, id)?;
                if !matches!(inode.data, Data::File(_)) {
                    continue;
                }
                let path = self.mount_root_path(&catalog, inode.mount)?;
                owned_rw = open_file(&path)
                    .with_context(|| format!("opening mounted source {}", path.display()))?;
                let meta = owned_rw.metadata()?;
                ensure!(meta.is_file(), "expected regular file at {}", path.display());
                let pinned = pinned_mount_digest(&catalog, &self.root, inode.mount)?.is_some();
                let times = if pinned {
                    Times::default()
                } else {
                    Times::host(&meta)
                };
                let expected_stamp = self
                    .rw_file_stamps
                    .get(&id)
                    .copied()
                    .unwrap_or_else(|| content_stamp(&meta));
                ensure!(
                    content_stamp(&meta) == expected_stamp,
                    "mounted source file changed during run: {}",
                    path.display()
                );
                (
                    path,
                    &owned_rw,
                    Some(expected_stamp),
                    meta.len(),
                    meta.mode(),
                    times,
                )
            };
            fs::create_dir_all(dest_dir)
                .with_context(|| format!("creating {}", dest_dir.display()))?;
            let mut hasher = blake3::Hasher::new();
            let mut off = 0u64;
            while off < len {
                let want = (len - off).min(buf.len() as u64) as usize;
                file_ref
                    .read_exact_at(&mut buf[..want], off)
                    .with_context(|| {
                        format!("hashing mounted source {}", binding_path.display())
                    })?;
                hasher.update(&buf[..want]);
                off += want as u64;
            }
            if let Some(expected) = expected_content_stamp {
                ensure!(
                    content_stamp(&file_ref.metadata()?) == expected,
                    "mounted source file changed during run: {}",
                    binding_path.display()
                );
            }
            let hash = hasher.finalize().to_hex().to_string();
            let dest_path = dest_dir.join(&hash);
            let already_valid = dest_path
                .metadata()
                .ok()
                .is_some_and(|m| m.is_file() && m.len() == len)
                && blake3_file_matches(&dest_path, &hash)?;
            if !already_valid {
                let tmp = if let Some(cloned) =
                    crate::disk::try_cow_clone_named(file_ref, dest_dir, &format!(".tmp-{hash}"))
                {
                    cloned
                } else {
                    let seq = NEXT_FREEZE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                    let tmp_path = dest_dir.join(format!(
                        ".tmp-{hash}-{}-{seq}",
                        std::process::id()
                    ));
                    let copy_res = (|| -> Result<()> {
                        let mut dst = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&tmp_path)
                            .with_context(|| format!("creating {}", tmp_path.display()))?;
                        let mut copy_off = 0u64;
                        while copy_off < len {
                            let want = (len - copy_off).min(buf.len() as u64) as usize;
                            file_ref.read_exact_at(&mut buf[..want], copy_off)?;
                            dst.write_all(&buf[..want])?;
                            copy_off += want as u64;
                        }
                        dst.flush()?;
                        Ok(())
                    })();
                    if let Err(err) = copy_res {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(err);
                    }
                    tmp_path
                };
                if let Some(expected) = expected_content_stamp
                    && content_stamp(&file_ref.metadata()?) != expected
                {
                    let _ = fs::remove_file(&tmp);
                    anyhow::bail!(
                        "mounted source file changed while freezing: {}",
                        binding_path.display()
                    );
                }
                let perms = fs::Permissions::from_mode(mode & 0o777);
                if let Err(err) = fs::set_permissions(&tmp, perms)
                    .and_then(|()| fs::rename(&tmp, &dest_path))
                {
                    let _ = fs::remove_file(&tmp);
                    return Err(err).with_context(|| {
                        format!("installing frozen source mount {}", dest_path.display())
                    });
                }
            }
            out.push(FrozenSourceFile {
                mount_index: (id - 3) as usize,
                canonical_source: binding_path,
                blake3_hash: hash,
                pinned_path: dest_path,
                times: times.to_raw(),
            });
        }
        Ok(out)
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
            block_cache: Arc::new(BlockCache::new()),
            pinned_block_cache: Arc::new(PinnedHostBlockCache::new()),
            pinned_files: Arc::new(BTreeMap::new()),
            pinned_file_stamps: BTreeMap::new(),
            pinned_file_full_stamps: BTreeMap::new(),
            pinned_file_times: BTreeMap::new(),
            rw_file_stamps: BTreeMap::new(),
            ephemeral_inputs: false,
        }
    }

    /// Enables or disables in-memory ephemeral input observation layers for
    /// same-process exploration branches.
    pub fn set_ephemeral_inputs(&mut self, ephemeral: bool) {
        self.ephemeral_inputs = ephemeral;
    }

    /// Preserves pinned read-only file descriptors and content stamps when
    /// rebinding a live prepared `SourceConfig` (for example on a startup-cache
    /// hit via `config_from_recording`).
    pub fn copy_pinned_from(&mut self, other: &Self) {
        self.pinned_files = other.pinned_files.clone();
        self.pinned_block_cache = other.pinned_block_cache.clone();
        self.pinned_file_stamps = other.pinned_file_stamps.clone();
        self.pinned_file_full_stamps = other.pinned_file_full_stamps.clone();
        self.pinned_file_times = other.pinned_file_times.clone();
    }

    fn verify_pinned_meta(&self, id: u64, meta: &fs::Metadata, path: &Path) -> Result<()> {
        if let Some(&expected_content) = self.pinned_file_stamps.get(&id) {
            ensure!(
                content_stamp(meta) == expected_content
                    && self
                        .pinned_file_full_stamps
                        .get(&id)
                        .is_none_or(|&expected| stamp(meta) == expected),
                "mounted source file changed during run: {}",
                path.display()
            );
        }
        Ok(())
    }

    /// Persists any same-process in-memory observed input layer to its on-disk
    /// working file (`input-<id>-<epoch>`) and clears the in-memory writer so
    /// an out-of-process child worker promoted from this local node sees all
    /// prior observations and writes incrementally to the same working file.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn materialize_for_worker_handoff(&self) -> Result<()> {
        self.flush_inputs()
    }

    /// Re-opens every read-only regular-file mount pinned by
    /// `pinned_file_stamps` after deserializing a `SourceConfig` in an
    /// out-of-process worker, verifying each file's `source_paths` binding and
    /// full stat fingerprint fail-closed before publishing the complete map.
    pub fn reopen_pinned_files(&mut self) -> Result<()> {
        if self.pinned_file_stamps.is_empty()
            || self
                .pinned_file_stamps
                .keys()
                .all(|id| self.pinned_files.contains_key(id))
        {
            return Ok(());
        }
        let catalog = Objects::open(&self.database, false)?;
        let digests = pinned_source_digests()?;
        let mut pinned_files = BTreeMap::new();
        for (&id, &expected_content_stamp) in &self.pinned_file_stamps {
            let path_bytes = catalog.path(&self.root, id)?.with_context(|| {
                format!("missing source_paths binding for pinned mount inode {id}")
            })?;
            let path = PathBuf::from(std::ffi::OsString::from_vec(path_bytes));
            let file = open_file(&path)
                .with_context(|| format!("re-opening pinned mounted source {}", path.display()))?;
            let fd_meta = file.metadata()?;
            ensure!(
                fd_meta.is_file(),
                "expected regular source file at {}",
                path.display()
            );
            self.verify_pinned_meta(id, &fd_meta, &path)?;
            let actual_full_stamp = stamp(&fd_meta);
            let times = self
                .pinned_file_times
                .get(&id)
                .copied()
                .map(Times::from_raw)
                .unwrap_or_else(|| {
                    if digests.contains_key(path.as_os_str().as_bytes()) {
                        Times::default()
                    } else {
                        Times::host(&fd_meta)
                    }
                });
            pinned_files.insert(
                id,
                PinnedMountFile {
                    binding_path: path.clone(),
                    actual_path: path,
                    file,
                    fingerprint: actual_full_stamp,
                    content_fingerprint: expected_content_stamp,
                    len: fd_meta.len(),
                    mode: fd_meta.mode(),
                    times,
                },
            );
        }
        self.pinned_files = Arc::new(pinned_files);
        Ok(())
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
            input: Mutex::new(None),
        }));
        self.branch = Some(id);
        Ok(())
    }

    fn flush_inputs(&self) -> Result<()> {
        let mut guard = self
            .requests
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("VirtioFS connection poisoned"))?;
        if let Some(device) = guard.as_mut() {
            device.observed_files.clear();
            device.observations.flush_local_input()?;
        }
        if let Some(owner) = &self.owner {
            let mut input_guard = owner
                .input
                .lock()
                .map_err(|_| anyhow::anyhow!("VirtioFS input lock poisoned"))?;
            if let Some(shared) = input_guard.as_mut() {
                if shared.layer.is_in_memory() {
                    if shared.dirty {
                        let (id, epoch) = shared
                            .branch_head
                            .context("missing VirtioFS branch head")?;
                        shared.layer.materialize_to_working(id, epoch)?;
                        shared.dirty = false;
                    }
                } else {
                    shared.layer.commit()?;
                }
                let _ = input_guard.take();
            }
        }
        Ok(())
    }

    pub fn commit_inputs(&self) -> Result<()> {
        if let Some(owner) = &self.owner {
            let mut input_guard = owner
                .input
                .lock()
                .map_err(|_| anyhow::anyhow!("VirtioFS input lock poisoned"))?;
            if let Some(shared) = input_guard.as_mut()
                && shared.dirty
                && !shared.layer.is_in_memory()
            {
                shared.layer.commit_and_begin()?;
                shared.dirty = false;
            }
        } else {
            let mut guard = self
                .requests
                .0
                .lock()
                .map_err(|_| anyhow::anyhow!("VirtioFS connection poisoned"))?;
            if let Some(device) = guard.as_mut() {
                device.observations.commit_local_input()?;
            }
        }
        Ok(())
    }

    pub fn database(&self) -> &Path {
        &self.database
    }

    pub fn inputs(&self) -> Result<Hash> {
        self.flush_inputs()?;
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

    /// Exports self-contained host checks for every recorded input on mounts
    /// NOT listed in `skip_mounts` (1-indexed mount numbers already verified
    /// by regular-file BLAKE3 hashes). Verifies each recorded observation
    /// against the host before hashing so edits made before export cannot be
    /// silently blessed as expected inputs.
    pub fn export_observed_inputs(&self, skip_mounts: &BTreeSet<u64>) -> Result<Vec<ObservedInput>> {
        let catalog = Objects::open(&self.database, false)?;
        let store = Layer::child(&self.database, self.inputs, true)?;
        let digests = pinned_source_digests()?;
        let mut checks = Vec::new();
        for id in 1..store.state.next {
            if id == 2 {
                continue;
            }
            let node = read_inode(&store, id)?;
            if id == ROOT || skip_mounts.contains(&node.mount) {
                continue;
            }
            let origin = node.origin.as_ref().context("missing input origin")?;
            let path = self.input_path(&catalog, &node)?;
            let is_external = is_external_node(&node);
            let mount_root = self.mount_root_path(&catalog, node.mount).ok();
            let link_path = if is_external {
                let root = mount_root
                    .as_ref()
                    .context("missing mount root for external symlink input")?;
                let entry = root.join(&origin.relative);
                ensure!(
                    fs::canonicalize(&entry).ok().as_deref() == Some(path.as_path()),
                    "observed external symlink {} changed or broke before reproducer export",
                    entry.display()
                );
                Some(entry.display().to_string())
            } else {
                None
            };
            let meta = fs::symlink_metadata(&path).with_context(|| {
                format!(
                    "observed source input {} missing before reproducer export",
                    path.display()
                )
            })?;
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
            ensure!(
                mode == node.mode
                    && (!known
                        || (node.times.modified == times.modified
                            && node.times.changed == times.changed)),
                "observed source input {} changed before reproducer export",
                path.display()
            );
            let follow_external = mount_follows_external(&store, node.mount)?;
            let kind = match node.data {
                Data::Directory(dir) => {
                    ensure!(
                        dir.listing.matches(
                            &store,
                            &path,
                            mount_root.clone(),
                            origin.relative.clone(),
                            is_external,
                            follow_external,
                            pinned.is_some(),
                        )?,
                        "observed source directory {} listing changed before reproducer export",
                        path.display()
                    );
                    let entries = if dir.listing.count > 0 {
                        Some(sorted_dir_names(&path)?)
                    } else {
                        None
                    };
                    let mut missing = Vec::new();
                    let mut after = String::new();
                    let parent = open_file(&path)?;
                    while let Some((name, child)) = dir.next_entry(&store, &after)? {
                        if child.is_none() {
                            ensure!(
                                child_stat(&parent, &name)?.is_none(),
                                "observed source directory {} gained previously absent entry {:?} before reproducer export",
                                path.display(),
                                name
                            );
                            missing.push(name.clone());
                        }
                        after = name;
                    }
                    ObservedInputKind::Dir { entries, missing }
                }
                Data::File(file) => {
                    ensure!(
                        (!file.observed || file.len as u64 == meta.len())
                            && origin.captured.is_none_or(|old| old == stamp(&meta)),
                        "observed source file {} changed before reproducer export",
                        path.display()
                    );
                    if file.observed {
                        let blake3 = blake3_file_hex(&path)?;
                        let after_meta = fs::symlink_metadata(&path)?;
                        ensure!(
                            origin.captured.is_none_or(|old| old == stamp(&after_meta)),
                            "observed source file {} changed while hashing for reproducer export",
                            path.display()
                        );
                        ObservedInputKind::File { blake3 }
                    } else {
                        ObservedInputKind::StatFile {
                            len: file.len as u64,
                        }
                    }
                }
                Data::Link(target) => {
                    let actual = fs::read_link(&path)?;
                    ensure!(
                        actual.as_os_str().as_bytes() == target.as_slice(),
                        "observed symlink {} changed before reproducer export",
                        path.display()
                    );
                    let target_str = String::from_utf8_lossy(&target).into_owned();
                    if follow_external
                        && let (Some(parent), Some(name)) =
                            (path.parent(), path.file_name().and_then(|n| n.to_str()))
                        && !is_internal_link(Path::new(&target_str), Path::new(&origin.relative))
                        && let Ok((_, target_meta)) =
                            resolve_external_symlink(parent, mount_root.as_deref(), name)
                        && matches!(target_meta.mode() & 0o170000, DIR | REG)
                    {
                        anyhow::bail!(
                            "observed dangling symlink {} now resolves to an external file or directory",
                            path.display()
                        );
                    }
                    ObservedInputKind::Link {
                        target: target_str,
                        follow_external,
                        mount_root: follow_external
                            .then(|| mount_root.as_ref().map(|p| p.display().to_string()))
                            .flatten(),
                        relative: follow_external.then(|| origin.relative.clone()),
                    }
                }
            };
            checks.push(ObservedInput {
                path: path.display().to_string(),
                link_path,
                kind,
            });
        }
        Ok(checks)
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
            let is_external = is_external_node(&node);
            if is_external {
                let mount_root = self.mount_root_path(catalog, node.mount)?;
                let mount_entry = mount_root.join(&origin.relative);
                if fs::canonicalize(&mount_entry).ok().as_deref() != Some(path.as_path()) {
                    return Ok(false);
                }
            }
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
                    let mount_root = self.mount_root_path(catalog, node.mount).ok();
                    let follow_external = mount_follows_external(&store, node.mount)?;
                    if !dir.listing.matches(
                        &store,
                        &path,
                        mount_root,
                        origin.relative.clone(),
                        is_external,
                        follow_external,
                        pinned.is_some(),
                    )? {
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
                Data::Link(link) => {
                    if fs::read_link(&path)?.as_os_str().as_bytes() != link {
                        return Ok(false);
                    }
                    let follow_external = mount_follows_external(&store, node.mount)?;
                    if follow_external {
                        let mount_root = self.mount_root_path(catalog, node.mount).ok();
                        let link_os = std::ffi::OsStr::from_bytes(&link);
                        if let (Some(parent), Some(name)) =
                            (path.parent(), path.file_name().and_then(|n| n.to_str()))
                            && !is_internal_link(Path::new(link_os), Path::new(&origin.relative))
                            && let Ok((_, target_meta)) =
                                resolve_external_symlink(parent, mount_root.as_deref(), name)
                            && matches!(target_meta.mode() & 0o170000, DIR | REG)
                        {
                            return Ok(false);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(true)
    }

    fn mount_root_path(&self, store: &Objects, mount: u64) -> Result<PathBuf> {
        let path = store
            .path(&self.root, mount + 2)?
            .context("uncaptured VirtioFS input requires the original local entry store")?;
        Ok(PathBuf::from(std::ffi::OsString::from_vec(path)))
    }

    fn input_path(&self, store: &Objects, node: &Inode) -> Result<PathBuf> {
        let origin = node.origin.as_ref().context("missing input origin")?;
        if origin.input != node.mount + 2
            && let Some(ext) = &origin.external_target
        {
            return Ok(PathBuf::from(std::ffi::OsString::from_vec(ext.clone())));
        }
        ensure!(
            valid_relative(&origin.relative),
            "invalid VirtioFS source path"
        );
        let mut path = self.mount_root_path(store, node.mount)?;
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
        let node = device.with_input(self, |catalog, parent_layer, shared| {
            let inputs = &mut shared.layer;
            let mut source = read_inode(inputs, origin.input)?;
            let Data::Directory(saved) = &mut source.data else {
                anyhow::bail!("invalid source directory")
            };
            saved.lookup(inputs, name)?;
            let node = if let Some(id) = saved.entries.get(name) {
                Some(read_inode(inputs, *id)?)
            } else {
                let listed = saved.listing.kind(inputs, name)?;
                if saved.missing.contains(name) || (listed.is_none() && saved.listing.eof) {
                    return Ok(None);
                }
                self.branch
                    .context("uncaptured VirtioFS input during replay")?;
                let id = inputs.state.next;
                let child = if let Some(parent) = parent_layer {
                    let Data::Directory(mut original) = read_inode(parent, origin.input)?.data
                    else {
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
                    let path = self.input_path(catalog, &source)?;
                    let mount_root = self.mount_root_path(catalog, source.mount).ok();
                    let parent_external = is_external_node(&source);
                    let follow_external = mount_follows_external(inputs, source.mount)?;
                    let pinned =
                        pinned_mount_digest(catalog, &self.root, source.mount)?.is_some();
                    host_child(
                        &path,
                        mount_root.as_deref(),
                        parent_external,
                        follow_external,
                        name,
                        origin,
                        &source,
                        id,
                        listed,
                        pinned,
                    )?
                };
                let Data::Directory(saved) = &mut source.data else {
                    unreachable!()
                };
                let Some(child) = child else {
                    saved.missing.insert(name.to_owned());
                    save(inputs, id, Changes::from([(origin.input, source)]), &[])?;
                    shared.dirty = true;
                    return Ok(None);
                };
                saved.entries.insert(name.to_owned(), id);
                save(
                    inputs,
                    id + 1,
                    Changes::from([(origin.input, source), (id, child.clone())]),
                    &[],
                )?;
                shared.dirty = true;
                Some(child)
            };
            Ok(node)
        })?;
        let Some(mut node) = node else {
            return Ok(());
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
            let early = device.with_input(self, |catalog, parent_layer, shared| {
                let mut source = read_inode(&shared.layer, origin.input)?;
                let Data::Directory(saved) = &source.data else {
                    anyhow::bail!("invalid source directory")
                };
                listing = saved.listing.clone();
                let mut pos = offset;
                while pos < listing.count {
                    pos += 1;
                    let (name, kind, boundary) = listing.entry(&shared.layer, pos)?;
                    if !append_entry(&mut reply, size, pos, &name, local, live, kind)? {
                        return Ok(true);
                    }
                    if boundary && !reply.is_empty() {
                        return Ok(true);
                    }
                }
                if !listing.eof && offset <= listing.count && size - reply.len() >= 32 {
                    self.branch
                        .context("uncaptured VirtioFS listing during replay")?;
                    let mut cursor = None;
                    if let Some(parent) = parent_layer {
                        let Data::Directory(original) = read_inode(parent, origin.input)?.data
                        else {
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
                        let path = self.input_path(catalog, &source)?;
                        let mount_root = self.mount_root_path(catalog, source.mount).ok();
                        let parent_external = is_external_node(&source);
                        let follow_external = mount_follows_external(&shared.layer, source.mount)?;
                        let file = open_file(&path)?;
                        let fingerprint = stamp(&file.metadata()?);
                        let cached = shared
                            .cursors
                            .iter()
                            .position(|c| c.id == origin.input)
                            .and_then(|index| shared.cursors.remove(index))
                            .filter(|c| c.stamp == fingerprint);
                        let pinned =
                            pinned_mount_digest(catalog, &self.root, source.mount)?.is_some();
                        let mut active = match cached {
                            Some(c) => c,
                            None => HostCursor::open(
                                origin.input,
                                file,
                                path,
                                mount_root,
                                origin.relative.clone(),
                                parent_external,
                                follow_external,
                                pinned,
                            )?,
                        };
                        let mut page = BTreeSet::new();
                        while size - reply.len() >= 32 {
                            let Some((name, kind)) = active.next_name(&shared.layer, saved)? else {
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
                    let inputs = &mut shared.layer;
                    save(
                        inputs,
                        inputs.state.next,
                        Changes::from([(origin.input, source)]),
                        &[],
                    )?;
                    shared.dirty = true;
                    // A failed request drops its advanced cursor. The previously
                    // committed prefix is sufficient to resume on retry.
                    if let Some(cursor) = cursor {
                        const CACHED_DIRECTORIES: usize = 16;
                        if shared.cursors.len() == CACHED_DIRECTORIES {
                            shared.cursors.pop_front();
                        }
                        shared.cursors.push_back(cursor);
                    }
                }
                Ok(!listing.eof)
            })?;
            if early {
                return Ok(reply);
            }
        }
        let mut after = offset.saturating_sub(LOCAL) as u64;
        while after < LOCAL_COOKIE {
            let Some((name, id)) = local.next_child(live, after)? else {
                break;
            };
            after = id;
            if inode.origin.is_some()
                && device.with_input(self, |_, _, shared| {
                    Ok(listing.kind(&shared.layer, &name)?.is_some())
                })?
            {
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
        let (times, len) = device.with_input(self, |catalog, parent_layer, shared| {
            let root = &mut shared.layer;
            let mut input = read_inode(root, origin.input)?;
            let Data::File(saved) = &input.data else {
                anyhow::bail!("invalid source input")
            };
            if saved.observed {
                Ok((input.times, saved.len))
            } else {
                self.branch
                    .context("uncaptured VirtioFS metadata during replay")?;
                let (times, len) = if let Some(parent) = parent_layer {
                    let original = read_inode(parent, origin.input)?;
                    let Data::File(file) = original.data else {
                        anyhow::bail!("invalid recorded file")
                    };
                    ensure!(file.observed, "uncaptured VirtioFS prefix metadata");
                    (original.times, file.len as u64)
                } else if origin.relative.is_empty()
                    && let Some(pinned) = self.pinned_files.get(&origin.input)
                {
                    let _ = verify_pinned_file_for_read(pinned)?;
                    (pinned.times, pinned.len)
                } else {
                    let path = self.input_path(catalog, &input)?;
                    let meta = fs::symlink_metadata(&path)?;
                    ensure!(
                        meta.is_file(),
                        "expected regular file at {}",
                        path.display()
                    );
                    if origin.relative.is_empty() {
                        self.verify_pinned_meta(origin.input, &meta, &path)?;
                    }
                    let pinned =
                        pinned_mount_digest(catalog, &self.root, input.mount)?.is_some();
                    let times = if origin.relative.is_empty()
                        && let Some(&raw) = self.pinned_file_times.get(&origin.input)
                    {
                        Times::from_raw(raw)
                    } else if pinned {
                        Times::default()
                    } else {
                        Times::host(&meta)
                    };
                    (times, meta.len())
                };
                input.times = times;
                input.data = input_data(len, true)?;
                save(
                    root,
                    root.state.next,
                    Changes::from([(origin.input, input)]),
                    &[],
                )?;
                shared.dirty = true;
                Ok((times, len as usize))
            }
        })?;
        inode.times = times;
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
        let original = live.fill(store, offset, &mut out, Some(&self.block_cache))?;
        if original.is_empty() {
            return Ok(out);
        }
        let id = node.origin.as_ref().context("missing input origin")?.input;
        device.with_input(self, |catalog, parent_layer, shared| {
            let mut input = read_inode(&shared.layer, id)?;
            let Data::File(saved) = &mut input.data else {
                anyhow::bail!("invalid source input")
            };
            saved.fetch(&shared.layer, offset, offset + out.len())?;
            let mut gaps = Vec::new();
            for span in original {
                gaps.extend(saved.fill(
                    &shared.layer,
                    span.start,
                    &mut out[span.start - offset..span.end - offset],
                    Some(&self.block_cache),
                )?);
            }
            if gaps.is_empty() {
                return Ok(());
            }

            self.branch
                .context("uncaptured VirtioFS input during replay")?;
            let mut precomputed: Vec<(usize, Hash, Arc<[u8]>)> = Vec::new();
            let fingerprint = if let Some(parent) = parent_layer {
                let original = read_inode(parent, id)?;
                let Data::File(mut file) = original.data else {
                    anyhow::bail!("invalid recorded file")
                };
                file.fetch_range(parent, offset, offset + out.len(), false)?;
                for span in &gaps {
                    let bytes = &mut out[span.start - offset..span.end - offset];
                    ensure!(
                        file.fill(parent, span.start, bytes, Some(&self.block_cache))?
                            .is_empty(),
                        "uncaptured VirtioFS prefix bytes"
                    );
                }
                original
                    .origin
                    .and_then(|o| o.captured)
                    .context("missing recorded stat")?
            } else if let Some(pinned) = self.pinned_files.get(&id) {
                let full_stamp_intact = verify_pinned_file_for_read(pinned)?;
                for span in &gaps {
                    let mut at = span.start;
                    while at < span.end {
                        let block_start = (at / BLOCK) * BLOCK;
                        let block_end = (block_start + BLOCK).min(pinned.len as usize);
                        let chunk_end = span.end.min(block_end);
                        let (block_hash, block_bytes) =
                            if let Some(hit) = self.pinned_block_cache.get(id, block_start) {
                                if !full_stamp_intact {
                                    // `ctime` changed (for example due to an
                                    // unmodified unlink or rename). Re-read the
                                    // block from the open FD and verify its
                                    // digest matches the cached block fail-closed.
                                    let block_len = block_end - block_start;
                                    let mut fresh = vec![0u8; block_len];
                                    pinned
                                        .file
                                        .read_exact_at(&mut fresh, block_start as u64)
                                        .with_context(|| {
                                            format!(
                                                "re-verifying mounted source {} at {}",
                                                pinned.binding_path.display(),
                                                block_start
                                            )
                                        })?;
                                    ensure!(
                                        *blake3::hash(&fresh).as_bytes() == hit.0,
                                        "mounted source file changed during run: {}",
                                        pinned.binding_path.display()
                                    );
                                }
                                hit
                            } else {
                                let block_len = block_end - block_start;
                                let mut raw = vec![0u8; block_len];
                                pinned
                                    .file
                                    .read_exact_at(&mut raw, block_start as u64)
                                    .with_context(|| {
                                        format!(
                                            "reading mounted source {} at {}",
                                            pinned.binding_path.display(),
                                            block_start
                                        )
                                    })?;
                                let _ = verify_pinned_file_for_read(pinned)?;
                                let h = *blake3::hash(&raw).as_bytes();
                                let arc: Arc<[u8]> = Arc::from(raw);
                                self.pinned_block_cache.insert(
                                    id,
                                    block_start,
                                    h,
                                    arc.clone(),
                                );
                                (h, arc)
                            };
                        let rel_start = at - block_start;
                        let rel_end = chunk_end - block_start;
                        out[at - offset..chunk_end - offset]
                            .copy_from_slice(&block_bytes[rel_start..rel_end]);
                        if rel_start == 0 && rel_end == block_bytes.len() {
                            precomputed.push((at, block_hash, block_bytes));
                        } else {
                            let slice = &block_bytes[rel_start..rel_end];
                            let h = *blake3::hash(slice).as_bytes();
                            precomputed.push((at, h, Arc::from(slice)));
                        }
                        at = chunk_end;
                    }
                }
                pinned.fingerprint
            } else {
                let (path, pinned) = if let Some(cached) = shared.input_paths.get(&id) {
                    cached.clone()
                } else {
                    let path = self.input_path(catalog, &input)?;
                    let pinned =
                        pinned_mount_digest(catalog, &self.root, input.mount)?.is_some();
                    shared.input_paths.insert(id, (path.clone(), pinned));
                    (path, pinned)
                };
                // Reuse a cached host FD when safe:
                // - Content-addressed pinned mounts are immutable, so skip the
                //   per-read path walk and stat check.
                // - Unpinned mounts re-verify `symlink_metadata(&path)` (catching
                //   symlinks, swaps, unlinks, and in-place edits) plus `fstat`
                //   against the cached fingerprint before reusing the FD; any
                //   mismatch falls back to the full `open_file` path walk.
                let mut cached = shared.take_cached_file(id).filter(|entry| {
                    if entry.path != path {
                        return false;
                    }
                    if entry.pinned && pinned && !self.pinned_file_stamps.contains_key(&id) {
                        return true;
                    }
                    let Ok(path_meta) = fs::symlink_metadata(&path) else {
                        return false;
                    };
                    if !path_meta.is_file() || stamp(&path_meta) != entry.fingerprint {
                        return false;
                    }
                    entry
                        .file
                        .metadata()
                        .is_ok_and(|fd_meta| stamp(&fd_meta) == entry.fingerprint)
                });
                let (host, fingerprint, was_cached_pinned) = if let Some(entry) = cached.take() {
                    let is_pinned = entry.pinned && pinned;
                    if self.pinned_file_stamps.contains_key(&id) {
                        let fd_meta = entry.file.metadata()?;
                        self.verify_pinned_meta(id, &fd_meta, &path)?;
                    }
                    (entry.file, entry.fingerprint, is_pinned)
                } else {
                    let host = open_file(&path)
                        .with_context(|| format!("opening mounted source {}", path.display()))?;
                    let meta = host.metadata()?;
                    ensure!(
                        meta.is_file(),
                        "expected regular source file at {}",
                        path.display()
                    );
                    self.verify_pinned_meta(id, &meta, &path)?;
                    let fingerprint = stamp(&meta);
                    (host, fingerprint, false)
                };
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
                if self.pinned_file_stamps.contains_key(&id) {
                    self.verify_pinned_meta(id, &host.metadata()?, &path)?;
                } else if !was_cached_pinned {
                    ensure!(
                        stamp(&host.metadata()?) == fingerprint,
                        "source changed during read: {}",
                        path.display()
                    );
                }
                shared.put_cached_file(
                    id,
                    CachedHostFile {
                        path,
                        file: host,
                        fingerprint,
                        pinned,
                    },
                );
                fingerprint
            };
            let root = &mut shared.layer;
            let Data::File(saved) = &mut input.data else {
                unreachable!()
            };
            let mut batch = Vec::new();
            if !precomputed.is_empty() {
                for (start, hash, data) in precomputed {
                    saved.write_precomputed_chunk(start, hash, data, root.next_blob, &mut batch);
                }
            } else {
                for span in gaps {
                    let bytes = &out[span.start - offset..span.end - offset];
                    saved.write(span.start, bytes, root.next_blob, &mut batch);
                }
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
            shared.dirty = true;
            Ok(())
        })?;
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
        for (i, t) in [self.times.modified, self.times.modified, self.times.changed]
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
    /// Drops only the per-VM cached guest and unowned worker input handles,
    /// keeping the shared branch's `owner.input` intact across fast restarts
    /// that reuse a template VM on the same branch.
    pub(crate) fn reset_device(&self) {
        if let Ok(mut guard) = self.requests.0.lock() {
            *guard = None;
        }
    }

    /// Discards both per-VM device handles and any unmaterialized in-memory
    /// branch observations (`owner.input`). Called on branch rewinds and
    /// restores after `Objects::restore_heads` commits so abandoned branch
    /// reads never leak into subsequent branches (including crashed nodes).
    pub fn discard_ephemeral_inputs(&self) {
        self.reset_device();
        if let Some(owner) = &self.owner
            && let Ok(mut input_guard) = owner.input.lock()
        {
            *input_guard = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn reset(&self) {
        self.discard_ephemeral_inputs();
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
        if let Some(device) = guard.as_mut() {
            device.observed_files.clear();
            device.observations.flush_local_input()?;
        }
        if let Some(owner) = &self.owner {
            let mut input_guard = owner
                .input
                .lock()
                .map_err(|_| anyhow::anyhow!("VirtioFS input lock poisoned"))?;
            if let Some(shared) = input_guard.as_mut() {
                if shared.layer.is_in_memory() {
                    if shared.dirty {
                        let (id, epoch) = shared
                            .branch_head
                            .context("missing VirtioFS branch head")?;
                        shared.layer.materialize_to_working(id, epoch)?;
                        shared.dirty = false;
                    }
                } else {
                    shared.layer.commit()?;
                }
                let _ = input_guard.take();
            }
        }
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
                observed_files: BTreeMap::new(),
                observations: Observations {
                    catalog: Objects::open(&self.database, false)?,
                    local_input: None,
                    parent: None,
                },
            }),
        };
        if device.guest.as_ref().is_none_or(|g| g.key != *current) {
            let layer = if self.ephemeral_inputs || self.branch.is_none() {
                Layer::child_in_memory(&self.database, *current)?
            } else {
                Layer::child(&self.database, *current, false)?
            };
            layer.sql.execute_batch("BEGIN")?;
            device.guest = Some(layer);
            device.observed_files.clear();
        }
        let store = device.guest.as_mut().context("missing source device")?;
        let observed_files = &mut device.observed_files;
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
                    observed_files.remove(&id);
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
                    if let (Some(_), Data::File(file)) = (&inode.origin, &mut inode.data)
                        && !file.observed
                    {
                        if let Some(&(len, times)) = observed_files.get(&id) {
                            inode.times = times;
                            file.len = len;
                            file.base = len;
                            file.observed = true;
                        } else {
                            self.observe(device, &mut inode)?;
                            if let Data::File(file) = &inode.data
                                && file.observed
                            {
                                observed_files.insert(id, (file.len, inode.times));
                            }
                        }
                    }
                    return ok(&self.read(device, store, &inode, offset, size)?);
                }
                if offset.checked_add(size).is_none_or(|end| end > MAX_FILE) {
                    return err(27);
                }
                if body.len() != 40 + size {
                    return err(22);
                }
                if size != 0 {
                    observed_files.remove(&id);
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

fn blake3_file_hex(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("opening {} for blake3", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn blake3_file_matches(path: &Path, expected_hex: &str) -> Result<bool> {
    let mut file = match fs::File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().as_str() == expected_hex)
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
        assert_eq!(batch[0].1.as_ref(), b"a");
        assert_eq!(batch[1].1.as_ref(), b"b");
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

    fn init_source_db(dir: &Path) -> Result<PathBuf> {
        let db = dir.join(falsim_store::DATABASE);
        fs::create_dir_all(dir)?;
        use diesel::connection::SimpleConnection;
        falsim_store::connect_sqlite(&db, "rwc")?.batch_execute(include_str!(
            "../../falsim-core/migrations/0005_source_objects/up.sql"
        ))?;
        Ok(db)
    }

    #[test]
    fn external_symlinks_materialize_in_source_fs_and_track_freshness() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-extlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let outside = dir.join("outside");
        let mount = dir.join("runfiles");
        fs::create_dir_all(outside.join("nested"))?;
        fs::write(outside.join("tool"), b"#!/bin/sh\necho ok\n")?;
        fs::set_permissions(outside.join("tool"), fs::Permissions::from_mode(0o755))?;
        fs::write(outside.join("nested/data"), b"payload-bytes")?;
        fs::write(outside.join("other"), b"replacement")?;

        fs::create_dir_all(mount.join("bin"))?;
        symlink(outside.join("tool"), mount.join("bin/tool"))?;
        symlink(outside.join("nested"), mount.join("extdir"))?;
        symlink("tool", mount.join("bin/alias"))?;
        symlink(&mount, mount.join("cycle"))?;
        symlink(outside.join("dangling"), mount.join("broken"))?;
        fs::write(mount.join("plain"), b"PLAINPLA")?;
        symlink(outside.join("other"), mount.join("ext2"))?;

        let db = init_source_db(&dir)?;
        // Default (`follow_external_symlinks = false`) preserves external symlinks as raw links.
        let default_cfg = SourceConfig::prepare(db.clone(), &[(mount.clone(), true)], 0, 0)?;
        let mut droot = default_cfg.root;
        let dbin = lookup(&default_cfg, &mut droot, 3, "bin")?;
        let dtool = lookup(&default_cfg, &mut droot, dbin, "tool")?;
        let mut d_readlink = vec![0; 40];
        d_readlink[4..8].copy_from_slice(&5u32.to_le_bytes());
        d_readlink[16..24].copy_from_slice(&dtool.to_le_bytes());
        let dresp = default_cfg
            .request(&mut droot, &d_readlink, Timestamp::default())?
            .unwrap();
        assert_eq!(&dresp[4..8], &[0; 4]);
        assert_eq!(&dresp[16..], outside.join("tool").as_os_str().as_bytes());
        drop(default_cfg);

        // Opt-in (`follow_external_symlinks = true`) produces a distinct boot root and
        // materializes valid external symlinks while falling back on cycles and dangling links.
        let cfg = SourceConfig::prepare_with_bindings(
            db.clone(),
            &[SourceBinding {
                actual_path: mount.clone(),
                binding_path: None,
                read_only: true,
                follow_external_symlinks: true,
                times_override: None,
            }],
            0,
            0,
        )?;
        let mut root = cfg.root;

        // Listing a directory with dangling and cyclic links succeeds without error.
        let mut readdir_req = vec![0; 80];
        readdir_req[4..8].copy_from_slice(&28u32.to_le_bytes());
        readdir_req[16..24].copy_from_slice(&3u64.to_le_bytes());
        readdir_req[48..56].copy_from_slice(&0u64.to_le_bytes());
        readdir_req[56..60].copy_from_slice(&4096u32.to_le_bytes());
        let list_resp = cfg
            .request(&mut root, &readdir_req, Timestamp::default())?
            .unwrap();
        assert_eq!(&list_resp[4..8], &[0; 4]);

        // Sibling branch isolation: Branch A looks up `ext2` first, Sibling B looks up
        // `plain` first and MUST still read `PLAINPLA` (never colliding on inode id).
        let mut sib_a = SourceConfig::recorded(db.clone(), cfg.root);
        sib_a.start_branch()?;
        let mut ra = sib_a.root;
        let a_ext = lookup(&sib_a, &mut ra, 3, "ext2")?;
        assert_eq!(read_inode_bytes(&sib_a, &mut ra, a_ext, 0, 32)?, b"replacement");

        let mut sib_b = SourceConfig::recorded(db.clone(), cfg.root);
        sib_b.start_branch()?;
        let mut rb = sib_b.root;
        let b_plain = lookup(&sib_b, &mut rb, 3, "plain")?;
        assert_eq!(read_inode_bytes(&sib_b, &mut rb, b_plain, 0, 32)?, b"PLAINPLA");
        drop((sib_a, sib_b));

        // Lookup external file symlink -> materialized regular executable file.
        let bin = lookup(&cfg, &mut root, 3, "bin")?;
        let tool = lookup(&cfg, &mut root, bin, "tool")?;
        assert_eq!(
            read_inode_bytes(&cfg, &mut root, tool, 0, 32)?,
            b"#!/bin/sh\necho ok\n"
        );

        // Internal relative symlink stays a symlink (`FUSE_READLINK` op 5).
        let alias = lookup(&cfg, &mut root, bin, "alias")?;
        let mut readlink_req = vec![0; 40];
        readlink_req[4..8].copy_from_slice(&5u32.to_le_bytes());
        readlink_req[16..24].copy_from_slice(&alias.to_le_bytes());
        let resp = cfg
            .request(&mut root, &readlink_req, Timestamp::default())?
            .unwrap();
        assert_eq!(&resp[4..8], &[0; 4]);
        assert_eq!(&resp[16..], b"tool");

        // External directory symlink -> materialized directory with readable child.
        let extdir = lookup(&cfg, &mut root, 3, "extdir")?;
        let data = lookup(&cfg, &mut root, extdir, "data")?;
        assert_eq!(
            read_inode_bytes(&cfg, &mut root, data, 0, 32)?,
            b"payload-bytes"
        );

        // Directory symlink cycle and dangling symlink fall back cleanly to raw symlinks.
        let cycle = lookup(&cfg, &mut root, 3, "cycle")?;
        let mut cycle_rl = vec![0; 40];
        cycle_rl[4..8].copy_from_slice(&5u32.to_le_bytes());
        cycle_rl[16..24].copy_from_slice(&cycle.to_le_bytes());
        let cycle_resp = cfg
            .request(&mut root, &cycle_rl, Timestamp::default())?
            .unwrap();
        assert_eq!(&cycle_resp[4..8], &[0; 4]);
        assert_eq!(&cycle_resp[16..], mount.as_os_str().as_bytes());

        // Offline replay serves materialized bytes even after host targets vanish,
        // and deleting the target causes matches_snapshot to return Ok(false) (never Err).
        let inputs = cfg.inputs()?;
        assert!(cfg.matches_snapshot(cfg.root, inputs)?);
        fs::remove_file(mount.join("bin/tool"))?;
        symlink(outside.join("other"), mount.join("bin/tool"))?;
        assert!(!cfg.matches_snapshot(cfg.root, inputs)?);
        fs::remove_dir_all(&outside)?;
        assert!(!cfg.matches_snapshot(cfg.root, inputs)?);
        let replay = SourceConfig::recorded(db, cfg.root).with_inputs(inputs);
        let mut rroot = replay.root;
        let rbin = lookup(&replay, &mut rroot, 3, "bin")?;
        let rtool = lookup(&replay, &mut rroot, rbin, "tool")?;
        assert_eq!(
            read_inode_bytes(&replay, &mut rroot, rtool, 0, 32)?,
            b"#!/bin/sh\necho ok\n"
        );
        let rext = lookup(&replay, &mut rroot, 3, "extdir")?;
        let rdata = lookup(&replay, &mut rroot, rext, "data")?;
        assert_eq!(
            read_inode_bytes(&replay, &mut rroot, rdata, 0, 32)?,
            b"payload-bytes"
        );

        drop((cfg, replay));
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn cached_host_fd_detects_unpinned_edits_swaps_and_symlinks() -> Result<()> {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-fdcache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mount = dir.join("app");
        fs::create_dir_all(&mount)?;
        let target = mount.join("data");
        let mut content = vec![b'A'; EXTENT_PAGE * 2];
        content[EXTENT_PAGE..].fill(b'B');
        fs::write(&target, &content)?;

        let db = init_source_db(&dir)?;
        let cfg = SourceConfig::prepare(db.clone(), &[(mount.clone(), true)], 0, 0)?;
        let mut root = cfg.root;
        let ino = lookup(&cfg, &mut root, 3, "data")?;

        // First read warms the host FD cache.
        assert_eq!(read_inode_bytes(&cfg, &mut root, ino, 0, 4)?, b"AAAA");

        // Swap the host file via atomic rename; cached FD MUST notice the swap
        // and mark the snapshot stale for reuse.
        let mut replacement = vec![b'X'; EXTENT_PAGE * 2];
        replacement[EXTENT_PAGE..].fill(b'Z');
        let tmp = mount.join("data.new");
        fs::write(&tmp, &replacement)?;
        fs::rename(&tmp, &target)?;
        assert_eq!(
            read_inode_bytes(&cfg, &mut root, ino, EXTENT_PAGE as u64, 4)?,
            b"ZZZZ"
        );
        let inputs = cfg.inputs()?;
        assert!(
            !cfg.matches_snapshot(cfg.root, inputs)?,
            "mid-run host file swap must invalidate snapshot freshness"
        );

        // Replacing the file with a symlink MUST fail closed on the next gap read.
        let other = dir.join("other");
        fs::write(&other, vec![b'Q'; EXTENT_PAGE * 3])?;
        fs::write(&target, vec![b'M'; EXTENT_PAGE * 3])?;
        let cfg2 = SourceConfig::prepare(db, &[(mount.clone(), true)], 0, 0)?;
        let mut root2 = cfg2.root;
        let ino2 = lookup(&cfg2, &mut root2, 3, "data")?;
        assert_eq!(read_inode_bytes(&cfg2, &mut root2, ino2, 0, 4)?, b"MMMM");
        fs::remove_file(&target)?;
        symlink(&other, &target)?;
        assert!(
            read_inode_bytes(&cfg2, &mut root2, ino2, EXTENT_PAGE as u64, 4).is_err(),
            "replacing an unpinned file with a symlink must be rejected even with a cached FD"
        );

        drop((cfg, cfg2));
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn cached_blocks_do_not_leak_across_rewinds_and_verify_catches_corruption() -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-rewind-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("blob");
        let mut content = vec![b'1'; EXTENT_PAGE * 2];
        content[EXTENT_PAGE..].fill(b'2');
        fs::create_dir_all(&dir)?;
        fs::write(&file, &content)?;

        let db = init_source_db(&dir)?;
        let cfg = SourceConfig::prepare(db.clone(), &[(file.clone(), false)], 0, 0)?;
        let mut root = cfg.root;

        // Warmup records page 0 only, then seals `warm_inputs`.
        assert_eq!(io(&cfg, &mut root, 0, 4, None)?, b"1111");
        let warm_inputs = cfg.inputs()?;
        let branch_id = cfg.branch.unwrap();

        // Sibling A reads page 1 (offset EXTENT_PAGE), warming its local cache.
        assert_eq!(io(&cfg, &mut root, EXTENT_PAGE as u64, 4, None)?, b"2222");

        // Rewind back to `warm_inputs` and reset the device.
        Objects::restore_heads(&db, &[(branch_id, warm_inputs)], || {
            cfg.reset();
            Ok(())
        })?;
        root = cfg.root;

        // Replay at `warm_inputs` MUST serve page 0 and reject page 1 (sibling A
        // must not leak into `warm_inputs` or the shared block cache).
        let replay = SourceConfig::recorded(db.clone(), cfg.root).with_inputs(warm_inputs);
        let mut rroot = replay.root;
        assert_eq!(io(&replay, &mut rroot, 0, 4, None)?, b"1111");
        let mut bad_req = vec![0; 80];
        bad_req[4..8].copy_from_slice(&15u32.to_le_bytes());
        bad_req[16..24].copy_from_slice(&3u64.to_le_bytes());
        bad_req[48..56].copy_from_slice(&(EXTENT_PAGE as u64).to_le_bytes());
        bad_req[56..60].copy_from_slice(&4u32.to_le_bytes());
        assert!(
            replay.request(&mut rroot, &bad_req, Timestamp::default()).is_err(),
            "sibling block must not be visible at warm_inputs"
        );

        // Live rewound branch B also hits the immutable block cache for page 0
        // and reads freshly from the host for page 1 (seeing updated host bytes).
        assert_eq!(io(&cfg, &mut root, 0, 4, None)?, b"1111");
        let mut updated = vec![b'1'; EXTENT_PAGE * 2];
        updated[EXTENT_PAGE..].fill(b'9');
        fs::write(&file, &updated)?;
        assert_eq!(io(&cfg, &mut root, EXTENT_PAGE as u64, 4, None)?, b"9999");

        // Corrupting the published `warm_inputs` layer on disk MUST still fail
        // `Layer::verify()` even after the immutable block cache saw it.
        let layer_file = falsim_store::source::layer_path(&db, &warm_inputs);
        drop((cfg, replay));
        {
            let mut conn = falsim_store::connect_sqlite(&layer_file, "rw")?;
            use diesel::connection::SimpleConnection;
            conn.batch_execute(
                "UPDATE source_objects SET data = zeroblob(length(data)) WHERE branch_id = 1",
            )?;
        }
        let reopened = Layer::child(&db, warm_inputs, true)?;
        assert!(
            reopened.verify().is_err(),
            "Layer::verify must bypass block caches and catch on-disk corruption"
        );
        drop(reopened);

        // GC sweeps cleanly once all live branches are dropped.
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn exclusive_input_layer_commits_on_drop_and_releases_locks() -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-drop-commit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("input");
        fs::create_dir_all(&dir)?;
        fs::write(&file, b"COMMIT_ON_DROP")?;

        let db = init_source_db(&dir)?;
        let owner = SourceConfig::prepare(db.clone(), &[(file.clone(), true)], 0, 0)?;
        let worker = owner.clone();
        let mut root = worker.root;
        assert_eq!(io(&worker, &mut root, 0, 14, None)?, b"COMMIT_ON_DROP");
        // Drop the worker clone without calling flush(); owner's `inputs()` must
        // commit/seal cleanly without SQLITE_BUSY and preserve the read bytes.
        drop(worker);
        let sealed = owner.inputs()?;
        let replay = SourceConfig::recorded(db.clone(), owner.root).with_inputs(sealed);
        let mut rroot = replay.root;
        assert_eq!(io(&replay, &mut rroot, 0, 14, None)?, b"COMMIT_ON_DROP");

        drop((owner, replay));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn pinned_regular_file_mount_survives_rebuild_unlink_and_catches_in_place_edit() -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-pinned-file-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let bin = dir.join("test-bin");
        let mut orig = vec![b'A'; EXTENT_PAGE * 2];
        orig[EXTENT_PAGE..].fill(b'B');
        fs::write(&bin, &orig)?;

        let db = init_source_db(&dir)?;
        let owner = SourceConfig::prepare(db.clone(), &[(bin.clone(), true)], 0, 0)?;
        let worker = owner.clone();
        let mut root_a = owner.root;
        assert_eq!(io(&owner, &mut root_a, 0, 4, None)?, b"AAAA");

        // Atomic replace (simulating `cargo build` mid-campaign): unread pages
        // on both owner and cloned worker MUST keep reading the original inode.
        let tmp = dir.join("test-bin.new");
        fs::write(&tmp, vec![b'X'; EXTENT_PAGE * 2])?;
        fs::rename(&tmp, &bin)?;
        let mut root_b = worker.root;
        assert_eq!(
            io(&worker, &mut root_b, EXTENT_PAGE as u64, 4, None)?,
            b"BBBB"
        );

        // Deleting the host path (simulating `cargo clean` mid-campaign) MUST
        // still allow reading and freezing from the pinned open FD.
        fs::remove_file(&bin)?;
        assert_eq!(io(&owner, &mut root_a, EXTENT_PAGE as u64, 4, None)?, b"BBBB");
        let frozen_dir = dir.join("frozen");
        let frozen = owner.freeze_regular_mounts(&frozen_dir)?;
        assert_eq!(frozen.len(), 1);
        assert_eq!(fs::read(&frozen[0].pinned_path)?, orig);

        // In-place overwrite of a live pinned inode MUST fail closed immediately.
        let live_bin = dir.join("live-bin");
        fs::write(&live_bin, vec![b'M'; EXTENT_PAGE * 2])?;
        let live = SourceConfig::prepare(db.clone(), &[(live_bin.clone(), true)], 0, 0)?;
        let mut live_root = live.root;
        assert_eq!(io(&live, &mut live_root, 0, 4, None)?, b"MMMM");
        let mut rw = fs::OpenOptions::new().write(true).open(&live_bin)?;
        rw.write_all(b"ZZZZ")?;
        rw.flush()?;
        drop(rw);
        let err = io(&live, &mut live_root, EXTENT_PAGE as u64, 4, None)
            .expect_err("in-place mutation of pinned read-only mount must fail closed");
        assert!(
            format!("{err:#}").contains("changed during run"),
            "unexpected error: {err:#}"
        );

        drop((owner, worker, live));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn serialized_worker_commits_local_inputs_and_enforces_pinned_stamp() -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-worker-ipc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let bin = dir.join("worker-bin");
        let mut orig = vec![b'A'; EXTENT_PAGE * 2];
        orig[EXTENT_PAGE..].fill(b'B');
        fs::write(&bin, &orig)?;

        let db = init_source_db(&dir)?;
        let coordinator = SourceConfig::prepare(db.clone(), &[(bin.clone(), true)], 0, 0)?;

        // Simulate out-of-process worker IPC (`owner` and `pinned_files` skipped).
        let wire = bincode::serialize(&coordinator)?;
        let worker: SourceConfig = bincode::deserialize(&wire)?;
        let mut wroot = worker.root;
        assert_eq!(io(&worker, &mut wroot, 0, 4, None)?, b"AAAA");

        // Worker commits `local_input` so coordinator's `inputs()` sees the read.
        worker.commit_inputs()?;
        let sealed = coordinator.inputs()?;
        assert_ne!(sealed, coordinator.root, "worker reads must be visible after commit_inputs");
        let replay = SourceConfig::recorded(db.clone(), coordinator.root).with_inputs(sealed);
        let mut rroot = replay.root;
        assert_eq!(io(&replay, &mut rroot, 0, 4, None)?, b"AAAA");

        // Swapping the host binary via rename MUST fail closed on the serialized
        // worker instead of mixing old page 0 with new page 1.
        let tmp = dir.join("worker-bin.new");
        fs::write(&tmp, vec![b'X'; EXTENT_PAGE * 2])?;
        fs::rename(&tmp, &bin)?;
        let err = io(&worker, &mut wroot, EXTENT_PAGE as u64, 4, None)
            .expect_err("deserialized worker must fail closed when pinned binary is swapped");
        assert!(
            format!("{err:#}").contains("changed during run"),
            "unexpected error: {err:#}"
        );

        drop((coordinator, worker, replay));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn export_observed_inputs_verifies_dir_mount_independently_of_db() -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-observed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mount_dir = dir.join("runtime");
        fs::create_dir_all(&mount_dir)?;
        let cfg_file = mount_dir.join("app.conf");
        fs::write(&cfg_file, b"v1")?;

        let db = init_source_db(&dir)?;
        let source = SourceConfig::prepare(db.clone(), &[(mount_dir.clone(), true)], 0, 0)?;
        let mut root = source.root;
        let child_id = lookup(&source, &mut root, 3, "app.conf")?;
        let mut req = vec![0u8; 80];
        req[4] = 15; // FUSE_READ
        req[16..24].copy_from_slice(&child_id.to_le_bytes());
        req[56..60].copy_from_slice(&2u32.to_le_bytes());
        let resp = source.request(&mut root, &req, Timestamp::default())?.unwrap();
        assert_eq!(&resp[4..8], &[0; 4]);
        assert_eq!(&resp[16..], b"v1");
        let sealed = source.inputs()?;
        let recorded = SourceConfig::recorded(db.clone(), source.root).with_inputs(sealed);
        let checks = recorded.export_observed_inputs(&BTreeSet::new())?;
        assert!(!checks.is_empty());

        // Delete the SQLite DB to prove verification is completely self-contained.
        drop((source, recorded));
        let _ = fs::remove_file(&db);

        for check in &checks {
            check.verify()?;
        }

        // Editing the observed file inside the directory mount must fail closed.
        fs::write(&cfg_file, b"v2")?;
        assert!(checks.iter().any(|c| c.verify().is_err()));

        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn export_observed_inputs_rejects_pre_export_edits_and_dangling_target_creation() -> Result<()>
    {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-export-check-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mount_dir = dir.join("runtime");
        let outside = dir.join("outside");
        fs::create_dir_all(&mount_dir)?;
        fs::create_dir_all(&outside)?;
        let cfg_file = mount_dir.join("app.conf");
        fs::write(&cfg_file, b"v1")?;
        let dangling_target = outside.join("appears_later");
        symlink(&dangling_target, mount_dir.join("later"))?;

        let db = init_source_db(&dir)?;
        let bindings = [SourceBinding {
            actual_path: mount_dir.clone(),
            binding_path: None,
            read_only: true,
            follow_external_symlinks: true,
            times_override: None,
        }];
        let source = SourceConfig::prepare_with_bindings(db.clone(), &bindings, 0, 0)?;
        let mut root = source.root;
        let child_id = lookup(&source, &mut root, 3, "app.conf")?;
        let mut req = vec![0u8; 80];
        req[4] = 15; // FUSE_READ
        req[16..24].copy_from_slice(&child_id.to_le_bytes());
        req[56..60].copy_from_slice(&2u32.to_le_bytes());
        let resp = source.request(&mut root, &req, Timestamp::default())?.unwrap();
        assert_eq!(&resp[16..], b"v1");
        let _link_id = lookup(&source, &mut root, 3, "later")?;
        let sealed = source.inputs()?;
        let recorded = SourceConfig::recorded(db.clone(), source.root).with_inputs(sealed);

        // Unchanged host: export and verify both succeed.
        let checks = recorded.export_observed_inputs(&BTreeSet::new())?;
        for c in &checks {
            c.verify()?;
        }

        // If the dangling symlink target appears later, BOTH matches_snapshot
        // and ObservedInput::verify must detect the change.
        fs::write(&dangling_target, b"now exists")?;
        assert!(!source.matches_snapshot(source.root, sealed)?);
        assert!(checks.iter().any(|c| c.verify().is_err()));
        assert!(recorded.export_observed_inputs(&BTreeSet::new()).is_err());
        fs::remove_file(&dangling_target)?;

        // Editing the observed file before export must fail export rather than
        // blessing the edited bytes.
        fs::write(&cfg_file, b"v2-edited")?;
        assert!(recorded.export_observed_inputs(&BTreeSet::new()).is_err());

        drop((source, recorded));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn visit_layers_marks_warm_root_chains_and_rejects_corrupt_layers() -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-visit-layers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mount_dir = dir.join("runtime");
        fs::create_dir_all(&mount_dir)?;
        let cfg_file = mount_dir.join("hello.txt");
        fs::write(&cfg_file, b"warm-data")?;

        let db = init_source_db(&dir)?;
        let source = SourceConfig::prepare(db.clone(), &[(mount_dir.clone(), true)], 0, 0)?;
        let boot_root = source.root;
        let mut root = boot_root;
        let child_id = lookup(&source, &mut root, 3, "hello.txt")?;
        let mut req = vec![0u8; 80];
        req[4] = 15; // FUSE_READ
        req[16..24].copy_from_slice(&child_id.to_le_bytes());
        req[56..60].copy_from_slice(&9u32.to_le_bytes());
        let resp = source.request(&mut root, &req, Timestamp::default())?.unwrap();
        assert_eq!(&resp[16..], b"warm-data");
        let sealed_inputs = source.inputs()?;
        assert_ne!(sealed_inputs, boot_root);
        drop(source);

        // `visit_layers` starting from the sealed inputs layer must mark BOTH
        // `sealed_inputs` and its ancestor `boot_root` so GC retains them.
        let mut live = falsim_store::PageSet::default();
        SourceConfig::visit_layers(&db, &[sealed_inputs], |h| {
            live.insert(h);
        })?;
        assert!(live.contains(&sealed_inputs));
        assert!(live.contains(&boot_root));
        Objects::sweep(&db, &live)?;

        // After GC, the retained layers still verify and open cleanly.
        let mut live_after = falsim_store::PageSet::default();
        SourceConfig::visit_layers(&db, &[sealed_inputs], |h| {
            live_after.insert(h);
        })?;
        assert_eq!(live, live_after);

        // Corrupting the sealed layer on disk must make `visit_layers` fail
        // closed (matching GC fail-closed discipline).
        let layer_file = falsim_store::source::layer_path(&db, &sealed_inputs);
        let mut bytes = fs::read(&layer_file)?;
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        fs::write(&layer_file, bytes)?;
        assert!(SourceConfig::visit_layers(&db, &[sealed_inputs], |_| {}).is_err());

        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn in_memory_ephemeral_branch_avoids_disk_files_captures_bytes_at_read_and_caches_pinned_blocks()
    -> Result<()> {
        // Include a space in the directory path to exercise URI escaping in `VACUUM INTO`.
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim source mem-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        let ro_bin = dir.join("ro.bin");
        let rw_file = dir.join("rw.dat");
        let mut ro_bytes = vec![b'A'; EXTENT_PAGE * 2];
        ro_bytes[EXTENT_PAGE..].fill(b'B');
        fs::write(&ro_bin, &ro_bytes)?;
        fs::write(&rw_file, b"ORIGINAL_BYTES")?;

        let db = init_source_db(&dir)?;
        let sources_dir = db.with_extension("sqlite.sources");
        let mut cfg = SourceConfig::prepare(
            db.clone(),
            &[(ro_bin.clone(), true), (rw_file.clone(), false)],
            0,
            0,
        )?;
        cfg.set_ephemeral_inputs(true);
        let branch_id = cfg.branch.unwrap();
        let boot_root = cfg.root;

        let count_ephemeral = || -> Result<usize> {
            let mut n = 0usize;
            for entry in fs::read_dir(&sources_dir)? {
                let name = entry?.file_name();
                let s = name.to_string_lossy();
                if s.starts_with("input-") || s.starts_with("delta-") {
                    n += 1;
                }
            }
            Ok(n)
        };
        assert_eq!(count_ephemeral()?, 0);

        // Read both mounts and write to the rw mount on an ephemeral branch:
        // ZERO `input-*` or `delta-*` files may appear on disk.
        let mut live = boot_root;
        assert_eq!(io(&cfg, &mut live, 0, EXTENT_PAGE as u32, None)?, &ro_bytes[..EXTENT_PAGE]);
        assert_eq!(io(&cfg, &mut live, EXTENT_PAGE as u64, 16, None)?, &ro_bytes[EXTENT_PAGE..EXTENT_PAGE + 16]);
        let mut rw_read = vec![0; 80];
        rw_read[4] = 15;
        rw_read[16] = 4;
        rw_read[56..60].copy_from_slice(&14u32.to_le_bytes());
        assert_eq!(
            &cfg.request(&mut live, &rw_read, Timestamp::default())?.unwrap()[16..],
            b"ORIGINAL_BYTES"
        );
        cfg.commit_inputs()?;
        assert_eq!(
            count_ephemeral()?,
            0,
            "ephemeral reads and commit_inputs must stay in memory"
        );

        // Rewind back to boot_root via `Objects::restore_heads`: no working
        // files existed and root is unchanged, so epoch stays unchanged and no
        // temp files are created.
        let epoch_before = Objects::open(&db, false)?.cursor(branch_id)?.epoch;
        Objects::restore_heads(&db, &[(branch_id, boot_root)], || {
            cfg.discard_ephemeral_inputs();
            Ok(())
        })?;
        assert_eq!(
            Objects::open(&db, false)?.cursor(branch_id)?.epoch,
            epoch_before,
            "clean in-memory rewind must skip SQLite source_heads writes"
        );
        assert_eq!(count_ephemeral()?, 0);

        // Branch 2 hits the pinned host block cache for `ro_bin` and reads
        // `rw_file`, then `rw_file` is mutated on the host BEFORE `inputs()`
        // materializes and seals the layer. Because bytes are captured into
        // memory at FUSE read time, replay MUST observe the read-time bytes!
        let mut live2 = boot_root;
        assert_eq!(io(&cfg, &mut live2, 0, EXTENT_PAGE as u32, None)?, &ro_bytes[..EXTENT_PAGE]);
        assert_eq!(
            &cfg.request(&mut live2, &rw_read, Timestamp::default())?.unwrap()[16..],
            b"ORIGINAL_BYTES"
        );
        fs::write(&rw_file, b"MUTATED__LATER")?;
        let sealed = cfg.inputs()?;
        assert_eq!(count_ephemeral()?, 0, "inputs() must clean up working file after seal");

        let replay = SourceConfig::recorded(db.clone(), boot_root).with_inputs(sealed);
        let mut rroot = boot_root;
        assert_eq!(io(&replay, &mut rroot, 0, EXTENT_PAGE as u32, None)?, &ro_bytes[..EXTENT_PAGE]);
        assert_eq!(
            &replay.request(&mut rroot, &rw_read, Timestamp::default())?.unwrap()[16..],
            b"ORIGINAL_BYTES",
            "captured read-time bytes must survive host edits before seal"
        );
        assert_eq!(count_ephemeral()?, 0, "replay must create zero ephemeral files");

        // Deserialized worker config (as used by `_explore-worker`) can
        // re-open pinned FDs via `reopen_pinned_files`, hitting the pinned
        // block cache on repeated reads and failing closed on host edits.
        let wire = bincode::serialize(&cfg)?;
        let mut reopened_worker: SourceConfig = bincode::deserialize(&wire)?;
        assert!(reopened_worker.pinned_files.is_empty());
        reopened_worker.reopen_pinned_files()?;
        assert_eq!(reopened_worker.pinned_files.len(), 1);

        // In-place edit on the pinned read-only binary MUST fail closed even on
        // a block already present in `pinned_block_cache`, and must fail closed
        // on `reopen_pinned_files()` for any subsequent worker!
        let mut rw = fs::OpenOptions::new().write(true).open(&ro_bin)?;
        rw.write_all(b"TAMPERED")?;
        rw.flush()?;
        drop(rw);
        let mut tampered_worker: SourceConfig = bincode::deserialize(&wire)?;
        let reopen_err = tampered_worker
            .reopen_pinned_files()
            .expect_err("reopen_pinned_files must fail closed after host edit");
        assert!(
            format!("{reopen_err:#}").contains("changed during run"),
            "unexpected reopen error: {reopen_err:#}"
        );
        let mut live3 = boot_root;
        cfg.discard_ephemeral_inputs();
        Objects::restore_heads(&db, &[(branch_id, boot_root)], || Ok(()))?;
        let err = io(&cfg, &mut live3, 0, 16, None)
            .expect_err("pinned block cache hit must still fail closed on in-place edit");
        assert!(
            format!("{err:#}").contains("changed during run"),
            "unexpected error: {err:#}"
        );

        drop((cfg, replay, reopened_worker, tampered_worker));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn fast_restart_preserves_ephemeral_observations_and_branch_rewind_discards_them() -> Result<()>
    {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-ephem-restart-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let f1 = dir.join("f1");
        fs::write(&f1, b"BEFORE_CRASH")?;

        let db = init_source_db(&dir)?;
        let mut boot1 = SourceConfig::prepare(db.clone(), &[(f1.clone(), false)], 0, 0)?;
        boot1.set_ephemeral_inputs(true);
        let boot2 = boot1.clone();
        let boot_root = boot1.root;
        let mut live1 = boot_root;

        // Pre-crash read on an ephemeral branch stays in memory (`owner.input`).
        assert_eq!(io(&boot1, &mut live1, 0, 12, None)?, b"BEFORE_CRASH");
        boot1.commit_inputs()?;

        // Reusing a fast-restart template (`reset_device`) on the same branch
        // MUST preserve `owner.input`, even if the host file changes before seal.
        boot2.reset_device();
        fs::write(&f1, b"AFTER__CRASH")?;
        let sealed = boot1.inputs()?;
        assert_ne!(sealed, boot_root, "fast-restart reset_device must keep pre-crash reads");
        let replay = SourceConfig::recorded(db.clone(), boot_root).with_inputs(sealed);
        let mut rroot = boot_root;
        assert_eq!(io(&replay, &mut rroot, 0, 12, None)?, b"BEFORE_CRASH");

        // Now start a fresh branch at `boot_root`, read `AFTER__CRASH`, and
        // rewind via `discard_ephemeral_inputs` (simulating a rewind to a
        // crashed node with `machine_cp == None`): abandoned observations must
        // be discarded so `inputs()` returns `boot_root`.
        let mut b2 = SourceConfig::prepare(db.clone(), &[(f1.clone(), false)], 0, 0)?;
        b2.set_ephemeral_inputs(true);
        let b2_root = b2.root;
        let mut live2 = b2_root;
        assert_eq!(io(&b2, &mut live2, 0, 12, None)?, b"AFTER__CRASH");
        b2.discard_ephemeral_inputs();
        assert_eq!(
            b2.inputs()?,
            b2_root,
            "branch rewind discard_ephemeral_inputs must drop abandoned reads"
        );

        drop((boot1, boot2, replay, b2));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn pinned_cache_rejects_mtime_preserving_edit_and_allows_unmodified_rename_unlink() -> Result<()>
    {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-pinned-mtime-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let edited = dir.join("edited-bin");
        let moved = dir.join("moved-bin");
        let moved_dst = dir.join("moved-bin.old");
        let mut data = vec![b'A'; BLOCK];
        data[100] = b'B';
        fs::write(&edited, &data)?;
        fs::write(&moved, &data)?;
        let orig_mtime = fs::metadata(&edited)?.modified()?;

        let db = init_source_db(&dir)?;
        let mut cfg = SourceConfig::prepare(
            db.clone(),
            &[(edited.clone(), true), (moved.clone(), true)],
            0,
            0,
        )?;
        cfg.set_ephemeral_inputs(true);
        let wire = bincode::serialize(&cfg)?;
        let mut live = cfg.root;

        // Warm the 64 KiB pinned block cache on both files via short reads of byte 0.
        assert_eq!(io(&cfg, &mut live, 0, 1, None)?, b"A");
        let mut read_moved = vec![0u8; 80];
        read_moved[4] = 15;
        read_moved[16] = 4;
        read_moved[56..60].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            &cfg.request(&mut live, &read_moved, Timestamp::default())?
                .unwrap()[16..],
            b"A"
        );

        // Overwrite previously unread byte 100 in place AND restore exact mtime.
        // Both warm cache hit and a freshly deserialized worker must fail closed.
        {
            let mut f = fs::OpenOptions::new().write(true).open(&edited)?;
            f.write_all_at(b"Z", 100)?;
            f.flush()?;
            f.set_modified(orig_mtime)?;
        }
        let warm_err = io(&cfg, &mut live, 100, 1, None)
            .expect_err("warm pinned block cache must fail closed on mtime-preserving edit");
        assert!(
            format!("{warm_err:#}").contains("changed during run"),
            "unexpected warm error: {warm_err:#}"
        );
        let mut worker: SourceConfig = bincode::deserialize(&wire)?;
        let reopen_err = worker
            .reopen_pinned_files()
            .expect_err("reopen_pinned_files must fail closed on mtime-preserving edit");
        assert!(
            format!("{reopen_err:#}").contains("changed during run"),
            "unexpected reopen error: {reopen_err:#}"
        );
        let desc_less: SourceConfig = bincode::deserialize(&wire)?;
        let mut wlive = desc_less.root;
        let desc_less_err = io(&desc_less, &mut wlive, 100, 1, None)
            .expect_err("descriptor-less worker must fail closed on mtime-preserving edit");
        assert!(
            format!("{desc_less_err:#}").contains("changed during run"),
            "unexpected descriptor-less error: {desc_less_err:#}"
        );

        // Unmodified rename and unlink of a pinned inode must continue working
        // through the open FD (even on cached blocks).
        fs::rename(&moved, &moved_dst)?;
        read_moved[48..56].copy_from_slice(&100u64.to_le_bytes());
        assert_eq!(
            &cfg.request(&mut live, &read_moved, Timestamp::default())?
                .unwrap()[16..],
            b"B"
        );
        fs::remove_file(&moved_dst)?;
        read_moved[48..56].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            &cfg.request(&mut live, &read_moved, Timestamp::default())?
                .unwrap()[16..],
            b"A"
        );

        drop((cfg, worker, desc_less));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn double_hop_worker_honors_saved_times_reopen_rejects_incomplete_and_interactive_uses_disk()
    -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-review-fixes-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let f1 = dir.join("f1");
        let f2 = dir.join("f2");
        fs::write(&f1, b"ONE")?;
        fs::write(&f2, b"TWO")?;

        let db = init_source_db(&dir)?;
        let custom_times = [1_700_000_000i64, 123_456_789, 1_700_000_111, 222_333_444];
        let cfg = SourceConfig::prepare_with_bindings(
            db.clone(),
            &[
                SourceBinding {
                    actual_path: f1.clone(),
                    binding_path: None,
                    read_only: true,
                    follow_external_symlinks: false,
                    times_override: Some(custom_times),
                },
                SourceBinding {
                    actual_path: f2.clone(),
                    binding_path: None,
                    read_only: true,
                    follow_external_symlinks: false,
                    times_override: None,
                },
            ],
            0,
            0,
        )?;

        // 1. Default (`ephemeral_inputs == false`) must keep `device.guest`
        // file-backed so interactive sessions do not grow unbounded in RAM.
        // Read `f2` (inode 4) so `f1` (inode 3) remains unobserved for hop2.
        let mut live = cfg.root;
        let mut read_f2 = vec![0u8; 80];
        read_f2[4] = 15;
        read_f2[16] = 4;
        read_f2[56..60].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            &cfg.request(&mut live, &read_f2, Timestamp::default())?
                .unwrap()[16..],
            b"TWO"
        );
        {
            let guard = cfg.requests.0.lock().unwrap();
            let guest = guard.as_ref().unwrap().guest.as_ref().unwrap();
            assert!(
                !guest.is_in_memory(),
                "interactive guest layer must be file-backed when ephemeral_inputs is false"
            );
        }

        // 2. Simulate two IPC hops (explorer -> HVF NodeWorker) where the final
        // worker has `pinned_files` empty: first GETATTR on unobserved `f1`
        // must honor `times_override`.
        cfg.discard_ephemeral_inputs();
        let hop1: SourceConfig = bincode::deserialize(&bincode::serialize(&cfg)?)?;
        let hop2: SourceConfig = bincode::deserialize(&bincode::serialize(&hop1)?)?;
        assert!(hop2.pinned_files.is_empty());
        let mut getattr = vec![0u8; 40];
        getattr[4] = 3; // FUSE_GETATTR
        getattr[16] = 3; // inode 3 (`f1`)
        let mut hroot = hop2.root;
        let reply = hop2
            .request(&mut hroot, &getattr, Timestamp::default())?
            .unwrap();
        // FUSE attr layout in reply (16-byte header + 16-byte attr_out = 32):
        // ino(8), size(8), blocks(8), atime(8), mtime(8@64), ctime(8@72),
        // atimensec(4@80), mtimensec(4@84), ctimensec(4@88).
        let mtime_s = i64::from_le_bytes(reply[64..72].try_into().unwrap());
        let ctime_s = i64::from_le_bytes(reply[72..80].try_into().unwrap());
        let mtime_ns = u32::from_le_bytes(reply[84..88].try_into().unwrap());
        let ctime_ns = u32::from_le_bytes(reply[88..92].try_into().unwrap());
        assert_eq!(
            [mtime_s, i64::from(mtime_ns), ctime_s, i64::from(ctime_ns)],
            custom_times,
            "second-hop descriptor-less worker must honor pinned_file_times"
        );

        // 3. Removing one `source_paths` binding must make `reopen_pinned_files`
        // fail closed naming the missing inode and leave `pinned_files` unchanged.
        let wire = bincode::serialize(&cfg)?;
        drop((hop1, hop2));
        cfg.discard_ephemeral_inputs();
        let conn = rusqlite::Connection::open(&db)?;
        conn.execute("DELETE FROM source_paths WHERE inode = 4", [])?;
        drop(conn);
        let mut incomplete: SourceConfig = bincode::deserialize(&wire)?;
        let err = incomplete
            .reopen_pinned_files()
            .expect_err("reopen_pinned_files must fail closed when a source_paths row is missing");
        assert!(
            format!("{err:#}").contains("inode 4"),
            "unexpected incomplete binding error: {err:#}"
        );
        assert!(
            incomplete.pinned_files.is_empty(),
            "failed reopen_pinned_files must leave pinned_files empty"
        );

        drop((cfg, incomplete));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn worker_handoff_materializes_ephemeral_inputs_and_pinned_verify_is_strict() -> Result<()> {
        let dir = std::env::temp_dir()
            .canonicalize()?
            .join(format!("falsim-source-r2-fixes-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sub = dir.join("sub");
        fs::create_dir_all(&sub)?;
        let fa = dir.join("a");
        let fb = dir.join("b");
        let fc = dir.join("c");
        fs::write(&fa, b"FILE_A_BYTES")?;
        fs::write(&fb, b"FILE_B_BYTES")?;
        fs::write(&fc, b"FILE_C_BYTES")?;

        // 1. Finding #2: local ephemeral read A -> materialize_for_worker_handoff
        // -> child worker reads B and commits -> sealed inputs contain A and B.
        let db = init_source_db(&dir)?;
        let mut parent = SourceConfig::prepare(
            db.clone(),
            &[(fa.clone(), false), (fb.clone(), false)],
            0,
            0,
        )?;
        parent.set_ephemeral_inputs(true);
        let mut proot = parent.root;
        assert_eq!(io(&parent, &mut proot, 0, 12, None)?, b"FILE_A_BYTES");
        parent.materialize_for_worker_handoff()?;
        let child: SourceConfig = bincode::deserialize(&bincode::serialize(&parent)?)?;
        let mut croot = child.root;
        let mut read_b = vec![0u8; 80];
        read_b[4] = 15;
        read_b[16] = 4;
        read_b[56..60].copy_from_slice(&12u32.to_le_bytes());
        assert_eq!(
            &child.request(&mut croot, &read_b, Timestamp::default())?.unwrap()[16..],
            b"FILE_B_BYTES"
        );
        child.commit_inputs()?;
        fs::write(&fa, b"MUTATED_A___")?;
        fs::write(&fb, b"MUTATED_B___")?;
        let sealed = parent.inputs()?;
        let replay = SourceConfig::recorded(db.clone(), parent.root).with_inputs(sealed);
        let mut rroot = parent.root;
        assert_eq!(io(&replay, &mut rroot, 0, 12, None)?, b"FILE_A_BYTES");
        assert_eq!(
            &replay.request(&mut rroot, &read_b, Timestamp::default())?.unwrap()[16..],
            b"FILE_B_BYTES"
        );

        // Failed promotion after materialize_for_worker_handoff keeps parent's
        // prior observation A and allows subsequent parent read C to accumulate.
        fs::write(&fa, b"FILE_A_BYTES")?;
        let mut p2 = SourceConfig::prepare(
            db.clone(),
            &[(fa.clone(), false), (fc.clone(), false)],
            0,
            0,
        )?;
        p2.set_ephemeral_inputs(true);
        let mut p2root = p2.root;
        assert_eq!(io(&p2, &mut p2root, 0, 12, None)?, b"FILE_A_BYTES");
        p2.materialize_for_worker_handoff()?;
        // Simulate worker spawn failure: parent continues reading C.
        let mut read_c = vec![0u8; 80];
        read_c[4] = 15;
        read_c[16] = 4;
        read_c[56..60].copy_from_slice(&12u32.to_le_bytes());
        assert_eq!(
            &p2.request(&mut p2root, &read_c, Timestamp::default())?.unwrap()[16..],
            b"FILE_C_BYTES"
        );
        let sealed2 = p2.inputs()?;
        let replay2 = SourceConfig::recorded(db.clone(), p2.root).with_inputs(sealed2);
        let mut r2root = p2.root;
        assert_eq!(io(&replay2, &mut r2root, 0, 12, None)?, b"FILE_A_BYTES");
        assert_eq!(
            &replay2.request(&mut r2root, &read_c, Timestamp::default())?.unwrap()[16..],
            b"FILE_C_BYTES"
        );

        let edit_preserving_mtime_until_ctime_changes =
            |path: &Path, offset: u64, bytes: &[u8], orig_mtime: std::time::SystemTime| -> Result<()> {
                let before = stamp(&fs::metadata(path)?);
                for _ in 0..50 {
                    {
                        let mut f = fs::OpenOptions::new().write(true).open(path)?;
                        f.write_all_at(bytes, offset)?;
                        f.flush()?;
                        f.set_modified(orig_mtime)?;
                    }
                    if stamp(&fs::metadata(path)?) != before {
                        return Ok(());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                anyhow::bail!("ctime did not advance after editing {}", path.display())
            };

        // 2. Finding #3: local first GETATTR fails closed on an mtime-preserving
        // edit, matching the descriptor-less worker.
        let getattr_bin = sub.join("getattr-bin");
        fs::write(&getattr_bin, vec![b'G'; BLOCK])?;
        let orig_mtime = fs::metadata(&getattr_bin)?.modified()?;
        let gcfg = SourceConfig::prepare(db.clone(), &[(getattr_bin.clone(), true)], 0, 0)?;
        edit_preserving_mtime_until_ctime_changes(&getattr_bin, 10, b"X", orig_mtime)?;
        let mut getattr = vec![0u8; 40];
        getattr[4] = 3; // FUSE_GETATTR
        getattr[16] = 3;
        let mut groot = gcfg.root;
        let local_err = gcfg
            .request(&mut groot, &getattr, Timestamp::default())
            .expect_err("local first GETATTR must fail closed on mtime-preserving edit");
        assert!(format!("{local_err:#}").contains("changed during run"));

        // 3. Finding #4: EACCES on parent directory probe during ctime-drift
        // verification must propagate as an error (not be treated as a rename).
        let probe_bin = sub.join("probe-bin");
        fs::write(&probe_bin, vec![b'P'; BLOCK * 2])?;
        let probe_mtime = fs::metadata(&probe_bin)?.modified()?;
        let mut pcfg = SourceConfig::prepare(db.clone(), &[(probe_bin.clone(), true)], 0, 0)?;
        pcfg.set_ephemeral_inputs(true);
        let mut proberoot = pcfg.root;
        assert_eq!(io(&pcfg, &mut proberoot, 0, 4, None)?, b"PPPP");
        edit_preserving_mtime_until_ctime_changes(&probe_bin, BLOCK as u64, b"Q", probe_mtime)?;
        // Make parent dir unsearchable (`0o000`) when not running as root.
        // SAFETY: `geteuid` has no preconditions and never fails.
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o000))?;
            let probe_res = io(&pcfg, &mut proberoot, BLOCK as u64, 4, None);
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o755))?;
            let probe_err = probe_res.expect_err(
                "EACCES on pinned path verification must fail closed, not assume rename",
            );
            assert!(
                probe_err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::PermissionDenied)
                }),
                "expected PermissionDenied error chain, got: {probe_err:#}"
            );
        }

        drop((parent, child, replay, p2, replay2, gcfg, pcfg));
        Objects::sweep(&db, &Default::default())?;
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
