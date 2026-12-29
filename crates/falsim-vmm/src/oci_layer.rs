//! Content-addressed immutable OCI container layers (`.flayer`) and stacked
//! read-only POSIX rootfs trees served over `virtio-fs` `/rootfs`.
//!
//! Single authority: decoding, validation, layer-stack merging (OCI whiteouts,
//! opaque directories, hardlinks with shared inodes, full `uid`/`gid` + special
//! mode bits + extended attributes), and `RootfsReadSet` verification live here
//! and are shared across x86_64 KVM, ARM64 KVM, macOS HVF, snapshot restore,
//! and `falsim gc`.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use anyhow::{Context, Result, bail};
use falsim_mapped::Mapped;
use serde::{Deserialize, Serialize};

use crate::virtio_fs::FuseReadSetMismatch;

/// On-disk magic header for content-addressed `.flayer` OCI layer files.
pub const LAYER_MAGIC: &[u8; 8] = b"FLSMLYR1";
/// Current `.flayer` wire format version.
pub const LAYER_VERSION: u32 = 1;
/// File extension for content-addressed OCI layer files under `$FALSIM_HOME/layers/`.
pub const LAYER_EXT: &str = "flayer";
/// On-disk magic header for pre-merged zero-copy `.fstack` rootfs index files.
pub const STACK_MAGIC: &[u8; 8] = b"FLSMSTK1";
/// Current `.fstack` index format version.
pub const STACK_VERSION: u32 = 1;
/// Subdirectory under `$FALSIM_HOME/layers/` holding pre-merged `.fstack` indexes.
pub const STACKS_SUBDIR: &str = ".stacks";
/// File extension for pre-merged `.fstack` index files.
pub const STACK_EXT: &str = "fstack";
const STACK_HEADER_LEN: usize = 40;
const STACK_LAYER_REC_LEN: usize = 56;
const STACK_NODE_REC_LEN: usize = 136;
const STACK_CHILD_REC_LEN: usize = 24;
const STACK_XATTR_REC_LEN: usize = 16;
const STACK_FLAG_HAS_XATTRS: u32 = 1 << 0;
const KIND_TAG_DIR: u8 = 0;
const KIND_TAG_FILE: u8 = 1;
const KIND_TAG_SYMLINK: u8 = 2;
const KIND_TAG_FIFO: u8 = 3;
const KIND_TAG_CHAR: u8 = 4;
const KIND_TAG_BLOCK: u8 = 5;
/// Maximum entries permitted in a single `.flayer` manifest (guards against
/// corrupt or hostile manifests exhausting memory during decode).
pub const MAX_LAYER_ENTRIES: usize = 512_000;
/// Maximum stacked layers permitted in a single OCI rootfs image.
pub const MAX_STACKED_LAYERS: usize = 256;

/// Fixed FUSE inode ID for `/rootfs` under `/`. Stacked OCI rootfs entries
/// allocate sequential inodes starting at `FUSE_ROOTFS_ID + 1` (`5, 6, ...`),
/// staying compact and strictly disjoint from `/files` inodes (`>= 1 << 52`).
pub const FUSE_ROOTFS_ID: u64 = 4;

// POSIX file type bits (`S_IF*`).
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

// Linux `d_type` values.
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;

/// One entry inside a content-addressed `.flayer` manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLayerEntry {
    /// Normalized relative path inside the container rootfs (no leading `/`,
    /// no `.` or `..` components). Empty string `""` updates the root `/`
    /// directory's metadata (`uid`/`gid`/`mode`/`xattrs`).
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    /// Full 12-bit POSIX permissions + setuid/setgid/sticky (`0o7777`).
    pub mode: u32,
    pub kind: OciLayerEntryKind,
    /// Sorted `(name, value)` extended attributes (e.g. `security.capability`).
    #[serde(default)]
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Entry payload / type inside a `.flayer` manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OciLayerEntryKind {
    Dir,
    /// OCI `.wh..wh..opq` marker: clears all inherited lower-layer children of
    /// `path` before applying this layer's own entries under `path`.
    OpaqueDir,
    /// OCI `.wh.<name>` marker: removes `path` (and its subtree if a directory)
    /// inherited from lower layers.
    Whiteout,
    File {
        size: u64,
        content_hash: [u8; 32],
        /// Byte offset into the `.flayer` payload section.
        data_offset: u64,
    },
    /// Hardlink to another normalized relative path within the container rootfs.
    Hardlink { target: String },
    Symlink { target: Vec<u8> },
    Fifo,
    CharDev { rdev: u32 },
    BlockDev { rdev: u32 },
}

/// Manifest section stored inside a `.flayer` file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLayerManifest {
    pub entries: Vec<OciLayerEntry>,
}

enum LayerBacking {
    Mapped(Mapped),
    Owned(Vec<u8>),
}

impl LayerBacking {
    fn as_slice(&self) -> &[u8] {
        match self {
            LayerBacking::Mapped(m) => m.bytes(),
            LayerBacking::Owned(v) => v.as_slice(),
        }
    }
}

/// Immutable, validated, zero-copy memory-mapped OCI layer.
pub struct LoadedOciLayer {
    pub hash: [u8; 32],
    pub manifest: OciLayerManifest,
    backing: LayerBacking,
    payload_offset: usize,
    payload_len: usize,
}

impl std::fmt::Debug for LoadedOciLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedOciLayer")
            .field("hash", &format_layer_hash(&self.hash))
            .field("entries", &self.manifest.entries.len())
            .field("payload_len", &self.payload_len)
            .finish()
    }
}

impl LoadedOciLayer {
    /// Returns the raw payload slice for a `File` entry in this layer.
    pub fn payload_slice(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > self.payload_len {
            return None;
        }
        let abs_start = self.payload_offset.checked_add(offset)?;
        let abs_end = self.payload_offset.checked_add(end)?;
        self.backing.as_slice().get(abs_start..abs_end)
    }
}

/// Formats a 32-byte layer hash as lowercase 64-char hex.
pub fn format_layer_hash(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in hash {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parses a 64-char hex layer hash into 32 bytes.
pub fn parse_layer_hash(hex: &str) -> Result<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        bail!("invalid layer hash {hex:?}: expected 64 hex chars");
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&bytes[i * 2..i * 2 + 2])
            .map_err(|_| anyhow::anyhow!("invalid layer hash {hex:?}: non-ASCII byte"))?;
        *slot = u8::from_str_radix(pair, 16)
            .with_context(|| format!("invalid hex in layer hash {hex:?}"))?;
    }
    Ok(out)
}

/// Returns `<layers_dir>/<hex>.flayer`.
pub fn layer_path_in_dir(layers_dir: &Path, hash: &[u8; 32]) -> PathBuf {
    layers_dir.join(format!("{}.{LAYER_EXT}", format_layer_hash(hash)))
}

/// Validates a normalized relative path inside a `.flayer` entry.
pub fn validate_layer_rel_path(path: &str, allow_empty: bool) -> Result<()> {
    if path.is_empty() {
        if allow_empty {
            return Ok(());
        }
        bail!("layer entry path must not be empty");
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\0') {
        bail!("invalid layer entry path {path:?}");
    }
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            bail!("invalid path component in layer entry {path:?}");
        }
    }
    Ok(())
}

/// Encodes a manifest and raw payload buffer into the canonical `.flayer` bytes
/// and returns `(bytes, blake3_hash)`.
pub fn encode_layer_bytes(manifest: &OciLayerManifest, payload: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    if manifest.entries.len() > MAX_LAYER_ENTRIES {
        bail!(
            "OCI layer has {} entries (max {MAX_LAYER_ENTRIES})",
            manifest.entries.len()
        );
    }
    validate_layer_manifest(manifest, payload)?;
    let manifest_bytes = bincode::serialize(manifest).context("serializing OCI layer manifest")?;
    let mut out =
        Vec::with_capacity(LAYER_MAGIC.len() + 4 + 8 + manifest_bytes.len() + payload.len());
    out.extend_from_slice(LAYER_MAGIC);
    out.extend_from_slice(&LAYER_VERSION.to_le_bytes());
    out.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(payload);
    let hash = *blake3::hash(&out).as_bytes();
    Ok((out, hash))
}

fn validate_layer_manifest(manifest: &OciLayerManifest, payload: &[u8]) -> Result<()> {
    if manifest.entries.len() > MAX_LAYER_ENTRIES {
        bail!(
            "OCI layer has {} entries (max {MAX_LAYER_ENTRIES})",
            manifest.entries.len()
        );
    }
    let mut covered_end: u64 = 0;
    for entry in &manifest.entries {
        let allow_empty = matches!(
            entry.kind,
            OciLayerEntryKind::Dir | OciLayerEntryKind::OpaqueDir
        );
        validate_layer_rel_path(&entry.path, allow_empty)?;
        if entry.mode & !0o7777 != 0 {
            bail!(
                "invalid mode {:o} on layer entry {:?}",
                entry.mode,
                entry.path
            );
        }
        for (name, _) in &entry.xattrs {
            if name.is_empty() || name.contains(&0) {
                bail!("invalid xattr name on layer entry {:?}", entry.path);
            }
        }
        match &entry.kind {
            OciLayerEntryKind::File {
                size,
                content_hash,
                data_offset,
            } => {
                let end = data_offset
                    .checked_add(*size)
                    .ok_or_else(|| anyhow::anyhow!("file payload range overflow"))?;
                if end > payload.len() as u64 {
                    bail!(
                        "file {:?} payload out of bounds ({data_offset}..{end} > {})",
                        entry.path,
                        payload.len()
                    );
                }
                let start_u = usize::try_from(*data_offset)
                    .context("file data_offset exceeds platform usize")?;
                let end_u = usize::try_from(end).context("file end exceeds platform usize")?;
                let actual = *blake3::hash(&payload[start_u..end_u]).as_bytes();
                if actual != *content_hash {
                    bail!("file {:?} content hash mismatch inside OCI layer", entry.path);
                }
                covered_end = covered_end.max(end);
            }
            OciLayerEntryKind::Hardlink { target } => {
                validate_layer_rel_path(target, false)?;
            }
            OciLayerEntryKind::Symlink { target } if target.is_empty() || target.contains(&0) => {
                bail!("invalid symlink target on layer entry {:?}", entry.path);
            }
            OciLayerEntryKind::Symlink { .. } => {}
            OciLayerEntryKind::Dir
            | OciLayerEntryKind::OpaqueDir
            | OciLayerEntryKind::Whiteout
            | OciLayerEntryKind::Fifo
            | OciLayerEntryKind::CharDev { .. }
            | OciLayerEntryKind::BlockDev { .. } => {}
        }
    }
    if covered_end != payload.len() as u64 {
        bail!(
            "OCI layer has {} trailing unreferenced payload bytes",
            (payload.len() as u64).saturating_sub(covered_end)
        );
    }
    Ok(())
}

fn decode_layer_from_backing(
    backing: LayerBacking,
    expected_hash: Option<[u8; 32]>,
    verify_entry_hashes: bool,
) -> Result<Arc<LoadedOciLayer>> {
    let bytes = backing.as_slice();
    if bytes.len() < LAYER_MAGIC.len() + 4 + 8 {
        bail!("OCI layer truncated ({} bytes)", bytes.len());
    }
    if &bytes[0..8] != LAYER_MAGIC {
        bail!("OCI layer bad magic");
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
    if version != LAYER_VERSION {
        bail!("unsupported OCI layer version {version} (expected {LAYER_VERSION})");
    }
    let actual_hash = *blake3::hash(bytes).as_bytes();
    if let Some(exp) = expected_hash
        && actual_hash != exp
    {
        bail!(
            "OCI layer hash mismatch: expected {}, got {}",
            format_layer_hash(&exp),
            format_layer_hash(&actual_hash)
        );
    }
    let manifest_len_u64 = u64::from_le_bytes(bytes[12..20].try_into().expect("8 bytes"));
    let manifest_len =
        usize::try_from(manifest_len_u64).context("OCI layer manifest_len overflow")?;
    let payload_offset = 20usize
        .checked_add(manifest_len)
        .ok_or_else(|| anyhow::anyhow!("OCI layer manifest_len overflow"))?;
    if payload_offset > bytes.len() {
        bail!(
            "OCI layer manifest exceeds file length ({payload_offset} > {})",
            bytes.len()
        );
    }
    let manifest_slice = &bytes[20..payload_offset];
    let payload_slice = &bytes[payload_offset..];
    let mut cursor = std::io::Cursor::new(manifest_slice);
    let manifest: OciLayerManifest =
        bincode::deserialize_from(&mut cursor).context("decoding OCI layer manifest")?;
    if cursor.position() as usize != manifest_slice.len() {
        bail!(
            "OCI layer manifest has {} trailing bytes",
            manifest_slice.len() - cursor.position() as usize
        );
    }
    if verify_entry_hashes {
        validate_layer_manifest(&manifest, payload_slice)?;
    } else {
        // Still validate structural bounds & path invariants even when caller
        // verified the whole-file content hash.
        validate_layer_manifest_structural(&manifest, payload_slice.len() as u64)?;
    }
    let payload_len = payload_slice.len();
    Ok(Arc::new(LoadedOciLayer {
        hash: actual_hash,
        manifest,
        backing,
        payload_offset,
        payload_len,
    }))
}

fn validate_layer_manifest_structural(
    manifest: &OciLayerManifest,
    payload_len: u64,
) -> Result<()> {
    if manifest.entries.len() > MAX_LAYER_ENTRIES {
        bail!(
            "OCI layer has {} entries (max {MAX_LAYER_ENTRIES})",
            manifest.entries.len()
        );
    }
    let mut covered_end: u64 = 0;
    for entry in &manifest.entries {
        let allow_empty = matches!(
            entry.kind,
            OciLayerEntryKind::Dir | OciLayerEntryKind::OpaqueDir
        );
        validate_layer_rel_path(&entry.path, allow_empty)?;
        if entry.mode & !0o7777 != 0 {
            bail!(
                "invalid mode {:o} on layer entry {:?}",
                entry.mode,
                entry.path
            );
        }
        match &entry.kind {
            OciLayerEntryKind::File {
                size, data_offset, ..
            } => {
                let end = data_offset
                    .checked_add(*size)
                    .ok_or_else(|| anyhow::anyhow!("file payload range overflow"))?;
                if end > payload_len {
                    bail!(
                        "file {:?} payload out of bounds ({data_offset}..{end} > {payload_len})",
                        entry.path
                    );
                }
                covered_end = covered_end.max(end);
            }
            OciLayerEntryKind::Hardlink { target } => {
                validate_layer_rel_path(target, false)?;
            }
            OciLayerEntryKind::Symlink { target } if target.is_empty() || target.contains(&0) => {
                bail!("invalid symlink target on layer entry {:?}", entry.path);
            }
            OciLayerEntryKind::Symlink { .. } => {}
            _ => {}
        }
    }
    if covered_end != payload_len {
        bail!(
            "OCI layer has {} trailing unreferenced payload bytes",
            payload_len.saturating_sub(covered_end)
        );
    }
    Ok(())
}

/// Decodes and fully validates a `.flayer` buffer in memory.
pub fn decode_layer_bytes(
    bytes: Vec<u8>,
    expected_hash: Option<[u8; 32]>,
) -> Result<Arc<LoadedOciLayer>> {
    decode_layer_from_backing(LayerBacking::Owned(bytes), expected_hash, true)
}

type LayerCacheMap = HashMap<(PathBuf, [u8; 32]), Weak<LoadedOciLayer>>;
type StackCacheMap = HashMap<(Option<PathBuf>, [u8; 32]), Weak<StackedRootfsTree>>;

static LAYER_CACHE: OnceLock<Mutex<LayerCacheMap>> = OnceLock::new();
static STACK_CACHE: OnceLock<Mutex<StackCacheMap>> = OnceLock::new();

fn load_layer_file_uncached(
    path: &Path,
    expected_hash: Option<[u8; 32]>,
) -> Result<Arc<LoadedOciLayer>> {
    let file = File::open(path)
        .with_context(|| format!("opening OCI layer file {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating OCI layer file {}", path.display()))?;
    let len = usize::try_from(meta.len()).context("OCI layer file exceeds platform usize")?;
    if len == 0 {
        bail!("OCI layer file {} is empty", path.display());
    }
    // SAFETY: `.flayer` files are content-addressed and published atomically via
    // temp-file + rename; once named they are never mutated or truncated in place.
    let mapped = unsafe { Mapped::file(&file, len) }
        .with_context(|| format!("mapping OCI layer file {}", path.display()))?;
    decode_layer_from_backing(LayerBacking::Mapped(mapped), expected_hash, true)
        .with_context(|| format!("decoding OCI layer file {}", path.display()))
}

/// Loads, memory-maps read-only, and validates a content-addressed `.flayer`
/// file from disk (sharing live mappings in-process via a weak cache).
pub fn load_layer_file(path: &Path, expected_hash: Option<[u8; 32]>) -> Result<Arc<LoadedOciLayer>> {
    if let Some(h) = expected_hash {
        let cache = LAYER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock()
            && let Some(weak) = guard.get(&(path.to_path_buf(), h))
            && let Some(hit) = weak.upgrade()
        {
            return Ok(hit);
        }
    }

    let loaded = load_layer_file_uncached(path, expected_hash)?;

    let cache = LAYER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = cache.lock() {
        guard.insert((path.to_path_buf(), loaded.hash), Arc::downgrade(&loaded));
    }
    Ok(loaded)
}

/// Validates a `.flayer` file strictly from disk (bypassing the in-process
/// weak cache so `falsim gc` and restore always verify live on-disk integrity).
pub fn validate_layer_file(path: &Path, expected_hash: Option<[u8; 32]>) -> Result<[u8; 32]> {
    let loaded = load_layer_file_uncached(path, expected_hash)?;
    Ok(loaded.hash)
}

/// Computes the canonical stack hash of an ordered list of OCI layer hashes.
pub fn compute_rootfs_stack_hash(layer_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-rootfs-stack-v1\0");
    h.update(&(layer_hashes.len() as u64).to_le_bytes());
    for lh in layer_hashes {
        h.update(lh);
    }
    *h.finalize().as_bytes()
}

/// Hashes sorted `(name, value)` extended attributes for deterministic
/// `RootfsReadSet` comparison (`None` when empty).
pub fn hash_xattrs(xattrs: &[(Vec<u8>, Vec<u8>)]) -> Option<[u8; 32]> {
    if xattrs.is_empty() {
        return None;
    }
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-xattrs-v1\0");
    h.update(&(xattrs.len() as u64).to_le_bytes());
    for (k, v) in xattrs {
        h.update(&(k.len() as u64).to_le_bytes());
        h.update(k);
        h.update(&(v.len() as u64).to_le_bytes());
        h.update(v);
    }
    Some(*h.finalize().as_bytes())
}

/// Inode payload inside a merged [`StackedRootfsTree`].
#[derive(Clone, Debug)]
pub enum RootfsInodeKind {
    Dir {
        /// Sorted child filename -> child inode ID.
        children: BTreeMap<String, u64>,
    },
    File {
        layer_idx: usize,
        data_offset: usize,
        size: u64,
        content_hash: [u8; 32],
    },
    Symlink {
        target: Vec<u8>,
    },
    Fifo,
    CharDev {
        rdev: u32,
    },
    BlockDev {
        rdev: u32,
    },
}

impl RootfsInodeKind {
    pub fn dt_type(&self) -> u8 {
        match self {
            RootfsInodeKind::Dir { .. } => DT_DIR,
            RootfsInodeKind::File { .. } => DT_REG,
            RootfsInodeKind::Symlink { .. } => DT_LNK,
            RootfsInodeKind::Fifo => DT_FIFO,
            RootfsInodeKind::CharDev { .. } => DT_CHR,
            RootfsInodeKind::BlockDev { .. } => DT_BLK,
        }
    }

    pub fn s_ifmt(&self) -> u32 {
        match self {
            RootfsInodeKind::Dir { .. } => S_IFDIR,
            RootfsInodeKind::File { .. } => S_IFREG,
            RootfsInodeKind::Symlink { .. } => S_IFLNK,
            RootfsInodeKind::Fifo => S_IFIFO,
            RootfsInodeKind::CharDev { .. } => S_IFCHR,
            RootfsInodeKind::BlockDev { .. } => S_IFBLK,
        }
    }
}

/// One inode in a merged [`StackedRootfsTree`].
#[derive(Clone, Debug)]
pub struct RootfsInode {
    pub ino: u64,
    /// One canonical relative path that resolved to this inode (directories
    /// have a unique path; hardlinked files record their first bound path).
    pub primary_path: String,
    pub uid: u32,
    pub gid: u32,
    /// Full 12-bit POSIX mode (`0o7777`).
    pub mode: u32,
    pub nlink: u32,
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    pub kind: RootfsInodeKind,
}

enum LayerPayloadBacking {
    /// Zero-copy mmap of a `.flayer` file opened lazily without re-deserializing
    /// its manifest or hashing its full payload on every worker spawn.
    MappedFile {
        backing: Mapped,
        payload_offset: usize,
        payload_len: usize,
    },
    /// Already-loaded layer from [`StackedRootfsTree::from_layers`].
    Loaded(Arc<LoadedOciLayer>),
}

impl std::fmt::Debug for LayerPayloadBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LayerPayloadBacking::MappedFile {
                payload_offset,
                payload_len,
                ..
            } => f
                .debug_struct("MappedFile")
                .field("payload_offset", payload_offset)
                .field("payload_len", payload_len)
                .finish(),
            LayerPayloadBacking::Loaded(l) => f
                .debug_struct("Loaded")
                .field("hash", &format_layer_hash(&l.hash))
                .finish(),
        }
    }
}

impl LayerPayloadBacking {
    #[inline]
    fn payload_slice(&self, offset: usize, len: usize) -> Option<&[u8]> {
        match self {
            LayerPayloadBacking::MappedFile {
                backing,
                payload_offset,
                payload_len,
            } => {
                let end = offset.checked_add(len)?;
                if end > *payload_len {
                    return None;
                }
                let start = payload_offset.checked_add(offset)?;
                let abs_end = payload_offset.checked_add(end)?;
                backing.bytes().get(start..abs_end)
            }
            LayerPayloadBacking::Loaded(l) => l.payload_slice(offset, len),
        }
    }
}

#[inline]
fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().expect("2 bytes"))
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().expect("4 bytes"))
}

#[inline]
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().expect("8 bytes"))
}

/// Zero-copy borrowed view of one inode inside a [`StackedRootfsTree`].
#[derive(Clone, Copy, Debug)]
pub struct RootfsNodeRef<'a> {
    tree: &'a StackedRootfsTree,
    rec: &'a [u8],
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    /// Full 12-bit POSIX mode (`0o7777`).
    pub mode: u32,
    pub nlink: u32,
    pub kind_tag: u8,
}

impl<'a> RootfsNodeRef<'a> {
    #[inline]
    pub fn is_dir(&self) -> bool {
        self.kind_tag == KIND_TAG_DIR
    }

    #[inline]
    pub fn is_file(&self) -> bool {
        self.kind_tag == KIND_TAG_FILE
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        self.kind_tag == KIND_TAG_SYMLINK
    }

    #[inline]
    pub fn dt_type(&self) -> u8 {
        match self.kind_tag {
            KIND_TAG_DIR => DT_DIR,
            KIND_TAG_FILE => DT_REG,
            KIND_TAG_SYMLINK => DT_LNK,
            KIND_TAG_FIFO => DT_FIFO,
            KIND_TAG_CHAR => DT_CHR,
            KIND_TAG_BLOCK => DT_BLK,
            _ => DT_REG,
        }
    }

    #[inline]
    pub fn s_ifmt(&self) -> u32 {
        match self.kind_tag {
            KIND_TAG_DIR => S_IFDIR,
            KIND_TAG_FILE => S_IFREG,
            KIND_TAG_SYMLINK => S_IFLNK,
            KIND_TAG_FIFO => S_IFIFO,
            KIND_TAG_CHAR => S_IFCHR,
            KIND_TAG_BLOCK => S_IFBLK,
            _ => S_IFREG,
        }
    }

    #[inline]
    pub fn size(&self) -> u64 {
        rd_u64(self.rec, 8)
    }

    #[inline]
    pub fn data_offset(&self) -> u64 {
        rd_u64(self.rec, 16)
    }

    #[inline]
    pub fn content_hash(&self) -> [u8; 32] {
        let mut h = [0u8; 32];
        h.copy_from_slice(&self.rec[24..56]);
        h
    }

    #[inline]
    pub fn xattrs_hash(&self) -> Option<[u8; 32]> {
        if self.xattrs_count() == 0 {
            return None;
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&self.rec[56..88]);
        Some(h)
    }

    #[inline]
    pub fn rdev(&self) -> u32 {
        rd_u32(self.rec, 104)
    }

    #[inline]
    pub fn layer_idx(&self) -> usize {
        usize::from(rd_u16(self.rec, 132))
    }

    #[inline]
    pub fn primary_path(&self) -> &'a str {
        let off = rd_u32(self.rec, 108) as usize;
        let len = rd_u32(self.rec, 112) as usize;
        let slice = &self.tree.blob_slice()[off..off + len];
        std::str::from_utf8(slice).unwrap_or("")
    }

    #[inline]
    pub fn symlink_target(&self) -> Option<&'a [u8]> {
        if !self.is_symlink() {
            return None;
        }
        let off = rd_u32(self.rec, 116) as usize;
        let len = rd_u32(self.rec, 120) as usize;
        Some(&self.tree.blob_slice()[off..off + len])
    }

    #[inline]
    pub fn xattrs_count(&self) -> usize {
        rd_u32(self.rec, 128) as usize
    }

    pub fn xattrs_iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + 'a {
        let start = rd_u32(self.rec, 124) as usize;
        let count = rd_u32(self.rec, 128) as usize;
        let xattrs_bytes = self.tree.xattrs_slice();
        let blob = self.tree.blob_slice();
        (start..start + count).map(move |idx| {
            let off = idx * STACK_XATTR_REC_LEN;
            let n_off = rd_u32(xattrs_bytes, off) as usize;
            let n_len = rd_u32(xattrs_bytes, off + 4) as usize;
            let v_off = rd_u32(xattrs_bytes, off + 8) as usize;
            let v_len = rd_u32(xattrs_bytes, off + 12) as usize;
            (&blob[n_off..n_off + n_len], &blob[v_off..v_off + v_len])
        })
    }

    pub fn get_xattr(&self, name: &[u8]) -> Option<&'a [u8]> {
        if self.xattrs_count() == 0 {
            return None;
        }
        self.xattrs_iter()
            .find_map(|(k, v)| (k == name).then_some(v))
    }

    /// Binary-searches a directory's sorted child slice directly in the mmap.
    pub fn lookup_child(&self, name: &str) -> Option<u64> {
        if !self.is_dir() {
            return None;
        }
        let start = rd_u32(self.rec, 116) as usize;
        let count = rd_u32(self.rec, 120) as usize;
        if count == 0 {
            return None;
        }
        let children = self.tree.children_slice();
        let blob = self.tree.blob_slice();
        let target = name.as_bytes();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = (start + mid) * STACK_CHILD_REC_LEN;
            let n_off = rd_u32(children, off + 8) as usize;
            let n_len = rd_u32(children, off + 12) as usize;
            let cname = &blob[n_off..n_off + n_len];
            match cname.cmp(target) {
                std::cmp::Ordering::Equal => return Some(rd_u64(children, off)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    #[inline]
    pub fn children_len(&self) -> usize {
        if !self.is_dir() {
            return 0;
        }
        rd_u32(self.rec, 120) as usize
    }

    pub fn children_iter(&self) -> impl Iterator<Item = (&'a str, u64, u8)> + 'a {
        let (start, count) = if self.is_dir() {
            (
                rd_u32(self.rec, 116) as usize,
                rd_u32(self.rec, 120) as usize,
            )
        } else {
            (0, 0)
        };
        let children = self.tree.children_slice();
        let blob = self.tree.blob_slice();
        (start..start + count).map(move |idx| {
            let off = idx * STACK_CHILD_REC_LEN;
            let ino = rd_u64(children, off);
            let n_off = rd_u32(children, off + 8) as usize;
            let n_len = rd_u32(children, off + 12) as usize;
            let dt = children[off + 16];
            let name = std::str::from_utf8(&blob[n_off..n_off + n_len]).unwrap_or("");
            (name, ino, dt)
        })
    }
}

/// Immutable, zero-copy memory-mappable stacked OCI container root filesystem
/// built by merging ordered `.flayer` layers bottom-to-top.
pub struct StackedRootfsTree {
    pub layer_hashes: Vec<[u8; 32]>,
    pub stack_hash: [u8; 32],
    has_any_xattrs: bool,
    layers: Vec<LayerPayloadBacking>,
    stack_backing: LayerBacking,
    node_count: usize,
    nodes_off: usize,
    children_off: usize,
    xattrs_off: usize,
    blob_off: usize,
    blob_len: usize,
}

impl std::fmt::Debug for StackedRootfsTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StackedRootfsTree")
            .field("stack_hash", &format_layer_hash(&self.stack_hash))
            .field("layers", &self.layer_hashes.len())
            .field("inodes", &self.node_count)
            .field("has_any_xattrs", &self.has_any_xattrs)
            .finish()
    }
}

fn encode_fstack_bytes(
    layers: &[Arc<LoadedOciLayer>],
    inodes: &[RootfsInode],
) -> Result<(Vec<u8>, bool)> {
    let mut blob = Vec::with_capacity(inodes.len().saturating_mul(24));
    let mut children_buf = Vec::new();
    let mut xattrs_buf = Vec::new();
    let mut nodes_buf = Vec::with_capacity(inodes.len().saturating_mul(STACK_NODE_REC_LEN));
    let mut child_count: u32 = 0;
    let mut xattr_count: u32 = 0;
    let mut has_any_xattrs = false;

    for inode in inodes {
        let path_off = u32::try_from(blob.len()).context("fstack blob overflow (path)")?;
        let path_len =
            u32::try_from(inode.primary_path.len()).context("fstack path length overflow")?;
        blob.extend_from_slice(inode.primary_path.as_bytes());

        let xattrs_start = xattr_count;
        let xattrs_cnt =
            u32::try_from(inode.xattrs.len()).context("fstack xattrs count overflow")?;
        let xh = if inode.xattrs.is_empty() {
            [0u8; 32]
        } else {
            has_any_xattrs = true;
            for (k, v) in &inode.xattrs {
                let k_off = u32::try_from(blob.len()).context("fstack blob overflow (xattr k)")?;
                let k_len = u32::try_from(k.len()).context("fstack xattr name overflow")?;
                blob.extend_from_slice(k);
                let v_off = u32::try_from(blob.len()).context("fstack blob overflow (xattr v)")?;
                let v_len = u32::try_from(v.len()).context("fstack xattr val overflow")?;
                blob.extend_from_slice(v);
                xattrs_buf.extend_from_slice(&k_off.to_le_bytes());
                xattrs_buf.extend_from_slice(&k_len.to_le_bytes());
                xattrs_buf.extend_from_slice(&v_off.to_le_bytes());
                xattrs_buf.extend_from_slice(&v_len.to_le_bytes());
                xattr_count = xattr_count
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("fstack xattr_count overflow"))?;
            }
            hash_xattrs(&inode.xattrs).unwrap_or([0u8; 32])
        };

        let mut size = 0u64;
        let mut data_offset = 0u64;
        let mut content_hash = [0u8; 32];
        let mut rdev = 0u32;
        let mut aux_off = 0u32;
        let mut aux_len = 0u32;
        let mut layer_idx_u16 = 0u16;
        let kind_tag = match &inode.kind {
            RootfsInodeKind::Dir { children } => {
                aux_off = child_count;
                aux_len = u32::try_from(children.len()).context("fstack dir children overflow")?;
                for (name, &c_ino) in children {
                    let c_idx = usize::try_from(c_ino.saturating_sub(FUSE_ROOTFS_ID))
                        .unwrap_or(usize::MAX);
                    let dt = inodes
                        .get(c_idx)
                        .map_or(DT_REG, |cn| cn.kind.dt_type());
                    let n_off =
                        u32::try_from(blob.len()).context("fstack blob overflow (child name)")?;
                    let n_len =
                        u32::try_from(name.len()).context("fstack child name length overflow")?;
                    blob.extend_from_slice(name.as_bytes());
                    children_buf.extend_from_slice(&c_ino.to_le_bytes());
                    children_buf.extend_from_slice(&n_off.to_le_bytes());
                    children_buf.extend_from_slice(&n_len.to_le_bytes());
                    children_buf.push(dt);
                    children_buf.extend_from_slice(&[0u8; 7]);
                    child_count = child_count
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("fstack child_count overflow"))?;
                }
                KIND_TAG_DIR
            }
            RootfsInodeKind::File {
                layer_idx,
                data_offset: d_off,
                size: sz,
                content_hash: ch,
            } => {
                layer_idx_u16 = u16::try_from(*layer_idx).context("fstack layer_idx overflow")?;
                data_offset = *d_off as u64;
                size = *sz;
                content_hash = *ch;
                KIND_TAG_FILE
            }
            RootfsInodeKind::Symlink { target } => {
                aux_off = u32::try_from(blob.len()).context("fstack blob overflow (symlink)")?;
                aux_len = u32::try_from(target.len()).context("fstack symlink length overflow")?;
                size = target.len() as u64;
                blob.extend_from_slice(target);
                KIND_TAG_SYMLINK
            }
            RootfsInodeKind::Fifo => KIND_TAG_FIFO,
            RootfsInodeKind::CharDev { rdev: r } => {
                rdev = *r;
                KIND_TAG_CHAR
            }
            RootfsInodeKind::BlockDev { rdev: r } => {
                rdev = *r;
                KIND_TAG_BLOCK
            }
        };

        nodes_buf.extend_from_slice(&inode.ino.to_le_bytes()); // 0..8
        nodes_buf.extend_from_slice(&size.to_le_bytes()); // 8..16
        nodes_buf.extend_from_slice(&data_offset.to_le_bytes()); // 16..24
        nodes_buf.extend_from_slice(&content_hash); // 24..56
        nodes_buf.extend_from_slice(&xh); // 56..88
        nodes_buf.extend_from_slice(&inode.uid.to_le_bytes()); // 88..92
        nodes_buf.extend_from_slice(&inode.gid.to_le_bytes()); // 92..96
        nodes_buf.extend_from_slice(&inode.mode.to_le_bytes()); // 96..100
        nodes_buf.extend_from_slice(&inode.nlink.to_le_bytes()); // 100..104
        nodes_buf.extend_from_slice(&rdev.to_le_bytes()); // 104..108
        nodes_buf.extend_from_slice(&path_off.to_le_bytes()); // 108..112
        nodes_buf.extend_from_slice(&path_len.to_le_bytes()); // 112..116
        nodes_buf.extend_from_slice(&aux_off.to_le_bytes()); // 116..120
        nodes_buf.extend_from_slice(&aux_len.to_le_bytes()); // 120..124
        nodes_buf.extend_from_slice(&xattrs_start.to_le_bytes()); // 124..128
        nodes_buf.extend_from_slice(&xattrs_cnt.to_le_bytes()); // 128..132
        nodes_buf.extend_from_slice(&layer_idx_u16.to_le_bytes()); // 132..134
        nodes_buf.push(kind_tag); // 134
        nodes_buf.push(0); // 135
    }

    let layer_count = u32::try_from(layers.len()).context("fstack layer_count overflow")?;
    let node_count = u32::try_from(inodes.len()).context("fstack node_count overflow")?;
    let flags = if has_any_xattrs { STACK_FLAG_HAS_XATTRS } else { 0 };
    let blob_len = blob.len() as u64;

    let total_body = STACK_HEADER_LEN
        + layers.len() * STACK_LAYER_REC_LEN
        + nodes_buf.len()
        + children_buf.len()
        + xattrs_buf.len()
        + blob.len();
    let mut out = Vec::with_capacity(total_body + 32);
    out.extend_from_slice(STACK_MAGIC);
    out.extend_from_slice(&STACK_VERSION.to_le_bytes());
    out.extend_from_slice(&layer_count.to_le_bytes());
    out.extend_from_slice(&node_count.to_le_bytes());
    out.extend_from_slice(&child_count.to_le_bytes());
    out.extend_from_slice(&xattr_count.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&blob_len.to_le_bytes());
    for l in layers {
        out.extend_from_slice(&l.hash);
        out.extend_from_slice(&(l.backing.as_slice().len() as u64).to_le_bytes());
        out.extend_from_slice(&(l.payload_offset as u64).to_le_bytes());
        out.extend_from_slice(&(l.payload_len as u64).to_le_bytes());
    }
    out.extend_from_slice(&nodes_buf);
    out.extend_from_slice(&children_buf);
    out.extend_from_slice(&xattrs_buf);
    out.extend_from_slice(&blob);
    let digest = blake3::hash(&out);
    out.extend_from_slice(digest.as_bytes());
    Ok((out, has_any_xattrs))
}

/// Path of the pre-merged `.fstack` mmap cache for `stack_hash` inside `layers_dir`.
pub fn stack_cache_path(layers_dir: &Path, stack_hash: &[u8; 32]) -> PathBuf {
    layers_dir
        .join(STACKS_SUBDIR)
        .join(format!("{}.{STACK_EXT}", format_layer_hash(stack_hash)))
}

/// Reads the ordered layer hashes recorded in a `.fstack` cache file (used by
/// `falsim gc` to retain or sweep cached `.fstack` files).
pub fn read_fstack_layer_hashes(path: &Path) -> Result<Vec<[u8; 32]>> {
    use std::io::Read;
    let mut f = File::open(path)?;
    let mut hdr = [0u8; STACK_HEADER_LEN];
    f.read_exact(&mut hdr)?;
    if &hdr[0..8] != STACK_MAGIC || rd_u32(&hdr, 8) != STACK_VERSION {
        bail!("invalid .fstack header");
    }
    let layer_count = rd_u32(&hdr, 12) as usize;
    if layer_count == 0 || layer_count > MAX_STACKED_LAYERS {
        bail!("invalid .fstack layer_count {layer_count}");
    }
    let mut raw = vec![0u8; layer_count * STACK_LAYER_REC_LEN];
    f.read_exact(&mut raw)?;
    let mut out = Vec::with_capacity(layer_count);
    for i in 0..layer_count {
        let mut h = [0u8; 32];
        let base = i * STACK_LAYER_REC_LEN;
        h.copy_from_slice(&raw[base..base + 32]);
        out.push(h);
    }
    Ok(out)
}

fn map_readonly_file(path: &Path) -> Result<Mapped> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stating {}", path.display()))?;
    let len = usize::try_from(meta.len()).context("file exceeds platform usize")?;
    if len == 0 {
        bail!("file {} is empty", path.display());
    }
    // SAFETY: `.flayer` and `.fstack` files are published atomically via rename
    // and never modified in place.
    unsafe { Mapped::file(&file, len) }.with_context(|| format!("mapping {}", path.display()))
}

fn try_open_cached_fstack(
    layers_dir: &Path,
    layer_hashes: &[[u8; 32]],
    stack_hash: [u8; 32],
) -> Result<Arc<StackedRootfsTree>> {
    let fstack_path = stack_cache_path(layers_dir, &stack_hash);
    let mapped = map_readonly_file(&fstack_path)
        .with_context(|| format!("mapping cached .fstack {}", fstack_path.display()))?;
    let bytes = mapped.bytes();
    if bytes.len() < STACK_HEADER_LEN + 32 {
        bail!("truncated .fstack");
    }
    if &bytes[0..8] != STACK_MAGIC || rd_u32(bytes, 8) != STACK_VERSION {
        bail!("bad .fstack magic/version");
    }
    let body_len = bytes.len() - 32;
    let expected_digest = &bytes[body_len..];
    if blake3::hash(&bytes[..body_len]).as_bytes() != expected_digest {
        bail!("corrupt .fstack digest");
    }
    let layer_count = rd_u32(bytes, 12) as usize;
    let node_count = rd_u32(bytes, 16) as usize;
    let child_count = rd_u32(bytes, 20) as usize;
    let xattr_count = rd_u32(bytes, 24) as usize;
    let flags = rd_u32(bytes, 28);
    let blob_len = usize::try_from(rd_u64(bytes, 32)).context("fstack blob_len overflow")?;
    if layer_count != layer_hashes.len() || node_count == 0 {
        bail!("fstack layer/node count mismatch");
    }
    let layers_off = STACK_HEADER_LEN;
    let nodes_off = layers_off
        .checked_add(layer_count.checked_mul(STACK_LAYER_REC_LEN).ok_or_else(|| anyhow::anyhow!("overflow"))?)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    let children_off = nodes_off
        .checked_add(node_count.checked_mul(STACK_NODE_REC_LEN).ok_or_else(|| anyhow::anyhow!("overflow"))?)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    let xattrs_off = children_off
        .checked_add(child_count.checked_mul(STACK_CHILD_REC_LEN).ok_or_else(|| anyhow::anyhow!("overflow"))?)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    let blob_off = xattrs_off
        .checked_add(xattr_count.checked_mul(STACK_XATTR_REC_LEN).ok_or_else(|| anyhow::anyhow!("overflow"))?)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    let expected_body = blob_off
        .checked_add(blob_len)
        .ok_or_else(|| anyhow::anyhow!("overflow"))?;
    if expected_body != body_len {
        bail!("fstack section length mismatch");
    }

    let mut layer_backings = Vec::with_capacity(layer_count);
    for (i, &want_hash) in layer_hashes.iter().enumerate() {
        let rec_off = layers_off + i * STACK_LAYER_REC_LEN;
        if &bytes[rec_off..rec_off + 32] != want_hash.as_slice() {
            bail!("fstack layer hash mismatch at index {i}");
        }
        let exp_file_len = usize::try_from(rd_u64(bytes, rec_off + 32))?;
        let exp_payload_off = usize::try_from(rd_u64(bytes, rec_off + 40))?;
        let exp_payload_len = usize::try_from(rd_u64(bytes, rec_off + 48))?;
        let lp = layer_path_in_dir(layers_dir, &want_hash);
        let lm = map_readonly_file(&lp)
            .with_context(|| format!("mapping OCI layer {}", lp.display()))?;
        let lb = lm.bytes();
        if lb.len() != exp_file_len || lb.len() < 20 {
            bail!("OCI layer {} length mismatch", lp.display());
        }
        if &lb[0..8] != LAYER_MAGIC || rd_u32(lb, 8) != LAYER_VERSION {
            bail!("OCI layer {} header mismatch", lp.display());
        }
        let mlen = usize::try_from(rd_u64(lb, 12))?;
        if 20usize.checked_add(mlen) != Some(exp_payload_off)
            || exp_payload_off.checked_add(exp_payload_len) != Some(lb.len())
        {
            bail!("OCI layer {} payload bounds mismatch", lp.display());
        }
        layer_backings.push(LayerPayloadBacking::MappedFile {
            backing: lm,
            payload_offset: exp_payload_off,
            payload_len: exp_payload_len,
        });
    }

    Ok(Arc::new(StackedRootfsTree {
        layer_hashes: layer_hashes.to_vec(),
        stack_hash,
        has_any_xattrs: (flags & STACK_FLAG_HAS_XATTRS) != 0,
        layers: layer_backings,
        stack_backing: LayerBacking::Mapped(mapped),
        node_count,
        nodes_off,
        children_off,
        xattrs_off,
        blob_off,
        blob_len,
    }))
}

impl StackedRootfsTree {
    fn from_layers_inner(
        layers: Vec<Arc<LoadedOciLayer>>,
        cache_dir_for_fstack: Option<&Path>,
    ) -> Result<Arc<Self>> {
        if layers.is_empty() {
            bail!("stacked OCI rootfs requires at least one layer");
        }
        if layers.len() > MAX_STACKED_LAYERS {
            bail!(
                "stacked OCI rootfs has {} layers (max {MAX_STACKED_LAYERS})",
                layers.len()
            );
        }
        let layer_hashes: Vec<[u8; 32]> = layers.iter().map(|l| l.hash).collect();
        let stack_hash = compute_rootfs_stack_hash(&layer_hashes);
        let cache_key = (cache_dir_for_fstack.map(Path::to_path_buf), stack_hash);

        let cache = STACK_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock()
            && let Some(weak) = guard.get(&cache_key)
            && let Some(hit) = weak.upgrade()
            && hit.layer_hashes == layer_hashes
        {
            return Ok(hit);
        }

        let mut inodes = Vec::with_capacity(1024);
        inodes.push(RootfsInode {
            ino: FUSE_ROOTFS_ID,
            primary_path: String::new(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            nlink: 2,
            xattrs: Vec::new(),
            kind: RootfsInodeKind::Dir {
                children: BTreeMap::new(),
            },
        });
        let mut path_to_ino = BTreeMap::new();
        path_to_ino.insert(String::new(), FUSE_ROOTFS_ID);

        for (layer_idx, layer) in layers.iter().enumerate() {
            for entry in &layer.manifest.entries {
                apply_layer_entry(&mut inodes, &mut path_to_ino, layer_idx, entry)?;
            }
        }

        let (fstack_bytes, has_any_xattrs) = encode_fstack_bytes(&layers, &inodes)?;
        drop(path_to_ino);
        drop(inodes);

        // Best-effort atomic publish of `<layers_dir>/.stacks/<stack_hash>.fstack`
        // so future processes and child HVF workers mmap the pre-merged index in ~10ms.
        let mut published_mapped: Option<Mapped> = None;
        if let Some(layers_dir) = cache_dir_for_fstack {
            let dest = stack_cache_path(layers_dir, &stack_hash);
            if let Some(parent) = dest.parent()
                && std::fs::create_dir_all(parent).is_ok()
            {
                let tmp = parent.join(format!(
                    ".tmp-{}-{}.fstack",
                    std::process::id(),
                    format_layer_hash(&stack_hash)
                ));
                if std::fs::write(&tmp, &fstack_bytes).is_ok() {
                    if std::fs::rename(&tmp, &dest).is_ok() {
                        published_mapped = map_readonly_file(&dest).ok();
                    } else {
                        let _ = std::fs::remove_file(&tmp);
                    }
                }
            }
        }

        let stack_backing = match published_mapped {
            Some(m) => LayerBacking::Mapped(m),
            None => LayerBacking::Owned(fstack_bytes),
        };
        let bytes = stack_backing.as_slice();
        let layer_count = rd_u32(bytes, 12) as usize;
        let node_count = rd_u32(bytes, 16) as usize;
        let child_count = rd_u32(bytes, 20) as usize;
        let xattr_count = rd_u32(bytes, 24) as usize;
        let blob_len = rd_u64(bytes, 32) as usize;
        let nodes_off = STACK_HEADER_LEN + layer_count * STACK_LAYER_REC_LEN;
        let children_off = nodes_off + node_count * STACK_NODE_REC_LEN;
        let xattrs_off = children_off + child_count * STACK_CHILD_REC_LEN;
        let blob_off = xattrs_off + xattr_count * STACK_XATTR_REC_LEN;

        let layer_backings = layers
            .into_iter()
            .map(LayerPayloadBacking::Loaded)
            .collect();

        let tree = Arc::new(Self {
            layer_hashes,
            stack_hash,
            has_any_xattrs,
            layers: layer_backings,
            stack_backing,
            node_count,
            nodes_off,
            children_off,
            xattrs_off,
            blob_off,
            blob_len,
        });
        if let Ok(mut guard) = cache.lock() {
            guard.insert(cache_key, Arc::downgrade(&tree));
        }
        Ok(tree)
    }

    /// Builds (or retrieves from the weak in-process cache) a stacked OCI rootfs
    /// tree from an ordered bottom-to-top slice of loaded layers.
    pub fn from_layers(layers: Vec<Arc<LoadedOciLayer>>) -> Result<Arc<Self>> {
        Self::from_layers_inner(layers, None)
    }

    /// Loads an ordered list of `.flayer` hashes from `layers_dir` into a
    /// zero-copy [`StackedRootfsTree`], hitting `<layers_dir>/.stacks/<stack>.fstack`
    /// when present and building it atomically on first access.
    pub fn load_from_dir(layers_dir: &Path, layer_hashes: &[[u8; 32]]) -> Result<Arc<Self>> {
        if layer_hashes.is_empty() {
            bail!("stacked OCI rootfs requires at least one layer hash");
        }
        let stack_hash = compute_rootfs_stack_hash(layer_hashes);
        let cache_key = (Some(layers_dir.to_path_buf()), stack_hash);
        let cache = STACK_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock()
            && let Some(weak) = guard.get(&cache_key)
            && let Some(hit) = weak.upgrade()
            && hit.layer_hashes == layer_hashes
        {
            return Ok(hit);
        }

        if let Ok(mapped_tree) = try_open_cached_fstack(layers_dir, layer_hashes, stack_hash) {
            if let Ok(mut guard) = cache.lock() {
                guard.insert(cache_key, Arc::downgrade(&mapped_tree));
            }
            return Ok(mapped_tree);
        }

        let mut loaded = Vec::with_capacity(layer_hashes.len());
        for &h in layer_hashes {
            let p = layer_path_in_dir(layers_dir, &h);
            loaded.push(load_layer_file(&p, Some(h))?);
        }
        Self::from_layers_inner(loaded, Some(layers_dir))
    }

    #[inline]
    fn children_slice(&self) -> &[u8] {
        &self.stack_backing.as_slice()[self.children_off..self.xattrs_off]
    }

    #[inline]
    fn xattrs_slice(&self) -> &[u8] {
        &self.stack_backing.as_slice()[self.xattrs_off..self.blob_off]
    }

    #[inline]
    fn blob_slice(&self) -> &[u8] {
        &self.stack_backing.as_slice()[self.blob_off..self.blob_off + self.blob_len]
    }

    /// Returns `true` if any inode in this stacked rootfs carries POSIX xattrs.
    #[inline]
    pub fn has_any_xattrs(&self) -> bool {
        self.has_any_xattrs
    }

    /// O(1) zero-copy inode lookup by FUSE `nodeid`.
    #[inline]
    pub fn get_ino(&self, ino: u64) -> Option<RootfsNodeRef<'_>> {
        let idx = usize::try_from(ino.checked_sub(FUSE_ROOTFS_ID)?).ok()?;
        if idx >= self.node_count {
            return None;
        }
        let start = self.nodes_off + idx * STACK_NODE_REC_LEN;
        let rec = &self.stack_backing.as_slice()[start..start + STACK_NODE_REC_LEN];
        Some(RootfsNodeRef {
            tree: self,
            rec,
            ino: rd_u64(rec, 0),
            uid: rd_u32(rec, 88),
            gid: rd_u32(rec, 92),
            mode: rd_u32(rec, 96),
            nlink: rd_u32(rec, 100),
            kind_tag: rec[134],
        })
    }

    /// Lookup by normalized relative path (`""` for rootfs `/`).
    pub fn get_path(&self, rel_path: &str) -> Option<RootfsNodeRef<'_>> {
        let mut cur = self.get_ino(FUSE_ROOTFS_ID)?;
        if rel_path.is_empty() {
            return Some(cur);
        }
        for comp in rel_path.split('/') {
            if comp.is_empty() {
                continue;
            }
            let child_ino = cur.lookup_child(comp)?;
            cur = self.get_ino(child_ino)?;
        }
        Some(cur)
    }

    /// Zero-copy read-only byte slice for a regular file inode.
    #[inline]
    pub fn file_bytes(&self, inode: RootfsNodeRef<'_>) -> Option<&[u8]> {
        if !inode.is_file() {
            return None;
        }
        let len = usize::try_from(inode.size()).ok()?;
        let off = usize::try_from(inode.data_offset()).ok()?;
        self.layers.get(inode.layer_idx())?.payload_slice(off, len)
    }

    /// Number of allocated inodes in the merged tree.
    pub fn inode_count(&self) -> usize {
        self.node_count
    }
}

fn split_parent_name(rel_path: &str) -> (&str, &str) {
    match rel_path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", rel_path),
    }
}

fn alloc_inode(inodes: &mut Vec<RootfsInode>, inode: RootfsInode) -> u64 {
    let ino = FUSE_ROOTFS_ID + inodes.len() as u64;
    let mut node = inode;
    node.ino = ino;
    inodes.push(node);
    ino
}

fn ensure_parent_dir(
    inodes: &mut Vec<RootfsInode>,
    path_to_ino: &mut BTreeMap<String, u64>,
    dir_path: &str,
) -> u64 {
    if dir_path.is_empty() {
        return FUSE_ROOTFS_ID;
    }
    if let Some(&ino) = path_to_ino.get(dir_path) {
        let idx = (ino - FUSE_ROOTFS_ID) as usize;
        if matches!(inodes[idx].kind, RootfsInodeKind::Dir { .. }) {
            return ino;
        }
        // Replacing a non-directory ancestor with an implicit directory.
        remove_subtree_paths(inodes, path_to_ino, dir_path);
    }
    let (grandparent, name) = split_parent_name(dir_path);
    let gp_ino = ensure_parent_dir(inodes, path_to_ino, grandparent);
    let new_ino = alloc_inode(
        inodes,
        RootfsInode {
            ino: 0,
            primary_path: dir_path.to_string(),
            uid: 0,
            gid: 0,
            mode: 0o755,
            nlink: 2,
            xattrs: Vec::new(),
            kind: RootfsInodeKind::Dir {
                children: BTreeMap::new(),
            },
        },
    );
    bind_child(inodes, gp_ino, name, new_ino, true);
    path_to_ino.insert(dir_path.to_string(), new_ino);
    new_ino
}

fn bind_child(
    inodes: &mut [RootfsInode],
    parent_ino: u64,
    name: &str,
    child_ino: u64,
    child_is_dir: bool,
) {
    let p_idx = (parent_ino - FUSE_ROOTFS_ID) as usize;
    if let RootfsInodeKind::Dir { ref mut children } = inodes[p_idx].kind {
        let prev = children.insert(name.to_string(), child_ino);
        if prev.is_none() && child_is_dir {
            inodes[p_idx].nlink = inodes[p_idx].nlink.saturating_add(1);
        }
    }
}

fn remove_subtree_paths(
    inodes: &mut [RootfsInode],
    path_to_ino: &mut BTreeMap<String, u64>,
    rel_path: &str,
) {
    let Some(old_ino) = path_to_ino.remove(rel_path) else {
        return;
    };
    let (parent_path, name) = split_parent_name(rel_path);
    let old_idx = (old_ino - FUSE_ROOTFS_ID) as usize;
    let was_dir = matches!(inodes[old_idx].kind, RootfsInodeKind::Dir { .. });
    if let Some(&parent_ino) = path_to_ino.get(parent_path) {
        let p_idx = (parent_ino - FUSE_ROOTFS_ID) as usize;
        if let RootfsInodeKind::Dir { ref mut children } = inodes[p_idx].kind
            && children.remove(name).is_some()
            && was_dir
        {
            inodes[p_idx].nlink = inodes[p_idx].nlink.saturating_sub(1).max(2);
        }
    }
    inodes[old_idx].nlink = inodes[old_idx].nlink.saturating_sub(1);
    if was_dir {
        clear_dir_descendants(inodes, path_to_ino, rel_path, old_ino);
    }
}

fn clear_dir_descendants(
    inodes: &mut [RootfsInode],
    path_to_ino: &mut BTreeMap<String, u64>,
    dir_path: &str,
    dir_ino: u64,
) {
    let idx = (dir_ino - FUSE_ROOTFS_ID) as usize;
    let child_pairs: Vec<(String, u64)> = match &mut inodes[idx].kind {
        RootfsInodeKind::Dir { children } => std::mem::take(children).into_iter().collect(),
        _ => return,
    };
    inodes[idx].nlink = 2;
    for (child_name, child_ino) in child_pairs {
        let child_path = if dir_path.is_empty() {
            child_name
        } else {
            format!("{dir_path}/{child_name}")
        };
        path_to_ino.remove(&child_path);
        let c_idx = (child_ino - FUSE_ROOTFS_ID) as usize;
        inodes[c_idx].nlink = inodes[c_idx].nlink.saturating_sub(1);
        if matches!(inodes[c_idx].kind, RootfsInodeKind::Dir { .. }) {
            clear_dir_descendants(inodes, path_to_ino, &child_path, child_ino);
        }
    }
}

fn apply_layer_entry(
    inodes: &mut Vec<RootfsInode>,
    path_to_ino: &mut BTreeMap<String, u64>,
    layer_idx: usize,
    entry: &OciLayerEntry,
) -> Result<()> {
    match &entry.kind {
        OciLayerEntryKind::Whiteout => {
            if !entry.path.is_empty() {
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            Ok(())
        }
        OciLayerEntryKind::OpaqueDir => {
            let dir_ino = ensure_parent_dir(inodes, path_to_ino, &entry.path);
            clear_dir_descendants(inodes, path_to_ino, &entry.path, dir_ino);
            Ok(())
        }
        OciLayerEntryKind::Dir => {
            if entry.path.is_empty() {
                let root = &mut inodes[0];
                root.uid = entry.uid;
                root.gid = entry.gid;
                root.mode = entry.mode;
                root.xattrs = entry.xattrs.clone();
                return Ok(());
            }
            if let Some(&existing_ino) = path_to_ino.get(&entry.path) {
                let idx = (existing_ino - FUSE_ROOTFS_ID) as usize;
                if matches!(inodes[idx].kind, RootfsInodeKind::Dir { .. }) {
                    // Preserve lower-layer children while updating directory metadata.
                    inodes[idx].uid = entry.uid;
                    inodes[idx].gid = entry.gid;
                    inodes[idx].mode = entry.mode;
                    inodes[idx].xattrs = entry.xattrs.clone();
                    return Ok(());
                }
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            let (parent_path, name) = split_parent_name(&entry.path);
            let parent_ino = ensure_parent_dir(inodes, path_to_ino, parent_path);
            let new_ino = alloc_inode(
                inodes,
                RootfsInode {
                    ino: 0,
                    primary_path: entry.path.clone(),
                    uid: entry.uid,
                    gid: entry.gid,
                    mode: entry.mode,
                    nlink: 2,
                    xattrs: entry.xattrs.clone(),
                    kind: RootfsInodeKind::Dir {
                        children: BTreeMap::new(),
                    },
                },
            );
            bind_child(inodes, parent_ino, name, new_ino, true);
            path_to_ino.insert(entry.path.clone(), new_ino);
            Ok(())
        }
        OciLayerEntryKind::Hardlink { target } => {
            let Some(&target_ino) = path_to_ino.get(target.as_str()) else {
                // Tarballs occasionally reference a hardlink target that was
                // stripped or missing; fail closed so invalid layers never hide bugs.
                bail!(
                    "OCI layer hardlink {:?} references nonexistent target {:?}",
                    entry.path,
                    target
                );
            };
            let t_idx = (target_ino - FUSE_ROOTFS_ID) as usize;
            if matches!(inodes[t_idx].kind, RootfsInodeKind::Dir { .. }) {
                bail!(
                    "OCI layer hardlink {:?} cannot target directory {:?}",
                    entry.path,
                    target
                );
            }
            if path_to_ino.contains_key(&entry.path) {
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            let (parent_path, name) = split_parent_name(&entry.path);
            let parent_ino = ensure_parent_dir(inodes, path_to_ino, parent_path);
            inodes[t_idx].nlink = inodes[t_idx].nlink.saturating_add(1);
            bind_child(inodes, parent_ino, name, target_ino, false);
            path_to_ino.insert(entry.path.clone(), target_ino);
            Ok(())
        }
        OciLayerEntryKind::File {
            size,
            content_hash,
            data_offset,
        } => {
            if path_to_ino.contains_key(&entry.path) {
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            let (parent_path, name) = split_parent_name(&entry.path);
            let parent_ino = ensure_parent_dir(inodes, path_to_ino, parent_path);
            let data_offset_u = usize::try_from(*data_offset)
                .context("OCI layer file data_offset exceeds usize")?;
            let new_ino = alloc_inode(
                inodes,
                RootfsInode {
                    ino: 0,
                    primary_path: entry.path.clone(),
                    uid: entry.uid,
                    gid: entry.gid,
                    mode: entry.mode,
                    nlink: 1,
                    xattrs: entry.xattrs.clone(),
                    kind: RootfsInodeKind::File {
                        layer_idx,
                        data_offset: data_offset_u,
                        size: *size,
                        content_hash: *content_hash,
                    },
                },
            );
            bind_child(inodes, parent_ino, name, new_ino, false);
            path_to_ino.insert(entry.path.clone(), new_ino);
            Ok(())
        }
        OciLayerEntryKind::Symlink { target } => {
            if path_to_ino.contains_key(&entry.path) {
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            let (parent_path, name) = split_parent_name(&entry.path);
            let parent_ino = ensure_parent_dir(inodes, path_to_ino, parent_path);
            let new_ino = alloc_inode(
                inodes,
                RootfsInode {
                    ino: 0,
                    primary_path: entry.path.clone(),
                    uid: entry.uid,
                    gid: entry.gid,
                    mode: entry.mode,
                    nlink: 1,
                    xattrs: entry.xattrs.clone(),
                    kind: RootfsInodeKind::Symlink {
                        target: target.clone(),
                    },
                },
            );
            bind_child(inodes, parent_ino, name, new_ino, false);
            path_to_ino.insert(entry.path.clone(), new_ino);
            Ok(())
        }
        OciLayerEntryKind::Fifo => {
            if path_to_ino.contains_key(&entry.path) {
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            let (parent_path, name) = split_parent_name(&entry.path);
            let parent_ino = ensure_parent_dir(inodes, path_to_ino, parent_path);
            let new_ino = alloc_inode(
                inodes,
                RootfsInode {
                    ino: 0,
                    primary_path: entry.path.clone(),
                    uid: entry.uid,
                    gid: entry.gid,
                    mode: entry.mode,
                    nlink: 1,
                    xattrs: entry.xattrs.clone(),
                    kind: RootfsInodeKind::Fifo,
                },
            );
            bind_child(inodes, parent_ino, name, new_ino, false);
            path_to_ino.insert(entry.path.clone(), new_ino);
            Ok(())
        }
        OciLayerEntryKind::CharDev { rdev } => {
            if path_to_ino.contains_key(&entry.path) {
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            let (parent_path, name) = split_parent_name(&entry.path);
            let parent_ino = ensure_parent_dir(inodes, path_to_ino, parent_path);
            let new_ino = alloc_inode(
                inodes,
                RootfsInode {
                    ino: 0,
                    primary_path: entry.path.clone(),
                    uid: entry.uid,
                    gid: entry.gid,
                    mode: entry.mode,
                    nlink: 1,
                    xattrs: entry.xattrs.clone(),
                    kind: RootfsInodeKind::CharDev { rdev: *rdev },
                },
            );
            bind_child(inodes, parent_ino, name, new_ino, false);
            path_to_ino.insert(entry.path.clone(), new_ino);
            Ok(())
        }
        OciLayerEntryKind::BlockDev { rdev } => {
            if path_to_ino.contains_key(&entry.path) {
                remove_subtree_paths(inodes, path_to_ino, &entry.path);
            }
            let (parent_path, name) = split_parent_name(&entry.path);
            let parent_ino = ensure_parent_dir(inodes, path_to_ino, parent_path);
            let new_ino = alloc_inode(
                inodes,
                RootfsInode {
                    ino: 0,
                    primary_path: entry.path.clone(),
                    uid: entry.uid,
                    gid: entry.gid,
                    mode: entry.mode,
                    nlink: 1,
                    xattrs: entry.xattrs.clone(),
                    kind: RootfsInodeKind::BlockDev { rdev: *rdev },
                },
            );
            bind_child(inodes, parent_ino, name, new_ino, false);
            path_to_ino.insert(entry.path.clone(), new_ino);
            Ok(())
        }
    }
}

/// Deterministic FUSE observation recorded on `/rootfs` for sound snapshot
/// reuse across Docker image rebuilds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RootfsObservedPath {
    Missing,
    DirLookup {
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
        xattrs_hash: Option<[u8; 32]>,
    },
    DirListed {
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
        xattrs_hash: Option<[u8; 32]>,
        /// Sorted child name -> `(d_type, child_ino)` so `READDIRPLUS` results
        /// stay 100% consistent across hot-swapped OCI layer stacks.
        children: BTreeMap<String, (u8, u64)>,
    },
    File {
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
        nlink: u32,
        size: u64,
        content_hash: [u8; 32],
        xattrs_hash: Option<[u8; 32]>,
    },
    Symlink {
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
        target: Vec<u8>,
        xattrs_hash: Option<[u8; 32]>,
    },
    Special {
        ino: u64,
        uid: u32,
        gid: u32,
        mode: u32,
        dt_type: u8,
        rdev: u32,
        xattrs_hash: Option<[u8; 32]>,
    },
}

/// Exact deterministic FUSE read set observed on `/rootfs` from boot up to
/// a snapshot or run completion.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsReadSet {
    pub entries: BTreeMap<String, RootfsObservedPath>,
}

impl RootfsReadSet {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Monotonically records an observation (`DirListed` subsumes `DirLookup`).
    pub fn record(&mut self, path: String, obs: RootfsObservedPath) {
        if matches!(obs, RootfsObservedPath::DirLookup { .. })
            && matches!(
                self.entries.get(&path),
                Some(RootfsObservedPath::DirListed { .. })
            )
        {
            return;
        }
        self.entries.insert(path, obs);
    }

    pub fn merge_from(&mut self, other: &RootfsReadSet) {
        for (path, obs) in &other.entries {
            self.record(path.clone(), obs.clone());
        }
    }

    /// Returns `true` iff `tree` satisfies every observation in this read set.
    pub fn matches(&self, tree: &StackedRootfsTree) -> bool {
        self.first_mismatch(tree).is_none()
    }

    /// Returns the first observation in this read set that `tree` violates,
    /// with the exact `(path, op, detail)` for cache-miss explanations.
    pub fn first_mismatch(&self, tree: &StackedRootfsTree) -> Option<FuseReadSetMismatch> {
        for (path, obs) in &self.entries {
            let cur = tree.get_path(path);
            match (obs, cur) {
                (RootfsObservedPath::Missing, None) => {}
                (RootfsObservedPath::Missing, Some(_)) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "missing".into(),
                        detail: "path was previously absent in OCI rootfs and now exists".into(),
                    });
                }
                (
                    RootfsObservedPath::DirLookup {
                        ino,
                        uid,
                        gid,
                        mode,
                        xattrs_hash,
                    },
                    Some(cur_node),
                ) => {
                    if !cur_node.is_dir() {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "dir_lookup".into(),
                            detail: "OCI rootfs directory entry changed type".into(),
                        });
                    }
                    if cur_node.ino != *ino
                        || cur_node.uid != *uid
                        || cur_node.gid != *gid
                        || cur_node.mode != *mode
                        || cur_node.xattrs_hash() != *xattrs_hash
                    {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "dir_lookup".into(),
                            detail: "OCI rootfs directory metadata or inode changed".into(),
                        });
                    }
                }
                (
                    RootfsObservedPath::DirListed {
                        ino,
                        uid,
                        gid,
                        mode,
                        xattrs_hash,
                        children,
                    },
                    Some(cur_node),
                ) => {
                    if !cur_node.is_dir() {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "dir_listed".into(),
                            detail: "OCI rootfs directory changed type".into(),
                        });
                    }
                    if cur_node.ino != *ino
                        || cur_node.uid != *uid
                        || cur_node.gid != *gid
                        || cur_node.mode != *mode
                        || cur_node.xattrs_hash() != *xattrs_hash
                    {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "dir_listed".into(),
                            detail: "OCI rootfs directory metadata or inode changed".into(),
                        });
                    }
                    for (name, &(dt, c_ino)) in children {
                        let Some(cur_c_ino) = cur_node.lookup_child(name) else {
                            return Some(FuseReadSetMismatch {
                                path: path.clone(),
                                op: "dir_listed".into(),
                                detail: format!("OCI rootfs directory entry {name:?} removed"),
                            });
                        };
                        let Some(cur_child) = tree.get_ino(cur_c_ino) else {
                            return Some(FuseReadSetMismatch {
                                path: path.clone(),
                                op: "dir_listed".into(),
                                detail: format!("OCI rootfs directory entry {name:?} missing inode"),
                            });
                        };
                        if cur_child.dt_type() != dt || cur_c_ino != c_ino {
                            return Some(FuseReadSetMismatch {
                                path: path.clone(),
                                op: "dir_listed".into(),
                                detail: format!("OCI rootfs directory entry {name:?} changed"),
                            });
                        }
                    }
                    if cur_node.children_len() != children.len() {
                        for (name, _, _) in cur_node.children_iter() {
                            if !children.contains_key(name) {
                                return Some(FuseReadSetMismatch {
                                    path: path.clone(),
                                    op: "dir_listed".into(),
                                    detail: format!("OCI rootfs directory entry {name:?} added"),
                                });
                            }
                        }
                    }
                }
                (
                    RootfsObservedPath::File {
                        ino,
                        uid,
                        gid,
                        mode,
                        nlink,
                        size,
                        content_hash,
                        xattrs_hash,
                    },
                    Some(cur_node),
                ) => {
                    if !cur_node.is_file() {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "file".into(),
                            detail: "OCI rootfs file changed type".into(),
                        });
                    }
                    let cur_size = cur_node.size();
                    let cur_hash = cur_node.content_hash();
                    if cur_hash != *content_hash || cur_size != *size {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "file".into(),
                            detail: format!(
                                "OCI rootfs file content changed (size {size} -> {cur_size} bytes)"
                            ),
                        });
                    }
                    if cur_node.ino != *ino
                        || cur_node.uid != *uid
                        || cur_node.gid != *gid
                        || cur_node.mode != *mode
                        || cur_node.nlink != *nlink
                        || cur_node.xattrs_hash() != *xattrs_hash
                    {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "file".into(),
                            detail: "OCI rootfs file metadata or inode changed".into(),
                        });
                    }
                }
                (
                    RootfsObservedPath::Symlink {
                        ino,
                        uid,
                        gid,
                        mode,
                        target,
                        xattrs_hash,
                    },
                    Some(cur_node),
                ) => {
                    let Some(cur_target) = cur_node.symlink_target() else {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "symlink".into(),
                            detail: "OCI rootfs symlink changed type".into(),
                        });
                    };
                    if cur_target != target.as_slice()
                        || cur_node.ino != *ino
                        || cur_node.uid != *uid
                        || cur_node.gid != *gid
                        || cur_node.mode != *mode
                        || cur_node.xattrs_hash() != *xattrs_hash
                    {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "symlink".into(),
                            detail: "OCI rootfs symlink target or metadata changed".into(),
                        });
                    }
                }
                (
                    RootfsObservedPath::Special {
                        ino,
                        uid,
                        gid,
                        mode,
                        dt_type,
                        rdev,
                        xattrs_hash,
                    },
                    Some(cur_node),
                ) => {
                    if cur_node.dt_type() != *dt_type
                        || cur_node.rdev() != *rdev
                        || cur_node.ino != *ino
                        || cur_node.uid != *uid
                        || cur_node.gid != *gid
                        || cur_node.mode != *mode
                        || cur_node.xattrs_hash() != *xattrs_hash
                    {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "special".into(),
                            detail: "OCI rootfs special entry changed".into(),
                        });
                    }
                }
                (_, None) => {
                    let op = match obs {
                        RootfsObservedPath::Missing => "missing",
                        RootfsObservedPath::DirLookup { .. } => "dir_lookup",
                        RootfsObservedPath::DirListed { .. } => "dir_listed",
                        RootfsObservedPath::File { .. } => "file",
                        RootfsObservedPath::Symlink { .. } => "symlink",
                        RootfsObservedPath::Special { .. } => "special",
                    };
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: op.into(),
                        detail: "OCI rootfs path was removed".into(),
                    });
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_layer(entries: Vec<OciLayerEntry>, payload: Vec<u8>) -> Arc<LoadedOciLayer> {
        let (bytes, hash) = encode_layer_bytes(&OciLayerManifest { entries }, &payload).unwrap();
        decode_layer_bytes(bytes, Some(hash)).unwrap()
    }

    #[test]
    fn stacked_layers_apply_whiteouts_opaque_dirs_hardlinks_and_posix_metadata() {
        let mut p1 = Vec::new();
        let sh_bytes = b"#!/bin/sh\necho hi\n";
        let sh_off = p1.len() as u64;
        p1.extend_from_slice(sh_bytes);
        let old_bytes = b"old-config\n";
        let old_off = p1.len() as u64;
        p1.extend_from_slice(old_bytes);

        let layer1 = mk_layer(
            vec![
                OciLayerEntry {
                    path: "bin".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    kind: OciLayerEntryKind::Dir,
                    xattrs: Vec::new(),
                },
                OciLayerEntry {
                    path: "bin/busybox".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o4755, // setuid
                    kind: OciLayerEntryKind::File {
                        size: sh_bytes.len() as u64,
                        content_hash: *blake3::hash(sh_bytes).as_bytes(),
                        data_offset: sh_off,
                    },
                    xattrs: vec![(b"security.capability".to_vec(), vec![1, 2, 3, 4])],
                },
                OciLayerEntry {
                    path: "bin/sh".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    kind: OciLayerEntryKind::Hardlink {
                        target: "bin/busybox".into(),
                    },
                    xattrs: Vec::new(),
                },
                OciLayerEntry {
                    path: "etc/old.conf".into(),
                    uid: 1000,
                    gid: 1000,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: old_bytes.len() as u64,
                        content_hash: *blake3::hash(old_bytes).as_bytes(),
                        data_offset: old_off,
                    },
                    xattrs: Vec::new(),
                },
                OciLayerEntry {
                    path: "var/cache/stale.txt".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: old_bytes.len() as u64,
                        content_hash: *blake3::hash(old_bytes).as_bytes(),
                        data_offset: old_off,
                    },
                    xattrs: Vec::new(),
                },
            ],
            p1,
        );

        let mut p2 = Vec::new();
        let fresh_bytes = b"fresh\n";
        p2.extend_from_slice(fresh_bytes);
        let layer2 = mk_layer(
            vec![
                OciLayerEntry {
                    path: "etc/old.conf".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0,
                    kind: OciLayerEntryKind::Whiteout,
                    xattrs: Vec::new(),
                },
                OciLayerEntry {
                    path: "var/cache".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    kind: OciLayerEntryKind::OpaqueDir,
                    xattrs: Vec::new(),
                },
                OciLayerEntry {
                    path: "var/cache/new.txt".into(),
                    uid: 1001,
                    gid: 65533,
                    mode: 0o1644, // sticky
                    kind: OciLayerEntryKind::File {
                        size: fresh_bytes.len() as u64,
                        content_hash: *blake3::hash(fresh_bytes).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                },
            ],
            p2,
        );

        let tree = StackedRootfsTree::from_layers(vec![Arc::clone(&layer1), Arc::clone(&layer2)])
            .expect("merge layers");

        // Hardlinks share the exact same inode ID, nlink == 2, setuid mode, and xattrs.
        let bb = tree.get_path("bin/busybox").expect("busybox");
        let sh = tree.get_path("bin/sh").expect("sh");
        assert_eq!(bb.ino, sh.ino);
        assert_eq!(bb.nlink, 2);
        assert_eq!(bb.mode, 0o4755);
        assert_eq!(
            bb.get_xattr(b"security.capability"),
            Some([1u8, 2, 3, 4].as_slice())
        );
        assert_eq!(tree.file_bytes(sh), Some(sh_bytes.as_slice()));

        // Whiteout removed etc/old.conf; opaque dir cleared stale.txt and kept new.txt.
        assert!(tree.get_path("etc/old.conf").is_none());
        assert!(tree.get_path("var/cache/stale.txt").is_none());
        let new_f = tree.get_path("var/cache/new.txt").expect("new.txt");
        assert_eq!(new_f.uid, 1001);
        assert_eq!(new_f.gid, 65533);
        assert_eq!(new_f.mode, 0o1644);
        assert_eq!(tree.file_bytes(new_f), Some(fresh_bytes.as_slice()));

        // Rebuilding ONLY top layer2 leaves layer1's `bin/sh` inode & hash identical,
        // so a RootfsReadSet that only touched `bin/sh` still matches!
        let mut rs = RootfsReadSet::default();
        assert!(sh.is_file());
        rs.record(
            "bin/sh".into(),
            RootfsObservedPath::File {
                ino: sh.ino,
                uid: sh.uid,
                gid: sh.gid,
                mode: sh.mode,
                nlink: sh.nlink,
                size: sh.size(),
                content_hash: sh.content_hash(),
                xattrs_hash: sh.xattrs_hash(),
            },
        );
        let layer2_rebuilt = mk_layer(
            vec![OciLayerEntry {
                path: "app/index.js".into(),
                uid: 0,
                gid: 0,
                mode: 0o644,
                kind: OciLayerEntryKind::File {
                    size: 5,
                    content_hash: *blake3::hash(b"hello").as_bytes(),
                    data_offset: 0,
                },
                xattrs: Vec::new(),
            }],
            b"hello".to_vec(),
        );
        let tree_rebuilt = StackedRootfsTree::from_layers(vec![layer1, layer2_rebuilt]).unwrap();
        assert!(
            rs.matches(&tree_rebuilt),
            "rebuilding top layer must keep untouched base-layer read set valid"
        );
    }

    #[test]
    fn layer_decoder_rejects_corrupt_truncated_and_trailing_bytes() {
        let payload = b"abc".to_vec();
        let manifest = OciLayerManifest {
            entries: vec![OciLayerEntry {
                path: "a.txt".into(),
                uid: 0,
                gid: 0,
                mode: 0o644,
                kind: OciLayerEntryKind::File {
                    size: 3,
                    content_hash: *blake3::hash(&payload).as_bytes(),
                    data_offset: 0,
                },
                xattrs: Vec::new(),
            }],
        };
        let (bytes, hash) = encode_layer_bytes(&manifest, &payload).unwrap();
        assert!(decode_layer_bytes(bytes.clone(), Some(hash)).is_ok());

        // Truncated
        assert!(decode_layer_bytes(bytes[..bytes.len() - 1].to_vec(), None).is_err());
        // Trailing byte
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_layer_bytes(trailing, None).is_err());
        // 1-byte corruption in payload
        let mut flipped = bytes;
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(decode_layer_bytes(flipped, None).is_err());
    }

    #[test]
    fn fstack_disk_cache_roundtrip_and_corrupt_fstack_rebuilds() {
        let tmp = std::env::temp_dir().join(format!(
            "falsim-fstack-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let p1 = b"hello-layer1";
        let (b1, h1) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "etc/hello".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: p1.len() as u64,
                        content_hash: *blake3::hash(p1).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            p1,
        )
        .unwrap();
        let p2 = b"hello-layer2";
        let (b2, h2) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "app/index.js".into(),
                    uid: 1000,
                    gid: 1000,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: p2.len() as u64,
                        content_hash: *blake3::hash(p2).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            p2,
        )
        .unwrap();
        std::fs::write(layer_path_in_dir(&tmp, &h1), &b1).unwrap();
        std::fs::write(layer_path_in_dir(&tmp, &h2), &b2).unwrap();

        let stack_hash = compute_rootfs_stack_hash(&[h1, h2]);
        let fstack_path = stack_cache_path(&tmp, &stack_hash);
        assert!(!fstack_path.exists());

        // First load builds and publishes `.stacks/<stack_hash>.fstack`.
        {
            let tree1 = StackedRootfsTree::load_from_dir(&tmp, &[h1, h2]).unwrap();
            assert!(!tree1.has_any_xattrs());
            assert_eq!(
                tree1.file_bytes(tree1.get_path("etc/hello").unwrap()),
                Some(p1.as_slice())
            );
            assert_eq!(
                tree1.file_bytes(tree1.get_path("app/index.js").unwrap()),
                Some(p2.as_slice())
            );
        }
        assert!(fstack_path.exists());
        assert_eq!(read_fstack_layer_hashes(&fstack_path).unwrap(), vec![h1, h2]);

        // Second load (after weak cache entry dropped) opens mmap `.fstack` directly.
        let tree2 = try_open_cached_fstack(&tmp, &[h1, h2], stack_hash).unwrap();
        assert_eq!(
            tree2.file_bytes(tree2.get_path("etc/hello").unwrap()),
            Some(p1.as_slice())
        );
        assert_eq!(
            tree2.file_bytes(tree2.get_path("app/index.js").unwrap()),
            Some(p2.as_slice())
        );
        drop(tree2);

        // Corrupt `.fstack` (1-byte flip): `try_open_cached_fstack` rejects fail-closed,
        // and `load_from_dir` transparently rebuilds a valid `.fstack`.
        let mut bad = std::fs::read(&fstack_path).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        std::fs::write(&fstack_path, &bad).unwrap();
        assert!(try_open_cached_fstack(&tmp, &[h1, h2], stack_hash).is_err());

        let tree3 = StackedRootfsTree::load_from_dir(&tmp, &[h1, h2]).unwrap();
        assert_eq!(
            tree3.file_bytes(tree3.get_path("app/index.js").unwrap()),
            Some(p2.as_slice())
        );
        drop(tree3);
        // Rebuilt `.fstack` now opens cleanly again.
        assert!(try_open_cached_fstack(&tmp, &[h1, h2], stack_hash).is_ok());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
