//! VirtIO-MMIO v2 `virtio-fs` device with DAX for the coverage region.
//!
//! Exposes a single read-write file (`cov`, inode `2`) in the root directory
//! (`/`, inode `1`) backed by the node's [`CoverageInfo`] RAM region. Mounting
//! the `falsim` tag with `mount -t virtiofs -o dax` maps the DAX shared-memory
//! window directly into guest userspace so probes, BUGGIFY sites, and sanitizer
//! coverage counters write straight to guest RAM with zero VM exits.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::memory::Mapping;
use crate::oci_layer::{
    FUSE_ROOTFS_ID, RootfsObservedPath, RootfsReadSet, StackedRootfsTree,
};
use crate::virtio_mmio::{
    INT_VRING, REG_CONFIG_BASE, REG_CONFIG_GENERATION, REG_DEVICE_FEATURES,
    REG_DEVICE_FEATURES_SEL, REG_DEVICE_ID, REG_DRIVER_FEATURES, REG_DRIVER_FEATURES_SEL,
    REG_INTERRUPT_ACK, REG_INTERRUPT_STATUS, REG_MAGIC, REG_QUEUE_DESC_HIGH, REG_QUEUE_DESC_LOW,
    REG_QUEUE_DEVICE_HIGH, REG_QUEUE_DEVICE_LOW, REG_QUEUE_DRIVER_HIGH, REG_QUEUE_DRIVER_LOW,
    REG_QUEUE_NOTIFY, REG_QUEUE_NUM, REG_QUEUE_NUM_MAX, REG_QUEUE_READY, REG_QUEUE_SEL,
    REG_SHM_BASE_HIGH, REG_SHM_BASE_LOW, REG_SHM_LEN_HIGH, REG_SHM_LEN_LOW, REG_SHM_SEL,
    REG_STATUS, REG_VENDOR_ID, REG_VERSION, VIRTIO_F_VERSION_1_HIGH, VIRTIO_MMIO_MAGIC,
    VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_ID, VringState, push_used, read_avail_head, read_avail_idx,
    read_chain_readable, set_high, set_low, walk_chain, write_chain_prefix,
};

/// VirtIO device ID for `virtio-fs`.
const VIRTIO_ID_FS: u32 = 26;

/// Maximum queue depth advertised per virtqueue.
const QUEUE_NUM_MAX: u32 = 64;

/// Maximum readable bytes in a single FUSE request descriptor chain.
const MAX_FUSE_REQ_BYTES: usize = 64 * 1024;
/// Maximum payload bytes returned by a single `FUSE_READ` / `FUSE_READDIR` / `FUSE_READDIRPLUS`.
const MAX_FUSE_READ_BYTES: usize = 1024 * 1024;
/// Maximum pages per FUSE request advertised in `FUSE_INIT` (256 * 4 KiB = 1 MiB).
const MAX_FUSE_PAGES: u16 = 256;
/// Maximum descriptors processed per queue kick.
const MAX_KICK_REQS: usize = 256;
/// Maximum simultaneously open file handles (shared across `/cov` and `/files`).
const MAX_OPEN_FHS: usize = 1024;
/// Maximum active non-identity DAX remapping entries.
const MAX_DAX_MAPPINGS: usize = 64;

/// `VIRTIO_FS_SHMCAP_ID_CACHE` (DAX window region ID).
const SHM_ID_CACHE: u32 = 0;

const REG_CONFIG_LEN: u16 = 44; // tag[36] + num_request_queues(u32) + notify_buf_size(u32)

// FUSE protocol constants (`include/uapi/linux/fuse.h`).
const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 41;
const FUSE_ROOT_ID: u64 = 1;
const FUSE_COV_ID: u64 = 2;
/// Fixed inode ID for the read-only `/files` directory under `/`.
pub const FUSE_FILES_ID: u64 = 3;
/// Base inode ID for path-derived entries under `/files/...` (`[1 << 52, 1 << 53)`),
/// keeping `/files` inodes strictly disjoint from sequential `/rootfs` inodes
/// (`4 .. 1 << 52`) while staying inside IEEE-754 safe integer range.
pub const FUSE_FILES_INO_BASE: u64 = 1u64 << 52;

const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
const FUSE_READLINK: u32 = 5;
const FUSE_SYMLINK: u32 = 6;
const FUSE_MKNOD: u32 = 8;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
const FUSE_RENAME: u32 = 12;
const FUSE_LINK: u32 = 13;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_WRITE: u32 = 16;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_SETXATTR: u32 = 21;
const FUSE_GETXATTR: u32 = 22;
const FUSE_LISTXATTR: u32 = 23;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_ACCESS: u32 = 34;
const FUSE_CREATE: u32 = 35;
const FUSE_FALLOCATE: u32 = 43;
const FUSE_READDIRPLUS: u32 = 44;
const FUSE_RENAME2: u32 = 45;
const FUSE_COPY_FILE_RANGE: u32 = 47;
const FUSE_SETUPMAPPING: u32 = 48;
const FUSE_REMOVEMAPPING: u32 = 49;

/// `FUSE_ASYNC_READ` (`include/uapi/linux/fuse.h`): enables asynchronous readahead.
const FUSE_ASYNC_READ: u32 = 1 << 0;
/// `FUSE_DO_READDIRPLUS` (`include/uapi/linux/fuse.h`): enables `FUSE_READDIRPLUS`.
const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
/// `FUSE_READDIRPLUS_AUTO`: let kernel adaptively choose `READDIRPLUS` vs `READDIR`.
const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
/// `FUSE_NO_OPEN_SUPPORT`: kernel handles `-ENOSYS` on `FUSE_OPEN` by skipping
/// `OPEN`/`RELEASE` and keeping page cache (`FOPEN_KEEP_CACHE`).
const FUSE_NO_OPEN_SUPPORT: u32 = 1 << 17;
/// `FUSE_MAX_PAGES`: honors `fuse_init_out.max_pages` (up to 256 pages = 1 MiB).
const FUSE_MAX_PAGES: u32 = 1 << 22;
/// `FUSE_CACHE_SYMLINKS`: cache immutable `FUSE_READLINK` replies in kernel page cache.
const FUSE_CACHE_SYMLINKS: u32 = 1 << 23;
/// `FUSE_NO_OPENDIR_SUPPORT`: kernel handles `-ENOSYS` on `FUSE_OPENDIR` by
/// skipping `OPENDIR`/`RELEASEDIR`.
const FUSE_NO_OPENDIR_SUPPORT: u32 = 1 << 24;
/// `FUSE_INIT_EXT` (`include/uapi/linux/fuse.h`): enables `flags2` in
/// `fuse_init_in` / `fuse_init_out`.
const FUSE_INIT_EXT: u32 = 1 << 30;
/// `FUSE_HAS_INODE_DAX >> 32` (`1ULL << 33`, bit 1 of `flags2`): enables
/// per-inode DAX (`-o dax=inode` + `FUSE_ATTR_DAX`).
const FUSE_HAS_INODE_DAX_FLAGS2: u32 = 1 << 1;

/// `FUSE_ATTR_DAX` (`include/uapi/linux/fuse.h`, bit 1; bit 0 is
/// `FUSE_ATTR_SUBMOUNT`): enables per-inode DAX on `/cov` when mounted with
/// `-o dax=inode`.
const FUSE_ATTR_DAX: u32 = 1 << 1;

/// `FOPEN_KEEP_CACHE`: allow Linux page cache retention for immutable files.
const FOPEN_KEEP_CACHE: u32 = 1 << 1;
/// `FOPEN_CACHE_DIR`: allow Linux directory entry caching for immutable dirs.
const FOPEN_CACHE_DIR: u32 = 1 << 3;

const FUSE_IN_HEADER_LEN: usize = 40;
const FUSE_OUT_HEADER_LEN: usize = 16;

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

// Linux `O_*` open flags that request write/mutation (identical on x86_64 and arm64).
const LINUX_O_ACCMODE: u32 = 0o3;
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;

const ENOENT: i32 = 2;
const EBADF: i32 = 9;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const ENOSPC: i32 = 28;
const EROFS: i32 = 30;
const ERANGE: i32 = 34;
const ENOSYS: i32 = 38;
const ENODATA: i32 = 61;
const EOPNOTSUPP: i32 = 95;

/// Deterministic path-derived FUSE inode number for a normalized relative path
/// under `/files` (`""` maps to [`FUSE_FILES_ID`]; non-empty paths map into
/// `[FUSE_FILES_INO_BASE, 2 * FUSE_FILES_INO_BASE)` so they never collide with
/// sequential `/rootfs` inodes).
pub fn path_inode(rel_path: &str) -> u64 {
    if rel_path.is_empty() {
        return FUSE_FILES_ID;
    }
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-vfs-ino-v1\0");
    h.update(rel_path.as_bytes());
    let digest = h.finalize();
    let raw = u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("8 bytes"));
    FUSE_FILES_INO_BASE | (raw & (FUSE_FILES_INO_BASE - 1))
}

#[inline]
fn is_files_ino(ino: u64) -> bool {
    ino == FUSE_FILES_ID || ino >= FUSE_FILES_INO_BASE
}

#[inline]
fn is_rootfs_ino(ino: u64) -> bool {
    (FUSE_ROOTFS_ID..FUSE_FILES_INO_BASE).contains(&ino)
}

/// Entry kind stored in an immutable [`MountedFilesTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountedEntryKind {
    Dir {
        mode: u32,
        /// Sorted child name -> child inode number.
        children: BTreeMap<String, u64>,
    },
    File {
        mode: u32,
        size: u64,
        content_hash: [u8; 32],
        /// Byte offset into [`MountedFilesTree::data`].
        data_offset: u64,
    },
    Symlink {
        mode: u32,
        target: Vec<u8>,
        content_hash: [u8; 32],
    },
}

impl MountedEntryKind {
    fn dt_type(&self) -> u8 {
        match self {
            MountedEntryKind::Dir { .. } => DT_DIR,
            MountedEntryKind::File { .. } => DT_REG,
            MountedEntryKind::Symlink { .. } => DT_LNK,
        }
    }
}

/// One node in an immutable [`MountedFilesTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountedEntry {
    pub ino: u64,
    pub parent_ino: u64,
    /// Normalized relative path under `/files` (`""` for `/files` itself).
    pub path: String,
    pub kind: MountedEntryKind,
}

/// Immutable, content-addressed read-only POSIX tree served under `/files`.
#[derive(Clone, Debug)]
pub struct MountedFilesTree {
    pub bundle_hash: [u8; 32],
    pub by_ino: BTreeMap<u64, MountedEntry>,
    pub by_path: BTreeMap<String, u64>,
    pub data: Arc<[u8]>,
}

impl MountedFilesTree {
    /// Returns an empty read-only `/files` root directory.
    pub fn empty(bundle_hash: [u8; 32]) -> Self {
        let mut by_ino = BTreeMap::new();
        let mut by_path = BTreeMap::new();
        by_ino.insert(
            FUSE_FILES_ID,
            MountedEntry {
                ino: FUSE_FILES_ID,
                parent_ino: FUSE_ROOT_ID,
                path: String::new(),
                kind: MountedEntryKind::Dir {
                    mode: 0o555,
                    children: BTreeMap::new(),
                },
            },
        );
        by_path.insert(String::new(), FUSE_FILES_ID);
        Self {
            bundle_hash,
            by_ino,
            by_path,
            data: Arc::from([] as [u8; 0]),
        }
    }

    /// Looks up an entry by normalized relative path (`""` for `/files`).
    pub fn get_path(&self, rel_path: &str) -> Option<&MountedEntry> {
        let ino = self.by_path.get(rel_path)?;
        self.by_ino.get(ino)
    }

    /// Looks up an entry by FUSE inode number.
    pub fn get_ino(&self, ino: u64) -> Option<&MountedEntry> {
        self.by_ino.get(&ino)
    }

    /// Returns the raw byte slice backing a regular file entry.
    pub fn file_bytes(&self, entry: &MountedEntry) -> Option<&[u8]> {
        let MountedEntryKind::File {
            size, data_offset, ..
        } = entry.kind
        else {
            return None;
        };
        let start = usize::try_from(data_offset).ok()?;
        let len = usize::try_from(size).ok()?;
        let end = start.checked_add(len)?;
        self.data.get(start..end)
    }
}

/// Exact observation recorded by `VirtioFs` for one normalized path under
/// `/files`, enabling provably sound snapshot cache validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservedPath {
    /// Guest performed a negative `FUSE_LOOKUP` (`-ENOENT`) at this path.
    Missing,
    /// Guest traversed or `stat`-ed this directory without listing its entries.
    /// Adding or modifying untouched child files does NOT invalidate this.
    DirLookup { mode: u32 },
    /// Guest enumerated this directory via `FUSE_READDIR`, observing exact
    /// child names and file types (`DT_DIR`/`DT_REG`/`DT_LNK`).
    DirListed {
        mode: u32,
        children: BTreeMap<String, u8>,
    },
    /// Guest looked up, `stat`-ed, opened, or read this regular file.
    File {
        mode: u32,
        size: u64,
        content_hash: [u8; 32],
    },
    /// Guest looked up, `stat`-ed, or `readlink`-ed this symbolic link.
    Symlink { mode: u32, target: Vec<u8> },
}

/// Complete deterministic FUSE read set observed on `/files` from boot up to
/// a snapshot point.
///
/// Soundness invariant: every dentry (positive or negative), inode attribute,
/// directory listing, and file page cached by the guest Linux kernel under
/// `/files` crossed `VirtioFs` and is recorded here. If [`Self::matches`]
/// returns `true` for a new [`MountedFilesTree`], every cached kernel object
/// remains valid and any untouched path will fault in the new tree's bytes on
/// first access.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseReadSet {
    pub entries: BTreeMap<String, ObservedPath>,
}

/// Exact explanation of why a recorded [`FuseReadSet`] failed to match a new
/// [`MountedFilesTree`], pinpointing the first diverging `(path, op, detail)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseReadSetMismatch {
    /// Normalized path inside `/files` (`""` for `/files` root, or e.g. `"build/tests/a.spec.ts"`).
    pub path: String,
    /// FUSE observation class (`"missing"`, `"dir_lookup"`, `"dir_listed"`, `"file"`, `"symlink"`).
    pub op: String,
    /// Human-readable description of what changed.
    pub detail: String,
}

impl FuseReadSet {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Merges an observation for `path`, preserving strictly stronger
    /// `DirListed` observations over `DirLookup`.
    pub fn record(&mut self, path: String, obs: ObservedPath) {
        if matches!(obs, ObservedPath::DirLookup { .. })
            && matches!(self.entries.get(&path), Some(ObservedPath::DirListed { .. }))
        {
            return;
        }
        self.entries.insert(path, obs);
    }

    /// Merges all observations from `other` into `self` (preserving cumulative
    /// read dependencies across node crashes/reboots).
    pub fn merge_from(&mut self, other: &FuseReadSet) {
        for (path, obs) in &other.entries {
            self.record(path.clone(), obs.clone());
        }
    }

    /// Returns the first deterministic `(path, op, detail)` divergence between
    /// this recorded read set and `tree`, or `None` if every observed FUSE
    /// result is identical.
    pub fn first_mismatch(&self, tree: &MountedFilesTree) -> Option<FuseReadSetMismatch> {
        for (path, obs) in &self.entries {
            match (obs, tree.get_path(path)) {
                (ObservedPath::Missing, None) => {}
                (ObservedPath::Missing, Some(_)) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "missing".into(),
                        detail: "previously missing path now exists".into(),
                    });
                }
                (
                    ObservedPath::DirLookup { mode },
                    Some(MountedEntry {
                        kind: MountedEntryKind::Dir { mode: cur_mode, .. },
                        ..
                    }),
                ) => {
                    if cur_mode != mode {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "dir_lookup".into(),
                            detail: format!(
                                "directory mode changed ({:#o} -> {:#o})",
                                mode, cur_mode
                            ),
                        });
                    }
                }
                (ObservedPath::DirLookup { .. }, None) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "dir_lookup".into(),
                        detail: "directory was removed".into(),
                    });
                }
                (ObservedPath::DirLookup { .. }, Some(_)) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "dir_lookup".into(),
                        detail: "entry is no longer a directory".into(),
                    });
                }
                (
                    ObservedPath::DirListed { mode, children },
                    Some(MountedEntry {
                        kind:
                            MountedEntryKind::Dir {
                                mode: cur_mode,
                                children: cur_children,
                            },
                        ..
                    }),
                ) => {
                    if cur_mode != mode {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "dir_listed".into(),
                            detail: format!(
                                "directory mode changed ({:#o} -> {:#o})",
                                mode, cur_mode
                            ),
                        });
                    }
                    let mut added: Vec<&str> = cur_children
                        .keys()
                        .filter(|k| !children.contains_key(k.as_str()))
                        .map(String::as_str)
                        .collect();
                    added.sort();
                    let mut removed: Vec<&str> = children
                        .keys()
                        .filter(|k| !cur_children.contains_key(k.as_str()))
                        .map(String::as_str)
                        .collect();
                    removed.sort();
                    if !added.is_empty() || !removed.is_empty() {
                        let mut parts = Vec::new();
                        if !added.is_empty() {
                            parts.push(format!("added: {}", added.join(", ")));
                        }
                        if !removed.is_empty() {
                            parts.push(format!("removed: {}", removed.join(", ")));
                        }
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "dir_listed".into(),
                            detail: format!("directory entries changed ({})", parts.join("; ")),
                        });
                    }
                    for (name, dt) in children {
                        let Some(&child_ino) = cur_children.get(name) else {
                            return Some(FuseReadSetMismatch {
                                path: path.clone(),
                                op: "dir_listed".into(),
                                detail: format!("directory entry {name:?} removed"),
                            });
                        };
                        let Some(child_entry) = tree.get_ino(child_ino) else {
                            return Some(FuseReadSetMismatch {
                                path: path.clone(),
                                op: "dir_listed".into(),
                                detail: format!("directory entry {name:?} inode missing"),
                            });
                        };
                        if child_entry.kind.dt_type() != *dt {
                            return Some(FuseReadSetMismatch {
                                path: path.clone(),
                                op: "dir_listed".into(),
                                detail: format!("directory entry {name:?} file type changed"),
                            });
                        }
                    }
                }
                (ObservedPath::DirListed { .. }, None) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "dir_listed".into(),
                        detail: "listed directory was removed".into(),
                    });
                }
                (ObservedPath::DirListed { .. }, Some(_)) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "dir_listed".into(),
                        detail: "listed entry is no longer a directory".into(),
                    });
                }
                (
                    ObservedPath::File {
                        mode,
                        size,
                        content_hash,
                    },
                    Some(MountedEntry {
                        kind:
                            MountedEntryKind::File {
                                mode: cur_mode,
                                size: cur_size,
                                content_hash: cur_hash,
                                ..
                            },
                        ..
                    }),
                ) => {
                    if cur_hash != content_hash {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "file".into(),
                            detail: format!(
                                "file content changed (size {} -> {} bytes)",
                                size, cur_size
                            ),
                        });
                    }
                    if cur_size != size {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "file".into(),
                            detail: format!("file size changed ({} -> {} bytes)", size, cur_size),
                        });
                    }
                    if cur_mode != mode {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "file".into(),
                            detail: format!("file mode changed ({:#o} -> {:#o})", mode, cur_mode),
                        });
                    }
                }
                (ObservedPath::File { .. }, None) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "file".into(),
                        detail: "file was removed".into(),
                    });
                }
                (ObservedPath::File { .. }, Some(_)) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "file".into(),
                        detail: "entry is no longer a regular file".into(),
                    });
                }
                (
                    ObservedPath::Symlink { mode, target },
                    Some(MountedEntry {
                        kind:
                            MountedEntryKind::Symlink {
                                mode: cur_mode,
                                target: cur_target,
                                ..
                            },
                        ..
                    }),
                ) => {
                    if cur_target != target {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "symlink".into(),
                            detail: "symlink target changed".into(),
                        });
                    }
                    if cur_mode != mode {
                        return Some(FuseReadSetMismatch {
                            path: path.clone(),
                            op: "symlink".into(),
                            detail: format!(
                                "symlink mode changed ({:#o} -> {:#o})",
                                mode, cur_mode
                            ),
                        });
                    }
                }
                (ObservedPath::Symlink { .. }, None) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "symlink".into(),
                        detail: "symlink was removed".into(),
                    });
                }
                (ObservedPath::Symlink { .. }, Some(_)) => {
                    return Some(FuseReadSetMismatch {
                        path: path.clone(),
                        op: "symlink".into(),
                        detail: "entry is no longer a symlink".into(),
                    });
                }
            }
        }
        None
    }

    /// Returns `true` iff every path observed by the guest up to this snapshot
    /// produces the exact same FUSE result on `tree`.
    pub fn matches(&self, tree: &MountedFilesTree) -> bool {
        self.first_mismatch(tree).is_none()
    }
}

/// Open read-only file or directory handle under `/files`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRoHandle {
    pub ino: u64,
    pub is_dir: bool,
}

/// On-disk magic header for content-addressed `.fbundle` read-only file trees.
pub const BUNDLE_MAGIC: &[u8; 8] = b"FLSMBND1";
/// Current `.fbundle` wire format version.
pub const BUNDLE_VERSION: u32 = 1;
/// Filename extension for stored `.fbundle` files under `<home>/bundles/`.
pub const BUNDLE_EXT: &str = "fbundle";
/// Maximum entries permitted in a single `.fbundle`.
pub const MAX_BUNDLE_ENTRIES: usize = 250_000;

/// On-disk canonical manifest stored inside a `.fbundle` file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleManifest {
    pub entries: Vec<BundleEntry>,
}

/// One entry in a canonical `.fbundle` manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleEntry {
    pub path: String,
    pub kind: BundleEntryKind,
}

/// Entry kind stored in a `.fbundle` manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BundleEntryKind {
    Dir {
        mode: u32,
    },
    File {
        mode: u32,
        size: u64,
        content_hash: [u8; 32],
        data_offset: u64,
    },
    Symlink {
        mode: u32,
        target: Vec<u8>,
    },
}

/// Parses a 64-char hex BLAKE3 bundle hash.
pub fn parse_bundle_hash(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 || !trimmed.is_ascii() {
        bail!("invalid bundle hash {hex:?}: expected 64 ASCII hex chars");
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .with_context(|| format!("invalid hex in bundle hash {hex:?}"))?;
    }
    Ok(out)
}

/// Formats a 32-byte BLAKE3 bundle hash as lowercase hex.
pub fn format_bundle_hash(hash: &[u8; 32]) -> String {
    blake3::Hash::from_bytes(*hash).to_hex().to_string()
}

/// Returns `<bundles_dir>/<hex>.fbundle`.
pub fn bundle_path_in_dir(bundles_dir: &Path, bundle_hash: &[u8; 32]) -> PathBuf {
    bundles_dir.join(format!("{}.{BUNDLE_EXT}", format_bundle_hash(bundle_hash)))
}

fn validate_rel_bundle_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains("//")
        || rel.contains('\0')
    {
        bail!("malformed bundle relative path {rel:?}");
    }
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            bail!("malformed bundle path component {part:?} in {rel:?}");
        }
    }
    Ok(())
}

/// Single authoritative decoder/validator for `.fbundle` wire bytes, shared by
/// all three hypervisor backends, macOS HVF worker subprocesses, snapshot
/// restore, and `falsim gc`.
pub fn decode_bundle_bytes(
    bytes: &[u8],
    expected_hash: Option<[u8; 32]>,
) -> Result<Arc<MountedFilesTree>> {
    let hdr_len = BUNDLE_MAGIC.len() + 4 + 8;
    if bytes.len() < hdr_len || &bytes[..BUNDLE_MAGIC.len()] != BUNDLE_MAGIC {
        bail!("not a valid falsim file bundle (bad magic)");
    }
    let version = u32::from_le_bytes(
        bytes[BUNDLE_MAGIC.len()..BUNDLE_MAGIC.len() + 4]
            .try_into()
            .expect("4 bytes"),
    );
    if version != BUNDLE_VERSION {
        bail!("unsupported falsim file bundle version {version} (expected {BUNDLE_VERSION})");
    }
    let actual_hash = *blake3::hash(bytes).as_bytes();
    if let Some(exp) = expected_hash
        && actual_hash != exp
    {
        bail!(
            "falsim file bundle hash mismatch: expected {}, got {}",
            format_bundle_hash(&exp),
            format_bundle_hash(&actual_hash)
        );
    }

    let manifest_len = usize::try_from(u64::from_le_bytes(
        bytes[BUNDLE_MAGIC.len() + 4..hdr_len]
            .try_into()
            .expect("8 bytes"),
    ))
    .context("bundle manifest length overflows usize")?;
    let manifest_end = hdr_len
        .checked_add(manifest_len)
        .filter(|&end| end <= bytes.len())
        .context("corrupt falsim file bundle: manifest length exceeds file size")?;
    let mut cur = &bytes[hdr_len..manifest_end];
    let manifest: BundleManifest =
        bincode::deserialize_from(&mut cur).context("decoding falsim file bundle manifest")?;
    if !cur.is_empty() {
        bail!(
            "corrupt falsim file bundle manifest: {} unexpected trailing byte(s)",
            cur.len()
        );
    }
    if manifest.entries.len() > MAX_BUNDLE_ENTRIES {
        bail!(
            "falsim file bundle entry count ({}) exceeds limit ({MAX_BUNDLE_ENTRIES})",
            manifest.entries.len()
        );
    }

    let payload = &bytes[manifest_end..];
    let mut tree = MountedFilesTree::empty(actual_hash);
    let mut seen_paths = BTreeSet::new();
    let mut used_payload_end: usize = 0;

    for entry in &manifest.entries {
        validate_rel_bundle_path(&entry.path)?;
        if !seen_paths.insert(entry.path.clone()) {
            bail!("duplicate path {:?} in falsim file bundle", entry.path);
        }

        let (parent_path, child_name) = match entry.path.rsplit_once('/') {
            Some((p, n)) => (p, n),
            None => ("", entry.path.as_str()),
        };
        let Some(&parent_ino) = tree.by_path.get(parent_path) else {
            bail!(
                "falsim file bundle entry {:?} is missing parent directory {parent_path:?}",
                entry.path
            );
        };
        if !matches!(
            tree.by_ino.get(&parent_ino).map(|e| &e.kind),
            Some(MountedEntryKind::Dir { .. })
        ) {
            bail!(
                "falsim file bundle entry {:?} has non-directory parent {parent_path:?}",
                entry.path
            );
        }

        let mut ino = path_inode(&entry.path);
        while tree.by_ino.contains_key(&ino) {
            ino = ino.wrapping_add(1).max(4);
        }

        let kind = match &entry.kind {
            BundleEntryKind::Dir { mode } => MountedEntryKind::Dir {
                mode: mode & 0o777,
                children: BTreeMap::new(),
            },
            BundleEntryKind::File {
                mode,
                size,
                content_hash,
                data_offset,
            } => {
                let start = usize::try_from(*data_offset)
                    .context("bundle file data_offset overflows usize")?;
                let len = usize::try_from(*size).context("bundle file size overflows usize")?;
                let end = start
                    .checked_add(len)
                    .filter(|&e| e <= payload.len())
                    .with_context(|| {
                        format!("bundle file {:?} data range out of bounds", entry.path)
                    })?;
                if *blake3::hash(&payload[start..end]).as_bytes() != *content_hash {
                    bail!(
                        "corrupt falsim file bundle: content hash mismatch for {:?}",
                        entry.path
                    );
                }
                used_payload_end = used_payload_end.max(end);
                MountedEntryKind::File {
                    mode: mode & 0o555,
                    size: *size,
                    content_hash: *content_hash,
                    data_offset: *data_offset,
                }
            }
            BundleEntryKind::Symlink { mode, target } => {
                if target.is_empty() || target.contains(&0) {
                    bail!("malformed symlink target for {:?} in bundle", entry.path);
                }
                let content_hash = *blake3::hash(target).as_bytes();
                MountedEntryKind::Symlink {
                    mode: mode & 0o777,
                    target: target.clone(),
                    content_hash,
                }
            }
        };

        if let Some(parent) = tree.by_ino.get_mut(&parent_ino)
            && let MountedEntryKind::Dir { children, .. } = &mut parent.kind
        {
            children.insert(child_name.to_string(), ino);
        }
        tree.by_path.insert(entry.path.clone(), ino);
        tree.by_ino.insert(
            ino,
            MountedEntry {
                ino,
                parent_ino,
                path: entry.path.clone(),
                kind,
            },
        );
    }

    if used_payload_end != payload.len() {
        bail!(
            "corrupt falsim file bundle: {} unexpected trailing payload byte(s)",
            payload.len() - used_payload_end
        );
    }

    tree.data = Arc::from(payload.to_vec());
    Ok(Arc::new(tree))
}

/// Loads and validates a `.fbundle` file from disk.
pub fn load_bundle_file(
    path: &Path,
    expected_hash: Option<[u8; 32]>,
) -> Result<Arc<MountedFilesTree>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading virtio-fs file bundle {}", path.display()))?;
    decode_bundle_bytes(&bytes, expected_hash)
        .with_context(|| format!("validating virtio-fs file bundle {}", path.display()))
}

/// Platform-neutral helper shared by x86_64 KVM, ARM64 KVM, and macOS HVF to
/// construct a [`VirtioFs`] device from [`crate::Config`] fields.
pub fn init_from_config(
    cov_addr: u64,
    cov_size: u64,
    files_enabled: bool,
    bundle_path: Option<&Path>,
    bundle_hash: Option<[u8; 32]>,
    bundles_dir: Option<&Path>,
) -> Result<VirtioFs> {
    init_from_config_with_rootfs(
        cov_addr,
        cov_size,
        files_enabled,
        bundle_path,
        bundle_hash,
        bundles_dir,
        &[],
        None,
    )
}

/// Extended platform-neutral constructor that also attaches stacked OCI rootfs
/// layers under `/rootfs` when `rootfs_layers` is non-empty.
#[allow(
    clippy::too_many_arguments,
    reason = "platform-neutral VirtioFs constructor shared across x86 KVM, arm64 KVM, and macOS HVF"
)]
pub fn init_from_config_with_rootfs(
    cov_addr: u64,
    cov_size: u64,
    files_enabled: bool,
    bundle_path: Option<&Path>,
    bundle_hash: Option<[u8; 32]>,
    bundles_dir: Option<&Path>,
    rootfs_layers: &[[u8; 32]],
    layers_dir: Option<&Path>,
) -> Result<VirtioFs> {
    let tree = match (bundle_path, bundle_hash) {
        (Some(path), expected) => Some(load_bundle_file(path, expected)?),
        (None, Some(hash)) => {
            let dir = bundles_dir.context(
                "virtio_fs_bundle_hash set without virtio_fs_bundle or virtio_fs_bundles_dir",
            )?;
            let path = bundle_path_in_dir(dir, &hash);
            Some(load_bundle_file(&path, Some(hash))?)
        }
        (None, None) => None,
    };
    let mut vfs = VirtioFs::new(cov_addr, cov_size);
    if files_enabled || tree.is_some() {
        vfs.enable_files(tree);
    }
    if !rootfs_layers.is_empty() {
        let resolved_layers_dir = match layers_dir {
            Some(d) => d.to_path_buf(),
            None => bundles_dir
                .and_then(|b| b.parent())
                .map(|home| home.join("layers"))
                .context("virtio_fs_rootfs_layers set without virtio_fs_layers_dir")?,
        };
        let rootfs_tree = StackedRootfsTree::load_from_dir(&resolved_layers_dir, rootfs_layers)?;
        vfs.enable_rootfs(rootfs_tree);
    }
    Ok(vfs)
}

/// Single-authority structural validator for [`VirtioFsFilesState`], shared by
/// live snapshot staging, restore, and `falsim gc`.
pub fn validate_files_state(
    state: &VirtioFsFilesState,
    open_cov_fhs: &BTreeSet<u64>,
    tree: Option<&MountedFilesTree>,
) -> Result<()> {
    if !state.files_enabled {
        if state.bundle_hash.is_some()
            || !state.open_ro_fhs.is_empty()
            || !state.read_set.is_empty()
        {
            bail!(
                "invalid virtio-fs files extension: files_enabled=false cannot carry bundle, open handles, or read set"
            );
        }
        return Ok(());
    }
    if open_cov_fhs.len() + state.open_ro_fhs.len() > MAX_OPEN_FHS {
        bail!(
            "virtio-fs open handle count ({}) exceeds limit ({MAX_OPEN_FHS})",
            open_cov_fhs.len() + state.open_ro_fhs.len()
        );
    }
    for &fh in state.open_ro_fhs.keys() {
        if open_cov_fhs.contains(&fh) {
            bail!("virtio-fs duplicate open handle {fh} across /cov and /files");
        }
    }
    if let Some(expected) = state.bundle_hash {
        let Some(t) = tree else {
            bail!(
                "virtio-fs files extension references bundle {} that is not loaded",
                format_bundle_hash(&expected)
            );
        };
        if t.bundle_hash != expected {
            bail!("virtio-fs mounted bundle hash mismatch during validation");
        }
    } else if tree.is_some() {
        bail!("virtio-fs files extension has bundle_hash=None but a bundle tree was supplied");
    }
    for (&fh, handle) in &state.open_ro_fhs {
        if handle.is_dir {
            let valid_dir = handle.ino == FUSE_ROOT_ID
                || handle.ino == FUSE_FILES_ID
                || tree
                    .and_then(|t| t.get_ino(handle.ino))
                    .is_some_and(|e| matches!(e.kind, MountedEntryKind::Dir { .. }));
            if !valid_dir {
                bail!(
                    "virtio-fs open directory handle {fh} references invalid inode {}",
                    handle.ino
                );
            }
        } else {
            let valid_file = tree
                .and_then(|t| t.get_ino(handle.ino))
                .is_some_and(|e| matches!(e.kind, MountedEntryKind::File { .. }));
            if !valid_file {
                bail!(
                    "virtio-fs open file handle {fh} references invalid inode {}",
                    handle.ino
                );
            }
        }
    }
    if let Some(t) = tree {
        if !state.read_set.matches(t) {
            bail!(
                "virtio-fs read set contradicts mounted bundle {}",
                format_bundle_hash(&t.bundle_hash)
            );
        }
    } else {
        for (path, obs) in &state.read_set.entries {
            let valid_empty = match obs {
                ObservedPath::Missing => !path.is_empty(),
                ObservedPath::DirLookup { mode } => path.is_empty() && *mode == 0o555,
                ObservedPath::DirListed { mode, children } => {
                    path.is_empty() && *mode == 0o555 && children.is_empty()
                }
                _ => false,
            };
            if !valid_empty {
                bail!(
                    "virtio-fs read set entry {path:?} requires a mounted bundle"
                );
            }
        }
    }
    Ok(())
}

/// Out-of-band snapshot state for `VirtioFs` `/rootfs` (stacked OCI container
/// layers) persisted in trailing `.ckf` / `.rwcsnap` extensions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioFsRootfsState {
    pub rootfs_enabled: bool,
    pub layer_hashes: Vec<[u8; 32]>,
    pub read_set: RootfsReadSet,
    pub no_open_negotiated: bool,
    pub no_opendir_negotiated: bool,
    #[serde(default)]
    pub xattrs_unsupported: bool,
}

/// Single-authority structural validator for [`VirtioFsRootfsState`], shared by
/// live snapshot staging, restore, and `falsim gc`.
pub fn validate_rootfs_state(
    state: &VirtioFsRootfsState,
    tree: Option<&StackedRootfsTree>,
) -> Result<()> {
    if !state.rootfs_enabled {
        if !state.layer_hashes.is_empty()
            || !state.read_set.is_empty()
            || state.no_open_negotiated
            || state.no_opendir_negotiated
            || state.xattrs_unsupported
        {
            bail!(
                "invalid virtio-fs rootfs extension: rootfs_enabled=false cannot carry layers, read set, or negotiated flags"
            );
        }
        return Ok(());
    }
    if state.layer_hashes.is_empty() {
        bail!("invalid virtio-fs rootfs extension: rootfs_enabled=true requires at least one layer");
    }
    if let Some(t) = tree {
        if t.layer_hashes != state.layer_hashes {
            bail!("virtio-fs mounted rootfs layer stack mismatch during validation");
        }
        if state.xattrs_unsupported && t.has_any_xattrs() {
            bail!(
                "virtio-fs rootfs stack carries xattrs after guest already observed -ENOSYS for xattrs"
            );
        }
        if let Some(m) = state.read_set.first_mismatch(t) {
            bail!(
                "virtio-fs rootfs read set contradicts mounted layer stack at {:?} ({}): {}",
                m.path,
                m.op,
                m.detail
            );
        }
    } else {
        bail!("virtio-fs rootfs extension references layers that are not loaded");
    }
    Ok(())
}

/// Platform-neutral staging helper shared by x86_64 KVM, ARM64 KVM, and macOS
/// HVF: loads and validates any referenced `.fbundle` and `.flayer` stack
/// BEFORE `apply_state` mutates vCPU registers, hypervisor DAX slots, or live
/// device state.
pub fn stage_live_from_snapshot(
    saved: Option<&VirtioFs>,
    bundles_dir: Option<&Path>,
) -> Result<Option<VirtioFs>> {
    stage_live_from_snapshot_with_layers(saved, bundles_dir, None)
}

/// Extended staging helper that also hydrates deferred `/rootfs` OCI layers
/// from `layers_dir`.
pub fn stage_live_from_snapshot_with_layers(
    saved: Option<&VirtioFs>,
    bundles_dir: Option<&Path>,
    layers_dir: Option<&Path>,
) -> Result<Option<VirtioFs>> {
    let Some(saved) = saved else {
        return Ok(None);
    };
    let mut next = saved.clone();
    if let Some(hash) = next.pending_bundle_hash() {
        let dir = bundles_dir.context(
            "restoring virtio-fs /files snapshot requires virtio_fs_bundles_dir",
        )?;
        let path = bundle_path_in_dir(dir, &hash);
        let tree = load_bundle_file(&path, Some(hash))?;
        next.hydrate_mounted_files(tree)?;
    } else if let Some(st) = next.files_state() {
        validate_files_state(&st, &next.open_fhs, next.mounted_files.as_deref())?;
    }
    if let Some(hashes) = next.pending_rootfs_layers().map(ToOwned::to_owned) {
        let dir = layers_dir
            .or_else(|| bundles_dir.and_then(|b| b.parent()).map(Path::to_path_buf).as_deref().map(|_| Path::new("")))
            .filter(|p| !p.as_os_str().is_empty());
        let resolved_layers_dir = match dir {
            Some(d) => d.to_path_buf(),
            None => bundles_dir
                .and_then(|b| b.parent())
                .map(|home| home.join("layers"))
                .context("restoring virtio-fs /rootfs snapshot requires virtio_fs_layers_dir")?,
        };
        let tree = StackedRootfsTree::load_from_dir(&resolved_layers_dir, &hashes)?;
        next.hydrate_mounted_rootfs(tree)?;
    } else if let Some(st) = next.rootfs_state() {
        validate_rootfs_state(&st, next.mounted_rootfs.as_deref())?;
    }
    Ok(Some(next))
}

/// Platform-neutral helper shared by x86_64 KVM, ARM64 KVM, and macOS HVF to
/// restore a live [`VirtioFs`] from a snapshot, hydrating any deferred
/// `pending_bundle_hash` from `bundles_dir`.
pub fn restore_live_from_snapshot(
    live: &mut VirtioFs,
    saved: Option<&VirtioFs>,
    bundles_dir: Option<&Path>,
) -> Result<()> {
    match stage_live_from_snapshot(saved, bundles_dir)? {
        Some(next) => *live = next,
        None => live.reset(),
    }
    Ok(())
}

/// Out-of-band snapshot state for `VirtioFs` `/files` persisted in trailing
/// `.ckf` / `.rwcsnap` extensions so legacy `VirtioFs` bincode stays untouched.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioFsFilesState {
    pub files_enabled: bool,
    pub bundle_hash: Option<[u8; 32]>,
    pub open_ro_fhs: BTreeMap<u64, OpenRoHandle>,
    pub read_set: FuseReadSet,
}

/// Filesystem tag advertised in `virtio_fs_config.tag`. It keeps the
/// project's old name, which the init of older recordings mounts.
pub const VIRTIO_FS_TAG: &[u8] = b"falsum";

/// Active non-identity DAX mapping covering `[moffset, moffset + len)` inside
/// the DAX window, backed by `[foffset, foffset + len)` of `/cov`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaxMapping {
    pub foffset: u64,
    pub len: u64,
}

/// Contiguous segment of the DAX window `[moffset, moffset + len)` mapped to
/// backing offset `foffset` in `/cov` (identity when `foffset == moffset`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaxSegment {
    pub moffset: u64,
    pub len: u64,
    pub foffset: u64,
}

/// Contiguous DAX memslot segment partitioned at the control/counter boundary
/// (`COUNTERS_OFFSET`, rounded up to host page alignment `align`). Segments
/// with `dirty_log == false` back the write-only SanCov edge counter arena and
/// are mapped without dirty-page tracking (`flags = 0` on KVM, `RWX` on HVF).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DaxSlotSegment {
    pub moffset: u64,
    pub len: u64,
    pub foffset: u64,
    pub dirty_log: bool,
}

/// Outcome of handling a `VirtIO-MMIO` register write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MmioWriteOutcome {
    /// Desired IRQ line level after this write, if it changed.
    pub irq_level: Option<bool>,
    /// Guest RAM 4 KiB page indices written by the host during this kick.
    pub dirty_pages: Vec<usize>,
}

/// VirtIO-MMIO v2 `virtio-fs` device exposing `/cov` via DAX and an optional
/// immutable content-addressed read-only `/files` tree with exact FUSE
/// read-set tracking.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VirtioFs {
    cov_addr: u64,
    cov_size: u64,
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    queues: [VringState; 2],
    interrupt_status: u32,
    status: u32,
    shm_sel: u32,
    irq_asserted: bool,
    next_fh: u64,
    open_fhs: BTreeSet<u64>,
    dax_mappings: BTreeMap<u64, DaxMapping>,
    /// Enables the read-only `/files` subtree and per-inode `FUSE_ATTR_DAX` on
    /// `/cov`. Skipped from legacy bincode so v3..v16 `.ckf` and v3..v17
    /// `.rwcsnap` files keep their exact wire layout.
    #[serde(skip)]
    files_enabled: bool,
    /// Currently attached immutable read-only tree served under `/files`.
    #[serde(skip)]
    mounted_files: Option<Arc<MountedFilesTree>>,
    /// Deferred bundle hash restored from a snapshot or IPC frame before
    /// `Machine::apply_state` hydrates `mounted_files` from `<home>/bundles/`.
    #[serde(skip)]
    pending_bundle_hash: Option<[u8; 32]>,
    /// Open read-only file/dir handles under `/files` (disjoint from
    /// `open_fhs` which tracks `/cov` handles).
    #[serde(skip)]
    open_ro_fhs: BTreeMap<u64, OpenRoHandle>,
    /// Exact deterministic FUSE read set observed on `/files` from boot.
    #[serde(skip)]
    read_set: FuseReadSet,
    /// Enables the stacked immutable OCI `/rootfs` subtree under `/` (with
    /// per-inode DAX on `/cov` and stateless `FUSE_NO_OPEN_SUPPORT`).
    #[serde(skip)]
    rootfs_enabled: bool,
    /// Currently attached stacked OCI rootfs served under `/rootfs`.
    #[serde(skip)]
    mounted_rootfs: Option<Arc<StackedRootfsTree>>,
    /// Deferred OCI layer hashes awaiting hydration from `<home>/layers/`.
    #[serde(skip)]
    pending_rootfs_layers: Option<Vec<[u8; 32]>>,
    /// Exact deterministic FUSE read set observed on `/rootfs` from boot.
    #[serde(skip)]
    rootfs_read_set: RootfsReadSet,
    /// Whether `FUSE_NO_OPEN_SUPPORT` was negotiated with the guest kernel.
    #[serde(skip)]
    no_open_negotiated: bool,
    /// Whether `FUSE_NO_OPENDIR_SUPPORT` was negotiated with the guest kernel.
    #[serde(skip)]
    no_opendir_negotiated: bool,
    /// Whether `-ENOSYS` was returned to `FUSE_GETXATTR`/`FUSE_LISTXATTR`
    /// because the booted rootfs stack had zero xattrs (disallowing hot-swaps
    /// to a layer stack that adds xattrs).
    #[serde(skip)]
    xattrs_unsupported: bool,
}

impl VirtioFs {
    /// Creates a new `virtio-fs` device backed by the coverage region at
    /// `[cov_addr, cov_addr + cov_size)`.
    pub fn new(cov_addr: u64, cov_size: u64) -> Self {
        Self {
            cov_addr,
            cov_size,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            queues: [VringState::default(), VringState::default()],
            interrupt_status: 0,
            status: 0,
            shm_sel: 0,
            irq_asserted: false,
            next_fh: 1,
            open_fhs: BTreeSet::new(),
            dax_mappings: BTreeMap::new(),
            files_enabled: false,
            mounted_files: None,
            pending_bundle_hash: None,
            open_ro_fhs: BTreeMap::new(),
            read_set: FuseReadSet::default(),
            rootfs_enabled: false,
            mounted_rootfs: None,
            pending_rootfs_layers: None,
            rootfs_read_set: RootfsReadSet::default(),
            no_open_negotiated: false,
            no_opendir_negotiated: false,
            xattrs_unsupported: false,
        }
    }

    /// Enables the `/files` subtree (with per-inode `FUSE_ATTR_DAX` on `/cov`)
    /// and optionally attaches an initial [`MountedFilesTree`].
    pub fn enable_files(&mut self, tree: Option<Arc<MountedFilesTree>>) {
        self.files_enabled = true;
        self.pending_bundle_hash = None;
        self.mounted_files = tree;
    }

    /// Enables the stacked OCI `/rootfs` subtree (with per-inode `FUSE_ATTR_DAX`
    /// on `/cov`, `FUSE_NO_OPEN_SUPPORT`, `FUSE_NO_OPENDIR_SUPPORT`, and
    /// `FUSE_READDIRPLUS`) backed by `tree`.
    pub fn enable_rootfs(&mut self, tree: Arc<StackedRootfsTree>) {
        self.rootfs_enabled = true;
        self.pending_rootfs_layers = None;
        self.mounted_rootfs = Some(tree);
    }

    /// Replaces the stacked OCI `/rootfs` tree (e.g., when resuming a cached
    /// pre-fork snapshot after an incremental Dockerfile rebuild), failing
    /// closed if `/rootfs` was not enabled at boot or if `tree` contradicts any
    /// path already observed in `rootfs_read_set`.
    pub fn attach_rootfs(&mut self, tree: Arc<StackedRootfsTree>) -> Result<()> {
        if !self.rootfs_enabled {
            bail!("cannot mount virtio-fs /rootfs on a node booted without virtio-fs rootfs");
        }
        if self.xattrs_unsupported && tree.has_any_xattrs() {
            bail!(
                "cannot replace virtio-fs /rootfs: new layer stack adds xattrs after guest already disabled xattrs via -ENOSYS"
            );
        }
        if let Some(m) = self.rootfs_read_set.first_mismatch(&tree) {
            bail!(
                "cannot replace virtio-fs /rootfs: guest already observed modified path {:?} ({}): {}",
                m.path,
                m.op,
                m.detail
            );
        }
        self.pending_rootfs_layers = None;
        self.mounted_rootfs = Some(tree);
        Ok(())
    }

    pub fn rootfs_enabled(&self) -> bool {
        self.rootfs_enabled
    }

    pub fn mounted_rootfs_layers(&self) -> Option<&[[u8; 32]]> {
        if let Some(ref tree) = self.mounted_rootfs {
            Some(&tree.layer_hashes)
        } else {
            self.pending_rootfs_layers.as_deref()
        }
    }

    pub fn pending_rootfs_layers(&self) -> Option<&[[u8; 32]]> {
        if self.mounted_rootfs.is_some() {
            None
        } else {
            self.pending_rootfs_layers.as_deref()
        }
    }

    pub fn rootfs_read_set(&self) -> &RootfsReadSet {
        &self.rootfs_read_set
    }

    pub fn hydrate_mounted_rootfs(&mut self, tree: Arc<StackedRootfsTree>) -> Result<()> {
        if let Some(ref expected) = self.pending_rootfs_layers
            && tree.layer_hashes != *expected
        {
            bail!("virtio-fs hydrated rootfs layer stack mismatch");
        }
        let staged = VirtioFsRootfsState {
            rootfs_enabled: self.rootfs_enabled,
            layer_hashes: tree.layer_hashes.clone(),
            read_set: self.rootfs_read_set.clone(),
            no_open_negotiated: self.no_open_negotiated,
            no_opendir_negotiated: self.no_opendir_negotiated,
            xattrs_unsupported: self.xattrs_unsupported,
        };
        validate_rootfs_state(&staged, Some(&tree))?;
        self.pending_rootfs_layers = None;
        self.mounted_rootfs = Some(tree);
        Ok(())
    }

    pub fn rootfs_state(&self) -> Option<VirtioFsRootfsState> {
        if !self.rootfs_enabled
            && self.mounted_rootfs.is_none()
            && self.pending_rootfs_layers.is_none()
            && self.rootfs_read_set.is_empty()
            && !self.no_open_negotiated
            && !self.no_opendir_negotiated
            && !self.xattrs_unsupported
        {
            return None;
        }
        Some(VirtioFsRootfsState {
            rootfs_enabled: self.rootfs_enabled,
            layer_hashes: self
                .mounted_rootfs_layers()
                .map(ToOwned::to_owned)
                .unwrap_or_default(),
            read_set: self.rootfs_read_set.clone(),
            no_open_negotiated: self.no_open_negotiated,
            no_opendir_negotiated: self.no_opendir_negotiated,
            xattrs_unsupported: self.xattrs_unsupported,
        })
    }

    pub fn restore_rootfs_state(
        &mut self,
        state: Option<VirtioFsRootfsState>,
        tree: Option<Arc<StackedRootfsTree>>,
    ) -> Result<()> {
        match state {
            None => {
                self.rootfs_enabled = false;
                self.mounted_rootfs = None;
                self.pending_rootfs_layers = None;
                self.rootfs_read_set = RootfsReadSet::default();
                self.no_open_negotiated = false;
                self.no_opendir_negotiated = false;
                self.xattrs_unsupported = false;
                Ok(())
            }
            Some(st) => {
                if !st.rootfs_enabled {
                    validate_rootfs_state(&st, None)?;
                } else if let Some(ref t) = tree {
                    validate_rootfs_state(&st, Some(t))?;
                } else if st.layer_hashes.is_empty() {
                    bail!("virtio-fs rootfs extension missing layer_hashes");
                }
                self.rootfs_enabled = st.rootfs_enabled;
                self.pending_rootfs_layers = if tree.is_some() || !st.rootfs_enabled {
                    None
                } else {
                    Some(st.layer_hashes)
                };
                self.mounted_rootfs = tree;
                self.rootfs_read_set = st.read_set;
                self.no_open_negotiated = st.no_open_negotiated;
                self.no_opendir_negotiated = st.no_opendir_negotiated;
                self.xattrs_unsupported = st.xattrs_unsupported;
                Ok(())
            }
        }
    }

    /// Attaches or replaces the active read-only [`MountedFilesTree`] served
    /// under `/files`, failing closed if `/files` was not initialized at boot
    /// or if the new tree contradicts any path already observed by the guest
    /// (preventing stale Linux dcache/icache/page-cache reads).
    pub fn attach_files(&mut self, tree: Arc<MountedFilesTree>) -> Result<()> {
        if !self.files_enabled {
            bail!(
                "cannot mount virtio-fs /files on a node booted without initial read-only mounts"
            );
        }
        if !self.read_set.matches(&tree) {
            bail!(
                "cannot replace virtio-fs /files bundle: guest has already observed modified paths"
            );
        }
        for (&fh, handle) in &self.open_ro_fhs {
            if handle.is_dir {
                let ok = handle.ino == FUSE_ROOT_ID
                    || handle.ino == FUSE_FILES_ID
                    || tree
                        .get_ino(handle.ino)
                        .is_some_and(|e| matches!(e.kind, MountedEntryKind::Dir { .. }));
                if !ok {
                    bail!(
                        "cannot replace virtio-fs /files bundle: open dir handle {fh} inode {} missing",
                        handle.ino
                    );
                }
            } else if !tree
                .get_ino(handle.ino)
                .is_some_and(|e| matches!(e.kind, MountedEntryKind::File { .. }))
            {
                bail!(
                    "cannot replace virtio-fs /files bundle: open file handle {fh} inode {} missing",
                    handle.ino
                );
            }
        }
        self.pending_bundle_hash = None;
        self.mounted_files = Some(tree);
        Ok(())
    }

    /// Returns whether the `/files` subtree is enabled on this device.
    pub fn files_enabled(&self) -> bool {
        self.files_enabled
    }

    /// Returns the active mounted bundle hash (including deferred pending hash
    /// prior to snapshot hydration), if any.
    pub fn mounted_bundle_hash(&self) -> Option<[u8; 32]> {
        self.mounted_files
            .as_ref()
            .map(|t| t.bundle_hash)
            .or(self.pending_bundle_hash)
    }

    /// Returns the deferred bundle hash awaiting hydration during snapshot
    /// restore (`Some` only when `mounted_files` is `None`).
    pub fn pending_bundle_hash(&self) -> Option<[u8; 32]> {
        if self.mounted_files.is_some() {
            None
        } else {
            self.pending_bundle_hash
        }
    }

    /// Hydrates a deferred `pending_bundle_hash` into `mounted_files` during
    /// `Machine::apply_state`, validating handles and read set against `tree`.
    pub fn hydrate_mounted_files(&mut self, tree: Arc<MountedFilesTree>) -> Result<()> {
        if let Some(expected) = self.pending_bundle_hash
            && tree.bundle_hash != expected
        {
            bail!("virtio-fs hydrated bundle hash mismatch");
        }
        let staged_state = VirtioFsFilesState {
            files_enabled: self.files_enabled,
            bundle_hash: Some(tree.bundle_hash),
            open_ro_fhs: self.open_ro_fhs.clone(),
            read_set: self.read_set.clone(),
        };
        validate_files_state(&staged_state, &self.open_fhs, Some(&tree))?;
        self.pending_bundle_hash = None;
        self.mounted_files = Some(tree);
        Ok(())
    }

    /// Returns the exact deterministic FUSE read set observed on `/files`.
    pub fn read_set(&self) -> &FuseReadSet {
        &self.read_set
    }

    /// Captures out-of-band `/files` state for trailing snapshot extensions.
    pub fn files_state(&self) -> Option<VirtioFsFilesState> {
        if !self.files_enabled
            && self.mounted_files.is_none()
            && self.pending_bundle_hash.is_none()
            && self.open_ro_fhs.is_empty()
            && self.read_set.is_empty()
        {
            return None;
        }
        Some(VirtioFsFilesState {
            files_enabled: self.files_enabled,
            bundle_hash: self.mounted_bundle_hash(),
            open_ro_fhs: self.open_ro_fhs.clone(),
            read_set: self.read_set.clone(),
        })
    }

    /// Validates this device's `/files` snapshot state against an already-loaded
    /// [`MountedFilesTree`] (or `None` when `mounted_bundle_hash()` is `None`),
    /// sharing [`validate_files_state`] with hypervisor restore and `gc`.
    pub fn validate_with_tree(&self, tree: Option<&MountedFilesTree>) -> Result<()> {
        if let Some(st) = self.files_state() {
            validate_files_state(&st, &self.open_fhs, tree)?;
        }
        Ok(())
    }

    /// Validates this device's `/files` snapshot state against its referenced
    /// `.fbundle` under `bundles_dir` using the exact same staging validator
    /// used by restore on all hypervisors (single authority shared with `gc`).
    pub fn validate_with_bundles_dir(&self, bundles_dir: &Path) -> Result<()> {
        let _ = stage_live_from_snapshot(Some(self), Some(bundles_dir))?;
        Ok(())
    }

    /// Restores out-of-band `/files` state from a trailing snapshot extension.
    pub fn restore_files_state(
        &mut self,
        state: Option<VirtioFsFilesState>,
        tree: Option<Arc<MountedFilesTree>>,
    ) -> Result<()> {
        match state {
            None => {
                self.files_enabled = false;
                self.mounted_files = None;
                self.pending_bundle_hash = None;
                self.open_ro_fhs.clear();
                self.read_set = FuseReadSet::default();
                Ok(())
            }
            Some(st) => {
                if !st.files_enabled {
                    validate_files_state(&st, &self.open_fhs, None)?;
                } else if tree.is_some() || st.bundle_hash.is_none() {
                    validate_files_state(&st, &self.open_fhs, tree.as_deref())?;
                } else {
                    if self.open_fhs.len() + st.open_ro_fhs.len() > MAX_OPEN_FHS {
                        bail!(
                            "virtio-fs open handle count ({}) exceeds limit ({MAX_OPEN_FHS})",
                            self.open_fhs.len() + st.open_ro_fhs.len()
                        );
                    }
                    for (&fh, handle) in &st.open_ro_fhs {
                        if self.open_fhs.contains(&fh) {
                            bail!("virtio-fs duplicate open handle {fh} across /cov and /files");
                        }
                        let valid_shape = if handle.is_dir {
                            handle.ino == FUSE_ROOT_ID || handle.ino >= FUSE_FILES_ID
                        } else {
                            handle.ino > FUSE_FILES_ID
                        };
                        if !valid_shape {
                            bail!(
                                "virtio-fs open handle {fh} references invalid inode {}",
                                handle.ino
                            );
                        }
                    }
                }
                self.files_enabled = st.files_enabled;
                self.pending_bundle_hash = if tree.is_some() { None } else { st.bundle_hash };
                self.mounted_files = tree;
                self.open_ro_fhs = st.open_ro_fhs;
                self.read_set = st.read_set;
                Ok(())
            }
        }
    }

    /// Returns true if the device's interrupt line should currently be asserted.
    pub fn irq_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    /// Takes and clears `interrupt_status` for fast shared-page VirtIO IRQ delivery.
    pub fn take_interrupt_status(&mut self) -> u32 {
        std::mem::replace(&mut self.interrupt_status, 0)
    }

    /// Returns the guest physical base address of the DAX coverage window.
    pub fn cov_addr(&self) -> u64 {
        self.cov_addr
    }

    /// Returns the byte length of the DAX coverage window.
    pub fn cov_size(&self) -> u64 {
        self.cov_size
    }

    /// Returns active non-identity DAX remappings keyed by `moffset`.
    pub fn dax_mappings(&self) -> &BTreeMap<u64, DaxMapping> {
        &self.dax_mappings
    }

    /// Validates all structural invariants of a deserialized `VirtioFs` device
    /// (shared across snapshot restore and `falsim gc`).
    pub fn validate(&self, min_align: u64) -> Result<()> {
        if min_align == 0 || !min_align.is_power_of_two() {
            bail!("invalid virtio-fs alignment {min_align}");
        }
        if self.cov_size == 0 {
            if self.cov_addr != 0 || !self.dax_mappings.is_empty() {
                bail!("virtio-fs has non-empty cov_addr/dax_mappings with zero cov_size");
            }
            return Ok(());
        }
        if self.cov_addr.checked_add(self.cov_size).is_none() {
            bail!("virtio-fs coverage region overflows u64");
        }
        if !self.cov_size.is_multiple_of(min_align) {
            bail!(
                "virtio-fs cov_size ({}) is not aligned to {min_align}",
                self.cov_size
            );
        }
        if self.open_fhs.len() + self.open_ro_fhs.len() > MAX_OPEN_FHS {
            bail!(
                "virtio-fs open_fhs count ({}) exceeds limit ({MAX_OPEN_FHS})",
                self.open_fhs.len() + self.open_ro_fhs.len()
            );
        }
        validate_dax_mappings(self.cov_size, &self.dax_mappings, min_align)
    }

    /// Validates that this snapshot matches the live coverage region geometry
    /// and satisfies all DAX mapping bounds and alignment checks.
    pub fn validate_against_region(
        &self,
        expected_addr: u64,
        expected_size: u64,
        min_align: u64,
    ) -> Result<()> {
        if self.cov_addr != expected_addr || self.cov_size != expected_size {
            bail!(
                "virtio-fs coverage region mismatch: snapshot has {:#x}+{:#x}, live VM has {:#x}+{:#x}",
                self.cov_addr,
                self.cov_size,
                expected_addr,
                expected_size
            );
        }
        self.validate(min_align)
    }

    /// Partitions the entire DAX window `[0, cov_size)` into contiguous
    /// non-overlapping [`DaxSegment`]s (combining identity gaps and active
    /// non-identity remappings).
    pub fn dax_segments(&self) -> Vec<DaxSegment> {
        dax_segments_for(self.cov_size, &self.dax_mappings)
    }

    /// Translates a guest physical address inside the DAX window to its
    /// canonical backing GPA in guest RAM. Addresses outside active
    /// non-identity remaps return unchanged.
    pub fn translate_dax_ipa(&self, ipa: u64) -> u64 {
        let Some(cov_end) = self.cov_addr.checked_add(self.cov_size) else {
            return ipa;
        };
        if ipa < self.cov_addr || ipa >= cov_end {
            return ipa;
        }
        let moff = ipa - self.cov_addr;
        if let Some((&start, mapping)) = self.dax_mappings.range(..=moff).next_back()
            && moff < start + mapping.len
        {
            return self.cov_addr + mapping.foffset + (moff - start);
        }
        ipa
    }

    fn reset_registers(&mut self) {
        self.device_features_sel = 0;
        self.driver_features = 0;
        self.driver_features_sel = 0;
        self.queue_sel = 0;
        self.queues[0].reset();
        self.queues[1].reset();
        self.interrupt_status = 0;
        self.status = 0;
        self.shm_sel = 0;
        self.next_fh = 1;
        self.open_fhs.clear();
        self.open_ro_fhs.clear();
        self.dax_mappings.clear();
    }

    /// Resets the device completely (used when restoring a snapshot that predates
    /// `virtio-fs`).
    pub fn reset(&mut self) {
        self.reset_registers();
        self.irq_asserted = false;
        self.files_enabled = false;
        self.mounted_files = None;
        self.pending_bundle_hash = None;
        self.read_set = FuseReadSet::default();
        self.rootfs_enabled = false;
        self.mounted_rootfs = None;
        self.pending_rootfs_layers = None;
        self.rootfs_read_set = RootfsReadSet::default();
        self.no_open_negotiated = false;
        self.no_opendir_negotiated = false;
    }

    /// Reads `size` bytes (1, 2, 4, or 8) from MMIO register `offset`.
    pub fn read(&self, offset: u16, size: usize) -> u64 {
        if (REG_CONFIG_BASE..REG_CONFIG_BASE + REG_CONFIG_LEN).contains(&offset) {
            return self.read_config(offset - REG_CONFIG_BASE, size);
        }
        let val = match offset {
            REG_MAGIC => VIRTIO_MMIO_MAGIC,
            REG_VERSION => VIRTIO_MMIO_VERSION,
            REG_DEVICE_ID => VIRTIO_ID_FS,
            REG_VENDOR_ID => VIRTIO_VENDOR_ID,
            REG_DEVICE_FEATURES => match self.device_features_sel {
                1 => VIRTIO_F_VERSION_1_HIGH,
                _ => 0,
            },
            REG_QUEUE_NUM_MAX => {
                if (self.queue_sel as usize) < self.queues.len() {
                    QUEUE_NUM_MAX
                } else {
                    0
                }
            }
            REG_QUEUE_READY => self
                .queues
                .get(self.queue_sel as usize)
                .map_or(0, |q| u32::from(q.ready)),
            REG_INTERRUPT_STATUS => self.interrupt_status,
            REG_STATUS => self.status,
            REG_SHM_LEN_LOW => {
                if self.shm_sel == SHM_ID_CACHE {
                    self.cov_size as u32
                } else {
                    u32::MAX
                }
            }
            REG_SHM_LEN_HIGH => {
                if self.shm_sel == SHM_ID_CACHE {
                    (self.cov_size >> 32) as u32
                } else {
                    u32::MAX
                }
            }
            REG_SHM_BASE_LOW => {
                if self.shm_sel == SHM_ID_CACHE {
                    self.cov_addr as u32
                } else {
                    u32::MAX
                }
            }
            REG_SHM_BASE_HIGH => {
                if self.shm_sel == SHM_ID_CACHE {
                    (self.cov_addr >> 32) as u32
                } else {
                    u32::MAX
                }
            }
            REG_CONFIG_GENERATION => 0,
            _ => 0,
        };
        u64::from(val)
    }

    fn read_config(&self, off: u16, size: usize) -> u64 {
        let mut cfg = [0u8; REG_CONFIG_LEN as usize];
        cfg[..VIRTIO_FS_TAG.len()].copy_from_slice(VIRTIO_FS_TAG);
        // `num_request_queues` = 1 (queue 0 is hiprio, queue 1 is request).
        cfg[36..40].copy_from_slice(&1u32.to_le_bytes());
        let start = off as usize;
        let len = size.min(cfg.len().saturating_sub(start)).min(8);
        let mut buf = [0u8; 8];
        buf[..len].copy_from_slice(&cfg[start..start + len]);
        u64::from_le_bytes(buf)
    }

    /// Writes `val` to MMIO register `offset`, invoking `on_dax_change` before
    /// committing any DAX mapping table change so the hypervisor backend can
    /// apply stage-2 / memslot remaps atomically (or reject them cleanly with a
    /// FUSE error instead of crashing the VM).
    pub fn write_with_dax<F>(
        &mut self,
        offset: u16,
        val: u64,
        ram_base: u64,
        ram: &mut Mapping,
        dax_align: u64,
        mut on_dax_change: F,
    ) -> Result<MmioWriteOutcome>
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        let v = val as u32;
        let mut outcome = MmioWriteOutcome::default();

        match offset {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = v,
            REG_DRIVER_FEATURES => {
                if self.driver_features_sel == 0 {
                    self.driver_features =
                        (self.driver_features & !0xffff_ffff) | u64::from(v);
                } else if self.driver_features_sel == 1 {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | (u64::from(v) << 32);
                }
            }
            REG_DRIVER_FEATURES_SEL => self.driver_features_sel = v,
            REG_QUEUE_SEL => self.queue_sel = v,
            REG_QUEUE_NUM => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.num = v.min(QUEUE_NUM_MAX);
                }
            }
            REG_QUEUE_READY => {
                if let Some(q) = self.queues.get_mut(self.queue_sel as usize) {
                    q.ready = v != 0;
                }
            }
            REG_QUEUE_DESC_LOW => set_low(&mut self.queues, self.queue_sel, |q| &mut q.desc_addr, v),
            REG_QUEUE_DESC_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.desc_addr, v)
            }
            REG_QUEUE_DRIVER_LOW => {
                set_low(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, v)
            }
            REG_QUEUE_DRIVER_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.driver_addr, v)
            }
            REG_QUEUE_DEVICE_LOW => {
                set_low(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, v)
            }
            REG_QUEUE_DEVICE_HIGH => {
                set_high(&mut self.queues, self.queue_sel, |q| &mut q.device_addr, v)
            }
            REG_SHM_SEL => self.shm_sel = v,
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !v;
            }
            REG_STATUS => {
                if v == 0 {
                    if !self.dax_mappings.is_empty() {
                        let empty = BTreeMap::new();
                        on_dax_change(&self.dax_mappings, &empty)?;
                    }
                    // Keep `irq_asserted` intact so the transition check below
                    // emits `Some(false)` when an IRQ was active before reset.
                    self.reset_registers();
                } else {
                    self.status = v;
                }
            }
            REG_QUEUE_NOTIFY => {
                let qidx = v as usize;
                if qidx < self.queues.len() {
                    self.process_queue(
                        qidx,
                        ram_base,
                        ram,
                        dax_align,
                        &mut on_dax_change,
                        &mut outcome,
                    )?;
                }
            }
            _ => {}
        }

        let want_irq = self.interrupt_status != 0;
        if want_irq != self.irq_asserted {
            self.irq_asserted = want_irq;
            outcome.irq_level = Some(want_irq);
        }
        Ok(outcome)
    }

    /// Writes `val` to MMIO register `offset` using 4 KiB DAX alignment and a
    /// no-op backend handler (primarily for unit tests).
    pub fn write(
        &mut self,
        offset: u16,
        val: u64,
        ram_base: u64,
        ram: &mut Mapping,
    ) -> Result<MmioWriteOutcome> {
        self.write_with_dax(offset, val, ram_base, ram, 4096, |_, _| Ok(()))
    }

    fn process_queue<F>(
        &mut self,
        qidx: usize,
        ram_base: u64,
        ram: &mut Mapping,
        dax_align: u64,
        on_dax_change: &mut F,
        outcome: &mut MmioWriteOutcome,
    ) -> Result<()>
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        if !self.queues[qidx].is_valid(QUEUE_NUM_MAX) {
            return Ok(());
        }

        let avail_idx = read_avail_idx(&self.queues[qidx], QUEUE_NUM_MAX, ram_base, ram)?;
        let mut produced = false;
        let mut processed = 0usize;

        while self.queues[qidx].next_avail != avail_idx && processed < MAX_KICK_REQS {
            let head = read_avail_head(
                &self.queues[qidx],
                QUEUE_NUM_MAX,
                self.queues[qidx].next_avail,
                ram_base,
                ram,
            )?;
            let chain = walk_chain(&self.queues[qidx], QUEUE_NUM_MAX, head, ram_base, ram)?;
            let req_bytes = read_chain_readable(&chain, MAX_FUSE_REQ_BYTES, ram_base, ram)?;

            let reply = self.handle_fuse(&req_bytes, dax_align, on_dax_change);
            let written =
                write_chain_prefix(&chain, &reply, ram_base, ram, &mut outcome.dirty_pages)?;

            self.queues[qidx].next_avail = self.queues[qidx].next_avail.wrapping_add(1);
            push_used(
                &mut self.queues[qidx],
                QUEUE_NUM_MAX,
                head,
                written as u32,
                ram_base,
                ram,
                &mut outcome.dirty_pages,
            )?;
            produced = true;
            processed += 1;
        }

        if produced {
            self.interrupt_status |= INT_VRING;
        }
        Ok(())
    }

    fn handle_fuse<F>(&mut self, req: &[u8], dax_align: u64, on_dax_change: &mut F) -> Vec<u8>
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        if req.len() < FUSE_IN_HEADER_LEN {
            return fuse_error(0, -EINVAL);
        }
        let opcode = le_u32(&req[4..8]);
        let unique = le_u64(&req[8..16]);
        let nodeid = le_u64(&req[16..24]);
        let body = &req[FUSE_IN_HEADER_LEN..];

        let vfs_active = self.files_enabled || self.rootfs_enabled;
        match opcode {
            FUSE_FORGET => Vec::new(),
            FUSE_INIT => {
                if body.len() < 16 {
                    return fuse_error(unique, -EINVAL);
                }
                let major = le_u32(&body[0..4]);
                let minor = le_u32(&body[4..8]);
                if major != FUSE_KERNEL_VERSION {
                    return fuse_error(unique, -EINVAL);
                }
                let in_flags = le_u32(&body[12..16]);
                let in_flags2 = if body.len() >= 20 {
                    le_u32(&body[16..20])
                } else {
                    0
                };
                let mut out = [0u8; 64];
                out[0..4].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
                out[4..8].copy_from_slice(&minor.min(FUSE_KERNEL_MINOR_VERSION).to_le_bytes());
                if vfs_active {
                    out[8..12].copy_from_slice(&(MAX_FUSE_READ_BYTES as u32).to_le_bytes());
                    let mut out_flags = 0u32;
                    let mut out_flags2 = 0u32;
                    if (in_flags & FUSE_INIT_EXT) != 0
                        && (in_flags2 & FUSE_HAS_INODE_DAX_FLAGS2) != 0
                    {
                        out_flags |= FUSE_INIT_EXT;
                        out_flags2 |= FUSE_HAS_INODE_DAX_FLAGS2;
                    }
                    if self.rootfs_enabled {
                        if (in_flags & FUSE_ASYNC_READ) != 0 {
                            out_flags |= FUSE_ASYNC_READ;
                        }
                        if (in_flags & FUSE_MAX_PAGES) != 0 {
                            out_flags |= FUSE_MAX_PAGES;
                        }
                        if (in_flags & FUSE_CACHE_SYMLINKS) != 0 {
                            out_flags |= FUSE_CACHE_SYMLINKS;
                        }
                        if (in_flags & FUSE_DO_READDIRPLUS) != 0 {
                            out_flags |= FUSE_DO_READDIRPLUS;
                            if (in_flags & FUSE_READDIRPLUS_AUTO) != 0 {
                                out_flags |= FUSE_READDIRPLUS_AUTO;
                            }
                        }
                        if (in_flags & FUSE_NO_OPEN_SUPPORT) != 0 {
                            out_flags |= FUSE_NO_OPEN_SUPPORT;
                            self.no_open_negotiated = true;
                        }
                        if (in_flags & FUSE_NO_OPENDIR_SUPPORT) != 0 {
                            out_flags |= FUSE_NO_OPENDIR_SUPPORT;
                            self.no_opendir_negotiated = true;
                        }
                    }
                    out[12..16].copy_from_slice(&out_flags.to_le_bytes());
                    out[32..36].copy_from_slice(&out_flags2.to_le_bytes());
                    out[28..30].copy_from_slice(&MAX_FUSE_PAGES.to_le_bytes());
                }
                // `flags` = 0 in legacy mode (keep POSIX locks local; standard `FUSE_READDIR`).
                out[20..24].copy_from_slice(&65536u32.to_le_bytes()); // `max_write`
                out[24..28].copy_from_slice(&1u32.to_le_bytes()); // `time_gran`
                fuse_ok(unique, &out)
            }
            FUSE_GETATTR => {
                let Some(attr) = self.attr_for(nodeid) else {
                    return fuse_error(unique, -ENOENT);
                };
                self.record_entry_lookup_obs(nodeid);
                // `fuse_attr_out`: attr_valid(8), attr_valid_nsec(4), dummy(4), attr(88).
                let mut out = [0u8; 16 + 88];
                out[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
                out[16..16 + 88].copy_from_slice(&attr);
                fuse_ok(unique, &out)
            }
            FUSE_LOOKUP => {
                let name_bytes = body.split(|&b| b == 0).next().unwrap_or(&[]);
                if nodeid == FUSE_ROOT_ID {
                    let target_ino = if name_bytes == b"cov" {
                        FUSE_COV_ID
                    } else if self.files_enabled && name_bytes == b"files" {
                        FUSE_FILES_ID
                    } else if self.rootfs_enabled && name_bytes == b"rootfs" {
                        FUSE_ROOTFS_ID
                    } else {
                        return fuse_error(unique, -ENOENT);
                    };
                    let Some(attr) = self.attr_for(target_ino) else {
                        return fuse_error(unique, -ENOENT);
                    };
                    if target_ino == FUSE_FILES_ID || target_ino == FUSE_ROOTFS_ID {
                        self.record_entry_lookup_obs(target_ino);
                    }
                    return fuse_entry_reply(unique, target_ino, &attr);
                }
                if !vfs_active {
                    return fuse_error(unique, -ENOENT);
                }
                let Ok(name) = std::str::from_utf8(name_bytes) else {
                    return fuse_error(unique, -ENOENT);
                };
                if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                    return fuse_error(unique, -ENOENT);
                }
                if self.rootfs_enabled && is_rootfs_ino(nodeid) {
                    let Some(tree) = self.mounted_rootfs.as_ref() else {
                        return fuse_error(unique, -ENOENT);
                    };
                    let Some(parent) = tree.get_ino(nodeid) else {
                        return fuse_error(unique, -ENOENT);
                    };
                    if !parent.is_dir() {
                        return fuse_error(unique, -ENOTDIR);
                    }
                    let parent_path = parent.primary_path();
                    let child_path = if parent_path.is_empty() {
                        name.to_string()
                    } else {
                        format!("{parent_path}/{name}")
                    };
                    let Some(target_ino) = parent.lookup_child(name) else {
                        self.rootfs_read_set
                            .record(child_path, RootfsObservedPath::Missing);
                        // Cache negative dentries forever in Linux dcache;
                        // `attach_rootfs` rejects any hot-swap that adds a
                        // previously-Missing path.
                        return fuse_negative_entry_reply(unique);
                    };
                    let Some(attr) = self.attr_for(target_ino) else {
                        self.rootfs_read_set
                            .record(child_path, RootfsObservedPath::Missing);
                        return fuse_negative_entry_reply(unique);
                    };
                    self.record_rootfs_entry_obs(target_ino, Some(child_path));
                    return fuse_entry_reply(unique, target_ino, &attr);
                }
                if !self.files_enabled || !is_files_ino(nodeid) {
                    return fuse_error(unique, -ENOENT);
                }
                let Some(parent_path) = self.dir_path_for(nodeid) else {
                    return fuse_error(unique, -ENOENT);
                };
                let child_path = if parent_path.is_empty() {
                    name.to_string()
                } else {
                    format!("{parent_path}/{name}")
                };
                let child_ino = self
                    .mounted_files
                    .as_ref()
                    .and_then(|t| t.get_ino(nodeid))
                    .and_then(|e| match &e.kind {
                        MountedEntryKind::Dir { children, .. } => children.get(name).copied(),
                        _ => None,
                    });
                let Some(target_ino) = child_ino else {
                    // Record negative lookup so adding a file at this probed
                    // path invalidates cached snapshots soundly.
                    self.read_set.record(child_path, ObservedPath::Missing);
                    return fuse_error(unique, -ENOENT);
                };
                let Some(attr) = self.attr_for(target_ino) else {
                    self.read_set.record(child_path, ObservedPath::Missing);
                    return fuse_error(unique, -ENOENT);
                };
                self.record_entry_lookup_obs(target_ino);
                fuse_entry_reply(unique, target_ino, &attr)
            }
            FUSE_READLINK if vfs_active => {
                if self.rootfs_enabled && is_rootfs_ino(nodeid) {
                    let Some(inode) = self.mounted_rootfs.as_ref().and_then(|t| t.get_ino(nodeid))
                    else {
                        return fuse_error(unique, -ENOENT);
                    };
                    let Some(target) = inode.symlink_target() else {
                        return fuse_error(unique, -EINVAL);
                    };
                    let reply = fuse_ok(unique, target);
                    self.record_rootfs_entry_obs(nodeid, None);
                    return reply;
                }
                if !self.files_enabled || !is_files_ino(nodeid) {
                    return fuse_error(unique, -EINVAL);
                }
                let Some(entry) = self.mounted_files.as_ref().and_then(|t| t.get_ino(nodeid))
                else {
                    return fuse_error(unique, -ENOENT);
                };
                let MountedEntryKind::Symlink { mode, ref target, .. } = entry.kind else {
                    return fuse_error(unique, -EINVAL);
                };
                let target_clone = target.clone();
                let path_clone = entry.path.clone();
                self.read_set.record(
                    path_clone,
                    ObservedPath::Symlink {
                        mode,
                        target: target_clone.clone(),
                    },
                );
                fuse_ok(unique, &target_clone)
            }
            FUSE_GETXATTR if vfs_active => {
                if body.len() < 8 {
                    return fuse_error(unique, -EINVAL);
                }
                if !self.rootfs_has_any_xattrs() {
                    self.xattrs_unsupported = true;
                    return fuse_error(unique, -ENOSYS);
                }
                let max_size = le_u32(&body[0..4]) as usize;
                let name = body[8..].split(|&b| b == 0).next().unwrap_or(&[]);
                let Some(val) = self.get_xattr_for(nodeid, name) else {
                    return fuse_error(unique, -ENODATA);
                };
                if max_size == 0 {
                    let mut out = [0u8; 8];
                    out[0..4].copy_from_slice(&(val.len() as u32).to_le_bytes());
                    return fuse_ok(unique, &out);
                }
                if max_size < val.len() {
                    return fuse_error(unique, -ERANGE);
                }
                fuse_ok(unique, val)
            }
            FUSE_LISTXATTR if vfs_active => {
                if body.len() < 8 {
                    return fuse_error(unique, -EINVAL);
                }
                if !self.rootfs_has_any_xattrs() {
                    self.xattrs_unsupported = true;
                    return fuse_error(unique, -ENOSYS);
                }
                let max_size = le_u32(&body[0..4]) as usize;
                let mut buf = Vec::new();
                if self.rootfs_enabled
                    && is_rootfs_ino(nodeid)
                    && let Some(inode) = self.mounted_rootfs.as_ref().and_then(|t| t.get_ino(nodeid))
                {
                    for (k, _) in inode.xattrs_iter() {
                        buf.extend_from_slice(k);
                        buf.push(0);
                    }
                }
                let total = buf.len();
                if max_size == 0 {
                    let mut out = [0u8; 8];
                    out[0..4].copy_from_slice(&(total as u32).to_le_bytes());
                    return fuse_ok(unique, &out);
                }
                if max_size < total {
                    return fuse_error(unique, -ERANGE);
                }
                fuse_ok(unique, &buf)
            }
            FUSE_ACCESS => fuse_error(unique, -ENOSYS),
            FUSE_OPEN => {
                if nodeid == FUSE_COV_ID {
                    if self.open_fhs.len() + self.open_ro_fhs.len() >= MAX_OPEN_FHS {
                        return fuse_error(unique, -EMFILE);
                    }
                    let fh = self.alloc_fh();
                    self.open_fhs.insert(fh);
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&fh.to_le_bytes());
                    return fuse_ok(unique, &out);
                }
                if !vfs_active {
                    return fuse_error(unique, -ENOENT);
                }
                if body.len() >= 4 {
                    let flags = le_u32(&body[0..4]);
                    if is_write_open_flags(flags) {
                        return fuse_error(unique, -EROFS);
                    }
                }
                if self.no_open_negotiated {
                    // Signal stateless open to Linux FUSE (`fc->no_open = 1`),
                    // eliminating all future `FUSE_OPEN` and `FUSE_RELEASE`
                    // VM exits while retaining `FOPEN_KEEP_CACHE`.
                    return fuse_error(unique, -ENOSYS);
                }
                if self.rootfs_enabled && is_rootfs_ino(nodeid) {
                    let Some(inode) = self.mounted_rootfs.as_ref().and_then(|t| t.get_ino(nodeid))
                    else {
                        return fuse_error(unique, -ENOENT);
                    };
                    if inode.is_dir() {
                        return fuse_error(unique, -EISDIR);
                    }
                    if !inode.is_file() {
                        return fuse_error(unique, -EINVAL);
                    }
                    if self.open_fhs.len() + self.open_ro_fhs.len() >= MAX_OPEN_FHS {
                        return fuse_error(unique, -EMFILE);
                    }
                    self.record_rootfs_entry_obs(nodeid, None);
                    let fh = self.alloc_fh();
                    self.open_ro_fhs.insert(
                        fh,
                        OpenRoHandle {
                            ino: nodeid,
                            is_dir: false,
                        },
                    );
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&fh.to_le_bytes());
                    out[8..12].copy_from_slice(&FOPEN_KEEP_CACHE.to_le_bytes());
                    return fuse_ok(unique, &out);
                }
                if !self.files_enabled || !is_files_ino(nodeid) {
                    return fuse_error(unique, -ENOENT);
                }
                let Some(entry) = self.mounted_files.as_ref().and_then(|t| t.get_ino(nodeid))
                else {
                    return fuse_error(unique, -ENOENT);
                };
                match entry.kind {
                    MountedEntryKind::File { .. } => {}
                    MountedEntryKind::Dir { .. } => return fuse_error(unique, -EISDIR),
                    MountedEntryKind::Symlink { .. } => return fuse_error(unique, -EINVAL),
                }
                if self.open_fhs.len() + self.open_ro_fhs.len() >= MAX_OPEN_FHS {
                    return fuse_error(unique, -EMFILE);
                }
                self.record_entry_lookup_obs(nodeid);
                let fh = self.alloc_fh();
                self.open_ro_fhs.insert(
                    fh,
                    OpenRoHandle {
                        ino: nodeid,
                        is_dir: false,
                    },
                );
                let mut out = [0u8; 16];
                out[0..8].copy_from_slice(&fh.to_le_bytes());
                out[8..12].copy_from_slice(&FOPEN_KEEP_CACHE.to_le_bytes());
                fuse_ok(unique, &out)
            }
            FUSE_READ if vfs_active => {
                if body.len() < 20 {
                    return fuse_error(unique, -EINVAL);
                }
                let fh = le_u64(&body[0..8]);
                let offset = le_u64(&body[8..16]);
                let size = (le_u32(&body[16..20]) as usize).min(MAX_FUSE_READ_BYTES);
                if fh != 0 || !self.no_open_negotiated {
                    let Some(&handle) = self.open_ro_fhs.get(&fh) else {
                        return fuse_error(unique, -EBADF);
                    };
                    if handle.is_dir || handle.ino != nodeid {
                        return fuse_error(unique, -EINVAL);
                    }
                }
                if self.rootfs_enabled && is_rootfs_ino(nodeid) {
                    let Some(tree) = self.mounted_rootfs.as_ref() else {
                        return fuse_error(unique, -ENOENT);
                    };
                    let Some(inode) = tree.get_ino(nodeid) else {
                        return fuse_error(unique, -ENOENT);
                    };
                    let Some(bytes) = tree.file_bytes(inode) else {
                        return fuse_error(unique, -EINVAL);
                    };
                    let start = usize::try_from(offset).unwrap_or(bytes.len()).min(bytes.len());
                    let end = start.saturating_add(size).min(bytes.len());
                    let reply = fuse_ok(unique, &bytes[start..end]);
                    self.record_rootfs_entry_obs(nodeid, None);
                    return reply;
                }
                if !self.files_enabled || !is_files_ino(nodeid) {
                    return fuse_error(unique, -ENOENT);
                }
                let Some(tree) = self.mounted_files.as_ref() else {
                    return fuse_error(unique, -ENOENT);
                };
                let Some(entry) = tree.get_ino(nodeid) else {
                    return fuse_error(unique, -ENOENT);
                };
                let Some(bytes) = tree.file_bytes(entry) else {
                    return fuse_error(unique, -EINVAL);
                };
                let start = usize::try_from(offset).unwrap_or(bytes.len()).min(bytes.len());
                let end = start.saturating_add(size).min(bytes.len());
                let chunk = bytes[start..end].to_vec();
                self.record_entry_lookup_obs(nodeid);
                fuse_ok(unique, &chunk)
            }
            FUSE_OPENDIR => {
                if !vfs_active {
                    return fuse_error(unique, -ENOSYS);
                }
                if self.no_opendir_negotiated {
                    return fuse_error(unique, -ENOSYS);
                }
                if nodeid != FUSE_ROOT_ID && !self.is_dir_ino(nodeid) {
                    if self.attr_for(nodeid).is_some() {
                        return fuse_error(unique, -ENOTDIR);
                    }
                    return fuse_error(unique, -ENOENT);
                }
                if self.open_fhs.len() + self.open_ro_fhs.len() >= MAX_OPEN_FHS {
                    return fuse_error(unique, -EMFILE);
                }
                let fh = self.alloc_fh();
                self.open_ro_fhs.insert(
                    fh,
                    OpenRoHandle {
                        ino: nodeid,
                        is_dir: true,
                    },
                );
                let mut out = [0u8; 16];
                out[0..8].copy_from_slice(&fh.to_le_bytes());
                out[8..12].copy_from_slice(&(FOPEN_KEEP_CACHE | FOPEN_CACHE_DIR).to_le_bytes());
                fuse_ok(unique, &out)
            }
            FUSE_READDIR if vfs_active => {
                if body.len() < 20 {
                    return fuse_error(unique, -EINVAL);
                }
                let fh = le_u64(&body[0..8]);
                let offset = le_u64(&body[8..16]);
                let max_bytes = (le_u32(&body[16..20]) as usize).min(MAX_FUSE_READ_BYTES);
                if fh != 0 || !self.no_opendir_negotiated {
                    let Some(&handle) = self.open_ro_fhs.get(&fh) else {
                        return fuse_error(unique, -EBADF);
                    };
                    if !handle.is_dir || handle.ino != nodeid {
                        return fuse_error(unique, -ENOTDIR);
                    }
                }
                let entries = match self.list_dir_entries(nodeid) {
                    Some(e) => e,
                    None => return fuse_error(unique, -ENOENT),
                };
                self.record_dir_listed_obs(nodeid);
                let mut out = Vec::new();
                for (idx, (ino, dt, name)) in entries.iter().enumerate() {
                    let next_off = (idx as u64) + 1;
                    if next_off <= offset {
                        continue;
                    }
                    let rec_len = (24 + name.len() + 7) & !7;
                    if out.len() + rec_len > max_bytes {
                        break;
                    }
                    out.extend_from_slice(&ino.to_le_bytes());
                    out.extend_from_slice(&next_off.to_le_bytes());
                    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
                    out.extend_from_slice(&u32::from(*dt).to_le_bytes());
                    out.extend_from_slice(name.as_bytes());
                    let pad = rec_len - (24 + name.len());
                    out.resize(out.len() + pad, 0);
                }
                fuse_ok(unique, &out)
            }
            FUSE_READDIRPLUS if vfs_active => {
                if body.len() < 20 {
                    return fuse_error(unique, -EINVAL);
                }
                let fh = le_u64(&body[0..8]);
                let offset = le_u64(&body[8..16]);
                let max_bytes = (le_u32(&body[16..20]) as usize).min(MAX_FUSE_READ_BYTES);
                if fh != 0 || !self.no_opendir_negotiated {
                    let Some(&handle) = self.open_ro_fhs.get(&fh) else {
                        return fuse_error(unique, -EBADF);
                    };
                    if !handle.is_dir || handle.ino != nodeid {
                        return fuse_error(unique, -ENOTDIR);
                    }
                }
                let entries = match self.list_dir_entries(nodeid) {
                    Some(e) => e,
                    None => return fuse_error(unique, -ENOENT),
                };
                self.record_dir_listed_obs(nodeid);
                // Populate full `fuse_entry_out` ONLY for `/rootfs` children
                // (eliminating follow-up `FUSE_LOOKUP` exits on `node_modules`
                // and Chromium). For `/files` directories we intentionally set
                // `entry_out.nodeid = 0` so `readdir` never pre-populates
                // kernel `i_size` on untouched host bind-mounted files.
                let populate_entries = self.rootfs_enabled && is_rootfs_ino(nodeid);
                let parent_rootfs_path = if populate_entries {
                    self.mounted_rootfs
                        .as_ref()
                        .and_then(|t| t.get_ino(nodeid))
                        .map(|n| n.primary_path().to_string())
                } else {
                    None
                };
                let mut out = Vec::new();
                let mut populated_children: Vec<(u64, String)> = Vec::new();
                for (idx, (ino, dt, name)) in entries.iter().enumerate() {
                    let next_off = (idx as u64) + 1;
                    if next_off <= offset {
                        continue;
                    }
                    let dirent_len = (24 + name.len() + 7) & !7;
                    let rec_len = 128 + dirent_len;
                    if out.len() + rec_len > max_bytes {
                        break;
                    }
                    let mut entry_out = [0u8; 128];
                    if populate_entries
                        && name != "."
                        && name != ".."
                        && let Some(attr) = self.attr_for(*ino)
                    {
                        entry_out[0..8].copy_from_slice(&ino.to_le_bytes());
                        entry_out[8..16].copy_from_slice(&1u64.to_le_bytes());
                        entry_out[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
                        entry_out[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
                        entry_out[40..128].copy_from_slice(&attr);
                        if let Some(ref pdir) = parent_rootfs_path {
                            let cpath = if pdir.is_empty() {
                                name.clone()
                            } else {
                                format!("{pdir}/{name}")
                            };
                            populated_children.push((*ino, cpath));
                        }
                    }
                    out.extend_from_slice(&entry_out);
                    out.extend_from_slice(&ino.to_le_bytes());
                    out.extend_from_slice(&next_off.to_le_bytes());
                    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
                    out.extend_from_slice(&u32::from(*dt).to_le_bytes());
                    out.extend_from_slice(name.as_bytes());
                    let pad = dirent_len - (24 + name.len());
                    out.resize(out.len() + pad, 0);
                }
                for (c_ino, c_path) in populated_children {
                    self.record_rootfs_entry_obs(c_ino, Some(c_path));
                }
                fuse_ok(unique, &out)
            }
            FUSE_RELEASEDIR => {
                if !vfs_active {
                    return fuse_error(unique, -ENOSYS);
                }
                if body.len() >= 8 {
                    let fh = le_u64(&body[0..8]);
                    self.open_ro_fhs.remove(&fh);
                }
                fuse_ok(unique, &[])
            }
            FUSE_FLUSH => fuse_ok(unique, &[]),
            FUSE_RELEASE => {
                if body.len() >= 8 {
                    let fh = le_u64(&body[0..8]);
                    self.open_fhs.remove(&fh);
                    self.open_ro_fhs.remove(&fh);
                }
                fuse_ok(unique, &[])
            }
            FUSE_SETATTR
            | FUSE_SYMLINK
            | FUSE_MKNOD
            | FUSE_MKDIR
            | FUSE_UNLINK
            | FUSE_RMDIR
            | FUSE_RENAME
            | FUSE_LINK
            | FUSE_WRITE
            | FUSE_SETXATTR
            | FUSE_REMOVEXATTR
            | FUSE_CREATE
            | FUSE_FALLOCATE
            | FUSE_RENAME2
            | FUSE_COPY_FILE_RANGE
                if vfs_active && (nodeid == FUSE_ROOT_ID || nodeid >= FUSE_FILES_ID) =>
            {
                fuse_error(unique, -EROFS)
            }
            FUSE_STATFS => {
                let mut out = [0u8; 80];
                let blocks = self.cov_size / 4096;
                // Keep total file count independent of untouched `/files` or
                // `/rootfs` contents so `statvfs` never leaks unrecorded
                // dependencies across cached snapshots (and stays `2` for legacy).
                let files = if vfs_active { 1_048_576u64 } else { 2u64 };
                out[0..8].copy_from_slice(&blocks.to_le_bytes()); // blocks
                out[24..32].copy_from_slice(&files.to_le_bytes()); // files
                out[40..44].copy_from_slice(&4096u32.to_le_bytes()); // bsize
                out[44..48].copy_from_slice(&255u32.to_le_bytes()); // namelen
                out[48..52].copy_from_slice(&4096u32.to_le_bytes()); // frsize
                fuse_ok(unique, &out)
            }
            FUSE_SETUPMAPPING => {
                if nodeid != FUSE_COV_ID || body.len() < 40 {
                    return fuse_error(unique, -EINVAL);
                }
                let foffset = le_u64(&body[8..16]);
                let len = le_u64(&body[16..24]);
                let moffset = le_u64(&body[32..40]);
                let align = dax_align.max(4096);
                if len == 0
                    || !foffset.is_multiple_of(align)
                    || !moffset.is_multiple_of(align)
                    || !len.is_multiple_of(align)
                    || foffset.checked_add(len).is_none_or(|end| end > self.cov_size)
                    || moffset.checked_add(len).is_none_or(|end| end > self.cov_size)
                {
                    return fuse_error(unique, -EINVAL);
                }

                let mut staged = self.dax_mappings.clone();
                clear_dax_range(&mut staged, moffset, len);
                if foffset != moffset {
                    staged.insert(moffset, DaxMapping { foffset, len });
                }
                if staged.len() > MAX_DAX_MAPPINGS {
                    return fuse_error(unique, -ENOSPC);
                }
                if staged != self.dax_mappings {
                    if on_dax_change(&self.dax_mappings, &staged).is_err() {
                        return fuse_error(unique, -EOPNOTSUPP);
                    }
                    self.dax_mappings = staged;
                }
                fuse_ok(unique, &[])
            }
            FUSE_REMOVEMAPPING => {
                if body.len() < 4 {
                    return fuse_error(unique, -EINVAL);
                }
                let count = le_u32(&body[0..4]) as usize;
                let Some(needed) = count.checked_mul(16).and_then(|n| n.checked_add(4)) else {
                    return fuse_error(unique, -EINVAL);
                };
                if count > MAX_DAX_MAPPINGS || body.len() < needed {
                    return fuse_error(unique, -EINVAL);
                }
                let align = dax_align.max(4096);
                let mut staged = self.dax_mappings.clone();
                for i in 0..count {
                    let off = 4 + i * 16;
                    let moffset = le_u64(&body[off..off + 8]);
                    let len = le_u64(&body[off + 8..off + 16]);
                    if len == 0
                        || !moffset.is_multiple_of(align)
                        || !len.is_multiple_of(align)
                        || moffset.checked_add(len).is_none_or(|end| end > self.cov_size)
                    {
                        return fuse_error(unique, -EINVAL);
                    }
                    clear_dax_range(&mut staged, moffset, len);
                }
                if staged != self.dax_mappings {
                    if on_dax_change(&self.dax_mappings, &staged).is_err() {
                        return fuse_error(unique, -EOPNOTSUPP);
                    }
                    self.dax_mappings = staged;
                }
                fuse_ok(unique, &[])
            }
            _ => fuse_error(unique, -ENOSYS),
        }
    }

    fn alloc_fh(&mut self) -> u64 {
        loop {
            let fh = self.next_fh.max(1);
            self.next_fh = fh.wrapping_add(1).max(1);
            if !self.open_fhs.contains(&fh) && !self.open_ro_fhs.contains_key(&fh) {
                return fh;
            }
        }
    }

    fn is_dir_ino(&self, nodeid: u64) -> bool {
        if nodeid == FUSE_ROOT_ID {
            return true;
        }
        if self.rootfs_enabled && is_rootfs_ino(nodeid) {
            return self
                .mounted_rootfs
                .as_ref()
                .and_then(|t| t.get_ino(nodeid))
                .is_some_and(|n| n.is_dir());
        }
        self.dir_path_for(nodeid).is_some()
    }

    fn rootfs_has_any_xattrs(&self) -> bool {
        self.rootfs_enabled
            && self
                .mounted_rootfs
                .as_ref()
                .is_some_and(|t| t.has_any_xattrs())
    }

    fn get_xattr_for(&self, nodeid: u64, name: &[u8]) -> Option<&[u8]> {
        if self.rootfs_enabled
            && is_rootfs_ino(nodeid)
            && let Some(inode) = self.mounted_rootfs.as_ref().and_then(|t| t.get_ino(nodeid))
        {
            return inode.get_xattr(name);
        }
        None
    }

    fn dir_path_for(&self, nodeid: u64) -> Option<String> {
        if nodeid == FUSE_FILES_ID {
            return Some(String::new());
        }
        let entry = self.mounted_files.as_ref()?.get_ino(nodeid)?;
        match entry.kind {
            MountedEntryKind::Dir { .. } => Some(entry.path.clone()),
            _ => None,
        }
    }

    fn list_dir_entries(&self, nodeid: u64) -> Option<Vec<(u64, u8, String)>> {
        if nodeid == FUSE_ROOT_ID {
            let mut out = vec![
                (FUSE_ROOT_ID, DT_DIR, ".".to_string()),
                (FUSE_ROOT_ID, DT_DIR, "..".to_string()),
                (FUSE_COV_ID, DT_REG, "cov".to_string()),
            ];
            if self.files_enabled {
                out.push((FUSE_FILES_ID, DT_DIR, "files".to_string()));
            }
            if self.rootfs_enabled {
                out.push((FUSE_ROOTFS_ID, DT_DIR, "rootfs".to_string()));
            }
            return Some(out);
        }
        if self.rootfs_enabled && is_rootfs_ino(nodeid) {
            let tree = self.mounted_rootfs.as_ref()?;
            let inode = tree.get_ino(nodeid)?;
            if !inode.is_dir() {
                return None;
            }
            let parent_ino = if nodeid == FUSE_ROOTFS_ID {
                FUSE_ROOT_ID
            } else {
                match inode.primary_path().rsplit_once('/') {
                    Some((parent, _)) => tree.get_path(parent).map_or(FUSE_ROOTFS_ID, |p| p.ino),
                    None => FUSE_ROOTFS_ID,
                }
            };
            let mut out = Vec::with_capacity(inode.children_len() + 2);
            out.push((inode.ino, DT_DIR, ".".to_string()));
            out.push((parent_ino, DT_DIR, "..".to_string()));
            for (name, child_ino, dt) in inode.children_iter() {
                out.push((child_ino, dt, name.to_string()));
            }
            return Some(out);
        }
        if nodeid == FUSE_FILES_ID && self.mounted_files.is_none() {
            return Some(vec![
                (FUSE_FILES_ID, DT_DIR, ".".to_string()),
                (FUSE_ROOT_ID, DT_DIR, "..".to_string()),
            ]);
        }
        let tree = self.mounted_files.as_ref()?;
        let entry = tree.get_ino(nodeid)?;
        let MountedEntryKind::Dir { ref children, .. } = entry.kind else {
            return None;
        };
        let mut out = Vec::with_capacity(children.len() + 2);
        out.push((entry.ino, DT_DIR, ".".to_string()));
        out.push((entry.parent_ino, DT_DIR, "..".to_string()));
        for (name, &child_ino) in children {
            if let Some(child) = tree.get_ino(child_ino) {
                out.push((child_ino, child.kind.dt_type(), name.clone()));
            }
        }
        Some(out)
    }

    fn record_rootfs_entry_obs(&mut self, nodeid: u64, explicit_path: Option<String>) {
        if !self.rootfs_enabled || !is_rootfs_ino(nodeid) {
            return;
        }
        let Some(inode) = self.mounted_rootfs.as_ref().and_then(|t| t.get_ino(nodeid)) else {
            return;
        };
        let path = explicit_path.unwrap_or_else(|| inode.primary_path().to_string());
        let xh = inode.xattrs_hash();
        let obs = if inode.is_dir() {
            RootfsObservedPath::DirLookup {
                ino: inode.ino,
                uid: inode.uid,
                gid: inode.gid,
                mode: inode.mode,
                xattrs_hash: xh,
            }
        } else if inode.is_file() {
            RootfsObservedPath::File {
                ino: inode.ino,
                uid: inode.uid,
                gid: inode.gid,
                mode: inode.mode,
                nlink: inode.nlink,
                size: inode.size(),
                content_hash: inode.content_hash(),
                xattrs_hash: xh,
            }
        } else if let Some(target) = inode.symlink_target() {
            RootfsObservedPath::Symlink {
                ino: inode.ino,
                uid: inode.uid,
                gid: inode.gid,
                mode: inode.mode,
                target: target.to_vec(),
                xattrs_hash: xh,
            }
        } else {
            RootfsObservedPath::Special {
                ino: inode.ino,
                uid: inode.uid,
                gid: inode.gid,
                mode: inode.mode,
                dt_type: inode.dt_type(),
                rdev: inode.rdev(),
                xattrs_hash: xh,
            }
        };
        self.rootfs_read_set.record(path, obs);
    }

    fn record_entry_lookup_obs(&mut self, nodeid: u64) {
        if self.rootfs_enabled && is_rootfs_ino(nodeid) {
            self.record_rootfs_entry_obs(nodeid, None);
            return;
        }
        if !self.files_enabled || !is_files_ino(nodeid) {
            return;
        }
        if nodeid == FUSE_FILES_ID && self.mounted_files.is_none() {
            self.read_set
                .record(String::new(), ObservedPath::DirLookup { mode: 0o555 });
            return;
        }
        let Some(entry) = self.mounted_files.as_ref().and_then(|t| t.get_ino(nodeid)) else {
            return;
        };
        let path = entry.path.clone();
        let obs = match &entry.kind {
            MountedEntryKind::Dir { mode, .. } => ObservedPath::DirLookup { mode: *mode },
            MountedEntryKind::File {
                mode,
                size,
                content_hash,
                ..
            } => ObservedPath::File {
                mode: *mode,
                size: *size,
                content_hash: *content_hash,
            },
            MountedEntryKind::Symlink { mode, target, .. } => ObservedPath::Symlink {
                mode: *mode,
                target: target.clone(),
            },
        };
        self.read_set.record(path, obs);
    }

    fn record_dir_listed_obs(&mut self, nodeid: u64) {
        if self.rootfs_enabled && is_rootfs_ino(nodeid) {
            let Some(tree) = self.mounted_rootfs.as_ref() else {
                return;
            };
            let Some(inode) = tree.get_ino(nodeid) else {
                return;
            };
            if !inode.is_dir() {
                return;
            }
            let mut child_map = BTreeMap::new();
            for (name, child_ino, dt) in inode.children_iter() {
                child_map.insert(name.to_string(), (dt, child_ino));
            }
            let path = inode.primary_path().to_string();
            let obs = RootfsObservedPath::DirListed {
                ino: inode.ino,
                uid: inode.uid,
                gid: inode.gid,
                mode: inode.mode,
                xattrs_hash: inode.xattrs_hash(),
                children: child_map,
            };
            self.rootfs_read_set.record(path, obs);
            return;
        }
        if !self.files_enabled || !is_files_ino(nodeid) {
            return;
        }
        if nodeid == FUSE_FILES_ID && self.mounted_files.is_none() {
            self.read_set.record(
                String::new(),
                ObservedPath::DirListed {
                    mode: 0o555,
                    children: BTreeMap::new(),
                },
            );
            return;
        }
        let Some(tree) = self.mounted_files.as_ref() else {
            return;
        };
        let Some(entry) = tree.get_ino(nodeid) else {
            return;
        };
        let MountedEntryKind::Dir { mode, ref children } = entry.kind else {
            return;
        };
        let mut child_types = BTreeMap::new();
        for (name, &child_ino) in children {
            if let Some(child) = tree.get_ino(child_ino) {
                child_types.insert(name.clone(), child.kind.dt_type());
            }
        }
        let path = entry.path.clone();
        self.read_set.record(
            path,
            ObservedPath::DirListed {
                mode,
                children: child_types,
            },
        );
    }

    fn attr_for(&self, nodeid: u64) -> Option<[u8; 88]> {
        let mut attr = [0u8; 88];
        attr[0..8].copy_from_slice(&nodeid.to_le_bytes()); // ino
        match nodeid {
            FUSE_ROOT_ID => {
                attr[60..64].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes()); // mode
                attr[64..68].copy_from_slice(&2u32.to_le_bytes()); // nlink
                attr[80..84].copy_from_slice(&4096u32.to_le_bytes()); // blksize
                Some(attr)
            }
            FUSE_COV_ID => {
                attr[8..16].copy_from_slice(&self.cov_size.to_le_bytes()); // size
                attr[16..24].copy_from_slice(&(self.cov_size / 512).to_le_bytes()); // blocks
                attr[60..64].copy_from_slice(&(S_IFREG | 0o666).to_le_bytes()); // mode
                attr[64..68].copy_from_slice(&1u32.to_le_bytes()); // nlink
                attr[80..84].copy_from_slice(&4096u32.to_le_bytes()); // blksize
                if self.files_enabled || self.rootfs_enabled {
                    // Per-inode DAX for `/cov` only when mounted `-o dax=inode`.
                    attr[84..88].copy_from_slice(&FUSE_ATTR_DAX.to_le_bytes());
                }
                Some(attr)
            }
            FUSE_FILES_ID if self.files_enabled => {
                let mode = self
                    .mounted_files
                    .as_ref()
                    .and_then(|t| t.get_ino(FUSE_FILES_ID))
                    .map_or(0o555, |e| match e.kind {
                        MountedEntryKind::Dir { mode, .. } => mode & 0o777,
                        _ => 0o555,
                    });
                attr[60..64].copy_from_slice(&(S_IFDIR | mode).to_le_bytes());
                attr[64..68].copy_from_slice(&2u32.to_le_bytes());
                attr[80..84].copy_from_slice(&4096u32.to_le_bytes());
                Some(attr)
            }
            ino if self.rootfs_enabled && is_rootfs_ino(ino) => {
                let inode = self.mounted_rootfs.as_ref()?.get_ino(ino)?;
                let size = inode.size();
                let rdev = inode.rdev();
                attr[8..16].copy_from_slice(&size.to_le_bytes());
                attr[16..24].copy_from_slice(&size.div_ceil(512).to_le_bytes());
                attr[60..64]
                    .copy_from_slice(&(inode.s_ifmt() | (inode.mode & 0o7777)).to_le_bytes());
                attr[64..68].copy_from_slice(&inode.nlink.max(1).to_le_bytes());
                attr[68..72].copy_from_slice(&inode.uid.to_le_bytes());
                attr[72..76].copy_from_slice(&inode.gid.to_le_bytes());
                attr[76..80].copy_from_slice(&rdev.to_le_bytes());
                attr[80..84].copy_from_slice(&4096u32.to_le_bytes());
                Some(attr)
            }
            ino if self.files_enabled && is_files_ino(ino) => {
                let entry = self.mounted_files.as_ref()?.get_ino(ino)?;
                match &entry.kind {
                    MountedEntryKind::Dir { mode, .. } => {
                        attr[60..64].copy_from_slice(&(S_IFDIR | (mode & 0o777)).to_le_bytes());
                        attr[64..68].copy_from_slice(&2u32.to_le_bytes());
                        attr[80..84].copy_from_slice(&4096u32.to_le_bytes());
                    }
                    MountedEntryKind::File { mode, size, .. } => {
                        attr[8..16].copy_from_slice(&size.to_le_bytes());
                        attr[16..24].copy_from_slice(&size.div_ceil(512).to_le_bytes());
                        attr[60..64].copy_from_slice(&(S_IFREG | (mode & 0o555)).to_le_bytes());
                        attr[64..68].copy_from_slice(&1u32.to_le_bytes());
                        attr[80..84].copy_from_slice(&4096u32.to_le_bytes());
                    }
                    MountedEntryKind::Symlink { mode, target, .. } => {
                        let size = target.len() as u64;
                        attr[8..16].copy_from_slice(&size.to_le_bytes());
                        attr[60..64].copy_from_slice(&(S_IFLNK | (mode & 0o777)).to_le_bytes());
                        attr[64..68].copy_from_slice(&1u32.to_le_bytes());
                        attr[80..84].copy_from_slice(&4096u32.to_le_bytes());
                    }
                }
                Some(attr)
            }
            _ => None,
        }
    }
}

fn is_write_open_flags(flags: u32) -> bool {
    (flags & LINUX_O_ACCMODE) != 0
        || (flags & (LINUX_O_CREAT | LINUX_O_TRUNC | LINUX_O_APPEND)) != 0
}

fn fuse_entry_reply(unique: u64, nodeid: u64, attr: &[u8; 88]) -> Vec<u8> {
    // `fuse_entry_out`: nodeid(8), generation(8), entry_valid(8), attr_valid(8),
    // entry_valid_nsec(4), attr_valid_nsec(4), attr(88).
    let mut out = [0u8; 40 + 88];
    out[0..8].copy_from_slice(&nodeid.to_le_bytes());
    out[8..16].copy_from_slice(&1u64.to_le_bytes());
    out[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    out[24..32].copy_from_slice(&u64::MAX.to_le_bytes());
    out[40..40 + 88].copy_from_slice(attr);
    fuse_ok(unique, &out)
}

/// Negative dentry reply (`nodeid = 0`, `entry_valid = u64::MAX`) so Linux
/// FUSE caches missing `/rootfs` paths in kernel dcache and avoids repeat
/// `ENOENT` VM exits (e.g. `node_modules` module resolution).
fn fuse_negative_entry_reply(unique: u64) -> Vec<u8> {
    let mut out = [0u8; 40 + 88];
    out[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    fuse_ok(unique, &out)
}

/// Removes or splits any non-identity mappings overlapping `[start, start + len)`.
fn clear_dax_range(mappings: &mut BTreeMap<u64, DaxMapping>, start: u64, len: u64) {
    let end = start + len;
    let overlapping: Vec<(u64, DaxMapping)> = mappings
        .iter()
        .filter(|&(&m_start, m)| m_start < end && m_start + m.len > start)
        .map(|(&k, &v)| (k, v))
        .collect();
    for (m_start, m) in overlapping {
        mappings.remove(&m_start);
        let m_end = m_start + m.len;
        if m_start < start {
            mappings.insert(
                m_start,
                DaxMapping {
                    foffset: m.foffset,
                    len: start - m_start,
                },
            );
        }
        if m_end > end {
            let delta = end - m_start;
            mappings.insert(
                end,
                DaxMapping {
                    foffset: m.foffset + delta,
                    len: m_end - end,
                },
            );
        }
    }
}

/// Validates a DAX mapping table against `cov_size` and `min_align` (bounds,
/// non-zero length, alignment, non-overlap, and maximum entry count).
pub fn validate_dax_mappings(
    cov_size: u64,
    mappings: &BTreeMap<u64, DaxMapping>,
    min_align: u64,
) -> Result<()> {
    if min_align == 0 || !min_align.is_power_of_two() {
        bail!("invalid DAX alignment {min_align}");
    }
    if mappings.len() > MAX_DAX_MAPPINGS {
        bail!(
            "virtio-fs DAX mapping count ({}) exceeds limit ({MAX_DAX_MAPPINGS})",
            mappings.len()
        );
    }
    let mut prev_end = 0u64;
    for (&moffset, &m) in mappings {
        if m.len == 0 {
            bail!("virtio-fs DAX mapping at moffset={moffset:#x} has zero length");
        }
        if !moffset.is_multiple_of(min_align)
            || !m.foffset.is_multiple_of(min_align)
            || !m.len.is_multiple_of(min_align)
        {
            bail!(
                "virtio-fs DAX mapping (moffset={moffset:#x}, foffset={:#x}, len={:#x}) \
                 is not aligned to {min_align:#x}",
                m.foffset,
                m.len
            );
        }
        let Some(m_end) = moffset.checked_add(m.len) else {
            bail!("virtio-fs DAX mapping moffset+len overflow");
        };
        let Some(f_end) = m.foffset.checked_add(m.len) else {
            bail!("virtio-fs DAX mapping foffset+len overflow");
        };
        if m_end > cov_size || f_end > cov_size {
            bail!(
                "virtio-fs DAX mapping (moffset={moffset:#x}, foffset={:#x}, len={:#x}) \
                 exceeds coverage window ({cov_size:#x})",
                m.foffset,
                m.len
            );
        }
        if moffset < prev_end {
            bail!(
                "virtio-fs DAX mapping at moffset={moffset:#x} overlaps previous end {prev_end:#x}"
            );
        }
        prev_end = m_end;
    }
    Ok(())
}

/// Maximum number of [`DaxSlotSegment`]s [`dax_slot_segments_for`] can emit:
/// at most `2 * MAX_DAX_MAPPINGS + 1` base segments, plus at most one split
/// per non-identity mapping and one across the identity gap.
pub const MAX_DAX_SLOT_SEGMENTS: usize = 3 * MAX_DAX_MAPPINGS + 2;

/// Partitions `[0, cov_size)` into contiguous [`DaxSegment`]s from a map of
/// active non-identity remappings. Callers must validate `mappings` with
/// [`validate_dax_mappings`] first.
pub fn dax_segments_for(cov_size: u64, mappings: &BTreeMap<u64, DaxMapping>) -> Vec<DaxSegment> {
    let mut segs = Vec::new();
    let mut cursor = 0u64;
    for (&moffset, &m) in mappings {
        if moffset > cursor {
            segs.push(DaxSegment {
                moffset: cursor,
                len: moffset - cursor,
                foffset: cursor,
            });
        }
        segs.push(DaxSegment {
            moffset,
            len: m.len,
            foffset: m.foffset,
        });
        cursor = moffset.saturating_add(m.len);
    }
    if cursor < cov_size {
        segs.push(DaxSegment {
            moffset: cursor,
            len: cov_size - cursor,
            foffset: cursor,
        });
    }
    segs
}

/// Partitions `[0, cov_size)` into contiguous [`DaxSlotSegment`]s split at the
/// control/counter boundary (`COUNTERS_OFFSET`, rounded up to `align`) in
/// backing `foffset` space so the write-only SanCov counter arena stays out of
/// hypervisor dirty-page tracking on KVM and HVF.
pub fn dax_slot_segments_for(
    cov_size: u64,
    mappings: &BTreeMap<u64, DaxMapping>,
    align: u64,
) -> Vec<DaxSlotSegment> {
    let split = (crate::coverage::COUNTERS_OFFSET as u64).next_multiple_of(align.max(1));
    let base = dax_segments_for(cov_size, mappings);
    let mut out = Vec::with_capacity(base.len() + 2);
    for seg in base {
        let f_end = seg.foffset.saturating_add(seg.len);
        if f_end <= split {
            out.push(DaxSlotSegment {
                moffset: seg.moffset,
                len: seg.len,
                foffset: seg.foffset,
                dirty_log: true,
            });
        } else if seg.foffset >= split {
            out.push(DaxSlotSegment {
                moffset: seg.moffset,
                len: seg.len,
                foffset: seg.foffset,
                dirty_log: false,
            });
        } else {
            let ctrl_len = split - seg.foffset;
            out.push(DaxSlotSegment {
                moffset: seg.moffset,
                len: ctrl_len,
                foffset: seg.foffset,
                dirty_log: true,
            });
            out.push(DaxSlotSegment {
                moffset: seg.moffset + ctrl_len,
                len: seg.len - ctrl_len,
                foffset: split,
                dirty_log: false,
            });
        }
    }
    out
}

fn fuse_ok(unique: u64, payload: &[u8]) -> Vec<u8> {
    let total = FUSE_OUT_HEADER_LEN + payload.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&unique.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn fuse_error(unique: u64, err: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(FUSE_OUT_HEADER_LEN);
    out.extend_from_slice(&(FUSE_OUT_HEADER_LEN as u32).to_le_bytes());
    out.extend_from_slice(&err.to_le_bytes());
    out.extend_from_slice(&unique.to_le_bytes());
    out
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio_mmio::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    const RAM_BASE: u64 = 0x4000_0000;
    const COV_ADDR: u64 = 0x4fc0_0000;
    const COV_SIZE: u64 = 4 << 20;

    fn write_bytes(ram: &mut Mapping, gpa: u64, data: &[u8]) {
        let off = (gpa - RAM_BASE) as usize;
        ram.as_mut_slice()[off..off + data.len()].copy_from_slice(data);
    }

    fn read_bytes(ram: &Mapping, gpa: u64, len: usize) -> Vec<u8> {
        let off = (gpa - RAM_BASE) as usize;
        ram.as_slice()[off..off + len].to_vec()
    }

    #[derive(Clone, Copy)]
    struct TestQueue {
        desc: u64,
        avail: u64,
        used: u64,
    }

    fn setup_queue(vfs: &mut VirtioFs, ram: &mut Mapping, qsel: u32, q: TestQueue) {
        vfs.write(REG_QUEUE_SEL, u64::from(qsel), RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_NUM, 16, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DESC_LOW, q.desc & 0xffff_ffff, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DESC_HIGH, q.desc >> 32, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DRIVER_LOW, q.avail & 0xffff_ffff, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DRIVER_HIGH, q.avail >> 32, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DEVICE_LOW, q.used & 0xffff_ffff, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_DEVICE_HIGH, q.used >> 32, RAM_BASE, ram).unwrap();
        vfs.write(REG_QUEUE_READY, 1, RAM_BASE, ram).unwrap();
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "test helper mirrors FUSE request header and DAX callback parameters"
    )]
    fn submit_fuse_with_dax<F>(
        vfs: &mut VirtioFs,
        ram: &mut Mapping,
        q: TestQueue,
        slot: u16,
        opcode: u32,
        nodeid: u64,
        body: &[u8],
        on_dax: F,
    ) -> (i32, Vec<u8>, MmioWriteOutcome)
    where
        F: FnMut(&BTreeMap<u64, DaxMapping>, &BTreeMap<u64, DaxMapping>) -> Result<()>,
    {
        let req_gpa = RAM_BASE + 0x10_0000;
        let resp_gpa = RAM_BASE + 0x11_0000;
        let req_len = FUSE_IN_HEADER_LEN + body.len();
        let mut req = vec![0u8; req_len];
        req[0..4].copy_from_slice(&(req_len as u32).to_le_bytes());
        req[4..8].copy_from_slice(&opcode.to_le_bytes());
        req[8..16].copy_from_slice(&u64::from(slot + 1).to_le_bytes());
        req[16..24].copy_from_slice(&nodeid.to_le_bytes());
        req[FUSE_IN_HEADER_LEN..].copy_from_slice(body);
        write_bytes(ram, req_gpa, &req);
        write_bytes(ram, resp_gpa, &[0u8; 4096]);

        let mut d0 = [0u8; 16];
        d0[0..8].copy_from_slice(&req_gpa.to_le_bytes());
        d0[8..12].copy_from_slice(&(req.len() as u32).to_le_bytes());
        d0[12..14].copy_from_slice(&VRING_DESC_F_NEXT.to_le_bytes());
        d0[14..16].copy_from_slice(&1u16.to_le_bytes());
        write_bytes(ram, q.desc, &d0);

        let mut d1 = [0u8; 16];
        d1[0..8].copy_from_slice(&resp_gpa.to_le_bytes());
        d1[8..12].copy_from_slice(&4096u32.to_le_bytes());
        d1[12..14].copy_from_slice(&VRING_DESC_F_WRITE.to_le_bytes());
        write_bytes(ram, q.desc + 16, &d1);

        write_bytes(ram, q.avail + 4 + u64::from(slot % 16) * 2, &0u16.to_le_bytes());
        write_bytes(ram, q.avail + 2, &(slot + 1).to_le_bytes());

        let outcome = vfs
            .write_with_dax(REG_QUEUE_NOTIFY, 1, RAM_BASE, ram, 4096, on_dax)
            .unwrap();
        let used_idx = u16::from_le_bytes(read_bytes(ram, q.used + 2, 2).try_into().unwrap());
        assert_eq!(used_idx, slot + 1);

        let hdr = read_bytes(ram, resp_gpa, FUSE_OUT_HEADER_LEN);
        let total = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        let err = i32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let payload =
            read_bytes(ram, resp_gpa + FUSE_OUT_HEADER_LEN as u64, total - FUSE_OUT_HEADER_LEN);
        (err, payload, outcome)
    }

    fn submit_fuse(
        vfs: &mut VirtioFs,
        ram: &mut Mapping,
        q: TestQueue,
        slot: u16,
        opcode: u32,
        nodeid: u64,
        body: &[u8],
    ) -> (i32, Vec<u8>, MmioWriteOutcome) {
        submit_fuse_with_dax(vfs, ram, q, slot, opcode, nodeid, body, |_, _| Ok(()))
    }

    #[test]
    fn virtio_fs_shm_and_fuse_dax_lifecycle() {
        let mut ram = Mapping::anonymous(16 << 20).unwrap();
        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);

        assert_eq!(vfs.read(REG_MAGIC, 4), u64::from(VIRTIO_MMIO_MAGIC));
        assert_eq!(vfs.read(REG_VERSION, 4), 2);
        assert_eq!(vfs.read(REG_DEVICE_ID, 4), u64::from(VIRTIO_ID_FS));
        assert_eq!(vfs.read(REG_CONFIG_BASE, 4), u64::from(u32::from_le_bytes(*b"fals")));

        vfs.write(REG_SHM_SEL, 0, RAM_BASE, &mut ram).unwrap();
        let shm_len = vfs.read(REG_SHM_LEN_LOW, 4) | (vfs.read(REG_SHM_LEN_HIGH, 4) << 32);
        let shm_base = vfs.read(REG_SHM_BASE_LOW, 4) | (vfs.read(REG_SHM_BASE_HIGH, 4) << 32);
        assert_eq!(shm_len, COV_SIZE);
        assert_eq!(shm_base, COV_ADDR);

        vfs.write(REG_SHM_SEL, 1, RAM_BASE, &mut ram).unwrap();
        assert_eq!(vfs.read(REG_SHM_LEN_LOW, 4), u64::from(u32::MAX));

        let q = TestQueue {
            desc: RAM_BASE + 0x1_0000,
            avail: RAM_BASE + 0x2_0000,
            used: RAM_BASE + 0x3_0000,
        };
        setup_queue(&mut vfs, &mut ram, 1, q);

        let mut init_body = [0u8; 16];
        init_body[0..4].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
        init_body[4..8].copy_from_slice(&41u32.to_le_bytes());
        let (err, _, out) = submit_fuse(&mut vfs, &mut ram, q, 0, FUSE_INIT, 0, &init_body);
        assert_eq!(err, 0);
        assert_eq!(out.irq_level, Some(true));
        vfs.write(REG_INTERRUPT_ACK, INT_VRING as u64, RAM_BASE, &mut ram).unwrap();

        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 1, FUSE_LOOKUP, FUSE_ROOT_ID, b"nope\0");
        assert_eq!(err, -ENOENT);

        let (err, entry, _) = submit_fuse(&mut vfs, &mut ram, q, 2, FUSE_LOOKUP, FUSE_ROOT_ID, b"cov\0");
        assert_eq!(err, 0);
        let nodeid = u64::from_le_bytes(entry[0..8].try_into().unwrap());
        assert_eq!(nodeid, FUSE_COV_ID);

        let (err, open_out, _) = submit_fuse(&mut vfs, &mut ram, q, 3, FUSE_OPEN, FUSE_COV_ID, &[0u8; 8]);
        assert_eq!(err, 0);
        let fh = u64::from_le_bytes(open_out[0..8].try_into().unwrap());

        let mut map_in = [0u8; 40];
        map_in[0..8].copy_from_slice(&fh.to_le_bytes());
        map_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        map_in[16..24].copy_from_slice(&(2u64 << 20).to_le_bytes());
        map_in[32..40].copy_from_slice(&0u64.to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 4, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, 0);
        assert!(vfs.dax_mappings().is_empty());

        // Non-identity DAX mapping records the remap and translates IPAs to backing offsets.
        map_in[8..16].copy_from_slice(&(2u64 << 20).to_le_bytes());
        map_in[32..40].copy_from_slice(&0u64.to_le_bytes());
        let mut applied = 0usize;
        let (err, _, _) = submit_fuse_with_dax(
            &mut vfs,
            &mut ram,
            q,
            5,
            FUSE_SETUPMAPPING,
            FUSE_COV_ID,
            &map_in,
            |_, m| {
                applied = m.len();
                Ok(())
            },
        );
        assert_eq!(err, 0);
        assert_eq!(applied, 1);
        assert_eq!(vfs.dax_mappings().len(), 1);
        assert_eq!(vfs.translate_dax_ipa(COV_ADDR + 0x1000), COV_ADDR + (2 << 20) + 0x1000);

        // Backend failure returns -EOPNOTSUPP without mutating dax_mappings or crashing.
        map_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        map_in[32..40].copy_from_slice(&(2u64 << 20).to_le_bytes());
        let (err, _, _) = submit_fuse_with_dax(
            &mut vfs,
            &mut ram,
            q,
            6,
            FUSE_SETUPMAPPING,
            FUSE_COV_ID,
            &map_in,
            |_, _| anyhow::bail!("backend rejected remap"),
        );
        assert_eq!(err, -EOPNOTSUPP);
        assert_eq!(vfs.dax_mappings().len(), 1);

        // FUSE_REMOVEMAPPING tears down the active non-identity mapping.
        let mut unmap_in = [0u8; 4 + 16];
        unmap_in[0..4].copy_from_slice(&1u32.to_le_bytes());
        unmap_in[4..12].copy_from_slice(&0u64.to_le_bytes());
        unmap_in[12..20].copy_from_slice(&(2u64 << 20).to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 7, FUSE_REMOVEMAPPING, FUSE_COV_ID, &unmap_in);
        assert_eq!(err, 0);
        assert!(vfs.dax_mappings().is_empty());
        assert_eq!(vfs.translate_dax_ipa(COV_ADDR + 0x1000), COV_ADDR + 0x1000);

        // Out-of-bounds fails with -EINVAL.
        map_in[16..24].copy_from_slice(&(8u64 << 20).to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 8, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, -EINVAL);
    }

    #[test]
    fn reset_deasserts_active_irq_and_rejects_unaligned_or_zero_dax_mapping() {
        const RAM_BASE: u64 = 0x4000_0000;
        const COV_ADDR: u64 = RAM_BASE + 0x20_0000;
        const COV_SIZE: u64 = 4 << 20;

        let mut ram = Mapping::anonymous(8 << 20).unwrap();
        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);
        let q = TestQueue {
            desc: RAM_BASE + 0x1_0000,
            avail: RAM_BASE + 0x2_0000,
            used: RAM_BASE + 0x3_0000,
        };
        setup_queue(&mut vfs, &mut ram, 1, q);

        // Zero-length or unaligned FUSE_SETUPMAPPING must fail with -EINVAL.
        let mut map_in = [0u8; 40];
        map_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        map_in[16..24].copy_from_slice(&0u64.to_le_bytes()); // len = 0
        map_in[32..40].copy_from_slice(&0u64.to_le_bytes());
        let (err, _, out) = submit_fuse(&mut vfs, &mut ram, q, 0, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, -EINVAL, "zero-length FUSE_SETUPMAPPING must be rejected");
        assert_eq!(out.irq_level, Some(true));

        // Unaligned offset (0x100) must also fail with -EINVAL.
        map_in[8..16].copy_from_slice(&0x100u64.to_le_bytes());
        map_in[16..24].copy_from_slice(&4096u64.to_le_bytes());
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 1, FUSE_SETUPMAPPING, FUSE_COV_ID, &map_in);
        assert_eq!(err, -EINVAL, "unaligned FUSE_SETUPMAPPING must be rejected");

        // Now reset while IRQ is still asserted: must emit Some(false) to deassert the line!
        let reset_out = vfs.write(REG_STATUS, 0, RAM_BASE, &mut ram).unwrap();
        assert_eq!(
            reset_out.irq_level,
            Some(false),
            "device reset while IRQ is asserted must emit Some(false)"
        );
    }

    #[test]
    fn validate_rejects_malformed_snapshot_dax_mappings_and_region_mismatch() {
        const COV_ADDR: u64 = 0x4fc0_0000;
        const COV_SIZE: u64 = 4 << 20;

        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);
        assert!(vfs.validate(16384).is_ok());
        assert!(vfs.validate_against_region(COV_ADDR, COV_SIZE, 16384).is_ok());
        assert!(vfs.validate_against_region(COV_ADDR + 0x1000, COV_SIZE, 16384).is_err());

        // Out-of-bounds foffset (would construct host_src past dev.ram).
        vfs.dax_mappings.insert(
            0,
            DaxMapping {
                foffset: COV_SIZE,
                len: 16384,
            },
        );
        assert!(vfs.validate(16384).is_err());
        vfs.dax_mappings.clear();

        // Overlapping moffset ranges.
        vfs.dax_mappings.insert(
            0,
            DaxMapping {
                foffset: 2 << 20,
                len: 2 << 20,
            },
        );
        vfs.dax_mappings.insert(
            1 << 20,
            DaxMapping {
                foffset: 0,
                len: 1 << 20,
            },
        );
        assert!(vfs.validate(16384).is_err());
        vfs.dax_mappings.clear();

        // Unaligned mapping (4 KiB aligned, not 16 KiB aligned).
        vfs.dax_mappings.insert(
            4096,
            DaxMapping {
                foffset: 2 << 20,
                len: 4096,
            },
        );
        assert!(vfs.validate(4096).is_ok());
        assert!(vfs.validate(16384).is_err());
        vfs.dax_mappings.clear();

        // Overflowing foffset + len.
        vfs.dax_mappings.insert(
            0,
            DaxMapping {
                foffset: u64::MAX - 4095,
                len: 16384,
            },
        );
        assert!(vfs.validate(4096).is_err());
    }

    #[test]
    fn dax_slot_segments_split_control_and_counters() {
        let cov_size = 4u64 << 20;
        let empty = BTreeMap::new();

        // 4 KiB and 16 KiB hosts split at exact COUNTERS_OFFSET (0x28000).
        for align in [4096u64, 16384u64] {
            let segs = dax_slot_segments_for(cov_size, &empty, align);
            assert_eq!(
                segs,
                vec![
                    DaxSlotSegment {
                        moffset: 0,
                        len: 0x28000,
                        foffset: 0,
                        dirty_log: true,
                    },
                    DaxSlotSegment {
                        moffset: 0x28000,
                        len: cov_size - 0x28000,
                        foffset: 0x28000,
                        dirty_log: false,
                    },
                ]
            );
        }

        // 64 KiB hosts align the split up to 0x30000 so memslots remain host-page aligned.
        let segs_64k = dax_slot_segments_for(cov_size, &empty, 65536);
        assert_eq!(segs_64k.len(), 2);
        assert_eq!((segs_64k[0].len, segs_64k[0].dirty_log), (0x30000, true));
        assert_eq!(
            (segs_64k[1].moffset, segs_64k[1].foffset, segs_64k[1].dirty_log),
            (0x30000, 0x30000, false)
        );

        // Non-identity remap straddling 0x28000 splits cleanly at backing 0x28000.
        let mut mappings = BTreeMap::new();
        mappings.insert(
            0x10_0000,
            DaxMapping {
                foffset: 0x20000,
                len: 0x20000,
            },
        );
        let segs = dax_slot_segments_for(cov_size, &mappings, 4096);
        let total: u64 = segs.iter().map(|s| s.len).sum();
        assert_eq!(total, cov_size);
        let mut cursor = 0u64;
        for s in &segs {
            assert_eq!(s.moffset, cursor);
            cursor += s.len;
            if s.dirty_log {
                assert!(s.foffset + s.len <= 0x28000);
            } else {
                assert!(s.foffset >= 0x28000);
            }
        }
        assert!(
            segs.iter()
                .any(|s| s.moffset == 0x10_0000 && s.len == 0x8000 && s.dirty_log)
        );
        assert!(
            segs.iter()
                .any(|s| s.moffset == 0x10_8000 && s.len == 0x18000 && !s.dirty_log)
        );
    }

    fn build_test_tree(files: &[(&str, &[u8])]) -> Arc<MountedFilesTree> {
        let mut data = Vec::new();
        let mut by_ino = BTreeMap::new();
        let mut by_path = BTreeMap::new();
        by_ino.insert(
            FUSE_FILES_ID,
            MountedEntry {
                ino: FUSE_FILES_ID,
                parent_ino: FUSE_ROOT_ID,
                path: String::new(),
                kind: MountedEntryKind::Dir {
                    mode: 0o555,
                    children: BTreeMap::new(),
                },
            },
        );
        by_path.insert(String::new(), FUSE_FILES_ID);

        for &(rel, bytes) in files {
            let parts: Vec<&str> = rel.split('/').collect();
            let mut parent_path = String::new();
            for dir in &parts[..parts.len() - 1] {
                let cur = if parent_path.is_empty() {
                    (*dir).to_string()
                } else {
                    format!("{parent_path}/{dir}")
                };
                if !by_path.contains_key(&cur) {
                    let parent_ino = by_path[&parent_path];
                    let ino = path_inode(&cur);
                    by_path.insert(cur.clone(), ino);
                    if let MountedEntryKind::Dir { children, .. } =
                        &mut by_ino.get_mut(&parent_ino).unwrap().kind
                    {
                        children.insert((*dir).to_string(), ino);
                    }
                    by_ino.insert(
                        ino,
                        MountedEntry {
                            ino,
                            parent_ino,
                            path: cur.clone(),
                            kind: MountedEntryKind::Dir {
                                mode: 0o555,
                                children: BTreeMap::new(),
                            },
                        },
                    );
                }
                parent_path = cur;
            }
            let parent_ino = by_path[&parent_path];
            let name = parts[parts.len() - 1];
            let ino = path_inode(rel);
            let data_offset = data.len() as u64;
            data.extend_from_slice(bytes);
            let content_hash = *blake3::hash(bytes).as_bytes();
            by_path.insert(rel.to_string(), ino);
            if let MountedEntryKind::Dir { children, .. } =
                &mut by_ino.get_mut(&parent_ino).unwrap().kind
            {
                children.insert(name.to_string(), ino);
            }
            by_ino.insert(
                ino,
                MountedEntry {
                    ino,
                    parent_ino,
                    path: rel.to_string(),
                    kind: MountedEntryKind::File {
                        mode: 0o444,
                        size: bytes.len() as u64,
                        content_hash,
                        data_offset,
                    },
                },
            );
        }
        let bundle_hash = *blake3::hash(&data).as_bytes();
        Arc::new(MountedFilesTree {
            bundle_hash,
            by_ino,
            by_path,
            data: Arc::from(data),
        })
    }

    #[test]
    fn virtio_fs_files_serves_ro_tree_tracks_read_set_and_enforces_erofs() {
        let mut ram = Mapping::anonymous(16 << 20).unwrap();
        let tree1 = build_test_tree(&[
            ("build/entrypoint.ts", b"console.log('v1');\n"),
            ("build/tests/a.spec.ts", b"test('a', 1);\n"),
        ]);
        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);
        vfs.enable_files(Some(Arc::clone(&tree1)));

        let q = TestQueue {
            desc: RAM_BASE + 0x1_0000,
            avail: RAM_BASE + 0x2_0000,
            used: RAM_BASE + 0x3_0000,
        };
        setup_queue(&mut vfs, &mut ram, 1, q);

        // /cov sets FUSE_ATTR_DAX when files_enabled is true.
        let (err, cov_entry, _) =
            submit_fuse(&mut vfs, &mut ram, q, 0, FUSE_LOOKUP, FUSE_ROOT_ID, b"cov\0");
        assert_eq!(err, 0);
        let cov_flags = le_u32(&cov_entry[40 + 84..40 + 88]);
        assert_eq!(cov_flags & FUSE_ATTR_DAX, FUSE_ATTR_DAX);

        // /files does NOT set FUSE_ATTR_DAX.
        let (err, files_entry, _) =
            submit_fuse(&mut vfs, &mut ram, q, 1, FUSE_LOOKUP, FUSE_ROOT_ID, b"files\0");
        assert_eq!(err, 0);
        assert_eq!(le_u64(&files_entry[0..8]), FUSE_FILES_ID);
        assert_eq!(le_u32(&files_entry[40 + 84..40 + 88]) & FUSE_ATTR_DAX, 0);

        // Traverse /files/build -> entrypoint.ts and read it, plus lookup /files/build/tests dir only.
        let (err, build_entry, _) =
            submit_fuse(&mut vfs, &mut ram, q, 2, FUSE_LOOKUP, FUSE_FILES_ID, b"build\0");
        assert_eq!(err, 0);
        let build_ino = le_u64(&build_entry[0..8]);

        let (err, ep_entry, _) =
            submit_fuse(&mut vfs, &mut ram, q, 3, FUSE_LOOKUP, build_ino, b"entrypoint.ts\0");
        assert_eq!(err, 0);
        let ep_ino = le_u64(&ep_entry[0..8]);

        // Write-flag open must fail with -EROFS.
        let mut wr_flags = [0u8; 8];
        wr_flags[0..4].copy_from_slice(&1u32.to_le_bytes()); // O_WRONLY
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 4, FUSE_OPEN, ep_ino, &wr_flags);
        assert_eq!(err, -EROFS);

        // Read-only open succeeds with FOPEN_KEEP_CACHE and reads exact bytes.
        let (err, open_out, _) = submit_fuse(&mut vfs, &mut ram, q, 5, FUSE_OPEN, ep_ino, &[0u8; 8]);
        assert_eq!(err, 0);
        let fh = le_u64(&open_out[0..8]);
        assert_eq!(le_u32(&open_out[8..12]) & FOPEN_KEEP_CACHE, FOPEN_KEEP_CACHE);

        let mut read_in = [0u8; 20];
        read_in[0..8].copy_from_slice(&fh.to_le_bytes());
        read_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        read_in[16..20].copy_from_slice(&64u32.to_le_bytes());
        let (err, bytes, _) = submit_fuse(&mut vfs, &mut ram, q, 6, FUSE_READ, ep_ino, &read_in);
        assert_eq!(err, 0);
        assert_eq!(bytes, b"console.log('v1');\n");

        // Negative lookup is recorded in read_set.
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 7, FUSE_LOOKUP, build_ino, b"nope\0");
        assert_eq!(err, -ENOENT);

        // Lookup tests dir (mount point), without listing or opening a.spec.ts.
        let (err, tests_entry, _) =
            submit_fuse(&mut vfs, &mut ram, q, 8, FUSE_LOOKUP, build_ino, b"tests\0");
        assert_eq!(err, 0);
        let tests_ino = le_u64(&tests_entry[0..8]);

        // Modifying untouched a.spec.ts & adding b.spec.ts keeps read_set valid!
        let tree2 = build_test_tree(&[
            ("build/entrypoint.ts", b"console.log('v1');\n"),
            ("build/tests/a.spec.ts", b"test('a', 2);\n"),
            ("build/tests/b.spec.ts", b"test('b', 3);\n"),
        ]);
        assert!(vfs.read_set().matches(&tree2));

        // Adding the previously-missing negative-looked-up file MUST invalidate!
        let tree_neg = build_test_tree(&[
            ("build/entrypoint.ts", b"console.log('v1');\n"),
            ("build/nope", b"surprise"),
            ("build/tests/a.spec.ts", b"test('a', 1);\n"),
        ]);
        assert!(!vfs.read_set().matches(&tree_neg));

        // Snapshot/restore preserves files_state cleanly and swaps to tree2 seamlessly.
        let saved_state = vfs.files_state().unwrap();
        let mut restored = VirtioFs::new(COV_ADDR, COV_SIZE);
        restored
            .restore_files_state(Some(saved_state), Some(Arc::clone(&tree1)))
            .unwrap();
        restored.attach_files(Arc::clone(&tree2)).unwrap();
        assert_eq!(restored.mounted_bundle_hash(), Some(tree2.bundle_hash));

        // After swapping to tree2, reading b.spec.ts under the SAME tests_ino works!
        setup_queue(&mut restored, &mut ram, 1, q);
        let (err, b_entry, _) =
            submit_fuse(&mut restored, &mut ram, q, 0, FUSE_LOOKUP, tests_ino, b"b.spec.ts\0");
        assert_eq!(err, 0);
        let b_ino = le_u64(&b_entry[0..8]);
        let (err, open_b, _) =
            submit_fuse(&mut restored, &mut ram, q, 1, FUSE_OPEN, b_ino, &[0u8; 8]);
        assert_eq!(err, 0);
        let fh_b = le_u64(&open_b[0..8]);
        read_in[0..8].copy_from_slice(&fh_b.to_le_bytes());
        let (err, bytes_b, _) =
            submit_fuse(&mut restored, &mut ram, q, 2, FUSE_READ, b_ino, &read_in);
        assert_eq!(err, 0);
        assert_eq!(bytes_b, b"test('b', 3);\n");

        // OPENDIR + READDIR records DirListed and invalidates when a sibling is added.
        let (err, od, _) =
            submit_fuse(&mut restored, &mut ram, q, 3, FUSE_OPENDIR, tests_ino, &[0u8; 8]);
        assert_eq!(err, 0);
        let dfh = le_u64(&od[0..8]);
        let mut rd_in = [0u8; 20];
        rd_in[0..8].copy_from_slice(&dfh.to_le_bytes());
        rd_in[8..16].copy_from_slice(&0u64.to_le_bytes());
        rd_in[16..20].copy_from_slice(&240u32.to_le_bytes());
        let (err, dir_buf, _) =
            submit_fuse(&mut restored, &mut ram, q, 4, FUSE_READDIR, tests_ino, &rd_in);
        assert_eq!(err, 0);
        assert!(!dir_buf.is_empty());
        let tree3 = build_test_tree(&[
            ("build/entrypoint.ts", b"console.log('v1');\n"),
            ("build/tests/a.spec.ts", b"test('a', 2);\n"),
            ("build/tests/b.spec.ts", b"test('b', 3);\n"),
            ("build/tests/c.spec.ts", b"test('c', 4);\n"),
        ]);
        assert!(
            !restored.read_set().matches(&tree3),
            "after READDIR of tests/, adding c.spec.ts must invalidate read_set"
        );

        // #8630: live swap onto a bundle contradicting read_set fails closed
        // and leaves the live device untouched with tree2.
        assert!(restored.attach_files(Arc::clone(&tree3)).is_err());
        assert_eq!(restored.mounted_bundle_hash(), Some(tree2.bundle_hash));

        // #8632: FUSE_STATFS reports a fixed inode count independent of bundle size.
        let (err, statfs_out, _) = submit_fuse(&mut restored, &mut ram, q, 5, FUSE_STATFS, 1, &[]);
        assert_eq!(err, 0);
        let files_count = le_u64(&statfs_out[24..32]);
        assert_eq!(files_count, 1_048_576);

        // #8631 & #8637: legacy !files_enabled rejects attach_files and returns
        // -ENOSYS for READ/READDIR/READLINK.
        let mut legacy = VirtioFs::new(COV_ADDR, COV_SIZE);
        assert!(legacy.attach_files(Arc::clone(&tree1)).is_err());
        setup_queue(&mut legacy, &mut ram, 1, q);
        let (err, _, _) = submit_fuse(&mut legacy, &mut ram, q, 0, FUSE_READ, FUSE_FILES_ID, &read_in);
        assert_eq!(err, -ENOSYS);
        let (err, _, _) = submit_fuse(&mut legacy, &mut ram, q, 1, FUSE_READDIR, FUSE_FILES_ID, &rd_in);
        assert_eq!(err, -ENOSYS);
        let (err, _, _) = submit_fuse(&mut legacy, &mut ram, q, 2, FUSE_READLINK, FUSE_FILES_ID, &[]);
        assert_eq!(err, -ENOSYS);

        // #8648: validate_files_state rejects open handle pointing to nonexistent inode.
        let mut bad_state = restored.files_state().unwrap();
        bad_state.open_ro_fhs.insert(
            999,
            OpenRoHandle {
                ino: 99999,
                is_dir: false,
            },
        );
        assert!(validate_files_state(&bad_state, &BTreeSet::new(), Some(&tree2)).is_err());

        // #8649: non-ASCII 64-byte string must return Err, never panic.
        let non_ascii_64 = "é".repeat(32);
        assert_eq!(non_ascii_64.len(), 64);
        assert!(parse_bundle_hash(&non_ascii_64).is_err());
    }

    #[test]
    fn fuse_read_set_first_mismatch_reports_exact_path_and_op() {
        let tree1 = build_test_tree(&[
            ("build/entrypoint.ts", b"console.log('v1');\n"),
            ("build/tests/a.spec.ts", b"test('a', 1);\n"),
        ]);
        let tree_edited = build_test_tree(&[
            ("build/entrypoint.ts", b"console.log('v1');\n"),
            ("build/tests/a.spec.ts", b"test('a', 2);\n"),
        ]);
        let tree_added = build_test_tree(&[
            ("build/entrypoint.ts", b"console.log('v1');\n"),
            ("build/tests/a.spec.ts", b"test('a', 1);\n"),
            ("build/tests/b.spec.ts", b"test('b', 1);\n"),
        ]);

        // File content mismatch
        let mut rs_file = FuseReadSet::default();
        let MountedEntryKind::File {
            mode,
            size,
            content_hash,
            ..
        } = tree1.get_path("build/tests/a.spec.ts").unwrap().kind
        else {
            panic!("expected file");
        };
        rs_file.record(
            "build/tests/a.spec.ts".into(),
            ObservedPath::File {
                mode,
                size,
                content_hash,
            },
        );
        assert!(rs_file.first_mismatch(&tree1).is_none());
        let m = rs_file.first_mismatch(&tree_edited).expect("file edited");
        assert_eq!(m.path, "build/tests/a.spec.ts");
        assert_eq!(m.op, "file");
        assert!(m.detail.contains("content"));

        // DirListed mismatch (added file)
        let mut rs_dir = FuseReadSet::default();
        let mut children = BTreeMap::new();
        children.insert("a.spec.ts".to_string(), DT_REG);
        rs_dir.record(
            "build/tests".into(),
            ObservedPath::DirListed {
                mode: 0o555,
                children,
            },
        );
        assert!(rs_dir.first_mismatch(&tree1).is_none());
        let m2 = rs_dir.first_mismatch(&tree_added).expect("dir entry added");
        assert_eq!(m2.path, "build/tests");
        assert_eq!(m2.op, "dir_listed");
        assert!(m2.detail.contains("b.spec.ts"));

        // Missing -> created mismatch
        let mut rs_missing = FuseReadSet::default();
        rs_missing.record("build/tests/b.spec.ts".into(), ObservedPath::Missing);
        assert!(rs_missing.first_mismatch(&tree1).is_none());
        let m3 = rs_missing.first_mismatch(&tree_added).expect("missing file created");
        assert_eq!(m3.path, "build/tests/b.spec.ts");
        assert_eq!(m3.op, "missing");
    }

    #[test]
    fn virtio_fs_rootfs_no_open_readdirplus_xattrs_and_hot_swap() {
        use crate::oci_layer::{
            OciLayerEntry, OciLayerEntryKind, OciLayerManifest, decode_layer_bytes,
            encode_layer_bytes,
        };

        let sh_bytes = b"#!/bin/sh\necho ok\n";
        let (l1_bytes, l1_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![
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
                        mode: 0o4755,
                        kind: OciLayerEntryKind::File {
                            size: sh_bytes.len() as u64,
                            content_hash: *blake3::hash(sh_bytes).as_bytes(),
                            data_offset: 0,
                        },
                        xattrs: vec![(b"security.capability".to_vec(), vec![0x01, 0x02])],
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
                ],
            },
            sh_bytes,
        )
        .unwrap();
        let l1 = decode_layer_bytes(l1_bytes, Some(l1_hash)).unwrap();

        let app1 = b"v1";
        let (l2a_bytes, l2a_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "app/main.js".into(),
                    uid: 1001,
                    gid: 65533,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: app1.len() as u64,
                        content_hash: *blake3::hash(app1).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            app1,
        )
        .unwrap();
        let l2a = decode_layer_bytes(l2a_bytes, Some(l2a_hash)).unwrap();
        let rootfs1 = StackedRootfsTree::from_layers(vec![Arc::clone(&l1), l2a]).unwrap();
        let files_tree = build_test_tree(&[("build/tests/a.spec.ts", b"test(1);\n")]);

        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);
        vfs.enable_files(Some(Arc::clone(&files_tree)));
        vfs.enable_rootfs(Arc::clone(&rootfs1));
        let mut ram = Mapping::anonymous(0x20_0000).unwrap();
        let q = TestQueue {
            desc: RAM_BASE + 0x1_0000,
            avail: RAM_BASE + 0x2_0000,
            used: RAM_BASE + 0x3_0000,
        };
        setup_queue(&mut vfs, &mut ram, 1, q);

        // FUSE_INIT negotiates READDIRPLUS + NO_OPEN + NO_OPENDIR + INODE_DAX.
        let mut init_in = [0u8; 24];
        init_in[0..4].copy_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
        init_in[4..8].copy_from_slice(&FUSE_KERNEL_MINOR_VERSION.to_le_bytes());
        let want_flags = FUSE_INIT_EXT
            | FUSE_DO_READDIRPLUS
            | FUSE_READDIRPLUS_AUTO
            | FUSE_NO_OPEN_SUPPORT
            | FUSE_NO_OPENDIR_SUPPORT;
        init_in[12..16].copy_from_slice(&want_flags.to_le_bytes());
        init_in[16..20].copy_from_slice(&FUSE_HAS_INODE_DAX_FLAGS2.to_le_bytes());
        let (err, init_out, _) = submit_fuse(&mut vfs, &mut ram, q, 0, FUSE_INIT, 0, &init_in);
        assert_eq!(err, 0);
        let neg_flags = le_u32(&init_out[12..16]);
        assert_eq!(neg_flags & want_flags, want_flags);

        // Lookup /rootfs and /rootfs/bin.
        let (err, entry, _) = submit_fuse(&mut vfs, &mut ram, q, 1, FUSE_LOOKUP, FUSE_ROOT_ID, b"rootfs\0");
        assert_eq!(err, 0);
        assert_eq!(le_u64(&entry[0..8]), FUSE_ROOTFS_ID);
        let (err, bin_entry, _) = submit_fuse(&mut vfs, &mut ram, q, 2, FUSE_LOOKUP, FUSE_ROOTFS_ID, b"bin\0");
        assert_eq!(err, 0);
        let bin_ino = le_u64(&bin_entry[0..8]);

        // OPENDIR returns -ENOSYS (no_opendir negotiated); stateless READDIRPLUS (fh=0) succeeds!
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 3, FUSE_OPENDIR, bin_ino, &[0u8; 8]);
        assert_eq!(err, -ENOSYS);
        let mut rd_in = [0u8; 24];
        rd_in[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let (err, rdp_out, _) = submit_fuse(&mut vfs, &mut ram, q, 4, FUSE_READDIRPLUS, bin_ino, &rd_in);
        assert_eq!(err, 0);
        assert!(!rdp_out.is_empty());

        // OPEN returns -ENOSYS (no_open negotiated); stateless READ (fh=0) on /rootfs/bin/sh returns bytes!
        let sh_ino = rootfs1.get_path("bin/sh").unwrap().ino;
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 5, FUSE_OPEN, sh_ino, &[0u8; 8]);
        assert_eq!(err, -ENOSYS);
        let mut read_in = [0u8; 24];
        read_in[16..20].copy_from_slice(&64u32.to_le_bytes());
        let (err, read_out, _) = submit_fuse(&mut vfs, &mut ram, q, 6, FUSE_READ, sh_ino, &read_in);
        assert_eq!(err, 0);
        assert_eq!(read_out, sh_bytes);

        // GETXATTR returns exact security.capability bytes and -ENODATA for absent xattr.
        let mut gx_in = Vec::new();
        gx_in.extend_from_slice(&64u32.to_le_bytes());
        gx_in.extend_from_slice(&0u32.to_le_bytes());
        gx_in.extend_from_slice(b"security.capability\0");
        let (err, xval, _) = submit_fuse(&mut vfs, &mut ram, q, 7, FUSE_GETXATTR, sh_ino, &gx_in);
        assert_eq!(err, 0);
        assert_eq!(xval, vec![0x01, 0x02]);
        let mut gx_miss = Vec::new();
        gx_miss.extend_from_slice(&64u32.to_le_bytes());
        gx_miss.extend_from_slice(&0u32.to_le_bytes());
        gx_miss.extend_from_slice(b"user.missing\0");
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 8, FUSE_GETXATTR, sh_ino, &gx_miss);
        assert_eq!(err, -ENODATA);

        // READDIRPLUS on `/files/build/tests` sets `entry_out.nodeid = 0` so untouched
        // `/files` children are NOT pre-populated into kernel icache.
        let tests_ino = files_tree.get_path("build/tests").unwrap().ino;
        let (err, files_rdp, _) =
            submit_fuse(&mut vfs, &mut ram, q, 9, FUSE_READDIRPLUS, tests_ino, &rd_in);
        assert_eq!(err, 0);
        // Every entry in `files_rdp` has `entry_out.nodeid == 0`.
        let mut off = 0usize;
        let mut seen = 0usize;
        while off < files_rdp.len() {
            assert_eq!(le_u64(&files_rdp[off..off + 8]), 0);
            let namelen = le_u32(&files_rdp[off + 128 + 16..off + 128 + 20]) as usize;
            let dirent_len = (24 + namelen + 7) & !7;
            off += 128 + dirent_len;
            seen += 1;
        }
        assert_eq!(seen, 3); // ., .., a.spec.ts

        // Rebuilding ONLY top layer l2 leaves observed `/rootfs/bin/sh` valid -> attach_rootfs succeeds!
        let app2 = b"v2-updated";
        let (l2b_bytes, l2b_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "app/main.js".into(),
                    uid: 1001,
                    gid: 65533,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: app2.len() as u64,
                        content_hash: *blake3::hash(app2).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            app2,
        )
        .unwrap();
        let l2b = decode_layer_bytes(l2b_bytes, Some(l2b_hash)).unwrap();
        let rootfs2 = StackedRootfsTree::from_layers(vec![l1, l2b]).unwrap();
        assert!(vfs.attach_rootfs(rootfs2).is_ok());
    }

    #[test]
    fn virtio_fs_rootfs_xattrs_enosys_negative_dentry_and_xattr_swap_rejection() {
        use crate::oci_layer::{
            OciLayerEntry, OciLayerEntryKind, OciLayerManifest, RootfsObservedPath,
            decode_layer_bytes, encode_layer_bytes,
        };

        let body = b"plain-file";
        let (l_no_xattr_bytes, l_no_xattr_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "etc/plain".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: body.len() as u64,
                        content_hash: *blake3::hash(body).as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            body,
        )
        .unwrap();
        let l_no_xattr = decode_layer_bytes(l_no_xattr_bytes, Some(l_no_xattr_hash)).unwrap();
        let rootfs_plain = StackedRootfsTree::from_layers(vec![Arc::clone(&l_no_xattr)]).unwrap();
        assert!(!rootfs_plain.has_any_xattrs());

        let mut vfs = VirtioFs::new(COV_ADDR, COV_SIZE);
        vfs.enable_rootfs(Arc::clone(&rootfs_plain));
        let mut ram = Mapping::anonymous(0x20_0000).unwrap();
        let q = TestQueue {
            desc: RAM_BASE + 0x1_0000,
            avail: RAM_BASE + 0x2_0000,
            used: RAM_BASE + 0x3_0000,
        };
        setup_queue(&mut vfs, &mut ram, 1, q);

        // Lookup a missing path under /rootfs: returns cached negative dentry
        // (err=0, nodeid=0, entry_valid=u64::MAX) and records Missing in rootfs_read_set.
        let (err, neg_entry, _) =
            submit_fuse(&mut vfs, &mut ram, q, 0, FUSE_LOOKUP, FUSE_ROOTFS_ID, b"nope\0");
        assert_eq!(err, 0);
        assert_eq!(le_u64(&neg_entry[0..8]), 0);
        assert_eq!(le_u64(&neg_entry[16..24]), u64::MAX);
        assert_eq!(
            vfs.rootfs_read_set().entries.get("nope"),
            Some(&RootfsObservedPath::Missing)
        );

        // GETXATTR and LISTXATTR return -ENOSYS when tree has no xattrs at all,
        // latching `xattrs_unsupported = true`.
        let plain_ino = rootfs_plain.get_path("etc/plain").unwrap().ino;
        let mut gx_in = Vec::new();
        gx_in.extend_from_slice(&64u32.to_le_bytes());
        gx_in.extend_from_slice(&0u32.to_le_bytes());
        gx_in.extend_from_slice(b"security.capability\0");
        let (err, _, _) = submit_fuse(&mut vfs, &mut ram, q, 1, FUSE_GETXATTR, plain_ino, &gx_in);
        assert_eq!(err, -ENOSYS);
        let (err, _, _) =
            submit_fuse(&mut vfs, &mut ram, q, 2, FUSE_LISTXATTR, plain_ino, &[0u8; 8]);
        assert_eq!(err, -ENOSYS);
        assert!(vfs.rootfs_state().unwrap().xattrs_unsupported);

        // 1. Hot-swap that creates previously-Missing `/nope` must be rejected cleanly.
        let (l_nope_bytes, l_nope_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "nope".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o644,
                    kind: OciLayerEntryKind::File {
                        size: 1,
                        content_hash: *blake3::hash(b"x").as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: Vec::new(),
                }],
            },
            b"x",
        )
        .unwrap();
        let l_nope = decode_layer_bytes(l_nope_bytes, Some(l_nope_hash)).unwrap();
        let rootfs_nope =
            StackedRootfsTree::from_layers(vec![Arc::clone(&l_no_xattr), l_nope]).unwrap();
        assert!(
            vfs.attach_rootfs(rootfs_nope).is_err(),
            "adding a previously-Missing path must be rejected"
        );

        // 2. Hot-swap that introduces xattrs after -ENOSYS was returned must be rejected cleanly.
        let (l_xattr_bytes, l_xattr_hash) = encode_layer_bytes(
            &OciLayerManifest {
                entries: vec![OciLayerEntry {
                    path: "bin/cap".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                    kind: OciLayerEntryKind::File {
                        size: 1,
                        content_hash: *blake3::hash(b"y").as_bytes(),
                        data_offset: 0,
                    },
                    xattrs: vec![(b"security.capability".to_vec(), vec![1, 2])],
                }],
            },
            b"y",
        )
        .unwrap();
        let l_xattr = decode_layer_bytes(l_xattr_bytes, Some(l_xattr_hash)).unwrap();
        let rootfs_xattr =
            StackedRootfsTree::from_layers(vec![Arc::clone(&l_no_xattr), l_xattr]).unwrap();
        assert!(rootfs_xattr.has_any_xattrs());
        let err = vfs
            .attach_rootfs(rootfs_xattr)
            .expect_err("introducing xattrs after -ENOSYS must be rejected");
        assert!(format!("{err:#}").contains("xattrs"));

        // 3. Post-error usability: live VirtioFs still holds original `rootfs_plain` intact.
        assert_eq!(
            vfs.rootfs_state().map(|s| s.layer_hashes),
            Some(rootfs_plain.layer_hashes.clone())
        );
        let (err, stat_out, _) =
            submit_fuse(&mut vfs, &mut ram, q, 3, FUSE_GETATTR, plain_ino, &[0u8; 16]);
        assert_eq!(err, 0);
        assert_eq!(le_u64(&stat_out[16..24]), plain_ino);
    }
}
