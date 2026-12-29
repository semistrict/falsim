//! Content-addressed immutable read-only file bundles (`.fbundle`) served over
//! `virtio-fs` `/files` and shared across snapshot restore, `FaultKind::MountFiles`,
//! deterministic replay, and `falsim gc`.
//!
//! Single authority: decoding and validation live in
//! [`falsim_vmm::virtio_fs::decode_bundle_bytes`] /
//! [`falsim_vmm::virtio_fs::load_bundle_file`] and are shared across all three
//! hypervisor backends, macOS HVF worker subprocesses, snapshot restore, and
//! `falsim gc`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
pub use falsim_vmm::virtio_fs::{
    BUNDLE_EXT, BUNDLE_MAGIC, BUNDLE_VERSION, BundleEntry, BundleEntryKind, BundleManifest,
    MAX_BUNDLE_ENTRIES, MountedFilesTree, bundle_path_in_dir, decode_bundle_bytes,
    format_bundle_hash, load_bundle_file, parse_bundle_hash,
};
use serde::{Deserialize, Serialize};

/// Maximum total bundle size allowed in a single sealed mount bundle (512 MiB).
const MAX_BUNDLE_BYTES: usize = 512 * 1024 * 1024;

/// One host file or directory to seal into a node's read-only `virtio-fs` tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMountSpec {
    /// Host file or directory path (already resolved to an absolute path).
    pub host_path: PathBuf,
    /// Absolute guest mount path (e.g. `"/build/tests"` or `"/build/entrypoint.ts"`).
    pub guest_path: String,
    /// Whether the mount was declared read-only (all `virtio-fs` `/files`
    /// mounts are enforced read-only inside the guest).
    #[serde(default = "default_true")]
    pub read_only: bool,
}

fn default_true() -> bool {
    true
}

/// Normalizes an absolute guest path (e.g. `"/build/tests/"`) into a relative
/// bundle path (`"build/tests"`), rejecting traversal, empty paths, or NULs.
pub fn normalize_guest_mount_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        bail!("invalid guest mount path {raw:?}");
    }
    if !raw.starts_with('/') {
        bail!("guest mount path {raw:?} must be absolute");
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(s) => {
                let text = s
                    .to_str()
                    .with_context(|| format!("non-UTF-8 component in guest path {raw:?}"))?;
                if text.is_empty() || text.contains('/') || text.contains('\0') {
                    bail!("invalid path component {text:?} in {raw:?}");
                }
                parts.push(text);
            }
            Component::ParentDir | Component::Prefix(_) => {
                bail!("guest mount path {raw:?} may not contain `..`");
            }
        }
    }
    if parts.is_empty() {
        bail!("guest mount path {raw:?} cannot mount over `/`");
    }
    Ok(parts.join("/"))
}

/// Returns the canonical path in `home.bundles()` for `bundle_hash`.
pub fn bundle_path(home: &crate::Home, bundle_hash: &[u8; 32]) -> PathBuf {
    bundle_path_in_dir(&home.bundles(), bundle_hash)
}

/// Seals a list of [`HostMountSpec`] entries from the host filesystem into a
/// deterministic content-addressed `.fbundle` stored under `home.bundles()`,
/// returning the parsed [`MountedFilesTree`] and its 32-byte BLAKE3 hash.
pub fn seal_mounts_to_bundle(
    home: &crate::Home,
    mounts: &[HostMountSpec],
) -> Result<(Arc<MountedFilesTree>, [u8; 32])> {
    let mut staged: BTreeMap<String, StagedEntry> = BTreeMap::new();
    let mut total_bytes: usize = 0;

    for mount in mounts {
        let norm_guest = normalize_guest_mount_path(&mount.guest_path)?;
        ensure_parent_dirs(&mut staged, &norm_guest)?;

        let meta = fs::metadata(&mount.host_path).with_context(|| {
            format!(
                "bind mount source {} does not exist",
                mount.host_path.display()
            )
        })?;
        if meta.is_file() {
            let bytes = fs::read(&mount.host_path).with_context(|| {
                format!("reading bind-mounted file {}", mount.host_path.display())
            })?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > MAX_BUNDLE_BYTES {
                bail!("sealed mount bundle exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)");
            }
            let mode = (meta.permissions().mode() & 0o555) | 0o444;
            insert_staged(&mut staged, norm_guest, StagedEntry::File { mode, bytes })?;
        } else if meta.is_dir() {
            let mode = (meta.permissions().mode() & 0o555) | 0o555;
            insert_staged(&mut staged, norm_guest.clone(), StagedEntry::Dir { mode })?;
            walk_host_dir(&mount.host_path, &norm_guest, &mut staged, &mut total_bytes)?;
        } else {
            bail!(
                "bind mount source {} must be a regular file or directory",
                mount.host_path.display()
            );
        }
    }

    let bytes = encode_staged_bundle(staged)?;
    let hash = *blake3::hash(&bytes).as_bytes();
    fs::create_dir_all(home.bundles())
        .with_context(|| format!("creating {}", home.bundles().display()))?;
    let dest = bundle_path(home, &hash);
    if !dest.is_file() {
        crate::image::write_atomic(&dest, &bytes)
            .with_context(|| format!("writing bundle {}", dest.display()))?;
    }
    let tree = decode_bundle_bytes(&bytes, Some(hash))?;
    Ok((tree, hash))
}

/// Loads and validates a content-addressed `.fbundle` from `home.bundles()`.
pub fn load_bundle(home: &crate::Home, bundle_hash: &[u8; 32]) -> Result<Arc<MountedFilesTree>> {
    let path = bundle_path(home, bundle_hash);
    load_bundle_file(&path, Some(*bundle_hash))
}

/// Sealed per-node `virtio-fs` `/files` tree paired with its 32-byte BLAKE3 hash.
pub type SealedBundle = (Arc<MountedFilesTree>, [u8; 32]);

/// Stored `.fbundle` file entry: `(path, parsed_hash, size_bytes)`.
pub type StoredBundleEntry = (PathBuf, Option<[u8; 32]>, u64);

/// Seals every node's declared `mounts` in `spec` into content-addressed
/// `.fbundle` files under `home.bundles()`, rebasing relative host paths
/// against `spec_dir`. Used before multi-stage fork cache lookup so read-set
/// validation runs without booting VMs or rebuilding OCI images.
pub fn seal_spec_mounts(
    home: &crate::Home,
    spec: &falsim_trace::cluster::ClusterSpecFile,
    spec_dir: &Path,
) -> Result<BTreeMap<String, SealedBundle>> {
    let mut out = BTreeMap::new();
    for node in &spec.nodes {
        if node.mounts.is_empty() {
            continue;
        }
        let host_mounts: Vec<HostMountSpec> = node
            .mounts
            .iter()
            .map(|m| {
                let host_path = if m.source.is_absolute() {
                    m.source.clone()
                } else {
                    spec_dir.join(&m.source)
                };
                HostMountSpec {
                    host_path,
                    guest_path: m.target.clone(),
                    read_only: m.read_only,
                }
            })
            .collect();
        let sealed = seal_mounts_to_bundle(home, &host_mounts)
            .with_context(|| format!("sealing read-only mounts for node {:?}", node.name))?;
        out.insert(node.name.clone(), sealed);
    }
    Ok(out)
}

/// Single authoritative validator for a `.fbundle` file on disk (shared by
/// runtime loading and `falsim gc`). Returns the verified 32-byte BLAKE3 hash.
pub fn validate_bundle_file(path: &Path, expected_hash: Option<[u8; 32]>) -> Result<[u8; 32]> {
    let tree = load_bundle_file(path, expected_hash)?;
    Ok(tree.bundle_hash)
}

enum StagedEntry {
    Dir { mode: u32 },
    File { mode: u32, bytes: Vec<u8> },
    Symlink { mode: u32, target: Vec<u8> },
}

fn ensure_parent_dirs(staged: &mut BTreeMap<String, StagedEntry>, rel_path: &str) -> Result<()> {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    let mut cur = String::new();
    for part in &parts[..parts.len() - 1] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(part);
        match staged.get(&cur) {
            Some(StagedEntry::Dir { .. }) => {}
            Some(_) => {
                bail!("bind mount path conflict: {cur:?} is both a file and a parent directory");
            }
            None => {
                staged.insert(cur.clone(), StagedEntry::Dir { mode: 0o555 });
            }
        }
    }
    Ok(())
}

fn insert_staged(
    staged: &mut BTreeMap<String, StagedEntry>,
    rel_path: String,
    entry: StagedEntry,
) -> Result<()> {
    if staged.len() >= MAX_BUNDLE_ENTRIES {
        bail!("sealed mount bundle exceeds maximum entry count ({MAX_BUNDLE_ENTRIES})");
    }
    if let Some(existing) = staged.get(&rel_path) {
        if matches!(
            (existing, &entry),
            (StagedEntry::Dir { .. }, StagedEntry::Dir { .. })
        ) {
            return Ok(());
        }
        bail!("overlapping bind mount target {rel_path:?}");
    }
    staged.insert(rel_path, entry);
    Ok(())
}

fn walk_host_dir(
    host_dir: &Path,
    guest_prefix: &str,
    staged: &mut BTreeMap<String, StagedEntry>,
    total_bytes: &mut usize,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(host_dir)
        .with_context(|| format!("reading bind-mounted directory {}", host_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("iterating bind-mounted directory {}", host_dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name_os = entry.file_name();
        let name = name_os.to_str().with_context(|| {
            format!(
                "non-UTF-8 filename under bind-mounted directory {}",
                host_dir.display()
            )
        })?;
        let child_host = entry.path();
        let child_guest = format!("{guest_prefix}/{name}");
        let meta = fs::symlink_metadata(&child_host)
            .with_context(|| format!("stat {}", child_host.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&child_host)
                .with_context(|| format!("readlink {}", child_host.display()))?;
            use std::os::unix::ffi::OsStrExt;
            insert_staged(
                staged,
                child_guest,
                StagedEntry::Symlink {
                    mode: 0o777,
                    target: target.as_os_str().as_bytes().to_vec(),
                },
            )?;
        } else if ft.is_dir() {
            let mode = (meta.permissions().mode() & 0o555) | 0o555;
            insert_staged(staged, child_guest.clone(), StagedEntry::Dir { mode })?;
            walk_host_dir(&child_host, &child_guest, staged, total_bytes)?;
        } else if ft.is_file() {
            let bytes = fs::read(&child_host)
                .with_context(|| format!("reading {}", child_host.display()))?;
            *total_bytes = total_bytes.saturating_add(bytes.len());
            if *total_bytes > MAX_BUNDLE_BYTES {
                bail!("sealed mount bundle exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)");
            }
            let mode = (meta.permissions().mode() & 0o555) | 0o444;
            insert_staged(staged, child_guest, StagedEntry::File { mode, bytes })?;
        } else {
            bail!(
                "unsupported special file {} in bind-mounted directory",
                child_host.display()
            );
        }
    }
    Ok(())
}

fn encode_staged_bundle(staged: BTreeMap<String, StagedEntry>) -> Result<Vec<u8>> {
    // Sort by depth (parent directories always precede children), then lexicographically.
    let mut ordered: Vec<(String, StagedEntry)> = staged.into_iter().collect();
    ordered.sort_by(|(a, _), (b, _)| {
        let da = a.bytes().filter(|&c| c == b'/').count();
        let db = b.bytes().filter(|&c| c == b'/').count();
        da.cmp(&db).then_with(|| a.cmp(b))
    });

    let mut payload = Vec::new();
    let mut manifest_entries = Vec::with_capacity(ordered.len());
    for (path, entry) in ordered {
        let kind = match entry {
            StagedEntry::Dir { mode } => BundleEntryKind::Dir { mode },
            StagedEntry::File { mode, bytes } => {
                let data_offset = payload.len() as u64;
                let size = bytes.len() as u64;
                let content_hash = *blake3::hash(&bytes).as_bytes();
                payload.extend_from_slice(&bytes);
                BundleEntryKind::File {
                    mode,
                    size,
                    content_hash,
                    data_offset,
                }
            }
            StagedEntry::Symlink { mode, target } => BundleEntryKind::Symlink { mode, target },
        };
        manifest_entries.push(BundleEntry { path, kind });
    }

    let manifest_bytes = bincode::serialize(&BundleManifest {
        entries: manifest_entries,
    })?;
    let mut out =
        Vec::with_capacity(BUNDLE_MAGIC.len() + 4 + 8 + manifest_bytes.len() + payload.len());
    out.extend_from_slice(BUNDLE_MAGIC);
    out.extend_from_slice(&BUNDLE_VERSION.to_le_bytes());
    out.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Lists all `.fbundle` files currently stored in `home.bundles()` together
/// with their parsed 32-byte hash (or `None` if a filename is malformed).
pub fn list_stored_bundles(home: &crate::Home) -> Result<Vec<StoredBundleEntry>> {
    let dir = home.bundles();
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let hash = name_str
            .strip_suffix(&format!(".{BUNDLE_EXT}"))
            .and_then(|stem| parse_bundle_hash(stem).ok());
        let bytes = entry.metadata()?.len();
        out.push((path, hash, bytes));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use falsim_vmm::virtio_fs::{FuseReadSet, MountedEntryKind, ObservedPath};

    #[test]
    fn seal_load_and_read_set_validation_round_trip() {
        let tmp = std::env::temp_dir().join(format!("falsim-bundle-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = crate::Home::at(tmp.join("home")).unwrap();
        let src = tmp.join("src");
        fs::create_dir_all(src.join("tests")).unwrap();
        fs::write(src.join("entrypoint.ts"), b"console.log('entry');\n").unwrap();
        fs::write(src.join("tests/a.spec.ts"), b"test('a', () => {});\n").unwrap();

        let mounts = vec![
            HostMountSpec {
                host_path: src.join("entrypoint.ts"),
                guest_path: "/build/entrypoint.ts".into(),
                read_only: true,
            },
            HostMountSpec {
                host_path: src.join("tests"),
                guest_path: "/build/tests".into(),
                read_only: true,
            },
        ];

        let (tree1, hash1) = seal_mounts_to_bundle(&home, &mounts).unwrap();
        let loaded = load_bundle(&home, &hash1).unwrap();
        assert_eq!(loaded.bundle_hash, hash1);
        assert!(loaded.get_path("build/entrypoint.ts").is_some());
        assert!(loaded.get_path("build/tests/a.spec.ts").is_some());

        let mut rs = FuseReadSet::default();
        let ep = tree1.get_path("build/entrypoint.ts").unwrap();
        let MountedEntryKind::File {
            mode,
            size,
            content_hash,
            ..
        } = ep.kind
        else {
            panic!("expected file");
        };
        rs.record(
            "build/entrypoint.ts".into(),
            ObservedPath::File {
                mode,
                size,
                content_hash,
            },
        );
        rs.record("build/tests".into(), ObservedPath::DirLookup { mode: 0o555 });

        fs::write(src.join("tests/a.spec.ts"), b"test('a-updated', () => {});\n").unwrap();
        fs::write(src.join("tests/b.spec.ts"), b"test('b-new', () => {});\n").unwrap();
        let (tree2, hash2) = seal_mounts_to_bundle(&home, &mounts).unwrap();
        assert_ne!(hash1, hash2);
        assert!(
            rs.matches(&tree2),
            "editing untouched test files must not invalidate Stage 1 read set"
        );
        assert_eq!(
            tree1.get_path("build/tests").unwrap().ino,
            tree2.get_path("build/tests").unwrap().ino,
            "directory inode number must stay stable across bundle swaps"
        );

        fs::write(src.join("entrypoint.ts"), b"console.log('changed');\n").unwrap();
        let (tree3, _) = seal_mounts_to_bundle(&home, &mounts).unwrap();
        assert!(
            !rs.matches(&tree3),
            "editing a read file must invalidate the read set"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn decode_bundle_rejects_truncation_corruption_and_trailing_garbage() {
        let tmp = std::env::temp_dir().join(format!("falsim-bundle-adv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = crate::Home::at(tmp.join("home")).unwrap();
        let file = tmp.join("a.txt");
        fs::write(&file, b"hello world").unwrap();
        let (_, hash) = seal_mounts_to_bundle(
            &home,
            &[HostMountSpec {
                host_path: file,
                guest_path: "/x/a.txt".into(),
                read_only: true,
            }],
        )
        .unwrap();
        let raw = fs::read(bundle_path(&home, &hash)).unwrap();

        assert!(decode_bundle_bytes(&raw, Some(hash)).is_ok());
        assert!(decode_bundle_bytes(&raw[..raw.len() - 1], None).is_err());
        let mut with_tail = raw.clone();
        with_tail.push(0x42);
        assert!(decode_bundle_bytes(&with_tail, None).is_err());
        let mut corrupted = raw.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0xff;
        assert!(decode_bundle_bytes(&corrupted, None).is_err());
        let mut wrong_hash = hash;
        wrong_hash[0] ^= 1;
        assert!(decode_bundle_bytes(&raw, Some(wrong_hash)).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
