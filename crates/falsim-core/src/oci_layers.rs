//! Content-addressed OCI layer packer (`.flayer`) and CAS layer index for
//! stacked read-only `virtio-fs` `/rootfs` container roots.
//!
//! Streams gzip/zstd/plain OCI layer tarballs directly into immutable
//! memory-mappable `.flayer` blobs under `$FALSIM_HOME/layers/` without
//! extracting files onto the host filesystem, preserving full POSIX metadata
//! (`uid`/`gid`, setuid/setgid/sticky modes, hardlinks, symlinks, OCI
//! whiteouts `.wh.*` / `.wh..wh..opq`, and PAX `SCHILY.xattr.*` attributes).

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
pub use falsim_vmm::oci_layer::{
    LAYER_EXT, LAYER_MAGIC, LAYER_VERSION, LoadedOciLayer, OciLayerEntry, OciLayerEntryKind,
    OciLayerManifest, RootfsReadSet, StackedRootfsTree, compute_rootfs_stack_hash,
    decode_layer_bytes, encode_layer_bytes, format_layer_hash, layer_path_in_dir, load_layer_file,
    parse_layer_hash, validate_layer_file,
};
use sha2::{Digest, Sha256};

use crate::home::Home;

/// Maximum uncompressed payload bytes permitted in a single `.flayer` (16 GiB).
const MAX_LAYER_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;
static LAYER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

std::thread_local! {
    static FORCE_EROFS_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Runs `f` with EROFS mode forced on the current thread (used by standalone
/// `falsim record --image`, which boots without cluster `virtio-fs` `/rootfs`).
pub fn with_erofs_mode<T>(f: impl FnOnce() -> T) -> T {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            FORCE_EROFS_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
        }
    }
    FORCE_EROFS_DEPTH.with(|c| c.set(c.get() + 1));
    let _guard = Guard;
    f()
}

/// Returns `true` when OCI images should be resolved into stacked `virtio-fs`
/// `.flayer` roots instead of packing `.erofs` images.
///
/// Defaults to `true` (`virtiofs`). Set `FALSIM_OCI_ROOTFS=erofs` (or `0` /
/// `false`) to force legacy EROFS packing.
pub fn oci_rootfs_uses_virtiofs() -> bool {
    if FORCE_EROFS_DEPTH.with(|c| c.get() > 0) {
        return false;
    }
    match std::env::var("FALSIM_OCI_ROOTFS") {
        Ok(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "erofs" | "0" | "false" | "off" | "no"
        ),
        Err(_) => true,
    }
}

/// Formats an ordered layer stack into lowercase hex hashes.
pub fn format_layer_hashes(layers: &[[u8; 32]]) -> Vec<String> {
    layers.iter().map(format_layer_hash).collect()
}

/// Returns `<home>/layers/<hex>.flayer`.
pub fn layer_path(home: &Home, hash: &[u8; 32]) -> PathBuf {
    layer_path_in_dir(&home.layers(), hash)
}

fn layer_index_path(home: &Home, digest_key: &str) -> PathBuf {
    let hex = blake3::hash(digest_key.as_bytes()).to_hex();
    home.oci_cache()
        .join("layer-index")
        .join(format!("{}.hash", &hex[..32]))
}

/// Looks up a previously packed `.flayer` hash by an OCI layer digest or
/// `diff_id`, returning `Some(hash)` only if the `.flayer` file still exists
/// on disk under `home.layers()`.
pub fn lookup_cached_layer_by_digest(home: &Home, digest_key: &str) -> Option<[u8; 32]> {
    let idx_path = layer_index_path(home, digest_key);
    let raw = fs::read_to_string(&idx_path).ok()?;
    let hash = parse_layer_hash(raw.trim()).ok()?;
    if layer_path(home, &hash).is_file() {
        Some(hash)
    } else {
        None
    }
}

fn record_cached_layer_digest(home: &Home, digest_key: &str, hash: &[u8; 32]) {
    let idx_path = layer_index_path(home, digest_key);
    if let Some(parent) = idx_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let hex = format_layer_hash(hash);
    let _ = crate::image::write_atomic(&idx_path, hex.as_bytes());
}

struct Sha256Reader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Sha256Reader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish_and_verify(mut self, expected_digest: &str) -> Result<()> {
        let expected_hex = expected_digest
            .strip_prefix("sha256:")
            .unwrap_or(expected_digest);
        io::copy(&mut self, &mut io::sink())
            .context("draining uncompressed OCI layer stream for diff_id check")?;
        let actual = format!("{:x}", self.hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_hex) {
            bail!(
                "uncompressed OCI layer diff_id mismatch: expected sha256:{expected_hex}, got sha256:{actual}"
            );
        }
        Ok(())
    }
}

impl<R: Read> Read for Sha256Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

/// Normalizes a tar path into a clean relative path without leading `/` or
/// `..` traversal components.
fn normalize_tar_rel_path(raw: &Path) -> Result<String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in raw.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .with_context(|| format!("non-UTF-8 path in OCI layer: {}", raw.display()))?;
                if s.is_empty() || s == "." {
                    continue;
                }
                if s == ".." || s.contains('\0') {
                    bail!("path traversal in OCI layer entry {}", raw.display());
                }
                parts.push(s.to_string());
            }
            Component::ParentDir => {
                bail!("parent traversal (`..`) in OCI layer entry {}", raw.display());
            }
            Component::Prefix(_) => {
                bail!("unsupported path prefix in OCI layer entry {}", raw.display());
            }
        }
    }
    Ok(parts.join("/"))
}

fn extract_pax_xattrs<R: Read>(entry: &mut tar::Entry<'_, R>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    if let Ok(Some(exts)) = entry.pax_extensions() {
        for ext in exts.flatten() {
            if let Ok(key) = ext.key()
                && let Some(attr_name) = key.strip_prefix("SCHILY.xattr.")
                && !attr_name.is_empty()
                && !attr_name.contains('\0')
            {
                out.push((attr_name.as_bytes().to_vec(), ext.value_bytes().to_vec()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn encode_linux_dev(major: u32, minor: u32) -> u32 {
    ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12)
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn pack_tar_reader_to_layer<R: Read, W: Write>(
    reader: R,
    payload_out: &mut W,
) -> Result<(OciLayerManifest, u64)> {
    let mut archive = tar::Archive::new(reader);
    let mut entries = Vec::new();
    let mut payload_len: u64 = 0;
    let mut copy_buf = vec![0u8; 256 * 1024];

    for item in archive.entries().context("iterating OCI layer tar entries")? {
        let mut entry = item.context("reading OCI layer tar entry")?;
        let raw_path = entry
            .path()
            .context("reading OCI layer tar entry path")?
            .into_owned();
        let rel = normalize_tar_rel_path(&raw_path)?;
        let header = entry.header().clone();
        let etype = header.entry_type();
        let uid = u32::try_from(header.uid().unwrap_or(0)).unwrap_or(0);
        let gid = u32::try_from(header.gid().unwrap_or(0)).unwrap_or(0);
        let mode = header.mode().unwrap_or(0o644) & 0o7777;
        let xattrs = extract_pax_xattrs(&mut entry);

        // Handle OCI whiteouts (`.wh..wh..opq` and `.wh.<name>`).
        if let Some((parent, fname)) = rel.rsplit_once('/').or(if rel.is_empty() {
            None
        } else {
            Some(("", rel.as_str()))
        }) {
            if fname == ".wh..wh..opq" {
                entries.push(OciLayerEntry {
                    path: parent.to_string(),
                    uid,
                    gid,
                    mode,
                    kind: OciLayerEntryKind::OpaqueDir,
                    xattrs: Vec::new(),
                });
                continue;
            }
            if let Some(target_name) = fname.strip_prefix(".wh.") {
                if target_name.is_empty()
                    || target_name == "."
                    || target_name == ".."
                    || target_name.contains('/')
                {
                    bail!("invalid OCI whiteout entry {fname:?}");
                }
                let target_path = if parent.is_empty() {
                    target_name.to_string()
                } else {
                    format!("{parent}/{target_name}")
                };
                entries.push(OciLayerEntry {
                    path: target_path,
                    uid: 0,
                    gid: 0,
                    mode: 0,
                    kind: OciLayerEntryKind::Whiteout,
                    xattrs: Vec::new(),
                });
                continue;
            }
        }

        match etype {
            tar::EntryType::Directory => {
                entries.push(OciLayerEntry {
                    path: rel,
                    uid,
                    gid,
                    mode: if mode == 0 { 0o755 } else { mode },
                    kind: OciLayerEntryKind::Dir,
                    xattrs,
                });
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if rel.is_empty() {
                    continue;
                }
                let data_offset = payload_len;
                let mut file_hasher = blake3::Hasher::new();
                let mut size: u64 = 0;
                loop {
                    let n = entry
                        .read(&mut copy_buf)
                        .with_context(|| format!("reading file {rel:?} from OCI layer"))?;
                    if n == 0 {
                        break;
                    }
                    let chunk = &copy_buf[..n];
                    size = size.saturating_add(n as u64);
                    if payload_len.saturating_add(size) > MAX_LAYER_PAYLOAD_BYTES {
                        bail!(
                            "OCI layer payload exceeds maximum size ({MAX_LAYER_PAYLOAD_BYTES} bytes)"
                        );
                    }
                    file_hasher.update(chunk);
                    payload_out
                        .write_all(chunk)
                        .with_context(|| format!("staging file {rel:?} payload"))?;
                }
                let content_hash = *file_hasher.finalize().as_bytes();
                payload_len = payload_len.saturating_add(size);
                entries.push(OciLayerEntry {
                    path: rel,
                    uid,
                    gid,
                    mode,
                    kind: OciLayerEntryKind::File {
                        size,
                        content_hash,
                        data_offset,
                    },
                    xattrs,
                });
            }
            tar::EntryType::Symlink => {
                if rel.is_empty() {
                    continue;
                }
                let link_name = entry
                    .link_name()
                    .with_context(|| format!("reading symlink target for {rel:?}"))?
                    .with_context(|| format!("symlink {rel:?} missing target"))?;
                use std::os::unix::ffi::OsStrExt;
                let target = link_name.as_os_str().as_bytes().to_vec();
                entries.push(OciLayerEntry {
                    path: rel,
                    uid,
                    gid,
                    mode: if mode == 0 { 0o777 } else { mode },
                    kind: OciLayerEntryKind::Symlink { target },
                    xattrs,
                });
            }
            tar::EntryType::Link => {
                if rel.is_empty() {
                    continue;
                }
                let link_name = entry
                    .link_name()
                    .with_context(|| format!("reading hardlink target for {rel:?}"))?
                    .with_context(|| format!("hardlink {rel:?} missing target"))?;
                let target = normalize_tar_rel_path(&link_name)?;
                if target.is_empty() {
                    bail!("hardlink {rel:?} has empty target");
                }
                entries.push(OciLayerEntry {
                    path: rel,
                    uid,
                    gid,
                    mode,
                    kind: OciLayerEntryKind::Hardlink { target },
                    xattrs,
                });
            }
            tar::EntryType::Fifo => {
                if !rel.is_empty() {
                    entries.push(OciLayerEntry {
                        path: rel,
                        uid,
                        gid,
                        mode,
                        kind: OciLayerEntryKind::Fifo,
                        xattrs,
                    });
                }
            }
            tar::EntryType::Char => {
                if !rel.is_empty() {
                    let maj = header.device_major().ok().flatten().unwrap_or(0);
                    let min = header.device_minor().ok().flatten().unwrap_or(0);
                    entries.push(OciLayerEntry {
                        path: rel,
                        uid,
                        gid,
                        mode,
                        kind: OciLayerEntryKind::CharDev {
                            rdev: encode_linux_dev(maj, min),
                        },
                        xattrs,
                    });
                }
            }
            tar::EntryType::Block if !rel.is_empty() => {
                let maj = header.device_major().ok().flatten().unwrap_or(0);
                let min = header.device_minor().ok().flatten().unwrap_or(0);
                entries.push(OciLayerEntry {
                    path: rel,
                    uid,
                    gid,
                    mode,
                    kind: OciLayerEntryKind::BlockDev {
                        rdev: encode_linux_dev(maj, min),
                    },
                    xattrs,
                });
            }
            _ => {}
        }
    }

    Ok((OciLayerManifest { entries }, payload_len))
}

fn pack_tar_with_optional_diff_id<R: Read, W: Write>(
    reader: R,
    payload_out: &mut W,
    expected_diff_id: Option<&str>,
) -> Result<(OciLayerManifest, u64)> {
    if let Some(diff_id) = expected_diff_id {
        let mut hashing = Sha256Reader::new(reader);
        let res = pack_tar_reader_to_layer(&mut hashing, payload_out)?;
        hashing.finish_and_verify(diff_id)?;
        Ok(res)
    } else {
        pack_tar_reader_to_layer(reader, payload_out)
    }
}

/// Streams a gzip, zstd, or plain tar OCI layer directly into a content-addressed
/// `.flayer` file in `home.layers()` without extracting any files onto the host
/// or buffering large layers in memory.
pub fn pack_layer_file_to_cas(
    home: &Home,
    layer_file: &Path,
    cache_digest: Option<&str>,
    expected_diff_id: Option<&str>,
) -> Result<[u8; 32]> {
    if let Some(key) = cache_digest.or(expected_diff_id)
        && let Some(hit) = lookup_cached_layer_by_digest(home, key)
    {
        return Ok(hit);
    }

    let mut file = File::open(layer_file)
        .with_context(|| format!("opening OCI layer {}", layer_file.display()))?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic)?;
    file.seek(SeekFrom::Start(0))?;

    let layers_dir = home.layers();
    fs::create_dir_all(&layers_dir)?;
    let pid = std::process::id();
    let seq = LAYER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let payload_tmp = TempFileGuard(layers_dir.join(format!(".payload-{pid}-{seq}.tmp")));
    let final_tmp = TempFileGuard(layers_dir.join(format!(".flayer-{pid}-{seq}.tmp")));

    let manifest = {
        let pfile = File::create(&payload_tmp.0)
            .with_context(|| format!("creating temp payload {}", payload_tmp.0.display()))?;
        let mut pwriter = BufWriter::with_capacity(256 * 1024, pfile);
        let (manifest, _payload_len) = if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
            let gz = flate2::read::GzDecoder::new(BufReader::new(file));
            pack_tar_with_optional_diff_id(gz, &mut pwriter, expected_diff_id)?
        } else if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
            let zs = zstd::stream::read::Decoder::new(BufReader::new(file))
                .context("initializing zstd decoder for OCI layer")?;
            pack_tar_with_optional_diff_id(zs, &mut pwriter, expected_diff_id)?
        } else {
            pack_tar_with_optional_diff_id(BufReader::new(file), &mut pwriter, expected_diff_id)?
        };
        pwriter.flush()?;
        manifest
    };

    let manifest_bytes = bincode::serialize(&manifest).context("serializing OCI layer manifest")?;
    let mut hasher = blake3::Hasher::new();
    {
        let out_file = File::create(&final_tmp.0)
            .with_context(|| format!("creating temp .flayer {}", final_tmp.0.display()))?;
        let mut out = BufWriter::with_capacity(256 * 1024, out_file);
        let ver_bytes = LAYER_VERSION.to_le_bytes();
        let mlen_bytes = (manifest_bytes.len() as u64).to_le_bytes();

        out.write_all(LAYER_MAGIC)?;
        out.write_all(&ver_bytes)?;
        out.write_all(&mlen_bytes)?;
        out.write_all(&manifest_bytes)?;
        hasher.update(LAYER_MAGIC);
        hasher.update(&ver_bytes);
        hasher.update(&mlen_bytes);
        hasher.update(&manifest_bytes);

        let mut pin = File::open(&payload_tmp.0)
            .with_context(|| format!("reopening temp payload {}", payload_tmp.0.display()))?;
        let mut buf = vec![0u8; 512 * 1024];
        loop {
            let k = pin.read(&mut buf)?;
            if k == 0 {
                break;
            }
            out.write_all(&buf[..k])?;
            hasher.update(&buf[..k]);
        }
        out.flush()?;
        out.into_inner()
            .map_err(|e| e.into_error())?
            .sync_all()
            .with_context(|| format!("syncing temp .flayer {}", final_tmp.0.display()))?;
    }
    drop(payload_tmp);

    let hash = *hasher.finalize().as_bytes();
    let dest = layer_path(home, &hash);
    if !dest.is_file() {
        fs::rename(&final_tmp.0, &dest)
            .with_context(|| format!("publishing OCI layer {}", dest.display()))?;
    }
    if let Some(key) = cache_digest {
        record_cached_layer_digest(home, key, &hash);
    }
    if let Some(diff) = expected_diff_id {
        record_cached_layer_digest(home, diff, &hash);
    }
    Ok(hash)
}

/// Loads a stacked OCI rootfs tree from `home.layers()`.
pub fn load_stacked_rootfs(home: &Home, layer_hashes: &[[u8; 32]]) -> Result<Arc<StackedRootfsTree>> {
    StackedRootfsTree::load_from_dir(&home.layers(), layer_hashes)
}

/// Lists all `.flayer` files currently stored in `home.layers()` together with
/// their parsed 32-byte hash (or `None` if a filename is malformed).
#[allow(
    clippy::type_complexity,
    reason = "matches list_stored_bundles (path, optional hash, byte size) signature"
)]
pub fn list_stored_layers(home: &Home) -> Result<Vec<(PathBuf, Option<[u8; 32]>, u64)>> {
    let dir = home.layers();
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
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
            .strip_suffix(&format!(".{LAYER_EXT}"))
            .and_then(|stem| parse_layer_hash(stem).ok());
        let bytes = entry.metadata()?.len();
        out.push((path, hash, bytes));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Lists all `.fstack` index files currently stored in `home.layers()/.stacks/`
/// together with their referenced layer hashes (`None` if unreadable/temp) and
/// byte size (for `falsim gc` sweeping).
#[allow(
    clippy::type_complexity,
    reason = "matches list_stored_layers (path, optional layer hashes, byte size)"
)]
pub fn list_stored_stacks(home: &Home) -> Result<Vec<(PathBuf, Option<Vec<[u8; 32]>>, u64)>> {
    let dir = home.layers().join(falsim_vmm::oci_layer::STACKS_SUBDIR);
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file() {
            continue;
        }
        let bytes = entry.metadata()?.len();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let layers = if !name_str.starts_with('.')
            && name_str.ends_with(&format!(".{}", falsim_vmm::oci_layer::STACK_EXT))
        {
            falsim_vmm::oci_layer::read_fstack_layer_hashes(&path).ok()
        } else {
            None
        };
        out.push((path, layers, bytes));
    }
    Ok(out)
}

/// Resolves an OCI `User` specification (`"uid"`, `"uid:gid"`, `"user"`, or
/// `"user:group"`) against `/etc/passwd` and `/etc/group` inside an in-memory
/// [`StackedRootfsTree`] without extracting any files onto the host.
pub fn resolve_container_user_from_tree(
    spec: &str,
    tree: &StackedRootfsTree,
) -> (Option<u32>, Option<u32>) {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim()).filter(|s| !s.is_empty())),
        None => (trimmed, None),
    };
    let passwd_text = tree
        .get_path("etc/passwd")
        .and_then(|n| tree.file_bytes(n))
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let group_text = tree
        .get_path("etc/group")
        .and_then(|n| tree.file_bytes(n))
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");

    let (uid, primary_gid) = if let Ok(n) = user_part.parse::<u32>() {
        let mut pgid = None;
        for line in passwd_text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 && parts[2].parse::<u32>().ok() == Some(n) {
                pgid = parts[3].parse::<u32>().ok();
                break;
            }
        }
        (Some(n), pgid)
    } else {
        let mut found = (None, None);
        for line in passwd_text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 4 && parts[0] == user_part {
                found = (parts[2].parse::<u32>().ok(), parts[3].parse::<u32>().ok());
                break;
            }
        }
        found
    };

    let gid = match group_part {
        Some(g) => {
            if let Ok(n) = g.parse::<u32>() {
                Some(n)
            } else {
                group_text.lines().find_map(|line| {
                    let parts: Vec<&str> = line.split(':').collect();
                    if parts.len() >= 3 && parts[0] == g {
                        parts[2].parse::<u32>().ok()
                    } else {
                        None
                    }
                })
            }
        }
        None => primary_gid,
    };

    (uid, gid)
}
