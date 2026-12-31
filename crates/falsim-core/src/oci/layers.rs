//! Translate each OCI changeset to one read-only OverlayFS lower directory.
//! Only the pathname index spans layers. File data stays in its source layer
//! unless a hardlink needs to bring an inode up into the new filesystem.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::{
    ResolvedOciImage, Sha256Reader, cache, layer_reader, parse_raw_image_config, resolve_links,
    sanitize_relative_path,
};
use crate::image::MAX_ROOT_IMAGES;
use crate::{Home, image};

#[cfg(test)]
pub(super) mod tests;

pub(super) fn check_count(n: usize) -> Result<()> {
    ensure!(
        n <= MAX_ROOT_IMAGES,
        "OCI image has {n} layers, the VM supports at most {MAX_ROOT_IMAGES} read-only images"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
struct Data {
    layer: usize,
    offset: u64,
    size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Kind {
    Directory,
    File(Data),
    Symlink(OsString),
    Link(OsString),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    uid: u32,
    gid: u32,
    mode: u32,
    kind: Kind,
}

// OsString keeps Linux filenames lossless in the cached metadata.
type Index = Vec<(OsString, Entry)>;

fn encode_index(index: &Index) -> Result<Vec<u8>> {
    let mut encoder = zstd::stream::Encoder::new(Vec::new(), 1)?;
    encoder.include_checksum(true)?;
    bincode::serialize_into(&mut encoder, index)?;
    Ok(encoder.finish()?)
}

fn decode_index(bytes: &[u8]) -> Result<Index> {
    use bincode::Options;
    let raw = zstd::stream::decode_all(bytes)?;
    Ok(bincode::options()
        .with_fixint_encoding()
        .with_limit(raw.len() as u64)
        .reject_trailing_bytes()
        .deserialize(&raw)?)
}

fn index(file: File, layer: usize) -> Result<Index> {
    let length = file.metadata()?.len();
    let mut archive = tar::Archive::new(io::BufReader::new(file));
    let mut entries = Vec::new();
    for item in archive.entries_with_seek()? {
        let item = item?;
        let path = sanitize_relative_path(&item.path()?)?;
        if path.as_os_str().is_empty() && !item.header().entry_type().is_dir() {
            continue;
        }
        let header = item.header();
        let link = || -> Result<OsString> {
            Ok(item
                .link_name()?
                .context("missing OCI link target")?
                .into_owned()
                .into_os_string())
        };
        let kind = match header.entry_type() {
            tar::EntryType::Directory => Kind::Directory,
            tar::EntryType::Symlink => Kind::Symlink(link()?),
            tar::EntryType::Link => Kind::Link(link()?),
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let offset = item.raw_file_position();
                let size = item.size();
                ensure!(
                    offset.checked_add(size).is_some_and(|end| end <= length),
                    "truncated OCI file extent"
                );
                Kind::File(Data {
                    layer,
                    offset,
                    size,
                })
            }
            // The old importer skipped device nodes and FIFOs too.
            _ => continue,
        };
        entries.push((
            path.into_os_string(),
            Entry {
                uid: header.uid().unwrap_or(0).try_into()?,
                gid: header.gid().unwrap_or(0).try_into()?,
                mode: header.mode().unwrap_or(0o644) & 0o7777,
                kind,
            },
        ));
    }
    Ok(entries)
}

#[derive(Default)]
struct Tree(BTreeMap<PathBuf, Entry>);

#[derive(Default)]
struct Delta {
    paths: BTreeSet<PathBuf>,
    deleted: BTreeSet<PathBuf>,
    opaque: BTreeSet<PathBuf>,
}

impl Tree {
    fn resolve(&self, path: &Path, follow: bool) -> Result<PathBuf> {
        resolve_links(path, follow, |p| match &self.0.get(p)?.kind {
            Kind::Symlink(target) => Some(PathBuf::from(target)),
            _ => None,
        })
    }

    // Path ordering compares components, so descendants form a contiguous range.
    fn remove(&mut self, path: &Path, children_only: bool) {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let start = if children_only {
            Excluded(path)
        } else {
            Included(path)
        };
        let keys: Vec<_> = self
            .0
            .range::<Path, _>((start, Unbounded))
            .take_while(|(p, _)| p.starts_with(path))
            .map(|(p, _)| p.clone())
            .collect();
        for key in keys {
            self.0.remove(&key);
        }
    }

    fn parents(&mut self, path: &Path, delta: &mut Delta) {
        for dir in path
            .ancestors()
            .skip(1)
            .take_while(|d| !d.as_os_str().is_empty())
        {
            if !delta.paths.insert(dir.to_owned()) {
                break;
            }
            if !matches!(self.0.get(dir).map(|e| &e.kind), Some(Kind::Directory)) {
                self.0.insert(
                    dir.to_owned(),
                    Entry {
                        uid: 0,
                        gid: 0,
                        mode: 0o755,
                        kind: Kind::Directory,
                    },
                );
            }
            if delta.deleted.remove(dir) {
                delta.opaque.insert(dir.to_owned());
            }
        }
    }

    fn apply(&mut self, entries: Index, layer: usize) -> Result<Delta> {
        let mut delta = Delta::default();
        let mut ordinary = Vec::new();
        // mkfs otherwise synthesizes / with the host user's UID and GID.
        let root = PathBuf::new();
        self.0.entry(root.clone()).or_insert(Entry {
            uid: 0,
            gid: 0,
            mode: 0o755,
            kind: Kind::Directory,
        });
        delta.paths.insert(root.clone());
        // A directory replacing a symlink owns its markers, even when
        // those markers precede the directory header in the tar.
        let directories: BTreeSet<_> = entries
            .iter()
            .filter_map(|(raw, entry)| {
                matches!(entry.kind, Kind::Directory).then_some(Path::new(raw))
            })
            .collect();
        for dir in directories {
            let path = self.resolve(dir, false)?;
            if matches!(self.0.get(&path).map(|e| &e.kind), Some(Kind::Symlink(_))) {
                self.0.remove(&path);
            }
        }
        // Whiteouts only remove entries from lower layers, independent of tar order.
        for (raw, entry) in entries {
            let path = sanitize_relative_path(Path::new(&raw))?;
            if path.as_os_str().is_empty() && matches!(entry.kind, Kind::Directory) {
                self.0.insert(path, entry);
                continue;
            }
            let name = path.file_name().context("empty OCI path")?.as_bytes();
            let Some(target) = name.strip_prefix(b".wh.") else {
                ordinary.push((path, entry));
                continue;
            };
            let parent = self.resolve(path.parent().unwrap_or(Path::new("")), true)?;
            if target == b".wh..opq" {
                // OverlayFS always merges the mount root and mkfs rejects
                // opaque markers there. Hide each inherited top-level name.
                if parent.as_os_str().is_empty() {
                    delta.deleted.extend(
                        self.0
                            .keys()
                            .filter(|p| p.parent() == Some(Path::new("")))
                            .cloned(),
                    );
                    self.remove(&parent, true);
                    continue;
                }
                self.remove(&parent, true);
                delta.opaque.insert(parent);
            } else {
                ensure!(
                    !matches!(target, b"" | b"." | b".."),
                    "invalid OCI whiteout entry {path:?}"
                );
                let removed = parent.join(std::ffi::OsStr::from_bytes(target));
                self.remove(&removed, false);
                delta.deleted.insert(removed);
            }
        }
        let mut copied = BTreeSet::new();
        for (raw, mut entry) in ordinary {
            let path = self.resolve(&raw, false)?;
            self.parents(&path, &mut delta);
            if let Kind::Link(target) = &entry.kind {
                let target = self.resolve(Path::new(target), false)?;
                entry = self
                    .0
                    .get(&target)
                    .with_context(|| format!("missing OCI hardlink target {target:?}"))?
                    .clone();
                let Kind::File(data) = entry.kind else {
                    bail!("invalid OCI hardlink target {target:?}")
                };
                if data.layer != layer {
                    copied.insert(data);
                }
            }
            let dir = matches!(entry.kind, Kind::Directory);
            if delta.deleted.remove(&path) && dir {
                delta.opaque.insert(path.clone());
            }
            if !dir && matches!(self.0.get(&path).map(|e| &e.kind), Some(Kind::Directory)) {
                self.remove(&path, true);
            }
            self.0.insert(path.clone(), entry);
            delta.paths.insert(path);
        }
        if !copied.is_empty() {
            let aliases: Vec<_> = self
                .0
                .iter()
                .filter_map(|(path, entry)| match entry.kind {
                    Kind::File(d) if copied.contains(&d) => Some(path.clone()),
                    _ => None,
                })
                .collect();
            for path in aliases {
                self.parents(&path, &mut delta);
                delta.paths.insert(path);
            }
        }
        // Do not emit markers through a file or symlink that replaced a
        // parent in this layer. The replacement already hides that subtree.
        let masked = |path: &Path| {
            path.ancestors().any(|p| {
                self.0
                    .get(p)
                    .is_some_and(|e| !matches!(e.kind, Kind::Directory))
            })
        };
        delta.deleted.retain(|p| !masked(p));
        delta.opaque.retain(|p| !masked(p));
        for path in delta.deleted.clone() {
            self.parents(&path, &mut delta);
        }
        for dir in delta.opaque.clone() {
            self.parents(&dir.join(".wh..wh..opq"), &mut delta);
        }
        Ok(delta)
    }
}

// Seek only in private, decompressed tar files. On a cache hit we need
// the original payload only for a cross-layer hardlink or account lookup.
struct Inputs<'a> {
    layers: &'a mut [cache::Blob],
    fetch: &'a mut dyn FnMut(usize) -> Result<cache::Blob>,
    stage: &'a Path,
    diff_ids: Option<&'a [String]>,
}

impl Inputs<'_> {
    fn open(&mut self, i: usize) -> Result<File> {
        let path = self.stage.join(format!("source-{i}.tar"));
        if !path.exists() {
            let blob = self.layers.get_mut(i).context("invalid OCI file layer")?;
            if blob.deferred() {
                *blob = (self.fetch)(i)?;
            }
            let mut input = layer_reader(blob.input())?;
            let mut out = BufWriter::new(File::create_new(&path)?);
            if let Some(ids) = self.diff_ids {
                let mut input = Sha256Reader::new(input);
                io::copy(&mut input, &mut out)?;
                input.finish_and_verify(&ids[i])?;
            } else {
                io::copy(&mut input, &mut out)?;
            }
            out.flush()?;
        }
        Ok(File::open(path)?)
    }

    fn data(&mut self, data: Data) -> Result<io::Take<File>> {
        let mut file = self.open(data.layer)?;
        ensure!(
            data.offset
                .checked_add(data.size)
                .context("OCI file overflow")?
                <= file.metadata()?.len(),
            "truncated OCI layer file"
        );
        file.seek(SeekFrom::Start(data.offset))?;
        Ok(file.take(data.size))
    }
}

fn pack(tree: &Tree, delta: Delta, inputs: &mut Inputs<'_>, out: impl Write) -> Result<()> {
    let mut tar = tar::Builder::new(BufWriter::new(out));
    let mut files = HashMap::new();
    let mut sources = HashMap::new();
    for path in delta.paths {
        let Some(entry) = tree.0.get(&path) else {
            continue;
        };
        let mut header = tar::Header::new_gnu();
        header.set_uid(entry.uid.into());
        header.set_gid(entry.gid.into());
        header.set_mode(entry.mode);
        header.set_mtime(1);
        header.set_size(0);
        match &entry.kind {
            Kind::Directory => {
                header.set_entry_type(tar::EntryType::Directory);
                let name = if path.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    &path
                };
                tar.append_data(&mut header, name, io::empty())?;
            }
            Kind::Symlink(target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_mode(0o777);
                tar.append_link(&mut header, path, target)?;
            }
            Kind::File(data) => {
                if let Some(first) = files.get(data) {
                    header.set_entry_type(tar::EntryType::Link);
                    tar.append_link(&mut header, path, first)?;
                } else {
                    // erofs-utils skips the legacy NUL regular-file type.
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(data.size);
                    let source = match sources.entry(data.layer) {
                        std::collections::hash_map::Entry::Occupied(slot) => slot.into_mut(),
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert(inputs.open(data.layer)?)
                        }
                    };
                    source.seek(SeekFrom::Start(data.offset))?;
                    let mut body = source.take(data.size);
                    tar.append_data(&mut header, &path, &mut body)?;
                    ensure!(body.limit() == 0, "short read from OCI layer");
                    files.insert(*data, path);
                }
            }
            Kind::Link(_) => bail!("unresolved OCI hardlink"),
        }
    }
    for path in delta.deleted {
        let mut name = OsString::from(".wh.");
        name.push(path.file_name().context("missing whiteout filename")?);
        append_marker(&mut tar, &path.with_file_name(name))?;
    }
    for dir in delta.opaque {
        append_marker(&mut tar, &dir.join(".wh..wh..opq"))?;
    }
    tar.into_inner()?.flush()?;
    Ok(())
}

fn append_marker(tar: &mut tar::Builder<impl Write>, path: &Path) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_uid(0);
    header.set_gid(0);
    header.set_size(0);
    header.set_mode(0);
    header.set_mtime(1);
    tar.append_data(&mut header, path, io::empty())?;
    Ok(())
}

pub(super) fn materialize(
    home: &Home,
    source: cache::Source<'_>,
    diff_ids: Option<&[String]>,
    stage: &Path,
) -> Result<ResolvedOciImage> {
    materialize_with_fetch(home, source, diff_ids, stage, |_| {
        bail!("missing local OCI layer")
    })
}

pub(super) fn materialize_with_fetch(
    home: &Home,
    mut source: cache::Source<'_>,
    diff_ids: Option<&[String]>,
    stage: &Path,
    mut fetch: impl FnMut(usize) -> Result<cache::Blob>,
) -> Result<ResolvedOciImage> {
    check_count(source.layers.len())?;
    if let Some(ids) = diff_ids {
        ensure!(
            ids.len() == source.layers.len(),
            "OCI diff ID count mismatch"
        );
        for id in ids {
            super::validate_sha256_digest(id)?;
        }
    }
    let mut config = parse_raw_image_config(source.config, source.arch)?;
    let mut tree = Tree::default();
    let mut parts = Vec::new();
    let mut chain = blake3::Hasher::new_derive_key("falsim OCI erofs ordered layers");
    chain.update(&[u8::from(diff_ids.is_some())]);
    let mut inputs = Inputs {
        layers: &mut source.layers,
        fetch: &mut fetch,
        stage,
        diff_ids,
    };
    for i in 0..inputs.layers.len().max(1) {
        // Lower metadata determines implicit parent modes, symlink traversal
        // and hardlink copy-up. Never reuse a conversion under other parents.
        if let Some(layer) = inputs.layers.get(i) {
            chain.update(layer.digest.as_bytes());
            if let Some(ids) = diff_ids {
                chain.update(ids[i].as_bytes());
            }
        }
        let key = chain.finalize().to_hex().to_string();
        if let Some((part, summary)) = cache::lookup_part(home, &key)? {
            let entries = decode_index(&summary)?;
            tree.apply(entries, i)?;
            parts.push(part);
            continue;
        }
        let entries = if inputs.layers.is_empty() {
            Vec::new()
        } else {
            index(inputs.open(i)?, i)?
        };
        let summary = encode_index(&entries)?;
        let delta = tree
            .apply(entries, i)
            .with_context(|| format!("applying OCI layer {i}"))?;
        let blob = cache::Blob::build_erofs(home, |tmp| {
            image::from_oci_layer(tmp, |out| pack(&tree, delta, &mut inputs, out))
        })?;
        let hash = image::hash_file(blob.input())?;
        parts.push(cache::Part {
            blob,
            hash,
            pending: Some((key, summary)),
        });
        if !inputs.layers.is_empty() {
            fs::remove_file(stage.join(format!("source-{i}.tar")))?;
        }
    }
    if let Some(user) = &config.user {
        (config.uid, config.gid) = super::resolve_container_user(user, |path| {
            let rel = tree.resolve(Path::new(path), true)?;
            let Some(Entry {
                kind: Kind::File(d),
                ..
            }) = tree.0.get(&rel)
            else {
                return Ok(String::new());
            };
            Ok(io::read_to_string(inputs.data(*d)?)?)
        })?;
    }
    source.commit(home, parts, config)
}
