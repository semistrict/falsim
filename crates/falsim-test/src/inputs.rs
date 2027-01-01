//! Freeze each declared input once. The local engine sees a stable path and
//! Hotbed sees an immutable reference to the same archive.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};

use crate::{ClusterSpecFile, SourceMount, hotbed};

const TEST: &str = ".falsim-test";

fn is_internal_link(link: &Path, name: &Path) -> bool {
    if link.is_absolute() {
        return false;
    }
    let Some(mut depth) = name.components().count().checked_sub(1) else {
        return false;
    };
    for part in link.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return false,
        }
    }
    true
}

fn append(
    out: &mut Builder<&File>,
    src: &Path,
    name: &Path,
    ancestors: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let meta = src.symlink_metadata()?;
    if meta.is_symlink() {
        let link = fs::read_link(src)?;
        if is_internal_link(&link, name) {
            let mut header = Header::new_gnu();
            header.set_mode(meta.permissions().mode() & 0o777);
            header.set_size(0);
            header.set_entry_type(EntryType::Symlink);
            out.append_link(&mut header, name, link)?;
            return Ok(());
        }
        // Materialize external symlinks (such as Bazel runfiles trees) into the
        // portable archive while guarding against directory symlink cycles.
        let resolved = fs::canonicalize(src)
            .with_context(|| format!("resolving external symlink {}", src.display()))?;
        let target_meta = fs::metadata(&resolved)
            .with_context(|| format!("reading external symlink target {}", resolved.display()))?;
        return append_resolved(out, &resolved, &target_meta, name, ancestors);
    }
    append_resolved(out, src, &meta, name, ancestors)
}

fn append_resolved(
    out: &mut Builder<&File>,
    src: &Path,
    meta: &fs::Metadata,
    name: &Path,
    ancestors: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let mut header = Header::new_gnu();
    header.set_mode(meta.permissions().mode() & 0o777);
    header.set_size(0);
    if meta.is_file() {
        header.set_size(meta.len());
        out.append_data(&mut header, name, File::open(src)?)?;
    } else if meta.is_dir() {
        let canon = fs::canonicalize(src)?;
        ensure!(
            ancestors.insert(canon.clone()),
            "directory symlink cycle at {}",
            src.display()
        );
        header.set_entry_type(EntryType::Directory);
        out.append_data(&mut header, name, io::empty())?;
        let res = children(out, src, name, ancestors);
        ancestors.remove(&canon);
        res?;
    } else {
        anyhow::bail!("unsupported input {}", src.display());
    }
    Ok(())
}

fn children(
    out: &mut Builder<&File>,
    src: &Path,
    name: &Path,
    ancestors: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let mut entries = fs::read_dir(src)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        append(out, &entry.path(), &name.join(entry.file_name()), ancestors)?;
    }
    Ok(())
}

fn cache() -> Result<PathBuf> {
    let home = std::env::var_os("FALSIM_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|p| p.join(".falsim")))
        .context("set FALSIM_HOME for mounted inputs")?;
    let root = std::path::absolute(home.join("inputs"))?;
    fs::create_dir_all(&root)?;
    Ok(root)
}

fn pin(source: Option<&Path>, driver: Option<&Path>, remote: bool) -> Result<PathBuf> {
    let root = cache()?;
    let archive = tempfile::NamedTempFile::new_in(&root)?;
    let mut out = Builder::new(archive.as_file());
    let mut suffix = None;
    let mut ancestors = BTreeSet::new();
    if let Some(path) = source {
        let meta = path
            .metadata()
            .with_context(|| format!("mounting {}", path.display()))?;
        if meta.is_dir() {
            ensure!(
                driver.is_none()
                    || !path.join(TEST).is_symlink() && !path.join(TEST).try_exists()?,
                "the runtime reserves {TEST}"
            );
            ancestors.insert(fs::canonicalize(path)?);
            children(&mut out, path, Path::new(""), &mut ancestors)?;
        } else {
            ensure!(
                driver.is_none() && meta.is_file(),
                "expected directory or regular file: {}",
                path.display()
            );
            append(&mut out, path, Path::new("input"), &mut ancestors)?;
            suffix = Some("input");
        }
    }
    if let Some(exe) = driver {
        ensure!(
            exe.is_file() && exe.metadata()?.permissions().mode() & 0o111 != 0,
            "missing executable {}",
            exe.display()
        );
        append(&mut out, exe, Path::new(TEST), &mut ancestors)?;
    }
    out.finish()?;
    drop(out);
    let mut hash = Sha256::new();
    io::copy(&mut archive.reopen()?, &mut hash)?;
    let digest = format!("{:x}", hash.finalize());
    let mut dest = if remote {
        hotbed::publish_mount(archive.path(), &digest)?
    } else {
        let path = root.join(&digest);
        if !path.try_exists()? {
            let stage = tempfile::tempdir_in(&root)?;
            tar::Archive::new(archive.reopen()?).unpack(stage.path())?;
            fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o755))?;
            // Concurrent nextest processes may publish the same complete input.
            if let Err(error) = fs::rename(stage.path(), &path)
                && !(error.kind() == io::ErrorKind::DirectoryNotEmpty && path.is_dir())
            {
                return Err(error.into());
            }
        }
        path
    };
    if let Some(file) = suffix {
        dest.push(file);
    }
    Ok(dest)
}

pub(super) fn prepare(
    spec: &mut ClusterSpecFile,
    base: &Path,
    runtime: Option<&Path>,
    driver: Option<(&str, &Path)>,
    remote: bool,
) -> Result<()> {
    let app = if runtime.is_some() || driver.is_some() {
        Some(pin(runtime, driver.map(|(_, exe)| exe), remote)?)
    } else {
        None
    };
    let mut inputs = BTreeMap::new();
    for node in &mut spec.nodes {
        for src in node
            .mounts
            .iter_mut()
            .map(|m| &mut m.source)
            .chain(&mut node.disk_image)
        {
            if src
                .to_str()
                .is_some_and(|s| s.starts_with("cladefs-snap://fsnap-"))
            {
                ensure!(remote, "Hotbed snapshots require FALSIM_BACKEND=hotbed");
                continue;
            }
            let original = base.join(&*src);
            let pinned = match inputs.entry(original) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    let path = pin(Some(e.key()), None, remote)?;
                    e.insert(path)
                }
            };
            src.clone_from(pinned);
        }
        if let Some(source) = &app
            && (runtime.is_some() || driver.is_some_and(|(name, _)| node.name == name))
        {
            node.mounts.push(SourceMount {
                source: source.clone(),
                target: "/app".into(),
                read_only: true,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn external_symlinks_materialize_while_internal_links_stay_relative() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let outside = tmp.path().join("outside");
        let tree = tmp.path().join("runfiles");
        fs::create_dir_all(outside.join("nested"))?;
        fs::write(outside.join("tool"), b"#!/bin/sh\necho ok\n")?;
        fs::set_permissions(outside.join("tool"), fs::Permissions::from_mode(0o755))?;
        fs::write(outside.join("nested/data"), b"payload")?;

        fs::create_dir_all(tree.join("bin"))?;
        // External absolute symlink (like Bazel runfiles)
        symlink(outside.join("tool"), tree.join("bin/tool"))?;
        // External directory symlink
        symlink(outside.join("nested"), tree.join("extdir"))?;
        // Safe internal relative symlink
        symlink("tool", tree.join("bin/alias"))?;

        let archive = tempfile::NamedTempFile::new_in(tmp.path())?;
        let mut out = Builder::new(archive.as_file());
        let mut ancestors = BTreeSet::from([fs::canonicalize(&tree)?]);
        children(&mut out, &tree, Path::new(""), &mut ancestors)?;
        out.finish()?;
        drop(out);

        let unpacked = tmp.path().join("unpacked");
        fs::create_dir_all(&unpacked)?;
        tar::Archive::new(archive.reopen()?).unpack(&unpacked)?;

        // External file symlink was materialized as an executable regular file.
        let tool_meta = unpacked.join("bin/tool").symlink_metadata()?;
        assert!(tool_meta.is_file());
        assert_eq!(tool_meta.permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::read(unpacked.join("bin/tool"))?, b"#!/bin/sh\necho ok\n");

        // External directory symlink was materialized.
        assert!(unpacked.join("extdir").symlink_metadata()?.is_dir());
        assert_eq!(fs::read(unpacked.join("extdir/data"))?, b"payload");

        // Internal relative symlink stayed a relative symlink.
        let alias_meta = unpacked.join("bin/alias").symlink_metadata()?;
        assert!(alias_meta.is_symlink());
        assert_eq!(fs::read_link(unpacked.join("bin/alias"))?, Path::new("tool"));
        Ok(())
    }
}
