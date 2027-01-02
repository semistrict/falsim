//! Mount host inputs directly via `source_fs` for local runs, and package
//! portable tar archives at the Hotbed transport boundary (`remote = true`).
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};

use crate::{ClusterSpecFile, SourceMount, driver, hotbed};

struct HashTee<'a> {
    file: &'a File,
    hasher: Sha256,
}

impl Write for HashTee<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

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

fn append<W: Write>(
    out: &mut Builder<W>,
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

fn append_resolved<W: Write>(
    out: &mut Builder<W>,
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

fn children<W: Write>(
    out: &mut Builder<W>,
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

fn publish_remote(source: &Path) -> Result<PathBuf> {
    let root = cache()?;
    let archive = tempfile::NamedTempFile::new_in(&root)?;
    let tee = HashTee {
        file: archive.as_file(),
        hasher: Sha256::new(),
    };
    let mut out = Builder::new(tee);
    let mut suffix = None;
    let mut ancestors = BTreeSet::new();
    let meta = source
        .metadata()
        .with_context(|| format!("mounting {}", source.display()))?;
    if meta.is_dir() {
        ancestors.insert(fs::canonicalize(source)?);
        children(&mut out, source, Path::new(""), &mut ancestors)?;
    } else {
        ensure!(
            meta.is_file(),
            "expected directory or regular file: {}",
            source.display()
        );
        append(&mut out, source, Path::new("input"), &mut ancestors)?;
        suffix = Some("input");
    }
    let tee = out.into_inner()?;
    let digest = format!("{:x}", tee.hasher.finalize());
    let mut dest = hotbed::publish_mount(archive.path(), &digest)?;
    if let Some(file) = suffix {
        dest.push(file);
    }
    Ok(dest)
}

fn resolve_local(path: &Path) -> Result<PathBuf> {
    let resolved =
        fs::canonicalize(path).with_context(|| format!("mounting {}", path.display()))?;
    let meta = resolved
        .symlink_metadata()
        .with_context(|| format!("mounting {}", resolved.display()))?;
    ensure!(
        meta.is_file() || meta.is_dir(),
        "expected directory or regular file: {}",
        path.display()
    );
    Ok(resolved)
}

fn node_runs_driver_program(node: &crate::spec::NodeSpecFile) -> bool {
    let first = node
        .entrypoint
        .as_deref()
        .and_then(|e| e.first())
        .or_else(|| node.command.first());
    first.is_some_and(|program| program == driver::PROGRAM)
}

pub(super) fn prepare(
    spec: &mut ClusterSpecFile,
    base: &Path,
    runtime: Option<&Path>,
    driver: Option<(&str, &Path)>,
    remote: bool,
) -> Result<()> {
    let resolve = |path: &Path| -> Result<PathBuf> {
        if remote {
            publish_remote(path)
        } else {
            resolve_local(path)
        }
    };
    let runtime_mount = match runtime {
        Some(dir) => {
            let meta = dir
                .metadata()
                .with_context(|| format!("mounting {}", dir.display()))?;
            ensure!(meta.is_dir(), "expected directory: {}", dir.display());
            Some(resolve(dir)?)
        }
        None => None,
    };
    let driver_mount = match driver {
        Some((node_name, exe)) => {
            let meta = exe
                .metadata()
                .with_context(|| format!("mounting {}", exe.display()))?;
            ensure!(
                meta.is_file() && meta.permissions().mode() & 0o111 != 0,
                "missing executable {}",
                exe.display()
            );
            Some((node_name, resolve(exe)?))
        }
        None => None,
    };

    let mut inputs = BTreeMap::new();
    for node in &mut spec.nodes {
        for m in &mut node.mounts {
            let src = &mut m.source;
            if src
                .to_str()
                .is_some_and(|s| s.starts_with("cladefs-snap://fsnap-"))
            {
                ensure!(remote, "Hotbed snapshots require FALSIM_BACKEND=hotbed");
                continue;
            }
            let original = base.join(&*src);
            let resolved = match inputs.entry(original) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    let path = resolve(e.key())?;
                    e.insert(path)
                }
            };
            src.clone_from(resolved);
            if !remote {
                m.follow_external_symlinks = true;
            }
        }
        if let Some(src) = &mut node.disk_image {
            if src
                .to_str()
                .is_some_and(|s| s.starts_with("cladefs-snap://fsnap-"))
            {
                ensure!(remote, "Hotbed snapshots require FALSIM_BACKEND=hotbed");
            } else {
                let original = base.join(&*src);
                let resolved = match inputs.entry(original) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        let path = resolve(e.key())?;
                        e.insert(path)
                    }
                };
                src.clone_from(resolved);
            }
        }
        if let Some(source) = &runtime_mount {
            node.mounts.push(SourceMount {
                source: source.clone(),
                target: "/app".into(),
                read_only: true,
                follow_external_symlinks: !remote,
            });
        }
        if let Some((driver_node, source)) = &driver_mount
            && (node.name == *driver_node || node_runs_driver_program(node))
        {
            node.mounts.push(SourceMount {
                source: source.clone(),
                target: driver::PROGRAM.into(),
                read_only: true,
                follow_external_symlinks: false,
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

    #[test]
    fn local_prepare_mounts_runtime_and_driver_directly_without_copying() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let runtime = tmp.path().join("runtime");
        fs::create_dir_all(&runtime)?;
        fs::write(runtime.join("cfg.txt"), b"ok")?;
        let exe = tmp.path().join("test-bin");
        fs::write(&exe, b"#!/bin/sh\n")?;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))?;

        let mut spec: ClusterSpecFile = serde_json::from_value(serde_json::json!({
            "name": "local-direct",
            "nodes": [
                {"name": "svc", "command": ["/bin/true"]},
                {"name": "helper", "entrypoint": [driver::PROGRAM], "command": ["--exact", "h"]},
                {"name": "driver", "command": [driver::PROGRAM, "--exact", "d"]}
            ]
        }))?;
        prepare(&mut spec, tmp.path(), Some(&runtime), Some(("driver", &exe)), false)?;

        let canon_runtime = fs::canonicalize(&runtime)?;
        let canon_exe = fs::canonicalize(&exe)?;
        // Service gets /app only, not the test binary.
        assert_eq!(spec.nodes[0].mounts.len(), 1);
        assert_eq!(spec.nodes[0].mounts[0].target, "/app");
        assert_eq!(spec.nodes[0].mounts[0].source, canon_runtime);
        // Helper running driver::PROGRAM and driver both get /app and /.falsim-test directly.
        for idx in [1, 2] {
            assert_eq!(spec.nodes[idx].mounts.len(), 2);
            assert_eq!(spec.nodes[idx].mounts[0].target, "/app");
            assert_eq!(spec.nodes[idx].mounts[0].source, canon_runtime);
            assert_eq!(spec.nodes[idx].mounts[1].target, driver::PROGRAM);
            assert_eq!(spec.nodes[idx].mounts[1].source, canon_exe);
        }
        Ok(())
    }
}
