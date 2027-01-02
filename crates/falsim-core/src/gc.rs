//! Removing what no run uses: cached images no run's manifest names,
//! pages in the page store no keyframe names, the source file caches of
//! runs that are gone, the debuginfod servers' caches no `falsim gdb`
//! session holds, which a later session fetches again as it needs, and
//! the temporary images and import staging directories that processes
//! killed half way left. `falsim remove` and `falsim prune` delete runs
//! and leave images and pages behind, since another run may still use
//! them.
//!
//! Collecting is safe against every other falsim process. It holds the
//! home alone (see [`Home::alone`]), which a process packing an image,
//! executing a run or mounting extras in a shell holds in use, so no image
//! is removed between being packed and the run that boots it writing its
//! manifest. It refuses while a run is executing, for a process that
//! holds no such lock. And it holds the page store alone, which every
//! process that reads or writes a page holds open, so no page is removed
//! that a keyframe being written names.
//!
//! An extras image for `falsim shell --with` is named by no run, and goes
//! like any other unused image: the shell that mounts it holds the home in
//! use for as long as it is open, and the next shell with the same
//! packages packs it again.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use falsim_store::{Collected, Collector, PageSet, ZERO_PAGE};
use serde::Deserialize;

use crate::home::Home;
pub use crate::prune::Act;

/// The extension of an image file in the cache.
const IMAGE_EXTENSION: &str = "erofs";

/// An image no run uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub path: PathBuf,
    pub bytes: u64,
}

/// What a collection removed, or would.
#[derive(Clone, Debug, Default)]
pub struct Garbage {
    pub images: Vec<Image>,
    pub pages: Collected,
    /// Keyframe files that do not read back, such as ones an older build
    /// of falsim wrote. No build can restore them, so the pages they name
    /// are not kept for them.
    pub unreadable_keyframes: usize,
    /// The source file caches of runs that are no longer in the home.
    pub source_caches: Vec<SourceCacheOrphan>,
    /// The debuginfod servers' caches no session holds.
    pub debuginfod_caches: Vec<crate::debuginfod_cache::Unused>,
    /// What falsim processes that are gone left half made: temporary
    /// files in the image directories and import staging directories.
    pub leftovers: Vec<Leftover>,
}

/// The source file cache of a run that is no longer in the home.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceCacheOrphan {
    pub path: PathBuf,
    /// The disk space the cache's files take.
    pub bytes: u64,
}

/// A file or directory a falsim process that is gone left half made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leftover {
    pub path: PathBuf,
    pub bytes: u64,
}

impl Garbage {
    /// The bytes the images, pages, source file caches, debuginfod caches
    /// and leftovers take.
    pub fn bytes(&self) -> u64 {
        self.image_bytes()
            + self.pages.bytes
            + self.source_cache_bytes()
            + self.debuginfod_bytes()
            + self.leftover_bytes()
    }

    pub fn source_cache_bytes(&self) -> u64 {
        self.source_caches.iter().map(|c| c.bytes).sum()
    }

    pub fn leftover_bytes(&self) -> u64 {
        self.leftovers.iter().map(|l| l.bytes).sum()
    }

    pub fn debuginfod_bytes(&self) -> u64 {
        self.debuginfod_caches.iter().map(|c| c.bytes).sum()
    }

    pub fn image_bytes(&self) -> u64 {
        self.images.iter().map(|i| i.bytes).sum()
    }
}

/// Why collecting removed nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Another falsim process holds the home in use or alone.
    InUse,
    /// A process is executing these runs.
    Executing(Vec<String>),
    /// Another process has the page store open.
    StoreOpen,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::InUse => write!(
                f,
                "another falsim process is packing an image, executing a run, or has a \
                 shell open; collect once it has finished"
            ),
            Refusal::Executing(runs) => write!(
                f,
                "run {} is executing; collect once it has finished",
                runs.join(", ")
            ),
            Refusal::StoreOpen => write!(
                f,
                "another process has the page store open, seeking in a run or the like; \
                 collect once it has finished"
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// Removes the images and pages no run in the home uses, or with
/// `Act::DryRun` finds them and removes nothing. Refused, removing
/// nothing, while another process may be about to use either; see the
/// module's description.
pub fn collect(home: &Home, act: Act) -> Result<Garbage> {
    let Some(_alone) = home.alone()? else {
        return Err(Refusal::InUse.into());
    };

    // A run executing now may not have named its image or written all its
    // keyframes yet.
    let executing: Vec<String> = run_dirs(home)?
        .into_iter()
        .filter(|dir| crate::run::executing(dir))
        .map(|dir| {
            dir.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    if !executing.is_empty() {
        return Err(Refusal::Executing(executing).into());
    }
    let collector = if home.store().is_dir() {
        Some(Collector::lock(&home.store())?.ok_or(Refusal::StoreOpen)?)
    } else {
        None
    };
    // Hold each entry through validation and collection. Store::inspect takes
    // a shared pack lock, so acquire exclusive pack locks only after scanning.
    let mut entry_leases = Vec::new();
    for dir in cluster_dirs(home)? {
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid store path")?;
        let lease = crate::cluster_session::try_lock_cluster_exclusive(home, name)?
            .ok_or(Refusal::StoreOpen)?;
        entry_leases.push(lease);
    }

    // Every check has passed: find the garbage, then remove the pages,
    // then the images, the source caches and the leftovers, then the
    // debuginfod caches, each of which a session may be holding until the
    // moment it is locked.
    let assets = scan_live_assets(home, true)?;
    let mut images = unused_images_with_used(home, &assets.used_images)?;
    let source_caches = orphan_source_caches(home, &assets.run_ids)?;
    let leftovers = leftovers(home, &assets.used_images)?;
    let store_act = match act {
        Act::DryRun => falsim_store::Act::DryRun,
        Act::Remove => falsim_store::Act::Remove,
    };
    let mut stores = Vec::new();
    let mut sources = Vec::new();
    let mut obsolete = Vec::new();
    for LiveEntry {
        dir,
        pages: live,
        sources: reachable,
        unused_startups: unused,
    } in assets.entries
    {
        if !unused.is_empty() {
            obsolete.push((crate::session_db::cluster_db_path(&dir), unused));
        }
        sources.push((crate::session_db::cluster_db_path(&dir), reachable));
        let chunks = crate::session_db::cluster_chunks_dir(&dir);
        if chunks.is_dir() {
            stores.push((Collector::lock(&chunks)?.ok_or(Refusal::StoreOpen)?, live));
        }
    }
    if let Some(collector) = collector {
        stores.push((collector, assets.live_pages));
    }
    // Drop private references only after validation and all exclusive locks,
    // before sweeping any pages or source objects they used to reference.
    if act == Act::Remove {
        for (path, ids) in obsolete {
            crate::session_db::SessionDb::open_readwrite(&path)?.remove_startups(&ids)?;
        }
    }
    let mut pages = Collected::default();
    for (collector, live) in stores {
        let collected = collector
            .collect(&live, store_act)
            .context("collecting the page store")?;
        pages.pages += collected.pages;
        pages.bytes += collected.bytes;
    }
    if act == Act::Remove {
        for (db, live) in sources {
            falsim_store::source::Objects::sweep(&db, &live)?;
        }
        for image in &images {
            fs::remove_file(&image.path)
                .with_context(|| format!("removing {}", image.path.display()))?;
        }
        for cache in &source_caches {
            fs::remove_dir_all(&cache.path)
                .with_context(|| format!("removing {}", cache.path.display()))?;
        }
        for leftover in &leftovers {
            let path = &leftover.path;
            let removed = if path.is_dir() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            };
            removed.with_context(|| format!("removing {}", path.display()))?;
        }
    }
    images.extend(crate::oci::cache::evict(home, act)?);
    let debuginfod_caches = crate::debuginfod_cache::collect(&home.debuginfod_cache(), act)?;
    Ok(Garbage {
        images,
        pages,
        unreadable_keyframes: assets.unreadable_keyframes,
        source_caches,
        debuginfod_caches,
        leftovers,
    })
}

/// The source file caches whose run is not in the home, removed or
/// imported elsewhere before `falsim remove` took its cache with it.
fn orphan_source_caches(home: &Home, run_ids: &HashSet<String>) -> Result<Vec<SourceCacheOrphan>> {
    let entries = match fs::read_dir(home.source_cache()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context("reading the source file caches"),
    };
    let mut orphans = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|id| run_ids.contains(id))
        {
            continue;
        }
        let path = entry.path();
        let bytes = crate::home::bytes_under(&path);
        orphans.push(SourceCacheOrphan { path, bytes });
    }
    orphans.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(orphans)
}

/// The images in the cache that no run's manifest names, by path. Reads
/// manifests and recorded cluster keyframes to avoid missing disk base images;
/// it takes no lock, so the answer is as of now.
pub fn unused_images(home: &Home) -> Result<Vec<Image>> {
    let assets = scan_live_assets(home, false)?;
    let mut images = unused_images_with_used(home, &assets.used_images)?;
    images.extend(crate::oci::cache::evict(home, Act::DryRun)?);
    Ok(images)
}

struct LiveEntry {
    dir: PathBuf,
    pages: PageSet,
    sources: PageSet,
    unused_startups: HashSet<i64>,
}

struct LiveAssets {
    run_ids: HashSet<String>,
    entries: Vec<LiveEntry>,
    used_images: HashSet<(u64, u64)>,
    live_pages: PageSet,
    unreadable_keyframes: usize,
}

struct ScanIssue {
    is_cluster: bool,
    newer_format: bool,
    message: String,
}

fn format_scan_issues(issues: Vec<ScanIssue>) -> anyhow::Error {
    const MAX_LISTED: usize = 10;
    let newer_count = issues.iter().filter(|i| i.newer_format).count();
    let invalid_cluster_count = issues
        .iter()
        .filter(|i| i.is_cluster && !i.newer_format)
        .count();

    if issues.len() == 1 {
        let issue = &issues[0];
        let mut msg = issue.message.clone();
        if issue.is_cluster && !issue.newer_format {
            msg.push_str("\nhint: run `falsim prune --invalid --dry-run` to inspect invalid clusters");
        }
        return anyhow::anyhow!("{msg}");
    }

    let mut out = format!(
        "refusing to run gc: {} artifact(s) failed validation (no pages or files were removed):",
        issues.len()
    );
    for issue in issues.iter().take(MAX_LISTED) {
        out.push_str("\n  - ");
        out.push_str(&issue.message);
    }
    if issues.len() > MAX_LISTED {
        out.push_str(&format!("\n  ... and {} more", issues.len() - MAX_LISTED));
    }
    if newer_count > 0 {
        out.push_str(&format!(
            "\nhint: {newer_count} artifact(s) were written by a newer build of falsim; upgrade falsim before running gc"
        ));
    }
    if invalid_cluster_count > 0 {
        out.push_str(&format!(
            "\nhint: {invalid_cluster_count} cluster(s) are corrupt or use an unsupported legacy format; run `falsim prune --invalid --dry-run` to review and remove them"
        ));
    }
    anyhow::anyhow!("{out}")
}

/// Scans every standalone run, recorded cluster, and registered exported
/// snapshot in a single pass, collecting all live image inodes and (when
/// `collect_pages` is true) live page hashes.
///
/// Always fails closed if any artifact is unreadable, corrupt, or from an
/// unsupported version, aggregating all offending artifacts so the caller can
/// see every blocker in one run.
fn scan_live_assets(home: &Home, collect_pages: bool) -> Result<LiveAssets> {
    let mut named: HashSet<PathBuf> = HashSet::new();
    let mut live_pages = PageSet::default();
    let mut issues: Vec<ScanIssue> = Vec::new();

    let mut run_ids = HashSet::new();
    // 1. Standalone runs.
    let mut rdirs = run_dirs(home)?;
    rdirs.sort();
    for dir in rdirs {
        match scan_standalone_run_dir(&dir, collect_pages) {
            Ok((images, hashes)) => {
                if let Some(id) = dir.file_name().and_then(|id| id.to_str()) {
                    run_ids.insert(id.to_owned());
                }
                named.extend(images);
                if collect_pages {
                    live_pages.extend(hashes);
                }
            }
            Err(err) => issues.push(ScanIssue {
                is_cluster: false,
                newer_format: crate::cluster::is_newer_format_error(&err),
                message: format!("{err:#}"),
            }),
        }
    }

    // 2. Recorded clusters.
    let mut entries = Vec::new();
    let mut cdirs = cluster_dirs(home)?;
    cdirs.sort();
    for dir in cdirs {
        match crate::cluster::scan_cluster_dir_assets(&dir) {
            Ok(assets) => {
                named.extend(assets.images);
                run_ids.extend(assets.run_ids);
                if collect_pages {
                    entries.push(LiveEntry {
                        dir,
                        pages: assets.hashes.into_iter().collect(),
                        sources: assets.sources,
                        unused_startups: assets.unused_startups,
                    });
                }
            }
            Err(err) => issues.push(ScanIssue {
                is_cluster: true,
                newer_format: crate::cluster::is_newer_format_error(&err),
                message: format!("{err:#}"),
            }),
        }
    }

    // 3. Registered exported cluster snapshots.
    for result in scan_snapshot_root_targets(home)? {
        let snap_path = match result {
            Ok(path) => path,
            Err(err) => {
                issues.push(ScanIssue {
                    is_cluster: false,
                    newer_format: crate::cluster::is_newer_format_error(&err),
                    message: format!("{err:#}"),
                });
                continue;
            }
        };
        if !snap_path.is_file() {
            continue;
        }
        match crate::cluster_session::decode_saved_snapshot_file_live_assets(&snap_path)
            .with_context(|| {
                format!(
                    "decoding registered cluster snapshot {} (remove corrupt snapshot before running gc)",
                    snap_path.display()
                )
            }) {
            Ok((hashes, images)) => {
                named.extend(images);
                if collect_pages {
                    live_pages.extend(hashes);
                }
            }
            Err(err) => issues.push(ScanIssue {
                is_cluster: false,
                newer_format: crate::cluster::is_newer_format_error(&err),
                message: format!("{err:#}"),
            }),
        }
    }

    if !issues.is_empty() {
        return Err(format_scan_issues(issues));
    }

    // Fail closed on permission or I/O errors while resolving referenced image
    // paths so inaccessible references never cause GC to delete a live cached
    // target (#1205).
    let mut used_images = HashSet::new();
    for path in &named {
        match fs::metadata(path) {
            Ok(meta) => {
                used_images.insert((meta.dev(), meta.ino()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "checking referenced image {} (fix permissions before running gc)",
                        path.display()
                    )
                });
            }
        }
    }
    Ok(LiveAssets {
        run_ids,
        entries,
        used_images,
        live_pages,
        unreadable_keyframes: 0,
    })
}

fn scan_standalone_run_dir(
    dir: &Path,
    collect_pages: bool,
) -> Result<(Vec<PathBuf>, Vec<[u8; 32]>)> {
    let uses = read_uses(dir)?;
    let images = uses
        .as_ref()
        .map(|spec| {
            let layers = spec.layers.iter().map(|l| l.path.clone());
            spec.image.iter().cloned().chain(layers).collect()
        })
        .unwrap_or_default();
    let mut hashes = Vec::new();
    if collect_pages {
        let recorded = dir.join(crate::keyframes::DIR);
        let kept = recorded.join(crate::keyframes::KEPT);
        for keyframes in [recorded, kept] {
            let entries = match fs::read_dir(&keyframes) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(e).with_context(|| format!("reading {}", keyframes.display()));
                }
            };
            for entry in entries {
                let path = entry?.path();
                let is_keyframe = path
                    .extension()
                    .is_some_and(|e| e == crate::keyframes::EXTENSION);
                if !is_keyframe {
                    continue;
                }
                let bytes =
                    fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
                let kf = crate::keyframes::decode(&bytes).with_context(|| {
                    format!(
                        "decoding standalone keyframe {} (repair or remove corrupt keyframe before running gc)",
                        path.display()
                    )
                })?;
                if let Some(spec) = uses.as_ref() {
                    crate::keyframes::validate_standalone_virtio(spec.virtio_devices, &kf)
                        .with_context(|| {
                            format!(
                                "validating standalone keyframe {} against manifest (repair or remove corrupt keyframe before running gc)",
                                path.display()
                            )
                        })?;
                }
                hashes.extend(
                    kf.pages
                        .into_iter()
                        .map(|(_, hash)| hash)
                        .filter(|hash| *hash != ZERO_PAGE),
                );
            }
        }
    }
    Ok((images, hashes))
}

fn unused_images_with_used(home: &Home, used: &HashSet<(u64, u64)>) -> Result<Vec<Image>> {
    let mut unused = Vec::new();
    for path in cached_images(home)? {
        let meta = fs::metadata(&path).with_context(|| format!("reading {}", path.display()))?;
        if used.contains(&(meta.dev(), meta.ino())) {
            continue;
        }
        unused.push(Image {
            path,
            bytes: meta.len(),
        });
    }
    unused.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(unused)
}

/// The directories in the home's runs directory.
fn run_dirs(home: &Home) -> Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let entries = match fs::read_dir(home.runs()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(dirs),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

/// The fields of a manifest that name the run's image and its layers.
#[derive(Deserialize)]
struct Uses {
    spec: UsesSpec,
}

#[derive(Deserialize)]
struct UsesSpec {
    image: Option<PathBuf>,
    #[serde(default)]
    layers: Vec<UsesLayer>,
    #[serde(default)]
    virtio_devices: bool,
}

#[derive(Deserialize)]
struct UsesLayer {
    path: PathBuf,
}

fn read_uses(dir: &Path) -> Result<Option<UsesSpec>> {
    let path = dir.join(crate::run::MANIFEST);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let uses: Uses = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "{} does not say which image the run uses; remove the run or the file",
            path.display()
        )
    })?;
    Ok(Some(uses.spec))
}

/// Whether a process with id `pid` is alive.
pub(crate) fn alive(pid: u32) -> bool {
    falsim_vmm::process_alive(pid)
}

/// What falsim processes that are gone left half made in the home: the
/// temporary images and scratch files of an image being packed, in the
/// image directories, and the staging directories of imports, in the
/// home's root. Each is named for the process that made it. Collecting
/// holds the home alone, so no process is packing or importing here now;
/// a leftover whose process id is alive, as another program's by now,
/// waits for a later collection.
/// Parses the writer PID from an exact generated spill entry of the form
/// `falsim-{xfer,disk,base}-<pid>-<seq>.bin` (regular file) or
/// `falsim-xfer-<pid>-<seq>.d` (private transfer dir) where `<pid>` and `<seq>`
/// are strictly ASCII decimal integers. Rejects any unrelated user entry (#1069).
fn parse_spill_temp_pid(name: &str, is_dir: bool) -> Option<u32> {
    let (rest, suffix) = if is_dir {
        (
            name.strip_prefix("falsim-xfer-")
                .or_else(|| name.strip_prefix("falsim-session-"))?,
            ".d",
        )
    } else {
        (
            name.strip_prefix("falsim-xfer-")
                .or_else(|| name.strip_prefix("falsim-disk-"))
                .or_else(|| name.strip_prefix("falsim-base-"))?,
            ".bin",
        )
    };
    let stem = rest.strip_suffix(suffix)?;
    let (pid_str, seq_str) = stem.split_once('-')?;
    if pid_str.is_empty()
        || seq_str.is_empty()
        || !pid_str.bytes().all(|b| b.is_ascii_digit())
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    seq_str.parse::<u64>().ok()?;
    pid_str.parse::<u32>().ok()
}

fn leftovers(home: &Home, used_images: &HashSet<(u64, u64)>) -> Result<Vec<Leftover>> {
    let mut found = Vec::new();

    // Temporary images and their scratch files.
    for dir in image_dirs(home)? {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(pid) = crate::image::temp_writer(&path) else {
                continue;
            };
            if alive(pid) || !entry.file_type()?.is_file() {
                continue;
            }
            let bytes = entry.metadata()?.len();
            found.push(Leftover { path, bytes });
        }
    }

    // Import staging directories.
    for entry in fs::read_dir(home.root())? {
        let entry = entry?;
        let path = entry.path();
        let Some(pid) = crate::export::staging_writer(&path) else {
            continue;
        };
        if alive(pid) || !entry.file_type()?.is_dir() {
            continue;
        }
        let bytes = crate::home::bytes_under(&path);
        found.push(Leftover { path, bytes });
    }

    // Abandoned OCI pulls and builds in runtime scratch.
    for (path, bytes) in crate::oci::collect_oci_leftovers(home, alive)? {
        found.push(Leftover { path, bytes });
    }

    // Interrupted `.tmp-<hash>-<pid>-<seq>` staging files in `repro-inputs/`
    // left behind by dead processes. Frozen content-addressed files themselves
    // stay until removed manually (referenced by exported `repro.json` files).
    match fs::read_dir(home.repro_inputs()) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.starts_with(".tmp-") {
                    continue;
                }
                let pid = name
                    .rsplit('-')
                    .nth(1)
                    .and_then(|s| s.parse::<u32>().ok());
                if pid.is_some_and(alive) {
                    continue;
                }
                let bytes = entry.metadata()?.len();
                found.push(Leftover { path, bytes });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("scanning repro-inputs directory"),
    }

    // Stale exported snapshot root markers whose target file was deleted, plus
    // interrupted `.tmp-<pid>-*` marker writes left by dead processes (#1013).
    // Any non-NotFound error (such as EACCES on a live snapshot's parent dir)
    // fails closed so GC never deletes an active root marker.
    match fs::read_dir(home.snapshot_roots()) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if !entry.file_type()?.is_file() {
                    continue;
                }
                if let Some(pid) = crate::image::temp_writer(&path) {
                    if !alive(pid) {
                        let bytes = entry.metadata()?.len();
                        found.push(Leftover { path, bytes });
                    }
                    continue;
                }
                let target = read_snapshot_root_target(&path)?;
                match fs::metadata(&target) {
                    Ok(meta) if meta.is_file() => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let bytes = entry.metadata()?.len();
                        found.push(Leftover { path, bytes });
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!(
                                "checking registered cluster snapshot {} (fix permissions or remove the file before running gc)",
                                target.display()
                            )
                        });
                    }
                    Ok(_) => {
                        anyhow::bail!(
                            "registered cluster snapshot path {} is not a regular file",
                            target.display()
                        );
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("reading exported snapshot roots"),
    }

    // Interrupted cross-process disk transfer files (`falsim-xfer-<pid>-<seq>.bin`)
    // and pre-unlink spill/clone files (`falsim-disk-`/`falsim-base-`) left
    // behind in the spill directory by dead processes (#1020, #1069). Validate
    // the exact filename grammar and preserve any referenced live image inode.
    match fs::read_dir(home.disks()) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                let ft = entry.file_type()?;
                let is_dir = ft.is_dir();
                if !ft.is_file() && !is_dir {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if let Some(pid) = parse_spill_temp_pid(name, is_dir)
                    && !alive(pid)
                {
                    if is_dir {
                        if dir_contains_used_image(&path, used_images)? {
                            continue;
                        }
                        let bytes = crate::home::bytes_under(&path);
                        found.push(Leftover { path, bytes });
                    } else {
                        let meta = entry.metadata()?;
                        if used_images.contains(&(meta.dev(), meta.ino())) {
                            continue;
                        }
                        found.push(Leftover {
                            path,
                            bytes: meta.len(),
                        });
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("reading virtual disk spill directory"),
    }
    // Interrupted cluster staging directories (`<id>.<pid>.<seq>`) left behind
    // by dead processes, plus orphaned per-cluster publish/read lock files
    // (`<id>.lock` whose cluster directory is gone and retired `.publish.lock`).
    // GC holds `home.alone()`, and we additionally verify a non-blocking
    // exclusive lock before claiming any lock file as a leftover.
    let cluster_staging = home.clusters().join(".staging");
    match fs::read_dir(&cluster_staging) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                let ft = entry.file_type()?;
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if ft.is_dir() {
                    if let Some(pid) = parse_cluster_stage_pid(name)
                        && !alive(pid)
                    {
                        let bytes = crate::home::bytes_under(&path);
                        found.push(Leftover { path, bytes });
                    }
                } else if ft.is_file() {
                    let orphaned_lock = if name == ".publish.lock" {
                        true
                    } else if let Some(id) = name.strip_suffix(".lock") {
                        !id.is_empty() && !id.starts_with('.') && !home.clusters().join(id).exists()
                    } else {
                        false
                    };
                    if orphaned_lock
                        && let Ok(lock_file) = falsim_store::open_lock(&path)
                        && lock_file.try_lock().is_ok()
                    {
                        let bytes = entry.metadata()?.len();
                        found.push(Leftover { path, bytes });
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "reading cluster staging directory {}",
                    cluster_staging.display()
                )
            });
        }
    }

    // Legacy cluster staging directories (`<home>/tmp/clusters-staging/<id>.<pid>.<seq>`)
    // left by earlier builds before staging moved under `clusters/.staging`.
    let legacy_cluster_staging = home.root().join("tmp").join("clusters-staging");
    match fs::read_dir(&legacy_cluster_staging) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if let Some(pid) = parse_cluster_stage_pid(name)
                    && !alive(pid)
                {
                    let bytes = crate::home::bytes_under(&path);
                    found.push(Leftover { path, bytes });
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "reading legacy cluster staging directory {}",
                    legacy_cluster_staging.display()
                )
            });
        }
    }

    found.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(found)
}

/// Parses the writer PID from a cluster staging directory name
/// `<id>.<pid>.<seq>` created by `alloc_cluster_stage_dir`.
fn parse_cluster_stage_pid(name: &str) -> Option<u32> {
    let (prefix, seq_str) = name.rsplit_once('.')?;
    let (id_str, pid_str) = prefix.rsplit_once('.')?;
    if id_str.is_empty()
        || pid_str.is_empty()
        || seq_str.is_empty()
        || !pid_str.bytes().all(|b| b.is_ascii_digit())
        || !seq_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    seq_str.parse::<u64>().ok()?;
    pid_str.parse::<u32>().ok()
}

/// Returns true if `dir` (or any nested subdirectory) contains a file whose
/// `(dev, ino)` is referenced by `used_images`. Fails closed on any unreadable
/// directory or entry (#1156).
fn dir_contains_used_image(dir: &Path, used_images: &HashSet<(u64, u64)>) -> Result<bool> {
    for entry in fs::read_dir(dir)
        .with_context(|| format!("inspecting spill transfer directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let sym_meta = fs::symlink_metadata(&path)
            .with_context(|| format!("stat entry {} inside spill directory", path.display()))?;
        let ft = sym_meta.file_type();
        if ft.is_dir() {
            if dir_contains_used_image(&path, used_images)? {
                return Ok(true);
            }
        } else if ft.is_file() {
            if used_images.contains(&(sym_meta.dev(), sym_meta.ino())) {
                return Ok(true);
            }
        } else if ft.is_symlink()
            && let Ok(target_meta) = fs::metadata(&path)
            && used_images.contains(&(target_meta.dev(), target_meta.ino()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The directories images are cached in: the cache's top, where the
/// first way of building images kept them, and the directory of each way
/// since.
fn image_dirs(home: &Home) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(home.image_cache()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut dirs = vec![home.image_cache()];
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

/// Every image file in the cache, in each of its directories.
fn cached_images(home: &Home) -> Result<Vec<PathBuf>> {
    let mut images = Vec::new();
    for dir in image_dirs(home)? {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let is_image = path.extension().is_some_and(|e| e == IMAGE_EXTENSION);
            if is_image && entry.file_type()?.is_file() {
                images.push(path);
            }
        }
    }
    Ok(images)
}

fn read_snapshot_root_target(marker: &Path) -> Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let bytes = fs::read(marker)
        .with_context(|| format!("reading snapshot root marker {}", marker.display()))?;
    if bytes.is_empty() {
        anyhow::bail!("snapshot root marker {} is empty", marker.display());
    }
    let expected_name = format!("{}.root", blake3::hash(&bytes).to_hex());
    let actual_name = marker.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if actual_name != expected_name {
        anyhow::bail!(
            "snapshot root marker {} is damaged (content digest mismatch; expected {expected_name}); repair or remove the marker before running gc",
            marker.display()
        );
    }
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

fn scan_snapshot_root_targets(home: &Home) -> Result<Vec<Result<PathBuf>>> {
    let mut results = Vec::new();
    let entries = match fs::read_dir(home.snapshot_roots()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(results),
        Err(e) => return Err(e).context("reading exported snapshot roots"),
    };
    let mut marker_paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        if crate::image::temp_writer(&path).is_some() {
            continue;
        }
        marker_paths.push(path);
    }
    marker_paths.sort();
    for path in marker_paths {
        let target = match read_snapshot_root_target(&path) {
            Ok(target) => target,
            Err(err) => {
                results.push(Err(err));
                continue;
            }
        };
        match fs::metadata(&target) {
            Ok(meta) if meta.is_file() => results.push(Ok(target)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                results.push(Err(anyhow::Error::from(e).context(format!(
                    "checking registered cluster snapshot {} (fix permissions or remove the file before running gc)",
                    target.display()
                ))));
            }
            Ok(_) => {
                results.push(Err(anyhow::anyhow!(
                    "registered cluster snapshot path {} is not a regular file",
                    target.display()
                )));
            }
        }
    }
    Ok(results)
}

fn cluster_dirs(home: &Home) -> Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let entries = match fs::read_dir(home.clusters()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(dirs),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_name() == ".staging" {
            continue;
        }
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    // collect() over a temporary home holding hand-made runs: manifests
    // that name only their image, keyframes that hold only pages, images
    // in both layouts of the images directory, and pages in a real page
    // store. Checks what goes, what stays, what a dry run leaves, and
    // when collecting refuses and removes nothing.
    use super::*;
    use falsim_store::{Hash, Store};
    use falsim_vmm::snapshot::Keyframe;

    const PAGE: usize = 4096;

    /// A process id above any Linux gives out, so no process has it.
    const NO_PROCESS: u32 = u32::MAX;

    /// A fresh home for one test.
    fn home(name: &str) -> Home {
        let root = std::env::temp_dir().join(format!("falsim-gc-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        Home::at(root).unwrap()
    }

    /// An image file of `len` bytes at `path`.
    fn image(path: &Path, len: usize) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![1u8; len]).unwrap();
        path.to_path_buf()
    }

    /// A run directory whose manifest names `image`, with a keyframe at
    /// each step of `keyframes` naming its pages.
    fn run(home: &Home, id: &str, image: Option<&Path>, keyframes: &[(u64, &[Hash])]) -> PathBuf {
        let dir = home.runs().join(id);
        fs::create_dir_all(&dir).unwrap();
        let manifest = serde_json::json!({ "id": id, "spec": { "image": image } });
        fs::write(dir.join(crate::run::MANIFEST), manifest.to_string()).unwrap();
        for (step, pages) in keyframes {
            let mut kf = Keyframe::default();
            kf.step = *step;
            kf.pages = pages.iter().zip(0..).map(|(h, i)| (i, *h)).collect();
            crate::keyframes::save(&dir, &kf).unwrap();
        }
        dir
    }

    /// Stores a page for each fill and returns their hashes.
    fn pages(home: &Home, fills: &[u8]) -> Vec<Hash> {
        let mut store = Store::open(&home.store()).unwrap();
        let hashes = fills
            .iter()
            .map(|f| {
                let mut page = vec![0u8; PAGE];
                page[..64].fill(*f);
                store.put(&page).unwrap()
            })
            .collect();
        store.sync().unwrap();
        hashes
    }

    /// `collect` once the locks a test let go of are free (see
    /// [`crate::settle`]).
    fn settled(home: &Home, act: Act) -> Garbage {
        crate::settle::settle("collecting without a refusal", || {
            match collect(home, act) {
                Ok(garbage) => Some(garbage),
                Err(e) if e.downcast_ref::<Refusal>().is_some() => None,
                Err(e) => panic!("collecting failed: {e:#}"),
            }
        })
    }

    /// Waits until `collect` refuses with `expected`. A lock the test let
    /// go of may still look held for a moment (see [`crate::settle`]) and
    /// make `collect` refuse for that reason first.
    fn refused_with(home: &Home, act: Act, expected: Refusal) {
        let what = format!("collecting to refuse with {expected:?}");
        crate::settle::settle(&what, || {
            (refusal(collect(home, act)) == expected).then_some(())
        });
    }

    /// The refusal `collect` failed with.
    fn refusal(result: Result<Garbage>) -> Refusal {
        let err = result.expect_err("collecting should refuse");
        err.downcast_ref::<Refusal>()
            .unwrap_or_else(|| panic!("not a refusal: {err:#}"))
            .clone()
    }

    #[test]
    fn images_no_run_names_go_from_either_layout() {
        // Two runs name an image each, one in images/2 and one in the
        // older top-level images directory. The unused image beside each,
        // and an extras image no run names, go; a dry run names them and
        // deletes nothing. A temporary file named for process 1, which
        // is alive, is no image and stays.
        let home = home("images");
        let top = home.root().join("images");
        let used_new = image(&home.images().join("store-a.erofs"), 10);
        let used_old = image(&top.join("store-b.erofs"), 20);
        let unused_new = image(&home.images().join("store-c.erofs"), 30);
        let unused_old = image(&top.join("0123abcd.erofs"), 40);
        let extras = image(&home.images().join("extras-d.erofs"), 50);
        let leftover = image(&home.images().join("store-e.tmp-1-0"), 60);
        run(&home, "r1", Some(&used_new), &[]);
        run(&home, "r2", Some(&used_old), &[]);
        run(&home, "r3", None, &[]);

        let planned = settled(&home, Act::DryRun);
        let mut named: Vec<(PathBuf, u64)> = planned
            .images
            .iter()
            .map(|i| (i.path.clone(), i.bytes))
            .collect();
        named.sort();
        let mut expected = vec![
            (unused_new.clone(), 30),
            (unused_old.clone(), 40),
            (extras.clone(), 50),
        ];
        expected.sort();
        assert_eq!(named, expected);
        assert_eq!(planned.bytes(), 120);
        assert!(unused_new.exists() && unused_old.exists() && extras.exists());

        let collected = settled(&home, Act::Remove);
        assert_eq!(collected.images.len(), 3);
        assert!(!unused_new.exists() && !unused_old.exists() && !extras.exists());
        assert!(used_new.exists() && used_old.exists() && leftover.exists());
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn leftovers_of_processes_that_are_gone_go() {
        // A process killed while it packed an image leaves its temporary
        // image and scratch files in the image directories, and one
        // killed while it imported leaves its staging directory. Those
        // named for a process that is gone go, and a dry run names them
        // and removes nothing. Those named for a live process stay, as
        // do files and directories that are no falsim process's.
        let home = home("leftovers");
        let top = home.root().join("images");
        let here = std::process::id();
        let gone = [
            image(
                &home.images().join(format!("store-a.tmp-{NO_PROCESS}-0")),
                10,
            ),
            image(
                &home
                    .images()
                    .join(format!("store-a.tmp-{NO_PROCESS}-0.tar")),
                20,
            ),
            image(&top.join(format!("root.tmp-{NO_PROCESS}-3")), 30),
        ];
        let staging = home.root().join(format!("importing-{NO_PROCESS}"));
        image(&staging.join("trace.bin"), 40);
        let kept = [
            image(&home.images().join(format!("store-b.tmp-{here}-0")), 50),
            image(&home.images().join("notes.txt"), 60),
            image(
                &home
                    .root()
                    .join(format!("importing-{here}"))
                    .join("trace.bin"),
                70,
            ),
            image(&home.root().join("importing-notes").join("readme"), 80),
        ];

        let planned = settled(&home, Act::DryRun);
        let mut named: Vec<PathBuf> = planned.leftovers.iter().map(|l| l.path.clone()).collect();
        named.sort();
        let mut expected = gone.to_vec();
        expected.push(staging.clone());
        expected.sort();
        assert_eq!(named, expected);
        assert!(planned.bytes() >= 60);
        assert!(expected.iter().all(|path| path.exists()));

        let collected = settled(&home, Act::Remove);
        assert_eq!(collected.leftovers.len(), expected.len());
        assert!(expected.iter().all(|path| !path.exists()));
        assert!(kept.iter().all(|path| path.exists()));
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn pages_no_keyframe_names_go() {
        // r names pages 0 and 1, and its fork f reads r's keyframes and
        // names page 2 in its own and page 3 in one kept where something
        // looked inside f. Page 4 is named by no keyframe and goes.
        // A dry run counts the same and removes nothing.
        let home = home("pages");
        let hashes = pages(&home, &[1, 2, 3, 4, 5]);
        run(
            &home,
            "r",
            None,
            &[(256, &hashes[..1]), (512, &hashes[1..2])],
        );
        let fork = run(&home, "f", None, &[(1024, &hashes[2..3])]);
        let mut looked = Keyframe::default();
        looked.step = 1500;
        looked.parent = Some(1024);
        looked.pages = vec![(0, hashes[3])];
        crate::keyframes::keep(&fork, &looked).unwrap();

        let planned = settled(&home, Act::DryRun);
        assert_eq!(planned.pages.pages, 1);
        assert!(planned.pages.bytes > 0);
        assert_eq!(planned.unreadable_keyframes, 0);
        assert!(Store::open(&home.store()).unwrap().contains(&hashes[4]));

        let collected = settled(&home, Act::Remove);
        assert_eq!(collected.pages, planned.pages);
        let store = Store::open(&home.store()).unwrap();
        let mut out = vec![0u8; PAGE];
        for hash in &hashes[..4] {
            store.get(hash, &mut out).unwrap();
        }
        assert!(!store.contains(&hashes[4]));
        drop(store);
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn gc_fails_closed_on_corrupt_standalone_keyframe_and_v2_trailer() {
        let home = home("corrupt-kf-fail-closed");
        let hashes = pages(&home, &[1, 2, 3]);
        let r = run(&home, "r", None, &[(256, &hashes[..1])]);

        // Write a valid v3 keyframe referencing page 1, then corrupt its VirtIO trailer.
        let mut kf2 = Keyframe::default();
        kf2.step = 512;
        kf2.pages = vec![(0, hashes[1])];
        kf2.set_virtio_state(falsim_vmm::virtio_mmio::VirtioDevicesSnapshot {
            fs: Some(falsim_vmm::virtio_fs::VirtioFs::new(0x1000_0000, 4 << 20)),
            blk: Some(falsim_vmm::virtio_blk::VirtioBlk::new(16 << 20).snapshot()),
            console: Some(falsim_vmm::virtio_console::VirtioConsole::new().snapshot()),
            rng: Some(falsim_vmm::virtio_rng::VirtioRng::new([9u8; 32]).snapshot()),
            ..Default::default()
        });
        let good_bytes = crate::keyframes::encode(&kf2).unwrap();

        // 1. Standalone 1-byte flip inside the VirtIO trailer (no trailing byte)
        //    corrupts next_used != next_avail and must fail closed in both decode and GC.
        let mut flipped = good_bytes.clone();
        *flipped.last_mut().unwrap() ^= 0xff;
        assert!(
            crate::keyframes::decode(&flipped).is_err(),
            "1-byte VirtIO trailer corruption must fail decode"
        );
        let kf_path = r.join(crate::keyframes::DIR).join("0000000000000512.kf");
        fs::write(&kf_path, &flipped).unwrap();

        // GC must refuse to run and must NOT sweep page 1 or page 2.
        let err = collect(&home, Act::Remove).expect_err(
            "GC must fail closed on 1-byte corrupt v3 VirtIO trailer without trailing garbage",
        );
        assert!(
            format!("{err:#}").contains("decoding standalone keyframe"),
            "{err:#}"
        );
        let store = Store::open(&home.store()).unwrap();
        assert!(store.contains(&hashes[0]));
        assert!(store.contains(&hashes[1]));
        assert!(store.contains(&hashes[2]));
        drop(store);

        // 2. Trailing garbage alone must also fail closed in both decode and GC.
        let mut trailing = good_bytes;
        trailing.push(0x42);
        assert!(crate::keyframes::decode(&trailing).is_err());
        fs::write(&kf_path, &trailing).unwrap();
        let err = collect(&home, Act::Remove)
            .expect_err("GC must fail closed when a standalone keyframe has trailing garbage");
        assert!(
            format!("{err:#}").contains("decoding standalone keyframe"),
            "{err:#}"
        );
        let store = Store::open(&home.store()).unwrap();
        assert!(store.contains(&hashes[0]));
        assert!(store.contains(&hashes[1]));
        assert!(store.contains(&hashes[2]));
        drop(store);
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn gc_and_restore_share_standalone_virtio_manifest_validation() {
        let home = home("standalone-virtio-manifest-parity");
        let hashes = pages(&home, &[1, 2]);
        let dir = home.runs().join("r");
        fs::create_dir_all(&dir).unwrap();

        let standalone_v3 = falsim_vmm::virtio_mmio::VirtioDevicesSnapshot {
            console: Some(falsim_vmm::virtio_console::VirtioConsole::new().snapshot()),
            rng: Some(falsim_vmm::virtio_rng::VirtioRng::new([7u8; 32]).snapshot()),
            ..Default::default()
        };

        // 1. virtio_devices=true run with valid standalone keyframe passes both validator and GC.
        fs::write(
            dir.join(crate::run::MANIFEST),
            serde_json::json!({ "id": "r", "spec": { "image": null, "virtio_devices": true } })
                .to_string(),
        )
        .unwrap();
        let mut good_kf = Keyframe::default();
        good_kf.step = 256;
        good_kf.pages = vec![(0, hashes[0])];
        good_kf.set_virtio_state(standalone_v3.clone());
        assert!(crate::keyframes::validate_standalone_virtio(true, &good_kf).is_ok());
        crate::keyframes::save(&dir, &good_kf).unwrap();
        let planned = settled(&home, Act::DryRun);
        assert_eq!(planned.pages.pages, 1);

        // 2. virtio_devices=true run with missing VirtIO (v1) keyframe fails both validator and GC.
        let mut missing_kf = Keyframe::default();
        missing_kf.step = 256;
        missing_kf.pages = vec![(0, hashes[0])];
        assert!(crate::keyframes::validate_standalone_virtio(true, &missing_kf).is_err());
        crate::keyframes::save(&dir, &missing_kf).unwrap();
        assert!(collect(&home, Act::DryRun).is_err());

        // 3. virtio_devices=true run with unexpected blk device fails both validator and GC.
        let mut extra_blk = good_kf.clone();
        let mut bad_virtio = standalone_v3.clone();
        bad_virtio.blk = Some(falsim_vmm::virtio_blk::VirtioBlk::new(16 << 20).snapshot());
        extra_blk.set_virtio_state(bad_virtio);
        assert!(crate::keyframes::validate_standalone_virtio(true, &extra_blk).is_err());
        crate::keyframes::save(&dir, &extra_blk).unwrap();
        assert!(collect(&home, Act::DryRun).is_err());

        // 4. Legacy virtio_devices=false run with a VirtIO keyframe fails both validator and GC.
        fs::write(
            dir.join(crate::run::MANIFEST),
            serde_json::json!({ "id": "r", "spec": { "image": null } }).to_string(),
        )
        .unwrap();
        assert!(crate::keyframes::validate_standalone_virtio(false, &good_kf).is_err());
        crate::keyframes::save(&dir, &good_kf).unwrap();
        assert!(collect(&home, Act::DryRun).is_err());

        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn gc_keeps_source_caches_for_every_entry_recording() {
        use crate::source_cache::{Entry, SourceCache, Version};
        let home = home("entry-source-caches");
        let store = home.clusters().join("test.ts-0123456789abcdef");
        let path = crate::session_db::cluster_db_path(&store);
        let ids = ["deadbeef00000001", "deadbeef00000002"];
        let source = Entry::File(b"int x;".to_vec());
        {
            let mut db = crate::session_db::SessionDb::create(&path, "fork_tree").unwrap();
            for id in ids {
                let mut manifest = crate::cluster_session::test_cluster_manifest(&["n0"]);
                manifest.id = falsim_trace::manifest::RunId::parse(id).unwrap();
                db.write_run_recording(&manifest, None, &[], &[], &[vec![]], true)
                    .unwrap();
                SourceCache::of(&home, id)
                    .put(Version::Original, "/src/a.c", &source)
                    .unwrap();
            }
        }
        assert!(settled(&home, Act::DryRun).source_caches.is_empty());
        crate::cluster::ClusterRun::remove_many(&home, &[ids[1].into()]).unwrap();
        let gone = home.source_cache().join(ids[1]);
        for act in [Act::DryRun, Act::Remove] {
            let collected = settled(&home, act);
            assert_eq!(collected.source_caches.len(), 1);
            assert_eq!(collected.source_caches[0].path, gone);
            assert_eq!(gone.exists(), act == Act::DryRun);
            assert_eq!(
                SourceCache::of(&home, ids[0]).get(Version::Original, "/src/a.c"),
                Some(source.clone())
            );
        }
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn source_caches_of_runs_that_are_gone_go() {
        // Runs r and gone each had source files cached, and gone's
        // directory was since removed: gone's cache goes, r's stays, and a
        // dry run names the one and removes nothing. The dry run and the
        // removal both count the disk space gone's cache takes in the
        // bytes they free.
        use crate::source_cache::{Entry, SourceCache, Version};
        let home = home("source-caches");
        run(&home, "r", None, &[]);
        let file = Entry::File(b"int x;\n".to_vec());
        for id in ["r", "gone"] {
            SourceCache::of(&home, id)
                .put(Version::Original, "/src/a.c", &file)
                .unwrap();
        }
        let gone = home.source_cache().join("gone");
        let orphan = SourceCacheOrphan {
            path: gone.clone(),
            bytes: crate::home::bytes_under(&gone),
        };
        assert!(orphan.bytes > 0);

        let planned = settled(&home, Act::DryRun);
        assert_eq!(planned.source_caches, vec![orphan.clone()]);
        assert_eq!(planned.bytes(), orphan.bytes);
        assert!(gone.exists());

        let collected = settled(&home, Act::Remove);
        assert_eq!(collected.source_caches, vec![orphan.clone()]);
        assert_eq!(collected.bytes(), orphan.bytes);
        assert!(!gone.exists());
        let kept = SourceCache::of(&home, "r").get(Version::Original, "/src/a.c");
        assert_eq!(kept, Some(file));
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn an_executing_run_refuses_and_removes_nothing() {
        // While a process executes run u, which may not have named its
        // pages or even its image yet, collecting refuses and leaves the
        // unused image and page. Once the execution ends, interrupted or
        // not, collecting goes ahead.
        let home = home("executing");
        let unused = image(&home.images().join("store-x.erofs"), 10);
        let hashes = pages(&home, &[1]);
        let dir = run(&home, "u", None, &[]);
        let executing = crate::run::lock_executing(&dir).unwrap();

        for act in [Act::DryRun, Act::Remove] {
            refused_with(&home, act, Refusal::Executing(vec!["u".into()]));
        }
        assert!(unused.exists());
        assert!(Store::open(&home.store()).unwrap().contains(&hashes[0]));

        drop(executing);
        settled(&home, Act::Remove);
        assert!(!unused.exists());
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn a_home_in_use_refuses() {
        // A process packing an image or about to start a run holds the
        // home in use, and collecting refuses until it lets go.
        let home = home("in-use");
        let unused = image(&home.images().join("store-x.erofs"), 10);
        let in_use = home.in_use().unwrap();
        refused_with(&home, Act::Remove, Refusal::InUse);
        assert!(unused.exists());
        drop(in_use);
        settled(&home, Act::Remove);
        assert!(!unused.exists());
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn an_open_page_store_refuses() {
        // A process seeking in a run has the page store open and may be
        // about to read any page, so collecting refuses, images included.
        let home = home("store-open");
        let unused = image(&home.images().join("store-x.erofs"), 10);
        let store = Store::open(&home.store()).unwrap();
        refused_with(&home, Act::Remove, Refusal::StoreOpen);
        assert!(unused.exists());
        drop(store);
        fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn cluster_sqlite_keyframes_disk_images_and_exported_snapshots_are_protected() {
        use crate::session_db::{
            SNAPSHOT_KIND_KEYFRAME, SNAPSHOT_KIND_SAVED, SessionDb, cluster_chunks_dir,
            cluster_db_path, snapshot_chunks_dir,
        };
        use falsim_vmm::cluster::{ClusterKeyframe, ClusterNodeKeyframe};
        use falsim_vmm::disk::{DiskFaultConfig, DiskSnapshot, DiskStats};
        use falsim_vmm::net::{NetSwitch, NetSwitchConfig};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let home = home("cluster-gc-roots");
        // Global home.store() holds only standalone run pages; unreferenced
        // page should be swept by GC.
        let global_hashes = pages(&home, &[33]);

        // Images in home.images():
        // - disk_base.erofs: referenced only as a cluster node's `disk_image`
        // - kf_only_base.erofs: referenced ONLY by `DiskSnapshot.base_image` in an
        //   exported SQLite snapshot whose manifest node omits `disk_image` (#1012)
        // - unused.erofs: unreferenced (should be swept)
        let disk_base = image(&home.images().join("disk-base.erofs"), 64);
        let kf_only_base = image(&home.images().join("kf-only-base.erofs"), 64);
        let unused_img = image(&home.images().join("unused.erofs"), 64);

        // Create a recorded cluster dir with `falsim.sqlite` + local `chunks/`.
        let cdir = home.clusters().join("c1");
        fs::create_dir_all(&cdir).unwrap();
        let disk_base_hash = blake3::Hash::from(falsim_vmm::disk::hash_file(&disk_base).unwrap())
            .to_hex()
            .to_string();
        let mut cluster_manifest = crate::cluster_session::test_cluster_manifest(&["db"]);
        cluster_manifest.nodes[0].disk_image = Some(disk_base.clone());
        cluster_manifest.nodes[0].disk_image_hash = Some(disk_base_hash);

        let cluster_page_hash = {
            let mut local = Store::open(&cluster_chunks_dir(&cdir)).unwrap();
            let h = local.put(&[11u8; 4096]).unwrap();
            local.sync().unwrap();
            h
        };
        let mut node_kf = Keyframe::default();
        node_kf.set_virtio_state(falsim_vmm::virtio_mmio::VirtioDevicesSnapshot {
            console: Some(falsim_vmm::virtio_console::VirtioConsole::new().snapshot()),
            rng: Some(falsim_vmm::virtio_rng::VirtioRng::new([1u8; 32]).snapshot()),
            ..Default::default()
        });
        node_kf.pages = vec![(0, cluster_page_hash)];
        let cluster_ckf = ClusterKeyframe {
            cluster_step: 10,
            cluster_ns: 1000,
            parent: None,
            switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
            nodes: vec![ClusterNodeKeyframe {
                keyframe: Some(node_kf),
                idle: false,
                net_rx_pending: false,
                cluster_ns: 1000,
                boot_cluster_ns: 0,
                local_base_ns: 0,
                boot_count: 1,
                incarnation: 0,
                step_base: 0,
                exited: false,
                paused: false,
                clock_drift_ppm: None,
                reset_switches_next: false,
                reset_io_next: false,
                disk: None,
                pending_rx: Vec::new(),
                coverage_carry: None,
            }],
            switch_config: None,
            node_schedules: Vec::new(),
            node_base_seeds: Vec::new(),
            dynamic_faults: Vec::new(),
            has_disk_fault_ext: true,
        };
        let encoded_cluster_ckf = crate::cluster::encode_keyframe(&cluster_ckf).unwrap();
        let write_cluster_db = |kf_payload: &[u8]| {
            let db_path = cluster_db_path(&cdir);
            let mut db = SessionDb::create(&db_path, "cluster").unwrap();
            if let Some(row) = db
                .load_all_snapshots_by_kind(SNAPSHOT_KIND_KEYFRAME)
                .unwrap()
                .first()
            {
                db.update_snapshot_payload(row.snap_id, kf_payload).unwrap();
                db.seal_single_file().unwrap();
                return;
            }
            db.write_cluster_manifest(&cluster_manifest).unwrap();
            db.insert_snapshot(
                None,
                None,
                SNAPSHOT_KIND_KEYFRAME,
                None,
                1000,
                10,
                kf_payload,
            )
            .unwrap();
            db.seal_single_file().unwrap();
        };
        write_cluster_db(&encoded_cluster_ckf);

        // Create an exported SQLite cluster snapshot with a trailing space in its
        // filename (verifying #854 exact path bytes without trimming) referencing
        // disk page in its sibling `<path>.chunks/` store, and register it under
        // `home.snapshot_roots()`.
        let exported_snap = home.root().join("exported snapshot ");
        let snap_page_hash = {
            let mut sc = Store::open(&snapshot_chunks_dir(&exported_snap)).unwrap();
            let h = sc.put(&[22u8; 4096]).unwrap();
            sc.sync().unwrap();
            h
        };
        let exported_ckf = ClusterKeyframe {
            cluster_step: 20,
            cluster_ns: 2000,
            parent: None,
            switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
            nodes: vec![ClusterNodeKeyframe {
                keyframe: None,
                idle: false,
                net_rx_pending: false,
                cluster_ns: 2000,
                boot_cluster_ns: 0,
                local_base_ns: 0,
                boot_count: 1,
                incarnation: 0,
                step_base: 0,
                exited: false,
                paused: false,
                clock_drift_ppm: None,
                reset_switches_next: false,
                reset_io_next: false,
                disk: Some(DiskSnapshot {
                    capacity_bytes: 4096,
                    base_image: Some(kf_only_base.clone()),
                    base_image_hash: Some(falsim_vmm::disk::hash_file(&kf_only_base).unwrap()),
                    committed_hashes: vec![(0, snap_page_hash)],
                    dirty_hashes: Vec::new(),
                    stats: DiskStats::default(),
                    faults: DiskFaultConfig::default(),
                    rng_state: 0,
                    disk_mounted: false,
                    transient_io_error_ppm: None,
                }),
                pending_rx: Vec::new(),
                coverage_carry: None,
            }],
            switch_config: None,
            node_schedules: Vec::new(),
            node_base_seeds: Vec::new(),
            dynamic_faults: Vec::new(),
            has_disk_fault_ext: true,
        };
        let exported_manifest = crate::cluster_session::test_cluster_manifest(&["db"]);
        let write_exported_snap = |manifest: &falsim_trace::cluster::ClusterManifest,
                                   faults_json: &str,
                                   extra_tail: &[u8]| {
            let mut db = SessionDb::create(&exported_snap, "snapshot").unwrap();
            let mut state_bytes =
                crate::cluster_session::test_encode_saved_session_state(1, faults_json);
            state_bytes.extend_from_slice(extra_tail);
            if let Some(row) = db
                .load_all_snapshots_by_kind(SNAPSHOT_KIND_SAVED)
                .unwrap()
                .first()
            {
                db.update_snapshot_payload(row.snap_id, &state_bytes)
                    .unwrap();
                db.seal_single_file().unwrap();
                return;
            }
            db.write_cluster_manifest(manifest).unwrap();
            db.write_net_events(crate::session_db::SNAPSHOT_STREAM_RUN_ID, &[])
                .unwrap();
            db.write_node_traces(crate::session_db::SNAPSHOT_STREAM_RUN_ID, &[Vec::new()])
                .unwrap();
            let kf_bytes = crate::cluster::encode_keyframe(&exported_ckf).unwrap();
            let kf_id = db
                .insert_snapshot(
                    None,
                    None,
                    SNAPSHOT_KIND_KEYFRAME,
                    None,
                    2000,
                    20,
                    &kf_bytes,
                )
                .unwrap();
            db.insert_snapshot(
                Some(kf_id),
                None,
                SNAPSHOT_KIND_SAVED,
                Some("snap-1"),
                2000,
                20,
                &state_bytes,
            )
            .unwrap();
            db.seal_single_file().unwrap();
        };
        write_exported_snap(&exported_manifest, "[]", &[]);

        let path_bytes = exported_snap.as_os_str().as_bytes();
        let root_file = home
            .snapshot_roots()
            .join(format!("{}.root", blake3::hash(path_bytes).to_hex()));
        fs::create_dir_all(home.snapshot_roots()).unwrap();
        fs::write(&root_file, path_bytes).unwrap();

        // Removing read permission on a live exported snapshot must make GC
        // fail closed instead of sweeping its referenced images (#853).
        fs::set_permissions(&exported_snap, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            collect(&home, Act::DryRun).is_err(),
            "GC must fail closed when a live exported snapshot is unreadable"
        );
        fs::set_permissions(&exported_snap, fs::Permissions::from_mode(0o644)).unwrap();

        // Damaging 1 byte of the snapshot root marker must make GC fail closed
        // instead of treating ENOENT on the truncated path as deletion (#860).
        fs::write(&root_file, &path_bytes[..path_bytes.len() - 1]).unwrap();
        assert!(
            collect(&home, Act::DryRun).is_err(),
            "GC must fail closed when a snapshot root marker is damaged"
        );
        fs::write(&root_file, path_bytes).unwrap();

        // Damaging 1 byte of a recorded keyframe payload inside `falsim.sqlite`
        // must make GC fail closed (#861).
        let mut damaged_ckf = encoded_cluster_ckf.clone();
        damaged_ckf[0] ^= 0xFF;
        write_cluster_db(&damaged_ckf);
        assert!(
            collect(&home, Act::DryRun).is_err(),
            "GC must fail closed when a recorded keyframe payload is unreadable"
        );
        write_cluster_db(&encoded_cluster_ckf);

        // Corrupt recorded_faults_json in an exported snapshot must fail closed (#1357).
        write_exported_snap(&exported_manifest, "{]", &[]);
        assert!(
            collect(&home, Act::DryRun).is_err(),
            "GC must fail closed when an exported snapshot has corrupt recorded_faults_json"
        );
        // Trailing bytes on SavedSessionState must fail closed (#1135).
        write_exported_snap(&exported_manifest, "[]", &[0x42]);
        assert!(
            collect(&home, Act::DryRun).is_err(),
            "GC must fail closed when an exported snapshot has trailing bytes"
        );
        write_exported_snap(&exported_manifest, "[]", &[]);

        // Missing sibling `.chunks/` directory on an exported snapshot referencing
        // non-zero pages must fail closed.
        let snap_chunks = snapshot_chunks_dir(&exported_snap);
        let moved_chunks = home.root().join("moved-snap-chunks");
        fs::rename(&snap_chunks, &moved_chunks).unwrap();
        assert!(
            collect(&home, Act::DryRun).is_err(),
            "GC must fail closed when an exported snapshot's sibling .chunks/ dir is missing"
        );
        fs::rename(&moved_chunks, &snap_chunks).unwrap();

        // Interrupted dead-PID disk transfer/spill files, dead-PID session
        // workdir, and root-marker temp file must be swept by GC (#1013, #1020),
        // while unrelated user files in the spill directory must NEVER be deleted (#1069).
        fs::create_dir_all(home.disks()).unwrap();
        let stale_xfer = home.disks().join(format!("falsim-xfer-{NO_PROCESS}-0.bin"));
        let stale_disk = home.disks().join(format!("falsim-disk-{NO_PROCESS}-0.bin"));
        let stale_base = home.disks().join(format!("falsim-base-{NO_PROCESS}-0.bin"));
        let stale_session = home
            .disks()
            .join(format!("falsim-session-{NO_PROCESS}-0.d"));
        let user_backup = home
            .disks()
            .join(format!("falsim-xfer-{NO_PROCESS}-my-backup.img"));
        fs::write(&stale_xfer, vec![0xAAu8; 128]).unwrap();
        fs::write(&stale_disk, vec![0xBBu8; 128]).unwrap();
        fs::write(&stale_base, vec![0xCCu8; 128]).unwrap();
        fs::create_dir_all(&stale_session).unwrap();
        fs::write(stale_session.join("orphan.bin"), vec![0xEEu8; 128]).unwrap();
        fs::write(&user_backup, vec![0xDDu8; 128]).unwrap();
        let stale_xfer_dir = home.disks().join(format!("falsim-xfer-{NO_PROCESS}-10.d"));
        fs::create_dir_all(&stale_xfer_dir).unwrap();
        fs::write(stale_xfer_dir.join("garbage.bin"), b"junk").unwrap();
        // A dead-PID transfer dir containing a referenced live disk base must
        // NEVER be deleted (#1156).
        let protected_xfer_dir = home.disks().join(format!("falsim-xfer-{NO_PROCESS}-9.d"));
        fs::create_dir_all(&protected_xfer_dir).unwrap();
        let protected_link = protected_xfer_dir.join("live-base-link.img");
        fs::hard_link(&disk_base, &protected_link).unwrap();
        let stale_root_tmp = home.snapshot_roots().join(format!(".tmp-{NO_PROCESS}-0"));
        fs::write(&stale_root_tmp, b"partial").unwrap();

        // First GC pass:
        // - global_hashes[0] (unreferenced in global home.store()) GOES
        // - disk_base.erofs and kf_only_base.erofs STAY, unused.erofs GOES
        // - root_file STAYS (even though filename ends in a space!)
        // - stale_xfer, stale_disk, stale_base, stale_session, stale_xfer_dir, stale_root_tmp GO
        // - user_backup (#1069) and protected_xfer_dir (#1156) STAY
        let collected = settled(&home, Act::Remove);
        assert_eq!(collected.unreadable_keyframes, 0);
        assert_eq!(collected.pages.pages, 1);
        assert!(disk_base.exists());
        assert!(kf_only_base.exists());
        assert!(!unused_img.exists());
        assert!(root_file.exists());
        assert!(!stale_xfer.exists());
        assert!(!stale_disk.exists());
        assert!(!stale_base.exists());
        assert!(!stale_session.exists());
        assert!(!stale_xfer_dir.exists());
        assert!(!stale_root_tmp.exists());
        assert!(user_backup.exists());
        assert!(protected_xfer_dir.exists());
        assert!(protected_link.exists());
        {
            let store = Store::open(&home.store()).unwrap();
            assert!(!store.contains(&global_hashes[0]));
        }

        // Delete the exported snapshot artifacts; next GC pass cleans up the
        // stale `.root` registration and reclaims `kf_only_base`, while keeping
        // `disk_base`.
        crate::session_db::remove_snapshot_artifacts(&exported_snap);
        let collected2 = settled(&home, Act::Remove);
        assert_eq!(collected2.pages.pages, 0);
        assert!(!root_file.exists());
        assert!(!kf_only_base.exists());
        assert!(disk_base.exists());

        fs::remove_dir_all(home.root()).unwrap();
    }

    /// Finding #1422: a cluster run directory containing a `.ckf` with an
    /// out-of-bounds guest RAM page index or a delta-only node RAM chain must
    /// make `falsim gc` fail closed (refusing to sweep pages or images).
    #[test]
    fn gc_fails_closed_on_cluster_dir_ckf_with_invalid_ram_chain() {
        use falsim_vmm::cluster::{ClusterKeyframe, ClusterNodeKeyframe};
        use falsim_vmm::net::{NetSwitch, NetSwitchConfig};

        let make_home = |label: &str, kf: Keyframe| {
            use crate::session_db::{
                SNAPSHOT_KIND_KEYFRAME, SessionDb, cluster_chunks_dir, cluster_db_path,
            };
            let h = home(label);
            let cdir = h.clusters().join("c-bad-ram");
            fs::create_dir_all(&cdir).unwrap();
            let local_hash = {
                let mut local = Store::open(&cluster_chunks_dir(&cdir)).unwrap();
                let hash = local.put(&[41u8; 4096]).unwrap();
                local.sync().unwrap();
                hash
            };
            let manifest = crate::cluster_session::test_cluster_manifest(&["db"]);
            let mut node_kf = kf;
            node_kf.set_virtio_state(falsim_vmm::virtio_mmio::VirtioDevicesSnapshot {
                console: Some(falsim_vmm::virtio_console::VirtioConsole::new().snapshot()),
                rng: Some(falsim_vmm::virtio_rng::VirtioRng::new([1u8; 32]).snapshot()),
                ..Default::default()
            });
            if let Some((_, hash)) = node_kf.pages.first_mut() {
                *hash = local_hash;
            }
            let ckf = ClusterKeyframe {
                cluster_step: 10,
                cluster_ns: 1000,
                parent: None,
                switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
                nodes: vec![ClusterNodeKeyframe {
                    keyframe: Some(node_kf),
                    idle: false,
                    net_rx_pending: false,
                    cluster_ns: 1000,
                    boot_cluster_ns: 0,
                    local_base_ns: 0,
                    boot_count: 1,
                    incarnation: 0,
                    step_base: 0,
                    exited: false,
                    paused: false,
                    clock_drift_ppm: None,
                    reset_switches_next: false,
                    reset_io_next: false,
                    disk: None,
                    pending_rx: Vec::new(),
                    coverage_carry: None,
                }],
                switch_config: None,
                node_schedules: Vec::new(),
                node_base_seeds: Vec::new(),
                dynamic_faults: Vec::new(),
                has_disk_fault_ext: true,
            };
            let encoded = crate::cluster::encode_keyframe(&ckf).unwrap();
            let mut db = SessionDb::create(&cluster_db_path(&cdir), "cluster").unwrap();
            db.write_cluster_manifest(&manifest).unwrap();
            db.insert_snapshot(None, None, SNAPSHOT_KIND_KEYFRAME, None, 1000, 10, &encoded)
                .unwrap();
            db.seal_single_file().unwrap();
            h
        };

        let ram_pages = falsim_vmm::ram_pages_for_mem_bytes(64 << 20).unwrap();

        // Out-of-bounds page index (`>= ram_pages`).
        let mut oob_kf = Keyframe::default();
        oob_kf.parent = None;
        oob_kf.pages = vec![(ram_pages as u32, [0xaa; 32])];
        let oob_home = make_home("gc-ckf-oob", oob_kf);
        assert!(
            collect(&oob_home, Act::DryRun).is_err(),
            "gc must fail closed on .ckf with out-of-bounds guest RAM page"
        );
        assert!(
            unused_images(&oob_home).is_err(),
            "unused_images must fail closed on .ckf with out-of-bounds guest RAM page"
        );
        let _ = fs::remove_dir_all(oob_home.root());

        // Delta-only `.ckf` (no preceding full keyframe for boot 1).
        let mut delta_kf = Keyframe::default();
        delta_kf.parent = Some(1);
        delta_kf.pages = vec![(0, [0xbb; 32])];
        let delta_home = make_home("gc-ckf-delta", delta_kf);
        assert!(
            collect(&delta_home, Act::DryRun).is_err(),
            "gc must fail closed on delta-only .ckf chain"
        );
        let _ = fs::remove_dir_all(delta_home.root());
    }

    #[test]
    fn gc_aggregates_multiple_invalid_clusters_and_distinguishes_newer_versions() {
        use crate::session_db::{SNAPSHOT_KIND_KEYFRAME, SessionDb, cluster_db_path};

        let h = home("gc-multi-issues");
        let hashes = pages(&h, &[10, 20]);

        // Valid cluster recording.
        let good_dir = h.clusters().join("1111111111111111");
        fs::create_dir_all(&good_dir).unwrap();
        let mut manifest = crate::cluster_session::test_cluster_manifest(&["n0"]);
        manifest.id = falsim_trace::manifest::RunId::parse("1111111111111111").unwrap();
        {
            let mut db = SessionDb::create(&cluster_db_path(&good_dir), "cluster").unwrap();
            db.write_cluster_manifest(&manifest).unwrap();
            db.seal_single_file().unwrap();
        }

        // Cluster with obsolete legacy v2 keyframe payload inside falsim.sqlite.
        let legacy_dir = h.clusters().join("2222222222222222");
        fs::create_dir_all(&legacy_dir).unwrap();
        let mut legacy_m = manifest.clone();
        legacy_m.id = falsim_trace::manifest::RunId::parse("2222222222222222").unwrap();
        let mut v2_bytes = b"flckeyf\0".to_vec();
        v2_bytes.extend_from_slice(&2u32.to_le_bytes());
        v2_bytes.extend_from_slice(&[0u8; 16]);
        {
            let mut db = SessionDb::create(&cluster_db_path(&legacy_dir), "cluster").unwrap();
            db.write_cluster_manifest(&legacy_m).unwrap();
            db.insert_snapshot(None, None, SNAPSHOT_KIND_KEYFRAME, None, 100, 1, &v2_bytes)
                .unwrap();
            db.seal_single_file().unwrap();
        }

        // Cluster with newer v99 keyframe payload (simulates newer falsim build).
        let newer_dir = h.clusters().join("3333333333333333");
        fs::create_dir_all(&newer_dir).unwrap();
        let mut newer_m = manifest.clone();
        newer_m.id = falsim_trace::manifest::RunId::parse("3333333333333333").unwrap();
        let mut v99_bytes = b"flckeyf\0".to_vec();
        v99_bytes.extend_from_slice(&99u32.to_le_bytes());
        v99_bytes.extend_from_slice(&[0u8; 16]);
        {
            let mut db = SessionDb::create(&cluster_db_path(&newer_dir), "cluster").unwrap();
            db.write_cluster_manifest(&newer_m).unwrap();
            db.insert_snapshot(None, None, SNAPSHOT_KIND_KEYFRAME, None, 100, 1, &v99_bytes)
                .unwrap();
            db.seal_single_file().unwrap();
        }

        let err = collect(&h, Act::Remove).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("2 artifact(s) failed validation"),
            "got: {msg}"
        );
        assert!(
            msg.contains("2222222222222222"),
            "missing legacy cluster in: {msg}"
        );
        assert!(
            msg.contains("3333333333333333"),
            "missing newer cluster in: {msg}"
        );
        assert!(
            msg.contains("upgrade falsim"),
            "missing upgrade hint in: {msg}"
        );
        assert!(
            msg.contains("falsim prune --invalid --dry-run"),
            "missing prune hint in: {msg}"
        );

        // Fail closed: even the unreferenced page hashes[1] must stay untouched.
        {
            let store = Store::open(&h.store()).unwrap();
            assert!(store.contains(&hashes[0]));
            assert!(store.contains(&hashes[1]));
        }

        // unused_images shares the exact same fail-closed validation.
        assert!(unused_images(&h).is_err());

        let _ = fs::remove_dir_all(h.root());
    }

    #[test]
    fn gc_reclaims_cluster_staging_dirs_orphaned_locks_and_legacy_staging() {
        use crate::session_db::{SessionDb, cluster_db_path};

        let h = home("gc-cluster-staging");
        let staging = h.clusters().join(".staging");
        fs::create_dir_all(&staging).unwrap();

        // Live cluster directory whose lock must be preserved.
        let alive_cluster = h.clusters().join("aaaa000000000001");
        fs::create_dir_all(&alive_cluster).unwrap();
        {
            let mut m = crate::cluster_session::test_cluster_manifest(&["n0"]);
            m.id = falsim_trace::manifest::RunId::parse("aaaa000000000001").unwrap();
            let mut db = SessionDb::create(&cluster_db_path(&alive_cluster), "cluster").unwrap();
            db.write_cluster_manifest(&m).unwrap();
            db.seal_single_file().unwrap();
        }
        let alive_lock = staging.join("aaaa000000000001.lock");
        fs::write(&alive_lock, b"").unwrap();

        // Orphaned lock (cluster removed) -> must be reclaimed.
        let orphan_lock = staging.join("bbbb000000000002.lock");
        fs::write(&orphan_lock, b"").unwrap();

        // Retired global lock -> must be reclaimed.
        let retired_lock = staging.join(".publish.lock");
        fs::write(&retired_lock, b"").unwrap();

        // Dead-PID staging dir -> must be reclaimed.
        let dead_stage = staging.join(format!("cccc000000000003.{NO_PROCESS}.0"));
        fs::create_dir_all(&dead_stage).unwrap();
        fs::write(dead_stage.join("partial.bin"), vec![0x11; 512]).unwrap();

        // Live-PID staging dir -> must stay.
        let live_stage = staging.join(format!("dddd000000000004.{}.0", std::process::id()));
        fs::create_dir_all(&live_stage).unwrap();
        fs::write(live_stage.join("active.bin"), vec![0x22; 256]).unwrap();

        // Legacy tmp/clusters-staging dir from dead PID -> must be reclaimed,
        // while non-matching directory names stay untouched.
        let legacy_root = h.root().join("tmp").join("clusters-staging");
        let legacy_dead = legacy_root.join(format!("eeee000000000005.{NO_PROCESS}.1"));
        let legacy_other = legacy_root.join("user-notes");
        fs::create_dir_all(&legacy_dead).unwrap();
        fs::create_dir_all(&legacy_other).unwrap();
        fs::write(legacy_dead.join("old.bin"), vec![0x33; 1024]).unwrap();
        fs::write(legacy_other.join("keep.txt"), b"keep").unwrap();

        let planned = collect(&h, Act::DryRun).unwrap();
        let paths: HashSet<PathBuf> = planned.leftovers.iter().map(|l| l.path.clone()).collect();
        assert!(paths.contains(&orphan_lock));
        assert!(paths.contains(&retired_lock));
        assert!(paths.contains(&dead_stage));
        assert!(paths.contains(&legacy_dead));
        assert!(!paths.contains(&alive_lock));
        assert!(!paths.contains(&live_stage));
        assert!(!paths.contains(&legacy_other));

        let removed = collect(&h, Act::Remove).unwrap();
        assert!(removed.leftover_bytes() >= 1536);
        assert!(!orphan_lock.exists());
        assert!(!retired_lock.exists());
        assert!(!dead_stage.exists());
        assert!(!legacy_dead.exists());
        assert!(alive_lock.exists());
        assert!(live_stage.exists());
        assert!(legacy_other.exists());

        let _ = fs::remove_dir_all(h.root());
    }
}
