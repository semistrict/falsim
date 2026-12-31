//! Portable, per-recording export. Never copy an entry point's entire
//! database, which can contain unrelated branches, inputs and cache entries.

use super::*;
use crate::cluster::{
    ClusterRun, collect_keyframe_live_assets, decode_keyframe, encode_keyframe,
    load_cluster_keyframes, parse_cluster_manifest, validate_cluster_keyframe_ram,
    validate_manifest_and_collect_images,
};
use crate::session_db::{
    SessionDb, cluster_chunks_dir, cluster_db_path, compute_trace_hash_in_memory,
    verify_pages_present_in_chunks_dir,
};
use falsim_trace::net_log::NetEvent;

pub(super) const HEADER: &str = "cluster/manifest.json";
const NETWORK: &str = "cluster/network.json";
const SELECTED: &str = "cluster/selected";

fn trace_name(node: usize, selected: usize) -> String {
    if node == selected {
        TRACE.into()
    } else {
        format!("cluster/{node}.trace")
    }
}

pub(super) fn write<W: Write>(
    tar: &mut tar::Builder<W>,
    cluster: &ClusterRun,
    selected: usize,
    entry_store: &str,
) -> Result<()> {
    // The archive can change names or travel by URL. Keep the original
    // store name alongside the recording ID without exporting its host path.
    #[derive(serde::Serialize)]
    struct Header<'a> {
        #[serde(flatten)]
        manifest: &'a falsim_trace::cluster::ClusterManifest,
        entry_store: &'a str,
    }
    let header = Header {
        manifest: &cluster.manifest,
        entry_store,
    };
    append_bytes(tar, HEADER, &serde_json::to_vec(&header)?)?;
    append_bytes(tar, SELECTED, selected.to_string().as_bytes())?;
    append_bytes(tar, NETWORK, &serde_json::to_vec(&cluster.net_events()?)?)?;
    for (index, node) in cluster.manifest.nodes.iter().enumerate() {
        let run = cluster.node_run(&node.name)?;
        let mut writer = falsim_trace::TraceWriter::new(Vec::new());
        for (step, data) in run.records()? {
            writer.record(*step, data)?;
        }
        append_bytes(tar, &trace_name(index, selected), &writer.finish()?)?;
    }
    Ok(())
}

pub(super) fn write_replay<W: Write>(
    tar: &mut tar::Builder<W>,
    cluster: &ClusterRun,
) -> Result<()> {
    for (index, node) in cluster.manifest.nodes.iter().enumerate() {
        let prefix = format!("inputs/{index}");
        let spec = &node.spec;
        append_bytes(tar, &format!("{prefix}/id"), spec.id().as_bytes())?;
        tar.append_path_with_name(&spec.kernel, format!("{prefix}/{KERNEL}"))?;
        tar.append_path_with_name(&spec.initrd, format!("{prefix}/{INITRD}"))?;
        if let Some(path) = &spec.image {
            tar.append_path_with_name(path, format!("{prefix}/{IMAGE}"))?;
        }
        for (i, layer) in spec.layers.iter().enumerate() {
            tar.append_path_with_name(&layer.path, format!("{prefix}/{}", layer_name(i)))?;
        }
        if let Some(disk) = &node.disk_image {
            tar.append_path_with_name(disk, format!("{prefix}/disk"))?;
        }
    }
    let frames = load_cluster_keyframes(&cluster.dir, &cluster.manifest)?;
    if cluster
        .manifest
        .nodes
        .iter()
        .any(|n| n.spec.job.sources.is_some())
    {
        let staging = falsim_store::source::Objects::temporary()?;
        let path = staging.path().join("sources.sqlite");
        SessionDb::create(&path, "snapshot")?;
        crate::cluster::visit_sources(
            &cluster_db_path(&cluster.dir),
            &cluster.manifest,
            &frames,
            Some(&path),
        )?;
        tar.append_path_with_name(&path, "inputs/sources.sqlite")?;
    }
    let mut hashes = Vec::new();
    for (i, frame) in frames.iter().enumerate() {
        collect_keyframe_live_assets(frame, &mut hashes, &mut Vec::new())?;
        append_bytes(tar, &format!("keyframes/{i}.ckf"), &encode_keyframe(frame)?)?;
    }
    append_bytes(tar, "keyframes/count", frames.len().to_string().as_bytes())?;
    if !hashes.is_empty() {
        let store = Store::open(&cluster_chunks_dir(&cluster.dir))?;
        let mut page = [0; PAGE_SIZE];
        for hash in hashes.into_iter().collect::<BTreeSet<_>>() {
            store.get(&hash, &mut page)?;
            append_bytes(tar, &format!("{PAGES_DIR}/{}", hex(&hash)), &page)?;
        }
    }
    Ok(())
}

fn store_input(dir: &Path, staged: &Path) -> Result<PathBuf> {
    let path = dir.join(crate::image::hash_file(staged)?);
    fs::rename(staged, &path)?;
    Ok(path)
}

fn import_store(home: &Home, id: &str, entry: Option<String>) -> Result<String> {
    if let Some(name) = &entry
        && (matches!(name.as_str(), "" | "." | ".." | ".staging")
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
    {
        bail!("invalid recording store name");
    }
    // A previous import may predate entry metadata. Keep that copy addressable
    // even when a newer archive also supplies the original store name.
    let mut copies = ClusterRun::list(home)?
        .into_iter()
        .filter(|run| run.manifest.id.as_str() == id);
    let Some(existing) = copies.next() else {
        return Ok(entry.unwrap_or_else(|| format!("import-{id}")));
    };
    if copies.next().is_some() {
        bail!("recording {id} already exists in multiple stores");
    }
    existing
        .dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .context("invalid recording store")
}

pub(super) fn place(
    home: &Home,
    staging: &Path,
    source: &str,
    staged_pages: Option<&Store>,
) -> Result<Run> {
    #[derive(serde::Deserialize)]
    struct Location {
        entry_store: Option<String>,
    }
    let header = fs::read(staging.join(HEADER))?;
    let mut manifest = parse_cluster_manifest(&header)?;
    let location: Location = serde_json::from_slice(&header)?;
    validate_manifest_and_collect_images(&manifest)?;
    let selected: usize = fs::read_to_string(staging.join(SELECTED))?.parse()?;
    let name = manifest
        .nodes
        .get(selected)
        .context("invalid node selector")?
        .name
        .clone();
    let events: Vec<NetEvent> = serde_json::from_slice(&fs::read(staging.join(NETWORK))?)?;
    let mut records = Vec::new();
    for i in 0..manifest.nodes.len() {
        let trace = falsim_trace::records(&staging.join(trace_name(i, selected)))?;
        falsim_trace::Trace::decode(&trace)?;
        records.push(trace);
    }
    let digest = compute_trace_hash_in_memory(&events, &records);
    if manifest.trace_hash.as_deref() != Some(digest.as_str()) {
        bail!(
            "recording {} in {source} has a mismatched trace hash",
            manifest.id
        );
    }
    let replayable = staging.join(INPUTS_DIR).exists();
    let mut frames = Vec::new();
    let source_db = staging.join("inputs/sources.sqlite");
    let has_sources = manifest.nodes.iter().any(|n| n.spec.job.sources.is_some());
    manifest.source_inputs_omitted = has_sources && !replayable;
    let mut hashes = Vec::new();
    let mut inputs = Vec::new();
    if replayable {
        let count: usize = fs::read_to_string(staging.join("keyframes/count"))?.parse()?;
        for i in 0..count {
            let frame = decode_keyframe(&fs::read(staging.join(format!("keyframes/{i}.ckf")))?)?;
            collect_keyframe_live_assets(&frame, &mut hashes, &mut Vec::new())?;
            frames.push(frame);
        }
        validate_cluster_keyframe_ram(&frames, &manifest)?;
        if has_sources {
            crate::cluster::visit_sources(&source_db, &manifest, &frames, None)?;
        }
        if !hashes.is_empty() {
            let pages = staged_pages.context("recording archive is missing its pages")?;
            verify_pages_present_in_chunks_dir(&hashes, pages.path())?;
        }
        for (i, node) in manifest.nodes.iter().enumerate() {
            let base = staging.join(format!("inputs/{i}"));
            let mut view = ClusterRun {
                dir: staging.to_owned(),
                manifest: manifest.clone(),
            }
            .node_run(&node.name)?
            .manifest;
            view.id = crate::run::RunId::parse(&fs::read_to_string(base.join("id"))?)
                .context("invalid node input digest")?;
            verify_inputs(&view, &base, source)?;
            if node.disk_image.is_some() {
                let digest = crate::image::hash_file(&base.join("disk"))?;
                if Some(&digest) != node.disk_image_hash.as_ref() {
                    bail!(
                        "disk image for node {} does not match its digest",
                        node.name
                    );
                }
            }
            inputs.push(base);
        }
    }
    let _held = home.in_use()?;
    let entry = import_store(home, manifest.id.as_str(), location.entry_store)?;
    let dir = home.clusters().join(&entry);
    let _lease = crate::cluster_session::lock_cluster_exclusive(home, &entry)?;
    if dir.is_symlink() {
        bail!("recording store cannot be a symbolic link");
    }
    fs::create_dir_all(&dir)?;
    let mut db = SessionDb::create(&cluster_db_path(&dir), "fork_tree")?;
    if let Some(old) = db.read_run_manifest(manifest.id.as_str())? {
        if old.trace_hash != manifest.trace_hash {
            bail!(
                "a recording with another trace already exists for {}",
                manifest.id
            );
        }
        if !replayable || db.has_run_keyframes(manifest.id.as_str())? {
            return ClusterRun { dir, manifest: old }.node_run(&name);
        }
    }
    let input_dir = cluster_chunks_dir(&dir).join("inputs");
    if !inputs.is_empty() {
        fs::create_dir_all(&input_dir)?;
    }
    for (index, base) in inputs.into_iter().enumerate() {
        let node = &mut manifest.nodes[index];
        let spec = &mut node.spec;
        spec.kernel = store_input(&input_dir, &base.join(KERNEL))?;
        spec.initrd = store_input(&input_dir, &base.join(INITRD))?;
        if spec.image.is_some() {
            spec.image = Some(store_input(&input_dir, &base.join(IMAGE))?);
        }
        for (i, layer) in spec.layers.iter_mut().enumerate() {
            layer.path = store_input(&input_dir, &base.join(layer_name(i)))?;
        }
        if node.disk_image.is_some() {
            let disk = store_input(&input_dir, &base.join("disk"))?;
            node.disk_image = Some(disk.clone());
            for frame in &mut frames {
                if let Some(state) = &mut frame.nodes[index].disk
                    && state.base_image.is_some()
                {
                    state.base_image = Some(disk.clone());
                }
            }
        }
    }
    let encoded = frames
        .iter()
        .map(|frame| {
            Ok((
                frame.cluster_ns,
                frame.cluster_step,
                encode_keyframe(frame)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut store = Store::open(&cluster_chunks_dir(&dir))?;
    if let Some(staged) = staged_pages {
        hashes.sort_unstable();
        hashes.dedup();
        store.copy_raw_from(staged, &hashes)?;
        store.sync()?;
    }
    if staging.join(BOOKMARKS).is_file() {
        let key = format!("{}/{selected}/{BOOKMARKS}", manifest.id);
        if db.get_blob(&key, Some(&store))?.is_none() {
            db.put_blob(&key, &fs::read(staging.join(BOOKMARKS))?, &mut store)?;
        }
    }
    if has_sources && replayable {
        crate::cluster::visit_sources(&source_db, &manifest, &frames, Some(db.path()))?;
    }
    db.write_run_recording(&manifest, None, &encoded, &events, &records, false)?;
    ClusterRun { dir, manifest }.node_run(&name)
}
