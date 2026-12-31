//! Reuse an individual passed leaf only under the same pre-fork state and
//! the same guest-visible reply. The recording owns the input observations.
//! Removing or replacing it invalidates the pass without adding a GC root.
use super::*;
use crate::cluster_session::DecodedSavedSnapshot;
use crate::session_db::{SessionDb, cluster_db_path};
use falsim_trace::cluster::{ClusterManifest, ClusterSpecFile};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Pass {
    result: ForkBranchResult,
    digest: String,
}

pub(super) fn eligible(snapshot: &DecodedSavedSnapshot, opts: &ForkRunOptions) -> bool {
    opts.cache_key.is_some()
        && opts.branches_override.is_none()
        && opts.max_depth == DEFAULT_MAX_FORK_DEPTH
        && opts.timeout_ns.is_none()
        && opts.wall_timeout.is_none()
        && !opts.force_record
        && opts.keyframes == Keyframes::Take
        && snapshot.reusable_fork()
}

fn digest(
    snapshot: &DecodedSavedSnapshot,
    meta: &CachedForkMeta,
    result: &ForkBranchResult,
    manifest_hash: &str,
) -> Result<String> {
    let bytes = serde_json::to_vec(&(
        &snapshot.fingerprint,
        &meta.node,
        &meta.barrier_name,
        &meta.name,
        meta.branches.len(),
        result,
        manifest_hash,
    ))?;
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

pub(super) fn manifest_hash(manifest: &ClusterManifest) -> Result<String> {
    Ok(blake3::hash(&serde_json::to_vec(manifest)?)
        .to_hex()
        .to_string())
}

pub(super) fn lookup(
    db: &mut SessionDb,
    home: &Home,
    inputs: Option<(&ClusterSpecFile, &Path)>,
    snapshot: &DecodedSavedSnapshot,
    opts: &ForkRunOptions,
    meta: &CachedForkMeta,
) -> Result<Vec<Option<ForkBranchResult>>> {
    let Some((spec, base)) = inputs else {
        return Ok(Vec::new());
    };
    if !eligible(snapshot, opts) || meta.passes.len() != meta.branches.len() {
        return Ok(Vec::new());
    }
    let mut hits = vec![None; meta.branches.len()];
    for (i, pass) in meta.passes.iter().enumerate() {
        let Some(pass) = pass else { continue };
        let r = &pass.result;
        if r.index != i
            || r.depth != 1
            || !r.children.is_empty()
            || r.branch != meta.branches[i]
            || r.verdict != "passed"
        {
            continue;
        }
        let Some(id) = &r.cluster_id else { continue };
        let Some(run) = db.read_run_manifest(id)? else {
            continue;
        };
        let Some(outcome) = &run.outcome else {
            continue;
        };
        if !run.verdict.passed()
            || run.trace_hash.is_none()
            || run.id.as_str() != id
            || digest(snapshot, meta, r, &manifest_hash(&run)?)? != pass.digest
            || !crate::cluster::leaf_sources_match(
                home,
                spec,
                base,
                &run,
                Some(&snapshot.manifest),
            )?
        {
            continue;
        }
        let mut hit = r.clone();
        hit.recorded = true;
        hit.tx_frames = outcome.tx_frames;
        hit.dropped_frames = outcome.dropped_frames;
        hit.wall_ms = 0;
        hits[i] = Some(hit);
    }
    Ok(hits)
}

pub(super) fn publish(
    dir: &Path,
    key: &str,
    id: i64,
    snapshot: &DecodedSavedSnapshot,
    results: &[ForkBranchResult],
    hashes: Vec<Option<String>>,
    hits: &[Option<ForkBranchResult>],
) -> Result<()> {
    let mut db = SessionDb::open_readwrite(&cluster_db_path(dir))?;
    let Some((current, Some(request))) = db.cached_snapshot("fork", key)? else {
        return Ok(());
    };
    if current != id {
        return Ok(());
    }
    let mut meta: CachedForkMeta = serde_json::from_str(&request)?;
    if meta.branches.len() != results.len() {
        return Ok(());
    }
    let mut passes = Vec::with_capacity(results.len());
    for (result, hash) in results.iter().zip(hashes) {
        let pass = if let Some(hash) = hash {
            Some(Pass {
                digest: digest(snapshot, &meta, result, &hash)?,
                result: result.clone(),
            })
        } else if hits.get(result.index).is_some_and(Option::is_some) {
            meta.passes.get(result.index).cloned().flatten()
        } else {
            None
        };
        passes.push(pass);
    }
    if serde_json::to_vec(&passes)?.len() > 1024 * 1024 {
        return Ok(());
    }
    meta.passes = passes;
    db.update_fork_request(key, id, &request, &serde_json::to_string(&meta)?)
}
