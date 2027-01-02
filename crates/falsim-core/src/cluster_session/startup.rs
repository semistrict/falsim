//! Intermediate checkpoints for named, source-backed fork roots. A complete
//! match restores directly. A partial match runs the normal coordinator in a
//! disposable session and validates every call to each memoized worker.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use falsim_vmm::cluster::{STARTUP_BYTES, StartupMismatch};

pub(super) const MAX_CUTS: usize = 4;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Prefixes {
    cuts: Vec<Cut>,
    journal: Option<String>,
    periodic: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Cut {
    snapshot: i64,
    progress: u64,
}

impl Prefixes {
    pub(crate) fn snapshot_ids(&self) -> Vec<i64> {
        self.cuts.iter().map(|cut| cut.snapshot).collect()
    }
}

pub(super) fn digest<'a>(
    state: &[u8],
    frames: impl IntoIterator<Item = (u64, u64, &'a [u8])>,
    events: &[NetEvent],
    records: &[Vec<(u64, Vec<u8>)>],
) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"falsim-startup-v1");
    hash.update(compute_trace_hash_in_memory(events, records).as_bytes());
    hash.update(&(state.len() as u64).to_le_bytes());
    hash.update(state);
    for (ns, step, bytes) in frames {
        hash.update(&ns.to_le_bytes());
        hash.update(&step.to_le_bytes());
        hash.update(&(bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    hash.finalize().to_hex().to_string()
}

#[derive(Default)]
pub(super) struct Startup {
    prefixes: Prefixes,
    pending: Vec<PendingCut>,
    logs: Option<Vec<Vec<u8>>>,
    pub(super) replaying: bool,
    pub(super) resumed_progress: Option<u64>,
}

struct PendingCut {
    checkpoint: Option<ClusterCheckpointId>,
    branch: SessionBranchState,
    progress: u64,
}

impl Startup {
    pub(super) fn len(&self) -> usize {
        self.prefixes.cuts.len() + self.pending.len()
    }
}

// Snapshot manifests replace source roots with observations. Recover the
// original boot identity before checking the current kernel and initrd bytes.
pub(crate) fn boot_matches(manifest: &falsim_trace::cluster::ClusterManifest) -> Result<bool> {
    let mut nodes = manifest.nodes.clone();
    for node in &mut nodes {
        node.source_inputs = node.spec.job.sources.as_ref().map(|tree| tree.root);
    }
    Ok(manifest.id
        == compute_cluster_id(
            &nodes,
            &manifest.network_json,
            parse_stop_when(Some(&manifest.stop_when), false)?,
            manifest.max_virtual_ns,
            manifest.slice_ns,
        ))
}

fn pack(snapshot: i64, logs: &[Vec<u8>]) -> Result<String> {
    let mut bytes = bincode::serialize(&(snapshot, logs))?;
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    Ok(STANDARD.encode(zstd::bulk::compress(&bytes, 1)?))
}

fn unpack(snapshot: i64, text: &str, nodes: usize) -> Result<Vec<Vec<u8>>> {
    anyhow::ensure!(text.len() <= STARTUP_BYTES * 2, "oversized startup cache");
    let bytes = zstd::bulk::decompress(&STANDARD.decode(text)?, STARTUP_BYTES + 48 + nodes * 8)?;
    let (body, hash) = bytes.split_at(bytes.len().checked_sub(32).context("short startup cache")?);
    anyhow::ensure!(
        blake3::hash(body).as_bytes() == hash,
        "damaged startup cache"
    );
    let (id, logs): (i64, Vec<Vec<u8>>) = crate::cluster::bincode_deserialize_exact(body)?;
    anyhow::ensure!(
        snapshot == id && logs.len() == nodes,
        "wrong startup snapshot"
    );
    Ok(logs)
}

impl ClusterSession {
    pub(super) fn publish_startup(
        &self,
        writer: &mut crate::session_db::SnapshotWriter<'_>,
        digests: &mut Vec<String>,
    ) -> Result<Option<Prefixes>> {
        let Some(startup) = &self.startup else {
            return Ok(None);
        };
        let mut prefixes = startup.prefixes.clone();
        for pending in &startup.pending {
            let branch = &pending.branch;
            let (snapshot, digest) =
                self.write_tree_branch(writer, SNAPSHOT_KIND_STARTUP, None, branch, None)?;
            digests.push(digest);
            if prefixes.cuts.is_empty() {
                prefixes.journal = startup
                    .logs
                    .as_ref()
                    .map(|logs| pack(snapshot, logs))
                    .transpose()?;
            }
            prefixes.cuts.push(Cut {
                snapshot,
                progress: pending.progress,
            });
        }
        Ok(Some(prefixes))
    }

    // Bind in-memory handles to the exact bytes committed by the transaction.
    // Until commit the pending branches remain usable for a retry.
    pub(super) fn commit_warm_cuts(&mut self, digests: Vec<String>) {
        if let Some(startup) = &mut self.startup {
            for (digest, pending) in digests.into_iter().zip(startup.pending.drain(..)) {
                if let Some(id) = pending.checkpoint {
                    self.warm_cuts.push((
                        digest,
                        SessionCheckpoint {
                            id,
                            branch: pending.branch,
                        },
                    ));
                }
            }
        }
    }

    pub(crate) fn begin_startup(
        &mut self,
        key: &str,
        target: Option<u64>,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let cfg = &self.prepared.cluster_config;
        if self.cluster.cluster_step() != 0
            || self.cluster_ns() != 0
            || self.parent_snap_id.is_some()
            || !self.snapshots.is_empty()
            || !self.checkpoints.is_empty()
            || !self.recorded_faults.is_empty()
            || !self.keyframes.is_empty()
            || !cfg.network.faults.is_empty()
            || cfg.network.nemesis.is_some()
            || !cfg.nodes.iter().any(|n| n.config.sources.is_some())
            || self.home.entry_dir().is_none()
        {
            return Ok(());
        }
        let mut db = SessionDb::open_readonly(&cluster_db_path(&self.tree_dir))?;
        if let Some((_, Some(request))) = db.cached_snapshot("fork", key)?
            && let Some(mut prefixes) = crate::guest_control::cached_prefixes(&request)
            && prefixes.cuts.len() <= MAX_CUTS
            && prefixes.periodic == (self.keyframes_mode == Keyframes::Take)
        {
            // A changed service can invalidate its database before the
            // driver has seen a single response. Retry without that worker.
            let mut invalidated = BTreeSet::new();
            while let Some(cut) = prefixes.cuts.last() {
                let Some(saved) = decode_cached_kind(&mut db, cut.snapshot, SNAPSHOT_KIND_STARTUP)?
                else {
                    prefixes.cuts.pop();
                    continue;
                };
                let old = &saved.manifest;
                let new = &self.prepared.manifest;
                if old.version != new.version
                    || old.recorded_by != new.recorded_by
                    || old.nodes.len() != new.nodes.len()
                    || old.network_json != new.network_json
                    || old.slice_ns != new.slice_ns
                    || old.stop_when != new.stop_when
                    || old.max_virtual_ns != new.max_virtual_ns
                    || old.epoch != new.epoch
                    || old.seed != new.seed
                    || old.schedule != new.schedule
                    || old.name != new.name
                    || !saved.recorded_faults.is_empty()
                    || (old.id != new.id && !boot_matches(old)?)
                    || target
                        .is_some_and(|t| saved.keyframes.last().is_none_or(|k| k.cluster_ns >= t))
                {
                    prefixes.cuts.pop();
                    continue;
                }
                let mut valid = Vec::new();
                for ((prev, node), config) in old.nodes.iter().zip(&new.nodes).zip(&cfg.nodes) {
                    // Mount roots include host access times. Compare the
                    // observations using the same rules as a full fork hit.
                    let mut boot = prev.clone();
                    boot.source_inputs = node.source_inputs;
                    boot.spec.job.sources.clone_from(&node.spec.job.sources);
                    valid.push(
                        !invalidated.contains(&valid.len())
                            && boot == *node
                            && crate::cluster::node_sources_match(
                                prev,
                                node.spec.job.sources.as_ref(),
                                config.config.sources.as_ref(),
                            )?,
                    );
                }
                if valid.iter().all(|&v| v) {
                    let mut resumed = if let Some(warm) = self.resume_warm_cut(&saved, cut.snapshot)
                    {
                        warm
                    } else {
                        Self::start_from_tree_snapshot(
                            self.home.clone(),
                            self.tree_dir.clone(),
                            Some(cut.snapshot),
                            &saved,
                            None,
                            self.keyframes_mode,
                            self.recorder.echo,
                        )?
                    };
                    resumed.started = self.started;
                    resumed.suppress_result_file = self.suppress_result_file;
                    if self.recorder.echo {
                        eprintln!("reused fork startup at {} ns", resumed.cluster_ns());
                    }
                    resumed.startup = Some(Startup {
                        resumed_progress: Some(cut.progress),
                        prefixes,
                        ..Default::default()
                    });
                    *self = resumed;
                    return Ok(());
                }
                if prefixes.cuts.len() == 1
                    && valid.contains(&true)
                    && let Some(log) = &prefixes.journal
                    && let Ok(logs) = unpack(cut.snapshot, log, valid.len())
                {
                    // A divergence leaves the live boot untouched. No guest
                    // control callbacks or log output escape speculative work.
                    match self.rebuild_startup(saved, &valid, logs, target, deadline) {
                        Ok(resumed) => {
                            *self = resumed;
                            return Ok(());
                        }
                        Err(err) => {
                            if self.recorder.echo {
                                eprintln!("fork startup cache miss: {err:#}");
                            }
                            if let Some(StartupMismatch(i)) = err.downcast_ref()
                                && invalidated.len() < 3
                                && invalidated.insert(*i)
                                && valid.iter().filter(|&&v| v).count() > 1
                                && deadline.is_none_or(|d| d > Instant::now())
                            {
                                continue;
                            }
                        }
                    }
                }
                prefixes.cuts.pop();
            }
        }
        self.startup = Some(Startup::default());
        self.cluster.record_startup();
        Ok(())
    }

    fn rebuild_startup(
        &self,
        mut saved: DecodedSavedSnapshot,
        valid: &[bool],
        logs: Vec<Vec<u8>>,
        target: Option<u64>,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        let mut prepared = self.prepared.clone();
        // Retain the exact boot bytes seen by each cached worker. A fresh
        // mount of the same directory may have a different host access time.
        let mut rebind = false;
        for (i, &hit) in valid.iter().enumerate() {
            if hit && let Some(tree) = &saved.manifest.nodes[i].spec.job.sources {
                let node = &mut prepared.manifest.nodes[i];
                rebind |= node.source_inputs != Some(tree.root);
                node.spec.job.sources = Some(tree.clone());
                node.source_inputs = Some(tree.root);
            }
        }
        if rebind {
            let old_sources: Vec<_> = prepared
                .cluster_config
                .nodes
                .iter()
                .map(|n| n.config.sources.clone())
                .collect();
            let manifest = &mut prepared.manifest;
            prepared.id = compute_cluster_id(
                &manifest.nodes,
                &manifest.network_json,
                prepared.cluster_config.stop_when,
                manifest.max_virtual_ns,
                manifest.slice_ns,
            );
            manifest.id = prepared.id.clone();
            prepared.cluster_config =
                crate::cluster::config_from_recording(&self.home, manifest, &self.tree_dir)?;
            for (node, old) in prepared.cluster_config.nodes.iter_mut().zip(old_sources) {
                if let (Some(new_fs), Some(old_fs)) = (&mut node.config.sources, old) {
                    new_fs.copy_pinned_from(&old_fs);
                }
            }
        }
        let mut staged =
            Self::start_prepared(self.home.clone(), prepared, self.keyframes_mode, false)?;
        staged.startup = Some(Startup {
            replaying: true,
            ..Default::default()
        });
        staged.recorder.pending_echo = self.recorder.echo.then(Vec::new);
        staged.cluster.record_startup();
        for (i, log) in logs.into_iter().enumerate() {
            if valid[i] {
                staged.cluster.replay_startup_node(
                    i,
                    log,
                    std::mem::take(&mut saved.node_records[i]),
                );
            }
        }
        staged.run_until_exit_or_request(None, target, deadline, true)?;
        let progress = staged
            .startup
            .as_ref()
            .and_then(|s| s.resumed_progress)
            .context("startup stopped before checkpoint")?;
        let logs = staged.cluster.finish_startup()?;
        anyhow::ensure!(
            staged.keyframes.len() == saved.keyframes.len(),
            "startup keyframes changed"
        );
        let mut encoders = staged.cluster.node_encoders();
        for (i, &hit) in valid.iter().enumerate() {
            if !hit {
                continue;
            }
            // Keep current switch state, queues, clocks and step counters.
            // Only the backing machine and its trace encoders were skipped.
            for (new, old) in staged.keyframes.iter_mut().zip(&mut saved.keyframes) {
                let node = &mut new.nodes[i];
                let cached = &mut old.nodes[i];
                anyhow::ensure!(
                    node.cluster_ns == cached.cluster_ns
                        && node.idle == cached.idle
                        && node.net_rx_pending == cached.net_rx_pending
                        && node.exited == cached.exited,
                    "startup node boundary changed"
                );
                node.keyframe = cached.keyframe.take();
                node.disk = cached.disk.take();
            }
            staged.node_kf_parents[i] = saved.node_kf_parents[i];
            staged.node_kf_boots[i] = saved.node_kf_boots[i];
            encoders[i] = saved.node_encoders[i].take();
            if let Some(root) = saved.manifest.nodes[i].source_inputs {
                let source = &mut staged.prepared.cluster_config.nodes[i].config.sources;
                let mut fs = source
                    .take()
                    .context("missing startup mount")?
                    .with_inputs(root);
                fs.start_branch()?;
                *source = Some(fs);
            }
        }
        let mut cluster = Cluster::restore(
            staged.prepared.cluster_config.clone(),
            &staged.keyframes,
            &staged.layered_pages(),
            &staged.recorder.node_records,
            DirtyLog::On,
        )?;
        cluster.set_node_encoders(&encoders);
        staged.cluster = cluster;
        staged.started = self.started;
        staged.suppress_result_file = self.suppress_result_file;
        staged.recorder.echo = self.recorder.echo;
        staged.save_startup(progress, logs)?;
        if let Some(events) = staged.recorder.pending_echo.take() {
            for (node, index) in events {
                if !valid[node] {
                    let (step, record) = &staged.recorder.node_records[node][index];
                    if let EventKind::Output { bytes, .. } = Event::decode(*step, record)?.kind {
                        staged.recorder.echo_output(node, &bytes);
                    }
                }
            }
            let names: Vec<_> = staged
                .node_names
                .iter()
                .zip(valid)
                .filter_map(|(name, hit)| hit.then_some(name.as_str()))
                .collect();
            eprintln!("reused VM startup: {}", names.join(", "));
        }
        Ok(staged)
    }

    pub(super) fn save_startup(&mut self, progress: u64, logs: Option<Vec<Vec<u8>>>) -> Result<()> {
        let branch = self.capture_branch_state()?;
        let startup = self.startup.as_mut().context("missing startup state")?;
        if startup.len() == 0 {
            startup.prefixes.periodic = self.keyframes_mode == Keyframes::Take;
            startup.logs = logs;
        }
        let checkpoint = match self.cluster.checkpoint() {
            Ok(id) => Some(id),
            Err(error) if self.cluster.is_poisoned() => return Err(error),
            Err(_) => None,
        };
        startup.pending.push(PendingCut {
            branch,
            progress,
            checkpoint,
        });
        startup.replaying = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_is_bound_to_its_snapshot_and_node_count() -> Result<()> {
        let logs = vec![vec![1, 2, 3], vec![4, 5, 6]];
        let encoded = pack(42, &logs)?;
        assert_eq!(unpack(42, &encoded, 2)?, logs);
        assert!(unpack(43, &encoded, 2).is_err());
        assert!(unpack(42, &encoded, 3).is_err());
        let mut raw = STANDARD.decode(&encoded)?;
        raw.pop();
        assert!(unpack(42, &STANDARD.encode(&raw), 2).is_err());
        let mut raw = STANDARD.decode(&encoded)?;
        raw[8] ^= 1;
        assert!(unpack(42, &STANDARD.encode(&raw), 2).is_err());
        let mut raw = STANDARD.decode(&encoded)?;
        raw.push(0);
        assert!(unpack(42, &STANDARD.encode(&raw), 2).is_err());
        Ok(())
    }
}
