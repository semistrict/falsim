//! The command frontend already resolved the guest, job and schedule. Carry
//! those inputs into a single-node cluster without rebuilding the initrd or
//! enabling a network device that the job never requested.

use super::*;
use crate::run::{CLEAR_LINE, Echo, Execution, Manifest, ProgressLine, Run, Source, TimeLimit};
use crate::run::{
    Handoff, Kept, Live, RestoreStore, Start, fork_base, handoff_step, keeps_recording,
    live_covers, replaces,
};
use falsim_trace::cluster::{
    CLUSTER_MANIFEST_VERSION, ClusterManifest, ClusterNodeManifest, CommandMetadata,
};
use falsim_vmm::cluster::{DEFAULT_SLICE_NS, StopWhen};
use falsim_vmm::net::mac_for_node;
use std::io::Write;
use std::sync::Arc;

impl PreparedCluster {
    pub(crate) fn for_command(home: &Home, input: Manifest) -> Result<Self> {
        let spec = input.spec;
        let network = NetSwitchConfig {
            node_count: 1,
            ..NetSwitchConfig::default()
        };
        let network_json = serde_json::to_value(network)?;
        let oci_digest = match &input.source {
            Source::Image {
                oci_digest: Some(digest),
                ..
            } => Some(digest.clone()),
            _ if spec.layers.is_empty() => spec
                .image
                .as_deref()
                .and_then(|p| crate::oci::cache::erofs_digest(home, p)),
            _ => None,
        };
        let node = ClusterNodeManifest {
            source_inputs: None,
            name: "main".into(),
            command: Some(CommandMetadata {
                source: input.source,
                parent: input.parent,
                stop: None,
                first_difference: None,
            }),
            ip: "127.0.0.1".into(),
            mac: mac_for_node(0),
            role: "driver".into(),
            zone: None,
            rack: None,
            dc: None,
            clock_skew_ns: 0,
            clock_drift_ppm: 0,
            display: false,
            display_width: None,
            display_height: None,
            disk_mib: None,
            disk_image: None,
            disk_image_hash: None,
            disk_mount: None,
            nested_kvm: false,
            x86_nested_kvm: false,
            x86_nested_phys_bits: None,
            coverage: spec.virtio_devices,
            virtio_devices: spec.virtio_devices,
            virtio_devices_v2: spec.virtio_devices,
            fast_cluster_exits: false,
            virtio_fast_path: false,
            fast_restart: false,
            root_blk: spec.job.root_blk,
            oci_digest,
            spec,
        };
        let id = compute_cluster_id(
            std::slice::from_ref(&node),
            &network_json,
            StopWhen::All,
            None,
            DEFAULT_SLICE_NS,
        );
        let manifest = ClusterManifest {
            source_inputs_omitted: false,
            version: CLUSTER_MANIFEST_VERSION,
            id: id.clone(),
            name: input.name,
            created: input.created,
            spec_source: serde_json::to_string(&node.spec.job)?,
            seed: node.spec.seed,
            schedule: node.spec.schedule,
            fault_window_from_ns: 0,
            fault_window_until_ns: u64::MAX,
            epoch: node.spec.epoch,
            cpu: node.spec.cpu,
            clock: node.spec.clock,
            stop_when: "all".into(),
            max_virtual_ns: None,
            stop_at_step: None,
            slice_ns: DEFAULT_SLICE_NS,
            network_json,
            nodes: vec![node],
            parent: None,
            outcome: None,
            verdict: ClusterVerdict::Unfinished,
            trace_hash: None,
            probes: BTreeMap::new(),
            buggify_sites: BTreeMap::new(),
            explore_branch: None,
            recorded_by: input.recorded_by,
        };
        let cluster_config = config_from_manifest(home, &manifest)?;
        Ok(Self {
            id,
            manifest,
            cluster_config,
        })
    }
}

#[derive(Clone, Debug)]
pub(super) struct CommandOutput {
    echo: Echo,
    progress: ProgressLine,
    pub(super) wait_start: bool,
    pub(super) start: Option<u64>,
    pub(super) pause_at: Option<u64>,
    pub(super) through_step: u64,
    pub(super) wait_exit: bool,
}

impl CommandOutput {
    pub(super) fn record(&mut self, event: &Event) {
        match (&event.kind, self.echo) {
            (EventKind::Output { fd, bytes }, Echo::Output) => {
                let _ = match fd {
                    2 => std::io::stderr().write_all(bytes),
                    _ => std::io::stdout().write_all(bytes),
                };
            }
            (_, Echo::Progress) => {
                if let Some(line) = self.progress.at(event.step, Instant::now()) {
                    eprint!("{CLEAR_LINE}{line}");
                }
            }
            _ => {}
        }
    }
}

impl ClusterSession {
    fn command_prefix(
        home: &Home,
        prepared: &PreparedCluster,
        start: &Start,
        parent: Option<&Run>,
        restore: RestoreStore<'_>,
    ) -> Result<Option<(Cluster, Vec<ClusterKeyframe>, SessionRecorder)>> {
        let node = &prepared.manifest.nodes[0];
        let (mut frames, records, end) = match start {
            Start::Boot => return Ok(None),
            Start::Live(live) => {
                if Some(live.dir.as_path()) != home.entry_dir() {
                    return Ok(None);
                }
                let Some(through) = live.manifest.spec.same_through(&node.spec) else {
                    return Ok(None);
                };
                let frames = live
                    .frames
                    .iter()
                    .map(|kf| decode_keyframe(kf))
                    .collect::<Result<Vec<_>>>()?;
                let Some(step) = frames
                    .last()
                    .and_then(|kf| kf.nodes[0].keyframe.as_ref())
                    .map(|kf| kf.step)
                else {
                    return Ok(None);
                };
                if !live_covers(step, through, live.past) {
                    return Ok(None);
                }
                (frames, live.records.clone(), step)
            }
            Start::After(_) | Start::Fork { .. } => {
                let Some(parent) = parent else {
                    return Ok(None);
                };
                let Some((run, _)) = parent.cluster()? else {
                    return Ok(None);
                };
                if run.manifest.nodes.len() != 1
                    || run.manifest.nodes[0].command.is_none()
                    || Some(run.dir.as_path()) != home.entry_dir()
                {
                    return Ok(None);
                }
                let Some(through) = parent.manifest.spec.same_through(&node.spec) else {
                    return Ok(None);
                };
                let mut frames = crate::cluster::load_cluster_keyframes(&run.dir, &run.manifest)?;
                let steps: Vec<u64> = frames
                    .iter()
                    .filter_map(|kf| kf.nodes[0].keyframe.as_ref().map(|k| k.step))
                    .collect();
                let Some(end) = fork_base(&steps, through, parent.replay_end()) else {
                    return Ok(None);
                };
                frames.retain(|kf| kf.nodes[0].keyframe.as_ref().is_some_and(|k| k.step <= end));
                if frames.last().is_none_or(|frame| frame.nodes[0].exited) {
                    return Ok(None);
                }
                (frames, parent.records()?.to_vec(), end)
            }
        };
        for frame in &mut frames {
            frame.node_schedules = vec![node.spec.schedule()];
        }
        let path = cluster_chunks_dir(home.entry_dir().context("no entry point")?);
        let owned;
        let store = match restore {
            RestoreStore::Shared(store) | RestoreStore::Batch(store, _) if store.path() == path => {
                store.refresh()?;
                store
            }
            _ => {
                owned = Store::open(&path)?;
                &owned
            }
        };
        let cluster = Cluster::restore(
            prepared.cluster_config.clone(),
            &frames,
            &crate::keyframes::ReadPages(store),
            std::slice::from_ref(&records),
            DirtyLog::On,
        )?;
        let mut recorder = SessionRecorder::new(vec![node.name.clone()], false);
        for (step, data) in records.iter().take_while(|(step, _)| *step <= end) {
            recorder.node_record(0, *step, data);
        }
        Ok(Some((cluster, frames, recorder)))
    }

    fn command_pause(
        &mut self,
        handoff: &mut Option<&Handoff>,
        input: &Manifest,
        how: &Execution<'_>,
    ) -> Result<()> {
        let step = self.cluster.node_steps(0);
        let output = self
            .recorder
            .command_output
            .as_mut()
            .context("missing command output")?;
        if let (Some(to), Some(job_start)) = (*handoff, output.start) {
            output.wait_start = false;
            let through = job_start.max(to.from).saturating_sub(1);
            let frames = self
                .keyframes
                .iter()
                .take_while(|frame| {
                    frame.nodes[0]
                        .keyframe
                        .as_ref()
                        .is_some_and(|kf| kf.step <= through)
                })
                .collect::<Vec<_>>();
            let base = frames
                .last()
                .and_then(|frame| frame.nodes[0].keyframe.as_ref())
                .map(|kf| kf.step);
            let at = handoff_step(through, base);
            if step >= at {
                if let Some(store) = &self.store {
                    store.sync()?;
                }
                output.pause_at = None;
                let live = Live {
                    manifest: input.clone(),
                    dir: self.tree_dir.clone(),
                    job_start,
                    past: step,
                    records: self.recorder.node_records[0]
                        .iter()
                        .take_while(|(s, _)| *s < step)
                        .cloned()
                        .collect(),
                    frames: frames
                        .into_iter()
                        .map(encode_keyframe)
                        .collect::<Result<_>>()?,
                };
                let _ = to.to.send(Arc::new(live));
                *handoff = None;
            } else {
                output.pause_at = Some(at);
            }
        }
        if output.wait_exit
            && let Some(status) = self.recorder.statuses[0]
        {
            output.wait_exit = false;
            if let Some(hook) = how.at_exit {
                let machine = self
                    .cluster
                    .node_machine_mut(0)
                    .context("command machine unavailable at exit")?;
                let (kept, _held) = machine.checkpoint_forked()?;
                hook.at_exit(machine, step, status);
                let store = self.store.as_ref().context("missing command page store")?;
                machine.rewind(kept, &crate::keyframes::ReadPages(store))?;
            } else {
                self.capture_keyframe_now()?;
            }
        }
        Ok(())
    }

    pub(crate) fn execute_command(
        home: &Home,
        mut input: Manifest,
        start: Start,
        how: Execution<'_>,
    ) -> Result<Run> {
        let _held = home.in_use()?;
        let _registering = home.registering()?;
        crate::run::parent_present(home, &input)?;
        let parent = match &start {
            Start::Fork { parent, .. } => Some(Run::find(home, parent.as_str())?),
            Start::After(parent) => Run::find(home, parent.as_str()).ok(),
            _ => None,
        };
        let home = if let Some(parent) = &parent {
            home.for_recording(&parent.dir)?
        } else if let Start::Live(live) = &start {
            home.for_recording(&live.dir)?
        } else if home.entry_dir().is_some() {
            home.clone()
        } else {
            let entry = match &input.source {
                Source::Build { description, .. } => description,
                Source::Nix { drv, .. } => drv,
                _ => input.spec.job.argv.first().unwrap_or(&input.name),
            };
            home.with_entry_point(Path::new(entry))?
        };
        let prepared = PreparedCluster::for_command(&home, input.clone())?;
        let mut session = if let Some((cluster, frames, recorder)) =
            Self::command_prefix(&home, &prepared, &start, parent.as_ref(), how.store)?
        {
            let mut session = Self::from_cluster(home, prepared, how.keyframes, false, cluster)?;
            session.recorder = recorder;
            session.next_kf_ns = session
                .cluster
                .cluster_ns()
                .saturating_add(CLUSTER_KEYFRAME_INTERVAL_NS);
            if how.keyframes == Keyframes::Take {
                session.node_kf_parents[0] = Some(session.cluster.node_steps(0));
                session.keyframes = frames;
            }
            session
        } else {
            Self::start_prepared(home, prepared, how.keyframes, false)?
        };
        let dir = session.tree_dir.as_path();
        input.id = recording_id(dir, &session.prepared.id)?;
        let mut db = SessionDb::open_readonly(&cluster_db_path(dir))?;
        let old = db.read_run_manifest(input.id.as_str())?;
        if let RestoreStore::Batch(_, pool) = how.store
            && let Some(machine) = session.cluster.node_machine_mut(0)
        {
            machine.share_retry_pages(pool);
        }
        if session.store.is_none() && how.at_exit.is_some() {
            session.store = Some(Store::open(&cluster_chunks_dir(dir))?);
        }
        let mut handoff = how.handoff;
        session.recorder.command_output = Some(CommandOutput {
            echo: how.echo,
            progress: ProgressLine::new(session.started),
            wait_start: handoff.is_some(),
            start: None,
            pause_at: None,
            through_step: 0,
            wait_exit: how.keyframes != Keyframes::Skip,
        });
        session.set_suppress_result_file(true);
        let deadline = match &how.limit {
            TimeLimit::None => None,
            TimeLimit::Wall(limit) => Some(falsim_vmm::Deadline::At(session.started + *limit)),
            TimeLimit::Late(limit) => Some(falsim_vmm::Deadline::Late {
                from: session.started,
                limit: limit.clone(),
            }),
        };
        session.advance_with_hook(None, deadline, |s| {
            s.command_pause(&mut handoff, &input, &how)
        })?;
        if how.echo == Echo::Progress {
            eprint!("{CLEAR_LINE}");
        }
        let node = &mut session.prepared.manifest.nodes[0];
        let command = node.command.as_mut().context("missing command metadata")?;
        command.stop = Some(match session.cluster.node_stop(0) {
            Some(stop) => crate::run::stop_of(
                falsim_vmm::Outcome::Stopped(stop),
                &node.spec.kernel,
                || {
                    session
                        .cluster
                        .node_machine_mut(0)
                        .and_then(|machine| crate::run::thread_on_cpu(machine))
                },
            )?,
            None if session.last_stop == ClusterStop::TimedOut => {
                falsim_trace::stop::Stop::TimedOut(falsim_trace::stop::Timeout {
                    since_exit_ms: 0,
                    doing: falsim_trace::stop::Doing::MakingExits,
                })
            }
            None if session.last_stop == ClusterStop::Stalled => falsim_trace::stop::Stop::Idle,
            None => bail!(
                "command stopped without a machine outcome ({:?})",
                session.last_stop
            ),
        });
        if let Some(parent) = parent
            && input.parent.is_some()
        {
            let trace = Trace::decode(&session.recorder.node_records[0])?;
            command.first_difference = parent.trace()?.divergence(&trace).map(|d| d.right_step);
        }
        if let Some(old) = &old {
            let view = ClusterRun {
                dir: session.tree_dir.clone(),
                manifest: old.clone(),
            }
            .node_run("")?;
            if keeps_recording(view.manifest.outcome.as_ref())
                && !matches!(command.stop, Some(falsim_trace::stop::Stop::TimedOut(_)))
            {
                let new = compute_trace_hash_in_memory(
                    &session.recorder.net_events,
                    &session.recorder.node_records,
                );
                let kept = old.trace_hash.as_deref().map(|hash| Kept {
                    hash,
                    recorded_by: &old.recorded_by,
                });
                replaces(&input.id, kept, &new, crate::VERSION)?;
                if how.keyframes != Keyframes::Take && view.has_keyframes() {
                    return Ok(view);
                }
            }
        }
        let run = session.finish(None, None)?.node_run("")?;
        if old.is_none()
            && let Some(created) = how.created
        {
            created.note(&run.manifest.id);
        }
        Ok(run)
    }
}
