//! One idle, checkpointed fork child per server or host handle. Taking the
//! slot transfers exclusive ownership. A failed rewind drops the entire child.
use super::*;
use crate::guest_control::ForkRunOptions;
use std::sync::{Arc, Mutex};

const FORK: &str = "fork";
const IDLE: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Default)]
pub(crate) struct Slot(Arc<Mutex<Idle>>);

#[derive(Debug, Default)]
struct Idle {
    child: Option<Parked>,
    timer: std::sync::Weak<()>,
}

#[derive(Debug)]
struct Parked {
    session: Box<ClusterSession>,
    fingerprint: String,
    since: Instant,
}

impl Slot {
    pub(super) fn evict(&self, id: &str) {
        if let Ok(mut guard) = self.0.lock()
            && guard
                .child
                .as_ref()
                .is_some_and(|p| p.session.tree_dir.file_name().is_some_and(|n| n == id))
        {
            let _ = guard.child.take();
        }
    }

    fn put(&self, parked: Parked) {
        let Ok(mut guard) = self.0.lock() else { return };
        if guard
            .child
            .as_ref()
            .is_some_and(|p| p.session.warm_cuts.len() >= parked.session.warm_cuts.len())
        {
            return;
        }
        if guard.timer.upgrade().is_none() {
            let weak = Arc::downgrade(&self.0);
            let timer = Arc::new(());
            guard.timer = Arc::downgrade(&timer);
            // Bound idle leases even when the client stops sending requests.
            // One timer serves every successive checkout of this slot.
            if std::thread::Builder::new()
                .name("fork-expiry".into())
                .spawn(move || {
                    let mut wait = IDLE;
                    loop {
                        std::thread::sleep(wait);
                        let Some(slot) = weak.upgrade() else { return };
                        let Ok(mut state) = slot.lock() else { return };
                        if let Some(child) = &state.child
                            && let Some(left) = IDLE.checked_sub(child.since.elapsed())
                        {
                            wait = left;
                            continue;
                        }
                        drop(timer);
                        let idle = state.child.take();
                        drop(state);
                        drop(idle);
                        return;
                    }
                })
                .is_err()
            {
                return;
            }
        }
        guard.child = Some(parked);
    }
}

// OCI resolution verifies the content-addressed stack. The boot identity
// and fork fingerprint include the ordered layer hashes, so warm lookups
// can use the pinned images without resolving a moving tag again.
fn pinned_root(node: &falsim_trace::cluster::ClusterNodeManifest) -> bool {
    let spec = &node.spec;
    if spec.job.layers as usize != spec.layers.len() {
        return false;
    }
    if spec.image.is_none() {
        return spec.layers.is_empty();
    }
    node.oci_digest.is_some()
        && spec.job.root == falsim_init::Root::Image
        && spec
            .image_hash
            .as_ref()
            .is_some_and(|h| blake3::Hash::from_hex(h).is_ok())
        && spec
            .layers
            .iter()
            .all(|l| blake3::Hash::from_hex(&l.hash).is_ok())
}

impl DecodedSavedSnapshot {
    pub(crate) fn reusable_fork(&self) -> bool {
        self.fingerprint.is_some()
            && self.manifest.recorded_by == crate::VERSION
            && self
                .manifest
                .nodes
                .iter()
                .any(|n| n.spec.job.sources.is_some())
            && self
                .manifest
                .nodes
                .iter()
                .all(|n| n.disk_image.is_none() && !n.root_blk && pinned_root(n))
    }
}

#[test]
fn warm_roots_require_a_complete_pinned_oci_stack() {
    let mut manifest = test_cluster_manifest(&["browser"]);
    let node = &mut manifest.nodes[0];
    node.spec.job.root = falsim_init::Root::Image;
    node.spec.image = Some("top.erofs".into());
    node.spec.image_hash = Some(blake3::hash(b"top").to_string());
    assert!(!pinned_root(node));
    node.oci_digest = Some("pinned".into());
    assert!(pinned_root(node));
    node.spec.layers.push(falsim_trace::manifest::Layer {
        path: "lower.erofs".into(),
        hash: blake3::hash(b"lower").to_string(),
    });
    assert!(!pinned_root(node));
    node.spec.job.layers = 1;
    assert!(pinned_root(node));
    node.spec.layers[0].hash.clear();
    assert!(!pinned_root(node));
}

impl ClusterSession {
    // The caller already validated this prefix against the new boot and
    // mounted inputs. Rewind only a disposable child, never the live root.
    pub(super) fn resume_warm_cut(&self, saved: &DecodedSavedSnapshot, id: i64) -> Option<Self> {
        let digest = saved.fingerprint.as_ref()?;
        let mut session = {
            let mut slot = self.home.forks.0.lock().ok()?;
            let child = &slot.child.as_ref()?.session;
            if child.tree_dir != self.tree_dir
                || child.keyframes_mode != self.keyframes_mode
                || !child.warm_cuts.iter().any(|(key, _)| key == digest)
            {
                return None;
            }
            slot.child.take()?.session
        };
        let at = session
            .warm_cuts
            .iter()
            .rposition(|(key, _)| key == digest)?;
        session
            .rewind_checkpoint(session.warm_cuts[at].1.clone(), None)
            .ok()?;
        // Descendants must be released youngest first. Any failure discards
        // this entire worker and leaves the ordinary snapshot path available.
        let fork = session.checkpoints.remove(FORK)?;
        session.cluster.release_checkpoint(fork.id).ok()?;
        while session.warm_cuts.len() > at + 1 {
            let (_, cp) = session.warm_cuts.pop()?;
            session.cluster.release_checkpoint(cp.id).ok()?;
        }
        session.parent_snap_id = Some(id);
        session.prepared.manifest = saved.manifest.clone();
        session.reset_child(&self.home, self.recorder.echo);
        if self.recorder.echo {
            eprintln!("rewound warm startup worker");
        }
        Some(*session)
    }

    fn reset_child(&mut self, home: &Home, echo: bool) {
        self.home = home.clone();
        self.started = Instant::now();
        self.finished = false;
        self.last_recorded = false;
        self.force_record = false;
        self.guest_inspected_mounted_sources = false;
        self.recorder.echo = echo;
    }

    pub(crate) fn into_fork_child(
        mut self,
        id: i64,
        decoded: &DecodedSavedSnapshot,
        name: String,
        opts: &ForkRunOptions,
    ) -> Option<Self> {
        if self.startup.is_none()
            || !decoded.reusable_fork()
            || self.guest_inspected_mounted_sources
            || self.keyframes_mode != opts.keyframes
            || !self.checkpoints.is_empty()
            || !self.snapshots.is_empty()
            || self.callback_keyframe.is_some()
        {
            return None;
        }
        if let Ok(mut guard) = self.home.forks.0.lock() {
            let _ = guard.child.take();
        }
        self.startup = None;
        self.parent_snap_id = Some(id);
        self.prepared.manifest = decoded.manifest.clone();
        self.prepared.manifest.name = name;
        self.recorder.echo = opts.echo;
        self.started = Instant::now();
        self.checkpoint(Some(FORK.into())).ok()?;
        Some(self)
    }

    pub(crate) fn start_fork_child(
        home: &Home,
        dir: &Path,
        id: i64,
        decoded: &DecodedSavedSnapshot,
        name: String,
        opts: &ForkRunOptions,
    ) -> Result<Self> {
        let eligible = opts.cache_key.is_some() && decoded.reusable_fork();
        if eligible {
            let idle = home
                .forks
                .0
                .lock()
                .ok()
                .and_then(|mut guard| guard.child.take());
            if let Some(Parked {
                mut session,
                fingerprint,
                ..
            }) = idle
                && session.tree_dir == dir
                && session.parent_snap_id == Some(id)
                && decoded.fingerprint.as_ref() == Some(&fingerprint)
                && session.keyframes_mode == opts.keyframes
                && session.rewind(FORK, None).is_ok()
            {
                session.reset_child(home, opts.echo);
                session.prepared.manifest.name = name;
                if opts.echo {
                    eprintln!("reused fork worker");
                }
                return Ok(*session);
            }
        }
        let mut session = Self::start_from_tree_snapshot(
            home.clone(),
            dir.to_owned(),
            Some(id),
            decoded,
            Some(name),
            opts.keyframes,
            opts.echo,
        )?;
        // A failed optional checkpoint rolls back, leaving a usable one-shot
        // child. Propagate the error if a worker could not roll back.
        if eligible
            && let Err(error) = session.checkpoint(Some(FORK.into()))
            && session.cluster.is_poisoned()
        {
            return Err(error);
        }
        Ok(session)
    }

    pub(crate) fn park_fork_child(mut self, decoded: &DecodedSavedSnapshot) {
        if self.checkpoints.contains_key(FORK)
            && self.finished
            && !self.cluster.is_poisoned()
            && let Some(fingerprint) = decoded.fingerprint.clone()
        {
            // Break the ownership cycle between Home and the parked session.
            let slot = std::mem::take(&mut self.home.forks);
            slot.put(Parked {
                session: Box::new(self),
                fingerprint,
                since: Instant::now(),
            });
        }
    }
}
