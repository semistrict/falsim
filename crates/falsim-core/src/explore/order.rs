//! Order-sensitive probe tracking and automatic alternate-ordering exploration.
//!
//! Guest `probe!()` calls stamp `HDR_NOW_NS`, which is the scheduler's planned
//! slice horizon rather than the instant the probe ran. Two nodes executing in
//! overlapping slices can therefore carry different `EV_TIME` values without
//! any causal order between them. This module uses committed slice intervals
//! `[start, end]` in cluster virtual time to separate provably disjoint
//! cross-node orders (`a.end < b.start`) from ambiguous overlaps, while using
//! per-node publication ordinals to order nearby probes within a single node.

use super::{BranchFault, CONCURRENT_PAIR_WINDOW_NS, Job, LifecycleResetKind, Search};
use falsim_vmm::coverage::Event;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_EVENTS: usize = 4096;
const MAX_RECENT_PER_NODE: usize = 8;
const MAX_CROSS_PAIRS: usize = 128;
const MAX_SAME_NODE_PAIRS: usize = 32;
const MAX_ORDERS: usize = 1024;
const SAME_NODE_PAIR_WINDOW_NS: u64 = 10_000_000;
const MAX_CROSS_TRIES: u8 = 2;
const MAX_SAME_NODE_TRIES: u8 = 4;
const HOT_BUCKET_CUTOFF: u8 = 32;
const MS: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub(super) struct Crossing {
    pub(super) node: u16,
    pub(super) boot: u32,
    pub(super) hash: u64,
    pub(super) bucket: u8,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) struct Hit {
    pub(super) site: Crossing,
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) seq: u32,
}

#[derive(Clone, Default)]
pub(crate) struct Trace {
    hits: Vec<Hit>,
    next_seq: u32,
}

impl Trace {
    pub(crate) fn full(&self) -> bool {
        self.hits.len() >= MAX_EVENTS
    }

    pub(crate) fn record(
        &mut self,
        node: usize,
        boot: u32,
        start: u64,
        end: u64,
        events: &[Event],
    ) {
        let Ok(node) = u16::try_from(node) else {
            return;
        };
        let room = MAX_EVENTS.saturating_sub(self.hits.len());
        for ev in events.iter().take(room) {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.hits.push(Hit {
                site: Crossing {
                    node,
                    boot,
                    hash: ev.hash,
                    bucket: ev.bucket,
                },
                start,
                end,
                seq,
            });
        }
    }

    /// Earliest committed slice end time observed for `(node, hash, bucket)`.
    pub(super) fn committed_end(&self, node: u16, hash: u64, bucket: u8) -> Option<u64> {
        self.hits
            .iter()
            .filter(|h| h.site.node == node && h.site.hash == hash && h.site.bucket == bucket)
            .map(|h| h.end)
            .min()
    }

    pub(super) fn pairs(mut self, resets: &[(u64, usize, LifecycleResetKind)]) -> Vec<Pair> {
        // Stable sort by slice start preserves single-node log order within
        // identical slices; secondary tie-breakers keep extraction canonical.
        self.hits
            .sort_by_key(|h| (h.start, h.site.node, h.seq));
        let mut recent = BTreeMap::<u16, Vec<Hit>>::new();
        let mut cross_pairs = Vec::new();
        let mut same_pairs = Vec::new();
        let mut seen_keys = BTreeSet::<Order>::new();

        for hit in self.hits {
            for (&other_node, list) in &mut recent {
                let window = if other_node == hit.site.node {
                    SAME_NODE_PAIR_WINDOW_NS
                } else {
                    CONCURRENT_PAIR_WINDOW_NS
                };
                list.retain(|prev| hit.end.saturating_sub(prev.start) <= window);
                for &prev in list.iter() {
                    let span_end = hit.end.max(prev.end);
                    if span_end.saturating_sub(prev.start) > window {
                        continue;
                    }
                    let same_node = prev.site.node == hit.site.node;
                    if same_node
                        && (prev.site.boot != hit.site.boot
                            || prev.site.hash == hit.site.hash
                            || prev.seq >= hit.seq)
                    {
                        continue;
                    }
                    let reset_between = resets.iter().any(|&(ns, n, _)| {
                        (n == usize::from(prev.site.node) || n == usize::from(hit.site.node))
                            && (prev.start..=span_end).contains(&ns)
                    });
                    if reset_between {
                        continue;
                    }
                    let key = (prev.site, hit.site);
                    if same_node {
                        if same_pairs.len() < MAX_SAME_NODE_PAIRS && seen_keys.insert(key) {
                            same_pairs.push(Pair(prev, hit));
                        }
                    } else if cross_pairs.len() < MAX_CROSS_PAIRS && seen_keys.insert(key) {
                        cross_pairs.push(Pair(prev, hit));
                    }
                }
            }
            let entry = recent.entry(hit.site.node).or_default();
            if let Some(pos) = entry
                .iter()
                .position(|h| h.site.hash == hit.site.hash && h.site.boot == hit.site.boot)
            {
                entry.remove(pos);
            }
            if entry.len() >= MAX_RECENT_PER_NODE {
                entry.remove(0);
            }
            entry.push(hit);
        }
        cross_pairs.extend(same_pairs);
        cross_pairs
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) struct Pair(pub(super) Hit, pub(super) Hit);

pub(super) type Order = (Crossing, Crossing);

fn hash_order_u64(order: Order) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"falsim-probe-order-v1:");
    for site in [order.0, order.1] {
        h.update(&site.node.to_le_bytes());
        h.update(&site.boot.to_le_bytes());
        h.update(&site.hash.to_le_bytes());
        h.update(&[site.bucket]);
    }
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 bytes"))
}

impl Pair {
    /// True iff `self.0` provably executed strictly before `self.1`:
    /// disjoint committed slice intervals across distinct nodes, or exact
    /// event-log publication order within the same node boot.
    pub(super) fn ordered(self) -> bool {
        if self.0.site.node != self.1.site.node {
            self.0.end < self.1.start
        } else {
            self.0.site.boot == self.1.site.boot && self.0.seq < self.1.seq
        }
    }

    pub(super) fn describe(self, name: impl Fn(u64) -> String) -> String {
        let label = |hit: Hit| {
            let Crossing {
                node,
                boot,
                hash,
                bucket,
            } = hit.site;
            format!(
                "n{node}/boot{boot} {}[bucket={bucket}] @{}..{}ns",
                name(hash),
                hit.start,
                hit.end
            )
        };
        format!("{} -> {}", label(self.0), label(self.1))
    }

    pub(super) fn hash(self) -> u64 {
        hash_order_u64((self.0.site, self.1.site))
    }
}

struct Attempt {
    parent: usize,
    before: u64,
    through: u64,
    tries: u8,
}

#[derive(Default)]
pub(super) struct Frontier {
    seen: BTreeSet<Order>,
    pending: BTreeMap<Order, Attempt>,
}

impl Frontier {
    pub(super) fn observe(&mut self, pairs: &[Pair]) -> Vec<Pair> {
        let mut new = Vec::new();
        for &pair @ Pair(a, b) in pairs {
            if pair.ordered() {
                let key = (a.site, b.site);
                self.pending.remove(&key);
                if self.seen.len() < MAX_ORDERS && self.seen.insert(key) {
                    new.push(pair);
                }
            }
        }
        new
    }

    pub(super) fn enqueue(&mut self, parent: usize, pairs: &[Pair]) {
        for &Pair(a, b) in pairs {
            // Overlapping cross-node intervals yield two tie-break candidates
            // and no directed coverage; strictly ordered pairs enqueue only
            // the unseen reverse order.
            for key in [(b.site, a.site), (a.site, b.site)] {
                if !self.seen.contains(&key) && self.pending.len() < MAX_ORDERS {
                    self.pending.entry(key).or_insert(Attempt {
                        parent,
                        before: a.start.min(b.start),
                        through: a.end.max(b.end),
                        tries: 0,
                    });
                }
            }
        }
    }

    pub(super) fn seen_count(&self) -> usize {
        self.seen.len()
    }

    pub(super) fn seen_hashes(&self) -> Vec<u64> {
        let mut hashes: Vec<u64> = self.seen.iter().copied().map(hash_order_u64).collect();
        hashes.sort_unstable();
        hashes.dedup();
        hashes
    }
}

impl Search<'_> {
    pub(super) fn next_order_job(&mut self, wid: usize) -> Option<Job> {
        let window = &self.cfg.template.fault_window;
        let root = self.root_ns.max(window.start);
        let (&(first, later), attempt) = self
            .orders
            .pending
            .iter_mut()
            .filter(|((first, later), a)| {
                let max_tries = if first.node != later.node {
                    MAX_CROSS_TRIES
                } else {
                    MAX_SAME_NODE_TRIES
                };
                a.tries < max_tries && a.before >= root && a.through < window.end
            })
            .min_by_key(|(key @ (first, later), a)| {
                (
                    first.node == later.node,
                    a.tries,
                    a.through.saturating_sub(a.before),
                    **key,
                )
            })?;
        let parent = attempt.parent;
        let try_idx = attempt.tries;
        attempt.tries += 1;
        let lead = if try_idx == 0 {
            MS
        } else {
            u64::from(try_idx).min(3) * 5 * MS
        };
        let at = attempt.before.saturating_sub(lead).max(root);
        let resume = attempt
            .through
            .saturating_add(2 * MS)
            .min(window.end.saturating_sub(1));
        let hold = resume
            .saturating_sub(at)
            .min(CONCURRENT_PAIR_WINDOW_NS + 15 * MS);
        let mut lineage = self.corpus[parent].report.lineage.clone();
        lineage.retain(|s| s.from_ns < at);
        let mut step = self.fresh_step(at);

        // Dynamically arm synchronous schedule points at the two selected
        // probes only for this targeted window, then disarm them at `at + hold`
        // so later loops stay zero-exit.
        if first.bucket <= HOT_BUCKET_CUTOFF
            && later.bucket <= HOT_BUCKET_CUTOFF
            && hold > 0
            && at.saturating_add(hold) < window.end
        {
            let hashes = falsim_vmm::coverage::normalize_point_probes(&[first.hash, later.hash]);
            if !hashes.is_empty() {
                step.faults.push(BranchFault::SetProbePoints { hashes });
                step.delayed_faults
                    .push((hold, BranchFault::SetProbePoints { hashes: Vec::new() }));
            }
        }

        // Cross-node reversal: prefer a bounded node hold when pauses are
        // permitted on `later.node`, fall back to a bounded outbound clog when
        // clogs are permitted, and otherwise rely on fresh schedule + probe
        // points. Never pause a whole node for a same-node task pair.
        if first.node != later.node
            && hold > 0
            && at.saturating_add(hold) < window.end
            && let Some(nem) = self.cfg.template.nemesis.as_ref()
        {
            let node = usize::from(later.node);
            if nem.eligible_nodes.contains(&node) {
                if nem.pause_prob_ppm > 0 {
                    step.faults.push(BranchFault::Pause { node });
                    step.delayed_faults
                        .push((hold, BranchFault::Resume { node }));
                } else if nem.clog_prob_ppm > 0 {
                    step.faults.push(BranchFault::ClogNode {
                        node,
                        until_ns: at.saturating_add(hold),
                    });
                }
            }
        }

        lineage.push(step);
        self.order_forks += 1;
        self.corpus[parent].report.picks += 1;
        self.note_worker_cache(wid, parent, at);
        Some(Job {
            lineage,
            parent: Some(parent),
            target: Some(super::Target::Order),
            op: None,
            is_seed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(hash: u64, bucket: u8, time_ns: u64) -> Event {
        Event {
            hash,
            bucket,
            time_ns,
        }
    }

    #[test]
    fn disjoint_slices_record_direction_and_overlaps_stay_ambiguous() {
        let mut disjoint = Trace::default();
        disjoint.record(0, 0, 10 * MS, 12 * MS, &[ev(11, 1, 15 * MS)]);
        disjoint.record(1, 0, 13 * MS, 15 * MS, &[ev(22, 1, 15 * MS)]);
        let pairs = disjoint.pairs(&[]);
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].ordered());

        let mut frontier = Frontier::default();
        let new = frontier.observe(&pairs);
        assert_eq!(new.len(), 1);
        assert_eq!(frontier.seen_count(), 1);
        frontier.enqueue(0, &pairs);
        assert_eq!(frontier.pending.len(), 1);
        assert_eq!(frontier.pending.keys().next().unwrap().0.hash, 22);

        // Overlapping slices emit no directed coverage even when EV_TIME differs,
        // and enqueue both directions to break the tie.
        let mut overlap = Trace::default();
        overlap.record(0, 0, 10 * MS, 14 * MS, &[ev(33, 1, 12 * MS)]);
        overlap.record(1, 0, 12 * MS, 16 * MS, &[ev(44, 1, 20 * MS)]);
        let ov_pairs = overlap.pairs(&[]);
        assert_eq!(ov_pairs.len(), 1);
        assert!(!ov_pairs[0].ordered());
        let mut ov_frontier = Frontier::default();
        assert!(ov_frontier.observe(&ov_pairs).is_empty());
        ov_frontier.enqueue(0, &ov_pairs);
        assert_eq!(ov_frontier.pending.len(), 2);
    }

    #[test]
    fn chatty_probe_does_not_mask_nearby_cross_node_partner() {
        let mut trace = Trace::default();
        trace.record(0, 0, 10 * MS, 11 * MS, &[ev(100, 1, 11 * MS)]);
        trace.record(0, 0, 12 * MS, 13 * MS, &[ev(101, 1, 13 * MS)]);
        trace.record(1, 0, 14 * MS, 15 * MS, &[ev(200, 1, 15 * MS)]);
        let pairs = trace.pairs(&[]);
        assert!(
            pairs
                .iter()
                .any(|p| p.0.site.hash == 100 && p.1.site.hash == 200),
            "expected earlier node-0 probe to still pair with node-1: {pairs:?}"
        );
        assert!(
            pairs
                .iter()
                .any(|p| p.0.site.hash == 101 && p.1.site.hash == 200),
            "expected later node-0 probe to also pair with node-1: {pairs:?}"
        );
    }

    #[test]
    fn lifecycle_reset_invalidates_crossing_interval_and_buckets_stay_distinct() {
        let mut trace = Trace::default();
        trace.record(0, 0, 10 * MS, 11 * MS, &[ev(10, 1, 11 * MS)]);
        trace.record(1, 0, 15 * MS, 16 * MS, &[ev(20, 1, 16 * MS)]);
        assert!(
            trace
                .pairs(&[(13 * MS, 0, LifecycleResetKind::Crash)])
                .is_empty()
        );

        let mut repeated = Trace::default();
        repeated.record(0, 0, 10 * MS, 11 * MS, &[ev(10, 1, 11 * MS)]);
        repeated.record(1, 0, 12 * MS, 13 * MS, &[ev(20, 1, 13 * MS)]);
        repeated.record(0, 0, 14 * MS, 15 * MS, &[ev(10, 2, 15 * MS)]);
        let pairs = repeated.pairs(&[]);
        let mut frontier = Frontier::default();
        let observed = frontier.observe(&pairs);
        assert!(observed.iter().any(|p| p.0.site.hash == 10 && p.0.site.bucket == 1 && p.1.site.hash == 20));
        assert!(observed.iter().any(|p| p.0.site.hash == 20 && p.1.site.hash == 10 && p.1.site.bucket == 2));
    }

    #[test]
    fn same_node_probes_use_log_order_within_boot() {
        let mut trace = Trace::default();
        trace.record(0, 0, 10 * MS, 12 * MS, &[ev(1, 1, 12 * MS), ev(2, 1, 12 * MS)]);
        let pairs = trace.pairs(&[]);
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].ordered());
        assert_eq!(pairs[0].0.site.hash, 1);
        assert_eq!(pairs[0].1.site.hash, 2);
    }
}
