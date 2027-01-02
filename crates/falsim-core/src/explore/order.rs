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
use falsim_vmm::cluster::ObservedSliceProbe;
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
    /// Raw `Event::time_ns` stamped by the guest from `HDR_NOW_NS` (preserved
    /// verbatim by `Coverage::absorb_control` across reboot rebucketing).
    pub(super) ev_time_ns: u64,
    /// True when the event-ring slot was claimed in an earlier slice than the
    /// one that observed a non-zero `EV_HASH`. Such hits use a conservative
    /// `[claim_start_ns, publish_end_ns]` interval and require disjoint
    /// intervals even on the same node.
    pub(super) delayed: bool,
    pub(super) seq: u32,
}

#[derive(Clone, Default)]
pub(crate) struct Trace {
    hits: Vec<Hit>,
    next_seq: u32,
    continuation: Option<u64>,
}

impl Trace {
    pub(crate) fn begin_continuation(&mut self, at_ns: u64) {
        self.hits.clear();
        self.continuation = Some(at_ns);
    }

    pub(crate) fn full(&self) -> bool {
        self.hits.len() >= MAX_EVENTS
    }

    pub(crate) fn record(
        &mut self,
        node: usize,
        boot: u32,
        end: u64,
        probes: &[ObservedSliceProbe],
    ) {
        let Ok(node) = u16::try_from(node) else {
            return;
        };
        let room = MAX_EVENTS.saturating_sub(self.hits.len());
        for probe in probes.iter().take(room) {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.hits.push(Hit {
                site: Crossing {
                    node,
                    boot,
                    hash: probe.event.hash,
                    bucket: probe.event.bucket,
                },
                start: probe.start_ns,
                end,
                ev_time_ns: probe.event.time_ns,
                delayed: probe.delayed,
                seq,
            });
        }
    }

    /// Earliest committed slice end time observed for `(node, hash)` whose
    /// guest-stamped `HDR_NOW_NS` matches `ev_time_ns`. Matching on
    /// `ev_time_ns` stays accurate even when `Coverage::absorb_control`
    /// rebuckets cumulative hits across crashes and restarts.
    pub(super) fn committed_end(&self, node: u16, hash: u64, ev_time_ns: u64) -> Option<u64> {
        self.hits
            .iter()
            .filter(|h| h.site.node == node && h.site.hash == hash && h.ev_time_ns == ev_time_ns)
            .map(|h| h.end)
            .min()
    }

    /// A guest can stamp a prefix event with a planned slice horizon later
    /// than the checkpoint. Only observed publications can cross that boundary.
    pub(super) fn trigger_time(&self, node: u16, hash: u64, ev_time_ns: u64) -> Option<u64> {
        self.committed_end(node, hash, ev_time_ns)
            .or_else(|| self.continuation.is_none().then_some(ev_time_ns))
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
            if self.continuation.is_some_and(|at| hit.start <= at) {
                continue;
            }
            for (&other_node, list) in &mut recent {
                // Always prune using the widest window and monotonic `start`
                // times so an intervening same-node hit cannot evict a valid
                // cross-node partner within `CONCURRENT_PAIR_WINDOW_NS`.
                list.retain(|prev| hit.start.saturating_sub(prev.start) <= CONCURRENT_PAIR_WINDOW_NS);
                let pair_window = if other_node == hit.site.node {
                    SAME_NODE_PAIR_WINDOW_NS
                } else {
                    CONCURRENT_PAIR_WINDOW_NS
                };
                for &prev in list.iter() {
                    let span_end = hit.end.max(prev.end);
                    if span_end.saturating_sub(prev.start) > pair_window {
                        continue;
                    }
                    let same_node = prev.site.node == hit.site.node;
                    if same_node
                        && (prev.site.boot != hit.site.boot
                            || prev.site.hash == hit.site.hash
                            || (!prev.delayed && !hit.delayed && prev.seq >= hit.seq))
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
    /// disjoint committed slice intervals across distinct nodes (or when
    /// either probe's publication crossed a slice boundary), or exact
    /// event-log publication order within the same node boot.
    pub(super) fn ordered(self) -> bool {
        if self.0.site.node != self.1.site.node {
            self.0.end < self.1.start
        } else if self.0.delayed || self.1.delayed {
            self.0.site.boot == self.1.site.boot && self.0.end < self.1.start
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

    pub(super) fn enqueue(&mut self, parent: usize, pairs: &[Pair], continuation: u64) {
        for &Pair(a, b) in pairs {
            if a.start.min(b.start) < continuation {
                continue;
            }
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
        let mut lineage = self.corpus[parent].report.lineage.clone();
        let at = attempt
            .before
            .saturating_sub(lead)
            .max(root)
            .max(super::alternatives::continuation_start(&lineage));
        let resume = attempt
            .through
            .saturating_add(2 * MS)
            .min(window.end.saturating_sub(1));
        let hold = resume
            .saturating_sub(at)
            .min(CONCURRENT_PAIR_WINDOW_NS + 15 * MS);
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
            resume: false,
            is_seed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use falsim_vmm::coverage::Event;

    fn obs(hash: u64, bucket: u8, time_ns: u64, start_ns: u64) -> ObservedSliceProbe {
        ObservedSliceProbe {
            event: Event {
                hash,
                symbol_id: None,
                bucket,
                time_ns,
            },
            start_ns,
            delayed: false,
        }
    }

    fn delayed_obs(hash: u64, bucket: u8, time_ns: u64, start_ns: u64) -> ObservedSliceProbe {
        ObservedSliceProbe {
            event: Event {
                hash,
                symbol_id: None,
                bucket,
                time_ns,
            },
            start_ns,
            delayed: true,
        }
    }

    #[test]
    fn continuation_gets_fresh_space_after_a_full_probe_trace() {
        let mut trace = Trace::default();
        let prefix = vec![obs(1, 1, 15, 1); MAX_EVENTS];
        trace.record(0, 0, 5, &prefix);
        assert!(trace.full());
        trace.begin_continuation(10);
        assert!(!trace.full());
        trace.record(0, 0, 20, &[obs(2, 1, 20, 10), obs(3, 1, 20, 11)]);
        trace.record(1, 0, 30, &[obs(4, 1, 30, 21)]);
        assert_eq!(trace.trigger_time(0, 1, 15), None);
        assert_eq!(trace.trigger_time(0, 2, 20), Some(20));
        let pairs = trace.pairs(&[]);
        assert_eq!(pairs.len(), 1);
        assert_eq!((pairs[0].0.site.hash, pairs[0].1.site.hash), (3, 4));
    }

    #[test]
    fn disjoint_slices_record_direction_and_overlaps_stay_ambiguous() {
        let mut disjoint = Trace::default();
        disjoint.record(0, 0, 12 * MS, &[obs(11, 1, 15 * MS, 10 * MS)]);
        disjoint.record(1, 0, 15 * MS, &[obs(22, 1, 15 * MS, 13 * MS)]);
        let pairs = disjoint.pairs(&[]);
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].ordered());

        let mut frontier = Frontier::default();
        let new = frontier.observe(&pairs);
        assert_eq!(new.len(), 1);
        assert_eq!(frontier.seen_count(), 1);
        frontier.enqueue(0, &pairs, 20 * MS);
        assert!(frontier.pending.is_empty());
        frontier.enqueue(0, &pairs, 0);
        assert_eq!(frontier.pending.len(), 1);
        assert_eq!(frontier.pending.keys().next().unwrap().0.hash, 22);

        // Overlapping slices emit no directed coverage even when EV_TIME differs,
        // and enqueue both directions to break the tie.
        let mut overlap = Trace::default();
        overlap.record(0, 0, 14 * MS, &[obs(33, 1, 12 * MS, 10 * MS)]);
        overlap.record(1, 0, 16 * MS, &[obs(44, 1, 20 * MS, 12 * MS)]);
        let ov_pairs = overlap.pairs(&[]);
        assert_eq!(ov_pairs.len(), 1);
        assert!(!ov_pairs[0].ordered());
        let mut ov_frontier = Frontier::default();
        assert!(ov_frontier.observe(&ov_pairs).is_empty());
        ov_frontier.enqueue(0, &ov_pairs, 0);
        assert_eq!(ov_frontier.pending.len(), 2);
    }

    #[test]
    fn chatty_probe_does_not_mask_nearby_cross_node_partner() {
        let mut trace = Trace::default();
        trace.record(0, 0, 11 * MS, &[obs(100, 1, 11 * MS, 10 * MS)]);
        trace.record(0, 0, 13 * MS, &[obs(101, 1, 13 * MS, 12 * MS)]);
        trace.record(1, 0, 15 * MS, &[obs(200, 1, 15 * MS, 14 * MS)]);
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
    fn intervening_same_node_hit_does_not_evict_cross_node_partner() {
        let mut trace = Trace::default();
        // A on node 0 at 0..1ms, C on node 0 at 15..16ms (beyond 10ms same-node
        // window), B on node 1 at 20..21ms (within 50ms cross-node window).
        trace.record(0, 0, MS, &[obs(100, 1, MS, 0)]);
        trace.record(0, 0, 16 * MS, &[obs(101, 1, 16 * MS, 15 * MS)]);
        trace.record(1, 0, 21 * MS, &[obs(200, 1, 21 * MS, 20 * MS)]);
        let pairs = trace.pairs(&[]);
        assert!(
            pairs
                .iter()
                .any(|p| p.0.site.hash == 100 && p.1.site.hash == 200 && p.ordered()),
            "expected A -> B across intervening same-node hit C: {pairs:?}"
        );
        assert!(
            pairs
                .iter()
                .any(|p| p.0.site.hash == 101 && p.1.site.hash == 200 && p.ordered()),
            "expected C -> B: {pairs:?}"
        );
        assert!(
            !pairs
                .iter()
                .any(|p| p.0.site.hash == 100 && p.1.site.hash == 101),
            "same-node pair outside 10ms window must not be emitted: {pairs:?}"
        );
    }

    #[test]
    fn committed_end_matches_guest_timestamp_across_reboot_rebucketing() {
        let mut trace = Trace::default();
        let hash = 777;
        // Boot 1: 1 hit (local bucket 1).
        trace.record(0, 1, 11 * MS, &[obs(hash, 1, 10 * MS, 10 * MS)]);
        // Boot 2: 1st hit (local bucket 1, becomes cumulative bucket 2 after
        // Coverage::absorb_control) and 2nd hit (local bucket 2).
        trace.record(0, 2, 26 * MS, &[obs(hash, 1, 25 * MS, 25 * MS)]);
        trace.record(0, 2, 41 * MS, &[obs(hash, 2, 40 * MS, 40 * MS)]);
        // Cumulative bucket 2 carries the 1st post-restart hit's EV_TIME (25ms).
        assert_eq!(trace.committed_end(0, hash, 25 * MS), Some(26 * MS));
        assert_eq!(trace.committed_end(0, hash, 40 * MS), Some(41 * MS));
    }

    #[test]
    fn delayed_cross_slice_publication_stays_conservative() {
        let mut trace = Trace::default();
        // Node 0 published slot 6 in slice [0, 1ms], and finished publishing
        // an earlier slot 5 (claimed in [0, 1ms]) during slice [1ms, 2ms].
        trace.record(0, 0, MS, &[obs(2, 1, MS, 0)]);
        trace.record(0, 0, 2 * MS, &[delayed_obs(1, 1, MS, 0)]);
        // Node 1 ran in [1ms, 2ms], overlapping [0, 2ms].
        trace.record(1, 0, 2 * MS, &[obs(3, 1, 2 * MS, MS)]);
        let pairs = trace.pairs(&[]);
        for p in &pairs {
            if p.0.site.hash == 1 || p.1.site.hash == 1 {
                assert!(
                    !p.ordered(),
                    "overlapping delayed publication must not claim strict order: {p:?}"
                );
            }
        }
    }

    #[test]
    fn lifecycle_reset_invalidates_crossing_interval_and_buckets_stay_distinct() {
        let mut trace = Trace::default();
        trace.record(0, 0, 11 * MS, &[obs(10, 1, 11 * MS, 10 * MS)]);
        trace.record(1, 0, 16 * MS, &[obs(20, 1, 16 * MS, 15 * MS)]);
        assert!(
            trace
                .pairs(&[(13 * MS, 0, LifecycleResetKind::Crash)])
                .is_empty()
        );

        let mut repeated = Trace::default();
        repeated.record(0, 0, 11 * MS, &[obs(10, 1, 11 * MS, 10 * MS)]);
        repeated.record(1, 0, 13 * MS, &[obs(20, 1, 13 * MS, 12 * MS)]);
        repeated.record(0, 0, 15 * MS, &[obs(10, 2, 15 * MS, 14 * MS)]);
        let pairs = repeated.pairs(&[]);
        let mut frontier = Frontier::default();
        let observed = frontier.observe(&pairs);
        assert!(
            observed
                .iter()
                .any(|p| p.0.site.hash == 10 && p.0.site.bucket == 1 && p.1.site.hash == 20)
        );
        assert!(
            observed
                .iter()
                .any(|p| p.0.site.hash == 20 && p.1.site.hash == 10 && p.1.site.bucket == 2)
        );
    }

    #[test]
    fn same_node_probes_use_log_order_within_boot() {
        let mut trace = Trace::default();
        trace.record(
            0,
            0,
            12 * MS,
            &[obs(1, 1, 12 * MS, 10 * MS), obs(2, 1, 12 * MS, 10 * MS)],
        );
        let pairs = trace.pairs(&[]);
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].ordered());
        assert_eq!(pairs[0].0.site.hash, 1);
        assert_eq!(pairs[0].1.site.hash, 2);
    }
}
