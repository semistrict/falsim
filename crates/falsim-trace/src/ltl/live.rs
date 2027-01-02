//! Ordered delivery from a running cluster into an [`LtlMonitor`].

use std::collections::VecDeque;

use serde_json::Value;

use super::monitor::LtlMonitor;
use super::snapshot::{decode_guest_event, decode_net_event};
use super::spec::LtlPropertyResult;
use crate::Event;
use crate::net_log::NetEvent;

#[derive(Clone, Debug)]
enum LiveEvent {
    Net(NetEvent),
    Guest(usize, Event),
    Signal(usize, String, String),
    Observe(String, String, Value, Option<u64>),
}

/// Sort key shared with [`LtlMonitor::offline_evaluate`]: time, network events
/// before guest ones, then node and step.
type Key = (u64, u8, usize, u64);

/// Feeds an [`LtlMonitor`] from nodes that run ahead of each other. Slices are
/// committed node by node, so a fast node reports time 5 before a slow one
/// reports time 4. Events wait here until every node has passed their time,
/// which keeps deadlines exact and matches offline evaluation.
#[derive(Clone, Debug)]
pub struct LiveMonitor {
    monitor: LtlMonitor,
    waiting: VecDeque<(Key, LiveEvent)>,
    /// The cluster has been idle since quiescence was last reported.
    quiet: bool,
}

impl LiveMonitor {
    pub fn new(monitor: LtlMonitor) -> Self {
        Self {
            monitor,
            waiting: VecDeque::new(),
            quiet: false,
        }
    }

    pub fn monitor(&self) -> &LtlMonitor {
        &self.monitor
    }

    pub fn monitor_mut(&mut self) -> &mut LtlMonitor {
        &mut self.monitor
    }

    /// See [`LtlMonitor::clone_for_branch`].
    pub fn clone_for_branch(&self) -> Self {
        Self {
            monitor: self.monitor.clone_for_branch(),
            waiting: self.waiting.clone(),
            quiet: self.quiet,
        }
    }

    /// Notes that some node ran.
    pub fn note_activity(&mut self) {
        self.quiet = false;
    }

    fn wait(&mut self, key: Key, event: LiveEvent) {
        self.quiet = false;
        let at = self.waiting.partition_point(|(k, _)| *k <= key);
        self.waiting.insert(at, (key, event));
    }

    pub fn on_net_event(&mut self, event: &NetEvent) {
        if decode_net_event(event, &[]).is_some() {
            self.wait((event.ns(), 0, 0, 0), LiveEvent::Net(event.clone()));
        }
    }

    pub fn on_guest_event(&mut self, node: usize, event: &Event, ns: u64) {
        if !decode_guest_event(event, self.monitor.needs_full_trace_records()).is_empty() {
            let key = (ns, 1, node, event.step);
            self.wait(key, LiveEvent::Guest(node, event.clone()));
        }
    }

    pub fn on_control_signal(&mut self, node: usize, name: &str, payload: &str, ns: u64) {
        let event = LiveEvent::Signal(node, name.to_string(), payload.to_string());
        self.wait((ns, 2, node, 0), event);
    }

    pub fn observe(&mut self, node: String, key: String, value: Value, ns: u64, step: Option<u64>) {
        self.wait((ns, 2, 0, 0), LiveEvent::Observe(node, key, value, step));
    }

    /// Applies everything that happened before `cluster_ns`, which every node
    /// has reached. A node standing exactly there can still report more.
    pub fn advance(&mut self, cluster_ns: u64) {
        self.apply_while(|ns| ns < cluster_ns);
        self.monitor.advance_time(cluster_ns);
    }

    /// Reports quiescence once per quiet period. A jump to one of this
    /// monitor's own deadlines changes nothing in the cluster, and repeating the
    /// event there could open a new deadline each time, forever.
    pub fn on_quiescent(&mut self, cluster_ns: u64) {
        self.apply_while(|ns| ns <= cluster_ns);
        if !std::mem::replace(&mut self.quiet, true) {
            self.monitor.on_quiescent(cluster_ns);
        }
    }

    /// First instant at which [`Self::advance`] has something to do.
    pub fn next_wake_ns(&self) -> Option<u64> {
        let waiting = self.waiting.front().map(|((ns, ..), _)| ns.saturating_add(1));
        waiting.into_iter().chain(self.monitor.next_wake_ns()).min()
    }

    /// See [`LtlMonitor::finalize_with_cutoff`].
    pub fn finalize(&mut self, end_ns: u64, budget_cutoff: bool) -> Vec<LtlPropertyResult> {
        self.apply_while(|_| true);
        self.monitor.finalize_with_cutoff(end_ns, budget_cutoff)
    }

    fn apply_while(&mut self, due: impl Fn(u64) -> bool) {
        while self.waiting.front().is_some_and(|((ns, ..), _)| due(*ns)) {
            let Some(((ns, ..), event)) = self.waiting.pop_front() else {
                return;
            };
            match event {
                LiveEvent::Net(event) => self.monitor.on_net_event(&event),
                LiveEvent::Guest(node, event) => self.monitor.on_guest_event(node, &event, ns),
                LiveEvent::Signal(node, name, payload) => {
                    self.monitor.on_control_signal(node, &name, &payload, ns);
                }
                LiveEvent::Observe(node, key, value, step) => {
                    self.monitor.observe(node, key, value, ns, step);
                }
            }
        }
    }
}
