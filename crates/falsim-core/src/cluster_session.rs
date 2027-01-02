//! Runs deterministic clusters, services guest requests and records replies.
//! Interactive debugging, exploration and guest suites share the same VMs,
//! snapshot state and replay log. Faults and replies are stamped at the
//! current cluster time and step.

mod command;
pub(crate) mod startup;
pub(crate) mod warm;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use falsim_init::Listing;
use falsim_store::{LockFile, Store};
use falsim_trace::cluster::{
    ClusterNodeResult, ClusterRunOutcome, ClusterSpecFile, ClusterVerdict,
};
use falsim_trace::manifest::RunId;
use falsim_trace::verdict::Verdict;
use falsim_trace::{Event, EventKind, Trace};
use falsim_vmm::DirtyLog;
use falsim_vmm::cluster::{
    BranchConfig, Cluster, ClusterCheckpointId, ClusterKeyframe, ClusterObserver, ClusterStop,
    NodeEncoders, QuiescentState,
};
use falsim_vmm::control::ControlSignal;
use falsim_vmm::disk::DiskFaultConfig;
use falsim_vmm::net::{
    ClogMode, FaultKind, HidEvent, NetEvent, NetStats, NetSwitchConfig, ScheduledFault,
};
use falsim_vmm::snapshot::ZERO_PAGE;

use crate::cluster::{
    CLUSTER_KEYFRAME_INTERVAL_NS, ClusterRun, ClusterRunOptions, PreparedCluster,
    compute_cluster_id, compute_node_parents, config_from_manifest, decode_keyframe,
    encode_keyframe, format_reason, judge_cluster_node, pack_bgr0_frame, parse_role,
    parse_stop_when, prepare_cluster, write_bgr0_image,
};
use crate::home::{Guest, Home};
use crate::inspect::{Inspection, cat_on_machine, list_on_machine};
use crate::keyframes::StorePages;
use crate::run::Keyframes;
use crate::session_db::{
    ForkSnapshot, LayeredPages, SNAPSHOT_KIND_KEYFRAME, SNAPSHOT_KIND_SAVED, SNAPSHOT_KIND_STARTUP,
    SNAPSHOT_STREAM_RUN_ID, SessionDb, cluster_chunks_dir, cluster_db_path,
    compute_trace_hash_in_memory, export_pages_to_chunks_dir, publish_staged_snapshot_files,
    snap_stream_id, snapshot_chunks_dir, verify_pages_present_in_chunks_dir,
};

/// Which guest stream `logs` inspects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogStream {
    /// Job stdout/stderr captured from trace `Output` events.
    #[default]
    Output,
    /// Kernel & init serial console output.
    Console,
    /// Guest `Mark` events.
    Mark,
    /// Combines output, console, and marks.
    Any,
}

impl LogStream {
    pub fn parse(s: &str) -> Result<LogStream> {
        match s {
            "output" | "stdout" => Ok(LogStream::Output),
            "console" | "serial" => Ok(LogStream::Console),
            "mark" | "marks" => Ok(LogStream::Mark),
            "any" => Ok(LogStream::Any),
            other => bail!("unknown stream {other:?} (expected output, console, mark, or any)"),
        }
    }
}

/// Live per-node line buffers (snapshot/restore-friendly).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct NodeBuffers {
    output_lines: Vec<String>,
    output_partial: String,
    console_lines: Vec<String>,
    console_partial: String,
    mark_lines: Vec<String>,
}

impl NodeBuffers {
    fn push_output(&mut self, bytes: &[u8]) {
        push_bytes_as_lines(bytes, &mut self.output_partial, &mut self.output_lines);
    }

    fn push_console(&mut self, bytes: &[u8]) {
        push_bytes_as_lines(bytes, &mut self.console_partial, &mut self.console_lines);
    }

    fn push_mark(&mut self, text: &str) {
        self.mark_lines.push(text.to_string());
    }

    fn lines(&self, stream: LogStream) -> Vec<String> {
        match stream {
            LogStream::Output => {
                let mut v = self.output_lines.clone();
                if !self.output_partial.is_empty() {
                    v.push(self.output_partial.clone());
                }
                v
            }
            LogStream::Console => {
                let mut v = self.console_lines.clone();
                if !self.console_partial.is_empty() {
                    v.push(self.console_partial.clone());
                }
                v
            }
            LogStream::Mark => self.mark_lines.clone(),
            LogStream::Any => {
                let mut v = self.lines(LogStream::Output);
                v.extend(self.lines(LogStream::Console));
                v.extend(self.mark_lines.iter().cloned());
                v
            }
        }
    }
}

fn push_bytes_as_lines(bytes: &[u8], partial: &mut String, lines: &mut Vec<String>) {
    let text = String::from_utf8_lossy(bytes);
    for ch in text.chars() {
        if ch == '\n' {
            let line = partial.trim_end_matches('\r').to_string();
            partial.clear();
            lines.push(line);
        } else {
            partial.push(ch);
        }
    }
}

/// Base sequence number for synthetic non-barrier [`ControlSignal`]s decoded
/// from guest `/dev/falsim` Antithesis lifecycle/event marks, disjoint from
/// switch-emitted `http://falsim` signal sequences (which start at 1).
const MARK_SIGNAL_SEQ_BASE: u64 = crate::guest_control::SYNTHETIC_MARK_SEQ_BASE;

fn next_mark_signal_seq(signals: &[ControlSignal]) -> u64 {
    signals
        .iter()
        .filter(|s| s.seq >= MARK_SIGNAL_SEQ_BASE)
        .map(|s| s.seq.saturating_add(1))
        .max()
        .unwrap_or(MARK_SIGNAL_SEQ_BASE)
}

/// Exploration can stop boot at a single named guest event.
#[derive(Clone, Debug)]
struct Warmup {
    signal: String,
    matched: bool,
}

/// In-memory session recorder that captures all node trace records, network
/// events, exit statuses, and live line buffers so snapshots/restores can
/// rewind cleanly without corrupting files on disk.
#[derive(Clone, Debug)]
struct SessionRecorder {
    node_names: Vec<String>,
    node_records: Vec<Vec<(u64, Vec<u8>)>>,
    net_events: Vec<NetEvent>,
    statuses: Vec<Option<i32>>,
    init_marks: Vec<falsim_trace::InitMarks>,
    node_slice_ns: Vec<u64>,
    buffers: Vec<NodeBuffers>,
    signals: Vec<ControlSignal>,
    consumed_signals: BTreeSet<u64>,
    next_mark_signal_seq: u64,
    pending_guest_control: Vec<ControlSignal>,
    pending_guest_fork: std::collections::VecDeque<ControlSignal>,
    explore_compat: bool,
    interventions: Option<crate::intervention::Controller>,
    audit_plan: Vec<crate::explore::audit::Audit>,
    audits: crate::explore::audit::Log,
    alternatives: Option<std::collections::VecDeque<crate::explore::Choice>>,
    guest_reports: Vec<serde_json::Value>,
    warmup: Option<Warmup>,
    command_output: Option<command::CommandOutput>,
    line_echo: Option<Vec<[String; 2]>>,
    pending_echo: Option<Vec<(usize, usize)>>,
    echo: bool,
    /// Cluster time of the trace event about to arrive as a record.
    event_ns: Option<u64>,
    sim_events: crate::guest_ltl::SimEventLog,
    guest_ltl: crate::guest_ltl::GuestLtlTracker,
    ltl: Option<falsim_trace::ltl::LiveMonitor>,
}

impl SessionRecorder {
    fn new(node_names: Vec<String>, echo: bool) -> SessionRecorder {
        let n = node_names.len();
        SessionRecorder {
            node_names,
            node_records: vec![Vec::new(); n],
            net_events: Vec::new(),
            statuses: vec![None; n],
            init_marks: vec![falsim_trace::InitMarks::default(); n],
            node_slice_ns: vec![0; n],
            buffers: vec![NodeBuffers::default(); n],
            signals: Vec::new(),
            consumed_signals: BTreeSet::new(),
            next_mark_signal_seq: MARK_SIGNAL_SEQ_BASE,
            pending_guest_control: Vec::new(),
            pending_guest_fork: std::collections::VecDeque::new(),
            explore_compat: false,
            interventions: None,
            audit_plan: Vec::new(),
            audits: Default::default(),
            alternatives: Default::default(),
            guest_reports: Vec::new(),
            warmup: None,
            command_output: None,
            line_echo: None,
            pending_echo: None,
            echo,
            event_ns: None,
            sim_events: crate::guest_ltl::SimEventLog::default(),
            guest_ltl: crate::guest_ltl::GuestLtlTracker::default(),
            ltl: None,
        }
    }

    fn should_stop_ltl_fail_fast(&self) -> bool {
        self.guest_ltl.should_stop_fail_fast()
            || self
                .ltl
                .as_ref()
                .is_some_and(|m| m.monitor().should_stop_fail_fast())
    }

    fn next_wake_ns(&self) -> Option<u64> {
        let feed_wake = self.sim_events.next_wake_ns();
        let ltl_wake = self
            .ltl
            .as_ref()
            .and_then(falsim_trace::ltl::LiveMonitor::next_wake_ns);
        [feed_wake, ltl_wake].into_iter().flatten().min()
    }

    fn note_clock(&mut self, cluster_ns: u64) {
        self.sim_events.note_clock(cluster_ns);
        if let Some(mon) = &mut self.ltl {
            mon.advance(cluster_ns);
        }
    }

    fn set_ltl(&mut self, properties: Vec<falsim_trace::ltl::LtlProperty>) {
        if properties.is_empty() {
            self.ltl = None;
            return;
        }
        self.ltl = Some(falsim_trace::ltl::LiveMonitor::new(
            falsim_trace::ltl::LtlMonitor::new(self.node_names.clone(), properties, true),
        ));
    }

    /// Everything a disposable copy of this cluster needs to keep answering
    /// guests and judging properties.
    fn monitors(&self) -> crate::guest_ltl::Monitors {
        crate::guest_ltl::Monitors {
            node_names: self.node_names.clone(),
            sim_events: self.sim_events.clone(),
            guest_ltl: self.guest_ltl.clone_for_branch(),
            ltl: self.ltl.as_ref().map(falsim_trace::ltl::LiveMonitor::clone_for_branch),
        }
    }

    fn observe(&mut self, obs: crate::guest_ltl::Observation) {
        let (node, key, value) = (obs.node.clone(), obs.key.clone(), obs.value.clone());
        let (ns, step) = (obs.asked_ns, obs.step);
        if self.sim_events.observe(obs)
            && let Some(mon) = &mut self.ltl
        {
            mon.observe(node, key, value, ns, step);
        }
    }

    fn note_slice_time(&mut self, node: usize, cluster_ns: u64) {
        if let Some(slot) = self.node_slice_ns.get_mut(node) {
            *slot = (*slot).max(cluster_ns);
        }
        if let Some(mon) = &mut self.ltl {
            mon.note_activity();
        }
    }

    fn rebuild_init_marks(node_records: &[Vec<(u64, Vec<u8>)>]) -> Vec<falsim_trace::InitMarks> {
        node_records
            .iter()
            .map(|recs| {
                let mut marks = falsim_trace::InitMarks::default();
                for (step, raw) in recs {
                    if let Ok(event) = Event::decode(*step, raw) {
                        let _ = marks.mark(&event);
                    }
                }
                marks
            })
            .collect()
    }

    fn echo_output(&self, node: usize, bytes: &[u8]) {
        let name = &self.node_names[node];
        for line in String::from_utf8_lossy(bytes).lines() {
            eprintln!("[{name}] {line}");
        }
    }

    fn record_event(&mut self, node: usize, step: u64, record: &[u8]) {
        self.node_records[node].push((step, record.to_vec()));
        let Ok(event) = Event::decode(step, record) else {
            return;
        };
        if let Some(output) = self.command_output.as_mut() {
            output.record(&event);
        }
        let at_ns = self.event_ns.take().unwrap_or_else(|| {
            let slice_ns = self.node_slice_ns.get(node).copied();
            slice_ns.unwrap_or(event.ns).max(event.ns)
        });
        if let Some(mon) = &mut self.ltl {
            mon.on_guest_event(node, &event, at_ns);
        }
        if matches!(event.kind, EventKind::Mark { .. }) {
            self.sim_events
                .push_mark(at_ns, &self.node_names[node], &event);
        }
        match &event.kind {
            EventKind::Output { fd, bytes } => {
                self.buffers[node].push_output(bytes);
                if let Some(lines) = self.line_echo.as_mut() {
                    let name = &self.node_names[node];
                    let buf = &mut lines[node][usize::from(*fd == 2)];
                    crate::cluster::push_echo_chunk(buf, &String::from_utf8_lossy(bytes), |line| {
                        if *fd == 2 {
                            eprintln!("[{name}] {line}");
                        } else {
                            println!("[{name}] {line}");
                        }
                    });
                } else if let Some(events) = &mut self.pending_echo {
                    events.push((node, self.node_records[node].len() - 1));
                } else if self.echo {
                    self.echo_output(node, bytes);
                }
            }
            EventKind::Console { text } => {
                self.buffers[node].push_console(text.as_bytes());
            }
            EventKind::Mark { text } => {
                self.buffers[node].push_mark(text);
                match self.init_marks[node].mark(&event) {
                    Some(falsim_init::Mark::Exit { status }) => self.statuses[node] = Some(status),
                    Some(falsim_init::Mark::Start) => {
                        if let Some(command) = &mut self.command_output {
                            command.start.get_or_insert(step);
                        }
                    }
                    _ => {}
                }
                if let Some((name, payload)) = event.antithesis_signal() {
                    let seq = self.next_mark_signal_seq;
                    self.next_mark_signal_seq = seq.saturating_add(1);
                    let ns = self.node_slice_ns.get(node).copied().unwrap_or(0);
                    // The feed and properties already have it from the mark.
                    self.keep_signal(ControlSignal {
                        seq,
                        ns,
                        node,
                        name,
                        payload,
                        barrier: false,
                        conn_id: None,
                    });
                }
            }
            _ => {}
        }
    }

    fn record_serial(&mut self, node: usize, byte: u8) {
        self.buffers[node].push_console(&[byte]);
    }

    fn record_net(&mut self, event: &NetEvent) {
        self.sim_events.push_net_event(event, &self.node_names);
        if let Some(mon) = &mut self.ltl {
            mon.on_net_event(event);
        }
        if let NetEvent::NodeRestart { node, .. } | NetEvent::NodeReplace { node, .. } = event {
            if let Some(marks) = self.init_marks.get_mut(*node) {
                *marks = falsim_trace::InitMarks::default();
            }
            if let Some(st) = self.statuses.get_mut(*node) {
                *st = None;
            }
        }
        self.net_events.push(event.clone());
    }

    fn record_signal(&mut self, signal: &ControlSignal) {
        if crate::guest_control::is_internal_guest_control_signal(signal) {
            self.pending_guest_control.push(signal.clone());
            return;
        }
        if crate::guest_control::is_guest_fork_signal(signal) {
            self.pending_guest_fork.push_back(signal.clone());
            return;
        }
        let node_name = self
            .node_names
            .get(signal.node)
            .cloned()
            .unwrap_or_else(|| format!("node{}", signal.node));
        self.sim_events.push_signal(
            signal.ns,
            node_name,
            None,
            &signal.name,
            &signal.payload,
        );
        if let Some(mon) = &mut self.ltl {
            mon.on_control_signal(signal.node, &signal.name, &signal.payload, signal.ns);
        }
        self.keep_signal(signal.clone());
    }

    fn keep_signal(&mut self, signal: ControlSignal) {
        if let Some(warmup) = &mut self.warmup
            && crate::explore::matches_warm_signal(&warmup.signal, &signal)
        {
            warmup.matched = true;
        }
        self.signals.push(signal);
    }
}

impl ClusterObserver for SessionRecorder {
    fn trace_event(&mut self, _node: usize, _boot: u32, ns: u64, _event: &Event) {
        self.event_ns = Some(ns);
    }

    fn node_slice_time(&mut self, node: usize, cluster_ns: u64) {
        self.note_slice_time(node, cluster_ns);
    }

    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        self.record_event(node, step, record);
    }

    fn node_serial(&mut self, node: usize, _step: u64, byte: u8) {
        self.record_serial(node, byte);
    }

    fn net_event(&mut self, event: &NetEvent) {
        self.record_net(event);
    }

    fn control_signal(&mut self, signal: &ControlSignal) {
        self.record_signal(signal);
    }

    fn on_quiescent(&mut self, cluster_ns: u64, _state: &QuiescentState) -> bool {
        if let Some(mon) = &mut self.ltl {
            mon.on_quiescent(cluster_ns);
            return mon.monitor().should_stop_fail_fast();
        }
        false
    }

    fn stop(&self) -> bool {
        !self.pending_guest_control.is_empty()
            || (self.explore_compat && !self.pending_guest_fork.is_empty())
            || self.warmup.as_ref().is_some_and(|w| w.matched)
            || self.sim_events.has_ready_waiter()
            || self.should_stop_ltl_fail_fast()
            || self.command_output.as_ref().is_some_and(|command| {
                (command.wait_start && command.start.is_some())
                    || command
                        .pause_at
                        .is_some_and(|at| command.through_step >= at)
                    || (command.wait_exit && self.statuses[0].is_some())
            })
    }

    fn next_wake_ns(&self) -> Option<u64> {
        SessionRecorder::next_wake_ns(self)
    }

    fn on_clock_advance(&mut self, cluster_ns: u64) {
        self.note_clock(cluster_ns);
    }

    fn node_slice_end(&mut self, _node: usize, through_step: u64) {
        if let Some(output) = &mut self.command_output {
            output.through_step = through_step;
        }
    }
}

/// Default virtual-time window of zero userspace/IPv4 progress while nodes are
/// parked on barriers before declaring a quiescent deadlock (2 s virtual time).
const DEFAULT_QUIESCENT_DEADLOCK_NS: u64 = 2_000_000_000;

fn is_meaningful_net_progress(event: &NetEvent) -> bool {
    match event {
        // Linux sends periodic IPv6 MLD / Router Solicitation multicast frames
        // even when every process in the guest is completely idle/deadlocked.
        NetEvent::Tx { dst_mac, .. } => !dst_mac.starts_with("33:33:"),
        NetEvent::Deliver { .. } => false,
        NetEvent::Drop { .. }
        | NetEvent::Duplicate { .. }
        | NetEvent::Partition { .. }
        | NetEvent::Heal { .. }
        | NetEvent::NodeCrash { .. }
        | NetEvent::NodeRestart { .. }
        | NetEvent::NodeReplace { .. }
        | NetEvent::LinkUpdated { .. }
        | NetEvent::Clog { .. }
        | NetEvent::Unclog { .. }
        | NetEvent::NodePause { .. }
        | NetEvent::NodeResume { .. }
        | NetEvent::ClockStep { .. }
        | NetEvent::ClockDrift { .. }
        | NetEvent::NemesisToggled { .. }
        | NetEvent::BuggifyToggled { .. }
        | NetEvent::DiskPowerLoss { .. }
        | NetEvent::DiskStall { .. }
        | NetEvent::DiskUnstall { .. }
        | NetEvent::DiskError { .. } => true,
    }
}

/// Deterministic deadlock detector for cluster and node exit.
struct DeadlockTracker {
    enabled: bool,
    target_nodes: Vec<usize>,
    driver_nodes: Vec<usize>,
    last_progress_ns: u64,
    quiescent_window_ns: u64,
    waiting_desc: String,
    detected: Option<(&'static str, String)>,
}

impl DeadlockTracker {
    fn note_progress(&mut self, cluster_ns: u64) {
        self.last_progress_ns = self.last_progress_ns.max(cluster_ns);
    }

    fn check_quiescent(&mut self, cluster_ns: u64, q: &QuiescentState) -> bool {
        if !self.enabled || self.detected.is_some() || q.has_pending_faults {
            return false;
        }
        let live_targets: Vec<usize> = self
            .target_nodes
            .iter()
            .copied()
            .filter(|i| q.live_nodes.contains(i))
            .collect();

        // Tier 2: every awaited node has exited or crashed with no pending restart.
        if live_targets.is_empty() && !self.target_nodes.is_empty() {
            self.detected = Some((
                "targets_dead",
                format!(
                    "deadlock {}: all awaited nodes have exited or crashed",
                    self.waiting_desc
                ),
            ));
            return true;
        }

        // Tier 3: every live awaited node is currently parked on a barrier.
        if !live_targets.is_empty()
            && live_targets
                .iter()
                .all(|i| q.waiting_barriers.iter().any(|(n, _)| n == i))
        {
            self.detected = Some((
                "barriers_parked",
                format!(
                    "deadlock {}: all live awaited nodes are waiting for control responses",
                    self.waiting_desc
                ),
            ));
            return true;
        }

        // Tier 4: cluster has parked barriers, all live drivers (if any) are
        // parked on barriers, and the remaining service nodes made zero
        // userspace/IPv4 progress for `quiescent_window_ns`.
        if !q.waiting_barriers.is_empty() {
            let live_drivers_parked = self
                .driver_nodes
                .iter()
                .filter(|i| q.live_nodes.contains(i))
                .all(|i| q.waiting_barriers.iter().any(|(n, _)| n == i));
            if live_drivers_parked
                && cluster_ns.saturating_sub(self.last_progress_ns) >= self.quiescent_window_ns
            {
                self.detected = Some((
                    "quiescent_deadlock",
                    format!(
                        "deadlock {}: cluster made zero progress for {}ms virtual time while nodes are parked on barriers",
                        self.waiting_desc,
                        self.quiescent_window_ns / 1_000_000,
                    ),
                ));
                return true;
            }
        }

        false
    }
}

/// Observer wrapper that stops as soon as `target_node` exits, a guest control
/// RPC arrives, a whole-cluster fork arrives, or a deadlock occurs.
struct WaitExitObserver<'a> {
    rec: &'a mut SessionRecorder,
    target_node: Option<usize>,
    deadlock: &'a mut DeadlockTracker,
    capture_signal: bool,
    first_contact: Option<&'a [falsim_vmm::control::ControlNodeMeta]>,
    checkpoint: bool,
    last_ns: u64,
}

impl ClusterObserver for WaitExitObserver<'_> {
    fn trace_event(&mut self, node: usize, boot: u32, ns: u64, event: &Event) {
        self.rec.trace_event(node, boot, ns, event);
    }

    fn node_slice_time(&mut self, node: usize, cluster_ns: u64) {
        self.last_ns = self.last_ns.max(cluster_ns);
        self.rec.note_slice_time(node, cluster_ns);
    }

    fn node_record(&mut self, node: usize, step: u64, record: &[u8]) {
        self.rec.record_event(node, step, record);
        self.deadlock.note_progress(self.last_ns);
    }

    fn node_serial(&mut self, node: usize, _step: u64, byte: u8) {
        self.rec.record_serial(node, byte);
    }

    fn net_event(&mut self, event: &NetEvent) {
        self.rec.record_net(event);
        if is_meaningful_net_progress(event) {
            self.deadlock.note_progress(self.last_ns);
        }
    }

    fn net_tx_frame(&mut self, _: u64, src: usize, frame: &[u8]) {
        // This is only a checkpoint hint. Every frame, including ARP and
        // multicast, still passes through the switch and the input journal.
        if let Some(peers) = self.first_contact
            && self.deadlock.driver_nodes.contains(&src)
            && let Some(dst) = match frame.get(12..14) {
                Some([8, 0]) => frame.get(30..34),
                Some([8, 6]) => frame.get(38..42),
                _ => None,
            }
            && peers.iter().enumerate().any(|(i, p)| {
                i != src
                    && p.ip
                        .parse::<std::net::Ipv4Addr>()
                        .is_ok_and(|ip| ip.octets() == dst)
            })
        {
            self.checkpoint = true;
        }
    }

    fn control_signal(&mut self, signal: &ControlSignal) {
        if self.capture_signal
            && !signal.barrier
            && self.deadlock.driver_nodes.contains(&signal.node)
        {
            self.checkpoint = true;
        }
        self.last_ns = self.last_ns.max(signal.ns);
        self.rec.record_signal(signal);
        self.deadlock.note_progress(signal.ns);
    }

    fn on_quiescent(&mut self, cluster_ns: u64, state: &QuiescentState) -> bool {
        self.last_ns = self.last_ns.max(cluster_ns);
        if let Some(mon) = &mut self.rec.ltl {
            mon.on_quiescent(cluster_ns);
            if mon.monitor().should_stop_fail_fast() {
                return true;
            }
        }
        if !self.rec.pending_guest_control.is_empty() || !self.rec.pending_guest_fork.is_empty() {
            return true;
        }
        if let Some(idx) = self.target_node
            && self.rec.statuses[idx].is_some()
        {
            return true;
        }
        // A parked `/sim/feed` waiter with an armed virtual-time deadline is not
        // deadlocked; let `Cluster::run` jump to `next_wake_ns()`.
        if self.rec.sim_events.next_wake_ns().is_some() {
            return false;
        }
        self.deadlock.check_quiescent(cluster_ns, state)
    }

    fn stop(&self) -> bool {
        self.checkpoint
            || !self.rec.pending_guest_control.is_empty()
            || !self.rec.pending_guest_fork.is_empty()
            || self.rec.sim_events.has_ready_waiter()
            || self.rec.should_stop_ltl_fail_fast()
            || self
                .target_node
                .is_some_and(|idx| self.rec.statuses[idx].is_some())
            || self.deadlock.detected.is_some()
    }

    fn next_wake_ns(&self) -> Option<u64> {
        self.rec.next_wake_ns()
    }

    fn on_clock_advance(&mut self, cluster_ns: u64) {
        self.last_ns = self.last_ns.max(cluster_ns);
        self.rec.note_clock(cluster_ns);
    }
}

/// Branch-specific session metadata captured at a snapshot or checkpoint so
/// rewinding across sibling branches restores the target branch's exact trace
/// records, network log, keyframes, and recorder state instead of truncating
/// whichever branch ran last (#1427).
#[derive(Clone, Debug)]
struct SessionBranchState {
    source_inputs: Vec<Option<falsim_store::Hash>>,
    keyframes: Vec<ClusterKeyframe>,
    callback_keyframe: Option<ClusterKeyframe>,
    node_encoders: Vec<NodeEncoders>,
    node_kf_parents: Vec<Option<u64>>,
    node_kf_boots: Vec<u32>,
    next_kf_ns: u64,
    recorded_faults: Vec<ScheduledFault>,
    node_records: Vec<Vec<(u64, Vec<u8>)>>,
    net_events: Vec<NetEvent>,
    statuses: Vec<Option<i32>>,
    buffers: Vec<NodeBuffers>,
    signals: Vec<ControlSignal>,
    consumed_signals: BTreeSet<u64>,
    pending_guest_fork: std::collections::VecDeque<ControlSignal>,
    guest_reports: Vec<serde_json::Value>,
    sim_events: crate::guest_ltl::SimEventLog,
    guest_ltl: crate::guest_ltl::GuestLtlTracker,
    ltl: Option<falsim_trace::ltl::LiveMonitor>,
    last_stop: ClusterStop,
    cluster_ns: u64,
    cluster_step: u64,
}

/// Saved point-in-time snapshot of an interactive session, supporting
/// multi-branch timeline exploration (`snapshot` -> branch A -> `restore` -> branch B).
#[derive(Clone, Debug)]
struct SessionSnapshot {
    branch: SessionBranchState,
}

/// Fast in-RAM whole-cluster checkpoint for sub-millisecond in-place
/// rewinding and branch reseeding without touching the on-disk page store.
#[derive(Clone, Debug)]
struct SessionCheckpoint {
    id: ClusterCheckpointId,
    branch: SessionBranchState,
}

/// Single authoritative parsed-and-validated saved cluster snapshot shared by
/// [`ClusterSession::start_from_snapshot`] and
/// [`decode_saved_snapshot_file_live_assets`] (`falsim gc`) (#1356, #1357).
struct ValidatedSavedSnapshot {
    manifest: falsim_trace::cluster::ClusterManifest,
    manifest_images: Vec<PathBuf>,
    keyframes: Vec<ClusterKeyframe>,
    node_encoders: Vec<NodeEncoders>,
    node_kf_parents: Vec<Option<u64>>,
    node_kf_boots: Vec<u32>,
    next_kf_ns: u64,
    recorded_faults: Vec<ScheduledFault>,
    node_records: Vec<Vec<(u64, Vec<u8>)>>,
    net_events: Vec<NetEvent>,
    statuses: Vec<Option<i32>>,
    buffers: Vec<NodeBuffers>,
    signals: Vec<ControlSignal>,
    consumed_signals: BTreeSet<u64>,
    guest_reports: Vec<serde_json::Value>,
    pending_guest_fork: Vec<ControlSignal>,
    sim_events: crate::guest_ltl::SimEventLog,
    guest_ltl: crate::guest_ltl::GuestLtlTracker,
}

/// Ready-to-restore saved snapshot.
#[derive(Clone)]
pub(crate) struct DecodedSavedSnapshot {
    images: std::sync::Arc<falsim_vmm::memory::ForkImages>,
    pub(crate) fingerprint: Option<String>,
    pub(crate) manifest: falsim_trace::cluster::ClusterManifest,
    pub(crate) keyframes: Vec<ClusterKeyframe>,
    node_encoders: Vec<NodeEncoders>,
    node_kf_parents: Vec<Option<u64>>,
    node_kf_boots: Vec<u32>,
    next_kf_ns: u64,
    recorded_faults: Vec<ScheduledFault>,
    node_records: Vec<Vec<(u64, Vec<u8>)>>,
    net_events: Vec<NetEvent>,
    statuses: Vec<Option<i32>>,
    buffers: Vec<NodeBuffers>,
    signals: Vec<ControlSignal>,
    consumed_signals: BTreeSet<u64>,
    guest_reports: Vec<serde_json::Value>,
    pending_guest_fork: Vec<ControlSignal>,
    sim_events: crate::guest_ltl::SimEventLog,
    guest_ltl: crate::guest_ltl::GuestLtlTracker,
}

fn check_node_vec_len(field: &str, actual: usize, expected: usize) -> Result<()> {
    if actual != expected {
        bail!(
            "saved cluster snapshot `{field}` has {actual} entries, manifest has {expected} nodes"
        );
    }
    Ok(())
}

struct RawSavedSnapshot {
    manifest_json: String,
    keyframes: Vec<ClusterKeyframe>,
    node_encoders: Vec<NodeEncoders>,
    node_kf_parents: Vec<Option<u64>>,
    node_kf_boots: Vec<u32>,
    next_kf_ns: u64,
    recorded_faults_json: String,
    node_records: Vec<Vec<(u64, Vec<u8>)>>,
    net_events_json: String,
    statuses: Vec<Option<i32>>,
    buffers: Vec<NodeBuffers>,
    signals: Vec<ControlSignal>,
    consumed_signals: BTreeSet<u64>,
    guest_reports_json: Option<String>,
    pending_guest_fork: Vec<ControlSignal>,
    guest_feed: SavedGuestFeed,
}

fn validate_saved_snapshot_fields(raw: RawSavedSnapshot) -> Result<ValidatedSavedSnapshot> {
    let manifest: falsim_trace::cluster::ClusterManifest =
        crate::cluster::parse_cluster_manifest(raw.manifest_json.as_bytes())
            .context("decoding cluster manifest from saved snapshot")?;
    let manifest_images = crate::cluster::validate_manifest_and_collect_images(&manifest)
        .context("validating cluster manifest from saved snapshot")?;
    let recorded_faults: Vec<ScheduledFault> = serde_json::from_str(&raw.recorded_faults_json)
        .context("decoding recorded faults from saved snapshot")?;
    for f in &recorded_faults {
        if let FaultKind::ApplyBranch { branch } = &f.kind {
            branch
                .validate_no_nested_apply_branch()
                .map_err(|msg| anyhow::anyhow!("saved cluster snapshot recorded_faults: {msg}"))?;
        }
    }
    let net_events: Vec<NetEvent> = serde_json::from_str(&raw.net_events_json)
        .context("decoding network events from saved snapshot")?;

    let node_count = manifest.nodes.len();
    if raw.keyframes.is_empty() {
        bail!("saved cluster snapshot contains no keyframes");
    }
    for (idx, kf) in raw.keyframes.iter().enumerate() {
        if kf.nodes.len() != node_count {
            bail!(
                "saved cluster snapshot keyframe {idx} has {} nodes, manifest has {node_count}",
                kf.nodes.len()
            );
        }
        crate::cluster::validate_keyframe(kf)?;
    }
    crate::cluster::validate_cluster_keyframe_ram(&raw.keyframes, &manifest)?;

    check_node_vec_len("node_encoders", raw.node_encoders.len(), node_count)?;
    check_node_vec_len("node_kf_parents", raw.node_kf_parents.len(), node_count)?;
    check_node_vec_len("node_kf_boots", raw.node_kf_boots.len(), node_count)?;
    check_node_vec_len("node_records", raw.node_records.len(), node_count)?;
    check_node_vec_len("statuses", raw.statuses.len(), node_count)?;
    check_node_vec_len("buffers", raw.buffers.len(), node_count)?;
    let guest_reports: Vec<serde_json::Value> = match raw.guest_reports_json.as_deref() {
        Some(json) => {
            serde_json::from_str(json).context("decoding guest_reports from saved snapshot")?
        }
        None => Vec::new(),
    };
    for sig in &raw.pending_guest_fork {
        if sig.node >= node_count {
            bail!(
                "saved cluster snapshot pending_guest_fork references node {}, manifest has {node_count}",
                sig.node
            );
        }
    }

    raw.guest_feed
        .sim_events
        .validate(node_count)
        .and_then(|()| {
            raw.guest_feed
                .guest_ltl
                .validate(node_count, &raw.guest_feed.sim_events)
        })
        .map_err(|e| anyhow::anyhow!("saved cluster snapshot guest feed: {e}"))?;

    Ok(ValidatedSavedSnapshot {
        manifest,
        manifest_images,
        keyframes: raw.keyframes,
        node_encoders: raw.node_encoders,
        node_kf_parents: raw.node_kf_parents,
        node_kf_boots: raw.node_kf_boots,
        next_kf_ns: raw.next_kf_ns,
        recorded_faults,
        node_records: raw.node_records,
        net_events,
        statuses: raw.statuses,
        buffers: raw.buffers,
        signals: raw.signals,
        consumed_signals: raw.consumed_signals,
        guest_reports,
        pending_guest_fork: raw.pending_guest_fork,
        sim_events: raw.guest_feed.sim_events,
        guest_ltl: raw.guest_feed.guest_ltl,
    })
}

/// Session-level state stored in the `snapshots` table (`kind = 'saved_snapshot'`)
/// of an exported cluster snapshot or shared fork-tree SQLite database.
///
/// The cluster manifest, keyframes, network events, and per-node traces live
/// in the `session`, `snapshots`, `net_event_chunks`, and `node_trace_chunks`
/// tables; all referenced 4 KiB guest RAM and disk pages live in the local
/// `chunks/` store.
#[derive(serde::Serialize, serde::Deserialize)]
struct SavedSessionState {
    manifest_json: Option<String>,
    node_encoders: Vec<NodeEncoders>,
    node_kf_parents: Vec<Option<u64>>,
    node_kf_boots: Vec<u32>,
    next_kf_ns: u64,
    recorded_faults_json: String,
    statuses: Vec<Option<i32>>,
    buffers: Vec<NodeBuffers>,
    signals: Vec<ControlSignal>,
    consumed_signals: BTreeSet<u64>,
    guest_reports_json: String,
    pending_guest_fork: Vec<ControlSignal>,
    sim_events_json: String,
    guest_ltl_json: String,
}

/// Event feed and guest monitor registrations, so a restored guest keeps its
/// feed cursor, parked `/sim/feed` request and liveness check.
#[derive(Default)]
struct SavedGuestFeed {
    sim_events: crate::guest_ltl::SimEventLog,
    guest_ltl: crate::guest_ltl::GuestLtlTracker,
}

fn encode_session_state(state: &SavedSessionState) -> Result<Vec<u8>> {
    Ok(bincode::serialize(state)?)
}

fn decode_session_state(payload: &[u8]) -> Result<(SavedSessionState, SavedGuestFeed)> {
    let state: SavedSessionState = crate::cluster::bincode_deserialize_exact(payload)?;
    let feed = SavedGuestFeed {
        sim_events: serde_json::from_str(&state.sim_events_json)
            .context("decoding saved event feed")?,
        guest_ltl: serde_json::from_str(&state.guest_ltl_json)
            .context("decoding saved guest monitors")?,
    };
    Ok((state, feed))
}

/// In-process properties are Rust closures, so a file cannot carry them.
fn ensure_no_host_ltl(branch: &SessionBranchState) -> Result<()> {
    if branch.ltl.is_some() {
        bail!(
            "cannot save a snapshot while in-process LTL properties are attached; use a guest monitor or an in-memory checkpoint"
        );
    }
    Ok(())
}

fn parse_and_validate_saved_snapshot_sqlite(
    path: &Path,
    verify_chunks: bool,
) -> Result<(ValidatedSavedSnapshot, Vec<[u8; 32]>, Vec<PathBuf>)> {
    let mut db = SessionDb::open_readonly(path)
        .with_context(|| format!("opening saved cluster snapshot {}", path.display()))?;
    let saved_row = db
        .load_latest_snapshot_by_kind(SNAPSHOT_KIND_SAVED)?
        .with_context(|| {
            format!(
                "saved cluster snapshot {} contains no saved_snapshot entry",
                path.display()
            )
        })?;
    let (state, guest_feed) = decode_session_state(&saved_row.payload)
        .with_context(|| {
            format!(
                "decoding saved session state from snapshot {}",
                path.display()
            )
        })?;
    let manifest_json = match state.manifest_json {
        Some(json) => json,
        None => {
            let manifest = db.read_cluster_manifest().with_context(|| {
                format!(
                    "reading cluster manifest from saved snapshot {}",
                    path.display()
                )
            })?;
            serde_json::to_string(&manifest)?
        }
    };
    let manifest_parsed = crate::cluster::parse_cluster_manifest(manifest_json.as_bytes())
        .with_context(|| {
            format!(
                "decoding cluster manifest from saved snapshot {}",
                path.display()
            )
        })?;
    let kf_rows = db.load_snapshots_by_kind(SNAPSHOT_KIND_KEYFRAME, None)?;
    let mut keyframes = Vec::with_capacity(kf_rows.len());
    for row in &kf_rows {
        keyframes.push(decode_keyframe(&row.payload).with_context(|| {
            format!(
                "decoding keyframe step {} from saved snapshot {}",
                row.cluster_step,
                path.display()
            )
        })?);
    }
    let net_events = db.load_net_events(SNAPSHOT_STREAM_RUN_ID)?;
    let net_events_json = serde_json::to_string(&net_events)?;
    let mut node_records = Vec::with_capacity(manifest_parsed.nodes.len());
    for idx in 0..manifest_parsed.nodes.len() {
        node_records.push(db.load_node_trace(SNAPSHOT_STREAM_RUN_ID, idx)?);
    }

    let raw = RawSavedSnapshot {
        manifest_json,
        keyframes,
        node_encoders: state.node_encoders,
        node_kf_parents: state.node_kf_parents,
        node_kf_boots: state.node_kf_boots,
        next_kf_ns: state.next_kf_ns,
        recorded_faults_json: state.recorded_faults_json,
        node_records,
        net_events_json,
        statuses: state.statuses,
        buffers: state.buffers,
        signals: state.signals,
        consumed_signals: state.consumed_signals,
        guest_reports_json: Some(state.guest_reports_json),
        pending_guest_fork: state.pending_guest_fork,
        guest_feed,
    };
    let validated = validate_saved_snapshot_fields(raw)?;
    crate::cluster::visit_sources(path, &validated.manifest, &validated.keyframes, None)?;

    let mut page_hashes = Vec::new();
    let mut images = validated.manifest_images.clone();
    for ckf in &validated.keyframes {
        crate::cluster::collect_keyframe_live_assets(ckf, &mut page_hashes, &mut images)?;
    }
    if verify_chunks {
        verify_pages_present_in_chunks_dir(&page_hashes, &snapshot_chunks_dir(path)).with_context(
            || {
                format!(
                    "verifying local chunks for saved cluster snapshot {}",
                    path.display()
                )
            },
        )?;
    }
    Ok((validated, page_hashes, images))
}

/// Loads and validates a pre-fork snapshot by `snap_id` from a shared
/// fork-tree database (`tree_dir/falsim.sqlite`), ready to fan out to parallel
/// branches sharing `tree_dir/chunks/`.
pub(crate) fn decode_tree_snapshot(tree_dir: &Path, snap_id: i64) -> Result<DecodedSavedSnapshot> {
    let db_path = cluster_db_path(tree_dir);
    let mut db = SessionDb::open_readwrite(&db_path)
        .with_context(|| format!("opening fork-tree database {}", db_path.display()))?;
    read_tree_snapshot(&mut db, snap_id, SNAPSHOT_KIND_SAVED)
}

/// Mark only failures decoding saved state in memory. Storage, stream reads
/// and boot errors must propagate even when a caller requested a cache hit.
#[derive(Clone, Copy, Debug)]
struct SnapshotPayload(i64);

impl std::fmt::Display for SnapshotPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "decoding saved snapshot snap_id={}", self.0)
    }
}

/// An unusable cache reference is a miss. The next successful save replaces
/// it atomically. Other readers may still need the original snapshot.
pub(crate) fn decode_cached_tree_snapshot(
    db: &mut SessionDb,
    snap_id: i64,
) -> Result<Option<DecodedSavedSnapshot>> {
    decode_cached_kind(db, snap_id, SNAPSHOT_KIND_SAVED)
}

fn decode_cached_kind(
    db: &mut SessionDb,
    snap_id: i64,
    kind: &str,
) -> Result<Option<DecodedSavedSnapshot>> {
    match read_tree_snapshot(db, snap_id, kind) {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(err) if err.is::<SnapshotPayload>() => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) fn read_tree_snapshot(
    db: &mut SessionDb,
    snap_id: i64,
    kind: &str,
) -> Result<DecodedSavedSnapshot> {
    let payload = SnapshotPayload(snap_id);
    let saved_row = db
        .load_snapshot_by_id(snap_id)?
        .with_context(|| {
            format!(
                "fork-tree database {} has no snapshot snap_id={snap_id}",
                db.path().display()
            )
        })
        .context(payload)?;
    if saved_row.kind != kind {
        return Err(anyhow::anyhow!(
            "fork-tree snapshot snap_id={snap_id} has kind {:?}, expected {kind:?}",
            saved_row.kind
        ))
        .context(payload);
    }
    let (state, guest_feed) = decode_session_state(&saved_row.payload).context(payload)?;
    let manifest_json = match state.manifest_json {
        Some(json) => json,
        None => serde_json::to_string(&db.read_cluster_manifest()?)?,
    };
    let manifest_parsed =
        crate::cluster::parse_cluster_manifest(manifest_json.as_bytes()).context(payload)?;
    let stream_id = snap_stream_id(snap_id);
    let kf_rows = db.load_snapshots_by_kind(SNAPSHOT_KIND_KEYFRAME, Some(&stream_id))?;
    let mut keyframes = Vec::with_capacity(kf_rows.len());
    for row in &kf_rows {
        keyframes.push(decode_keyframe(&row.payload).context(payload)?);
    }
    let net_events = db.load_net_events(&stream_id)?;
    let net_events_json = serde_json::to_string(&net_events)?;
    let mut node_records = Vec::with_capacity(manifest_parsed.nodes.len());
    for idx in 0..manifest_parsed.nodes.len() {
        node_records.push(db.load_node_trace(&stream_id, idx)?);
    }
    // A missing fork frame can leave a structurally valid earlier checkpoint
    // without the pending barrier that the child must release.
    if keyframes.last().is_none_or(|frame| {
        frame.cluster_step != saved_row.cluster_step || frame.cluster_ns != saved_row.cluster_ns
    }) {
        return Err(anyhow::anyhow!(
            "snapshot does not end at its saved coordinates"
        ))
        .context(payload);
    }
    let digest = startup::digest(
        &saved_row.payload,
        kf_rows
            .iter()
            .map(|row| (row.cluster_ns, row.cluster_step, row.payload.as_slice())),
        &net_events,
        &node_records,
    );
    if kind == SNAPSHOT_KIND_STARTUP && saved_row.label.as_ref() != Some(&digest) {
        return Err(anyhow::anyhow!("damaged startup snapshot")).context(payload);
    }
    let raw = RawSavedSnapshot {
        manifest_json,
        keyframes,
        node_encoders: state.node_encoders,
        node_kf_parents: state.node_kf_parents,
        node_kf_boots: state.node_kf_boots,
        next_kf_ns: state.next_kf_ns,
        recorded_faults_json: state.recorded_faults_json,
        node_records,
        net_events_json,
        statuses: state.statuses,
        buffers: state.buffers,
        signals: state.signals,
        consumed_signals: state.consumed_signals,
        guest_reports_json: Some(state.guest_reports_json),
        pending_guest_fork: state.pending_guest_fork,
        guest_feed,
    };
    let validated = validate_saved_snapshot_fields(raw).context(payload)?;
    crate::cluster::check_source_roots(db.path(), &validated.manifest, &validated.keyframes)
        .context(payload)?;
    let mut keyframes = validated.keyframes;
    for ckf in &mut keyframes {
        crate::cluster::hydrate_node_monitor_idle(ckf);
    }
    Ok(DecodedSavedSnapshot {
        images: Default::default(),
        fingerprint: Some(digest),
        manifest: validated.manifest,
        keyframes,
        node_encoders: validated.node_encoders,
        node_kf_parents: validated.node_kf_parents,
        node_kf_boots: validated.node_kf_boots,
        next_kf_ns: validated.next_kf_ns,
        recorded_faults: validated.recorded_faults,
        node_records: validated.node_records,
        net_events: validated.net_events,
        statuses: validated.statuses,
        buffers: validated.buffers,
        signals: validated.signals,
        consumed_signals: validated.consumed_signals,
        guest_reports: validated.guest_reports,
        pending_guest_fork: validated.pending_guest_fork,
        sim_events: validated.sim_events,
        guest_ltl: validated.guest_ltl,
    })
}

fn decode_saved_snapshot_sqlite(path: &Path) -> Result<(DecodedSavedSnapshot, Option<Store>)> {
    // Hot restore path skips the redundant per-hash pre-scan because
    // `Cluster::restore` loads every required page and fails closed if missing.
    let (validated, page_hashes, _images) = parse_and_validate_saved_snapshot_sqlite(path, false)?;
    let mut keyframes = validated.keyframes;
    for ckf in &mut keyframes {
        crate::cluster::hydrate_node_monitor_idle(ckf);
    }
    let has_non_zero_pages = page_hashes.iter().any(|h| *h != falsim_store::ZERO_PAGE);
    let chunks_dir = snapshot_chunks_dir(path);
    let ancestor_store = if has_non_zero_pages || chunks_dir.is_dir() {
        if has_non_zero_pages && !chunks_dir.is_dir() {
            bail!(
                "missing local chunks directory {} for saved snapshot {}",
                chunks_dir.display(),
                path.display()
            );
        }
        Some(Store::inspect(&chunks_dir).with_context(|| {
            format!(
                "opening saved snapshot local chunks store {}",
                chunks_dir.display()
            )
        })?)
    } else {
        None
    };
    Ok((
        DecodedSavedSnapshot {
            images: Default::default(),
            fingerprint: None,
            manifest: validated.manifest,
            keyframes,
            node_encoders: validated.node_encoders,
            node_kf_parents: validated.node_kf_parents,
            node_kf_boots: validated.node_kf_boots,
            next_kf_ns: validated.next_kf_ns,
            recorded_faults: validated.recorded_faults,
            node_records: validated.node_records,
            net_events: validated.net_events,
            statuses: validated.statuses,
            buffers: validated.buffers,
            signals: validated.signals,
            consumed_signals: validated.consumed_signals,
            guest_reports: validated.guest_reports,
            pending_guest_fork: validated.pending_guest_fork,
            sim_events: validated.sim_events,
            guest_ltl: validated.guest_ltl,
        },
        ancestor_store,
    ))
}

/// Validates a saved SQLite cluster snapshot file and its sibling `.chunks/`
/// store, returning referenced image paths (`spec.image` + `disk_image` +
/// `disk.base_image`) so `falsim gc` pins used images and fails closed on
/// corrupt, truncated, or unsupported snapshots. Page hashes are scoped to the
/// snapshot's sibling `.chunks/` directory rather than `home.store()`.
pub(crate) fn decode_saved_snapshot_file_live_assets(
    path: &Path,
) -> Result<(Vec<[u8; 32]>, Vec<PathBuf>)> {
    let (_validated, _page_hashes, images) = parse_and_validate_saved_snapshot_sqlite(path, true)?;
    Ok((Vec::new(), images))
}

/// Per-node live snapshot returned by `status` / `advance`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct NodeStatus {
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dc: Option<String>,
    pub step: u64,
    pub local_ns: u64,
    pub boot_count: u32,
    pub incarnation: u32,
    pub crashed: bool,
    pub paused: bool,
    pub exited: bool,
    pub exit_code: Option<i32>,
}

/// One guest connection currently parked on `http://falsim/barrier/<name>`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ParkedBarrier {
    pub node: String,
    pub name: String,
}

/// Per-node state summary included in [`DeadlockInfo`].
#[derive(Clone, Debug, serde::Serialize)]
pub struct DeadlockNodeState {
    pub name: String,
    pub state: String,
}

/// Structured deadlock diagnostic returned when `wait_exit`
/// detects that the awaited condition can never be satisfied.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DeadlockInfo {
    pub kind: String,
    pub message: String,
    pub cluster_ns: u64,
    pub cluster_step: u64,
    pub waiting_barriers: Vec<ParkedBarrier>,
    pub unconsumed_signals: Vec<SessionSignal>,
    pub node_states: Vec<DeadlockNodeState>,
}

/// Overall live cluster status.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ClusterStatus {
    pub id: String,
    pub name: String,
    pub seed: u64,
    pub schedule: u64,
    pub cluster_ns: u64,
    pub cluster_step: u64,
    pub nemesis_enabled: bool,
    pub buggify_enabled: bool,
    pub stats: NetStats,
    pub active_partitions: Vec<(String, String)>,
    pub waiting_barriers: Vec<ParkedBarrier>,
    pub probes: BTreeMap<String, u64>,
    pub nodes: Vec<NodeStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failure_reasons: Vec<String>,
}

/// Result of `ClusterSession::advance`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct AdvanceResult {
    pub cluster_ns: u64,
    pub cluster_step: u64,
    pub stop: String,
    pub nodes: Vec<NodeStatus>,
}

/// One guest signal/barrier event surfaced with its resolved node name.
#[derive(Clone, Debug, serde::Serialize)]
pub struct SessionSignal {
    pub seq: u64,
    pub ns: u64,
    pub node: String,
    pub name: String,
    pub payload: String,
    pub barrier: bool,
    pub conn_id: Option<u64>,
}

/// Result of `ClusterSession::wait_exit`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct WaitExitResult {
    pub exited: bool,
    pub exit_code: Option<i32>,
    pub cluster_ns: u64,
    pub cluster_step: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadlock: Option<DeadlockInfo>,
}

/// Outcome of [`ClusterSession::wait_exit_or_fork_until`]: either the cluster exited
/// (or stopped/timed out) or a guest invoked `POST http://falsim/fork`.
pub(crate) enum WaitExitOrFork {
    Exited(WaitExitResult),
    Fork(ControlSignal),
}

/// Result of `ClusterSession::screenshot`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ScreenshotResult {
    pub path: String,
    pub width: u32,
    pub height: u32,
    pub cluster_ns: u64,
    pub cluster_step: u64,
    pub non_blank: bool,
}

/// Result of `ClusterSession::cat`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct CatResult {
    pub found: bool,
    pub content: Option<String>,
    pub content_base64: Option<String>,
    pub error: Option<String>,
}

/// One directory entry returned by `ClusterSession::files`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FileEntry {
    pub path: String,
    pub kind: String,
    pub mode: u32,
    pub size: u64,
    pub target: Option<String>,
}

/// Result of `ClusterSession::files`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FilesResult {
    pub found: bool,
    pub entries: Vec<FileEntry>,
    pub error: Option<String>,
}

/// Interactive multi-node deterministic simulation session.
pub struct ClusterSession {
    home: Home,
    prepared: PreparedCluster,
    cluster: Cluster,
    /// All pages, recordings, and fork handles belong to this entry point.
    tree_dir: PathBuf,
    _tree_lease: Option<LockFile>,
    parent_snap_id: Option<i64>,
    store: Option<Store>,
    keyframes_mode: Keyframes,
    started: Instant,
    node_names: Vec<String>,
    name_to_idx: HashMap<String, usize>,
    recorder: SessionRecorder,
    recorded_faults: Vec<ScheduledFault>,
    keyframes: Vec<ClusterKeyframe>,
    /// Standalone compacted keyframe holding the live VMs' dirty-page base
    /// when a disposable `sim.fork(callback)` advanced past `self.keyframes`.
    callback_keyframe: Option<ClusterKeyframe>,
    node_kf_parents: Vec<Option<u64>>,
    node_kf_boots: Vec<u32>,
    next_kf_ns: u64,
    snapshots: HashMap<String, SessionSnapshot>,
    next_snap_id: u64,
    checkpoints: HashMap<String, SessionCheckpoint>,
    next_cp_id: u64,
    last_stop: ClusterStop,
    finished: bool,
    suppress_result_file: bool,
    startup: Option<startup::Startup>,
    warm_cuts: Vec<(String, SessionCheckpoint)>,
    force_record: bool,
    last_recorded: bool,
    guest_inspected_mounted_sources: bool,
}

impl std::fmt::Debug for ClusterSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterSession")
            .field("name", &self.prepared.manifest.name)
            .field("cluster_ns", &self.cluster.cluster_ns())
            .field("cluster_step", &self.cluster.cluster_step())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

pub(crate) fn branch_sources(config: &mut falsim_vmm::cluster::ClusterConfig) -> Result<()> {
    for node in &mut config.nodes {
        if let Some(source) = &mut node.config.sources {
            source.start_branch()?;
        }
    }
    Ok(())
}

impl ClusterSession {
    /// Boots a new interactive multi-node cluster from `spec_file` and `opts`.
    pub fn start(
        home: Home,
        guest: &Guest,
        spec_file: &ClusterSpecFile,
        spec_dir: &Path,
        opts: &ClusterRunOptions,
    ) -> Result<ClusterSession> {
        let spec_source = serde_json::to_string(spec_file)?;
        let prepared = prepare_cluster(&home, guest, spec_file, spec_dir, &spec_source, opts)?;
        Self::start_prepared(home, prepared, opts.keyframes, opts.echo)
    }

    /// Boots a new interactive multi-node cluster directly from an already
    /// prepared [`PreparedCluster`].
    pub fn start_prepared(
        home: Home,
        prepared: PreparedCluster,
        keyframes_mode: Keyframes,
        echo: bool,
    ) -> Result<ClusterSession> {
        // Always enable KVM dirty logging in interactive sessions so `snapshot()`
        // and periodic keyframes work seamlessly on demand.
        Self::start_prepared_with_dirty_log(home, prepared, keyframes_mode, echo, DirtyLog::On)
    }

    pub(crate) fn start_prepared_with_dirty_log(
        home: Home,
        mut prepared: PreparedCluster,
        keyframes_mode: Keyframes,
        echo: bool,
        dirty_log: DirtyLog,
    ) -> Result<ClusterSession> {
        branch_sources(&mut prepared.cluster_config)?;
        let cluster = Cluster::boot(prepared.cluster_config.clone(), dirty_log)?;
        Self::from_cluster(home, prepared, keyframes_mode, echo, cluster)
    }

    /// Switches a fast-booting session from `DirtyLog::Off` + `Keyframes::Skip`
    /// to `DirtyLog::On` + `Keyframes::Take` and captures a full keyframe at the
    /// current boundary.
    pub(crate) fn enable_dirty_log_and_keyframes(&mut self) -> Result<()> {
        self.cluster.enable_dirty_log()?;
        if self.store.is_none() {
            let chunks = cluster_chunks_dir(&self.tree_dir);
            self.store = Some(Store::open(&chunks)?);
        }
        self.keyframes_mode = Keyframes::Take;
        self.capture_keyframe_now()?;
        self.next_kf_ns = self
            .cluster
            .cluster_ns()
            .saturating_add(CLUSTER_KEYFRAME_INTERVAL_NS);
        Ok(())
    }

    fn from_cluster(
        home: Home,
        prepared: PreparedCluster,
        keyframes_mode: Keyframes,
        echo: bool,
        cluster: Cluster,
    ) -> Result<Self> {
        let node_names: Vec<String> = prepared
            .manifest
            .nodes
            .iter()
            .map(|n| n.name.clone())
            .collect();
        let name_to_idx: HashMap<String, usize> = node_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), i))
            .collect();
        let n_count = node_names.len();

        let (tree_dir, lease) = recording_store(&home, &prepared)?;
        let chunks = cluster_chunks_dir(&tree_dir);
        let store = if keyframes_mode == Keyframes::Take {
            Some(Store::open(&chunks)?)
        } else {
            None
        };

        let recorder = SessionRecorder::new(node_names.clone(), echo);

        Ok(ClusterSession {
            home,
            prepared,
            cluster,
            tree_dir,
            _tree_lease: lease,
            parent_snap_id: None,
            store,
            keyframes_mode,
            started: Instant::now(),
            node_names,
            name_to_idx,
            recorder,
            recorded_faults: Vec::new(),
            keyframes: Vec::new(),
            callback_keyframe: None,
            node_kf_parents: vec![None; n_count],
            node_kf_boots: vec![1; n_count],
            next_kf_ns: CLUSTER_KEYFRAME_INTERVAL_NS,
            snapshots: HashMap::new(),
            next_snap_id: 1,
            checkpoints: HashMap::new(),
            next_cp_id: 1,
            last_stop: ClusterStop::Paused,
            finished: false,
            suppress_result_file: false,
            startup: None,
            warm_cuts: Vec::new(),
            force_record: false,
            last_recorded: false,
            guest_inspected_mounted_sources: false,
        })
    }

    /// Attaches native Rust streaming LTL properties to this live session.
    ///
    /// In-flight obligations are cloned across [`ClusterSession::checkpoint`],
    /// [`ClusterSession::rewind`], [`ClusterSession::snapshot`], and
    /// [`ClusterSession::restore`], and finalized into
    /// [`falsim_trace::cluster::ClusterRunOutcome::ltl_results`] when the
    /// session finishes.
    pub fn set_ltl_properties(&mut self, properties: Vec<falsim_trace::ltl::LtlProperty>) {
        self.recorder.set_ltl(properties);
    }

    fn layered_pages(&self) -> LayeredPages<'_> {
        LayeredPages {
            local: self.store.as_ref(),
            ancestor: None,
        }
    }

    /// Current cluster virtual clock in nanoseconds.
    pub(crate) fn cluster_ns(&self) -> u64 {
        self.cluster.cluster_ns()
    }

    /// Current deterministic coordinator step counter.
    pub(crate) fn cluster_step(&self) -> u64 {
        self.cluster.cluster_step()
    }

    /// Stop reason from the most recent `advance`/`wait_*` call.
    pub(crate) fn last_stop(&self) -> ClusterStop {
        self.last_stop
    }

    pub(crate) fn set_last_stop(&mut self, stop: ClusterStop) {
        self.last_stop = stop;
    }

    /// Returns `true` when the cluster's `stop_when` exit condition has been met.
    pub(crate) fn is_completed(&self) -> bool {
        self.cluster.stop_condition_met()
    }

    /// Applies a fresh [`BranchConfig`] to the live cluster in place without
    /// rewinding, matching `WarmCluster::run`'s multi-step lineage replay, and
    /// records a step-pinned [`FaultKind::ApplyBranch`] so standalone replay
    /// and keyframe seeking reproduce the exact branched execution.
    pub fn branch_in_place(&mut self, branch: &BranchConfig) -> Result<()> {
        let fault = ScheduledFault {
            at_ns: self.cluster.cluster_ns(),
            at_step: Some(self.cluster.cluster_step()),
            kind: FaultKind::ApplyBranch {
                branch: Box::new(branch.clone()),
            },
        };
        self.cluster
            .branch_in_place_observed(branch, &mut self.recorder)?;
        self.recorded_faults.push(fault);
        Ok(())
    }

    /// Starts a new independent interactive cluster session directly from a
    /// saved SQLite snapshot produced by [`ClusterSession::save_snapshot`].
    ///
    /// Copies the referenced compressed frames into the project store. Future
    /// restores and forks can then run independently of the exported file.
    pub fn start_from_snapshot(
        home: Home,
        path: &Path,
        name_override: Option<String>,
        keyframes_mode: Keyframes,
        echo: bool,
    ) -> Result<ClusterSession> {
        let (saved, ancestor_store) = decode_saved_snapshot_sqlite(path)?;
        let mut manifest = saved.manifest;
        let recorded_faults = saved.recorded_faults;
        let net_events = saved.net_events;
        if let Some(name) = name_override {
            manifest.name = name;
        }
        if manifest.nodes.iter().any(|n| n.spec.job.sources.is_some()) {
            let db = cluster_db_path(&recording_dir(&home)?);
            SessionDb::create(&db, "fork_tree")?;
            crate::cluster::visit_sources(path, &manifest, &saved.keyframes, Some(&db))?;
        }
        let mut cluster_config = config_from_manifest(&home, &manifest)?;
        branch_sources(&mut cluster_config)?;
        let pages = LayeredPages {
            local: None,
            ancestor: ancestor_store.as_ref(),
        };
        let mut cluster = Cluster::restore(
            cluster_config.clone(),
            &saved.keyframes,
            &pages,
            &saved.node_records,
            DirtyLog::On,
        )?;
        cluster.set_node_encoders(&saved.node_encoders);
        // Register the opened snapshot path as a GC root only after manifest
        // decoding and Cluster::restore succeed so rejected snapshots never
        // leave a stale root marker blocking future GC runs (#1014, #1070).
        let _ = register_snapshot_root(&home, path, true)?;

        let node_names: Vec<String> = manifest.nodes.iter().map(|n| n.name.clone()).collect();
        let name_to_idx: HashMap<String, usize> = node_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), i))
            .collect();
        let init_marks = SessionRecorder::rebuild_init_marks(&saved.node_records);
        let node_slice_ns = vec![cluster.cluster_ns(); node_names.len()];
        let next_mark_signal_seq = next_mark_signal_seq(&saved.signals);
        let recorder = SessionRecorder {
            node_names: node_names.clone(),
            node_records: saved.node_records,
            net_events,
            statuses: saved.statuses,
            init_marks,
            node_slice_ns,
            buffers: saved.buffers,
            signals: saved.signals,
            consumed_signals: saved.consumed_signals,
            next_mark_signal_seq,
            pending_guest_control: Vec::new(),
            pending_guest_fork: saved.pending_guest_fork.into_iter().collect(),
            explore_compat: false,
            interventions: None,
            audit_plan: Vec::new(),
            audits: Default::default(),
            alternatives: Default::default(),
            guest_reports: saved.guest_reports,
            warmup: None,
            command_output: None,
            line_echo: None,
            pending_echo: None,
            echo,
            event_ns: None,
            sim_events: saved.sim_events,
            guest_ltl: saved.guest_ltl.clone_for_branch(),
            ltl: None,
        };
        let prepared = PreparedCluster {
            id: manifest.id.clone(),
            manifest,
            cluster_config,
        };
        let (tree_dir, lease) = recording_store(&home, &prepared)?;
        let chunks = cluster_chunks_dir(&tree_dir);
        {
            let mut hashes = Vec::new();
            let mut images = Vec::new();
            for kf in &saved.keyframes {
                crate::cluster::collect_keyframe_live_assets(kf, &mut hashes, &mut images)?;
            }
            export_pages_to_chunks_dir(&hashes, &pages, &chunks)?;
        }
        let store = Some(Store::open(&chunks)?);

        Ok(ClusterSession {
            home,
            prepared,
            cluster,
            tree_dir,
            _tree_lease: lease,
            parent_snap_id: None,
            store,
            keyframes_mode,
            started: Instant::now(),
            node_names,
            name_to_idx,
            recorder,
            recorded_faults,
            keyframes: saved.keyframes,
            callback_keyframe: None,
            node_kf_parents: saved.node_kf_parents,
            node_kf_boots: saved.node_kf_boots,
            next_kf_ns: saved.next_kf_ns,
            snapshots: HashMap::new(),
            next_snap_id: 1,
            checkpoints: HashMap::new(),
            next_cp_id: 1,
            last_stop: ClusterStop::Paused,
            finished: false,
            suppress_result_file: false,
            startup: None,
            warm_cuts: Vec::new(),
            force_record: false,
            last_recorded: false,
            guest_inspected_mounted_sources: false,
        })
    }

    /// Starts a child branch session inside a shared fork tree directory
    /// (`tree_dir/falsim.sqlite` + `tree_dir/chunks/`). Restores directly from
    /// the pre-decoded snapshot and shares `tree_dir/chunks/` with the parent
    /// and sibling branches so zero pre-fork pages are copied on startup or finish.
    pub(crate) fn start_from_tree_snapshot(
        home: Home,
        tree_dir: PathBuf,
        snap_id: Option<i64>,
        decoded: &DecodedSavedSnapshot,
        name_override: Option<String>,
        keyframes_mode: Keyframes,
        echo: bool,
    ) -> Result<ClusterSession> {
        let lease = entry_lease(&home, &tree_dir)?;
        let saved = decoded.clone();
        let mut manifest = saved.manifest;
        let recorded_faults = saved.recorded_faults;
        let net_events = saved.net_events;
        if let Some(name) = name_override {
            manifest.name = name;
        }
        let mut cluster_config =
            crate::cluster::config_from_recording(&home, &manifest, &tree_dir)?;
        branch_sources(&mut cluster_config)?;
        let chunks_dir = cluster_chunks_dir(&tree_dir);
        let store = Store::open(&chunks_dir).with_context(|| {
            format!(
                "opening shared fork-tree chunks store {}",
                chunks_dir.display()
            )
        })?;
        let pages = LayeredPages {
            local: Some(&store),
            ancestor: None,
        };
        let pages = falsim_vmm::memory::ForkPages {
            pages: &pages,
            images: &decoded.images,
        };
        let mut cluster = Cluster::restore(
            cluster_config.clone(),
            &saved.keyframes,
            &pages,
            &saved.node_records,
            DirtyLog::On,
        )?;
        cluster.set_node_encoders(&saved.node_encoders);

        let node_names: Vec<String> = manifest.nodes.iter().map(|n| n.name.clone()).collect();
        let name_to_idx: HashMap<String, usize> = node_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), i))
            .collect();
        let init_marks = SessionRecorder::rebuild_init_marks(&saved.node_records);
        let node_slice_ns = vec![cluster.cluster_ns(); node_names.len()];
        let next_mark_signal_seq = next_mark_signal_seq(&saved.signals);
        let recorder = SessionRecorder {
            node_names: node_names.clone(),
            node_records: saved.node_records,
            net_events,
            statuses: saved.statuses,
            init_marks,
            node_slice_ns,
            buffers: saved.buffers,
            signals: saved.signals,
            consumed_signals: saved.consumed_signals,
            next_mark_signal_seq,
            pending_guest_control: Vec::new(),
            pending_guest_fork: saved.pending_guest_fork.into_iter().collect(),
            explore_compat: false,
            interventions: None,
            audit_plan: Vec::new(),
            audits: Default::default(),
            alternatives: Default::default(),
            guest_reports: saved.guest_reports,
            warmup: None,
            command_output: None,
            line_echo: None,
            pending_echo: None,
            echo,
            event_ns: None,
            sim_events: saved.sim_events,
            guest_ltl: saved.guest_ltl.clone_for_branch(),
            ltl: None,
        };
        let prepared = PreparedCluster {
            id: manifest.id.clone(),
            manifest,
            cluster_config,
        };

        Ok(ClusterSession {
            home,
            prepared,
            cluster,
            tree_dir,
            _tree_lease: lease,
            parent_snap_id: snap_id,
            store: Some(store),
            keyframes_mode,
            started: Instant::now(),
            node_names,
            name_to_idx,
            recorder,
            recorded_faults,
            keyframes: saved.keyframes,
            callback_keyframe: None,
            node_kf_parents: saved.node_kf_parents,
            node_kf_boots: saved.node_kf_boots,
            next_kf_ns: saved.next_kf_ns,
            snapshots: HashMap::new(),
            next_snap_id: 1,
            checkpoints: HashMap::new(),
            next_cp_id: 1,
            last_stop: ClusterStop::Paused,
            finished: false,
            suppress_result_file: false,
            startup: None,
            warm_cuts: Vec::new(),
            force_record: false,
            last_recorded: false,
            guest_inspected_mounted_sources: false,
        })
    }

    pub(crate) fn tree_dir(&self) -> &Path {
        &self.tree_dir
    }

    pub(crate) fn parent_snap_id(&self) -> Option<i64> {
        self.parent_snap_id
    }

    /// Suppresses writing `FALSIM_RESULT_FILE` from [`ClusterSession::finish`]
    /// so parallel fork leaves cannot race over the trial result file while the
    /// fork orchestrator publishes a single deterministic aggregate verdict.
    pub(crate) fn set_suppress_result_file(&mut self, suppress: bool) {
        self.suppress_result_file = suppress;
    }

    /// Forces on-disk recording even when `FALSIM_SKIP_RECORD_IF_PASSED` is
    /// set (used by `falsim test --verify-replay` so replay always reads a
    /// freshly published recording).
    pub(crate) fn set_force_record(&mut self, force: bool) {
        self.force_record = force;
    }

    /// Returns whether the completed session wrote a recording to disk.
    pub(crate) fn was_recorded(&self) -> bool {
        self.last_recorded
    }

    /// Returns true if an in-guest `/sim/cat` or `/sim/files` call inspected a
    /// node with VirtioFS source mounts, whose reads are isolated from the
    /// live VM's demanded-input tracker and therefore cannot be validated by
    /// `sources_match` on pre-fork cache reuse.
    pub(crate) fn guest_inspected_mounted_sources(&self) -> bool {
        self.guest_inspected_mounted_sources
    }

    pub fn id(&self) -> &str {
        self.prepared.id.as_str()
    }

    pub(crate) fn home(&self) -> &Home {
        &self.home
    }

    pub(crate) fn node_name(&self, node_idx: usize) -> &str {
        self.node_names.get(node_idx).map_or("", String::as_str)
    }

    pub(crate) fn driver_node_names(&self) -> Vec<String> {
        self.prepared
            .manifest
            .nodes
            .iter()
            .filter(|n| n.role == "driver")
            .map(|n| n.name.clone())
            .collect()
    }

    pub(crate) fn driver_exit_statuses(&self) -> Vec<(String, Option<i32>)> {
        self.prepared
            .manifest
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.role == "driver")
            .map(|(i, n)| {
                (
                    n.name.clone(),
                    self.recorder.statuses[i].map(decode_exit_code),
                )
            })
            .collect()
    }

    pub(crate) fn record_guest_report(&mut self, report: serde_json::Value) {
        self.recorder.guest_reports.push(report);
    }

    pub fn guest_reports(&self) -> &[serde_json::Value] {
        &self.recorder.guest_reports
    }

    pub(crate) fn stop_when(&self) -> &str {
        &self.prepared.manifest.stop_when
    }

    pub(crate) fn push_front_pending_fork(&mut self, sig: ControlSignal) {
        self.recorder.pending_guest_fork.push_front(sig);
    }

    pub(crate) fn drain_extra_pending_forks(&mut self) -> Vec<ControlSignal> {
        self.recorder.pending_guest_fork.drain(..).collect()
    }

    pub(crate) fn set_explore_compat(&mut self, enabled: bool) {
        self.recorder.explore_compat = enabled;
    }

    pub(crate) fn expect_guided(
        &mut self,
        choices: &[crate::explore::Choice],
        audits: &[crate::explore::audit::Audit],
    ) {
        self.recorder.audit_plan = audits.to_vec();
        self.recorder.interventions = Some(Default::default());
        self.recorder.alternatives = Some(choices.iter().cloned().collect());
    }

    pub(crate) fn interventions(&self) -> Vec<crate::intervention::Intervention> {
        self.recorder
            .interventions
            .as_ref()
            .map_or_else(Vec::new, |i| i.records())
    }

    pub(crate) fn exploration_consumed(&self) -> bool {
        self.recorder.alternatives.as_ref().is_none_or(|q| q.is_empty())
            && self.recorder.audits.calls == self.recorder.audit_plan
    }

    pub(crate) fn is_explore_compat(&self) -> bool {
        self.recorder.explore_compat
    }

    /// Services all pending `http://falsim/sim/<op>` guest control RPCs
    /// immediately and records both their faults and `ControlRelease` replies.
    /// When `explore_compat` is set (explore failure re-recording), also
    /// replies HTTP `409 Conflict` to any `POST /fork` request and rejects
    /// trace-backed ops identically to `WarmCluster`.
    /// Returns `true` if at least one request was serviced.
    pub(crate) fn sim_feed_poll(
        &mut self,
        sig: &ControlSignal,
        since_seq: u64,
        wait_until_ns: Option<u64>,
        max_events: usize,
    ) {
        self.recorder
            .sim_events
            .park_waiter(crate::guest_ltl::ParkedEventWaiter {
                barrier_name: sig.name.clone(),
                node: sig.node,
                asked_ns: sig.ns,
                since_seq,
                wait_until_ns,
                max_events,
            });
    }

    pub(crate) fn sim_observe(
        &mut self,
        sig: &ControlSignal,
        node: Option<&str>,
        key: String,
        value: serde_json::Value,
        id: Option<String>,
    ) -> Result<()> {
        let idx = match node {
            Some(name) => self.node_index(name)?,
            None => sig.node,
        };
        let node_name = self
            .node_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("node{idx}"));
        let step = self
            .cluster
            .current_outcome(ClusterStop::Paused)
            .nodes
            .get(idx)
            .map(|n| n.steps);
        self.recorder.observe(crate::guest_ltl::Observation {
            barrier_name: sig.name.clone(),
            src_node: sig.node,
            node: node_name,
            asked_ns: sig.ns,
            step,
            key,
            value,
            id,
        });
        Ok(())
    }

    pub(crate) fn sim_ltl(
        &mut self,
        src_node: usize,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.recorder
            .guest_ltl
            .handle_action(
                src_node,
                self.cluster.cluster_ns(),
                &self.recorder.sim_events,
                body,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    fn service_pending_guest_control(&mut self, deadline: Option<Instant>) -> Result<bool> {
        let mut serviced = false;
        if !self.recorder.pending_guest_control.is_empty() {
            let mut pending = std::mem::take(&mut self.recorder.pending_guest_control).into_iter();
            while let Some(sig) = pending.next() {
                serviced = true;
                if crate::guest_control::is_intervention(&sig)
                    && let Some(state) = &self.recorder.interventions
                {
                    let update = state.stage(&sig, &self.cluster, &self.node_names, |i| {
                        self.prepared.manifest.nodes[i].role == "driver"
                    });
                    for reply in update.replies {
                        self.apply_interactive_fault(reply)?;
                    }
                    self.recorder.interventions = Some(update.state);
                    continue;
                }
                let resp = if crate::guest_control::is_audit(&sig)
                    && let Some(interventions) = &self.recorder.interventions
                {
                    let meta: Vec<_> = self
                        .prepared
                        .cluster_config
                        .nodes
                        .iter()
                        .map(|n| (n.name.clone(), n.role))
                        .collect();
                    self.recorder.audits.run(
                        &mut self.cluster,
                        crate::explore::audit::Parent {
                            names: &self.node_names,
                            meta: &meta,
                            observer: crate::cluster::InMemoryJudgeObserver::for_audit(
                                &self.recorder.statuses,
                                &self.recorder.signals,
                                &self.recorder.node_slice_ns,
                                interventions,
                                pending.as_slice().iter().cloned(),
                                self.recorder.monitors(),
                            ),
                            deadline,
                            bounded_by_budget: false,
                        },
                        &sig,
                        Some(&self.recorder.audit_plan),
                    )?
                } else if crate::guest_control::is_alternatives(&sig)
                    && let Some(queue) = &self.recorder.alternatives
                {
                    queue
                        .front()
                        .context("unexpected exploration alternative")?
                        .recorded_reply(&sig, self.cluster_ns())?
                } else {
                    // Feed and observe requests are answered from the feed below.
                    let Some(resp) = crate::guest_control::dispatch_guest_control(self, &sig)
                    else {
                        continue;
                    };
                    resp
                };
                self.reply_to_guest_raw(
                    &sig.name,
                    sig.node,
                    resp.status,
                    resp.content_type,
                    resp.body,
                )?;
                if crate::guest_control::is_alternatives(&sig)
                    && let Some(queue) = &mut self.recorder.alternatives
                {
                    queue.pop_front();
                }
            }
        }
        let now_ns = self.cluster.cluster_ns();
        let ready_waiters = self.recorder.sim_events.drain_ready_waiters(now_ns);
        for waiter in ready_waiters {
            serviced = true;
            let body = serde_json::to_vec(&waiter.body).unwrap_or_else(|_| b"{}".to_vec());
            self.reply_to_guest_raw(
                &waiter.barrier_name,
                waiter.node,
                200,
                "application/json",
                body,
            )?;
        }
        if self.recorder.explore_compat && !self.recorder.pending_guest_fork.is_empty() {
            let pending: Vec<_> = self.recorder.pending_guest_fork.drain(..).collect();
            for sig in pending {
                serviced = true;
                self.reply_to_guest_raw(
                    &sig.name,
                    sig.node,
                    409,
                    "application/json",
                    crate::guest_control::REJECT_EXPLORE_FORK_BODY
                        .as_bytes()
                        .to_vec(),
                )?;
            }
        }
        Ok(serviced)
    }

    pub fn node_names(&self) -> &[String] {
        &self.node_names
    }

    /// Decodes the live trace collected so far for `node`.
    pub fn node_trace(&self, node: &str) -> Result<Trace> {
        let idx = self.node_index(node)?;
        Ok(Trace::decode(&self.recorder.node_records[idx])?)
    }

    pub fn node_index(&self, name: &str) -> Result<usize> {
        if name.is_empty() && self.node_names.len() == 1 {
            return Ok(0);
        }
        self.name_to_idx.get(name).copied().with_context(|| {
            format!(
                "unknown node {name:?} (nodes: {})",
                self.node_names.join(", ")
            )
        })
    }

    /// Current effective virtual switch configuration (including active branch overrides).
    pub fn switch_config(&self) -> &NetSwitchConfig {
        self.cluster.switch_config()
    }

    /// Returns the canonical explore-mode `/sim/status` JSON payload shared
    /// with `WarmCluster` so `record_failing_lineage` produces byte-identical
    /// responses to warm exploration.
    pub(crate) fn explore_status_json(&self) -> Result<serde_json::Value> {
        let roles: Vec<falsim_vmm::cluster::NodeRole> = self
            .prepared
            .manifest
            .nodes
            .iter()
            .map(|n| parse_role(Some(&n.role)))
            .collect::<Result<_>>()?;
        crate::guest_control::explore_status_json(
            &self.cluster,
            &self.node_names,
            &roles,
            &self.recorder.statuses,
        )
    }

    pub(crate) fn raw_signals(&self) -> &[ControlSignal] {
        &self.recorder.signals
    }

    /// Returns the live status of the cluster and every node.
    pub fn status(&self) -> Result<ClusterStatus> {
        let active_partitions = self
            .cluster
            .active_partitions()
            .into_iter()
            .map(|(a, b)| (self.node_names[a].clone(), self.node_names[b].clone()))
            .collect();
        let waiting_barriers = self.waiting_barriers();
        Ok(ClusterStatus {
            id: self.prepared.id.as_str().to_string(),
            name: self.prepared.manifest.name.clone(),
            seed: self.prepared.manifest.seed,
            schedule: self.prepared.manifest.schedule,
            cluster_ns: self.cluster.cluster_ns(),
            cluster_step: self.cluster.cluster_step(),
            nemesis_enabled: self.cluster.nemesis_enabled(),
            buggify_enabled: self.cluster.buggify_enabled(),
            stats: self.cluster.switch_stats(),
            active_partitions,
            waiting_barriers,
            probes: self.cluster.probes()?,
            nodes: self.node_statuses(),
            failure_reasons: self.live_failure_reasons()?,
        })
    }

    /// Evaluates current guest assertions and exited node statuses using the
    /// same `judge_cluster_node` authority as [`ClusterSession::finish`] so
    /// interactive test harnesses (such as `falsim/vitest` restore/property
    /// loops) can detect guest failures before rewinding or restoring.
    fn live_failure_reasons(&self) -> Result<Vec<String>> {
        let has_driver = self
            .prepared
            .manifest
            .nodes
            .iter()
            .any(|n| n.role == "driver");
        let stop_when = parse_stop_when(Some(&self.prepared.manifest.stop_when), has_driver)?;
        let mut reasons = Vec::new();
        for (idx, nm) in self.prepared.manifest.nodes.iter().enumerate() {
            let role = parse_role(Some(&nm.role))?;
            let status = self.recorder.statuses[idx];
            let trace = self.node_trace(&nm.name)?;
            let crashed_by_fault = self.cluster.node_is_crashed(idx);
            let node_verdict = judge_cluster_node(
                role,
                stop_when,
                self.last_stop,
                status,
                crashed_by_fault,
                &trace,
            );
            if let Verdict::Failed {
                reasons: node_reasons,
            } = &node_verdict
            {
                for r in node_reasons {
                    reasons.push(format!("node {}: {}", nm.name, format_reason(r)));
                }
            }
        }
        Ok(reasons)
    }

    fn waiting_barriers(&self) -> Vec<ParkedBarrier> {
        self.cluster
            .waiting_barriers()
            .into_iter()
            .map(|(idx, name)| ParkedBarrier {
                node: self
                    .node_names
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("node-{idx}")),
                name,
            })
            .collect()
    }

    fn unconsumed_signals(&self) -> Vec<SessionSignal> {
        self.recorder
            .signals
            .iter()
            .filter(|s| !self.recorder.consumed_signals.contains(&s.seq))
            .cloned()
            .map(|s| self.format_signal(s))
            .collect()
    }

    fn driver_node_indices(&self) -> Vec<usize> {
        self.prepared
            .manifest
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, nm)| nm.role == "driver")
            .map(|(i, _)| i)
            .collect()
    }

    fn build_deadlock_info(&self, kind: &str, base_message: String) -> DeadlockInfo {
        let waiting_barriers = self.waiting_barriers();
        let unconsumed_signals = self.unconsumed_signals();
        let raw_barriers = self.cluster.waiting_barriers();
        let node_states: Vec<DeadlockNodeState> = self
            .node_names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let state = if let Some(raw) = self.recorder.statuses[i] {
                    format!("exited:{}", decode_exit_code(raw))
                } else if self.cluster.node_is_exited(i) {
                    "exited".into()
                } else if self.cluster.node_is_crashed(i) {
                    "crashed".into()
                } else if self.cluster.node_is_paused(i) {
                    "paused".into()
                } else {
                    let bars: Vec<&str> = raw_barriers
                        .iter()
                        .filter(|(idx, _)| *idx == i)
                        .map(|(_, b)| b.as_str())
                        .collect();
                    if !bars.is_empty() {
                        format!("parked:{}", bars.join(","))
                    } else if self.cluster.node_is_idle(i) {
                        "idle".into()
                    } else {
                        "running".into()
                    }
                };
                DeadlockNodeState {
                    name: name.clone(),
                    state,
                }
            })
            .collect();

        let states_summary: Vec<String> = node_states
            .iter()
            .map(|ns| format!("{}={}", ns.name, ns.state))
            .collect();
        let mut message = format!(
            "{base_message} at {:.1}ms [{}]",
            self.cluster.cluster_ns() as f64 / 1_000_000.0,
            states_summary.join(", "),
        );
        if !unconsumed_signals.is_empty() {
            let sigs: Vec<String> = unconsumed_signals
                .iter()
                .map(|s| {
                    let kind_tag = if s.barrier { "barrier" } else { "signal" };
                    format!("{}:{}:{}", s.node, kind_tag, s.name)
                })
                .collect();
            message.push_str(&format!("; unconsumed: [{}]", sigs.join(", ")));
        }

        DeadlockInfo {
            kind: kind.into(),
            message,
            cluster_ns: self.cluster.cluster_ns(),
            cluster_step: self.cluster.cluster_step(),
            waiting_barriers,
            unconsumed_signals,
            node_states,
        }
    }

    fn node_statuses(&self) -> Vec<NodeStatus> {
        let outcomes = self.cluster.node_outcomes();
        self.prepared
            .manifest
            .nodes
            .iter()
            .enumerate()
            .map(|(i, nm)| {
                let o = &outcomes[i];
                let exit_code = self.recorder.statuses[i].map(decode_exit_code);
                NodeStatus {
                    name: nm.name.clone(),
                    ip: nm.ip.clone(),
                    mac: format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        nm.mac[0], nm.mac[1], nm.mac[2], nm.mac[3], nm.mac[4], nm.mac[5]
                    ),
                    role: nm.role.clone(),
                    zone: nm.zone.clone(),
                    rack: nm.rack.clone(),
                    dc: nm.dc.clone(),
                    step: o.steps,
                    local_ns: o.local_ns,
                    boot_count: o.boot_count,
                    incarnation: o.incarnation,
                    crashed: o.crashed,
                    paused: self.cluster.node_is_paused(i),
                    exited: self.cluster.node_exited(i),
                    exit_code,
                }
            })
            .collect()
    }

    /// Captures a periodic cluster keyframe if enabled and due.
    fn maybe_capture_periodic_keyframe(&mut self) -> Result<()> {
        if self.keyframes_mode != Keyframes::Take {
            return Ok(());
        }
        if self.cluster.cluster_ns() < self.next_kf_ns {
            return Ok(());
        }
        self.capture_keyframe_now()?;
        self.next_kf_ns = self
            .cluster
            .cluster_ns()
            .saturating_add(CLUSTER_KEYFRAME_INTERVAL_NS);
        Ok(())
    }

    fn capture_raw_keyframe(&mut self, parent_step: Option<u64>) -> Result<ClusterKeyframe> {
        if self.store.is_none() {
            let chunks_dir = cluster_chunks_dir(&self.tree_dir);
            self.store = Some(Store::open(&chunks_dir)?);
        }
        let store = self.store.as_mut().expect("store opened above");
        let mut pages = StorePages(store);
        let parents =
            compute_node_parents(&self.cluster, &self.node_kf_parents, &self.node_kf_boots);
        let ckf = self.cluster.keyframe(&mut pages, parent_step, &parents)?;
        for (i, nk) in ckf.nodes.iter().enumerate() {
            if let Some(kf) = &nk.keyframe {
                self.node_kf_parents[i] = Some(kf.step);
                self.node_kf_boots[i] = nk.boot_count;
            } else {
                self.node_kf_parents[i] = None;
            }
        }
        Ok(ckf)
    }

    fn capture_keyframe_now(&mut self) -> Result<()> {
        let step = self.cluster.cluster_step();
        let ns = self.cluster.cluster_ns();
        if let Some(mut cb) = self.callback_keyframe.take() {
            if cb.cluster_step == step {
                if cb.cluster_ns != ns {
                    cb.cluster_ns = ns;
                    cb.switch = self.cluster.switch_snapshot();
                    cb.switch_config = self.cluster.switch_config().clone();
                }
                if let Some(last) = self.keyframes.last_mut()
                    && last.cluster_step == step
                {
                    if last.cluster_ns != ns {
                        last.cluster_ns = ns;
                        last.switch = cb.switch;
                        last.switch_config = cb.switch_config;
                    }
                } else {
                    self.keyframes.push(cb);
                }
                return Ok(());
            }
            let delta = match self.capture_raw_keyframe(None) {
                Ok(ckf) => ckf,
                Err(err) => {
                    self.callback_keyframe = Some(cb);
                    return Err(err);
                }
            };
            let full = compact_cluster_keyframe(std::slice::from_ref(&cb), delta);
            self.keyframes.push(full);
            return Ok(());
        }
        if let Some(last) = self.keyframes.last_mut()
            && last.cluster_step == step
        {
            if last.cluster_ns != ns {
                // Idle advance moved `cluster_ns` forward without bumping
                // `cluster_step`; update the tail keyframe's virtual time and
                // switch snapshot in place so newer snapshots and finish()
                // preserve the current clock without creating duplicate
                // per-step keyframe filenames (earlier snapshots hold their
                // own cloned `self.keyframes`).
                last.cluster_ns = ns;
                last.switch = self.cluster.switch_snapshot();
                last.switch_config = self.cluster.switch_config().clone();
            }
            return Ok(());
        }
        let parent_step = self.keyframes.last().map(|k| k.cluster_step);
        let ckf = self.capture_raw_keyframe(parent_step)?;
        self.keyframes.push(ckf);
        Ok(())
    }

    /// Advances virtual time by `delta_ns` (or to `until_ns`, or until stop
    /// condition if both are `None`).
    pub fn advance(
        &mut self,
        delta_ns: Option<u64>,
        until_ns: Option<u64>,
        wall_timeout: Option<Duration>,
    ) -> Result<AdvanceResult> {
        let target_ns = match (delta_ns, until_ns) {
            (_, Some(u)) => Some(u),
            (Some(d), None) => Some(self.cluster.cluster_ns().saturating_add(d)),
            (None, None) => None,
        };
        let deadline = wall_timeout.map(|d| falsim_vmm::Deadline::At(Instant::now() + d));
        self.advance_with_hook(target_ns, deadline, |_| Ok(()))
    }

    pub(crate) fn warm_until_signal(
        &mut self,
        signal: &str,
        until_ns: Option<u64>,
    ) -> Result<bool> {
        self.recorder.warmup = Some(Warmup {
            signal: signal.into(),
            matched: false,
        });
        let result = self.advance(None, until_ns, None);
        let matched = self.recorder.warmup.take().is_some_and(|w| w.matched);
        result.map(|_| matched)
    }

    fn advance_with_hook(
        &mut self,
        target_ns: Option<u64>,
        deadline: Option<falsim_vmm::Deadline>,
        mut on_pause: impl FnMut(&mut Self) -> Result<()>,
    ) -> Result<AdvanceResult> {
        // Run in keyframe-sized chunks so periodic keyframes are captured cleanly.
        let stop = loop {
            let chunk_target = match (target_ns, self.keyframes_mode) {
                (Some(t), Keyframes::Take) => Some(t.min(self.next_kf_ns)),
                (Some(t), Keyframes::Skip | Keyframes::AtExit) => Some(t),
                (None, Keyframes::Take) => Some(self.next_kf_ns),
                (None, Keyframes::Skip | Keyframes::AtExit) => None,
            };
            let out = self.cluster.run_with_deadline(
                &mut self.recorder,
                chunk_target,
                deadline.clone(),
            )?;
            self.last_stop = out.stop;
            let serviced = self.service_pending_guest_control(match deadline {
                Some(falsim_vmm::Deadline::At(d)) => Some(d),
                _ => None,
            })?;
            if self.recorder.warmup.as_ref().is_some_and(|w| w.matched)
                || self.recorder.should_stop_ltl_fail_fast()
            {
                break out.stop;
            }
            if serviced {
                continue;
            }
            if out.stop != ClusterStop::Paused {
                break out.stop;
            }
            self.maybe_capture_periodic_keyframe()?;
            on_pause(self)?;
            if let Some(t) = target_ns
                && self.cluster.cluster_ns() >= t
            {
                break ClusterStop::Paused;
            }
        };

        Ok(AdvanceResult {
            cluster_ns: self.cluster.cluster_ns(),
            cluster_step: self.cluster.cluster_step(),
            stop: format!("{stop:?}"),
            nodes: self.node_statuses(),
        })
    }

    /// Waits until `node_name` exits (or until the cluster stop condition is
    /// satisfied when `node_name` is `None`), up to `timeout_ns` virtual time.
    pub fn wait_exit(
        &mut self,
        node_name: Option<&str>,
        timeout_ns: Option<u64>,
        wall_timeout: Option<Duration>,
    ) -> Result<WaitExitResult> {
        self.wait_exit_with_deadlock(node_name, timeout_ns, wall_timeout, true)
    }

    /// Like [`ClusterSession::wait_exit`], with configurable deadlock detection.
    pub fn wait_exit_with_deadlock(
        &mut self,
        node_name: Option<&str>,
        timeout_ns: Option<u64>,
        wall_timeout: Option<Duration>,
        detect_deadlock: bool,
    ) -> Result<WaitExitResult> {
        let target_ns = timeout_ns.map(|d| self.cluster.cluster_ns().saturating_add(d));
        let deadline = wall_timeout.map(|d| Instant::now() + d);
        let result =
            self.run_until_exit_or_request(node_name, target_ns, deadline, detect_deadlock)?;
        if !self.recorder.pending_guest_fork.is_empty() {
            bail!("guest requested a fork, use the fork tree runner to continue");
        }
        Ok(result)
    }

    /// Keep absolute deadlines across successive guest requests.
    pub(crate) fn wait_exit_or_fork_until(
        &mut self,
        target_ns: Option<u64>,
        deadline: Option<Instant>,
    ) -> Result<WaitExitOrFork> {
        let result = self.run_until_exit_or_request(None, target_ns, deadline, true)?;
        Ok(match self.recorder.pending_guest_fork.pop_front() {
            Some(sig) => WaitExitOrFork::Fork(sig),
            None => WaitExitOrFork::Exited(result),
        })
    }

    fn run_until_exit_or_request(
        &mut self,
        node_name: Option<&str>,
        target_ns: Option<u64>,
        deadline: Option<Instant>,
        detect_deadlock: bool,
    ) -> Result<WaitExitResult> {
        let target_idx = match node_name {
            Some(n) => Some(self.node_index(n)?),
            None => None,
        };
        if let Some(idx) = target_idx
            && let Some(raw) = self.recorder.statuses[idx]
        {
            return Ok(WaitExitResult {
                exited: true,
                exit_code: Some(decode_exit_code(raw)),
                cluster_ns: self.cluster.cluster_ns(),
                cluster_step: self.cluster.cluster_step(),
                deadlock: None,
            });
        }

        let paused = !self.recorder.pending_guest_fork.is_empty()
            || target_ns.is_some_and(|t| self.cluster.cluster_ns() >= t);
        if paused || deadline.is_some_and(|d| Instant::now() >= d) {
            self.last_stop = if paused {
                ClusterStop::Paused
            } else {
                ClusterStop::TimedOut
            };
            return Ok(WaitExitResult {
                exited: false,
                exit_code: None,
                cluster_ns: self.cluster.cluster_ns(),
                cluster_step: self.cluster.cluster_step(),
                deadlock: None,
            });
        }

        let driver_nodes = self.driver_node_indices();
        let watched_nodes = match target_idx {
            Some(idx) => vec![idx],
            None => {
                if self.prepared.manifest.stop_when == "driver" && !driver_nodes.is_empty() {
                    driver_nodes.clone()
                } else {
                    (0..self.node_names.len()).collect()
                }
            }
        };
        let waiting_desc = match node_name {
            Some(n) => format!("waiting for node {n:?} to exit"),
            None => "waiting for cluster exit".into(),
        };
        let mut tracker = DeadlockTracker {
            enabled: detect_deadlock,
            target_nodes: watched_nodes,
            driver_nodes,
            last_progress_ns: self
                .startup
                .as_mut()
                .and_then(|s| s.resumed_progress.take())
                .unwrap_or_else(|| self.cluster.cluster_ns()),
            quiescent_window_ns: DEFAULT_QUIESCENT_DEADLOCK_NS,
            waiting_desc: waiting_desc.clone(),
            detected: None,
        };

        // Pre-loop deadlock check (e.g. target node already crashed or already
        // parked on a barrier before `wait_exit` was called).
        if detect_deadlock
            && !self.cluster.has_in_flight_network()
            && !self.cluster.has_pending_faults()
            && self.recorder.sim_events.next_wake_ns().is_none()
        {
            let q = self.cluster.quiescent_state(None);
            let all_live_targets_idle = tracker
                .target_nodes
                .iter()
                .filter(|i| q.live_nodes.contains(i))
                .all(|&i| self.cluster.node_is_idle(i));
            if all_live_targets_idle && tracker.check_quiescent(self.cluster.cluster_ns(), &q) {
                let (kind, msg) = tracker.detected.take().expect("deadlock set");
                return Ok(WaitExitResult {
                    exited: false,
                    exit_code: None,
                    cluster_ns: self.cluster.cluster_ns(),
                    cluster_step: self.cluster.cluster_step(),
                    deadlock: Some(self.build_deadlock_info(kind, msg)),
                });
            }
        }

        let mut stalled = false;
        let exited = loop {
            let chunk_target = match (target_ns, self.keyframes_mode) {
                (Some(t), Keyframes::Take) => Some(t.min(self.next_kf_ns)),
                (Some(t), Keyframes::Skip | Keyframes::AtExit) => Some(t),
                (None, Keyframes::Take) => Some(self.next_kf_ns),
                (None, Keyframes::Skip | Keyframes::AtExit) => None,
            };
            let start_ns = self.cluster.cluster_ns();
            let startup = self
                .startup
                .as_ref()
                .filter(|_| self.recorded_faults.is_empty());
            let mut obs = WaitExitObserver {
                rec: &mut self.recorder,
                target_node: target_idx,
                deadlock: &mut tracker,
                checkpoint: false,
                capture_signal: startup.is_some_and(|s| s.len() < startup::MAX_CUTS),
                first_contact: startup.filter(|s| s.len() == 0).map(|_| {
                    self.prepared
                        .cluster_config
                        .network
                        .control_nodes
                        .as_slice()
                }),
                last_ns: start_ns,
            };
            let out = self.cluster.run(&mut obs, chunk_target, deadline)?;
            let checkpoint = obs.checkpoint;
            self.last_stop = out.stop;
            if self.startup.is_some()
                && (!self.recorder.pending_guest_control.is_empty()
                    || !self.recorder.pending_guest_fork.is_empty())
            {
                anyhow::ensure!(
                    !self.startup.as_ref().is_some_and(|s| s.replaying),
                    "unexpected guest control during startup"
                );
                self.cluster.finish_startup()?;
            } else if checkpoint && out.stop == ClusterStop::Paused {
                self.maybe_capture_periodic_keyframe()?;
                self.capture_keyframe_now()?;
                if let Some(startup) = &mut self.startup
                    && startup.replaying
                {
                    startup.resumed_progress = Some(tracker.last_progress_ns);
                    break false;
                }
                let logs = self.cluster.finish_startup()?;
                self.save_startup(tracker.last_progress_ns, logs)?;
                continue;
            }
            let serviced = self.service_pending_guest_control(deadline)?;
            if !self.recorder.pending_guest_fork.is_empty()
                || self.recorder.should_stop_ltl_fail_fast()
            {
                break false;
            }
            if serviced {
                continue;
            }
            if let Some(idx) = target_idx
                && self.recorder.statuses[idx].is_some()
            {
                break true;
            }
            if out.stop == ClusterStop::Completed {
                break true;
            }
            if tracker.detected.is_some() {
                break false;
            }
            if out.stop == ClusterStop::Stalled {
                stalled = true;
                break false;
            }
            if out.stop != ClusterStop::Paused {
                break false;
            }
            self.maybe_capture_periodic_keyframe()?;
            if let Some(t) = target_ns
                && self.cluster.cluster_ns() >= t
            {
                break false;
            }
        };

        let deadlock = if exited || !detect_deadlock {
            None
        } else if let Some((kind, msg)) = tracker.detected.take() {
            Some(self.build_deadlock_info(kind, msg))
        } else if stalled {
            Some(self.build_deadlock_info(
                "stalled",
                format!(
                    "deadlock {waiting_desc}: all live nodes idle with no timers, packets, or faults"
                ),
            ))
        } else {
            None
        };

        let exit_code = target_idx
            .and_then(|idx| self.recorder.statuses[idx])
            .map(decode_exit_code);
        Ok(WaitExitResult {
            exited,
            exit_code,
            cluster_ns: self.cluster.cluster_ns(),
            cluster_step: self.cluster.cluster_step(),
            deadlock,
        })
    }

    /// Applies an interactive fault right now and records it at
    /// `(cluster_ns, Some(cluster_step))` for exact standalone replay.
    fn apply_interactive_fault(&mut self, kind: FaultKind) -> Result<()> {
        let fault = ScheduledFault {
            at_ns: self.cluster.cluster_ns(),
            at_step: Some(self.cluster.cluster_step()),
            kind: kind.clone(),
        };
        self.cluster.apply_fault_now(&kind, &mut self.recorder)?;
        self.recorded_faults.push(fault);
        Ok(())
    }

    /// Partitions group `a` from group `b` (or isolates `a` from all other
    /// nodes if `b` is `None`). When `symmetric` is `false`, only `a -> b` is
    /// blocked.
    pub fn partition(
        &mut self,
        a: &[String],
        b: Option<&[String]>,
        symmetric: bool,
    ) -> Result<usize> {
        let a_idx: Vec<usize> = a
            .iter()
            .map(|n| self.node_index(n))
            .collect::<Result<_>>()?;
        let b_idx: Vec<usize> = match b {
            Some(bs) => bs
                .iter()
                .map(|n| self.node_index(n))
                .collect::<Result<_>>()?,
            None => (0..self.node_names.len())
                .filter(|i| !a_idx.contains(i))
                .collect(),
        };
        let kind = if symmetric {
            FaultKind::Partition {
                groups: vec![a_idx, b_idx],
            }
        } else {
            let mut blocked = Vec::new();
            for &x in &a_idx {
                for &y in &b_idx {
                    if x != y {
                        blocked.push((x, y));
                    }
                }
            }
            FaultKind::AsymmetricPartition { blocked }
        };
        self.apply_interactive_fault(kind)?;
        Ok(self.cluster.active_partitions().len())
    }

    /// Heals all active partitions (when `a` is `None`), or heals links between
    /// `a` and `b` (or all links touching `a` if `b` is `None`).
    pub fn heal(&mut self, a: Option<&[String]>, b: Option<&[String]>) -> Result<()> {
        let kind = match a {
            None => FaultKind::Heal,
            Some(a_names) => {
                let a_idx: Vec<usize> = a_names
                    .iter()
                    .map(|n| self.node_index(n))
                    .collect::<Result<_>>()?;
                let b_idx: Vec<usize> = match b {
                    Some(b_names) => b_names
                        .iter()
                        .map(|n| self.node_index(n))
                        .collect::<Result<_>>()?,
                    None => (0..self.node_names.len())
                        .filter(|i| !a_idx.contains(i))
                        .collect(),
                };
                let mut links = Vec::new();
                for &x in &a_idx {
                    for &y in &b_idx {
                        links.push((x, y));
                        links.push((y, x));
                    }
                }
                FaultKind::HealLinks { links }
            }
        };
        self.apply_interactive_fault(kind)
    }

    /// Dynamically updates link parameters between `from` and `to` (and
    /// optionally `to -> from` when `bidirectional` is true).
    #[allow(clippy::too_many_arguments, reason = "link configuration fields")]
    pub fn set_link(
        &mut self,
        from: &str,
        to: &str,
        latency_ns: Option<u64>,
        jitter_ns: Option<u64>,
        drop_ppm: Option<u32>,
        duplicate_ppm: Option<u32>,
        bidirectional: bool,
    ) -> Result<()> {
        let from_idx = self.node_index(from)?;
        let to_idx = self.node_index(to)?;
        self.apply_interactive_fault(FaultKind::SetLink {
            from: from_idx,
            to: to_idx,
            latency_ns,
            jitter_ns,
            drop_ppm,
            duplicate_ppm,
        })?;
        if bidirectional {
            self.apply_interactive_fault(FaultKind::SetLink {
                from: to_idx,
                to: from_idx,
                latency_ns,
                jitter_ns,
                drop_ppm,
                duplicate_ppm,
            })?;
        }
        Ok(())
    }

    /// Hard-crashes `node` immediately.
    pub fn crash(&mut self, node: &str) -> Result<u32> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::Crash { node: idx })?;
        Ok(self.cluster.node_boot_count(idx))
    }

    /// Cold-reboots `node` transactionally (crashing it first if it is
    /// currently running). If restarting fails, the live VM, unflushed disk,
    /// switch state, and recorded fault timeline remain unchanged.
    pub fn restart(&mut self, node: &str) -> Result<u32> {
        let idx = self.node_index(node)?;
        let at_ns = self.cluster.cluster_ns();
        let at_step_crash = self.cluster.cluster_step();
        let did_crash = self
            .cluster
            .restart_node_transactional(idx, &mut self.recorder)?;
        if did_crash {
            self.recorded_faults.push(ScheduledFault {
                at_ns,
                at_step: Some(at_step_crash),
                kind: FaultKind::Crash { node: idx },
            });
            self.recorded_faults.push(ScheduledFault {
                at_ns,
                at_step: Some(at_step_crash.saturating_add(1)),
                kind: FaultKind::Restart { node: idx },
            });
        } else {
            self.recorded_faults.push(ScheduledFault {
                at_ns,
                at_step: Some(at_step_crash),
                kind: FaultKind::Restart { node: idx },
            });
        }
        // Reset exit status for the new boot so wait_exit tracks the rebooted process.
        self.recorder.statuses[idx] = None;
        Ok(self.cluster.node_boot_count(idx))
    }

    /// Permanently replaces `node`: kills it if running, wipes its persistent
    /// virtual disk to a fresh empty disk of the same capacity, increments its
    /// incarnation counter, and boots a fresh replacement VM.
    pub fn replace_node(&mut self, node: &str) -> Result<(u32, u32)> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::ReplaceNode { node: idx })?;
        self.recorder.statuses[idx] = None;
        Ok((
            self.cluster.node_boot_count(idx),
            self.cluster.node_incarnation(idx),
        ))
    }

    /// Returns I/O and power-loss durability statistics for `node`'s paravirtual
    /// disk (`/dev/rwd0`), or `None` if no disk is attached.
    pub fn disk_stats(&self, node: &str) -> Result<Option<falsim_vmm::disk::DiskStats>> {
        let idx = self.node_index(node)?;
        self.cluster.node_disk_stats(idx)
    }

    /// Configures deterministic disk fault injection (I/O latency/jitter,
    /// deterministic `EIO` errors, partial-flush drops on crash, and mid-sector
    /// torn writes on crash) on `node`'s virtual disk, recorded in the cluster
    /// fault timeline for bit-for-bit replay.
    pub fn set_disk_faults(&mut self, node: &str, faults: DiskFaultConfig) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::SetDiskFaults { node: idx, faults })
    }

    /// Deterministically stalls `virtio-blk` completions on `node` for
    /// `duration_ns` virtual time (modeling hung SSDs or cloud volumes),
    /// returning the cluster virtual timestamp `until_ns` when the stall heals.
    pub fn stall_disk(&mut self, node: &str, duration_ns: u64) -> Result<u64> {
        let idx = self.node_index(node)?;
        let until_ns = self.cluster.cluster_ns().saturating_add(duration_ns);
        self.apply_interactive_fault(FaultKind::StallDisk {
            node: idx,
            until_ns,
        })?;
        Ok(until_ns)
    }

    /// Immediately clears an active `FaultKind::StallDisk` on `node` and
    /// drains queued `virtio-blk` requests.
    pub fn unstall_disk(&mut self, node: &str) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::UnstallDisk { node: idx })
    }

    /// Injects a bounded transient `BLK_STATUS_IOERR` burst (`io_error_ppm` in
    /// `0..=1_000_000`) on `node`'s virtual disk for `duration_ns` virtual time
    /// (or clears it immediately when `io_error_ppm == 0`), returning `until_ns`.
    pub fn set_disk_error(
        &mut self,
        node: &str,
        io_error_ppm: u32,
        duration_ns: u64,
    ) -> Result<u64> {
        let idx = self.node_index(node)?;
        let until_ns = if io_error_ppm == 0 {
            self.cluster.cluster_ns()
        } else {
            self.cluster.cluster_ns().saturating_add(duration_ns)
        };
        self.apply_interactive_fault(FaultKind::SetDiskError {
            node: idx,
            io_error_ppm,
            until_ns,
        })?;
        Ok(until_ns)
    }

    /// Delays (clogs) all packets on `from -> to` (and optionally `to -> from`)
    /// for `duration_ns` virtual time, queueing rather than dropping them.
    pub fn clog_link(
        &mut self,
        from: &str,
        to: &str,
        duration_ns: u64,
        bidirectional: bool,
    ) -> Result<u64> {
        let from_idx = self.node_index(from)?;
        let to_idx = self.node_index(to)?;
        let until_ns = self.cluster.cluster_ns().saturating_add(duration_ns);
        self.apply_interactive_fault(FaultKind::ClogLink {
            from: from_idx,
            to: to_idx,
            until_ns,
        })?;
        if bidirectional {
            self.apply_interactive_fault(FaultKind::ClogLink {
                from: to_idx,
                to: from_idx,
                until_ns,
            })?;
        }
        Ok(until_ns)
    }

    /// Immediately unclogs `from -> to` (and optionally `to -> from`).
    pub fn unclog_link(&mut self, from: &str, to: &str, bidirectional: bool) -> Result<()> {
        let from_idx = self.node_index(from)?;
        let to_idx = self.node_index(to)?;
        self.apply_interactive_fault(FaultKind::UnclogLink {
            from: from_idx,
            to: to_idx,
        })?;
        if bidirectional {
            self.apply_interactive_fault(FaultKind::UnclogLink {
                from: to_idx,
                to: from_idx,
            })?;
        }
        Ok(())
    }

    /// Delays (clogs) packets sent and/or received by `node` for `duration_ns`.
    pub fn clog_node(&mut self, node: &str, duration_ns: u64, mode: ClogMode) -> Result<u64> {
        let idx = self.node_index(node)?;
        let until_ns = self.cluster.cluster_ns().saturating_add(duration_ns);
        self.apply_interactive_fault(FaultKind::ClogNode {
            node: idx,
            until_ns,
            mode,
        })?;
        Ok(until_ns)
    }

    /// Immediately unclogs one node (or all clogs when `node` is `None`).
    pub fn unclog(&mut self, node: Option<&str>) -> Result<()> {
        match node {
            Some(n) => {
                let idx = self.node_index(n)?;
                self.apply_interactive_fault(FaultKind::UnclogNode { node: idx })
            }
            None => self.apply_interactive_fault(FaultKind::UnclogAll),
        }
    }

    /// Freezes `node`'s vCPU (models GC pauses / hypervisor stalls) while
    /// queueing inbound packets until [`ClusterSession::resume`].
    pub fn pause(&mut self, node: &str) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::Pause { node: idx })
    }

    /// Resumes a previously paused `node`.
    pub fn resume(&mut self, node: &str) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::Resume { node: idx })
    }

    /// Steps `node`'s monotonic virtual clock forward by `delta_ns` immediately.
    pub fn step_clock(&mut self, node: &str, delta_ns: u64) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::StepClock {
            node: idx,
            delta_ns,
        })
    }

    /// Dynamically updates `node`'s clock rate drift (`ppm`) from this point on.
    pub fn set_clock_drift(&mut self, node: &str, drift_ppm: i32) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::SetClockDrift {
            node: idx,
            drift_ppm,
        })
    }

    /// Enables or disables the automatic nemesis (quiet / settle phase).
    pub fn set_nemesis(&mut self, enabled: bool) -> Result<()> {
        self.apply_interactive_fault(FaultKind::SetNemesis { enabled })
    }

    /// Turns BUGGIFY on or off in every node's coverage region.
    pub fn set_buggify(&mut self, enabled: bool) -> Result<()> {
        self.apply_interactive_fault(FaultKind::SetBuggify { enabled })
    }

    /// Hit counts of every probe hit so far, read from the nodes' coverage
    /// regions.
    pub fn probes(&self) -> Result<BTreeMap<String, u64>> {
        self.cluster.probes()
    }

    /// Whether each BUGGIFY site drawn so far is active, read from the
    /// nodes' coverage regions.
    pub fn buggify_sites(&self) -> Result<BTreeMap<String, bool>> {
        self.cluster.buggify_sites()
    }

    /// Every node's coverage so far, read from its coverage region, by node
    /// name (absent for a node whose region holds nothing yet).
    pub fn coverage(&self) -> Result<BTreeMap<String, falsim_vmm::coverage::Coverage>> {
        Ok(self
            .node_names
            .iter()
            .cloned()
            .zip(self.cluster.coverage()?)
            .filter_map(|(name, cov)| cov.map(|c| (name, c)))
            .collect())
    }

    /// Sends deterministic console input bytes to `node`'s `/dev/falsim-console`
    /// device, recorded in the cluster trace for bit-for-bit replay.
    pub fn send_input(&mut self, node: &str, data: Vec<u8>) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::SendInput { node: idx, data })
    }

    /// Injects deterministic Linux `evdev` pointer/keyboard events into `node`'s
    /// paravirtual HID devices (`/dev/input/event0` and `/dev/input/event1`),
    /// recorded in the cluster trace for bit-for-bit replay.
    pub fn send_hid(&mut self, node: &str, events: Vec<HidEvent>) -> Result<()> {
        let idx = self.node_index(node)?;
        self.apply_interactive_fault(FaultKind::HidEvents { node: idx, events })
    }

    fn format_signal(&self, sig: ControlSignal) -> SessionSignal {
        let node = self
            .node_names
            .get(sig.node)
            .cloned()
            .unwrap_or_else(|| format!("node-{}", sig.node));
        SessionSignal {
            seq: sig.seq,
            ns: sig.ns,
            node,
            name: sig.name,
            payload: sig.payload,
            barrier: sig.barrier,
            conn_id: sig.conn_id,
        }
    }

    /// Record a deterministic HTTP reply at the current simulation step.
    pub(crate) fn reply_to_guest_raw(
        &mut self,
        name: &str,
        node: usize,
        status: u16,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<()> {
        self.apply_interactive_fault(FaultKind::ControlRelease {
            name: name.to_string(),
            node: Some(node),
            status,
            content_type: Some(content_type.to_string()),
            body,
        })
    }

    pub(crate) fn reply_to_guest(
        &mut self,
        name: &str,
        node: usize,
        status: u16,
        payload: serde_json::Value,
    ) -> Result<()> {
        self.reply_to_guest_raw(
            name,
            node,
            status,
            "application/json",
            serde_json::to_vec(&payload)?,
        )
    }

    /// Lists recorded `http://falsim` guest signals with `seq > since_seq`.
    pub fn signals(&self, since_seq: u64) -> Vec<SessionSignal> {
        self.recorder
            .signals
            .iter()
            .filter(|s| s.seq > since_seq)
            .cloned()
            .map(|s| self.format_signal(s))
            .collect()
    }

    /// Reads captured lines for `node` on `stream` starting at `since`.
    pub fn logs(
        &self,
        node: &str,
        stream: LogStream,
        since: usize,
    ) -> Result<(Vec<String>, usize)> {
        let idx = self.node_index(node)?;
        let all = self.recorder.buffers[idx].lines(stream);
        let total = all.len();
        let slice = if since < total {
            all[since..].to_vec()
        } else {
            Vec::new()
        };
        Ok((slice, total))
    }

    /// Reads recorded network/fault events starting at `since`.
    pub fn net_events(&self, since: usize) -> (Vec<NetEvent>, usize) {
        let (events, next) = self.net_event_page(since, usize::MAX);
        (events.to_vec(), next)
    }

    pub(crate) fn net_event_page(&self, since: usize, limit: usize) -> (&[NetEvent], usize) {
        let events = &self.recorder.net_events;
        let start = since.min(events.len());
        let end = start.saturating_add(limit).min(events.len());
        (&events[start..end], end)
    }

    /// Reads a node's live paravirtual framebuffer directly from guest RAM
    /// (zero perturbation) and writes it to `out_path` (`.png`, `.bmp`, `.ppm`,
    /// `.raw`/`.bgr0`, `.jpg`, `.webp`).
    pub fn screenshot(
        &mut self,
        node: &str,
        out_path: &Path,
        timestamp_overlay: bool,
        input_overlay: bool,
    ) -> Result<ScreenshotResult> {
        let idx = self.node_index(node)?;
        let Some((info, pixels)) = self.cluster.read_node_framebuffer(idx)? else {
            bail!("node {node:?} was started without display=true (no paravirtual framebuffer)");
        };
        let mut scratch = Vec::new();
        pack_bgr0_frame(info.width, info.height, info.stride, &pixels, &mut scratch);
        let non_blank = scratch.iter().any(|&b| b != 0);
        let now_ns = self.cluster.cluster_ns();
        if input_overlay {
            let mut overlay =
                crate::video_overlay::HidOverlay::from_faults(&self.recorded_faults, idx);
            overlay.draw(&mut scratch, info.width, info.height, now_ns);
        }
        if timestamp_overlay {
            crate::video_overlay::draw_timestamp_hud(&mut scratch, info.width, info.height, now_ns);
        }
        write_bgr0_image(out_path, info.width, info.height, &scratch)?;
        Ok(ScreenshotResult {
            path: out_path.display().to_string(),
            width: info.width,
            height: info.height,
            cluster_ns: now_ns,
            cluster_step: self.cluster.cluster_step(),
            non_blank,
        })
    }

    /// Reads raw file bytes from a live node's filesystem via a non-destructive
    /// VM clone (zero perturbation to the live simulation!).
    pub(crate) fn cat_inspection(
        &mut self,
        node: &str,
        path: &str,
        pid: Option<u32>,
    ) -> Result<Inspection> {
        let idx = self.node_index(node)?;
        let (mut cloned, step) = self
            .cluster
            .clone_node_machine(idx, &self.recorder.node_records[idx])?;
        cat_on_machine(&mut cloned, step, pid, path)
    }

    /// Reads raw file bytes from a live node's filesystem via a non-destructive
    /// VM clone, enforcing stdout byte and execution step limits for guest calls.
    pub(crate) fn cat_inspection_bounded(
        &mut self,
        node: &str,
        path: &str,
        pid: Option<u32>,
        max_bytes: usize,
        max_steps: u64,
    ) -> Result<Inspection> {
        let idx = self.node_index(node)?;
        if self.prepared.cluster_config.nodes[idx]
            .config
            .sources
            .is_some()
        {
            self.guest_inspected_mounted_sources = true;
        }
        let (mut cloned, step) = self
            .cluster
            .clone_node_machine(idx, &self.recorder.node_records[idx])?;
        crate::inspect::cat_on_machine_bounded(
            &mut cloned,
            step,
            pid,
            path,
            Some(max_bytes),
            Some(max_steps),
        )
    }

    /// Reads a file from a live node's filesystem via a non-destructive VM
    /// clone (zero perturbation to the live simulation!).
    pub fn cat(&mut self, node: &str, path: &str, pid: Option<u32>) -> Result<CatResult> {
        cat_result_from_inspection(self.cat_inspection(node, path, pid)?)
    }

    /// Lists a directory inside a live node's filesystem via a non-destructive
    /// VM clone (zero perturbation to the live simulation!).
    pub fn files(&mut self, node: &str, path: &str, pid: Option<u32>) -> Result<FilesResult> {
        let idx = self.node_index(node)?;
        let (mut cloned, step) = self
            .cluster
            .clone_node_machine(idx, &self.recorder.node_records[idx])?;
        files_result_from_inspection(path, list_on_machine(&mut cloned, step, pid, path)?)
    }

    /// Like [`ClusterSession::files`], enforcing output byte and execution step
    /// limits for in-guest `/sim/files` calls.
    pub(crate) fn files_bounded(
        &mut self,
        node: &str,
        path: &str,
        pid: Option<u32>,
        max_bytes: usize,
        max_steps: u64,
    ) -> Result<FilesResult> {
        let idx = self.node_index(node)?;
        if self.prepared.cluster_config.nodes[idx]
            .config
            .sources
            .is_some()
        {
            self.guest_inspected_mounted_sources = true;
        }
        let (mut cloned, step) = self
            .cluster
            .clone_node_machine(idx, &self.recorder.node_records[idx])?;
        files_result_from_inspection(
            path,
            crate::inspect::list_on_machine_bounded(
                &mut cloned,
                step,
                pid,
                path,
                Some(max_bytes),
                Some(max_steps),
            )?,
        )
    }

    fn source_inputs(&mut self) -> Result<Vec<Option<falsim_store::Hash>>> {
        self.cluster.commit_source_inputs()?;
        self.prepared
            .cluster_config
            .nodes
            .iter()
            .map(|node| {
                node.config
                    .sources
                    .as_ref()
                    .map(|fs| fs.inputs())
                    .transpose()
            })
            .collect()
    }

    fn source_updates(&self, branch: &SessionBranchState) -> Vec<(i64, falsim_store::Hash)> {
        self.prepared
            .cluster_config
            .nodes
            .iter()
            .zip(&branch.source_inputs)
            .filter_map(|(node, input)| Some((node.config.sources.as_ref()?.branch?, (*input)?)))
            .collect()
    }

    fn manifest_with_inputs(
        &self,
        inputs: &[Option<falsim_store::Hash>],
    ) -> falsim_trace::cluster::ClusterManifest {
        let mut manifest = self.prepared.manifest.clone();
        for (node, input) in manifest.nodes.iter_mut().zip(inputs) {
            node.source_inputs = *input;
        }
        manifest
    }

    fn capture_branch_state(&mut self) -> Result<SessionBranchState> {
        self.capture_branch_state_with_keyframes(
            self.keyframes.clone(),
            self.callback_keyframe.clone(),
        )
    }

    fn capture_branch_state_with_keyframes(
        &mut self,
        keyframes: Vec<ClusterKeyframe>,
        callback_keyframe: Option<ClusterKeyframe>,
    ) -> Result<SessionBranchState> {
        let source_inputs = self.source_inputs()?;
        Ok(SessionBranchState {
            source_inputs,
            keyframes,
            callback_keyframe,
            node_encoders: self.cluster.node_encoders(),
            node_kf_parents: self.node_kf_parents.clone(),
            node_kf_boots: self.node_kf_boots.clone(),
            next_kf_ns: self.next_kf_ns,
            recorded_faults: self.recorded_faults.clone(),
            node_records: self.recorder.node_records.clone(),
            net_events: self.recorder.net_events.clone(),
            statuses: self.recorder.statuses.clone(),
            buffers: self.recorder.buffers.clone(),
            signals: self.recorder.signals.clone(),
            consumed_signals: self.recorder.consumed_signals.clone(),
            pending_guest_fork: self.recorder.pending_guest_fork.clone(),
            guest_reports: self.recorder.guest_reports.clone(),
            sim_events: self.recorder.sim_events.clone(),
            guest_ltl: self.recorder.guest_ltl.clone_for_branch(),
            ltl: self
                .recorder
                .ltl
                .as_ref()
                .map(falsim_trace::ltl::LiveMonitor::clone_for_branch),
            last_stop: self.last_stop,
            cluster_ns: self.cluster.cluster_ns(),
            cluster_step: self.cluster.cluster_step(),
        })
    }

    fn apply_branch_state(&mut self, branch: SessionBranchState) {
        self.recorder.init_marks = SessionRecorder::rebuild_init_marks(&branch.node_records);
        self.recorder.node_slice_ns = vec![branch.cluster_ns; self.recorder.node_names.len()];
        self.recorder.node_records = branch.node_records;
        self.recorder.net_events = branch.net_events;
        self.recorder.statuses = branch.statuses;
        self.recorder.buffers = branch.buffers;
        self.recorder.signals = branch.signals;
        self.recorder.consumed_signals = branch.consumed_signals;
        self.recorder.next_mark_signal_seq = next_mark_signal_seq(&self.recorder.signals);
        self.recorder.pending_guest_control.clear();
        self.recorder.pending_guest_fork = branch.pending_guest_fork;
        self.recorder.guest_reports = branch.guest_reports;
        self.recorder.sim_events = branch.sim_events;
        self.recorder.guest_ltl = branch.guest_ltl.clone_for_branch();
        self.recorder.ltl = branch.ltl.map(|mon| mon.clone_for_branch());
        self.recorded_faults = branch.recorded_faults;
        self.keyframes = branch.keyframes;
        self.callback_keyframe = branch.callback_keyframe;
        self.node_kf_parents = branch.node_kf_parents;
        self.node_kf_boots = branch.node_kf_boots;
        self.next_kf_ns = branch.next_kf_ns;
        self.last_stop = branch.last_stop;
    }

    /// Captures a named whole-cluster snapshot (VMs + switch + recorded faults
    /// + log buffers) that can be restored later to branch timelines.
    pub fn snapshot(&mut self, name: Option<String>) -> Result<(String, u64, u64)> {
        let (label, snap) = self.capture_session_snapshot(name)?;
        let ns = snap.branch.cluster_ns;
        let step = snap.branch.cluster_step;
        self.snapshots.insert(label.clone(), snap);
        Ok((label, ns, step))
    }

    fn capture_session_snapshot(
        &mut self,
        name: Option<String>,
    ) -> Result<(String, SessionSnapshot)> {
        self.capture_keyframe_now()?;
        let label = name.unwrap_or_else(|| {
            let id = self.next_snap_id;
            self.next_snap_id += 1;
            format!("snap-{id}")
        });
        let snap = SessionSnapshot {
            branch: self.capture_branch_state()?,
        };
        Ok((label, snap))
    }

    fn write_staged_snapshot(
        &self,
        label: Option<&str>,
        snap: &SessionSnapshot,
        path: &Path,
    ) -> Result<(u64, u64)> {
        static SNAP_STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        ensure_no_host_ltl(&snap.branch)?;
        if let Some(store) = self.store.as_ref() {
            store.sync()?;
        }
        let b = &snap.branch;
        let cluster_ns = b.cluster_ns;
        let cluster_step = b.cluster_step;

        let mut page_hashes = Vec::new();
        let mut _images = Vec::new();
        for ckf in &b.keyframes {
            crate::cluster::collect_keyframe_live_assets(ckf, &mut page_hashes, &mut _images)?;
        }

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        create_dir_all_and_sync(parent)?;

        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot");
        let seq = SNAP_STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        let staged_db = parent.join(format!(".{stem}.{pid}.{seq}.sqlite.tmp"));
        let staged_chunks = snapshot_chunks_dir(&staged_db);

        struct SnapStageGuard {
            db: Option<PathBuf>,
            chunks: Option<PathBuf>,
        }
        impl Drop for SnapStageGuard {
            fn drop(&mut self) {
                if let Some(p) = self.db.take() {
                    crate::session_db::remove_snapshot_artifacts(&p);
                }
                if let Some(c) = self.chunks.take() {
                    let _ = fs::remove_dir_all(&c);
                }
            }
        }
        let mut guard = SnapStageGuard {
            db: Some(staged_db.clone()),
            chunks: Some(staged_chunks.clone()),
        };

        export_pages_to_chunks_dir(&page_hashes, &self.layered_pages(), &staged_chunks)?;

        let state = SavedSessionState {
            manifest_json: None,
            node_encoders: b.node_encoders.clone(),
            node_kf_parents: b.node_kf_parents.clone(),
            node_kf_boots: b.node_kf_boots.clone(),
            next_kf_ns: b.next_kf_ns,
            recorded_faults_json: serde_json::to_string(&b.recorded_faults)?,
            statuses: b.statuses.clone(),
            buffers: b.buffers.clone(),
            signals: b.signals.clone(),
            consumed_signals: b.consumed_signals.clone(),
            guest_reports_json: serde_json::to_string(&b.guest_reports)?,
            pending_guest_fork: b.pending_guest_fork.iter().cloned().collect(),
            sim_events_json: serde_json::to_string(&b.sim_events)?,
            guest_ltl_json: serde_json::to_string(&b.guest_ltl)?,
        };
        let state_bytes = encode_session_state(&state)?;

        {
            let mut db = SessionDb::create(&staged_db, "snapshot")?;
            let manifest = self.manifest_with_inputs(&b.source_inputs);
            crate::cluster::visit_sources(
                &cluster_db_path(&self.tree_dir),
                &manifest,
                &b.keyframes,
                Some(&staged_db),
            )?;
            db.write_cluster_manifest(&manifest)?;
            db.write_net_events(SNAPSHOT_STREAM_RUN_ID, &b.net_events)?;
            db.write_node_traces(SNAPSHOT_STREAM_RUN_ID, &b.node_records)?;
            let mut parent_snap_id: Option<i64> = None;
            for ckf in &b.keyframes {
                let encoded = encode_keyframe(ckf)?;
                let snap_id = db.insert_snapshot(
                    parent_snap_id,
                    None,
                    SNAPSHOT_KIND_KEYFRAME,
                    None,
                    ckf.cluster_ns,
                    ckf.cluster_step,
                    &encoded,
                )?;
                parent_snap_id = Some(snap_id);
            }
            db.insert_snapshot(
                parent_snap_id,
                None,
                SNAPSHOT_KIND_SAVED,
                label,
                cluster_ns,
                cluster_step,
                &state_bytes,
            )?;
            db.seal_single_file()?;
        }

        // Register and durably fsync the GC root marker BEFORE publishing the
        // final snapshot files so neither a crash nor a concurrent writer can
        // leave an unregistered snapshot on disk (#1013, #1066, #1136, #1137).
        let _ = register_snapshot_root(&self.home, path, false)?;
        let staged_chunks_opt = staged_chunks.is_dir().then_some(staged_chunks.as_path());
        publish_staged_snapshot_files(&staged_db, staged_chunks_opt, path)?;
        guard.db = None;
        guard.chunks = None;
        sync_parent_dir(path)?;
        Ok((cluster_ns, cluster_step))
    }

    /// Publish the snapshot and cache reference together. Returning the decoded
    /// state lets all branches start without rereading the streams from SQLite.
    pub(crate) fn persist_fork(
        &mut self,
        label: Option<&str>,
        key: Option<&str>,
        request: impl FnOnce(Option<startup::Prefixes>) -> Result<String>,
    ) -> Result<(i64, DecodedSavedSnapshot)> {
        self.capture_keyframe_now()?;
        let branch = self.capture_branch_state()?;
        let mut db = self.snapshot_db()?;
        let mut digests = Vec::new();
        let (id, fingerprint) = db.snapshot_transaction(|writer| {
            let json = if key.is_some() {
                Some(request(self.publish_startup(writer, &mut digests)?)?)
            } else {
                None
            };
            let cache = key.map(|key| crate::session_db::CacheEntry {
                key,
                fork_request: json.as_deref(),
            });
            self.write_tree_branch(writer, SNAPSHOT_KIND_SAVED, label, &branch, cache)
        })?;
        let manifest = self.manifest_with_inputs(&branch.source_inputs);
        self.commit_warm_cuts(digests);
        let mut decoded = Self::decode_branch(manifest, branch);
        decoded.fingerprint = Some(fingerprint);
        Ok((id, decoded))
    }

    fn snapshot_db(&self) -> Result<SessionDb> {
        if let Some(store) = self.store.as_ref() {
            store.sync()?;
        }
        SessionDb::open_readwrite(&cluster_db_path(&self.tree_dir))
    }

    /// Persist either the current state or a previously captured handle without
    /// rewinding a running cluster or exporting a second page store.
    pub(crate) fn persist_snapshot(
        &mut self,
        name: Option<String>,
        key: Option<&str>,
        existing: bool,
    ) -> Result<(String, u64, u64, i64)> {
        let (label, snap) = if existing {
            let label = name.context("missing snapshot name")?;
            let snap = self
                .snapshots
                .get(&label)
                .context("unknown snapshot")?
                .clone();
            (label, snap)
        } else {
            self.capture_session_snapshot(name)?
        };
        let cache = key.map(|key| crate::session_db::CacheEntry {
            key,
            fork_request: None,
        });
        let ns = snap.branch.cluster_ns;
        let step = snap.branch.cluster_step;
        let (id, _) = self.snapshot_db()?.snapshot_transaction(|writer| {
            self.write_tree_branch(
                writer,
                SNAPSHOT_KIND_SAVED,
                Some(&label),
                &snap.branch,
                cache,
            )
        })?;
        if !existing {
            self.snapshots.insert(label.clone(), snap);
        }
        Ok((label, ns, step, id))
    }

    fn write_tree_branch(
        &self,
        writer: &mut crate::session_db::SnapshotWriter<'_>,
        kind: &'static str,
        label: Option<&str>,
        branch: &SessionBranchState,
        cache: Option<crate::session_db::CacheEntry<'_>>,
    ) -> Result<(i64, String)> {
        let manifest = self.manifest_with_inputs(&branch.source_inputs);
        let parent_snap_id = if kind == SNAPSHOT_KIND_STARTUP {
            None
        } else {
            ensure_no_host_ltl(branch)?;
            self.parent_snap_id
        };
        let manifest_json = serde_json::to_string(&manifest)?;
        let state = SavedSessionState {
            manifest_json: Some(manifest_json),
            node_encoders: branch.node_encoders.clone(),
            node_kf_parents: branch.node_kf_parents.clone(),
            node_kf_boots: branch.node_kf_boots.clone(),
            next_kf_ns: branch.next_kf_ns,
            recorded_faults_json: serde_json::to_string(&branch.recorded_faults)?,
            statuses: branch.statuses.clone(),
            buffers: branch.buffers.clone(),
            signals: branch.signals.clone(),
            consumed_signals: branch.consumed_signals.clone(),
            guest_reports_json: serde_json::to_string(&branch.guest_reports)?,
            pending_guest_fork: branch.pending_guest_fork.iter().cloned().collect(),
            sim_events_json: serde_json::to_string(&branch.sim_events)?,
            guest_ltl_json: serde_json::to_string(&branch.guest_ltl)?,
        };
        let state_bytes = encode_session_state(&state)?;

        let encoded = branch
            .keyframes
            .iter()
            .map(|ckf| Ok((ckf.cluster_ns, ckf.cluster_step, encode_keyframe(ckf)?)))
            .collect::<Result<Vec<_>>>()?;
        let digest = {
            startup::digest(
                &state_bytes,
                encoded
                    .iter()
                    .map(|(ns, step, bytes)| (*ns, *step, bytes.as_slice())),
                &branch.net_events,
                &branch.node_records,
            )
        };
        let id = writer.write_fork_snapshot(
            ForkSnapshot {
                kind,
                cache,
                parent_id: parent_snap_id,
                label: if kind == SNAPSHOT_KIND_STARTUP {
                    Some(&digest)
                } else {
                    label
                },
                ns: branch.cluster_ns,
                step: branch.cluster_step,
                payload: &state_bytes,
            },
            &encoded,
            &branch.net_events,
            &branch.node_records,
        )?;
        Ok((id, digest))
    }

    /// Callback children are temporary. Share the frozen pages in a single
    /// compacted standalone keyframe without growing `self.keyframes` or
    /// persisting keyframes when `--no-keyframes` (`Keyframes::Skip`) is set.
    pub(crate) fn callback_snapshot(&mut self) -> Result<DecodedSavedSnapshot> {
        if self.recorder.ltl.is_some() {
            bail!(
                "callback forks cannot check in-process LTL properties; use a guest monitor or remove them"
            );
        }
        let step = self.cluster.cluster_step();
        let ns = self.cluster.cluster_ns();
        let compacted = if let Some(cb) = self.callback_keyframe.as_mut()
            && cb.cluster_step == step
        {
            if cb.cluster_ns != ns {
                cb.cluster_ns = ns;
                cb.switch = self.cluster.switch_snapshot();
                cb.switch_config = self.cluster.switch_config().clone();
            }
            cb.clone()
        } else if self.callback_keyframe.is_none()
            && let Some((last, prefix)) = self.keyframes.split_last()
            && last.cluster_step == step
        {
            let mut tail = last.clone();
            if tail.cluster_ns != ns {
                tail.cluster_ns = ns;
                tail.switch = self.cluster.switch_snapshot();
                tail.switch_config = self.cluster.switch_config().clone();
            }
            compact_cluster_keyframe(prefix, tail)
        } else {
            let delta = self.capture_raw_keyframe(None)?;
            let base = match self.callback_keyframe.as_ref() {
                Some(cb) => std::slice::from_ref(cb),
                None => self.keyframes.as_slice(),
            };
            let compacted = compact_cluster_keyframe(base, delta);
            self.callback_keyframe = Some(compacted.clone());
            compacted
        };
        if let Some(store) = &self.store {
            store.sync()?;
        }
        let branch = self.capture_branch_state_with_keyframes(vec![compacted], None)?;
        Ok(Self::decode_branch(
            self.manifest_with_inputs(&branch.source_inputs),
            branch,
        ))
    }

    fn decode_branch(
        manifest: falsim_trace::cluster::ClusterManifest,
        branch: SessionBranchState,
    ) -> DecodedSavedSnapshot {
        let mut keyframes = branch.keyframes;
        for ckf in &mut keyframes {
            crate::cluster::hydrate_node_monitor_idle(ckf);
        }
        DecodedSavedSnapshot {
            images: Default::default(),
            fingerprint: None,
            manifest,
            keyframes,
            node_encoders: branch.node_encoders,
            node_kf_parents: branch.node_kf_parents,
            node_kf_boots: branch.node_kf_boots,
            next_kf_ns: branch.next_kf_ns,
            recorded_faults: branch.recorded_faults,
            node_records: branch.node_records,
            net_events: branch.net_events,
            statuses: branch.statuses,
            buffers: branch.buffers,
            signals: branch.signals,
            consumed_signals: branch.consumed_signals,
            guest_reports: branch.guest_reports,
            pending_guest_fork: branch.pending_guest_fork.into_iter().collect(),
            sim_events: branch.sim_events,
            guest_ltl: branch.guest_ltl,
        }
    }

    /// Exports a named (or newly captured) whole-cluster snapshot to `path`
    /// (a self-contained SQLite DB + sibling `<path>.chunks/` local store) so
    /// independent parallel worker processes can start directly from it via
    /// [`ClusterSession::start_from_snapshot`].
    pub fn save_snapshot(
        &mut self,
        name: Option<String>,
        path: &Path,
    ) -> Result<(String, u64, u64)> {
        // Reject non-file targets (such as existing directories) BEFORE
        // capturing a new snapshot, creating directories, or writing any GC
        // root marker (#1157, #1210).
        if let Ok(meta) = fs::symlink_metadata(path) {
            let ft = meta.file_type();
            if !ft.is_file() && !ft.is_symlink() {
                bail!(
                    "snapshot destination {} is not a regular file",
                    path.display()
                );
            }
        }
        // Stage any newly captured snapshot locally and only publish its label
        // into `self.snapshots` after export succeeds (#1210).
        let (label, staged_new) = match name {
            Some(ref existing) if self.snapshots.contains_key(existing) => (existing.clone(), None),
            other => {
                let (lbl, snap) = self.capture_session_snapshot(other)?;
                (lbl, Some(snap))
            }
        };
        let snap = match staged_new.as_ref() {
            Some(s) => s,
            None => self
                .snapshots
                .get(&label)
                .with_context(|| format!("unknown cluster snapshot {label:?}"))?,
        };
        let (cluster_ns, cluster_step) = self.write_staged_snapshot(Some(&label), snap, path)?;
        if let Some(new_snap) = staged_new {
            self.snapshots.insert(label.clone(), new_snap);
        }
        Ok((label, cluster_ns, cluster_step))
    }

    /// Rewinds the entire live cluster back to a previously captured named
    /// snapshot, ready to explore an alternate timeline.
    pub fn restore(&mut self, name: &str) -> Result<(u64, u64)> {
        let snap = self
            .snapshots
            .get(name)
            .with_context(|| format!("unknown cluster snapshot {name:?}"))?
            .clone();

        // Roll back the live cluster in place (rewriting only pages dirtied
        // since the snapshot on nodes whose boot_count matches) BEFORE
        // replacing the session recorder.
        let pages = LayeredPages {
            local: self.store.as_ref(),
            ancestor: None,
        };
        falsim_store::source::Objects::restore_heads(
            &cluster_db_path(&self.tree_dir),
            &self.source_updates(&snap.branch),
            || {
                self.cluster.restore_in_place(
                    &snap.branch.keyframes,
                    &pages,
                    &snap.branch.node_records,
                )
            },
        )?;
        self.cluster.set_node_encoders(&snap.branch.node_encoders);

        let ns = snap.branch.cluster_ns;
        let step = snap.branch.cluster_step;
        // Commit the rewound session state only after restore succeeded.
        self.apply_branch_state(snap.branch);
        // Restoring a snapshot resets every machine's checkpoint tree; drop
        // pre-restore named checkpoint handles so rewind returns a recoverable
        // error instead of targeting an invalidated tree (#1163).
        self.checkpoints.clear();
        Ok((ns, step))
    }

    /// Captures a fast, zero-disk in-RAM checkpoint of the entire live cluster
    /// (vCPUs, dirty-tracked RAM pages, CoW disks, switch state, and session
    /// recorder) for sub-millisecond [`ClusterSession::rewind`] branching.
    pub fn checkpoint(&mut self, name: Option<String>) -> Result<(String, u64, u64)> {
        let branch = self.capture_branch_state()?;
        let cp_id = self.cluster.checkpoint()?;
        let label = name.unwrap_or_else(|| {
            let id = self.next_cp_id;
            self.next_cp_id += 1;
            format!("cp-{id}")
        });
        let ns = branch.cluster_ns;
        let step = branch.cluster_step;
        self.checkpoints
            .insert(label.clone(), SessionCheckpoint { id: cp_id, branch });
        Ok((label, ns, step))
    }

    /// Rewinds the live cluster in place back to a named in-RAM checkpoint
    /// created by [`ClusterSession::checkpoint`], optionally applying fresh
    /// [`BranchConfig`] perturbations (RNG seed, preemption schedule, nemesis,
    /// buggify, link overrides, and disk faults).
    pub fn rewind(
        &mut self,
        name: &str,
        branch: Option<&BranchConfig>,
    ) -> Result<(u64, u64, usize)> {
        let cp = self
            .checkpoints
            .get(name)
            .with_context(|| format!("unknown cluster checkpoint {name:?}"))?
            .clone();
        self.rewind_checkpoint(cp, branch)
    }

    fn rewind_checkpoint(
        &mut self,
        cp: SessionCheckpoint,
        branch: Option<&BranchConfig>,
    ) -> Result<(u64, u64, usize)> {
        struct BranchNetCollector(Vec<NetEvent>);
        impl ClusterObserver for BranchNetCollector {
            fn net_event(&mut self, event: &NetEvent) {
                self.0.push(event.clone());
            }
        }
        let mut branch_events = BranchNetCollector(Vec::new());
        let stats = match branch {
            Some(b) => self
                .cluster
                .rewind_with_branch_observed(cp.id, b, &mut branch_events),
            None => self.cluster.rewind(cp.id),
        }?;
        // Nodes that rebooted or were replaced inline during `branch` already
        // hold fresh encoders with `reset_switches_next`/`reset_io_next` armed;
        // do not overwrite them with the pre-reboot checkpoint's encoders (#8298).
        let rebooted_nodes: BTreeSet<usize> = branch_events
            .0
            .iter()
            .filter_map(|ev| match *ev {
                NetEvent::NodeRestart { node, .. } | NetEvent::NodeReplace { node, .. } => {
                    Some(node)
                }
                _ => None,
            })
            .collect();
        self.cluster
            .set_node_encoders_skipping(&cp.branch.node_encoders, &rebooted_nodes);
        let pre_ns = cp.branch.cluster_ns;
        let pre_step = cp.branch.cluster_step;
        self.apply_branch_state(cp.branch);
        if let Some(b) = branch {
            for ev in branch_events.0 {
                self.recorder.record_net(&ev);
            }
            self.recorded_faults.push(ScheduledFault {
                at_ns: pre_ns,
                at_step: Some(pre_step),
                kind: FaultKind::ApplyBranch {
                    branch: Box::new(b.clone()),
                },
            });
        }
        Ok((
            self.cluster.cluster_ns(),
            self.cluster.cluster_step(),
            stats.pages_rewritten,
        ))
    }

    pub(crate) fn record_to_completion(
        &mut self,
        wall_timeout: Option<Duration>,
    ) -> Result<ClusterRun> {
        if self.recorder.echo {
            self.recorder.line_echo = Some(vec![Default::default(); self.node_names.len()]);
        }
        self.advance(None, None, wall_timeout)?;
        if let Some(lines) = self.recorder.line_echo.take() {
            for (name, mut streams) in self.node_names.iter().zip(lines) {
                crate::cluster::flush_echo_buf(&mut streams[0], |line| println!("[{name}] {line}"));
                crate::cluster::flush_echo_buf(&mut streams[1], |line| {
                    eprintln!("[{name}] {line}")
                });
            }
        }
        self.finish_recording(None, None, |_, _| true, true)?
            .context("unconditional recording skipped publication")
    }

    /// Finalizes the session on disk as a standalone, bit-for-bit replayable
    /// [`ClusterRun`].
    pub fn finish(
        &mut self,
        verdict_override: Option<bool>,
        failure_reason: Option<String>,
    ) -> Result<ClusterRun> {
        self.finish_if(verdict_override, failure_reason, |_, _| true)?
            .ok_or_else(|| anyhow::anyhow!("unconditional finish skipped publication"))
    }

    /// Evaluates the session's final verdict and stop reason in memory and
    /// publishes a recording only when `should_publish` returns `true`. GC
    /// can reclaim any staged pages that no other recording references.
    pub fn finish_if(
        &mut self,
        verdict_override: Option<bool>,
        failure_reason: Option<String>,
        should_publish: impl FnOnce(&ClusterVerdict, ClusterStop) -> bool,
    ) -> Result<Option<ClusterRun>> {
        self.finish_recording(verdict_override, failure_reason, should_publish, false)
    }

    fn finish_recording(
        &mut self,
        verdict_override: Option<bool>,
        failure_reason: Option<String>,
        should_publish: impl FnOnce(&ClusterVerdict, ClusterStop) -> bool,
        prepared_run: bool,
    ) -> Result<Option<ClusterRun>> {
        if self.finished {
            bail!("cluster session is already finished");
        }
        self.cluster.verify_base_disks()?;

        if self.keyframes_mode == Keyframes::Take {
            self.capture_keyframe_now()?;
        }
        if let Some(store) = self.store.as_ref() {
            store.sync()?;
        }

        let final_ns = self.cluster.cluster_ns();
        let final_step = self.cluster.cluster_step();
        let wall_ms = self.started.elapsed().as_millis() as u64;

        // Fold all recorded interactive faults & barriers into network_json so
        // `falsim replay` reproduces the exact session standalone.
        let mut net_cfg: NetSwitchConfig =
            serde_json::from_value(self.prepared.manifest.network_json.clone())?;
        net_cfg.faults.extend(self.recorded_faults.clone());
        net_cfg
            .faults
            .sort_by_key(|f| (f.at_ns, f.at_step.unwrap_or(0)));
        let network_json = serde_json::to_value(&net_cfg)?;

        let stop_when = parse_stop_when(Some(&self.prepared.manifest.stop_when), false)?;
        let source_inputs = self.source_inputs()?;
        let mut manifest = self.manifest_with_inputs(&source_inputs);
        let id = if (prepared_run
            || (self.prepared.manifest.nodes.len() == 1
                && self.prepared.manifest.nodes[0].command.is_some()))
            && self.recorded_faults.is_empty()
            && manifest
                .nodes
                .iter()
                .all(|node| node.source_inputs.is_none())
        {
            self.prepared.id.clone()
        } else {
            compute_cluster_id(
                &manifest.nodes,
                &network_json,
                stop_when,
                if prepared_run && self.recorded_faults.is_empty() {
                    manifest.max_virtual_ns
                } else {
                    Some(final_ns)
                },
                self.prepared.manifest.slice_ns,
            )
        };

        let id = recording_id(&self.tree_dir, &id)?;
        let dir = self.home.clusters().join(id.as_str());

        // Compute per-node verdicts and cluster verdict purely in memory first,
        // so exploration trials matching the baseline verdict can skip writing
        // trace/network/manifest files to disk completely.
        let outcome = self.cluster.current_outcome(self.last_stop);
        let mut node_results = Vec::with_capacity(self.node_names.len());
        let mut failure_reasons = Vec::new();

        for (idx, nm) in self.prepared.manifest.nodes.iter().enumerate() {
            let trace = Trace::decode(&self.recorder.node_records[idx])?;
            let no = &outcome.nodes[idx];
            let status = self.recorder.statuses[idx];
            let role = parse_role(Some(&nm.role))?;
            let node_verdict = if let Some(stop) = nm.command.as_ref().and_then(|c| c.stop.as_ref())
            {
                Verdict::judge(stop, status, &nm.spec.job.outputs, &trace)
            } else {
                judge_cluster_node(role, stop_when, outcome.stop, status, no.crashed, &trace)
            };
            if let Verdict::Failed { reasons } = &node_verdict {
                for r in reasons {
                    failure_reasons.push(format!("node {}: {}", nm.name, format_reason(r)));
                }
            }
            node_results.push(ClusterNodeResult {
                name: nm.name.clone(),
                role: nm.role.clone(),
                steps: no.steps,
                local_ns: no.local_ns,
                boot_count: no.boot_count,
                incarnation: no.incarnation,
                status,
                verdict: node_verdict,
            });
        }
        crate::cluster::append_cluster_stop_failure(outcome.stop, stop_when, &mut failure_reasons);

        let before_checks = failure_reasons.len();
        crate::recovery::check(
            net_cfg.recovery_at_ns,
            &outcome,
            &self.recorder.signals,
            &mut failure_reasons,
        );
        // A fail-fast violation stops the run before its driver can resolve
        // what it armed. The exploration judge makes the same exception.
        if let Some(gates) = &self.recorder.interventions
            && !self.recorder.should_stop_ltl_fail_fast()
        {
            gates.check(&mut failure_reasons);
        }
        self.recorder.audits.check(&mut failure_reasons);
        let budget_cutoff = matches!(
            outcome.stop,
            ClusterStop::MaxVirtualTime | ClusterStop::TimedOut
        );
        let host_fail_fast = self
            .recorder
            .ltl
            .as_ref()
            .is_some_and(|m| m.monitor().should_stop_fail_fast());
        let mut ltl_results = self
            .recorder
            .ltl
            .as_mut()
            .map(|mon| mon.finalize(final_ns, budget_cutoff))
            .unwrap_or_default();
        ltl_results.extend(self.recorder.guest_ltl.finalize(
            final_ns,
            budget_cutoff,
            host_fail_fast,
            &self.recorder.sim_events,
            &self.node_names,
        ));
        for res in &ltl_results {
            for v in &res.violations {
                failure_reasons.push(v.to_string());
            }
        }
        let verdict = match verdict_override {
            Some(true) if before_checks == failure_reasons.len() => ClusterVerdict::Passed,
            Some(true) => ClusterVerdict::Failed { reasons: failure_reasons },
            Some(false) => {
                if let Some(reason) = failure_reason {
                    failure_reasons.insert(0, reason);
                } else if failure_reasons.is_empty() {
                    failure_reasons.push("marked failed by controller script".into());
                }
                ClusterVerdict::Failed {
                    reasons: failure_reasons,
                }
            }
            None => {
                if let Some(reason) = failure_reason {
                    failure_reasons.push(reason);
                }
                if failure_reasons.is_empty() {
                    ClusterVerdict::Passed
                } else {
                    ClusterVerdict::Failed {
                        reasons: failure_reasons,
                    }
                }
            }
        };

        if !should_publish(&verdict, outcome.stop) {
            self.finished = true;
            return Ok(None);
        }

        let skip_disk = !self.force_record
            && self.keyframes_mode == Keyframes::Skip
            && match std::env::var("FALSIM_SKIP_RECORD_IF_PASSED").as_deref() {
                Ok("all" | "*") => true,
                Ok("1" | "true") => verdict.passed(),
                Ok("0" | "false") => !verdict.passed(),
                _ => false,
            };
        self.last_recorded = !skip_disk;

        let mut encoded_kfs: Vec<(u64, u64, Vec<u8>)> = Vec::new();
        let trace_hash = if skip_disk {
            None
        } else {
            if !self.keyframes.is_empty() {
                let mut pinned_faults: Vec<&ScheduledFault> = net_cfg
                    .faults
                    .iter()
                    .filter(|f| f.at_step.is_some())
                    .collect();
                pinned_faults.sort_by_key(|f| (f.at_step.unwrap_or(0), f.at_ns));

                for ckf in &self.keyframes {
                    // `next_timed_fault_idx` was already tracked live on the switch.
                    // Advance `next_pinned_fault_idx` to the count of interactive
                    // faults whose `at_step < ckf.cluster_step` (each `apply_fault_now`
                    // records `at_step = S` and immediately bumps `cluster_step` to
                    // `S + 1`, so strictly `<` is exact even for snapshot -> fault ->
                    // snapshot sequences). Also sync `switch_config.faults` with the
                    // full folded fault schedule so historical keyframe restores
                    // fire interactive faults recorded after the keyframe.
                    let mut out_ckf = ckf.clone();
                    out_ckf.switch.next_pinned_fault_idx = pinned_faults
                        .iter()
                        .take_while(|f| f.at_step.is_some_and(|s| s < out_ckf.cluster_step))
                        .count();
                    out_ckf.switch_config.faults = net_cfg.faults.clone();
                    encoded_kfs.push((
                        out_ckf.cluster_ns,
                        out_ckf.cluster_step,
                        encode_keyframe(&out_ckf)?,
                    ));
                }
            }
            Some(compute_trace_hash_in_memory(
                &self.recorder.net_events,
                &self.recorder.node_records,
            ))
        };

        manifest.id = id.clone();
        // Keep the configured budget for future forks. The outcome records
        // the exact stop time paired with stop_at_step for replay.
        manifest.stop_at_step = Some(final_step);
        manifest.network_json = network_json;
        manifest.outcome = Some(ClusterRunOutcome {
            stop: format!("{:?}", outcome.stop),
            cluster_ns: final_ns,
            cluster_step: final_step,
            wall_ms,
            nodes: node_results,
            tx_frames: outcome.net_stats.tx_frames,
            delivered_frames: outcome.net_stats.delivered_frames,
            dropped_frames: outcome.net_stats.dropped_frames,
            duplicated_frames: outcome.net_stats.duplicated_frames,
            partitions: outcome.net_stats.partitions,
            crashes: outcome.net_stats.crashes,
            restarts: outcome.net_stats.restarts,
            replacements: outcome.replacements,
            ltl_results,
        });
        manifest.verdict = verdict;
        manifest.trace_hash = trace_hash;
        manifest.probes = self.cluster.probes()?;
        manifest.buggify_sites = self.cluster.buggify_sites()?;

        let final_run_dir = if skip_disk {
            dir
        } else {
            let tree_dir = self.tree_dir.clone();
            // Shared fork-tree fast path: every RAM/disk chunk is already in
            // `tree_dir/chunks/`; just record this leaf's metadata, keyframes,
            // and chunked traces into `tree_dir/falsim.sqlite` in one short
            // WAL transaction (zero page copying).
            let mut db = SessionDb::open_readwrite(&cluster_db_path(&tree_dir))?;
            db.write_run_recording(
                &manifest,
                self.parent_snap_id,
                &encoded_kfs,
                &self.recorder.net_events,
                &self.recorder.node_records,
                false,
            )?;
            tree_dir
        };
        self.finished = true;

        // If launched by `falsim check -- <script>`, report the
        // recorded run ID and verdict back to the check coordinator.
        if !self.suppress_result_file
            && let Ok(result_file) = std::env::var("FALSIM_RESULT_FILE")
            && !result_file.is_empty()
        {
            let report = serde_json::json!({
                "id": manifest.id.as_str(),
                "passed": manifest.verdict.passed(),
                "cluster_ns": final_ns,
                "recorded": !skip_disk,
                "tx_frames": outcome.net_stats.tx_frames,
                "dropped_frames": outcome.net_stats.dropped_frames,
            });
            let _ = crate::image::write_atomic(
                &PathBuf::from(result_file),
                &serde_json::to_vec(&report)?,
            );
        }

        Ok(Some(ClusterRun {
            dir: final_run_dir,
            manifest,
        }))
    }
}

pub(crate) fn cat_result_from_inspection(insp: Inspection) -> Result<CatResult> {
    use base64::Engine;
    match insp {
        Inspection::Contents(bytes) => {
            let text = String::from_utf8(bytes.clone()).ok();
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            Ok(CatResult {
                found: true,
                content: text,
                content_base64: Some(b64),
                error: None,
            })
        }
        Inspection::NotFound(msg) | Inspection::Failed(msg) => Ok(CatResult {
            found: false,
            content: None,
            content_base64: None,
            error: Some(msg),
        }),
    }
}

pub(crate) fn files_result_from_inspection(path: &str, insp: Inspection) -> Result<FilesResult> {
    match insp {
        Inspection::Contents(bytes) => {
            let Some(listing) = Listing::parse(&bytes) else {
                bail!("VM returned malformed directory listing for {path}");
            };
            let entries = listing
                .entries
                .into_iter()
                .map(|e| FileEntry {
                    path: e.path,
                    kind: format!("{:?}", e.kind).to_lowercase(),
                    mode: e.mode,
                    size: e.size,
                    target: e.target,
                })
                .collect();
            Ok(FilesResult {
                found: true,
                entries,
                error: None,
            })
        }
        Inspection::NotFound(msg) | Inspection::Failed(msg) => Ok(FilesResult {
            found: false,
            entries: Vec::new(),
            error: Some(msg),
        }),
    }
}

/// Resolves the absolute path for `path` and writes an atomic BLAKE3-named GC
/// root marker under `home.snapshot_roots()` storing exact raw `OsStr` bytes.
///
/// When `follow_leaf_symlink` is `false` (for `save_snapshot`, where
/// `write_atomic` replaces `path` itself via rename), only the parent directory
/// is canonicalized so saving over a symlink registers the symlink path rather
/// than its old target (#1066). Returns `(root_file_path, created_new)`.
fn register_snapshot_root(
    home: &Home,
    path: &Path,
    follow_leaf_symlink: bool,
) -> Result<(PathBuf, bool)> {
    use std::os::unix::ffi::OsStrExt;

    let canonical = if follow_leaf_symlink {
        fs::canonicalize(path).unwrap_or_else(|_| resolve_parent_only(path))
    } else {
        resolve_parent_only(path)
    };
    let roots_dir = home.snapshot_roots();
    create_dir_all_and_sync(&roots_dir)?;
    let path_bytes = canonical.as_os_str().as_bytes();
    let root_file = roots_dir.join(format!("{}.root", blake3::hash(path_bytes).to_hex()));
    let existed = root_file.exists();
    crate::image::write_atomic(&root_file, path_bytes)?;
    sync_parent_dir(&root_file)?;
    Ok((root_file, !existed))
}

/// Creates `dir` and any missing parent directories, then fsyncs every newly
/// created directory entry in its parent so newly created directory chains are
/// durable across sudden host power loss (#1166).
fn create_dir_all_and_sync(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    let mut missing = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    if missing.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(&abs)?;
    for created in missing.iter().rev() {
        sync_parent_dir(created)?;
    }
    let f = File::open(&abs)
        .with_context(|| format!("opening directory {} for sync", abs.display()))?;
    f.sync_all()
        .with_context(|| format!("syncing directory {}", abs.display()))?;
    Ok(())
}

fn sync_parent_dir(path: &Path) -> Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let f =
        File::open(dir).with_context(|| format!("opening directory {} for sync", dir.display()))?;
    f.sync_all()
        .with_context(|| format!("syncing directory {}", dir.display()))
}

fn resolve_parent_only(path: &Path) -> PathBuf {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
        }
        _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    match path.file_name() {
        Some(name) => parent.join(name),
        None => path.to_path_buf(),
    }
}

fn decode_exit_code(raw: i32) -> i32 {
    match falsim_trace::ending::ExitStatus::from_wait(raw) {
        falsim_trace::ending::ExitStatus::Code(c) => c as i32,
        falsim_trace::ending::ExitStatus::Signal { signo, .. } => 128 + signo as i32,
    }
}

fn is_strictly_sorted_pages(pages: &[(u32, [u8; 32])]) -> bool {
    pages.windows(2).all(|w| w[0].0 < w[1].0)
}

/// Folds `delta` page hashes on top of `base`, omitting zeroed pages and
/// returning a strictly sorted non-zero page table.
fn merge_sorted_pages(
    base: &[(u32, [u8; 32])],
    delta: &[(u32, [u8; 32])],
) -> Vec<(u32, [u8; 32])> {
    if !is_strictly_sorted_pages(base) || !is_strictly_sorted_pages(delta) {
        let mut map: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
        for &(page, hash) in base.iter().chain(delta.iter()) {
            if hash == ZERO_PAGE {
                map.remove(&page);
            } else {
                map.insert(page, hash);
            }
        }
        return map.into_iter().collect();
    }
    let mut out = Vec::with_capacity(base.len() + delta.len());
    let (mut i, mut j) = (0, 0);
    while i < base.len() && j < delta.len() {
        let (bp, bh) = base[i];
        let (dp, dh) = delta[j];
        if bp < dp {
            if bh != ZERO_PAGE {
                out.push((bp, bh));
            }
            i += 1;
        } else if bp == dp {
            if dh != ZERO_PAGE {
                out.push((dp, dh));
            }
            i += 1;
            j += 1;
        } else {
            if dh != ZERO_PAGE {
                out.push((dp, dh));
            }
            j += 1;
        }
    }
    for &(bp, bh) in &base[i..] {
        if bh != ZERO_PAGE {
            out.push((bp, bh));
        }
    }
    for &(dp, dh) in &delta[j..] {
        if dh != ZERO_PAGE {
            out.push((dp, dh));
        }
    }
    out
}

/// Compacts `target` against `base` into a standalone full keyframe (`parent =
/// None` for the cluster and every live node) so callback children and
/// subsequent published keyframes never depend on unrecorded intermediate
/// delta keyframes.
fn compact_cluster_keyframe(
    base: &[ClusterKeyframe],
    mut target: ClusterKeyframe,
) -> ClusterKeyframe {
    for (idx, nk) in target.nodes.iter_mut().enumerate() {
        let Some(kf) = nk.keyframe.as_mut() else {
            continue;
        };
        if kf.parent.is_some() {
            if let [prev] = base
                && let Some(prev_nk) = prev.nodes.get(idx)
                && prev_nk.boot_count == nk.boot_count
                && let Some(prev_kf) = &prev_nk.keyframe
                && prev_kf.parent.is_none()
            {
                kf.pages = merge_sorted_pages(&prev_kf.pages, &kf.pages);
            } else {
                let mut acc: Vec<(u32, [u8; 32])> = Vec::new();
                for ck in base {
                    let Some(prev_nk) = ck.nodes.get(idx) else {
                        continue;
                    };
                    if prev_nk.boot_count == nk.boot_count
                        && let Some(prev_kf) = &prev_nk.keyframe
                    {
                        acc = if prev_kf.parent.is_none() {
                            merge_sorted_pages(&[], &prev_kf.pages)
                        } else {
                            merge_sorted_pages(&acc, &prev_kf.pages)
                        };
                    }
                }
                kf.pages = merge_sorted_pages(&acc, &kf.pages);
            }
            kf.parent = None;
        }
    }
    target.parent = None;
    target
}

fn cluster_staging_root(home: &Home) -> PathBuf {
    home.clusters().join(".staging")
}

/// A simulation can be identical across entry points, but a recording belongs
/// to one store. Use its stable, project-relative name only at publication so
/// moving the checkout preserves IDs and the guest never observes a host path.
fn recording_id(tree_dir: &Path, simulation: &RunId) -> Result<RunId> {
    let entry = tree_dir
        .file_name()
        .context("missing recording entry point")?;
    let mut hash = blake3::Hasher::new();
    hash.update(b"falsim-recording-v1\0");
    hash.update(simulation.as_bytes());
    hash.update(entry.as_encoded_bytes());
    RunId::of_hash(&hash.finalize().to_hex()).context("invalid recording ID")
}

pub(crate) fn recording_dir(home: &Home) -> Result<PathBuf> {
    Ok(match home.entry_dir() {
        Some(path) => path.to_owned(),
        None => home
            .with_entry_point(Path::new("interactive"))?
            .entry_dir()
            .context("missing entry directory")?
            .to_owned(),
    })
}

fn recording_store(home: &Home, prepared: &PreparedCluster) -> Result<(PathBuf, Option<LockFile>)> {
    let dir = recording_dir(home)?;
    let lease = entry_lease(home, &dir)?;
    create_dir_all_and_sync(&cluster_chunks_dir(&dir))?;
    let mut db = SessionDb::create(&cluster_db_path(&dir), "fork_tree")?;
    db.write_cluster_manifest(&prepared.manifest)?;
    Ok((dir, lease))
}

pub(crate) fn entry_lease(home: &Home, dir: &Path) -> Result<Option<LockFile>> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid entry directory")?;
    lock_cluster_read(home, name)
}

fn cluster_id_lock_path(home: &Home, id: &str) -> PathBuf {
    cluster_staging_root(home).join(format!("{id}.lock"))
}

/// Hold a recording directory while reading or writing its database.
pub(crate) fn lock_cluster_read(home: &Home, id: &str) -> Result<Option<LockFile>> {
    let staging_root = cluster_staging_root(home);
    if let Err(e) = fs::create_dir_all(&staging_root) {
        if matches!(
            e.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
        ) {
            return Ok(None);
        }
        return Err(e.into());
    }
    let lock_path = cluster_id_lock_path(home, id);
    let file = match falsim_store::open_lock(&lock_path) {
        Ok(f) => f,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            return Ok(None);
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("opening cluster read lock {}", lock_path.display()));
        }
    };
    file.lock_shared()
        .with_context(|| format!("acquiring shared cluster read lock {}", lock_path.display()))?;
    Ok(Some(file))
}

fn open_cluster_lock_file(home: &Home, id: &str) -> Result<(PathBuf, LockFile)> {
    let staging_root = cluster_staging_root(home);
    fs::create_dir_all(&staging_root)?;
    let lock_path = cluster_id_lock_path(home, id);
    let file = falsim_store::open_lock(&lock_path)
        .with_context(|| format!("opening cluster lock {}", lock_path.display()))?;
    Ok((lock_path, file))
}

/// Block readers during an import that also installs external inputs.
pub(crate) fn lock_cluster_exclusive(home: &Home, id: &str) -> Result<LockFile> {
    home.forks.evict(id);
    let (lock_path, file) = open_cluster_lock_file(home, id)?;
    file.lock()
        .with_context(|| format!("acquiring exclusive cluster lock {}", lock_path.display()))?;
    Ok(file)
}

/// Attempts to acquire a non-blocking exclusive cross-process lease for
/// cluster `id`. Returns `Ok(None)` when another process is currently
/// recording, publishing, or reading (`lock_cluster_read`) that cluster.
pub(crate) fn try_lock_cluster_exclusive(home: &Home, id: &str) -> Result<Option<LockFile>> {
    home.forks.evict(id);
    let (lock_path, file) = open_cluster_lock_file(home, id)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(e)
            .with_context(|| format!("acquiring exclusive cluster lock {}", lock_path.display())),
    }
}

#[cfg(test)]
pub(crate) fn test_encode_saved_session_state(node_count: usize, faults_json: &str) -> Vec<u8> {
    let state = SavedSessionState {
        manifest_json: None,
        node_encoders: vec![None; node_count],
        node_kf_parents: vec![None; node_count],
        node_kf_boots: vec![1; node_count],
        next_kf_ns: 0,
        recorded_faults_json: faults_json.into(),
        statuses: vec![None; node_count],
        buffers: vec![NodeBuffers::default(); node_count],
        signals: Vec::new(),
        consumed_signals: BTreeSet::new(),
        guest_reports_json: "[]".into(),
        pending_guest_fork: Vec::new(),
        sim_events_json: serde_json::to_string(&crate::guest_ltl::SimEventLog::default())
            .expect("serialize default SimEventLog"),
        guest_ltl_json: serde_json::to_string(&crate::guest_ltl::GuestLtlTracker::default())
            .expect("serialize default GuestLtlTracker"),
    };
    encode_session_state(&state).expect("serialize test SavedSessionState")
}

#[cfg(test)]
pub(crate) fn test_cluster_manifest(node_names: &[&str]) -> falsim_trace::cluster::ClusterManifest {
    use falsim_init::{Job, Output, Root, Sandbox};
    use falsim_trace::cluster::{CLUSTER_MANIFEST_VERSION, ClusterManifest, ClusterNodeManifest};
    use falsim_trace::machine::{ClockSource, CpuModel, Extras, Preemption};
    use falsim_trace::manifest::{RunId, Spec};
    use falsim_trace::schedule::StallMax;
    use falsim_vmm::net::mac_for_node;

    let nodes = node_names
        .iter()
        .enumerate()
        .map(|(idx, &name)| ClusterNodeManifest {
            source_inputs: None,
            oci_digest: None,
            command: None,
            name: name.to_string(),
            ip: format!("10.0.0.{}", idx + 2),
            mac: mac_for_node(idx),
            role: "service".to_string(),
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
            coverage: true,
            fast_restart: false,
            root_blk: false,
            spec: Spec {
                kernel: PathBuf::from("/tmp/fake-kernel"),
                initrd: PathBuf::from("/tmp/fake-initrd"),
                kernel_debug: None,
                image: None,
                image_hash: None,
                layers: Vec::new(),
                mem_mib: 64,
                cores: 1,
                seed: (idx as u64) + 1,
                epoch: 1_700_000_000,
                quantum: 10_000,
                schedule: 0,
                schedule_from: 0,
                schedule_until: u64::MAX,
                stall_max: StallMax::default(),
                inherited_schedules: Vec::new(),
                reseeds: Vec::new(),
                cpu: CpuModel::default(),
                clock: ClockSource::default(),
                preemption: Preemption::default(),
                extras: Extras::default(),
                cmdline: "console=ttyS0".to_string(),
                job: Job {
                    program: None,
                    argv: vec!["/bin/true".to_string()],
                    env: Vec::new(),
                    cwd: "/".to_string(),
                    uid: 0,
                    gid: 0,
                    hostname: name.to_string(),
                    root: Root::Initramfs,
                    files: Vec::new(),
                    sources: None,
                    outputs: Vec::new(),
                    output: Output::Plain,
                    sandbox: Sandbox::Shared,
                    layers: 0,
                    boot: None,
                    net: None,
                    disk_mount: None,
                    root_blk: false,
                    ebpf: Vec::new(),
                },
                ebpf_objects: Vec::new(),
            },
        })
        .collect();

    ClusterManifest {
        source_inputs_omitted: false,
        version: CLUSTER_MANIFEST_VERSION,
        id: RunId::parse("0123456789abcdef").expect("valid run id"),
        name: "test-cluster".to_string(),
        created: 0,
        spec_source: "{}".to_string(),
        seed: 1,
        schedule: 0,
        fault_window_from_ns: 0,
        fault_window_until_ns: 0,
        epoch: 1_700_000_000,
        cpu: CpuModel::default(),
        clock: ClockSource::default(),
        stop_when: "all".to_string(),
        max_virtual_ns: None,
        stop_at_step: None,
        slice_ns: 1_000_000,
        network_json: serde_json::to_value(NetSwitchConfig::default()).expect("network json"),
        nodes,
        parent: None,
        outcome: None,
        verdict: ClusterVerdict::Unfinished,
        trace_hash: None,
        probes: BTreeMap::new(),
        buggify_sites: BTreeMap::new(),
        explore_branch: None,
        recorded_by: "test".to_string(),
    }
}

#[cfg(test)]
mod saved_snapshot_tests {
    use super::*;
    use falsim_vmm::cluster::ClusterNodeKeyframe;
    use falsim_vmm::coverage::Coverage;
    use falsim_vmm::net::{NetSwitch, NetSwitchConfig};

    fn sample_node_kf(carry: Option<Box<Coverage>>) -> ClusterNodeKeyframe {
        ClusterNodeKeyframe {
            keyframe: None,
            idle: false,
            net_rx_pending: false,
            cluster_ns: 10,
            boot_cluster_ns: 0,
            local_base_ns: 0,
            boot_count: 1,
            incarnation: 0,
            step_base: 0,
            exited: false,
            paused: false,
            clock_drift_ppm: 0,
            reset_switches_next: false,
            reset_io_next: false,
            disk: None,
            pending_rx: Vec::new(),
            coverage_carry: carry,
        }
    }

    fn sample_cluster_keyframe(nodes: Vec<ClusterNodeKeyframe>) -> ClusterKeyframe {
        let n = nodes.len();
        ClusterKeyframe {
            cluster_step: 1,
            cluster_ns: 10,
            parent: None,
            switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
            nodes,
            switch_config: NetSwitchConfig {
                node_count: n,
                ..NetSwitchConfig::default()
            },
            node_schedules: vec![Default::default(); n],
            node_base_seeds: vec![0; n],
            dynamic_faults: Vec::new(),
        }
    }

    /// Finding #1427: `SessionBranchState` preserves exact per-branch trace
    /// records, network events, and keyframes across sibling rewinds even when
    /// branch B is shorter or longer than branch A.
    #[test]
    fn sibling_branch_state_preserves_exact_records_net_events_and_keyframes() {
        let mut rec = SessionRecorder::new(vec!["n0".into()], false);
        let base_kf = ClusterKeyframe {
            cluster_step: 1,
            cluster_ns: 10,
            parent: None,
            switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
            nodes: Vec::new(),
            switch_config: NetSwitchConfig::default(),
            node_schedules: Vec::new(),
            node_base_seeds: Vec::new(),
            dynamic_faults: Vec::new(),
        };
        let make_state =
            |rec: &SessionRecorder, kfs: &[ClusterKeyframe], step: u64| SessionBranchState {
                source_inputs: vec![None],
                keyframes: kfs.to_vec(),
                callback_keyframe: None,
                node_encoders: vec![None],
                node_kf_parents: vec![None],
                node_kf_boots: vec![1],
                next_kf_ns: 500_000_000,
                recorded_faults: Vec::new(),
                node_records: rec.node_records.clone(),
                net_events: rec.net_events.clone(),
                statuses: rec.statuses.clone(),
                buffers: rec.buffers.clone(),
                signals: rec.signals.clone(),
                consumed_signals: rec.consumed_signals.clone(),
                pending_guest_fork: rec.pending_guest_fork.clone(),
                guest_reports: rec.guest_reports.clone(),
                sim_events: rec.sim_events.clone(),
                guest_ltl: rec.guest_ltl.clone(),
                ltl: None,
                last_stop: ClusterStop::Paused,
                cluster_ns: step * 10,
                cluster_step: step,
            };

        // Root state: 1 record, 1 net event, 1 keyframe.
        rec.node_records[0].push((1, b"root-rec".to_vec()));
        rec.net_events.push(NetEvent::Heal { ns: 10 });
        let mut kfs = vec![base_kf.clone()];
        let root = make_state(&rec, &kfs, 1);

        // Branch A: adds 2 distinct records, 2 net events, 1 keyframe (step 20).
        rec.node_records[0].push((2, b"branch-A-rec-1".to_vec()));
        rec.node_records[0].push((3, b"branch-A-rec-2".to_vec()));
        rec.net_events.push(NetEvent::NodePause { ns: 20, node: 0 });
        rec.net_events
            .push(NetEvent::NodeResume { ns: 30, node: 0 });
        let mut kf_a = base_kf.clone();
        kf_a.cluster_step = 20;
        kfs.push(kf_a);
        let branch_a = make_state(&rec, &kfs, 20);

        // Rewind to root, run LONGER branch B (4 records, 3 net events, 2 keyframes).
        rec.node_records = root.node_records.clone();
        rec.net_events = root.net_events.clone();
        kfs = root.keyframes.clone();
        for i in 0..4u64 {
            rec.node_records[0].push((10 + i, format!("branch-B-long-{i}").into_bytes()));
        }
        for i in 0..3u64 {
            rec.net_events.push(NetEvent::NodeCrash {
                ns: 100 + i,
                node: 0,
            });
        }
        let mut kf_b = base_kf.clone();
        kf_b.cluster_step = 99;
        kfs.push(kf_b.clone());
        kfs.push(kf_b);

        // Rewind to sibling A: must recover exact A contents, not truncated B!
        rec.node_records = branch_a.node_records.clone();
        rec.net_events = branch_a.net_events.clone();
        kfs = branch_a.keyframes.clone();
        assert_eq!(
            rec.node_records[0],
            vec![
                (1, b"root-rec".to_vec()),
                (2, b"branch-A-rec-1".to_vec()),
                (3, b"branch-A-rec-2".to_vec()),
            ]
        );
        assert_eq!(rec.net_events.len(), 3);
        assert!(matches!(
            rec.net_events[1],
            NetEvent::NodePause { ns: 20, node: 0 }
        ));
        assert!(matches!(
            rec.net_events[2],
            NetEvent::NodeResume { ns: 30, node: 0 }
        ));
        assert_eq!(kfs.len(), 2);
        assert_eq!(kfs[1].cluster_step, 20);

        // Rewind to root, run SHORTER branch B (only 1 record, 0 extra net events, 0 extra kfs).
        rec.node_records = root.node_records.clone();
        rec.net_events = root.net_events.clone();
        kfs = root.keyframes.clone();
        rec.node_records[0].push((9, b"branch-B-short".to_vec()));
        assert_eq!(kfs.len(), 1);

        // Rewind to sibling A again: must still recover all 3 A records and 2 keyframes!
        rec.node_records = branch_a.node_records.clone();
        rec.net_events = branch_a.net_events.clone();
        kfs = branch_a.keyframes.clone();
        assert_eq!(rec.node_records[0].len(), 3);
        assert_eq!(rec.node_records[0][2], (3, b"branch-A-rec-2".to_vec()));
        assert_eq!(kfs.len(), 2);
        assert_eq!(kfs[1].cluster_step, 20);
    }

    #[test]
    fn startup_binds_the_session_switch_and_complete_frame_chain() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("falsim-cut-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = Home::at(tmp.clone())?.with_entry_point(Path::new("test.ts"))?;
        let dir = home.entry_dir().unwrap();
        let mut db = SessionDb::create(&cluster_db_path(dir), "fork_tree")?;
        db.write_cluster_manifest(&test_cluster_manifest(&["n0"]))?;
        let state = test_encode_saved_session_state(1, "[]");
        let mut frame = sample_cluster_keyframe(vec![sample_node_kf(None)]);
        let first = (10, 1, encode_keyframe(&frame)?);
        frame.cluster_ns = 20;
        frame.cluster_step = 2;
        frame.nodes[0].cluster_ns = 20;
        frame.switch.in_flight.push(falsim_vmm::net::InFlightFrame {
            deliver_at_ns: 24,
            tx_at_ns: 18,
            src: 0,
            tx_seq: 1,
            dst: 0,
            dup: 0,
            frame: vec![0; 42],
        });
        let last = (20, 2, encode_keyframe(&frame)?);
        let frames = [first, last];
        let digest = startup::digest(
            &state,
            frames
                .iter()
                .map(|(ns, step, bytes)| (*ns, *step, bytes.as_slice())),
            &[],
            &[vec![]],
        );
        let mut save = |kind, chain: &[(u64, u64, Vec<u8>)]| {
            db.snapshot_transaction(|writer| {
                writer.write_fork_snapshot(
                    ForkSnapshot {
                        kind,
                        cache: None,
                        parent_id: None,
                        label: Some(&digest),
                        ns: 20,
                        step: 2,
                        payload: &state,
                    },
                    chain,
                    &[],
                    &[vec![]],
                )
            })
        };
        let missing_fork = save(SNAPSHOT_KIND_SAVED, &frames[..1])?;
        let valid = save(SNAPSHOT_KIND_STARTUP, &frames)?;
        let missing_tail = save(SNAPSHOT_KIND_STARTUP, &frames[..1])?;
        let mut changed = frames.clone();
        frame.switch.in_flight[0].frame[41] = 1;
        changed[1].2 = encode_keyframe(&frame)?;
        assert_eq!(changed[1].2.len(), frames[1].2.len());
        let changed_packet = save(SNAPSHOT_KIND_STARTUP, &changed)?;
        assert!(decode_cached_tree_snapshot(&mut db, missing_fork)?.is_none());
        assert!(decode_tree_snapshot(dir, missing_fork).is_err());
        assert!(crate::cluster::scan_cluster_dir_assets(dir).is_err());
        assert!(decode_cached_kind(&mut db, valid, SNAPSHOT_KIND_STARTUP)?.is_some());
        let mut session: SavedSessionState = crate::cluster::bincode_deserialize_exact(&state)?;
        session.next_kf_ns = 1;
        db.update_snapshot_payload(valid, &bincode::serialize(&session)?)?;
        for id in [missing_tail, changed_packet, valid] {
            assert!(decode_cached_kind(&mut db, id, SNAPSHOT_KIND_STARTUP)?.is_none());
            assert!(read_tree_snapshot(&mut db, id, SNAPSHOT_KIND_STARTUP).is_err());
        }
        assert!(crate::cluster::scan_cluster_dir_assets(dir).is_err());
        drop(db);
        fs::remove_dir_all(tmp)?;
        Ok(())
    }

    #[test]
    fn stale_snapshot_cache_is_a_miss_but_explicit_reads_and_storage_errors_are_strict() {
        use crate::guest_control::{ForkRunOptions, try_run_fork_tree_from_cache};
        use crate::session_db::CacheEntry;

        let tmp = std::env::temp_dir().join(format!("falsim-cache-miss-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = Home::at(tmp.clone())
            .unwrap()
            .with_entry_point(Path::new("test.ts"))
            .unwrap();
        let dir = home.entry_dir().unwrap();
        let path = cluster_db_path(dir);
        let mut db = SessionDb::create(&path, "fork_tree").unwrap();
        db.write_cluster_manifest(&test_cluster_manifest(&["n0"]))
            .unwrap();
        let keyframe = encode_keyframe(&sample_cluster_keyframe(vec![sample_node_kf(None)])).unwrap();
        let state = test_encode_saved_session_state(1, "[]");
        let save = |db: &mut SessionDb, payload: &[u8], fork_request: Option<&str>| {
            db.snapshot_transaction(|writer| {
                writer.write_fork_snapshot(
                    ForkSnapshot {
                        kind: SNAPSHOT_KIND_SAVED,
                        cache: Some(CacheEntry {
                            key: "suite",
                            fork_request,
                        }),
                        parent_id: None,
                        label: None,
                        ns: 10,
                        step: 1,
                        payload,
                    },
                    &[(10, 1, keyframe.clone())],
                    &[],
                    &[vec![]],
                )
            })
            .unwrap()
        };
        let stale = save(&mut db, b"old snapshot", None);
        assert!(
            decode_cached_tree_snapshot(&mut db, stale)
                .unwrap()
                .is_none()
        );
        assert!(decode_tree_snapshot(dir, stale).is_err());
        let fresh = save(&mut db, &state, None);
        assert_eq!(
            db.cached_snapshot("setup", "suite").unwrap(),
            Some((fresh, None))
        );
        assert!(
            decode_cached_tree_snapshot(&mut db, fresh)
                .unwrap()
                .is_some()
        );
        assert!(db.load_snapshot_by_id(stale).unwrap().is_some());

        let opts = ForkRunOptions {
            cache_key: Some("suite".into()),
            ..Default::default()
        };
        save(&mut db, &state, Some("invalid json"));
        assert!(
            try_run_fork_tree_from_cache(&home, &opts)
                .unwrap()
                .is_none()
        );
        let request = serde_json::json!({"node":"n0", "branches":[{}]}).to_string();
        save(&mut db, b"old snapshot", Some(&request));
        assert!(
            try_run_fork_tree_from_cache(&home, &opts)
                .unwrap()
                .is_none()
        );
        drop(db);
        fs::write(&path, b"invalid sqlite").unwrap();
        assert!(try_run_fork_tree_from_cache(&home, &opts).is_err());
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn recording_ids_follow_the_entry_across_checkouts() {
        let id = RunId::parse("0123456789abcdef").unwrap();
        let record = |dir: &str| recording_id(Path::new(dir), &id).unwrap();
        let first = record("a/.falsim/test.ts-1234");
        assert_eq!(first, record("b/.falsim/test.ts-1234"));
        assert_ne!(first, record("a/.falsim/test.ts-5678"));
        assert_ne!(first, id);
    }

    #[test]
    fn concurrent_recorders_keep_streams_atomic_and_block_directory_removal() {
        let tmp = std::env::temp_dir().join(format!("falsim-recorders-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = Home::at(tmp.clone())
            .unwrap()
            .with_entry_point(Path::new("test.ts"))
            .unwrap();
        let dir = home.entry_dir().unwrap();
        let lease = entry_lease(&home, dir).unwrap();
        let path = cluster_db_path(dir);
        SessionDb::create(&path, "fork_tree").unwrap();
        let manifest = test_cluster_manifest(&["n0"]);
        let id = manifest.id.as_str();
        std::thread::scope(|scope| {
            for n in 1u8..=4 {
                let path = &path;
                let manifest = &manifest;
                scope.spawn(move || {
                    let mut db = SessionDb::open_readwrite(path).unwrap();
                    db.write_run_recording(
                        manifest,
                        None,
                        &[(1, 1, vec![n])],
                        &[],
                        &[vec![(1, vec![n])]],
                        false,
                    )
                    .unwrap();
                });
            }
        });
        let mut db = SessionDb::open_readonly(&path).unwrap();
        let rows = db
            .load_snapshots_by_kind(SNAPSHOT_KIND_KEYFRAME, Some(id))
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            db.load_node_trace(id, 0).unwrap(),
            vec![(1, rows[0].payload.clone())]
        );
        drop(db);
        let name = dir.file_name().unwrap().to_str().unwrap();
        assert!(try_lock_cluster_exclusive(&home, name).unwrap().is_none());
        drop(lease);
        assert!(try_lock_cluster_exclusive(&home, name).unwrap().is_some());
        fs::remove_dir_all(tmp).unwrap();
    }
    #[test]
    fn exploration_warmup_matches_antithesis_mark_signals() {
        let make_mark = |pid: u32, payload: &str| -> Vec<u8> {
            let mut r = Vec::new();
            r.extend_from_slice(&((20 + payload.len()) as u32).to_le_bytes());
            r.extend_from_slice(&10u16.to_le_bytes());
            r.extend_from_slice(&0u16.to_le_bytes());
            r.extend_from_slice(&pid.to_le_bytes());
            r.extend_from_slice(&pid.to_le_bytes());
            r.extend_from_slice(&0u32.to_le_bytes());
            r.extend_from_slice(payload.as_bytes());
            falsim_trace::stamped(&r, 0)
        };

        let mut obs = SessionRecorder::new(vec!["n0".into(), "n1".into()], false);
        obs.warmup = Some(Warmup {
            signal: "setup_complete".into(),
            matched: false,
        });

        obs.node_slice_time(1, 123_000_000);
        // Unrelated custom event is recorded but does not satisfy wait for setup_complete.
        obs.node_record(1, 10, &make_mark(77, r#"{"boot_phase":{"step":1}}"#));
        assert!(!obs.stop());

        // setup_complete stops exploration warmup immediately with canonical virtual time.
        obs.node_slice_time(1, 456_000_000);
        obs.node_record(
            1,
            11,
            &make_mark(
                77,
                r#"{"antithesis_setup":{"status":"complete","details":{"nodes":2}}}"#,
            ),
        );
        assert!(obs.stop());
        let matched = obs.signals.last().expect("setup_complete must match");
        assert_eq!(matched.name, "setup_complete");
        assert_eq!(matched.node, 1);
        assert_eq!(matched.ns, 456_000_000);
        assert_eq!(matched.payload, r#"{"nodes":2}"#);
        assert!(!matched.barrier);
        assert!(matched.seq >= MARK_SIGNAL_SEQ_BASE);
    }
    #[test]
    fn compact_cluster_keyframe_folds_deltas_zeroes_and_reboots() {
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let h3 = [3u8; 32];
        let h4 = [4u8; 32];

        // Sorted fast path and unsorted/duplicate fallback agree and omit ZERO_PAGE.
        assert_eq!(
            merge_sorted_pages(
                &[(1, h1), (3, h2), (5, h3)],
                &[(2, h4), (3, ZERO_PAGE), (5, h1)],
            ),
            vec![(1, h1), (2, h4), (5, h1)]
        );
        assert_eq!(
            merge_sorted_pages(
                &[(5, h3), (1, h1), (3, h2)],
                &[(5, h1), (3, ZERO_PAGE), (2, h4), (2, h2)],
            ),
            vec![(1, h1), (2, h2), (5, h1)]
        );

        let mk_node = |boot_count: u32,
                       step: u64,
                       parent: Option<u64>,
                       pages: Option<Vec<(u32, [u8; 32])>>| {
            ClusterNodeKeyframe {
                boot_count,
                incarnation: 0,
                cluster_ns: 10,
                exited: false,
                local_base_ns: 0,
                boot_cluster_ns: 0,
                step_base: 0,
                keyframe: pages.map(|p| {
                    let mut kf = falsim_vmm::snapshot::Keyframe::default();
                    kf.step = step;
                    kf.parent = parent;
                    kf.pages = p;
                    kf
                }),
                idle: false,
                net_rx_pending: false,
                paused: false,
                clock_drift_ppm: 0,
                reset_switches_next: false,
                reset_io_next: false,
                disk: None,
                pending_rx: Vec::new(),
                coverage_carry: None,
            }
        };
        let mk_ckf = |cluster_step: u64, parent: Option<u64>, nodes: Vec<ClusterNodeKeyframe>| {
            let n = nodes.len();
            ClusterKeyframe {
                cluster_step,
                cluster_ns: cluster_step * 100,
                parent,
                switch: NetSwitch::new(NetSwitchConfig::default()).snapshot(),
                nodes,
                switch_config: NetSwitchConfig {
                    node_count: n,
                    ..NetSwitchConfig::default()
                },
                node_schedules: vec![Default::default(); n],
                node_base_seeds: vec![0; n],
                dynamic_faults: Vec::new(),
            }
        };

        // Chain: kf0 (full boot 1) -> kf1 (delta boot 1) -> target (delta for n0, rebooted full for n1, crashed n2).
        let kf0 = mk_ckf(
            1,
            None,
            vec![
                mk_node(1, 10, None, Some(vec![(0, h1), (2, h2)])),
                mk_node(1, 10, None, Some(vec![(0, h1), (9, h2)])),
                mk_node(1, 10, None, Some(vec![(1, h1)])),
            ],
        );
        let kf1 = mk_ckf(
            2,
            Some(1),
            vec![
                mk_node(1, 20, Some(10), Some(vec![(2, ZERO_PAGE), (4, h3)])),
                mk_node(1, 20, Some(10), Some(vec![(9, h3)])),
                mk_node(1, 20, None, None),
            ],
        );
        let target = mk_ckf(
            3,
            Some(2),
            vec![
                mk_node(1, 30, Some(20), Some(vec![(4, h4), (6, h2)])),
                mk_node(2, 5, None, Some(vec![(0, h4)])),
                mk_node(1, 20, None, None),
            ],
        );

        let compacted = compact_cluster_keyframe(&[kf0, kf1], target);
        assert_eq!(compacted.parent, None);
        let n0 = compacted.nodes[0].keyframe.as_ref().unwrap();
        assert_eq!(n0.parent, None);
        assert_eq!(n0.pages, vec![(0, h1), (4, h4), (6, h2)]);
        // Rebooted node 1 keeps only boot 2 pages and drops boot 1 pages.
        let n1 = compacted.nodes[1].keyframe.as_ref().unwrap();
        assert_eq!(n1.parent, None);
        assert_eq!(n1.pages, vec![(0, h4)]);
        assert!(compacted.nodes[2].keyframe.is_none());
    }

    #[test]
    fn one_signal_mark_is_one_event_at_its_own_time() {
        use falsim_trace::ltl::{LtlProperty, SnapshotView, eventually, named, next};
        let twice = LtlProperty::new(
            "twice",
            eventually(|s: &SnapshotView<'_>| {
                named("first", s.signal("n0", "ready")).and(next(eventually(
                    |s: &SnapshotView<'_>| named("second", s.signal("n0", "ready")),
                )))
            }),
        );
        let mut rec = SessionRecorder::new(vec!["n0".into()], false);
        rec.set_ltl(vec![twice]);
        let text = br#"{"ready":1}"#;
        let mut raw = Vec::new();
        raw.extend_from_slice(&((28 + text.len()) as u32).to_le_bytes());
        raw.extend_from_slice(&10u16.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&10u32.to_le_bytes());
        raw.extend_from_slice(&10u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&4_950u64.to_le_bytes());
        raw.extend_from_slice(text);
        let event = Event::decode(1, &raw).unwrap();
        rec.note_slice_time(0, 5_100);
        rec.trace_event(0, 1, 4_950, &event);
        rec.record_event(0, 1, &raw);
        rec.note_clock(6_000);
        assert_eq!(rec.signals.len(), 1);
        assert_eq!(rec.sim_events.latest_seq(), 1);
        rec.sim_events.park_waiter(crate::guest_ltl::ParkedEventWaiter {
            barrier_name: "w".into(),
            node: 0,
            asked_ns: 0,
            since_seq: 0,
            wait_until_ns: None,
            max_events: 9,
        });
        let page = rec.sim_events.drain_ready_waiters(6_000).remove(0).body;
        assert_eq!(page["events"][0]["cluster_ns"], 4_950);
        let res = rec.ltl.as_mut().unwrap().finalize(6_000, false);
        assert_eq!(res[0].status, falsim_trace::ltl::LtlPropertyStatus::Fail);
    }

    #[test]
    fn saved_session_state_keeps_the_guest_feed_and_rejects_damage() {
        let (mut state, feed) =
            decode_session_state(&test_encode_saved_session_state(1, "[]")).expect("default state");
        assert_eq!(feed.sim_events.latest_seq(), 0);

        let mut sim_events = crate::guest_ltl::SimEventLog::default();
        sim_events.note_clock(2);
        for i in 0..3u64 {
            sim_events.push_observation(i, "n0".into(), Some(i), "k".into(), i.into());
        }
        sim_events.park_waiter(crate::guest_ltl::ParkedEventWaiter {
            barrier_name: "feed".into(),
            node: 0,
            asked_ns: 2,
            since_seq: 3,
            wait_until_ns: Some(500),
            max_events: 10,
        });
        let mut guest_ltl = crate::guest_ltl::GuestLtlTracker::default();
        let register = serde_json::json!({ "action": "register", "properties": [{ "id": "p" }] });
        guest_ltl
            .handle_action(0, 2, &sim_events, &register)
            .unwrap();

        state.sim_events_json = serde_json::to_string(&sim_events).unwrap();
        state.guest_ltl_json = serde_json::to_string(&guest_ltl).unwrap();
        let bytes = encode_session_state(&state).unwrap();
        let (_, mut feed) = decode_session_state(&bytes).expect("state with feed");
        assert_eq!(feed.sim_events.latest_seq(), 3);
        assert_eq!(feed.sim_events.next_wake_ns(), Some(500));
        let results = feed
            .guest_ltl
            .finalize(900, false, false, &feed.sim_events, &["n0".into()]);
        assert_eq!(results[0].id, "driver_liveness");

        for len in 0..bytes.len() {
            assert!(decode_session_state(&bytes[..len]).is_err(), "cut at {len}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_session_state(&trailing).is_err());
    }

    #[test]
    fn restore_and_gc_both_read_and_reject_the_saved_guest_feed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let path = cluster_db_path(dir);
        let mut db = SessionDb::create(&path, "fork_tree")?;
        db.write_cluster_manifest(&test_cluster_manifest(&["n0"]))?;
        let keyframe = encode_keyframe(&sample_cluster_keyframe(vec![sample_node_kf(None)]))?;
        let (state, _) = decode_session_state(&test_encode_saved_session_state(1, "[]"))?;
        let save = |db: &mut SessionDb, node: usize| {
            let mut guest_ltl = crate::guest_ltl::GuestLtlTracker::default();
            let register =
                serde_json::json!({ "action": "register", "properties": [{ "id": "p" }] });
            let mut sim_events = crate::guest_ltl::SimEventLog::default();
            guest_ltl
                .handle_action(node, 2, &sim_events, &register)
                .unwrap();
            sim_events.note_clock(1);
            sim_events.push_observation(1, "n0".into(), None, "k".into(), 1.into());
            let next_state = SavedSessionState {
                manifest_json: state.manifest_json.clone(),
                node_encoders: state.node_encoders.clone(),
                node_kf_parents: state.node_kf_parents.clone(),
                node_kf_boots: state.node_kf_boots.clone(),
                next_kf_ns: state.next_kf_ns,
                recorded_faults_json: state.recorded_faults_json.clone(),
                statuses: state.statuses.clone(),
                buffers: state.buffers.clone(),
                signals: state.signals.clone(),
                consumed_signals: state.consumed_signals.clone(),
                guest_reports_json: state.guest_reports_json.clone(),
                pending_guest_fork: state.pending_guest_fork.clone(),
                sim_events_json: serde_json::to_string(&sim_events)?,
                guest_ltl_json: serde_json::to_string(&guest_ltl)?,
            };
            let payload = encode_session_state(&next_state)?;
            db.snapshot_transaction(|writer| {
                writer.write_fork_snapshot(
                    ForkSnapshot {
                        kind: SNAPSHOT_KIND_SAVED,
                        cache: None,
                        parent_id: None,
                        label: None,
                        ns: 10,
                        step: 1,
                        payload: &payload,
                    },
                    &[(10, 1, keyframe.clone())],
                    &[],
                    &[vec![]],
                )
            })
        };
        let good = save(&mut db, 0)?;
        let mut restored = decode_tree_snapshot(dir, good)?;
        assert_eq!(restored.sim_events.latest_seq(), 1);
        let results =
            restored
                .guest_ltl
                .finalize(900, false, false, &restored.sim_events, &["n0".into()]);
        assert_eq!(results[0].id, "driver_liveness");
        crate::cluster::scan_cluster_dir_assets(dir)?;

        // The manifest has one node, so a monitor on node 7 is damage.
        let bad = save(&mut db, 7)?;
        assert!(decode_tree_snapshot(dir, bad).is_err());
        assert!(crate::cluster::scan_cluster_dir_assets(dir).is_err());
        Ok(())
    }

    #[test]
    fn saved_snapshot_accepts_current_version_and_rejects_older() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let current_kf = encode_keyframe(&sample_cluster_keyframe(vec![sample_node_kf(None)]))?;
        let current_version = crate::cluster::CKF_VERSION;
        assert_eq!(
            u32::from_le_bytes(current_kf[8..12].try_into().unwrap()),
            current_version
        );
        let older_version = current_version - 1;
        let mut older_kf = current_kf.clone();
        older_kf[8..12].copy_from_slice(&older_version.to_le_bytes());
        let (mut state, _) = decode_session_state(&test_encode_saved_session_state(1, "[]"))?;
        let mut sim_events = crate::guest_ltl::SimEventLog::default();
        sim_events.note_clock(1);
        sim_events.push_observation(1, "n0".into(), None, "k".into(), 1.into());
        let mut guest_ltl = crate::guest_ltl::GuestLtlTracker::default();
        guest_ltl
            .handle_action(
                0,
                2,
                &sim_events,
                &serde_json::json!({ "action": "register", "properties": [{ "id": "p" }] }),
            )
            .unwrap();
        state.sim_events_json = serde_json::to_string(&sim_events)?;
        state.guest_ltl_json = serde_json::to_string(&guest_ltl)?;
        let feed_state = encode_session_state(&state)?;

        let write_exported =
            |name: &str, session_payload: &[u8], kf_bytes: &[u8]| -> Result<PathBuf> {
                let snap_path = tmp.path().join(name);
                let mut db = SessionDb::create(&snap_path, "snapshot")?;
                db.write_cluster_manifest(&test_cluster_manifest(&["n0"]))?;
                db.write_net_events(SNAPSHOT_STREAM_RUN_ID, &[])?;
                db.write_node_traces(SNAPSHOT_STREAM_RUN_ID, &[Vec::new()])?;
                let kf_id = db.insert_snapshot(
                    None,
                    None,
                    SNAPSHOT_KIND_KEYFRAME,
                    None,
                    10,
                    1,
                    kf_bytes,
                )?;
                db.insert_snapshot(
                    Some(kf_id),
                    None,
                    SNAPSHOT_KIND_SAVED,
                    Some("snap-1"),
                    10,
                    1,
                    session_payload,
                )?;
                db.seal_single_file()?;
                Ok(snap_path)
            };

        let with_feed = write_exported("current.db", &feed_state, &current_kf)?;
        let (validated, _, _) = parse_and_validate_saved_snapshot_sqlite(&with_feed, false)?;
        assert_eq!(validated.sim_events.latest_seq(), 1);
        decode_saved_snapshot_file_live_assets(&with_feed)?;

        let older = write_exported("older.db", &feed_state, &older_kf)?;
        let expected_err = format!(
            "cluster keyframe version {older_version} is not supported (expected {current_version})"
        );
        let restore_err = format!(
            "{:#}",
            parse_and_validate_saved_snapshot_sqlite(&older, false)
                .err()
                .expect("older snapshot must fail restore")
        );
        assert!(restore_err.contains(&expected_err), "{restore_err}");
        let gc_err = format!(
            "{:#}",
            decode_saved_snapshot_file_live_assets(&older)
                .expect_err("older snapshot must fail GC")
        );
        assert!(gc_err.contains(&expected_err), "{gc_err}");

        Ok(())
    }

    #[test]
    fn session_recorder_and_cluster_run_evaluate_ltl_match() {
        use falsim_trace::cluster::{
            CLUSTER_MANIFEST_VERSION, ClusterManifest, ClusterNodeManifest, ClusterVerdict,
        };
        use falsim_trace::ltl::{
            LtlProperty, LtlPropertyStatus, SnapshotView, always, eventually_within, named, next,
            pure, thunk,
        };
        use falsim_trace::machine::{ClockSource, CpuModel, Extras, Preemption};
        use falsim_trace::manifest::{RunId, Spec};
        use falsim_trace::schedule::StallMax;

        // Wire record format: 20-byte guest header + 8-byte ns stamp + payload.
        let make_mark = |ns: u64, text: &str| {
            let payload = text.as_bytes();
            let total_len = (20 + 8 + payload.len()) as u32;
            let mut raw = Vec::with_capacity(total_len as usize);
            raw.extend_from_slice(&total_len.to_le_bytes());
            raw.extend_from_slice(&10u16.to_le_bytes()); // Mark
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&10u32.to_le_bytes());
            raw.extend_from_slice(&10u32.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&ns.to_le_bytes());
            raw.extend_from_slice(payload);
            raw
        };

        let props = || {
            vec![
                LtlProperty::new(
                    "partition_heals",
                    always(|s: &SnapshotView<'_>| {
                        named("net_partition", s.net_partition()).implies(eventually_within(
                            Duration::from_millis(400),
                            thunk("net_heal", |s: &SnapshotView<'_>| s.net_heal()),
                        ))
                    }),
                ),
                LtlProperty::new(
                    "term_monotonic",
                    always(|s: &SnapshotView<'_>| {
                        if let Some(term) = s.obs_i64("store", "term") {
                            next(move |s: &SnapshotView<'_>| {
                                named(
                                    format!("term >= {term}"),
                                    s.obs_i64("store", "term").is_none_or(|t| t >= term),
                                )
                            })
                        } else {
                            pure(true)
                        }
                    }),
                ),
            ]
        };

        let mut rec = SessionRecorder::new(vec!["store".into()], false);
        rec.set_ltl(props());
        assert!(!rec.stop());

        let r1 = make_mark(100_000_000, r#"{"falsim_obs":{"term":3}}"#);
        rec.note_slice_time(0, 100_000_000);
        rec.record_event(0, 10, &r1);
        rec.record_net(&NetEvent::Partition {
            ns: 200_000_000,
            blocked_pairs: 1,
            asymmetric: false,
        });
        rec.record_net(&NetEvent::Heal { ns: 400_000_000 });
        assert!(!rec.stop());

        // Non-monotonic term drop triggers fail-fast stop on the live recorder.
        let r2 = make_mark(500_000_000, r#"{"falsim_obs":{"term":2}}"#);
        rec.note_slice_time(0, 500_000_000);
        rec.record_event(0, 20, &r2);
        // Applied once every node has passed it.
        assert!(!rec.stop());
        rec.note_clock(500_000_001);
        assert!(rec.stop());

        let online = rec.ltl.as_mut().unwrap().finalize(500_000_000, false);
        assert_eq!(online[0].status, LtlPropertyStatus::Pass);
        assert_eq!(online[1].status, LtlPropertyStatus::Fail);
        assert_eq!(online[1].violations[0].violation_ns, 500_000_000);

        // Persist the recorded streams into `falsim.sqlite` and verify offline
        // `ClusterRun::evaluate_ltl` matches the live streaming result exactly.
        let tmp = tempfile::tempdir().expect("tempdir");
        let run_id = RunId::parse("0123456789abcdef").expect("valid run id");
        let dummy_spec = Spec {
            kernel: PathBuf::from("vmlinux"),
            initrd: PathBuf::from("initrd"),
            kernel_debug: None,
            image: None,
            image_hash: None,
            layers: Vec::new(),
            mem_mib: 64,
            cores: 1,
            seed: 1,
            epoch: 0,
            quantum: 0,
            schedule: 1,
            schedule_from: 0,
            schedule_until: 0,
            stall_max: StallMax::default(),
            inherited_schedules: Vec::new(),
            reseeds: Vec::new(),
            cpu: CpuModel::Host,
            clock: ClockSource::Exits,
            preemption: Preemption::default(),
            extras: Extras::default(),
            cmdline: String::new(),
            job: falsim_init::Job {
                program: None,
                argv: vec!["/bin/true".into()],
                env: Vec::new(),
                cwd: "/".into(),
                uid: 0,
                gid: 0,
                hostname: "store".into(),
                root: falsim_init::Root::Initramfs,
                files: Vec::new(),
                sources: None,
                outputs: Vec::new(),
                output: falsim_init::Output::Plain,
                sandbox: falsim_init::Sandbox::default(),
                layers: 0,
                boot: None,
                net: None,
                disk_mount: None,
                root_blk: false,
                ebpf: Vec::new(),
            },
            ebpf_objects: Vec::new(),
        };
        let manifest = ClusterManifest {
            source_inputs_omitted: false,
            version: CLUSTER_MANIFEST_VERSION,
            id: run_id,
            name: "ltl-offline-parity".into(),
            created: 1,
            spec_source: "{}".into(),
            seed: 1,
            schedule: 1,
            fault_window_from_ns: 0,
            fault_window_until_ns: 0,
            epoch: 0,
            cpu: CpuModel::Host,
            clock: ClockSource::Exits,
            stop_when: "all".into(),
            max_virtual_ns: None,
            stop_at_step: None,
            slice_ns: 50_000,
            network_json: serde_json::json!({}),
            nodes: vec![ClusterNodeManifest {
                source_inputs: None,
                oci_digest: None,
                command: None,
                name: "store".into(),
                ip: "10.0.0.1".into(),
                mac: [0x02, 0, 0, 0, 0, 1],
                role: "service".into(),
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
                coverage: false,
                fast_restart: false,
                root_blk: false,
                spec: dummy_spec,
            }],
            parent: None,
            outcome: None,
            verdict: ClusterVerdict::Passed,
            trace_hash: None,
            probes: BTreeMap::new(),
            buggify_sites: BTreeMap::new(),
            explore_branch: None,
            recorded_by: "test".into(),
        };
        let mut db = SessionDb::create(&cluster_db_path(tmp.path()), "cluster").expect("create db");
        db.write_run_recording(
            &manifest,
            None,
            &[],
            &rec.net_events,
            &rec.node_records,
            true,
        )
        .expect("write recording");
        drop(db);

        let mut cluster_run = ClusterRun::open(tmp.path()).expect("open cluster run");
        let offline = cluster_run
            .evaluate_ltl(props(), true)
            .expect("evaluate ltl offline");
        assert_eq!(offline, online);

        // A node on its own clock has no known order against the others.
        cluster_run.manifest.nodes[0].clock_drift_ppm = 5;
        let err = cluster_run.evaluate_ltl(props(), true).unwrap_err();
        assert!(err.to_string().contains("did not follow cluster time"), "{err}");
    }
}
